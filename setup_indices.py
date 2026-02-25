#!/usr/bin/env python3
"""Zero Trust Demo — Elasticsearch index setup.

Creates one index per Zero Trust pillar with ECS-aligned mappings,
a shared ILM policy (hot-phase only, appropriate for demo data),
and index templates so generators can write without mapping conflicts.

Idempotent: safe to run multiple times. Pass --reset to wipe and recreate.
"""

from __future__ import annotations

import argparse
import asyncio
import os
import sys
from typing import Any

from elasticsearch import AsyncElasticsearch, NotFoundError

# ---------------------------------------------------------------------------
# ILM policy — simple hot-only, no rollover needed for demo data
# ---------------------------------------------------------------------------
ILM_POLICY_NAME = "zt-demo-policy"
ILM_POLICY = {
    "policy": {
        "phases": {
            "hot": {
                "min_age": "0ms",
                "actions": {
                    "set_priority": {"priority": 100},
                },
            }
        }
    }
}

# ---------------------------------------------------------------------------
# Shared ECS sub-mappings reused across pillars
# ---------------------------------------------------------------------------
_EVENT = {
    "properties": {
        "category": {"type": "keyword"},
        "type": {"type": "keyword"},
        "action": {"type": "keyword"},
        "outcome": {"type": "keyword"},
        "id": {"type": "keyword"},
        "severity": {"type": "integer"},
        "dataset": {"type": "keyword"},
        "module": {"type": "keyword"},
    }
}

_USER = {
    "properties": {
        "name": {"type": "keyword"},
        "id": {"type": "keyword"},
        "email": {"type": "keyword"},
        "domain": {"type": "keyword"},
        "roles": {"type": "keyword"},
    }
}

_GEO = {
    "properties": {
        "country_name": {"type": "keyword"},
        "country_iso_code": {"type": "keyword"},
        "city_name": {"type": "keyword"},
        "region_name": {"type": "keyword"},
        "location": {"type": "geo_point"},
    }
}

_SOURCE = {
    "properties": {
        "ip": {"type": "ip"},
        "port": {"type": "integer"},
        "geo": _GEO,
    }
}

_DESTINATION = {
    "properties": {
        "ip": {"type": "ip"},
        "port": {"type": "integer"},
        "domain": {"type": "keyword"},
        "geo": _GEO,
    }
}

_HOST = {
    "properties": {
        "name": {"type": "keyword"},
        "hostname": {"type": "keyword"},
        "id": {"type": "keyword"},
        "ip": {"type": "ip"},
        "type": {"type": "keyword"},
        "os": {
            "properties": {
                "name": {"type": "keyword"},
                "version": {"type": "keyword"},
                "platform": {"type": "keyword"},
                "kernel": {"type": "keyword"},
            }
        },
    }
}

# ---------------------------------------------------------------------------
# Per-pillar index configurations
# ---------------------------------------------------------------------------
PILLAR_CONFIGS: dict[str, dict[str, Any]] = {
    "identity": {
        "mappings": {
            "properties": {
                "@timestamp": {"type": "date"},
                "event": _EVENT,
                "user": _USER,
                "source": _SOURCE,
                "host": _HOST,
                "mfa": {
                    "properties": {
                        "method": {"type": "keyword"},
                        "success": {"type": "boolean"},
                    }
                },
                "sso": {
                    "properties": {
                        "provider": {"type": "keyword"},
                        "session_id": {"type": "keyword"},
                    }
                },
                "risk_score": {"type": "float"},
                "tags": {"type": "keyword"},
                "message": {
                    "type": "text",
                    "fields": {"keyword": {"type": "keyword", "ignore_above": 256}},
                },
            }
        }
    },
    "device": {
        "mappings": {
            "properties": {
                "@timestamp": {"type": "date"},
                "event": _EVENT,
                "host": _HOST,
                "user": _USER,
                "device": {
                    "properties": {
                        "compliance_status": {"type": "keyword"},
                        "posture_score": {"type": "float"},
                        "patch_status": {"type": "keyword"},
                        "type": {"type": "keyword"},
                        "managed": {"type": "boolean"},
                        "encrypted": {"type": "boolean"},
                        "antivirus_enabled": {"type": "boolean"},
                        "firewall_enabled": {"type": "boolean"},
                        "serial_number": {"type": "keyword"},
                        "last_seen": {"type": "date"},
                        "enrollment_date": {"type": "date"},
                    }
                },
                "vulnerability": {
                    "properties": {
                        "count": {"type": "integer"},
                        "critical_count": {"type": "integer"},
                        "high_count": {"type": "integer"},
                        "severity": {"type": "keyword"},
                    }
                },
                "risk_score": {"type": "float"},
                "tags": {"type": "keyword"},
                "message": {
                    "type": "text",
                    "fields": {"keyword": {"type": "keyword", "ignore_above": 256}},
                },
            }
        }
    },
    "network": {
        "mappings": {
            "properties": {
                "@timestamp": {"type": "date"},
                "event": _EVENT,
                "source": _SOURCE,
                "destination": _DESTINATION,
                "network": {
                    "properties": {
                        "protocol": {"type": "keyword"},
                        "transport": {"type": "keyword"},
                        "direction": {"type": "keyword"},
                        "bytes": {"type": "long"},
                        "packets": {"type": "long"},
                        "community_id": {"type": "keyword"},
                        "application": {"type": "keyword"},
                    }
                },
                "dns": {
                    "properties": {
                        "question": {
                            "properties": {
                                "name": {"type": "keyword"},
                                "type": {"type": "keyword"},
                                "class": {"type": "keyword"},
                            }
                        },
                        "response_code": {"type": "keyword"},
                        "resolved_ip": {"type": "ip"},
                    }
                },
                "rule": {
                    "properties": {
                        "name": {"type": "keyword"},
                        "id": {"type": "keyword"},
                        "category": {"type": "keyword"},
                    }
                },
                "risk_score": {"type": "float"},
                "tags": {"type": "keyword"},
                "message": {
                    "type": "text",
                    "fields": {"keyword": {"type": "keyword", "ignore_above": 256}},
                },
            }
        }
    },
    "application": {
        "mappings": {
            "properties": {
                "@timestamp": {"type": "date"},
                "event": _EVENT,
                "user": _USER,
                "source": _SOURCE,
                "http": {
                    "properties": {
                        "request": {
                            "properties": {
                                "method": {"type": "keyword"},
                                "bytes": {"type": "long"},
                                "referrer": {"type": "keyword"},
                            }
                        },
                        "response": {
                            "properties": {
                                "status_code": {"type": "integer"},
                                "bytes": {"type": "long"},
                            }
                        },
                        "version": {"type": "keyword"},
                    }
                },
                "url": {
                    "properties": {
                        "path": {"type": "keyword"},
                        "domain": {"type": "keyword"},
                        "full": {"type": "keyword"},
                        "scheme": {"type": "keyword"},
                    }
                },
                "service": {
                    "properties": {
                        "name": {"type": "keyword"},
                        "type": {"type": "keyword"},
                        "version": {"type": "keyword"},
                        "environment": {"type": "keyword"},
                    }
                },
                "oauth": {
                    "properties": {
                        "client_id": {"type": "keyword"},
                        "scope": {"type": "keyword"},
                        "grant_type": {"type": "keyword"},
                    }
                },
                "session": {
                    "properties": {
                        "id": {"type": "keyword"},
                        "duration_seconds": {"type": "long"},
                        "concurrent": {"type": "boolean"},
                    }
                },
                "user_agent": {
                    "properties": {
                        "original": {"type": "keyword"},
                        "name": {"type": "keyword"},
                        "os": {"type": "keyword"},
                    }
                },
                "risk_score": {"type": "float"},
                "tags": {"type": "keyword"},
                "message": {
                    "type": "text",
                    "fields": {"keyword": {"type": "keyword", "ignore_above": 256}},
                },
            }
        }
    },
    "data": {
        "mappings": {
            "properties": {
                "@timestamp": {"type": "date"},
                "event": _EVENT,
                "user": _USER,
                "source": _SOURCE,
                "destination": _DESTINATION,
                "file": {
                    "properties": {
                        "path": {"type": "keyword"},
                        "name": {"type": "keyword"},
                        "size": {"type": "long"},
                        "type": {"type": "keyword"},
                        "extension": {"type": "keyword"},
                        "owner": {"type": "keyword"},
                    }
                },
                "data_classification": {
                    "properties": {
                        "level": {"type": "keyword"},
                        "category": {"type": "keyword"},
                        "tags": {"type": "keyword"},
                    }
                },
                "dlp": {
                    "properties": {
                        "rule_name": {"type": "keyword"},
                        "rule_id": {"type": "keyword"},
                        "action": {"type": "keyword"},
                        "policy": {"type": "keyword"},
                        "matched_content_type": {"type": "keyword"},
                    }
                },
                "risk_score": {"type": "float"},
                "tags": {"type": "keyword"},
                "message": {
                    "type": "text",
                    "fields": {"keyword": {"type": "keyword", "ignore_above": 256}},
                },
            }
        }
    },
    "workload": {
        "mappings": {
            "properties": {
                "@timestamp": {"type": "date"},
                "event": _EVENT,
                "user": _USER,
                "host": _HOST,
                "container": {
                    "properties": {
                        "id": {"type": "keyword"},
                        "name": {"type": "keyword"},
                        "runtime": {"type": "keyword"},
                        "image": {
                            "properties": {
                                "name": {"type": "keyword"},
                                "tag": {"type": "keyword"},
                            }
                        },
                    }
                },
                "orchestrator": {
                    "properties": {
                        "cluster": {
                            "properties": {
                                "name": {"type": "keyword"},
                            }
                        },
                        "namespace": {"type": "keyword"},
                        "resource": {
                            "properties": {
                                "name": {"type": "keyword"},
                                "type": {"type": "keyword"},
                            }
                        },
                        "type": {"type": "keyword"},
                    }
                },
                "process": {
                    "properties": {
                        "name": {"type": "keyword"},
                        "pid": {"type": "integer"},
                        "command_line": {"type": "keyword"},
                        "executable": {"type": "keyword"},
                        "parent": {
                            "properties": {
                                "name": {"type": "keyword"},
                                "pid": {"type": "integer"},
                            }
                        },
                    }
                },
                "cloud": {
                    "properties": {
                        "provider": {"type": "keyword"},
                        "region": {"type": "keyword"},
                        "availability_zone": {"type": "keyword"},
                        "account": {
                            "properties": {"id": {"type": "keyword"}}
                        },
                    }
                },
                "risk_score": {"type": "float"},
                "tags": {"type": "keyword"},
                "message": {
                    "type": "text",
                    "fields": {"keyword": {"type": "keyword", "ignore_above": 256}},
                },
            }
        }
    },
    "analytics": {
        "mappings": {
            "properties": {
                "@timestamp": {"type": "date"},
                "event": _EVENT,
                "user": _USER,
                "source": _SOURCE,
                "host": _HOST,
                "risk_score": {"type": "float"},
                "previous_risk_score": {"type": "float"},
                "trust_score": {"type": "float"},
                "previous_trust_score": {"type": "float"},
                "policy": {
                    "properties": {
                        "name": {"type": "keyword"},
                        "id": {"type": "keyword"},
                        "result": {"type": "keyword"},
                        "version": {"type": "keyword"},
                    }
                },
                "alert": {
                    "properties": {
                        "severity": {"type": "keyword"},
                        "reason": {"type": "keyword"},
                        "rule": {"type": "keyword"},
                    }
                },
                "signals": {"type": "keyword"},
                "tags": {"type": "keyword"},
                "message": {
                    "type": "text",
                    "fields": {"keyword": {"type": "keyword", "ignore_above": 256}},
                },
            }
        }
    },
}

INDEX_SETTINGS: dict[str, Any] = {
    "number_of_shards": 1,
    "number_of_replicas": 0,
    "index.lifecycle.name": ILM_POLICY_NAME,
}


async def ensure_ilm_policy(es: AsyncElasticsearch) -> None:
    try:
        await es.ilm.get_lifecycle(name=ILM_POLICY_NAME)
        print(f"  ILM policy '{ILM_POLICY_NAME}' already exists — skipping.")
    except NotFoundError:
        await es.ilm.put_lifecycle(name=ILM_POLICY_NAME, policy=ILM_POLICY["policy"])
        print(f"  Created ILM policy '{ILM_POLICY_NAME}'.")


async def setup_pillar(
    es: AsyncElasticsearch,
    prefix: str,
    pillar: str,
    config: dict[str, Any],
    reset: bool,
) -> None:
    index_name = f"{prefix}-{pillar}"
    pattern = f"{index_name}-*"

    # Reset: delete matching indices and template
    if reset:
        try:
            await es.indices.delete(index=f"{index_name}*", ignore_unavailable=True)
            print(f"  [{pillar}] Deleted existing indices matching '{index_name}*'.")
        except Exception as exc:
            print(f"  [{pillar}] Warning during delete: {exc}")
        try:
            await es.indices.delete_index_template(name=f"{index_name}-template")
            print(f"  [{pillar}] Deleted existing template.")
        except NotFoundError:
            pass

    # Create index template
    template_name = f"{index_name}-template"
    try:
        await es.indices.get_index_template(name=template_name)
        print(f"  [{pillar}] Template '{template_name}' already exists — skipping.")
    except NotFoundError:
        await es.indices.put_index_template(
            name=template_name,
            body={
                "index_patterns": [f"{index_name}*"],
                "priority": 100,
                "template": {
                    "settings": INDEX_SETTINGS,
                    "mappings": config["mappings"],
                },
            },
        )
        print(f"  [{pillar}] Created index template '{template_name}'.")

    # Create the initial index
    if await es.indices.exists(index=index_name):
        print(f"  [{pillar}] Index '{index_name}' already exists — skipping.")
    else:
        await es.indices.create(
            index=index_name,
            settings=INDEX_SETTINGS,
            mappings=config["mappings"],
        )
        print(f"  [{pillar}] Created index '{index_name}'.")


async def main() -> None:
    parser = argparse.ArgumentParser(
        description="Set up Zero Trust demo indices in Elasticsearch"
    )
    parser.add_argument(
        "--es-url",
        default=None,
        help="Elasticsearch URL (default: $ES_URL or http://localhost:9200)",
    )
    parser.add_argument(
        "--api-key",
        default=None,
        help="Elasticsearch API key (default: $ES_API_KEY)",
    )
    parser.add_argument(
        "--index-prefix",
        default="zt-demo",
        help="Index name prefix (default: zt-demo)",
    )
    parser.add_argument(
        "--reset",
        action="store_true",
        help="Delete and recreate all indices (DESTRUCTIVE)",
    )
    parser.add_argument(
        "--no-verify-ssl",
        action="store_true",
        help="Skip TLS certificate verification",
    )
    args = parser.parse_args()

    es_url = args.es_url or os.environ.get("ES_URL", "http://localhost:9200")
    api_key = args.api_key or os.environ.get("ES_API_KEY")

    es = AsyncElasticsearch(
        hosts=[es_url],
        api_key=api_key,
        verify_certs=not args.no_verify_ssl,
        ssl_show_warn=False,
    )

    try:
        info = await es.info()
        print(f"Connected to Elasticsearch {info['version']['number']} at {es_url}")
        if args.reset:
            print("  !! RESET mode — existing data will be deleted !!")

        print("\n→ Ensuring ILM policy …")
        await ensure_ilm_policy(es)

        print("\n→ Setting up pillar indices …")
        for pillar, config in PILLAR_CONFIGS.items():
            await setup_pillar(es, args.index_prefix, pillar, config, args.reset)

        print("\n✓ Setup complete.")
    finally:
        await es.close()


if __name__ == "__main__":
    asyncio.run(main())
