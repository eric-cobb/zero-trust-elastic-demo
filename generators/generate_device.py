#!/usr/bin/env python3
"""Zero Trust Demo — Device posture & compliance data generator.

Generates endpoint health events: compliance checks, patch scans,
enrollment/unenrollment, and vulnerability assessments.
~15 % of events represent non-compliant or at-risk devices.
"""

from __future__ import annotations

import argparse
import asyncio
import os
import random
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from elasticsearch import AsyncElasticsearch
from elasticsearch.helpers import async_bulk
from faker import Faker

fake = Faker()
random.seed()

# ---------------------------------------------------------------------------
# Static data pools
# ---------------------------------------------------------------------------
OS_CONFIGS = [
    {"name": "Windows 11", "version": "11.0.22631", "platform": "windows", "kernel": "10.0.22631"},
    {"name": "Windows 10", "version": "10.0.19045", "platform": "windows", "kernel": "10.0.19045"},
    {"name": "macOS Sonoma", "version": "14.3.1", "platform": "darwin", "kernel": "23.3.0"},
    {"name": "macOS Ventura", "version": "13.6.4", "platform": "darwin", "kernel": "22.6.0"},
    {"name": "Ubuntu 22.04", "version": "22.04.3 LTS", "platform": "linux", "kernel": "5.15.0-91-generic"},
    {"name": "Ubuntu 20.04", "version": "20.04.6 LTS", "platform": "linux", "kernel": "5.4.0-167-generic"},
    {"name": "RHEL 9", "version": "9.3", "platform": "linux", "kernel": "5.14.0-362.8.1.el9_3"},
    {"name": "Windows Server 2022", "version": "10.0.20348", "platform": "windows", "kernel": "10.0.20348"},
]

DEVICE_TYPES = ["laptop", "desktop", "server", "mobile", "workstation", "vm"]
USERS = [
    "alice.chen", "bob.smith", "carol.white", "dave.jones",
    "eve.martin", "frank.garcia", "grace.lee", "heidi.kim",
    "ivan.petrov", "judy.chen",
]

ACTIONS = [
    "compliance-check", "patch-scan", "health-check",
    "enrollment", "unenrollment", "vulnerability-scan",
]
ACTION_WEIGHTS = [35, 25, 20, 8, 2, 10]

PATCH_STATUSES = ["up_to_date", "patches_available", "critical_patches_missing"]
COMPLIANCE_STATUSES = ["compliant", "non_compliant", "unknown"]

HOSTNAMES = [f"corp-{'wks' if i % 3 else 'srv'}-{i:04d}" for i in range(1, 51)]


def _ts(days_back: int = 30) -> str:
    delta = timedelta(seconds=random.uniform(0, days_back * 86400))
    return (datetime.now(timezone.utc) - delta).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _days_ago(n: int) -> str:
    return (datetime.now(timezone.utc) - timedelta(days=n)).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _build_event() -> dict[str, Any]:
    action = random.choices(ACTIONS, weights=ACTION_WEIGHTS, k=1)[0]
    is_anomalous = random.random() < 0.15
    hostname = random.choice(HOSTNAMES)
    os_cfg = random.choice(OS_CONFIGS)
    device_type = random.choice(DEVICE_TYPES)
    user = random.choice(USERS)

    # Posture & compliance
    if is_anomalous:
        posture_score = round(random.uniform(10, 50), 1)
        compliance = random.choices(
            COMPLIANCE_STATUSES, weights=[10, 75, 15]
        )[0]
        patch_status = random.choices(
            PATCH_STATUSES, weights=[10, 35, 55]
        )[0]
        vuln_count = random.randint(5, 30)
        critical_count = random.randint(1, 10)
        managed = random.random() < 0.4
    else:
        posture_score = round(random.uniform(65, 100), 1)
        compliance = random.choices(
            COMPLIANCE_STATUSES, weights=[80, 15, 5]
        )[0]
        patch_status = random.choices(
            PATCH_STATUSES, weights=[70, 25, 5]
        )[0]
        vuln_count = random.randint(0, 8)
        critical_count = random.randint(0, 2)
        managed = random.random() < 0.95

    outcome = "success" if action not in ("unenrollment",) else random.choice(["success", "failure"])

    risk_score = round(
        max(0, min(100, (100 - posture_score) * 0.6 + vuln_count * 1.5 + critical_count * 5)),
        2,
    )

    return {
        "@timestamp": _ts(),
        "event": {
            "category": ["host"],
            "type": ["info"],
            "action": action,
            "outcome": outcome,
            "id": str(uuid.uuid4()),
            "severity": 1 if risk_score < 30 else (2 if risk_score < 60 else 3),
            "dataset": "zero_trust.device",
            "module": "zero_trust",
        },
        "host": {
            "name": hostname,
            "hostname": hostname,
            "id": str(uuid.uuid5(uuid.NAMESPACE_DNS, hostname)),
            "type": device_type,
            "ip": f"10.{random.randint(0, 10)}.{random.randint(1, 254)}.{random.randint(1, 254)}",
            "os": os_cfg,
        },
        "user": {
            "name": user,
            "id": f"u-{USERS.index(user) + 1:03d}",
        },
        "device": {
            "compliance_status": compliance,
            "posture_score": posture_score,
            "patch_status": patch_status,
            "type": device_type,
            "managed": managed,
            "encrypted": random.random() < (0.9 if not is_anomalous else 0.4),
            "antivirus_enabled": random.random() < (0.95 if not is_anomalous else 0.5),
            "firewall_enabled": random.random() < (0.97 if not is_anomalous else 0.55),
            "serial_number": fake.bothify("??##??##??##").upper(),
            "last_seen": _ts(3),
            "enrollment_date": _days_ago(random.randint(30, 730)),
        },
        "vulnerability": {
            "count": vuln_count,
            "critical_count": critical_count,
            "high_count": random.randint(0, max(0, vuln_count - critical_count)),
            "severity": "critical" if critical_count > 0 else ("high" if vuln_count > 5 else "low"),
        },
        "risk_score": risk_score,
        "tags": ["zero-trust", "device"] + (["anomaly", "non-compliant"] if is_anomalous else []),
        "message": (
            f"Device {hostname} compliance check: {compliance} "
            f"(posture={posture_score}, patches={patch_status})"
        ),
    }


async def generate(es: AsyncElasticsearch, index: str, num_records: int) -> None:
    async def _actions():
        for _ in range(num_records):
            yield {"_index": index, "_source": _build_event()}

    print(f"  Indexing {num_records:,} device events → {index}")
    ok, errors = await async_bulk(es, _actions(), chunk_size=200, raise_on_error=False)
    print(f"  ✓ {ok:,} indexed" + (f", {len(errors)} errors" if errors else ""))


async def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Generate Zero Trust device posture events")
    parser.add_argument("--es-url", default=None)
    parser.add_argument("--api-key", default=None)
    parser.add_argument("--num-records", type=int, default=1000)
    parser.add_argument("--index-prefix", default="zt-demo")
    parser.add_argument("--no-verify-ssl", action="store_true")
    args = parser.parse_args(argv)

    es_url = args.es_url or os.environ.get("ES_URL", "http://localhost:9200")
    api_key = args.api_key or os.environ.get("ES_API_KEY")

    es = AsyncElasticsearch(
        hosts=[es_url], api_key=api_key,
        verify_certs=not args.no_verify_ssl, ssl_show_warn=False,
    )
    try:
        await generate(es, f"{args.index_prefix}-device", args.num_records)
    finally:
        await es.close()


if __name__ == "__main__":
    asyncio.run(main())
