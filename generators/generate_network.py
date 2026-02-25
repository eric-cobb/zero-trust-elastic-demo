#!/usr/bin/env python3
"""Zero Trust Demo — Network flow & micro-segmentation data generator.

Generates network flow logs, DNS queries, micro-segmentation policy hits,
east-west traffic, and anomalous patterns (port scans, C2 beacons,
lateral movement, data exfiltration over DNS).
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
# Data pools
# ---------------------------------------------------------------------------
PROTOCOLS = ["tcp", "udp", "dns", "https", "http", "smb", "rdp", "ssh", "icmp"]
PROTOCOL_WEIGHTS = [30, 15, 20, 15, 8, 4, 3, 3, 2]

DIRECTIONS = ["inbound", "outbound", "internal"]
DIRECTION_WEIGHTS = [20, 35, 45]

# Internal CIDR blocks
INTERNAL_SUBNETS = [
    ("10.0.1", "Auth/Identity"),
    ("10.0.2", "Workloads"),
    ("10.0.3", "Data"),
    ("10.0.4", "Management"),
    ("10.0.10", "Development"),
    ("10.0.20", "Finance"),
    ("10.0.30", "HR"),
]

# Known-bad external IPs (C2, scanners, etc.)
THREAT_IPS = [
    "185.220.101.45", "45.142.212.10", "91.108.4.18",
    "198.54.117.0", "194.165.16.100", "176.10.104.240",
]

THREAT_GEOS = [
    ("Russia", "RU", 55.75, 37.62),
    ("China", "CN", 39.90, 116.40),
    ("Iran", "IR", 35.69, 51.39),
    ("North Korea", "KP", 39.02, 125.74),
]

NORMAL_GEOS = [
    ("United States", "US", 37.09, -95.71),
    ("United Kingdom", "GB", 51.51, -0.13),
    ("Germany", "DE", 51.17, 10.45),
    ("Japan", "JP", 36.20, 138.25),
    ("Canada", "CA", 56.13, -106.35),
]

# Micro-segmentation rule names
SEG_RULES = [
    "block-dev-to-finance",
    "block-hr-to-infra",
    "allow-workload-to-api-gw",
    "block-internet-to-internal-db",
    "allow-auth-to-all",
    "block-smb-east-west",
    "allow-monitoring-egress",
    "block-rdp-inbound",
]

COMMON_PORTS = [80, 443, 22, 53, 3306, 5432, 6379, 8080, 8443, 9200, 27017]
SCAN_PORTS = [21, 23, 25, 445, 3389, 4444, 8888, 9090, 10000]

DNS_DOMAINS = [
    "api.corp.example", "internal.corp.example", "auth.corp.example",
    "data.corp.example", "git.corp.example", "jenkins.corp.example",
    # Suspicious/DGA-like for anomalous events:
    "xn--q9jyb4c.biz", "update-service.xyz", "cdn-delivery.net",
    "telemetry-api.info", "beacon.example.com",
]


def _ts(days_back: int = 30) -> str:
    delta = timedelta(seconds=random.uniform(0, days_back * 86400))
    return (datetime.now(timezone.utc) - delta).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _internal_ip(subnet_prefix: str) -> str:
    return f"{subnet_prefix}.{random.randint(1, 254)}"


def _build_event() -> dict[str, Any]:
    is_anomalous = random.random() < 0.15
    protocol = random.choices(PROTOCOLS, weights=PROTOCOL_WEIGHTS, k=1)[0]
    direction = random.choices(DIRECTIONS, weights=DIRECTION_WEIGHTS, k=1)[0]

    # Source
    if direction == "inbound":
        if is_anomalous and random.random() < 0.6:
            src_ip = random.choice(THREAT_IPS)
            src_geo_data = random.choice(THREAT_GEOS)
            src_geo = {
                "country_name": src_geo_data[0],
                "country_iso_code": src_geo_data[1],
                "location": {"lat": src_geo_data[2], "lon": src_geo_data[3]},
            }
        else:
            src_geo_data = random.choice(NORMAL_GEOS)
            src_ip = fake.ipv4_public()
            src_geo = {
                "country_name": src_geo_data[0],
                "country_iso_code": src_geo_data[1],
                "location": {"lat": src_geo_data[2], "lon": src_geo_data[3]},
            }
        src_subnet, _ = random.choice(INTERNAL_SUBNETS)
        dst_ip = _internal_ip(src_subnet)
        dst_geo = None
    elif direction == "outbound":
        src_subnet, src_zone = random.choice(INTERNAL_SUBNETS)
        src_ip = _internal_ip(src_subnet)
        src_geo = None
        if is_anomalous and random.random() < 0.5:
            dst_ip = random.choice(THREAT_IPS)
            tg = random.choice(THREAT_GEOS)
            dst_geo = {"country_name": tg[0], "country_iso_code": tg[1],
                       "location": {"lat": tg[2], "lon": tg[3]}}
        else:
            dst_ip = fake.ipv4_public()
            ng = random.choice(NORMAL_GEOS)
            dst_geo = {"country_name": ng[0], "country_iso_code": ng[1],
                       "location": {"lat": ng[2], "lon": ng[3]}}
    else:  # internal (east-west)
        src_subnet, src_zone = random.choice(INTERNAL_SUBNETS)
        src_ip = _internal_ip(src_subnet)
        src_geo = None
        dst_subnet, dst_zone = random.choice(INTERNAL_SUBNETS)
        dst_ip = _internal_ip(dst_subnet)
        dst_geo = None

    # Port scan simulation
    if is_anomalous and random.random() < 0.3:
        dst_port = random.choice(SCAN_PORTS)
        action = "denied"
    else:
        dst_port = random.choice(COMMON_PORTS)
        action = random.choices(["allowed", "denied", "dropped"], weights=[75, 18, 7])[0]

    src_port = random.randint(1024, 65535)
    bytes_out = random.randint(64, 10_000_000) if action == "allowed" else random.randint(0, 512)
    packets = max(1, bytes_out // random.randint(500, 1500))

    # DNS details
    dns = None
    if protocol == "dns":
        domain = random.choice(DNS_DOMAINS)
        if is_anomalous:
            domain = random.choice(DNS_DOMAINS[-5:])  # suspicious domains
        dns = {
            "question": {
                "name": domain,
                "type": random.choice(["A", "AAAA", "MX", "TXT", "CNAME"]),
                "class": "IN",
            },
            "response_code": "NOERROR" if action == "allowed" else "NXDOMAIN",
            "resolved_ip": fake.ipv4() if action == "allowed" else None,
        }
        if dns["resolved_ip"] is None:
            del dns["resolved_ip"]

    rule = {
        "name": random.choice(SEG_RULES),
        "id": str(uuid.uuid4())[:8],
        "category": "micro-segmentation",
    }

    event: dict[str, Any] = {
        "@timestamp": _ts(),
        "event": {
            "category": ["network"],
            "type": ["connection"],
            "action": action,
            "outcome": "success" if action == "allowed" else "failure",
            "id": str(uuid.uuid4()),
            "severity": 1 if action == "allowed" else (2 if action == "denied" else 3),
            "dataset": "zero_trust.network",
            "module": "zero_trust",
        },
        "source": {
            "ip": src_ip,
            "port": src_port,
            **({"geo": src_geo} if src_geo else {}),
        },
        "destination": {
            "ip": dst_ip,
            "port": dst_port,
            **({"geo": dst_geo} if dst_geo else {}),
        },
        "network": {
            "protocol": protocol,
            "transport": "tcp" if protocol in ("http", "https", "ssh", "rdp", "smb") else "udp",
            "direction": direction,
            "bytes": bytes_out,
            "packets": packets,
            "community_id": fake.sha1()[:16],
            "application": protocol,
        },
        "rule": rule,
        "risk_score": round(min(100.0, (
            (40 if is_anomalous else 5)
            + (25 if action == "denied" else (15 if action == "dropped" else 0))
            + (20 if dst_port in SCAN_PORTS else 0)
            + random.uniform(-5, 5)
        )), 2),
        "tags": ["zero-trust", "network"] + (["anomaly", "threat"] if is_anomalous else []),
        "message": (
            f"Network {direction} {protocol.upper()} {src_ip}:{src_port} → "
            f"{dst_ip}:{dst_port} — {action}"
        ),
    }

    if dns:
        event["dns"] = dns

    return event


async def generate(es: AsyncElasticsearch, index: str, num_records: int) -> None:
    async def _actions():
        for _ in range(num_records):
            yield {"_index": index, "_source": _build_event()}

    print(f"  Indexing {num_records:,} network events → {index}")
    ok, errors = await async_bulk(es, _actions(), chunk_size=200, raise_on_error=False)
    print(f"  ✓ {ok:,} indexed" + (f", {len(errors)} errors" if errors else ""))


async def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Generate Zero Trust network flow events")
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
        await generate(es, f"{args.index_prefix}-network", args.num_records)
    finally:
        await es.close()


if __name__ == "__main__":
    asyncio.run(main())
