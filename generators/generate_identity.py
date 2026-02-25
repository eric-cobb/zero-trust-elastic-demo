#!/usr/bin/env python3
"""Zero Trust Demo — Identity & Access data generator.

Generates authentication events: logins, MFA challenges, SSO, privilege
escalations, account lockouts, and credential-stuffing patterns.
~15 % of events are deliberately anomalous to drive alert panels.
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
random.seed()  # non-deterministic so repeated runs vary

# ---------------------------------------------------------------------------
# Static data pools
# ---------------------------------------------------------------------------
USERS: list[dict[str, Any]] = [
    {"name": "alice.chen", "id": "u-001", "email": "alice.chen@corp.example",
     "domain": "corp.example", "roles": ["engineer", "sudo"]},
    {"name": "bob.smith", "id": "u-002", "email": "bob.smith@corp.example",
     "domain": "corp.example", "roles": ["analyst"]},
    {"name": "carol.white", "id": "u-003", "email": "carol.white@corp.example",
     "domain": "corp.example", "roles": ["admin", "sudo"]},
    {"name": "dave.jones", "id": "u-004", "email": "dave.jones@corp.example",
     "domain": "corp.example", "roles": ["developer"]},
    {"name": "eve.martin", "id": "u-005", "email": "eve.martin@corp.example",
     "domain": "corp.example", "roles": ["analyst", "readonly"]},
    {"name": "frank.garcia", "id": "u-006", "email": "frank.garcia@corp.example",
     "domain": "corp.example", "roles": ["developer"]},
    {"name": "grace.lee", "id": "u-007", "email": "grace.lee@corp.example",
     "domain": "corp.example", "roles": ["manager", "sudo"]},
    {"name": "heidi.kim", "id": "u-008", "email": "heidi.kim@corp.example",
     "domain": "corp.example", "roles": ["engineer"]},
    {"name": "ivan.petrov", "id": "u-009", "email": "ivan.petrov@corp.example",
     "domain": "corp.example", "roles": ["contractor", "readonly"]},
    {"name": "judy.chen", "id": "u-010", "email": "judy.chen@corp.example",
     "domain": "corp.example", "roles": ["admin", "sudo"]},
]

ACTIONS = [
    "login", "logout", "mfa-challenge", "sso-auth",
    "privilege-escalation", "account-locked", "password-reset",
    "token-refresh", "session-expired", "credential-stuffing",
]
ACTION_WEIGHTS = [30, 20, 15, 10, 5, 3, 3, 5, 5, 4]

MFA_METHODS = ["totp", "sms", "push", "hardware-key", "biometric"]
SSO_PROVIDERS = ["okta", "azure-ad", "google-workspace", "ping-identity", "onelogin"]

# (country_name, iso_code, city, lat, lon)
NORMAL_GEOS = [
    ("United States", "US", "New York", 40.7128, -74.0060),
    ("United States", "US", "San Francisco", 37.7749, -122.4194),
    ("United States", "US", "Chicago", 41.8781, -87.6298),
    ("United Kingdom", "GB", "London", 51.5074, -0.1278),
    ("Germany", "DE", "Berlin", 52.5200, 13.4050),
    ("Canada", "CA", "Toronto", 43.6532, -79.3832),
    ("Australia", "AU", "Sydney", -33.8688, 151.2093),
]

ANOMALOUS_GEOS = [
    ("Russia", "RU", "Moscow", 55.7558, 37.6173),
    ("China", "CN", "Beijing", 39.9042, 116.4074),
    ("North Korea", "KP", "Pyongyang", 39.0194, 125.7381),
    ("Iran", "IR", "Tehran", 35.6892, 51.3890),
    ("Nigeria", "NG", "Lagos", 6.5244, 3.3792),
]

ANOMALOUS_IPS = [
    "185.220.101.45", "193.32.163.12", "45.142.212.10",
    "91.108.4.18", "104.21.67.89", "198.54.117.0",
]

AUTH_SERVERS = ["auth-service-01", "auth-service-02", "sso-gateway"]


def _ts(days_back: int = 30) -> str:
    delta = timedelta(
        seconds=random.uniform(0, days_back * 86400)
    )
    return (datetime.now(timezone.utc) - delta).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _build_event() -> dict[str, Any]:
    user = random.choice(USERS)
    action = random.choices(ACTIONS, weights=ACTION_WEIGHTS, k=1)[0]
    is_anomalous = random.random() < 0.15

    # Outcome probability varies by action
    if action in ("account-locked", "credential-stuffing"):
        outcome = random.choices(["failure", "success"], weights=[80, 20])[0]
    elif action in ("privilege-escalation",):
        outcome = random.choices(["failure", "success"], weights=[65, 35])[0]
    elif action == "logout":
        outcome = "success"
    elif is_anomalous:
        outcome = random.choices(["failure", "success"], weights=[60, 40])[0]
    else:
        outcome = random.choices(["success", "failure"], weights=[88, 12])[0]

    # Geo + IP
    if is_anomalous and random.random() < 0.55:
        geo = random.choice(ANOMALOUS_GEOS)
        source_ip = random.choice(ANOMALOUS_IPS)
    else:
        geo = random.choice(NORMAL_GEOS)
        source_ip = fake.ipv4_public()

    country_name, country_iso, city, lat, lon = geo

    # Risk score
    risk = 10.0
    if is_anomalous:
        risk += random.uniform(30, 60)
    if outcome == "failure":
        risk += random.uniform(10, 25)
    if action in ("privilege-escalation", "credential-stuffing"):
        risk += random.uniform(20, 35)
    if country_iso in ("RU", "CN", "KP", "IR", "NG"):
        risk += random.uniform(15, 25)
    risk_score = round(min(100.0, risk + random.uniform(-5, 5)), 2)

    event: dict[str, Any] = {
        "@timestamp": _ts(),
        "event": {
            "category": ["authentication"],
            "type": ["start"] if action in ("login", "sso-auth", "mfa-challenge") else ["info"],
            "action": action,
            "outcome": outcome,
            "id": str(uuid.uuid4()),
            "severity": 1 if risk_score < 30 else (2 if risk_score < 60 else 3),
            "dataset": "zero_trust.identity",
            "module": "zero_trust",
        },
        "user": {
            "name": user["name"],
            "id": user["id"],
            "email": user["email"],
            "domain": user["domain"],
            "roles": user["roles"],
        },
        "source": {
            "ip": source_ip,
            "port": random.randint(1024, 65535),
            "geo": {
                "country_name": country_name,
                "country_iso_code": country_iso,
                "city_name": city,
                "location": {
                    "lat": round(lat + random.uniform(-0.5, 0.5), 4),
                    "lon": round(lon + random.uniform(-0.5, 0.5), 4),
                },
            },
        },
        "host": {
            "name": random.choice(AUTH_SERVERS),
            "ip": "10.0.1.10",
        },
        "risk_score": risk_score,
        "tags": ["zero-trust", "identity"] + (["anomaly"] if is_anomalous else []),
        "message": f"User {user['name']} performed {action}: {outcome}",
    }

    # Conditional fields
    if action in ("mfa-challenge", "login") and random.random() < 0.75:
        event["mfa"] = {
            "method": random.choice(MFA_METHODS),
            "success": outcome == "success",
        }

    if action == "sso-auth":
        event["sso"] = {
            "provider": random.choice(SSO_PROVIDERS),
            "session_id": str(uuid.uuid4()),
        }

    return event


async def generate(es: AsyncElasticsearch, index: str, num_records: int) -> None:
    async def _actions():
        for _ in range(num_records):
            yield {"_index": index, "_source": _build_event()}

    print(f"  Indexing {num_records:,} identity events → {index}")
    ok, errors = await async_bulk(es, _actions(), chunk_size=200, raise_on_error=False)
    print(f"  ✓ {ok:,} indexed" + (f", {len(errors)} errors" if errors else ""))


async def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Generate Zero Trust identity & access events")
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
        await generate(es, f"{args.index_prefix}-identity", args.num_records)
    finally:
        await es.close()


if __name__ == "__main__":
    asyncio.run(main())
