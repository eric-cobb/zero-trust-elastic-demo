#!/usr/bin/env python3
"""Zero Trust Demo — Analytics / Policy Engine event generator.

Generates risk score rollups, trust score changes, policy evaluation events,
and alert escalations — the "brain" output of a Zero Trust policy engine.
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
USERS = [
    "alice.chen", "bob.smith", "carol.white", "dave.jones",
    "eve.martin", "frank.garcia", "grace.lee", "heidi.kim",
    "ivan.petrov", "judy.chen",
]

POLICIES = [
    {"name": "zero-trust-baseline", "id": "pol-001", "version": "2.3"},
    {"name": "privileged-access-mgmt", "id": "pol-002", "version": "1.8"},
    {"name": "data-exfil-prevention", "id": "pol-003", "version": "3.0"},
    {"name": "anomalous-behavior-block", "id": "pol-004", "version": "1.5"},
    {"name": "mfa-enforcement", "id": "pol-005", "version": "2.1"},
    {"name": "device-posture-gate", "id": "pol-006", "version": "1.2"},
    {"name": "geo-velocity-check", "id": "pol-007", "version": "1.0"},
    {"name": "workload-integrity-check", "id": "pol-008", "version": "2.0"},
]

POLICY_RESULTS = ["allow", "deny", "challenge", "step-up-auth"]
POLICY_RESULT_WEIGHTS = [65, 15, 12, 8]

ACTIONS = [
    "risk-score-update", "trust-score-change",
    "policy-evaluation", "alert-generated", "score-reset",
]
ACTION_WEIGHTS = [30, 20, 30, 15, 5]

ALERT_SEVERITIES = ["low", "medium", "high", "critical"]
ALERT_SEVERITY_WEIGHTS_NORMAL = [45, 35, 15, 5]
ALERT_SEVERITY_WEIGHTS_ANOMALOUS = [5, 20, 45, 30]

SIGNAL_TYPES = [
    "impossible-travel", "brute-force-attempt", "privileged-access",
    "bulk-data-download", "off-hours-access", "new-device",
    "geo-anomaly", "tor-exit-node", "credential-stuffing",
    "lateral-movement", "c2-beacon", "container-escape",
    "dlp-violation", "policy-bypass-attempt",
]

ALERT_RULES = [
    "Impossible Travel Detected",
    "Brute Force Login Attempt",
    "Bulk Data Export from Sensitive Source",
    "Privileged Escalation Outside Business Hours",
    "Login from Known Malicious IP",
    "Non-Compliant Device Accessing Restricted Data",
    "Anomalous API Call Volume",
    "Container Runtime Anomaly",
    "DLP Policy Violated",
    "Trust Score Dropped Below Threshold",
]

HOSTS = [
    "auth-service-01", "policy-engine-01", "risk-scorer-01",
    "siem-aggregator", "analytics-worker",
]


def _ts(days_back: int = 30) -> str:
    delta = timedelta(seconds=random.uniform(0, days_back * 86400))
    return (datetime.now(timezone.utc) - delta).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _risk_drift(base: float, is_anomalous: bool) -> tuple[float, float]:
    """Return (previous_score, current_score) with realistic drift."""
    if is_anomalous:
        prev = round(random.uniform(20, 60), 2)
        curr = round(min(100, prev + random.uniform(20, 50)), 2)
    else:
        prev = round(random.uniform(5, 40), 2)
        curr = round(max(0, prev + random.uniform(-15, 15)), 2)
    return prev, curr


def _trust_drift(is_anomalous: bool) -> tuple[float, float]:
    if is_anomalous:
        prev = round(random.uniform(50, 90), 2)
        curr = round(max(0, prev - random.uniform(20, 50)), 2)
    else:
        prev = round(random.uniform(60, 100), 2)
        curr = round(max(0, min(100, prev + random.uniform(-10, 10))), 2)
    return prev, curr


def _build_event() -> dict[str, Any]:
    is_anomalous = random.random() < 0.15
    action = random.choices(ACTIONS, weights=ACTION_WEIGHTS, k=1)[0]
    user = random.choice(USERS)
    policy = random.choice(POLICIES)

    prev_risk, risk_score = _risk_drift(0, is_anomalous)
    prev_trust, trust_score = _trust_drift(is_anomalous)

    # Policy result
    if is_anomalous:
        policy_result = random.choices(
            POLICY_RESULTS, weights=[20, 45, 25, 10], k=1
        )[0]
    else:
        policy_result = random.choices(POLICY_RESULTS, weights=POLICY_RESULT_WEIGHTS, k=1)[0]

    outcome = "success" if policy_result in ("allow", "step-up-auth") else "failure"

    # Alert details (only for alert-generated)
    alert = None
    if action == "alert-generated" or (is_anomalous and random.random() < 0.4):
        if is_anomalous:
            severity = random.choices(ALERT_SEVERITIES, weights=ALERT_SEVERITY_WEIGHTS_ANOMALOUS, k=1)[0]
        else:
            severity = random.choices(ALERT_SEVERITIES, weights=ALERT_SEVERITY_WEIGHTS_NORMAL, k=1)[0]
        alert = {
            "severity": severity,
            "reason": random.choice(SIGNAL_TYPES),
            "rule": random.choice(ALERT_RULES),
        }

    # Signals driving the score change
    num_signals = random.randint(1, 4) if is_anomalous else random.randint(0, 2)
    signals = random.sample(SIGNAL_TYPES, min(num_signals, len(SIGNAL_TYPES)))

    event: dict[str, Any] = {
        "@timestamp": _ts(),
        "event": {
            "category": ["configuration"],
            "type": ["info"],
            "action": action,
            "outcome": outcome,
            "id": str(uuid.uuid4()),
            "severity": (
                1 if risk_score < 30 else (2 if risk_score < 60 else 3)
            ),
            "dataset": "zero_trust.analytics",
            "module": "zero_trust",
        },
        "user": {
            "name": user,
            "id": f"u-{USERS.index(user) + 1:03d}",
        },
        "source": {
            "ip": fake.ipv4(),
            "port": random.randint(1024, 65535),
        },
        "host": {
            "name": random.choice(HOSTS),
            "ip": "10.0.4.10",
        },
        "risk_score": risk_score,
        "previous_risk_score": prev_risk,
        "trust_score": trust_score,
        "previous_trust_score": prev_trust,
        "policy": {
            "name": policy["name"],
            "id": policy["id"],
            "result": policy_result,
            "version": policy["version"],
        },
        "signals": signals,
        "tags": ["zero-trust", "analytics"] + (["anomaly", "high-risk"] if is_anomalous else []),
        "message": (
            f"Policy '{policy['name']}' evaluated for {user}: "
            f"{policy_result} (risk={risk_score}, trust={trust_score})"
        ),
    }

    if alert:
        event["alert"] = alert

    return event


async def generate(es: AsyncElasticsearch, index: str, num_records: int) -> None:
    async def _actions():
        for _ in range(num_records):
            yield {"_index": index, "_source": _build_event()}

    print(f"  Indexing {num_records:,} analytics events → {index}")
    ok, errors = await async_bulk(es, _actions(), chunk_size=200, raise_on_error=False)
    print(f"  ✓ {ok:,} indexed" + (f", {len(errors)} errors" if errors else ""))


async def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Generate Zero Trust analytics / policy engine events")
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
        await generate(es, f"{args.index_prefix}-analytics", args.num_records)
    finally:
        await es.close()


if __name__ == "__main__":
    asyncio.run(main())
