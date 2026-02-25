#!/usr/bin/env python3
"""Zero Trust Demo — Data / DLP event generator.

Generates data loss prevention events: file access, classification tags,
DLP policy hits, and simulated exfiltration attempts.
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

# (classification level, weight)
CLASSIFICATIONS = [
    ("public", 20),
    ("internal", 40),
    ("confidential", 25),
    ("restricted", 10),
    ("top-secret", 5),
]

FILE_TYPES = [
    {"ext": "pdf", "mime": "application/pdf", "base_size": 512_000},
    {"ext": "xlsx", "mime": "application/vnd.ms-excel", "base_size": 256_000},
    {"ext": "docx", "mime": "application/vnd.openxmlformats-officedocument", "base_size": 128_000},
    {"ext": "csv", "mime": "text/csv", "base_size": 2_048_000},
    {"ext": "pptx", "mime": "application/vnd.ms-powerpoint", "base_size": 4_096_000},
    {"ext": "zip", "mime": "application/zip", "base_size": 10_240_000},
    {"ext": "sql", "mime": "text/plain", "base_size": 512_000},
    {"ext": "txt", "mime": "text/plain", "base_size": 64_000},
    {"ext": "json", "mime": "application/json", "base_size": 128_000},
    {"ext": "key", "mime": "application/x-pem-file", "base_size": 4_096},
]

FILE_PATHS = [
    "/data/finance/q4-revenue.xlsx",
    "/data/hr/employee-records.csv",
    "/data/legal/contracts-2024.pdf",
    "/data/ip/design-specs-v3.docx",
    "/data/customer/pii-export.csv",
    "/data/security/audit-logs.zip",
    "/data/engineering/source-archive.zip",
    "/tmp/report-extract.csv",
    "/home/{user}/documents/notes.docx",
    "/data/finance/payroll-2024.xlsx",
    "/data/shared/presentations.pptx",
    "/data/db-backup.sql",
]

DLP_RULES = [
    {"name": "PII-Detection", "policy": "data-protection"},
    {"name": "Financial-Data-Guard", "policy": "data-protection"},
    {"name": "IP-Exfil-Block", "policy": "insider-threat"},
    {"name": "Bulk-Download-Alert", "policy": "insider-threat"},
    {"name": "Sensitive-File-Copy", "policy": "data-protection"},
    {"name": "Credential-File-Access", "policy": "credential-protection"},
    {"name": "Customer-Data-Egress", "policy": "data-protection"},
    {"name": "Unencrypted-Sensitive", "policy": "encryption-policy"},
]

DLP_ACTIONS = ["allow", "block", "alert", "quarantine", "encrypt"]
DLP_ACTION_WEIGHTS_NORMAL = [65, 5, 20, 5, 5]
DLP_ACTION_WEIGHTS_ANOMALOUS = [10, 40, 30, 15, 5]

FILE_ACTIONS = [
    "read", "write", "delete", "copy", "move",
    "classify", "share", "download", "upload", "exfiltrate-attempt",
]
FILE_ACTION_WEIGHTS = [30, 20, 5, 12, 5, 8, 8, 5, 5, 2]
FILE_ACTION_WEIGHTS_ANOMALOUS = [10, 10, 10, 15, 5, 5, 10, 15, 10, 10]

EXFIL_DOMAINS = [
    "dropbox.com", "mega.nz", "wetransfer.com",
    "pastebin.com", "file.io", "transfer.sh",
]


def _ts(days_back: int = 30) -> str:
    delta = timedelta(seconds=random.uniform(0, days_back * 86400))
    return (datetime.now(timezone.utc) - delta).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _build_event() -> dict[str, Any]:
    is_anomalous = random.random() < 0.15
    user = random.choice(USERS)

    # File details
    file_type = random.choice(FILE_TYPES)
    raw_path = random.choice(FILE_PATHS).replace("{user}", user.split(".")[0])
    file_name = raw_path.split("/")[-1]
    file_size = int(file_type["base_size"] * random.uniform(0.2, 5.0))

    # Bulk download simulation (large size + anomalous)
    if is_anomalous and random.random() < 0.35:
        file_size = int(file_type["base_size"] * random.uniform(10, 50))

    # Classification
    classifications, weights = zip(*CLASSIFICATIONS)
    # Anomalous events tend to target higher-classification files
    if is_anomalous:
        weights = (5, 15, 30, 30, 20)
    classification = random.choices(classifications, weights=weights, k=1)[0]

    # Action
    if is_anomalous:
        action = random.choices(FILE_ACTIONS, weights=FILE_ACTION_WEIGHTS_ANOMALOUS, k=1)[0]
    else:
        action = random.choices(FILE_ACTIONS, weights=FILE_ACTION_WEIGHTS, k=1)[0]

    # DLP rule
    dlp_rule = random.choice(DLP_RULES)
    if is_anomalous:
        dlp_action = random.choices(DLP_ACTIONS, weights=DLP_ACTION_WEIGHTS_ANOMALOUS, k=1)[0]
    else:
        dlp_action = random.choices(DLP_ACTIONS, weights=DLP_ACTION_WEIGHTS_NORMAL, k=1)[0]

    outcome = "success" if dlp_action in ("allow", "encrypt") else "failure"
    if action == "exfiltrate-attempt":
        outcome = "failure"
        dlp_action = random.choice(["block", "alert", "quarantine"])

    # Risk
    risk = 10.0
    classification_risk = {
        "public": 0, "internal": 5, "confidential": 20,
        "restricted": 35, "top-secret": 50
    }
    risk += classification_risk.get(classification, 0)
    if is_anomalous:
        risk += random.uniform(20, 45)
    if action in ("exfiltrate-attempt", "download", "share"):
        risk += random.uniform(15, 25)
    if dlp_action in ("block", "quarantine"):
        risk += random.uniform(10, 20)
    if file_size > 5_000_000:
        risk += random.uniform(5, 15)
    risk_score = round(min(100.0, risk + random.uniform(-3, 3)), 2)

    event: dict[str, Any] = {
        "@timestamp": _ts(),
        "event": {
            "category": ["file"],
            "type": ["access"],
            "action": action,
            "outcome": outcome,
            "id": str(uuid.uuid4()),
            "severity": 1 if risk_score < 30 else (2 if risk_score < 60 else 3),
            "dataset": "zero_trust.data",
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
        "file": {
            "path": raw_path,
            "name": file_name,
            "size": file_size,
            "type": "file",
            "extension": file_type["ext"],
            "owner": random.choice(USERS),
        },
        "data_classification": {
            "level": classification,
            "category": random.choice(["pii", "financial", "ip", "general", "credentials"]),
            "tags": [classification, "zero-trust-demo"],
        },
        "dlp": {
            "rule_name": dlp_rule["name"],
            "rule_id": str(uuid.uuid4())[:8],
            "action": dlp_action,
            "policy": dlp_rule["policy"],
            "matched_content_type": file_type["mime"],
        },
        "risk_score": risk_score,
        "tags": ["zero-trust", "data", "dlp"] + (["anomaly", "exfiltration"] if is_anomalous else []),
        "message": (
            f"DLP: user {user} {action} {file_name} "
            f"[{classification}] → {dlp_action}"
        ),
    }

    # Exfiltration destination
    if action in ("exfiltrate-attempt", "upload", "share") and is_anomalous:
        event["destination"] = {
            "domain": random.choice(EXFIL_DOMAINS),
        }

    return event


async def generate(es: AsyncElasticsearch, index: str, num_records: int) -> None:
    async def _actions():
        for _ in range(num_records):
            yield {"_index": index, "_source": _build_event()}

    print(f"  Indexing {num_records:,} data/DLP events → {index}")
    ok, errors = await async_bulk(es, _actions(), chunk_size=200, raise_on_error=False)
    print(f"  ✓ {ok:,} indexed" + (f", {len(errors)} errors" if errors else ""))


async def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Generate Zero Trust data/DLP events")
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
        await generate(es, f"{args.index_prefix}-data", args.num_records)
    finally:
        await es.close()


if __name__ == "__main__":
    asyncio.run(main())
