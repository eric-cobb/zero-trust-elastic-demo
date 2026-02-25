#!/usr/bin/env python3
"""Zero Trust Demo — Application access & API event generator.

Generates app access logs, API calls, OAuth token grants, session events,
and anomalous patterns (rate abuse, token misuse, concurrent sessions).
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
SERVICES = [
    {"name": "hr-portal", "type": "web", "version": "3.2.1", "environment": "production"},
    {"name": "finance-api", "type": "api", "version": "2.0.0", "environment": "production"},
    {"name": "data-catalog", "type": "web", "version": "1.8.5", "environment": "production"},
    {"name": "admin-console", "type": "web", "version": "4.1.0", "environment": "production"},
    {"name": "reporting-svc", "type": "api", "version": "1.3.2", "environment": "production"},
    {"name": "identity-api", "type": "api", "version": "5.0.1", "environment": "production"},
    {"name": "internal-chat", "type": "web", "version": "2.5.0", "environment": "production"},
    {"name": "devops-portal", "type": "web", "version": "1.0.9", "environment": "staging"},
]

API_PATHS = [
    "/api/v1/users", "/api/v1/reports", "/api/v1/data/export",
    "/api/v2/auth/token", "/api/v2/search", "/api/v1/admin/users",
    "/api/v1/files/download", "/api/v2/audit/logs", "/api/v1/settings",
    "/api/v1/notifications", "/health", "/metrics",
]

SENSITIVE_PATHS = [
    "/api/v1/admin/users", "/api/v1/data/export", "/api/v2/audit/logs",
    "/api/v1/files/download",
]

HTTP_METHODS = ["GET", "POST", "PUT", "DELETE", "PATCH"]
METHOD_WEIGHTS = [50, 25, 12, 8, 5]

USERS = [
    "alice.chen", "bob.smith", "carol.white", "dave.jones",
    "eve.martin", "frank.garcia", "grace.lee", "heidi.kim",
    "ivan.petrov", "judy.chen",
]

USER_AGENTS = [
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/121.0",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/121.0",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/120.0",
    "python-requests/2.31.0",  # API client / automation
    "curl/8.1.2",
    "PostmanRuntime/7.36.1",
]

OAUTH_CLIENTS = [
    "okta-sso", "github-actions", "datadog-monitor", "tableau-bi",
    "powerbi-connect", "custom-etl-job", "mobile-app-ios", "mobile-app-android",
]

OAUTH_SCOPES = [
    "read:users", "write:reports", "admin:all", "read:data",
    "read:audit", "export:data", "read:notifications",
]

ACTIONS = [
    "api-call", "session-start", "session-end",
    "oauth-grant", "oauth-revoke", "anomaly-detected",
]
ACTION_WEIGHTS = [50, 15, 12, 10, 5, 8]

# Status codes and their weights
NORMAL_STATUS = [200, 201, 204, 301, 302, 304]
NORMAL_STATUS_W = [55, 15, 8, 8, 8, 6]
ERROR_STATUS = [400, 401, 403, 404, 429, 500, 503]
ERROR_STATUS_W = [15, 25, 25, 20, 8, 5, 2]


def _ts(days_back: int = 30) -> str:
    delta = timedelta(seconds=random.uniform(0, days_back * 86400))
    return (datetime.now(timezone.utc) - delta).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _build_event() -> dict[str, Any]:
    is_anomalous = random.random() < 0.15
    action = random.choices(ACTIONS, weights=ACTION_WEIGHTS, k=1)[0]
    service = random.choice(SERVICES)
    user = random.choice(USERS)
    path = random.choice(API_PATHS)
    method = random.choices(HTTP_METHODS, weights=METHOD_WEIGHTS, k=1)[0]
    ua = random.choice(USER_AGENTS)

    # Status code
    if is_anomalous:
        status_code = random.choices(ERROR_STATUS, weights=ERROR_STATUS_W, k=1)[0]
        outcome = "failure"
    else:
        status_code = random.choices(NORMAL_STATUS, weights=NORMAL_STATUS_W, k=1)[0]
        outcome = "success"

    # Anomalous patterns
    if is_anomalous and action == "api-call":
        # Simulate API abuse / scraping by hitting sensitive endpoints
        if random.random() < 0.5:
            path = random.choice(SENSITIVE_PATHS)
        # Simulate bot traffic
        if random.random() < 0.3:
            ua = "python-requests/2.31.0"

    # Session details
    session_id = str(uuid.uuid4())
    session_duration = random.randint(60, 28800) if action == "session-end" else None
    concurrent_session = is_anomalous and random.random() < 0.4

    # OAuth details
    oauth = None
    if action in ("oauth-grant", "oauth-revoke"):
        oauth = {
            "client_id": random.choice(OAUTH_CLIENTS),
            "scope": random.choice(OAUTH_SCOPES),
            "grant_type": random.choice(["authorization_code", "client_credentials", "refresh_token"]),
        }
        # Anomalous: over-privileged scope
        if is_anomalous and random.random() < 0.5:
            oauth["scope"] = "admin:all"

    # Risk score
    risk = 10.0
    if is_anomalous:
        risk += random.uniform(25, 55)
    if path in SENSITIVE_PATHS:
        risk += random.uniform(10, 20)
    if status_code in (401, 403):
        risk += random.uniform(10, 20)
    if status_code == 429:
        risk += random.uniform(15, 30)
    if oauth and oauth.get("scope") == "admin:all":
        risk += random.uniform(20, 30)
    risk_score = round(min(100.0, risk + random.uniform(-5, 5)), 2)

    event: dict[str, Any] = {
        "@timestamp": _ts(),
        "event": {
            "category": ["web"],
            "type": ["access"],
            "action": action,
            "outcome": outcome,
            "id": str(uuid.uuid4()),
            "severity": 1 if risk_score < 30 else (2 if risk_score < 60 else 3),
            "dataset": "zero_trust.application",
            "module": "zero_trust",
        },
        "user": {
            "name": user,
            "id": f"u-{USERS.index(user) + 1:03d}",
        },
        "source": {
            "ip": fake.ipv4_public(),
            "port": random.randint(1024, 65535),
        },
        "http": {
            "request": {
                "method": method,
                "bytes": random.randint(100, 4096),
            },
            "response": {
                "status_code": status_code,
                "bytes": random.randint(200, 524288),
            },
            "version": "1.1",
        },
        "url": {
            "path": path,
            "domain": f"{service['name']}.corp.example",
            "full": f"https://{service['name']}.corp.example{path}",
            "scheme": "https",
        },
        "service": service,
        "session": {
            "id": session_id,
            "concurrent": concurrent_session,
            **({"duration_seconds": session_duration} if session_duration else {}),
        },
        "user_agent": {
            "original": ua,
            "name": ua.split("/")[0],
            "os": "macOS" if "Mac" in ua else ("Windows" if "Windows" in ua else "Linux"),
        },
        "risk_score": risk_score,
        "tags": ["zero-trust", "application"] + (["anomaly"] if is_anomalous else []),
        "message": f"{method} {path} → {status_code} ({service['name']}, user={user})",
    }

    if oauth:
        event["oauth"] = oauth

    return event


async def generate(es: AsyncElasticsearch, index: str, num_records: int) -> None:
    async def _actions():
        for _ in range(num_records):
            yield {"_index": index, "_source": _build_event()}

    print(f"  Indexing {num_records:,} application events → {index}")
    ok, errors = await async_bulk(es, _actions(), chunk_size=200, raise_on_error=False)
    print(f"  ✓ {ok:,} indexed" + (f", {len(errors)} errors" if errors else ""))


async def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Generate Zero Trust application access events")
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
        await generate(es, f"{args.index_prefix}-application", args.num_records)
    finally:
        await es.close()


if __name__ == "__main__":
    asyncio.run(main())
