# Zero Trust Elastic Demo

A self-contained demo that illustrates how the Elastic Stack fits into a
Zero Trust security architecture. It includes synthetic data generators for
every Zero Trust pillar and importable Kibana dashboards.

## Prerequisites

| Requirement | Version |
|---|---|
| Python | 3.12+ |
| Elasticsearch | 8.12+ |
| Kibana | 8.12+ (same version as ES) |

An active Elasticsearch cluster is required to run the generators and view the
dashboards. A free [Elastic Cloud trial](https://cloud.elastic.co) works fine.

## Project Structure

```
zero-trust-demo/
├── README.md
├── requirements.txt
├── setup_indices.py          # Creates indices, ILM policy, and templates
├── generate_all.py           # Orchestrator — runs all generators
├── generators/
│   ├── generate_identity.py    # Pillar 1: Identity & Access
│   ├── generate_device.py      # Pillar 2: Device posture
│   ├── generate_network.py     # Pillar 3: Network flows & micro-segmentation
│   ├── generate_application.py # Pillar 4: Application access & API
│   ├── generate_data.py        # Pillar 5: Data / DLP
│   ├── generate_workload.py    # Pillar 6: Container & cloud workloads
│   └── generate_analytics.py  # Pillar 7: Policy engine & risk scores
└── dashboards/
    ├── create_ndjson.py        # Regenerates the NDJSON if needed
    └── zero_trust_dashboards.ndjson  # Import this into Kibana
```

## Setup

### 1. Create and activate a virtual environment

```bash
python3 -m venv .venv
source .venv/bin/activate        # macOS / Linux
# .venv\Scripts\activate         # Windows
```

### 2. Install dependencies

```bash
pip install -r requirements.txt
```

### 3. Export credentials

```bash
export ES_URL="https://your-cluster.es.io:443"
export ES_API_KEY="your-api-key-here"
```

Or pass `--es-url` / `--api-key` directly on the command line.

> **Self-signed TLS?** Add `--no-verify-ssl` to any command below.

---

## Running the Demo

### Step 1 — Create indices

```bash
python setup_indices.py
```

Creates one index per pillar, an ILM policy (`zt-demo-policy`), and index
templates so generators can write without mapping conflicts.

To wipe everything and start fresh:

```bash
python setup_indices.py --reset
```

### Step 2 — Generate data

Run all seven pillar generators at once:

```bash
python generate_all.py --num-records 1000
```

Run them concurrently for faster ingestion:

```bash
python generate_all.py --num-records 1000 --parallel
```

Or run a single pillar generator:

```bash
python generators/generate_identity.py --num-records 500
```

Every generator accepts the same flags:

| Flag | Default | Description |
|---|---|---|
| `--es-url` | `$ES_URL` | Elasticsearch URL |
| `--api-key` | `$ES_API_KEY` | API key |
| `--num-records` | `1000` | Events to generate |
| `--index-prefix` | `zt-demo` | Index name prefix |
| `--no-verify-ssl` | off | Skip TLS verification |

### Step 3 — Import Kibana dashboards

1. In Kibana, go to **Stack Management → Saved Objects**
2. Click **Import**
3. Upload `dashboards/zero_trust_dashboards.ndjson`
4. Accept the defaults and click **Import**

You'll get:
- **8 dashboards** — one per pillar plus an Executive Summary
- **55 saved objects** total (data views, Lens visualizations, Maps layers, dashboards)

> **Maps heatmap panels** require the Elastic Maps Service to be reachable from
> your Kibana instance. If the map tiles don't load, check your network settings
> or use a self-managed EMS.

### Step 4 — Explore

Open any dashboard and set the time filter to **Last 30 days** to see the
full synthetic dataset. Anomalous events (~15% of records) are tagged with
`tags: anomaly` so you can filter with:

```
tags: anomaly
```

---

## Zero Trust Pillars Covered

| Pillar | Index | Key Fields |
|---|---|---|
| Identity & Access | `zt-demo-identity` | `user.name`, `event.outcome`, `mfa.method`, `source.geo.location`, `risk_score` |
| Device | `zt-demo-device` | `device.compliance_status`, `device.posture_score`, `vulnerability.count`, `host.os.name` |
| Network | `zt-demo-network` | `network.direction`, `event.action`, `rule.name`, `dns.question.name`, `source.geo.location` |
| Application | `zt-demo-application` | `service.name`, `http.response.status_code`, `url.path`, `oauth.scope`, `session.concurrent` |
| Data / DLP | `zt-demo-data` | `data_classification.level`, `dlp.rule_name`, `dlp.action`, `file.path`, `file.size` |
| Workload | `zt-demo-workload` | `container.name`, `container.image.name`, `orchestrator.namespace`, `cloud.provider`, `process.name` |
| Analytics | `zt-demo-analytics` | `risk_score`, `trust_score`, `policy.name`, `policy.result`, `alert.severity` |

All fields follow [Elastic Common Schema (ECS)](https://www.elastic.co/guide/en/ecs/current/index.html).

---

## Anomalous / Threat Patterns Simulated

Each generator injects realistic threat patterns at ~15% of records:

- **Identity** — logins from known threat-actor countries, credential stuffing, MFA bypass attempts, privilege escalations
- **Device** — non-compliant endpoints, critical missing patches, unencrypted/unmanaged devices, high vulnerability counts
- **Network** — port scans, C2 beacon traffic, lateral movement (east-west), DNS exfiltration via DGA-like domains
- **Application** — high-rate API abuse, admin scope OAuth grants, concurrent sessions from different IPs, hits on sensitive endpoints
- **Data** — bulk downloads of restricted files, exfiltration-attempt events to external cloud storage, DLP block/quarantine actions
- **Workload** — container escapes (nsenter), reverse shells (nc), privilege escalation inside pods, suspicious process execution
- **Analytics** — sudden risk score spikes, trust score drops, repeated policy denials, critical-severity alerts

---

## Regenerating Dashboards

If you change the index prefix or want to tweak visualizations:

```bash
python dashboards/create_ndjson.py
```

Then re-import the updated `zero_trust_dashboards.ndjson` into Kibana
(check **Overwrite** when prompted).

---

## Quick Validation

```bash
# 1. Set up indices
python setup_indices.py --es-url "$ES_URL" --api-key "$ES_API_KEY"

# 2. Generate data (500 records per pillar = 3,500 total)
python generate_all.py --es-url "$ES_URL" --api-key "$ES_API_KEY" --num-records 500

# 3. Import dashboards via Kibana UI
#    Stack Management → Saved Objects → Import → dashboards/zero_trust_dashboards.ndjson
#    Set time filter to "Last 30 days" — all panels should render with data.
```
