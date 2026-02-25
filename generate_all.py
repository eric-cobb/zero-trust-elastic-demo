#!/usr/bin/env python3
"""Zero Trust Demo — Orchestrator.

Runs all seven pillar generators in sequence (or in parallel with --parallel).
"""

from __future__ import annotations

import argparse
import asyncio
import os
import sys
import time

from elasticsearch import AsyncElasticsearch

# Import each generator's generate() function
sys.path.insert(0, os.path.dirname(__file__))
from generators.generate_identity import generate as gen_identity
from generators.generate_device import generate as gen_device
from generators.generate_network import generate as gen_network
from generators.generate_application import generate as gen_application
from generators.generate_data import generate as gen_data
from generators.generate_workload import generate as gen_workload
from generators.generate_analytics import generate as gen_analytics

PILLAR_GENERATORS = [
    ("identity", gen_identity),
    ("device", gen_device),
    ("network", gen_network),
    ("application", gen_application),
    ("data", gen_data),
    ("workload", gen_workload),
    ("analytics", gen_analytics),
]


async def run_all(
    es: AsyncElasticsearch,
    index_prefix: str,
    num_records: int,
    parallel: bool,
) -> None:
    if parallel:
        print(f"Running all generators in parallel ({num_records:,} records each) …\n")
        tasks = [
            gen(es, f"{index_prefix}-{pillar}", num_records)
            for pillar, gen in PILLAR_GENERATORS
        ]
        await asyncio.gather(*tasks)
    else:
        print(f"Running generators sequentially ({num_records:,} records each) …\n")
        for pillar, gen in PILLAR_GENERATORS:
            print(f"[{pillar.upper()}]")
            await gen(es, f"{index_prefix}-{pillar}", num_records)
            print()


async def main() -> None:
    parser = argparse.ArgumentParser(
        description="Run all Zero Trust demo data generators"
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
        "--num-records",
        type=int,
        default=1000,
        help="Number of records per pillar (default: 1000)",
    )
    parser.add_argument(
        "--index-prefix",
        default="zt-demo",
        help="Index name prefix (default: zt-demo)",
    )
    parser.add_argument(
        "--parallel",
        action="store_true",
        help="Run all generators concurrently instead of sequentially",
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
        print(f"Index prefix : {args.index_prefix}")
        print(f"Records/pillar: {args.num_records:,}")
        print(f"Total records : {args.num_records * len(PILLAR_GENERATORS):,}")
        print()

        t0 = time.monotonic()
        await run_all(es, args.index_prefix, args.num_records, args.parallel)
        elapsed = time.monotonic() - t0

        total = args.num_records * len(PILLAR_GENERATORS)
        print(f"✓ Done — {total:,} records across {len(PILLAR_GENERATORS)} pillars "
              f"in {elapsed:.1f}s ({total / elapsed:,.0f} docs/sec)")
    finally:
        await es.close()


if __name__ == "__main__":
    asyncio.run(main())
