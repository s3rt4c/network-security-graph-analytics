"""
Phase 5D.2 Live Neo4j Query Performance & Index Validation Integration Tests.

Strictly opt-in via RUN_NEO4J_INTEGRATION=1 with loopback NEO4J_TEST_* credentials.
Pass 1 executes real EXPLAIN/PROFILE comparisons across baseline vs candidate index
sets on disposable Neo4j 5.26.29 and emits the exact measured report to CI logs.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import sys

import pytest
from neo4j import GraphDatabase
from neo4j.exceptions import AuthError, ServiceUnavailable

_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from scripts.profile_neo4j_queries import (
    format_comparison_table,
    run_performance_profile,
    validate_disposable_neo4j_uri,
)

pytestmark = pytest.mark.integration


@pytest.fixture(scope="module")
def perf_live_driver():
    """Connect to disposable loopback Neo4j only when RUN_NEO4J_INTEGRATION=1."""
    if os.environ.get("RUN_NEO4J_INTEGRATION") != "1":
        pytest.skip("Live Neo4j integration tests disabled (set RUN_NEO4J_INTEGRATION=1 to enable)")

    test_uri = os.environ.get("NEO4J_TEST_URI")
    test_user = os.environ.get("NEO4J_TEST_USERNAME")
    test_pass = os.environ.get("NEO4J_TEST_PASSWORD")

    if not test_uri or not test_user or not test_pass:
        pytest.skip(
            "RUN_NEO4J_INTEGRATION=1 is set but NEO4J_TEST_* environment variables are incomplete"
        )

    validated_uri = validate_disposable_neo4j_uri(test_uri)

    driver = None
    try:
        driver = GraphDatabase.driver(validated_uri, auth=(test_user, test_pass))
        driver.verify_connectivity()
    except (ServiceUnavailable, AuthError, Exception) as exc:
        if driver is not None:
            driver.close()
        pytest.fail(f"Failed to connect to test Neo4j instance at {validated_uri}: {exc}")

    yield driver

    if driver is not None:
        driver.close()


def test_phase5d2_live_profile_baseline_vs_candidates(perf_live_driver):
    """Run Pass 1 real EXPLAIN/PROFILE benchmark on Neo4j 5.26.29 and verify NULL visibility."""
    report = run_performance_profile(
        perf_live_driver,
        alerts_per_domain=1000,
        flows_per_domain=1000,
        write_bench_per_domain=200,
        variants=("baseline", "candidate_single_ip", "candidate_composite_ip"),
        restore_baseline_indexes=True,
    )

    table = format_comparison_table(report)
    compact_json = json.dumps(report, sort_keys=True, separators=(",", ":"))
    sys.__stdout__.write("\n=== PHASE_5D2_PROFILE_TABLE_BEGIN ===\n")
    sys.__stdout__.write(table + "\n")
    sys.__stdout__.write("=== PHASE_5D2_PROFILE_TABLE_END ===\n")
    sys.__stdout__.write("=== PHASE_5D2_PROFILE_JSON_BEGIN ===\n")
    sys.__stdout__.write(compact_json + "\n")
    sys.__stdout__.write("=== PHASE_5D2_PROFILE_JSON_END ===\n")
    sys.__stdout__.flush()

    assert report["dataset"]["total_alerts"] == 3000
    assert report["dataset"]["total_flows"] == 3000

    for variant_name, variant_data in report["variants"].items():
        null_vis = variant_data["null_timestamp_visibility"]
        assert null_vis["alert_total"] == null_vis["alert_expected_total"], variant_name
        assert null_vis["alert_tail_null_count"] == null_vis["alert_expected_null_count"], variant_name
        assert null_vis["alert_nulls_last_ok"] is True, variant_name
        assert null_vis["flow_total"] == null_vis["flow_expected_total"], variant_name
        assert null_vis["flow_tail_null_count"] == null_vis["flow_expected_null_count"], variant_name
        assert null_vis["flow_nulls_last_ok"] is True, variant_name

        # Verify all indexes reached ONLINE
        for idx in variant_data["indexes"]:
            assert idx["state"] == "ONLINE", f"{variant_name}: {idx}"
