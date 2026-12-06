"""
Phase 5D.2 Live Neo4j Query Performance & Index Validation Integration Tests.

Strictly opt-in via RUN_NEO4J_INTEGRATION=1 with loopback NEO4J_TEST_* credentials.
Verifies against disposable Neo4j 5.26.29:
1. Idempotent creation and ONLINE population of all accepted Phase 5D.2 indexes
   alongside preserved single-property routing_domain_id indexes.
2. Real EXPLAIN/PROFILE index selection (NodeIndexSeek / NodeIndexSeekByRange) and
   material db_hits reduction vs baseline across AlertEvent and FlowObservation queries.
3. 100% NULL-timestamp visibility (NULLS LAST) on domain-only queries even with
   composite (routing_domain_id, timestamp_epoch_ns) / (routing_domain_id, start_epoch_ns)
   indexes ONLINE.
4. Dry-run verify_schema_read_only() zero-DDL execution and compatibility with
   pre-5D.2 databases containing only REQUIRED_CORRELATION_CONSTRAINTS/INDEXES.
"""

from __future__ import annotations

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
    PERF_DOMAIN_CORP,
    build_synthetic_dataset,
    cleanup_synthetic_dataset,
    drop_all_candidate_indexes,
    format_comparison_table,
    format_operator_details,
    ingest_synthetic_dataset,
    list_database_indexes,
    profile_single_query,
    run_performance_profile,
    validate_disposable_neo4j_uri,
    verify_null_timestamp_visibility,
)
from src.graph.read_repository import Neo4jReadRepository
from src.graph.schema import (
    PHASE_5D2_PERFORMANCE_INDEXES,
    REQUIRED_CORRELATION_INDEXES,
    ensure_schema,
    verify_schema_read_only,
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

    ensure_schema(driver)
    with driver.session() as session:
        session.run("CALL db.awaitIndexes(60)").consume()

    yield driver

    if driver is not None:
        driver.close()


def _query_by_name(report: dict, variant: str, name: str) -> dict:
    return next(q for q in report["variants"][variant]["queries"] if q["name"] == name)


def _has_index_seek(query_result: dict) -> bool:
    return any(
        "IndexSeek" in op["operator"]
        for op in query_result["profile_access_operators"]
    )


def _access_details_text(query_result: dict) -> str:
    return " ".join(
        f"{op['operator']} {op['details']}"
        for op in query_result["profile_access_operators"]
    )


def test_01_phase5d2_schema_indexes_idempotent_and_online(perf_live_driver):
    """ensure_schema() creates all 6 accepted Phase 5D.2 indexes idempotently and brings them ONLINE."""
    # Run twice to prove strict idempotency
    ensure_schema(perf_live_driver)
    ensure_schema(perf_live_driver)
    with perf_live_driver.session() as session:
        session.run("CALL db.awaitIndexes(60)").consume()

    indexes = {row["name"]: row for row in list_database_indexes(perf_live_driver)}

    expected_specs = {
        "alert_event_sid_index": (["AlertEvent"], ["sid"]),
        "alert_event_severity_index": (["AlertEvent"], ["severity"]),
        "alert_event_domain_timestamp_index": (
            ["AlertEvent"],
            ["routing_domain_id", "timestamp_epoch_ns"],
        ),
        "flow_observation_domain_start_epoch_ns_index": (
            ["FlowObservation"],
            ["routing_domain_id", "start_epoch_ns"],
        ),
        "flow_observation_src_ip_index": (["FlowObservation"], ["src_ip"]),
        "flow_observation_dst_ip_index": (["FlowObservation"], ["dst_ip"]),
        # Single-property domain indexes MUST remain intact for NULL-timestamp visibility
        "alert_event_routing_domain_index": (["AlertEvent"], ["routing_domain_id"]),
        "flow_observation_routing_domain_index": (["FlowObservation"], ["routing_domain_id"]),
    }

    assert set(PHASE_5D2_PERFORMANCE_INDEXES) == {
        "alert_event_sid_index",
        "alert_event_severity_index",
        "alert_event_domain_timestamp_index",
        "flow_observation_domain_start_epoch_ns_index",
        "flow_observation_src_ip_index",
        "flow_observation_dst_ip_index",
    }

    for name, (expected_labels, expected_props) in expected_specs.items():
        assert name in indexes, f"Missing expected index {name}"
        row = indexes[name]
        assert row["type"] == "RANGE", f"{name} unexpected type: {row}"
        assert row["labelsOrTypes"] == expected_labels, f"{name} labels mismatch: {row}"
        assert row["properties"] == expected_props, f"{name} properties mismatch: {row}"
        assert row["state"] == "ONLINE", f"{name} not ONLINE: {row}"
        assert float(row["populationPercent"]) == 100.0, f"{name} not 100% populated: {row}"


def test_02_phase5d2_explain_profile_index_usage_and_db_hit_reduction(perf_live_driver, capsys):
    """Real Neo4j 5.26.29 EXPLAIN/PROFILE confirms index seeks and db_hits reductions vs baseline."""
    report = run_performance_profile(
        perf_live_driver,
        alerts_per_domain=1000,
        flows_per_domain=1000,
        write_bench_per_domain=200,
        variants=("baseline", "accepted_phase5d2"),
        restore_baseline_indexes=False,
    )

    table = format_comparison_table(report)
    details_base = format_operator_details(report, "baseline")
    details_final = format_operator_details(report, "accepted_phase5d2")
    with capsys.disabled():
        print("\n=== PHASE_5D2_FINAL_PROFILE_TABLE_BEGIN ===")
        print(table)
        print("=== PHASE_5D2_FINAL_PROFILE_TABLE_END ===")
        print(details_base)
        print(details_final, flush=True)

    # 0. Baseline sanity guards on unchanged control queries (detects stale index stats)
    inv_base = _query_by_name(report, "baseline", "inv_graph_alert_lookup")
    assert any(
        "NodeUniqueIndexSeek" in op["operator"]
        for op in inv_base["profile_access_operators"]
    ), f"baseline inv_graph_alert_lookup expected NodeUniqueIndexSeek: {inv_base}"
    assert inv_base["db_hits"] <= 50, (
        f"baseline inv_graph_alert_lookup db_hits unexpectedly high (stale stats?): {inv_base}"
    )

    path_a_base = _query_by_name(report, "baseline", "corr_path_a_by_cid")
    assert "(community_id)" in _access_details_text(path_a_base), (
        f"baseline corr_path_a_by_cid expected community_id index seek: {path_a_base}"
    )

    for control_q in ("ae_triage_domain_only_page", "fo_triage_domain_only_page"):
        b_ctrl = _query_by_name(report, "baseline", control_q)
        a_ctrl = _query_by_name(report, "accepted_phase5d2", control_q)
        assert b_ctrl["db_hits"] == a_ctrl["db_hits"], (
            f"Control query {control_q} diverged between baseline ({b_ctrl['db_hits']}) "
            f"and accepted_phase5d2 ({a_ctrl['db_hits']}); stale baseline index stats?"
        )

    # 1. AlertEvent SID filter (baseline label scan -> accepted NodeIndexSeek on ae.sid)
    for q_name, min_reduction in (
        ("ae_triage_sid_rare_count", 0.90),
        ("ae_triage_sid_rare_page", 0.85),
        ("ae_triage_domain_sid_rare_page", 0.80),
    ):
        b = _query_by_name(report, "baseline", q_name)
        a = _query_by_name(report, "accepted_phase5d2", q_name)
        assert _has_index_seek(a), f"{q_name} did not use index seek: {a}"
        assert "(sid)" in _access_details_text(a), f"{q_name} expected sid index: {a}"
        reduction = (b["db_hits"] - a["db_hits"]) / b["db_hits"]
        assert reduction >= min_reduction, (
            f"{q_name} reduction {reduction:.2%} < {min_reduction:.0%} "
            f"(baseline={b['db_hits']}, accepted={a['db_hits']})"
        )

    # 2. AlertEvent severity filter (baseline label scan -> accepted NodeIndexSeek on ae.severity)
    for q_name, min_reduction in (
        ("ae_triage_sev_rare_count", 0.90),
        ("ae_triage_sev_rare_page", 0.80),
        ("ae_triage_sev_common_count", 0.40),
        ("ae_triage_sev_common_page", 0.25),
    ):
        b = _query_by_name(report, "baseline", q_name)
        a = _query_by_name(report, "accepted_phase5d2", q_name)
        assert _has_index_seek(a), f"{q_name} did not use index seek: {a}"
        assert "(severity)" in _access_details_text(a), f"{q_name} expected severity index: {a}"
        reduction = (b["db_hits"] - a["db_hits"]) / b["db_hits"]
        assert reduction >= min_reduction, (
            f"{q_name} reduction {reduction:.2%} < {min_reduction:.0%} "
            f"(baseline={b['db_hits']}, accepted={a['db_hits']})"
        )

    # When routing_domain_id (3 values) and severity (3 values) tie at 1/3 uniform selectivity,
    # Neo4j may pick either index; assert it always uses an index seek (never a label scan).
    dom_sev = _query_by_name(report, "accepted_phase5d2", "ae_triage_domain_sev_rare_page")
    assert _has_index_seek(dom_sev), f"ae_triage_domain_sev_rare_page did not use index seek: {dom_sev}"

    # 3. AlertEvent composite (routing_domain_id, timestamp_epoch_ns)
    for q_name, min_reduction in (
        ("ae_triage_domain_time_10pct_count", 0.60),
        ("ae_triage_domain_time_10pct_page", 0.35),
        ("ae_triage_domain_time_50pct_deep_page", 0.45),
    ):
        b = _query_by_name(report, "baseline", q_name)
        a = _query_by_name(report, "accepted_phase5d2", q_name)
        assert _has_index_seek(a), f"{q_name} did not use index seek: {a}"
        assert "routing_domain_id, timestamp_epoch_ns" in _access_details_text(a), (
            f"{q_name} expected composite domain+timestamp index: {a}"
        )
        reduction = (b["db_hits"] - a["db_hits"]) / b["db_hits"]
        assert reduction >= min_reduction, (
            f"{q_name} reduction {reduction:.2%} < {min_reduction:.0%} "
            f"(baseline={b['db_hits']}, accepted={a['db_hits']})"
        )

    # 4. FlowObservation composite (routing_domain_id, start_epoch_ns)
    for q_name, min_reduction in (
        ("fo_triage_domain_time_10pct_count", 0.65),
        ("fo_triage_domain_time_10pct_page", 0.45),
        ("fo_triage_domain_time_50pct_deep_page", 0.55),
    ):
        b = _query_by_name(report, "baseline", q_name)
        a = _query_by_name(report, "accepted_phase5d2", q_name)
        assert _has_index_seek(a), f"{q_name} did not use index seek: {a}"
        assert "routing_domain_id, start_epoch_ns" in _access_details_text(a), (
            f"{q_name} expected composite domain+start_epoch_ns index: {a}"
        )
        reduction = (b["db_hits"] - a["db_hits"]) / b["db_hits"]
        assert reduction >= min_reduction, (
            f"{q_name} reduction {reduction:.2%} < {min_reduction:.0%} "
            f"(baseline={b['db_hits']}, accepted={a['db_hits']})"
        )

    # 5. FlowObservation src_ip / dst_ip indexes (domain pivot AND unscoped IP filter)
    for q_name, min_reduction in (
        ("fo_pivot_domain_src_dst_rare_count", 0.85),
        ("fo_pivot_domain_src_dst_rare_page", 0.80),
        ("fo_pivot_domain_src_common_page", 0.80),
        ("fo_pivot_domain_dst_common_page", 0.80),
        ("fo_filter_src_ip_only_page", 0.85),
        ("fo_filter_dst_ip_only_page", 0.85),
    ):
        b = _query_by_name(report, "baseline", q_name)
        a = _query_by_name(report, "accepted_phase5d2", q_name)
        assert _has_index_seek(a), f"{q_name} did not use index seek: {a}"
        reduction = (b["db_hits"] - a["db_hits"]) / b["db_hits"]
        assert reduction >= min_reduction, (
            f"{q_name} reduction {reduction:.2%} < {min_reduction:.0%} "
            f"(baseline={b['db_hits']}, accepted={a['db_hits']})"
        )

    # 6. NULL-timestamp visibility intact in both variants
    for v_name in ("baseline", "accepted_phase5d2"):
        nv = report["variants"][v_name]["null_timestamp_visibility"]
        assert nv["alert_total"] == nv["alert_expected_total"]
        assert nv["alert_tail_null_count"] == nv["alert_expected_null_count"]
        assert nv["alert_nulls_last_ok"] is True
        assert nv["flow_total"] == nv["flow_expected_total"]
        assert nv["flow_tail_null_count"] == nv["flow_expected_null_count"]
        assert nv["flow_nulls_last_ok"] is True


def test_03_phase5d2_null_timestamp_visibility_and_bounded_exclusion(perf_live_driver):
    """Composite temporal RANGE indexes never hide NULL-timestamp records on domain-only reads."""
    ensure_schema(perf_live_driver)
    with perf_live_driver.session() as session:
        session.run("CALL db.awaitIndexes(60)").consume()

    bundle = build_synthetic_dataset(
        alerts_per_domain=150,
        flows_per_domain=150,
        domains=(PERF_DOMAIN_CORP,),
        tag="nullvis",
    )
    try:
        ingest_synthetic_dataset(perf_live_driver, bundle, batch_size=150)

        # Domain-only queries MUST include all 150 records (including 3 NULL-timestamp rows LAST)
        vis = verify_null_timestamp_visibility(perf_live_driver, bundle)
        assert vis["alert_total"] == 150
        assert vis["alert_tail_null_count"] == bundle.per_domain_null_alert_count == 3
        assert vis["alert_nulls_last_ok"] is True
        assert vis["flow_total"] == 150
        assert vis["flow_tail_null_count"] == bundle.per_domain_null_flow_count == 3
        assert vis["flow_nulls_last_ok"] is True

        # Domain-only EXPLAIN must use single-property routing_domain_id index (not composite)
        ae_plan = profile_single_query(
            perf_live_driver,
            "MATCH (ae:AlertEvent) WHERE ae.source_type = 'suricata' AND ae.routing_domain_id = $d RETURN count(ae) AS total",
            {"d": PERF_DOMAIN_CORP},
        )
        assert ae_plan["count_total"] == 150
        assert "(routing_domain_id)" in _access_details_text(ae_plan)

        fo_plan = profile_single_query(
            perf_live_driver,
            "MATCH (fo:FlowObservation) WHERE fo.source_type = 'zeek' AND fo.routing_domain_id = $d RETURN count(fo) AS total",
            {"d": PERF_DOMAIN_CORP},
        )
        assert fo_plan["count_total"] == 150
        assert "(routing_domain_id)" in _access_details_text(fo_plan)

        # Time-bounded queries MUST exclude NULL-timestamp records
        read_repo = Neo4jReadRepository(perf_live_driver)
        _, ae_bounded_total = read_repo.list_alert_events_for_triage(
            routing_domain_id=PERF_DOMAIN_CORP,
            start_epoch_ns=0,
            limit=50,
            offset=0,
        )
        assert ae_bounded_total == 150 - bundle.per_domain_null_alert_count

        _, fo_bounded_total = read_repo.list_flow_observations(
            routing_domain_id=PERF_DOMAIN_CORP,
            start_epoch_ns_min=0,
            limit=50,
            offset=0,
            triage_compact=True,
        )
        assert fo_bounded_total == 150 - bundle.per_domain_null_flow_count
    finally:
        cleanup_synthetic_dataset(perf_live_driver, bundle)


def test_04_phase5d2_verify_schema_read_only_historical_compatibility_and_zero_ddl(perf_live_driver):
    """verify_schema_read_only() passes on pre-5D.2 schemas without Phase 5D.2 indexes and runs zero DDL."""
    try:
        # Simulate pre-5D.2 historical database by dropping ONLY the 6 Phase 5D.2 indexes
        drop_all_candidate_indexes(perf_live_driver)

        before_names = {row["name"] for row in list_database_indexes(perf_live_driver)}
        for perf_idx in PHASE_5D2_PERFORMANCE_INDEXES:
            assert perf_idx not in before_names
        for req_idx in REQUIRED_CORRELATION_INDEXES:
            assert req_idx in before_names

        # Must succeed strictly read-only (no SchemaNotReadyError, no DDL side effects)
        verify_schema_read_only(perf_live_driver)

        after_names = {row["name"] for row in list_database_indexes(perf_live_driver)}
        assert after_names == before_names
        for perf_idx in PHASE_5D2_PERFORMANCE_INDEXES:
            assert perf_idx not in after_names
    finally:
        # Restore full canonical Phase 5D.2 schema for any subsequent integration tests
        ensure_schema(perf_live_driver)
        with perf_live_driver.session() as session:
            session.run("CALL db.awaitIndexes(60)").consume()
