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

from scripts.benchmark_neo4j_v2 import (
    build_benchmark_dataset,
    cleanup_benchmark_dataset,
    generate_execution_id as generate_benchmark_execution_id,
    ingest_benchmark_dataset,
)
from scripts.profile_neo4j_queries import (
    PERF_DOMAIN_CORP,
    assert_database_has_no_non_synthetic_nodes,
    build_synthetic_dataset,
    cleanup_synthetic_dataset,
    drop_all_candidate_indexes,
    format_comparison_table,
    format_operator_details,
    generate_profiler_execution_id,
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
        # Remove any orphaned zero-relationship 'default' RoutingDomain left by
        # preceding V1 migration integration tests in the shared CI service container.
        session.run(
            "MATCH (rd:RoutingDomain {domain_id: 'default'}) WHERE NOT (rd)--() DELETE rd"
        ).consume()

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

    # 6. NULL-timestamp visibility intact in both variants + provenance/cleanup reporting
    assert report["execution_id"].startswith("perf5d2-")
    assert report["database_identity"]["target_database"] == "neo4j"
    assert report["database_identity"]["db_id"]
    assert report["cleanup_residuals"]["total"] == 0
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

    exec_id = generate_profiler_execution_id()
    test_domain = f"{exec_id}-corp"
    bundle = build_synthetic_dataset(
        alerts_per_domain=150,
        flows_per_domain=150,
        domains=(test_domain,),
        tag="nullvis",
        execution_id=exec_id,
    )
    try:
        ingest_synthetic_dataset(
            perf_live_driver,
            bundle,
            batch_size=150,
            require_empty_db=True,
        )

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
            {"d": test_domain},
        )
        assert ae_plan["count_total"] == 150
        assert "(routing_domain_id)" in _access_details_text(ae_plan)

        fo_plan = profile_single_query(
            perf_live_driver,
            "MATCH (fo:FlowObservation) WHERE fo.source_type = 'zeek' AND fo.routing_domain_id = $d RETURN count(fo) AS total",
            {"d": test_domain},
        )
        assert fo_plan["count_total"] == 150
        assert "(routing_domain_id)" in _access_details_text(fo_plan)

        # Time-bounded queries MUST exclude NULL-timestamp records
        read_repo = Neo4jReadRepository(perf_live_driver)
        _, ae_bounded_total = read_repo.list_alert_events_for_triage(
            routing_domain_id=test_domain,
            start_epoch_ns=0,
            limit=50,
            offset=0,
        )
        assert ae_bounded_total == 150 - bundle.per_domain_null_alert_count

        _, fo_bounded_total = read_repo.list_flow_observations(
            routing_domain_id=test_domain,
            start_epoch_ns_min=0,
            limit=50,
            offset=0,
            triage_compact=True,
        )
        assert fo_bounded_total == 150 - bundle.per_domain_null_flow_count
    finally:
        residuals = cleanup_synthetic_dataset(perf_live_driver, bundle)
        assert residuals["total"] == 0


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


def test_05_phase60h_fail_closed_ownership_guard_reproduces_3vl_null_bug_and_rejects_all_sentinels(
    perf_live_driver,
):
    """Live Neo4j 5.26.29 reproduction of the Phase 6.0-A 3VL NULL bug and verification of fail-closed guard."""
    exec_id = generate_profiler_execution_id()

    # Exact historical buggy 3VL predicate from pre-6.0-H profile_neo4j_queries.py
    legacy_buggy_3vl_query = """
    MATCH (n)
    WHERE NOT (
        (n:RoutingDomain AND n.domain_id STARTS WITH 'perf5d2-')
        OR (n:IPAddress AND n.routing_domain_id STARTS WITH 'perf5d2-')
        OR (n:AlertDefinition AND n.ruleset_namespace = 'perf5d2-rules')
        OR (n:AlertEvent AND n.routing_domain_id STARTS WITH 'perf5d2-')
        OR (n:FlowObservation AND n.routing_domain_id STARTS WITH 'perf5d2-')
    )
    RETURN count(n) AS non_synthetic_count
    """

    # 1. Confirm clean DB starts with 0 nodes
    assert_database_has_no_non_synthetic_nodes(perf_live_driver, allowed_execution_id=None)
    assert_database_has_no_non_synthetic_nodes(perf_live_driver, allowed_execution_id=exec_id)

    # 2. Explicitly demonstrate the OLD 3VL predicate bug on a NULL-property :IPAddress node
    with perf_live_driver.session() as session:
        session.run(
            "CREATE (ip:IPAddress {address: '198.51.100.10', scoped_id: $sid, sentinel_tag: 'p60h_null_ip'})",
            sid=f"{exec_id}-corp#198.51.100.10",
        ).consume()
    try:
        with perf_live_driver.session() as session:
            legacy_count = int(session.run(legacy_buggy_3vl_query).single()["non_synthetic_count"])
        # The OLD 3VL predicate evaluated `NOT (NULL)` -> `NULL`, silently returning 0!
        assert legacy_count == 0, f"Expected legacy 3VL predicate to miscount NULL-property IP as 0, got {legacy_count}"

        # The NEW fail-closed guard detects and rejects it under BOTH None and active execution_id!
        with pytest.raises(RuntimeError, match="non-owned"):
            assert_database_has_no_non_synthetic_nodes(perf_live_driver, allowed_execution_id=None)
        with pytest.raises(RuntimeError, match="non-owned"):
            assert_database_has_no_non_synthetic_nodes(perf_live_driver, allowed_execution_id=exec_id)
    finally:
        with perf_live_driver.session() as session:
            session.run("MATCH (n {sentinel_tag: 'p60h_null_ip'}) DETACH DELETE n").consume()

    # 3. Exhaustive matrix of non-owned sentinel cases — EVERY SINGLE ONE must raise RuntimeError!
    sentinel_cases = [
        (
            "routing_domain_missing_domain_id",
            "CREATE (:RoutingDomain {sentinel_tag: $tag})",
            {},
        ),
        (
            "alert_definition_missing_ruleset_namespace",
            "CREATE (:AlertDefinition {definition_id: 'suricata:missing:1:999', sentinel_tag: $tag})",
            {},
        ),
        (
            "legacy_v1_ip_without_scoped_id_or_domain",
            "CREATE (:IPAddress {address: '198.51.100.11', sentinel_tag: $tag})",
            {},
        ),
        (
            "legacy_v1_ip_with_domain_but_missing_scoped_id",
            "CREATE (:IPAddress {address: '198.51.100.12', routing_domain_id: $dom, sentinel_tag: $tag})",
            {"dom": f"{exec_id}-corp"},
        ),
        (
            "alert_fact_node",
            "CREATE (:AlertFact {fact_key: 'p60h-fact-1', sid: 9991001, sentinel_tag: $tag})",
            {},
        ),
        (
            "layer2_identifier_node",
            "CREATE (:Layer2Identifier {identifier: '02:00:00:60:00:01', sentinel_tag: $tag})",
            {},
        ),
        (
            "unexpected_operator_asset_label",
            "CREATE (:OperatorAsset {asset_id: 'asset-001', routing_domain_id: $dom, sentinel_tag: $tag})",
            {"dom": f"{exec_id}-corp"},
        ),
        (
            "multi_label_ip_operator_host_even_with_valid_props",
            "CREATE (:IPAddress:OperatorHost {address: '198.51.100.13', scoped_id: $sid, routing_domain_id: $dom, sentinel_tag: $tag})",
            {"sid": f"{exec_id}-corp#198.51.100.13", "dom": f"{exec_id}-corp"},
        ),
        (
            "malformed_non_string_int_routing_domain_id",
            "CREATE (:AlertEvent {event_id: 'p60h-ae-int-dom', routing_domain_id: 12345, sentinel_tag: $tag})",
            {},
        ),
        (
            "malformed_non_string_list_routing_domain_id",
            "CREATE (:FlowObservation {observation_id: 'p60h-fo-list-dom', routing_domain_id: [$dom], sentinel_tag: $tag})",
            {"dom": f"{exec_id}-corp"},
        ),
        (
            "foreign_perf5d2_execution_id_node",
            "CREATE (:AlertEvent {event_id: 'p60h-ae-foreign-perf', routing_domain_id: 'perf5d2-foreign000001-corp', sentinel_tag: $tag})",
            {},
        ),
        (
            "foreign_bench5d4_execution_id_node",
            "CREATE (:FlowObservation {observation_id: 'p60h-fo-foreign-bench', routing_domain_id: 'bench5d4-foreign000001-corp', sentinel_tag: $tag})",
            {},
        ),
    ]

    for case_name, create_cypher, extra_params in sentinel_cases:
        tag = f"p60h_case_{case_name}"
        with perf_live_driver.session() as session:
            session.run(create_cypher, tag=tag, **extra_params).consume()
        try:
            with pytest.raises(RuntimeError, match="non-owned"):
                assert_database_has_no_non_synthetic_nodes(
                    perf_live_driver,
                    allowed_execution_id=None,
                )
            with pytest.raises(RuntimeError, match="non-owned"):
                assert_database_has_no_non_synthetic_nodes(
                    perf_live_driver,
                    allowed_execution_id=exec_id,
                )
        finally:
            with perf_live_driver.session() as session:
                session.run("MATCH (n {sentinel_tag: $tag}) DETACH DELETE n", tag=tag).consume()

    # 4. Positive mid-run check vs strict pre-ingest check:
    # A valid current-run node passes allowed_execution_id=exec_id, but fails allowed_execution_id=None.
    with perf_live_driver.session() as session:
        session.run(
            "CREATE (:RoutingDomain {domain_id: $dom, sentinel_tag: 'p60h_valid_rd'})",
            dom=f"{exec_id}-corp",
        ).consume()
    try:
        assert_database_has_no_non_synthetic_nodes(perf_live_driver, allowed_execution_id=exec_id)
        with pytest.raises(RuntimeError, match="non-owned"):
            assert_database_has_no_non_synthetic_nodes(perf_live_driver, allowed_execution_id=None)
    finally:
        with perf_live_driver.session() as session:
            session.run("MATCH (n {sentinel_tag: 'p60h_valid_rd'}) DETACH DELETE n").consume()


def test_06_phase60h_execution_scoped_cleanup_preserves_all_sentinels_and_custom_links(
    perf_live_driver,
):
    """Live Neo4j 5.26.29 verification that profiler & benchmark cleanup preserve 100% of sentinels & custom links."""
    # ------------------------------------------------------------------
    # Part A: scripts/profile_neo4j_queries.py cleanup_synthetic_dataset
    # ------------------------------------------------------------------
    perf_exec_id = generate_profiler_execution_id()
    perf_domain = f"{perf_exec_id}-corp"
    perf_bundle = build_synthetic_dataset(
        alerts_per_domain=2,
        flows_per_domain=2,
        domains=(perf_domain,),
        tag="sentinel",
        execution_id=perf_exec_id,
    )
    protected_alert_id = perf_bundle.alert_ids[0]
    protected_ip_id = perf_bundle.scoped_ids[0]

    try:
        ingest_synthetic_dataset(
            perf_live_driver,
            perf_bundle,
            batch_size=50,
            require_empty_db=True,
        )

        # Seed V1 sentinels, foreign-run V2 sentinels, and :SentinelAsset + :CUSTOM_LINK attached to current-run nodes
        with perf_live_driver.session() as session:
            session.run(
                """
                CREATE (v1a:IPAddress {address: '198.51.100.201', scoped_id: 'v1-sentinel#198.51.100.201', routing_domain_id: 'v1-sentinel', sentinel_group: 'p60h_perf'}),
                       (v1b:IPAddress {address: '198.51.100.202', scoped_id: 'v1-sentinel#198.51.100.202', routing_domain_id: 'v1-sentinel', sentinel_group: 'p60h_perf'}),
                       (l2:Layer2Identifier {identifier: '02:00:00:60:aa:01', sentinel_group: 'p60h_perf'}),
                       (af:AlertFact {fact_key: 'p60h-perf-fact', sid: 9992001, sentinel_group: 'p60h_perf'})
                CREATE (v1a)-[:COMMUNICATED_TO {flow_key: 'p60h-perf-v1-fk', protocol: 'TCP'}]->(v1b)
                CREATE (v1a)-[:OBSERVED_WITH]->(l2)
                CREATE (v1a)-[:SOURCE_OF]->(af)
                CREATE (af)-[:TARGETS]->(v1b)

                CREATE (frd:RoutingDomain {domain_id: 'perf5d2-foreign000001-corp', sentinel_group: 'p60h_perf'}),
                       (fad:AlertDefinition {definition_id: 'suricata:perf5d2-foreign000001-rules:1:2100999', ruleset_namespace: 'perf5d2-foreign000001-rules', sentinel_group: 'p60h_perf'}),
                       (fae:AlertEvent {event_id: 'p60h-foreign-perf-ae', routing_domain_id: 'perf5d2-foreign000001-corp', source_type: 'suricata', sentinel_group: 'p60h_perf'}),
                       (ffo:FlowObservation {observation_id: 'p60h-foreign-perf-fo', routing_domain_id: 'perf5d2-foreign000001-corp', source_type: 'zeek', sentinel_group: 'p60h_perf'})
                CREATE (fae)-[:TRIGGERED_RULE]->(fad)
                CREATE (fae)-[:CORRELATED_WITH {routing_domain_id: 'perf5d2-foreign000001-corp'}]->(ffo)

                CREATE (sa:SentinelAsset {asset_id: 'p60h-perf-asset', sentinel_group: 'p60h_perf'})
                WITH sa
                MATCH (ae:AlertEvent {event_id: $protected_alert_id})
                MATCH (ip:IPAddress {scoped_id: $protected_ip_id})
                CREATE (ae)-[:CUSTOM_LINK {marker: 'keep_alert'}]->(sa)
                CREATE (ip)-[:CUSTOM_LINK {marker: 'keep_ip'}]->(sa)
                """,
                protected_alert_id=protected_alert_id,
                protected_ip_id=protected_ip_id,
            ).consume()

        # Run cleanup while :CUSTOM_LINK edges are attached
        residuals = cleanup_synthetic_dataset(perf_live_driver, perf_bundle)
        assert residuals["alert_events"] == 1
        assert residuals["flow_observations"] == 0
        assert residuals["ip_addresses"] == 1
        assert residuals["alert_definitions"] == 0
        assert residuals["routing_domains"] == 1
        assert residuals["total"] == 3

        # Verify 100% of sentinels AND both :CUSTOM_LINK relationships survived completely intact
        with perf_live_driver.session() as session:
            check = session.run(
                """
                RETURN
                    COUNT { MATCH (:IPAddress {scoped_id: 'v1-sentinel#198.51.100.201'})-[:COMMUNICATED_TO]->(:IPAddress {scoped_id: 'v1-sentinel#198.51.100.202'}) } AS v1_comm,
                    COUNT { MATCH (:IPAddress {scoped_id: 'v1-sentinel#198.51.100.201'})-[:SOURCE_OF]->(:AlertFact {fact_key: 'p60h-perf-fact'})-[:TARGETS]->(:IPAddress {scoped_id: 'v1-sentinel#198.51.100.202'}) } AS v1_fact,
                    COUNT { MATCH (:IPAddress {scoped_id: 'v1-sentinel#198.51.100.201'})-[:OBSERVED_WITH]->(:Layer2Identifier {identifier: '02:00:00:60:aa:01'}) } AS v1_l2,
                    COUNT { MATCH (:AlertEvent {event_id: 'p60h-foreign-perf-ae'})-[:CORRELATED_WITH]->(:FlowObservation {observation_id: 'p60h-foreign-perf-fo'}) } AS foreign_v2,
                    COUNT { MATCH (:RoutingDomain {domain_id: 'perf5d2-foreign000001-corp'}) } AS foreign_rd,
                    COUNT { MATCH (:AlertEvent {event_id: $protected_alert_id})-[:CUSTOM_LINK {marker: 'keep_alert'}]->(:SentinelAsset {asset_id: 'p60h-perf-asset'}) } AS custom_alert_link,
                    COUNT { MATCH (:IPAddress {scoped_id: $protected_ip_id})-[:CUSTOM_LINK {marker: 'keep_ip'}]->(:SentinelAsset {asset_id: 'p60h-perf-asset'}) } AS custom_ip_link
                """,
                protected_alert_id=protected_alert_id,
                protected_ip_id=protected_ip_id,
            ).single()
            assert check["v1_comm"] == 1
            assert check["v1_fact"] == 1
            assert check["v1_l2"] == 1
            assert check["foreign_v2"] == 1
            assert check["foreign_rd"] == 1
            assert check["custom_alert_link"] == 1
            assert check["custom_ip_link"] == 1

            # Remove only the two :CUSTOM_LINK edges and re-run cleanup -> 0 current-run residuals
            session.run(
                "MATCH ()-[r:CUSTOM_LINK]->(:SentinelAsset {asset_id: 'p60h-perf-asset'}) DELETE r"
            ).consume()

        residuals_after = cleanup_synthetic_dataset(perf_live_driver, perf_bundle)
        assert residuals_after["total"] == 0

        # Sentinels still 100% intact after full current-run cleanup
        with perf_live_driver.session() as session:
            after_sentinels = session.run(
                "MATCH (n {sentinel_group: 'p60h_perf'}) RETURN count(n) AS c"
            ).single()["c"]
            assert after_sentinels == 9  # 2 V1 IPs + L2 + AF + foreign RD/AD/AE/FO + SentinelAsset
    finally:
        with perf_live_driver.session() as session:
            session.run("MATCH (n {sentinel_group: 'p60h_perf'}) DETACH DELETE n").consume()
        cleanup_synthetic_dataset(perf_live_driver, perf_bundle)

    # ------------------------------------------------------------------
    # Part B: scripts/benchmark_neo4j_v2.py cleanup_benchmark_dataset
    # ------------------------------------------------------------------
    bench_exec_id = generate_benchmark_execution_id()
    bench_domain = f"{bench_exec_id}-corp"
    bench_bundle = build_benchmark_dataset(
        scenario_name="sentinel_bench",
        total_flows=4,
        total_alerts=4,
        domains=(bench_domain,),
        candidate_cap=10,
        correlation_sample_target=0,
        execution_id=bench_exec_id,
    )
    protected_flow_id = bench_bundle.flow_ids[0]
    protected_bench_ip_id = bench_bundle.scoped_ids[0]

    try:
        ingest_benchmark_dataset(perf_live_driver, bench_bundle, batch_size=50)

        # Persist 1 current-run CORRELATED_WITH edge (on unattached flow/alert) plus all sentinels
        with perf_live_driver.session() as session:
            session.run(
                """
                MATCH (ae:AlertEvent {event_id: $ae_id})
                MATCH (fo:FlowObservation {observation_id: $fo_id})
                MERGE (ae)-[:CORRELATED_WITH {routing_domain_id: $dom}]->(fo)
                """,
                ae_id=bench_bundle.alert_ids[1],
                fo_id=bench_bundle.flow_ids[1],
                dom=bench_domain,
            ).consume()
            session.run(
                """
                CREATE (v1a:IPAddress {address: '198.51.100.211', scoped_id: 'v1-bsent#198.51.100.211', routing_domain_id: 'v1-bsent', sentinel_group: 'p60h_bench'}),
                       (v1b:IPAddress {address: '198.51.100.212', scoped_id: 'v1-bsent#198.51.100.212', routing_domain_id: 'v1-bsent', sentinel_group: 'p60h_bench'}),
                       (l2:Layer2Identifier {identifier: '02:00:00:60:bb:01', sentinel_group: 'p60h_bench'}),
                       (af:AlertFact {fact_key: 'p60h-bench-fact', sid: 9992002, sentinel_group: 'p60h_bench'})
                CREATE (v1a)-[:COMMUNICATED_TO {flow_key: 'p60h-bench-v1-fk', protocol: 'TCP'}]->(v1b)
                CREATE (v1a)-[:OBSERVED_WITH]->(l2)
                CREATE (v1a)-[:SOURCE_OF]->(af)
                CREATE (af)-[:TARGETS]->(v1b)

                CREATE (frd:RoutingDomain {domain_id: 'bench5d4-foreign000001-corp', sentinel_group: 'p60h_bench'}),
                       (fae:AlertEvent {event_id: 'p60h-foreign-bench-ae', routing_domain_id: 'bench5d4-foreign000001-corp', source_type: 'suricata', sentinel_group: 'p60h_bench'}),
                       (ffo:FlowObservation {observation_id: 'p60h-foreign-bench-fo', routing_domain_id: 'bench5d4-foreign000001-corp', source_type: 'zeek', sentinel_group: 'p60h_bench'})
                CREATE (fae)-[:CORRELATED_WITH {routing_domain_id: 'bench5d4-foreign000001-corp'}]->(ffo)

                CREATE (sa:SentinelAsset {asset_id: 'p60h-bench-asset', sentinel_group: 'p60h_bench'})
                WITH sa
                MATCH (fo:FlowObservation {observation_id: $protected_flow_id})
                MATCH (ip:IPAddress {scoped_id: $protected_bench_ip_id})
                CREATE (fo)-[:CUSTOM_LINK {marker: 'keep_flow'}]->(sa)
                CREATE (ip)-[:CUSTOM_LINK {marker: 'keep_bench_ip'}]->(sa)
                """,
                protected_flow_id=protected_flow_id,
                protected_bench_ip_id=protected_bench_ip_id,
            ).consume()

        rem1 = cleanup_benchmark_dataset(perf_live_driver, bench_bundle)
        assert rem1 == 3  # protected_flow_id + protected_bench_ip_id + its RoutingDomain

        with perf_live_driver.session() as session:
            bcheck = session.run(
                """
                RETURN
                    COUNT { MATCH (:IPAddress {scoped_id: 'v1-bsent#198.51.100.211'})-[:COMMUNICATED_TO]->(:IPAddress {scoped_id: 'v1-bsent#198.51.100.212'}) } AS v1_comm,
                    COUNT { MATCH (:IPAddress {scoped_id: 'v1-bsent#198.51.100.211'})-[:SOURCE_OF]->(:AlertFact {fact_key: 'p60h-bench-fact'})-[:TARGETS]->(:IPAddress {scoped_id: 'v1-bsent#198.51.100.212'}) } AS v1_fact,
                    COUNT { MATCH (:IPAddress {scoped_id: 'v1-bsent#198.51.100.211'})-[:OBSERVED_WITH]->(:Layer2Identifier {identifier: '02:00:00:60:bb:01'}) } AS v1_l2,
                    COUNT { MATCH (:AlertEvent {event_id: 'p60h-foreign-bench-ae'})-[:CORRELATED_WITH]->(:FlowObservation {observation_id: 'p60h-foreign-bench-fo'}) } AS foreign_v2,
                    COUNT { MATCH (:FlowObservation {observation_id: $protected_flow_id})-[:CUSTOM_LINK {marker: 'keep_flow'}]->(:SentinelAsset {asset_id: 'p60h-bench-asset'}) } AS custom_flow_link,
                    COUNT { MATCH (:IPAddress {scoped_id: $protected_bench_ip_id})-[:CUSTOM_LINK {marker: 'keep_bench_ip'}]->(:SentinelAsset {asset_id: 'p60h-bench-asset'}) } AS custom_ip_link
                """,
                protected_flow_id=protected_flow_id,
                protected_bench_ip_id=protected_bench_ip_id,
            ).single()
            assert bcheck["v1_comm"] == 1
            assert bcheck["v1_fact"] == 1
            assert bcheck["v1_l2"] == 1
            assert bcheck["foreign_v2"] == 1
            assert bcheck["custom_flow_link"] == 1
            assert bcheck["custom_ip_link"] == 1

            session.run(
                "MATCH ()-[r:CUSTOM_LINK]->(:SentinelAsset {asset_id: 'p60h-bench-asset'}) DELETE r"
            ).consume()

        rem2 = cleanup_benchmark_dataset(perf_live_driver, bench_bundle)
        assert rem2 == 0

        with perf_live_driver.session() as session:
            after_bench_sentinels = session.run(
                "MATCH (n {sentinel_group: 'p60h_bench'}) RETURN count(n) AS c"
            ).single()["c"]
            assert after_bench_sentinels == 8  # 2 V1 IPs + L2 + AF + foreign RD/AE/FO + SentinelAsset
    finally:
        with perf_live_driver.session() as session:
            session.run("MATCH (n {sentinel_group: 'p60h_bench'}) DETACH DELETE n").consume()
        cleanup_benchmark_dataset(perf_live_driver, bench_bundle)

    # Confirm DB is completely clean (0 nodes) at end of test
    assert_database_has_no_non_synthetic_nodes(perf_live_driver, allowed_execution_id=None)
