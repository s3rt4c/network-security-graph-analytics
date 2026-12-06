"""
Unit tests for Phase 5D.2 Neo4j performance indexes, dry-run compatibility,
and scripts/profile_neo4j_queries.py disposable-target safety guards.

Runs in the default non-integration test suite (`pytest -m "not integration"`).
"""

from __future__ import annotations

from pathlib import Path
import sys
from unittest.mock import MagicMock

import pytest

_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from scripts.profile_neo4j_queries import (
    COMMON_SID,
    RARE_SID,
    apply_candidate_indexes,
    assert_database_has_no_non_synthetic_nodes,
    build_arg_parser,
    build_profile_query_suite,
    build_synthetic_dataset,
    cleanup_synthetic_dataset,
    drop_all_candidate_indexes,
    generate_profiler_execution_id,
    main as profiler_main,
    profiler_domains_for_execution,
    profiler_ruleset_for_execution,
    require_disposable_neo4j_env,
    resample_online_range_indexes,
    run_performance_profile,
    summarize_plan_tree,
    validate_disposable_neo4j_uri,
    verify_database_provenance,
)
from src.graph.schema import (
    PHASE_5D2_PERFORMANCE_INDEXES,
    POST_DROP_SCHEMA_STATEMENTS,
    REQUIRED_CORRELATION_CONSTRAINTS,
    REQUIRED_CORRELATION_INDEXES,
    SCHEMA_STATEMENTS,
    verify_schema_read_only,
)


def test_phase5d2_indexes_present_in_post_drop_schema_with_idempotent_ddl():
    """All 6 accepted Phase 5D.2 indexes are declared idempotently in POST_DROP_SCHEMA_STATEMENTS."""
    expected_ddl_fragments = {
        "alert_event_sid_index": (
            "CREATE INDEX alert_event_sid_index IF NOT EXISTS "
            "FOR (ae:AlertEvent) ON (ae.sid)"
        ),
        "alert_event_severity_index": (
            "CREATE INDEX alert_event_severity_index IF NOT EXISTS "
            "FOR (ae:AlertEvent) ON (ae.severity)"
        ),
        "alert_event_domain_timestamp_index": (
            "CREATE INDEX alert_event_domain_timestamp_index IF NOT EXISTS "
            "FOR (ae:AlertEvent) ON (ae.routing_domain_id, ae.timestamp_epoch_ns)"
        ),
        "flow_observation_domain_start_epoch_ns_index": (
            "CREATE INDEX flow_observation_domain_start_epoch_ns_index IF NOT EXISTS "
            "FOR (fo:FlowObservation) ON (fo.routing_domain_id, fo.start_epoch_ns)"
        ),
        "flow_observation_src_ip_index": (
            "CREATE INDEX flow_observation_src_ip_index IF NOT EXISTS "
            "FOR (fo:FlowObservation) ON (fo.src_ip)"
        ),
        "flow_observation_dst_ip_index": (
            "CREATE INDEX flow_observation_dst_ip_index IF NOT EXISTS "
            "FOR (fo:FlowObservation) ON (fo.dst_ip)"
        ),
    }

    assert set(PHASE_5D2_PERFORMANCE_INDEXES) == set(expected_ddl_fragments.keys())
    for name, stmt in expected_ddl_fragments.items():
        assert stmt in POST_DROP_SCHEMA_STATEMENTS, f"Missing {name} in POST_DROP_SCHEMA_STATEMENTS"
        assert stmt in SCHEMA_STATEMENTS, f"Missing {name} in SCHEMA_STATEMENTS"

    # Rejected composite IP indexes must NOT be added to schema statements
    all_text = " ".join(SCHEMA_STATEMENTS)
    assert "flow_observation_domain_src_ip_index" not in all_text
    assert "flow_observation_domain_dst_ip_index" not in all_text


def test_single_property_routing_domain_indexes_preserved_for_null_visibility():
    """Single-property domain indexes remain intact alongside composite temporal indexes."""
    assert (
        "CREATE INDEX alert_event_routing_domain_index IF NOT EXISTS "
        "FOR (ae:AlertEvent) ON (ae.routing_domain_id)"
    ) in POST_DROP_SCHEMA_STATEMENTS
    assert (
        "CREATE INDEX flow_observation_routing_domain_index IF NOT EXISTS "
        "FOR (fo:FlowObservation) ON (fo.routing_domain_id)"
    ) in POST_DROP_SCHEMA_STATEMENTS


def test_required_correlation_indexes_unchanged_for_historical_dry_run_compat():
    """Phase 5D.2 performance indexes must NOT be added to REQUIRED_CORRELATION_INDEXES."""
    assert set(REQUIRED_CORRELATION_INDEXES) == {
        "flow_observation_community_id_index",
        "flow_observation_routing_domain_index",
        "alert_event_routing_domain_index",
        "alert_event_timestamp_epoch_ns_index",
    }
    assert set(PHASE_5D2_PERFORMANCE_INDEXES).isdisjoint(set(REQUIRED_CORRELATION_INDEXES))


def test_verify_schema_read_only_accepts_minimal_required_indexes_and_runs_zero_ddl():
    """verify_schema_read_only() succeeds without Phase 5D.2 indexes and runs strictly read queries."""
    executed_cypher = []

    class _FakeTx:
        def run(self, query, **params):
            executed_cypher.append(query)
            if "unmigrated_count" in query:
                res = MagicMock()
                res.single.return_value = {"unmigrated_count": 0}
                return res
            if "SHOW CONSTRAINTS" in query:
                return [{"name": c} for c in REQUIRED_CORRELATION_CONSTRAINTS]
            if "SHOW INDEXES" in query:
                return [{"name": idx, "state": "ONLINE"} for idx in REQUIRED_CORRELATION_INDEXES]
            raise AssertionError(f"Unexpected Cypher in verify_schema_read_only: {query}")

    mock_session = MagicMock()
    mock_session.execute_read.side_effect = lambda fn, *a, **kw: fn(_FakeTx(), *a, **kw)
    mock_driver = MagicMock()
    mock_driver.session.return_value.__enter__.return_value = mock_session

    verify_schema_read_only(mock_driver)

    assert mock_session.execute_write.call_count == 0
    assert len(executed_cypher) == 3
    for q in executed_cypher:
        upper = q.upper()
        assert "CREATE " not in upper
        assert "DROP " not in upper
        assert "MERGE " not in upper
        assert "SET " not in upper


@pytest.mark.parametrize(
    "uri",
    [
        "bolt://localhost:7687",
        "bolt://127.0.0.1:7687",
        "neo4j://[::1]:7687",
        "bolt+s://localhost:7687",
    ],
)
def test_profiler_allows_loopback_disposable_uris(uri):
    assert validate_disposable_neo4j_uri(uri) == uri


@pytest.mark.parametrize(
    "uri",
    [
        "",
        "   ",
        "bolt://prod-neo4j.internal:7687",
        "bolt://test-neo4j.example.com:7687",
        "bolt://192.168.1.50:7687",
        "neo4j+s://abc123.databases.neo4j.io:7687",
        "bolt://neo4j:secret@localhost:7687",
        "http://localhost:7474",
        "bolt://localhost:7687/neo4j",
        "bolt://localhost:7687?foo=bar",
        "bolt://localhost: 7687",
        "bolt://local host:7687",
    ],
)
def test_profiler_rejects_non_disposable_or_malformed_uris(uri):
    with pytest.raises(RuntimeError):
        validate_disposable_neo4j_uri(uri)


def test_profiler_require_disposable_env_fails_closed(monkeypatch):
    monkeypatch.delenv("RUN_NEO4J_INTEGRATION", raising=False)
    monkeypatch.delenv("NEO4J_TEST_URI", raising=False)
    with pytest.raises(RuntimeError):
        require_disposable_neo4j_env()

    monkeypatch.setenv("RUN_NEO4J_INTEGRATION", "1")
    monkeypatch.setenv("NEO4J_TEST_URI", "bolt://prod.example.com:7687")
    monkeypatch.setenv("NEO4J_TEST_USERNAME", "neo4j")
    monkeypatch.setenv("NEO4J_TEST_PASSWORD", "pw")
    with pytest.raises(RuntimeError):
        require_disposable_neo4j_env()


def test_profiler_dataset_determinism_distributions_and_plan_summarizer():
    """Synthetic dataset builder is deterministic, preserves exact skew/NULLs, and sums dbHits."""
    b1 = build_synthetic_dataset(alerts_per_domain=100, flows_per_domain=100)
    b2 = build_synthetic_dataset(alerts_per_domain=100, flows_per_domain=100)
    assert b1.alert_ids == b2.alert_ids
    assert b1.flow_ids == b2.flow_ids
    assert len(b1.alerts) == 300
    assert len(b1.flows) == 300
    assert b1.per_domain_null_alert_count == 2  # 2% explicit NULL timestamps
    assert b1.per_domain_null_flow_count == 2

    rare_sids = sum(1 for a in b1.alerts if a.sid == RARE_SID)
    common_sids = sum(1 for a in b1.alerts if a.sid == COMMON_SID)
    sev1 = sum(1 for a in b1.alerts if a.severity == 1)
    sev3 = sum(1 for a in b1.alerts if a.severity == 3)
    assert rare_sids == 3       # 1%
    assert common_sids == 120   # 40%
    assert sev1 == 9            # 3%
    assert sev3 == 210          # 70%

    queries = build_profile_query_suite(b1)
    assert len(queries) == 37

    fake_plan = {
        "operatorType": "ProduceResults@neo4j",
        "dbHits": 10,
        "rows": 30,
        "args": {},
        "children": [
            {
                "operatorType": "Filter@neo4j",
                "dbHits": 30,
                "rows": 30,
                "args": {"Details": "ae.source_type = $source_type"},
                "children": [
                    {
                        "operatorType": "NodeIndexSeek@neo4j",
                        "dbHits": 31,
                        "rows": 30,
                        "args": {"Details": "RANGE INDEX ae:AlertEvent(sid) WHERE sid = $sid"},
                        "children": [],
                    }
                ],
            }
        ],
    }
    summary = summarize_plan_tree(fake_plan)
    assert summary["total_db_hits"] == 71
    assert summary["root_rows"] == 30
    assert len(summary["access_operators"]) == 1
    assert summary["access_operators"][0]["operator"] == "NodeIndexSeek@neo4j"


def test_profiler_require_disposable_env_happy_path(monkeypatch):
    """require_disposable_neo4j_env() returns exact {'uri', 'username', 'password'} keys."""
    monkeypatch.setenv("RUN_NEO4J_INTEGRATION", "1")
    monkeypatch.setenv("NEO4J_TEST_URI", "bolt://localhost:7687")
    monkeypatch.setenv("NEO4J_TEST_USERNAME", "neo4j")
    monkeypatch.setenv("NEO4J_TEST_PASSWORD", "disposable-secret")

    env = require_disposable_neo4j_env()
    assert env == {
        "uri": "bolt://localhost:7687",
        "username": "neo4j",
        "password": "disposable-secret",
    }


def test_profiler_main_happy_path_fail_closed_and_no_override_flag(monkeypatch):
    """main() enforces provenance + empty-DB guard, uses cli driver kwargs, and rejects --allow-non-empty-db."""
    monkeypatch.setenv("RUN_NEO4J_INTEGRATION", "1")
    monkeypatch.setenv("NEO4J_TEST_URI", "bolt://127.0.0.1:7687")
    monkeypatch.setenv("NEO4J_TEST_USERNAME", "neo4j")
    monkeypatch.setenv("NEO4J_TEST_PASSWORD", "disposable-secret")

    driver_calls = []
    profile_calls = []
    non_owned_holder = {"count": 0}

    class _FakeReadTx:
        def run(self, query, **_params):
            if "CALL db.info()" in query:
                return [{"id": "db-uuid-perf-01", "name": "neo4j"}]
            return []

    class _FakeSession:
        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

        def execute_read(self, fn, *args, **kwargs):
            return fn(_FakeReadTx(), *args, **kwargs)

        def run(self, query, **params):
            res = MagicMock()
            if "non_owned_count" in query:
                res.single.return_value = {"non_owned_count": non_owned_holder["count"]}
            return res

    class _FakeDriver:
        def __init__(self):
            self.verified = False
            self.closed = False

        def verify_connectivity(self):
            self.verified = True

        def session(self, **_kwargs):
            return _FakeSession()

        def close(self):
            self.closed = True

    def _fake_driver_factory(uri, auth=None, **kwargs):
        drv = _FakeDriver()
        driver_calls.append({"uri": uri, "auth": auth, "kwargs": kwargs, "driver": drv})
        return drv

    def _fake_run_profile(driver, **kwargs):
        profile_calls.append(kwargs)
        return {
            "execution_id": kwargs.get("execution_id"),
            "database_identity": {"target_database": "neo4j", "db_id": "db-uuid-perf-01", "db_name": "neo4j"},
            "neo4j": {"name": "Neo4j Kernel", "versions": ["5.26.29"], "edition": "community"},
            "dataset": {"total_alerts": 300, "total_flows": 300},
            "cleanup_residuals": {"total": 0},
            "variants": {
                "baseline": {
                    "queries": [
                        {
                            "name": "q1",
                            "db_hits": 100,
                            "rows_returned": 1,
                            "profile_access_operators": [{"operator": "NodeIndexSeek@neo4j", "details": ""}],
                        }
                    ],
                    "write_overhead": {
                        "alerts_written": 10,
                        "flows_written": 10,
                        "alert_write_ms": 1.0,
                        "flow_write_ms": 1.0,
                        "total_write_ms": 2.0,
                    },
                }
            },
        }

    import scripts.profile_neo4j_queries as profiler_mod

    monkeypatch.setattr(profiler_mod.GraphDatabase, "driver", _fake_driver_factory)
    monkeypatch.setattr(profiler_mod, "run_performance_profile", _fake_run_profile)

    # 1. Clean empty DB -> succeeds with unique execution_id and cli profile driver kwargs
    rc = profiler_main(["--variants", "baseline"])
    assert rc == 0
    assert len(driver_calls) == 1
    assert driver_calls[0]["uri"] == "bolt://127.0.0.1:7687"
    assert driver_calls[0]["auth"] == ("neo4j", "disposable-secret")
    assert driver_calls[0]["driver"].verified is True
    assert driver_calls[0]["driver"].closed is True
    assert len(profile_calls) == 1
    assert profile_calls[0]["execution_id"].startswith("perf5d2-")
    assert profile_calls[0]["mode"] == "disposable-uri"

    # 2. Non-empty DB -> fails closed before profiling
    non_owned_holder["count"] = 7
    with pytest.raises(RuntimeError, match="7 non-owned"):
        profiler_main(["--variants", "baseline"])
    assert driver_calls[1]["driver"].closed is True
    assert len(profile_calls) == 1  # did NOT run profiling

    # 3. --allow-non-empty-db override MUST be rejected by CLI parser (no bypass flag)
    with pytest.raises(SystemExit) as exc_info:
        profiler_main(["--variants", "baseline", "--allow-non-empty-db"])
    assert exc_info.value.code == 2
    assert len(profile_calls) == 1

    with pytest.raises(SystemExit) as parser_exc:
        build_arg_parser().parse_args(["--allow-non-empty-db"])
    assert parser_exc.value.code == 2

    # 4. --mode docker is accepted cleanly by arg parser
    parsed_docker = build_arg_parser().parse_args(["--mode", "docker", "--variants", "baseline"])
    assert parsed_docker.mode == "docker"


def test_profiler_fail_closed_ownership_guard_and_provenance_enforcement(monkeypatch):
    """Ownership guard uses fail-closed CASE semantics, rejects NULL/missing results, and blocks DDL before ensure_schema."""
    # 1. Execution-scoped namespace helpers
    exec_id = generate_profiler_execution_id()
    assert exec_id.startswith("perf5d2-")
    doms = profiler_domains_for_execution(exec_id)
    assert doms == (f"{exec_id}-corp", f"{exec_id}-branch", f"{exec_id}-dmz")
    assert profiler_ruleset_for_execution(exec_id) == f"{exec_id}-rules"

    exec_bundle = build_synthetic_dataset(
        alerts_per_domain=100,
        flows_per_domain=100,
        execution_id=exec_id,
    )
    assert exec_bundle.domains == doms
    assert exec_bundle.domain_prefix == f"{exec_id}-"
    assert exec_bundle.ruleset_namespace == f"{exec_id}-rules"
    suite = build_profile_query_suite(exec_bundle)
    domain_params = [
        q["params"]["routing_domain_id"]
        for q in suite
        if "routing_domain_id" in q["params"] and q["params"]["routing_domain_id"] is not None
    ]
    assert domain_params and all(d == f"{exec_id}-corp" for d in domain_params)

    # 2. allowed_execution_id=None requires 0 total nodes and fails closed on non-zero or None rows
    captured_queries = []

    def _make_guard_driver(result_row, db_info_row=None):
        class _Tx:
            def run(self, query, **_params):
                if "CALL db.info()" in query:
                    return [db_info_row] if db_info_row is not None else []
                return []

        class _Sess:
            def __enter__(self):
                return self

            def __exit__(self, *_a):
                return False

            def execute_read(self, fn, *a, **kw):
                return fn(_Tx(), *a, **kw)

            def run(self, query, **params):
                captured_queries.append((query, params))
                res = MagicMock()
                res.single.return_value = result_row
                return res

        drv = MagicMock()
        drv.session.side_effect = lambda **_kw: _Sess()
        return drv

    # Clean empty DB passes
    assert_database_has_no_non_synthetic_nodes(_make_guard_driver({"non_owned_count": 0}))
    assert "MATCH (n) RETURN count(n) AS non_owned_count" in captured_queries[-1][0]

    # Non-empty DB fails closed (no mention of --allow-non-empty-db)
    with pytest.raises(RuntimeError, match="3 non-owned") as err_nonempty:
        assert_database_has_no_non_synthetic_nodes(_make_guard_driver({"non_owned_count": 3}))
    assert "allow-non-empty-db" not in str(err_nonempty.value)

    # Missing/None result row fails closed
    with pytest.raises(RuntimeError, match="returned no result row"):
        assert_database_has_no_non_synthetic_nodes(_make_guard_driver(None))
    with pytest.raises(RuntimeError, match="NULL non_owned_count"):
        assert_database_has_no_non_synthetic_nodes(_make_guard_driver({"non_owned_count": None}))

    # Mid-run execution-scoped guard uses fail-closed CASE + size(labels(n)) = 1 + IS :: STRING NOT NULL
    assert_database_has_no_non_synthetic_nodes(
        _make_guard_driver({"non_owned_count": 0}),
        allowed_execution_id=exec_id,
    )
    mid_q, mid_params = captured_queries[-1]
    assert "CASE" in mid_q
    assert "ELSE false" in mid_q
    assert "WHERE is_owned = false" in mid_q
    assert "size(labels(n)) = 1" in mid_q
    assert "IS NOT NULL" in mid_q
    assert "IS :: STRING NOT NULL" in mid_q
    assert "WHERE NOT (" not in mid_q  # old vulnerable 3VL pattern must NOT exist
    assert mid_params == {
        "domain_prefix": f"{exec_id}-",
        "ruleset_namespace": f"{exec_id}-rules",
    }

    with pytest.raises(RuntimeError, match="2 non-owned"):
        assert_database_has_no_non_synthetic_nodes(
            _make_guard_driver({"non_owned_count": 2}),
            allowed_execution_id=exec_id,
        )

    # 3. Provenance validation rejects non-default DB names and db_id drift
    prov = verify_database_provenance(
        _make_guard_driver({"non_owned_count": 0}, {"id": "uuid-a", "name": "neo4j"})
    )
    assert prov == {"target_database": "neo4j", "db_id": "uuid-a", "db_name": "neo4j"}

    with pytest.raises(RuntimeError, match="unexpected Neo4j database"):
        verify_database_provenance(
            _make_guard_driver({"non_owned_count": 0}, {"id": "uuid-a", "name": "neo4j"}),
            database="production",
        )
    with pytest.raises(RuntimeError, match="unexpected Neo4j database"):
        verify_database_provenance(
            _make_guard_driver({"non_owned_count": 0}, {"id": "uuid-a", "name": "prod_db"}),
        )
    with pytest.raises(RuntimeError, match="database identity changed unexpectedly"):
        verify_database_provenance(
            _make_guard_driver({"non_owned_count": 0}, {"id": "uuid-b", "name": "neo4j"}),
            expected_db_id="uuid-a",
        )

    # 4. run_performance_profile() enforces provenance + ownership BEFORE ensure_schema() or any DDL
    import scripts.profile_neo4j_queries as profiler_mod

    ensure_called = {"count": 0}
    monkeypatch.setattr(
        profiler_mod,
        "ensure_schema",
        lambda _drv: ensure_called.__setitem__("count", ensure_called["count"] + 1),
    )

    non_empty_drv = _make_guard_driver({"non_owned_count": 5}, {"id": "uuid-a", "name": "neo4j"})
    with pytest.raises(RuntimeError, match="5 non-owned"):
        run_performance_profile(
            non_empty_drv,
            alerts_per_domain=100,
            flows_per_domain=100,
            variants=("baseline",),
        )
    assert ensure_called["count"] == 0

    # apply_candidate_indexes & drop_all_candidate_indexes also fail closed on non-empty DB
    with pytest.raises(RuntimeError, match="5 non-owned"):
        apply_candidate_indexes(non_empty_drv, ("alert_event_sid_index",))
    with pytest.raises(RuntimeError, match="5 non-owned"):
        drop_all_candidate_indexes(non_empty_drv)


def test_profiler_resample_online_range_indexes_and_zero_detach_delete_cleanup():
    """resample_online_range_indexes() resamples ONLINE RANGE indexes; cleanup uses ZERO DETACH DELETE and returns residuals."""
    resampled = []

    class _FakeResampleSession:
        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

        def run(self, query, **params):
            res = MagicMock()
            if "SHOW INDEXES" in query:
                assert "RANGE" in query and "ONLINE" in query
                res.data.return_value = [
                    {"name": "alert_event_sid_index"},
                    {"name": "flow_observation_src_ip_index"},
                ]
            elif "CALL db.resampleIndex" in query:
                resampled.append(params["name"])
            return res

    mock_driver = MagicMock()
    mock_driver.session.return_value = _FakeResampleSession()

    names = resample_online_range_indexes(mock_driver)
    assert names == ["alert_event_sid_index", "flow_observation_src_ip_index"]
    assert resampled == ["alert_event_sid_index", "flow_observation_src_ip_index"]

    # Verify cleanup_synthetic_dataset executes ZERO DETACH DELETE and enforces strict execution-scoped guards
    cleanup_calls = []

    class _FakeReadTx:
        def run(self, query, **_params):
            if "CALL db.info()" in query:
                return [{"id": "uuid-cleanup-1", "name": "neo4j"}]
            return []

    class _FakeCleanupSession:
        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

        def execute_read(self, fn, *a, **kw):
            return fn(_FakeReadTx(), *a, **kw)

        def run(self, query, **params):
            cleanup_calls.append((query, params))
            res = MagicMock()
            if "AS alert_events" in query:
                res.single.return_value = {
                    "alert_events": 0,
                    "flow_observations": 0,
                    "ip_addresses": 0,
                    "alert_definitions": 0,
                    "routing_domains": 0,
                }
            return res

    cleanup_driver = MagicMock()
    cleanup_driver.session.side_effect = lambda **_kw: _FakeCleanupSession()
    exec_id = "perf5d2-001122334455"
    bundle = build_synthetic_dataset(
        alerts_per_domain=100,
        flows_per_domain=100,
        execution_id=exec_id,
    )
    residuals = cleanup_synthetic_dataset(cleanup_driver, bundle)
    assert residuals == {
        "alert_events": 0,
        "flow_observations": 0,
        "ip_addresses": 0,
        "alert_definitions": 0,
        "routing_domains": 0,
        "total": 0,
    }

    delete_calls = [(q, p) for q, p in cleanup_calls if "DELETE" in q.upper()]
    assert len(delete_calls) >= 7
    for q, p in delete_calls:
        assert "DETACH DELETE" not in q.upper(), f"Forbidden DETACH DELETE in cleanup query: {q}"
        assert "size(labels(" in q, f"Missing single-label guard in cleanup query: {q}"
        if "domain_prefix" in p:
            assert p["domain_prefix"] == f"{exec_id}-"
        if "ruleset_namespace" in p:
            assert p["ruleset_namespace"] == f"{exec_id}-rules"

    ae_node_deletes = [q for q, _ in delete_calls if "DELETE ae" in q]
    fo_node_deletes = [q for q, _ in delete_calls if "DELETE fo" in q]
    ip_node_deletes = [q for q, _ in delete_calls if "DELETE rd_rel, ip" in q]
    ad_node_deletes = [q for q, _ in delete_calls if "DELETE ad" in q]
    rd_node_deletes = [q for q, _ in delete_calls if "DELETE rd" in q and "DELETE rd_rel" not in q]

    assert len(ae_node_deletes) == 1 and "NOT (ae)--()" in ae_node_deletes[0]
    assert len(fo_node_deletes) == 1 and "NOT (fo)--()" in fo_node_deletes[0]
    assert len(ip_node_deletes) == 1 and "NOT EXISTS" in ip_node_deletes[0] and "IN_DOMAIN" in ip_node_deletes[0]
    assert len(ad_node_deletes) == 1 and "NOT (ad)--()" in ad_node_deletes[0]
    assert len(rd_node_deletes) == 1 and "NOT (rd)--()" in rd_node_deletes[0]

