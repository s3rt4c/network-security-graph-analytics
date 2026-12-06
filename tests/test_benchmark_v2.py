"""
Unit tests for Phase 5D.4 Realistic-Volume Neo4j V2 Benchmark Harness.

Covers deterministic synthetic workload generation, exact 10k/50k tier splits,
100k resource-gating, multi-domain overlapping IPs, rare/common SID & severity
distributions, candidate-cap pressure generation, percentile computation,
fail-closed loopback/empty-DB guards, zero-relationship cleanup safety, and
mocked isolated Docker lifecycle management.
"""

from __future__ import annotations

import signal
import subprocess
from unittest.mock import MagicMock

import pytest

from scripts.benchmark_neo4j_v2 import (
    BENCH_DOMAINS,
    BENCH_DOMAIN_CORP,
    BENCH_EXPLICIT_SENSOR_PAIRS,
    COMMON_SID,
    DEFAULT_CANDIDATE_CAP,
    DEFAULT_SEED,
    DOCKER_LABEL_KEY,
    HOTSPOT_PATH_AB_DST_IP,
    HOTSPOT_PATH_AB_SRC_IP,
    HOTSPOT_PATH_B_DST_IP,
    HOTSPOT_PATH_B_SRC_IP,
    RARE_SID,
    SURICATA_SENSORS,
    ZEEK_SENSORS,
    ManagedDockerNeo4j,
    assert_benchmark_database_is_empty,
    build_arg_parser,
    build_benchmark_dataset,
    build_benchmark_query_suite,
    build_scenario_plan,
    cleanup_benchmark_dataset,
    compute_percentile,
    docker_resource_names,
    generate_execution_id,
    require_disposable_benchmark_env,
    summarize_latencies,
    validate_tier_plan,
)


# ---------------------------------------------------------------------------
# 1. Tier Plan & 100k Resource Gate Tests
# ---------------------------------------------------------------------------


def test_tier_plan_10k_and_50k_exact_scenarios():
    scenarios = build_scenario_plan([10_000, 50_000], allow_large_tier=False)
    assert [s.name for s in scenarios] == [
        "10k_zeek_only",
        "10k_suricata_only",
        "10k_combined",
        "50k_combined",
    ]
    by_name = {s.name: s for s in scenarios}

    assert by_name["10k_zeek_only"].total_flows == 10_000
    assert by_name["10k_zeek_only"].total_alerts == 0
    assert by_name["10k_zeek_only"].deep_offset == 2_000

    assert by_name["10k_suricata_only"].total_flows == 0
    assert by_name["10k_suricata_only"].total_alerts == 10_000
    assert by_name["10k_suricata_only"].deep_offset == 2_000

    assert by_name["10k_combined"].total_flows == 5_000
    assert by_name["10k_combined"].total_alerts == 5_000
    assert by_name["10k_combined"].deep_offset == 2_000

    assert by_name["50k_combined"].total_flows == 25_000
    assert by_name["50k_combined"].total_alerts == 25_000
    assert by_name["50k_combined"].deep_offset == 10_000


def test_100k_tier_requires_allow_large_tier_flag():
    with pytest.raises(ValueError, match="allow-large-tier"):
        validate_tier_plan([10_000, 100_000], allow_large_tier=False)

    tiers = validate_tier_plan([10_000, 50_000, 100_000], allow_large_tier=True)
    assert tiers == [10_000, 50_000, 100_000]

    scenarios = build_scenario_plan([100_000], allow_large_tier=True)
    assert len(scenarios) == 1
    assert scenarios[0].name == "100k_combined"
    assert scenarios[0].total_flows == 50_000
    assert scenarios[0].total_alerts == 50_000
    assert scenarios[0].deep_offset == 20_000


def test_validate_tier_plan_rejects_unsupported_and_empty():
    with pytest.raises(ValueError, match="At least one"):
        validate_tier_plan([])
    with pytest.raises(ValueError, match="Unsupported tier"):
        validate_tier_plan([200_000], allow_large_tier=True)
    with pytest.raises(ValueError, match="Unsupported tier"):
        validate_tier_plan([5_000])
    with pytest.raises(ValueError, match="integer"):
        validate_tier_plan([True])  # type: ignore[list-item]


def test_arg_parser_accepts_large_tier_and_docker_flags():
    parser = build_arg_parser()
    args = parser.parse_args(
        [
            "--mode",
            "docker",
            "--tiers",
            "10000,50000,100000",
            "--allow-large-tier",
            "--seed",
            "9999",
            "--warm-samples",
            "20",
            "--docker-memory",
            "4g",
            "--docker-cpus",
            "4",
        ]
    )
    assert args.mode == "docker"
    assert args.tiers == [10_000, 50_000, 100_000]
    assert args.allow_large_tier is True
    assert args.seed == 9999
    assert args.warm_samples == 20
    assert args.docker_memory == "4g"
    assert args.docker_cpus == "4"


# ---------------------------------------------------------------------------
# 2. Deterministic Dataset Generation, Diversity & Candidate-Cap Pressure
# ---------------------------------------------------------------------------


def test_deterministic_seed_reproducibility():
    b1 = build_benchmark_dataset(
        scenario_name="10k_combined",
        total_flows=5_000,
        total_alerts=5_000,
        seed=DEFAULT_SEED,
    )
    b2 = build_benchmark_dataset(
        scenario_name="10k_combined",
        total_flows=5_000,
        total_alerts=5_000,
        seed=DEFAULT_SEED,
    )
    b_other = build_benchmark_dataset(
        scenario_name="10k_combined",
        total_flows=5_000,
        total_alerts=5_000,
        seed=DEFAULT_SEED + 1,
    )

    assert b1.flow_ids == b2.flow_ids
    assert b1.alert_ids == b2.alert_ids
    assert b1.correlation_sample_event_ids == b2.correlation_sample_event_ids
    assert b1.stats == b2.stats
    assert [a.sid for a in b1.alerts[:50]] == [a.sid for a in b2.alerts[:50]]
    # Different seed produces different shuffled SID/severity sequence
    assert [a.sid for a in b1.alerts[:50]] != [a.sid for a in b_other.alerts[:50]]


def test_10k_workloads_exact_counts_and_distributions():
    z_only = build_benchmark_dataset(
        scenario_name="10k_zeek_only",
        total_flows=10_000,
        total_alerts=0,
        seed=DEFAULT_SEED,
    )
    assert len(z_only.flows) == 10_000
    assert len(z_only.alerts) == 0
    assert z_only.stats["total_observations"] == 10_000
    assert z_only.stats["null_cid_flows"] > 0
    assert z_only.stats["null_ts_flows"] > 0

    s_only = build_benchmark_dataset(
        scenario_name="10k_suricata_only",
        total_flows=0,
        total_alerts=10_000,
        seed=DEFAULT_SEED,
    )
    assert len(s_only.flows) == 0
    assert len(s_only.alerts) == 10_000
    assert s_only.stats["total_observations"] == 10_000
    assert s_only.stats["null_ts_alerts"] > 0
    # Rare (~1%) and common (~40%) SIDs; rare (~3%) and common (~70%) severities
    assert s_only.stats["rare_sid_alerts"] == 100
    assert s_only.stats["common_sid_alerts"] == 4_000
    assert s_only.stats["rare_severity_1_alerts"] == 300
    assert s_only.stats["common_severity_3_alerts"] == 7_000

    comb = build_benchmark_dataset(
        scenario_name="10k_combined",
        total_flows=5_000,
        total_alerts=5_000,
        seed=DEFAULT_SEED,
    )
    assert len(comb.flows) == 5_000
    assert len(comb.alerts) == 5_000
    assert comb.stats["total_observations"] == 10_000
    assert comb.stats["rare_sid_alerts"] == 50
    assert comb.stats["common_sid_alerts"] == 2_000
    assert comb.stats["rare_severity_1_alerts"] == 150
    assert comb.stats["common_severity_3_alerts"] == 3_500
    assert len(set(comb.flow_ids)) == 5_000
    assert len(set(comb.alert_ids)) == 5_000


def test_50k_combined_exact_counts():
    b50 = build_benchmark_dataset(
        scenario_name="50k_combined",
        total_flows=25_000,
        total_alerts=25_000,
        seed=DEFAULT_SEED,
    )
    assert len(b50.flows) == 25_000
    assert len(b50.alerts) == 25_000
    assert b50.stats["total_observations"] == 50_000
    assert b50.stats["rare_sid_alerts"] == 250
    assert b50.stats["common_sid_alerts"] == 10_000
    assert b50.stats["rare_severity_1_alerts"] == 750
    assert b50.stats["common_severity_3_alerts"] == 17_500


def test_multidomain_overlapping_ips_sensors_and_candidate_cap_pressure():
    bundle = build_benchmark_dataset(
        scenario_name="10k_combined",
        total_flows=5_000,
        total_alerts=5_000,
        seed=DEFAULT_SEED,
        candidate_cap=DEFAULT_CANDIDATE_CAP,
    )

    # All 3 routing domains populated with repeated overlapping IPs
    flow_domains = {f.routing_domain_id for f in bundle.flows}
    alert_domains = {a.routing_domain_id for a in bundle.alerts}
    assert flow_domains == set(BENCH_DOMAINS)
    assert alert_domains == set(BENCH_DOMAINS)

    ips_by_domain = {d: set() for d in BENCH_DOMAINS}
    for f in bundle.flows:
        ips_by_domain[f.routing_domain_id].add(f.src_ip)
    overlap = ips_by_domain[BENCH_DOMAINS[0]] & ips_by_domain[BENCH_DOMAINS[1]] & ips_by_domain[BENCH_DOMAINS[2]]
    assert len(overlap) >= 50

    # All configured Suricata and Zeek sensors represented
    assert {a.sensor_id for a in bundle.alerts} == set(SURICATA_SENSORS)
    assert {f.sensor_id for f in bundle.flows} == set(ZEEK_SENSORS)
    assert set(BENCH_EXPLICIT_SENSOR_PAIRS.keys()) == set(SURICATA_SENSORS)

    # Candidate-cap pressure hot-spots exceed candidate_cap (200)
    path_b_hotspot_flows = [
        f
        for f in bundle.flows
        if f.routing_domain_id == BENCH_DOMAIN_CORP
        and f.src_ip == HOTSPOT_PATH_B_SRC_IP
        and f.dst_ip == HOTSPOT_PATH_B_DST_IP
    ]
    assert len(path_b_hotspot_flows) == DEFAULT_CANDIDATE_CAP + 60
    assert len(path_b_hotspot_flows) > DEFAULT_CANDIDATE_CAP

    path_ab_hotspot_flows = [
        f
        for f in bundle.flows
        if f.routing_domain_id == BENCH_DOMAIN_CORP
        and f.src_ip == HOTSPOT_PATH_AB_SRC_IP
        and f.dst_ip == HOTSPOT_PATH_AB_DST_IP
        and f.community_id == bundle.hotspot_path_ab_cid
    ]
    assert len(path_ab_hotspot_flows) == DEFAULT_CANDIDATE_CAP + 20
    assert len(path_ab_hotspot_flows) > DEFAULT_CANDIDATE_CAP

    # Correlation sample includes both hot-spot alerts and strong anchor alert
    assert bundle.hotspot_path_b_event_id in bundle.correlation_sample_event_ids
    assert bundle.hotspot_path_ab_event_id in bundle.correlation_sample_event_ids
    assert bundle.sample_strong_event_id in bundle.correlation_sample_event_ids
    assert bundle.sample_strong_sensor_id in BENCH_EXPLICIT_SENSOR_PAIRS

    # Query suite covers all expected categories
    suite = build_benchmark_query_suite(bundle, deep_offset=2_000)
    q_names = {q["name"] for q in suite}
    assert "ae_triage_sid_rare_count" in q_names
    assert "ae_triage_sid_common_page" in q_names
    assert "ae_triage_sev_rare_count" in q_names
    assert "ae_triage_sev_common_page" in q_names
    assert "ae_triage_domain_time_10pct_page" in q_names
    assert "fo_triage_domain_time_10pct_page" in q_names
    assert "fo_pivot_domain_src_dst_rare_page" in q_names
    assert "ae_triage_shallow_offset_0" in q_names
    assert "ae_triage_deep_offset_2000" in q_names
    assert "fo_triage_shallow_offset_0" in q_names
    assert "fo_triage_deep_offset_2000" in q_names
    assert "corr_count_correlations_domain" in q_names
    assert "corr_list_correlations_domain_page" in q_names
    assert "inv_graph_alert_lookup" in q_names
    assert "inv_graph_fetch_correlations" in q_names


# ---------------------------------------------------------------------------
# 3. Percentile Calculation Tests
# ---------------------------------------------------------------------------


def test_compute_percentile_and_summarize_latencies():
    samples = [10.0, 20.0, 30.0, 40.0, 50.0]
    assert compute_percentile(samples, 0.0) == pytest.approx(10.0)
    assert compute_percentile(samples, 50.0) == pytest.approx(30.0)
    assert compute_percentile(samples, 95.0) == pytest.approx(48.0)
    assert compute_percentile(samples, 99.0) == pytest.approx(49.6)
    assert compute_percentile(samples, 100.0) == pytest.approx(50.0)
    assert compute_percentile([7.5], 95.0) == pytest.approx(7.5)

    summary = summarize_latencies(42.5, [12.0, 10.0, 14.0, 11.0, 15.0])
    assert summary["cold_ms"] == 42.5
    assert summary["warm_samples"] == 5
    assert summary["warm_min_ms"] == 10.0
    assert summary["warm_p50_ms"] == 12.0
    assert summary["warm_max_ms"] == 15.0
    assert summary["warm_p95_ms"] >= summary["warm_p50_ms"]
    assert summary["warm_p99_ms"] >= summary["warm_p95_ms"]

    with pytest.raises(ValueError):
        compute_percentile([], 50.0)
    with pytest.raises(ValueError):
        compute_percentile([1.0], 101.0)
    with pytest.raises(ValueError):
        summarize_latencies(1.0, [])


# ---------------------------------------------------------------------------
# 4. Fail-Closed Loopback URI & Empty-DB Guards
# ---------------------------------------------------------------------------


def test_disposable_benchmark_env_guards(monkeypatch):
    monkeypatch.delenv("RUN_NEO4J_BENCHMARK", raising=False)
    monkeypatch.setenv("NEO4J_BENCHMARK_URI", "bolt://localhost:7687")
    monkeypatch.setenv("NEO4J_BENCHMARK_USERNAME", "neo4j")
    monkeypatch.setenv("NEO4J_BENCHMARK_PASSWORD", "secret")

    with pytest.raises(RuntimeError, match="RUN_NEO4J_BENCHMARK=1"):
        require_disposable_benchmark_env()

    monkeypatch.setenv("RUN_NEO4J_BENCHMARK", "1")
    env = require_disposable_benchmark_env()
    assert env["uri"] == "bolt://localhost:7687"

    # Non-loopback host must fail closed
    monkeypatch.setenv("NEO4J_BENCHMARK_URI", "bolt://prod-neo4j.internal:7687")
    with pytest.raises(RuntimeError, match="non-loopback"):
        require_disposable_benchmark_env()

    # Embedded credentials must fail closed
    monkeypatch.setenv("NEO4J_BENCHMARK_URI", "bolt://neo4j:pass@127.0.0.1:7687")
    with pytest.raises(RuntimeError, match="embedded credentials"):
        require_disposable_benchmark_env()


def test_assert_benchmark_database_is_empty_fail_closed():
    def _mock_driver(count_val: int):
        driver = MagicMock()
        session = MagicMock()
        result = MagicMock()
        result.single.return_value = {"total_nodes": count_val}
        session.run.return_value = result
        driver.session.return_value.__enter__.return_value = session
        return driver

    # Empty DB passes
    assert_benchmark_database_is_empty(_mock_driver(0))

    # Non-empty DB fails closed
    with pytest.raises(RuntimeError, match="non-empty Neo4j database"):
        assert_benchmark_database_is_empty(_mock_driver(1))
    with pytest.raises(RuntimeError, match="42 existing node"):
        assert_benchmark_database_is_empty(_mock_driver(42))


def test_cleanup_never_uses_detach_delete_on_shared_nodes():
    bundle = build_benchmark_dataset(
        scenario_name="cleanup_check",
        total_flows=50,
        total_alerts=50,
        seed=DEFAULT_SEED,
        candidate_cap=20,
    )
    executed_cypher = []
    driver = MagicMock()
    session = MagicMock()

    def _fake_run(cypher, **_kwargs):
        executed_cypher.append(cypher)
        res = MagicMock()
        res.single.return_value = {"remaining": 0}
        return res

    session.run.side_effect = _fake_run
    driver.session.return_value.__enter__.return_value = session

    remaining = cleanup_benchmark_dataset(driver, bundle)
    assert remaining == 0

    shared_queries = [
        q for q in executed_cypher if ("IPAddress" in q or "AlertDefinition" in q or "RoutingDomain" in q)
        and "RETURN count(n)" not in q
    ]
    assert len(shared_queries) == 3
    for q in shared_queries:
        assert "DETACH DELETE" not in q
        assert "bench5d4-" in q


# ---------------------------------------------------------------------------
# 5. Mocked Isolated Docker Lifecycle Tests
# ---------------------------------------------------------------------------


def test_docker_resource_names_and_execution_id():
    exec_id = generate_execution_id()
    assert exec_id.startswith("bench5d4-")
    container, volume = docker_resource_names(exec_id)
    suffix = exec_id[len("bench5d4-") :]
    assert container == f"nsga-bench5d4-{suffix}"
    assert volume == f"nsga-bench5d4-vol-{suffix}"

    with pytest.raises(ValueError):
        docker_resource_names("invalid-prefix")


def test_managed_docker_neo4j_lifecycle_loopback_limits_and_owned_cleanup(monkeypatch):
    calls = []

    def _fake_runner(cmd, **_kwargs):
        calls.append(list(cmd))
        return subprocess.CompletedProcess(cmd, 0, stdout="ok", stderr="")

    exec_id = "bench5d4-deadbeef1234"
    mgr = ManagedDockerNeo4j(
        execution_id=exec_id,
        memory="2g",
        cpus="2",
        port=17687,
        runner=_fake_runner,
    )
    monkeypatch.setattr(mgr, "_wait_for_bolt_ready", lambda: None)

    prev_sigint = signal.getsignal(signal.SIGINT)
    with mgr as started:
        assert started.uri == "bolt://127.0.0.1:17687"
        assert started.container_name == "nsga-bench5d4-deadbeef1234"
        assert started.volume_name == "nsga-bench5d4-vol-deadbeef1234"

    # Signal handler restored after exit
    assert signal.getsignal(signal.SIGINT) == prev_sigint

    # Verify exact commands issued
    assert len(calls) == 4
    vol_create, docker_run, rm_container, rm_volume = calls

    assert vol_create == [
        "docker",
        "volume",
        "create",
        "--label",
        f"{DOCKER_LABEL_KEY}={exec_id}",
        "nsga-bench5d4-vol-deadbeef1234",
    ]
    assert "127.0.0.1:17687:7687" in docker_run
    assert "--memory" in docker_run and docker_run[docker_run.index("--memory") + 1] == "2g"
    assert "--cpus" in docker_run and docker_run[docker_run.index("--cpus") + 1] == "2"
    assert f"{DOCKER_LABEL_KEY}={exec_id}" in docker_run
    assert "nsga-bench5d4-deadbeef1234" in docker_run
    assert "nsga-bench5d4-vol-deadbeef1234:/data" in docker_run

    # Teardown removes ONLY its own container and volume by exact name
    assert rm_container == ["docker", "rm", "-f", "nsga-bench5d4-deadbeef1234"]
    assert rm_volume == ["docker", "volume", "rm", "-f", "nsga-bench5d4-vol-deadbeef1234"]
    for cmd in (rm_container, rm_volume):
        assert "prune" not in cmd

    # Cleanup is idempotent (second call issues no extra docker commands)
    mgr.cleanup()
    assert len(calls) == 4


def test_managed_docker_neo4j_cleans_up_on_startup_failure(monkeypatch):
    calls = []

    def _fake_runner(cmd, **_kwargs):
        calls.append(list(cmd))
        return subprocess.CompletedProcess(cmd, 0, stdout="ok", stderr="")

    mgr = ManagedDockerNeo4j(
        execution_id="bench5d4-failtest0001",
        port=17688,
        runner=_fake_runner,
    )

    def _boom():
        raise RuntimeError("Bolt never came up")

    monkeypatch.setattr(mgr, "_wait_for_bolt_ready", _boom)

    with pytest.raises(RuntimeError, match="Bolt never came up"):
        with mgr:
            pass

    # Even when readiness fails, cleanup removed container and volume
    assert ["docker", "rm", "-f", "nsga-bench5d4-failtest0001"] in calls
    assert ["docker", "volume", "rm", "-f", "nsga-bench5d4-vol-failtest0001"] in calls
