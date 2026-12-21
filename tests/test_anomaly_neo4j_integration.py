"""
Live Neo4j integration tests for Phase 6 read-only V2 FlowObservation analytics.

Strictly opt-in via RUN_NEO4J_INTEGRATION=1 with explicit NEO4J_TEST_* credentials.
Verifies:
- Parity between OfflineReplayAdapter and Neo4jFlowObservationReader + AnomalyDetectionPipeline
- Strict RoutingDomain isolation for overlapping RFC 1918 IP addresses
- Zero graph mutation (strictly read-only execution)
- Zero reliance on V1 :COMMUNICATED_TO relationships
"""

from __future__ import annotations

import json
import os

import pytest
from neo4j import GraphDatabase
from neo4j.exceptions import AuthError, ServiceUnavailable

from src.anomaly.detectors import AnomalyDetectionPipeline
from src.anomaly.models import ANOMALY_FINDING_SCHEMA_VERSION, AnalyticsConfig, StreamingRunStats
from src.anomaly.neo4j_adapter import Neo4jFlowObservationReader
from src.anomaly.replay_adapter import OfflineReplayAdapter
from src.graph.repository import Neo4jRepository
from src.graph.schema import ensure_schema
from src.ingestion.models import TrafficRecord
from src.ingestion.zeek_conn_parser import iter_zeek_conn_lines


@pytest.fixture(scope="module")
def live_driver():
    """Connect to live test Neo4j instance only when RUN_NEO4J_INTEGRATION=1 is set."""
    if os.environ.get("RUN_NEO4J_INTEGRATION") != "1":
        pytest.skip("Live Neo4j integration tests disabled (set RUN_NEO4J_INTEGRATION=1 to enable)")

    test_uri = os.environ.get("NEO4J_TEST_URI")
    test_user = os.environ.get("NEO4J_TEST_USERNAME")
    test_pass = os.environ.get("NEO4J_TEST_PASSWORD")

    if not test_uri or not test_user or not test_pass:
        pytest.skip(
            "RUN_NEO4J_INTEGRATION=1 is set but NEO4J_TEST_URI / NEO4J_TEST_USERNAME / "
            "NEO4J_TEST_PASSWORD are incomplete"
        )

    driver = None
    try:
        driver = GraphDatabase.driver(test_uri, auth=(test_user, test_pass))
        driver.verify_connectivity()
    except (ServiceUnavailable, AuthError, Exception) as exc:
        if driver is not None:
            driver.close()
        pytest.fail(f"Failed to connect to test Neo4j instance at {test_uri}: {exc}")

    ensure_schema(driver)
    yield driver

    if driver is not None:
        driver.close()


def _cleanup_test_entities(driver, obs_ids, scoped_ids, domain_ids, l2_ids=()):
    """Strictly scoped teardown removing only synthetic entities created by a test."""
    with driver.session() as session:
        if obs_ids:
            session.run(
                "MATCH (fo:FlowObservation) WHERE fo.observation_id IN $ids DETACH DELETE fo",
                ids=list(obs_ids),
            ).consume()
        if scoped_ids:
            session.run(
                "MATCH (ip:IPAddress) WHERE ip.scoped_id IN $sids DETACH DELETE ip",
                sids=list(scoped_ids),
            ).consume()
        if l2_ids:
            session.run(
                "MATCH (l2:Layer2Identifier) WHERE l2.identifier IN $l2s DETACH DELETE l2",
                l2s=list(l2_ids),
            ).consume()
        non_default_domains = [d for d in domain_ids if d != "default"]
        if non_default_domains:
            session.run(
                "MATCH (rd:RoutingDomain) WHERE rd.domain_id IN $dids "
                "AND NOT (:IPAddress)-[:IN_DOMAIN]->(rd) DELETE rd",
                dids=non_default_domains,
            ).consume()


def _snapshot_graph_counts(driver):
    with driver.session() as session:
        row = session.run(
            "MATCH (n) WITH count(n) AS nodes, sum(size(keys(n))) AS node_props "
            "OPTIONAL MATCH ()-[r]->() "
            "RETURN nodes, node_props, count(r) AS rels, sum(size(keys(r))) AS rel_props"
        ).single()
        return (
            int(row["nodes"]),
            int(row["node_props"] or 0),
            int(row["rels"]),
            int(row["rel_props"] or 0),
        )


@pytest.mark.integration
def test_live_anomaly_neo4j_parity_domain_isolation_and_read_only(live_driver):
    """Verify Neo4j reader matches offline replay exactly, enforces domain isolation, and mutates nothing."""
    dom_a = "phase6-anom-dom-a"
    dom_b = "phase6-anom-dom-b"

    lines_a = [
        json.dumps(
            {
                "ts": f"172520000{i}.123456789",
                "uid": f"CAnomA{i:03d}",
                "id.orig_h": "10.99.0.1",
                "id.orig_p": 50000 + i,
                "id.resp_h": "10.99.0.2" if i < 4 else "10.99.0.99",
                "id.resp_p": 443,
                "proto": "tcp",
                "duration": "1.25",
            }
        )
        for i in range(5)
    ]
    lines_b = [
        json.dumps(
            {
                "ts": "1725200000.5",
                "uid": "CAnomB001",
                "id.orig_h": "10.99.0.1",
                "id.orig_p": 50000,
                "id.resp_h": "10.99.0.2",
                "id.resp_p": 443,
                "proto": "tcp",
                "duration": "1.0",
            }
        )
    ]

    obs_a = list(iter_zeek_conn_lines(lines_a, sensor_id="anom-sensor-1", routing_domain_id=dom_a))
    obs_b = list(iter_zeek_conn_lines(lines_b, sensor_id="anom-sensor-1", routing_domain_id=dom_b))
    repo = Neo4jRepository(live_driver, batch_size=10)

    try:
        repo.write_zeek_observations(obs_a + obs_b)
        before_counts = _snapshot_graph_counts(live_driver)

        cfg = AnalyticsConfig(
            window_seconds=60,
            d1_min_global_history=2,
            d1_min_source_history=2,
            d3_min_history_windows=1,
        )
        pipeline = AnomalyDetectionPipeline(cfg, include_baselines=True)

        # Offline replay path for dom_a
        offline_events, offline_report = OfflineReplayAdapter().adapt(obs_a)
        offline_result = pipeline.run(offline_events)

        # Strictly read-only Neo4j path for dom_a with small batch size to exercise pagination
        reader = Neo4jFlowObservationReader(live_driver, batch_size=2)
        neo4j_events, neo4j_report = reader.read_temporal_events(routing_domain_id=dom_a)
        neo4j_result = pipeline.run(neo4j_events)

        # 1. Exact domain isolation & event parity
        assert neo4j_report.accepted == len(obs_a)
        assert neo4j_report.routing_domains == (dom_a,)
        assert neo4j_events == offline_events
        assert [f.to_dict() for f in neo4j_result.findings] == [
            f.to_dict() for f in offline_result.findings
        ]

        # 2. Zero graph mutation
        after_counts = _snapshot_graph_counts(live_driver)
        assert after_counts == before_counts
    finally:
        all_obs = obs_a + obs_b
        _cleanup_test_entities(
            live_driver,
            [o.observation_id for o in all_obs],
            list({o.src_scoped_id for o in all_obs} | {o.dst_scoped_id for o in all_obs}),
            [dom_a, dom_b],
        )


@pytest.mark.integration
def test_live_anomaly_neo4j_ignores_v1_communicated_to_edges(live_driver):
    """Verify Neo4jFlowObservationReader strictly ignores V1 :COMMUNICATED_TO aggregates."""
    dom_v1 = "phase6-anom-v1-only"
    repo = Neo4jRepository(live_driver, batch_size=10)
    rec = TrafficRecord(
        eth_src_resolved="02:00:00:aa:66:01",
        eth_dst_resolved="02:00:00:aa:66:02",
        ip_src="10.88.0.1",
        ip_dst="10.88.0.2",
        protocol="TCP",
        src_port=51000,
        dst_port=443,
    )

    try:
        repo.write_traffic_records([rec], domain_id=dom_v1)

        with live_driver.session() as session:
            comm_count = session.run(
                "MATCH (:IPAddress {scoped_id: $src})-[r:COMMUNICATED_TO]->(:IPAddress {scoped_id: $dst}) "
                "RETURN count(r) AS c",
                src=f"{dom_v1}#10.88.0.1",
                dst=f"{dom_v1}#10.88.0.2",
            ).single()["c"]
            assert comm_count == 1

        reader = Neo4jFlowObservationReader(live_driver, batch_size=10)
        events, report = reader.read_temporal_events(routing_domain_id=dom_v1)
        assert events == []
        assert report.total_input == 0
        assert report.accepted == 0
    finally:
        _cleanup_test_entities(
            live_driver,
            [],
            [f"{dom_v1}#10.88.0.1", f"{dom_v1}#10.88.0.2"],
            [dom_v1],
            l2_ids=["02:00:00:aa:66:01", "02:00:00:aa:66:02"],
        )


@pytest.mark.integration
def test_live_anomaly_neo4j_streaming_anomalous_only_parity_and_zero_mutation(live_driver):
    """Verify read-only Neo4j streaming matches offline streaming bit-for-bit and causes zero graph mutations."""
    dom_stream = "phase6b3-stream-dom-a"
    dom_other = "phase6b3-stream-dom-b"

    lines_a = []
    # Windows 0..3: steady baseline traffic + 1 rare edge seed
    for w in range(4):
        base = 1725300000 + w * 60 + 5
        for i in range(4):
            lines_a.append(
                json.dumps(
                    {
                        "ts": f"{base + i}.123456789",
                        "uid": f"CStrW{w}_{i:02d}",
                        "id.orig_h": "10.77.0.1",
                        "id.orig_p": 45000 + w * 10 + i,
                        "id.resp_h": "10.77.0.2",
                        "id.resp_p": 443,
                        "proto": "tcp",
                        "duration": "0.5",
                    }
                )
            )
    # Window 4: horizontal fan-out triggering D1, D3, and B0 anomalies
    w4_base = 1725300000 + 4 * 60 + 5
    for k in range(6):
        lines_a.append(
            json.dumps(
                {
                    "ts": f"{w4_base + k}.5",
                    "uid": f"CStrScan{k:02d}",
                    "id.orig_h": "10.77.0.1",
                    "id.orig_p": 46000 + k,
                    "id.resp_h": f"10.77.9.{k + 1}",
                    "id.resp_p": 445,
                    "proto": "tcp",
                    "duration": "0.25",
                }
            )
        )

    lines_b = [
        json.dumps(
            {
                "ts": "1725300010.0",
                "uid": "CStrOther01",
                "id.orig_h": "10.77.0.1",
                "id.orig_p": 47000,
                "id.resp_h": "10.77.0.2",
                "id.resp_p": 443,
                "proto": "tcp",
                "duration": "0.5",
            }
        )
    ]

    obs_a = list(iter_zeek_conn_lines(lines_a, sensor_id="stream-s1", routing_domain_id=dom_stream))
    obs_b = list(iter_zeek_conn_lines(lines_b, sensor_id="stream-s1", routing_domain_id=dom_other))
    repo = Neo4jRepository(live_driver, batch_size=10)

    try:
        repo.write_zeek_observations(obs_a + obs_b)
        before_snapshot = _snapshot_graph_counts(live_driver)

        cfg = AnalyticsConfig(
            window_seconds=60,
            d1_min_global_history=4,
            d1_min_source_history=4,
            d3_min_history_windows=4,
            d3_zero_mad_min_delta=3,
            b0_flow_rate_threshold=5,
            b0_node_degree_threshold=5,
        )
        pipeline = AnomalyDetectionPipeline(cfg, include_baselines=True)

        offline_events, _ = OfflineReplayAdapter().adapt(obs_a)
        offline_stats = StreamingRunStats()
        offline_stream = list(pipeline.stream(offline_events, anomalous_only=True, stats=offline_stats))

        reader = Neo4jFlowObservationReader(live_driver, batch_size=3)
        neo4j_events, neo4j_report = reader.read_temporal_events(routing_domain_id=dom_stream)
        neo4j_stats = StreamingRunStats(ingestion_quality=neo4j_report)
        neo4j_stream = list(pipeline.stream(neo4j_events, anomalous_only=True, stats=neo4j_stats))

        assert len(neo4j_stream) > 0
        assert all(f.is_anomalous for f in neo4j_stream)
        assert all(f.schema_version == ANOMALY_FINDING_SCHEMA_VERSION for f in neo4j_stream)
        assert all(f.routing_domain_id == dom_stream for f in neo4j_stream)
        assert [f.to_dict() for f in neo4j_stream] == [f.to_dict() for f in offline_stream]
        assert neo4j_stats.completed is True
        assert neo4j_stats.terminated_early is False
        assert neo4j_stats.events_processed == len(obs_a)
        assert neo4j_stats.findings_emitted == len(neo4j_stream)
        assert neo4j_stats.anomalies_by_detector == offline_stats.anomalies_by_detector
        assert neo4j_stats.evaluated_by_detector == offline_stats.evaluated_by_detector

        # Zero graph mutation (nodes, node properties, relationships, relationship properties)
        after_snapshot = _snapshot_graph_counts(live_driver)
        assert after_snapshot == before_snapshot
    finally:
        all_obs = obs_a + obs_b
        _cleanup_test_entities(
            live_driver,
            [o.observation_id for o in all_obs],
            list({o.src_scoped_id for o in all_obs} | {o.dst_scoped_id for o in all_obs}),
            [dom_stream, dom_other],
        )
