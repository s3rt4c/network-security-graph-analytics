"""
Unit, repository, security, fail-closed integrity, and lossless precision tests
for Phase 4G.1 Read-Only V2 AlertEvent Investigation Graph (`GET /api/v1/graph/v2/alert-events/{event_id}`).
"""

from __future__ import annotations

import json
import re
from unittest.mock import MagicMock

from fastapi.testclient import TestClient
from neo4j.exceptions import AuthError, ServiceUnavailable
from pydantic import ValidationError
import pytest

from src.api.app import create_app
from src.api.dependencies import get_read_repository
from src.api.models import JS_MAX_SAFE_INTEGER, V2AlertInvestigationGraphResponse
from src.graph.read_repository import Neo4jReadRepository

_EVENT_ID_1 = "1" * 64
_OBS_ID_1 = "a" * 64
_OBS_ID_2 = "b" * 64
_DIGEST_1 = "c" * 64
_DIGEST_2 = "d" * 64
_POLICY_FP = "e" * 64
_FORBIDDEN_WRITE_CYPHER_RE = re.compile(
    r"\b(CREATE|MERGE|SET|DELETE|DETACH\s+DELETE|DROP|REMOVE|CALL)\b",
    re.IGNORECASE,
)


def _client_with_mock_repo():
    app = create_app()
    mock_repo = MagicMock(spec=Neo4jReadRepository)
    app.dependency_overrides[get_read_repository] = lambda: mock_repo
    return app, TestClient(app, raise_server_exceptions=False), mock_repo


def _sample_alert_node(event_id: str = _EVENT_ID_1, **overrides):
    node = {
        "id": f"alert:{event_id}",
        "type": "AlertEvent",
        "is_center": True,
        "event_id": event_id,
        "routing_domain_id": "demo-v2-corp",
        "source_type": "suricata",
        "sensor_id": "suricata-demo-01",
        "sid": 9100001,
        "signature": "SYNTHETIC Demo Strong Match TLS Observation",
        "severity": 3,
        "category": "Not Suspicious Traffic",
        "src_ip": "192.0.2.10",
        "dst_ip": "198.51.100.20",
        "src_port": 54321,
        "dst_port": 443,
        "protocol": "TCP",
        "timestamp_source": "2026-11-23T10:00:02.123456789123+0000",
        "timestamp_epoch_decimal": "1795428002.123456789123",
    }
    node.update(overrides)
    return node


def _sample_flow_node(obs_id: str = _OBS_ID_1, **overrides):
    node = {
        "id": f"flow:{obs_id}",
        "type": "FlowObservation",
        "is_center": False,
        "observation_id": obs_id,
        "zeek_uid": "CDemoCorpStrong01",
        "routing_domain_id": "demo-v2-corp",
        "source_type": "zeek",
        "sensor_id": "zeek-demo-01",
        "src_ip": "192.0.2.10",
        "dst_ip": "198.51.100.20",
        "src_port": 54321,
        "dst_port": 443,
        "protocol": "tcp",
        "service": "ssl",
        "conn_state": "SF",
        "start_ts": "1795428000.123456789",
        "start_epoch_decimal": "1795428000.123456789",
        "duration_decimal": "10",
    }
    node.update(overrides)
    return node


def _sample_ip_node(address: str, domain: str = "demo-v2-corp"):
    scoped_id = f"{domain.lower()}#{address}"
    return {
        "id": f"ip:{scoped_id}",
        "type": "IPAddress",
        "is_center": False,
        "scoped_id": scoped_id,
        "address": address,
        "routing_domain_id": domain,
    }


def _sample_rule_node(sid: int = 9100001):
    def_id = f"suricata:v2-demo:1:{sid}"
    return {
        "id": f"rule:{def_id}",
        "type": "AlertDefinition",
        "is_center": False,
        "definition_id": def_id,
        "engine": "suricata",
        "ruleset_namespace": "v2-demo",
        "gid": 1,
        "sid": sid,
    }


def _sample_corr_edge(
    event_id: str = _EVENT_ID_1,
    obs_id: str = _OBS_ID_1,
    *,
    verification_status: str = "verified",
    idx: int = 1,
    digest: str = _DIGEST_1,
    **overrides,
):
    edge = {
        "id": f"corr:{event_id}|{obs_id}|{digest}|{idx}",
        "source": f"alert:{event_id}",
        "target": f"flow:{obs_id}",
        "type": "CORRELATED_WITH",
        "event_id": event_id,
        "observation_id": obs_id,
        "zeek_uid": "CDemoCorpStrong01",
        "routing_domain_id": "demo-v2-corp",
        "correlation_method": "FIVE_TUPLE_AND_COMMUNITY_ID",
        "evidence_version": "1.0",
        "policy_fingerprint": _POLICY_FP,
        "evidence_digest": digest,
        "tuple_orientation": "FORWARD",
        "community_id_agreement": "MATCH",
        "temporal_relation": "WITHIN_INTERVAL",
        "temporal_delta_decimal": "0.000000000123",
        "used_decimal_fallback": True,
        "sensor_context": "suricata-demo-01->zeek-demo-01",
        "verification_status": verification_status,
        "last_incomplete_reason": (
            "CANDIDATE_CAP_EXCEEDED" if verification_status == "unverified_incomplete" else None
        ),
        "last_incomplete_at_utc": (
            "2026-11-23T10:05:00Z" if verification_status == "unverified_incomplete" else None
        ),
        "decided_at_utc": "2026-11-23T10:01:00Z",
    }
    edge.update(overrides)
    return edge


def _sample_linked_graph_payload(include_unverified: bool = False):
    nodes = [
        _sample_alert_node(),
        _sample_ip_node("192.0.2.10"),
        _sample_ip_node("198.51.100.20"),
        _sample_rule_node(),
        _sample_flow_node(_OBS_ID_1),
    ]
    edges = [
        {
            "id": f"has_source:{_EVENT_ID_1}|demo-v2-corp#192.0.2.10",
            "source": f"alert:{_EVENT_ID_1}",
            "target": "ip:demo-v2-corp#192.0.2.10",
            "type": "HAS_SOURCE",
        },
        {
            "id": f"has_destination:{_EVENT_ID_1}|demo-v2-corp#198.51.100.20",
            "source": f"alert:{_EVENT_ID_1}",
            "target": "ip:demo-v2-corp#198.51.100.20",
            "type": "HAS_DESTINATION",
        },
        {
            "id": f"triggered_rule:{_EVENT_ID_1}|suricata:v2-demo:1:9100001",
            "source": f"alert:{_EVENT_ID_1}",
            "target": "rule:suricata:v2-demo:1:9100001",
            "type": "TRIGGERED_RULE",
        },
        {
            "id": f"has_originator:{_OBS_ID_1}|demo-v2-corp#192.0.2.10",
            "source": f"flow:{_OBS_ID_1}",
            "target": "ip:demo-v2-corp#192.0.2.10",
            "type": "HAS_ORIGINATOR",
        },
        {
            "id": f"has_responder:{_OBS_ID_1}|demo-v2-corp#198.51.100.20",
            "source": f"flow:{_OBS_ID_1}",
            "target": "ip:demo-v2-corp#198.51.100.20",
            "type": "HAS_RESPONDER",
        },
        _sample_corr_edge(verification_status="verified"),
    ]
    return {
        "center_event_id": _EVENT_ID_1,
        "center_node_id": f"alert:{_EVENT_ID_1}",
        "routing_domain_id": "demo-v2-corp",
        "include_unverified": include_unverified,
        "max_correlations": 25,
        "returned_correlations": 1,
        "total_matching_correlations": 1,
        "hidden_unverified_correlations": 0,
        "has_more_correlations": False,
        "nodes": nodes,
        "edges": edges,
    }


def _make_fake_repo_with_recorded_tx(statements):
    """Build a Neo4jReadRepository backed by a fake session/tx that records Cypher."""

    class _FakeResult:
        def __init__(self, rows):
            self._rows = rows

        def single(self):
            return self._rows[0] if self._rows else None

        def __iter__(self):
            return iter(self._rows)

    def _make_repo(handler):
        executed_queries = []

        class _FakeTx:
            def run(self, cypher, **params):
                assert not _FORBIDDEN_WRITE_CYPHER_RE.search(cypher), f"Write Cypher detected: {cypher}"
                executed_queries.append((cypher, params))
                return _FakeResult(handler(cypher, params))

        class _FakeSession:
            def __init__(self):
                self.read_tx_calls = 0

            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc, tb):
                return False

            def execute_read(self, fn):
                self.read_tx_calls += 1
                return fn(_FakeTx())

            def execute_write(self, fn):
                raise AssertionError("execute_write must never be called on read-only investigation graph")

        fake_session = _FakeSession()
        fake_driver = MagicMock()
        fake_driver.session.return_value = fake_session
        statements.extend(executed_queries)
        return Neo4jReadRepository(fake_driver), fake_session, executed_queries

    return _make_repo


@pytest.mark.parametrize(
    "bad_id",
    [
        "short",
        "1" * 63,
        "1" * 65,
        "A" * 64,
        "g" * 64,
    ],
)
def test_input_validation_invalid_event_id_returns_422(bad_id: str):
    _, client, mock_repo = _client_with_mock_repo()
    resp = client.get(f"/api/v1/graph/v2/alert-events/{bad_id}")
    assert resp.status_code == 422
    mock_repo.get_alert_event_investigation_graph.assert_not_called()


def test_input_validation_domain_limits_booleans_and_http_405():
    app, client, mock_repo = _client_with_mock_repo()

    # Blank / hash routing_domain_id fail closed 422
    for bad_domain in ("", "   ", "corp#bad"):
        r = client.get(
            f"/api/v1/graph/v2/alert-events/{_EVENT_ID_1}",
            params={"routing_domain_id": bad_domain},
        )
        assert r.status_code == 422

    # Out-of-bounds max_correlations fail closed 422
    for bad_cap in (0, -1, 51, "abc"):
        r = client.get(
            f"/api/v1/graph/v2/alert-events/{_EVENT_ID_1}",
            params={"max_correlations": bad_cap},
        )
        assert r.status_code == 422

    # Invalid boolean fail closed 422
    r_bool = client.get(
        f"/api/v1/graph/v2/alert-events/{_EVENT_ID_1}",
        params={"include_unverified": "notabool"},
    )
    assert r_bool.status_code == 422

    mock_repo.get_alert_event_investigation_graph.assert_not_called()

    # Read-only HTTP methods only -> non-GET fail closed with 405 Method Not Allowed
    for method in ("post", "put", "delete", "patch"):
        res = getattr(client, method)(f"/api/v1/graph/v2/alert-events/{_EVENT_ID_1}")
        assert res.status_code == 405

    # OpenAPI contains V2 route while keeping V1 graph routes intact
    paths = app.openapi()["paths"]
    assert "/api/v1/graph/v2/alert-events/{event_id}" in paths
    assert "/api/v1/graph/neighborhood/{address}" in paths
    assert "/api/v1/graph/path" in paths


def test_get_investigation_graph_200_shape_and_domain_normalization():
    _, client, mock_repo = _client_with_mock_repo()
    mock_repo.get_alert_event_investigation_graph.return_value = _sample_linked_graph_payload()

    resp = client.get(
        f"/api/v1/graph/v2/alert-events/{_EVENT_ID_1}",
        params={"routing_domain_id": "  Demo-V2-Corp  "},
    )
    assert resp.status_code == 200
    body = resp.json()

    mock_repo.get_alert_event_investigation_graph.assert_called_once_with(
        _EVENT_ID_1,
        routing_domain_id="demo-v2-corp",
        include_unverified=False,
        max_correlations=25,
    )

    assert body["center_event_id"] == _EVENT_ID_1
    assert body["center_node_id"] == f"alert:{_EVENT_ID_1}"
    assert body["routing_domain_id"] == "demo-v2-corp"
    assert body["include_unverified"] is False
    assert body["returned_correlations"] == 1
    assert body["total_matching_correlations"] == 1
    assert body["hidden_unverified_correlations"] == 0
    assert body["has_more_correlations"] is False

    raw_text = json.dumps(body)
    assert "elementId" not in raw_text
    assert "timestamp_epoch_ns" not in raw_text
    assert "start_epoch_ns" not in raw_text
    assert "end_epoch_ns" not in raw_text

    edge_corr = next(e for e in body["edges"] if e["type"] == "CORRELATED_WITH")
    assert edge_corr["verification_status"] == "verified"
    assert edge_corr["temporal_delta_decimal"] == "0.000000000123"


def test_missing_alert_and_missing_database_error_handling():
    _, client, mock_repo = _client_with_mock_repo()

    # Missing AlertEvent / wrong domain -> 404
    mock_repo.get_alert_event_investigation_graph.return_value = None
    r404 = client.get(
        f"/api/v1/graph/v2/alert-events/{_EVENT_ID_1}",
        params={"routing_domain_id": "other-domain"},
    )
    assert r404.status_code == 404
    assert "other-domain" in r404.json()["detail"]

    # Neo4j outage / auth / ConnectionError -> sanitized 503
    for exc, expected_detail in (
        (ConnectionError("Database driver unavailable"), "Database service unavailable"),
        (ServiceUnavailable("Neo4j bolt timeout"), "Database service unavailable"),
        (AuthError("Invalid credentials"), "Database authentication failure"),
    ):
        mock_repo.get_alert_event_investigation_graph.side_effect = exc
        r503 = client.get(f"/api/v1/graph/v2/alert-events/{_EVENT_ID_1}")
        assert r503.status_code == 503
        assert r503.json() == {"detail": expected_detail}

    # Uninitialized app driver (driver=None) -> 503 via dependency
    bare_app = create_app()
    bare_app.state.driver = None
    bare_client = TestClient(bare_app, raise_server_exceptions=False)
    r_no_driver = bare_client.get(f"/api/v1/graph/v2/alert-events/{_EVENT_ID_1}")
    assert r_no_driver.status_code == 503
    assert r_no_driver.json() == {"detail": "Database service unavailable"}


def test_repository_scoped_read_only_cypher_verified_default_unverified_and_truncation():
    statements = []
    make_repo = _make_fake_repo_with_recorded_tx(statements)

    base_alert_row = {
        "event_id": _EVENT_ID_1,
        "alert_definition_id": "suricata:v2-demo:1:9100001",
        "sensor_id": "suricata-demo-01",
        "ruleset_namespace": "v2-demo",
        "routing_domain_id": "demo-v2-corp",
        "src_scoped_id": "demo-v2-corp#192.0.2.10",
        "dst_scoped_id": "demo-v2-corp#198.51.100.20",
        "src_ip": "192.0.2.10",
        "dst_ip": "198.51.100.20",
        "timestamp_source": "2026-11-23T10:00:02.123456789123+0000",
        "timestamp_epoch_decimal": "1795428002.123456789123",
        "timestamp_epoch_ns": None,
        "protocol": "TCP",
        "src_port": 54321,
        "dst_port": 443,
        "gid": 1,
        "sid": 9100001,
        "signature": "SYNTHETIC Demo Strong Match TLS Observation",
        "category": "Not Suspicious Traffic",
        "severity": 3,
        "source_type": "suricata",
        "src_endpoints": [
            {"scoped_id": "demo-v2-corp#192.0.2.10", "address": "192.0.2.10", "routing_domain_id": "demo-v2-corp"}
        ],
        "dst_endpoints": [
            {"scoped_id": "demo-v2-corp#198.51.100.20", "address": "198.51.100.20", "routing_domain_id": "demo-v2-corp"}
        ],
        "alert_definitions": [
            {"definition_id": "suricata:v2-demo:1:9100001", "engine": "suricata", "ruleset_namespace": "v2-demo", "gid": 1, "sid": 9100001}
        ],
    }

    def _flow_corr_row(obs_id: str, status: str, digest: str):
        return {
            "observation_id": obs_id,
            "zeek_uid": f"Uid-{obs_id[:4]}",
            "fo_routing_domain_id": "demo-v2-corp",
            "fo_source_type": "zeek",
            "fo_sensor_id": "zeek-demo-01",
            "fo_src_scoped_id": "demo-v2-corp#192.0.2.10",
            "fo_dst_scoped_id": "demo-v2-corp#198.51.100.20",
            "fo_src_ip": "192.0.2.10",
            "fo_dst_ip": "198.51.100.20",
            "fo_src_port": 54321,
            "fo_dst_port": 443,
            "fo_protocol": "tcp",
            "fo_service": "ssl",
            "fo_conn_state": "SF",
            "fo_start_ts": "1795428000.123456789",
            "fo_start_epoch_decimal": "1795428000.123456789",
            "fo_end_epoch_decimal": "1795428010.123456789",
            "fo_duration_decimal": "10",
            "fo_start_epoch_ns": 1795428000_123456789,
            "fo_end_epoch_ns": 1795428010_123456789,
            "orig_endpoints": [
                {"scoped_id": "demo-v2-corp#192.0.2.10", "address": "192.0.2.10", "routing_domain_id": "demo-v2-corp"}
            ],
            "resp_endpoints": [
                {"scoped_id": "demo-v2-corp#198.51.100.20", "address": "198.51.100.20", "routing_domain_id": "demo-v2-corp"}
            ],
            "edge_routing_domain_id": "demo-v2-corp",
            "correlation_method": "FIVE_TUPLE_AND_COMMUNITY_ID",
            "evidence_version": "1.0",
            "policy_fingerprint": _POLICY_FP,
            "evidence_digest": digest,
            "tuple_orientation": "FORWARD",
            "community_id_agreement": "MATCH",
            "temporal_relation": "WITHIN_INTERVAL",
            "temporal_delta_decimal": "0",
            "used_decimal_fallback": True,
            "sensor_context": "suricata-demo-01->zeek-demo-01",
            "verification_status": status,
            "last_incomplete_reason": "CAP" if status == "unverified_incomplete" else None,
            "last_incomplete_at_utc": "2026-11-23T10:05:00Z" if status == "unverified_incomplete" else None,
            "decided_at_utc": "2026-11-23T10:01:00Z",
        }

    # Case 1: 1 verified + 1 unverified_incomplete; include_unverified=False hides unverified truthfully
    def handler_default(cypher, params):
        if "RETURN ae.event_id" in cypher:
            return [base_alert_row]
        if "invalid_status_count" in cypher:
            return [{"invalid_status_count": 0, "verified_count": 1, "unverified_count": 1}]
        assert params["allowed_statuses"] == ["verified"]
        assert params["fetch_limit"] == 26
        return [_flow_corr_row(_OBS_ID_1, "verified", _DIGEST_1)]

    repo1, sess1, q1 = make_repo(handler_default)
    out1 = repo1.get_alert_event_investigation_graph(_EVENT_ID_1, routing_domain_id="Demo-V2-Corp")
    assert sess1.read_tx_calls == 1
    assert all("elementId(" not in c for c, _ in q1)
    assert any("fo.source_type = 'zeek'" in c and "fo.routing_domain_id = ae.routing_domain_id" in c for c, _ in q1)
    model1 = V2AlertInvestigationGraphResponse(**out1)
    assert model1.returned_correlations == 1
    assert model1.total_matching_correlations == 1
    assert model1.hidden_unverified_correlations == 1
    assert model1.has_more_correlations is False

    # Case 2: include_unverified=True with duplicate parallel edge + bounded max_correlations=1 truncation
    def handler_bounded(cypher, params):
        if "RETURN ae.event_id" in cypher:
            return [base_alert_row]
        if "invalid_status_count" in cypher:
            return [{"invalid_status_count": 0, "verified_count": 1, "unverified_count": 1}]
        assert params["allowed_statuses"] == ["verified", "unverified_incomplete"]
        assert params["fetch_limit"] == 2  # max_correlations + 1
        return [
            _flow_corr_row(_OBS_ID_1, "verified", _DIGEST_1),
            _flow_corr_row(_OBS_ID_1, "unverified_incomplete", _DIGEST_2),
        ]

    repo2, _, _ = make_repo(handler_bounded)
    out2 = repo2.get_alert_event_investigation_graph(
        _EVENT_ID_1, include_unverified=True, max_correlations=1
    )
    model2 = V2AlertInvestigationGraphResponse(**out2)
    assert model2.returned_correlations == 1
    assert model2.total_matching_correlations == 2
    assert model2.hidden_unverified_correlations == 0
    assert model2.has_more_correlations is True

    # Case 3: duplicate parallel edges to same FlowObservation with identical digest preserved cleanly
    def handler_dup(cypher, params):
        if "RETURN ae.event_id" in cypher:
            return [base_alert_row]
        if "invalid_status_count" in cypher:
            return [{"invalid_status_count": 0, "verified_count": 2, "unverified_count": 0}]
        return [
            _flow_corr_row(_OBS_ID_1, "verified", _DIGEST_1),
            _flow_corr_row(_OBS_ID_1, "verified", _DIGEST_1),
        ]

    repo3, _, _ = make_repo(handler_dup)
    out3 = repo3.get_alert_event_investigation_graph(_EVENT_ID_1, include_unverified=True)
    model3 = V2AlertInvestigationGraphResponse(**out3)
    assert model3.returned_correlations == 2
    flow_nodes = [n for n in model3.nodes if n.type == "FlowObservation"]
    corr_edges = [e for e in model3.edges if e.type == "CORRELATED_WITH"]
    assert len(flow_nodes) == 1  # deduplicated node ID
    assert len(corr_edges) == 2
    assert len({e.id for e in corr_edges}) == 2  # both parallel edges preserved cleanly


@pytest.mark.parametrize(
    "mutator_name",
    [
        "unknown_verification_status",
        "float_temporal_delta",
        "nan_temporal_delta",
        "contradictory_has_source",
        "duplicate_has_originator",
        "mismatched_alert_epoch_ns",
        "contradictory_alert_definition_sid",
        "cross_domain_flow_node",
    ],
)
def test_malformed_stored_evidence_fails_closed_sanitized_500(mutator_name: str):
    statements = []
    make_repo = _make_fake_repo_with_recorded_tx(statements)

    alert_row = {
        "event_id": _EVENT_ID_1,
        "alert_definition_id": "suricata:v2-demo:1:9100001",
        "sensor_id": "suricata-demo-01",
        "ruleset_namespace": "v2-demo",
        "routing_domain_id": "demo-v2-corp",
        "src_scoped_id": "demo-v2-corp#192.0.2.10",
        "dst_scoped_id": "demo-v2-corp#198.51.100.20",
        "src_ip": "192.0.2.10",
        "dst_ip": "198.51.100.20",
        "timestamp_source": "2026-11-23T10:00:02+0000",
        "timestamp_epoch_decimal": "1795428002",
        "timestamp_epoch_ns": 1795428002_000000000,
        "protocol": "TCP",
        "src_port": 54321,
        "dst_port": 443,
        "gid": 1,
        "sid": 9100001,
        "signature": "sig",
        "category": "cat",
        "severity": 3,
        "source_type": "suricata",
        "src_endpoints": [
            {"scoped_id": "demo-v2-corp#192.0.2.10", "address": "192.0.2.10", "routing_domain_id": "demo-v2-corp"}
        ],
        "dst_endpoints": [
            {"scoped_id": "demo-v2-corp#198.51.100.20", "address": "198.51.100.20", "routing_domain_id": "demo-v2-corp"}
        ],
        "alert_definitions": [
            {"definition_id": "suricata:v2-demo:1:9100001", "engine": "suricata", "ruleset_namespace": "v2-demo", "gid": 1, "sid": 9100001}
        ],
    }
    flow_row = {
        "observation_id": _OBS_ID_1,
        "zeek_uid": "CZ1",
        "fo_routing_domain_id": "demo-v2-corp",
        "fo_source_type": "zeek",
        "fo_sensor_id": "zeek-demo-01",
        "fo_src_scoped_id": "demo-v2-corp#192.0.2.10",
        "fo_dst_scoped_id": "demo-v2-corp#198.51.100.20",
        "fo_src_ip": "192.0.2.10",
        "fo_dst_ip": "198.51.100.20",
        "fo_src_port": 54321,
        "fo_dst_port": 443,
        "fo_protocol": "tcp",
        "fo_service": "ssl",
        "fo_conn_state": "SF",
        "fo_start_ts": "1795428000",
        "fo_start_epoch_decimal": "1795428000",
        "fo_end_epoch_decimal": "1795428010",
        "fo_duration_decimal": "10",
        "fo_start_epoch_ns": 1795428000_000000000,
        "fo_end_epoch_ns": 1795428010_000000000,
        "orig_endpoints": [
            {"scoped_id": "demo-v2-corp#192.0.2.10", "address": "192.0.2.10", "routing_domain_id": "demo-v2-corp"}
        ],
        "resp_endpoints": [
            {"scoped_id": "demo-v2-corp#198.51.100.20", "address": "198.51.100.20", "routing_domain_id": "demo-v2-corp"}
        ],
        "edge_routing_domain_id": "demo-v2-corp",
        "correlation_method": "FIVE_TUPLE",
        "evidence_version": "1.0",
        "policy_fingerprint": _POLICY_FP,
        "evidence_digest": _DIGEST_1,
        "tuple_orientation": "FORWARD",
        "community_id_agreement": "MATCH",
        "temporal_relation": "WITHIN_INTERVAL",
        "temporal_delta_decimal": "0",
        "used_decimal_fallback": False,
        "sensor_context": "s->z",
        "verification_status": "verified",
        "last_incomplete_reason": None,
        "last_incomplete_at_utc": None,
        "decided_at_utc": "2026-11-23T10:01:00Z",
    }
    count_row = {"invalid_status_count": 0, "verified_count": 1, "unverified_count": 0}

    if mutator_name == "unknown_verification_status":
        count_row["invalid_status_count"] = 1
    elif mutator_name == "float_temporal_delta":
        flow_row["temporal_delta_decimal"] = 0.5
    elif mutator_name == "nan_temporal_delta":
        flow_row["temporal_delta_decimal"] = "NaN"
    elif mutator_name == "contradictory_has_source":
        alert_row["src_endpoints"][0]["routing_domain_id"] = "other-domain"
    elif mutator_name == "duplicate_has_originator":
        flow_row["orig_endpoints"].append(dict(flow_row["orig_endpoints"][0]))
    elif mutator_name == "mismatched_alert_epoch_ns":
        alert_row["timestamp_epoch_ns"] = 123
    elif mutator_name == "contradictory_alert_definition_sid":
        alert_row["alert_definitions"][0]["sid"] = 999
    elif mutator_name == "cross_domain_flow_node":
        flow_row["fo_routing_domain_id"] = "branch-v2"

    def handler(cypher, params):
        if "RETURN ae.event_id" in cypher:
            return [alert_row]
        if "invalid_status_count" in cypher:
            return [count_row]
        return [flow_row]

    repo, _, _ = make_repo(handler)
    app = create_app()
    app.dependency_overrides[get_read_repository] = lambda: repo
    client = TestClient(app, raise_server_exceptions=False)

    res = client.get(f"/api/v1/graph/v2/alert-events/{_EVENT_ID_1}")
    assert res.status_code == 500
    assert res.json() == {"detail": "Internal server error"}


def test_strict_response_model_safe_int_and_decimal_precision():
    # Values > JS_MAX_SAFE_INTEGER (2^53 - 1) serialize cleanly as strings
    payload = _sample_linked_graph_payload()
    payload["nodes"][0]["sid"] = JS_MAX_SAFE_INTEGER + 1
    payload["nodes"][0]["severity"] = JS_MAX_SAFE_INTEGER + 2
    payload["nodes"][0]["timestamp_epoch_decimal"] = "1795428002.123456789123456789"
    payload["nodes"][3]["sid"] = JS_MAX_SAFE_INTEGER + 1
    payload["nodes"][3]["gid"] = JS_MAX_SAFE_INTEGER + 3
    payload["edges"][-1]["temporal_delta_decimal"] = "-0.000000000123456789"

    _, client, mock_repo = _client_with_mock_repo()
    mock_repo.get_alert_event_investigation_graph.return_value = payload

    resp = client.get(f"/api/v1/graph/v2/alert-events/{_EVENT_ID_1}")
    assert resp.status_code == 200
    raw = resp.text
    assert str(JS_MAX_SAFE_INTEGER + 1) in raw
    assert f'"{JS_MAX_SAFE_INTEGER + 1}"' in raw
    assert f'"{JS_MAX_SAFE_INTEGER + 2}"' in raw
    assert f'"{JS_MAX_SAFE_INTEGER + 3}"' in raw
    assert '"1795428002.123456789123456789"' in raw
    assert '"-0.000000000123456789"' in raw

    # Strict model rejects invented / inconsistent counts or cross-domain leaks
    bad = _sample_linked_graph_payload()
    bad["has_more_correlations"] = True
    with pytest.raises(ValidationError):
        V2AlertInvestigationGraphResponse(**bad)


def test_repository_unlinked_alert_does_not_fabricate_missing_structural_or_correlation_links():
    statements = []
    make_repo = _make_fake_repo_with_recorded_tx(statements)

    # AlertEvent with HAS_SOURCE and HAS_DESTINATION persisted, but NO TRIGGERED_RULE and NO CORRELATED_WITH
    alert_row = {
        "event_id": _EVENT_ID_1,
        "alert_definition_id": "suricata:v2-demo:1:9100002",
        "sensor_id": "suricata-demo-01",
        "ruleset_namespace": "v2-demo",
        "routing_domain_id": "demo-v2-corp",
        "src_scoped_id": "demo-v2-corp#192.0.2.10",
        "dst_scoped_id": "demo-v2-corp#198.51.100.20",
        "src_ip": "192.0.2.10",
        "dst_ip": "198.51.100.20",
        "timestamp_source": "2026-11-23T10:01:05+0000",
        "timestamp_epoch_decimal": "1795428065",
        "timestamp_epoch_ns": 1795428065_000000000,
        "protocol": "TCP",
        "src_port": 55555,
        "dst_port": 443,
        "gid": 1,
        "sid": 9100002,
        "signature": "Unlinked Alert",
        "category": None,
        "severity": 2,
        "source_type": "suricata",
        "src_endpoints": [
            {"scoped_id": "demo-v2-corp#192.0.2.10", "address": "192.0.2.10", "routing_domain_id": "demo-v2-corp"}
        ],
        "dst_endpoints": [
            {"scoped_id": "demo-v2-corp#198.51.100.20", "address": "198.51.100.20", "routing_domain_id": "demo-v2-corp"}
        ],
        "alert_definitions": [],
    }

    def handler(cypher, params):
        if "RETURN ae.event_id" in cypher:
            return [alert_row]
        if "invalid_status_count" in cypher:
            return [{"invalid_status_count": 0, "verified_count": 0, "unverified_count": 0}]
        raise AssertionError("Fetch correlations query should not run when total_matching == 0")

    repo, sess, _ = make_repo(handler)
    out = repo.get_alert_event_investigation_graph(_EVENT_ID_1)
    assert sess.read_tx_calls == 1
    model = V2AlertInvestigationGraphResponse(**out)
    assert model.returned_correlations == 0
    assert model.total_matching_correlations == 0
    assert model.hidden_unverified_correlations == 0
    assert model.has_more_correlations is False
    node_types = {n.type for n in model.nodes}
    assert node_types == {"AlertEvent", "IPAddress"}
    edge_types = {e.type for e in model.edges}
    assert edge_types == {"HAS_SOURCE", "HAS_DESTINATION"}


@pytest.mark.parametrize(
    "case_name",
    [
        "reversed_has_source",
        "wrong_structural_prefix",
        "has_originator_from_alert",
        "has_source_wrong_ip",
        "has_originator_wrong_ip",
        "triggered_rule_wrong_sid",
        "duplicate_structural_role",
        "corr_wrong_id_prefix",
        "corr_zero_occurrence",
        "corr_contradictory_zeek_uid",
        "orphan_flow_node",
        "orphan_ip_node",
        "orphan_rule_node",
        "has_more_true_below_max",
    ],
)
def test_strict_model_rejects_malformed_structural_correlation_and_orphan_invariants(case_name: str):
    payload = _sample_linked_graph_payload()

    if case_name == "reversed_has_source":
        payload["edges"][0] = {
            "id": f"has_source:demo-v2-corp#192.0.2.10|{_EVENT_ID_1}",
            "source": "ip:demo-v2-corp#192.0.2.10",
            "target": f"alert:{_EVENT_ID_1}",
            "type": "HAS_SOURCE",
        }
    elif case_name == "wrong_structural_prefix":
        payload["edges"][0]["id"] = f"bogus:{_EVENT_ID_1}|demo-v2-corp#192.0.2.10"
    elif case_name == "has_originator_from_alert":
        payload["edges"][3] = {
            "id": f"has_originator:{_EVENT_ID_1}|demo-v2-corp#192.0.2.10",
            "source": f"alert:{_EVENT_ID_1}",
            "target": "ip:demo-v2-corp#192.0.2.10",
            "type": "HAS_ORIGINATOR",
        }
    elif case_name == "has_source_wrong_ip":
        payload["edges"][0] = {
            "id": f"has_source:{_EVENT_ID_1}|demo-v2-corp#198.51.100.20",
            "source": f"alert:{_EVENT_ID_1}",
            "target": "ip:demo-v2-corp#198.51.100.20",
            "type": "HAS_SOURCE",
        }
    elif case_name == "has_originator_wrong_ip":
        payload["edges"][3] = {
            "id": f"has_originator:{_OBS_ID_1}|demo-v2-corp#198.51.100.20",
            "source": f"flow:{_OBS_ID_1}",
            "target": "ip:demo-v2-corp#198.51.100.20",
            "type": "HAS_ORIGINATOR",
        }
    elif case_name == "triggered_rule_wrong_sid":
        payload["nodes"][3]["sid"] = 9999999
    elif case_name == "duplicate_structural_role":
        payload["nodes"].append(_sample_ip_node("192.0.2.99"))
        payload["edges"].append(
            {
                "id": f"has_source:{_EVENT_ID_1}|demo-v2-corp#192.0.2.99",
                "source": f"alert:{_EVENT_ID_1}",
                "target": "ip:demo-v2-corp#192.0.2.99",
                "type": "HAS_SOURCE",
            }
        )
    elif case_name == "corr_wrong_id_prefix":
        payload["edges"][-1]["id"] = f"edge:{_EVENT_ID_1}|{_OBS_ID_1}|{_DIGEST_1}|1"
    elif case_name == "corr_zero_occurrence":
        payload["edges"][-1]["id"] = f"corr:{_EVENT_ID_1}|{_OBS_ID_1}|{_DIGEST_1}|0"
    elif case_name == "corr_contradictory_zeek_uid":
        payload["edges"][-1]["zeek_uid"] = "COtherZeekUid99"
    elif case_name == "orphan_flow_node":
        payload["edges"] = [e for e in payload["edges"] if e["type"] != "CORRELATED_WITH"]
        payload["returned_correlations"] = 0
        payload["total_matching_correlations"] = 0
    elif case_name == "orphan_ip_node":
        payload["nodes"].append(_sample_ip_node("203.0.113.77"))
    elif case_name == "orphan_rule_node":
        payload["edges"] = [e for e in payload["edges"] if e["type"] != "TRIGGERED_RULE"]
    elif case_name == "has_more_true_below_max":
        payload["max_correlations"] = 25
        payload["returned_correlations"] = 1
        payload["total_matching_correlations"] = 2
        payload["has_more_correlations"] = True

    with pytest.raises(ValidationError):
        V2AlertInvestigationGraphResponse(**payload)


@pytest.mark.parametrize(
    "corrupt_case",
    [
        "duplicate_alert_event",
        "contradictory_duplicate_observation_id",
        "contradictory_duplicate_ip_node",
    ],
)
def test_repository_fails_closed_on_duplicate_alert_flow_or_ip_identities(corrupt_case: str):
    statements = []
    make_repo = _make_fake_repo_with_recorded_tx(statements)

    base_alert = {
        "event_id": _EVENT_ID_1,
        "alert_definition_id": "suricata:v2-demo:1:9100001",
        "sensor_id": "suricata-demo-01",
        "ruleset_namespace": "v2-demo",
        "routing_domain_id": "demo-v2-corp",
        "src_scoped_id": "demo-v2-corp#192.0.2.10",
        "dst_scoped_id": "demo-v2-corp#198.51.100.20",
        "src_ip": "192.0.2.10",
        "dst_ip": "198.51.100.20",
        "timestamp_source": "2026-11-23T10:00:02+0000",
        "timestamp_epoch_decimal": "1795428002",
        "timestamp_epoch_ns": 1795428002_000000000,
        "protocol": "TCP",
        "src_port": 54321,
        "dst_port": 443,
        "gid": 1,
        "sid": 9100001,
        "signature": "sigA",
        "category": "cat",
        "severity": 3,
        "source_type": "suricata",
        "src_endpoints": [
            {"scoped_id": "demo-v2-corp#192.0.2.10", "address": "192.0.2.10", "routing_domain_id": "demo-v2-corp"}
        ],
        "dst_endpoints": [
            {"scoped_id": "demo-v2-corp#198.51.100.20", "address": "198.51.100.20", "routing_domain_id": "demo-v2-corp"}
        ],
        "alert_definitions": [],
    }
    base_flow = {
        "observation_id": _OBS_ID_1,
        "zeek_uid": "CZ1",
        "fo_routing_domain_id": "demo-v2-corp",
        "fo_source_type": "zeek",
        "fo_sensor_id": "zeek-demo-01",
        "fo_src_scoped_id": "demo-v2-corp#192.0.2.10",
        "fo_dst_scoped_id": "demo-v2-corp#198.51.100.20",
        "fo_src_ip": "192.0.2.10",
        "fo_dst_ip": "198.51.100.20",
        "fo_src_port": 54321,
        "fo_dst_port": 443,
        "fo_protocol": "tcp",
        "fo_service": "ssl",
        "fo_conn_state": "SF",
        "fo_start_ts": "1795428000",
        "fo_start_epoch_decimal": "1795428000",
        "fo_end_epoch_decimal": "1795428010",
        "fo_duration_decimal": "10",
        "fo_start_epoch_ns": 1795428000_000000000,
        "fo_end_epoch_ns": 1795428010_000000000,
        "orig_endpoints": [
            {"scoped_id": "demo-v2-corp#192.0.2.10", "address": "192.0.2.10", "routing_domain_id": "demo-v2-corp"}
        ],
        "resp_endpoints": [
            {"scoped_id": "demo-v2-corp#198.51.100.20", "address": "198.51.100.20", "routing_domain_id": "demo-v2-corp"}
        ],
        "edge_routing_domain_id": "demo-v2-corp",
        "correlation_method": "FIVE_TUPLE",
        "evidence_version": "1.0",
        "policy_fingerprint": _POLICY_FP,
        "evidence_digest": _DIGEST_1,
        "tuple_orientation": "FORWARD",
        "community_id_agreement": "MATCH",
        "temporal_relation": "WITHIN_INTERVAL",
        "temporal_delta_decimal": "0",
        "used_decimal_fallback": False,
        "sensor_context": "s->z",
        "verification_status": "verified",
        "last_incomplete_reason": None,
        "last_incomplete_at_utc": None,
        "decided_at_utc": "2026-11-23T10:01:00Z",
    }

    def handler(cypher, params):
        if "RETURN ae.event_id" in cypher:
            if corrupt_case == "duplicate_alert_event":
                return [base_alert, dict(base_alert, signature="sigB")]
            return [base_alert]
        if "invalid_status_count" in cypher:
            return [{"invalid_status_count": 0, "verified_count": 2, "unverified_count": 0}]
        if corrupt_case == "contradictory_duplicate_observation_id":
            conflicting_flow = dict(
                base_flow,
                zeek_uid="CZ2_CONFLICT",
                evidence_digest=_DIGEST_2,
                fo_src_ip="192.0.2.99",
                fo_src_scoped_id="demo-v2-corp#192.0.2.99",
                orig_endpoints=[
                    {"scoped_id": "demo-v2-corp#192.0.2.99", "address": "192.0.2.99", "routing_domain_id": "demo-v2-corp"}
                ],
            )
            return [base_flow, conflicting_flow]
        if corrupt_case == "contradictory_duplicate_ip_node":
            conflicting_ip_flow = dict(
                base_flow,
                observation_id=_OBS_ID_2,
                evidence_digest=_DIGEST_2,
                orig_endpoints=[
                    {"scoped_id": "demo-v2-corp#192.0.2.10", "address": "192.0.2.10", "routing_domain_id": "Demo-V2-Corp"}
                ],
            )
            return [base_flow, conflicting_ip_flow]
        return [base_flow]

    repo, _, _ = make_repo(handler)
    app = create_app()
    app.dependency_overrides[get_read_repository] = lambda: repo
    client = TestClient(app, raise_server_exceptions=False)

    res = client.get(f"/api/v1/graph/v2/alert-events/{_EVENT_ID_1}")
    assert res.status_code == 500
    assert res.json() == {"detail": "Internal server error"}


def test_repository_concurrent_read_committed_counts_and_max_50_bounding():
    statements = []
    make_repo = _make_fake_repo_with_recorded_tx(statements)

    base_alert = {
        "event_id": _EVENT_ID_1,
        "alert_definition_id": "suricata:v2-demo:1:9100001",
        "sensor_id": "suricata-demo-01",
        "ruleset_namespace": "v2-demo",
        "routing_domain_id": "demo-v2-corp",
        "src_scoped_id": "demo-v2-corp#192.0.2.10",
        "dst_scoped_id": "demo-v2-corp#198.51.100.20",
        "src_ip": "192.0.2.10",
        "dst_ip": "198.51.100.20",
        "timestamp_source": "2026-11-23T10:00:02+0000",
        "timestamp_epoch_decimal": "1795428002",
        "timestamp_epoch_ns": 1795428002_000000000,
        "protocol": "TCP",
        "src_port": 54321,
        "dst_port": 443,
        "gid": 1,
        "sid": 9100001,
        "signature": "sig",
        "category": "cat",
        "severity": 3,
        "source_type": "suricata",
        "src_endpoints": [
            {"scoped_id": "demo-v2-corp#192.0.2.10", "address": "192.0.2.10", "routing_domain_id": "demo-v2-corp"}
        ],
        "dst_endpoints": [
            {"scoped_id": "demo-v2-corp#198.51.100.20", "address": "198.51.100.20", "routing_domain_id": "demo-v2-corp"}
        ],
        "alert_definitions": [],
    }

    def _make_flow_row(idx: int):
        obs_id = f"{idx:064x}"
        return {
            "observation_id": obs_id,
            "zeek_uid": f"CZ{idx:03d}",
            "fo_routing_domain_id": "demo-v2-corp",
            "fo_source_type": "zeek",
            "fo_sensor_id": "zeek-demo-01",
            "fo_src_scoped_id": "demo-v2-corp#192.0.2.10",
            "fo_dst_scoped_id": "demo-v2-corp#198.51.100.20",
            "fo_src_ip": "192.0.2.10",
            "fo_dst_ip": "198.51.100.20",
            "fo_src_port": 50000 + idx,
            "fo_dst_port": 443,
            "fo_protocol": "tcp",
            "fo_service": "ssl",
            "fo_conn_state": "SF",
            "fo_start_ts": f"{1795428000 + idx}",
            "fo_start_epoch_decimal": f"{1795428000 + idx}",
            "fo_end_epoch_decimal": f"{1795428010 + idx}",
            "fo_duration_decimal": "10",
            "fo_start_epoch_ns": (1795428000 + idx) * 1_000_000_000,
            "fo_end_epoch_ns": (1795428010 + idx) * 1_000_000_000,
            "orig_endpoints": [
                {"scoped_id": "demo-v2-corp#192.0.2.10", "address": "192.0.2.10", "routing_domain_id": "demo-v2-corp"}
            ],
            "resp_endpoints": [
                {"scoped_id": "demo-v2-corp#198.51.100.20", "address": "198.51.100.20", "routing_domain_id": "demo-v2-corp"}
            ],
            "edge_routing_domain_id": "demo-v2-corp",
            "correlation_method": "FIVE_TUPLE",
            "evidence_version": "1.0",
            "policy_fingerprint": _POLICY_FP,
            "evidence_digest": None,
            "tuple_orientation": "FORWARD",
            "community_id_agreement": "MATCH",
            "temporal_relation": "WITHIN_INTERVAL",
            "temporal_delta_decimal": "0",
            "used_decimal_fallback": False,
            "sensor_context": "s->z",
            "verification_status": "verified",
            "last_incomplete_reason": None,
            "last_incomplete_at_utc": None,
            "decided_at_utc": "2026-11-23T10:01:00Z",
        }

    # 1. Concurrent deletion between count (3) and fetch (1 < max_correlations=25): must NOT falsely report truncation
    def h_conc_del(cypher, params):
        if "RETURN ae.event_id" in cypher:
            return [base_alert]
        if "invalid_status_count" in cypher:
            return [{"invalid_status_count": 0, "verified_count": 3, "unverified_count": 0}]
        return [_make_flow_row(1)]

    repo_del, _, q_del = make_repo(h_conc_del)
    out_del = repo_del.get_alert_event_investigation_graph(_EVENT_ID_1, max_correlations=25)
    m_del = V2AlertInvestigationGraphResponse(**out_del)
    assert m_del.returned_correlations == 1
    assert m_del.total_matching_correlations == 1
    assert m_del.has_more_correlations is False
    # Verify extended deterministic tie-breakers are present in fetch Cypher
    assert any("r.last_incomplete_at_utc" in c and "r.temporal_relation" in c for c, _ in q_del)

    # 2. Concurrent insert between count (1) and fetch (2 rows with max_correlations=1): must still report truncation
    def h_conc_ins(cypher, params):
        if "RETURN ae.event_id" in cypher:
            return [base_alert]
        if "invalid_status_count" in cypher:
            return [{"invalid_status_count": 0, "verified_count": 1, "unverified_count": 0}]
        return [_make_flow_row(1), _make_flow_row(2)]

    repo_ins, _, _ = make_repo(h_conc_ins)
    out_ins = repo_ins.get_alert_event_investigation_graph(_EVENT_ID_1, max_correlations=1)
    m_ins = V2AlertInvestigationGraphResponse(**out_ins)
    assert m_ins.returned_correlations == 1
    assert m_ins.total_matching_correlations == 2
    assert m_ins.has_more_correlations is True

    # 3. Exactly 50 correlations at max_correlations=50 (no truncation) vs 55 persisted (51 fetched -> truncated to 50)
    def h_50_exact(cypher, params):
        if "RETURN ae.event_id" in cypher:
            return [base_alert]
        if "invalid_status_count" in cypher:
            return [{"invalid_status_count": 0, "verified_count": 50, "unverified_count": 0}]
        assert params["fetch_limit"] == 51
        return [_make_flow_row(i) for i in range(1, 51)]

    repo_50, _, _ = make_repo(h_50_exact)
    m_50 = V2AlertInvestigationGraphResponse(
        **repo_50.get_alert_event_investigation_graph(_EVENT_ID_1, max_correlations=50)
    )
    assert m_50.returned_correlations == 50
    assert m_50.total_matching_correlations == 50
    assert m_50.has_more_correlations is False

    def h_55_over(cypher, params):
        if "RETURN ae.event_id" in cypher:
            return [base_alert]
        if "invalid_status_count" in cypher:
            return [{"invalid_status_count": 0, "verified_count": 55, "unverified_count": 0}]
        assert params["fetch_limit"] == 51
        return [_make_flow_row(i) for i in range(1, 52)]

    repo_55, _, _ = make_repo(h_55_over)
    m_55 = V2AlertInvestigationGraphResponse(
        **repo_55.get_alert_event_investigation_graph(_EVENT_ID_1, max_correlations=50)
    )
    assert m_55.returned_correlations == 50
    assert m_55.total_matching_correlations == 55
    assert m_55.has_more_correlations is True


def test_exact_safe_integer_boundaries_json_serialization():
    """Verify exact JSON number vs lossless string encoding at 2^53-1, 2^53, 2^53+1, and int64 max."""
    payload = _sample_linked_graph_payload()
    payload["max_correlations"] = 1
    payload["returned_correlations"] = 1
    payload["total_matching_correlations"] = 9223372036854775807
    payload["hidden_unverified_correlations"] = 9007199254740993
    payload["has_more_correlations"] = True
    payload["nodes"][0]["sid"] = 9007199254740991  # 2^53 - 1 -> stays JSON number
    payload["nodes"][0]["severity"] = 9007199254740992  # 2^53 -> serialized as string
    payload["nodes"][3]["sid"] = 9007199254740991
    payload["nodes"][3]["gid"] = 9007199254740993  # 2^53 + 1 -> serialized as string

    _, client, mock_repo = _client_with_mock_repo()
    mock_repo.get_alert_event_investigation_graph.return_value = payload

    resp = client.get(f"/api/v1/graph/v2/alert-events/{_EVENT_ID_1}", params={"max_correlations": 1})
    assert resp.status_code == 200
    raw = resp.text
    # 9007199254740991 remains exact JSON integer (unquoted)
    assert '"sid":9007199254740991' in raw
    # Values >= 9007199254740992 serialize losslessly as exact decimal strings
    assert '"severity":"9007199254740992"' in raw
    assert '"gid":"9007199254740993"' in raw
    assert '"hidden_unverified_correlations":"9007199254740993"' in raw
    assert '"total_matching_correlations":"9223372036854775807"' in raw
