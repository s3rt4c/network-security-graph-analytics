"""
Unit, repository, strict-validation, precision, and API tests for Phase 5C
V2 Read-Only Zeek FlowObservation Triage Listing (`GET /api/v1/flow-observations`).
"""

from __future__ import annotations

import ipaddress
import json
import re
from unittest.mock import MagicMock

from fastapi.testclient import TestClient
from neo4j.exceptions import AuthError, ServiceUnavailable
from pydantic import ValidationError
import pytest

from src.api.app import create_app
from src.api.dependencies import get_read_repository
from src.api.models import (
    JS_MAX_SAFE_INTEGER,
    FlowObservationTriageItemResponse,
    PaginatedResponse,
    SafePaginatedResponse,
)
from src.graph.read_repository import Neo4jReadRepository

_OBS_ID_1 = "1" * 64
_OBS_ID_2 = "2" * 64
_FLOW_KEY_1 = "a" * 64
_FLOW_KEY_2 = "b" * 64
_INT64_MIN = -(1 << 63)
_INT64_MAX = (1 << 63) - 1
_FORBIDDEN_WRITE_CYPHER_RE = re.compile(
    r"\b(CREATE|MERGE|SET|DELETE|DETACH\s+DELETE|DROP|REMOVE|CALL)\b",
    re.IGNORECASE,
)


def _sample_flow_triage_row(**overrides):
    base = {
        "observation_id": _OBS_ID_1,
        "routing_domain_id": "demo-v2-corp",
        "source_type": "zeek",
        "sensor_id": "zeek-demo-01",
        "zeek_uid": "CDemoCorpStrong01",
        "community_id": "1:g8RTrAfW0W5D3mT1i4M4X+Atwmw=",
        "src_ip": "192.0.2.10",
        "dst_ip": "198.51.100.20",
        "src_port": 54321,
        "dst_port": 443,
        "protocol": "TCP",
        "start_ts": "1795428000.123456789",
        "start_epoch_decimal": "1795428000.123456789",
        "duration_decimal": "10",
        "service": "ssl",
        "conn_state": "SF",
        "has_persisted_correlation": True,
    }
    base.update(overrides)
    return base


def _sample_cypher_flow_record(**overrides):
    """Repository-internal Cypher record including self-consistency and endpoint checks."""
    base = _sample_flow_triage_row()
    base.update(
        {
            "flow_key": _FLOW_KEY_1,
            "src_scoped_id": "demo-v2-corp#192.0.2.10",
            "dst_scoped_id": "demo-v2-corp#198.51.100.20",
            "end_ts": "1795428010.123456789",
            "end_epoch_decimal": "1795428010.123456789",
            "start_epoch_ns": 1795428000123456789,
            "end_epoch_ns": 1795428010123456789,
            "orig_bytes": 640,
            "resp_bytes": 2400,
            "orig_pkts": 7,
            "resp_pkts": 8,
            "orig_ip_bytes": 928,
            "resp_ip_bytes": 2736,
            "missed_bytes": 0,
            "history": "ShADadFf",
            "local_orig": True,
            "local_resp": False,
            "source_provenance": "phase4e-corp-zeek",
            "flow_labels": ["FlowObservation"],
            "has_duplicate_observation_id": False,
            "orig_endpoints": [
                {
                    "scoped_id": "demo-v2-corp#192.0.2.10",
                    "address": "192.0.2.10",
                    "routing_domain_id": "demo-v2-corp",
                    "labels": ["IPAddress"],
                }
            ],
            "resp_endpoints": [
                {
                    "scoped_id": "demo-v2-corp#198.51.100.20",
                    "address": "198.51.100.20",
                    "routing_domain_id": "demo-v2-corp",
                    "labels": ["IPAddress"],
                }
            ],
            "has_reversed_originator": False,
            "has_reversed_responder": False,
            "has_reversed_correlation": False,
            "has_non_alert_correlation": False,
            "has_mismatched_correlation_domain": False,
            "has_corrupt_correlation_status": False,
        }
    )
    base.update(overrides)
    return base


def _client_with_mock_repo():
    app = create_app()
    mock_repo = MagicMock(spec=Neo4jReadRepository)
    app.dependency_overrides[get_read_repository] = lambda: mock_repo
    return app, TestClient(app, raise_server_exceptions=False), mock_repo


def test_a_basic_list_returns_linked_and_unlinked_flows_and_empty_200():
    """Basic HTTP 200 list includes correlated and uncorrelated Zeek flows; empty query returns 200."""
    _, client, mock_repo = _client_with_mock_repo()

    linked = _sample_flow_triage_row(
        observation_id=_OBS_ID_1,
        zeek_uid="CDemoCorpStrong01",
        has_persisted_correlation=True,
    )
    unlinked = _sample_flow_triage_row(
        observation_id=_OBS_ID_2,
        zeek_uid="CDemoCorpOnlyFlow01",
        community_id=None,
        src_ip="203.0.113.70",
        dst_ip="203.0.113.80",
        src_port=None,
        dst_port=None,
        start_ts="2026-11-23T10:03:00+0000",
        start_epoch_decimal=None,
        duration_decimal=None,
        service=None,
        conn_state=None,
        has_persisted_correlation=False,
    )
    mock_repo.list_flow_observations.return_value = ([linked, unlinked], 2)

    resp = client.get("/api/v1/flow-observations")
    assert resp.status_code == 200
    body = resp.json()
    assert body["total"] == 2
    assert body["limit"] == 50
    assert body["offset"] == 0
    assert len(body["items"]) == 2
    assert body["items"][0]["has_persisted_correlation"] is True
    assert body["items"][1]["has_persisted_correlation"] is False
    assert body["items"][1]["community_id"] is None
    assert body["items"][1]["start_epoch_decimal"] is None
    assert body["items"][1]["duration_decimal"] is None
    assert body["items"][1]["service"] is None
    assert body["items"][1]["conn_state"] is None
    assert "start_epoch_ns" not in body["items"][0]
    assert "end_epoch_ns" not in body["items"][0]

    mock_repo.list_flow_observations.assert_called_once_with(
        routing_domain_id=None,
        sensor_id=None,
        community_id=None,
        src_ip=None,
        dst_ip=None,
        protocol=None,
        start_epoch_ns_min=None,
        start_epoch_ns_max=None,
        source_type="zeek",
        limit=50,
        offset=0,
        triage_compact=True,
    )

    mock_repo.list_flow_observations.return_value = ([], 0)
    empty_resp = client.get("/api/v1/flow-observations?routing_domain_id=nonexistent-domain")
    assert empty_resp.status_code == 200
    assert empty_resp.json() == {"items": [], "total": 0, "limit": 50, "offset": 0}


def test_b_openapi_path_ordering_and_detail_endpoint_regression():
    """OpenAPI registers static /flow-observations before /{observation_id} and detail route stays intact."""
    app, client, mock_repo = _client_with_mock_repo()

    schema = app.openapi()
    flow_paths = [p for p in schema["paths"] if p.startswith("/api/v1/flow-observations")]
    assert flow_paths.index("/api/v1/flow-observations") < flow_paths.index(
        "/api/v1/flow-observations/{observation_id}"
    )

    mock_repo.get_flow_observation.return_value = {
        "observation_id": _OBS_ID_1,
        "flow_key": _FLOW_KEY_1,
        "zeek_uid": "CDemoCorpStrong01",
        "routing_domain_id": "demo-v2-corp",
        "sensor_id": "zeek-demo-01",
        "source_type": "zeek",
        "source_provenance": None,
        "community_id": "1:g8RTrAfW0W5D3mT1i4M4X+Atwmw=",
        "src_ip": "192.0.2.10",
        "dst_ip": "198.51.100.20",
        "src_scoped_id": "demo-v2-corp#192.0.2.10",
        "dst_scoped_id": "demo-v2-corp#198.51.100.20",
        "protocol": "TCP",
        "src_port": 54321,
        "dst_port": 443,
        "start_ts": "1795428000.123456789",
        "end_ts": "1795428010.123456789",
        "start_epoch_decimal": "1795428000.123456789",
        "end_epoch_decimal": "1795428010.123456789",
        "duration_decimal": "10",
        "orig_bytes": 640,
        "resp_bytes": 2400,
        "orig_ip_bytes": 928,
        "resp_ip_bytes": 2736,
        "orig_pkts": 7,
        "resp_pkts": 8,
        "missed_bytes": 0,
        "service": "ssl",
        "conn_state": "SF",
        "history": "ShADadFf",
        "local_orig": True,
        "local_resp": False,
    }
    detail_res = client.get(f"/api/v1/flow-observations/{_OBS_ID_1}")
    assert detail_res.status_code == 200
    assert detail_res.json()["observation_id"] == _OBS_ID_1
    assert detail_res.json()["orig_bytes"] == 640
    mock_repo.get_flow_observation.assert_called_once_with(
        _OBS_ID_1, routing_domain_id=None, source_type="zeek"
    )


def test_c_query_validation_canonicalization_and_422_rejection():
    """All 10 query parameters validate fail-closed (422) and normalize deterministically."""
    _, client, mock_repo = _client_with_mock_repo()
    mock_repo.list_flow_observations.return_value = ([], 0)

    # Canonicalize mixed-case domain/sensor, uppercase protocol, compressed IPv6, case-sensitive Base64 CID
    res = client.get(
        "/api/v1/flow-observations",
        params={
            "routing_domain_id": "  CORP-VRF1  ",
            "sensor_id": "  Zeek-Edge-01  ",
            "community_id": "  1:AbCdEf+GhIj=/==  ",
            "src_ip": "  2001:0db8:0000:0000::1  ",
            "dst_ip": "  2001:db8:0:0::2  ",
            "protocol": "  tcp  ",
            "start_epoch_ns": _INT64_MIN,
            "end_epoch_ns": _INT64_MAX,
            "limit": 200,
            "offset": 0,
        },
    )
    assert res.status_code == 200
    mock_repo.list_flow_observations.assert_called_once_with(
        routing_domain_id="corp-vrf1",
        sensor_id="zeek-edge-01",
        community_id="1:AbCdEf+GhIj=/==",
        src_ip="2001:db8::1",
        dst_ip="2001:db8::2",
        protocol="TCP",
        start_epoch_ns_min=_INT64_MIN,
        start_epoch_ns_max=_INT64_MAX,
        source_type="zeek",
        limit=200,
        offset=0,
        triage_compact=True,
    )

    mock_repo.list_flow_observations.reset_mock()

    invalid_queries = [
        {"routing_domain_id": ""},
        {"routing_domain_id": "   "},
        {"routing_domain_id": "corp#1"},
        {"sensor_id": ""},
        {"sensor_id": "   "},
        {"community_id": ""},
        {"community_id": "   "},
        {"src_ip": ""},
        {"src_ip": "   "},
        {"src_ip": "not-an-ip"},
        {"src_ip": "999.0.0.1"},
        {"dst_ip": ""},
        {"dst_ip": "   "},
        {"dst_ip": "2001:db8:::1"},
        {"protocol": ""},
        {"protocol": "   "},
        {"start_epoch_ns": "not-an-int"},
        {"start_epoch_ns": str(_INT64_MIN - 1)},
        {"end_epoch_ns": str(_INT64_MAX + 1)},
        {"start_epoch_ns": "200", "end_epoch_ns": "100"},
        {"limit": "0"},
        {"limit": "201"},
        {"limit": "-5"},
        {"offset": "-1"},
        {"offset": str(_INT64_MAX + 1)},
    ]
    for params in invalid_queries:
        bad_res = client.get("/api/v1/flow-observations", params=params)
        assert bad_res.status_code == 422, f"Expected 422 for {params}, got {bad_res.status_code}"

    mock_repo.list_flow_observations.assert_not_called()


def test_d_repo_cypher_source_isolation_directional_filters_exists_ordering_and_short_circuit():
    """Repository runs read-only Cypher with source_type='zeek', directional IP, post-LIMIT EXISTS, and overflow short-circuit."""
    mock_driver = MagicMock()
    mock_session = MagicMock()
    mock_tx = MagicMock()
    mock_driver.session.return_value.__enter__.return_value = mock_session
    mock_session.execute_read.side_effect = lambda fn: fn(mock_tx)
    mock_session.execute_write.side_effect = lambda *a, **kw: (_ for _ in ()).throw(
        AssertionError("Write transaction forbidden during read-only FlowObservation triage")
    )

    repo = Neo4jReadRepository(mock_driver)

    count_res = MagicMock()
    count_res.single.return_value = {"total": 1}
    page_rec = _sample_cypher_flow_record()
    mock_tx.run.side_effect = [count_res, [page_rec]]

    items, total = repo.list_flow_observations(
        routing_domain_id=" DEMO-V2-CORP ",
        sensor_id=" Zeek-Demo-01 ",
        community_id=" 1:g8RTrAfW0W5D3mT1i4M4X+Atwmw= ",
        src_ip="192.0.2.10",
        dst_ip="198.51.100.20",
        protocol=" tcp ",
        start_epoch_ns_min=1795428000000000000,
        start_epoch_ns_max=1795428010000000000,
        limit=25,
        offset=0,
        triage_compact=True,
    )
    assert total == 1
    assert len(items) == 1
    assert set(items[0].keys()) == set(FlowObservationTriageItemResponse.model_fields.keys())
    assert "start_epoch_ns" not in items[0]
    assert "end_epoch_ns" not in items[0]
    assert "flow_key" not in items[0]
    assert mock_session.execute_read.call_count == 1
    mock_session.execute_write.assert_not_called()

    count_cypher = mock_tx.run.call_args_list[0].args[0]
    count_kwargs = mock_tx.run.call_args_list[0].kwargs
    page_cypher = mock_tx.run.call_args_list[1].args[0]

    for cypher in (count_cypher, page_cypher):
        assert not _FORBIDDEN_WRITE_CYPHER_RE.search(cypher)
        assert "OPTIONAL MATCH" not in cypher
        assert "fo.source_type = $source_type" in cypher
        assert "fo.routing_domain_id = $routing_domain_id" in cypher
        assert "fo.sensor_id = $sensor_id" in cypher
        assert "fo.community_id = $community_id" in cypher
        # Directional filters ONLY — never bidirectional OR swap
        assert "fo.src_ip = $src_ip" in cypher
        assert "fo.dst_ip = $dst_ip" in cypher
        assert "fo.src_ip = $dst_ip" not in cypher
        assert "fo.dst_ip = $src_ip" not in cypher
        assert "fo.protocol = $protocol" in cypher
        assert "fo.start_epoch_ns IS NOT NULL AND fo.start_epoch_ns >= $start_epoch_ns_min" in cypher
        assert "fo.start_epoch_ns IS NOT NULL AND fo.start_epoch_ns <= $start_epoch_ns_max" in cypher

    assert count_kwargs["source_type"] == "zeek"
    assert count_kwargs["routing_domain_id"] == "demo-v2-corp"
    assert count_kwargs["sensor_id"] == "zeek-demo-01"
    assert count_kwargs["community_id"] == "1:g8RTrAfW0W5D3mT1i4M4X+Atwmw="
    assert count_kwargs["src_ip"] == "192.0.2.10"
    assert count_kwargs["dst_ip"] == "198.51.100.20"
    assert count_kwargs["protocol"] == "TCP"

    assert "elementId(" not in page_cypher
    # Pattern comprehensions & EXISTS evaluate AFTER WITH fo ORDER BY ... SKIP $offset LIMIT $limit
    assert page_cypher.index("LIMIT $limit") < page_cypher.index("EXISTS {")
    assert "MATCH (ae:AlertEvent)-[r:CORRELATED_WITH]->(fo)" in page_cypher
    assert "ae.source_type = 'suricata'" in page_cypher
    assert "ae.routing_domain_id = fo.routing_domain_id" in page_cypher
    assert "(r.routing_domain_id IS NULL OR r.routing_domain_id = fo.routing_domain_id)" in page_cypher
    assert "r.verification_status IN ['verified', 'unverified_incomplete']" in page_cypher
    assert "ORDER BY CASE WHEN fo.start_epoch_ns IS NULL THEN 1 ELSE 0 END ASC," in page_cypher
    assert "fo.start_epoch_ns ASC," in page_cypher
    assert "fo.observation_id ASC" in page_cypher

    # Without time bounds, NULL start_epoch_ns exclusion is NOT applied
    mock_tx.run.reset_mock()
    count_zero = MagicMock()
    count_zero.single.return_value = {"total": 0}
    mock_tx.run.side_effect = [count_zero]
    assert repo.list_flow_observations(triage_compact=True) == ([], 0)
    assert "start_epoch_ns IS NOT NULL" not in mock_tx.run.call_args_list[0].args[0]
    assert mock_tx.run.call_count == 1

    # Overflow short-circuit prevents SKIP + LIMIT overflow in Neo4j
    mock_tx.run.reset_mock()
    count_one = MagicMock()
    count_one.single.return_value = {"total": 1}
    mock_tx.run.side_effect = [count_one]
    assert repo.list_flow_observations(offset=_INT64_MAX, limit=50, triage_compact=True) == ([], 1)
    assert mock_tx.run.call_count == 1

    # Backward-compatible call (triage_compact=False) still preserves 33-field shape
    mock_tx.run.reset_mock()
    count_legacy = MagicMock()
    count_legacy.single.return_value = {"total": 1}
    mock_tx.run.side_effect = [count_legacy, [_sample_cypher_flow_record()]]
    legacy_items, legacy_total = repo.list_flow_observations(limit=10)
    assert legacy_total == 1
    assert "flow_key" in legacy_items[0]
    assert "has_persisted_correlation" not in legacy_items[0]

    # Direct repository invalid arguments fail closed
    for bad_kw in (
        {"routing_domain_id": ""},
        {"routing_domain_id": "bad#domain"},
        {"sensor_id": ""},
        {"sensor_id": "   "},
        {"community_id": ""},
        {"community_id": "   "},
        {"src_ip": "not-an-ip"},
        {"dst_ip": "   "},
        {"protocol": ""},
        {"source_type": ""},
        {"start_epoch_ns_min": True},
        {"start_epoch_ns_min": 20, "start_epoch_ns_max": 10},
        {"limit": 0, "triage_compact": True},
        {"limit": 201, "triage_compact": True},
        {"offset": -1},
        {"offset": _INT64_MAX + 1},
        {"triage_compact": "yes"},
    ):
        with pytest.raises(ValueError):
            repo.list_flow_observations(**bad_kw)


def test_e_corrupt_persisted_triage_rows_and_repo_integrity_fail_closed_500():
    """Corrupt API dicts, invalid node/endpoint/correlation graph structures, and duplicate page IDs fail closed (HTTP 500)."""
    _, client, mock_repo = _client_with_mock_repo()

    corrupt_api_variants = [
        {"routing_domain_id": None},
        {"routing_domain_id": "bad#domain"},
        {"routing_domain_id": "   "},
        {"source_type": "tshark"},
        {"observation_id": "not-sha256"},
        {"zeek_uid": "   "},
        {"src_ip": "not-an-ip"},
        {"dst_ip": "2001:0db8::1"},  # non-canonical IPv6 rejected by model
        {"src_ip": "192.0.2.10", "dst_ip": "2001:db8::1"},  # mixed families
        {"src_port": 70000},
        {"dst_port": True},
        {"start_epoch_decimal": "NaN"},
        {"start_epoch_decimal": 1795428000.5},
        {"duration_decimal": "-1"},
        {"duration_decimal": "Infinity"},
        {"has_persisted_correlation": "true"},
        {"start_epoch_ns": 1795428000000000000},  # extra="forbid"
    ]
    for override in corrupt_api_variants:
        mock_repo.list_flow_observations.return_value = ([_sample_flow_triage_row(**override)], 1)
        res = client.get("/api/v1/flow-observations")
        assert res.status_code == 500, f"Expected 500 for corrupt API row {override}, got {res.status_code}"
        assert res.json() == {"detail": "Internal server error"}

    # Repository Cypher integrity checks fail closed -> sanitized HTTP 500
    mock_driver = MagicMock()
    mock_session = MagicMock()
    mock_tx = MagicMock()
    mock_driver.session.return_value.__enter__.return_value = mock_session
    mock_session.execute_read.side_effect = lambda fn: fn(mock_tx)
    repo = Neo4jReadRepository(mock_driver)

    app = create_app()
    app.dependency_overrides[get_read_repository] = lambda: repo
    repo_client = TestClient(app, raise_server_exceptions=False)

    corrupt_repo_records = [
        {"observation_id": "non-sha256"},
        {"flow_key": "non-sha256"},
        {"source_type": "tshark"},
        {"src_scoped_id": "other-domain#192.0.2.10"},
        {"dst_scoped_id": "demo-v2-corp#198.51.100.99"},
        {"src_ip": "192.0.2.10", "dst_ip": "2001:db8::1", "dst_scoped_id": "demo-v2-corp#2001:db8::1"},
        {"src_ip": "2001:0db8::1", "dst_ip": "2001:db8::2", "src_scoped_id": "demo-v2-corp#2001:db8::1", "dst_scoped_id": "demo-v2-corp#2001:db8::2"},
        {"start_epoch_decimal": "1795428000.000000000", "start_epoch_ns": 1795429999000000000},
        {"end_epoch_decimal": "1795428010.000000000", "end_epoch_ns": None},
        {"duration_decimal": "-0.5"},
        {"has_reversed_originator": True},
        {"has_reversed_responder": True},
        {"has_corrupt_correlation_status": True},
        {"has_persisted_correlation": None},
        {
            "orig_endpoints": [
                {"scoped_id": "demo-v2-corp#192.0.2.10", "address": "192.0.2.10", "routing_domain_id": "demo-v2-corp", "labels": ["IPAddress"]},
                {"scoped_id": "demo-v2-corp#192.0.2.99", "address": "192.0.2.99", "routing_domain_id": "demo-v2-corp", "labels": ["IPAddress"]},
            ]
        },
        {
            "resp_endpoints": [
                {"scoped_id": "other-domain#198.51.100.20", "address": "198.51.100.20", "routing_domain_id": "other-domain", "labels": ["IPAddress"]},
            ]
        },
        {
            "orig_endpoints": [
                {"scoped_id": "demo-v2-corp#192.0.2.10", "address": "192.0.2.10", "routing_domain_id": "demo-v2-corp", "labels": ["NotAnIP"]},
            ]
        },
    ]
    for override in corrupt_repo_records:
        count_res = MagicMock()
        count_res.single.return_value = {"total": 1}
        mock_tx.run.side_effect = [count_res, [_sample_cypher_flow_record(**override)]]
        res = repo_client.get("/api/v1/flow-observations")
        assert res.status_code == 500, f"Expected 500 for corrupt repo record {override}, got {res.status_code}"
        assert res.json() == {"detail": "Internal server error"}

    # Duplicate observation_id on the same page fails closed with 500
    count_dup = MagicMock()
    count_dup.single.return_value = {"total": 2}
    mock_tx.run.side_effect = [
        count_dup,
        [
            _sample_cypher_flow_record(observation_id=_OBS_ID_1),
            _sample_cypher_flow_record(observation_id=_OBS_ID_1),
        ],
    ]
    dup_res = repo_client.get("/api/v1/flow-observations")
    assert dup_res.status_code == 500
    assert dup_res.json() == {"detail": "Internal server error"}


def test_f_missing_driver_and_neo4j_outage_return_sanitized_503_and_405_writes_blocked():
    """Missing Neo4j driver/outages return sanitized 503; write HTTP methods return 405."""
    app_no_driver = create_app()
    app_no_driver.state.driver = None
    client_no_driver = TestClient(app_no_driver)
    res_no_drv = client_no_driver.get("/api/v1/flow-observations")
    assert res_no_drv.status_code == 503
    assert "bolt://" not in res_no_drv.text.lower()
    assert "traceback" not in res_no_drv.text.lower()

    _, client_err, mock_repo = _client_with_mock_repo()
    for exc in (
        ConnectionError("Database driver unavailable"),
        ServiceUnavailable("Routing unavailable at bolt://secret-internal:7687"),
        AuthError("Invalid neo4j password"),
    ):
        mock_repo.list_flow_observations.side_effect = exc
        res = client_err.get("/api/v1/flow-observations")
        assert res.status_code == 503
        assert "secret-internal" not in res.text
        assert "password" not in res.text

    assert client_err.post("/api/v1/flow-observations", json={}).status_code == 405
    assert client_err.put("/api/v1/flow-observations", json={}).status_code == 405
    assert client_err.patch("/api/v1/flow-observations", json={}).status_code == 405
    assert client_err.delete("/api/v1/flow-observations").status_code == 405


def test_g_safe_paginated_response_lossless_precision_and_sub_ns_valid_boundary():
    """SafeCount boundary values on total/offset serialize losslessly; Decimal precision survives verbatim."""
    app, client, mock_repo = _client_with_mock_repo()
    assert issubclass(SafePaginatedResponse, PaginatedResponse)

    schema = app.openapi()
    item_props = schema["components"]["schemas"]["FlowObservationTriageItemResponse"]["properties"]
    assert "start_epoch_ns" not in item_props
    assert "end_epoch_ns" not in item_props
    page_schema = schema["components"]["schemas"]["SafePaginatedResponse_FlowObservationTriageItemResponse_"]["properties"]
    assert {e.get("type") for e in page_schema["total"].get("anyOf", [])} == {"integer", "string"}
    assert {e.get("type") for e in page_schema["offset"].get("anyOf", [])} == {"integer", "string"}

    for raw_val, expected_type, expected_json in (
        (0, int, 0),
        (JS_MAX_SAFE_INTEGER, int, 9007199254740991),
        (JS_MAX_SAFE_INTEGER + 1, str, "9007199254740992"),
        (_INT64_MAX, str, "9223372036854775807"),
    ):
        mock_repo.list_flow_observations.return_value = (
            [
                _sample_flow_triage_row(
                    start_epoch_decimal="1795428000.1234567890123456789",
                    duration_decimal="0.0000000000000000001",
                )
            ],
            raw_val,
        )
        res = client.get("/api/v1/flow-observations", params={"offset": str(raw_val)})
        assert res.status_code == 200
        parsed = json.loads(res.text)
        assert type(parsed["total"]) is expected_type
        assert parsed["total"] == expected_json
        assert type(parsed["offset"]) is expected_type
        assert parsed["offset"] == expected_json
        assert parsed["items"][0]["start_epoch_decimal"] == "1795428000.1234567890123456789"
        assert parsed["items"][0]["duration_decimal"] == "0.0000000000000000001"
        assert "start_epoch_ns" not in parsed["items"][0]
        assert "end_epoch_ns" not in parsed["items"][0]

    # Repository accepts valid sub-nanosecond (start_epoch_ns=None) and negative pre-1970 exact decimal
    mock_driver = MagicMock()
    mock_session = MagicMock()
    mock_tx = MagicMock()
    mock_driver.session.return_value.__enter__.return_value = mock_session
    mock_session.execute_read.side_effect = lambda fn: fn(mock_tx)
    repo = Neo4jReadRepository(mock_driver)

    for rec_override in (
        {"start_epoch_decimal": "1795428000.123456789123", "start_epoch_ns": None},
        {"start_epoch_decimal": "-0.876543211", "start_epoch_ns": -876543211},
        {"start_epoch_decimal": None, "start_epoch_ns": None},
    ):
        c_res = MagicMock()
        c_res.single.return_value = {"total": 1}
        mock_tx.run.side_effect = [c_res, [_sample_cypher_flow_record(**rec_override)]]
        items, total = repo.list_flow_observations(triage_compact=True)
        assert total == 1 and len(items) == 1

    with pytest.raises(ValidationError):
        SafePaginatedResponse[FlowObservationTriageItemResponse](
            items=[], total=-1, limit=50, offset=0
        )


def test_h_review_hardening_integrity_ipv6_scope_and_corrupt_correlation_fail_closed():
    """Review hardening regressions: IPv6 scope IDs fail 422; missing endpoints, extra labels, corrupt metadata, duplicate IDs, and corrupt CORRELATED_WITH links fail closed 500."""
    _, client, mock_repo = _client_with_mock_repo()
    mock_repo.list_flow_observations.return_value = ([], 0)

    # IPv4-mapped IPv6 canonicalizes identically to Python ipaddress.ip_address (parser parity across 3.10-3.14)
    res_v4_mapped = client.get(
        "/api/v1/flow-observations",
        params={"src_ip": "::ffff:192.0.2.1", "dst_ip": "0:0:0:0:0:ffff:198.51.100.2"},
    )
    assert res_v4_mapped.status_code == 200
    assert mock_repo.list_flow_observations.call_args.kwargs["src_ip"] == str(
        ipaddress.ip_address("::ffff:192.0.2.1")
    )
    assert mock_repo.list_flow_observations.call_args.kwargs["dst_ip"] == str(
        ipaddress.ip_address("0:0:0:0:0:ffff:198.51.100.2")
    )
    mock_repo.list_flow_observations.reset_mock()

    # Equivalent hex vs dotted IPv4-mapped IPv6 forms normalize to identical canonical strings
    res_v4_hex = client.get(
        "/api/v1/flow-observations",
        params={"src_ip": "::ffff:c000:201", "dst_ip": "::ffff:c633:6402"},
    )
    assert res_v4_hex.status_code == 200
    assert mock_repo.list_flow_observations.call_args.kwargs["src_ip"] == str(
        ipaddress.ip_address("::ffff:192.0.2.1")
    )
    assert mock_repo.list_flow_observations.call_args.kwargs["dst_ip"] == str(
        ipaddress.ip_address("0:0:0:0:0:ffff:198.51.100.2")
    )
    mock_repo.list_flow_observations.reset_mock()

    # IPv6 zone/scope identifiers (%) rejected fail-closed with 422 (matching frontend validator)
    for bad_scope_ip in ("fe80::1%eth0", "fe80::1%1", "fe80::1%eth0#bad"):
        assert client.get("/api/v1/flow-observations", params={"src_ip": bad_scope_ip}).status_code == 422
        assert client.get("/api/v1/flow-observations", params={"dst_ip": bad_scope_ip}).status_code == 422
    mock_repo.list_flow_observations.assert_not_called()

    # Model also fails closed if a persisted row contains a '%' IPv6 zone identifier
    mock_repo.list_flow_observations.return_value = (
        [_sample_flow_triage_row(src_ip="fe80::1%eth0", dst_ip="fe80::2")],
        1,
    )
    assert client.get("/api/v1/flow-observations").status_code == 500

    # Repository Cypher includes post-LIMIT integrity projections without elementId
    mock_driver = MagicMock()
    mock_session = MagicMock()
    mock_tx = MagicMock()
    mock_driver.session.return_value.__enter__.return_value = mock_session
    mock_session.execute_read.side_effect = lambda fn: fn(mock_tx)
    repo = Neo4jReadRepository(mock_driver)

    with pytest.raises(ValueError, match="zone/scope"):
        repo.list_flow_observations(src_ip="fe80::1%eth0", triage_compact=True)
    with pytest.raises(ValueError, match="zone/scope"):
        repo.list_flow_observations(dst_ip="fe80::1%1", triage_compact=True)

    c_ok = MagicMock()
    c_ok.single.return_value = {"total": 1}
    mock_tx.run.side_effect = [c_ok, [_sample_cypher_flow_record()]]
    repo.list_flow_observations(triage_compact=True)
    page_cypher = mock_tx.run.call_args_list[1].args[0]
    assert "elementId(" not in page_cypher
    for expected_proj in (
        "labels(fo) AS flow_labels",
        "WHERE dup <> fo",
        "AS has_duplicate_observation_id",
        "MATCH (fo)-[:CORRELATED_WITH]->()",
        "AS has_reversed_correlation",
        "WHERE NOT other:AlertEvent",
        "AS has_non_alert_correlation",
        "AND r.routing_domain_id <> fo.routing_domain_id",
        "AS has_mismatched_correlation_domain",
    ):
        assert expected_proj in page_cypher
        assert page_cypher.index("LIMIT $limit") < page_cypher.index(expected_proj)

    # Every confirmed repository corruption case fails closed with sanitized HTTP 500
    app = create_app()
    app.dependency_overrides[get_read_repository] = lambda: repo
    repo_client = TestClient(app, raise_server_exceptions=False)

    hardening_corrupt_records = [
        {"orig_endpoints": []},
        {"orig_endpoints": None},
        {"resp_endpoints": []},
        {"resp_endpoints": None},
        {
            "orig_endpoints": [
                {
                    "scoped_id": "demo-v2-corp#192.0.2.10",
                    "address": "192.0.2.10",
                    "routing_domain_id": "demo-v2-corp",
                    "labels": ["IPAddress", "AlertEvent"],
                }
            ]
        },
        {"flow_labels": ["FlowObservation", "AlertEvent"]},
        {"source_provenance": 12345},
        {"source_provenance": "   "},
        {"source_provenance": " untrimmed "},
        {"end_ts": 999},
        {"end_ts": "   "},
        {
            "start_epoch_decimal": "1795428020",
            "start_epoch_ns": 1795428020000000000,
            "end_epoch_decimal": "1795428010",
            "end_epoch_ns": 1795428010000000000,
        },
        {"has_duplicate_observation_id": True},
        {"has_reversed_correlation": True},
        {"has_non_alert_correlation": True},
        {"has_mismatched_correlation_domain": True},
    ]
    for override in hardening_corrupt_records:
        c_rec = MagicMock()
        c_rec.single.return_value = {"total": 1}
        mock_tx.run.side_effect = [c_rec, [_sample_cypher_flow_record(**override)]]
        res = repo_client.get("/api/v1/flow-observations")
        assert res.status_code == 500, f"Expected 500 for {override}, got {res.status_code}"
        assert res.json() == {"detail": "Internal server error"}
