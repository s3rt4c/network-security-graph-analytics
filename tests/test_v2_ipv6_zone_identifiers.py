"""
Regression tests for the shared V2 rule that rejects IPv6 zone identifiers (audit finding F02).

The flow triage reader and API models reject '%' in stored endpoints, so one accepted record could
fail a whole GET /api/v1/flow-observations page. V2 parsers and V2 persistence must refuse it first.
All records are synthetic.
"""

import json
from unittest.mock import MagicMock

from fastapi.testclient import TestClient
import pytest

from src.anomaly.dataset import iter_zeek_labeled_conn_lines
from src.api.dependencies import get_read_repository
from src.api.app import create_app
from src.graph.read_repository import Neo4jReadRepository
from src.graph.repository import (
    Neo4jRepository,
    _traffic_record_to_payload,
    suricata_alert_to_payload,
    zeek_observation_to_payload,
)
from src.ingestion.models import TrafficRecord, canonicalize_ip
from src.ingestion.suricata_eve_parser import parse_suricata_eve_alert_file
from src.ingestion.v2_models import scoped_ip_id
from src.ingestion.zeek_conn_parser import parse_zeek_conn_file
from tests.test_api_v2_flow_triage import _sample_cypher_flow_record
from tests.test_suricata_alert_persistence import _make_alert_obs
from tests.test_zeek_flow_persistence import _make_observation

ZONED_ADDRESSES = ("fe80::1%eth0", "fe80::1%1")
ENDPOINTS = ("src_ip", "dst_ip")
PEER = "fe80::2"

# Source forms; stored values are their canonical forms.
ACCEPTED_PAIRS = (
    ("192.0.2.10", "198.51.100.20"),
    ("2001:0db8:0000:0000:0000:0000:0000:0001", "2001:DB8::2"),
    ("fe80::1", "ff02::1"),
    ("::ffff:192.0.2.1", "::ffff:c633:6402"),
    ("  192.0.2.11  ", "198.51.100.21"),
)


def _pair(endpoint: str, address: str) -> tuple[str, str]:
    return (address, PEER) if endpoint == "src_ip" else (PEER, address)


def _zeek_line(uid: str, src: str, dst: str) -> str:
    return json.dumps(
        {
            "ts": "1725148800.5",
            "uid": uid,
            "id.orig_h": src,
            "id.orig_p": 50000,
            "id.resp_h": dst,
            "id.resp_p": 443,
            "proto": "tcp",
        }
    )


def _suricata_line(sid: int, src: str, dst: str) -> str:
    return json.dumps(
        {
            "timestamp": "2026-11-20T14:15:30.123456+0000",
            "event_type": "alert",
            "src_ip": src,
            "src_port": 50000,
            "dest_ip": dst,
            "dest_port": 443,
            "proto": "TCP",
            "alert": {"signature_id": sid, "gid": 1, "rev": 1},
        }
    )


@pytest.mark.parametrize("endpoint", ENDPOINTS)
@pytest.mark.parametrize("address", ZONED_ADDRESSES)
def test_zeek_parser_skips_only_the_zoned_record(tmp_path, endpoint, address):
    path = tmp_path / "conn.log"
    path.write_text(
        "\n".join(
            [
                _zeek_line("CBefore", "fe80::1", PEER),
                _zeek_line("CZoned", *_pair(endpoint, address)),
                _zeek_line("CAfter", "192.0.2.10", "198.51.100.20"),
            ]
        ),
        encoding="utf-8",
    )

    records, summary = parse_zeek_conn_file(path, sensor_id="s1")

    assert [r.zeek_uid for r in records] == ["CBefore", "CAfter"]
    assert (summary.total_raw_records, summary.valid_records, summary.skipped_records) == (3, 2, 1)
    assert summary.warning_counts == {f"invalid_{endpoint}": 1}


@pytest.mark.parametrize("endpoint", ENDPOINTS)
@pytest.mark.parametrize("address", ZONED_ADDRESSES)
def test_suricata_parser_skips_only_the_zoned_record(tmp_path, endpoint, address):
    path = tmp_path / "eve.json"
    path.write_text(
        "\n".join(
            [
                _suricata_line(1, "fe80::1", PEER),
                _suricata_line(2, *_pair(endpoint, address)),
                _suricata_line(3, "192.0.2.10", "198.51.100.20"),
            ]
        ),
        encoding="utf-8",
    )

    records, summary = parse_suricata_eve_alert_file(
        path, sensor_id="s1", ruleset_namespace="et-open", log_source_id="eve-1"
    )

    assert [r.sid for r in records] == [1, 3]
    assert (summary.total_raw_records, summary.valid_records, summary.skipped_records) == (3, 2, 1)
    assert summary.warning_counts == {f"invalid_{endpoint}": 1}


@pytest.mark.parametrize("endpoint", ENDPOINTS)
@pytest.mark.parametrize("address", ZONED_ADDRESSES)
@pytest.mark.parametrize(
    "make_record, write_method, write_result",
    [
        (_make_observation, "write_zeek_observations", (2, 0)),
        (_make_alert_obs, "write_suricata_alert_events", (2, 0, 1, 0)),
    ],
)
def test_direct_persistence_rejects_whole_batch_before_any_write(
    make_record, write_method, write_result, address, endpoint
):
    """A self-consistent zoned record (matching scoped IDs and flow_key) is refused with its batch."""
    src, dst = _pair(endpoint, address)
    valid = make_record()
    zoned = make_record(src_ip=src, dst_ip=dst)
    driver = MagicMock()
    session = driver.session.return_value.__enter__.return_value
    session.execute_write.return_value = write_result

    with pytest.raises(ValueError, match=f"Invalid {endpoint} .*zone identifier"):
        getattr(Neo4jRepository(driver, batch_size=10), write_method)([valid, zoned])

    session.execute_write.assert_not_called()
    session.run.assert_not_called()


@pytest.mark.parametrize("src, dst", ACCEPTED_PAIRS)
def test_accepted_endpoint_forms_pass_triage_reader_and_api(tmp_path, src, dst):
    """Whatever the Zeek path accepts and would store must be served by the flow triage endpoint."""
    path = tmp_path / "conn.log"
    path.write_text(_zeek_line("CAccepted", src, dst), encoding="utf-8")
    records, _ = parse_zeek_conn_file(path, sensor_id="s1", routing_domain_id="corp")
    payload = zeek_observation_to_payload(records[0])
    assert (payload["src_ip"], payload["dst_ip"]) == (canonicalize_ip(src), canonicalize_ip(dst))

    def _endpoint(side: str) -> list[dict]:
        return [
            {
                "scoped_id": payload[f"{side}_scoped_id"],
                "address": payload[f"{side}_ip"],
                "routing_domain_id": payload["routing_domain_id"],
                "labels": ["IPAddress"],
            }
        ]

    row = _sample_cypher_flow_record(
        **payload, orig_endpoints=_endpoint("src"), resp_endpoints=_endpoint("dst")
    )
    tx = MagicMock()
    count = MagicMock()
    count.single.return_value = {"total": 1}
    tx.run.side_effect = [count, [row]]
    driver = MagicMock()
    driver.session.return_value.__enter__.return_value.execute_read.side_effect = lambda fn: fn(tx)
    app = create_app()
    app.dependency_overrides[get_read_repository] = lambda: Neo4jReadRepository(driver)

    response = TestClient(app, raise_server_exceptions=False).get("/api/v1/flow-observations")

    assert response.status_code == 200
    item = response.json()["items"][0]
    assert (item["src_ip"], item["dst_ip"]) == (payload["src_ip"], payload["dst_ip"])


@pytest.mark.parametrize("src, dst", ACCEPTED_PAIRS)
def test_accepted_endpoint_forms_still_build_suricata_payloads(src, dst):
    payload = suricata_alert_to_payload(_make_alert_obs(src_ip=src, dst_ip=dst))
    assert (payload["src_ip"], payload["dst_ip"]) == (canonicalize_ip(src), canonicalize_ip(dst))


def test_v1_and_shared_identity_helpers_keep_their_zone_behaviour():
    """scoped_ip_id is shared with V1 writes and the schema migration, so the V2 rule must not live there."""
    assert scoped_ip_id("corp", "fe80::1%eth0") == "corp#fe80::1%eth0"
    assert canonicalize_ip("FE80::1%eth0") == "fe80::1%eth0"
    record = TrafficRecord(
        eth_src_resolved="a",
        eth_dst_resolved="b",
        ip_src="fe80::1%eth0",
        ip_dst=PEER,
        protocol="TCP",
        src_port=1,
        dst_port=2,
    )
    assert _traffic_record_to_payload(record)["src_scoped_id"] == "default#fe80::1%eth0"


def test_offline_anomaly_dataset_keeps_zoned_records_but_they_cannot_be_persisted():
    """The offline dataset reader never writes to Neo4j; the persistence rule covers its records too."""
    stream = iter_zeek_labeled_conn_lines(
        [_zeek_line("CPlain", "fe80::1", PEER), _zeek_line("CZoned", "fe80::1%eth0", PEER)],
        capture_id="cap-01",
    )
    plain, zoned = list(stream)

    assert zoned.src_ip == "fe80::1%eth0"
    assert zoned.flow_key != plain.flow_key
    zeek_observation_to_payload(plain)
    with pytest.raises(ValueError, match="zone identifier"):
        zeek_observation_to_payload(zoned)
