"""
Regression tests for the reserved V2 source_provenance value "null" (audit finding F16).

The identity payloads encode a missing source_provenance as the string "null", so a source whose real
value is exactly "null" would share an identity with an unlabelled one. New V2 input must refuse it.
All records are synthetic.
"""

import dataclasses
from unittest.mock import MagicMock

from fastapi.testclient import TestClient
import pytest

from src.anomaly.dataset import iter_zeek_labeled_conn_lines, stream_zeek_labeled_conn_file
from src.api.app import create_app
from src.api.dependencies import get_read_repository
from src.graph.read_repository import Neo4jReadRepository
from src.graph.repository import (
    Neo4jRepository,
    suricata_alert_to_payload,
    zeek_observation_to_payload,
)
from src.ingestion.suricata_eve_parser import iter_suricata_eve_alert_lines, stream_suricata_eve_alerts
from src.ingestion.v2_models import compute_alert_event_id, compute_observation_id
from src.ingestion.zeek_conn_parser import iter_zeek_conn_lines, stream_zeek_conn_file
from src.services.suricata_ingestion import ingest_suricata_eve_file
from src.services.zeek_ingestion import ingest_zeek_conn_file
from tests.test_api_v2_flow_triage import _sample_cypher_flow_record
from tests.test_suricata_alert_persistence import _make_alert_obs
from tests.test_zeek_flow_persistence import _make_observation

RESERVED = ("null", "  null  ", "\tnull\n")
UNAFFECTED = ("NULL", "Null", "nullable", "null-1", "batch-1")
MESSAGE = "source_provenance 'null' is reserved"


def _observation_id(provenance):
    return compute_observation_id("zeek", "s1", "CUID1", "1725148800.5", "f" * 64, provenance)


def _alert_event_id(provenance):
    return compute_alert_event_id(
        "suricata",
        "s1",
        "r1",
        "2026-11-20T14:15:30.123456+0000",
        "suricata:et-open:1:100",
        "f" * 64,
        provenance,
    )


# Captured from the code before this rule existed: (provenance, observation_id, alert_event_id).
_MISSING = (
    "186f798690cb899bee6ee5a6819bf910ccafc039dd5a25a3bc67c9eab3b6d793",
    "58a9c958e3f713a9d3fe58674b5135cbd81ade9157fdecdd0d7e4812dd85cdb4",
)
GOLDEN = (
    (None, *_MISSING),
    ("", *_MISSING),
    ("   ", *_MISSING),
    (
        "batch-1",
        "ebafbc5353e0c9a2fd317f1ce5ae95c74e3a12f9833cab651415778133f6a7d3",
        "80ee0cc7c328ccb8843c02374cf7df91b91fcd047146d8c7d41421f2ca950fdc",
    ),
    (
        "  batch-1  ",
        "ebafbc5353e0c9a2fd317f1ce5ae95c74e3a12f9833cab651415778133f6a7d3",
        "80ee0cc7c328ccb8843c02374cf7df91b91fcd047146d8c7d41421f2ca950fdc",
    ),
    (
        "NULL",
        "fb1c4eb4629a1518457f0cad51d40d420742fb75ae3a70756616d378f03185d5",
        "6a6728763a930d9dae5314cc715766b6cbd5a784ce8fd2f4509dffd0fa30698b",
    ),
    (
        "Null",
        "9222e54b8f0f986cf914eb8c1dd81790279fe0be0cd40514979138b95ccf5e4f",
        "38e28850ca42b3d068ae12eac69ad2d2d459acd805f4bd111ccc9b21476d31dd",
    ),
    (
        "nullable",
        "64e2182e9dcdc41cf5fcc248c1a638b35e3dc8af383bc3bc2e4c0a855ad57431",
        "a04b114c7c2fa60007acbedb0e92545e61f9b04e1a4d02d1e8de2a5c2b229a7b",
    ),
    (
        "null-1",
        "04aff21fa22e8a34b13fc0db00cad26a8bdd4ccd1022d5931703ae4702ab4055",
        "147c7bea82f515c0d1c19344864321258422981d133542acec45810a2f0de29a",
    ),
)


@pytest.mark.parametrize("provenance, observation_id, alert_event_id", GOLDEN)
def test_existing_identities_are_unchanged(provenance, observation_id, alert_event_id):
    assert _observation_id(provenance) == observation_id
    assert _alert_event_id(provenance) == alert_event_id


@pytest.mark.parametrize("compute", (_observation_id, _alert_event_id))
@pytest.mark.parametrize("provenance", RESERVED)
def test_identity_helpers_reject_reserved_value(compute, provenance):
    with pytest.raises(ValueError, match=MESSAGE):
        compute(provenance)


def _zeek_lines(provenance):
    return iter_zeek_conn_lines([], sensor_id="s1", source_provenance=provenance)


def _suricata_lines(provenance):
    return iter_suricata_eve_alert_lines(
        [], sensor_id="s1", ruleset_namespace="et-open", log_source_id="eve-1",
        source_provenance=provenance,
    )


def _labeled_lines(provenance):
    return iter_zeek_labeled_conn_lines([], capture_id="cap-01", source_provenance=provenance)


# Files do not exist: the rule must fire on configuration, before any file is opened.
def _zeek_file(provenance):
    return stream_zeek_conn_file("missing.log", sensor_id="s1", source_provenance=provenance)


def _suricata_file(provenance):
    return stream_suricata_eve_alerts(
        "missing.json", sensor_id="s1", ruleset_namespace="et-open", log_source_id="eve-1",
        source_provenance=provenance,
    )


def _labeled_file(provenance):
    return stream_zeek_labeled_conn_file("missing.log", capture_id="cap-01", source_provenance=provenance)


@pytest.mark.parametrize(
    "open_stream",
    (_zeek_lines, _suricata_lines, _labeled_lines, _zeek_file, _suricata_file, _labeled_file),
)
@pytest.mark.parametrize("provenance", RESERVED)
def test_parser_configuration_rejects_reserved_value(open_stream, provenance):
    with pytest.raises(ValueError, match=MESSAGE):
        open_stream(provenance)


@pytest.mark.parametrize("open_stream", (_zeek_lines, _suricata_lines, _labeled_lines))
@pytest.mark.parametrize("provenance", (None, "", "   ", *UNAFFECTED))
def test_parser_configuration_still_accepts_other_values(open_stream, provenance):
    assert list(open_stream(provenance)) == []


def _ingest_zeek(driver):
    ingest_zeek_conn_file("missing.log", sensor_id="s1", source_provenance=" null ", driver=driver)


def _ingest_suricata(driver):
    ingest_suricata_eve_file(
        "missing.json", sensor_id="s1", ruleset_namespace="et-open", log_source_id="eve-1",
        source_provenance=" null ", driver=driver,
    )


@pytest.mark.parametrize("ingest", (_ingest_zeek, _ingest_suricata))
def test_ingestion_services_reject_reserved_value_before_touching_neo4j(ingest):
    driver = MagicMock()

    with pytest.raises(ValueError, match=MESSAGE):
        ingest(driver)

    assert driver.mock_calls == []


@pytest.mark.parametrize(
    "make_record, to_payload, write_method, write_result",
    [
        (_make_observation, zeek_observation_to_payload, "write_zeek_observations", (2, 0)),
        (_make_alert_obs, suricata_alert_to_payload, "write_suricata_alert_events", (2, 0, 1, 0)),
    ],
)
@pytest.mark.parametrize("provenance", RESERVED)
def test_direct_persistence_rejects_whole_batch_before_any_write(
    make_record, to_payload, write_method, write_result, provenance
):
    valid = make_record()
    reserved = dataclasses.replace(make_record(), source_provenance=provenance)
    driver = MagicMock()
    session = driver.session.return_value.__enter__.return_value
    session.execute_write.return_value = write_result

    with pytest.raises(ValueError, match=MESSAGE):
        to_payload(reserved)
    with pytest.raises(ValueError, match=MESSAGE):
        getattr(Neo4jRepository(driver, batch_size=10), write_method)([valid, reserved])

    session.execute_write.assert_not_called()
    session.run.assert_not_called()


@pytest.mark.parametrize(
    "make_record, to_payload",
    [(_make_observation, zeek_observation_to_payload), (_make_alert_obs, suricata_alert_to_payload)],
)
@pytest.mark.parametrize("provenance", (None, "", "   ", *UNAFFECTED))
def test_direct_persistence_keeps_other_values_as_given(make_record, to_payload, provenance):
    record = dataclasses.replace(make_record(), source_provenance=provenance)
    before = to_payload(dataclasses.replace(make_record(), source_provenance="x"))
    payload = to_payload(record)

    assert payload.keys() == before.keys()
    assert payload["source_provenance"] == (provenance.strip() or None if provenance else None)


def test_stored_reserved_value_is_still_readable():
    """Records written before this rule are not migrated; the flow detail endpoint must still serve them."""
    payload = zeek_observation_to_payload(_make_observation())
    payload["source_provenance"] = "null"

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
    tx.run.return_value.single.return_value = row
    driver = MagicMock()
    driver.session.return_value.__enter__.return_value.execute_read.side_effect = lambda fn: fn(tx)
    app = create_app()
    app.dependency_overrides[get_read_repository] = lambda: Neo4jReadRepository(driver)

    response = TestClient(app, raise_server_exceptions=False).get(
        f"/api/v1/flow-observations/{payload['observation_id']}"
    )

    assert response.status_code == 200
    assert response.json()["source_provenance"] == "null"
