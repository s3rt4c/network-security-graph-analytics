"""
Unit and security regression tests for Phase 5A shared V2 demo helpers and interactive demo CLI (`scripts/v2_demo.py`).

Tests loopback-only URI checks (including path/query/fragment/whitespace rejection),
unexpected target DB rejection (env and live `CALL db.info()`), missing credentials,
disposable-target confirmation, strict manifest schema/checksum/bundle/replay validation,
cross-process advisory locking, collision & external-relationship rejection, read-only
`status` invariants, incremental manifest ownership on partial failure, event-ID-scoped
correlation, owned-only non-DETACH cleanup safety, and real CLI subprocess invocation.
"""

from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace
from typing import Any, Dict, List, Optional
from unittest.mock import MagicMock

from neo4j.exceptions import ServiceUnavailable
import pytest

from src.services.v2_demo_helpers import (
    DEMO_BRANCH_DOMAIN,
    DEMO_CORP_DOMAIN,
    DemoCollisionError,
    DemoConcurrencyError,
    DemoManifestError,
    cleanup_owned_entities,
    compute_manifest_checksum,
    demo_lifecycle_lock,
    load_and_validate_manifest,
    precompute_demo_bundle,
    validate_demo_target_database,
    validate_disposable_neo4j_uri,
    write_manifest_atomic,
)

_REPO_ROOT = Path(__file__).resolve().parent.parent
_DEMO_CLI_PATH = _REPO_ROOT / "scripts" / "v2_demo.py"


def _load_demo_cli():
    spec = importlib.util.spec_from_file_location("v2_demo_cli_under_test", _DEMO_CLI_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


_cli = _load_demo_cli()


def _build_valid_manifest_payload(
    bundle: Dict[str, Any],
    *,
    uri: str = "bolt://localhost:17687",
    database: str = "neo4j",
    db_id: Optional[str] = "mock-db-uuid-1",
    seed_mode: str = "baseline",
    complete: bool = True,
    completed_steps: Optional[List[str]] = None,
) -> Dict[str, Any]:
    obs_ids = bundle["all_obs_ids"] if seed_mode == "with_unverified" else bundle["baseline_obs_ids"]
    ip_ids = bundle["all_scoped_ids"] if seed_mode == "with_unverified" else bundle["baseline_scoped_ids"]
    return {
        "fixture_fingerprint": bundle["fixture_fingerprint"],
        "neo4j_uri": uri,
        "neo4j_database": database,
        "neo4j_db_id": db_id,
        "seed_mode": seed_mode,
        "complete": complete,
        "failed_step": None,
        "completed_steps": completed_steps if completed_steps is not None else ["corp_zeek"],
        "flow_digests": {oid: bundle["flow_expectations"][oid]["payload_digest"] for oid in obs_ids},
        "alert_digests": {eid: bundle["alert_expectations"][eid]["payload_digest"] for eid in bundle["event_ids"]},
        "definition_ids": list(bundle["def_ids"]),
        "scoped_ip_ids": list(ip_ids),
        "domain_ids": list(bundle["domain_ids"]),
        "preexisting_definition_ids": [],
        "preexisting_scoped_ip_ids": [],
        "preexisting_domain_ids": [],
    }


@pytest.mark.parametrize(
    "uri",
    [
        "bolt://localhost:7687",
        "bolt://localhost:17687",
        "bolt://127.0.0.1:17687",
        "neo4j://[::1]:7687",
        "bolt+s://localhost:7687",
        "bolt+ssc://127.0.0.1:7687",
        "neo4j+s://localhost:7687",
        "neo4j+ssc://[::1]:7687",
    ],
)
def test_loopback_uri_acceptance(uri: str):
    assert validate_disposable_neo4j_uri(uri) == uri


@pytest.mark.parametrize(
    "bad_uri",
    [
        "",
        "   ",
        "bolt://db.prod.internal:7687",
        "bolt://neo4j-test.internal:7687",
        "neo4j+s://abcd1234.databases.neo4j.io",
        "bolt://192.168.10.20:7687",
        "bolt://0.0.0.0:7687",
        "bolt://neo4j:password@localhost:17687",
        "bolt://@localhost:17687",
        "http://localhost:7474",
        "bolt://localhost:99999",
        "bolt://localhost:7687/evilpath",
        "bolt://localhost:7687?routing=evil",
        "bolt://localhost:7687#frag",
        "bolt://local host:7687",
    ],
)
def test_unsafe_uri_rejected_before_driver_connect(
    bad_uri: str,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
):
    with pytest.raises(RuntimeError):
        validate_disposable_neo4j_uri(bad_uri)

    monkeypatch.setenv("NEO4J_URI", bad_uri)
    monkeypatch.setenv("NEO4J_USERNAME", "neo4j")
    monkeypatch.setenv("NEO4J_PASSWORD", "test-pw")
    monkeypatch.setenv("V2_DEMO_ALLOW_DISPOSABLE_DB", "1")
    driver_spy = MagicMock()
    monkeypatch.setattr(_cli.GraphDatabase, "driver", driver_spy)

    rc = _cli.main(["seed", "--json"])
    assert rc == 1
    driver_spy.assert_not_called()
    out = json.loads(capsys.readouterr().out)
    assert out["status"] == "error"


def test_unexpected_target_database_and_missing_credentials_fail_closed(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
):
    assert validate_demo_target_database(None) == "neo4j"
    assert validate_demo_target_database("") == "neo4j"
    assert validate_demo_target_database("Neo4j") == "neo4j"
    with pytest.raises(RuntimeError, match="unexpected Neo4j database"):
        validate_demo_target_database("analytics_prod")
    with pytest.raises(RuntimeError, match="non-string"):
        validate_demo_target_database(True)  # type: ignore[arg-type]

    driver_spy = MagicMock()
    monkeypatch.setattr(_cli.GraphDatabase, "driver", driver_spy)

    monkeypatch.delenv("NEO4J_URI", raising=False)
    monkeypatch.setenv("NEO4J_USERNAME", "neo4j")
    monkeypatch.setenv("NEO4J_PASSWORD", "pw")
    assert _cli.main(["status", "--json"]) == 1
    driver_spy.assert_not_called()
    capsys.readouterr()

    monkeypatch.setenv("NEO4J_URI", "bolt://localhost:17687")
    monkeypatch.delenv("NEO4J_PASSWORD", raising=False)
    assert _cli.main(["status", "--json"]) == 1
    driver_spy.assert_not_called()
    capsys.readouterr()

    monkeypatch.setenv("NEO4J_PASSWORD", "pw")
    monkeypatch.setenv("NEO4J_DATABASE", "prod_db")
    monkeypatch.setenv("V2_DEMO_ALLOW_DISPOSABLE_DB", "1")
    assert _cli.main(["seed", "--json"]) == 1
    driver_spy.assert_not_called()


def test_disposable_target_confirmation_required_for_mutating_commands(
    monkeypatch: pytest.MonkeyPatch,
):
    monkeypatch.setenv("NEO4J_URI", "bolt://localhost:17687")
    monkeypatch.setenv("NEO4J_USERNAME", "neo4j")
    monkeypatch.setenv("NEO4J_PASSWORD", "pw")
    monkeypatch.delenv("V2_DEMO_ALLOW_DISPOSABLE_DB", raising=False)
    monkeypatch.delenv("NEO4J_DATABASE", raising=False)

    driver_spy = MagicMock()
    monkeypatch.setattr(_cli.GraphDatabase, "driver", driver_spy)

    assert _cli.main(["seed"]) == 1
    assert _cli.main(["cleanup"]) == 1
    driver_spy.assert_not_called()

    monkeypatch.setattr(
        _cli,
        "run_cleanup",
        lambda **kw: {
            "command": "cleanup",
            "status": "ok",
            "already_clean": True,
            "neo4j_uri": "bolt://localhost:17687",
            "neo4j_database": "neo4j",
            "manifest_path": "m.json",
            "manifest_removed": False,
            "deleted": {
                "alerts_deleted": 0,
                "flows_deleted": 0,
                "definitions_deleted": 0,
                "ips_deleted": 0,
                "domains_deleted": 0,
            },
        },
    )
    assert _cli.main(["cleanup", "--confirm-disposable-target"]) == 0
    assert _cli.main(["--confirm-disposable-target", "cleanup"]) == 0


def test_exact_demo_fixture_id_discovery_from_real_parsers():
    bundle = precompute_demo_bundle()
    assert len(bundle["baseline_obs_ids"]) == 8
    assert len(bundle["all_obs_ids"]) == 9
    assert len(bundle["rival_obs_ids"]) == 1
    assert len(bundle["event_ids"]) == 7
    assert len(bundle["def_ids"]) == 6
    assert bundle["domain_ids"] == [DEMO_BRANCH_DOMAIN, DEMO_CORP_DOMAIN]
    assert bundle["scenario_a"].sid == 9100001
    assert bundle["scenario_b"].sid == 9100002
    assert bundle["scenario_e"].sid == 9100005
    assert bundle["flow_a"].zeek_uid == "CDemoCorpStrong01"
    assert bundle["flow_ef"].zeek_uid == "CDemoCorpLifecycle01"
    assert bundle["rival_flow"].zeek_uid == "CDemoCorpLifecycleRival02"
    assert len(bundle["flow_expectations"][bundle["flow_a"].observation_id]["payload_digest"]) == 64
    assert len(bundle["alert_expectations"][bundle["scenario_a"].event_id]["payload_digest"]) == 64
    assert len(bundle["fixture_fingerprint"]) == 64


def test_argument_ordering_variants():
    parser = _cli.build_arg_parser()

    a1 = parser.parse_args(["seed", "--include-unverified", "--confirm-disposable-target", "--json"])
    assert a1.command == "seed"
    assert a1.include_unverified is True
    assert a1.confirm_disposable_target is True
    assert a1.json is True

    a2 = parser.parse_args(
        ["--json", "--confirm-disposable-target", "--manifest-path", "custom.json", "seed"]
    )
    assert a2.command == "seed"
    assert a2.include_unverified is False
    assert a2.confirm_disposable_target is True
    assert a2.json is True
    assert a2.manifest_path == "custom.json"

    a3 = parser.parse_args(["--json", "status"])
    assert a3.command == "status"
    assert a3.json is True

    a4 = parser.parse_args(["cleanup", "--confirm-disposable-target", "--json"])
    assert a4.command == "cleanup"
    assert a4.confirm_disposable_target is True
    assert a4.json is True


def test_manifest_integrity_tamper_forged_ids_duplicate_keys_and_replay_rejected(tmp_path: Path):
    bundle = precompute_demo_bundle()
    manifest_path = tmp_path / ".v2_demo_manifest.json"
    record = write_manifest_atomic(
        manifest_path,
        _build_valid_manifest_payload(bundle, db_id="db-instance-alpha"),
    )
    loaded = load_and_validate_manifest(
        manifest_path,
        expected_uri="bolt://localhost:17687",
        expected_db_id="db-instance-alpha",
        expected_bundle=bundle,
    )
    assert loaded["manifest_digest"] == record["manifest_digest"]

    # URI mismatch
    with pytest.raises(DemoManifestError, match="URI mismatch"):
        load_and_validate_manifest(
            manifest_path,
            expected_uri="bolt://127.0.0.1:7687",
            expected_db_id="db-instance-alpha",
            expected_bundle=bundle,
        )

    # Manifest replay against different Neo4j container UUID on same localhost URI
    with pytest.raises(DemoManifestError, match="database instance ID mismatch"):
        load_and_validate_manifest(
            manifest_path,
            expected_uri="bolt://localhost:17687",
            expected_db_id="db-instance-beta",
            expected_bundle=bundle,
        )

    # Tamper without recomputing checksum
    tampered = dict(loaded)
    tampered["complete"] = False
    manifest_path.write_text(json.dumps(tampered), encoding="utf-8")
    with pytest.raises(DemoManifestError, match="checksum mismatch"):
        load_and_validate_manifest(
            manifest_path,
            expected_uri="bolt://localhost:17687",
            expected_db_id="db-instance-alpha",
            expected_bundle=bundle,
        )

    # Forged manifest WITH recomputed valid SHA-256 checksum adding non-demo entity IDs -> REJECTED!
    forged_alert = _build_valid_manifest_payload(bundle, db_id="db-instance-alpha")
    forged_alert["alert_digests"]["a" * 64] = "b" * 64
    write_manifest_atomic(manifest_path, forged_alert)
    with pytest.raises(DemoManifestError, match="non-demo event_id"):
        load_and_validate_manifest(
            manifest_path,
            expected_uri="bolt://localhost:17687",
            expected_db_id="db-instance-alpha",
            expected_bundle=bundle,
        )

    forged_domain = _build_valid_manifest_payload(bundle, db_id="db-instance-alpha")
    forged_domain["domain_ids"].append("prod-customer-domain")
    write_manifest_atomic(manifest_path, forged_domain)
    with pytest.raises(DemoManifestError, match="disallowed or non-demo ID"):
        load_and_validate_manifest(
            manifest_path,
            expected_uri="bolt://localhost:17687",
            expected_db_id="db-instance-alpha",
            expected_bundle=bundle,
        )

    forged_digest = _build_valid_manifest_payload(bundle, db_id="db-instance-alpha")
    first_oid = bundle["baseline_obs_ids"][0]
    forged_digest["flow_digests"][first_oid] = "0" * 64
    write_manifest_atomic(manifest_path, forged_digest)
    with pytest.raises(DemoManifestError, match="payload_digest mismatch"):
        load_and_validate_manifest(
            manifest_path,
            expected_uri="bolt://localhost:17687",
            expected_db_id="db-instance-alpha",
            expected_bundle=bundle,
        )

    # Unknown extra field with recomputed checksum -> REJECTED
    extra_field = _build_valid_manifest_payload(bundle, db_id="db-instance-alpha")
    extra_field["unexpected_extra"] = "evil"
    write_manifest_atomic(manifest_path, extra_field)
    with pytest.raises(DemoManifestError, match="unexpected field"):
        load_and_validate_manifest(
            manifest_path,
            expected_uri="bolt://localhost:17687",
            expected_db_id="db-instance-alpha",
            expected_bundle=bundle,
        )

    # Boolean manifest_version (True == 1 in Python) -> REJECTED
    bool_ver = _build_valid_manifest_payload(bundle, db_id="db-instance-alpha")
    bool_ver["manifest_version"] = True
    bool_ver["manifest_digest"] = compute_manifest_checksum(bool_ver)
    manifest_path.write_text(json.dumps(bool_ver), encoding="utf-8")
    with pytest.raises(DemoManifestError, match="Unsupported manifest_version"):
        load_and_validate_manifest(
            manifest_path,
            expected_uri="bolt://localhost:17687",
            expected_db_id="db-instance-alpha",
            expected_bundle=bundle,
        )

    # Missing neo4j_database key -> REJECTED
    missing_db = _build_valid_manifest_payload(bundle, db_id="db-instance-alpha")
    del missing_db["neo4j_database"]
    missing_db["manifest_version"] = 1
    missing_db["manifest_digest"] = compute_manifest_checksum(missing_db)
    manifest_path.write_text(json.dumps(missing_db), encoding="utf-8")
    with pytest.raises(DemoManifestError, match="missing required field"):
        load_and_validate_manifest(
            manifest_path,
            expected_uri="bolt://localhost:17687",
            expected_db_id="db-instance-alpha",
            expected_bundle=bundle,
        )

    # Non-hex 64-character ID -> REJECTED
    non_hex = _build_valid_manifest_payload(bundle, db_id="db-instance-alpha")
    non_hex["flow_digests"]["Z" * 64] = "a" * 64
    write_manifest_atomic(manifest_path, non_hex)
    with pytest.raises(DemoManifestError, match="Malformed 'flow_digests'"):
        load_and_validate_manifest(
            manifest_path,
            expected_uri="bolt://localhost:17687",
            expected_db_id="db-instance-alpha",
            expected_bundle=bundle,
        )

    # Duplicate JSON keys -> REJECTED
    valid_text = json.dumps(record, sort_keys=True)
    dup_text = valid_text[:-1] + ', "complete": false}'
    manifest_path.write_text(dup_text, encoding="utf-8")
    with pytest.raises(DemoManifestError, match="Duplicate JSON key"):
        load_and_validate_manifest(
            manifest_path,
            expected_uri="bolt://localhost:17687",
            expected_db_id="db-instance-alpha",
            expected_bundle=bundle,
        )

    # Invalid JSON -> REJECTED
    manifest_path.write_text("{not-valid-json", encoding="utf-8")
    with pytest.raises(DemoManifestError, match="Corrupted"):
        load_and_validate_manifest(
            manifest_path,
            expected_uri="bolt://localhost:17687",
            expected_db_id="db-instance-alpha",
            expected_bundle=bundle,
        )


def _make_fake_driver_from_state(
    db_state: Dict[str, Any],
    *,
    fail_connectivity: bool = False,
    db_id: Optional[str] = "mock-db-uuid-1",
    db_name: str = "neo4j",
):
    """Build a mock Neo4j driver whose session.execute_read/write runs deterministically."""
    executed_read_queries: List[str] = []
    executed_write_queries: List[str] = []

    class _FakeSession:
        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

        def execute_read(self, fn):
            class _Tx:
                def run(self, cypher, **params):
                    executed_read_queries.append(cypher)
                    if "CALL db.info()" in cypher:
                        return [{"id": db_id, "name": db_name}] if db_id is not None or db_name else []
                    if "FROM" in cypher or "SHOW" in cypher:
                        return []
                    if "-[ext_r]-" in cypher and "AlertEvent" in cypher:
                        return db_state.get("ext_alert_rels", [])
                    if "-[ext_r]-" in cypher and "FlowObservation" in cypher:
                        return db_state.get("ext_flow_rels", [])
                    if "MATCH (ae:AlertEvent)-[r:CORRELATED_WITH]->" in cypher:
                        return db_state.get("corr_rows", [])
                    if "MATCH (fo:FlowObservation)" in cypher:
                        return db_state.get("flow_rows", [])
                    if "MATCH (ae:AlertEvent)" in cypher:
                        return db_state.get("alert_rows", [])
                    if "MATCH (ad:AlertDefinition)" in cypher:
                        return db_state.get("def_rows", [])
                    if "MATCH (ip:IPAddress)" in cypher:
                        return db_state.get("ip_rows", [])
                    if "MATCH (rd:RoutingDomain)" in cypher:
                        return db_state.get("domain_rows", [])
                    return []

            return fn(_Tx())

        def execute_write(self, fn):
            class _WriteTx:
                def run(self, cypher, **params):
                    executed_write_queries.append(cypher)
                    if "AS bad_rels" in cypher:
                        if "AlertEvent" in cypher:
                            return db_state.get("in_tx_bad_alerts", [])
                        return db_state.get("in_tx_bad_flows", [])
                    res = MagicMock()
                    res.single.return_value = {"deleted_count": 0}
                    return res

            return fn(_WriteTx())

    driver = MagicMock()
    if fail_connectivity:
        driver.verify_connectivity.side_effect = ServiceUnavailable("down")
    driver.session.return_value = _FakeSession()
    driver.executed_read_queries = executed_read_queries
    driver.executed_write_queries = executed_write_queries
    return driver


def test_status_is_strictly_read_only_and_classifies_all_states(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
):
    bundle = precompute_demo_bundle()
    manifest_path = tmp_path / "demo_manifest.json"
    monkeypatch.setenv("NEO4J_URI", "bolt://localhost:17687")
    monkeypatch.setenv("NEO4J_USERNAME", "neo4j")
    monkeypatch.setenv("NEO4J_PASSWORD", "pw")
    monkeypatch.delenv("V2_DEMO_ALLOW_DISPOSABLE_DB", raising=False)
    monkeypatch.delenv("NEO4J_DATABASE", raising=False)

    ensure_spy = MagicMock()
    monkeypatch.setattr(_cli, "ensure_schema", ensure_spy)

    # 1. Empty state (no confirmation required)
    drv_empty = _make_fake_driver_from_state({})
    monkeypatch.setattr(_cli.GraphDatabase, "driver", lambda *a, **kw: drv_empty)
    assert _cli.main(["--json", "status", "--manifest-path", str(manifest_path)]) == 0
    st_empty = json.loads(capsys.readouterr().out)
    assert st_empty["state"] == "empty"
    assert st_empty["read_only"] is True
    assert drv_empty.executed_write_queries == []
    ensure_spy.assert_not_called()

    # Assert zero DDL or write keywords in any Cypher run during status
    forbidden_tokens = ("CREATE ", "MERGE ", "SET ", "DELETE ", "DETACH ", "DROP ", "REMOVE ")
    for q in drv_empty.executed_read_queries:
        upper = f" {q.upper()} "
        assert not any(tok in upper for tok in forbidden_tokens)

    # 2. Database unavailable
    drv_down = _make_fake_driver_from_state({}, fail_connectivity=True)
    monkeypatch.setattr(_cli.GraphDatabase, "driver", lambda *a, **kw: drv_down)
    assert _cli.main(["status", "--manifest-path", str(manifest_path), "--json"]) == 1
    assert json.loads(capsys.readouterr().out)["state"] == "database_unavailable"

    # 3. Unexpected active database reported by CALL db.info() -> conflict
    drv_wrong_db = _make_fake_driver_from_state({}, db_name="custom_prod")
    monkeypatch.setattr(_cli.GraphDatabase, "driver", lambda *a, **kw: drv_wrong_db)
    assert _cli.main(["status", "--manifest-path", str(manifest_path), "--json"]) == 1
    assert json.loads(capsys.readouterr().out)["state"] == "conflict"

    # 4. Unowned collision (matching IDs in DB without manifest -> conflict!)
    first_oid = bundle["baseline_obs_ids"][0]
    flow_exp = bundle["flow_expectations"][first_oid]
    drv_unowned = _make_fake_driver_from_state({"flow_rows": [dict(flow_exp)]})
    monkeypatch.setattr(_cli.GraphDatabase, "driver", lambda *a, **kw: drv_unowned)
    assert _cli.main(["status", "--manifest-path", str(manifest_path), "--json"]) == 1
    assert json.loads(capsys.readouterr().out)["state"] == "conflict"

    # 5. Baseline seeded state
    baseline_flows = [dict(bundle["flow_expectations"][oid]) for oid in bundle["baseline_obs_ids"]]
    all_alerts = [dict(bundle["alert_expectations"][eid]) for eid in bundle["event_ids"]]
    all_defs = [dict(bundle["definition_expectations"][did]) for did in bundle["def_ids"]]
    all_doms = [{"domain_id": d} for d in bundle["domain_ids"]]
    baseline_corrs = [
        {"event_id": eid, "observation_id": first_oid, "verification_status": "verified", "last_incomplete_reason": None}
        for eid in bundle["event_ids"][:4]
    ]
    write_manifest_atomic(
        manifest_path,
        _build_valid_manifest_payload(bundle, seed_mode="baseline", complete=True),
    )
    drv_baseline = _make_fake_driver_from_state(
        {
            "flow_rows": baseline_flows,
            "alert_rows": all_alerts,
            "def_rows": all_defs,
            "domain_rows": all_doms,
            "corr_rows": baseline_corrs,
        }
    )
    monkeypatch.setattr(_cli.GraphDatabase, "driver", lambda *a, **kw: drv_baseline)
    assert _cli.main(["status", "--manifest-path", str(manifest_path), "--json"]) == 0
    st_base = json.loads(capsys.readouterr().out)
    assert st_base["state"] == "seeded_baseline"
    assert st_base["counts"]["flow_observations"] == 8
    assert st_base["counts"]["verified_correlations"] == 4
    assert drv_baseline.executed_write_queries == []

    # 6. External relationship attached to demo AlertEvent -> conflict!
    drv_ext_rel = _make_fake_driver_from_state(
        {
            "flow_rows": baseline_flows,
            "alert_rows": all_alerts,
            "def_rows": all_defs,
            "domain_rows": all_doms,
            "corr_rows": baseline_corrs,
            "ext_alert_rels": [
                {
                    "entity_id": bundle["scenario_a"].event_id,
                    "rel_type": "CUSTOM_LINK",
                    "other_labels": ["AnalystCase"],
                }
            ],
        }
    )
    monkeypatch.setattr(_cli.GraphDatabase, "driver", lambda *a, **kw: drv_ext_rel)
    assert _cli.main(["status", "--manifest-path", str(manifest_path), "--json"]) == 1
    st_ext = json.loads(capsys.readouterr().out)
    assert st_ext["state"] == "conflict"
    assert any("unexpected external relationship" in c for c in st_ext["conflicts"])

    # 7. With-unverified seeded state (valid Scenario E CANDIDATE_SET_TRUNCATED vs wrong reason)
    all_flows = [dict(bundle["flow_expectations"][oid]) for oid in bundle["all_obs_ids"]]
    unv_corrs = [
        {"event_id": bundle["event_ids"][0], "observation_id": first_oid, "verification_status": "verified", "last_incomplete_reason": None},
        {"event_id": bundle["event_ids"][1], "observation_id": first_oid, "verification_status": "verified", "last_incomplete_reason": None},
        {"event_id": bundle["event_ids"][2], "observation_id": first_oid, "verification_status": "verified", "last_incomplete_reason": None},
        {
            "event_id": bundle["scenario_e"].event_id,
            "observation_id": bundle["flow_ef"].observation_id,
            "verification_status": "unverified_incomplete",
            "last_incomplete_reason": "CANDIDATE_SET_TRUNCATED",
        },
    ]
    write_manifest_atomic(
        manifest_path,
        _build_valid_manifest_payload(
            bundle,
            seed_mode="with_unverified",
            complete=True,
            completed_steps=["incomplete_correlate"],
        ),
    )
    drv_unv = _make_fake_driver_from_state(
        {
            "flow_rows": all_flows,
            "alert_rows": all_alerts,
            "def_rows": all_defs,
            "domain_rows": all_doms,
            "corr_rows": unv_corrs,
        }
    )
    monkeypatch.setattr(_cli.GraphDatabase, "driver", lambda *a, **kw: drv_unv)
    assert _cli.main(["status", "--manifest-path", str(manifest_path), "--json"]) == 0
    st_unv = json.loads(capsys.readouterr().out)
    assert st_unv["state"] == "seeded_with_unverified"
    assert st_unv["counts"]["flow_observations"] == 9
    assert st_unv["counts"]["verified_correlations"] == 3
    assert st_unv["counts"]["unverified_incomplete_correlations"] == 1

    # Wrong incomplete reason must NOT report seeded_with_unverified
    bad_reason_corrs = list(unv_corrs[:-1]) + [
        {
            "event_id": bundle["scenario_e"].event_id,
            "observation_id": bundle["flow_ef"].observation_id,
            "verification_status": "unverified_incomplete",
            "last_incomplete_reason": "OTHER_REASON",
        }
    ]
    drv_bad_reason = _make_fake_driver_from_state(
        {
            "flow_rows": all_flows,
            "alert_rows": all_alerts,
            "def_rows": all_defs,
            "domain_rows": all_doms,
            "corr_rows": bad_reason_corrs,
        }
    )
    monkeypatch.setattr(_cli.GraphDatabase, "driver", lambda *a, **kw: drv_bad_reason)
    assert _cli.main(["status", "--manifest-path", str(manifest_path), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["state"] == "partially_seeded"
    ensure_spy.assert_not_called()


def test_seed_collision_unowned_node_and_wrong_live_db_fail_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    bundle = precompute_demo_bundle()
    manifest_path = tmp_path / "manifest.json"
    monkeypatch.setenv("NEO4J_URI", "bolt://localhost:17687")
    monkeypatch.setenv("NEO4J_USERNAME", "neo4j")
    monkeypatch.setenv("NEO4J_PASSWORD", "pw")
    monkeypatch.setenv("V2_DEMO_ALLOW_DISPOSABLE_DB", "1")
    monkeypatch.delenv("NEO4J_DATABASE", raising=False)

    ensure_spy = MagicMock()
    ingest_zeek_spy = MagicMock()
    monkeypatch.setattr(_cli, "ensure_schema", ensure_spy)
    monkeypatch.setattr(_cli, "ingest_zeek_conn_file", ingest_zeek_spy)

    # Case A: Existing demo-ID node with mismatched payload_digest -> fails closed
    bad_flow = dict(bundle["flow_expectations"][bundle["baseline_obs_ids"][0]])
    bad_flow["payload_digest"] = "0" * 64
    drv_bad = _make_fake_driver_from_state({"flow_rows": [bad_flow]})
    monkeypatch.setattr(_cli.GraphDatabase, "driver", lambda *a, **kw: drv_bad)
    assert _cli.main(["seed", "--manifest-path", str(manifest_path)]) == 1
    ensure_spy.assert_not_called()
    ingest_zeek_spy.assert_not_called()
    assert not manifest_path.exists()

    # Case B: Existing demo-ID node matching digest BUT without ownership manifest -> fails closed
    good_flow = dict(bundle["flow_expectations"][bundle["baseline_obs_ids"][0]])
    drv_unowned = _make_fake_driver_from_state({"flow_rows": [good_flow]})
    monkeypatch.setattr(_cli.GraphDatabase, "driver", lambda *a, **kw: drv_unowned)
    assert _cli.main(["seed", "--manifest-path", str(manifest_path)]) == 1
    assert not manifest_path.exists()
    ingest_zeek_spy.assert_not_called()

    # Case C: Live Neo4j server default DB is NOT 'neo4j' -> fails closed before schema/writes
    drv_wrong_db = _make_fake_driver_from_state({}, db_name="custom_prod")
    monkeypatch.setattr(_cli.GraphDatabase, "driver", lambda *a, **kw: drv_wrong_db)
    assert _cli.main(["seed", "--manifest-path", str(manifest_path)]) == 1
    assert not manifest_path.exists()
    ensure_spy.assert_not_called()
    ingest_zeek_spy.assert_not_called()


def test_seed_incremental_ownership_partial_failure_and_scoped_correlation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
):
    bundle = precompute_demo_bundle()
    manifest_path = tmp_path / "manifest.json"
    monkeypatch.setenv("NEO4J_URI", "bolt://localhost:17687")
    monkeypatch.setenv("NEO4J_USERNAME", "neo4j")
    monkeypatch.setenv("NEO4J_PASSWORD", "pw")
    monkeypatch.setenv("V2_DEMO_ALLOW_DISPOSABLE_DB", "1")
    monkeypatch.delenv("NEO4J_DATABASE", raising=False)

    monkeypatch.setattr(_cli, "ensure_schema", MagicMock())

    # Simulate partial failure on step 3 (corp_suricata) in --include-unverified mode:
    # Manifest MUST claim only corp_flows + branch_flows + corp_alerts (NOT branch_alerts or rival_flow!)
    zeek_calls: List[str] = []

    def _fake_zeek(file_path, **kwargs):
        zeek_calls.append(Path(file_path).name)
        return SimpleNamespace(persistence_summary=SimpleNamespace(created_count=1, duplicate_matched_count=0))

    monkeypatch.setattr(_cli, "ingest_zeek_conn_file", _fake_zeek)
    monkeypatch.setattr(
        _cli,
        "ingest_suricata_eve_file",
        MagicMock(side_effect=RuntimeError("simulated batch failure")),
    )
    cleanup_spy = MagicMock()
    monkeypatch.setattr(_cli, "cleanup_owned_entities", cleanup_spy)

    drv_empty = _make_fake_driver_from_state({})
    monkeypatch.setattr(_cli.GraphDatabase, "driver", lambda *a, **kw: drv_empty)
    rc = _cli.main(["seed", "--include-unverified", "--manifest-path", str(manifest_path), "--json"])
    assert rc == 1
    err_json = json.loads(capsys.readouterr().out)
    assert err_json["status"] == "error"
    assert zeek_calls == ["corp_conn.log.jsonl", "branch_conn.log.jsonl"]
    cleanup_spy.assert_not_called()

    manifest_data = load_and_validate_manifest(
        manifest_path,
        expected_uri="bolt://localhost:17687",
        expected_db_id="mock-db-uuid-1",
        expected_bundle=bundle,
    )
    assert manifest_data["complete"] is False
    assert manifest_data["failed_step"] == "corp_suricata"
    assert manifest_data["completed_steps"] == ["corp_zeek", "branch_zeek"]
    assert set(manifest_data["flow_digests"].keys()) == set(bundle["baseline_obs_ids"])
    assert bundle["rival_flow"].observation_id not in manifest_data["flow_digests"]
    assert set(manifest_data["alert_digests"].keys()) == {a.event_id for a in bundle["corp_alerts"]}
    for branch_alert in bundle["branch_alerts"]:
        assert branch_alert.event_id not in manifest_data["alert_digests"]

    # Now test --include-unverified re-seed planning when rival already exists + alert_ef edge exists
    corr_calls: List[Dict[str, Any]] = []

    def _fake_suri(file_path, **kwargs):
        return SimpleNamespace(
            persistence_summary=SimpleNamespace(created_count=0, duplicate_matched_count=1)
        )

    def _fake_corr(**kwargs):
        corr_calls.append(kwargs)
        return SimpleNamespace(
            correlations_created=0,
            correlations_unchanged=1,
            incomplete_evaluations=1 if kwargs.get("policy") is not None else 0,
        )

    monkeypatch.setattr(_cli, "ingest_suricata_eve_file", _fake_suri)
    monkeypatch.setattr(_cli, "run_alert_flow_correlation", _fake_corr)

    all_flows = [dict(bundle["flow_expectations"][oid]) for oid in bundle["all_obs_ids"]]
    all_alerts = [dict(bundle["alert_expectations"][eid]) for eid in bundle["event_ids"]]
    all_defs = [dict(bundle["definition_expectations"][did]) for did in bundle["def_ids"]]
    all_doms = [{"domain_id": d} for d in bundle["domain_ids"]]
    unv_corrs = [
        {"event_id": bundle["event_ids"][0], "observation_id": bundle["baseline_obs_ids"][0], "verification_status": "verified", "last_incomplete_reason": None},
        {"event_id": bundle["event_ids"][1], "observation_id": bundle["baseline_obs_ids"][0], "verification_status": "verified", "last_incomplete_reason": None},
        {"event_id": bundle["event_ids"][2], "observation_id": bundle["baseline_obs_ids"][0], "verification_status": "verified", "last_incomplete_reason": None},
        {
            "event_id": bundle["scenario_e"].event_id,
            "observation_id": bundle["flow_ef"].observation_id,
            "verification_status": "unverified_incomplete",
            "last_incomplete_reason": "CANDIDATE_SET_TRUNCATED",
        },
    ]
    write_manifest_atomic(
        manifest_path,
        _build_valid_manifest_payload(
            bundle,
            seed_mode="with_unverified",
            complete=True,
            completed_steps=["incomplete_correlate"],
        ),
    )
    drv_existing_unv = _make_fake_driver_from_state(
        {
            "flow_rows": all_flows,
            "alert_rows": all_alerts,
            "def_rows": all_defs,
            "domain_rows": all_doms,
            "corr_rows": unv_corrs,
        }
    )
    monkeypatch.setattr(_cli.GraphDatabase, "driver", lambda *a, **kw: drv_existing_unv)

    # Attempting baseline seed when rival exists must fail closed!
    assert _cli.main(["seed", "--manifest-path", str(manifest_path), "--json"]) == 1
    capsys.readouterr()

    # Re-running with --include-unverified scopes ALL correlation calls strictly to explicit event_ids
    assert (
        _cli.main(["seed", "--include-unverified", "--manifest-path", str(manifest_path), "--json"])
        == 0
    )
    seed_out = json.loads(capsys.readouterr().out)
    assert seed_out["status"] == "ok"
    assert seed_out["scenarios"]["scenario_a_event_id"] == bundle["scenario_a"].event_id
    assert "routing_domain_id" not in corr_calls[0]
    assert bundle["scenario_e"].event_id not in corr_calls[0]["event_ids"]
    assert "routing_domain_id" not in corr_calls[1]
    assert set(corr_calls[1]["event_ids"]) == {a.event_id for a in bundle["branch_alerts"]}
    assert corr_calls[2]["policy"].candidate_cap == 1
    assert corr_calls[2]["event_ids"] == [bundle["scenario_e"].event_id]


def test_cleanup_safety_manifest_loss_in_tx_guards_and_no_detach_shared_nodes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
):
    bundle = precompute_demo_bundle()
    manifest_path = tmp_path / "manifest.json"
    monkeypatch.setenv("NEO4J_URI", "bolt://localhost:17687")
    monkeypatch.setenv("NEO4J_USERNAME", "neo4j")
    monkeypatch.setenv("NEO4J_PASSWORD", "pw")
    monkeypatch.setenv("V2_DEMO_ALLOW_DISPOSABLE_DB", "1")
    monkeypatch.delenv("NEO4J_DATABASE", raising=False)

    # 1. Missing manifest + existing demo nodes -> fail closed, 0 write queries
    first_oid = bundle["baseline_obs_ids"][0]
    drv_nodes_no_manifest = _make_fake_driver_from_state(
        {"flow_rows": [dict(bundle["flow_expectations"][first_oid])]}
    )
    monkeypatch.setattr(_cli.GraphDatabase, "driver", lambda *a, **kw: drv_nodes_no_manifest)
    assert _cli.main(["cleanup", "--manifest-path", str(manifest_path), "--json"]) == 1
    assert drv_nodes_no_manifest.executed_write_queries == []
    capsys.readouterr()

    # 2. Missing manifest + 0 demo nodes -> repeatable already_clean exit 0
    drv_clean = _make_fake_driver_from_state({})
    monkeypatch.setattr(_cli.GraphDatabase, "driver", lambda *a, **kw: drv_clean)
    assert _cli.main(["cleanup", "--manifest-path", str(manifest_path), "--json"]) == 0
    clean_out = json.loads(capsys.readouterr().out)
    assert clean_out["already_clean"] is True
    assert drv_clean.executed_write_queries == []

    # 3. Forged manifest (with recomputed valid checksum) targeting non-demo ID -> 0 write queries
    forged = _build_valid_manifest_payload(bundle)
    forged["domain_ids"].append("unrelated-prod-domain")
    write_manifest_atomic(manifest_path, forged)
    drv_forged = _make_fake_driver_from_state({})
    monkeypatch.setattr(_cli.GraphDatabase, "driver", lambda *a, **kw: drv_forged)
    assert _cli.main(["cleanup", "--manifest-path", str(manifest_path), "--json"]) == 1
    assert drv_forged.executed_write_queries == []
    assert manifest_path.exists()
    capsys.readouterr()

    # 4. In-transaction external-relationship detection aborts BEFORE any deletion query runs
    write_manifest_atomic(manifest_path, _build_valid_manifest_payload(bundle))
    drv_in_tx_abort = _make_fake_driver_from_state(
        {
            "in_tx_bad_alerts": [
                {"id": bundle["scenario_a"].event_id, "props_ok": True, "bad_rels": ["CUSTOM_REL"]}
            ]
        }
    )
    monkeypatch.setattr(_cli.GraphDatabase, "driver", lambda *a, **kw: drv_in_tx_abort)
    assert _cli.main(["cleanup", "--manifest-path", str(manifest_path), "--json"]) == 1
    err_out = json.loads(capsys.readouterr().out)
    assert err_out["error_type"] == "DemoCollisionError"
    assert manifest_path.exists()
    assert not any("DETACH DELETE" in q or "DELETE ad" in q for q in drv_in_tx_abort.executed_write_queries)

    # 5. Verify cleanup_owned_entities Cypher never uses global deletion and never DETACH-deletes AlertDefinition/IPAddress
    captured_queries: List[str] = []

    class _RecordingSession:
        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

        def execute_write(self, fn):
            class _Tx:
                def run(self, cypher, **params):
                    captured_queries.append(cypher)
                    if "AS bad_rels" in cypher:
                        return []
                    res = MagicMock()
                    res.single.return_value = {"deleted_count": 1}
                    return res

            return fn(_Tx())

    rec_driver = MagicMock()
    rec_driver.session.return_value = _RecordingSession()
    first_alert_id = bundle["scenario_a"].event_id
    first_alert_exp = bundle["alert_expectations"][first_alert_id]
    first_flow_exp = bundle["flow_expectations"][first_oid]
    first_def_exp = bundle["definition_expectations"][bundle["def_ids"][0]]

    counts = cleanup_owned_entities(
        rec_driver,
        event_ids=[first_alert_id],
        obs_ids=[first_oid],
        def_ids=[first_def_exp["definition_id"], "def_pre"],
        scoped_ids=["demo-v2-corp#192.0.2.10", "demo-v2-corp#pre"],
        domain_ids=[DEMO_CORP_DOMAIN, DEMO_BRANCH_DOMAIN],
        flow_digests=[{"id": first_oid, **first_flow_exp}],
        alert_digests=[{"id": first_alert_id, **first_alert_exp}],
        definition_expectations=[first_def_exp],
        skip_def_ids=["def_pre"],
        skip_scoped_ids=["demo-v2-corp#pre"],
        skip_domain_ids=[DEMO_BRANCH_DOMAIN],
        allowed_scoped_ids=bundle["all_scoped_ids"],
        allowed_def_ids=bundle["def_ids"],
        allowed_domain_ids=bundle["domain_ids"],
        strict_safety_checks=True,
        database="neo4j",
    )
    assert counts["alerts_deleted"] == 1
    assert counts["flows_deleted"] == 1
    assert len(captured_queries) == 7  # 2 strict in-tx checks + 5 entity deletions
    for q in captured_queries:
        assert "MATCH (n) DETACH DELETE n" not in q
        assert "CYPHER_SCOPED_CLEANUP" not in q
    # Strict in-tx checks run before deletes
    assert "AS bad_rels" in captured_queries[0]
    assert "AS bad_rels" in captured_queries[1]
    # Full immutable metadata rechecked on AlertEvent & FlowObservation
    assert "ae.source_provenance = row.source_provenance" in captured_queries[2]
    assert "fo.source_provenance = row.source_provenance" in captured_queries[3]
    # AlertDefinition checks rels = 0 and NEVER uses DETACH DELETE
    assert "WHERE rels = 0 DELETE ad" in captured_queries[4]
    assert "DETACH DELETE" not in captured_queries[4]
    # IPAddress restricts IN_DOMAIN detachment to $allowed_doms and NEVER uses DETACH DELETE
    assert "endNode(r).domain_id IN $allowed_doms" in captured_queries[5]
    assert "DETACH DELETE" not in captured_queries[5]
    # RoutingDomain checks rels = 0 and DELETE rd
    assert "WHERE rels = 0 DELETE rd" in captured_queries[6]


def test_cross_process_lifecycle_lock_blocks_concurrent_seed_and_cleanup(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
):
    """Hold the OS advisory lock in a real child process and prove concurrent seed/cleanup fail closed."""
    manifest_path = tmp_path / "concurrent_manifest.json"
    uri = "bolt://localhost:17687"
    ready_file = tmp_path / "lock_ready"

    holder_script = "\n".join(
        [
            "import sys",
            "from pathlib import Path",
            f"sys.path.insert(0, {str(_REPO_ROOT)!r})",
            "from src.services.v2_demo_helpers import demo_lifecycle_lock",
            f"with demo_lifecycle_lock(neo4j_uri={uri!r}, neo4j_database='neo4j', manifest_path=Path({str(manifest_path)!r})):",
            f"    Path({str(ready_file)!r}).write_text('locked', encoding='utf-8')",
            "    sys.stdin.readline()",
        ]
    )
    proc = subprocess.Popen(
        [sys.executable, "-c", holder_script],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        # Wait until child process signals lock acquired
        import time

        deadline = time.monotonic() + 10.0
        while not ready_file.exists() and time.monotonic() < deadline:
            if proc.poll() is not None:
                raise AssertionError(f"Lock holder exited early: {proc.stderr.read()}")
            time.sleep(0.05)
        assert ready_file.exists(), "Timed out waiting for child process to acquire lifecycle lock"

        # Direct lock attempt fails immediately with DemoConcurrencyError
        with pytest.raises(DemoConcurrencyError):
            with demo_lifecycle_lock(
                neo4j_uri=uri,
                neo4j_database="neo4j",
                manifest_path=manifest_path,
            ):
                pass

        # CLI seed and cleanup both fail closed BEFORE connecting to Neo4j
        monkeypatch.setenv("NEO4J_URI", uri)
        monkeypatch.setenv("NEO4J_USERNAME", "neo4j")
        monkeypatch.setenv("NEO4J_PASSWORD", "pw")
        monkeypatch.setenv("V2_DEMO_ALLOW_DISPOSABLE_DB", "1")
        monkeypatch.delenv("NEO4J_DATABASE", raising=False)

        driver_spy = MagicMock()
        monkeypatch.setattr(_cli.GraphDatabase, "driver", driver_spy)

        assert _cli.main(["seed", "--manifest-path", str(manifest_path), "--json"]) == 1
        seed_err = json.loads(capsys.readouterr().out)
        assert seed_err["error_type"] == "DemoConcurrencyError"

        assert _cli.main(["cleanup", "--manifest-path", str(manifest_path), "--json"]) == 1
        clean_err = json.loads(capsys.readouterr().out)
        assert clean_err["error_type"] == "DemoConcurrencyError"
        driver_spy.assert_not_called()

        # Read-only status is NOT blocked by mutating lock
        drv_empty = _make_fake_driver_from_state({})
        monkeypatch.setattr(_cli.GraphDatabase, "driver", lambda *a, **kw: drv_empty)
        assert _cli.main(["status", "--manifest-path", str(manifest_path), "--json"]) == 0
        assert json.loads(capsys.readouterr().out)["state"] == "empty"
    finally:
        if proc.stdin is not None:
            try:
                proc.stdin.write("\n")
                proc.stdin.flush()
            except OSError:
                pass
        proc.wait(timeout=10)

    # After holder exits, OS lock is released and can be acquired cleanly
    with demo_lifecycle_lock(
        neo4j_uri=uri,
        neo4j_database="neo4j",
        manifest_path=manifest_path,
    ):
        pass


def test_real_subprocess_cli_execution_and_fail_closed_guards(tmp_path: Path):
    """Execute scripts/v2_demo.py as an actual Python subprocess to verify CLI startup and guards."""
    env = {
        **os.environ,
        "NEO4J_URI": "bolt://prod-remote.example.com:7687",
        "NEO4J_USERNAME": "neo4j",
        "NEO4J_PASSWORD": "test-password",
        "V2_DEMO_ALLOW_DISPOSABLE_DB": "1",
    }
    proc = subprocess.run(
        [sys.executable, str(_DEMO_CLI_PATH), "seed", "--json"],
        cwd=_REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 1
    payload = json.loads(proc.stdout)
    assert payload["status"] == "error"
    assert "non-loopback" in payload["error"]

    help_proc = subprocess.run(
        [sys.executable, str(_DEMO_CLI_PATH), "--help"],
        cwd=_REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert help_proc.returncode == 0
    assert "seed" in help_proc.stdout
    assert "status" in help_proc.stdout
    assert "cleanup" in help_proc.stdout
