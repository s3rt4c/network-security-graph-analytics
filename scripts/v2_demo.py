"""
Interactive V2 Zeek-Suricata Demo Lifecycle CLI (Phase 5A).

Provides safe, fail-closed dataset preparation, strictly read-only status
inspection, and verified owned-only cleanup against a disposable local Neo4j
5.x container using the real V2 ingestion services and Phase 4B correlation
runner.

Accepted argument ordering:
  python scripts/v2_demo.py [--json] [--manifest-path PATH] [--confirm-disposable-target] <command> [command options]
  python scripts/v2_demo.py seed [--include-unverified] [--confirm-disposable-target] [--manifest-path PATH] [--json]
  python scripts/v2_demo.py status [--manifest-path PATH] [--json]
  python scripts/v2_demo.py cleanup [--confirm-disposable-target] [--manifest-path PATH] [--json]

Safety guards:
- Loopback-only Neo4j URIs (localhost, 127.0.0.1, ::1); rejects remote/cloud/credential URIs.
- Rejects non-default NEO4J_DATABASE values (only 'neo4j' permitted).
- Mutating commands (`seed`, `cleanup`) require explicit disposable confirmation via
  V2_DEMO_ALLOW_DISPOSABLE_DB=1 or `--confirm-disposable-target`.
- Uses a cryptographic-digest-verified ownership manifest (`.v2_demo_manifest.json`)
  and fails closed on identity/digest collisions or unowned matching-ID nodes.
- `status` executes strictly read-only `session.execute_read()` queries and never calls `ensure_schema()`.
"""

from __future__ import annotations

import argparse
import json
import logging
import os
from pathlib import Path
import sys
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from neo4j import GraphDatabase
from neo4j.exceptions import AuthError, ServiceUnavailable

_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from src.correlation import CorrelationPolicy
from src.graph.repository import AlertEventConflictError, ObservationConflictError
from src.graph.schema import MigrationRequiredError, ensure_schema
from src.services.correlation_service import run_alert_flow_correlation
from src.services.suricata_ingestion import ingest_suricata_eve_file
from src.services.v2_demo_helpers import (
    DEFAULT_DEMO_MANIFEST_PATH,
    DEMO_BRANCH_DOMAIN,
    DEMO_BRANCH_EVE_PROVENANCE,
    DEMO_BRANCH_LOG_SOURCE_ID,
    DEMO_BRANCH_SURICATA_SENSOR,
    DEMO_BRANCH_ZEEK_PROVENANCE,
    DEMO_BRANCH_ZEEK_SENSOR,
    DEMO_CORP_DOMAIN,
    DEMO_CORP_EVE_PROVENANCE,
    DEMO_CORP_LOG_SOURCE_ID,
    DEMO_CORP_SURICATA_SENSOR,
    DEMO_CORP_ZEEK_PROVENANCE,
    DEMO_CORP_ZEEK_SENSOR,
    DEMO_DIR,
    DEMO_RIVAL_ZEEK_PROVENANCE,
    DEMO_RULESET_NS,
    DemoCollisionError,
    DemoManifestError,
    cleanup_owned_entities,
    load_and_validate_manifest,
    precompute_demo_bundle,
    validate_demo_target_database,
    validate_disposable_neo4j_uri,
    write_manifest_atomic,
)
from src.services.zeek_ingestion import ingest_zeek_conn_file

logger = logging.getLogger("v2_demo")


def _resolve_neo4j_env(*, require_confirmation: bool, confirm_flag: bool) -> Dict[str, str]:
    """Read and validate Neo4j connection settings and disposable-target confirmation."""
    raw_uri = os.environ.get("NEO4J_URI")
    raw_user = os.environ.get("NEO4J_USERNAME")
    raw_pass = os.environ.get("NEO4J_PASSWORD")
    if (
        not raw_uri
        or not raw_uri.strip()
        or not raw_user
        or not raw_user.strip()
        or not raw_pass
        or not raw_pass.strip()
    ):
        raise RuntimeError(
            "NEO4J_URI, NEO4J_USERNAME, and NEO4J_PASSWORD environment variables must all be set."
        )

    validated_uri = validate_disposable_neo4j_uri(raw_uri)
    database = validate_demo_target_database(os.environ.get("NEO4J_DATABASE"))

    if require_confirmation:
        allow_env = os.environ.get("V2_DEMO_ALLOW_DISPOSABLE_DB", "").strip()
        if allow_env != "1" and not confirm_flag:
            raise RuntimeError(
                "Refusing mutating demo operation without explicit disposable-database "
                "confirmation. Set V2_DEMO_ALLOW_DISPOSABLE_DB=1 or pass "
                "`--confirm-disposable-target`."
            )

    return {
        "uri": validated_uri,
        "username": raw_user.strip(),
        "password": raw_pass.strip(),
        "database": database,
    }


def _record_to_dict(rec: Any) -> Dict[str, Any]:
    if isinstance(rec, dict):
        return rec
    return {k: rec[k] for k in rec.keys()}


def _inspect_demo_db_state_in_tx(
    tx,
    *,
    bundle: Dict[str, Any],
) -> Dict[str, Any]:
    """Read strictly demo-scoped entity metadata and correlation counts inside execute_read()."""
    flow_rows = [
        _record_to_dict(r)
        for r in tx.run(
            "MATCH (fo:FlowObservation) "
            "WHERE fo.observation_id IN $obs_ids "
            "RETURN fo.observation_id AS observation_id, "
            "       fo.payload_digest AS payload_digest, "
            "       fo.routing_domain_id AS routing_domain_id, "
            "       fo.sensor_id AS sensor_id, "
            "       fo.source_type AS source_type, "
            "       fo.source_provenance AS source_provenance",
            obs_ids=bundle["all_obs_ids"],
        )
    ]
    alert_rows = [
        _record_to_dict(r)
        for r in tx.run(
            "MATCH (ae:AlertEvent) "
            "WHERE ae.event_id IN $event_ids "
            "RETURN ae.event_id AS event_id, "
            "       ae.payload_digest AS payload_digest, "
            "       ae.routing_domain_id AS routing_domain_id, "
            "       ae.sensor_id AS sensor_id, "
            "       ae.source_type AS source_type, "
            "       ae.source_provenance AS source_provenance, "
            "       ae.log_source_id AS log_source_id, "
            "       ae.ruleset_namespace AS ruleset_namespace",
            event_ids=bundle["event_ids"],
        )
    ]
    def_rows = [
        _record_to_dict(r)
        for r in tx.run(
            "MATCH (ad:AlertDefinition) "
            "WHERE ad.definition_id IN $def_ids "
            "RETURN ad.definition_id AS definition_id, "
            "       ad.engine AS engine, "
            "       ad.ruleset_namespace AS ruleset_namespace, "
            "       ad.gid AS gid, "
            "       ad.sid AS sid",
            def_ids=bundle["def_ids"],
        )
    ]
    ip_rows = [
        _record_to_dict(r)
        for r in tx.run(
            "MATCH (ip:IPAddress) "
            "WHERE ip.scoped_id IN $scoped_ids "
            "RETURN ip.scoped_id AS scoped_id",
            scoped_ids=bundle["all_scoped_ids"],
        )
    ]
    domain_rows = [
        _record_to_dict(r)
        for r in tx.run(
            "MATCH (rd:RoutingDomain) "
            "WHERE rd.domain_id IN $domain_ids "
            "RETURN rd.domain_id AS domain_id",
            domain_ids=bundle["domain_ids"],
        )
    ]
    corr_rows = [
        _record_to_dict(r)
        for r in tx.run(
            "MATCH (ae:AlertEvent)-[r:CORRELATED_WITH]->(fo:FlowObservation) "
            "WHERE ae.event_id IN $event_ids "
            "  AND fo.observation_id IN $obs_ids "
            "RETURN ae.event_id AS event_id, "
            "       fo.observation_id AS observation_id, "
            "       coalesce(r.verification_status, 'verified') AS verification_status, "
            "       r.last_incomplete_reason AS last_incomplete_reason",
            event_ids=bundle["event_ids"],
            obs_ids=bundle["all_obs_ids"],
        )
    ]

    flows_by_id: Dict[str, Dict[str, Any]] = {}
    for row in flow_rows:
        oid = row.get("observation_id")
        if oid in flows_by_id:
            raise DemoCollisionError(
                f"Duplicate FlowObservation identity '{oid}' found in Neo4j."
            )
        flows_by_id[str(oid)] = row

    alerts_by_id: Dict[str, Dict[str, Any]] = {}
    for row in alert_rows:
        eid = row.get("event_id")
        if eid in alerts_by_id:
            raise DemoCollisionError(
                f"Duplicate AlertEvent identity '{eid}' found in Neo4j."
            )
        alerts_by_id[str(eid)] = row

    defs_by_id: Dict[str, Dict[str, Any]] = {}
    for row in def_rows:
        did = row.get("definition_id")
        if did in defs_by_id:
            raise DemoCollisionError(
                f"Duplicate AlertDefinition identity '{did}' found in Neo4j."
            )
        defs_by_id[str(did)] = row

    existing_ips = sorted({str(r["scoped_id"]) for r in ip_rows if r.get("scoped_id") is not None})
    existing_domains = sorted(
        {str(r["domain_id"]) for r in domain_rows if r.get("domain_id") is not None}
    )

    verified_count = 0
    unverified_count = 0
    unknown_status_count = 0
    ef_edges: List[Dict[str, Any]] = []
    ef_event_id = bundle["scenario_e"].event_id
    for edge in corr_rows:
        status = edge.get("verification_status")
        if status == "verified":
            verified_count += 1
        elif status == "unverified_incomplete":
            unverified_count += 1
        else:
            unknown_status_count += 1
        if edge.get("event_id") == ef_event_id:
            ef_edges.append(edge)

    return {
        "flows_by_id": flows_by_id,
        "alerts_by_id": alerts_by_id,
        "defs_by_id": defs_by_id,
        "existing_ips": existing_ips,
        "existing_domains": existing_domains,
        "verified_correlations": verified_count,
        "unverified_incomplete_correlations": unverified_count,
        "unknown_status_correlations": unknown_status_count,
        "ef_edges": ef_edges,
    }


def _find_fixture_collisions(
    db_state: Dict[str, Any],
    bundle: Dict[str, Any],
) -> List[str]:
    """Verify every existing entity matching a demo fixture ID matches exact immutable facts."""
    issues: List[str] = []

    for oid, actual in db_state["flows_by_id"].items():
        exp = bundle["flow_expectations"][oid]
        for field in (
            "payload_digest",
            "routing_domain_id",
            "sensor_id",
            "source_type",
            "source_provenance",
        ):
            if actual.get(field) != exp.get(field):
                issues.append(
                    f"FlowObservation '{oid}' mismatch on '{field}' "
                    f"(found {actual.get(field)!r}, expected {exp.get(field)!r})"
                )

    for eid, actual in db_state["alerts_by_id"].items():
        exp = bundle["alert_expectations"][eid]
        for field in (
            "payload_digest",
            "routing_domain_id",
            "sensor_id",
            "source_type",
            "source_provenance",
            "log_source_id",
            "ruleset_namespace",
        ):
            if actual.get(field) != exp.get(field):
                issues.append(
                    f"AlertEvent '{eid}' mismatch on '{field}' "
                    f"(found {actual.get(field)!r}, expected {exp.get(field)!r})"
                )

    for did, actual in db_state["defs_by_id"].items():
        exp = bundle["definition_expectations"][did]
        for field in ("engine", "ruleset_namespace", "gid", "sid"):
            if actual.get(field) != exp.get(field):
                issues.append(
                    f"AlertDefinition '{did}' mismatch on '{field}' "
                    f"(found {actual.get(field)!r}, expected {exp.get(field)!r})"
                )

    return issues


def _verify_existing_nodes_owned_by_manifest(
    db_state: Dict[str, Any],
    manifest: Optional[Dict[str, Any]],
) -> List[str]:
    """Verify any pre-existing demo-ID FlowObservations/AlertEvents are owned by the manifest."""
    existing_flows = db_state["flows_by_id"]
    existing_alerts = db_state["alerts_by_id"]
    if not existing_flows and not existing_alerts:
        return []

    if manifest is None:
        return [
            "Pre-existing entities matching V2 demo IDs exist in Neo4j without an ownership "
            "manifest; refusing to adopt or modify unowned nodes."
        ]

    issues: List[str] = []
    m_flows = manifest["flow_digests"]
    m_alerts = manifest["alert_digests"]

    for oid, actual in existing_flows.items():
        if oid not in m_flows:
            issues.append(
                f"Existing FlowObservation '{oid}' is not listed in ownership manifest."
            )
        elif actual.get("payload_digest") != m_flows[oid]:
            issues.append(
                f"Existing FlowObservation '{oid}' payload_digest does not match manifest."
            )

    for eid, actual in existing_alerts.items():
        if eid not in m_alerts:
            issues.append(
                f"Existing AlertEvent '{eid}' is not listed in ownership manifest."
            )
        elif actual.get("payload_digest") != m_alerts[eid]:
            issues.append(
                f"Existing AlertEvent '{eid}' payload_digest does not match manifest."
            )

    return issues


def _scenario_ids_summary(bundle: Dict[str, Any]) -> Dict[str, str]:
    return {
        "scenario_a_event_id": bundle["scenario_a"].event_id,
        "scenario_b_event_id": bundle["scenario_b"].event_id,
        "scenario_e_event_id": bundle["scenario_e"].event_id,
        "scenario_a_flow_observation_id": bundle["flow_a"].observation_id,
        "scenario_e_flow_observation_id": bundle["flow_ef"].observation_id,
    }


def run_seed(
    *,
    include_unverified: bool = False,
    confirm_disposable_target: bool = False,
    manifest_path: Path = DEFAULT_DEMO_MANIFEST_PATH,
) -> Dict[str, Any]:
    """Seed the V2 demo dataset idempotently using real ingestion and correlation services."""
    cfg = _resolve_neo4j_env(
        require_confirmation=True,
        confirm_flag=confirm_disposable_target,
    )
    bundle = precompute_demo_bundle()

    driver = GraphDatabase.driver(cfg["uri"], auth=(cfg["username"], cfg["password"]))
    manifest_created_or_updated = False
    current_manifest: Optional[Dict[str, Any]] = None
    completed_steps: List[str] = []
    current_step = "preflight"

    try:
        driver.verify_connectivity()

        with driver.session() as session:
            db_state = session.execute_read(
                lambda tx: _inspect_demo_db_state_in_tx(tx, bundle=bundle)
            )

        collision_issues = _find_fixture_collisions(db_state, bundle)
        if collision_issues:
            raise DemoCollisionError(
                "Pre-existing entity collision detected: " + "; ".join(collision_issues)
            )

        existing_manifest: Optional[Dict[str, Any]] = None
        if manifest_path.exists():
            existing_manifest = load_and_validate_manifest(
                manifest_path,
                expected_uri=cfg["uri"],
                expected_database=cfg["database"],
            )

        ownership_issues = _verify_existing_nodes_owned_by_manifest(db_state, existing_manifest)
        if ownership_issues:
            raise DemoCollisionError("; ".join(ownership_issues))

        rival_id = bundle["rival_flow"].observation_id
        rival_exists_in_db = rival_id in db_state["flows_by_id"]
        rival_in_manifest = (
            existing_manifest is not None and rival_id in existing_manifest["flow_digests"]
        )

        if not include_unverified and (rival_exists_in_db or rival_in_manifest):
            raise DemoCollisionError(
                "Rival flow CDemoCorpLifecycleRival02 is already present from `--include-unverified` "
                "mode. Re-run with `seed --include-unverified` or run `cleanup` first."
            )

        if include_unverified and rival_exists_in_db and len(db_state["ef_edges"]) == 0:
            raise DemoCollisionError(
                "Rival flow CDemoCorpLifecycleRival02 already exists while Scenario E AlertEvent "
                "has 0 persisted CORRELATED_WITH edges (for example, Scenario F complete "
                "reevaluation already removed the stale edge). Run `cleanup` and re-run "
                "`seed --include-unverified`."
            )

        # Ensure schema BEFORE creating or modifying the local manifest file so
        # MigrationRequiredError leaves no orphan manifest on disk.
        ensure_schema(driver)

        preexisting_defs = (
            list(existing_manifest["preexisting_definition_ids"])
            if existing_manifest is not None
            else sorted(db_state["defs_by_id"].keys())
        )
        preexisting_ips = (
            list(existing_manifest["preexisting_scoped_ip_ids"])
            if existing_manifest is not None
            else list(db_state["existing_ips"])
        )
        preexisting_domains = (
            list(existing_manifest["preexisting_domain_ids"])
            if existing_manifest is not None
            else list(db_state["existing_domains"])
        )

        target_obs_ids = (
            bundle["all_obs_ids"] if include_unverified else bundle["baseline_obs_ids"]
        )
        target_scoped_ids = (
            bundle["all_scoped_ids"] if include_unverified else bundle["baseline_scoped_ids"]
        )
        target_flow_digests = {
            oid: bundle["flow_expectations"][oid]["payload_digest"] for oid in target_obs_ids
        }
        target_alert_digests = {
            eid: bundle["alert_expectations"][eid]["payload_digest"]
            for eid in bundle["event_ids"]
        }

        seed_mode = "with_unverified" if include_unverified else "baseline"
        manifest_payload: Dict[str, Any] = {
            "neo4j_uri": cfg["uri"],
            "neo4j_database": cfg["database"],
            "seed_mode": seed_mode,
            "complete": False,
            "failed_step": None,
            "completed_steps": [],
            "flow_digests": target_flow_digests,
            "alert_digests": target_alert_digests,
            "definition_ids": list(bundle["def_ids"]),
            "scoped_ip_ids": list(target_scoped_ids),
            "domain_ids": list(bundle["domain_ids"]),
            "preexisting_definition_ids": preexisting_defs,
            "preexisting_scoped_ip_ids": preexisting_ips,
            "preexisting_domain_ids": preexisting_domains,
        }
        current_manifest = write_manifest_atomic(manifest_path, manifest_payload)
        manifest_created_or_updated = True

        def _checkpoint(step: str) -> None:
            nonlocal current_manifest
            completed_steps.append(step)
            manifest_payload["completed_steps"] = list(completed_steps)
            current_manifest = write_manifest_atomic(manifest_path, manifest_payload)

        current_step = "corp_zeek"
        corp_zeek_res = ingest_zeek_conn_file(
            DEMO_DIR / "corp_conn.log.jsonl",
            sensor_id=DEMO_CORP_ZEEK_SENSOR,
            routing_domain_id=DEMO_CORP_DOMAIN,
            source_provenance=DEMO_CORP_ZEEK_PROVENANCE,
            driver=driver,
        )
        _checkpoint(current_step)

        current_step = "branch_zeek"
        branch_zeek_res = ingest_zeek_conn_file(
            DEMO_DIR / "branch_conn.log.jsonl",
            sensor_id=DEMO_BRANCH_ZEEK_SENSOR,
            routing_domain_id=DEMO_BRANCH_DOMAIN,
            source_provenance=DEMO_BRANCH_ZEEK_PROVENANCE,
            driver=driver,
        )
        _checkpoint(current_step)

        current_step = "corp_suricata"
        corp_suri_res = ingest_suricata_eve_file(
            DEMO_DIR / "corp_eve.jsonl",
            sensor_id=DEMO_CORP_SURICATA_SENSOR,
            ruleset_namespace=DEMO_RULESET_NS,
            log_source_id=DEMO_CORP_LOG_SOURCE_ID,
            routing_domain_id=DEMO_CORP_DOMAIN,
            source_provenance=DEMO_CORP_EVE_PROVENANCE,
            driver=driver,
        )
        _checkpoint(current_step)

        current_step = "branch_suricata"
        branch_suri_res = ingest_suricata_eve_file(
            DEMO_DIR / "branch_eve.jsonl",
            sensor_id=DEMO_BRANCH_SURICATA_SENSOR,
            ruleset_namespace=DEMO_RULESET_NS,
            log_source_id=DEMO_BRANCH_LOG_SOURCE_ID,
            routing_domain_id=DEMO_BRANCH_DOMAIN,
            source_provenance=DEMO_BRANCH_EVE_PROVENANCE,
            driver=driver,
        )
        _checkpoint(current_step)

        current_step = "corp_correlate"
        if include_unverified and rival_exists_in_db:
            non_ef_corp_ids = [
                a.event_id
                for a in bundle["corp_alerts"]
                if a.event_id != bundle["scenario_e"].event_id
            ]
            corp_corr_res = run_alert_flow_correlation(
                event_ids=non_ef_corp_ids,
                driver=driver,
            )
        else:
            corp_corr_res = run_alert_flow_correlation(
                routing_domain_id=DEMO_CORP_DOMAIN,
                driver=driver,
            )
        _checkpoint(current_step)

        current_step = "branch_correlate"
        branch_corr_res = run_alert_flow_correlation(
            routing_domain_id=DEMO_BRANCH_DOMAIN,
            driver=driver,
        )
        _checkpoint(current_step)

        rival_zeek_res = None
        incomplete_corr_res = None
        if include_unverified:
            current_step = "rival_zeek"
            rival_zeek_res = ingest_zeek_conn_file(
                DEMO_DIR / "corp_stale_rival_conn.log.jsonl",
                sensor_id=DEMO_CORP_ZEEK_SENSOR,
                routing_domain_id=DEMO_CORP_DOMAIN,
                source_provenance=DEMO_RIVAL_ZEEK_PROVENANCE,
                driver=driver,
            )
            _checkpoint(current_step)

            current_step = "incomplete_correlate"
            incomplete_corr_res = run_alert_flow_correlation(
                policy=CorrelationPolicy(candidate_cap=1),
                event_ids=[bundle["scenario_e"].event_id],
                driver=driver,
            )
            _checkpoint(current_step)

        current_step = "post_seed_verify"
        with driver.session() as session:
            final_state = session.execute_read(
                lambda tx: _inspect_demo_db_state_in_tx(tx, bundle=bundle)
            )

        expected_flows = 9 if include_unverified else 8
        expected_verified = 3 if include_unverified else 4
        expected_unverified = 1 if include_unverified else 0

        actual_counts = {
            "flow_observations": len(final_state["flows_by_id"]),
            "alert_events": len(final_state["alerts_by_id"]),
            "alert_definitions": len(final_state["defs_by_id"]),
            "verified_correlations": final_state["verified_correlations"],
            "unverified_incomplete_correlations": final_state[
                "unverified_incomplete_correlations"
            ],
            "routing_domains": len(final_state["existing_domains"]),
        }

        if (
            actual_counts["flow_observations"] != expected_flows
            or actual_counts["alert_events"] != 7
            or actual_counts["alert_definitions"] != 6
            or actual_counts["verified_correlations"] != expected_verified
            or actual_counts["unverified_incomplete_correlations"] != expected_unverified
            or final_state["unknown_status_correlations"] != 0
            or actual_counts["routing_domains"] != 2
        ):
            raise RuntimeError(
                f"Post-seed count verification failed: actual={actual_counts}, "
                f"expected flows={expected_flows}, alerts=7, definitions=6, "
                f"verified={expected_verified}, unverified_incomplete={expected_unverified}, domains=2."
            )

        if include_unverified:
            ef_edges = final_state["ef_edges"]
            if (
                len(ef_edges) != 1
                or ef_edges[0].get("verification_status") != "unverified_incomplete"
                or ef_edges[0].get("last_incomplete_reason") != "CANDIDATE_SET_TRUNCATED"
            ):
                raise RuntimeError(
                    f"Scenario E unverified_incomplete verification failed: {ef_edges!r}"
                )

        manifest_payload["complete"] = True
        manifest_payload["failed_step"] = None
        manifest_payload["completed_steps"] = list(completed_steps)
        current_manifest = write_manifest_atomic(manifest_path, manifest_payload)

        return {
            "command": "seed",
            "status": "ok",
            "seed_mode": seed_mode,
            "include_unverified": include_unverified,
            "neo4j_uri": cfg["uri"],
            "neo4j_database": cfg["database"],
            "manifest_path": str(Path(manifest_path)),
            "manifest_digest": current_manifest["manifest_digest"],
            "completed_steps": list(completed_steps),
            "counts": actual_counts,
            "step_summaries": {
                "corp_zeek_created": corp_zeek_res.persistence_summary.created_count,
                "corp_zeek_duplicate_matched": corp_zeek_res.persistence_summary.duplicate_matched_count,
                "branch_zeek_created": branch_zeek_res.persistence_summary.created_count,
                "branch_zeek_duplicate_matched": branch_zeek_res.persistence_summary.duplicate_matched_count,
                "corp_suricata_created": corp_suri_res.persistence_summary.created_count,
                "corp_suricata_duplicate_matched": corp_suri_res.persistence_summary.duplicate_matched_count,
                "branch_suricata_created": branch_suri_res.persistence_summary.created_count,
                "branch_suricata_duplicate_matched": branch_suri_res.persistence_summary.duplicate_matched_count,
                "corp_correlations_created": corp_corr_res.correlations_created,
                "corp_correlations_unchanged": corp_corr_res.correlations_unchanged,
                "branch_correlations_created": branch_corr_res.correlations_created,
                "branch_correlations_unchanged": branch_corr_res.correlations_unchanged,
                "rival_zeek_created": (
                    rival_zeek_res.persistence_summary.created_count
                    if rival_zeek_res is not None
                    else 0
                ),
                "rival_zeek_duplicate_matched": (
                    rival_zeek_res.persistence_summary.duplicate_matched_count
                    if rival_zeek_res is not None
                    else 0
                ),
                "incomplete_evaluations": (
                    incomplete_corr_res.incomplete_evaluations
                    if incomplete_corr_res is not None
                    else 0
                ),
                "incomplete_reason": (
                    "CANDIDATE_SET_TRUNCATED" if include_unverified else None
                ),
            },
            "scenarios": _scenario_ids_summary(bundle),
        }
    except Exception as exc:
        if manifest_created_or_updated and current_manifest is not None:
            try:
                failed_payload = dict(current_manifest)
                failed_payload["complete"] = False
                failed_payload["failed_step"] = current_step
                failed_payload["completed_steps"] = list(completed_steps)
                write_manifest_atomic(manifest_path, failed_payload)
            except Exception as manifest_exc:
                logger.warning("Could not persist partial seed marker to manifest: %s", manifest_exc)
        if isinstance(
            exc,
            (
                DemoCollisionError,
                DemoManifestError,
                MigrationRequiredError,
                ObservationConflictError,
                AlertEventConflictError,
                RuntimeError,
                ValueError,
            ),
        ):
            raise
        raise RuntimeError(f"Seed failed at step '{current_step}': {exc}") from exc
    finally:
        driver.close()


def run_status(
    *,
    manifest_path: Path = DEFAULT_DEMO_MANIFEST_PATH,
) -> Tuple[Dict[str, Any], int]:
    """Execute strictly read-only status inspection of the demo workspace."""
    cfg = _resolve_neo4j_env(require_confirmation=False, confirm_flag=False)
    bundle = precompute_demo_bundle()

    manifest: Optional[Dict[str, Any]] = None
    manifest_error: Optional[str] = None
    manifest_exists = Path(manifest_path).exists()
    if manifest_exists:
        try:
            manifest = load_and_validate_manifest(
                manifest_path,
                expected_uri=cfg["uri"],
                expected_database=cfg["database"],
            )
        except DemoManifestError as exc:
            manifest_error = str(exc)

    driver = GraphDatabase.driver(cfg["uri"], auth=(cfg["username"], cfg["password"]))
    try:
        try:
            driver.verify_connectivity()
            with driver.session() as session:
                db_state = session.execute_read(
                    lambda tx: _inspect_demo_db_state_in_tx(tx, bundle=bundle)
                )
        except (ServiceUnavailable, AuthError, ConnectionError, OSError) as exc:
            return (
                {
                    "command": "status",
                    "state": "database_unavailable",
                    "read_only": True,
                    "neo4j_uri": cfg["uri"],
                    "neo4j_database": cfg["database"],
                    "manifest_exists": manifest_exists,
                    "manifest_valid": manifest is not None,
                    "manifest_error": manifest_error,
                    "error": f"Neo4j database unavailable: {exc}",
                    "counts": None,
                    "scenarios": _scenario_ids_summary(bundle),
                },
                1,
            )

        counts = {
            "flow_observations": len(db_state["flows_by_id"]),
            "alert_events": len(db_state["alerts_by_id"]),
            "alert_definitions": len(db_state["defs_by_id"]),
            "verified_correlations": db_state["verified_correlations"],
            "unverified_incomplete_correlations": db_state[
                "unverified_incomplete_correlations"
            ],
            "unknown_status_correlations": db_state["unknown_status_correlations"],
            "routing_domains": len(db_state["existing_domains"]),
        }

        conflict_reasons: List[str] = []
        if manifest_error is not None:
            conflict_reasons.append(manifest_error)
        conflict_reasons.extend(_find_fixture_collisions(db_state, bundle))
        if manifest_error is None:
            conflict_reasons.extend(_verify_existing_nodes_owned_by_manifest(db_state, manifest))
        if db_state["unknown_status_correlations"] > 0:
            conflict_reasons.append(
                f"Found {db_state['unknown_status_correlations']} CORRELATED_WITH edge(s) with "
                "unrecognized verification_status."
            )

        if conflict_reasons:
            state = "conflict"
            exit_code = 1
        elif (
            counts["flow_observations"] == 0
            and counts["alert_events"] == 0
            and counts["verified_correlations"] == 0
            and counts["unverified_incomplete_correlations"] == 0
            and manifest is None
        ):
            state = "empty"
            exit_code = 0
        elif manifest is not None and not manifest["complete"]:
            state = "partially_seeded"
            exit_code = 0
        elif (
            counts["flow_observations"] == 9
            and counts["alert_events"] == 7
            and counts["alert_definitions"] == 6
            and counts["verified_correlations"] == 3
            and counts["unverified_incomplete_correlations"] == 1
            and counts["routing_domains"] == 2
            and manifest is not None
            and manifest["complete"]
            and manifest["seed_mode"] == "with_unverified"
        ):
            state = "seeded_with_unverified"
            exit_code = 0
        elif (
            counts["flow_observations"] == 8
            and counts["alert_events"] == 7
            and counts["alert_definitions"] == 6
            and counts["verified_correlations"] == 4
            and counts["unverified_incomplete_correlations"] == 0
            and counts["routing_domains"] == 2
            and manifest is not None
            and manifest["complete"]
            and manifest["seed_mode"] == "baseline"
        ):
            state = "seeded_baseline"
            exit_code = 0
        else:
            state = "partially_seeded"
            exit_code = 0

        payload: Dict[str, Any] = {
            "command": "status",
            "state": state,
            "read_only": True,
            "neo4j_uri": cfg["uri"],
            "neo4j_database": cfg["database"],
            "manifest_exists": manifest_exists,
            "manifest_path": str(Path(manifest_path)),
            "manifest_valid": manifest is not None,
            "manifest_complete": manifest["complete"] if manifest is not None else False,
            "seed_mode": manifest["seed_mode"] if manifest is not None else None,
            "manifest_error": manifest_error,
            "conflicts": conflict_reasons,
            "counts": counts,
            "scenarios": _scenario_ids_summary(bundle),
        }
        return payload, exit_code
    finally:
        driver.close()


def run_cleanup(
    *,
    confirm_disposable_target: bool = False,
    manifest_path: Path = DEFAULT_DEMO_MANIFEST_PATH,
) -> Dict[str, Any]:
    """Safely remove ONLY verified manifest-owned V2 demo entities."""
    cfg = _resolve_neo4j_env(
        require_confirmation=True,
        confirm_flag=confirm_disposable_target,
    )
    bundle = precompute_demo_bundle()
    resolved_manifest = Path(manifest_path)

    driver = GraphDatabase.driver(cfg["uri"], auth=(cfg["username"], cfg["password"]))
    try:
        driver.verify_connectivity()

        with driver.session() as session:
            db_state = session.execute_read(
                lambda tx: _inspect_demo_db_state_in_tx(tx, bundle=bundle)
            )

        if not resolved_manifest.exists():
            if db_state["flows_by_id"] or db_state["alerts_by_id"]:
                raise DemoManifestError(
                    f"Ownership manifest '{resolved_manifest}' is missing while "
                    f"{len(db_state['flows_by_id'])} FlowObservation and "
                    f"{len(db_state['alerts_by_id'])} AlertEvent node(s) matching demo IDs "
                    "exist in Neo4j. Refusing unverified deletion."
                )
            return {
                "command": "cleanup",
                "status": "ok",
                "already_clean": True,
                "neo4j_uri": cfg["uri"],
                "neo4j_database": cfg["database"],
                "manifest_path": str(resolved_manifest),
                "manifest_removed": False,
                "deleted": {
                    "alerts_deleted": 0,
                    "flows_deleted": 0,
                    "definitions_deleted": 0,
                    "ips_deleted": 0,
                    "domains_deleted": 0,
                },
            }

        manifest = load_and_validate_manifest(
            resolved_manifest,
            expected_uri=cfg["uri"],
            expected_database=cfg["database"],
        )

        # Verify all existing nodes matching manifest IDs match expected digests & metadata
        # before deleting anything.
        collision_issues = _find_fixture_collisions(db_state, bundle)
        if collision_issues:
            raise DemoCollisionError(
                "Cleanup preflight refused due to entity mismatch: "
                + "; ".join(collision_issues)
            )

        ownership_issues = _verify_existing_nodes_owned_by_manifest(db_state, manifest)
        if ownership_issues:
            raise DemoCollisionError(
                "Cleanup preflight refused due to ownership mismatch: "
                + "; ".join(ownership_issues)
            )

        flow_digest_rows = [
            {"id": oid, "payload_digest": digest}
            for oid, digest in sorted(manifest["flow_digests"].items())
        ]
        alert_digest_rows = [
            {"id": eid, "payload_digest": digest}
            for eid, digest in sorted(manifest["alert_digests"].items())
        ]

        deleted = cleanup_owned_entities(
            driver,
            event_ids=manifest["alert_digests"].keys(),
            obs_ids=manifest["flow_digests"].keys(),
            def_ids=manifest["definition_ids"],
            scoped_ids=manifest["scoped_ip_ids"],
            domain_ids=manifest["domain_ids"],
            flow_digests=flow_digest_rows,
            alert_digests=alert_digest_rows,
            skip_def_ids=manifest["preexisting_definition_ids"],
            skip_scoped_ids=manifest["preexisting_scoped_ip_ids"],
            skip_domain_ids=manifest["preexisting_domain_ids"],
        )

        with driver.session() as session:
            remaining_state = session.execute_read(
                lambda tx: _inspect_demo_db_state_in_tx(tx, bundle=bundle)
            )

        residual_flows = [
            oid for oid in manifest["flow_digests"] if oid in remaining_state["flows_by_id"]
        ]
        residual_alerts = [
            eid for eid in manifest["alert_digests"] if eid in remaining_state["alerts_by_id"]
        ]
        if residual_flows or residual_alerts:
            raise RuntimeError(
                "Cleanup failed post-deletion verification: residual owned entities remain "
                f"(flows={residual_flows}, alerts={residual_alerts})."
            )

        resolved_manifest.unlink()
        return {
            "command": "cleanup",
            "status": "ok",
            "already_clean": False,
            "neo4j_uri": cfg["uri"],
            "neo4j_database": cfg["database"],
            "manifest_path": str(resolved_manifest),
            "manifest_removed": True,
            "deleted": deleted,
        }
    finally:
        driver.close()


def _format_human_seed(res: Dict[str, Any]) -> str:
    c = res["counts"]
    s = res["scenarios"]
    lines = [
        f"V2 Demo Seed Complete ({res['seed_mode']})",
        f"  Neo4j URI: {res['neo4j_uri']} (db={res['neo4j_database']})",
        f"  Manifest:  {res['manifest_path']}",
        f"  Counts:    {c['flow_observations']} FlowObservations, {c['alert_events']} AlertEvents, "
        f"{c['alert_definitions']} AlertDefinitions, {c['routing_domains']} RoutingDomains",
        f"  Links:     {c['verified_correlations']} verified, "
        f"{c['unverified_incomplete_correlations']} unverified_incomplete",
        "  Scenario IDs (derived from real fixtures):",
        f"    Scenario A (correlated TLS):  {s['scenario_a_event_id']}",
        f"    Scenario B (unlinked probe):  {s['scenario_b_event_id']}",
        f"    Scenario E (lifecycle alert): {s['scenario_e_event_id']}",
        "  Next steps (start servers separately):",
        "    1) uvicorn src.api.app:app --host 127.0.0.1 --port 8000",
        "    2) cd frontend && npm run dev",
        "    3) Open http://localhost:5173 (Overview -> Open Suricata Events / Alert-Flow Correlations)",
    ]
    return "\n".join(lines)


def _format_human_status(res: Dict[str, Any]) -> str:
    lines = [
        f"V2 Demo Status: {res['state']} (read_only={res['read_only']})",
        f"  Neo4j URI: {res['neo4j_uri']} (db={res['neo4j_database']})",
        f"  Manifest:  {res.get('manifest_path', 'n/a')} "
        f"(exists={res['manifest_exists']}, valid={res['manifest_valid']})",
    ]
    counts = res.get("counts")
    if counts is not None:
        lines.extend(
            [
                f"  Counts:    {counts['flow_observations']} FlowObservations, "
                f"{counts['alert_events']} AlertEvents, "
                f"{counts['alert_definitions']} AlertDefinitions, "
                f"{counts['routing_domains']} RoutingDomains",
                f"  Links:     {counts['verified_correlations']} verified, "
                f"{counts['unverified_incomplete_correlations']} unverified_incomplete",
            ]
        )
    if res.get("error"):
        lines.append(f"  Error:     {res['error']}")
    for conflict in res.get("conflicts") or []:
        lines.append(f"  Conflict:  {conflict}")
    return "\n".join(lines)


def _format_human_cleanup(res: Dict[str, Any]) -> str:
    d = res["deleted"]
    lines = [
        f"V2 Demo Cleanup Complete (already_clean={res['already_clean']})",
        f"  Neo4j URI: {res['neo4j_uri']} (db={res['neo4j_database']})",
        f"  Manifest removed: {res['manifest_removed']} ({res['manifest_path']})",
        "  Deleted counts: "
        f"alerts={d['alerts_deleted']}, flows={d['flows_deleted']}, "
        f"definitions={d['definitions_deleted']}, ips={d['ips_deleted']}, "
        f"domains={d['domains_deleted']}",
    ]
    return "\n".join(lines)


def build_arg_parser() -> argparse.ArgumentParser:
    """Construct the CLI parser accepting common flags before or after the subcommand."""
    shared_opts = argparse.ArgumentParser(add_help=False)
    shared_opts.add_argument(
        "--json",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Emit machine-readable deterministic JSON output.",
    )
    shared_opts.add_argument(
        "--manifest-path",
        default=argparse.SUPPRESS,
        help=f"Path to ownership manifest file (default: {DEFAULT_DEMO_MANIFEST_PATH}).",
    )

    confirm_opts = argparse.ArgumentParser(add_help=False)
    confirm_opts.add_argument(
        "--confirm-disposable-target",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Confirm target Neo4j instance is disposable (or set V2_DEMO_ALLOW_DISPOSABLE_DB=1).",
    )

    parser = argparse.ArgumentParser(
        description="Safe interactive V2 Zeek-Suricata demo seed/status/cleanup CLI (Phase 5A).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        default=False,
        help="Emit machine-readable deterministic JSON output.",
    )
    parser.add_argument(
        "--manifest-path",
        default=str(DEFAULT_DEMO_MANIFEST_PATH),
        help=f"Path to ownership manifest file (default: {DEFAULT_DEMO_MANIFEST_PATH}).",
    )
    parser.add_argument(
        "--confirm-disposable-target",
        action="store_true",
        default=False,
        help="Confirm target Neo4j instance is disposable (or set V2_DEMO_ALLOW_DISPOSABLE_DB=1).",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    seed_parser = subparsers.add_parser(
        "seed",
        parents=[shared_opts, confirm_opts],
        help="Idempotently seed V2 demo fixtures via real Zeek, Suricata, and correlation services.",
    )
    seed_parser.add_argument(
        "--include-unverified",
        action="store_true",
        default=False,
        help=(
            "Also ingest rival flow and run --candidate-cap 1 reevaluation to produce "
            "Scenario E unverified_incomplete (CANDIDATE_SET_TRUNCATED)."
        ),
    )

    subparsers.add_parser(
        "status",
        parents=[shared_opts],
        help="Read-only inspection of scoped V2 demo entities and correlations.",
    )

    subparsers.add_parser(
        "cleanup",
        parents=[shared_opts, confirm_opts],
        help="Remove ONLY verified manifest-owned V2 demo entities.",
    )

    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.WARNING if args.json else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    manifest_path = Path(args.manifest_path)

    try:
        if args.command == "seed":
            result = run_seed(
                include_unverified=bool(args.include_unverified),
                confirm_disposable_target=bool(args.confirm_disposable_target),
                manifest_path=manifest_path,
            )
            if args.json:
                print(json.dumps(result, indent=2, sort_keys=True))
            else:
                print(_format_human_seed(result))
            return 0

        if args.command == "status":
            result, exit_code = run_status(manifest_path=manifest_path)
            if args.json:
                print(json.dumps(result, indent=2, sort_keys=True))
            else:
                print(_format_human_status(result))
            return exit_code

        if args.command == "cleanup":
            result = run_cleanup(
                confirm_disposable_target=bool(args.confirm_disposable_target),
                manifest_path=manifest_path,
            )
            if args.json:
                print(json.dumps(result, indent=2, sort_keys=True))
            else:
                print(_format_human_cleanup(result))
            return 0

        raise RuntimeError(f"Unsupported command: {args.command}")
    except Exception as exc:
        if args.json:
            print(
                json.dumps(
                    {
                        "command": args.command,
                        "status": "error",
                        "error_type": type(exc).__name__,
                        "error": str(exc),
                    },
                    indent=2,
                    sort_keys=True,
                )
            )
        else:
            print(f"ERROR ({type(exc).__name__}): {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
