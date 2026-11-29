"""
Shared fail-closed V2 demo fixture, validation, manifest, and owned-cleanup helpers.

Used by both the interactive V2 demo CLI (`scripts/v2_demo.py`) and the real-stack
headless Chromium smoke test (`scripts/v2_browser_smoke.py`).

Safety invariants:
- Rejects non-loopback Neo4j hosts (only localhost, 127.0.0.1, ::1 are permitted).
- Rejects URIs containing embedded credentials, invalid schemes, or invalid ports.
- Rejects unexpected target Neo4j database names (only default 'neo4j' permitted).
- Precomputes deterministic entity IDs and immutable payload digests using the real
  Zeek and Suricata parsers and repository payload builders (never fabricated IDs).
- Cleanup deletes only verified owned entities and never executes global workspace
  deletions or removes shared IP/AlertDefinition/RoutingDomain nodes still needed
  by unrelated records.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import tempfile
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple
from urllib.parse import urlparse

from src.graph.repository import (
    suricata_alert_to_payload,
    zeek_observation_to_payload,
)
from src.ingestion.suricata_eve_parser import parse_suricata_eve_alert_file
from src.ingestion.zeek_conn_parser import parse_zeek_conn_file

_REPO_ROOT = Path(__file__).resolve().parent.parent.parent
DEMO_DIR = _REPO_ROOT / "tests" / "fixtures" / "demo_v2"

DEMO_CORP_DOMAIN = "demo-v2-corp"
DEMO_BRANCH_DOMAIN = "demo-v2-branch"
DEMO_DOMAINS: Tuple[str, ...] = (DEMO_CORP_DOMAIN, DEMO_BRANCH_DOMAIN)
DEMO_RULESET_NS = "demo-v2-rules"

DEMO_CORP_ZEEK_SENSOR = "zeek-demo-01"
DEMO_BRANCH_ZEEK_SENSOR = "zeek-branch-01"
DEMO_CORP_SURICATA_SENSOR = "suricata-demo-01"
DEMO_BRANCH_SURICATA_SENSOR = "suricata-branch-01"
DEMO_CORP_LOG_SOURCE_ID = "corp-eve-demo-01"
DEMO_BRANCH_LOG_SOURCE_ID = "branch-eve-demo-01"

DEMO_CORP_ZEEK_PROVENANCE = "phase4e-corp-zeek"
DEMO_BRANCH_ZEEK_PROVENANCE = "phase4e-branch-zeek"
DEMO_RIVAL_ZEEK_PROVENANCE = "phase4e-corp-rival-zeek"
DEMO_CORP_EVE_PROVENANCE = "phase4e-corp-eve"
DEMO_BRANCH_EVE_PROVENANCE = "phase4e-branch-eve"

ALLOWED_NEO4J_SCHEMES = frozenset({"bolt", "neo4j", "bolt+s", "bolt+ssc", "neo4j+s", "neo4j+ssc"})
LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
ALLOWED_DEMO_DATABASES = frozenset({"neo4j"})

DEFAULT_DEMO_MANIFEST_FILENAME = ".v2_demo_manifest.json"
DEFAULT_DEMO_MANIFEST_PATH = _REPO_ROOT / DEFAULT_DEMO_MANIFEST_FILENAME
MANIFEST_VERSION = 1


class DemoManifestError(RuntimeError):
    """Raised when the V2 demo ownership manifest is missing, malformed, or mismatched."""


class DemoCollisionError(RuntimeError):
    """Raised when pre-existing database entities collide with demo IDs or fail ownership checks."""


def validate_disposable_neo4j_uri(uri: str) -> str:
    """Validate that a Neo4j URI targets only a local loopback disposable endpoint.

    Never assumes a URI is disposable merely because its hostname contains 'test' or 'demo'.
    Raises RuntimeError on any unsafe, invalid, or credential-bearing URI.
    """
    if not isinstance(uri, str) or not uri.strip():
        raise RuntimeError("Neo4j URI must be a non-empty Bolt/Neo4j URI.")
    cleaned = uri.strip()
    parsed = urlparse(cleaned)

    scheme = (parsed.scheme or "").lower()
    if scheme not in ALLOWED_NEO4J_SCHEMES:
        raise RuntimeError(
            f"Refusing to run against unsupported Neo4j URI scheme {parsed.scheme!r}. "
            f"Allowed schemes: {sorted(ALLOWED_NEO4J_SCHEMES)}."
        )
    if parsed.username is not None or parsed.password is not None:
        raise RuntimeError(
            "Refusing Neo4j URI with embedded credentials; pass credentials via "
            "environment variables."
        )
    host = (parsed.hostname or "").lower()
    if host not in LOOPBACK_HOSTS:
        raise RuntimeError(
            f"Refusing to run against non-loopback Neo4j host "
            f"{parsed.hostname!r} (URI: {cleaned!r}). Only local disposable loopback hosts "
            f"{sorted(LOOPBACK_HOSTS)} are permitted."
        )
    try:
        port = parsed.port
    except ValueError as exc:
        raise RuntimeError(f"Invalid port in Neo4j URI {cleaned!r}: {exc}") from exc
    if port is not None and not (1 <= port <= 65535):
        raise RuntimeError(f"Out-of-range port in Neo4j URI {cleaned!r}: {port}")

    return cleaned


def validate_demo_target_database(database: Optional[str]) -> str:
    """Reject non-default target databases so demo commands never touch custom DBs."""
    if database is None or not str(database).strip():
        return "neo4j"
    cleaned = str(database).strip().lower()
    if cleaned not in ALLOWED_DEMO_DATABASES:
        raise RuntimeError(
            f"Refusing to target unexpected Neo4j database {database!r}. "
            f"Allowed database(s): {sorted(ALLOWED_DEMO_DATABASES)}."
        )
    return cleaned


def require_disposable_neo4j_env() -> Dict[str, str]:
    """Require explicit RUN_NEO4J_INTEGRATION=1 and loopback NEO4J_TEST_* credentials."""
    if os.environ.get("RUN_NEO4J_INTEGRATION") != "1":
        raise RuntimeError(
            "Refusing to run: set RUN_NEO4J_INTEGRATION=1 to confirm disposable Neo4j target."
        )
    uri = os.environ.get("NEO4J_TEST_URI")
    username = os.environ.get("NEO4J_TEST_USERNAME")
    password = os.environ.get("NEO4J_TEST_PASSWORD")
    if not uri or not username or not password:
        raise RuntimeError(
            "NEO4J_TEST_URI, NEO4J_TEST_USERNAME, and NEO4J_TEST_PASSWORD must all be set."
        )
    validated_uri = validate_disposable_neo4j_uri(uri)
    return {"uri": validated_uri, "username": username, "password": password}


def assert_database_is_empty(driver) -> None:
    """Fail closed if the target Neo4j database already contains any nodes."""
    with driver.session() as session:
        rec = session.run("MATCH (n) RETURN count(n) AS total_nodes").single()
        total_nodes = int(rec["total_nodes"]) if rec is not None else 0
    if total_nodes != 0:
        raise RuntimeError(
            f"Refusing to run browser smoke validation against non-empty Neo4j database "
            f"({total_nodes} existing node(s) found). Start a fresh disposable container "
            "(e.g. `docker compose down && docker compose up -d neo4j-test`) before running."
        )


def precompute_demo_bundle(demo_dir: Path = DEMO_DIR) -> Dict[str, Any]:
    """Parse V2 demo fixtures using real parsers and compute deterministic IDs and digests."""
    corp_flows, _ = parse_zeek_conn_file(
        demo_dir / "corp_conn.log.jsonl",
        sensor_id=DEMO_CORP_ZEEK_SENSOR,
        routing_domain_id=DEMO_CORP_DOMAIN,
        source_provenance=DEMO_CORP_ZEEK_PROVENANCE,
    )
    branch_flows, _ = parse_zeek_conn_file(
        demo_dir / "branch_conn.log.jsonl",
        sensor_id=DEMO_BRANCH_ZEEK_SENSOR,
        routing_domain_id=DEMO_BRANCH_DOMAIN,
        source_provenance=DEMO_BRANCH_ZEEK_PROVENANCE,
    )
    rival_flows, _ = parse_zeek_conn_file(
        demo_dir / "corp_stale_rival_conn.log.jsonl",
        sensor_id=DEMO_CORP_ZEEK_SENSOR,
        routing_domain_id=DEMO_CORP_DOMAIN,
        source_provenance=DEMO_RIVAL_ZEEK_PROVENANCE,
    )
    corp_alerts, _ = parse_suricata_eve_alert_file(
        demo_dir / "corp_eve.jsonl",
        sensor_id=DEMO_CORP_SURICATA_SENSOR,
        ruleset_namespace=DEMO_RULESET_NS,
        log_source_id=DEMO_CORP_LOG_SOURCE_ID,
        routing_domain_id=DEMO_CORP_DOMAIN,
        source_provenance=DEMO_CORP_EVE_PROVENANCE,
    )
    branch_alerts, _ = parse_suricata_eve_alert_file(
        demo_dir / "branch_eve.jsonl",
        sensor_id=DEMO_BRANCH_SURICATA_SENSOR,
        ruleset_namespace=DEMO_RULESET_NS,
        log_source_id=DEMO_BRANCH_LOG_SOURCE_ID,
        routing_domain_id=DEMO_BRANCH_DOMAIN,
        source_provenance=DEMO_BRANCH_EVE_PROVENANCE,
    )

    baseline_flows = corp_flows + branch_flows
    all_flows = baseline_flows + rival_flows
    all_alerts = corp_alerts + branch_alerts

    flow_expectations: Dict[str, Dict[str, Any]] = {}
    for flow in all_flows:
        payload = zeek_observation_to_payload(flow)
        flow_expectations[payload["observation_id"]] = {
            "observation_id": payload["observation_id"],
            "payload_digest": payload["payload_digest"],
            "routing_domain_id": payload["routing_domain_id"],
            "sensor_id": payload["sensor_id"],
            "source_type": payload["source_type"],
            "source_provenance": payload["source_provenance"],
            "zeek_uid": payload["zeek_uid"],
            "is_rival": flow in rival_flows,
        }

    alert_expectations: Dict[str, Dict[str, Any]] = {}
    definition_expectations: Dict[str, Dict[str, Any]] = {}
    for alert in all_alerts:
        payload = suricata_alert_to_payload(alert)
        alert_expectations[payload["event_id"]] = {
            "event_id": payload["event_id"],
            "payload_digest": payload["payload_digest"],
            "routing_domain_id": payload["routing_domain_id"],
            "sensor_id": payload["sensor_id"],
            "source_type": payload["source_type"],
            "source_provenance": payload["source_provenance"],
            "log_source_id": payload["log_source_id"],
            "ruleset_namespace": payload["ruleset_namespace"],
            "alert_definition_id": payload["alert_definition_id"],
            "sid": payload["sid"],
        }
        def_id = payload["alert_definition_id"]
        if def_id not in definition_expectations:
            definition_expectations[def_id] = {
                "definition_id": def_id,
                "engine": payload["source_type"],
                "ruleset_namespace": payload["ruleset_namespace"],
                "gid": payload["gid"],
                "sid": payload["sid"],
            }

    baseline_scoped_ids = sorted(
        {
            *(f.src_scoped_id for f in baseline_flows),
            *(f.dst_scoped_id for f in baseline_flows),
            *(a.src_scoped_id for a in all_alerts),
            *(a.dst_scoped_id for a in all_alerts),
        }
    )
    all_scoped_ids = sorted(
        {
            *baseline_scoped_ids,
            *(f.src_scoped_id for f in rival_flows),
            *(f.dst_scoped_id for f in rival_flows),
        }
    )

    scenario_a = next(a for a in corp_alerts if a.sid == 9100001)
    scenario_b = next(a for a in corp_alerts if a.sid == 9100002)
    scenario_e = next(a for a in corp_alerts if a.sid == 9100005)
    flow_a = next(f for f in corp_flows if f.zeek_uid == "CDemoCorpStrong01")
    flow_ef = next(f for f in corp_flows if f.zeek_uid == "CDemoCorpLifecycle01")
    rival_flow = next(f for f in rival_flows if f.zeek_uid == "CDemoCorpLifecycleRival02")

    return {
        "corp_flows": corp_flows,
        "branch_flows": branch_flows,
        "rival_flows": rival_flows,
        "baseline_flows": baseline_flows,
        "all_flows": all_flows,
        "corp_alerts": corp_alerts,
        "branch_alerts": branch_alerts,
        "all_alerts": all_alerts,
        "event_ids": sorted(alert_expectations.keys()),
        "baseline_obs_ids": sorted(f.observation_id for f in baseline_flows),
        "all_obs_ids": sorted(flow_expectations.keys()),
        "rival_obs_ids": sorted(f.observation_id for f in rival_flows),
        "def_ids": sorted(definition_expectations.keys()),
        "baseline_scoped_ids": baseline_scoped_ids,
        "all_scoped_ids": all_scoped_ids,
        "domain_ids": sorted(DEMO_DOMAINS),
        "flow_expectations": flow_expectations,
        "alert_expectations": alert_expectations,
        "definition_expectations": definition_expectations,
        "scenario_a": scenario_a,
        "scenario_b": scenario_b,
        "scenario_e": scenario_e,
        "flow_a": flow_a,
        "flow_ef": flow_ef,
        "rival_flow": rival_flow,
    }


def precompute_demo_entity_ids(demo_dir: Path = DEMO_DIR) -> Dict[str, Any]:
    """Backwards-compatible entity ID summary matching Phase 4E smoke expectations."""
    bundle = precompute_demo_bundle(demo_dir=demo_dir)
    return {
        "corp_flows": bundle["corp_flows"],
        "branch_flows": bundle["branch_flows"],
        "corp_alerts": bundle["corp_alerts"],
        "branch_alerts": bundle["branch_alerts"],
        "event_ids": bundle["event_ids"],
        "obs_ids": bundle["all_obs_ids"],
        "def_ids": bundle["def_ids"],
        "scoped_ids": bundle["all_scoped_ids"],
        "domain_ids": bundle["domain_ids"],
    }


def cleanup_owned_entities(
    driver,
    *,
    event_ids: Iterable[str] = (),
    obs_ids: Iterable[str] = (),
    def_ids: Iterable[str] = (),
    scoped_ids: Iterable[str] = (),
    domain_ids: Iterable[str] = (),
    flow_digests: Optional[Sequence[Dict[str, str]]] = None,
    alert_digests: Optional[Sequence[Dict[str, str]]] = None,
    skip_def_ids: Iterable[str] = (),
    skip_scoped_ids: Iterable[str] = (),
    skip_domain_ids: Iterable[str] = (),
) -> Dict[str, int]:
    """Remove ONLY verified demo-owned entities inside managed write transactions.

    When `flow_digests` / `alert_digests` are provided, Neo4j deletion predicates
    require both exact entity ID AND exact expected `payload_digest`.
    Shared `AlertDefinition`, `IPAddress`, and `RoutingDomain` nodes listed in
    `skip_*` or still referenced by unrelated external relationships are preserved.
    """
    e_list = sorted(set(str(x) for x in event_ids))
    o_list = sorted(set(str(x) for x in obs_ids))
    skip_defs = set(str(x) for x in skip_def_ids)
    skip_ips = set(str(x) for x in skip_scoped_ids)
    skip_doms = set(str(x) for x in skip_domain_ids)
    d_list = sorted(d for d in set(str(x) for x in def_ids) if d not in skip_defs)
    s_list = sorted(s for s in set(str(x) for x in scoped_ids) if s not in skip_ips)
    dom_list = sorted(d for d in set(str(x) for x in domain_ids) if d not in skip_doms)

    alert_rows = list(alert_digests) if alert_digests is not None else None
    flow_rows = list(flow_digests) if flow_digests is not None else None

    def _extract_deleted_count(result) -> int:
        if result is None or not hasattr(result, "single"):
            return 0
        rec = result.single()
        if rec is None:
            return 0
        val = rec["deleted_count"] if isinstance(rec, dict) else rec.get("deleted_count")
        return int(val) if val is not None else 0

    def _delete_tx(tx) -> Dict[str, int]:
        alerts_deleted = 0
        flows_deleted = 0
        definitions_deleted = 0
        ips_deleted = 0
        domains_deleted = 0

        if alert_rows is not None:
            if alert_rows:
                res = tx.run(
                    "UNWIND $rows AS row "
                    "MATCH (ae:AlertEvent {event_id: row.id}) "
                    "WHERE ae.payload_digest = row.payload_digest "
                    "DETACH DELETE ae "
                    "RETURN count(ae) AS deleted_count",
                    rows=alert_rows,
                )
                alerts_deleted = _extract_deleted_count(res)
        elif e_list:
            res = tx.run(
                "MATCH (ae:AlertEvent) WHERE ae.event_id IN $eids "
                "DETACH DELETE ae "
                "RETURN count(ae) AS deleted_count",
                eids=e_list,
            )
            alerts_deleted = _extract_deleted_count(res)

        if flow_rows is not None:
            if flow_rows:
                res = tx.run(
                    "UNWIND $rows AS row "
                    "MATCH (fo:FlowObservation {observation_id: row.id}) "
                    "WHERE fo.payload_digest = row.payload_digest "
                    "DETACH DELETE fo "
                    "RETURN count(fo) AS deleted_count",
                    rows=flow_rows,
                )
                flows_deleted = _extract_deleted_count(res)
        elif o_list:
            res = tx.run(
                "MATCH (fo:FlowObservation) WHERE fo.observation_id IN $oids "
                "DETACH DELETE fo "
                "RETURN count(fo) AS deleted_count",
                oids=o_list,
            )
            flows_deleted = _extract_deleted_count(res)

        if d_list:
            res = tx.run(
                "MATCH (ad:AlertDefinition) WHERE ad.definition_id IN $dids "
                "AND NOT (()-[:TRIGGERED_RULE]->(ad)) "
                "DETACH DELETE ad "
                "RETURN count(ad) AS deleted_count",
                dids=d_list,
            )
            definitions_deleted = _extract_deleted_count(res)

        if s_list:
            res = tx.run(
                "MATCH (ip:IPAddress) WHERE ip.scoped_id IN $sids "
                "OPTIONAL MATCH (ip)-[r]-() WHERE type(r) <> 'IN_DOMAIN' "
                "WITH ip, count(r) AS other_rels "
                "WHERE other_rels = 0 "
                "DETACH DELETE ip "
                "RETURN count(ip) AS deleted_count",
                sids=s_list,
            )
            ips_deleted = _extract_deleted_count(res)

        if dom_list:
            res = tx.run(
                "MATCH (rd:RoutingDomain) WHERE rd.domain_id IN $doms "
                "OPTIONAL MATCH (rd)-[r]-() "
                "WITH rd, count(r) AS rels "
                "WHERE rels = 0 "
                "DELETE rd "
                "RETURN count(rd) AS deleted_count",
                doms=dom_list,
            )
            domains_deleted = _extract_deleted_count(res)

        return {
            "alerts_deleted": alerts_deleted,
            "flows_deleted": flows_deleted,
            "definitions_deleted": definitions_deleted,
            "ips_deleted": ips_deleted,
            "domains_deleted": domains_deleted,
        }

    with driver.session() as session:
        return session.execute_write(_delete_tx)


def snapshot_full_disposable_graph(
    driver,
    *,
    domains: Sequence[str] = DEMO_DOMAINS,
) -> Dict[str, Any]:
    """Capture global label/rel counts, demo entity digests, CORRELATED_WITH props, and schema."""
    dom_list = list(domains)

    def _read_snapshot(tx) -> Dict[str, Any]:
        label_counts = sorted(
            (tuple(sorted(rec["lbls"])), int(rec["cnt"]))
            for rec in tx.run(
                "MATCH (n) RETURN labels(n) AS lbls, count(n) AS cnt"
            )
        )
        rel_counts = sorted(
            (str(rec["rel_type"]), int(rec["cnt"]))
            for rec in tx.run(
                "MATCH ()-[r]->() RETURN type(r) AS rel_type, count(r) AS cnt"
            )
        )
        alert_digests = [
            (str(rec["eid"]), rec["digest"])
            for rec in tx.run(
                "MATCH (ae:AlertEvent) WHERE ae.routing_domain_id IN $doms "
                "RETURN ae.event_id AS eid, ae.payload_digest AS digest "
                "ORDER BY ae.event_id ASC",
                doms=dom_list,
            )
        ]
        flow_digests = [
            (str(rec["oid"]), rec["digest"])
            for rec in tx.run(
                "MATCH (fo:FlowObservation) WHERE fo.routing_domain_id IN $doms "
                "RETURN fo.observation_id AS oid, fo.payload_digest AS digest "
                "ORDER BY fo.observation_id ASC",
                doms=dom_list,
            )
        ]
        edges = [
            (str(rec["eid"]), str(rec["oid"]), dict(rec["props"]))
            for rec in tx.run(
                "MATCH (ae:AlertEvent)-[r:CORRELATED_WITH]->(fo:FlowObservation) "
                "WHERE ae.routing_domain_id IN $doms "
                "RETURN ae.event_id AS eid, fo.observation_id AS oid, properties(r) AS props "
                "ORDER BY ae.event_id ASC, fo.observation_id ASC",
                doms=dom_list,
            )
        ]
        return {
            "label_counts": label_counts,
            "rel_counts": rel_counts,
            "alert_digests": alert_digests,
            "flow_digests": flow_digests,
            "edges": edges,
        }

    with driver.session() as session:
        data = session.execute_read(_read_snapshot)
        # Execute schema introspection separately (Neo4j 5 forbids mixing data and schema reads in one tx).
        constraints = sorted(
            str(rec["name"])
            for rec in session.execute_read(lambda tx: list(tx.run("SHOW CONSTRAINTS YIELD name")))
        )
        indexes = sorted(
            str(rec["name"])
            for rec in session.execute_read(lambda tx: list(tx.run("SHOW INDEXES YIELD name")))
        )

    data["constraints"] = constraints
    data["indexes"] = indexes
    return data


def compute_manifest_digest(payload: Dict[str, Any]) -> str:
    """Compute a canonical SHA-256 integrity digest over all manifest fields except manifest_digest."""
    canonical = {k: v for k, v in payload.items() if k != "manifest_digest"}
    serialized = json.dumps(
        canonical,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def write_manifest_atomic(path: Path, payload: Dict[str, Any]) -> Dict[str, Any]:
    """Sign a demo manifest payload with `manifest_digest` and write it atomically."""
    resolved = Path(path)
    resolved.parent.mkdir(parents=True, exist_ok=True)
    signed = {k: v for k, v in payload.items() if k != "manifest_digest"}
    signed["manifest_version"] = MANIFEST_VERSION
    signed["manifest_digest"] = compute_manifest_digest(signed)
    serialized = json.dumps(signed, indent=2, sort_keys=True, ensure_ascii=False) + "\n"

    fd, tmp_name = tempfile.mkstemp(
        prefix=".v2_demo_manifest_",
        suffix=".tmp",
        dir=str(resolved.parent),
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(serialized)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, resolved)
    except Exception:
        if os.path.exists(tmp_name):
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
        raise
    return signed


def load_and_validate_manifest(
    path: Path,
    *,
    expected_uri: str,
    expected_database: str = "neo4j",
) -> Dict[str, Any]:
    """Load and cryptographically/structurally validate a V2 demo ownership manifest.

    Fails closed (raises DemoManifestError) on missing file, invalid JSON, corrupted
    manifest_digest, unexpected schema fields, or URI/database mismatch.
    """
    resolved = Path(path)
    if not resolved.exists():
        raise DemoManifestError(f"Demo ownership manifest does not exist: {resolved}")
    try:
        raw_text = resolved.read_text(encoding="utf-8")
    except OSError as exc:
        raise DemoManifestError(f"Cannot read demo ownership manifest {resolved}: {exc}") from exc

    try:
        data = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise DemoManifestError(f"Corrupted demo ownership manifest JSON at {resolved}: {exc}") from exc

    if not isinstance(data, dict):
        raise DemoManifestError(f"Invalid manifest root type at {resolved}: expected JSON object.")

    if data.get("manifest_version") != MANIFEST_VERSION:
        raise DemoManifestError(
            f"Unsupported manifest_version {data.get('manifest_version')!r} at {resolved}."
        )

    recorded_digest = data.get("manifest_digest")
    if not isinstance(recorded_digest, str) or len(recorded_digest) != 64:
        raise DemoManifestError(f"Manifest at {resolved} lacks a valid manifest_digest.")
    expected_digest = compute_manifest_digest(data)
    if recorded_digest != expected_digest:
        raise DemoManifestError(
            f"Manifest integrity check failed at {resolved}: digest mismatch "
            "(file may have been altered or corrupted)."
        )

    manifest_uri = data.get("neo4j_uri")
    if not isinstance(manifest_uri, str) or manifest_uri != expected_uri:
        raise DemoManifestError(
            f"Manifest target Neo4j URI mismatch ({manifest_uri!r} != {expected_uri!r}). "
            "Refusing to apply manifest across different database endpoints."
        )

    manifest_db = data.get("neo4j_database", "neo4j")
    if not isinstance(manifest_db, str) or manifest_db != expected_database:
        raise DemoManifestError(
            f"Manifest target database mismatch ({manifest_db!r} != {expected_database!r})."
        )

    for dict_field in ("flow_digests", "alert_digests"):
        val = data.get(dict_field)
        if not isinstance(val, dict) or any(
            not isinstance(k, str) or not isinstance(v, str) or len(k) != 64 or len(v) != 64
            for k, v in val.items()
        ):
            raise DemoManifestError(f"Malformed '{dict_field}' map in manifest {resolved}.")

    for list_field in (
        "definition_ids",
        "scoped_ip_ids",
        "domain_ids",
        "preexisting_definition_ids",
        "preexisting_scoped_ip_ids",
        "preexisting_domain_ids",
        "completed_steps",
    ):
        val = data.get(list_field)
        if not isinstance(val, list) or any(not isinstance(item, str) for item in val):
            raise DemoManifestError(f"Malformed '{list_field}' list in manifest {resolved}.")

    if not isinstance(data.get("complete"), bool):
        raise DemoManifestError(f"Malformed 'complete' boolean in manifest {resolved}.")
    if data.get("seed_mode") not in ("baseline", "with_unverified"):
        raise DemoManifestError(f"Invalid 'seed_mode' in manifest {resolved}.")

    return data
