"""
Shared fail-closed V2 demo fixture, validation, manifest, lock, and owned-cleanup helpers.

Used by both the interactive V2 demo CLI (`scripts/v2_demo.py`) and the real-stack
headless Chromium smoke test (`scripts/v2_browser_smoke.py`).

Safety invariants:
- Rejects non-loopback Neo4j hosts (only localhost, 127.0.0.1, ::1 are permitted).
- Rejects URIs containing embedded credentials, invalid schemes, invalid ports,
  whitespace, or unexpected path/query/fragment components.
- Rejects unexpected target Neo4j database names (only default 'neo4j' permitted).
- Precomputes deterministic entity IDs and immutable payload digests using the real
  Zeek and Suricata parsers and repository payload builders (never fabricated IDs).
- Manifest integrity uses a canonical SHA-256 checksum (NOT an authenticated
  cryptographic signature); the manifest file is trusted local state and every
  target ID and digest is strictly cross-checked against the real parser-computed
  fixture bundle and live Neo4j entity properties before deletion.
- Cross-process non-blocking OS advisory file locks prevent concurrent mutating
  demo CLI processes from racing on the same Neo4j target or manifest file.
- Cleanup executes inside a managed write transaction that re-verifies immutable
  entity properties and rejects unexpected external relationships before deleting
  owned entities, and never executes global workspace deletions or removes shared
  IP/AlertDefinition/RoutingDomain nodes still needed by unrelated records.
"""

from __future__ import annotations

from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import tempfile
from typing import Any, Dict, Iterable, Iterator, List, Optional, Sequence, Tuple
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

_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")

ALLOWED_SEED_STEPS = frozenset(
    {
        "corp_zeek",
        "branch_zeek",
        "corp_suricata",
        "branch_suricata",
        "corp_correlate",
        "branch_correlate",
        "rival_zeek",
        "incomplete_correlate",
    }
)
ALLOWED_FAILED_STEPS = ALLOWED_SEED_STEPS | frozenset({"preflight", "post_seed_verify"})

MANIFEST_REQUIRED_KEYS = frozenset(
    {
        "manifest_version",
        "manifest_digest",
        "fixture_fingerprint",
        "neo4j_uri",
        "neo4j_database",
        "neo4j_db_id",
        "seed_mode",
        "complete",
        "failed_step",
        "completed_steps",
        "flow_digests",
        "alert_digests",
        "definition_ids",
        "scoped_ip_ids",
        "domain_ids",
        "preexisting_definition_ids",
        "preexisting_scoped_ip_ids",
        "preexisting_domain_ids",
    }
)


class DemoManifestError(RuntimeError):
    """Raised when the V2 demo ownership manifest is missing, malformed, or mismatched."""


class DemoCollisionError(RuntimeError):
    """Raised when pre-existing database entities collide with demo IDs or fail ownership checks."""


class DemoConcurrencyError(RuntimeError):
    """Raised when another V2 demo mutating CLI process already holds the lifecycle lock."""


def validate_disposable_neo4j_uri(uri: str) -> str:
    """Validate that a Neo4j URI targets only a local loopback disposable endpoint.

    Never assumes a URI is disposable merely because its hostname contains 'test' or 'demo'.
    Raises RuntimeError on any unsafe, invalid, credential-bearing, or path/query-bearing URI.
    """
    if not isinstance(uri, str) or not uri.strip():
        raise RuntimeError("Neo4j URI must be a non-empty Bolt/Neo4j URI.")
    cleaned = uri.strip()
    if any(ch.isspace() for ch in cleaned):
        raise RuntimeError(f"Refusing Neo4j URI containing embedded whitespace: {cleaned!r}.")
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
    if parsed.path not in ("", ) or parsed.params or parsed.query or parsed.fragment:
        raise RuntimeError(
            f"Refusing Neo4j URI with unexpected path, query, or fragment component: {cleaned!r}."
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
    if database is None:
        return "neo4j"
    if not isinstance(database, str):
        raise RuntimeError(
            f"Refusing non-string Neo4j database value {database!r}. "
            f"Allowed database(s): {sorted(ALLOWED_DEMO_DATABASES)}."
        )
    if not database.strip():
        return "neo4j"
    cleaned = database.strip().lower()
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


def assert_database_is_empty(driver, *, database: Optional[str] = None) -> None:
    """Fail closed if the target Neo4j database already contains any nodes."""
    session_kwargs = {"database": database} if database is not None else {}
    with driver.session(**session_kwargs) as session:
        rec = session.run("MATCH (n) RETURN count(n) AS total_nodes").single()
        total_nodes = int(rec["total_nodes"]) if rec is not None else 0
    if total_nodes != 0:
        raise RuntimeError(
            f"Refusing to run browser smoke validation against non-empty Neo4j database "
            f"({total_nodes} existing node(s) found). Start a fresh disposable container "
            "(e.g. `docker compose down && docker compose up -d neo4j-test`) before running."
        )


def inspect_database_identity(
    driver,
    *,
    database: str = "neo4j",
) -> Tuple[Optional[str], Optional[str]]:
    """Read `(db_id, db_name)` from Neo4j via strictly read-only `CALL db.info()`.

    Returns `(None, None)` only when a lightweight unit mock returns an empty result;
    live Neo4j 5.x always returns the unique database UUID and active database name.
    """
    def _read_info(tx) -> Tuple[Optional[str], Optional[str]]:
        rows = list(tx.run("CALL db.info() YIELD id, name RETURN id, name"))
        if not rows:
            return None, None
        rec = rows[0]
        raw_id = rec["id"] if isinstance(rec, dict) else rec.get("id")
        raw_name = rec["name"] if isinstance(rec, dict) else rec.get("name")
        db_id = str(raw_id).strip() if raw_id is not None and str(raw_id).strip() else None
        db_name = str(raw_name).strip() if raw_name is not None and str(raw_name).strip() else None
        return db_id, db_name

    with driver.session(database=database) as session:
        return session.execute_read(_read_info)


def _acquire_nonblocking_file_lock(lock_path: Path) -> int:
    """Open and acquire a non-blocking exclusive OS advisory lock on `lock_path`."""
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_CREAT | os.O_RDWR
    fd = os.open(str(lock_path), flags, 0o600)
    try:
        if os.name == "nt":
            import msvcrt

            os.lseek(fd, 0, os.SEEK_SET)
            if os.fstat(fd).st_size < 1:
                os.write(fd, b"1")
            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        else:
            import fcntl

            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError as exc:
        os.close(fd)
        raise DemoConcurrencyError(
            "Another V2 demo mutating command (`seed` or `cleanup`) is currently running "
            f"for this Neo4j target or manifest ({lock_path.name}). Wait for it to finish "
            "before retrying."
        ) from exc
    return fd


def _release_file_lock(fd: int) -> None:
    try:
        if os.name == "nt":
            import msvcrt

            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
        else:
            import fcntl

            fcntl.flock(fd, fcntl.LOCK_UN)
    except OSError:
        pass
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


@contextmanager
def demo_lifecycle_lock(
    *,
    neo4j_uri: str,
    neo4j_database: str,
    manifest_path: Path,
) -> Iterator[None]:
    """Serialize mutating V2 demo CLI processes across the same Neo4j target and manifest.

    Uses non-blocking OS-kernel advisory locks stored in the system temp directory
    (automatically released by the OS on process crash or exit; never pollutes the repo).
    """
    lock_dir = Path(tempfile.gettempdir()) / "nsga_v2_demo_locks"
    target_key = hashlib.sha256(f"{neo4j_uri}|{neo4j_database}".encode("utf-8")).hexdigest()[:24]
    resolved_manifest = str(Path(manifest_path).resolve())
    manifest_key = hashlib.sha256(resolved_manifest.encode("utf-8")).hexdigest()[:24]

    lock_paths = sorted(
        {
            lock_dir / f"target_{target_key}.lock",
            lock_dir / f"manifest_{manifest_key}.lock",
        },
        key=lambda p: p.name,
    )
    acquired_fds: List[int] = []
    try:
        for lp in lock_paths:
            acquired_fds.append(_acquire_nonblocking_file_lock(lp))
        yield
    finally:
        for fd in reversed(acquired_fds):
            _release_file_lock(fd)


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

    bundle: Dict[str, Any] = {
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
    bundle["fixture_fingerprint"] = compute_fixture_fingerprint(bundle)
    return bundle


def compute_fixture_fingerprint(bundle: Dict[str, Any]) -> str:
    """Compute a deterministic SHA-256 fingerprint over parser-derived demo fixture expectations."""
    canonical = {
        "flow_expectations": bundle["flow_expectations"],
        "alert_expectations": bundle["alert_expectations"],
        "definition_expectations": bundle["definition_expectations"],
        "baseline_obs_ids": bundle["baseline_obs_ids"],
        "all_obs_ids": bundle["all_obs_ids"],
        "baseline_scoped_ids": bundle["baseline_scoped_ids"],
        "all_scoped_ids": bundle["all_scoped_ids"],
        "domain_ids": bundle["domain_ids"],
    }
    serialized = json.dumps(
        canonical,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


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
    flow_digests: Optional[Sequence[Dict[str, Any]]] = None,
    alert_digests: Optional[Sequence[Dict[str, Any]]] = None,
    definition_expectations: Optional[Sequence[Dict[str, Any]]] = None,
    skip_def_ids: Iterable[str] = (),
    skip_scoped_ids: Iterable[str] = (),
    skip_domain_ids: Iterable[str] = (),
    allowed_scoped_ids: Optional[Iterable[str]] = None,
    allowed_def_ids: Optional[Iterable[str]] = None,
    allowed_domain_ids: Optional[Iterable[str]] = None,
    strict_safety_checks: bool = False,
    database: Optional[str] = None,
) -> Dict[str, int]:
    """Remove ONLY verified demo-owned entities inside one managed write transaction.

    Safety invariants enforced inside `_delete_tx`:
    - When `strict_safety_checks=True`, re-verifies every owned `AlertEvent` and
      `FlowObservation` inside the write transaction against full immutable identity
      metadata, exact single-label membership, and allowed demo relationships; any
      mismatch or unexpected external relationship raises `DemoCollisionError`,
      rolling back the entire transaction with 0 deletions.
    - When `flow_digests` / `alert_digests` are provided, deletion predicates require
      exact ID, exact `payload_digest`, and (when supplied) all immutable provenance
      and domain fields.
    - `AlertDefinition` deletion NEVER uses `DETACH DELETE`; it checks `rels = 0`
      across ALL relationship types before `DELETE ad`.
    - `IPAddress` deletion checks `labels(ip) = ['IPAddress']` and only detaches
      `IN_DOMAIN` edges targeting `$allowed_domain_ids` when zero other relationships
      exist.
    - `RoutingDomain` deletion checks `rels = 0` across ALL relationship types before
      `DELETE rd`.
    """
    e_list = sorted(set(str(x) for x in event_ids))
    o_list = sorted(set(str(x) for x in obs_ids))
    all_defs = sorted(set(str(x) for x in def_ids))
    all_ips = sorted(set(str(x) for x in scoped_ids))
    all_doms = sorted(set(str(x) for x in domain_ids))

    skip_defs = set(str(x) for x in skip_def_ids)
    skip_ips = set(str(x) for x in skip_scoped_ids)
    skip_doms = set(str(x) for x in skip_domain_ids)

    d_list = sorted(d for d in all_defs if d not in skip_defs)
    s_list = sorted(s for s in all_ips if s not in skip_ips)
    dom_list = sorted(d for d in all_doms if d not in skip_doms)

    allowed_ips_list = sorted(
        set(str(x) for x in (allowed_scoped_ids if allowed_scoped_ids is not None else all_ips))
    )
    allowed_defs_list = sorted(
        set(str(x) for x in (allowed_def_ids if allowed_def_ids is not None else all_defs))
    )
    allowed_doms_list = sorted(
        set(str(x) for x in (allowed_domain_ids if allowed_domain_ids is not None else all_doms))
    )

    alert_rows = list(alert_digests) if alert_digests is not None else None
    flow_rows = list(flow_digests) if flow_digests is not None else None
    def_rows = (
        [row for row in definition_expectations if str(row["definition_id"]) not in skip_defs]
        if definition_expectations is not None
        else None
    )

    allowed_event_list = sorted(
        set(str(r["id"]) for r in alert_rows) if alert_rows is not None else set(e_list)
    )
    allowed_obs_list = sorted(
        set(str(r["id"]) for r in flow_rows) if flow_rows is not None else set(o_list)
    )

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

        # In-transaction TOCTOU & external-relationship safety checks before ANY deletion.
        if strict_safety_checks:
            if alert_rows:
                bad_alerts = list(
                    tx.run(
                        "UNWIND $rows AS row "
                        "MATCH (ae:AlertEvent {event_id: row.id}) "
                        "OPTIONAL MATCH (ae)-[r]-(other) "
                        "WITH ae, row, "
                        "     (labels(ae) = ['AlertEvent'] "
                        "      AND ae.payload_digest = row.payload_digest "
                        "      AND ae.routing_domain_id = row.routing_domain_id "
                        "      AND ae.sensor_id = row.sensor_id "
                        "      AND ae.source_type = row.source_type "
                        "      AND ae.source_provenance = row.source_provenance "
                        "      AND ae.log_source_id = row.log_source_id "
                        "      AND ae.ruleset_namespace = row.ruleset_namespace) AS props_ok, "
                        "     collect("
                        "         CASE "
                        "             WHEN r IS NULL THEN NULL "
                        "             WHEN startNode(r) = ae AND type(r) IN ['HAS_SOURCE', 'HAS_DESTINATION'] "
                        "                  AND other:IPAddress AND other.scoped_id IN $allowed_scoped_ids THEN NULL "
                        "             WHEN startNode(r) = ae AND type(r) = 'TRIGGERED_RULE' "
                        "                  AND other:AlertDefinition AND other.definition_id IN $allowed_def_ids THEN NULL "
                        "             WHEN startNode(r) = ae AND type(r) = 'CORRELATED_WITH' "
                        "                  AND other:FlowObservation AND other.observation_id IN $allowed_obs_ids THEN NULL "
                        "             ELSE type(r) "
                        "         END"
                        "     ) AS bad_rels "
                        "WHERE NOT props_ok OR size(bad_rels) > 0 "
                        "RETURN ae.event_id AS id, props_ok AS props_ok, bad_rels AS bad_rels",
                        rows=alert_rows,
                        allowed_scoped_ids=allowed_ips_list,
                        allowed_def_ids=allowed_defs_list,
                        allowed_obs_ids=allowed_obs_list,
                    )
                )
                if bad_alerts:
                    sample = bad_alerts[0]
                    sid = sample["id"] if isinstance(sample, dict) else sample.get("id")
                    pok = sample["props_ok"] if isinstance(sample, dict) else sample.get("props_ok")
                    brels = sample["bad_rels"] if isinstance(sample, dict) else sample.get("bad_rels")
                    raise DemoCollisionError(
                        f"Refusing deletion inside write transaction: AlertEvent '{sid}' failed "
                        f"immutable identity or external-relationship check "
                        f"(props_ok={pok}, unexpected_rels={brels})."
                    )

            if flow_rows:
                bad_flows = list(
                    tx.run(
                        "UNWIND $rows AS row "
                        "MATCH (fo:FlowObservation {observation_id: row.id}) "
                        "OPTIONAL MATCH (fo)-[r]-(other) "
                        "WITH fo, row, "
                        "     (labels(fo) = ['FlowObservation'] "
                        "      AND fo.payload_digest = row.payload_digest "
                        "      AND fo.routing_domain_id = row.routing_domain_id "
                        "      AND fo.sensor_id = row.sensor_id "
                        "      AND fo.source_type = row.source_type "
                        "      AND fo.source_provenance = row.source_provenance) AS props_ok, "
                        "     collect("
                        "         CASE "
                        "             WHEN r IS NULL THEN NULL "
                        "             WHEN startNode(r) = fo AND type(r) IN ['HAS_ORIGINATOR', 'HAS_RESPONDER'] "
                        "                  AND other:IPAddress AND other.scoped_id IN $allowed_scoped_ids THEN NULL "
                        "             WHEN endNode(r) = fo AND type(r) = 'CORRELATED_WITH' "
                        "                  AND other:AlertEvent AND other.event_id IN $allowed_event_ids THEN NULL "
                        "             ELSE type(r) "
                        "         END"
                        "     ) AS bad_rels "
                        "WHERE NOT props_ok OR size(bad_rels) > 0 "
                        "RETURN fo.observation_id AS id, props_ok AS props_ok, bad_rels AS bad_rels",
                        rows=flow_rows,
                        allowed_scoped_ids=allowed_ips_list,
                        allowed_event_ids=allowed_event_list,
                    )
                )
                if bad_flows:
                    sample = bad_flows[0]
                    sid = sample["id"] if isinstance(sample, dict) else sample.get("id")
                    pok = sample["props_ok"] if isinstance(sample, dict) else sample.get("props_ok")
                    brels = sample["bad_rels"] if isinstance(sample, dict) else sample.get("bad_rels")
                    raise DemoCollisionError(
                        f"Refusing deletion inside write transaction: FlowObservation '{sid}' failed "
                        f"immutable identity or external-relationship check "
                        f"(props_ok={pok}, unexpected_rels={brels})."
                    )

        if alert_rows is not None:
            if alert_rows:
                has_full_alert_meta = all("routing_domain_id" in row for row in alert_rows)
                if has_full_alert_meta:
                    res = tx.run(
                        "UNWIND $rows AS row "
                        "MATCH (ae:AlertEvent {event_id: row.id}) "
                        "WHERE labels(ae) = ['AlertEvent'] "
                        "  AND ae.payload_digest = row.payload_digest "
                        "  AND ae.routing_domain_id = row.routing_domain_id "
                        "  AND ae.sensor_id = row.sensor_id "
                        "  AND ae.source_type = row.source_type "
                        "  AND ae.source_provenance = row.source_provenance "
                        "  AND ae.log_source_id = row.log_source_id "
                        "  AND ae.ruleset_namespace = row.ruleset_namespace "
                        "DETACH DELETE ae "
                        "RETURN count(ae) AS deleted_count",
                        rows=alert_rows,
                    )
                else:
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
                has_full_flow_meta = all("routing_domain_id" in row for row in flow_rows)
                if has_full_flow_meta:
                    res = tx.run(
                        "UNWIND $rows AS row "
                        "MATCH (fo:FlowObservation {observation_id: row.id}) "
                        "WHERE labels(fo) = ['FlowObservation'] "
                        "  AND fo.payload_digest = row.payload_digest "
                        "  AND fo.routing_domain_id = row.routing_domain_id "
                        "  AND fo.sensor_id = row.sensor_id "
                        "  AND fo.source_type = row.source_type "
                        "  AND fo.source_provenance = row.source_provenance "
                        "DETACH DELETE fo "
                        "RETURN count(fo) AS deleted_count",
                        rows=flow_rows,
                    )
                else:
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

        # Delete AlertDefinitions ONLY when ZERO relationships of ANY kind remain (no DETACH DELETE).
        if def_rows is not None:
            if def_rows:
                res = tx.run(
                    "UNWIND $rows AS row "
                    "MATCH (ad:AlertDefinition {definition_id: row.definition_id}) "
                    "WHERE labels(ad) = ['AlertDefinition'] "
                    "  AND ad.engine = row.engine "
                    "  AND ad.ruleset_namespace = row.ruleset_namespace "
                    "  AND ad.gid = row.gid "
                    "  AND ad.sid = row.sid "
                    "OPTIONAL MATCH (ad)-[r]-() "
                    "WITH ad, count(r) AS rels "
                    "WHERE rels = 0 "
                    "DELETE ad "
                    "RETURN count(ad) AS deleted_count",
                    rows=def_rows,
                )
                definitions_deleted = _extract_deleted_count(res)
        elif d_list:
            res = tx.run(
                "MATCH (ad:AlertDefinition) WHERE ad.definition_id IN $dids "
                "AND labels(ad) = ['AlertDefinition'] "
                "OPTIONAL MATCH (ad)-[r]-() "
                "WITH ad, count(r) AS rels "
                "WHERE rels = 0 "
                "DELETE ad "
                "RETURN count(ad) AS deleted_count",
                dids=d_list,
            )
            definitions_deleted = _extract_deleted_count(res)

        # Delete IPAddress nodes ONLY when single-labeled and connected exclusively to allowed demo
        # RoutingDomain(s) via outgoing IN_DOMAIN (zero other relationships of any type).
        if s_list:
            res = tx.run(
                "MATCH (ip:IPAddress) WHERE ip.scoped_id IN $sids "
                "AND labels(ip) = ['IPAddress'] "
                "OPTIONAL MATCH (ip)-[r]-() "
                "WHERE NOT ("
                "    startNode(r) = ip "
                "    AND type(r) = 'IN_DOMAIN' "
                "    AND endNode(r):RoutingDomain "
                "    AND endNode(r).domain_id IN $allowed_doms"
                ") "
                "WITH ip, count(r) AS other_rels "
                "WHERE other_rels = 0 "
                "OPTIONAL MATCH (ip)-[dom_rel:IN_DOMAIN]->(rd:RoutingDomain) "
                "WHERE rd.domain_id IN $allowed_doms "
                "DELETE dom_rel "
                "WITH DISTINCT ip "
                "DELETE ip "
                "RETURN count(ip) AS deleted_count",
                sids=s_list,
                allowed_doms=allowed_doms_list,
            )
            ips_deleted = _extract_deleted_count(res)

        if dom_list:
            res = tx.run(
                "MATCH (rd:RoutingDomain) WHERE rd.domain_id IN $doms "
                "AND labels(rd) = ['RoutingDomain'] "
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

    session_kwargs = {"database": database} if database is not None else {}
    with driver.session(**session_kwargs) as session:
        return session.execute_write(_delete_tx)


def snapshot_full_disposable_graph(
    driver,
    *,
    domains: Sequence[str] = DEMO_DOMAINS,
    database: Optional[str] = None,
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

    session_kwargs = {"database": database} if database is not None else {}
    with driver.session(**session_kwargs) as session:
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


def _reject_duplicate_json_keys(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    """`json.loads` object_pairs_hook that fails closed on duplicate keys at any object level."""
    obj: Dict[str, Any] = {}
    for key, val in pairs:
        if key in obj:
            raise DemoManifestError(f"Duplicate JSON key {key!r} detected in demo ownership manifest.")
        obj[key] = val
    return obj


def _is_sha256_hex(value: Any) -> bool:
    return isinstance(value, str) and bool(_SHA256_HEX_RE.fullmatch(value))


def compute_manifest_checksum(payload: Dict[str, Any]) -> str:
    """Compute a canonical SHA-256 integrity checksum over manifest fields excluding manifest_digest.

    IMPORTANT: This is an unkeyed integrity checksum intended to detect accidental corruption,
    truncation, or unintended edits in trusted local state — NOT an authenticated cryptographic
    signature. Cleanup safety additionally cross-checks every manifest ID and digest against
    the real parser-computed demo fixture bundle and Neo4j entity properties.
    """
    canonical = {k: v for k, v in payload.items() if k != "manifest_digest"}
    serialized = json.dumps(
        canonical,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


# Backwards-compatible alias retained for callers importing `compute_manifest_digest`.
compute_manifest_digest = compute_manifest_checksum


def write_manifest_atomic(path: Path, payload: Dict[str, Any]) -> Dict[str, Any]:
    """Attach canonical SHA-256 integrity checksum (`manifest_digest`) and write manifest atomically."""
    resolved = Path(path)
    if resolved.is_symlink():
        raise DemoManifestError(f"Refusing to write demo ownership manifest through symlink: {resolved}")
    if resolved.exists() and not resolved.is_file():
        raise DemoManifestError(f"Demo ownership manifest path is not a regular file: {resolved}")

    resolved.parent.mkdir(parents=True, exist_ok=True)
    manifest_record = {k: v for k, v in payload.items() if k != "manifest_digest"}
    manifest_record["manifest_version"] = MANIFEST_VERSION
    manifest_record["manifest_digest"] = compute_manifest_checksum(manifest_record)
    serialized = json.dumps(
        manifest_record,
        indent=2,
        sort_keys=True,
        ensure_ascii=False,
        allow_nan=False,
    ) + "\n"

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
    return manifest_record


def validate_manifest_against_bundle(
    manifest: Dict[str, Any],
    bundle: Dict[str, Any],
) -> None:
    """Verify every manifest ID, digest, and fixture fingerprint matches the real fixture bundle.

    Ensures a forged, manually modified, or stale manifest (even with a recomputed SHA-256
    checksum) can never target non-demo entities or mismatched digests during cleanup.
    """
    expected_fp = bundle.get("fixture_fingerprint") or compute_fixture_fingerprint(bundle)
    if manifest.get("fixture_fingerprint") != expected_fp:
        raise DemoManifestError(
            "Manifest fixture_fingerprint does not match current V2 demo fixtures "
            "(fixtures may have changed or manifest is stale/forged)."
        )

    seed_mode = manifest["seed_mode"]
    allowed_obs = (
        set(bundle["all_obs_ids"]) if seed_mode == "with_unverified" else set(bundle["baseline_obs_ids"])
    )
    allowed_ips = (
        set(bundle["all_scoped_ids"])
        if seed_mode == "with_unverified"
        else set(bundle["baseline_scoped_ids"])
    )
    allowed_alerts = set(bundle["event_ids"])
    allowed_defs = set(bundle["def_ids"])
    allowed_domains = set(bundle["domain_ids"])

    for oid, digest in manifest["flow_digests"].items():
        if oid not in allowed_obs:
            raise DemoManifestError(
                f"Manifest flow_digests contains disallowed or non-demo observation_id {oid!r} "
                f"for seed_mode={seed_mode!r}."
            )
        expected_digest = bundle["flow_expectations"][oid]["payload_digest"]
        if digest != expected_digest:
            raise DemoManifestError(
                f"Manifest flow_digests payload_digest mismatch for observation_id {oid!r}."
            )

    for eid, digest in manifest["alert_digests"].items():
        if eid not in allowed_alerts:
            raise DemoManifestError(
                f"Manifest alert_digests contains disallowed or non-demo event_id {eid!r}."
            )
        expected_digest = bundle["alert_expectations"][eid]["payload_digest"]
        if digest != expected_digest:
            raise DemoManifestError(
                f"Manifest alert_digests payload_digest mismatch for event_id {eid!r}."
            )

    for field, allowed_set in (
        ("definition_ids", allowed_defs),
        ("preexisting_definition_ids", allowed_defs),
        ("scoped_ip_ids", allowed_ips),
        ("preexisting_scoped_ip_ids", allowed_ips),
        ("domain_ids", allowed_domains),
        ("preexisting_domain_ids", allowed_domains),
    ):
        disallowed = [item for item in manifest[field] if item not in allowed_set]
        if disallowed:
            raise DemoManifestError(
                f"Manifest '{field}' contains disallowed or non-demo ID(s): {disallowed!r}."
            )


def load_and_validate_manifest(
    path: Path,
    *,
    expected_uri: str,
    expected_database: str = "neo4j",
    expected_db_id: Optional[str] = None,
    expected_bundle: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Load and structurally/integrity-validate a local V2 demo ownership manifest.

    Fails closed (raises DemoManifestError) on missing file, symlink/non-regular file,
    invalid JSON, duplicate keys, unknown or missing schema fields, invalid ID formats,
    corrupted integrity checksum, URI/database/db-instance mismatch, or fixture drift.
    """
    resolved = Path(path)
    if resolved.is_symlink():
        raise DemoManifestError(f"Refusing to load demo ownership manifest via symlink: {resolved}")
    if not resolved.exists():
        raise DemoManifestError(f"Demo ownership manifest does not exist: {resolved}")
    if not resolved.is_file():
        raise DemoManifestError(f"Demo ownership manifest path is not a regular file: {resolved}")
    try:
        raw_text = resolved.read_text(encoding="utf-8")
    except OSError as exc:
        raise DemoManifestError(f"Cannot read demo ownership manifest {resolved}: {exc}") from exc

    try:
        data = json.loads(raw_text, object_pairs_hook=_reject_duplicate_json_keys)
    except json.JSONDecodeError as exc:
        raise DemoManifestError(f"Corrupted demo ownership manifest JSON at {resolved}: {exc}") from exc

    if not isinstance(data, dict):
        raise DemoManifestError(f"Invalid manifest root type at {resolved}: expected JSON object.")

    actual_keys = set(data.keys())
    unknown_keys = sorted(actual_keys - MANIFEST_REQUIRED_KEYS)
    missing_keys = sorted(MANIFEST_REQUIRED_KEYS - actual_keys)
    if unknown_keys:
        raise DemoManifestError(
            f"Manifest at {resolved} contains unexpected field(s): {unknown_keys}."
        )
    if missing_keys:
        raise DemoManifestError(
            f"Manifest at {resolved} is missing required field(s): {missing_keys}."
        )

    manifest_version = data["manifest_version"]
    if type(manifest_version) is not int or manifest_version != MANIFEST_VERSION:
        raise DemoManifestError(
            f"Unsupported manifest_version {manifest_version!r} at {resolved}."
        )

    recorded_digest = data["manifest_digest"]
    if not _is_sha256_hex(recorded_digest):
        raise DemoManifestError(f"Manifest at {resolved} lacks a valid 64-hex manifest_digest.")
    expected_digest = compute_manifest_checksum(data)
    if recorded_digest != expected_digest:
        raise DemoManifestError(
            f"Manifest integrity check failed at {resolved}: checksum mismatch "
            "(file may have been altered or corrupted)."
        )

    if not _is_sha256_hex(data["fixture_fingerprint"]):
        raise DemoManifestError(f"Malformed 'fixture_fingerprint' in manifest {resolved}.")

    manifest_uri = data["neo4j_uri"]
    if not isinstance(manifest_uri, str):
        raise DemoManifestError(f"Malformed 'neo4j_uri' in manifest {resolved}.")
    try:
        validate_disposable_neo4j_uri(manifest_uri)
    except RuntimeError as exc:
        raise DemoManifestError(f"Unsafe 'neo4j_uri' recorded in manifest {resolved}: {exc}") from exc
    if manifest_uri != expected_uri:
        raise DemoManifestError(
            f"Manifest target Neo4j URI mismatch ({manifest_uri!r} != {expected_uri!r}). "
            "Refusing to apply manifest across different database endpoints."
        )

    manifest_db = data["neo4j_database"]
    if not isinstance(manifest_db, str):
        raise DemoManifestError(f"Malformed 'neo4j_database' in manifest {resolved}.")
    try:
        normalized_db = validate_demo_target_database(manifest_db)
    except RuntimeError as exc:
        raise DemoManifestError(
            f"Unsafe 'neo4j_database' recorded in manifest {resolved}: {exc}"
        ) from exc
    if normalized_db != expected_database or manifest_db != expected_database:
        raise DemoManifestError(
            f"Manifest target database mismatch ({manifest_db!r} != {expected_database!r})."
        )

    manifest_db_id = data["neo4j_db_id"]
    if manifest_db_id is not None and (
        not isinstance(manifest_db_id, str) or not manifest_db_id.strip()
    ):
        raise DemoManifestError(f"Malformed 'neo4j_db_id' in manifest {resolved}.")
    if expected_db_id is not None:
        if manifest_db_id is None:
            raise DemoManifestError(
                f"Manifest at {resolved} lacks 'neo4j_db_id' binding for live Neo4j instance "
                f"{expected_db_id!r}."
            )
        if manifest_db_id != expected_db_id:
            raise DemoManifestError(
                f"Manifest database instance ID mismatch ({manifest_db_id!r} != {expected_db_id!r}). "
                "Refusing manifest replay against a different Neo4j database instance."
            )

    for dict_field in ("flow_digests", "alert_digests"):
        val = data[dict_field]
        if not isinstance(val, dict) or any(
            not _is_sha256_hex(k) or not _is_sha256_hex(v) for k, v in val.items()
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
        val = data[list_field]
        if (
            not isinstance(val, list)
            or any(not isinstance(item, str) or not item.strip() or item != item.strip() for item in val)
            or len(set(val)) != len(val)
        ):
            raise DemoManifestError(f"Malformed '{list_field}' list in manifest {resolved}.")

    invalid_steps = [s for s in data["completed_steps"] if s not in ALLOWED_SEED_STEPS]
    if invalid_steps:
        raise DemoManifestError(
            f"Manifest at {resolved} contains invalid completed_steps: {invalid_steps!r}."
        )

    failed_step = data["failed_step"]
    if failed_step is not None and (
        not isinstance(failed_step, str) or failed_step not in ALLOWED_FAILED_STEPS
    ):
        raise DemoManifestError(f"Invalid 'failed_step' {failed_step!r} in manifest {resolved}.")

    if not isinstance(data["complete"], bool):
        raise DemoManifestError(f"Malformed 'complete' boolean in manifest {resolved}.")
    if data["seed_mode"] not in ("baseline", "with_unverified"):
        raise DemoManifestError(f"Invalid 'seed_mode' in manifest {resolved}.")

    if expected_bundle is not None:
        validate_manifest_against_bundle(data, expected_bundle)

    return data
