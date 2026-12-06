"""
Phase 5D.2 Isolated Neo4j Query Performance & Index Validation Profiler.

Populates a deterministic synthetic multi-domain V2 dataset (AlertEvents,
FlowObservations, AlertDefinitions, scoped IPAddresses, RoutingDomains, and
persisted CORRELATED_WITH edges) into an explicitly configured, local loopback
disposable Neo4j instance, then runs real Neo4j EXPLAIN and PROFILE plans across
schema configurations (baseline vs candidate index sets) plus deterministic
batch write-overhead measurements.

Safety Guards (Fail-Closed):
  - Unique per-run execution ID (`perf5d2-<12-hex>`) scoping all synthetic
    domains (`perf5d2-<id>-corp`, `-branch`, `-dmz`) and ruleset namespaces
    (`perf5d2-<id>-rules`).
  - `--mode disposable-uri` (default for CI): requires RUN_NEO4J_INTEGRATION=1
    and explicit loopback NEO4J_TEST_URI / NEO4J_TEST_USERNAME /
    NEO4J_TEST_PASSWORD; rejects non-loopback hosts, embedded credentials,
    invalid schemes, or URI path/query.
  - `--mode docker` (optional local isolation): launches a dedicated ephemeral
    loopback Neo4j container + volume via `ManagedDockerNeo4j`.
  - Validates target database name (`neo4j`) via `validate_demo_target_database`
    and records database provenance (`db_id`, `db_name`) via
    `inspect_database_identity(driver)` before EVERY DDL/write/cleanup mutation.
  - Enforces fail-closed ownership checks (`allowed_execution_id=None` requires
    0 nodes before ingestion; mid-run checks accept ONLY single-labeled nodes
    strictly owned by the active `execution_id`; NO override flag).
  - Execution-scoped cleanup uses ZERO `DETACH DELETE`, explicitly deletes ONLY
    verified owned V2 relationships targeting current-run entities, deletes
    nodes via ordinary `DELETE` only when unattached (or verified `IN_DOMAIN`
    only on `:IPAddress`), and returns structured `cleanup_residuals`.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from decimal import Decimal
import json
import os
from pathlib import Path
import re
import sys
import time
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple
import uuid

from neo4j import GraphDatabase

_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from src.config import get_neo4j_driver_kwargs
from src.graph.correlation_repository import (
    CYPHER_COUNT_ALERT_FLOW_CORRELATIONS,
    CYPHER_LIST_ALERT_FLOW_CORRELATIONS,
    CYPHER_LIST_CORRELATABLE_ALERT_IDS,
    CYPHER_RETRIEVE_CANDIDATES_BY_CID,
    CYPHER_RETRIEVE_CANDIDATES_BY_ENDPOINTS,
    VERIFICATION_STATUS_VERIFIED,
)
from src.graph.read_repository import Neo4jReadRepository
from src.graph.repository import Neo4jRepository
from src.graph.schema import PHASE_5D2_PERFORMANCE_INDEXES, ensure_schema
from src.ingestion.community_id import compute_community_id
from src.ingestion.v2_models import (
    SuricataAlertObservation,
    ZeekConnectionObservation,
    alert_definition_id,
    compute_alert_event_id,
    compute_observation_id,
    compute_v2_flow_key,
    scoped_ip_id,
)
from src.services.v2_demo_helpers import (
    inspect_database_identity,
    require_disposable_neo4j_env as _shared_require_disposable_neo4j_env,
    validate_demo_target_database,
    validate_disposable_neo4j_uri as _shared_validate_disposable_neo4j_uri,
)

PERF_EXECUTION_PREFIX = "perf5d2-"
_PROFILER_EXECUTION_ID_RE = re.compile(r"^perf5d2-[0-9a-zA-Z_-]+$")

PERF_DOMAIN_CORP = "perf5d2-corp"
PERF_DOMAIN_BRANCH = "perf5d2-branch"
PERF_DOMAIN_DMZ = "perf5d2-dmz"
PERF_DOMAINS: Tuple[str, ...] = (PERF_DOMAIN_CORP, PERF_DOMAIN_BRANCH, PERF_DOMAIN_DMZ)

PERF_RULESET_NS = "perf5d2-rules"
PERF_PROVENANCE_SURICATA = "perf5d2-suricata-synth"
PERF_PROVENANCE_ZEEK = "perf5d2-zeek-synth"
PERF_PROVENANCE_WRITE_BENCH = "perf5d2-write-bench"

RARE_SID = 2100999
COMMON_SID = 2000001
MEDIUM_SIDS: Tuple[int, ...] = tuple(2000002 + i for i in range(9))

RARE_PIVOT_SRC_IP = "10.50.99.10"
RARE_PIVOT_DST_IP = "10.60.99.20"
COMMON_SRC_IP = "10.50.0.1"
COMMON_DST_IP = "10.60.0.1"

BASE_EPOCH_SEC = 1780000000  # 2026-05-28 UTC

# Candidate indexes under evaluation (all idempotent Neo4j 5.x RANGE indexes)
CANDIDATE_INDEX_STATEMENTS: Dict[str, str] = {
    "alert_event_sid_index": (
        "CREATE INDEX alert_event_sid_index IF NOT EXISTS "
        "FOR (ae:AlertEvent) ON (ae.sid)"
    ),
    "alert_event_severity_index": (
        "CREATE INDEX alert_event_severity_index IF NOT EXISTS "
        "FOR (ae:AlertEvent) ON (ae.severity)"
    ),
    "alert_event_domain_timestamp_index": (
        "CREATE INDEX alert_event_domain_timestamp_index IF NOT EXISTS "
        "FOR (ae:AlertEvent) ON (ae.routing_domain_id, ae.timestamp_epoch_ns)"
    ),
    "flow_observation_domain_start_epoch_ns_index": (
        "CREATE INDEX flow_observation_domain_start_epoch_ns_index IF NOT EXISTS "
        "FOR (fo:FlowObservation) ON (fo.routing_domain_id, fo.start_epoch_ns)"
    ),
    "flow_observation_src_ip_index": (
        "CREATE INDEX flow_observation_src_ip_index IF NOT EXISTS "
        "FOR (fo:FlowObservation) ON (fo.src_ip)"
    ),
    "flow_observation_dst_ip_index": (
        "CREATE INDEX flow_observation_dst_ip_index IF NOT EXISTS "
        "FOR (fo:FlowObservation) ON (fo.dst_ip)"
    ),
    "flow_observation_domain_src_ip_index": (
        "CREATE INDEX flow_observation_domain_src_ip_index IF NOT EXISTS "
        "FOR (fo:FlowObservation) ON (fo.routing_domain_id, fo.src_ip)"
    ),
    "flow_observation_domain_dst_ip_index": (
        "CREATE INDEX flow_observation_domain_dst_ip_index IF NOT EXISTS "
        "FOR (fo:FlowObservation) ON (fo.routing_domain_id, fo.dst_ip)"
    ),
}

SCHEMA_VARIANTS: Dict[str, Tuple[str, ...]] = {
    "baseline": (),
    "accepted_phase5d2": PHASE_5D2_PERFORMANCE_INDEXES,
    "candidate_single_ip": (
        "alert_event_sid_index",
        "alert_event_severity_index",
        "alert_event_domain_timestamp_index",
        "flow_observation_domain_start_epoch_ns_index",
        "flow_observation_src_ip_index",
        "flow_observation_dst_ip_index",
    ),
    "candidate_composite_ip": (
        "alert_event_sid_index",
        "alert_event_severity_index",
        "alert_event_domain_timestamp_index",
        "flow_observation_domain_start_epoch_ns_index",
        "flow_observation_domain_src_ip_index",
        "flow_observation_domain_dst_ip_index",
    ),
}


def generate_profiler_execution_id() -> str:
    """Return a unique per-run execution ID prefixed with `perf5d2-`."""
    return f"{PERF_EXECUTION_PREFIX}{uuid.uuid4().hex[:12]}"


def validate_profiler_execution_id(execution_id: str) -> str:
    """Validate that `execution_id` is a safe `perf5d2-<id>` identifier."""
    if not isinstance(execution_id, str) or not _PROFILER_EXECUTION_ID_RE.match(execution_id):
        raise ValueError(
            f"execution_id must match {PERF_EXECUTION_PREFIX}<alnum/hyphen/underscore>, "
            f"got {execution_id!r}"
        )
    return execution_id


def profiler_domains_for_execution(execution_id: str) -> Tuple[str, str, str]:
    """Return execution-scoped synthetic routing domains (`perf5d2-<id>-corp`/`-branch`/`-dmz`)."""
    exec_id = validate_profiler_execution_id(execution_id)
    return (f"{exec_id}-corp", f"{exec_id}-branch", f"{exec_id}-dmz")


def profiler_ruleset_for_execution(execution_id: str) -> str:
    """Return execution-scoped synthetic AlertDefinition ruleset namespace (`perf5d2-<id>-rules`)."""
    exec_id = validate_profiler_execution_id(execution_id)
    return f"{exec_id}-rules"


def validate_disposable_neo4j_uri(uri: str) -> str:
    """Validate that a Neo4j URI targets only a local loopback disposable endpoint."""
    return _shared_validate_disposable_neo4j_uri(uri)


def require_disposable_neo4j_env() -> Dict[str, str]:
    """Require explicit RUN_NEO4J_INTEGRATION=1 and loopback NEO4J_TEST_* env vars."""
    return _shared_require_disposable_neo4j_env()


def verify_database_provenance(
    driver,
    *,
    database: Optional[str] = "neo4j",
    expected_db_id: Optional[str] = None,
) -> Dict[str, Optional[str]]:
    """Validate target database name and inspect `(db_id, db_name)` via `CALL db.info()`.

    Enforces fail-closed database targeting (only default `'neo4j'` permitted) and
    verifies that the active database identity does not drift across mutations.
    """
    target_db = validate_demo_target_database(database)
    db_id, db_name = inspect_database_identity(driver, database=target_db)
    if db_name is not None:
        validate_demo_target_database(db_name)
    if expected_db_id is not None and db_id is not None and db_id != expected_db_id:
        raise RuntimeError(
            "Refusing mutation: target Neo4j database identity changed unexpectedly "
            f"(expected db_id={expected_db_id!r}, observed db_id={db_id!r})."
        )
    return {
        "target_database": target_db,
        "db_id": db_id,
        "db_name": db_name,
    }


@dataclass(frozen=True)
class SyntheticDatasetBundle:
    """Deterministic multi-domain dataset plus reference IDs and parameters for profiling."""

    alerts: Tuple[SuricataAlertObservation, ...]
    flows: Tuple[ZeekConnectionObservation, ...]
    correlation_pairs: Tuple[Tuple[str, str, str], ...]  # (event_id, observation_id, domain)
    alert_ids: Tuple[str, ...]
    flow_ids: Tuple[str, ...]
    definition_ids: Tuple[str, ...]
    scoped_ids: Tuple[str, ...]
    domains: Tuple[str, ...]
    execution_id: str
    domain_prefix: str
    ruleset_namespace: str
    per_domain_alert_count: int
    per_domain_flow_count: int
    per_domain_null_alert_count: int
    per_domain_null_flow_count: int
    sample_correlated_event_id: str
    sample_correlated_cid: str
    sample_correlated_src_scoped_id: str
    sample_correlated_dst_scoped_id: str
    sample_rare_def_id: str
    cursor_mid_event_id: str
    cursor_mid_ts_ns: int
    window_10pct_start_ns: int
    window_10pct_end_ns: int
    window_50pct_start_ns: int
    window_50pct_end_ns: int


def _pick_sid(idx_in_domain: int) -> int:
    """Deterministic SID distribution: 1% rare, 40% common, 59% medium."""
    mod100 = idx_in_domain % 100
    if mod100 == 0:
        return RARE_SID
    if mod100 <= 40:
        return COMMON_SID
    return MEDIUM_SIDS[(idx_in_domain - 41) % len(MEDIUM_SIDS)]


def _pick_severity(idx_in_domain: int) -> int:
    """Deterministic severity distribution: 3% sev=1, 27% sev=2, 70% sev=3."""
    mod100 = idx_in_domain % 100
    if mod100 < 3:
        return 1
    if mod100 < 30:
        return 2
    return 3


def build_synthetic_dataset(
    *,
    alerts_per_domain: int = 1000,
    flows_per_domain: int = 1000,
    domains: Optional[Sequence[str]] = None,
    tag: str = "main",
    execution_id: Optional[str] = None,
    ruleset_namespace: Optional[str] = None,
) -> SyntheticDatasetBundle:
    """Construct a deterministic multi-domain synthetic AlertEvent + FlowObservation dataset."""
    if alerts_per_domain < 1 or flows_per_domain < 1:
        raise ValueError("alerts_per_domain and flows_per_domain must each be >= 1")

    if execution_id is not None:
        resolved_exec_id = validate_profiler_execution_id(execution_id)
        domain_prefix = f"{resolved_exec_id}-"
        resolved_domains = (
            tuple(domains)
            if domains is not None
            else profiler_domains_for_execution(resolved_exec_id)
        )
        resolved_ruleset = (
            ruleset_namespace
            if ruleset_namespace is not None
            else profiler_ruleset_for_execution(resolved_exec_id)
        )
        if resolved_ruleset != profiler_ruleset_for_execution(resolved_exec_id):
            raise ValueError(
                f"ruleset_namespace must equal {profiler_ruleset_for_execution(resolved_exec_id)!r} "
                f"for execution_id={resolved_exec_id!r}, got {resolved_ruleset!r}"
            )
    else:
        resolved_exec_id = "perf5d2"
        domain_prefix = PERF_EXECUTION_PREFIX
        resolved_domains = tuple(domains) if domains is not None else PERF_DOMAINS
        resolved_ruleset = ruleset_namespace if ruleset_namespace is not None else PERF_RULESET_NS

    if not resolved_domains:
        raise ValueError("domains must be non-empty")
    for dom in resolved_domains:
        if not isinstance(dom, str) or not dom.startswith(domain_prefix):
            raise ValueError(
                f"Every synthetic profiling domain must start with {domain_prefix!r}, got {dom!r}"
            )

    alerts: List[SuricataAlertObservation] = []
    flows: List[ZeekConnectionObservation] = []
    correlation_pairs: List[Tuple[str, str, str]] = []
    definition_ids_set = set()
    scoped_ids_set = set()

    sample_correlated_event_id = ""
    sample_correlated_cid = ""
    sample_correlated_src_scoped_id = ""
    sample_correlated_dst_scoped_id = ""
    sample_rare_def_id = alert_definition_id(
        engine="suricata",
        ruleset_namespace=resolved_ruleset,
        gid=1,
        sid=RARE_SID,
    )
    cursor_mid_event_id = ""
    cursor_mid_ts_ns = 0

    null_alert_per_domain = 0
    null_flow_per_domain = 0
    sample_corr_idx = min(5, alerts_per_domain - 1)
    cursor_mid_idx = min(500, alerts_per_domain - 1)

    for d_idx, domain in enumerate(resolved_domains):
        suri_sensors = (f"suricata-{domain}-01", f"suricata-{domain}-02")
        zeek_sensors = (f"zeek-{domain}-01", f"zeek-{domain}-02")
        d_null_alerts = 0
        d_null_flows = 0

        domain_alert_ids: List[str] = []
        domain_flow_ids: List[str] = []

        # Build FlowObservations
        for i in range(flows_per_domain):
            sensor = zeek_sensors[i % 2]
            is_null_ts = (i % 50 == 49)  # 2% explicit NULL start_epoch_ns
            if is_null_ts:
                d_null_flows += 1

            # First 15 non-null records in [200..214] use the rare factual pivot pair (no CID)
            is_rare_pivot = 200 <= i < 215
            if is_rare_pivot:
                src_ip = RARE_PIVOT_SRC_IP
                dst_ip = RARE_PIVOT_DST_IP
                src_port = 41000 + i
                dst_port = 8443
            else:
                src_ip = f"10.50.0.{(i % 50) + 1}"
                dst_ip = f"10.60.0.{((i * 7) % 50) + 1}"
                src_port = 30000 + (i % 10000)
                dst_port = 443 if (i % 3 != 0) else 53

            proto = "TCP" if dst_port != 53 else "UDP"
            src_scoped = scoped_ip_id(domain, src_ip)
            dst_scoped = scoped_ip_id(domain, dst_ip)
            scoped_ids_set.add(src_scoped)
            scoped_ids_set.add(dst_scoped)

            flow_key = compute_v2_flow_key(
                src_scoped, dst_scoped, proto, src_port=src_port, dst_port=dst_port
            )

            # First 200 flows per domain carry a Community ID; rare pivot flows have NO CID
            if i < 200:
                cid: Optional[str] = compute_community_id(
                    src_ip, dst_ip, proto, src_port=src_port, dst_port=dst_port
                )
            elif is_rare_pivot:
                cid = None
            else:
                cid = (
                    compute_community_id(
                        src_ip, dst_ip, proto, src_port=src_port, dst_port=dst_port
                    )
                    if (i % 2 == 0)
                    else None
                )

            zeek_uid = f"C{tag}{d_idx}{i:06d}"
            if is_null_ts:
                start_epoch = None
                end_epoch = None
                duration = None
                start_ts = f"2026-05-28T12:{(i // 60) % 60:02d}:{i % 60:02d}"
                ts_for_id: Any = start_ts
            else:
                sec = BASE_EPOCH_SEC + i
                start_epoch = Decimal(f"{sec}.100000")
                duration = Decimal("5.000000")
                end_epoch = start_epoch + duration
                start_ts = f"{sec}.100000"
                ts_for_id = start_epoch

            obs_id = compute_observation_id(
                source_type="zeek",
                sensor_id=sensor,
                source_record_id=zeek_uid,
                timestamp=ts_for_id,
                flow_key=flow_key,
                source_provenance=f"{PERF_PROVENANCE_ZEEK}-{tag}",
            )
            domain_flow_ids.append(obs_id)

            flows.append(
                ZeekConnectionObservation(
                    observation_id=obs_id,
                    flow_key=flow_key,
                    zeek_uid=zeek_uid,
                    routing_domain_id=domain,
                    src_scoped_id=src_scoped,
                    dst_scoped_id=dst_scoped,
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    protocol=proto,
                    start_ts=start_ts,
                    src_port=src_port,
                    dst_port=dst_port,
                    community_id=cid,
                    start_epoch=start_epoch,
                    duration=duration,
                    end_epoch=end_epoch,
                    orig_bytes=512 + i,
                    resp_bytes=1024 + i,
                    orig_pkts=6,
                    resp_pkts=8,
                    service="ssl" if proto == "TCP" else "dns",
                    conn_state="SF",
                    sensor_id=sensor,
                    source_type="zeek",
                    source_provenance=f"{PERF_PROVENANCE_ZEEK}-{tag}",
                )
            )

        # Build AlertEvents
        for i in range(alerts_per_domain):
            sensor = suri_sensors[i % 2]
            is_null_ts = (i % 50 == 49)  # 2% explicit NULL timestamp_epoch_ns
            if is_null_ts:
                d_null_alerts += 1

            sid = _pick_sid(i)
            severity = _pick_severity(i)
            def_id = alert_definition_id(
                engine="suricata",
                ruleset_namespace=resolved_ruleset,
                gid=1,
                sid=sid,
            )
            definition_ids_set.add(def_id)

            if i < 200:
                # Match endpoint + CID of flow[i]
                src_ip = f"10.50.0.{(i % 50) + 1}"
                dst_ip = f"10.60.0.{((i * 7) % 50) + 1}"
                src_port = 30000 + (i % 10000)
                dst_port = 443 if (i % 3 != 0) else 53
                proto = "TCP" if dst_port != 53 else "UDP"
                cid = compute_community_id(
                    src_ip, dst_ip, proto, src_port=src_port, dst_port=dst_port
                )
            else:
                src_ip = f"10.50.0.{(i % 50) + 1}"
                dst_ip = f"10.60.0.{((i * 11) % 50) + 1}"
                src_port = 35000 + (i % 10000)
                dst_port = 443 if (i % 4 != 0) else 80
                proto = "TCP"
                cid = None

            src_scoped = scoped_ip_id(domain, src_ip)
            dst_scoped = scoped_ip_id(domain, dst_ip)
            scoped_ids_set.add(src_scoped)
            scoped_ids_set.add(dst_scoped)

            flow_key = compute_v2_flow_key(
                src_scoped, dst_scoped, proto, src_port=src_port, dst_port=dst_port
            )

            log_source_id = f"eve-{domain}-{tag}"
            source_record_id = f"line-{d_idx}-{i:06d}"
            if is_null_ts:
                ts_dec = None
                ts_src = f"2026-05-28T12:{(i // 60) % 60:02d}:{i % 60:02d}"
                ts_for_id = ts_src
            else:
                sec = BASE_EPOCH_SEC + i
                ts_dec = Decimal(f"{sec}.500000")
                ts_src = f"2026-05-28T00:{(i // 60) % 60:02d}:{i % 60:02d}.500000+0000"
                ts_for_id = ts_dec

            ev_id = compute_alert_event_id(
                source_type="suricata",
                sensor_id=sensor,
                source_record_id=f"{log_source_id}:{source_record_id}",
                timestamp=ts_for_id,
                def_id=def_id,
                flow_reference=flow_key,
                source_provenance=f"{PERF_PROVENANCE_SURICATA}-{tag}",
            )
            domain_alert_ids.append(ev_id)

            if d_idx == 0 and i == sample_corr_idx:
                sample_correlated_event_id = ev_id
                sample_correlated_cid = cid or ""
                sample_correlated_src_scoped_id = src_scoped
                sample_correlated_dst_scoped_id = dst_scoped

            if d_idx == 0 and i == cursor_mid_idx:
                cursor_mid_event_id = ev_id
                cursor_mid_ts_ns = (BASE_EPOCH_SEC + i) * 1_000_000_000 + 500_000_000

            alerts.append(
                SuricataAlertObservation(
                    event_id=ev_id,
                    alert_definition_id=def_id,
                    source_record_id=source_record_id,
                    log_source_id=log_source_id,
                    sensor_id=sensor,
                    ruleset_namespace=resolved_ruleset,
                    routing_domain_id=domain,
                    flow_key=flow_key,
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    src_scoped_id=src_scoped,
                    dst_scoped_id=dst_scoped,
                    timestamp_source=ts_src,
                    sid=sid,
                    source_type="suricata",
                    source_provenance=f"{PERF_PROVENANCE_SURICATA}-{tag}",
                    timestamp_epoch_decimal=ts_dec,
                    protocol=proto,
                    src_port=src_port,
                    dst_port=dst_port,
                    flow_id=9000000 + d_idx * 100000 + i,
                    community_id=cid,
                    gid=1,
                    rev=1,
                    signature=f"PERF5D2 Rule SID {sid}",
                    category="Attempted Information Leak" if severity == 1 else "Misc Activity",
                    severity=severity,
                    action="allowed",
                )
            )

            # Persist 20 verified correlations per domain (i in 0..19)
            if i < 20 and i < len(domain_flow_ids):
                correlation_pairs.append((ev_id, domain_flow_ids[i], domain))

        if d_idx == 0:
            null_alert_per_domain = d_null_alerts
            null_flow_per_domain = d_null_flows

    window_10pct_start_ns = (BASE_EPOCH_SEC + 100) * 1_000_000_000
    window_10pct_end_ns = (BASE_EPOCH_SEC + 200) * 1_000_000_000
    window_50pct_start_ns = (BASE_EPOCH_SEC + 100) * 1_000_000_000
    window_50pct_end_ns = (BASE_EPOCH_SEC + 600) * 1_000_000_000

    return SyntheticDatasetBundle(
        alerts=tuple(alerts),
        flows=tuple(flows),
        correlation_pairs=tuple(correlation_pairs),
        alert_ids=tuple(a.event_id for a in alerts),
        flow_ids=tuple(f.observation_id for f in flows),
        definition_ids=tuple(sorted(definition_ids_set)),
        scoped_ids=tuple(sorted(scoped_ids_set)),
        domains=resolved_domains,
        execution_id=resolved_exec_id,
        domain_prefix=domain_prefix,
        ruleset_namespace=resolved_ruleset,
        per_domain_alert_count=alerts_per_domain,
        per_domain_flow_count=flows_per_domain,
        per_domain_null_alert_count=null_alert_per_domain,
        per_domain_null_flow_count=null_flow_per_domain,
        sample_correlated_event_id=sample_correlated_event_id,
        sample_correlated_cid=sample_correlated_cid,
        sample_correlated_src_scoped_id=sample_correlated_src_scoped_id,
        sample_correlated_dst_scoped_id=sample_correlated_dst_scoped_id,
        sample_rare_def_id=sample_rare_def_id,
        cursor_mid_event_id=cursor_mid_event_id,
        cursor_mid_ts_ns=cursor_mid_ts_ns,
        window_10pct_start_ns=window_10pct_start_ns,
        window_10pct_end_ns=window_10pct_end_ns,
        window_50pct_start_ns=window_50pct_start_ns,
        window_50pct_end_ns=window_50pct_end_ns,
    )


def ingest_synthetic_dataset(
    driver,
    bundle: SyntheticDatasetBundle,
    *,
    batch_size: int = 500,
    database: str = "neo4j",
    expected_db_id: Optional[str] = None,
    require_empty_db: bool = False,
) -> Dict[str, Any]:
    """Persist the synthetic dataset using real Neo4jRepository write methods + correlations."""
    provenance = verify_database_provenance(
        driver,
        database=database,
        expected_db_id=expected_db_id,
    )
    allowed_exec = (
        None
        if require_empty_db
        else (
            bundle.execution_id
            if _PROFILER_EXECUTION_ID_RE.match(bundle.execution_id)
            else None
        )
    )
    assert_database_has_no_non_synthetic_nodes(
        driver,
        allowed_execution_id=allowed_exec,
        database=provenance["target_database"] or "neo4j",
    )

    repo = Neo4jRepository(driver, batch_size=batch_size)

    t0 = time.perf_counter()
    flow_summary = repo.write_zeek_observations(bundle.flows, batch_size=batch_size)
    flow_ms = (time.perf_counter() - t0) * 1000.0

    t1 = time.perf_counter()
    alert_summary = repo.write_suricata_alert_events(bundle.alerts, batch_size=batch_size)
    alert_ms = (time.perf_counter() - t1) * 1000.0

    corr_rows = [
        {
            "event_id": ev_id,
            "observation_id": obs_id,
            "domain": dom,
            "digest": f"perf5d2-digest-{idx:04d}",
        }
        for idx, (ev_id, obs_id, dom) in enumerate(bundle.correlation_pairs)
    ]
    if corr_rows:
        with driver.session(database=provenance["target_database"]) as session:
            session.run(
                """
                UNWIND $rows AS row
                MATCH (ae:AlertEvent {event_id: row.event_id})
                MATCH (fo:FlowObservation {observation_id: row.observation_id})
                MERGE (ae)-[r:CORRELATED_WITH]->(fo)
                SET r.correlation_method = 'cid_verified_5tuple_temporal',
                    r.evidence_version = '1.0',
                    r.policy_fingerprint = 'perf5d2-policy',
                    r.routing_domain_id = row.domain,
                    r.tuple_orientation = 'forward',
                    r.community_id_agreement = 'match',
                    r.temporal_relation = 'within',
                    r.temporal_delta_decimal = '0',
                    r.used_decimal_fallback = false,
                    r.sensor_context = 'allowed_any_in_domain:suricata->zeek',
                    r.evidence_digest = row.digest,
                    r.decided_at_utc = '2026-05-28T00:00:00Z',
                    r.verification_status = $vstatus
                """,
                rows=corr_rows,
                vstatus=VERIFICATION_STATUS_VERIFIED,
            ).consume()

    return {
        "flows_created": flow_summary.created_count,
        "alerts_created": alert_summary.created_count,
        "correlations_created": len(corr_rows),
        "flow_write_ms": round(flow_ms, 2),
        "alert_write_ms": round(alert_ms, 2),
        "total_write_ms": round(flow_ms + alert_ms, 2),
    }


def cleanup_synthetic_dataset(
    driver,
    bundle: SyntheticDatasetBundle,
    *,
    database: str = "neo4j",
    expected_db_id: Optional[str] = None,
) -> Dict[str, int]:
    """Remove ONLY entities strictly owned by this profiling bundle using zero DETACH DELETE.

    Safety invariants:
    - Verifies database provenance before deleting.
    - ZERO `DETACH DELETE` across all node labels.
    - Every deletion requires `size(labels(n)) = 1`, exact current-run IDs, and
      strict current-run `domain_prefix` / `ruleset_namespace`.
    - Explicitly deletes ONLY owned V2 relationships targeting current-run
      entities, then deletes nodes via ordinary `DELETE` ONLY when unattached
      (`NOT (n)--()`), or for `:IPAddress` ONLY when its sole relationship(s)
      are verified outgoing `IN_DOMAIN` edges to current-run `:RoutingDomain`.
    - Returns structured honest residual counts for current-run synthetic nodes.
    """
    provenance = verify_database_provenance(
        driver,
        database=database,
        expected_db_id=expected_db_id,
    )
    target_db = provenance["target_database"] or "neo4j"

    domain_prefix = bundle.domain_prefix
    ruleset_namespace = bundle.ruleset_namespace
    all_alert_ids = list(bundle.alert_ids)
    all_flow_ids = list(bundle.flow_ids)
    all_scoped_ids = list(bundle.scoped_ids)
    all_def_ids = list(bundle.definition_ids)
    all_domains = list(bundle.domains)

    with driver.session(database=target_db) as session:
        # 1a. Explicitly delete ONLY owned CORRELATED_WITH edges between current-run alerts & flows
        if all_alert_ids and all_flow_ids:
            session.run(
                """
                MATCH (ae:AlertEvent)-[r:CORRELATED_WITH]->(fo:FlowObservation)
                WHERE size(labels(ae)) = 1
                  AND ae.event_id IN $alert_ids
                  AND ae.routing_domain_id IS NOT NULL
                  AND ae.routing_domain_id IS :: STRING NOT NULL
                  AND ae.routing_domain_id STARTS WITH $domain_prefix
                  AND size(labels(fo)) = 1
                  AND fo.observation_id IN $flow_ids
                  AND fo.routing_domain_id IS NOT NULL
                  AND fo.routing_domain_id IS :: STRING NOT NULL
                  AND fo.routing_domain_id STARTS WITH $domain_prefix
                DELETE r
                """,
                alert_ids=all_alert_ids,
                flow_ids=all_flow_ids,
                domain_prefix=domain_prefix,
            ).consume()

        # 1b. Explicitly delete owned outgoing AlertEvent V2 edges, then DELETE unattached AlertEvents
        for i in range(0, len(all_alert_ids), 1000):
            chunk = all_alert_ids[i : i + 1000]
            session.run(
                """
                MATCH (ae:AlertEvent)-[r]->(other)
                WHERE size(labels(ae)) = 1
                  AND ae.event_id IN $ids
                  AND ae.routing_domain_id IS NOT NULL
                  AND ae.routing_domain_id IS :: STRING NOT NULL
                  AND ae.routing_domain_id STARTS WITH $domain_prefix
                  AND size(labels(other)) = 1
                  AND (
                      (type(r) IN ['HAS_SOURCE', 'HAS_DESTINATION']
                       AND other:IPAddress
                       AND other.scoped_id IN $scoped_ids
                       AND other.routing_domain_id IS NOT NULL
                       AND other.routing_domain_id IS :: STRING NOT NULL
                       AND other.routing_domain_id STARTS WITH $domain_prefix)
                      OR (type(r) = 'TRIGGERED_RULE'
                          AND other:AlertDefinition
                          AND other.definition_id IN $definition_ids
                          AND other.ruleset_namespace IS NOT NULL
                          AND other.ruleset_namespace IS :: STRING NOT NULL
                          AND other.ruleset_namespace = $ruleset_namespace)
                  )
                DELETE r
                """,
                ids=chunk,
                scoped_ids=all_scoped_ids,
                definition_ids=all_def_ids,
                domain_prefix=domain_prefix,
                ruleset_namespace=ruleset_namespace,
            ).consume()
            session.run(
                """
                MATCH (ae:AlertEvent)
                WHERE size(labels(ae)) = 1
                  AND ae.event_id IN $ids
                  AND ae.routing_domain_id IS NOT NULL
                  AND ae.routing_domain_id IS :: STRING NOT NULL
                  AND ae.routing_domain_id STARTS WITH $domain_prefix
                  AND NOT (ae)--()
                DELETE ae
                """,
                ids=chunk,
                domain_prefix=domain_prefix,
            ).consume()

        # 2. Explicitly delete owned outgoing FlowObservation V2 edges, then DELETE unattached FlowObservations
        for i in range(0, len(all_flow_ids), 1000):
            chunk = all_flow_ids[i : i + 1000]
            session.run(
                """
                MATCH (fo:FlowObservation)-[r]->(other)
                WHERE size(labels(fo)) = 1
                  AND fo.observation_id IN $ids
                  AND fo.routing_domain_id IS NOT NULL
                  AND fo.routing_domain_id IS :: STRING NOT NULL
                  AND fo.routing_domain_id STARTS WITH $domain_prefix
                  AND size(labels(other)) = 1
                  AND type(r) IN ['HAS_ORIGINATOR', 'HAS_RESPONDER']
                  AND other:IPAddress
                  AND other.scoped_id IN $scoped_ids
                  AND other.routing_domain_id IS NOT NULL
                  AND other.routing_domain_id IS :: STRING NOT NULL
                  AND other.routing_domain_id STARTS WITH $domain_prefix
                DELETE r
                """,
                ids=chunk,
                scoped_ids=all_scoped_ids,
                domain_prefix=domain_prefix,
            ).consume()
            session.run(
                """
                MATCH (fo:FlowObservation)
                WHERE size(labels(fo)) = 1
                  AND fo.observation_id IN $ids
                  AND fo.routing_domain_id IS NOT NULL
                  AND fo.routing_domain_id IS :: STRING NOT NULL
                  AND fo.routing_domain_id STARTS WITH $domain_prefix
                  AND NOT (fo)--()
                DELETE fo
                """,
                ids=chunk,
                domain_prefix=domain_prefix,
            ).consume()

        # 3. Generalized allowlist guard on IPAddress: delete ONLY verified IN_DOMAIN edge + ordinary DELETE ip
        for i in range(0, len(all_scoped_ids), 1000):
            chunk = all_scoped_ids[i : i + 1000]
            session.run(
                """
                MATCH (ip:IPAddress)
                WHERE size(labels(ip)) = 1
                  AND ip.scoped_id IN $ids
                  AND ip.routing_domain_id IS NOT NULL
                  AND ip.routing_domain_id IS :: STRING NOT NULL
                  AND ip.routing_domain_id STARTS WITH $domain_prefix
                  AND NOT EXISTS {
                      MATCH (ip)-[r]-(other)
                      WHERE NOT coalesce(
                          startNode(r) = ip
                          AND type(r) = 'IN_DOMAIN'
                          AND size(labels(other)) = 1
                          AND other:RoutingDomain
                          AND other.domain_id IS NOT NULL
                          AND other.domain_id IS :: STRING NOT NULL
                          AND other.domain_id IN $domains
                          AND other.domain_id STARTS WITH $domain_prefix,
                          false
                      )
                  }
                OPTIONAL MATCH (ip)-[rd_rel:IN_DOMAIN]->(rd:RoutingDomain)
                WHERE size(labels(rd)) = 1
                  AND rd.domain_id IS NOT NULL
                  AND rd.domain_id IS :: STRING NOT NULL
                  AND rd.domain_id IN $domains
                  AND rd.domain_id STARTS WITH $domain_prefix
                DELETE rd_rel, ip
                """,
                ids=chunk,
                domains=all_domains,
                domain_prefix=domain_prefix,
            ).consume()

        # 4. Delete AlertDefinitions ONLY when strictly unattached (zero relationships of any kind)
        if all_def_ids:
            session.run(
                """
                MATCH (ad:AlertDefinition)
                WHERE size(labels(ad)) = 1
                  AND ad.definition_id IN $ids
                  AND ad.ruleset_namespace IS NOT NULL
                  AND ad.ruleset_namespace IS :: STRING NOT NULL
                  AND ad.ruleset_namespace = $ruleset_namespace
                  AND NOT (ad)--()
                DELETE ad
                """,
                ids=all_def_ids,
                ruleset_namespace=ruleset_namespace,
            ).consume()

        # 5. Delete RoutingDomains ONLY when strictly unattached (zero relationships of any kind)
        if all_domains:
            session.run(
                """
                MATCH (rd:RoutingDomain)
                WHERE size(labels(rd)) = 1
                  AND rd.domain_id IN $ids
                  AND rd.domain_id IS NOT NULL
                  AND rd.domain_id IS :: STRING NOT NULL
                  AND rd.domain_id STARTS WITH $domain_prefix
                  AND NOT (rd)--()
                DELETE rd
                """,
                ids=all_domains,
                domain_prefix=domain_prefix,
            ).consume()

        # 6. Structured honest residual count for current-run synthetic nodes
        rec = session.run(
            """
            RETURN
                COUNT {
                    MATCH (ae:AlertEvent)
                    WHERE size(labels(ae)) = 1
                      AND ae.event_id IN $alert_ids
                      AND ae.routing_domain_id IS NOT NULL
                      AND ae.routing_domain_id IS :: STRING NOT NULL
                      AND ae.routing_domain_id STARTS WITH $domain_prefix
                } AS alert_events,
                COUNT {
                    MATCH (fo:FlowObservation)
                    WHERE size(labels(fo)) = 1
                      AND fo.observation_id IN $flow_ids
                      AND fo.routing_domain_id IS NOT NULL
                      AND fo.routing_domain_id IS :: STRING NOT NULL
                      AND fo.routing_domain_id STARTS WITH $domain_prefix
                } AS flow_observations,
                COUNT {
                    MATCH (ip:IPAddress)
                    WHERE size(labels(ip)) = 1
                      AND ip.scoped_id IN $scoped_ids
                      AND ip.routing_domain_id IS NOT NULL
                      AND ip.routing_domain_id IS :: STRING NOT NULL
                      AND ip.routing_domain_id STARTS WITH $domain_prefix
                } AS ip_addresses,
                COUNT {
                    MATCH (ad:AlertDefinition)
                    WHERE size(labels(ad)) = 1
                      AND ad.definition_id IN $definition_ids
                      AND ad.ruleset_namespace IS NOT NULL
                      AND ad.ruleset_namespace IS :: STRING NOT NULL
                      AND ad.ruleset_namespace = $ruleset_namespace
                } AS alert_definitions,
                COUNT {
                    MATCH (rd:RoutingDomain)
                    WHERE size(labels(rd)) = 1
                      AND rd.domain_id IN $domains
                      AND rd.domain_id IS NOT NULL
                      AND rd.domain_id IS :: STRING NOT NULL
                      AND rd.domain_id STARTS WITH $domain_prefix
                } AS routing_domains
            """,
            alert_ids=all_alert_ids,
            flow_ids=all_flow_ids,
            scoped_ids=all_scoped_ids,
            definition_ids=all_def_ids,
            domains=all_domains,
            domain_prefix=domain_prefix,
            ruleset_namespace=ruleset_namespace,
        ).single()

    def _rec_int(record: Any, key: str) -> int:
        if record is None:
            return 0
        raw = record[key] if isinstance(record, dict) else record.get(key)
        return int(raw) if raw is not None else 0

    residuals: Dict[str, int] = {
        "alert_events": _rec_int(rec, "alert_events"),
        "flow_observations": _rec_int(rec, "flow_observations"),
        "ip_addresses": _rec_int(rec, "ip_addresses"),
        "alert_definitions": _rec_int(rec, "alert_definitions"),
        "routing_domains": _rec_int(rec, "routing_domains"),
    }
    residuals["total"] = sum(residuals.values())
    return residuals


def resample_online_range_indexes(driver) -> List[str]:
    """Synchronously resample statistics for every ONLINE RANGE index before profiling."""
    with driver.session() as session:
        rows = session.run(
            "SHOW INDEXES YIELD name, type, state "
            "WHERE type = 'RANGE' AND state = 'ONLINE' "
            "RETURN name ORDER BY name ASC"
        ).data()
        names = [str(row["name"]) for row in rows if row.get("name")]
        for idx_name in names:
            session.run("CALL db.resampleIndex($name)", name=idx_name).consume()
    return names


def assert_database_has_no_non_synthetic_nodes(
    driver,
    *,
    allowed_execution_id: Optional[str] = None,
    database: str = "neo4j",
) -> None:
    """Fail closed if the target Neo4j database contains any non-owned node.

    - When `allowed_execution_id is None` (pre-ingestion clean DB check):
      requires `MATCH (n) RETURN count(n) == 0` (ZERO nodes of any kind allowed).
    - When `allowed_execution_id` is set (`perf5d2-<id>`):
      accepts ONLY single-labeled nodes (`size(labels(n)) = 1`) with explicit
      non-null STRING ownership properties matching the exact active run's
      `perf5d2-<id>-` domain prefix / `perf5d2-<id>-rules` ruleset namespace.
      Any missing, NULL, non-string, multi-label, unlabeled, legacy V1,
      unexpected-label, or foreign-execution node evaluates `ELSE false` and
      fails closed with `RuntimeError`.
    """
    target_db = validate_demo_target_database(database)
    with driver.session(database=target_db) as session:
        if allowed_execution_id is None:
            rec = session.run(
                "MATCH (n) RETURN count(n) AS non_owned_count"
            ).single()
            scope_desc = "a completely empty disposable database (0 nodes allowed)"
        else:
            exec_id = validate_profiler_execution_id(allowed_execution_id)
            domain_prefix = f"{exec_id}-"
            ruleset_namespace = profiler_ruleset_for_execution(exec_id)
            rec = session.run(
                """
                MATCH (n)
                WITH n,
                     CASE
                         WHEN size(labels(n)) = 1
                              AND n:RoutingDomain
                              AND n.domain_id IS NOT NULL
                              AND n.domain_id IS :: STRING NOT NULL
                              AND n.domain_id STARTS WITH $domain_prefix
                         THEN true
                         WHEN size(labels(n)) = 1
                              AND n:IPAddress
                              AND n.scoped_id IS NOT NULL
                              AND n.scoped_id IS :: STRING NOT NULL
                              AND n.scoped_id STARTS WITH $domain_prefix
                              AND n.routing_domain_id IS NOT NULL
                              AND n.routing_domain_id IS :: STRING NOT NULL
                              AND n.routing_domain_id STARTS WITH $domain_prefix
                         THEN true
                         WHEN size(labels(n)) = 1
                              AND n:AlertDefinition
                              AND n.definition_id IS NOT NULL
                              AND n.definition_id IS :: STRING NOT NULL
                              AND n.ruleset_namespace IS NOT NULL
                              AND n.ruleset_namespace IS :: STRING NOT NULL
                              AND n.ruleset_namespace = $ruleset_namespace
                         THEN true
                         WHEN size(labels(n)) = 1
                              AND n:AlertEvent
                              AND n.event_id IS NOT NULL
                              AND n.event_id IS :: STRING NOT NULL
                              AND n.routing_domain_id IS NOT NULL
                              AND n.routing_domain_id IS :: STRING NOT NULL
                              AND n.routing_domain_id STARTS WITH $domain_prefix
                         THEN true
                         WHEN size(labels(n)) = 1
                              AND n:FlowObservation
                              AND n.observation_id IS NOT NULL
                              AND n.observation_id IS :: STRING NOT NULL
                              AND n.routing_domain_id IS NOT NULL
                              AND n.routing_domain_id IS :: STRING NOT NULL
                              AND n.routing_domain_id STARTS WITH $domain_prefix
                         THEN true
                         ELSE false
                     END AS is_owned
                WHERE is_owned = false
                RETURN count(n) AS non_owned_count
                """,
                domain_prefix=domain_prefix,
                ruleset_namespace=ruleset_namespace,
            ).single()
            scope_desc = f"execution {exec_id!r}"

    if rec is None:
        raise RuntimeError(
            "Fail-closed ownership check failed: Neo4j returned no result row when "
            "verifying database ownership."
        )
    raw_count = rec["non_owned_count"] if isinstance(rec, dict) else rec.get("non_owned_count")
    if raw_count is None:
        raise RuntimeError(
            "Fail-closed ownership check failed: Neo4j returned NULL non_owned_count."
        )
    non_owned = int(raw_count)
    if non_owned > 0:
        raise RuntimeError(
            f"Refusing to run profiler against Neo4j database containing "
            f"{non_owned} non-owned / non-synthetic node(s) outside {scope_desc}. "
            f"Target an empty disposable database (or use `--mode docker`)."
        )


def apply_candidate_indexes(
    driver,
    index_names: Sequence[str],
    *,
    await_timeout_sec: int = 60,
    allowed_execution_id: Optional[str] = None,
    database: str = "neo4j",
    expected_db_id: Optional[str] = None,
) -> None:
    """Verify ownership/provenance, apply candidate indexes, await ONLINE, resample, and clear caches."""
    provenance = verify_database_provenance(
        driver,
        database=database,
        expected_db_id=expected_db_id,
    )
    target_db = provenance["target_database"] or "neo4j"
    assert_database_has_no_non_synthetic_nodes(
        driver,
        allowed_execution_id=allowed_execution_id,
        database=target_db,
    )

    desired = set(index_names)
    with driver.session(database=target_db) as session:
        for name in CANDIDATE_INDEX_STATEMENTS:
            if name not in desired:
                session.run(f"DROP INDEX {name} IF EXISTS").consume()
        for name in index_names:
            stmt = CANDIDATE_INDEX_STATEMENTS[name]
            session.run(stmt).consume()
        session.run(f"CALL db.awaitIndexes({int(await_timeout_sec)})").consume()
    resample_online_range_indexes(driver)
    with driver.session(database=target_db) as session:
        try:
            session.run("CALL db.clearQueryCaches()").consume()
        except Exception:
            pass


def drop_all_candidate_indexes(
    driver,
    *,
    exclude: Sequence[str] = (),
    allowed_execution_id: Optional[str] = None,
    database: str = "neo4j",
    expected_db_id: Optional[str] = None,
) -> None:
    """Verify ownership/provenance, drop all candidate indexes (except excluded), and clear query cache."""
    provenance = verify_database_provenance(
        driver,
        database=database,
        expected_db_id=expected_db_id,
    )
    target_db = provenance["target_database"] or "neo4j"
    assert_database_has_no_non_synthetic_nodes(
        driver,
        allowed_execution_id=allowed_execution_id,
        database=target_db,
    )

    excl = set(exclude)
    with driver.session(database=target_db) as session:
        for name in CANDIDATE_INDEX_STATEMENTS:
            if name not in excl:
                session.run(f"DROP INDEX {name} IF EXISTS").consume()
        try:
            session.run("CALL db.clearQueryCaches()").consume()
        except Exception:
            pass


def list_database_indexes(driver) -> List[Dict[str, Any]]:
    """Return structured SHOW INDEXES metadata for the current Neo4j database."""
    with driver.session() as session:
        rows = session.run(
            "SHOW INDEXES YIELD name, type, entityType, labelsOrTypes, properties, state, populationPercent "
            "RETURN name, type, entityType, labelsOrTypes, properties, state, populationPercent "
            "ORDER BY name ASC"
        ).data()
    return rows


def summarize_plan_tree(plan: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Recursively extract total db_hits, operators, leaf/index access operators, and details."""
    if not plan:
        return {
            "total_db_hits": 0,
            "root_rows": 0,
            "operators": [],
            "access_operators": [],
            "plan_tree": "",
        }

    total_db_hits = 0
    operators: List[str] = []
    access_operators: List[Dict[str, Any]] = []
    lines: List[str] = []

    def _walk(node: Dict[str, Any], depth: int) -> None:
        nonlocal total_db_hits
        op = str(node.get("operatorType") or node.get("operator_type") or "Unknown")
        db_hits = int(node.get("dbHits", node.get("db_hits", 0)) or 0)
        rows = int(node.get("rows", 0) or 0)
        args = node.get("args") or node.get("arguments") or {}
        details = str(args.get("Details") or args.get("details") or "")

        total_db_hits += db_hits
        operators.append(op)

        if any(
            token in op
            for token in (
                "Index",
                "Scan",
                "Seek",
            )
        ):
            access_operators.append(
                {
                    "operator": op,
                    "details": details,
                    "db_hits": db_hits,
                    "rows": rows,
                }
            )

        prefix = "  " * depth
        detail_suffix = f" [{details}]" if details else ""
        lines.append(f"{prefix}{op}{detail_suffix} (rows={rows}, dbHits={db_hits})")

        for child in node.get("children") or []:
            _walk(child, depth + 1)

    _walk(plan, 0)
    root_rows = int(plan.get("rows", 0) or 0)
    return {
        "total_db_hits": total_db_hits,
        "root_rows": root_rows,
        "operators": operators,
        "access_operators": access_operators,
        "plan_tree": "\n".join(lines),
    }


def _build_triage_alert_queries(
    conditions: Sequence[str],
) -> Tuple[str, str]:
    """Build exact AlertEvent triage COUNT and PAGE Cypher matching read_repository.py."""
    where_clause = "WHERE " + " AND ".join(["ae.source_type = $source_type", *conditions])
    count_cypher = f"MATCH (ae:AlertEvent) {where_clause} RETURN count(ae) AS total"
    page_cypher = f"""
    MATCH (ae:AlertEvent)
    {where_clause}
    WITH ae
    ORDER BY CASE WHEN ae.timestamp_epoch_ns IS NULL THEN 1 ELSE 0 END ASC,
             ae.timestamp_epoch_ns ASC,
             ae.event_id ASC
    SKIP $offset
    LIMIT $limit
    RETURN ae.event_id AS event_id,
           ae.routing_domain_id AS routing_domain_id,
           ae.source_type AS source_type,
           ae.sensor_id AS sensor_id,
           ae.sid AS sid,
           ae.severity AS severity,
           ae.timestamp_epoch_ns AS timestamp_epoch_ns,
           EXISTS {{
               MATCH (ae)-[r:CORRELATED_WITH]->(fo:FlowObservation)
               WHERE fo.source_type = 'zeek'
                 AND fo.routing_domain_id = ae.routing_domain_id
                 AND (r.routing_domain_id IS NULL OR r.routing_domain_id = ae.routing_domain_id)
           }} AS has_persisted_correlation
    """
    return count_cypher, page_cypher


def _build_flow_triage_queries(
    conditions: Sequence[str],
) -> Tuple[str, str]:
    """Build exact FlowObservation triage COUNT and PAGE Cypher matching read_repository.py."""
    where_clause = "WHERE " + " AND ".join(["fo.source_type = $source_type", *conditions])
    count_cypher = f"MATCH (fo:FlowObservation) {where_clause} RETURN count(fo) AS total"
    page_cypher = f"""
    MATCH (fo:FlowObservation)
    {where_clause}
    WITH fo
    ORDER BY CASE WHEN fo.start_epoch_ns IS NULL THEN 1 ELSE 0 END ASC,
             fo.start_epoch_ns ASC,
             fo.observation_id ASC
    SKIP $offset
    LIMIT $limit
    RETURN fo.observation_id AS observation_id,
           fo.routing_domain_id AS routing_domain_id,
           fo.src_ip AS src_ip,
           fo.dst_ip AS dst_ip,
           fo.start_epoch_ns AS start_epoch_ns,
           EXISTS {{
               MATCH (ae:AlertEvent)-[r:CORRELATED_WITH]->(fo)
               WHERE ae.source_type = 'suricata'
                 AND ae.routing_domain_id = fo.routing_domain_id
                 AND (r.routing_domain_id IS NULL OR r.routing_domain_id = fo.routing_domain_id)
                 AND (r.verification_status IS NULL OR r.verification_status IN ['verified', 'unverified_incomplete'])
           }} AS has_persisted_correlation
    """
    return count_cypher, page_cypher


def build_profile_query_suite(bundle: SyntheticDatasetBundle) -> List[Dict[str, Any]]:
    """Construct the deterministic suite of exact production Cypher queries to EXPLAIN & PROFILE."""
    queries: List[Dict[str, Any]] = []
    primary_domain = bundle.domains[0]

    def _add(name: str, category: str, cypher: str, params: Dict[str, Any]) -> None:
        queries.append(
            {
                "name": name,
                "category": category,
                "cypher": cypher.strip(),
                "params": params,
            }
        )

    # 1. AlertEvent triage queries (exact read_repository.list_alert_events_for_triage shape)
    c_sid, p_sid = _build_triage_alert_queries(["ae.sid = $sid"])
    _add("ae_triage_sid_rare_count", "alert_triage", c_sid, {"source_type": "suricata", "sid": RARE_SID})
    _add(
        "ae_triage_sid_rare_page",
        "alert_triage",
        p_sid,
        {"source_type": "suricata", "sid": RARE_SID, "offset": 0, "limit": 50},
    )
    _add("ae_triage_sid_common_count", "alert_triage", c_sid, {"source_type": "suricata", "sid": COMMON_SID})
    _add(
        "ae_triage_sid_common_page",
        "alert_triage",
        p_sid,
        {"source_type": "suricata", "sid": COMMON_SID, "offset": 0, "limit": 50},
    )

    c_sev, p_sev = _build_triage_alert_queries(["ae.severity = $severity"])
    _add("ae_triage_sev_rare_count", "alert_triage", c_sev, {"source_type": "suricata", "severity": 1})
    _add(
        "ae_triage_sev_rare_page",
        "alert_triage",
        p_sev,
        {"source_type": "suricata", "severity": 1, "offset": 0, "limit": 50},
    )
    _add("ae_triage_sev_common_count", "alert_triage", c_sev, {"source_type": "suricata", "severity": 3})
    _add(
        "ae_triage_sev_common_page",
        "alert_triage",
        p_sev,
        {"source_type": "suricata", "severity": 3, "offset": 0, "limit": 50},
    )

    c_dom, p_dom = _build_triage_alert_queries(["ae.routing_domain_id = $routing_domain_id"])
    _add(
        "ae_triage_domain_only_count",
        "alert_triage",
        c_dom,
        {"source_type": "suricata", "routing_domain_id": primary_domain},
    )
    _add(
        "ae_triage_domain_only_page",
        "alert_triage",
        p_dom,
        {"source_type": "suricata", "routing_domain_id": primary_domain, "offset": 0, "limit": 50},
    )
    _add(
        "ae_triage_domain_deep_page",
        "alert_triage",
        p_dom,
        {"source_type": "suricata", "routing_domain_id": primary_domain, "offset": 500, "limit": 50},
    )

    c_dt, p_dt = _build_triage_alert_queries(
        [
            "ae.routing_domain_id = $routing_domain_id",
            "ae.timestamp_epoch_ns IS NOT NULL AND ae.timestamp_epoch_ns >= $start_epoch_ns",
            "ae.timestamp_epoch_ns IS NOT NULL AND ae.timestamp_epoch_ns <= $end_epoch_ns",
        ]
    )
    _add(
        "ae_triage_domain_time_10pct_count",
        "alert_triage",
        c_dt,
        {
            "source_type": "suricata",
            "routing_domain_id": primary_domain,
            "start_epoch_ns": bundle.window_10pct_start_ns,
            "end_epoch_ns": bundle.window_10pct_end_ns,
        },
    )
    _add(
        "ae_triage_domain_time_10pct_page",
        "alert_triage",
        p_dt,
        {
            "source_type": "suricata",
            "routing_domain_id": primary_domain,
            "start_epoch_ns": bundle.window_10pct_start_ns,
            "end_epoch_ns": bundle.window_10pct_end_ns,
            "offset": 0,
            "limit": 50,
        },
    )
    _add(
        "ae_triage_domain_time_50pct_deep_page",
        "alert_triage",
        p_dt,
        {
            "source_type": "suricata",
            "routing_domain_id": primary_domain,
            "start_epoch_ns": bundle.window_50pct_start_ns,
            "end_epoch_ns": bundle.window_50pct_end_ns,
            "offset": 200,
            "limit": 50,
        },
    )

    _, p_dom_sid = _build_triage_alert_queries(
        ["ae.routing_domain_id = $routing_domain_id", "ae.sid = $sid"]
    )
    _add(
        "ae_triage_domain_sid_rare_page",
        "alert_triage",
        p_dom_sid,
        {
            "source_type": "suricata",
            "routing_domain_id": primary_domain,
            "sid": RARE_SID,
            "offset": 0,
            "limit": 50,
        },
    )

    _, p_dom_sev = _build_triage_alert_queries(
        ["ae.routing_domain_id = $routing_domain_id", "ae.severity = $severity"]
    )
    _add(
        "ae_triage_domain_sev_rare_page",
        "alert_triage",
        p_dom_sev,
        {
            "source_type": "suricata",
            "routing_domain_id": primary_domain,
            "severity": 1,
            "offset": 0,
            "limit": 50,
        },
    )

    # 2. AlertEvent forensic list query (list_alert_events with alert_definition_id)
    _add(
        "ae_list_alert_def_page",
        "alert_list",
        """
        MATCH (ae:AlertEvent)-[:TRIGGERED_RULE]->(ad:AlertDefinition)
        WHERE ad.definition_id = $alert_definition_id
        RETURN ae.event_id AS event_id, ae.timestamp_epoch_ns AS timestamp_epoch_ns
        ORDER BY CASE WHEN ae.timestamp_epoch_ns IS NULL THEN 1 ELSE 0 END ASC,
                 ae.timestamp_epoch_ns ASC,
                 ae.event_id ASC
        SKIP $offset LIMIT $limit
        """,
        {"alert_definition_id": bundle.sample_rare_def_id, "offset": 0, "limit": 50},
    )

    # 3. FlowObservation triage & Suricata->Zeek pivot queries (list_flow_observations)
    fc_dom, fp_dom = _build_flow_triage_queries(["fo.routing_domain_id = $routing_domain_id"])
    _add(
        "fo_triage_domain_only_count",
        "flow_triage",
        fc_dom,
        {"source_type": "zeek", "routing_domain_id": primary_domain},
    )
    _add(
        "fo_triage_domain_only_page",
        "flow_triage",
        fp_dom,
        {"source_type": "zeek", "routing_domain_id": primary_domain, "offset": 0, "limit": 50},
    )

    fc_dt, fp_dt = _build_flow_triage_queries(
        [
            "fo.routing_domain_id = $routing_domain_id",
            "fo.start_epoch_ns IS NOT NULL AND fo.start_epoch_ns >= $start_epoch_ns_min",
            "fo.start_epoch_ns IS NOT NULL AND fo.start_epoch_ns <= $start_epoch_ns_max",
        ]
    )
    _add(
        "fo_triage_domain_time_10pct_count",
        "flow_triage",
        fc_dt,
        {
            "source_type": "zeek",
            "routing_domain_id": primary_domain,
            "start_epoch_ns_min": bundle.window_10pct_start_ns,
            "start_epoch_ns_max": bundle.window_10pct_end_ns,
        },
    )
    _add(
        "fo_triage_domain_time_10pct_page",
        "flow_triage",
        fp_dt,
        {
            "source_type": "zeek",
            "routing_domain_id": primary_domain,
            "start_epoch_ns_min": bundle.window_10pct_start_ns,
            "start_epoch_ns_max": bundle.window_10pct_end_ns,
            "offset": 0,
            "limit": 50,
        },
    )
    _add(
        "fo_triage_domain_time_50pct_deep_page",
        "flow_triage",
        fp_dt,
        {
            "source_type": "zeek",
            "routing_domain_id": primary_domain,
            "start_epoch_ns_min": bundle.window_50pct_start_ns,
            "start_epoch_ns_max": bundle.window_50pct_end_ns,
            "offset": 200,
            "limit": 50,
        },
    )

    fc_piv, fp_piv = _build_flow_triage_queries(
        [
            "fo.routing_domain_id = $routing_domain_id",
            "fo.src_ip = $src_ip",
            "fo.dst_ip = $dst_ip",
        ]
    )
    _add(
        "fo_pivot_domain_src_dst_rare_count",
        "flow_pivot",
        fc_piv,
        {
            "source_type": "zeek",
            "routing_domain_id": primary_domain,
            "src_ip": RARE_PIVOT_SRC_IP,
            "dst_ip": RARE_PIVOT_DST_IP,
        },
    )
    _add(
        "fo_pivot_domain_src_dst_rare_page",
        "flow_pivot",
        fp_piv,
        {
            "source_type": "zeek",
            "routing_domain_id": primary_domain,
            "src_ip": RARE_PIVOT_SRC_IP,
            "dst_ip": RARE_PIVOT_DST_IP,
            "offset": 0,
            "limit": 50,
        },
    )

    _, fp_dsrc = _build_flow_triage_queries(
        ["fo.routing_domain_id = $routing_domain_id", "fo.src_ip = $src_ip"]
    )
    _add(
        "fo_pivot_domain_src_common_page",
        "flow_pivot",
        fp_dsrc,
        {
            "source_type": "zeek",
            "routing_domain_id": primary_domain,
            "src_ip": COMMON_SRC_IP,
            "offset": 0,
            "limit": 50,
        },
    )

    _, fp_ddst = _build_flow_triage_queries(
        ["fo.routing_domain_id = $routing_domain_id", "fo.dst_ip = $dst_ip"]
    )
    _add(
        "fo_pivot_domain_dst_common_page",
        "flow_pivot",
        fp_ddst,
        {
            "source_type": "zeek",
            "routing_domain_id": primary_domain,
            "dst_ip": COMMON_DST_IP,
            "offset": 0,
            "limit": 50,
        },
    )

    _, fp_src_only = _build_flow_triage_queries(["fo.src_ip = $src_ip"])
    _add(
        "fo_filter_src_ip_only_page",
        "flow_pivot",
        fp_src_only,
        {"source_type": "zeek", "src_ip": RARE_PIVOT_SRC_IP, "offset": 0, "limit": 50},
    )

    _, fp_dst_only = _build_flow_triage_queries(["fo.dst_ip = $dst_ip"])
    _add(
        "fo_filter_dst_ip_only_page",
        "flow_pivot",
        fp_dst_only,
        {"source_type": "zeek", "dst_ip": RARE_PIVOT_DST_IP, "offset": 0, "limit": 50},
    )

    _, fp_cid = _build_flow_triage_queries(
        ["fo.routing_domain_id = $routing_domain_id", "fo.community_id = $community_id"]
    )
    _add(
        "fo_filter_cid_domain_page",
        "flow_pivot",
        fp_cid,
        {
            "source_type": "zeek",
            "routing_domain_id": primary_domain,
            "community_id": bundle.sample_correlated_cid,
            "offset": 0,
            "limit": 50,
        },
    )

    # 4. Investigation Graph Queries (exact get_alert_event_investigation_graph shape)
    _add(
        "inv_graph_alert_lookup",
        "investigation_graph",
        """
        MATCH (ae:AlertEvent {event_id: $event_id})
        WHERE ae.source_type = 'suricata'
          AND ae.routing_domain_id IS NOT NULL
          AND trim(ae.routing_domain_id) <> ''
          AND NOT ae.routing_domain_id CONTAINS '#'
          AND ($routing_domain_id IS NULL OR toLower(trim(ae.routing_domain_id)) = $routing_domain_id)
        RETURN ae.event_id AS event_id,
               [(ae)-[:HAS_SOURCE]->(src_ip:IPAddress) | src_ip.scoped_id] AS src_endpoints,
               [(ae)-[:HAS_DESTINATION]->(dst_ip:IPAddress) | dst_ip.scoped_id] AS dst_endpoints,
               [(ae)-[:TRIGGERED_RULE]->(ad:AlertDefinition) | ad.definition_id] AS alert_definitions
        """,
        {"event_id": bundle.sample_correlated_event_id, "routing_domain_id": primary_domain},
    )
    _add(
        "inv_graph_fetch_correlations",
        "investigation_graph",
        """
        MATCH (ae:AlertEvent {event_id: $event_id})-[r:CORRELATED_WITH]->(fo:FlowObservation)
        WHERE ae.source_type = 'suricata'
          AND ae.routing_domain_id = $ae_domain
          AND fo.source_type = 'zeek'
          AND fo.routing_domain_id = ae.routing_domain_id
          AND (r.routing_domain_id IS NULL OR r.routing_domain_id = ae.routing_domain_id)
          AND coalesce(r.verification_status, 'verified') IN $allowed_statuses
        ORDER BY CASE WHEN coalesce(r.verification_status, 'verified') = 'verified' THEN 0 ELSE 1 END ASC,
                 CASE WHEN fo.start_epoch_ns IS NULL THEN 1 ELSE 0 END ASC,
                 fo.start_epoch_ns ASC,
                 fo.observation_id ASC
        LIMIT $fetch_limit
        RETURN fo.observation_id AS observation_id, r.evidence_digest AS evidence_digest
        """,
        {
            "event_id": bundle.sample_correlated_event_id,
            "ae_domain": primary_domain,
            "allowed_statuses": ["verified"],
            "fetch_limit": 26,
        },
    )

    # 5. Correlation Repository Queries (exact imported production Cypher constants)
    _add(
        "corr_list_correlatable_domain_first",
        "correlation",
        CYPHER_LIST_CORRELATABLE_ALERT_IDS,
        {
            "routing_domain_id": primary_domain,
            "sensor_id": None,
            "only_uncorrelated": False,
            "after_event_id": None,
            "after_ts": None,
            "after_ts_is_null": False,
            "fetch_limit": 101,
        },
    )
    _add(
        "corr_list_correlatable_domain_cursor",
        "correlation",
        CYPHER_LIST_CORRELATABLE_ALERT_IDS,
        {
            "routing_domain_id": primary_domain,
            "sensor_id": None,
            "only_uncorrelated": False,
            "after_event_id": bundle.cursor_mid_event_id,
            "after_ts": bundle.cursor_mid_ts_ns,
            "after_ts_is_null": False,
            "fetch_limit": 101,
        },
    )
    _add(
        "corr_path_a_by_cid",
        "correlation",
        CYPHER_RETRIEVE_CANDIDATES_BY_CID,
        {
            "community_id": bundle.sample_correlated_cid,
            "routing_domain_id": primary_domain,
            "allowed_sensors": None,
            "fetch_limit": 101,
        },
    )
    _add(
        "corr_path_b_by_endpoints",
        "correlation",
        CYPHER_RETRIEVE_CANDIDATES_BY_ENDPOINTS,
        {
            "src_scoped_id": bundle.sample_correlated_src_scoped_id,
            "dst_scoped_id": bundle.sample_correlated_dst_scoped_id,
            "routing_domain_id": primary_domain,
            "allowed_sensors": None,
            "fetch_limit": 101,
        },
    )
    _add(
        "corr_count_correlations_domain",
        "correlation",
        CYPHER_COUNT_ALERT_FLOW_CORRELATIONS,
        {
            "event_id": None,
            "observation_id": None,
            "routing_domain_id": primary_domain,
            "verification_status": None,
            "include_unverified": False,
        },
    )
    _add(
        "corr_list_correlations_domain_page",
        "correlation",
        CYPHER_LIST_ALERT_FLOW_CORRELATIONS,
        {
            "event_id": None,
            "observation_id": None,
            "routing_domain_id": primary_domain,
            "verification_status": None,
            "include_unverified": False,
            "offset": 0,
            "limit": 50,
        },
    )

    return queries


def profile_single_query(
    driver,
    cypher: str,
    params: Dict[str, Any],
) -> Dict[str, Any]:
    """Run EXPLAIN and PROFILE on a single Cypher query and return structured metrics."""
    with driver.session() as session:
        explain_res = session.run(f"CYPHER replan=force EXPLAIN {cypher}", **params)
        explain_summary = explain_res.consume()
        explain_info = summarize_plan_tree(explain_summary.plan)

        t0 = time.perf_counter()
        profile_res = session.run(f"CYPHER replan=force PROFILE {cypher}", **params)
        rows = list(profile_res)
        profile_summary = profile_res.consume()
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        profile_info = summarize_plan_tree(profile_summary.profile)

    first_row_total = None
    if len(rows) == 1 and "total" in rows[0].keys():
        first_row_total = int(rows[0]["total"])

    return {
        "rows_returned": len(rows),
        "count_total": first_row_total,
        "elapsed_ms": round(elapsed_ms, 2),
        "db_hits": profile_info["total_db_hits"],
        "explain_access_operators": explain_info["access_operators"],
        "profile_access_operators": profile_info["access_operators"],
        "profile_operators": profile_info["operators"],
    }


def verify_null_timestamp_visibility(
    driver,
    bundle: SyntheticDatasetBundle,
) -> Dict[str, Any]:
    """Verify NULL-timestamp AlertEvents and FlowObservations remain 100% visible (NULLS LAST)."""
    read_repo = Neo4jReadRepository(driver)
    primary_domain = bundle.domains[0]

    # AlertEvents: domain-only query must include all per_domain_alert_count (including NULLs last)
    ae_first_page, ae_total = read_repo.list_alert_events_for_triage(
        routing_domain_id=primary_domain,
        limit=50,
        offset=0,
    )
    ae_tail_offset = max(0, bundle.per_domain_alert_count - bundle.per_domain_null_alert_count - 5)
    ae_tail_page, _ = read_repo.list_alert_events_for_triage(
        routing_domain_id=primary_domain,
        limit=50,
        offset=ae_tail_offset,
    )
    ae_tail_nulls = sum(1 for item in ae_tail_page if item["timestamp_epoch_decimal"] is None)
    # Ensure non-nulls precede nulls in tail page
    ae_seen_null = False
    ae_nulls_last_ok = True
    for item in ae_tail_page:
        if item["timestamp_epoch_decimal"] is None:
            ae_seen_null = True
        elif ae_seen_null:
            ae_nulls_last_ok = False

    # FlowObservations: domain-only query must include all per_domain_flow_count (including NULLs last)
    fo_first_page, fo_total = read_repo.list_flow_observations(
        routing_domain_id=primary_domain,
        limit=50,
        offset=0,
        triage_compact=True,
    )
    fo_tail_offset = max(0, bundle.per_domain_flow_count - bundle.per_domain_null_flow_count - 5)
    fo_tail_page, _ = read_repo.list_flow_observations(
        routing_domain_id=primary_domain,
        limit=50,
        offset=fo_tail_offset,
        triage_compact=True,
    )
    fo_tail_nulls = sum(1 for item in fo_tail_page if item["start_epoch_decimal"] is None)
    fo_seen_null = False
    fo_nulls_last_ok = True
    for item in fo_tail_page:
        if item["start_epoch_decimal"] is None:
            fo_seen_null = True
        elif fo_seen_null:
            fo_nulls_last_ok = False

    return {
        "alert_total": ae_total,
        "alert_expected_total": bundle.per_domain_alert_count,
        "alert_tail_null_count": ae_tail_nulls,
        "alert_expected_null_count": bundle.per_domain_null_alert_count,
        "alert_nulls_last_ok": ae_nulls_last_ok,
        "alert_first_page_len": len(ae_first_page),
        "flow_total": fo_total,
        "flow_expected_total": bundle.per_domain_flow_count,
        "flow_tail_null_count": fo_tail_nulls,
        "flow_expected_null_count": bundle.per_domain_null_flow_count,
        "flow_nulls_last_ok": fo_nulls_last_ok,
        "flow_first_page_len": len(fo_first_page),
    }


def benchmark_write_overhead(
    driver,
    *,
    variant_name: str,
    execution_id: Optional[str] = None,
    records_per_domain: int = 200,
    batch_size: int = 300,
    database: str = "neo4j",
    expected_db_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Measure deterministic write latency for fresh AlertEvent + FlowObservation batches."""
    if execution_id is not None:
        exec_id = validate_profiler_execution_id(execution_id)
        bench_domains = tuple(f"{exec_id}-wb-{d}" for d in ("corp", "branch", "dmz"))
    else:
        exec_id = None
        bench_domains = tuple(f"perf5d2-wb-{d}" for d in ("corp", "branch", "dmz"))

    bench_bundle = build_synthetic_dataset(
        alerts_per_domain=records_per_domain,
        flows_per_domain=records_per_domain,
        domains=bench_domains,
        tag=f"wb-{variant_name}",
        execution_id=exec_id,
    )
    try:
        stats = ingest_synthetic_dataset(
            driver,
            bench_bundle,
            batch_size=batch_size,
            database=database,
            expected_db_id=expected_db_id,
            require_empty_db=False,
        )
        return {
            "variant": variant_name,
            "alerts_written": stats["alerts_created"],
            "flows_written": stats["flows_created"],
            "alert_write_ms": stats["alert_write_ms"],
            "flow_write_ms": stats["flow_write_ms"],
            "total_write_ms": stats["total_write_ms"],
        }
    finally:
        cleanup_synthetic_dataset(
            driver,
            bench_bundle,
            database=database,
            expected_db_id=expected_db_id,
        )


def format_comparison_table(report: Dict[str, Any]) -> str:
    """Format a compact human-readable table comparing baseline vs candidate variants."""
    variants = list(report["variants"].keys())
    header = (
        f"{'Query':<40} | "
        + " | ".join(f"{v + ' (dbHits / ops)':<36}" for v in variants)
    )
    sep = "-" * len(header)
    lines = [header, sep]

    query_names = [q["name"] for q in report["variants"][variants[0]]["queries"]]
    for q_name in query_names:
        cols: List[str] = []
        base_hits = None
        for v in variants:
            q_entry = next(q for q in report["variants"][v]["queries"] if q["name"] == q_name)
            hits = q_entry["db_hits"]
            ops = ",".join(
                a["operator"].replace("Node", "").replace("ByLabel", "Label")
                for a in q_entry["profile_access_operators"][:2]
            )
            if base_hits is None:
                base_hits = hits
                cell = f"{hits:>7} ({ops})"
            else:
                delta_pct = ((hits - base_hits) / base_hits * 100.0) if base_hits > 0 else 0.0
                cell = f"{hits:>7} ({delta_pct:+5.1f}% {ops})"
            cols.append(f"{cell:<36}")
        lines.append(f"{q_name:<40} | " + " | ".join(cols))

    lines.append(sep)
    lines.append("Write Overhead Summary:")
    for v in variants:
        w = report["variants"][v]["write_overhead"]
        lines.append(
            f"  {v:<24}: alerts={w['alerts_written']} ({w['alert_write_ms']}ms), "
            f"flows={w['flows_written']} ({w['flow_write_ms']}ms), total={w['total_write_ms']}ms"
        )
    return "\n".join(lines)


def format_operator_details(report: Dict[str, Any], variant_name: str) -> str:
    """Format short per-query access operator details (index names + predicates) for logs."""
    lines = [f"Operator details ({variant_name}):"]
    for q in report["variants"][variant_name]["queries"]:
        ops_str = "; ".join(
            f"{a['operator']}({a['details']})" for a in q["profile_access_operators"]
        )
        lines.append(
            f"  {q['name']:<40} hits={q['db_hits']:>6} rows={q['rows_returned']:>4} | {ops_str}"
        )
    return "\n".join(lines)


def run_performance_profile(
    driver,
    *,
    alerts_per_domain: int = 1000,
    flows_per_domain: int = 1000,
    write_bench_per_domain: int = 200,
    variants: Optional[Sequence[str]] = None,
    restore_baseline_indexes: bool = False,
    execution_id: Optional[str] = None,
    database: str = "neo4j",
    mode: str = "disposable-uri",
    docker_meta: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Execute the full isolated profiling suite across requested schema variants."""
    if alerts_per_domain < 100 or flows_per_domain < 100:
        raise ValueError("alerts_per_domain and flows_per_domain must each be >= 100")

    selected_variants = list(
        variants or ("baseline", "accepted_phase5d2", "candidate_composite_ip")
    )
    for v in selected_variants:
        if v not in SCHEMA_VARIANTS:
            raise ValueError(f"Unknown schema variant: {v!r}")

    exec_id = (
        validate_profiler_execution_id(execution_id)
        if execution_id is not None
        else generate_profiler_execution_id()
    )

    # Fail-closed provenance & empty-DB check BEFORE any DDL or write!
    provenance = verify_database_provenance(driver, database=database)
    target_db = provenance["target_database"] or "neo4j"
    expected_db_id = provenance["db_id"]
    assert_database_has_no_non_synthetic_nodes(
        driver,
        allowed_execution_id=None,
        database=target_db,
    )

    ensure_schema(driver)
    bundle = build_synthetic_dataset(
        alerts_per_domain=alerts_per_domain,
        flows_per_domain=flows_per_domain,
        execution_id=exec_id,
        tag="main",
    )
    query_suite = build_profile_query_suite(bundle)

    with driver.session(database=target_db) as session:
        comp_rec = session.run(
            "CALL dbms.components() YIELD name, versions, edition RETURN name, versions, edition"
        ).single()
        neo4j_info = (
            {
                "name": comp_rec["name"],
                "versions": list(comp_rec["versions"]),
                "edition": comp_rec["edition"],
            }
            if comp_rec
            else {}
        )

    report: Dict[str, Any] = {
        "execution_id": exec_id,
        "mode": mode,
        "database_identity": provenance,
        "docker": docker_meta,
        "neo4j": neo4j_info,
        "dataset": {
            "execution_id": exec_id,
            "domains": list(bundle.domains),
            "ruleset_namespace": bundle.ruleset_namespace,
            "total_alerts": len(bundle.alerts),
            "total_flows": len(bundle.flows),
            "alerts_per_domain": bundle.per_domain_alert_count,
            "flows_per_domain": bundle.per_domain_flow_count,
            "null_alerts_per_domain": bundle.per_domain_null_alert_count,
            "null_flows_per_domain": bundle.per_domain_null_flow_count,
            "correlations_persisted": len(bundle.correlation_pairs),
        },
        "variants": {},
        "cleanup_residuals": None,
    }

    try:
        # Start cleanly at baseline indexes before initial ingestion (DB still empty)
        drop_all_candidate_indexes(
            driver,
            allowed_execution_id=None,
            database=target_db,
            expected_db_id=expected_db_id,
        )
        ingest_stats = ingest_synthetic_dataset(
            driver,
            bundle,
            batch_size=500,
            database=target_db,
            expected_db_id=expected_db_id,
            require_empty_db=True,
        )
        report["dataset"]["initial_ingest"] = ingest_stats
        resample_online_range_indexes(driver)

        for variant_name in selected_variants:
            candidate_names = SCHEMA_VARIANTS[variant_name]
            apply_candidate_indexes(
                driver,
                candidate_names,
                allowed_execution_id=exec_id,
                database=target_db,
                expected_db_id=expected_db_id,
            )

            indexes_meta = list_database_indexes(driver)
            null_check = verify_null_timestamp_visibility(driver, bundle)

            query_results: List[Dict[str, Any]] = []
            for q in query_suite:
                res = profile_single_query(driver, q["cypher"], q["params"])
                query_results.append(
                    {
                        "name": q["name"],
                        "category": q["category"],
                        **res,
                    }
                )

            write_bench = benchmark_write_overhead(
                driver,
                variant_name=variant_name,
                execution_id=exec_id,
                records_per_domain=write_bench_per_domain,
                batch_size=300,
                database=target_db,
                expected_db_id=expected_db_id,
            )

            report["variants"][variant_name] = {
                "candidate_indexes": list(candidate_names),
                "index_count": len(indexes_meta),
                "indexes": [
                    {
                        "name": idx.get("name"),
                        "type": idx.get("type"),
                        "labels": idx.get("labelsOrTypes"),
                        "properties": idx.get("properties"),
                        "state": idx.get("state"),
                    }
                    for idx in indexes_meta
                ],
                "null_timestamp_visibility": null_check,
                "queries": query_results,
                "write_overhead": write_bench,
            }
    finally:
        cleanup_residuals = cleanup_synthetic_dataset(
            driver,
            bundle,
            database=target_db,
            expected_db_id=expected_db_id,
        )
        report["cleanup_residuals"] = cleanup_residuals
        if restore_baseline_indexes:
            drop_all_candidate_indexes(
                driver,
                allowed_execution_id=exec_id,
                database=target_db,
                expected_db_id=expected_db_id,
            )
        else:
            # Drop any non-schema experimental indexes and restore canonical ensure_schema()
            drop_all_candidate_indexes(
                driver,
                exclude=PHASE_5D2_PERFORMANCE_INDEXES,
                allowed_execution_id=exec_id,
                database=target_db,
                expected_db_id=expected_db_id,
            )
            ensure_schema(driver)
            with driver.session(database=target_db) as session:
                session.run("CALL db.awaitIndexes(60)").consume()

    return report


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Run isolated Neo4j EXPLAIN/PROFILE query performance validation."
    )
    parser.add_argument(
        "--mode",
        choices=["docker", "disposable-uri"],
        default="disposable-uri",
        help="Execution target mode: explicit empty disposable loopback URI (default) or isolated Docker container.",
    )
    parser.add_argument(
        "--alerts-per-domain",
        type=int,
        default=1000,
        help="Synthetic AlertEvent count per routing domain (default: 1000 -> 3000 total).",
    )
    parser.add_argument(
        "--flows-per-domain",
        type=int,
        default=1000,
        help="Synthetic FlowObservation count per routing domain (default: 1000 -> 3000 total).",
    )
    parser.add_argument(
        "--write-bench-per-domain",
        type=int,
        default=200,
        help="Write overhead benchmark records per domain (default: 200 -> 600 alerts + 600 flows).",
    )
    parser.add_argument(
        "--variants",
        nargs="+",
        choices=list(SCHEMA_VARIANTS.keys()),
        default=["baseline", "accepted_phase5d2", "candidate_composite_ip"],
        help="Schema variants to compare.",
    )
    parser.add_argument(
        "--json-out",
        type=str,
        default=None,
        help="Optional path to write full structured JSON report.",
    )
    parser.add_argument(
        "--docker-image",
        type=str,
        default="neo4j:5.26.29-community",
        help="Docker image for --mode docker (default: neo4j:5.26.29-community).",
    )
    parser.add_argument(
        "--docker-memory",
        type=str,
        default="2g",
        help="Docker container memory limit for --mode docker (default: 2g).",
    )
    parser.add_argument(
        "--docker-cpus",
        type=str,
        default="2",
        help="Docker container CPU limit for --mode docker (default: 2).",
    )
    parser.add_argument(
        "--docker-port",
        type=int,
        default=None,
        help="Optional loopback Bolt port for --mode docker (default: auto-selected free port).",
    )
    parser.add_argument(
        "--docker-startup-timeout",
        type=int,
        default=90,
        help="Bolt readiness timeout in seconds for --mode docker (default: 90).",
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    execution_id = generate_profiler_execution_id()

    if args.mode == "docker":
        from scripts.benchmark_neo4j_v2 import ManagedDockerNeo4j

        with ManagedDockerNeo4j(
            execution_id=execution_id,
            image=args.docker_image,
            memory=args.docker_memory,
            cpus=args.docker_cpus,
            port=args.docker_port,
            startup_timeout_sec=args.docker_startup_timeout,
        ) as container:
            driver = GraphDatabase.driver(
                container.uri,
                auth=(container.username, container.password),
                **get_neo4j_driver_kwargs(profile="cli"),
            )
            try:
                driver.verify_connectivity()
                verify_database_provenance(driver)
                assert_database_has_no_non_synthetic_nodes(driver, allowed_execution_id=None)
                report = run_performance_profile(
                    driver,
                    alerts_per_domain=args.alerts_per_domain,
                    flows_per_domain=args.flows_per_domain,
                    write_bench_per_domain=args.write_bench_per_domain,
                    variants=args.variants,
                    restore_baseline_indexes=False,
                    execution_id=execution_id,
                    mode="docker",
                    docker_meta={
                        "image": container.image,
                        "container_name": container.container_name,
                        "volume_name": container.volume_name,
                        "memory": container.memory,
                        "cpus": container.cpus,
                        "uri": container.uri,
                    },
                )
            finally:
                driver.close()
    else:
        env = require_disposable_neo4j_env()
        uri = validate_disposable_neo4j_uri(env["uri"])

        driver = GraphDatabase.driver(
            uri,
            auth=(env["username"], env["password"]),
            **get_neo4j_driver_kwargs(profile="cli"),
        )
        try:
            driver.verify_connectivity()
            verify_database_provenance(driver)
            assert_database_has_no_non_synthetic_nodes(driver, allowed_execution_id=None)
            report = run_performance_profile(
                driver,
                alerts_per_domain=args.alerts_per_domain,
                flows_per_domain=args.flows_per_domain,
                write_bench_per_domain=args.write_bench_per_domain,
                variants=args.variants,
                restore_baseline_indexes=False,
                execution_id=execution_id,
                mode="disposable-uri",
                docker_meta=None,
            )
        finally:
            driver.close()

    print(format_comparison_table(report))
    print("\n=== JSON_REPORT_BEGIN ===")
    print(json.dumps(report, indent=2, sort_keys=True))
    print("=== JSON_REPORT_END ===")

    if args.json_out:
        Path(args.json_out).write_text(
            json.dumps(report, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
