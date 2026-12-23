"""
Live Disposable Neo4j 5.26 Integration Tests for Phase 7A Investigation Core (`C-01`, `C-06`).

Strictly opt-in via RUN_NEO4J_INTEGRATION=1 with explicit NEO4J_TEST_* credentials.
Runs ONLY against a disposable Neo4j instance — never touches recovered V1 or persistent V2 DBs.

Verifies:
1. Live `EXPLAIN` check on EVERY query in `NAMED_APPROVED_QUERIES` (`query_type == "r"`).
2. Tool 2 parity vs `Neo4jCorrelationRepository.correlate_alert_event(..., dry_run=True)` across
   all four explicitly asserted outcomes: `STRONG`, `AMBIGUOUS`, `REJECTED`, `INSUFFICIENT`,
   including `path_a_count == 1` proving foreign-domain shared Community ID flows are ignored (`N-07`).
3. Overlapping RFC 1918 IP `10.0.0.5` AND shared `community_id` across two domains (`inv7a-corp`,
   `inv7a-branch`): zero cross-domain leakage, identical `NOT_FOUND` for unknown vs foreign IDs/IPs.
4. Self-loop deduplication (`BOTH`), legacy NULL `verification_status` -> `UNKNOWN_LEGACY`,
   `unverified_incomplete`, missing `start_epoch_ns` vs non-ns `start_epoch_decimal`,
   high-degree host (`60` flows) verifying `limit + 1` truncation & bounded runtime (`N-05`).
5. All four seeded corruption cases (`R-02`, `C-06`) tested across ALL 4 tools (Tools 1, 2, 3, 4)
   with explicit `OK` pre-check and `OK` post-cleanup check on every case (edge, flow, endpoint,
   NULL edge, NULL flow, NULL endpoint).
6. Two-run reproducibility (`stable_content_sha256` identical across runs per `N-03`).
7. Full content-level canonical digest zero-mutation proof covering all 4 tools + workflow + CLI `main()`.
"""

from __future__ import annotations

from decimal import Decimal
import hashlib
import json
import os
import time
from typing import Optional

import pytest
from neo4j import GraphDatabase
from neo4j.exceptions import AuthError, ServiceUnavailable

import scripts.run_deterministic_dossier as dossier_cli
from src.correlation import CorrelationPolicy, CorrelationStatus, alert_to_snapshot
from src.graph.correlation_repository import (
    VERIFICATION_STATUS_UNVERIFIED_INCOMPLETE,
    Neo4jCorrelationRepository,
    compute_correlation_evidence_digest,
)
from src.graph.repository import Neo4jRepository
from src.graph.schema import ensure_schema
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
from src.investigation.errors import InvestigationErrorCode
from src.investigation.ledger import InvestigationLedger
from src.investigation.models import (
    FlowDirection,
    InvestigationCaveat,
    PolicyComparisonStatus,
    VerificationStatusLabel,
)
from src.investigation.neo4j_adapter import (
    NAMED_APPROVED_QUERIES,
    Neo4jInvestigationReadAdapter,
)
from src.investigation.session import create_validated_session
from src.investigation.tools import InvestigationToolset
from src.investigation.workflow import run_deterministic_investigation

pytestmark = pytest.mark.integration

_DOM_CORP = "inv7a-corp"
_DOM_BRANCH = "inv7a-branch"
_TEST_SID = 990001


@pytest.fixture(scope="module")
def live_driver():
    if os.environ.get("RUN_NEO4J_INTEGRATION") != "1":
        pytest.skip("Live Neo4j integration tests disabled (set RUN_NEO4J_INTEGRATION=1)")

    uri = os.environ.get("NEO4J_TEST_URI")
    user = os.environ.get("NEO4J_TEST_USERNAME")
    password = os.environ.get("NEO4J_TEST_PASSWORD")
    if not uri or not user or not password:
        pytest.skip("NEO4J_TEST_* environment variables are incomplete")

    driver = None
    try:
        driver = GraphDatabase.driver(uri, auth=(user, password))
        driver.verify_connectivity()
    except (ServiceUnavailable, AuthError, Exception) as exc:
        if driver is not None:
            driver.close()
        pytest.fail(f"Failed to connect to disposable test Neo4j at {uri}: {exc}")

    ensure_schema(driver)
    yield driver
    driver.close()


def _make_flow(
    *,
    tag: str,
    domain: str,
    src_ip: str = "10.0.0.5",
    dst_ip: str = "10.0.0.20",
    protocol: str = "TCP",
    src_port: Optional[int] = 52000,
    dst_port: Optional[int] = 443,
    sensor_id: str = "zeek-inv7a",
    start_epoch: Optional[Decimal] = Decimal("1795400100.000000"),
    end_epoch: Optional[Decimal] = Decimal("1795400120.000000"),
    duration: Optional[Decimal] = Decimal("20.000000"),
    community_id: Optional[str] = None,
    use_default_cid: bool = True,
) -> ZeekConnectionObservation:
    norm_dom = domain.strip().lower()
    src_scoped = scoped_ip_id(norm_dom, src_ip)
    dst_scoped = scoped_ip_id(norm_dom, dst_ip)
    fk = compute_v2_flow_key(src_scoped, dst_scoped, protocol, src_port, dst_port)
    # C-01: Always supply non-empty start_ts string even when start_epoch is None.
    start_ts = "1795400100.000000" if start_epoch is None else str(start_epoch)
    zeek_uid = f"Cinv7a_{tag}"
    obs_id = compute_observation_id(
        source_type="zeek",
        sensor_id=sensor_id,
        source_record_id=zeek_uid,
        timestamp=start_ts,
        flow_key=fk,
        source_provenance="test_investigation_neo4j_integration",
    )
    cid = (
        compute_community_id(src_ip, dst_ip, protocol, src_port, dst_port, seed=0)
        if (community_id is None and use_default_cid)
        else community_id
    )
    return ZeekConnectionObservation(
        observation_id=obs_id,
        flow_key=fk,
        zeek_uid=zeek_uid,
        routing_domain_id=norm_dom,
        src_scoped_id=src_scoped,
        dst_scoped_id=dst_scoped,
        src_ip=src_ip,
        dst_ip=dst_ip,
        protocol=protocol,
        start_ts=start_ts,
        src_port=src_port,
        dst_port=dst_port,
        community_id=cid,
        start_epoch=start_epoch,
        duration=duration,
        end_epoch=end_epoch,
        end_ts=None if end_epoch is None else str(end_epoch),
        sensor_id=sensor_id.strip().lower(),
        source_type="zeek",
        source_provenance="test_investigation_neo4j_integration",
    )


def _make_alert(
    *,
    tag: str,
    domain: str,
    src_ip: str = "10.0.0.5",
    dst_ip: str = "10.0.0.20",
    protocol: str = "TCP",
    src_port: Optional[int] = 52000,
    dst_port: Optional[int] = 443,
    sensor_id: str = "suri-inv7a",
    ts_epoch: Optional[Decimal] = Decimal("1795400110.000000"),
    sid: int = _TEST_SID,
    community_id: Optional[str] = None,
    use_default_cid: bool = True,
) -> SuricataAlertObservation:
    norm_dom = domain.strip().lower()
    src_scoped = scoped_ip_id(norm_dom, src_ip)
    dst_scoped = scoped_ip_id(norm_dom, dst_ip)
    fk = compute_v2_flow_key(src_scoped, dst_scoped, protocol, src_port, dst_port)
    cid = (
        compute_community_id(src_ip, dst_ip, protocol, src_port, dst_port, seed=0)
        if (community_id is None and use_default_cid)
        else community_id
    )
    def_id = alert_definition_id("suricata", "inv7a-ns", 1, sid)
    # C-01: Always supply non-empty timestamp_source even when ts_epoch is None.
    ts_source = "2026-11-22T00:01:50.000000+0000"
    ev_id = compute_alert_event_id(
        source_type="suricata",
        sensor_id=sensor_id,
        source_record_id=f"eve-inv7a-{tag}",
        timestamp=ts_source,
        def_id=def_id,
        flow_reference=fk,
    )
    return SuricataAlertObservation(
        event_id=ev_id,
        alert_definition_id=def_id,
        source_record_id=f"eve-inv7a-{tag}",
        log_source_id="test_eve",
        sensor_id=sensor_id,
        ruleset_namespace="inv7a-ns",
        routing_domain_id=norm_dom,
        flow_key=fk,
        src_scoped_id=src_scoped,
        dst_scoped_id=dst_scoped,
        src_ip=src_ip,
        dst_ip=dst_ip,
        timestamp_source=ts_source,
        timestamp_epoch_decimal=ts_epoch,
        protocol=protocol,
        src_port=src_port,
        dst_port=dst_port,
        community_id=cid,
        gid=1,
        sid=sid,
        rev=1,
        signature=f"ET INV7A TEST {tag}",
        category="Test",
        severity=1,
        action="allowed",
        source_type="suricata",
        source_provenance="test_investigation_neo4j_integration",
    )


def _compute_full_db_canonical_digest(driver) -> str:
    """Content-level canonical digest of ALL nodes, relationships, constraints, and indexes."""
    with driver.session() as s:
        nodes = [
            {"labels": sorted(r["labels"]), "props": r["props"]}
            for r in s.run("MATCH (n) RETURN labels(n) AS labels, properties(n) AS props")
        ]
        nodes.sort(key=lambda x: json.dumps(x, sort_keys=True, default=str))

        rels = [
            {
                "type": r["rel_type"],
                "start_labels": sorted(r["s_labels"]),
                "start_props": r["s_props"],
                "end_labels": sorted(r["e_labels"]),
                "end_props": r["e_props"],
                "props": r["r_props"],
            }
            for r in s.run(
                """
                MATCH (a)-[r]->(b)
                RETURN type(r) AS rel_type,
                       labels(a) AS s_labels, properties(a) AS s_props,
                       labels(b) AS e_labels, properties(b) AS e_props,
                       properties(r) AS r_props
                """
            )
        ]
        rels.sort(key=lambda x: json.dumps(x, sort_keys=True, default=str))

        constraints = sorted(
            [dict(r) for r in s.run("SHOW CONSTRAINTS YIELD name, type, labelsOrTypes, properties")],
            key=lambda x: json.dumps(x, sort_keys=True, default=str),
        )
        indexes = sorted(
            [dict(r) for r in s.run("SHOW INDEXES YIELD name, type, labelsOrTypes, properties, state")],
            key=lambda x: json.dumps(x, sort_keys=True, default=str),
        )

    payload = {
        "nodes": nodes,
        "relationships": rels,
        "constraints": constraints,
        "indexes": indexes,
    }
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _cleanup_test_domains(driver) -> None:
    with driver.session() as s:
        s.run(
            """
            MATCH (n)
            WHERE n.routing_domain_id IN $domains
               OR (n:RoutingDomain AND n.domain_id IN $domains)
               OR (n:AlertDefinition AND n.ruleset_namespace = 'inv7a-ns')
               OR (n:AlertEvent AND n.source_provenance = 'test_investigation_neo4j_integration')
               OR (n:FlowObservation AND n.source_provenance = 'test_investigation_neo4j_integration')
               OR (n:IPAddress AND (n.scoped_id STARTS WITH 'inv7a-' OR n.address = '10.77.77.77'))
            DETACH DELETE n
            """,
            domains=[_DOM_CORP, _DOM_BRANCH],
        )


@pytest.fixture(scope="module")
def seeded_graph(live_driver):
    _cleanup_test_domains(live_driver)
    write_repo = Neo4jRepository(live_driver)
    corr_repo = Neo4jCorrelationRepository(live_driver)

    # 1. STRONG corp alert + flow (shared RFC 1918 IP 10.0.0.5 and shared Community ID with branch!)
    corp_flow_strong = _make_flow(tag="corp-strong", domain=_DOM_CORP, src_ip="10.0.0.5", dst_ip="10.0.0.20")
    corp_alert_strong = _make_alert(tag="corp-strong", domain=_DOM_CORP, src_ip="10.0.0.5", dst_ip="10.0.0.20")

    # Identical tuple & Community ID in BRANCH domain (N-07: legitimate cross-domain shared CID!)
    branch_flow_shared_cid = _make_flow(tag="branch-cid", domain=_DOM_BRANCH, src_ip="10.0.0.5", dst_ip="10.0.0.20")
    branch_alert_only = _make_alert(tag="branch-only", domain=_DOM_BRANCH, src_ip="10.0.0.5", dst_ip="10.99.0.1")
    branch_flow_only_ip = _make_flow(tag="branch-only-ip", domain=_DOM_BRANCH, src_ip="10.99.0.1", dst_ip="10.99.0.2")

    # 2. AMBIGUOUS corp alert (two overlapping identical flows)
    corp_flow_amb1 = _make_flow(tag="corp-amb1", domain=_DOM_CORP, src_ip="10.0.0.5", dst_ip="10.0.0.30", src_port=53001)
    corp_flow_amb2 = _make_flow(tag="corp-amb2", domain=_DOM_CORP, src_ip="10.0.0.5", dst_ip="10.0.0.30", src_port=53001)
    corp_alert_amb = _make_alert(tag="corp-amb", domain=_DOM_CORP, src_ip="10.0.0.5", dst_ip="10.0.0.30", src_port=53001)

    # 3. REJECTED corp alert (flow outside time window)
    corp_flow_rej = _make_flow(
        tag="corp-rej",
        domain=_DOM_CORP,
        src_ip="10.0.0.5",
        dst_ip="10.0.0.31",
        src_port=53002,
        start_epoch=Decimal("1795400900.000000"),
        end_epoch=Decimal("1795400920.000000"),
    )
    corp_alert_rej = _make_alert(
        tag="corp-rej",
        domain=_DOM_CORP,
        src_ip="10.0.0.5",
        dst_ip="10.0.0.31",
        src_port=53002,
        ts_epoch=Decimal("1795400110.000000"),
    )

    # 4. INSUFFICIENT corp alert (no timestamp on alert)
    corp_alert_insuff = _make_alert(
        tag="corp-insuff",
        domain=_DOM_CORP,
        src_ip="10.0.0.5",
        dst_ip="10.0.0.32",
        src_port=53003,
        ts_epoch=None,
    )

    # 5. Self-loop flow + missing-ts flow + non-ns sub-nanosecond flow on 10.0.0.5
    corp_flow_self_loop = _make_flow(
        tag="corp-selfloop",
        domain=_DOM_CORP,
        src_ip="10.0.0.5",
        dst_ip="10.0.0.5",
        src_port=54000,
        dst_port=54000,
        start_epoch=Decimal("1795400105.000000"),
        end_epoch=Decimal("1795400115.000000"),
        duration=Decimal("10.000000"),
    )
    corp_flow_missing_ts = _make_flow(
        tag="corp-missing-ts",
        domain=_DOM_CORP,
        src_ip="10.0.0.5",
        dst_ip="10.0.0.40",
        start_epoch=None,
        end_epoch=None,
        duration=None,
    )
    corp_flow_non_ns_ts = _make_flow(
        tag="corp-non-ns-ts",
        domain=_DOM_CORP,
        src_ip="10.0.0.5",
        dst_ip="10.0.0.41",
        start_epoch=Decimal("1795400100.0000000005"),
        end_epoch=Decimal("1795400120.0000000005"),
    )

    # 6. Legacy NULL verification_status alert & unverified_incomplete alert
    corp_flow_legacy = _make_flow(tag="corp-legacy", domain=_DOM_CORP, src_ip="10.0.0.6", dst_ip="10.0.0.26", src_port=55001)
    corp_alert_legacy = _make_alert(tag="corp-legacy", domain=_DOM_CORP, src_ip="10.0.0.6", dst_ip="10.0.0.26", src_port=55001)

    corp_flow_unver = _make_flow(tag="corp-unver", domain=_DOM_CORP, src_ip="10.0.0.7", dst_ip="10.0.0.27", src_port=55002)
    corp_alert_unver = _make_alert(tag="corp-unver", domain=_DOM_CORP, src_ip="10.0.0.7", dst_ip="10.0.0.27", src_port=55002)

    # 7. High-degree host (60 flows on 10.0.0.80) for limit+1 truncation and N-05 timing check
    high_degree_flows = [
        _make_flow(
            tag=f"corp-hd-{i:03d}",
            domain=_DOM_CORP,
            src_ip="10.0.0.80",
            dst_ip=f"10.0.1.{i + 1}",
            src_port=40000 + i,
            dst_port=443,
            start_epoch=Decimal(f"{1795400100 + i}.000000"),
            end_epoch=Decimal(f"{1795400110 + i}.000000"),
            duration=Decimal("10.000000"),
        )
        for i in range(60)
    ]

    write_repo.write_zeek_observations(
        [
            corp_flow_strong,
            branch_flow_shared_cid,
            branch_flow_only_ip,
            corp_flow_amb1,
            corp_flow_amb2,
            corp_flow_rej,
            corp_flow_self_loop,
            corp_flow_missing_ts,
            corp_flow_non_ns_ts,
            corp_flow_legacy,
            corp_flow_unver,
            *high_degree_flows,
        ]
    )
    write_repo.write_suricata_alert_events(
        [
            corp_alert_strong,
            branch_alert_only,
            corp_alert_amb,
            corp_alert_rej,
            corp_alert_insuff,
            corp_alert_legacy,
            corp_alert_unver,
        ]
    )

    corr_repo.correlate_alert_batch(
        [corp_alert_strong.event_id, corp_alert_legacy.event_id, corp_alert_unver.event_id],
        dry_run=False,
    )
    with live_driver.session() as s:
        s.run(
            """
            MATCH (ae:AlertEvent {event_id: $eid})-[r:CORRELATED_WITH]->(:FlowObservation)
            REMOVE r.verification_status
            """,
            eid=corp_alert_legacy.event_id,
        )
        s.run(
            """
            MATCH (ae:AlertEvent {event_id: $eid})-[r:CORRELATED_WITH]->(:FlowObservation)
            SET r.verification_status = $st
            """,
            eid=corp_alert_unver.event_id,
            st=VERIFICATION_STATUS_UNVERIFIED_INCOMPLETE,
        )

    yield {
        "corp_alert_strong": corp_alert_strong,
        "corp_flow_strong": corp_flow_strong,
        "branch_alert_only": branch_alert_only,
        "branch_flow_shared_cid": branch_flow_shared_cid,
        "corp_alert_amb": corp_alert_amb,
        "corp_alert_rej": corp_alert_rej,
        "corp_alert_insuff": corp_alert_insuff,
        "corp_flow_self_loop": corp_flow_self_loop,
        "corp_alert_legacy": corp_alert_legacy,
        "corp_alert_unver": corp_alert_unver,
    }
    _cleanup_test_domains(live_driver)


def test_explain_every_approved_registry_query_is_read_only(live_driver) -> None:
    """ADR-001 / R-01: Live EXPLAIN of every entry in APPROVED_QUERY_REGISTRY reports query_type == 'r'."""
    sample_params = {
        "routing_domain_id": _DOM_CORP,
        "event_id": "evt-explain",
        "observation_id": "obs-explain",
        "host_ip": "10.0.0.5",
        "community_id": "1:explain",
        "src_scoped_id": f"{_DOM_CORP}#10.0.0.5",
        "dst_scoped_id": f"{_DOM_CORP}#10.0.0.20",
        "allowed_sensors": None,
        "fetch_limit": 26,
        "start_epoch_ns": 0,
        "end_epoch_ns": 1000,
        "null_count_fetch_limit": 1001,
    }
    with live_driver.session() as s:
        for name, query in NAMED_APPROVED_QUERIES.items():
            summary = s.run(f"EXPLAIN {query}", **sample_params).consume()
            assert summary.query_type == "r", (
                f"Registry query {name} EXPLAIN reported query_type={summary.query_type!r}, expected 'r'"
            )


def test_tool2_parity_against_correlation_repository_dry_run(live_driver, seeded_graph) -> None:
    """R-05 / C-01 / C-06 / N-07 / N-09: Tool 2 matches dry-run across all 4 explicitly asserted statuses."""
    adapter = Neo4jInvestigationReadAdapter(live_driver)
    corr_repo = Neo4jCorrelationRepository(live_driver)
    policy = CorrelationPolicy()
    session = create_validated_session(adapter, _DOM_CORP, pinned_correlation_policy=policy)

    expected_outcomes = (
        ("corp_alert_strong", CorrelationStatus.STRONG),
        ("corp_alert_amb", CorrelationStatus.AMBIGUOUS),
        ("corp_alert_rej", CorrelationStatus.REJECTED),
        ("corp_alert_insuff", CorrelationStatus.INSUFFICIENT),
    )

    for key, expected_status in expected_outcomes:
        alert = seeded_graph[key]
        tool2 = adapter.diagnose_alert_correlation(alert.event_id, session)
        assert tool2 is not None
        dry = corr_repo.correlate_alert_event(alert.event_id, policy=policy, dry_run=True)

        assert tool2.live_status == expected_status.value
        assert dry.decision.status == expected_status
        assert tool2.live_selected_observation_id == dry.decision.selected_observation_id
        assert tool2.candidate_completeness == dry.decision.candidate_completeness.value
        assert tool2.pinned_policy_fingerprint == dry.decision.policy_fingerprint

        if expected_status == CorrelationStatus.STRONG:
            # N-07 / C-06: Branch domain has a flow with the EXACT same Community ID; Path A must return 1!
            assert tool2.path_a_count == 1
            assert dry.decision.selected_evidence is not None
            snap = alert_to_snapshot(alert)
            expected_digest = compute_correlation_evidence_digest(
                dry.decision, snap, dry.decision.selected_evidence
            )
            assert tool2.live_evidence_digest == expected_digest
            assert tool2.policy_comparison_status == PolicyComparisonStatus.COMPARABLE_NO_DRIFT
            assert tool2.persisted_vs_live_drift is False
        else:
            assert tool2.live_evidence_digest is None


def test_isolation_overlapping_ips_shared_cid_self_loop_legacy_null_and_zero_mutation(
    live_driver, seeded_graph, monkeypatch, tmp_path
) -> None:
    """End-to-end live verification + CLI run + full content-level canonical digest zero-mutation proof."""
    before_digest = _compute_full_db_canonical_digest(live_driver)

    adapter = Neo4jInvestigationReadAdapter(live_driver)
    session = create_validated_session(adapter, _DOM_CORP)
    ledger = InvestigationLedger(_DOM_CORP)
    tools = InvestigationToolset(adapter, session, ledger)

    # 1. NOT_FOUND equivalence for foreign vs unknown alerts, flows, and IPs
    assert tools.get_alert_centered_graph(seeded_graph["branch_alert_only"].event_id).status == "NOT_FOUND"
    assert tools.get_alert_centered_graph("evt-nonexistent").status == "NOT_FOUND"
    assert tools.get_flow_observation_detail(seeded_graph["branch_flow_shared_cid"].observation_id).status == "NOT_FOUND"
    assert tools.get_flow_observation_detail("obs-nonexistent").status == "NOT_FOUND"
    assert tools.list_host_flows_window("10.99.0.1", 0, 1000).status == "NOT_FOUND"
    assert tools.list_host_flows_window("10.99.0.254", 0, 1000).status == "NOT_FOUND"

    # 2. Legacy NULL verification_status -> UNKNOWN_LEGACY
    env_legacy = tools.get_alert_centered_graph(seeded_graph["corp_alert_legacy"].event_id)
    assert env_legacy.status == "OK"
    assert env_legacy.payload.correlations[0].verification_status == VerificationStatusLabel.UNKNOWN_LEGACY
    assert InvestigationCaveat.UNKNOWN_LEGACY in env_legacy.caveats

    # 3. unverified_incomplete preserved verbatim
    env_unver = tools.get_alert_centered_graph(seeded_graph["corp_alert_unver"].event_id)
    assert env_unver.status == "OK"
    assert env_unver.payload.correlations[0].verification_status == VerificationStatusLabel.UNVERIFIED_INCOMPLETE
    assert InvestigationCaveat.UNVERIFIED_INCOMPLETE in env_unver.caveats

    # 4. Tool 4 on overlapping IP 10.0.0.5: self-loop deduplicated, missing vs non-ns separated
    env_host = tools.list_host_flows_window(
        "10.0.0.5",
        1795400000 * 1_000_000_000,
        1795400200 * 1_000_000_000,
        direction=FlowDirection.BOTH,
        limit=50,
    )
    assert env_host.status == "OK"
    flow_ids = [f.observation_id for f in env_host.payload.flows]
    assert len(flow_ids) == len(set(flow_ids))
    assert seeded_graph["corp_flow_self_loop"].observation_id in flow_ids
    assert seeded_graph["branch_flow_shared_cid"].observation_id not in flow_ids
    assert env_host.payload.missing_start_ts_excluded_count == 1
    assert env_host.payload.non_ns_start_ts_excluded_count == 1
    assert env_host.is_complete is False
    assert InvestigationCaveat.WINDOW_START_TIME_ONLY_LONG_FLOWS_EXCLUDED in env_host.caveats
    assert InvestigationCaveat.NULL_OR_NON_NS_TIMESTAMPS_EXCLUDED in env_host.caveats

    # 5. High-degree host (60 flows on 10.0.0.80): limit+1 truncation & bounded runtime (N-05)
    t0 = time.monotonic()
    env_hd = tools.list_host_flows_window(
        "10.0.0.80",
        1795400000 * 1_000_000_000,
        1795400500 * 1_000_000_000,
        direction=FlowDirection.BOTH,
        limit=50,
    )
    elapsed_hd = time.monotonic() - t0
    assert env_hd.status == "OK"
    assert env_hd.payload.has_more is True
    assert len(env_hd.payload.flows) == 50
    assert InvestigationCaveat.TRUNCATED in env_hd.caveats
    assert elapsed_hd < 5.0

    # 6. Full deterministic workflow + 2-run reproducibility (N-03)
    run1 = run_deterministic_investigation(adapter, session, seeded_graph["corp_alert_strong"].event_id)
    run2 = run_deterministic_investigation(adapter, session, seeded_graph["corp_alert_strong"].event_id)
    assert run1.verification_report.passed is True
    assert run2.verification_report.passed is True
    assert run1.stable_content_sha256 == run2.stable_content_sha256
    assert run1.ledger.canonical_digest_sha256() == run2.ledger.canonical_digest_sha256()

    # 7. C-06 & R2-04: Execute CLI main() through the REAL open_investigation_read_port factory!
    monkeypatch.setenv("NEO4J_URI", os.environ["NEO4J_TEST_URI"])
    monkeypatch.setenv("NEO4J_USERNAME", os.environ["NEO4J_TEST_USERNAME"])
    monkeypatch.setenv("NEO4J_PASSWORD", os.environ["NEO4J_TEST_PASSWORD"])
    cli_out = tmp_path / "live_dossier.json"
    rc = dossier_cli.main(
        [
            "--routing-domain-id",
            _DOM_CORP,
            "--event-id",
            seeded_graph["corp_alert_strong"].event_id,
            "--include-ledger",
            "--output",
            str(cli_out),
        ]
    )
    assert rc == 0
    cli_data = json.loads(cli_out.read_text(encoding="utf-8"))
    assert cli_data["verification_report"]["passed"] is True
    assert cli_data["stable_content_sha256"] == run1.stable_content_sha256

    # 8. Content-level canonical digest before == after (ZERO mutations!)
    after_digest = _compute_full_db_canonical_digest(live_driver)
    assert before_digest == after_digest


def test_all_four_seeded_corruption_cases_across_all_four_tools(live_driver, seeded_graph) -> None:
    """R-02 & C-06: Test corruption across Tools 1, 2, 3, and 4 with explicit OK pre-check and post-check."""
    adapter = Neo4jInvestigationReadAdapter(live_driver)
    session = create_validated_session(adapter, _DOM_CORP)
    corp_alert_id = seeded_graph["corp_alert_strong"].event_id
    corp_flow_id = seeded_graph["corp_flow_strong"].observation_id
    branch_flow_id = seeded_graph["branch_flow_shared_cid"].observation_id
    win_start = 1795400000 * 1_000_000_000
    win_end = 1795400200 * 1_000_000_000

    def _assert_all_ok() -> None:
        tools = InvestigationToolset(adapter, session, InvestigationLedger(_DOM_CORP))
        assert tools.get_alert_centered_graph(corp_alert_id).status == "OK"
        assert tools.diagnose_alert_correlation(corp_alert_id).status == "OK"
        assert tools.get_flow_observation_detail(corp_flow_id).status == "OK"
        assert tools.list_host_flows_window("10.0.0.5", win_start, win_end).status == "OK"

    def _assert_integrity_error(env) -> None:
        assert env.status == "ERROR"
        assert env.error_code == InvestigationErrorCode.INTEGRITY_ERROR
        assert _DOM_BRANCH not in (env.error_message or "")

    # Pre-check: all 4 tools OK on clean graph (proving queries aren't failing from syntax errors).
    _assert_all_ok()

    # Case A: Cross-domain :CORRELATED_WITH edge (caught by Tools 1, 2, and 3)
    with live_driver.session() as s:
        s.run(
            """
            MATCH (ae:AlertEvent {event_id: $aid}), (fo:FlowObservation {observation_id: $fid})
            CREATE (ae)-[r:CORRELATED_WITH {routing_domain_id: $bad_dom, evidence_digest: 'bad-edge-a'}]->(fo)
            """,
            aid=corp_alert_id,
            fid=corp_flow_id,
            bad_dom=_DOM_BRANCH,
        )
    try:
        tools = InvestigationToolset(adapter, session, InvestigationLedger(_DOM_CORP))
        _assert_integrity_error(tools.get_alert_centered_graph(corp_alert_id))
        _assert_integrity_error(tools.diagnose_alert_correlation(corp_alert_id))
        _assert_integrity_error(tools.get_flow_observation_detail(corp_flow_id))
    finally:
        with live_driver.session() as s:
            s.run("MATCH ()-[r:CORRELATED_WITH {evidence_digest: 'bad-edge-a'}]->() DELETE r")
    _assert_all_ok()

    # Case B: Cross-domain linked FlowObservation (caught by Tools 1 and 2)
    with live_driver.session() as s:
        s.run(
            """
            MATCH (ae:AlertEvent {event_id: $aid}), (fo:FlowObservation {observation_id: $bfid})
            CREATE (ae)-[r:CORRELATED_WITH {routing_domain_id: $corp_dom, evidence_digest: 'bad-edge-b'}]->(fo)
            """,
            aid=corp_alert_id,
            bfid=branch_flow_id,
            corp_dom=_DOM_CORP,
        )
    try:
        tools = InvestigationToolset(adapter, session, InvestigationLedger(_DOM_CORP))
        _assert_integrity_error(tools.get_alert_centered_graph(corp_alert_id))
        _assert_integrity_error(tools.diagnose_alert_correlation(corp_alert_id))
    finally:
        with live_driver.session() as s:
            s.run("MATCH ()-[r:CORRELATED_WITH {evidence_digest: 'bad-edge-b'}]->() DELETE r")
    _assert_all_ok()

    # Case C: Cross-domain IPAddress endpoint attached to corp alert (Tools 1 & 2) AND to corp flow (Tools 3 & 4)
    with live_driver.session() as s:
        s.run(
            """
            MATCH (ae:AlertEvent {event_id: $aid}), (fo:FlowObservation {observation_id: $fid})
            CREATE (bad_ip:IPAddress {scoped_id: 'inv7a-branch#10.77.77.77', address: '10.77.77.77', routing_domain_id: $bad_dom})
            CREATE (ae)-[:HAS_DESTINATION]->(bad_ip)
            CREATE (fo)-[:HAS_RESPONDER]->(bad_ip)
            """,
            aid=corp_alert_id,
            fid=corp_flow_id,
            bad_dom=_DOM_BRANCH,
        )
    try:
        tools = InvestigationToolset(adapter, session, InvestigationLedger(_DOM_CORP))
        _assert_integrity_error(tools.get_alert_centered_graph(corp_alert_id))
        _assert_integrity_error(tools.diagnose_alert_correlation(corp_alert_id))
        _assert_integrity_error(tools.get_flow_observation_detail(corp_flow_id))
        _assert_integrity_error(tools.list_host_flows_window("10.0.0.5", win_start, win_end))
    finally:
        with live_driver.session() as s:
            s.run("MATCH (bad_ip:IPAddress {scoped_id: 'inv7a-branch#10.77.77.77'}) DETACH DELETE bad_ip")
    _assert_all_ok()

    # Case D: NULL routing_domain_id on edge (Tools 1, 2, 3), flow (Tool 4), AND endpoint (Tools 1-4),
    # plus foreign AlertEvent linked to corp flow (Tool 3) per R2-04.
    with live_driver.session() as s:
        s.run(
            """
            MATCH (ae:AlertEvent {event_id: $aid}), (fo:FlowObservation {observation_id: $fid})
            CREATE (ae)-[r:CORRELATED_WITH {evidence_digest: 'bad-edge-null'}]->(fo)
            """,
            aid=corp_alert_id,
            fid=corp_flow_id,
        )
    try:
        tools = InvestigationToolset(adapter, session, InvestigationLedger(_DOM_CORP))
        _assert_integrity_error(tools.get_alert_centered_graph(corp_alert_id))
        _assert_integrity_error(tools.diagnose_alert_correlation(corp_alert_id))
        _assert_integrity_error(tools.get_flow_observation_detail(corp_flow_id))
    finally:
        with live_driver.session() as s:
            s.run("MATCH ()-[r:CORRELATED_WITH {evidence_digest: 'bad-edge-null'}]->() DELETE r")

    with live_driver.session() as s:
        s.run(
            """
            MATCH (ip:IPAddress {scoped_id: $scoped})
            CREATE (bad_fo:FlowObservation {
                observation_id: 'obs-inv7a-null-dom',
                source_type: 'zeek',
                start_epoch_ns: 1795400105000000000,
                source_provenance: 'test_investigation_neo4j_integration'
            })
            CREATE (bad_fo)-[:HAS_ORIGINATOR]->(ip)
            """,
            scoped=f"{_DOM_CORP}#10.0.0.5",
        )
    try:
        tools = InvestigationToolset(adapter, session, InvestigationLedger(_DOM_CORP))
        _assert_integrity_error(tools.list_host_flows_window("10.0.0.5", win_start, win_end))
    finally:
        with live_driver.session() as s:
            s.run("MATCH (bad_fo:FlowObservation {observation_id: 'obs-inv7a-null-dom'}) DETACH DELETE bad_fo")

    # NULL routing_domain_id on IPAddress endpoint (R2-04)
    with live_driver.session() as s:
        s.run(
            """
            MATCH (ae:AlertEvent {event_id: $aid}), (fo:FlowObservation {observation_id: $fid})
            CREATE (null_ip:IPAddress {scoped_id: 'inv7a-null#10.77.77.78', address: '10.77.77.78'})
            CREATE (ae)-[:HAS_DESTINATION]->(null_ip)
            CREATE (fo)-[:HAS_RESPONDER]->(null_ip)
            """,
            aid=corp_alert_id,
            fid=corp_flow_id,
        )
    try:
        tools = InvestigationToolset(adapter, session, InvestigationLedger(_DOM_CORP))
        _assert_integrity_error(tools.get_alert_centered_graph(corp_alert_id))
        _assert_integrity_error(tools.diagnose_alert_correlation(corp_alert_id))
        _assert_integrity_error(tools.get_flow_observation_detail(corp_flow_id))
        _assert_integrity_error(tools.list_host_flows_window("10.0.0.5", win_start, win_end))
    finally:
        with live_driver.session() as s:
            s.run("MATCH (null_ip:IPAddress {scoped_id: 'inv7a-null#10.77.77.78'}) DETACH DELETE null_ip")

    # Foreign AlertEvent linked to corp flow via same-domain edge (Tool 3 corruption check, R2-04)
    branch_alert_id = seeded_graph["branch_alert_only"].event_id
    with live_driver.session() as s:
        s.run(
            """
            MATCH (ae:AlertEvent {event_id: $baid}), (fo:FlowObservation {observation_id: $fid})
            CREATE (ae)-[r:CORRELATED_WITH {routing_domain_id: $corp_dom, evidence_digest: 'bad-edge-foreign-alert'}]->(fo)
            """,
            baid=branch_alert_id,
            fid=corp_flow_id,
            corp_dom=_DOM_CORP,
        )
    try:
        tools = InvestigationToolset(adapter, session, InvestigationLedger(_DOM_CORP))
        _assert_integrity_error(tools.get_flow_observation_detail(corp_flow_id))
    finally:
        with live_driver.session() as s:
            s.run("MATCH ()-[r:CORRELATED_WITH {evidence_digest: 'bad-edge-foreign-alert'}]->() DELETE r")
    _assert_all_ok()
