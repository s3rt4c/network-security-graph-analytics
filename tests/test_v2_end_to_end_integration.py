"""
Live Neo4j 5.26 End-to-End Integration Validation for the Complete V2 Workflow (Phase 4E).

Exercises the entire real pipeline against a disposable local Neo4j instance:
  Synthetic Zeek conn.log JSONL + Suricata EVE JSONL
    -> real streaming parsers & V2 ingestion services/CLIs
    -> bounded keyset-paginated Phase 4A/4B correlation service
    -> Neo4j graph persistence & stale-edge reconciliation
    -> real FastAPI lifespan + read-only Phase 4C API endpoints

Safety Guarantees (Fail-Closed):
  - Strictly opt-in via RUN_NEO4J_INTEGRATION=1 and NEO4J_TEST_* environment variables.
  - Rejects any non-loopback NEO4J_TEST_URI host (allows only localhost, 127.0.0.1, ::1).
  - Isolates each test run inside unique per-run `demo-v2-*-<run_id>` RoutingDomains
    and ruleset namespaces, verifies zero pre-existing entities before writing, and
    never executes unconditional pre-test `DETACH DELETE` against shared domains.
  - Cleans up ONLY exact run-owned entity IDs in `try...finally`, preserving any
    unrelated entities or V1/V2 relationships.
"""

from __future__ import annotations

from decimal import Decimal
import hashlib
import json
import os
from pathlib import Path
from typing import Any, Dict, Iterable, List, Set
from urllib.parse import urlparse
import uuid

import pytest
from fastapi.testclient import TestClient
from neo4j import GraphDatabase
from neo4j.exceptions import AuthError, ServiceUnavailable

from src.api.app import create_app
from src.correlation import CorrelationPolicy
from src.graph.correlation_repository import (
    AlertSelectionCursor,
    Neo4jCorrelationRepository,
)
from src.graph.repository import decimal_epoch_to_ns
from src.graph.schema import ensure_schema
from src.ingestion.suricata_eve_parser import parse_suricata_eve_alert_file
from src.ingestion.v2_models import format_canonical_decimal
from src.ingestion.zeek_conn_parser import parse_zeek_conn_file
from src.services.correlation_service import (
    main as correlation_cli_main,
    run_alert_flow_correlation,
)
from src.services.suricata_ingestion import (
    ingest_suricata_eve_file,
    main as suricata_cli_main,
)
from src.services.zeek_ingestion import (
    ingest_zeek_conn_file,
    main as zeek_cli_main,
)

pytestmark = pytest.mark.integration

_DEMO_DIR = Path(__file__).resolve().parent / "fixtures" / "demo_v2"
_ZEEK_SENSOR = "zeek-demo-01"
_SURICATA_SENSOR = "suricata-demo-01"
_ALLOWED_NEO4J_SCHEMES = frozenset({"bolt", "neo4j", "bolt+s", "bolt+ssc", "neo4j+s", "neo4j+ssc"})
_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})


def validate_disposable_neo4j_uri(uri: str) -> str:
    """Validate that a Neo4j URI targets only a local loopback disposable endpoint.

    Never assumes a URI is disposable merely because its hostname contains 'test' or 'demo'.
    """
    if not isinstance(uri, str) or not uri.strip():
        raise ValueError("NEO4J_TEST_URI must be a non-empty Bolt/Neo4j URI.")
    cleaned = uri.strip()
    parsed = urlparse(cleaned)

    scheme = (parsed.scheme or "").lower()
    if scheme not in _ALLOWED_NEO4J_SCHEMES:
        raise ValueError(
            f"Unsupported NEO4J_TEST_URI scheme {parsed.scheme!r}. "
            f"Allowed schemes: {sorted(_ALLOWED_NEO4J_SCHEMES)}."
        )
    if parsed.username is not None or parsed.password is not None:
        raise ValueError(
            "NEO4J_TEST_URI must not contain embedded credentials; "
            "pass credentials via NEO4J_TEST_USERNAME and NEO4J_TEST_PASSWORD."
        )
    host = (parsed.hostname or "").lower()
    if host not in _LOOPBACK_HOSTS:
        raise ValueError(
            f"Refusing to run integration tests against non-loopback Neo4j host "
            f"{parsed.hostname!r} (URI: {cleaned!r}). Only local loopback hosts "
            f"{sorted(_LOOPBACK_HOSTS)} are permitted."
        )
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"Invalid port in NEO4J_TEST_URI {cleaned!r}: {exc}") from exc
    if port is not None and not (1 <= port <= 65535):
        raise ValueError(f"Out-of-range port in NEO4J_TEST_URI {cleaned!r}: {port}")

    return cleaned


def _make_run_scope() -> Dict[str, str]:
    """Generate unique per-test RoutingDomain and ruleset namespace identifiers."""
    tag = uuid.uuid4().hex[:8]
    return {
        "tag": tag,
        "corp_domain": f"demo-v2-corp-{tag}",
        "branch_domain": f"demo-v2-branch-{tag}",
        "tol_domain": f"demo-v2-tol-{tag}",
        "ruleset_ns": f"demo-v2-rules-{tag}",
        "tol_ns": f"demo-v2-tol-ns-{tag}",
    }


@pytest.fixture(scope="module")
def neo4j_test_config() -> Dict[str, str]:
    """Require explicit opt-in and validated local loopback NEO4J_TEST_* configuration."""
    if os.environ.get("RUN_NEO4J_INTEGRATION") != "1":
        pytest.skip("Live Neo4j integration tests disabled (set RUN_NEO4J_INTEGRATION=1 to enable)")

    uri = os.environ.get("NEO4J_TEST_URI")
    username = os.environ.get("NEO4J_TEST_USERNAME")
    password = os.environ.get("NEO4J_TEST_PASSWORD")
    if not uri or not username or not password:
        pytest.skip(
            "RUN_NEO4J_INTEGRATION=1 is set but NEO4J_TEST_* environment variables are incomplete"
        )
    try:
        validated_uri = validate_disposable_neo4j_uri(uri)
    except ValueError as exc:
        pytest.fail(f"Unsafe NEO4J_TEST_URI rejected: {exc}")
    return {"uri": validated_uri, "username": username, "password": password}


@pytest.fixture(scope="module")
def live_driver(neo4j_test_config: Dict[str, str]):
    """Connect to the disposable Neo4j test container and verify schema readiness."""
    driver = None
    try:
        driver = GraphDatabase.driver(
            neo4j_test_config["uri"],
            auth=(neo4j_test_config["username"], neo4j_test_config["password"]),
        )
        driver.verify_connectivity()
    except (ServiceUnavailable, AuthError, Exception) as exc:
        if driver is not None:
            driver.close()
        pytest.fail(f"Failed to connect to disposable Neo4j at {neo4j_test_config['uri']}: {exc}")

    ensure_schema(driver)
    yield driver
    driver.close()


def _assert_domains_and_rulesets_clean(
    driver,
    domains: Iterable[str],
    ruleset_namespaces: Iterable[str],
) -> None:
    """Fail closed if any pre-existing entity occupies the run-scoped domains/namespaces."""
    dom_list = list(domains)
    ns_list = list(ruleset_namespaces)
    with driver.session() as session:
        rec = session.run(
            "OPTIONAL MATCH (ae:AlertEvent) WHERE ae.routing_domain_id IN $doms "
            "WITH count(ae) AS ae_cnt "
            "OPTIONAL MATCH (fo:FlowObservation) WHERE fo.routing_domain_id IN $doms "
            "WITH ae_cnt, count(fo) AS fo_cnt "
            "OPTIONAL MATCH (ip:IPAddress) WHERE ip.routing_domain_id IN $doms "
            "  OR ANY(d IN $doms WHERE ip.scoped_id STARTS WITH (d + '#')) "
            "WITH ae_cnt, fo_cnt, count(ip) AS ip_cnt "
            "OPTIONAL MATCH (rd:RoutingDomain) WHERE rd.domain_id IN $doms "
            "WITH ae_cnt, fo_cnt, ip_cnt, count(rd) AS rd_cnt "
            "OPTIONAL MATCH (ad:AlertDefinition) WHERE ad.ruleset_namespace IN $nss "
            "RETURN ae_cnt, fo_cnt, ip_cnt, rd_cnt, count(ad) AS ad_cnt",
            doms=dom_list,
            nss=ns_list,
        ).single()
        existing = {
            "AlertEvent": int(rec["ae_cnt"]),
            "FlowObservation": int(rec["fo_cnt"]),
            "IPAddress": int(rec["ip_cnt"]),
            "RoutingDomain": int(rec["rd_cnt"]),
            "AlertDefinition": int(rec["ad_cnt"]),
        }
        non_zero = {k: v for k, v in existing.items() if v > 0}
        if non_zero:
            raise RuntimeError(
                f"Refusing to overwrite pre-existing entities in target domains={dom_list} "
                f"or rulesets={ns_list}: {non_zero}"
            )


def _collect_owned_ids(
    *,
    flows: Iterable[Any] = (),
    alerts: Iterable[Any] = (),
    domains: Iterable[str] = (),
) -> Dict[str, List[str]]:
    """Derive exact deterministic entity IDs from parsed records for owned-only cleanup."""
    scoped_ids: Set[str] = set()
    obs_ids: Set[str] = set()
    event_ids: Set[str] = set()
    def_ids: Set[str] = set()

    for flow in flows:
        obs_ids.add(flow.observation_id)
        scoped_ids.add(flow.src_scoped_id)
        scoped_ids.add(flow.dst_scoped_id)
    for alert in alerts:
        event_ids.add(alert.event_id)
        def_ids.add(alert.alert_definition_id)
        scoped_ids.add(alert.src_scoped_id)
        scoped_ids.add(alert.dst_scoped_id)

    return {
        "event_ids": sorted(event_ids),
        "obs_ids": sorted(obs_ids),
        "def_ids": sorted(def_ids),
        "scoped_ids": sorted(scoped_ids),
        "domain_ids": sorted(set(domains)),
    }


def _cleanup_owned_entities(
    driver,
    *,
    event_ids: Iterable[str] = (),
    obs_ids: Iterable[str] = (),
    def_ids: Iterable[str] = (),
    scoped_ids: Iterable[str] = (),
    domain_ids: Iterable[str] = (),
) -> None:
    """Safely remove ONLY exact synthetic entities owned by this test run."""
    e_list = list(event_ids)
    o_list = list(obs_ids)
    d_list = list(def_ids)
    s_list = list(scoped_ids)
    dom_list = list(domain_ids)

    with driver.session() as session:
        if e_list:
            session.run(
                "MATCH (ae:AlertEvent) WHERE ae.event_id IN $eids DETACH DELETE ae",
                eids=e_list,
            ).consume()
        if o_list:
            session.run(
                "MATCH (fo:FlowObservation) WHERE fo.observation_id IN $oids DETACH DELETE fo",
                oids=o_list,
            ).consume()
        if d_list:
            session.run(
                "MATCH (ad:AlertDefinition) WHERE ad.definition_id IN $dids "
                "AND NOT (()-[:TRIGGERED_RULE]->(ad)) DETACH DELETE ad",
                dids=d_list,
            ).consume()
        if s_list:
            session.run(
                "MATCH (ip:IPAddress) WHERE ip.scoped_id IN $sids "
                "OPTIONAL MATCH (ip)-[r]-() WHERE type(r) <> 'IN_DOMAIN' "
                "WITH ip, count(r) AS other_rels "
                "WHERE other_rels = 0 "
                "DETACH DELETE ip",
                sids=s_list,
            ).consume()
        if dom_list:
            session.run(
                "MATCH (rd:RoutingDomain) WHERE rd.domain_id IN $doms "
                "OPTIONAL MATCH (rd)-[r]-() "
                "WITH rd, count(r) AS rels "
                "WHERE rels = 0 "
                "DELETE rd",
                doms=dom_list,
            ).consume()


def _snapshot_demo_graph(
    driver,
    domains: List[str],
    ruleset_namespaces: List[str],
) -> Dict[str, Any]:
    """Capture owned entity digests, counts, CORRELATED_WITH properties, and schema metadata."""
    with driver.session() as session:
        flow_digests = [
            (str(rec["oid"]), rec["digest"])
            for rec in session.run(
                "MATCH (fo:FlowObservation) WHERE fo.routing_domain_id IN $doms "
                "RETURN fo.observation_id AS oid, fo.payload_digest AS digest "
                "ORDER BY fo.observation_id ASC",
                doms=domains,
            )
        ]
        alert_digests = [
            (str(rec["eid"]), rec["digest"])
            for rec in session.run(
                "MATCH (ae:AlertEvent) WHERE ae.routing_domain_id IN $doms "
                "RETURN ae.event_id AS eid, ae.payload_digest AS digest "
                "ORDER BY ae.event_id ASC",
                doms=domains,
            )
        ]
        def_ids = [
            str(rec["did"])
            for rec in session.run(
                "MATCH (ad:AlertDefinition) WHERE ad.ruleset_namespace IN $nss "
                "RETURN ad.definition_id AS did ORDER BY ad.definition_id ASC",
                nss=ruleset_namespaces,
            )
        ]
        ip_scoped_ids = [
            str(rec["sid"])
            for rec in session.run(
                "MATCH (ip:IPAddress) WHERE ip.routing_domain_id IN $doms "
                "RETURN ip.scoped_id AS sid ORDER BY ip.scoped_id ASC",
                doms=domains,
            )
        ]
        domain_ids = [
            str(rec["dom"])
            for rec in session.run(
                "MATCH (rd:RoutingDomain) WHERE rd.domain_id IN $doms "
                "RETURN rd.domain_id AS dom ORDER BY rd.domain_id ASC",
                doms=domains,
            )
        ]
        rels = [
            (str(rec["event_id"]), str(rec["observation_id"]), dict(rec["props"]))
            for rec in session.run(
                "MATCH (ae:AlertEvent)-[r:CORRELATED_WITH]->(fo:FlowObservation) "
                "WHERE ae.routing_domain_id IN $doms "
                "RETURN ae.event_id AS event_id, fo.observation_id AS observation_id, "
                "       properties(r) AS props "
                "ORDER BY ae.event_id ASC, fo.observation_id ASC",
                doms=domains,
            )
        ]
        constraints = sorted(
            str(rec["name"]) for rec in session.run("SHOW CONSTRAINTS YIELD name")
        )
        indexes = sorted(
            str(rec["name"]) for rec in session.run("SHOW INDEXES YIELD name")
        )

        return {
            "counts": (len(flow_digests), len(alert_digests), len(rels)),
            "flow_digests": flow_digests,
            "alert_digests": alert_digests,
            "def_ids": def_ids,
            "ip_scoped_ids": ip_scoped_ids,
            "domain_ids": domain_ids,
            "rels": rels,
            "constraints": constraints,
            "indexes": indexes,
        }


def _configure_env_for_cli_and_app(monkeypatch: pytest.MonkeyPatch, cfg: Dict[str, str]) -> None:
    monkeypatch.setenv("NEO4J_URI", cfg["uri"])
    monkeypatch.setenv("NEO4J_USERNAME", cfg["username"])
    monkeypatch.setenv("NEO4J_PASSWORD", cfg["password"])


def test_e2e_01_ingestion_correlation_pagination_idempotency_and_api(
    live_driver,
    neo4j_test_config: Dict[str, str],
    monkeypatch: pytest.MonkeyPatch,
):
    """Scenarios A-D + strict keyset pagination + idempotency + real FastAPI lifespan verification."""
    scope = _make_run_scope()
    corp_domain = scope["corp_domain"]
    branch_domain = scope["branch_domain"]
    ruleset_ns = scope["ruleset_ns"]

    _assert_domains_and_rulesets_clean(live_driver, [corp_domain, branch_domain], [ruleset_ns])
    _configure_env_for_cli_and_app(monkeypatch, neo4j_test_config)

    # Pre-compute exact deterministic entity IDs via real parsers before mutating Neo4j
    corp_flows, _ = parse_zeek_conn_file(
        _DEMO_DIR / "corp_conn.log.jsonl",
        sensor_id=_ZEEK_SENSOR,
        routing_domain_id=corp_domain,
        source_provenance="phase4e-corp-zeek",
    )
    corp_alerts, _ = parse_suricata_eve_alert_file(
        _DEMO_DIR / "corp_eve.jsonl",
        sensor_id=_SURICATA_SENSOR,
        ruleset_namespace=ruleset_ns,
        log_source_id="corp-eve-demo-01",
        routing_domain_id=corp_domain,
        source_provenance="phase4e-corp-eve",
    )
    branch_flows, _ = parse_zeek_conn_file(
        _DEMO_DIR / "branch_conn.log.jsonl",
        sensor_id="zeek-branch-01",
        routing_domain_id=branch_domain,
        source_provenance="phase4e-branch-zeek",
    )
    branch_alerts, _ = parse_suricata_eve_alert_file(
        _DEMO_DIR / "branch_eve.jsonl",
        sensor_id="suricata-branch-01",
        ruleset_namespace=ruleset_ns,
        log_source_id="branch-eve-demo-01",
        routing_domain_id=branch_domain,
        source_provenance="phase4e-branch-eve",
    )
    owned = _collect_owned_ids(
        flows=corp_flows + branch_flows,
        alerts=corp_alerts + branch_alerts,
        domains=[corp_domain, branch_domain],
    )

    alert_a = next(a for a in corp_alerts if a.sid == 9100001)
    alert_b = next(a for a in corp_alerts if a.sid == 9100002)
    alert_c1 = next(a for a in corp_alerts if a.sid == 9100003)
    alert_d = next(a for a in corp_alerts if a.sid == 9100004)
    alert_ef = next(a for a in corp_alerts if a.sid == 9100005)
    flow_a = next(f for f in corp_flows if f.zeek_uid == "CDemoCorpStrong01")

    try:
        # 1. Real parser-to-Neo4j ingestion for corp_domain
        corp_zeek_res = ingest_zeek_conn_file(
            _DEMO_DIR / "corp_conn.log.jsonl",
            sensor_id=_ZEEK_SENSOR,
            routing_domain_id=corp_domain,
            source_provenance="phase4e-corp-zeek",
            batch_size=3,
            driver=live_driver,
        )
        assert corp_zeek_res.parse_summary.total_raw_records == 7
        assert corp_zeek_res.parse_summary.valid_records == 7
        assert corp_zeek_res.parse_summary.skipped_records == 0
        assert corp_zeek_res.persistence_summary.created_count == 7
        assert corp_zeek_res.persistence_summary.duplicate_matched_count == 0

        corp_suri_res = ingest_suricata_eve_file(
            _DEMO_DIR / "corp_eve.jsonl",
            sensor_id=_SURICATA_SENSOR,
            ruleset_namespace=ruleset_ns,
            log_source_id="corp-eve-demo-01",
            routing_domain_id=corp_domain,
            source_provenance="phase4e-corp-eve",
            batch_size=2,
            driver=live_driver,
        )
        assert corp_suri_res.parse_summary.total_raw_records == 6
        assert corp_suri_res.parse_summary.valid_records == 5
        assert corp_suri_res.parse_summary.ignored_non_alert_records == 1
        assert corp_suri_res.parse_summary.skipped_records == 0
        assert corp_suri_res.persistence_summary.created_count == 5
        assert corp_suri_res.persistence_summary.definitions_created_count == 5

        # 2. Real CLI entrypoints for branch_domain using disposable env vars
        assert (
            zeek_cli_main(
                [
                    "--file",
                    str(_DEMO_DIR / "branch_conn.log.jsonl"),
                    "--sensor-id",
                    "zeek-branch-01",
                    "--routing-domain-id",
                    branch_domain,
                    "--source-provenance",
                    "phase4e-branch-zeek",
                ]
            )
            == 0
        )
        assert (
            suricata_cli_main(
                [
                    "--file",
                    str(_DEMO_DIR / "branch_eve.jsonl"),
                    "--sensor-id",
                    "suricata-branch-01",
                    "--ruleset-namespace",
                    ruleset_ns,
                    "--log-source-id",
                    "branch-eve-demo-01",
                    "--routing-domain-id",
                    branch_domain,
                    "--source-provenance",
                    "phase4e-branch-eve",
                ]
            )
            == 0
        )

        # 3. Verify explicit event_ids exceeding max_alerts never silently truncates
        with pytest.raises(ValueError, match="exceeds max_alerts"):
            run_alert_flow_correlation(
                event_ids=["a" * 64, "b" * 64],
                max_alerts=1,
                driver=live_driver,
            )

        # 4a. Directly verify keyset page ordering places NULL-ns Alert A (inserted FIRST) on Page 3
        corr_repo = Neo4jCorrelationRepository(live_driver)
        p1 = corr_repo.list_correlatable_alert_page(
            routing_domain_id=corp_domain, max_alerts=2, after_cursor=None
        )
        assert p1.event_ids == (alert_b.event_id, alert_c1.event_id)
        assert p1.has_more is True
        assert p1.next_cursor == AlertSelectionCursor(1795428125_000000000, alert_c1.event_id)

        p2 = corr_repo.list_correlatable_alert_page(
            routing_domain_id=corp_domain, max_alerts=2, after_cursor=p1.next_cursor
        )
        assert p2.event_ids == (alert_d.event_id, alert_ef.event_id)
        assert p2.has_more is True
        assert p2.next_cursor == AlertSelectionCursor(1795428505_000000000, alert_ef.event_id)

        p3 = corr_repo.list_correlatable_alert_page(
            routing_domain_id=corp_domain, max_alerts=2, after_cursor=p2.next_cursor
        )
        assert p3.event_ids == (alert_a.event_id,)
        assert p3.has_more is False
        assert p3.next_cursor is None

        # 4b. Bounded keyset-paginated Phase 4B correlation for corp_domain (max_alerts=2)
        policy = CorrelationPolicy()
        corp_pages = []
        cursor = None
        while True:
            page = run_alert_flow_correlation(
                policy=policy,
                routing_domain_id=corp_domain,
                max_alerts=2,
                batch_size=2,
                after_cursor=cursor,
                driver=live_driver,
            )
            corp_pages.append(page)
            if not page.has_more:
                assert page.next_cursor is None
                break
            assert page.next_cursor is not None
            cursor = page.next_cursor
            assert len(corp_pages) <= 5  # anti-infinite-loop safeguard

        assert len(corp_pages) == 3
        assert [p.alerts_evaluated for p in corp_pages] == [2, 2, 1]
        # Page 1: Alert B (AMBIGUOUS) + Alert C1 (STRONG)
        assert (
            corp_pages[0].strong,
            corp_pages[0].ambiguous,
            corp_pages[0].rejected,
            corp_pages[0].correlations_created,
        ) == (1, 1, 0, 1)
        assert corp_pages[0].next_cursor == AlertSelectionCursor(
            1795428125_000000000, alert_c1.event_id
        )
        # Page 2: Alert D (REJECTED) + Alert EF (STRONG)
        assert (
            corp_pages[1].strong,
            corp_pages[1].ambiguous,
            corp_pages[1].rejected,
            corp_pages[1].correlations_created,
        ) == (1, 0, 1, 1)
        assert corp_pages[1].next_cursor == AlertSelectionCursor(
            1795428505_000000000, alert_ef.event_id
        )
        # Page 3: NULL-ns Alert A (STRONG) evaluated last despite being line 1 of corp_eve.jsonl
        assert (
            corp_pages[2].strong,
            corp_pages[2].ambiguous,
            corp_pages[2].rejected,
            corp_pages[2].correlations_created,
        ) == (1, 0, 0, 1)
        assert corp_pages[2].has_more is False
        assert corp_pages[2].next_cursor is None

        # Run branch domain via CLI entrypoint cleanly
        assert (
            correlation_cli_main(
                ["--routing-domain-id", branch_domain, "--max-alerts", "10", "--batch-size", "10"]
            )
            == 0
        )

        # 5. Verify persisted Cypher graph state
        with live_driver.session() as session:
            cross_domain_cnt = session.run(
                "MATCH (ae:AlertEvent)-[r:CORRELATED_WITH]->(fo:FlowObservation) "
                "WHERE ae.routing_domain_id IN $doms AND ae.routing_domain_id <> fo.routing_domain_id "
                "RETURN count(r) AS cnt",
                doms=[corp_domain, branch_domain],
            ).single()["cnt"]
            assert cross_domain_cnt == 0

            demo_counts = session.run(
                "MATCH (fo:FlowObservation) WHERE fo.routing_domain_id IN $doms "
                "WITH count(fo) AS flows "
                "MATCH (ae:AlertEvent) WHERE ae.routing_domain_id IN $doms "
                "WITH flows, count(ae) AS alerts "
                "MATCH (ae2:AlertEvent)-[:TRIGGERED_RULE]->(ad:AlertDefinition) "
                "WHERE ae2.routing_domain_id IN $doms "
                "RETURN flows, alerts, count(ad) AS def_links",
                doms=[corp_domain, branch_domain],
            ).single()
            assert demo_counts["flows"] == 8
            assert demo_counts["alerts"] == 7
            assert demo_counts["def_links"] == 7

            strong_row = session.run(
                "MATCH (ae:AlertEvent {event_id: $eid})-[r:CORRELATED_WITH]->(fo:FlowObservation) "
                "RETURN fo.observation_id AS obs_id, ae.timestamp_epoch_decimal AS a_ts, "
                "       ae.timestamp_epoch_ns AS a_ns, fo.start_epoch_decimal AS f_ts, "
                "       properties(r) AS props",
                eid=alert_a.event_id,
            ).single()
            assert strong_row is not None
            assert strong_row["obs_id"] == flow_a.observation_id
            assert strong_row["a_ts"] == "1795428002.123456789123"
            assert strong_row["a_ns"] is None
            assert strong_row["f_ts"] == "1795428000.123456789"
            props = dict(strong_row["props"])
            assert props["verification_status"] == "verified"
            assert props["used_decimal_fallback"] is True
            assert props["temporal_delta_decimal"] == "0"
            assert props["policy_fingerprint"] == policy.policy_fingerprint
            assert props["evidence_version"] == policy.evidence_version
            assert len(props["evidence_digest"]) == 64

        snapshot_before_repeat = _snapshot_demo_graph(
            live_driver, [corp_domain, branch_domain], [ruleset_ns]
        )
        assert snapshot_before_repeat["counts"] == (8, 7, 4)

        # 6. Idempotency: repeat ingestion & repeat correlation produce zero duplicate nodes/edges
        repeat_zeek = ingest_zeek_conn_file(
            _DEMO_DIR / "corp_conn.log.jsonl",
            sensor_id=_ZEEK_SENSOR,
            routing_domain_id=corp_domain,
            source_provenance="phase4e-corp-zeek",
            driver=live_driver,
        )
        assert repeat_zeek.persistence_summary.created_count == 0
        assert repeat_zeek.persistence_summary.duplicate_matched_count == 7

        repeat_suri = ingest_suricata_eve_file(
            _DEMO_DIR / "corp_eve.jsonl",
            sensor_id=_SURICATA_SENSOR,
            ruleset_namespace=ruleset_ns,
            log_source_id="corp-eve-demo-01",
            routing_domain_id=corp_domain,
            source_provenance="phase4e-corp-eve",
            driver=live_driver,
        )
        assert repeat_suri.persistence_summary.created_count == 0
        assert repeat_suri.persistence_summary.duplicate_matched_count == 5

        repeat_corr = run_alert_flow_correlation(
            policy=policy,
            routing_domain_id=corp_domain,
            driver=live_driver,
        )
        assert repeat_corr.correlations_created == 0
        assert repeat_corr.correlations_unchanged == 3
        assert repeat_corr.correlations_updated == 0
        assert repeat_corr.stale_correlations_removed == 0

        snapshot_after_repeat = _snapshot_demo_graph(
            live_driver, [corp_domain, branch_domain], [ruleset_ns]
        )
        assert snapshot_after_repeat == snapshot_before_repeat

        # 7. Real FastAPI app + lifespan against live disposable Neo4j
        with TestClient(create_app()) as client:
            health_res = client.get("/health")
            assert health_res.status_code == 200
            assert health_res.json()["status"] == "ok"

            ready_res = client.get("/ready")
            assert ready_res.status_code == 200
            assert ready_res.json() == {"status": "ready", "database": "connected"}

            corp_api = client.get(
                "/api/v1/correlations/alert-flows",
                params={"routing_domain_id": corp_domain},
            )
            assert corp_api.status_code == 200
            corp_body = corp_api.json()
            assert corp_body["total"] == 3
            assert all(item["verification_status"] == "verified" for item in corp_body["items"])
            assert all(item["routing_domain_id"] == corp_domain for item in corp_body["items"])

            # Verify exact string Decimal delta on Scenario A item
            strong_api_item = next(
                item for item in corp_body["items"] if item["event_id"] == alert_a.event_id
            )
            assert strong_api_item["zeek_uid"] == "CDemoCorpStrong01"
            assert isinstance(strong_api_item["temporal_delta_decimal"], str)
            assert strong_api_item["temporal_delta_decimal"] == "0"
            assert strong_api_item["used_decimal_fallback"] is True

            # Branch isolation & observation_id filter check
            branch_api = client.get(
                "/api/v1/correlations/alert-flows",
                params={"routing_domain_id": branch_domain},
            )
            assert branch_api.status_code == 200
            assert branch_api.json()["total"] == 1
            assert branch_api.json()["items"][0]["observation_id"] == branch_flows[0].observation_id

            obs_filtered = client.get(
                "/api/v1/correlations/alert-flows",
                params={"observation_id": flow_a.observation_id},
            )
            assert obs_filtered.status_code == 200
            assert obs_filtered.json()["total"] == 1
            assert obs_filtered.json()["items"][0]["event_id"] == alert_a.event_id

            # Pagination across corp items (limit=2, offset=2)
            page1 = client.get(
                "/api/v1/correlations/alert-flows",
                params={"routing_domain_id": corp_domain, "limit": 2, "offset": 0},
            ).json()
            page2 = client.get(
                "/api/v1/correlations/alert-flows",
                params={"routing_domain_id": corp_domain, "limit": 2, "offset": 2},
            ).json()
            assert page1["total"] == 3 and len(page1["items"]) == 2
            assert page2["total"] == 3 and len(page2["items"]) == 1

            # Existing non-correlated AlertEvent -> HTTP 200 empty; missing AlertEvent -> HTTP 404
            empty_alert_res = client.get(
                f"/api/v1/correlations/alert-flows/{alert_d.event_id}",
                params={"routing_domain_id": corp_domain},
            )
            assert empty_alert_res.status_code == 200
            assert empty_alert_res.json()["items"] == []
            assert empty_alert_res.json()["total"] == 0

            missing_res = client.get(f"/api/v1/correlations/alert-flows/{'0' * 64}")
            assert missing_res.status_code == 404

            # Branch uncorrelated alert (overlapping IP in corp) -> 200 empty, no cross-domain leak
            branch_uncorr = next(a for a in branch_alerts if a.sid == 9100006)
            branch_empty_res = client.get(
                f"/api/v1/correlations/alert-flows/{branch_uncorr.event_id}",
                params={"routing_domain_id": branch_domain},
            )
            assert branch_empty_res.status_code == 200
            assert branch_empty_res.json()["total"] == 0

            # Phase 4F.1 Scenario A detail endpoints -> exact persisted Suricata AlertEvent & Zeek FlowObservation
            alert_detail_res = client.get(
                f"/api/v1/alert-events/{alert_a.event_id}",
                params={"routing_domain_id": corp_domain},
            )
            assert alert_detail_res.status_code == 200
            alert_detail = alert_detail_res.json()
            assert alert_detail["event_id"] == alert_a.event_id
            assert alert_detail["routing_domain_id"] == corp_domain
            assert alert_detail["source_type"] == "suricata"
            assert alert_detail["engine"] == "suricata"
            assert alert_detail["sid"] == 9100001
            assert alert_detail["signature"] == "SYNTHETIC Demo Strong Match TLS Observation"
            assert alert_detail["src_ip"] == "192.0.2.10"
            assert alert_detail["src_port"] == 54321
            assert alert_detail["dst_ip"] == "198.51.100.20"
            assert alert_detail["dst_port"] == 443
            assert alert_detail["flow_id"] == "8810001"
            assert isinstance(alert_detail["timestamp_epoch_decimal"], str)
            assert alert_detail["timestamp_epoch_decimal"] == "1795428002.123456789123"
            assert "timestamp_epoch_ns" not in alert_detail

            flow_detail_res = client.get(
                f"/api/v1/flow-observations/{flow_a.observation_id}",
                params={"routing_domain_id": corp_domain},
            )
            assert flow_detail_res.status_code == 200
            flow_detail = flow_detail_res.json()
            assert flow_detail["observation_id"] == flow_a.observation_id
            assert flow_detail["zeek_uid"] == "CDemoCorpStrong01"
            assert flow_detail["routing_domain_id"] == corp_domain
            assert flow_detail["source_type"] == "zeek"
            assert flow_detail["start_epoch_decimal"] == "1795428000.123456789"
            assert flow_detail["duration_decimal"] == "10"
            assert flow_detail["orig_bytes"] == 640
            assert flow_detail["resp_bytes"] == 2400
            assert flow_detail["orig_ip_bytes"] == 928
            assert flow_detail["resp_ip_bytes"] == 2736
            assert flow_detail["conn_state"] == "SF"
            assert flow_detail["service"] == "ssl"
            assert "start_epoch_ns" not in flow_detail
            assert "end_epoch_ns" not in flow_detail

            # Cross-domain wrong-scope checks fail closed with HTTP 404
            wrong_domain_alert = client.get(
                f"/api/v1/alert-events/{alert_a.event_id}",
                params={"routing_domain_id": branch_domain},
            )
            assert wrong_domain_alert.status_code == 404

            wrong_domain_flow = client.get(
                f"/api/v1/flow-observations/{flow_a.observation_id}",
                params={"routing_domain_id": branch_domain},
            )
            assert wrong_domain_flow.status_code == 404

        # Confirm zero observable graph or schema mutations occurred during GET requests
        assert (
            _snapshot_demo_graph(live_driver, [corp_domain, branch_domain], [ruleset_ns])
            == snapshot_before_repeat
        )
    finally:
        _cleanup_owned_entities(live_driver, **owned)


def test_e2e_02_verification_lifecycle_and_stale_reconciliation(
    live_driver,
    neo4j_test_config: Dict[str, str],
    monkeypatch: pytest.MonkeyPatch,
):
    """Scenarios E & F: incomplete reevaluation preserves edge as unverified_incomplete; complete removal deletes stale edge."""
    scope = _make_run_scope()
    corp_domain = scope["corp_domain"]
    ruleset_ns = scope["ruleset_ns"]

    _assert_domains_and_rulesets_clean(live_driver, [corp_domain], [ruleset_ns])
    _configure_env_for_cli_and_app(monkeypatch, neo4j_test_config)

    corp_flows, _ = parse_zeek_conn_file(
        _DEMO_DIR / "corp_conn.log.jsonl",
        sensor_id=_ZEEK_SENSOR,
        routing_domain_id=corp_domain,
        source_provenance="phase4e-corp-zeek",
    )
    rival_flows, _ = parse_zeek_conn_file(
        _DEMO_DIR / "corp_stale_rival_conn.log.jsonl",
        sensor_id=_ZEEK_SENSOR,
        routing_domain_id=corp_domain,
        source_provenance="phase4e-corp-rival-zeek",
    )
    corp_alerts, _ = parse_suricata_eve_alert_file(
        _DEMO_DIR / "corp_eve.jsonl",
        sensor_id=_SURICATA_SENSOR,
        ruleset_namespace=ruleset_ns,
        log_source_id="corp-eve-demo-01",
        routing_domain_id=corp_domain,
        source_provenance="phase4e-corp-eve",
    )
    owned = _collect_owned_ids(
        flows=corp_flows + rival_flows,
        alerts=corp_alerts,
        domains=[corp_domain],
    )
    alert_ef = next(a for a in corp_alerts if a.sid == 9100005)

    try:
        ingest_zeek_conn_file(
            _DEMO_DIR / "corp_conn.log.jsonl",
            sensor_id=_ZEEK_SENSOR,
            routing_domain_id=corp_domain,
            source_provenance="phase4e-corp-zeek",
            driver=live_driver,
        )
        ingest_suricata_eve_file(
            _DEMO_DIR / "corp_eve.jsonl",
            sensor_id=_SURICATA_SENSOR,
            ruleset_namespace=ruleset_ns,
            log_source_id="corp-eve-demo-01",
            routing_domain_id=corp_domain,
            source_provenance="phase4e-corp-eve",
            driver=live_driver,
        )

        initial = run_alert_flow_correlation(
            routing_domain_id=corp_domain,
            driver=live_driver,
        )
        assert initial.correlations_created == 3

        # Scenario E: ingest competing rival flow and trigger truncated candidate lookup (candidate_cap=1)
        rival_ingest = ingest_zeek_conn_file(
            _DEMO_DIR / "corp_stale_rival_conn.log.jsonl",
            sensor_id=_ZEEK_SENSOR,
            routing_domain_id=corp_domain,
            source_provenance="phase4e-corp-rival-zeek",
            driver=live_driver,
        )
        assert rival_ingest.persistence_summary.created_count == 1

        incomplete_run = run_alert_flow_correlation(
            policy=CorrelationPolicy(candidate_cap=1),
            event_ids=[alert_ef.event_id],
            driver=live_driver,
        )
        assert incomplete_run.alerts_evaluated == 1
        assert incomplete_run.candidate_cap_exceeded == 1
        assert incomplete_run.incomplete_evaluations == 1
        assert incomplete_run.stale_correlations_removed == 0

        with TestClient(create_app()) as client:
            # Default API excludes unverified_incomplete (hides Alert EF, shows 2 verified edges)
            default_list = client.get(
                "/api/v1/correlations/alert-flows",
                params={"routing_domain_id": corp_domain},
            ).json()
            assert default_list["total"] == 2
            assert all(item["event_id"] != alert_ef.event_id for item in default_list["items"])

            detail_default = client.get(
                f"/api/v1/correlations/alert-flows/{alert_ef.event_id}",
                params={"routing_domain_id": corp_domain},
            )
            assert detail_default.status_code == 200
            assert detail_default.json()["total"] == 0

            # Explicit include_unverified=true reveals it with factual reason & timestamp
            unverified_res = client.get(
                f"/api/v1/correlations/alert-flows/{alert_ef.event_id}",
                params={"routing_domain_id": corp_domain, "include_unverified": "true"},
            )
            assert unverified_res.status_code == 200
            unverified_items = unverified_res.json()["items"]
            assert len(unverified_items) == 1
            assert unverified_items[0]["verification_status"] == "unverified_incomplete"
            assert unverified_items[0]["last_incomplete_reason"] == "CANDIDATE_SET_TRUNCATED"
            assert unverified_items[0]["last_incomplete_at_utc"] is not None

        # Scenario F: complete reevaluation (candidate_cap=200) classifies AMBIGUOUS & removes stale edge
        reconciled_run = run_alert_flow_correlation(
            policy=CorrelationPolicy(candidate_cap=200),
            event_ids=[alert_ef.event_id],
            driver=live_driver,
        )
        assert reconciled_run.alerts_evaluated == 1
        assert reconciled_run.ambiguous == 1
        assert reconciled_run.incomplete_evaluations == 0
        assert reconciled_run.stale_correlations_removed == 1

        with TestClient(create_app()) as client:
            after_removal = client.get(
                f"/api/v1/correlations/alert-flows/{alert_ef.event_id}",
                params={"routing_domain_id": corp_domain, "include_unverified": "true"},
            )
            assert after_removal.status_code == 200
            assert after_removal.json()["items"] == []
            assert after_removal.json()["total"] == 0
    finally:
        _cleanup_owned_entities(live_driver, **owned)


def test_e2e_03_subnanosecond_decimal_delta_and_db_unavailable_503(
    live_driver,
    neo4j_test_config: Dict[str, str],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    """Verify non-zero sub-nanosecond Decimal delta preserves verbatim string end-to-end and 503 works cleanly."""
    scope = _make_run_scope()
    tol_domain = scope["tol_domain"]
    tol_ns = scope["tol_ns"]

    _assert_domains_and_rulesets_clean(live_driver, [tol_domain], [tol_ns])
    _configure_env_for_cli_and_app(monkeypatch, neo4j_test_config)

    zeek_file = tmp_path / "tol_conn.log.jsonl"
    eve_file = tmp_path / "tol_eve.jsonl"
    zeek_file.write_text(
        json.dumps(
            {
                "ts": 1795428000.000000000,
                "uid": "CDemoTolSubNs01",
                "id.orig_h": "192.0.2.200",
                "id.orig_p": 55111,
                "id.resp_h": "198.51.100.200",
                "id.resp_p": 443,
                "proto": "tcp",
                "duration": 5.000000000,
            }
        )
        + "\n",
        encoding="utf-8",
    )
    eve_file.write_text(
        json.dumps(
            {
                "timestamp": "2026-11-23T09:59:59.999999999877+0000",
                "flow_id": 8899001,
                "event_type": "alert",
                "src_ip": "192.0.2.200",
                "src_port": 55111,
                "dest_ip": "198.51.100.200",
                "dest_port": 443,
                "proto": "TCP",
                "alert": {"gid": 1, "signature_id": 9109001, "rev": 1, "signature": "SubNs Pre-Start"},
            }
        )
        + "\n",
        encoding="utf-8",
    )

    tol_flows, _ = parse_zeek_conn_file(
        zeek_file, sensor_id="zeek-tol-01", routing_domain_id=tol_domain
    )
    tol_alerts, _ = parse_suricata_eve_alert_file(
        eve_file,
        sensor_id="suricata-tol-01",
        ruleset_namespace=tol_ns,
        log_source_id="tol-eve-01",
        routing_domain_id=tol_domain,
    )
    owned = _collect_owned_ids(flows=tol_flows, alerts=tol_alerts, domains=[tol_domain])

    try:
        ingest_zeek_conn_file(
            zeek_file,
            sensor_id="zeek-tol-01",
            routing_domain_id=tol_domain,
            driver=live_driver,
        )
        ingest_suricata_eve_file(
            eve_file,
            sensor_id="suricata-tol-01",
            ruleset_namespace=tol_ns,
            log_source_id="tol-eve-01",
            routing_domain_id=tol_domain,
            driver=live_driver,
        )

        tol_policy = CorrelationPolicy(
            pre_start_tolerance_sec=Decimal("1"),
            allow_tolerance_match=True,
        )
        summary = run_alert_flow_correlation(
            policy=tol_policy,
            routing_domain_id=tol_domain,
            driver=live_driver,
        )
        assert summary.strong == 1
        assert summary.correlations_created == 1

        with TestClient(create_app()) as client:
            res = client.get(
                "/api/v1/correlations/alert-flows",
                params={"routing_domain_id": tol_domain},
            )
            assert res.status_code == 200
            items = res.json()["items"]
            assert len(items) == 1
            assert items[0]["temporal_relation"] == "WITHIN_PRE_TOLERANCE"
            assert isinstance(items[0]["temporal_delta_decimal"], str)
            assert items[0]["temporal_delta_decimal"] == "-0.000000000123"
            assert items[0]["used_decimal_fallback"] is True

        # Database unavailable (incomplete Neo4j env) returns HTTP 503 cleanly
        monkeypatch.delenv("NEO4J_URI", raising=False)
        monkeypatch.delenv("NEO4J_PASSWORD", raising=False)
        with TestClient(create_app()) as unavail_client:
            unavail_res = unavail_client.get("/api/v1/correlations/alert-flows")
            assert unavail_res.status_code == 503
            assert unavail_client.get(f"/api/v1/alert-events/{tol_alerts[0].event_id}").status_code == 503
            assert unavail_client.get(f"/api/v1/flow-observations/{tol_flows[0].observation_id}").status_code == 503
    finally:
        _cleanup_owned_entities(live_driver, **owned)


def test_e2e_04_owned_cleanup_and_preflight_collision_safety(live_driver):
    """Verify pre-flight refuses pre-existing domain data and owned cleanup preserves unrelated V1/V2 edges."""
    scope = _make_run_scope()
    domain = scope["branch_domain"]
    ruleset_ns = scope["ruleset_ns"]

    _assert_domains_and_rulesets_clean(live_driver, [domain], [ruleset_ns])

    branch_flows, _ = parse_zeek_conn_file(
        _DEMO_DIR / "branch_conn.log.jsonl",
        sensor_id="zeek-branch-01",
        routing_domain_id=domain,
        source_provenance="phase4e-cleanup-zeek",
    )
    branch_alerts, _ = parse_suricata_eve_alert_file(
        _DEMO_DIR / "branch_eve.jsonl",
        sensor_id="suricata-branch-01",
        ruleset_namespace=ruleset_ns,
        log_source_id="branch-eve-cleanup-01",
        routing_domain_id=domain,
        source_provenance="phase4e-cleanup-eve",
    )
    owned = _collect_owned_ids(flows=branch_flows, alerts=branch_alerts, domains=[domain])
    shared_src_scoped = branch_flows[0].src_scoped_id
    shared_dst_scoped = branch_flows[0].dst_scoped_id
    foreign_flow_key = f"foreign-v1-flow-{scope['tag']}"

    try:
        ingest_zeek_conn_file(
            _DEMO_DIR / "branch_conn.log.jsonl",
            sensor_id="zeek-branch-01",
            routing_domain_id=domain,
            source_provenance="phase4e-cleanup-zeek",
            driver=live_driver,
        )
        ingest_suricata_eve_file(
            _DEMO_DIR / "branch_eve.jsonl",
            sensor_id="suricata-branch-01",
            ruleset_namespace=ruleset_ns,
            log_source_id="branch-eve-cleanup-01",
            routing_domain_id=domain,
            source_provenance="phase4e-cleanup-eve",
            driver=live_driver,
        )

        # Pre-flight collision check must fail closed when domain already contains entities
        with pytest.raises(RuntimeError, match="Refusing to overwrite pre-existing entities"):
            _assert_domains_and_rulesets_clean(live_driver, [domain], [ruleset_ns])

        # Attach an unrelated V1 COMMUNICATED_TO edge to the shared IPAddress pair
        with live_driver.session() as session:
            session.run(
                "MATCH (a:IPAddress {scoped_id: $src}), (b:IPAddress {scoped_id: $dst}) "
                "MERGE (a)-[:COMMUNICATED_TO {flow_key: $fk, protocol: 'TCP'}]->(b)",
                src=shared_src_scoped,
                dst=shared_dst_scoped,
                fk=foreign_flow_key,
            ).consume()

        # Run owned cleanup: must remove V2 FlowObservation/AlertEvent/AlertDefinition
        # while PRESERVING the IPAddresses, COMMUNICATED_TO edge, and RoutingDomain.
        _cleanup_owned_entities(live_driver, **owned)

        with live_driver.session() as session:
            preserved = session.run(
                "MATCH (a:IPAddress {scoped_id: $src})-[c:COMMUNICATED_TO {flow_key: $fk}]->"
                "(b:IPAddress {scoped_id: $dst}) "
                "OPTIONAL MATCH (rd:RoutingDomain {domain_id: $dom}) "
                "OPTIONAL MATCH (fo:FlowObservation) WHERE fo.observation_id IN $oids "
                "OPTIONAL MATCH (ae:AlertEvent) WHERE ae.event_id IN $eids "
                "RETURN count(c) AS comm_cnt, count(rd) AS rd_cnt, "
                "       count(fo) AS fo_cnt, count(ae) AS ae_cnt",
                src=shared_src_scoped,
                dst=shared_dst_scoped,
                fk=foreign_flow_key,
                dom=domain,
                oids=owned["obs_ids"],
                eids=owned["event_ids"],
            ).single()
            assert preserved["comm_cnt"] == 1
            assert preserved["rd_cnt"] == 1
            assert preserved["fo_cnt"] == 0
            assert preserved["ae_cnt"] == 0
    finally:
        # Remove the synthetic V1 edge, then re-run owned cleanup to leave zero residual nodes
        with live_driver.session() as session:
            session.run(
                "MATCH (:IPAddress)-[c:COMMUNICATED_TO {flow_key: $fk}]->(:IPAddress) DELETE c",
                fk=foreign_flow_key,
            ).consume()
        _cleanup_owned_entities(live_driver, **owned)


def test_e2e_05_overlapping_domains_and_corrupt_graph_links_fail_closed(
    live_driver,
    neo4j_test_config: Dict[str, str],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    """Live Neo4j verification of overlapping private IP isolation, missing AlertDefinition, and corrupt link fail-closed 500s."""
    scope = _make_run_scope()
    dom_a = scope["corp_domain"]
    dom_b = scope["branch_domain"]
    ruleset_ns = scope["ruleset_ns"]

    _assert_domains_and_rulesets_clean(live_driver, [dom_a, dom_b], [ruleset_ns])
    _configure_env_for_cli_and_app(monkeypatch, neo4j_test_config)

    zeek_file = tmp_path / "overlap_conn.log.jsonl"
    eve_file = tmp_path / "overlap_eve.jsonl"
    zeek_file.write_text(
        json.dumps(
            {
                "ts": 1795429000.123456789,
                "uid": "COverlapPriv01",
                "id.orig_h": "10.99.0.10",
                "id.orig_p": 50001,
                "id.resp_h": "10.99.0.20",
                "id.resp_p": 443,
                "proto": "tcp",
                "duration": 5.0,
                "orig_bytes": 128,
                "resp_bytes": 256,
                "conn_state": "SF",
                "service": "ssl",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    eve_file.write_text(
        json.dumps(
            {
                "timestamp": "2026-11-23T10:16:42.123456789+0000",
                "flow_id": 9910001,
                "event_type": "alert",
                "src_ip": "10.99.0.10",
                "src_port": 50001,
                "dest_ip": "10.99.0.20",
                "dest_port": 443,
                "proto": "TCP",
                "alert": {
                    "action": "allowed",
                    "gid": 1,
                    "signature_id": 9109901,
                    "rev": 1,
                    "signature": "SYNTHETIC Overlap Domain Integrity Check",
                    "category": "Misc Activity",
                    "severity": 3,
                },
            }
        )
        + "\n",
        encoding="utf-8",
    )

    flows_a, _ = parse_zeek_conn_file(zeek_file, sensor_id="zeek-a", routing_domain_id=dom_a)
    flows_b, _ = parse_zeek_conn_file(zeek_file, sensor_id="zeek-b", routing_domain_id=dom_b)
    alerts_a, _ = parse_suricata_eve_alert_file(
        eve_file,
        sensor_id="suri-a",
        ruleset_namespace=ruleset_ns,
        log_source_id="eve-a",
        routing_domain_id=dom_a,
    )
    alerts_b, _ = parse_suricata_eve_alert_file(
        eve_file,
        sensor_id="suri-b",
        ruleset_namespace=ruleset_ns,
        log_source_id="eve-b",
        routing_domain_id=dom_b,
    )
    owned = _collect_owned_ids(
        flows=flows_a + flows_b,
        alerts=alerts_a + alerts_b,
        domains=[dom_a, dom_b],
    )
    rogue_scoped_id = f"{dom_a}#10.99.0.99"
    owned["scoped_ids"] = sorted(set(owned["scoped_ids"] + [rogue_scoped_id]))

    alert_a = alerts_a[0]
    alert_b = alerts_b[0]
    flow_a = flows_a[0]
    flow_b = flows_b[0]

    try:
        ingest_zeek_conn_file(zeek_file, sensor_id="zeek-a", routing_domain_id=dom_a, driver=live_driver)
        ingest_zeek_conn_file(zeek_file, sensor_id="zeek-b", routing_domain_id=dom_b, driver=live_driver)
        ingest_suricata_eve_file(
            eve_file,
            sensor_id="suri-a",
            ruleset_namespace=ruleset_ns,
            log_source_id="eve-a",
            routing_domain_id=dom_a,
            driver=live_driver,
        )
        ingest_suricata_eve_file(
            eve_file,
            sensor_id="suri-b",
            ruleset_namespace=ruleset_ns,
            log_source_id="eve-b",
            routing_domain_id=dom_b,
            driver=live_driver,
        )

        with TestClient(create_app(), raise_server_exceptions=False) as client:
            # 1. Overlapping identical RFC 1918 IPv4 endpoints remain strictly isolated by RoutingDomain
            res_a = client.get(f"/api/v1/alert-events/{alert_a.event_id}", params={"routing_domain_id": dom_a})
            res_b = client.get(f"/api/v1/alert-events/{alert_b.event_id}", params={"routing_domain_id": dom_b})
            assert res_a.status_code == 200 and res_a.json()["src_scoped_id"] == f"{dom_a}#10.99.0.10"
            assert res_b.status_code == 200 and res_b.json()["src_scoped_id"] == f"{dom_b}#10.99.0.10"
            assert client.get(f"/api/v1/alert-events/{alert_a.event_id}", params={"routing_domain_id": dom_b}).status_code == 404
            assert client.get(f"/api/v1/flow-observations/{flow_a.observation_id}", params={"routing_domain_id": dom_b}).status_code == 404

            # 2. Unlinked AlertDefinition returns 200 with engine=None (zero fabrication)
            with live_driver.session() as session:
                session.run(
                    "MATCH (ae:AlertEvent {event_id: $eid})-[r:TRIGGERED_RULE]->(:AlertDefinition) DELETE r",
                    eid=alert_a.event_id,
                ).consume()
            unlinked = client.get(f"/api/v1/alert-events/{alert_a.event_id}", params={"routing_domain_id": dom_a})
            assert unlinked.status_code == 200
            assert unlinked.json()["engine"] is None

            # 3. Duplicate parallel TRIGGERED_RULE edges fail closed with sanitized 500
            with live_driver.session() as session:
                session.run(
                    "MATCH (ae:AlertEvent {event_id: $eid}), (ad:AlertDefinition {definition_id: $did}) "
                    "CREATE (ae)-[:TRIGGERED_RULE]->(ad), (ae)-[:TRIGGERED_RULE]->(ad)",
                    eid=alert_a.event_id,
                    did=alert_a.alert_definition_id,
                ).consume()
            dup_def = client.get(f"/api/v1/alert-events/{alert_a.event_id}", params={"routing_domain_id": dom_a})
            assert dup_def.status_code == 500
            assert dup_def.json() == {"detail": "Internal server error"}

            # Restore single TRIGGERED_RULE before endpoint corruption checks
            with live_driver.session() as session:
                session.run(
                    "MATCH (ae:AlertEvent {event_id: $eid})-[r:TRIGGERED_RULE]->(:AlertDefinition) DELETE r "
                    "WITH ae MATCH (ad:AlertDefinition {definition_id: $did}) CREATE (ae)-[:TRIGGERED_RULE]->(ad)",
                    eid=alert_a.event_id,
                    did=alert_a.alert_definition_id,
                ).consume()

            # 4. Two HAS_SOURCE links on one AlertEvent (Scenario A) fail closed with 500
            with live_driver.session() as session:
                session.run(
                    "MATCH (ae:AlertEvent {event_id: $eid}) "
                    "MERGE (rogue:IPAddress {scoped_id: $rogue_sid}) "
                    "ON CREATE SET rogue.address = '10.99.0.99', rogue.routing_domain_id = $dom "
                    "CREATE (ae)-[:HAS_SOURCE]->(rogue)",
                    eid=alert_a.event_id,
                    rogue_sid=rogue_scoped_id,
                    dom=dom_a,
                ).consume()
            two_src = client.get(f"/api/v1/alert-events/{alert_a.event_id}", params={"routing_domain_id": dom_a})
            assert two_src.status_code == 500
            assert two_src.json() == {"detail": "Internal server error"}

            # 5. Single conflicting in-domain HAS_SOURCE (Scenario F: rogue 10.99.0.99 vs ae.src_ip 10.99.0.10) fails closed 500
            with live_driver.session() as session:
                session.run(
                    "MATCH (ae:AlertEvent {event_id: $eid})-[r:HAS_SOURCE]->(ip:IPAddress) "
                    "WHERE ip.scoped_id <> $rogue_sid DELETE r",
                    eid=alert_a.event_id,
                    rogue_sid=rogue_scoped_id,
                ).consume()
            conflict_src = client.get(f"/api/v1/alert-events/{alert_a.event_id}", params={"routing_domain_id": dom_a})
            assert conflict_src.status_code == 500
            assert conflict_src.json() == {"detail": "Internal server error"}

            # 6. Cross-domain HAS_ORIGINATOR on FlowObservation (Scenario E) fails closed 500
            with live_driver.session() as session:
                session.run(
                    "MATCH (fo:FlowObservation {observation_id: $oid})-[r:HAS_ORIGINATOR]->(:IPAddress) DELETE r "
                    "WITH fo MATCH (other_ip:IPAddress {scoped_id: $other_sid}) "
                    "CREATE (fo)-[:HAS_ORIGINATOR]->(other_ip)",
                    oid=flow_a.observation_id,
                    other_sid=flow_b.src_scoped_id,
                ).consume()
            cross_orig = client.get(f"/api/v1/flow-observations/{flow_a.observation_id}", params={"routing_domain_id": dom_a})
            assert cross_orig.status_code == 500
            assert cross_orig.json() == {"detail": "Internal server error"}

            # 7. Linked IPAddress missing required `address` property (Scenario G) fails closed 500
            with live_driver.session() as session:
                session.run(
                    "MATCH (ip:IPAddress {scoped_id: $sid}) REMOVE ip.address",
                    sid=flow_b.src_scoped_id,
                ).consume()
            missing_prop = client.get(f"/api/v1/flow-observations/{flow_b.observation_id}", params={"routing_domain_id": dom_b})
            assert missing_prop.status_code == 500
            assert missing_prop.json() == {"detail": "Internal server error"}
    finally:
        _cleanup_owned_entities(live_driver, **owned)


def test_e2e_06_v2_alert_event_triage_list_filters_pagination_and_unlinked_detail(
    live_driver,
    neo4j_test_config: Dict[str, str],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    """Phase 4F.2: Real Neo4j triage listing of linked + unlinked AlertEvents, filters, NULL ordering, pagination & unlinked detail."""
    scope = _make_run_scope()
    corp_domain = scope["corp_domain"]
    branch_domain = scope["branch_domain"]
    ruleset_ns = scope["ruleset_ns"]

    _assert_domains_and_rulesets_clean(live_driver, [corp_domain, branch_domain], [ruleset_ns])
    _configure_env_for_cli_and_app(monkeypatch, neo4j_test_config)

    # Extra timezone-naive AlertEvent in corp_domain -> timestamp_epoch_ns=None, timestamp_epoch_decimal=None
    naive_eve = tmp_path / "corp_naive_eve.jsonl"
    naive_eve.write_text(
        json.dumps(
            {
                "timestamp": "2026-11-23T12:00:00",
                "flow_id": 8810999,
                "in_iface": "eth0",
                "event_type": "alert",
                "src_ip": "192.0.2.150",
                "src_port": 60123,
                "dest_ip": "198.51.100.150",
                "dest_port": 9443,
                "proto": "TCP",
                "alert": {
                    "action": "allowed",
                    "gid": 1,
                    "signature_id": 9100999,
                    "rev": 1,
                    "signature": "SYNTHETIC Timezone-Naive Null-NS Event",
                    "category": "Misc activity",
                    "severity": 1,
                },
            }
        )
        + "\n",
        encoding="utf-8",
    )

    corp_flows, _ = parse_zeek_conn_file(
        _DEMO_DIR / "corp_conn.log.jsonl",
        sensor_id=_ZEEK_SENSOR,
        routing_domain_id=corp_domain,
        source_provenance="phase4f2-corp-zeek",
    )
    branch_flows, _ = parse_zeek_conn_file(
        _DEMO_DIR / "branch_conn.log.jsonl",
        sensor_id="zeek-branch-01",
        routing_domain_id=branch_domain,
        source_provenance="phase4f2-branch-zeek",
    )
    corp_alerts, _ = parse_suricata_eve_alert_file(
        _DEMO_DIR / "corp_eve.jsonl",
        sensor_id=_SURICATA_SENSOR,
        ruleset_namespace=ruleset_ns,
        log_source_id="corp-eve-demo-01",
        routing_domain_id=corp_domain,
        source_provenance="phase4f2-corp-eve",
    )
    naive_alerts, _ = parse_suricata_eve_alert_file(
        naive_eve,
        sensor_id=_SURICATA_SENSOR,
        ruleset_namespace=ruleset_ns,
        log_source_id="corp-naive-eve-01",
        routing_domain_id=corp_domain,
        source_provenance="phase4f2-corp-naive-eve",
    )
    branch_alerts, _ = parse_suricata_eve_alert_file(
        _DEMO_DIR / "branch_eve.jsonl",
        sensor_id="suricata-branch-01",
        ruleset_namespace=ruleset_ns,
        log_source_id="branch-eve-demo-01",
        routing_domain_id=branch_domain,
        source_provenance="phase4f2-branch-eve",
    )
    all_alerts = corp_alerts + naive_alerts + branch_alerts
    owned = _collect_owned_ids(
        flows=corp_flows + branch_flows,
        alerts=all_alerts,
        domains=[corp_domain, branch_domain],
    )

    alert_a = next(a for a in corp_alerts if a.sid == 9100001)  # linked (STRONG)
    alert_b = next(a for a in corp_alerts if a.sid == 9100002)  # unlinked (AMBIGUOUS)
    alert_naive = naive_alerts[0]  # unlinked + null ns

    try:
        ingest_zeek_conn_file(
            _DEMO_DIR / "corp_conn.log.jsonl",
            sensor_id=_ZEEK_SENSOR,
            routing_domain_id=corp_domain,
            source_provenance="phase4f2-corp-zeek",
            driver=live_driver,
        )
        ingest_zeek_conn_file(
            _DEMO_DIR / "branch_conn.log.jsonl",
            sensor_id="zeek-branch-01",
            routing_domain_id=branch_domain,
            source_provenance="phase4f2-branch-zeek",
            driver=live_driver,
        )
        ingest_suricata_eve_file(
            _DEMO_DIR / "corp_eve.jsonl",
            sensor_id=_SURICATA_SENSOR,
            ruleset_namespace=ruleset_ns,
            log_source_id="corp-eve-demo-01",
            routing_domain_id=corp_domain,
            source_provenance="phase4f2-corp-eve",
            driver=live_driver,
        )
        ingest_suricata_eve_file(
            naive_eve,
            sensor_id=_SURICATA_SENSOR,
            ruleset_namespace=ruleset_ns,
            log_source_id="corp-naive-eve-01",
            routing_domain_id=corp_domain,
            source_provenance="phase4f2-corp-naive-eve",
            driver=live_driver,
        )
        ingest_suricata_eve_file(
            _DEMO_DIR / "branch_eve.jsonl",
            sensor_id="suricata-branch-01",
            ruleset_namespace=ruleset_ns,
            log_source_id="branch-eve-demo-01",
            routing_domain_id=branch_domain,
            source_provenance="phase4f2-branch-eve",
            driver=live_driver,
        )

        # Run genuine Phase 4B correlation on both domains (never fabricate CORRELATED_WITH edges)
        corr_corp = run_alert_flow_correlation(routing_domain_id=corp_domain, driver=live_driver)
        assert corr_corp.correlations_created == 3
        corr_branch = run_alert_flow_correlation(routing_domain_id=branch_domain, driver=live_driver)
        assert corr_branch.correlations_created == 1

        snapshot_before_reads = _snapshot_demo_graph(
            live_driver, [corp_domain, branch_domain], [ruleset_ns]
        )

        with TestClient(create_app()) as client:
            # 1. Domain list in corp includes all 6 events: 3 linked + 3 unlinked (including NULL ns last)
            corp_list_res = client.get(
                "/api/v1/alert-events",
                params={"routing_domain_id": corp_domain, "limit": 50, "offset": 0},
            )
            assert corp_list_res.status_code == 200
            corp_body = corp_list_res.json()
            assert corp_body["total"] == 6
            corp_items = corp_body["items"]
            assert len(corp_items) == 6
            # Both alert_a (sub-nanosecond decimal) and alert_naive (timezone-naive) have
            # timestamp_epoch_ns=None and therefore order last (NULLS LAST) by event_id ASC.
            assert [i["event_id"] for i in corp_items[-2:]] == sorted(
                [alert_a.event_id, alert_naive.event_id]
            )
            by_id = {item["event_id"]: item for item in corp_items}
            assert by_id[alert_naive.event_id]["timestamp_epoch_decimal"] is None
            assert by_id[alert_naive.event_id]["has_persisted_correlation"] is False
            assert by_id[alert_a.event_id]["has_persisted_correlation"] is True
            assert by_id[alert_b.event_id]["has_persisted_correlation"] is False
            assert by_id[alert_a.event_id]["timestamp_epoch_decimal"] == "1795428002.123456789123"
            assert all("timestamp_epoch_ns" not in item for item in corp_items)

            # 2. Branch domain isolation & sensor_id filter
            branch_res = client.get(
                "/api/v1/alert-events",
                params={"routing_domain_id": branch_domain, "sensor_id": "SURICATA-BRANCH-01"},
            )
            assert branch_res.status_code == 200
            branch_body = branch_res.json()
            assert branch_body["total"] == 2
            assert {i["sid"] for i in branch_body["items"]} == {9100003, 9100006}
            assert {i["sid"]: i["has_persisted_correlation"] for i in branch_body["items"]} == {
                9100003: True,
                9100006: False,
            }

            # 3. Severity and SID filters
            sev_res = client.get(
                "/api/v1/alert-events",
                params={"routing_domain_id": corp_domain, "severity": 2, "sid": 9100002},
            )
            assert sev_res.status_code == 200
            assert sev_res.json()["total"] == 1
            assert sev_res.json()["items"][0]["event_id"] == alert_b.event_id

            # 4. Timestamp range filter excludes NULL timestamp_epoch_ns & matches inclusive bounds
            b_ns = decimal_epoch_to_ns(alert_b.timestamp_epoch_decimal, "timestamp_epoch_decimal")
            assert b_ns is not None
            time_res = client.get(
                "/api/v1/alert-events",
                params={
                    "routing_domain_id": corp_domain,
                    "start_epoch_ns": b_ns,
                    "end_epoch_ns": b_ns,
                },
            )
            assert time_res.status_code == 200
            assert time_res.json()["total"] == 1
            assert time_res.json()["items"][0]["event_id"] == alert_b.event_id

            wide_time_res = client.get(
                "/api/v1/alert-events",
                params={
                    "routing_domain_id": corp_domain,
                    "start_epoch_ns": 0,
                    "end_epoch_ns": 2_000_000_000_000_000_000,
                },
            )
            assert wide_time_res.status_code == 200
            wide_ids = {i["event_id"] for i in wide_time_res.json()["items"]}
            assert wide_time_res.json()["total"] == 4
            assert alert_a.event_id not in wide_ids
            assert alert_naive.event_id not in wide_ids

            # 5. Deterministic pagination across pages
            p1 = client.get(
                "/api/v1/alert-events",
                params={"routing_domain_id": corp_domain, "limit": 2, "offset": 0},
            ).json()
            p2 = client.get(
                "/api/v1/alert-events",
                params={"routing_domain_id": corp_domain, "limit": 2, "offset": 2},
            ).json()
            p3 = client.get(
                "/api/v1/alert-events",
                params={"routing_domain_id": corp_domain, "limit": 2, "offset": 4},
            ).json()
            paged_ids = [i["event_id"] for page in (p1, p2, p3) for i in page["items"]]
            assert paged_ids == [i["event_id"] for i in corp_items]

            # 6. Open Phase 4F.1 detail API independently for unlinked AlertEvent (sid=9100002)
            unlinked_detail_res = client.get(
                f"/api/v1/alert-events/{alert_b.event_id}",
                params={"routing_domain_id": corp_domain},
            )
            assert unlinked_detail_res.status_code == 200
            unlinked_detail = unlinked_detail_res.json()
            assert unlinked_detail["event_id"] == alert_b.event_id
            assert unlinked_detail["sid"] == 9100002
            assert unlinked_detail["signature"] == "SYNTHETIC Demo Ambiguous Dual Flow Probe"
            assert unlinked_detail["engine"] == "suricata"
            assert unlinked_detail["flow_id"] == "8810002"
            assert unlinked_detail["timestamp_epoch_decimal"] == format_canonical_decimal(
                alert_b.timestamp_epoch_decimal
            )
            assert "timestamp_epoch_ns" not in unlinked_detail

        # Confirm zero graph or schema mutations during GET triage & detail requests
        assert (
            _snapshot_demo_graph(live_driver, [corp_domain, branch_domain], [ruleset_ns])
            == snapshot_before_reads
        )
    finally:
        _cleanup_owned_entities(live_driver, **owned)


def test_e2e_07_v2_alert_triage_source_type_cross_domain_edge_and_corrupt_node_isolation(
    live_driver,
    neo4j_test_config: Dict[str, str],
    monkeypatch: pytest.MonkeyPatch,
):
    """Live Neo4j regression: source_type filtering, cross-domain/non-Zeek CORRELATED_WITH exclusion, unverified_incomplete presence, and corrupt node fail-closed 500."""
    scope = _make_run_scope()
    corp_domain = scope["corp_domain"]
    branch_domain = scope["branch_domain"]
    ruleset_ns = scope["ruleset_ns"]

    _assert_domains_and_rulesets_clean(live_driver, [corp_domain, branch_domain], [ruleset_ns])
    _configure_env_for_cli_and_app(monkeypatch, neo4j_test_config)

    corp_flows, _ = parse_zeek_conn_file(
        _DEMO_DIR / "corp_conn.log.jsonl",
        sensor_id=_ZEEK_SENSOR,
        routing_domain_id=corp_domain,
        source_provenance="phase4f2-rev-corp-zeek",
    )
    rival_flows, _ = parse_zeek_conn_file(
        _DEMO_DIR / "corp_stale_rival_conn.log.jsonl",
        sensor_id=_ZEEK_SENSOR,
        routing_domain_id=corp_domain,
        source_provenance="phase4f2-rev-corp-rival",
    )
    branch_flows, _ = parse_zeek_conn_file(
        _DEMO_DIR / "branch_conn.log.jsonl",
        sensor_id="zeek-branch-01",
        routing_domain_id=branch_domain,
        source_provenance="phase4f2-rev-branch-zeek",
    )
    corp_alerts, _ = parse_suricata_eve_alert_file(
        _DEMO_DIR / "corp_eve.jsonl",
        sensor_id=_SURICATA_SENSOR,
        ruleset_namespace=ruleset_ns,
        log_source_id="corp-eve-rev-01",
        routing_domain_id=corp_domain,
        source_provenance="phase4f2-rev-corp-eve",
    )
    branch_alerts, _ = parse_suricata_eve_alert_file(
        _DEMO_DIR / "branch_eve.jsonl",
        sensor_id="suricata-branch-01",
        ruleset_namespace=ruleset_ns,
        log_source_id="branch-eve-rev-01",
        routing_domain_id=branch_domain,
        source_provenance="phase4f2-rev-branch-eve",
    )

    owned = _collect_owned_ids(
        flows=corp_flows + rival_flows + branch_flows,
        alerts=corp_alerts + branch_alerts,
        domains=[corp_domain, branch_domain],
    )
    synthetic_snort_event_id = hashlib.sha256(f"snort:{scope['tag']}".encode("utf-8")).hexdigest()
    synthetic_non_zeek_obs_id = hashlib.sha256(f"tshark:{scope['tag']}".encode("utf-8")).hexdigest()
    owned["event_ids"] = sorted(set(owned["event_ids"] + [synthetic_snort_event_id]))
    owned["obs_ids"] = sorted(set(owned["obs_ids"] + [synthetic_non_zeek_obs_id]))

    alert_b = next(a for a in corp_alerts if a.sid == 9100002)  # unlinked AMBIGUOUS
    alert_d = next(a for a in corp_alerts if a.sid == 9100004)  # unlinked REJECTED
    alert_ef = next(a for a in corp_alerts if a.sid == 9100005)  # will become unverified_incomplete
    branch_flow = branch_flows[0]

    try:
        ingest_zeek_conn_file(
            _DEMO_DIR / "corp_conn.log.jsonl",
            sensor_id=_ZEEK_SENSOR,
            routing_domain_id=corp_domain,
            source_provenance="phase4f2-rev-corp-zeek",
            driver=live_driver,
        )
        ingest_zeek_conn_file(
            _DEMO_DIR / "branch_conn.log.jsonl",
            sensor_id="zeek-branch-01",
            routing_domain_id=branch_domain,
            source_provenance="phase4f2-rev-branch-zeek",
            driver=live_driver,
        )
        ingest_suricata_eve_file(
            _DEMO_DIR / "corp_eve.jsonl",
            sensor_id=_SURICATA_SENSOR,
            ruleset_namespace=ruleset_ns,
            log_source_id="corp-eve-rev-01",
            routing_domain_id=corp_domain,
            source_provenance="phase4f2-rev-corp-eve",
            driver=live_driver,
        )
        ingest_suricata_eve_file(
            _DEMO_DIR / "branch_eve.jsonl",
            sensor_id="suricata-branch-01",
            ruleset_namespace=ruleset_ns,
            log_source_id="branch-eve-rev-01",
            routing_domain_id=branch_domain,
            source_provenance="phase4f2-rev-branch-eve",
            driver=live_driver,
        )

        # Create genuine verified links, then produce one genuine unverified_incomplete edge on alert_ef
        run_alert_flow_correlation(routing_domain_id=corp_domain, driver=live_driver)
        ingest_zeek_conn_file(
            _DEMO_DIR / "corp_stale_rival_conn.log.jsonl",
            sensor_id=_ZEEK_SENSOR,
            routing_domain_id=corp_domain,
            source_provenance="phase4f2-rev-corp-rival",
            driver=live_driver,
        )
        inc_res = run_alert_flow_correlation(
            policy=CorrelationPolicy(candidate_cap=1),
            event_ids=[alert_ef.event_id],
            driver=live_driver,
        )
        assert inc_res.incomplete_evaluations == 1

        # Inject: (1) non-Suricata AlertEvent in corp_domain, (2) cross-domain CORRELATED_WITH on alert_b,
        # (3) non-Zeek FlowObservation CORRELATED_WITH on alert_d
        with live_driver.session() as session:
            session.run(
                """
                CREATE (sn:AlertEvent {
                    event_id: $snort_eid,
                    routing_domain_id: $corp_dom,
                    source_type: 'snort',
                    sensor_id: 'snort-01',
                    sid: 9999001,
                    severity: 1,
                    src_ip: '192.0.2.10',
                    dst_ip: '198.51.100.20',
                    src_scoped_id: $corp_dom + '#192.0.2.10',
                    dst_scoped_id: $corp_dom + '#198.51.100.20',
                    timestamp_source: '2026-11-23T10:00:00+0000',
                    timestamp_epoch_decimal: '1795428000',
                    timestamp_epoch_ns: 1795428000000000000
                })
                CREATE (tfo:FlowObservation {
                    observation_id: $non_zeek_oid,
                    routing_domain_id: $corp_dom,
                    source_type: 'tshark'
                })
                WITH tfo
                MATCH (ab:AlertEvent {event_id: $alert_b_eid}),
                      (bf:FlowObservation {observation_id: $branch_oid}),
                      (ad:AlertEvent {event_id: $alert_d_eid})
                CREATE (ab)-[:CORRELATED_WITH {routing_domain_id: $branch_dom, verification_status: 'verified'}]->(bf)
                CREATE (ad)-[:CORRELATED_WITH {routing_domain_id: $corp_dom, verification_status: 'verified'}]->(tfo)
                """,
                snort_eid=synthetic_snort_event_id,
                non_zeek_oid=synthetic_non_zeek_obs_id,
                corp_dom=corp_domain,
                branch_dom=branch_domain,
                alert_b_eid=alert_b.event_id,
                branch_oid=branch_flow.observation_id,
                alert_d_eid=alert_d.event_id,
            ).consume()

        with TestClient(create_app(), raise_server_exceptions=False) as client:
            res = client.get("/api/v1/alert-events", params={"routing_domain_id": corp_domain})
            assert res.status_code == 200
            body = res.json()
            # Must exclude the non-Suricata snort AlertEvent -> exactly 5 Suricata alerts
            assert body["total"] == 5
            by_id = {item["event_id"]: item for item in body["items"]}
            assert synthetic_snort_event_id not in by_id
            # Cross-domain CORRELATED_WITH on alert_b & non-Zeek edge on alert_d MUST report False
            assert by_id[alert_b.event_id]["has_persisted_correlation"] is False
            assert by_id[alert_d.event_id]["has_persisted_correlation"] is False
            # Genuine in-domain unverified_incomplete edge on alert_ef reports True (persisted link exists)
            assert by_id[alert_ef.event_id]["has_persisted_correlation"] is True

            # Corrupt persisted src_scoped_id on alert_b -> list must fail closed with sanitized HTTP 500
            with live_driver.session() as session:
                session.run(
                    "MATCH (ae:AlertEvent {event_id: $eid}) SET ae.src_scoped_id = 'wrong-domain#10.0.0.99'",
                    eid=alert_b.event_id,
                ).consume()
            corrupt_scoped_res = client.get(
                "/api/v1/alert-events",
                params={"routing_domain_id": corp_domain, "sid": 9100002},
            )
            assert corrupt_scoped_res.status_code == 500
            assert corrupt_scoped_res.json() == {"detail": "Internal server error"}

            # Restore src_scoped_id, corrupt timestamp_epoch_ns vs timestamp_epoch_decimal -> HTTP 500
            with live_driver.session() as session:
                session.run(
                    "MATCH (ae:AlertEvent {event_id: $eid}) "
                    "SET ae.src_scoped_id = $good_scoped, ae.timestamp_epoch_ns = 1",
                    eid=alert_b.event_id,
                    good_scoped=alert_b.src_scoped_id,
                ).consume()
            corrupt_ts_res = client.get(
                "/api/v1/alert-events",
                params={"routing_domain_id": corp_domain, "sid": 9100002},
            )
            assert corrupt_ts_res.status_code == 500
            assert corrupt_ts_res.json() == {"detail": "Internal server error"}
    finally:
        _cleanup_owned_entities(live_driver, **owned)


def test_e2e_08_v2_alert_investigation_graph_live_neo4j(
    live_driver,
    neo4j_test_config: Dict[str, str],
    monkeypatch: pytest.MonkeyPatch,
):
    """Live Neo4j Phase 4G.1 validation: alert-centered V2 graph, domain/source isolation, unverified lifecycle, unlinked rendering, duplicate/corrupt safety, bounded cap, and read-only immutability."""
    scope = _make_run_scope()
    corp_domain = scope["corp_domain"]
    branch_domain = scope["branch_domain"]
    ruleset_ns = scope["ruleset_ns"]

    _assert_domains_and_rulesets_clean(live_driver, [corp_domain, branch_domain], [ruleset_ns])
    _configure_env_for_cli_and_app(monkeypatch, neo4j_test_config)

    corp_flows, _ = parse_zeek_conn_file(
        _DEMO_DIR / "corp_conn.log.jsonl",
        sensor_id=_ZEEK_SENSOR,
        routing_domain_id=corp_domain,
        source_provenance="phase4g1-corp-zeek",
    )
    rival_flows, _ = parse_zeek_conn_file(
        _DEMO_DIR / "corp_stale_rival_conn.log.jsonl",
        sensor_id=_ZEEK_SENSOR,
        routing_domain_id=corp_domain,
        source_provenance="phase4g1-corp-rival",
    )
    branch_flows, _ = parse_zeek_conn_file(
        _DEMO_DIR / "branch_conn.log.jsonl",
        sensor_id="zeek-branch-01",
        routing_domain_id=branch_domain,
        source_provenance="phase4g1-branch-zeek",
    )
    corp_alerts, _ = parse_suricata_eve_alert_file(
        _DEMO_DIR / "corp_eve.jsonl",
        sensor_id=_SURICATA_SENSOR,
        ruleset_namespace=ruleset_ns,
        log_source_id="corp-eve-4g1-01",
        routing_domain_id=corp_domain,
        source_provenance="phase4g1-corp-eve",
    )
    branch_alerts, _ = parse_suricata_eve_alert_file(
        _DEMO_DIR / "branch_eve.jsonl",
        sensor_id="suricata-branch-01",
        ruleset_namespace=ruleset_ns,
        log_source_id="branch-eve-4g1-01",
        routing_domain_id=branch_domain,
        source_provenance="phase4g1-branch-eve",
    )

    owned = _collect_owned_ids(
        flows=corp_flows + rival_flows + branch_flows,
        alerts=corp_alerts + branch_alerts,
        domains=[corp_domain, branch_domain],
    )
    non_zeek_obs_id = hashlib.sha256(f"tshark-4g1:{scope['tag']}".encode("utf-8")).hexdigest()
    owned["obs_ids"] = sorted(set(owned["obs_ids"] + [non_zeek_obs_id]))

    alert_a = next(a for a in corp_alerts if a.sid == 9100001)  # Scenario A (STRONG)
    alert_b = next(a for a in corp_alerts if a.sid == 9100002)  # Scenario B (AMBIGUOUS, unlinked)
    alert_c1 = next(a for a in corp_alerts if a.sid == 9100003)  # STRONG
    alert_d = next(a for a in corp_alerts if a.sid == 9100004)  # REJECTED, unlinked
    alert_ef = next(a for a in corp_alerts if a.sid == 9100005)  # will become unverified_incomplete
    flow_a = next(f for f in corp_flows if f.zeek_uid == "CDemoCorpStrong01")
    branch_flow = branch_flows[0]

    try:
        ingest_zeek_conn_file(
            _DEMO_DIR / "corp_conn.log.jsonl",
            sensor_id=_ZEEK_SENSOR,
            routing_domain_id=corp_domain,
            source_provenance="phase4g1-corp-zeek",
            driver=live_driver,
        )
        ingest_zeek_conn_file(
            _DEMO_DIR / "branch_conn.log.jsonl",
            sensor_id="zeek-branch-01",
            routing_domain_id=branch_domain,
            source_provenance="phase4g1-branch-zeek",
            driver=live_driver,
        )
        ingest_suricata_eve_file(
            _DEMO_DIR / "corp_eve.jsonl",
            sensor_id=_SURICATA_SENSOR,
            ruleset_namespace=ruleset_ns,
            log_source_id="corp-eve-4g1-01",
            routing_domain_id=corp_domain,
            source_provenance="phase4g1-corp-eve",
            driver=live_driver,
        )
        ingest_suricata_eve_file(
            _DEMO_DIR / "branch_eve.jsonl",
            sensor_id="suricata-branch-01",
            ruleset_namespace=ruleset_ns,
            log_source_id="branch-eve-4g1-01",
            routing_domain_id=branch_domain,
            source_provenance="phase4g1-branch-eve",
            driver=live_driver,
        )

        # Persist real STRONG correlations, then mark alert_ef unverified_incomplete
        run_alert_flow_correlation(routing_domain_id=corp_domain, driver=live_driver)
        run_alert_flow_correlation(routing_domain_id=branch_domain, driver=live_driver)
        ingest_zeek_conn_file(
            _DEMO_DIR / "corp_stale_rival_conn.log.jsonl",
            sensor_id=_ZEEK_SENSOR,
            routing_domain_id=corp_domain,
            source_provenance="phase4g1-corp-rival",
            driver=live_driver,
        )
        inc = run_alert_flow_correlation(
            policy=CorrelationPolicy(candidate_cap=1),
            event_ids=[alert_ef.event_id],
            driver=live_driver,
        )
        assert inc.incomplete_evaluations == 1

        snapshot_before_reads = _snapshot_demo_graph(
            live_driver, [corp_domain, branch_domain], [ruleset_ns]
        )

        with TestClient(create_app(), raise_server_exceptions=False) as client:
            # 1. Scenario A: Real STRONG edge graph with exact properties & strict containment
            res_a1 = client.get(
                f"/api/v1/graph/v2/alert-events/{alert_a.event_id}",
                params={"routing_domain_id": corp_domain},
            )
            assert res_a1.status_code == 200
            body_a = res_a1.json()
            assert body_a["center_event_id"] == alert_a.event_id
            assert body_a["center_node_id"] == f"alert:{alert_a.event_id}"
            assert body_a["routing_domain_id"] == corp_domain
            assert body_a["returned_correlations"] == 1
            assert body_a["total_matching_correlations"] == 1
            assert body_a["hidden_unverified_correlations"] == 0
            assert body_a["has_more_correlations"] is False

            # Only 1 AlertEvent (no multi-hop expansion through shared IPs to other alerts!)
            alert_nodes = [n for n in body_a["nodes"] if n["type"] == "AlertEvent"]
            flow_nodes = [n for n in body_a["nodes"] if n["type"] == "FlowObservation"]
            ip_nodes = [n for n in body_a["nodes"] if n["type"] == "IPAddress"]
            rule_nodes = [n for n in body_a["nodes"] if n["type"] == "AlertDefinition"]
            assert len(alert_nodes) == 1
            assert len(flow_nodes) == 1
            assert flow_nodes[0]["observation_id"] == flow_a.observation_id
            assert flow_nodes[0]["zeek_uid"] == "CDemoCorpStrong01"
            assert {ip["address"] for ip in ip_nodes} == {"192.0.2.10", "198.51.100.20"}
            assert all(ip["routing_domain_id"] == corp_domain for ip in ip_nodes)
            assert len(rule_nodes) == 1
            assert rule_nodes[0]["sid"] == 9100001

            edge_types = [e["type"] for e in body_a["edges"]]
            assert edge_types.count("CORRELATED_WITH") == 1
            assert edge_types.count("HAS_SOURCE") == 1
            assert edge_types.count("HAS_DESTINATION") == 1
            assert edge_types.count("TRIGGERED_RULE") == 1
            assert edge_types.count("HAS_ORIGINATOR") == 1
            assert edge_types.count("HAS_RESPONDER") == 1

            corr_a = next(e for e in body_a["edges"] if e["type"] == "CORRELATED_WITH")
            assert corr_a["verification_status"] == "verified"
            assert corr_a["temporal_delta_decimal"] == "0"
            assert corr_a["used_decimal_fallback"] is True
            assert len(corr_a["evidence_digest"]) == 64

            raw_text = json.dumps(body_a)
            assert "elementId" not in raw_text
            assert "timestamp_epoch_ns" not in raw_text
            assert "start_epoch_ns" not in raw_text
            assert "end_epoch_ns" not in raw_text

            # Determinism across repeated reads
            res_a2 = client.get(
                f"/api/v1/graph/v2/alert-events/{alert_a.event_id}",
                params={"routing_domain_id": corp_domain},
            )
            assert res_a2.status_code == 200
            assert res_a2.json() == body_a

            # Wrong RoutingDomain -> 404 (no cross-domain resolution)
            assert (
                client.get(
                    f"/api/v1/graph/v2/alert-events/{alert_a.event_id}",
                    params={"routing_domain_id": branch_domain},
                ).status_code
                == 404
            )

            # 2. Incomplete edge lifecycle on alert_ef
            ef_default = client.get(
                f"/api/v1/graph/v2/alert-events/{alert_ef.event_id}",
                params={"routing_domain_id": corp_domain},
            )
            assert ef_default.status_code == 200
            ef_default_body = ef_default.json()
            assert ef_default_body["returned_correlations"] == 0
            assert ef_default_body["total_matching_correlations"] == 0
            assert ef_default_body["hidden_unverified_correlations"] == 1
            assert [n for n in ef_default_body["nodes"] if n["type"] == "FlowObservation"] == []

            ef_inc = client.get(
                f"/api/v1/graph/v2/alert-events/{alert_ef.event_id}",
                params={"routing_domain_id": corp_domain, "include_unverified": "true"},
            )
            assert ef_inc.status_code == 200
            ef_inc_body = ef_inc.json()
            assert ef_inc_body["returned_correlations"] == 1
            assert ef_inc_body["hidden_unverified_correlations"] == 0
            corr_ef = next(e for e in ef_inc_body["edges"] if e["type"] == "CORRELATED_WITH")
            assert corr_ef["verification_status"] == "unverified_incomplete"
            assert corr_ef["last_incomplete_reason"] == "CANDIDATE_SET_TRUNCATED"

            # 3. Unlinked Scenario B AlertEvent renders endpoints & rule with 0 FlowObservations
            res_b = client.get(
                f"/api/v1/graph/v2/alert-events/{alert_b.event_id}",
                params={"routing_domain_id": corp_domain},
            )
            assert res_b.status_code == 200
            body_b = res_b.json()
            assert body_b["returned_correlations"] == 0
            assert body_b["hidden_unverified_correlations"] == 0
            assert body_b["has_more_correlations"] is False
            assert {n["type"] for n in body_b["nodes"]} == {"AlertEvent", "IPAddress", "AlertDefinition"}
            assert {e["type"] for e in body_b["edges"]} == {
                "HAS_SOURCE",
                "HAS_DESTINATION",
                "TRIGGERED_RULE",
            }

            # Verify zero graph/schema mutations occurred across all legitimate GET calls
            assert (
                _snapshot_demo_graph(live_driver, [corp_domain, branch_domain], [ruleset_ns])
                == snapshot_before_reads
            )

            # 4. Inject adversarial edge cases: cross-domain link, non-Zeek link, duplicate parallel edge + cap, corrupt status
            with live_driver.session() as session:
                session.run(
                    """
                    CREATE (tfo:FlowObservation {
                        observation_id: $non_zeek_oid,
                        routing_domain_id: $corp_dom,
                        source_type: 'tshark'
                    })
                    WITH tfo
                    MATCH (ab:AlertEvent {event_id: $ab_eid}),
                          (bf:FlowObservation {observation_id: $bf_oid}),
                          (ad:AlertEvent {event_id: $ad_eid}),
                          (ac1:AlertEvent {event_id: $ac1_eid})-[r1:CORRELATED_WITH]->(fc1:FlowObservation)
                    CREATE (ab)-[:CORRELATED_WITH {routing_domain_id: $branch_dom, verification_status: 'verified'}]->(bf)
                    CREATE (ad)-[:CORRELATED_WITH {routing_domain_id: $corp_dom, verification_status: 'verified'}]->(tfo)
                    CREATE (ac1)-[r2:CORRELATED_WITH]->(fc1)
                    SET r2 = properties(r1)
                    """,
                    non_zeek_oid=non_zeek_obs_id,
                    corp_dom=corp_domain,
                    branch_dom=branch_domain,
                    ab_eid=alert_b.event_id,
                    bf_oid=branch_flow.observation_id,
                    ad_eid=alert_d.event_id,
                    ac1_eid=alert_c1.event_id,
                ).consume()

            # Cross-domain & non-Zeek CORRELATED_WITH edges must be excluded cleanly
            assert (
                client.get(
                    f"/api/v1/graph/v2/alert-events/{alert_b.event_id}",
                    params={"routing_domain_id": corp_domain},
                ).json()["returned_correlations"]
                == 0
            )
            assert (
                client.get(
                    f"/api/v1/graph/v2/alert-events/{alert_d.event_id}",
                    params={"routing_domain_id": corp_domain},
                ).json()["returned_correlations"]
                == 0
            )

            # Duplicate parallel CORRELATED_WITH edges on alert_c1: both returned cleanly, single FlowObservation node, bounded cap works
            c1_all = client.get(
                f"/api/v1/graph/v2/alert-events/{alert_c1.event_id}",
                params={"routing_domain_id": corp_domain},
            )
            assert c1_all.status_code == 200
            c1_all_body = c1_all.json()
            assert c1_all_body["returned_correlations"] == 2
            assert c1_all_body["total_matching_correlations"] == 2
            assert c1_all_body["has_more_correlations"] is False
            assert len([n for n in c1_all_body["nodes"] if n["type"] == "FlowObservation"]) == 1
            corr_c1_ids = [e["id"] for e in c1_all_body["edges"] if e["type"] == "CORRELATED_WITH"]
            assert len(corr_c1_ids) == 2 and len(set(corr_c1_ids)) == 2

            c1_capped = client.get(
                f"/api/v1/graph/v2/alert-events/{alert_c1.event_id}",
                params={"routing_domain_id": corp_domain, "max_correlations": 1},
            )
            assert c1_capped.status_code == 200
            assert c1_capped.json()["returned_correlations"] == 1
            assert c1_capped.json()["total_matching_correlations"] == 2
            assert c1_capped.json()["has_more_correlations"] is True

            # Legacy NULL verification_status coalesces to 'verified' under Phase 4B contract
            with live_driver.session() as session:
                session.run(
                    "MATCH (ae:AlertEvent {event_id: $eid})-[r:CORRELATED_WITH]->(:FlowObservation) "
                    "REMOVE r.verification_status",
                    eid=alert_c1.event_id,
                ).consume()
            c1_legacy_null = client.get(
                f"/api/v1/graph/v2/alert-events/{alert_c1.event_id}",
                params={"routing_domain_id": corp_domain},
            )
            assert c1_legacy_null.status_code == 200
            legacy_corrs = [
                e for e in c1_legacy_null.json()["edges"] if e["type"] == "CORRELATED_WITH"
            ]
            assert len(legacy_corrs) == 2
            assert all(e["verification_status"] == "verified" for e in legacy_corrs)

            # Corrupt duplicate HAS_SOURCE edge on alert_d fails closed with sanitized HTTP 500
            with live_driver.session() as session:
                session.run(
                    "MATCH (ad:AlertEvent {event_id: $eid})-[:HAS_SOURCE]->(src:IPAddress) "
                    "CREATE (ad)-[:HAS_SOURCE]->(src)",
                    eid=alert_d.event_id,
                ).consume()
            dup_src_res = client.get(
                f"/api/v1/graph/v2/alert-events/{alert_d.event_id}",
                params={"routing_domain_id": corp_domain},
            )
            assert dup_src_res.status_code == 500
            assert dup_src_res.json() == {"detail": "Internal server error"}

            # Corrupt verification_status on alert_ef fails closed with sanitized HTTP 500
            with live_driver.session() as session:
                session.run(
                    "MATCH (ae:AlertEvent {event_id: $eid})-[r:CORRELATED_WITH]->(:FlowObservation) "
                    "SET r.verification_status = 'corrupted_status'",
                    eid=alert_ef.event_id,
                ).consume()
            corrupt_res = client.get(
                f"/api/v1/graph/v2/alert-events/{alert_ef.event_id}",
                params={"routing_domain_id": corp_domain},
            )
            assert corrupt_res.status_code == 500
            assert corrupt_res.json() == {"detail": "Internal server error"}
    finally:
        _cleanup_owned_entities(live_driver, **owned)

    # Confirm 0 residual test-owned entities remain after owned-only cleanup
    _assert_domains_and_rulesets_clean(live_driver, [corp_domain, branch_domain], [ruleset_ns])


def test_e2e_09_v2_demo_cli_lifecycle_idempotency_sentinel_and_collision_safety(
    live_driver,
    neo4j_test_config: Dict[str, str],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
):
    """Verify scripts/v2_demo.py seed, idempotency, read-only status, unverified mode, collisions, and owned cleanup."""
    import importlib.util
    from src.services.v2_demo_helpers import (
        DEMO_BRANCH_DOMAIN,
        DEMO_CORP_DOMAIN,
        DEMO_RULESET_NS,
        precompute_demo_bundle,
    )

    demo_cli_path = Path(__file__).resolve().parent.parent / "scripts" / "v2_demo.py"
    spec = importlib.util.spec_from_file_location("v2_demo_cli_e2e", demo_cli_path)
    assert spec is not None and spec.loader is not None
    v2_demo_mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(v2_demo_mod)

    _assert_domains_and_rulesets_clean(
        live_driver, [DEMO_CORP_DOMAIN, DEMO_BRANCH_DOMAIN], [DEMO_RULESET_NS]
    )
    _configure_env_for_cli_and_app(monkeypatch, neo4j_test_config)
    monkeypatch.setenv("V2_DEMO_ALLOW_DISPOSABLE_DB", "1")
    monkeypatch.delenv("NEO4J_DATABASE", raising=False)

    tag = uuid.uuid4().hex[:8]
    sentinel_domain = f"sentinel-domain-{tag}"
    sentinel_ip_scoped = f"{sentinel_domain}#10.77.0.1"
    sentinel_obs_id = hashlib.sha256(f"sentinel-obs-{tag}".encode("utf-8")).hexdigest()
    sentinel_tag = f"sentinel-{tag}"
    same_dom_ip_scoped = f"{DEMO_CORP_DOMAIN}#198.51.100.250"
    same_dom_obs_id = hashlib.sha256(f"same-dom-obs-{tag}".encode("utf-8")).hexdigest()
    same_dom_event_id = hashlib.sha256(f"same-dom-event-{tag}".encode("utf-8")).hexdigest()

    bundle = precompute_demo_bundle()
    shared_preexisting_def_id = bundle["alert_expectations"][bundle["scenario_a"].event_id][
        "alert_definition_id"
    ]
    shared_preexisting_def_exp = bundle["definition_expectations"][shared_preexisting_def_id]
    external_linked_def_id = bundle["alert_expectations"][bundle["scenario_b"].event_id][
        "alert_definition_id"
    ]
    demo_owned = {
        "event_ids": bundle["event_ids"],
        "obs_ids": bundle["all_obs_ids"],
        "def_ids": bundle["def_ids"],
        "scoped_ids": bundle["all_scoped_ids"],
        "domain_ids": bundle["domain_ids"],
    }
    manifest_path = tmp_path / ".v2_demo_manifest.json"
    manifest_backup = tmp_path / ".v2_demo_manifest.json.bak"

    def _run_cli(args: List[str]) -> tuple[int, Dict[str, Any]]:
        capsys.readouterr()
        rc = v2_demo_mod.main([*args, "--manifest-path", str(manifest_path), "--json"])
        captured = capsys.readouterr()
        return rc, json.loads(captured.out)

    try:
        # 1. Create unrelated cross-domain sentinel, SAME-DOMAIN unrelated V2 AlertEvent +
        # FlowObservation inside demo-v2-corp (which would correlate if seed did domain-wide
        # correlation), AND a pre-existing shared AlertDefinition node.
        with live_driver.session() as session:
            session.run(
                """
                CREATE (rd:RoutingDomain {domain_id: $sdom, name: 'Sentinel Domain'})
                CREATE (ip:IPAddress {scoped_id: $sip, address: '10.77.0.1', routing_domain_id: $sdom})
                CREATE (fo:FlowObservation {
                    observation_id: $soid,
                    routing_domain_id: $sdom,
                    source_type: 'zeek',
                    zeek_uid: 'CSentinel01',
                    payload_digest: $sdig
                })
                CREATE (ext:ExternalSentinel {tag: $stag})
                CREATE (ip)-[:IN_DOMAIN]->(rd)
                CREATE (fo)-[:HAS_ORIGINATOR]->(ip)

                MERGE (corp_rd:RoutingDomain {domain_id: $corp_dom})
                ON CREATE SET corp_rd.name = 'Preexisting Demo Corp Domain'
                CREATE (sd_ip:IPAddress {
                    scoped_id: $sd_ip,
                    address: '198.51.100.250',
                    routing_domain_id: $corp_dom
                })
                CREATE (sd_ip)-[:IN_DOMAIN]->(corp_rd)
                CREATE (sd_fo:FlowObservation {
                    observation_id: $sd_oid,
                    routing_domain_id: $corp_dom,
                    source_type: 'zeek',
                    sensor_id: 'zeek-sentinel-01',
                    zeek_uid: 'CSentinelSameDom01',
                    community_id: '1:sentinelSameDomExactMatch',
                    src_scoped_id: $sd_ip,
                    dst_scoped_id: $sd_ip,
                    protocol: 'TCP',
                    src_port: 40000,
                    dst_port: 443,
                    start_epoch_ns: 1795428000000000000,
                    end_epoch_ns: 1795428010000000000,
                    start_ts_decimal: '1795428000.0',
                    duration_decimal: '10.0',
                    payload_digest: $sd_fdig
                })
                CREATE (sd_fo)-[:HAS_ORIGINATOR]->(sd_ip)
                CREATE (sd_fo)-[:HAS_RESPONDER]->(sd_ip)
                CREATE (sd_ae:AlertEvent {
                    event_id: $sd_eid,
                    routing_domain_id: $corp_dom,
                    source_type: 'suricata',
                    sensor_id: 'suricata-sentinel-01',
                    community_id: '1:sentinelSameDomExactMatch',
                    src_scoped_id: $sd_ip,
                    dst_scoped_id: $sd_ip,
                    protocol: 'TCP',
                    src_port: 40000,
                    dst_port: 443,
                    sid: 9999901,
                    timestamp_epoch_ns: 1795428002000000000,
                    timestamp_epoch_decimal: '1795428002.0',
                    payload_digest: $sd_edig
                })
                CREATE (sd_ae)-[:HAS_SOURCE]->(sd_ip)
                CREATE (sd_ae)-[:HAS_DESTINATION]->(sd_ip)

                CREATE (pre_ad:AlertDefinition {
                    definition_id: $pre_def_id,
                    engine: $pre_engine,
                    ruleset_namespace: $pre_ns,
                    gid: $pre_gid,
                    sid: $pre_sid
                })
                """,
                sdom=sentinel_domain,
                sip=sentinel_ip_scoped,
                soid=sentinel_obs_id,
                sdig=hashlib.sha256(f"sentinel-dig-{tag}".encode("utf-8")).hexdigest(),
                stag=sentinel_tag,
                corp_dom=DEMO_CORP_DOMAIN,
                sd_ip=same_dom_ip_scoped,
                sd_oid=same_dom_obs_id,
                sd_fdig=hashlib.sha256(f"sd-fdig-{tag}".encode("utf-8")).hexdigest(),
                sd_eid=same_dom_event_id,
                sd_edig=hashlib.sha256(f"sd-edig-{tag}".encode("utf-8")).hexdigest(),
                pre_def_id=shared_preexisting_def_id,
                pre_engine=shared_preexisting_def_exp["engine"],
                pre_ns=shared_preexisting_def_exp["ruleset_namespace"],
                pre_gid=shared_preexisting_def_exp["gid"],
                pre_sid=shared_preexisting_def_exp["sid"],
            ).consume()

        # 2. Partial seed failure recovery in real Neo4j: fail step 3 (corp_suricata) after
        # Zeek flows were committed, verify incomplete manifest & status, then retry to convergence.
        orig_ingest_suri = v2_demo_mod.ingest_suricata_eve_file
        monkeypatch.setattr(
            v2_demo_mod,
            "ingest_suricata_eve_file",
            lambda *a, **kw: (_ for _ in ()).throw(RuntimeError("injected step 3 failure")),
        )
        try:
            rc_partial, partial_res = _run_cli(["seed"])
            assert rc_partial == 1
            assert partial_res["status"] == "error"
        finally:
            monkeypatch.setattr(v2_demo_mod, "ingest_suricata_eve_file", orig_ingest_suri)

        rc_partial_st, partial_st = _run_cli(["status"])
        assert rc_partial_st == 0
        assert partial_st["state"] == "partially_seeded"
        assert partial_st["counts"]["flow_observations"] == 8
        assert partial_st["counts"]["alert_events"] == 0

        # 3. Retry baseline seed -> converges cleanly to 8 flows, 7 alerts, 4 verified relationships
        rc_seed1, seed1 = _run_cli(["seed"])
        assert rc_seed1 == 0
        assert seed1["seed_mode"] == "baseline"
        assert seed1["counts"] == {
            "flow_observations": 8,
            "alert_events": 7,
            "alert_definitions": 6,
            "verified_correlations": 4,
            "unverified_incomplete_correlations": 0,
            "routing_domains": 2,
        }

        # Prove same-domain unrelated AlertEvent inside demo-v2-corp was NOT correlated by seed!
        with live_driver.session() as session:
            sd_corr_cnt = session.run(
                "MATCH (ae:AlertEvent {event_id: $eid})-[r:CORRELATED_WITH]->() RETURN count(r) AS cnt",
                eid=same_dom_event_id,
            ).single()["cnt"]
            assert sd_corr_cnt == 0

        # 4-5. Seed again -> idempotent (0 new nodes/edges)
        rc_seed2, seed2 = _run_cli(["seed"])
        assert rc_seed2 == 0
        assert seed2["counts"] == seed1["counts"]
        assert seed2["step_summaries"]["corp_zeek_created"] == 0
        assert seed2["step_summaries"]["branch_zeek_created"] == 0
        assert seed2["step_summaries"]["corp_suricata_created"] == 0
        assert seed2["step_summaries"]["branch_suricata_created"] == 0
        assert seed2["step_summaries"]["corp_correlations_created"] == 0
        assert seed2["step_summaries"]["branch_correlations_created"] == 0

        # 6-7. Read-only status keeps graph snapshot identical
        snap_before_status = _snapshot_demo_graph(
            live_driver, [DEMO_CORP_DOMAIN, DEMO_BRANCH_DOMAIN], [DEMO_RULESET_NS]
        )
        rc_st1, st1 = _run_cli(["status"])
        assert rc_st1 == 0
        assert st1["read_only"] is True
        assert st1["state"] == "seeded_baseline"
        assert st1["counts"]["flow_observations"] == 8
        assert st1["counts"]["alert_events"] == 7
        assert st1["counts"]["verified_correlations"] == 4
        assert (
            _snapshot_demo_graph(
                live_driver, [DEMO_CORP_DOMAIN, DEMO_BRANCH_DOMAIN], [DEMO_RULESET_NS]
            )
            == snap_before_status
        )

        # 8-10. Enable --include-unverified -> 9 flows, 7 alerts, 3 verified + 1 incomplete edge + Scenario IDs
        rc_unv1, unv1 = _run_cli(["seed", "--include-unverified"])
        assert rc_unv1 == 0
        assert unv1["seed_mode"] == "with_unverified"
        assert unv1["counts"] == {
            "flow_observations": 9,
            "alert_events": 7,
            "alert_definitions": 6,
            "verified_correlations": 3,
            "unverified_incomplete_correlations": 1,
            "routing_domains": 2,
        }
        assert unv1["step_summaries"]["incomplete_reason"] == "CANDIDATE_SET_TRUNCATED"
        assert unv1["scenarios"]["scenario_a_event_id"] == bundle["scenario_a"].event_id
        assert unv1["scenarios"]["scenario_b_event_id"] == bundle["scenario_b"].event_id
        assert unv1["scenarios"]["scenario_e_event_id"] == bundle["scenario_e"].event_id

        # Re-run seed --include-unverified idempotently (preserves unverified_incomplete edge)
        rc_unv2, unv2 = _run_cli(["seed", "--include-unverified"])
        assert rc_unv2 == 0
        assert unv2["counts"] == unv1["counts"]
        assert unv2["step_summaries"]["rival_zeek_created"] == 0

        rc_st2, st2 = _run_cli(["status"])
        assert rc_st2 == 0
        assert st2["state"] == "seeded_with_unverified"

        # Forged manifest (with recomputed valid SHA-256 checksum) targeting sentinel domain -> FAIL CLOSED
        from src.services.v2_demo_helpers import write_manifest_atomic as _write_manifest

        orig_manifest_bytes = manifest_path.read_bytes()
        try:
            forged_data = json.loads(orig_manifest_bytes.decode("utf-8"))
            forged_data["domain_ids"] = sorted(set(forged_data["domain_ids"]) | {sentinel_domain})
            _write_manifest(manifest_path, forged_data)
            rc_forged_clean, forged_clean = _run_cli(["cleanup"])
            assert rc_forged_clean == 1
            assert forged_clean["error_type"] == "DemoManifestError"

            # Manifest replay with mismatched neo4j_db_id -> FAIL CLOSED
            replay_data = json.loads(orig_manifest_bytes.decode("utf-8"))
            replay_data["neo4j_db_id"] = "replayed-other-container-uuid"
            _write_manifest(manifest_path, replay_data)
            rc_replay_clean, replay_clean = _run_cli(["cleanup"])
            assert rc_replay_clean == 1
            assert replay_clean["error_type"] == "DemoManifestError"
        finally:
            manifest_path.write_bytes(orig_manifest_bytes)

        # Collision & missing-manifest fail-closed checks
        manifest_path.rename(manifest_backup)
        try:
            rc_no_man_status, st_no_man = _run_cli(["status"])
            assert rc_no_man_status == 1
            assert st_no_man["state"] == "conflict"

            rc_no_man_cleanup, clean_no_man = _run_cli(["cleanup"])
            assert rc_no_man_cleanup == 1
            assert clean_no_man["status"] == "error"

            rc_no_man_seed, seed_no_man = _run_cli(["seed", "--include-unverified"])
            assert rc_no_man_seed == 1
            assert seed_no_man["status"] == "error"
        finally:
            manifest_backup.rename(manifest_path)

        # External relationship attached to demo AlertEvent -> status conflict & cleanup atomic abort (0 deletions)
        with live_driver.session() as session:
            session.run(
                """
                MATCH (ext:ExternalSentinel {tag: $stag})
                MATCH (ae:AlertEvent {event_id: $eid})
                CREATE (ext)-[:CUSTOM_ANNOTATION]->(ae)
                """,
                stag=sentinel_tag,
                eid=bundle["scenario_a"].event_id,
            ).consume()
        try:
            rc_ext_st, ext_st = _run_cli(["status"])
            assert rc_ext_st == 1
            assert ext_st["state"] == "conflict"

            rc_ext_clean, ext_clean = _run_cli(["cleanup"])
            assert rc_ext_clean == 1
            assert ext_clean["error_type"] == "DemoCollisionError"
            assert manifest_path.exists()
        finally:
            with live_driver.session() as session:
                session.run(
                    "MATCH (ext:ExternalSentinel {tag: $stag})-[r:CUSTOM_ANNOTATION]->(:AlertEvent) DELETE r",
                    stag=sentinel_tag,
                ).consume()

        # Corrupt digest on one demo FlowObservation -> status reports conflict & cleanup refuses deletion
        target_oid = bundle["flow_a"].observation_id
        orig_digest = bundle["flow_expectations"][target_oid]["payload_digest"]
        with live_driver.session() as session:
            session.run(
                "MATCH (fo:FlowObservation {observation_id: $oid}) SET fo.payload_digest = $bad",
                oid=target_oid,
                bad="f" * 64,
            ).consume()
        try:
            rc_bad_st, bad_st = _run_cli(["status"])
            assert rc_bad_st == 1
            assert bad_st["state"] == "conflict"

            rc_bad_clean, bad_clean = _run_cli(["cleanup"])
            assert rc_bad_clean == 1
            assert bad_clean["status"] == "error"
        finally:
            with live_driver.session() as session:
                session.run(
                    "MATCH (fo:FlowObservation {observation_id: $oid}) SET fo.payload_digest = $orig",
                    oid=target_oid,
                    orig=orig_digest,
                ).consume()

        # Attach an external relationship to a NON-preexisting demo AlertDefinition (Scenario B)
        # to prove cleanup NEVER uses DETACH DELETE on AlertDefinition and preserves it!
        with live_driver.session() as session:
            session.run(
                """
                MATCH (ext:ExternalSentinel {tag: $stag})
                MATCH (ad:AlertDefinition {definition_id: $did})
                CREATE (ext)-[:REFERENCES_RULE]->(ad)
                """,
                stag=sentinel_tag,
                did=external_linked_def_id,
            ).consume()

        # 11-13. Valid owned cleanup removes exact demo entities while preserving unrelated & shared nodes
        rc_clean1, clean1 = _run_cli(["cleanup"])
        assert rc_clean1 == 0
        assert clean1["already_clean"] is False
        assert clean1["manifest_removed"] is True
        assert clean1["deleted"]["alerts_deleted"] == 7
        assert clean1["deleted"]["flows_deleted"] == 9
        # 6 demo definitions minus 1 preexisting shared def (Scenario A) minus 1 externally referenced def (Scenario B) = 4
        assert clean1["deleted"]["definitions_deleted"] == 4
        # demo-v2-branch deleted; demo-v2-corp preserved (both preexisting AND still referenced by same-domain sentinel)
        assert clean1["deleted"]["domains_deleted"] == 1

        with live_driver.session() as session:
            sentinel_check = session.run(
                """
                OPTIONAL MATCH (rd:RoutingDomain {domain_id: $sdom})
                OPTIONAL MATCH (ip:IPAddress {scoped_id: $sip})
                OPTIONAL MATCH (fo:FlowObservation {observation_id: $soid})
                OPTIONAL MATCH (ext:ExternalSentinel {tag: $stag})
                OPTIONAL MATCH (sd_ae:AlertEvent {event_id: $sd_eid})
                OPTIONAL MATCH (sd_fo:FlowObservation {observation_id: $sd_oid})
                OPTIONAL MATCH (sd_ip:IPAddress {scoped_id: $sd_ip})
                OPTIONAL MATCH (corp_rd:RoutingDomain {domain_id: $corp_dom})
                OPTIONAL MATCH (pre_ad:AlertDefinition {definition_id: $pre_def_id})
                OPTIONAL MATCH (ext)-[ref_rel:REFERENCES_RULE]->(ext_ad:AlertDefinition {definition_id: $ext_def_id})
                RETURN count(DISTINCT rd) AS rd_cnt,
                       count(DISTINCT ip) AS ip_cnt,
                       count(DISTINCT fo) AS fo_cnt,
                       count(DISTINCT ext) AS ext_cnt,
                       count(DISTINCT sd_ae) AS sd_ae_cnt,
                       count(DISTINCT sd_fo) AS sd_fo_cnt,
                       count(DISTINCT sd_ip) AS sd_ip_cnt,
                       count(DISTINCT corp_rd) AS corp_rd_cnt,
                       count(DISTINCT pre_ad) AS pre_ad_cnt,
                       count(DISTINCT ref_rel) AS ext_ref_rel_cnt
                """,
                sdom=sentinel_domain,
                sip=sentinel_ip_scoped,
                soid=sentinel_obs_id,
                stag=sentinel_tag,
                sd_eid=same_dom_event_id,
                sd_oid=same_dom_obs_id,
                sd_ip=same_dom_ip_scoped,
                corp_dom=DEMO_CORP_DOMAIN,
                pre_def_id=shared_preexisting_def_id,
                ext_def_id=external_linked_def_id,
            ).single()
            assert sentinel_check["rd_cnt"] == 1
            assert sentinel_check["ip_cnt"] == 1
            assert sentinel_check["fo_cnt"] == 1
            assert sentinel_check["ext_cnt"] == 1
            assert sentinel_check["sd_ae_cnt"] == 1
            assert sentinel_check["sd_fo_cnt"] == 1
            assert sentinel_check["sd_ip_cnt"] == 1
            assert sentinel_check["corp_rd_cnt"] == 1
            assert sentinel_check["pre_ad_cnt"] == 1
            assert sentinel_check["ext_ref_rel_cnt"] == 1

        # 14-15. Repeat cleanup safely & verify status is empty
        rc_clean2, clean2 = _run_cli(["cleanup"])
        assert rc_clean2 == 0
        assert clean2["already_clean"] is True
        assert clean2["deleted"] == {
            "alerts_deleted": 0,
            "flows_deleted": 0,
            "definitions_deleted": 0,
            "ips_deleted": 0,
            "domains_deleted": 0,
        }
        rc_st3, st3 = _run_cli(["status"])
        assert rc_st3 == 0
        assert st3["state"] == "empty"
    finally:
        with live_driver.session() as session:
            session.run(
                """
                OPTIONAL MATCH (fo:FlowObservation {observation_id: $soid}) DETACH DELETE fo
                WITH 1 AS _
                OPTIONAL MATCH (ip:IPAddress {scoped_id: $sip}) DETACH DELETE ip
                WITH 1 AS _
                OPTIONAL MATCH (rd:RoutingDomain {domain_id: $sdom}) DETACH DELETE rd
                WITH 1 AS _
                OPTIONAL MATCH (sd_ae:AlertEvent {event_id: $sd_eid}) DETACH DELETE sd_ae
                WITH 1 AS _
                OPTIONAL MATCH (sd_fo:FlowObservation {observation_id: $sd_oid}) DETACH DELETE sd_fo
                WITH 1 AS _
                OPTIONAL MATCH (sd_ip:IPAddress {scoped_id: $sd_ip}) DETACH DELETE sd_ip
                WITH 1 AS _
                OPTIONAL MATCH (ext:ExternalSentinel {tag: $stag}) DETACH DELETE ext
                """,
                soid=sentinel_obs_id,
                sip=sentinel_ip_scoped,
                sdom=sentinel_domain,
                sd_eid=same_dom_event_id,
                sd_oid=same_dom_obs_id,
                sd_ip=same_dom_ip_scoped,
                stag=sentinel_tag,
            ).consume()
        _cleanup_owned_entities(live_driver, **demo_owned)
        _assert_domains_and_rulesets_clean(
            live_driver, [DEMO_CORP_DOMAIN, DEMO_BRANCH_DOMAIN], [DEMO_RULESET_NS]
        )


def test_e2e_10_v2_zeek_flow_triage_list_filters_isolation_and_integrity(
    live_driver,
    neo4j_test_config: Dict[str, str],
    monkeypatch: pytest.MonkeyPatch,
):
    """Phase 5C Live Neo4j Scenarios A-J: Zeek flow triage listing, filters, domain/source isolation, unlinked flows, and fail-closed integrity."""
    scope = _make_run_scope()
    corp_domain = scope["corp_domain"]
    branch_domain = scope["branch_domain"]
    ruleset_ns = scope["ruleset_ns"]

    _assert_domains_and_rulesets_clean(live_driver, [corp_domain, branch_domain], [ruleset_ns])
    _configure_env_for_cli_and_app(monkeypatch, neo4j_test_config)

    corp_flows, _ = parse_zeek_conn_file(
        _DEMO_DIR / "corp_conn.log.jsonl",
        sensor_id=_ZEEK_SENSOR,
        routing_domain_id=corp_domain,
        source_provenance="phase5c-corp-zeek",
    )
    rival_flows, _ = parse_zeek_conn_file(
        _DEMO_DIR / "corp_stale_rival_conn.log.jsonl",
        sensor_id=_ZEEK_SENSOR,
        routing_domain_id=corp_domain,
        source_provenance="phase5c-corp-rival-zeek",
    )
    branch_flows, _ = parse_zeek_conn_file(
        _DEMO_DIR / "branch_conn.log.jsonl",
        sensor_id="zeek-branch-01",
        routing_domain_id=branch_domain,
        source_provenance="phase5c-branch-zeek",
    )
    corp_alerts, _ = parse_suricata_eve_alert_file(
        _DEMO_DIR / "corp_eve.jsonl",
        sensor_id=_SURICATA_SENSOR,
        ruleset_namespace=ruleset_ns,
        log_source_id="corp-eve-5c-01",
        routing_domain_id=corp_domain,
        source_provenance="phase5c-corp-eve",
    )
    branch_alerts, _ = parse_suricata_eve_alert_file(
        _DEMO_DIR / "branch_eve.jsonl",
        sensor_id="suricata-branch-01",
        ruleset_namespace=ruleset_ns,
        log_source_id="branch-eve-5c-01",
        routing_domain_id=branch_domain,
        source_provenance="phase5c-branch-eve",
    )

    flow_strong = next(f for f in corp_flows if f.zeek_uid == "CDemoCorpStrong01")
    flow_ambig_1 = next(f for f in corp_flows if f.zeek_uid == "CDemoCorpAmbig01")
    flow_ambig_2 = next(f for f in corp_flows if f.zeek_uid == "CDemoCorpAmbig02")
    flow_only_unlinked = next(f for f in corp_flows if f.zeek_uid == "CDemoCorpOnlyFlow01")
    flow_non_match = next(f for f in corp_flows if f.zeek_uid == "CDemoCorpNonMatchFlow")
    flow_lifecycle = next(f for f in corp_flows if f.zeek_uid == "CDemoCorpLifecycle01")
    flow_branch = next(f for f in branch_flows if f.zeek_uid == "CDemoBranchIsoFlow01")
    alert_ef = next(a for a in corp_alerts if a.sid == 9100005)

    non_zeek_obs_id = hashlib.sha256(f"phase5c-tshark-{scope['tag']}".encode("utf-8")).hexdigest()
    non_suri_event_id = hashlib.sha256(f"phase5c-snort-{scope['tag']}".encode("utf-8")).hexdigest()

    owned = _collect_owned_ids(
        flows=corp_flows + rival_flows + branch_flows,
        alerts=corp_alerts + branch_alerts,
        domains=[corp_domain, branch_domain],
    )
    owned["obs_ids"].append(non_zeek_obs_id)
    owned["event_ids"].append(non_suri_event_id)

    try:
        ingest_zeek_conn_file(
            _DEMO_DIR / "corp_conn.log.jsonl",
            sensor_id=_ZEEK_SENSOR,
            routing_domain_id=corp_domain,
            source_provenance="phase5c-corp-zeek",
            driver=live_driver,
        )
        ingest_zeek_conn_file(
            _DEMO_DIR / "branch_conn.log.jsonl",
            sensor_id="zeek-branch-01",
            routing_domain_id=branch_domain,
            source_provenance="phase5c-branch-zeek",
            driver=live_driver,
        )
        ingest_suricata_eve_file(
            _DEMO_DIR / "corp_eve.jsonl",
            sensor_id=_SURICATA_SENSOR,
            ruleset_namespace=ruleset_ns,
            log_source_id="corp-eve-5c-01",
            routing_domain_id=corp_domain,
            source_provenance="phase5c-corp-eve",
            driver=live_driver,
        )
        ingest_suricata_eve_file(
            _DEMO_DIR / "branch_eve.jsonl",
            sensor_id="suricata-branch-01",
            ruleset_namespace=ruleset_ns,
            log_source_id="branch-eve-5c-01",
            routing_domain_id=branch_domain,
            source_provenance="phase5c-branch-eve",
            driver=live_driver,
        )

        run_alert_flow_correlation(routing_domain_id=corp_domain, driver=live_driver)
        run_alert_flow_correlation(routing_domain_id=branch_domain, driver=live_driver)
        ingest_zeek_conn_file(
            _DEMO_DIR / "corp_stale_rival_conn.log.jsonl",
            sensor_id=_ZEEK_SENSOR,
            routing_domain_id=corp_domain,
            source_provenance="phase5c-corp-rival-zeek",
            driver=live_driver,
        )
        inc = run_alert_flow_correlation(
            policy=CorrelationPolicy(candidate_cap=1),
            event_ids=[alert_ef.event_id],
            driver=live_driver,
        )
        assert inc.incomplete_evaluations == 1

        snapshot_before_reads = _snapshot_demo_graph(
            live_driver, [corp_domain, branch_domain], [ruleset_ns]
        )

        with TestClient(create_app(), raise_server_exceptions=False) as client:
            # A, B, C: Corp domain lists 8 flows (2 verified + 1 unverified_incomplete + 5 unlinked)
            corp_list_res = client.get(
                "/api/v1/flow-observations",
                params={"routing_domain_id": corp_domain},
            )
            assert corp_list_res.status_code == 200
            corp_body = corp_list_res.json()
            assert corp_body["total"] == 8
            assert corp_body["limit"] == 50
            assert corp_body["offset"] == 0
            items_by_uid = {item["zeek_uid"]: item for item in corp_body["items"]}
            assert len(items_by_uid) == 8

            # Scenario A: Verified correlated flow
            assert items_by_uid["CDemoCorpStrong01"]["has_persisted_correlation"] is True
            assert items_by_uid["CDemoCorpStrong01"]["start_epoch_decimal"] == "1795428000.123456789"
            assert items_by_uid["CDemoCorpStrong01"]["duration_decimal"] == "10"

            # Scenario B: Uncorrelated flows remain fully discoverable with False flag
            assert items_by_uid["CDemoCorpOnlyFlow01"]["has_persisted_correlation"] is False
            assert items_by_uid["CDemoCorpNonMatchFlow"]["has_persisted_correlation"] is False
            assert items_by_uid["CDemoCorpAmbig01"]["has_persisted_correlation"] is False
            assert items_by_uid["CDemoCorpAmbig02"]["has_persisted_correlation"] is False
            assert items_by_uid["CDemoCorpLifecycleRival02"]["has_persisted_correlation"] is False

            # Scenario C: unverified_incomplete edge counts neutrally as persisted edge presence (True)
            assert items_by_uid["CDemoCorpLifecycle01"]["has_persisted_correlation"] is True

            # Verify zero ns index exposure across all items
            assert all("start_epoch_ns" not in it and "end_epoch_ns" not in it for it in corp_body["items"])

            # Scenario D: Same IP 203.0.113.50 across corp vs branch remains strictly domain-isolated,
            # AND directional src_ip vs dst_ip is never swapped
            corp_203 = client.get(
                "/api/v1/flow-observations",
                params={"routing_domain_id": corp_domain, "src_ip": "203.0.113.50"},
            ).json()
            assert corp_203["total"] == 1
            assert corp_203["items"][0]["zeek_uid"] == "CDemoCorpIsoFlow01"
            assert corp_203["items"][0]["routing_domain_id"] == corp_domain

            branch_203 = client.get(
                "/api/v1/flow-observations",
                params={"routing_domain_id": branch_domain, "src_ip": "203.0.113.50"},
            ).json()
            assert branch_203["total"] == 1
            assert branch_203["items"][0]["zeek_uid"] == "CDemoBranchIsoFlow01"
            assert branch_203["items"][0]["routing_domain_id"] == branch_domain

            # Swapping src/dst direction for 203.0.113.50 as dst_ip must return 0 (never bidirectional!)
            swapped_dir = client.get(
                "/api/v1/flow-observations",
                params={"routing_domain_id": corp_domain, "dst_ip": "203.0.113.50"},
            ).json()
            assert swapped_dir["total"] == 0

            # Scenario E: Duplicate observations sharing flow_key & community_id remain distinct (total=2)
            assert flow_ambig_1.community_id is not None
            cid_ambig_res = client.get(
                "/api/v1/flow-observations",
                params={"routing_domain_id": corp_domain, "community_id": flow_ambig_1.community_id},
            ).json()
            assert cid_ambig_res["total"] == 2
            assert [it["zeek_uid"] for it in cid_ambig_res["items"]] == [
                "CDemoCorpAmbig01",
                "CDemoCorpAmbig02",
            ]

            # Protocol & sensor & exact inclusive start_epoch_ns filtering
            exact_ns_strong = decimal_epoch_to_ns(Decimal("1795428000.123456789"))
            filtered_ns = client.get(
                "/api/v1/flow-observations",
                params={
                    "routing_domain_id": corp_domain,
                    "sensor_id": _ZEEK_SENSOR,
                    "protocol": "tcp",
                    "start_epoch_ns": str(exact_ns_strong),
                    "end_epoch_ns": str(exact_ns_strong),
                },
            ).json()
            assert filtered_ns["total"] == 1
            assert filtered_ns["items"][0]["observation_id"] == flow_strong.observation_id

            # Scenario G: Pagination boundaries across 8 corp flows (limit=3 -> 3, 3, 2, 0)
            p0 = client.get(
                "/api/v1/flow-observations",
                params={"routing_domain_id": corp_domain, "limit": 3, "offset": 0},
            ).json()
            p1 = client.get(
                "/api/v1/flow-observations",
                params={"routing_domain_id": corp_domain, "limit": 3, "offset": 3},
            ).json()
            p2 = client.get(
                "/api/v1/flow-observations",
                params={"routing_domain_id": corp_domain, "limit": 3, "offset": 6},
            ).json()
            p_oor = client.get(
                "/api/v1/flow-observations",
                params={"routing_domain_id": corp_domain, "limit": 3, "offset": 9},
            ).json()
            assert p0["total"] == p1["total"] == p2["total"] == p_oor["total"] == 8
            assert len(p0["items"]) == 3 and len(p1["items"]) == 3 and len(p2["items"]) == 2
            assert p_oor["items"] == []
            paged_obs_ids = [i["observation_id"] for i in p0["items"] + p1["items"] + p2["items"]]
            assert paged_obs_ids == [i["observation_id"] for i in corp_body["items"]]

            p_max_offset = client.get(
                "/api/v1/flow-observations",
                params={"routing_domain_id": corp_domain, "offset": str((1 << 63) - 1)},
            )
            assert p_max_offset.status_code == 200
            assert p_max_offset.json()["items"] == []
            assert p_max_offset.json()["total"] == 8

            # Scenario I: Wrong-domain detail lookup returns 404; valid unlinked flow opens detail cleanly
            assert (
                client.get(
                    f"/api/v1/flow-observations/{flow_only_unlinked.observation_id}",
                    params={"routing_domain_id": branch_domain},
                ).status_code
                == 404
            )
            unlinked_detail = client.get(
                f"/api/v1/flow-observations/{flow_only_unlinked.observation_id}",
                params={"routing_domain_id": corp_domain},
            )
            assert unlinked_detail.status_code == 200
            assert unlinked_detail.json()["zeek_uid"] == "CDemoCorpOnlyFlow01"
            assert unlinked_detail.json()["orig_bytes"] == 512

            # Scenario J: All legitimate GET requests leave graph and schema snapshots unchanged
            assert (
                _snapshot_demo_graph(live_driver, [corp_domain, branch_domain], [ruleset_ns])
                == snapshot_before_reads
            )

            # Scenario F & H: Strict source_type='zeek' exclusion, non-Suricata/cross-domain link exclusion,
            # and corrupt persisted graph integrity fail closed with sanitized HTTP 500
            with live_driver.session() as session:
                session.run(
                    """
                    CREATE (tfo:FlowObservation {
                        observation_id: $non_zeek_oid,
                        flow_key: $fk,
                        zeek_uid: 'CTsharkExcluded01',
                        routing_domain_id: $corp_dom,
                        sensor_id: 'tshark-01',
                        source_type: 'tshark',
                        src_ip: '192.0.2.222',
                        dst_ip: '198.51.100.222',
                        src_scoped_id: ($corp_dom + '#192.0.2.222'),
                        dst_scoped_id: ($corp_dom + '#198.51.100.222'),
                        protocol: 'TCP',
                        start_ts: '1795428999.0'
                    })
                    CREATE (sae:AlertEvent {
                        event_id: $non_suri_eid,
                        routing_domain_id: $corp_dom,
                        source_type: 'snort'
                    })
                    WITH sae
                    MATCH (only_fo:FlowObservation {observation_id: $only_oid}),
                          (non_match_fo:FlowObservation {observation_id: $non_match_oid}),
                          (br_ae:AlertEvent {event_id: $br_eid})
                    CREATE (sae)-[:CORRELATED_WITH {routing_domain_id: $corp_dom, verification_status: 'verified'}]->(only_fo)
                    CREATE (br_ae)-[:CORRELATED_WITH {routing_domain_id: $branch_dom, verification_status: 'verified'}]->(non_match_fo)
                    """,
                    non_zeek_oid=non_zeek_obs_id,
                    fk="f" * 64,
                    corp_dom=corp_domain,
                    branch_dom=branch_domain,
                    non_suri_eid=non_suri_event_id,
                    only_oid=flow_only_unlinked.observation_id,
                    non_match_oid=flow_non_match.observation_id,
                    br_eid=branch_alerts[0].event_id,
                ).consume()

            # Scenario H: source_type='tshark' FlowObservation is strictly excluded from list and detail
            sec_res = client.get(
                "/api/v1/flow-observations",
                params={"routing_domain_id": corp_domain},
            ).json()
            assert sec_res["total"] == 8
            assert all(it["observation_id"] != non_zeek_obs_id for it in sec_res["items"])

            # Scenario F (part 1): Non-Suricata alert link & cross-domain link do NOT flip has_persisted_correlation to True
            sec_items_by_uid = {it["zeek_uid"]: it for it in sec_res["items"]}
            assert sec_items_by_uid["CDemoCorpOnlyFlow01"]["has_persisted_correlation"] is False
            assert sec_items_by_uid["CDemoCorpNonMatchFlow"]["has_persisted_correlation"] is False

            # Scenario F (part 2): Corrupt CORRELATED_WITH verification_status on lifecycle flow fails closed 500
            with live_driver.session() as session:
                session.run(
                    "MATCH (ae:AlertEvent {event_id: $eid})-[r:CORRELATED_WITH]->(fo:FlowObservation {observation_id: $oid}) "
                    "SET r.verification_status = 'corrupt_5c'",
                    eid=alert_ef.event_id,
                    oid=flow_lifecycle.observation_id,
                ).consume()
            bad_status_res = client.get(
                "/api/v1/flow-observations",
                params={"routing_domain_id": corp_domain},
            )
            assert bad_status_res.status_code == 500
            assert bad_status_res.json() == {"detail": "Internal server error"}

            # Restore lifecycle status and test IPv6 zone ID 422, corrupt CORRELATED_WITH,
            # corrupt source_provenance, duplicate HAS_ORIGINATOR, and missing HAS_ORIGINATOR -> fail closed
            assert (
                client.get(
                    "/api/v1/flow-observations",
                    params={"routing_domain_id": corp_domain, "src_ip": "fe80::1%eth0"},
                ).status_code
                == 422
            )

            with live_driver.session() as session:
                session.run(
                    "MATCH (ae:AlertEvent {event_id: $eid})-[r:CORRELATED_WITH]->(fo:FlowObservation {observation_id: $oid}) "
                    "SET r.verification_status = 'unverified_incomplete'",
                    eid=alert_ef.event_id,
                    oid=flow_lifecycle.observation_id,
                ).consume()
                # Reversed CORRELATED_WITH from FlowObservation -> AlertEvent fails closed 500
                session.run(
                    "MATCH (fo:FlowObservation {observation_id: $oid}), (ae:AlertEvent {event_id: $eid}) "
                    "CREATE (fo)-[:CORRELATED_WITH {verification_status: 'verified'}]->(ae)",
                    oid=flow_only_unlinked.observation_id,
                    eid=alert_ef.event_id,
                ).consume()
            rev_corr_res = client.get(
                "/api/v1/flow-observations",
                params={"routing_domain_id": corp_domain, "src_ip": "203.0.113.70"},
            )
            assert rev_corr_res.status_code == 500
            assert rev_corr_res.json() == {"detail": "Internal server error"}

            with live_driver.session() as session:
                session.run(
                    "MATCH (fo:FlowObservation {observation_id: $oid})-[r:CORRELATED_WITH]->() DELETE r",
                    oid=flow_only_unlinked.observation_id,
                ).consume()
                # Non-AlertEvent CORRELATED_WITH into FlowObservation fails closed 500
                session.run(
                    "MATCH (fo:FlowObservation {observation_id: $oid})-[:HAS_ORIGINATOR]->(ip:IPAddress) "
                    "CREATE (ip)-[:CORRELATED_WITH {verification_status: 'verified'}]->(fo)",
                    oid=flow_only_unlinked.observation_id,
                ).consume()
            non_alert_corr_res = client.get(
                "/api/v1/flow-observations",
                params={"routing_domain_id": corp_domain, "src_ip": "203.0.113.70"},
            )
            assert non_alert_corr_res.status_code == 500
            assert non_alert_corr_res.json() == {"detail": "Internal server error"}

            with live_driver.session() as session:
                session.run(
                    "MATCH (ip:IPAddress)-[r:CORRELATED_WITH]->(fo:FlowObservation {observation_id: $oid}) DELETE r",
                    oid=flow_only_unlinked.observation_id,
                ).consume()
                # Contradictory r.routing_domain_id on same-domain CORRELATED_WITH fails closed 500
                session.run(
                    "MATCH (ae:AlertEvent {event_id: $eid})-[r:CORRELATED_WITH]->(fo:FlowObservation {observation_id: $oid}) "
                    "SET r.routing_domain_id = $wrong_dom",
                    eid=alert_ef.event_id,
                    oid=flow_lifecycle.observation_id,
                    wrong_dom=branch_domain,
                ).consume()
            bad_rel_dom_res = client.get(
                "/api/v1/flow-observations",
                params={"routing_domain_id": corp_domain},
            )
            assert bad_rel_dom_res.status_code == 500
            assert bad_rel_dom_res.json() == {"detail": "Internal server error"}

            with live_driver.session() as session:
                session.run(
                    "MATCH (ae:AlertEvent {event_id: $eid})-[r:CORRELATED_WITH]->(fo:FlowObservation {observation_id: $oid}) "
                    "SET r.routing_domain_id = $corp_dom",
                    eid=alert_ef.event_id,
                    oid=flow_lifecycle.observation_id,
                    corp_dom=corp_domain,
                ).consume()
                # Blank source_provenance on flow_branch fails closed 500
                session.run(
                    "MATCH (fo:FlowObservation {observation_id: $oid}) SET fo.source_provenance = '   '",
                    oid=flow_branch.observation_id,
                ).consume()
            bad_prov_res = client.get(
                "/api/v1/flow-observations",
                params={"routing_domain_id": branch_domain},
            )
            assert bad_prov_res.status_code == 500
            assert bad_prov_res.json() == {"detail": "Internal server error"}

            with live_driver.session() as session:
                session.run(
                    "MATCH (fo:FlowObservation {observation_id: $oid}) SET fo.source_provenance = 'phase5c-branch-zeek'",
                    oid=flow_branch.observation_id,
                ).consume()
                session.run(
                    "MATCH (fo:FlowObservation {observation_id: $oid})-[:HAS_ORIGINATOR]->(orig:IPAddress) "
                    "CREATE (fo)-[:HAS_ORIGINATOR]->(orig)",
                    oid=flow_branch.observation_id,
                ).consume()
            dup_orig_res = client.get(
                "/api/v1/flow-observations",
                params={"routing_domain_id": branch_domain},
            )
            assert dup_orig_res.status_code == 500
            assert dup_orig_res.json() == {"detail": "Internal server error"}

            # Missing HAS_ORIGINATOR on flow_branch also fails closed 500
            with live_driver.session() as session:
                session.run(
                    "MATCH (fo:FlowObservation {observation_id: $oid})-[r:HAS_ORIGINATOR]->() DELETE r",
                    oid=flow_branch.observation_id,
                ).consume()
            missing_orig_res = client.get(
                "/api/v1/flow-observations",
                params={"routing_domain_id": branch_domain},
            )
            assert missing_orig_res.status_code == 500
            assert missing_orig_res.json() == {"detail": "Internal server error"}
    finally:
        _cleanup_owned_entities(live_driver, **owned)

    _assert_domains_and_rulesets_clean(live_driver, [corp_domain, branch_domain], [ruleset_ns])
