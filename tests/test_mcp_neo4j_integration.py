"""
MCP stdio server against a live DISPOSABLE Neo4j with synthetic data only.

Opt-in like the other live tests (`RUN_NEO4J_INTEGRATION=1`, `NEO4J_TEST_*`); also
skipped without the optional MCP SDK unless `REQUIRE_MCP=1`.
"""

from __future__ import annotations

import importlib
import json
import os
import subprocess
import sys

import pytest

if os.environ.get("REQUIRE_MCP") == "1":
    importlib.import_module("mcp")
else:
    pytest.importorskip("mcp")

from src.investigation.ledger import InvestigationLedger
from src.investigation.mcp_disclosure import DisclosureGateway
from src.investigation.neo4j_adapter import Neo4jInvestigationReadAdapter
from src.investigation.session import create_validated_session
from src.investigation.tools import InvestigationToolset
from tests import mcp_synthetic_data as data
from tests.mcp_fakes import hex_id
from tests.mcp_raw_client import REPO_ROOT, RawClient
from tests.test_investigation_neo4j_integration import _compute_full_db_canonical_digest

pytestmark = pytest.mark.integration


@pytest.fixture(scope="module")
def graph():
    if os.environ.get("RUN_NEO4J_INTEGRATION") != "1":
        pytest.skip("Live Neo4j integration tests disabled (set RUN_NEO4J_INTEGRATION=1)")
    if not all(os.environ.get(f"NEO4J_TEST_{k}") for k in ("URI", "USERNAME", "PASSWORD")):
        pytest.skip("NEO4J_TEST_* environment variables are incomplete")
    with data.connect() as driver:
        seeds = data.seed(driver)
        try:
            yield driver, seeds
        finally:
            data.cleanup(driver)


def server(domain: str = data.CORP, profile: str = "metadata") -> RawClient:
    environment = {
        "NEO4J_URI": os.environ["NEO4J_TEST_URI"],
        "NEO4J_USERNAME": os.environ["NEO4J_TEST_USERNAME"],
        "NEO4J_PASSWORD": os.environ["NEO4J_TEST_PASSWORD"],
    }
    return RawClient(
        args=["--routing-domain-id", domain, "--dataset-classification", "SYNTHETIC",
              "--disclosure-profile", profile],
        env=environment,
        module="src.investigation.mcp_server",
    )


def test_four_tools_match_the_core_and_change_nothing(graph) -> None:
    driver, seeds = graph
    before = _compute_full_db_canonical_digest(driver)
    with server(profile="network") as client:
        alert_graph = client.tool("get_alert_centered_graph", {"event_ref": seeds["strong_alert"]})
        diagnosis = client.tool("diagnose_alert_correlation", {"event_ref": seeds["strong_alert"]})
        detail = client.tool("get_flow_observation_detail", {"observation_ref": seeds["strong_flow"]})
        window = client.tool(
            "list_host_flows_window",
            {"host_ref": data.HOST, "around_ref": seeds["strong_alert"], "half_width_sec": 300},
        )
        assert client.close() == 0
    assert [r["status"] for r in (alert_graph, diagnosis, detail, window)] == ["OK"] * 4

    port = Neo4jInvestigationReadAdapter(driver)
    session = create_validated_session(port, data.CORP, max_persisted_edges=10)
    toolset = InvestigationToolset(port, session, InvestigationLedger(session.routing_domain_id))
    core_graph = toolset.get_alert_centered_graph(seeds["strong_alert"], max_correlations=10)
    core_diagnosis = toolset.diagnose_alert_correlation(seeds["strong_alert"])

    assert alert_graph["data"]["alert"]["event_id"] == core_graph.payload.alert.event_id
    assert [f["observation_id"] for f in alert_graph["data"]["flows"]] == [
        f.observation_id for f in core_graph.payload.flows
    ]
    assert alert_graph["caveats"] == [c.value for c in core_graph.caveats]
    assert diagnosis["data"]["live_status"] == core_diagnosis.payload.live_status == "STRONG"
    assert diagnosis["data"]["live_selected_observation_id"] == seeds["strong_flow"]
    assert detail["data"]["linked_alerts"][0]["event_id"] == seeds["strong_alert"]
    assert seeds["strong_flow"] in [f["observation_id"] for f in window["data"]["flows"]]
    assert _compute_full_db_canonical_digest(driver) == before


def test_server_ledger_digests_match_a_direct_toolset_run(graph) -> None:
    """No duplicated logic: the MCP path records the same payload digests as the core alone."""
    driver, seeds = graph
    port = Neo4jInvestigationReadAdapter(driver)
    session = create_validated_session(port, data.CORP, max_persisted_edges=10)
    gateway = DisclosureGateway(port, session, profile="network", max_calls=10)
    start, end = "1795399810000000000", "1795400410000000000"
    for tool, arguments in (
        ("get_alert_centered_graph", {"event_ref": seeds["strong_alert"]}),
        ("diagnose_alert_correlation", {"event_ref": seeds["strong_alert"]}),
        ("get_flow_observation_detail", {"observation_ref": seeds["strong_flow"]}),
        ("list_host_flows_window", {"host_ref": data.HOST, "start_epoch_ns": start, "end_epoch_ns": end}),
    ):
        assert gateway.admit() is None
        assert gateway.execute(tool, arguments)["status"] == "OK"

    direct = InvestigationToolset(port, session, InvestigationLedger(session.routing_domain_id))
    direct.get_alert_centered_graph(seeds["strong_alert"], max_correlations=10)
    direct.diagnose_alert_correlation(seeds["strong_alert"])
    direct.get_flow_observation_detail(seeds["strong_flow"], max_alert_links=10)
    direct.list_host_flows_window(data.HOST, int(start), int(end), limit=20)

    served = [e.canonical_payload_sha256 for e in gateway.ledger.entries()]
    assert served == [e.canonical_payload_sha256 for e in direct.ledger.entries()]
    assert len(served) == 4


def test_database_notifications_stay_off_stderr(graph) -> None:
    _, seeds = graph
    with server() as client:
        client.tool("diagnose_alert_correlation", {"event_ref": seeds["strong_alert"]})
        client.close()
        lines = client.stderr.splitlines()
    assert all(line.startswith("eggia-mcp: ") for line in lines), lines


def test_domain_isolation_over_overlapping_data(graph) -> None:
    _, seeds = graph
    with server(profile="network") as client:
        unknown = client.tool("get_alert_centered_graph", {"event_ref": hex_id("never-existed")})
        for tool, arguments in (
            ("get_alert_centered_graph", {"event_ref": seeds["branch_alert"]}),
            ("diagnose_alert_correlation", {"event_ref": seeds["branch_alert"]}),
            ("get_flow_observation_detail", {"observation_ref": seeds["branch_flow"]}),
        ):
            foreign = client.tool(tool, arguments)
            assert foreign["status"] == "NOT_FOUND" and foreign["data"] is None
            assert foreign["error"] == unknown["error"]
        client.tool("get_alert_centered_graph", {"event_ref": seeds["strong_alert"]})
        window = client.tool(
            "list_host_flows_window",
            {"host_ref": data.HOST, "around_ref": seeds["strong_alert"], "half_width_sec": 43200,
             "limit": 50},
        )
        diagnosis = client.tool("diagnose_alert_correlation", {"event_ref": seeds["strong_alert"]})
    assert seeds["branch_flow"] not in json.dumps(window)
    assert diagnosis["data"]["path_a_count"] == 1
    with server(domain=data.BRANCH, profile="network") as client:
        assert client.tool("get_alert_centered_graph", {"event_ref": seeds["branch_alert"]})["status"] == "OK"
        assert client.tool("get_alert_centered_graph", {"event_ref": seeds["strong_alert"]})["status"] == "NOT_FOUND"


@pytest.mark.parametrize("profile", ["metadata", "network", "full"])
def test_disclosure_over_real_records(graph, profile: str) -> None:
    _, seeds = graph
    with server(profile=profile) as client:
        result = client.tool("get_alert_centered_graph", {"event_ref": seeds["injection_alert"]})
        client.tool("diagnose_alert_correlation", {"event_ref": seeds["injection_alert"]})
        client.close()
        wire = "".join(client.received) + client.stderr
    assert result["status"] == "OK" and result["verification"] == "NOT_PERFORMED"
    assert data.CORP not in wire and data.BRANCH not in wire
    assert (data.INJECTION in wire) is (profile == "full")
    assert ("10.0.0.21" in wire) is (profile != "metadata")
    assert (seeds["injection_alert"] in wire.split('"result"', 2)[-1]) is (profile != "metadata")
    if profile == "full":
        assert data.INJECTION in result["data"]["alert"]["untrusted_telemetry"]["signature"]


def test_truncated_incomplete_and_unverified_data_are_labelled(graph) -> None:
    _, seeds = graph
    with server() as client:
        client.tool("get_alert_centered_graph", {"event_ref": seeds["strong_alert"]})
        strong = client.tool("get_alert_centered_graph", {"event_ref": seeds["strong_alert"]})
        window = client.tool(
            "list_host_flows_window",
            {"host_ref": strong["data"]["alert"]["src_host_ref"], "around_ref": strong["data"]["alert"]["ref"],
             "half_width_sec": 300},
        )
        incomplete = client.tool("get_alert_centered_graph", {"event_ref": seeds["incomplete_alert"]})
    assert window["is_complete"] is False
    assert "NULL_OR_NON_NS_TIMESTAMPS_EXCLUDED" in window["caveats"]
    assert "WINDOW_START_TIME_ONLY_LONG_FLOWS_EXCLUDED" in window["caveats"]
    assert "UNVERIFIED_INCOMPLETE" in incomplete["caveats"]
    assert incomplete["data"]["correlations"][0]["ingestion_verification_status"] == "unverified_incomplete"

    with server(profile="network") as client:
        first = client.tool(
            "list_host_flows_window",
            {"host_ref": data.HIGH_DEGREE_HOST, "start_epoch_ns": "1795400000000000000",
             "end_epoch_ns": "1795401000000000000", "limit": 5},
        )
    assert first["data"]["has_more"] is True and len(first["data"]["flows"]) == 5
    assert first["is_complete"] is False and "TRUNCATED" in first["caveats"]


def test_cross_domain_corruption_fails_closed(graph) -> None:
    driver, seeds = graph
    link = (
        "MATCH (a:AlertEvent {event_id: $alert}), (f:FlowObservation {observation_id: $flow}) "
    )
    with driver.session() as session:
        session.run(link + "CREATE (a)-[:CORRELATED_WITH {mcp7b_corrupt: true}]->(f)",
                    alert=seeds["strong_alert"], flow=seeds["branch_flow"])
    try:
        with server(profile="full") as client:
            result = client.tool("get_alert_centered_graph", {"event_ref": seeds["strong_alert"]})
        assert result["status"] == "ERROR" and result["data"] is None
        assert result["error"]["code"] == "INTEGRITY_ERROR"
        assert data.BRANCH not in json.dumps(result)
    finally:
        with driver.session() as session:
            session.run("MATCH ()-[r:CORRELATED_WITH {mcp7b_corrupt: true}]->() DELETE r")


def test_missing_domain_refuses_to_start(graph) -> None:
    environment = {
        **os.environ,
        "NEO4J_URI": os.environ["NEO4J_TEST_URI"],
        "NEO4J_USERNAME": os.environ["NEO4J_TEST_USERNAME"],
        "NEO4J_PASSWORD": os.environ["NEO4J_TEST_PASSWORD"],
    }
    done = subprocess.run(
        [sys.executable, "-m", "src.investigation.mcp_server",
         "--routing-domain-id", "mcp7b-absent", "--dataset-classification", "SYNTHETIC"],
        cwd=REPO_ROOT, env=environment, stdin=subprocess.DEVNULL, capture_output=True, timeout=60,
    )
    assert done.returncode == 1 and done.stdout == b""
    assert done.stderr.decode().strip() == "eggia-mcp: startup failed: DOMAIN_NOT_FOUND"
