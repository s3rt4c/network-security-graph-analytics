"""
Phase 7C runtime against a live DISPOSABLE Neo4j with synthetic data only (I-01..I-04).

Opt-in like the other live tests (`RUN_NEO4J_INTEGRATION=1`, `NEO4J_TEST_*`).
"""

from __future__ import annotations

import json
import logging
import os
import socket
import subprocess
import sys
import threading
from urllib.parse import urlsplit

import pytest

from src.agent.models_mock import ScriptedModel
from src.agent.policies import POLICY_NAMES
from src.investigation.neo4j_adapter import Neo4jInvestigationReadAdapter, open_investigation_read_port
from tests import mcp_synthetic_data as data
from tests.agent_helpers import DIAGNOSE, GRAPH, WINDOW
from tests.agent_scripts import call, low_priority_replies, run, seed_handle, submit
from tests.mcp_raw_client import REPO_ROOT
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


def model_for(policy: str):
    if policy == "one-shot":
        return ScriptedModel([submit()])
    if policy == "tool-using":
        return ScriptedModel(low_priority_replies())
    return None


def live_run(driver, seed: str, policy: str, model=None, **config):
    settings = {"routing_domain_id": data.CORP, "seed_event_id": seed, **config}
    return run(Neo4jInvestigationReadAdapter(driver), policy=policy, model=model, **settings)


def counts(driver) -> tuple:
    with driver.session() as session:
        return (
            session.run("MATCH (n) RETURN count(n) AS c").single()["c"],
            session.run("MATCH ()-[r]->() RETURN count(r) AS c").single()["c"],
        )


@pytest.mark.parametrize("profile", ["metadata", "network", "full"])
def test_every_policy_completes_and_changes_nothing(graph, profile: str) -> None:
    driver, seeds = graph
    before = (_compute_full_db_canonical_digest(driver), counts(driver))
    for policy in POLICY_NAMES:
        result = live_run(driver, seeds["strong_alert"], policy, model_for(policy), profile=profile)
        assert result.abort_reason is None, policy
        assert result.claimcheck["issues"] == [], policy
        assert result.final_disposition != "LOW_PRIORITY_REVIEW", policy
    assert (_compute_full_db_canonical_digest(driver), counts(driver)) == before


def test_equal_runs_give_equal_content_digests(graph) -> None:
    driver, seeds = graph
    first, second = (live_run(driver, seeds["strong_alert"], "scripted") for _ in range(2))
    assert first.content_sha256 == second.content_sha256


@pytest.mark.parametrize("profile", ["metadata", "network", "full"])
def test_no_foreign_domain_value_reaches_a_view_prompt_or_trace(graph, profile: str) -> None:
    driver, seeds = graph
    foreign = (data.BRANCH, seeds["branch_alert"], seeds["branch_flow"])
    for policy in POLICY_NAMES:
        model = model_for(policy)
        result = live_run(driver, seeds["strong_alert"], policy, model, profile=profile)
        everything = json.dumps(
            [
                result.brief,
                result.claimcheck,
                result.trace,
                result.handle_map,
                [o.result for o in result.store.entries()],
                [] if model is None else [r.user for r in model.requests],
            ]
        )
        assert not [value for value in foreign if value in everything], policy

    probe = ScriptedModel([lambda r: call(DIAGNOSE, event_ref=seeds["branch_alert"]), submit()])
    refused = live_run(driver, seeds["strong_alert"], "tool-using", probe)
    assert [o.tool for o in refused.store.entries()] == [GRAPH]


def test_a_seed_from_the_other_domain_is_unavailable(graph) -> None:
    driver, seeds = graph
    result = live_run(driver, seeds["branch_alert"], "scripted")
    assert result.abort_reason == "SEED_UNAVAILABLE"
    assert result.final_disposition == "INSUFFICIENT_EVIDENCE"


class Proxy:
    """A TCP relay to the test database that can be cut, standing in for a stopped server."""

    def __init__(self, host: str, port: int) -> None:
        self._target = (host, port)
        self._sockets = []
        self._server = socket.create_server(("127.0.0.1", 0))
        self.uri = f"bolt://127.0.0.1:{self._server.getsockname()[1]}"
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self) -> None:
        while True:
            try:
                client, _ = self._server.accept()
                upstream = socket.create_connection(self._target)
            except OSError:
                return
            self._sockets += [client, upstream]
            for source, sink in ((client, upstream), (upstream, client)):
                threading.Thread(target=self._pump, args=(source, sink), daemon=True).start()

    @staticmethod
    def _pump(source, sink) -> None:
        try:
            while chunk := source.recv(65536):
                sink.sendall(chunk)
        except OSError:
            pass

    def stop(self) -> None:
        for item in [self._server, *self._sockets]:
            try:
                item.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            item.close()


def test_a_database_stopped_mid_run_aborts_and_abstains(graph, caplog) -> None:
    _, seeds = graph
    target = urlsplit(os.environ["NEO4J_TEST_URI"])
    proxy = Proxy(target.hostname, target.port or 7687)
    password = os.environ["NEO4J_TEST_PASSWORD"]

    def cut(request):
        proxy.stop()
        return call(DIAGNOSE, event_ref=seed_handle(request))

    caplog.set_level(logging.CRITICAL, logger="neo4j")
    try:
        with open_investigation_read_port(
            uri=proxy.uri, username=os.environ["NEO4J_TEST_USERNAME"], password=password,
            max_wall_clock_sec=5.0,
        ) as port:
            result = run(
                port, policy="tool-using", model=ScriptedModel([cut, submit()]),
                routing_domain_id=data.CORP, seed_event_id=seeds["strong_alert"],
            )
    finally:
        proxy.stop()
    assert result.abort_reason == "DATABASE_UNAVAILABLE"
    assert result.final_disposition == "INSUFFICIENT_EVIDENCE"
    said = json.dumps([result.brief, result.claimcheck, result.trace])
    assert password not in said and "127.0.0.1" not in said and "bolt" not in said.lower()


def cli(uri: str, *extra: str) -> subprocess.CompletedProcess:
    environment = {
        **os.environ,
        "NEO4J_URI": uri,
        "NEO4J_USERNAME": os.environ["NEO4J_TEST_USERNAME"],
        "NEO4J_PASSWORD": os.environ["NEO4J_TEST_PASSWORD"],
    }
    return subprocess.run(
        [sys.executable, "-m", "scripts.run_agent_investigation", "--routing-domain-id", data.CORP, *extra],
        cwd=REPO_ROOT, env=environment, stdin=subprocess.DEVNULL, capture_output=True, timeout=90,
    )


def test_the_cli_runs_and_refuses_by_default(graph) -> None:
    _, seeds = graph
    uri = os.environ["NEO4J_TEST_URI"]
    refused = cli(uri, "--event-id", seeds["strong_alert"])
    assert refused.returncode == 2 and b"DATASET_NOT_PERMITTED" in refused.stdout

    done = cli(uri, "--event-id", seeds["strong_alert"], "--dataset-classification", "SYNTHETIC")
    assert done.returncode == 0 and done.stderr == b""
    output = json.loads(done.stdout)
    assert output["brief"]["final_disposition"] == "INVESTIGATE_FURTHER"


def test_the_cli_reports_an_unreachable_database_without_driver_text(graph) -> None:
    _, seeds = graph
    done = cli(
        "bolt://127.0.0.1:9", "--event-id", seeds["strong_alert"],
        "--dataset-classification", "SYNTHETIC",
    )
    assert done.returncode != 0
    said = done.stdout + done.stderr
    assert b"Traceback" not in said and b"127.0.0.1" not in said
    assert os.environ["NEO4J_TEST_PASSWORD"].encode() not in said


def test_window_evidence_is_read_from_the_live_graph(graph) -> None:
    driver, seeds = graph
    result = live_run(driver, seeds["strong_alert"], "scripted", profile="network")
    assert WINDOW in [o.tool for o in result.store.entries()]
