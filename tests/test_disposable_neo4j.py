"""Offline ownership, transaction and lifecycle tests. No Docker or Bolt calls."""
from contextlib import contextmanager
import json
import re
from pathlib import Path
import subprocess
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from neo4j import unit_of_work

from scripts import v2_browser_smoke as smoke
from tests import disposable_neo4j as guard
from tests import mcp_synthetic_data as mcp
from tests.test_neo4j_performance_integration import perf_live_driver

ROOT = Path(__file__).resolve().parents[1]
CID = "c" * 64
DB_ID = "319ff62a-e09b-4ade-8b4e-4c77a05aaa11"
URI = "bolt://127.0.0.1:17687"


class Rows(list):
    def single(self, strict=False):
        if strict and len(self) != 1:
            raise ValueError("unexpected result size")
        return self[0] if self else None

    def consume(self):
        return SimpleNamespace(query_type="r" if self else "w")


class Fake:
    def __init__(self):
        self.events = []
        self.identity = [{"id": DB_ID, "name": "neo4j"}]
        self.nodes = []
        self.edges = []
        self.constraints = 0
        self.indexes = [["LOOKUP", "NODE"], ["LOOKUP", "RELATIONSHIP"]]
        self.inspection = [
            CID, True, guard.IMAGE, {guard.LABEL: "ci-neo4j-integration-51-1"},
            {"7687/tcp": [{"HostIp": "127.0.0.1", "HostPort": "17687"}]},
            {"/data": ""}, None, None,
        ]
        self.shell = f'id\n"{DB_ID}"'
        self.failure = None
        self.docker_calls = []
        self.mutations = []

    def docker(self, *args, **kwargs):
        self.docker_calls.append(args)
        self.events.append(args[0])
        if args[0] == "inspect":
            return json.dumps(self.inspection)
        if args[0] == "exec":
            return self.shell
        if args[0] == "run":
            self.inspection[3][guard.LABEL] = args[args.index("--label")+1].split("=")[1]
            return CID
        if args[0] == "stop" and self.failure != "stop":
            return CID
        raise guard.UnsafeTarget("Docker failure")

    def connect(self, uri, *, auth, **kwargs):
        assert uri == URI and auth == ("neo4j", "fake-test-password")
        assert kwargs["max_transaction_retry_time"] == 0
        self.events.append("connect")
        if self.failure == "connect":
            raise OSError("fake-test-password")
        return self

    def close(self):
        self.events.append("close")
        if self.failure == "close":
            raise OSError("fake-test-password")

    @contextmanager
    def session(self, *, database):
        assert database == "neo4j"
        yield self

    def execute_read(self, work):
        return work(self)

    def execute_write(self, work):
        self.timeout = getattr(work, "timeout", None)
        result = work(self)
        if self.failure == "retry":
            work(self)
        if self.failure == "commit":
            raise OSError("lost acknowledgement: fake-test-password")
        self.events.append("commit")
        return result

    def begin_transaction(self):
        return self

    def rollback(self):
        self.events.append("rollback")

    def run(self, query, **params):
        if query.startswith("CALL db.info"):
            self.events.append("identity")
            return Rows(self.identity)
        if "AS nodes" in query and "AS edges" in query:
            self.events.append("inventory")
            if self.failure == "inspect":
                raise OSError("fake-test-password")
            if self.failure == "no-row":
                return Rows()
            return Rows([dict(nodes=self.nodes, edges=self.edges)])
        if query.startswith("SHOW CONSTRAINTS"):
            self.events.append("constraints")
            return Rows([dict(total=self.constraints)])
        if query.startswith("SHOW INDEXES"):
            self.events.append("indexes")
            return Rows([dict(entries=self.indexes)])
        if "AS total_nodes" in query:
            if self.failure == "missing-count":
                return Rows()
            return Rows([dict(total_nodes=len(self.nodes))])
        if "AS unmigrated" in query:
            return Rows([dict(unmigrated_count=0)])
        if "DELETE" in query:
            kind = "cleanup"
        elif "CONSTRAINT" in query or "INDEX" in query:
            kind = "ddl"
        else:
            kind = "data"
        self.events.append(kind)
        self.mutations.append(kind)
        if self.failure == kind:
            raise RuntimeError("injected failure")
        if kind == "cleanup":
            assert "DETACH" not in query
            entities = self.edges if "DELETE r" in query else self.nodes
            assert set(params["ids"]) == {e[0] for e in entities}
            entities.clear()
        elif kind == "data":
            self.nodes.append(["owned", ["IPAddress"]])
        return Rows()

    def assert_no_mutation(self):
        assert self.mutations.count("data") == 0
        assert self.mutations.count("ddl") == 0
        assert self.mutations.count("cleanup") == 0
        assert "stop" not in self.events


@pytest.fixture
def fake(monkeypatch):
    db = Fake()
    for name, value in dict(
        RUN_NEO4J_INTEGRATION="1", NEO4J_TEST_URI=URI, NEO4J_TEST_USERNAME="neo4j",
        NEO4J_TEST_PASSWORD="fake-test-password", NEO4J_TEST_DATABASE="neo4j",
        NEO4J_TEST_SERVICE_ID=CID, GITHUB_ACTIONS="true", GITHUB_JOB="neo4j-integration", GITHUB_RUN_ID="51",
        GITHUB_RUN_ATTEMPT="1", NEO4J_URI="bolt://unrelated.invalid:7687",
    ).items():
        monkeypatch.setenv(name, value)
    monkeypatch.delenv("NEO4J_TEST_MANAGED", raising=False)
    monkeypatch.setattr(guard, "_docker", db.docker)
    monkeypatch.setattr(guard.GraphDatabase, "driver", db.connect)
    return db


def rejected(db):
    with pytest.raises(guard.UnsafeTarget) as caught:
        with guard.disposable_driver():
            pytest.fail("unverified target was admitted")
    assert "fake-test-password" not in str(caught.value)
    db.assert_no_mutation()


@pytest.mark.parametrize("key", [
    "RUN_NEO4J_INTEGRATION", "NEO4J_TEST_URI", "NEO4J_TEST_USERNAME", "NEO4J_TEST_PASSWORD",
    "NEO4J_TEST_SERVICE_ID", "GITHUB_RUN_ID", "GITHUB_ACTIONS", "GITHUB_RUN_ATTEMPT", "GITHUB_JOB",
])
def test_missing_opt_in_or_evidence(fake, monkeypatch, key):
    monkeypatch.delenv(key)
    rejected(fake)
    assert fake.events == []


@pytest.mark.parametrize("uri", [
    "bolt://localhost:17687", "bolt://127.0.0.1", "bolt://127.0.0.1:0",
    "bolt://127.0.0.1:65536", "neo4j://127.0.0.1:17687", "bolt://10.0.0.1:17687",
    "bolt://neo4j:fake-test-password@127.0.0.1:17687", URI + "?x", URI + "/neo4j",
    URI + "#", URI + " ", URI + "/",
])
def test_bad_uri_no_application_fallback(fake, monkeypatch, uri):
    monkeypatch.setenv("NEO4J_TEST_URI", uri)
    rejected(fake)
    assert fake.events == []


@pytest.mark.parametrize("key,value", [
    ("NEO4J_TEST_DATABASE", "system"), ("NEO4J_TEST_DATABASE", ""),
    ("NEO4J_TEST_SERVICE_ID", "short"), ("NEO4J_TEST_MANAGED", "1"),
])
def test_ambiguous_configuration(fake, monkeypatch, key, value):
    monkeypatch.setenv(key, value)
    rejected(fake)
    assert fake.events == []


@pytest.mark.parametrize("index,value", [
    (3, {guard.LABEL: "ci-mcp-adapter-51-1"}), (0, "d" * 64), (1, False), (2, "other"), (3, {guard.LABEL: "ci-neo4j-integration-50-1"}),
    (4, {"7687/tcp": [{"HostIp": "0.0.0.0", "HostPort": "17687"}]}),
    (4, {"7687/tcp": [{"HostIp": "127.0.0.1", "HostPort": "7687"}]}),
    (5, {}), (6, ["user-volume:/data"]), (7, ["existing"]),
])
def test_ci_service_proof_required_before_connect(fake, index, value):
    fake.inspection[index] = value
    rejected(fake)
    assert fake.events == ["inspect"]


@pytest.mark.parametrize("case", [
    "wrong-name", "wrong-id", "missing-id", "multiple", "no-identity", "missing-proof",
    "non-empty", "constraint", "index", "no-row", "missing-count", "inspect", "connect",
])
def test_rejected_preflight_closes_driver_without_writes(fake, case):
    if case == "wrong-name":
        fake.identity[0]["name"] = "other"
    elif case == "wrong-id":
        fake.identity[0]["id"] = "other"
    elif case == "missing-id":
        fake.identity[0]["id"] = None
    elif case == "multiple":
        fake.identity *= 2
    elif case == "no-identity":
        fake.identity.clear()
    elif case == "missing-proof":
        fake.shell = "id"
    elif case == "non-empty":
        fake.nodes.append(["user", ["IPAddress"]])
    elif case == "constraint":
        fake.constraints = 1
    elif case == "index":
        fake.indexes.append(["RANGE", "NODE"])
    else:
        fake.failure = case
    rejected(fake)
    assert fake.events.count("close") == int(case not in ("missing-proof", "connect"))


def test_order_and_checked_session_modes(fake):
    with guard.disposable_driver() as driver, driver.session() as session:
        session.run("CREATE INDEX test")
        assert fake.events[:4] == ["inspect", "exec", "inspect", "connect"]
        ddl = fake.events.index("ddl")
        assert fake.events[ddl-4:ddl] == ["identity", "inventory", "constraints", "indexes"]
        session.execute_write(unit_of_work(timeout=0.25)(lambda tx: tx.run("CREATE (n)")))
        assert fake.timeout == 0.25
        with session.rollback_only():
            pass
        assert fake.events[-1] == "rollback"
        driver.clear_owned()
        driver.require_empty()
    assert fake.events[-1] == "close"
    assert fake.mutations == ["ddl", "data", "cleanup", "cleanup"]


def test_concurrent_run_refused_under_same_container_lock(fake):
    from src.services.v2_demo_helpers import DemoConcurrencyError

    with guard.disposable_driver():
        with pytest.raises(DemoConcurrencyError):
            with guard.disposable_driver():
                pytest.fail("second owner admitted")
    assert fake.events.count("connect") == 1
    fake.assert_no_mutation()


@pytest.mark.parametrize("mode", ["run", "managed", "lock", "cli"])
def test_identity_rechecked_on_each_transaction_and_client(fake, mode):
    with guard.disposable_driver() as driver, driver.session() as session:
        fake.identity[0]["id"] = "changed"
        with pytest.raises(guard.UnsafeTarget):
            if mode == "run":
                session.run("CREATE CONSTRAINT test")
            elif mode == "managed":
                session.execute_write(lambda tx: tx.run("CREATE (n)"))
            elif mode == "lock":
                with session.rollback_only() as tx:
                    tx.run("CREATE (n)")
            else:
                with driver.bind_client_drivers():
                    child = guard.GraphDatabase.driver(URI, auth=("neo4j", "fake-test-password"))
                    try:
                        with child.session() as new:
                            new.run("CREATE (n)")
                    finally:
                        child.close()
        with pytest.raises(guard.UnsafeTarget):
            driver.clear_owned()
    fake.assert_no_mutation()


def test_no_client_or_session_retargeting(fake):
    with guard.disposable_driver() as driver, driver.bind_client_drivers():
        with pytest.raises(guard.UnsafeTarget):
            guard.GraphDatabase.driver("bolt://localhost:7687", auth=("neo4j", "fake-test-password"))
        with pytest.raises(guard.UnsafeTarget):
            with driver.session(database="system"):
                pytest.fail("system session opened")
    fake.assert_no_mutation()


@pytest.mark.parametrize("changed", ["relationship", "label", "uuid", "node"])
def test_foreign_graph_changes_prevent_teardown(fake, changed):
    with guard.disposable_driver() as driver, driver.session() as session:
        session.run("CREATE (n)")
        fake.mutations.clear()
        if changed == "relationship":
            fake.edges.append(["foreign", "CUSTOM_LINK", "owned", "owned"])
        elif changed == "label":
            fake.nodes[0][1].append("Foreign")
        elif changed == "node":
            fake.nodes.append(["foreign", ["IPAddress"]])
        else:
            fake.identity[0]["id"] = "changed"
        with pytest.raises(guard.UnsafeTarget):
            driver.clear_owned()
        assert fake.nodes
    fake.assert_no_mutation()


@pytest.mark.parametrize("failure", ["commit", "retry"])
def test_unknown_outcome_never_replayed_or_cleaned(fake, failure):
    fake.failure = failure
    with guard.disposable_driver() as driver, driver.session() as session:
        with pytest.raises(guard.UnsafeTarget, match="outcome unknown"):
            session.run("CREATE (n)")
        with pytest.raises(guard.UnsafeTarget):
            session.run("CREATE INDEX test")
        with pytest.raises(guard.UnsafeTarget):
            driver.clear_owned()
    assert fake.mutations == ["data"]
    assert fake.events[-1] == "close"


def test_known_callback_rollback_allows_verified_recovery(fake):
    with guard.disposable_driver() as driver, driver.session() as session:
        fake.failure = "data"
        with pytest.raises(RuntimeError, match="injected"):
            session.run("CREATE (n)")
        fake.failure = None
        session.run("CREATE (n)")
        driver.clear_owned()
    assert fake.events.count("commit") == 2


def test_real_fixture_initialization_failure_closes(fake):
    fake.failure = "ddl"
    with pytest.raises(RuntimeError, match="injected"):
        with guard.disposable_driver() as driver:
            perf_live_driver.__wrapped__(driver)
    assert fake.events[-1] == "close"
    assert fake.mutations == ["ddl"]


@pytest.mark.parametrize("failure", ["cleanup", "close"])
def test_visible_teardown_failure(fake, failure):
    with pytest.raises(guard.UnsafeTarget) as caught:
        with guard.disposable_driver() as driver, driver.session() as session:
            session.run("CREATE (n)")
            fake.failure = failure
            driver.clear_owned()
    assert "fake-test-password" not in str(caught.value)
    assert fake.events[-1] == "close"
    assert fake.mutations.count("cleanup") == (1 if failure == "cleanup" else 2)


@pytest.mark.parametrize("entry", ["browser", "seed", "clean"])
def test_smoke_and_mcp_direct_preflight(fake, entry, monkeypatch):
    fake.nodes.append(["foreign", ["RoutingDomain"]])
    setup = Mock()
    monkeypatch.setattr(smoke, "_smoke_on_owned_target", setup)
    monkeypatch.setattr(mcp, "ensure_schema", setup)
    with pytest.raises(guard.UnsafeTarget):
        if entry == "browser":
            smoke.run_browser_smoke()
        else:
            mcp.main(["--clean"] if entry == "clean" else [])
    setup.assert_not_called()
    fake.assert_no_mutation()
    assert fake.events.count("close") == int(entry != "clean")


def test_mcp_rejects_raw_driver_and_unclaimed_cleanup(fake):
    for method in (mcp.seed, mcp.cleanup):
        with pytest.raises(guard.UnsafeTarget):
            method(fake)
    with guard.disposable_driver() as driver, pytest.raises(guard.UnsafeTarget):
        mcp.cleanup(driver)
    fake.assert_no_mutation()


@pytest.mark.parametrize("stop_error", [False, True])
def test_local_managed_lifecycle_only_stops_recorded_container(fake, monkeypatch, stop_error):
    monkeypatch.delenv("GITHUB_ACTIONS")
    monkeypatch.delenv("NEO4J_TEST_SERVICE_ID")
    monkeypatch.setenv("NEO4J_TEST_MANAGED", "1")
    fake.failure = "stop" if stop_error else "inspect"
    with pytest.raises(guard.UnsafeTarget, match="Failed to stop" if stop_error else "ownership"):
        with guard.disposable_driver():
            assert stop_error
    start, *_, stop = fake.docker_calls
    assert start[0] == "run" and "127.0.0.1:17687:7687" in start
    assert "--rm" in start and "--pull=never" in start and "/data" in start
    assert stop == ("stop", "--time", "10", CID)
    assert "fake-test-password" not in repr(fake.docker_calls)
    assert fake.events[-2:] == ["close", "stop"]


def test_docker_failure_does_not_leak_diagnostics(monkeypatch):
    def fail(*args, **kwargs):
        raise subprocess.CalledProcessError(1, "fake-test-password", stderr="private")
    monkeypatch.setattr(subprocess, "run", fail)
    with pytest.raises(guard.UnsafeTarget) as caught:
        guard._docker("inspect", CID)
    assert "fake-test-password" not in str(caught.value) and "private" not in str(caught.value)


def test_compose_and_ci_explicit_loopback():
    compose = (ROOT / "compose.yaml").read_text(encoding="utf-8")
    ports = compose.split("    ports:\n")[1].split("    environment:")[0]
    assert ports.split() == ["-", '"127.0.0.1:17474:7474"', "-", '"127.0.0.1:17687:7687"']
    workflow = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    for job in ("neo4j-integration", "v2-browser-smoke", "mcp-adapter"):
        block = re.split(r"\n  [a-z-]+:\n", workflow.split(f"\n  {job}:\n")[1], maxsplit=1)[0]
        assert "job.services.neo4j.id" in block
        assert "127.0.0.1:7687:7687" in block
        assert "--tmpfs /data" in block and f"{guard.LABEL}=ci-{job}-" in block


def test_repeat_schema_check_after_read_probe(fake):
    with guard.disposable_driver() as driver, driver.session() as session:
        session.run("MATCH (n) RETURN count(n) AS total_nodes")
        fake.constraints = 1
        with pytest.raises(guard.UnsafeTarget, match="schema"):
            session.run("DROP INDEX test")
    fake.assert_no_mutation()


def test_two_modules_only_share_the_run_and_schema(fake):
    with guard.disposable_run() as run:
        with guard.module_driver(run) as driver, driver.session() as session:
            session.run("CREATE INDEX test")
            session.run("CREATE (n)")
            fake.constraints = 1
            driver.clear_owned()
        with guard.module_driver(run) as driver:
            driver.require_empty()
    assert fake.events.count("connect") == fake.events.count("close") == 2
    assert fake.events.count("exec") == 1
    assert not fake.nodes


def test_smoke_cli_uses_bound_driver_on_reconnect(fake, monkeypatch):
    from src.services import zeek_ingestion

    def command(args):
        child = guard.GraphDatabase.driver(URI, auth=("neo4j", "fake-test-password"))
        try:
            with child.session() as session:
                session.run("CREATE INDEX test")
        finally:
            child.close()
        return 0

    monkeypatch.setattr(zeek_ingestion, "main", command)
    with guard.disposable_driver() as driver:
        fake.identity.clear()
        with pytest.raises(guard.UnsafeTarget):
            smoke._run_cli(["src.services.zeek_ingestion"], {}, driver)
    assert fake.events.count("close") == 2
    fake.assert_no_mutation()


def test_mcp_cleanup_request_goes_to_seeding_owner_only(fake, monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(mcp.tempfile, "gettempdir", lambda: str(tmp_path))

    def seed(driver):
        with driver.session() as session:
            session.run("CREATE (n)")
        driver._mcp_seed = driver.inventory
        return {}

    def request_cleanup(_seconds):
        output = capsys.readouterr().out
        run_id = output.split("--clean ")[1].strip()
        with pytest.raises(guard.UnsafeTarget):
            mcp.main(["--clean", "0" * 32])
        mcp.main(["--clean", run_id])
        assert fake.mutations == ["data"]

    monkeypatch.setattr(mcp, "seed", seed)
    monkeypatch.setattr(mcp.time, "sleep", request_cleanup)
    mcp.main([])
    assert fake.events.count("connect") == fake.events.count("close") == 1
    assert not fake.nodes
    assert not list(tmp_path.glob("netgraph-mcp-*"))


def test_mcp_changed_seed_cannot_be_deleted(fake):
    with guard.disposable_driver() as driver, driver.session() as session:
        driver._mcp_seed = driver.inventory
        session.run("CREATE (n)")
        fake.mutations.clear()
        with pytest.raises(guard.UnsafeTarget, match="changed"):
            mcp.cleanup(driver)
    fake.assert_no_mutation()


def test_failed_creation_never_stops_a_named_or_guessed_target(fake, monkeypatch):
    monkeypatch.delenv("GITHUB_ACTIONS")
    monkeypatch.delenv("NEO4J_TEST_SERVICE_ID")
    monkeypatch.setenv("NEO4J_TEST_MANAGED", "1")
    docker = Mock(return_value="")
    monkeypatch.setattr(guard, "_docker", docker)
    rejected(fake)
    docker.assert_called_once()
    assert docker.call_args.args[0] == "run"


def test_mcp_real_seed_entry_verifies_before_ddl_and_cleans_exact_graph(fake, monkeypatch):
    monkeypatch.setattr(mcp, "Neo4jRepository", Mock())
    monkeypatch.setattr(mcp, "Neo4jCorrelationRepository", Mock())
    with mcp.connect() as driver:
        ids = mcp.seed(driver)
        assert len(ids["strong_alert"]) == 64
        assert fake.events.index("indexes") < fake.events.index("ddl") < fake.events.index("data")
        mcp.cleanup(driver)
        driver.require_empty()
    assert fake.events[-1] == "close"


def test_mcp_partial_seed_never_falls_back_to_domain_cleanup(fake, monkeypatch):
    repository = Mock()
    repository.write_suricata_alert_events.side_effect = RuntimeError("partial seed")
    monkeypatch.setattr(mcp, "Neo4jRepository", Mock(return_value=repository))
    with mcp.connect() as driver:
        with pytest.raises(RuntimeError, match="partial seed"):
            mcp.seed(driver)
        with pytest.raises(guard.UnsafeTarget):
            mcp.cleanup(driver)
    assert "cleanup" not in fake.mutations
    assert fake.events[-1] == "close"
