"""Offline ownership, transaction and lifecycle tests. No Docker or Bolt calls."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from threading import Barrier, Event
import json
import re
from pathlib import Path
import subprocess
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from neo4j import unit_of_work
from neo4j.exceptions import ClientError

from scripts import v2_browser_smoke as smoke
from tests import disposable_neo4j as guard
from tests import mcp_synthetic_data as mcp
from tests.test_neo4j_performance_integration import perf_live_driver

ROOT = Path(__file__).resolve().parents[1]
CID = "c" * 64
DB_ID = "af03" * 16
URI = "bolt://127.0.0.1:17687"


class Rows(list):
    def __init__(self, rows=(), kind="r", **updates):
        super().__init__(rows)
        counts = dict(nodes_created=0, nodes_deleted=0, relationships_created=0, relationships_deleted=0)
        self.summary = SimpleNamespace(query_type=kind, counters=SimpleNamespace(**(counts | updates)))

    def single(self, strict=False):
        if strict and len(self) != 1:
            raise ValueError("unexpected result size")
        return self[0] if self else None

    def consume(self):
        return self.summary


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
        self.on_commit = None
        self.on_query = None
        self.calls = []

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

    def assert_no_mutation(self):
        assert self.mutations.count("data") == 0
        assert self.mutations.count("ddl") == 0
        assert self.mutations.count("cleanup") == 0
        assert "stop" not in self.events

    def execute_read(self, work):
        tx = Transaction(self, work)
        try:
            result = work(tx)
        except BaseException:
            tx.rollback()
            raise
        tx.commit(read=True)
        return result

    def execute_write(self, work):
        self.timeout = getattr(work, "timeout", None)
        tx = Transaction(self, work)
        try:
            result = work(tx)
            if self.failure == "retry":
                tx.rollback()
                tx = Transaction(self, work)
                return work(tx)
            if self.failure == "before_commit":
                raise OSError("commit rejected")
        except BaseException:
            tx.rollback()
            raise
        tx.commit()
        if self.on_commit:
            self.on_commit()
        if self.failure == "commit":
            raise OSError("lost acknowledgement: fake-test-password")
        return result

    def begin_transaction(self):
        return Transaction(self, None)


class Transaction:
    """Read committed data plus local changes. Only commit publishes a delta."""
    def __init__(self, db, work):
        self.db = db
        self.options = getattr(work, "timeout", None), getattr(work, "metadata", None)
        self.added = []
        self.links = []
        self.deleted = set()

    def visible(self, entries):
        return [entry for entry in entries if entry[0] not in self.deleted]

    def commit(self, *, read=False):
        if self.deleted or self.added or self.links:
            self.db.nodes[:] = self.visible(self.db.nodes) + self.added
            self.db.edges[:] = self.visible(self.db.edges) + self.links
        self.db.events.append("read_commit" if read else "commit")

    def rollback(self):
        self.db.events.append("rollback")
        if self.db.failure == "rollback":
            raise OSError("rollback failed")
        self.added.clear()
        self.links.clear()
        self.deleted.clear()

    def run(self, query, **params):
        db = self.db
        db.calls.append((query, *self.options))
        if db.on_query:
            db.on_query(query)
        if query.startswith("CALL db.info"):
            db.events.append("identity")
            return Rows(db.identity)
        if "AS nodes" in query and "AS edges" in query:
            db.events.append("inventory")
            if db.failure == "inspect":
                raise OSError("fake-test-password")
            if db.failure == "no-row":
                return Rows()
            return Rows([dict(nodes=self.visible(db.nodes) + self.added, edges=self.visible(db.edges) + self.links)])
        if query.startswith("SHOW CONSTRAINTS"):
            db.events.append("constraints")
            return Rows([dict(total=db.constraints)])
        if query.startswith("SHOW INDEXES"):
            db.events.append("indexes")
            return Rows([dict(entries=db.indexes)])
        if "AS total_nodes" in query:
            if db.failure == "missing-count":
                return Rows()
            return Rows([dict(total_nodes=len(db.nodes))])
        if "AS unmigrated" in query:
            return Rows([dict(unmigrated_count=0)])
        if query.startswith(("RETURN", "CYPHER replan=force")):
            rows = Rows()
            rows.summary.plan = rows.summary.profile = {"operatorType": "NodeIndexSeek",
                                                        "dbHits": 17}
            if db.failure == "profile_write":
                rows.summary.query_type = "rw"
            return rows
        if "DELETE" in query:
            kind = "cleanup"
        elif "CONSTRAINT" in query or "INDEX" in query:
            kind = "ddl"
        else:
            kind = "data"
        db.events.append(kind)
        db.mutations.append(kind)
        if db.failure == kind:
            raise RuntimeError("injected failure")
        if kind == "cleanup":
            assert "DETACH" not in query
            edges = "DELETE r" in query
            entities = db.edges if edges else db.nodes
            assert set(params["ids"]) == {e[0] for e in entities}
            self.deleted.update(params["ids"])
            return Rows(kind="w", **{("relationships_deleted" if edges else "nodes_deleted"): len(entities)})
        if kind == "ddl":
            return Rows(kind="s")
        if query == "MERGE link":
            if not db.edges:
                self.links.append(["edge", "CORRELATED_WITH", "owned", "peer"])
                return Rows(kind="w", relationships_created=1)
            return Rows(kind="w")
        self.added.append([params.get("key", "owned"), ["IPAddress"]])
        return Rows([{"n": 1}], "rw", nodes_created=1)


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

@pytest.mark.parametrize("bad", ["a", DB_ID[:-1], "x" * 64, DB_ID + '"\n"other'])
def test_malformed_identity_even_if_both_sources_agree(fake, bad):
    fake.shell = f'id\n"{bad}"'
    fake.identity[0]["id"] = bad
    rejected(fake)
    assert "connect" not in fake.events


@pytest.mark.parametrize("change", ["node", "edge", "missing_counts", "reused_id"])
def test_unexplained_delta_is_not_owned(fake, change):
    with guard.disposable_driver() as driver, driver.session() as session:
        session.run("CREATE (n)")
        session.run("CREATE (n)", key="peer")
        previous = driver.inventory

        def work(tx):
            result = tx.run("CREATE (n)", key="second")
            if change == "edge":
                fake.edges.append(["external", "CUSTOM_LINK", "owned", "peer"])
            elif change == "node":
                fake.nodes.append(["external", ["IPAddress"]])
            elif change == "reused_id":
                # A create and delete hidden behind an unchanged ID/label pair.
                result.summary.counters.nodes_created += 1
                result.summary.counters.nodes_deleted += 1
            else:
                result.summary.counters = None

        with pytest.raises(guard.UnsafeTarget):
            session.execute_write(work)
        assert driver.inventory == previous
        assert "second" not in {key for key, _ in fake.nodes}
        with pytest.raises(guard.UnsafeTarget):
            driver.clear_owned()
        assert "cleanup" not in fake.mutations


def test_pending_write_is_rolled_back_before_recovery(fake):
    with guard.disposable_driver() as driver, driver.session() as session:
        def fail(tx):
            tx.run("CREATE (n)").consume()
            assert not fake.nodes
            raise ValueError("application failure")

        with pytest.raises(ValueError, match="application failure"):
            session.execute_write(fail)
        assert not fake.nodes and fake.events[-1] == "rollback"
        session.run("CREATE (n)")
        assert fake.nodes and fake.events[-1] == "commit"
        driver.clear_owned()


def test_invalidation_reaches_an_already_running_worker(fake):
    entered = Barrier(2, timeout=5)
    release = Event()
    with guard.disposable_driver() as driver, ThreadPoolExecutor(2) as pool:
        def other_worker():
            with driver.session() as session:
                def work(tx):
                    tx.run("CREATE (n)", key="other")
                    entered.wait()
                    assert release.wait(5)
                session.execute_write(work)

        other = pool.submit(other_worker)
        entered.wait()
        try:
            fake.failure = "commit"
            with driver.session() as session, pytest.raises(guard.UnsafeTarget):
                session.run("CREATE (n)")
        finally:
            fake.failure = None
            release.set()
        with pytest.raises(guard.UnsafeTarget):
            other.result(timeout=5)
        assert fake.nodes == [["owned", ["IPAddress"]]]
        assert driver.inventory == ({}, {})
        with pytest.raises(guard.UnsafeTarget):
            driver.clear_owned()
        assert "cleanup" not in fake.mutations


def test_late_ack_cannot_publish_after_invalidation(fake):
    with guard.disposable_driver() as driver, driver.session() as session:
        def lose_identity():
            fake.identity.clear()
            with driver.session() as second, pytest.raises(guard.UnsafeTarget):
                second.execute_read(lambda tx: None)

        fake.on_commit = lose_identity
        with pytest.raises(guard.UnsafeTarget):
            session.run("CREATE (n)")
        assert fake.nodes and driver.inventory == ({}, {})
        with pytest.raises(guard.UnsafeTarget):
            driver.clear_owned()


@pytest.mark.parametrize("failure", ["changed", "partial", "cleanup"])
def test_mcp_refusal_survives_module_finalizer(fake, monkeypatch, failure):
    from tests.conftest import disposable_neo4j

    with guard.disposable_run() as run:
        fixture = disposable_neo4j.__wrapped__(run)
        driver = next(fixture)
        if failure == "partial":
            def partial(driver):
                with driver.session() as session:
                    session.run("CREATE (n)")
                raise ValueError("seed interrupted")
            monkeypatch.setattr(mcp, "ensure_schema", partial)
            with pytest.raises(ValueError, match="interrupted"):
                mcp.seed(driver)
        else:
            driver._mcp_seed = driver.inventory
            with driver.session() as session:
                session.run("CREATE (n)")
            if failure == "cleanup":
                driver._mcp_seed = driver.inventory
                fake.failure = "cleanup"
            with pytest.raises(guard.UnsafeTarget):
                mcp.cleanup(driver)
        attempts = fake.mutations.count("cleanup")
        fake.failure = None
        with pytest.raises(guard.UnsafeTarget):
            next(fixture)
        assert fake.mutations.count("cleanup") == attempts
        assert fake.nodes and fake.events[-1] == "close"


def test_mutating_helpers_refuse_raw_driver_before_session(fake):
    from tests import (
        test_anomaly_neo4j_integration as anomaly,
        test_api_correlations_neo4j_integration as api,
        test_api_live_neo4j as live,
        test_correlation_neo4j_integration as corr,
        test_investigation_neo4j_integration as investigation,
        test_operational_hardening_neo4j_integration as hardening,
        test_suricata_alert_neo4j_integration as suricata,
        test_v2_end_to_end_integration as e2e,
        test_zeek_flow_neo4j_integration as zeek,
    )
    fake.session = Mock(side_effect=AssertionError("raw session opened"))
    ids = ["unsafe"]
    for call in (
        lambda: anomaly._cleanup_test_entities(fake, ids, ids, ids),
        lambda: api._cleanup_synthetic(fake, event_ids=ids, obs_ids=ids, def_ids=ids,
                                       scoped_ids=ids, domain_ids=ids, v1_l2s=ids),
        lambda: corr._cleanup_test_entities(fake, event_ids=ids),
        lambda: corr._seed(fake, [], []),
        lambda: suricata._cleanup_test_entities(fake, ids, ids, ids, ids),
        lambda: zeek._cleanup_test_entities(fake, ids, ids, ids),
        lambda: perf_live_driver.__wrapped__(fake),
        lambda: next(live.api_test_client.__wrapped__(fake)),
        lambda: next(api.seeded_api_env.__wrapped__(fake)),
        lambda: next(investigation.seeded_graph.__wrapped__(fake)),
        lambda: next(e2e.live_driver.__wrapped__(fake)),
        lambda: e2e._cleanup_owned_entities(fake, event_ids=ids),
        lambda: hardening._hold_exclusive_node_lock(fake, label="x", key_prop="x", key_val="x").__enter__(),
        lambda: smoke._smoke_on_owned_target(fake, {}),
        lambda: smoke._run_cli([], {}, fake),
        lambda: smoke._cleanup_owned_entities(fake, event_ids=ids, obs_ids=ids, def_ids=ids,
                                              scoped_ids=ids, domain_ids=ids),
        *(lambda module=module: module.live_driver.__wrapped__(fake)
          for module in (anomaly, api, corr, investigation, suricata, zeek)),
    ):
        with pytest.raises(guard.UnsafeTarget):
            call()
        fake.session.assert_not_called()
        fake.assert_no_mutation()


def test_timed_work_excludes_inventory_preflight_and_preserves_options(fake):
    with guard.disposable_driver() as driver, driver.session() as session:
        def timeout(query):
            if query == "slow":
                raise ClientError("work timeout")
        fake.on_query = timeout
        for method, limit in [(session.execute_read, 0.05), (session.execute_write, 0.25)]:
            fake.calls.clear()
            with pytest.raises(ClientError, match="work timeout"):
                method(unit_of_work(timeout=limit, metadata={"tag": "timeout"})(lambda tx: tx.run("slow")))
            assert fake.calls[-1] == ("slow", limit, {"tag": "timeout"})
            assert all(timeout is None for query, timeout, _ in fake.calls if query == guard._INVENTORY)
        fake.assert_no_mutation()

def test_two_workers_overlap_and_reconcile_in_ack_order(fake):
    barrier = Barrier(2, timeout=5)
    visible, release, waiting = Event(), Event(), Event()
    with guard.disposable_driver() as driver, ThreadPoolExecutor(3) as pool:
        def pause_ack():
            fake.on_commit = None
            visible.set()
            assert release.wait(5)

        def worker(key):
            with driver.session() as session:
                def write(tx):
                    tx.run("CREATE (n)", key=key)
                    if key != "third":
                        barrier.wait()
                    if key == "second":
                        assert visible.wait(5)
                session.execute_write(write)

        fake.on_commit = pause_ack
        first = pool.submit(worker, "first")
        second = pool.submit(worker, "second")
        try:
            assert visible.wait(5)
            assert fake.nodes == [["first", ["IPAddress"]]]
            assert driver.inventory == ({}, {})
            fake.on_query = lambda query: waiting.set() if query == guard._IDENTITY else None
            third = pool.submit(worker, "third")
            assert waiting.wait(5)
        finally:
            release.set()
        for future in (first, second, third):
            future.result(timeout=5)
        assert set(driver.inventory[0]) == {"first", "second", "third"}
        assert fake.events.count("commit") == 3
        driver.clear_owned()
        assert not fake.nodes


def test_no_more_queries_or_cleanup_while_invalidated(fake):
    with guard.disposable_driver() as driver, driver.session() as session:
        def work(tx):
            tx.run("CREATE (n)")
            with pytest.raises(guard.UnsafeTarget, match="exclusive"):
                driver.clear_owned()
            tx.run("CREATE (n)", key="late")

        with pytest.raises(guard.UnsafeTarget):
            session.execute_write(work)
        assert fake.mutations == ["data"]
        assert not fake.nodes and fake.events[-1] == "rollback"


def test_callback_cannot_escape_to_another_operation(fake):
    with guard.disposable_driver() as driver, driver.session() as session:
        old = session.execute_write(lambda tx: tx)
        session.run("CREATE (n)")
        with pytest.raises(guard.UnsafeTarget):
            old.run("CREATE (n)")
        assert fake.mutations == ["data"]


@pytest.mark.parametrize("failure", ["before_commit", "commit", "retry", "rollback", "explicit"])
def test_only_acknowledged_transactions_publish(fake, failure):
    with guard.disposable_driver() as driver, driver.session() as session:
        fake.failure = "rollback" if failure == "explicit" else failure
        with pytest.raises(guard.UnsafeTarget):
            if failure == "explicit":
                with session.rollback_only() as tx:
                    tx.run("CREATE (n)")
            else:
                def work(tx):
                    tx.run("CREATE (n)")
                    if failure == "rollback":
                        raise ValueError("callback failed")
                session.execute_write(work)
        assert bool(fake.nodes) == (failure == "commit")
        assert driver.inventory == ({}, {})
        with pytest.raises(guard.UnsafeTarget):
            driver.clear_owned()
        assert fake.mutations == ["data"]


def test_teardown_race_rolls_back_our_deletes(fake):
    with guard.disposable_driver() as driver, driver.session() as session:
        session.run("CREATE (n)")

        def race(query):
            if "DELETE n" in query:
                fake.edges.append(["new", "UNRELATED", "owned", "owned"])
        fake.on_query = race
        with pytest.raises(guard.UnsafeTarget):
            driver.clear_owned()
        assert fake.nodes and fake.edges
        assert fake.events[-1] == "rollback"
        with pytest.raises(guard.UnsafeTarget):
            driver.clear_owned()
        assert fake.mutations.count("cleanup") == 2


def test_structural_inventory_limit_is_explicit(fake):
    # Same-ID/same-label substitution and property-only edits are indistinguishable
    # without external evidence. Do not authorize a shared target on this basis.
    with guard.disposable_driver() as driver, driver.session() as session:
        session.run("CREATE (n)")
        before = driver.inventory
        fake.nodes[0] = ["owned", ["IPAddress"]]
        fake.properties = {"owned": {"other": True}}
        assert session.execute_read(guard._inventory) == before
        assert "cleanup" not in fake.mutations


@pytest.mark.parametrize("phase", ["database identity", "preflight inventory", "post-work inventory"])
def test_guard_timeout_is_not_application_timeout(fake, phase):
    with guard.disposable_driver() as driver, driver.session() as session:
        def timeout(query):
            if query == guard._IDENTITY and phase == "database identity":
                raise ClientError("probe timeout")
            if query == guard._INVENTORY and phase == (
                    "post-work inventory" if fake.mutations else "preflight inventory"):
                raise ClientError("probe timeout")

        fake.on_query = timeout
        with pytest.raises(guard.UnsafeTarget, match=phase):
            session.execute_write(unit_of_work(timeout=0.5)(lambda tx: tx.run("CREATE (n)")))
        assert not fake.nodes
        assert fake.mutations == (["data"] if phase == "post-work inventory" else [])
        with pytest.raises(guard.UnsafeTarget):
            driver.clear_owned()


def test_profile_clock_excludes_probes_and_keeps_original_summary(fake, monkeypatch):
    from scripts import profile_neo4j_queries as profiler
    from tests.test_neo4j_performance_integration import _measurement_clock

    now = 0.0

    def advance(query):
        nonlocal now
        now += 0.125 if query.startswith(("CYPHER", "CREATE")) else 2.0

    with guard.disposable_driver() as driver:
        monkeypatch.setattr(guard, "time", SimpleNamespace(perf_counter=lambda: now))
        fake.on_query = advance
        fake.calls.clear()
        with contextmanager(_measurement_clock.__wrapped__)(driver):
            report = profiler.profile_single_query(driver, "RETURN 1", {})
            assert report["elapsed_ms"] == 125
            assert report["db_hits"] == 17
            assert report["explain_access_operators"][0]["operator"] == "NodeIndexSeek"
            assert not any(query == guard._INVENTORY for query, *_ in fake.calls)
            start = profiler.time.perf_counter()
            with driver.session() as session:
                session.execute_write(unit_of_work(timeout=15)(lambda tx: tx.run("CREATE (n)")))
            assert profiler.time.perf_counter() - start == 0.125


def test_profile_prefix_cannot_authorize_write(fake):
    with guard.disposable_driver() as driver, driver.session() as session:
        fake.failure = "profile_write"
        with pytest.raises(guard.UnsafeTarget):
            session.run("CYPHER replan=force PROFILE CREATE (n)")
        assert "rollback" in fake.events
        with pytest.raises(guard.UnsafeTarget):
            driver.clear_owned()

def test_expired_session_and_closed_driver_cannot_reenter(fake):
    with guard.disposable_run() as run:
        with guard.module_driver(run) as driver:
            with driver.session() as old:
                pass
            with pytest.raises(guard.UnsafeTarget):
                old.run("CREATE (n)")
        with guard.module_driver(run) as next_driver:
            next_driver.require_empty()
            with pytest.raises(guard.UnsafeTarget):
                guard.require_owned(driver)
            with pytest.raises(guard.UnsafeTarget):
                guard.require_owned(Mock(spec=guard.OwnedDriver))
    fake.assert_no_mutation()


def test_timed_write_pins_identity_after_untimed_preflight(fake):
    with guard.disposable_driver() as driver, driver.session() as session:
        def switch(query):
            if query == guard._IDENTITY and fake.calls[-1][1] == 0.25:
                fake.identity[0]["id"] = "b" * 64
        fake.on_query = switch
        with pytest.raises(guard.UnsafeTarget, match="mismatch"):
            session.execute_write(unit_of_work(timeout=0.25)(lambda tx: tx.run("CREATE (n)")))
        fake.assert_no_mutation()


def test_missing_summary_rolls_back_and_blocks_cleanup(fake):
    with guard.disposable_driver() as driver, driver.session() as session:
        def invalid(tx):
            result = tx.run("CREATE (n)")
            result.consume = Mock(side_effect=ValueError("lost summary"))
        with pytest.raises(guard.UnsafeTarget, match="post-work"):
            session.execute_write(invalid)
        assert not fake.nodes and fake.events[-1] == "rollback"
        with pytest.raises(guard.UnsafeTarget):
            driver.clear_owned()
        assert "cleanup" not in fake.mutations

def test_overlapping_workers_reconcile_created_then_unchanged_edge(fake):
    both_started = Barrier(2, timeout=5)
    acknowledged = Event()
    with guard.disposable_driver() as driver, ThreadPoolExecutor(2) as pool:
        with driver.session() as session:
            session.run("CREATE (n)")
            session.run("CREATE (n)", key="peer")

        def worker(first):
            with driver.session() as session:
                def work(tx):
                    both_started.wait()
                    if not first:
                        assert acknowledged.wait(5)
                    return tx.run("MERGE link").consume().counters.relationships_created
                created = session.execute_write(work)
                acknowledged.set()
                return created

        futures = [pool.submit(worker, first) for first in (True, False)]
        assert [f.result(timeout=8) for f in futures] == [1, 0]
        assert driver.inventory[1] == {"edge": ("CORRELATED_WITH", "owned", "peer")}
        driver.clear_owned()
        assert not fake.edges and not fake.nodes


def test_zero_rows_do_not_imply_a_write(fake):
    with guard.disposable_driver() as driver, driver.session() as session:
        assert session.run("RETURN 1 LIMIT 0").consume().query_type == "r"
        fake.constraints = 1
        with pytest.raises(guard.UnsafeTarget, match="schema"):
            session.run("CREATE (n)")
        fake.assert_no_mutation()


def test_close_refused_inside_callback_but_idle_child_can_close(fake):
    with guard.disposable_driver() as driver, driver.session() as session:
        with driver.bind_client_drivers():
            child = guard.GraphDatabase.driver(URI, auth=("neo4j", "fake-test-password"))

        def write(tx):
            child.close()
            with pytest.raises(guard.UnsafeTarget, match="active session"):
                driver.close()
            assert fake.events.count("close") == 1
            tx.run("CREATE (n)")

        session.execute_write(write)
        assert driver.inventory[0] == {"owned": ["IPAddress"]}
        driver.clear_owned()
    assert fake.events.count("close") == 2


@pytest.mark.parametrize("phase", ["read", "write", "ack"])
def test_close_refused_from_other_thread_until_session_exit(fake, phase):
    paused, resume = Event(), Event()

    def wait():
        paused.set()
        assert resume.wait(5)

    with guard.disposable_driver() as driver, ThreadPoolExecutor(1) as pool:
        def worker():
            with driver.session() as session:
                if phase == "ack":
                    fake.on_commit = wait
                    session.run("CREATE (n)")
                elif phase == "write":
                    session.execute_write(lambda tx: (wait(), tx.run("CREATE (n)")))
                else:
                    session.execute_read(lambda tx: (wait(), tx.run("RETURN 1")))

        future = pool.submit(worker)
        try:
            assert paused.wait(5)
            if phase == "ack":
                assert fake.nodes and not driver.inventory[0]
            with pytest.raises(guard.UnsafeTarget, match="active session"):
                driver.close()
            assert "close" not in fake.events
        finally:
            resume.set()
        future.result(timeout=5)
        assert bool(driver.inventory[0]) == (phase != "read")
        fake.on_commit = None
        driver.clear_owned()
    assert fake.events.count("close") == 1


def test_close_refused_during_lock_holder(fake):
    from tests.test_operational_hardening_neo4j_integration import _hold_exclusive_node_lock

    with guard.disposable_driver() as driver:
        with _hold_exclusive_node_lock(driver, label="Canary", key_prop="key", key_val="test"):
            with pytest.raises(guard.UnsafeTarget, match="active session"):
                driver.close()
            assert "close" not in fake.events
        assert fake.events[-1] == "rollback" and not fake.nodes
    assert fake.events[-1] == "close"


def test_close_refused_through_native_session_exit_and_released_on_failure(fake, monkeypatch):
    with guard.disposable_driver() as driver:
        @contextmanager
        def failing_session(*, database):
            with pytest.raises(guard.UnsafeTarget, match="active session"):
                driver.close()
            yield fake
            with pytest.raises(guard.UnsafeTarget, match="active session"):
                driver.close()
            raise RuntimeError("native exit failed")

        monkeypatch.setattr(fake, "session", failing_session)
        with pytest.raises(RuntimeError, match="native exit failed"):
            with driver.session():
                pass
        assert "close" not in fake.events
    assert fake.events.count("close") == 1


@pytest.mark.parametrize("failure", ["consume", "invalid_type", "profile"])
def test_early_summary_failure_blocks_module_finalizer(fake, monkeypatch, failure):
    from neo4j import ResultSummary
    from tests.conftest import disposable_neo4j

    def broken_summary(self):
        if failure == "invalid_type":
            return ResultSummary(None, False, False, {"server": None, "type": "invalid"})
        raise ValueError("summary unavailable")

    with guard.disposable_run() as run:
        fixture = disposable_neo4j.__wrapped__(run)
        driver = next(fixture)
        with driver.session() as session:
            session.run("CREATE (n)", key="baseline")
            with monkeypatch.context() as patch:
                patch.setattr(Rows, "consume", broken_summary)
                query = "CYPHER replan=force PROFILE RETURN 1" if failure == "profile" else "CREATE (n)"
                with pytest.raises(guard.UnsafeTarget, match="summary") as caught:
                    session.run(query)
                if failure == "invalid_type":
                    assert type(caught.value.__context__).__name__ == "BoltProtocolError"
            assert fake.events[-1] == "rollback"
        assert not run.active
        with pytest.raises(guard.UnsafeTarget):
            next(fixture)
        assert fake.nodes == [["baseline", ["IPAddress"]]]
        assert "cleanup" not in fake.mutations and fake.events[-1] == "close"


def test_early_client_error_preserves_rollback_and_recovery(fake, monkeypatch):
    with guard.disposable_driver() as driver, driver.session() as session:
        with monkeypatch.context() as patch:
            patch.setattr(Rows, "consume", Mock(side_effect=ClientError("application timeout")))
            with pytest.raises(ClientError, match="application timeout"):
                session.run("CREATE (n)")
        assert not fake.nodes and fake.events[-1] == "rollback"
        session.run("CREATE (n)")
        driver.clear_owned()


@pytest.mark.parametrize("field", [
    "nodes_created", "nodes_deleted", "relationships_created", "relationships_deleted",
    "missing", "consume",
])
def test_read_summary_rejection_rolls_back_and_disables_cleanup(fake, field):
    with guard.disposable_driver() as driver, driver.session() as session:
        def contradictory(tx):
            rows = tx.run("CREATE (n)")
            rows.summary.query_type = "r"
            rows.summary.counters.nodes_created = 0
            if field == "missing":
                del rows.summary.counters
            elif field == "consume":
                rows.consume = Mock(side_effect=ValueError("missing summary"))
            else:
                setattr(rows.summary.counters, field, 1)

        with pytest.raises(guard.UnsafeTarget):
            session.execute_read(contradictory)
        assert not fake.nodes and fake.events[-1] == "rollback"
        with pytest.raises(guard.UnsafeTarget):
            driver.clear_owned()


def test_fake_read_commit_publishes_pending_changes_unless_guard_rejects(fake):
    with guard.disposable_driver() as driver, driver.session() as session:
        assert session.execute_read(lambda tx: tx.run("RETURN 1").consume().query_type) == "r"
        assert fake.events[-1] == "read_commit"
    # Without the guard a successful callback must not silently drop a pending write.
    fake.execute_read(lambda tx: tx.run("CREATE (n)"))
    assert fake.events[-1] == "read_commit" and fake.nodes == [["owned", ["IPAddress"]]]


@pytest.mark.parametrize("phase", ["cleanup", "domain", "traffic", "alert_run", "alert_consume"])
def test_replacement_timeout_requires_completed_traffic_and_slow_alert(fake, monkeypatch, phase):
    from src.graph import repository
    from src.ingestion.models import AlertRecord, TrafficRecord
    from tests import test_operational_hardening_neo4j_integration as operational

    slow = "synthetic slow alert"
    traffic = [TrafficRecord("src", "dst", "192.0.2.1", "192.0.2.2", "TCP")]
    alerts = [AlertRecord("192.0.2.1", "192.0.2.2", sid=1)]
    timeout = ClientError("application timeout")
    timeout._neo4j_code = "Neo.ClientError.Transaction.TransactionTimedOut"
    original_run = Transaction.run
    stages = []

    def replacement_query(tx, query, **params):
        if query == repository.CYPHER_SCOPED_CLEANUP:
            stage = "cleanup"
            tx.deleted.add("baseline")
            rows = Rows(kind="w", nodes_deleted=1)
        elif query.startswith("MERGE (rd:RoutingDomain"):
            stage = "domain"
            rows = Rows(kind="w")
        elif query == repository.CYPHER_WRITE_TRAFFIC_BATCH:
            stage = "traffic"
            rows = original_run(tx, "CREATE (n)", key="replacement")
        elif query == repository.CYPHER_WRITE_ALERT_BATCH:
            stage = "alert"
            rows = original_run(tx, "CREATE (n)", key="alert")
        else:
            return original_run(tx, query, **params)
        stages.append(stage)
        if tx.options[0] == 15.0:
            return rows
        assert tx.options[0] == 0.25
        if stage == "alert" and phase == "alert_run":
            raise timeout
        if stage == phase or (stage == "alert" and phase == "alert_consume"):
            rows.consume = Mock(side_effect=timeout)
        return rows

    with guard.disposable_driver() as driver:
        with driver.session() as session:
            session.run("CREATE (n)", key="baseline")
        repo = repository.Neo4jRepository(driver, write_timeout_sec=0.25)
        monkeypatch.setattr(Transaction, "run", replacement_query)
        with monkeypatch.context() as patch:
            patch.setattr(repository, "CYPHER_WRITE_ALERT_BATCH", slow)
            observed = operational._observe_alert_timeout(repo, slow, patch)
            with pytest.raises(ClientError) as caught:
                repo.replace_workspace_data(traffic, alerts)
            assert caught.value.code in operational.NEO4J_TRANSACTION_TIMEOUT_CODES
            assert observed.is_set() == phase.startswith("alert_")
            order = ["cleanup", "domain", "traffic", "alert"]
            assert stages == order[:order.index(phase.split("_")[0]) + 1]
        assert fake.events[-1] == "rollback"
        assert fake.nodes == [["baseline", ["IPAddress"]]]
        stages.clear()
        recovered = repository.Neo4jRepository(driver, write_timeout_sec=15.0)
        assert recovered.replace_workspace_data(traffic, alerts) == (1, 1)
        assert stages == order
        assert set(driver.inventory[0]) == {"replacement", "alert"}
        driver.clear_owned()


class _NativeConn:
    """Synthetic Bolt connection driving real neo4j.Session/Result control flow."""

    def __init__(self, db, fault, run_fault=None, defunct_on_reset=False):
        self.db = db
        self.fault = fault
        self.run_fault = run_fault
        self.defunct_on_reset = defunct_on_reset
        self._defunct = False
        self.server_info = SimpleNamespace(
            agent="Neo4j/5.26.29",
            protocol_version=(5, 4),
            address=("127.0.0.1", 17687),
        )
        self.telemetry_enabled = False
        self.local_port = 17687
        self.is_reset = False
        self.protocol_version = (5, 4)
        self.supports_multiple_results = True
        self.unresolved_address = ("127.0.0.1", 17687)
        self.in_use = True
        self._tx = None
        self._read_tx = False
        self._pending = []
        self._results = {}
        self._next_qid = 0
        self.most_recent_qid = -1

    def new_hydration_scope(self):
        return SimpleNamespace(hydration_hooks={}, dehydration_hooks={})

    def defunct(self):
        return self._defunct

    def closed(self):
        return False

    def stale(self):
        return False

    def telemetry(self, _api, on_success=None):
        if on_success:
            self._pending.append((on_success, {}))

    def set_read_timeout(self, _timeout):
        pass

    def reset(self):
        self.is_reset = True

    def begin(self, *, mode=None, timeout=None, metadata=None, on_success=None, **_kwargs):
        self.is_reset = False
        self._read_tx = mode == "r"
        self._tx = Transaction(self.db, SimpleNamespace(timeout=timeout, metadata=metadata))
        if on_success:
            self._pending.append((on_success, {"db": "neo4j"}))

    def run(self, query, parameters=None, *, on_success=None, on_summary=None, **_kwargs):
        params = dict(parameters or {})
        rows = self._tx.run(query, **params)
        keys = list(rows[0].keys()) if rows else []
        records = [[row[k] for k in keys] for row in rows]
        counters = rows.summary.counters
        stats = {
            "nodes-created": counters.nodes_created,
            "nodes-deleted": counters.nodes_deleted,
            "relationships-created": counters.relationships_created,
            "relationships-deleted": counters.relationships_deleted,
        }
        meta = {
            "type": rows.summary.query_type,
            "stats": stats,
            "db": "neo4j",
            "server": self.server_info,
        }
        qid = self._next_qid
        self._next_qid += 1
        self.most_recent_qid = qid
        self._results[qid] = (query, records, meta)
        if on_success:
            run_meta = {"fields": keys, "qid": qid}
            if self.run_fault:
                action = self.run_fault(query, run_meta)
                if isinstance(action, BaseException):
                    def fail_run(_arg, _exc=action):
                        self._defunct = True
                        raise _exc
                    self._pending.append((fail_run, None))
                    return
                if action is not None:
                    run_meta = action
            self._pending.append((on_success, run_meta))

    def pull(self, *, qid=-1, on_records=None, on_success=None, on_failure=None, **_kwargs):
        key = qid if qid in self._results else (self._next_qid - 1)
        query, records, meta = self._results[key]
        if self.fault:
            action = self.fault(query, meta)
            if isinstance(action, BaseException):
                def fail(_arg, _cb=on_failure, _exc=action):
                    if _cb:
                        _cb({})
                    if self.defunct_on_reset:
                        self._defunct = True
                    else:
                        self._tx.rollback()
                        self.is_reset = True
                    raise _exc
                self._pending.append((fail, None))
                return
        if on_records and records:
            self._pending.append((on_records, records))
        if on_success:
            self._pending.append((on_success, meta))

    def discard(self, *, qid=-1, on_success=None, **_kwargs):
        key = qid if qid in self._results else (self._next_qid - 1)
        _query, _records, meta = self._results[key]
        if on_success:
            self._pending.append((on_success, meta))

    def commit(self, *, on_success=None, **_kwargs):
        self._tx.commit(read=self._read_tx)
        if on_success:
            self._pending.append((on_success, {"db": "neo4j"}))

    def rollback(self, *, on_success=None, **_kwargs):
        self._tx.rollback()
        if on_success:
            self._pending.append((on_success, {}))

    def send_all(self):
        pass

    def fetch_all(self):
        while self._pending:
            cb, arg = self._pending.pop(0)
            cb(arg)

    def fetch_message(self):
        if self._pending:
            cb, arg = self._pending.pop(0)
            cb(arg)


class _NativeFakeDriver:
    """Driver adapter returning real neo4j.Session backed by _NativeConn."""

    def __init__(self, db, fault=None, run_fault=None, defunct_on_reset=False):
        self.db = db
        self.fault = fault
        self.run_fault = run_fault
        self.defunct_on_reset = defunct_on_reset
        self.ssr_enabled = False
        self.pool_config = SimpleNamespace(
            workspace_config=None,
            max_transaction_retry_time=0,
        )

    def acquire(self, **_kwargs):
        return _NativeConn(
            self.db,
            self.fault,
            run_fault=self.run_fault,
            defunct_on_reset=self.defunct_on_reset,
        )

    def release(self, conn):
        conn.in_use = False

    def session(self, *, database):
        from neo4j._conf import SessionConfig
        from neo4j._sync.work.session import Session

        assert database == "neo4j"
        cfg = SessionConfig(
            database=database,
            max_transaction_retry_time=0,
            fetch_size=1000,
        )
        return Session(self, cfg)

    def close(self):
        self.db.close()


def _install_native_driver(
    fake, monkeypatch, fault=None, *, run_fault=None, defunct_on_reset=False,
):
    native = _NativeFakeDriver(
        fake, fault=fault, run_fault=run_fault, defunct_on_reset=defunct_on_reset,
    )

    def connect(uri, *, auth, **kwargs):
        assert uri == URI and auth == ("neo4j", "fake-test-password")
        assert kwargs["max_transaction_retry_time"] == 0
        fake.events.append("connect")
        return native

    monkeypatch.setattr(guard.GraphDatabase, "driver", connect)
    return native


@pytest.mark.parametrize("mode", [
    "repo_write", "repo_read", "managed_read_consume", "managed_read_iter",
    "managed_read_single", "managed_write_iter", "managed_write_single",
])
def test_native_managed_result_evidence_loss_invalidates_and_blocks_finalizer(
    fake, monkeypatch, mode,
):
    from src.graph import read_repository, repository
    from src.ingestion.models import TrafficRecord
    from tests.conftest import disposable_neo4j

    corrupt = False

    def inject(query, meta):
        if corrupt and query != guard._IDENTITY and "AS nodes" not in query:
            meta["type"] = "invalid"

    _install_native_driver(fake, monkeypatch, fault=inject)

    with guard.disposable_run() as run:
        fixture = disposable_neo4j.__wrapped__(run)
        driver = next(fixture)
        with driver.session() as session:
            session.run("CREATE (n)", key="baseline")
        assert fake.nodes == [["baseline", ["IPAddress"]]]

        corrupt = True
        with pytest.raises(guard.UnsafeTarget, match="summary") as caught:
            if mode == "repo_write":
                repo = repository.Neo4jRepository(driver, write_timeout_sec=0.25)
                repo.write_traffic_records([
                    TrafficRecord("src", "dst", "192.0.2.1", "192.0.2.2", "TCP")
                ])
            elif mode == "repo_read":
                read_repo = read_repository.Neo4jReadRepository(driver)
                read_repo.list_layer2_identifiers()
            elif mode == "managed_read_consume":
                with driver.session() as session:
                    session.execute_read(lambda tx: tx.run("RETURN 1").consume())
            elif mode == "managed_read_iter":
                with driver.session() as session:
                    session.execute_read(lambda tx: list(tx.run("RETURN 1")))
            elif mode == "managed_read_single":
                with driver.session() as session:
                    session.execute_read(lambda tx: tx.run("RETURN 1").single())
            elif mode == "managed_write_iter":
                with driver.session() as session:
                    session.execute_write(lambda tx: list(tx.run("CREATE (n)", key="second")))
            else:
                with driver.session() as session:
                    session.execute_write(lambda tx: tx.run("CREATE (n)", key="second").single())

        assert type(caught.value.__context__).__name__ == "BoltProtocolError"
        assert fake.events[-1] == "rollback"
        assert not run.active
        assert fake.nodes == [["baseline", ["IPAddress"]]]

        corrupt = False
        with pytest.raises(guard.UnsafeTarget):
            next(fixture)
        assert "cleanup" not in fake.mutations
        assert fake.nodes == [["baseline", ["IPAddress"]]]
        assert fake.events.count("close") == 1


def test_managed_first_consume_inconsistent_summary_invalidates_and_blocks_finalizer(fake):
    from tests.conftest import disposable_neo4j

    with guard.disposable_run() as run:
        fixture = disposable_neo4j.__wrapped__(run)
        driver = next(fixture)
        with driver.session() as session:
            session.run("CREATE (n)", key="baseline")

            def work(tx):
                result = tx.run("CREATE (n)", key="second")
                original = result._result.consume
                calls = {"n": 0}

                def flaky():
                    calls["n"] += 1
                    return None if calls["n"] == 1 else original()

                result._result.consume = flaky
                return result.consume()

            with pytest.raises(guard.UnsafeTarget, match="summary"):
                session.execute_write(work)

        assert fake.events[-1] == "rollback"
        assert not run.active
        with pytest.raises(guard.UnsafeTarget):
            next(fixture)
        assert "cleanup" not in fake.mutations
        assert fake.nodes == [["baseline", ["IPAddress"]]]
        assert fake.events.count("close") == 1


@pytest.mark.parametrize("kind", ["write_timeout", "read_timeout", "write_business", "read_business"])
def test_managed_client_error_and_business_error_preserve_rollback_and_recovery(
    fake, monkeypatch, kind,
):
    from src.graph import repository
    from src.ingestion.models import TrafficRecord
    from tests.conftest import disposable_neo4j

    timeout = ClientError("application timeout")
    timeout._neo4j_code = "Neo.ClientError.Transaction.TransactionTimedOut"
    inject_timeout = False

    def inject(query, _meta):
        if inject_timeout and query != guard._IDENTITY and "AS nodes" not in query:
            return timeout

    _install_native_driver(fake, monkeypatch, fault=inject)

    with guard.disposable_run() as run:
        fixture = disposable_neo4j.__wrapped__(run)
        driver = next(fixture)
        with driver.session() as session:
            session.run("CREATE (n)", key="baseline")

        if kind in ("write_timeout", "read_timeout"):
            inject_timeout = True
            with pytest.raises(ClientError) as caught:
                if kind == "write_timeout":
                    repo = repository.Neo4jRepository(driver, write_timeout_sec=0.25)
                    repo.write_traffic_records([
                        TrafficRecord("src", "dst", "192.0.2.1", "192.0.2.2", "TCP")
                    ])
                else:
                    with driver.session() as session:
                        session.execute_read(lambda tx: tx.run("RETURN 1").consume())
            assert caught.value is timeout
            inject_timeout = False
        else:
            err = ValueError("business rule rejection")
            with pytest.raises(ValueError) as caught:
                with driver.session() as session:
                    if kind == "write_business":
                        def fail_write(tx):
                            tx.run("CREATE (n)", key="rolled_back").consume()
                            raise err
                        session.execute_write(fail_write)
                    else:
                        def fail_read(tx):
                            tx.run("RETURN 1").consume()
                            raise err
                        session.execute_read(fail_read)
            assert caught.value is err

        assert fake.events[-1] == "rollback"
        assert run.active
        assert fake.nodes == [["baseline", ["IPAddress"]]]

        with driver.session() as session:
            assert session.execute_read(lambda tx: tx.run("RETURN 1").consume().query_type) == "r"
            session.run("CREATE (n)", key="recovered")
        assert set(driver.inventory[0]) == {"baseline", "recovered"}

        with pytest.raises(StopIteration):
            next(fixture)
        assert not fake.nodes
        assert fake.events.count("close") == 1


@pytest.mark.parametrize("mode", ["rollback_only", "native_exit"])
def test_terminal_shutdown_defers_close_until_delayed_worker_exits(fake, monkeypatch, mode):
    from tests.test_operational_hardening_neo4j_integration import _hold_exclusive_node_lock

    entered, release = Event(), Event()

    if mode == "rollback_only":
        original_rollback = Transaction.rollback

        def slow_rollback(self):
            entered.set()
            assert release.wait(5)
            return original_rollback(self)

        monkeypatch.setattr(Transaction, "rollback", slow_rollback)
    with guard.disposable_run() as run, ThreadPoolExecutor(1) as pool:
        leaked = {}

        def worker(driver):
            if mode == "rollback_only":
                with _hold_exclusive_node_lock(driver, label="Canary", key_prop="key", key_val="k"):
                    pass
            else:
                with driver.session():
                    pass

        with pytest.raises(RuntimeError, match="primary failure"):
            with guard.module_driver(run) as driver:
                leaked["driver"] = driver
                if mode == "native_exit":
                    @contextmanager
                    def slow_exit_session(*, database):
                        assert database == "neo4j"
                        yield fake
                        entered.set()
                        assert release.wait(5)

                    monkeypatch.setattr(fake, "session", slow_exit_session)
                future = pool.submit(worker, driver)
                assert entered.wait(5)
                if mode == "rollback_only":
                    with pytest.raises(guard.UnsafeTarget, match="exclusive"):
                        driver.clear_owned()
                raise RuntimeError("primary failure")

        driver = leaked["driver"]
        assert fake.events.count("close") == 0
        with pytest.raises(guard.UnsafeTarget):
            with driver.session():
                pytest.fail("new session admitted after terminal shutdown")
        with pytest.raises(guard.UnsafeTarget, match="active session"):
            driver.close()
        assert fake.events.count("close") == 0

        release.set()
        future.result(timeout=5)
        assert fake.events.count("close") == 1
        assert driver._closed
        assert driver._sessions == 0
        driver.close()
        assert fake.events.count("close") == 1
        if mode == "rollback_only":
            assert "cleanup" not in fake.mutations


def test_terminal_shutdown_preserves_child_driver_close_semantics(fake):
    entered, release = Event(), Event()
    with guard.disposable_run() as run, ThreadPoolExecutor(1) as pool:
        children = {}
        with guard.module_driver(run) as parent:
            with parent.bind_client_drivers():
                child = guard.GraphDatabase.driver(URI, auth=("neo4j", "fake-test-password"))
                children["child"] = child

            def child_worker():
                with child.session():
                    entered.set()
                    assert release.wait(5)

            future = pool.submit(child_worker)
            assert entered.wait(5)
            with pytest.raises(guard.UnsafeTarget, match="active session"):
                child.close()
            assert fake.events.count("close") == 0
        # Parent had no active sessions so terminal shutdown closed parent once,
        # while child driver remains open until its session exits and child.close() runs.
        assert fake.events.count("close") == 1
        release.set()
        future.result(timeout=5)
        assert fake.events.count("close") == 1
        children["child"].close()
        assert fake.events.count("close") == 2


@pytest.mark.parametrize("backend", ["fake", "native"])
def test_managed_read_rollback_failure_invalidates_and_blocks_finalizer(fake, monkeypatch, backend):
    from tests.conftest import disposable_neo4j

    if backend == "native":
        _install_native_driver(fake, monkeypatch)

    with guard.disposable_run() as run:
        fixture = disposable_neo4j.__wrapped__(run)
        driver = next(fixture)
        with driver.session() as session:
            session.run("CREATE (n)", key="baseline")
            fake.failure = "rollback"
            with pytest.raises(guard.UnsafeTarget, match="rollback uncertain"):
                def fail_read(tx):
                    tx.run("RETURN 1").consume()
                    raise ValueError("read callback error")
                session.execute_read(fail_read)
        assert not run.active
        fake.failure = None
        with pytest.raises(guard.UnsafeTarget):
            next(fixture)
        assert "cleanup" not in fake.mutations
        assert fake.nodes == [["baseline", ["IPAddress"]]]
        assert fake.events.count("close") == 1


@pytest.mark.parametrize("kind", ["business", "timeout"])
def test_managed_read_successful_rollback_preserves_recovery(fake, kind):
    from tests.conftest import disposable_neo4j

    with guard.disposable_run() as run:
        fixture = disposable_neo4j.__wrapped__(run)
        driver = next(fixture)
        with driver.session() as session:
            session.run("CREATE (n)", key="baseline")
            expected = ClientError("read timeout") if kind == "timeout" else ValueError("read failed")
            with pytest.raises(type(expected)) as caught:
                def fail_read(tx):
                    tx.run("RETURN 1").consume()
                    raise expected
                session.execute_read(fail_read)
            assert caught.value is expected
            assert fake.events[-1] == "rollback"
            assert run.active
            assert session.execute_read(lambda tx: tx.run("RETURN 1").consume().query_type) == "r"
            session.run("CREATE (n)", key="after_read")
        assert set(driver.inventory[0]) == {"baseline", "after_read"}
        with pytest.raises(StopIteration):
            next(fixture)
        assert not fake.nodes
        assert fake.events.count("close") == 1


@pytest.mark.parametrize("mode", ["read", "write"])
def test_native_tx_run_deferred_two_query_failure_blocks_finalizer(fake, monkeypatch, mode):
    from tests.conftest import disposable_neo4j

    corrupt = False

    def inject(query, meta):
        if corrupt and query == "RETURN 1":
            meta["stats"] = 3

    _install_native_driver(fake, monkeypatch, fault=inject)

    with guard.disposable_run() as run:
        fixture = disposable_neo4j.__wrapped__(run)
        driver = next(fixture)
        with driver.session() as session:
            session.run("CREATE (n)", key="baseline")
            corrupt = True

            def work(tx):
                tx.run("RETURN 1")
                tx.run("RETURN 2").consume()

            with pytest.raises(guard.UnsafeTarget, match="summary") as caught:
                if mode == "read":
                    session.execute_read(work)
                else:
                    session.execute_write(work)
            assert isinstance(caught.value.__context__, TypeError)
            assert fake.events[-1] == "rollback"
        assert not run.active
        corrupt = False
        with pytest.raises(guard.UnsafeTarget):
            next(fixture)
        assert "cleanup" not in fake.mutations
        assert fake.nodes == [["baseline", ["IPAddress"]]]
        assert fake.events.count("close") == 1


@pytest.mark.parametrize("case", [
    "repo_write_meta", "repo_read_meta", "managed_read_decode", "managed_write_decode",
])
def test_native_tx_run_malformed_metadata_and_decode_failure_blocks_finalizer(
    fake, monkeypatch, case,
):
    from src.graph import read_repository, repository
    from src.ingestion.models import TrafficRecord
    from tests.conftest import disposable_neo4j

    corrupt = False

    def inject_run(query, run_meta):
        if not corrupt or query == guard._IDENTITY or "AS nodes" in query:
            return None
        if case.endswith("_meta"):
            return 123
        return ValueError("corrupt packstream frame")

    _install_native_driver(fake, monkeypatch, run_fault=inject_run)

    with guard.disposable_run() as run:
        fixture = disposable_neo4j.__wrapped__(run)
        driver = next(fixture)
        with driver.session() as session:
            session.run("CREATE (n)", key="baseline")

        corrupt = True
        with pytest.raises(guard.UnsafeTarget, match="summary") as caught:
            if case == "repo_write_meta":
                repo = repository.Neo4jRepository(driver, write_timeout_sec=0.25)
                repo.write_traffic_records([
                    TrafficRecord("src", "dst", "192.0.2.1", "192.0.2.2", "TCP")
                ])
            elif case == "repo_read_meta":
                read_repository.Neo4jReadRepository(driver).list_layer2_identifiers()
            elif case == "managed_read_decode":
                with driver.session() as session:
                    session.execute_read(lambda tx: tx.run("RETURN 1").consume())
            else:
                with driver.session() as session:
                    session.execute_write(lambda tx: tx.run("CREATE (n)", key="second").consume())

        expected_ctx = TypeError if case.endswith("_meta") else ValueError
        assert isinstance(caught.value.__context__, expected_ctx)
        assert not run.active
        corrupt = False
        with pytest.raises(guard.UnsafeTarget):
            next(fixture)
        assert "cleanup" not in fake.mutations
        assert fake.nodes == [["baseline", ["IPAddress"]]]
        assert fake.events.count("close") == 1


@pytest.mark.parametrize("mode", ["read", "write"])
def test_hidden_reset_failure_behind_client_error_blocks_finalizer(fake, monkeypatch, mode):
    from tests.conftest import disposable_neo4j

    timeout = ClientError("application timeout")
    timeout._neo4j_code = "Neo.ClientError.Transaction.TransactionTimedOut"
    inject_timeout = False

    def inject(query, _meta):
        if inject_timeout and query != guard._IDENTITY and "AS nodes" not in query:
            return timeout

    _install_native_driver(fake, monkeypatch, fault=inject, defunct_on_reset=True)

    with guard.disposable_run() as run:
        fixture = disposable_neo4j.__wrapped__(run)
        driver = next(fixture)
        with driver.session() as session:
            session.run("CREATE (n)", key="baseline")
            inject_timeout = True
            with pytest.raises(guard.UnsafeTarget, match="rollback uncertain"):
                if mode == "read":
                    session.execute_read(lambda tx: tx.run("RETURN 1").consume())
                else:
                    session.execute_write(lambda tx: tx.run("CREATE (n)", key="second").consume())
        assert not run.active
        inject_timeout = False
        with pytest.raises(guard.UnsafeTarget):
            next(fixture)
        assert "cleanup" not in fake.mutations
        assert fake.nodes == [["baseline", ["IPAddress"]]]
        assert fake.events.count("close") == 1


@pytest.mark.parametrize("mode", ["immediate", "deferred"])
def test_native_close_failure_preserves_primary_error_and_invalidates(fake, mode):
    entered, release = Event(), Event()
    primary = ValueError("primary worker error")

    with guard.disposable_run() as run, ThreadPoolExecutor(1) as pool:
        if mode == "immediate":
            with pytest.raises(ValueError) as caught:
                with guard.module_driver(run):
                    fake.failure = "close"
                    raise primary
            assert caught.value is primary
            assert not run.active
            assert fake.events.count("close") == 1
            if hasattr(BaseException, "add_note"):
                assert any("Failed to close disposable driver." in note for note in getattr(caught.value, "__notes__", ()))
        else:
            def worker(driver):
                with driver.session():
                    entered.set()
                    assert release.wait(5)
                    raise primary

            with guard.module_driver(run) as driver:
                future = pool.submit(worker, driver)
                assert entered.wait(5)
                fake.failure = "close"
            assert fake.events.count("close") == 0
            release.set()
            with pytest.raises(ValueError) as caught:
                future.result(timeout=5)
            assert caught.value is primary
            assert not run.active
            assert fake.events.count("close") == 1
            if hasattr(BaseException, "add_note"):
                assert any("Failed to close disposable driver." in note for note in getattr(caught.value, "__notes__", ()))


def test_rollback_only_hidden_reset_failure_blocks_finalizer(fake, monkeypatch):
    from tests.conftest import disposable_neo4j

    timeout = ClientError("application timeout")
    timeout._neo4j_code = "Neo.ClientError.Transaction.TransactionTimedOut"
    inject_timeout = False

    def inject(query, _meta):
        if inject_timeout and query != guard._IDENTITY and "AS nodes" not in query:
            return timeout

    _install_native_driver(fake, monkeypatch, fault=inject, defunct_on_reset=True)

    with guard.disposable_run() as run:
        fixture = disposable_neo4j.__wrapped__(run)
        driver = next(fixture)
        with driver.session() as session:
            session.run("CREATE (n)", key="baseline")
            inject_timeout = True
            with pytest.raises(guard.UnsafeTarget, match="rollback failed"):
                with session.rollback_only() as tx:
                    tx.run("CREATE (n)", key="locked").consume()
        assert not run.active
        inject_timeout = False
        with pytest.raises(guard.UnsafeTarget):
            next(fixture)
        assert "cleanup" not in fake.mutations
        assert fake.nodes == [["baseline", ["IPAddress"]]]
        assert fake.events.count("close") == 1
