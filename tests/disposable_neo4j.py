"""Exclusive Neo4j test runs. Never adopt an operator-supplied database.

One runner owns a fresh container for the entire serial suite. The Docker
daemon, CI job context and local OS are trusted. Other writers are forbidden.
"""
from __future__ import annotations

from contextlib import contextmanager
from functools import wraps
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import tempfile
import time
from threading import Lock, RLock, local
from unittest.mock import patch

from neo4j import GraphDatabase
from neo4j.exceptions import AuthError, ClientError, DriverError

try:
    from neo4j._exceptions import BoltError
except ImportError:  # pragma: no cover - defensive across driver versions
    BoltError = ()

from src.config import get_neo4j_driver_kwargs
from src.services.v2_demo_helpers import (
    demo_lifecycle_lock,
    require_disposable_neo4j_env,
    validate_demo_target_database,
)

IMAGE = "neo4j:5.26.29-community"
DATABASE = "neo4j"
LABEL = "netgraph.disposable"
_IDENTITY = "CALL db.info() YIELD id, name RETURN id, name"


class UnsafeTarget(RuntimeError):
    """No more mutations are allowed for this run."""


def configuration():
    if os.environ.get("RUN_NEO4J_INTEGRATION") != "1":
        raise UnsafeTarget("Set RUN_NEO4J_INTEGRATION=1 for disposable tests.")
    try:
        cfg = require_disposable_neo4j_env()
        database = os.environ.get("NEO4J_TEST_DATABASE", DATABASE)
        validate_demo_target_database(database)
    except Exception:
        raise UnsafeTarget("Missing test configuration or non-loopback Neo4j host.") from None
    if (database != DATABASE or cfg["username"] != "neo4j" or not cfg["password"].strip()
            or cfg["uri"] != os.environ["NEO4J_TEST_URI"]
            or not re.fullmatch(r"bolt://127\.0\.0\.1:[1-9][0-9]{0,4}", cfg["uri"])):
        raise UnsafeTarget("Expected direct IPv4 loopback Bolt, explicit port and neo4j database.")
    return cfg


def _docker(*args, env=None):
    # A remote Docker context cannot attest to a port on this host.
    host = "npipe:////./pipe/docker_engine" if os.name == "nt" else "unix:///var/run/docker.sock"
    try:
        return subprocess.run(
            ["docker", "--host", host, *args], env=env,
            capture_output=True, text=True, check=True, timeout=30,
        ).stdout.strip()
    except (OSError, subprocess.SubprocessError, UnicodeError):
        raise UnsafeTarget("Disposable container operation failed. Check for residual resources.") from None


def _inspect(cid, owner, port):
    # Do not request Config.Env (credentials).
    fields = ("Id", "State.Running", "Config.Image", "Config.Labels",
              "NetworkSettings.Ports", "HostConfig.Tmpfs", "HostConfig.Binds",
              "HostConfig.VolumesFrom")
    template = "[" + ",".join("{{json ." + f + "}}" for f in fields) + "]"
    try:
        actual, running, image, labels, ports, tmpfs, binds, volumes = json.loads(
            _docker("inspect", "--type", "container", "--format", template, cid)
        )
        if (actual == cid and running is True and image == IMAGE and labels.get(LABEL) == owner
                and ports["7687/tcp"] == [{"HostIp": "127.0.0.1", "HostPort": port}]
                and isinstance(tmpfs, dict) and "/data" in tmpfs and not binds and not volumes):
            return
    except (ValueError, TypeError, KeyError, AttributeError):
        pass
    raise UnsafeTarget("Unverified disposable container identity, storage or port mapping.")


def _database_id(cfg, cid):
    # Independent identity over the container's own loopback, never via the
    # published host port. Pass credentials by environment name only.
    output = _docker(
        "exec", "-e", "NEO4J_USERNAME", "-e", "NEO4J_PASSWORD", cid,
        "cypher-shell", "-a", "bolt://127.0.0.1:7687", "-d", DATABASE,
        "--format", "plain", "CALL db.info() YIELD id RETURN id",
        env={**os.environ, "NEO4J_USERNAME": cfg["username"], "NEO4J_PASSWORD": cfg["password"]},
    )
    lines = output.splitlines()
    if len(lines) == 2 and lines[0] == "id":
        # Pinned 5.26.29 db.info() uses StoreIdDecodeUtils.decodeId (hex).
        match = re.fullmatch(r'"([0-9a-fA-F]{64})"', lines[1])
        if match:
            return match[1]
    raise UnsafeTarget("Missing or ambiguous container database ID.")


@contextmanager
def _target(cfg):
    port = cfg["uri"].rsplit(":", 1)[1]
    cid = os.environ.get("NEO4J_TEST_SERVICE_ID")
    managed = os.environ.get("NEO4J_TEST_MANAGED")
    if cid is not None:
        job = os.getenv("GITHUB_JOB")
        run, attempt = os.getenv("GITHUB_RUN_ID", ""), os.getenv("GITHUB_RUN_ATTEMPT", "")
        if (managed is not None or os.getenv("GITHUB_ACTIONS") != "true"
                or job not in {"neo4j-integration", "v2-browser-smoke", "mcp-adapter"}
                or not run.isdecimal() or not attempt.isdecimal()
                or not re.fullmatch("[a-f0-9]{64}", cid)):
            raise UnsafeTarget("Missing or ambiguous job service identity.")
        owner = f"ci-{job}-{run}-{attempt}"
    elif managed == "1" and not os.getenv("GITHUB_ACTIONS"):
        owner = secrets.token_hex(16)
        cid = _docker(
            "run", "--pull=never", "--rm", "-d", "--label", f"{LABEL}={owner}",
            "--tmpfs", "/data", "--tmpfs", "/logs", "-p", f"127.0.0.1:{port}:7687",
            "-e", "NEO4J_AUTH", IMAGE,
            env={**os.environ, "NEO4J_AUTH": "neo4j/" + cfg["password"]},
        )
        if not re.fullmatch("[a-f0-9]{64}", cid):
            raise UnsafeTarget("Unknown container creation outcome. Check for residual resources.")
    else:
        raise UnsafeTarget("Requires a job service or NEO4J_TEST_MANAGED=1 for a NEW container.")

    try:
        with demo_lifecycle_lock(
            neo4j_uri="test-container:" + cid, neo4j_database=DATABASE,
            manifest_path=Path(tempfile.gettempdir()) / ("netgraph-" + cid),
        ):
            _inspect(cid, owner, port)
            deadline = time.monotonic() + 90
            while True:
                try:
                    expected = _database_id(cfg, cid)
                    break
                except UnsafeTarget:
                    if not managed or time.monotonic() >= deadline:
                        raise
                    time.sleep(2)  # Only readiness probes, never retry writes.
            _inspect(cid, owner, port)
            yield expected
    finally:
        if managed:
            # Only the full ID returned by our own run. Docker --rm disposes
            # of anonymous resources. No name lookup, volume deletion or prune.
            try:
                _docker("stop", "--time", "10", cid)
            except UnsafeTarget:
                raise UnsafeTarget(f"Failed to stop owned disposable container {cid}.") from None


# Keep an exact inventory of the small synthetic graph. Fixed IPs, prefixes
# and labels are not ownership proofs. A new relationship, even between two
# owned nodes, must stop teardown before any DETACH DELETE can run.
_INVENTORY = """
CALL {
  MATCH (n) RETURN collect([elementId(n), labels(n)]) AS nodes
}
CALL {
  MATCH (a)-[r]->(b)
  RETURN collect([elementId(r), type(r), elementId(a), elementId(b)]) AS edges
}
RETURN nodes, edges
"""


def _inventory(tx):
    row = tx.run(_INVENTORY).single(strict=True)
    if not isinstance(row["nodes"], list) or not isinstance(row["edges"], list):
        raise UnsafeTarget("Incomplete graph inventory.")
    nodes = {key: sorted(labels) for key, labels in row["nodes"]}
    edges = {key: (kind, src, dst) for key, kind, src, dst in row["edges"]}
    if len(nodes) != len(row["nodes"]) or len(edges) != len(row["edges"]):
        raise UnsafeTarget("Ambiguous graph inventory.")
    if (any(not isinstance(key, str) or not key for key in (*nodes, *edges))
            or any(src not in nodes or dst not in nodes for _, src, dst in edges.values())):
        raise UnsafeTarget("Incomplete entity or endpoint evidence.")
    return nodes, edges


def _fresh_schema(tx):
    constraints = tx.run("SHOW CONSTRAINTS YIELD name RETURN count(*) AS total").single(strict=True)
    indexes = tx.run(
        "SHOW INDEXES YIELD type, entityType RETURN collect([type, entityType]) AS entries"
    ).single(strict=True)
    if (type(constraints["total"]) is not int or constraints["total"] != 0
            or sorted(indexes["entries"]) != [["LOOKUP", "NODE"], ["LOOKUP", "RELATIONSHIP"]]):
        raise UnsafeTarget("Unexpected application schema on disposable target.")


class _Run:
    def __init__(self, expected, cfg):
        self.cfg = cfg
        self.expected = expected
        self.owned = ({}, {})
        self.fresh = True
        self.active = True
        self.state = RLock()
        # Serialize inspection and the commit/ack window, never application work.
        # Invalidation uses a separate lock so it cannot queue behind a lost ack.
        self.publication = Lock()
        self.writers = 0
        self.cleaning = False
        self.clock = local()

    def invalidate(self):
        with self.state:
            self.active = False

    def require_active(self):
        with self.state:
            if not self.active:
                raise UnsafeTarget("Run invalidated. No further writes or cleanup allowed.")

    @contextmanager
    def writing(self, *, cleanup=False):
        with self.state:
            self.require_active()
            if self.cleaning or (cleanup and self.writers):
                self.invalidate()
                raise UnsafeTarget("Cleanup requires an exclusive module boundary.")
            self.writers += 1
            self.cleaning = cleanup
        try:
            yield
        finally:
            with self.state:
                self.writers -= 1
                self.cleaning = False

    @contextmanager
    def probe(self, phase):
        start = time.perf_counter()
        try:
            self.require_active()
            yield
            self.require_active()
        except BaseException as exc:
            self.invalidate()
            if isinstance(exc, UnsafeTarget) or not isinstance(exc, Exception):
                raise
            raise UnsafeTarget(f"Could not verify disposable ownership during {phase}.") from None
        finally:
            self.clock.cost = getattr(self.clock, "cost", 0.0) + (time.perf_counter() - start)

    def perf_counter(self):
        return time.perf_counter() - getattr(self.clock, "cost", 0.0)

    def preflight(self, session, *, writing):
        # Include the separate transaction round trip once in excluded probe time.
        previous = getattr(self.clock, "cost", 0.0)
        start = time.perf_counter()
        try:
            session.execute_read(lambda tx: self.check(tx, writing=writing))
        except BaseException as exc:
            self.invalidate()
            if isinstance(exc, UnsafeTarget) or not isinstance(exc, Exception):
                raise
            raise UnsafeTarget("Ownership preflight transaction failed.") from None
        finally:
            self.clock.cost = previous + (time.perf_counter() - start)

    def check(self, tx, *, writing=False):
        with self.probe("database identity"):
            row = tx.run(_IDENTITY).single(strict=True)
            if row["id"] != self.expected or row["name"] != DATABASE:
                raise UnsafeTarget("Disposable database name or ID mismatch.")
        if writing:
            with self.publication, self.probe("preflight inventory"):
                if self.fresh:
                    count = tx.run("MATCH (n) RETURN count(n) AS total_nodes").single(strict=True)
                    if type(count["total_nodes"]) is not int or count["total_nodes"] != 0:
                        raise UnsafeTarget("Expected a fresh, empty Neo4j database.")
                if _inventory(tx) != self.owned:
                    raise UnsafeTarget("Non-empty Neo4j database or unexpected graph changes.")
                if self.fresh:
                    _fresh_schema(tx)


def _structural_counts(summary):
    if summary.query_type not in {"r", "s", "w", "rw"}:
        raise UnsafeTarget("Unknown transaction query type.")
    counters = summary.counters
    counts = (counters.nodes_created, counters.nodes_deleted,
              counters.relationships_created, counters.relationships_deleted)
    if any(type(count) is not int or count < 0 for count in counts):
        raise UnsafeTarget("Invalid transaction counters.")
    if summary.query_type in {"r", "s"} and any(counts):
        raise UnsafeTarget("Query type contradicts transaction counters.")
    return counts


class _CheckedResult:
    """Wrap managed transaction results so evidence loss invalidates the run."""

    def __init__(self, result, run):
        self._result = result
        self._run = run
        self._summary = None

    def _fail(self, exc):
        if isinstance(exc, ClientError) and not isinstance(exc, AuthError):
            raise exc
        self._run.invalidate()
        if isinstance(exc, UnsafeTarget) or not isinstance(exc, Exception):
            raise exc
        raise UnsafeTarget("Could not obtain result summary.") from None

    def _call(self, func, *args, **kwargs):
        try:
            return func(*args, **kwargs)
        except BaseException as exc:
            self._fail(exc)

    def consume(self):
        summary = self._call(self._result.consume)
        if self._summary is None:
            try:
                _structural_counts(summary)
            except BaseException as exc:
                self._run.invalidate()
                if isinstance(exc, UnsafeTarget) or not isinstance(exc, Exception):
                    raise
                raise UnsafeTarget("Could not obtain result summary.") from None
            self._summary = summary
        return self._summary

    def __iter__(self):
        iterator = self._call(iter, self._result)
        while True:
            try:
                record = next(iterator)
            except StopIteration:
                return
            except BaseException as exc:
                self._fail(exc)
            yield record

    def single(self, *args, **kwargs):
        return self._call(self._result.single, *args, **kwargs)

    def data(self, *args, **kwargs):
        return self._call(self._result.data, *args, **kwargs)

    def fetch(self, *args, **kwargs):
        return self._call(self._result.fetch, *args, **kwargs)

    def graph(self, *args, **kwargs):
        return self._call(self._result.graph, *args, **kwargs)

    def keys(self, *args, **kwargs):
        return self._call(self._result.keys, *args, **kwargs)

    def peek(self, *args, **kwargs):
        return self._call(self._result.peek, *args, **kwargs)

    def to_df(self, *args, **kwargs):
        return self._call(self._result.to_df, *args, **kwargs)

    def to_eager_result(self, *args, **kwargs):
        return self._call(self._result.to_eager_result, *args, **kwargs)

    def value(self, *args, **kwargs):
        return self._call(self._result.value, *args, **kwargs)

    def values(self, *args, **kwargs):
        return self._call(self._result.values, *args, **kwargs)

    def closed(self, *args, **kwargs):
        return self._call(self._result.closed, *args, **kwargs)

    def __getattr__(self, name):
        return getattr(self._result, name)


class _Work:
    """The fixture callbacks use only run(). Wrap results to guard evidence."""
    def __init__(self, tx, run):
        self._tx = tx
        self._run = run
        self.results = []

    def run(self, *args, **kwargs):
        self._run.require_active()
        if self._tx is None:
            raise UnsafeTarget("Transaction callback has ended.")
        try:
            result = self._tx.run(*args, **kwargs)
        except (DriverError, AuthError, BoltError):
            self._run.invalidate()
            raise UnsafeTarget("Lost disposable database connection. Discard this run.") from None
        wrapped = _CheckedResult(result, self._run)
        self.results.append(wrapped)
        return wrapped

    def verify(self, before, after):
        # Under exclusive container ownership, reconcile actual ID additions AND
        # removals against this transaction's counters, not just net cardinality.
        # Counts don't prove provenance against other writers or detect property
        # edits / indistinguishable ID reuse. Never use this on a shared target.
        totals = [0] * 4
        mutated = False
        for result in self.results:
            summary = result.consume()
            for i, count in enumerate(_structural_counts(summary)):
                totals[i] += count
            mutated |= summary.query_type != "r"
        for i, (old, new) in enumerate(zip(before, after)):
            if (len(new.keys() - old.keys()) != totals[2 * i]
                    or len(old.keys() - new.keys()) != totals[2 * i + 1]
                    or any(old[k] != new[k] for k in old.keys() & new.keys())):
                raise UnsafeTarget("Unexplained graph changes. Discard this run.")
        return mutated


class _Result(list):
    """Buffer the fixture's session.run result before the checked tx commits."""
    def __init__(self, result, run):
        # Buffering can surface a server-side application error or fail to
        # decode the summary before the regular post-callback checks run.
        try:
            super().__init__(result)
            self.summary = result.consume()
        except ClientError as exc:
            if isinstance(exc, AuthError):
                run.invalidate()
                raise UnsafeTarget("Lost disposable database connection. Discard this run.") from None
            raise
        except UnsafeTarget:
            run.invalidate()
            raise
        except BaseException as exc:
            run.invalidate()
            if not isinstance(exc, Exception):
                raise
            raise UnsafeTarget("Could not obtain result summary.") from None

    def consume(self):
        return self.summary

    def single(self):
        if len(self) > 1:
            raise ValueError("Expected at most one row.")
        return self[0] if self else None

    def data(self):
        return [record.data() for record in self]


class _Session:
    def __init__(self, session, driver):
        self._session = session
        self._driver = driver
        self._run = driver._run

    def _require_open(self):
        require_owned(self._driver)
        if self._session is None:
            raise UnsafeTarget("Disposable session has ended.")

    def execute_read(self, work, *args, **kwargs):
        self._require_open()
        run = self._run
        callback_error = None
        timed = getattr(work, "timeout", None) is not None
        if timed:
            run.preflight(self._session, writing=False)

        @wraps(work)
        def checked(tx):
            nonlocal callback_error
            callback_error = None
            if not timed:
                run.check(tx)
            run.require_active()
            view = _Work(tx, run)
            try:
                result = work(view, *args, **kwargs)
            except BaseException as exc:
                callback_error = exc
                raise
            finally:
                view._tx = None
            with run.probe("read summary"):
                for row in view.results:
                    summary = row.consume()
                    _structural_counts(summary)
                    if summary.query_type != "r":
                        raise UnsafeTarget("Unexpected mutation in a read transaction.")
            return result

        try:
            return self._session.execute_read(checked)
        except BaseException as exc:
            if callback_error is not None and callback_error is not exc:
                run.invalidate()
                raise UnsafeTarget("Callback rollback uncertain. Discard this run.") from None
            raise

    def execute_write(self, work, *args, **kwargs):
        with self._run.writing():
            return self._write(work, *args, **kwargs)

    def _write(self, work, *args, **kwargs):
        self._require_open()
        run = self._run
        entered = publishing = False
        pending = callback_error = None
        timed = getattr(work, "timeout", None) is not None
        if timed:
            # Keep full preflight out of the server's application timeout.
            # Still pin identity inside every mutating transaction.
            run.preflight(self._session, writing=True)

        @wraps(work)
        def checked(tx):
            nonlocal entered, publishing, pending, callback_error
            if entered:
                run.invalidate()
                raise UnsafeTarget("Refused a repeated write callback.")
            entered = True
            run.check(tx, writing=not timed)
            view = _Work(tx, run)
            try:
                result = work(view, *args, **kwargs)
            except BaseException as exc:
                callback_error = exc
                raise
            finally:
                view._tx = None

            # An overlapping worker can finish its application queries while
            # the first one commits. Compare against the last acknowledged
            # state, then hold the publication slot through our own ack.
            run.publication.acquire()
            publishing = True
            with run.probe("post-work inventory"):
                observed = _inventory(tx)
                mutated = view.verify(run.owned, observed)
                pending = observed, mutated
            return result

        try:
            try:
                result = self._session.execute_write(checked)
            except BaseException as exc:
                if pending is not None:
                    run.invalidate()
                    raise UnsafeTarget("Commit outcome unknown. No cleanup. Discard this run.") from None
                if callback_error is not None and callback_error is not exc:
                    run.invalidate()
                    raise UnsafeTarget("Callback rollback uncertain. Discard this run.") from None
                raise
            with run.state:
                run.require_active()
                if pending is None:
                    run.invalidate()
                    raise UnsafeTarget("Missing transaction acknowledgement evidence.")
                run.owned, mutated = pending
                if mutated:
                    run.fresh = False
            return result
        finally:
            if publishing:
                run.publication.release()

    def run(self, query, **params):
        if query.startswith(("CYPHER replan=force PROFILE ", "CYPHER replan=force EXPLAIN ")):
            # execute_read verifies native query types before commit. The prefix
            # selects the profiler path but cannot authorize a mutation.
            return self.execute_read(lambda tx: _Result(tx.run(query, **params), self._run))
        return self.execute_write(lambda tx: _Result(tx.run(query, **params), self._run))

    @contextmanager
    def rollback_only(self):
        self._require_open()
        with self._run.writing():
            tx = self._session.begin_transaction()
            view = _Work(tx, self._run)
            try:
                self._run.check(tx, writing=True)
                yield view
            finally:
                view._tx = None
                try:
                    tx.rollback()
                except BaseException:
                    self._run.invalidate()
                    raise UnsafeTarget("Lock transaction rollback failed. Discard this run.") from None


def require_owned(driver):
    if (type(driver) is not OwnedDriver or type(driver._run) is not _Run
            or driver._closed or driver._closing):
        raise UnsafeTarget("Mutation requires an open disposable test driver.")
    driver._run.require_active()


class OwnedDriver:
    def __init__(self, driver, run):
        self._driver = driver
        self._closed = False
        self._closing = False
        self._sessions = 0
        self._run = run

    def _close_native(self):
        try:
            self._driver.close()
        except Exception:
            self._run.invalidate()
            raise UnsafeTarget("Failed to close disposable driver.") from None

    @contextmanager
    def session(self, *, database=DATABASE):
        # Reserve this driver before opening a native session and release
        # only after native __exit__. Never hold the state lock during I/O.
        with self._run.state:
            require_owned(self)
            if database != DATABASE:
                raise UnsafeTarget("Refusing unowned Neo4j session.")
            self._sessions += 1
        try:
            with self._driver.session(database=DATABASE) as session:
                checked = _Session(session, self)
                try:
                    yield checked
                finally:
                    checked._session = None
        except (DriverError, AuthError, BoltError):
            self._run.invalidate()
            raise UnsafeTarget("Lost disposable database connection. Discard this run.") from None
        finally:
            should_close = False
            with self._run.state:
                self._sessions -= 1
                if self._closing and not self._closed and self._sessions == 0:
                    self._closed = True
                    should_close = True
            if should_close:
                self._close_native()

    def perf_counter(self):
        """Integration profiler clock less measured ownership probes on this thread."""
        return self._run.perf_counter()

    def verify_connectivity(self):
        with self.session() as session:
            session.execute_read(lambda tx: None)

    def close(self):
        with self._run.state:
            if self._closed:
                return
            if self._sessions:
                raise UnsafeTarget("Cannot close disposable driver with active sessions.")
            self._closed = True
            self._closing = True
        self._close_native()

    def _shutdown(self):
        """Terminal fixture teardown: stop new sessions and close once idle."""
        with self._run.state:
            if self._closed:
                return
            self._closing = True
            if self._sessions:
                return
            self._closed = True
        self._close_native()

    def require_empty(self):
        with self.session() as session:
            self._run.preflight(session._session, writing=True)
        if self.inventory != ({}, {}):
            self.invalidate()
            raise UnsafeTarget("Expected an empty disposable graph.")

    @property
    def inventory(self):
        with self._run.state:
            nodes, edges = self._run.owned
            return {k: list(v) for k, v in nodes.items()}, edges.copy()

    def invalidate(self):
        self._run.invalidate()

    def clear_owned(self, *, expected=None):
        """No destructive fallback on a refused or unacknowledged cleanup."""
        require_owned(self)
        with self._run.writing(cleanup=True):
            nodes, edges = self._run.owned
            if expected is not None and expected != (nodes, edges):
                self.invalidate()
                raise UnsafeTarget("Owned graph changed. Refusing cleanup.")
            if not nodes and not edges:
                self.require_empty()
                return

            def remove(tx):
                tx.run("MATCH ()-[r]->() WHERE elementId(r) IN $ids DELETE r", ids=list(edges)).consume()
                tx.run("MATCH (n) WHERE elementId(n) IN $ids DELETE n", ids=list(nodes)).consume()
                if _inventory(tx) != ({}, {}):
                    raise UnsafeTarget("Residual entities after owned cleanup.")
            try:
                with self.session() as session:
                    session._write(remove)
            except BaseException as exc:
                self.invalidate()
                if isinstance(exc, UnsafeTarget) or not isinstance(exc, Exception):
                    raise
                raise UnsafeTarget("Teardown failed. Residual test data may remain.") from None

    @contextmanager
    def bind_client_drivers(self):
        """Also guard real CLI and FastAPI lifespan connections in this process."""
        require_owned(self)
        cfg = self._run.cfg
        if configuration() != cfg:
            self.invalidate()
            raise UnsafeTarget("Changed test connection settings.")
        factory = GraphDatabase.driver

        def connect(uri, *, auth, **kwargs):
            require_owned(self)
            if uri != cfg["uri"] or auth != (cfg["username"], cfg["password"]):
                raise UnsafeTarget("Unexpected client connection.")
            kwargs["max_transaction_retry_time"] = 0
            try:
                return OwnedDriver(factory(uri, auth=auth, **kwargs), self._run)
            except Exception:
                raise UnsafeTarget("Failed to create bound test connection.") from None

        with patch.object(GraphDatabase, "driver", connect):
            yield


@contextmanager
def disposable_run():
    cfg = configuration()
    with _target(cfg) as expected:
        run = _Run(expected, cfg)
        try:
            yield run
        finally:
            run.invalidate()


@contextmanager
def module_driver(run):
    """Close even if setup fails before pytest receives a fixture value."""
    driver = None
    try:
        try:
            run.require_active()
            if configuration() != run.cfg:
                raise UnsafeTarget("Changed configuration or invalidated test run.")
            kwargs = get_neo4j_driver_kwargs(profile="api")
            kwargs["max_transaction_retry_time"] = 0
            driver = OwnedDriver(GraphDatabase.driver(
                run.cfg["uri"], auth=(run.cfg["username"], run.cfg["password"]), **kwargs,
            ), run)
            driver.require_empty()
        except UnsafeTarget:
            run.invalidate()
            raise
        except Exception:
            run.invalidate()
            raise UnsafeTarget("Disposable Neo4j connection or inspection failed.") from None
        yield driver
    finally:
        if driver is not None:
            driver._shutdown()


@contextmanager
def disposable_driver():
    with disposable_run() as run, module_driver(run) as driver:
        yield driver
