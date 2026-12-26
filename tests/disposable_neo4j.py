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
from unittest.mock import patch

from neo4j import GraphDatabase
from neo4j.exceptions import AuthError, DriverError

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
        match = re.fullmatch(r'"([A-Za-z0-9_-]+)"', lines[1])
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

    def check(self, tx, *, writing=False):
        if not self.active:
            raise UnsafeTarget("Run invalidated. No further writes or cleanup allowed.")
        try:
            row = tx.run(_IDENTITY).single(strict=True)
            if not self.expected or row["id"] != self.expected or row["name"] != DATABASE:
                raise UnsafeTarget("Disposable database name or ID mismatch.")
            if writing:
                if self.fresh:
                    # Reject a populated target without collecting its graph.
                    count = tx.run("MATCH (n) RETURN count(n) AS total_nodes").single(strict=True)
                    if type(count["total_nodes"]) is not int or count["total_nodes"] != 0:
                        raise UnsafeTarget("Expected a fresh, empty Neo4j database.")
                before = self.owned
                observed = _inventory(tx)
                # The two deliberate in-run correlation workers can overlap
                # while another acknowledged commit updates the inventory.
                if observed != before and observed != self.owned:
                    raise UnsafeTarget("Non-empty Neo4j database or unexpected graph changes.")
                if self.fresh:
                    _fresh_schema(tx)
        except BaseException as exc:
            self.active = False
            if isinstance(exc, UnsafeTarget) or not isinstance(exc, Exception):
                raise
            raise UnsafeTarget("Could not verify disposable database ownership.") from None


class _Result(list):
    """Buffer the fixture's session.run result before the checked tx commits."""
    def __init__(self, result):
        super().__init__(result)
        self.summary = result.consume()

    def consume(self):
        return self.summary

    def single(self):
        if len(self) > 1:
            raise ValueError("Expected at most one row.")
        return self[0] if self else None

    def data(self):
        return [record.data() for record in self]


class _Session:
    def __init__(self, session, run):
        self._session = session
        self._run = run

    def execute_read(self, work, *args, **kwargs):
        @wraps(work)
        def checked(tx):
            self._run.check(tx)
            return work(tx, *args, **kwargs)
        return self._session.execute_read(checked)

    def execute_write(self, work, *args, **kwargs):
        run = self._run
        entered = False
        pending = None

        @wraps(work)  # retain unit_of_work timeout and metadata
        def checked(tx):
            nonlocal entered, pending
            if entered:
                run.active = False
                raise UnsafeTarget("Refused a repeated write callback.")
            entered = True
            run.check(tx, writing=True)
            result = work(tx, *args, **kwargs)
            try:
                pending = _inventory(tx)
                if isinstance(result, _Result) and result.summary.query_type in {"r", "s"}:
                    if pending != run.owned:
                        raise UnsafeTarget("Graph changed during read or schema operation.")
            except Exception:
                run.active = False
                raise UnsafeTarget("Unable to record transaction inventory.") from None
            return result

        try:
            result = self._session.execute_write(checked)
        except BaseException:
            # A callback error rolls back. After callback return the commit
            # may have succeeded even when no acknowledgement reached us.
            if pending is not None:
                run.active = False
                raise UnsafeTarget("Commit outcome unknown. No cleanup. Discard this run.") from None
            raise
        run.owned = pending
        # ensure_schema and browser smoke issue read probes via session.run
        # first. Keep checking for a pristine schema until the first mutation.
        if not isinstance(result, _Result) or result.summary.query_type != "r":
            run.fresh = False
        return result

    def run(self, query, **params):
        return self.execute_write(lambda tx: _Result(tx.run(query, **params)))

    @contextmanager
    def rollback_only(self):
        tx = self._session.begin_transaction()
        try:
            self._run.check(tx, writing=True)
            yield tx
        finally:
            try:
                tx.rollback()
            except Exception:
                self._run.active = False
                raise UnsafeTarget("Lock transaction rollback failed. Discard this run.") from None


class OwnedDriver:
    def __init__(self, driver, run):
        self._driver = driver
        self._run = run

    @contextmanager
    def session(self, *, database=DATABASE):
        if database != DATABASE or not self._run.active:
            raise UnsafeTarget("Refusing unowned Neo4j session.")
        try:
            with self._driver.session(database=DATABASE) as session:
                yield _Session(session, self._run)
        except (DriverError, AuthError):
            self._run.active = False
            raise UnsafeTarget("Lost disposable database connection. Discard this run.") from None

    def verify_connectivity(self):
        with self.session() as session:
            session.execute_read(lambda tx: None)

    def close(self):
        try:
            self._driver.close()
        except Exception:
            self._run.active = False
            raise UnsafeTarget("Failed to close disposable driver.") from None

    def require_empty(self):
        with self.session() as session:
            session.execute_read(lambda tx: self._run.check(tx, writing=True))
        if self._run.owned != ({}, {}):
            raise UnsafeTarget("Expected an empty disposable graph.")

    @property
    def inventory(self):
        return self._run.owned

    def clear_owned(self):
        """Called only at an exclusive module boundary, never on uncertain commit."""
        if not self._run.active:
            raise UnsafeTarget("Invalidated run. Residual test data may remain.")
        nodes, edges = self._run.owned
        if nodes or edges:
            def remove(tx):
                tx.run("MATCH ()-[r]->() WHERE elementId(r) IN $ids DELETE r", ids=list(edges)).consume()
                tx.run("MATCH (n) WHERE elementId(n) IN $ids DELETE n", ids=list(nodes)).consume()
                if _inventory(tx) != ({}, {}):
                    raise UnsafeTarget("Residual entities after owned cleanup.")
            try:
                with self.session() as session:
                    session.execute_write(remove)
            except BaseException as exc:
                self._run.active = False
                if isinstance(exc, UnsafeTarget) or not isinstance(exc, Exception):
                    raise
                raise UnsafeTarget("Teardown failed. Residual test data may remain.") from None

    @contextmanager
    def bind_client_drivers(self):
        """Also guard real CLI and FastAPI lifespan connections in this process."""
        cfg = self._run.cfg
        if configuration() != cfg:
            raise UnsafeTarget("Changed test connection settings.")
        factory = GraphDatabase.driver

        def connect(uri, *, auth, **kwargs):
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
            run.active = False


@contextmanager
def module_driver(run):
    """Close even if setup fails before pytest receives a fixture value."""
    driver = None
    try:
        try:
            if not run.active or configuration() != run.cfg:
                raise UnsafeTarget("Changed configuration or invalidated test run.")
            kwargs = get_neo4j_driver_kwargs(profile="api")
            kwargs["max_transaction_retry_time"] = 0
            driver = OwnedDriver(GraphDatabase.driver(
                run.cfg["uri"], auth=(run.cfg["username"], run.cfg["password"]), **kwargs,
            ), run)
            driver.require_empty()
        except UnsafeTarget:
            raise
        except Exception:
            run.active = False
            raise UnsafeTarget("Disposable Neo4j connection or inspection failed.") from None
        yield driver
    finally:
        if driver is not None:
            driver.close()


@contextmanager
def disposable_driver():
    with disposable_run() as run, module_driver(run) as driver:
        yield driver
