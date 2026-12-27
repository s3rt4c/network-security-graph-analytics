"""
Live Neo4j 5.x integration tests for Phase 5D.1A timeout enforcement, write rollback,
and atomic workspace replacement under server-enforced transaction timeouts.

Strictly opt-in via RUN_NEO4J_INTEGRATION=1 and NEO4J_TEST_* credentials.
Targets only an isolated disposable Neo4j test database.
"""

from __future__ import annotations

from contextlib import contextmanager
import io
import json
import threading
from types import SimpleNamespace
import pytest
from fastapi import Depends
from fastapi.testclient import TestClient
from neo4j import unit_of_work
from neo4j.exceptions import ClientError

from src.api.app import (
    NEO4J_LOCK_CLIENT_STOPPED_CODES,
    NEO4J_TRANSACTION_TIMEOUT_CODES,
    create_app,
)
from src.api.dependencies import get_read_repository, get_write_repository
from src.graph.read_repository import Neo4jReadRepository
from src.graph.repository import (
    CYPHER_SCOPED_CLEANUP,
    CYPHER_WRITE_ALERT_BATCH,
    CYPHER_WRITE_TRAFFIC_BATCH,
    Neo4jRepository,
)
from src.graph.schema import ensure_schema
from src.ingestion.models import AlertRecord, TrafficRecord
from src.services.import_service import _IMPORT_MUTATION_LOCK
from tests.disposable_neo4j import require_owned


@pytest.fixture(scope="module")
def live_timeout_driver(disposable_neo4j):
    return disposable_neo4j


@pytest.mark.integration
def test_live_neo4j_driver_timeout_kwargs_and_normal_read_succeed(live_timeout_driver):
    """Verify Neo4j 5.x accepts API driver timeout kwargs and normal reads succeed."""
    app = create_app()
    read_repo = Neo4jReadRepository(live_timeout_driver)
    app.dependency_overrides[get_read_repository] = lambda: read_repo

    client = TestClient(app)
    ready_resp = client.get("/ready")
    assert ready_resp.status_code == 200
    assert ready_resp.json()["database"] == "connected"

    ips_resp = client.get("/api/v1/network/ips?limit=5")
    assert ips_resp.status_code == 200
    assert "items" in ips_resp.json()


@pytest.mark.integration
def test_live_neo4j_managed_read_timeout_code_and_http_504(live_timeout_driver):
    """Trigger a real read-only Neo4j 5.x transaction timeout via unit_of_work and verify HTTP 504."""
    slow_cypher = (
        "UNWIND range(1, 25000) AS a "
        "UNWIND range(1, 25000) AS b "
        "RETURN count(*) AS c"
    )

    def _slow_read(tx):
        return tx.run(slow_cypher).single()["c"]

    # 1. Verify exact Neo4j 5.x driver exception and server status code directly
    with live_timeout_driver.session() as session:
        with pytest.raises(ClientError) as exc_info:
            session.execute_read(unit_of_work(timeout=0.05)(_slow_read))

    real_exc = exc_info.value
    print(f"Verified live Neo4j 5.x timeout error code: {real_exc.code!r}")
    assert real_exc.code in NEO4J_TRANSACTION_TIMEOUT_CODES, (
        f"Unexpected Neo4j 5.x timeout code {real_exc.code!r}; "
        f"expected one of {sorted(NEO4J_TRANSACTION_TIMEOUT_CODES)}"
    )

    # 2. Verify FastAPI error handler maps the real live Neo4j 5.x timeout to sanitized HTTP 504
    app = create_app()
    read_repo = Neo4jReadRepository(live_timeout_driver, read_timeout_sec=0.05)
    app.dependency_overrides[get_read_repository] = lambda: read_repo

    @app.get("/_test/live-timeout")
    def _trigger_live_timeout(repo: Neo4jReadRepository = Depends(get_read_repository)):
        with repo.driver.session() as session:
            return {"count": repo._execute_read(session, _slow_read)}

    client = TestClient(app, raise_server_exceptions=False)
    resp = client.get("/_test/live-timeout")
    assert resp.status_code == 504
    assert resp.json() == {"detail": "Database query timed out"}
    assert "Neo.ClientError" not in resp.text
    assert "UNWIND" not in resp.text


@contextmanager
def _hold_exclusive_node_lock(driver, *, label: str, key_prop: str, key_val: str):
    """Hold an uncommitted exclusive Neo4j write lock on a test node until context exit."""
    require_owned(driver)
    lock_acquired = threading.Event()
    release_lock = threading.Event()
    holder_errors: list[BaseException] = []

    def _lock_holder() -> None:
        try:
            with driver.session() as lock_session:
                with lock_session.rollback_only() as tx:
                    rec = tx.run(
                        f"MATCH (n:{label} {{{key_prop}: $val}}) "
                        f"SET n._lock_holder = 1 RETURN n.{key_prop} AS k",
                        val=key_val,
                    ).single()
                    if rec is None:
                        raise RuntimeError(
                            f"Lock target ({label} {{{key_prop}={key_val!r}}}) not found."
                        )
                    lock_acquired.set()
                    release_lock.wait(timeout=20.0)
        except BaseException as exc:  # pragma: no cover - surfaced to caller thread
            holder_errors.append(exc)
            lock_acquired.set()

    thread = threading.Thread(target=_lock_holder, daemon=True)
    thread.start()
    try:
        assert lock_acquired.wait(timeout=10.0), "Timed out acquiring Neo4j test lock"
        if holder_errors:
            raise holder_errors[0]
        yield
    finally:
        release_lock.set()
        thread.join(timeout=10.0)
        assert not thread.is_alive(), "Lock-holder thread failed to terminate cleanly"
        if holder_errors:
            raise holder_errors[0]


@pytest.mark.integration
def test_live_neo4j_managed_write_timeout_rolls_back_partial_writes(live_timeout_driver):
    """Prove a real server-enforced write timeout rolls back an earlier write in the same tx."""
    canary_marker = "phase5d-partial-write-must-rollback"
    post_recovery_marker = "phase5d-subsequent-valid-write"
    slow_compute_cypher = (
        "UNWIND range(1, 25000) AS a "
        "UNWIND range(1, 25000) AS b "
        "RETURN count(*) AS c"
    )

    try:
        write_repo = Neo4jRepository(live_timeout_driver, write_timeout_sec=0.25)

        slow_query_reached = threading.Event()

        def _partial_write_then_timeout(tx):
            # Step 1: Execute a real write inside the managed write transaction.
            created = tx.run(
                "CREATE (c:Phase5DWriteTimeoutCanary {marker: $marker}) RETURN c.marker AS m",
                marker=canary_marker,
            ).single()
            assert created is not None and created["m"] == canary_marker

            # Step 2: Exceed the configured server-side transaction timeout inside the same tx.
            slow_query_reached.set()
            tx.run(slow_compute_cypher).single()

        with live_timeout_driver.session() as session:
            with pytest.raises(ClientError) as exc_info:
                write_repo._execute_write(session, _partial_write_then_timeout)

        real_exc = exc_info.value
        assert slow_query_reached.is_set(), "Timeout before the slow query"
        print(f"Verified live Neo4j 5.x write timeout error code: {real_exc.code!r}")
        assert real_exc.code in NEO4J_TRANSACTION_TIMEOUT_CODES, (
            f"Unexpected Neo4j 5.x write timeout code {real_exc.code!r}; "
            f"expected one of {sorted(NEO4J_TRANSACTION_TIMEOUT_CODES)}"
        )

        # Verify partial write was completely rolled back by Neo4j
        with live_timeout_driver.session() as verify_session:
            canary_cnt = verify_session.execute_read(
                lambda tx: tx.run(
                    "MATCH (c:Phase5DWriteTimeoutCanary {marker: $marker}) RETURN count(c) AS cnt",
                    marker=canary_marker,
                ).single()["cnt"]
            )
            assert canary_cnt == 0

        # Verify subsequent valid managed write succeeds after the timeout failure
        recovery_repo = Neo4jRepository(live_timeout_driver, write_timeout_sec=15.0)
        with live_timeout_driver.session() as ok_session:
            recovery_repo._execute_write(
                ok_session,
                lambda tx: tx.run(
                    "CREATE (c:Phase5DWriteTimeoutCanary {marker: $marker}) RETURN c.marker",
                    marker=post_recovery_marker,
                ).single(),
            )
            recovered_cnt = ok_session.execute_read(
                lambda tx: tx.run(
                    "MATCH (c:Phase5DWriteTimeoutCanary {marker: $marker}) RETURN count(c) AS cnt",
                    marker=post_recovery_marker,
                ).single()["cnt"]
            )
            assert recovered_cnt == 1
    finally:
        with live_timeout_driver.session() as cleanup_session:
            cleanup_session.run(
                "MATCH (n:Phase5DWriteTimeoutCanary) DETACH DELETE n"
            ).consume()


@pytest.mark.integration
def test_live_neo4j_lock_contention_timeout_rolls_back_and_maps_to_503(live_timeout_driver):
    """Verify server-terminated lock-waiting write rolls back partial writes and maps to HTTP 503."""
    lock_id = "phase5d-write-timeout-lock"
    canary_marker = "phase5d-lock-contended-partial-write"

    with live_timeout_driver.session() as setup_session:
        setup_session.run(
            "MERGE (l:Phase5DWriteTimeoutLock {lock_id: $lock_id})",
            lock_id=lock_id,
        ).consume()

    try:
        write_repo = Neo4jRepository(live_timeout_driver, write_timeout_sec=0.5)

        lock_query_reached = threading.Event()

        def _partial_write_then_contend(tx):
            created = tx.run(
                "CREATE (c:Phase5DWriteTimeoutCanary {marker: $marker}) RETURN c.marker AS m",
                marker=canary_marker,
            ).single()
            assert created is not None and created["m"] == canary_marker

            lock_query_reached.set()
            tx.run(
                "MATCH (l:Phase5DWriteTimeoutLock {lock_id: $lock_id}) "
                "SET l.touched_by_tx2 = true RETURN l.lock_id AS k",
                lock_id=lock_id,
            ).consume()

        with _hold_exclusive_node_lock(
            live_timeout_driver,
            label="Phase5DWriteTimeoutLock",
            key_prop="lock_id",
            key_val=lock_id,
        ):
            with live_timeout_driver.session() as session:
                with pytest.raises(ClientError) as exc_info:
                    write_repo._execute_write(session, _partial_write_then_contend)

        real_exc = exc_info.value
        assert lock_query_reached.is_set(), "Timeout before the contended query"
        lock_query_reached.clear()
        print(f"Verified live Neo4j 5.x lock-wait termination code: {real_exc.code!r}")
        assert real_exc.code in (NEO4J_LOCK_CLIENT_STOPPED_CODES | NEO4J_TRANSACTION_TIMEOUT_CODES)

        # Verify partial write was completely rolled back by Neo4j
        with live_timeout_driver.session() as verify_session:
            canary_cnt = verify_session.execute_read(
                lambda tx: tx.run(
                    "MATCH (c:Phase5DWriteTimeoutCanary {marker: $marker}) RETURN count(c) AS cnt",
                    marker=canary_marker,
                ).single()["cnt"]
            )
            assert canary_cnt == 0

        # Verify FastAPI error handler maps live lock-wait termination to sanitized 503 (or 504)
        app = create_app()
        app.dependency_overrides[get_write_repository] = lambda: write_repo

        @app.post("/_test/live-lock-timeout")
        def _trigger_live_lock_timeout(repo: Neo4jRepository = Depends(get_write_repository)):
            with repo.driver.session() as session:
                repo._execute_write(session, _partial_write_then_contend)
                return {"ok": True}

        client = TestClient(app, raise_server_exceptions=False)
        with _hold_exclusive_node_lock(
            live_timeout_driver,
            label="Phase5DWriteTimeoutLock",
            key_prop="lock_id",
            key_val=lock_id,
        ):
            resp = client.post("/_test/live-lock-timeout")

        assert lock_query_reached.is_set(), "HTTP failure before the contended query"
        print(f"Verified live lock-wait timeout HTTP status: {resp.status_code} body={resp.json()}")
        assert resp.status_code == 503
        assert resp.json() == {"detail": "Database service temporarily busy or unavailable"}
        assert "ForsetiClient" not in resp.text

        with live_timeout_driver.session() as verify_session2:
            canary_cnt2 = verify_session2.execute_read(
                lambda tx: tx.run(
                    "MATCH (c:Phase5DWriteTimeoutCanary {marker: $marker}) RETURN count(c) AS cnt",
                    marker=canary_marker,
                ).single()["cnt"]
            )
            assert canary_cnt2 == 0
    finally:
        with live_timeout_driver.session() as cleanup_session:
            cleanup_session.run(
                "MATCH (n) WHERE n:Phase5DWriteTimeoutCanary OR n:Phase5DWriteTimeoutLock "
                "DETACH DELETE n"
            ).consume()


def _observe_alert_timeout(repo, slow_query, monkeypatch):
    """Observe only this import's callback. Keep the repository's native timeout wiring."""
    observed = threading.Event()
    execute_write = repo._execute_write

    def execute(session, work):
        def checked(tx):
            traffic_done = False

            def alert_call(operation, *args, **kwargs):
                try:
                    return operation(*args, **kwargs)
                except ClientError as exc:
                    if traffic_done and exc.code in NEO4J_TRANSACTION_TIMEOUT_CODES:
                        observed.set()
                    raise

            def run(query, **params):
                if query == slow_query:
                    result = alert_call(tx.run, query, **params)
                    return SimpleNamespace(consume=lambda: alert_call(result.consume))
                result = tx.run(query, **params)
                if query != CYPHER_WRITE_TRAFFIC_BATCH:
                    return result

                def consume():
                    nonlocal traffic_done
                    summary = result.consume()
                    traffic_done = True
                    return summary

                return SimpleNamespace(consume=consume)

            return work(SimpleNamespace(run=run))

        return execute_write(session, checked)

    monkeypatch.setattr(repo, "_execute_write", execute)
    return observed


@pytest.mark.integration
def test_live_neo4j_atomic_workspace_replacement_timeout_preserves_baseline_and_releases_lock(
    live_timeout_driver,
    monkeypatch,
):
    """Verify real POST /api/v1/import atomic replacement rolls back on server write timeout.

    Proves:
    - Scoped cleanup + replacement traffic writes execute inside replace_workspace_data()
      and then hit a real server-enforced Neo4j write timeout during alert persistence.
    - FastAPI returns sanitized HTTP 504.
    - Previously committed baseline workspace remains 100% intact.
    - Zero partial replacement workspace data is visible.
    - _IMPORT_MUTATION_LOCK is released cleanly after failure.
    - Subsequent valid POST /api/v1/import succeeds.
    """
    monkeypatch.delenv("CORS_ORIGINS", raising=False)
    monkeypatch.delenv("DATA_IMPORT_TRUSTED_ORIGINS", raising=False)
    monkeypatch.setenv("DATA_IMPORT_ENABLED", "true")

    ensure_schema(live_timeout_driver)
    seed_repo = Neo4jRepository(live_timeout_driver, batch_size=50, write_timeout_sec=15.0)
    read_repo = Neo4jReadRepository(live_timeout_driver)

    baseline_traffic = [
        TrafficRecord(
            eth_src_resolved="00:00:00:00:00:11",
            eth_dst_resolved="00:00:00:00:00:12",
            ip_src="198.51.100.91",
            ip_dst="198.51.100.92",
            protocol="TCP",
            src_port=50000,
            dst_port=443,
            observed_packet_count=20,
            observed_bytes=5000,
            first_seen=100.0,
            last_seen=120.0,
            observed_window_seconds=20.0,
            observed_l2_pairs=(("00:00:00:00:00:11", "00:00:00:00:00:12"),),
        ),
        TrafficRecord(
            eth_src_resolved="00:00:00:00:00:11",
            eth_dst_resolved="00:00:00:00:00:13",
            ip_src="198.51.100.91",
            ip_dst="198.51.100.93",
            protocol="UDP",
            src_port=50001,
            dst_port=53,
            observed_packet_count=4,
            observed_bytes=400,
            first_seen=105.0,
            last_seen=106.0,
            observed_window_seconds=1.0,
            observed_l2_pairs=(("00:00:00:00:00:11", "00:00:00:00:00:13"),),
        ),
    ]
    baseline_alerts = [
        AlertRecord(
            "198.51.100.91",
            "198.51.100.92",
            sid=9501,
            message="Baseline Timeout Rollback Alert",
            priority=1,
            protocol="TCP",
        ),
    ]
    seed_repo.replace_workspace_data(
        traffic_records=baseline_traffic,
        alert_records=baseline_alerts,
    )

    try:
        baseline_ips, baseline_total_ips = read_repo.list_ips()
        baseline_ip_set = {x["address"] for x in baseline_ips}
        assert baseline_ip_set == {"198.51.100.91", "198.51.100.92", "198.51.100.93"}

        baseline_alerts_items, baseline_total_alerts = read_repo.list_alert_facts()
        assert baseline_total_alerts == 1
        baseline_fact_key = baseline_alerts_items[0]["fact_key"]
        _, baseline_total_corrs = read_repo.list_traffic_alert_correlations()
        assert baseline_total_corrs == 1

        replacement_tsv = (
            "eth_src_resolved\teth_dst_resolved\tip_src\tip_dst\tunused1\tunused2\tprotocol\n"
            "00:ff:ff:ff:ff:01\t00:ff:ff:ff:ff:02\t198.51.100.201\t198.51.100.202\t-\t-\tTCP\n"
        ).encode("utf-8")
        replacement_alerts_json = json.dumps(
            [
                {
                    "src_ip": "198.51.100.201",
                    "dst_ip": "198.51.100.202",
                    "sid": 9599,
                    "message": "Replacement Workspace Alert",
                    "priority": 1,
                    "protocol": "TCP",
                }
            ]
        ).encode("utf-8")

        # Slow alert persistence (Step 3 of replace_workspace_data) so Step 1 (CYPHER_SCOPED_CLEANUP)
        # and Step 2 (CYPHER_WRITE_TRAFFIC_BATCH) both execute inside the single managed write
        # transaction before Neo4j enforces the 0.25s server-side transaction timeout.
        original_alert_cypher = CYPHER_WRITE_ALERT_BATCH
        timed_out_alert_cypher = (
            "UNWIND range(1, 25000) AS _a "
            "UNWIND range(1, 25000) AS _b "
            "WITH count(*) AS _cnt\n"
            + original_alert_cypher
        )
        monkeypatch.setattr(
            "src.graph.repository.CYPHER_WRITE_ALERT_BATCH",
            timed_out_alert_cypher,
        )

        app = create_app()
        short_timeout_repo = Neo4jRepository(
            live_timeout_driver,
            batch_size=50,
            write_timeout_sec=0.25,
        )
        alert_timeout = _observe_alert_timeout(short_timeout_repo, timed_out_alert_cypher, monkeypatch)
        app.dependency_overrides[get_write_repository] = lambda: short_timeout_repo
        client = TestClient(
            app,
            base_url="http://127.0.0.1:8000",
            raise_server_exceptions=False,
        )
        trusted_headers = {
            "Origin": "http://127.0.0.1:8000",
            "Sec-Fetch-Site": "same-origin",
        }

        resp = client.post(
            "/api/v1/import",
            headers=trusted_headers,
            files={
                "traffic_file": (
                    "replacement_traffic.tsv",
                    io.BytesIO(replacement_tsv),
                    "text/tab-separated-values",
                ),
                "alerts_file": (
                    "replacement_alerts.json",
                    io.BytesIO(replacement_alerts_json),
                    "application/json",
                ),
            },
        )

        print(f"Verified live atomic import timeout HTTP status: {resp.status_code} body={resp.json()}")
        assert resp.status_code == 504
        assert alert_timeout.is_set(), "Expected timeout in slow alert batch after completed traffic write"
        assert resp.json() == {"detail": "Database query timed out"}
        assert "Neo.ClientError" not in resp.text

        # Prove concurrency lock was cleanly released on timeout failure
        assert _IMPORT_MUTATION_LOCK.acquire(blocking=False) is True
        _IMPORT_MUTATION_LOCK.release()

        # Prove previously committed baseline workspace survived 100% intact
        post_ips, post_total_ips = read_repo.list_ips()
        post_ip_set = {x["address"] for x in post_ips}
        assert post_total_ips == baseline_total_ips
        assert post_ip_set == baseline_ip_set
        assert "198.51.100.201" not in post_ip_set
        assert "198.51.100.202" not in post_ip_set

        post_alerts, post_total_alerts = read_repo.list_alert_facts()
        assert post_total_alerts == 1
        assert post_alerts[0]["fact_key"] == baseline_fact_key
        assert post_alerts[0]["sid"] == 9501

        _, post_total_corrs = read_repo.list_traffic_alert_correlations()
        assert post_total_corrs == 1

        with live_timeout_driver.session() as verify_session:
            rel_post = verify_session.run(
                "MATCH (src:IPAddress {address: '198.51.100.91'})"
                "-[r:COMMUNICATED_TO {flow_key: $key}]->"
                "(dst:IPAddress {address: '198.51.100.92'}) "
                "RETURN r.observed_packet_count AS pkts, r.observed_bytes AS bytes",
                key=baseline_traffic[0].flow_key,
            ).single()
            assert rel_post is not None
            assert rel_post["pkts"] == 20
            assert rel_post["bytes"] == 5000

        # Prove subsequent valid import succeeds cleanly once normal Cypher/timeout is active
        monkeypatch.setattr("src.graph.repository.CYPHER_WRITE_ALERT_BATCH", original_alert_cypher)
        normal_timeout_repo = Neo4jRepository(
            live_timeout_driver,
            batch_size=50,
            write_timeout_sec=15.0,
        )
        app.dependency_overrides[get_write_repository] = lambda: normal_timeout_repo

        ok_resp = client.post(
            "/api/v1/import",
            headers=trusted_headers,
            files={
                "traffic_file": (
                    "replacement_traffic.tsv",
                    io.BytesIO(replacement_tsv),
                    "text/tab-separated-values",
                ),
                "alerts_file": (
                    "replacement_alerts.json",
                    io.BytesIO(replacement_alerts_json),
                    "application/json",
                ),
            },
        )
        assert ok_resp.status_code == 200
        ok_body = ok_resp.json()
        assert ok_body["success"] is True
        assert ok_body["workspace_replaced"] is True
        assert ok_body["traffic_records_persisted"] == 1
        assert ok_body["alert_facts_persisted"] == 1

        replaced_ips, _ = read_repo.list_ips()
        assert {x["address"] for x in replaced_ips} == {"198.51.100.201", "198.51.100.202"}
        replaced_alerts, replaced_total_alerts = read_repo.list_alert_facts()
        assert replaced_total_alerts == 1
        assert replaced_alerts[0]["sid"] == 9599
    finally:
        with live_timeout_driver.session() as cleanup_session:
            cleanup_session.run(CYPHER_SCOPED_CLEANUP).consume()
