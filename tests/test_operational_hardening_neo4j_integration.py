"""
Live Neo4j 5.x integration tests for Phase 5D.1A timeout enforcement and error mapping.

Strictly opt-in via RUN_NEO4J_INTEGRATION=1 and NEO4J_TEST_* credentials.
Performs zero database mutations (read-only queries only).
"""

from __future__ import annotations

import os
import pytest
from fastapi import Depends
from fastapi.testclient import TestClient
from neo4j import GraphDatabase, unit_of_work
from neo4j.exceptions import AuthError, ClientError, ServiceUnavailable

from src.api.app import NEO4J_TRANSACTION_TIMEOUT_CODES, create_app
from src.api.dependencies import get_read_repository
from src.config import get_neo4j_driver_kwargs
from src.graph.read_repository import Neo4jReadRepository


@pytest.fixture(scope="module")
def live_timeout_driver():
    """Connect to the disposable Neo4j 5.x test database using validated API driver kwargs."""
    if os.environ.get("RUN_NEO4J_INTEGRATION") != "1":
        pytest.skip("Live Neo4j integration tests disabled (set RUN_NEO4J_INTEGRATION=1 to enable)")

    test_uri = os.environ.get("NEO4J_TEST_URI")
    test_user = os.environ.get("NEO4J_TEST_USERNAME")
    test_pass = os.environ.get("NEO4J_TEST_PASSWORD")

    if not test_uri or not test_user or not test_pass:
        pytest.skip(
            "RUN_NEO4J_INTEGRATION=1 is set but required test configuration "
            "(NEO4J_TEST_URI, NEO4J_TEST_USERNAME, NEO4J_TEST_PASSWORD) is incomplete"
        )

    driver = None
    try:
        driver_kwargs = get_neo4j_driver_kwargs(profile="api")
        driver = GraphDatabase.driver(
            test_uri,
            auth=(test_user, test_pass),
            **driver_kwargs,
        )
        driver.verify_connectivity()
    except (ServiceUnavailable, AuthError, Exception) as exc:
        if driver is not None:
            driver.close()
        pytest.fail(f"Failed to connect to test Neo4j instance at {test_uri}: {exc}")

    yield driver

    if driver is not None:
        driver.close()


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
