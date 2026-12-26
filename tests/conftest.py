"""
Pytest configuration and shared test fixtures.
"""

import os
import pytest

# Ensure environment variables are present at import/collection time
os.environ.setdefault("NEO4J_URI", "bolt://localhost:7687")
os.environ.setdefault("NEO4J_USERNAME", "neo4j_test")
os.environ.setdefault("NEO4J_PASSWORD", "test_password")
os.environ.setdefault("TRAFFIC_CSV_PATH", "data/samples/sample_traffic.tsv")
os.environ.setdefault("ALERTS_JSON_PATH", "data/samples/sample_alerts.json")


@pytest.fixture(autouse=True)
def setup_test_environment(monkeypatch):
    """Set default test environment variables for each test execution."""
    monkeypatch.setenv("NEO4J_URI", "bolt://localhost:7687")
    monkeypatch.setenv("NEO4J_USERNAME", "neo4j_test")
    monkeypatch.setenv("NEO4J_PASSWORD", "test_password")
    monkeypatch.setenv("TRAFFIC_CSV_PATH", "data/samples/sample_traffic.tsv")
    monkeypatch.setenv("ALERTS_JSON_PATH", "data/samples/sample_alerts.json")


@pytest.fixture(scope="session")
def neo4j_run():
    """One exclusive service per serial suite. No DB access during collection."""
    if os.environ.get("RUN_NEO4J_INTEGRATION") != "1":
        pytest.skip("Live Neo4j integration tests disabled (set RUN_NEO4J_INTEGRATION=1)")
    from tests.disposable_neo4j import disposable_run

    with disposable_run() as run:
        yield run


@pytest.fixture(scope="module")
def disposable_neo4j(neo4j_run):
    """Keep shared schema, release only this module's recorded graph entities."""
    from tests.disposable_neo4j import module_driver

    with module_driver(neo4j_run) as driver:
        yield driver
        driver.clear_owned()
