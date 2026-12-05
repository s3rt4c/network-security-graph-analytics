"""
Real End-to-End Browser Smoke Validation Script (Phase 4E).

Seeds deterministic synthetic demo fixtures into a verified-empty, local disposable
Neo4j container via the real V2 CLI entrypoints, boots FastAPI (`uvicorn`) + React
(`vite`), drives headless Chromium via Playwright across the Correlations workflow
(Legacy V1 + V2 Alert-Flow Correlations + Evidence Inspector + RoutingDomain filter
+ unverified_incomplete lifecycle), verifies no observable browser-triggered Neo4j
mutations, and cleans up ONLY entities owned by this run.

Safety Guards (Fail-Closed):
  - Requires explicit RUN_NEO4J_INTEGRATION=1 and NEO4J_TEST_* credentials.
  - Rejects any non-loopback NEO4J_TEST_URI host (allows only localhost, 127.0.0.1, ::1).
  - Refuses to mutate or delete data if the target Neo4j database is non-empty
    (`MATCH (n) RETURN count(n)` must equal 0 before any schema DDL or writes).
  - Refuses to run if local ports 127.0.0.1:8000 or 127.0.0.1:5173 are already occupied,
    and verifies owned child processes remain alive and serve expected payloads.

Prerequisites:
  - RUN_NEO4J_INTEGRATION=1
  - NEO4J_TEST_URI (local loopback Bolt URI), NEO4J_TEST_USERNAME, NEO4J_TEST_PASSWORD
  - Empty disposable Neo4j instance (e.g. fresh `docker compose up -d neo4j-test`)
  - Playwright Chromium browser installed (`playwright` package + `playwright install chromium`)
  - Frontend dependencies installed under `frontend/`
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
from typing import Any, Callable, Dict, Iterable, List, Optional, Set, Tuple
from urllib.error import URLError
from urllib.parse import parse_qs, urlparse
from urllib.request import urlopen

from neo4j import GraphDatabase

_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from src.config import get_neo4j_driver_kwargs
from src.correlation import CorrelationPolicy
from src.graph.schema import ensure_schema
from src.ingestion.v2_models import format_canonical_decimal
from src.services.v2_demo_helpers import (
    ALLOWED_NEO4J_SCHEMES as _ALLOWED_NEO4J_SCHEMES,
    DEMO_BRANCH_DOMAIN as _BRANCH_DOMAIN,
    DEMO_CORP_DOMAIN as _CORP_DOMAIN,
    DEMO_DIR as _DEMO_DIR,
    DEMO_DOMAINS,
    DEMO_RULESET_NS as _DEMO_RULESET_NS,
    LOOPBACK_HOSTS as _LOOPBACK_HOSTS,
    assert_database_is_empty as _shared_assert_database_is_empty,
    cleanup_owned_entities as _shared_cleanup_owned_entities,
    precompute_demo_entity_ids as _shared_precompute_demo_entity_ids,
    require_disposable_neo4j_env as _shared_require_disposable_neo4j_env,
    snapshot_full_disposable_graph as _shared_snapshot_full_disposable_graph,
    validate_disposable_neo4j_uri as _shared_validate_disposable_neo4j_uri,
)

_DEMO_DOMAINS = list(DEMO_DOMAINS)

_API_HOST = "127.0.0.1"
_API_PORT = 8000
_VITE_HOST = "127.0.0.1"
_VITE_PORT = 5173
_ALLOWED_BROWSER_NETLOCS = frozenset({f"{_VITE_HOST}:{_VITE_PORT}", f"{_API_HOST}:{_API_PORT}"})


def validate_disposable_neo4j_uri(uri: str) -> str:
    """Validate that a Neo4j URI targets only a local loopback disposable endpoint."""
    return _shared_validate_disposable_neo4j_uri(uri)


def _require_disposable_neo4j_env() -> Dict[str, str]:
    return _shared_require_disposable_neo4j_env()


def _assert_database_is_empty(driver) -> None:
    """Fail closed if the target Neo4j database already contains any nodes."""
    _shared_assert_database_is_empty(driver)


def _assert_port_available(host: str, port: int) -> None:
    """Fail closed if a TCP listener is already bound on `(host, port)`."""
    try:
        with socket.create_connection((host, port), timeout=0.5):
            raise RuntimeError(
                f"Port {host}:{port} is already accepting connections from an existing process; "
                "refusing to run browser smoke against an unowned server."
            )
    except OSError:
        pass

    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        probe.bind((host, port))
    except OSError as exc:
        raise RuntimeError(
            f"Port {host}:{port} is unavailable or already bound ({exc}); "
            "refusing to run browser smoke against an unowned server."
        ) from exc
    finally:
        probe.close()


def _precompute_demo_entity_ids() -> Dict[str, Any]:
    """Parse fixtures upfront with real parsers to obtain exact deterministic owned entity IDs."""
    return _shared_precompute_demo_entity_ids(demo_dir=_DEMO_DIR)


def _cleanup_owned_entities(
    driver,
    *,
    event_ids: Iterable[str],
    obs_ids: Iterable[str],
    def_ids: Iterable[str],
    scoped_ids: Iterable[str],
    domain_ids: Iterable[str],
) -> None:
    """Remove ONLY exact entities owned by this smoke run, preserving any unrelated relationships."""
    _shared_cleanup_owned_entities(
        driver,
        event_ids=event_ids,
        obs_ids=obs_ids,
        def_ids=def_ids,
        scoped_ids=scoped_ids,
        domain_ids=domain_ids,
    )


def _snapshot_full_disposable_graph(driver) -> Dict[str, Any]:
    """Capture global label/rel counts, demo entity digests, CORRELATED_WITH props, and schema."""
    return _shared_snapshot_full_disposable_graph(driver, domains=_DEMO_DOMAINS)


def _run_cli(args: List[str], env: Dict[str, str]) -> None:
    completed = subprocess.run(
        [sys.executable, "-m", *args],
        cwd=_REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    if completed.returncode != 0:
        raise RuntimeError(
            f"CLI command failed ({' '.join(args)}): "
            f"stdout={completed.stdout}\nstderr={completed.stderr}"
        )


def _read_log_tail(log_path: Optional[Path], max_chars: int = 2000) -> str:
    if log_path is None or not log_path.exists():
        return ""
    try:
        text = log_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""
    return text[-max_chars:]


def _wait_for_http(
    url: str,
    *,
    proc: Optional[subprocess.Popen] = None,
    timeout_sec: float = 30.0,
    body_validator: Optional[Callable[[bytes], bool]] = None,
    log_path: Optional[Path] = None,
) -> bytes:
    """Wait until an owned child server responds HTTP 200 and passes `body_validator`.

    Fails immediately if `proc` exits before readiness is established, preventing
    false readiness acceptance from an unrelated process on the same port.
    """
    deadline = time.monotonic() + timeout_sec
    last_err: str = "no response yet"
    while time.monotonic() < deadline:
        if proc is not None:
            rc = proc.poll()
            if rc is not None:
                tail = _read_log_tail(log_path)
                raise RuntimeError(
                    f"Owned child process exited early with code {rc} before {url} became ready."
                    + (f"\nProcess log tail:\n{tail}" if tail else "")
                )
        try:
            with urlopen(url, timeout=2.0) as resp:
                body = resp.read()
                if resp.status == 200:
                    if proc is not None and proc.poll() is not None:
                        raise RuntimeError(
                            f"Owned child process exited (code {proc.returncode}) while probing {url}."
                        )
                    if body_validator is None or body_validator(body):
                        return body
                    last_err = f"HTTP 200 body failed readiness validator for {url}"
                else:
                    last_err = f"HTTP status {resp.status}"
        except (URLError, OSError) as exc:
            last_err = str(exc)
        time.sleep(0.25)

    tail = _read_log_tail(log_path)
    raise RuntimeError(
        f"Timed out waiting for {url}: {last_err}"
        + (f"\nProcess log tail:\n{tail}" if tail else "")
    )


def _is_fastapi_ready_payload(body: bytes) -> bool:
    try:
        payload = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return False
    return payload == {"status": "ready", "database": "connected"}


def _is_fastapi_health_payload(body: bytes) -> bool:
    try:
        payload = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return False
    return payload.get("status") == "ok" and payload.get("app") == "Network Traffic Analysis"


def _is_vite_root_html(body: bytes) -> bool:
    try:
        text = body.decode("utf-8", errors="ignore")
    except Exception:
        return False
    return '<div id="root"></div>' in text and "Network Traffic & Security Alert Graph" in text


def _terminate_proc(proc: subprocess.Popen | None) -> None:
    if proc is None or proc.poll() is not None:
        return
    if os.name != "nt":
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
        except OSError:
            proc.terminate()
    else:
        proc.terminate()
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        if os.name != "nt":
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            except OSError:
                proc.kill()
        else:
            proc.kill()
        proc.wait(timeout=5)


def run_browser_smoke() -> None:
    from playwright.sync_api import sync_playwright

    cfg = _require_disposable_neo4j_env()
    owned = _precompute_demo_entity_ids()

    sub_env = {
        **os.environ,
        "NEO4J_URI": cfg["uri"],
        "NEO4J_USERNAME": cfg["username"],
        "NEO4J_PASSWORD": cfg["password"],
        "DATA_IMPORT_ENABLED": "false",
    }

    driver = GraphDatabase.driver(
        cfg["uri"],
        auth=(cfg["username"], cfg["password"]),
        **get_neo4j_driver_kwargs(profile="cli"),
    )
    cleanup_authorized = False
    smoke_succeeded = False
    api_proc: subprocess.Popen | None = None
    vite_proc: subprocess.Popen | None = None
    api_log_fh = None
    vite_log_fh = None
    temp_dir = Path(tempfile.mkdtemp(prefix="v2_browser_smoke_"))
    api_log_path = temp_dir / "uvicorn.log"
    vite_log_path = temp_dir / "vite.log"

    try:
        # 0. Verify connectivity, exclusive empty disposable DB, and unoccupied local ports
        driver.verify_connectivity()
        _assert_database_is_empty(driver)
        _assert_port_available(_API_HOST, _API_PORT)
        _assert_port_available(_VITE_HOST, _VITE_PORT)

        ensure_schema(driver)
        cleanup_authorized = True

        # 1. Seed synthetic demo dataset via REAL CLIs (Zeek + Suricata + Phase 4B)
        _run_cli(
            [
                "src.services.zeek_ingestion",
                "--file",
                str(_DEMO_DIR / "corp_conn.log.jsonl"),
                "--sensor-id",
                "zeek-demo-01",
                "--routing-domain-id",
                _CORP_DOMAIN,
                "--source-provenance",
                "phase4e-corp-zeek",
            ],
            sub_env,
        )
        _run_cli(
            [
                "src.services.suricata_ingestion",
                "--file",
                str(_DEMO_DIR / "corp_eve.jsonl"),
                "--sensor-id",
                "suricata-demo-01",
                "--ruleset-namespace",
                _DEMO_RULESET_NS,
                "--log-source-id",
                "corp-eve-demo-01",
                "--routing-domain-id",
                _CORP_DOMAIN,
                "--source-provenance",
                "phase4e-corp-eve",
            ],
            sub_env,
        )
        _run_cli(
            [
                "src.services.zeek_ingestion",
                "--file",
                str(_DEMO_DIR / "branch_conn.log.jsonl"),
                "--sensor-id",
                "zeek-branch-01",
                "--routing-domain-id",
                _BRANCH_DOMAIN,
                "--source-provenance",
                "phase4e-branch-zeek",
            ],
            sub_env,
        )
        _run_cli(
            [
                "src.services.suricata_ingestion",
                "--file",
                str(_DEMO_DIR / "branch_eve.jsonl"),
                "--sensor-id",
                "suricata-branch-01",
                "--ruleset-namespace",
                _DEMO_RULESET_NS,
                "--log-source-id",
                "branch-eve-demo-01",
                "--routing-domain-id",
                _BRANCH_DOMAIN,
                "--source-provenance",
                "phase4e-branch-eve",
            ],
            sub_env,
        )
        _run_cli(
            ["src.services.correlation_service", "--routing-domain-id", _CORP_DOMAIN],
            sub_env,
        )
        _run_cli(
            ["src.services.correlation_service", "--routing-domain-id", _BRANCH_DOMAIN],
            sub_env,
        )

        # Establish one genuine unverified_incomplete edge (Alert EF with candidate_cap=1)
        alert_a = next(a for a in owned["corp_alerts"] if a.sid == 9100001)
        alert_b = next(a for a in owned["corp_alerts"] if a.sid == 9100002)
        flow_a = next(f for f in owned["corp_flows"] if f.zeek_uid == "CDemoCorpStrong01")
        flow_only = next(f for f in owned["corp_flows"] if f.zeek_uid == "CDemoCorpOnlyFlow01")
        alert_ef = next(a for a in owned["corp_alerts"] if a.sid == 9100005)
        flow_ef = next(f for f in owned["corp_flows"] if f.zeek_uid == "CDemoCorpLifecycle01")

        _run_cli(
            [
                "src.services.zeek_ingestion",
                "--file",
                str(_DEMO_DIR / "corp_stale_rival_conn.log.jsonl"),
                "--sensor-id",
                "zeek-demo-01",
                "--routing-domain-id",
                _CORP_DOMAIN,
                "--source-provenance",
                "phase4e-corp-rival-zeek",
            ],
            sub_env,
        )
        _run_cli(
            [
                "src.services.correlation_service",
                "--candidate-cap",
                "1",
                "--event-id",
                alert_ef.event_id,
            ],
            sub_env,
        )

        pre_browser_snapshot = _snapshot_full_disposable_graph(driver)
        assert len(pre_browser_snapshot["flow_digests"]) == 9
        assert len(pre_browser_snapshot["alert_digests"]) == 7
        assert len(pre_browser_snapshot["edges"]) == 4

        strong_edge_props = next(
            props
            for eid, oid, props in pre_browser_snapshot["edges"]
            if eid == alert_a.event_id and oid == flow_a.observation_id
        )
        expected_policy_fp = CorrelationPolicy().policy_fingerprint
        assert strong_edge_props["policy_fingerprint"] == expected_policy_fp
        expected_evidence_digest = strong_edge_props["evidence_digest"]

        # 2. Boot owned FastAPI + owned Vite dev server (log to temp files so pipes never block)
        popen_kwargs: Dict[str, Any] = {"start_new_session": True} if os.name != "nt" else {}
        api_log_fh = open(api_log_path, "w", encoding="utf-8")
        api_proc = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "uvicorn",
                "src.api.app:app",
                "--host",
                _API_HOST,
                "--port",
                str(_API_PORT),
            ],
            cwd=_REPO_ROOT,
            env=sub_env,
            stdout=api_log_fh,
            stderr=subprocess.STDOUT,
            **popen_kwargs,
        )
        _wait_for_http(
            f"http://{_API_HOST}:{_API_PORT}/health",
            proc=api_proc,
            timeout_sec=30.0,
            body_validator=_is_fastapi_health_payload,
            log_path=api_log_path,
        )
        _wait_for_http(
            f"http://{_API_HOST}:{_API_PORT}/ready",
            proc=api_proc,
            timeout_sec=30.0,
            body_validator=_is_fastapi_ready_payload,
            log_path=api_log_path,
        )

        npm_exe = shutil.which("npm.cmd") or shutil.which("npm")
        if not npm_exe:
            raise RuntimeError("npm executable not found on PATH")
        vite_log_fh = open(vite_log_path, "w", encoding="utf-8")
        vite_proc = subprocess.Popen(
            [
                npm_exe,
                "--prefix",
                "frontend",
                "run",
                "dev",
                "--",
                "--host",
                _VITE_HOST,
                "--port",
                str(_VITE_PORT),
                "--strictPort",
            ],
            cwd=_REPO_ROOT,
            env=sub_env,
            stdout=vite_log_fh,
            stderr=subprocess.STDOUT,
            **popen_kwargs,
        )
        _wait_for_http(
            f"http://{_VITE_HOST}:{_VITE_PORT}/",
            proc=vite_proc,
            timeout_sec=30.0,
            body_validator=_is_vite_root_html,
            log_path=vite_log_path,
        )

        # 3. Drive real headless Chromium across full user flow
        observed_http_requests: List[Tuple[str, str]] = []
        unexpected_external_requests: List[str] = []
        observed_api_statuses: List[Tuple[str, int]] = []
        observed_v2_payloads: List[Tuple[str, Dict[str, Any]]] = []
        observed_detail_payloads: List[Tuple[str, Dict[str, Any]]] = []
        observed_triage_payloads: List[Tuple[str, Dict[str, Any]]] = []
        observed_flow_triage_payloads: List[Tuple[str, Dict[str, Any]]] = []
        observed_graph_payloads: List[Tuple[str, Dict[str, Any]]] = []
        page_errors: List[str] = []

        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            try:
                page = browser.new_page(viewport={"width": 1280, "height": 800})

                def _on_request(req) -> None:
                    parsed_req = urlparse(req.url)
                    if parsed_req.scheme in {"http", "https"}:
                        if parsed_req.netloc in _ALLOWED_BROWSER_NETLOCS:
                            observed_http_requests.append((req.method.upper(), req.url))
                        else:
                            unexpected_external_requests.append(req.url)

                def _on_response(resp) -> None:
                    parsed_resp = urlparse(resp.url)
                    if parsed_resp.netloc not in _ALLOWED_BROWSER_NETLOCS:
                        return
                    path = parsed_resp.path
                    if path.startswith("/api/") or path in {"/health", "/ready"}:
                        observed_api_statuses.append((resp.url, resp.status))

                page.on("request", _on_request)
                page.on("response", _on_response)
                page.on("pageerror", lambda err: page_errors.append(str(err)))

                # Vite dev server keeps an open HMR WebSocket, so use domcontentloaded
                # and wait directly on rendered UI indicators rather than networkidle.
                observed_overview_payloads: List[Tuple[str, Dict[str, Any]]] = []
                with page.expect_response(
                    lambda r: urlparse(r.url).path == "/api/v1/alert-events"
                    and parse_qs(urlparse(r.url).query).get("limit") == ["1"]
                    and parse_qs(urlparse(r.url).query).get("offset") == ["0"],
                    timeout=20000,
                ) as ov_alerts_resp_info, page.expect_response(
                    lambda r: urlparse(r.url).path == "/api/v1/correlations/alert-flows"
                    and parse_qs(urlparse(r.url).query).get("limit") == ["1"]
                    and parse_qs(urlparse(r.url).query).get("include_unverified") == ["false"],
                    timeout=20000,
                ) as ov_ver_resp_info, page.expect_response(
                    lambda r: urlparse(r.url).path == "/api/v1/correlations/alert-flows"
                    and parse_qs(urlparse(r.url).query).get("limit") == ["1"]
                    and parse_qs(urlparse(r.url).query).get("include_unverified") == ["true"]
                    and parse_qs(urlparse(r.url).query).get("verification_status")
                    == ["unverified_incomplete"],
                    timeout=20000,
                ) as ov_unv_resp_info:
                    page.goto(
                        f"http://{_VITE_HOST}:{_VITE_PORT}/",
                        wait_until="domcontentloaded",
                        timeout=30000,
                    )
                page.get_by_text("API Liveness").wait_for(timeout=20000)
                page.get_by_text("Neo4j Connected").wait_for(timeout=20000)

                ov_alerts_resp = ov_alerts_resp_info.value
                ov_ver_resp = ov_ver_resp_info.value
                ov_unv_resp = ov_unv_resp_info.value
                assert ov_alerts_resp.status == 200
                assert ov_ver_resp.status == 200
                assert ov_unv_resp.status == 200
                observed_overview_payloads.append((ov_alerts_resp.url, ov_alerts_resp.json()))
                observed_overview_payloads.append((ov_ver_resp.url, ov_ver_resp.json()))
                observed_overview_payloads.append((ov_unv_resp.url, ov_unv_resp.json()))
                assert observed_overview_payloads[0][1].get("total") == 7
                assert observed_overview_payloads[1][1].get("total") == 3
                assert observed_overview_payloads[2][1].get("total") == 1

                # Phase 5A: Verify Overview V2 summary counts & direct V2 navigation
                page.get_by_role("heading", name="V2 Zeek–Suricata Investigation").wait_for(
                    timeout=15000
                )
                page.get_by_test_id("v2-overview-alert-events-count").get_by_text(
                    "7", exact=True
                ).wait_for(timeout=10000)
                page.get_by_test_id("v2-overview-verified-correlations-count").get_by_text(
                    "3", exact=True
                ).wait_for(timeout=10000)
                page.get_by_test_id("v2-overview-unverified-correlations-count").get_by_text(
                    "1", exact=True
                ).wait_for(timeout=10000)

                # Direct Overview -> Suricata Events (lands straight on V2 Suricata Events tab)
                with page.expect_response(
                    lambda r: urlparse(r.url).path == "/api/v1/alert-events"
                    and parse_qs(urlparse(r.url).query).get("limit") == ["50"],
                    timeout=15000,
                ) as direct_suri_resp_info:
                    page.get_by_role("button", name="Open Suricata Events").click()
                assert direct_suri_resp_info.value.status == 200
                assert (
                    page.get_by_role("tab", name="Suricata Events").get_attribute("aria-selected")
                    == "true"
                )
                page.get_by_role("table", name="Suricata AlertEvents").get_by_text(
                    "SYNTHETIC Demo Strong Match TLS Observation"
                ).wait_for(timeout=10000)

                # Return to Overview -> Direct Overview -> Alert-Flow Correlations (V2 tab)
                page.get_by_role("button", name="Overview", exact=True).click()
                page.get_by_role("heading", name="V2 Zeek–Suricata Investigation").wait_for(
                    timeout=10000
                )
                with page.expect_response(
                    lambda r: urlparse(r.url).path == "/api/v1/correlations/alert-flows"
                    and parse_qs(urlparse(r.url).query).get("limit") == ["50"]
                    and parse_qs(urlparse(r.url).query).get("include_unverified") == ["false"],
                    timeout=15000,
                ) as direct_corr_resp_info:
                    page.get_by_role("button", name="Open Alert–Flow Correlations").click()
                assert direct_corr_resp_info.value.status == 200
                assert (
                    page.get_by_role("tab", name="Alert–Flow Correlations").get_attribute(
                        "aria-selected"
                    )
                    == "true"
                )
                page.get_by_role("table", name="Persisted alert-flow correlations").get_by_text(
                    "CDemoCorpStrong01"
                ).wait_for(timeout=10000)

                # Return to Overview, then verify top-level Header navigation preserves Legacy V1 defaults
                page.get_by_role("button", name="Overview", exact=True).click()
                page.get_by_role("heading", name="V2 Zeek–Suricata Investigation").wait_for(
                    timeout=10000
                )

                # Open Correlations view via Header -> Legacy Correlations tab default
                page.get_by_role("button", name="Correlations", exact=True).click()
                legacy_tab = page.get_by_role("tab", name="Legacy Correlations")
                legacy_tab.wait_for(timeout=10000)
                assert legacy_tab.get_attribute("aria-selected") == "true"

                # Switch to Alert-Flow Correlations (safe default: include_unverified=false)
                v2_tab = page.get_by_role("tab", name="Alert–Flow Correlations")
                with page.expect_response(
                    lambda r: urlparse(r.url).path == "/api/v1/correlations/alert-flows"
                    and parse_qs(urlparse(r.url).query).get("include_unverified") == ["false"]
                    and "routing_domain_id" not in parse_qs(urlparse(r.url).query),
                    timeout=15000,
                ) as default_resp_info:
                    v2_tab.click()
                default_resp = default_resp_info.value
                assert default_resp.status == 200
                observed_v2_payloads.append((default_resp.url, default_resp.json()))

                table = page.get_by_role("table", name="Persisted alert-flow correlations")
                table.get_by_text("CDemoCorpStrong01").wait_for(timeout=15000)
                table.get_by_text("CDemoCorpIsoFlow01").wait_for(timeout=10000)
                table.get_by_text("CDemoBranchIsoFlow01").wait_for(timeout=10000)
                assert table.locator("tbody tr").count() == 3
                assert table.get_by_text("CDemoCorpLifecycle01").count() == 0

                # Inspect Scenario A row & verify complete persisted evidence fields
                inspect_btn = page.get_by_role(
                    "button",
                    name=f"Inspect evidence for correlation {alert_a.event_id} and {flow_a.observation_id}",
                )
                inspect_btn.click()

                dialog = page.get_by_role("dialog", name="Persisted Correlation Evidence Inspector")
                dialog.get_by_text(alert_a.event_id).wait_for(timeout=10000)
                dialog.get_by_text(flow_a.observation_id).wait_for(timeout=10000)
                dialog.get_by_text("CDemoCorpStrong01").wait_for(timeout=10000)
                dialog.get_by_text(_CORP_DOMAIN, exact=True).wait_for(timeout=10000)
                dialog.get_by_text("cid_verified_5tuple_temporal").wait_for(timeout=10000)
                dialog.get_by_text("WITHIN_INTERVAL").wait_for(timeout=10000)
                dialog.get_by_text("MATCH", exact=True).wait_for(timeout=10000)
                dialog.get_by_text("0", exact=True).wait_for(timeout=10000)
                dialog.get_by_text("Yes (true)").wait_for(timeout=10000)
                dialog.get_by_text(expected_policy_fp).wait_for(timeout=10000)
                dialog.get_by_text(expected_evidence_digest).wait_for(timeout=10000)

                # Phase 4F.1 Scenario A Suricata AlertEvent tab -> real GET + rendered values
                assert (
                    dialog.get_by_role("tab", name="Correlation Evidence").get_attribute(
                        "aria-selected"
                    )
                    == "true"
                )
                # Verify every tab's aria-controls points to an existing role="tabpanel" in DOM
                all_tabs_valid = dialog.evaluate(
                    """(dlg) => {
                        const tabs = Array.from(dlg.querySelectorAll('[role="tab"]'));
                        return tabs.length === 3 && tabs.every((t) => {
                            const cid = t.getAttribute('aria-controls');
                            const panel = cid ? document.getElementById(cid) : null;
                            return panel !== null && panel.getAttribute('role') === 'tabpanel';
                        });
                    }"""
                )
                assert all_tabs_valid, "Expected all three inspector tabs to reference valid DOM tabpanels"

                with page.expect_response(
                    lambda r: urlparse(r.url).path == f"/api/v1/alert-events/{alert_a.event_id}"
                    and parse_qs(urlparse(r.url).query).get("routing_domain_id") == [_CORP_DOMAIN],
                    timeout=15000,
                ) as alert_detail_resp_info:
                    dialog.get_by_role("tab", name="Suricata AlertEvent").click()
                alert_detail_resp = alert_detail_resp_info.value
                assert alert_detail_resp.status == 200
                observed_detail_payloads.append((alert_detail_resp.url, alert_detail_resp.json()))

                dialog.get_by_text("9100001", exact=True).wait_for(timeout=10000)
                dialog.get_by_text(
                    "SYNTHETIC Demo Strong Match TLS Observation", exact=True
                ).wait_for(timeout=10000)
                dialog.get_by_text("192.0.2.10", exact=True).wait_for(timeout=10000)
                dialog.get_by_text("198.51.100.20", exact=True).wait_for(timeout=10000)
                dialog.get_by_text("1795428002.123456789123", exact=True).wait_for(timeout=10000)

                # Phase 4F.1 Scenario A Zeek FlowObservation tab -> real GET + rendered values
                with page.expect_response(
                    lambda r: urlparse(r.url).path
                    == f"/api/v1/flow-observations/{flow_a.observation_id}"
                    and parse_qs(urlparse(r.url).query).get("routing_domain_id") == [_CORP_DOMAIN],
                    timeout=15000,
                ) as flow_detail_resp_info:
                    dialog.get_by_role("tab", name="Zeek FlowObservation").click()
                flow_detail_resp = flow_detail_resp_info.value
                assert flow_detail_resp.status == 200
                observed_detail_payloads.append((flow_detail_resp.url, flow_detail_resp.json()))

                dialog.get_by_text("CDemoCorpStrong01", exact=True).wait_for(timeout=10000)
                dialog.get_by_text("1795428000.123456789", exact=True).first.wait_for(timeout=10000)
                dialog.get_by_text("640", exact=True).wait_for(timeout=10000)
                dialog.get_by_text("2400", exact=True).wait_for(timeout=10000)
                dialog.get_by_text("928", exact=True).wait_for(timeout=10000)
                dialog.get_by_text("2736", exact=True).wait_for(timeout=10000)
                dialog.get_by_text("SF", exact=True).wait_for(timeout=10000)
                dialog.get_by_text("ssl", exact=True).wait_for(timeout=10000)

                # Switch back to Correlation Evidence tab and confirm persisted evidence remains intact
                dialog.get_by_role("tab", name="Correlation Evidence").click()
                dialog.get_by_text(expected_evidence_digest).wait_for(timeout=10000)

                page.keyboard.press("Escape")
                dialog.wait_for(state="detached", timeout=10000)
                assert inspect_btn.evaluate("el => el === document.activeElement"), (
                    "Expected Escape to restore keyboard focus to triggering Inspect button"
                )

                # Filter by RoutingDomain=demo-v2-branch -> wait explicitly for API response & DOM detach
                page.get_by_role("textbox", name="RoutingDomain").fill(_BRANCH_DOMAIN)
                with page.expect_response(
                    lambda r: urlparse(r.url).path == "/api/v1/correlations/alert-flows"
                    and parse_qs(urlparse(r.url).query).get("routing_domain_id") == [_BRANCH_DOMAIN],
                    timeout=15000,
                ) as branch_resp_info:
                    page.get_by_role("button", name="Apply Filters").click()
                branch_resp = branch_resp_info.value
                assert branch_resp.status == 200
                observed_v2_payloads.append((branch_resp.url, branch_resp.json()))

                page.get_by_text(f"domain={_BRANCH_DOMAIN}").wait_for(timeout=10000)
                table.get_by_text("CDemoCorpStrong01").wait_for(state="detached", timeout=10000)
                table.get_by_text("CDemoBranchIsoFlow01").wait_for(timeout=10000)
                assert table.locator("tbody tr").count() == 1
                assert table.get_by_text("CDemoCorpStrong01").count() == 0

                # Reset and enable Include unverified correlations -> reveals unverified_incomplete
                page.get_by_role("button", name="Reset").click()
                table.get_by_text("CDemoCorpStrong01").wait_for(timeout=10000)
                page.get_by_label("Include unverified correlations").check()
                with page.expect_response(
                    lambda r: urlparse(r.url).path == "/api/v1/correlations/alert-flows"
                    and parse_qs(urlparse(r.url).query).get("include_unverified") == ["true"],
                    timeout=15000,
                ) as unv_resp_info:
                    page.get_by_role("button", name="Apply Filters").click()
                unv_resp = unv_resp_info.value
                assert unv_resp.status == 200
                observed_v2_payloads.append((unv_resp.url, unv_resp.json()))

                table.get_by_text("CDemoCorpLifecycle01").wait_for(timeout=10000)
                table.get_by_text("Previously Verified — Current Check Incomplete").wait_for(timeout=10000)
                page.get_by_text("Unverified Correlations Visible:").wait_for(timeout=10000)
                assert table.locator("tbody tr").count() == 4

                # Open Evidence Inspector on the unverified_incomplete row to verify warning & reason
                inspect_unv_btn = page.get_by_role(
                    "button",
                    name=f"Inspect evidence for correlation {alert_ef.event_id} and {flow_ef.observation_id}",
                )
                inspect_unv_btn.click()
                dialog.get_by_text(alert_ef.event_id).wait_for(timeout=10000)
                dialog.get_by_text(flow_ef.observation_id).wait_for(timeout=10000)
                dialog.get_by_text("Unverified Incomplete Status:").wait_for(timeout=10000)
                dialog.get_by_text("CANDIDATE_SET_TRUNCATED").wait_for(timeout=10000)
                page.keyboard.press("Escape")
                dialog.wait_for(state="detached", timeout=10000)

                # Return to Legacy V1 tab -> continues working cleanly
                legacy_tab.click()
                page.get_by_text("Legacy V1 Correlation Notice:").wait_for(timeout=10000)

                # Phase 4F.2: Navigate to Alert Explorer -> verify Legacy Alert Facts default & V2 Suricata Events triage
                page.get_by_role("button", name="Alert Explorer", exact=True).click()
                legacy_alerts_tab = page.get_by_role("tab", name="Legacy Alert Facts")
                legacy_alerts_tab.wait_for(timeout=10000)
                assert legacy_alerts_tab.get_attribute("aria-selected") == "true"
                page.get_by_text("AlertFact Semantic Note:").wait_for(timeout=10000)
                page.get_by_text("No alert facts found matching current filters.").wait_for(timeout=10000)

                all_alert_tabs_valid = page.evaluate(
                    """() => {
                        const tabs = Array.from(document.querySelectorAll('[aria-label="Alert explorer views"] [role="tab"]'));
                        return tabs.length === 3 && tabs.every((t) => {
                            const cid = t.getAttribute('aria-controls');
                            const panel = cid ? document.getElementById(cid) : null;
                            return panel !== null && panel.getAttribute('role') === 'tabpanel';
                        });
                    }"""
                )
                assert all_alert_tabs_valid, "Expected all three Alert Explorer tabs to reference valid DOM tabpanels"

                suricata_events_tab = page.get_by_role("tab", name="Suricata Events")
                with page.expect_response(
                    lambda r: urlparse(r.url).path == "/api/v1/alert-events"
                    and "routing_domain_id" not in parse_qs(urlparse(r.url).query),
                    timeout=15000,
                ) as triage_all_resp_info:
                    suricata_events_tab.click()
                triage_all_resp = triage_all_resp_info.value
                assert triage_all_resp.status == 200
                observed_triage_payloads.append((triage_all_resp.url, triage_all_resp.json()))

                triage_table = page.get_by_role("table", name="Suricata AlertEvents")
                triage_table.get_by_text("SYNTHETIC Demo Strong Match TLS Observation").wait_for(timeout=15000)
                triage_table.get_by_text("SYNTHETIC Demo Ambiguous Dual Flow Probe").wait_for(timeout=10000)
                triage_table.get_by_text("SYNTHETIC Demo Cross-Domain Uncorrelated Event").wait_for(timeout=10000)
                assert triage_table.locator("tbody tr").count() == 7

                # Filter by RoutingDomain=demo-v2-corp -> hides branch event
                page.get_by_role("textbox", name="RoutingDomain").fill(_CORP_DOMAIN)
                with page.expect_response(
                    lambda r: urlparse(r.url).path == "/api/v1/alert-events"
                    and parse_qs(urlparse(r.url).query).get("routing_domain_id") == [_CORP_DOMAIN],
                    timeout=15000,
                ) as triage_corp_resp_info:
                    page.get_by_role("button", name="Apply Filters").click()
                triage_corp_resp = triage_corp_resp_info.value
                assert triage_corp_resp.status == 200
                observed_triage_payloads.append((triage_corp_resp.url, triage_corp_resp.json()))
                triage_table.get_by_text("SYNTHETIC Demo Cross-Domain Uncorrelated Event").wait_for(
                    state="detached", timeout=10000
                )
                assert triage_table.locator("tbody tr").count() == 5

                # Filter further by Severity=2 and SID=9100002 -> isolates unlinked Scenario B AlertEvent
                page.get_by_role("textbox", name="Severity (integer)").fill("2")
                page.get_by_role("textbox", name="Signature ID (SID)").fill("9100002")
                with page.expect_response(
                    lambda r: urlparse(r.url).path == "/api/v1/alert-events"
                    and parse_qs(urlparse(r.url).query).get("severity") == ["2"]
                    and parse_qs(urlparse(r.url).query).get("sid") == ["9100002"],
                    timeout=15000,
                ) as triage_filtered_resp_info:
                    page.get_by_role("button", name="Apply Filters").click()
                triage_filtered_resp = triage_filtered_resp_info.value
                assert triage_filtered_resp.status == 200
                observed_triage_payloads.append((triage_filtered_resp.url, triage_filtered_resp.json()))
                triage_table.get_by_text("SYNTHETIC Demo Strong Match TLS Observation").wait_for(
                    state="detached", timeout=10000
                )
                triage_table.get_by_text("SYNTHETIC Demo Ambiguous Dual Flow Probe").wait_for(timeout=10000)
                triage_table.get_by_text("No persisted link recorded").wait_for(timeout=10000)
                assert triage_table.locator("tbody tr").count() == 1

                # Inspect the unlinked Scenario B AlertEvent independently (no observation_id required)
                triage_inspect_btn = page.get_by_role(
                    "button",
                    name=f"Inspect Suricata AlertEvent {alert_b.event_id}",
                )
                with page.expect_response(
                    lambda r: urlparse(r.url).path == f"/api/v1/alert-events/{alert_b.event_id}"
                    and parse_qs(urlparse(r.url).query).get("routing_domain_id") == [_CORP_DOMAIN],
                    timeout=15000,
                ) as unlinked_detail_resp_info:
                    triage_inspect_btn.click()
                unlinked_detail_resp = unlinked_detail_resp_info.value
                assert unlinked_detail_resp.status == 200
                observed_detail_payloads.append((unlinked_detail_resp.url, unlinked_detail_resp.json()))

                triage_dialog = page.get_by_role("dialog", name="Suricata AlertEvent Forensic Detail")
                triage_dialog.get_by_text("No Persisted Correlation Edge Recorded:").wait_for(timeout=10000)
                triage_dialog.get_by_text("SYNTHETIC Demo Ambiguous Dual Flow Probe", exact=True).wait_for(timeout=10000)
                triage_dialog.get_by_text("9100002", exact=True).wait_for(timeout=10000)
                triage_dialog.get_by_text("192.0.2.30", exact=True).wait_for(timeout=10000)
                triage_dialog.get_by_text("198.51.100.40", exact=True).wait_for(timeout=10000)
                triage_dialog.get_by_text("8810002", exact=True).wait_for(timeout=10000)
                triage_dialog.get_by_text(alert_b.timestamp_source, exact=True).wait_for(timeout=10000)
                triage_dialog.get_by_text(
                    format_canonical_decimal(alert_b.timestamp_epoch_decimal), exact=True
                ).wait_for(timeout=10000)

                page.keyboard.press("Escape")
                triage_dialog.wait_for(state="detached", timeout=10000)
                assert triage_inspect_btn.evaluate("el => el === document.activeElement"), (
                    "Expected Escape to restore keyboard focus to triggering triage Inspect button"
                )

                # Phase 4G.1: Reset filters on Suricata Events -> Open Investigation Graph for Scenario A (linked) & Scenario B (unlinked)
                with page.expect_response(
                    lambda r: urlparse(r.url).path == "/api/v1/alert-events"
                    and "routing_domain_id" not in parse_qs(urlparse(r.url).query),
                    timeout=15000,
                ) as reset_triage_resp_info:
                    page.get_by_role("button", name="Reset").click()
                assert reset_triage_resp_info.value.status == 200
                triage_table.get_by_text("SYNTHETIC Demo Strong Match TLS Observation").wait_for(
                    timeout=15000
                )

                graph_btn_a = page.get_by_role(
                    "button",
                    name=f"Investigate graph for Suricata AlertEvent {alert_a.event_id}",
                )
                with page.expect_response(
                    lambda r: urlparse(r.url).path
                    == f"/api/v1/graph/v2/alert-events/{alert_a.event_id}"
                    and parse_qs(urlparse(r.url).query).get("routing_domain_id") == [_CORP_DOMAIN]
                    and parse_qs(urlparse(r.url).query).get("include_unverified") == ["false"],
                    timeout=15000,
                ) as graph_a_resp_info, page.expect_response(
                    lambda r: urlparse(r.url).path == f"/api/v1/alert-events/{alert_a.event_id}"
                    and parse_qs(urlparse(r.url).query).get("routing_domain_id") == [_CORP_DOMAIN],
                    timeout=15000,
                ) as graph_a_alert_detail_info:
                    graph_btn_a.click()

                graph_a_resp = graph_a_resp_info.value
                assert graph_a_resp.status == 200
                observed_graph_payloads.append((graph_a_resp.url, graph_a_resp.json()))
                assert graph_a_alert_detail_info.value.status == 200

                graph_dialog = page.get_by_role(
                    "dialog", name="V2 Suricata AlertEvent Investigation Graph (Read-Only)"
                )
                graph_dialog.get_by_test_id("v2-investigation-cytoscape-canvas").wait_for(
                    timeout=10000
                )
                canvas_box = graph_dialog.locator(
                    '[data-testid="v2-investigation-cytoscape-canvas"] canvas'
                ).first.bounding_box()
                assert canvas_box is not None and canvas_box["width"] > 100 and canvas_box["height"] > 100, (
                    f"Expected non-zero Cytoscape canvas bounding box, got {canvas_box}"
                )

                # Wait for auto-selected center AlertEvent detail panel & verify AlertEvent + FlowObservation + CORRELATED_WITH elements
                graph_dialog.get_by_text("Selected Suricata AlertEvent").wait_for(timeout=10000)
                graph_dialog.get_by_text("8810001", exact=True).wait_for(timeout=10000)
                graph_dialog.get_by_test_id(
                    f"v2-graph-select-node-alert:{alert_a.event_id}"
                ).wait_for(timeout=10000)
                flow_selector_btn = graph_dialog.get_by_test_id(
                    f"v2-graph-select-node-flow:{flow_a.observation_id}"
                )
                flow_selector_btn.wait_for(timeout=10000)

                # Inspect real persisted CORRELATED_WITH edge evidence
                corr_edge_btn = graph_dialog.locator(
                    f'[data-testid^="v2-graph-select-edge-corr:{alert_a.event_id}|{flow_a.observation_id}|"]'
                ).first
                corr_edge_btn.click()
                graph_dialog.get_by_text("Persisted CORRELATED_WITH Relationship").wait_for(
                    timeout=10000
                )
                graph_dialog.get_by_text("Verified", exact=True).wait_for(timeout=10000)
                graph_dialog.get_by_text(expected_policy_fp).wait_for(timeout=10000)
                graph_dialog.get_by_text(expected_evidence_digest).wait_for(timeout=10000)

                # Select Zeek FlowObservation node via REAL pixel-hit mouse click on Cytoscape <canvas>
                canvas_host = graph_dialog.get_by_test_id("v2-investigation-cytoscape-canvas")
                canvas_host.scroll_into_view_if_needed()
                flow_hit = canvas_host.evaluate(
                    """(el, targetId) => {
                        const cy = el._cyreg && el._cyreg.cy;
                        if (!cy) return null;
                        const node = cy.getElementById(targetId);
                        if (!node || node.length === 0) return null;
                        const rect = el.getBoundingClientRect();
                        const pos = node.renderedPosition();
                        const bb = node.renderedBoundingBox({ includeLabels: false });
                        return {
                            absX: rect.left + pos.x,
                            absY: rect.top + pos.y,
                            relX: pos.x,
                            relY: pos.y,
                            width: rect.width,
                            height: rect.height,
                            bbWidth: bb.w,
                            bbHeight: bb.h,
                        };
                    }""",
                    f"flow:{flow_a.observation_id}",
                )
                assert (
                    flow_hit is not None
                    and 0 < flow_hit["relX"] < flow_hit["width"]
                    and 0 < flow_hit["relY"] < flow_hit["height"]
                    and flow_hit["bbWidth"] > 20
                    and flow_hit["bbHeight"] > 15
                ), f"Expected visible FlowObservation node on Cytoscape canvas, got {flow_hit}"

                with page.expect_response(
                    lambda r: urlparse(r.url).path
                    == f"/api/v1/flow-observations/{flow_a.observation_id}"
                    and parse_qs(urlparse(r.url).query).get("routing_domain_id") == [_CORP_DOMAIN],
                    timeout=15000,
                ) as graph_flow_detail_info:
                    page.mouse.click(flow_hit["absX"], flow_hit["absY"])
                graph_flow_detail_resp = graph_flow_detail_info.value
                assert graph_flow_detail_resp.status == 200
                observed_detail_payloads.append(
                    (graph_flow_detail_resp.url, graph_flow_detail_resp.json())
                )

                graph_dialog.get_by_text("Selected Zeek FlowObservation").wait_for(timeout=10000)
                assert flow_selector_btn.get_attribute("aria-pressed") == "true", (
                    "Expected real Cytoscape canvas pixel click to sync selection to keyboard selector button"
                )
                graph_dialog.get_by_text("CDemoCorpStrong01", exact=True).wait_for(timeout=10000)
                graph_dialog.get_by_text("1795428000.123456789", exact=True).first.wait_for(
                    timeout=10000
                )
                graph_dialog.get_by_text("640", exact=True).wait_for(timeout=10000)
                graph_dialog.get_by_text("2400", exact=True).wait_for(timeout=10000)
                graph_dialog.get_by_text("928", exact=True).wait_for(timeout=10000)
                graph_dialog.get_by_text("2736", exact=True).wait_for(timeout=10000)
                graph_dialog.get_by_text("SF", exact=True).wait_for(timeout=10000)
                graph_dialog.get_by_text("ssl", exact=True).wait_for(timeout=10000)

                # Switch layout to Concentric -> verify visual selection is preserved on recreated Cytoscape instance
                graph_dialog.get_by_label("Layout:").select_option("concentric")
                selected_after_layout = canvas_host.evaluate(
                    """(el, targetId) => {
                        const cy = el._cyreg && el._cyreg.cy;
                        if (!cy) return false;
                        const node = cy.getElementById(targetId);
                        return Boolean(node && node.length > 0 && node.selected());
                    }""",
                    f"flow:{flow_a.observation_id}",
                )
                assert selected_after_layout is True, (
                    "Expected Cytoscape selection to remain highlighted after switching layout"
                )

                # Exercise real Zoom / Fit / Reset controls, then pixel-click center AlertEvent node on <canvas>
                graph_dialog.get_by_role("button", name="Zoom in investigation graph").click()
                graph_dialog.get_by_role("button", name="Fit investigation graph to view").click()
                graph_dialog.get_by_role("button", name="Reset investigation graph view").click()

                canvas_host.scroll_into_view_if_needed()
                alert_hit = canvas_host.evaluate(
                    """(el, targetId) => {
                        const cy = el._cyreg && el._cyreg.cy;
                        if (!cy) return null;
                        const node = cy.getElementById(targetId);
                        if (!node || node.length === 0) return null;
                        const rect = el.getBoundingClientRect();
                        const pos = node.renderedPosition();
                        return {
                            absX: rect.left + pos.x,
                            absY: rect.top + pos.y,
                            relX: pos.x,
                            relY: pos.y,
                            width: rect.width,
                            height: rect.height,
                        };
                    }""",
                    f"alert:{alert_a.event_id}",
                )
                assert (
                    alert_hit is not None
                    and 0 < alert_hit["relX"] < alert_hit["width"]
                    and 0 < alert_hit["relY"] < alert_hit["height"]
                ), f"Expected visible center AlertEvent node on Cytoscape canvas, got {alert_hit}"
                page.mouse.click(alert_hit["absX"], alert_hit["absY"])
                graph_dialog.get_by_text("Selected Suricata AlertEvent").wait_for(timeout=10000)
                graph_dialog.get_by_text("8810001", exact=True).wait_for(timeout=10000)

                page.keyboard.press("Escape")
                graph_dialog.wait_for(state="detached", timeout=10000)
                assert graph_btn_a.evaluate("el => el === document.activeElement"), (
                    "Expected Escape to restore keyboard focus to Scenario A Investigate Graph button"
                )

                # Open Investigation Graph for unlinked Scenario B -> verify no fabricated correlation
                graph_btn_b = page.get_by_role(
                    "button",
                    name=f"Investigate graph for Suricata AlertEvent {alert_b.event_id}",
                )
                with page.expect_response(
                    lambda r: urlparse(r.url).path
                    == f"/api/v1/graph/v2/alert-events/{alert_b.event_id}"
                    and parse_qs(urlparse(r.url).query).get("routing_domain_id") == [_CORP_DOMAIN],
                    timeout=15000,
                ) as graph_b_resp_info, page.expect_response(
                    lambda r: urlparse(r.url).path == f"/api/v1/alert-events/{alert_b.event_id}"
                    and parse_qs(urlparse(r.url).query).get("routing_domain_id") == [_CORP_DOMAIN],
                    timeout=15000,
                ) as graph_b_alert_detail_info:
                    graph_btn_b.click()

                graph_b_resp = graph_b_resp_info.value
                assert graph_b_resp.status == 200
                observed_graph_payloads.append((graph_b_resp.url, graph_b_resp.json()))
                assert graph_b_alert_detail_info.value.status == 200

                graph_dialog.get_by_test_id("v2-graph-unlinked-banner").wait_for(timeout=10000)
                graph_dialog.get_by_text("No persisted correlation link is recorded.").wait_for(
                    timeout=10000
                )
                graph_dialog.get_by_text("8810002", exact=True).wait_for(timeout=10000)
                elements_region = graph_dialog.get_by_role(
                    "region", name="Graph nodes and persisted relationships"
                )
                assert (
                    elements_region.locator('[data-testid^="v2-graph-select-node-flow:"]').count()
                    == 0
                )
                assert (
                    elements_region.locator('[data-testid^="v2-graph-select-edge-corr:"]').count()
                    == 0
                )
                dialog_text = graph_dialog.inner_text()
                for forbidden_word in (
                    "REJECTED",
                    "AMBIGUOUS",
                    "INSUFFICIENT",
                    "UNEVALUATED",
                    "BENIGN",
                ):
                    assert forbidden_word not in dialog_text, (
                        f"Forbidden classification word {forbidden_word!r} appeared on unlinked AlertEvent graph"
                    )

                page.keyboard.press("Escape")
                graph_dialog.wait_for(state="detached", timeout=10000)

                # Phase 5C: Switch to Zeek Flows tab for independent FlowObservation triage
                zeek_flows_tab = page.get_by_role("tab", name="Zeek Flows")
                with page.expect_response(
                    lambda r: urlparse(r.url).path == "/api/v1/flow-observations"
                    and parse_qs(urlparse(r.url).query).get("limit") == ["50"]
                    and parse_qs(urlparse(r.url).query).get("offset") == ["0"]
                    and "routing_domain_id" not in parse_qs(urlparse(r.url).query),
                    timeout=15000,
                ) as flows_all_resp_info:
                    zeek_flows_tab.click()
                flows_all_resp = flows_all_resp_info.value
                assert flows_all_resp.status == 200
                flows_all_body = flows_all_resp.json()
                observed_flow_triage_payloads.append((flows_all_resp.url, flows_all_body))
                assert flows_all_body.get("total") == 9

                zeek_table = page.get_by_role("table", name="Zeek FlowObservations")
                zeek_table.get_by_text("CDemoCorpStrong01").wait_for(timeout=10000)
                zeek_table.get_by_text("CDemoCorpOnlyFlow01").wait_for(timeout=10000)
                zeek_table.get_by_text("CDemoBranchIsoFlow01").wait_for(timeout=10000)
                zeek_table.get_by_text("CDemoCorpLifecycle01").wait_for(timeout=10000)
                assert zeek_table.get_by_text("Persisted link present").count() >= 1
                assert zeek_table.get_by_text("No persisted link recorded").count() >= 1

                # Filter Zeek Flows by RoutingDomain -> isolates demo-v2-corp (8 flows)
                page.get_by_role("textbox", name="RoutingDomain").fill(_CORP_DOMAIN)
                with page.expect_response(
                    lambda r: urlparse(r.url).path == "/api/v1/flow-observations"
                    and parse_qs(urlparse(r.url).query).get("routing_domain_id") == [_CORP_DOMAIN],
                    timeout=15000,
                ) as flows_corp_resp_info:
                    page.get_by_role("button", name="Apply Filters").click()
                flows_corp_resp = flows_corp_resp_info.value
                assert flows_corp_resp.status == 200
                flows_corp_body = flows_corp_resp.json()
                observed_flow_triage_payloads.append((flows_corp_resp.url, flows_corp_body))
                assert flows_corp_body.get("total") == 8
                zeek_table.get_by_text("CDemoBranchIsoFlow01").wait_for(state="detached", timeout=10000)

                # Narrow further by Community ID -> isolates CDemoCorpStrong01 (1 flow)
                assert flow_a.community_id, "Expected demo FlowObservation flow_a to have a Community ID"
                page.get_by_role("textbox", name="Community ID").fill(flow_a.community_id)
                with page.expect_response(
                    lambda r: urlparse(r.url).path == "/api/v1/flow-observations"
                    and parse_qs(urlparse(r.url).query).get("community_id") == [flow_a.community_id],
                    timeout=15000,
                ) as flows_cid_resp_info:
                    page.get_by_role("button", name="Apply Filters").click()
                flows_cid_resp = flows_cid_resp_info.value
                assert flows_cid_resp.status == 200
                flows_cid_body = flows_cid_resp.json()
                observed_flow_triage_payloads.append((flows_cid_resp.url, flows_cid_body))
                assert flows_cid_body.get("total") == 1
                assert zeek_table.locator("tbody tr").count() == 1

                # Inspect correlated CDemoCorpStrong01 independently via FlowObservationDetailModal
                flow_a_inspect_btn = page.get_by_role(
                    "button",
                    name=f"Inspect Zeek FlowObservation {flow_a.observation_id}",
                )
                with page.expect_response(
                    lambda r: urlparse(r.url).path == f"/api/v1/flow-observations/{flow_a.observation_id}"
                    and parse_qs(urlparse(r.url).query).get("routing_domain_id") == [_CORP_DOMAIN],
                    timeout=15000,
                ) as flow_a_detail_resp_info:
                    flow_a_inspect_btn.click()
                flow_a_detail_resp = flow_a_detail_resp_info.value
                assert flow_a_detail_resp.status == 200
                observed_detail_payloads.append((flow_a_detail_resp.url, flow_a_detail_resp.json()))

                zeek_detail_dialog = page.get_by_role("dialog", name="Zeek FlowObservation Forensic Detail")
                zeek_detail_dialog.get_by_text("CDemoCorpStrong01", exact=True).wait_for(timeout=10000)
                zeek_detail_dialog.get_by_text("640", exact=True).wait_for(timeout=10000)
                zeek_detail_dialog.get_by_text("2400", exact=True).wait_for(timeout=10000)
                zeek_detail_dialog.get_by_text("928", exact=True).wait_for(timeout=10000)
                zeek_detail_dialog.get_by_text("2736", exact=True).wait_for(timeout=10000)
                zeek_detail_dialog.get_by_text("SF", exact=True).wait_for(timeout=10000)
                zeek_detail_dialog.get_by_text("ssl", exact=True).wait_for(timeout=10000)

                page.keyboard.press("Escape")
                zeek_detail_dialog.wait_for(state="detached", timeout=10000)
                assert flow_a_inspect_btn.evaluate("el => el === document.activeElement"), (
                    "Expected Escape to restore keyboard focus to triggering Zeek Inspect button"
                )

                # Clear Filters -> filter by exact originator IP to isolate unlinked CDemoCorpOnlyFlow01
                with page.expect_response(
                    lambda r: urlparse(r.url).path == "/api/v1/flow-observations"
                    and "routing_domain_id" not in parse_qs(urlparse(r.url).query)
                    and "community_id" not in parse_qs(urlparse(r.url).query),
                    timeout=15000,
                ) as flows_clear_resp_info:
                    page.get_by_role("button", name="Clear Filters").click()
                assert flows_clear_resp_info.value.status == 200
                assert flows_clear_resp_info.value.json().get("total") == 9

                page.get_by_role("textbox", name="Source IP (Originator)").fill("203.0.113.70")
                with page.expect_response(
                    lambda r: urlparse(r.url).path == "/api/v1/flow-observations"
                    and parse_qs(urlparse(r.url).query).get("src_ip") == ["203.0.113.70"],
                    timeout=15000,
                ) as flows_unlinked_resp_info:
                    page.get_by_role("button", name="Apply Filters").click()
                flows_unlinked_resp = flows_unlinked_resp_info.value
                assert flows_unlinked_resp.status == 200
                flows_unlinked_body = flows_unlinked_resp.json()
                observed_flow_triage_payloads.append((flows_unlinked_resp.url, flows_unlinked_body))
                assert flows_unlinked_body.get("total") == 1
                zeek_table.get_by_text("CDemoCorpOnlyFlow01").wait_for(timeout=10000)
                zeek_table.get_by_text("No persisted link recorded").wait_for(timeout=10000)

                # Inspect unlinked CDemoCorpOnlyFlow01 independently
                flow_only_inspect_btn = page.get_by_role(
                    "button",
                    name=f"Inspect Zeek FlowObservation {flow_only.observation_id}",
                )
                with page.expect_response(
                    lambda r: urlparse(r.url).path == f"/api/v1/flow-observations/{flow_only.observation_id}"
                    and parse_qs(urlparse(r.url).query).get("routing_domain_id") == [_CORP_DOMAIN],
                    timeout=15000,
                ) as flow_only_detail_resp_info:
                    flow_only_inspect_btn.click()
                flow_only_detail_resp = flow_only_detail_resp_info.value
                assert flow_only_detail_resp.status == 200
                observed_detail_payloads.append((flow_only_detail_resp.url, flow_only_detail_resp.json()))

                zeek_detail_dialog.get_by_text("No Persisted Correlation Edge Recorded:").wait_for(timeout=10000)
                zeek_detail_dialog.get_by_text("CDemoCorpOnlyFlow01", exact=True).wait_for(timeout=10000)
                assert zeek_detail_dialog.get_by_text("512", exact=True).count() == 2
                assert zeek_detail_dialog.get_by_text("712", exact=True).count() == 2
                zeek_detail_dialog.get_by_text("ssl", exact=True).wait_for(timeout=10000)
                zeek_detail_dialog.get_by_text("SF", exact=True).wait_for(timeout=10000)
                zeek_dialog_text = zeek_detail_dialog.inner_text()
                for forbidden_verdict in ("BENIGN", "CONFIRMED", "MALICIOUS"):
                    assert forbidden_verdict not in zeek_dialog_text, (
                        f"Forbidden verdict label {forbidden_verdict!r} appeared on unlinked FlowObservation modal"
                    )

                page.keyboard.press("Escape")
                zeek_detail_dialog.wait_for(state="detached", timeout=10000)

                # Test factual Suricata-to-Zeek pivot from Scenario B (SID 9100002)
                with page.expect_response(
                    lambda r: urlparse(r.url).path == "/api/v1/alert-events"
                    and parse_qs(urlparse(r.url).query).get("limit") == ["50"],
                    timeout=15000,
                ) as pivot_suri_list_info:
                    suricata_events_tab.click()
                assert pivot_suri_list_info.value.status == 200
                triage_table.get_by_text("SYNTHETIC Demo Ambiguous Dual Flow Probe").wait_for(timeout=10000)

                with page.expect_response(
                    lambda r: urlparse(r.url).path == f"/api/v1/alert-events/{alert_b.event_id}"
                    and parse_qs(urlparse(r.url).query).get("routing_domain_id") == [_CORP_DOMAIN],
                    timeout=15000,
                ) as pivot_alert_detail_info:
                    page.get_by_role(
                        "button",
                        name=f"Inspect Suricata AlertEvent {alert_b.event_id}",
                    ).click()
                assert pivot_alert_detail_info.value.status == 200
                pivot_btn = triage_dialog.get_by_role("button", name="Search Related Zeek Flows")
                pivot_btn.wait_for(timeout=10000)

                with page.expect_response(
                    lambda r: urlparse(r.url).path == "/api/v1/flow-observations"
                    and parse_qs(urlparse(r.url).query).get("routing_domain_id") == [_CORP_DOMAIN],
                    timeout=15000,
                ) as flows_pivot_resp_info:
                    pivot_btn.click()
                flows_pivot_resp = flows_pivot_resp_info.value
                assert flows_pivot_resp.status == 200
                flows_pivot_body = flows_pivot_resp.json()
                observed_flow_triage_payloads.append((flows_pivot_resp.url, flows_pivot_body))
                assert flows_pivot_body.get("total") == 2

                assert zeek_flows_tab.get_attribute("aria-selected") == "true"
                page.get_by_test_id("zeek-pivot-prefill-banner").wait_for(timeout=10000)
                zeek_table.get_by_text("CDemoCorpAmbig01").wait_for(timeout=10000)
                zeek_table.get_by_text("CDemoCorpAmbig02").wait_for(timeout=10000)

                # Switch back to Legacy Alert Facts (V1) tab cleanly
                legacy_alerts_tab.click()
                page.get_by_text("AlertFact Semantic Note:").wait_for(timeout=10000)
            finally:
                browser.close()

        # 4. Assert owned servers remained alive, zero JS/HTTP errors, read-only & real payloads
        assert api_proc.poll() is None, f"Owned FastAPI process exited during test: {api_proc.returncode}"
        assert vite_proc.poll() is None, f"Owned Vite process exited during test: {vite_proc.returncode}"
        assert not page_errors, f"Uncaught browser JS errors observed: {page_errors}"
        assert not unexpected_external_requests, (
            f"Unexpected external browser requests observed: {unexpected_external_requests}"
        )
        non_get = [(m, u) for m, u in observed_http_requests if m != "GET"]
        assert not non_get, f"Unexpected non-GET browser requests observed: {non_get}"
        error_responses = [(u, s) for u, s in observed_api_statuses if s >= 400]
        assert not error_responses, f"Unexpected >=400 API responses observed: {error_responses}"

        # Prove real Neo4j-backed JSON responses drove every step of the UI
        assert any(
            parse_qs(urlparse(u).query).get("include_unverified") == ["false"]
            and "routing_domain_id" not in parse_qs(urlparse(u).query)
            and body.get("total") == 3
            and all(item.get("verification_status") == "verified" for item in body.get("items", []))
            for u, body in observed_v2_payloads
        ), f"Missing expected verified-only default API response: {observed_v2_payloads}"

        assert any(
            parse_qs(urlparse(u).query).get("routing_domain_id") == [_BRANCH_DOMAIN]
            and body.get("total") == 1
            and body.get("items", [{}])[0].get("zeek_uid") == "CDemoBranchIsoFlow01"
            for u, body in observed_v2_payloads
        ), f"Missing expected domain-filtered API response: {observed_v2_payloads}"

        assert any(
            parse_qs(urlparse(u).query).get("include_unverified") == ["true"]
            and body.get("total") == 4
            and any(
                item.get("event_id") == alert_ef.event_id
                and item.get("verification_status") == "unverified_incomplete"
                and item.get("last_incomplete_reason") == "CANDIDATE_SET_TRUNCATED"
                for item in body.get("items", [])
            )
            for u, body in observed_v2_payloads
        ), f"Missing expected include_unverified=true API response: {observed_v2_payloads}"

        assert any(
            urlparse(u).path == f"/api/v1/alert-events/{alert_a.event_id}"
            and parse_qs(urlparse(u).query).get("routing_domain_id") == [_CORP_DOMAIN]
            and body.get("sid") == 9100001
            and body.get("signature") == "SYNTHETIC Demo Strong Match TLS Observation"
            and body.get("timestamp_epoch_decimal") == "1795428002.123456789123"
            and "timestamp_epoch_ns" not in body
            for u, body in observed_detail_payloads
        ), f"Missing expected AlertEvent detail API response: {observed_detail_payloads}"

        assert any(
            urlparse(u).path == f"/api/v1/flow-observations/{flow_a.observation_id}"
            and parse_qs(urlparse(u).query).get("routing_domain_id") == [_CORP_DOMAIN]
            and body.get("zeek_uid") == "CDemoCorpStrong01"
            and body.get("orig_bytes") == 640
            and body.get("resp_bytes") == 2400
            and body.get("conn_state") == "SF"
            and body.get("service") == "ssl"
            and "start_epoch_ns" not in body
            and "end_epoch_ns" not in body
            for u, body in observed_detail_payloads
        ), f"Missing expected FlowObservation detail API response: {observed_detail_payloads}"

        assert any(
            urlparse(u).path == "/api/v1/alert-events"
            and "routing_domain_id" not in parse_qs(urlparse(u).query)
            and body.get("total") == 7
            and any(item.get("has_persisted_correlation") is True for item in body.get("items", []))
            and any(item.get("has_persisted_correlation") is False for item in body.get("items", []))
            and all("timestamp_epoch_ns" not in item for item in body.get("items", []))
            for u, body in observed_triage_payloads
        ), f"Missing expected unfiltered Phase 4F.2 alert triage response: {observed_triage_payloads}"

        assert any(
            urlparse(u).path == "/api/v1/alert-events"
            and parse_qs(urlparse(u).query).get("routing_domain_id") == [_CORP_DOMAIN]
            and parse_qs(urlparse(u).query).get("severity") == ["2"]
            and parse_qs(urlparse(u).query).get("sid") == ["9100002"]
            and body.get("total") == 1
            and body.get("items", [{}])[0].get("event_id") == alert_b.event_id
            and body.get("items", [{}])[0].get("has_persisted_correlation") is False
            for u, body in observed_triage_payloads
        ), f"Missing expected filtered Phase 4F.2 alert triage response: {observed_triage_payloads}"

        assert any(
            urlparse(u).path == f"/api/v1/alert-events/{alert_b.event_id}"
            and parse_qs(urlparse(u).query).get("routing_domain_id") == [_CORP_DOMAIN]
            and body.get("sid") == 9100002
            and body.get("signature") == "SYNTHETIC Demo Ambiguous Dual Flow Probe"
            and body.get("timestamp_epoch_decimal")
            == format_canonical_decimal(alert_b.timestamp_epoch_decimal)
            and "timestamp_epoch_ns" not in body
            for u, body in observed_detail_payloads
        ), f"Missing expected unlinked AlertEvent detail API response: {observed_detail_payloads}"

        assert any(
            urlparse(u).path == f"/api/v1/graph/v2/alert-events/{alert_a.event_id}"
            and parse_qs(urlparse(u).query).get("routing_domain_id") == [_CORP_DOMAIN]
            and body.get("returned_correlations") == 1
            and body.get("has_more_correlations") is False
            and any(
                n.get("type") == "FlowObservation"
                and n.get("observation_id") == flow_a.observation_id
                and n.get("zeek_uid") == "CDemoCorpStrong01"
                for n in body.get("nodes", [])
            )
            and any(
                e.get("type") == "CORRELATED_WITH"
                and e.get("verification_status") == "verified"
                and e.get("evidence_digest") == expected_evidence_digest
                for e in body.get("edges", [])
            )
            and "elementId" not in json.dumps(body)
            and "timestamp_epoch_ns" not in json.dumps(body)
            for u, body in observed_graph_payloads
        ), f"Missing expected linked V2 investigation graph API response: {observed_graph_payloads}"

        assert any(
            urlparse(u).path == f"/api/v1/graph/v2/alert-events/{alert_b.event_id}"
            and parse_qs(urlparse(u).query).get("routing_domain_id") == [_CORP_DOMAIN]
            and body.get("returned_correlations") == 0
            and body.get("has_more_correlations") is False
            and all(n.get("type") != "FlowObservation" for n in body.get("nodes", []))
            and all(e.get("type") != "CORRELATED_WITH" for e in body.get("edges", []))
            for u, body in observed_graph_payloads
        ), f"Missing expected unlinked V2 investigation graph API response: {observed_graph_payloads}"

        assert any(
            urlparse(u).path == "/api/v1/flow-observations"
            and "routing_domain_id" not in parse_qs(urlparse(u).query)
            and body.get("total") == 9
            and "elementId" not in json.dumps(body)
            and "start_epoch_ns" not in json.dumps(body)
            and "end_epoch_ns" not in json.dumps(body)
            and "timestamp_epoch_ns" not in json.dumps(body)
            for u, body in observed_flow_triage_payloads
        ), f"Missing expected unfiltered Phase 5C Zeek flow triage response: {observed_flow_triage_payloads}"

        assert any(
            urlparse(u).path == "/api/v1/flow-observations"
            and parse_qs(urlparse(u).query).get("routing_domain_id") == [_CORP_DOMAIN]
            and "src_ip" not in parse_qs(urlparse(u).query)
            and "community_id" not in parse_qs(urlparse(u).query)
            and body.get("total") == 8
            for u, body in observed_flow_triage_payloads
        ), f"Missing expected corp-scoped Phase 5C Zeek flow triage response: {observed_flow_triage_payloads}"

        assert any(
            urlparse(u).path == "/api/v1/flow-observations"
            and parse_qs(urlparse(u).query).get("src_ip") == ["203.0.113.70"]
            and body.get("total") == 1
            and body.get("items", [{}])[0].get("observation_id") == flow_only.observation_id
            and body.get("items", [{}])[0].get("has_persisted_correlation") is False
            for u, body in observed_flow_triage_payloads
        ), f"Missing expected unlinked Phase 5C Zeek flow triage response: {observed_flow_triage_payloads}"

        assert any(
            urlparse(u).path == "/api/v1/flow-observations"
            and parse_qs(urlparse(u).query).get("routing_domain_id") == [_CORP_DOMAIN]
            and body.get("total") == 2
            and {item.get("zeek_uid") for item in body.get("items", [])}
            == {"CDemoCorpAmbig01", "CDemoCorpAmbig02"}
            for u, body in observed_flow_triage_payloads
        ), f"Missing expected Suricata-to-Zeek pivot API response: {observed_flow_triage_payloads}"

        assert any(
            urlparse(u).path == f"/api/v1/flow-observations/{flow_only.observation_id}"
            and parse_qs(urlparse(u).query).get("routing_domain_id") == [_CORP_DOMAIN]
            and body.get("zeek_uid") == "CDemoCorpOnlyFlow01"
            and body.get("orig_bytes") == 512
            and body.get("orig_ip_bytes") == 712
            and "start_epoch_ns" not in body
            and "end_epoch_ns" not in body
            for u, body in observed_detail_payloads
        ), f"Missing expected unlinked FlowObservation detail API response: {observed_detail_payloads}"

        # 5. Confirm zero observable graph or schema mutations during real browser browsing
        post_browser_snapshot = _snapshot_full_disposable_graph(driver)
        assert post_browser_snapshot == pre_browser_snapshot, (
            "Browser interaction altered disposable Neo4j graph or schema snapshot!"
        )

        # 6. Phase 5D.1B: Isolated intercepted browser resilience checks (separate browser session;
        # simulated 503/504/delayed-abort/import-uncertainty routes never mutate Neo4j).
        _run_intercepted_resilience_browser_checks(
            vite_url=f"http://{_VITE_HOST}:{_VITE_PORT}/",
            corp_domain=_CORP_DOMAIN,
            branch_domain=_BRANCH_DOMAIN,
        )
        post_resilience_snapshot = _snapshot_full_disposable_graph(driver)
        assert post_resilience_snapshot == pre_browser_snapshot, (
            "Intercepted browser resilience checks altered disposable Neo4j graph or schema snapshot!"
        )

        smoke_succeeded = True
        print("V2 BROWSER E2E SMOKE PASSED: Neo4j -> FastAPI -> React Chromium read-only flow verified.")
    finally:
        _terminate_proc(vite_proc)
        _terminate_proc(api_proc)
        if vite_log_fh is not None:
            vite_log_fh.close()
        if api_log_fh is not None:
            api_log_fh.close()
        shutil.rmtree(temp_dir, ignore_errors=True)
        if cleanup_authorized:
            _cleanup_owned_entities(
                driver,
                event_ids=owned["event_ids"],
                obs_ids=owned["obs_ids"],
                def_ids=owned["def_ids"],
                scoped_ids=owned["scoped_ids"],
                domain_ids=owned["domain_ids"],
            )
            if smoke_succeeded:
                with driver.session() as session:
                    remaining = session.run("MATCH (n) RETURN count(n) AS cnt").single()["cnt"]
                    if remaining != 0:
                        raise RuntimeError(
                            f"Post-smoke cleanup left {remaining} residual node(s) in disposable Neo4j."
                        )
        driver.close()


def _run_intercepted_resilience_browser_checks(
    *,
    vite_url: str,
    corp_domain: str,
    branch_domain: str,
) -> None:
    """Run targeted Chromium resilience checks using controlled Playwright route interception.

    Clearly separated from the real-backend read-only smoke pass:
    - Simulated HTTP 503 + user Retry recovery on Suricata Events.
    - Simulated HTTP 504 HTML proxy error sanitization + user Retry recovery on Zeek Flows.
    - Simulated delayed GET + filter-change AbortController cancellation + stale-response safety.
    - Fully isolated intercepted Import uncertainty flow (POST /api/v1/import intercepted at browser
      route layer and never sent to FastAPI/Neo4j), followed by real read-only workspace inspection.
    """
    from playwright.sync_api import sync_playwright

    resilience_page_errors: List[str] = []

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        try:
            # --- Scenario 1 & 2: Intercepted HTTP 503 / 504 + User-Triggered Read Retry Recovery ---
            page = browser.new_page(viewport={"width": 1280, "height": 800})
            page.on("pageerror", lambda err: resilience_page_errors.append(str(err)))

            fail_alert_events_503 = {"active": True, "delivered": 0}
            fail_flow_obs_504 = {"active": True, "delivered": 0}

            def _intercept_503_while_active(route) -> None:
                qs = parse_qs(urlparse(route.request.url).query)
                if fail_alert_events_503["active"] and qs.get("limit") == ["50"]:
                    fail_alert_events_503["delivered"] += 1
                    route.fulfill(
                        status=503,
                        content_type="application/json",
                        body=json.dumps({"detail": "Database service temporarily busy or unavailable"}),
                    )
                    return
                route.continue_()

            def _intercept_504_html_while_active(route) -> None:
                qs = parse_qs(urlparse(route.request.url).query)
                if fail_flow_obs_504["active"] and qs.get("limit") == ["50"]:
                    fail_flow_obs_504["delivered"] += 1
                    route.fulfill(
                        status=504,
                        content_type="text/html",
                        body="<html><body><h1>504 Gateway Time-out</h1>nginx/1.25</body></html>",
                    )
                    return
                route.continue_()

            page.goto(vite_url, wait_until="domcontentloaded", timeout=30000)
            page.get_by_text("API Liveness").wait_for(timeout=15000)

            page.route("**/api/v1/alert-events?*", _intercept_503_while_active)
            page.get_by_role("button", name="Open Suricata Events").click()
            page.get_by_text("Database Service Temporarily Unavailable (HTTP 503)").wait_for(
                timeout=10000
            )
            assert fail_alert_events_503["delivered"] >= 1, (
                "Expected intercepted HTTP 503 to be delivered before Suricata retry"
            )
            fail_alert_events_503["active"] = False
            with page.expect_response(
                lambda r: urlparse(r.url).path == "/api/v1/alert-events"
                and parse_qs(urlparse(r.url).query).get("limit") == ["50"],
                timeout=10000,
            ) as suri_retry_resp:
                page.get_by_role("button", name="Retry loading Suricata AlertEvents").click()
            assert suri_retry_resp.value.status == 200
            page.get_by_role("table", name="Suricata AlertEvents").get_by_text(
                "SYNTHETIC Demo Strong Match TLS Observation"
            ).wait_for(timeout=10000)
            page.unroute("**/api/v1/alert-events?*", _intercept_503_while_active)

            page.route("**/api/v1/flow-observations?*", _intercept_504_html_while_active)
            page.get_by_role("tab", name="Zeek Flows").click()
            page.get_by_text("Gateway Timeout (HTTP 504)").wait_for(timeout=10000)
            assert fail_flow_obs_504["delivered"] >= 1, (
                "Expected intercepted HTTP 504 HTML to be delivered before Zeek retry"
            )
            assert "nginx/1.25" not in page.inner_text("body"), (
                "Raw proxy HTML detail leaked into UI on HTTP 504"
            )
            fail_flow_obs_504["active"] = False
            with page.expect_response(
                lambda r: urlparse(r.url).path == "/api/v1/flow-observations"
                and parse_qs(urlparse(r.url).query).get("limit") == ["50"],
                timeout=10000,
            ) as zeek_retry_resp:
                page.get_by_role("button", name="Retry loading Zeek FlowObservations").click()
            assert zeek_retry_resp.value.status == 200
            page.get_by_role("table", name="Zeek FlowObservations").get_by_text(
                "CDemoCorpStrong01"
            ).wait_for(timeout=10000)
            page.unroute("**/api/v1/flow-observations?*", _intercept_504_html_while_active)
            page.close()

            # --- Scenario 3: Delayed GET + Filter-Change Cancellation & Stale Response Safety ---
            cancel_page = browser.new_page(viewport={"width": 1280, "height": 800})
            cancel_page.on("pageerror", lambda err: resilience_page_errors.append(str(err)))
            cancel_page.add_init_script(
                f"""(() => {{
                    window.__delayedBranchStarted = false;
                    window.__delayedBranchAborted = false;
                    window.__delayedBranchResolved = false;
                    window.__delayedBranchSignalWasActive = false;
                    const origFetch = window.fetch.bind(window);
                    window.fetch = (input, init) => {{
                        const url = typeof input === 'string' ? input : input.url;
                        if (url.includes('/api/v1/alert-events') && url.includes('routing_domain_id={branch_domain}')) {{
                            window.__delayedBranchStarted = true;
                            window.__delayedBranchSignalWasActive = Boolean(init && init.signal && !init.signal.aborted);
                            return new Promise((resolve, reject) => {{
                                const timer = setTimeout(() => {{
                                    window.__delayedBranchResolved = true;
                                    resolve(new Response(JSON.stringify({{
                                        items: [{{
                                            event_id: 'f'.repeat(64),
                                            routing_domain_id: '{branch_domain}',
                                            source_type: 'suricata',
                                            sensor_id: 'suricata-branch-01',
                                            sid: 9999999,
                                            signature: 'STALE_DELAYED_BRANCH_RESPONSE',
                                            severity: 1,
                                            category: 'Test',
                                            src_ip: '192.0.2.99',
                                            dst_ip: '198.51.100.99',
                                            src_port: 1234,
                                            dst_port: 80,
                                            protocol: 'TCP',
                                            timestamp_source: '2026-11-23T10:00:00Z',
                                            timestamp_epoch_decimal: '1795428000',
                                            has_persisted_correlation: false
                                        }}],
                                        total: 1,
                                        limit: 50,
                                        offset: 0
                                    }}), {{ status: 200, headers: {{ 'Content-Type': 'application/json' }} }}));
                                }}, 1500);
                                if (init && init.signal) {{
                                    init.signal.addEventListener('abort', () => {{
                                        window.__delayedBranchAborted = true;
                                        clearTimeout(timer);
                                        reject(new DOMException('Aborted', 'AbortError'));
                                    }}, {{ once: true }});
                                }}
                            }});
                        }}
                        return origFetch(input, init);
                    }};
                }})();"""
            )
            cancel_page.goto(vite_url, wait_until="domcontentloaded", timeout=30000)
            cancel_page.get_by_role("button", name="Open Suricata Events").click()
            cancel_table = cancel_page.get_by_role("table", name="Suricata AlertEvents")
            cancel_table.get_by_text("SYNTHETIC Demo Strong Match TLS Observation").wait_for(
                timeout=10000
            )

            # Start slow branch query, then immediately supersede with corp filter
            cancel_page.get_by_role("textbox", name="RoutingDomain").fill(branch_domain)
            cancel_page.get_by_role("button", name="Apply Filters").click()
            cancel_page.wait_for_function("() => window.__delayedBranchStarted === true", timeout=5000)
            assert cancel_page.evaluate("() => window.__delayedBranchSignalWasActive") is True, (
                "Expected delayed GET request to receive an active non-aborted AbortSignal"
            )
            assert cancel_page.evaluate("() => window.__delayedBranchResolved") is False, (
                "Expected delayed GET request to still be pending before filter-change supersession"
            )

            cancel_page.get_by_role("textbox", name="RoutingDomain").fill(corp_domain)
            with cancel_page.expect_response(
                lambda r: urlparse(r.url).path == "/api/v1/alert-events"
                and parse_qs(urlparse(r.url).query).get("routing_domain_id") == [corp_domain],
                timeout=15000,
            ) as corp_resp_info:
                cancel_page.get_by_role("button", name="Apply Filters").click()
            assert corp_resp_info.value.status == 200

            assert cancel_page.evaluate("() => window.__delayedBranchAborted") is True, (
                "Expected filter change to abort in-flight delayed GET via AbortController"
            )
            assert cancel_page.evaluate("() => window.__delayedBranchResolved") is False, (
                "Expected aborted delayed GET never to resolve its stale timer response"
            )
            cancel_table.get_by_text("SYNTHETIC Demo Strong Match TLS Observation").wait_for(
                timeout=10000
            )
            assert cancel_table.get_by_text("STALE_DELAYED_BRANCH_RESPONSE").count() == 0
            assert cancel_page.get_by_text("Request Timed Out").count() == 0
            assert cancel_page.get_by_text("Network Connection Error").count() == 0
            cancel_page.close()

            # --- Scenario 4: Isolated Intercepted Import Uncertainty Flow (zero backend POSTs) ---
            import_page = browser.new_page(viewport={"width": 1280, "height": 800})
            import_page.on("pageerror", lambda err: resilience_page_errors.append(str(err)))
            intercepted_import_posts = {"count": 0}

            def _intercept_import_routes(route) -> None:
                path = urlparse(route.request.url).path
                if path == "/api/v1/import/status":
                    route.fulfill(
                        status=200,
                        content_type="application/json",
                        body=json.dumps(
                            {
                                "enabled": True,
                                "max_file_size_bytes": 10485760,
                                "max_file_size_mb": 10,
                            }
                        ),
                    )
                    return
                if path == "/api/v1/import/validate":
                    assert route.request.method.upper() == "POST"
                    route.fulfill(
                        status=200,
                        content_type="application/json",
                        body=json.dumps(
                            {
                                "valid": True,
                                "can_import": True,
                                "traffic": {
                                    "provided": True,
                                    "filename": "synthetic.tsv",
                                    "total_raw_records": 1,
                                    "valid_records": 1,
                                    "skipped_records": 0,
                                    "duplicate_records": 0,
                                    "warning_counts": {},
                                    "sample_errors": [],
                                },
                                "alerts": {
                                    "provided": False,
                                    "filename": None,
                                    "total_raw_records": None,
                                    "valid_records": None,
                                    "skipped_records": None,
                                    "duplicate_records": None,
                                    "warning_counts": {},
                                    "sample_errors": [],
                                },
                                "message": "Validation succeeded: 1 dataset(s) ready for analysis.",
                            }
                        ),
                    )
                    return
                if path == "/api/v1/import":
                    assert route.request.method.upper() == "POST"
                    intercepted_import_posts["count"] += 1
                    route.fulfill(
                        status=504,
                        content_type="application/json",
                        body=json.dumps({"detail": "Database query timed out"}),
                    )
                    return
                route.abort()

            import_page.route("**/api/v1/import**", _intercept_import_routes)
            import_page.goto(vite_url, wait_until="domcontentloaded", timeout=30000)
            import_page.get_by_role("button", name="Import Data", exact=True).click()
            import_page.get_by_role("heading", name="Network Traffic", exact=True).wait_for(
                timeout=10000
            )

            import_page.get_by_test_id("traffic-file-input").set_input_files(
                {
                    "name": "synthetic.tsv",
                    "mimeType": "text/tab-separated-values",
                    "buffer": b"192.0.2.10\t198.51.100.20\tTCP\t00:11:22:33:44:55\t66:77:88:99:aa:bb\t1\t100\n",
                }
            )
            import_page.get_by_role("button", name="Validate Files").click()
            ack_box = import_page.get_by_test_id("replace-acknowledge-checkbox")
            ack_box.wait_for(timeout=10000)
            ack_box.check()
            import_page.get_by_role("button", name="Import & Analyze").click()

            uncertainty_panel = import_page.get_by_test_id("import-uncertain-outcome-panel")
            uncertainty_panel.get_by_text("Import outcome unknown.").wait_for(timeout=10000)
            assert intercepted_import_posts["count"] == 1, (
                f"Expected strictly 1 intercepted import POST (no auto-retry), got {intercepted_import_posts['count']}"
            )
            assert ack_box.is_checked() is False
            assert ack_box.is_disabled() is True
            assert import_page.get_by_role("button", name="Import & Analyze").is_disabled() is True

            # Verify minimal same-tab sessionStorage marker holds zero filenames/telemetry/secrets
            stored_marker_raw = import_page.evaluate(
                "() => window.sessionStorage.getItem('nsga.uncertainImport.v1')"
            )
            assert stored_marker_raw is not None
            assert "synthetic.tsv" not in stored_marker_raw
            assert "192.0.2.10" not in stored_marker_raw

            # Exercise real read-only workspace inspection without falsely marking commit/rollback
            import_page.get_by_test_id("inspect-workspace-state-btn").click()
            snapshot_box = import_page.get_by_test_id("workspace-inspection-snapshot")
            snapshot_box.get_by_text("Current Read-Only Workspace Snapshot").wait_for(timeout=10000)
            snapshot_box.get_by_text("7", exact=True).wait_for(timeout=10000)
            snapshot_box.get_by_text("9", exact=True).wait_for(timeout=10000)
            assert uncertainty_panel.is_visible() is True

            # Explicit operator unlock clears marker and still requires fresh destructive confirmation checkbox
            import_page.get_by_test_id("acknowledge-uncertainty-btn").click()
            uncertainty_panel.wait_for(state="detached", timeout=10000)
            assert (
                import_page.evaluate(
                    "() => window.sessionStorage.getItem('nsga.uncertainImport.v1')"
                )
                is None
            )
            assert ack_box.is_checked() is False
            assert ack_box.is_disabled() is False
            assert import_page.get_by_role("button", name="Import & Analyze").is_disabled() is True
            import_page.close()
        finally:
            browser.close()

    assert not resilience_page_errors, (
        f"Uncaught browser JS errors during intercepted resilience checks: {resilience_page_errors}"
    )
    print(
        "INTERCEPTED BROWSER RESILIENCE CHECKS PASSED: "
        "HTTP 503/504 recovery, delayed GET abort/stale safety, and isolated import uncertainty verified."
    )


if __name__ == "__main__":
    run_browser_smoke()
