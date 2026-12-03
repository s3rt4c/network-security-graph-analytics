"""
Phase 5D.1A Backend Operational Hardening unit tests.

Covers:
A. Strict CORS_ORIGINS validation, browser Origin normalization, IDNA punycode policy,
   deduplication, and secret-safe fail-closed startup errors.
B. Explicit CORS_ALLOW_CREDENTIALS opt-in, strict boolean grammar, defense-in-depth at
   create_app(), and actual Starlette CORSMiddleware runtime behavior.
C. CORS vs. CSRF honesty audit on POST /api/v1/import (using mocked repository only).
D. Neo4j timeout configuration defaults, API vs CLI retry profiles, validation grammar,
   invariant checks, and preservation of get_neo4j_config() / get_optional_neo4j_config().
E. Driver kwargs and neo4j.unit_of_work(timeout=...) wiring across repositories,
   read-only schema verification, API lifespan/dependencies, and CLI entrypoints.
F. Sanitized Neo4j 5.x HTTP error mapping (504 timeout, 503 pool/transient/session/auth/
   unavailable/IncompleteCommit, 500 unrelated ClientError).
G. Starlette deprecation cleanup (0 warnings, preserved 413/422 statuses).
"""

from __future__ import annotations

import io
import json
import logging
import sys
import warnings
from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient
from neo4j.exceptions import (
    AuthError,
    ClientError,
    DatabaseError,
    IncompleteCommit,
    ServiceUnavailable,
    SessionExpired,
    TransientError,
)
from starlette.middleware.cors import CORSMiddleware

from src.api.app import NEO4J_TRANSACTION_TIMEOUT_CODES, create_app
from src.api.dependencies import (
    get_correlation_repository,
    get_read_repository,
    get_write_repository,
)
from src.config import (
    get_cors_allow_credentials,
    get_cors_origins,
    get_import_trusted_origins,
    get_neo4j_config,
    get_neo4j_driver_kwargs,
    get_neo4j_timeout_config,
    get_optional_neo4j_config,
    sanitize_uri_for_logging,
    validate_timeout_seconds,
)
from src.graph.correlation_repository import Neo4jCorrelationRepository
from src.graph.read_repository import Neo4jReadRepository
from src.graph.repository import Neo4jRepository
from src.graph.schema import verify_schema_read_only
from src.ingestion.models import AlertRecord, TrafficRecord
from src.ingestion.v2_models import (
    SuricataAlertObservation,
    ZeekConnectionObservation,
    alert_definition_id,
    compute_v2_flow_key,
    scoped_ip_id,
)


def _clear_hardening_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for var in (
        "CORS_ORIGINS",
        "CORS_ALLOW_CREDENTIALS",
        "NEO4J_CONNECTION_TIMEOUT_SEC",
        "NEO4J_CONNECTION_ACQUISITION_TIMEOUT_SEC",
        "NEO4J_READ_QUERY_TIMEOUT_SEC",
        "NEO4J_WRITE_TRANSACTION_TIMEOUT_SEC",
        "NEO4J_MAX_TRANSACTION_RETRY_TIME_SEC",
        "DATA_IMPORT_ENABLED",
        "DATA_IMPORT_TRUSTED_ORIGINS",
    ):
        monkeypatch.delenv(var, raising=False)


def _make_neo4j_error(exc_cls, code: str | None, message: str):
    err = exc_cls(message)
    if code is not None:
        err._neo4j_code = code
    return err


# =============================================================================
# A. STRICT CORS_ORIGINS VALIDATION & NORMALIZATION
# =============================================================================


class TestStrictCorsOriginsValidation:
    def test_unset_or_blank_returns_empty_and_disables_cors_middleware(self, monkeypatch):
        _clear_hardening_env(monkeypatch)
        assert get_cors_origins() == []

        for blank in ("", "   ", "\t  \t"):
            monkeypatch.setenv("CORS_ORIGINS", blank)
            assert get_cors_origins() == []
            app = create_app()
            assert not any(m.cls is CORSMiddleware for m in app.user_middleware)

    def test_valid_origins_normalized_deduplicated_preserving_order(self, monkeypatch):
        _clear_hardening_env(monkeypatch)
        monkeypatch.setenv(
            "CORS_ORIGINS",
            " HTTP://Example.COM:80 , https://App.Example.ORG:443 , "
            "http://example.com , http://127.0.0.1:5173 , "
            "http://[2001:0db8:0000:0000::1]:8080 , https://[::1]:443 , "
            "http://example.com:443 , https://example.com:80 , "
            "https://XN--MNCHEN-3YA.DE:443 , "
            "https://xn--strae-oqa.de , https://xn--nxasmm1c.com , "
            "http://[::ffff:127.0.0.1]:8080 ",
        )
        origins = get_cors_origins()
        assert origins == [
            "http://example.com",
            "https://app.example.org",
            "http://127.0.0.1:5173",
            "http://[2001:db8::1]:8080",
            "https://[::1]",
            "http://example.com:443",
            "https://example.com:80",
            "https://xn--mnchen-3ya.de",
            "https://xn--strae-oqa.de",
            "https://xn--nxasmm1c.com",
            "http://[::ffff:7f00:1]:8080",
        ]

    @pytest.mark.parametrize(
        "bad_value",
        [
            "*",
            "http://localhost:5173,*",
            "*,http://localhost:5173",
            "https://*.example.com",
            "null",
            "NULL",
            "http://localhost:5173,null",
            ",",
            "http://localhost:5173,",
            ",http://localhost:5173",
            "http://localhost:5173,,http://127.0.0.1:5173",
            "http://localhost:5173,   ,http://127.0.0.1:5173",
            "ftp://example.com",
            "ws://example.com:8000",
            "javascript:alert(1)",
            "example.com",
            "//example.com",
            "http://",
            "http:///",
            "http://example.com/",
            "http://example.com/api",
            "https://example.com:8443/app",
            "http://example.com?foo=bar",
            "http://example.com#section",
            "http://example.com\\evil",
            "http://example.com%2fevil",
            "http://example.com:",
            "http://example.com:0",
            "http://example.com:65536",
            "http://example.com:080",
            "http://example.com:abc",
            "http://example.com:-80",
            "http://-invalid.example.com",
            "http://invalid-.example.com",
            "http://a..b.example.com",
            "http://example.com.",
            "http://127.1",
            "http://127.0.1",
            "http://2130706433",
            "http://0x",
            "http://127.0x",
            "http://0X",
            "http://0x7f000001",
            "http://0177.0.0.1",
            "http://999.1.1.1",
            "http://[::1",
            "http://::1",
            "http://[not-ipv6]",
            "http://[fe80::1%eth0]",
            "http://[fe80::1%25eth0]",
            "http://exam ple.com",
            "http://example.com\r\n",
            "http://example.com\nhttps://other.example",
            "https://münchen.de",
            "https://example。com",
            "https://xn--",
            "https://xn--a",
            "https://xn--invalid---.com",
            "https://xn--ascii-only.example.com",
            "https://xn--mnchen-psa.de",
            "https://xn--munchen-gie.de",
        ],
    )
    def test_invalid_cors_origins_rejected_fail_closed(self, monkeypatch, bad_value):
        _clear_hardening_env(monkeypatch)
        monkeypatch.setenv("CORS_ORIGINS", bad_value)
        with pytest.raises(EnvironmentError):
            get_cors_origins()
        with pytest.raises(EnvironmentError):
            create_app()

    def test_userinfo_rejected_without_leaking_credentials_in_error(self, monkeypatch):
        _clear_hardening_env(monkeypatch)
        secret_token = "SUPER_SECRET_PASSWORD_98765"
        monkeypatch.setenv("CORS_ORIGINS", f"https://admin:{secret_token}@example.com")
        with pytest.raises(EnvironmentError) as exc_info:
            get_cors_origins()
        assert secret_token not in str(exc_info.value)
        assert "admin" not in str(exc_info.value)

    def test_import_trusted_origins_uses_strict_validation_and_fails_closed(self, monkeypatch):
        _clear_hardening_env(monkeypatch)
        assert get_import_trusted_origins() == []

        monkeypatch.setenv("DATA_IMPORT_TRUSTED_ORIGINS", "https://NetGraph.Internal:443,https://netgraph.internal")
        assert get_import_trusted_origins() == ["https://netgraph.internal"]
        app = create_app()
        assert app.state.import_trusted_origins == ("https://netgraph.internal",)
        # Trusted reverse-proxy origins must NOT mount CORSMiddleware when CORS_ORIGINS is empty
        assert not any(m.cls is CORSMiddleware for m in app.user_middleware)

        secret_token = "TOP_SECRET_IMPORT_CRED_42"
        for bad in ("*", "null", f"https://user:{secret_token}@internal.example"):
            monkeypatch.setenv("DATA_IMPORT_TRUSTED_ORIGINS", bad)
            with pytest.raises(EnvironmentError) as exc_info:
                create_app()
            assert secret_token not in str(exc_info.value)


# =============================================================================
# B. EXPLICIT CORS CREDENTIAL OPT-IN & STARLETTE RUNTIME BEHAVIOR
# =============================================================================


class TestCorsCredentialsAndStarletteRuntime:
    def test_credentials_default_false_and_strict_boolean_grammar(self, monkeypatch):
        _clear_hardening_env(monkeypatch)
        assert get_cors_allow_credentials() is False

        for truthy in ("true", "TRUE", "1", "yes", "Yes", "  true \t"):
            monkeypatch.setenv("CORS_ALLOW_CREDENTIALS", truthy)
            assert get_cors_allow_credentials() is True

        for falsy in ("", "  ", "false", "FALSE", "0", "no", "No", "\tfalse "):
            monkeypatch.setenv("CORS_ALLOW_CREDENTIALS", falsy)
            assert get_cors_allow_credentials() is False

        for invalid in ("t", "f", "y", "n", "on", "off", "2", "maybe", "true\n"):
            monkeypatch.setenv("CORS_ALLOW_CREDENTIALS", invalid)
            with pytest.raises(EnvironmentError):
                get_cors_allow_credentials()
            with pytest.raises(EnvironmentError):
                create_app()

    def test_credentials_true_with_empty_origins_fails_startup(self, monkeypatch):
        _clear_hardening_env(monkeypatch)
        monkeypatch.setenv("CORS_ALLOW_CREDENTIALS", "true")
        with pytest.raises(EnvironmentError, match="CORS_ALLOW_CREDENTIALS=true requires"):
            create_app()

    def test_defense_in_depth_rejects_wildcard_or_malformed_even_if_helper_mocked(self, monkeypatch):
        _clear_hardening_env(monkeypatch)
        app_module = sys.modules["src.api.app"]
        with patch.object(app_module, "get_cors_origins", return_value=["*"]):
            with pytest.raises(EnvironmentError):
                create_app()

        with patch.object(
            app_module, "get_cors_origins", return_value=["http://localhost:5173/trailing"]
        ):
            with pytest.raises(EnvironmentError):
                create_app()

    def test_starlette_disabled_cors_behavior(self, monkeypatch):
        _clear_hardening_env(monkeypatch)
        client = TestClient(create_app())

        resp = client.get("/health", headers={"Origin": "http://localhost:5173"})
        assert resp.status_code == 200
        assert "access-control-allow-origin" not in resp.headers
        assert "access-control-allow-credentials" not in resp.headers

    def test_starlette_cors_non_credentialed_scenarios(self, monkeypatch):
        _clear_hardening_env(monkeypatch)
        monkeypatch.setenv("CORS_ORIGINS", "http://localhost:5173,https://UI.Example.com:443")
        monkeypatch.setenv("CORS_ALLOW_CREDENTIALS", "false")
        client = TestClient(create_app())

        # Allowed-origin preflight
        preflight_ok = client.options(
            "/health",
            headers={
                "Origin": "https://ui.example.com",
                "Access-Control-Request-Method": "GET",
            },
        )
        assert preflight_ok.status_code == 200
        assert preflight_ok.headers.get("access-control-allow-origin") == "https://ui.example.com"
        assert "access-control-allow-credentials" not in preflight_ok.headers

        # Disallowed-origin preflight
        preflight_bad = client.options(
            "/health",
            headers={
                "Origin": "https://evil.example",
                "Access-Control-Request-Method": "GET",
            },
        )
        assert preflight_bad.status_code == 400
        assert "access-control-allow-origin" not in preflight_bad.headers

        # Null origin preflight
        preflight_null = client.options(
            "/health",
            headers={
                "Origin": "null",
                "Access-Control-Request-Method": "GET",
            },
        )
        assert preflight_null.status_code == 400
        assert "access-control-allow-origin" not in preflight_null.headers

        # Allowed-origin actual GET
        get_ok = client.get("/health", headers={"Origin": "http://localhost:5173"})
        assert get_ok.status_code == 200
        assert get_ok.headers.get("access-control-allow-origin") == "http://localhost:5173"
        assert "access-control-allow-credentials" not in get_ok.headers
        assert "Origin" in get_ok.headers.get("vary", "")

        # Disallowed-origin actual GET (with Cookie header)
        get_bad = client.get(
            "/health",
            headers={"Origin": "https://evil.example", "Cookie": "sid=abc123"},
        )
        assert get_bad.status_code == 200
        assert "access-control-allow-origin" not in get_bad.headers
        assert "access-control-allow-credentials" not in get_bad.headers

        # Null origin actual GET
        get_null = client.get("/health", headers={"Origin": "null"})
        assert get_null.status_code == 200
        assert "access-control-allow-origin" not in get_null.headers

    def test_starlette_cors_credentialed_opt_in_scenarios(self, monkeypatch):
        _clear_hardening_env(monkeypatch)
        monkeypatch.setenv("CORS_ORIGINS", "https://trusted.example.com")
        monkeypatch.setenv("CORS_ALLOW_CREDENTIALS", "true")
        client = TestClient(create_app())

        # Allowed-origin preflight with credentials enabled and requested headers
        preflight_ok = client.options(
            "/health",
            headers={
                "Origin": "https://trusted.example.com",
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "Authorization, X-Custom-Header",
            },
        )
        assert preflight_ok.status_code == 200
        assert preflight_ok.headers.get("access-control-allow-origin") == "https://trusted.example.com"
        assert preflight_ok.headers.get("access-control-allow-credentials") == "true"
        assert preflight_ok.headers.get("access-control-allow-headers") == "Authorization, X-Custom-Header"

        # Allowed-origin actual request with Cookie
        get_ok = client.get(
            "/health",
            headers={"Origin": "https://trusted.example.com", "Cookie": "session=xyz"},
        )
        assert get_ok.status_code == 200
        assert get_ok.headers.get("access-control-allow-origin") == "https://trusted.example.com"
        assert get_ok.headers.get("access-control-allow-credentials") == "true"

        # Disallowed-origin request with Cookie: never emits ACAO
        get_bad = client.get(
            "/health",
            headers={"Origin": "https://evil.example", "Cookie": "session=xyz"},
        )
        assert get_bad.status_code == 200
        assert "access-control-allow-origin" not in get_bad.headers


# =============================================================================
# C. IMPORT CROSS-ORIGIN MUTATION GUARD & NEGATIVE SECURITY TESTS
# =============================================================================


class TestImportCrossOriginSecurityGuard:
    def _sample_alerts_file(self) -> tuple[str, io.BytesIO, str]:
        payload = json.dumps(
            [
                {
                    "src_ip": "192.0.2.10",
                    "dst_ip": "198.51.100.20",
                    "sid": 9000010,
                    "gid": 1,
                    "rev": 1,
                    "message": "SYNTHETIC CSRF Audit Alert",
                    "priority": 1,
                    "protocol": "TCP",
                    "src_port": 54321,
                    "dst_port": 443,
                }
            ]
        ).encode("utf-8")
        return ("alerts.json", io.BytesIO(payload), "application/json")

    def _make_import_client(
        self,
        *,
        base_url: str = "http://127.0.0.1:8000",
    ) -> tuple[TestClient, MagicMock]:
        app = create_app()
        mock_repo = MagicMock(spec=Neo4jRepository)
        mock_repo.replace_workspace_data.return_value = (0, 1)
        app.dependency_overrides[get_write_repository] = lambda: mock_repo
        return TestClient(app, base_url=base_url), mock_repo

    def test_disabled_import_by_default_blocks_requests_with_403_and_zero_writes(self, monkeypatch):
        _clear_hardening_env(monkeypatch)
        monkeypatch.setenv("CORS_ORIGINS", "http://localhost:5173")

        client, mock_repo = self._make_import_client()
        resp = client.post(
            "/api/v1/import",
            headers={"Origin": "http://127.0.0.1:8000", "Sec-Fetch-Site": "same-origin"},
            files={"alerts_file": self._sample_alerts_file()},
        )
        assert resp.status_code == 403
        assert resp.json() == {"detail": "Data import is disabled by server configuration."}
        mock_repo.replace_workspace_data.assert_not_called()

    @pytest.mark.parametrize("cors_env", ["", "http://localhost:5173"])
    def test_disallowed_origin_multipart_import_rejected_with_403_and_zero_writes(
        self, monkeypatch, cors_env
    ):
        """Disallowed browser Origin sending CORS-safelisted multipart/form-data MUST NOT execute."""
        _clear_hardening_env(monkeypatch)
        if cors_env:
            monkeypatch.setenv("CORS_ORIGINS", cors_env)
        monkeypatch.setenv("DATA_IMPORT_ENABLED", "true")

        client, mock_repo = self._make_import_client()
        resp = client.post(
            "/api/v1/import",
            headers={"Origin": "https://evil.example", "Sec-Fetch-Site": "cross-site"},
            files={"alerts_file": self._sample_alerts_file()},
        )
        assert resp.status_code == 403
        assert "access-control-allow-origin" not in resp.headers
        mock_repo.replace_workspace_data.assert_not_called()

    def test_disallowed_origin_validate_endpoint_rejected_before_parsing(self, monkeypatch):
        _clear_hardening_env(monkeypatch)
        monkeypatch.setenv("DATA_IMPORT_ENABLED", "true")

        client, _ = self._make_import_client()
        with patch("src.services.import_service.parse_alert_file") as mock_parse:
            resp = client.post(
                "/api/v1/import/validate",
                headers={"Origin": "https://evil.example", "Sec-Fetch-Site": "cross-site"},
                files={"alerts_file": self._sample_alerts_file()},
            )
            assert resp.status_code == 403
            mock_parse.assert_not_called()

    @pytest.mark.parametrize(
        "headers",
        [
            {"Origin": "null"},
            {"Origin": "NULL", "Sec-Fetch-Site": "cross-site"},
            {"Origin": "null", "Sec-Fetch-Site": "same-origin"},
        ],
    )
    def test_null_origin_rejected_with_403_and_zero_writes(self, monkeypatch, headers):
        _clear_hardening_env(monkeypatch)
        monkeypatch.setenv("DATA_IMPORT_ENABLED", "true")

        client, mock_repo = self._make_import_client()
        resp = client.post(
            "/api/v1/import",
            headers=headers,
            files={"alerts_file": self._sample_alerts_file()},
        )
        assert resp.status_code == 403
        mock_repo.replace_workspace_data.assert_not_called()

    @pytest.mark.parametrize(
        "bad_origin",
        [
            "",
            "*",
            "http://127.0.0.1:8000/api",
            "http://admin:SECRET_ORIGIN_PW@127.0.0.1:8000",
            "javascript:alert(1)",
            "http://evil.example\\127.0.0.1",
            "http://127.1:8000",
        ],
    )
    def test_malformed_origin_rejected_with_403_zero_writes_and_no_secret_echo(
        self, monkeypatch, bad_origin
    ):
        _clear_hardening_env(monkeypatch)
        monkeypatch.setenv("DATA_IMPORT_ENABLED", "true")

        client, mock_repo = self._make_import_client()
        resp = client.post(
            "/api/v1/import",
            headers={"Origin": bad_origin},
            files={"alerts_file": self._sample_alerts_file()},
        )
        assert resp.status_code == 403
        assert "SECRET_ORIGIN_PW" not in resp.text
        mock_repo.replace_workspace_data.assert_not_called()

    @pytest.mark.parametrize(
        "headers",
        [
            {"Origin": "http://127.0.0.1:8000", "Sec-Fetch-Site": "same-origin"},
            {"Origin": "http://127.0.0.1:8000"},
            {
                "Origin": "http://127.0.0.1:8000",
                "Sec-Fetch-Site": "same-origin",
                "Referer": "http://127.0.0.1:8000/import",
            },
        ],
    )
    def test_trusted_direct_same_origin_browser_request_succeeds(self, monkeypatch, headers):
        _clear_hardening_env(monkeypatch)
        monkeypatch.setenv("DATA_IMPORT_ENABLED", "true")

        client, mock_repo = self._make_import_client(base_url="http://127.0.0.1:8000")
        resp = client.post(
            "/api/v1/import",
            headers=headers,
            files={"alerts_file": self._sample_alerts_file()},
        )
        assert resp.status_code == 200
        mock_repo.replace_workspace_data.assert_called_once()

    def test_default_vite_dev_proxy_same_origin_request_preserved_without_cors(self, monkeypatch):
        """Preserves default Vite proxy (changeOrigin: true -> Host: 127.0.0.1:8000, Origin: localhost:5173)."""
        _clear_hardening_env(monkeypatch)
        monkeypatch.setenv("DATA_IMPORT_ENABLED", "true")

        client, mock_repo = self._make_import_client(base_url="http://127.0.0.1:8000")
        resp = client.post(
            "/api/v1/import",
            headers={
                "Host": "127.0.0.1:8000",
                "Origin": "http://localhost:5173",
                "Sec-Fetch-Site": "same-origin",
                "Referer": "http://localhost:5173/",
            },
            files={"alerts_file": self._sample_alerts_file()},
        )
        assert resp.status_code == 200
        assert "access-control-allow-origin" not in resp.headers
        mock_repo.replace_workspace_data.assert_called_once()

    @pytest.mark.parametrize(
        "extra_headers",
        [
            {"Origin": "http://localhost:5173", "Sec-Fetch-Site": "cross-site"},
            {"Origin": "http://localhost:5173", "Sec-Fetch-Site": "same-site"},
            {"Origin": "http://localhost:5173"},
            {"Origin": "http://localhost:9999", "Sec-Fetch-Site": "same-origin"},
        ],
    )
    def test_vite_proxy_bypass_attempts_rejected_with_403_and_zero_writes(
        self, monkeypatch, extra_headers
    ):
        _clear_hardening_env(monkeypatch)
        monkeypatch.setenv("DATA_IMPORT_ENABLED", "true")

        client, mock_repo = self._make_import_client(base_url="http://127.0.0.1:8000")
        resp = client.post(
            "/api/v1/import",
            headers=extra_headers,
            files={"alerts_file": self._sample_alerts_file()},
        )
        assert resp.status_code == 403
        mock_repo.replace_workspace_data.assert_not_called()

    def test_explicitly_trusted_cors_cross_origin_request_succeeds(self, monkeypatch):
        _clear_hardening_env(monkeypatch)
        monkeypatch.setenv("DATA_IMPORT_ENABLED", "true")
        monkeypatch.setenv("CORS_ORIGINS", "https://trusted-ui.example.com")

        client, mock_repo = self._make_import_client(base_url="http://127.0.0.1:8000")
        resp = client.post(
            "/api/v1/import",
            headers={
                "Origin": "https://trusted-ui.example.com",
                "Sec-Fetch-Site": "cross-site",
                "Referer": "https://trusted-ui.example.com/import",
            },
            files={"alerts_file": self._sample_alerts_file()},
        )
        assert resp.status_code == 200
        assert resp.headers.get("access-control-allow-origin") == "https://trusted-ui.example.com"
        mock_repo.replace_workspace_data.assert_called_once()

    def test_explicit_reverse_proxy_trusted_origin_allows_same_origin_without_cors(self, monkeypatch):
        _clear_hardening_env(monkeypatch)
        monkeypatch.setenv("DATA_IMPORT_ENABLED", "true")
        monkeypatch.setenv("DATA_IMPORT_TRUSTED_ORIGINS", "https://netgraph.internal")

        client, mock_repo = self._make_import_client(base_url="http://127.0.0.1:8000")
        ok_resp = client.post(
            "/api/v1/import",
            headers={
                "Origin": "https://netgraph.internal",
                "Sec-Fetch-Site": "same-origin",
            },
            files={"alerts_file": self._sample_alerts_file()},
        )
        assert ok_resp.status_code == 200
        assert "access-control-allow-origin" not in ok_resp.headers
        mock_repo.replace_workspace_data.assert_called_once()

        # Contradictory cross-site metadata for reverse-proxy-only trusted origin is rejected
        mock_repo.replace_workspace_data.reset_mock()
        bad_resp = client.post(
            "/api/v1/import",
            headers={
                "Origin": "https://netgraph.internal",
                "Sec-Fetch-Site": "cross-site",
            },
            files={"alerts_file": self._sample_alerts_file()},
        )
        assert bad_resp.status_code == 403
        mock_repo.replace_workspace_data.assert_not_called()

    def test_missing_origin_contexts_preserve_non_browser_cli_and_block_hostile_metadata(
        self, monkeypatch
    ):
        _clear_hardening_env(monkeypatch)
        monkeypatch.setenv("DATA_IMPORT_ENABLED", "true")

        client, mock_repo = self._make_import_client(base_url="http://127.0.0.1:8000")

        # 1. Pure non-browser CLI/API client (no Origin, no Sec-Fetch-*, no Referer) -> allowed
        cli_resp = client.post(
            "/api/v1/import",
            files={"alerts_file": self._sample_alerts_file()},
        )
        assert cli_resp.status_code == 200
        assert mock_repo.replace_workspace_data.call_count == 1

        # 2. Missing Origin + verified same-origin Sec-Fetch-Site + matching Host -> allowed
        same_origin_no_origin = client.post(
            "/api/v1/import",
            headers={"Sec-Fetch-Site": "same-origin"},
            files={"alerts_file": self._sample_alerts_file()},
        )
        assert same_origin_no_origin.status_code == 200
        assert mock_repo.replace_workspace_data.call_count == 2

        # 3. Missing Origin + hostile/incomplete Fetch Metadata or untrusted Referer -> 403 + zero writes
        mock_repo.replace_workspace_data.reset_mock()
        for bad_headers in (
            {"Sec-Fetch-Site": "cross-site"},
            {"Sec-Fetch-Site": "same-site"},
            {"Sec-Fetch-Site": "none"},
            {"Sec-Fetch-Site": "invalid-value"},
            {"Sec-Fetch-Mode": "no-cors"},
            {"Sec-Fetch-Dest": "document"},
            {"Referer": "https://evil.example/csrf.html"},
            {"Referer": "javascript:alert(1)"},
            {"Sec-Fetch-Site": "same-origin", "Host": "evil.example"},
            {"Sec-Fetch-Site": "same-origin", "Referer": "https://evil.example/page"},
        ):
            resp = client.post(
                "/api/v1/import",
                headers=bad_headers,
                files={"alerts_file": self._sample_alerts_file()},
            )
            assert resp.status_code == 403, f"Expected 403 for headers={bad_headers}"
        mock_repo.replace_workspace_data.assert_not_called()

    def test_spoofed_host_x_forwarded_and_contradictory_origin_metadata_rejected(
        self, monkeypatch
    ):
        _clear_hardening_env(monkeypatch)
        monkeypatch.setenv("DATA_IMPORT_ENABLED", "true")

        client, mock_repo = self._make_import_client(base_url="http://127.0.0.1:8000")

        contradictory_cases = [
            # Spoofed Host matching spoofed Origin (DNS rebinding / Host header trust attack)
            {
                "Host": "evil.example:8000",
                "Origin": "http://evil.example:8000",
                "Sec-Fetch-Site": "same-origin",
            },
            # Spoofed X-Forwarded-* headers
            {
                "Origin": "https://evil.example",
                "X-Forwarded-Host": "evil.example",
                "X-Forwarded-Proto": "https",
            },
            # Same-origin Origin contradicted by Sec-Fetch-Site: cross-site
            {
                "Origin": "http://127.0.0.1:8000",
                "Sec-Fetch-Site": "cross-site",
            },
            # Same-origin Origin contradicted by Sec-Fetch-Site: none
            {
                "Origin": "http://127.0.0.1:8000",
                "Sec-Fetch-Site": "none",
            },
            # Same-origin Origin contradicted by mismatched Referer
            {
                "Origin": "http://127.0.0.1:8000",
                "Sec-Fetch-Site": "same-origin",
                "Referer": "https://evil.example/attack",
            },
            # Cross-origin loopback host mismatch (localhost vs 127.0.0.1)
            {
                "Host": "127.0.0.1:8000",
                "Origin": "http://localhost:8000",
                "Sec-Fetch-Site": "cross-site",
            },
        ]
        for bad_headers in contradictory_cases:
            resp = client.post(
                "/api/v1/import",
                headers=bad_headers,
                files={"alerts_file": self._sample_alerts_file()},
            )
            assert resp.status_code == 403, f"Expected 403 for headers={bad_headers}"

        # Duplicate Origin headers must fail closed
        dup_resp = client.post(
            "/api/v1/import",
            headers=[
                ("Origin", "http://127.0.0.1:8000"),
                ("Origin", "https://evil.example"),
            ],
            files={"alerts_file": self._sample_alerts_file()},
        )
        assert dup_resp.status_code == 403
        mock_repo.replace_workspace_data.assert_not_called()

    def test_existing_validation_422_and_413_preserved_for_trusted_same_origin(self, monkeypatch):
        _clear_hardening_env(monkeypatch)
        monkeypatch.setenv("DATA_IMPORT_ENABLED", "true")
        monkeypatch.setenv("DATA_IMPORT_MAX_FILE_SIZE_MB", "1")

        client, mock_repo = self._make_import_client(base_url="http://127.0.0.1:8000")
        trusted_headers = {"Origin": "http://127.0.0.1:8000", "Sec-Fetch-Site": "same-origin"}

        r_empty = client.post("/api/v1/import", headers=trusted_headers)
        assert r_empty.status_code == 422

        oversized = b"x" * (1024 * 1024 + 32)
        r_big = client.post(
            "/api/v1/import",
            headers=trusted_headers,
            files={"alerts_file": ("big.json", io.BytesIO(oversized), "application/json")},
        )
        assert r_big.status_code == 413
        mock_repo.replace_workspace_data.assert_not_called()


# =============================================================================
# D. NEO4J TIMEOUT CONFIGURATION & PUBLIC CONTRACT PRESERVATION
# =============================================================================


class TestNeo4jTimeoutConfiguration:
    def test_get_neo4j_config_preserves_exact_three_key_contract(self, monkeypatch):
        _clear_hardening_env(monkeypatch)
        monkeypatch.setenv("NEO4J_CONNECTION_TIMEOUT_SEC", "4")
        monkeypatch.setenv("NEO4J_CONNECTION_ACQUISITION_TIMEOUT_SEC", "8")
        monkeypatch.setenv("NEO4J_READ_QUERY_TIMEOUT_SEC", "12")
        monkeypatch.setenv("NEO4J_WRITE_TRANSACTION_TIMEOUT_SEC", "45")
        monkeypatch.setenv("NEO4J_MAX_TRANSACTION_RETRY_TIME_SEC", "9")

        cfg = get_neo4j_config()
        assert set(cfg.keys()) == {"uri", "username", "password"}

        opt_cfg = get_optional_neo4j_config()
        assert opt_cfg is not None
        assert set(opt_cfg.keys()) == {"uri", "username", "password"}

    def test_api_vs_cli_profile_defaults_and_env_override(self, monkeypatch):
        _clear_hardening_env(monkeypatch)
        api_cfg = get_neo4j_timeout_config(profile="api")
        assert api_cfg == {
            "connection_timeout_sec": 5.0,
            "connection_acquisition_timeout_sec": 10.0,
            "read_query_timeout_sec": 15.0,
            "write_transaction_timeout_sec": 60.0,
            "max_transaction_retry_time_sec": 10.0,
        }

        cli_cfg = get_neo4j_timeout_config(profile="cli")
        assert cli_cfg["max_transaction_retry_time_sec"] == 30.0
        assert cli_cfg["connection_timeout_sec"] == 5.0
        assert cli_cfg["connection_acquisition_timeout_sec"] == 10.0
        assert cli_cfg["read_query_timeout_sec"] == 15.0
        assert cli_cfg["write_transaction_timeout_sec"] == 60.0

        # Explicit env var overrides both profiles
        monkeypatch.setenv("NEO4J_MAX_TRANSACTION_RETRY_TIME_SEC", "12.5")
        assert get_neo4j_timeout_config(profile="api")["max_transaction_retry_time_sec"] == 12.5
        assert get_neo4j_timeout_config(profile="cli")["max_transaction_retry_time_sec"] == 12.5

    def test_invalid_profile_rejected(self):
        with pytest.raises(ValueError, match="Unknown Neo4j timeout profile"):
            get_neo4j_timeout_config(profile="batch")

    @pytest.mark.parametrize(
        "env_var",
        [
            "NEO4J_CONNECTION_TIMEOUT_SEC",
            "NEO4J_CONNECTION_ACQUISITION_TIMEOUT_SEC",
            "NEO4J_READ_QUERY_TIMEOUT_SEC",
            "NEO4J_WRITE_TRANSACTION_TIMEOUT_SEC",
            "NEO4J_MAX_TRANSACTION_RETRY_TIME_SEC",
        ],
    )
    @pytest.mark.parametrize(
        "bad_val",
        [
            "",
            "   ",
            "0",
            "0.0",
            "-1",
            "-0.5",
            "NaN",
            "nan",
            "Infinity",
            "-Infinity",
            "inf",
            "1e2",
            "1_000",
            "abc",
            "0.0001",
            "86401",
            "999999999999999999999999999999999999999999999999",
            "5\n",
        ],
    )
    def test_invalid_timeout_env_values_fail_closed(self, monkeypatch, env_var, bad_val):
        _clear_hardening_env(monkeypatch)
        monkeypatch.setenv(env_var, bad_val)
        with pytest.raises(EnvironmentError):
            get_neo4j_timeout_config(profile="api")

    def test_acquisition_less_than_connection_timeout_rejected(self, monkeypatch):
        _clear_hardening_env(monkeypatch)
        monkeypatch.setenv("NEO4J_CONNECTION_TIMEOUT_SEC", "10")
        monkeypatch.setenv("NEO4J_CONNECTION_ACQUISITION_TIMEOUT_SEC", "5")
        with pytest.raises(EnvironmentError, match="NEO4J_CONNECTION_ACQUISITION_TIMEOUT_SEC"):
            get_neo4j_timeout_config(profile="api")
        with pytest.raises(EnvironmentError):
            create_app()

        # Equal values are valid
        monkeypatch.setenv("NEO4J_CONNECTION_ACQUISITION_TIMEOUT_SEC", "10")
        cfg = get_neo4j_timeout_config(profile="api")
        assert cfg["connection_timeout_sec"] == 10.0
        assert cfg["connection_acquisition_timeout_sec"] == 10.0

    def test_validate_timeout_seconds_programmatic_bounds(self):
        assert validate_timeout_seconds(0.001, field_name="t") == 0.001
        assert validate_timeout_seconds(86400, field_name="t") == 86400.0
        for bad in (True, False, 0, -1, float("nan"), float("inf"), 0.0005, 86401, "10"):
            with pytest.raises(ValueError):
                validate_timeout_seconds(bad, field_name="t")

    def test_get_neo4j_driver_kwargs_revalidates_explicit_timeout_config(self):
        valid = get_neo4j_driver_kwargs(
            timeout_config={
                "connection_timeout_sec": 3.0,
                "connection_acquisition_timeout_sec": 6.0,
                "max_transaction_retry_time_sec": 9.0,
            }
        )
        assert valid == {
            "connection_timeout": 3.0,
            "connection_acquisition_timeout": 6.0,
            "max_transaction_retry_time": 9.0,
        }
        with pytest.raises(ValueError):
            get_neo4j_driver_kwargs(
                timeout_config={
                    "connection_timeout_sec": 10.0,
                    "connection_acquisition_timeout_sec": 5.0,
                    "max_transaction_retry_time_sec": 10.0,
                }
            )
        with pytest.raises(ValueError):
            get_neo4j_driver_kwargs(
                timeout_config={
                    "connection_timeout_sec": 0,
                    "connection_acquisition_timeout_sec": 5.0,
                    "max_transaction_retry_time_sec": 10.0,
                }
            )


# =============================================================================
# E. DRIVER KWARGS & MANAGED TRANSACTION TIMEOUT WIRING
# =============================================================================


class TestDriverAndTransactionTimeoutWiring:
    def test_api_lifespan_passes_validated_driver_kwargs_and_wires_repositories(self, monkeypatch):
        _clear_hardening_env(monkeypatch)
        monkeypatch.setenv("NEO4J_CONNECTION_TIMEOUT_SEC", "4")
        monkeypatch.setenv("NEO4J_CONNECTION_ACQUISITION_TIMEOUT_SEC", "9")
        monkeypatch.setenv("NEO4J_READ_QUERY_TIMEOUT_SEC", "11")
        monkeypatch.setenv("NEO4J_WRITE_TRANSACTION_TIMEOUT_SEC", "42")
        monkeypatch.setenv("NEO4J_MAX_TRANSACTION_RETRY_TIME_SEC", "7")

        mock_driver = MagicMock()
        with patch("src.api.dependencies.GraphDatabase.driver", return_value=mock_driver) as drv_fn:
            app = create_app()
            with TestClient(app) as client:
                assert client.get("/health").status_code == 200
                drv_fn.assert_called_once()
                _, kwargs = drv_fn.call_args
                assert kwargs["connection_timeout"] == 4.0
                assert kwargs["connection_acquisition_timeout"] == 9.0
                assert kwargs["max_transaction_retry_time"] == 7.0

                req = MagicMock()
                req.app = app
                read_repo = get_read_repository(req)
                corr_repo = get_correlation_repository(req)
                write_repo = get_write_repository(req)
                assert read_repo.read_timeout_sec == 11.0
                assert corr_repo.read_timeout_sec == 11.0
                assert corr_repo.write_timeout_sec == 42.0
                assert write_repo.write_timeout_sec == 42.0
            mock_driver.close.assert_called_once()

    def test_cli_driver_kwargs_profile_applied_in_main_and_services(self, monkeypatch):
        _clear_hardening_env(monkeypatch)
        expected_cli_kwargs = get_neo4j_driver_kwargs(profile="cli")
        assert expected_cli_kwargs == {
            "connection_timeout": 5.0,
            "connection_acquisition_timeout": 10.0,
            "max_transaction_retry_time": 30.0,
        }

        # Verify src.main passes CLI driver kwargs
        mock_driver = MagicMock()
        with (
            patch("src.main.GraphDatabase.driver", return_value=mock_driver) as drv_fn,
            patch("src.main.ensure_schema"),
            patch("src.main.Neo4jRepository"),
            patch("src.main.parse_traffic_file", return_value=([], MagicMock(total_raw_records=0, valid_records=0, skipped_records=0, duplicate_records=0))),
            patch("src.main.parse_alert_file", return_value=([], MagicMock(total_raw_records=0, valid_records=0, skipped_records=0))),
        ):
            from src.main import main as main_entry

            main_entry()
            _, kwargs = drv_fn.call_args
            assert kwargs["connection_timeout"] == 5.0
            assert kwargs["connection_acquisition_timeout"] == 10.0
            assert kwargs["max_transaction_retry_time"] == 30.0

        # Verify correlation_service passes CLI driver kwargs
        mock_driver2 = MagicMock()
        with (
            patch("src.services.correlation_service.GraphDatabase.driver", return_value=mock_driver2) as corr_drv,
            patch("src.services.correlation_service.verify_schema_read_only"),
            patch("src.services.correlation_service.Neo4jCorrelationRepository") as corr_repo_cls,
        ):
            corr_repo_cls.return_value.list_correlatable_alert_page.return_value = MagicMock(
                event_ids=(), has_more=False, next_cursor=None
            )
            from src.services.correlation_service import run_alert_flow_correlation

            run_alert_flow_correlation(dry_run=True)
            _, kwargs = corr_drv.call_args
            assert kwargs["connection_timeout"] == 5.0
            assert kwargs["connection_acquisition_timeout"] == 10.0
            assert kwargs["max_transaction_retry_time"] == 30.0

    def test_read_repository_applies_unit_of_work_timeout(self):
        captured_timeouts = []
        mock_session = MagicMock()

        def fake_execute_read(work_fn, *args, **kwargs):
            captured_timeouts.append(getattr(work_fn, "timeout", None))
            return ([], 0)

        mock_session.execute_read.side_effect = fake_execute_read
        mock_driver = MagicMock()
        mock_driver.session.return_value.__enter__.return_value = mock_session

        repo = Neo4jReadRepository(mock_driver, read_timeout_sec=12.5)
        repo.list_ips()
        repo.list_alert_events()
        repo.list_flow_observations()
        assert captured_timeouts == [12.5, 12.5, 12.5]

    def test_write_repository_applies_timeout_without_mutating_staticmethods_and_preserves_atomicity(
        self,
    ):
        captured_timeouts = []
        mock_session = MagicMock()

        def fake_execute_write(work_fn, *args, **kwargs):
            captured_timeouts.append(getattr(work_fn, "timeout", None))
            mock_tx = MagicMock()
            mock_res = MagicMock()
            mock_res.single.return_value = None
            mock_tx.run.return_value = mock_res
            return work_fn(mock_tx, *args, **kwargs)

        mock_session.execute_write.side_effect = fake_execute_write
        mock_driver = MagicMock()
        mock_driver.session.return_value.__enter__.return_value = mock_session

        repo = Neo4jRepository(mock_driver, batch_size=10, write_timeout_sec=44.5)
        t_rec = TrafficRecord("02:00:00:00:00:01", "02:00:00:00:00:02", "192.0.2.1", "192.0.2.2", "TCP")
        a_rec = AlertRecord("192.0.2.1", "192.0.2.2", sid=9000001, priority=1)
        src_scoped = scoped_ip_id("default", "192.0.2.1")
        dst_scoped = scoped_ip_id("default", "192.0.2.2")
        fk = compute_v2_flow_key(src_scoped, dst_scoped, "TCP", 12345, 443)
        z_obs = ZeekConnectionObservation(
            observation_id="1" * 64,
            flow_key=fk,
            zeek_uid="CTimeout01",
            sensor_id="zeek-01",
            routing_domain_id="default",
            src_scoped_id=src_scoped,
            dst_scoped_id=dst_scoped,
            src_ip="192.0.2.1",
            dst_ip="192.0.2.2",
            src_port=12345,
            dst_port=443,
            protocol="TCP",
            start_ts="1700000000.0",
        )
        s_obs = SuricataAlertObservation(
            event_id="2" * 64,
            alert_definition_id=alert_definition_id("suricata", "local", 1, 9000001),
            source_record_id="eve-01:line:1:abc",
            log_source_id="eve-01",
            sensor_id="suricata-01",
            ruleset_namespace="local",
            routing_domain_id="default",
            flow_key=fk,
            src_ip="192.0.2.1",
            dst_ip="192.0.2.2",
            src_scoped_id=src_scoped,
            dst_scoped_id=dst_scoped,
            src_port=12345,
            dst_port=443,
            protocol="TCP",
            sid=9000001,
            gid=1,
            rev=1,
            signature="SYNTHETIC Timeout Test Alert",
            timestamp_source="2026-11-23T10:00:00+0000",
        )

        repo.write_traffic_records([t_rec])
        repo.write_alert_records([a_rec])
        repo.write_zeek_observations([z_obs])
        repo.write_suricata_alert_events([s_obs])
        assert captured_timeouts == [44.5, 44.5, 44.5, 44.5]

        # Atomic workspace replacement must remain ONE execute_write transaction
        mock_session.execute_write.reset_mock()
        captured_timeouts.clear()
        persisted_t, persisted_a = repo.replace_workspace_data([t_rec], [a_rec])
        assert (persisted_t, persisted_a) == (1, 1)
        assert mock_session.execute_write.call_count == 1
        assert captured_timeouts == [44.5]

        # Staticmethods must never be mutated in-place
        assert not hasattr(Neo4jRepository._execute_traffic_batch, "timeout")
        assert not hasattr(Neo4jRepository._execute_alert_batch, "timeout")
        assert not hasattr(Neo4jRepository._execute_zeek_observation_batch, "timeout")
        assert not hasattr(Neo4jRepository._execute_suricata_alert_batch, "timeout")

    def test_correlation_repository_applies_read_and_write_timeouts(self):
        read_timeouts = []
        write_timeouts = []
        mock_session = MagicMock()

        def fake_read(work_fn, *args, **kwargs):
            read_timeouts.append(getattr(work_fn, "timeout", None))
            return ([], 0)

        def fake_write(work_fn, *args, **kwargs):
            write_timeouts.append(getattr(work_fn, "timeout", None))
            return MagicMock()

        mock_session.execute_read.side_effect = fake_read
        mock_session.execute_write.side_effect = fake_write
        mock_driver = MagicMock()
        mock_driver.session.return_value.__enter__.return_value = mock_session

        repo = Neo4jCorrelationRepository(
            mock_driver,
            read_timeout_sec=13.0,
            write_timeout_sec=55.0,
        )
        repo.list_alert_flow_correlations()
        repo.get_alert_correlations()
        repo.correlate_alert_batch(["a" * 64], dry_run=True)
        repo.correlate_alert_batch(["a" * 64], dry_run=False)

        assert read_timeouts == [13.0, 13.0, 13.0]
        assert write_timeouts == [55.0]

    def test_verify_schema_read_only_applies_read_timeout(self):
        timeouts = []
        mock_session = MagicMock()
        responses = iter([0, set(["ip_scoped_unique"]), {"idx_a": "ONLINE"}])

        def fake_read(work_fn, *args, **kwargs):
            timeouts.append(getattr(work_fn, "timeout", None))
            return next(responses)

        mock_session.execute_read.side_effect = fake_read
        mock_driver = MagicMock()
        mock_driver.session.return_value.__enter__.return_value = mock_session

        verify_schema_read_only(
            mock_driver,
            required_constraints=("ip_scoped_unique",),
            required_indexes=("idx_a",),
            read_timeout_sec=7.5,
        )
        assert timeouts == [7.5, 7.5, 7.5]


# =============================================================================
# F. SANITIZED NEO4J 5.X ERROR MAPPING
# =============================================================================


class TestSanitizedNeo4jErrorMapping:
    def _client_with_read_error(self, exc: Exception) -> TestClient:
        app = create_app()
        mock_repo = MagicMock(spec=Neo4jReadRepository)
        mock_repo.list_ips.side_effect = exc
        app.dependency_overrides[get_read_repository] = lambda: mock_repo
        return TestClient(app, raise_server_exceptions=False)

    @pytest.mark.parametrize("timeout_code", sorted(NEO4J_TRANSACTION_TIMEOUT_CODES))
    def test_transaction_timeout_client_error_maps_to_504(self, monkeypatch, timeout_code):
        _clear_hardening_env(monkeypatch)
        exc = _make_neo4j_error(
            ClientError,
            timeout_code,
            "The transaction has been terminated. Secret bolt://internal:7687 MATCH (n)",
        )
        resp = self._client_with_read_error(exc).get("/api/v1/network/ips")
        assert resp.status_code == 504
        assert resp.json() == {"detail": "Database query timed out"}
        assert "bolt://" not in resp.text
        assert "MATCH" not in resp.text

    def test_pool_acquisition_timeout_client_error_maps_to_503_not_504(self, monkeypatch):
        _clear_hardening_env(monkeypatch)
        exc = ClientError("Failed to obtain a connection from the pool within 10s (timeout)")
        assert exc.code is None
        resp = self._client_with_read_error(exc).get("/api/v1/network/ips")
        assert resp.status_code == 503
        assert resp.json() == {"detail": "Database service temporarily busy or unavailable"}

    def test_lock_client_stopped_client_error_maps_to_503(self, monkeypatch):
        _clear_hardening_env(monkeypatch)
        exc = _make_neo4j_error(
            ClientError,
            "Neo.ClientError.Transaction.LockClientStopped",
            "The transaction has been terminated, so no more locks can be acquired.",
        )
        resp = self._client_with_read_error(exc).get("/api/v1/network/ips")
        assert resp.status_code == 503
        assert resp.json() == {"detail": "Database service temporarily busy or unavailable"}

    def test_unrelated_message_mentioning_pool_not_misclassified_as_503(self, monkeypatch):
        _clear_hardening_env(monkeypatch)
        # Bare ClientError with unrelated prefix/text must map to sanitized 500
        exc_bare = ClientError("custom error mentioning failed to obtain a connection from the pool")
        resp_bare = self._client_with_read_error(exc_bare).get("/api/v1/network/ips")
        assert resp_bare.status_code == 500
        assert resp_bare.json() == {"detail": "Internal server error"}

        # Server-coded ClientError containing similar message must map to sanitized 500
        exc_coded = _make_neo4j_error(
            ClientError,
            "Neo.ClientError.Statement.SyntaxError",
            "failed to obtain a connection from the pool within 10.0s (timeout)",
        )
        resp_coded = self._client_with_read_error(exc_coded).get("/api/v1/network/ips")
        assert resp_coded.status_code == 500
        assert resp_coded.json() == {"detail": "Internal server error"}

    def test_database_error_maps_to_sanitized_500_without_leaking_cypher_in_logs(
        self, monkeypatch, caplog
    ):
        _clear_hardening_env(monkeypatch)
        exc = _make_neo4j_error(
            DatabaseError,
            "Neo.DatabaseError.Statement.ExecutionFailed",
            "Sensitive Cypher MATCH (secret_node) bolt://user:DBPASS@internal:7687",
        )
        with caplog.at_level(logging.ERROR):
            resp = self._client_with_read_error(exc).get("/api/v1/network/ips")
        assert resp.status_code == 500
        assert resp.json() == {"detail": "Internal server error"}
        assert "DBPASS" not in resp.text
        assert "secret_node" not in resp.text
        assert "DBPASS" not in caplog.text
        assert "secret_node" not in caplog.text
        assert "Neo.DatabaseError.Statement.ExecutionFailed" in caplog.text

    def test_startup_and_uri_logging_redact_credentials(self, monkeypatch, caplog):
        _clear_hardening_env(monkeypatch)
        assert sanitize_uri_for_logging("bolt://neo4j:TOPSECRET@db.local:7687") == "bolt://***@db.local:7687"
        assert sanitize_uri_for_logging("bolt://db.local:7687") == "bolt://db.local:7687"

        monkeypatch.setenv("NEO4J_URI", "bolt://neo4j:TOPSECRET@db.local:7687")
        monkeypatch.setenv("NEO4J_USERNAME", "neo4j")
        monkeypatch.setenv("NEO4J_PASSWORD", "TOPSECRET")

        with (
            patch(
                "src.api.dependencies.GraphDatabase.driver",
                side_effect=ValueError("bad uri bolt://neo4j:TOPSECRET@db.local:7687"),
            ),
            caplog.at_level(logging.INFO),
        ):
            app = create_app()
            with TestClient(app) as client:
                assert client.get("/health").status_code == 200
        assert "TOPSECRET" not in caplog.text
        assert "bolt://***@db.local:7687" in caplog.text

    def test_unrelated_client_error_maps_to_sanitized_500_never_504(self, monkeypatch):
        _clear_hardening_env(monkeypatch)
        exc = _make_neo4j_error(
            ClientError,
            "Neo.ClientError.Statement.SyntaxError",
            "Invalid input 'MATCH (secret)': expected something else",
        )
        resp = self._client_with_read_error(exc).get("/api/v1/network/ips")
        assert resp.status_code == 500
        assert resp.json() == {"detail": "Internal server error"}
        assert "secret" not in resp.text

    @pytest.mark.parametrize(
        "exc",
        [
            _make_neo4j_error(
                TransientError,
                "Neo.TransientError.Transaction.LockAcquisitionTimeout",
                "Unable to acquire lock",
            ),
            _make_neo4j_error(
                TransientError,
                "Neo.TransientError.General.DatabaseUnavailable",
                "Database unavailable",
            ),
            SessionExpired("Session expired during read"),
        ],
    )
    def test_transient_and_session_expired_map_to_503(self, monkeypatch, exc):
        _clear_hardening_env(monkeypatch)
        resp = self._client_with_read_error(exc).get("/api/v1/network/ips")
        assert resp.status_code == 503
        assert resp.json() == {"detail": "Database service temporarily busy or unavailable"}

    def test_auth_error_still_maps_to_auth_failure_503(self, monkeypatch):
        _clear_hardening_env(monkeypatch)
        exc = _make_neo4j_error(
            AuthError,
            "Neo.ClientError.Security.Unauthorized",
            "The client is unauthorized due to authentication failure.",
        )
        resp = self._client_with_read_error(exc).get("/api/v1/network/ips")
        assert resp.status_code == 503
        assert resp.json() == {"detail": "Database authentication failure"}

    def test_incomplete_commit_maps_to_503_and_logs_uncertainty_on_import(
        self, monkeypatch, caplog
    ):
        _clear_hardening_env(monkeypatch)
        monkeypatch.setenv("DATA_IMPORT_ENABLED", "true")

        app = create_app()
        mock_repo = MagicMock(spec=Neo4jRepository)
        mock_repo.replace_workspace_data.side_effect = IncompleteCommit(
            "Connection lost during commit"
        )
        app.dependency_overrides[get_write_repository] = lambda: mock_repo
        client = TestClient(app, raise_server_exceptions=False)

        payload = json.dumps(
            [
                {
                    "src_ip": "192.0.2.10",
                    "dst_ip": "198.51.100.20",
                    "sid": 9000011,
                    "gid": 1,
                    "rev": 1,
                    "message": "SYNTHETIC IncompleteCommit Test",
                    "priority": 1,
                    "protocol": "TCP",
                }
            ]
        ).encode("utf-8")

        with caplog.at_level(logging.ERROR):
            resp = client.post(
                "/api/v1/import",
                files={"alerts_file": ("alerts.json", io.BytesIO(payload), "application/json")},
            )
        assert resp.status_code == 503
        assert resp.json() == {"detail": "Database service unavailable"}
        assert "uncertain" in caplog.text.lower()

    def test_import_transaction_timeout_propagates_to_504_handler(self, monkeypatch):
        _clear_hardening_env(monkeypatch)
        monkeypatch.setenv("DATA_IMPORT_ENABLED", "true")

        app = create_app()
        mock_repo = MagicMock(spec=Neo4jRepository)
        mock_repo.replace_workspace_data.side_effect = _make_neo4j_error(
            ClientError,
            "Neo.ClientError.Transaction.TransactionTimedOutClientConfiguration",
            "Transaction timed out",
        )
        app.dependency_overrides[get_write_repository] = lambda: mock_repo
        client = TestClient(app, raise_server_exceptions=False)

        payload = json.dumps(
            [
                {
                    "src_ip": "192.0.2.10",
                    "dst_ip": "198.51.100.20",
                    "sid": 9000012,
                    "gid": 1,
                    "rev": 1,
                    "message": "SYNTHETIC Import Timeout Test",
                    "priority": 1,
                    "protocol": "TCP",
                }
            ]
        ).encode("utf-8")

        resp = client.post(
            "/api/v1/import",
            files={"alerts_file": ("alerts.json", io.BytesIO(payload), "application/json")},
        )
        assert resp.status_code == 504
        assert resp.json() == {"detail": "Database query timed out"}


# =============================================================================
# G. STARLETTE DEPRECATION CLEANUP
# =============================================================================


def test_import_endpoints_emit_zero_deprecation_warnings_and_preserve_413_422(monkeypatch):
    _clear_hardening_env(monkeypatch)
    monkeypatch.setenv("DATA_IMPORT_ENABLED", "true")
    monkeypatch.setenv("DATA_IMPORT_MAX_FILE_SIZE_MB", "1")

    app = create_app()
    mock_repo = MagicMock(spec=Neo4jRepository)
    app.dependency_overrides[get_write_repository] = lambda: mock_repo
    client = TestClient(app)

    oversized = b"x" * (1024 * 1024 + 64)

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always", DeprecationWarning)
        r_val_422 = client.post("/api/v1/import/validate")
        r_imp_422 = client.post("/api/v1/import")
        r_val_413 = client.post(
            "/api/v1/import/validate",
            files={"alerts_file": ("big.json", io.BytesIO(oversized), "application/json")},
        )
        r_imp_413 = client.post(
            "/api/v1/import",
            files={"alerts_file": ("big.json", io.BytesIO(oversized), "application/json")},
        )

    assert r_val_422.status_code == 422
    assert r_imp_422.status_code == 422
    assert r_val_413.status_code == 413
    assert r_imp_413.status_code == 413
    starlette_status_warnings = [
        w for w in caught if "HTTP_422_UNPROCESSABLE_ENTITY" in str(w.message) or "HTTP_413_REQUEST_ENTITY_TOO_LARGE" in str(w.message)
    ]
    assert starlette_status_warnings == []
