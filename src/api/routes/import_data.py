"""
Data import API routes for browser-driven workspace replacement.

Provides:
- GET /api/v1/import/status: Feature enablement status and file size limits
- POST /api/v1/import/validate: Stateless dataset validation without database modification
- POST /api/v1/import: Atomic workspace replacement with uploaded datasets
"""

import logging
import re
from typing import Optional, Tuple
from fastapi import APIRouter, Request, UploadFile, File, Depends, HTTPException, status
from neo4j.exceptions import AuthError, IncompleteCommit, ServiceUnavailable

from src.config import (
    get_data_import_config,
    normalize_and_validate_cors_origin,
)
from src.api.dependencies import get_write_repository
from src.graph.repository import Neo4jRepository
from src.services.import_service import (
    ImportService,
    FileTooLargeError,
    ImportConflictError,
    ImportValidationError,
)
from src.api.models import (
    ImportStatusResponse,
    ImportValidationResponse,
    ImportResultResponse,
)

logger = logging.getLogger(__name__)

# Cross-version compatible HTTP status codes avoiding Starlette's deprecated
# HTTP_413_REQUEST_ENTITY_TOO_LARGE and HTTP_422_UNPROCESSABLE_ENTITY aliases
# while remaining compatible with older Starlette/FastAPI versions where the
# renamed constants do not yet exist.
_HTTP_413_CONTENT_TOO_LARGE = 413
_HTTP_422_UNPROCESSABLE_CONTENT = 422

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_WILDCARD_BIND_HOSTS = frozenset({"0.0.0.0", "::", ""})
_VITE_DEV_PROXY_ORIGINS = frozenset(
    {
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://[::1]:5173",
    }
)
_VALID_SEC_FETCH_SITE_FOR_POST = frozenset({"same-origin", "same-site", "cross-site"})
_REFERER_SCHEME_RE = re.compile(r"^(https?)://(.+)$", re.IGNORECASE)

router = APIRouter(prefix="/api/v1/import", tags=["Data Import"])


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 0x20 or 0x7F <= ord(ch) <= 0x9F for ch in value)


def _extract_origin_from_referer(raw_referer: str) -> str:
    """Strictly extract and normalize the origin portion of an HTTP Referer header."""
    if _has_control_chars(raw_referer):
        raise EnvironmentError("Invalid Referer header.")
    cleaned = raw_referer.strip(" \t")
    if not cleaned or not cleaned.isascii() or "\\" in cleaned:
        raise EnvironmentError("Invalid Referer header.")
    match = _REFERER_SCHEME_RE.fullmatch(cleaned)
    if not match:
        raise EnvironmentError("Invalid Referer header.")
    scheme = match.group(1)
    rest = match.group(2)
    cut = len(rest)
    for sep in ("/", "?", "#"):
        idx = rest.find(sep)
        if idx != -1 and idx < cut:
            cut = idx
    authority = rest[:cut]
    return normalize_and_validate_cors_origin(
        f"{scheme}://{authority}",
        entry_label="Referer origin",
    )


def _resolve_verified_server_origins(request: Request) -> Tuple[frozenset, bool]:
    """Derive the verified backend origin from ASGI server binding without trusting arbitrary Host/X-Forwarded-*."""
    scheme = str(request.scope.get("scheme") or "").lower()
    if scheme not in ("http", "https"):
        return frozenset(), False

    server = request.scope.get("server")
    if not server or len(server) < 2 or not server[0]:
        return frozenset(), False

    srv_host = str(server[0]).strip().lower()
    srv_port = server[1]
    port_suffix = f":{int(srv_port)}" if srv_port is not None else ""

    if srv_host in _LOOPBACK_HOSTS or srv_host in _WILDCARD_BIND_HOSTS:
        raw_candidates = (
            f"{scheme}://127.0.0.1{port_suffix}",
            f"{scheme}://localhost{port_suffix}",
            f"{scheme}://[::1]{port_suffix}",
        )
        is_loopback_http = scheme == "http"
    else:
        formatted_host = f"[{srv_host}]" if ":" in srv_host and not srv_host.startswith("[") else srv_host
        raw_candidates = (f"{scheme}://{formatted_host}{port_suffix}",)
        is_loopback_http = False

    allowed_by_server = set()
    for candidate in raw_candidates:
        try:
            allowed_by_server.add(
                normalize_and_validate_cors_origin(candidate, entry_label="Server origin")
            )
        except EnvironmentError:
            continue

    host_headers = request.headers.getlist("host")
    if len(host_headers) != 1:
        return frozenset(), False

    try:
        host_origin = normalize_and_validate_cors_origin(
            f"{scheme}://{host_headers[0]}",
            entry_label="Host header",
        )
    except EnvironmentError:
        return frozenset(), False

    if host_origin not in allowed_by_server:
        return frozenset(), False

    return frozenset({host_origin}), is_loopback_http


def require_import_enabled_and_trusted_origin(request: Request) -> None:
    """Enforce DATA_IMPORT_ENABLED and narrow server-side browser-origin validation for import POSTs.

    Mitigates cross-origin browser simple-request (multipart/form-data) execution without requiring
    frontend changes or full authentication/session machinery:
    - Enforces DATA_IMPORT_ENABLED=true before inspecting payloads or acquiring locks/repositories.
    - Rejects Origin: null, malformed origins, duplicate origin/host/fetch headers, disallowed
      cross-origin browser requests, spoofed Host / X-Forwarded-* headers, and contradictory
      Origin / Referer / Sec-Fetch-Site metadata with HTTP 403.
    - Allows verified direct same-origin requests, explicitly configured CORS_ORIGINS, explicitly
      configured DATA_IMPORT_TRUSTED_ORIGINS (for same-origin reverse-proxy deployments without
      enabling CORS), and default loopback Vite dev-proxy requests carrying Sec-Fetch-Site: same-origin.
    - Preserves non-browser CLI/API clients that omit browser Origin / Fetch Metadata / Referer
      headers (not authentication; trusted-environment boundary remains documented).
    """
    cfg = get_data_import_config()
    if not cfg["enabled"]:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Data import is disabled by server configuration.",
        )

    origin_headers = request.headers.getlist("origin")
    sfs_headers = request.headers.getlist("sec-fetch-site")
    referer_headers = request.headers.getlist("referer")
    host_headers = request.headers.getlist("host")

    if (
        len(origin_headers) > 1
        or len(sfs_headers) > 1
        or len(referer_headers) > 1
        or len(host_headers) > 1
    ):
        logger.warning(
            "Rejected %s request due to duplicate origin/host/fetch headers.",
            request.url.path,
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Import request rejected by server origin policy.",
        )

    sfs: Optional[str] = None
    if len(sfs_headers) == 1:
        raw_sfs = sfs_headers[0]
        if _has_control_chars(raw_sfs):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Import request rejected by browser Fetch Metadata policy.",
            )
        sfs = raw_sfs.strip(" \t").lower()
        if sfs not in _VALID_SEC_FETCH_SITE_FOR_POST:
            logger.warning(
                "Rejected %s request due to disallowed Sec-Fetch-Site metadata.",
                request.url.path,
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Import request rejected by browser Fetch Metadata policy.",
            )

    referer_origin: Optional[str] = None
    if len(referer_headers) == 1:
        try:
            referer_origin = _extract_origin_from_referer(referer_headers[0])
        except EnvironmentError:
            logger.warning(
                "Rejected %s request due to malformed Referer header.",
                request.url.path,
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Import request rejected by server origin policy.",
            )

    explicit_cors_origins = frozenset(getattr(request.app.state, "cors_origins", ()))
    explicit_trusted_origins = frozenset(getattr(request.app.state, "import_trusted_origins", ()))
    verified_server_origins, is_loopback_http = _resolve_verified_server_origins(request)

    def _is_origin_authorized(norm_origin: str, fetch_site: Optional[str]) -> bool:
        if norm_origin in verified_server_origins:
            return fetch_site in (None, "same-origin")
        if norm_origin in explicit_cors_origins:
            return True
        if norm_origin in explicit_trusted_origins:
            return fetch_site in (None, "same-origin")
        if (
            not explicit_cors_origins
            and not explicit_trusted_origins
            and is_loopback_http
            and bool(verified_server_origins)
            and fetch_site == "same-origin"
            and norm_origin in _VITE_DEV_PROXY_ORIGINS
        ):
            return True
        return False

    if len(origin_headers) == 1:
        try:
            norm_origin = normalize_and_validate_cors_origin(
                origin_headers[0],
                entry_label="Origin header",
            )
        except EnvironmentError:
            logger.warning(
                "Rejected %s request due to invalid or null Origin header.",
                request.url.path,
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Import request rejected due to invalid or disallowed Origin header.",
            )

        if referer_origin is not None and referer_origin != norm_origin:
            logger.warning(
                "Rejected %s request due to contradictory Origin and Referer metadata.",
                request.url.path,
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Import request rejected due to contradictory origin metadata.",
            )

        if not _is_origin_authorized(norm_origin, sfs):
            logger.warning(
                "Rejected %s request from untrusted browser origin.",
                request.url.path,
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Cross-origin import request rejected by server origin policy.",
            )
        return

    # Missing Origin header: enforce Fetch Metadata / Referer consistency for browser contexts,
    # while preserving non-browser CLI/API clients that omit all browser origin metadata.
    if sfs is not None:
        if sfs != "same-origin":
            logger.warning(
                "Rejected %s request missing Origin with non-same-origin Sec-Fetch-Site.",
                request.url.path,
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Cross-origin import request rejected by browser Fetch Metadata policy.",
            )
        if referer_origin is not None:
            if not _is_origin_authorized(referer_origin, sfs):
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Cross-origin import request rejected by server origin policy.",
                )
            return
        if not verified_server_origins:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Import request rejected by server origin policy.",
            )
        return

    if "sec-fetch-mode" in request.headers or "sec-fetch-dest" in request.headers:
        logger.warning(
            "Rejected %s request carrying Fetch Metadata without Origin or Sec-Fetch-Site.",
            request.url.path,
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Import request rejected by browser Fetch Metadata policy.",
        )

    if referer_origin is not None:
        if not _is_origin_authorized(referer_origin, None):
            logger.warning(
                "Rejected %s request missing Origin with untrusted Referer origin.",
                request.url.path,
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Cross-origin import request rejected by server origin policy.",
            )
        return


@router.get(
    "/status",
    response_model=ImportStatusResponse,
    summary="Get data import configuration and enablement status",
)
def get_import_status() -> ImportStatusResponse:
    """Return whether browser data import is enabled and configured file size limits.

    Always accessible regardless of DATA_IMPORT_ENABLED setting.
    """
    cfg = get_data_import_config()
    return ImportStatusResponse(
        enabled=cfg["enabled"],
        max_file_size_bytes=cfg["max_file_size_bytes"],
        max_file_size_mb=cfg["max_file_size_mb"],
    )


@router.post(
    "/validate",
    response_model=ImportValidationResponse,
    summary="Statelessly validate uploaded datasets without modifying Neo4j",
    dependencies=[Depends(require_import_enabled_and_trusted_origin)],
)
def validate_import_data(
    traffic_file: Optional[UploadFile] = File(None, description="Network traffic TSV export"),
    alerts_file: Optional[UploadFile] = File(None, description="IDS/Snort JSON alerts export"),
) -> ImportValidationResponse:
    """Validate uploaded traffic and/or alert files statelessly.

    Enforces DATA_IMPORT_ENABLED=true, browser origin validation, and per-file size limits.
    Never modifies the Neo4j database.
    """
    cfg = get_data_import_config()
    if not cfg["enabled"]:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Data import is disabled by server configuration.",
        )

    if traffic_file is None and alerts_file is None:
        raise HTTPException(
            status_code=_HTTP_422_UNPROCESSABLE_CONTENT,
            detail="At least one file ('traffic_file' or 'alerts_file') must be provided.",
        )

    try:
        validation_res, _, _ = ImportService.validate_files(
            traffic_file=traffic_file,
            alerts_file=alerts_file,
            max_bytes=cfg["max_file_size_bytes"],
            max_mb=cfg["max_file_size_mb"],
        )
        return validation_res
    except FileTooLargeError as exc:
        raise HTTPException(
            status_code=_HTTP_413_CONTENT_TOO_LARGE,
            detail=str(exc),
        )


@router.post(
    "",
    response_model=ImportResultResponse,
    summary="Atomically replace active analysis workspace with uploaded datasets",
    dependencies=[Depends(require_import_enabled_and_trusted_origin)],
)
def import_workspace_data(
    traffic_file: Optional[UploadFile] = File(None, description="Network traffic TSV export"),
    alerts_file: Optional[UploadFile] = File(None, description="IDS/Snort JSON alerts export"),
    repository: Neo4jRepository = Depends(get_write_repository),
) -> ImportResultResponse:
    """Independently validate and atomically replace active workspace data in Neo4j.

    Enforces:
    - DATA_IMPORT_ENABLED=true
    - Server-side browser origin / Fetch Metadata validation
    - Size limits per file
    - Independent validation check (refuses mutation if invalid)
    - Single-process concurrency lock (409 Conflict if busy)
    - Atomic Neo4j transaction rollback if persistence fails
    """
    cfg = get_data_import_config()
    if not cfg["enabled"]:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Data import is disabled by server configuration.",
        )

    if traffic_file is None and alerts_file is None:
        raise HTTPException(
            status_code=_HTTP_422_UNPROCESSABLE_CONTENT,
            detail="At least one file ('traffic_file' or 'alerts_file') must be provided.",
        )

    try:
        return ImportService.execute_import(
            traffic_file=traffic_file,
            alerts_file=alerts_file,
            max_bytes=cfg["max_file_size_bytes"],
            max_mb=cfg["max_file_size_mb"],
            repository=repository,
        )
    except ImportConflictError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        )
    except FileTooLargeError as exc:
        raise HTTPException(
            status_code=_HTTP_413_CONTENT_TOO_LARGE,
            detail=str(exc),
        )
    except ImportValidationError as exc:
        raise HTTPException(
            status_code=_HTTP_422_UNPROCESSABLE_CONTENT,
            detail=str(exc),
        )
    except IncompleteCommit:
        logger.error(
            "Database connection dropped during workspace replacement commit; "
            "transaction commit outcome is uncertain and must be verified before retrying."
        )
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database service unavailable",
        )
    except (ConnectionError, ServiceUnavailable):
        logger.error("Database connection unavailable during workspace replacement.")
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database service unavailable",
        )
    except AuthError:
        logger.error("Database authentication failure during workspace replacement.")
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database authentication failure",
        )
