"""
FastAPI Application Factory for Network Traffic & Security Alert Graph Analytics.

Configures lifecycle management, strictly validated CORS policy, read-only query
routers, explicitly gated data import routers, and sanitized Neo4j/application
exception handlers.
"""

import logging
import re
from fastapi import FastAPI, Request, status
from fastapi.responses import JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from neo4j.exceptions import (
    AuthError,
    ClientError,
    DatabaseError,
    IncompleteCommit,
    ServiceUnavailable,
    SessionExpired,
    TransientError,
)

from src.config import (
    APP_NAME,
    get_cors_allow_credentials,
    get_cors_origins,
    get_import_trusted_origins,
    get_neo4j_timeout_config,
    validate_cors_origins_list,
)
from src.api.dependencies import lifespan
from src.api.routes import alerts, correlations, graph, health, import_data, network, observations
from src.graph.read_repository import AmbiguousEndpointError

logger = logging.getLogger(__name__)

# Narrow, verified Neo4j 5.x status codes representing transaction timeout termination.
NEO4J_TRANSACTION_TIMEOUT_CODES = frozenset(
    {
        "Neo.ClientError.Transaction.TransactionTimedOut",
        "Neo.ClientError.Transaction.TransactionTimedOutClientConfiguration",
    }
)

# Neo4j 5.x driver rewrites Neo.TransientError.Transaction.LockClientStopped to ClientError
# (for example, when a lock-waiting transaction is terminated by tx_timeout or shutdown).
NEO4J_LOCK_CLIENT_STOPPED_CODES = frozenset(
    {
        "Neo.ClientError.Transaction.LockClientStopped",
    }
)


_POOL_ACQUISITION_TIMEOUT_RE = re.compile(
    r"^failed to obtain a connection from the pool within "
    r"[0-9]+(?:\.[0-9]+)?(?:e[+-]?[0-9]+)?s \(timeout\)$",
    re.IGNORECASE,
)


def _is_pool_acquisition_timeout(exc: ClientError) -> bool:
    """Detect Neo4j 5.x driver connection-pool acquisition timeout (raised as bare ClientError)."""
    if type(exc) is not ClientError or exc.code is not None or exc.classification is not None:
        return False
    if len(exc.args) != 1 or not isinstance(exc.args[0], str):
        return False
    return bool(_POOL_ACQUISITION_TIMEOUT_RE.fullmatch(exc.args[0].strip()))


def create_app() -> FastAPI:
    """Create and configure the FastAPI application instance."""
    # Fail closed on invalid CORS, trusted import origins, credential, or Neo4j timeout config at startup.
    raw_cors_origins = get_cors_origins()
    cors_origins = validate_cors_origins_list(raw_cors_origins, entry_label_prefix="CORS_ORIGINS")
    raw_import_trusted_origins = get_import_trusted_origins()
    import_trusted_origins = validate_cors_origins_list(
        raw_import_trusted_origins,
        entry_label_prefix="DATA_IMPORT_TRUSTED_ORIGINS",
    )
    allow_credentials = get_cors_allow_credentials()

    if not isinstance(allow_credentials, bool):
        raise EnvironmentError("Invalid CORS_ALLOW_CREDENTIALS: expected boolean value.")

    if allow_credentials and not cors_origins:
        raise EnvironmentError(
            "CORS_ALLOW_CREDENTIALS=true requires at least one explicit origin in CORS_ORIGINS."
        )

    # Defense-in-depth invariant: wildcard origins are never permitted.
    if any(origin == "*" or "*" in origin for origin in (*cors_origins, *import_trusted_origins)):
        raise EnvironmentError("Wildcard CORS origins are strictly prohibited.")

    neo4j_timeout_config = get_neo4j_timeout_config(profile="api")

    app = FastAPI(
        title=APP_NAME,
        description=(
            "Read-oriented REST API for querying network topology, security alert facts, "
            "V2 Zeek-Suricata triage/correlations, and bounded graph investigations stored in Neo4j."
        ),
        version="1.0.0",
        lifespan=lifespan,
    )
    app.state.neo4j_timeout_config = neo4j_timeout_config
    app.state.cors_origins = tuple(cors_origins)
    app.state.import_trusted_origins = tuple(import_trusted_origins)

    # Configure CORS strictly from validated explicit allowlist (disabled when empty).
    if cors_origins:
        logger.info(
            "Configuring CORS middleware for %d explicit origin(s) (allow_credentials=%s).",
            len(cors_origins),
            allow_credentials,
        )
        app.add_middleware(
            CORSMiddleware,
            allow_origins=cors_origins,
            allow_credentials=allow_credentials,
            allow_methods=["GET", "POST", "OPTIONS"],
            allow_headers=["*"],
        )
    else:
        logger.info("CORS_ORIGINS not configured; CORS middleware disabled.")

    # --- Global Exception Handlers (Sanitized public error responses) ---

    @app.exception_handler(AmbiguousEndpointError)
    async def ambiguous_endpoint_handler(request: Request, exc: AmbiguousEndpointError):
        return JSONResponse(
            status_code=status.HTTP_409_CONFLICT,
            content={
                "detail": {
                    "code": "AMBIGUOUS_ENDPOINT",
                    "message": str(exc),
                    "address": exc.address,
                    "matching_domains": sorted(exc.matching_domains),
                }
            },
        )

    @app.exception_handler(ConnectionError)
    async def connection_error_handler(request: Request, exc: ConnectionError):
        logger.error("Database connection error on %s (%s)", request.url.path, type(exc).__name__)
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content={"detail": "Database service unavailable"},
        )

    @app.exception_handler(ServiceUnavailable)
    async def neo4j_unavailable_handler(request: Request, exc: ServiceUnavailable):
        if isinstance(exc, IncompleteCommit):
            logger.error(
                "Neo4j IncompleteCommit on %s: commit outcome is uncertain after connection loss.",
                request.url.path,
            )
        else:
            logger.error("Neo4j ServiceUnavailable on %s (%s)", request.url.path, type(exc).__name__)
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content={"detail": "Database service unavailable"},
        )

    @app.exception_handler(AuthError)
    async def neo4j_auth_error_handler(request: Request, exc: AuthError):
        logger.error("Neo4j authentication error on %s (%s)", request.url.path, exc.code)
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content={"detail": "Database authentication failure"},
        )

    @app.exception_handler(TransientError)
    async def neo4j_transient_error_handler(request: Request, exc: TransientError):
        logger.error(
            "Neo4j TransientError on %s (code=%s)",
            request.url.path,
            exc.code,
        )
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content={"detail": "Database service temporarily busy or unavailable"},
        )

    @app.exception_handler(SessionExpired)
    async def neo4j_session_expired_handler(request: Request, exc: SessionExpired):
        logger.error("Neo4j SessionExpired on %s (%s)", request.url.path, type(exc).__name__)
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content={"detail": "Database service temporarily busy or unavailable"},
        )

    @app.exception_handler(ClientError)
    async def neo4j_client_error_handler(request: Request, exc: ClientError):
        if exc.code in NEO4J_TRANSACTION_TIMEOUT_CODES:
            logger.warning(
                "Neo4j transaction timed out on %s (code=%s)",
                request.url.path,
                exc.code,
            )
            return JSONResponse(
                status_code=status.HTTP_504_GATEWAY_TIMEOUT,
                content={"detail": "Database query timed out"},
            )
        if exc.code in NEO4J_LOCK_CLIENT_STOPPED_CODES:
            logger.warning(
                "Neo4j transaction lock client stopped on %s (code=%s)",
                request.url.path,
                exc.code,
            )
            return JSONResponse(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                content={"detail": "Database service temporarily busy or unavailable"},
            )
        if _is_pool_acquisition_timeout(exc):
            logger.warning(
                "Neo4j connection pool acquisition timed out on %s",
                request.url.path,
            )
            return JSONResponse(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                content={"detail": "Database service temporarily busy or unavailable"},
            )
        logger.error(
            "Neo4j ClientError on %s (code=%s)",
            request.url.path,
            exc.code,
        )
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"detail": "Internal server error"},
        )

    @app.exception_handler(DatabaseError)
    async def neo4j_database_error_handler(request: Request, exc: DatabaseError):
        logger.error(
            "Neo4j DatabaseError on %s (code=%s)",
            request.url.path,
            exc.code,
        )
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"detail": "Internal server error"},
        )

    @app.exception_handler(Exception)
    async def generic_exception_handler(request: Request, exc: Exception):
        logger.exception("Unhandled exception on %s", request.url.path)
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"detail": "Internal server error"},
        )

    # --- Register Routers ---
    app.include_router(health.router)
    app.include_router(network.router)
    app.include_router(alerts.router)
    app.include_router(observations.router)
    app.include_router(correlations.router)
    app.include_router(graph.router)
    app.include_router(import_data.router)

    return app


app = create_app()
