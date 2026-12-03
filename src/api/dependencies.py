"""
FastAPI dependencies, application lifecycle management, and shared input validators.
"""

import ipaddress
import logging
from contextlib import asynccontextmanager
from typing import Optional
from fastapi import FastAPI, HTTPException, Request
from neo4j import GraphDatabase

from src.config import (
    get_neo4j_driver_kwargs,
    get_neo4j_timeout_config,
    get_optional_neo4j_config,
    sanitize_uri_for_logging,
)
from src.graph.correlation_repository import Neo4jCorrelationRepository
from src.graph.read_repository import Neo4jReadRepository
from src.graph.repository import Neo4jRepository

logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Manage shared Neo4j driver lifecycle on application startup and shutdown.

    Degrades gracefully if Neo4j is unconfigured or unreachable at startup:
    /health remains 200 OK, while /ready and data endpoints return 503.
    Invalid Neo4j timeout configuration fails closed at startup.
    """
    timeout_cfg = getattr(app.state, "neo4j_timeout_config", None)
    if timeout_cfg is None:
        timeout_cfg = get_neo4j_timeout_config(profile="api")
        app.state.neo4j_timeout_config = timeout_cfg

    driver = None
    cfg = get_optional_neo4j_config()
    if cfg is not None:
        try:
            logger.info(
                "Initializing shared Neo4j driver for %s ...",
                sanitize_uri_for_logging(cfg["uri"]),
            )
            driver_kwargs = get_neo4j_driver_kwargs(
                profile="api",
                timeout_config=timeout_cfg,
            )
            driver = GraphDatabase.driver(
                cfg["uri"],
                auth=(cfg["username"], cfg["password"]),
                **driver_kwargs,
            )
            # We do not hard-crash startup if Neo4j is transiently down; /ready checks live connectivity
        except Exception as exc:
            logger.warning(
                "Failed to initialize Neo4j driver at startup (%s).",
                type(exc).__name__,
            )
            driver = None
    else:
        logger.warning("Neo4j environment variables not configured; API starting in degraded mode.")

    app.state.neo4j_driver = driver
    try:
        yield
    finally:
        if driver is not None:
            logger.info("Closing shared Neo4j driver...")
            driver.close()


def _resolve_api_timeout_config(request: Request) -> dict:
    """Return validated API timeout configuration from app state (or resolve lazily)."""
    cfg = getattr(request.app.state, "neo4j_timeout_config", None)
    if cfg is None:
        cfg = get_neo4j_timeout_config(profile="api")
        request.app.state.neo4j_timeout_config = cfg
    return cfg


def get_read_repository(request: Request) -> Neo4jReadRepository:
    """FastAPI dependency returning a Neo4jReadRepository bound to the shared driver."""
    driver = getattr(request.app.state, "neo4j_driver", None)
    timeout_cfg = _resolve_api_timeout_config(request)
    return Neo4jReadRepository(
        driver,
        read_timeout_sec=timeout_cfg["read_query_timeout_sec"],
    )


def get_correlation_repository(request: Request) -> Neo4jCorrelationRepository:
    """FastAPI dependency returning a Neo4jCorrelationRepository bound to the shared driver."""
    driver = getattr(request.app.state, "neo4j_driver", None)
    timeout_cfg = _resolve_api_timeout_config(request)
    return Neo4jCorrelationRepository(
        driver,
        read_timeout_sec=timeout_cfg["read_query_timeout_sec"],
        write_timeout_sec=timeout_cfg["write_transaction_timeout_sec"],
    )


def get_write_repository(request: Request) -> Neo4jRepository:
    """FastAPI dependency returning a Neo4jRepository bound to the shared driver for data import."""
    driver = getattr(request.app.state, "neo4j_driver", None)
    if driver is None:
        raise HTTPException(
            status_code=503,
            detail="Database service unavailable",
        )
    timeout_cfg = _resolve_api_timeout_config(request)
    return Neo4jRepository(
        driver,
        write_timeout_sec=timeout_cfg["write_transaction_timeout_sec"],
    )


def validate_canonical_ip(raw_ip: str) -> str:
    """Validate and canonicalize an IPv4 or IPv6 address string.

    Raises HTTPException(422) if the string is not a valid IP address.
    """
    if not raw_ip or not raw_ip.strip():
        raise HTTPException(
            status_code=422,
            detail="IP address cannot be empty",
        )
    cleaned = raw_ip.strip()
    if "%" in cleaned:
        raise HTTPException(
            status_code=422,
            detail=f"Invalid IP address format: '{raw_ip}'",
        )
    try:
        return str(ipaddress.ip_address(cleaned))
    except ValueError:
        raise HTTPException(
            status_code=422,
            detail=f"Invalid IP address format: '{raw_ip}'",
        )


def validate_routing_domain(domain: Optional[str]) -> Optional[str]:
    """Validate and normalize an optional routing domain query parameter.

    Rejects domains containing the internal scoped_id delimiter '#' with HTTP 422.
    """
    if domain is None:
        return None
    cleaned = domain.strip().lower()
    if not cleaned:
        return None
    if "#" in cleaned:
        raise HTTPException(
            status_code=422,
            detail=f"Invalid routing domain '{domain}': cannot contain delimiter '#'",
        )
    return cleaned


def validate_optional_routing_domain_id(routing_domain_id: Optional[str]) -> Optional[str]:
    """Validate and normalize an optional V2 routing_domain_id query parameter.

    Unlike legacy `validate_routing_domain`, explicit empty or whitespace-only values
    fail closed with HTTP 422 rather than silently dropping the domain filter.
    """
    if routing_domain_id is None:
        return None
    cleaned = routing_domain_id.strip().lower()
    if not cleaned:
        raise HTTPException(
            status_code=422,
            detail="Invalid routing_domain_id: cannot be empty or whitespace-only",
        )
    if "#" in cleaned:
        raise HTTPException(
            status_code=422,
            detail=f"Invalid routing_domain_id '{routing_domain_id}': cannot contain delimiter '#'",
        )
    return cleaned


def validate_optional_sensor_id(sensor_id: Optional[str]) -> Optional[str]:
    """Validate and normalize an optional V2 sensor_id query parameter (fail closed on blank)."""
    if sensor_id is None:
        return None
    cleaned = sensor_id.strip().lower()
    if not cleaned:
        raise HTTPException(
            status_code=422,
            detail="Invalid sensor_id: cannot be empty or whitespace-only",
        )
    return cleaned


def validate_optional_community_id(community_id: Optional[str]) -> Optional[str]:
    """Validate an optional V2 community_id query parameter (trimmed, case-sensitive; fail closed on blank)."""
    if community_id is None:
        return None
    cleaned = community_id.strip()
    if not cleaned:
        raise HTTPException(
            status_code=422,
            detail="Invalid community_id: cannot be empty or whitespace-only",
        )
    return cleaned


def validate_optional_protocol(protocol: Optional[str]) -> Optional[str]:
    """Validate and normalize an optional V2 protocol query parameter (trimmed uppercase; fail closed on blank)."""
    if protocol is None:
        return None
    cleaned = protocol.strip().upper()
    if not cleaned:
        raise HTTPException(
            status_code=422,
            detail="Invalid protocol: cannot be empty or whitespace-only",
        )
    return cleaned


def validate_optional_canonical_ip(raw_ip: Optional[str], field_name: str) -> Optional[str]:
    """Validate and canonicalize an optional IPv4/IPv6 query parameter (fail closed on blank or '%' scope ID)."""
    if raw_ip is None:
        return None
    cleaned = raw_ip.strip()
    if not cleaned:
        raise HTTPException(
            status_code=422,
            detail=f"Invalid {field_name}: cannot be empty or whitespace-only",
        )
    if "%" in cleaned:
        raise HTTPException(
            status_code=422,
            detail=f"Invalid {field_name} format: '{raw_ip}'",
        )
    try:
        return str(ipaddress.ip_address(cleaned))
    except ValueError:
        raise HTTPException(
            status_code=422,
            detail=f"Invalid {field_name} format: '{raw_ip}'",
        )
