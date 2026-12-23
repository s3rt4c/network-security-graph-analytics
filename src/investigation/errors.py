"""
Core error codes and sanitized exceptions for Phase 7A deterministic investigation.

All repository, Neo4j driver, and integrity failures are normalized to fixed
machine-readable `InvestigationErrorCode` values with static safe messages.
Raw exception text, foreign domain names, and stack traces are never forwarded.
"""

from __future__ import annotations

from enum import Enum
from types import MappingProxyType
from typing import Mapping


class InvestigationErrorCode(str, Enum):
    """Canonical error codes shared across ADRs, contracts, tools, and CLI."""

    NOT_FOUND = "NOT_FOUND"
    DOMAIN_NOT_FOUND = "DOMAIN_NOT_FOUND"  # Session initialization only; never a tool error.
    INVALID_INPUT = "INVALID_INPUT"
    INTEGRITY_ERROR = "INTEGRITY_ERROR"
    UNREGISTERED_QUERY = "UNREGISTERED_QUERY"
    SESSION_DEADLINE_EXCEEDED = "SESSION_DEADLINE_EXCEEDED"
    QUERY_TIMEOUT = "QUERY_TIMEOUT"
    DATABASE_UNAVAILABLE = "DATABASE_UNAVAILABLE"


SAFE_ERROR_MESSAGES: Mapping[InvestigationErrorCode, str] = MappingProxyType(
    {
        InvestigationErrorCode.NOT_FOUND: "Requested record was not found in the active routing domain.",
        InvestigationErrorCode.DOMAIN_NOT_FOUND: "Requested routing domain does not exist.",
        InvestigationErrorCode.INVALID_INPUT: "Invalid investigation input parameter.",
        InvestigationErrorCode.INTEGRITY_ERROR: "Graph or record integrity violation detected; operation failed closed.",
        InvestigationErrorCode.UNREGISTERED_QUERY: "Attempted execution of an unregistered query; operation blocked.",
        InvestigationErrorCode.SESSION_DEADLINE_EXCEEDED: "Investigation session monotonic deadline exceeded.",
        InvestigationErrorCode.QUERY_TIMEOUT: "Read query exceeded its bounded execution timeout.",
        InvestigationErrorCode.DATABASE_UNAVAILABLE: "Graph database is currently unavailable.",
    }
)


class InvestigationError(Exception):
    """Base sanitized exception carrying only a canonical code and static safe message."""

    def __init__(self, code: InvestigationErrorCode) -> None:
        if not isinstance(code, InvestigationErrorCode):
            raise TypeError(f"code must be InvestigationErrorCode, got {type(code).__name__}")
        self.code: InvestigationErrorCode = code
        self.safe_message: str = SAFE_ERROR_MESSAGES[code]
        super().__init__(f"{code.value}: {self.safe_message}")


class InvestigationInputError(InvestigationError):
    """Raised when caller input fails validation."""

    def __init__(self) -> None:
        super().__init__(InvestigationErrorCode.INVALID_INPUT)


class InvestigationDomainNotFoundError(InvestigationError):
    """Raised only at session creation when the trusted routing domain does not exist."""

    def __init__(self) -> None:
        super().__init__(InvestigationErrorCode.DOMAIN_NOT_FOUND)


class InvestigationIntegrityError(InvestigationError):
    """Raised when a cross-domain/NULL neighbor, duplicate edge, or parsing integrity fault is detected."""

    def __init__(self, code: InvestigationErrorCode = InvestigationErrorCode.INTEGRITY_ERROR) -> None:
        if code not in {
            InvestigationErrorCode.INTEGRITY_ERROR,
            InvestigationErrorCode.UNREGISTERED_QUERY,
        }:
            raise ValueError(f"Unsupported integrity error code: {code!r}")
        super().__init__(code)


class InvestigationDeadlineExceededError(InvestigationError):
    """Raised when the monotonic session wall-clock deadline is exceeded."""

    def __init__(self) -> None:
        super().__init__(InvestigationErrorCode.SESSION_DEADLINE_EXCEEDED)


class InvestigationQueryTimeoutError(InvestigationError):
    """Raised when a read query hits its database timeout prior to session expiry."""

    def __init__(self) -> None:
        super().__init__(InvestigationErrorCode.QUERY_TIMEOUT)


class InvestigationDatabaseUnavailableError(InvestigationError):
    """Raised when Neo4j connectivity or authentication fails."""

    def __init__(self) -> None:
        super().__init__(InvestigationErrorCode.DATABASE_UNAVAILABLE)


def normalize_error_code(exc: BaseException) -> InvestigationErrorCode:
    """Map any exception to a fixed canonical InvestigationErrorCode without leaking text."""
    if isinstance(exc, InvestigationError):
        return exc.code
    if isinstance(exc, ValueError):
        return InvestigationErrorCode.INVALID_INPUT
    if isinstance(exc, TimeoutError):
        return InvestigationErrorCode.QUERY_TIMEOUT
    if isinstance(exc, ConnectionError):
        return InvestigationErrorCode.DATABASE_UNAVAILABLE
    return InvestigationErrorCode.INTEGRITY_ERROR
