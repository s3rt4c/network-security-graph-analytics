"""
Immutable trusted-caller investigation session context (`ADR-002`, `F-12`, `R-07`, `R-08`, `N-03`, `N-09`, `C-09`, `C-13`).
"""

from __future__ import annotations

from dataclasses import dataclass
import math
import time
from typing import Optional, TYPE_CHECKING

from src.correlation import CorrelationPolicy
from src.investigation.errors import (
    InvestigationDeadlineExceededError,
    InvestigationDomainNotFoundError,
    InvestigationInputError,
)

if TYPE_CHECKING:
    from src.investigation.ports import InvestigationReadPort

MAX_DOMAIN_ID_LENGTH = 128
MAX_OPERATOR_CANDIDATE_CAP = 10_000


def _has_control_or_surrogate_chars(value: str) -> bool:
    return any(
        ord(ch) < 0x20 or 0x7F <= ord(ch) <= 0x9F or 0xD800 <= ord(ch) <= 0xDFFF
        for ch in value
    )


def normalize_routing_domain_id(raw_domain: str) -> str:
    """Validate and normalize a trusted caller's routing_domain_id (`C-09`).

    Rejects non-strings, blank strings, control/surrogate characters, over-long strings,
    and `#` (delimiter in scoped_id).
    """
    if not isinstance(raw_domain, str) or _has_control_or_surrogate_chars(raw_domain):
        raise InvestigationInputError()
    cleaned = raw_domain.strip().lower()
    if not cleaned or "#" in cleaned or len(cleaned) > MAX_DOMAIN_ID_LENGTH:
        raise InvestigationInputError()
    return cleaned


def _validate_positive_finite_float(value: float, ceiling: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise InvestigationInputError()
    fval = float(value)
    if not math.isfinite(fval) or fval < 0.001 or fval > ceiling:
        raise InvestigationInputError()
    return fval


def _validate_bounded_int(value: int, low: int, high: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise InvestigationInputError()
    if value < low or value > high:
        raise InvestigationInputError()
    return value


@dataclass(frozen=True)
class InvestigationSessionContext:
    """Immutable trusted execution context for a Phase 7A investigation."""

    routing_domain_id: str
    pinned_correlation_policy: CorrelationPolicy
    max_wall_clock_sec: float = 30.0
    read_query_timeout_sec: float = 15.0
    max_window_sec: int = 86400
    default_window_half_width_sec: int = 300
    max_correlations: int = 25
    max_alert_links: int = 25
    max_host_flows_limit: int = 50
    max_flow_details: int = 10
    max_persisted_edges: int = 25
    null_count_cap: int = 1000
    deadline_monotonic: float = 0.0

    def __post_init__(self) -> None:
        norm_domain = normalize_routing_domain_id(self.routing_domain_id)
        object.__setattr__(self, "routing_domain_id", norm_domain)

        if not isinstance(self.pinned_correlation_policy, CorrelationPolicy):
            raise InvestigationInputError()
        # N-09 & C-13: Reject unbounded candidate_cap=None or excessive cap in Phase 7A.
        cap = self.pinned_correlation_policy.candidate_cap
        if (
            cap is None
            or isinstance(cap, bool)
            or cap < 1
            or cap > MAX_OPERATOR_CANDIDATE_CAP
        ):
            raise InvestigationInputError()

        wall = _validate_positive_finite_float(self.max_wall_clock_sec, 300.0)
        q_timeout = _validate_positive_finite_float(self.read_query_timeout_sec, 60.0)
        max_win = _validate_bounded_int(self.max_window_sec, 2, 86400)
        # N-03: Full window is 2 * half_width, so cap half_width at max_window_sec // 2.
        half_win = _validate_bounded_int(self.default_window_half_width_sec, 1, max_win // 2)

        object.__setattr__(self, "max_wall_clock_sec", wall)
        object.__setattr__(self, "read_query_timeout_sec", q_timeout)
        object.__setattr__(self, "max_window_sec", max_win)
        object.__setattr__(self, "default_window_half_width_sec", half_win)
        object.__setattr__(self, "max_correlations", _validate_bounded_int(self.max_correlations, 1, 25))
        object.__setattr__(self, "max_alert_links", _validate_bounded_int(self.max_alert_links, 1, 25))
        object.__setattr__(self, "max_host_flows_limit", _validate_bounded_int(self.max_host_flows_limit, 1, 50))
        object.__setattr__(self, "max_flow_details", _validate_bounded_int(self.max_flow_details, 1, 25))
        object.__setattr__(self, "max_persisted_edges", _validate_bounded_int(self.max_persisted_edges, 1, 25))
        object.__setattr__(self, "null_count_cap", _validate_bounded_int(self.null_count_cap, 1, 10000))

        if isinstance(self.deadline_monotonic, bool) or not isinstance(
            self.deadline_monotonic, (int, float)
        ):
            raise InvestigationInputError()
        if self.deadline_monotonic <= 0.0:
            object.__setattr__(self, "deadline_monotonic", time.monotonic() + wall)

    @property
    def pinned_policy_fingerprint(self) -> str:
        return self.pinned_correlation_policy.policy_fingerprint

    def remaining_deadline_sec(self, now_monotonic: Optional[float] = None) -> float:
        """Return remaining seconds until the session deadline (may be <= 0)."""
        now = time.monotonic() if now_monotonic is None else now_monotonic
        return self.deadline_monotonic - now

    def require_remaining_deadline_sec(self, now_monotonic: Optional[float] = None) -> float:
        """Return positive remaining seconds or raise InvestigationDeadlineExceededError."""
        remaining = self.remaining_deadline_sec(now_monotonic=now_monotonic)
        if remaining <= 0.0:
            raise InvestigationDeadlineExceededError()
        return remaining

    def next_query_timeout_sec(self, now_monotonic: Optional[float] = None) -> float:
        """Compute bounded per-query timeout from remaining monotonic session deadline."""
        remaining = self.require_remaining_deadline_sec(now_monotonic=now_monotonic)
        # Floor at 0.001s (1 ms) so Neo4j Bolt never rounds a tiny positive float to 0 ms (infinite).
        bounded = min(self.read_query_timeout_sec, remaining)
        return max(0.001, bounded)


def create_validated_session(
    port: "InvestigationReadPort",
    routing_domain_id: str,
    *,
    pinned_correlation_policy: Optional[CorrelationPolicy] = None,
    max_wall_clock_sec: float = 30.0,
    read_query_timeout_sec: float = 15.0,
    max_window_sec: int = 86400,
    default_window_half_width_sec: int = 300,
    max_correlations: int = 25,
    max_alert_links: int = 25,
    max_host_flows_limit: int = 50,
    max_flow_details: int = 10,
    max_persisted_edges: int = 25,
    null_count_cap: int = 1000,
    deadline_monotonic: Optional[float] = None,
) -> InvestigationSessionContext:
    """Validate format and verify `:RoutingDomain {domain_id}` existence once at session creation."""
    policy = CorrelationPolicy() if pinned_correlation_policy is None else pinned_correlation_policy
    session = InvestigationSessionContext(
        routing_domain_id=routing_domain_id,
        pinned_correlation_policy=policy,
        max_wall_clock_sec=max_wall_clock_sec,
        read_query_timeout_sec=read_query_timeout_sec,
        max_window_sec=max_window_sec,
        default_window_half_width_sec=default_window_half_width_sec,
        max_correlations=max_correlations,
        max_alert_links=max_alert_links,
        max_host_flows_limit=max_host_flows_limit,
        max_flow_details=max_flow_details,
        max_persisted_edges=max_persisted_edges,
        null_count_cap=null_count_cap,
        deadline_monotonic=0.0 if deadline_monotonic is None else deadline_monotonic,
    )
    if not port.domain_exists(session.routing_domain_id, session):
        raise InvestigationDomainNotFoundError()
    return session
