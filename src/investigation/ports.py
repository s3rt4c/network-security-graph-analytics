"""
Narrow read-only port protocol (`ADR-001`, `ADR-003`).

Tools and workflows depend solely on `InvestigationReadPort` and never receive a Neo4j
driver, session, or repository instance.
"""

from __future__ import annotations

from typing import Optional, Protocol

from src.investigation.models import (
    AlertCenteredGraphPayload,
    AlertCorrelationDiagnosticPayload,
    FlowDirection,
    FlowObservationDetailPayload,
    HostFlowsWindowPayload,
)
from src.investigation.session import InvestigationSessionContext


class InvestigationReadPort(Protocol):
    """Named read-only operations required by the Phase 7A four-tool vertical slice."""

    def domain_exists(
        self,
        routing_domain_id: str,
        session: InvestigationSessionContext,
    ) -> bool:
        """Return True iff `:RoutingDomain {domain_id: routing_domain_id}` exists."""
        ...

    def get_alert_centered_graph(
        self,
        event_id: str,
        session: InvestigationSessionContext,
        *,
        max_correlations: int = 25,
    ) -> Optional[AlertCenteredGraphPayload]:
        """Return bounded same-domain alert-centered graph or None (`NOT_FOUND`)."""
        ...

    def diagnose_alert_correlation(
        self,
        event_id: str,
        session: InvestigationSessionContext,
    ) -> Optional[AlertCorrelationDiagnosticPayload]:
        """Run read-only correlation diagnosis under session-pinned policy or None (`NOT_FOUND`)."""
        ...

    def get_flow_observation_detail(
        self,
        observation_id: str,
        session: InvestigationSessionContext,
        *,
        max_alert_links: int = 25,
    ) -> Optional[FlowObservationDetailPayload]:
        """Return Zeek flow detail plus bounded inbound alert links or None (`NOT_FOUND`)."""
        ...

    def list_host_flows_window(
        self,
        host_ip: str,
        start_epoch_ns: int,
        end_epoch_ns: int,
        session: InvestigationSessionContext,
        *,
        direction: FlowDirection = FlowDirection.BOTH,
        limit: int = 50,
    ) -> Optional[HostFlowsWindowPayload]:
        """Return bounded start-time window flows for a domain-scoped host IP or None (`NOT_FOUND`)."""
        ...
