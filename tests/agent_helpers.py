"""Drive the real `DisclosureGateway` over the synthetic fake port for Phase 7C tests."""

from __future__ import annotations

from src.agent.observations import ObservationStore
from src.correlation import CorrelationPolicy
from src.investigation.mcp_contracts import parse_arguments
from src.investigation.mcp_disclosure import DisclosureGateway
from src.investigation.session import InvestigationSessionContext
from tests.mcp_fakes import DOMAIN, FakePort

GRAPH = "get_alert_centered_graph"
DIAGNOSE = "diagnose_alert_correlation"
DETAIL = "get_flow_observation_detail"
WINDOW = "list_host_flows_window"


class Harness:
    def __init__(self, port=None, *, profile: str = "metadata", max_calls: int = 50) -> None:
        self.port = FakePort() if port is None else port
        session = InvestigationSessionContext(
            routing_domain_id=DOMAIN,
            pinned_correlation_policy=CorrelationPolicy(),
            max_persisted_edges=10,
        )
        self.gateway = DisclosureGateway(self.port, session, profile=profile, max_calls=max_calls)
        self.store = ObservationStore()

    def call(self, tool: str, **arguments) -> dict:
        assert self.gateway.admit() is None
        result = self.gateway.execute(tool, arguments)
        try:
            arguments = parse_arguments(tool, arguments)
        except Exception:
            pass
        self.store.add(tool, arguments, result)
        return result

    def issues(self) -> tuple:
        return self.store.integrity_issues(self.gateway.ledger, self.gateway.handles.nonce)

    def full_run(self, seed: str) -> tuple:
        """Seed graph, diagnosis, flow detail and both host windows. Returns the results."""
        graph = self.call(GRAPH, event_ref=seed)
        alert = graph["data"]["alert"]
        results = [
            graph,
            self.call(DIAGNOSE, event_ref=alert["ref"]),
            self.call(DETAIL, observation_ref=graph["data"]["flows"][0]["ref"]),
        ]
        for side in ("src_host_ref", "dst_host_ref"):
            results.append(
                self.call(WINDOW, host_ref=alert[side], around_ref=alert["ref"], half_width_sec=300)
            )
        return tuple(results)


def fake_result(data, *, tool: str = GRAPH, call_ref: str = "n:call-001", **overrides) -> dict:
    """A hand-made result for shapes the fake port cannot produce."""
    result = {
        "tool": tool,
        "call_ref": call_ref,
        "status": "OK",
        "error": None,
        "is_complete": True,
        "empty_result": False,
        "caveats": [],
        "disclosure": {"view_sha256": None},
        "data": data,
    }
    result.update(overrides)
    return result
