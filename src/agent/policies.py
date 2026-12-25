"""
Policies choose the next step. They share the runtime's tools, disclosure, budgets,
ledger and claim checking, so comparisons between them are fair.

The scripted policy is trusted code and reads identifiers from the ledger to reproduce
the 7A call order. A model never can.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Protocol, Union

from src.agent.contracts import MAX_CLAIMS, Submit
from src.agent.observations import ObservationStore
from src.investigation.mcp_contracts import (
    DEFAULT_ALERT_LINKS,
    DEFAULT_HOST_FLOWS,
    TOOL_ALERT_GRAPH,
    TOOL_DIAGNOSE,
    TOOL_FLOW_DETAIL,
    TOOL_HOST_WINDOW,
)
from src.investigation.mcp_disclosure import DisclosureGateway

HOST_WINDOW_HALF_WIDTH_SEC = 300

_PAGE_ARGUMENT = {TOOL_FLOW_DETAIL: "max_alert_links", TOOL_HOST_WINDOW: "limit"}
_PAGE_DEFAULT = {TOOL_FLOW_DETAIL: DEFAULT_ALERT_LINKS, TOOL_HOST_WINDOW: DEFAULT_HOST_FLOWS}


@dataclass(frozen=True)
class CallStep:
    tool: str
    arguments: Dict[str, Any]


@dataclass(frozen=True)
class SubmitStep:
    submission: Submit


@dataclass(frozen=True)
class ModelStep:
    submit_only: bool


Step = Union[CallStep, SubmitStep, ModelStep]


@dataclass(frozen=True)
class PolicyState:
    gateway: DisclosureGateway
    store: ObservationStore
    seed_alert_ref: str
    flow_details: int
    calls_left: int
    retries_left: int = 0  # uncounted smaller-page repeats still available


class Policy(Protocol):
    name: str
    uses_model: bool

    def next_step(self, state: PolicyState) -> Step: ...


def _scripted_calls(state: PolicyState) -> List[CallStep]:
    """The 7A workflow order: diagnosis, sorted flow details, sorted host windows."""
    # The newest successful seed read: a smaller retry replaces a withheld first page.
    seed = next(
        entry.payload
        for entry in reversed(state.gateway.ledger.entries())
        if entry.tool_name == TOOL_ALERT_GRAPH and entry.status == "OK"
    )
    handles = state.gateway.handles
    alert = state.seed_alert_ref
    calls = [CallStep(TOOL_DIAGNOSE, {"event_ref": alert})]
    flow_ids = sorted({edge.observation_id for edge in seed.correlations})[: state.flow_details]
    calls.extend(
        CallStep(TOOL_FLOW_DETAIL, {"observation_ref": handles.issue("flow", flow_id)})
        for flow_id in flow_ids
    )
    if seed.alert.timestamp_epoch_ns is not None:
        # The disclosed seed view gives the handle of each address.
        data = next(o.result["data"] for o in state.store.entries() if o.result["status"] == "OK")
        view = data["alert"]
        by_address = {
            seed.alert.src_ip: view.get("src_host_ref"),
            seed.alert.dst_ip: view.get("dst_host_ref"),
        }
        for address in sorted(a for a in by_address if isinstance(a, str) and a.strip()):
            if by_address[address] is not None:
                calls.append(
                    CallStep(
                        TOOL_HOST_WINDOW,
                        {
                            "host_ref": by_address[address],
                            "around_ref": alert,
                            "half_width_sec": HOST_WINDOW_HALF_WIDTH_SEC,
                        },
                    )
                )
    return calls


class _Scripted:
    """Issue the scripted calls once each, then hand over to `_finish`."""

    uses_model = False

    def __init__(self) -> None:
        self._pending: Optional[List[CallStep]] = None
        self._last: Optional[CallStep] = None

    def next_step(self, state: PolicyState) -> Step:
        if self._pending is None:
            self._pending = _scripted_calls(state)
        smaller = self._smaller_page(state)
        if smaller is not None:
            return smaller
        if self._pending and state.calls_left > 0:
            self._last = self._pending.pop(0)
            return self._last
        return self._finish(state)

    def _smaller_page(self, state: PolicyState) -> Optional[CallStep]:
        """Repeat a call once with half the page size after `RESULT_TOO_LARGE`."""
        last, self._last = self._last, None
        if last is None:
            return None
        error = state.store.entries()[-1].result["error"]
        size_key = _PAGE_ARGUMENT.get(last.tool)
        if error is None or error["code"] != "RESULT_TOO_LARGE" or size_key is None:
            return None
        if state.retries_left <= 0 and state.calls_left <= 0:
            return None
        size = last.arguments.get(size_key, _PAGE_DEFAULT[last.tool])
        return CallStep(last.tool, {**last.arguments, size_key: max(1, size // 2)})

    def _finish(self, state: PolicyState) -> Step:
        raise NotImplementedError


def evidence_claims(state: PolicyState) -> List[Dict[str, Any]]:
    """Deterministic claims from the disclosed views: seed alert fields, then stored links."""
    claims: List[Dict[str, Any]] = []
    links: List[Dict[str, Any]] = []
    seen: set = set()
    for observation in state.store.entries():
        result = observation.result
        data = result["data"]
        if data is None:
            continue
        call_ref = result["call_ref"]
        alert = data.get("alert")
        if alert is not None and alert["ref"] == state.seed_alert_ref and not claims:
            claims.extend(
                {"type": "field_value", "call_ref": call_ref, "record": alert["ref"], "path": path, "value": alert[path]}
                for path in ("severity", "protocol")
                if alert.get(path) is not None
            )
        tool = observation.tool
        if tool == TOOL_DIAGNOSE and data.get("alert_ref") != state.seed_alert_ref:
            continue
        if tool == TOOL_ALERT_GRAPH and alert is not None and alert.get("ref") != state.seed_alert_ref:
            continue
        for name in ("correlations", "persisted_correlations"):
            for edge in data.get(name, []):
                if "alert_ref" in edge and edge["alert_ref"] != state.seed_alert_ref:
                    continue
                if edge["ref"] not in seen:
                    seen.add(edge["ref"])
                    links.append({"type": "link", "call_ref": call_ref, "edge": edge["ref"]})
    return (claims + links)[:MAX_CLAIMS]


def _submission(state: PolicyState, disposition: str) -> SubmitStep:
    return SubmitStep(
        Submit(
            action="submit",
            proposed_disposition=disposition,
            confidence=0,
            claims=evidence_claims(state),
        )
    )


class ScriptedDeterministic(_Scripted):
    """Gathers evidence and makes no judgment of its own."""

    name = "scripted"

    def _finish(self, state: PolicyState) -> Step:
        return _submission(state, "INVESTIGATE_FURTHER")


class RuleTriage(_Scripted):
    """
    Fixed rules, never low priority: severity 1 is escalated; otherwise an alert with
    no stored link is insufficient evidence; anything else is investigated further.
    A placeholder until the 7D rule is pre-registered.
    """

    name = "rule"

    def _finish(self, state: PolicyState) -> Step:
        claims = evidence_claims(state)
        if any(c.get("path") == "severity" and c.get("value") == 1 for c in claims):
            return _submission(state, "ESCALATE_HIGH_PRIORITY")
        linked = any(c["type"] == "link" for c in claims)
        return _submission(state, "INVESTIGATE_FURTHER" if linked else "INSUFFICIENT_EVIDENCE")


class Trivial:
    """Baseline that ignores the evidence: always escalate, or always abstain."""

    uses_model = False

    def __init__(self, disposition: str = "INSUFFICIENT_EVIDENCE") -> None:
        if disposition not in ("ESCALATE_HIGH_PRIORITY", "INSUFFICIENT_EVIDENCE"):
            raise ValueError("unknown trivial baseline")
        self.name = "always-escalate" if disposition == "ESCALATE_HIGH_PRIORITY" else "always-abstain"
        self._disposition = disposition

    def next_step(self, state: PolicyState) -> Step:
        return SubmitStep(Submit(action="submit", proposed_disposition=self._disposition, confidence=0))


class OneShot(_Scripted):
    """Scripted gathering, then one model submission."""

    name = "one-shot"
    uses_model = True

    def _finish(self, state: PolicyState) -> Step:
        return ModelStep(submit_only=True)


class ToolUsing:
    """The model chooses every step after the seed call."""

    name = "tool-using"
    uses_model = True

    def next_step(self, state: PolicyState) -> Step:
        return ModelStep(submit_only=False)


POLICY_NAMES = ("scripted", "rule", "always-escalate", "always-abstain", "one-shot", "tool-using")


def make_policy(name: str) -> Policy:
    """A fresh policy: scripted ones hold per-run state."""
    if name == "always-escalate":
        return Trivial("ESCALATE_HIGH_PRIORITY")
    factories = {
        "scripted": ScriptedDeterministic,
        "rule": RuleTriage,
        "always-abstain": Trivial,
        "one-shot": OneShot,
        "tool-using": ToolUsing,
    }
    return factories[name]()
