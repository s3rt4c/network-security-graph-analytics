"""Scripted model replies and a one-line runner for Phase 7C runtime tests."""

from __future__ import annotations

import json
import re
import time

from src.agent.policies import make_policy
from src.agent.runtime import RunConfig, RunResult, run_investigation
from tests.agent_helpers import DIAGNOSE, WINDOW
from tests.mcp_fakes import ALERT_ID, DOMAIN


def run(port, *, policy: str, model=None, clock=time.monotonic, **config) -> RunResult:
    settings = {
        "routing_domain_id": DOMAIN,
        "seed_event_id": ALERT_ID,
        "dataset_classification": "SYNTHETIC",
        **config,
    }
    return run_investigation(port, RunConfig(**settings), make_policy(policy), model, clock=clock)


def call(tool: str, **arguments) -> str:
    return json.dumps({"action": "call_tool", "tool": tool, "arguments": arguments})


def submit(disposition: str = "INVESTIGATE_FURTHER", **changes) -> str:
    body = {"action": "submit", "proposed_disposition": disposition, "confidence": 10, **changes}
    return json.dumps(body, separators=(",", ":"))


def seed_handle(request) -> str:
    return re.search(r"Seed alert handle: (alert-[0-9a-f]+-[0-9]+)", request.user).group(1)


def _host(request, side: str) -> str:
    return re.search(rf'"{side}_host_ref":"(host-[0-9a-f]+-[0-9]+)"', request.user).group(1)


def low_priority_replies(severity: int = 1) -> list:
    """Diagnose, window both hosts, then propose low priority with one field claim."""

    def window(side):
        return lambda r: call(
            WINDOW, host_ref=_host(r, side), around_ref=seed_handle(r), half_width_sec=300
        )

    def finish(request):
        call_ref = re.search(r'"call_ref":"([0-9a-f]+:call-001)"', request.user).group(1)
        claim = {
            "type": "field_value",
            "call_ref": call_ref,
            "record": seed_handle(request),
            "path": "severity",
            "value": severity,
        }
        return submit("LOW_PRIORITY_REVIEW", claims=[claim])

    return [
        lambda r: call(DIAGNOSE, event_ref=seed_handle(r)),
        window("src"),
        window("dst"),
        finish,
    ]
