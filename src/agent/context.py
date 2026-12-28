"""
What a model is shown: compaction of disclosed views and the two renderings.

Every retention decision is made on canonical view bytes before rendering, so the graph
and flat renderings always carry the same records and facts. Whole records are dropped,
never edited. The seed alert record is never removed.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass
import json
from typing import Any, Dict, List, Optional, Sequence, Tuple

from src.agent.observations import Observation
from src.investigation.mcp_contracts import ERROR_MESSAGES, TOOL_ALERT_GRAPH
from src.investigation.models import canonical_json_bytes

RENDERINGS = ("graph", "flat")
TRUNCATED_FOR_CONTEXT = "TRUNCATED_FOR_CONTEXT"
# Known list fields of the seed tool (`get_alert_centered_graph`) reported in the CALL
# header when the alert-only last resort drops everything except `alert`.
_SEED_OMITTED_LISTS = ("correlations", "flows", "hosts")


class ContextTooSmall(Exception):
    """Even the seed alert record does not fit."""


@dataclass(frozen=True)
class ShownContext:
    text: str
    shown: Dict[str, Any]  # call_ref -> data given to the model, or None
    truncated: bool


def _size(view: Any) -> int:
    return 0 if view is None else len(canonical_json_bytes(view))


def _omit(view: Dict[str, Any], name: str) -> bool:
    """Drop the last record of one list. A correlation goes together with its flow."""
    items = view.get(name)
    if not items:
        return False
    removed = items.pop()
    omitted = view.setdefault("omitted_for_context", {})
    omitted[name] = omitted.get(name, 0) + 1
    if name == "correlations" and isinstance(view.get("flows"), list):
        kept = {edge.get("flow_ref") for edge in items}
        flow = removed.get("flow_ref")
        remaining = [f for f in view["flows"] if flow in kept or f.get("ref") != flow]
        if len(remaining) != len(view["flows"]):
            omitted["flows"] = omitted.get("flows", 0) + len(view["flows"]) - len(remaining)
            view["flows"] = remaining
    return True


def compact_view(data: Dict[str, Any], limit: int) -> Tuple[Dict[str, Any], bool]:
    """Trim one view to `limit` canonical bytes where its lists allow it."""
    view = copy.deepcopy(data)
    truncated = False
    # Flows that belong to a correlation leave with it; any others only once no
    # correlation is left.
    order = ("linked_alerts", "flows", "correlations", "persisted_correlations", "flows")
    for name in order:
        if name == "flows" and view.get("correlations"):
            continue
        while _size(view) > limit and _omit(view, name):
            truncated = True
    return view, truncated


def _select_views(
    observations: Sequence[Observation],
    view_bytes: int,
    context_bytes: int,
    seed_call_ref: Optional[str] = None,
) -> Tuple[List[Optional[Dict[str, Any]]], bool, Dict[int, Dict[str, int]]]:
    """Select views within `context_bytes` and record header-only omission counts for alert fallback."""
    views: List[Optional[Dict[str, Any]]] = []
    truncated = False
    seed: Optional[int] = None
    for index, observation in enumerate(observations):
        result = observation.result
        data = result["data"]
        if data is None:
            views.append(None)
            continue
        view, cut = compact_view(data, view_bytes)
        truncated = truncated or cut
        wanted = seed_call_ref is None or result["call_ref"] == seed_call_ref
        if seed is None and wanted and observation.tool == TOOL_ALERT_GRAPH:
            seed = index
        elif _size(view) > view_bytes:
            view, truncated = None, True
        views.append(view)

    for index in range(len(views)):
        if sum(map(_size, views)) <= context_bytes:
            break
        if index != seed and views[index] is not None:
            views[index], truncated = None, True
    header_omitted: Dict[int, Dict[str, int]] = {}
    if sum(map(_size, views)) > context_bytes:
        if seed is None:
            raise ContextTooSmall()
        views[seed], truncated = {"alert": views[seed]["alert"]}, True
        if sum(map(_size, views)) > context_bytes:
            raise ContextTooSmall()
        data = observations[seed].result["data"]
        omitted = {
            name: len(data[name])
            for name in _SEED_OMITTED_LISTS
            if isinstance(data.get(name), list) and data[name]
        }
        if omitted:
            header_omitted[seed] = omitted
    return views, truncated, header_omitted


def select_views(
    observations: Sequence[Observation],
    view_bytes: int,
    context_bytes: int,
    seed_call_ref: Optional[str] = None,
) -> Tuple[List[Optional[Dict[str, Any]]], bool]:
    """Return the data to show for each observation (None: index line only)."""
    views, truncated, _ = _select_views(observations, view_bytes, context_bytes, seed_call_ref)
    return views, truncated


def _flatten(view: Dict[str, Any]) -> Dict[str, Any]:
    """The same facts as tables: one row per record, scalars listed by name."""
    values: Dict[str, Any] = {}
    tables: Dict[str, Any] = {}
    for key, item in view.items():
        single = isinstance(item, dict) and "ref" in item
        rows = [item] if single else item
        if single or (isinstance(rows, list) and rows and all(isinstance(r, dict) for r in rows)):
            columns = sorted({column for row in rows for column in row})
            tables[key] = {
                "columns": columns,
                "rows": [[row.get(column) for column in columns] for row in rows],
                "single": single,
            }
        else:
            values[key] = item
    return {"values": values, "tables": tables}


def render_view(view: Dict[str, Any], rendering: str) -> str:
    if rendering not in RENDERINGS:
        raise ValueError("unknown rendering")
    body = view if rendering == "graph" else _flatten(view)
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def build_context(
    observations: Sequence[Observation],
    *,
    view_bytes: int,
    context_bytes: int,
    rendering: str,
    seed_call_ref: Optional[str] = None,
) -> ShownContext:
    views, truncated, header_omitted = _select_views(
        observations, view_bytes, context_bytes, seed_call_ref
    )
    lines: List[str] = []
    shown: Dict[str, Any] = {}
    for index, (observation, view) in enumerate(zip(observations, views)):
        result = observation.result
        call_ref = result["call_ref"]
        if call_ref is not None:
            shown[call_ref] = view
        header = {
            "call_ref": call_ref,
            "tool": observation.tool,
            "arguments": observation.arguments,
            "status": result["status"],
            "is_complete": result["is_complete"],
            "caveats": result["caveats"],
        }
        if view != result["data"]:
            header["caveats"] = [*result["caveats"], TRUNCATED_FOR_CONTEXT]
        if index in header_omitted:
            header["omitted_for_context"] = header_omitted[index]
        if result["error"] is not None:
            code = result["error"]["code"]
            header["error"] = {"code": code, "message": ERROR_MESSAGES[code]}
        lines.append("CALL " + json.dumps(header, sort_keys=True, separators=(",", ":")))
        if view is not None:
            lines.append("DATA " + render_view(view, rendering))
        elif result["data"] is not None:
            lines.append("DATA omitted for context")
    return ShownContext("\n".join(lines), shown, truncated)
