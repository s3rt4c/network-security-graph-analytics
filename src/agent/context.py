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
    view.setdefault("omitted_for_context", {})[name] = view.get("omitted_for_context", {}).get(name, 0) + 1
    if name == "correlations" and isinstance(view.get("flows"), list):
        kept = {edge.get("flow_ref") for edge in items}
        flow = removed.get("flow_ref")
        if flow not in kept:
            view["flows"] = [f for f in view["flows"] if f.get("ref") != flow]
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


def select_views(
    observations: Sequence[Observation], view_bytes: int, context_bytes: int
) -> Tuple[List[Optional[Dict[str, Any]]], bool]:
    """Return the data to show for each observation (None: index line only)."""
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
        if seed is None and observation.tool == TOOL_ALERT_GRAPH:
            seed = index
        elif _size(view) > view_bytes:
            view, truncated = None, True
        views.append(view)

    for index in range(len(views)):
        if sum(map(_size, views)) <= context_bytes:
            break
        if index != seed and views[index] is not None:
            views[index], truncated = None, True
    if sum(map(_size, views)) > context_bytes:
        if seed is None:
            raise ContextTooSmall()
        views[seed], truncated = {"alert": views[seed]["alert"]}, True
        if sum(map(_size, views)) > context_bytes:
            raise ContextTooSmall()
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
) -> ShownContext:
    views, truncated = select_views(observations, view_bytes, context_bytes)
    lines: List[str] = []
    shown: Dict[str, Any] = {}
    for observation, view in zip(observations, views):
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
        if result["error"] is not None:
            code = result["error"]["code"]
            header["error"] = {"code": code, "message": ERROR_MESSAGES[code]}
        lines.append("CALL " + json.dumps(header, sort_keys=True, separators=(",", ":")))
        if view is not None:
            lines.append("DATA " + render_view(view, rendering))
        elif result["data"] is not None:
            lines.append("DATA omitted for context")
    return ShownContext("\n".join(lines), shown, truncated)
