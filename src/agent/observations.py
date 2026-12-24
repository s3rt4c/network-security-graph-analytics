"""
Whole gateway results as received, with their own digest.

The gateway's `view_sha256` covers only `data`, so each result is stored as canonical
bytes and hashed here. Before claims are checked, every result is re-hashed and compared
with the ledger envelope of the same call.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import re
from typing import Any, Dict, Iterator, List, Optional, Set, Tuple

from src.investigation.ledger import InvestigationLedger
from src.investigation.models import ToolEnvelope, canonical_json_bytes, canonical_sha256

# Result codes that replace the view of a call that did run.
UNDISCLOSED_CODES = frozenset({"RESULT_TOO_LARGE", "BUDGET_EXHAUSTED"})

_HANDLE = re.compile(r"(?:alert|flow|host|edge|def)-[0-9a-f]{8}-[0-9]+")


def walk_records(node: Any) -> Iterator[Dict[str, Any]]:
    """Every record (a mapping with a `ref`) in a view. Telemetry text is never searched."""
    if isinstance(node, dict):
        if isinstance(node.get("ref"), str):
            yield node
        for key, value in node.items():
            if key != "untrusted_telemetry":
                yield from walk_records(value)
    elif isinstance(node, list):
        for item in node:
            yield from walk_records(item)


def handles_in(node: Any) -> Set[str]:
    """Handles a view shows as `ref` or `*_ref` values."""
    found: Set[str] = set()
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "untrusted_telemetry":
                continue
            if (key == "ref" or key.endswith("_ref")) and isinstance(value, str):
                if _HANDLE.fullmatch(value):
                    found.add(value)
            else:
                found |= handles_in(value)
    elif isinstance(node, list):
        for item in node:
            found |= handles_in(item)
    return found


@dataclass(frozen=True)
class Observation:
    """One gateway call: what was asked (handles) and the whole result."""

    tool: str
    arguments_json: bytes
    content: bytes
    sha256: str

    @property
    def result(self) -> Dict[str, Any]:
        return json.loads(self.content.decode("utf-8"))

    @property
    def arguments(self) -> Dict[str, Any]:
        return json.loads(self.arguments_json.decode("utf-8"))

    @property
    def call_ref(self) -> Optional[str]:
        return self.result["call_ref"]

    @property
    def disclosed(self) -> bool:
        """The call ran and its outcome (a view, or NOT_FOUND) was returned."""
        result = self.result
        return result["call_ref"] is not None and result["status"] != "ERROR"


class ObservationStore:
    def __init__(self) -> None:
        self._entries: List[Observation] = []

    def add(self, tool: str, arguments: Dict[str, Any], result: Dict[str, Any]) -> Observation:
        content = canonical_json_bytes(result)
        observation = Observation(
            tool=tool,
            arguments_json=canonical_json_bytes(arguments),
            content=content,
            sha256=hashlib.sha256(content).hexdigest(),
        )
        self._entries.append(observation)
        return observation

    def entries(self) -> Tuple[Observation, ...]:
        return tuple(self._entries)

    def get(self, call_ref: str) -> Optional[Observation]:
        return next((o for o in self._entries if o.call_ref == call_ref), None)

    def known_handles(self) -> Set[str]:
        """Handles that appear in a disclosed view. Issued-but-undisclosed ones do not count."""
        found: Set[str] = set()
        for observation in self._entries:
            found |= handles_in(observation.result["data"])
        return found

    def integrity_issues(self, ledger: InvestigationLedger, nonce: str) -> Tuple[str, ...]:
        """Fixed codes for every disagreement between stored results and the ledger."""
        issues: List[str] = []
        matched: List[str] = []
        for observation in self._entries:
            if hashlib.sha256(observation.content).hexdigest() != observation.sha256:
                issues.append("RESULT_DIGEST_MISMATCH")
                continue
            result = observation.result
            data = result["data"]
            if result["disclosure"]["view_sha256"] != (None if data is None else canonical_sha256(data)):
                issues.append("VIEW_DIGEST_MISMATCH")
            if result["tool"] != observation.tool:
                issues.append("TOOL_MISMATCH")
            call_ref = result["call_ref"]
            if call_ref is None:
                if result["status"] != "ERROR" or data is not None:
                    issues.append("RESULT_WITHOUT_CALL")
                continue
            prefix, _, call_id = call_ref.partition(":")
            envelope = ledger.get_envelope(call_id) if prefix == nonce else None
            if envelope is None:
                issues.append("UNKNOWN_CALL")
                continue
            matched.append(call_id)
            issues.extend(_compare(result, envelope))
        if sorted(matched) != sorted(entry.call_id for entry in ledger.entries()):
            issues.append("CALL_SET_MISMATCH")
        return tuple(issues)


def _compare(result: Dict[str, Any], envelope: ToolEnvelope) -> List[str]:
    code = None if result["error"] is None else result["error"]["code"]
    if result["tool"] != envelope.tool_name:
        return ["TOOL_MISMATCH"]
    withheld = code in UNDISCLOSED_CODES or (code == "INTEGRITY_ERROR" and envelope.status != "ERROR")
    if withheld:
        # An undisclosed result says ERROR while the envelope records what the call did.
        return [] if result["data"] is None and result["status"] == "ERROR" else ["WITHHELD_WITH_DATA"]
    expected = (
        envelope.status,
        envelope.is_complete,
        envelope.empty_result,
        [caveat.value for caveat in envelope.caveats],
        None if envelope.error_code is None else envelope.error_code.value,
    )
    actual = (result["status"], result["is_complete"], result["empty_result"], result["caveats"], code)
    return [] if actual == expected else ["ENVELOPE_MISMATCH"]
