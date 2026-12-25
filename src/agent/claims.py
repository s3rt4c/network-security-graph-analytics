"""
Claim checker: structured claims against what the tools actually disclosed.

`CONFIRMED_IN_VIEW` means only that a value matches the tool's answer. It does not mean
the telemetry is true, the record relevant, the list complete or any conclusion justified.
There is no causal, intent, attribution or benignness claim type.
"""

from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from src.agent.contracts import (
    Claim,
    FieldValueClaim,
    LinkClaim,
    NoRecordClaim,
    ReturnedCountClaim,
    parse_claim,
)
from src.agent.observations import Observation, ObservationStore, walk_records
from src.investigation.models import canonical_json_bytes

CHECKER_VERSION = "1.0.0"
CONFIRMED = "CONFIRMED_IN_VIEW"
CONTRADICTED = "CONTRADICTED"
UNRESOLVED = "UNRESOLVED_REFERENCE"
UNSUPPORTED = "UNSUPPORTED"

_GRAPH = "get_alert_centered_graph"
_DIAGNOSE = "diagnose_alert_correlation"
_DETAIL = "get_flow_observation_detail"
_WINDOW = "list_host_flows_window"

# Collection -> the flag that says more records exist. None: countable, but never "absent".
COLLECTIONS: Dict[str, Dict[str, Optional[str]]] = {
    _GRAPH: {"correlations": "has_more", "flows": "has_more", "hosts": None},
    _DIAGNOSE: {"persisted_correlations": "persisted_has_more"},
    _DETAIL: {"correlations": "has_more", "linked_alerts": "has_more", "hosts": None},
    _WINDOW: {"flows": "has_more"},
}

ABSENCE_WORDING: Mapping[Tuple[str, str], str] = {
    (_GRAPH, "correlations"): "No stored correlation returned for this alert",
    (_GRAPH, "flows"): "No stored correlated flow returned for this alert",
    (_DIAGNOSE, "persisted_correlations"): "No stored correlation returned by this diagnosis",
    (_DETAIL, "correlations"): "No stored correlation returned for this flow",
    (_DETAIL, "linked_alerts"): "No linked alert returned for this flow",
    (_WINDOW, "flows"): "No flow starting inside this window observed for this host and direction",
}
NOT_FOUND_WORDING = "No matching record observed within this bounded scope"

# The 7A field-path grammar with ASCII digits only: `\d` would accept characters that the
# tokenizer then skips, so a path that does not exist could resolve to its prefix.
_PATH = re.compile(r"[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*|\[[0-9]+\])*")
_TOKEN = re.compile(r"([a-z][a-z0-9_]*)|\[([0-9]+)\]")
# Fields that name a record rather than describe what it observed.
_IDENTITY_SUFFIXES = ("_ref", "_id", "_uid")
_EVIDENCE_HANDLES = ("alert-", "flow-", "edge-")


@dataclass(frozen=True)
class CheckedClaim:
    index: int
    verdict: str
    claim: Optional[Claim]
    not_shown: bool = False
    at_least: bool = False
    ingestion_status: Optional[str] = None

    @property
    def is_evidence(self) -> bool:
        """Confirmed, about a telemetry record, not merely its identity, and shown."""
        if self.verdict != CONFIRMED or self.not_shown:
            return False
        if isinstance(self.claim, LinkClaim):
            return True
        if not isinstance(self.claim, FieldValueClaim) or self.claim.record is None:
            return False
        last = self.claim.path.split(".")[-1].split("[")[0]
        return self.claim.record.startswith(_EVIDENCE_HANDLES) and not (
            last == "ref" or last.endswith(_IDENTITY_SUFFIXES)
        )


def _value_at(record: Any, path: str) -> Tuple[bool, Any]:
    current = record
    for match in _TOKEN.finditer(path):
        key, index = match.group(1), match.group(2)
        if key is not None:
            if not isinstance(current, dict) or key not in current:
                return False, None
            current = current[key]
        else:
            if not isinstance(current, list) or int(index) >= len(current):
                return False, None
            current = current[int(index)]
    return True, current


def _records(data: Any, handle: str) -> List[Dict[str, Any]]:
    return [record for record in walk_records(data) if record["ref"] == handle]


def _check_field(claim: FieldValueClaim, data: Any) -> str:
    if data is None or claim.value is None or _PATH.fullmatch(claim.path) is None:
        return UNRESOLVED
    if claim.record is None:
        value = data.get(claim.path)
        if value is None or isinstance(value, (dict, list)):
            return UNRESOLVED
        values = [value]
    else:
        records = _records(data, claim.record)
        if not records:
            return UNRESOLVED
        if claim.record.startswith("edge-") and len({canonical_json_bytes(r) for r in records}) != 1:
            return UNRESOLVED
        found = [_value_at(record, claim.path) for record in records]
        if any(not present or value is None for present, value in found):
            return UNRESOLVED
        values = [value for _, value in found]
    encoded = {canonical_json_bytes(value) for value in values}
    if len(encoded) != 1:
        return UNRESOLVED
    # Type-strict: true is not 1, and 1 is not 1.0.
    return CONFIRMED if encoded == {canonical_json_bytes(claim.value)} else CONTRADICTED


def _shown_contains(claim: Claim, shown: Any) -> bool:
    """Whether what the model was shown carries the thing the claim is about."""
    if shown is None:
        return False
    if isinstance(claim, LinkClaim):
        return bool(_records(shown, claim.edge))
    if isinstance(claim, FieldValueClaim):
        if claim.record is None:
            return claim.path in shown
        return any(_value_at(record, claim.path)[0] for record in _records(shown, claim.record))
    return claim.collection in shown


def _check_one(
    index: int,
    claim: Claim,
    observation: Optional[Observation],
    shown: Optional[Mapping[str, Any]],
) -> CheckedClaim:
    if observation is None or not observation.disclosed:
        return CheckedClaim(index, UNRESOLVED, claim)
    result = observation.result
    data = result["data"]
    view = data if shown is None else shown.get(claim.call_ref)
    ingestion_status = None
    at_least = False

    if isinstance(claim, FieldValueClaim):
        verdict = _check_field(claim, data)
    elif isinstance(claim, LinkClaim):
        edges = _records(data, claim.edge) if claim.edge.startswith("edge-") else []
        if len({canonical_json_bytes(edge) for edge in edges}) == 1:
            verdict = CONFIRMED
            ingestion_status = edges[0].get("ingestion_verification_status")
        else:
            verdict = UNRESOLVED
    elif isinstance(claim, NoRecordClaim) and result["status"] == "NOT_FOUND":
        verdict = CONFIRMED if claim.collection == "record" else UNRESOLVED
    else:
        collections = COLLECTIONS.get(observation.tool, {})
        if isinstance(claim, NoRecordClaim) and claim.collection == "record":
            # A found record cannot be claimed absent.
            return CheckedClaim(index, CONTRADICTED if data is not None else UNRESOLVED, claim)
        if claim.collection not in collections:
            return CheckedClaim(index, UNSUPPORTED, claim)
        flag = collections[claim.collection]
        items = None if data is None else data.get(claim.collection)
        if not isinstance(items, list):
            return CheckedClaim(index, UNRESOLVED, claim)
        truncated = flag is not None and bool(data.get(flag))
        if isinstance(claim, ReturnedCountClaim):
            verdict = CONFIRMED if claim.value == len(items) else CONTRADICTED
            shown_items = view.get(claim.collection) if isinstance(view, dict) else None
            at_least = (
                truncated
                or not result["is_complete"]
                or (shown_items is not None and len(shown_items) != len(items))
            )
        elif flag is None:
            return CheckedClaim(index, UNSUPPORTED, claim)
        elif items:
            verdict = CONTRADICTED
        else:
            verdict = UNRESOLVED if truncated else CONFIRMED

    not_shown = False
    if verdict == CONFIRMED and shown is not None:
        # A NOT_FOUND has no data; the model saw it if the call itself was listed.
        if result["status"] == "NOT_FOUND":
            not_shown = claim.call_ref not in shown
        else:
            not_shown = not _shown_contains(claim, view)
    return CheckedClaim(index, verdict, claim, not_shown, at_least, ingestion_status)


def check_claims(
    raw_claims: Sequence[Any],
    store: ObservationStore,
    shown: Optional[Mapping[str, Any]] = None,
) -> Tuple[CheckedClaim, ...]:
    """Check every claim on its own. `shown` maps call_ref to the data the model was given."""
    checked: List[CheckedClaim] = []
    for index, raw in enumerate(raw_claims):
        claim = parse_claim(raw)
        if claim is None:
            checked.append(CheckedClaim(index, UNSUPPORTED, None))
            continue
        checked.append(_check_one(index, claim, store.get(claim.call_ref), shown))
    return tuple(checked)
