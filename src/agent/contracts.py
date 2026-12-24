"""
Model action, claim and hypothesis contracts, and the strict parser for model output.

The outer action is validated strictly: anything else is rejected for repair. Claims are
validated one by one later, so one bad claim never hides the others.
"""

from __future__ import annotations

from enum import Enum
import json
from typing import Annotated, Any, Dict, List, Literal, Optional, Union

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from src.investigation.models import canonical_json_bytes

MAX_SUBMISSION_CHARS = 10_000
MAX_CLAIMS = 20
MAX_CLAIM_VALUE_CHARS = 600
MAX_HYPOTHESES = 5
MAX_NARRATIVE_CHARS = 2_000
MAX_NESTING = 20


class Disposition(str, Enum):
    ESCALATE_HIGH_PRIORITY = "ESCALATE_HIGH_PRIORITY"
    INVESTIGATE_FURTHER = "INVESTIGATE_FURTHER"
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"
    LOW_PRIORITY_REVIEW = "LOW_PRIORITY_REVIEW"


class InvalidOutput(Exception):
    """Model output that cannot be used. Carries a fixed code, never model text."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


_ShortText = Field(min_length=1, max_length=80)
_Reference = Annotated[str, Field(min_length=1, max_length=80)]
_Missing = Annotated[str, Field(min_length=1, max_length=120)]


class Hypothesis(_Strict):
    id: str = Field(min_length=1, max_length=40)
    statement: str = Field(min_length=1, max_length=300)
    status: Literal["OPEN", "SUPPORTED", "REFUTED", "INCONCLUSIVE"]
    supporting: List[_Reference] = Field(default_factory=list, max_length=4)
    contradicting: List[_Reference] = Field(default_factory=list, max_length=4)
    missing_evidence: List[_Missing] = Field(default_factory=list, max_length=3)
    next_check: str = Field(default="", max_length=200)


class CallTool(_Strict):
    action: Literal["call_tool"]
    tool: str = _ShortText
    arguments: Dict[str, Any]
    hypotheses: List[Hypothesis] = Field(default_factory=list, max_length=1)


class Submit(_Strict):
    action: Literal["submit"]
    proposed_disposition: Literal[
        "ESCALATE_HIGH_PRIORITY",
        "INVESTIGATE_FURTHER",
        "INSUFFICIENT_EVIDENCE",
        "LOW_PRIORITY_REVIEW",
    ]
    confidence: int = Field(ge=0, le=100)
    claims: List[Any] = Field(default_factory=list, max_length=MAX_CLAIMS)
    hypotheses: List[Hypothesis] = Field(default_factory=list, max_length=MAX_HYPOTHESES)
    narrative: str = Field(default="", max_length=MAX_NARRATIVE_CHARS)


class FieldValueClaim(_Strict):
    type: Literal["field_value"]
    call_ref: str = _ShortText
    record: Optional[str] = Field(max_length=80)
    path: str = Field(min_length=1, max_length=120)
    value: Any


class LinkClaim(_Strict):
    type: Literal["link"]
    call_ref: str = _ShortText
    edge: str = _ShortText


class ReturnedCountClaim(_Strict):
    type: Literal["returned_count"]
    call_ref: str = _ShortText
    collection: str = _ShortText
    value: int = Field(ge=0)


class NoRecordClaim(_Strict):
    type: Literal["no_record_observed"]
    call_ref: str = _ShortText
    collection: str = _ShortText


Claim = Union[FieldValueClaim, LinkClaim, ReturnedCountClaim, NoRecordClaim]

_CLAIM_TYPES = {
    "field_value": FieldValueClaim,
    "link": LinkClaim,
    "returned_count": ReturnedCountClaim,
    "no_record_observed": NoRecordClaim,
}


def parse_claim(raw: Any) -> Optional[Claim]:
    """Return the typed claim, or None for anything outside the closed set of claim types."""
    if not isinstance(raw, dict):
        return None
    kind = raw.get("type")
    model = _CLAIM_TYPES.get(kind) if isinstance(kind, str) else None
    if model is None:
        return None
    try:
        claim = model.model_validate(raw)
        if isinstance(claim, FieldValueClaim):
            if len(canonical_json_bytes(claim.value).decode("utf-8")) > MAX_CLAIM_VALUE_CHARS:
                return None
    except (ValidationError, ValueError, TypeError, RecursionError):
        return None
    return claim


def _unique_keys(pairs: List[Any]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("duplicate key")
        out[key] = value
    return out


def _no_constants(_: str) -> Any:
    raise ValueError("non-finite number")


def _too_deep(value: Any, depth: int = 0) -> bool:
    if depth > MAX_NESTING:
        return True
    items = value.values() if isinstance(value, dict) else value
    if isinstance(value, (dict, list)):
        return any(_too_deep(item, depth + 1) for item in items)
    return False


def parse_action(text: str) -> Union[CallTool, Submit]:
    """Parse one model reply. The whole reply must be one JSON action object."""
    if not isinstance(text, str) or len(text) > MAX_SUBMISSION_CHARS:
        raise InvalidOutput("OUTPUT_TOO_LARGE")
    try:
        raw = json.loads(text, object_pairs_hook=_unique_keys, parse_constant=_no_constants)
        if _too_deep(raw):
            raise ValueError("nested too deeply")
        canonical_json_bytes(raw)  # rejects lone surrogates and other unencodable content
    except (ValueError, TypeError, RecursionError):
        raise InvalidOutput("NOT_JSON") from None
    kind = raw.get("action") if isinstance(raw, dict) else None
    model = {"call_tool": CallTool, "submit": Submit}.get(kind) if isinstance(kind, str) else None
    if model is None:
        raise InvalidOutput("UNKNOWN_ACTION")
    try:
        return model.model_validate(raw)
    except ValidationError:
        raise InvalidOutput("SCHEMA") from None
