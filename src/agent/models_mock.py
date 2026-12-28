"""
Model adapter contract and the scripted stand-in used in Phase 7C.

No real model, runtime or provider SDK exists here. An adapter returns text only: it
never executes a tool and never retries. The runtime parses and validates the text.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Protocol, Sequence, Union

TIMEOUT = "TIMEOUT"
UNAVAILABLE = "UNAVAILABLE"
CONTEXT_EXCEEDED = "CONTEXT_EXCEEDED"
BAD_RESPONSE = "BAD_RESPONSE"
MAX_REPORTED_TOKENS = 10_000_000


class ModelError(Exception):
    """A fixed adapter error code. Never carries provider text."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class ModelInfo:
    model_id: str
    locality: str  # IN_PROCESS, LOOPBACK or REMOTE, as declared and not verified
    context_tokens: int
    structured_output: bool = False


@dataclass(frozen=True)
class ModelRequest:
    system: str
    user: str
    max_output_tokens: int
    submit_only: bool
    temperature: int = 0
    response_schema: Optional[Dict[str, Any]] = None
    seed: Optional[int] = None


@dataclass(frozen=True)
class ModelResponse:
    text: str
    input_tokens: Optional[int] = None
    output_tokens: Optional[int] = None
    finish_reason: str = "stop"
    reasoning_tokens: Optional[int] = None
    text_tokens: Optional[int] = None
    total_tokens: Optional[int] = None


class ModelAdapter(Protocol):
    def describe(self) -> ModelInfo: ...

    def complete(self, request: ModelRequest, timeout_sec: float) -> ModelResponse: ...

    def count_tokens(self, request: ModelRequest, timeout_sec: float) -> Optional[int]: ...


Reply = Union[str, ModelResponse, ModelError, Callable[[ModelRequest], str]]


class ScriptedModel:
    """Replays a fixed list of replies and keeps every request for assertions."""

    def __init__(self, replies: Sequence[Reply], *, context_tokens: int = 32_000) -> None:
        self._replies: List[Reply] = list(replies)
        self._context_tokens = context_tokens
        self.requests: List[ModelRequest] = []
        self.timeouts: List[float] = []

    def describe(self) -> ModelInfo:
        return ModelInfo("scripted", "IN_PROCESS", self._context_tokens)

    def complete(self, request: ModelRequest, timeout_sec: float) -> ModelResponse:
        self.requests.append(request)
        self.timeouts.append(timeout_sec)
        if not self._replies:
            raise ModelError(UNAVAILABLE)
        reply = self._replies.pop(0)
        if isinstance(reply, ModelError):
            raise reply
        if callable(reply):
            reply = reply(request)
        return reply if isinstance(reply, ModelResponse) else ModelResponse(reply)

    def count_tokens(self, request: ModelRequest, timeout_sec: float) -> Optional[int]:
        return None
