"""
Provider-neutral local loopback OpenAI-compatible HTTP chat adapter (Phase 7C M5a).

This is the only networking module in `src/agent/`. It connects exclusively to literal
loopback IPv4 (`127.0.0.1`) or IPv6 (`::1`) addresses over plain HTTP using `HTTPConnection`,
with no DNS resolution, no proxies, no redirects, no credentials, no retries, and strict
request/response size and deadline bounds.

Important boundary: a loopback TCP address does NOT prove local inference. A local server
could proxy or forward requests remotely; the operator attests to the server.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from http.client import HTTPConnection, HTTPException
import json
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

from src.agent.models_mock import (
    BAD_RESPONSE,
    CONTEXT_EXCEEDED,
    MAX_REPORTED_TOKENS,
    TIMEOUT,
    UNAVAILABLE,
    ModelError,
    ModelInfo,
    ModelRequest,
    ModelResponse,
)

_ALLOWED_HOSTS = ("127.0.0.1", "::1")
_MAX_SEED = 2**31 - 1
_MAX_NESTING = 20
_READ_CHUNK_BYTES = 4096
_INVALID_CONFIG_MSG = "invalid loopback adapter configuration"
_FIXED_HEADERS = {
    "Content-Type": "application/json",
    "Accept": "application/json",
    "Connection": "close",
}
_CONTEXT_OVERFLOW_MARKERS = (
    "context_length_exceeded",
    "exceed_context_size_error",
    "maximum context length",
    "exceeds the available context size",
)


def _has_control_chars(text: str) -> bool:
    return any(ord(ch) < 0x20 or 0x7F <= ord(ch) <= 0x9F for ch in text)


def _valid_utf8(text: str) -> bool:
    try:
        text.encode("utf-8")
        return True
    except UnicodeEncodeError:
        return False


def _valid_model_id(value: Any) -> bool:
    return (
        type(value) is str
        and len(value) <= 200
        and len(value.strip()) >= 1
        and not _has_control_chars(value)
        and _valid_utf8(value)
    )


def _valid_path(value: Any) -> bool:
    return (
        type(value) is str
        and 1 <= len(value) <= 128
        and value.startswith("/")
        and "//" not in value
        and ".." not in value
        and "?" not in value
        and "#" not in value
        and not any(ch.isspace() or ord(ch) < 0x20 or 0x7F <= ord(ch) <= 0x9F for ch in value)
        and _valid_utf8(value)
    )


def _is_finite_number(value: Any) -> bool:
    return type(value) in (int, float) and -float("inf") < value < float("inf")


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
    if depth > _MAX_NESTING:
        return True
    if isinstance(value, dict):
        return any(_too_deep(item, depth + 1) for item in value.values())
    if isinstance(value, list):
        return any(_too_deep(item, depth + 1) for item in value)
    return False


def _parse_json_bytes(raw: bytes) -> Any:
    try:
        text = raw.decode("utf-8")
        parsed = json.loads(text, object_pairs_hook=_unique_keys, parse_constant=_no_constants)
        if _too_deep(parsed):
            raise ValueError("nested too deeply")
        return parsed
    except (UnicodeDecodeError, ValueError, TypeError, RecursionError):
        raise ModelError(BAD_RESPONSE) from None


def _is_context_overflow_body(raw: bytes) -> bool:
    try:
        parsed = _parse_json_bytes(raw)
    except ModelError:
        return False
    if type(parsed) is not dict:
        return False
    candidates: List[str] = []
    err = parsed.get("error")
    if type(err) is str:
        candidates.append(err)
    elif type(err) is dict:
        for key in ("code", "type", "message"):
            val = err.get(key)
            if type(val) is str:
                candidates.append(val)
    msg = parsed.get("message")
    if type(msg) is str:
        candidates.append(msg)
    for text in candidates:
        lowered = text.lower()
        if any(marker in lowered for marker in _CONTEXT_OVERFLOW_MARKERS):
            return True
    return False


@dataclass(frozen=True)
class LoopbackConfig:
    """Operator-supplied immutable configuration for a local loopback model server."""

    host: str
    port: int
    model_id: str
    context_tokens: int
    path: str = "/v1/chat/completions"
    tokenize_path: Optional[str] = None
    structured_output: bool = False
    disable_reasoning: bool = True
    seed: Optional[int] = None
    connect_timeout_sec: float = 5.0
    max_request_bytes: int = 262_144
    max_response_bytes: int = 131_072

    def __post_init__(self) -> None:
        valid = (
            type(self.host) is str
            and self.host in _ALLOWED_HOSTS
            and type(self.port) is int
            and 1 <= self.port <= 65535
            and _valid_model_id(self.model_id)
            and type(self.context_tokens) is int
            and 1 <= self.context_tokens <= MAX_REPORTED_TOKENS
            and _valid_path(self.path)
            and (self.tokenize_path is None or _valid_path(self.tokenize_path))
            and type(self.structured_output) is bool
            and type(self.disable_reasoning) is bool
            and (self.seed is None or (type(self.seed) is int and 0 <= self.seed <= _MAX_SEED))
            and _is_finite_number(self.connect_timeout_sec)
            and 0.05 <= self.connect_timeout_sec <= 30.0
            and type(self.max_request_bytes) is int
            and 1_024 <= self.max_request_bytes <= 524_288
            and type(self.max_response_bytes) is int
            and 1_024 <= self.max_response_bytes <= 262_144
        )
        if not valid:
            raise ValueError(_INVALID_CONFIG_MSG)


class _ClockValueError(Exception):
    """Wraps a ValueError from an injected clock so HTTP-parsing handlers never mask it."""

    def __init__(self, original: ValueError) -> None:
        super().__init__()
        self.original = original


def _read_clock_raw(clock: Callable[[], float]) -> float:
    now = clock()
    if not _is_finite_number(now):
        raise ValueError("clock must return a finite number")
    return float(now)


def _read_clock_guarded(clock: Callable[[], float]) -> float:
    try:
        return _read_clock_raw(clock)
    except ValueError as exc:
        raise _ClockValueError(exc) from None


class _DeadlineReader:
    """Pure-Python buffered socket reader enforcing an absolute monotonic deadline on every recv."""

    def __init__(
        self,
        sock: Any,
        deadline: float,
        clock: Callable[[], float],
        on_close: Callable[[], None],
    ) -> None:
        self._sock = sock
        self._deadline = deadline
        self._clock = clock
        self._on_close = on_close
        self._buf = bytearray()
        self._closed = False

    def _recv_more(self, size: int = _READ_CHUNK_BYTES) -> bytes:
        remaining = self._deadline - _read_clock_guarded(self._clock)
        if remaining <= 0:
            raise TimeoutError()
        self._sock.settimeout(remaining)
        data = self._sock.recv(size)
        if self._deadline - _read_clock_guarded(self._clock) <= 0:
            raise TimeoutError()
        return data

    def readline(self, limit: int = -1) -> bytes:
        if self._closed or limit == 0:
            return b""
        while True:
            search_end = len(self._buf) if limit < 0 else min(len(self._buf), limit)
            nl = self._buf.find(b"\n", 0, search_end)
            if nl != -1:
                out = bytes(self._buf[: nl + 1])
                del self._buf[: nl + 1]
                return out
            if limit >= 0 and len(self._buf) >= limit:
                out = bytes(self._buf[:limit])
                del self._buf[:limit]
                return out
            chunk = self._recv_more(_READ_CHUNK_BYTES)
            if not chunk:
                out = bytes(self._buf)
                self._buf.clear()
                return out
            self._buf.extend(chunk)

    def read1(self, size: int = -1) -> bytes:
        if self._closed or size == 0:
            return b""
        if self._buf:
            n = len(self._buf) if size < 0 else min(len(self._buf), size)
            out = bytes(self._buf[:n])
            del self._buf[:n]
            return out
        to_recv = _READ_CHUNK_BYTES if size < 0 else min(size, _READ_CHUNK_BYTES)
        return self._recv_more(to_recv)

    def read(self, size: int = -1) -> bytes:
        if self._closed or size == 0:
            return b""
        if size < 0:
            while True:
                chunk = self._recv_more(_READ_CHUNK_BYTES)
                if not chunk:
                    break
                self._buf.extend(chunk)
            out = bytes(self._buf)
            self._buf.clear()
            return out
        while len(self._buf) < size:
            chunk = self._recv_more(min(_READ_CHUNK_BYTES, size - len(self._buf)))
            if not chunk:
                break
            self._buf.extend(chunk)
        out = bytes(self._buf[:size])
        del self._buf[:size]
        return out

    def readinto(self, buf: Any) -> int:
        if self._closed:
            return 0
        data = self.read1(len(buf))
        n = len(data)
        if n:
            buf[:n] = data
        return n

    def flush(self) -> None:
        return None

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            self._on_close()

    @property
    def closed(self) -> bool:
        return self._closed


class _DeadlineSocket:
    """Wraps a connected socket to enforce an absolute monotonic deadline on sends and reads."""

    def __init__(self, sock: Any, deadline: float, clock: Callable[[], float]) -> None:
        self._sock = sock
        self._deadline = deadline
        self._clock = clock
        self._refs = 1
        self._closed = False

    def _apply(self) -> None:
        remaining = self._deadline - _read_clock_guarded(self._clock)
        if remaining <= 0:
            raise TimeoutError()
        self._sock.settimeout(remaining)

    def _release(self) -> None:
        self._refs -= 1
        if self._refs <= 0:
            self._sock.close()

    def makefile(self, mode: str = "rb", buffering: Optional[int] = None) -> _DeadlineReader:
        self._apply()
        self._refs += 1
        return _DeadlineReader(self._sock, self._deadline, self._clock, self._release)

    def sendall(self, data: Any, *args: Any) -> None:
        view = memoryview(data)
        total = len(view)
        sent = 0
        while sent < total:
            self._apply()
            n = self._sock.send(view[sent : sent + _READ_CHUNK_BYTES], *args)
            if n <= 0:
                raise OSError("socket connection broken")
            sent += n
            if self._deadline - _read_clock_guarded(self._clock) <= 0:
                raise TimeoutError()

    def send(self, data: Any, *args: Any) -> Any:
        self._apply()
        n = self._sock.send(data, *args)
        if self._deadline - _read_clock_guarded(self._clock) <= 0:
            raise TimeoutError()
        return n

    def settimeout(self, value: Optional[float]) -> None:
        self._sock.settimeout(value)

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            self._release()


class LoopbackChatAdapter:
    """Minimal local loopback OpenAI-compatible chat completions adapter."""

    def __init__(
        self,
        config: LoopbackConfig,
        *,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if type(config) is not LoopbackConfig:
            raise ValueError(_INVALID_CONFIG_MSG)
        self._config = config
        self._clock = clock

    def describe(self) -> ModelInfo:
        return ModelInfo(
            model_id=self._config.model_id,
            locality="LOOPBACK",
            context_tokens=self._config.context_tokens,
            structured_output=self._config.structured_output,
        )

    def _remaining(self, deadline: float) -> float:
        remaining = deadline - _read_clock_raw(self._clock)
        if remaining <= 0:
            raise ModelError(TIMEOUT)
        return remaining

    def _post_json(
        self,
        path: str,
        payload: Dict[str, Any],
        timeout_sec: float,
        *,
        read_statuses: Tuple[int, ...],
    ) -> Tuple[int, bytes]:
        if not (type(timeout_sec) in (int, float) and 0 < timeout_sec < float("inf")):
            raise ModelError(TIMEOUT)
        try:
            body = json.dumps(payload, ensure_ascii=False, allow_nan=False).encode("utf-8")
        except (TypeError, ValueError, UnicodeEncodeError):
            raise ModelError(BAD_RESPONSE) from None
        if len(body) > self._config.max_request_bytes:
            raise ModelError(CONTEXT_EXCEEDED)

        deadline = _read_clock_raw(self._clock) + timeout_sec
        if not _is_finite_number(deadline):
            raise ValueError("clock deadline must be finite")
        remaining = self._remaining(deadline)
        conn = HTTPConnection(
            self._config.host,
            self._config.port,
            timeout=min(self._config.connect_timeout_sec, remaining),
        )
        raw_sock: Any = None
        response: Any = None
        try:
            conn.connect()
            raw_sock = conn.sock
            remaining = self._remaining(deadline)
            if raw_sock is not None:
                raw_sock.settimeout(remaining)
                conn.sock = _DeadlineSocket(raw_sock, deadline, self._clock)
            conn.request("POST", path, body=body, headers=_FIXED_HEADERS)
            remaining = self._remaining(deadline)
            if raw_sock is not None:
                raw_sock.settimeout(remaining)
            try:
                response = conn.getresponse()
            except _ClockValueError as exc:
                raise exc.original from None
            except ValueError:
                raise ModelError(BAD_RESPONSE) from None
            self._remaining(deadline)
            status = response.status
            if status not in read_statuses:
                return status, b""
            expected_length: Optional[int] = None
            content_length = response.getheader("Content-Length")
            if content_length is not None:
                if response.getheader("Transfer-Encoding") is not None:
                    raise ModelError(BAD_RESPONSE)
                stripped = content_length.strip()
                if not (stripped.isascii() and stripped.isdigit()):
                    raise ModelError(BAD_RESPONSE)
                trimmed = stripped.lstrip("0") or "0"
                if len(trimmed) > 10:
                    raise ModelError(BAD_RESPONSE)
                try:
                    expected_length = int(trimmed)
                except ValueError:
                    raise ModelError(BAD_RESPONSE) from None
                if expected_length > self._config.max_response_bytes:
                    raise ModelError(BAD_RESPONSE)
            buf = bytearray()
            max_bytes = self._config.max_response_bytes
            while True:
                remaining = self._remaining(deadline)
                if response.isclosed():
                    break
                if raw_sock is not None:
                    raw_sock.settimeout(remaining)
                to_read = min(_READ_CHUNK_BYTES, max_bytes - len(buf) + 1)
                try:
                    chunk = response.read1(to_read)
                except _ClockValueError as exc:
                    raise exc.original from None
                except ValueError:
                    raise ModelError(BAD_RESPONSE) from None
                if not chunk:
                    self._remaining(deadline)
                    break
                buf.extend(chunk)
                if len(buf) > max_bytes:
                    raise ModelError(BAD_RESPONSE)
            if expected_length is not None and len(buf) != expected_length:
                raise ModelError(BAD_RESPONSE)
            return status, bytes(buf)
        except _ClockValueError as exc:
            raise exc.original from None
        except ModelError:
            raise
        except TimeoutError:
            raise ModelError(TIMEOUT) from None
        except HTTPException:
            raise ModelError(BAD_RESPONSE) from None
        except OSError:
            raise ModelError(UNAVAILABLE) from None
        finally:
            if response is not None:
                try:
                    response.close()
                except Exception:
                    pass
            try:
                conn.close()
            except Exception:
                pass
            if raw_sock is not None:
                try:
                    raw_sock.close()
                except Exception:
                    pass

    def complete(self, request: ModelRequest, timeout_sec: float) -> ModelResponse:
        if type(request) is not ModelRequest:
            raise ModelError(BAD_RESPONSE)
        system_prompt = asdict(request)["system"]
        payload: Dict[str, Any] = {
            "model": self._config.model_id,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": request.user},
            ],
            "max_tokens": request.max_output_tokens,
            "temperature": request.temperature,
            "stream": False,
        }
        effective_seed = request.seed if request.seed is not None else self._config.seed
        if effective_seed is not None:
            payload["seed"] = effective_seed
        if request.response_schema is not None:
            payload["response_format"] = {
                "type": "json_schema",
                "json_schema": {
                    "name": "investigation_action",
                    "strict": True,
                    "schema": request.response_schema,
                },
            }
        if self._config.disable_reasoning:
            payload["chat_template_kwargs"] = {"enable_thinking": False}

        status, raw_body = self._post_json(
            self._config.path,
            payload,
            timeout_sec,
            read_statuses=(200, 400, 413, 422),
        )
        if 300 <= status < 400:
            raise ModelError(BAD_RESPONSE)
        if status in (400, 413, 422):
            if _is_context_overflow_body(raw_body):
                raise ModelError(CONTEXT_EXCEEDED)
            raise ModelError(BAD_RESPONSE)
        if status in (429, 502, 503, 504):
            raise ModelError(UNAVAILABLE)
        if status != 200:
            raise ModelError(BAD_RESPONSE)

        data = _parse_json_bytes(raw_body)
        if type(data) is not dict:
            raise ModelError(BAD_RESPONSE)
        choices = data.get("choices")
        if type(choices) is not list or not choices:
            raise ModelError(BAD_RESPONSE)
        first = choices[0]
        if type(first) is not dict:
            raise ModelError(BAD_RESPONSE)
        message = first.get("message")
        if type(message) is not dict:
            raise ModelError(BAD_RESPONSE)
        content = message.get("content")
        finish_reason = first.get("finish_reason")
        if type(content) is not str or type(finish_reason) is not str:
            raise ModelError(BAD_RESPONSE)

        input_tokens: Optional[int] = None
        output_tokens: Optional[int] = None
        usage = data.get("usage")
        if usage is not None:
            if type(usage) is not dict:
                raise ModelError(BAD_RESPONSE)
            prompt_tokens = usage.get("prompt_tokens")
            completion_tokens = usage.get("completion_tokens")
            total_tokens = usage.get("total_tokens")
            for count in (prompt_tokens, completion_tokens, total_tokens):
                if count is not None and not (
                    type(count) is int and 0 <= count <= MAX_REPORTED_TOKENS
                ):
                    raise ModelError(BAD_RESPONSE)
            reasoning_tokens: Optional[int] = None
            details = usage.get("completion_tokens_details")
            if details is not None:
                if type(details) is not dict:
                    raise ModelError(BAD_RESPONSE)
                reasoning_tokens = details.get("reasoning_tokens")
                if reasoning_tokens is not None and not (
                    type(reasoning_tokens) is int
                    and 0 <= reasoning_tokens <= MAX_REPORTED_TOKENS
                ):
                    raise ModelError(BAD_RESPONSE)

            if total_tokens is not None:
                if prompt_tokens is not None and completion_tokens is not None:
                    effective_out = (
                        max(completion_tokens, reasoning_tokens)
                        if reasoning_tokens is not None
                        else completion_tokens
                    )
                    if prompt_tokens + effective_out != total_tokens:
                        raise ModelError(BAD_RESPONSE)
                    input_tokens = prompt_tokens
                    output_tokens = effective_out
                elif prompt_tokens is not None:
                    derived_out = total_tokens - prompt_tokens
                    if derived_out < 0 or (
                        reasoning_tokens is not None and derived_out < reasoning_tokens
                    ):
                        raise ModelError(BAD_RESPONSE)
                    input_tokens = prompt_tokens
                    output_tokens = derived_out
                elif completion_tokens is not None:
                    if reasoning_tokens is not None and reasoning_tokens > completion_tokens:
                        raise ModelError(BAD_RESPONSE)
                    derived_in = total_tokens - completion_tokens
                    if derived_in < 0:
                        raise ModelError(BAD_RESPONSE)
                    input_tokens = derived_in
                    output_tokens = completion_tokens
                else:
                    raise ModelError(BAD_RESPONSE)
            else:
                input_tokens = prompt_tokens
                if completion_tokens is not None:
                    output_tokens = (
                        max(completion_tokens, reasoning_tokens)
                        if reasoning_tokens is not None
                        else completion_tokens
                    )
                elif reasoning_tokens is not None and reasoning_tokens > 0:
                    output_tokens = reasoning_tokens
                else:
                    output_tokens = None

        return ModelResponse(
            text=content,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            finish_reason=finish_reason,
        )

    def count_tokens(self, request: ModelRequest, timeout_sec: float) -> Optional[int]:
        if self._config.tokenize_path is None:
            return None
        if type(request) is not ModelRequest:
            raise ModelError(BAD_RESPONSE)
        system_prompt = asdict(request)["system"]
        payload = {"content": f"{system_prompt}\n{request.user}"}
        status, raw_body = self._post_json(
            self._config.tokenize_path,
            payload,
            timeout_sec,
            read_statuses=(200, 400, 413, 422),
        )
        if status in (404, 405, 501):
            return None
        if 300 <= status < 400:
            raise ModelError(BAD_RESPONSE)
        if status in (400, 413, 422):
            if _is_context_overflow_body(raw_body):
                raise ModelError(CONTEXT_EXCEEDED)
            raise ModelError(BAD_RESPONSE)
        if status in (429, 502, 503, 504):
            raise ModelError(UNAVAILABLE)
        if status != 200:
            raise ModelError(BAD_RESPONSE)

        data = _parse_json_bytes(raw_body)
        if type(data) is not dict:
            raise ModelError(BAD_RESPONSE)
        if "tokens" in data:
            tokens = data["tokens"]
            if type(tokens) is not list:
                raise ModelError(BAD_RESPONSE)
            count = len(tokens)
        elif "count" in data:
            count = data["count"]
            if type(count) is not int:
                raise ModelError(BAD_RESPONSE)
        else:
            raise ModelError(BAD_RESPONSE)
        if not (0 < count <= MAX_REPORTED_TOKENS):
            raise ModelError(BAD_RESPONSE)
        return count
