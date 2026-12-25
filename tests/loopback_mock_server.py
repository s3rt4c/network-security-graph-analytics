"""Isolated stdlib loopback HTTP mock server for Phase 7C M5a tests."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import socket
import threading
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple, Union


def ipv6_loopback_available() -> bool:
    """Return True if the host can bind an IPv6 loopback socket."""
    if not socket.has_ipv6:
        return False
    sock = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    try:
        sock.bind(("::1", 0))
        return True
    except OSError:
        return False
    finally:
        sock.close()


def unused_loopback_port() -> int:
    """Allocate and immediately release a local port on 127.0.0.1."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])
    finally:
        sock.close()


def chat_response(
    content: str,
    *,
    prompt_tokens: Optional[int] = 100,
    completion_tokens: Optional[int] = 40,
    finish_reason: str = "stop",
    reasoning_tokens: Optional[int] = None,
    include_usage: bool = True,
) -> Dict[str, Any]:
    """Build a minimal OpenAI-compatible chat completion JSON object."""
    payload: Dict[str, Any] = {
        "id": "chatcmpl-mock",
        "object": "chat.completion",
        "choices": [
            {
                "index": 0,
                "message": {"role": "assistant", "content": content},
                "finish_reason": finish_reason,
            }
        ],
    }
    if include_usage:
        usage: Dict[str, Any] = {
            "prompt_tokens": prompt_tokens,
            "completion_tokens": completion_tokens,
        }
        if reasoning_tokens is not None:
            usage["completion_tokens_details"] = {"reasoning_tokens": reasoning_tokens}
        payload["usage"] = usage
    return payload


class _IPv6ThreadingHTTPServer(ThreadingHTTPServer):
    address_family = socket.AF_INET6


ReplySpec = Union[str, Dict[str, Any], Callable[[Dict[str, Any]], Union[str, Dict[str, Any]]]]
CustomHandler = Callable[[BaseHTTPRequestHandler, str, Dict[str, str], bytes], None]


class LocalMockModelServer:
    """Context-managed loopback-only HTTP server with deterministic cleanup."""

    def __init__(
        self,
        replies: Sequence[ReplySpec] = (),
        *,
        host: str = "127.0.0.1",
        tokenize_handler: Optional[Callable[[Dict[str, Any]], Tuple[int, Dict[str, Any]]]] = None,
        custom_handler: Optional[CustomHandler] = None,
    ) -> None:
        if host not in ("127.0.0.1", "::1"):
            raise ValueError("mock server only binds to literal loopback")
        self.host = host
        self._replies = list(replies)
        self._tokenize_handler = tokenize_handler
        self._custom_handler = custom_handler
        self._lock = threading.Lock()
        self.requests: List[Dict[str, Any]] = []
        self._httpd: Optional[ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None
        self.port: int = 0

    def _make_handler(self) -> type[BaseHTTPRequestHandler]:
        server = self

        class _Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def do_POST(self) -> None:  # noqa: N802
                length_header = self.headers.get("Content-Length")
                length = int(length_header) if length_header and length_header.isdigit() else 0
                raw_body = self.rfile.read(length) if length > 0 else b""
                headers = {k.lower(): v for k, v in self.headers.items()}
                try:
                    parsed = json.loads(raw_body.decode("utf-8")) if raw_body else None
                except (UnicodeDecodeError, ValueError):
                    parsed = None
                with server._lock:
                    server.requests.append(
                        {
                            "path": self.path,
                            "headers": headers,
                            "raw_body": raw_body,
                            "json": parsed,
                        }
                    )

                if server._custom_handler is not None:
                    server._custom_handler(self, self.path, headers, raw_body)
                    return

                if self.path == "/tokenize":
                    if server._tokenize_handler is None:
                        self._send_json(404, {"error": "not found"})
                        return
                    status, body_obj = server._tokenize_handler(parsed or {})
                    self._send_json(status, body_obj)
                    return

                with server._lock:
                    if not server._replies:
                        reply_spec: Optional[ReplySpec] = None
                    else:
                        reply_spec = server._replies.pop(0)
                if reply_spec is None:
                    self._send_json(503, {"error": "no scripted replies left"})
                    return
                if callable(reply_spec):
                    resolved = reply_spec(parsed or {})
                else:
                    resolved = reply_spec
                if isinstance(resolved, str):
                    self._send_json(200, chat_response(resolved))
                else:
                    self._send_json(200, resolved)

            def _send_json(self, status: int, obj: Dict[str, Any]) -> None:
                data = json.dumps(obj).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(data)

        return _Handler

    def __enter__(self) -> "LocalMockModelServer":
        cls = _IPv6ThreadingHTTPServer if self.host == "::1" else ThreadingHTTPServer
        httpd = cls((self.host, 0), self._make_handler())
        httpd.daemon_threads = True
        self._httpd = httpd
        self.port = int(httpd.server_address[1])
        self._thread = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None
        if self._thread is not None:
            self._thread.join(timeout=5.0)
            self._thread = None
