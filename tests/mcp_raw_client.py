"""Newline-delimited JSON-RPC client for MCP protocol tests (standard library only)."""

from __future__ import annotations

from contextlib import suppress
import json
import os
from pathlib import Path
import queue
import subprocess
import sys
import threading
import time

from tests.mcp_fakes import DOMAIN

REPO_ROOT = Path(__file__).resolve().parents[1]
BASE_ARGS = ["--routing-domain-id", DOMAIN, "--dataset-classification", "SYNTHETIC"]
MODERN_META = {
    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
    "io.modelcontextprotocol/clientCapabilities": {},
    "io.modelcontextprotocol/clientInfo": {"name": "raw-test", "version": "1"},
}


class RawClient:
    """Newline-delimited JSON-RPC over a server subprocess, with no SDK in the client."""

    def __init__(self, *extra: str, era: str = "modern", args=None, env=None, module="tests.mcp_fake_server"):
        self.era = era
        self._spawned = time.monotonic()
        self._sent_at = None
        self._ready_after = None
        self._requests = 0
        self._stderr_lock = threading.Lock()
        self._readers: list = []
        self.process = subprocess.Popen(
            [sys.executable, "-m", module, *(BASE_ARGS if args is None else args), *extra],
            cwd=REPO_ROOT,
            env={**os.environ, **(env or {})},
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        # A failed constructor never reaches __exit__, so it cleans up for itself.
        try:
            self.stdout: "queue.Queue[bytes]" = queue.Queue()
            self.stderr_lines: list = []
            self._readers = [
                threading.Thread(target=self._pump, args=(self.process.stdout, self.stdout.put), daemon=True),
                threading.Thread(target=self._pump, args=(self.process.stderr, self._on_stderr), daemon=True),
            ]
            for reader in self._readers:
                reader.start()
            self.received: list = []
            self._next_id = 0
            if era == "legacy":
                self.initialize_result = self.request(
                    "initialize",
                    {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "raw-test", "version": "1"}},
                )
                self.send({"jsonrpc": "2.0", "method": "notifications/initialized"})
            else:
                self.initialize_result = self.request("server/discover", {})
        except BaseException:
            self._abort()
            raise

    @staticmethod
    def _pump(stream, sink) -> None:
        for line in stream:
            sink(line)

    def _abort(self) -> None:
        """Kill the server and end the readers, without replacing the error being raised."""
        for step in (self.process.kill, lambda: self.process.wait(timeout=10), self.process.stdin.close):
            with suppress(Exception):
                step()
        for reader in self._readers:
            with suppress(Exception):
                reader.join(timeout=5)

    def _on_stderr(self, line: bytes) -> None:
        with self._stderr_lock:
            if self._ready_after is None and line.startswith(b"eggia-mcp: ready "):
                self._ready_after = time.monotonic() - self._spawned
            self.stderr_lines.append(line)

    def _phases(self, ready_after) -> str:
        """Where a silent exchange stopped. Counts and times only, never payloads."""
        now = time.monotonic()
        ready = "never" if ready_after is None else f"after {ready_after:.1f}s"
        sent = "never" if self._sent_at is None else f"{now - self._sent_at:.1f}s ago"
        return (
            f"server started {now - self._spawned:.1f}s ago; ready line {ready}; "
            f"requests posted {self._requests}; last send {sent}; "
            f"pipe readers alive {sum(r.is_alive() for r in self._readers)}/{len(self._readers)}"
        )

    def send(self, message) -> None:
        data = message if isinstance(message, bytes) else json.dumps(message).encode("utf-8")
        self.process.stdin.write(data + b"\n")
        self.process.stdin.flush()
        self._sent_at = time.monotonic()

    def post(self, method: str, params: dict) -> int:
        self._next_id += 1
        self._requests += 1
        if self.era == "modern":
            params = {**params, "_meta": MODERN_META}
        self.send({"jsonrpc": "2.0", "id": self._next_id, "method": method, "params": params})
        return self._next_id

    def read(self, timeout: float = 90.0) -> dict:
        try:
            line = self.stdout.get(timeout=timeout)
        except queue.Empty:
            with self._stderr_lock:  # one view, so the two cannot contradict each other
                ready_after, stderr = self._ready_after, self.stderr
            raise AssertionError(
                f"no reply from the MCP server within {timeout}s; "
                f"exit code {self.process.poll()} (None: still running); "
                f"replies received {len(self.received)}; {self._phases(ready_after)}; stderr:\n{stderr[-4000:]}"
            ) from None
        message = json.loads(line)
        assert message["jsonrpc"] == "2.0"
        self.received.append(line.decode("utf-8"))
        return message

    def response(self, request_id: int) -> dict:
        while True:
            message = self.read()
            if message.get("id") == request_id:
                return message

    def request(self, method: str, params: dict) -> dict:
        return self.response(self.post(method, params))

    def call(self, name: str, arguments: dict) -> dict:
        return self.request("tools/call", {"name": name, "arguments": arguments})

    def tool(self, name: str, arguments: dict) -> dict:
        return self.call(name, arguments)["result"]["structuredContent"]

    def close(self) -> int:
        if not self.process.stdin.closed:
            try:
                self.process.stdin.close()
            except OSError:
                pass
        try:
            code = self.process.wait(timeout=90)
        except subprocess.TimeoutExpired:
            self.process.kill()
            raise
        for reader in self._readers:
            reader.join(timeout=5)
        return code

    @property
    def stderr(self) -> str:
        return b"".join(self.stderr_lines).decode("utf-8", "replace")

    def __enter__(self) -> "RawClient":
        return self

    def __exit__(self, *exc) -> None:
        if self.process.poll() is None:
            self.process.kill()
        self.process.wait(timeout=10)
