"""
Launch the real MCP server entry point over the synthetic in-memory port (no Neo4j).

Test-only: `python -m tests.mcp_fake_server <server arguments>`. Requires the MCP SDK.
"""

from __future__ import annotations

from contextlib import contextmanager
import logging
import os
import sys
import warnings

from src.investigation import mcp_server
from tests.mcp_fakes import DOMAIN, FakePort


class _ChattyPort(FakePort):
    def _special(self, record_id: str) -> None:
        if record_id == "print":
            print("STRAY-PRINT", flush=True)
        if record_id == "noisy":
            # What the database driver and SDK do on their own with real data.
            for name in ("neo4j", "neo4j.notifications", "mcp.server.lowlevel.server", "other.library", ""):
                logging.getLogger(name).error("LIBRARY-NOISE %s", name)
            warnings.warn("LIBRARY-NOISE warning")
        super()._special(record_id)


@contextmanager
def _fake_port(**_: object):
    yield _ChattyPort(
        hostile=os.environ.get("FAKE_HOSTILE") == "1",
        domain=os.environ.get("FAKE_DOMAIN", DOMAIN),
        slow_sec=float(os.environ.get("FAKE_SLOW_SEC", "1.0")),
    )


if __name__ == "__main__":
    mcp_server.open_investigation_read_port = _fake_port
    raise SystemExit(mcp_server.main(sys.argv[1:]))
