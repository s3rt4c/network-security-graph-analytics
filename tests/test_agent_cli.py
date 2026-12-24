"""The Phase 7C command line: refusals, output files and its import boundary."""

from __future__ import annotations

import ast
from contextlib import contextmanager
import json
from pathlib import Path
import tempfile

import pytest

from scripts import run_agent_investigation as cli
from src.agent.policies import POLICY_NAMES
from tests.mcp_fakes import ALERT_ID, DOMAIN, FakePort

BASE = ["--routing-domain-id", DOMAIN, "--event-id", ALERT_ID]
SYNTHETIC = [*BASE, "--dataset-classification", "SYNTHETIC"]


@pytest.fixture(autouse=True)
def keep_logging(monkeypatch):
    """The CLI silences libraries for its whole process; keep that out of other tests."""
    monkeypatch.setattr(cli, "_silence_libraries", lambda: None)


@pytest.fixture
def opened(monkeypatch):
    """Replace the database port; records every time it is opened."""
    opens = []

    @contextmanager
    def fake_port():
        opens.append(1)
        yield FakePort(edge_count=1)

    monkeypatch.setattr(cli, "open_investigation_read_port", fake_port)
    return opens


@pytest.mark.parametrize(
    "extra",
    [[], ["--dataset-classification", "RESTRICTED"], ["--dataset-classification", "PUBLIC"],
     ["--dataset-classification", "synthetic"]],
    ids=["default", "restricted", "public", "lower-case"],
)
def test_anything_but_synthetic_is_refused_before_the_database_is_opened(opened, capsys, extra) -> None:
    assert cli.main([*BASE, *extra]) == 2
    assert opened == []
    assert json.loads(capsys.readouterr().out)["error_code"] == "DATASET_NOT_PERMITTED"


@pytest.mark.parametrize("policy", POLICY_NAMES)
def test_every_policy_runs_and_never_reaches_low_priority(opened, capsys, policy) -> None:
    assert cli.main([*SYNTHETIC, "--policy", policy]) == 0
    brief = json.loads(capsys.readouterr().out)["brief"]
    assert brief["final_disposition"] != "LOW_PRIORITY_REVIEW"


def test_no_option_enables_low_priority_or_a_real_model() -> None:
    options = {o for action in cli.build_arg_parser()._actions for o in action.option_strings}
    assert options == {
        "-h", "--help", "--routing-domain-id", "--event-id", "--dataset-classification",
        "--disclosure-profile", "--policy", "--rendering", "--trace-dir", "--handle-map-file",
    }


def test_nothing_is_written_unless_asked(opened, capsys, monkeypatch) -> None:
    written = []
    monkeypatch.setattr(cli, "_write_new", lambda path, text: written.append(path))
    assert cli.main(SYNTHETIC) == 0
    assert written == []


@pytest.fixture
def outside():
    """A directory outside the repository (pytest's own basetemp is inside it)."""
    with tempfile.TemporaryDirectory() as path:
        yield Path(path)


def test_trace_and_handle_map_are_separate_files(opened, capsys, outside) -> None:
    mapping = outside / "map.json"
    arguments = [*SYNTHETIC, "--trace-dir", str(outside), "--handle-map-file", str(mapping)]
    assert cli.main(arguments) == 0
    output = json.loads(capsys.readouterr().out)
    trace = (outside / output["trace_file"]).read_text(encoding="utf-8")
    assert json.loads(trace.splitlines()[0])["content_sha256"] == output["content_sha256"]
    handles = json.loads(mapping.read_text(encoding="utf-8"))
    assert ALERT_ID in handles.values()
    assert ALERT_ID not in trace and DOMAIN not in trace
    # A second run keeps the same trace and refuses to overwrite the map.
    assert cli.main(arguments) == 2
    assert json.loads(mapping.read_text(encoding="utf-8")) == handles


@pytest.mark.parametrize(
    "option",
    [
        ["--trace-dir", str(cli.REPO_ROOT)],
        ["--trace-dir", str(cli.REPO_ROOT / "docs")],
        ["--trace-dir", "docs"],
        ["--handle-map-file", str(cli.REPO_ROOT / "docs" / "map.json")],
        ["--handle-map-file", "map.json"],
    ],
    ids=["root", "subdirectory", "relative-dir", "map", "relative-map"],
)
def test_output_inside_the_repository_is_refused(opened, capsys, monkeypatch, option) -> None:
    monkeypatch.chdir(cli.REPO_ROOT)
    assert cli.main([*SYNTHETIC, *option]) == 2
    assert opened == []


def test_an_unexpected_error_prints_no_detail(monkeypatch, capsys) -> None:
    @contextmanager
    def broken():
        raise RuntimeError("bolt://secret-host:7687 password=hunter2")
        yield

    monkeypatch.setattr(cli, "open_investigation_read_port", broken)
    assert cli.main(SYNTHETIC) == 2
    captured = capsys.readouterr()
    assert "secret-host" not in captured.out + captured.err
    assert "hunter2" not in captured.out + captured.err


ALLOWED_IMPORTS = {
    "__future__", "argparse", "json", "logging", "os", "pathlib", "typing", "warnings",
    "src.agent.context", "src.agent.models_mock", "src.agent.policies", "src.agent.runtime",
    "src.investigation.errors", "src.investigation.mcp_disclosure", "src.investigation.neo4j_adapter",
}


def test_the_cli_has_one_write_point_and_only_the_port_factory() -> None:
    tree = ast.parse((cli.REPO_ROOT / "scripts" / "run_agent_investigation.py").read_text(encoding="utf-8"))
    opens, os_uses = [], []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            assert {a.name for a in node.names} <= ALLOWED_IMPORTS
        elif isinstance(node, ast.ImportFrom):
            assert node.module in ALLOWED_IMPORTS and node.level == 0
            if node.module == "src.investigation.neo4j_adapter":
                assert [a.name for a in node.names] == ["open_investigation_read_port"]
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "open":
            opens.append(ast.literal_eval(node.args[1]))
        elif isinstance(node, ast.Attribute):
            assert node.attr not in {"write_text", "write_bytes", "unlink", "rename", "replace", "mkdir"}
            if isinstance(node.value, ast.Name) and node.value.id == "os":
                os_uses.append(node.attr)
    assert opens == ["x"]
    assert os_uses == ["path"]
