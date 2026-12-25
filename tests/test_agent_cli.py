"""The Phase 7C command line: refusals, output files and its import boundary."""

from __future__ import annotations

import ast
from contextlib import contextmanager
import json
from pathlib import Path
import subprocess
import sys
import tempfile

import pytest

from scripts import run_agent_investigation as cli
from src.agent.budget import Budgets
from src.agent.policies import POLICY_NAMES
from src.agent.runtime import RunConfig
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


def captured_config(monkeypatch, argv) -> object:
    seen = []
    real = cli.run_investigation

    def spy(port, config, policy, model):
        seen.append(config)
        return real(port, config, policy, model)

    monkeypatch.setattr(cli, "run_investigation", spy)
    assert cli.main(argv) == 0
    return seen[0]


@pytest.mark.parametrize(
    ("extra", "profile", "rendering"),
    [([], "metadata", "graph"), (["--disclosure-profile", "network", "--rendering", "flat"], "network", "flat")],
    ids=["defaults", "chosen"],
)
def test_the_run_gets_exactly_the_operators_configuration(opened, capsys, monkeypatch, extra, profile, rendering) -> None:
    config = captured_config(monkeypatch, [*SYNTHETIC, *extra])
    assert config == RunConfig(
        routing_domain_id=DOMAIN,
        seed_event_id=ALERT_ID,
        dataset_classification="SYNTHETIC",
        profile=profile,
        rendering=rendering,
        low_priority_permitted=False,
        budgets=Budgets(),
    )


def test_stdout_carries_the_brief_and_never_the_handle_map(opened, capsys, outside) -> None:
    assert cli.main([*SYNTHETIC, "--handle-map-file", str(outside / "map.json")]) == 0
    text = capsys.readouterr().out
    assert set(json.loads(text)) == {"brief", "claimcheck", "content_sha256"}
    assert ALERT_ID not in text


def test_library_records_never_reach_stderr() -> None:
    program = (
        "import logging, warnings\n"
        "from scripts.run_agent_investigation import main\n"
        "main(['--routing-domain-id', 'd', '--event-id', 'e'])\n"
        "logging.getLogger('neo4j.notifications').warning('MATCH secret')\n"
        "warnings.warn('secret warning')\n"
    )
    done = subprocess.run(
        [sys.executable, "-c", program], cwd=cli.REPO_ROOT, capture_output=True, timeout=120, check=True
    )
    assert done.stderr == b""


def test_a_link_into_the_repository_is_resolved_before_the_check(opened, capsys, outside, monkeypatch) -> None:
    # A stand-in repository, so no link ever points at the real one.
    target = outside / "repo" / "docs"
    target.mkdir(parents=True)
    monkeypatch.setattr(cli, "REPO_ROOT", outside / "repo")
    link = outside / "link"
    if sys.platform == "win32":
        import _winapi  # a junction needs no privilege, unlike a symbolic link

        _winapi.CreateJunction(str(target), str(link))
    else:
        link.symlink_to(target, target_is_directory=True)
    try:
        assert cli.main([*SYNTHETIC, "--handle-map-file", str(link / "map.json")]) == 2
        assert opened == [] and list(target.iterdir()) == []
    finally:
        link.rmdir() if sys.platform == "win32" else link.unlink()


@pytest.mark.parametrize("target", [str(cli.REPO_ROOT) + ":stream.txt", "stream"])
def test_a_stream_name_is_refused(opened, capsys, outside, target) -> None:
    path = str(outside / "a.json") + ":b" if target == "stream" else target
    assert cli.main([*SYNTHETIC, "--handle-map-file", path]) == 2
    assert opened == []


@pytest.mark.parametrize("option", ["--trace-dir", "--handle-map-file"])
def test_a_missing_directory_is_refused_before_the_database(opened, capsys, outside, option) -> None:
    missing = outside / "no-such" / ("x" if option == "--handle-map-file" else "")
    assert cli.main([*SYNTHETIC, option, str(missing)]) == 2
    assert opened == []


def test_a_trace_file_with_other_contents_is_not_reported_as_this_run(opened, capsys, outside) -> None:
    arguments = [*SYNTHETIC, "--trace-dir", str(outside)]
    assert cli.main(arguments) == 0
    name = json.loads(capsys.readouterr().out)["trace_file"]
    (outside / name).write_text("partial", encoding="utf-8")
    assert cli.main(arguments) == 2
    output = json.loads(capsys.readouterr().out)
    assert output["error_code"] == "OUTPUT_WRITE_FAILED" and "trace_file" not in output
    assert output["brief"]["final_disposition"] == "INVESTIGATE_FURTHER"


def test_an_aborted_run_exits_with_one(monkeypatch, capsys) -> None:
    @contextmanager
    def empty_port():
        yield FakePort()

    monkeypatch.setattr(cli, "open_investigation_read_port", empty_port)
    arguments = [*SYNTHETIC]
    arguments[arguments.index(ALERT_ID)] = "no-such-alert"
    assert cli.main(arguments) == 1


# -- H1-5: Closeout low findings ----------------------------------------------


def test_h1_5_handle_map_never_enters_stdout_on_output_write_failed(opened, capsys, outside, monkeypatch) -> None:
    from tests.mcp_fakes import DST_IP, FLOW_ID, SRC_IP

    def fail_write(path, text):
        raise OSError("disk full")

    monkeypatch.setattr(cli, "_write_new", fail_write)
    mapping = outside / "map.json"
    assert cli.main([*SYNTHETIC, "--handle-map-file", str(mapping)]) == 2
    out = capsys.readouterr().out
    output = json.loads(out)
    assert output["error_code"] == "OUTPUT_WRITE_FAILED"
    assert "handle_map" not in output
    for secret in (ALERT_ID, FLOW_ID, SRC_IP, DST_IP, DOMAIN):
        assert secret not in out


def test_h1_5_invalid_utf8_existing_trace_file_triggers_output_write_failed(opened, capsys, outside) -> None:
    arguments = [*SYNTHETIC, "--trace-dir", str(outside)]
    assert cli.main(arguments) == 0
    name = json.loads(capsys.readouterr().out)["trace_file"]
    (outside / name).write_bytes(b"\xff\xfe")
    assert cli.main(arguments) == 2
    output = json.loads(capsys.readouterr().out)
    assert output["error_code"] == "OUTPUT_WRITE_FAILED"
    assert "trace_file" not in output
    assert output["brief"]["final_disposition"] == "INVESTIGATE_FURTHER"


@pytest.mark.parametrize(
    ("option", "target"),
    [
        ("--handle-map-file", "repo_ads"),
        ("--trace-dir", "repo_ads"),
        ("--handle-map-file", "outside_ads"),
    ],
)
def test_h1_5_ads_dollar_data_paths_refused_without_traceback(opened, capsys, outside, option, target) -> None:
    path = f"{cli.REPO_ROOT}::$DATA" if target == "repo_ads" else f"{outside / 'a.json'}::$DATA"
    assert cli.main([*SYNTHETIC, option, path]) == 2
    captured = capsys.readouterr()
    assert json.loads(captured.out)["error_code"] == "INVALID_INPUT"
    assert "Traceback" not in captured.out + captured.err
    assert opened == []
