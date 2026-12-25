"""Hermetic tests for check_context.py: temporary Git repositories, no network."""

import contextlib
import hashlib
import importlib.util
import io
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

SCRIPT = Path(__file__).resolve().parent / "check_context.py"
SPEC = importlib.util.spec_from_file_location("check_context_under_test", SCRIPT)
checker = importlib.util.module_from_spec(SPEC)
sys.dont_write_bytecode = True
SPEC.loader.exec_module(checker)

STATUS = "docs/PROJECT_STATUS.md"
ZERO = "0" * 40
ABSENT = "1" * 40
ENVIRONMENT = None
CHECKER_PATH = "tools/context/check_context.py"
CONFIG_PATH = "tools/context/context-check.json"
# The committed copy has LF endings whatever the checkout did to the script.
CHECKER_TEXT = SCRIPT.read_bytes().replace(b"\r\n", b"\n").decode("utf-8")


def blob_id(text):
    data = text.encode("utf-8")
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


def configuration(pin=None, **changes):
    """The fixture configuration; pin changes the checker entry, changes the rest."""
    config = {
        "schema": 1,
        "checker": {"path": CHECKER_PATH, "version": checker.VERSION, "blob": blob_id(CHECKER_TEXT),
                    **(pin or {})},
        "status_path": STATUS,
        "merge_styles": ["github-merge"],
        "impact_paths": ["src/", "frontend/src/api/types.ts", "compose.yaml", ".env.example",
                         "requirements.txt", "requirements-agent.txt", "requirements-agent.lock"],
        "non_documentation": ["AGENTS.md"],
    }
    config.update(changes)
    return json.dumps(config, indent=2) + "\n"


TRIGGER_FILES = [p for p in json.loads(configuration())["impact_paths"] if not p.endswith("/")]


def setUpModule():
    global ENVIRONMENT
    clean = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    clean.update(
        GIT_CONFIG_GLOBAL=os.devnull,
        GIT_CONFIG_NOSYSTEM="1",
        GIT_AUTHOR_NAME="Test",
        GIT_AUTHOR_EMAIL="test@example.invalid",
        GIT_COMMITTER_NAME="Test",
        GIT_COMMITTER_EMAIL="test@example.invalid",
        GIT_AUTHOR_DATE="2000-01-01T00:00:00Z",
        GIT_COMMITTER_DATE="2000-01-01T00:00:00Z",
    )
    ENVIRONMENT = mock.patch.dict(os.environ, clean, clear=True)
    ENVIRONMENT.start()


def tearDownModule():
    ENVIRONMENT.stop()


def remove_tree(path):
    def retry(function, target, _):
        os.chmod(target, stat.S_IWRITE)
        function(target)

    handler = "onexc" if sys.version_info >= (3, 12) else "onerror"
    shutil.rmtree(path, **{handler: retry})


def review(pr, verdict="PASS", revision=None, scope="FULL", base=None, state=None):
    record = {
        "pr": pr,
        "verdict": verdict,
        "scope": scope,
        "revision_state": state or ("COMMITTED" if revision else "NOT_RECORDED"),
        "revision": revision,
    }
    if base:
        record["base_revision"] = base
    return record


def milestone(ident="m1", prs=(1,), reviews=(), implementation="COMPLETE", state="PENDING", **extra):
    acceptance = {"state": state}
    acceptance.update(extra.pop("acceptance", {}))
    return dict(id=ident, implementation=implementation, prs=list(prs), reviews=list(reviews),
                owner_acceptance=acceptance, **extra)


def document(*milestones):
    body = json.dumps({"schema": 1, "milestones": list(milestones)}, indent=2)
    return f"# Status\n\n```json\n{body}\n```\n"


class Repo:
    def __init__(self, test):
        self.path = Path(tempfile.mkdtemp(prefix="context-check-"))
        test.addCleanup(remove_tree, self.path)
        self.git("init", "-q")
        self.git("symbolic-ref", "HEAD", "refs/heads/main")
        self.root = self.commit("root", {"README.md": "# Root\n", CHECKER_PATH: CHECKER_TEXT,
                                          CONFIG_PATH: configuration()})

    def git(self, *args, data=None):
        done = subprocess.run(["git", *args], cwd=self.path, input=data, capture_output=True, check=True)
        return done.stdout.decode("utf-8").strip()

    def head(self):
        return self.git("rev-parse", "HEAD")

    def commit(self, message, files=None):
        for name, text in (files or {}).items():
            target = self.path / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(text.encode("utf-8"))
            self.git("add", "--", name)
        self.git("commit", "-q", "--allow-empty", "-m", message)
        return self.head()

    def branch(self, name, *changes):
        """Commit each {path: text} on a new branch from HEAD, then return to main."""
        self.git("checkout", "-q", "-b", name)
        shas = [self.commit(f"work {index}", files) for index, files in enumerate(changes)]
        self.git("checkout", "-q", "main")
        return shas

    def merge(self, number, branch):
        self.git("merge", "-q", "--no-ff", "-m", f"Merge pull request #{number} from owner/{branch}", branch)
        return self.head()

    def pull_request(self, number, *changes):
        name = f"pr{number}-{self.head()[:8]}"
        shas = self.branch(name, *(changes or ({f"src/f{number}.py": "x = 1\n"},)))
        self.merge(number, name)
        return shas

    def configure(self, pin=None, **changes):
        return self.commit("chore: configure", {CONFIG_PATH: configuration(pin, **changes)})

    def status(self, *milestones, text=None):
        return self.commit("docs: status", {STATUS: document(*milestones) if text is None else text})

    def index_entry(self, mode, path, content=None, oid=None):
        oid = oid or self.git("hash-object", "-w", "--stdin", data=content.encode("utf-8"))
        self.git("update-index", "--add", "--cacheinfo", f"{mode},{oid},{path}")
        self.git("commit", "-q", "-m", "special entry")


class Case(unittest.TestCase):
    def setUp(self):
        self.repo = Repo(self)

    def run_checker(self, *args, path=None):
        output = io.StringIO()
        previous = os.getcwd()
        os.chdir(path or self.repo.path)
        try:
            with contextlib.redirect_stdout(output):
                code = checker.main(list(args))
        finally:
            os.chdir(previous)
        return code, output.getvalue()

    @staticmethod
    def results(output):
        """Sorted "KIND CODE" of every counted line in text output."""
        return sorted(f"{kind} {code}" for kind, code in
                      re.findall(r"^(FINDING|UNAVAILABLE) ([A-Za-z0-9/]+)", output, re.M))

    def assert_results(self, expected, *args, path=None):
        """Run; expected lists the counted results. Without a range, C6 is implied."""
        code, output = self.run_checker(*args, path=path)
        self.assertEqual(0, code, output)
        if not args:
            expected = [*expected, "UNAVAILABLE C6"]
        self.assertEqual(sorted(expected), self.results(output), output)
        findings = sum(item.startswith("FINDING") for item in expected)
        unavailable = sum(item.startswith("UNAVAILABLE") for item in expected)
        self.assertIn(f"FINDING: {findings}, UNAVAILABLE: {unavailable}, CHECKER_ERROR: 0", output)
        self.assertIn("INCOMPLETE CHECK" if unavailable else "CHECK COMPLETE", output)
        self.assertNotRegex(output, r"(?m)^(Context check: )?PASS")
        return output


class SchemaTests(Case):
    def assert_c1(self, text):
        self.repo.status(text=text)
        output = self.assert_results(["FINDING C1", "UNAVAILABLE C4/C5"])
        return output

    def test_valid_record_is_clean(self):
        self.repo.status(milestone(prs=[], implementation="NOT_STARTED"))
        self.assert_results([])

    def test_missing_document(self):
        self.assert_results(["FINDING C1", "UNAVAILABLE C4/C5"])

    def test_non_regular_document(self):
        self.repo.index_entry("120000", STATUS, content="../README.md")
        self.assert_results(["FINDING C1", "UNAVAILABLE C4/C5"])

    def test_block_count_and_syntax(self):
        valid = document()
        for text in ("# none\n", valid + valid, "```json\n{\n```\n", "```json\nNaN\n```\n",
                     "```json\n" + "[" * 100000 + "\n```\n"):
            with self.subTest(text=text[:30]):
                self.assert_c1(text)

    def test_duplicate_key(self):
        output = self.assert_c1('```json\n{"schema": 1, "schema": 1, "milestones": []}\n```\n')
        self.assertIn("duplicate key", output)

    def test_invalid_values(self):
        sha = "a" * 40
        cases = {
            "unknown key": milestone(colour="red"),
            "bool pr": milestone(prs=[True]),
            "zero pr": milestone(prs=[0]),
            "huge pr": milestone(prs=[10**12]),
            "enum": milestone(implementation="DONE"),
            "unhashable enum": milestone(implementation=[]),
            "pr twice": milestone(prs=[1, 1]),
            "review pr": milestone(reviews=[review(2)]),
            "committed without sha": milestone(reviews=[review(1, state="COMMITTED")]),
            "short sha": milestone(reviews=[review(1, revision="a" * 39)]),
            "upper sha": milestone(reviews=[review(1, revision="A" * 40)]),
            "newline sha": milestone(reviews=[review(1, revision=sha + "\n")]),
            "option as sha": milestone(reviews=[review(1, revision="--upload-pack=touch x")]),
            "symbolic sha": milestone(reviews=[review(1, revision="HEAD")]),
            "uncommitted with revision": milestone(reviews=[review(1, revision=sha, state="UNCOMMITTED")]),
            "base on FULL": milestone(reviews=[review(1, revision=sha, base=sha)]),
            "bad base": milestone(reviews=[review(1, revision=sha, scope="DELTA", base="HEAD")]),
            "accepted bare": milestone(state="ACCEPTED"),
            "rejected bare": milestone(state="REJECTED"),
            "accepted bad date": milestone(
                state="ACCEPTED", acceptance={"date": "2000-02-30", "scope": "s", "evidence": "e"}),
            "accepted no evidence": milestone(state="ACCEPTED", acceptance={"date": "2000-01-01", "scope": "s"}),
        }
        for name, value in cases.items():
            with self.subTest(name):
                self.repo.status(value)
                code, output = self.run_checker()
                self.assertEqual(0, code)
                results = self.results(output)
                self.assertIn("FINDING C1", results)
                self.assertEqual({"FINDING C1", "UNAVAILABLE C4/C5", "UNAVAILABLE C6"}, set(results))
                self.assertNotIn("upload-pack", output)

    def test_schema_must_be_integer_one(self):
        self.assert_c1('```json\n{"schema": true, "milestones": []}\n```\n')

    def test_duplicate_id_and_cross_milestone_pr(self):
        for second in (milestone("m1", prs=[2]), milestone("m2", prs=[1])):
            with self.subTest(second["id"]):
                self.repo.status(milestone("m1", prs=[1]), second)
                self.assert_results(["FINDING C1", "UNAVAILABLE C4/C5"])


class StalenessAndReviewTests(Case):
    def test_merged_pass_with_pending_owner_is_valid(self):
        head, = self.repo.pull_request(1)
        self.repo.status(milestone(reviews=[review(1, revision=head)]))
        output = self.assert_results([])
        self.assertIn("owner acceptance PENDING", output)
        self.assertIn("content identical", output)
        self.assertIn("completeness not verified", output)
        self.assertIn("INFO C5e [m1 PR #1]: pull request head and merge result: content identical", output)

    def test_declared_acceptance_is_not_verified(self):
        head, = self.repo.pull_request(1)
        self.repo.status(milestone(reviews=[review(1, revision=head)], state="ACCEPTED",
                                   acceptance={"date": "2000-01-01", "scope": "s", "evidence": "e"}))
        self.assertIn("ACCEPTED (declared, not verified)", self.assert_results([]))

    def test_accepted_but_incomplete(self):
        self.repo.status(milestone(prs=[], implementation="IN_PROGRESS", state="ACCEPTED",
                                   acceptance={"date": "2000-01-01", "scope": "s", "evidence": "e"}))
        self.assert_results(["FINDING C4b"])

    def test_not_started_with_merged_pr(self):
        head, = self.repo.pull_request(1)
        self.repo.status(milestone(implementation="NOT_STARTED", reviews=[review(1, revision=head)]))
        self.assert_results(["FINDING C4a"])

    def test_multi_pr_milestone_partly_merged(self):
        a, = self.repo.pull_request(1)
        b, = self.repo.pull_request(2)
        self.repo.status(milestone(prs=[1, 2, 3, 4], implementation="IN_PROGRESS",
                                   reviews=[review(1, revision=a), review(2, revision=b)]))
        output = self.assert_results(["UNAVAILABLE C5a", "UNAVAILABLE C5a"])
        self.assertNotIn("C4a", output)

    def test_all_merged_but_in_progress(self):
        a, = self.repo.pull_request(1)
        b, = self.repo.pull_request(2)
        reviews = [review(1, revision=a), review(2, revision=b)]
        self.repo.status(milestone(prs=[1, 2], implementation="IN_PROGRESS", reviews=reviews))
        self.assert_results(["FINDING C4a"])
        self.repo.status(milestone(prs=[1, 2], implementation="IN_PROGRESS", reviews=reviews, open_scope="more"))
        self.assert_results([])

    def test_candidate_evidence(self):
        self.repo.commit("feat: squashed (#1)", {"src/a.py": "a\n"})
        for implementation in ("NOT_STARTED", "IN_PROGRESS"):
            with self.subTest(implementation):
                self.repo.status(milestone(implementation=implementation))
                self.assert_results(["UNAVAILABLE C4a", "UNAVAILABLE C5a"])

    def test_mixed_evidence(self):
        head, = self.repo.pull_request(1)
        self.repo.commit("feat: squashed (#2)", {"src/b.py": "b\n"})
        reviews = [review(1, revision=head)]
        self.repo.status(milestone(prs=[1, 2], implementation="IN_PROGRESS", reviews=reviews))
        self.assert_results(["UNAVAILABLE C4a", "UNAVAILABLE C5a"])
        self.repo.status(milestone(prs=[1, 2], implementation="NOT_STARTED", reviews=reviews))
        self.assert_results(["FINDING C4a", "UNAVAILABLE C5a"])

    def test_ambiguous_evidence(self):
        head, = self.repo.pull_request(1)
        self.repo.pull_request(1, {"src/again.py": "a\n"})
        self.repo.status(milestone(implementation="IN_PROGRESS", reviews=[review(1, revision=head)]))
        self.assert_results(["UNAVAILABLE C4a", "UNAVAILABLE C5a"])

    def test_squash_only_reports_c5a(self):
        reviewed, = self.repo.branch("work", {"src/a.py": "a\n"})
        self.repo.commit("feat: squashed (#1)", {"src/a.py": "a\n"})
        self.repo.status(milestone(reviews=[review(1, revision=reviewed)]))
        self.assert_results(["UNAVAILABLE C5a"])

    def test_no_review_record(self):
        self.repo.pull_request(1)
        self.repo.status(milestone())
        self.assert_results(["UNAVAILABLE C4d"])

    def test_last_verdict_decides(self):
        head, = self.repo.pull_request(1)
        self.repo.status(milestone(reviews=[review(1, revision=head), review(1, "FAIL", head)]))
        output = self.assert_results(["FINDING C4c"])
        self.assertIn("not evaluated: last verdict is not PASS", output)
        self.repo.status(milestone(reviews=[review(1, "FAIL", head), review(1, revision=head)]))
        self.assert_results([])

    def test_uncommitted_pass(self):
        self.repo.pull_request(1)
        self.repo.status(milestone(reviews=[review(1, state="UNCOMMITTED")]))
        self.assert_results(["UNAVAILABLE C5c", "UNAVAILABLE C5d"])

    def test_missing_commit(self):
        self.repo.pull_request(1)
        self.repo.status(milestone(reviews=[review(1, revision=ABSENT)]))
        self.assert_results(["UNAVAILABLE C5c", "UNAVAILABLE C5d"])

    def test_delta_pass_without_full_and_equal_trees(self):
        head, = self.repo.pull_request(1)
        self.repo.status(milestone(reviews=[review(1, revision=head, scope="DELTA")]))
        self.assertIn("content identical", self.assert_results(["UNAVAILABLE C5d"]))

    def test_main_advanced(self):
        head, = self.repo.branch("work", {"src/a.py": "a\n"})
        self.repo.commit("other", {"other.txt": "o\n"})
        self.repo.merge(1, "work")
        self.repo.status(milestone(reviews=[review(1, revision=head)]))
        output = self.assert_results(["UNAVAILABLE C5e"])
        self.assertIn("content identical", output)
        self.assertIn("combined content was not separately reviewed", output)
        self.assertNotIn("INFO C5e", output)

    def test_commit_after_review(self):
        reviewed, _ = self.repo.pull_request(1, {"src/a.py": "a\n"}, {"src/a.py": "b\n"})
        self.repo.status(milestone(reviews=[review(1, revision=reviewed)]))
        self.assertIn("PR changed after review",
                      self.assert_results(["FINDING C5b", "UNAVAILABLE C5d"]))

    def test_inventory_is_uncounted_and_capped(self):
        for number in range(100, 160):
            self.repo.git("checkout", "-q", "-b", f"b{number}")
            self.repo.commit("w")
            self.repo.git("checkout", "-q", "main")
            self.repo.merge(number, f"b{number}")
        self.repo.status()
        output = self.assert_results([])
        line, = [line for line in output.splitlines() if "not in the record" in line]
        self.assertTrue(line.endswith("..."))
        self.assertLessEqual(len(line), checker.MAX_LINE)


class ChainTests(Case):
    """Each row builds a PR with commits a, b, c and checks the coverage chain."""

    def build(self, count, records):
        shas = self.repo.pull_request(1, *[{"src/a.py": f"{n}\n"} for n in range(count)])
        self.repo.status(milestone(reviews=records(*shas)))

    def assert_continuous(self):
        self.assertIn("chain continuous", self.assert_results([]))

    def test_single_full_pass(self):
        self.build(1, lambda a: [review(1, revision=a)])
        self.assert_continuous()

    def test_full_fail_then_delta_pass(self):
        self.build(2, lambda a, b: [review(1, "FAIL", a), review(1, revision=b, scope="DELTA", base=a)])
        self.assert_continuous()

    def test_full_delta_delta(self):
        self.build(3, lambda a, b, c: [
            review(1, revision=a),
            review(1, "CONDITIONAL_PASS", b, scope="DELTA", base=a),
            review(1, revision=c, scope="DELTA", base=b),
        ])
        self.assert_continuous()

    def test_delta_base_differs(self):
        self.build(3, lambda a, b, c: [review(1, "FAIL", b), review(1, revision=c, scope="DELTA", base=a)])
        self.assert_results(["UNAVAILABLE C5d"])

    def test_delta_base_missing(self):
        self.build(2, lambda a, b: [review(1, "FAIL", a), review(1, revision=b, scope="DELTA")])
        self.assert_results(["UNAVAILABLE C5d"])

    def test_broken_record_in_between(self):
        shas = self.repo.pull_request(1, *[{"src/a.py": f"{n}\n"} for n in range(3)])
        a, b, c = shas
        for name, middle in {
            "uncommitted": review(1, "FAIL", scope="DELTA", state="UNCOMMITTED"),
            "not recorded": review(1, "FAIL", scope="DELTA"),
            "unspecified": review(1, "FAIL", b, scope="UNSPECIFIED"),
        }.items():
            with self.subTest(name):
                self.repo.status(milestone(reviews=[
                    review(1, "FAIL", a), middle, review(1, revision=c, scope="DELTA", base=a)]))
                self.assert_results(["UNAVAILABLE C5d"])

    def test_delta_without_full(self):
        self.build(2, lambda a, b: [review(1, revision=b, scope="DELTA", base=a)])
        self.assert_results(["UNAVAILABLE C5d"])

    def test_base_not_ancestor(self):
        side, = self.repo.branch("side", {"src/side.py": "s\n"})
        head, = self.repo.pull_request(1)
        self.repo.status(milestone(reviews=[
            review(1, "FAIL", side), review(1, revision=head, scope="DELTA", base=side)]))
        self.assertIn("not an ancestor", self.assert_results(["UNAVAILABLE C5d"]))

    def test_valid_chain_but_newer_head(self):
        self.build(3, lambda a, b, c: [review(1, "FAIL", a), review(1, revision=b, scope="DELTA", base=a)])
        self.assert_results(["FINDING C5b", "UNAVAILABLE C5d"])

    def test_full_start_must_be_performed(self):
        a, b = self.repo.pull_request(1, {"src/a.py": "1\n"}, {"src/a.py": "2\n"})
        for verdict in ("PENDING", "NOT_RUN"):
            with self.subTest(verdict):
                self.repo.status(milestone(reviews=[
                    review(1, verdict, a), review(1, revision=b, scope="DELTA", base=a)]))
                self.assertIn("not a performed review", self.assert_results(["UNAVAILABLE C5d"]))


class RealShapeTests(Case):
    def test_record_shaped_like_the_published_one(self):
        base = self.repo.head()
        first, = self.repo.pull_request(44, {"src/core.py": "c\n", "docs/ARCHITECTURE.md": "# A\n"})
        self.repo.pull_request(45, {"src/mcp.py": "m\n", "docs/MCP_SERVER.md": "# M\n"})
        head = self.repo.head()
        unknown = "UNSPECIFIED"
        self.repo.status(
            milestone("v2-7A", [44], [
                review(44, "FAIL", scope=unknown),
                review(44, "CONDITIONAL_PASS", scope=unknown),
                review(44, revision=first, scope=unknown),
            ]),
            milestone("v2-7B", [45], [
                review(45, "CONDITIONAL_PASS", scope=unknown),
                review(45, scope="DELTA"),
            ]),
        )
        expected = ["UNAVAILABLE C5d", "UNAVAILABLE C5c", "UNAVAILABLE C5d"]
        output = self.assert_results(expected, "--base", base, "--head", head)
        self.assertIn("UNAVAILABLE C5d [v2-7A PR #44]", output)
        self.assertIn("UNAVAILABLE C5c [v2-7B PR #45]", output)
        self.assertIn("UNAVAILABLE C5d [v2-7B PR #45]", output)
        self.assert_results(expected)


class ImpactTests(Case):
    def setUp(self):
        super().setUp()
        self.base = self.repo.status()

    def impact(self, expected, base=None, head=None, path=None):
        return self.assert_results(expected, "--base", base or self.base, "--head", head or self.repo.head(),
                                   path=path)

    def test_missing_or_empty_range(self):
        for args in ([], ["--base", self.base], ["--head", self.base], ["--base", "", "--head", ""]):
            with self.subTest(args=args):
                code, output = self.run_checker(*args)
                self.assertEqual(0, code)
                self.assertEqual(["UNAVAILABLE C6"], self.results(output))

    def test_absent_or_zero_revision(self):
        for value in (ABSENT, ZERO):
            with self.subTest(value):
                self.impact(["UNAVAILABLE C6"], base=value)
                self.impact(["UNAVAILABLE C6"], head=value)

    def test_base_not_on_first_parent_chain(self):
        side, = self.repo.pull_request(1, {"README.md": "# Side\n"})
        self.assertIn("first-parent", self.impact(["UNAVAILABLE C6"], base=side))

    def test_empty_range(self):
        self.assertIn("0 integrations evaluated", self.impact([], base=self.repo.head()))

    def test_trigger_files(self):
        for path in ["src/deep/x.py", *sorted(TRIGGER_FILES)]:
            with self.subTest(path):
                base = self.repo.head()
                head = self.repo.commit("change", {path: "v\n"})
                self.impact(["FINDING C6"], base=base, head=head)

    def test_non_trigger_files(self):
        for path in ("tests/t.py", "scripts/s.py", "tools/t.py", "frontend/src/App.tsx", ".github/x.yml"):
            self.repo.commit("change", {path: "v\n"})
        self.assertIn("5 integrations evaluated", self.impact([]))

    def test_contract_change_in_existing_file(self):
        self.repo.commit("add", {"compose.yaml": "a\n"})
        base = self.repo.head()
        self.repo.pull_request(42, {"compose.yaml": "b\n"})
        self.assertIn(f"FINDING C6 [{self.repo.head()[:7]} PR #42]", self.impact(["FINDING C6"], base=base))

    def test_rename_out_of_src_still_counts(self):
        base = self.repo.commit("add", {"src/a.py": "a\n"})
        self.repo.git("mv", "src/a.py", "a.py")
        self.repo.commit("move")
        self.impact(["FINDING C6"], base=base)

    def test_documentation_in_one_integration_never_covers_another(self):
        self.repo.pull_request(1, {"src/a.py": "a\n"})
        self.repo.pull_request(2, {"src/b.py": "b\n", "docs/b.md": "# B\n"})
        output = self.impact(["FINDING C6"])
        self.assertIn("PR #1]", output.split("FINDING C6")[1].splitlines()[0])
        self.assertIn("sufficiency is not evaluated", output)

    def test_unrelated_markdown_silences_without_claiming_sufficiency(self):
        self.repo.commit("change", {"src/a.py": "a\n", "notes.md": "n\n"})
        self.assertIn("sufficiency is not evaluated", self.impact([]))

    def test_status_only_documentation_does_not_silence(self):
        self.repo.commit("change", {"src/a.py": "a\n", "AGENTS.md": "a\n", STATUS: document() + "\nmore\n"})
        self.impact(["FINDING C6"])

    def test_range_only_affects_c6(self):
        self.repo.commit("change", {"src/a.py": "a\n"})
        self.impact(["FINDING C6"])
        self.assert_results([])


class ShallowTests(Case):
    def test_shallow_clone(self):
        head, = self.repo.pull_request(1)
        self.repo.status(milestone(implementation="IN_PROGRESS", reviews=[review(1, revision=head)]))
        tip = self.repo.head()
        clone = Path(tempfile.mkdtemp(prefix="context-shallow-"))
        self.addCleanup(remove_tree, clone)
        self.repo.git("clone", "-q", "--depth", "1", self.repo.path.as_uri(), str(clone))
        self.assert_results(["UNAVAILABLE C4a", "UNAVAILABLE C5a"], path=clone)
        self.assert_results(["UNAVAILABLE C4a", "UNAVAILABLE C5a", "UNAVAILABLE C6"],
                            "--base", tip, "--head", tip, path=clone)


class LinkTests(Case):
    def links(self, expected, body, extra=None):
        self.repo.commit("docs", {"docs/page.md": body, **(extra or {})})
        self.repo.status()
        return self.assert_results(["FINDING C2"] * expected)

    def test_valid_links(self):
        self.links(0, "\n".join([
            "# A `code` Title!", "## Twice", "## Twice", "Setext", "------", '<a id="custom"></a>',
            "[a](#a-code-title) [b](#twice) [c](#twice-1) [d](#setext) [e](#custom)",
            "[up](../README.md#root) [dir](../docs/) [self](page.md) [root](..)",
            "[web](https://example.invalid/x) [mail](mailto:a@example.invalid)",
            "![image](pic%20one.png) [angle](<pic one.png>) [title](page.md \"t\")",
            "`[no](missing.md)`", "```", "[no](missing.md)", "```", "",
        ]), {"docs/pic one.png": "x"})

    def test_missing_targets(self):
        output = self.links(5, "\n".join([
            "[a](missing.md)", "![b](missing.png)", "[c](#nowhere)", "[d]: ../gone.md", '<img src="gone.png">', "",
        ]))
        self.assertIn("docs/page.md:4", output)

    def test_escapes(self):
        targets = ["../../x", "%2e%2e/%2e%2e/x", "..%2f..%2fx", "/etc/hosts", "C:\\x", "C%3A/x",
                   "\\\\host\\share", "//host/share", "a%00b", "..\\x"]
        output = self.links(len(targets), "".join(f"[x]({target})\n\n" for target in targets))
        self.assertNotIn("etc/hosts", output)
        # The three ".." targets are rejected as escapes, not merely as untracked files.
        self.assertEqual(3, output.count("link target leaves the repository"), output)

    def test_symlink_and_submodule_are_not_targets(self):
        self.repo.status()
        self.repo.index_entry("120000", "docs/link.md", content="../../outside")
        self.repo.index_entry("160000", "vendor", oid=self.repo.head())
        self.repo.index_entry("100644", "page.md", content="[a](docs/link.md)\n[b](vendor)\n")
        self.assert_results(["FINDING C2", "FINDING C2"])

    def test_oversized_markdown_is_unavailable(self):
        self.repo.commit("big", {"big.md": "x" * (checker.MAX_FILE_BYTES + 1)})
        self.repo.status()
        self.assert_results(["UNAVAILABLE C2"])

    def test_output_is_capped_but_totals_are_exact(self):
        self.repo.commit("many", {"many.md": "[x](gone)\n\n" * 75})
        self.repo.status()
        code, output = self.run_checker()
        self.assertEqual(0, code)
        self.assertIn("FINDING: 75, UNAVAILABLE: 1", output)
        self.assertEqual(checker.MAX_SHOWN, len(re.findall(r"^FINDING C2", output, re.M)))
        self.assertIn("25 more FINDING lines omitted", output)


class OutputSafetyTests(Case):
    HOSTILE = "x\n::error::\r##[<i> @someone ```"  # short enough not to be truncated

    def setUp(self):
        super().setUp()
        self.repo.status(milestone(self.HOSTILE, implementation="IN_PROGRESS", state="ACCEPTED",
                                   acceptance={"date": "2000-01-01", "scope": "s", "evidence": "e"}))
        self.repo.commit("bad link", {"a,b%c.md": "[<script>](::error::gone)\n[x](gone)\n"})

    def test_github_annotations(self):
        code, output = self.run_checker("--format", "github")
        self.assertEqual(0, code)
        for line in output.splitlines():
            if line.startswith("::"):
                self.assertRegex(line, r"^::(warning|notice) title=")
            self.assertNotIn("##[", line)
        self.assertIn("::warning title=C2,file=a%2Cb%25c.md,line=2::", output)
        self.assertIn("::notice title=C6::", output)
        self.assertNotIn("<script>", output)

    def test_markdown_is_inert(self):
        code, output = self.run_checker("--format", "markdown")
        self.assertEqual(0, code)
        lines = output.splitlines()
        fences = [i for i, line in enumerate(lines) if line.startswith("```")]
        self.assertEqual(2, len(fences))
        outside = lines[: fences[0]] + lines[fences[1] + 1:]
        self.assertNotIn("@someone", "\n".join(outside))
        self.assertNotIn("<", "\n".join(outside))
        self.assertIn("@someone", "\n".join(lines[fences[0]: fences[1]]))

    def test_text_has_no_command_lines(self):
        _, output = self.run_checker()
        for line in output.splitlines():
            self.assertFalse(line.lstrip().startswith(("::", "##[")), line)


class CheckerErrorTests(Case):
    def assert_error(self, *args, path=None):
        code, output = self.run_checker(*args, path=path)
        self.assertEqual(2, code, output)
        self.assertIn("CHECKER_ERROR", output)
        self.assertNotIn("Traceback", output)
        self.assertNotIn(str(self.repo.path), output)
        self.assertNotIn("CHECK COMPLETE", output)
        return output

    def test_invalid_arguments(self):
        sha = self.repo.head()
        for args in (["--base", "HEAD"], ["--base", sha + "\n"], ["--head", sha[:12]], ["--head", sha.upper()],
                     ["--base=--upload-pack=x"], ["--base", "--upload-pack=x"], ["--unknown"],
                     ["--format", "xml"], ["--bas", sha]):
            with self.subTest(args=args):
                with mock.patch.object(checker.subprocess, "run") as run:
                    output = self.assert_error(*args)
                run.assert_not_called()
                self.assertNotIn("upload-pack", output)

    def test_error_format_follows_request(self):
        output = self.assert_error("--format", "github", "--base", "HEAD")
        self.assertTrue(output.startswith("::error title=CHECKER_ERROR::"))

    def test_forced_internal_error_is_sanitized(self):
        secret = RuntimeError(str(self.repo.path))
        with mock.patch.object(checker, "load_record", side_effect=secret):
            self.assertIn("internal error (RuntimeError)", self.assert_error())

    def test_git_timeout_and_missing_git(self):
        for failure in (subprocess.TimeoutExpired("git", 1), FileNotFoundError("git")):
            with self.subTest(type(failure).__name__):
                with mock.patch.object(checker.subprocess, "run", side_effect=failure):
                    self.assert_error()

    def test_not_a_repository(self):
        empty = Path(tempfile.mkdtemp(prefix="context-empty-"))
        self.addCleanup(remove_tree, empty)
        with mock.patch.dict(os.environ, GIT_CEILING_DIRECTORIES=str(empty.parent)):
            self.assert_error(path=empty)


class CommandLineTests(Case):
    def script(self, *args, cwd=None):
        return subprocess.run([sys.executable, "-B", str(SCRIPT), *args], cwd=cwd or self.repo.path,
                              capture_output=True, encoding="utf-8")

    def snapshot(self):
        return {str(p.relative_to(self.repo.path)): (p.stat().st_mtime_ns, p.read_bytes() if p.is_file() else None)
                for p in self.repo.path.rglob("*")}

    def test_deterministic_read_only_from_a_subdirectory(self):
        base = self.repo.head()
        self.repo.pull_request(1)
        self.repo.status(milestone())
        args = ("--base", base, "--head", self.repo.head())
        before = self.snapshot()
        first = self.script(*args)
        second = self.script(*args, cwd=self.repo.path / "docs")
        self.assertEqual(before, self.snapshot())
        self.assertEqual((0, first.stdout, ""), (second.returncode, second.stdout, second.stderr))
        self.assertIn("FINDING C6", first.stdout)

    def test_uncommitted_edits_are_ignored(self):
        self.repo.status()
        (self.repo.path / STATUS).write_text("broken", encoding="utf-8")
        self.assert_results([])

    def test_malformed_record_exits_zero(self):
        self.repo.status(text="```json\n{\n```\n")
        self.assertEqual(0, self.script().returncode)

    def test_exit_two_and_help(self):
        self.assertEqual(2, self.script("--base", "HEAD").returncode)
        done = self.script("--help")
        self.assertEqual(0, done.returncode)
        for phrase in ("uncommitted edits", "Milestone closure procedure", "documentation needed",
                       "not owner acceptance"):
            self.assertIn(phrase, done.stdout)


class ConfigurationTests(Case):
    def assert_error(self, expected, *args):
        code, output = self.run_checker(*args)
        self.assertEqual(2, code, output)
        self.assertIn(f"CHECKER_ERROR: {expected}", output)
        self.assertNotIn("FINDING:", output)
        self.assertNotIn("CHECK COMPLETE", output)
        self.assertNotIn(str(self.repo.path), output)
        return output

    def test_missing_configuration(self):
        self.repo.git("rm", "-q", CONFIG_PATH)
        self.repo.commit("remove")
        (self.repo.path / "tools/context").mkdir(parents=True, exist_ok=True)
        (self.repo.path / CONFIG_PATH).write_text(configuration(), encoding="utf-8")  # uncommitted only
        self.assert_error("configuration is missing or not a regular file")

    def test_non_regular_configuration(self):
        self.repo.git("rm", "-q", CONFIG_PATH)
        self.repo.index_entry("120000", CONFIG_PATH, content="../../README.md")
        self.assert_error("configuration is missing or not a regular file")

    def test_unreadable_oversized_or_unparsable(self):
        for text, expected in (
            ("x" * (checker.MAX_FILE_BYTES + 1), "configuration is over the size cap"),
            ("{", "configuration is not valid JSON"),
            ('{"schema": NaN}', "configuration is not valid JSON"),
            ("[" * 100000, "configuration is not valid JSON"),
            ('{"schema": 1, "schema": 1}', "configuration has a duplicate key"),
            (configuration().replace('"path"', '"path": "a", "path"'), "configuration has a duplicate key"),
            ("[]", "configuration is invalid: configuration: must be an object"),
        ):
            with self.subTest(expected, text=text[:30]):
                self.repo.commit("config", {CONFIG_PATH: text})
                self.assert_error(expected)

    def test_invalid_entries_are_located_without_content(self):
        extra = json.loads(configuration())
        extra["SECRET"] = 1
        missing = json.loads(configuration())
        del missing["merge_styles"]
        cases = {
            "configuration: has an unknown key": json.dumps(extra),
            "configuration: is missing merge_styles": json.dumps(missing),
            "schema: is not a supported version": configuration(schema=2),
            "schema: is not": configuration(schema=True),
            "checker: must be an object": configuration(checker="SECRET"),
            "checker: has an unknown key": configuration(pin={"SECRET": 1}),
            "checker.path: must be": configuration(pin={"path": "/SECRET"}),
            "checker.version: must be": configuration(pin={"version": 1}),
            "checker.blob: must be": configuration(pin={"blob": "SECRET"}),
            "status_path: must be": configuration(status_path="docs/"),
            "merge_styles: must be a list": configuration(merge_styles="github-merge"),
            "merge_styles[1]: is not a known": configuration(merge_styles=["github-merge", "SECRET .*"]),
            "merge_styles[0]: is not a known": configuration(merge_styles=[[]]),
            "non_documentation[0]: must be": configuration(non_documentation=["SECRET/"]),
        }
        paths = ["", "/SECRET", "C:/SECRET", "a\\SECRET", "a\0b", "a//b", "./a", "a/../b", "..", "a//", 5]
        rows = [*cases.items(), *(("impact_paths[0]: must be", configuration(impact_paths=[p])) for p in paths)]
        for expected, text in rows:
            with self.subTest(expected, text=text[-200:]):
                self.repo.commit("config", {CONFIG_PATH: text})
                output = self.assert_error("configuration is invalid: " + expected)
                self.assertNotIn("SECRET", output)

    def test_config_argument(self):
        self.repo.status()
        self.repo.commit("other", {"config/other.json": configuration(status_path="missing.md")})
        self.assert_results([])
        self.assert_results(["FINDING C1", "UNAVAILABLE C4/C5", "UNAVAILABLE C6"], "--config", "config/other.json")
        self.assert_error("configuration is missing", "--config", "config/none.json")
        for value in ("", "../x.json", "/x.json", "C:\\x.json", "tools\\context\\context-check.json"):
            with self.subTest(value):
                self.assert_error("--config must be", "--config", value)

    def test_uncommitted_configuration_edit_is_ignored(self):
        self.repo.status()
        (self.repo.path / CONFIG_PATH).write_text("broken", encoding="utf-8")
        self.assert_results([])

    def test_example_configuration_is_valid_but_pins_nothing(self):
        example = (SCRIPT.parent / "context-check.example.json").read_text(encoding="utf-8")
        parsed = json.loads(example)
        self.assertEqual([], checker.validate_config(parsed))
        self.assertEqual(checker.VERSION, parsed["checker"]["version"])
        self.repo.commit("config", {CONFIG_PATH: example})
        self.assert_error("committed checker file differs from the pinned blob")


class IntegrityTests(Case):
    assert_error = ConfigurationTests.assert_error

    def script(self, *args):
        return subprocess.run([sys.executable, "-B", CHECKER_PATH, *args], cwd=self.repo.path,
                              capture_output=True, encoding="utf-8")

    def test_version(self):
        done = subprocess.run([sys.executable, "-B", str(SCRIPT), "--version"], capture_output=True,
                              encoding="utf-8")
        self.assertEqual((0, checker.VERSION + "\n"), (done.returncode, done.stdout))

    def test_pinned_version_differs(self):
        self.repo.configure(pin={"version": "0.9.0"})
        self.assert_error("pinned version differs")

    def test_pinned_path_missing_or_not_regular(self):
        self.repo.configure(pin={"path": "tools/none.py"})
        self.assert_error("pinned checker path is missing")
        self.repo.index_entry("120000", "tools/link.py", content="context/check_context.py")
        self.repo.configure(pin={"path": "tools/link.py"})
        self.assert_error("pinned checker path is missing")

    def test_committed_checker_differs(self):
        self.repo.commit("edit", {CHECKER_PATH: CHECKER_TEXT + "# local edit\n"})
        self.assert_error("committed checker file differs")

    def test_running_checker_differs(self):
        edited = CHECKER_TEXT + "# local edit\n"
        self.repo.commit("edit", {CHECKER_PATH: edited})
        self.repo.configure(pin={"blob": blob_id(edited)})
        self.assert_error("running checker file differs")

    def test_uncommitted_edit_of_the_running_file(self):
        self.repo.status()
        self.assertEqual(0, self.script().returncode)
        with open(self.repo.path / CHECKER_PATH, "a", encoding="utf-8") as copy:
            copy.write("# uncommitted\n")
        done = self.script()
        self.assertEqual(2, done.returncode, done.stdout)
        self.assertEqual("CHECKER_ERROR: running checker file differs from the pinned blob\n", done.stdout)

    def test_crlf_working_copy_is_accepted(self):
        self.repo.status()
        (self.repo.path / CHECKER_PATH).write_bytes(CHECKER_TEXT.replace("\n", "\r\n").encode("utf-8"))
        done = self.script()
        self.assertEqual(0, done.returncode, done.stdout)
        self.assertIn("CHECK COMPLETE", self.script("--base", self.repo.root, "--head", self.repo.head()).stdout)


class MergeStyleTests(Case):
    def merged(self, number, subject):
        head, = self.repo.branch(f"b{number}", {f"src/f{number}.py": "x\n"})
        self.repo.git("merge", "-q", "--no-ff", "-m", subject, f"b{number}")
        return head

    def test_named_styles_only(self):
        github = self.merged(1, "Merge pull request #1 from owner/b1")
        colon = self.merged(2, "Merge PR #2: title")
        record = [milestone(prs=[1, 2], reviews=[review(1, revision=github), review(2, revision=colon)])]
        for styles, expected in (
            (["github-merge"], ["UNAVAILABLE C5a"]),
            (["merge-pr-colon"], ["UNAVAILABLE C5a"]),
            (["github-merge", "merge-pr-colon"], []),
            ([], ["UNAVAILABLE C5a", "UNAVAILABLE C5a"]),
        ):
            with self.subTest(styles):
                self.repo.configure(merge_styles=styles)
                self.repo.status(*record)
                self.assert_results(expected)

    def test_colon_style_labels_c6(self):
        self.repo.configure(merge_styles=["merge-pr-colon"])
        base = self.repo.status()
        self.merged(7, "Merge PR #7: title")
        output = self.assert_results(["FINDING C6"], "--base", base, "--head", self.repo.head())
        self.assertIn("PR #7]", output)

    def test_project_without_pull_requests(self):
        self.repo.configure(merge_styles=[])
        base = self.repo.head()
        self.merged(3, "Merge pull request #3 from owner/b3")
        self.repo.commit("docs: notes", {"notes.md": "n\n"})
        self.repo.status(milestone(prs=[], implementation="COMPLETE"))
        output = self.assert_results(["FINDING C6"], "--base", base, "--head", self.repo.head())
        self.assertNotRegex(output, r"C4|C5|not in the record")

    def test_merge_commit_needs_two_parents(self):
        self.repo.commit("Merge pull request #1 from owner/flat", {"src/a.py": "a\n"})
        self.repo.status(milestone())
        self.assertIn("no merge commit found", self.assert_results(["UNAVAILABLE C5a"]))

    def test_octopus_is_not_a_pull_request_merge(self):
        self.repo.branch("one", {"src/one.py": "1\n"})
        self.repo.branch("two", {"src/two.py": "2\n"})
        self.repo.git("merge", "-q", "--no-ff", "-m", "Merge pull request #1 from owner/two", "one", "two")
        self.assertEqual(3, len(self.repo.git("log", "-1", "--format=%P").split()))
        self.repo.status(milestone())
        self.assertIn("no merge commit found", self.assert_results(["UNAVAILABLE C5a"]))

    def test_candidate_needs_one_parent(self):
        self.merged(1, "feat: merged by hand (#1)")
        self.repo.status(milestone())
        self.assertIn("no merge commit found", self.assert_results(["UNAVAILABLE C5a"]))


class ImpactConfigurationTests(Case):
    def impact(self, expected, files):
        base = self.repo.head()
        self.repo.commit("change", files)
        return self.assert_results(expected, "--base", base, "--head", self.repo.head())

    def test_prefix_and_exact_path_rules(self):
        self.repo.configure(impact_paths=["lib/", "setup.cfg"])
        self.repo.status()
        for path in ("lib/a/b.py", "setup.cfg"):
            with self.subTest(path):
                self.impact(["FINDING C6"], {path: "v\n"})
        for path in ("libx/a.py", "a/lib/a.py", "setup.cfg.bak", "a/setup.cfg", "src/a.py"):
            with self.subTest(path):
                self.impact([], {path: "v\n"})

    def test_no_impact_paths(self):
        self.repo.configure(impact_paths=[])
        self.repo.status()
        self.impact([], {"src/a.py": "a\n"})

    def test_configured_non_documentation(self):
        self.repo.configure(non_documentation=["CHANGELOG.md"])
        self.repo.status()
        self.impact(["FINDING C6"], {"src/a.py": "a\n", "CHANGELOG.md": "c\n"})
        self.impact([], {"src/a.py": "b\n", "AGENTS.md": "a\n"})

    def test_custom_status_path(self):
        custom = "management/STATE.md"
        self.repo.configure(status_path=custom, non_documentation=[])
        self.assertIn("FINDING C1 management/STATE.md",
                      self.assert_results(["FINDING C1", "UNAVAILABLE C4/C5"]))
        self.repo.commit("docs: state", {custom: document()})
        self.assert_results([])
        self.impact(["FINDING C6"], {"src/a.py": "a\n", custom: document() + "\nmore\n"})

    def test_head_differs_from_checkout(self):
        base = self.repo.status()
        head = self.repo.commit("first", {"src/a.py": "a\n"})
        later = self.repo.commit("second", {"src/b.py": "b\n"})
        output = self.assert_results(["FINDING C6"], "--base", base, "--head", head)
        self.assertIn("1 integrations evaluated", output)
        self.assertIn(head[:7], output)
        self.assertNotIn(later[:7], output)


class AddedEvidenceTests(Case):
    def test_last_full_record_starts_the_chain(self):
        a, b, c = self.repo.pull_request(1, *[{"src/a.py": f"{n}\n"} for n in range(3)])
        self.repo.status(milestone(reviews=[
            review(1, "FAIL", a), review(1, "FAIL", b), review(1, revision=c, scope="DELTA", base=b)]))
        self.assertIn("chain continuous", self.assert_results([]))
        self.repo.status(milestone(reviews=[
            review(1, "FAIL", a), review(1, "FAIL", b), review(1, revision=c, scope="DELTA", base=a)]))
        self.assert_results(["UNAVAILABLE C5d"])

    def test_intermediate_pending_delta_breaks_the_chain(self):
        a, b, c = self.repo.pull_request(1, *[{"src/a.py": f"{n}\n"} for n in range(3)])
        self.repo.status(milestone(reviews=[
            review(1, revision=a), review(1, "PENDING", b, scope="DELTA", base=a),
            review(1, revision=c, scope="DELTA", base=b)]))
        self.assertIn("not a performed, committed DELTA", self.assert_results(["UNAVAILABLE C5d"]))

    def test_rejected_is_not_c4b(self):
        self.repo.status(milestone(prs=[], implementation="IN_PROGRESS", state="REJECTED",
                                   acceptance={"date": "2000-01-01", "scope": "s", "evidence": "e"}))
        self.assert_results([])


class AddedShallowTests(Case):
    def clone(self, depth):
        clone = Path(tempfile.mkdtemp(prefix="context-shallow-"))
        self.addCleanup(remove_tree, clone)
        self.repo.git("clone", "-q", "--depth", str(depth), self.repo.path.as_uri(), str(clone))
        return clone

    def test_not_started(self):
        self.repo.pull_request(1)
        self.repo.status(milestone(implementation="NOT_STARTED"))
        output = self.assert_results(["UNAVAILABLE C4a", "UNAVAILABLE C5a"], path=self.clone(1))
        self.assertIn("listed pull request is merged (history is shallow)", output)

    def test_visible_merge_is_not_certain(self):
        reviewed, _ = self.repo.pull_request(1, {"src/a.py": "a\n"}, {"src/a.py": "b\n"})
        head = self.repo.git("rev-parse", "HEAD^2")
        merge = self.repo.head()
        cases = {
            "C4a not started": (milestone(implementation="NOT_STARTED", reviews=[review(1, revision=head)]),
                                ["FINDING C4a"], ["UNAVAILABLE C4a"]),
            "C4a in progress": (milestone(implementation="IN_PROGRESS", reviews=[review(1, revision=head)]),
                                ["FINDING C4a"], ["UNAVAILABLE C4a"]),
            "C4c": (milestone(reviews=[review(1, "FAIL", head)]), ["FINDING C4c"], []),
            "C5b": (milestone(reviews=[review(1, revision=reviewed)]),
                    ["FINDING C5b", "UNAVAILABLE C5d"], []),
        }
        for name, (value, full, shallow) in cases.items():
            with self.subTest(name):
                self.repo.status(value)
                self.assert_results(full)
                # Deep enough to show the merge commit, both parents and the reviewed commit.
                clone = self.clone(int(self.repo.git("rev-list", "--count", f"{merge}..HEAD")) + 3)
                merges = self.repo.git("-C", str(clone), "log", "--first-parent", "--merges", "--format=%s")
                self.assertIn("Merge pull request #1", merges)
                output = self.assert_results([*shallow, "UNAVAILABLE C5a"], path=clone)
                self.assertIn("matched by commit subject only (history is shallow)", output)


class FsmonitorTests(Case):
    def test_configured_fsmonitor_command_is_not_run(self):
        base = self.repo.status()
        self.repo.commit("change", {"src/a.py": "a\n"})
        hook = self.repo.path / ".git" / "fsm.sh"
        hook.write_bytes(b"#!/bin/sh\necho ran > .git/fsm-ran\nexit 1\n")
        hook.chmod(0o755)
        self.repo.git("config", "core.fsmonitor", "./.git/fsm.sh")
        marker = self.repo.path / ".git" / "fsm-ran"
        self.repo.git("status")
        self.assertTrue(marker.exists(), "control: git itself runs the configured command")
        marker.unlink()
        self.assert_results(["FINDING C6"], "--base", base, "--head", self.repo.head())
        self.assertFalse(marker.exists())


if __name__ == "__main__":
    unittest.main()
