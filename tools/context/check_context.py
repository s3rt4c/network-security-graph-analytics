"""Read-only report on the project status record, Markdown links and documentation impact."""

import argparse
import hashlib
import html
import json
import os
import posixpath
import re
import subprocess
import sys
from datetime import date
from urllib.parse import unquote

VERSION = "1.0.0"
CONFIG_PATH = "tools/context/context-check.json"
GIT_TIMEOUT = 30
MAX_FILE_BYTES = 1024 * 1024
MAX_SHOWN = 50
MAX_LINE = 300
MAX_PR = 1_000_000_000

SHA_RE = re.compile(r"[0-9a-f]{40}")
MERGE_STYLES = {
    "github-merge": re.compile(r"Merge pull request #([0-9]{1,9}) from "),
    "merge-pr-colon": re.compile(r"Merge PR #([0-9]{1,9}):"),
}
CANDIDATE_SUBJECT_RE = re.compile(r"\(#([0-9]{1,9})\)\Z")

PERFORMED = ("PASS", "CONDITIONAL_PASS", "FAIL")
VERDICTS = PERFORMED + ("PENDING", "NOT_RUN")
SCOPES = ("FULL", "DELTA", "UNSPECIFIED")
REVISION_STATES = ("COMMITTED", "UNCOMMITTED", "NOT_RECORDED")
IMPLEMENTATIONS = ("NOT_STARTED", "IN_PROGRESS", "COMPLETE")
ACCEPTANCE = ("PENDING", "ACCEPTED", "REJECTED")

HELP = """\
Report only. Reads the committed HEAD tree and history; uncommitted edits are
NOT checked. Never writes files, uses the network or runs project code.

Configuration is a JSON file read from HEAD (--config, default
tools/context/context-check.json). It pins this checker's version and the Git
blob ID of its file. An invalid configuration, or a version or blob mismatch of
the committed or the running checker, is a CHECKER_ERROR and nothing is checked.
The pin detects drift, not a deliberately altered checker: compare the committed
blob with the release record independently.

Outcomes are FINDING, UNAVAILABLE (could not be checked) and CHECKER_ERROR.
The exit code is 0 when the check completes, whatever it reports, and 2 on
CHECKER_ERROR. Pull request evidence is derived from commit messages.

--base and --head (full 40-hex commit SHAs) select the range for the
documentation impact check (C6) only.

Milestone closure procedure:
  1. Run locally with --base set to the main commit before the milestone's first
     integration and --head set to its last integration.
  2. A person records for every FINDING and UNAVAILABLE belonging to the
     milestone "documentation needed", "not needed" or "open", with a reason.
  3. After owner approval, the range SHAs, counts and dispositions go in the
     closure documentation pull request description.
  This is not owner acceptance.
"""


class CheckerError(Exception):
    """A failure of the checker itself. Messages must be fixed, safe strings."""


def clean(value, limit=200):
    """Make repository-derived text safe to print on one line."""
    text = "".join(
        c if c.isprintable() else c.encode("unicode_escape", "backslashreplace").decode("ascii")
        for c in str(value)
    ).replace("##[", "## [")
    return text if len(text) <= limit else text[: limit - 3] + "..."


class Report:
    def __init__(self):
        self.items = []

    def add(self, kind, code, message, path=None, line=None, where=None):
        self.items.append((kind, code, message, path, line, where))

    def finding(self, code, message, **location):
        self.add("FINDING", code, message, **location)

    def unavailable(self, code, message, **location):
        self.add("UNAVAILABLE", code, message, **location)

    def info(self, code, message, **location):
        self.add("INFO", code, message, **location)

    def count(self, kind):
        return sum(1 for item in self.items if item[0] == kind)


# Git access

def git(*args, ok=(0,)):
    env = dict(os.environ, GIT_NO_LAZY_FETCH="1", GIT_TERMINAL_PROMPT="0", GIT_OPTIONAL_LOCKS="0")
    try:
        done = subprocess.run(
            ["git", "--no-replace-objects", "-c", "core.fsmonitor=false", *args],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            env=env,
            shell=False,
            timeout=GIT_TIMEOUT,
        )
    except subprocess.TimeoutExpired:
        raise CheckerError("git timed out") from None
    except OSError:
        raise CheckerError("git could not be started") from None
    if done.returncode not in ok:
        raise CheckerError("git failed (not a repository, or unreadable objects)")
    return done.returncode, done.stdout


def resolve(sha, kind):
    """Object id of sha peeled to kind, or None when the clone does not have it."""
    code, out = git("rev-parse", "-q", "--verify", "--end-of-options", f"{sha}^{{{kind}}}", ok=(0, 1, 128))
    return out.decode("ascii").strip() if code == 0 else None


def tree_of(sha):
    tree = resolve(sha, "tree")
    if tree is None:
        raise CheckerError("a commit in history has no readable tree")
    return tree


def is_ancestor(ancestor, descendant):
    return git("merge-base", "--is-ancestor", "--end-of-options", ancestor, descendant, ok=(0, 1))[0] == 0


def first_parent_log(sha):
    out = git("log", "-z", "--first-parent", "--no-show-signature", "--format=%H%x00%P%x00%s",
              "--end-of-options", sha, "--")[1]
    fields = out.decode("utf-8", "replace").split("\0")
    return [(fields[i], fields[i + 1].split(), fields[i + 2]) for i in range(0, len(fields) - 2, 3)]


def read_tree(sha):
    """Regular files of a commit as {path: (object id, size)}; links and submodules are left out."""
    out = git("ls-tree", "-r", "-z", "-l", "--full-tree", sha)[1]
    files = {}
    for record in out.split(b"\0"):
        if not record:
            continue
        meta, path = record.split(b"\t", 1)
        mode, kind, oid, size = meta.split()
        if kind == b"blob" and mode in (b"100644", b"100755"):
            files[path.decode("utf-8", "surrogateescape")] = (oid.decode("ascii"), int(size))
    return files


def read_text(files, path):
    """Text of a tracked regular file, or None when it is over the size cap."""
    oid, size = files[path]
    if size > MAX_FILE_BYTES:
        return None
    return git("cat-file", "blob", oid)[1].decode("utf-8-sig", "replace")


# Markdown

def split_fences(text):
    """Return (lines with fenced code blanked, [(info, first line number, content)])."""
    lines = re.split(r"\r\n|\r|\n", text)
    visible, blocks, fence = [], [], None
    for number, line in enumerate(lines, 1):
        bare = re.sub(r"^ {0,3}(?:> ?)+", "", line)
        if fence is None:
            opening = re.match(r"[ \t]*(```+(?=[^`]*$)|~~~+)(.*)$", bare)
            if opening:
                fence, info, start, content = opening[1], opening[2].strip(), number, []
                visible.append("")
            else:
                visible.append(line)
        else:
            closing = bare.strip()
            if closing.startswith(fence) and not closing.strip(fence[0]):
                blocks.append((info, start, "\n".join(content)))
                fence = None
            else:
                content.append(bare)
            visible.append("")
    if fence is not None:
        blocks.append((info, start, "\n".join(content)))
    return visible, blocks


def blank_inline_code(lines):
    """Blank code spans, paragraph by paragraph, keeping line numbers."""
    def blank(paragraph):
        runs = [m.span() for m in re.finditer(r"`+", paragraph)]
        later = {}
        for index in range(len(runs) - 1, -1, -1):
            later.setdefault(runs[index][1] - runs[index][0], []).append(index)
        out, done, index = [], 0, 0
        while index < len(runs):
            start, end = runs[index]
            same = later[end - start]
            while same and same[-1] <= index:
                same.pop()
            if not same:
                index += 1
                continue
            close = same[-1]
            stop = runs[close][1]
            out.append(paragraph[done:start])
            out.append(re.sub(r"[^\n]", " ", paragraph[start:stop]))
            done, index = stop, close + 1
        out.append(paragraph[done:])
        return "".join(out)

    parts = re.split(r"(\n[ \t]*\n)", "\n".join(lines))
    return "".join(blank(part) for part in parts).split("\n")


def link_destination(line, start):
    """Destination of an inline link whose "(" ends just before start, or None."""
    rest = line[start:start + 2000].lstrip()
    if rest.startswith("<"):
        end = rest.find(">")
        if end < 0:
            return None
        target, rest = rest[1:end], rest[end + 1:]
    else:
        depth, end = 0, 0
        while end < len(rest) and not rest[end].isspace():
            if rest[end] == "(":
                depth += 1
            elif rest[end] == ")":
                if depth == 0:
                    break
                depth -= 1
            end += 1
        target, rest = rest[:end], rest[end:]
    if re.match(r"""\s*(?:"[^"]*"|'[^']*'|\([^()]*\))?\s*\)""", rest):
        return target
    return None


def link_targets(lines):
    for number, line in enumerate(lines, 1):
        for match in re.finditer(r"\]\(", line):
            target = link_destination(line, match.end())
            if target:
                yield number, target
        definition = re.match(r" {0,3}\[(?!\^)[^\]]+\]:[ \t]*(<[^<>]*>|\S+)", line)
        if definition:
            yield number, definition[1].strip("<>")
        for tag in re.finditer(r"<[A-Za-z][^<>]*>", line):
            for attribute in re.finditer(r"""\s(?:href|src)\s*=\s*(?:"([^"]*)"|'([^']*)')""", tag[0]):
                target = attribute[1] or attribute[2]
                if target:
                    yield number, target


def slug(heading):
    parts = re.split(r"(`+[^`]*`+)", heading)
    for index, part in enumerate(parts):
        if index % 2:
            parts[index] = part.strip("`")
            continue
        part = re.sub(r"!\[[^\]]*\]\([^)]*\)", "", part)
        part = re.sub(r"\[([^\]]*)\](?:\([^)]*\)|\[[^\]]*\])", r"\1", part)
        part = re.sub(r"<[^<>]*>", "", part)
        parts[index] = re.sub(r"(?<!\w)(_{1,3})(?=\S)(.+?)(?<=\S)\1(?!\w)", r"\2", part)
    text = html.unescape("".join(parts)).strip().lower()
    return re.sub(r"[^\w\- ]", "", text).replace(" ", "-")


def anchors(text):
    visible = split_fences(text)[0]
    found, used = set(), {}
    for index, line in enumerate(visible):
        atx = re.match(r" {0,3}#{1,6}(?:[ \t]+(.*))?$", line)
        if atx:
            heading = re.sub(r"(?:^|[ \t]+)#+[ \t]*$", "", atx[1] or "")
        elif (index + 1 < len(visible) and re.match(r" {0,3}(?:=+|-+)[ \t]*$", visible[index + 1])
              and line.strip() and not re.match(r" {0,3}(?:[-*+>|]|\d+[.)])", line)):
            heading = line
        else:
            continue
        base = candidate = slug(heading)
        while candidate in used:
            used[base] += 1
            candidate = f"{base}-{used[base]}"
        used[candidate] = 0
        found.add(candidate)
    for tag in re.finditer(r"<[A-Za-z][^<>]*>", "\n".join(blank_inline_code(visible))):
        for attribute in re.finditer(r"""\s(?:id|name)\s*=\s*(?:"([^"]*)"|'([^']*)')""", tag[0]):
            found.add(attribute[1] or attribute[2])
    return found


def check_links(report, files):
    directories = {""}
    for path in files:
        while "/" in path:
            path = path.rsplit("/", 1)[0]
            directories.add(path)
    texts, anchor_cache = {}, {}
    for path in sorted(files):
        if path.lower().endswith(".md"):
            texts[path] = read_text(files, path)
            if texts[path] is None:
                report.unavailable("C2", "file is over the size cap; links not checked", path=path)
    for path, text in texts.items():
        if text is None:
            continue
        for line, raw in link_targets(blank_inline_code(split_fences(text)[0])):
            raw = html.unescape(raw).strip()
            if re.match(r"[A-Za-z][A-Za-z0-9+.-]+:", raw):
                continue
            target, _, fragment = raw.partition("#")
            target = unquote(target.partition("?")[0])
            fragment = unquote(fragment)
            here = {"path": path, "line": line}
            if target.startswith("/") or "\\" in target or "\0" in target or re.match(r"[A-Za-z]:", target):
                report.finding("C2", "link target is not a plain relative path", **here)
                continue
            if target:
                joined = posixpath.normpath(posixpath.join(posixpath.dirname(path), target))
                if joined == ".." or joined.startswith("../"):
                    report.finding("C2", "link target leaves the repository", **here)
                    continue
                joined = "" if joined == "." else joined
                is_file = joined in files and not target.endswith("/")
                if not is_file and joined not in directories:
                    report.finding("C2", "link target is not a tracked file or directory", **here)
                    continue
            else:
                joined, is_file = path, True
            if fragment and is_file and texts.get(joined) is not None:
                if joined not in anchor_cache:
                    anchor_cache[joined] = anchors(texts[joined])
                if fragment not in anchor_cache[joined]:
                    report.finding("C2", "link anchor was not found", **here)


# Status record (C1)

class DuplicateKey(ValueError):
    pass


def unique_object(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise DuplicateKey()
    return result


def reject_constant(_):
    raise ValueError("non-standard constant")


def is_pr(value):
    return type(value) is int and 0 < value <= MAX_PR


def is_sha(value):
    return type(value) is str and SHA_RE.fullmatch(value) is not None


def is_text(value):
    return type(value) is str and value.strip() != ""


def is_date(value):
    if type(value) is not str or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", value):
        return False
    try:
        date.fromisoformat(value)
    except ValueError:
        return False
    return True


def validate(record):
    """Schema problems of the parsed record, located by key path, never by content."""
    problems = []

    def bad(where, what):
        problems.append(f"{where}: {what}")

    def shape(value, where, required, optional=()):
        if type(value) is not dict:
            bad(where, "must be an object")
            return False
        if set(value) - set(required) - set(optional):
            bad(where, "has an unknown key")
        for key in required:
            if key not in value:
                bad(where, f"is missing {key}")
        return all(key in value for key in required)

    def one_of(value, allowed, where):
        if type(value) is not str or value not in allowed:
            bad(where, "has an invalid value")

    if not shape(record, "record", ("schema", "milestones")):
        return problems
    if type(record["schema"]) is not int or record["schema"] != 1:
        bad("schema", "must be the integer 1")
    if type(record["milestones"]) is not list:
        bad("milestones", "must be a list")
        return problems
    ids, seen_prs = set(), set()
    for m, milestone in enumerate(record["milestones"]):
        at = f"milestones[{m}]"
        if not shape(milestone, at, ("id", "implementation", "prs", "reviews", "owner_acceptance"), ("open_scope",)):
            continue
        if not is_text(milestone["id"]):
            bad(f"{at}.id", "must be a non-empty string")
        elif milestone["id"] in ids:
            bad(f"{at}.id", "is a duplicate milestone id")
        else:
            ids.add(milestone["id"])
        one_of(milestone["implementation"], IMPLEMENTATIONS, f"{at}.implementation")
        if "open_scope" in milestone and not is_text(milestone["open_scope"]):
            bad(f"{at}.open_scope", "must be a non-empty string")
        prs = milestone["prs"]
        if type(prs) is not list or not all(is_pr(pr) for pr in prs):
            bad(f"{at}.prs", "must be a list of positive pull request numbers")
            prs = []
        for pr in prs:
            if pr in seen_prs:
                bad(f"{at}.prs", "repeats a pull request already listed")
            seen_prs.add(pr)
        if type(milestone["reviews"]) is not list:
            bad(f"{at}.reviews", "must be a list")
        else:
            for r, review in enumerate(milestone["reviews"]):
                where = f"{at}.reviews[{r}]"
                if not shape(review, where, ("pr", "verdict", "scope", "revision_state", "revision"),
                             ("base_revision",)):
                    continue
                if not is_pr(review["pr"]) or review["pr"] not in prs:
                    bad(f"{where}.pr", "is not listed in the milestone's prs")
                one_of(review["verdict"], VERDICTS, f"{where}.verdict")
                one_of(review["scope"], SCOPES, f"{where}.scope")
                one_of(review["revision_state"], REVISION_STATES, f"{where}.revision_state")
                if review["revision_state"] == "COMMITTED":
                    if not is_sha(review["revision"]):
                        bad(f"{where}.revision", "must be a full lowercase commit SHA")
                elif review["revision"] is not None:
                    bad(f"{where}.revision", "must be null unless COMMITTED")
                if "base_revision" in review:
                    if review["scope"] != "DELTA":
                        bad(f"{where}.base_revision", "is only allowed for DELTA")
                    if not is_sha(review["base_revision"]):
                        bad(f"{where}.base_revision", "must be a full lowercase commit SHA")
        acceptance, where = milestone["owner_acceptance"], f"{at}.owner_acceptance"
        if shape(acceptance, where, ("state",), ("date", "scope", "evidence")):
            one_of(acceptance["state"], ACCEPTANCE, f"{where}.state")
            decided = acceptance["state"] in ("ACCEPTED", "REJECTED")
            for key, valid in (("date", is_date), ("scope", is_text), ("evidence", is_text)):
                if key in acceptance or decided:
                    if not valid(acceptance.get(key)):
                        bad(f"{where}.{key}", "is missing or invalid")
    return problems


def load_record(report, files, status_path):
    """The validated status record, or None after reporting C1 findings."""
    here = {"path": status_path}
    if status_path not in files:
        report.finding("C1", "status document is missing or not a regular file", **here)
        return None
    text = read_text(files, status_path)
    if text is None:
        report.finding("C1", "status document is over the size cap", **here)
        return None
    blocks = [b for b in split_fences(text)[1] if b[0].split()[:1] == ["json"]]
    if len(blocks) != 1:
        report.finding("C1", "status document must contain exactly one json block", **here)
        return None
    _, start, content = blocks[0]
    try:
        record = json.loads(content, object_pairs_hook=unique_object, parse_constant=reject_constant)
    except DuplicateKey:
        report.finding("C1", "json block has a duplicate key", line=start, **here)
        return None
    except json.JSONDecodeError as error:
        report.finding("C1", "json block does not parse", line=start + error.lineno, **here)
        return None
    except (ValueError, RecursionError):
        report.finding("C1", "json block does not parse", line=start, **here)
        return None
    problems = validate(record)
    for problem in problems:
        report.finding("C1", problem, line=start, **here)
    return None if problems else record


# Configuration and checker integrity

def is_plain_path(value, prefix=False):
    """A repository-relative POSIX path; with prefix, one trailing "/" is allowed."""
    if type(value) is not str:
        return False
    if prefix and value.endswith("/"):
        value = value[:-1]
    return ("\\" not in value and "\0" not in value and not re.match(r"[A-Za-z]:", value)
            and all(part not in ("", ".", "..") for part in value.split("/")))


def validate_config(config):
    """Schema problems of the parsed configuration, located by key path, never by content."""
    problems = []

    def bad(where, what):
        problems.append(f"{where}: {what}")

    def shape(value, where, required):
        if type(value) is not dict:
            bad(where, "must be an object")
            return False
        if set(value) - set(required):
            bad(where, "has an unknown key")
        for key in required:
            if key not in value:
                bad(where, f"is missing {key}")
        return all(key in value for key in required)

    def plain(value, where, prefix=False):
        if not is_plain_path(value, prefix):
            bad(where, "must be a plain repository-relative path")

    if not shape(config, "configuration",
                 ("schema", "checker", "status_path", "merge_styles", "impact_paths", "non_documentation")):
        return problems
    if type(config["schema"]) is not int or config["schema"] != 1:
        bad("schema", "is not a supported version")
    pin = config["checker"]
    if shape(pin, "checker", ("path", "version", "blob")):
        plain(pin["path"], "checker.path")
        if not is_text(pin["version"]):
            bad("checker.version", "must be a non-empty string")
        if not is_sha(pin["blob"]):
            bad("checker.blob", "must be a full lowercase blob ID")
    plain(config["status_path"], "status_path")
    for key in ("merge_styles", "impact_paths", "non_documentation"):
        if type(config[key]) is not list:
            bad(key, "must be a list")
            continue
        for index, value in enumerate(config[key]):
            if key != "merge_styles":
                plain(value, f"{key}[{index}]", prefix=key == "impact_paths")
            elif type(value) is not str or value not in MERGE_STYLES:
                bad(f"{key}[{index}]", "is not a known merge style")
    return problems


def load_config(files, path):
    """The validated configuration from HEAD. Every problem is a CheckerError."""
    if path not in files:
        raise CheckerError("configuration is missing or not a regular file in HEAD")
    oid, size = files[path]
    if size > MAX_FILE_BYTES:
        raise CheckerError("configuration is over the size cap")
    data = git("cat-file", "blob", oid)[1]
    try:
        config = json.loads(data.decode("utf-8-sig"), object_pairs_hook=unique_object,
                            parse_constant=reject_constant)
    except DuplicateKey:
        raise CheckerError("configuration has a duplicate key") from None
    except (ValueError, RecursionError):
        raise CheckerError("configuration is not valid JSON") from None
    problems = validate_config(config)
    if problems:
        raise CheckerError("configuration is invalid: " + "; ".join(problems[:5]))
    return config


def blob_id(data):
    return hashlib.sha1(b"blob %d\0" % len(data) + data, usedforsecurity=False).hexdigest()


def verify_pin(pin, files):
    """The running version, the committed checker and the running file must match the pin."""
    if pin["version"] != VERSION:
        raise CheckerError("pinned version differs from the version of this checker")
    if pin["path"] not in files:
        raise CheckerError("pinned checker path is missing or not a regular file in HEAD")
    if files[pin["path"]][0] != pin["blob"]:
        raise CheckerError("committed checker file differs from the pinned blob")
    try:
        with open(__file__, "rb") as source:
            data = source.read()
    except OSError:
        raise CheckerError("running checker file could not be read") from None
    # Line-ending conversion on checkout is not drift. No git filter is run here.
    if pin["blob"] not in (blob_id(data), blob_id(data.replace(b"\r\n", b"\n"))):
        raise CheckerError("running checker file differs from the pinned blob")


# Merge evidence, staleness and reviews (C4, C5)

def merge_match(subject, styles):
    return next(filter(None, (MERGE_STYLES[style].match(subject) for style in styles)), None)


def pr_evidence(log, styles):
    """{pr: (kind, commit, parents)} derived from first-parent commit subjects."""
    matches = {}
    for sha, parents, subject in log:
        merged = merge_match(subject, styles) if len(parents) == 2 else None
        candidate = CANDIDATE_SUBJECT_RE.search(subject) if len(parents) == 1 else None
        if merged:
            matches.setdefault(int(merged[1]), []).append(("MERGED", sha, parents))
        elif candidate:
            matches.setdefault(int(candidate[1]), []).append(("CANDIDATE", sha, parents))
    return {pr: found[0] if len(found) == 1 else ("AMBIGUOUS", None, None) for pr, found in matches.items()}


def chain_gap(reviews, head_tree):
    """Why the FULL plus DELTA chain is not continuous, or None when it is."""
    starts = [i for i, r in enumerate(reviews) if r["scope"] == "FULL" and r["revision_state"] == "COMMITTED"]
    if not starts:
        return "no committed FULL record"
    first = reviews[starts[-1]]
    if first["verdict"] not in PERFORMED:
        return "the FULL record is not a performed review"
    previous = first["revision"]
    if resolve(previous, "commit") is None:
        return "a reviewed revision is not in this clone"
    for review in reviews[starts[-1] + 1:]:
        if (review["verdict"] not in PERFORMED or review["scope"] != "DELTA"
                or review["revision_state"] != "COMMITTED"):
            return "a later record is not a performed, committed DELTA"
        if review.get("base_revision") != previous:
            return "a DELTA base does not match the previous revision"
        revision = review["revision"]
        if resolve(previous, "commit") is None or resolve(revision, "commit") is None:
            return "a reviewed revision is not in this clone"
        if not is_ancestor(previous, revision):
            return "a DELTA base is not an ancestor of its revision"
        previous = revision
    if reviews[-1]["verdict"] != "PASS":
        return "the last record is not PASS"
    if tree_of(previous) != head_tree:
        return "the last reviewed content differs from the pull request head"
    return None


def check_pr(report, pr, reviews, evidence, shallow, where):
    here = {"where": where}
    kind, merge, parents = evidence
    if kind != "MERGED" or shallow:
        # In a shallow clone a hidden commit may match too, so a visible merge is not certain.
        reason = {"NONE": "no merge commit found", "CANDIDATE": "only a single-parent candidate commit",
                  "AMBIGUOUS": "several commits match", "MERGED": "matched by commit subject only"}[kind]
        if shallow:
            reason += " (history is shallow)"
        report.unavailable("C5a", f"no certain merge commit: {reason}", **here)
        return
    head_tree = tree_of(parents[1])
    last = reviews[-1] if reviews else None
    if last is None:
        report.unavailable("C4d", "merged without a review record", **here)
    elif last["verdict"] != "PASS":
        report.finding("C4c", f"merged and the last recorded verdict is {last['verdict']}", **here)
        report.info("C5", "C5b/C5c/C5d not evaluated: last verdict is not PASS", **here)
    else:
        if last["revision_state"] != "COMMITTED":
            report.unavailable("C5c", "the last PASS has no recorded revision", **here)
        elif resolve(last["revision"], "commit") is None:
            report.unavailable("C5c", "the reviewed revision is not in this clone", **here)
        elif tree_of(last["revision"]) != head_tree:
            report.finding("C5b", "PR changed after review", **here)
        else:
            report.info("C5b", "reviewed revision and pull request head: content identical", **here)
        gap = chain_gap(reviews, head_tree)
        if gap:
            report.unavailable("C5d", f"review coverage chain not shown: {gap}", **here)
        else:
            report.info("C5d", "chain continuous; coverage is as declared, completeness not verified", **here)
    if head_tree != tree_of(merge):
        report.unavailable("C5e", "combined content was not separately reviewed", **here)
    else:
        report.info("C5e", "pull request head and merge result: content identical", **here)


def check_milestones(report, record, evidence, shallow):
    listed = set()
    for milestone in record["milestones"]:
        name = clean(milestone["id"], 40)
        here = {"where": name}
        prs = milestone["prs"]
        listed.update(prs)
        found = [evidence.get(pr, ("NONE", None, None)) for pr in prs]
        kinds = [item[0] for item in found]
        uncertain = any(kind in ("CANDIDATE", "AMBIGUOUS") for kind in kinds)
        note = " (history is shallow)" if shallow else ""
        implementation = milestone["implementation"]
        state = milestone["owner_acceptance"]["state"]
        if implementation == "NOT_STARTED":
            if "MERGED" in kinds and not shallow:
                report.finding("C4a", "NOT_STARTED but a listed pull request is merged", **here)
            elif uncertain or (shallow and kinds):
                report.unavailable("C4a", f"cannot tell whether a listed pull request is merged{note}", **here)
        elif implementation == "IN_PROGRESS" and "open_scope" not in milestone and kinds:
            if not shallow and all(kind == "MERGED" for kind in kinds):
                report.finding("C4a", "IN_PROGRESS without open_scope but every listed pull request is merged", **here)
            elif shallow or "NONE" not in kinds:
                report.unavailable("C4a", f"cannot tell whether every listed pull request is merged{note}", **here)
        if state == "ACCEPTED" and implementation != "COMPLETE":
            report.finding("C4b", "owner ACCEPTED but implementation is not COMPLETE", **here)
        shown = "ACCEPTED (declared, not verified)" if state == "ACCEPTED" else state
        report.info("owner", f"implementation {implementation}; owner acceptance {shown}", **here)
        for pr, item in zip(prs, found):
            reviews = [r for r in milestone["reviews"] if r["pr"] == pr]
            check_pr(report, pr, reviews, item, shallow, f"{name} PR #{pr}")
    others = sorted(pr for pr, item in evidence.items() if item[0] == "MERGED" and pr not in listed)
    if others:
        report.info("inventory", clean("merged pull requests not in the record: "
                                       + ", ".join(f"#{pr}" for pr in others)))


# Documentation impact (C6)

def check_impact(report, base, head, shallow, config):
    if not base or not head:
        report.unavailable("C6", "no commit range given (--base and --head)")
        return
    if resolve(base, "commit") is None or resolve(head, "commit") is None:
        report.unavailable("C6", "a range revision is not in this clone")
        return
    if shallow:
        report.unavailable("C6", "history is shallow")
        return
    integrations = []
    if base != head:
        for sha, parents, subject in first_parent_log(head):
            if sha == base:
                break
            integrations.append((sha, parents, subject))
        else:
            report.unavailable("C6", "base is not on the first-parent chain of head")
            return
    report.info("C6", f"{len(integrations)} integrations evaluated; "
                      "a rebase-merged pull request appears as several commits")
    exact = {p for p in config["impact_paths"] if not p.endswith("/")}
    prefixes = tuple(p for p in config["impact_paths"] if p.endswith("/"))
    not_documentation = {config["status_path"], *config["non_documentation"]}
    for sha, parents, subject in reversed(integrations):
        out = git("diff-tree", "-r", "-z", "--name-only", "--no-renames", "--no-ext-diff", "--no-textconv",
                  "--end-of-options", parents[0], sha, "--")[1]
        paths = [p for p in out.decode("utf-8", "surrogateescape").split("\0") if p]
        if not any(p in exact or p.startswith(prefixes) for p in paths):
            continue
        match = merge_match(subject, config["merge_styles"]) or CANDIDATE_SUBJECT_RE.search(subject)
        label = {"where": f"{sha[:7]} " + (f"PR #{int(match[1])}" if match else "no PR number")}
        if any(p.lower().endswith(".md") and p not in not_documentation for p in paths):
            report.info("C6", "code or contract files and documentation changed; "
                              "sufficiency is not evaluated", **label)
        else:
            report.finding("C6", "code or contract files changed without documentation (advisory)", **label)


# Output

def location(path, line, where):
    if path is not None:
        return " " + clean(path) + (f":{line}" if line else "")
    return f" [{where}]" if where else ""


def escape_data(text):
    return text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def escape_property(text):
    return escape_data(text).replace(":", "%3A").replace(",", "%2C")


def guard(line):
    """No plain output line may be read as a workflow command."""
    line = line[:MAX_LINE]
    return "| " + line if line.lstrip().startswith(("::", "##[")) else line


def render(report, style):
    title = "INCOMPLETE CHECK" if report.count("UNAVAILABLE") else "CHECK COMPLETE"
    body = [f"FINDING: {report.count('FINDING')}, UNAVAILABLE: {report.count('UNAVAILABLE')}, CHECKER_ERROR: 0",
            "Committed HEAD only. Pull request evidence is derived from commit messages."]
    commands = {"FINDING": "warning", "UNAVAILABLE": "notice"}
    for kind in ("FINDING", "UNAVAILABLE", "INFO"):
        items = [item for item in report.items if item[0] == kind]
        for _, code, message, path, line, where in items[:MAX_SHOWN]:
            text = f"{kind} {code}{location(path, line, where)}: {message}"
            if style == "github" and kind in commands:
                properties = [f"title={escape_property(code)}"]
                if path is not None:
                    properties.append(f"file={escape_property(clean(path))}")
                    if line:
                        properties.append(f"line={line}")
                body.append(f"::{commands[kind]} {','.join(properties)}::{escape_data(text[:MAX_LINE])}")
            else:
                body.append(guard(text))
        if len(items) > MAX_SHOWN:
            body.append(f"{len(items) - MAX_SHOWN} more {kind} lines omitted")
    if style == "markdown":
        # Everything derived from the repository stays inside a code block, where it is inert.
        return "\n".join([f"### Context check: {title}", "", "```text", *body, "```", ""])
    return "\n".join([f"Context check: {title}", *body, ""])


def render_error(reason, style):
    text = f"CHECKER_ERROR: {reason}"
    if style == "github":
        return f"::error title=CHECKER_ERROR::{escape_data(text)}\n"
    if style == "markdown":
        return f"### Context check: CHECKER_ERROR\n\n```text\n{text}\n```\n"
    return text + "\n"


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise CheckerError("invalid arguments (see --help)")


def parse_args(argv):
    parser = Parser(prog="check_context.py", description=HELP, allow_abbrev=False,
                    formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--version", action="version", version=VERSION)
    parser.add_argument("--config", default=CONFIG_PATH, help="repository-relative configuration path")
    parser.add_argument("--base", default="", help="C6 range start: full commit SHA")
    parser.add_argument("--head", default="", help="C6 range end: full commit SHA")
    parser.add_argument("--format", default="text", choices=("text", "github", "markdown"))
    args = parser.parse_args(argv)
    for value in (args.base, args.head):
        if value and not SHA_RE.fullmatch(value):
            raise CheckerError("--base and --head must be full lowercase commit SHAs")
    if not is_plain_path(args.config):
        raise CheckerError("--config must be a plain repository-relative path")
    return args


def run(args):
    report = Report()
    head = git("rev-parse", "--verify", "--end-of-options", "HEAD^{commit}")[1].decode("ascii").strip()
    shallow = git("rev-parse", "--is-shallow-repository")[1].strip() != b"false"
    files = read_tree(head)
    config = load_config(files, args.config)
    verify_pin(config["checker"], files)
    record = load_record(report, files, config["status_path"])
    check_links(report, files)
    if record is None:
        report.unavailable("C4/C5", "not evaluated because the status record has findings")
    else:
        evidence = pr_evidence(first_parent_log(head), config["merge_styles"])
        check_milestones(report, record, evidence, shallow)
    check_impact(report, args.base, args.head, shallow, config)
    return report


def requested_style(argv):
    for index, value in enumerate(argv):
        for style in ("github", "markdown"):
            if value == f"--format={style}" or argv[index:index + 2] == ["--format", style]:
                return style
    return "text"


def main(argv=None):
    argv = sys.argv[1:] if argv is None else list(argv)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")
    try:
        args = parse_args(argv)
        output, code = render(run(args), args.format), 0
    except CheckerError as error:
        output, code = render_error(str(error), requested_style(argv)), 2
    except Exception as error:  # sanitized on purpose: no traceback, no paths
        output, code = render_error(f"internal error ({type(error).__name__})", requested_style(argv)), 2
    sys.stdout.write(output)
    return code


if __name__ == "__main__":
    sys.exit(main())
