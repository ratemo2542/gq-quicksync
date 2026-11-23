#!/usr/bin/env python3
"""gq - Git QuickSync

A small, dependency-free Python CLI that reviews, commits and pushes your work
SAFELY: it shows a plan and asks first, blocks likely secrets, and never
force-pushes. This single file is the whole project: tool, documentation,
license and test suite.

REQUIREMENTS
    Python 3.8+ and git. No third-party packages.

QUICK START
    python gq.py --help
    python gq.py status                 what changed?
    python gq.py check                  scan pending changes for secrets
    python gq.py sync --dry-run         preview the plan
    python gq.py sync                   plan -> confirm -> commit -> push
    python gq.py sync -m "Fix parser"   your own commit message
    python gq.py sync --split           one commit per top-level folder
    python gq.py sync --no-push         commit only
    python gq.py sync --remote backup   push to a specific remote
    python gq.py sync --yes             skip the question (for scripts)
    python gq.py watch                  offer to sync after you stop editing
    python gq.py watch --auto           sync without asking (secret scan still blocks)
    python gq.py log -n 5               recent commits
    python gq.py -C ~/projects/notes status    run against another repository
    python gq.py selftest               run the built-in test suite

    Tip: make a shortcut, e.g.  alias gq="python /path/to/gq.py"

SAFETY DESIGN
    * Plan first: every commit and file is listed, then you answer [y/N].
      Unattended runs must opt in (--yes, or watch --auto).
    * Secret protection: blocks .env files, private keys, AWS/GitHub/Slack/Google/
      Stripe-style keys, JWTs, hard-coded passwords and files over 50 MiB.
      Reports show file and line, never the secret. Templates such as .env.example
      are allowed; a line containing "gq:allow-secret" is skipped;
      "sync --allow-secrets" overrides the block (not available in watch).
      This is a safety net, NOT a replacement for gitleaks or GitHub push protection,
      and it does not scan history.
    * Never force-pushes. A rejected push keeps your commits safe locally.
    * Refuses to run during a merge/rebase/cherry-pick, with unresolved conflicts,
      or with a nested git repository inside the working tree.

HOW REMOTES ARE CHOSEN (resolved BEFORE anything is committed)
    1. --remote NAME, if given (always honored; tracking config is left untouched)
    2. otherwise the branch's configured upstream (including a different branch name)
    3. otherwise "origin", or the only remote
    4. otherwise gq stops and asks you to choose with --remote

HOW WATCH DETECTION WORKS
    Every few seconds gq fingerprints the changed files: path, status, modification
    time, size and, for files up to 1 MiB, a content hash. Any change restarts a
    quiet-period timer (--settle, default 15 s). Only when files stop changing does
    gq offer a sync, and a declined offer is not repeated until you edit again.

FILE NAMES AND RENAMES
    Git output is parsed NUL-separated and paths are passed to git literally, so
    spaces, quotes, unicode, leading dashes, glob characters and newlines are safe.
    A file moved between folders (unchanged content) is one "Move" commit, even
    with --split.

EXIT CODES
    0 success or nothing to do | 1 error | 2 you declined | 3 blocked by secret scan

LIMITATIONS
    * A file that is moved AND edited is committed as a delete plus an add.
    * The whole repository is synced; -C selects which repository, not a subfolder.
    * Review the plan: gq is a helper, not a guarantee.

LICENSE (MIT)
    Copyright (c) 2026 Lucky Samuel

    Permission is hereby granted, free of charge, to any person obtaining a copy of
    this software and associated documentation files (the "Software"), to deal in
    the Software without restriction, including without limitation the rights to
    use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies
    of the Software, and to permit persons to whom the Software is furnished to do
    so, subject to the following conditions:

    The above copyright notice and this permission notice shall be included in all
    copies or substantial portions of the Software.

    THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
    IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS
    FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR
    COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER
    IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN
    CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
"""
from __future__ import annotations

__version__ = "2.0.0"

# ------------------------------------------------------------------------
# gitops
# ------------------------------------------------------------------------
import os
from dataclasses import dataclass
from pathlib import Path
import subprocess
from typing import Dict, List, Optional, Tuple


class GitError(Exception):
    """A git command failed, or the repository is in a state gq refuses to touch."""


# --------------------------------------------------------------------------
# Running git
# --------------------------------------------------------------------------

def _env() -> Dict[str, str]:
    env = dict(os.environ)
    env["GIT_LITERAL_PATHSPECS"] = "1"
    return env


def _decode(data: Optional[bytes]) -> str:
    # surrogateescape lets odd (non-UTF-8) file names survive a round trip.
    return (data or b"").decode("utf-8", "surrogateescape")


def _run(args: List[str], cwd: Path, stdin: Optional[bytes] = None,
         capture: bool = True) -> Tuple[int, str, str]:
    try:
        proc = subprocess.run(
            ["git", *args], cwd=str(cwd), env=_env(), input=stdin,
            stdout=subprocess.PIPE if capture else None,
            stderr=subprocess.PIPE if capture else None,
        )
    except FileNotFoundError:
        raise GitError("git was not found. Install git and make sure it is on your PATH.")
    return proc.returncode, _decode(proc.stdout), _decode(proc.stderr)


def run_git(args: List[str], cwd: Path, *, stdin: Optional[bytes] = None,
            capture: bool = True) -> str:
    """Run git and return stdout. Raises GitError on a non-zero exit code."""
    code, out, err = _run(args, cwd, stdin, capture)
    if code != 0:
        detail = (err.strip() or out.strip()) if capture else "see the git output above"
        raise GitError(f"git {args[0]} failed: {detail}")
    return out


def try_git(args: List[str], cwd: Path) -> Optional[str]:
    """Run git; return stripped stdout, or None if it exited non-zero."""
    code, out, _ = _run(args, cwd)
    return out.strip() if code == 0 else None


def nul_join(paths: List[str]) -> bytes:
    """Encode paths as a NUL-terminated byte stream for --pathspec-from-file."""
    return "".join(p + "\0" for p in paths).encode("utf-8", "surrogateescape")


# --------------------------------------------------------------------------
# Repository state
# --------------------------------------------------------------------------

def find_repo_root(path: Path) -> Path:
    top = try_git(["rev-parse", "--show-toplevel"], path)
    if not top:
        raise GitError(f"'{path}' is not inside a git repository")
    return Path(top)


def operation_in_progress(root: Path) -> Optional[str]:
    """Name an unfinished merge/rebase/etc., which we refuse to commit into."""
    markers = {
        "MERGE_HEAD": "a merge",
        "CHERRY_PICK_HEAD": "a cherry-pick",
        "REVERT_HEAD": "a revert",
        "rebase-merge": "a rebase",
        "rebase-apply": "a rebase or 'git am'",
    }
    for name, label in markers.items():
        found = try_git(["rev-parse", "--git-path", name], root)
        if found and (root / found).exists():
            return label
    return None


def current_branch(root: Path) -> str:
    branch = try_git(["symbolic-ref", "--short", "-q", "HEAD"], root)
    if not branch:
        raise GitError("HEAD is detached. Check out a branch before using gq.")
    return branch


# --------------------------------------------------------------------------
# Changes
# --------------------------------------------------------------------------

@dataclass(frozen=True)
class Change:
    """One changed path, as reported by `git status --porcelain -z`.

    `status` is git's two-letter XY code (e.g. " M", "A ", "??", "R ").
    For renames, `path` is the new name and `orig_path` the old one.
    """

    path: str
    status: str
    orig_path: Optional[str] = None

    @property
    def is_conflict(self) -> bool:
        return "U" in self.status or self.status in ("AA", "DD")

    @property
    def kind(self) -> str:
        s = self.status
        if self.is_conflict:
            return "Conflict"
        if "R" in s:
            return "Rename"
        if "D" in s:
            return "Remove"
        if "A" in s or "?" in s or "C" in s:
            return "Add"
        return "Update"

    @property
    def all_paths(self) -> List[str]:
        """Every path that must be staged for this change (both sides of a rename)."""
        if self.orig_path and "R" in self.status:
            return [self.path, self.orig_path]
        return [self.path]


def parse_status(raw: str) -> List[Change]:
    """Parse `git status --porcelain=v1 -z` output.

    Format: "XY path\\0" per entry; renames/copies are "XY new\\0old\\0".
    """
    tokens = raw.split("\0")
    changes: List[Change] = []
    i = 0
    while i < len(tokens):
        entry = tokens[i]
        i += 1
        if len(entry) < 4:  # the empty string after the final NUL
            continue
        xy, path = entry[:2], entry[3:]
        orig = None
        if "R" in xy or "C" in xy:
            if i < len(tokens):
                orig = tokens[i]
                i += 1
        changes.append(Change(path, xy, orig))
    return changes


def pair_exact_renames(root: Path, changes: List[Change], limit: int = 200) -> List[Change]:
    """Turn (deleted file + new file with identical content) into one rename.

    git only reports renames once both sides are staged. For an unstaged move
    we find them ourselves, so a move between folders stays one logical change
    (important for --split, which would otherwise commit the two halves apart).
    """
    deleted = [c for c in changes if c.status in (" D", "D ")]
    added = [c for c in changes if c.status in ("??", "A ", "AM")
             and not c.path.endswith("/")]
    if not deleted or not added or len(added) > limit:
        return changes

    code, listing, _ = _run(["ls-tree", "-r", "-z", "HEAD"], root)
    if code != 0:  # no commits yet: nothing can be renamed
        return changes
    head_sha: Dict[str, str] = {}
    for record in listing.split("\0"):
        if record:
            meta, _, path = record.partition("\t")
            head_sha[path] = meta.split()[2]

    by_sha: Dict[str, List[Change]] = {}
    for c in deleted:
        if c.path in head_sha:
            by_sha.setdefault(head_sha[c.path], []).append(c)
    if not by_sha:
        return changes

    candidates = [c for c in added if (root / c.path).is_file()
                  and not (root / c.path).is_symlink()]
    hashes: List[str] = []
    for start in range(0, len(candidates), 100):
        chunk = candidates[start:start + 100]
        code, out, _ = _run(["hash-object", "--", *[c.path for c in chunk]], root)
        if code != 0:
            return changes
        hashes.extend(out.split("\n")[:len(chunk)])

    consumed = set()
    renames: List[Change] = []
    for c, sha in zip(candidates, hashes):
        sources = by_sha.get(sha)
        if sources:
            old = sources.pop(0)
            consumed.update([c, old])
            renames.append(Change(c.path, "R ", old.path))

    if not renames:
        return changes
    result = [c for c in changes if c not in consumed] + renames
    return sorted(result, key=lambda c: c.path)


def get_changes(root: Path, *, pair_renames: bool = False) -> List[Change]:
    raw = run_git(["status", "--porcelain=v1", "-z", "--untracked-files=all"], root)
    changes = parse_status(raw)
    return pair_exact_renames(root, changes) if pair_renames else changes


# --------------------------------------------------------------------------
# Staging, committing, pushing
# --------------------------------------------------------------------------

def stage(root: Path, paths: List[str]) -> None:
    """Stage exactly these paths (additions, edits and deletions)."""
    run_git(["add", "-A", "--pathspec-from-file=-", "--pathspec-file-nul"],
            root, stdin=nul_join(paths))


def commit(root: Path, message: str, paths: List[str]) -> bool:
    """Commit only `paths`. Returns False if there was nothing to commit."""
    code, out, err = _run(
        ["commit", "-m", message, "--only",
         "--pathspec-from-file=-", "--pathspec-file-nul"],
        root, stdin=nul_join(paths))
    if code == 0:
        return True
    text = out + err
    if "nothing to commit" in text or "no changes added" in text \
            or "nothing added to commit" in text:
        return False
    raise GitError(f"git commit failed: {(err.strip() or out.strip())}")


@dataclass(frozen=True)
class PushTarget:
    remote: str
    branch: str          # branch name on the remote side
    set_upstream: bool   # only when the branch had no upstream at all

    @property
    def description(self) -> str:
        return f"{self.remote}/{self.branch}"


def list_remotes(root: Path) -> List[str]:
    out = try_git(["remote"], root) or ""
    return [line for line in out.splitlines() if line]


def get_upstream(root: Path, branch: str) -> Optional[Tuple[str, str]]:
    """Return (remote, remote_branch) the branch tracks, or None."""
    remote = try_git(["config", "--get", f"branch.{branch}.remote"], root)
    merge = try_git(["config", "--get", f"branch.{branch}.merge"], root)
    if not remote or not merge or remote == ".":
        return None
    prefix = "refs/heads/"
    name = merge[len(prefix):] if merge.startswith(prefix) else merge
    return remote, name


def resolve_push_target(root: Path, branch: str, remote_arg: Optional[str]) -> PushTarget:
    """Decide exactly where a push will go, before anything is committed.

    Priority for the remote: --remote, then the branch's upstream, then
    "origin", then the only remote. An explicit --remote is always honored,
    even when the branch tracks a different remote (the tracking config is
    left untouched in that case).
    """
    remotes = list_remotes(root)
    if not remotes:
        raise GitError("no git remote is configured. Add one with: "
                       "git remote add origin <url>")
    upstream = get_upstream(root, branch)

    if remote_arg:
        if remote_arg not in remotes:
            raise GitError(f"remote '{remote_arg}' does not exist "
                           f"(available: {', '.join(remotes)})")
        remote = remote_arg
    elif upstream:
        remote = upstream[0]
    elif "origin" in remotes:
        remote = "origin"
    elif len(remotes) == 1:
        remote = remotes[0]
    else:
        raise GitError("several remotes exist and none is 'origin'. "
                       f"Choose one with --remote ({', '.join(remotes)})")

    dest = upstream[1] if upstream and upstream[0] == remote else branch
    return PushTarget(remote, dest, set_upstream=upstream is None)


def push(root: Path, target: PushTarget) -> None:
    """Push HEAD to the target. Never forces. Output is shown live."""
    args = ["push"]
    if target.set_upstream:
        args.append("-u")
    args += [target.remote, f"HEAD:refs/heads/{target.branch}"]
    try:
        run_git(args, root, capture=False)
    except GitError:
        raise GitError(
            f"push to {target.description} failed. Your commits are safe locally. "
            "If the remote has newer commits, run 'git pull --rebase' first. "
            "gq never force-pushes.")


def recent_log(root: Path, count: int) -> str:
    out = try_git(["log", f"-{count}", "--pretty=format:%h %ad %s", "--date=short"], root)
    return out if out is not None else ""

# ------------------------------------------------------------------------
# secretscan
# ------------------------------------------------------------------------
import fnmatch
import re
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional, Sequence, Tuple


ALLOW_MARKER = "gq:allow-secret"
SCAN_LIMIT_BYTES = 1024 * 1024          # only scan text files up to 1 MiB
MAX_FILE_BYTES = 50 * 1024 * 1024       # GitHub rejects files over 100 MiB

# Names that are fine to commit even though they look sensitive.
SAFE_SUFFIXES = (".example", ".sample", ".template", ".dist", ".tpl", ".tmpl")

SENSITIVE_NAMES: List[Tuple[str, str]] = [
    (".env", "environment file (often holds secrets)"),
    (".env.*", "environment file (often holds secrets)"),
    ("*.pem", "certificate or private key file"),
    ("*.key", "private key file"),
    ("*.p12", "private key bundle"),
    ("*.pfx", "private key bundle"),
    ("*.jks", "Java keystore"),
    ("*.keystore", "keystore"),
    ("id_rsa", "SSH private key"),
    ("id_dsa", "SSH private key"),
    ("id_ecdsa", "SSH private key"),
    ("id_ed25519", "SSH private key"),
    (".netrc", "stored login credentials"),
    (".pgpass", "stored database password"),
    ("credentials.json", "credentials file"),
    ("service-account*.json", "cloud service account key"),
    ("secrets.*", "secrets file"),
    ("*.kdbx", "password manager database"),
    ("terraform.tfstate", "Terraform state (can contain secrets)"),
    ("terraform.tfstate.backup", "Terraform state (can contain secrets)"),
]
SENSITIVE_DIRS = {".ssh": "SSH directory", ".aws": "AWS credentials directory",
                  ".gnupg": "GPG keyring directory"}

_RULES = [
    ("AWS access key ID", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GitHub token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})\b")),
    ("Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("Stripe live key", re.compile(r"\b[sr]k_live_[0-9A-Za-z]{16,}\b")),
    ("API key (sk- style)", re.compile(r"\bsk-(?:ant-)?[A-Za-z0-9_\-]{32,}\b")),
    ("Private key block", re.compile(r"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----")),
    ("JSON Web Token", re.compile(
        r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
]
_GENERIC = re.compile(
    r"""\b[\w.-]*(?:api[_-]?key|secret|token|passw(?:or)?d|pwd|auth[_-]?key)[\w.-]*"""
    r"""\s*[:=]\s*["']([^"'\s]{12,})["']""", re.IGNORECASE)
_PLACEHOLDER_HINTS = ("example", "your", "xxxx", "changeme", "placeholder", "dummy",
                      "sample", "todo", "<", ">", "${", "{{", "%(", "****", "redacted")


@dataclass(frozen=True)
class Finding:
    """A potential problem. Never stores the secret value itself."""

    path: str
    rule: str
    line: Optional[int] = None

    def __str__(self) -> str:
        where = f"{self.path}:{self.line}" if self.line else self.path
        return f"{where}  {self.rule}"


def check_path_name(path: str) -> Optional[str]:
    """Return a description if the file *name* looks sensitive, else None."""
    parts = path.lower().split("/")
    name = parts[-1]
    if name.endswith(SAFE_SUFFIXES):
        return None
    for directory in parts[:-1]:
        if directory in SENSITIVE_DIRS:
            return SENSITIVE_DIRS[directory]
    for pattern, description in SENSITIVE_NAMES:
        if fnmatch.fnmatchcase(name, pattern):
            return description
    return None


def _looks_like_placeholder(value: str) -> bool:
    lowered = value.lower()
    return any(hint in lowered for hint in _PLACEHOLDER_HINTS)


def scan_text(text: str) -> List[Tuple[int, str]]:
    """Return (line_number, rule_name) for each suspicious line."""
    results: List[Tuple[int, str]] = []
    for number, line in enumerate(text.splitlines(), 1):
        if ALLOW_MARKER in line:
            continue
        hit = False
        for rule, pattern in _RULES:
            if pattern.search(line):
                results.append((number, rule))
                hit = True
        if not hit:
            for match in _GENERIC.finditer(line):
                if not _looks_like_placeholder(match.group(1)):
                    results.append((number, "Hard-coded credential assignment"))
                    break
    return results


def scan_changes(root: Path, changes: Sequence[Change],
                 max_file_bytes: int = MAX_FILE_BYTES) -> List[Finding]:
    """Scan the files that are about to be committed."""
    findings: List[Finding] = []
    for change in changes:
        if change.kind == "Remove":
            continue
        name_rule = check_path_name(change.path)
        if name_rule:
            findings.append(Finding(change.path, f"sensitive file name: {name_rule}"))
        full = root / change.path
        try:
            info = full.lstat()
        except OSError:
            continue
        if not stat.S_ISREG(info.st_mode):
            continue
        if info.st_size > max_file_bytes:
            limit_mb = max_file_bytes // (1024 * 1024)
            findings.append(Finding(
                change.path, f"file is larger than {limit_mb} MiB "
                             "(GitHub rejects files over 100 MiB)"))
            continue
        if info.st_size > SCAN_LIMIT_BYTES:
            continue
        try:
            data = full.read_bytes()
        except OSError:
            continue
        if b"\0" in data[:8192]:  # binary file
            continue
        for number, rule in scan_text(data.decode("utf-8", "replace")):
            findings.append(Finding(change.path, rule, number))
    return findings

# ------------------------------------------------------------------------
# sync
# ------------------------------------------------------------------------
import re
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional

from pathlib import Path


_VERBS = ["Add", "Update", "Remove", "Move", "Rename"]
_LETTER = {"Add": "A", "Update": "M", "Remove": "D", "Rename": "R"}
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


def safe(text: str) -> str:
    """Make a file name safe to print or put in a commit message."""
    text = text.encode("utf-8", "replace").decode("utf-8")
    return _CONTROL.sub("?", text)


def _basename(path: str) -> str:
    return safe(path.rstrip("/").rsplit("/", 1)[-1])


def describe(change: Change) -> str:
    """One display line, e.g. 'M  src/app.py' or 'R  old.txt -> new.txt'."""
    letter = _LETTER.get(change.kind, "?")
    if change.kind == "Rename" and change.orig_path:
        return f"{letter}  {safe(change.orig_path)} -> {safe(change.path)}"
    return f"{letter}  {safe(change.path)}"


def build_message(changes: List[Change]) -> str:
    """Write a short commit message from the changes themselves."""
    buckets: Dict[str, List[str]] = {verb: [] for verb in _VERBS}
    for change in changes:
        if change.kind not in buckets:
            continue
        if change.kind == "Rename" and change.orig_path:
            old, new = _basename(change.orig_path), _basename(change.path)
            if old == new:  # same name, different folder
                folder = change.path.rsplit("/", 1)[0] + "/" if "/" in change.path else "top level"
                buckets["Move"].append(f"{new} to {safe(folder)}")
            else:
                buckets["Rename"].append(f"{old} -> {new}")
        else:
            buckets[change.kind].append(_basename(change.path))
    parts = []
    for verb in _VERBS:
        names = buckets[verb]
        if names:
            extra = len(names) - 3
            parts.append(f"{verb} {', '.join(names[:3])}" + (f" +{extra} more" if extra > 0 else ""))
    return "; ".join(parts) or "Update files"


@dataclass
class CommitGroup:
    label: str
    changes: List[Change]
    message: str

    @property
    def paths(self) -> List[str]:
        seen: List[str] = []
        for change in self.changes:
            for path in change.all_paths:
                if path not in seen:
                    seen.append(path)
        return seen


def group_changes(changes: List[Change], split: bool, message: Optional[str] = None) -> List[CommitGroup]:
    """Group changes into commits. With split=True: one commit per top-level folder.

    A rename is grouped by its *new* location and carries both paths, so
    moving a file between folders never ends up half in one commit and half
    in another.
    """
    if not split:
        return [CommitGroup("all", changes, message or build_message(changes))]
    buckets: Dict[str, List[Change]] = {}
    for change in changes:
        top = change.path.split("/", 1)[0] if "/" in change.path else "(root)"
        buckets.setdefault(top, []).append(change)
    groups = []
    for label in sorted(buckets, key=lambda k: (k != "(root)", k)):
        items = buckets[label]
        text = f"{message} ({safe(label)})" if message else build_message(items)
        groups.append(CommitGroup(label, items, text))
    return groups


@dataclass
class SyncOptions:
    message: Optional[str] = None
    split: bool = False
    push: bool = True
    remote: Optional[str] = None
    assume_yes: bool = False
    allow_secrets: bool = False
    dry_run: bool = False


@dataclass
class SyncResult:
    status: str  # nothing | blocked | dry-run | declined | committed
    commits: int = 0
    pushed: bool = False
    findings: List[Finding] = field(default_factory=list)


def report_findings(findings: List[Finding], out: Callable[[str], None]) -> None:
    out(f"Potential secrets or risky files detected ({len(findings)}):")
    for finding in findings:
        out(f"  ! {safe(str(finding))}")
    out("Remove or ignore these files (e.g. add them to .gitignore). "
        "For a false positive on one line, add the marker 'gq:allow-secret'.")


def sync(root: Path, opts: SyncOptions, *, confirm: Callable[[str], bool],
         out: Callable[[str], None] = print) -> SyncResult:
    """Run the full workflow. Raises GitError on git problems."""
    busy = operation_in_progress(root)
    if busy:
        raise GitError(f"{busy} is in progress. Finish or abort it before using gq.")

    changes = get_changes(root, pair_renames=True)
    if not changes:
        out("Nothing to commit.")
        return SyncResult("nothing")

    conflicts = [c for c in changes if c.is_conflict]
    if conflicts:
        names = ", ".join(safe(c.path) for c in conflicts[:5])
        raise GitError(f"unresolved merge conflicts in: {names}")
    nested = [c for c in changes if c.path.endswith("/")]
    if nested:
        raise GitError(f"'{safe(nested[0].path)}' is a nested git repository. "
                       "Add it to .gitignore or handle it manually.")

    # Resolve the push destination BEFORE committing anything, so a bad
    # --remote or a detached HEAD can never leave a half-finished run.
    target = None
    if opts.push and not opts.dry_run:
        target = resolve_push_target(root, current_branch(root), opts.remote)
    elif opts.push:
        try:
            target = resolve_push_target(root, current_branch(root), opts.remote)
        except GitError as exc:
            out(f"Note: push would fail: {exc}")

    findings = scan_changes(root, changes)
    if findings:
        report_findings(findings, out)
        if not opts.allow_secrets:
            out("Blocked: nothing was committed.")
            return SyncResult("blocked", findings=findings)
        out("Continuing because --allow-secrets was given.")

    groups = group_changes(changes, opts.split, opts.message)
    where = f" -> push to {target.description}" if target else ""
    out(f"Plan: {len(groups)} commit(s), {len(changes)} change(s){where}")
    for number, group in enumerate(groups, 1):
        out(f"  [{number}] {group.message}")
        for change in group.changes:
            out(f"        {describe(change)}")

    if opts.dry_run:
        out("Dry run: nothing was changed.")
        return SyncResult("dry-run", findings=findings)

    if not opts.assume_yes:
        action = f"commit and push to {target.description}" if target else "commit"
        if not confirm(f"Proceed to {action}?"):
            out("Cancelled. Nothing was changed.")
            return SyncResult("declined", findings=findings)

    created = 0
    try:
        for group in groups:
            stage(root, group.paths)
            if commit(root, group.message, group.paths):
                created += 1
                out(f"committed: {group.message}")
    except GitError as exc:
        raise GitError(f"{exc} ({created} commit(s) were created; nothing was pushed)")

    pushed = False
    if target and created:
        push(root, target)
        pushed = True
        out(f"pushed -> {target.description}")
    return SyncResult("committed", commits=created, pushed=pushed, findings=findings)

# ------------------------------------------------------------------------
# watch
# ------------------------------------------------------------------------
import hashlib
import os
import stat
import time
from pathlib import Path
from typing import Callable, List, Optional


HASH_LIMIT_BYTES = 1024 * 1024


def fingerprint(root: Path, changes: List[Change]) -> Optional[str]:
    """Return a short digest describing the current state of all changed files."""
    if not changes:
        return None
    digest = hashlib.blake2b(digest_size=16)
    for change in sorted(changes, key=lambda c: c.path):
        header = f"{change.status}\0{change.path}\0{change.orig_path}\0"
        digest.update(header.encode("utf-8", "surrogateescape"))
        full = root / change.path
        try:
            info = os.lstat(full)
        except OSError:
            digest.update(b"missing")
            continue
        digest.update(f"{info.st_mtime_ns}:{info.st_size}".encode())
        if stat.S_ISREG(info.st_mode) and info.st_size <= HASH_LIMIT_BYTES:
            try:
                with open(full, "rb") as handle:
                    for block in iter(lambda: handle.read(65536), b""):
                        digest.update(block)
            except OSError:
                digest.update(b"unreadable")
    return digest.hexdigest()


class ChangeTracker:
    """Decides when edits have 'settled' and it is time to offer a sync.

    * Any new fingerprint restarts the quiet-period timer.
    * Once the files stay unchanged for `settle` seconds, update() returns True.
    * After mark_handled(), the same fingerprint is never offered again, so a
      declined prompt does not nag; any further edit makes it eligible again.
    """

    def __init__(self, settle: float):
        self.settle = settle
        self.last: Optional[str] = None
        self.since: float = 0.0
        self.handled: Optional[str] = None

    def update(self, fp: Optional[str], now: float) -> bool:
        if fp is None:
            self.last = self.handled = None
            return False
        if fp != self.last:
            self.last, self.since = fp, now
            return False
        if fp == self.handled:
            return False
        return now - self.since >= self.settle

    def mark_handled(self, fp: Optional[str]) -> None:
        self.handled = fp


def watch_loop(root: Path, opts: SyncOptions, *, confirm: Callable[[str], bool],
               interval: float = 2.0, settle: float = 15.0,
               out: Callable[[str], None] = print,
               sleep: Callable[[float], None] = time.sleep,
               clock: Callable[[], float] = time.monotonic,
               max_ticks: Optional[int] = None) -> None:
    """Poll for changes until interrupted (or max_ticks, used by the tests)."""
    tracker = ChangeTracker(settle)
    ticks = 0
    while max_ticks is None or ticks < max_ticks:
        ticks += 1
        fp = None
        try:
            fp = fingerprint(root, get_changes(root))
            if tracker.update(fp, clock()):
                sync(root, opts, confirm=confirm, out=out)
                tracker.mark_handled(fp)
        except GitError as exc:
            out(f"error: {safe(str(exc))}")
            tracker.mark_handled(fp)
        sleep(interval)

# ------------------------------------------------------------------------
# cli
# ------------------------------------------------------------------------
import argparse
import sys
from pathlib import Path
from typing import Callable, List, Optional


EXIT_OK = 0
EXIT_ERROR = 1
EXIT_DECLINED = 2
EXIT_BLOCKED = 3


def _is_interactive() -> bool:
    return sys.stdin is not None and sys.stdin.isatty()


def interactive_confirm(prompt: str) -> bool:
    try:
        answer = input(f"{prompt} [y/N] ")
    except EOFError:
        return False
    return answer.strip().lower() in ("y", "yes")


def refuse_confirm(prompt: str) -> bool:
    print("Not running in a terminal, so gq cannot ask for confirmation. "
          "Re-run with --yes to proceed.")
    return False


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="gq",
        description="gq - Git QuickSync: review, commit and push your work safely.",
        epilog="Safe by default: gq shows a plan and asks before committing or "
               "pushing, blocks likely secrets, and never force-pushes.")
    parser.add_argument("-C", "--path", default=".",
                        help="folder inside the git repository (default: .)")
    parser.add_argument("-V", "--version", action="version", version=f"gq {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    def add_sync_flags(p: argparse.ArgumentParser) -> None:
        p.add_argument("--split", action="store_true",
                       help="one commit per top-level folder")
        p.add_argument("--no-push", action="store_true", help="commit only, do not push")
        p.add_argument("--remote", help="remote to push to (default: upstream, then origin)")

    s = sub.add_parser("sync", help="plan, confirm, commit and push")
    s.add_argument("-m", "--message", help="commit message (default: generated)")
    s.add_argument("-y", "--yes", action="store_true", help="skip the confirmation question")
    s.add_argument("--dry-run", action="store_true", help="show the plan only")
    s.add_argument("--allow-secrets", action="store_true",
                   help="commit even if the secret scan reports findings (use with care)")
    add_sync_flags(s)

    w = sub.add_parser("watch", help="offer to sync after you stop editing")
    w.add_argument("--auto", action="store_true",
                   help="sync WITHOUT asking (secret scan still blocks risky files)")
    w.add_argument("--interval", type=float, default=2.0, help="seconds between checks")
    w.add_argument("--settle", type=float, default=15.0,
                   help="quiet seconds before offering a sync")
    add_sync_flags(w)

    sub.add_parser("selftest", help="run the built-in test suite (needs git)")
    sub.add_parser("status", help="show pending changes")
    sub.add_parser("check", help="scan pending changes for secrets, without committing")
    lg = sub.add_parser("log", help="recent commits")
    lg.add_argument("-n", type=int, default=10)
    return parser


def cmd_status(root: Path) -> int:
    branch = current_branch(root)
    upstream = get_upstream(root, branch)
    tracking = f" (tracking {upstream[0]}/{upstream[1]})" if upstream else " (no upstream)"
    changes = get_changes(root, pair_renames=True)
    print(f"Branch: {safe(branch)}{tracking}")
    if not changes:
        print("Clean: nothing to commit.")
        return EXIT_OK
    print(f"Changes: {len(changes)}")
    for change in changes:
        print(f"  {describe(change)}")
    findings = scan_changes(root, changes)
    if findings:
        print(f"\n{len(findings)} potential secret(s) found. Run 'gq check' for details.")
    return EXIT_OK


def cmd_check(root: Path) -> int:
    findings = scan_changes(root, get_changes(root, pair_renames=True))
    if findings:
        report_findings(findings, print)
        return EXIT_BLOCKED
    print("No secrets or risky files found in pending changes.")
    return EXIT_OK


def main(argv: Optional[List[str]] = None,
         confirm: Optional[Callable[[str], bool]] = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "selftest":
        return run_selftest()
    try:
        start = Path(args.path).expanduser()
        if not start.is_dir():
            raise GitError(f"folder does not exist: {start}")
        root = find_repo_root(start.resolve())
        if confirm is None:
            confirm = interactive_confirm if _is_interactive() else refuse_confirm

        if args.command == "status":
            return cmd_status(root)
        if args.command == "check":
            return cmd_check(root)
        if args.command == "log":
            text = recent_log(root, args.n)
            print("\n".join(safe(line) for line in text.splitlines()) if text else "No commits yet.")
            return EXIT_OK

        if args.command == "sync":
            if args.message is not None and not args.message.strip():
                raise GitError("the commit message must not be empty")
            opts = SyncOptions(message=args.message, split=args.split,
                               push=not args.no_push, remote=args.remote,
                               assume_yes=args.yes, allow_secrets=args.allow_secrets,
                               dry_run=args.dry_run)
            result = sync(root, opts, confirm=confirm)
            return {"blocked": EXIT_BLOCKED, "declined": EXIT_DECLINED}.get(result.status, EXIT_OK)

        # watch
        if not args.auto and not _is_interactive() and confirm is refuse_confirm:
            raise GitError("watch needs a terminal to ask for confirmation. "
                           "Run it in a terminal, or pass --auto.")
        opts = SyncOptions(split=args.split, push=not args.no_push, remote=args.remote,
                           assume_yes=args.auto)
        print(f"Watching {root} (Ctrl+C to stop). Offering a sync after "
              f"{args.settle:g}s without changes.")
        if args.auto:
            print("AUTO MODE: commits and pushes happen WITHOUT asking. "
                  "The secret scan still blocks risky files.")
        try:
            watch_loop(root, opts, confirm=confirm, interval=args.interval,                       settle=args.settle)
        except KeyboardInterrupt:
            print("\nStopped.")
        return EXIT_OK
    except GitError as exc:
        print(f"error: {safe(str(exc))}", file=sys.stderr)
        return EXIT_ERROR
    except KeyboardInterrupt:
        print("\nInterrupted.", file=sys.stderr)
        return 130


# ------------------------------------------------------------------------
# selftest: the project's test suite, embedded so this file is a complete repo
# ------------------------------------------------------------------------
# The tests are kept as text and only compiled when you run `python gq.py selftest`,
# so normal commands start instantly. They create throwaway git repositories (and
# bare "remote" repositories) in temporary folders with isolated git config.

_SELFTEST_SOURCE = r'''
import io, os, shutil, subprocess, sys, tempfile, unicodedata, unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

# ---- helpers ----
ON_WINDOWS = os.name == "nt"


def nfc(text):
    return unicodedata.normalize("NFC", text)


class GitTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp()).resolve()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        patcher = mock.patch.dict(os.environ, {
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_CONFIG_NOSYSTEM": "1",
            "HOME": str(self.tmp),
            "GIT_AUTHOR_NAME": "Test", "GIT_AUTHOR_EMAIL": "test@example.com",
            "GIT_COMMITTER_NAME": "Test", "GIT_COMMITTER_EMAIL": "test@example.com",
        })
        patcher.start()
        self.addCleanup(patcher.stop)
        self.repo = self.make_repo("work")

    def git(self, *args, cwd=None):
        proc = subprocess.run(["git", *args], cwd=str(cwd or self.repo),
                              capture_output=True, text=True, check=True)
        return proc.stdout.strip()

    def make_repo(self, name, bare=False):
        path = self.tmp / name
        path.mkdir()
        subprocess.run(["git", "init", "-q"] + (["--bare"] if bare else []),
                       cwd=str(path), check=True)
        subprocess.run(["git", "symbolic-ref", "HEAD", "refs/heads/main"],
                       cwd=str(path), check=True)
        return path

    def write(self, rel, text="x", repo=None):
        path = (repo or self.repo) / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        return path

    def commit_all(self, message="init"):
        self.git("add", "-A")
        self.git("commit", "-q", "-m", message)

    def add_remote(self, name="origin"):
        bare = self.make_repo(f"{name}.git", bare=True)
        self.git("remote", "add", name, str(bare))
        return bare

    def head(self, repo=None):
        return self.git("rev-parse", "HEAD", cwd=repo or self.repo)

    def count_commits(self, repo=None):
        out = subprocess.run(["git", "rev-list", "--count", "HEAD"],
                             cwd=str(repo or self.repo), capture_output=True, text=True)
        return int(out.stdout.strip()) if out.returncode == 0 else 0

    def remote_head(self, bare, branch="main"):
        proc = subprocess.run(["git", "rev-parse", f"refs/heads/{branch}"],
                              cwd=str(bare), capture_output=True, text=True)
        return proc.stdout.strip() if proc.returncode == 0 else None


# ---- test_gitops ----
class ParseStatusTests(unittest.TestCase):
    def test_simple_entries(self):
        changes = parse_status(" M a.py\0?? b.txt\0A  c.md\0")
        self.assertEqual([(c.path, c.status) for c in changes],
                         [("a.py", " M"), ("b.txt", "??"), ("c.md", "A ")])

    def test_rename_has_new_then_old(self):
        (change,) = parse_status("R  new name.txt\0old name.txt\0")
        self.assertEqual(change.kind, "Rename")
        self.assertEqual(change.path, "new name.txt")
        self.assertEqual(change.orig_path, "old name.txt")
        self.assertEqual(change.all_paths, ["new name.txt", "old name.txt"])

    def test_kinds_and_conflicts(self):
        self.assertEqual(Change("a", " D").kind, "Remove")
        self.assertEqual(Change("a", "??").kind, "Add")
        self.assertEqual(Change("a", "MM").kind, "Update")
        self.assertTrue(Change("a", "UU").is_conflict)
        self.assertTrue(Change("a", "AA").is_conflict)


class UnusualNamesTests(GitTestCase):
    def test_awkward_file_names_round_trip(self):
        names = ["with space.txt", "quo'te.txt", "-dash.txt", "star*.txt",
                 "brack[et].txt", "ünïcode.txt", "dir with space/inner file.md"]
        if not ON_WINDOWS:
            names += ['dq"uote.txt', "new\nline.txt", "tab\there.txt"]
        for name in names:
            self.write(name)
        found = {nfc(c.path) for c in get_changes(self.repo)}
        self.assertEqual(found, {nfc(n) for n in names})


class RenameDetectionTests(GitTestCase):
    def test_unstaged_move_is_paired_as_rename(self):
        self.write("src/a.py", "print('hello world')\n")
        self.commit_all()
        (self.repo / "docs").mkdir()
        (self.repo / "src" / "a.py").rename(self.repo / "docs" / "a.py")
        plain = get_changes(self.repo)
        self.assertEqual({c.kind for c in plain}, {"Remove", "Add"})
        paired = get_changes(self.repo, pair_renames=True)
        self.assertEqual(len(paired), 1)
        self.assertEqual((paired[0].kind, paired[0].path, paired[0].orig_path),
                         ("Rename", "docs/a.py", "src/a.py"))

    def test_edited_move_is_not_paired(self):
        self.write("a.py", "one\n")
        self.commit_all()
        (self.repo / "a.py").unlink()
        self.write("b.py", "different content\n")
        kinds = sorted(c.kind for c in get_changes(self.repo, pair_renames=True))
        self.assertEqual(kinds, ["Add", "Remove"])

    def test_staged_rename_is_parsed(self):
        self.write("old.txt", "some stable content\n")
        self.commit_all()
        self.git("mv", "old.txt", "new.txt")
        (change,) = get_changes(self.repo)
        self.assertEqual((change.kind, change.path, change.orig_path),
                         ("Rename", "new.txt", "old.txt"))


class BranchAndRemoteTests(GitTestCase):
    def setUp(self):
        super().setUp()
        self.write("a.txt")
        self.commit_all()

    def test_no_remote_is_an_error(self):
        with self.assertRaisesRegex(GitError, "no git remote"):
            resolve_push_target(self.repo, "main", None)

    def test_single_remote_is_used_and_upstream_set(self):
        self.add_remote("origin")
        target = resolve_push_target(self.repo, "main", None)
        self.assertEqual((target.remote, target.branch, target.set_upstream),
                         ("origin", "main", True))

    def test_origin_preferred_over_others(self):
        self.add_remote("backup")
        self.add_remote("origin")
        self.assertEqual(resolve_push_target(self.repo, "main", None).remote, "origin")

    def test_ambiguous_remotes_require_choice(self):
        self.add_remote("one")
        self.add_remote("two")
        with self.assertRaisesRegex(GitError, "several remotes"):
            resolve_push_target(self.repo, "main", None)

    def test_unknown_remote_is_rejected(self):
        self.add_remote("origin")
        with self.assertRaisesRegex(GitError, "does not exist"):
            resolve_push_target(self.repo, "main", "nope")

    def test_explicit_remote_wins_over_upstream(self):
        self.add_remote("origin")
        self.add_remote("backup")
        self.git("push", "-q", "-u", "origin", "main")
        target = resolve_push_target(self.repo, "main", "backup")
        self.assertEqual(target.remote, "backup")
        self.assertFalse(target.set_upstream)          # tracking left untouched

    def test_upstream_with_different_branch_name_is_followed(self):
        self.add_remote("origin")
        self.git("push", "-q", "-u", "origin", "main:trunk")
        self.assertEqual(get_upstream(self.repo, "main"), ("origin", "trunk"))
        target = resolve_push_target(self.repo, "main", None)
        self.assertEqual((target.remote, target.branch, target.set_upstream),
                         ("origin", "trunk", False))

    def test_detached_head_is_refused(self):
        self.git("checkout", "-q", "--detach")
        with self.assertRaisesRegex(GitError, "detached"):
            current_branch(self.repo)


# ---- test_secretscan ----
# Fake credentials are assembled at runtime so this file itself never looks
# like a leaked secret to scanners (including gq).
AWS_KEY = "AKIA" + "QWERTY123456ABCD"
GH_TOKEN = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"


class FileNameTests(unittest.TestCase):
    def test_sensitive_names_are_flagged(self):
        for name in [".env", ".env.production", "keys/server.pem", "id_rsa",
                     "deploy/cert.key", "a/.ssh/config", "credentials.json",
                     "terraform.tfstate", "secrets.yml"]:
            with self.subTest(name=name):
                self.assertIsNotNone(check_path_name(name))

    def test_templates_and_normal_files_are_fine(self):
        for name in [".env.example", "config.sample", "README.md",
                     "src/environment.py", "id_rsa.pub", "keyboard.txt"]:
            with self.subTest(name=name):
                self.assertIsNone(check_path_name(name))


class ContentTests(unittest.TestCase):
    def test_known_formats_are_found(self):
        self.assertEqual(scan_text(f"key = {AWS_KEY}")[0][1], "AWS access key ID")
        self.assertEqual(scan_text(f"t: {GH_TOKEN}")[0][1], "GitHub token")
        self.assertEqual(scan_text("-----BEGIN RSA " + "PRIVATE KEY-----")[0][1],
                         "Private key block")

    def test_generic_assignment(self):
        hits = scan_text('db_password = "s3cr3t-value-123"')  # gq:allow-secret
        self.assertEqual(hits, [(1, "Hard-coded credential assignment")])

    def test_placeholders_and_short_values_are_ignored(self):
        self.assertEqual(scan_text('api_key = "your-api-key-here"'), [])
        self.assertEqual(scan_text('password = "${DB_PASSWORD}"'), [])
        self.assertEqual(scan_text('token = "abc"'), [])

    def test_allow_marker_skips_a_line(self):
        self.assertEqual(scan_text(f"x = {AWS_KEY}  # gq:allow-secret"), [])

    def test_line_numbers(self):
        self.assertEqual(scan_text(f"ok\nok\nkey={AWS_KEY}")[0][0], 3)

    def test_findings_never_contain_the_secret(self):
        finding = Finding("a.py", "AWS access key ID", 3)
        self.assertNotIn(AWS_KEY, str(finding))


class ScanChangesTests(GitTestCase):
    def test_scans_files_and_names(self):
        self.write("app.py", f"KEY = '{AWS_KEY}'\n")
        self.write(".env", "A=1\n")
        self.write("fine.txt", "hello\n")
        changes = [Change("app.py", "??"), Change(".env", "??"), Change("fine.txt", "??")]
        found = {(f.path, f.line is not None) for f in scan_changes(self.repo, changes)}
        self.assertEqual(found, {("app.py", True), (".env", False)})

    def test_deleted_files_are_not_scanned(self):
        self.assertEqual(scan_changes(self.repo, [Change(".env", " D")]), [])

    def test_binary_files_are_skipped(self):
        (self.repo / "blob.bin").write_bytes(b"\0\1\2" + AWS_KEY.encode())
        self.assertEqual(scan_changes(self.repo, [Change("blob.bin", "??")]), [])

    def test_oversized_files_are_reported(self):
        self.write("big.dat", "x" * 2048)
        findings = scan_changes(self.repo, [Change("big.dat", "??")], max_file_bytes=1024)
        self.assertEqual(len(findings), 1)
        self.assertIn("larger than", findings[0].rule)


# ---- test_sync ----
AWS_KEY = "AKIA" + "QWERTY123456ABCD"


def run(repo, opts=None, answer=True, **kwargs):
    """Run sync() with a scripted confirmation answer; return (result, prompts, lines)."""
    prompts, lines = [], []

    def confirm(prompt):
        prompts.append(prompt)
        return answer

    opts = opts or SyncOptions(**kwargs)
    result = sync(repo, opts, confirm=confirm, out=lines.append)
    return result, prompts, lines


class MessageTests(GitTestCase):
    def test_message_summarises_changes(self):
        self.write("a.py")
        self.write("b.py")
        self.write("c.py")
        self.write("d.py")
        msg = build_message(get_changes(self.repo))
        self.assertEqual(msg, "Add a.py, b.py, c.py +1 more")

    def test_control_characters_are_removed_from_messages(self):
        if ON_WINDOWS:
            self.skipTest("newline in file names is not valid on Windows")
        self.write("bad\nname.txt")
        self.assertNotIn("\n", build_message(get_changes(self.repo)))


class RenameMessageTests(GitTestCase):
    def test_rename_in_place_vs_move(self):
        self.write("a.txt", "stable content one\n")
        self.write("d/b.txt", "stable content two\n")
        self.commit_all()
        (self.repo / "a.txt").rename(self.repo / "z.txt")
        (self.repo / "d" / "b.txt").rename(self.repo / "b.txt")
        msg = build_message(get_changes(self.repo, pair_renames=True))
        self.assertEqual(msg, "Move b.txt to top level; Rename a.txt -> z.txt")


class BasicSyncTests(GitTestCase):
    def test_nothing_to_commit(self):
        result, _, lines = run(self.repo, push=False)
        self.assertEqual(result.status, "nothing")

    def test_commit_without_push(self):
        self.write("a.txt")
        result, prompts, _ = run(self.repo, push=False)
        self.assertEqual((result.status, result.commits, result.pushed), ("committed", 1, False))
        self.assertEqual(len(prompts), 1)
        self.assertEqual(self.git("status", "--porcelain"), "")

    def test_declined_changes_nothing(self):
        self.write("a.txt")
        result, _, _ = run(self.repo, answer=False, push=False)
        self.assertEqual(result.status, "declined")
        self.assertEqual(self.count_commits(), 0)
        self.assertEqual(self.git("diff", "--cached", "--name-only"), "")

    def test_assume_yes_skips_the_prompt(self):
        self.write("a.txt")
        _, prompts, _ = run(self.repo, push=False, assume_yes=True)
        self.assertEqual(prompts, [])

    def test_dry_run_changes_nothing(self):
        self.write("a.txt")
        result, prompts, _ = run(self.repo, push=False, dry_run=True)
        self.assertEqual(result.status, "dry-run")
        self.assertEqual(prompts, [])
        self.assertEqual(self.count_commits(), 0)

    def test_custom_message(self):
        self.write("a.txt")
        run(self.repo, push=False, assume_yes=True, message="My message")
        self.assertEqual(self.git("log", "-1", "--pretty=%s"), "My message")

    def test_existing_staged_changes_are_included_once(self):
        self.write("a.txt")
        self.git("add", "a.txt")
        self.write("b.txt")
        run(self.repo, push=False, assume_yes=True)
        self.assertEqual(self.count_commits(), 1)
        self.assertEqual(self.git("status", "--porcelain"), "")

    def test_conflicts_and_merges_are_refused(self):
        self.write("a.txt", "base\n")
        self.commit_all()
        self.git("checkout", "-q", "-b", "other")
        self.write("a.txt", "other\n")
        self.commit_all("other")
        self.git("checkout", "-q", "main")
        self.write("a.txt", "main\n")
        self.commit_all("main")
        subprocess.run(["git", "merge", "other"], cwd=str(self.repo), capture_output=True)
        with self.assertRaisesRegex(GitError, "merge is in progress"):
            run(self.repo, push=False, assume_yes=True)

    def test_nested_repository_is_refused(self):
        inner = self.repo / "inner"
        inner.mkdir()
        subprocess.run(["git", "init", "-q"], cwd=str(inner), check=True)
        self.write("inner/f.txt")
        subprocess.run(["git", "add", "-A"], cwd=str(inner), check=True)
        subprocess.run(["git", "commit", "-q", "-m", "x"], cwd=str(inner), check=True)
        with self.assertRaisesRegex(GitError, "nested git repository"):
            run(self.repo, push=False, assume_yes=True)


class SecretProtectionTests(GitTestCase):
    def test_secrets_block_the_commit(self):
        self.write("ok.txt")
        self.write(".env", "TOKEN=1\n")
        result, prompts, lines = run(self.repo, push=False, assume_yes=True)
        self.assertEqual(result.status, "blocked")
        self.assertEqual(self.count_commits(), 0)
        self.assertEqual(prompts, [])
        self.assertTrue(any(".env" in line for line in lines))

    def test_secret_value_is_never_printed(self):
        self.write("cfg.py", f"KEY='{AWS_KEY}'\n")
        _, _, lines = run(self.repo, push=False, assume_yes=True)
        self.assertFalse(any(AWS_KEY in line for line in lines))

    def test_allow_secrets_overrides(self):
        self.write(".env", "TOKEN=1\n")
        result, _, _ = run(self.repo, push=False, assume_yes=True, allow_secrets=True)
        self.assertEqual(result.status, "committed")

    def test_dry_run_also_reports(self):
        self.write(".env", "A=1\n")
        result, _, _ = run(self.repo, push=False, dry_run=True)
        self.assertEqual(result.status, "blocked")


class PushTests(GitTestCase):
    def setUp(self):
        super().setUp()
        self.origin = self.add_remote("origin")

    def test_commit_is_pushed_and_upstream_set(self):
        self.write("a.txt")
        result, _, _ = run(self.repo, assume_yes=True)
        self.assertTrue(result.pushed)
        self.assertEqual(self.remote_head(self.origin), self.head())
        self.assertEqual(self.git("config", "branch.main.remote"), "origin")

    def test_bad_remote_aborts_before_any_commit(self):
        self.write("a.txt")
        with self.assertRaisesRegex(GitError, "does not exist"):
            run(self.repo, assume_yes=True, remote="nope")
        self.assertEqual(self.count_commits(), 0)

    def test_explicit_remote_is_honored_when_upstream_exists(self):
        backup = self.add_remote("backup")
        self.write("a.txt")
        self.commit_all()
        self.git("push", "-q", "-u", "origin", "main")
        before = self.remote_head(self.origin)
        self.write("b.txt")
        run(self.repo, assume_yes=True, remote="backup")
        self.assertEqual(self.remote_head(backup), self.head())
        self.assertEqual(self.remote_head(self.origin), before)
        self.assertEqual(self.git("config", "branch.main.remote"), "origin")

    def test_upstream_branch_name_is_followed(self):
        self.write("a.txt")
        self.commit_all()
        self.git("push", "-q", "-u", "origin", "main:trunk")
        self.write("b.txt")
        run(self.repo, assume_yes=True)
        self.assertEqual(self.remote_head(self.origin, "trunk"), self.head())

    def test_rejected_push_keeps_local_commit_and_never_forces(self):
        self.write("a.txt")
        self.commit_all()
        self.git("push", "-q", "-u", "origin", "main")
        other = self.tmp / "other"
        self.git("clone", "-q", str(self.origin), str(other), cwd=self.tmp)
        self.write("x.txt", repo=other)
        self.git("add", "-A", cwd=other)
        self.git("commit", "-q", "-m", "remote change", cwd=other)
        self.git("push", "-q", "origin", "main", cwd=other)
        remote_before = self.remote_head(self.origin)
        self.write("b.txt")
        with self.assertRaisesRegex(GitError, "never force-pushes"):
            run(self.repo, assume_yes=True)
        self.assertEqual(self.remote_head(self.origin), remote_before)
        self.assertEqual(self.git("log", "-1", "--pretty=%s"), "Add b.txt")


class SplitTests(GitTestCase):
    def test_one_commit_per_top_level_folder(self):
        self.write("src/a.py")
        self.write("docs/r.md")
        self.write("top.txt")
        run(self.repo, push=False, assume_yes=True, split=True)
        self.assertEqual(self.count_commits(), 3)
        self.assertEqual(self.git("status", "--porcelain"), "")
        subjects = self.git("log", "--pretty=%s").splitlines()
        self.assertEqual(sorted(subjects), ["Add a.py", "Add r.md", "Add top.txt"])

    def test_split_with_custom_message_labels_each_commit(self):
        self.write("src/a.py")
        self.write("docs/r.md")
        run(self.repo, push=False, assume_yes=True, split=True, message="WIP")
        self.assertEqual(sorted(self.git("log", "--pretty=%s").splitlines()),
                         ["WIP (docs)", "WIP (src)"])

    def test_unusual_names_survive_split(self):
        names = ["a dir/with space.txt", "-lead/-dash.txt", "star*/star*.txt",
                 "brack[et]/x[1].txt", "ünï/çode.txt", "plain top.txt"]
        if not ON_WINDOWS:
            names += ['q"uo/te\'s.txt', "nl\nd/new\nline.txt"]
        for name in names:
            self.write(name)
        run(self.repo, push=False, assume_yes=True, split=True)
        self.assertEqual(self.git("status", "--porcelain"), "")
        tracked = self.git("-c", "core.quotepath=off", "ls-files", "-z").split("\0")
        self.assertEqual({nfc(t) for t in tracked if t}, {nfc(n) for n in names})

    def test_move_between_folders_stays_one_rename_commit(self):
        self.write("src/a.py", "print('hello world, stable content')\n")
        self.write("docs/keep.md")
        self.commit_all()
        before = self.count_commits()
        (self.repo / "src" / "a.py").rename(self.repo / "docs" / "a.py")
        run(self.repo, push=False, assume_yes=True, split=True)
        self.assertEqual(self.count_commits(), before + 1)
        self.assertEqual(self.git("status", "--porcelain"), "")
        shown = self.git("show", "-M", "--name-status", "--pretty=%s", "HEAD")
        self.assertIn("R100\tsrc/a.py\tdocs/a.py", shown)
        self.assertIn("Move a.py to docs/", shown)

    def test_deleting_a_folder_is_committed(self):
        self.write("old/x.txt")
        self.write("keep.txt")
        self.commit_all()
        (self.repo / "old" / "x.txt").unlink()
        run(self.repo, push=False, assume_yes=True, split=True)
        self.assertEqual(self.git("status", "--porcelain"), "")
        self.assertEqual(self.git("log", "-1", "--pretty=%s"), "Remove x.txt")

    def test_grouping_puts_root_first(self):
        self.write("z/a.txt")
        self.write("root.txt")
        groups = group_changes(get_changes(self.repo), split=True)
        self.assertEqual([g.label for g in groups], ["(root)", "z"])


# ---- test_watch ----
class FingerprintTests(GitTestCase):
    def test_edit_to_an_already_modified_file_is_detected(self):
        self.write("f.txt", "aaaa")
        self.commit_all()
        self.write("f.txt", "bbbb")
        status_before = self.git("status", "--porcelain")
        fp_before = fingerprint(self.repo, get_changes(self.repo))
        stamp = os.stat(self.repo / "f.txt").st_mtime_ns
        self.write("f.txt", "cccc")                      # same size...
        os.utime(self.repo / "f.txt", ns=(stamp, stamp))  # ...and same mtime
        self.assertEqual(self.git("status", "--porcelain"), status_before)  # git sees no difference
        self.assertNotEqual(fingerprint(self.repo, get_changes(self.repo)), fp_before)

    def test_same_state_gives_same_fingerprint(self):
        self.write("f.txt", "aaaa")
        a = fingerprint(self.repo, get_changes(self.repo))
        b = fingerprint(self.repo, get_changes(self.repo))
        self.assertEqual(a, b)

    def test_clean_repo_has_no_fingerprint(self):
        self.assertIsNone(fingerprint(self.repo, []))


class TrackerTests(unittest.TestCase):
    def test_waits_for_settle_time(self):
        t = ChangeTracker(settle=10)
        self.assertFalse(t.update("a", 0))
        self.assertFalse(t.update("a", 9))
        self.assertTrue(t.update("a", 10))

    def test_new_edit_restarts_the_timer(self):
        t = ChangeTracker(settle=10)
        t.update("a", 0)
        self.assertFalse(t.update("b", 8))   # edited again
        self.assertFalse(t.update("b", 17))
        self.assertTrue(t.update("b", 18))

    def test_handled_state_is_not_offered_again(self):
        t = ChangeTracker(settle=1)
        t.update("a", 0)
        self.assertTrue(t.update("a", 5))
        t.mark_handled("a")
        self.assertFalse(t.update("a", 100))
        t.update("b", 101)                    # edited after declining
        self.assertTrue(t.update("b", 103))

    def test_clean_state_resets(self):
        t = ChangeTracker(settle=1)
        t.update("a", 0)
        t.mark_handled("a")
        t.update(None, 5)
        t.update("a", 6)
        self.assertTrue(t.update("a", 8))


class FakeClock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds


class WatchLoopTests(GitTestCase):
    def run_loop(self, answer, ticks=12):
        clock, prompts = FakeClock(), []

        def confirm(prompt):
            prompts.append(prompt)
            return answer

        watch_loop(self.repo, SyncOptions(push=False), confirm=confirm,
                   interval=1, settle=3, out=lambda s: None,
                   sleep=clock.sleep, clock=clock, max_ticks=ticks)
        return prompts

    def test_asks_before_committing_and_commits_once_accepted(self):
        self.write("a.txt")
        prompts = self.run_loop(answer=True)
        self.assertEqual(len(prompts), 1)
        self.assertEqual(self.count_commits(), 1)

    def test_declined_changes_are_not_committed_or_nagged(self):
        self.write("a.txt")
        prompts = self.run_loop(answer=False)
        self.assertEqual(len(prompts), 1)            # asked once, not every tick
        self.assertEqual(self.count_commits(), 0)

    def test_nothing_happens_without_changes(self):
        self.assertEqual(self.run_loop(answer=True), [])

    def test_auto_mode_still_blocks_secrets(self):
        self.write(".env", "A=1\n")
        clock = FakeClock()
        watch_loop(self.repo, SyncOptions(push=False, assume_yes=True),
                   confirm=lambda p: True, interval=1, settle=3,
                   out=lambda s: None, sleep=clock.sleep, clock=clock, max_ticks=10)
        self.assertEqual(self.count_commits(), 0)


# ---- test_cli ----
def run_cli(*argv, confirm=None):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = cli.main(list(argv), confirm=confirm)
    return code, out.getvalue(), err.getvalue()


class CliTests(GitTestCase):
    def test_version(self):
        with self.assertRaises(SystemExit) as ctx, redirect_stdout(io.StringIO()):
            cli.main(["--version"])
        self.assertEqual(ctx.exception.code, 0)

    def test_not_a_repository(self):
        plain = self.tmp / "plain"
        plain.mkdir()
        code, _, err = run_cli("-C", str(plain), "status")
        self.assertEqual(code, cli.EXIT_ERROR)
        self.assertIn("not inside a git repository", err)

    def test_missing_folder(self):
        code, _, err = run_cli("-C", str(self.tmp / "missing"), "status")
        self.assertEqual(code, cli.EXIT_ERROR)
        self.assertIn("does not exist", err)

    def test_status_lists_changes(self):
        self.write("a.txt")
        code, out, _ = run_cli("-C", str(self.repo), "status")
        self.assertEqual(code, 0)
        self.assertIn("A  a.txt", out)

    def test_status_clean(self):
        _, out, _ = run_cli("-C", str(self.repo), "status")
        self.assertIn("Clean", out)

    def test_check_exit_codes(self):
        self.write("a.txt")
        self.assertEqual(run_cli("-C", str(self.repo), "check")[0], cli.EXIT_OK)
        self.write(".env", "A=1\n")
        self.assertEqual(run_cli("-C", str(self.repo), "check")[0], cli.EXIT_BLOCKED)

    def test_sync_declined_exit_code(self):
        self.write("a.txt")
        code, _, _ = run_cli("-C", str(self.repo), "sync", "--no-push",
                             confirm=lambda p: False)
        self.assertEqual(code, cli.EXIT_DECLINED)
        self.assertEqual(self.count_commits(), 0)

    def test_sync_without_terminal_refuses_unless_yes(self):
        self.write("a.txt")
        with mock.patch.object(cli, "_is_interactive", return_value=False):
            code, out, _ = run_cli("-C", str(self.repo), "sync", "--no-push")
            self.assertEqual(code, cli.EXIT_DECLINED)
            self.assertIn("--yes", out)
            code, _, _ = run_cli("-C", str(self.repo), "sync", "--no-push", "--yes")
            self.assertEqual(code, cli.EXIT_OK)
        self.assertEqual(self.count_commits(), 1)

    def test_sync_blocked_exit_code(self):
        self.write(".env", "A=1\n")
        code, _, _ = run_cli("-C", str(self.repo), "sync", "--no-push", "--yes")
        self.assertEqual(code, cli.EXIT_BLOCKED)

    def test_empty_message_rejected(self):
        self.write("a.txt")
        code, _, err = run_cli("-C", str(self.repo), "sync", "-m", "  ", "--yes")
        self.assertEqual(code, cli.EXIT_ERROR)

    def test_watch_requires_terminal_or_auto(self):
        with mock.patch.object(cli, "_is_interactive", return_value=False):
            code, _, err = run_cli("-C", str(self.repo), "watch")
        self.assertEqual(code, cli.EXIT_ERROR)
        self.assertIn("--auto", err)

    def test_log_keeps_one_commit_per_line(self):
        self.write("a.txt")
        self.commit_all("first")
        self.write("b.txt")
        self.commit_all("second")
        _, out, _ = run_cli("-C", str(self.repo), "log")
        lines = out.strip().splitlines()
        self.assertEqual(len(lines), 2)
        self.assertTrue(lines[0].endswith("second"))
        self.assertTrue(lines[1].endswith("first"))

    def test_log_without_commits(self):
        _, out, _ = run_cli("-C", str(self.repo), "log")
        self.assertIn("No commits yet", out)
'''


def run_selftest() -> int:
    """Run the embedded test suite. Needs git; touches nothing outside temp folders."""
    import types
    import unittest

    module = types.ModuleType("gq_selftest")
    module.__dict__.update(globals())
    module.__dict__["__name__"] = "gq_selftest"
    module.__dict__["cli"] = sys.modules[__name__]
    exec(compile(_SELFTEST_SOURCE, "gq_selftest", "exec"), module.__dict__)
    suite = unittest.defaultTestLoader.loadTestsFromModule(module)
    result = unittest.TextTestRunner(verbosity=1).run(suite)
    return EXIT_OK if result.wasSuccessful() else EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())