#!/usr/bin/env python3
"""Fail-closed fork sync transport. Run this helper from TRUSTED master, never AI output.

The artifact is bounded JSON containing regular-file bytes for the independently
recomputed original conflicts. It is not a shell script, patch, or git bundle.
Privileged jobs independently reconstruct both merge parents and the clean merge.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys

UPSTREAM = "https://github.com/deepseek-ai/deepseek-harness.git"
BRANCH = "master"
MAX_ARTIFACT = 20 * 1024 * 1024
MAX_FILE = 2 * 1024 * 1024
SHA = re.compile(r"^[0-9a-f]{40}$")
MARKER = re.compile(rb"^(?:<{7,}|={7,}|>{7,}|\|{7,})(?:[ \t\r]|$)", re.MULTILINE)


class SyncError(RuntimeError):
    pass


def run(*args: str, check: bool = True, data: bytes | None = None) -> subprocess.CompletedProcess:
    result = subprocess.run(args, input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if check and result.returncode:
        raise SyncError(f"command failed ({result.returncode}): {' '.join(args[:4])}\n"
                        + result.stderr.decode(errors="replace"))
    return result


def git(*args: str, **kwargs) -> bytes:
    return run("git", "-c", "core.hooksPath=/dev/null", *args, **kwargs).stdout


def sha(value: str) -> str:
    if not isinstance(value, str) or not SHA.fullmatch(value):
        raise SyncError("expected a full lowercase 40-character commit SHA")
    return value


def path_safe(path: str) -> str:
    if (not isinstance(path, str) or not path or "\\" in path or "\0" in path
            or any(ord(c) < 32 or ord(c) == 127 for c in path)
            or path.startswith("/") or any(p in ("", ".", "..") for p in path.split("/"))
            or any(p.casefold() == ".git" for p in path.split("/"))):
        raise SyncError(f"unsafe repository path: {path!r}")
    return path


def protected(path: str) -> bool:
    """Keep security contracts, workflows, automation and credentials manual."""
    path_safe(path)
    p = PurePosixPath(path)
    parts = tuple(x.casefold() for x in p.parts)
    name = p.name.casefold()
    return (parts[0] in {".github", ".claude", ".codex", ".agents", ".dsh-policy"}
            or parts[:2] in {("scripts", "automation"), ("scripts", "dist")}
            or name in {"agents.md", "claude.md", ".gitmodules", ".gitattributes"}
            or name.startswith(".env") or name.endswith((".pem", ".key", ".p12", ".pfx"))
            or any(x in {".ssh", ".aws", ".gnupg"} for x in parts)
            or name in {"auth.json", "credentials", "credentials.json", ".netrc", ".npmrc"})


def json_read(path: str) -> dict:
    file = Path(path)
    if file.is_symlink() or not file.is_file() or file.stat().st_size > MAX_ARTIFACT:
        raise SyncError("resolution artifact exceeds limit")
    raw = file.read_bytes()

    def unique(pairs):
        obj = {}
        for key, value in pairs:
            if key in obj:
                raise SyncError("duplicate JSON key")
            obj[key] = value
        return obj

    obj = json.loads(raw, object_pairs_hook=unique)
    if not isinstance(obj, dict):
        raise SyncError("resolution artifact must be a JSON object")
    return obj


def json_write(path: str, value: dict):
    Path(path).write_text(json.dumps(value, ensure_ascii=True, sort_keys=True) + "\n")


def output(**values):
    for key, value in values.items():
        value = str(value)
        if "\n" in value or "\r" in value:
            raise SyncError("invalid GitHub output")
        if os.environ.get("GITHUB_OUTPUT"):
            with open(os.environ["GITHUB_OUTPUT"], "a") as stream:
                stream.write(f"{key}={value}\n")
        print(f"{key}={value}")


def fetch(base: str, upstream: str | None = None) -> tuple[str, str]:
    sha(base)
    if git("rev-parse", "HEAD").decode().strip() != base:
        raise SyncError(f"{BRANCH} checkout does not match the trusted job SHA; rerun sync")
    git("fetch", "--no-tags", UPSTREAM, BRANCH)
    latest = sha(git("rev-parse", "FETCH_HEAD").decode().strip())
    if upstream is not None and latest != sha(upstream):
        raise SyncError("upstream advanced; rerun sync to lock a fresh pair of SHAs")
    git("checkout", "--detach", base)
    return base, latest


def original_conflicts() -> dict[str, dict[str, str]]:
    stages = {}
    for entry in git("ls-files", "--unmerged", "-z").split(b"\0"):
        if not entry:
            continue
        metadata, name = entry.split(b"\t", 1)
        mode, object_id, stage = metadata.decode().split()
        path = path_safe(name.decode("utf-8"))
        stages.setdefault(path, {})[stage] = f"{mode}:{object_id}"
    for path, entries in stages.items():
        # Only normal, regular-text modify/modify or add/add conflicts are automatic.
        if protected(path) or not {"2", "3"}.issubset(entries):
            raise SyncError(f"manual conflict required: {path}")
        if any(not value.startswith("100644:") for value in entries.values()):
            raise SyncError(f"non-regular or executable conflict requires manual review: {path}")
        for value in entries.values():
            content = git("cat-file", "blob", value.split(":")[1])
            text_bytes(content)
    return stages


def text_bytes(content: bytes):
    if len(content) > MAX_FILE or b"\0" in content:
        raise SyncError("binary or oversized conflict requires manual review")
    try:
        content.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise SyncError("non UTF-8 conflict requires manual review") from exc


def safe_file(path: str) -> Path:
    path_safe(path)
    root = Path.cwd().resolve()
    file = root / path
    for parent in (file, *file.parents):
        if parent == root:
            break
        if parent.is_symlink():
            raise SyncError(f"symlink in resolution path: {path}")
    if not file.resolve().is_relative_to(root):
        raise SyncError("resolution escapes checkout")
    return file


def snapshot() -> dict[str, str]:
    """Capture tracked worktree bytes, including symlink targets; no code execution."""
    result = {}
    for raw in git("ls-files", "-z").split(b"\0"):
        if not raw:
            continue
        path = path_safe(raw.decode("utf-8"))
        p = Path(path)
        if p.is_symlink():
            value = b"symlink:" + os.readlink(p).encode()
        elif p.is_file():
            value = b"file:" + p.read_bytes() + str(p.stat().st_mode & 0o777).encode()
        elif not p.exists():
            value = b"missing"
        else:
            value = b"directory"
        result[path] = hashlib.sha256(value).hexdigest()
    return result


def begin(base: str, upstream: str) -> dict:
    if run("git", "merge-base", "--is-ancestor", upstream, base, check=False).returncode == 0:
        return {"base": base, "upstream": upstream, "noop": True}
    result = run("git", "-c", "core.hooksPath=/dev/null", "-c", "commit.gpgsign=false",
                 "merge", "--no-commit", "--no-ff", upstream, check=False)
    if result.returncode not in (0, 1):
        raise SyncError("merge failed for a reason other than a merge conflict")
    conflicts = original_conflicts()
    if result.returncode and not conflicts:
        raise SyncError("merge failed without supported conflicts")
    return {"base": base, "upstream": upstream, "noop": False,
            "conflicts": conflicts, "snapshot": snapshot()}


def check_markers(paths):
    for path in paths:
        p = Path(path)
        if p.is_file() and not p.is_symlink():
            content = p.read_bytes()
            # Binary/non-UTF8 files from an ordinary clean merge are left to CI.
            if b"\0" not in content and MARKER.search(content):
                raise SyncError(f"unresolved conflict marker in worktree: {path}")


def validate_resolution(obj: dict, expected: dict) -> dict[str, bytes]:
    if (set(obj) != {"schema", "base", "upstream", "files"}
            or type(obj["schema"]) is not int or obj["schema"] != 1):
        raise SyncError("unexpected resolution schema")
    if sha(obj["base"]) != expected["base"] or sha(obj["upstream"]) != expected["upstream"]:
        raise SyncError("resolution SHA does not match independently locked commits")
    files = obj["files"]
    if not isinstance(files, dict) or set(files) != set(expected["conflicts"]):
        raise SyncError("resolution paths must exactly equal the original conflict set")
    decoded = {}
    for path, encoded in files.items():
        path_safe(path)
        if protected(path) or not isinstance(encoded, str):
            raise SyncError("protected path or invalid resolution content")
        try:
            content = base64.b64decode(encoded, validate=True)
        except (ValueError, TypeError) as exc:
            raise SyncError("invalid base64 resolution") from exc
        text_bytes(content)
        if MARKER.search(content):
            raise SyncError(f"unresolved conflict marker in artifact: {path}")
        decoded[path] = content
    return decoded


def prepare(args):
    base, upstream = fetch(args.base)
    state = begin(base, upstream)
    json_write(args.state, state)
    output(base=base, upstream=upstream, changed=str(not state["noop"]).lower(),
           conflicts=str(bool(state.get("conflicts"))).lower())


def export(args):
    state = json_read(args.state)
    current = snapshot()
    allowed = set(state["conflicts"])
    if set(current) != set(state["snapshot"]):
        raise SyncError("AI changed the tracked file set")
    if any(current[p] != digest for p, digest in state["snapshot"].items() if p not in allowed):
        raise SyncError("AI modified a file outside the original conflicts")
    if git("ls-files", "--others", "--exclude-standard", "-z"):
        raise SyncError("unexpected untracked files after resolution")
    # The agent is not allowed to commit, stage, or manipulate the index.
    if original_conflicts() != state["conflicts"]:
        raise SyncError("AI altered the unmerged index; only edit file contents")
    if git("rev-parse", "HEAD").decode().strip() != state["base"]:
        raise SyncError("AI changed HEAD")
    obj = {"schema": 1, "base": state["base"], "upstream": state["upstream"], "files": {}}
    for path in sorted(allowed):
        obj["files"][path] = base64.b64encode(safe_file(path).read_bytes()).decode()
    validate_resolution(obj, state)
    check_markers(sorted(allowed))
    json_write(args.artifact, obj)


def reconstruct(args):
    # Artifact is untrusted. Fetch known repositories and reconstruct the actual
    # merge independently before accepting any content from it.
    base, upstream = fetch(args.base, args.upstream)
    state = begin(base, upstream)
    if state["noop"]:
        raise SyncError("no merge needed")
    obj = json_read(args.artifact)
    for path, content in validate_resolution(obj, state).items():
        safe_file(path).write_bytes(content)
        git("add", "--", path)
    if git("ls-files", "--unmerged", "-z"):
        raise SyncError("unmerged index entries remain")
    check_markers(sorted(state["conflicts"]))
    git("diff", "--cached", "--check")
    git("diff", "--check")
    tree = sha(git("write-tree").decode().strip())
    # Plumbing creates exactly two independently verified parents. Never import
    # AI's git objects, config, index, commit metadata or executable files.
    commit = sha(git("-c", "user.name=github-actions[bot]", "-c",
                     "user.email=41898282+github-actions[bot]@users.noreply.github.com",
                     "commit-tree", tree, "-p", base, "-p", upstream,
                     data=f"Merge upstream {upstream[:12]}\n".encode()).decode().strip())
    output(head=commit, tree=tree)


def publish(args):
    sha(args.head)
    sha(args.tree)
    sha(args.base)
    sha(args.upstream)
    parents = git("show", "-s", "--format=%P", args.head).decode().strip().split()
    if parents != [args.base, args.upstream]:
        raise SyncError("candidate parents do not match locked commits")
    if git("rev-parse", f"{args.head}^{{tree}}").decode().strip() != args.tree:
        raise SyncError("candidate tree mismatch")
    remote = git("ls-remote", "origin", f"refs/heads/{BRANCH}").decode().split()
    if not remote or remote[0] != args.base:
        raise SyncError(f"{BRANCH} advanced before publish; rerun sync")
    # Credentials exist only in this trusted process, never in AI's job.
    if run("git", "-c", "core.hooksPath=/dev/null", "push", "origin",
           f"{args.head}:refs/heads/{BRANCH}", check=False).returncode:
        raise SyncError("merge push failed (credentials and output withheld)")
    print(f"Pushed upstream merge {args.head}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("prepare", "export", "reconstruct", "publish"):
        cmd = commands.add_parser(name)
        if name in ("prepare", "reconstruct", "publish"):
            cmd.add_argument("--base", required=True)
        if name in ("reconstruct", "publish"):
            cmd.add_argument("--upstream", required=True)
        if name in ("prepare", "export"):
            cmd.add_argument("--state", required=True)
        if name in ("export", "reconstruct"):
            cmd.add_argument("--artifact", required=True)
        if name == "publish":
            cmd.add_argument("--head", required=True)
            cmd.add_argument("--tree", required=True)
    args = parser.parse_args()
    try:
        globals()[args.command](args)
    except (SyncError, ValueError, KeyError, OSError) as exc:
        print(f"upstream-sync stopped: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
