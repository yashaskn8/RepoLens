"""Verify and apply a candidate overlay in a clean qualification checkout."""

import argparse
import base64
import hashlib
import io
import json
import os
import re
import stat
import subprocess
from pathlib import Path, PurePosixPath
from zipfile import ZipFile

WORKFLOW = ".github/workflows/deepresolve-qualification.yml"
FRONTEND_FILES = {
    "frontend/src/app/deepresolve/ChatMessage.tsx",
    "frontend/src/app/deepresolve/ConversationWorkspace.tsx",
    "frontend/src/app/deepresolve/SourceReviewProgress.tsx",
    "frontend/src/lib/repositoryChat.ts",
}
MAX_ZIP = 216_000
MAX_CONTENT = 8 * 1024 * 1024
PARTS = tuple(f"REPOLENS_QUAL_OVERLAY_{part}" for part in range(1, 7))


def sha(data):
    return hashlib.sha256(data).hexdigest()


def unique_object(items):
    result = dict(items)
    if len(result) != len(items):
        raise ValueError("Duplicate manifest key")
    return result


def allowed(name):
    if not re.fullmatch(r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*", name):
        return False
    path = PurePosixPath(name)
    if path.as_posix() != name or any(part.startswith(".") and (i != 0 or part != ".github")
                                      for i, part in enumerate(path.parts)):
        return False
    return (
        name in {WORKFLOW, ".github/workflows/ci.yml"} or name in FRONTEND_FILES
        or name.startswith(("backend/app/", "backend/tests/")) and path.suffix == ".py"
        or name.startswith("backend/evaluation_data/causal_history/") and path.suffix in {".json", ".md"}
    )


def verify(data, base, archive_sha, candidate_sha, count):
    if (not re.fullmatch(r"[0-9a-f]{40}", base) or not re.fullmatch(r"[0-9a-f]{64}", candidate_sha)
            or not 1 <= count <= 150 or len(data) > MAX_ZIP or sha(data) != archive_sha):
        raise ValueError("Overlay inputs or archive digest did not match")
    with ZipFile(io.BytesIO(data)) as archive:
        entries = archive.infolist()
        names = {item.filename for item in entries}
        if (len(entries) != count + 1 or len(names) != len(entries) or "manifest.json" not in names
                or sum(item.file_size for item in entries) > MAX_CONTENT):
            raise ValueError("Unexpected overlay member inventory")
        for item in entries:
            if (item.filename != item.orig_filename or item.is_dir() or item.flag_bits & 1
                    or stat.S_IFMT(item.external_attr >> 16) not in {0, stat.S_IFREG}
                    or item.filename != "manifest.json" and not allowed(item.filename)):
                raise ValueError("Unsafe overlay member")
        if archive.getinfo("manifest.json").file_size > 32_768:
            raise ValueError("Oversize overlay manifest")
        manifest = json.loads(archive.read("manifest.json"), object_pairs_hook=unique_object)
        files = manifest.get("files") if isinstance(manifest, dict) else None
        if (not isinstance(files, dict) or names != {"manifest.json", *files} or manifest.get("base_commit") != base
                or manifest.get("candidate_sha256") != candidate_sha or manifest.get("workflow") != WORKFLOW):
            raise ValueError("Manifest disagrees with the dispatch or inventory")
        canonical = json.dumps({"base_commit": base, "files": files}, sort_keys=True, separators=(",", ":")).encode()
        if sha(canonical) != candidate_sha:
            raise ValueError("Canonical overlay identity did not match")
        payload = {name: archive.read(name) for name in files}
        if any(sha(value) != files[name] for name, value in payload.items()):
            raise ValueError("Overlay member content did not match manifest")
    return payload


def git(root, *args):
    return subprocess.check_output(["git", "-C", str(root), *args])


def apply(root, base, payload):
    if (git(root, "rev-parse", "HEAD").decode().strip() != base
            or git(root, "status", "--porcelain", "--untracked-files=all")):
        raise ValueError("Qualification checkout is not the exact clean base")
    for name, content in payload.items():
        path = root
        for part in PurePosixPath(name).parts:
            path = path / part
            if path.is_symlink():
                raise ValueError("Qualification checkout contains a symlink")
        if not path.resolve().is_relative_to(root) or path.exists() and (
                not path.is_file() or path.stat().st_nlink != 1 or path.read_bytes() == content):
            raise ValueError("Unexpected qualification destination")
    for name, content in payload.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
    actual = set(git(root, "diff", "--name-only", "-z", "HEAD").decode().split("\0"))
    actual.update(git(root, "ls-files", "--others", "--exclude-standard", "-z").decode().split("\0"))
    actual.discard("")
    if actual != set(payload) or any((root / name).read_bytes() != content for name, content in payload.items()):
        raise ValueError("Applied tree does not match verified overlay")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", required=True)
    parser.add_argument("--archive-sha", required=True)
    parser.add_argument("--candidate-sha", required=True)
    parser.add_argument("--count", required=True, type=int)
    parser.add_argument("--archive", type=Path)
    parser.add_argument("--workspace", type=Path)
    parser.add_argument("--receipt", type=Path)
    args = parser.parse_args()
    if args.archive:
        data = args.archive.read_bytes()
    else:
        chunks = [os.environ.pop(name, "") for name in PARTS]
        if any(not chunk or len(chunk) > 48_000 for chunk in chunks):
            raise ValueError("Missing or invalid Actions secret part")
        data = base64.b64decode("".join(chunks), validate=True)
    payload = verify(data, args.base, args.archive_sha, args.candidate_sha, args.count)
    if args.workspace:
        apply(args.workspace.resolve(strict=True), args.base, payload)
    receipt = {"base_commit": args.base, "archive_sha256": args.archive_sha, "candidate_sha256": args.candidate_sha,
               "file_count": len(payload), "applied": bool(args.workspace)}
    if args.receipt:
        args.receipt.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(receipt))


if __name__ == "__main__":
    main()
