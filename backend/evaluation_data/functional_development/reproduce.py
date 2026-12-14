"""Opt-in reproducible development run. Never invoked from a normal test or scan."""

import argparse
import json
import os
import subprocess
import sys
import urllib.request
from pathlib import Path
from zipfile import ZipFile

from qualify import HERE, SIDES, corpus, digest, load, read_archive


def snapshot_data(folder, spec):
    # Independent source channel for the offline reviewer. The scanner uses Git.
    name = spec["repository"].removeprefix("https://github.com/").removesuffix(".git")
    records = {}
    for case in spec["cases"]:
        for side in SIDES:
            pin = case[side]
            sha = pin["commit"]
            if sha in records:
                continue
            info = json.loads(
                subprocess.check_output(["gh", "api", f"repos/{name}/commits/{sha}"], timeout=60)
            )
            assert info["sha"] == sha and info["commit"]["tree"]["sha"] == pin["tree"]
            row = {
                "sha": sha,
                "tree": pin["tree"],
                "parents": [p["sha"] for p in info["parents"]],
                "changes": [
                    {"path": f["filename"], "blob": f["sha"], "state": f["status"]}
                    for f in info["files"]
                    if f["filename"] == case["path"]
                ],
            }
            (folder / (sha + ".metadata.json")).write_text(json.dumps(row, indent=2), encoding="utf-8")
            url = f"https://codeload.github.com/{name}/zip/{sha}"
            with urllib.request.urlopen(url, timeout=60) as stream:
                assert stream.url == url
                raw = stream.read(24 * 1024**2 + 1)
            archive = folder / (sha + ".zip")
            archive.write_bytes(raw)
            record = {"archive": archive.relative_to(folder.parent).as_posix(), "zip_sha256": digest(raw)}
            with ZipFile(archive) as z:
                record["files"] = sum(not i.is_dir() for i in z.infolist())
            read_archive(folder.parent, record, pin)
            records[sha] = record
    (folder / "archive-sources.json").write_text(json.dumps(records, indent=2), encoding="utf-8")


def main(folder, candidate):
    spec = corpus()
    folder = folder.resolve()
    folder.mkdir(parents=True, exist_ok=False)
    snapshot_data(folder, spec)
    env = dict(
        os.environ,
        TESTING="true",
        ENVIRONMENT="development",
        AI_EXECUTION_MODE="DETERMINISTIC",
        LOCAL_LLM_ENABLED="false",
        LOCAL_EMBEDDING_ENABLED="false",
        SCANNER_OFFLINE="true",
        HF_HUB_OFFLINE="1",
        TRANSFORMERS_OFFLINE="1",
        GITHUB_DELIVERY_ENABLED="false",
        GITHUB_PR_REVIEW_WRITE_ENABLED="false",
        FUNCTIONAL_URL=spec["repository"],
    )
    for index, case in enumerate(spec["cases"]):
        for side in SIDES:
            pin = case[side]
            receipt = folder / f"full-{index}{side}.json"
            env.update(
                FUNCTIONAL_COMMIT=pin["commit"], FUNCTIONAL_TREE=pin["tree"], FUNCTIONAL_RECEIPT=str(receipt)
            )
            subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "-m",
                    "pytest",
                    "-p",
                    "no:cacheprovider",
                    "-q",
                    "--tb=short",
                    str(HERE / "scan_snapshot.py"),
                    "--junitxml",
                    str(receipt.with_suffix(".xml")),
                ],
                cwd=HERE.parents[1],
                env=env,
                check=True,
            )
            assert load(receipt)["body_sha256"] == candidate
    subprocess.run([sys.executable, "-B", str(HERE / "qualify.py"), str(folder), candidate], check=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path, help="New disposable results directory")
    parser.add_argument("candidate", help="Expected exact application SHA-256")
    args = parser.parse_args()
    main(args.folder, args.candidate)
