"""Prepare a new local OSV cache, or check an existing cache offline."""

import argparse
import base64
import hashlib
import json
import tempfile
import zipfile
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from urllib.request import urlopen


ECOSYSTEMS = ("PyPI", "npm")


def inspect_archive(path, modified, max_age):
    age = datetime.now(timezone.utc) - parsedate_to_datetime(modified)
    if not timedelta(minutes=-5) <= age <= timedelta(hours=max_age):
        raise ValueError(f"Unacceptable advisory archive age for {path.parent.name}")
    with path.open("rb") as file:
        digest = hashlib.file_digest(file, "sha256").hexdigest()
    with zipfile.ZipFile(path) as archive:
        count = len(archive.infolist())
        if not count or not any(item.filename.endswith(".json") for item in archive.infolist()):
            raise ValueError("No advisory records")
        if archive.testzip() is not None:
            raise ValueError("Invalid archive CRC")
    return {"sha256": digest, "count": count, "modified": modified}


def provision(root, max_age):
    # Write a new generation only. A failed update must never mix snapshots.
    if root.exists():
        raise FileExistsError("Choose a new cache directory")
    root.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=root.parent) as tmp:
        staging = Path(tmp) / "cache"
        manifest = {}
        for name in ECOSYSTEMS:
            path = staging / "osv-scalibr" / name / "all.zip"
            path.parent.mkdir(parents=True)
            url = f"https://osv-vulnerabilities.storage.googleapis.com/{name}/all.zip"
            with urlopen(url, timeout=120) as response:
                length = int(response.headers["Content-Length"])
                if response.geturl() != url or not 0 < length <= 1024**3:
                    raise ValueError("Unexpected archive source or size")
                checksum = hashlib.md5(usedforsecurity=False)
                with path.open("xb") as output:
                    while data := response.read(256 * 1024):
                        if output.tell() + len(data) > length:
                            raise ValueError("Archive exceeds advertised size")
                        output.write(data)
                        checksum.update(data)
                expected = "md5=" + base64.b64encode(checksum.digest()).decode("ascii")
                hashes = {s.strip() for h in response.headers.get_all("x-goog-hash", []) for s in h.split(",")}
                if path.stat().st_size != length or expected not in hashes:
                    raise ValueError("Archive transport checksum mismatch")
                entry = inspect_archive(path, response.headers["Last-Modified"], max_age)
                entry["generation"] = response.headers["x-goog-generation"]
                manifest[name] = entry
        (staging / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
        staging.rename(root)
    return manifest


def verify(root, manifest, max_age):
    for name in ECOSYSTEMS:
        entry = manifest[name]
        observed = inspect_archive(root / "osv-scalibr" / name / "all.zip", entry["modified"], max_age)
        if not entry.get("generation") or any(entry[k] != v for k, v in observed.items()):
            raise ValueError(f"Archive differs from recorded generation for {name}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("--max-age-hours", type=int, required=True)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--download", action="store_true")
    mode.add_argument("--manifest", type=Path)
    args = parser.parse_args()
    if args.max_age_hours < 1:
        parser.error("Provide a positive freshness limit")
    if args.download:
        result = provision(args.root, args.max_age_hours)
    else:
        result = json.loads((args.manifest or args.root / "manifest.json").read_text(encoding="utf-8"))
        verify(args.root, result, args.max_age_hours)
    print(json.dumps(result, indent=2))
