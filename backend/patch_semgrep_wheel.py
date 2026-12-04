"""Build the RepoLens ARM64 Semgrep wheel with the MCP 1.30.0 security pin."""

from base64 import urlsafe_b64encode
import csv
from hashlib import file_digest, sha256
from io import StringIO
import json
from pathlib import Path
from shutil import copyfileobj
import sys
from zipfile import ZipFile, ZipInfo

UPSTREAM_SHA256 = "6ed5b3ab6542d5b6ca29d44e227362160427ab13019c52a03ebfcc8f63c4087d"
LICENSE_SHA256 = "20c17d8b8c48a600800dfd14f95d5cb9ff47066a9641ddeab48dc54aec96e331"
DIST_INFO = "semgrep-1.188.0.dist-info/"
BUILD = "1repolens"


def replace_header(data, old, new):
    headers, separator, description = data.partition(b"\n\n")
    lines = headers.split(b"\n")
    if not separator or lines.count(old) != 1:
        raise ValueError(f"Unexpected upstream wheel header {old!r}")
    return b"\n".join(new if line == old else line for line in lines) + separator + description


def patch_wheel(upstream_path, license_path, wheel_path):
    with upstream_path.open("rb") as upstream:
        if file_digest(upstream, "sha256").hexdigest() != UPSTREAM_SHA256:
            raise ValueError("Unexpected upstream Semgrep wheel")
    license_text = license_path.read_bytes()
    if sha256(license_text).hexdigest() != LICENSE_SHA256:
        raise ValueError("Unexpected upstream Semgrep license")

    metadata_name = DIST_INFO + "METADATA"
    wheel_name = DIST_INFO + "WHEEL"
    record_name = DIST_INFO + "RECORD"
    with ZipFile(upstream_path) as upstream, ZipFile(wheel_path, "w") as downstream:
        metadata = replace_header(upstream.read(metadata_name), b"Requires-Dist: mcp==1.29.0",
                                  b"Requires-Dist: mcp==1.30.0\nLicense-File: LICENSE")
        wheel = upstream.read(wheel_name)
        header, separator, remainder = wheel.partition(b"\n")
        if header != b"Wheel-Version: 1.0" or b"\nBuild:" in wheel:
            raise ValueError("Unexpected upstream wheel format")
        wheel = header + separator + b"Build: " + BUILD.encode() + b"\n" + remainder
        provenance = {
            "upstream_release": "https://github.com/semgrep/semgrep/releases/tag/v1.188.0",
            "upstream_source_revision": "009c04115dde67c5ebc25d35e19a00507067b7f2",
            "upstream_wheel_sha256": UPSTREAM_SHA256,
            "dependency_patch": "mcp==1.29.0 -> mcp==1.30.0",
            "upstream_issue": "https://github.com/semgrep/semgrep/issues/11992",
        }
        modified = {
            metadata_name: metadata,
            wheel_name: wheel,
            DIST_INFO + "licenses/LICENSE": license_text,
            DIST_INFO + "repolens-provenance.json": (json.dumps(provenance, sort_keys=True) + "\n").encode(),
        }
        records = StringIO()
        writer = csv.writer(records, lineterminator="\n")
        for name, digest, size in csv.reader(upstream.read(record_name).decode().splitlines()):
            if name == record_name or name in modified:
                continue
            source = upstream.getinfo(name)
            target = ZipInfo(name)
            target.create_system = source.create_system
            target.external_attr = source.external_attr
            with upstream.open(source) as reader, downstream.open(target, "w") as output:
                copyfileobj(reader, output, 1024 * 1024)
            writer.writerow((name, digest, size))
        for name, data in modified.items():
            target = ZipInfo(name)
            target.create_system = 3
            downstream.writestr(target, data)
            digest = urlsafe_b64encode(sha256(data).digest()).decode().rstrip("=")
            writer.writerow((name, "sha256=" + digest, len(data)))
        writer.writerow((record_name, "", ""))
        target = ZipInfo(record_name)
        target.create_system = 3
        downstream.writestr(target, records.getvalue())


if __name__ == "__main__":
    patch_wheel(*(Path(argument) for argument in sys.argv[1:]))
