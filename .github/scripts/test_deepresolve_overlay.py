import hashlib
import io
import json
import stat
import unittest
from zipfile import ZipFile, ZipInfo

from deepresolve_overlay import WORKFLOW, verify

BASE = "1" * 40
PATH = "backend/app/services/example.py"
SOURCE = b"x = 1\n"


def build(*, path=PATH, duplicate=False, mode=0, source=SOURCE):
    files = {path: hashlib.sha256(SOURCE).hexdigest()}
    manifest = {"base_commit": BASE, "files": files}
    identity = hashlib.sha256(json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    manifest.update(candidate_sha256=identity, workflow=WORKFLOW)
    stream = io.BytesIO()
    with ZipFile(stream, "w") as archive:
        archive.writestr("manifest.json", json.dumps(manifest))
        entry = ZipInfo(path)
        entry.external_attr = mode << 16
        archive.writestr(entry, source)
        if duplicate:
            archive.writestr(entry, source)
    data = stream.getvalue()
    return data, BASE, hashlib.sha256(data).hexdigest(), identity, 1


class OverlayTests(unittest.TestCase):
    def test_valid_overlay(self):
        self.assertEqual(verify(*build()), {PATH: SOURCE})

    def test_archive_hash_and_content_are_independent_checks(self):
        data, base, _, candidate, count = build()
        with self.assertRaises(ValueError):
            verify(data, base, "f" * 64, candidate, count)
        with self.assertRaises(ValueError):
            verify(*build(source=b"wrong"))

    def test_rejects_unsafe_or_unexpected_members(self):
        for name in ("../backend/app/foo.py", "/backend/app/foo.py", "backend/app/../../file.py", "backend/uv.lock"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                verify(*build(path=name))
        with self.assertRaises(ValueError):
            verify(*build(mode=stat.S_IFLNK | 0o777))
        with self.assertWarns(UserWarning), self.assertRaises(ValueError):
            verify(*build(duplicate=True))
