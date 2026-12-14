import base64
import hashlib
import io
import zipfile
from datetime import datetime, timedelta, timezone
from email.message import Message
from email.utils import format_datetime

import pytest

import osv_cache


def response(url, timeout):
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as archive:
        archive.writestr("record.json", "{}")
    data.seek(0)
    raw = data.getvalue()
    data.geturl = lambda: url
    data.headers = Message()
    data.headers["Content-Length"] = str(len(raw))
    data.headers["Last-Modified"] = format_datetime(datetime.now(timezone.utc))
    digest = hashlib.md5(raw, usedforsecurity=False).digest()
    data.headers["x-goog-hash"] = "md5=" + base64.b64encode(digest).decode()
    data.headers["x-goog-generation"] = "123"
    return data


def test_verify_both_ecosystems_and_reject_stale_or_changed(tmp_path, monkeypatch):
    monkeypatch.setattr(osv_cache, "urlopen", response)
    root = tmp_path / "snapshot"
    manifest = osv_cache.provision(root, 24)
    assert set(manifest) == {"PyPI", "npm"}
    osv_cache.verify(root, manifest, 24)
    with pytest.raises(FileExistsError):
        osv_cache.provision(root, 24)
    manifest["npm"]["sha256"] = "0" * 64
    with pytest.raises(ValueError, match="differs"):
        osv_cache.verify(root, manifest, 24)
    manifest["PyPI"]["modified"] = format_datetime(datetime.now(timezone.utc) - timedelta(days=2))
    with pytest.raises(ValueError, match="age"):
        osv_cache.verify(root, manifest, 24)


def test_partial_cache_is_never_published(tmp_path, monkeypatch):
    def broken(url, timeout):
        result = response(url, timeout)
        if "/npm/" in url:
            del result.headers["x-goog-hash"]
        return result

    monkeypatch.setattr(osv_cache, "urlopen", broken)
    root = tmp_path / "snapshot"
    with pytest.raises(ValueError, match="checksum"):
        osv_cache.provision(root, 24)
    assert not root.exists()
