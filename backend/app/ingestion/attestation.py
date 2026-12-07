"""Cryptographic worktree-to-snapshot byte attestation helpers."""

from __future__ import annotations

import hashlib
import hmac


def match_attested_bytes(
    raw: bytes,
    *,
    expected_size: int,
    expected_sha256: str | None,
) -> bytes | None:
    """Return canonical snapshot bytes when `raw` cryptographically matches the manifest digest.

    Supports both exact byte equality and lossless Git checkout newline conversion
    (LF blob checked out with CRLF on Windows or via `.gitattributes`), requiring
    an exact length and SHA-256 match after normalizing CRLF to LF.
    """
    if not expected_sha256 or len(expected_sha256) != 64:
        return None
    if len(raw) == expected_size and hmac.compare_digest(
        hashlib.sha256(raw).hexdigest(), expected_sha256
    ):
        return raw
    if b"\r\n" in raw and len(raw) > expected_size:
        normalized = raw.replace(b"\r\n", b"\n")
        if len(normalized) == expected_size and hmac.compare_digest(
            hashlib.sha256(normalized).hexdigest(), expected_sha256
        ):
            return normalized
    return None


__all__ = ["match_attested_bytes"]
