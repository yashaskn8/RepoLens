"""Bind the hosted lifecycle's running worker to its exact scanned image."""

from hashlib import sha256
import hmac
import json
import re


def verify_manifest(digest, manifest, config_digest):
    if not hmac.compare_digest(digest, "sha256:" + sha256(manifest).hexdigest()):
        raise ValueError("Local worker manifest digest mismatch")
    body = json.loads(manifest)
    if (not isinstance(body, dict) or body.get("schemaVersion") != 2
            or body.get("mediaType") not in {
                "application/vnd.oci.image.manifest.v1+json",
                "application/vnd.docker.distribution.manifest.v2+json",
            }
            or not isinstance(body.get("config"), dict)
            or body["config"].get("digest") != config_digest
            or not re.fullmatch(r"sha256:[0-9a-f]{64}", config_digest)):
        raise ValueError("Local worker manifest does not bind the scanned configuration")


def verify_runtime_image(spec_image, reported_id, pinned_image, config_digest):
    # Kubelet may expose either the CRI config ID or the manifest reference.
    reported_id = reported_id.removeprefix("docker-pullable://")
    if spec_image != pinned_image or reported_id not in {pinned_image, config_digest}:
        observed = reported_id if re.fullmatch(r"[a-z0-9._/@:-]{1,200}", reported_id) else "invalid"
        raise ValueError(f"Worker runtime image did not match the verified pin (observed {observed})")
