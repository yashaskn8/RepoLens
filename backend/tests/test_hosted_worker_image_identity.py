import hashlib
import json
from pathlib import Path
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "deploy" / "k3s" / "private"))
from worker_image import verify_manifest, verify_runtime_image


CONFIG = "sha256:" + "a" * 64
REPO = "docker.io/library/repolens-acquisition"
MANIFEST = json.dumps({
    "schemaVersion": 2,
    "mediaType": "application/vnd.oci.image.manifest.v1+json",
    "config": {"digest": CONFIG, "mediaType": "application/vnd.oci.image.config.v1+json", "size": 100},
    "layers": [],
}).encode()
DIGEST = "sha256:" + hashlib.sha256(MANIFEST).hexdigest()
PINNED = f"{REPO}@{DIGEST}"


def test_manifest_binds_worker_reference_to_scanned_configuration():
    assert verify_manifest(DIGEST, MANIFEST, CONFIG) is None
    for expected, manifest, config in [
        ("sha256:" + "b" * 64, MANIFEST, CONFIG),
        (DIGEST, MANIFEST + b" ", CONFIG),
        (DIGEST, MANIFEST, "sha256:" + "b" * 64),
    ]:
        with pytest.raises(ValueError):
            verify_manifest(expected, manifest, config)


@pytest.mark.parametrize("image_id", [CONFIG, PINNED, "docker-pullable://" + PINNED])
def test_runtime_accepts_only_known_reported_digests(image_id):
    assert verify_runtime_image(PINNED, image_id, PINNED, CONFIG) is None


@pytest.mark.parametrize("spec,image_id", [
    (f"{REPO}:local", CONFIG),
    (PINNED, f"example.invalid/other@{DIGEST}"),
    (PINNED, f"{REPO}@{CONFIG}"),
    (PINNED, f"{REPO}:local"),
    (PINNED, "sha256:" + "c" * 64),
])
def test_runtime_rejects_unbound_image_identities(spec, image_id):
    with pytest.raises(ValueError):
        verify_runtime_image(spec, image_id, PINNED, CONFIG)
