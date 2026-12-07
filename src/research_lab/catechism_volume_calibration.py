"""Prepare the two offline Qwen CPU workers on a single preloaded read-only volume."""
import hashlib
import json
from pathlib import Path
import re

from . import catechism_calibration_wire as original
from .contracts import canonical_json, digest, require, require_digest
from .modal_rpc import _sdk


SCIENCE = "15a75930d88a96f62fea990f02547159989a1a511fb256c15126c2ac126d504f"
MOUNT = "/model-source/qwen"
ROLES = {"verify": (900, 2048, 250_000_000), "calibrate": (3600, 65536, 2_290_000_000)}


def _program(role):
    guest = Path(__file__).with_name("catechism_volume_guest.py").read_text(encoding="utf-8")
    if role == "verify":
        identity, separator, _ = original.GUEST.partition("space = os.statvfs('/tmp')")
        require(separator, "Original worker identity check changed")
        return guest + "\n" + identity + "report_verification()\n"
    anchor = "os.chdir(directory)\nmarker ="
    require(original.GUEST.count(anchor) == 1, "Original worker staging boundary changed")
    return guest + "\n" + original.GUEST.replace(anchor, "os.chdir(directory)\nmounted_inputs(directory / 'parent')\nmarker =")


def _rows(manifest_bytes):
    require(isinstance(manifest_bytes, bytes) and hashlib.sha256(manifest_bytes).hexdigest() == original.PUBLIC_MANIFEST,
            "Unexpected public model manifest")
    return json.loads(manifest_bytes)["files"]


def selection(role, volume_id, science, manifest_bytes, verification=None):
    require(role in ROLES, "Unexpected mounted worker role")
    require(isinstance(volume_id, str) and re.fullmatch(r"vo-[A-Za-z0-9]{22}", volume_id), "Invalid volume ID")
    require(isinstance(science, dict) and digest(science) == SCIENCE, "Changed calibration input or launcher")
    _rows(manifest_bytes)
    if role == "verify":
        require(verification is None, "The fresh reader cannot depend on its own verification")
    else:
        require_digest(verification)
    seconds, memory, maximum = ROLES[role]
    return dict(schema="catechism-qwen-mounted-selection/1", role=role, volume_id=volume_id, science=science,
                science_sha256=SCIENCE, manifest_sha256=original.PUBLIC_MANIFEST, verification_sha256=verification,
                guest_sha256=hashlib.sha256(_program(role).encode()).hexdigest(), mount_path=MOUNT,
                timeout_seconds=seconds, memory_mib=memory, maximum_nano_usd=maximum)


def validate_verification(raw, volume_id, science, manifest_bytes):
    """Validate the exact result bytes after caller verifies the bound task, terminal state and EOF."""
    selected = selection("verify", volume_id, science, manifest_bytes)
    rows = _rows(manifest_bytes)
    expected = dict(schema="catechism-qwen-mounted-assets/1", role="verify", volume_id=volume_id,
                    manifest_sha256=original.PUBLIC_MANIFEST, size_bytes=original.ASSET_BYTES,
                    verified_files=9, read_only=True, files=rows, selection_sha256=digest(selected))
    require(raw == canonical_json(expected), "Verification differs from the selected volume, files or reader")
    return hashlib.sha256(raw).hexdigest()


def create_bytes(selected, manifest_bytes):
    require(isinstance(selected, dict) and selected == selection(selected.get("role"), selected.get("volume_id"),
            selected.get("science"), manifest_bytes, selected.get("verification_sha256")), "Changed worker selection")
    api = _sdk()
    memory = selected["memory_mib"]
    definition = api.Sandbox(
        image_id=original.IMAGE, name="catechism-mounted-" + digest(selected)[:32], runtime="gvisor",
        entrypoint_args=["/usr/bin/setpriv", "--no-new-privs", "/opt/venv/bin/python", "-I", "-S", "-B",
                         "-c", _program(selected["role"]), canonical_json(selected["science"]).decode(),
                         canonical_json(selected).decode(), manifest_bytes.decode()],
        timeout_secs=selected["timeout_seconds"], include_oidc_identity_token=False,
        resources=api.Resources(milli_cpu=1000, milli_cpu_max=1000, memory_mb=memory, memory_mb_max=memory),
        network_access=api.NetworkAccess(network_access_type=api.NetworkAccess.NetworkAccessType.BLOCKED),
        volume_mounts=[api.VolumeMount(volume_id=selected["volume_id"], mount_path=MOUNT,
                                      read_only=True, allow_background_commits=False)])
    return api.SandboxCreateRequest(app_id=original.APP, definition=definition).SerializeToString(deterministic=True)
