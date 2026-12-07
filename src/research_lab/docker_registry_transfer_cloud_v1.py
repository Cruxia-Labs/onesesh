"""Prospective Linux publisher; no import/constructor effect or authority grant.

The frozen Mac publisher remains unchanged. Reuse its bounded one-shot process
runner and credential cleanup, but qualify the actual cloud Docker profile and
single-manifest image identity separately. Successful push still requires ECR
readback; it does not admit a worker or release a reservation.
"""
from __future__ import annotations

import os
from threading import Lock

from . import docker_registry_transfer as base
from .contracts import canonical_json, require, require_digest


def validate_profile(profile):
    require(type(profile) is dict and set(profile) == base.PROFILE_FIELDS
            and type(profile["schema_version"]) is int and profile["schema_version"] == 1,
            "Exact cloud Docker profile required")
    require(profile["docker_path"] == "/usr/bin/docker"
            and profile["daemon_endpoint"] == "unix:///var/run/docker.sock",
            "Selected cloud executable and local endpoint required")
    require_digest(profile["docker_sha256"])
    require(profile["client_version"] == profile["engine_version"] == "29.9.0"
            and profile["api_version"] == "1.56"
            and profile["daemon_architecture"] == "amd64",
            "Selected cloud Docker release required")


class CloudDockerRegistryTransferV1(base.DockerRegistryTransfer):
    """One consumed CLI capability, not a one-wire or retry-safe operation.

    Exclusive daemon ownership, current permission, token provenance, private
    workspace and durable pre-dispatch intent are required operator facts. The
    private process seam is for offline tests only, not untrusted request data.
    """

    def __init__(self, profile, *, _process_transport=None):
        validate_profile(profile)
        self._profile = canonical_json(profile)
        self._process = _process_transport or base._bounded_process
        self._used, self._lock, self._pid = False, Lock(), os.getpid()
        self._receipts, self._cleanup_complete, self._workspace = [], False, None

    def run(self, source_image_id, manifest_digest, password, *, workspace_parent,
            timeout_seconds, max_output_bytes=base.MAX_OUTPUT, before_process):
        base.image_digest(source_image_id)
        base.image_digest(manifest_digest)
        require(source_image_id == manifest_digest,
                "Cloud release requires the exact single-manifest source image")
        validate_profile(self.profile)
        result = super().run(source_image_id, manifest_digest, password,
            workspace_parent=workspace_parent, timeout_seconds=timeout_seconds,
            max_output_bytes=max_output_bytes, before_process=before_process)
        return {**result, "inspection_contract": "cloud29-single-manifest-v1"}
