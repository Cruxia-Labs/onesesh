"""Fixed guest command for the separate pretrained OLMo parent observation.

Pass this release's exact source as the isolated interpreter's -c argument.
It takes no operator-supplied code, paths, model or constructor options.
"""
from hashlib import sha256
import json
import os
from pathlib import Path
import runpy


INSPECTOR = Path("/opt/checks/inspect_olmo_worker_v1.py")
INSPECTOR_DIGEST = "16f5265288942519380b864a762383aa72b8b8f7d215b7412c9df95b540c13dc"
PARENT_PROBE_DIGEST = "79599fbba8a8476938bf0d24bd65eda53a8f462bb616cd7c588a3c8fc9776a01"
ASSET_ROOT = Path("/assets/olmo")


def run():
    from research_lab import language_parent_probe
    from research_lab.contracts import digest, require, require_digest

    proc = dict(line.split(":", 1) for line in Path("/proc/self/status").read_text().splitlines() if ":" in line)
    require(os.getresuid() == os.getresgid() == (10001, 10001, 10001)
            and os.getgroups() == [] and proc["NoNewPrivs"].strip() == "1"
            and int(proc["CapEff"], 16) == 0, "Expected isolated numerical worker identity")
    require(sha256(INSPECTOR.read_bytes()).hexdigest() == INSPECTOR_DIGEST
            and sha256(Path(language_parent_probe.__file__).read_bytes()).hexdigest() == PARENT_PROBE_DIGEST,
            "Installed parent probe or inspector differs from the selected release")
    inspector = runpy.run_path(str(INSPECTOR))
    plan, writer, manifest = inspector["package"](Path("/inputs/olmo"))
    require(plan["route"] == "pinned_pretrained" and plan["arm"] == "native"
            and writer["construction"]["device"].split(":")[0] == "cuda", "Expected the pinned native CUDA plan")
    inspector["cuda_witness"](writer)
    require(ASSET_ROOT.resolve(strict=True) == ASSET_ROOT and ASSET_ROOT.is_dir()
            and os.statvfs(ASSET_ROOT).f_flag & os.ST_RDONLY
            and all(os.statvfs(ASSET_ROOT / row["path"]).f_flag & os.ST_RDONLY for row in manifest["files"]),
            "Parent assets must be read-only")
    # The original constructor verifies each asset byte and the pinned tree.
    observation = language_parent_probe.probe_parent(
        str(ASSET_ROOT), route=plan["route"], construction=writer["construction"],
        expected_construction_sha256=plan["construction_sha256"])
    require(observation["schema"] == "language-parent-probe/1"
            and observation["route"] == plan["route"]
            and observation["construction_sha256"] == plan["construction_sha256"]
            and observation["asset_manifest_sha256"] == plan["asset_manifest_sha256"]
            and observation["runtime_sha256"] == digest(observation["runtime"])
            and all(observation[k] is False for k in ("trained", "provider_verified", "accepted", "capability_confirmed")),
            "Parent observation differs from its request")
    for key in ("parent_tensor_sha256", "tokenizer_sha256", "runtime_sha256"):
        require_digest(observation[key])
    return observation


if __name__ == "__main__":
    print(json.dumps(run(), allow_nan=False, sort_keys=True, separators=(",", ":")))
