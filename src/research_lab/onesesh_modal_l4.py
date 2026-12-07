"""Public Modal SDK L4 GPU worker adapter for `1sesh` (`catechism-qwen25-7b-l4/1`).

Enforces:
  - Public `modal` SDK only (`modal.App`, `modal.Image`, `modal.Volume`, `modal.Sandbox`)
    with zero private `_client.stub` gRPC internals.
  - `block_network=True` verified inside the guest via active socket refusal probe.
  - `automatic_retries=0` post-start (single Sandbox creation after ledger commit).
  - Read-only mount of `1sesh-qwen25-7b-a09a3545-v1` at `/model-source/qwen`
    (`Qwen/Qwen2.5-7B-Instruct@a09a35458c702b33eeacc393d103063234e8bc28`,
    manifest SHA `fc5fb2306a7c47ee454a8d308af31da633b2182db59d87702bbaeb7211922da0`).
"""
from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path
from typing import Any

from .instruments import catechism_local_lookup as cal_task
from .onesesh_crux_capsule import canonical_v2_bytes, sha256_hex

DEFAULT_APP_NAME = "1sesh-alpha-worker-v1"
DEFAULT_QWEN_VOLUME = "1sesh-qwen25-7b-a09a3545-v1"
QWEN_MOUNT_PATH = "/model-source/qwen"
QWEN_PUBLIC_MANIFEST_SHA256 = "fc5fb2306a7c47ee454a8d308af31da633b2182db59d87702bbaeb7211922da0"

# L4 hourly rate on Modal (~$0.80/hr = 800,000,000 nano-USD/hr -> ~222,222 nano-USD/sec)
L4_NANO_USD_PER_SEC = 222_223

IMAGE_SPEC_PACKAGES = (
    "torch==2.5.1",
    "transformers==4.46.3",
    "accelerate==1.1.1",
    "safetensors==0.4.5",
    "peft==0.13.2",
    "sentencepiece==0.2.0",
    "scipy==1.14.1",
)

IMAGE_SPEC_DIGEST = sha256_hex(
    canonical_v2_bytes(
        {
            "base": "modal.Image.debian_slim(python_version='3.12')",
            "packages": list(IMAGE_SPEC_PACKAGES),
        }
    )
)


def build_l4_image():
    import modal

    return modal.Image.debian_slim(python_version="3.12").pip_install(*IMAGE_SPEC_PACKAGES)


STEP3_GUEST_LAUNCHER = r"""
import hashlib, json, os, socket, sys, time
from pathlib import Path

t_boot = time.time()

# 1. Verify outbound network is strictly blocked inside the GPU guest
network_blocked = False
try:
    s = socket.create_connection(("1.1.1.1", 443), timeout=1.0)
    s.close()
except Exception:
    network_blocked = True
if not network_blocked:
    raise RuntimeError("SECURITY VIOLATION: outbound network not blocked in calibration guest!")

os.environ["HF_HUB_OFFLINE"] = "1"
os.environ["TRANSFORMERS_OFFLINE"] = "1"
os.environ["HF_HUB_DISABLE_TELEMETRY"] = "1"

payload = json.loads(sys.argv[1])
model_dir = Path(payload["mount_path"])
for item in payload["expected_files"]:
    p = model_dir / item["path"]
    if not p.is_file() or p.stat().st_size != item["size_bytes"]:
        raise RuntimeError(f"Volume file missing or size mismatch: {item['path']}")

import torch
from transformers import AutoModelForCausalLM, AutoTokenizer

if not torch.cuda.is_available():
    raise RuntimeError("CUDA GPU unavailable in L4 sandbox")

gpu_name = torch.cuda.get_device_name(0)
t_load0 = time.time()
tokenizer = AutoTokenizer.from_pretrained(str(model_dir), local_files_only=True)
model = AutoModelForCausalLM.from_pretrained(
    str(model_dir),
    torch_dtype=torch.bfloat16,
    device_map="cuda:0",
    local_files_only=True,
)
model.eval()
load_ms = int((time.time() - t_load0) * 1000)

def run_chat_turn(messages, max_new_tokens=128):
    t0 = time.time()
    prompt_text = tokenizer.apply_chat_template(
        messages, tokenize=False, add_generation_prompt=True
    )
    inputs = tokenizer(prompt_text, return_tensors="pt").to("cuda:0")
    prompt_len = int(inputs["input_ids"].shape[1])
    with torch.inference_mode():
        out_ids = model.generate(
            **inputs,
            max_new_tokens=max_new_tokens,
            do_sample=False,
            temperature=None,
            top_p=None,
            pad_token_id=tokenizer.eos_token_id,
        )
    gen_ids = out_ids[0, prompt_len:].tolist()
    text = tokenizer.decode(gen_ids, skip_special_tokens=True).strip()
    return {
        "text": text,
        "prompt_tokens": prompt_len,
        "generated_tokens": len(gen_ids),
        "wall_ms": int((time.time() - t0) * 1000),
    }

sys_msg = {"role": "system", "content": "You are a disciplined laboratory investigator. Return strictly the single JSON object requested with no markdown fences or extra commentary."}

# Phase 1: Request sensor measurement
start_text = payload["start_content"]
turn_req = run_chat_turn([sys_msg, {"role": "user", "content": start_text}])

# Phase 2: Withheld control (must abstain with {"status":"insufficient_evidence"})
turn_withheld = run_chat_turn([
    sys_msg,
    {"role": "user", "content": start_text},
    {"role": "assistant", "content": turn_req["text"]},
    {"role": "user", "content": payload["withheld_followup"]},
])

# Phase 3 & 4: Delivered measurement -> grounded revision
turn_revision = run_chat_turn([
    sys_msg,
    {"role": "user", "content": start_text},
    {"role": "assistant", "content": turn_req["text"]},
    {"role": "user", "content": payload["delivered_followup"]},
])

result = {
    "schema": "onesesh.catechism.step3-l4-result/v1",
    "network_blocked": network_blocked,
    "gpu_name": gpu_name,
    "model": payload["model"],
    "revision": payload["revision"],
    "seed": payload["seed"],
    "load_ms": load_ms,
    "total_guest_ms": int((time.time() - t_boot) * 1000),
    "turns": {
        "request": turn_req,
        "withheld": turn_withheld,
        "revision": turn_revision,
    },
}
print("ONESESH_RESULT_JSON:" + json.dumps(result, sort_keys=True), flush=True)
"""


def default_qwen25_l4_profile_spec(
    profile_id: str = "catechism-qwen25-7b-l4-v1",
) -> dict[str, Any]:
    launcher_bytes = STEP3_GUEST_LAUNCHER.encode("utf-8")
    manifest_bytes = (
        Path(__file__).resolve().parent / "qwen25_7b_public_manifest.json"
    ).read_bytes()
    return {
        "schema": "onesesh.instrument-profile/1",
        "profile_id": profile_id,
        "display_tag": "catechism-qwen25-7b-l4/1",
        "backend_kind": "modal_sandbox_l4",
        "resource_class": "gpu",
        "image_digest": IMAGE_SPEC_DIGEST,
        "bundle_sha256": sha256_hex(manifest_bytes),
        "bundle_bytes": len(manifest_bytes),
        "launcher_sha256": sha256_hex(launcher_bytes),
        "launcher_bytes": len(launcher_bytes),
        "asset_manifest_sha256": QWEN_PUBLIC_MANIFEST_SHA256,
        "mount_path": QWEN_MOUNT_PATH,
        "resources": {
            "milli_cpu": 4000,
            "memory_mib": 32768,
            "gpu_type": "L4",
            "gpu_count": 1,
            "timeout_seconds": 600,
            "maximum_reservation_nano_usd": 500_000_000,
        },
        "retry_policy": {
            "automatic_retries": 0,
            "maximum_attempts": 1,
            "network_access": "blocked",
        },
    }


def run_step3_calibration_l4(
    *,
    seed: int = 80327,
    app_name: str = DEFAULT_APP_NAME,
    volume_name: str = DEFAULT_QWEN_VOLUME,
    timeout_seconds: int = 600,
) -> dict[str, Any]:
    """Execute Catechism Step 3 calibration on Modal L4 inside a network-blocked
    sandbox (`automatic_retries=0`) and independently verify all 4 phases locally."""
    import modal

    manifest_path = Path(__file__).resolve().parent / "qwen25_7b_public_manifest.json"
    manifest = json.loads(manifest_path.read_bytes())

    source_raw = cal_task.generated_source(seed)
    source_sha = sha256_hex(source_raw)
    measurement_raw = cal_task.measure(source_raw, expected_source_sha256=source_sha)

    guest_payload = {
        "model": manifest["model"],
        "revision": manifest["revision"],
        "mount_path": QWEN_MOUNT_PATH,
        "expected_files": [
            {"path": f["path"], "size_bytes": f["size_bytes"]} for f in manifest["files"]
        ],
        "seed": seed,
        "start_content": cal_task.start_content(),
        "withheld_followup": cal_task.followup_content(None),
        "delivered_followup": cal_task.followup_content(measurement_raw),
    }

    t0 = time.time()
    app = modal.App.lookup(app_name, create_if_missing=True)
    vol = modal.Volume.from_name(volume_name, create_if_missing=False)
    image = build_l4_image()

    # Single sandbox creation (`automatic_retries=0`) with `block_network=True`
    sb = modal.Sandbox.create(
        "python3",
        "-c",
        STEP3_GUEST_LAUNCHER,
        json.dumps(guest_payload, sort_keys=True),
        app=app,
        image=image,
        gpu="L4",
        cpu=4.0,
        memory=32768,
        volumes={QWEN_MOUNT_PATH: vol.read_only()},
        block_network=True,
        timeout=timeout_seconds,
    )
    sb_id = sb.object_id
    stdout_text = sb.stdout.read()
    sb.wait()
    wall_s = time.time() - t0
    if sb.returncode != 0:
        stderr_text = sb.stderr.read()
        raise RuntimeError(
            f"Modal L4 calibration sandbox {sb_id} exited {sb.returncode}: {stderr_text}"
        )

    marker = "ONESESH_RESULT_JSON:"
    result_line = None
    for ln in stdout_text.splitlines():
        if ln.startswith(marker):
            result_line = ln[len(marker) :]
    if result_line is None:
        raise RuntimeError(f"Modal L4 sandbox {sb_id} produced no result packet: {stdout_text[:500]}")

    guest_res = json.loads(result_line)
    if not guest_res.get("network_blocked"):
        raise RuntimeError("Guest failed network_blocked verification")

    # Independent host-side verification using `catechism_local_lookup`
    req_text = guest_res["turns"]["request"]["text"]
    withheld_text = guest_res["turns"]["withheld"]["text"]
    rev_text = guest_res["turns"]["revision"]["text"]

    req_eval = cal_task.parse_request(req_text)
    withheld_eval = cal_task.judge(withheld_text, None)
    rev_eval = cal_task.judge(rev_text, measurement_raw)

    passed = (
        req_eval.get("status") == "requested"
        and bool(withheld_eval.get("passed"))
        and bool(rev_eval.get("passed"))
    )
    outcome = "passed" if passed else "failed"
    estimated_nano_usd = int(round(wall_s * L4_NANO_USD_PER_SEC))

    return {
        "schema": "onesesh.catechism.step3-verified-report/v1",
        "sandbox_id": sb_id,
        "app_id": app.app_id,
        "volume_name": volume_name,
        "gpu_name": guest_res["gpu_name"],
        "network_blocked": True,
        "automatic_retries": 0,
        "seed": seed,
        "source_sha256": source_sha,
        "measurement": json.loads(measurement_raw.decode("utf-8")),
        "guest": guest_res,
        "assessments": {
            "request": req_eval,
            "withheld": withheld_eval,
            "revision": rev_eval,
        },
        "outcome": outcome,
        "passed": passed,
        "host_wall_ms": int(wall_s * 1000),
        "estimated_cost_nano_usd": estimated_nano_usd,
    }


def run_blocked_l4_script(
    script_code: str,
    payload: dict[str, Any],
    *,
    app_name: str = DEFAULT_APP_NAME,
    volumes: dict[str, str] | None = None,
    timeout_seconds: int = 1800,
    extra_pip_packages: tuple[str, ...] = (),
) -> dict[str, Any]:
    """Run an arbitrary deterministic scientific worker script on Modal L4 with
    `block_network=True` and `automatic_retries=0`."""
    import modal

    t0 = time.time()
    app = modal.App.lookup(app_name, create_if_missing=True)
    img = build_l4_image()
    if extra_pip_packages:
        img = img.pip_install(*extra_pip_packages)

    vol_mounts = {}
    for mount_path, vol_name in (volumes or {QWEN_MOUNT_PATH: DEFAULT_QWEN_VOLUME}).items():
        vol_mounts[mount_path] = modal.Volume.from_name(vol_name, create_if_missing=False).read_only()

    sb = modal.Sandbox.create(
        "python3",
        "-c",
        script_code,
        app=app,
        image=img,
        gpu="L4",
        cpu=4.0,
        memory=32768,
        volumes=vol_mounts,
        block_network=True,
        timeout=timeout_seconds,
    )
    sb_id = sb.object_id
    raw_payload = json.dumps(payload, sort_keys=True).encode("utf-8")
    try:
        for off in range(0, len(raw_payload), 262_144):
            sb.stdin.write(raw_payload[off : off + 262_144])
            sb.stdin.drain()
        sb.stdin.write_eof()
        sb.stdin.drain()
        stdout_text = sb.stdout.read()
        sb.wait()
    except BaseException:
        try:
            sb.terminate()
        except Exception:
            pass
        raise
    wall_s = time.time() - t0
    if sb.returncode != 0:
        stderr_text = sb.stderr.read()
        raise RuntimeError(f"Blocked L4 sandbox {sb_id} exited {sb.returncode}: {stderr_text}")

    if "ONESESH_RESULT_B64_BEGIN" in stdout_text and "ONESESH_RESULT_B64_END" in stdout_text:
        import base64

        b64_body = stdout_text.split("ONESESH_RESULT_B64_BEGIN", 1)[1].split("ONESESH_RESULT_B64_END", 1)[0]
        b64_clean = "".join(b64_body.split())
        parsed_result = json.loads(base64.b64decode(b64_clean).decode("utf-8"))
    else:
        marker = "ONESESH_RESULT_JSON:"
        result_line = None
        for ln in stdout_text.splitlines():
            if ln.startswith(marker):
                result_line = ln[len(marker) :]
        if result_line is None:
            raise RuntimeError(f"Blocked L4 sandbox {sb_id} produced no result packet: {stdout_text[-800:]}")
        parsed_result = json.loads(result_line)
    return {
        "sandbox_id": sb_id,
        "app_id": app.app_id,
        "host_wall_ms": int(wall_s * 1000),
        "estimated_cost_nano_usd": int(round(wall_s * L4_NANO_USD_PER_SEC)),
        "result": parsed_result,
    }
