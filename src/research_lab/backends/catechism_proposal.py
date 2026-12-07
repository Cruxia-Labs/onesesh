"""Fresh, local CPU continuations for three explicitly supplied Catechism comparison prompts.

The supervisor renders the complete UTF-8 prompt and checks current permissions and the
adoption decision before and after the call. No episode handle enters the numerical process.
"""
import hashlib
from importlib.metadata import version
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time

from research_lab.contracts import ContractError, canonical_json, digest, require, require_digest
from . import catechism_adapter_dev as reader


ROLES = ("parent", "child", "parent_with_retrieval")
MAX_PROMPT_BYTES = 256 * 1024
MAX_SEQUENCE = 16384
MAX_RECEIPT_BYTES = 8 * 1024**2
PACKAGES = ("torch", "transformers", "peft", "safetensors", "tokenizers")


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


MAX_WORKER_MEMORY_MIB = 65536
LOCAL_MEMORY_MIB = 16384


def check_worker_memory(memory_mib):
    """Larger numerical runs require a finite, inherited Linux address-space ceiling."""
    require(type(memory_mib) is int and 128 <= memory_mib <= MAX_WORKER_MEMORY_MIB,
            "Invalid worker memory limit")
    if memory_mib <= LOCAL_MEMORY_MIB:
        return
    require(sys.platform == "linux", "Large numerical turns require a bounded Linux worker")
    import resource

    soft, hard = resource.getrlimit(resource.RLIMIT_AS)
    require(memory_mib * 1024**2 <= soft <= hard <= MAX_WORKER_MEMORY_MIB * 1024**2,
            "Large numerical turns require an inherited address-space ceiling within 64 GiB")


def _request(role, prompt, parent, adapter, checked, max_new_tokens, stop_token_ids, timeout_seconds, memory_mib):
    require(role in ROLES and (role == "child") == (adapter is not None), "Adapter path required only for child")
    require(type(prompt) is bytes and 0 < len(prompt) <= MAX_PROMPT_BYTES, "Invalid UTF-8 prompt byte count")
    text = prompt.decode("utf-8", "strict")
    require(type(max_new_tokens) is int and 1 <= max_new_tokens <= 1024 and
            isinstance(stop_token_ids, (list, tuple)) and len(stop_token_ids) <= 64 and
            all(type(v) is int and 0 <= v < 2**32 for v in stop_token_ids) and
            len(set(stop_token_ids)) == len(stop_token_ids), "Invalid generation horizon or stop token IDs")
    require(type(timeout_seconds) is int and 1 <= timeout_seconds <= 600, "Invalid local resource limit")
    check_worker_memory(memory_mib)
    # Select only the numerical values needed for this arm. A full owner packet can contain private records.
    keys = ["parent_sha256", "parent_model_id", "reader_source_sha256", "reader_runtime"]
    if role == "child":
        require(checked["development_passed"] is True, "Selected child lacks its development readback")
        keys.extend(["candidate_sha256", "model_id", "tensor_sha256", "adapter_sha256"])
    pins = {key:checked[key] for key in keys}
    for key, value in pins.items():
        if key.endswith("_sha256"):
            require_digest(value)
        elif key.endswith("model_id"):
            require(isinstance(value, str) and value.startswith("model_"), "Invalid selected model identity")
            require_digest(value[6:])
    require(type(pins["reader_runtime"]) is dict and set(pins["reader_runtime"]) == set(PACKAGES) and
            all(isinstance(v, str) and 0 < len(v) <= 128 for v in pins["reader_runtime"].values()), "Invalid reader runtime")
    return dict(role=role, prompt=text, prompt_sha256=_sha(prompt), parent=str(Path(parent).absolute()),
                adapter=None if adapter is None else str(Path(adapter).absolute()), checked=pins,
                max_new_tokens=max_new_tokens, stop_token_ids=list(stop_token_ids), timeout_seconds=timeout_seconds, memory_mib=memory_mib)


def _worker(q):
    import torch
    from tokenizers import Tokenizer
    from .catechism_adapter_learn import _rss_bytes
    from .catechism_adapter_reopen import load_checked_weights
    from .tiny_data import array_identity

    started = time.monotonic()
    def budget():
        require(time.monotonic() - started <= q["timeout_seconds"], "Local proposal wall-time limit reached")
        require(_rss_bytes() <= q["memory_mib"] * 1024**2, "Local proposal memory limit reached")

    torch.set_num_threads(1)
    torch.set_num_interop_threads(1)
    torch.use_deterministic_algorithms(True)
    budget()
    parent, pins = Path(q["parent"]), q["checked"]
    runtime = {name:version(name) for name in PACKAGES}
    require(runtime == pins["reader_runtime"] and reader._file_sha(Path(reader.__file__)) == pins["reader_source_sha256"],
            "Installed inference runtime differs from the selected reader")
    parent_files = reader.artifact_files(parent, "parent")
    require(digest(parent_files) == pins["parent_sha256"], "Selected parent files differ")
    tokenizer = Tokenizer.from_file(str(parent / "tokenizer.json"))
    tokenizer.no_truncation()
    tokenizer.no_padding()
    prompt = q["prompt"]
    require(_sha(prompt.encode("utf-8")) == q["prompt_sha256"], "Original prompt bytes differ")
    tokens = tokenizer.encode(prompt, add_special_tokens=False).ids
    maximum = q["max_new_tokens"]
    require(tokens and len(tokens) + maximum <= MAX_SEQUENCE, "Complete prompt and decode horizon exceed local context bound")
    with torch.device("cpu"):
        if q["role"] == "child":
            model = load_checked_weights(pins, parent=parent, adapter=Path(q["adapter"]))
            tensor_sha = pins["tensor_sha256"]  # The loader has just remeasured the full child state.
        else:
            model = reader._parent(parent).eval().requires_grad_(False)
            state = model.state_dict()
            require(all(t.device.type == "cpu" for t in state.values()), "Expected a local CPU model")
            tensor_sha = digest(array_identity({name:t.detach().numpy() for name,t in state.items()}))
    limit = getattr(model.config, "max_position_embeddings", None)
    require(type(limit) is int and len(tokens) + maximum <= limit,
            "Complete prompt and selected decode horizon do not fit the model context")
    vocabulary = set(tokenizer.get_vocab().values())
    model_size = min(model.get_input_embeddings().weight.shape[0], model.get_output_embeddings().weight.shape[0])
    stops = q["stop_token_ids"]
    require(all(t in vocabulary and t < model_size for t in [*tokens, *stops]), "Prompt or stop token is outside model vocabulary")
    generated = []
    stop_reason = "max_new_tokens"
    with torch.inference_mode():
        for _ in range(maximum):
            budget()
            ids = torch.tensor([tokens + generated], dtype=torch.long, device="cpu")
            scores = model(input_ids=ids, use_cache=False).logits[0, -1].detach().float()
            require(torch.isfinite(scores).all().item(), "Nonfinite next-token logits")
            token = int(scores.argmax().item())
            require(token in vocabulary and token < model_size, "Generated token has no matching local tokenizer/model entry")
            generated.append(token)
            if token in stops:
                stop_reason = "stop_token"
                break
    decoded = tokenizer.decode(generated, skip_special_tokens=False)
    require(parent_files == reader.artifact_files(parent, "parent"), "Parent changed during proposal")
    if q["role"] == "child":
        require(digest(reader.artifact_files(Path(q["adapter"]), "adapter")) == pins["adapter_sha256"], "Adapter changed during proposal")
    budget()
    return dict(schema="catechism-local-proposal/1",role=q["role"],prompt=prompt,prompt_sha256=q["prompt_sha256"],
                prompt_token_ids=tokens, generated_token_ids=generated, generated_length=len(generated),
                decoded_text=decoded,decoded_text_sha256=_sha(decoded.encode("utf-8")),stop_reason=stop_reason,
                generation=dict(method="greedy_argmax",max_new_tokens=maximum,stop_token_ids=stops,
                                add_special_tokens=False,skip_special_tokens=False,chat_template=None,truncation=False,
                                padding=False,use_cache=False,device="cpu",dtype="float32",threads=1),
                parent_sha256=pins["parent_sha256"],model_id=pins.get("model_id",pins["parent_model_id"]),
                candidate_sha256=pins.get("candidate_sha256"),adapter_sha256=pins.get("adapter_sha256"),
                tensor_sha256=tensor_sha,tokenizer_sha256=parent_files["tokenizer.json"],model_context_tokens=limit,
                worker_pid=os.getpid(),runtime=runtime,source_sha256=reader._file_sha(Path(__file__)),
                timeout_seconds=q["timeout_seconds"],memory_mib=q["memory_mib"],peak_rss_bytes=_rss_bytes(),
                wall_seconds=time.monotonic()-started)


def _entry():
    from .catechism_adapter_learn import _rss_bytes

    try:
        q = json.loads(sys.stdin.buffer.read(2 * 1024**2))
        check_worker_memory(q["memory_mib"])
        finished = threading.Event()
        deadline = time.monotonic() + q["timeout_seconds"]
        def monitor_resources():
            while not finished.wait(0.1):
                if _rss_bytes() > q["memory_mib"] * 1024**2:
                    os._exit(78)
                if time.monotonic() >= deadline:
                    os._exit(79)
        monitor = threading.Thread(target=monitor_resources, daemon=True)
        monitor.start()
        try:
            raw = canonical_json(_worker(q))
        finally:
            finished.set()
            monitor.join()
        require(len(raw) <= MAX_RECEIPT_BYTES, "Complete proposal receipt exceeds the local byte bound")
    except ContractError as err:
        sys.stdout.buffer.write(canonical_json({"error":str(err)}))
        return 2
    sys.stdout.buffer.write(raw)
    return 0


def run(*, role, prompt: bytes, parent, checked, adapter=None, max_new_tokens, stop_token_ids,
        timeout_seconds=120, memory_mib=4096):
    """Return the full continuation and its tokenization from one new, credential-free local worker."""
    request = _request(role, prompt, parent, adapter, checked, max_new_tokens, stop_token_ids, timeout_seconds, memory_mib)
    raw = canonical_json(request)
    require(len(raw) < 2 * 1024**2, "Proposal request exceeds local byte bound")
    source = str(Path(__file__).resolve().parents[2])
    command = [sys.executable, "-I", "-B", "-c", "import sys;sys.path.insert(0,sys.argv[1]);"
               "from research_lab.backends.catechism_proposal import _entry;raise SystemExit(_entry())", source]
    with tempfile.TemporaryDirectory(prefix="catechism-proposal-") as home, tempfile.TemporaryFile() as inp, tempfile.TemporaryFile() as out:
        inp.write(raw)
        inp.seek(0)
        env = dict(PATH=os.defpath, HOME=home, TMPDIR=home, HF_HOME=home, HF_HUB_OFFLINE="1", TRANSFORMERS_OFFLINE="1",
                   HF_HUB_DISABLE_TELEMETRY="1", TOKENIZERS_PARALLELISM="false", CUDA_VISIBLE_DEVICES="",
                   OMP_NUM_THREADS="1", OPENBLAS_NUM_THREADS="1", MKL_NUM_THREADS="1")
        with subprocess.Popen(command, cwd=home, env=env, stdin=inp, stdout=out, stderr=subprocess.DEVNULL) as proc:
            try:
                proc.wait(timeout=timeout_seconds)
            except subprocess.TimeoutExpired as err:
                raise ContractError("Local proposal exceeded its wall-time limit") from err
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()
        require(proc.returncode != 78, "Local proposal memory limit reached")
        require(proc.returncode != 79, "Local proposal exceeded its wall-time limit")
        out.seek(0)
        reply = out.read(MAX_RECEIPT_BYTES + 1)
    require(reply and len(reply) <= MAX_RECEIPT_BYTES, "Local proposal worker did not return a complete receipt")
    result = json.loads(reply)
    if proc.returncode == 2 and set(result) == {"error"}:
        raise ContractError(result["error"])
    require(proc.returncode == 0 and result["schema"] == "catechism-local-proposal/1" and
            result["worker_pid"] == proc.pid and result["role"] == role and result["prompt"] == request["prompt"] and
            result["prompt_sha256"] == request["prompt_sha256"] and result["parent_sha256"] == checked["parent_sha256"] and
            result["model_id"] == checked["model_id" if role == "child" else "parent_model_id"] and
            result["generation"]["max_new_tokens"] == max_new_tokens and result["generation"]["stop_token_ids"] == list(stop_token_ids)
            and result["decoded_text_sha256"] == _sha(result["decoded_text"].encode("utf-8")), "Local proposal response differs")
    return result
