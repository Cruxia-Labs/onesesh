"""Opt-in one-turn, greedy FP32 parent inference with a process-local key/value cache."""
from importlib.metadata import version
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time

from research_lab.contracts import ContractError, canonical_json, digest, require
from . import catechism_adapter_dev as reader
from . import catechism_proposal as original


SCHEMA = "catechism-local-proposal/2"


def _generate(model, tokens, maximum, stops, vocabulary, model_size, budget):
    import torch

    cache = None
    generated = []
    with torch.inference_mode():
        for step in range(maximum):
            budget()
            ids = torch.tensor([tokens if step == 0 else [generated[-1]]], dtype=torch.long, device="cpu")
            output = model(input_ids=ids, use_cache=True, past_key_values=cache)
            cache = output.past_key_values
            require(callable(getattr(cache, "get_seq_length", None)) and
                    cache.get_seq_length() == len(tokens) + step, "Model did not retain the complete KV prefix")
            scores = output.logits[0, -1].detach().float()
            require(torch.isfinite(scores).all().item(), "Nonfinite next-token logits")
            token = int(scores.argmax().item())
            require(token in vocabulary and token < model_size, "Generated token outside the selected vocabulary")
            generated.append(token)
            del scores, output
            if token in stops:
                return generated, "stop_token"
    return generated, "max_new_tokens"


def _worker(q, budget, started):
    import torch
    from tokenizers import Tokenizer
    from .catechism_adapter_learn import _rss_bytes
    from .tiny_data import array_identity

    require(q["role"] == "parent" and q["adapter"] is None, "KV decoder requires the original parent")
    torch.set_num_threads(1)
    torch.set_num_interop_threads(1)
    torch.use_deterministic_algorithms(True)
    budget()
    pins = q["checked"]
    runtime = {name: version(name) for name in original.PACKAGES}
    require(runtime == pins["reader_runtime"] and reader._file_sha(Path(reader.__file__)) == pins["reader_source_sha256"],
            "Selected model reader or runtime differs")
    parent = Path(q["parent"])
    files = reader.artifact_files(parent, "parent")
    require(digest(files) == pins["parent_sha256"], "Selected parent files differ")
    tok = Tokenizer.from_file(str(parent / "tokenizer.json"))
    tok.no_padding()
    tok.no_truncation()
    prompt = q["prompt"]
    require(hashlib.sha256(prompt.encode("utf-8")).hexdigest() == q["prompt_sha256"], "Original UTF-8 prompt differs")
    tokens = tok.encode(prompt, add_special_tokens=False).ids
    maximum, stops = q["max_new_tokens"], q["stop_token_ids"]
    require(tokens and len(tokens) + maximum <= original.MAX_SEQUENCE, "Complete prompt and output exceed local context bound")
    with torch.device("cpu"):
        model = reader._parent(parent).eval().requires_grad_(False)
        state = model.state_dict()
        require(all(t.device.type == "cpu" and (not t.is_floating_point() or t.dtype == torch.float32)
                    for t in state.values()), "Expected local FP32 parent tensors")
        tensor_sha = digest(array_identity({name: t.detach().numpy() for name, t in state.items()}))
    limit = getattr(model.config, "max_position_embeddings", None)
    require(type(limit) is int and len(tokens) + maximum <= limit,
            "Complete prompt and selected decode horizon do not fit the model context")
    require(model.config._attn_implementation == "eager" and model.config.is_encoder_decoder is False,
            "KV decoder expects the selected eager causal language model")
    vocabulary = set(tok.get_vocab().values())
    model_size = min(model.get_input_embeddings().weight.shape[0], model.get_output_embeddings().weight.shape[0])
    require(all(t in vocabulary and t < model_size for t in [*tokens, *stops]), "Prompt or stop token outside model vocabulary")
    generated, reason = _generate(model, tokens, maximum, stops, vocabulary, model_size, budget)
    decoded = tok.decode(generated, skip_special_tokens=False)
    require(files == reader.artifact_files(parent, "parent"), "Selected parent changed during the turn")
    budget()
    return dict(schema=SCHEMA, role="parent", prompt=prompt, prompt_sha256=q["prompt_sha256"],
                prompt_token_ids=tokens, generated_token_ids=generated, generated_length=len(generated),
                decoded_text=decoded, decoded_text_sha256=hashlib.sha256(decoded.encode()).hexdigest(), stop_reason=reason,
                generation=dict(method="greedy_argmax", max_new_tokens=maximum, stop_token_ids=stops,
                                add_special_tokens=False, skip_special_tokens=False, chat_template=None,
                                truncation=False, padding=False, use_cache=True, device="cpu", dtype="float32", threads=1),
                parent_sha256=pins["parent_sha256"], model_id=pins["parent_model_id"], candidate_sha256=None, adapter_sha256=None,
                tensor_sha256=tensor_sha, tokenizer_sha256=files["tokenizer.json"], model_context_tokens=limit,
                worker_pid=os.getpid(), runtime=runtime, source_sha256=reader._file_sha(Path(__file__)),
                timeout_seconds=q["timeout_seconds"], memory_mib=q["memory_mib"], peak_rss_bytes=_rss_bytes(),
                wall_seconds=time.monotonic() - started)


def _entry():
    from .catechism_adapter_learn import _rss_bytes

    q = json.loads(sys.stdin.buffer.read(2 * 1024**2))
    original.check_worker_memory(q["memory_mib"])
    started = time.monotonic()
    deadline = started + q["timeout_seconds"]
    ceiling = q["memory_mib"] * 1024**2
    finished = threading.Event()
    def budget():
        if _rss_bytes() > ceiling:
            os._exit(78)
        if time.monotonic() >= deadline:
            os._exit(79)
    def monitor():
        while not finished.wait(0.1):
            budget()
    thread = threading.Thread(target=monitor, daemon=True)
    thread.start()
    try:
        raw = canonical_json(_worker(q, budget, started))
        require(len(raw) <= original.MAX_RECEIPT_BYTES, "Complete KV receipt exceeds local byte limit")
    except ContractError as error:
        sys.stdout.buffer.write(canonical_json({"error": str(error)}))
        return 2
    finally:
        finished.set()
        thread.join()
    sys.stdout.buffer.write(raw)
    return 0


def run(*, role, prompt: bytes, parent, checked, adapter=None, max_new_tokens, stop_token_ids,
        timeout_seconds=120, memory_mib=4096):
    """Return one complete receipt from a fresh credential-free worker."""
    require(role == "parent" and adapter is None, "KV decoder supports original-parent turns only")
    q = original._request(role, prompt, parent, None, checked, max_new_tokens, stop_token_ids, timeout_seconds, memory_mib)
    raw = canonical_json(q)
    require(len(raw) < 2 * 1024**2, "KV proposal exceeds local request byte limit")
    bootstrap = ("import sys;sys.path.insert(0,sys.argv[1]);"
                 "from research_lab.backends.catechism_kv_proposal import _entry;raise SystemExit(_entry())")
    command = [sys.executable, "-I", "-B", "-c", bootstrap, str(Path(__file__).resolve().parents[2])]
    source_hash = reader._file_sha(Path(__file__))
    with tempfile.TemporaryDirectory(prefix="catechism-kv-") as home, tempfile.TemporaryFile() as out:
        env = dict(PATH=os.defpath, HOME=home, TMPDIR=home, HF_HOME=home, HF_HUB_OFFLINE="1", TRANSFORMERS_OFFLINE="1",
                   HF_HUB_DISABLE_TELEMETRY="1", TOKENIZERS_PARALLELISM="false", CUDA_VISIBLE_DEVICES="",
                   OMP_NUM_THREADS="1", OPENBLAS_NUM_THREADS="1", MKL_NUM_THREADS="1")
        with subprocess.Popen(command, cwd=home, env=env, stdin=subprocess.PIPE, stdout=out, stderr=subprocess.DEVNULL) as proc:
            try:
                proc.communicate(input=raw, timeout=timeout_seconds)
            except subprocess.TimeoutExpired as err:
                raise ContractError("KV decoder exceeded its wall-time limit") from err
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()
        require(proc.returncode != 78, "KV decoder memory limit reached")
        require(proc.returncode != 79, "KV decoder exceeded its wall-time limit")
        out.seek(0)
        reply = out.read(original.MAX_RECEIPT_BYTES + 1)
    require(reply and len(reply) <= original.MAX_RECEIPT_BYTES, "KV worker did not return a complete receipt")
    result = json.loads(reply)
    if proc.returncode == 2 and set(result) == {"error"}:
        raise ContractError(result["error"])
    require(proc.returncode == 0 and result["schema"] == SCHEMA and result["worker_pid"] == proc.pid
            and result["source_sha256"] == source_hash and result["role"] == "parent"
            and result["prompt"] == q["prompt"] and result["prompt_sha256"] == q["prompt_sha256"]
            and result["parent_sha256"] == checked["parent_sha256"] and result["model_id"] == checked["parent_model_id"]
            and result["runtime"] == checked["reader_runtime"] and result["generation"]["use_cache"] is True
            and result["generation"]["max_new_tokens"] == max_new_tokens and result["generation"]["stop_token_ids"] == list(stop_token_ids)
            and result["decoded_text_sha256"] == hashlib.sha256(result["decoded_text"].encode()).hexdigest(),
            "KV proposal receipt differs from this request")
    return result
