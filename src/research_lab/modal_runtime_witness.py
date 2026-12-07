"""Nonce-only, non-training witness for an installed function interpreter.

This is a separate function target, not a mode of the scientific worker. It
starts a fresh isolated interpreter and observes the existing numerical runtime
identity without constructing a model or loading data/checkpoints. The caller
must separately bind authenticated provider readback and qualified deployment.
No SDK, enrollment, token, endpoint, deployment or execution authority is read.
"""
from __future__ import annotations

import hashlib
import importlib.metadata
import json
import os
from pathlib import Path
import re
import selectors
import subprocess
import sys
import tempfile
import time

from .contracts import ContractError, canonical_json, digest, require
from . import modal_tiny_worker as worker

KIND = "modal_function_runtime_witness_v1"
REFUSAL = "Function runtime witness refused; no image qualification is implied"
MAX_RETURN = 64 * 1024
CHILD_TIMEOUT_SECONDS = 60
WORKER_SOURCES = (
    "__init__.py", "contracts.py", "modal_tiny_worker.py", "remote_admission.py",
    "remote_admission_http.py", "remote_completion_client.py", "remote_completion_http.py",
    "remote_completion_http_v2.py", "remote_tiny_client.py", "remote_tls_transport.py",
    "remote_worker_contracts.py", "remote_worker_http.py", "backends/__init__.py",
    "backends/tiny_data.py", "backends/tiny_revision.py", "backends/tiny_worker.py")
NUMERICAL_SOURCES = (
    "__init__.py", "contracts.py", "remote_worker_contracts.py", "remote_tiny_client.py",
    "backends/__init__.py", "backends/tiny_worker.py", "backends/tiny_revision.py", "backends/tiny_data.py")
NUMERICAL_MODULES = ("research_lab.backends.tiny_revision", "research_lab.backends.tiny_data",
                     "research_lab.backends.tiny_worker")
MODULE_NAMES = ("research_lab.modal_runtime_witness", "research_lab.modal_tiny_worker",
                *NUMERICAL_MODULES, "torch", "numpy", "modal_distribution")
RUNTIME_FIELDS = {"python", "torch", "numpy", "platform", "machine", "device", "training_dtype",
                  "evaluation_dtype", "threads", "deterministic_algorithms", "torch_build_sha256", "source_sha256"}
LIMITATIONS = [
    "Observed function interpreter only; no provider attestation or OCI digest equality proof.",
    "No model construction, task data, checkpoint load, training, evaluation or capability result.",
    "Nonce binds this response only after separate authenticated call/input/task readback.",
    "Fresh Python is not an OS sandbox; qualified container, interpreter and dependencies remain trusted.",
    "Runtime identity includes platform/kernel; compare unchanged, do not normalize mismatches away.",
]


def _nonce(value):
    require(type(value) is bytes and re.fullmatch(rb"[a-f0-9]{64}", value) is not None, REFUSAL)
    return value.decode("ascii")


def _sources():
    require(worker.SOURCES == WORKER_SOURCES, REFUSAL)
    sources = worker.source_fingerprints()
    numerical = worker.numerical_sources()
    require(set(sources) == {"research_lab/" + name for name in WORKER_SOURCES}
            and set(numerical) == {"research_lab/" + name for name in NUMERICAL_SOURCES}
            and all(sources[key] == value for key, value in numerical.items()), REFUSAL)
    witness = hashlib.sha256(worker._read(Path(__file__), 2 * 1024 * 1024)).hexdigest()
    return sources, numerical, witness


def _audit(event, args):
    """Defense in depth for this fixed child, not a general Python sandbox.

    It begins after isolated interpreter/site startup. Native-library syscalls
    are outside Python's audit coverage. No input selects a file or operation.
    """
    if event.startswith(("socket.", "http.client.", "urllib.")):
        raise ContractError(REFUSAL)
    if event == "open" and isinstance(args[0], (str, bytes, os.PathLike)):
        path = os.fsdecode(args[0])
        parts = Path(path).parts
        require(not any(part in {".aws", ".ssh", ".config", ".modal.toml"}
                        or part.startswith(".env") for part in parts), REFUSAL)
        require(not path.endswith((".pt", ".pth", ".safetensors", ".ckpt")), REFUSAL)
        flags = args[2]
        # Some Torch optional import helpers inspect file types via /dev/null.
        # This fixed sink is not permission to create any filesystem output.
        require(type(flags) is int and (path == os.devnull
                or not flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC)), REFUSAL)
    if event == "subprocess.Popen":
        # platform.platform() may use the standard library's fixed probes.
        # PATH is scrubbed; no other command is part of the witness protocol.
        require((args[0] == "uname" and args[1] == ["uname", "-p"])
                or (args[0] == "file" and args[1] == ["file", "-b", str(Path(sys.executable).resolve())]), REFUSAL)
    if event in {"os.system", "os.exec", "os.posix_spawn", "os.fork", "os.forkpty"}:
        raise ContractError(REFUSAL)


def _module_path(module, expected=None):
    file = getattr(module, "__file__", None)
    origin = getattr(getattr(module, "__spec__", None), "origin", None)
    require(type(file) is str and type(origin) is str and 0 < len(file) <= 4096
            and 0 < len(origin) <= 4096 and Path(file).is_absolute()
            and Path(file).resolve() == Path(origin).resolve(), REFUSAL)
    if expected is not None:
        require(Path(file).resolve() == expected.resolve(), REFUSAL)
    return {"file": file, "origin": origin}


def _report(nonce):
    require(sys.version_info[:2] == (3, 12) and sys.flags.isolated == 1
            and sys.flags.dont_write_bytecode == 1, REFUSAL)
    require(not any(name in sys.modules for name in ("torch", "numpy", "modal", *NUMERICAL_MODULES)), REFUSAL)
    # Avoid tempfile's write-based search of unrelated directories during optional
    # library imports. The fixed launcher already owns this empty private cwd.
    tempfile.tempdir = os.getcwd()
    sys.addaudithook(_audit)
    before = _sources()
    import numpy
    import torch
    from .backends import tiny_revision, tiny_data, tiny_worker
    torch.set_num_threads(tiny_revision.THREADS)  # Exactly the scientific worker's setting.
    require(tiny_revision.THREADS == 2, REFUSAL)
    runtime = tiny_revision.runtime_identity()  # No substitute/normalized identity.
    root = Path(__file__).resolve().parent
    modules = {
        "research_lab.modal_runtime_witness": {"file": str(Path(__file__)), "origin": __spec__.origin},
        "research_lab.modal_tiny_worker": _module_path(worker, root / "modal_tiny_worker.py"),
        "research_lab.backends.tiny_revision": _module_path(tiny_revision, root / "backends/tiny_revision.py"),
        "research_lab.backends.tiny_data": _module_path(tiny_data, root / "backends/tiny_data.py"),
        "research_lab.backends.tiny_worker": _module_path(tiny_worker, root / "backends/tiny_worker.py"),
        "torch": _module_path(torch), "numpy": _module_path(numpy),
    }
    # Metadata only: importing the Modal SDK is neither needed nor allowed here.
    modal_file = str(importlib.metadata.distribution("modal").locate_file("modal/__init__.py"))
    require(Path(modal_file).is_file() and Path(modal_file).is_absolute(), REFUSAL)
    modules["modal_distribution"] = {"file": modal_file, "origin": "distribution_metadata_not_imported"}
    versions = {name: importlib.metadata.version(name) for name in ("modal", "torch", "numpy")}
    require("modal" not in sys.modules and before == _sources(), REFUSAL)
    return dict(schema_version=1, kind=KIND, nonce=nonce,
        worker_source_sha256=before[0], numerical_source_sha256=before[1], witness_source_sha256=before[2],
        source_relation="exact_8_source_subset_of_installed_16_worker_sources",
        module_paths=modules, distribution_versions=versions, runtime_identity=runtime, runtime_sha256=digest(runtime),
        process=dict(python_executable=sys.executable, isolated=True, bytecode_disabled=True,
                     numerical_modules_fresh=True, modal_sdk_imported=False),
        training_performed=False, image_qualified=False, provider_attested=False,
        dispatch_authorized=False, limitations=LIMITATIONS)


def _validate(blob, nonce, sources):
    require(type(blob) is bytes and 0 < len(blob) <= MAX_RETURN, REFUSAL)
    value = json.loads(blob)
    require(canonical_json(value) == blob and type(value) is dict and set(value) == {
        "schema_version", "kind", "nonce", "worker_source_sha256", "numerical_source_sha256",
        "witness_source_sha256", "source_relation", "module_paths", "distribution_versions", "runtime_identity",
        "runtime_sha256", "process", "training_performed", "image_qualified", "provider_attested",
        "dispatch_authorized", "limitations"}, REFUSAL)
    require(type(value["schema_version"]) is int and value["schema_version"] == 1
            and value["kind"] == KIND and value["nonce"] == nonce
            and value["worker_source_sha256"] == sources[0]
            and value["numerical_source_sha256"] == sources[1]
            and value["witness_source_sha256"] == sources[2]
            and value["source_relation"] == "exact_8_source_subset_of_installed_16_worker_sources"
            and value["limitations"] == LIMITATIONS, REFUSAL)
    for key in ("training_performed", "image_qualified", "provider_attested", "dispatch_authorized"):
        require(value[key] is False, REFUSAL)
    require(type(value["process"]) is dict and set(value["process"]) == {
        "python_executable", "isolated", "bytecode_disabled", "numerical_modules_fresh", "modal_sdk_imported"}, REFUSAL)
    require(value["process"] == dict(python_executable=sys.executable, isolated=True, bytecode_disabled=True,
                                     numerical_modules_fresh=True, modal_sdk_imported=False), REFUSAL)
    for key in ("isolated", "bytecode_disabled", "numerical_modules_fresh"):
        require(value["process"][key] is True, REFUSAL)
    require(value["process"]["modal_sdk_imported"] is False, REFUSAL)
    modules, versions, runtime = value["module_paths"], value["distribution_versions"], value["runtime_identity"]
    require(type(modules) is dict and set(modules) == set(MODULE_NAMES), REFUSAL)
    for item in modules.values():
        require(type(item) is dict and set(item) == {"file", "origin"}
                and all(type(path) is str and 0 < len(path) <= 4096 for path in item.values())
                and Path(item["file"]).is_absolute(), REFUSAL)
    root = Path(__file__).resolve().parent
    for name in MODULE_NAMES[:5]:
        path = root / (name.removeprefix("research_lab.").replace(".", "/") + ".py")
        require(Path(modules[name]["file"]).resolve() == path.resolve()
                and Path(modules[name]["origin"]).resolve() == path.resolve(), REFUSAL)
    require(type(versions) is dict and set(versions) == {"modal", "torch", "numpy"}
            and all(type(item) is str and 0 < len(item) <= 256 for item in versions.values()), REFUSAL)
    require(type(runtime) is dict and set(runtime) == RUNTIME_FIELDS and value["runtime_sha256"] == digest(runtime)
            and runtime["source_sha256"] == {name: sources[1]["research_lab/backends/" + name]
                                            for name in ("tiny_revision.py", "tiny_data.py")}
            and type(runtime["threads"]) is int and runtime["threads"] == 2
            and type(runtime["deterministic_algorithms"]) is bool
            and runtime["device"] == "cpu" and runtime["training_dtype"] == "float32"
            and runtime["evaluation_dtype"] == "float64", REFUSAL)
    return blob


def _run_child(nonce):
    # Empty private working directory; no user/campaign data is mounted/copied.
    with tempfile.TemporaryDirectory(prefix="research-lab-runtime-witness-") as directory:
        process = subprocess.Popen([sys.executable, "-I", "-B", "-m", "research_lab.modal_runtime_witness", "--child"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, cwd=directory,
            env=worker._environment(), start_new_session=True, close_fds=True)
        selector = None
        try:
            selector = selectors.DefaultSelector()
            output, offset = bytearray(), 0
            deadline = time.monotonic() + CHILD_TIMEOUT_SECONDS
            for stream, direction in ((process.stdin, selectors.EVENT_WRITE), (process.stdout, selectors.EVENT_READ)):
                os.set_blocking(stream.fileno(), False)
                selector.register(stream, direction)
            while selector.get_map():
                remaining = deadline - time.monotonic()
                require(remaining > 0, REFUSAL)
                for key, _ in selector.select(min(remaining, .1)):
                    stream = key.fileobj
                    if stream is process.stdin:
                        offset += os.write(stream.fileno(), nonce[offset:])
                        if offset == len(nonce):
                            selector.unregister(stream); stream.close()
                    else:
                        part = os.read(stream.fileno(), MAX_RETURN + 1 - len(output))
                        output.extend(part)
                        require(len(output) <= MAX_RETURN, REFUSAL)
                        if not part:
                            selector.unregister(stream); stream.close()
            require(process.wait(timeout=max(.001, deadline - time.monotonic())) == 0
                    and time.monotonic() <= deadline, REFUSAL)
            return bytes(output)
        finally:
            # Preserve an original failure/cancellation even if cleanup also fails.
            primary = sys.exc_info()[0] is not None
            try:
                worker._kill(process)
            except BaseException:
                if not primary:
                    raise
            finally:
                if selector is not None:
                    selector.close()
                for stream in (process.stdin, process.stdout):
                    if not stream.closed:
                        stream.close()


def modal_runtime_witness(payload: bytes) -> bytes:
    """Fixed function target; caller supplies only an opaque 256-bit nonce.

    Return observed facts, never a scientific worker result or image approval.
    Deployment/SDK invocation and authenticated readback are deliberately absent.
    """
    try:
        nonce = _nonce(payload)
        before = _sources()
        result = _run_child(payload)
        require(before == _sources(), REFUSAL)
        return _validate(result, nonce, before)
    except Exception:
        raise ContractError(REFUSAL) from None


def _main():
    require(sys.argv[1:] == ["--child"], REFUSAL)
    nonce = _nonce(sys.stdin.buffer.read(65))
    blob = canonical_json(_report(nonce))
    require(len(blob) <= MAX_RETURN, REFUSAL)
    sys.stdout.buffer.write(blob)
    sys.stdout.buffer.flush()


if __name__ == "__main__":
    try:
        _main()
    except Exception:
        sys.stderr.write(REFUSAL + "\n")
        raise SystemExit(1) from None
