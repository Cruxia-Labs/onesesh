"""Stage the pinned public Catechism parent in a private single-host POSIX workspace."""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import tempfile
from urllib.request import ProxyHandler, Request, build_opener


def _sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


class DigestMismatch(ValueError):
    pass


def _verify(path, row):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as src:
        info = os.fstat(src.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size != row["size_bytes"]:
            raise ValueError(f"Unexpected file or size: {path.name}")
        if hashlib.file_digest(src, "sha256").hexdigest() != row["sha256"]:
            raise DigestMismatch(f"Content digest mismatch: {path.name}")


def _check_weights(directory, names):
    shards = {n for n in names if n.endswith(".safetensors")}
    index_name = "model.safetensors.index.json"
    if index_name not in names:
        if shards != {"model.safetensors"}:
            raise ValueError("Sharded checkpoint requires its weight index")
        return
    index = directory / index_name
    if "model.safetensors" in shards or index.stat().st_size > 16 * 1024**2:
        raise ValueError("Invalid sharded checkpoint layout")
    mapping = json.loads(index.read_bytes())["weight_map"]
    if not isinstance(mapping, dict) or set(mapping.values()) != shards:
        raise ValueError("Weight index and pinned shards differ")


def _public_response(url, offset):
    headers = {"Accept-Encoding": "identity"}
    if offset:
        headers["Range"] = f"bytes={offset}-"
    return build_opener(ProxyHandler({})).open(Request(url, headers=headers), timeout=60)


def _receive(part, row, url, fetch):
    size = row["size_bytes"]
    fd = os.open(part, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    with os.fdopen(fd, "ab") as dst:
        info = os.fstat(fd)
        offset = info.st_size
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or offset > size:
            raise ValueError("Invalid partial asset")
        if offset < size:
            with fetch(url, offset) as src:
                expected_range = f"bytes {offset}-{size-1}/{size}"
                if offset and (src.status != 206 or src.headers.get("Content-Range") != expected_range):
                    raise ValueError("Server did not resume at the verified file boundary")
                if not offset and src.status != 200:
                    raise ValueError("Expected a complete asset response")
                remaining = size - offset
                while remaining:
                    block = src.read(min(1024**2, remaining))
                    if not block:
                        raise EOFError("Transfer ended before the pinned size")
                    dst.write(block)
                    remaining -= len(block)
                if src.read(1):
                    raise ValueError("Response exceeds pinned size")
        dst.flush()
        os.fsync(fd)
    _verify(part, row)


def stage(manifest_bytes, pin, workspace, *, fetch=_public_response):
    """Return only a complete verified directory. An explicit rerun reuses the same partials."""
    if len(manifest_bytes) > 65536 or hashlib.sha256(manifest_bytes).hexdigest() != pin:
        raise ValueError("Pinned manifest mismatch")
    doc = json.loads(manifest_bytes)
    model, rev, rows = doc["model"], doc["revision"], doc["files"]
    if not re.fullmatch(r"[\w-]+/[\w.-]+", model, re.ASCII) or not re.fullmatch("[0-9a-f]{40}", rev):
        raise ValueError("Expected immutable public model revision")
    names = set()
    for row in rows:
        name = row["path"]
        if (not re.fullmatch(r"(?:config|generation_config|tokenizer|tokenizer_config|model\.safetensors\.index)\.json|model(?:-[0-9]{5}-of-[0-9]{5})?\.safetensors", name)
                or name in names or type(row["size_bytes"]) is not int or row["size_bytes"] <= 0
                or not re.fullmatch("[0-9a-f]{64}", row["sha256"])):
            raise ValueError("Invalid pinned asset row")
        names.add(name)
    if (not {"config.json", "tokenizer.json"}.issubset(names)
            or not any(n.endswith(".safetensors") for n in names)
            or sum(r["size_bytes"] for r in rows) != doc["total_asset_bytes"]):
        raise ValueError("Incomplete public asset manifest")
    workspace = Path(workspace)
    if not workspace.is_dir() or workspace.is_symlink():
        raise ValueError("Expected an existing dedicated workspace")
    final = workspace / pin
    pending = workspace / (pin + ".staging")
    lockfd = os.open(workspace / (pin + ".lock"), os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with os.fdopen(lockfd, "wb") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if final.exists():
            if final.is_symlink() or set(os.listdir(final)) != names:
                raise ValueError("Published asset inventory differs")
            for row in rows:
                _verify(final / row["path"], row)
            _check_weights(final, names)
            return final
        pending.mkdir(mode=0o700, exist_ok=True)
        if pending.is_symlink() or set(os.listdir(pending)) - names - {n + ".part" for n in names}:
            raise ValueError("Unexpected staging inventory")
        for row in rows:
            name = row["path"]
            asset = pending / name
            if asset.exists():
                _verify(asset, row)
                continue
            part = pending / (name + ".part")
            try:
                _receive(part, row, f"https://huggingface.co/{model}/resolve/{rev}/{name}", fetch)
            except DigestMismatch:
                quarantine = Path(tempfile.mkdtemp(prefix=pin + ".rejected-", dir=workspace))
                os.rename(part, quarantine / name)
                _sync_dir(quarantine)
                _sync_dir(pending)
                _sync_dir(workspace)
                raise
            os.rename(part, asset)
        if set(os.listdir(pending)) != names:
            raise ValueError("Staged inventory differs")
        _check_weights(pending, names)
        _sync_dir(pending)
        os.rename(pending, final)
        _sync_dir(workspace)
    return final


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("manifest", type=Path)
    cli.add_argument("sha256")
    cli.add_argument("workspace", type=Path)
    args = cli.parse_args()
    print(stage(args.manifest.read_bytes(), args.sha256, args.workspace))
