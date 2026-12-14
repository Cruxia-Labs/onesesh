"""Unit & adversarial tests for `1sesh pull`, `1sesh mcp`, and `1sesh cloak`."""
from __future__ import annotations

import gzip
import io
import json
from pathlib import Path
import tarfile

import pytest

from research_lab.onesesh_cli import main as onesesh
from research_lab.onesesh_crux_capsule import CapsuleVerificationError
from research_lab.onesesh_pull_and_mcp import (
    pack_crux_tarball_deterministic,
    pull_crux_capsule,
    run_mcp_stdio_server,
    safe_extract_crux_tarball,
)


def _build_minimal_verified_capsule(tmp_path: Path) -> Path:
    ws = tmp_path / "ws"
    cap = tmp_path / "demo-pull.crux"
    try:
        assert onesesh(["init", "--local", "--root", str(ws), "--no-daemon"]) == 0
        assert onesesh(["export", "--root", str(ws), "--out", str(cap), "--episode-id", "demo-pull"]) == 0
    finally:
        onesesh(["stop", "--root", str(ws)])
    return cap


def test_deterministic_pack_and_pull_roundtrip_plus_tamper_refusal(tmp_path: Path) -> None:
    cap = _build_minimal_verified_capsule(tmp_path)
    tar1 = tmp_path / "reg" / "demo-pull.crux.tar.gz"
    tar2 = tmp_path / "reg2" / "demo-pull.crux.tar.gz"

    r1 = pack_crux_tarball_deterministic(cap, tar1)
    r2 = pack_crux_tarball_deterministic(cap, tar2)
    assert r1["sha256"] == r2["sha256"], "Deterministic .crux.tar.gz packing must be byte-identical"

    # Stranger-signed capsule MUST fail closed without trusted_pubkeys!
    pulled_dir = tmp_path / "pulled"
    cap_pub = json.loads((cap / "manifest.json").read_text(encoding="utf-8"))["signer_public_key"]
    with pytest.raises(CapsuleVerificationError, match="failed offline Collexiv verification"):
        pull_crux_capsule(
            "demo-pull",
            out_dir=pulled_dir,
            registry_base_url=tar1.parent.as_uri(),
            require_tsa=False,
        )

    # Pull via file:// registry base URL + slug with operator's pinned trusted_pubkeys
    res = pull_crux_capsule(
        "demo-pull",
        out_dir=pulled_dir,
        registry_base_url=tar1.parent.as_uri(),
        require_tsa=False,
        trusted_pubkeys=[cap_pub],
    )
    assert res["ok"] is True
    assert res["verdict"] == "PEER_VERIFIED"
    assert (pulled_dir / "demo-pull.crux" / "manifest.json").is_file()

    # Tamper 1 byte inside manifest.json in a forged archive -> pull MUST fail closed without installing!
    bad_cap = tmp_path / "forged.crux"
    import shutil

    shutil.copytree(cap, bad_cap)
    m_path = bad_cap / "manifest.json"
    m_obj = json.loads(m_path.read_text(encoding="utf-8"))
    m_obj["episode_id"] = "tampered-after-signing"
    m_path.write_text(json.dumps(m_obj), encoding="utf-8")
    bad_tar = tmp_path / "reg" / "forged.crux.tar.gz"
    pack_crux_tarball_deterministic(bad_cap, bad_tar)

    clean_dest = tmp_path / "clean_dest"
    with pytest.raises(CapsuleVerificationError, match="failed offline Collexiv verification"):
        pull_crux_capsule(
            "forged",
            out_dir=clean_dest,
            registry_base_url=bad_tar.parent.as_uri(),
            require_tsa=False,
            trusted_pubkeys=[cap_pub],
        )
    assert not (clean_dest / "forged.crux").exists()


def test_tar_slip_and_symlink_refusal(tmp_path: Path) -> None:
    # 1. Path traversal `../evil.txt`
    buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=buf, mtime=0) as gz:
        with tarfile.open(mode="w", fileobj=gz) as tf:
            ti = tarfile.TarInfo(name="../evil.txt")
            ti.size = 4
            tf.addfile(ti, io.BytesIO(b"evil"))
    with pytest.raises(CapsuleVerificationError, match="traversal"):
        safe_extract_crux_tarball(buf.getvalue(), tmp_path / "out1")

    # 2. Symlink entry
    buf2 = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=buf2, mtime=0) as gz:
        with tarfile.open(mode="w", fileobj=gz) as tf:
            ti = tarfile.TarInfo(name="demo.crux/link")
            ti.type = tarfile.SYMTYPE
            ti.linkname = "/etc/passwd"
            tf.addfile(ti)
    with pytest.raises(CapsuleVerificationError, match="Non-regular tar entry"):
        safe_extract_crux_tarball(buf2.getvalue(), tmp_path / "out2")


def test_mcp_server_and_ide_cloak_end_to_end(tmp_path: Path) -> None:
    cap = _build_minimal_verified_capsule(tmp_path)
    cap_pub = json.loads((cap / "manifest.json").read_text(encoding="utf-8"))["signer_public_key"]
    reg_dir = tmp_path / "reg"
    pack_crux_tarball_deterministic(cap, reg_dir / "demo-pull.crux.tar.gz")

    # 1. CLI `1sesh cloak`
    repo_dir = tmp_path / "my_repo"
    assert onesesh(["cloak", "--out", str(repo_dir)]) == 0
    mcp_json = json.loads((repo_dir / ".mcp.json").read_text(encoding="utf-8"))
    assert "sagrada" in mcp_json["mcpServers"]
    assert "onesesh" in mcp_json["mcpServers"]
    assert (repo_dir / ".agent" / "skills" / "cruxia-onesesh-cloak" / "SKILL.md").is_file()

    # 2. Stdio MCP JSON-RPC 2.0 session (`initialize`, `tools/list`, `crux_pull`, `crux_list`, `crux_verify`)
    cap_cache = tmp_path / "mcp_caps"
    requests = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "crux_pull", "arguments": {"ref": "demo-pull", "require_tsa": False}},
        },
        {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "crux_list", "arguments": {}}},
        {
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {"name": "crux_verify", "arguments": {"capsule": "demo-pull", "require_tsa": False}},
        },
    ]
    in_bytes = ("\n".join(json.dumps(r) for r in requests) + "\n").encode("utf-8")
    out_buf = io.StringIO()
    assert (
        run_mcp_stdio_server(
            capsule_dir=cap_cache,
            registry_base_url=reg_dir.as_uri(),
            trusted_pubkeys=[cap_pub],
            instream=io.BytesIO(in_bytes),
            outstream=out_buf,
        )
        == 0
    )
    replies = [json.loads(ln) for ln in out_buf.getvalue().splitlines() if ln.strip()]
    assert [r["id"] for r in replies] == [1, 2, 3, 4, 5]
    assert replies[0]["result"]["serverInfo"]["name"] == "onesesh-crux-mcp"
    assert len(replies[1]["result"]["tools"]) == 6
    pull_res = json.loads(replies[2]["result"]["content"][0]["text"])
    assert pull_res["ok"] is True and pull_res["verdict"] == "PEER_VERIFIED"
    list_res = json.loads(replies[3]["result"]["content"][0]["text"])
    assert list_res["capsules"] == ["demo-pull.crux"]
    ver_res = json.loads(replies[4]["result"]["content"][0]["text"])
    assert ver_res["ok"] is True and ver_res["verdict"] == "PEER_VERIFIED"
