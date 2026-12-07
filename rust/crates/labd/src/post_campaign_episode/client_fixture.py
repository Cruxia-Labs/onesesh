"""Invoke the ordinary Catechism CLI on an explicitly generated loopback test fixture."""
import hashlib
import http.client
import json
import os
from pathlib import Path
import subprocess
import sys


lab = Path(__file__).resolve().parents[5]
sys.path[:0] = [str(lab / "src"), str(lab / "deploy/olmo_gpu_recovery")]
from research_lab.catechism_checkpoint_qualification import original, inspect_export
from research_lab.catechism_origin import _id
from research_lab.rust_client_v1 import RustLabClient


def run():
    phase, temporary, *addresses = sys.argv[1:]
    root = Path(temporary)
    generation = "generated-closed-campaign"
    thread = "3ec6ca06-e088-4364-9f1d-fef64407d902"
    host = "generated-desktop"
    session = _id("session", generation, host, thread)
    item = "generated-pair"
    investigation = _id("investigation", session, item)
    question = "Which two generated checkpoints reopened?"
    export = root / "export.json"
    if phase == "prepare":
        from test_checkpoint_pair import CheckpointPair
        pair = CheckpointPair()
        pair.setUp()
        try:
            raw = original(pair.check(export=True))
        finally:
            pair.doCleanups()
        pin = hashlib.sha256(raw).hexdigest()
        inspect_export(raw, pin)
        export.write_bytes(raw)
        print(json.dumps(dict(session_id=session, investigation_id=investigation, export_sha256=pin,
                              export_bytes=len(raw), question_sha256=hashlib.sha256(question.encode()).hexdigest())))
        return
    url, = addresses
    assert url.startswith("http://127.0.0.1:")
    env = dict(os.environ, CODEX_THREAD_ID=thread, PYTHONDONTWRITEBYTECODE="1", PYTHONPATH=str(lab / "src"))
    def cli(*args, body=b""):
        command = [sys.executable, "-B", "-m", "research_lab.catechism_codex", "--url", url,
                   "--token-file", str(root / "generated-token"), "--generation", generation, "--host-id", host, *args]
        result = subprocess.run(command, input=body, cwd=root, env=env, capture_output=True, timeout=20)
        if result.returncode:
            raise AssertionError(f"{args[0]} failed in the generated fixture: {result.stderr.decode(errors='replace')}")
        return result.stdout
    if phase == "admit":
        cli("attach-chat")
        handle = json.loads(cli("investigate", "--item", item, body=question.encode()))["handle"]
        raw = export.read_bytes()
        # Exercise the HTTP boundary after the question committed and an upload is eligible.
        token = (root / "generated-token").read_text()
        authority = RustLabClient(url, token=token)
        tip = authority.info()
        pin = hashlib.sha256(raw).hexdigest()
        other = raw[:-1] + bytes([raw[-1] ^ 1])
        for body, selected in ((raw, hashlib.sha256(other).hexdigest()), (other, pin), (raw[:-1], pin)):
            conn = http.client.HTTPConnection(url.removeprefix("http://"), timeout=5)
            try:
                conn.request("POST", "/v2/artifacts/bytes", body=body, headers={"Authorization":"Bearer " + token,
                             "Content-Type":"application/octet-stream","X-Artifact-Sha256":selected})
                response = conn.getresponse()
                assert response.status in (400, 404, 409), response.status
                response.read()
            finally:
                conn.close()
        assert authority.info() == tip
        summary = json.loads(cli("admit-olmo-qualification", "--file", str(export), "--sha256",
                                 pin, body=original(handle)))
        assert summary["grant"]["sha256"] == hashlib.sha256(raw).hexdigest()
        (root / "expected.json").write_bytes(original(summary["checkpoint_restorations"]))
        export.unlink()
    else:
        assert phase == "resume" and not export.exists()
        rows = json.loads(cli("list-investigations"))["items"]
        assert [row["investigation_id"] for row in rows] == [investigation]
        summary = json.loads(cli("read-olmo-qualification", "--investigation-id", investigation))
        assert original(summary["checkpoint_restorations"]) == (root / "expected.json").read_bytes()
        assert {role: row["completed_updates"] for role, row in summary["checkpoint_restorations"].items()} == {
            "read_update2": 2, "read_update3": 3}
        grant = summary["grant"]
        raw = cli("read-evidence", "--investigation-id", investigation, "--grant-id", grant["grant_id"],
                  "--grant-version", "1", "--sha256", grant["sha256"])
        assert len(raw) == summary["size_bytes"] and hashlib.sha256(raw).hexdigest() == grant["sha256"]
        inspect_export(raw, grant["sha256"])


if __name__ == "__main__":
    run()
