"""Unit & integration tests for `1sesh distill-repo` (`onesesh_distill_repo.py`)."""
from __future__ import annotations

from pathlib import Path
import subprocess

from research_lab.collexiv_node import audit_capsule_for_collexiv
from research_lab.onesesh_cli import main as onesesh
from research_lab.onesesh_crux_router import CruxRouterV2


def _git(repo: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        capture_output=True,
        text=True,
    )


def test_distill_repo_end_to_end_with_crux_router_v2_and_collexiv(tmp_path: Path) -> None:
    repo = tmp_path / "sample-oss-repo"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "Test Maintainer")
    _git(repo, "config", "user.email", "maintainer@example.org")

    # Commit 1: Initial dependencies + AI rules
    (repo / "pyproject.toml").write_text(
        '[project]\nname = "sample"\nrequires-python = ">=3.10"\ndependencies = ["fastapi==0.104.0", "httpx==0.25.0"]\n',
        encoding="utf-8",
    )
    (repo / "CLAUDE.md").write_text(
        "- **Test Runner**: Always run pytest -q before committing.\n"
        "- **Legacy Sync Client**: Use requests for sync fallback.\n",
        encoding="utf-8",
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "Initial setup")

    # Commit 2: Upgrade fastapi, remove Legacy Sync Client rule (`retract`)
    (repo / "pyproject.toml").write_text(
        '[project]\nname = "sample"\nrequires-python = ">=3.11"\ndependencies = ["fastapi==0.115.6", "httpx==0.27.2"]\n',
        encoding="utf-8",
    )
    (repo / "CLAUDE.md").write_text(
        "- **Test Runner**: Always run pytest -q before committing.\n",
        encoding="utf-8",
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "Upgrade fastapi and remove legacy sync rule")

    # Commit 3: Zombie revival of retracted rule + httpx removal (`retract`)
    (repo / "pyproject.toml").write_text(
        '[project]\nname = "sample"\nrequires-python = ">=3.11"\ndependencies = ["fastapi==0.115.6"]\n',
        encoding="utf-8",
    )
    (repo / "CLAUDE.md").write_text(
        "- **Test Runner**: Always run pytest -q before committing.\n"
        "- **Legacy Sync Client**: Re-added sync client rule accidentally.\n",
        encoding="utf-8",
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "Drop httpx and accidentally revive retracted rule")

    cap_dir = tmp_path / "sample-oss-repo.crux"
    assert (
        onesesh([
            "distill-repo",
            str(repo),
            "--slug", "org/sample-oss-repo",
            "--out", str(cap_dir),
        ])
        == 0
    )
    assert (tmp_path / "sample-oss-repo.crux.tar.gz").is_file()

    import json

    cap_pub = json.loads((cap_dir / "manifest.json").read_text(encoding="utf-8"))["signer_public_key"]
    # Offline socket-blocked Collexiv audit (require_tsa=False + local signer pubkey for synthetic test)
    audit = audit_capsule_for_collexiv(cap_dir, require_tsa=False, trusted_pubkeys=[cap_pub])
    assert audit["ok"] is True, audit
    assert audit["verdict"] == "PEER_VERIFIED"

    # Query `<repo>.crux` directly via CruxRouter v2!
    router = CruxRouterV2(cap_dir)
    r_now = router.route_and_answer("What is the currently active value of `dep:fastapi`?")
    assert r_now["mode"] == "exact_record"
    assert r_now["answer"] == "==0.115.6"

    r_ep1 = router.route_and_answer("At Episode 1, what value held for `dep:fastapi`?")
    assert r_ep1["mode"] == "exact_record"
    assert r_ep1["answer"] == "==0.104.0"

    r_drift = router.route_and_answer("Did the active value of `dep:fastapi` change between Episode 1 and Episode 3?")
    assert r_drift["mode"] == "exact_record"
    assert r_drift["answer"] == "yes"

    r_ret = router.route_and_answer("At Episode 3, what is the current status of `dep:httpx`?")
    assert r_ret["mode"] == "exact_record"
    assert r_ret["answer"] == "retracted"
