"""Recover a missing local export.json from a verified packet and its earlier authenticated reopen.

Run explicitly with ``python -m research_lab.olmo_checkpoint_export_recovery --help``.
The two hash arguments select a campaign package and its successful pair-reopen return from
trusted operator records. No network access, authority mutation or supervisor replay occurs.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import tempfile

from .catechism_checkpoint_qualification import MAX_BYTES, inspect_export, original
from .contracts import require, require_digest


ROLE = "live-003/roles/run.py"
LIMITS = "live-003/scientific-limits.json"
SCOPE = "live-003/activation-scope.json"
_UNPINNED = object()


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _read(path, *, pin=_UNPINNED, limit=32768):
    require(path.resolve(strict=True) == path, "Symlink or indirect evidence path")
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_size <= limit, "Invalid retained file type or size")
        raw = stream.read(limit + 1)
        after = os.fstat(fd)
        require(len(raw) == before.st_size == after.st_size and before.st_ctime_ns == after.st_ctime_ns,
                "Retained file changed during verification")
    if pin is not _UNPINNED:
        require_digest(pin)
        require(_sha(raw) == pin, "Retained file differs from its selected digest")
    return raw


def _private_dir(path):
    require(path.resolve(strict=True) == path, "Symlink or indirect operator directory")
    entry = path.lstat()
    require(stat.S_ISDIR(entry.st_mode) and entry.st_uid == os.geteuid() and stat.S_IMODE(entry.st_mode) == 0o700,
            "Operator records require their original private directory")


def _publish(path, raw):
    # Match the role client's immutable artifact publication. A crash cannot expose a partial receipt.
    if os.path.lexists(path):
        require(_read(path) == raw, "Conflicting existing export receipt")
    else:
        try:
            with tempfile.NamedTemporaryFile(dir=path.parent) as temp:
                temp.write(raw)
                temp.flush()
                os.fsync(temp.fileno())
                os.link(temp.name, path, follow_symlinks=False)
        except FileExistsError:
            require(_read(path) == raw, "Conflicting existing export receipt")
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def recover(package, *, package_sha256, reopen_return_sha256):
    """Recover the local delivery receipt. Missing or inconsistent proof requires authenticated readback."""
    require_digest(package_sha256)
    require_digest(reopen_return_sha256)
    package = Path(package).absolute()
    require(package.name == package_sha256, "Select the original digest-named campaign package")
    manifest = json.loads(_read(package / "manifest.json", pin=package_sha256, limit=1024 * 1024))
    members = manifest["members"]
    scope = json.loads(_read(package / SCOPE, pin=manifest["binding"]["scope"]))
    science = json.loads(_read(package / LIMITS, pin=members[LIMITS]))
    role_pin = members[ROLE]
    _read(package / ROLE, pin=role_pin, limit=1024 * 1024)
    records = package / "live-003/roles/operator-state"
    _private_dir(records)
    selection = json.loads(_read(records / "selection.json"))
    require_digest(selection["enrollment_sha256"])
    window = json.loads(_read(records / "role-window.json", pin=selection["window_sha256"]))
    projection = json.loads(_read(records / "role-projection.json", pin=selection["projection_sha256"]))
    require(window["schema"] == "olmo-replacement-role-window/1" and
            projection["schema"] == "olmo-supervised-role-selection/1" and
            projection["source_enrollment_sha256"] == selection["enrollment_sha256"] and
            projection["replacement_role_window_sha256"] == selection["window_sha256"] and
            projection["campaign_sha256"] == science["scientific_campaign_sha256"] and
            window["activation_sha256"] == scope["activation_sha256"] == science["activation_sha256"] and
            window["boot_id"] == scope["target_boot_id"] and
            all(window[key] == scope[key] for key in ("generation", "release_sha256", "valid_from_unix_seconds", "valid_until_unix_seconds")) and
            all(projection[key] == window[key] for key in ("generation", "machine_id", "release_sha256", "activation_sha256")),
            "Operator selection belongs to a different campaign or window")
    journal = package / "operations/records" / package_sha256
    for stage, action in (("pair-reopen", "reopen-pair"), ("pair-export", "export-pair")):
        _private_dir(journal / stage)
        require(_read(journal / stage / "intent.json") == original({"action":action, "args":[action],
                "member":ROLE, "member_sha256":role_pin}), "Different original checkpoint operation")
    prior = journal / "pair-reopen"
    returned = json.loads(_read(prior / "return.json", pin=reopen_return_sha256))
    require(type(returned["code"]) is int and returned["code"] == 0, "Earlier authenticated reopen did not succeed")
    _read(prior / "stderr.bin", pin=returned["stderr_sha256"], limit=MAX_BYTES)
    summary = json.loads(_read(prior / "stdout.bin", pin=returned["stdout_sha256"]))

    raw = _read(records / "checkpoint-pair-export.json", limit=MAX_BYTES)
    evidence_sha = _sha(raw)
    proof = inspect_export(raw, evidence_sha)
    proof_sha = _sha(original(proof))
    require(proof["activation_id"] == scope["activation_sha256"] and proof["generation"] == scope["generation"] and
            proof["campaign_sha256"] == projection["campaign_sha256"] and type(proof["sequence"]) is int and
            proof["sequence"] > scope["initial_sequence"], "Export belongs to a different authority or source cut")
    unsettled = proof["four_role_accounting"]["unsettled_roles"]
    expected = {"schema":"olmo-reopened-pair-summary/1", "proof_sha256":proof_sha,
                "generation":proof["generation"], "sequence":proof["sequence"], "head":proof["head"],
                "activation_sha256":proof["activation_id"], "campaign_sha256":proof["campaign_sha256"],
                "unsettled_roles":unsettled,
                "restorations":{r:s["reference_id"] for r,s in proof["restorations"].items()},
                "source_receipts":{r:s["readback_command_id"] for r,s in proof["sources"].items()}}
    require(original(expected) == original(summary), "Export proof differs from the authenticated reopen")
    _read(records / ("reopen-pair-" + _sha(original(expected)) + ".json"), pin=_sha(original(expected)))
    receipt = {"evidence_sha256":evidence_sha, "size_bytes":len(raw), "proof_sha256":proof_sha,
               "generation":proof["generation"], "sequence":proof["sequence"], "head":proof["head"],
               "campaign_sha256":proof["campaign_sha256"], "unsettled_roles":unsettled}
    receipt_bytes = original(receipt)
    for named in records.glob("export-pair-*.json"):
        require(named.name == "export-pair-" + _sha(receipt_bytes) + ".json" and _read(named) == receipt_bytes,
                "Conflicting retained export observation")
    outer = journal / "pair-export"
    if os.path.lexists(outer / "return.json"):
        recorded = json.loads(_read(outer / "return.json"))
        require(type(recorded["code"]) is int, "Invalid recorded export exit")
        if recorded["code"] == 0:
            require(original(json.loads(_read(outer / "stdout.bin", pin=recorded["stdout_sha256"]))) == receipt_bytes,
                    "Conflicting confirmed export return")
            _read(outer / "stderr.bin", pin=recorded["stderr_sha256"], limit=MAX_BYTES)
    _publish(records / "export.json", receipt_bytes)
    return receipt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--package", required=True, type=Path, help="Original local selected package directory")
    parser.add_argument("--package-sha256", required=True, help="Retained campaign manifest hash")
    parser.add_argument("--reopen-return-sha256", required=True, help="Trusted original pair-reopen/return.json hash")
    args = parser.parse_args()
    try:
        receipt = recover(args.package, package_sha256=args.package_sha256, reopen_return_sha256=args.reopen_return_sha256)
    except (OSError, ValueError, KeyError, TypeError, RecursionError) as exc:
        parser.exit(1, f"Local receipt recovery declined ({exc}). Preserve the originals and obtain authenticated read-only readback.\n")
    print(json.dumps(receipt, sort_keys=True))


if __name__ == "__main__":
    main()
