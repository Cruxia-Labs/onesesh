"""Create the local scratch root expected by the frozen reader, then drop privileges."""
import json
import os
import stat
import sys


def main(argv):
    drop = ["/usr/bin/setpriv", "--reuid=10001", "--regid=10001", "--clear-groups", "--no-new-privs"]
    role, execution, attempt = argv[12:15]
    if os.geteuid() != 0 or role not in ("read_update2", "read_update3") or argv[:5] != drop:
        raise ValueError("unexpected reader launch")
    for path in ("/assets/olmo", "/published/olmo"):
        if not stat.S_ISDIR(os.lstat(path).st_mode) or not os.statvfs(path).f_flag & os.ST_RDONLY:
            raise ValueError("reader input is not read-only")

    # The pinned image has no /scratch. Exclusive creation also refuses a mounted
    # writer volume, an existing workspace and a second launch in the same sandbox.
    os.mkdir("/scratch", 0o755)
    os.chmod("/scratch", 0o755)
    os.mkdir("/scratch/olmo", 0o700)
    os.chown("/scratch/olmo", 10001, 10001)
    info = os.lstat("/scratch/olmo")
    if (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode), info.st_dev) != (10001, 10001, 0o700, os.stat("/").st_dev):
        raise ValueError("invalid local workspace")
    witness = {"schema": "olmo-reader-workspace/1", "role": role, "execution_id": execution, "attempt_id": attempt}
    print(json.dumps(witness, sort_keys=True, separators=(",", ":")), file=sys.stderr, flush=True)
    os.execv(drop[0], argv)


if __name__ == "__main__":
    main(sys.argv[1:])
