"""Guest entry point embedded in the supervised ORDER SandboxCreate protobuf."""
import hashlib
import json
import os
from pathlib import Path
import pwd
import subprocess
import sys
import tempfile


def run_worker(selected, binding, encode, source, destination):
    if os.geteuid() == 0:
        os.setgroups([])
        os.setgid(10001)
        os.setuid(10001)
    if (os.getuid(), os.geteuid(), os.getgid(), os.getegid()) != (10001,) * 4:
        raise ValueError("Unexpected ORDER worker identity")
    if pwd.getpwuid(10001).pw_name != "lab" or set(os.getgroups()) - {10001}:
        raise ValueError("Unexpected numerical worker account")
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="order-input-", dir="/var/tmp") as directory:
        root = Path(directory)

        def read_part(name):
            size = selected[name + "_bytes"]
            body = source.read(size)
            if len(body) != size or hashlib.sha256(body).hexdigest() != selected[name + "_sha256"]:
                raise ValueError(f"Changed ORDER {name}")
            return body

        launcher = root / "runtime.py"
        bundle = root / "numerical.zip"
        launcher.write_bytes(read_part("launcher"))
        bundle.write_bytes(read_part("bundle"))
        request = read_part("request")
        if source.read(1):
            raise ValueError("Unexpected data after the registered ORDER request")
        memory = json.loads(request)["limits"]["memory_mib"]
        args = ["/opt/venv/bin/python", "-I", "-B", str(launcher), "run", "--parent", selected["mount_path"],
                "--bundle", str(bundle), "--bundle-sha256", selected["bundle_sha256"], "--request-sha256",
                selected["request_sha256"], "--memory-mib", str(memory)]
        env = dict(HOME=directory, TMPDIR=directory, PATH=os.defpath, LANG="C.UTF-8")
        with tempfile.TemporaryFile(dir=directory) as result:
            subprocess.run(args, cwd=root, input=request, stdout=result, env=env, check=True)
            result.seek(0)
            raw = result.read(8 * 1024**2 + 1)
        report = json.loads(raw)
        if (report.get("schema") != "catechism-order-numerical-result/1"
                or report.get("request_sha256") != selected["request_sha256"]):
            raise ValueError("Numerical worker returned a different request or format")
        destination.writelines(encode(raw, binding))
        destination.flush()
