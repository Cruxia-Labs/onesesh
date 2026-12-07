"""Measure the installed OLMo worker in a CPU-only sandbox."""
import hashlib
import json
import os
from pathlib import Path
import re
import sys

from research_lab.language_publication_release import installed_release


def main():
    if len(sys.argv) != 2 or not re.fullmatch("[0-9a-f]{64}", sys.argv[1]):
        raise ValueError("challenge")
    if os.getresuid() != (10001,) * 3 or os.getresgid() != (10001,) * 3 or os.getgroups():
        raise ValueError("identity")
    status = dict(line.split(":", 1) for line in Path("/proc/self/status").read_text().splitlines() if ":" in line)
    if int(status["NoNewPrivs"]) != 1 or int(status["CapEff"], 16) != 0:
        raise ValueError("privileges")
    release = installed_release()
    encoded = json.dumps(release, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    source = release["sources"]["language_worker_entry.py"]
    plan = hashlib.sha256(Path("/inputs/olmo/plan.json").read_bytes()).hexdigest()
    print(json.dumps(dict(schema="olmo-image-cpu-witness/1", challenge=sys.argv[1],
                          release_sha256=hashlib.sha256(encoded).hexdigest(), source_count=len(release["sources"]),
                          worker_entry_sha256=source, plan_sha256=plan, uid=os.getuid(), gid=os.getgid()),
                     sort_keys=True, separators=(",", ":")))


if __name__ == "__main__":
    main()
