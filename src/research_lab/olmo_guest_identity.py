"""Fixed pre-workload identity witness. This source is the isolated -c program."""
import json
import os
import sys

with open("/proc/self/status", encoding="ascii") as proc:
    status = dict(line.rstrip().split(":", 1) for line in proc if ":" in line)
witness = {"schema":"olmo-guest-identity/1", "uids":list(os.getresuid()), "gids":list(os.getresgid()),
           "groups":os.getgroups(), "cap_eff":int(status["CapEff"].strip(), 16),
           "no_new_privs":int(status["NoNewPrivs"].strip())}
if (witness["uids"] != [10001]*3 or witness["gids"] != [10001]*3 or witness["groups"]
        or witness["cap_eff"] != 0 or witness["no_new_privs"] != 1):
    raise SystemExit(73)
print(json.dumps(witness, sort_keys=True, separators=(",",":")), file=sys.stderr, flush=True)
os.execv("/opt/venv/bin/python", ["/opt/venv/bin/python", "-I", "-B", *sys.argv[1:]])
