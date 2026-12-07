"""One approved operation to stage a new private ECR holder for the fixed OLMo target.

Root starts the installed entry with an independently selected canonical plan
digest. The original tested issuer owns the STS and ECR request/response
journals, create-once fence and private holder, using new fixed destinations.
"""
import hashlib
import os
from pathlib import Path
import re
import stat
import sys
import types

ROOT = Path("/opt/research-lab-olmo-oci-v2")
PRIVATE = Path("/srv/research-lab-private/olmo-oci-publication-v2")
AUTHORITY = Path("/etc/research-lab/admin-olmo-oci-issuance-v2.json")
SOURCE = "23c6aaea88f2b82ac1d87af7c2575172ae2ec812838fd02e072759edde5e6143"
WORKER = "82412723694d96fc159b0a7baa43b4bb5d674625c7c8daff925d2f82d0b2c3e8"


def trusted(path, expected, maximum):
    for parent in path.parents:
        p = parent.lstat()
        if not stat.S_ISDIR(p.st_mode) or p.st_uid != 0 or p.st_mode & 0o022:
            raise ValueError("unprotected issuer installation")
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        if not (stat.S_ISREG(st.st_mode) and st.st_uid == st.st_gid == 0 and st.st_nlink == 1
                and stat.S_IMODE(st.st_mode) in (0o400, 0o444) and 0 < st.st_size <= maximum):
            raise ValueError("issuer input metadata")
        raw = f.read(st.st_size + 1)
        stamp = lambda s: (s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_gid, s.st_nlink, s.st_size, s.st_ctime_ns,s.st_mtime_ns)
        if len(raw) != st.st_size or stamp(st) != stamp(os.fstat(f.fileno())) or stamp(st) != stamp(path.lstat()):
            raise ValueError("changed issuer input")
        if hashlib.sha256(raw).hexdigest() != expected:
            raise ValueError("issuer input digest")
        return raw


def pinned_issuer(raw):
    if hashlib.sha256(raw).hexdigest() != SOURCE:
        raise ValueError("issuer source digest")
    m = types.ModuleType("fixed_olmo_ecr_credential_issuer")
    exec(compile(raw, "<fixed_ecr_credential_issuer>", "exec", dont_inherit=True), vars(m))
    # Isolated module instance. Original AWS operations, root checks, return
    # schema and entered-call/no-replay filesystem fences are unchanged.
    m.PRIVATE = str(PRIVATE)
    m.DESTINATION = str(PRIVATE / "issuer-holder")
    m.REGISTRY = str(PRIVATE / "issuer-holder/registry.json")
    m.JOURNAL = str(PRIVATE / "issuer")
    return m


def main():
    os.environ.clear()
    os.environ.update(PATH="/usr/bin:/bin", LANG="C", LC_ALL="C")
    import time
    receipt_only=sys.argv[1:2]==["--receipt"]
    args=sys.argv[2:] if receipt_only else sys.argv[1:]
    if not (sys.platform == "linux" and Path(__file__) == ROOT / "issue_credential.py"
            and sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode
            and not sys.flags.optimize and os.getresuid() == os.getresgid() == (0, 0, 0)
            and len(args) == 1 and re.fullmatch("[0-9a-f]{64}", args[0])):
        raise ValueError("qualified issuance entry")
    m = pinned_issuer(trusted(ROOT/"research_lab_admin_ecr_credentials_v2.py", SOURCE, 64*1024))
    raw = trusted(AUTHORITY,args[0],32*1024)
    a = m.decode(raw,32*1024)
    m.fields(a, "profile archive_sha256 joint_budget_cap_nano_usd valid_from_unix_seconds valid_until_unix_seconds plan observer_entry_sha256")
    now=int(time.time())
    m.need(m.record(a) == raw and a["profile"]=="fixed_olmo_oci_single_credential_issuance_v2"
           and a["archive_sha256"] == WORKER and type(a["joint_budget_cap_nano_usd"]) is int
           and a["joint_budget_cap_nano_usd"] == 5_000_000_000
           and type(a["valid_from_unix_seconds"]) is int and type(a["valid_until_unix_seconds"]) is int
           and a["valid_from_unix_seconds"] <= now < a["valid_until_unix_seconds"] <= a["valid_from_unix_seconds"] + 86400)
    # Independently chosen mandate pins this exact observer entry. Its SDK
    # check uses the pre-existing qualified installation and original SDK map.
    observer = types.ModuleType("fixed_olmo_sdk_qualification")
    source=trusted(ROOT/"observe_eligibility.py", a["observer_entry_sha256"], 256*1024)
    exec(compile(source,"<fixed_olmo_eligibility>","exec",dont_inherit=True), vars(observer))
    if receipt_only:
        intent=observer.original(PRIVATE/"issuer/intent.json",32768)
        outcome=observer.original(PRIVATE/"issuer/OUTCOME.json",32768)
        principal=observer.original(PRIVATE/"issuer/principal.json",32768)
        enrollment=observer.original(PRIVATE/"issuer/credential-enrollment.json",32768)
        o=observer.decode(outcome); i=observer.decode(intent)
        m.need(o["state"]=="credential_prepared" and o["plan_sha256"]==i["plan_sha256"]==m.sha(m.record(a["plan"]))
               and o["principal_sha256"]==m.sha(principal) and o["credential_enrollment_sha256"]==m.sha(enrollment))
        installed=observer.original(ROOT/"issue_credential.py",65536,public=True)
        selection=dict(profile="supervised_olmo_oci_observer_selection_v2",issuer_intent_sha256=m.sha(intent),
                       issuer_outcome_sha256=m.sha(outcome),issuer_entry_sha256=m.sha(installed),issuer_authority_sha256=m.sha(raw))
        output=dict(profile="olmo_oci_nonsecret_issuance_projection_v2",observer_selection=selection,
                    observer_selection_sha256=m.sha(m.record(selection)),token_principal_sha256=m.sha(principal),
                    token_enrollment_sha256=m.sha(enrollment),token_expiry_unix_seconds=o["expires_unix_seconds"])
        sys.stdout.buffer.write(m.record(output))
        return
    observer.qualified_sdk(a["plan"]["sdk_inventory_sha256"])
    helpers={role:trusted(ROOT/(role+".py"),digest,limit) for role,(limit,digest) in m.SOURCES.items()}
    plan=m.record(a["plan"])
    result=m.issue(plan,m.sha(plan),helpers)
    m.need(result["state"]=="credential_prepared")
    # The authenticated native observer independently reopens original issuer
    # files. No credential, SDK response or token hash is printed by this CLI.


if __name__=="__main__":
    try:
        main()
    except BaseException:
        sys.exit("Bounded OCI credential issuance unavailable; inspect original private journal")
