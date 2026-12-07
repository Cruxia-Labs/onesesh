"""Single-use installed Root observer for one native OCI publication eligibility request.

Start under /usr/bin/python3.12 -I -S -B after the separate owner prepares
the reviewed selection, actual issuer originals, intake directory and protected
Unix socket directory. AWS observations arrive from the existing authenticated
console or CloudShell operator through the create-once Root delivery command.
The wire accepts a native challenge and the two public owner bindings only.
The returned digests describe verified originals. No credential or IAM change
is issued here. Sensitive SDK originals remain in Root-private custody.
"""
from contextlib import contextmanager
import array
import base64
import fcntl
import hashlib
import resource
import select
import subprocess
import json
import os
from pathlib import Path
import re
import socket
import stat
import struct
import sys
import time
import types

ROOT = Path("/opt/research-lab-olmo-oci-v2")
PRIVATE = Path("/srv/research-lab-private/olmo-oci-publication-v2")
MANDATE = Path("/etc/research-lab/admin-olmo-oci-publication-v2.json")
SOCKET = Path("/run/research-lab-olmo-oci-eligibility-v2/observe.sock")
SOURCES = {
    "registry_iam_catalog": "a282de4c30674bf0e89af11e15073b2aa7af521c87f1bf413e57fa93e57b4bb6",
    "registry_credential_originals": "b451e0c73c3f3fd5c6add996d1ee8dd4db2fd54b0611cb4b44d0b0c7b49ae937",
}
DOMAIN = "005535963664.dkr.ecr.us-east-2.amazonaws.com"
HASH = re.compile("[0-9a-f]{64}")


def need(ok):
    if not ok:
        raise ValueError("OCI eligibility observer refused")


def encode(x):
    return json.dumps(x, sort_keys=True, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode()


def sha(x):
    return hashlib.sha256(x).hexdigest()


def decode(raw):
    def unique(rows):
        need(len(rows) == len(dict(rows)))
        return dict(rows)
    result = json.loads(raw, object_pairs_hook=unique)
    need(encode(result) == raw)
    return result


def dirs(path):
    need(path.is_absolute())
    for part in (path, *path.parents):
        s = part.lstat()
        need(stat.S_ISDIR(s.st_mode) and s.st_uid == 0 and not s.st_mode & 0o022)


def identity(s):
    return (s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_gid,
            s.st_nlink, s.st_size, s.st_ctime_ns, s.st_mtime_ns)


def original(path, maximum, *, public=False):
    dirs(path.parent)
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        s = os.fstat(f.fileno())
        need(stat.S_ISREG(s.st_mode) and s.st_uid == 0 and s.st_gid == 0 and s.st_nlink == 1
             and stat.S_IMODE(s.st_mode) in ((0o444, 0o400) if public else (0o400, 0o600))
             and 0 < s.st_size <= maximum)
        data = f.read(s.st_size + 1)
        need(len(data) == s.st_size and identity(s) == identity(os.fstat(f.fileno())) == identity(path.lstat()))
    return data


def retain(path, raw):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW, 0o400)
    with os.fdopen(fd, "wb") as out:
        out.write(raw)
        out.flush()
        os.fsync(out.fileno())
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def qualified_sdk(sdk_sha):
    """Use the finite installed /opt SDK and its existing immutable 2,117-file map."""
    code = original(ROOT / "qualify_admin_ecr_sdk_v2.py", 65536, public=True)
    need(sha(code) == "6988cc82ef1e9314f19d28ffca4ab399051feb34144d941529d3655f5b5c9aa5")
    m = types.ModuleType("olmo_sdk_inventory")
    exec(compile(code,"<fixed_public_sdk_inventory>","exec",dont_inherit=True),vars(m))
    need(sdk_sha == m.MAP_SHA)
    held = m.Owned()
    try:
        end = time.monotonic()+m.SECONDS
        sdk, manifest, anchors = m.anchors(held)
        files, children = m.catalogue(m.read_exact(manifest,m.MAP_SIZE,end))
        m.snapshot(held,sdk,files,children,end)
        m.check_anchors(anchors,end)
    finally:
        held.cleanup()
    sys.path.append(m.SDK)


def modules():
    pkg = types.ModuleType("research_lab")
    pkg.__path__ = []
    need("research_lab" not in sys.modules)
    sys.modules["research_lab"] = pkg
    for name, wanted in SOURCES.items():
        path = ROOT / (name + ".py")
        raw = original(path, 256 * 1024, public=True)
        need(sha(raw) == wanted)
        mod = types.ModuleType("research_lab." + name)
        mod.__file__, mod.__package__ = str(path), "research_lab"
        sys.modules[mod.__name__] = mod
        setattr(pkg, name, mod)
        exec(compile(raw, str(path), "exec", dont_inherit=True), vars(mod))
    return pkg


def exact(stream, size):
    buf = bytearray()
    while len(buf) < size:
        part = stream.recv(size - len(buf))
        need(part)
        buf.extend(part)
    return bytes(buf)


def request(stream):
    size, = struct.unpack(">I", exact(stream, 4))
    need(0 < size <= 4096)
    raw = exact(stream, size)
    r = decode(raw)
    need(set(r) == {"profile", "session_sha256", "mandate_sha256", "challenge_sha256"}
         and r["profile"] == "root_olmo_oci_eligibility_request_v2"
         and all(isinstance(r[k], str) and HASH.fullmatch(r[k]) for k in r if k != "profile"))
    return r, raw


def issuer(pkg, selection, until):
    # Private originals from the independently enrolled existing credential issuer.
    # Fixed names and source hash; the worker's separate inherited password fd
    # must also match the measured password digest checked by its prepare frame.
    root = PRIVATE / "issuer"
    read = lambda name, limit: original(root / name, limit)
    parts = {k: read(k + ".json", 32*1024) for k in ("principal", "credential-enrollment")}
    holder = PRIVATE / "issuer-holder/registry.json"
    parts["holder"] = original(holder, 32768)
    st = holder.lstat()
    calls = []
    for i, method in enumerate(("GetCallerIdentity", "GetAuthorizationToken"), 1):
        row = {"method": method}
        for kind, limit in (("request", 1024), ("response", 5*1024**2), ("receipt", 16*1024)):
            row[kind+"_bytes"] = read(f"{i}-{kind}.json", limit)
        calls.append(row)
    # Bind the separate qualified issuer's original intent, outcome and holder.
    outcome_raw = read("OUTCOME.json", 32768)
    intent_raw = read("intent.json", 32768)
    outcome, intent = decode(outcome_raw), decode(intent_raw)
    need(sha(outcome_raw) == selection["issuer_outcome_sha256"] and sha(intent_raw) == selection["issuer_intent_sha256"]
         and outcome["profile"] == "administrative_ecr_credential_prepared_v2"
         and outcome["state"] == "credential_prepared" and outcome["plan_sha256"] == intent["plan_sha256"]
         and outcome["administrative_intent_sha256"] == intent["administrative_intent_sha256"]
         and intent["profile"] == "administrative_ecr_credential_intent_v2" and intent["consumed"] is True)
    pin = outcome["registry_credential"]
    need(pin == {"path":str(holder),"sha256":sha(parts["holder"]),"device":st.st_dev,"inode":st.st_ino,
        "uid":st.st_uid,"gid":st.st_gid,"mode":stat.S_IMODE(st.st_mode),"links":st.st_nlink,
        "size_bytes":st.st_size,"mtime_ns":st.st_mtime_ns,"ctime_ns":st.st_ctime_ns})
    source = original(ROOT/"issue_credential.py",65536,public=True)
    need(sha(source) == selection["issuer_entry_sha256"])
    issuance = original(Path("/etc/research-lab/admin-olmo-oci-issuance-v2.json"),32768,public=True)
    need(sha(issuance) == selection["issuer_authority_sha256"])
    authority = decode(issuance)
    need(sha(encode(authority["plan"])) == intent["plan_sha256"]
         and authority["observer_entry_sha256"] == sha(original(ROOT/"observe_eligibility.py",256*1024,public=True)))
    out = pkg.registry_credential_originals.compare_credential_originals(
        parts["principal"], parts["credential-enrollment"], parts["holder"], calls,
        required_valid_until_unix_seconds=until)
    need(outcome["principal_sha256"] == out["principal_ref"]["sha256"]
         and outcome["credential_enrollment_sha256"] == out["enrollment_ref"]["sha256"]
         and outcome["expires_unix_seconds"] == out["expires_unix_seconds"])
    return out, decode(parts["holder"])["password"].encode("ascii")


CLOUD_PROFILE = "supervised_cloudshell_olmo_oci_aws_reads_v2"
SCOPE = ["005535963664","us-east-2","research-lab-deployer","ResearchLabAlphaEcr","research-lab-alpha-worker"]
ACTIVE = SOCKET.parent / "challenge.json"


def finite_window(document, codec):
    # The approved compact IAM template spells the same five statement identifiers
    # differently. Compare every operative field with the existing fixed catalog.
    rows = document["Statement"]
    short = ["Pull","Auth","PublishUntil","DenyOtherOps","DenyOtherRepos"]
    if [row.get("Sid") for row in rows] == short:
        full = ["ApprovedRepositoryAccess","OhioRegistryAuthentication","BoundedApprovedRepositoryPublication",
                "NoOtherRepositoryOperations","NoRepositoryAccessOutsideApprovedRepository"]
        document = dict(document, Statement=[dict(row, Sid=name) for row,name in zip(rows,full)])
    return codec._finite_policy(document)


def compare_console(bundle,c,principal,codec):
    need(type(bundle) is dict and set(bundle)=={"profile","challenge","observed_from_unix_seconds","observed_until_unix_seconds","records"}
         and bundle["profile"]==CLOUD_PROFILE and bundle["challenge"]==c)
    start, end = (bundle["observed_from_unix_seconds"],bundle["observed_until_unix_seconds"])
    need(type(start) is int and type(end) is int and c["issued_unix_seconds"]<=start<=end<=start+120
         and end<c["expires_unix_seconds"])
    expected=[("sts","GetCallerIdentity",{}),("iam","GetUser",{"UserName":SCOPE[2]}),
              ("iam","GetUserPolicy",{"UserName":SCOPE[2],"PolicyName":SCOPE[3]}),
              ("ecr","DescribeRepositories",{"registryId":SCOPE[0],"repositoryNames":[SCOPE[4]]})]
    need(type(bundle["records"]) is list and len(bundle["records"])==4)
    bodies=[]
    for row,(service,op,req) in zip(bundle["records"],expected):
        need(set(row)=={"service","operation","request","response"} and row["service"]==service and row["operation"]==op and row["request"]==req)
        body=row["response"]; meta=body["ResponseMetadata"]
        need(type(meta["HTTPStatusCode"]) is int and meta["HTTPStatusCode"]==200
             and type(meta["RetryAttempts"]) is int and meta["RetryAttempts"]==0
             and type(meta["RequestId"]) is str and 1<=len(meta["RequestId"])<=256 and "Error" not in body)
        bodies.append(body)
    ident,user,policy,repos=bodies
    need(ident["Account"]==SCOPE[0] and type(ident["Arn"]) is str
         and re.fullmatch(r"arn:aws:(?:sts|iam)::005535963664:(?:root|(?:assumed-role|federated-user|user)/[a-zA-Z0-9_+=,.@/:-]{1,384})",ident["Arn"])
         and type(ident["UserId"]) is str and 0<len(ident["UserId"])<=256)
    u=user["User"]
    need(u["UserName"]==SCOPE[2] and u["Arn"]==principal["principal_arn"] and u["UserId"]==principal["principal_user_id"]
         and "PermissionsBoundary" not in u and policy["UserName"]==SCOPE[2] and policy["PolicyName"]==SCOPE[3])
    logical=policy["PolicyDocument"]
    need(sha(encode(logical))==c["permission_sha256"])
    until=finite_window(logical,codec)
    need(type(repos["repositories"]) is list and len(repos["repositories"])==1 and not repos.get("nextToken"))
    repo=repos["repositories"][0]
    need(repo["registryId"]==SCOPE[0] and repo["repositoryName"]==SCOPE[4]
         and repo["repositoryArn"]==codec.REPOSITORY_ARN and repo["repositoryUri"]==DOMAIN+"/"+SCOPE[4]
         and repo["imageTagMutability"] in ("IMMUTABLE","MUTABLE","IMMUTABLE_WITH_EXCLUSION","MUTABLE_WITH_EXCLUSION"))
    return until


def submit():
    raw=sys.stdin.buffer.read(128*1024+1)
    need(0<len(raw)<=128*1024)
    b=decode(raw)
    c=decode(original(ACTIVE,4096))
    now=int(time.time())
    need(b["profile"]==CLOUD_PROFILE and b["challenge"]==c and HASH.fullmatch(c["challenge_sha256"])
         and c["issued_unix_seconds"]<=now<c["expires_unix_seconds"])
    journal=PRIVATE/"eligibility"/c["challenge_sha256"]
    dirs(journal)
    need(original(journal/"challenge.json",4096)==encode(c))
    # One authenticated supervisor may install a complete original. Publish
    # after fsync so a waiting observer never opens partially received JSON.
    (journal/"console-delivery.lock").mkdir(mode=0o700)
    need(not (journal/"console-delivery.json").exists())
    pending=journal/"console-delivery.pending"
    retain(pending,raw)
    pending.rename(journal/"console-delivery.json")
    fd=os.open(journal,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try: os.fsync(fd)
    finally: os.close(fd)


def observe(r,journal):
    mandate_raw=original(MANDATE,65536,public=True)
    need(sha(mandate_raw)==r["mandate_sha256"])
    m=decode(mandate_raw); d=m["declaration"]
    plan_raw=original(PRIVATE/"observer-selection.json",65536)
    plan=decode(plan_raw)
    fields={"profile","issuer_outcome_sha256","issuer_intent_sha256","issuer_authority_sha256","issuer_entry_sha256"}
    need(set(plan)==fields and plan["profile"]=="supervised_olmo_oci_observer_selection_v2"
         and sha(plan_raw)==m["observer_selection_sha256"] and all(HASH.fullmatch(plan[k]) for k in fields-{"profile"}))
    now=int(time.time())
    need(m["valid_from_unix_seconds"]<=now<m["valid_until_unix_seconds"])
    pkg=modules()
    enrolled,password=issuer(pkg,plan,now)
    need(enrolled["principal_ref"]["sha256"]==d["token_principal_sha256"] and enrolled["enrollment_ref"]["sha256"]==d["token_enrollment_sha256"]
         and enrolled["expires_unix_seconds"]==d["token_expiry_unix_seconds"])
    start=int(time.time())
    c={**r,"profile":"olmo_oci_console_challenge_v2","scope":SCOPE,
       "issued_unix_seconds":start,"expires_unix_seconds":min(start+900,m["valid_until_unix_seconds"],enrolled["expires_unix_seconds"]),
       "permission_sha256":d["permission_sha256"],"cloudshell_source_sha256":sha(original(ROOT/"registry_oci_cloudshell.py",65536,public=True))}
    raw_challenge=encode(c)
    retain(journal/"challenge.json",raw_challenge)
    retain(ACTIVE,raw_challenge)
    try:
        end=time.monotonic()+max(0,c["expires_unix_seconds"]-start)
        while not (journal/"console-delivery.json").exists():
            need(time.monotonic()<end and int(time.time())<c["expires_unix_seconds"])
            time.sleep(0.25)
        raw=original(journal/"console-delivery.json",128*1024)
    finally:
        if original(ACTIVE,4096)==raw_challenge: ACTIVE.unlink()
    bundle=decode(raw)
    expires=compare_console(bundle,c,enrolled["principal"],pkg.registry_iam_catalog)
    finished=int(time.time())
    need(bundle["observed_until_unix_seconds"]<=finished<c["expires_unix_seconds"]
         and finished-bundle["observed_until_unix_seconds"]<=300 and finished<expires<=m["valid_from_unix_seconds"]+86400)
    anchors=encode({"profile":"owner_supervised_cloudshell_oci_originals_v2","challenge_sha256":sha(raw_challenge),
        "cloudshell_receipt_sha256":sha(raw),"issuer_receipts":enrolled["originals"],
        "issuer_outcome_sha256":plan["issuer_outcome_sha256"],"issuer_intent_sha256":plan["issuer_intent_sha256"]})
    retain(journal/"originals.json",anchors)
    def wrapped(data):
        return {"base64":base64.b64encode(data).decode("ascii"),"sha256":sha(data),"size_bytes":len(data)}
    return {**r,"profile":"owner_supervised_cloudshell_oci_observation_v2","console_original":wrapped(raw),"originals_index":wrapped(anchors),"selection_sha256":sha(plan_raw),
            "permission_sha256":d["permission_sha256"],"principal_sha256":enrolled["principal_ref"]["sha256"],
            "enrollment_sha256":enrolled["enrollment_ref"]["sha256"],"credential_sha256":enrolled["credential_sha256"],
            "originals_sha256":sha(anchors),"token_expires_unix_seconds":enrolled["expires_unix_seconds"],
            "iam_expires_unix_seconds":expires,"observed_from_unix_seconds":bundle["observed_from_unix_seconds"],
            "observed_until_unix_seconds":bundle["observed_until_unix_seconds"]},password


def send_fd(stream, mark, fd):
    need(stream.sendmsg([mark],[(socket.SOL_SOCKET,socket.SCM_RIGHTS,array.array("i",[fd]))]) == 1)


def sealed_password(password):
    fd = os.memfd_create("olmo_ecr", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
    try:
        os.fchmod(fd,0o400)
        need(os.write(fd,password) == len(password))
        fcntl.fcntl(fd,fcntl.F_ADD_SEALS,fcntl.F_SEAL_WRITE | fcntl.F_SEAL_SEAL | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK)
        return os.open(f"/proc/self/fd/{fd}",os.O_RDONLY|os.O_CLOEXEC)
    finally:
        os.close(fd)


@contextmanager
def listener():
    # Only remove the socket inode created by this invocation, including a
    # failed observation. A separately retried publication still requires its
    # own original financial/start decision.
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as server:
        server.bind(str(SOCKET))
        st=SOCKET.lstat()
        try:
            os.chown(SOCKET,0,11001)
            os.chmod(SOCKET,0o660)
            server.listen(1)
            yield server
        finally:
            named=SOCKET.lstat()
            need(stat.S_ISSOCK(named.st_mode) and (st.st_dev,st.st_ino)==(named.st_dev,named.st_ino))
            SOCKET.unlink()


OWNER_UNIT = "research-lab-olmo-publication-v2.service"
OWNER_RUNTIME = Path("/etc/research-lab/olmo-publication-runtime-v2.json")
OWNER_CONFIG = Path("/etc/research-lab/admin-registry-runtime-v1.json")


def reported_main(pid, properties):
    return properties == {"Id":OWNER_UNIT, "ActiveState":"active", "SubState":"running",
        "MainPID":str(pid), "ControlPID":"0", "FragmentPath":"/etc/systemd/system/"+OWNER_UNIT,
        "DropInPaths":""}


def live_owner(pid, uid, gid, runtime, selected, properties, cmdline, cgroup, executable, same_elf, same_mount):
    unit=runtime["unit"]
    wanted=selected["executable"]
    need(pid>1 and uid==gid==11001 and reported_main(pid,properties)
         and runtime["profile"]=="canonical_administrative_registry_control_runtime_v1"
         and unit["name"]==OWNER_UNIT and not unit["drop_ins"]
         and unit["user"]==unit["group"]=="research-lab-rust"
         and selected["profile"]=="immutable_administrative_control_release_v1"
         and HASH.fullmatch(wanted["sha256"]) and wanted["path"]=="/opt/research-lab-rust/sha256-"+wanted["sha256"]+"/labd"
         and unit["argv"][:2]==[wanted["path"],"serve-administrative-registry-v1"]
         and cmdline==b"\0".join(a.encode() for a in unit["argv"])+b"\0"
         and cgroup=="0::/system.slice/"+OWNER_UNIT+"\n" and executable==wanted["path"] and same_elf and same_mount)


def check_selected_elf(selected):
    want=selected["executable"]
    need(HASH.fullmatch(want["sha256"]) and want["path"]=="/opt/research-lab-rust/sha256-"+want["sha256"]+"/labd"
         and type(want["size_bytes"]) is int and 0<want["size_bytes"]<=128*1024**2)
    path=Path(want["path"]);dirs(path.parent)
    fd=os.open(path,os.O_RDONLY|os.O_CLOEXEC|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        st=os.fstat(fd)
        need(st.st_uid==st.st_gid==0 and st.st_nlink==1 and stat.S_ISREG(st.st_mode)
             and stat.S_IMODE(st.st_mode)==0o555 and st.st_size==want["size_bytes"])
        measured=hashlib.sha256()
        for block in iter(lambda:f.read(1024*1024),b""):
            measured.update(block)
        need(measured.hexdigest()==want["sha256"] and identity(st)==identity(os.fstat(fd))==identity(path.lstat()))
        return identity(st)


@contextmanager
def authenticated_owner(client):
    peer=struct.unpack("3i",client.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
    pid,uid,gid=peer
    need(pid>1 and uid==gid==11001)
    pidfd=os.pidfd_open(pid)
    try:
        life=select.poll();life.register(pidfd,select.POLLIN)
        # Both selections are root-owned immutable originals. The host pathname
        # of OWNER_CONFIG still designates the legacy config outside this service.
        raw=original(OWNER_RUNTIME,131072,public=True);runtime=decode(raw)
        release=original(ROOT/"release.json",131072,public=True)
        need(runtime["release"]=={"path":str(ROOT/"release.json"),"size_bytes":len(release),"sha256":sha(release)})
        selected=decode(release)
        elf_stamp=check_selected_elf(selected)
        def check():
            need(not life.poll(0) and struct.unpack("3i",client.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))==peer)
            command=["/usr/bin/systemctl","show",OWNER_UNIT,"--property=Id,ActiveState,SubState,MainPID,ControlPID,FragmentPath,DropInPaths"]
            out=subprocess.run(command,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,stdin=subprocess.DEVNULL,
                               check=True,timeout=5,env={"PATH":"/usr/bin:/bin","LANG":"C","LC_ALL":"C"}).stdout
            need(len(out)<=4096)
            properties=dict(line.split("=",1) for line in out.decode("ascii").splitlines())
            root=Path("/proc")/str(pid);exe=root/"exe"
            live_owner(pid,uid,gid,runtime,selected,properties,(root/"cmdline").read_bytes(),
                (root/"cgroup").read_text(),os.readlink(exe),os.path.samefile(exe,selected["executable"]["path"]),
                os.path.samefile(root/"root"/str(OWNER_CONFIG).lstrip("/"),OWNER_RUNTIME))
            need(identity(Path(selected["executable"]["path"]).lstat())==elf_stamp
                 and original(OWNER_RUNTIME,131072,public=True)==raw and original(ROOT/"release.json",131072,public=True)==release
                 and not life.poll(0))
        check()
        yield check
    finally:
        os.close(pidfd)


def main():
    os.environ.clear()
    os.environ.update(PATH="/usr/bin:/bin", LANG="C", LC_ALL="C")
    need(os.getuid() == os.geteuid() == os.getgid() == os.getegid() == 0 and sys.flags.isolated
         and sys.flags.no_site and sys.flags.dont_write_bytecode and not sys.flags.optimize
         and Path(__file__) == ROOT / "observe_eligibility.py")
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    os.umask(0o077)
    if sys.argv[1:]==["--show-challenge"]:
        raw=original(ACTIVE,4096)
        c=decode(raw)
        need(c["profile"]=="olmo_oci_console_challenge_v2" and int(time.time())<c["expires_unix_seconds"])
        sys.stdout.buffer.write(raw)
        return
    if sys.argv[1:]==["--submit-supervised"]:
        submit()
        return
    need(len(sys.argv)==1)
    dirs(SOCKET.parent)
    need(SOCKET.parent.stat().st_gid == 11001 and stat.S_IMODE(SOCKET.parent.stat().st_mode) == 0o710)
    root = PRIVATE / "eligibility"
    dirs(root)
    need(stat.S_IMODE(root.stat().st_mode) == 0o700)
    # The operator provisions a fresh root-protected socket location. Never
    # replace a pre-existing listener or recycle the same observation intent.
    with listener() as server:
        server.settimeout(300)
        client, _ = server.accept()
        with client, authenticated_owner(client) as check_owner:
            client.settimeout(10)
            req, raw = request(client)
            operation = root / req["challenge_sha256"]
            operation.mkdir(mode=0o700)
            retain(operation/"intent.json",raw)
            archive = Path("/var/lib/research-lab-admin/olmo/worker.oci.tar")
            dirs(archive.parent)
            fd = os.open(archive,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK)
            try:
                st = os.fstat(fd)
                need(st.st_uid == st.st_gid == 0 and st.st_nlink == 1 and stat.S_ISREG(st.st_mode)
                     and stat.S_IMODE(st.st_mode) == 0o444 and st.st_size == 4247121920
                     and identity(st) == identity(archive.lstat()))
                check_owner()
                send_fd(client,b"A",fd)
                client.settimeout(300)
                need(exact(client,1)==b"H" and identity(st)==identity(os.fstat(fd))==identity(archive.lstat()))
            finally:
                os.close(fd)
            observation, password = observe(req, operation)
            out = encode(observation)
            need(0 < len(out) <= 256*1024)
            retain(operation/"observation.json",out)
            client.sendall(struct.pack(">I",len(out))+out)
            credential_fd = sealed_password(password)
            try:
                check_owner()
                send_fd(client,b"K",credential_fd)
            finally:
                os.close(credential_fd)
            client.shutdown(socket.SHUT_WR)


if __name__ == "__main__":
    try:
        main()
    except BaseException:
        sys.exit("OCI eligibility observation unavailable")
