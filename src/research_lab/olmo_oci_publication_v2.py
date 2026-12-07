"""Fixed registry-token transport for the enrolled OLMo archive.

A supervisor holds a prepared worker over private IPC. Only its original
committed start releases the worker. The worker returns private observations.
"""
import base64
import hashlib
import http.client
import json
import os
import re
import socket
import ssl
import stat
import struct
import tarfile
import time
from urllib.parse import unquote_to_bytes

PROFILE = "olmo-oci-registry-publication/2"
HOST = "005535963664.dkr.ecr.us-east-2.amazonaws.com"
BASE = "/v2/research-lab-alpha-worker/"
ARCHIVE = "82412723694d96fc159b0a7baa43b4bb5d674625c7c8daff925d2f82d0b2c3e8"
INDEX = "ff4877d382d3ddeffdca862ae5770ad52285aae753ec2ab00e4bae5e7120e3d5"
MANIFEST = "8839d8a3297580f5c30801690ba701256e8fed2b7198eb6016b4ff1466ece69d"
CONFIG = "4e11787a4789f0af56c4689fc9773b8780b5dbec1207af561621155d796ee1f7"
SIZE = 4_247_121_920
TOTAL_LAYERS = 4_247_097_689
TAG = "sha256-" + MANIFEST
MEDIA = "application/vnd.oci.image.manifest.v1+json"
CHUNK = 8 * 1024**2
MAX_REPLY = 64 * 1024
TARGET = dict(profile=PROFILE, archive_sha256=ARCHIVE, archive_bytes=SIZE, index_sha256=INDEX,
              manifest_sha256=MANIFEST, config_sha256=CONFIG, platform="linux/amd64",
              repository=HOST + "/research-lab-alpha-worker", tag=TAG, layer_bytes=TOTAL_LAYERS)


class Refused(ValueError):
    pass


def need(value, message):
    if not value:
        raise Refused(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def record(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def stamp(fd):
    s = os.fstat(fd)
    return s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns


class Archive:
    """Pin the entire file, all upload extents, and the selected descriptor chain."""
    def __init__(self, stream):
        self.fd = stream.fileno()
        self.stamp = stamp(self.fd)
        need(stat.S_ISREG(os.fstat(self.fd).st_mode) and self.stamp[2] == SIZE, "archive file")
        stream.seek(0)
        digest = hashlib.sha256()
        while part := stream.read(CHUNK):
            digest.update(part)
        need(digest.hexdigest() == ARCHIVE, "archive digest")
        self.check()
        stream.seek(0)
        with tarfile.open(fileobj=stream, mode="r:") as tar:
            members = {m.name: m for m in tar}
            need(len(members) == 14 and all(m.isfile() for m in members.values()), "archive inventory")

            def small(name):
                item = members[name]
                need(item.size <= MAX_REPLY, "metadata size")
                return tar.extractfile(item).read()

            def path(digest):
                need(re.fullmatch("sha256:[a-f0-9]{64}", digest), "OCI digest")
                return "blobs/sha256/" + digest[7:]

            root = json.loads(small("index.json"))["manifests"]
            need(len(root) == 1 and root[0]["digest"] == "sha256:" + INDEX, "root selection")
            children = json.loads(small(path(root[0]["digest"])))["manifests"]
            need(len(children) == 1 and children[0]["digest"] == "sha256:" + MANIFEST
                 and children[0]["platform"] == {"architecture":"amd64","os":"linux"}, "platform")
            self.manifest = small(path(children[0]["digest"]))
            need(sha(self.manifest) == MANIFEST and len(self.manifest) == children[0]["size"], "manifest")
            desc = json.loads(self.manifest)
            need(desc["mediaType"] == MEDIA and desc["config"]["digest"] == "sha256:" + CONFIG
                 and len(desc["layers"]) == 9 and sum(l["size"] for l in desc["layers"]) == TOTAL_LAYERS, "descriptors")
            self.blobs = []
            for obj in [desc["config"], *desc["layers"]]:
                member = members[path(obj["digest"])]
                need(member.size == obj["size"] and member.size > 0, "blob size")
                self.blobs.append((obj["digest"], member.offset_data, member.size))
        self.check()

    def check(self):
        need(stamp(self.fd) == self.stamp, "selected archive changed")

    def read(self, offset, n):
        self.check()
        data = os.pread(self.fd, n, offset)
        self.check()
        need(len(data) == n, "partial blob read")
        return data


def location(value):
    need(type(value) is str and len(value) <= 8192 and value.isascii()
         and all(32 < ord(c) < 127 for c in value) and "#" not in value
         and chr(92) not in value, "upload location")
    # Only this exact ECR origin may receive the Authorization header. Follow
    # the returned upload resource verbatim, including a rotating path or query.
    loc = value
    for origin in ("https://" + HOST + ":443/", "https://" + HOST + "/"):
        if value.startswith(origin):
            loc = value[len(origin) - 1:]
            break
    path, marker, query = loc.partition("?")
    base = BASE + "blobs/uploads/"
    need(path.startswith(base) and all(part not in (".", "..")
         and re.fullmatch(r"[A-Za-z0-9._~+=-]+", part) for part in path[len(base):].split("/")),
         "foreign upload scope")
    if marker and query:
        for field in query.split("&"):
            name, _, opaque = field.partition("=")
            need(re.fullmatch(r"[A-Za-z0-9._~-]+", name) and name.lower() not in {"digest","mount","from"}
                 and ";" not in opaque and not re.search(r"%(?![0-9a-fA-F]{2})", opaque), "upload state query")
            decoded = unquote_to_bytes(opaque)
            need(all(32 <= c < 127 and c not in b"&;#%" and c != 92 for c in decoded), "upload state encoding")
    return loc


def header(headers, key):
    values = [v for k,v in headers if k.lower() == key]
    need(len(values) == 1, "missing or duplicate " + key)
    return values[0]


def patch_location(previous, last, result):
    status, headers, body = result
    need(header(headers, "range") == f"0-{last}", "upload part range")
    raw = header(headers, "location")
    current = location(raw)
    if status == 202:
        return current
    # ECR may return 201 while the Location still identifies the same
    # unfinished upload. Only the subsequent digest PUT can finish the blob.
    need(status == 201 and raw == "https://" + HOST + previous and current == previous
         and "?" not in previous and header(headers, "docker-upload-uuid") == previous.rsplit("/", 1)[1]
         and header(headers, "content-length") == "0" and body == b""
         and not any(k.lower() in {"docker-content-digest", "transfer-encoding"} for k, _ in headers),
         "ambiguous upload part acknowledgement")
    return current


def exact_manifest(result, manifest):
    status, headers, body = result
    need(status == 200 and header(headers, "docker-content-digest") == "sha256:" + MANIFEST
         and header(headers, "content-type") == MEDIA and body == manifest, "manifest readback")


def _transfer(archive, call):
    """Every call is made once. An uncertain response terminates this attempt."""
    tagged = BASE + "manifests/" + TAG
    by_digest = BASE + "manifests/sha256:" + MANIFEST
    accept = {"Accept": MEDIA}
    result = call("GET", tagged, b"", accept)
    if result[0] == 200:
        exact_manifest(result, archive.manifest)
        exact_manifest(call("GET", by_digest, b"", accept), archive.manifest)
        return "present_reconcile"
    need(result[0] == 404 and [x["code"] for x in json.loads(result[2])["errors"]] == ["MANIFEST_UNKNOWN"],
         "immutable tag preflight")
    result = call("GET", by_digest, b"", accept)
    if result[0] == 200:
        exact_manifest(result, archive.manifest)
        return "present_reconcile"
    need(result[0] == 404 and [x["code"] for x in json.loads(result[2])["errors"]] == ["MANIFEST_UNKNOWN"],
         "immutable digest preflight")
    binary = {"Content-Type":"application/octet-stream"}
    for digest, offset, size in archive.blobs:
        status, headers, _ = call("HEAD", BASE + "blobs/" + digest, b"", {})
        if status == 200:
            need(header(headers, "docker-content-digest") == digest and header(headers, "content-length") == str(size),
                 "existing blob identity")
            continue
        need(status == 404, "blob availability")
        status, headers, _ = call("POST", BASE + "blobs/uploads/", b"", {})
        need(status == 202, "upload initiation")
        url = location(header(headers, "location"))
        running = hashlib.sha256()
        for start in range(0, size, CHUNK):
            data = archive.read(offset + start, min(size - start, CHUNK))
            running.update(data)
            last = start + len(data) - 1
            response = call("PATCH", url, data, {**binary,"Content-Range":f"{start}-{last}"})
            url = patch_location(url, last, response)
        need("sha256:" + running.hexdigest() == digest, "uploaded blob contents")
        url += ("&" if "?" in url else "?") + "digest=" + digest
        status, headers, _ = call("PUT", url, b"", binary)
        need(status == 201 and header(headers, "docker-content-digest") == digest, "completed blob identity")
    status, headers, _ = call("PUT", tagged, archive.manifest, {"Content-Type":MEDIA})
    need(status == 201 and header(headers, "docker-content-digest") == "sha256:" + MANIFEST, "manifest publication")
    exact_manifest(call("GET", tagged, b"", accept), archive.manifest)
    exact_manifest(call("GET", by_digest, b"", accept), archive.manifest)
    return "published_readback"


def packet(channel, value=None):
    def exact(n):
        data = bytearray()
        while len(data) < n:
            part = channel.recv(n - len(data))
            need(part, "incomplete private packet")
            data.extend(part)
        return bytes(data)

    if value is not None:
        body = record(value)
        need(0 < len(body) <= MAX_REPLY, "private packet bound")
        channel.sendall(struct.pack(">I", len(body)) + body)
        return
    n, = struct.unpack(">I", exact(4))
    need(0 < n <= MAX_REPLY, "private packet bound")
    body = exact(n)
    value = json.loads(body)
    need(isinstance(value, dict) and record(value) == body, "canonical private packet")
    return value


def retain(directory_fd, name, raw):
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o400, dir_fd=directory_fd)
    with os.fdopen(fd, "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    os.fsync(directory_fd)
    return {"name":name,"sha256":sha(raw),"size_bytes":len(raw)}


ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z")
HASH = re.compile(r"[a-f0-9]{64}\Z")
CONTEXT_IDS = {"generation","execution_id","attempt_id","worker_id","owner_id"}
CONTEXT_HASHES = {"session_sha256","specification_id","request_sha256","declaration_sha256","instrument_sha256",
                  "enrollment_id","cost_policy_sha256","directive_sha256"}


def checked_prepare(msg):
    need(set(msg) == {"kind","profile","context","target","selection_sha256","credential_sha256","expires_unix_seconds","reservation_nano_usd"}
         and msg["kind"] == "prepare" and msg["profile"] == PROFILE and msg["target"] == TARGET, "prepared scope")
    ctx = msg["context"]
    need(isinstance(ctx, dict) and set(ctx) == CONTEXT_IDS | CONTEXT_HASHES
         and all(isinstance(ctx[k], str) and ID.fullmatch(ctx[k]) for k in CONTEXT_IDS)
         and all(isinstance(ctx[k], str) and HASH.fullmatch(ctx[k]) for k in CONTEXT_HASHES), "original Rust context")
    need(all(isinstance(msg[k],str) and HASH.fullmatch(msg[k]) for k in ("selection_sha256","credential_sha256")) and
         type(msg["reservation_nano_usd"]) is int and 0 < msg["reservation_nano_usd"] <= 5_000_000_000
         and type(msg["expires_unix_seconds"]) is int and 0 < msg["expires_unix_seconds"]-time.time() <= 3600,
         "reservation or deadline")


def checked_release(prepared, msg):
    need(set(msg) == {"profile","kind","preparation_sha256","consumption"} and msg["profile"] == PROFILE
         and msg["kind"] == "release" and msg["preparation_sha256"] == sha(record(prepared)), "release binding")
    c = msg["consumption"]
    need(isinstance(c,dict) and set(c) == {"command_id","request_hash","sequence","head"}
         and isinstance(c["command_id"],str) and ID.fullmatch(c["command_id"])
         and all(isinstance(c[k],str) and HASH.fullmatch(c[k]) for k in ["request_hash","head"])
         and type(c["sequence"]) is int and c["sequence"] > 0, "original committed consumption")


def private_file(fd, maximum):
    s = os.fstat(fd)
    need(stat.S_ISREG(s.st_mode) and 0 < s.st_size <= maximum, "selected file size")
    data = os.pread(fd, s.st_size+1, 0)
    need(len(data) == s.st_size, "partial selected file")
    return data


def serve(channel, stream, password_fd, journal_fd, ca_fd):
    """Linux inherited socketpair FDs only. The Rust owner selects and holds the inputs.

    Peer is the direct 11001 writer parent. Production launch must restrict these
    descriptors and pin this source, archive, CA, credential, and one private
    persistent operation directory in the selected Rust deployment.
    """
    need(channel.family == socket.AF_UNIX and channel.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) == socket.SOCK_STREAM,
         "private connected owner socket")
    peer = struct.unpack("3i", channel.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
    need(peer == (os.getppid(),11001,11001), "original Rust owner peer")
    journal = os.fstat(journal_fd)
    need(stat.S_ISDIR(journal.st_mode) and stat.S_IMODE(journal.st_mode) == 0o700 and journal.st_uid == os.geteuid(),
         "private original directory")
    archive = Archive(stream)
    channel.settimeout(60)
    msg = packet(channel)
    checked_prepare(msg)
    selected = private_file(password_fd, 16384)
    need(len(selected) >= 16 and all(32 < c < 127 for c in selected) and sha(selected) == msg["credential_sha256"], "selected push password")
    auth = base64.b64encode(b"AWS:" + selected)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.keylog_filename = None
    context.load_verify_locations(cadata=private_file(ca_fd, 512*1024).decode("ascii"))
    end = time.monotonic() + msg["expires_unix_seconds"] - time.time()
    prepared = {"kind":"prepared","profile":PROFILE,"challenge":os.urandom(32).hex(),"prepare":msg}
    retain(journal_fd, "prepared.json", record(prepared))
    packet(channel, prepared)
    release = packet(channel)
    checked_release(prepared, release)
    need(time.monotonic() < end and time.time() < msg["expires_unix_seconds"], "release expired")
    accepted = retain(journal_fd, "accepted.json", record(release))
    calls = 0
    chain = accepted["sha256"]

    def call(method, path, data, headers):
        nonlocal calls, chain
        archive.check()
        need(calls < 600 and time.time() < msg["expires_unix_seconds"], "publication bound")
        remaining = end - time.monotonic()
        need(remaining > 0 and os.getppid() == peer[0], "owner or deadline changed")
        # Record intent before touching the TLS socket. Blob bodies can be
        # reopened by digest and Content-Range from the exact retained archive.
        calls += 1
        request = dict(method=method,path=path,headers=headers,body_sha256=sha(data),body_bytes=len(data),
                       authority=HOST,previous_sha256=chain)
        original = retain(journal_fd, f"{calls:04}-request.json", record(request))
        conn = http.client.HTTPSConnection(HOST,443,timeout=min(30,remaining),context=context)
        try:
            conn.request(method, path, body=data, headers={**headers,"Authorization":"Basic "+auth.decode("ascii"),
                         "Content-Length":str(len(data)), "Accept-Encoding":"identity","Connection":"close"})
            response = conn.getresponse()
            fields = response.getheaders()
            need(len(fields) <= 64 and sum(len(k)+len(v) for k,v in fields) <= MAX_REPLY, "response headers")
            body = response.read(MAX_REPLY+1)
            need(len(body) <= MAX_REPLY, "response body")
            proof = record(dict(request_sha256=original["sha256"],status=response.status,headers=fields,
                                body_base64=base64.b64encode(body).decode("ascii"),body_sha256=sha(body)))
            need(all(secret not in body and secret not in proof for secret in (selected,auth)), "credential in response")
            chain = retain(journal_fd,f"{calls:04}-response.json",proof)["sha256"]
            return response.status, fields, body
        finally:
            conn.close()

    outcome = "unknown"
    try:
        # This Unix worker runs on the main thread. Bound DNS, TLS and a
        # trickling response with the selected whole-operation deadline.
        from signal import SIGALRM, ITIMER_REAL, setitimer, signal
        def expired(_signum, _frame):
            raise Refused("publication deadline")
        signal(SIGALRM, expired)
        setitimer(ITIMER_REAL, max(.001,end-time.monotonic()))
        try:
            outcome = _transfer(archive, call)
        finally:
            setitimer(ITIMER_REAL,0)
    except Exception:
        pass
    report = dict(kind="report",profile=PROFILE,preparation_sha256=sha(record(prepared)),accepted=accepted,
                  last_response_or_release_sha256=chain,request_count=calls,outcome=outcome,
                  readback_candidate=outcome == "published_readback",automatic_retry=False,
                  financial_authority=False)
    proof = retain(journal_fd,"report.json",record(report))
    packet(channel, {**report,"private_report":proof})


if __name__ == "__main__":
    # The enrolled Linux supervisor passes the connected IPC, archive,
    # push-password, private attempt directory, and CA respectively.
    with socket.socket(fileno=3) as owner_socket, os.fdopen(4,"rb") as archive_stream:
        serve(owner_socket,archive_stream,5,6,7)
