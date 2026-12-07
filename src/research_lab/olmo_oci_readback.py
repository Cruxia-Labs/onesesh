"""Read-only reconciliation of a private, original OLMo publication journal."""
import base64
import json
import os
import stat

from . import olmo_oci_publication as worker
from . import olmo_oci_publication_v2 as worker_v2


def original(raw, name):
    return {"name":name, "sha256":worker.sha(raw), "size_bytes":len(raw)}


def decode(raw):
    value = json.loads(raw)
    worker.need(isinstance(value,dict) and worker.record(value) == raw, "noncanonical journal original")
    return value


def read_original(directory, name, maximum):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    try:
        s = os.fstat(fd)
        worker.need(stat.S_ISREG(s.st_mode) and stat.S_IMODE(s.st_mode) == 0o400 and s.st_nlink == 1
                    and 0 < s.st_size <= maximum, "unexpected journal original")
        before = worker.stamp(fd)
        raw = os.pread(fd, s.st_size+1, 0)
        worker.need(worker.stamp(fd) == before and len(raw) == s.st_size, "incomplete journal read")
        return raw
    finally:
        os.close(fd)


def reconcile(archive_stream, directory_fd, *, rust_prepared, rust_consumption, rust_report_ref):
    """Arguments are original Rust-owned values for the selected attempt.

    Returns a byte-preserving proof for independent indexing. No network,
    credential, start permission, settlement or manifest rewriting is involved.
    """
    journal = os.fstat(directory_fd)
    worker.need(stat.S_ISDIR(journal.st_mode) and stat.S_IMODE(journal.st_mode) == 0o700, "private original directory")
    prepared_raw = read_original(directory_fd,"prepared.json",worker.MAX_REPLY)
    prepared = decode(prepared_raw)
    worker.need(prepared_raw == rust_prepared and set(prepared) == {"profile","kind","challenge","prepare"},
                "different original Rust preparation")
    sender = {worker.PROFILE:worker, worker_v2.PROFILE:worker_v2}.get(prepared["profile"])
    worker.need(sender is not None and prepared["kind"] == "prepared"
                and worker.HASH.fullmatch(prepared["challenge"]) and prepared["prepare"]["profile"] == sender.PROFILE
                and prepared["prepare"]["target"] == sender.TARGET,
                "different original Rust preparation")
    archive = sender.Archive(archive_stream)
    release_raw = read_original(directory_fd,"accepted.json",worker.MAX_REPLY)
    release = decode(release_raw)
    sender.checked_release(prepared,release)
    worker.need(release["consumption"] == rust_consumption, "different committed consumption")
    report_raw = read_original(directory_fd,"report.json",worker.MAX_REPLY)
    worker.need(original(report_raw,"report.json") == rust_report_ref, "different original Rust report reference")
    report = decode(report_raw)
    worker.need(set(report) == {"kind","profile","preparation_sha256","accepted","last_response_or_release_sha256",
                "request_count","outcome","readback_candidate","automatic_retry","financial_authority"} and
                report["kind"] == "report" and report["profile"] == sender.PROFILE and
                report["preparation_sha256"] == worker.sha(prepared_raw) and report["accepted"] == original(release_raw,"accepted.json")
                and report["automatic_retry"] is False and report["financial_authority"] is False
                and type(report["request_count"]) is int and 0 <= report["request_count"] <= 600, "different transfer report")
    proof = {"schema":"olmo-oci-publication-readback/1", "target":sender.TARGET,
             "prepared_base64":base64.b64encode(prepared_raw).decode(), "release_base64":base64.b64encode(release_raw).decode(),
             "report_base64":base64.b64encode(report_raw).decode(),"report_reference":rust_report_ref,
             "exchanges":[],"manifest_exchanges":[],"outcome":"unknown","manifest_base64":None,
             "tag_and_digest_verified":False,"financial_authority":False}
    if report["outcome"] == "unknown":
        worker.need(report["readback_candidate"] is False,"uncertain transfer cannot be accepted")
        return proof
    worker.need(report["outcome"] in {"published_readback","present_reconcile"} and
                report["readback_candidate"] is (report["outcome"] == "published_readback"), "unknown transfer classification")
    chain = worker.sha(release_raw)
    manifest_gets = set()

    def captured(method,path,body,headers):
        nonlocal chain
        n = len(proof["exchanges"]) + 1
        worker.need(n<=report["request_count"], "missing original exchange")
        request_name = f"{n:04}-request.json"
        response_name = f"{n:04}-response.json"
        request_raw = read_original(directory_fd,request_name,worker.MAX_REPLY)
        expected = worker.record(dict(method=method,path=path,headers=headers,body_sha256=worker.sha(body),
                        body_bytes=len(body),authority=worker.HOST,previous_sha256=chain))
        worker.need(request_raw==expected, "different original HTTP request")
        request_ref = original(request_raw,request_name)
        response_raw = read_original(directory_fd,response_name,4*worker.MAX_REPLY)
        response = decode(response_raw)
        worker.need(set(response)=={"request_sha256","status","headers","body_base64","body_sha256"}
                    and response["request_sha256"]==request_ref["sha256"] and type(response["status"]) is int
                    and 100<=response["status"]<=599 and isinstance(response["headers"],list) and len(response["headers"])<=64
                    and all(isinstance(h,list) and len(h)==2 and all(isinstance(x,str) for x in h) for h in response["headers"]),
                    "different original HTTP response")
        reply = base64.b64decode(response["body_base64"],validate=True)
        worker.need(len(reply)<=worker.MAX_REPLY and base64.b64encode(reply).decode()==response["body_base64"]
                    and worker.sha(reply)==response["body_sha256"], "original response body digest")
        response_ref = original(response_raw,response_name)
        chain = response_ref["sha256"]
        proof["exchanges"].append({"request":request_ref,"response":response_ref})
        if path.startswith(worker.BASE+"manifests/"):
            proof["manifest_exchanges"].append({"sequence":n,"request_base64":base64.b64encode(request_raw).decode(),
                                                "response_base64":base64.b64encode(response_raw).decode()})
            if method=="GET" and response["status"]==200:
                manifest_gets.add(path)
        return response["status"],response["headers"],reply

    outcome = sender._transfer(archive,captured)
    worker.need(outcome==report["outcome"] and len(proof["exchanges"])==report["request_count"]
                and report["last_response_or_release_sha256"]==chain,"journal completeness or outcome differs")
    tagged = worker.BASE + "manifests/" + worker.TAG
    by_digest = worker.BASE + "manifests/sha256:" + worker.MANIFEST
    both = manifest_gets == {tagged,by_digest}
    worker.need(outcome!="published_readback" or both, "both original manifest readbacks required")
    proof.update(outcome=outcome,manifest_base64=base64.b64encode(archive.manifest).decode(),tag_and_digest_verified=both)
    return proof
