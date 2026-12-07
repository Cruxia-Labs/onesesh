"""Generated specimens only. Socket and memfd tests use actual Linux kernel objects."""
import array
from contextlib import ExitStack
import fcntl
import importlib.util
import json
import os
from pathlib import Path
import socket
import struct
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

HERE=Path(__file__).resolve().parent
LAB=HERE.parents[3]
sys.path[:0]=[str(LAB),str(LAB/"src"),str(LAB/"tests")]
import test_registry_eligibility_bundle_v1 as fixtures
import test_research_lab_admin_ecr_credentials_v2 as old
from research_lab import registry_iam_catalog, registry_eligibility_inputs_v1, registry_credential_originals


def load(name):
    spec=importlib.util.spec_from_file_location(name,HERE/(name+".py"))
    mod=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


obs=load("registry_oci_policy_observer")
stage=load("registry_oci_policy_issuer")


class TestEligibilityOperator(unittest.TestCase):
    def test_peer_requires_selected_main_elf_cgroup_mount_and_command_even_with_matching_uid(self):
        pid=1234; unit=obs.OWNER_UNIT; path="/opt/research-lab-rust/sha256-"+"c"*64+"/labd"
        props={"Id":unit,"ActiveState":"active","SubState":"running","MainPID":str(pid),"ControlPID":"0",
               "FragmentPath":"/etc/systemd/system/"+unit,"DropInPaths":""}
        argv=[path,"serve-administrative-registry-v1","--db","/some/db"]
        runtime={"profile":"canonical_administrative_registry_control_runtime_v1","unit":{"name":unit,"drop_ins":[],
                 "user":"research-lab-rust","group":"research-lab-rust","argv":argv}}
        selected={"profile":"immutable_administrative_control_release_v1","executable":{"sha256":"c"*64,"path":path}}
        args=dict(pid=pid,uid=11001,gid=11001,runtime=runtime,selected=selected,properties=props,
            cmdline=b"\x00".join(v.encode() for v in argv)+b"\x00", cgroup="0::/system.slice/"+unit+"\n",
            executable=path,same_elf=True,same_mount=True)
        obs.live_owner(**args)
        for change in (dict(pid=pid+1),dict(uid=0),dict(properties=dict(props,MainPID="111")),
                       dict(properties=dict(props,DropInPaths="other.conf")),dict(cgroup="0::/system.slice/other.service\n"),
                       dict(cmdline=args["cmdline"]+b"extra\0"),dict(executable="/other"),dict(same_elf=False),
                       dict(same_mount=False)):
            with self.subTest(change=change),self.assertRaises(ValueError):
                obs.live_owner(**dict(args,**change))

    @unittest.skipUnless(sys.platform=="linux" and os.getuid()==0,"generated Linux kernel root peer specimen")
    def test_real_socket_rejects_wrong_uid_before_touching_archives_or_root_originals(self):
        left,right=socket.socketpair()
        with left,right,patch.object(obs,"original",side_effect=AssertionError("opened protected input")):
            with self.assertRaises(ValueError):
                with obs.authenticated_owner(left):
                    self.fail("unexpected authenticated peer")

    def test_issuer_reuses_original_source_with_distinct_create_only_paths(self):
        raw=(LAB/"deploy/research_lab_admin_ecr_credentials_v2.py").read_bytes()
        mod=stage.pinned_issuer(raw)
        self.assertEqual(mod.SIGNING,old.m.SIGNING)
        self.assertNotEqual(mod.JOURNAL,old.m.JOURNAL)
        self.assertEqual(mod.JOURNAL,str(obs.PRIVATE/"issuer"))
        self.assertEqual(mod.REGISTRY,str(obs.PRIVATE/"issuer-holder/registry.json"))
        p=old.plan(); p["private_parent"]["path"]=mod.PRIVATE
        p["destination_parent"]["path"]=mod.DESTINATION
        prepared=mod.prepare(mod.record(p),mod.sha(mod.record(p)),old.SOURCES)
        self.assertEqual(prepared["plan"],p)
        with self.assertRaises(mod.AdminEcrError):
            mod.prepare(old.m.record(old.plan()),old.m.sha(old.m.record(old.plan())),old.SOURCES)
        with self.assertRaises(ValueError):
            stage.pinned_issuer(raw+b" ")

    def test_real_comparators_from_generated_aws_originals(self):
        _, src, _ = fixtures.fixture(management=True)
        selected, iam, org = (json.loads(src[key]) for key in ("iam_selection","iam_originals","organization_originals"))
        creds=[dict(method=name,**{k+"_bytes":src[f"credential_{prefix}_{k}"] for k in ("request","response","receipt")})
               for prefix,name in (("sts","GetCallerIdentity"),("token","GetAuthorizationToken"))]
        result=registry_credential_originals.compare_credential_originals(src["credential_principal"],src["credential_enrollment"],
                    src["credential_holder"],creds,required_valid_until_unix_seconds=selected["required_until_unix_seconds"])
        cloud=load("registry_oci_cloudshell")
        start=fixtures.START+101
        ch={"profile":"olmo_oci_console_challenge_v2","scope":obs.SCOPE,"challenge_sha256":"1"*64,"session_sha256":"2"*64,
            "mandate_sha256":"3"*64,"permission_sha256":selected["finite_ecr_policy_sha256"],
            "cloudshell_source_sha256":obs.sha(Path(cloud.__file__).read_bytes()),"issued_unix_seconds":start-1,"expires_unix_seconds":start+800}
        self.assertEqual(cloud.challenge(obs.encode(ch)),ch)
        import copy
        records=[]
        for op in ["GetCallerIdentity","GetUser","GetUserPolicy","DescribeRepositories"]:
            row=copy.deepcopy(next(r for r in iam["records"] if r["operation"]==op))
            row={k:row[k] for k in ("operation","service","request","response")}
            if op=="GetUserPolicy":
                row["request"]["PolicyName"]=row["response"]["PolicyName"]=obs.SCOPE[3]
            records.append(row)
        b={"profile":obs.CLOUD_PROFILE,"challenge":ch,"observed_from_unix_seconds":start,
           "observed_until_unix_seconds":start+5,"records":records}
        repo=b["records"][-1]["response"]["repositories"][0]
        for mode in ["MUTABLE","IMMUTABLE"]:
            repo["imageTagMutability"]=mode
            self.assertGreater(obs.compare_console(b,ch,result["principal"],registry_iam_catalog),start)
        for change in ("principal","new-policy","fresh","digest","status","repository"):
            row=copy.deepcopy(b)
            if change=="principal":row["records"][1]["response"]["User"]["UserId"]="other"
            if change=="new-policy":row["records"][2]["response"]["PolicyName"]="different"
            if change=="fresh":row["observed_from_unix_seconds"]=start-400
            if change=="digest":row["records"][2]["response"]["PolicyDocument"]["Statement"][0]["Effect"]="Deny"
            if change=="status":row["records"][3]["response"]["ResponseMetadata"]["HTTPStatusCode"]=403
            if change=="repository":row["records"][3]["response"]["repositories"][0]["registryId"]="100000000000"
            with self.assertRaises(ValueError):obs.compare_console(row,ch,result["principal"],registry_iam_catalog)

    @unittest.skipUnless(sys.platform=="linux" and os.geteuid()==0 and os.environ.get("OLMO_OCI_GENERATED_ROOT_TEST")=="1",
                         "isolated Linux Root filesystem")
    def test_qualified_issuer_real_create_once_and_lost_ack(self):
        raw=(LAB/"deploy/research_lab_admin_ecr_credentials_v2.py").read_bytes()
        for lose in (False,True):
            with self.subTest(lose=lose), tempfile.TemporaryDirectory(dir="/run") as temp:
                private=Path(temp);private.chmod(0o700)
                (private/"issuer-holder").mkdir(mode=0o700)
                signing=private/"signing/credentials.json";signing.parent.mkdir(mode=0o700)
                signing.write_bytes(obs.encode({"access_key_id":"GENERATED_ACCESS_KEY_ONLY","secret_access_key":"GENERATED_SECRET_KEY_ONLY","session_token":None}))
                signing.chmod(0o400)
                with patch.object(stage,"PRIVATE",private):
                    mod=stage.pinned_issuer(raw)
                # Only the two fixed AWS operations are replaced with fixture
                # observations; the original fd checks and durability path run.
                mod.SIGNING=str(signing)
                p=old.plan()
                for k,d in (("private_parent",private),("destination_parent",private/"issuer-holder")):
                    st=d.stat(); p[k].update(path=str(d),device=st.st_dev,inode=st.st_ino)
                st=signing.stat()
                p["signing_file"].update(path=str(signing),device=st.st_dev,inode=st.st_ino,
                            size_bytes=st.st_size,mtime_ns=st.st_mtime_ns,ctime_ns=st.st_ctime_ns,sha256=obs.sha(signing.read_bytes()))
                pr=mod.prepare(mod.record(p),mod.sha(mod.record(p)),old.SOURCES)
                engine=old.FakeEngine(lost=lose)
                result=mod._execute(pr,engine,float("inf"))
                self.assertEqual(engine.calls,["GetCallerIdentity","GetAuthorizationToken"])
                self.assertEqual(result["state"],"unknown" if lose else "credential_prepared")
                self.assertTrue((private/"issuer/call-2-entered.json").is_file())
                self.assertEqual((private/"issuer-holder/registry.json").exists(),not lose)
                self.assertNotIn(old.PASSWORD,obs.encode(result))
                again=old.FakeEngine()
                with self.assertRaises(mod.AdminEcrError):mod._execute(pr,again,float("inf"))
                self.assertEqual(again.calls,[])

    @unittest.skipUnless(sys.platform=="linux","Linux file sealing")
    def test_real_kernel_seals_and_read_only_private_descriptor(self):
        left,right=socket.socketpair()
        try:
            key=obs.sealed_password(b"generated-token-123456")
            try:
                obs.send_fd(left,b"K",key)
                data,anc,_,_=right.recvmsg(1,socket.CMSG_SPACE(array.array("i").itemsize))
                self.assertEqual(data,b"K")
                self.assertEqual(anc[0][:2],(socket.SOL_SOCKET,socket.SCM_RIGHTS))
                fd,=struct.unpack("i",anc[0][2])
                try:
                    self.assertEqual(os.pread(fd,64,0),b"generated-token-123456")
                    self.assertEqual(fcntl.fcntl(fd,fcntl.F_GETFL)&os.O_ACCMODE, os.O_RDONLY)
                    self.assertEqual(fcntl.fcntl(fd,fcntl.F_GET_SEALS),fcntl.F_SEAL_SEAL|fcntl.F_SEAL_GROW|fcntl.F_SEAL_SHRINK|fcntl.F_SEAL_WRITE)
                    with self.assertRaises(OSError): os.write(fd,b"x")
                finally: os.close(fd)
            finally: os.close(key)
        finally: left.close();right.close()


if __name__=="__main__":
    unittest.main()
