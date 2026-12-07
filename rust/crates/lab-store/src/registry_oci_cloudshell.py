"""Collect four read-only AWS responses in the owner's existing CloudShell session.

python3 registry_oci_cloudshell.py challenge.json > observation.json
Both files contain operator/account identifiers. Neither contains AWS credentials.
"""
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import sys
import time

ACCOUNT="005535963664"
REGION="us-east-2"
USER="research-lab-deployer"
POLICY="ResearchLabAlphaEcr"
REPOSITORY="research-lab-alpha-worker"
PROFILE="supervised_cloudshell_olmo_oci_aws_reads_v2"


def need(ok):
    if not ok:
        raise ValueError("Supervised AWS observation refused")


def encode(v):
    return json.dumps(v,sort_keys=True,separators=(",",":"),ensure_ascii=False,allow_nan=False).encode()


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def challenge(raw):
    need(0<len(raw)<=4096)
    v=json.loads(raw)
    need(encode(v)==raw and set(v)=={"profile","scope","challenge_sha256","session_sha256","mandate_sha256",
         "permission_sha256","cloudshell_source_sha256","issued_unix_seconds","expires_unix_seconds"}
         and v["profile"]=="olmo_oci_console_challenge_v2" and v["scope"]==[ACCOUNT,REGION,USER,POLICY,REPOSITORY]
         and all(isinstance(v[k],str) and re.fullmatch("[0-9a-f]{64}",v[k]) for k in v if k.endswith("_sha256"))
         and type(v["issued_unix_seconds"]) is int and type(v["expires_unix_seconds"]) is int
         and v["issued_unix_seconds"]<v["expires_unix_seconds"]<=v["issued_unix_seconds"]+900)
    return v


def normalize(v):
    if isinstance(v,datetime):
        need(v.utcoffset() is not None)
        return {"sdk_datetime_utc":v.astimezone(timezone.utc).isoformat()}
    if type(v) is list:
        return [normalize(x) for x in v]
    if type(v) is dict:
        return {k:normalize(x) for k,x in v.items()}
    need(type(v) in (str,int,bool,type(None)))
    return v


def live(raw):
    import boto3
    from botocore.config import Config
    c=challenge(raw)
    need(c["cloudshell_source_sha256"]==digest(Path(__file__).read_bytes()))
    start=int(time.time())
    need(c["issued_unix_seconds"]<=start<c["expires_unix_seconds"])
    session=boto3.session.Session(region_name=REGION)
    cfg=Config(retries={"total_max_attempts":1,"mode":"standard"},connect_timeout=8,read_timeout=15,
               use_fips_endpoint=False,use_dualstack_endpoint=False,proxies={},ignore_configured_endpoint_urls=True)
    clients={}
    try:
        for name,region,host in (("sts",REGION,"sts.us-east-2.amazonaws.com"),("iam","us-east-1","iam.amazonaws.com"),
                                 ("ecr",REGION,"api.ecr.us-east-2.amazonaws.com")):
            clients[name]=session.client(name,region_name=region,endpoint_url="https://"+host,use_ssl=True,verify=True,config=cfg)
        calls=(("sts","GetCallerIdentity",clients["sts"].get_caller_identity,{}),
               ("iam","GetUser",clients["iam"].get_user,{"UserName":USER}),
               ("iam","GetUserPolicy",clients["iam"].get_user_policy,{"UserName":USER,"PolicyName":POLICY}),
               ("ecr","DescribeRepositories",clients["ecr"].describe_repositories,{"registryId":ACCOUNT,"repositoryNames":[REPOSITORY]}))
        rows=[]
        for service,op,call,request in calls:
            response=normalize(call(**request)); meta=response["ResponseMetadata"]
            need(meta["HTTPStatusCode"]==200 and meta["RetryAttempts"]==0 and isinstance(meta["RequestId"],str))
            if op=="GetCallerIdentity":
                need(response["Account"]==ACCOUNT)
            rows.append({"service":service,"operation":op,"request":request,"response":response})
    finally:
        for client in clients.values(): client.close()
    end=int(time.time())
    need(start<=end<=start+120 and end<c["expires_unix_seconds"])
    return {"profile":PROFILE,"challenge":c,"observed_from_unix_seconds":start,
            "observed_until_unix_seconds":end,"records":rows}


if __name__=="__main__":
    try:
        need(len(sys.argv)==2)
        with open(sys.argv[1],"rb") as f: raw=f.read(4097)
        out=encode(live(raw))
        need(len(out)<=128*1024)
        sys.stdout.buffer.write(out)
    except Exception:
        sys.exit("AWS read incomplete; no publication observation was produced")
