"""Modal SDK rendering for credential-free numerical startup on the selected campaign."""
from ipaddress import IPv4Network
from hashlib import sha256
from pathlib import Path

from .contracts import digest, require, require_digest
from .modal_rpc import _id, _sdk
from .olmo_probe_wire import ROOTS, guest_witness

RELEASE = "4d5a0b40353128cdee56952b49b18a4228d7ab9c8df08d1aa5ed7c5ecefdb2ef"
IMAGE = "8839d8a3297580f5c30801690ba701256e8fed2b7198eb6016b4ff1466ece69d"


def create(deployment, role, effect, numerical, parent, runtime):
    d = deployment
    require(role in ("writer", "read_update2", "read_update3") and d["role"] == role
            and d["schema"] == "olmo-gpu-stage-deployment/1" and d["worker_release_sha256"] == RELEASE
            and d["image_manifest_sha256"] == IMAGE and d["worker_uid"] == d["worker_gid"] == 10001
            and d["no_new_privileges"] is True and d["requires_independent_readback"] is True
            and d["runtime"] == "gvisor", "Numerical deployment identity differs")
    for pin in (numerical, parent, runtime, effect["claim_head"]):
        require_digest(pin)
    _id(d["workspace_id"], "ac")
    _id(d["app_id"], "ap")
    _id(d["image_id"], "im")
    ids = [_id(d["volumes"][role], "vo") for role in ROOTS]
    require(set(d["volumes"]) == set(ROOTS) and len(set(ids)) == 3
            and d["gpu"] in ("A100-40GB", "A100-80GB", "H100", "L40S")
            and type(d["cpu_milli"]) is int and 125 <= d["cpu_milli"] <= 64000
            and type(d["memory_mib"]) is int and 128 <= d["memory_mib"] <= 262144
            and type(d["timeout_seconds"]) is int and 1 <= d["timeout_seconds"] <= 3600,
            "Numerical GPU allocation differs")
    endpoint = d["publication_endpoint"]
    require(set(endpoint) == {"host", "port", "ca_sha256", "timeout_seconds"}
            and 1 <= endpoint["port"] <= 65535 and 1 <= endpoint["timeout_seconds"] <= 120,
            "Numerical publication endpoint differs")
    require_digest(endpoint["ca_sha256"])
    cidr = IPv4Network(d["publication_ipv4_cidr"], strict=True)
    addr = cidr.network_address
    require(cidr.prefixlen == 32 and not (addr.is_loopback or addr.is_link_local or addr.is_multicast
            or addr.is_unspecified or int(addr) == 2**32 - 1), "One bounded publication endpoint is required")
    guest = Path(__file__).with_name("olmo_numerical_guest.py").read_bytes()
    name = digest({"effect":effect,"deployment_sha256":digest(d),"numerical_request_sha256":numerical,
                   "parent_tensor_sha256":parent,"runtime_sha256":runtime})
    argv = ["/usr/bin/setpriv","--reuid=10001","--regid=10001","--clear-groups","--no-new-privs",
            "/opt/venv/bin/python","-I","-B","-c",guest_witness(),"-c",guest.decode("ascii"),role,
            effect["execution_id"],effect["attempt_id"],effect["claim_command_id"],effect["claim_head"],numerical,
            digest(endpoint),parent,runtime]
    if role != "writer":
        setup = Path(__file__).with_name("olmo_reader_workspace.py").read_bytes()
        require(sha256(setup).hexdigest() == "b63e4209f742ff7bd34e6352acf60b4502e0334f05a6ae915053a18b8a59e11a",
                "Independent reader workspace source differs")
        argv = ["/opt/venv/bin/python", "-I", "-S", "-B", "-c", setup.decode("ascii"), *argv]
    api = _sdk()
    definition = api.Sandbox(name=name, image_id=d["image_id"],timeout_secs=d["timeout_seconds"],runtime="gvisor",
        entrypoint_args=argv, resources=api.Resources(milli_cpu=d["cpu_milli"],milli_cpu_max=d["cpu_milli"],
            memory_mb=d["memory_mib"],memory_mb_max=d["memory_mib"],gpu_config=api.GPUConfig(gpu_type=d["gpu"],count=1)),
        network_access=api.NetworkAccess(network_access_type=api.NetworkAccess.NetworkAccessType.ALLOWLIST,allowed_cidrs=[str(cidr)]),
        volume_mounts=[api.VolumeMount(volume_id=d["volumes"][key],mount_path=path,
                        read_only=key=="assets" or key=="publication" and role!="writer",allow_background_commits=False)
                       for key,path in ROOTS.items() if key != "scratch" or role == "writer"])
    wire = api.SandboxCreateRequest(app_id=d["app_id"],definition=definition).SerializeToString(deterministic=True)
    require(len(wire) <= 8192, "Numerical create exceeds the native evidence limit")
    return wire
