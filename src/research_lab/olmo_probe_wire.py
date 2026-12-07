"""Fixed OLMo inspector protobuf for the selected release and one original effect."""
from hashlib import sha256
from pathlib import Path

from .contracts import digest, require, require_digest
from .modal_rpc import _id, _sdk


PROBE = "450f3416298f79e50b66a90ae959a6898ddfabbcb8154faa36c0102ecabf7e6d"
PARENT = "322ad6eaa5de07557360a9cbcb57cc4cdb9be80d5f6875b7ddf143a59f4303a9"

ROOTS = {"assets": "/assets/olmo", "scratch": "/scratch/olmo", "publication": "/published/olmo"}


def guest_witness():
    raw = Path(__file__).with_name("olmo_guest_identity.py").read_bytes()
    require(sha256(raw).hexdigest() == "e90bc0fe2223a75de745350fee910f2cf5f082b8af7bdd4f6c7fdc7cc862756c", "OLMo guest identity witness differs")
    return raw.decode("ascii")


def validate_deployment(selection, request_sha256, reservation):
    required = {"schema", "request_sha256", "workspace_id", "app_id", "image_id",
                "image_manifest_sha256", "worker_release_sha256", "volumes",
                "gpu", "cpu_milli", "memory_mib", "timeout_seconds", "reservation_nano_usd"}
    require(request_sha256 in (PROBE,PARENT) and set(selection) == required
            and selection["schema"] == ("olmo-gpu-parent-deployment/1" if request_sha256 == PARENT else "olmo-gpu-probe-deployment/1")
            and selection["request_sha256"] == request_sha256, "Expected the enrolled inspector deployment")
    for key, prefix in (("workspace_id", "ac"), ("app_id", "ap"), ("image_id", "im")):
        _id(selection[key], prefix)
    for key in ("image_manifest_sha256", "worker_release_sha256"):
        require_digest(selection[key])
    for key, limit in (("cpu_milli", 64000), ("memory_mib", 262144), ("timeout_seconds", 3600)):
        require(type(selection[key]) is int and 1 <= selection[key] <= limit, "Invalid probe " + key)
    require(type(reservation) is int and reservation > 0
            and type(selection["reservation_nano_usd"]) is int
            and selection["reservation_nano_usd"] == reservation, "Probe reservation differs")
    volumes = selection["volumes"]
    require(type(volumes) is dict and set(volumes) == set(ROOTS), "Three probe volume bindings required")
    checked_volumes = [_id(volumes[role], "vo") for role in ROOTS]
    require(len(set(checked_volumes)) == 3, "Probe volumes must be distinct")
    require(selection["gpu"] in ("L40S", "A100-40GB", "A100-80GB", "H100"),
            "Probe requires a single selected GPU capable of the static tensor floor")

    return volumes


def create(selection, request_sha256, effect, reservation):
    volumes = validate_deployment(selection, request_sha256, reservation)
    # Bind the entire release and the execution identity to the actual provider
    # bytes, including fields Modal does not have (OCI digest, workspace, cost).
    name = digest({"effect": effect, "deployment_sha256": digest(selection)})
    api = _sdk()
    argv=["/usr/bin/setpriv", "--reuid=10001", "--regid=10001", "--clear-groups",
                         "--no-new-privs", "/opt/venv/bin/python", "-I", "-B", "-c", guest_witness()]
    if request_sha256 == PARENT:
        anchor = Path(__file__).with_name("olmo_parent_anchor.py").read_bytes()
        require(sha256(anchor).hexdigest() == "c3077484397606a972f279748aba72c9e5b78e227526a9db6d87e55e9805bad1", "OLMo original parent command changed")
        argv.extend(["-c", anchor.decode("ascii")])
    else:
        argv.extend(["/opt/checks/inspect_olmo_worker_v1.py",
                         "inspect", "--prepared", "/inputs/olmo", "--asset-root", ROOTS["assets"],
                         "--scratch-root", ROOTS["scratch"], "--publication-root", ROOTS["publication"]])
    definition = api.Sandbox(
        name=name, image_id=selection["image_id"], timeout_secs=selection["timeout_seconds"], runtime="gvisor",
        entrypoint_args=argv,
        resources=api.Resources(milli_cpu=selection["cpu_milli"], milli_cpu_max=selection["cpu_milli"],
                                memory_mb=selection["memory_mib"], memory_mb_max=selection["memory_mib"],
                                gpu_config=api.GPUConfig(gpu_type=selection["gpu"], count=1)),
        volume_mounts=[api.VolumeMount(volume_id=volumes[role], mount_path=path,
                                       read_only=role == "assets" or request_sha256 == PARENT, allow_background_commits=False)
                       for role, path in ROOTS.items()],
        include_oidc_identity_token=False,
        network_access=api.NetworkAccess(network_access_type=api.NetworkAccess.NetworkAccessType.BLOCKED),
    )
    return api.SandboxCreateRequest(app_id=selection["app_id"], definition=definition).SerializeToString(
        deterministic=True)
