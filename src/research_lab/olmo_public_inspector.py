"""Build the enrolled public-path inspector request with the pinned Modal SDK."""
from hashlib import sha256
from pathlib import Path

from .contracts import digest, require, require_digest
from .modal_rpc import _sdk
from .olmo_probe_wire import PROBE, create


GUEST_SHA256 = "4852c1904ca78cc115ecf7ec6735ad0c84a9357990d9ea1cbf39d7e2a78faa9e"
MARKER_INPUT_SHA256 = "dbb70c041e7e856edb61ff375e8fe0c967067d9afdfd54f51bb876581da946d3"
CONTRACT = {"schema": "olmo-public-inspector-receipt-selection/1", "guest_sha256": GUEST_SHA256,
            "marker_input_sha256": MARKER_INPUT_SHA256}
VOLUMES = {"assets": "vo-rUknypf0Im1OWVqfFfZY5w", "scratch": "vo-h14q72ZmJsrI6Hop2AX2jJ",
           "publication": "vo-mbOLbUsq6xZI8Z17leEi8p"}


def selected_markers(release):
    deployment = release["deployment"]
    require(release["public_inspector_receipt"] == CONTRACT and deployment["request_sha256"] == PROBE
            and deployment["volumes"] == VOLUMES
            and deployment["image_manifest_sha256"] == "8839d8a3297580f5c30801690ba701256e8fed2b7198eb6016b4ff1466ece69d"
            and deployment["worker_release_sha256"] == "4d5a0b40353128cdee56952b49b18a4228d7ab9c8df08d1aa5ed7c5ecefdb2ef",
            "Public inspector release differs from the selected image, volumes or guest")
    pins = release["public_inspector_marker_sha256s"]
    require(isinstance(pins, dict) and set(pins) == {"scratch", "publication"},
            "Expected the two enrolled volume marker digests")
    markers = pins["scratch"], pins["publication"]
    for pin in markers:
        require_digest(pin)
    require(markers[0] != markers[1], "Volume marker digests must be distinct")
    return markers


def create_public_probe(deployment, effect, reservation, markers):
    request = _sdk().SandboxCreateRequest.FromString(create(deployment, PROBE, effect, reservation))
    source = Path(__file__).with_name("olmo_public_inspector_guest.py").read_bytes()
    require(sha256(source).hexdigest() == GUEST_SHA256, "Installed public inspector source changed")
    definition = request.definition
    args = definition.entrypoint_args
    del args[list(args).index("/opt/checks/inspect_olmo_worker_v1.py"):]
    args.extend(["-c", source.decode("ascii"), *markers])
    definition.name = digest({"schema": "olmo-public-inspector-candidate/1", "previous_name": definition.name,
                              "guest_sha256": GUEST_SHA256, "marker_input_sha256": MARKER_INPUT_SHA256})
    return request.SerializeToString(deterministic=True)
