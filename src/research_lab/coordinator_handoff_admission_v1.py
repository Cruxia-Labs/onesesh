"""Private handoff admission installation through the original authority API.

The external host publisher must qualify and seal its publication against the
actual waiting container. This module checks the closed joins and actual local
Linux namespace/socket facts; it cannot authenticate the host's qualification
from JSON alone. No provider, broker request, initializer, recovery or startup.
The future fixed launcher must persist its install intent before calling here,
retain uncertain outcomes, and never call again on an ambiguous return.
"""
import hashlib
import json
from pathlib import Path

from . import broker_endpoint_authority_v1 as original
from . import remote_verifier_broker_client_v2 as client
from . import runtime as runtime_module
from .contracts import canonical_json, digest, require, require_digest

PLAN_FIELDS = {"schema", "handoff_id", "coordinator_root", "expected_head", "admission_id", "previous_admission_id",
    "execute_new_requests", "command_id", "stable_binding", "source_sha256"}
SOURCE_NAMES = {"broker_endpoint_authority_v1.py", "remote_verifier_broker_client_v2.py", "runtime.py"}


def source_identity():
    return {Path(module.__file__).name: hashlib.sha256(Path(module.__file__).read_bytes()).hexdigest()
        for module in (original, client, runtime_module)}


def _closed(value, fields):
    require(type(value) is dict and set(value) == fields, "Closed private handoff record required")


def validate(plan, waiting, publication, *, expected_plan_sha256):
    """Inert except for original local Linux namespace/socket metadata checks."""
    require_digest(expected_plan_sha256)
    _closed(plan, PLAN_FIELDS)
    require(len(canonical_json(plan)) <= 65536 and digest(plan) == expected_plan_sha256,
        "Exact bounded handoff plan required")
    require(plan["schema"] == "coordinator-handoff-install-plan/1", "Handoff install schema required")
    root = plan["coordinator_root"]
    require(type(root) is str and Path(root).is_absolute() and str(Path(root)) == root
        and ".." not in Path(root).parts, "Literal canonical coordinator root required")
    for name in ("handoff_id", "admission_id", "command_id"):
        original._id(plan[name])
    if plan["previous_admission_id"] is not None:
        original._id(plan["previous_admission_id"])
    require(type(plan["execute_new_requests"]) is bool, "Exact execution authority boolean required")
    require_digest(plan["expected_head"])
    _closed(plan["source_sha256"], SOURCE_NAMES)
    require(plan["source_sha256"] == source_identity(), "Exact original handoff source identities required")
    binding = original._binding(plan["stable_binding"])
    _closed(waiting, {"schema", "handoff_id", "plan_sha256", "expected_head", "facts"})
    require(waiting["schema"] == "coordinator-handoff-waiting/1"
        and waiting["handoff_id"] == plan["handoff_id"]
        and waiting["plan_sha256"] == expected_plan_sha256
        and waiting["expected_head"] == plan["expected_head"], "Exact waiting handoff identity required")
    _closed(waiting["facts"], {"boot_id", "coordinator_pid", "shared_user", "socket_identity"})
    _closed(publication, {"schema", "handoff_id", "plan_sha256", "waiting_sha256",
        "admission", "admission_sha256"})
    require(publication["schema"] == "coordinator-handoff-admission/1"
        and publication["handoff_id"] == plan["handoff_id"]
        and publication["plan_sha256"] == expected_plan_sha256
        and publication["waiting_sha256"] == digest(waiting), "Admission must bind the exact waiting process")
    admission = publication["admission"]
    client._validate_admission(admission, publication["admission_sha256"],
        binding["socket_directory"], binding["expected_config_sha256"])
    expected = dict(boot_id=admission["boot_id"],
        coordinator_pid=admission["namespaces"]["coordinator_pid"],
        shared_user=admission["namespaces"]["shared_user"],
        socket_identity=admission["socket_identity"])
    require(waiting["facts"] == expected, "Admission changed waiting namespace/socket facts")
    # Original check enforces Linux UID10001, expiry, actual namespaces and
    # protected socket identity. It sends no bytes and performs no connection.
    client._check(admission, Path(binding["socket_directory"]) / client.SOCKET_NAME)
    return json.loads(canonical_json(plan)), json.loads(canonical_json(publication))


def install(runtime, plan, waiting, publication, *, expected_plan_sha256):
    """One original installation call; failures remain the launcher's obligation."""
    require(type(runtime) is runtime_module.Runtime, "Original selected Runtime required")
    plan, publication = validate(plan, waiting, publication, expected_plan_sha256=expected_plan_sha256)
    require(str(runtime.root) == plan["coordinator_root"] and runtime.root.resolve() == runtime.root,
        "Same canonical runtime mount required; an identical inert copy is not authority")
    with runtime._read() as connection:
        require(runtime._head(connection) == plan["expected_head"], "Handoff head changed before installation")
    authority = original.BrokerEndpointAuthority(runtime)
    result = authority.install(plan["admission_id"], publication["admission"],
        expected_admission_sha256=publication["admission_sha256"], stable_binding=plan["stable_binding"],
        previous_admission_id=plan["previous_admission_id"], execute_new_requests=plan["execute_new_requests"],
        expected_source_sha256=plan["source_sha256"]["broker_endpoint_authority_v1.py"],
        expected_head=plan["expected_head"], command_id=plan["command_id"])
    require(result.get("installed") is True and result.get("duplicate") is not True,
        "Fresh exact endpoint installation result required; inspect uncertainty privately")
    with runtime._read() as connection:
        retained = authority._retained(connection, plan["admission_id"])
        head = runtime._head(connection)
        require(retained["admission_sha256"] == publication["admission_sha256"]
            and retained["command_id"] == plan["command_id"]
            and retained["stable_binding"] == plan["stable_binding"], "Original retained installation must match")
    return dict(schema="coordinator-handoff-installed/1", handoff_id=plan["handoff_id"],
        plan_sha256=expected_plan_sha256, waiting_sha256=digest(waiting),
        publication_sha256=digest(publication), admission_id=plan["admission_id"],
        admission_sha256=publication["admission_sha256"], command_id=plan["command_id"], head=head,
        installed=True, startup_authorized=False)
