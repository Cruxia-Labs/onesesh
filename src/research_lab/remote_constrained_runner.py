"""Closed shared lifecycle for two fixed private numerical worker entrypoints.

Only installed structural/evaluation facades select a job kind. No caller-supplied
commands, executables, modules, callbacks or report providers are accepted.
Exclusive invocation reservation consumes incomplete and uncertain work forever;
only complete retained success is readable without another engine call.
"""
from __future__ import annotations

import os
import re
import uuid

from .contracts import ContractError, canonical_json, digest


def _adapter(kind):
    # Literal imports and entrypoints are reviewed code, never capsule content.
    if kind == "structural_v1":
        from . import remote_verifier_runner as module
        return module, module.RemoteVerifierRunner, "research_lab.backends.remote_verify_worker", "research-lab-verifier-"
    if kind == "evaluation_v1":
        from . import remote_evaluation_runner as module
        return module, module.RemoteEvaluationRunner, "research_lab.backends.remote_evaluation_worker", "research-lab-evaluation-"
    raise ContractError("Unknown fixed constrained worker")


def _selection(kind, selected):
    if kind == "structural_v1":
        return dict(checkpoint_name=selected)
    if kind == "evaluation_v1" and selected is None:
        return dict(kind="remote-evaluation-invocation/v1")
    raise ContractError("Unknown fixed constrained selection")


def _sync_directory(path):
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _persist(module, path, blob):
    module._write(path, blob)
    _sync_directory(path.parent)


def created(kind, row, profile, capsule, name, nonce, image_env):
    module, runner_class, worker, prefix = _adapter(kind)
    module._need(re.fullmatch("[0-9a-f]{64}", row["Id"]) is not None and row["Name"] == "/" + name and row["Image"] == profile["image_id"])
    config, host = row["Config"], row["HostConfig"]
    module._need(config["User"] == "10001:10001" and config["Entrypoint"] == [module.PYTHON]
          and config["Cmd"] == ["-I", "-B", "-m", worker, "--capsule", "/capsule"]
          and config.get("WorkingDir") == "/tmp" and config.get("Tty") is False and not config.get("OpenStdin"))
    module._need(config.get("Labels", {}).get("research-lab.verifier-invocation") == nonce
          and config["Labels"].get("research-lab.verifier-profile") == digest(profile))
    module._need(module._env(config["Env"]) == {**image_env, **module.CHILD_ENV})
    module._need(not config.get("Volumes") and not config.get("Healthcheck") and not config.get("OnBuild"))
    module._need(host["NetworkMode"] == "none" and host["ReadonlyRootfs"] is True and host.get("Privileged") is False
          and host.get("CapAdd") in (None, []) and host["CapDrop"] == ["ALL"]
          and host["SecurityOpt"] in (["no-new-privileges"], ["no-new-privileges:true"]))
    module._need(host["Memory"] == profile["limits"]["memory_bytes"] and host["MemorySwap"] == host["Memory"]
          and host["NanoCpus"] == 2_000_000_000 and host["PidsLimit"] == 128)
    module._need(host["RestartPolicy"] == {"Name": "no", "MaximumRetryCount": 0} and host["AutoRemove"] is False)
    module._need(host["LogConfig"] == {"Type": "none", "Config": {}})
    module._need(host.get("PidMode", "") == "" and host.get("IpcMode") == "private"
          and not host.get("Devices") and not host.get("DeviceRequests") and not host.get("VolumesFrom")
          and not host.get("PortBindings") and not host.get("Links"))
    module._need(host["Ulimits"] == [{"Name": "core", "Hard": 0, "Soft": 0}])
    module._need(host["Tmpfs"] == {"/tmp": "rw,noexec,nosuid,nodev,size=134217728,mode=0700,uid=10001,gid=10001"})
    mounts = row["Mounts"]
    binds = [m for m in mounts if m["Type"] == "bind"]
    module._need(len(binds) == 1 and binds[0]["Source"] == str(capsule) and binds[0]["Destination"] == "/capsule"
          and binds[0]["RW"] is False and binds[0].get("Propagation") == "rprivate")
    module._need(all(m["Type"] == "bind" or (m["Type"] == "tmpfs" and m["Destination"] == "/tmp") for m in mounts))
    return row["Id"]



def retained_success(kind, attempt, profile, snapshot, identity, selected, invocation_key):
    """Historical terminal evidence only: no engine calls, writes or refresh.

    The trusted private spool is not worker-controlled. Absence, partial writes
    and all non-success outcomes stay consumed/refused, never reconstructed from
    a report alone. Current effect/parent authority is the catalog's concern.
    """
    module, runner_class, worker, prefix = _adapter(kind)
    directory = module._private_directory(attempt)
    cli_directory = module._private_directory(attempt / "docker-config")
    membership = {"docker-config", "capsule", "INTENT.json", "CREATED.json", "REPORT.json", "OUTCOME.json"}
    module._need(set(os.listdir(attempt)) == membership and not os.listdir(attempt / "docker-config"))
    retained = {name: module._read(attempt / name, module.STDOUT_LIMIT, uid=0, mode=0o600)
                for name in ("INTENT.json", "CREATED.json", "REPORT.json", "OUTCOME.json")}
    intent, created, outcome = (module._json(retained[name]) for name in ("INTENT.json", "CREATED.json", "OUTCOME.json"))
    intent_fields = {"schema_version", "invocation", "invocation_key", "name", "image_id", "profile_sha256",
                     "capsule_sha256", "snapshot_sha256", "retry_authorized",
                     *({"checkpoint_name"} if kind == "structural_v1" else {"kind"})}
    module._keys(intent, intent_fields)
    module._need(type(intent["schema_version"]) is int and intent["schema_version"] == 1
          and type(intent["invocation"]) is str and re.fullmatch("[0-9a-f]{32}", intent["invocation"]) is not None)
    module._need(intent["name"] == prefix + intent["invocation"]
          and intent["invocation_key"] == invocation_key == attempt.name
          and intent["profile_sha256"] == digest(profile) and intent["image_id"] == profile["image_id"]
          and intent["snapshot_sha256"] == identity
          and _selection(kind, selected) == {key: intent[key] for key in _selection(kind, selected)}
          and intent["retry_authorized"] is False)
    module._hex(intent["capsule_sha256"])
    module._keys(created, {"container_id", "inspected"})
    module._hex(created["container_id"])
    module._need(created["inspected"] is True)
    module._keys(outcome, intent_fields | {"container_id", "start_attempted", "stopped_observed", "observed_state", "phase", "outcome"})
    module._need({key: outcome[key] for key in intent_fields} == intent
          and type(outcome["schema_version"]) is int
          and outcome["retry_authorized"] is False
          and outcome["container_id"] == created["container_id"]
          and outcome["start_attempted"] is True and outcome["stopped_observed"] is True
          and outcome["outcome"] == "verified_terminal" and outcome["phase"] == "complete")
    state = outcome["observed_state"]
    module._keys(state, {"Status", "Running", "Pid", "ExitCode", "OOMKilled"})
    module._need(state["Status"] == "exited" and state["Running"] is False and state["OOMKilled"] is False
          and type(state["Pid"]) is int and state["Pid"] == 0
          and type(state["ExitCode"]) is int and state["ExitCode"] == 0)
    capsule = attempt / "capsule"
    raw_capsule = module._read(capsule / "capsule.json", module.STDOUT_LIMIT, uid=10001, mode=0o400)
    module._need(module._sha(raw_capsule) == intent["capsule_sha256"])
    loaded = module._load_capsule(capsule)
    module._need(loaded[0] == profile and loaded[2:] == (identity, selected))
    report = module._report(retained["REPORT.json"], profile, snapshot, identity, selected)
    # Reuse remains current byte/source consistency, not newly run numerics or
    # a new observation of the terminal container. Do not invoke Docker here.
    module._need(profile["source_sha256"] == runner_class.source_fingerprints())
    module._need(module._load_capsule(capsule) == loaded
          and module._read(capsule / "capsule.json", module.STDOUT_LIMIT, uid=10001, mode=0o400) == raw_capsule)
    module._need(all(module._read(attempt / name, module.STDOUT_LIMIT, uid=0, mode=0o600) == raw for name, raw in retained.items()))
    module._need(set(os.listdir(attempt)) == membership and not os.listdir(attempt / "docker-config")
          and module._private_directory(attempt) == directory and module._private_directory(attempt / "docker-config") == cli_directory)
    return report


def run(kind, instance, snapshot, *, expected_snapshot_sha256, checkpoint_name=None):
    module, runner_class, worker, prefix = _adapter(kind)
    module._need(type(instance) is runner_class)
    profile = runner_class.profile(instance)
    module._need(profile["source_sha256"] == runner_class.source_fingerprints())
    module._hex(expected_snapshot_sha256)
    if kind == "structural_v1":
        module._checkpoint(checkpoint_name)
    else:
        module._need(checkpoint_name is None)
    snapshot, actual = module._snapshot(snapshot)
    module._need(actual == expected_snapshot_sha256)
    root = module._host(profile)
    # Exclusive deterministic reservation: even an uncertain prior create or
    # start consumes this identity. Only a complete retained success can be
    # read again; no branch automatically reruns numerical verification.
    invocation_key = digest(dict(schema_version=1, profile_sha256=digest(profile),
                                 snapshot_sha256=actual, **_selection(kind, checkpoint_name)))
    attempt = root / invocation_key
    try:
        attempt.mkdir(mode=0o700)
    except FileExistsError:
        return retained_success(kind, attempt, profile, snapshot, actual, checkpoint_name, invocation_key)
    # Persist consumption before any possible container effect. A failed fsync
    # refuses this in-process attempt; it never falls through to engine work.
    _sync_directory(root)
    nonce = uuid.uuid4().hex
    config = attempt / "docker-config"
    config.mkdir(mode=0o700)
    capsule = attempt / "capsule"
    capsule_sha = module._capsule(capsule, profile, snapshot, actual, checkpoint_name)
    _sync_directory(capsule)
    name = prefix + nonce
    intent = dict(schema_version=1, invocation=nonce, invocation_key=invocation_key, name=name, image_id=profile["image_id"],
        profile_sha256=digest(profile), capsule_sha256=capsule_sha, snapshot_sha256=actual,
        **_selection(kind, checkpoint_name), retry_authorized=False)
    _persist(module, attempt / "INTENT.json", canonical_json(intent))
    identifier, started, terminal, outcome = None, False, False, "refused_before_start"
    last_state, phase = None, "image_inspection"
    try:
        image = module._inspect(config, "image", profile["image_id"])
        module._image(image, profile)
        args = ["container", "create", "--pull=never", "--name", name,
            "--label", "research-lab.verifier-invocation=" + nonce,
            "--label", "research-lab.verifier-profile=" + digest(profile),
            "--user", "10001:10001", "--network", "none", "--read-only", "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges", "--memory", str(profile["limits"]["memory_bytes"]),
            "--memory-swap", str(profile["limits"]["memory_bytes"]), "--cpus", "2", "--pids-limit", "128",
            "--ulimit", "core=0:0", "--restart", "no", "--log-driver", "none", "--ipc", "private", "--workdir", "/tmp",
            "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=134217728,mode=0700,uid=10001,gid=10001",
            "--mount", "type=bind,source=" + str(capsule) + ",target=/capsule,readonly,bind-propagation=rprivate",
            "--entrypoint", module.PYTHON]
        for key, value in module.CHILD_ENV.items():
            args.extend(["--env", key + "=" + value])
        args.extend([profile["image_id"], "-I", "-B", "-m", worker, "--capsule", "/capsule"])
        outcome = "create_or_identity_unknown"
        phase = "create"
        code, blob, _ = module._docker(config, args)
        module._need(code == 0 and re.fullmatch(b"[0-9a-f]{64}\n?", blob) is not None)
        identifier = blob.decode().strip()
        outcome, phase = "created_not_started", "created_inspection"
        created = module._inspect(config, "container", identifier)
        module._need(module._created(created, profile, capsule, name, nonce, module._env(image["Config"].get("Env", []))) == identifier)
        module._need(created["State"]["Status"] == "created" and created["State"]["Running"] is False
              and type(created["State"]["Pid"]) is int and created["State"]["Pid"] == 0)
        _persist(module, attempt / "CREATED.json", canonical_json(dict(container_id=identifier, inspected=True)))
        started = True  # start may commit even when the CLI never returns.
        outcome, phase = "start_or_terminal_unknown", "start_attach"
        code, blob, stderr = module._docker(config, ["container", "start", "--attach", identifier], timeout=profile["limits"]["wall_seconds"])
        phase = "terminal_inspection"
        row = module._inspect(config, "container", identifier)
        module._need(row["Id"] == identifier)
        last_state = {key: row["State"][key] for key in ("Status", "Running", "Pid", "ExitCode", "OOMKilled")}
        terminal = (row["State"]["Running"] is False and type(row["State"]["Pid"]) is int
                    and row["State"]["Pid"] == 0 and row["State"]["Status"] == "exited")
        module._need(terminal)
        outcome = "terminal_failed"
        module._need(type(code) is int and code == 0 and type(row["State"]["ExitCode"]) is int
              and row["State"]["ExitCode"] == 0 and row["State"]["OOMKilled"] is False)
        outcome, phase = "terminal_output_rejected", "source_recheck"
        module._need(not stderr)
        module._need(profile["source_sha256"] == runner_class.source_fingerprints() and runner_class.profile(instance) == profile)
        module._need(module._host(profile) == root)
        phase = "capsule_recheck"
        loaded = module._load_capsule(capsule)
        module._need(loaded[0] == profile and loaded[2:] == (actual, checkpoint_name))
        phase = "report_validation"
        report = module._report(blob, profile, snapshot, actual, checkpoint_name)
        _persist(module, attempt / "REPORT.json", canonical_json(report))
        outcome, phase = "verified_terminal", "complete"
        return report
    finally:
        if identifier is not None and started and not terminal:
            # The CLI's death is not container termination. Never remove it.
            try:
                module._docker(config, ["container", "kill", "--signal", "KILL", identifier])
                row = module._inspect(config, "container", identifier)
                module._need(row["Id"] == identifier)
                last_state = {key: row["State"][key] for key in ("Status", "Running", "Pid", "ExitCode", "OOMKilled")}
                terminal = (row["Id"] == identifier and row["State"]["Running"] is False
                            and type(row["State"]["Pid"]) is int and row["State"]["Pid"] == 0
                            and row["State"]["Status"] == "exited")
                if terminal:
                    outcome = "stopped_after_uncertain_start"
            except Exception:
                terminal = False
        _persist(module, attempt / "OUTCOME.json", canonical_json(dict(intent, container_id=identifier,
            start_attempted=started, stopped_observed=terminal, observed_state=last_state,
            phase=phase, outcome=outcome, retry_authorized=False)))
