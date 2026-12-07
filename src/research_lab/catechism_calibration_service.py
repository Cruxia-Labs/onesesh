"""Private Linux entry point for the single selected calibration sender."""
import asyncio
from contextlib import redirect_stderr, redirect_stdout
import json
import os
from pathlib import Path
import stat
import sys
import time

from . import catechism_calibration_sender as sender
from . import rust_modal_sandbox_bootstrap_v2 as bootstrap
from . import rust_modal_sandbox_rpc_v1 as rpc
from . import rust_modal_sidecar_v1 as custody
from . import rust_systemd_identity_v2 as identity
from .rust_modal_sandbox_sidecar_v2 import serve_selected


SCHEMA = "catechism-calibration-sender-service/1"
SOCKET = "/run/research-lab-catechism-calibration/sender.sock"
MODULE = "research_lab.catechism_calibration_service"
READY = "catechism-calibration-peer-ready/1"
READY_REPLY = "catechism-calibration-peer-ready-result/1"


def select_config(raw, lower_pin):
    config = rpc.decode(raw, rpc.MAX_CONFIG)
    fields = {"schema", "socket_path", "journal_path", "systemd", "selection", "specification", "instrument", "request"}
    separate = config.get("schema") == "catechism-calibration-sender-service/2"
    if separate:
        fields.add("coordinator_bus_parents")
    rpc.need(rpc.record(config) == raw and set(config) == fields and (separate or config["schema"] == SCHEMA)
             and config["socket_path"] == SOCKET and rpc.digest(lower_pin))
    systemd = identity.systemd_selection(config["systemd"])
    if separate:
        parents = config["coordinator_bus_parents"]
        rpc.need(type(parents) is dict and set(parents) == {"run", "directory"})
        identity.systemd_selection(systemd | {"bus":systemd["bus"] | parents})
    executable = systemd["sidecar"]["executable"]["path"]
    rpc.need(systemd["sidecar"]["argv"] == [executable, "-I", "-B", "-m", MODULE, "3", "4", lower_pin])
    journal = Path(identity.absolute(config["journal_path"]))
    private_root = Path("/srv/research-lab-private")
    rpc.need(journal != private_root and journal.is_relative_to(private_root))
    selected = sender.select(rpc.record(config["selection"]), lower_pin,
                             **{key: rpc.record(config[key]) for key in ("specification", "instrument", "request")})
    return config, selected


class ServiceInputs:
    def __init__(self, controls, notify, lower_pin):
        self.controls, self.notify = controls, notify
        self.config_raw = controls[bootstrap._CONFIG]._raw
        self.selected, self.calibration = select_config(self.config_raw, lower_pin)

    def check(self):
        for descriptor in self.controls.values():
            descriptor.check()

    def private_credentials(self):
        self.check()
        return rpc.decode(self.controls[bootstrap._CREDENTIALS]._raw, 4096)


class ServiceReceiver(sender.CalibrationCreateReceiver):
    def __init__(self, prepared, selected, factory, manager, own, cancelled):
        path = prepared.selected["journal_path"]
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            rpc.need(os.readlink("/proc/self/fd/" + str(fd)) == path)
            super().__init__(prepared, selected, factory, manager, own, fd, cancelled)
        finally:
            os.close(fd)

    async def begin_frame(self, reader, peer):
        # Preparation verifies SO_PEERCRED then closes without a frame. The
        # paid coordinator may have a different PID after the policy handoff.
        selected = self.prepared.selected["systemd"]["daemon"]
        rpc.need(type(peer) is tuple and len(peer) == 3 and type(peer[0]) is int
                 and peer[0] > 0 and peer[1:] == (selected["uid"], selected["gid"]))
        async with asyncio.timeout(2):
            prefix = await reader.read(1)
        if not prefix:
            return None
        await self.require_peer(peer)
        return prefix

    async def exchange(self, raw):
        schema = rpc.decode(raw).get("schema")
        if schema == READY:
            self.check()
            query = rpc.decode(raw, 2048)
            ticket = rpc.decode(self.rpc.ticket_bytes)
            rpc.need(self.daemon is not None and self.peer is not None
                     and self.peer[0] == self.daemon.main_pid
                     and rpc.record(query) == raw
                     and set(query) == {"schema", "ticket_sha256", "config_sha256", "pid", "deadline_ns"}
                     and query["ticket_sha256"] == ticket["calibration_ticket_sha256"]
                     and query["config_sha256"] == self.config_sha256
                     and type(query["pid"]) is int and query["pid"] == self.peer[0]
                     and type(query["deadline_ns"]) is int
                     and 0 < query["deadline_ns"] - time.monotonic_ns() <= 30_000_000_000)
            return {"schema": READY_REPLY, "request_sha256": rpc.sha(raw)}
        if schema == sender.LOOKUP:
            return self.lookup(raw)
        if schema == "catechism-calibration-observer-query/1":
            from .catechism_calibration_observer import observe
            return await observe(self, raw)
        return await super().exchange(raw)

    @staticmethod
    def encode_reply(result):
        if result.get("schema") in (sender.RESULT, READY_REPLY):
            return rpc.record(result)
        from .catechism_calibration_observer import OBSERVATION
        rpc.need(result.get("schema") in (OBSERVATION, sender.LOOKUP_RESULT))
        raw = json.dumps(result, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                         allow_nan=False).encode("utf-8")
        rpc.need(0 < len(raw) <= 32 * 1024**2)
        return raw


def main():
    rpc.need(sys.platform == "linux" and sys.flags.isolated and sys.flags.dont_write_bytecode
             and not sys.flags.optimize and len(sys.argv) == 4 and sys.argv[1:3] == ["3", "4"]
             and rpc.digest(sys.argv[3]))
    controls, notify = bootstrap._capture_inputs()
    try:
        with redirect_stdout(custody._Quiet()), redirect_stderr(custody._Quiet()):
            rpc.need(controls[bootstrap._CONFIG].fd == 3 and controls[bootstrap._CREDENTIALS].fd == 4)
            prepared = ServiceInputs(controls, notify, sys.argv[3])
            service = prepared.selected["systemd"]["sidecar"]
            rpc.need(os.getuid() == os.geteuid() == service["uid"]
                     and os.getgid() == os.getegid() == service["gid"])
            executable = service["executable"]
            actual = Path("/proc/self/exe").resolve(strict=True)
            rpc.need(str(actual) == executable["path"] and stat.S_ISREG(actual.stat().st_mode)
                     and rpc.sha(actual.read_bytes()) == executable["sha256"])
            asyncio.run(serve_selected(prepared, prepared.calibration, ServiceReceiver))
    finally:
        for descriptor in controls.values():
            descriptor.close()


if __name__ == "__main__":
    main()
