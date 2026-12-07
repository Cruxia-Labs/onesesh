"""Owner-occurrence fence inside the original atomic provider claim."""
import hashlib
import json
from pathlib import Path

from .contracts import canonical_json, digest, require, require_digest
from .human_followups_v1 import OCCURRENCE
from .human_inbox_v2 import HumanInboxV2, BINDING, ACK
from .human_sessions_v1 import _identifier
from .investigator_remote_tools import InvestigatorRemoteTools, RemoteTypedProviderExecutor
from .provider_execution import ProviderExecutor

RELEASE = "onesesh.provider.release.v1:"


class _DispatchView(ProviderExecutor):
    """Per-dispatch immutable-selection view; original grant/receipt identity."""
    def __init__(self, owner):
        super().__init__(owner.runtime, transport=owner.provider.transport,
                         credential_reader=owner.provider.credential_reader)
        self.store = owner.provider.store
        self.owner = owner

    @staticmethod
    def source_fingerprints():
        # Existing policy/spec identity remains pinned to its original consumer.
        return InvestigatorRemoteTools.source_fingerprints()

    def _bound(self, c, binding, *, queued=False):
        result = super()._bound(c, binding, queued=queued)
        self.owner._guard(c, binding)
        return result


class OneSeshProvider:
    def __init__(self, provider, *, release_id, release_sha256):
        require(type(provider) is RemoteTypedProviderExecutor, "Exact remote provider executor required")
        _identifier(release_id, "release_id")
        require_digest(release_sha256)
        self.provider, self.runtime = provider, provider.runtime
        self.release_id, self.release_sha256 = release_id, release_sha256

    @staticmethod
    def source_fingerprints():
        return {**HumanInboxV2.source_fingerprints(), "onesesh_provider_v1.py":
                hashlib.sha256(Path(__file__).read_bytes()).hexdigest()}

    @staticmethod
    def install_release(provider, release_id, *, source_sha256, inbox_release_id,
                        inbox_release_sha256, expected_head, command_id):
        require(type(provider) is RemoteTypedProviderExecutor, "Exact remote executor required")
        _identifier(release_id, "release_id")
        _identifier(command_id, "command_id")
        require_digest(expected_head)
        body = dict(schema_version=1, release_id=release_id, source_sha256=source_sha256,
                    inbox_release_id=inbox_release_id, inbox_release_sha256=inbox_release_sha256)
        def action(c):
            require(source_sha256 == OneSeshProvider.source_fingerprints(), "Exact provider extension source pins required")
            HumanInboxV2(provider.store)._release(c, inbox_release_id, inbox_release_sha256)
            old = provider.runtime._meta(c, RELEASE + release_id)
            require(old is None or old == body, "Immutable provider extension release required")
            c.execute("INSERT OR IGNORE INTO meta VALUES(?,?)", (RELEASE + release_id, canonical_json(body).decode()))
            return dict(release_id=release_id, release_sha256=digest(body), dispatch_authorized=False)
        return provider.runtime._mutate("onesesh_provider.release_installed", body, action,
                                        expected_head=expected_head, command_id=command_id)

    def _release(self, c):
        release = self.runtime._meta(c, RELEASE + self.release_id)
        require(release is not None and digest(release) == self.release_sha256
                and release["source_sha256"] == self.source_fingerprints(), "Provider extension release missing or changed")
        inbox_release = HumanInboxV2(self.provider.store)._release(c, release["inbox_release_id"], release["inbox_release_sha256"])
        return release, inbox_release

    def _guard(self, c, provider_binding):
        release, inbox_release = self._release(c)
        store = self.provider.store
        state, _ = store._load(c, provider_binding["session_id"])
        store._provider_history(c, state)
        pending = state["pending_provider"]
        require(pending is not None, "Prepared request required")
        request_state, _ = store._proposal_state(c, state["session_id"], pending["request_session_version"])
        occurrences = {}
        for row in c.execute("SELECT value FROM meta WHERE substr(key,1,?)=?", (len(OCCURRENCE), OCCURRENCE)):
            occurrence = json.loads(row[0])
            if occurrence["destination_id"] == state["session_id"] and occurrence["inserted_version"] <= request_state["version"]:
                occurrences[occurrence["item_id"]] = occurrence
        # Every source marker in the actual private request needs a real sidecar.
        marked = []
        for turn in request_state["conversation"]["turns"]:
            if turn.get("role") != "user" or not isinstance(turn.get("content"), str):
                continue
            try:
                envelope = json.loads(turn["content"])
            except ValueError:
                continue
            if isinstance(envelope, dict) and envelope.get("kind") == "owner_followup_v1":
                marked.append(envelope.get("item_id"))
        require(len(marked) == len(set(marked)) and set(marked) == set(occurrences), "Owner occurrence inventory mismatch")
        inbox = HumanInboxV2(store)
        for item_id, occurrence in occurrences.items():
            checked, turn = inbox._occurrence(c, item_id, inbox_release)
            require(checked == occurrence and request_state["conversation"]["turns"][occurrence["turn_index"]] == turn,
                    "Owner occurrence changed in request")
            binding = self.runtime._meta(c, BINDING + item_id)
            require(binding is not None and binding["occurrence_sha256"] == digest(occurrence)
                    and binding["destination_id"] == state["session_id"]
                    and binding["release_id"] == release["inbox_release_id"]
                    and binding["release_sha256"] == release["inbox_release_sha256"], "Owner input lacks exact inbox binding")
            if binding["execution_id"] == provider_binding["execution_id"]:
                require(binding["attempt_id"] == provider_binding["attempt_id"]
                        and binding["request_sha256"] == provider_binding["request_sha256"]
                        and binding["destination_version"] == pending["request_session_version"], "Owner input bound to another request")
                continue
            ack = self.runtime._meta(c, ACK + item_id)
            require(ack is not None and ack["outcome_id"] in state["observed_outcomes"]
                    and ack["execution_id"] == binding["execution_id"] and ack["attempt_id"] == binding["attempt_id"],
                    "Earlier owner input is not acknowledged")
            outcome = c.execute("SELECT * FROM outcomes WHERE id=?", (ack["outcome_id"],)).fetchone()
            run = self.runtime._row(c, "executions", binding["execution_id"])
            attempt = self.runtime._row(c, "attempts", binding["attempt_id"])
            spec = json.loads(c.execute("SELECT body FROM specifications WHERE id=?", (run["spec_id"],)).fetchone()[0])
            require(outcome is not None and outcome["status"] in {"completed", "refused"}
                    and outcome["attempt_id"] == attempt["id"] and attempt["execution_id"] == run["id"]
                    and not run["needs_reconciliation"] and spec["request_sha256"] == binding["request_sha256"]
                    and spec["session_version"] == binding["destination_version"], "Earlier input acknowledgement is no longer valid")

    def prepare(self, *args, **kwargs):
        with self.runtime._read() as c:
            self._release(c)
        return self.provider.prepare(*args, **kwargs)

    def dispatch(self, execution_id, *, policy_sha256, allow_send=False):
        # _bound is called by the original writer-local _ClaimRuntime validator.
        return _DispatchView(self).dispatch(execution_id, policy_sha256=policy_sha256, allow_send=allow_send)

    def collect(self, execution_id):
        # Recovery/collection must remain available without a new send admission.
        return self.provider.collect(execution_id)
