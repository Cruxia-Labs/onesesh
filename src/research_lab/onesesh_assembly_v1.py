"""Same-graph discussion and plan-bound worker assembly, inert on construction.

Provisioning is explicit and prior. No new authority, session, listener, SDK,
queue or scientific work is created here. Startup/queue mounting is separate.
"""
import hashlib
import json
from pathlib import Path

from .contracts import canonical_json, digest, require, require_digest
from .coordinator_composition_v1 import CoordinatorComposition
from .human_inbox_v1 import HumanInbox
from .human_sessions_v1 import HumanSessionStore, _identifier
from .investigation_modes_v1 import _get as _mode_get
from .onesesh_composition_v2 import OneSeshCompositionV2, _Dispatch as _Discussion
from .onesesh_composition_v3 import (OneSeshCompositionV3, _Dispatch as _Worker,
                                     INTENT as WORKER_INTENT, ADMISSION as WORKER_ADMISSION)
from .provider_execution import EXECUTION_PREFIX

DISPATCH = "onesesh.role.dispatch.v1:"
CONFIGURATION = "onesesh.assembly.configuration.v1:"
PURPOSE = "onesesh.role.session.v1:"
DISCUSSION_TOOLS = frozenset({"evidence_lookup", "model_describe", "notebook_read", "notebook_append",
                              "run_status", "run_result", "experiment_result"})


def _worker_prepared(c, session_id):
    return any(json.loads(row[0])["session_id"] == session_id for row in c.execute(
        "SELECT value FROM meta WHERE substr(key,1,?)=?", (len(WORKER_INTENT), WORKER_INTENT)))


class _DiscussionDispatch(_Discussion):
    def __init__(self, assembly):
        super().__init__(assembly._conversation)
        self.assembly = assembly

    def _bound(self, c, binding, *, queued=False):
        result = super()._bound(c, binding, queued=queued)
        self.assembly._claim_role(c, binding, "discussion")
        return result


class _WorkerDispatch(_Worker):
    def __init__(self, assembly):
        super().__init__(assembly._worker)
        self.assembly = assembly

    def _bound(self, c, binding, *, queued=False):
        result = super()._bound(c, binding, queued=queued)
        self.assembly._claim_role(c, binding, "worker")
        return result


class OneSeshAssembly:
    __slots__ = ("_graph", "_conversation", "_worker", "_configuration_bytes", "_configuration_sha256")

    def __setattr__(self, name, value):
        raise AttributeError("Immutable assembly")

    def __init_subclass__(cls, **kwargs):
        raise TypeError("Closed assembly")

    @staticmethod
    def source_fingerprints():
        return {**OneSeshCompositionV3.source_fingerprints(), "onesesh_assembly_v1.py":
                hashlib.sha256(Path(__file__).read_bytes()).hexdigest()}

    def __init__(self, graph, *, configuration, expected_configuration_sha256):
        self._initialize(graph, configuration, expected_configuration_sha256)
        with graph.runtime._read() as c:
            self._validated(c)

    def _initialize(self, graph, configuration, expected_configuration_sha256):
        require(not hasattr(self, "_configuration_bytes"), "Assembly cannot be reinitialized")
        require(type(graph) is CoordinatorComposition, "Genuine same-runtime graph required")
        require_digest(expected_configuration_sha256)
        require(type(configuration) is dict, "Explicit assembly configuration required")
        raw = canonical_json(configuration)
        require(len(raw) <= 1024**2 and digest(configuration) == expected_configuration_sha256,
                "Exact bounded assembly configuration required")
        config = json.loads(raw)
        require(set(config) == {"schema", "human_session_id", "discussion_session_id", "worker_session_ids",
                                "conversation_release", "worker_release", "source_sha256"}
                and config["schema"] == "onesesh-assembly/v1", "Closed assembly configuration required")
        for key in ("human_session_id", "discussion_session_id"):
            _identifier(config[key], key)
        ids = config["worker_session_ids"]
        require(type(ids) is list and 1 <= len(ids) <= 128 and all(type(x) is str for x in ids)
                and len(set(ids)) == len(ids) and config["discussion_session_id"] not in ids,
                "Distinct explicitly assigned investigator purposes required")
        for item in ids:
            _identifier(item, "worker_session_id")
        for key in ("conversation_release", "worker_release"):
            row = config[key]
            require(type(row) is dict and set(row) == {"release_id", "release_sha256"}, "Exact installed release identity required")
            _identifier(row["release_id"], "release_id")
            require_digest(row["release_sha256"])
        conversation = OneSeshCompositionV2(graph, **config["conversation_release"])
        worker = OneSeshCompositionV3(conversation, **config["worker_release"])
        for name, value in dict(_graph=graph, _conversation=conversation, _worker=worker,
                                _configuration_bytes=raw, _configuration_sha256=expected_configuration_sha256).items():
            object.__setattr__(self, name, value)

    @staticmethod
    def install_configuration(graph, *, configuration, expected_configuration_sha256, expected_head, command_id):
        """Explicit owner provisioning only; never called by construction/reads."""
        require_digest(expected_head)
        _identifier(command_id, "command_id")
        candidate = object.__new__(OneSeshAssembly)
        candidate._initialize(graph, configuration, expected_configuration_sha256)
        runtime = graph.runtime
        def action(c):
            config = candidate._validated(c, installed=False)
            old = runtime._meta(c, CONFIGURATION + expected_configuration_sha256)
            require(old in (None, config), "Immutable assembly configuration required")
            for session_id in [config["discussion_session_id"], *config["worker_session_ids"]]:
                role = dict(session_id=session_id, human_session_id=config["human_session_id"], purpose=candidate._purpose(session_id))
                prior = runtime._meta(c, PURPOSE + session_id)
                require(prior in (None, role), "Investigator purpose cannot be changed; use a new session")
                if prior is None:
                    state, _ = graph.investigators._load(c, session_id)
                    require(state["version"] == 1 and state["pending_provider"] is None
                            and c.execute("SELECT 1 FROM executions WHERE investigator_id=? LIMIT 1", (session_id,)).fetchone() is None
                            and not _worker_prepared(c, session_id),
                            "Purpose assignment requires a fresh never-prepared investigator")
                c.execute("INSERT OR IGNORE INTO meta VALUES(?,?)", (PURPOSE + session_id, canonical_json(role).decode()))
            c.execute("INSERT OR IGNORE INTO meta VALUES(?,?)", (CONFIGURATION + expected_configuration_sha256, canonical_json(config).decode()))
            return dict(configuration_sha256=expected_configuration_sha256, dispatch_authorized=False)
        return runtime._mutate("onesesh.assembly.installed.v1", dict(configuration_sha256=expected_configuration_sha256),
                               action, expected_head=expected_head, command_id=command_id)

    def configuration(self):
        return json.loads(self._configuration_bytes)

    def _purpose(self, session_id):
        config = self.configuration()
        if session_id == config["discussion_session_id"]:
            return "discussion"
        require(session_id in config["worker_session_ids"], "Investigator has no configured assembly purpose")
        return "worker"

    def _validated(self, c, *, installed=True):
        config = self.configuration()
        require(digest(config) == self._configuration_sha256 and config["source_sha256"] == self.source_fingerprints(),
                "Assembly source or configuration changed")
        if installed:
            require(self._graph.runtime._meta(c, CONFIGURATION + self._configuration_sha256) == config,
                    "Explicit installed assembly configuration required")
        release = self._conversation._validated(c)
        self._worker._validated(c)
        HumanSessionStore(self._graph.runtime)._load(c, config["human_session_id"])
        for session_id in [config["discussion_session_id"], *config["worker_session_ids"]]:
            if installed:
                require(self._graph.runtime._meta(c, PURPOSE + session_id) == dict(session_id=session_id,
                        human_session_id=config["human_session_id"], purpose=self._purpose(session_id)),
                        "Immutable investigator purpose changed")
            self._graph.investigators._load(c, session_id)
            item_id = self._conversation._owner(c, session_id, release)
            item = HumanInbox(self._graph.runtime)._load(c, item_id)
            require(item["source"]["session_id"] == config["human_session_id"], "Investigator belongs to another human session")
            if session_id == config["discussion_session_id"]:
                state, _ = self._graph.investigators._load(c, session_id)
                scope = self._graph.investigators._scope(c, state)
                require(set(scope["tools"]) <= DISCUSSION_TOOLS and scope["approved_specifications"] == [],
                        "Discussion scope cannot authorize experiments or training")
        return config

    def _claim_role(self, c, binding, expected):
        self._validated(c)
        role = self._purpose(binding["session_id"])
        require(role == expected, "Provider claim purpose differs")
        if role == "discussion":
            require(_mode_get(c, "binding:" + binding["execution_id"]) is None
                    and self._graph.runtime._meta(c, WORKER_ADMISSION + binding["execution_id"]) is None
                    and not _worker_prepared(c, binding["session_id"]),
                    "Discussion cannot claim worker-bound work")
        proof = dict(configuration_sha256=self._configuration_sha256, purpose=role,
                     session_id=binding["session_id"], execution_id=binding["execution_id"], attempt_id=binding["attempt_id"])
        require(self._graph.runtime._meta(c, DISPATCH + binding["execution_id"]) is None, "Role claim already recorded")
        c.execute("INSERT INTO meta VALUES(?,?)", (DISPATCH + binding["execution_id"], canonical_json(proof).decode()))

    def prepare_discussion(self, session_id, policy_id, **arguments):
        with self._graph.runtime._read() as c:
            self._validated(c)
            require(self._purpose(session_id) == "discussion", "Discussion session required")
        return self._conversation.prepare(session_id, policy_id, **arguments)

    def prepare_worker(self, session_id, policy_id, **arguments):
        with self._graph.runtime._read() as c:
            self._validated(c)
            require(self._purpose(session_id) == "worker", "Worker session required")
        return self._worker.prepare(session_id, policy_id, **arguments)

    def _execution_purpose(self, execution_id):
        with self._graph.runtime._read() as c:
            binding = self._graph.runtime._meta(c, EXECUTION_PREFIX + execution_id)
            require(binding is not None, "Known provider execution required")
            config = self.configuration()
            role = self._purpose(binding["session_id"])
            require(self._graph.runtime._meta(c, CONFIGURATION + self._configuration_sha256) == config
                    and self._graph.runtime._meta(c, PURPOSE + binding["session_id"]) == dict(
                        session_id=binding["session_id"], human_session_id=config["human_session_id"], purpose=role),
                    "Historical assembly purpose changed")
            return role

    def dispatch(self, execution_id, *, policy_sha256, allow_send=False):
        # Rechecked and recorded inside the actual original claim transaction.
        cls = _DiscussionDispatch if self._execution_purpose(execution_id) == "discussion" else _WorkerDispatch
        return cls(self).dispatch(execution_id, policy_sha256=policy_sha256, allow_send=allow_send)

    def collect(self, execution_id):
        # Committed collection does not depend on current mode/source admission.
        self._execution_purpose(execution_id)
        return self._graph.provider.collect(execution_id)
