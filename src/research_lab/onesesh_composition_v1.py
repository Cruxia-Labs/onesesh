"""Pinned 1sesh owner-continuation facade over the genuine coordinator graph."""
import hashlib
import json
from pathlib import Path

from .contracts import canonical_json, digest, require, require_digest
from .coordinator_composition_v1 import CoordinatorComposition
from .human_followups_v1 import HumanFollowups, OCCURRENCE
from .human_inbox_v2 import HumanInboxV2
from .human_sessions_v1 import _identifier
from .onesesh_provider_v1 import OneSeshProvider, _DispatchView

RELEASE = "onesesh.composition.release.v1:"
DISPATCH = "onesesh.composition.dispatch.v1:"


class _CompositionDispatch(_DispatchView):
    def __init__(self, composition):
        super().__init__(composition._provider())
        self.composition = composition

    def _bound(self, c, binding, *, queued=False):
        result = super()._bound(c, binding, queued=queued)
        release = self.composition._validated(c)
        # This method is reached by the original writer-local claim validator.
        occurrence_ids = self.composition._occurrences(c, binding["session_id"], binding["request_session_version"])
        require(occurrence_ids, "Initial typed-question dispatch is not qualified by this facade")
        provenance = dict(schema_version=1, execution_id=binding["execution_id"], attempt_id=binding["attempt_id"],
            request_sha256=binding["request_sha256"], composition_release_id=release["release_id"],
            composition_release_sha256=digest(release), provider_release_id=release["provider_release_id"],
            provider_release_sha256=release["provider_release_sha256"], graph_binding_sha256=release["graph_binding_sha256"],
            occurrence_ids=occurrence_ids)
        old = self.runtime._meta(c, DISPATCH + binding["execution_id"])
        require(old is None or old == provenance, "Dispatch extension provenance cannot change")
        c.execute("INSERT OR IGNORE INTO meta VALUES(?,?)", (DISPATCH + binding["execution_id"], canonical_json(provenance).decode()))
        return result


class OneSeshComposition:
    __slots__ = ("_graph", "_release_id", "_release_sha256")

    def __setattr__(self, name, value):
        raise AttributeError("1sesh composition is immutable")

    def __init_subclass__(cls, **kwargs):
        raise TypeError("1sesh composition does not support subclasses")

    def __init__(self, graph, *, release_id, release_sha256):
        require(type(graph) is CoordinatorComposition, "Genuine coordinator composition required")
        _identifier(release_id, "release_id")
        require_digest(release_sha256)
        graph.binding()
        object.__setattr__(self, "_graph", graph)
        object.__setattr__(self, "_release_id", release_id)
        object.__setattr__(self, "_release_sha256", release_sha256)

    @staticmethod
    def source_fingerprints():
        root = Path(__file__).resolve().parent
        return {**OneSeshProvider.source_fingerprints(), **{
            name: hashlib.sha256((root / name).read_bytes()).hexdigest()
            for name in ("coordinator_composition_v1.py", "onesesh_composition_v1.py")}}

    @staticmethod
    def install_release(graph, release_id, *, source_sha256, provider_release_id,
                        provider_release_sha256, expected_head, command_id):
        require(type(graph) is CoordinatorComposition, "Genuine coordinator composition required")
        _identifier(release_id, "release_id")
        _identifier(command_id, "command_id")
        require_digest(expected_head)
        body = dict(schema_version=1, release_id=release_id, source_sha256=source_sha256,
            provider_release_id=provider_release_id, provider_release_sha256=provider_release_sha256,
            graph_binding_sha256=digest(graph.binding()))
        def action(c):
            require(source_sha256 == OneSeshComposition.source_fingerprints(), "Exact composition source pins required")
            require(digest(graph.binding()) == body["graph_binding_sha256"], "Coordinator graph changed")
            OneSeshProvider(graph.provider, release_id=provider_release_id, release_sha256=provider_release_sha256)._release(c)
            old = graph.runtime._meta(c, RELEASE + release_id)
            require(old is None or old == body, "Composition release identity is immutable")
            c.execute("INSERT OR IGNORE INTO meta VALUES(?,?)", (RELEASE + release_id, canonical_json(body).decode()))
            return dict(release_id=release_id, release_sha256=digest(body), dispatch_authorized=False)
        return graph.runtime._mutate("onesesh_composition.release_installed", body, action,
                                    expected_head=expected_head, command_id=command_id)

    def _validated(self, c):
        release = self._graph.runtime._meta(c, RELEASE + self._release_id)
        require(release is not None and digest(release) == self._release_sha256
                and release["source_sha256"] == self.source_fingerprints()
                and release["graph_binding_sha256"] == digest(self._graph.binding()), "Composition release or graph changed")
        OneSeshProvider(self._graph.provider, release_id=release["provider_release_id"],
                       release_sha256=release["provider_release_sha256"])._release(c)
        return release

    def _provider(self):
        with self._graph.runtime._read() as c:
            release = self._validated(c)
        return OneSeshProvider(self._graph.provider, release_id=release["provider_release_id"],
                              release_sha256=release["provider_release_sha256"])

    def _pins(self):
        provider = self._provider()
        with self._graph.runtime._read() as c:
            release, inbox = provider._release(c)
        return release, inbox

    @staticmethod
    def _occurrences(c, session_id, version):
        return sorted(value["item_id"] for row in c.execute("SELECT value FROM meta WHERE substr(key,1,?)=?",
            (len(OCCURRENCE), OCCURRENCE)) if (value := json.loads(row[0]))["destination_id"] == session_id
            and value["inserted_version"] <= version)

    def append(self, item_id, destination_id, *, expected_destination_version, expected_head, command_id):
        _, inbox = self._pins()
        return HumanFollowups(self._graph.investigators).append(item_id, destination_id,
            expected_destination_version=expected_destination_version,
            release_id=inbox["followup_release_id"], release_sha256=inbox["followup_release_sha256"],
            expected_head=expected_head, command_id=command_id)

    def prepare(self, session_id, policy_id, *, expected_version, max_output_tokens,
                system=None, expected_head=None, command_id=None):
        provider = self._provider()
        with self._graph.runtime._read() as c:
            require(self._occurrences(c, session_id, expected_version), "Append an owner input first; initial typed input unsupported")
        return provider.prepare(session_id, policy_id, expected_version=expected_version,
            max_output_tokens=max_output_tokens, system=system, expected_head=expected_head, command_id=command_id)

    def bind(self, item_id, execution_id, attempt_id, *, expected_head, command_id):
        release, _ = self._pins()
        return HumanInboxV2(self._graph.investigators).bind_request(item_id, execution_id, attempt_id,
            release_id=release["inbox_release_id"], release_sha256=release["inbox_release_sha256"],
            expected_head=expected_head, command_id=command_id)

    def dispatch(self, execution_id, *, policy_sha256, allow_send=False):
        return _CompositionDispatch(self).dispatch(execution_id, policy_sha256=policy_sha256, allow_send=allow_send)

    def collect(self, execution_id):
        # A missing/new release must not authorize a resend or erase an obligation.
        return self._graph.provider.collect(execution_id)

    def acknowledge(self, item_id, outcome_id, *, expected_head, command_id):
        self._pins()
        return HumanInboxV2(self._graph.investigators).acknowledge(item_id, outcome_id,
            expected_head=expected_head, command_id=command_id)

    def dispatch_provenance(self, execution_id):
        _identifier(execution_id, "execution_id")
        with self._graph.runtime._read() as c:
            value = self._graph.runtime._meta(c, DISPATCH + execution_id)
            require(value is not None, "No composition dispatch provenance")
            return dict(provenance=value, head=self._graph.runtime._head(c), read_only=True, current_validity="not_revalidated")
