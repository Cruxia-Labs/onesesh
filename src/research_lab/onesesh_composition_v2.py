"""Initial and followup owner delivery on the genuine graph; no mode inference."""
import hashlib
import json
from pathlib import Path
from .contracts import canonical_json, digest, require, require_digest
from .coordinator_composition_v1 import CoordinatorComposition
from .human_initial_input_v1 import HumanInitialInput, OWNER, BINDING, INTENT
from .human_initial_delivery_v1 import HumanInitialDelivery
from .human_followups_v1 import HumanFollowups
from .human_inbox_v2 import HumanInboxV2
from .onesesh_provider_v1 import OneSeshProvider, _DispatchView

RELEASE = "onesesh.composition.release.v2:"
DISPATCH = "onesesh.composition.dispatch.v2:"


class _Dispatch(_DispatchView):
    def __init__(self, composition):
        super().__init__(composition._provider())
        self.composition = composition

    def _bound(self, c, binding, *, queued=False):
        result = super()._bound(c, binding, queued=queued)
        release = self.composition._validated(c)
        item = self.composition._owner(c, binding["session_id"], release)
        initial_binding = self.runtime._meta(c, BINDING + item)
        if binding["request_session_version"] == 1:
            expected = HumanInitialInput(self.store).validate_request(c, item, binding["execution_id"], binding["attempt_id"])
            require(initial_binding == expected, "Exact retained initial request binding required inside claim")
        else:
            HumanInitialDelivery(self.store).validate_ack(c, item)
        provenance = dict(schema_version=2, execution_id=binding["execution_id"], attempt_id=binding["attempt_id"],
            request_sha256=binding["request_sha256"], initial_item_id=item, initial_binding_sha256=digest(initial_binding),
            composition_release_id=release["release_id"], composition_release_sha256=digest(release),
            graph_binding_sha256=release["graph_binding_sha256"], provider_release_id=release["provider_release_id"],
            provider_release_sha256=release["provider_release_sha256"], initial_release_id=release["initial_release_id"],
            initial_release_sha256=release["initial_release_sha256"])
        old = self.runtime._meta(c, DISPATCH + binding["execution_id"])
        require(old is None or old == provenance, "Dispatch provenance immutable")
        c.execute("INSERT OR IGNORE INTO meta VALUES(?,?)", (DISPATCH + binding["execution_id"], canonical_json(provenance).decode()))
        return result


class OneSeshCompositionV2:
    __slots__ = ("_graph", "_release_id", "_release_sha256")
    def __setattr__(self, name, value): raise AttributeError("Immutable 1sesh graph")
    def __init_subclass__(cls, **kwargs): raise TypeError("No composition subclasses")

    def __init__(self, graph, *, release_id, release_sha256):
        require(type(graph) is CoordinatorComposition, "Genuine coordinator graph required")
        require_digest(release_sha256)
        graph.binding()
        object.__setattr__(self, "_graph", graph)
        object.__setattr__(self, "_release_id", release_id)
        object.__setattr__(self, "_release_sha256", release_sha256)

    @staticmethod
    def source_fingerprints():
        root = Path(__file__).resolve().parent
        return {**OneSeshProvider.source_fingerprints(), **HumanInitialDelivery.source_fingerprints(), **{
            name: hashlib.sha256((root / name).read_bytes()).hexdigest()
            for name in ("coordinator_composition_v1.py", "onesesh_composition_v2.py")}}

    @staticmethod
    def install_release(graph, release_id, *, source_sha256, provider_release_id, provider_release_sha256,
                        initial_release_id, initial_release_sha256, expected_head, command_id):
        require(type(graph) is CoordinatorComposition, "Genuine coordinator graph required")
        require_digest(expected_head)
        body = dict(schema_version=2, release_id=release_id, source_sha256=source_sha256,
            graph_binding_sha256=digest(graph.binding()), provider_release_id=provider_release_id,
            provider_release_sha256=provider_release_sha256, initial_release_id=initial_release_id,
            initial_release_sha256=initial_release_sha256)
        def action(c):
            require(source_sha256 == OneSeshCompositionV2.source_fingerprints(), "Exact v2 composition pins required")
            _, inbox = OneSeshProvider(graph.provider, release_id=provider_release_id, release_sha256=provider_release_sha256)._release(c)
            initial = HumanInitialInput(graph.investigators)._release(c, initial_release_id, initial_release_sha256)
            followup = HumanFollowups(graph.investigators)._release(c, inbox["followup_release_id"], inbox["followup_release_sha256"])
            require(initial["consumer_release_id"] == followup["consumer_release_id"]
                    and initial["consumer_release_sha256"] == followup["consumer_release_sha256"], "Initial/followup consumers differ")
            old = graph.runtime._meta(c, RELEASE + release_id)
            require(old is None or old == body, "Immutable v2 composition release required")
            c.execute("INSERT OR IGNORE INTO meta VALUES(?,?)", (RELEASE + release_id, canonical_json(body).decode()))
            return dict(release_id=release_id, release_sha256=digest(body), dispatch_authorized=False)
        return graph.runtime._mutate("onesesh_composition_v2.release_installed", body, action,
                                    expected_head=expected_head, command_id=command_id)

    def _validated(self, c):
        release = self._graph.runtime._meta(c, RELEASE + self._release_id)
        require(release is not None and digest(release) == self._release_sha256
                and release["source_sha256"] == self.source_fingerprints()
                and release["graph_binding_sha256"] == digest(self._graph.binding()), "Composition pins changed")
        OneSeshProvider(self._graph.provider, release_id=release["provider_release_id"], release_sha256=release["provider_release_sha256"])._release(c)
        HumanInitialInput(self._graph.investigators)._release(c, release["initial_release_id"], release["initial_release_sha256"])
        return release

    def _pins(self):
        with self._graph.runtime._read() as c: return self._validated(c)

    def _provider(self):
        release = self._pins()
        return OneSeshProvider(self._graph.provider, release_id=release["provider_release_id"], release_sha256=release["provider_release_sha256"])

    def _owner(self, c, destination, release):
        item = self._graph.runtime._meta(c, OWNER + destination)
        intent = self._graph.runtime._meta(c, INTENT + item) if isinstance(item, str) else None
        require(intent is not None and intent["destination_id"] == destination
                and intent["release_id"] == release["initial_release_id"]
                and intent["release_sha256"] == release["initial_release_sha256"], "Destination has no admitted initial owner")
        return item

    def reserve(self, item_id, destination_id, route_name, *, capabilities, evidence=(), allowance=24, expected_head, command_id):
        release = self._pins()
        return HumanInitialInput(self._graph.investigators).reserve(item_id, destination_id, route_name,
            capabilities=capabilities, evidence=evidence, allowance=allowance, release_id=release["initial_release_id"],
            release_sha256=release["initial_release_sha256"], expected_head=expected_head, command_id=command_id)

    def start(self, item_id):
        release = self._pins()
        with self._graph.runtime._read() as c:
            intent = self._graph.runtime._meta(c, INTENT + item_id)
            require(intent is not None and self._owner(c, intent["destination_id"], release) == item_id, "Initial owner mismatch")
        return HumanInitialInput(self._graph.investigators).start(item_id)

    def append(self, item_id, destination_id, *, expected_destination_version, expected_head, command_id):
        release = self._pins()
        provider = self._provider()
        with self._graph.runtime._read() as c:
            owner = self._owner(c, destination_id, release)
            HumanInitialDelivery(self._graph.investigators).validate_ack(c, owner)
            _, inbox = provider._release(c)
        return HumanFollowups(self._graph.investigators).append(item_id, destination_id,
            expected_destination_version=expected_destination_version, release_id=inbox["followup_release_id"],
            release_sha256=inbox["followup_release_sha256"], expected_head=expected_head, command_id=command_id)

    def prepare(self, session_id, policy_id, *, expected_version, max_output_tokens, system=None, expected_head=None, command_id=None):
        release = self._pins()
        with self._graph.runtime._read() as c:
            item = self._owner(c, session_id, release)
            if expected_version != 1: HumanInitialDelivery(self._graph.investigators).validate_ack(c, item)
        return self._provider().prepare(session_id, policy_id, expected_version=expected_version,
            max_output_tokens=max_output_tokens, system=system, expected_head=expected_head, command_id=command_id)

    def bind(self, item_id, execution_id, attempt_id, *, expected_head, command_id):
        self._pins()
        provider = self._provider()
        with self._graph.runtime._read() as c:
            is_initial = self._graph.runtime._meta(c, INTENT + item_id) is not None
            provider_release, _ = provider._release(c)
        if is_initial:
            return HumanInitialInput(self._graph.investigators).bind_request(item_id, execution_id, attempt_id,
                expected_head=expected_head, command_id=command_id)
        return HumanInboxV2(self._graph.investigators).bind_request(item_id, execution_id, attempt_id,
            release_id=provider_release["inbox_release_id"], release_sha256=provider_release["inbox_release_sha256"],
            expected_head=expected_head, command_id=command_id)

    def dispatch(self, execution_id, *, policy_sha256, allow_send=False):
        return _Dispatch(self).dispatch(execution_id, policy_sha256=policy_sha256, allow_send=allow_send)

    def collect(self, execution_id): return self._graph.provider.collect(execution_id)

    def acknowledge(self, item_id, outcome_id, *, expected_head, command_id):
        self._pins()
        with self._graph.runtime._read() as c:
            initial = self._graph.runtime._meta(c, INTENT + item_id) is not None
        consumer = HumanInitialDelivery(self._graph.investigators) if initial else HumanInboxV2(self._graph.investigators)
        return consumer.acknowledge(item_id, outcome_id, expected_head=expected_head, command_id=command_id)

    def dispatch_provenance(self, execution_id):
        with self._graph.runtime._read() as c:
            value = self._graph.runtime._meta(c, DISPATCH + execution_id)
            require(value is not None, "No v2 dispatch provenance")
            return dict(provenance=value, head=self._graph.runtime._head(c), read_only=True, current_validity="not_revalidated")
