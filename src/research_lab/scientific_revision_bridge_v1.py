"""Source-linked scientific revisions through the original coordinator writer.

Only already delivered, investigator-authored interpretations are eligible.
This module neither sends work nor upgrades interpretation into verified truth.
Construction and receipt reads never install releases, recover or execute work.
"""
from dataclasses import asdict
import json
from pathlib import Path

from .contracts import Conflict, canonical_json, digest, require, require_digest
from .investigator_remote_tools import InvestigatorRemoteTools, DEPENDENCY_KIND
from .investigator_tools import RECORD_OWNER, _identity
from .investigators import InvestigatorStore, _conversation
from .onesesh_assembly_v1 import OneSeshAssembly
from .runtime import Runtime
from .source_phase import NOFOLLOW, source_map

RELEASE = "scientific.revision.release.v1:"
PROVENANCE = "scientific.revision.origin.v1:"
FIELDS = frozenset({"session_id", "expected_version", "interpretation_record_id", "revises",
                    "dependencies", "grant_ids", "require_complete_outputs"})


def _id(value):
    require(type(value) is str and 0 < len(value.encode()) <= 200 and value.strip() == value,
            "Bounded exact scientific identity required")
    return value


def arguments(value):
    require(type(value) is dict and set(value) == FIELDS, "Exact revision arguments required")
    value = json.loads(canonical_json(value))
    for field in ("session_id", "interpretation_record_id", "revises"):
        _id(value[field])
    require(type(value["expected_version"]) is int and 0 < value["expected_version"] <= 100000,
            "Explicit investigator version required")
    require(type(value["require_complete_outputs"]) is bool, "Explicit output-exposure claim required")
    for field, lower, upper in (("dependencies", 0, 31), ("grant_ids", 1, 8)):
        rows = value[field]
        require(type(rows) is list and lower <= len(rows) <= upper and all(type(row) is str for row in rows)
                and len(set(rows)) == len(rows),
                "Unique bounded revision references required")
        for item in rows:
            _id(item)
        require(rows == sorted(rows), "Canonical ordered revision references required")
    require(value["interpretation_record_id"] != value["revises"],
            "The new interpretation and revised predecessor must be distinct")
    return value


class _Publication(Runtime):
    """Fixed original publish_record action, guarded inside its actual writer."""
    def __init__(self, bridge, args, proof, record, identity):
        super().__init__(bridge.runtime.root)
        self.bridge, self.args, self.proof = bridge, args, proof
        self.record, self.identity = record, identity
        self.did_publish = False

    def _mutate(self, kind, payload, action, **kwargs):
        require(kind == "record.published" and payload == {"record": self.record},
                "Only the exact original revision publication is supported")
        full_payload = {**payload, "scientific_revision": dict(request_identity=self.identity, proof=self.proof)}
        def guarded(c):
            proof, record = self.bridge._derive(c, self.args)
            require(proof == self.proof and record == self.record,
                    "Revision source, ownership or result changed before publication")
            result = action(c)
            self.did_publish = True
            provenance = dict(schema="scientific-revision-origin/1", request_identity=self.identity,
                              proof=proof, revision_record_id=result["record_id"],
                              revision_body_sha256=digest(record))
            c.execute("INSERT INTO meta VALUES(?,?)", (PROVENANCE + result["record_id"], canonical_json(provenance).decode()))
            return {**result, "source_interpretation_record_id": self.args["interpretation_record_id"],
                    "authorship": "coordinator_linked_revision_of_owned_investigator_interpretation",
                    "claim_validation": "provisional_interpretation_not_independently_verified",
                    "dispatch_authorized": False, "automatic_retry": False}
        return self.bridge.runtime._mutate(kind, full_payload, guarded, **kwargs)


class ScientificRevisionBridgeV1:
    __slots__ = ("assembly", "runtime", "store", "_release_id", "_release_sha256")

    def __setattr__(self, name, value):
        raise AttributeError("Immutable scientific revision bridge")

    def __init_subclass__(cls, **kwargs):
        raise TypeError("Closed scientific revision bridge")

    @staticmethod
    def source_fingerprints():
        result = dict(InvestigatorRemoteTools.source_fingerprints())
        local = source_map(Path(__file__).parent, ("scientific_revision_bridge_v1.py",
            "onesesh_scientific_revision_service_v1.py", "onesesh_assembly_v1.py", "runtime.py", "contracts.py"), policy=NOFOLLOW)
        for name, sha in local.items():
            require(name not in result or result[name] == sha, "Conflicting revision source closure")
            result[name] = sha
        return result

    @classmethod
    def install_release(cls, assembly, release_id, *, source_sha256, expected_head, command_id):
        require(type(assembly) is OneSeshAssembly, "Exact original assembly required")
        _id(release_id); _id(command_id); require_digest(expected_head)
        require(source_sha256 == cls.source_fingerprints(), "Exact reviewed revision sources required")
        body = dict(schema="scientific-revision-release/1", release_id=release_id,
                    configuration_sha256=assembly._configuration_sha256, source_sha256=source_sha256,
                    operation="scientific_revision_publish", dispatch_authorized=False)
        runtime = assembly._graph.runtime
        def action(c):
            assembly._validated(c)
            require(source_sha256 == cls.source_fingerprints(), "Revision source changed before installation")
            require(runtime._meta(c, RELEASE + release_id) is None, "Revision release already exists")
            c.execute("INSERT INTO meta VALUES(?,?)", (RELEASE + release_id, canonical_json(body).decode()))
            return dict(release_id=release_id, release_sha256=digest(body), dispatch_authorized=False)
        return runtime._mutate("scientific.revision.release_installed.v1", body, action,
                               expected_head=expected_head, command_id=command_id)

    def __init__(self, assembly, *, release_id, release_sha256):
        require(type(assembly) is OneSeshAssembly and type(assembly._graph.runtime) is Runtime
                and type(assembly._graph.investigators) is InvestigatorRemoteTools,
                "Exact same-runtime assembly and investigator tools required")
        _id(release_id); require_digest(release_sha256)
        for key, value in dict(assembly=assembly, runtime=assembly._graph.runtime,
                store=assembly._graph.investigators, _release_id=release_id, _release_sha256=release_sha256).items():
            object.__setattr__(self, key, value)
        with self.runtime._read() as c:
            self._release(c)

    def _release(self, c):
        self.assembly._validated(c)
        require(self.assembly._graph.runtime is self.runtime and self.assembly._graph.investigators is self.store
                and self.store.runtime is self.runtime, "Original revision collaborators changed")
        body = self.runtime._meta(c, RELEASE + self._release_id)
        require(type(body) is dict and digest(body) == self._release_sha256
                and body == dict(schema="scientific-revision-release/1", release_id=self._release_id,
                    configuration_sha256=self.assembly._configuration_sha256,
                    source_sha256=self.source_fingerprints(), operation="scientific_revision_publish", dispatch_authorized=False),
                "Current installed revision release required")
        return body

    def _interpretation(self, c, state, scope, record_id):
        store = self.store
        row = store._record_permitted(c, scope, record_id)
        body = json.loads(row["body"])
        owner = dict(session_id=state["session_id"], scope_sha256=digest(scope))
        require(body["kind"] == "interpretation" and row["branch_id"] == state["branch_id"]
                and not row["needs_reassessment"] and self.runtime._meta(c, RECORD_OWNER + record_id) == owner,
                "Current same-session authored interpretation required")
        origin = store._proposal_record_origin(c, record_id, c.execute("SELECT MAX(seq) FROM events").fetchone()[0])
        event = c.execute("SELECT * FROM events WHERE hash=?", (origin["publication_event_hash"],)).fetchone()
        tool = json.loads(event["payload"])["tool_identity"]
        identity = {key: tool[key] for key in ("session_id", "batch_version", "call_id")}
        require(identity["session_id"] == state["session_id"], "Interpretation was authored by another investigator")
        batch, delivered, received, delivery, receipts = store._proposal_delivered_batch(c, state["session_id"], identity["batch_version"])
        matches = [(call, pointer, receipt) for call, pointer, receipt in receipts if receipt["identity"] == identity]
        require(len(matches) == 1 and received["kind"] == "investigator.response_received", "Owned interpretation batch required")
        call, pointer, receipt = matches[0]
        require(call["name"] == receipt["tool"] == "notebook_append" and receipt["status"] == "completed"
                and receipt["result_kind"] == "notebook_command" and receipt["data"]["record_id"] == record_id
                and call["arguments"] == dict(kind="interpretation", statement=body["statement"],
                    evidence_ids=[ref["sha256"] for ref in body["evidence"]]), "Exact owned interpretation call changed")
        require(sum(item == dict(interface_version=2, identity=identity, receipt_sha256=pointer["sha256"])
                    for item in state["tool_history"]) == 1, "Interpretation was not completely delivered")
        prior, _ = store._proposal_state(c, state["session_id"], identity["batch_version"] - 1)
        pending = prior["pending_provider"]
        require(pending is not None and received["payload"]["execution_id"] == pending["execution_id"]
                and received["payload"]["attempt_id"] == pending["attempt_id"], "Original interpretation request missing")
        request, _ = store._proposal_state(c, state["session_id"], pending["request_session_version"])
        require(request["pending_provider"] is None and request["conversation"]["outcome"] == "ready"
                and request["conversation"] == prior["conversation"] and request["tool_history"] == prior["tool_history"],
                "Interpretation input boundary changed")
        run, attempt, prepared = InvestigatorStore._request_binding(store, c, request, pending["execution_id"],
            pending["attempt_id"], pending["request_sha256"], queued=False)
        outcome = c.execute("SELECT * FROM outcomes WHERE id=?", (received["payload"]["outcome_id"],)).fetchone()
        require(outcome is not None, "Original interpretation provider outcome missing")
        reply = store._receipt_reply(c, run, attempt, outcome, prepared, received["payload"]["response_artifact_sha256"])
        require(reply is not None and reply.outcome == "completed", "Original interpretation response is unavailable")
        expected = {**prior, "version": identity["batch_version"], "pending_provider": None,
            "conversation": asdict(_conversation(prior["conversation"]).receive(reply, prepared.route)),
            "observed_outcomes": [*prior["observed_outcomes"], outcome["id"]]}
        require(json.loads(canonical_json(expected)) == batch, "Interpretation differs from its actual provider response")
        return body, request, dict(**origin, tool_identity=identity, receipt_sha256=pointer["sha256"],
            request_sha256=prepared.sha256, response_outcome_id=outcome["id"], delivery_event_hash=delivery["hash"])

    def _derive(self, c, args):
        self._release(c)
        store, session_id = self.store, args["session_id"]
        self.assembly._purpose(session_id)
        state, _ = store._load(c, session_id)
        require(state["version"] == args["expected_version"] and state["pending_provider"] is None
                and state["conversation"]["outcome"] == "ready" and not state["conversation"]["pending"],
                "Unchanged ready investigator boundary required")
        scope = store._scope(c, state)
        store._provider_history(c, state)
        body, request, origin = self._interpretation(c, state, scope, args["interpretation_record_id"])
        previous = store._record_permitted(c, scope, args["revises"])
        require(previous["branch_id"] == state["branch_id"], "Revision predecessor belongs to another branch")
        dependencies = sorted(set(args["dependencies"]) | {args["interpretation_record_id"]})
        for record_id in dependencies:
            row = store._record_permitted(c, scope, record_id)
            require(row["branch_id"] == state["branch_id"] and not row["needs_reassessment"],
                    "Revision dependency is foreign or awaiting reassessment")
        grants, evidence = [], []
        exposure = store._delivered_output_exposure(c, request)
        for grant_id in args["grant_ids"]:
            grant, view = store._grant(c, state, scope, grant_id)
            historical, old_view = store._grant(c, request, scope, grant_id)
            require(view["identity"] == old_view["identity"] and grant == historical,
                    "Interpretation did not have the current result grant")
            store._settled_grant(c, view)
            publication = view["identity"]["publication_id"]
            envelope_delivered = False
            for item in request["tool_history"]:
                _, receipt = store._receipt(c, item["identity"])
                if receipt["status"] == "completed" and receipt["result_kind"] == "remote_development_evaluation":
                    store._check_receipt(c, request, scope, receipt)
                    envelope_delivered |= any(dep.get("kind") == DEPENDENCY_KIND
                        and dep["identity"] == view["identity"] for dep in receipt["dependencies"])
            require(envelope_delivered, "Evaluation envelope was not delivered before interpretation")
            wrapper = store.output_access.manifest(c, publication)
            expected = {page["page_index"]: page["page_sha256"] for page in wrapper["manifest"]["pages"]}
            observed = [item for item in exposure if item["publication_id"] == publication
                        and item["manifest_sha256"] == wrapper["manifest_sha256"]]
            seen = observed[0] if observed else dict(manifest_delivered=False, pages=[])
            actual = {page["page_index"]: page["page_sha256"] for page in seen["pages"]}
            require(all(expected.get(index) == sha for index, sha in actual.items()), "Output exposure changed")
            complete = seen["manifest_delivered"] is True and actual == expected
            require(not args["require_complete_outputs"] or complete,
                    "Complete outputs were not delivered before the interpretation request")
            evidence.append(view["artifact"])
            grants.append(dict(grant_id=grant_id, grant_sha256=digest(grant), identity=view["identity"],
                manifest_sha256=wrapper["manifest_sha256"], complete_output_delivery=complete,
                envelope_delivered=True, claim_limit="Delivery does not establish comprehension or capability"))
        require(len({row["sha256"] for row in evidence}) == len(evidence)
                and sorted(evidence, key=lambda row: row["sha256"]) == sorted(body["evidence"], key=lambda row: row["sha256"]),
                "Interpretation evidence must exactly match its granted evaluation envelopes")
        record = dict(kind="revision", branch_id=state["branch_id"], statement=body["statement"],
                      evidence=body["evidence"], dependencies=dependencies, revises=args["revises"], schema_version=1)
        proof = dict(schema="scientific-revision-proof/1", configuration_sha256=self.assembly._configuration_sha256,
            release_id=self._release_id, release_sha256=self._release_sha256, session_id=session_id,
            session_version=state["version"], branch_id=state["branch_id"], interpretation=origin,
            predecessor_body_sha256=digest(json.loads(previous["body"])), grants=grants,
            authorship="owned_investigator_interpretation_linked_by_coordinator_not_new_model_response",
            claim_validation="provisional_interpretation_not_independently_verified")
        return proof, record

    def _identity(self, args):
        return dict(schema="scientific-revision-request/1", arguments=args,
                    configuration_sha256=self.assembly._configuration_sha256,
                    release_id=self._release_id, release_sha256=self._release_sha256)

    def _receipt(self, c, args, command_id):
        row = c.execute("SELECT * FROM commands WHERE id=?", (command_id,)).fetchone()
        if row is None:
            return None
        result = json.loads(row["response"])
        event = c.execute("SELECT * FROM events WHERE hash=?", (result.get("head"),)).fetchone()
        require(event is not None, "Revision command receipt has no event")
        event = self.store._proposal_event(c, event)
        payload = event["payload"]
        if (event["kind"] != "record.published" or payload.get("scientific_revision", {}).get("request_identity") != self._identity(args)):
            raise Conflict("Command ID belongs to a different request")
        original = {key: value for key, value in payload.items() if key != "result"}
        require(row["request_hash"] == digest(dict(kind="record.published", payload=original))
                and result == {**payload["result"], "head": event["hash"]}, "Original revision receipt changed")
        record = self.runtime._row(c, "records", result["record_id"])
        provenance = self.runtime._meta(c, PROVENANCE + result["record_id"])
        expected_provenance = dict(schema="scientific-revision-origin/1", request_identity=self._identity(args),
            proof=payload["scientific_revision"]["proof"], revision_record_id=result["record_id"],
            revision_body_sha256=digest(payload["record"]))
        require(json.loads(record["body"]) == payload["record"] and provenance == expected_provenance,
                "Published revision changed")
        return dict(status="committed", command_id=command_id, request_hash=row["request_hash"], result=result,
                    historical_receipt=True, current_scientific_usability=None, read_only=True)

    def receipt(self, args, *, command_id):
        args = arguments(args); _id(command_id)
        with self.runtime._read() as c:
            return self._receipt(c, args, command_id)

    def publish(self, args, *, expected_head, command_id):
        args = arguments(args); _id(command_id); require_digest(expected_head)
        with self.runtime._read() as c:
            previous = self._receipt(c, args, command_id)
            if previous is not None:
                return {**previous["result"], "command_replayed": True, "current_scientific_usability": None}
            proof, record = self._derive(c, args)
        view = _Publication(self, args, proof, record, self._identity(args))
        result = view.publish_record(record, expected_head=expected_head, command_id=command_id)
        return {**result, "command_replayed": not view.did_publish, "current_scientific_usability": None}
