"""Explicit successor for owned, currently verified remote development results.

The original v2 capability scope and historical receipts are never rewritten.
Coordinator-issued result grants are append-only additions at ready boundaries,
not evidence of investigator authorship or authority to run an experiment.
This module neither evaluates models nor authenticates provider/billing facts.
Those current guards remain the responsibility of the exact remote catalogs.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import asdict
from pathlib import Path

from .contracts import ContractError, canonical_json, digest, require, require_digest
from .conversation import Conversation
from .investigator_tools import InvestigatorToolsV2, RECORD_OWNER, SCOPE, _fields, _identity, _text
from .investigators import InvestigatorStore, SESSION_PREFIX, _conversation, _identifier, _plain
from .provider_execution import ProviderExecutor
from .providers import ROUTES
from .remote_catalog import MARKER as MODEL_MARKER, MODEL as MODEL_POINTER
from .remote_evaluation_catalog import RemoteEvaluationCatalog
from .remote_output_access import RemoteOutputAccess
from .remote_model_access import (MODEL_GRANT, MODEL_OWNER, MODEL_COMMAND, MODEL_EVENT, MODEL_DEPENDENCY,
    MAX_MODEL_GRANTS, AUTHORSHIP as MODEL_AUTHORSHIP, validate_model_grant, model_grant_ids,
    require_model_grant, apply_model_tool_definitions)
from .runtime import Runtime, TERMINAL

GRANT = "investigator.remote.result_grant.v1:"
GRANT_OWNER = "investigator.remote.result_owner.v1:"
FORK = "investigator.remote.fork.v1:"
MAX_GRANTS = 128
MAX_FORK_DEPTH = 16
IDENTITY_FIELDS = frozenset({
    "schema_version", "publication_id", "result_sha256", "catalog_release_sha256",
    "acceptance_id", "execution_id", "attempt_id", "outcome_id", "branch_id",
    "scientific_spec_id", "scientific_spec_sha256", "model_id", "evaluation_data_sha256",
    "predictions_sha256", "checker_digest", "snapshot_sha256", "verification_id",
})
DEPENDENCY_KIND = "remote_development_evaluation_grant_v1"
OUTPUT_DEPENDENCIES = {"remote_development_output_manifest_v1", "remote_development_output_page_v1"}
OUTPUT_TOOLS = {"evaluation_output_manifest", "evaluation_output_page"}


class InvestigatorRemoteTools(InvestigatorToolsV2):
    """Coordinator-selected, source-pinned interface; not an injectable reader."""

    def __init_subclass__(cls, **kwargs):
        raise TypeError("Remote investigator tools do not support subclasses")

    def __init__(self, runtime, *, catalog):
        require(type(self) is InvestigatorRemoteTools and type(runtime) is Runtime
                and type(catalog) is RemoteEvaluationCatalog and catalog.runtime is runtime,
                "Exact same-runtime remote evaluation catalog required")
        object.__setattr__(self, "runtime", runtime)
        object.__setattr__(self, "catalog", catalog)
        object.__setattr__(self, "output_access", RemoteOutputAccess(catalog))

    def __setattr__(self, name, value):
        raise AttributeError("Remote investigator bindings are immutable")

    @staticmethod
    def source_fingerprints():
        root = Path(__file__).resolve().parent
        return {**InvestigatorToolsV2.source_fingerprints(), **RemoteOutputAccess.source_fingerprints(),
                "remote_model_access.py": hashlib.sha256((root / "remote_model_access.py").read_bytes()).hexdigest(),
                "investigator_remote_tools.py": hashlib.sha256((root / "investigator_remote_tools.py").read_bytes()).hexdigest()}

    def _model_identity(self, connection, publication_id):
        publication = self.catalog.models._publication(connection, publication_id)
        view = self.catalog.models.require_model(connection, publication["model_id"])
        model = view["model"]
        _, blob = self._registered(connection, model["verified_load_receipt"]["sha256"], visible=True)
        load = json.loads(blob)
        science = load["scientific_association"]
        require(science["association"] == "committed_owned_investigator_proposal"
                and "scientific:owned-investigator-proposal-v2" in model["provenance"]
                and len(model["parents"]) == 1, "Only an owned v2 learned child is eligible for model access")
        identity = dict(publication_id=publication_id, publication_sha256=digest(publication), model_id=model["id"],
            model_sha256=digest(model), parent_model_id=model["parents"][0], load_receipt_sha256=model["verified_load_receipt"]["sha256"],
            binding_sha256=digest(view["binding"]), owned_proposal_sha256=digest(science["owned_proposal"]),
            scientific_spec_sha256=science["scientific_spec_sha256"], catalog_release_sha256=publication["catalog_release_sha256"],
            checkpoint_name=publication["arguments"]["checkpoint_name"], acceptance_id=publication["arguments"]["acceptance_id"],
            execution_id=science["owned_proposal"]["execution_id"],
            attempt_id=science["owned_proposal"]["attempt_id"], outcome_id=load["outcome_id"])
        return identity, view, science["owned_proposal"]["proposal_origin"]

    def _model_access(self, connection, state, scope, model_id, *, version=None, seen=()):
        version = state["version"] if version is None else version
        require(model_id not in seen and len(seen) <= MAX_MODEL_GRANTS, "Model-access ancestry is cyclic or over-bound")
        if model_id in scope["model_ids"]:
            self._guard_model(connection, model_id)
            return None
        matches = []
        for grant_id in model_grant_ids(connection, state["session_id"]):
            candidate = self._meta(connection, MODEL_GRANT + grant_id)
            if candidate["identity"]["model_id"] == model_id and candidate["granted_after_version"] < version:
                matches.append(require_model_grant(self.runtime, connection, grant_id, scope=scope,
                    version=version, source_sha256=self.source_fingerprints()))
        require(len(matches) == 1, "Model lacks exact access before the producing request")
        grant = matches[0]
        identity, _, origin = self._model_identity(connection, grant["identity"]["publication_id"])
        require(canonical_json(identity) == canonical_json(grant["identity"])
                and origin["session_id"] == state["session_id"] and origin["branch_id"] == scope["branch_id"],
                "Granted model identity or owned producer changed")
        self._settled_model_lineage(connection, model_id)
        self._model_access(connection, state, scope, identity["parent_model_id"],
            version=origin["request_session_version"], seen=(*seen, model_id))
        return grant

    def _permitted_model_ids(self, connection, state, scope):
        """Current permissions at this retained state version, never a scope rewrite."""
        permitted = set(scope["model_ids"])
        for grant_id in model_grant_ids(connection, state["session_id"]):
            candidate = self._meta(connection, MODEL_GRANT + grant_id)
            if candidate["granted_after_version"] < state["version"]:
                self._model_access(connection, state, scope, candidate["identity"]["model_id"])
                permitted.add(candidate["identity"]["model_id"])
        return sorted(permitted)

    def _model_request_version(self, connection, session_id, batch_version):
        prior, _ = self._proposal_state(connection, session_id, batch_version - 1)
        pending = prior["pending_provider"]
        require(pending is not None and type(pending["request_session_version"]) is int,
                "Model access requires an exact originating provider request")
        return pending["request_session_version"]

    def _model_ids(self, connection, scope):
        state, _ = self._load(connection, scope["session_id"])
        if state["conversation"]["outcome"] == "awaiting_tools":
            state = {**state, "version": self._model_request_version(connection, state["session_id"], state["version"])}
        return self._permitted_model_ids(connection, state, scope)

    def grant_catalog_model(self, session_id, publication_id, *, expected_version, expected_head, command_id):
        """Grant metadata/proposal access only; never evidence, execution or scope mutation."""
        _identifier(session_id); _identifier(command_id); require_digest(expected_head)
        require(type(expected_version) is int and 0 < expected_version < 100000, "Explicit model grant version required")
        with self.runtime._read() as connection:
            old_id = self._meta(connection, MODEL_COMMAND + command_id)
        if old_id is not None:
            payload = dict(session_id=session_id, publication_id=publication_id, expected_version=expected_version, grant_id=old_id)
            previous = self._replay(MODEL_EVENT, payload, command_id)
            require(previous is not None, "Model grant replay has no committed command")
            with self.runtime._read() as connection:
                state, _ = self._load(connection, session_id)
                scope = self._scope(connection, state)
                grant = require_model_grant(self.runtime, connection, old_id, scope=scope, version=state["version"],
                    source_sha256=self.source_fingerprints())
                try:
                    self._provider_history(connection, state)
                    self._model_access(connection, state, scope, grant["identity"]["model_id"])
                    self._settled_model_lineage(connection, grant["identity"]["model_id"])
                    usable = True
                except ContractError:
                    usable = False
            return {**previous, "grant_id": old_id, "command_replayed": True, "current_model_usable": usable,
                    "dispatch_authorized": False}
        state = self._state_at(session_id, expected_version)
        before = _plain(state)
        def checked(connection):
            current, _ = self._load(connection, session_id)
            require(current == before and current["pending_provider"] is None and current["conversation"]["outcome"] == "ready"
                    and not current["conversation"]["pending"], "Model grant needs an unchanged ready session")
            self._provider_history(connection, current, settled=True)
            self._settled_tool_dependencies(connection, current)
            require(not connection.execute("SELECT id FROM executions WHERE investigator_id=? "
                "AND status IN ('queued','dispatching','running','uncertain')", (session_id,)).fetchone(), "Investigator has unresolved work")
            scope = self._scope(connection, current)
            identity, _, origin = self._model_identity(connection, publication_id)
            require(origin["session_id"] == session_id and origin["branch_id"] == scope["branch_id"]
                    and identity["model_id"] not in scope["model_ids"], "Model is not this investigator's new same-branch child")
            self._model_access(connection, current, scope, identity["parent_model_id"], version=origin["request_session_version"])
            self._settled_model_lineage(connection, identity["model_id"])
            inventory = model_grant_ids(connection, session_id)
            require(len(inventory) < MAX_MODEL_GRANTS and all(self._meta(connection, MODEL_GRANT + gid)["identity"]["model_id"]
                != identity["model_id"] for gid in inventory), "Model was already granted or inventory is full")
            return scope, identity
        with self.runtime._read() as connection:
            scope, identity = checked(connection)
        grant = dict(schema_version=1, session_id=session_id, branch_id=scope["branch_id"], scope_sha256=digest(scope),
            release_id=state["release_id"], release_source_sha256=digest(self.source_fingerprints()),
            granted_after_version=expected_version, grant_command_id=command_id, identity=identity,
            permissions=["model_describe", "training_propose"], authorship=MODEL_AUTHORSHIP)
        grant["grant_id"] = "img_" + digest(grant)
        validate_model_grant(grant)
        payload = dict(session_id=session_id, publication_id=publication_id, expected_version=expected_version, grant_id=grant["grant_id"])
        def validate(connection):
            require(canonical_json(checked(connection)) == canonical_json((scope, identity)), "Model source changed before grant commit")
            for key, value in ((MODEL_GRANT + grant["grant_id"], grant),
                               (MODEL_OWNER + session_id + ":" + grant["grant_id"], grant["grant_id"]),
                               (MODEL_COMMAND + command_id, grant["grant_id"])):
                connection.execute("INSERT INTO meta VALUES(?,?)", (key, canonical_json(value).decode()))
        result = self._commit(MODEL_EVENT, payload, state, expected_version, expected_head=expected_head,
            command_id=command_id, validate=validate)
        return {**result, "grant_id": grant["grant_id"], "command_replayed": False, "current_model_usable": True,
                "dispatch_authorized": False}

    def _load(self, connection, session_id):
        state, head = super()._load(connection, session_id)
        inherited = self._meta(connection, FORK + session_id)
        require((state["parent_session_id"] is None) == (inherited is None),
                "Fork parent and immutable lineage record must exist together")
        if inherited is not None:
            self._fork_record(connection, state)
        return state, head

    def _result(self, connection, publication_id):
        view = self.catalog.require_result(connection, publication_id)
        identity, artifact, body = view["identity"], view["artifact"], view["body"]
        require(type(identity) is dict and set(identity) == IDENTITY_FIELDS
                and type(identity["schema_version"]) is int and identity["schema_version"] == 1
                and identity["publication_id"] == publication_id and view["current_usable"] is True,
                "Exact current remote evaluation identity required")
        require(type(artifact) is dict and set(artifact) == {"sha256", "size_bytes", "media_type", "visibility", "schema_version"}
                and type(artifact["schema_version"]) is int and artifact["schema_version"] == 1
                and artifact["visibility"] == "development" and artifact["media_type"] == "application/json"
                and artifact["sha256"] == identity["result_sha256"]
                and artifact["sha256"] == digest(body) and artifact["size_bytes"] == len(canonical_json(body)),
                "Only complete published development result envelopes may be granted")
        # Financial projection is intentionally not part of this immutable tuple.
        return view

    def _grants(self, connection, session_id):
        prefix = GRANT_OWNER + _identifier(session_id) + ":"
        rows = connection.execute("SELECT key,value FROM meta WHERE substr(key,1,?)=? ORDER BY key", (len(prefix), prefix)).fetchall()
        require(len(rows) <= MAX_GRANTS, "Remote result grant inventory exceeds bound")
        result = []
        for row in rows:
            grant_id = json.loads(row["value"])
            require(row["key"] == prefix + grant_id, "Remote result owner pointer changed")
            result.append(grant_id)
        return result

    def _grant(self, connection, state, scope, grant_id):
        _text(grant_id, 100)
        grant = self._meta(connection, GRANT + grant_id)
        keys = {"schema_version", "grant_id", "session_id", "branch_id", "scope_sha256", "release_id",
                "release_source_sha256", "granted_after_version", "identity", "authorship"}
        inherited = type(grant) is dict and grant.get("schema_version") == 2
        require(type(grant) is dict and set(grant) == keys | ({"inheritance"} if inherited else set())
                and type(grant["schema_version"]) is int and grant["schema_version"] in {1, 2}
                and grant["grant_id"] == grant_id
                and grant_id == "irg_" + digest({k: v for k, v in grant.items() if k != "grant_id"})
                and self._meta(connection, GRANT_OWNER + state["session_id"] + ":" + grant_id) == grant_id,
                "Exact append-only owned result grant required")
        require(grant["session_id"] == state["session_id"] and grant["branch_id"] == state["branch_id"]
                and grant["scope_sha256"] == digest(scope) and grant["release_id"] == state["release_id"]
                and grant["release_source_sha256"] == digest(self.source_fingerprints())
                and type(grant["granted_after_version"]) is int
                and (grant["granted_after_version"] == 0 if inherited else 0 < grant["granted_after_version"])
                and grant["granted_after_version"] < state["version"]
                and grant["authorship"] == "coordinator_supplied_result_not_investigator_proposal",
                "Result grant scope, release, version or owner changed")
        if inherited:
            fork, parent, parent_scope = self._fork_record(connection, state)
            inheritance = grant["inheritance"]
            require(type(inheritance) is dict and set(inheritance) == {"fork_id", "fork_sha256", "parent_grant_id", "parent_grant_sha256"}
                    and inheritance["fork_id"] == fork["fork_id"] and inheritance["fork_sha256"] == digest(fork),
                    "Inherited grant fork provenance changed")
            original, view = self._grant(connection, parent, parent_scope, inheritance["parent_grant_id"])
            require(digest(original) == inheritance["parent_grant_sha256"]
                    and {"grant_id": original["grant_id"], "grant_sha256": digest(original)} in fork["result_grants"]
                    and view["identity"] == grant["identity"] == original["identity"],
                    "Inherited result must preserve exact original publication ownership")
        else:
            view = self._result(connection, grant["identity"]["publication_id"])
        require(view["identity"] == grant["identity"]
                and (inherited or view["identity"]["branch_id"] == scope["branch_id"]),
                "Granted evaluation identity or branch changed")
        return grant, view

    def _fork_record(self, connection, state):
        """Read an immutable fork edge and its frozen, not mutable, parent state."""
        record = self._meta(connection, FORK + state["session_id"])
        require(type(record) is dict and record.get("schema_version") == 1
                and record.get("child_session_id") == state["session_id"]
                and record.get("fork_id") == "irf_" + digest({k: v for k, v in record.items() if k != "fork_id"})
                and record["child_scope_sha256"] == digest(self._scope(connection, state))
                and record["child_branch_id"] == state["branch_id"]
                and record["parent_session_id"] == state["parent_session_id"]
                and record["release_id"] == state["release_id"]
                and record["release_source_sha256"] == digest(self.source_fingerprints()),
                "Explicit immutable fork lineage required")
        # Check the chain without relying on arbitrary current parent heads.
        seen, cursor = {state["session_id"]}, record
        for _ in range(MAX_FORK_DEPTH):
            parent_id = cursor["parent_session_id"]
            require(parent_id not in seen, "Fork lineage cycle")
            seen.add(parent_id)
            ancestor = self._meta(connection, FORK + parent_id)
            if ancestor is None:
                break
            require(ancestor.get("fork_id") == "irf_" + digest({k: v for k, v in ancestor.items() if k != "fork_id"}),
                    "Fork ancestor identity changed")
            cursor = ancestor
        else:
            raise ContractError("Fork lineage exceeds bound")
        _, blob = self._registered(connection, record["parent_state_sha256"], private=True)
        parent = json.loads(blob)
        require(parent["session_id"] == record["parent_session_id"] and parent["version"] == record["parent_version"]
                and parent["release_id"] == record["release_id"] and parent["branch_id"] == record["parent_branch_id"],
                "Frozen fork parent identity changed")
        _conversation(parent["conversation"])
        parent_scope = self._scope(connection, parent)
        require(digest(parent_scope) == record["parent_scope_sha256"], "Frozen parent scope changed")
        parent_branch = self.runtime._row(connection, "branches", record["parent_branch_id"])
        child_branch = self.runtime._row(connection, "branches", record["child_branch_id"])
        require(digest(parent_branch) == record["parent_branch_sha256"]
                and digest(child_branch) == record["child_branch_sha256"]
                and (parent_branch["id"] == child_branch["id"] or
                     child_branch["parent_branch_id"] == parent_branch["id"]
                     and child_branch["question_id"] == parent_branch["question_id"]),
                "Only the exact same or direct child branch inherits access")
        return record, parent, parent_scope

    def _branch_runs(self, connection, branch_ids):
        rows = connection.execute("SELECT e.*,s.body AS scientific_spec FROM executions e JOIN specifications s ON s.id=e.spec_id")
        runs = []
        for row in rows:
            spec = json.loads(row["scientific_spec"])
            unscoped = spec.get("kind") == "remote_operator_training_v1" and "branch_id" not in spec
            if spec.get("branch_id") in branch_ids or unscoped:
                run = dict(row)
                require(run["status"] in TERMINAL and not run["needs_reconciliation"],
                        "Unscoped remote training obligation prevents fork" if unscoped else "Branch has unresolved work")
                self._financially_settled(connection, run)
                runs.append(run["id"])
        return sorted(runs)

    def _settled_model_lineage(self, connection, model_id, seen=()):
        require(model_id not in seen and len(seen) < 256, "Model lineage is cyclic or over-bound")
        value = self.catalog.models.require_evaluation_model(connection, model_id)
        financial = value["financial_status"]
        require(financial is None or financial["state"] == "verified_final_bill_settled"
                and financial["reservation_released"] is True, "Remote model obligation is not settled for fork")
        for parent_id in value["model"]["parents"]:
            self._settled_model_lineage(connection, parent_id, (*seen, model_id))

    def _settled_grant(self, connection, view):
        require(view["financial_status"]["evaluation"]["state"] == "verified_final_bill_settled"
                and view["financial_status"]["evaluation"]["reservation_released"] is True,
                "Remote evaluation obligation is not settled for fork")
        run = self.runtime._row(connection, "executions", view["identity"]["execution_id"])
        self._financially_settled(connection, run)
        self._settled_model_lineage(connection, view["identity"]["model_id"])

    def _inherited_history(self, connection, state):
        inherited = self._meta(connection, FORK + state["session_id"])
        require((state["parent_session_id"] is None) == (inherited is None),
                "Frozen fork parent and immutable lineage record must exist together")
        if inherited is None:
            return
        record, parent, parent_scope = self._fork_record(connection, state)
        self._provider_history(connection, parent, settled=True)
        self._settled_tool_dependencies(connection, parent)
        for run_id in record["source_execution_ids"]:
            run = self.runtime._row(connection, "executions", run_id)
            require(run["status"] in TERMINAL and not run["needs_reconciliation"], "Inherited execution became unresolved")
            self._financially_settled(connection, run)
        for item in record["result_grants"]:
            parent_grant, view = self._grant(connection, parent, parent_scope, item["grant_id"])
            require(digest(parent_grant) == item["grant_sha256"], "Original result grant changed")
            self._settled_grant(connection, view)
        for model_id in parent_scope["model_ids"]:
            if self._guard_model(connection, model_id):
                self._settled_model_lineage(connection, model_id)
        for item in record["record_grants"]:
            self._inherited_record(connection, state, item["record_id"], record=record)

    def _record_inventory(self, connection, state, scope):
        identities = set(scope["record_ids"])
        for row in connection.execute("SELECT key,value FROM meta WHERE substr(key,1,?)=?", (len(RECORD_OWNER), RECORD_OWNER)):
            owner = json.loads(row["value"])
            if owner == {"session_id": state["session_id"], "scope_sha256": digest(scope)}:
                identities.add(row["key"][len(RECORD_OWNER):])
        prior = self._meta(connection, FORK + state["session_id"])
        if prior is not None:
            identities.update(item["record_id"] for item in prior["record_grants"])
        require(len(identities) <= 128, "Inherited notebook record inventory exceeds bound")
        records = []
        for record_id in sorted(identities):
            row = self._record_permitted(connection, scope, record_id)
            records.append(dict(record_id=record_id, origin_branch_id=row["branch_id"], body_sha256=digest(json.loads(row["body"])),
                                owner=self._meta(connection, RECORD_OWNER + record_id)))
        return records

    def _inherited_record(self, connection, state, record_id, *, record=None):
        record = record or self._fork_record(connection, state)[0]
        items = [item for item in record["record_grants"] if item["record_id"] == record_id]
        require(len(items) == 1, "Notebook record has no exact inherited grant")
        item, row = items[0], self.runtime._row(connection, "records", record_id)
        require(row["branch_id"] == item["origin_branch_id"] and digest(json.loads(row["body"])) == item["body_sha256"]
                and self._meta(connection, RECORD_OWNER + record_id) == item["owner"]
                and connection.execute("SELECT 1 FROM branch_records WHERE branch_id=? AND record_id=?",
                                       (state["branch_id"], record_id)).fetchone() is not None,
                "Inherited notebook identity or branch membership changed")
        return row

    def _record_permitted(self, connection, scope, record_id):
        fork = self._meta(connection, FORK + scope["session_id"])
        if fork is not None and any(item["record_id"] == record_id for item in fork["record_grants"]):
            state, _ = self._load(connection, scope["session_id"])
            return self._inherited_record(connection, state, record_id)
        return super()._record_permitted(connection, scope, record_id)

    def grant_catalog_result(self, session_id, publication_id, *, expected_version, expected_head, command_id):
        """Append one exact grant at a ready boundary; never alter original scope."""
        _identifier(session_id); _identifier(command_id); require_digest(expected_head)
        require(type(expected_version) is int and expected_version > 0, "Explicit session version required")
        payload = dict(session_id=session_id, publication_id=publication_id, expected_version=expected_version)
        kind = "investigator.remote.result_granted"
        previous = self._replay(kind, payload, command_id)
        if previous:
            # Command response is historical. Never report replay as fresh scientific usability.
            with self.runtime._read() as connection:
                state, _ = self._load(connection, session_id)
                candidates = [self._meta(connection, GRANT + item) for item in self._grants(connection, session_id)]
                matching = [g for g in candidates if g["granted_after_version"] == expected_version
                            and g["identity"]["publication_id"] == publication_id]
                require(len(matching) == 1, "Retained grant command has no unique owned result")
                grant_id = matching[0]["grant_id"]
                try:
                    self._inherited_history(connection, state)
                    self._grant(connection, state, self._scope(connection, state), grant_id)
                    usable = True
                except ContractError:
                    usable = False
            return {**previous, "grant_id": grant_id, "command_replayed": True, "current_result_usable": usable}
        state = self._state_at(session_id, expected_version)
        before = _plain(state)
        def checked(connection):
            current, _ = self._load(connection, session_id)
            require(current == before and current["pending_provider"] is None
                    and current["conversation"]["outcome"] == "ready" and not current["conversation"]["pending"],
                    "Grant requires an unchanged ready session without pending provider or tools")
            self._provider_history(connection, current)
            scope = self._scope(connection, current)
            view = self._result(connection, publication_id)
            require(view["identity"]["branch_id"] == scope["branch_id"], "Evaluation belongs to another branch")
            existing = self._grants(connection, session_id)
            require(len(existing) < MAX_GRANTS, "Remote result grant inventory is full")
            require(all(self._meta(connection, GRANT + gid)["identity"]["publication_id"] != publication_id
                        for gid in existing), "Publication is already granted; use its original grant")
            return scope, view["identity"]
        with self.runtime._read() as connection:
            scope, identity = checked(connection)
        grant = dict(schema_version=1, session_id=session_id, branch_id=scope["branch_id"],
                     scope_sha256=digest(scope), release_id=state["release_id"],
                     release_source_sha256=digest(self.source_fingerprints()), granted_after_version=expected_version,
                     identity=identity, authorship="coordinator_supplied_result_not_investigator_proposal")
        grant["grant_id"] = "irg_" + digest(grant)
        def validate(connection):
            require(checked(connection) == (scope, identity), "Grant source changed before commit")
            connection.execute("INSERT INTO meta VALUES(?,?)", (GRANT + grant["grant_id"], canonical_json(grant).decode()))
            connection.execute("INSERT INTO meta VALUES(?,?)", (GRANT_OWNER + session_id + ":" + grant["grant_id"], canonical_json(grant["grant_id"]).decode()))
        result = self._commit(kind, payload, state, expected_version, expected_head=expected_head,
                              command_id=command_id, validate=validate)
        return {**result, "grant_id": grant["grant_id"], "command_replayed": False, "current_result_usable": True}

    def tools(self, session_id):
        tools = super().tools(session_id)
        with self.runtime._read() as connection:
            state, _ = self._load(connection, session_id)
            self._inherited_history(connection, state)
            grants = self._grants(connection, session_id)
            for grant_id in grants:
                self._grant(connection, state, self._scope(connection, state), grant_id)
            if model_grant_ids(connection, session_id):
                tools = apply_model_tool_definitions(tools, state["conversation"]["route_name"],
                    self._permitted_model_ids(connection, state, self._scope(connection, state)))
        if grants:
            tools.append(self._result_tool(state["conversation"]["route_name"], grants))
            tools.extend(self._output_tools(state["conversation"]["route_name"], grants))
        return tools

    @staticmethod
    def _output_tools(route, grants):
        result = []
        for name in sorted(OUTPUT_TOOLS):
            properties = {"grant_id": {"type": "string", "enum": grants}}
            if name == "evaluation_output_page":
                properties.update(manifest_sha256={"type": "string"}, page_index={"type": "integer", "minimum": 0, "maximum": 31})
            schema = {"type": "object", "properties": properties, "required": list(properties), "additionalProperties": False}
            description = ("Read the exact development output manifest; this declares retrievable pages, not pages you have received."
                           if name.endswith("manifest") else
                           "Read every input, edit, oracle target and prediction value for one manifest-bound development page. All 32 pages are needed for complete output delivery.")
            result.append({"name": name, "description": description, "input_schema": schema} if route == "anthropic_direct" else
                          {"type": "function", "function": {"name": name, "description": description, "parameters": schema}})
        return result

    @staticmethod
    def _result_tool(route, grants):
        schema = {"type": "object", "properties": {"grant_id": {"type": "string", "enum": grants}},
                  "required": ["grant_id"], "additionalProperties": False}
        description = ("Read one complete published development evaluation envelope from its exact coordinator grant. "
                       "This includes verified metrics and artifact references, not raw prediction, data or model bytes. "
                       "A grant does not imply you proposed the experiment or establish scientific advantage.")
        if route == "anthropic_direct":
            return {"name": "evaluation_result", "description": description, "input_schema": schema}
        return {"type": "function", "function": {"name": "evaluation_result", "description": description, "parameters": schema}}

    def _request_binding(self, connection, state, *args, **kwargs):
        run, attempt, prepared = super()._request_binding(connection, state, *args, **kwargs)
        scope = self._scope(connection, state)
        grants = self._grants(connection, state["session_id"])
        for grant_id in grants:
            self._grant(connection, state, scope, grant_id)
        tools = json.loads(prepared.body).get("tools", [])
        route = state["conversation"]["route_name"]
        require(type(tools) is list, "Owned request tool manifest is invalid")
        definitions = [tool if route == "anthropic_direct" else tool.get("function", {}) for tool in tools]
        names = [item.get("name") for item in definitions]
        expected_names = set(scope["tools"]) - ({"experiment_result"} if not scope["approved_specifications"] else set())
        expected_names |= {"evaluation_result", *OUTPUT_TOOLS} if grants else set()
        require(len(names) == len(set(names)) and set(names) == expected_names,
                "Owned request tools differ from explicitly installed scope and result grants")
        actual = [tool for tool, name in zip(tools, names) if name == "evaluation_result"]
        require(actual == ([self._result_tool(route, grants)] if grants else []),
                "Owned request result grant manifest changed")
        actual_outputs = [tool for tool, name in zip(tools, names) if name in OUTPUT_TOOLS]
        require(actual_outputs == (self._output_tools(route, grants) if grants else []), "Owned request output tool manifest changed")
        ordinary = InvestigatorToolsV2._tool_definitions(scope, route)
        historical_models = []
        for gid in model_grant_ids(connection, state["session_id"]):
            candidate = self._meta(connection, MODEL_GRANT + gid)
            if candidate["granted_after_version"] < state["version"]:
                historical_models.append(candidate)
        if historical_models:
            ordinary = apply_model_tool_definitions(ordinary, route, self._permitted_model_ids(connection, state, scope))
        require(canonical_json([tool for tool, name in zip(tools, names) if name not in {"evaluation_result", *OUTPUT_TOOLS}])
            == canonical_json(ordinary), "Owned model access tool definitions changed")
        return run, attempt, prepared

    def _guard_artifacts(self, connection, digests, branch_id=None, scope=None):
        for sha in digests:
            view = self.catalog.require_artifact(connection, sha)
            if view is not None:
                require(view["current_usable"] is True and view["artifact"]["visibility"] == "development",
                        "Remote catalog artifact is no longer usable")
                require(sha == view["identity"]["result_sha256"] == view["artifact"]["sha256"],
                        "Remote result grants never expose raw predictions or evaluation data")
                if branch_id is not None and view["identity"]["branch_id"] != branch_id:
                    require(scope is not None, "Remote catalog evidence belongs to another branch")
                    state, _ = self._load(connection, scope["session_id"])
                    matching = []
                    for gid in self._grants(connection, state["session_id"]):
                        candidate = self._meta(connection, GRANT + gid)
                        if candidate["identity"]["result_sha256"] == sha:
                            matching.append(self._grant(connection, state, scope, gid)[0])
                    require(len(matching) == 1 and matching[0]["schema_version"] == 2,
                            "Cross-branch evidence needs exact inherited result lineage")

    def _evidence(self, connection, digests):
        self._guard_artifacts(connection, digests)
        return super()._evidence(connection, digests)

    def _visible(self, connection, scope, digests):
        require(type(digests) is list and all(isinstance(sha, str) for sha in digests), "Exact evidence identities required")
        self._guard_artifacts(connection, digests, scope["branch_id"], scope)
        permitted = set(scope["evidence_ids"])
        if set(digests) - permitted:
            state, _ = self._load(connection, scope["session_id"])
            require(self._scope(connection, state) == scope, "Original evidence scope changed")
            for grant_id in self._grants(connection, state["session_id"]):
                candidate = self._meta(connection, GRANT + grant_id)
                if candidate.get("identity", {}).get("result_sha256") in digests:
                    _, view = self._grant(connection, state, scope, grant_id)
                    permitted.add(view["identity"]["result_sha256"])
        # This transient read filter is not committed, hashed as a scope, or
        # passed to notebook ownership checks. Only exact result envelopes expand.
        return super()._visible(connection, {**scope, "evidence_ids": sorted(permitted)}, digests)

    def _guard_model(self, connection, model_id):
        body = json.loads(self.runtime._row(connection, "models", model_id)["body"])
        marked = (MODEL_MARKER in body["provenance"] or "catalog:tiny-parent-import-v1" in body["provenance"]
                  or self._meta(connection, MODEL_POINTER + model_id) is not None)
        if marked:
            current = self.catalog.models.require_evaluation_model(connection, model_id)
            require(current["current_usable"] is True and current["model"] == {"id": model_id, **body},
                    "Remote model is no longer usable")
        return marked

    def _operation(self, connection, scope, call):
        if call["name"] == "notebook_read":
            args = call["arguments"]
            _fields(args, {"record_ids"})
            require(type(args["record_ids"]) is list and len(args["record_ids"]) <= 32
                    and all(isinstance(value, str) for value in args["record_ids"]), "Bounded notebook selection required")
            allowed = set(scope["evidence_ids"])
            for grant_id in self._grants(connection, scope["session_id"]):
                candidate = self._meta(connection, GRANT + grant_id)
                allowed.add(candidate["identity"]["result_sha256"])
            records, evidence = [], []
            for record_id in args["record_ids"]:
                row = self._record_permitted(connection, scope, record_id)
                body = json.loads(row["body"])
                refs = [ref["sha256"] for ref in body["evidence"] if ref["sha256"] in allowed]
                evidence.extend(refs)
                records.append({"record_id": record_id, "kind": body["kind"], "statement": body["statement"],
                                "needs_reassessment": bool(row["needs_reassessment"]),
                                "artifacts": self._visible(connection, scope, refs)})
            return "completed", "notebook_observation", {"records": records}, sorted(set(evidence)), []
        if call["name"] in {"model_describe", "training_propose"}:
            key = "model_id" if call["name"] == "model_describe" else "parent_model_id"
            model_id = call["arguments"].get(key) if type(call["arguments"]) is dict else None
            state, _ = self._load(connection, scope["session_id"])
            version = self._model_request_version(connection, state["session_id"], state["version"])
            grant = self._model_access(connection, state, scope, model_id, version=version)
            marked = self._guard_model(connection, model_id)
            result = super()._operation(connection, scope, call)
            if grant is not None:
                status, kind, data, evidence, dependencies = result
                return status, kind, data, evidence, [*dependencies, dict(kind=MODEL_DEPENDENCY, grant_id=grant["grant_id"],
                    grant_sha256=digest(grant), identity=grant["identity"])]
            elif marked:
                status, kind, data, evidence, dependencies = result
                return status, kind, data, evidence, [*dependencies, {"kind": "remote_model_guard_v1", "model_id": model_id}]
            return result
        return super()._operation(connection, scope, call)

    def invoke(self, session_id, call_id, *, expected_version):
        require(type(expected_version) is int and expected_version > 0, "Explicit batch version required")
        identity = _identity(_identifier(session_id), expected_version, _text(call_id, 800))
        with self.runtime._read() as connection:
            state, _ = self._load(connection, session_id)
            prior = self._receipt(connection, identity)
            if prior:
                self._inherited_history(connection, state)
                self._check_receipt(connection, state, self._scope(connection, state), prior[1])
                return {"receipt_sha256": prior[0]["sha256"], "status": prior[0]["status"],
                        "result_kind": prior[0]["result_kind"], "duplicate": True, "current_receipt_valid": True,
                        "current_result_usable": prior[1]["status"] == "completed" and prior[1]["result_kind"] == "remote_development_evaluation",
                        "dispatch_authorized": False}
            state, scope, call = self._owned(connection, identity)
        if call["name"] not in {"evaluation_result", *OUTPUT_TOOLS}:
            return super().invoke(session_id, call_id, expected_version=expected_version)
        payload = {**identity, "tool_sha256": digest(call["name"]), "arguments_sha256": digest(call["arguments"])}
        def validate(connection):
            require(self._owned(connection, identity) == (state, scope, call), "Owned evaluation invocation changed")
        def action(connection):
            validate(connection)
            required = {"grant_id", "manifest_sha256", "page_index"} if call["name"] == "evaluation_output_page" else {"grant_id"}
            _fields(call["arguments"], required)
            grant, view = self._grant(connection, state, scope, call["arguments"]["grant_id"])
            if call["name"] in OUTPUT_TOOLS:
                page = call["name"] == "evaluation_output_page"
                projection = (self.output_access.page(connection, view["identity"]["publication_id"],
                    manifest_sha256=call["arguments"]["manifest_sha256"], page_index=call["arguments"]["page_index"])
                    if page else self.output_access.manifest(connection, view["identity"]["publication_id"]))
                data = {"grant_id": grant["grant_id"], **projection}
                dep = dict(kind="remote_development_output_page_v1" if page else "remote_development_output_manifest_v1",
                    grant_id=grant["grant_id"], grant_sha256=digest(grant), identity=view["identity"],
                    manifest_sha256=projection["manifest_sha256"])
                if page:
                    dep.update(page_index=call["arguments"]["page_index"], page_sha256=projection["page_sha256"])
                return self._retain(connection, identity, scope, call, "completed", "remote_development_output_page" if page else "remote_development_output_manifest",
                                    data, evidence=[view["artifact"]["sha256"]], dependencies=[dep])
            data = {"identity": view["identity"], "artifact": view["artifact"], "evaluation": view["body"],
                    "delivery": "complete_published_development_envelope_not_raw_outputs",
                    "authorship": grant["authorship"], "scientific_advantage_established": False}
            dependency = {"kind": DEPENDENCY_KIND, "grant_id": grant["grant_id"], "grant_sha256": digest(grant),
                          "identity": view["identity"]}
            return self._retain(connection, identity, scope, call, "completed", "remote_development_evaluation",
                                data, evidence=[view["artifact"]["sha256"]], dependencies=[dependency])
        command_id = "v2-tool:" + digest(identity)
        try:
            return self.runtime._mutate("investigator.remote.result_invoked", payload, action, command_id=command_id)
        except ContractError:
            def refuse(connection):
                validate(connection)
                return self._retain(connection, identity, scope, call, "refused", "refusal",
                    {"reason": "No complete currently usable owned development result within the byte bound; no substitute or truncated result was delivered."})
            return self.runtime._mutate("investigator.remote.result_refused", payload, refuse, command_id=command_id)

    def _check_receipt(self, connection, state, scope, result):
        ordinary, result_evidence = [], []
        for dependency in result["dependencies"]:
            if dependency.get("kind") in OUTPUT_DEPENDENCIES:
                page = dependency["kind"] == "remote_development_output_page_v1"
                keys = {"kind", "grant_id", "grant_sha256", "identity", "manifest_sha256"} | ({"page_index", "page_sha256"} if page else set())
                require(set(dependency) == keys, "Unknown output dependency fields")
                grant, view = self._grant(connection, state, scope, dependency["grant_id"])
                require(digest(grant) == dependency["grant_sha256"] and view["identity"] == dependency["identity"],
                        "Owned output grant changed")
                projection = (self.output_access.page(connection, view["identity"]["publication_id"],
                    manifest_sha256=dependency["manifest_sha256"], page_index=dependency["page_index"])
                    if page else self.output_access.manifest(connection, view["identity"]["publication_id"]))
                require(projection["manifest_sha256"] == dependency["manifest_sha256"]
                        and (not page or projection["page_sha256"] == dependency["page_sha256"])
                        and result["status"] == "completed"
                        and result["result_kind"] == ("remote_development_output_page" if page else "remote_development_output_manifest")
                        and result["data"] == {"grant_id": grant["grant_id"], **projection}, "Output receipt values or exact page identity changed")
                result_evidence.append(view["identity"]["result_sha256"])
            elif dependency.get("kind") == DEPENDENCY_KIND:
                require(set(dependency) == {"kind", "grant_id", "grant_sha256", "identity"}, "Unknown evaluation dependency fields")
                grant, view = self._grant(connection, state, scope, dependency["grant_id"])
                require(digest(grant) == dependency["grant_sha256"] and view["identity"] == dependency["identity"],
                        "Evaluation grant dependency changed")
                require(result["result_kind"] == "remote_development_evaluation" and result["status"] == "completed"
                        and result["data"] == {"identity": view["identity"], "artifact": view["artifact"], "evaluation": view["body"],
                            "delivery": "complete_published_development_envelope_not_raw_outputs",
                            "authorship": grant["authorship"], "scientific_advantage_established": False},
                        "Owned result content is not the complete verified envelope")
                result_evidence.append(view["artifact"]["sha256"])
            elif dependency.get("kind") == "remote_model_guard_v1":
                require(set(dependency) == {"kind", "model_id"} and dependency["model_id"] in scope["model_ids"]
                        and self._guard_model(connection, dependency["model_id"]), "Remote model dependency changed")
            elif dependency.get("kind") == MODEL_DEPENDENCY:
                require(set(dependency) == {"kind", "grant_id", "grant_sha256", "identity"}
                        and result["status"] == "completed" and result["tool"] in {"model_describe", "training_propose"},
                        "Unknown model-access dependency")
                version = self._model_request_version(connection, state["session_id"], result["identity"]["batch_version"])
                grant = self._model_access(connection, state, scope, dependency["identity"]["model_id"], version=version)
                require(grant is not None and grant["grant_id"] == dependency["grant_id"]
                        and digest(grant) == dependency["grant_sha256"]
                        and canonical_json(grant["identity"]) == canonical_json(dependency["identity"]),
                        "Model-access receipt grant changed")
                selected = result["data"]["model_id"] if result["tool"] == "model_describe" else result["data"]["proposal"]["parent_model_id"]
                require(selected == grant["identity"]["model_id"] and result["result_kind"] ==
                    ("model_metadata" if result["tool"] == "model_describe" else "training_proposal"), "Model receipt uses another grant")
            else:
                ordinary.append(dependency)
        if result["result_kind"] in {"remote_development_evaluation", "remote_development_output_manifest", "remote_development_output_page"}:
            require(len(result_evidence) == 1 and result["exposed_evidence"] == result_evidence,
                    "Owned evaluation result has no exact typed dependency")
        self._guard_artifacts(connection, result["exposed_evidence"], scope["branch_id"], scope)
        return super()._check_receipt(connection, state, scope, {**result, "dependencies": ordinary,
            "exposed_evidence": [sha for sha in result["exposed_evidence"] if sha not in result_evidence]})

    def _provider_history(self, connection, state, *, settled=False):
        super()._provider_history(connection, state, settled=settled)
        self._inherited_history(connection, state)
        self._guard_artifacts(connection, state["conversation"]["exposed_evidence"], state["branch_id"], self._scope(connection, state))
        self._permitted_model_ids(connection, state, self._scope(connection, state))

    def inspect_receipt(self, session_id, batch_version, call_id):
        with self.runtime._read() as connection:
            state, _ = self._load(connection, session_id)
            self._inherited_history(connection, state)
            value = self._receipt(connection, _identity(session_id, batch_version, call_id))
            require(value is not None, "No owned typed receipt")
            self._check_receipt(connection, state, self._scope(connection, state), value[1])
            return {**value[1], "read_only": True, "current_receipt_valid": True,
                    "current_result_usable": value[1]["status"] == "completed" and value[1]["result_kind"] == "remote_development_evaluation"}

    def deliver(self, session_id, *, expected_version, expected_head=None, command_id=None):
        # The base command replay is historical. Guard current history and the
        # old batch before allowing that response to represent usability today.
        with self.runtime._read() as connection:
            state, _ = self._load(connection, session_id)
            self._provider_history(connection, state)
            for item in state["tool_history"]:
                if item["identity"]["batch_version"] == expected_version:
                    _, result = self._receipt(connection, item["identity"])
                    self._check_receipt(connection, state, self._scope(connection, state), result)
        return super().deliver(session_id, expected_version=expected_version, expected_head=expected_head, command_id=command_id)

    def _settled_tools(self, connection, state):
        self._provider_history(connection, state)
        self._settled_tool_dependencies(connection, state)

    def _settled_tool_dependencies(self, connection, state):
        """Only local tool settlement checks; caller already checked its history."""
        for item in state["tool_history"]:
            _, result = self._receipt(connection, item["identity"])
            for dependency in result["dependencies"]:
                if dependency.get("kind") in {DEPENDENCY_KIND, "remote_model_guard_v1", MODEL_DEPENDENCY, *OUTPUT_DEPENDENCIES}:
                    # These are current verified science dependencies, not a
                    # claim that an unknown financial obligation was settled.
                    continue
                run = self.runtime._row(connection, "executions", dependency["execution_id"])
                require(run["status"] in {"completed", "failed", "refused", "cancelled_unsent"}
                        and not run["needs_reconciliation"], "Unresolved typed tool execution prevents a settled fork")
                self._financially_settled(connection, run)

    def _delivered_output_exposure(self, connection, state):
        """Only receipts already committed into delivered history count as seen."""
        observations = {}
        for item in state["tool_history"]:
            _, receipt = self._receipt(connection, item["identity"])
            if receipt["status"] != "completed":
                continue
            for dependency in receipt["dependencies"]:
                if dependency.get("kind") not in OUTPUT_DEPENDENCIES:
                    continue
                self._check_receipt(connection, state, self._scope(connection, state), receipt)
                key = (dependency["identity"]["publication_id"], dependency["manifest_sha256"])
                observation = observations.setdefault(key, dict(source_session_id=state["session_id"],
                    publication_id=key[0], manifest_sha256=key[1], manifest_delivered=False, pages={}))
                if dependency["kind"] == "remote_development_output_manifest_v1":
                    observation["manifest_delivered"] = True
                else:
                    index, sha = dependency["page_index"], dependency["page_sha256"]
                    require(index not in observation["pages"] or observation["pages"][index] == sha, "Delivered output page conflict")
                    observation["pages"][index] = sha
        result = []
        for key in sorted(observations):
            value = observations[key]
            result.append({**value, "pages": [dict(page_index=index, page_sha256=sha) for index, sha in sorted(value["pages"].items())]})
        return result

    def output_coverage(self, session_id, grant_id):
        """Inert current coverage projection, never a new delivery or execution."""
        with self.runtime._read() as connection:
            state, _ = self._load(connection, session_id)
            self._provider_history(connection, state)
            grant, view = self._grant(connection, state, self._scope(connection, state), grant_id)
            wrapper = self.output_access.manifest(connection, view["identity"]["publication_id"])
            manifest = wrapper["manifest"]
            own = [item for item in self._delivered_output_exposure(connection, state)
                   if item["publication_id"] == view["identity"]["publication_id"] and item["manifest_sha256"] == wrapper["manifest_sha256"]]
            current = own[0] if own else dict(source_session_id=session_id, publication_id=view["identity"]["publication_id"],
                                           manifest_sha256=wrapper["manifest_sha256"], manifest_delivered=False, pages=[])
            expected = {page["page_index"]: page["page_sha256"] for page in manifest["pages"]}
            actual = {page["page_index"]: page["page_sha256"] for page in current["pages"]}
            require(all(expected.get(index) == sha for index, sha in actual.items()), "Delivered pages differ from current manifest")
            fork = self._meta(connection, FORK + session_id)
            inherited = [] if fork is None else [item for item in fork["inherited_output_exposure"]
                if item["publication_id"] == view["identity"]["publication_id"]]
            require(all(item["manifest_sha256"] == wrapper["manifest_sha256"]
                        and all(expected.get(page["page_index"]) == page["page_sha256"] for page in item["pages"])
                        for item in inherited), "Inherited output exposure differs from current manifest")
            return dict(schema_version=1, session_id=session_id, grant_id=grant_id,
                publication_id=view["identity"]["publication_id"], manifest_sha256=wrapper["manifest_sha256"],
                pages_required=manifest["pages_total"], delivered_this_session=current,
                inherited_prior_exposure=inherited, current_session_complete=actual == expected,
                read_only=True, limitation="Prior exposure is not child delivery; invocation and manifest retrieval alone do not establish full output delivery.")

    def _proposal_event(self, connection, row):
        event = dict(row)
        payload = json.loads(event["payload"])
        material = {key: event[key] for key in ("seq", "id", "kind", "previous_hash", "created_at")}
        require(digest({**material, "payload": payload}) == event["hash"], "Retained proposal event changed")
        previous = connection.execute("SELECT hash FROM events WHERE seq=?", (event["seq"] - 1,)).fetchone()
        following = connection.execute("SELECT previous_hash FROM events WHERE seq=?", (event["seq"] + 1,)).fetchone()
        require(event["previous_hash"] == (previous[0] if previous else "0" * 64)
                and (following is None or following[0] == event["hash"]), "Retained proposal event chain changed")
        return {**event, "payload": payload}

    def _proposal_state(self, connection, session_id, version):
        """Read one already committed session version; never reconstruct a missing one."""
        require(type(version) is int and 0 < version <= 100000, "Bounded retained session version required")
        rows = connection.execute("SELECT * FROM events WHERE json_extract(payload,'$.result.session_id')=? "
                                  "AND json_extract(payload,'$.result.version')=? LIMIT 2", (session_id, version)).fetchall()
        require(len(rows) == 1, "Proposal requires a unique retained session event")
        event = self._proposal_event(connection, rows[0])
        payload = event["payload"]
        head = payload["result"]
        _, raw = self._registered(connection, head["artifact_sha256"], private=True)
        state = json.loads(raw)
        require(set(state) == {"schema_version", "session_id", "version", "release_id", "branch_id", "parent_session_id",
                    "conversation", "pending_provider", "tool_bindings", "tool_history", "observed_outcomes"}
                and state["schema_version"] == 1 and state["session_id"] == session_id and state["version"] == version,
                "Retained proposal state identity changed")
        conversation = _conversation(state["conversation"])
        expected = dict(schema_version=1, session_id=session_id, version=version, artifact_sha256=digest(state),
            release_id=state["release_id"], route_name=conversation.route_name, branch_id=state["branch_id"],
            parent_session_id=state["parent_session_id"],
            outcome="awaiting_provider" if state["pending_provider"] else conversation.outcome,
            consumed_responses=conversation.consumed_responses, allowance=conversation.allowance,
            pending_tool_count=len(conversation.pending))
        if state["pending_provider"] and state["pending_provider"].get("uncertain"):
            expected["outcome"] = "uncertain"
        require(head == expected and conversation.investigator_id == session_id,
                "Retained proposal state differs from its event publication")
        self._release(connection, state["release_id"])
        self._scope(connection, state)
        return state, event

    def _proposal_record_origin(self, connection, record_id, before_seq):
        row = self.runtime._row(connection, "records", record_id)
        body = json.loads(row["body"])
        candidates = connection.execute("SELECT * FROM events WHERE kind='record.published' "
            "AND json_extract(payload,'$.record.branch_id')=? AND json_extract(payload,'$.record.statement')=? LIMIT 1025",
            (row["branch_id"], body["statement"])).fetchall()
        require(len(candidates) <= 1024, "Notebook origin search exceeds bound")
        origins = []
        for candidate in candidates:
            payload = json.loads(candidate["payload"])
            result, owner = payload["result"], None
            if "tool_identity" in payload:
                tool = payload["tool_identity"]
                identity = {key: tool[key] for key in ("session_id", "batch_version", "call_id")}
                retained = self._receipt(connection, identity)
                require(retained is not None and retained[0]["sha256"] == result["receipt_sha256"],
                        "Notebook publication receipt changed")
                produced = retained[1]
                selected = produced["data"].get("record_id")
                owner = dict(session_id=identity["session_id"], scope_sha256=produced["scope_sha256"])
            else:
                selected = result.get("record_id")
            if selected == record_id:
                event = self._proposal_event(connection, candidate)
                require(event["seq"] <= before_seq and payload["record"] == body
                        and self._meta(connection, RECORD_OWNER + record_id) == owner,
                        "Notebook original body, owner or publication time changed")
                origins.append(dict(record_id=record_id, origin_branch_id=row["branch_id"], body_sha256=digest(body),
                                    owner=owner, publication_event_hash=event["hash"]))
        require(len(origins) == 1, "Exact notebook publication origin missing or ambiguous")
        return origins[0]

    def _proposal_delivered_batch(self, connection, session_id, version):
        """Verify the complete committed result batch, including its literal conversation."""
        batch, produced = self._proposal_state(connection, session_id, version)
        delivered, publication = self._proposal_state(connection, session_id, version + 1)
        require(batch["pending_provider"] is None and batch["conversation"]["outcome"] == "awaiting_tools"
                and publication["kind"] == "investigator.v2.tools_delivered"
                and publication["payload"]["session_id"] == session_id
                and publication["payload"]["expected_version"] == version,
                "Proposal batch has not been completely delivered")
        results, history, receipts = {}, [], []
        scope = self._scope(connection, batch)
        for call in batch["conversation"]["pending"]:
            identity = _identity(session_id, version, call["id"])
            retained = self._receipt(connection, identity)
            require(retained is not None, "Retained delivered receipt is missing")
            pointer, receipt = retained
            require(receipt["tool_sha256"] == digest(call["name"])
                    and receipt["arguments_sha256"] == digest(call["arguments"]), "Delivered owned call changed")
            self._check_receipt(connection, batch, scope, receipt)
            require(call["id"] not in results, "Duplicate delivered call identity")
            results[call["id"]] = dict(status=receipt["status"], content=receipt, exposed_evidence=receipt["exposed_evidence"])
            history.append(dict(interface_version=2, identity=identity, receipt_sha256=pointer["sha256"]))
            receipts.append((call, pointer, receipt))
        expected = {**batch, "version": version + 1,
                    "conversation": asdict(_conversation(batch["conversation"]).deliver(results)),
                    "tool_history": [*batch["tool_history"], *history]}
        require(_plain(expected) == delivered, "Complete delivered conversation differs from retained receipts")
        return batch, delivered, produced, publication, receipts

    def _owned_training_proposal(self, connection, identity, receipt_sha256, *, expected_version=None):
        """Inert coordinator-only provenance; not compilation, scientific approval or execution authority.

        Immutable origin/basis uses the producing request's historical state. Current
        validity is checked anew and reported separately; pending later work is not
        recovered or misrepresented as a settled execution boundary.
        """
        _fields(identity, {"session_id", "batch_version", "call_id"})
        session_id = _identifier(identity["session_id"])
        _text(identity["call_id"], 800); require_digest(receipt_sha256)
        current, _ = self._load(connection, session_id)
        require(expected_version is None or type(expected_version) is int and expected_version == current["version"],
                "Investigator version changed")
        self._provider_history(connection, current)
        batch, delivered, received_event, delivery_event, receipts = self._proposal_delivered_batch(
            connection, session_id, identity["batch_version"])
        scope = self._scope(connection, batch)
        require(scope == self._scope(connection, current) and "training_propose" in scope["tools"],
                "Original proposal scope changed")
        matches = [(call, pointer, receipt) for call, pointer, receipt in receipts if receipt["identity"] == identity]
        require(len(matches) == 1, "Proposal is not uniquely owned by delivered batch")
        call, pointer, receipt = matches[0]
        require(pointer["sha256"] == receipt_sha256 and call["name"] == receipt["tool"] == "training_propose"
                and receipt["status"] == "completed" and receipt["result_kind"] == "training_proposal"
                and receipt["branch_id"] == scope["branch_id"] and receipt["scope_sha256"] == digest(scope)
                and receipt["data"]["proposal"] == call["arguments"]
                and receipt["data"]["approval"] == "not reviewed" and receipt["data"]["execution_queued"] is False
                and receipt["data"]["dispatch_authorized"] is False,
                "Exact completed owned draft receipt required")
        require(sum(item == dict(interface_version=2, identity=identity, receipt_sha256=receipt_sha256)
                    for item in current["tool_history"]) == 1, "Delivered proposal was removed or duplicated")
        invocation = {**identity, "tool_sha256": digest("training_propose"), "arguments_sha256": digest(call["arguments"])}
        command = connection.execute("SELECT * FROM commands WHERE id=?", ("v2-tool:" + digest(identity),)).fetchone()
        require(command is not None and command["request_hash"] == digest(dict(kind="investigator.v2.tool_invoked", payload=invocation))
                and json.loads(command["response"])["receipt_sha256"] == receipt_sha256,
                "Proposal lacks durable owned invocation")
        require(received_event["kind"] == "investigator.response_received", "Proposal batch is not a provider response")
        received = received_event["payload"]
        prior, _ = self._proposal_state(connection, session_id, identity["batch_version"] - 1)
        pending = prior["pending_provider"]
        require(pending is not None and received["expected_version"] == prior["version"]
                and pending["execution_id"] == received["execution_id"] and pending["attempt_id"] == received["attempt_id"],
                "Proposal response is not joined to its pending request")
        request_state, request_event = self._proposal_state(connection, session_id, pending["request_session_version"])
        require(request_state["pending_provider"] is None and request_state["conversation"]["outcome"] == "ready"
                and not request_state["conversation"]["pending"] and request_state["branch_id"] == batch["branch_id"]
                and request_state["tool_history"] == prior["tool_history"]
                and request_state["conversation"] == prior["conversation"], "Original request boundary changed")
        # Base reconstruction validates the exact retained request bytes. The
        # historical grant manifest below, not today's larger inventory, qualifies it.
        run, attempt, prepared = InvestigatorStore._request_binding(self, connection, request_state,
            pending["execution_id"], pending["attempt_id"], pending["request_sha256"], queued=False)
        outcome = connection.execute("SELECT * FROM outcomes WHERE id=?", (received["outcome_id"],)).fetchone()
        require(outcome is not None, "Original proposal provider outcome missing")
        reply = self._receipt_reply(connection, run, attempt, outcome, prepared, received["response_artifact_sha256"])
        require(reply is not None and reply.outcome == "completed", "Original proposal provider response is not completed")
        expected_batch = {**prior, "version": identity["batch_version"], "pending_provider": None,
            "conversation": asdict(_conversation(prior["conversation"]).receive(reply, prepared.route)),
            "observed_outcomes": [*prior["observed_outcomes"], received["outcome_id"]]}
        require(_plain(expected_batch) == batch and received["outcome_id"] not in prior["observed_outcomes"],
                "Proposal batch differs from original provider response")
        bound, bound_event = self._proposal_state(connection, session_id, request_state["version"] + 1)
        require(bound_event["kind"] == "investigator.request_bound"
                and bound_event["payload"]["execution_id"] == run["id"]
                and bound_event["payload"]["attempt_id"] == attempt["id"]
                and bound_event["payload"]["request_sha256"] == prepared.sha256
                and bound["pending_provider"] == {**pending, "uncertain": False}
                and bound["conversation"] == request_state["conversation"], "Original provider binding changed")
        historical_grants = []
        for gid in self._grants(connection, session_id):
            candidate = self._meta(connection, GRANT + gid)
            if candidate["granted_after_version"] < request_state["version"]:
                grant, view = self._grant(connection, request_state, scope, gid)
                historical_grants.append(dict(grant_id=gid, grant_sha256=digest(grant), identity=view["identity"]))
        historical_model_grants = []
        for gid in model_grant_ids(connection, session_id):
            candidate = self._meta(connection, MODEL_GRANT + gid)
            if candidate["granted_after_version"] < request_state["version"]:
                grant = self._model_access(connection, request_state, scope, candidate["identity"]["model_id"])
                historical_model_grants.append(dict(grant_id=gid, grant_sha256=digest(grant), identity=grant["identity"]))
        body = json.loads(prepared.body)
        tools = body.get("tools", [])
        definitions = tools if prepared.route.name == "anthropic_direct" else [item.get("function", {}) for item in tools]
        names = [item.get("name") for item in definitions]
        expected_names = set(scope["tools"]) - ({"experiment_result"} if not scope["approved_specifications"] else set())
        gids = [item["grant_id"] for item in historical_grants]
        expected_names |= {"evaluation_result", *OUTPUT_TOOLS} if gids else set()
        require(len(names) == len(set(names)) and set(names) == expected_names,
                "Historical request capabilities changed")
        ordinary = InvestigatorToolsV2._tool_definitions(scope, prepared.route.name)
        if historical_model_grants:
            ordinary = apply_model_tool_definitions(ordinary, prepared.route.name,
                sorted(set(scope["model_ids"]) | {item["identity"]["model_id"] for item in historical_model_grants}))
        require(canonical_json([tool for tool, name in zip(tools, names) if name not in {"evaluation_result", *OUTPUT_TOOLS}])
                == canonical_json(ordinary),
                "Historical ordinary tool definitions differ from immutable scope")
        require(canonical_json([tool for tool, name in zip(tools, names) if name == "evaluation_result"]) ==
                canonical_json([self._result_tool(prepared.route.name, gids)] if gids else [])
                and canonical_json([tool for tool, name in zip(tools, names) if name in OUTPUT_TOOLS]) ==
                canonical_json(self._output_tools(prepared.route.name, gids) if gids else []), "Historical result grant manifest changed")
        initial, initial_event = self._proposal_state(connection, session_id, 1)
        prompt = json.loads(initial["conversation"]["turns"][0]["content"])
        fork = self._meta(connection, FORK + session_id)
        initial_content = prompt["visible_context"] if fork is not None else prompt["evidence"]
        actual_artifacts = {item["sha256"] for item in initial_content}
        require(self._visible(connection, scope, sorted(actual_artifacts)) == sorted(initial_content, key=lambda item: item["sha256"]),
                "Original visible content differs from current artifact bytes")
        own_receipts, records = [], []
        versions = sorted({item["identity"]["batch_version"] for item in request_state["tool_history"]})
        require(len(versions) <= 1024, "Proposal evidence history exceeds bound")
        for version in versions:
            _, _, _, delivery, earlier = self._proposal_delivered_batch(connection, session_id, version)
            require(delivery["seq"] <= request_event["seq"], "Later evidence cannot be proposal-time knowledge")
            for earlier_call, earlier_pointer, earlier_receipt in earlier:
                item = dict(interface_version=2, identity=earlier_receipt["identity"], receipt_sha256=earlier_pointer["sha256"])
                require(item in request_state["tool_history"], "Historical evidence batch is incomplete")
                own_receipts.append({**item, "delivery_event_hash": delivery["hash"], "status": earlier_receipt["status"],
                                     "result_kind": earlier_receipt["result_kind"]})
                if earlier_receipt["status"] != "completed":
                    continue
                # Output-page receipts expose the envelope's ID as a citation,
                # not its complete content. They are accounted for separately.
                if earlier_receipt["tool"] not in {*OUTPUT_TOOLS, "notebook_append"}:
                    actual_artifacts.update(earlier_receipt["exposed_evidence"])
                notebook = earlier_receipt["data"]
                selected = ([dict(record_id=notebook["record_id"])] if earlier_receipt["result_kind"] == "notebook_command"
                            else notebook["records"] if earlier_receipt["result_kind"] == "notebook_observation" else [])
                for observed in selected:
                    row = self._record_permitted(connection, scope, observed["record_id"])
                    record = json.loads(row["body"])
                    if earlier_receipt["result_kind"] == "notebook_command":
                        declared = self._notebook_record(connection, scope, earlier_call["arguments"])
                        observed_body = {key: record[key] for key in declared}
                        observed_body["evidence"] = [{key: ref[key] for key in ("sha256", "size_bytes", "media_type", "visibility")}
                                                     for ref in record["evidence"]]
                        require(observed_body == declared,
                                "Previously authored notebook body changed")
                    else:
                        require(observed["statement"] == record["statement"] and observed["kind"] == record["kind"],
                                "Previously read notebook body changed")
                    records.append(dict(**self._proposal_record_origin(connection, row["id"], request_event["seq"]),
                        receipt_sha256=earlier_pointer["sha256"],
                        relationship="own_authored_content" if earlier_receipt["result_kind"] == "notebook_command" else "delivered_notebook_read"))
        require(len(own_receipts) == len(request_state["tool_history"]), "Historical evidence history contains duplicates")
        self._guard_artifacts(connection, sorted(actual_artifacts), scope["branch_id"], scope)
        artifacts = []
        for sha in sorted(actual_artifacts):
            metadata, _ = self._registered(connection, sha, visible=True)
            artifacts.append({key: metadata[key] for key in ("sha256", "size_bytes", "media_type", "visibility")})
        own_outputs = self._delivered_output_exposure(connection, request_state)
        for exposure in own_outputs:
            manifest = self.output_access.manifest(connection, exposure["publication_id"])
            expected_pages = manifest["manifest"]["pages"]
            exposure["complete_output_delivered"] = (exposure["manifest_delivered"]
                and exposure["manifest_sha256"] == manifest["manifest_sha256"]
                and exposure["pages"] == [dict(page_index=p["page_index"], page_sha256=p["page_sha256"]) for p in expected_pages])
        basis = dict(schema_version=1, kind="owned_proposal_request_basis_v1", session_id=session_id,
            request_state_sha256=request_event["payload"]["result"]["artifact_sha256"],
            request_sha256=prepared.sha256, initial_state_sha256=initial_event["payload"]["result"]["artifact_sha256"],
            actual_content_artifacts=artifacts, delivered_receipts=own_receipts, notebook_content=records,
            advertised_result_grants=historical_grants, own_output_delivery=own_outputs,
            inherited_prior_exposure=None if fork is None else dict(fork_id=fork["fork_id"], fork_sha256=digest(fork),
                exposed_evidence=fork["inherited_exposed_evidence"], output_exposure=fork["inherited_output_exposure"],
                record_origins=fork["record_grants"], result_grants=fork["result_grants"]),
            limitation="Actual content supplied before the producing request, not proof of comprehension. Inherited prior exposure is not child delivery.")
        if historical_model_grants:
            basis.update(schema_version=2, kind="owned_proposal_request_basis_v2", advertised_model_grants=historical_model_grants)
        require(len(canonical_json(basis)) <= 2 * 1024 * 1024, "Complete proposal basis exceeds bound")
        origin = dict(schema_version=1, session_id=session_id, branch_id=scope["branch_id"], release_id=scope["release_id"],
            scope_sha256=digest(scope), batch_version=identity["batch_version"], call_id=identity["call_id"],
            receipt_sha256=receipt_sha256, arguments_sha256=digest(call["arguments"]), execution_id=run["id"],
            attempt_id=attempt["id"], outcome_id=outcome["id"], spec_id=run["spec_id"], request_sha256=prepared.sha256,
            request_session_version=request_state["version"], request_state_sha256=basis["request_state_sha256"],
            response_received_event_hash=received_event["hash"], delivery_event_hash=delivery_event["hash"], delivered_basis_sha256=digest(basis))
        return dict(proposal=call["arguments"], origin=origin, delivered_basis=basis,
            current_projection=dict(current_receipt_valid=True, current_session_version=current["version"],
                ready_boundary=current["pending_provider"] is None and current["conversation"]["outcome"] == "ready"
                    and not current["conversation"]["pending"],
                financial_settlement="not qualified by this provenance read", dispatch_authorized=False), read_only=True)

    def fork(self, session_id, new_session_id, route_name, context_artifact_sha256, *, expected_version,
             branch_id=None, expected_head=None, command_id=None):
        _identifier(session_id); _identifier(new_session_id); _text(command_id, 200)
        require_digest(expected_head); require_digest(context_artifact_sha256)
        require(session_id != new_session_id and route_name in ROUTES, "New child session and exact supported route required")
        require(type(expected_version) is int and expected_version > 0, "Exact parent version required")
        payload = dict(session_id=session_id, new_session_id=new_session_id, route_name=route_name,
                       context_artifact_sha256=context_artifact_sha256, expected_version=expected_version, branch_id=branch_id)
        kind = "investigator.remote.forked"
        if previous := self._replay(kind, payload, command_id):
            with self.runtime._read() as connection:
                child, _ = self._load(connection, new_session_id)
                record, _, _ = self._fork_record(connection, child)
                require(record["parent_session_id"] == session_id and record["parent_version"] == expected_version
                        and record["context_artifact_sha256"] == context_artifact_sha256
                        and child["conversation"]["route_name"] == route_name,
                        "Fork replay does not match its retained child lineage")
                try:
                    self._provider_history(connection, child)
                    usable = True
                except ContractError:
                    usable = False
            return {**previous, "fork_id": record["fork_id"], "command_replayed": True,
                    "current_inherited_evidence_usable": usable, "dispatch_authorized": False}
        source = self._state_at(session_id, expected_version)
        with self.runtime._read() as connection:
            require(not model_grant_ids(connection, session_id),
                "Model-access grant inheritance is not qualified in this release; no fork was created")
        target_branch = source["branch_id"] if branch_id is None else branch_id
        def checked(connection):
            current, parent_head = self._load(connection, session_id)
            require(current == source and current["pending_provider"] is None
                    and current["conversation"]["outcome"] == "ready" and not current["conversation"]["pending"],
                    "Fork requires an unchanged ready parent with no provider/tool obligation")
            require(self._meta(connection, SESSION_PREFIX + new_session_id) is None
                    and self._meta(connection, FORK + new_session_id) is None
                    and self._meta(connection, SCOPE + new_session_id) is None
                    and not self._grants(connection, new_session_id), "Child identity was already used")
            self._provider_history(connection, current, settled=True)
            self._settled_tool_dependencies(connection, current)
            parent_branch = self.runtime._row(connection, "branches", current["branch_id"])
            child_branch = self.runtime._row(connection, "branches", target_branch)
            require(target_branch == current["branch_id"] or child_branch["parent_branch_id"] == current["branch_id"]
                    and child_branch["question_id"] == parent_branch["question_id"],
                    "Fork target must be the same or a direct child scientific branch")
            source_runs = self._branch_runs(connection, {current["branch_id"], target_branch})
            if target_branch != current["branch_id"]:
                for row in connection.execute("SELECT value FROM meta WHERE substr(key,1,?)=?", (len(SESSION_PREFIX), SESSION_PREFIX)):
                    require(json.loads(row["value"])["branch_id"] != target_branch, "Target branch already has an investigator")
                for row in connection.execute("SELECT body FROM specifications s JOIN executions e ON e.spec_id=s.id"):
                    require(json.loads(row["body"]).get("branch_id") != target_branch, "Target branch already has execution history")
                require(connection.execute("SELECT 1 FROM records WHERE branch_id=?", (target_branch,)).fetchone() is None,
                        "Target branch already has authored records")
            scope = self._scope(connection, current)
            visible = self._visible(connection, scope, [context_artifact_sha256])
            grants = []
            for gid in self._grants(connection, session_id):
                original, view = self._grant(connection, current, scope, gid)
                self._settled_grant(connection, view)
                grants.append(original)
            for model_id in scope["model_ids"]:
                if self._guard_model(connection, model_id):
                    self._settled_model_lineage(connection, model_id)
            records = self._record_inventory(connection, current, scope)
            prior_fork = self._meta(connection, FORK + session_id)
            prior_output = [] if prior_fork is None else prior_fork["inherited_output_exposure"]
            output_exposure = [*prior_output, *self._delivered_output_exposure(connection, current)]
            require(len(output_exposure) <= MAX_FORK_DEPTH * MAX_GRANTS, "Inherited output exposure exceeds bound")
            exposure = sorted(set(current["conversation"]["exposed_evidence"]) | {context_artifact_sha256})
            self._guard_artifacts(connection, exposure, current["branch_id"], scope)
            for sha in exposure:
                self._registered(connection, sha, visible=True)
            # Prevent a new child-of-child edge from exceeding the read bound.
            depth, cursor = 1, current["session_id"]
            while prior := self._meta(connection, FORK + cursor):
                depth += 1
                require(depth <= MAX_FORK_DEPTH, "Fork lineage exceeds bound")
                cursor = prior["parent_session_id"]
            return dict(scope=scope, parent_head=parent_head, parent_branch=parent_branch, child_branch=child_branch,
                        grants=grants, records=records, exposure=exposure, output_exposure=output_exposure,
                        visible=visible, source_runs=source_runs)
        with self.runtime._read() as connection:
            prepared = checked(connection)
        scope = prepared["scope"]
        child_scope = {**scope, "session_id": new_session_id, "branch_id": target_branch,
                       "run_ids": [], "approved_specifications": [], "record_ids": []}
        record = dict(schema_version=1, parent_session_id=session_id, parent_version=expected_version,
            parent_state_sha256=prepared["parent_head"]["artifact_sha256"], parent_scope_sha256=digest(scope),
            parent_branch_id=source["branch_id"], parent_branch_sha256=digest(prepared["parent_branch"]),
            child_session_id=new_session_id, child_scope_sha256=digest(child_scope), child_branch_id=target_branch,
            child_branch_sha256=digest(prepared["child_branch"]), release_id=source["release_id"],
            release_source_sha256=digest(self.source_fingerprints()), context_artifact_sha256=context_artifact_sha256,
            result_grants=[dict(grant_id=g["grant_id"], grant_sha256=digest(g)) for g in prepared["grants"]],
            record_grants=prepared["records"], inherited_exposed_evidence=prepared["exposure"],
            inherited_output_exposure=prepared["output_exposure"],
            source_execution_ids=prepared["source_runs"], unavailable_historical_run_ids=scope["run_ids"],
            limitation="Unscoped historical remote training has a conservative lab-wide settlement guard; not branch-local concurrency qualification.")
        record["fork_id"] = "irf_" + digest(record)
        child_grants = []
        for original in prepared["grants"]:
            value = {key: original[key] for key in ("identity", "authorship")}
            value.update(schema_version=2, session_id=new_session_id, branch_id=target_branch,
                scope_sha256=digest(child_scope), release_id=source["release_id"],
                release_source_sha256=digest(self.source_fingerprints()), granted_after_version=0,
                inheritance=dict(fork_id=record["fork_id"], fork_sha256=digest(record),
                    parent_grant_id=original["grant_id"], parent_grant_sha256=digest(original)))
            value["grant_id"] = "irg_" + digest(value)
            child_grants.append(value)
        context = dict(visible_context=prepared["visible"], fork_id=record["fork_id"],
            inherited_evidence=prepared["exposure"], inherited_record_ids=[item["record_id"] for item in prepared["records"]],
            inherited_prior_output_exposure=prepared["output_exposure"],
            inherited_result_grants=[dict(grant_id=g["grant_id"], original_publication_branch=g["identity"]["branch_id"],
                                         publication_id=g["identity"]["publication_id"]) for g in child_grants],
            historical_run_access=dict(status="not granted to child", run_ids=scope["run_ids"]),
            limitations=["New investigator session: no private provider continuation transferred.",
                         "Inherited evidence records prior exposure, not a new reading or independent discovery.", record["limitation"]])
        conversation = _conversation(source["conversation"]).fork(new_session_id, ROUTES[route_name], canonical_json(context).decode())
        conversation = Conversation(**{**asdict(conversation), "exposed_evidence": tuple(prepared["exposure"])})
        state = self._new_state(new_session_id, target_branch, source["release_id"], conversation, session_id)
        def validate(connection):
            require(checked(connection) == prepared, "Fork source changed before atomic commit")
            connection.execute("INSERT INTO meta VALUES(?,?)", (SCOPE + new_session_id, canonical_json(child_scope).decode()))
            connection.execute("INSERT INTO meta VALUES(?,?)", (FORK + new_session_id, canonical_json(record).decode()))
            for item in child_grants:
                connection.execute("INSERT INTO meta VALUES(?,?)", (GRANT + item["grant_id"], canonical_json(item).decode()))
                connection.execute("INSERT INTO meta VALUES(?,?)", (GRANT_OWNER + new_session_id + ":" + item["grant_id"], canonical_json(item["grant_id"]).decode()))
            for item in prepared["records"]:
                connection.execute("INSERT OR IGNORE INTO branch_records VALUES(?,?)", (target_branch, item["record_id"]))
            for sha in prepared["exposure"]:
                connection.execute("INSERT OR IGNORE INTO branch_evidence VALUES(?,?)", (target_branch, sha))
        result = self._commit(kind, payload, state, 0, expected_head=expected_head, command_id=command_id, validate=validate)
        return {**result, "fork_id": record["fork_id"], "command_replayed": False,
                "current_inherited_evidence_usable": True, "dispatch_authorized": False}


class RemoteTypedProviderExecutor(ProviderExecutor):
    """Explicit provider executor selection; inherited one-shot effects unchanged."""
    def __init_subclass__(cls, **kwargs):
        raise TypeError("Remote typed provider executor does not support subclasses")

    def __init__(self, runtime, *, catalog, transport=None, credential_reader=None):
        super().__init__(runtime, transport=transport, credential_reader=credential_reader)
        object.__setattr__(self, "store", InvestigatorRemoteTools(runtime, catalog=catalog))

    def __setattr__(self, name, value):
        if name in {"store", "runtime"} and hasattr(self, name):
            raise AttributeError("Provider coordinator bindings cannot be replaced")
        object.__setattr__(self, name, value)

    @staticmethod
    def source_fingerprints():
        return InvestigatorRemoteTools.source_fingerprints()
