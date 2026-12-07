"""Event-bound return view around the exact existing operating owner surface.

The private local human facade is a reader adapter only. Commands, receipts,
context and visible replies always use the original full service. No fallback,
release installation, queue activation, repair, acknowledgement or send occurs.
"""
from pathlib import Path

from .contracts import require, require_digest
from .coordinator_composition_v1 import CoordinatorComposition
from .human_session_service_v1 import HumanSessionCommandService
from .onesesh_assembly_v1 import OneSeshAssembly
from .onesesh_command_service_v3 import OneSeshCommandServiceV3
from .onesesh_continuity_read_v2 import OneSeshContinuityReadV2
from .onesesh_continuity_service_v2 import OneSeshContinuityServiceV2
from .onesesh_director_replies_service_v2 import OneSeshDirectorRepliesServiceV2
from .onesesh_operating_service_v3 import OneSeshOperatingServiceV3
from .onesesh_owner_admission_service_v2 import OneSeshOwnerAdmissionServiceV2
from .onesesh_return_read_v1 import OneSeshReturnReadV1, SUPPORT
from .onesesh_visible_replies_v2 import OneSeshVisibleRepliesV2
from .research_operating_queue_v4 import ResearchOperatingQueueV4
from .runtime import TERMINAL
from .source_phase import NOFOLLOW, source_map


def _operator_handoff(base, returned):
    """Summarize the configured owner's focused episode from the locked read."""
    continuity = base["human_continuity"]
    branch_id = returned["branch_id"]
    require(continuity["head"] == returned["head"] == base["head"]
            and continuity["human_session_id"] == returned["human_session_id"]
            and base["human_session"]["focus_branch_id"] == branch_id,
            "Handoff requires the same owner, head and focus")
    focus = None
    focused_result_executions = set()
    if branch_id is not None:
        branch = next(row for row in base["branches"] if row["id"] == branch_id)
        current = returned["current"]
        record_ids = set(branch["record_ids"])
        visible_evidence = set(branch["visible_evidence"])
        arrivals = [row for row in continuity["results"] if row["branch_id"] == branch_id]
        # Arrival verification also recognizes immutable branch bindings on
        # older executions whose specification has no branch ID.
        focused_result_executions = {row["execution_id"] for row in arrivals}
        results_evidence = {outcome["id"]: sorted(visible_evidence.intersection(outcome["visible_artifacts"]))
                            for run in base["runs"] if run["id"] in focused_result_executions
                            for outcome in run["outcomes"]}
        focus = {
            "branch_id": branch_id, "question": returned["question"],
            "mode": current["mode"], "mode_version": current["mode_version"],
            "accepted_plan": current["accepted_plan"], "plan_digest": current["plan_digest"],
            "visible_evidence_sha256": branch["visible_evidence"],
            "record_ids_needing_reassessment": [row["id"] for row in base["records"]
                if row["id"] in record_ids and row["needs_reassessment"]],
            "arrived_results": [
                {**{key: row[key] for key in ("outcome_id", "execution_id", "observed_status",
                    "current_execution_status", "needs_reconciliation", "coordinator_accepted", "seen")},
                 "visible_evidence_sha256": results_evidence[row["outcome_id"]]}
                for row in arrivals],
            "input_deliveries": [{
                "message_id": row["message_id"], "source_event_hash": row["event_hash"],
                "item_id": row["admission"]["item_id"], "delivery_validity": row["delivery_validity"],
                "destination_session_id": row["destination"]["session_id"] if row["destination"] else None,
                "bound_attempt_id": row["binding"]["attempt_id"] if row["binding"] else None,
            } for row in continuity["inputs"] if row["branch_id"] == branch_id and row["admission"]],
        }

    open_runs = []
    other_run_count = other_hold = 0
    for run in base["runs"]:
        unsettled = [attempt["id"] for attempt in run["attempts"] if not attempt["settled"]]
        hold = run["reservation_nano_usd"]
        if run["status"] in TERMINAL and not (run["needs_reconciliation"] or hold or unsettled):
            continue
        if branch_id is None or (run["branch_id"] != branch_id and run["id"] not in focused_result_executions):
            other_run_count += 1
            other_hold += hold
            continue
        open_runs.append({
            "execution_id": run["id"], "investigator_id": run["investigator_id"],
            "status": run["status"], "needs_reconciliation": bool(run["needs_reconciliation"]),
            "effective_hold_nano_usd": hold, "unsettled_attempt_ids": unsettled,
        })

    open_work = [row for row in continuity["work"] if row["state"] not in {"returned", "rejected"}]
    focused_work = [
        {key: row[key] for key in ("item_id", "operation", "state", "destination_id",
                                   "receipt_sha256", "reconciliation_required")}
        for row in open_work if branch_id is not None and row["branch_id"] == branch_id]
    return {
        "schema": "onesesh-operator-handoff/1", "head": base["head"],
        "coordinator_id": base["coordinator_id"], "human_session_id": returned["human_session_id"],
        "read_only": True, "lab_paused": base["paused"], "focus": focus,
        "focus_status": "general_conversation" if focus is None else "focused",
        "open_executions": open_runs, "open_queue_work": focused_work,
        "outside_focus_or_unassociated": {
            "open_execution_count": other_run_count, "effective_hold_nano_usd": other_hold,
            "open_queue_item_count": len(open_work) - len(focused_work),
        },
        "authored_next_action": {"status": "not_recorded", "reason": "no_typed_action_source"},
        "limitations": ["exposure_history_not_projected", "semantic_decisions_not_instrumented",
                        "arrival_does_not_establish_complete_delivery_or_scientific_agreement"],
    }


def _capture(service):
    """Exact object graph and immutable selected identities; no database read."""
    require(type(service) is OneSeshDirectorRepliesServiceV2,
            "Exact original director owner service required")
    owner = service._service
    require(type(owner) is OneSeshOwnerAdmissionServiceV2,
            "Exact original owner admission service required")
    continuity_service = owner._service
    require(type(continuity_service) is OneSeshContinuityServiceV2,
            "Exact original continuity service required")
    ordinary = continuity_service._service
    require(type(ordinary) is OneSeshOperatingServiceV3,
            "Exact original operating service required")
    human, assembly, queue = ordinary._human, ordinary._assembly, ordinary._queue
    continuity, replies = continuity_service._continuity, service._replies
    require(type(human) is OneSeshCommandServiceV3 and type(assembly) is OneSeshAssembly
            and type(queue) is ResearchOperatingQueueV4
            and type(continuity) is OneSeshContinuityReadV2
            and type(replies) is OneSeshVisibleRepliesV2,
            "Exact original owner and read collaborators required")
    graph, runtime = assembly._graph, ordinary.runtime
    require(type(graph) is CoordinatorComposition
            and graph.runtime is queue.runtime is human._coordinator is runtime
            and service.runtime is owner.runtime is continuity_service.runtime is runtime
            and queue._assembly is continuity.assembly is replies.assembly is assembly
            and queue._graph is graph and continuity.queue is queue
            and continuity.runtime is replies.runtime is runtime
            and continuity.store is replies.store is graph.investigators
            and human._composition is assembly._worker
            and human.runtime.root == runtime.root,
            "Exact same-coordinator assembly, graph, queue and owner required")
    config = assembly.configuration()  # Captured immutable JSON; not validation or authority.
    require(human.session_id == config["human_session_id"], "Exact configured owner required")
    for pin in (assembly._configuration_sha256, human._service_release_sha256, replies.root_sha256):
        require_digest(pin)
    links = (service, owner, continuity_service, ordinary, human, assembly, graph, queue,
             continuity, replies, runtime, graph.investigators, human.runtime)
    identities = (human.session_id, assembly._configuration_sha256,
                  human._service_release_id, human._service_release_sha256, replies.root_sha256)
    return links, identities


class OneSeshReturnOperatingServiceV1:
    """One additive owner read; no public session selector or local command route."""
    __slots__ = ("_service", "_links", "_identities", "_local", "_return", "runtime")

    def __init_subclass__(cls, **kwargs):
        raise TypeError("Closed operating return service")

    def __setattr__(self, name, value):
        raise AttributeError("Immutable operating return service")

    def __init__(self, service):
        links, identities = _capture(service)
        runtime, owner = links[10], identities[0]
        # Exact local type required by the retained reader. This private facade
        # is never an execute/evidence/receipt/context fallback or public field.
        local = HumanSessionCommandService(runtime, session_id=owner)
        reader = OneSeshReturnReadV1(local)
        for key, value in dict(_service=service, _links=links, _identities=identities,
                               _local=local, _return=reader, runtime=runtime).items():
            object.__setattr__(self, key, value)
        with runtime._read() as connection:
            self._validate(connection)

    @staticmethod
    def source_fingerprints():
        """Explicit additive source inventory, not an installed release grant."""
        result = {}
        maps = (OneSeshDirectorRepliesServiceV2.source_fingerprints(),
                source_map(Path(__file__).resolve().parent,
                    ("onesesh_return_operating_service_v1.py", "onesesh_return_read_v1.py",
                     "human_session_service_v1.py", "human_sessions_v1.py",
                     "investigation_modes_v1.py", "result_arrivals_v1.py"), policy=NOFOLLOW))
        for mapping in maps:
            for name, sha in mapping.items():
                path = name if name.startswith(("src/", "deploy/")) else "src/research_lab/" + name
                require(path not in result or result[path] == sha,
                        "Conflicting operating return source closure")
                result[path] = sha
        return result

    def _check(self):
        links, identities = _capture(self._service)
        require(len(links) == len(self._links)
                and all(actual is captured for actual, captured in zip(links, self._links))
                and identities == self._identities and self.runtime is self._links[10]
                and self._local._coordinator is self.runtime
                and self._local.session_id == self._identities[0],
                "Captured original operating return graph changed")
        self._return._check()

    def _validate(self, connection):
        self._check()
        ordinary, human, assembly = self._links[3], self._links[4], self._links[5]
        config = assembly._validated(connection)
        require(config["human_session_id"] == human.session_id == self._identities[0]
                and ordinary._assembly is assembly,
                "Original current configured owner required")
        # The actual installed original service/composition/source check, not
        # the private local facade's unrelated command authority.
        human._release(connection)
        # Queue.snapshot reports aggregate state but does not authenticate its
        # source/configuration/selector binding. Use the original read-only
        # binding guard while the same outer coordinator lock remains held.
        self._links[7]._binding()

    def snapshot(self):
        self._check()
        return self._links[3]._safe(self._snapshot)

    def _snapshot(self):
        with self.runtime._read() as connection:
            head = self.runtime._head(connection)
            self._validate(connection)
            base = self._service.snapshot()  # Original reply unavailability/context semantics.
            returned = self._return.snapshot(expected_head=head)
            owner = self._identities[0]
            require(base["head"] == returned["head"] == head
                    and base["configured_human_session_id"] == returned["human_session_id"] == owner
                    and base["human_session"]["session_id"] == owner
                    and base["human_session"]["head"] == head
                    and base["read_only"] is returned["read_only"] is True
                    and self.runtime._head(connection) == head,
                    "Original same-head full operating return snapshot required")
            self._check()
            return {**base, "human_return": returned,
                    "operator_handoff": _operator_handoff(base, returned),
                    "supported_return_read_models": dict(SUPPORT)}

    # Structural/capture checks only. The original APIs retain their own new-
    # work versus historical-receipt rules; no new current-release veto is added.
    def execute(self, command):
        self._check()
        return self._service.execute(command)

    def evidence(self, sha256):
        self._check()
        return self._service.evidence(sha256)

    def visible_reply(self, outcome_id):
        self._check()
        return self._service.visible_reply(outcome_id)

    def request_context(self, execution_id, attempt_id, request_sha256, expected_head):
        self._check()
        return self._service.request_context(execution_id, attempt_id, request_sha256, expected_head)

    def command_receipt(self, command_id, request_hash):
        self._check()
        return self._service.command_receipt(command_id, request_hash)

    def command_receipt_for(self, command):
        self._check()
        return self._service.command_receipt_for(command)
