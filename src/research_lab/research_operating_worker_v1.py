"""Closed worker routes for the same-process operating queue.

No arbitrary specification, client, transport or callback is accepted. Initial
phase-B deployment is distinct from renewal and requires original qualified
phase-A custody. External qualification/final cost remain explicit director trust.
"""
from __future__ import annotations

import asyncio
from concurrent.futures import TimeoutError as FutureTimeout
from dataclasses import asdict
import hashlib
import json
import secrets
import time

from .contracts import canonical_json, digest, require, require_digest
from . import remote_intervention_records as records
from . import modal_deployment_effects as effects
from . import modal_renewal_readback_v1 as readback
from . import modal_coordinator_lifecycle_v3 as life
from .modal_readback import BoundReadback
from .modal_rpc import OutputReceipt
from .remote_worker_contracts import validate_request
from .modal_tiny_worker import source_fingerprints
from .remote_intervention_readset import ReadSet
from .modal_serial_renewal_v1 import _Transaction

BOOT = "research.operating.bootstrap.v1:"
FIELDS = {
    "worker_prepare": {"role", "origin_id", "release_id", "release_sha256"},
    "evaluation_prepare": {"compilation_id", "model_id", "policy_id"},
    "deployment_prepare": {"release_id", "declaration_sha256"},
    "bootstrap_deploy": {"role", "submission_id", "deployment_execution_id", "deployment_release_sha256"},
    "bootstrap_readback": {"role", "submission_id"},
    "bootstrap_finalize": {"role", "submission_id", "review_sha256"},
    "renewal_prepare": {"authority_id", "declaration_sha256"},
    "renewal_deploy": {"renewal_id"},
    "renewal_readback": {"renewal_id"},
    "renewal_finalize": {"renewal_id", "review_sha256"},
    "remote_send": {"role", "submission_id"},
    "remote_poll": {"role", "submission_id"},
}


def _head(runtime):
    with runtime._read() as c: return runtime._head(c)


class OperatingWorker:
    """Private closed collaborator, created only by the exact queue constructor."""
    def __init__(self, graph, owner, followups, renewals, deployment_effects, config):
        self.runtime, self.graph, self.owner = graph.runtime, graph, owner
        self.followups, self.renewals, self.effects, self.config = followups, renewals, deployment_effects, config
        self.dispatchers = {role: owner.new_dispatcher(renewals.acceptance(role),
            rpc_timeout_seconds=owner._observers[role]._rpc_timeout,
            wait_timeout_seconds=owner._observers[role]._wait_timeout) for role in ("model", "evaluation")}
        self.deployer = owner.new_deployer(rpc_timeout_seconds=60, wait_timeout_seconds=360)
        self.ticket = None
        self._fences = {}
        # Durable unresolved initial deployment must remain fenced after a
        # process restart. This is not proof that any old remote worker stopped.
        with self.runtime._read() as c:
            unresolved = [role for role in ("model", "evaluation") if
                (value := self.runtime._meta(c, BOOT + role)) is not None and value.get("state") != "qualified"]
        for role in unresolved: self._fence(role)

    def _private(self, sha, *, json_value=True):
        with self.runtime._read() as c:
            blob = self.effects._private(c, sha)
        if not json_value: return blob
        value = json.loads(blob)
        require(canonical_json(value) == blob, "Canonical private input required")
        return value

    def _put(self, value):
        blob = value if type(value) is bytes else canonical_json(value)
        require(len(blob) <= 1024 * 1024, "Bounded private operating evidence required")
        return self.runtime.register_artifact(blob, purpose="private_continuation",
            media_type="application/octet-stream" if type(value) is bytes else "application/json")["artifact"]["sha256"]

    def _origin(self, role, origin_id):
        if role == "model":
            # The original director revalidates current compilation readiness.
            status = self.graph.director.status(origin_id)
            require(status["prepared"] is not None, "Original prepared training job required")
            with self.runtime._read() as c:
                original = records.require_compilation(self.runtime, c, origin_id)
                pointer = self.runtime._meta(c, records.PREPARED + origin_id)
            return pointer, original["envelope"]["compiled"]
        value = self.followups.prepared(origin_id)
        return value["pointer"], value["envelope"]

    def prepare_worker(self, a, command):
        role = a["role"]; require(role in {"model", "evaluation"}, "Exact role required")
        pointer, compiled = self._origin(role, a["origin_id"])
        with self.runtime._read() as c:
            release = self.graph.admission._release(c, a["release_id"], a["release_sha256"])
        require(compiled["worker_spec"]["release_sha256"] == digest(release), "Original worker release differs")
        acceptance = self.renewals.acceptance(role)
        deployment = acceptance.observer.pins()["deployment_identity"]
        require(deployment["worker_release_sha256"] == digest(release) and deployment["image"] == release["image"],
                "Installed role deployment differs from compiled release")
        # Retain credentials before the claim; an interrupted consumed queue item
        # is held, never regenerated/reclaimed. The token is never a public return.
        token = secrets.token_hex(32); token_sha = self._put(token.encode("ascii"))
        claim_id = command + ":claim"
        claimed = self.runtime.claim(pointer["execution_id"], self.config["worker_id"],
            lease_seconds=self.config["lease_seconds"], expected_head=_head(self.runtime), command_id=claim_id)
        require(claimed["dispatch_authorized"] is True and not claimed["command_replayed"], "Fresh original claim required")
        require(claimed["attempt_id"] == pointer["attempt_id"] and claimed["spec_id"] == pointer["scientific_spec_id"],
                "Claim differs from original scientific preparation")
        request = dict(schema_version=1, kind="remote_worker_request", binding=dict(execution_id=pointer["execution_id"],
            attempt_id=pointer["attempt_id"], spec_id=pointer["scientific_spec_id"], claim_id=claim_id, claim_head=claimed["head"]),
            spec=compiled["worker_spec"], worker_spec_sha256=digest(compiled["worker_spec"]))
        request["request_sha256"] = digest(request); request = validate_request(request, release=release)
        expires = min(int(claimed["lease_expires_at"]), int(time.time()) + self.config["binding_lifetime_seconds"],
                      int(time.time()) + release["caps"]["timeout_seconds"])
        bound = self.graph.admission.bind_claim(request, release_id=a["release_id"], release_sha256=digest(release),
            token_sha256=token_sha, expires_at=expires, expected_head=_head(self.runtime), command_id=command + ":bind")
        submitted = acceptance.prepare_submission(bound["binding_id"], scientific_context=compiled["scientific_context"],
            expected_head=_head(self.runtime), command_id=command + ":submit")
        if role == "model":
            with self.runtime._read() as c:
                records.require_prepared_origin(self.runtime, c, intent=acceptance._intent(c, submitted["submission_id"])[0])
        enrollment = dict(schema_version=1, kind="modal_tiny_enrollment_v1", binding_id=bound["binding_id"],
            request_sha256=request["request_sha256"], release_sha256=digest(release), token_sha256=token_sha,
            runtime_sha256=release["runtime_sha256"], source_sha256=source_fingerprints(), endpoint=self.config["endpoint"],
            resources=request["spec"]["resources"], deployment_identity=deployment)
        enrollment_sha = self._put(enrollment); request_sha = self._put(request)
        return dict(role=role, origin_id=a["origin_id"], execution_id=pointer["execution_id"], attempt_id=pointer["attempt_id"],
            submission_id=submitted["submission_id"], binding_id=bound["binding_id"], enrollment_sha256=enrollment_sha,
            token_sha256=token_sha, request_artifact_sha256=request_sha, expires_at=expires,
            deployment_permission_required=True, dispatch_authorized=False)

    def poll(self, role, submission_id, command):
        acceptance = self.renewals.acceptance(role); impl = self.owner._observers[role]
        previous = impl.ticket
        try:
            return acceptance.observe(submission_id, expected_head=_head(self.runtime), command_id=command)
        except Exception:
            # Only a NEW actually completed original BoundReadback can mean
            # pending. A stale ticket, malformed response, or unknown remains an
            # exception/held consumed item. This never calls another RPC.
            ticket = impl.ticket
            require(ticket is not None and ticket is not previous and ticket.snapshot()["lifecycle_finished"],
                    "No current completed readback custody")
            outcome = ticket.private_outcome(); bound = outcome.value
            intent = acceptance.submission(submission_id)
            require(outcome.error is None and type(bound) is BoundReadback
                and bound.submission_id == submission_id and bound.intent_sha256 == digest(intent)
                and bound.dispatch_request_sha256 == intent["dispatch_request_sha256"]
                and type(bound.transport_receipt) is OutputReceipt and bound.transport_receipt.state == "pending",
                "Readback is unknown, not a known pending job")
            raw = bound.transport_receipt.raw_response
            require(type(raw) is bytes and len(raw) <= 1024 * 1024, "Bounded original pending response required")
            return dict(status="pending", submission_id=submission_id, intent_sha256=bound.intent_sha256,
                request_sha256=bound.request_sha256, raw_response_sha256=self._put(raw),
                dispatch_response_sha256=self._put(bound.dispatch_response),
                send_event_hash=bound.send_event_hash, receipt_event_hash=bound.receipt_event_hash,
                retry_authorized=False, fresh_read_permitted=True)

    def _fence(self, role):
        fence = self.owner.fence_role(role, timeout_seconds=30)
        self._fences[role] = fence
        return fence

    def _bootstrap(self, role, submission_id):
        with self.runtime._read() as c:
            value = self.runtime._meta(c, BOOT + role)
        require(type(value) is dict and value["submission_id"] == submission_id, "Exact initial bootstrap required")
        return value

    def _store_boot(self, role, value, *, expected=None, event):
        def action(c):
            require(self.runtime._meta(c, BOOT + role) == expected, "Bootstrap state changed")
            c.execute("INSERT OR REPLACE INTO meta VALUES(?,?)", (BOOT + role, canonical_json(value).decode()))
            return dict(role=role, submission_id=value["submission_id"], state=value["state"], dispatch_authorized=False)
        return self.runtime._mutate(event, dict(role=role, identity_sha256=digest(value)), action)

    def _owned_bootstrap(self, role, route, *, execution_id=None, release_sha256=None, expected=None):
        """Two fixed original routes on the v3-owned loop; actual ticket lease.

        This intentionally joins reviewed v3 internals but neither mutates its
        route registry nor exposes a generic callback. A role fence is held
        through actual finally completion, including caller timeout.
        """
        owner = self.owner; life._sources(); life.v2.base._synchronous_caller()
        require(route in {"deploy", "readback"}, "Closed bootstrap route required")
        fence = self._fence(role); lease = owner.client_user(); lease.__enter__(); registered = False
        try:
            with owner._condition:
                state = owner._fence(fence, idle=True); rpc, loop = owner._owner._context()
                ticket = life.bridge.LifecycleTicket(loop); operation = life.v2._Operation(ticket); key = object()
                require(sum(len(s["operations"]) for s in owner._roles.values()) < 64, "Bounded actual bootstrap users required")
                state["operations"][key] = operation; self.ticket = ticket; registered = True
            async def use():
                transport = life.ModalDeploymentTransport(rpc._client, timeout_seconds=60)
                if route == "deploy":
                    return await self.effects.dispatch(execution_id, release_sha256=release_sha256,
                        transport=transport, expected_head=_head(self.runtime))
                result = await readback.read_once(expected, transport=transport)
                # Preserve exact bytes, not a caller affirmative flag.
                return dict(facts=result, receipts=[{**asdict(r), "request_bytes": r.request_bytes.hex(),
                    "response_bytes": None if r.response_bytes is None else r.response_bytes.hex()} for r in transport.receipts])
            def completed(_):
                try: lease.__exit__(None, None, None)
                finally:
                    with owner._condition: state["operations"].pop(key, None); owner._condition.notify_all()
            ticket._completion.add_done_callback(completed)
            operation.driver = ticket._drive(use)
            operation.scheduled = asyncio.run_coroutine_threadsafe(operation.driver, loop)
            try: outcome = ticket._completion.result(timeout=360)
            except FutureTimeout: raise life.v2.ModalClientUseError("bootstrap_wait_unknown", owner, ticket) from None
            if outcome.error is not None: raise outcome.error
            return outcome.value
        except BaseException as error:
            if registered:
                error.loop_ticket = ticket
                if not ticket.snapshot()["lifecycle_finished"] or not isinstance(error, Exception):
                    chosen = owner._failure_cleanup(error, ticket)
                    if chosen is not error: raise chosen from None
            raise
        finally:
            if not registered: lease.__exit__(None, None, None)

    def _bootstrap_expected(self, value, c=None):
        if c is None:
            with self.runtime._read() as connection: return self._bootstrap_expected(value, connection)
        binding, release, _ = self.effects._bound(c, value["deployment_execution_id"])
        pointer = self.runtime._meta(c, effects.RECEIPT + binding["attempt_id"])
        require(type(pointer) is dict and pointer["snapshot_complete"] is True, "Complete deployment receipts required")
        manifest = self.effects._json_private(c, pointer["manifest_sha256"])
        self.effects._prior_receipt_closure(c, manifest, pointer)
        result, d = manifest["result"], release["declaration"]
        require(manifest["binding"] == binding and result["phase"] == "B" and result["enrollment_sha256"] == value["enrollment_sha256"],
                "Actual bootstrap phase-B binding differs")
        expected = readback.validate_expected(dict(app_name=d["config"]["app_name"], environment_name=d["config"]["environment_name"],
            app_id=result["app_id"], function_id=result["function_id"], definition_id=result["definition_id"],
            modal_image_id=result["modal_image_id"], enrollment_sha256=result["enrollment_sha256"], deployment_manifest_sha256=pointer["manifest_sha256"]))
        return binding, expected

    def _bootstrap_proof(self, c, value, review_sha):
        observed = self.effects._json_private(c, value["readback_sha256"])
        binding, expected = self._bootstrap_expected(value, c)
        receipts = tuple(effects.DeploymentReceipt(**{**r, "request_bytes": bytes.fromhex(r["request_bytes"]),
            "response_bytes": None if r["response_bytes"] is None else bytes.fromhex(r["response_bytes"])}) for r in observed["receipts"])
        identity = dict(kind="initial_phase_b_bootstrap/v1", submission_id=value["submission_id"], deployment=binding, expected=expected)
        require(readback.facts(expected, receipts) == observed["facts"] and observed["identity"] == identity, "Initial readback changed")
        authority = readback.ReviewedRenewalEvidence(**self.effects._json_private(c, review_sha))
        proof = readback.reviewed_claims(authority, {k: self.effects._private(c, sha) for k, sha in asdict(authority).items()
            if k != "authority_id"}, identity=identity)
        receipt = dict(kind="reviewed_initial_phase_b_v1", identity=identity, review_sha256=review_sha,
            authentication_status=proof["authentication_status"], sdk_content_attestation=False)
        return binding, expected, proof, receipt

    def _bootstrap_ready(self, role, submission_id):
        with self.runtime._read() as c:
            value = self.runtime._meta(c, BOOT + role)
            require(type(value) is dict and value["submission_id"] == submission_id and value["state"] == "qualified",
                "Initial bootstrap qualification and settlement required")
            binding, _, proof, receipt = self._bootstrap_proof(c, value, value["review_sha256"])
            run = self.runtime._row(c, "executions", binding["execution_id"])
            outcome = records._row(c, "outcomes", value["outcome_id"])
            cost = proof["billing"]["actual_cost_nano_usd"]
            require(run["status"] == "completed" and not run["needs_reconciliation"] and run["accepted_result_id"] == outcome["id"]
                and run["settled_spend_nano_usd"] == cost and run["reservation_nano_usd"] == 0
                and self.runtime._ledger(c)[run["id"]]["effective_hold"] == 0
                and outcome["attempt_id"] == binding["attempt_id"] and outcome["status"] == "completed"
                and outcome["accepted"] == 1 and outcome["anomaly"] == 0 and outcome["actual_cost_nano_usd"] == cost
                and json.loads(outcome["receipt"]) == receipt, "Initial deployment financial/qualification custody differs")

    def _finalize_bootstrap(self, a, command):
        role = a["role"]
        with self.runtime.artifacts.capture_reads() as blobs:
            with self.runtime._read() as connection, ReadSet(connection) as reads:
                value = self.runtime._meta(reads, BOOT + role)
                require(type(value) is dict and value["submission_id"] == a["submission_id"] and value["state"] == "observed",
                    "Actual initial readback required")
                binding, expected, proof, receipt = self._bootstrap_proof(reads, value, a["review_sha256"])
                run = self.runtime._row(reads, "executions", binding["execution_id"])
                attempt = self.runtime._row(reads, "attempts", binding["attempt_id"])
                require(run["status"] == attempt["status"] == "running" and not run["needs_reconciliation"]
                    and run["accepted_result_id"] is None and run["settled_spend_nano_usd"] is None and not attempt["settled"],
                    "Only unambiguous original bootstrap deployment may finalize")
                outcomes = reads.execute("SELECT * FROM outcomes WHERE attempt_id=?", (attempt["id"],)).fetchall()
                require(len(outcomes) == 1 and outcomes[0]["status"] == "running" and not outcomes[0]["accepted"]
                    and not outcomes[0]["anomaly"] and outcomes[0]["actual_cost_nano_usd"] is None
                    and json.loads(outcomes[0]["artifacts"]) == [expected["deployment_manifest_sha256"]]
                    and json.loads(outcomes[0]["receipt"]) == dict(kind="modal_deployment_phase", release_sha256=binding["release_sha256"],
                        deployment_response_received=True, pending_verification=True, private_receipts_retained=True,
                        resource_qualified=False, scientific_result_accepted=False, billing_closed=False, reservation_released=False,
                        exact_pre_send_rpc_custody=False), "Original unpriced bootstrap exchange required")
        cost = proof["billing"]["actual_cost_nano_usd"]
        def action(c):
            reads.verify_current(c); blobs.verify_current()
            self.effects._release(c, binding["release_id"], binding["release_sha256"])
            require(not self.runtime._meta(c, "paused"), "Paused bootstrap cannot finalize")
            transaction = _Transaction(self.runtime, c)
            accepted = transaction.record_outcome(binding["attempt_id"], "completed", receipt=receipt,
                artifacts=[value["readback_sha256"], expected["deployment_manifest_sha256"]], actual_cost_nano_usd=cost)
            require(accepted["accepted"] and not accepted["anomaly"], "Original bootstrap completion required")
            transaction.settle(binding["execution_id"], cost)
            qualified = dict(value, state="qualified", review_sha256=a["review_sha256"], outcome_id=accepted["outcome_id"])
            c.execute("UPDATE meta SET value=? WHERE key=?", (canonical_json(qualified).decode(), BOOT + role))
            return dict(status="qualified", deployment_execution_id=binding["execution_id"], actual_cost_nano_usd=cost,
                scientific_result_accepted=False, dispatch_authorized=False)
        result = self.runtime._mutate("research.bootstrap.qualified", dict(role=role, submission_id=a["submission_id"], review_sha256=a["review_sha256"]),
            action, expected_head=_head(self.runtime), command_id=command)
        self.owner.cancel_unconsumed_fence(self._fence(role))
        return result

    def invoke(self, operation, a, command):
        if operation == "worker_prepare": return self.prepare_worker(a, command)
        if operation == "evaluation_prepare":
            return self.followups.prepare(**a, expected_head=_head(self.runtime), command_id=command)
        if operation == "deployment_prepare":
            declaration = self._private(a["declaration_sha256"])
            release = self.effects.install_release(a["release_id"], declaration, expected_head=_head(self.runtime), command_id=command + ":release")
            job = self.effects.prepare(a["release_id"], release_sha256=release["release_sha256"],
                expected_head=_head(self.runtime), command_id=command + ":prepare")
            return dict(job, deployment_execution_id=job["execution_id"], deployment_release_sha256=release["release_sha256"])
        if operation == "remote_poll": return self.poll(a["role"], a["submission_id"], command)
        if operation == "remote_send":
            with self.runtime._read() as c:
                target = self.runtime._meta(c, life.TARGET + digest(self.renewals.acceptance(a["role"]).observer.pins()["deployment_identity"]))
            if target is None:
                self._bootstrap_ready(a["role"], a["submission_id"])
            result = self.dispatchers[a["role"]].send_submission_once(a["submission_id"], expected_head=_head(self.runtime))
            receipt = result.transport_receipt
            return dict(submission_id=result.submission_id, status=receipt.state, receipt_retained=result.receipt_retained,
                reason=result.reason, raw_response_sha256=None if receipt.raw_response is None else self._put(receipt.raw_response),
                retry_authorized=False, effect_accepted=False)
        if operation == "renewal_prepare":
            self.renewals.install_authority(a["authority_id"], self._private(a["declaration_sha256"]),
                expected_head=_head(self.runtime), command_id=command + ":authority")
            return self.renewals.prepare(a["authority_id"], expected_head=_head(self.runtime), command_id=command + ":prepare")
        if operation in {"renewal_deploy", "renewal_readback", "renewal_finalize"}:
            with self.runtime._read() as c: value, _ = self.renewals._intent(c, a["renewal_id"])
            role = value["material"]["role"]; fence = self._fence(role)
            if operation == "renewal_deploy": return self.deployer.deploy_once(a["renewal_id"], fence=fence, expected_head=_head(self.runtime))
            if operation == "renewal_readback":
                result = self.deployer.readback_once(a["renewal_id"], fence=fence)
                return dict(result, identity=self.renewals.evidence_identity(a["renewal_id"])["identity"])
            authority = readback.ReviewedRenewalEvidence(**self._private(a["review_sha256"]))
            self.renewals.authorize_reviewed_evidence(a["renewal_id"], authority, expected_head=_head(self.runtime), command_id=command + ":review")
            result = self.renewals.finalize(a["renewal_id"], expected_head=_head(self.runtime), command_id=command + ":finalize")
            self.owner.release_qualified_role(fence, a["renewal_id"])
            return result
        if operation == "bootstrap_deploy":
            role, submission = a["role"], a["submission_id"]
            intent = self.renewals.acceptance(role).submission(submission)
            with self.runtime._read() as c:
                require(self.runtime._meta(c, BOOT + role) is None, "Only one initial bootstrap per role")
                require(self.runtime._meta(c, life.TARGET + digest(intent["observer_pins"]["deployment_identity"])) is None, "Renewal is not bootstrap")
                binding, release, _ = self.effects._bound(c, a["deployment_execution_id"], state="queued")
                d = release["declaration"]; enrollment = self.effects._json_private(c, d["enrollment_sha256"])
            require(d["phase"] == "B" and binding["release_sha256"] == a["deployment_release_sha256"]
                and enrollment["binding_id"] == intent["binding_id"] and enrollment["request_sha256"] == intent["request"]["request_sha256"]
                and enrollment["deployment_identity"] == intent["observer_pins"]["deployment_identity"], "Exact initial phase-B enrollment required")
            value = dict(a, state="consumed", enrollment_sha256=d["enrollment_sha256"], readback_sha256=None)
            self._store_boot(role, value, event="research.bootstrap.consumed")
            return self._owned_bootstrap(role, "deploy", execution_id=a["deployment_execution_id"], release_sha256=a["deployment_release_sha256"])
        if operation == "bootstrap_readback":
            value = self._bootstrap(a["role"], a["submission_id"])
            require(value["state"] == "consumed" and value["readback_sha256"] is None, "One initial readback only")
            claimed = dict(value, state="read_consumed")
            self._store_boot(a["role"], claimed, expected=value, event="research.bootstrap.read_consumed")
            binding, expected = self._bootstrap_expected(value)
            observed = self._owned_bootstrap(a["role"], "readback", expected=expected)
            identity = dict(kind="initial_phase_b_bootstrap/v1", submission_id=a["submission_id"], deployment=binding, expected=expected)
            sha = self._put(dict(identity=identity, **observed))
            self._store_boot(a["role"], dict(claimed, state="observed", readback_sha256=sha), expected=claimed, event="research.bootstrap.observed")
            return dict(status="awaiting_evidence", readback_sha256=sha, identity=identity, ready=False)
        if operation == "bootstrap_finalize":
            return self._finalize_bootstrap(a, command)
        raise ValueError("Unsupported fixed worker operation")
