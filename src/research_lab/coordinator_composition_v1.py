"""Inert, release-bound composition of the existing coordinator capabilities.

The launcher supplies ONE guarded, existing Runtime, an exact already-bound
RemoteAcceptance for each operation, and trusted provider capabilities. It
owns the authenticated Modal client/loop lifecycle and all listener custody.
This module opens no socket, credential, SDK client or child process. Schema 1
is entirely inert; explicit schema 2 reads separately installed private endpoint
authority from that same Runtime. Neither schema installs or renews authority.

Every mutation, send, observation, adoption, grant and settlement remains an
explicit call to the original facade with its original joins and authority.
Construction does not install releases, choose scientific work, or prove that
the supplied observer/transport/deployment is qualified. Configuration is a
private operator input, never an HTTP/investigator-selected factory or callback.
"""
from __future__ import annotations

import json
from pathlib import Path

from .contracts import canonical_json, digest, require, require_digest
from .investigator_remote_tools import RemoteTypedProviderExecutor
from .language_completion import LanguageCompletion
from .language_reader_completion import LanguageReaderCompletion
from .language_publication_release import verify_release
from .remote_acceptance import RemoteAcceptance, SourcePinnedObserver
from .remote_admission import RemoteAdmission
from .remote_billing import RemoteBilling
from .remote_catalog import RemoteCatalog
from .remote_completion_v2 import RemoteCompletionV2
from .remote_evaluation_catalog import RemoteEvaluationCatalog
from .remote_intervention_director import RemoteInterventionDirector
from .remote_service import RemoteCommandService
from .remote_verifier_broker_runners_v1 import RemoteVerifierBrokerRunner, RemoteEvaluationBrokerRunner
from .remote_verifier_broker_runners_v2 import (RemoteVerifierBrokerRunner as QualifiedBrokerRunner,
    RemoteEvaluationBrokerRunner as QualifiedEvaluationRunner)
from .broker_endpoint_authority_v1 import BrokerEndpointAuthority
from .remote_worker_io import RemoteWorkerIO
from .runtime import Runtime


MAX_CONFIGURATION_BYTES = 1024**2
BROKER_FIELDS = {"socket_directory", "expected_config_sha256", "timeout_seconds", "structural_profile", "evaluation_profile"}
ENDPOINT_FIELDS = {"endpoint_admission_id", "expected_endpoint_admission_sha256"}


def _broker_runners(runtime, broker, mode, *, qualified):
    require(type(qualified) is bool and type(broker) is dict
            and set(broker) == BROKER_FIELDS | (ENDPOINT_FIELDS if qualified else set()), "Closed broker enrollment required")
    common = {key: broker[key] for key in ("socket_directory", "expected_config_sha256", "timeout_seconds")}
    if not qualified:
        return (RemoteVerifierBrokerRunner(profile=broker["structural_profile"], mode=mode, **common),
                RemoteEvaluationBrokerRunner(profile=broker["evaluation_profile"], mode=mode, **common), None, None)
    authority = BrokerEndpointAuthority(runtime)
    stable = dict(schema_version=1, kind="coordinator-verifier-broker/v1", caller_uid=10001, server_uid=0, **common)
    admission_id = broker["endpoint_admission_id"]
    row = authority.read(admission_id, expected_admission_sha256=broker["expected_endpoint_admission_sha256"],
                         stable_binding=stable, current=False)
    # Deliberately historical lookup: expired transport must not disable graph
    # construction or read-only model records. Each actual call rechecks current.
    common.update(endpoint_admission=row["admission"],
                  expected_endpoint_admission_sha256=broker["expected_endpoint_admission_sha256"])
    return (QualifiedBrokerRunner(profile=broker["structural_profile"], mode=mode, **common),
            QualifiedEvaluationRunner(profile=broker["evaluation_profile"], mode=mode, **common), authority, admission_id)


def _configuration(value, expected_sha256, runtime, model_acceptance, evaluation_acceptance):
    require_digest(expected_sha256)
    require(type(value) is dict, "Explicit private composition configuration required")
    raw = canonical_json(value)
    require(len(raw) <= MAX_CONFIGURATION_BYTES and digest(value) == expected_sha256,
            "Exact bounded composition configuration required")
    config = json.loads(raw)
    require(set(config) == {"schema", "coordinator_root", "source_release", "source_release_sha256",
                           "observer_pins", "broker"}
            and config["schema"] in {"coordinator-composition/1", "coordinator-composition/2"}, "Closed composition schema required")
    root = Path(runtime.root)
    require(root.is_absolute() and str(root) == config["coordinator_root"]
            and ".." not in root.parts and root.resolve() == root,
            "Same canonical coordinator root required")
    verify_release(config["source_release"], config["source_release_sha256"])
    require(config["observer_pins"] == dict(structural_checkpoint=model_acceptance.observer.pins(),
                development_evaluation=evaluation_acceptance.observer.pins()), "Exact original observer enrollments required")
    broker = config["broker"]
    qualified = config["schema"] == "coordinator-composition/2"
    require(type(broker) is dict and set(broker) == BROKER_FIELDS | (ENDPOINT_FIELDS if qualified else set()),
            "Closed broker binding required")
    return raw, config


class CoordinatorComposition:
    """Original authority-preserving object graph, never a new HTTP action API.

    ``verification_mode`` is required: execute OR retained-only retrieve, never
    a fallback. It is excluded from broker release/nonce identity by the existing
    runners, so an explicitly reconstructed retrieval graph addresses the same
    retained operation. No operation is attempted by reconstruction.

    Provider callables are privileged deployment capabilities, not configuration
    strings; their implementation/custody needs separate launcher qualification.
    The fixed deployed choices are providers.http_once and the reviewed private
    credential-channel reader. The graph never probes or calls them implicitly.
    """
    __slots__ = ("runtime", "model_acceptance", "evaluation_acceptance", "admission", "worker_io",
                 "model_completion", "evaluation_completion", "model_billing", "evaluation_billing",
                 "models", "evaluations", "provider", "investigators", "director", "commands",
                 "report_writer", "report_reader", "_configuration_bytes", "_mode", "_identity",
                 "_observers", "_runners", "_provider_capabilities", "_command_runtime")

    def __setattr__(self, name, value):
        raise AttributeError("Coordinator composition bindings are immutable")

    def __delattr__(self, name):
        raise AttributeError("Coordinator composition bindings are immutable")

    def __init_subclass__(cls, **kwargs):
        raise TypeError("Coordinator composition cannot be subclassed")

    def __init__(self, runtime, *, model_acceptance, evaluation_acceptance, configuration, expected_configuration_sha256,
                 verification_mode, provider_transport, provider_credential_reader):
        require(type(self) is CoordinatorComposition and type(runtime) is Runtime
                and all(type(value) is RemoteAcceptance and value.runtime is runtime
                        and type(value.observer) is SourcePinnedObserver
                        and type(value.completion) is RemoteCompletionV2 and value.completion.runtime is runtime
                        for value in (model_acceptance, evaluation_acceptance)),
                "Exact same-runtime existing acceptances required")
        require(type(verification_mode) is str and verification_mode in {"execute", "retrieve"},
                "Explicit execute or retained-only retrieval mode required")
        require(callable(provider_transport) and callable(provider_credential_reader),
                "Explicit trusted provider capabilities required")
        raw, config = _configuration(configuration, expected_configuration_sha256, runtime,
                                     model_acceptance, evaluation_acceptance)
        broker = config["broker"]
        structural, evaluation, authority, admission_id = _broker_runners(runtime, broker, verification_mode,
            qualified=config["schema"] == "coordinator-composition/2")
        endpoint = dict(endpoint_authority=authority, endpoint_admission_id=admission_id)
        models = RemoteCatalog(runtime, acceptance=model_acceptance, runner=structural, **endpoint)
        evaluations = RemoteEvaluationCatalog(runtime, acceptance=evaluation_acceptance, models=models, runner=evaluation, **endpoint)
        provider = RemoteTypedProviderExecutor(runtime, catalog=evaluations, transport=provider_transport,
                                              credential_reader=provider_credential_reader)
        values = dict(runtime=runtime, model_acceptance=model_acceptance, evaluation_acceptance=evaluation_acceptance,
            admission=RemoteAdmission(runtime), worker_io=RemoteWorkerIO(runtime),
            model_completion=model_acceptance.completion, evaluation_completion=evaluation_acceptance.completion,
            model_billing=RemoteBilling(runtime, acceptance=model_acceptance),
            evaluation_billing=RemoteBilling(runtime, acceptance=evaluation_acceptance), models=models, evaluations=evaluations,
            provider=provider, investigators=provider.store,
            director=RemoteInterventionDirector(runtime, investigators=provider.store, models=models),
            commands=RemoteCommandService(runtime), report_writer=LanguageCompletion(runtime),
            report_reader=LanguageReaderCompletion(runtime), _configuration_bytes=raw, _mode=verification_mode)
        for name, value in values.items():
            object.__setattr__(self, name, value)
        object.__setattr__(self, "_identity", tuple((k, v) for k, v in values.items() if not k.startswith("_")))
        object.__setattr__(self, "_observers", (model_acceptance.observer, evaluation_acceptance.observer))
        object.__setattr__(self, "_runners", (structural, evaluation))
        object.__setattr__(self, "_provider_capabilities", (provider_transport, provider_credential_reader))
        object.__setattr__(self, "_command_runtime", self.commands.runtime)

    def configuration(self):
        """Private captured data copy only; never observe or reconcile state."""
        return json.loads(self._configuration_bytes)

    def binding(self):
        """Source/enrollment recheck only; no DB, credential, socket or repair.

        A valid binding is not a live readiness or scientific authority claim.
        It deliberately does not serialize the private profiles or runtime root.
        """
        config = self.configuration()
        require(all(getattr(self, key) is original for key, original in self._identity)
                and self.model_acceptance.runtime is self.evaluation_acceptance.runtime is self.runtime
                and self.model_acceptance.observer is self._observers[0]
                and self.evaluation_acceptance.observer is self._observers[1]
                and self.admission.runtime is self.worker_io.runtime is self.runtime
                and self.model_completion is self.model_acceptance.completion
                and self.evaluation_completion is self.evaluation_acceptance.completion
                and self.model_completion.runtime is self.evaluation_completion.runtime is self.runtime
                and self.model_billing.runtime is self.evaluation_billing.runtime is self.runtime
                and self.model_billing.acceptance is self.model_acceptance
                and self.evaluation_billing.acceptance is self.evaluation_acceptance
                and self.models.runtime is self.evaluations.runtime is self.runtime
                and self.models.acceptance is self.model_acceptance
                and self.evaluations.acceptance is self.evaluation_acceptance
                and self.models.runner is self._runners[0] and self.evaluations.runner is self._runners[1]
                and self.evaluations.models is self.models
                and self.models.endpoint_authority is self.evaluations.endpoint_authority
                and self.models.endpoint_admission_id == self.evaluations.endpoint_admission_id
                and self.provider.runtime is self.runtime and self.provider.store is self.investigators
                and self.provider.transport is self._provider_capabilities[0]
                and self.provider.credential_reader is self._provider_capabilities[1]
                and self.investigators.runtime is self.runtime
                and self.investigators.catalog is self.evaluations
                and self.director.runtime is self.runtime and self.director.models is self.models
                and self.director.investigators is self.investigators
                and self.commands._coordinator is self.runtime
                and self.commands.runtime is self._command_runtime and self.commands.runtime.root == self.runtime.root
                and self.report_writer.runtime is self.report_reader.runtime is self.runtime,
                "Composition collaborator identity changed")
        _configuration(config, digest(config), self.runtime, self.model_acceptance, self.evaluation_acceptance)
        require(self.models.runner.profile() == config["broker"]["structural_profile"]
                and self.evaluations.runner.profile() == config["broker"]["evaluation_profile"]
                and self.models.runner.broker_binding() == self.evaluations.runner.broker_binding(),
                "Original broker enrollment changed")
        self.models._profile(); self.evaluations._profile()
        if config["schema"] == "coordinator-composition/2":
            require(type(self.models.endpoint_authority) is BrokerEndpointAuthority
                    and self.models.endpoint_authority.runtime is self.runtime
                    and self.models.endpoint_admission_id == config["broker"]["endpoint_admission_id"]
                    and digest(self.models.runner.endpoint_admission()) == config["broker"]["expected_endpoint_admission_sha256"]
                    and self.models.runner.endpoint_admission() == self.evaluations.runner.endpoint_admission(),
                    "Separately installed endpoint binding changed")
        return dict(schema="coordinator-composition-binding/1", configuration_sha256=digest(config),
            source_release_sha256=config["source_release_sha256"], verification_mode=self._mode,
            dispatch_authorized=False, retry_authorized=False, releases_installed_by_construction=False,
            scientific_authority=False, live_qualified=False)
