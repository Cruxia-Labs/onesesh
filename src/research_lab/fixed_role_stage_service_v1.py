"""Explicit fixed-role START selector over the original worker HTTP handlers.

Admission construction and shape validation are inert and confer no authority.
Only the producer's one-shot START method may cross its owned ACK wait and the
original stage writer boundary. This adapter has no fallback, retry, provider,
administrator route, receipt reinterpretation, or automatic server startup.

The explicit factory reuses the original factories, including their loopback
binding, four connection slots, one upload slot, timers and cleanup. Calling it
binds the serving socket and a temporary completion-handler socket. The latter
is closed without serving; the returned server remains caller-owned. This is
not a socket-free constructor, TLS implementation, or live qualification.
"""
from __future__ import annotations

from .contracts import require
from .fixed_role_effect_ownership_v2 import FixedRoleEffectOwnershipV2
from .remote_admission import RemoteAdmission
from .remote_completion_http_v2 import make_completion_server_v2
from .remote_completion_v2 import RemoteCompletionV2
from .remote_worker_http import MAX_RESULT_BODY, make_worker_server
from .remote_worker_io import RemoteWorkerIO
from .runtime import Runtime

WORKER_ROUTES = frozenset({'/v1/start','/v1/context','/v1/input','/v1/result'})
COMPLETION_ROUTE = '/v2/completion'
_VALIDATE_START = RemoteAdmission.validate_start


class FixedRoleStageAdmission:
    """Closed inert adapter, not an original RemoteAdmission impersonator."""
    __slots__ = ('_producer','_runtime')

    def __setattr__(self,name,value):
        raise AttributeError('Immutable fixed-role admission')

    def __init_subclass__(cls,**kwargs):
        raise TypeError('Closed fixed-role admission')

    def __init__(self,producer):
        require(type(producer) is FixedRoleEffectOwnershipV2 and type(producer.runtime) is Runtime,
            'Exact fixed-role producer and Runtime required')
        object.__setattr__(self,'_producer',producer)
        object.__setattr__(self,'_runtime',producer.runtime)

    @property
    def runtime(self):
        return self._runtime

    def validate_start(self,binding_id,*,token,remote_job_id,remote_invocation_id):
        require(RemoteAdmission.validate_start is _VALIDATE_START,'Original START validator required')
        return _VALIDATE_START(binding_id,token=token,remote_job_id=remote_job_id,
            remote_invocation_id=remote_invocation_id)

    def admit_start(self,binding_id,*,token,remote_job_id,remote_invocation_id):
        self.validate_start(binding_id,token=token,remote_job_id=remote_job_id,
            remote_invocation_id=remote_invocation_id)
        require(type(self._producer) is FixedRoleEffectOwnershipV2
            and self._producer.runtime is self._runtime and type(self._runtime) is Runtime,
            'Original same-runtime producer required')
        # Producer owns waiting outside its writer, authenticated ACK/generation
        # joins inside the real writer, and the unchanged original stage START.
        # Return or exception is propagated once; no cached result is a regrant.
        return self._producer.admit_start_once(binding_id,token=token,
            remote_job_id=remote_job_id,remote_invocation_id=remote_invocation_id)


def make_fixed_role_worker_service(admission,worker_io,completion,*,host='127.0.0.1',port=0,
        max_result_body_bytes=MAX_RESULT_BODY,request_timeout_seconds=60):
    """Explicitly bind the original fixed five-route loopback service.

    No listener is started automatically. The caller owns serving/shutdown/close.
    A deadline or lost HTTP response never permits a second START or resend.
    """
    require(type(admission) is FixedRoleStageAdmission and type(worker_io) is RemoteWorkerIO
        and type(completion) is RemoteCompletionV2 and type(admission.runtime) is Runtime
        and worker_io.runtime is admission.runtime and completion.runtime is admission.runtime
        and type(completion.io) is RemoteWorkerIO and completion.io.runtime is admission.runtime,
        'Exact same-runtime fixed-role worker service components required')
    server=make_worker_server(admission,worker_io,host=host,port=port,
        max_result_body_bytes=max_result_body_bytes,request_timeout_seconds=request_timeout_seconds)
    try:
        template=make_completion_server_v2(completion,host='127.0.0.1',port=0,
            request_timeout_seconds=request_timeout_seconds)
        try:
            worker_handler=server.RequestHandlerClass
            completion_handler=template.RequestHandlerClass

            class Handler(worker_handler):
                server_version='ResearchLabFixedRoleWorkerServiceV1'

                def do_POST(self):
                    words=self.requestline.split()
                    if len(words)!=3 or words[1]!=self.path:
                        self._reply(404,{'error':'Worker service route unavailable'})
                        return
                    if self.path in WORKER_ROUTES:
                        return worker_handler.do_POST(self)
                    if self.path==COMPLETION_ROUTE:
                        return completion_handler.do_POST(self)
                    self._reply(404,{'error':'Worker service route unavailable'})

                def _post(self):
                    if self.path in WORKER_ROUTES:
                        return worker_handler._post(self)
                    if self.path==COMPLETION_ROUTE:
                        return completion_handler._post(self)
                    self._reply(404,{'error':'Worker service route unavailable'})

            server.RequestHandlerClass=Handler
        finally:
            template.server_close()
        return server
    except BaseException:
        server.server_close()
        raise
