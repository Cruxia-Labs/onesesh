"""One loopback endpoint for the fixed worker-v1 and completion-v2 protocols.

The existing factories/handlers and their authentication, framing, deadlines,
custody validators and error projections are reused unchanged. This is not a
reverse proxy or an arbitrary route registry. The returned server shares four
connection slots and one upload slot across both publication routes.

The old factories define their handler classes only while binding a socket.
Construction therefore briefly binds a second ephemeral loopback template,
never serves/accepts it, captures its completion handler and closes it before
returning. Failure closes both sockets. Only the returned server may be served.
Removing this transient bind needs a separately reviewed old-handler extraction.

No coordinator command, release installation or acceptance occurs at service
construction. Keep it behind a separately qualified authenticated TLS front;
this loopback HTTP service is not a public deployment or TLS implementation.
"""
from __future__ import annotations

from .contracts import require
from .finite_stage_start_v3 import StageAdmission, sources
from . import remote_worker_http as worker_http
from . import remote_completion_http_v2 as completion_http
from .remote_completion_v2 import RemoteCompletionV2
from .remote_completion_http_v2 import make_completion_server_v2
from .remote_worker_http import MAX_RESULT_BODY, make_worker_server
from .remote_worker_io import RemoteWorkerIO
from .runtime import Runtime

WORKER_ROUTES = frozenset({"/v1/start", "/v1/context", "/v1/input", "/v1/result"})
COMPLETION_ROUTE = "/v2/completion"


def make_stage_worker_service(admission, worker_io, completion, *, host="127.0.0.1", port=0,
                        max_result_body_bytes=MAX_RESULT_BODY, request_timeout_seconds=60):
    """Construct the sole serving endpoint with exact same-runtime components.

The caller owns serve_forever/shutdown/server_close. These remain the original
bounded server's lifecycle methods. A publication response can be lost after
commit; neither route dispatch nor a deadline authorizes a retry.
    """
    require(type(admission) is StageAdmission and type(worker_io) is RemoteWorkerIO
            and type(completion) is RemoteCompletionV2
            and type(admission.runtime) is Runtime
            and worker_io.runtime is admission.runtime and completion.runtime is admission.runtime
            and type(completion.io) is RemoteWorkerIO and completion.io.runtime is admission.runtime,
            "Exact same-runtime worker service components required")
    sources()
    require(worker_http.make_worker_server is make_worker_server
            and completion_http.make_completion_server_v2 is make_completion_server_v2,
            'Fixed original HTTP factories required')
    server = make_worker_server(admission, worker_io, host=host, port=port,
        max_result_body_bytes=max_result_body_bytes, request_timeout_seconds=request_timeout_seconds)
    try:
        template = make_completion_server_v2(completion, host="127.0.0.1", port=0,
            request_timeout_seconds=request_timeout_seconds)
        try:
            worker_handler = server.RequestHandlerClass
            completion_handler = template.RequestHandlerClass

            class Handler(worker_handler):
                server_version = "ResearchLabStageWorkerServiceV1"

                def do_POST(self):
                    # BaseHTTPRequestHandler normalizes a leading // path.
                    # Require the original target too; do not grant aliases.
                    words = self.requestline.split()
                    if len(words) != 3 or words[1] != self.path:
                        self._reply(404, {"error": "Worker service route unavailable"})
                        return
                    if self.path in WORKER_ROUTES:
                        return worker_handler.do_POST(self)
                    if self.path == COMPLETION_ROUTE:
                        return completion_handler.do_POST(self)
                    self._reply(404, {"error": "Worker service route unavailable"})

                def _post(self):
                    # Both frozen do_POST methods call self._post. Select the
                    # matching ORIGINAL helper, not the inherited v1 default.
                    if self.path in WORKER_ROUTES:
                        return worker_handler._post(self)
                    if self.path == COMPLETION_ROUTE:
                        return completion_handler._post(self)
                    self._reply(404, {"error": "Worker service route unavailable"})

            server.RequestHandlerClass = Handler
        finally:
            template.server_close()
        return server
    except BaseException as primary:
        try:
            server.server_close()
        except BaseException as cleanup:
            # Keep the first process-control signal. A new control signal may
            # supersede an ordinary failure, never the other way around.
            if isinstance(primary, Exception) and not isinstance(cleanup, Exception):
                raise
        raise

