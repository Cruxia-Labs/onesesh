"""Durable one-attempt report publication in an enrolled private workspace.

Workspace identity/durability must be fixed by the qualified worker entrypoint.
A new directory is not a recovery path. Existing intent, including partial intent,
requires read-only reconciliation; no deletion, automatic resend or acceptance.
Original report bytes are exclusively saved and fsynced after intent and before
networking. A partial local write stops publication and retains the intent; it
does not authorize a new send or pretend that complete evidence was saved.
"""
import hashlib
import os

from .contracts import require
from .language_report_client import LanguageReportClient
from .language_completion import parse_report as parse_writer
from .language_reader_completion import parse_report as parse_reader
from .remote_completion_client import _open_workspace, _write_new

INTENT = 'language-report-intent-v1.json'
ACK = 'language-report-ack-v1.json'
REPORT = 'language-report-original-v1.json'


def _save_report(root, raw):
    descriptor = os.open(REPORT, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                         0o600, dir_fd=root)
    with os.fdopen(descriptor, 'wb') as stream:
        stream.write(raw); stream.flush(); os.fsync(stream.fileno())
    os.fsync(root)


def publish_once(client, raw, *, workspace):
    require(type(client) is LanguageReportClient, 'Fixed language report client required')
    report = (parse_reader if client.binding_id.startswith('lrdr_') else parse_writer)(raw)
    require(report['binding_id'] == client.binding_id, 'Original report binding required')
    root = _open_workspace(workspace)
    try:
        # A pre-existing acknowledgement without intent is also an anomaly,
        # never permission to send. Never follow symlinks or truncate old files.
        for name in (INTENT, ACK, REPORT):
            try: os.stat(name, dir_fd=root, follow_symlinks=False)
            except FileNotFoundError: continue
            raise ValueError('Publication already recorded; reconcile original workspace')
        intent = dict(schema='language-report-intent/1', binding_id=client.binding_id,
            report_sha256=hashlib.sha256(raw).hexdigest(), report_size_bytes=len(raw),
            remote_job_id=report['remote_job_id'], remote_invocation_id=report['remote_invocation_id'],
            endpoint=dict(host=client.host, port=client.port, ca_sha256=client.expected_ca_sha256,
                          timeout_seconds=client.timeout_seconds), retry_authorized=False)
        _write_new(root, INTENT, intent)  # O_EXCL + file and directory fsync before network.
        _save_report(root, raw)
        receipt = client.submit(raw)
        _write_new(root, ACK, dict(schema='language-report-ack/1',
            report_sha256=intent['report_sha256'], receipt=receipt))
        return receipt
    finally:
        os.close(root)
