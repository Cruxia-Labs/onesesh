"""Read-only, nonnumerical values from currently accepted development output.

This coordinator projection is not an investigator permission. Its consumer must
check the explicit current result grant before calling either API and must retain
delivery receipts separately from the retrievable coverage declared here. Only
the exact registered development arrays are decoded; no inference or oracle is
run, no checkpoint is decoded, and no private checker report is exposed.

One bounded, instance-local memo retains only serialized public rendering. Every
lookup still checks current catalog authority and actual registered artifact bytes;
no financial status, permission or current-usability assertion is memoized.
"""
from __future__ import annotations

from functools import wraps
import hashlib
import json
import math
from pathlib import Path
import struct

from .contracts import ContractError, canonical_json, digest
from .remote_evaluation_catalog import RemoteEvaluationCatalog
from . import remote_evaluation_verification as verification

REFUSAL = "Remote development output refused; inspect current result grant, publication and exact array custody"
WORLDS = 256
WORLDS_PER_PAGE = 8
PAGES = WORLDS // WORLDS_PER_PAGE
MAX_RESPONSE_BYTES = 64 * 1024
MAX_MEMO_BYTES = 33 * 64 * 1024
MAX_MEMO_KEY_BYTES = 64
DATA_ARRAYS = {"snapshots": ("<f8", (WORLDS, 8, 2)), "ids": ("<i8", (WORLDS, 2)),
               "values": ("<f8", (WORLDS, 2, 2)), "valid": ("|b1", (WORLDS, 3)),
               "gold": ("<f8", (WORLDS, 3, 8, 2))}
PREDICTION_ARRAYS = {"raw_predictions": ("<f8", (WORLDS, 3, 16))}
SEMANTICS = {
    "ordering": "Zero-based world order, then state/edit, source 0..7, component 0..1; original C-order values.",
    "input_snapshot": "Registered input state before either edit: 8 source pairs.",
    "edit_source_ids": "Two registered edit addresses; -1 denotes an inactive edit.",
    "edit_values": "Two registered replacement pairs, including inactive padding without omission.",
    "valid_states": "Three registered validity flags: initial state, then state after each edit.",
    "oracle_targets": "Registered oracle gold for all three states, including padding; truth, not model output.",
    "predictions": "Accepted model predictions for all three states, reshaped from 16 scalars to 8 source pairs.",
    "numeric_encoding": "Finite JSON numbers preserve binary64 round-trip values; integers and booleans retain their types.",
}
LIMITATIONS = [
    "Development-only registered values; no training, confirmation, checkpoint or private report values are returned.",
    "This is decoding of accepted arrays, not fresh inference, oracle recomputation or additional scientific verification.",
    "Retrievable coverage is not delivered coverage; only the consumer's complete set of retained page deliveries establishes delivery.",
]
_RESULT = RemoteEvaluationCatalog.require_result
_ARRAYS = verification._arrays


def _renderer_contract():
    # File fingerprints do not detect in-memory changes to mutable constants.
    # JSON alone equates tuples/lists, but the exact NPY parser does not.
    for fields in (DATA_ARRAYS, PREDICTION_ARRAYS):
        if type(fields) is not dict or any(type(name) is not str or type(spec) is not tuple or len(spec) != 2
                or type(spec[0]) is not str or type(spec[1]) is not tuple
                or any(type(size) is not int for size in spec[1]) for name, spec in fields.items()):
            raise ContractError(REFUSAL)
    return canonical_json(dict(worlds=WORLDS, worlds_per_page=WORLDS_PER_PAGE, pages=PAGES,
        max_response_bytes=MAX_RESPONSE_BYTES, max_memo_bytes=MAX_MEMO_BYTES,
        max_memo_key_bytes=MAX_MEMO_KEY_BYTES, data_arrays=list(DATA_ARRAYS.items()),
        prediction_arrays=list(PREDICTION_ARRAYS.items()),
        semantics=SEMANTICS, limitations=LIMITATIONS, array_bytes=verification.MAX_ARRAY_BYTES,
        expanded_bytes=verification.MAX_EXPANDED_BYTES))


_FROZEN_RENDERER = _renderer_contract()


def _need(condition):
    if not condition:
        raise ContractError(REFUSAL)


def _safe(method):
    @wraps(method)
    def call(*args, **kwargs):
        try:
            return method(*args, **kwargs)
        except Exception:
            raise ContractError(REFUSAL) from None
    return call


def _sha(blob):
    return hashlib.sha256(blob).hexdigest()


def _decode(blob, fields, role):
    """Reuse the pinned strict ZIP/NPY parser, then unpack scalars with stdlib."""
    _need(verification._arrays is _ARRAYS)
    parsed = _ARRAYS(blob, fields)
    arrays, inventory = {}, []
    for name, (descriptor, shape) in fields.items():
        npy = parsed[name]
        width = 2 if npy[6] == 1 else 4
        offset = 8 + width + int.from_bytes(npy[8:8 + width], "little")
        payload = npy[offset:]
        if descriptor == "|b1":
            _need(all(value in {0, 1} for value in payload))
            values = [bool(value) for value in payload]
        else:
            values = [value[0] for value in struct.iter_unpack("<d" if descriptor == "<f8" else "<q", payload)]
            if descriptor == "<f8":
                _need(all(math.isfinite(value) for value in values))
        _need(len(values) == math.prod(shape))
        arrays[name] = values
        inventory.append(dict(artifact_role=role, name=name, dtype=descriptor, shape=list(shape),
            scalar_count=len(values), payload_sha256=_sha(payload), npy_sha256=_sha(npy)))
    return arrays, inventory


def _pairs(values):
    return [values[index:index + 2] for index in range(0, len(values), 2)]


def _states(values):
    return [_pairs(values[index:index + 16]) for index in range(0, len(values), 16)]


class RemoteOutputAccess:
    """Closed exact-catalog projection, not a permission or mutable registry."""
    __slots__ = ("catalog", "_memo")

    def __setattr__(self, name, value):
        raise AttributeError("Remote output projection is immutable")

    def __delattr__(self, name):
        raise AttributeError("Remote output projection is immutable")

    def __init_subclass__(cls, **kwargs):
        raise TypeError("Remote output projection does not support subclasses")

    @_safe
    def __init__(self, catalog):
        _need(type(self) is RemoteOutputAccess and type(catalog) is RemoteEvaluationCatalog)
        object.__setattr__(self, "catalog", catalog)
        object.__setattr__(self, "_memo", None)

    @staticmethod
    def source_fingerprints():
        return {**RemoteEvaluationCatalog.source_fingerprints(), "remote_output_access.py": _sha(Path(__file__).read_bytes())}

    def _artifact(self, connection, reference):
        _need(type(reference) is dict and set(reference) == {"sha256", "size_bytes", "media_type", "visibility", "schema_version"}
              and type(reference["schema_version"]) is int and reference["schema_version"] == 1
              and type(reference["size_bytes"]) is int and 0 < reference["size_bytes"] <= verification.MAX_ARRAY_BYTES
              and reference["media_type"] == "application/x-npz" and reference["visibility"] == "development")
        row = connection.execute("SELECT * FROM artifacts WHERE sha256=?", (reference["sha256"],)).fetchone()
        _need(row is not None and row["purpose"] == row["visibility"] == "development"
              and row["media_type"] == reference["media_type"] and row["size_bytes"] == reference["size_bytes"])
        blob = self.catalog.runtime.artifacts.read(reference["sha256"])
        _need(len(blob) == reference["size_bytes"] and _sha(blob) == reference["sha256"])
        return blob

    def _projection(self, connection, publication_id):
        _need(RemoteEvaluationCatalog.require_result is _RESULT and verification._arrays is _ARRAYS
              and _renderer_contract() == _FROZEN_RENDERER)
        view = _RESULT(self.catalog, connection, publication_id)
        identity, body = view["identity"], view["body"]
        _need(view["current_usable"] is True and identity["publication_id"] == publication_id
              and body["kind"] == "accepted_remote_evaluation_result" and body["provenance"]["split"] == "dev"
              and body["provenance"]["publication_id"] == publication_id
              and body["provenance"]["checker_digest"] == identity["checker_digest"]
              and body["result"]["model_id"] == identity["model_id"])
        refs = dict(evaluation_data=body["result"]["data"], predictions=body["result"]["raw_outputs"])
        _need(refs["evaluation_data"]["sha256"] == identity["evaluation_data_sha256"]
              and refs["predictions"]["sha256"] == identity["predictions_sha256"])
        data_blob = self._artifact(connection, refs["evaluation_data"])
        prediction_blob = self._artifact(connection, refs["predictions"])
        source_sha = digest(self.source_fingerprints())
        # Both content hashes have just been verified from actual CAS reads.
        # Current view/finance never enters the key or serialized entry.
        key = digest(dict(identity=identity, artifacts=refs, projection_source_sha256=source_sha,
                          renderer_sha256=_sha(_FROZEN_RENDERER))).encode("ascii")
        _need(len(key) <= MAX_MEMO_KEY_BYTES)
        entry = self._memo  # One local snapshot; concurrent replacement cannot mix key and value.
        if entry is not None and entry[0] == key:
            return entry
        arrays, inventory = _decode(data_blob, DATA_ARRAYS, "evaluation_data")
        predictions, prediction_inventory = _decode(prediction_blob, PREDICTION_ARRAYS, "predictions")
        values = predictions["raw_predictions"]
        worlds = []
        for world in range(WORLDS):
            valid, ids = arrays["valid"][world * 3:(world + 1) * 3], arrays["ids"][world * 2:(world + 1) * 2]
            _need(valid[:2] == [True, True] and all((0 <= source < 8) if active else source == -1
                                                  for source, active in zip(ids, valid[1:], strict=True)))
            worlds.append(dict(world_index=world, input_snapshot=_pairs(arrays["snapshots"][world * 16:(world + 1) * 16]),
                edit_source_ids=ids, edit_values=_pairs(arrays["values"][world * 4:(world + 1) * 4]), valid_states=valid,
                oracle_targets=_states(arrays["gold"][world * 48:(world + 1) * 48]),
                predictions=_states(values[world * 48:(world + 1) * 48])))
        common = dict(schema_version=1, identity=identity, projection_source_sha256=source_sha,
                      split="dev", format="ordered_world_values_v1")
        pages = []
        for index in range(PAGES):
            start, stop = index * WORLDS_PER_PAGE, (index + 1) * WORLDS_PER_PAGE
            pages.append(dict(common, kind="remote_development_output_page_v1", page_index=index,
                coverage=dict(world_start=start, world_stop=stop, world_count=WORLDS_PER_PAGE,
                    worlds_total=WORLDS, pages_total=PAGES, complete_for_declared_range=True,
                    complete_publication=False, delivered_coverage=None), worlds=worlds[start:stop]))
        manifest = dict(common, kind="remote_development_output_manifest_v1", artifacts=refs,
            arrays=inventory + prediction_inventory, worlds_total=WORLDS, worlds_per_page=WORLDS_PER_PAGE,
            pages_total=PAGES, scalar_values_total=sum(item["scalar_count"] for item in inventory + prediction_inventory),
            pages=[dict(page_index=index, world_start=index * WORLDS_PER_PAGE, world_stop=(index + 1) * WORLDS_PER_PAGE,
                        page_sha256=digest(page), scalar_count=121 * WORLDS_PER_PAGE) for index, page in enumerate(pages)],
            semantics=dict(SEMANTICS), coverage=dict(required_page_indices=list(range(PAGES)),
                world_values_included=False, delivered_coverage=None), limitations=list(LIMITATIONS))
        manifest_sha = digest(manifest)
        manifest_blob = canonical_json(dict(manifest_sha256=manifest_sha, manifest=manifest))
        page_blobs = tuple(canonical_json(dict(manifest_sha256=manifest_sha, page_sha256=digest(page), page=page))
                           for page in pages)
        _need(len(manifest_blob) <= MAX_RESPONSE_BYTES and all(len(blob) <= MAX_RESPONSE_BYTES for blob in page_blobs)
              and len(manifest_blob) + sum(map(len, page_blobs)) <= MAX_MEMO_BYTES)
        entry = (key, manifest_blob, page_blobs)
        object.__setattr__(self, "_memo", entry)  # Only complete immutable serialized content; never failed validation.
        return entry

    @_safe
    def manifest(self, connection, publication_id):
        """Declare all retrievable values and page hashes, never delivered coverage."""
        entry = self._projection(connection, publication_id)
        return json.loads(entry[1])

    @_safe
    def page(self, connection, publication_id, *, manifest_sha256, page_index):
        """Return every value in one exact declared range; this is not all pages."""
        _need(type(page_index) is int and 0 <= page_index < PAGES)
        entry = self._projection(connection, publication_id)
        page = json.loads(entry[2][page_index])
        _need(type(manifest_sha256) is str and manifest_sha256 == page["manifest_sha256"])
        return page
