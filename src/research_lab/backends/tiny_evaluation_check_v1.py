"""Independent, development-only FP64 checks for the fixed tiny evaluator.

This is a pure numerical component: no Runtime, database, model calls, training,
filesystem reads or authority. Its caller supplies a tensor identity obtained
from the qualified model loader. Array labels are checked by decode_split's
independent source-overwrite oracle, then metrics are recomputed with NumPy.

The qualified adapter release binds this source. Older releases' receipts with
evaluation_binding_verified=True do not retrospectively establish these checks.
Passing this checker establishes metric consistency, never scientific gain.
"""
from __future__ import annotations

import hashlib
import io
import math
import struct
import zipfile

import numpy as np

from ..contracts import ContractError, require, require_digest
from .tiny_data import SPLITS, decode_split

BACKEND = "tiny_revision_v1"
CHECKER_ID = "tiny_development_fp64_metrics_v1"
MAX_ARCHIVE_BYTES = 16 * 1024 * 1024
MAX_EXPANDED_BYTES = 64 * 1024 * 1024
MAX_MEMBERS = 32
MAX_NPY_HEADER_BYTES = 10_000
METRIC_NAMES = frozenset({"post_edit_mse", "addressed_mse", "unrelated_mse", "overall_mse"})
REPORT_FIELDS = frozenset({"backend", "model_tensor_digest", "data_digest", "split", "dtype", "metrics",
                           "world_count", "valid_post_edit_scalars", "limitations"})
SUMMARY_FIELDS = frozenset({"model_tensor_digest", "data_digest", "split", "dtype", "metrics"})
LIMITATIONS = (
    "Synthetic bounded source-overwrite worlds; no general capability claim.",
    "Confirmation isolation requires coordinator-scoped workers; Python types are not a sandbox.",
)


def _bounded_npz(blob, expected):
    """Check exact ZIP members and NPY headers before NumPy can allocate arrays.

    ZIP expanded-byte bounds alone do not bound an NPY header's claimed shape.
    The fixed dev layout is therefore checked before loading either archive.
    """
    require(type(blob) is bytes and 0 < len(blob) <= MAX_ARCHIVE_BYTES,
            "Evaluation archive compressed size exceeds bound")
    try:
        with zipfile.ZipFile(io.BytesIO(blob)) as archive:
            entries = archive.infolist()
            require(0 < len(entries) <= MAX_MEMBERS
                    and sum(entry.file_size for entry in entries) <= MAX_EXPANDED_BYTES,
                    "Evaluation archive expanded size or member count exceeds bound")
            names = [entry.filename for entry in entries]
            require(len(names) == len(set(names)) and set(names) == {name + ".npy" for name in expected},
                    "Evaluation archive member layout differs")
            for entry in entries:
                require(not entry.is_dir() and not (entry.flag_bits & 1)
                        and entry.compress_type in {zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED}
                        and 0 < entry.file_size <= MAX_EXPANDED_BYTES
                        and 0 <= entry.compress_size <= len(blob),
                        "Unsupported evaluation archive member")
                wanted_shape, wanted_dtype = expected[entry.filename[:-4]]
                with archive.open(entry) as stream:
                    version = np.lib.format.read_magic(stream)
                    require(version in {(1, 0), (2, 0)}, "Unsupported evaluation NPY version")
                    size_length = 2 if version == (1, 0) else 4
                    encoded_size = stream.read(size_length)
                    require(len(encoded_size) == size_length, "Truncated evaluation NPY header")
                    header_size = struct.unpack("<H" if size_length == 2 else "<I", encoded_size)[0]
                    require(0 < header_size <= MAX_NPY_HEADER_BYTES,
                            "Evaluation NPY header exceeds bound")
                    stream.seek(8)
                    read_header = (np.lib.format.read_array_header_1_0 if version == (1, 0)
                                   else np.lib.format.read_array_header_2_0)
                    shape, _, dtype = read_header(stream, max_header_size=MAX_NPY_HEADER_BYTES)
                    require(shape == wanted_shape and dtype == np.dtype(wanted_dtype)
                            and not dtype.hasobject,
                            "Evaluation NPY shape or dtype differs from the fixed layout")
                    require(stream.tell() + math.prod(shape) * dtype.itemsize == entry.file_size,
                            "Evaluation NPY payload size differs from its exact shape")
    except (zipfile.BadZipFile, OSError, EOFError, ValueError, RuntimeError, NotImplementedError) as error:
        # ContractError is a ValueError; keep all rejection surfaces bounded and
        # never include arbitrary archive names or contents in diagnostics.
        if isinstance(error, ContractError):
            raise
        raise ContractError("Malformed bounded evaluation archive") from None


def verify_development_evaluation(request, report, summary, data_blob, predictions_blob, *, model_tensor_digest):
    """Return four independently recomputed metrics for this exact dev result.

    Tensor bytes are restored by the fixed caller, not deserialized here. The
    supplied identity must equal both report and manifest summary. No result is
    adopted, disclosed, compared to a baseline or declared an improvement here.
    """
    require(type(request) is dict and type(request.get("schema_version")) is int
            and request["schema_version"] == 1 and request.get("backend") == BACKEND
            and request.get("operation") == "evaluate", "Not a tiny evaluation request")
    parameters = request.get("parameters")
    require(type(parameters) is dict and parameters.get("evaluation_name") == "dev",
            "Independent tiny checker accepts development data only")
    require(type(data_blob) is bytes and type(predictions_blob) is bytes,
            "Evaluation artifacts must be exact owned bytes")
    identity = parameters.get("evaluation_identity")
    require_digest(identity)
    require_digest(model_tensor_digest)
    require(type(report) is dict and set(report) == REPORT_FIELDS,
            "Unexpected evaluation report fields")
    require(type(summary) is dict and set(summary) == SUMMARY_FIELDS,
            "Unexpected evaluation summary fields")
    require(report["backend"] == BACKEND and report["limitations"] == list(LIMITATIONS),
            "Evaluation backend or fixed claim limitations differ")
    for row in (report, summary):
        require(row["model_tensor_digest"] == model_tensor_digest
                and row["data_digest"] == identity and row["split"] == "dev"
                and row["dtype"] == "float64", "Evaluation model/data metadata mismatch")
    refs = request.get("files")
    require(type(refs) is list, "Evaluation input references required")
    evaluation_refs = [ref for ref in refs if type(ref) is dict and ref.get("name") == "evaluation_data"]
    require(len(evaluation_refs) == 1
            and evaluation_refs[0].get("sha") == hashlib.sha256(data_blob).hexdigest(),
            "Evaluation source bytes do not match the request")

    count = SPLITS["dev"][1]
    expected_data = {
        "snapshots": ((count, 8, 2), np.float64), "ids": ((count, 2), np.int64),
        "values": ((count, 2, 2), np.float64), "valid": ((count, 3), np.bool_),
        "gold": ((count, 3, 8, 2), np.float64),
    }
    _bounded_npz(data_blob, expected_data)
    _bounded_npz(predictions_blob, {"raw_predictions": ((count, 3, 16), np.float64)})
    # decode_split validates the data digest, exact fixed split and source_gold
    # for every world. A forged gold array with a freshly recomputed digest fails.
    try:
        split = decode_split(data_blob, name="dev", expected_identity=identity)
        with np.load(io.BytesIO(predictions_blob), allow_pickle=False) as archive:
            require(archive.files == ["raw_predictions"], "Unknown prediction-array layout")
            predictions = archive["raw_predictions"]
    except (zipfile.BadZipFile, OSError, EOFError, ValueError) as error:
        if isinstance(error, ContractError):
            raise
        raise ContractError("Malformed evaluation array payload") from None
    data = split.arrays
    count, steps = data["valid"].shape
    require(predictions.dtype == np.float64 and predictions.shape == (count, steps, 16)
            and np.isfinite(predictions).all(), "Predictions must be finite FP64 with the exact evaluation shape")
    valid = data["valid"][:, 1:]
    require(type(report["world_count"]) is int and report["world_count"] == count
            and type(report["valid_post_edit_scalars"]) is int
            and report["valid_post_edit_scalars"] == int(valid.sum()) * 16,
            "Evaluation world count or metric denominator mismatch")
    with np.errstate(over="ignore", invalid="ignore"):
        errors = predictions.reshape(count, steps, 8, 2) - data["gold"]
        post = errors[:, 1:]
        addressed = np.arange(8)[None, None, :] == data["ids"][:, :, None]
        metrics = {
            "post_edit_mse": float(np.mean(np.square(post[valid]))),
            "addressed_mse": float(np.mean(np.square(post[addressed & valid[:, :, None]]))),
            "unrelated_mse": float(np.mean(np.square(post[(~addressed) & valid[:, :, None]]))),
            "overall_mse": float(np.mean(np.square(errors[data["valid"]]))),
        }
    require(type(report["metrics"]) is dict and type(summary["metrics"]) is dict
            and set(report["metrics"]) == METRIC_NAMES and set(summary["metrics"]) == METRIC_NAMES,
            "Reported metric set differs from the independent checker")
    for name, value in metrics.items():
        for row in (report, summary):
            reported = row["metrics"][name]
            require(type(reported) in {int, float}
                    and (type(reported) is not int or reported.bit_length() <= 1023)
                    and math.isfinite(reported)
                    and math.isfinite(value) and reported >= 0
                    and math.isclose(reported, value, rel_tol=1e-12, abs_tol=1e-15),
                    "Reported metrics do not match bound predictions and oracle labels")
        require(report["metrics"][name] == summary["metrics"][name],
                "Evaluation report and summary metrics differ")
    return metrics
