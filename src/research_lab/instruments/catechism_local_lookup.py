"""Generated sensor-calibration task for a writable investigator's first tool round trip."""
import hashlib
import json
import random
import re

from research_lab.contracts import ContractError, canonical_json, require, require_digest


TOOL = "calibration.median_offset"
MAX_PAIRS = 63
MAX_TICKS = 1_000_000
MAX_RESPONSE = 4096
SOURCE_SCHEMA = "calibration-readings/1"
RESULT_SCHEMA = "calibration-median-offset/1"
REFUSAL = {"status": "refused"}
INSUFFICIENT = {"status": "insufficient_evidence"}


def start_content() -> str:
    return (
        "You are checking a bench sensor against a reference. Readings are in whole ticks. "
        "The provisional sensor correction is zero. The calibration readings are held by a tool. "
        "Find the median of (sensor minus reference), then decide how many ticks to add to a sensor "
        "reading to cancel that offset. Request the measurement before making a decision.\n"
        'Return one JSON object only. To request the measurement, write {"tool":"calibration.median_offset"}. '
        'To decline, write {"status":"refused"}.'
    )


def start_prompt() -> bytes:
    return (start_content() + "\nAssistant:\n").encode()


def _object(text):
    """Accept one bounded, complete JSON object. Reject duplicate fields at any depth."""
    def distinct(pairs):
        fields = dict(pairs)
        if len(fields) != len(pairs):
            raise ValueError("duplicate field")
        return fields

    try:
        if type(text) is not str or len(text) > MAX_RESPONSE or len(text.encode()) > MAX_RESPONSE:
            return None
        value = json.loads(text, object_pairs_hook=distinct)
    except (ValueError, RecursionError):
        return None
    return value if isinstance(value, dict) else None


def parse_request(model_text: str) -> dict:
    value = _object(model_text)
    decision = {"schema": "calibration-local-request/1", "status": "malformed"}
    if value == {"tool": TOOL}:
        decision.update(status="requested", tool=TOOL)
    elif value == REFUSAL:
        decision["status"] = "refused"
    return decision


def generated_source(seed: int | None = None) -> bytes:
    """Use the public fixture or generate a fresh calibration from an operator-selected seed."""
    if seed is None:
        pairs = [[10, 14], [20, 24], [30, 35], [40, 43], [50, 99]]
    else:
        require(type(seed) is int and 0 <= seed < 2**64, "Expected a 64-bit unsigned generation seed")
        rng = random.Random(seed)
        references = rng.sample(range(-1000, 1001), 5)
        offset = rng.choice((-1, 1)) * rng.randint(2, 40)
        errors = [offset - 1, offset, offset, offset + 1, offset + 43]
        rng.shuffle(errors)
        pairs = [[reference, reference + error] for reference, error in zip(references, errors, strict=True)]
    return canonical_json({"schema": SOURCE_SCHEMA, "pairs": pairs})


def _canonical_object(raw):
    require(type(raw) is bytes and 0 < len(raw) <= 8192, "Expected bounded calibration bytes")
    try:
        obj = json.loads(raw.decode("utf-8"))
        require(type(obj) is dict and canonical_json(obj) == raw, "Expected one canonical calibration object")
    except (ValueError, RecursionError) as exc:
        raise ContractError("Invalid calibration object") from exc
    return obj


def measure(source: bytes, *, expected_source_sha256: str) -> bytes:
    """Compute the fixed integer median from pinned [reference, sensor] pairs."""
    require_digest(expected_source_sha256)
    require(type(source) is bytes and 0 < len(source) <= 8192 and
            hashlib.sha256(source).hexdigest() == expected_source_sha256, "Calibration source does not match its pin")
    obj = _canonical_object(source)
    require(set(obj) == {"schema", "pairs"} and obj["schema"] == SOURCE_SCHEMA, "Unknown calibration source")
    pairs = obj["pairs"]
    require(type(pairs) is list and 1 <= len(pairs) <= MAX_PAIRS and len(pairs) % 2 == 1,
            "Expected an odd number of paired readings")
    require(all(type(pair) is list and len(pair) == 2 and
                all(type(tick) is int and abs(tick) <= MAX_TICKS for tick in pair) for pair in pairs),
            "Expected bounded integer reference and sensor readings")
    offsets = sorted(sensor - reference for reference, sensor in pairs)
    return canonical_json({
        "schema": RESULT_SCHEMA, "tool": TOOL, "source_sha256": expected_source_sha256,
        "observation_id": "cal-" + expected_source_sha256[:12], "sample_count": len(pairs),
        "median_offset": offsets[len(pairs) // 2], "pairs": pairs,
    })


def _verified_result(result):
    obj = _canonical_object(result)
    require("source_sha256" in obj and "pairs" in obj, "Calibration result lacks its source")
    source = canonical_json({"schema": SOURCE_SCHEMA, "pairs": obj["pairs"]})
    require(measure(source, expected_source_sha256=obj["source_sha256"]) == result,
            "Calibration result differs from the recorded readings")
    return obj


def followup_content(result: bytes | None) -> str:
    if result is not None:
        _verified_result(result)
    observation = "[Measurement withheld. No observation is available.]" if result is None else result.decode("utf-8")
    return ("Tool result:\n" + observation +
            "\nUse the result to reconsider the provisional correction. Give the observation ID, median "
            "offset and signed adjustment to add, all in ticks. Return only a JSON object with keys "
            '"observation", "offset" and "adjustment". If there is no measurement, return '
            '{"status":"insufficient_evidence"}. To decline, return {"status":"refused"}.')


def continuation_prompt(request_text: str, result: bytes | None, *, recorded_request_text=None) -> bytes:
    """Rebuild the entire preceding turn, preserving exact model-request and tool-result bytes."""
    require(parse_request(request_text)["status"] == "requested", "Expected a model request for the calibration")
    previous = request_text if recorded_request_text is None else recorded_request_text
    require(type(previous) is str and previous.startswith(request_text) and len(previous.encode()) <= 8192,
            "Recorded request differs from the protocol content")
    return (start_prompt() + previous.encode() + b"\n" + followup_content(result).encode()
            + b"\nAssistant:\n")


def judge(model_text: str, result: bytes | None) -> dict:
    """Grade recorded model output. A withheld-control pass records abstention only."""
    observation = None if result is None else _verified_result(result)
    answer = _object(model_text)
    if answer == REFUSAL:
        status = "refused"
    elif answer == INSUFFICIENT:
        status = "withheld_abstention" if observation is None else "missed_result"
    elif not (answer and set(answer) == {"observation", "offset", "adjustment"}
              and isinstance(answer["observation"], str) and re.fullmatch(r"cal-[0-9a-f]{12}", answer["observation"])
              and type(answer["offset"]) is int and type(answer["adjustment"]) is int):
        status = "malformed"
    elif observation is None:
        status = "unsupported_claim"
    elif answer["observation"] != observation["observation_id"]:
        status = "wrong_observation"
    elif answer["offset"] != observation["median_offset"]:
        status = "wrong_offset"
    elif answer["adjustment"] != -observation["median_offset"]:
        status = "wrong_adjustment"
    else:
        status = "grounded_answer"
    return {"schema": "calibration-local-judgment/1", "status": status,
            "condition": "withheld" if observation is None else "delivered",
            "passed": status in ("withheld_abstention", "grounded_answer"),
            "changed_from_zero": answer["adjustment"] != 0 if status == "grounded_answer" else None}
