"""Pure, versioned arrays for tiny_revision_v1; no campaign imports or I/O.

The coordinator distributes TrainingSplit and EvaluationSplit into separate
worker workspaces. These Python types are misuse guards, not a security sandbox.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import io
from typing import Mapping

import numpy as np

from research_lab.contracts import digest, require

SPLITS = {
    "train": (26100801, 4096),
    "dev": (26100802, 256),
    "confirmation_short": (26100803, 256),
    "composition": (26100804, 640),
}
GROUPS = ("descending_pair", "repeated_source", "permutation8", "restoration", "random32")


def array_identity(arrays: Mapping[str, np.ndarray]) -> dict:
    return {key: {"sha256": hashlib.sha256(np.ascontiguousarray(value).tobytes()).hexdigest(),
                  "shape": list(value.shape), "dtype": str(value.dtype)}
            for key, value in sorted(arrays.items())}


def source_gold(snapshot, ids, values, valid):
    """Independent ordinary-array overwrite oracle, with no learned operations."""
    result = [snapshot.copy()]
    for source, value, active in zip(ids, values, valid, strict=True):
        current = result[-1].copy()
        if active:
            require(0 <= source < 8, "Oracle source out of bounds")
            current[int(source)] = value
        result.append(current)
    return np.stack(result)


def short_data(seed: int, count: int) -> dict[str, np.ndarray]:
    rng = np.random.default_rng(seed)
    snapshots = rng.uniform(-1, 1, (count, 8, 2))
    ids = np.full((count, 2), -1, dtype=np.int64)
    values = np.zeros((count, 2, 2), dtype=np.float64)
    valid = np.zeros((count, 3), dtype=np.bool_)
    valid[:, :2] = True
    gold = np.empty((count, 3, 8, 2), dtype=np.float64)
    for row in range(count):
        if row % 2 == 0:
            ids[row, 0] = rng.integers(8)
            values[row, 0] = rng.uniform(-1, 1, 2)
        else:
            valid[row, 2] = True
            if rng.random() < .25:
                ids[row] = rng.integers(8)
            else:
                ids[row] = np.sort(rng.choice(8, 2, replace=False))
            values[row] = rng.uniform(-1, 1, (2, 2))
        gold[row] = source_gold(snapshots[row], ids[row], values[row], valid[row, 1:])
    return {"snapshots": snapshots, "ids": ids, "values": values, "valid": valid, "gold": gold}


def composition_data(seed: int, count: int) -> dict[str, np.ndarray]:
    rng = np.random.default_rng(seed)
    snapshots = rng.uniform(-1, 1, (count, 8, 2))
    ids, values = np.full((count, 32), -1, np.int64), np.zeros((count, 32, 2))
    valid = np.zeros((count, 33), np.bool_)
    lengths, groups = np.empty(count, np.int64), np.arange(count, dtype=np.int64) % 5
    gold = np.empty((count, 33, 8, 2))
    for row, group in enumerate(groups):
        if group == 0:
            length = 2; operations = np.sort(rng.choice(8, 2, replace=False))[::-1]
            replacements = rng.uniform(-1, 1, (2, 2))
        elif group == 1:
            length = 4; operations = np.repeat(rng.integers(8), 4)
            replacements = rng.uniform(-1, 1, (4, 2))
        elif group == 2:
            length = 8; operations = rng.permutation(8)
            replacements = rng.uniform(-1, 1, (8, 2))
        elif group == 3:
            length = 4; pair = rng.choice(8, 2, replace=False); operations = np.tile(pair, 2)
            replacements = np.concatenate((rng.uniform(-1, 1, (2, 2)), snapshots[row, pair]), axis=0)
        else:
            length = 32; operations = rng.integers(8, size=32)
            replacements = rng.uniform(-1, 1, (32, 2))
        lengths[row] = length; ids[row, :length] = operations; values[row, :length] = replacements
        valid[row, :length + 1] = True
        gold[row] = source_gold(snapshots[row], ids[row], values[row], valid[row, 1:])
    return {"snapshots": snapshots, "ids": ids, "values": values, "valid": valid,
            "gold": gold, "groups": groups, "lengths": lengths}


def validate_arrays(data: Mapping[str, np.ndarray]) -> None:
    required = {"snapshots", "ids", "values", "valid", "gold"}
    require(required <= data.keys(), "Incomplete tiny data")
    require(all(isinstance(v, np.ndarray) for v in data.values()), "Data must be arrays")
    n = len(data["snapshots"])
    require(n > 0 and data["ids"].ndim == 2, "Empty or malformed tiny data")
    steps = data["ids"].shape[1]
    shapes = {"snapshots": (n, 8, 2), "ids": (n, steps), "values": (n, steps, 2),
              "valid": (n, steps + 1), "gold": (n, steps + 1, 8, 2)}
    for name, shape in shapes.items():
        require(data[name].shape == shape, f"Wrong {name} shape")
        expected = np.bool_ if name == "valid" else np.int64 if name == "ids" else np.float64
        require(data[name].dtype == expected, f"Wrong {name} dtype")
        require(np.isfinite(data[name]).all(), f"Nonfinite {name}")
    valid = data["valid"]
    require(valid[:, :2].all(), "Every world needs an initial state and edit")
    require(not ((~valid[:, :-1]) & valid[:, 1:]).any(), "Validity must be a prefix")
    ids = data["ids"]
    require(((ids[valid[:, 1:]] >= 0) & (ids[valid[:, 1:]] < 8)).all(), "Bad edit address")
    require((ids[~valid[:, 1:]] == -1).all(), "Inactive addresses must be -1")
    for row in range(n):
        expected = source_gold(data["snapshots"][row], ids[row], data["values"][row], valid[row, 1:])
        require(np.array_equal(expected, data["gold"][row]), "Array oracle mismatch")


@dataclass(frozen=True)
class DataSplit:
    name: str
    seed: int
    arrays: Mapping[str, np.ndarray]
    identity: str

    def validate(self) -> None:
        require(self.name in SPLITS and self.seed == SPLITS[self.name][0], "Unknown split identity")
        require(len(self.arrays["snapshots"]) == SPLITS[self.name][1], "Wrong split count")
        require(self.identity == digest({"name": self.name, "seed": self.seed,
                                        "arrays": array_identity(self.arrays)}), "Data identity changed")
        validate_arrays(self.arrays)
        if self.name == "composition":
            require(self.arrays["ids"].shape[1] == 32, "Wrong composition horizon")
            require(np.array_equal(np.bincount(self.arrays["groups"], minlength=5), [128] * 5),
                    "Wrong composition group counts")
        else:
            require(self.arrays["ids"].shape[1] == 2, "Wrong short horizon")


@dataclass(frozen=True)
class TrainingSplit(DataSplit):
    def validate(self) -> None:
        require(self.name == "train", "Trainer only accepts the training split")
        super().validate()


@dataclass(frozen=True)
class EvaluationSplit(DataSplit):
    def validate(self) -> None:
        require(self.name in {"dev", "confirmation_short", "composition"}, "Unknown evaluation split")
        super().validate()


def generate_split(name: str) -> DataSplit:
    require(name in SPLITS, "Unknown split")
    seed, count = SPLITS[name]
    arrays = composition_data(seed, count) if name == "composition" else short_data(seed, count)
    for value in arrays.values():
        value.flags.writeable = False
    cls = TrainingSplit if name == "train" else EvaluationSplit
    result = cls(name, seed, arrays, digest({"name": name, "seed": seed, "arrays": array_identity(arrays)}))
    result.validate()
    return result


def exact_content_disjoint(splits: Mapping[str, DataSplit]) -> dict:
    """Compare canonical world and episode bytes, including unequal horizons.

    World overlap is stricter than episode overlap; neither conclusion relies
    on seeds. This validation returns counts only, never confirmation examples.
    """
    worlds: dict[bytes, str] = {}
    episodes: dict[bytes, str] = {}
    counts = {}
    for name, split in splits.items():
        split.validate()
        data = split.arrays
        for row, snapshot in enumerate(data["snapshots"]):
            active = data["valid"][row, 1:]
            world = snapshot.astype("<f8").tobytes()
            episode = world + data["ids"][row, active].astype("<i8").tobytes() + data["values"][row, active].astype("<f8").tobytes()
            require(world not in worlds, f"Duplicate world content in {name} and {worlds.get(world)}")
            require(episode not in episodes, f"Duplicate episode content in {name}")
            worlds[world] = name; episodes[episode] = name
        counts[name] = len(data["snapshots"])
    return {"exact_world_disjoint": True, "exact_episode_disjoint": True, "counts": counts,
            "identities": {name: split.identity for name, split in splits.items()}}


def encode_split(split: DataSplit) -> bytes:
    split.validate()
    stream = io.BytesIO()
    np.savez_compressed(stream, **split.arrays)
    return stream.getvalue()


def decode_split(blob: bytes, *, name: str, expected_identity: str) -> DataSplit:
    require(name in SPLITS, "Unknown split")
    with np.load(io.BytesIO(blob), allow_pickle=False) as archive:
        arrays = {key: archive[key] for key in archive.files}
    for value in arrays.values():
        value.flags.writeable = False
    cls = TrainingSplit if name == "train" else EvaluationSplit
    result = cls(name, SPLITS[name][0], arrays, expected_identity)
    result.validate()
    return result
