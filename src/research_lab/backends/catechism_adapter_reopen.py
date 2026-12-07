"""Cold-open an explicitly adopted Catechism fork from its local weight files."""
from importlib.metadata import version
from pathlib import Path

from research_lab.contracts import digest, require, require_digest
from . import catechism_adapter_dev as reader


def reopen(episode, handle, *, candidate_sha256, parent, adapter):
    """Return a frozen CPU model to the caller after checking the current owner decision.

    Model weights are read from the two supplied local snapshots. Only the original
    metadata and evidence grants are retrieved through the episode client.
    """
    from research_lab import catechism_adoption

    require_digest(candidate_sha256)
    decision = catechism_adoption.lookup(episode, handle, candidate_sha256=candidate_sha256)
    require(isinstance(decision, dict) and decision.get("choice") == "adopt",
            "An adopted candidate in this investigation is required")
    checked = decision["checked"]
    require(checked["candidate_sha256"] == candidate_sha256 and checked["development_passed"] is True,
            "Selected candidate or development result differs from the decision")
    model = load_checked_weights(checked, parent=parent, adapter=adapter)
    current = catechism_adoption.lookup(episode, handle, candidate_sha256=candidate_sha256)
    require(isinstance(current, dict) and all(current.get(k) == decision[k]
            for k in ("record_id", "receipt", "choice", "grants", "checked")),
            "Owner decision changed while reopening the checkpoint")
    return model


def load_checked_weights(checked, *, parent, adapter):
    """Restore the exact local weights described by an already verified supervisor selection.

    A credential-free worker can check model identity here. Its supervising caller
    owns the current decision and source-grant checks before and after use.
    """
    packages = ("torch", "transformers", "peft", "safetensors", "tokenizers")
    require(checked["reader_runtime"] == {name: version(name) for name in packages}
            and checked["reader_source_sha256"] == reader._file_sha(Path(reader.__file__)),
            "Installed reader differs from the verified development runtime")

    parent, adapter = Path(parent), Path(adapter)
    def check_files():
        require(digest(reader.artifact_files(parent, "parent")) == checked["parent_sha256"],
                "Local parent differs from the adopted checkpoint")
        require(digest(reader.artifact_files(adapter, "adapter")) == checked["adapter_sha256"],
                "Local adapter differs from the adopted checkpoint")

    check_files()
    import torch
    from .tiny_data import array_identity

    with torch.device("cpu"):
        model = reader._load_child(reader._parent(parent), adapter).eval().requires_grad_(False)
    state = model.state_dict()
    require(all(t.device.type == "cpu" for t in state.values()), "Expected a CPU model")
    actual = digest(array_identity({key: t.detach().numpy() for key, t in state.items()}))
    require(actual == checked["tensor_sha256"], "Full model tensors differ from the adopted checkpoint")
    check_files()
    return model
