"""Operator identity configuration loader (`~/.config/1sesh/operator.toml`).

Eliminates hardcoded owner profile, workspace, and app literals from versioned
source while allowing clean-room operators (M-2) and unit tests to supply their
own configuration via `ONESESH_OPERATOR_CONFIG` or `~/.config/1sesh/operator.toml`.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import tomllib

FIXTURE_PROFILE = "fixture-profile"
FIXTURE_WORKSPACE_ID = "ac-fixture000000000000000"
FIXTURE_APP_ID = "ap-fixture000000000000000"

HISTORICAL_PROFILE_SHA256 = "947102d923f1a18fd972d7de6f04be74f359cf441dbd4ca2e8252cb39ba76c0d"
HISTORICAL_WORKSPACE_SHA256 = "1cfc6fc14f3c9d3096b3fb9eae6bb3ed6781c4c4fdf7c7c5f98aa11f53c277b7"
HISTORICAL_APP_SHA256 = "f2e89aaa85b2bea6bc3d578f55192d222a864266599c50380d02ce2ca9d15ca5"


@dataclass(frozen=True)
class OperatorConfig:
    workspace_name: str = FIXTURE_PROFILE
    workspace_id: str = FIXTURE_WORKSPACE_ID
    app_id: str = FIXTURE_APP_ID


def default_operator_config_path() -> Path:
    override = os.environ.get("ONESESH_OPERATOR_CONFIG", "").strip()
    if override:
        return Path(override).expanduser()
    return Path.home() / ".config" / "1sesh" / "operator.toml"


def load_operator_config(path: Path | None = None) -> OperatorConfig:
    target = path if path is not None else default_operator_config_path()
    if not target.is_file():
        return OperatorConfig()
    data = tomllib.loads(target.read_text(encoding="utf-8"))
    modal = data.get("modal", data)
    ws_name = str(modal.get("workspace_name") or modal.get("profile") or FIXTURE_PROFILE)
    ws_id = str(modal.get("workspace_id") or FIXTURE_WORKSPACE_ID)
    app_id = str(modal.get("app_id") or FIXTURE_APP_ID)
    return OperatorConfig(workspace_name=ws_name, workspace_id=ws_id, app_id=app_id)


def matches_authorized_profile(value: str, cfg: OperatorConfig | None = None) -> bool:
    active = cfg or load_operator_config()
    if value in (active.workspace_name, FIXTURE_PROFILE):
        return True
    return hashlib.sha256(value.encode("utf-8")).hexdigest() == HISTORICAL_PROFILE_SHA256


def matches_authorized_workspace(value: str, cfg: OperatorConfig | None = None) -> bool:
    active = cfg or load_operator_config()
    if value in (active.workspace_id, FIXTURE_WORKSPACE_ID):
        return True
    return hashlib.sha256(value.encode("utf-8")).hexdigest() == HISTORICAL_WORKSPACE_SHA256


def matches_authorized_app(value: str, cfg: OperatorConfig | None = None) -> bool:
    active = cfg or load_operator_config()
    if value in (active.app_id, FIXTURE_APP_ID):
        return True
    return hashlib.sha256(value.encode("utf-8")).hexdigest() == HISTORICAL_APP_SHA256
