"""User configuration, runtime paths, and persistent failure/cooldown state."""

from __future__ import annotations

import hmac
import json
import os
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

CONFIG_DIR = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config")) / "keyhole"
DATA_DIR = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share")) / "keyhole"
STATE_DIR = Path(os.environ.get("XDG_STATE_HOME", Path.home() / ".local" / "state")) / "keyhole"

CONFIG_PATH = CONFIG_DIR / "config.json"
VAULT_PATH = DATA_DIR / "vault.enc"
FOLDERS_DIR = DATA_DIR / "folders"
STATE_PATH = STATE_DIR / "state.json"

DEFAULT_COOLDOWN_SCHEDULE = [5, 15, 30, 60]


def runtime_dir() -> Path:
    """Return a user-private 0700 directory on tmpfs ($XDG_RUNTIME_DIR/keyhole)."""
    xdg = os.environ.get("XDG_RUNTIME_DIR")
    base = Path(xdg) if xdg else Path(f"/run/user/{os.getuid()}")
    if not base.is_dir() or not os.access(base, os.W_OK):
        base = Path(f"/tmp/keyhole-runtime-{os.getuid()}")
    target = base / "keyhole"
    target.mkdir(parents=True, exist_ok=True)
    os.chmod(target, 0o700)
    return target


@dataclass
class AppConfig:
    adapter: str = "openmw"
    time_limit_seconds: int = 30
    password_window_seconds: int = 15
    fullscreen: bool = False
    paranoid_mode: bool = False
    strict_sudo_mode: bool = False
    openmw_data_dir: str = ""
    openmw_save_path: str = ""
    adapter_saves: dict[str, str] = field(default_factory=dict)
    trusted_adapters: dict[str, str] = field(default_factory=dict)
    openmw_binary: str = "openmw"
    window_width: int = 1280
    window_height: int = 800
    terminal_cmd: str = "xdg-terminal-exec"
    extra: dict[str, Any] = field(default_factory=dict)

    def get_save_path(self, adapter_id: str) -> str:
        if adapter_id in self.adapter_saves and self.adapter_saves[adapter_id]:
            return self.adapter_saves[adapter_id]
        if adapter_id == "openmw":
            return self.openmw_save_path
        return ""

    def set_save_path(self, adapter_id: str, path: str) -> None:
        self.adapter_saves[adapter_id] = path
        if adapter_id == "openmw":
            self.openmw_save_path = path

    def is_adapter_trusted(self, adapter_id: str, fingerprint: str) -> bool:
        expected = self.trusted_adapters.get(adapter_id)
        if not expected or not fingerprint:
            return False
        return hmac.compare_digest(str(expected), str(fingerprint))

    def trust_adapter(self, adapter_id: str, fingerprint: str) -> None:
        self.trusted_adapters[adapter_id] = str(fingerprint)

    def untrust_adapter(self, adapter_id: str) -> None:
        self.trusted_adapters.pop(adapter_id, None)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "AppConfig":
        known = {k: v for k, v in raw.items() if k in cls.__dataclass_fields__}
        cfg = cls(**known)
        if not isinstance(cfg.adapter_saves, dict):
            cfg.adapter_saves = {}
        if not isinstance(cfg.trusted_adapters, dict):
            cfg.trusted_adapters = {}
        else:
            cfg.trusted_adapters = {str(k): str(v) for k, v in cfg.trusted_adapters.items() if k and v}
        if cfg.openmw_save_path and "openmw" not in cfg.adapter_saves:
            cfg.adapter_saves["openmw"] = cfg.openmw_save_path
        if not cfg.openmw_data_dir:
            cfg.openmw_data_dir = _detect_default_morrowind_data_dir()
        cfg.time_limit_seconds = max(5, min(600, int(cfg.time_limit_seconds)))
        cfg.password_window_seconds = max(5, min(120, int(cfg.password_window_seconds)))
        cfg.window_width = max(640, min(3840, int(cfg.window_width)))
        cfg.window_height = max(480, min(2160, int(cfg.window_height)))
        cfg.fullscreen = bool(cfg.fullscreen)
        cfg.paranoid_mode = bool(cfg.paranoid_mode)
        cfg.strict_sudo_mode = bool(cfg.strict_sudo_mode)
        return cfg


def ensure_dirs(
    config_dir: Path = CONFIG_DIR,
    data_dir: Path = DATA_DIR,
    state_dir: Path = STATE_DIR,
) -> None:
    for d in (config_dir, data_dir, data_dir / "folders", state_dir):
        d.mkdir(parents=True, exist_ok=True)
        os.chmod(d, 0o700)


def _detect_default_morrowind_data_dir() -> str:
    candidates = [
        Path.home() / "Games" / "Morrowind" / "Data Files",
        Path.home() / "Games" / "Morrowind" / "Data_Files",
        Path.home() / "Games" / "Morrowind",
        Path.home() / ".local" / "share" / "Steam" / "steamapps" / "common" / "Morrowind" / "Data Files",
    ]
    for c in candidates:
        if (c / "Morrowind.esm").is_file() or (c / "morrowind.esm").is_file():
            return str(c)
    return str(candidates[0])


def load_config(path: Path = CONFIG_PATH) -> AppConfig:
    if not path.is_file():
        return AppConfig(openmw_data_dir=_detect_default_morrowind_data_dir())
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            return AppConfig(openmw_data_dir=_detect_default_morrowind_data_dir())
        return AppConfig.from_dict(raw)
    except (OSError, ValueError, TypeError):
        return AppConfig(openmw_data_dir=_detect_default_morrowind_data_dir())


def save_config(cfg: AppConfig, path: Path = CONFIG_PATH) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(path.parent, 0o700)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(cfg.to_dict(), indent=2) + "\n", encoding="utf-8")
    os.chmod(tmp, 0o600)
    tmp.replace(path)


@dataclass
class AttemptState:
    consecutive_failures: int = 0
    cooldown_until: float = 0.0
    last_failure_reason: str = ""
    last_unlock_at: float = 0.0

    def remaining_cooldown(self, now: float | None = None) -> int:
        now = time.time() if now is None else now
        rem = self.cooldown_until - now
        return max(0, int(rem + 0.999)) if rem > 0 else 0


def load_state(path: Path = STATE_PATH) -> AttemptState:
    if not path.is_file():
        return AttemptState()
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        return AttemptState(
            consecutive_failures=int(raw.get("consecutive_failures", 0)),
            cooldown_until=float(raw.get("cooldown_until", 0.0)),
            last_failure_reason=str(raw.get("last_failure_reason", "")),
            last_unlock_at=float(raw.get("last_unlock_at", 0.0)),
        )
    except (OSError, ValueError, TypeError):
        return AttemptState()


def save_state(state: AttemptState, path: Path = STATE_PATH) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(path.parent, 0o700)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(asdict(state), indent=2) + "\n", encoding="utf-8")
    os.chmod(tmp, 0o600)
    tmp.replace(path)


def record_failure(reason: str, path: Path = STATE_PATH, now: float | None = None) -> AttemptState:
    now = time.time() if now is None else now
    state = load_state(path)
    state.consecutive_failures += 1
    idx = min(state.consecutive_failures - 1, len(DEFAULT_COOLDOWN_SCHEDULE) - 1)
    cooldown = DEFAULT_COOLDOWN_SCHEDULE[idx]
    state.cooldown_until = now + cooldown
    state.last_failure_reason = reason
    save_state(state, path)
    return state


def record_success(path: Path = STATE_PATH, now: float | None = None) -> AttemptState:
    now = time.time() if now is None else now
    state = AttemptState(
        consecutive_failures=0,
        cooldown_until=0.0,
        last_failure_reason="",
        last_unlock_at=now,
    )
    save_state(state, path)
    return state
