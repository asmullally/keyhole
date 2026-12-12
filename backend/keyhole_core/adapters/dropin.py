"""Drop-in external game engine adapters discovered from ~/.config/keyhole/adapters/."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

from ..config import CONFIG_DIR, AppConfig
from .base import AdapterInfo, GameAdapter, RunningGameSession

USER_ADAPTERS_DIR = CONFIG_DIR / "adapters"
_ADAPTER_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,47}$")


def _resolve_cmd_argv(raw_argv: list[Any], adapter_dir: Path) -> list[str]:
    if not isinstance(raw_argv, list) or not raw_argv:
        raise ValueError("Command must be a non-empty list of strings")
    resolved: list[str] = []
    adapter_root = adapter_dir.resolve()
    for i, token in enumerate(raw_argv):
        s = str(token)
        if i == 0 and (s.startswith("./") or s.startswith("../") or "/" in s):
            candidate = (adapter_root / s).resolve() if not os.path.isabs(s) else Path(s).resolve()
            if not os.path.isabs(s) and adapter_root not in candidate.parents and candidate != adapter_root:
                raise ValueError(f"Relative executable escapes adapter directory: {s}")
            resolved.append(str(candidate))
        else:
            resolved.append(s)
    return resolved


def _scan_save_dirs(save_dirs: list[str], extensions: list[str]) -> list[dict[str, str]]:
    exts = {e.lower() if e.startswith(".") else f".{e.lower()}" for e in extensions if e}
    found: list[tuple[float, dict[str, str]]] = []
    for raw_dir in save_dirs:
        d = Path(raw_dir).expanduser()
        if not d.is_dir():
            continue
        for entry in d.rglob("*"):
            if not entry.is_file():
                continue
            if exts and entry.suffix.lower() not in exts:
                continue
            try:
                mtime = entry.stat().st_mtime
            except OSError:
                mtime = 0.0
            rel_parent = entry.parent.name if entry.parent != d else ""
            label = f"{rel_parent} / {entry.stem}" if rel_parent else entry.stem
            found.append((mtime, {"name": label, "path": str(entry)}))
    found.sort(key=lambda item: item[0], reverse=True)
    return [item[1] for item in found[:64]]


class DropinAdapter(GameAdapter):
    """Generic GameAdapter driven by an external adapter.json manifest."""

    def __init__(self, manifest_path: Path, manifest: dict[str, Any]):
        self.manifest_path = manifest_path
        self.adapter_dir = manifest_path.parent
        self.manifest = manifest

        self.adapter_id = str(manifest["id"]).strip().lower()
        self.display_name = str(manifest.get("name") or self.adapter_id)
        self.description = str(manifest.get("description") or "Drop-in user game adapter")
        self.requires_save = bool(manifest.get("requires_save", False))
        self.window_class = str(manifest.get("window_class") or "")
        self.check_binary = str(manifest.get("check_binary") or "")
        self.save_dirs = [str(p) for p in manifest.get("save_dirs", []) if p]
        self.save_extensions = [str(e) for e in manifest.get("save_extensions", []) if e]
        self.probe_cmd = manifest.get("probe_cmd")
        self.launch_cmd = manifest["launch_cmd"]

    def probe(self, cfg: AppConfig) -> AdapterInfo:
        if isinstance(self.probe_cmd, list) and self.probe_cmd:
            try:
                argv = _resolve_cmd_argv(self.probe_cmd, self.adapter_dir)
                env = os.environ.copy()
                env["KEYHOLE_ADAPTER_DIR"] = str(self.adapter_dir)
                proc = subprocess.run(
                    argv,
                    cwd=str(self.adapter_dir),
                    capture_output=True,
                    text=True,
                    timeout=3.0,
                    env=env,
                    check=False,
                )
                if proc.returncode != 0:
                    return AdapterInfo(
                        id=self.adapter_id,
                        name=self.display_name,
                        description=self.description,
                        available=False,
                        reason=proc.stderr.strip() or f"probe_cmd exited with status {proc.returncode}",
                        requires_save=self.requires_save,
                        window_class=self.window_class,
                    )
                data = json.loads(proc.stdout)
                saves = data.get("detected_saves") if isinstance(data.get("detected_saves"), list) else []
                clean_saves = [
                    {"name": str(s.get("name", "")), "path": str(s.get("path", ""))}
                    for s in saves
                    if isinstance(s, dict) and s.get("path")
                ]
                return AdapterInfo(
                    id=self.adapter_id,
                    name=self.display_name,
                    description=self.description,
                    available=bool(data.get("available", True)),
                    reason=str(data.get("reason", "")),
                    requires_save=self.requires_save,
                    window_class=self.window_class,
                    detected_saves=clean_saves,
                )
            except Exception as exc:  # noqa: BLE001
                return AdapterInfo(
                    id=self.adapter_id,
                    name=self.display_name,
                    description=self.description,
                    available=False,
                    reason=f"Probe error: {exc}",
                    requires_save=self.requires_save,
                    window_class=self.window_class,
                )

        available = True
        reason = "Ready (drop-in adapter)"
        if self.check_binary and not shutil.which(self.check_binary):
            available = False
            reason = f"Required binary '{self.check_binary}' not found on PATH"

        try:
            argv0 = _resolve_cmd_argv(self.launch_cmd, self.adapter_dir)[0]
            if os.path.isabs(argv0) and not os.access(argv0, os.X_OK):
                available = False
                reason = f"Launch executable is not executable: {argv0}"
        except Exception as exc:  # noqa: BLE001
            available = False
            reason = str(exc)

        saves = _scan_save_dirs(self.save_dirs, self.save_extensions) if self.save_dirs else []
        return AdapterInfo(
            id=self.adapter_id,
            name=self.display_name,
            description=self.description,
            available=available,
            reason=reason,
            requires_save=self.requires_save,
            window_class=self.window_class,
            detected_saves=saves,
        )

    def launch(self, cfg: AppConfig, *, mode: str) -> RunningGameSession:
        save_path = cfg.get_save_path(self.adapter_id)
        replacements = {
            "{mode}": mode,
            "{save_path}": save_path,
            "{width}": str(cfg.window_width),
            "{height}": str(cfg.window_height),
            "{fullscreen}": "true" if cfg.fullscreen else "false",
            "{adapter_dir}": str(self.adapter_dir),
        }
        base_argv = _resolve_cmd_argv(self.launch_cmd, self.adapter_dir)
        argv: list[str] = []
        for token in base_argv:
            out = token
            for k, v in replacements.items():
                out = out.replace(k, v)
            argv.append(out)

        env = os.environ.copy()
        env["PYTHONUNBUFFERED"] = "1"
        env["KEYHOLE_MODE"] = mode
        env["KEYHOLE_ADAPTER_ID"] = self.adapter_id
        env["KEYHOLE_ADAPTER_DIR"] = str(self.adapter_dir)
        env["KEYHOLE_SAVE_PATH"] = save_path
        env["KEYHOLE_WIDTH"] = str(cfg.window_width)
        env["KEYHOLE_HEIGHT"] = str(cfg.window_height)
        env["KEYHOLE_FULLSCREEN"] = "true" if cfg.fullscreen else "false"

        proc = subprocess.Popen(
            argv,
            cwd=str(self.adapter_dir),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,
            text=True,
            bufsize=1,
            env=env,
        )
        return RunningGameSession(process=proc)


def load_dropin_manifest(manifest_path: Path) -> DropinAdapter | None:
    try:
        raw = json.loads(manifest_path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            return None
        if raw.get("schemaVersion") != 1:
            return None
        aid = str(raw.get("id", "")).strip().lower()
        if not _ADAPTER_ID_RE.match(aid):
            return None
        if not isinstance(raw.get("launch_cmd"), list) or not raw["launch_cmd"]:
            return None
        _resolve_cmd_argv(raw["launch_cmd"], manifest_path.parent)
        return DropinAdapter(manifest_path, raw)
    except (OSError, ValueError, TypeError):
        return None


def discover_dropin_adapters(
    adapters_dir: Path | None = None,
    *,
    reserved_ids: set[str] | frozenset[str] = frozenset(),
) -> dict[str, DropinAdapter]:
    root = adapters_dir if adapters_dir is not None else USER_ADAPTERS_DIR
    discovered: dict[str, DropinAdapter] = {}
    if not root.is_dir():
        return discovered
    for entry in sorted(root.iterdir(), key=lambda p: p.name.lower()):
        if not entry.is_dir() or entry.is_symlink():
            continue
        manifest_path = entry / "adapter.json"
        if not manifest_path.is_file() or manifest_path.is_symlink():
            continue
        adapter = load_dropin_manifest(manifest_path)
        if adapter is None:
            continue
        if adapter.adapter_id in reserved_ids or adapter.adapter_id in discovered:
            continue
        discovered[adapter.adapter_id] = adapter
    return discovered
