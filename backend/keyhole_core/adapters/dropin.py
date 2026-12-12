"""Drop-in external game engine adapters discovered from ~/.config/keyhole/adapters/.

Security model:
- Discovered drop-in adapters are treated as untrusted executable extensions by default.
- Neither `probe_cmd` nor `launch_cmd` is EVER executed until the user explicitly trusts
  the adapter (`keyhole trust-adapter <id>` or via the Keyhole popup confirmation dialog).
- Trust is pinned to a deterministic SHA-256 fingerprint over the ENTIRE adapter directory
  (manifest, executables, interpreter-loaded scripts, imported sibling modules, and assets).
  Symlinks inside the adapter directory, path traversal (`..`), and unpinnable external
  script/executable paths outside the adapter directory are rejected so every executed
  adapter file is covered by the approved fingerprint.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
from pathlib import Path
from typing import Any

from ..config import CONFIG_DIR, AppConfig
from .base import AdapterInfo, GameAdapter, RunningGameSession

USER_ADAPTERS_DIR = CONFIG_DIR / "adapters"
_ADAPTER_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,47}$")
_RUNTIME_PLACEHOLDERS = frozenset(
    {"{mode}", "{save_path}", "{width}", "{height}", "{fullscreen}", "{adapter_dir}"}
)


_SYSTEM_BIN_DIRS = (
    Path("/usr/bin"),
    Path("/bin"),
    Path("/usr/sbin"),
    Path("/sbin"),
    Path("/usr/local/bin"),
)


def _is_system_binary(path: Path) -> bool:
    """Return True if path resolves to a non-writable system executable binary."""
    try:
        resolved = path.resolve(strict=True)
        st = os.stat(resolved)
    except OSError:
        return False
    if not stat.S_ISREG(st.st_mode):
        return False
    if (st.st_mode & 0o022) != 0 or not (st.st_mode & 0o111):
        return False
    in_system_dir = any(d in resolved.parents for d in _SYSTEM_BIN_DIRS)
    if not in_system_dir:
        return False
    if st.st_uid == 0:
        return True
    # In rootless user namespaces, host root-owned /usr/bin files map to overflowuid (65534).
    return os.getuid() != 0 and st.st_uid != os.getuid() and not os.access(resolved, os.W_OK)


def _is_within_dir(candidate: Path, root: Path) -> bool:
    return candidate == root or root in candidate.parents


def _validate_arg_token(token: str, adapter_root: Path) -> None:
    """Reject path traversal or unpinnable external filesystem paths in command arguments."""
    if "\x00" in token:
        raise ValueError("NUL byte in command argument is not allowed")
    if token in _RUNTIME_PLACEHOLDERS:
        return

    # Check both the full token and the value after '=' (catches --script=/tmp/x.py,
    # PYTHONPATH=/tmp, LD_PRELOAD=/tmp/a.so, BASH_ENV=/tmp/x.sh, etc.).
    candidates = [token]
    if "=" in token:
        candidates.append(token.split("=", 1)[1])

    for raw_part in candidates:
        part = raw_part.replace("{adapter_dir}", str(adapter_root))
        for ph in _RUNTIME_PLACEHOLDERS:
            if ph != "{adapter_dir}":
                part = part.replace(ph, "")
        if not part:
            continue
        if part.startswith("~"):
            raise ValueError(f"Unpinnable external home path in command arguments: {token}")
        if ".." in Path(part).parts:
            raise ValueError(f"Path traversal in command arguments is not allowed: {token}")
        if os.path.isabs(part):
            resolved = Path(part).resolve()
            if not _is_within_dir(resolved, adapter_root):
                raise ValueError(f"Unpinnable external path outside adapter directory: {token}")


def _resolve_cmd_argv(raw_argv: list[Any], adapter_dir: Path) -> list[str]:
    if not isinstance(raw_argv, list) or not raw_argv:
        raise ValueError("Command must be a non-empty list of strings")
    resolved: list[str] = []
    adapter_root = adapter_dir.resolve()
    for i, token in enumerate(raw_argv):
        s = str(token)
        if "\x00" in s:
            raise ValueError("NUL byte in command is not allowed")
        if i == 0:
            if not s:
                raise ValueError("Executable name cannot be empty")
            expanded = s.replace("{adapter_dir}", str(adapter_root))
            if expanded.startswith("~"):
                raise ValueError(f"Unpinnable home-relative executable: {s}")
            if ".." in Path(expanded).parts:
                raise ValueError(f"Executable escapes adapter directory: {s}")
            if "/" in expanded:
                candidate = (
                    (adapter_root / expanded).resolve()
                    if not os.path.isabs(expanded)
                    else Path(expanded).resolve()
                )
                if not os.path.isabs(expanded):
                    if not _is_within_dir(candidate, adapter_root):
                        raise ValueError(f"Relative executable escapes adapter directory: {s}")
                elif not _is_within_dir(candidate, adapter_root):
                    if not _is_system_binary(candidate):
                        raise ValueError(
                            f"External executable outside adapter directory cannot be pinned: {s}"
                        )
                resolved.append(str(candidate))
            else:
                resolved.append(s)
        else:
            _validate_arg_token(s, adapter_root)
            resolved.append(s)
    return resolved


def compute_adapter_fingerprint(manifest_path: Path, manifest: dict[str, Any] | None = None) -> str:
    """Compute a deterministic SHA-256 fingerprint over the entire adapter directory tree.

    Covers adapter.json plus every regular file under the adapter directory (direct
    executables, interpreter-loaded scripts, imported modules, and assets) so modifying,
    adding, deleting, or changing execute permissions on any adapter file revokes trust.
    Rejects symlinks or special files anywhere inside the adapter directory.
    """
    if manifest_path.parent.is_symlink() or manifest_path.is_symlink():
        raise ValueError("Adapter directory or manifest cannot be a symlink")
    adapter_root = manifest_path.parent.resolve()
    if not adapter_root.is_dir():
        raise ValueError(f"Adapter directory does not exist: {adapter_root}")

    files: list[tuple[str, Path, bool]] = []
    for dirpath, dirnames, filenames in os.walk(str(adapter_root), topdown=True, followlinks=False):
        dirnames.sort()
        filenames.sort()
        cur = Path(dirpath)
        for dname in dirnames:
            dpath = cur / dname
            st = os.lstat(dpath)
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
                raise ValueError(
                    f"Symlink or invalid directory inside adapter directory: {dpath.relative_to(adapter_root)}"
                )
        for fname in filenames:
            fpath = cur / fname
            st = os.lstat(fpath)
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                raise ValueError(
                    f"Symlink or non-regular file inside adapter directory: {fpath.relative_to(adapter_root)}"
                )
            rel_posix = fpath.relative_to(adapter_root).as_posix()
            files.append((rel_posix, fpath, bool(st.st_mode & 0o111)))

    files.sort(key=lambda item: item[0])
    h = hashlib.sha256()
    h.update(b"keyhole-dropin-v2\x00")
    for rel_posix, fpath, is_exec in files:
        raw = fpath.read_bytes()
        h.update(b"file\x00")
        h.update(rel_posix.encode("utf-8"))
        h.update(b"\x00")
        h.update(b"x" if is_exec else b"-")
        h.update(b"\x00")
        h.update(str(len(raw)).encode("ascii"))
        h.update(b"\x00")
        h.update(raw)
        h.update(b"\x00")
    return h.hexdigest()


def _summarize_commands(manifest: dict[str, Any]) -> str:
    parts: list[str] = []
    if isinstance(manifest.get("probe_cmd"), list) and manifest["probe_cmd"]:
        parts.append("probe: " + " ".join(str(x) for x in manifest["probe_cmd"]))
    if isinstance(manifest.get("launch_cmd"), list) and manifest["launch_cmd"]:
        parts.append("launch: " + " ".join(str(x) for x in manifest["launch_cmd"]))
    return " | ".join(parts)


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
    """Generic GameAdapter driven by an external adapter.json manifest with explicit trust gating."""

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
        self.fingerprint = compute_adapter_fingerprint(manifest_path, manifest)
        self.commands_summary = _summarize_commands(manifest)

    def is_trusted(self, cfg: AppConfig) -> bool:
        try:
            fp = compute_adapter_fingerprint(self.manifest_path, self.manifest)
        except (OSError, ValueError):
            return False
        self.fingerprint = fp
        return cfg.is_adapter_trusted(self.adapter_id, fp)

    def probe(self, cfg: AppConfig) -> AdapterInfo:
        # Never execute untrusted drop-in adapter code or probe commands during status discovery.
        if not self.is_trusted(cfg):
            return AdapterInfo(
                id=self.adapter_id,
                name=self.display_name,
                description=self.description,
                available=False,
                reason=f"Untrusted drop-in adapter — enable explicitly via 'keyhole trust-adapter {self.adapter_id}' or the Keyhole popup",
                requires_save=self.requires_save,
                window_class=self.window_class,
                is_dropin=True,
                trusted=False,
                fingerprint=self.fingerprint,
                source_dir=str(self.adapter_dir),
                commands_summary=self.commands_summary,
                detected_saves=[],
            )

        if isinstance(self.probe_cmd, list) and self.probe_cmd:
            try:
                argv = _resolve_cmd_argv(self.probe_cmd, self.adapter_dir)
                env = os.environ.copy()
                env["PYTHONDONTWRITEBYTECODE"] = "1"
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
                        is_dropin=True,
                        trusted=True,
                        fingerprint=self.fingerprint,
                        source_dir=str(self.adapter_dir),
                        commands_summary=self.commands_summary,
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
                    is_dropin=True,
                    trusted=True,
                    fingerprint=self.fingerprint,
                    source_dir=str(self.adapter_dir),
                    commands_summary=self.commands_summary,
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
                    is_dropin=True,
                    trusted=True,
                    fingerprint=self.fingerprint,
                    source_dir=str(self.adapter_dir),
                    commands_summary=self.commands_summary,
                )

        available = True
        reason = "Ready (trusted drop-in adapter)"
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
            is_dropin=True,
            trusted=True,
            fingerprint=self.fingerprint,
            source_dir=str(self.adapter_dir),
            commands_summary=self.commands_summary,
            detected_saves=saves,
        )

    def launch(self, cfg: AppConfig, *, mode: str) -> RunningGameSession:
        if not self.is_trusted(cfg):
            raise PermissionError(
                f"Drop-in adapter '{self.adapter_id}' is not trusted (or changed on disk). "
                f"Review its files and run 'keyhole trust-adapter {self.adapter_id}' or trust it in the Keyhole popup."
            )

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
        env["PYTHONDONTWRITEBYTECODE"] = "1"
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
        if isinstance(raw.get("probe_cmd"), list) and raw["probe_cmd"]:
            _resolve_cmd_argv(raw["probe_cmd"], manifest_path.parent)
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
