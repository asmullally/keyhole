"""Drop-in external game engine adapters discovered from ~/.config/keyhole/adapters/.

Security model:
- Discovered drop-in adapters are treated as untrusted executable extensions by default.
- Neither `probe_cmd` nor `launch_cmd` is EVER executed until the user explicitly trusts
  the adapter (`keyhole trust-adapter <id>` or via the Keyhole popup confirmation dialog).
- Status discovery never walks or hashes untrusted adapter trees before approval, and
  reads `adapter.json` from a verified descriptor with strict byte bounds.
- Bare executable names are resolved against fixed trusted system directories (never the
  inherited user PATH) and verified under the same rules as explicit executable paths.
- Trust is pinned to a deterministic SHA-256 fingerprint computed by bounded streaming
  from verified file descriptors over the entire adapter directory tree plus resolved
  executable paths. Symlinks, special files, path traversal (`..`), wrapper commands,
  and unpinnable external paths outside the adapter directory are rejected.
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

# Fixed system search path for resolving bare executable names (never inherits user PATH).
_SYSTEM_BIN_DIRS = (
    Path("/usr/bin"),
    Path("/bin"),
    Path("/usr/sbin"),
    Path("/sbin"),
    Path("/usr/local/bin"),
)
_TRUSTED_SYSTEM_PATH = ":".join(str(d) for d in _SYSTEM_BIN_DIRS)

# Wrappers that execute arbitrary commands from inherited PATH or arguments cannot be pinned.
_DISALLOWED_WRAPPERS = frozenset(
    {
        "env",
        "command",
        "nohup",
        "nice",
        "ionice",
        "timeout",
        "stdbuf",
        "setsid",
        "xargs",
        "sudo",
        "pkexec",
        "doas",
    }
)

# Resource bounds for discovery and streaming fingerprint computation.
MAX_DISCOVERED_ADAPTERS = 64
MAX_DISCOVERY_ENTRIES = 128
MAX_MANIFEST_BYTES = 64 * 1024
MAX_ADAPTER_DEPTH = 8
MAX_ADAPTER_ENTRIES = 512
MAX_ADAPTER_FILES = 256
MAX_ADAPTER_FILE_BYTES = 4 * 1024 * 1024
MAX_ADAPTER_TOTAL_BYTES = 16 * 1024 * 1024
HASH_CHUNK_BYTES = 64 * 1024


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


def _resolve_executable(raw_exe: str, adapter_root: Path) -> Path:
    """Resolve and verify argv[0] under strict pinning rules (never trusts inherited PATH)."""
    if not raw_exe or "\x00" in raw_exe:
        raise ValueError("Executable name cannot be empty or contain NUL bytes")
    expanded = raw_exe.replace("{adapter_dir}", str(adapter_root))
    if expanded.startswith("~"):
        raise ValueError(f"Unpinnable home-relative executable: {raw_exe}")
    if ".." in Path(expanded).parts:
        raise ValueError(f"Executable escapes adapter directory: {raw_exe}")

    if "/" in expanded:
        candidate = (
            (adapter_root / expanded).resolve()
            if not os.path.isabs(expanded)
            else Path(expanded).resolve()
        )
        if not os.path.isabs(expanded):
            if not _is_within_dir(candidate, adapter_root):
                raise ValueError(f"Relative executable escapes adapter directory: {raw_exe}")
            return candidate
        if _is_within_dir(candidate, adapter_root):
            return candidate
        if candidate.name in _DISALLOWED_WRAPPERS:
            raise ValueError(f"Wrapper executable '{raw_exe}' cannot be pinned")
        if not _is_system_binary(candidate):
            raise ValueError(
                f"External executable outside adapter directory cannot be pinned: {raw_exe}"
            )
        return candidate

    # Bare executable name: resolve strictly against fixed trusted system directories,
    # never the inherited user PATH, and enforce identical system binary verification.
    if expanded in _DISALLOWED_WRAPPERS:
        raise ValueError(f"Wrapper executable '{raw_exe}' cannot be pinned")
    found = shutil.which(expanded, path=_TRUSTED_SYSTEM_PATH)
    if not found:
        raise ValueError(
            f"Bare executable '{raw_exe}' not found in trusted system binary directories"
        )
    candidate = Path(found).resolve(strict=True)
    if candidate.name in _DISALLOWED_WRAPPERS:
        raise ValueError(f"Wrapper executable '{raw_exe}' cannot be pinned")
    if not _is_system_binary(candidate):
        raise ValueError(f"Resolved executable '{candidate}' failed system binary verification")
    return candidate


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
            exe = _resolve_executable(s, adapter_root)
            resolved.append(str(exe))
        else:
            _validate_arg_token(s, adapter_root)
            resolved.append(s)
    return resolved


def _read_regular_file_bounded(path: Path, *, max_bytes: int) -> bytes:
    """Open a regular non-symlink file from a verified descriptor and stream up to max_bytes."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(str(path), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Expected regular file: {path}")
        if st.st_size > max_bytes:
            raise ValueError(f"File exceeds size limit ({max_bytes} bytes): {path}")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, min(HASH_CHUNK_BYTES, max_bytes - total + 1))
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"File exceeded size limit ({max_bytes} bytes) while reading: {path}")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def compute_adapter_fingerprint(
    manifest_path: Path,
    manifest: dict[str, Any] | None = None,
    *,
    max_depth: int = MAX_ADAPTER_DEPTH,
    max_entries: int = MAX_ADAPTER_ENTRIES,
    max_files: int = MAX_ADAPTER_FILES,
    max_file_bytes: int = MAX_ADAPTER_FILE_BYTES,
    max_total_bytes: int = MAX_ADAPTER_TOTAL_BYTES,
) -> str:
    """Compute a deterministic SHA-256 fingerprint over the entire adapter directory tree.

    Streams every regular file from verified O_NOFOLLOW|O_NONBLOCK file descriptors
    under strict depth, total-entry (files + directories), file-count, per-file byte,
    and total byte limits applied while enumerating (before sorting) so untrusted or
    pathological directories cannot exhaust memory or stall the helper.
    Also pins the resolved executable paths of probe_cmd and launch_cmd.
    """
    if manifest_path.parent.is_symlink() or manifest_path.is_symlink():
        raise ValueError("Adapter directory or manifest cannot be a symlink")
    adapter_root = manifest_path.parent.resolve()

    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    file_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)

    h = hashlib.sha256()
    h.update(b"keyhole-dropin-v3\x00")

    # Pin resolved executable paths (including bare names resolved from _TRUSTED_SYSTEM_PATH).
    if isinstance(manifest, dict):
        for field_name in ("probe_cmd", "launch_cmd"):
            raw_cmd = manifest.get(field_name)
            if isinstance(raw_cmd, list) and raw_cmd:
                exe = _resolve_executable(str(raw_cmd[0]), adapter_root)
                h.update(b"exe\x00")
                h.update(field_name.encode("ascii"))
                h.update(b"\x00")
                h.update(str(exe).encode("utf-8"))
                h.update(b"\x00")

    entry_count = 0
    file_count = 0
    total_bytes = 0

    def _walk_dir_fd(dir_fd: int, rel_prefix: str, depth: int) -> None:
        nonlocal entry_count, file_count, total_bytes
        if depth > max_depth:
            raise ValueError(f"Adapter directory exceeds maximum depth ({max_depth})")

        # Enforce total entry budget (files + directories + other entries) while enumerating,
        # BEFORE sorting, so massive directories cannot exhaust memory before hitting the cap.
        names: list[str] = []
        with os.scandir(dir_fd) as it:
            for dirent in it:
                entry_count += 1
                if entry_count > max_entries:
                    raise ValueError(
                        f"Adapter directory exceeds maximum entry count ({max_entries})"
                    )
                names.append(dirent.name)
        names.sort()

        for name in names:
            rel_posix = f"{rel_prefix}/{name}" if rel_prefix else name
            lst = os.lstat(name, dir_fd=dir_fd)
            if stat.S_ISLNK(lst.st_mode):
                raise ValueError(f"Symlink inside adapter directory is not allowed: {rel_posix}")

            if stat.S_ISDIR(lst.st_mode):
                child_fd = os.open(name, dir_flags, dir_fd=dir_fd)
                try:
                    cst = os.fstat(child_fd)
                    if not stat.S_ISDIR(cst.st_mode):
                        raise ValueError(f"Directory changed type while traversing: {rel_posix}")
                    h.update(b"dir\x00")
                    h.update(rel_posix.encode("utf-8"))
                    h.update(b"\x00")
                    _walk_dir_fd(child_fd, rel_posix, depth + 1)
                finally:
                    os.close(child_fd)
            elif stat.S_ISREG(lst.st_mode):
                file_count += 1
                if file_count > max_files:
                    raise ValueError(f"Adapter directory exceeds maximum file count ({max_files})")
                ffd = os.open(name, file_flags, dir_fd=dir_fd)
                try:
                    fst = os.fstat(ffd)
                    if not stat.S_ISREG(fst.st_mode):
                        raise ValueError(f"Non-regular file inside adapter directory: {rel_posix}")
                    if fst.st_size > max_file_bytes:
                        raise ValueError(
                            f"Adapter file exceeds per-file limit ({max_file_bytes} bytes): {rel_posix}"
                        )
                    if total_bytes + fst.st_size > max_total_bytes:
                        raise ValueError(
                            f"Adapter directory exceeds total size limit ({max_total_bytes} bytes)"
                        )
                    file_h = hashlib.sha256()
                    file_read = 0
                    while True:
                        chunk = os.read(ffd, HASH_CHUNK_BYTES)
                        if not chunk:
                            break
                        file_read += len(chunk)
                        total_bytes += len(chunk)
                        if file_read > max_file_bytes:
                            raise ValueError(
                                f"Adapter file exceeded per-file limit while reading: {rel_posix}"
                            )
                        if total_bytes > max_total_bytes:
                            raise ValueError(
                                f"Adapter directory exceeded total size limit ({max_total_bytes} bytes)"
                            )
                        file_h.update(chunk)
                    h.update(b"file\x00")
                    h.update(rel_posix.encode("utf-8"))
                    h.update(b"\x00")
                    h.update(b"x" if bool(fst.st_mode & 0o111) else b"-")
                    h.update(b"\x00")
                    h.update(str(file_read).encode("ascii"))
                    h.update(b"\x00")
                    h.update(file_h.digest())
                    h.update(b"\x00")
                finally:
                    os.close(ffd)
            else:
                raise ValueError(f"Unsupported non-regular file inside adapter directory: {rel_posix}")

    root_fd = os.open(str(adapter_root), dir_flags)
    try:
        rst = os.fstat(root_fd)
        if not stat.S_ISDIR(rst.st_mode):
            raise ValueError(f"Adapter path is not a directory: {adapter_root}")
        _walk_dir_fd(root_fd, "", 0)
    finally:
        os.close(root_fd)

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
        # Fingerprint is computed lazily on explicit trust or when verifying an already-trusted adapter,
        # never eagerly during status discovery of untrusted directories.
        self._fingerprint: str = ""
        self.commands_summary = _summarize_commands(manifest)

    def compute_fingerprint(self) -> str:
        fp = compute_adapter_fingerprint(self.manifest_path, self.manifest)
        self._fingerprint = fp
        return fp

    @property
    def fingerprint(self) -> str:
        if not self._fingerprint:
            return self.compute_fingerprint()
        return self._fingerprint

    def is_trusted(self, cfg: AppConfig) -> bool:
        # Never walk or hash untrusted adapter trees during discovery/status before approval.
        if self.adapter_id not in cfg.trusted_adapters:
            return False
        try:
            fp = self.compute_fingerprint()
        except (OSError, ValueError):
            self._fingerprint = ""
            return False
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
                fingerprint=self._fingerprint,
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
        raw_bytes = _read_regular_file_bounded(manifest_path, max_bytes=MAX_MANIFEST_BYTES)
        raw = json.loads(raw_bytes.decode("utf-8"))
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
    except (OSError, ValueError, TypeError, UnicodeDecodeError):
        return None


def discover_dropin_adapters(
    adapters_dir: Path | None = None,
    *,
    reserved_ids: set[str] | frozenset[str] = frozenset(),
    max_adapters: int = MAX_DISCOVERED_ADAPTERS,
    max_entries: int = MAX_DISCOVERY_ENTRIES,
) -> dict[str, DropinAdapter]:
    root = adapters_dir if adapters_dir is not None else USER_ADAPTERS_DIR
    discovered: dict[str, DropinAdapter] = {}
    if root.is_symlink() or not root.is_dir():
        return discovered

    # Bound total enumerated entries BEFORE sorting so huge directories cannot stall status.
    candidate_dirs: list[Path] = []
    seen_entries = 0
    try:
        with os.scandir(root) as it:
            for dirent in it:
                seen_entries += 1
                if seen_entries > max_entries:
                    break
                if dirent.is_symlink() or not dirent.is_dir(follow_symlinks=False):
                    continue
                candidate_dirs.append(Path(dirent.path))
                if len(candidate_dirs) >= max_adapters:
                    break
    except OSError:
        return discovered

    candidate_dirs.sort(key=lambda p: p.name.lower())
    for entry in candidate_dirs:
        manifest_path = entry / "adapter.json"
        if manifest_path.is_symlink() or not manifest_path.is_file():
            continue
        adapter = load_dropin_manifest(manifest_path)
        if adapter is None:
            continue
        if adapter.adapter_id in reserved_ids or adapter.adapter_id in discovered:
            continue
        discovered[adapter.adapter_id] = adapter
    return discovered
