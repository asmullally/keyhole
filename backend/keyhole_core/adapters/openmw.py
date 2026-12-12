"""Real OpenMW (Morrowind) adapter with RAM tmpfs ephemeral save snapshots & Lua mod."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

from ..config import AppConfig, runtime_dir
from .base import AdapterInfo, GameAdapter, RunningGameSession

OPENMW_EVENT_PREFIX = "KEYHOLE_EVENT "
OPENMW_MOD_DIR = Path(__file__).resolve().parents[2] / "openmw_mod"
OPENMW_WINDOW_CLASS = "openmw"


def find_morrowind_data_dir(configured: str) -> Path | None:
    candidates = [
        Path(configured).expanduser() if configured else None,
        Path.home() / "Games" / "Morrowind" / "Data Files",
        Path.home() / "Games" / "Morrowind" / "Data_Files",
        Path.home() / "Games" / "Morrowind",
        Path.home() / ".local" / "share" / "Steam" / "steamapps" / "common" / "Morrowind" / "Data Files",
    ]
    for c in candidates:
        if c is None or not c.is_dir():
            continue
        if (c / "Morrowind.esm").is_file() or (c / "morrowind.esm").is_file():
            return c
    return None


def find_openmw_saves(data_dir: Path | None = None) -> list[dict[str, str]]:
    found: list[tuple[int, float, dict[str, str]]] = []
    saves_root = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share")) / "openmw" / "saves"
    if saves_root.is_dir():
        for save_file in saves_root.rglob("*.omwsave"):
            try:
                mtime = save_file.stat().st_mtime
            except OSError:
                mtime = 0.0
            char_name = save_file.parent.name
            found.append(
                (
                    0,
                    -mtime,
                    {
                        "name": f"{char_name} / {save_file.stem}",
                        "path": str(save_file),
                    },
                )
            )

    if data_dir is not None and shutil.which("openmw-essimporter"):
        ess_dir = data_dir.parent / "Saves"
        if ess_dir.is_dir():
            for ess_file in ess_dir.glob("*.ess"):
                try:
                    mtime = ess_file.stat().st_mtime
                except OSError:
                    mtime = 0.0
                found.append(
                    (
                        1,
                        -mtime,
                        {
                            "name": f"[Steam ESS] {ess_file.stem}",
                            "path": str(ess_file),
                        },
                    )
                )

    found.sort(key=lambda item: (item[0], item[1], item[2]["name"].lower()))
    return [entry for _prio, _mtime, entry in found]


def parse_openmw_log_line(line: str) -> dict | None:
    idx = line.find(OPENMW_EVENT_PREFIX)
    if idx == -1:
        return None
    raw_json = line[idx + len(OPENMW_EVENT_PREFIX) :].strip()
    try:
        obj = json.loads(raw_json)
        return obj if isinstance(obj, dict) else None
    except ValueError:
        return None


def _cfg_path(p: Path) -> str:
    s = str(p)
    escaped = s.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"' if (" " in s or '"' in s) else s


def build_ephemeral_openmw_env(
    *,
    data_dir: Path,
    save_path: Path | None,
    mod_dir: Path,
    fullscreen: bool,
    width: int,
    height: int,
    user_config_dir: Path | None = None,
    tmp_parent: Path | None = None,
) -> tuple[Path, Path | None, Path]:
    """Create a user-private RAM tmpfs overlay dir with openmw.cfg, settings.cfg, and a save copy."""
    parent = tmp_parent or runtime_dir()
    parent.mkdir(parents=True, exist_ok=True)
    temp_root = Path(tempfile.mkdtemp(prefix="openmw-", dir=str(parent)))
    os.chmod(temp_root, 0o700)
    cfg_dir = temp_root / "config"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    data_local = temp_root / "data_local"
    data_local.mkdir(parents=True, exist_ok=True)

    user_cfg_dir = user_config_dir or (
        Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config")) / "openmw"
    )

    existing_cfg = user_cfg_dir / "openmw.cfg"
    cfg_lines: list[str] = []
    if not existing_cfg.is_file():
        cfg_lines.append("fallback-archive=Morrowind.bsa")
        if (data_dir / "Tribunal.bsa").is_file():
            cfg_lines.append("fallback-archive=Tribunal.bsa")
        if (data_dir / "Bloodmoon.bsa").is_file():
            cfg_lines.append("fallback-archive=Bloodmoon.bsa")
        cfg_lines.append(f"data={_cfg_path(data_dir)}")
        esm_name = "Morrowind.esm" if (data_dir / "Morrowind.esm").is_file() else "morrowind.esm"
        cfg_lines.append(f"content={esm_name}")
        if (data_dir / "Tribunal.esm").is_file():
            cfg_lines.append("content=Tribunal.esm")
        if (data_dir / "Bloodmoon.esm").is_file():
            cfg_lines.append("content=Bloodmoon.esm")
    else:
        existing_text = existing_cfg.read_text(encoding="utf-8", errors="ignore")
        if str(data_dir) not in existing_text:
            cfg_lines.append(f"data={_cfg_path(data_dir)}")

    cfg_lines.append(f"data={_cfg_path(mod_dir)}")
    cfg_lines.append(f"data-local={_cfg_path(data_local)}")
    cfg_lines.append("content=keyhole.omwscripts")

    (cfg_dir / "openmw.cfg").write_text("\n".join(cfg_lines) + "\n", encoding="utf-8")

    # OpenMW loads ~/.config/openmw/settings.cfg first; write only our [Video] overlay.
    video_override = (
        "[Video]\n"
        f"window mode = {0 if fullscreen else 2}\n"
        f"resolution x = {width}\n"
        f"resolution y = {height}\n"
        "window border = true\n"
    )
    (cfg_dir / "settings.cfg").write_text(video_override, encoding="utf-8")

    ephemeral_save: Path | None = None
    if save_path is not None and save_path.is_file():
        saves_dir = temp_root / "saves"
        saves_dir.mkdir(parents=True, exist_ok=True)
        if save_path.suffix.lower() == ".ess":
            importer = shutil.which("openmw-essimporter")
            if importer:
                converted = saves_dir / f"{save_path.stem}.omwsave"
                res = subprocess.run(
                    [importer, str(save_path), str(converted)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                if res.returncode == 0 and converted.is_file():
                    ephemeral_save = converted
        else:
            ephemeral_save = saves_dir / save_path.name
            shutil.copy2(save_path, ephemeral_save)

    return temp_root, ephemeral_save, cfg_dir


class OpenMWAdapter(GameAdapter):
    adapter_id = "openmw"
    display_name = "Morrowind (OpenMW)"
    description = "Elder Scrolls III: Morrowind via OpenMW with Lua semantic milestone detection"
    requires_save = True
    window_class = OPENMW_WINDOW_CLASS

    def probe(self, cfg: AppConfig) -> AdapterInfo:
        binary = shutil.which(cfg.openmw_binary)
        data_dir = find_morrowind_data_dir(cfg.openmw_data_dir)
        saves = find_openmw_saves(data_dir)

        if not binary:
            reason = f"OpenMW binary '{cfg.openmw_binary}' not found (install with: omarchy pkg add openmw)"
            available = False
        elif data_dir is None:
            reason = f"Morrowind.esm not found (checked {cfg.openmw_data_dir})"
            available = False
        elif not OPENMW_MOD_DIR.is_dir():
            reason = f"OpenMW Lua watcher mod missing at {OPENMW_MOD_DIR}"
            available = False
        else:
            available = True
            reason = f"Ready ({data_dir})"

        return AdapterInfo(
            id=self.adapter_id,
            name=self.display_name,
            description=self.description,
            available=available,
            reason=reason,
            requires_save=True,
            window_class=self.window_class,
            detected_saves=saves,
        )

    def launch(self, cfg: AppConfig, *, mode: str) -> RunningGameSession:
        binary = shutil.which(cfg.openmw_binary)
        if not binary:
            raise FileNotFoundError(f"OpenMW binary '{cfg.openmw_binary}' is not installed")
        data_dir = find_morrowind_data_dir(cfg.openmw_data_dir)
        if data_dir is None:
            raise FileNotFoundError(f"Morrowind.esm not found in {cfg.openmw_data_dir}")

        raw_save = cfg.get_save_path("openmw")
        save_path = Path(raw_save).expanduser() if raw_save else None
        if save_path is not None and not save_path.is_file():
            save_path = None

        temp_root, ephemeral_save, cfg_dir = build_ephemeral_openmw_env(
            data_dir=data_dir,
            save_path=save_path,
            mod_dir=OPENMW_MOD_DIR,
            fullscreen=cfg.fullscreen,
            width=cfg.window_width,
            height=cfg.window_height,
        )

        cmd = [
            binary,
            f"--config={cfg_dir}",
            "--skip-menu",
        ]
        if ephemeral_save is not None:
            cmd.append(f"--load-savegame={ephemeral_save}")

        env = os.environ.copy()
        env["KEYHOLE_MODE"] = mode
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,
            text=True,
            bufsize=1,
            env=env,
        )
        return RunningGameSession(
            process=proc,
            cleanup_dir=temp_root,
            extra_log_path=cfg_dir / "openmw.log",
        )
