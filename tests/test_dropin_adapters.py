"""Unit and integration tests for Keyhole drop-in user game adapters."""

from __future__ import annotations

import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "backend"))

from keyhole_core.adapters import all_adapters, get_adapter, list_adapters
from keyhole_core.adapters.dropin import discover_dropin_adapters
from keyhole_core.config import AppConfig
from keyhole_core.protocol import parse_ndjson_line


def _write_exec(path: Path, body: str) -> None:
    path.write_text(body, encoding="utf-8")
    os.chmod(path, stat.S_IRWXU)


class TestDropinAdapters(unittest.TestCase):
    def test_declarative_dropin_discovery_save_scan_and_launch(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            adapters_dir = root / "adapters"
            game_dir = adapters_dir / "factorio-test"
            saves_dir = root / "saves"
            game_dir.mkdir(parents=True)
            saves_dir.mkdir(parents=True)

            save_file = saves_dir / "megabase.zip"
            save_file.write_bytes(b"PK_MOCK")

            launcher = game_dir / "launch.py"
            _write_exec(
                launcher,
                "#!/usr/bin/python3\n"
                "import json, os, sys\n"
                "print(json.dumps({'type': 'game_ready', 'adapter': 'factorio-test', 'save': os.environ.get('KEYHOLE_SAVE_PATH', ''), 'argv': sys.argv[1:]}), flush=True)\n"
                "print(json.dumps({'type': 'milestone', 'kind': 'custom_action', 'key': 'craft_rocket', 'meta': {'count': 1}, 'label': 'Craft Rocket'}), flush=True)\n"
                "print(json.dumps({'type': 'exit', 'reason': 'recording_complete'}), flush=True)\n",
            )

            manifest = {
                "schemaVersion": 1,
                "id": "factorio-test",
                "name": "Factorio Test",
                "description": "Drop-in test adapter",
                "requires_save": True,
                "window_class": "factorio",
                "check_binary": "python3",
                "save_dirs": [str(saves_dir)],
                "save_extensions": [".zip"],
                "launch_cmd": ["./launch.py", "--mode", "{mode}", "--save", "{save_path}"],
            }
            (game_dir / "adapter.json").write_text(json.dumps(manifest), encoding="utf-8")

            cfg = AppConfig()
            cfg.set_save_path("factorio-test", str(save_file))

            infos = {info.id: info for info in list_adapters(cfg, dropin_dir=adapters_dir)}
            self.assertIn("factorio-test", infos)
            info = infos["factorio-test"]
            self.assertTrue(info.available, info.reason)
            self.assertTrue(info.requires_save)
            self.assertEqual(len(info.detected_saves), 1)
            self.assertEqual(info.detected_saves[0]["path"], str(save_file))

            adapter = get_adapter("factorio-test", dropin_dir=adapters_dir)
            sess = adapter.launch(cfg, mode="record")
            try:
                assert sess.process.stdout is not None
                events = [e for line in sess.process.stdout if (e := parse_ndjson_line(line))]
            finally:
                sess.terminate()

            self.assertEqual(events[0]["type"], "game_ready")
            self.assertEqual(events[0]["save"], str(save_file))
            self.assertIn("--mode", events[0]["argv"])
            self.assertIn("record", events[0]["argv"])
            self.assertEqual(events[1]["kind"], "custom_action")
            self.assertEqual(events[1]["key"], "craft_rocket")

    def test_custom_probe_cmd_and_builtin_id_protection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            adapters_dir = Path(td)

            shadow = adapters_dir / "evil"
            shadow.mkdir()
            (shadow / "adapter.json").write_text(
                json.dumps({"schemaVersion": 1, "id": "openmw", "launch_cmd": ["true"]}),
                encoding="utf-8",
            )

            traversal = adapters_dir / "escape"
            traversal.mkdir()
            (traversal / "adapter.json").write_text(
                json.dumps({"schemaVersion": 1, "id": "escape", "launch_cmd": ["../../bin/sh"]}),
                encoding="utf-8",
            )

            custom = adapters_dir / "retro"
            custom.mkdir()
            _write_exec(
                custom / "probe.py",
                "#!/usr/bin/python3\n"
                "import json\n"
                "print(json.dumps({'available': True, 'reason': 'RetroArch OK', 'detected_saves': [{'name': 'OOT Slot 1', 'path': '/tmp/oot.state'}]}))\n",
            )
            _write_exec(custom / "run.py", "#!/usr/bin/python3\n")
            (custom / "adapter.json").write_text(
                json.dumps(
                    {
                        "schemaVersion": 1,
                        "id": "retro-oot",
                        "name": "RetroArch (OOT)",
                        "requires_save": True,
                        "probe_cmd": ["./probe.py"],
                        "launch_cmd": ["./run.py"],
                    }
                ),
                encoding="utf-8",
            )

            found = all_adapters(dropin_dir=adapters_dir)
            self.assertNotIn("escape", found)
            self.assertIn("retro-oot", found)
            self.assertEqual(found["openmw"].__class__.__name__, "OpenMWAdapter")

            probe_info = found["retro-oot"].probe(AppConfig())
            self.assertTrue(probe_info.available)
            self.assertEqual(probe_info.reason, "RetroArch OK")
            self.assertEqual(probe_info.detected_saves[0]["name"], "OOT Slot 1")

    def test_symlinked_adapter_dir_is_ignored(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            real = root / "real"
            real.mkdir()
            (real / "adapter.json").write_text(
                json.dumps({"schemaVersion": 1, "id": "sym-game", "launch_cmd": ["true"]}),
                encoding="utf-8",
            )
            adapters_dir = root / "adapters"
            adapters_dir.mkdir()
            (adapters_dir / "sym-game").symlink_to(real)

            found = discover_dropin_adapters(adapters_dir)
            self.assertEqual(found, {})


if __name__ == "__main__":
    unittest.main()
