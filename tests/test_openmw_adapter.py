"""Tests for OpenMW RAM ephemeral save snapshotting, config isolation, and Lua log parsing."""

from __future__ import annotations

import shutil
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "backend"))

from keyhole_core.adapters.openmw import (
    OPENMW_EVENT_PREFIX,
    OPENMW_MOD_DIR,
    build_ephemeral_openmw_env,
    parse_openmw_log_line,
)


class TestOpenMWAdapter(unittest.TestCase):
    def test_parse_openmw_log_line(self) -> None:
        self.assertIsNone(parse_openmw_log_line("[20:15:11.201 I] Loading cell Sadrith Mora"))
        line = (
            "[20:15:12.044 I] "
            + OPENMW_EVENT_PREFIX
            + '{"kind":"barter_buy","key":"p_restore_health_s","label":"Buy Restore Health (42g)","meta":{"gold":42},"type":"milestone"}'
        )
        evt = parse_openmw_log_line(line)
        self.assertIsNotNone(evt)
        assert evt is not None
        self.assertEqual(evt["type"], "milestone")
        self.assertEqual(evt["kind"], "barter_buy")
        self.assertEqual(evt["meta"]["gold"], 42)

    def test_ephemeral_env_copies_save_without_mutating_original(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            data_dir = root / "Data Files"
            data_dir.mkdir()
            (data_dir / "Morrowind.esm").write_bytes(b"TES3_MOCK")
            orig_save = root / "midgame.omwsave"
            orig_save.write_bytes(b"ORIGINAL_SAVE_BYTES")

            temp_root, eph_save, cfg_dir = build_ephemeral_openmw_env(
                data_dir=data_dir,
                save_path=orig_save,
                mod_dir=OPENMW_MOD_DIR,
                fullscreen=False,
                width=1280,
                height=800,
                user_config_dir=root / "empty_user_cfg",
                tmp_parent=root,
            )
            try:
                self.assertIsNotNone(eph_save)
                assert eph_save is not None
                self.assertNotEqual(eph_save.resolve(), orig_save.resolve())
                self.assertEqual(eph_save.read_bytes(), b"ORIGINAL_SAVE_BYTES")

                eph_save.write_bytes(b"MUTATED")
                self.assertEqual(orig_save.read_bytes(), b"ORIGINAL_SAVE_BYTES")

                cfg_text = (cfg_dir / "openmw.cfg").read_text(encoding="utf-8")
                self.assertIn(f'data="{data_dir}"', cfg_text)
                self.assertIn(f'data="{OPENMW_MOD_DIR}"', cfg_text)
                self.assertIn("content=keyhole.omwscripts", cfg_text)

                settings_text = (cfg_dir / "settings.cfg").read_text(encoding="utf-8")
                self.assertIn("window mode = 2", settings_text)
                self.assertIn("resolution x = 1280", settings_text)
                self.assertIn("resolution y = 800", settings_text)
            finally:
                shutil.rmtree(temp_root, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
