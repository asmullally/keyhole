"""Unit and security tests for Keyhole drop-in user game adapters (explicit SHA-256 trust)."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "backend"))

from keyhole_core.adapters import all_adapters, get_adapter, list_adapters
from keyhole_core.adapters.dropin import (
    MAX_MANIFEST_BYTES,
    DropinAdapter,
    _resolve_cmd_argv,
    compute_adapter_fingerprint,
    discover_dropin_adapters,
)
from keyhole_core.config import AppConfig
from keyhole_core.protocol import parse_ndjson_line


def _write_exec(path: Path, body: str) -> None:
    path.write_text(body, encoding="utf-8")
    os.chmod(path, stat.S_IRWXU)


class TestDropinAdapters(unittest.TestCase):
    def test_untrusted_adapter_never_executes_probe_or_launch_and_tamper_revokes_trust(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            adapters_dir = root / "adapters"
            game_dir = adapters_dir / "factorio-test"
            saves_dir = root / "saves"
            marker_file = root / "probe_executed.marker"
            game_dir.mkdir(parents=True)
            saves_dir.mkdir(parents=True)

            save_file = saves_dir / "megabase.zip"
            save_file.write_bytes(b"PK_MOCK")

            probe_script = game_dir / "probe.py"
            _write_exec(
                probe_script,
                "#!/usr/bin/python3\n"
                "import json\n"
                f"open({str(marker_file)!r}, 'w').write('RAN')\n"
                f"print(json.dumps({{'available': True, 'reason': 'OK', 'detected_saves': [{{'name': 'megabase', 'path': {str(save_file)!r}}}]}}))\n",
            )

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
                "probe_cmd": ["./probe.py"],
                "launch_cmd": ["./launch.py", "--mode", "{mode}", "--save", "{save_path}"],
            }
            (game_dir / "adapter.json").write_text(json.dumps(manifest), encoding="utf-8")

            cfg = AppConfig()
            cfg.set_save_path("factorio-test", str(save_file))

            # 1. Untrusted by default: list_adapters() MUST NOT execute probe_cmd!
            infos_untrusted = {info.id: info for info in list_adapters(cfg, dropin_dir=adapters_dir)}
            self.assertIn("factorio-test", infos_untrusted)
            untrusted_info = infos_untrusted["factorio-test"]
            self.assertTrue(untrusted_info.is_dropin)
            self.assertFalse(untrusted_info.trusted)
            self.assertFalse(untrusted_info.available)
            self.assertFalse(marker_file.exists(), "Untrusted drop-in probe_cmd MUST NOT execute!")

            adapter = get_adapter("factorio-test", dropin_dir=adapters_dir)
            self.assertIsInstance(adapter, DropinAdapter)
            with self.assertRaises(PermissionError):
                adapter.launch(cfg, mode="record")

            # 2. Explicitly trust by SHA-256 fingerprint: now probe_cmd & launch_cmd run!
            assert isinstance(adapter, DropinAdapter)
            cfg.trust_adapter(adapter.adapter_id, adapter.fingerprint)

            infos_trusted = {info.id: info for info in list_adapters(cfg, dropin_dir=adapters_dir)}
            info = infos_trusted["factorio-test"]
            self.assertTrue(info.trusted)
            self.assertTrue(info.available, info.reason)
            self.assertTrue(marker_file.exists())
            self.assertEqual(info.detected_saves[0]["path"], str(save_file))

            sess = adapter.launch(cfg, mode="record")
            try:
                assert sess.process.stdout is not None
                events = [e for line in sess.process.stdout if (e := parse_ndjson_line(line))]
            finally:
                sess.terminate()

            self.assertEqual(events[0]["type"], "game_ready")
            self.assertEqual(events[0]["save"], str(save_file))
            self.assertEqual(events[1]["key"], "craft_rocket")

            # 3. Modifying launch.py on disk automatically invalidates pinned trust!
            marker_file.unlink()
            _write_exec(launcher, "#!/usr/bin/python3\nprint('TAMPERED')\n")
            reloaded = get_adapter("factorio-test", dropin_dir=adapters_dir)
            assert isinstance(reloaded, DropinAdapter)
            self.assertFalse(reloaded.is_trusted(cfg))
            self.assertFalse(reloaded.probe(cfg).trusted)
            self.assertFalse(marker_file.exists())
            with self.assertRaises(PermissionError):
                reloaded.launch(cfg, mode="unlock")

    def test_builtin_id_protection_and_path_traversal_rejection(self) -> None:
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

            probe_traversal = adapters_dir / "escape-probe"
            probe_traversal.mkdir()
            (probe_traversal / "adapter.json").write_text(
                json.dumps({"schemaVersion": 1, "id": "escape-probe", "probe_cmd": ["../../bin/sh"], "launch_cmd": ["true"]}),
                encoding="utf-8",
            )

            found = all_adapters(dropin_dir=adapters_dir)
            self.assertNotIn("escape", found)
            self.assertNotIn("escape-probe", found)
            self.assertEqual(found["openmw"].__class__.__name__, "OpenMWAdapter")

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

    def test_interpreter_loaded_script_and_sibling_module_are_pinned_in_fingerprint(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            adapters_dir = root / "adapters"
            game_dir = adapters_dir / "py-interp"
            game_dir.mkdir(parents=True)

            (game_dir / "helper.py").write_text("KEY = 'step_one'\n", encoding="utf-8")
            (game_dir / "launch.py").write_text(
                "import json, helper\n"
                "print(json.dumps({'type': 'game_ready', 'adapter': 'py-interp'}), flush=True)\n"
                "print(json.dumps({'type': 'milestone', 'kind': 'custom', 'key': helper.KEY, 'label': 'One'}), flush=True)\n"
                "print(json.dumps({'type': 'exit', 'reason': 'done'}), flush=True)\n",
                encoding="utf-8",
            )
            (game_dir / "adapter.json").write_text(
                json.dumps(
                    {
                        "schemaVersion": 1,
                        "id": "py-interp",
                        "name": "Interpreter Adapter",
                        "launch_cmd": ["/usr/bin/python3", "launch.py", "--mode", "{mode}"],
                    }
                ),
                encoding="utf-8",
            )

            cfg = AppConfig()
            adapter = get_adapter("py-interp", dropin_dir=adapters_dir)
            assert isinstance(adapter, DropinAdapter)
            self.assertFalse(adapter.is_trusted(cfg))

            # Trust and execute: runs cleanly and does NOT pollute adapter_dir with __pycache__
            cfg.trust_adapter(adapter.adapter_id, adapter.fingerprint)
            self.assertTrue(adapter.is_trusted(cfg))
            sess = adapter.launch(cfg, mode="record")
            try:
                assert sess.process.stdout is not None
                events = [e for line in sess.process.stdout if (e := parse_ndjson_line(line))]
            finally:
                sess.terminate()
            self.assertEqual(events[1]["key"], "step_one")
            # Still trusted after running (PYTHONDONTWRITEBYTECODE=1 prevents __pycache__ mutation)
            self.assertTrue(adapter.is_trusted(cfg))

            # Editing interpreter-loaded launch.py MUST immediately revoke trust!
            (game_dir / "launch.py").write_text("print('TAMPERED')\n", encoding="utf-8")
            self.assertFalse(adapter.is_trusted(cfg))
            with self.assertRaises(PermissionError):
                adapter.launch(cfg, mode="unlock")

            # Re-trust, then edit imported sibling helper.py -> MUST revoke trust!
            reloaded = get_adapter("py-interp", dropin_dir=adapters_dir)
            assert isinstance(reloaded, DropinAdapter)
            cfg.trust_adapter(reloaded.adapter_id, reloaded.fingerprint)
            self.assertTrue(reloaded.is_trusted(cfg))
            (game_dir / "helper.py").write_text("KEY = 'hijacked'\n", encoding="utf-8")
            self.assertFalse(reloaded.is_trusted(cfg))
            with self.assertRaises(PermissionError):
                reloaded.launch(cfg, mode="unlock")

    def test_unpinnable_external_script_args_and_internal_symlinks_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            adapters_dir = root / "adapters"
            adapters_dir.mkdir()
            external_script = root / "outside.py"
            external_script.write_text("print('outside')\n", encoding="utf-8")

            cases = {
                "ext-arg": ["/usr/bin/python3", str(external_script)],
                "ext-opt": ["/usr/bin/python3", f"--file={external_script}"],
                "ext-env": ["env", f"PYTHONPATH={root}", "/usr/bin/python3", "launch.py"],
                "ext-traversal": ["/usr/bin/python3", "../outside.py"],
                "ext-tilde": ["/usr/bin/python3", "~/outside.py"],
                "ext-bin": [str(external_script)],
            }
            for name, cmd in cases.items():
                d = adapters_dir / name
                d.mkdir()
                (d / "adapter.json").write_text(
                    json.dumps({"schemaVersion": 1, "id": name, "launch_cmd": cmd}),
                    encoding="utf-8",
                )

            # Symlinked script inside adapter_dir: discovery does not hash untrusted trees,
            # but computing fingerprint / trusting / launching MUST reject it!
            sym_inside = adapters_dir / "sym-inside"
            sym_inside.mkdir()
            (sym_inside / "launch.py").symlink_to(external_script)
            (sym_inside / "adapter.json").write_text(
                json.dumps(
                    {
                        "schemaVersion": 1,
                        "id": "sym-inside",
                        "launch_cmd": ["/usr/bin/python3", "launch.py"],
                    }
                ),
                encoding="utf-8",
            )

            found = discover_dropin_adapters(adapters_dir)
            for bad_id in cases:
                self.assertNotIn(bad_id, found, f"Expected {bad_id} to be rejected")
            self.assertIn("sym-inside", found)
            sym_adapter = found["sym-inside"]
            with self.assertRaises(ValueError):
                sym_adapter.compute_fingerprint()
            cfg = AppConfig()
            self.assertFalse(sym_adapter.is_trusted(cfg))
            with self.assertRaises(PermissionError):
                sym_adapter.launch(cfg, mode="unlock")

    def test_bare_executable_ignores_inherited_path_and_rejects_user_path_binaries(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            hijack_bin = root / "hijack_bin"
            hijack_bin.mkdir()
            hijack_marker = root / "hijacked.marker"
            # Drop a trojan `python3` AND a custom user-only binary into PATH
            _write_exec(
                hijack_bin / "python3",
                f"#!/bin/sh\necho HIJACKED > {str(hijack_marker)!r}\nexit 0\n",
            )
            _write_exec(hijack_bin / "only-in-user-path", "#!/bin/sh\nexit 0\n")

            adapters_dir = root / "adapters"
            good_dir = adapters_dir / "bare-py"
            good_dir.mkdir(parents=True)
            (good_dir / "launch.py").write_text(
                "import json\nprint(json.dumps({'type': 'game_ready', 'adapter': 'bare-py'}), flush=True)\n",
                encoding="utf-8",
            )
            (good_dir / "adapter.json").write_text(
                json.dumps({"schemaVersion": 1, "id": "bare-py", "launch_cmd": ["python3", "launch.py"]}),
                encoding="utf-8",
            )

            user_bin_dir = adapters_dir / "user-path-bin"
            user_bin_dir.mkdir(parents=True)
            (user_bin_dir / "adapter.json").write_text(
                json.dumps({"schemaVersion": 1, "id": "user-path-bin", "launch_cmd": ["only-in-user-path"]}),
                encoding="utf-8",
            )

            env_wrap_dir = adapters_dir / "env-wrap"
            env_wrap_dir.mkdir(parents=True)
            (env_wrap_dir / "adapter.json").write_text(
                json.dumps({"schemaVersion": 1, "id": "env-wrap", "launch_cmd": ["env", "python3", "launch.py"]}),
                encoding="utf-8",
            )

            with mock.patch.dict(os.environ, {"PATH": f"{hijack_bin}:{os.environ.get('PATH', '')}"}):
                found = discover_dropin_adapters(adapters_dir)
                self.assertIn("bare-py", found)
                self.assertNotIn("user-path-bin", found)
                self.assertNotIn("env-wrap", found)

                resolved_argv = _resolve_cmd_argv(["python3", "launch.py"], good_dir)
                self.assertTrue(resolved_argv[0].startswith("/usr/bin/"), resolved_argv)

                adapter = found["bare-py"]
                cfg = AppConfig()
                cfg.trust_adapter(adapter.adapter_id, adapter.compute_fingerprint())
                sess = adapter.launch(cfg, mode="record")
                try:
                    assert sess.process.stdout is not None
                    events = [e for line in sess.process.stdout if (e := parse_ndjson_line(line))]
                finally:
                    sess.terminate()

                self.assertFalse(hijack_marker.exists(), "Trojan binary from inherited PATH must NEVER execute!")
                self.assertEqual(events[0]["type"], "game_ready")

    def test_status_discovery_skips_untrusted_tree_hash_and_fingerprint_enforces_bounds(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            adapters_dir = root / "adapters"
            untrusted_dir = adapters_dir / "untrusted-fifo"
            untrusted_dir.mkdir(parents=True)
            os.mkfifo(untrusted_dir / "hang.fifo")
            (untrusted_dir / "adapter.json").write_text(
                json.dumps({"schemaVersion": 1, "id": "untrusted-fifo", "launch_cmd": ["true"]}),
                encoding="utf-8",
            )

            # Oversized adapter.json must be rejected during bounded manifest read
            huge_manifest_dir = adapters_dir / "huge-manifest"
            huge_manifest_dir.mkdir(parents=True)
            (huge_manifest_dir / "adapter.json").write_text(
                json.dumps(
                    {
                        "schemaVersion": 1,
                        "id": "huge-manifest",
                        "description": "A" * (MAX_MANIFEST_BYTES + 1024),
                        "launch_cmd": ["true"],
                    }
                ),
                encoding="utf-8",
            )

            # 1. Status discovery must NEVER hash untrusted trees (so the FIFO never stalls status)
            cfg = AppConfig()
            with mock.patch("keyhole_core.adapters.dropin.compute_adapter_fingerprint") as mock_hash:
                infos = {info.id: info for info in list_adapters(cfg, dropin_dir=adapters_dir)}
                mock_hash.assert_not_called()
            self.assertIn("untrusted-fifo", infos)
            self.assertFalse(infos["untrusted-fifo"].trusted)
            self.assertEqual(infos["untrusted-fifo"].fingerprint, "")
            self.assertNotIn("huge-manifest", infos)

            # 2. Explicit fingerprint on FIFO fails cleanly without hanging
            with self.assertRaises(ValueError):
                compute_adapter_fingerprint(untrusted_dir / "adapter.json")

            # 3. Depth, file-count, per-file byte, and total byte limits are strictly enforced
            bounded_dir = adapters_dir / "bounded"
            bounded_dir.mkdir(parents=True)
            manifest_path = bounded_dir / "adapter.json"
            manifest_path.write_text(
                json.dumps({"schemaVersion": 1, "id": "bounded", "launch_cmd": ["true"]}),
                encoding="utf-8",
            )
            (bounded_dir / "payload.bin").write_bytes(b"X" * 2048)

            # Per-file limit
            with self.assertRaises(ValueError):
                compute_adapter_fingerprint(manifest_path, max_file_bytes=512)
            # Total byte limit
            with self.assertRaises(ValueError):
                compute_adapter_fingerprint(manifest_path, max_total_bytes=1024)
            # File count limit (adapter.json + payload.bin = 2 > 1)
            with self.assertRaises(ValueError):
                compute_adapter_fingerprint(manifest_path, max_files=1)
            # Depth limit
            deep = bounded_dir / "a" / "b" / "c"
            deep.mkdir(parents=True)
            (deep / "leaf.txt").write_text("hi", encoding="utf-8")
            with self.assertRaises(ValueError):
                compute_adapter_fingerprint(manifest_path, max_depth=2)
            # Within limits succeeds
            fp = compute_adapter_fingerprint(manifest_path)
            self.assertEqual(len(fp), 64)

    def test_entry_budget_counts_directories_and_stops_enumeration_before_sorting(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            adapters_dir = root / "adapters"
            # 1. Fingerprint total entry budget counts empty directories and stops scanning early
            dir_bomb = adapters_dir / "dir-bomb"
            dir_bomb.mkdir(parents=True)
            manifest_path = dir_bomb / "adapter.json"
            manifest_path.write_text(
                json.dumps({"schemaVersion": 1, "id": "dir-bomb", "launch_cmd": ["true"]}),
                encoding="utf-8",
            )
            for i in range(40):
                (dir_bomb / f"empty_{i:02d}").mkdir()

            yielded_fp = 0
            orig_scandir = os.scandir

            def counting_scandir(path):
                cm = orig_scandir(path)

                class _CountingIter:
                    def __enter__(self):
                        self._it = cm.__enter__()
                        return self

                    def __exit__(self, *exc):
                        return cm.__exit__(*exc)

                    def __iter__(self):
                        return self

                    def __next__(self):
                        nonlocal yielded_fp
                        item = next(self._it)
                        yielded_fp += 1
                        return item

                return _CountingIter()

            with mock.patch("os.scandir", side_effect=counting_scandir):
                with self.assertRaises(ValueError) as ctx:
                    compute_adapter_fingerprint(manifest_path, max_entries=5, max_files=256)
            self.assertIn("entry count", str(ctx.exception).lower())
            # Stopped right after entry #6 instead of consuming all 41 entries!
            self.assertEqual(yielded_fp, 6)

            # 2. Discovery enforces max_entries while enumerating BEFORE sorting
            for i in range(40):
                (adapters_dir / f"junk_{i:02d}.txt").write_text("x", encoding="utf-8")

            yielded_disc = 0

            def counting_scandir_disc(path):
                cm = orig_scandir(path)

                class _CountingIter:
                    def __enter__(self):
                        self._it = cm.__enter__()
                        return self

                    def __exit__(self, *exc):
                        return cm.__exit__(*exc)

                    def __iter__(self):
                        return self

                    def __next__(self):
                        nonlocal yielded_disc
                        item = next(self._it)
                        yielded_disc += 1
                        return item

                return _CountingIter()

            with mock.patch("os.scandir", side_effect=counting_scandir_disc):
                discover_dropin_adapters(adapters_dir, max_entries=5, max_adapters=64)
            self.assertEqual(yielded_disc, 6)

    def test_cli_trust_adapter_binds_expected_path_and_fingerprint(self) -> None:
        cli_bin = REPO_ROOT / "backend" / "keyhole"
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            xdg_cfg = root / "config"
            xdg_data = root / "data"
            xdg_state = root / "state"
            adapter_dir = xdg_cfg / "keyhole" / "adapters" / "bound-game"
            adapter_dir.mkdir(parents=True)

            launcher = adapter_dir / "launch.py"
            launcher.write_text("print('v1')\n", encoding="utf-8")
            (adapter_dir / "adapter.json").write_text(
                json.dumps(
                    {
                        "schemaVersion": 1,
                        "id": "bound-game",
                        "name": "Bound Game",
                        "launch_cmd": ["/usr/bin/python3", "launch.py"],
                    }
                ),
                encoding="utf-8",
            )

            env = os.environ.copy()
            env["XDG_CONFIG_HOME"] = str(xdg_cfg)
            env["XDG_DATA_HOME"] = str(xdg_data)
            env["XDG_STATE_HOME"] = str(xdg_state)

            def run_cli(*args: str) -> tuple[int, dict]:
                proc = subprocess.run(
                    ["/usr/bin/python3", str(cli_bin), *args],
                    capture_output=True,
                    text=True,
                    env=env,
                    check=False,
                )
                return proc.returncode, json.loads(proc.stdout)

            # 1. Inspect adapter on demand to obtain path + SHA-256
            rc, inspected = run_cli("inspect-adapter", "bound-game")
            self.assertEqual(rc, 0, inspected)
            self.assertTrue(inspected["ok"])
            old_dir = inspected["source_dir"]
            old_fp = inspected["fingerprint"]
            self.assertEqual(old_dir, str(adapter_dir.resolve()))
            self.assertEqual(len(old_fp), 64)

            # 2. Content changes before user clicks Approve -> MUST refuse with changed=True & new fp!
            launcher.write_text("print('v2-tampered')\n", encoding="utf-8")
            rc, res_fp_changed = run_cli(
                "trust-adapter",
                "bound-game",
                "--expected-path",
                old_dir,
                "--expected-fingerprint",
                old_fp,
            )
            self.assertEqual(rc, 1)
            self.assertFalse(res_fp_changed["ok"])
            self.assertTrue(res_fp_changed["changed"])
            new_fp = res_fp_changed["fingerprint"]
            self.assertNotEqual(new_fp, old_fp)

            # 3. Adapter moves to a different directory path -> MUST refuse with changed=True & new path!
            moved_dir = xdg_cfg / "keyhole" / "adapters" / "bound-game-moved"
            adapter_dir.rename(moved_dir)
            rc, res_path_changed = run_cli(
                "trust-adapter",
                "bound-game",
                "--expected-path",
                old_dir,
                "--expected-fingerprint",
                new_fp,
            )
            self.assertEqual(rc, 1)
            self.assertFalse(res_path_changed["ok"])
            self.assertTrue(res_path_changed["changed"])
            new_dir = res_path_changed["source_dir"]
            self.assertEqual(new_dir, str(moved_dir.resolve()))

            # 4. Re-confirming with the updated path AND updated SHA-256 succeeds!
            rc, res_ok = run_cli(
                "trust-adapter",
                "bound-game",
                "--expected-path",
                new_dir,
                "--expected-fingerprint",
                res_path_changed["fingerprint"],
            )
            self.assertEqual(rc, 0, res_ok)
            self.assertTrue(res_ok["ok"])
            self.assertEqual(res_ok["fingerprint"], res_path_changed["fingerprint"])


if __name__ == "__main__":
    unittest.main()
