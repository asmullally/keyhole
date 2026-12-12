"""Unit and integration tests for Keyhole crypto, vault, and cooldown logic."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "backend"))

from keyhole_core.config import AppConfig, load_config, record_failure, record_success, save_config
from keyhole_core.crypto import format_recovery_key, generate_ed25519_keypair, parse_recovery_key
from keyhole_core.protocol import Milestone, canonicalize_sequence
from keyhole_core.vault import create_vault, load_vault, match_live_trigger, unlock_vault_key


def _morrowind_sequence() -> list[Milestone]:
    return [
        Milestone("spell_cast", "Greater Recall", {"destination": "Sadrith Mora"}, "Cast Greater Recall"),
        Milestone("interior_enter", "Sadrith Mora, Anis Seloth: Alchemist", {}, "Enter Potion Store"),
        Milestone("barter_buy", "p_restore_health_s", {"gold": 42, "cell": "sadrith mora, anis seloth: alchemist"}, "Buy Restore Health (42g)"),
    ]


class TestCryptoAndVault(unittest.TestCase):
    def test_canonicalization_normalizes_whitespace_case_and_ignores_label(self) -> None:
        m1 = [Milestone("BARTER_BUY", "  P_Restore_Health_S ", {"Gold": 42, "Cell": "Sadrith  Mora"}, "Label A")]
        m2 = [Milestone("barter_buy", "p_restore_health_s", {"cell": "sadrith mora", "gold": 42}, "Different Label")]
        self.assertEqual(canonicalize_sequence(m1), canonicalize_sequence(m2))

    def test_recovery_key_roundtrip_and_checksum(self) -> None:
        kp = generate_ed25519_keypair()
        formatted = format_recovery_key(kp.private_bytes)
        self.assertIn("-", formatted)
        parsed = parse_recovery_key(formatted.lower().replace("-", " "))
        self.assertEqual(parsed.private_bytes, kp.private_bytes)
        self.assertEqual(parsed.public_bytes, kp.public_bytes)

        bad = ("A" if formatted[0] != "A" else "B") + formatted[1:]
        with self.assertRaises(ValueError):
            parse_recovery_key(bad)

    def test_vault_encrypt_trigger_and_decrypt(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            vpath = Path(td) / "vault.enc"
            seq = _morrowind_sequence()
            res = create_vault(
                milestones=seq,
                passphrase="silt-strider-secret",
                adapter="openmw",
                save_path="/tmp/test.omwsave",
                paranoid_mode=False,
                vault_path=vpath,
                iterations=1,
                memory_kb=8192,
                lanes=1,
            )
            raw_text = vpath.read_text(encoding="utf-8")
            self.assertNotIn("greater recall", raw_text.lower())
            self.assertNotIn("p_restore_health_s", raw_text.lower())
            self.assertNotIn("silt-strider-secret", raw_text.lower())

            vault = load_vault(vpath)
            live = [Milestone("item_equip", "iron_dagger")] + seq
            matched = match_live_trigger(vault, live)
            self.assertIsNotNone(matched)
            assert matched is not None

            wrong_gold = seq[:-1] + [Milestone("barter_buy", "p_restore_health_s", {"gold": 43, "cell": "sadrith mora, anis seloth: alchemist"})]
            self.assertIsNone(match_live_trigger(vault, wrong_gold))

            priv = unlock_vault_key(vault, canonical_sequence=matched, passphrase="silt-strider-secret")
            self.assertIsNotNone(priv)
            self.assertEqual(len(priv), 32)

            self.assertIsNone(unlock_vault_key(vault, canonical_sequence=matched, passphrase="wrong-password"))
            self.assertIsNone(
                unlock_vault_key(vault, canonical_sequence=canonicalize_sequence(wrong_gold), passphrase="silt-strider-secret")
            )
            rec = parse_recovery_key(res.recovery_key_formatted)
            self.assertEqual(rec.public_b64(), res.recovery_public_b64)

    def test_paranoid_mode_omits_trigger_oracle(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            vpath = Path(td) / "vault.enc"
            seq = _morrowind_sequence()
            create_vault(
                milestones=seq,
                passphrase="chim-secret",
                adapter="openmw",
                paranoid_mode=True,
                vault_path=vpath,
                iterations=1,
                memory_kb=8192,
                lanes=1,
            )
            vault = load_vault(vpath)
            self.assertIsNone(vault["trigger"])
            self.assertIsNone(match_live_trigger(vault, seq))
            priv = unlock_vault_key(vault, canonical_sequence=canonicalize_sequence(seq), passphrase="chim-secret")
            self.assertIsNotNone(priv)

    def test_escalating_cooldown_and_reset(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            st_path = Path(td) / "state.json"
            s1 = record_failure("timeout", path=st_path, now=1000.0)
            self.assertEqual(s1.remaining_cooldown(1000.0), 5)
            s2 = record_failure("bad pass", path=st_path, now=1010.0)
            self.assertEqual(s2.remaining_cooldown(1010.0), 15)
            s3 = record_failure("timeout", path=st_path, now=1030.0)
            self.assertEqual(s3.remaining_cooldown(1030.0), 30)
            ok = record_success(path=st_path, now=1100.0)
            self.assertEqual(ok.consecutive_failures, 0)
            self.assertEqual(ok.remaining_cooldown(1100.0), 0)

    def test_config_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cpath = Path(td) / "config.json"
            cfg = AppConfig(adapter="openmw", time_limit_seconds=45, fullscreen=True, paranoid_mode=True)
            cfg.set_save_path("openmw", "/tmp/a.omwsave")
            save_config(cfg, cpath)
            loaded = load_config(cpath)
            self.assertEqual(loaded.adapter, "openmw")
            self.assertEqual(loaded.get_save_path("openmw"), "/tmp/a.omwsave")
            self.assertEqual(loaded.time_limit_seconds, 45)
            self.assertTrue(loaded.fullscreen)
            self.assertTrue(loaded.paranoid_mode)


if __name__ == "__main__":
    unittest.main()
