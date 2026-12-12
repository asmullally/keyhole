"""Regression tests for Model.js including markup neutralization and file:// URL path decoding."""

from __future__ import annotations

import json
import subprocess
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
MODEL_JS = REPO_ROOT / "Model.js"


def _run_node(expr: str):
    src = MODEL_JS.read_text(encoding="utf-8").replace(".pragma library", "")
    script = f"{src}\nconst __res = ({expr}); console.log(JSON.stringify(__res));"
    proc = subprocess.run(["node", "-e", script], capture_output=True, text=True, check=True)
    return json.loads(proc.stdout)


class TestPluginModelJs(unittest.TestCase):
    def test_neutralize_markup_strips_html_and_tracker_img(self) -> None:
        malicious = '<img src="https://example.invalid/tracker"><b>Potion</b> &amp; \n\x07Gold'
        cleaned = _run_node(f"neutralizeMarkup({json.dumps(malicious)})")
        self.assertNotIn("<", cleaned)
        self.assertNotIn(">", cleaned)
        self.assertNotIn("&", cleaned)
        self.assertNotIn("\x07", cleaned)

    def test_file_url_to_path_handles_spaces_and_trailing_slash(self) -> None:
        decoded = _run_node('fileUrlToPath("file:///home/user/Gamed%20Encryption/")')
        self.assertEqual(decoded, "/home/user/Gamed Encryption")

    def test_sanitize_milestones_and_folders(self) -> None:
        raw = [{"kind": "<b>barter</b>", "key": "<a>potion</a>", "label": "<img src=x>Buy Potion"}] * 80
        sanitized = _run_node(f"sanitizeMilestones({json.dumps(raw)})")
        self.assertEqual(len(sanitized), 64)
        self.assertNotIn("<", sanitized[0]["label"])

        folders = _run_node('sanitizeFolders([{slug: "secret", name: "<b>Private</b>", mount_path: "/tmp/p", unlocked: true}])')
        self.assertEqual(len(folders), 1)
        self.assertNotIn("<", folders[0]["name"])
        self.assertTrue(folders[0]["unlocked"])
        self.assertTrue(_run_node(f"hasAnyUnlockedFolder({json.dumps(folders)})"))

    def test_bar_label_states(self) -> None:
        self.assertIn("27s", _run_node("barLabel('playing', 27, 0, false, false)"))
        self.assertIn("\n27s", _run_node("barLabel('playing', 27, 0, false, true)"))
        self.assertIn("12s", _run_node("barLabel('password', 12, 0, false, false)"))
        self.assertIn("\n12s", _run_node("barLabel('password', 12, 0, false, true)"))
        self.assertIn("4", _run_node("barLabel('recording', 0, 4, false, false)"))
        self.assertIn("\n4", _run_node("barLabel('recording', 0, 4, false, true)"))
        self.assertNotEqual(
            _run_node("barLabel('idle', 0, 0, false, false)"),
            _run_node("barLabel('idle', 0, 0, true, false)"),
        )


if __name__ == "__main__":
    unittest.main()
