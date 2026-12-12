#!/usr/bin/python3
"""Minimal example drop-in adapter launcher speaking the Gamed Encryption NDJSON protocol.

Copy this folder to ~/.config/gamed-encryption/adapters/<your-game>/ and adapt
`launch.py` to launch your game engine (from a temporary copy of `--save`) and
translate its log/Lua/socket events into newline-delimited JSON on stdout.
"""

from __future__ import annotations

import argparse
import json
import sys
import time


def emit(payload: dict) -> None:
    sys.stdout.write(json.dumps(payload, ensure_ascii=True) + "\n")
    sys.stdout.flush()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--mode", choices=("record", "unlock"), default="unlock")
    parser.add_argument("--save", default="")
    parser.add_argument("--width", type=int, default=1280)
    parser.add_argument("--height", type=int, default=800)
    args = parser.parse_args()

    # 1. Emit `game_ready` once your game save has finished loading so the timer starts fairly.
    emit({"type": "game_ready", "adapter": "example-game", "detail": f"Loaded ({args.mode})"})

    # 2. Emit deterministic semantic milestones as the player acts in-game.
    #    Only `kind`, `key`, and `meta` are hashed into the Argon2id key; `label` is display-only.
    emit(
        {
            "type": "milestone",
            "kind": "custom_action",
            "key": "open_secret_door",
            "meta": {"zone": "vault", "code": 42},
            "label": "Open Secret Vault Door (42)",
        }
    )

    time.sleep(0.2)
    emit({"type": "exit", "reason": "recording_complete" if args.mode == "record" else "completed"})
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
