#!/usr/bin/python3
"""Keyhole CLI and streaming session orchestrator.

Supports both:
- Root superuser shell vaults (Ed25519 challenge-response via keyhole-elevate)
- Userspace encrypted folder vaults (gocryptfs + fusermount3, zero root needed)
"""

from __future__ import annotations

import argparse
import getpass
import hmac
import json
import os
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

from .adapters import get_adapter, list_adapters
from .adapters.dropin import DropinAdapter
from .adapters.openmw import parse_openmw_log_line
from .config import (
    VAULT_PATH,
    ensure_dirs,
    load_config,
    load_state,
    record_failure,
    record_success,
    save_config,
)
from .crypto import parse_recovery_key
from .elevate_client import (
    are_vault_keys_authorized,
    is_privilege_helper_compatible,
    is_privilege_helper_installed,
    launch_superuser_terminal,
    run_tty_recovery,
)
from .folders import (
    create_folder_vault,
    is_gocryptfs_available,
    list_folder_vaults,
    load_folder_vault,
    lock_all_folders,
    lock_folder,
    recover_and_mount_folder,
    unencrypt_folder,
    unlock_and_mount_folder,
)
from .protocol import Milestone, canonicalize_sequence, parse_ndjson_line
from .vault import (
    authorized_pub_contents,
    create_vault,
    load_vault,
    match_live_trigger,
    unlock_vault_key,
    vault_exists,
    vault_summary,
)


def _emit(obj: dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(obj, ensure_ascii=True) + "\n")
    sys.stdout.flush()


def _parse_adapter_line(adapter_id: str, line: str) -> dict[str, Any] | None:
    if adapter_id == "openmw":
        evt = parse_openmw_log_line(line)
        if evt is not None:
            return evt
    return parse_ndjson_line(line)


def _open_folder_in_file_manager(mount_path: Path) -> None:
    for cmd in (
        ["omarchy-launch-files", str(mount_path)],
        ["xdg-open", str(mount_path)],
    ):
        if shutil.which(cmd[0]):
            try:
                subprocess.Popen(
                    cmd,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    start_new_session=True,
                )
                return
            except OSError:
                continue


def cmd_status(_args: argparse.Namespace) -> int:
    ensure_dirs()
    cfg = load_config()
    st = load_state()
    v = vault_summary()
    keys_auth = (
        are_vault_keys_authorized(
            str(v.get("primary_public_b64", "")),
            str(v.get("recovery_public_b64", "")),
        )
        if v.get("configured")
        else False
    )
    priv_installed = is_privilege_helper_installed()
    priv_compatible = is_privilege_helper_compatible() if priv_installed else False
    pending_pub = VAULT_PATH.parent / "authorized.pub.pending"
    pending_vault = VAULT_PATH.with_name("vault.enc.pending")
    has_pending_rotation = pending_vault.is_file() and pending_pub.is_file()

    # Clean up stale authorized.pub.pending only when no staged rotation is awaiting activation
    # and active root keys match vault.enc with a compatible verifier.
    if not has_pending_rotation and keys_auth and priv_compatible and pending_pub.is_file():
        try:
            pending_pub.unlink()
        except OSError:
            pass

    adapters = list_adapters(cfg)
    known_ids = {a.id for a in adapters}
    if cfg.adapter not in known_ids and adapters:
        cfg.adapter = adapters[0].id

    payload = {
        "config": cfg.to_dict(),
        "vault": v,
        "privilege_installed": priv_installed,
        "privilege_compatible": priv_compatible,
        "keys_authorized": keys_auth,
        "has_pending_rotation": has_pending_rotation,
        "gocryptfs_available": is_gocryptfs_available(),
        "folders": list_folder_vaults(),
        "cooldown_remaining": st.remaining_cooldown(),
        "consecutive_failures": st.consecutive_failures,
        "last_failure_reason": st.last_failure_reason,
        "adapters": [a.to_dict() for a in adapters],
    }
    print(json.dumps(payload, indent=2))
    return 0


def cmd_set_config(args: argparse.Namespace) -> int:
    ensure_dirs()
    cfg = load_config()
    if args.adapter is not None:
        get_adapter(args.adapter)
        cfg.adapter = args.adapter
    if args.time_limit is not None:
        cfg.time_limit_seconds = max(5, min(600, args.time_limit))
    if args.password_window is not None:
        cfg.password_window_seconds = max(5, min(120, args.password_window))
    if args.fullscreen is not None:
        cfg.fullscreen = args.fullscreen == "true"
    if args.paranoid is not None:
        cfg.paranoid_mode = args.paranoid == "true"
    if args.strict_sudo is not None:
        cfg.strict_sudo_mode = args.strict_sudo == "true"
    if args.openmw_data_dir is not None:
        cfg.openmw_data_dir = args.openmw_data_dir
    if args.openmw_save_path is not None:
        cfg.set_save_path("openmw", args.openmw_save_path)
    if args.save_path is not None:
        target_adapter = args.adapter or cfg.adapter
        cfg.set_save_path(target_adapter, args.save_path)
    save_config(cfg)
    print(json.dumps({"ok": True, "config": cfg.to_dict()}))
    return 0


def cmd_record_session(args: argparse.Namespace) -> int:
    """Launch the chosen adapter in Record Mode, streaming milestones until stopped."""
    ensure_dirs()
    cfg = load_config()
    adapter_id = args.adapter or cfg.adapter
    adapter = get_adapter(adapter_id)
    if args.save_path:
        cfg.set_save_path(adapter_id, args.save_path)

    try:
        session = adapter.launch(cfg, mode="record")
    except Exception as exc:  # noqa: BLE001
        _emit({"type": "error", "message": str(exc)})
        return 1

    milestones: list[Milestone] = []
    aborted = threading.Event()

    def read_stdin() -> None:
        for raw in sys.stdin:
            cmd_obj = parse_ndjson_line(raw)
            if not cmd_obj:
                continue
            action = cmd_obj.get("cmd")
            if action == "stop":
                session.terminate()
                break
            if action == "abort":
                aborted.set()
                session.terminate()
                break

    threading.Thread(target=read_stdin, daemon=True).start()
    _emit({"type": "session_started", "mode": "record", "adapter": adapter_id})

    try:
        assert session.process.stdout is not None
        for raw_line in session.process.stdout:
            evt = _parse_adapter_line(adapter_id, raw_line)
            if not evt:
                continue
            etype = evt.get("type")
            if etype == "game_ready":
                _emit({"type": "game_ready", "adapter": adapter_id, "detail": evt.get("detail", "")})
            elif etype == "milestone":
                m = Milestone.from_dict(evt)
                milestones.append(m)
                _emit({"type": "milestone", "step": m.to_ui_dict(len(milestones) - 1), "count": len(milestones)})
            elif etype == "exit":
                if evt.get("reason") == "aborted":
                    aborted.set()
                break
    finally:
        session.terminate()

    if aborted.is_set():
        _emit({"type": "session_ended", "status": "aborted"})
        return 0

    _emit(
        {
            "type": "record_review",
            "adapter": adapter_id,
            "save_path": cfg.get_save_path(adapter_id),
            "target_kind": "folder" if args.folder_path else "root",
            "folder_path": args.folder_path or "",
            "folder_name": args.folder_name or "",
            "milestones": [m.to_ui_dict(i) for i, m in enumerate(milestones)],
        }
    )
    return 0


def cmd_lock_vault(_args: argparse.Namespace) -> int:
    """Create either a root Ed25519 vault or an encrypted gocryptfs folder vault from stdin JSON."""
    ensure_dirs()
    raw = sys.stdin.read()
    try:
        req = json.loads(raw)
        milestones = [Milestone.from_dict(m) for m in req.get("milestones", []) if m.get("selected", True)]
        passphrase = str(req.get("passphrase", ""))
        adapter = str(req.get("adapter", "openmw"))
        save_path = str(req.get("save_path", ""))
        paranoid = bool(req.get("paranoid_mode", False))
        target_kind = str(req.get("target_kind", "root"))

        if target_kind == "folder":
            folder_path = str(req.get("folder_path", ""))
            folder_name = str(req.get("folder_name", ""))
            fres = create_folder_vault(
                mount_path_raw=folder_path,
                milestones=milestones,
                passphrase=passphrase,
                adapter=adapter,
                save_path=save_path,
                name=folder_name,
                paranoid_mode=paranoid,
            )
            print(
                json.dumps(
                    {
                        "ok": True,
                        "target_kind": "folder",
                        "slug": fres.slug,
                        "name": fres.name,
                        "mount_path": str(fres.mount_path),
                        "migrated_items": fres.migrated_items,
                        "step_count": fres.step_count,
                        "paranoid_mode": fres.paranoid_mode,
                        "recovery_key": fres.recovery_key_formatted,
                    }
                )
            )
            return 0

        # When rotating an existing root vault while the privilege helper is installed,
        # stage the new vault to vault.enc.pending so the active vault.enc continues to
        # match /etc/keyhole/authorized.pub until setup-privilege.sh performs the
        # transitional union key rotation and atomic promotion.
        priv_installed = is_privilege_helper_installed()
        staged_rotation = vault_exists() and priv_installed
        target_vault_path = VAULT_PATH.with_name("vault.enc.pending") if staged_rotation else VAULT_PATH

        result = create_vault(
            milestones=milestones,
            passphrase=passphrase,
            adapter=adapter,
            save_path=save_path,
            paranoid_mode=paranoid,
            vault_path=target_vault_path,
        )
    except Exception as exc:  # noqa: BLE001
        print(json.dumps({"ok": False, "error": str(exc)}))
        return 1

    cfg = load_config()
    cfg.adapter = adapter
    cfg.paranoid_mode = paranoid
    if save_path:
        cfg.set_save_path(adapter, save_path)
    save_config(cfg)

    pending_pub = VAULT_PATH.parent / "authorized.pub.pending"
    pending_pub_tmp = pending_pub.with_suffix(".tmp")
    encoded_pub = authorized_pub_contents(result.primary_public_b64, result.recovery_public_b64).encode("utf-8")
    fd = os.open(str(pending_pub_tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        view = memoryview(encoded_pub)
        written = 0
        while written < len(view):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError("Short write writing authorized.pub.pending")
            written += n
        os.fchmod(fd, 0o600)
        os.fsync(fd)
    finally:
        os.close(fd)
    pending_pub_tmp.replace(pending_pub)
    dfd = os.open(str(pending_pub.parent), os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)

    print(
        json.dumps(
            {
                "ok": True,
                "target_kind": "root",
                "staged_rotation": staged_rotation,
                "pending_vault": str(target_vault_path) if staged_rotation else "",
                "step_count": result.step_count,
                "paranoid_mode": result.paranoid_mode,
                "primary_public_b64": result.primary_public_b64,
                "recovery_public_b64": result.recovery_public_b64,
                "recovery_key": result.recovery_key_formatted,
                "authorized_pub_pending": str(pending_pub),
                "privilege_installed": priv_installed,
            }
        )
    )
    return 0


def cmd_unlock_session(args: argparse.Namespace) -> int:
    """Run a timed game unlock session for either the root shell or a locked folder (`--folder`)."""
    ensure_dirs()
    cfg = load_config()
    st = load_state()
    rem_cd = st.remaining_cooldown()
    if rem_cd > 0:
        _emit({"type": "cooldown_active", "remaining_seconds": rem_cd, "reason": st.last_failure_reason})
        return 2

    folder_slug = args.folder or ""
    try:
        if folder_slug:
            vault, _cipher_dir = load_folder_vault(folder_slug)
        else:
            vault = load_vault()
    except Exception as exc:  # noqa: BLE001
        _emit({"type": "error", "message": str(exc)})
        return 1

    if not folder_slug and not args.dry_run and not are_vault_keys_authorized(str(vault.get("primary_public_b64", ""))):
        _emit(
            {
                "type": "error",
                "message": "Your root keyhole keys are not authorized yet. Click the Keyhole bar icon and press 'Authorize Keys for Root'.",
            }
        )
        return 1

    adapter_id = args.adapter or str(vault.get("adapter") or cfg.adapter)
    if vault.get("save_path"):
        cfg.set_save_path(adapter_id, str(vault["save_path"]))

    adapter = get_adapter(adapter_id)
    try:
        session = adapter.launch(cfg, mode="unlock")
    except Exception as exc:  # noqa: BLE001
        _emit({"type": "error", "message": str(exc)})
        return 1

    milestones: list[Milestone] = []
    matched_canonical: bytes | None = None
    phase = "loading"
    game_deadline: float | None = None
    password_deadline: float | None = None
    last_tick_sec = -1

    stdin_queue: list[dict[str, Any]] = []
    stdin_lock = threading.Lock()
    game_lines: list[str] = []
    game_done = threading.Event()

    def reader_game() -> None:
        assert session.process.stdout is not None
        for line in session.process.stdout:
            with stdin_lock:
                game_lines.append(line)
        game_done.set()

    def reader_stdin() -> None:
        for line in sys.stdin:
            cmd = parse_ndjson_line(line)
            if cmd:
                with stdin_lock:
                    stdin_queue.append(cmd)

    threading.Thread(target=reader_game, daemon=True).start()
    threading.Thread(target=reader_stdin, daemon=True).start()

    _emit(
        {
            "type": "session_started",
            "mode": "unlock",
            "target_kind": "folder" if folder_slug else "root",
            "folder_slug": folder_slug,
            "adapter": adapter_id,
            "time_limit": cfg.time_limit_seconds,
            "password_window": cfg.password_window_seconds,
            "paranoid_mode": bool(vault.get("paranoid_mode", False)),
        }
    )

    def fail_session(reason: str) -> int:
        session.terminate()
        new_st = record_failure(reason)
        _emit(
            {
                "type": "failed",
                "reason": reason,
                "cooldown_seconds": new_st.remaining_cooldown(),
                "consecutive_failures": new_st.consecutive_failures,
            }
        )
        return 1

    try:
        while True:
            now = time.monotonic()

            with stdin_lock:
                pending_game = game_lines[:]
                game_lines.clear()
                pending_cmds = stdin_queue[:]
                stdin_queue.clear()

            for raw_line in pending_game:
                evt = _parse_adapter_line(adapter_id, raw_line)
                if not evt:
                    continue
                etype = evt.get("type")
                if etype == "game_ready" and phase == "loading":
                    phase = "playing"
                    game_deadline = now + cfg.time_limit_seconds
                    last_tick_sec = cfg.time_limit_seconds
                    _emit(
                        {
                            "type": "game_ready",
                            "adapter": adapter_id,
                            "remaining_seconds": cfg.time_limit_seconds,
                            "detail": evt.get("detail", ""),
                        }
                    )
                elif etype == "milestone" and phase in ("loading", "playing"):
                    if phase == "loading":
                        phase = "playing"
                        game_deadline = now + cfg.time_limit_seconds
                    m = Milestone.from_dict(evt)
                    milestones.append(m)
                    _emit({"type": "progress", "step_count": len(milestones)})

                    matched = match_live_trigger(vault, milestones)
                    if matched is not None:
                        matched_canonical = matched
                        phase = "password"
                        password_deadline = now + cfg.password_window_seconds
                        last_tick_sec = cfg.password_window_seconds
                        _emit(
                            {
                                "type": "keyhole_matched",
                                "password_window": cfg.password_window_seconds,
                            }
                        )
                elif etype == "exit" and phase in ("loading", "playing"):
                    if evt.get("reason") == "aborted":
                        session.terminate()
                        _emit({"type": "aborted"})
                        return 0
                    return fail_session("Game closed before keyhole was found")

            for cmd in pending_cmds:
                action = cmd.get("cmd")
                if action == "abort":
                    session.terminate()
                    _emit({"type": "aborted"})
                    return 0
                if action == "manual_trigger" and phase == "playing":
                    if not milestones:
                        return fail_session("No in-game actions recorded before trigger")
                    matched_canonical = canonicalize_sequence(milestones)
                    phase = "password"
                    password_deadline = now + cfg.password_window_seconds
                    last_tick_sec = cfg.password_window_seconds
                    _emit(
                        {
                            "type": "keyhole_matched",
                            "password_window": cfg.password_window_seconds,
                        }
                    )
                if action == "passphrase" and phase == "password":
                    passphrase = str(cmd.get("value", ""))
                    assert matched_canonical is not None

                    if folder_slug:
                        ok, msg, mount_path = unlock_and_mount_folder(
                            folder_slug,
                            canonical_sequence=matched_canonical,
                            passphrase=passphrase,
                        )
                        if not ok:
                            return fail_session(msg)
                        session.terminate()
                        record_success()
                        if mount_path and not args.dry_run:
                            _open_folder_in_file_manager(mount_path)
                        _emit(
                            {
                                "type": "unlocked",
                                "target_kind": "folder",
                                "folder_slug": folder_slug,
                                "mount_path": str(mount_path or ""),
                                "message": msg,
                            }
                        )
                        return 0

                    priv_key = unlock_vault_key(
                        vault,
                        canonical_sequence=matched_canonical,
                        passphrase=passphrase,
                    )
                    if priv_key is None:
                        return fail_session("Invalid passphrase or keyhole sequence")

                    session.terminate()
                    record_success()
                    if args.dry_run:
                        _emit({"type": "unlocked", "target_kind": "root", "dry_run": True, "message": "Vault decrypted successfully (dry run)"})
                        return 0

                    ok, msg = launch_superuser_terminal(
                        priv_key,
                        terminal_cmd=cfg.terminal_cmd,
                    )
                    if ok:
                        _emit({"type": "unlocked", "target_kind": "root", "message": msg})
                        return 0
                    _emit({"type": "error", "message": msg})
                    return 1

            if phase == "playing" and game_deadline is not None:
                rem = int(max(0, game_deadline - now + 0.999))
                if rem != last_tick_sec:
                    last_tick_sec = rem
                    _emit({"type": "timer_tick", "phase": "playing", "remaining_seconds": rem})
                if now >= game_deadline:
                    return fail_session("Time expired before reaching the keyhole")

            if phase == "password" and password_deadline is not None:
                rem = int(max(0, password_deadline - now + 0.999))
                if rem != last_tick_sec:
                    last_tick_sec = rem
                    _emit({"type": "timer_tick", "phase": "password", "remaining_seconds": rem})
                if now >= password_deadline:
                    return fail_session("Password window expired")

            if game_done.is_set() and phase in ("loading", "playing") and not game_lines:
                return fail_session("Game process exited before keyhole was completed")

            time.sleep(0.05)
    finally:
        session.terminate()


def cmd_lock_folder(args: argparse.Namespace) -> int:
    try:
        ok, msg = lock_folder(args.slug)
        print(json.dumps({"ok": ok, "message": msg}))
        return 0 if ok else 1
    except Exception as exc:  # noqa: BLE001
        print(json.dumps({"ok": False, "error": str(exc)}))
        return 1


def cmd_unencrypt_folder(args: argparse.Namespace) -> int:
    try:
        ok, msg = unencrypt_folder(args.slug)
        print(json.dumps({"ok": ok, "message": msg}))
        return 0 if ok else 1
    except Exception as exc:  # noqa: BLE001
        print(json.dumps({"ok": False, "error": str(exc)}))
        return 1


def cmd_lock_all(_args: argparse.Namespace) -> int:
    results = lock_all_folders()
    print(json.dumps({"ok": all(r["ok"] for r in results), "results": results}))
    return 0


def cmd_inspect_adapter(args: argparse.Namespace) -> int:
    try:
        adapter = get_adapter(args.adapter_id)
    except KeyError as exc:
        print(json.dumps({"ok": False, "error": str(exc)}))
        return 1
    if not isinstance(adapter, DropinAdapter):
        print(
            json.dumps(
                {
                    "ok": True,
                    "id": adapter.adapter_id,
                    "name": adapter.display_name,
                    "is_dropin": False,
                    "source_dir": "",
                    "commands_summary": "",
                    "fingerprint": "",
                }
            )
        )
        return 0
    try:
        actual_dir = str(adapter.adapter_dir.resolve())
        fp = adapter.compute_fingerprint()
    except (OSError, ValueError) as exc:
        print(json.dumps({"ok": False, "id": adapter.adapter_id, "error": str(exc)}))
        return 1
    print(
        json.dumps(
            {
                "ok": True,
                "id": adapter.adapter_id,
                "name": adapter.display_name,
                "is_dropin": True,
                "source_dir": actual_dir,
                "commands_summary": adapter.commands_summary,
                "fingerprint": fp,
            }
        )
    )
    return 0


def cmd_trust_adapter(args: argparse.Namespace) -> int:
    ensure_dirs()
    cfg = load_config()
    has_binding = args.expected_path is not None or args.expected_fingerprint is not None
    try:
        adapter = get_adapter(args.adapter_id)
    except KeyError as exc:
        payload: dict[str, Any] = {"ok": False, "error": str(exc)}
        if has_binding:
            payload["changed"] = True
            payload["source_dir"] = ""
            payload["fingerprint"] = ""
        print(json.dumps(payload))
        return 1
    if not isinstance(adapter, DropinAdapter):
        print(json.dumps({"ok": True, "id": adapter.adapter_id, "message": "Built-in adapter is already trusted"}))
        return 0
    try:
        actual_dir = str(adapter.adapter_dir.resolve())
        fp = adapter.compute_fingerprint()
    except (OSError, ValueError) as exc:
        payload = {"ok": False, "id": adapter.adapter_id, "error": str(exc)}
        if has_binding:
            payload["changed"] = True
            payload["source_dir"] = ""
            payload["fingerprint"] = ""
        print(json.dumps(payload))
        return 1

    if args.expected_path is not None:
        expected_dir = str(Path(args.expected_path).resolve()) if args.expected_path else ""
        if not expected_dir or actual_dir != expected_dir:
            print(
                json.dumps(
                    {
                        "ok": False,
                        "changed": True,
                        "id": adapter.adapter_id,
                        "name": adapter.display_name,
                        "source_dir": actual_dir,
                        "commands_summary": adapter.commands_summary,
                        "fingerprint": fp,
                        "error": "Adapter path changed before approval — review the updated details and confirm again.",
                    }
                )
            )
            return 1

    if args.expected_fingerprint is not None:
        if not args.expected_fingerprint or not hmac.compare_digest(fp, str(args.expected_fingerprint)):
            print(
                json.dumps(
                    {
                        "ok": False,
                        "changed": True,
                        "id": adapter.adapter_id,
                        "name": adapter.display_name,
                        "source_dir": actual_dir,
                        "commands_summary": adapter.commands_summary,
                        "fingerprint": fp,
                        "error": "Adapter content changed on disk before approval — review the updated SHA-256 and confirm again.",
                    }
                )
            )
            return 1

    cfg.trust_adapter(adapter.adapter_id, fp)
    save_config(cfg)
    print(
        json.dumps(
            {
                "ok": True,
                "id": adapter.adapter_id,
                "source_dir": actual_dir,
                "fingerprint": fp,
                "message": f"Trusted drop-in adapter '{adapter.display_name}'",
            }
        )
    )
    return 0


def cmd_untrust_adapter(args: argparse.Namespace) -> int:
    ensure_dirs()
    cfg = load_config()
    cfg.untrust_adapter(args.adapter_id)
    save_config(cfg)
    print(json.dumps({"ok": True, "id": args.adapter_id, "message": f"Revoked trust for '{args.adapter_id}'"}))
    return 0


def cmd_recover(_args: argparse.Namespace) -> int:
    """Raw-TTY emergency root recovery using the offline Base32 Recovery Key."""
    print("Keyhole — Emergency TTY Root Recovery")
    print("Enter your offline Base32 Recovery Key (hyphens optional):")
    try:
        raw_key = getpass.getpass("Recovery key: ")
    except (EOFError, KeyboardInterrupt):
        print("\nAborted.")
        return 130

    try:
        bundle = parse_recovery_key(raw_key)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    try:
        return run_tty_recovery(bundle.private_bytes)
    except FileNotFoundError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


def cmd_recover_folder(args: argparse.Namespace) -> int:
    """Emergency folder decryption using that folder's offline Base32 Recovery Key."""
    print(f"Keyhole — Emergency Folder Recovery ({args.slug})")
    try:
        raw_key = getpass.getpass("Folder recovery key: ")
    except (EOFError, KeyboardInterrupt):
        print("\nAborted.")
        return 130

    try:
        mount_path = recover_and_mount_folder(args.slug, raw_key)
    except Exception as exc:  # noqa: BLE001
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    print(f"Folder mounted at: {mount_path}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="keyhole", description="Keyhole CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("status", help="Print JSON status, config, vaults, folders, and detected adapters")

    cfg_p = sub.add_parser("set-config", help="Update user configuration")
    cfg_p.add_argument("--adapter")
    cfg_p.add_argument("--time-limit", type=int)
    cfg_p.add_argument("--password-window", type=int)
    cfg_p.add_argument("--fullscreen", choices=("true", "false"))
    cfg_p.add_argument("--paranoid", choices=("true", "false"))
    cfg_p.add_argument("--strict-sudo", choices=("true", "false"))
    cfg_p.add_argument("--openmw-data-dir")
    cfg_p.add_argument("--openmw-save-path")
    cfg_p.add_argument("--save-path")

    rec_p = sub.add_parser("record-session", help="Stream a Record Mode session as NDJSON")
    rec_p.add_argument("--adapter")
    rec_p.add_argument("--save-path")
    rec_p.add_argument("--folder-path", default="")
    rec_p.add_argument("--folder-name", default="")

    sub.add_parser("lock-vault", help="Create encrypted root or folder vault from stdin JSON")

    unl_p = sub.add_parser("unlock-session", help="Run a timed unlock challenge streaming NDJSON")
    unl_p.add_argument("--adapter")
    unl_p.add_argument("--folder", default="")
    unl_p.add_argument("--dry-run", action="store_true")

    lf_p = sub.add_parser("lock-folder", help="Unmount and seal a mounted encrypted folder")
    lf_p.add_argument("slug")

    uf_p = sub.add_parser("unencrypt-folder", help="Permanently restore an unlocked folder to plaintext and delete its vault")
    uf_p.add_argument("slug")

    ia_p = sub.add_parser("inspect-adapter", help="Inspect a drop-in adapter and compute its SHA-256 fingerprint on demand")
    ia_p.add_argument("adapter_id")

    ta_p = sub.add_parser("trust-adapter", help="Explicitly trust a discovered drop-in adapter by SHA-256 fingerprint")
    ta_p.add_argument("adapter_id")
    ta_p.add_argument("--expected-path", default=None, help="Require adapter directory path to match before approving")
    ta_p.add_argument("--expected-fingerprint", default=None, help="Require SHA-256 fingerprint to match before approving")

    uta_p = sub.add_parser("untrust-adapter", help="Revoke trust for a drop-in adapter")
    uta_p.add_argument("adapter_id")

    sub.add_parser("lock-all", help="Unmount and seal all currently unlocked folders")
    sub.add_parser("recover", help="Emergency TTY root recovery using offline Base32 recovery key")

    rf_p = sub.add_parser("recover-folder", help="Emergency folder mount using its offline Base32 recovery key")
    rf_p.add_argument("slug")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    dispatch = {
        "status": cmd_status,
        "set-config": cmd_set_config,
        "record-session": cmd_record_session,
        "lock-vault": cmd_lock_vault,
        "unlock-session": cmd_unlock_session,
        "lock-folder": cmd_lock_folder,
        "unencrypt-folder": cmd_unencrypt_folder,
        "inspect-adapter": cmd_inspect_adapter,
        "trust-adapter": cmd_trust_adapter,
        "untrust-adapter": cmd_untrust_adapter,
        "lock-all": cmd_lock_all,
        "recover": cmd_recover,
        "recover-folder": cmd_recover_folder,
    }
    return dispatch[args.command](args)


if __name__ == "__main__":
    raise SystemExit(main())
