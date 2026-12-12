"""Base interface for pluggable Keyhole game engine adapters."""

from __future__ import annotations

import shutil
import subprocess
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..config import AppConfig


@dataclass
class AdapterInfo:
    id: str
    name: str
    description: str
    available: bool
    reason: str = ""
    requires_save: bool = False
    window_class: str = ""
    is_dropin: bool = False
    trusted: bool = True
    fingerprint: str = ""
    source_dir: str = ""
    commands_summary: str = ""
    detected_saves: list[dict[str, str]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "description": self.description,
            "available": self.available,
            "reason": self.reason,
            "requires_save": self.requires_save,
            "window_class": self.window_class,
            "is_dropin": self.is_dropin,
            "trusted": self.trusted,
            "fingerprint": self.fingerprint,
            "source_dir": self.source_dir,
            "commands_summary": self.commands_summary,
            "detected_saves": self.detected_saves,
        }


@dataclass
class RunningGameSession:
    process: subprocess.Popen[str]
    cleanup_dir: Path | None = None
    extra_log_path: Path | None = None

    def terminate(self) -> None:
        if self.process.poll() is None:
            try:
                self.process.terminate()
                self.process.wait(timeout=2.5)
            except (OSError, subprocess.TimeoutExpired):
                try:
                    self.process.kill()
                    self.process.wait(timeout=1.5)
                except (OSError, subprocess.TimeoutExpired):
                    pass
        if self.process.stdout is not None:
            try:
                self.process.stdout.close()
            except OSError:
                pass
        if self.cleanup_dir and self.cleanup_dir.exists():
            shutil.rmtree(self.cleanup_dir, ignore_errors=True)


class GameAdapter(ABC):
    """Abstract base class that any game engine adapter implements."""

    adapter_id: str = ""
    display_name: str = ""
    description: str = ""
    requires_save: bool = False
    window_class: str = ""

    @abstractmethod
    def probe(self, cfg: AppConfig) -> AdapterInfo:
        """Detect whether this game engine is installed and list available save files."""

    @abstractmethod
    def launch(self, cfg: AppConfig, *, mode: str) -> RunningGameSession:
        """Start the game in 'record' or 'unlock' mode, emitting NDJSON events on stdout."""
