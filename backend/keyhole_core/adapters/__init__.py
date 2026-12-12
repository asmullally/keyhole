"""Adapter registry for Keyhole (built-in OpenMW + ~/.config/keyhole/adapters/)."""

from __future__ import annotations

from pathlib import Path

from ..config import AppConfig
from .base import AdapterInfo, GameAdapter
from .dropin import discover_dropin_adapters
from .openmw import OpenMWAdapter

BUILTIN_ADAPTERS: dict[str, GameAdapter] = {
    "openmw": OpenMWAdapter(),
}


def all_adapters(dropin_dir: Path | None = None) -> dict[str, GameAdapter]:
    combined: dict[str, GameAdapter] = dict(BUILTIN_ADAPTERS)
    dropins = discover_dropin_adapters(dropin_dir, reserved_ids=frozenset(BUILTIN_ADAPTERS.keys()))
    combined.update(dropins)
    return combined


def get_adapter(adapter_id: str, dropin_dir: Path | None = None) -> GameAdapter:
    adapters = all_adapters(dropin_dir)
    adapter = adapters.get(adapter_id)
    if adapter is None:
        raise KeyError(f"Unknown game adapter '{adapter_id}'. Available: {', '.join(sorted(adapters))}")
    return adapter


def list_adapters(cfg: AppConfig, dropin_dir: Path | None = None) -> list[AdapterInfo]:
    return [adapter.probe(cfg) for adapter in all_adapters(dropin_dir).values()]
