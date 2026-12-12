"""Canonical milestone event model & NDJSON protocol for game adapters."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any

VALID_MILESTONE_KINDS = frozenset(
    {
        "spell_cast",
        "interior_enter",
        "region_enter",
        "barter_buy",
        "barter_bundle",
        "barter_sell",
        "item_acquire",
        "item_drop",
        "item_consume",
        "item_equip",
        "activate",
        "dialogue_topic",
        "custom_action",
    }
)

_WHITESPACE_RE = re.compile(r"\s+")


def _norm_str(value: Any) -> str:
    return _WHITESPACE_RE.sub(" ", str(value or "").strip().lower())


def _norm_meta(meta: dict[str, Any] | None) -> dict[str, Any]:
    if not isinstance(meta, dict):
        return {}
    out: dict[str, Any] = {}
    for k in sorted(meta.keys()):
        nk = _norm_str(k)
        if not nk:
            continue
        v = meta[k]
        if isinstance(v, bool):
            out[nk] = v
        elif isinstance(v, int):
            out[nk] = v
        elif isinstance(v, float):
            out[nk] = round(v, 2)
        elif v is None:
            continue
        else:
            out[nk] = _norm_str(v)
    return out


@dataclass(frozen=True)
class Milestone:
    kind: str
    key: str
    meta: dict[str, Any] = field(default_factory=dict)
    label: str = ""

    def normalized(self) -> "Milestone":
        nkind = _norm_str(self.kind)
        if nkind not in VALID_MILESTONE_KINDS:
            nkind = "custom_action"
        nkey = _norm_str(self.key)
        nmeta = _norm_meta(self.meta)
        display = self.label.strip() or f"{nkind}: {nkey}"
        return Milestone(kind=nkind, key=nkey, meta=nmeta, label=display)

    def canonical_dict(self) -> dict[str, Any]:
        n = self.normalized()
        obj: dict[str, Any] = {"kind": n.kind, "key": n.key}
        if n.meta:
            obj["meta"] = n.meta
        return obj

    def to_ui_dict(self, index: int) -> dict[str, Any]:
        n = self.normalized()
        return {
            "index": index,
            "kind": n.kind,
            "key": n.key,
            "meta": n.meta,
            "label": n.label,
            "selected": True,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "Milestone":
        return cls(
            kind=str(raw.get("kind", "custom_action")),
            key=str(raw.get("key", "")),
            meta=raw.get("meta") if isinstance(raw.get("meta"), dict) else {},
            label=str(raw.get("label", "")),
        ).normalized()


def canonicalize_sequence(milestones: list[Milestone]) -> bytes:
    """Deterministically serialize an ordered list of milestones into bytes."""
    if not milestones:
        raise ValueError("Milestone sequence cannot be empty")
    canonical_list = [m.canonical_dict() for m in milestones]
    encoded = json.dumps(canonical_list, separators=(",", ":"), sort_keys=True, ensure_ascii=True)
    return encoded.encode("utf-8")


def parse_ndjson_line(line: str) -> dict[str, Any] | None:
    """Safely parse a single NDJSON event line from an adapter."""
    stripped = line.strip()
    if not stripped or not stripped.startswith("{"):
        return None
    try:
        obj = json.loads(stripped)
        return obj if isinstance(obj, dict) else None
    except ValueError:
        return None
