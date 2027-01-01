"""Mode-separated gameplay configuration (CS Rank / BR Rank / BR Classic).

Stores clean gameplay feature toggles and basic round timing without
stealth presets, artificial delays, or parallel-match switches.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent
CONFIG_FILE = ROOT / "gameplay_config.json"

DEFAULT_CONFIG: dict[str, Any] = {
    "requeue_delay_seconds": 3.0,
    "match_timeout_seconds": 1380,
    "auto_accept_friends": True,
    "early_requeue_on_death": True,
    # Clash Squad Rank gameplay defaults
    "cs_enable_zone_follow": True,
    "cs_enable_active_skill": True,
    "cs_enable_passthrough_move": False,
    "cs_enable_enemy_orbit": False,
    "cs_enable_jump": False,
    # Battle Royale gameplay defaults
    "br_enable_plane_unfollow": True,
    "br_enable_passthrough_move": True,
    "br_enable_zone_follow": False,
    "br_enable_active_skill": True,
    "br_enable_enemy_orbit": True,
    "br_enable_jump": False,
}

_BOOL_KEYS = (
    "auto_accept_friends",
    "early_requeue_on_death",
    "cs_enable_zone_follow",
    "cs_enable_active_skill",
    "cs_enable_passthrough_move",
    "cs_enable_enemy_orbit",
    "cs_enable_jump",
    "br_enable_plane_unfollow",
    "br_enable_passthrough_move",
    "br_enable_zone_follow",
    "br_enable_active_skill",
    "br_enable_enemy_orbit",
    "br_enable_jump",
)

_CS_FLAG_KEYS = (
    "enable_jump",
    "enable_zone_follow",
    "enable_passthrough_move",
    "enable_enemy_orbit",
    "enable_active_skill",
    "enable_plane_unfollow",
)


def mode_feature_flags(cfg: dict[str, Any], match_mode: str = "BR") -> dict[str, bool]:
    is_cs = str(match_mode or "BR").strip().upper() == "CS"
    prefix = "cs_" if is_cs else "br_"
    out: dict[str, bool] = {}
    for k in _CS_FLAG_KEYS:
        mkey = f"{prefix}{k}"
        if mkey in cfg:
            out[k] = bool(cfg[mkey])
        else:
            out[k] = bool(DEFAULT_CONFIG.get(mkey, False))
    if is_cs:
        out["enable_plane_unfollow"] = False
    return out


def _clamp_num(val: Any, lo: float, hi: float, default: float, as_int: bool = False) -> float | int:
    try:
        num = float(val)
    except (TypeError, ValueError):
        return int(default) if as_int else float(default)
    if num != num:
        return int(default) if as_int else float(default)
    clamped = max(lo, min(hi, num))
    return int(round(clamped)) if as_int else round(clamped, 2)


def sanitize_config(raw: dict[str, Any] | None) -> dict[str, Any]:
    cfg = dict(DEFAULT_CONFIG)
    if not isinstance(raw, dict):
        return cfg
    for k in _BOOL_KEYS:
        if k in raw:
            cfg[k] = bool(raw[k])
    cfg["requeue_delay_seconds"] = _clamp_num(
        raw.get("requeue_delay_seconds"), 0.5, 60.0, DEFAULT_CONFIG["requeue_delay_seconds"]
    )
    cfg["match_timeout_seconds"] = _clamp_num(
        raw.get("match_timeout_seconds"), 60, 3600, DEFAULT_CONFIG["match_timeout_seconds"], as_int=True
    )
    return cfg


def load_config() -> dict[str, Any]:
    if not CONFIG_FILE.exists():
        return dict(DEFAULT_CONFIG)
    try:
        raw = json.loads(CONFIG_FILE.read_text(encoding="utf-8"))
    except Exception:
        return dict(DEFAULT_CONFIG)
    return sanitize_config(raw if isinstance(raw, dict) else None)


def save_config(updates: dict[str, Any]) -> dict[str, Any]:
    current = load_config()
    merged = dict(current)
    if isinstance(updates, dict):
        merged.update(updates)
    clean = sanitize_config(merged)
    tmp = CONFIG_FILE.with_name(f".{CONFIG_FILE.stem}.{os.getpid()}.tmp")
    try:
        tmp.write_text(json.dumps(clean, indent=2) + "\n", encoding="utf-8")
        os.replace(tmp, CONFIG_FILE)
    finally:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass
    return clean
