# -*- coding: utf-8 -*-
"""Guest account generator backed by unwrapped mobile ARM64 payloads & device profiles."""
from __future__ import annotations

import hashlib
import json
import os
import random
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import device_profiles
import oppy_guest as guest_creator
import oppy_shield
import major_login_profile

CURRENT_DIR = Path(__file__).resolve().parent
ACCOUNTS_FILE = CURRENT_DIR / "accounts.json"
DEVICES_FILE = CURRENT_DIR / "devices.json"
DEVICE_ROTATION_FILE = CURRENT_DIR / "device_rotation.json"
_FILE_LOCK = threading.Lock()


class Config:
    ACCOUNTS_FILE = str(ACCOUNTS_FILE)
    API_HEX_KEY = guest_creator.API_HEX_KEY
    API_SECRET_KEY = guest_creator.API_HEX_KEY
    AES_KEY = guest_creator.AES_KEY
    AES_IV = guest_creator.AES_IV
    CLIENT_SECRET = guest_creator.API_HEX_KEY
    APP_ID = 100067
    RELEASE_VER = "OB56"
    GAME_VERSION = "1.135.8"
    GAME_VERSION_CODE = "2019121489"
    UNITY_VERSION = "2018.4.12f1"
    REGION_LANG = dict(guest_creator.REGION_LANG_MAP)
    BRAND = "OPPY"
    OPPY_CREDIT = "MR. OPPY"
    PASSWORD_PREFIX = "OPPY"
    NICK_PREFIX = "OPPY"


def generate_random_name(prefix: str = "OPPY") -> str:
    clean_pfx = (prefix or "OPPY").strip().rstrip("_")[:5] or "OPPY"
    digits = "".join(str(random.randint(0, 9)) for _ in range(6))
    return f"{clean_pfx}_{digits}"[:12]


def generate_password() -> str:
    return guest_creator.generate_password()


def _save_account_record(data: Dict[str, Any], output_filename: Optional[str] = None) -> None:
    target = Path(output_filename) if output_filename else ACCOUNTS_FILE
    with _FILE_LOCK:
        existing: list[dict] = []
        if target.exists():
            try:
                loaded = json.loads(target.read_text(encoding="utf-8"))
                if isinstance(loaded, list):
                    existing = loaded
            except Exception:
                existing = []
        if any(str(acc.get("uid")) == str(data.get("uid")) for acc in existing):
            return
        existing.append(data)
        tmp = target.with_name(f".{target.name}.{os.getpid()}.{threading.get_ident()}.tmp")
        try:
            tmp.write_text(json.dumps(existing, indent=2), encoding="utf-8")
            for attempt in range(5):
                try:
                    os.replace(tmp, target)
                    break
                except PermissionError:
                    if attempt == 4:
                        raise
                    time.sleep(0.03 * (attempt + 1))
        finally:
            try:
                if tmp.exists():
                    tmp.unlink()
            except Exception:
                pass


def _sync_device_file(uid: str, dev_entry: dict) -> None:
    if not isinstance(dev_entry, dict):
        return
    with _FILE_LOCK:
        rot = {}
        if DEVICE_ROTATION_FILE.exists():
            try:
                loaded = json.loads(DEVICE_ROTATION_FILE.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    rot = loaded
            except Exception:
                rot = {}
        dev_entry = rot.get(hashlib.sha256(str(uid).encode("utf-8")).hexdigest(), dev_entry)
        devs = {}
        if DEVICES_FILE.exists():
            try:
                loaded_d = json.loads(DEVICES_FILE.read_text(encoding="utf-8"))
                if isinstance(loaded_d, dict):
                    devs = loaded_d
            except Exception:
                devs = {}
        prof = device_profiles.PROFILES.get(dev_entry.get("profile_id", ""), device_profiles.PROFILES["bd-poco-f3"])
        devs[str(uid)] = {
            "unique_device_id": dev_entry.get("device_id", ""),
            "mmsdk_device_id": dev_entry.get("mmsdk_device_id", ""),
            "client_ip": dev_entry.get("reported_ip", ""),
            "brand": prof.get("brand") or prof.get("model", "Xiaomi M2012K11AG").split()[0],
            "model": prof.get("model", "Xiaomi M2012K11AG"),
            "gpu_renderer": prof.get("gpu", "Adreno (TM) 650"),
            "gpu_version": prof.get("renderer", ""),
            "system_software": prof.get("os", ""),
        }
        tmp = DEVICES_FILE.with_name(f".devices.{os.getpid()}.{threading.get_ident()}.tmp")
        try:
            tmp.write_text(json.dumps(devs, indent=2), encoding="utf-8")
            for attempt in range(5):
                try:
                    os.replace(tmp, DEVICES_FILE)
                    break
                except PermissionError:
                    if attempt == 4:
                        raise
                    time.sleep(0.03 * (attempt + 1))
        finally:
            try:
                if tmp.exists():
                    tmp.unlink()
            except Exception:
                pass


def _load_persisted_device_entry(region: str, *, uid: Optional[str] = None,
                                 device_id: Optional[str] = None) -> Optional[dict]:
    if not DEVICE_ROTATION_FILE.exists():
        return None
    try:
        rot = json.loads(DEVICE_ROTATION_FILE.read_text(encoding="utf-8"))
    except Exception:
        return None
    if not isinstance(rot, dict):
        return None
    if uid:
        kh = hashlib.sha256(str(uid).encode("utf-8")).hexdigest()
        ent = rot.get(kh)
        if isinstance(ent, dict) and ent.get("device_id"):
            return dict(ent)
    if device_id:
        for ent in rot.values():
            if isinstance(ent, dict) and ent.get("device_id") == str(device_id):
                return dict(ent)
    return None


def build_login_and_data_payloads(
    access_token: str, open_id: str, platform: Any, game_version: str,
    lang_code: str = "en", region: str = "BD", client_ip: Optional[str] = None,
    device_id: Optional[str] = None, device_profile: Optional[Dict[str, Any]] = None,
    uid: Optional[str] = None,
    field_108_ml: Optional[bytes] = None, field_108_gld: Optional[bytes] = None,
    f90: Optional[str] = None, f91: Optional[str] = None,
) -> Tuple[bytes, bytes]:
    reg = str(region or "BD").upper()
    entry = _load_persisted_device_entry(reg, uid=uid, device_id=device_id)
    if entry is None:
        entry = device_profiles.build_device_identity(reg)
    if client_ip and client_ip != "direct":
        entry["reported_ip"] = str(client_ip)
    if device_id:
        entry["device_id"] = str(device_id)
    enc_major, enc_getlogin, _ = guest_creator.build_majorlogin_payload(
        open_id, access_token, region=reg, client_ver=game_version, device_entry=entry,
        field_108_ml=field_108_ml, field_108_gld=field_108_gld, f90=f90, f91=f91,
    )
    return enc_major, enc_getlogin


def _to_app_record(raw: dict) -> dict:
    uid = str(raw["uid"])
    return {
        "uid": uid,
        "password": str(raw["pass"]),
        "account_id": str(raw.get("ingame_id") or ""),
        "name": str(raw.get("name") or ""),
        "region": str(raw.get("region") or "BD").upper(),
        "date_created": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "open_id": str(raw.get("open_id") or ""),
        "jwt_token": str(raw.get("jwt") or ""),
        "token": str(raw.get("jwt") or ""),
        "server_url": str(raw.get("game_url") or ""),
        "functional_addrs": str(raw.get("functional_addrs") or "202.81.106.94:39699"),
        "informational_addrs": str(raw.get("informational_addrs") or "202.81.106.13:39801"),
        "access_token": str(raw.get("access_token") or ""),
        "server_time": int(raw.get("server_time") or time.time()),
        "aes_ak": str(raw.get("aes_ak") or guest_creator.AES_KEY.hex()),
        "iv_i": str(raw.get("iv_i") or guest_creator.AES_IV.hex()),
        "client_version": str(raw.get("client_version") or major_login_profile.client_version_for_region(raw.get("region", "BD"))),
        "release_version": str(raw.get("rel_ver") or Config.RELEASE_VER),
        "activation": True,
        "activated": True,
        "status": "ACTIVE",
        "level": int(raw.get("level") or 2),
        "exp": int(raw.get("exp") or 48),
    }


class AccountGenerator:
    @classmethod
    def create_one(
        cls, region: str = "BD", prefix: str = "OPPY",
        session=None, custom_password: Optional[str] = None,
        output_filename: Optional[str] = None, active_mode: bool = True,
    ) -> Optional[Dict[str, Any]]:
        reg = str(region or "BD").upper()
        vc = guest_creator.check_version(reg)
        res = guest_creator.register_one(region=reg, vc=vc, name_prefix=prefix)
        if not isinstance(res, dict):
            return None
        if active_mode:
            s = guest_creator._make_session()
            try:
                b_ok, _ = guest_creator.claim_starter_bundle(s, res["jwt"], res["game_url"], rel_ver=res.get("rel_ver", Config.RELEASE_VER))
                if b_ok:
                    guest_creator._mark_skill_equipped(res["uid"])
            finally:
                s.close()
        rec = _to_app_record(res)
        rot = {}
        if DEVICE_ROTATION_FILE.exists():
            try:
                rot = json.loads(DEVICE_ROTATION_FILE.read_text(encoding="utf-8"))
            except Exception:
                rot = {}
        d_entry = rot.get(hashlib.sha256(str(rec["uid"]).encode("utf-8")).hexdigest())
        if isinstance(d_entry, dict):
            _sync_device_file(rec["uid"], d_entry)
        _save_account_record(rec, output_filename)
        return rec

    @classmethod
    def generate_batch(
        cls, count: int = 4, region: str = "BD", prefix: str = "OPPY",
        active_mode: bool = True, callback=None, clan_id: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        cb_lock = threading.Lock()

        def _emit(msg: str) -> None:
            if callback:
                with cb_lock:
                    callback(msg)

        reg = str(region or "BD").upper()
        clan_clean = str(clan_id or "").strip()
        clan_arg = clan_clean if (clan_clean.isdigit() and int(clan_clean) > 0) else None
        _emit(f"Initializing Mobile OB56 Guest Generation ({count} accounts, Region: {reg})...")
        raw_list = guest_creator.generate_batch(
            count=max(1, int(count)),
            name_prefix=prefix,
            region=reg,
            store_path=guest_creator.ACCS_PATH,
            clan_id=clan_arg,
            post_actions={"c_bundle": bool(active_mode)},
        )
        results: list[dict] = []
        for idx, r in enumerate(raw_list or [], 1):
            rec = _to_app_record(r)
            if r.get("clan_ok"):
                rec["clan_ok"] = True
            rot = {}
            if DEVICE_ROTATION_FILE.exists():
                try:
                    rot = json.loads(DEVICE_ROTATION_FILE.read_text(encoding="utf-8"))
                except Exception:
                    rot = {}
            d_entry = rot.get(hashlib.sha256(str(rec["uid"]).encode("utf-8")).hexdigest())
            if isinstance(d_entry, dict):
                _sync_device_file(rec["uid"], d_entry)
            _save_account_record(rec)
            results.append(rec)
            c_note = f" | Guild {clan_arg}: {r.get('clan_detail') or ('ok' if r.get('clan_ok') else 'pending')}" if clan_arg else ""
            _emit(f"[OK] [{idx}/{count}] {rec['name']} | UID: {rec['uid']} | Active Mobile{c_note}")
        _emit(f"Generated {len(results)}/{count} mobile accounts successfully.")
        return results
