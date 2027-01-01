"""OB56 authentication, token cache, guild join, and profile helpers."""
from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
os.environ.setdefault("PROTOCOL_BUFFERS_PYTHON_IMPLEMENTATION", "python")
from pathlib import Path
import random
import socket
import ssl
import struct
import tempfile
import threading
import time
from typing import Any
from urllib.parse import urlparse

import aiohttp
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad
import httpx
from protobuf_decoder.protobuf_decoder import Parser

import ggp_minter
import oppy_guest as guest_creator
from guest_generator import build_login_and_data_payloads
import major_login_profile
import oppy_shield
import reqClan_pb2
import token_cache_policy

OPPY_CREDIT = "MR. OPPY"
ROOT = Path(__file__).resolve().parent
TOKEN_CACHE_FILE = str(ROOT / "token_cache.json")
DEVICE_ROTATION_FILE = ROOT / "device_rotation.json"
TOKEN_CACHE_TTL = 21600

AES_KEY, AES_IV, HEX_KEY = oppy_shield.unlock_secrets("oppy_core")

REGION_CLIENT_URLS = {
    "IND": "https://clientbp.freefireind.in",
    "BR": "https://client.us.freefiremobile.com",
    "US": "https://client.us.freefiremobile.com",
    "NA": "https://client.us.freefiremobile.com",
    "SAC": "https://client.us.freefiremobile.com",
}

client = httpx.AsyncClient(verify=False, timeout=15.0)
_CACHE_LOCK = threading.RLock()
_VER_CACHE: dict[str, tuple[tuple[str, str, str], float]] = {}
account_credentials: dict[str, dict[str, Any]] = {}


def _get_region_url(region: str = "BD") -> str:
    return REGION_CLIENT_URLS.get(str(region or "BD").upper(), "https://clientbp.ppmainecoonghj.com")


def _normalize_server_url(url: str | None, region: str = "BD") -> str:
    reg = str(region or "BD").upper()
    u = str(url or "").strip().rstrip("/")
    if reg == "IND":
        if not u or "client.ind.freefiremobile.com" in u or "ppmainecoonghj.com" in u:
            return "https://clientbp.freefireind.in"
    if not u:
        return _get_region_url(reg)
    if not u.startswith(("http://", "https://")):
        u = "https://" + u
    return u.rstrip("/")


def _get_region_from_jwt(jwt_token: str) -> str:
    try:
        parts = str(jwt_token).split(".")
        if len(parts) == 3:
            padded = parts[1] + "=" * (-len(parts[1]) % 4)
            claims = json.loads(base64.urlsafe_b64decode(padded))
            reg = claims.get("lock_region") or claims.get("region")
            if reg:
                return str(reg).upper()
    except Exception:
        pass
    return "BD"


def _json_serializer(obj: Any) -> Any:
    if isinstance(obj, (bytes, bytearray)):
        return {"__bytes_hex__": bytes(obj).hex()}
    raise TypeError(f"Object of type {type(obj).__name__} is not JSON serializable")


def _load_token_cache() -> dict[str, Any]:
    with _CACHE_LOCK:
        p = Path(TOKEN_CACHE_FILE)
        if not p.exists():
            return {}
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except Exception:
            return {}


def _save_token_cache(cache: dict[str, Any]) -> None:
    with _CACHE_LOCK:
        tmp = None
        try:
            directory = os.path.dirname(os.path.abspath(TOKEN_CACHE_FILE))
            with tempfile.NamedTemporaryFile(
                mode="w", encoding="utf-8", dir=directory,
                prefix=".token_cache-", suffix=".tmp", delete=False,
            ) as fh:
                tmp = fh.name
                json.dump(cache, fh, indent=2, default=_json_serializer)
            os.replace(tmp, TOKEN_CACHE_FILE)
            tmp = None
        except Exception:
            pass
        finally:
            if tmp is not None:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass


def _rehydrate_bytes(entry: dict[str, Any]) -> dict[str, Any]:
    out = dict(entry)
    for field in ("aes_ak", "iv_i", "login_payload_data"):
        val = out.get(field)
        if isinstance(val, dict) and "__bytes_hex__" in val:
            try:
                out[field] = bytes.fromhex(val["__bytes_hex__"])
            except ValueError:
                pass
        elif isinstance(val, str) and field in ("aes_ak", "iv_i"):
            try:
                out[field] = bytes.fromhex(val)
            except ValueError:
                pass
        elif isinstance(val, bytearray):
            out[field] = bytes(val)
    return out


def cache_get(uid: str) -> dict[str, Any] | None:
    raw = _load_token_cache().get(str(uid))
    if not isinstance(raw, dict):
        return None
    entry = _rehydrate_bytes(raw)
    if not token_cache_policy.valid_session(entry, time.time(), TOKEN_CACHE_TTL):
        return None
    return entry


def cache_set(uid: str, data: dict[str, Any]) -> None:
    cache = _load_token_cache()
    e = dict(data)
    e.pop("_cache_hit", None)
    e["cached_at"] = time.time()
    cache[str(uid)] = e
    _save_token_cache(cache)


def cache_invalidate(uid: str) -> None:
    cache = _load_token_cache()
    if str(uid) in cache:
        del cache[str(uid)]
        _save_token_cache(cache)


def _cached_login_compatible(
    entry: dict[str, Any], region: str, *, uid: str | None = None,
    password: str | None = None, access_token: str | None = None,
    device_id: str | None = None, device_profile: dict | None = None,
    reported_ip: str | None = None,
) -> bool:
    del device_profile, reported_ip
    if not token_cache_policy.valid_session(entry, time.time(), TOKEN_CACHE_TTL):
        return False
    if not entry.get("mobile_payload"):
        return False
    if entry.get("payload_version") != major_login_profile.PAYLOAD_VERSION:
        return False
    if device_id is not None and entry.get("device_id") and entry.get("device_id") != device_id:
        return False
    return token_cache_policy.matches_login(
        entry,
        region=str(region or "BD"),
        client_version=major_login_profile.client_version_for_region(region),
        ind_profile=major_login_profile.PROFILE_ID,
        ind_release=major_login_profile.RELEASE_VERSION,
        uid=uid,
        password=password,
        access_token=access_token,
    )


def _update_cache_profile(data: dict[str, Any], level: int | None, exp: int | None,
                          honor_score: int | None = None, br_rank: int | None = None) -> None:
    try:
        keys: list[str] = []
        if data.get("auth_uid"):
            keys.append(str(data["auth_uid"]))
        if data.get("auth_token"):
            keys.append(f"tok_{str(data['auth_token'])[:20]}")
        if not keys:
            return
        cache = _load_token_cache()
        changed = False
        for k in keys:
            if k in cache and isinstance(cache[k], dict):
                if level is not None:
                    cache[k]["level"] = level
                if exp is not None:
                    cache[k]["exp"] = exp
                if honor_score is not None:
                    cache[k]["honor_score"] = honor_score
                if br_rank is not None:
                    cache[k]["br_rank"] = br_rank
                changed = True
        if changed:
            _save_token_cache(cache)
    except Exception:
        pass


def _decode_varint(buf: bytes, pos: int) -> tuple[int | None, int]:
    val = 0
    shift = 0
    while pos < len(buf):
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            return val, pos
        shift += 7
    return None, pos


def _decode_protobuf_dict(buf: bytes) -> dict[str, Any] | None:
    try:
        parsed = Parser().parse(buf.hex())
        out: dict[str, Any] = {}
        for item in parsed.results:
            k = str(item.field)
            if item.wire_type == "length_delimited":
                if hasattr(item.data, "results"):
                    sub: dict[str, Any] = {}
                    for s in item.data.results:
                        sub[str(s.field)] = {"data": getattr(s.data, "value", s.data) if not hasattr(s.data, "results") else s.data}
                    out[k] = {"data": sub}
                else:
                    out[k] = {"data": getattr(item.data, "value", item.data)}
            else:
                out[k] = {"data": getattr(item.data, "value", item.data)}
        return out
    except Exception:
        return None


def _decode_protobuf_raw(buf: bytes) -> dict[int, Any]:
    out: dict[int, Any] = {}
    pos = 0
    n = len(buf)
    while pos < n:
        tag, pos = _decode_varint(buf, pos)
        if tag is None:
            break
        fn, wt = tag >> 3, tag & 7
        if wt == 0:
            v, pos = _decode_varint(buf, pos)
            if v is not None:
                out[fn] = v
        elif wt == 2:
            ln, pos = _decode_varint(buf, pos)
            if ln is None or pos + ln > n:
                break
            chunk = buf[pos:pos + ln]
            pos += ln
            nested = _decode_protobuf_raw(chunk)
            if nested:
                out[fn] = nested
            else:
                try:
                    out[fn] = chunk.decode("utf-8")
                except UnicodeDecodeError:
                    out[fn] = chunk
        elif wt == 1:
            pos += 8
        elif wt == 5:
            pos += 4
        else:
            break
    return out


def _extract_raw_key_iv(resp_bytes: bytes, offset: int = 0) -> tuple[bytes, bytes]:
    try:
        buf = resp_bytes[offset:]
        pos = 0
        raw_fields: dict[int, bytes] = {}
        while pos < len(buf):
            tag, pos = _decode_varint(buf, pos)
            if tag is None:
                break
            fn, wt = tag >> 3, tag & 7
            if wt == 0:
                _, pos = _decode_varint(buf, pos)
            elif wt == 2:
                ln, pos = _decode_varint(buf, pos)
                if ln is None or pos + ln > len(buf):
                    break
                raw_fields[fn] = buf[pos:pos + ln]
                pos += ln
            elif wt == 1:
                pos += 8
            elif wt == 5:
                pos += 4
            else:
                break
        for kf, vf in ((22, 23), (24, 25), (6, 7)):
            k = raw_fields.get(kf)
            v = raw_fields.get(vf)
            if isinstance(k, (bytes, bytearray)) and len(k) == 16 and isinstance(v, (bytes, bytearray)) and len(v) == 16:
                return bytes(k), bytes(v)
    except Exception:
        pass
    return AES_KEY, AES_IV


_DEVICE_MEM_CACHE: dict[str, dict[str, Any]] = {}


async def _get_version_config_cached(region: str = "BD") -> tuple[str, str, str]:
    reg = str(region or "BD").strip().upper()
    cached = _VER_CACHE.get(reg)
    if cached and (time.time() - cached[1]) < 7200.0:
        return cached[0]
    is_ind = reg in ("IND", "IN")
    ver_host = "https://version.freefireind.in/live/ver.php" if is_ind else "https://version.ggwhitehawk.com/live/ver.php"
    q_ver = "2.135.8" if is_ind else "1.135.8"
    lang = "hi" if is_ind else ("en" if reg in ("BD", "SG", "US", "EUROPE") else guest_creator.REGION_LANG_MAP.get(reg, "en"))
    ch = "android_max" if is_ind else "android"
    def_cv = major_login_profile.client_version_for_region(reg)
    ver_hdrs = {
        "User-Agent": "UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)",
        "Accept": "*/*",
        "X-GA-SV": str(int(time.time())),
        "X-Unity-Version": "2018.4.12f1",
    }
    try:
        r = await client.get(
            f"{ver_host}?version={q_ver}&lang={lang}&device=android&channel={ch}"
            f"&appstore=googleplay&region={reg}&release_version=OB56&whitelist_version=1.9.0&whitelist_sp_version=1.0.0"
            "&device_name=Xiaomi%20M2012K11AG&device_CPU=ARM64%20FP%20ASIMD%20AES&device_GPU=Adreno%20%28TM%29%20650&device_mem=7634",
            headers=ver_hdrs,
        )
        if r.status_code == 200:
            d = r.json()
            rel = str(d.get("latest_release_version") or "OB56")
            cv = str(d.get("remote_version") or def_cv)
            su = str(d.get("server_url") or "https://loginbp.ppmainecoonghj.com/")
            gops = [u.strip().rstrip("/") for u in str(d.get("gop_url") or "").split(";") if u.strip()]
            guest_creator._VER_META_CACHE[reg] = {
                "mmsdk_base": gops[1] if len(gops) > 1 else guest_creator.FALLBACK_MMSDK_BASE,
                "vercfg_sign": str(d.get("vercfg_sign") or ""),
                "cdn_url": str(d.get("cdn_url") or ""),
                "abhotupdate_cdn_url": str(d.get("abhotupdate_cdn_url") or ""),
            }
            val = (rel, cv, su)
            _VER_CACHE[reg] = (val, time.time())
            return val
    except Exception:
        pass
    return ("OB56", def_cv, "https://loginbp.ppmainecoonghj.com/")


def _get_device_for_uid(uid: str, region: str = "BD", device_meta: dict | None = None) -> dict[str, Any]:
    if isinstance(device_meta, dict) and device_meta.get("device_id"):
        return dict(device_meta)
    key = hashlib.sha256(str(uid).encode("utf-8")).hexdigest()
    mem = _DEVICE_MEM_CACHE.get(key)
    if isinstance(mem, dict) and mem.get("device_id"):
        return dict(mem)
    if DEVICE_ROTATION_FILE.exists():
        try:
            rot = json.loads(DEVICE_ROTATION_FILE.read_text(encoding="utf-8"))
            if isinstance(rot, dict) and isinstance(rot.get(key), dict) and rot[key].get("device_id"):
                _DEVICE_MEM_CACHE[key] = dict(rot[key])
                return dict(rot[key])
        except Exception:
            pass
    from device_profiles import build_device_identity
    built = build_device_identity(region)
    _DEVICE_MEM_CACHE[key] = dict(built)
    return built


async def _gl_major_login(payload: bytes, login_url: str, release_version: str) -> Any:
    url = f"{login_url.rstrip('/')}/MajorLogin"
    host = login_url.replace("https://", "").replace("http://", "").split("/")[0] or "loginbp.ppmainecoonghj.com"
    hdrs = {
        "User-Agent": "UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)",
        "Accept": "*/*",
        "Accept-Encoding": "deflate, gzip",
        "Authorization": "Bearer ",
        "X-GA": "v1 1",
        "X-GA-SV": str(int(time.time())),
        "ReleaseVersion": release_version,
        "Content-Type": "application/x-www-form-urlencoded",
        "X-Unity-Version": "2018.4.12f1",
        "Host": host,
    }
    ban_status = {2, 3, 8, 9, 10, 14, 15}
    ban_words = ("protection bypass", "ban", "suspend", "frozen", "freeze", "terminated", "block", "disabled", "restricted")
    try:
        def _post_ml():
            return guest_creator._make_session().post(url, headers=hdrs, data=payload, timeout=15, verify=False)
        r = await asyncio.to_thread(_post_ml)
        if r.status_code != 200:
            return None
        resp_bytes = r.content
        low_raw = resp_bytes.decode("latin1", errors="ignore").lower()
        if any(w in low_raw for w in ("protection bypass", "suspended", "account banned")):
            return "BANNED"
        best = None
        best_score = -1
        best_off = 0
        for off in (0, 64, 48, 32, 80, 16, 128, 8, 96, 60, 56, 40, 24, 20):
            if off >= len(resp_bytes):
                continue
            cand = _decode_protobuf_dict(resp_bytes[off:])
            if not cand:
                continue
            keys = set(cand.keys())
            has_jwt = "8" in keys
            has_url = "10" in keys
            if not has_jwt:
                st = cand.get("2", {}).get("data") if isinstance(cand.get("2"), dict) else cand.get("2")
                msg = cand.get("5", {}).get("data") if isinstance(cand.get("5"), dict) else cand.get("5")
                if st in ban_status or (msg and any(w in str(msg).lower() for w in ban_words)):
                    return "BANNED"
            score = len(cand) + (100 if has_jwt else 0) + (50 if has_url else 0)
            if score > best_score:
                best = cand
                best_score = score
                best_off = off
            if has_jwt and has_url:
                break
        if best:
            ak, iv = _extract_raw_key_iv(resp_bytes, best_off)
            best["__AES_AK__"] = ak
            best["__IV_I__"] = iv
        return best
    except Exception:
        return None


async def _gl_get_login_data(payload: bytes, jwt_token: str, server_url: str, release_version: str) -> dict[str, Any] | None:
    base = _normalize_server_url(server_url)
    url = f"{base}/GetLoginData"
    host = base.replace("https://", "").replace("http://", "").split("/")[0] or "clientbp.ppmainecoonghj.com"
    hdrs = {
        "User-Agent": "UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)",
        "Accept": "*/*",
        "Accept-Encoding": "deflate, gzip",
        "Authorization": f"Bearer {jwt_token}",
        "X-GA": "v1 1",
        "X-GA-SV": str(int(time.time())),
        "ReleaseVersion": release_version,
        "Content-Type": "application/x-www-form-urlencoded",
        "X-Unity-Version": "2018.4.12f1",
        "Host": host,
    }
    try:
        def _post_gld():
            return guest_creator._make_session().post(url, headers=hdrs, data=payload, timeout=15, verify=False)
        r = await asyncio.to_thread(_post_gld)
        if r.status_code != 200 or not r.content:
            return None
        for off in (0, 64, 48, 32, 80, 16, 128, 8):
            if off >= len(r.content):
                continue
            d = _decode_protobuf_dict(r.content[off:])
            if d and ("14" in d or "32" in d or "4" in d):
                return d
    except Exception:
        pass
    return None


async def _login_with_access_token(
    *, access_token: str, open_id: str, platform: int, region: str,
    dev: dict[str, Any], uid: str = "", password: str = "", auth_type: str = "guest",
) -> dict[str, Any] | str | None:
    reg_norm = str(region or "BD").strip().upper()
    release_v, app_version, login_url = await _get_version_config_cached(reg_norm)
    ml_blob, _ = await ggp_minter.async_mint_login_blobs()
    entry = dict(dev) if isinstance(dev, dict) and dev.get("device_id") else _get_device_for_uid(str(uid or open_id), reg_norm)
    profile = guest_creator.PROFILES.get(entry.get("profile_id", ""), next(iter(guest_creator.PROFILES.values())))
    lang_code = "en" if reg_norm in ("BD", "SG", "US", "EUROPE") else guest_creator.REGION_LANG_MAP.get(reg_norm, "en")
    ver_meta = guest_creator._VER_META_CACHE.get(reg_norm)
    major_fields = major_login_profile.build_fields(
        open_id, access_token,
        device_id=entry["device_id"],
        reported_ip=entry["reported_ip"],
        platform=str(platform or 4),
        device_profile=profile,
        device_meta=entry,
        event_time=guest_creator._fast_time_str(),
        lang=lang_code,
        region=reg_norm,
        client_version=app_version,
        include_login_data_fields=False,
        ver_meta=ver_meta,
        field_108=ml_blob,
    )
    raw_ml = major_login_profile.serialize(major_fields)
    major_payload = guest_creator._encrypt_bytes(raw_ml)

    res_json = await _gl_major_login(major_payload, login_url, release_v)
    if res_json == "BANNED":
        return "BANNED"
    if not res_json:
        return None

    def _gd(rj: dict[str, Any], k: int) -> Any:
        v = rj.get(str(k))
        if isinstance(v, dict) and "data" in v:
            return v["data"]
        if k in rj and not isinstance(rj[k], dict):
            return rj[k]
        return None

    jwt_token = _gd(res_json, 8)
    if not jwt_token:
        return None
    region_res = str(_gd(res_json, 2) or _get_region_from_jwt(jwt_token) or reg_norm).upper()
    server_url_raw = _normalize_server_url(_gd(res_json, 10), region_res)
    account_id = _gd(res_json, 1)
    server_time = _gd(res_json, 21)
    ml_city_raw = _gd(res_json, 19)
    ml_state_raw = _gd(res_json, 20)
    ml_city = ml_city_raw.decode("utf-8", "ignore") if isinstance(ml_city_raw, (bytes, bytearray)) else (str(ml_city_raw) if ml_city_raw is not None else "")
    ml_state = ml_state_raw.decode("utf-8", "ignore") if isinstance(ml_state_raw, (bytes, bytearray)) else (str(ml_state_raw) if ml_state_raw is not None else "")
    city_val = ml_city or str(entry.get("city") or "Dhaka")
    state_val = ml_state or str(entry.get("state") or "C")
    raw_gld = raw_ml + guest_creator._build_proto({90: city_val, 91: state_val, 99: "0", 103: 1})
    login_payload = guest_creator._encrypt_bytes(raw_gld)
    aes_ak = res_json.get("__AES_AK__") or AES_KEY
    iv_i = res_json.get("__IV_I__") or AES_IV

    ld_res = await _gl_get_login_data(login_payload, jwt_token, server_url_raw, release_v)

    def _gf(k: int, default: Any = None) -> Any:
        if not ld_res:
            return default
        v = ld_res.get(str(k))
        if isinstance(v, dict) and "data" in v:
            return v["data"]
        return v if v is not None else default

    nickname = _gf(4) or f"OPPY_{str(uid or open_id)[-6:]}"
    level = int(_gf(6, 1) or 1)
    exp = int(_gf(7, 0) or 0)
    likes = int(_gf(8, 0) or 0)
    func_addrs = str(_gf(14) or "202.81.106.94:39699")
    info_addrs = str(_gf(32) or "202.81.106.13:39801")
    client_ver = major_login_profile.client_version_for_region(region_res)
    client_vcode = major_login_profile.version_code_for_region(region_res)

    account_data: dict[str, Any] = {
        "uid": str(uid or account_id or ""),
        "account_id": str(account_id or uid or ""),
        "nickname": nickname,
        "region": region_res,
        "level": level,
        "exp": exp,
        "likes": likes,
        "open_id": open_id,
        "token": jwt_token,
        "server_url": server_url_raw,
        "url": server_url_raw,
        "functional_addrs": func_addrs,
        "informational_addrs": info_addrs,
        "access_token": access_token,
        "aes_ak": aes_ak,
        "iv_i": iv_i,
        "server_time": int(server_time) if (server_time and str(server_time).isdigit()) else int(time.time()),
        "client_version": client_ver,
        "client_version_code": client_vcode,
        "release_version": str(release_v or "OB56"),
        "major_login_profile": major_login_profile.PROFILE_ID,
        "payload_version": major_login_profile.PAYLOAD_VERSION,
        "mobile_payload": True,
        "login_payload_data": login_payload,
        "device_id": dev.get("device_id", ""),
        "auth_type": auth_type,
        "auth_uid": str(uid or ""),
        "auth_password": str(password or ""),
        "auth_token": access_token if auth_type == "token" else "",
    }
    cache_key = str(uid) if uid else f"tok_{access_token[:20]}"
    cache_set(cache_key, account_data)
    account_credentials[str(account_data["account_id"])] = account_data
    if uid:
        account_credentials[str(uid)] = account_data
    return account_data


async def process_account_uid_pass(
    uid: str, password: str, region: str = "BD", *,
    device_id: str | None = None, device_profile: dict | None = None,
    reported_ip: str | None = None, force_fresh: bool = False,
    device_meta: dict | None = None,
) -> dict[str, Any] | None:
    del reported_ip
    uid_str = str(uid)
    reg = str(region or "BD").upper()
    if not force_fresh:
        cached = cache_get(uid_str)
        if cached and _cached_login_compatible(
            cached, reg, uid=uid_str, password=password,
            device_id=device_id, device_profile=device_profile,
        ):
            out = dict(cached)
            out["_cache_hit"] = True
            return out

    await _get_version_config_cached(reg)
    dev = _get_device_for_uid(uid_str, reg, device_meta=device_meta)
    profile = guest_creator.PROFILES.get(dev.get("profile_id", ""), next(iter(guest_creator.PROFILES.values())))
    if isinstance(device_profile, dict) and device_profile.get("model"):
        profile = device_profile
    appv_msdk = "2.135.1" if reg in ("IND", "IN") else "1.135.1"
    ua_msdk = guest_creator._random_ua(reg, appv_msdk, device_profile=profile)
    mmsdk_base = str((guest_creator._VER_META_CACHE.get(reg) or {}).get("mmsdk_base") or guest_creator.FALLBACK_MMSDK_BASE)
    mmsdk_dev_id = await asyncio.to_thread(
        lambda: guest_creator._register_mmsdk_device_id(guest_creator._make_session(), mmsdk_base, ua_msdk, dev, profile)
        or str(dev.get("mmsdk_device_id") or "")
    )
    api_base = guest_creator.FALLBACK_API_BASE.rstrip("/")
    api_host = api_base.replace("https://", "").replace("http://", "").split("/")[0]
    uid_val: int | str = int(uid_str) if uid_str.isdigit() else uid_str
    tok_payload = json.dumps(
        {
            "client_id": 100067,
            "client_secret": HEX_KEY,
            "client_type": 2,
            "device_id": mmsdk_dev_id,
            "password": password,
            "response_type": "token",
            "uid": uid_val,
        },
        separators=(",", ":"),
    )
    hdrs_grant = dict(guest_creator.REG_HEADERS)
    hdrs_grant["Host"] = api_host
    hdrs_grant["User-Agent"] = ua_msdk
    hdrs_grant["Authorization"] = f"Signature {guest_creator._gen_signature(tok_payload)}"

    open_id = access_token = None
    platform = 4
    ban_codes = {1013, 1014, 1015, 10013, 10014, 10015, 4026531857}
    ban_words = ("ban", "suspend", "frozen", "freeze", "terminated", "blocked", "disabled", "restricted")
    for attempt in range(4):
        try:
            resp = await client.post(f"{api_base}/api/v2/oauth/guest/token:grant", headers=hdrs_grant, content=tok_payload)
            if resp.status_code == 403:
                return None
            if resp.status_code == 200:
                rj = resp.json()
                rdata = rj.get("data") if isinstance(rj.get("data"), dict) else rj
                open_id = rdata.get("open_id")
                access_token = rdata.get("access_token")
                platform = int(rdata.get("platform", 4) or 4)
                if open_id and access_token:
                    break
                ec = rj.get("error_code") or rj.get("code") or rdata.get("error_code")
                em = str(rj.get("error_message") or rj.get("msg") or rj.get("error") or "").lower()
                if ec in ban_codes or any(w in em for w in ban_words):
                    return None
            if resp.status_code == 429:
                await asyncio.sleep(1.5 * (attempt + 1))
                continue
        except Exception:
            pass
        await asyncio.sleep(0.4)

    if not (open_id and access_token):
        return None

    res = await _login_with_access_token(
        access_token=access_token, open_id=open_id, platform=platform,
        region=reg, dev=dev, uid=uid_str, password=password, auth_type="guest",
    )
    if res == "BANNED" or not isinstance(res, dict):
        return None
    return res


async def process_account_token(
    access_token: str, region: str = "BD", *,
    device_id: str | None = None, device_profile: dict | None = None,
    reported_ip: str | None = None, force_fresh: bool = False,
    device_meta: dict | None = None,
) -> dict[str, Any] | None:
    del reported_ip
    reg = str(region or "BD").upper()
    cache_key = f"tok_{str(access_token)[:20]}"
    if not force_fresh:
        cached = cache_get(cache_key)
        if cached and _cached_login_compatible(
            cached, reg, access_token=access_token,
            device_id=device_id, device_profile=device_profile,
        ):
            out = dict(cached)
            out["_cache_hit"] = True
            return out

    api_base = guest_creator.FALLBACK_API_BASE.rstrip("/")
    open_id = None
    platform = 4
    try:
        r = await client.get(f"{api_base}/oauth/token/inspect?token={access_token}")
        if r.status_code == 200:
            jd = r.json()
            open_id = jd.get("open_id") or (jd.get("data") or {}).get("open_id")
            platform = int(jd.get("platform") or (jd.get("data") or {}).get("platform") or 4)
    except Exception:
        pass
    if not open_id:
        return None
    dev = _get_device_for_uid(str(open_id), reg, device_meta=device_meta)
    res = await _login_with_access_token(
        access_token=access_token, open_id=open_id, platform=platform,
        region=reg, dev=dev, uid="", password="", auth_type="token",
    )
    if res == "BANNED" or not isinstance(res, dict):
        return None
    return res


def _create_clan_payload(clan_id: int | str) -> bytes | None:
    try:
        msg = reqClan_pb2.MyMessage()
        msg.field_1 = int(clan_id)
        return AES.new(AES_KEY, AES.MODE_CBC, AES_IV).encrypt(pad(msg.SerializeToString(), AES.block_size))
    except Exception:
        return None


async def join_clan(
    jwt_token: str, clan_id: int | str, *,
    server_url: str | None = None, release_version: str = "OB56",
    return_detail: bool = False,
):
    try:
        region = _get_region_from_jwt(jwt_token)
        base_url = _normalize_server_url(server_url, region)
        host = urlparse(base_url).netloc or base_url.replace("https://", "").replace("http://", "").split("/")[0]
        payload = _create_clan_payload(clan_id)
        if not payload:
            return (False, "invalid clan payload") if return_detail else False
        hdrs = {
            "User-Agent": "UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)",
            "Accept": "*/*",
            "Accept-Encoding": "deflate, gzip",
            "Authorization": f"Bearer {jwt_token}",
            "X-GA": "v1 1",
            "X-GA-SV": str(int(time.time())),
            "ReleaseVersion": str(release_version or "OB56"),
            "Content-Type": "application/x-www-form-urlencoded",
            "X-Unity-Version": "2018.4.12f1",
            "X-Region": region,
            "Host": host,
            "Connection": "Keep-Alive",
        }
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=15)) as s:
            async with s.post(f"{base_url}/RequestJoinClan", headers=hdrs, data=payload, ssl=ctx) as r:
                body = await r.read()
                if r.status == 200:
                    return (True, "request accepted") if return_detail else True
                detail = f"HTTP {r.status}"
                if body and len(body) <= 120:
                    txt = body.decode("utf-8", errors="ignore").strip()
                    if txt and all(31 < ord(ch) < 127 for ch in txt):
                        detail = f"HTTP {r.status}: {txt}"
                return (False, detail) if return_detail else False
    except Exception as exc:
        return (False, type(exc).__name__) if return_detail else False


async def get_player_personal_show(
    target_uid: int | str, jwt_token: str, server_url: str,
    release_version: str = "OB56",
) -> dict[int, Any] | None:
    base = _normalize_server_url(server_url)
    url = f"{base}/GetPlayerPersonalShow"
    req_pb = guest_creator._build_proto({1: int(target_uid)})
    payload = AES.new(AES_KEY, AES.MODE_CBC, AES_IV).encrypt(pad(req_pb, AES.block_size))
    hdrs = {
        "authorization": f"Bearer {jwt_token}",
        "host": base.replace("https://", "").replace("http://", "").split("/")[0],
        "x-ga": "v1 1",
        "x-ga-sv": str(int(time.time())),
        "content-type": "application/x-www-form-urlencoded",
        "releaseversion": str(release_version or "OB56"),
        "user-agent": "UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)",
        "accept": "*/*",
        "accept-encoding": "deflate, gzip",
        "x-unity-version": "2018.4.12f1",
    }
    try:
        r = await client.post(url, headers=hdrs, content=payload)
        if r.status_code != 200 or not r.content:
            return None
        for off in (0, 64, 48, 32, 16):
            if off >= len(r.content):
                continue
            d = _decode_protobuf_raw(r.content[off:])
            if d and (1 in d or 11 in d):
                return d
        return _decode_protobuf_raw(r.content)
    except Exception:
        return None


async def refresh_account_profile(ad_or_uid: dict[str, Any] | str) -> dict[str, Any] | None:
    try:
        if isinstance(ad_or_uid, str):
            ad = account_credentials.get(str(ad_or_uid))
        else:
            ad = ad_or_uid
        if not ad:
            return None
        token = ad.get("token")
        acc_id = ad.get("account_id")
        srv = ad.get("server_url")
        rel = ad.get("release_version") or "OB56"
        if not (token and acc_id and srv):
            return None
        data = await get_player_personal_show(int(acc_id), token, srv, rel)
        if not isinstance(data, dict):
            return None
        pd = data.get(1, {}) if isinstance(data.get(1), dict) else {}
        credit = data.get(11, {}) if isinstance(data.get(11), dict) else {}
        nickname = pd.get(3)
        lvl = pd.get(6)
        exp = pd.get(7)
        br_rank_raw = pd.get(15)
        honor_raw = credit.get(1)
        exp_i = int(exp) if exp is not None else int(ad.get("exp", 0) or 0)
        lvl_i = int(lvl) if lvl is not None else int(ad.get("level", 1) or 1)
        honor_score = int(honor_raw) if honor_raw is not None else None
        br_rank = int(br_rank_raw) if br_rank_raw is not None else None
        _update_cache_profile(ad, lvl_i, exp_i, honor_score=honor_score, br_rank=br_rank)
        ad["level"] = lvl_i
        ad["exp"] = exp_i
        if honor_score is not None:
            ad["honor_score"] = honor_score
        if br_rank is not None:
            ad["br_rank"] = br_rank
        if isinstance(nickname, str) and nickname:
            ad["nickname"] = nickname
        return {"level": lvl_i, "exp": exp_i, "honor_score": honor_score, "br_rank": br_rank, "nickname": ad.get("nickname")}
    except Exception:
        return None
