"""Live Garena Free Fire guild info & glory tracker (GetClanMainPageInfo / GetClanMembers)."""
from __future__ import annotations

import json
import os
import time
from datetime import datetime
from pathlib import Path
from typing import Any

import httpx
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad

import oppy_core as oppy
import shared_accounts

ROOT = Path(__file__).resolve().parent
CLAN_HISTORY_FILE = ROOT / "clan_history.json"
CLAN_TRACKER_FILE = ROOT / "clan_tracker.json"
TOKEN_CACHE_FILE = ROOT / "token_cache.json"
_CACHE_TTL_DEFAULT = 18.0
_LIVE_CACHE: dict[str, dict[str, Any]] = {}


def _load_json(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _save_json_atomic(path: Path, data: dict[str, Any]) -> None:
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp, path)


def _read_varint(buf: bytes, pos: int) -> tuple[int, int]:
    val = 0
    shift = 0
    while pos < len(buf):
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            return val, pos
        shift += 7
        if shift > 70:
            raise ValueError("varint too long")
    raise ValueError("truncated varint")


def _parse_wire(buf: bytes) -> dict[int, list[tuple[str, Any]]]:
    """Decode raw protobuf wire bytes into {field_num: [(wire_kind, value), ...]}."""
    out: dict[int, list[tuple[str, Any]]] = {}
    pos = 0
    n = len(buf)
    while pos < n:
        tag, pos = _read_varint(buf, pos)
        fn = tag >> 3
        wt = tag & 0x07
        if fn <= 0:
            raise ValueError("invalid field number")
        if wt == 0:
            val, pos = _read_varint(buf, pos)
            out.setdefault(fn, []).append(("varint", val))
        elif wt == 1:
            if pos + 8 > n:
                raise ValueError("truncated 64-bit field")
            out.setdefault(fn, []).append(("fixed64", int.from_bytes(buf[pos:pos + 8], "little")))
            pos += 8
        elif wt == 2:
            ln, pos = _read_varint(buf, pos)
            if ln < 0 or pos + ln > n:
                raise ValueError("invalid length-delimited field")
            out.setdefault(fn, []).append(("bytes", buf[pos:pos + ln]))
            pos += ln
        elif wt == 5:
            if pos + 4 > n:
                raise ValueError("truncated 32-bit field")
            out.setdefault(fn, []).append(("fixed32", int.from_bytes(buf[pos:pos + 4], "little")))
            pos += 4
        else:
            raise ValueError(f"unsupported wire type {wt}")
    return out


def _first_int(fields: dict[int, list[tuple[str, Any]]], fn: int, default: int = 0) -> int:
    for wt, val in fields.get(fn, ()):
        if wt == "varint":
            return int(val)
    return default


def _first_str(fields: dict[int, list[tuple[str, Any]]], fn: int, default: str = "") -> str:
    for wt, val in fields.get(fn, ()):
        if wt == "bytes":
            try:
                return bytes(val).decode("utf-8", errors="replace").strip("\x00")
            except Exception:
                return default
    return default


def _first_bytes(fields: dict[int, list[tuple[str, Any]]], fn: int) -> bytes | None:
    for wt, val in fields.get(fn, ()):
        if wt == "bytes":
            return bytes(val)
    return None


def _encode_varint(v: int) -> bytes:
    n = int(v)
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        out.append(b | (0x80 if n else 0))
        if not n:
            return bytes(out)


def encode_guild_req(clan_id: int | str) -> bytes:
    """Encode AES-encrypted infoClan.GuildReq{guildId=cid, garena=1}."""
    cid = int(clan_id)
    raw = bytearray()
    for fn, val in ((1, cid), (2, 1)):
        raw.extend(_encode_varint((fn << 3) | 0))
        raw.extend(_encode_varint(val))
    cipher = AES.new(oppy.AES_KEY, AES.MODE_CBC, oppy.AES_IV)
    return cipher.encrypt(pad(bytes(raw), AES.block_size))


def _parse_member_glory_chunk(chunk: bytes) -> dict[str, int]:
    res: dict[str, int] = {}
    top = _parse_wire(chunk)
    for mfn in (2, 1):
        for wt, val in top.get(mfn, ()):
            if wt != "bytes":
                continue
            try:
                mf = _parse_wire(val)
                bi_raw = _first_bytes(mf, 1)
                if not bi_raw:
                    continue
                bi = _parse_wire(bi_raw)
                muid = str(_first_int(bi, 1, 0))
                if not muid or muid == "0":
                    continue
                glory = 0
                for gfn in (10, 13, 11):
                    gv = _first_int(mf, gfn, 0)
                    if gv > 0:
                        glory = gv
                        break
                res[muid] = glory
            except Exception:
                continue
        if res:
            return res
    return res


def extract_member_glory(raw_bytes: bytes) -> dict[str, int]:
    """Decode member weekly/total glory map from /GetClanMembers wire response."""
    if not raw_bytes or len(raw_bytes) < 6:
        return {}
    for off in (0, 64, 48, 32, 16):
        if len(raw_bytes) <= off + 4:
            continue
        try:
            res = _parse_member_glory_chunk(raw_bytes[off:])
            if res:
                return res
        except Exception:
            continue
    return {}


def extract_guild_main_info(
    raw_bytes: bytes,
    cid: str,
    default_region: str = "BD",
) -> tuple[dict[str, Any], dict[str, int]] | None:
    """Decode /GetClanMainPageInfo wire response into summary info & member glory."""
    if not raw_bytes or len(raw_bytes) < 10:
        return None
    for off in (0, 64, 48, 32, 16):
        if len(raw_bytes) <= off + 6:
            continue
        try:
            top = _parse_wire(raw_bytes[off:])
            gi_raw = _first_bytes(top, 1)
            if not gi_raw:
                continue
            gi = _parse_wire(gi_raw)
            parsed_cid = _first_int(gi, 1, 0)
            cname = _first_str(gi, 2, "")
            if not parsed_cid and not cname:
                continue
            info = {
                "clan_id": str(parsed_cid or cid),
                "clan_name": cname or f"Guild {cid}",
                "captain_uid": _first_int(gi, 4, 0),
                "level": max(1, _first_int(gi, 5, 1)),
                "capacity": _first_int(gi, 6, 55) or 55,
                "member_count": _first_int(gi, 7, 0),
                "slogan": _first_str(gi, 12, "") or _first_str(gi, 11, ""),
                "region": (_first_str(gi, 13, "") or default_region or "BD").upper(),
                "honor_points": _first_int(gi, 39, 0),
                "total_glory": _first_int(gi, 36, 0),
                "weekly_glory": _first_int(gi, 37, 0),
                "next_reward_at": _first_int(top, 4, 0),
            }
            m_map = _parse_member_glory_chunk(raw_bytes[off:])
            return info, m_map
        except Exception:
            continue
    return None


def _default_server_url(region: str) -> str:
    fn = getattr(oppy, "_get_region_url", None)
    if callable(fn):
        try:
            return str(fn(region)).rstrip("/")
        except Exception:
            pass
    reg = str(region or "BD").upper()
    if reg == "IND":
        return "https://client.ind.freefiremobile.com"
    if reg == "BR":
        return "https://client.us.freefiremobile.com"
    return "https://clientbp.ggblueshark.com"


def _normalize_url(url: str, region: str) -> str:
    raw = str(url or "").strip()
    if not raw:
        return _default_server_url(region)
    if not raw.startswith(("http://", "https://")):
        raw = "https://" + raw
    return raw.rstrip("/")


def pick_clan_auth_candidates(region: str = "BD") -> list[tuple[str, str, int]]:
    """Collect fresh cached JWT + server_url candidates preferring matching region."""
    reg = str(region or "BD").upper()
    cache = _load_json(TOKEN_CACHE_FILE)
    now = time.time()
    same_reg: list[tuple[str, str, int]] = []
    other_reg: list[tuple[str, str, int]] = []
    seen: set[tuple[str, str]] = set()
    for entry in cache.values():
        if not isinstance(entry, dict):
            continue
        tok = str(entry.get("token") or "").strip()
        if not tok:
            continue
        if not token_cache_fresh(entry, now):
            continue
        ereg = str(entry.get("region") or reg).upper()
        surl = _normalize_url(str(entry.get("server_url") or ""), ereg)
        st = int(entry.get("server_time") or 0)
        key = (tok, surl)
        if key in seen:
            continue
        seen.add(key)
        item = (tok, surl, st)
        if ereg == reg:
            same_reg.append(item)
        else:
            other_reg.append(item)
    return same_reg + other_reg


def token_cache_fresh(entry: dict[str, Any], now: float) -> bool:
    cached_at = entry.get("cached_at")
    if isinstance(cached_at, (int, float)):
        return (now - float(cached_at)) < getattr(oppy, "TOKEN_CACHE_TTL", 21600)
    return bool(entry.get("token"))


def _resolve_weekly_baseline(ch: dict[str, Any], cur_t: int, cur_w: int) -> int:
    init_w = ch.get("initial_weekly_glory")
    if isinstance(init_w, int) and init_w > 0:
        return init_w
    pts = [int(p.get("weekly_glory") or 0) for p in (ch.get("history") or []) if int(p.get("weekly_glory") or 0) > 0]
    if pts:
        return pts[0]
    if isinstance(init_w, int):
        return max(0, init_w)
    return cur_w if cur_w > 0 else 0


def discover_tracked_clans() -> list[tuple[str, str]]:
    """Discover all guild IDs from history, clan_tracker.json, and cached accounts."""
    found: dict[str, str] = {}
    hist = _load_json(CLAN_HISTORY_FILE)
    for cid, ch in hist.items():
        scid = str(cid or "").strip()
        if scid.isdigit() and int(scid) > 0:
            last = ch.get("last_info") if isinstance(ch, dict) else {}
            reg = str((ch.get("region") if isinstance(ch, dict) else "") or (last.get("region") if isinstance(last, dict) else "") or "BD").upper()
            found[scid] = reg

    tracker = _load_json(CLAN_TRACKER_FILE)
    for cid in (tracker.get("clans") or {}).keys():
        scid = str(cid or "").strip()
        if scid.isdigit() and int(scid) > 0:
            found.setdefault(scid, "BD")

    accounts = shared_accounts.load_accounts(str(ROOT / "accs.txt"), preserve_slots=False)
    cache = _load_json(TOKEN_CACHE_FILE)
    for rec in accounts:
        uid = str(rec.get("uid") or "")
        centry = cache.get(uid) if isinstance(cache.get(uid), dict) else {}
        cid = str(centry.get("clan_id") or "").strip()
        if cid.isdigit() and int(cid) > 0:
            found.setdefault(cid, str(rec.get("region") or "BD").upper())

    return sorted(found.items(), key=lambda x: x[0])


def add_watched_guild(clan_id: str, region: str = "BD") -> None:
    """Persist a guild ID so its live glory stays tracked in clan_history.json."""
    cid = str(clan_id or "").strip()
    if not cid.isdigit() or int(cid) <= 0:
        return
    reg = str(region or "BD").upper()
    hist = _load_json(CLAN_HISTORY_FILE)
    ch = hist.setdefault(cid, {
        "initial_total_glory": None,
        "initial_weekly_glory": None,
        "started_at": time.time(),
        "history": [],
        "last_info": {},
    })
    ch["region"] = reg
    _save_json_atomic(CLAN_HISTORY_FILE, hist)


def record_guild_members(clan_id: str, uids: list[str], region: str = "BD") -> None:
    """Associate account UIDs with a guild ID so squad-to-guild mapping persists across refreshes."""
    cid = str(clan_id or "").strip()
    if not cid.isdigit() or int(cid) <= 0:
        return
    clean_uids = [str(u).strip() for u in (uids or []) if str(u).strip()]
    if not clean_uids:
        return
    reg = str(region or "BD").upper()
    hist = _load_json(CLAN_HISTORY_FILE)
    uid_set = set(clean_uids)
    for other_cid, other_entry in list(hist.items()):
        if str(other_cid) == cid or not isinstance(other_entry, dict):
            continue
        prev_assigned = other_entry.get("assigned_uids")
        if isinstance(prev_assigned, list):
            filtered = [str(u).strip() for u in prev_assigned if str(u).strip() and str(u).strip() not in uid_set]
            if len(filtered) != len(prev_assigned):
                other_entry["assigned_uids"] = filtered
    ch = hist.setdefault(cid, {
        "initial_total_glory": None,
        "initial_weekly_glory": None,
        "started_at": time.time(),
        "history": [],
        "last_info": {},
    })
    ch["region"] = reg
    existing = [str(u).strip() for u in (ch.get("assigned_uids") or []) if str(u).strip()]
    seen = set(existing)
    for u in clean_uids:
        if u not in seen:
            seen.add(u)
            existing.append(u)
    ch["assigned_uids"] = existing
    _save_json_atomic(CLAN_HISTORY_FILE, hist)


def reset_guild_baseline(clan_id: str) -> dict[str, Any]:
    """Reset the baseline initial_total_glory/weekly_glory for a tracked guild."""
    cid = str(clan_id or "").strip()
    hist = _load_json(CLAN_HISTORY_FILE)
    ch = hist.get(cid)
    if not isinstance(ch, dict):
        return {"ok": False, "error": "Guild not tracked"}
    last = ch.get("last_info") if isinstance(ch.get("last_info"), dict) else {}
    cur_t = int(last.get("total_glory") or 0)
    cur_w = int(last.get("weekly_glory") or 0)
    ch["initial_total_glory"] = cur_t if cur_t > 0 else None
    ch["initial_weekly_glory"] = cur_w if cur_w > 0 else None
    ch["weekly_baseline_locked"] = cur_w > 0
    mg = ch.get("member_glory") if isinstance(ch.get("member_glory"), dict) else {}
    ch["initial_member_glory"] = {str(k): int(v) for k, v in mg.items()}
    _save_json_atomic(CLAN_HISTORY_FILE, hist)
    _LIVE_CACHE.pop(cid, None)
    return {"ok": True, "clan_id": cid, "initial_weekly_glory": cur_w, "initial_total_glory": cur_t}


async def fetch_guild_info(
    clan_id: str,
    region: str = "BD",
    *,
    force: bool = False,
    cache_ttl: float = _CACHE_TTL_DEFAULT,
) -> dict[str, Any]:
    """Query /GetClanMainPageInfo & /GetClanMembers and persist glory deltas."""
    cid = str(clan_id or "").strip()
    if not cid or not cid.isdigit() or int(cid) <= 0:
        return {"ok": False, "clan_id": cid, "clan_name": f"Guild {cid}", "sync_ok": False}

    now = time.time()
    cached = _LIVE_CACHE.get(cid)
    if not force and cached and (now - cached.get("ts", 0.0)) < cache_ttl:
        return dict(cached["data"])

    hist = _load_json(CLAN_HISTORY_FILE)
    ch = hist.setdefault(cid, {
        "initial_total_glory": None,
        "initial_weekly_glory": None,
        "started_at": now,
        "history": [],
        "last_info": {},
    })
    ch["region"] = str(region or ch.get("region") or "BD").upper()

    info_res: dict[str, Any] = {}
    member_glory_map: dict[str, int] = {}
    sync_ok = False
    cands = pick_clan_auth_candidates(ch["region"])
    if cands:
        payload = encode_guild_req(cid)
        async with httpx.AsyncClient(verify=False, timeout=10.0) as hc:
            for tok, base_url, srv_t in cands[:4]:
                host = base_url.replace("https://", "").replace("http://", "").split("/")[0]
                hdrs = {
                    "User-Agent": "UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)",
                    "Accept": "*/*",
                    "Accept-Encoding": "deflate, gzip",
                    "Authorization": f"Bearer {tok}",
                    "Content-Type": "application/x-www-form-urlencoded",
                    "X-GA": "v1 1",
                    "X-GA-SV": str(srv_t if srv_t > 0 else int(now)),
                    "ReleaseVersion": "OB56",
                    "X-Unity-Version": "2018.4.12f1",
                    "Host": host,
                }
                try:
                    r = await hc.post(f"{base_url}/GetClanMainPageInfo", headers=hdrs, content=payload)
                    if r.status_code == 200 and r.content and len(r.content) >= 10:
                        parsed = extract_guild_main_info(r.content, cid, ch["region"])
                        if parsed:
                            info_res, m_map = parsed
                            member_glory_map.update(m_map)
                            sync_ok = True
                    try:
                        rm = await hc.post(f"{base_url}/GetClanMembers", headers=hdrs, content=payload)
                        if rm.status_code == 200 and rm.content and len(rm.content) >= 6:
                            extracted = extract_member_glory(rm.content)
                            if extracted:
                                member_glory_map.update(extracted)
                                sync_ok = True
                    except Exception:
                        pass
                    if sync_ok:
                        break
                except Exception:
                    continue

    if sync_ok:
        ch["last_sync_ok"] = True
        ch["last_sync_at"] = int(now)

    if not info_res:
        info_res = dict(ch.get("last_info") or {})
        info_res.setdefault("clan_id", cid)
        info_res.setdefault("clan_name", f"Guild {cid}")
        info_res.setdefault("captain_uid", 0)
        info_res.setdefault("level", 1)
        info_res.setdefault("capacity", 55)
        info_res.setdefault("member_count", 0)
        info_res.setdefault("slogan", "")
        info_res.setdefault("region", ch["region"])
        info_res.setdefault("honor_points", 0)
        info_res.setdefault("total_glory", 0)
        info_res.setdefault("weekly_glory", 0)
        info_res.setdefault("next_reward_at", 0)

    cur_t = int(info_res.get("total_glory", 0) or 0)
    cur_w = int(info_res.get("weekly_glory", 0) or 0)

    if sync_ok and (cur_t > 0 or cur_w > 0):
        if not ch.get("initial_total_glory") and cur_t > 0:
            ch["initial_total_glory"] = cur_t
        prev_init_w = int(ch.get("initial_weekly_glory") or 0)
        if not ch.get("weekly_baseline_locked"):
            ch["initial_weekly_glory"] = _resolve_weekly_baseline(ch, cur_t, cur_w)
            ch["weekly_baseline_locked"] = True
        elif cur_w > 0 and prev_init_w > 0 and cur_w < prev_init_w:
            ch["initial_weekly_glory"] = cur_w

    init_t = int(ch.get("initial_total_glory") or 0)
    init_w = _resolve_weekly_baseline(ch, cur_t, cur_w)
    locked_w = bool(ch.get("weekly_baseline_locked"))
    total_gained = max(0, cur_t - init_t) if init_t > 0 else 0
    weekly_gained = max(0, cur_w - init_w) if (locked_w or init_w > 0 or (init_t > 0 and cur_t >= init_t)) else 0

    pts = list(ch.get("history") or [])
    last_pt = pts[-1] if pts else None
    should_append = (sync_ok or cur_t > 0 or cur_w > 0) and (
        last_pt is None
        or (now - float(last_pt.get("t", 0))) >= 45.0
        or last_pt.get("weekly_glory") != cur_w
        or last_pt.get("total_glory") != cur_t
    )
    if should_append:
        pts.append({
            "t": int(now),
            "time": datetime.now().strftime("%H:%M"),
            "total_glory": cur_t,
            "weekly_glory": cur_w,
            "weekly_gained": weekly_gained,
            "total_gained": total_gained,
        })
        if len(pts) > 40:
            pts = pts[-40:]
    ch["history"] = pts
    if sync_ok or not ch.get("last_info") or cur_t > 0 or cur_w > 0:
        ch["last_info"] = info_res
    if member_glory_map:
        ch["member_glory"] = member_glory_map
        init_mg = ch.setdefault("initial_member_glory", {})
        for muid, mval in member_glory_map.items():
            if muid not in init_mg or (mval > 0 and init_mg.get(muid, 0) == 0):
                init_mg[muid] = int(mval)
    hist[cid] = ch
    _save_json_atomic(CLAN_HISTORY_FILE, hist)

    out = {
        "ok": True,
        **info_res,
        "initial_total_glory": init_t,
        "initial_weekly_glory": init_w,
        "weekly_baseline_locked": locked_w,
        "total_gained": total_gained,
        "weekly_gained": weekly_gained,
        "history": pts,
        "member_glory": ch.get("member_glory", {}),
        "initial_member_glory": ch.get("initial_member_glory", {}),
        "sync_ok": bool(sync_ok or ch.get("last_sync_ok", False)),
        "updated_at": int(ch.get("last_sync_at") or 0),
    }
    _LIVE_CACHE[cid] = {"ts": now if sync_ok else (now - cache_ttl + 2.0), "data": out}
    return dict(out)


def cached_guild_summaries(accounts: list[dict[str, Any]] | None = None) -> list[dict[str, Any]]:
    """Build instantaneous guild summary cards from memory/disk without network wait."""
    hist = _load_json(CLAN_HISTORY_FILE)
    accs = accounts or []
    acc_by_cid: dict[str, list[dict[str, Any]]] = {}
    for a in accs:
        if not a.get("valid"):
            continue
        cid = str(a.get("clan_id") or "").strip()
        if cid.isdigit() and int(cid) > 0:
            acc_by_cid.setdefault(cid, []).append(a)

    cids = {cid for cid, _ in discover_tracked_clans()} | set(acc_by_cid.keys())
    out: list[dict[str, Any]] = []
    for cid in sorted(cids):
        ch = hist.get(cid, {}) if isinstance(hist.get(cid), dict) else {}
        cached = (_LIVE_CACHE.get(cid) or {}).get("data")
        li = dict(cached or ch.get("last_info") or {})
        cur_t = int(li.get("total_glory", 0) or 0)
        cur_w = int(li.get("weekly_glory", 0) or 0)
        init_t = int(ch.get("initial_total_glory") or cur_t or 0)
        init_w = _resolve_weekly_baseline(ch, cur_t, cur_w)
        locked_w = bool(ch.get("weekly_baseline_locked"))
        mg_map = dict(li.get("member_glory") or ch.get("member_glory") or {})
        img_map = dict(li.get("initial_member_glory") or ch.get("initial_member_glory") or {})
        matched = []
        matched_glory = 0
        matched_gained = 0
        for a in acc_by_cid.get(cid, []):
            ig = str(a.get("ingame_id") or "")
            au = str(a.get("uid") or "")
            mg = int(mg_map.get(ig) or mg_map.get(au) or 0)
            img = int(img_map.get(ig) or img_map.get(au) or 0)
            gain = max(0, mg - img) if img > 0 else mg
            matched_glory += mg
            matched_gained += gain
            matched.append({
                "uid": au,
                "ingame_id": a.get("ingame_id") or 0,
                "name": a.get("name") or au,
                "squad_no": a.get("squad_no", 0),
                "glory": mg,
                "gained": gain,
            })
        # Also include accounts matched directly in GetClanMembers even before login cache refreshes
        if not matched and mg_map:
            known_ids = {str(a.get("ingame_id") or ""): a for a in accs if a.get("valid") and a.get("ingame_id")}
            for muid, mval in mg_map.items():
                if muid in known_ids:
                    a = known_ids[muid]
                    img = int(img_map.get(muid) or 0)
                    gain = max(0, int(mval) - img) if img > 0 else int(mval)
                    matched_glory += int(mval)
                    matched_gained += gain
                    matched.append({
                        "uid": a.get("uid", ""),
                        "ingame_id": a.get("ingame_id", 0),
                        "name": a.get("name", muid),
                        "squad_no": a.get("squad_no", 0),
                        "glory": int(mval),
                        "gained": gain,
                    })
        # Also include accounts explicitly assigned via record_guild_members
        assigned_uids = {
            str(u).strip() for u in (ch.get("assigned_uids") or []) if str(u).strip()
        }
        if assigned_uids:
            matched_uids = {str(m.get("uid") or "") for m in matched}
            for a in accs:
                if not a.get("valid"):
                    continue
                au = str(a.get("uid") or "")
                if au and au in assigned_uids and au not in matched_uids:
                    ig = str(a.get("ingame_id") or "")
                    mg = int(mg_map.get(ig) or mg_map.get(au) or 0)
                    img = int(img_map.get(ig) or img_map.get(au) or 0)
                    gain = max(0, mg - img) if img > 0 else mg
                    matched_glory += mg
                    matched_gained += gain
                    matched.append({
                        "uid": au,
                        "ingame_id": a.get("ingame_id") or 0,
                        "name": a.get("name") or au,
                        "squad_no": a.get("squad_no", 0),
                        "glory": mg,
                        "gained": gain,
                    })
                    matched_uids.add(au)
        squad_nos = sorted({
            int(m["squad_no"]) for m in matched if int(m.get("squad_no") or 0) > 0
        })
        out.append({
            "clan_id": cid,
            "clan_name": li.get("clan_name") or f"Guild {cid}",
            "level": int(li.get("level", 1) or 1),
            "member_count": int(li.get("member_count", 0) or 0),
            "capacity": int(li.get("capacity", 55) or 55),
            "captain_uid": int(li.get("captain_uid", 0) or 0),
            "slogan": str(li.get("slogan") or ""),
            "region": str(li.get("region") or ch.get("region") or "BD"),
            "honor_points": int(li.get("honor_points", 0) or 0),
            "total_glory": cur_t,
            "weekly_glory": cur_w,
            "initial_total_glory": init_t,
            "initial_weekly_glory": init_w,
            "weekly_baseline_locked": locked_w,
            "total_gained": max(0, cur_t - init_t) if init_t > 0 else 0,
            "weekly_gained": max(0, cur_w - init_w) if (locked_w or init_w > 0 or (init_t > 0 and cur_t >= init_t)) else 0,
            "matched_glory": matched_glory,
            "matched_gained": matched_gained,
            "matched_accounts": matched,
            "squad_nos": squad_nos,
            "history": (ch.get("history") or [])[-40:],
            "sync_ok": bool(li.get("sync_ok", ch.get("last_sync_ok", False))),
            "updated_at": int(li.get("updated_at") or ch.get("last_sync_at") or 0),
        })
    return out
