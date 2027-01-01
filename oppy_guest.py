"""OB56 Mobile guest account creator for BD, IND, and supported regions.

Registers Garena guest accounts using libGGP minted session blobs, obtains
MSDK device-id, runs MajorRegister + MajorLogin + ChooseRegion + GetLoginData,
and appends accounts to accs.txt. Optional proxies (from proxies.txt) apply
strictly to Guest Generator endpoints when enabled.
"""
from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import queue
import random
import re
import string
import threading
import time
import uuid

from Crypto.Cipher import AES
from Crypto.Util.Padding import pad
import requests
import urllib3

try:
    from google_play_scraper import app as play_scraper
except Exception:
    play_scraper = None

from device_profiles import PROFILES, build_device_identity, build_mmsdk_device_payload, dalvik_user_agent
import ggp_minter
import major_login_profile
import oppy_shield
import proxy_pool
from shared_accounts import append_account

OPPY_CREDIT = 'MR. OPPY'
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

ROOT = Path(__file__).resolve().parent
ACCS_PATH = ROOT / 'accs.txt'

FALLBACK_APP_VERSION = '1.135.1'
FALLBACK_REMOTE_VERSION = '1.135.8'
FALLBACK_RELEASE_VERSION = 'OB56'
FALLBACK_API_BASE = 'https://ffmconnect.ppmainecoonghj.com'
FALLBACK_MMSDK_BASE = 'https://ffmmsdk.ppmainecoonghj.com'
FALLBACK_MAJOR_BASE = 'https://loginbp.ppmainecoonghj.com'
AES_KEY, AES_IV, API_HEX_KEY = oppy_shield.unlock_secrets('oppy_guest')

_XOR_KEYSTREAM = bytes([
    0x30, 0x30, 0x30, 0x32, 0x30, 0x31, 0x37, 0x30,
    0x30, 0x30, 0x30, 0x30, 0x32, 0x30, 0x31, 0x37,
    0x30, 0x30, 0x30, 0x30, 0x30, 0x32, 0x30, 0x31,
    0x37, 0x30, 0x30, 0x30, 0x30, 0x30, 0x32, 0x30,
])

FIELD_22 = bytes.fromhex(
    '4747524501010100750200004cfa59ff9fed583d8b6a69c2bc8dd8f0566c0a6473f5cd6ceaf98735078fd16e'
    '97c1a3a8b1637b6774584e11e5663dc7f02016edaf7084eff3ab451f0fc065cc10db87301a37cd5e92c0fece'
    'ba2d95af18aa8402dee88bb25a1c85750ec24a6d347d7a3366e16a5fa320d4e01fb19d799da936463e6a68eb'
    '88c1db1238dca1343bfc7410a7f8c6296d7e4023f34b2a4f3714ad59cc22fbeb7c5adaa67e9bc26c810b80bf'
    '0138847b635c2f3fdaca2bfb2861dbdd7fc964b49bd5c3de23521e38fba15a824a6dc6dcaf49d08784657e1c'
    '05acec090df1408c2a399c8575b3ced445ac3cb8fef28c1230fe8f2c97ef4e5aa3a6da0f3be5818239c4f37e'
    'ec45133d85e56e243fbb0bbe32a1bb002e9ad1ee38acaa1ad94a3ebbc3d347f1bd63f19f743dac1ab6688abe'
    '8dfe6b4efc697bc44ac85cb6a6b2af60e8e98afabff6f7041aa8378a1cf60c3e7e8da0570a8ef9df7887f576'
    'e27118a6c1e54f9f6bc21f7afec351ea648eb1c2046906c174d23f931854d6c8126bd4143173fa3348e401a9'
    'fa81cf3e0f6a54cabf0f15f2090d473c34d1d2c3f125f2e597aec55c63c3dc068a8efb30b88b7387cbd1bb34'
    '08e44234d64f72a0c7089fa4ee09c52e6e45a71908414413f5854a3bbfd0d052b89506db489e6349ce36167f'
    'b1198ff648d787610f1d1a82a59112c68320762d874691a0cb8ab801ffd3b604f5b0a0c57a1448ddf06248f7'
    '62ef4e80d54c5f4b29c015629eef3ce934d53fd726f72aff2f349833379ea47d9562a86a42dd86cc094061d5'
    'aafd07650d897dea4dca35d80376372f99c26d7ff32ba2852bd94fc649a557985d70967fb8e1732ba00a97b1'
    'ccdad446176a87785d28ab5e5e7dac3b670a5887bbdd40202b0d5e7aa05507d9bbd7a0c0355a48cf37f86752'
    '1d7f6e5546b6dbb3c4c24bd835b6e95ad0c35e312e'
)

REGION_LANG_MAP = {
    'ME': 'ar', 'IND': 'hi', 'ID': 'id', 'VN': 'vi', 'TH': 'th',
    'BD': 'bn', 'PK': 'ur', 'TW': 'zh', 'RU': 'ru', 'SAC': 'es',
    'BR': 'pt', 'NA': 'pt', 'SG': 'en', 'US': 'en', 'EUROPE': 'en',
}
REGION_ALIASES = {'BD': ['BD'], 'IND': ['IND', 'IN']}

REG_HEADERS = {
    'Connection': 'Keep-Alive',
    'Accept': 'application/json',
    'Accept-Encoding': 'gzip',
    'Content-Type': 'application/json; charset=utf-8',
    'Host': 'ffmconnect.ppmainecoonghj.com',
}
MAJOR_HEADERS = {
    'User-Agent': 'UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)',
    'Accept': '*/*',
    'Accept-Encoding': 'deflate, gzip',
    'X-GA-SV': '1789535859',
    'Authorization': 'Bearer ',
    'X-GA': 'v1 1',
    'ReleaseVersion': FALLBACK_RELEASE_VERSION,
    'Content-Type': 'application/x-www-form-urlencoded',
    'X-Unity-Version': '2018.4.12f1',
}

_VER_META_CACHE: dict[str, dict[str, str]] = {}
_ROTATION_FILE_LOCK = threading.Lock()
_REG_PACE_LOCK = threading.Lock()
_LAST_REG_TS = [0.0]
_SESSION_POOL_LOCK = threading.Lock()
_SESSION_POOLS: dict[str, queue.LifoQueue] = {}
_THREAD_LOCAL = threading.local()


def make_name(prefix: str = 'OPPY') -> str:
    clean = ''.join(ch for ch in str(prefix or 'OPPY').strip().rstrip('_') if ch.isprintable() and ch != '|')[:5] or 'OPPY'
    digits = ''.join(random.choice(string.digits) for _ in range(6))
    return f'{clean}_{digits}'[:12]


def generate_password(prefix: str = 'OPPY') -> str:
    del prefix
    return hashlib.sha256(os.urandom(32) + uuid.uuid4().bytes).hexdigest().upper()


def _gen_signature(payload: str) -> str:
    return hmac.new(API_HEX_KEY.encode('utf-8'), payload.encode('utf-8'), hashlib.sha256).hexdigest()


def _encrypt_bytes(raw_bytes: bytes) -> bytes:
    return AES.new(AES_KEY, AES.MODE_CBC, AES_IV).encrypt(pad(raw_bytes, AES.block_size))


def _encode_varint(n: int) -> bytes:
    if n < 0:
        return b''
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            b |= 0x80
        out.append(b)
        if not n:
            break
    return bytes(out)


def _create_field(fn: int, v) -> bytes:
    fn = int(fn)
    if isinstance(v, bool):
        return _encode_varint((fn << 3) | 0) + _encode_varint(1 if v else 0)
    if isinstance(v, int):
        return _encode_varint((fn << 3) | 0) + _encode_varint(v)
    if isinstance(v, (str, bytes, bytearray)):
        ev = v.encode('utf-8') if isinstance(v, str) else bytes(v)
        return _encode_varint((fn << 3) | 2) + _encode_varint(len(ev)) + ev
    if isinstance(v, dict):
        nested = _build_proto(v)
        return _encode_varint((fn << 3) | 2) + _encode_varint(len(nested)) + nested
    if isinstance(v, list):
        out = bytearray()
        for item in v:
            if isinstance(item, dict):
                nested = _build_proto(item)
                out.extend(_encode_varint((fn << 3) | 2) + _encode_varint(len(nested)) + nested)
        return bytes(out)
    return b''


def _build_proto(d: dict) -> bytes:
    return b''.join(_create_field(k, v) for k, v in d.items())


def _dec_varint(data: bytes, off: int):
    r = 0
    s = 0
    while off < len(data):
        b = data[off]
        r |= (b & 0x7F) << s
        off += 1
        if not (b & 0x80):
            return r, off
        s += 7
    return None, off


def _extract_raw_fields(data: bytes) -> dict:
    r = {}
    off = 0
    n = len(data)
    while off < n:
        h, off = _dec_varint(data, off)
        if h is None:
            break
        fn, wt = h >> 3, h & 7
        if wt == 0:
            v, off = _dec_varint(data, off)
            if v is not None:
                r[fn] = v
        elif wt == 2:
            ln, off = _dec_varint(data, off)
            if ln is None or off + ln > n:
                break
            r[fn] = bytes(data[off:off + ln])
            off += ln
        elif wt == 1:
            off += 8
        elif wt == 5:
            off += 4
        else:
            break
    return r


def _dec_proto(data: bytes) -> dict:
    out = {}
    off = 0
    while off < len(data):
        h, off = _dec_varint(data, off)
        if h is None:
            break
        fn, wt = h >> 3, h & 7
        if wt == 0:
            v, off = _dec_varint(data, off)
            if v is not None:
                out[fn] = v
        elif wt == 2:
            ln, off = _dec_varint(data, off)
            if ln is None or off + ln > len(data):
                break
            val = data[off:off + ln]
            off += ln
            try:
                s = val.decode('utf-8')
                out[fn] = s if s else val.hex()
            except UnicodeDecodeError:
                n = _dec_proto(val)
                out[fn] = n if n else val.hex()
        elif wt == 1:
            off += 8
        elif wt == 5:
            off += 4
        else:
            break
    return out


def _extract_major_login(ml_resp: bytes):
    if not ml_resp or len(ml_resp) <= 32:
        return None
    cands = [ml_resp[64:], ml_resp] if (len(ml_resp) > 64 and ml_resp[0] != 0x0A) else [ml_resp, ml_resp[64:]]
    for cand in cands:
        if not cand:
            continue
        rf = _extract_raw_fields(cand)
        jb = rf.get(8)
        if isinstance(jb, bytes) and len(jb) > 50:
            ub = rf.get(10)
            ak_b = iv_b = None
            for kf, vf in ((22, 23), (24, 25), (6, 7)):
                kval, vval = rf.get(kf), rf.get(vf)
                if isinstance(kval, bytes) and len(kval) == 16 and isinstance(vval, bytes) and len(vval) == 16:
                    ak_b, iv_b = kval.hex(), vval.hex()
                    break
            return {
                'account_id': rf.get(1) if isinstance(rf.get(1), int) else None,
                'jwt': jb.decode('utf-8', 'ignore'),
                'url': ub.decode('utf-8', 'ignore') if isinstance(ub, bytes) else None,
                'server_time': rf.get(21) if isinstance(rf.get(21), int) else None,
                'aes_ak': ak_b,
                'iv_i': iv_b,
                'city': rf.get(19).decode('utf-8', 'ignore') if isinstance(rf.get(19), bytes) else None,
                'state': rf.get(20).decode('utf-8', 'ignore') if isinstance(rf.get(20), bytes) else None,
            }
    return None


def _build_field_14(open_id: str) -> bytes:
    ob = open_id.encode('utf-8')
    return bytes(ob[i] ^ _XOR_KEYSTREAM[i % 32] for i in range(len(ob)))


def _normalize_proxy_arg(proxy_url: str | None) -> str | None:
    if not proxy_url or proxy_url == proxy_pool.DIRECT_TOKEN:
        return None
    return str(proxy_url)


def _make_session(proxy_url: str | None = None) -> requests.Session:
    s = requests.Session()
    s.verify = False
    real_px = _normalize_proxy_arg(proxy_url)
    proxy_pool.configure_session_proxy(s, real_px, pool_connections=32, pool_maxsize=64)
    return s


def _borrow_session(proxy_url: str | None = None) -> requests.Session:
    key = _normalize_proxy_arg(proxy_url) or ''
    with _SESSION_POOL_LOCK:
        q = _SESSION_POOLS.get(key)
        if q is None:
            q = queue.LifoQueue(maxsize=32)
            _SESSION_POOLS[key] = q
    try:
        s = q.get_nowait()
    except queue.Empty:
        s = _make_session(proxy_url=key or None)
    s.cookies.clear()
    return s


def _return_session(proxy_url: str | None, session: requests.Session) -> None:
    key = _normalize_proxy_arg(proxy_url) or ''
    session.cookies.clear()
    with _SESSION_POOL_LOCK:
        q = _SESSION_POOLS.get(key)
    if q is None:
        try:
            session.close()
        except Exception:
            pass
        return
    try:
        q.put_nowait(session)
    except queue.Full:
        try:
            session.close()
        except Exception:
            pass


def _get_thread_session(proxy_url: str | None = None) -> requests.Session:
    cache = getattr(_THREAD_LOCAL, 'sessions', None)
    if cache is None:
        cache = {}
        _THREAD_LOCAL.sessions = cache
    key = _normalize_proxy_arg(proxy_url) or ''
    s = cache.get(key)
    if s is None:
        if len(cache) >= 64:
            old_k = next(iter(cache))
            try:
                cache.pop(old_k).close()
            except Exception:
                pass
        s = _make_session(proxy_url=key or None)
        cache[key] = s
    s.cookies.clear()
    return s


def get_mmsdk_base(region: str = 'BD') -> str:
    reg = str(region or 'BD').upper()
    meta = _VER_META_CACHE.get(reg) or {}
    return str(meta.get('mmsdk_base') or FALLBACK_MMSDK_BASE).rstrip('/')


def check_version(region: str = 'BD'):
    region_up = str(region or 'BD').upper()
    is_ind = region_up in ('IND', 'IN')
    appv = '2.135.1' if is_ind else FALLBACK_APP_VERSION
    if not is_ind and play_scraper:
        try:
            av = play_scraper('com.dts.freefireth').get('version')
            if av:
                appv = av
        except Exception:
            pass

    aliases = REGION_ALIASES.get(region_up, [region_up])
    ver_host = 'https://version.freefireind.in/live/ver.php' if is_ind else 'https://version.ggwhitehawk.com/live/ver.php'
    channel_val = 'android_max' if is_ind else 'android'
    q_ver = '2.135.8' if is_ind else FALLBACK_REMOTE_VERSION
    for reg_code in aliases:
        lang = 'en' if reg_code in ('BD', 'SG', 'US', 'EUROPE') else REGION_LANG_MAP.get(reg_code, 'en')
        ver_hdrs = {
            'User-Agent': 'UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)',
            'Accept': '*/*',
            'Accept-Encoding': 'deflate, gzip',
            'X-GA-SV': str(int(time.time())),
            'Content-Type': 'application/x-www-form-urlencoded',
            'X-Unity-Version': '2018.4.12f1',
        }
        urls = [
            f'{ver_host}?version={q_ver}&lang={lang}'
            f'&device=android&channel={channel_val}&appstore=googleplay&region={reg_code}'
            f'&release_version={FALLBACK_RELEASE_VERSION}&whitelist_version=1.9.0&whitelist_sp_version=1.0.0'
            '&device_name=Xiaomi%20M2012K11AG&device_CPU=ARM64%20FP%20ASIMD%20AES&device_GPU=Adreno%20%28TM%29%20650&device_mem=7634',
            f'https://version.ggwhitehawk.com/live/ver.php?version={FALLBACK_REMOTE_VERSION}&lang=en'
            f'&device=android&channel=android&appstore=googleplay&region=ID'
            f'&release_version={FALLBACK_RELEASE_VERSION}&whitelist_version=1.9.0&whitelist_sp_version=1.0.0'
            '&device_name=Xiaomi%20M2012K11AG&device_CPU=ARM64%20FP%20ASIMD%20AES&device_GPU=Adreno%20%28TM%29%20650&device_mem=7634',
        ]
        for url in urls:
            try:
                r = requests.get(url, headers=ver_hdrs, timeout=6, verify=False)
                if r.status_code != 200:
                    continue
                j = r.json()
                su = (j.get('server_url') or '').strip().rstrip('/')
                if not su:
                    continue
                rel = j.get('latest_release_version') or FALLBACK_RELEASE_VERSION
                rv = j.get('remote_version') or appv
                gops = [u.strip().rstrip('/') for u in j.get('gop_url', '').split(';') if u.strip()]
                gop1 = gops[0] if gops else FALLBACK_API_BASE
                gop2 = gops[1] if len(gops) > 1 else FALLBACK_MMSDK_BASE
                _VER_META_CACHE[region_up] = {
                    'mmsdk_base': gop2,
                    'vercfg_sign': str(j.get('vercfg_sign') or ''),
                    'cdn_url': str(j.get('cdn_url') or ''),
                    'abhotupdate_cdn_url': str(j.get('abhotupdate_cdn_url') or ''),
                }
                return rel, rv, su, gop1, appv
            except Exception:
                pass

    return (
        FALLBACK_RELEASE_VERSION,
        FALLBACK_REMOTE_VERSION,
        FALLBACK_MAJOR_BASE,
        FALLBACK_API_BASE,
        FALLBACK_APP_VERSION,
    )


def _random_ua(region: str = 'BD', appv: str = FALLBACK_APP_VERSION,
               device_profile: dict | None = None) -> str:
    reg = str(region or 'BD').upper()
    lang = REGION_LANG_MAP.get(reg, 'en')
    if isinstance(device_profile, dict):
        dev = str(device_profile.get('model') or 'SM-A155F')
        aver = str(device_profile.get('android_ver') or '14')
    else:
        dev = random.choice(['SM-A155F', 'SM-A346E', 'Redmi Note 10', 'OPPO CPH2531'])
        aver = '14'
    vcode = major_login_profile.version_code_for_region(reg)
    return f'GarenaMSDK/4.0.44({dev} ;Android {aver};{lang};{reg};app {appv} {vcode};)'


def _fast_time_str() -> str:
    return datetime.now(timezone(timedelta(hours=6))).strftime('%Y-%m-%d %H:%M:%S')


def _update_rotation_file(uid: str, updater) -> None:
    """Safely update device_rotation.json with unique temp names and Windows lock retries."""
    rot_path = ROOT / 'device_rotation.json'
    key = hashlib.sha256(str(uid).encode('utf-8')).hexdigest()
    with _ROTATION_FILE_LOCK:
        state = {}
        if rot_path.exists():
            try:
                loaded = json.loads(rot_path.read_text(encoding='utf-8'))
                if isinstance(loaded, dict):
                    state = loaded
            except Exception:
                state = {}
        if not updater(state, key):
            return
        tmp = rot_path.with_name(f'.device_rotation.{os.getpid()}.{threading.get_ident()}.tmp')
        try:
            tmp.write_text(json.dumps(state, indent=2), encoding='utf-8')
            for attempt in range(5):
                try:
                    os.replace(tmp, rot_path)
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


def _save_created_device_entry(uid: str, device_entry: dict) -> None:
    def _apply(state, key):
        state[key] = device_entry
        return True
    _update_rotation_file(uid, _apply)


def _mark_skill_equipped(uid: str) -> None:
    def _apply(state, key):
        if not isinstance(state.get(key), dict):
            return False
        state[key]['skill_equipped'] = True
        return True
    _update_rotation_file(uid, _apply)


def _register_mmsdk_device_id(session: requests.Session, mmsdk_base: str, ua: str,
                              device_entry: dict, device_profile: dict | None) -> str:
    base = str(mmsdk_base or FALLBACK_MMSDK_BASE).rstrip('/')
    host = base.replace('https://', '').replace('http://', '').split('/')[0] or 'ffmmsdk.ppmainecoonghj.com'
    payload = build_mmsdk_device_payload(device_entry, device_profile, app_id=100067)
    hdrs = {
        'User-Agent': ua,
        'Authorization': f'Signature {_gen_signature(payload)}',
        'Accept': 'application/json',
        'Content-Type': 'application/json; charset=utf-8',
        'Host': host,
        'Connection': 'Keep-Alive',
        'Accept-Encoding': 'gzip',
    }
    try:
        r = session.post(f'{base}/device/api/v1/android/device-id:generate',
                         headers=hdrs, data=payload, timeout=12, verify=False)
        if r.status_code != 200:
            return ''
        j = r.json()
        if j.get('code') != 0 or not isinstance(j.get('data'), dict):
            return ''
        dev_id = str(j['data'].get('device_id') or '').strip()
        if dev_id:
            device_entry['mmsdk_device_id'] = dev_id
            if j['data'].get('next_refresh_time'):
                device_entry['mmsdk_next_refresh_time'] = j['data']['next_refresh_time']
        return dev_id
    except Exception:
        return ''


def build_majorlogin_payload(open_id: str, access_token: str, region: str = 'BD',
                             client_ver: str | None = None,
                             device_entry: dict | None = None,
                             field_108_ml: bytes | None = None,
                             field_108_gld: bytes | None = None,
                             f90: str | None = None,
                             f91: str | None = None,
                             loading_time: int | None = None):
    ts_str = _fast_time_str()
    reg = str(region or 'BD').upper()
    entry = device_entry if isinstance(device_entry, dict) else build_device_identity(reg)
    profile = PROFILES.get(entry.get('profile_id', ''), next(iter(PROFILES.values())))
    ver = str(client_ver or FALLBACK_REMOTE_VERSION)
    lang_code = 'en' if reg in ('SG', 'US', 'EUROPE') else REGION_LANG_MAP.get(reg, 'en')
    ver_meta = _VER_META_CACHE.get(reg)
    if field_108_ml is None or field_108_gld is None:
        _ml_b, _gld_b = ggp_minter.mint_login_blobs()
        field_108_ml = field_108_ml or _ml_b
        field_108_gld = field_108_gld or _gld_b
    major_fields = major_login_profile.build_fields(
        open_id, access_token,
        device_id=entry['device_id'],
        reported_ip=entry['reported_ip'],
        platform='4',
        device_profile=profile,
        device_meta=entry,
        event_time=ts_str,
        lang=lang_code,
        region=reg,
        client_version=ver,
        include_login_data_fields=False,
        ver_meta=ver_meta,
        field_108=field_108_ml,
    )
    getlogin_fields = major_login_profile.build_fields(
        open_id, access_token,
        device_id=entry['device_id'],
        reported_ip=entry['reported_ip'],
        platform='4',
        device_profile=profile,
        device_meta=entry,
        event_time=ts_str,
        lang=lang_code,
        region=reg,
        client_version=ver,
        include_login_data_fields=True,
        ver_meta=ver_meta,
        field_108=field_108_gld,
        f90=f90,
        f91=f91,
    )
    lt_val = int(loading_time) if loading_time is not None else int(major_fields[92])
    major_fields[92] = lt_val
    getlogin_fields[92] = lt_val
    enc_major = _encrypt_bytes(major_login_profile.serialize(major_fields))
    enc_getlogin = _encrypt_bytes(major_login_profile.serialize(getlogin_fields))
    return enc_major, enc_getlogin, entry


SKILL_HOMER = 5506
CLAIM_AVATAR_DATA = _encrypt_bytes(bytes.fromhex('08a5cbd1301001'))
CHOOSE_HEADPIC_DATA = _encrypt_bytes(bytes.fromhex('08eae48fae03'))
EMOTE_DATA = _encrypt_bytes(bytes.fromhex('3208080110c1fab8b103'))


def _extract_resp_err(r) -> str:
    detail = f'HTTP {r.status_code}'
    if r.content and len(r.content) <= 120:
        txt = r.content.decode('utf-8', errors='ignore').strip()
        if txt and all(31 < ord(ch) < 127 for ch in txt):
            detail = f'HTTP {r.status_code}: {txt}'
    return detail


def _tool_headers(host: str, jwt_token: str, rel_ver: str = FALLBACK_RELEASE_VERSION,
                  *, ua: str, unity_ver: str, include_sv: bool = False,
                  expect_continue: bool = False) -> dict[str, str]:
    hdrs = {
        'User-Agent': ua,
        'Accept': '*/*',
        'Accept-Encoding': 'deflate, gzip',
        'Authorization': f'Bearer {jwt_token}',
        'X-GA': 'v1 1',
        'ReleaseVersion': str(rel_ver or FALLBACK_RELEASE_VERSION),
        'Content-Type': 'application/x-www-form-urlencoded',
        'X-Unity-Version': unity_ver,
        'Host': host,
    }
    if include_sv:
        hdrs['X-GA-SV'] = str(int(time.time()))
    if expect_continue:
        hdrs['Expect'] = '100-continue'
    return hdrs


def request_join_clan(session: requests.Session, jwt_token: str, surl: str, clan_id: str | int,
                      region: str = 'BD', rel_ver: str = FALLBACK_RELEASE_VERSION) -> tuple[bool, str]:
    try:
        cid = int(str(clan_id).strip())
        if cid <= 0:
            return False, 'invalid guild ID'
    except (TypeError, ValueError):
        return False, 'invalid guild ID'
    base = surl.rstrip('/')
    host = base.replace('https://', '').replace('http://', '').split('/')[0]
    payload = _encrypt_bytes(_build_proto({1: cid}))
    hdrs = {
        'User-Agent': 'UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)',
        'Accept': '*/*',
        'Accept-Encoding': 'deflate, gzip',
        'Authorization': f'Bearer {jwt_token}',
        'X-GA': 'v1 1',
        'X-GA-SV': str(int(time.time())),
        'ReleaseVersion': str(rel_ver or FALLBACK_RELEASE_VERSION),
        'Content-Type': 'application/x-www-form-urlencoded',
        'X-Unity-Version': '2018.4.12f1',
        'X-Region': str(region or 'BD').upper(),
        'Host': host,
        'Connection': 'Keep-Alive',
    }
    try:
        r = session.post(f'{base}/RequestJoinClan', headers=hdrs, data=payload, timeout=15, verify=False)
        if r.status_code == 200:
            return True, 'request accepted'
        return False, _extract_resp_err(r)
    except Exception as exc:
        return False, type(exc).__name__


def update_bio(session: requests.Session, jwt_token: str, surl: str, bio_text: str,
               rel_ver: str = FALLBACK_RELEASE_VERSION) -> tuple[bool, str]:
    clean_bio = str(bio_text or '').strip()[:100]
    if not clean_bio:
        return False, 'empty bio'
    base = surl.rstrip('/')
    host = base.replace('https://', '').replace('http://', '').split('/')[0]
    payload = _encrypt_bytes(_build_proto({2: 17, 8: clean_bio, 9: 1}))
    hdrs = _tool_headers(
        host, jwt_token, rel_ver,
        ua='UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)',
        unity_ver='2018.4.12f1',
        include_sv=True,
    )
    try:
        r = session.post(f'{base}/UpdateSocialBasicInfo', headers=hdrs, data=payload, timeout=15, verify=False)
        return (True, 'bio updated') if r.status_code == 200 else (False, _extract_resp_err(r))
    except Exception as exc:
        return False, type(exc).__name__


def claim_starter_bundle(session: requests.Session, jwt_token: str, surl: str,
                         rel_ver: str = FALLBACK_RELEASE_VERSION) -> tuple[bool, str]:
    base = surl.rstrip('/')
    host = base.replace('https://', '').replace('http://', '').split('/')[0]
    hdrs = _tool_headers(
        host, jwt_token, rel_ver,
        ua='UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)',
        unity_ver='2018.4.12f1',
    )
    ok_steps = 0
    loadout_ok = False
    errors: list[str] = []
    try:
        r1 = session.post(
            f'{base}/GiveAccountNewbieRoles',
            headers=hdrs,
            data=_encrypt_bytes(_build_proto({1: 1})),
            timeout=15,
            verify=False,
        )
        if r1.status_code == 200:
            ok_steps += 1
        else:
            errors.append(f'roles {_extract_resp_err(r1)}')

        time.sleep(0.25)
        loadout = _encrypt_bytes(_build_proto({
            1: {1: 102000037},
            2: {1: 102000037, 2: 50462976, 3: 414929892933512066, 4: 0},
            6: {1: {1: 1, 2: 102000037, 3: {1: 3, 2: SKILL_HOMER}, 6: 'PRESET 1', 7: 1}},
            11: 1,
        }))
        r2 = session.post(f'{base}/SelectPresetLoadout', headers=hdrs, data=loadout, timeout=15, verify=False)
        if r2.status_code != 200:
            time.sleep(0.35)
            r2 = session.post(f'{base}/SelectPresetLoadout', headers=hdrs, data=loadout, timeout=15, verify=False)
        if r2.status_code == 200:
            ok_steps += 1
            loadout_ok = True
        else:
            errors.append(f'loadout {_extract_resp_err(r2)}')

        r3 = session.post(f'{base}/ClaimAvatarProficiencyAward', headers=hdrs, data=CLAIM_AVATAR_DATA, timeout=15, verify=False)
        if r3.status_code == 200:
            ok_steps += 1
        else:
            errors.append(f'avatar {_extract_resp_err(r3)}')

        r4 = session.post(f'{base}/ChooseHeadPic', headers=hdrs, data=CHOOSE_HEADPIC_DATA, timeout=15, verify=False)
        if r4.status_code == 200:
            ok_steps += 1
        else:
            errors.append(f'headpic {_extract_resp_err(r4)}')
    except Exception as exc:
        errors.append(type(exc).__name__)
    if loadout_ok:
        suffix = f' ({ok_steps}/4 ok)' if ok_steps < 4 else ' (4/4 claimed)'
        return True, f'Homer preset{suffix}'
    return False, (errors[0] if errors else 'homer claim failed')


def equip_emote(session: requests.Session, jwt_token: str, surl: str,
                rel_ver: str = FALLBACK_RELEASE_VERSION,
                device_profile: dict | None = None) -> tuple[bool, str]:
    base = surl.rstrip('/')
    host = base.replace('https://', '').replace('http://', '').split('/')[0]
    hdrs = _tool_headers(
        host, jwt_token, rel_ver,
        ua=dalvik_user_agent(device_profile),
        unity_ver='2018.4.12f1',
        expect_continue=True,
    )
    try:
        r = session.post(f'{base}/ChooseEmote', headers=hdrs, data=EMOTE_DATA, timeout=15, verify=False)
        return (True, 'emote equipped') if r.status_code == 200 else (False, _extract_resp_err(r))
    except Exception as exc:
        return False, type(exc).__name__


def send_friend_request(session: requests.Session, jwt_token: str, surl: str,
                        target_uid: str | int,
                        rel_ver: str = FALLBACK_RELEASE_VERSION,
                        device_profile: dict | None = None) -> tuple[bool, str]:
    try:
        tid = int(str(target_uid).strip())
        if tid <= 0:
            return False, 'invalid target UID'
    except (TypeError, ValueError):
        return False, 'invalid target UID'
    base = surl.rstrip('/')
    host = base.replace('https://', '').replace('http://', '').split('/')[0]
    raw = bytes.fromhex('08c8b5cfea1810' + _encode_varint(tid).hex() + '18012008')
    payload = _encrypt_bytes(raw)
    hdrs = _tool_headers(
        host, jwt_token, rel_ver,
        ua=dalvik_user_agent(device_profile),
        unity_ver='2018.4.12f1',
        expect_continue=True,
    )
    try:
        r = session.post(f'{base}/RequestAddingFriend', headers=hdrs, data=payload, timeout=15, verify=False)
        return (True, f'friend req -> {tid}') if r.status_code == 200 else (False, _extract_resp_err(r))
    except Exception as exc:
        return False, type(exc).__name__


def register_one(region: str = 'BD', vc=None, name_prefix: str = 'OPPY', clan_id: str | None = None,
                 proxy_url: str | None = None, fast_mode: bool = False,
                 session: requests.Session | None = None, last_err_reason: list | None = None):
    del clan_id, fast_mode
    reg = str(region or 'BD').upper()
    lang_reg = REGION_LANG_MAP.get(reg, 'en')
    aliases = REGION_ALIASES.get(reg, [reg])

    if vc:
        rel_ver, remote_v, major_base, api_base, appv = vc
    else:
        rel_ver, remote_v, major_base, api_base, appv = check_version(reg)
    client_ver = remote_v or FALLBACK_REMOTE_VERSION

    owns_session = session is None
    sess = _borrow_session(proxy_url) if owns_session else session

    def _set_err(reason: str) -> None:
        if last_err_reason is not None and len(last_err_reason) > 0:
            last_err_reason[0] = reason

    try:
        name = make_name(name_prefix)
        password = generate_password(name_prefix)
        device_entry = build_device_identity(reg)
        device_profile = PROFILES.get(device_entry.get('profile_id', ''), next(iter(PROFILES.values())))
        ua = _random_ua(reg, appv, device_profile=device_profile)
        mmsdk_base = get_mmsdk_base(reg)

        # Step 1: guest:register (paced on direct IP)
        reg_payload = json.dumps(
            {'app_id': 100067, 'client_type': 2, 'password': password, 'source': 2},
            separators=(',', ':'),
        )
        rh = dict(REG_HEADERS)
        rh['Host'] = api_base.replace('https://', '').replace('http://', '').split('/')[0]
        rh['User-Agent'] = ua
        rh['Authorization'] = f'Signature {_gen_signature(reg_payload)}'
        if not proxy_url:
            with _REG_PACE_LOCK:
                gap = time.time() - _LAST_REG_TS[0]
                if gap < 2.0:
                    time.sleep(2.0 - gap)
                r = sess.post(f'{api_base}/api/v2/oauth/guest:register', headers=rh, data=reg_payload, timeout=15, verify=False)
                _LAST_REG_TS[0] = time.time()
        else:
            r = sess.post(f'{api_base}/api/v2/oauth/guest:register', headers=rh, data=reg_payload, timeout=15, verify=False)
        if r.status_code in (429, 503):
            if proxy_url:
                proxy_pool.mark_rate_limited(proxy_url)
            _set_err('rate_limit')
            return 'RATE_LIMIT'
        if r.status_code != 200:
            _set_err('server_rejected')
            return None
        j = r.json()
        if j.get('code') != 0:
            _set_err('server_rejected')
            return None
        uid = j['data']['uid']

        # Step 1.5: MSDK server-issued device_id
        dev_id = _register_mmsdk_device_id(sess, mmsdk_base, ua, device_entry, device_profile)

        # Step 2: token:grant
        tok_payload = (
            '{"client_id":100067,"client_secret":"%s","client_type":2,'
            '"device_id":"%s","password":"%s","response_type":"token","uid":%s}'
        ) % (API_HEX_KEY, dev_id, password, uid)
        th = dict(REG_HEADERS)
        th['Host'] = rh['Host']
        th['User-Agent'] = ua
        r = sess.post(f'{api_base}/api/v2/oauth/guest/token:grant', headers=th, data=tok_payload, timeout=15, verify=False)
        if r.status_code in (429, 503):
            if proxy_url:
                proxy_pool.mark_rate_limited(proxy_url)
            _set_err('rate_limit')
            return 'RATE_LIMIT'
        if r.status_code != 200:
            _set_err('server_rejected')
            return None
        j = r.json()
        if j.get('code') != 0:
            _set_err('server_rejected')
            return None
        access_token = j['data']['access_token']
        open_id = j['data']['open_id']

        # Step 3: MajorRegister with distinct minted GGRE session blobs
        _sess_blobs = [bytes.fromhex(h) for h in ggp_minter.mint_sessions(1, 3)[0]['blobs']]
        _mr_blob, _ml_blob, _gld_blob = _sess_blobs[0], _sess_blobs[1], _sess_blobs[2]
        mh = dict(MAJOR_HEADERS)
        mh['Host'] = major_base.replace('https://', '').replace('http://', '').split('/')[0]
        mh['ReleaseVersion'] = str(rel_ver)
        mh['Authorization'] = f'Bearer {access_token}'
        reg_ok = False
        for _attempt in range(3):
            proto = _build_proto({
                1: name, 2: access_token, 3: open_id, 5: 102000007, 6: 4, 7: 1, 13: 1,
                14: _build_field_14(open_id), 15: lang_reg, 16: 1, 20: client_ver,
                21: 1, 22: _mr_blob,
            })
            enc_reg = _encrypt_bytes(proto)
            mh['X-GA-SV'] = str(int(time.time()))
            r = sess.post(f'{major_base}/MajorRegister', headers=mh, data=enc_reg, timeout=15, verify=False)
            if r.status_code in (429, 503):
                if proxy_url:
                    proxy_pool.mark_rate_limited(proxy_url)
                _set_err('rate_limit')
                return 'RATE_LIMIT'
            if r.status_code == 200:
                reg_ok = True
                break
            name = make_name(name_prefix)
        if not reg_ok:
            _set_err('server_rejected')
            return None

        # Step 4: MajorLogin (ARM64 mobile payload matched to persisted device_entry)
        _lt_val = random.randint(2500, 6500)
        enc_login, enc_getlogin, device_entry = build_majorlogin_payload(
            open_id, access_token, region=reg, client_ver=client_ver, device_entry=device_entry,
            field_108_ml=_ml_blob, field_108_gld=_gld_blob, loading_time=_lt_val,
        )
        mh['X-GA-SV'] = str(int(time.time()))
        mh['Authorization'] = 'Bearer '
        r = sess.post(f'{major_base}/MajorLogin', headers=mh, data=enc_login, timeout=15, verify=False)
        if r.status_code in (429, 503):
            if proxy_url:
                proxy_pool.mark_rate_limited(proxy_url)
            _set_err('rate_limit')
            return 'RATE_LIMIT'
        if r.status_code != 200:
            _set_err('server_rejected')
            return None

        parsed = _extract_major_login(r.content)
        ml_city = ml_state = None
        if parsed and parsed.get('jwt'):
            token = parsed['jwt']
            surl = parsed.get('url')
            acc_id = parsed.get('account_id')
            srv_time = parsed.get('server_time')
            aes_ak = parsed.get('aes_ak')
            iv_i = parsed.get('iv_i')
            ml_city = parsed.get('city')
            ml_state = parsed.get('state')
        else:
            m = re.search(rb'eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+', r.content)
            if not m:
                return None
            token = m.group(0).decode('utf-8', errors='ignore')
            surl = acc_id = srv_time = aes_ak = iv_i = None

        # ChooseRegion when region isn't locked yet
        if not surl:
            chosen = None
            ch_hdr = dict(MAJOR_HEADERS)
            ch_hdr['Host'] = mh['Host']
            ch_hdr['ReleaseVersion'] = str(rel_ver)
            ch_hdr['X-GA-SV'] = str(int(time.time()))
            ch_hdr['Authorization'] = f'Bearer {token}'
            for reg_try in aliases:
                cr_enc = _encrypt_bytes(_build_proto({1: reg_try}))
                cr = sess.post(f'{major_base}/ChooseRegion', headers=ch_hdr, data=cr_enc, timeout=15, verify=False)
                if cr.status_code == 200:
                    chosen = reg_try
                    break
            if not chosen:
                return None
            time.sleep(0.3)
            _ml_b2, _gld_blob = ggp_minter.mint_login_blobs()
            enc_login_2, enc_getlogin, device_entry = build_majorlogin_payload(
                open_id, access_token, region=reg, client_ver=client_ver, device_entry=device_entry,
                field_108_ml=_ml_b2, field_108_gld=_gld_blob, loading_time=_lt_val,
            )
            mh['X-GA-SV'] = str(int(time.time()))
            r2 = sess.post(f'{major_base}/MajorLogin', headers=mh, data=enc_login_2, timeout=15, verify=False)
            p2 = _extract_major_login(r2.content) if r2.status_code == 200 else None
            if p2 and p2.get('url'):
                token = p2.get('jwt') or token
                surl = p2['url']
                acc_id = p2.get('account_id') or acc_id
                srv_time = p2.get('server_time') or srv_time
                aes_ak = p2.get('aes_ak') or aes_ak
                iv_i = p2.get('iv_i') or iv_i
                ml_city = p2.get('city') or ml_city
                ml_state = p2.get('state') or ml_state
            else:
                return None

        if ml_city or ml_state:
            _, enc_getlogin, _ = build_majorlogin_payload(
                open_id, access_token, region=reg, client_ver=client_ver, device_entry=device_entry,
                field_108_ml=_ml_blob, field_108_gld=_gld_blob, f90=ml_city, f91=ml_state, loading_time=_lt_val,
            )

        if reg in ('IND', 'IN'):
            s_low = str(surl or '').lower()
            if not surl or 'ppmainecoonghj' in s_low or 'client.ind.' in s_low:
                surl = 'https://clientbp.freefireind.in'
        if not surl.startswith(('http://', 'https://')):
            surl = 'https://' + surl
        surl = surl.rstrip('/')

        # Step 5: GetLoginData verification
        gld_hdr = dict(MAJOR_HEADERS)
        gld_hdr['Host'] = surl.replace('https://', '').replace('http://', '').split('/')[0]
        gld_hdr['ReleaseVersion'] = str(rel_ver)
        gld_hdr['X-GA-SV'] = str(int(time.time()))
        gld_hdr['Authorization'] = f'Bearer {token}'
        gr = sess.post(f'{surl}/GetLoginData', headers=gld_hdr, data=enc_getlogin, timeout=15, verify=False)
        if gr.status_code in (429, 503):
            if proxy_url:
                proxy_pool.mark_rate_limited(proxy_url)
            _set_err('rate_limit')
            return 'RATE_LIMIT'
        if gr.status_code != 200 or not gr.content:
            _set_err(f'getlogindata_http_{gr.status_code}')
            return None

        ld = None
        for off in [0, 64, 48, 32, 80, 16, 128, 8, 96]:
            if off >= len(gr.content):
                continue
            c = _dec_proto(gr.content[off:])
            if c and len(c) >= 3:
                ld = c
                break
        if not ld:
            return None

        try:
            level = int(ld.get(6, 1) or 1)
        except Exception:
            level = 1
        acc_id = acc_id or ld.get(1) or ld.get(5)

        jwt_claims = {}
        try:
            pb = token.split('.')[1]
            pad_ = '=' * (-len(pb) % 4)
            jwt_claims = json.loads(base64.urlsafe_b64decode(pb + pad_))
            acc_id = acc_id or jwt_claims.get('account_id') or jwt_claims.get('external_id') or jwt_claims.get('uid')
        except Exception:
            pass
        if not acc_id:
            return None

        locked_region = (jwt_claims.get('lock_region') or reg).upper()
        is_emu = jwt_claims.get('is_emulator')
        emu_score = jwt_claims.get('emulator_score')
        func_b = ld.get(14)
        info_b = ld.get(32)
        func_addrs = func_b.decode('utf-8', 'ignore') if isinstance(func_b, bytes) else (str(func_b or '') or '202.81.106.94:39699')
        info_addrs = info_b.decode('utf-8', 'ignore') if isinstance(info_b, bytes) else (str(info_b or '') or '202.81.106.13:39801')
        exp_val = int(ld.get(7, 48) or 48) if isinstance(ld.get(7), int) else 48

        _save_created_device_entry(str(uid), device_entry)
        if proxy_url:
            proxy_pool.mark_ok(proxy_url)

        return {
            'uid': str(uid),
            'pass': password,
            'name': name,
            'region': locked_region,
            'open_id': open_id,
            'access_token': access_token,
            'jwt': token,
            'ingame_id': int(acc_id),
            'game_url': surl,
            'functional_addrs': func_addrs,
            'informational_addrs': info_addrs,
            'server_time': int(srv_time or time.time()),
            'aes_ak': aes_ak or AES_KEY.hex(),
            'iv_i': iv_i or AES_IV.hex(),
            'client_version': str(client_ver),
            'platform': 4,
            'level': level,
            'exp': exp_val,
            'is_emulator': is_emu,
            'emulator_score': emu_score,
            'rel_ver': str(rel_ver),
            'profile_id': device_entry.get('profile_id', ''),
        }
    except Exception as exc:
        if proxy_url:
            proxy_pool.mark_error(proxy_url)
        ename = type(exc).__name__.lower()
        _set_err('timeout' if 'timeout' in ename else ('proxy_error' if 'proxy' in ename else 'connection_error'))
        return None
    finally:
        if owns_session:
            _return_session(proxy_url, sess)
        else:
            sess.cookies.clear()


def generate_batch(count: int, name_prefix: str = 'OPPY', region: str = 'BD',
                   threads: int = 3, store_path: Path | None = None,
                   clan_id: str | None = None,
                   post_actions: dict | None = None,
                   use_proxy: bool | None = None) -> list[dict]:
    if store_path is None:
        store_path = ACCS_PATH
    reg = str(region or 'BD').upper()
    clan_clean = str(clan_id or '').strip()
    if clan_clean and not clan_clean.isdigit():
        raise ValueError('Guild ID must be numeric')
    opts = dict(post_actions or {})
    bio_text = str(opts.get('bio') or '').strip()[:100]
    do_bundle = bool(opts.get('c_bundle') or opts.get('homer'))
    do_emote = bool(opts.get('emote'))
    friend_uid = str(opts.get('friend_uid') or '').strip()
    if friend_uid and not friend_uid.isdigit():
        raise ValueError('Friend target UID must be numeric')

    proxy_on = (proxy_pool.is_enabled() if use_proxy is None else bool(use_proxy)) and proxy_pool.count() > 0
    try:
        ggp_minter.mint_sessions(1, 2)
    except Exception as exc:
        print(f'  ERROR: libGGP minter unavailable ({type(exc).__name__}: {exc})', flush=True)
        return []
    vc = check_version(reg)
    rel_ver, remote_v, *_ = vc
    guild_note = f' | Auto-Guild: {clan_clean}' if clan_clean else ''
    px_note = f' | Proxy Mode ({proxy_pool.count()} proxies / {proxy_pool.unique_ip_count()} IPs)' if proxy_on else ''
    print(f'  Version: {rel_ver} / {remote_v} | Region: {reg} | Prefix: {name_prefix}{guild_note}{px_note}', flush=True)

    max_t = 100 if proxy_on else 10
    num_threads = max(1, min(int(threads), int(count), max_t))
    accounts: list[dict] = []
    lock = threading.Lock()
    stop = threading.Event()
    state_ctl = {
        'in_flight': 0, 'fails': 0, 'rl_rounds': 0,
        'cooldown_until': 0.0, 'last_ok_ts': time.time(),
    }

    batch_per_proxy = proxy_pool.get_smart_batch() if proxy_on else 1
    hybrid_on = proxy_pool.is_hybrid_direct() if proxy_on else False
    max_per_ip = 1 if (proxy_on and proxy_pool.unique_ip_count() >= max(1, num_threads // 2)) else 2

    def worker():
        sticky_px: str | None = None
        sticky_sess: requests.Session | None = None
        sticky_left = 0

        def _drop_sticky():
            nonlocal sticky_px, sticky_sess, sticky_left
            if sticky_sess is not None:
                _return_session(sticky_px, sticky_sess)
                sticky_sess = None
            if sticky_px is not None:
                proxy_pool.release_proxy(sticky_px)
                sticky_px = None
            sticky_left = 0

        try:
            while not stop.is_set():
                claimed_slot = False
                with lock:
                    if len(accounts) >= count:
                        return
                    wait_sec = 0.0 if proxy_on else (state_ctl['cooldown_until'] - time.time())
                    if wait_sec <= 0 and (len(accounts) + state_ctl['in_flight']) < count:
                        state_ctl['in_flight'] += 1
                        claimed_slot = True
                if wait_sec > 0:
                    _drop_sticky()
                    time.sleep(min(wait_sec, 1.0))
                    continue
                if not claimed_slot:
                    _drop_sticky()
                    time.sleep(0.05)
                    continue

                px = None
                sess_arg = None
                if proxy_on:
                    if sticky_px is not None and sticky_left > 0 and proxy_pool.can_continue_batch(sticky_px):
                        px = sticky_px
                    else:
                        _drop_sticky()
                        px = proxy_pool.acquire_proxy(
                            stop_event=stop,
                            max_per_ip=max_per_ip,
                            include_direct=hybrid_on,
                        )
                        if px is None:
                            with lock:
                                state_ctl['in_flight'] = max(0, state_ctl['in_flight'] - 1)
                            return
                        sticky_px = px
                        sticky_sess = _borrow_session(px)
                        sticky_left = batch_per_proxy
                    sess_arg = sticky_sess

                err_reason = ['']
                res = register_one(
                    region=reg, vc=vc, name_prefix=name_prefix,
                    proxy_url=px, fast_mode=proxy_on, session=sess_arg,
                    last_err_reason=err_reason,
                )

                if isinstance(res, dict):
                    if px:
                        proxy_pool.mark_created(px)
                        sticky_left -= 1
                        if sticky_left <= 0 or not proxy_pool.can_continue_batch(px):
                            _drop_sticky()
                elif px:
                    _drop_sticky()

                if isinstance(res, dict):
                    saved_slot = False
                    with lock:
                        state_ctl['in_flight'] = max(0, state_ctl['in_flight'] - 1)
                        state_ctl['fails'] = 0
                        state_ctl['rl_rounds'] = 0
                        state_ctl['last_ok_ts'] = time.time()
                        if len(accounts) >= count:
                            stop.set()
                            return
                        try:
                            append_account(res, path=str(store_path))
                            accounts.append(res)
                            saved_slot = True
                            n = len(accounts)
                            if n >= count:
                                stop.set()
                        except Exception as exc:
                            print(f"  X Failed saving UID {res['uid']}: {type(exc).__name__}", flush=True)
                    if not saved_slot:
                        continue
                    post_msgs: list[str] = []
                    if clan_clean or bio_text or do_bundle or do_emote or friend_uid:
                        ps = _get_thread_session(proxy_url=None)
                        try:
                            rv = res.get('rel_ver', rel_ver)
                            if clan_clean:
                                clan_ok, clan_detail = request_join_clan(
                                    ps, res['jwt'], res['game_url'], clan_clean,
                                    region=res['region'], rel_ver=rv,
                                )
                                res['clan_ok'] = clan_ok
                                res['clan_detail'] = clan_detail
                                post_msgs.append(f"Guild: {clan_detail or ('ok' if clan_ok else 'failed')}")
                            if do_bundle:
                                b_ok, b_detail = claim_starter_bundle(ps, res['jwt'], res['game_url'], rel_ver=rv)
                                res['bundle_ok'] = b_ok
                                post_msgs.append(b_detail)
                                if b_ok:
                                    try:
                                        _mark_skill_equipped(res['uid'])
                                    except Exception:
                                        pass
                            if do_emote:
                                e_ok, e_detail = equip_emote(ps, res['jwt'], res['game_url'], rel_ver=rv)
                                res['emote_ok'] = e_ok
                                post_msgs.append(e_detail)
                            if bio_text:
                                bio_ok, bio_detail = update_bio(ps, res['jwt'], res['game_url'], bio_text, rel_ver=rv)
                                res['bio_ok'] = bio_ok
                                post_msgs.append(bio_detail)
                            if friend_uid:
                                fr_ok, fr_detail = send_friend_request(ps, res['jwt'], res['game_url'], friend_uid, rel_ver=rv)
                                res['friend_ok'] = fr_ok
                                post_msgs.append(fr_detail)
                        finally:
                            ps.cookies.clear()
                    extras = (' · ' + ' · '.join(post_msgs)) if post_msgs else ''
                    mob = 'Mobile Clean' if res.get('is_emulator') is False else f"Check: {res.get('is_emulator')}"
                    print(
                        f"  Created [{n}/{count}] {res['name']} · UID {res['uid']} · "
                        f"{res['region']} · {mob}{extras}",
                        flush=True,
                    )
                    if not proxy_on and not stop.is_set():
                        time.sleep(random.uniform(1.2, 2.8))
                elif res == 'RATE_LIMIT':
                    with lock:
                        state_ctl['in_flight'] = max(0, state_ctl['in_flight'] - 1)
                        if proxy_on:
                            if time.time() - state_ctl['last_ok_ts'] >= 150.0:
                                stop.set()
                                return
                        else:
                            now = time.time()
                            if now >= state_ctl['cooldown_until']:
                                state_ctl['rl_rounds'] += 1
                                if state_ctl['rl_rounds'] > 4:
                                    stop.set()
                                    return
                                cd = min(15 * state_ctl['rl_rounds'], 45)
                                state_ctl['cooldown_until'] = now + cd
                                print(f'  Server busy — cooling down {cd}s before creating more...', flush=True)
                    time.sleep(0.05 if proxy_on else 1.0)
                else:
                    reason = (err_reason[0] or 'unknown').strip()
                    with lock:
                        state_ctl['in_flight'] = max(0, state_ctl['in_flight'] - 1)
                        state_ctl['fails'] += 1
                        fail_count = state_ctl['fails']
                        fail_limit = max(120, count * 5) if proxy_on else 20
                        if fail_count <= 5 or fail_count % 5 == 0:
                            print(f'  Retry ({fail_count}/{fail_limit}) — server returned {reason}', flush=True)
                        if state_ctl['fails'] >= fail_limit:
                            stop.set()
                            return
                    time.sleep(0.05 if proxy_on else 0.3)
        finally:
            _drop_sticky()

    pool = [threading.Thread(target=worker, daemon=True) for _ in range(num_threads)]
    for t in pool:
        t.start()
    for t in pool:
        t.join()

    print(f'  Finished creating {len(accounts)}/{count} clean {reg} account(s).', flush=True)
    return accounts


def generate_accounts_interactive() -> list[dict]:
    print('\n  Gen Count => ', end='', flush=True)
    try:
        count = int(input().strip())
    except (ValueError, EOFError, KeyboardInterrupt):
        return []
    if count <= 0:
        return []

    print('  Name Prefix [OPPY] => ', end='', flush=True)
    try:
        name_prefix = input().strip() or 'OPPY'
    except (EOFError, KeyboardInterrupt):
        return []

    print('  Region (BD / IND) [BD] => ', end='', flush=True)
    try:
        region = (input().strip() or 'BD').upper()
    except (EOFError, KeyboardInterrupt):
        return []

    print('  Auto-join Guild ID (optional, Enter to skip) => ', end='', flush=True)
    try:
        clan_id = input().strip() or None
    except (EOFError, KeyboardInterrupt):
        return []

    return generate_batch(count, name_prefix=name_prefix, region=region, clan_id=clan_id)
