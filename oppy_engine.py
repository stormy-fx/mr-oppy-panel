# Direct engine launch is supported in addition to the normal app/worker paths.
if __name__ == '__main__':
    from google_dns import install as _install_google_dns
    _install_google_dns()

import os
os.environ.setdefault("PROTOCOL_BUFFERS_PYTHON_IMPLEMENTATION", "python")
import sys
import re
import ssl
import json
import time
import uuid
import hmac
import string
import base64
import random
import hashlib
import asyncio
import queue
from collections import deque
import socket
import struct
import threading
import traceback
import math
from datetime import datetime
from urllib.parse import unquote, urlparse

from rank_config import MATCH_MODE, mode_spec, require_mode

from br_end_watch import BrEndWatch
from br_match_deadline import (
    BR_MATCH_END_FALLBACK_SECONDS, BrMatchAssignments,
    BrMatchDeadlineExpired, BrMatchEndDeadline,
)
from br_lifecycle import (
    BrSessionLife, BrSquadLifecycle, LOCAL_SQUAD_DEATH_REASON,
    next_br_requeue_delay, read_subject_id,
)
from br_rank_startup import (
    BR_RANK_MODE, BrRankLoading, BrRankStartupError,
    build_bodies as build_br_rank_bodies, split_token as split_br_rank_token,
)

import aiohttp
import requests
import urllib3
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad

import major_login_profile
import MajorloginReqBuild_pb2
import PorTs_pb2
from MajorloginResp_pb2 import MajorLoginRes as MajorLoginResponse
from device_profiles import (
    PROFILES as DEVICE_PROFILES,
    build_device_identity,
    upgrade_device_entry,
    dalvik_user_agent,
    get_profile,
)

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

try:
    import br_native as _br_native
    HAS_RUST_NATIVE = True
except ImportError:
    _br_native = None
    HAS_RUST_NATIVE = False

try:
    from protobuf_decoder.protobuf_decoder import Parser
    HAS_PARSER = True
except ImportError:
    HAS_PARSER = False
    Parser = None

import oppy_shield
OPPY_CREDIT = "MR. OPPY"
oppy_shield.verify_credits("oppy_engine")

REGION_LIST = ["IND", "ID", "TH", "ME", "EUROPE", "VN", "BD", "PK", "TW", "RU", "NA", "SAC", "BR", "SG", "US"]

REGION_LANG = {
    "ME": "ar", "IND": "hi", "ID": "id", "VN": "vi", "TH": "th",
    "BD": "bn", "PK": "ur", "TW": "zh", "EUROPE": "fr", "RU": "ru",
    "NA": "na", "SAC": "es", "BR": "pt", "SG": "ms", "US": "us",
}

REGION_GROUP = {
    "IND": "IND",
    "BR": "AMERICA", "US": "AMERICA", "NA": "AMERICA", "SAC": "AMERICA",
    "ID": "OTHERS", "TH": "OTHERS", "ME": "OTHERS", "EUROPE": "OTHERS",
    "VN": "OTHERS", "BD": "OTHERS", "PK": "OTHERS", "TW": "OTHERS",
    "RU": "OTHERS", "SG": "OTHERS",
}

REGION_URLS = {
    "IND": {"server": "https://loginbp.ppmainecoonghj.com/", "client": "https://clientbp.freefireind.in/"},
    "AMERICA": {"server": "https://loginbp.ppmainecoonghj.com/", "client": "https://client.us.freefiremobile.com/"},
    "OTHERS": {"server": "https://loginbp.ppmainecoonghj.com/", "client": "https://clientbp.ppmainecoonghj.com/"},
}

APP_ID = 100067
CLIENT_TYPE = 2
SOURCE = 2
KEY, IV, SECRET = oppy_shield.unlock_secrets("oppy_engine")

GARENA_BASE = "https://100067.connect.garena.com/api/v2/oauth"
REGISTER_URL = f"{GARENA_BASE}/guest:register"
GRANT_URL = f"{GARENA_BASE}/guest/token:grant"
DATADOME_URL = "https://datadome.garena.com/js/"
VER_URL_BASE = "https://version.ggwhitehawk.com/live/ver.php"
VER_URL_IND = "https://version.freefireind.in/live/ver.php"
PLAYSTORE_URL = "https://play.google.com/store/apps/details?id=com.dts.freefireth&hl=en&gl=US"

MIN_REGISTER_INTERVAL = 1.0
REGISTER_BACKOFF_START = 10.0
REGISTER_BACKOFF_MAX = 60.0
REGISTER_MAX_RETRIES = 6
DATADOME_MAX_RETRIES = 4
VER_MAX_ATTEMPTS = 3

USER_AGENT_MSDK = "GarenaMSDK/4.0.44(V2538 ;Android 16;en;US;app 1.135.1 2019121489;)"
USER_AGENT_UNITY = "UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)"
USER_AGENT_WEB = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"

_KEYSTREAM = bytes([
    0x30, 0x30, 0x30, 0x32, 0x30, 0x31, 0x37, 0x30, 0x30, 0x30, 0x30, 0x30, 0x32, 0x30, 0x31, 0x37,
    0x30, 0x30, 0x30, 0x30, 0x30, 0x32, 0x30, 0x31, 0x37, 0x30, 0x30, 0x30, 0x30, 0x30, 0x32, 0x30,
])

SESSION_HASH = "1ac4b80ecf0478a44203bf8fac6120f5"

ACCOUNTS_FILE = "accs.txt"
CLAN_TRACKER_FILE = "clan_tracker.json"
UDP_LOG_FILE = "udp_logs.txt"
ENABLE_VERBOSE_PACKET_LOGS = False
ENABLE_MOVE_STATE_LOGS = (os.environ.get("BR_MOVE_LOGS") != "0")
AUTO_ACCEPT_FRIEND_REQUESTS = True

REGION = "IND"
LANG_CODE = "hi"

SETTLE_AFTER_ALL_JOIN = 1.5
SQUAD_PLAYERS = 4
BR_MODE_ID = 1
CS_MODE_ID = 15
CS_RANK_MODE = 6
BR_MAP_ID = 1


def normalize_match_mode(value=None):
    """This standalone build has one supported queue; reject the other mode."""
    return require_mode(value)


def assignment_mode(value, default_mode_id):
    """Parse an assignment mode, defaulting only missing/zero values."""
    if value in (None, "", 0, "0"):
        return int(default_mode_id)
    try:
        return int(value)
    except (TypeError, ValueError, OverflowError):
        return None


def is_br_rank_assignment(game_mode, match_mode):
    """Require explicit assignment evidence, not a missing-field default."""
    return (type(game_mode) in (int, str) and type(match_mode) in (int, str)
            and assignment_mode(game_mode, 0) == BR_MODE_ID
            and assignment_mode(match_mode, 0) == BR_RANK_MODE)


def is_expected_br_assignment(game_mode, match_mode, expected_queue='BR'):
    """Validate assigned game_mode + match_mode against the selected BR queue."""
    spec = mode_spec(expected_queue)
    return (
        type(game_mode) in (int, str)
        and type(match_mode) in (int, str)
        and assignment_mode(game_mode, 0) == spec['game_mode']
        and assignment_mode(match_mode, 0) == spec['match_mode']
    )


_PLAY_VERSION = "1.135.8"
_OB_VERSION = "OB56"

HARDCODED_CONFIG = {
    "latest_release_version": "OB56",
    "remote_version": "1.135.8",
    "version_code": "2019121489",
    "cdn_url": "https://dl-bs.ggpolarbear.com/live/ABHotUpdates/",
    "abhotupdate_cdn_url": "https://core-bs.ggpolarbear.com/live/ABHotUpdates/",
    "client_ip": "103.200.36.133",
    "vercfg_sign": "1.1fc70e642585fce3",
    "region": REGION,
    "lang": LANG_CODE,
    "country_code": REGION,
    "server_url": "https://loginbp.ppmainecoonghj.com/",
    "client_url": "https://clientbp.freefireind.in/",
}

GARENA_SERVER_X25519_PUB = bytes.fromhex(
    "72d1f67b45462f70aaaba5dde1ed7b5c9e098433fdd7addd7a919afb7c4f1415"
)
_X25519_P = (1 << 255) - 19
_X25519_A24 = 121665
_X25519_BASE9 = (9).to_bytes(32, "little")


def _x25519_cswap(swap: int, x2: int, x3: int) -> tuple[int, int]:
    dummy = swap * ((x2 - x3) % _X25519_P)
    return (x2 - dummy) % _X25519_P, (x3 + dummy) % _X25519_P


def x25519_scalar_mult(k_bytes: bytes, u_bytes: bytes) -> bytes:
    """RFC 7748 Curve25519 scalar multiplication."""
    k = bytearray(k_bytes)
    k[0] &= 248
    k[31] &= 127
    k[31] |= 64
    k_int = int.from_bytes(k, "little")
    u = bytearray(u_bytes)
    u[31] &= 127
    x1 = int.from_bytes(u, "little") % _X25519_P
    x2, z2, x3, z3, swap = 1, 0, x1, 1, 0
    p = _X25519_P
    for t in range(254, -1, -1):
        kt = (k_int >> t) & 1
        swap ^= kt
        x2, x3 = _x25519_cswap(swap, x2, x3)
        z2, z3 = _x25519_cswap(swap, z2, z3)
        swap = kt
        a = (x2 + z2) % p
        aa = (a * a) % p
        b = (x2 - z2) % p
        bb = (b * b) % p
        e = (aa - bb) % p
        c = (x3 + z3) % p
        d = (x3 - z3) % p
        da = (d * a) % p
        cb = (c * b) % p
        x3 = pow((da + cb) % p, 2, p)
        z3 = (x1 * pow((da - cb) % p, 2, p)) % p
        x2 = (aa * bb) % p
        z2 = (e * (aa + _X25519_A24 * e)) % p
    x2, _ = _x25519_cswap(swap, x2, x3)
    z2, _ = _x25519_cswap(swap, z2, z3)
    return ((x2 * pow(z2, p - 2, p)) % p).to_bytes(32, "little")


def generate_rudp_session_keys() -> tuple[bytes, str, bytes]:
    """Generate `(priv, pub_hex, session_secret_key)` for RUDP #448 X25519 exchange."""
    priv = os.urandom(32)
    pub_bytes = x25519_scalar_mult(priv, _X25519_BASE9)
    shared = x25519_scalar_mult(priv, GARENA_SERVER_X25519_PUB)
    session_key = hashlib.blake2b(b"219ABDE489209452", digest_size=16, key=shared).digest()
    return priv, pub_bytes.hex(), session_key


def is_original_key_cmd(cmd: int) -> bool:
    """Commands in this set use the handshake udp_key for TEA-CBC body encryption."""
    c = int(cmd)
    return (1 <= c <= 6) or c in (100, 130, 447, 448)

_print_lock = threading.Lock()
_file_lock = threading.Lock()
_gate_lock = threading.Lock()
_dd_lock = threading.Lock()
_count_lock = threading.Lock()

_last_register_time = 0.0
_success_count = 0
_failure_count = 0

_dd_session_cookie = None
_dd_expires_at = 0.0

_log_lock = threading.Lock()
_UDP_LOG_QUEUE = queue.SimpleQueue()
_UDP_LOG_WRITER_LOCK = threading.Lock()
_UDP_LOG_WRITER_STARTED = False
_PENDING_FRIEND_ACCEPT_TASKS = set()

def _udp_log_writer_loop():
    cur_path = None
    cur_file = None
    while True:
        item = _UDP_LOG_QUEUE.get()
        batch = [item]
        while len(batch) < 256:
            try:
                batch.append(_UDP_LOG_QUEUE.get_nowait())
            except queue.Empty:
                break
        try:
            for entry in batch:
                kind = entry[0]
                if kind == 0:
                    _, target_path, line = entry
                    if target_path != cur_path or cur_file is None:
                        if cur_file is not None:
                            try:
                                cur_file.close()
                            except OSError:
                                pass
                            cur_file = None
                        cur_path = target_path
                        try:
                            cur_file = open(cur_path, "a", encoding="utf-8", buffering=65536)
                        except OSError:
                            cur_file = None
                    if cur_file is not None:
                        cur_file.write(line)
                elif kind == 1:
                    _, target_path, header, evt = entry
                    if cur_file is not None:
                        try:
                            cur_file.close()
                        except OSError:
                            pass
                        cur_file = None
                    cur_path = target_path
                    try:
                        with open(cur_path, "w", encoding="utf-8") as wf:
                            wf.write(header)
                        cur_file = open(cur_path, "a", encoding="utf-8", buffering=65536)
                    except OSError:
                        cur_file = None
                    if evt is not None:
                        evt.set()
                elif kind == 2:
                    _, evt = entry
                    if cur_file is not None:
                        cur_file.flush()
                    if evt is not None:
                        evt.set()
            if cur_file is not None:
                cur_file.flush()
        except OSError:
            if cur_file is not None:
                try:
                    cur_file.close()
                except OSError:
                    pass
                cur_file = None

def _ensure_udp_log_writer():
    global _UDP_LOG_WRITER_STARTED
    if _UDP_LOG_WRITER_STARTED:
        return
    with _UDP_LOG_WRITER_LOCK:
        if not _UDP_LOG_WRITER_STARTED:
            t = threading.Thread(target=_udp_log_writer_loop, name="udp-log-writer", daemon=True)
            t.start()
            _UDP_LOG_WRITER_STARTED = True

def _enqueue_udp_log(line):
    _ensure_udp_log_writer()
    _UDP_LOG_QUEUE.put((0, UDP_LOG_FILE, line))

def _reset_udp_log(header):
    _ensure_udp_log_writer()
    evt = threading.Event()
    _UDP_LOG_QUEUE.put((1, UDP_LOG_FILE, header, evt))
    evt.wait(timeout=1.0)

def flush_udp_log(timeout=1.0):
    if not _UDP_LOG_WRITER_STARTED:
        return
    evt = threading.Event()
    _UDP_LOG_QUEUE.put((2, evt))
    evt.wait(timeout=timeout)

MOVE_HZ = 10.0
MOVE_INTERVAL = 1.0 / MOVE_HZ
DASH_VEL = 542
STEP_PER_TICK = DASH_VEL  # Legacy baseline; profile-aware planning uses brain.move_speed.
STICK_DIST = 1200.0
CHASE_Y_LERP = 0.5
POSE_STANDING = 0
POSE_DASHING = 2
# Jump arc parameters matched to live client ground jumps (+1.05..1.12m crest).
JUMP_PHYSX_STATE = 1
JUMP_PHYSX_POSE = 11
JUMP_INITIAL_Y_DELTA = 460
JUMP_INITIAL_VELOCITY_Y = 460
JUMP_INTERVAL_SECONDS = (16.0, 26.0)
ENABLE_EXPERIMENTAL_JUMP = False
ENABLE_ACTIVE_SKILL = False
ENABLE_ZONE_FOLLOW = False
ENABLE_PASSTHROUGH_MOVE = True
ENABLE_ENEMY_ORBIT = False
ENABLE_AUTO_LOOT = False
# Keep raw #104/#106 disabled until real GIN_CHECK_INFO + andk + ballistic floats are solved; use Homer #248/#543 + #111 loot.
ENABLE_COMBAT = False
ENABLE_PLANE_UNFOLLOW = True
CMD_PLAYER_STATE_UPLOAD = 20001
CMD_PHASE_TICK_20000 = 20000
CMD_LOADING_END = 899
CMD_FORCE_SYNC_CONFIRM = 146
CMD_USE_ACTIVE_SKILL = 248
CMD_PUSH_AUTOFLIGHT_ENEMY = 543
CMD_NOT_HIGH_PING = 737
CMD_SYSTEM_INFO = 1026
CMD_SYNC_LOADOUT_SUPPORT = 1446
CMD_START_FIRE = 104
CMD_STOP_FIRE = 105
CMD_DAMAGE = 106
CMD_SWAP_WEAPON = 108
CMD_PICKUP = 111
CMD_RELOAD_START = 133
CMD_RELOAD_END = 134
SKILL_HOMER = 5506
ACTIVE_SKILL_INITIAL_DELAY_SECONDS = (4.0, 9.0)
ACTIVE_SKILL_INTERVAL_SECONDS = (61.0, 64.0)
HOMER_RETRY_LOCK_SECONDS = 4.5
HOMER_FALLBACK_READY_SECONDS = 65.0
PICKUP_RANGE_MM = 2800.0
LOOT_SEEK_RADIUS_MM = 60000.0
PICKUP_RETRY_SECONDS = 1.5
COMBAT_RANGE_MM = 65000.0
PISTOL_COMBAT_RANGE_MM = 25000.0
SHOTGUN_COMBAT_RANGE_MM = 30000.0
COMBAT_INITIAL_DELAY_SECONDS = 1.5
COMBAT_FIRE_INTERVAL_SECONDS = (0.12, 0.20)
PISTOL_FIRE_INTERVAL_SECONDS = (0.20, 0.28)
COMBAT_BURST_SHOTS = 6
COMBAT_RELOAD_SECONDS = 1.15
COMBAT_MAG_SIZE = 30
_MELEE_IDS = frozenset({1, 16, 34, 51})
_PISTOL_IDS = frozenset({20, 53, 58})
_SHOTGUN_IDS = frozenset({5, 41, 50, 75, 86, 89, 197, 812})
_PRIMARY_FIREARM_IDS = frozenset({
    2, 5, 6, 7, 8, 12, 13, 14, 15, 18, 21, 24, 28, 30, 32, 33, 36, 39, 41,
    46, 48, 49, 50, 54, 57, 74, 75, 86, 88, 89, 99, 150, 181, 197, 812, 814, 21006,
})
_AMMO_IDS = frozenset({201, 203, 204, 205, 207, 213, 221})


def _weapon_profile(slot, item_id, mag_hint=0):
    """Return firearm combat parameters (is_firearm, range_mm, mag, iv, dmg_body, dmg_head, burst)."""
    slot_i = int(slot) if slot is not None else -1
    iid = int(item_id or 0)
    if slot_i not in (0, 1, 2) or iid <= 0 or iid in _MELEE_IDS:
        return None
    hint = int(mag_hint or 0)
    if slot_i == 2 or iid in _PISTOL_IDS:
        default_mag = 16 if iid == 58 else (3 if iid == 53 else (2 if iid == 20 else 15))
        mag = hint if 1 <= hint <= 60 else default_mag
        return {
            "slot": slot_i, "item_id": iid, "is_primary": False,
            "range_mm": PISTOL_COMBAT_RANGE_MM, "mag": mag,
            "interval": PISTOL_FIRE_INTERVAL_SECONDS,
            "dmg_body": 22, "dmg_head": 48, "burst": 4,
        }
    is_shotgun = iid in _SHOTGUN_IDS
    mag = hint if 1 <= hint <= 150 else (6 if is_shotgun else COMBAT_MAG_SIZE)
    return {
        "slot": slot_i, "item_id": iid, "is_primary": True,
        "range_mm": SHOTGUN_COMBAT_RANGE_MM if is_shotgun else COMBAT_RANGE_MM,
        "mag": mag,
        "interval": (0.28, 0.40) if is_shotgun else COMBAT_FIRE_INTERVAL_SECONDS,
        "dmg_body": 36 if is_shotgun else 30,
        "dmg_head": 64 if is_shotgun else 58,
        "burst": 3 if is_shotgun else COMBAT_BURST_SHOTS,
    }
_COMBAT_TOKEN_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ234679abcdefghijklmnpt"
_SKILL_MSG_KEYS = (0x5B, 0x5C, 0x5D, 0x5F, 0x60, 0x61, 0x62, 0x63)
CMD_GETOFF_VEHICLE = 126
CMD_PARACHUTE_BECOME_FREE = 402
CMD_ENTER_SKY_FALLING = 582
CMD_REQUEST_PARACHUTE_LEADER = 1568
CMD_REQUEST_SWITCH_PHYSX_STATE = 3582
CMD_AUTH_SWITCH_PHYSX_STATE = 3583
PLANE_ALTITUDE_MIN_CM = 200000
PLANE_CRUISE_MIN_CM = 340000
MID_PLANE_JUMP_DELAY_SECONDS = (15.5, 18.5)
# Engine coordinates on S2C #2001/#2012 are in millimeters (100m = 100000mm).
HOMER_EFFECTIVE_RANGE_CM = 95000.0
HOMER_LOCK_MAX_RANGE_MM = 100000.0
CHAT_FOLLOW_TRIGGERS = (1, 2)

# Reference JSON for offline validation only; runtime movement profiles are embedded below.
MOVEMENT_PROFILE_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                     "udp_movement_profiles.json")
_MOVEMENT_PROFILES = None

# Runtime movement profiles are embedded here; packet generation does not read JSON.
# Offline source digest: 844ff6dad3a3d0229b261678b0cc3dfac5966f0be29afcdb9b8ef34a00e25c02
# The 268 tuple rows below follow this field order:
_BUILTIN_MOVEMENT_PROFILE_FIELDS = (
    "stick_a", "stick_b", "input_a", "input_b", "physx_state",
    "physx_pose", "facing_yaw", "facing_pitch", "relative_yaw", "speed",
)
_BUILTIN_MOVEMENT_PROFILE_ROWS = (
    (27, 198, 27, 198, 0, 0, -10.378, -11.205, 2.3526430127232345, 390),
    (33, 198, 33, 198, 0, 2, -10.378, -11.205, 0.25332834460218123, 546),
    (33, 198, 33, 198, 0, 2, -10.378, -11.205, 0.570630596174567, 546),
    (33, 198, 33, 198, 0, 2, -10.378, -11.205, 0.6740705152620308, 546),
    (33, 198, 33, 198, 0, 2, -10.378, -11.205, 0.6740705152620308, 546),
    (33, 198, 33, 198, 0, 2, -10.378, -11.205, 0.6740705152620308, 546),
    (177, 89, 177, 89, 0, 0, -10.378, -11.205, -106.58309864463288, 390),
    (179, 85, 179, 85, 0, 0, -10.378, -11.205, -105.33195378081126, 390),
    (179, 83, 179, 83, 0, 0, -10.378, -11.205, -104.67442573990958, 390),
    (179, 83, 179, 83, 0, 0, -10.378, -11.205, -104.67442573990958, 390),
    (181, 83, 181, 83, 0, 0, -10.378, -11.205, -104.67442573990958, 390),
    (181, 83, 181, 83, 0, 0, -10.378, -11.205, -104.67442573990958, 390),
    (31, 198, 31, 198, 0, 0, -10.378, -11.205, 1.2296903030002397, 390),
    (31, 198, 31, 198, 0, 0, -10.378, -11.205, 1.0846914006028783, 390),
    (31, 198, 31, 198, 0, 0, -10.378, -11.205, 1.0846914006028783, 390),
    (31, 198, 31, 198, 0, 0, -10.378, -11.205, 1.0846914006028783, 390),
    (31, 198, 31, 198, 0, 0, -10.378, -11.205, 1.0846914006028783, 390),
    (31, 198, 31, 198, 0, 0, -10.378, -11.205, 1.0846914006028783, 390),
    (198, 30, 198, 30, 0, 0, -10.378, -11.205, 91.90039149297007, 390),
    (198, 24, 198, 24, 0, 0, -10.378, -11.205, 93.59945295144337, 390),
    (198, 24, 198, 24, 0, 0, -10.378, -11.205, 93.74548538486152, 390),
    (200, 22, 200, 22, 0, 0, -10.378, -11.205, 94.18409503284903, 390),
    (200, 20, 200, 20, 0, 0, -10.378, -11.205, 94.78439655088778, 390),
    (200, 16, 200, 16, 0, 0, -10.378, -11.205, 96.10353130711576, 390),
    (200, 12, 200, 12, 0, 0, -10.378, -11.205, 96.84751691123995, 390),
    (200, 12, 200, 12, 0, 0, -10.378, -11.205, 96.99427116966899, 390),
    (200, 12, 200, 12, 0, 0, -10.378, -11.205, 96.99427116966899, 390),
    (33, 198, 33, 198, 0, 0, -10.378, -11.205, 0.25853326641862395, 390),
    (35, 198, 35, 198, 0, 0, -10.378, -11.205, 0.19137024005522107, 390),
    (39, 196, 39, 196, 0, 0, -10.378, -11.205, -1.3064093607430323, 390),
    (65, 190, 65, 190, 0, 0, -10.378, -11.205, -8.710129737561346, 390),
    (65, 190, 65, 190, 0, 0, -10.378, -11.205, -8.801008025810717, 390),
    (175, 91, 175, 91, 0, 0, -10.378, -11.205, -107.32478508574313, 390),
    (179, 87, 179, 87, 0, 0, -10.378, -11.205, -105.98970713709407, 390),
    (181, 83, 181, 83, 0, 0, -10.378, -11.205, -104.34580027834943, 390),
    (181, 81, 181, 81, 0, 0, -10.378, -11.205, -103.68893429029087, 390),
    (181, 79, 181, 79, 0, 0, -10.378, -11.205, -103.55461630809151, 390),
    (181, 79, 181, 79, 0, 0, -10.378, -11.205, -103.36073674242745, 390),
    (181, 79, 181, 79, 0, 0, -10.378, -11.205, -103.36073674242745, 390),
    (181, 79, 181, 79, 0, 0, -10.378, -11.205, -103.36073674242745, 390),
    (181, 79, 181, 79, 0, 0, -10.378, -11.205, -103.36073674242745, 390),
    (64, 189, 64, 189, 0, 0, -10.378, -11.205, 171.80341917200036, 390),
    (68, 187, 68, 187, 0, 0, -10.378, -11.205, 170.68451802856157, 390),
    (68, 187, 68, 187, 0, 0, -10.378, -11.205, 170.45759402159024, 390),
    (68, 187, 68, 187, 0, 0, -10.378, -11.205, 170.40746385515, 390),
    (68, 187, 68, 187, 0, 0, -10.378, -11.205, 170.40746385515, 390),
    (68, 187, 68, 187, 0, 0, -10.378, -11.205, 170.40746385515, 390),
    (68, 187, 68, 187, 0, 0, -10.378, -11.205, 170.45759402159024, 390),
    (68, 187, 68, 187, 0, 0, -10.378, -11.205, 170.45759402159024, 390),
    (68, 187, 68, 187, 0, 0, -10.378, -11.205, 170.45759402159024, 390),
    (53, 192, 53, 192, 0, 2, -10.378, -11.205, -5.365397011528671, 546),
    (55, 192, 55, 192, 0, 2, -10.378, -11.205, -5.6682432839796775, 546),
    (57, 192, 57, 192, 0, 2, -10.378, -11.205, -6.794253273020217, 546),
    (59, 190, 59, 190, 0, 2, -10.378, -11.205, -7.0949213431357805, 546),
    (59, 190, 59, 190, 0, 2, -10.378, -11.205, -7.0949213431357805, 546),
    (57, 192, 57, 192, 0, 2, -10.378, -11.205, -6.331294361852855, 546),
    (55, 192, 55, 192, 0, 2, -10.378, -11.205, -6.130091332893102, 546),
    (200, 0, 200, 0, 0, 0, -10.378, -11.205, 100.5272074218567, 390),
    (200, 3, 200, 3, 0, 0, -10.378, -11.205, 101.55313323723936, 390),
    (200, 3, 200, 3, 0, 0, -10.378, -11.205, 101.84680071438584, 390),
    (200, 3, 200, 3, 0, 0, -10.378, -11.205, 101.84680071438584, 390),
    (200, 3, 200, 3, 0, 0, -10.378, -11.205, 101.84680071438584, 390),
    (200, 3, 200, 3, 0, 0, -10.378, -11.205, 101.84680071438584, 390),
    (199, 3, 199, 3, 0, 0, -10.378, -11.205, -80.6502753737599, 390),
    (199, 5, 199, 5, 0, 0, -10.378, -11.205, -81.09080071438582, 390),
    (199, 3, 199, 3, 0, 0, -10.378, -11.205, -80.79713323723936, 390),
    (199, 3, 199, 3, 0, 0, -10.378, -11.205, -80.79713323723936, 390),
    (199, 1, 199, 1, 0, 0, -10.378, -11.205, -80.35652103425483, 390),
    (199, 0, 199, 0, 0, 0, -10.378, -11.205, -79.91582193465071, 390),
    (199, 0, 199, 0, 0, 0, -10.378, -11.205, -79.91582193465071, 390),
    (199, 11, 199, 11, 0, 0, -10.378, -11.205, -83.31814200698597, 390),
    (199, 13, 199, 13, 0, 0, -10.378, -11.205, -83.44585060275257, 390),
    (33, 198, 33, 198, 0, 0, -10.378, -11.205, 0.45538333491117555, 390),
    (31, 198, 31, 198, 0, 0, -10.378, -11.205, 1.1827324574830698, 390),
    (25, 198, 25, 198, 0, 0, -10.378, -11.205, 2.851426941641506, 390),
    (23, 198, 23, 198, 0, 0, -10.378, -11.205, 3.4535089458361483, 390),
    (21, 198, 21, 198, 0, 2, -10.378, -11.205, 3.7479110137290093, 546),
    (21, 200, 21, 200, 0, 2, -10.378, -11.205, 4.165467263958789, 546),
    (21, 200, 21, 200, 0, 2, -10.378, -11.205, 4.281125571929607, 546),
    (21, 198, 21, 198, 0, 2, -10.378, -11.205, 3.7357651746717977, 546),
    (35, 196, 35, 196, 0, 2, -10.378, -11.205, 0.035601002111292246, 546),
    (35, 196, 35, 196, 0, 2, -10.378, -11.205, 0.035601002111292246, 546),
    (35, 196, 35, 196, 0, 2, -10.378, -11.205, 0.035601002111292246, 546),
    (170, 103, 170, 103, 0, 0, -10.378, -11.205, 131.77254374908216, 390),
    (174, 99, 174, 99, 0, 0, -10.378, -11.205, 130.43317716475724, 390),
    (176, 95, 176, 95, 0, 0, -10.378, -11.205, 128.9884596659652, 390),
    (176, 93, 176, 93, 0, 0, -10.378, -11.205, 128.25996358287125, 390),
    (178, 91, 178, 91, 0, 0, -10.378, -11.205, 127.86285851961298, 390),
    (178, 89, 178, 89, 0, 0, -10.378, -11.205, 127.40351251116402, 390),
    (180, 87, 180, 87, 0, 0, -10.378, -11.205, 126.61376871323131, 390),
    (184, 79, 184, 79, 0, 0, -10.378, -11.205, 123.90598433197903, 390),
    (184, 77, 184, 77, 0, 0, -10.378, -11.205, 123.32571804019585, 390),
    (184, 77, 184, 77, 0, 0, -10.378, -11.205, 123.32571804019585, 390),
    (25, 197, 25, 197, 0, 0, -10.378, -11.205, -162.25523074183008, 390),
    (19, 197, 19, 197, 0, 0, -10.378, -11.205, -164.02839655088775, 390),
    (19, 197, 19, 197, 0, 0, -10.378, -11.205, -164.02839655088775, 390),
    (19, 197, 19, 197, 0, 0, -10.378, -11.205, -164.02839655088775, 390),
    (17, 197, 17, 197, 0, 0, -10.378, -11.205, -164.174699375072, 390),
    (17, 197, 17, 197, 0, 0, -10.378, -11.205, -164.174699375072, 390),
    (17, 197, 17, 197, 0, 0, -10.378, -11.205, -164.4675170161995, 390),
    (13, 199, 13, 199, 0, 0, -10.378, -11.205, -165.6310869015702, 390),
    (4, 199, 4, 199, 0, 0, -10.378, -11.205, -170.51023549523978, 390),
    (10, 199, 10, 199, 0, 0, -10.378, -11.205, -172.27132880319039, 390),
    (10, 199, 10, 199, 0, 0, -10.378, -11.205, -172.4182862638454, 390),
    (10, 199, 10, 199, 0, 0, -10.378, -11.205, -172.4182862638454, 390),
    (10, 199, 10, 199, 0, 0, -10.378, -11.205, -172.4182862638454, 390),
    (155, 124, 57, 192, 0, 2, -10.378, -11.205, -41.4488623384737, 390),
    (13, 200, 13, 200, 0, 2, -10.378, -11.205, 6.284912131331907, 546),
    (13, 200, 13, 200, 0, 2, -10.378, -11.205, 6.284912131331907, 546),
    (13, 200, 13, 200, 0, 2, -10.378, -11.205, 6.284912131331907, 546),
    (15, 200, 15, 200, 0, 2, -10.378, -11.205, 5.526883904698451, 546),
    (15, 200, 15, 200, 0, 2, -10.378, -11.205, 5.5357753022210545, 546),
    (35, 196, 35, 196, 0, 2, -10.378, -11.205, 0.035601002111292246, 546),
    (35, 196, 35, 196, 0, 2, -10.378, -11.205, 0.035601002111292246, 546),
    (35, 196, 35, 196, 0, 2, -10.378, -11.205, 0.035601002111292246, 546),
    (195, 37, 195, 37, 0, 0, -10.378, -11.205, -90.72161854886411, 390),
    (197, 25, 197, 25, 0, 0, -10.378, -11.205, -87.33389241265888, 390),
    (197, 21, 197, 21, 0, 0, -10.378, -11.205, -86.10839557250351, 390),
    (197, 21, 197, 21, 0, 0, -10.378, -11.205, -85.81590496715098, 390),
    (197, 21, 197, 21, 0, 0, -10.378, -11.205, -85.80006490212833, 390),
    (197, 21, 197, 21, 0, 0, -10.378, -11.205, -85.80006490212833, 390),
    (197, 21, 197, 21, 0, 0, -10.378, -11.205, -85.80006490212833, 390),
    (197, 21, 197, 21, 0, 0, -10.378, -11.205, -85.80006490212833, 390),
    (197, 21, 197, 21, 0, 0, -10.378, -11.205, -85.80006490212833, 390),
    (197, 21, 197, 21, 0, 0, -10.378, -11.205, -85.94598360503728, 390),
    (197, 21, 197, 21, 0, 0, -10.378, -11.205, -86.10839557250351, 390),
    (197, 23, 197, 23, 0, 0, -10.378, -11.205, -86.40054704855665, 390),
    (42, 195, 44, 195, 0, 0, -10.378, -11.205, 178.29426558147316, 390),
    (46, 193, 46, 193, 0, 0, -10.378, -11.205, 177.01957037132962, 390),
    (48, 193, 48, 193, 0, 0, -10.378, -11.205, 176.87654914817108, 390),
    (48, 193, 48, 193, 0, 0, -10.378, -11.205, 176.7336991587536, 390),
    (48, 193, 48, 193, 0, 0, -10.378, -11.205, 176.7336991587536, 390),
    (48, 193, 48, 193, 0, 0, -10.378, -11.205, 176.7336991587536, 390),
    (48, 193, 48, 193, 0, 0, -10.378, -11.205, 176.7336991587536, 390),
    (48, 193, 48, 193, 0, 0, -10.378, -11.205, 176.7336991587536, 390),
    (48, 193, 48, 193, 0, 0, -10.378, -11.205, 176.7336991587536, 390),
    (48, 193, 48, 193, 0, 0, -10.378, -11.205, 176.7336991587536, 390),
    (48, 193, 48, 193, 0, 0, -10.378, -11.205, 176.7336991587536, 390),
    (48, 193, 48, 193, 0, 0, -10.378, -11.205, 176.7336991587536, 390),
    (190, 64, 188, 68, 0, 0, -10.378, -11.205, 81.69285285688045, 390),
    (188, 68, 188, 68, 0, 0, -10.378, -11.205, 80.5957102838749, 390),
    (188, 68, 188, 68, 0, 0, -10.378, -11.205, 80.5957102838749, 390),
    (188, 68, 188, 68, 0, 0, -10.378, -11.205, 80.5957102838749, 390),
    (188, 68, 188, 68, 0, 0, -10.378, -11.205, 80.5957102838749, 390),
    (188, 68, 188, 68, 0, 0, -10.378, -11.205, 80.5957102838749, 390),
    (188, 68, 188, 68, 0, 0, -10.378, -11.205, 80.5957102838749, 390),
    (188, 68, 188, 68, 0, 0, -10.378, -11.205, 80.45759402159024, 390),
    (188, 68, 188, 68, 0, 0, -10.378, -11.205, 80.45759402159024, 390),
    (51, 194, 51, 194, 0, 2, -10.378, -11.205, -4.765394867709432, 546),
    (51, 194, 51, 194, 0, 2, -10.378, -11.205, -4.600774642449494, 546),
    (51, 194, 51, 194, 0, 2, -10.378, -11.205, -4.472338298984226, 546),
    (51, 194, 51, 194, 0, 2, -10.378, -11.205, -4.472338298984226, 546),
    (51, 194, 51, 194, 0, 2, -10.378, -11.205, -4.600774642449494, 546),
    (46, 193, 46, 193, 0, 0, -10.378, -11.205, 176.8075656148385, 390),
    (44, 195, 44, 195, 0, 0, -10.378, -11.205, 177.76939320663377, 390),
    (44, 195, 44, 195, 0, 0, -10.378, -11.205, 177.94476481190435, 390),
    (44, 195, 44, 195, 0, 0, -10.378, -11.205, 177.94476481190435, 390),
    (44, 195, 44, 195, 0, 0, -10.378, -11.205, 177.94476481190435, 390),
    (44, 195, 44, 195, 0, 0, -10.378, -11.205, 177.94476481190435, 390),
    (44, 195, 44, 195, 0, 0, -10.378, -11.205, 177.94476481190435, 390),
    (44, 195, 44, 195, 0, 0, -10.378, -11.205, 177.94476481190435, 390),
    (120, 160, 33, 198, 0, 2, -10.378, -11.205, 47.34101096503014, 390),
    (35, 196, 35, 196, 0, 2, -10.378, -11.205, -0.08668003048163087, 546),
    (35, 196, 35, 196, 0, 2, -10.378, -11.205, -0.2738620066095905, 546),
    (35, 196, 35, 196, 0, 2, -10.378, -11.205, -0.17077659271558332, 546),
    (19, 200, 19, 200, 0, 2, -10.378, -11.205, 4.273883471559998, 546),
    (196, 35, 196, 35, 0, 0, -10.378, -11.205, 110.907069138964, 390),
    (196, 39, 196, 39, 0, 0, -10.378, -11.205, 111.60160037534831, 390),
    (196, 39, 196, 39, 0, 0, -10.378, -11.205, 111.60160037534831, 390),
    (196, 39, 196, 39, 0, 0, -10.378, -11.205, 111.77443836628572, 390),
    (196, 39, 196, 39, 0, 0, -10.378, -11.205, 111.77443836628572, 390),
    (196, 39, 196, 39, 0, 0, -10.378, -11.205, 111.77443836628572, 390),
    (196, 39, 196, 39, 0, 0, -10.378, -11.205, 111.77443836628572, 390),
    (196, 39, 196, 39, 0, 0, -10.378, -11.205, 111.91849774660932, 390),
    (200, 15, 200, 15, 0, 0, 92.566, -12.912, 2.2829576150331263, 390),
    (200, 9, 200, 9, 0, 0, 92.566, -12.912, 0.37720691288399166, 390),
    (200, 11, 200, 11, 0, 0, 92.566, -12.912, 0.9735591685499685, 390),
    (200, 4, 200, 4, 0, 2, 92.566, -12.912, -3.8273546362037223, 546),
    (200, 4, 200, 4, 0, 2, 92.566, -12.912, -3.7222715830616835, 546),
    (200, 2, 200, 2, 0, 2, 92.566, -12.912, -3.0916346064576032, 546),
    (200, 0, 200, 0, 0, 2, 92.566, -12.912, -2.5660000000000025, 546),
    (200, 0, 200, 0, 0, 2, 92.566, -12.912, -2.5660000000000025, 546),
    (200, 0, 200, 0, 0, 2, 92.566, -12.912, -2.461062792218115, 546),
    (200, 0, 200, 0, 0, 2, 92.566, -12.912, -2.2511911926108894, 546),
    (200, 1, 200, 1, 0, 2, 92.566, -12.912, -1.831478965745191, 546),
    (45, 194, 45, 194, 0, 0, 92.566, -12.912, -105.99273689125128, 390),
    (49, 194, 49, 194, 0, 0, 92.566, -12.912, -107.17446693392885, 390),
    (51, 194, 51, 194, 0, 0, 92.566, -12.912, -107.42171677031052, 390),
    (51, 194, 51, 194, 0, 0, 92.566, -12.912, -107.88556837161514, 390),
    (53, 192, 53, 192, 0, 0, 92.566, -12.912, -108.34982909754729, 390),
    (53, 192, 53, 192, 0, 0, 92.566, -12.912, -108.4912142252823, 390),
    (57, 192, 57, 192, 0, 0, 92.566, -12.912, -109.13832787361534, 390),
    (198, 23, 198, 23, 0, 2, 92.566, -12.912, 4.598117193272913, 546),
    (198, 23, 198, 23, 0, 2, 92.566, -12.912, 4.376795038427133, 546),
    (198, 23, 198, 23, 0, 2, 92.566, -12.912, 4.376795038427133, 546),
    (200, 7, 200, 7, 0, 2, 92.566, -12.912, -0.04912434306049818, 546),
    (200, 7, 200, 7, 0, 2, 92.566, -12.912, -0.04912434306049818, 546),
    (200, 7, 200, 7, 0, 2, 92.566, -12.912, -0.04912434306049818, 546),
    (200, 7, 200, 7, 0, 2, 92.566, -12.912, -0.04912434306049818, 546),
    (4, 199, 4, 199, 0, 0, 92.566, -12.912, 86.112024340463, 390),
    (5, 199, 5, 199, 0, 0, 92.566, -12.912, 89.35794098455119, 390),
    (11, 199, 11, 199, 0, 0, 92.566, -12.912, 90.97355916854997, 390),
    (19, 197, 19, 197, 0, 0, 92.566, -12.912, 93.05640062708972, 390),
    (27, 197, 27, 197, 0, 0, 92.566, -12.912, 95.27220498391932, 390),
    (31, 197, 31, 197, 0, 0, 92.566, -12.912, 96.75108606912625, 390),
    (33, 195, 33, 195, 0, 0, 92.566, -12.912, 97.18642494165374, 390),
    (33, 195, 33, 195, 0, 0, 92.566, -12.912, 97.331288137451, 390),
    (33, 195, 33, 195, 0, 0, 92.566, -12.912, 97.331288137451, 390),
    (199, 8, 199, 8, 0, 0, 92.566, -12.912, 179.93633645135264, 390),
    (199, 6, 199, 6, 0, 0, 92.566, -12.912, 179.05375749725528, 390),
    (199, 6, 199, 6, 0, 0, 92.566, -12.912, 179.04960647688694, 390),
    (199, 6, 199, 6, 0, 0, 92.566, -12.912, 179.04960647688694, 390),
    (199, 6, 199, 6, 0, 0, 92.566, -12.912, 179.04960647688694, 390),
    (199, 6, 199, 6, 0, 0, 92.566, -12.912, 179.04960647688694, 390),
    (199, 6, 199, 6, 0, 0, 92.566, -12.912, 179.04960647688694, 390),
    (199, 6, 199, 6, 0, 0, 92.566, -12.912, 179.04960647688694, 390),
    (199, 6, 199, 6, 0, 0, 92.566, -12.912, 179.04960647688694, 390),
    (199, 6, 199, 6, 0, 0, 92.566, -12.912, 179.04960647688694, 390),
    (199, 6, 199, 6, 0, 0, 92.566, -12.912, 179.04960647688694, 390),
    (199, 6, 199, 6, 0, 0, 92.566, -12.912, 178.90280071438582, 390),
    (199, 6, 199, 6, 0, 0, 92.566, -12.912, 178.90280071438582, 390),
    (198, 34, 198, 34, 0, 2, 92.566, -12.912, -12.097645561388589, 546),
    (198, 34, 198, 34, 0, 2, 92.566, -12.912, -12.476744800154677, 546),
    (198, 34, 198, 34, 0, 2, 92.566, -12.912, -12.476744800154677, 546),
    (198, 32, 198, 32, 0, 2, 92.566, -12.912, -11.959228747983872, 546),
    (198, 30, 198, 30, 0, 2, 92.566, -12.912, -11.200505817991058, 546),
    (53, 191, 53, 191, 0, 0, 92.566, -12.912, 103.29504442780001, 390),
    (53, 191, 53, 191, 0, 0, 92.566, -12.912, 103.3592142252823, 390),
    (53, 191, 53, 191, 0, 0, 92.566, -12.912, 103.3592142252823, 390),
    (53, 191, 53, 191, 0, 0, 92.566, -12.912, 103.3592142252823, 390),
    (53, 191, 53, 191, 0, 0, 92.566, -12.912, 103.3592142252823, 390),
    (53, 191, 53, 191, 0, 0, 92.566, -12.912, 103.3592142252823, 390),
    (5, 200, 5, 200, 0, 0, 92.566, -12.912, -94.18160647688697, 390),
    (5, 200, 5, 200, 0, 0, 92.566, -12.912, -94.18160647688697, 390),
    (5, 200, 5, 200, 0, 0, 92.566, -12.912, -94.18160647688697, 390),
    (5, 200, 5, 200, 0, 0, 92.566, -12.912, -94.18160647688697, 390),
    (5, 200, 5, 200, 0, 0, 92.566, -12.912, -94.03480071438582, 390),
    (5, 200, 5, 200, 0, 0, 92.566, -12.912, -94.03480071438582, 390),
    (183, 75, 183, 75, 0, 0, 92.566, -12.912, 154.84891597414207, 390),
    (191, 53, 191, 53, 0, 0, 92.566, -12.912, 161.5087857747177, 390),
    (193, 45, 193, 45, 0, 0, 92.566, -12.912, 163.93254914817106, 390),
    (193, 45, 193, 45, 0, 0, 92.566, -12.912, 163.93254914817106, 390),
    (193, 45, 193, 45, 0, 0, 92.566, -12.912, 163.93254914817106, 390),
    (193, 45, 193, 45, 0, 0, 92.566, -12.912, 163.93254914817106, 390),
    (193, 45, 193, 45, 0, 0, 92.566, -12.912, 163.93254914817106, 390),
    (193, 45, 193, 45, 0, 0, 92.566, -12.912, 163.93254914817106, 390),
    (193, 45, 193, 45, 0, 0, 92.566, -12.912, 163.93254914817106, 390),
    (198, 26, 198, 26, 0, 2, 92.566, -12.912, -10.160643368591423, 546),
    (198, 32, 198, 32, 0, 2, 92.566, -12.912, -11.647969572828742, 546),
    (198, 32, 198, 32, 0, 2, 92.566, -12.912, -11.838601777200296, 546),
    (198, 32, 198, 32, 0, 2, 92.566, -12.912, -11.735031107697125, 546),
    (198, 28, 198, 28, 0, 2, 92.566, -12.912, -10.681247342947984, 546),
    (200, 7, 200, 7, 0, 2, 92.566, -12.912, -0.04912434306049818, 546),
    (200, 7, 200, 7, 0, 2, 92.566, -12.912, -0.04912434306049818, 546),
    (200, 7, 200, 7, 0, 2, 92.566, -12.912, -0.04912434306049818, 546),
    (1, 199, 1, 199, 0, 0, 92.566, -12.912, 88.17421436465042, 390),
    (23, 197, 23, 197, 0, 0, 92.566, -12.912, 94.1178641080341, 390),
    (49, 193, 49, 193, 0, 0, 92.566, -12.912, 101.68631703635242, 390),
    (57, 189, 57, 189, 0, 0, 92.566, -12.912, 104.61245975134676, 390),
    (172, 102, 172, 102, 0, 0, 62.976, -10.398, -3.486237406115549, 390),
    (172, 102, 172, 102, 0, 0, 62.976, -10.398, -3.6126432071257852, 390),
    (174, 100, 174, 100, 0, 0, 62.976, -10.398, -3.105042644141946, 390),
    (157, 124, 157, 124, 0, 0, 62.976, -10.398, -114.95916348216474, 390),
    (157, 122, 157, 122, 0, 0, 62.976, -10.398, -115.37158131990117, 390),
    (157, 122, 157, 122, 0, 0, 62.976, -10.398, -115.48814410305275, 390),
    (157, 122, 157, 122, 0, 0, 62.976, -10.398, -115.48814410305275, 390),
    (196, 35, 196, 35, 0, 0, 8.901, -1.308, 91.7369577126874, 390),
    (196, 41, 196, 41, 0, 0, 8.901, -1.308, 93.10129489878375, 390),
)

# 55 stable-speed movement samples from the post-collision recovery sequence.
# Source capture SHA-256: f02c0743f5fc29a00d35f00431924483e33d7104e5753955501ea17290eb5c04
# Embedded separately so the recovery profile JSON is offline provenance only.
_BUILTIN_RECOVERY_PROFILE_ROWS = (
    (190, 60, 190, 60, 0, 0, -104.596, -6.566, 176.996, 390),
    (190, 62, 190, 62, 0, 0, -104.596, -6.566, 176.857, 390),
    (190, 62, 190, 62, 0, 0, -104.596, -6.566, 176.857, 390),
    (190, 62, 190, 62, 0, 0, -104.596, -6.566, 176.857, 390),
    (190, 62, 190, 62, 0, 0, -104.596, -6.566, 176.857, 390),
    (190, 62, 190, 62, 0, 0, -104.596, -6.566, 176.857, 390),
    (190, 62, 190, 62, 0, 0, -104.596, -6.566, 176.857, 390),
    (190, 62, 190, 62, 0, 0, -104.596, -6.566, 176.857, 390),
    (190, 62, 190, 62, 0, 0, -104.596, -6.566, 176.857, 390),
    (190, 62, 190, 62, 0, 0, -104.596, -6.566, 176.857, 390),
    (190, 62, 190, 62, 0, 0, -104.596, -6.566, 176.857, 390),
    (190, 62, 190, 62, 0, 0, -104.596, -6.566, 176.857, 390),
    (190, 62, 190, 62, 0, 0, -104.596, -6.566, 176.857, 390),
    (190, 62, 190, 62, 0, 0, -104.596, -6.566, 176.857, 390),
    (190, 62, 190, 62, 0, 0, -104.596, -6.566, 176.857, 390),
    (190, 62, 190, 62, 0, 0, -104.596, -6.566, 176.857, 390),
    (190, 62, 190, 62, 0, 0, -104.596, -6.566, 176.812, 390),
    (190, 62, 190, 62, 0, 0, -104.596, -6.566, 176.812, 390),
    (190, 62, 190, 62, 0, 0, -104.596, -6.566, 176.672, 390),
    (190, 62, 190, 62, 0, 0, -104.596, -6.566, 176.672, 390),
    (190, 62, 190, 62, 0, 0, -104.596, -6.566, 176.532, 390),
    (190, 62, 190, 62, 0, 0, -104.596, -6.566, 176.532, 390),
    (97, 174, 97, 174, 0, 0, -104.596, -6.566, 75.47, 390),
    (95, 176, 95, 176, 0, 0, -104.596, -6.566, 75.598, 390),
    (95, 176, 95, 176, 0, 0, -104.596, -6.566, 75.598, 390),
    (95, 176, 95, 176, 0, 0, -104.596, -6.566, 75.598, 390),
    (75, 186, 75, 186, 0, 0, -104.596, -6.566, 82.192, 390),
    (75, 186, 75, 186, 0, 0, -104.596, -6.566, 82.112, 390),
    (75, 184, 75, 184, 0, 0, -104.596, -6.566, 82.112, 390),
    (77, 184, 77, 184, 0, 0, -104.596, -6.566, 81.648, 390),
    (75, 184, 75, 184, 0, 0, -104.596, -6.566, 81.919, 390),
    (71, 186, 71, 186, 0, 0, -104.596, -6.566, 83.421, 390),
    (61, 190, 61, 190, 0, 0, -104.596, -6.566, 86.532, 390),
    (61, 190, 61, 190, 0, 0, -104.596, -6.566, 86.672, 390),
    (61, 190, 61, 190, 0, 0, -104.596, -6.566, 86.672, 390),
    (61, 190, 61, 190, 0, 0, -104.596, -6.566, 86.672, 390),
    (194, 46, 194, 46, 0, 0, -104.596, -6.566, -178.586, 390),
    (194, 46, 194, 46, 0, 0, -104.596, -6.566, -178.586, 390),
    (194, 46, 194, 46, 0, 0, -104.596, -6.566, -178.586, 390),
    (194, 46, 194, 46, 0, 0, -104.596, -6.566, -178.586, 390),
    (111, 166, 111, 166, 0, 0, -104.596, -6.566, 70.701, 390),
    (113, 164, 113, 164, 0, 0, -104.596, -6.566, 69.519, 390),
    (115, 164, 115, 164, 0, 0, -104.596, -6.566, 69.399, 390),
    (115, 164, 115, 164, 0, 0, -104.596, -6.566, 69.315, 390),
    (115, 164, 115, 164, 0, 0, -104.596, -6.566, 69.315, 390),
    (115, 164, 115, 164, 0, 0, -104.596, -6.566, 69.315, 390),
    (115, 164, 115, 164, 0, 0, -104.596, -6.566, 69.315, 390),
    (115, 164, 115, 164, 0, 0, -104.596, -6.566, 69.315, 390),
    (115, 164, 115, 164, 0, 0, -104.596, -6.566, 69.195, 390),
    (115, 164, 115, 164, 0, 0, -104.596, -6.566, 69.195, 390),
    (115, 164, 115, 164, 0, 0, -104.596, -6.566, 69.195, 390),
    (115, 164, 115, 164, 0, 0, -104.596, -6.566, 69.195, 390),
    (115, 164, 115, 164, 0, 0, -104.596, -6.566, 69.195, 390),
    (115, 164, 115, 164, 0, 0, -104.596, -6.566, 69.195, 390),
    (115, 164, 115, 164, 0, 0, -104.596, -6.566, 69.195, 390),
)
# Grounded in four directional PC2 captures; inferred control semantics.
_PC2_MOVEMENT_PROFILE_ROWS = (
    (141, 140, 141, 140, 0, 0, -133.644, -3.298, 88.326, 390),
    (129, 152, 129, 152, 0, 0, -133.644, -3.298, 92.752, 390),
    (115, 162, 115, 162, 0, 0, -133.644, -3.298, 97.813, 390),
    (115, 162, 115, 162, 0, 0, -133.644, -3.298, 98.038, 390),
    (115, 162, 115, 162, 0, 0, -133.644, -3.298, 98.038, 390),
    (115, 164, 115, 164, 0, 0, -133.644, -3.298, 98.483, 390),
    (113, 164, 113, 164, 0, 0, -133.644, -3.298, 99.098, 390),
    (113, 166, 113, 166, 0, 0, -133.644, -3.298, 99.181, 390),
    (111, 166, 111, 166, 0, 0, -133.644, -3.298, 99.181, 390),
    (111, 166, 111, 166, 0, 0, -133.644, -3.298, 99.181, 390),
    (111, 166, 111, 166, 0, 0, -133.644, -3.298, 99.302, 390),
    (109, 166, 109, 166, 0, 0, -133.644, -3.298, 99.954, 390),
    (105, 170, 105, 170, 0, 0, -133.644, -3.298, 101.388, 390),
    (101, 172, 101, 172, 0, 0, -133.644, -3.298, 102.731, 390),
    (101, 172, 101, 172, 0, 0, -133.644, -3.298, 102.932, 390),
    (99, 174, 99, 174, 0, 0, -133.644, -3.298, 103.716, 390),
    (93, 176, 93, 176, 0, 0, -133.644, -3.298, 105.762, 390),
    (91, 178, 91, 178, 0, 0, -133.644, -3.298, 106.159, 390),
    (87, 180, 87, 180, 0, 0, -133.644, -3.298, 107.738, 390),
    (83, 182, 83, 182, 0, 0, -133.644, -3.298, 108.859, 390),
    (77, 184, 77, 184, 0, 0, -133.644, -3.298, 110.775, 390),
    (73, 186, 73, 186, 0, 0, -133.644, -3.298, 111.679, 390),
    (75, 186, 75, 186, 0, 0, -133.644, -3.298, 111.488, 390),
    (77, 184, 77, 184, 0, 0, -133.644, -3.298, 110.968, 390),
    (77, 184, 77, 184, 0, 0, -133.644, -3.298, 110.832, 390),
    (77, 184, 77, 184, 0, 0, -133.644, -3.298, 110.696, 390),
    (75, 184, 75, 184, 0, 0, -133.644, -3.298, 111.024, 390),
    (73, 186, 73, 186, 0, 0, -133.644, -3.298, 112.089, 390),
    (69, 188, 69, 188, 0, 0, -133.644, -3.298, 113.071, 390),
    (69, 188, 69, 188, 0, 0, -133.644, -3.298, 113.26, 390),
    (37, 196, 37, 196, 0, 0, -133.644, -3.298, 122.479, 390),
    (37, 196, 37, 196, 0, 0, -133.644, -3.298, 122.709, 390),
    (39, 196, 39, 196, 0, 0, -133.644, -3.298, 121.93, 390),
    (41, 196, 41, 196, 0, 0, -133.644, -3.298, 121.498, 390),
    (41, 196, 41, 196, 0, 0, -133.644, -3.298, 121.354, 390),
    (15, 200, 15, 200, 0, 0, -133.644, -3.298, 129.017, 390),
    (9, 200, 9, 200, 0, 0, -133.644, -3.298, 130.554, 390),
    (9, 200, 9, 200, 0, 0, -133.644, -3.298, 130.855, 390),
    (9, 200, 9, 200, 0, 0, -133.644, -3.298, 130.855, 390),
    (11, 200, 11, 200, 0, 0, -133.644, -3.298, 130.114, 390),
    (11, 200, 11, 200, 0, 0, -133.644, -3.298, 129.967, 390),
    (11, 200, 11, 200, 0, 0, -133.644, -3.298, 129.967, 390),
    (11, 200, 11, 200, 0, 0, -133.644, -3.298, 129.967, 390),
    (11, 200, 11, 200, 0, 0, -133.644, -3.298, 129.967, 390),
    (11, 200, 11, 200, 0, 0, -133.644, -3.298, 129.967, 390),
    (11, 200, 11, 200, 0, 0, -133.644, -3.298, 129.967, 390),
    (11, 200, 11, 200, 0, 0, -133.644, -3.298, 129.967, 390),
    (11, 200, 11, 200, 0, 0, -133.644, -3.298, 129.967, 390),
    (13, 200, 13, 200, 0, 0, -133.644, -3.298, 129.82, 390),
    (0, 199, 0, 199, 0, 0, -14.316, -17.103, -165.832, 390),
    (15, 199, 15, 199, 0, 0, -14.316, -17.103, -161.376, 390),
    (15, 199, 15, 199, 0, 0, -14.316, -17.103, -160.981, 390),
    (15, 199, 15, 199, 0, 0, -14.316, -17.103, -161.274, 390),
    (11, 199, 11, 199, 0, 0, -14.316, -17.103, -161.86, 390),
    (11, 199, 11, 199, 0, 0, -14.316, -17.103, -162.007, 390),
    (11, 199, 11, 199, 0, 0, -14.316, -17.103, -162.007, 390),
    (11, 199, 11, 199, 0, 0, -14.316, -17.103, -162.007, 390),
    (13, 199, 13, 199, 0, 0, -14.316, -17.103, -161.713, 390),
    (13, 199, 13, 199, 0, 0, -14.316, -17.103, -161.567, 390),
    (13, 199, 13, 199, 0, 0, -14.316, -17.103, -161.567, 390),
    (19, 197, 19, 197, 0, 0, -14.316, -17.103, -160.062, 390),
    (23, 197, 23, 197, 0, 0, -14.316, -17.103, -158.449, 390),
    (23, 197, 23, 197, 0, 0, -14.316, -17.103, -158.468, 390),
    (23, 197, 23, 197, 0, 0, -14.316, -17.103, -158.468, 390),
    (23, 197, 23, 197, 0, 0, -14.316, -17.103, -158.468, 390),
    (23, 197, 23, 197, 0, 0, -14.316, -17.103, -158.468, 390),
    (23, 197, 23, 197, 0, 0, -14.316, -17.103, -158.614, 390),
    (23, 197, 23, 197, 0, 0, -14.316, -17.103, -158.468, 390),
    (25, 197, 25, 197, 0, 0, -14.316, -17.103, -158.468, 390),
    (23, 197, 23, 197, 0, 0, -14.316, -17.103, -158.468, 390),
    (17, 199, 17, 199, 0, 0, -14.316, -17.103, -160.676, 390),
    (13, 199, 13, 199, 0, 0, -14.316, -17.103, -161.713, 390),
    (13, 199, 13, 199, 0, 0, -14.316, -17.103, -161.713, 390),
    (13, 199, 13, 199, 0, 0, -14.316, -17.103, -161.86, 390),
    (13, 199, 13, 199, 0, 0, -14.316, -17.103, -161.86, 390),
    (13, 199, 13, 199, 0, 0, -14.316, -17.103, -161.86, 390),
    (13, 199, 13, 199, 0, 0, -14.316, -17.103, -161.86, 390),
    (11, 199, 11, 199, 0, 0, -14.316, -17.103, -162.007, 390),
    (7, 199, 7, 199, 0, 0, -14.316, -17.103, -163.617, 390),
    (3, 199, 3, 199, 0, 0, -14.316, -17.103, -164.359, 390),
    (3, 199, 3, 199, 0, 0, -14.316, -17.103, -164.656, 390),
    (1, 199, 1, 199, 0, 0, -14.316, -17.103, -164.803, 390),
    (1, 199, 1, 199, 0, 0, -14.316, -17.103, -165.243, 390),
    (8, 199, 8, 199, 0, 0, -14.316, -17.103, -167.898, 390),
    (14, 199, 14, 199, 0, 0, -14.316, -17.103, -169.508, 390),
    (14, 199, 14, 199, 0, 0, -14.316, -17.103, -169.801, 390),
    (18, 199, 18, 199, 0, 0, -14.316, -17.103, -170.838, 390),
    (20, 197, 20, 197, 0, 0, -14.316, -17.103, -171.131, 390),
    (20, 197, 20, 197, 0, 0, -14.316, -17.103, -171.131, 390),
    (18, 197, 18, 197, 0, 0, -14.316, -17.103, -171.131, 390),
    (18, 197, 18, 197, 0, 0, -14.316, -17.103, -171.131, 390),
    (18, 197, 18, 197, 0, 0, -14.316, -17.103, -171.131, 390),
    (18, 197, 18, 197, 0, 0, -14.316, -17.103, -171.131, 390),
    (18, 197, 18, 197, 0, 0, -14.316, -17.103, -171.131, 390),
    (18, 197, 18, 197, 0, 0, -14.316, -17.103, -171.131, 390),
    (18, 197, 18, 197, 0, 0, -14.316, -17.103, -171.131, 390),
    (22, 197, 22, 197, 0, 0, -14.316, -17.103, -171.894, 390),
    (24, 197, 24, 197, 0, 0, -14.316, -17.103, -172.462, 390),
    (26, 197, 26, 197, 0, 0, -14.316, -17.103, -172.9, 390),
    (26, 197, 26, 197, 0, 0, -14.316, -17.103, -173.356, 390),
    (28, 197, 28, 197, 0, 0, -14.316, -17.103, -173.793, 390),
    (32, 197, 32, 197, 0, 0, -14.316, -17.103, -175.001, 390),
    (38, 195, 38, 195, 0, 0, -14.316, -17.103, -176.358, 390),
    (38, 195, 38, 195, 0, 0, -14.316, -17.103, -176.764, 390),
    (38, 195, 38, 195, 0, 0, -14.316, -17.103, -176.764, 390),
    (46, 193, 46, 193, 0, 0, -14.316, -17.103, -178.789, 390),
    (50, 193, 50, 193, 0, 0, -14.316, -17.103, 179.85, 390),
    (50, 193, 50, 193, 0, 0, -14.316, -17.103, 179.602, 390),
    (50, 193, 50, 193, 0, 0, -14.316, -17.103, 179.602, 390),
    (50, 193, 50, 193, 0, 0, -14.316, -17.103, 179.602, 390),
    (50, 193, 50, 193, 0, 0, -14.316, -17.103, 179.602, 390),
    (50, 193, 50, 193, 0, 0, -14.316, -17.103, 179.887, 390),
    (50, 193, 50, 193, 0, 0, -14.316, -17.103, 179.924, 390),
    (50, 193, 50, 193, 0, 0, -14.316, -17.103, 179.924, 390),
    (50, 193, 50, 193, 0, 0, -14.316, -17.103, -179.934, 390),
    (50, 193, 50, 193, 0, 0, -14.316, -17.103, -179.791, 390),
    (48, 193, 48, 193, 0, 0, -14.316, -17.103, -179.791, 390),
    (48, 193, 48, 193, 0, 0, -14.316, -17.103, -179.791, 390),
    (48, 193, 48, 193, 0, 0, -14.316, -17.103, -179.791, 390),
    (48, 193, 48, 193, 0, 0, -14.316, -17.103, -179.649, 390),
    (48, 193, 48, 193, 0, 0, -14.316, -17.103, -179.649, 390),
    (48, 193, 48, 193, 0, 0, -14.316, -17.103, -179.649, 390),
    (48, 193, 48, 193, 0, 0, -14.316, -17.103, -179.649, 390),
    (48, 193, 48, 193, 0, 0, -14.316, -17.103, -179.649, 390),
    (48, 193, 48, 193, 0, 0, -14.316, -17.103, -179.649, 390),
    (48, 193, 48, 193, 0, 0, -14.316, -17.103, -179.613, 390),
    (48, 193, 48, 193, 0, 0, -14.316, -17.103, -179.613, 390),
    (48, 193, 48, 193, 0, 0, -14.316, -17.103, -179.613, 390),
    (48, 193, 48, 193, 0, 0, -14.316, -17.103, -179.613, 390),
    (48, 193, 48, 193, 0, 0, -14.316, -17.103, -179.613, 390),
    (48, 193, 48, 193, 0, 0, -14.316, -17.103, -179.613, 390),
    (48, 193, 48, 193, 0, 0, -14.316, -17.103, -179.613, 390),
    (48, 193, 48, 193, 0, 0, -14.316, -17.103, -179.613, 390),
    (48, 193, 48, 193, 0, 0, -14.316, -17.103, -179.613, 390),
    (48, 193, 48, 193, 0, 0, -14.316, -17.103, -179.613, 390),
    (48, 193, 48, 193, 0, 0, -14.316, -17.103, -179.613, 390),
    (48, 193, 48, 193, 0, 0, -14.316, -17.103, -179.613, 390),
    (48, 193, 48, 193, 0, 0, -14.316, -17.103, -179.613, 390),
    (44, 193, 44, 193, 0, 0, -14.316, -17.103, -178.436, 390),
    (72, 185, 72, 185, 0, 0, -14.316, -17.103, 173.416, 390),
    (70, 185, 70, 185, 0, 0, -14.316, -17.103, 173.605, 390),
    (70, 185, 70, 185, 0, 0, -14.316, -17.103, 173.743, 390),
    (72, 185, 72, 185, 0, 0, -14.316, -17.103, 173.553, 390),
    (72, 185, 72, 185, 0, 0, -14.316, -17.103, 173.279, 390),
    (72, 185, 72, 185, 0, 0, -14.316, -17.103, 173.279, 390),
    (72, 185, 72, 185, 0, 0, -14.316, -17.103, 173.142, 390),
    (51, 194, 51, 194, 0, 0, -13.54, -5.97, -1.43, 390),
    (57, 192, 57, 192, 0, 0, -13.54, -5.97, -3.314, 390),
    (57, 192, 57, 192, 0, 0, -13.54, -5.97, -3.595, 390),
    (57, 192, 57, 192, 0, 0, -13.54, -5.97, -3.174, 390),
    (55, 192, 55, 192, 0, 0, -13.54, -5.97, -2.527, 390),
    (55, 192, 55, 192, 0, 0, -13.54, -5.97, -2.709, 390),
    (63, 190, 63, 190, 0, 0, -13.54, -5.97, -5.361, 390),
    (63, 190, 63, 190, 0, 0, -13.54, -5.97, -5.452, 390),
    (65, 190, 65, 190, 0, 0, -13.54, -5.97, -5.452, 390),
    (65, 190, 65, 190, 0, 0, -13.54, -5.97, -5.452, 390),
    (65, 190, 65, 190, 0, 0, -13.54, -5.97, -5.452, 390),
    (65, 190, 65, 190, 0, 0, -13.54, -5.97, -5.452, 390),
    (65, 190, 65, 190, 0, 0, -13.54, -5.97, -5.452, 390),
    (65, 190, 65, 190, 0, 0, -13.54, -5.97, -5.452, 390),
    (65, 190, 65, 190, 0, 0, -13.54, -5.97, -5.452, 390),
    (65, 190, 65, 190, 0, 0, -13.54, -5.97, -5.452, 390),
    (65, 190, 65, 190, 0, 0, -13.54, -5.97, -5.452, 390),
    (65, 190, 65, 190, 0, 0, -13.54, -5.97, -5.452, 390),
    (63, 190, 63, 190, 0, 0, -13.54, -5.97, -5.452, 390),
    (63, 190, 63, 190, 0, 0, -13.54, -5.97, -5.452, 390),
    (63, 190, 63, 190, 0, 0, -13.54, -5.97, -5.452, 390),
    (63, 190, 63, 190, 0, 0, -13.54, -5.97, -5.452, 390),
    (63, 190, 63, 190, 0, 0, -13.54, -5.97, -5.452, 390),
    (59, 190, 59, 190, 0, 0, -13.54, -5.97, -4.104, 390),
    (55, 192, 55, 192, 0, 0, -13.54, -5.97, -3.032, 390),
    (53, 192, 53, 192, 0, 0, -13.54, -5.97, -2.244, 390),
    (53, 192, 53, 192, 0, 0, -13.54, -5.97, -2.063, 390),
    (53, 192, 53, 192, 0, 0, -13.54, -5.97, -1.921, 390),
    (53, 192, 53, 192, 0, 0, -13.54, -5.97, -1.921, 390),
    (51, 194, 51, 194, 0, 0, -13.54, -5.97, -1.78, 390),
    (51, 194, 51, 194, 0, 0, -13.54, -5.97, -1.78, 390),
    (51, 194, 51, 194, 0, 0, -13.54, -5.97, -1.78, 390),
    (51, 194, 51, 194, 0, 0, -13.54, -5.97, -1.638, 390),
    (49, 194, 49, 194, 0, 0, -13.54, -5.97, -1.174, 390),
    (41, 196, 41, 196, 0, 0, -13.54, -5.97, 1.043, 390),
    (35, 196, 35, 196, 0, 0, -13.54, -5.97, 3.038, 390),
    (31, 198, 31, 198, 0, 0, -13.54, -5.97, 4.223, 390),
    (31, 198, 31, 198, 0, 0, -13.54, -5.97, 4.247, 390),
    (31, 198, 31, 198, 0, 0, -13.54, -5.97, 4.247, 390),
    (31, 198, 31, 198, 0, 0, -13.54, -5.97, 4.247, 390),
    (31, 198, 31, 198, 0, 0, -13.54, -5.97, 4.392, 390),
    (29, 198, 29, 198, 0, 0, -13.54, -5.97, 4.682, 390),
    (29, 198, 29, 198, 0, 0, -13.54, -5.97, 4.682, 390),
    (29, 198, 29, 198, 0, 0, -13.54, -5.97, 4.682, 390),
    (29, 198, 29, 198, 0, 0, -13.54, -5.97, 4.827, 390),
    (27, 198, 27, 198, 0, 0, -13.54, -5.97, 5.285, 390),
    (27, 198, 27, 198, 0, 0, -13.54, -5.97, 5.285, 390),
    (27, 198, 27, 198, 0, 0, -13.54, -5.97, 5.285, 390),
    (27, 198, 27, 198, 0, 0, -13.54, -5.97, 5.285, 390),
    (27, 198, 27, 198, 0, 0, -13.54, -5.97, 5.285, 390),
    (27, 198, 27, 198, 0, 0, -13.54, -5.97, 5.285, 390),
    (27, 198, 27, 198, 0, 0, -13.54, -5.97, 5.431, 390),
    (27, 198, 27, 198, 0, 0, -13.54, -5.97, 5.431, 390),
    (27, 198, 27, 198, 0, 0, -13.54, -5.97, 5.431, 390),
    (27, 198, 27, 198, 0, 0, -13.54, -5.97, 5.431, 390),
    (27, 198, 27, 198, 0, 0, -13.54, -5.97, 5.431, 390),
    (27, 198, 27, 198, 0, 0, -13.54, -5.97, 5.431, 390),
    (27, 198, 27, 198, 0, 0, -13.54, -5.97, 5.431, 390),
    (27, 198, 27, 198, 0, 0, -13.54, -5.97, 5.431, 390),
    (27, 198, 27, 198, 0, 0, -13.54, -5.97, 5.431, 390),
    (27, 198, 27, 198, 0, 0, -13.54, -5.97, 5.431, 390),
    (27, 198, 27, 198, 0, 0, -13.54, -5.97, 5.431, 390),
    (27, 198, 27, 198, 0, 0, -13.54, -5.97, 5.431, 390),
    (27, 198, 27, 198, 0, 0, -13.54, -5.97, 5.431, 390),
    (27, 198, 27, 198, 0, 0, -13.54, -5.97, 5.431, 390),
    (27, 198, 27, 198, 0, 0, -13.54, -5.97, 5.431, 390),
    (27, 198, 27, 198, 0, 0, -13.54, -5.97, 5.431, 390),
    (27, 198, 27, 198, 0, 0, -13.54, -5.97, 5.431, 390),
    (27, 198, 27, 198, 0, 0, -13.54, -5.97, 5.431, 390),
    (27, 198, 27, 198, 0, 0, -13.54, -5.97, 5.431, 390),
    (27, 198, 27, 198, 0, 0, -13.54, -5.97, 5.431, 390),
    (27, 198, 27, 198, 0, 0, -13.54, -5.97, 5.431, 390),
    (27, 198, 27, 198, 0, 0, -13.54, -5.97, 5.431, 390),
    (27, 198, 27, 198, 0, 0, -13.54, -5.97, 5.431, 390),
    (27, 198, 27, 198, 0, 0, -13.54, -5.97, 5.431, 390),
    (27, 198, 27, 198, 0, 0, -13.54, -5.97, 5.431, 390),
    (27, 198, 27, 198, 0, 0, -13.54, -5.97, 5.431, 390),
    (27, 198, 27, 198, 0, 0, -13.54, -5.97, 5.431, 390),
    (27, 198, 27, 198, 0, 0, -13.54, -5.97, 5.431, 390),
    (27, 198, 27, 198, 0, 0, -13.54, -5.97, 5.431, 390),
    (27, 198, 27, 198, 0, 0, -13.54, -5.97, 5.431, 390),
    (27, 198, 27, 198, 0, 0, -13.54, -5.97, 5.431, 390),
    (111, 165, 111, 165, 0, 0, -59.583, -8.312, -86.197, 390),
    (111, 165, 111, 165, 0, 0, -59.583, -8.312, -86.401, 390),
    (133, 147, 133, 147, 0, 0, -59.583, -8.312, -78.144, 390),
    (133, 147, 133, 147, 0, 0, -59.583, -8.312, -78.332, 390),
    (133, 147, 133, 147, 0, 0, -59.583, -8.312, -78.332, 390),
    (133, 147, 133, 147, 0, 0, -59.583, -8.312, -78.539, 390),
    (131, 149, 131, 149, 0, 0, -59.583, -8.312, -78.955, 390),
    (131, 149, 131, 149, 0, 0, -59.583, -8.312, -79.162, 390),
    (131, 149, 131, 149, 0, 0, -59.583, -8.312, -79.37, 390),
    (129, 151, 129, 151, 0, 0, -59.583, -8.312, -79.784, 390),
    (129, 151, 129, 151, 0, 0, -59.583, -8.312, -79.991, 390),
    (127, 153, 127, 153, 0, 0, -59.583, -8.312, -80.518, 390),
    (127, 153, 127, 153, 0, 0, -59.583, -8.312, -80.725, 390),
    (127, 153, 127, 153, 0, 0, -59.583, -8.312, -80.725, 390),
    (127, 153, 127, 153, 0, 0, -59.583, -8.312, -80.725, 390),
    (127, 153, 127, 153, 0, 0, -59.583, -8.312, -80.838, 390),
    (125, 153, 125, 153, 0, 0, -59.583, -8.312, -81.045, 390),
    (125, 153, 125, 153, 0, 0, -59.583, -8.312, -81.138, 390),
    (125, 153, 125, 153, 0, 0, -59.583, -8.312, -81.138, 390),
    (125, 155, 125, 155, 0, 0, -59.583, -8.312, -81.366, 390),
    (119, 157, 119, 157, 0, 0, -59.583, -8.312, -83.164, 390),
    (119, 159, 119, 159, 0, 0, -59.583, -8.312, -83.871, 390),
    (117, 159, 117, 159, 0, 0, -59.583, -8.312, -83.871, 390),
    (117, 159, 117, 159, 0, 0, -59.583, -8.312, -83.871, 390),
    (117, 161, 117, 161, 0, 0, -59.583, -8.312, -84.282, 390),
    (117, 161, 117, 161, 0, 0, -59.583, -8.312, -84.282, 390),
    (115, 161, 115, 161, 0, 0, -59.583, -8.312, -84.725, 390),
    (113, 163, 113, 163, 0, 0, -59.583, -8.312, -85.341, 390),
    (113, 163, 113, 163, 0, 0, -59.583, -8.312, -85.461, 390),
    (113, 163, 113, 163, 0, 0, -59.583, -8.312, -85.546, 390),
    (113, 163, 113, 163, 0, 0, -59.583, -8.312, -85.546, 390),
    (113, 163, 113, 163, 0, 0, -59.583, -8.312, -85.546, 390),
    (113, 163, 113, 163, 0, 0, -59.583, -8.312, -85.871, 390),
    (109, 165, 109, 165, 0, 0, -59.583, -8.312, -86.727, 390),
    (109, 165, 109, 165, 0, 0, -59.583, -8.312, -86.727, 390),
    (109, 165, 109, 165, 0, 0, -59.583, -8.312, -86.727, 390),
    (109, 165, 109, 165, 0, 0, -59.583, -8.312, -86.727, 390),
    (109, 165, 109, 165, 0, 0, -59.583, -8.312, -86.727, 390),
    (109, 165, 109, 165, 0, 0, -59.583, -8.312, -86.727, 390),
    (109, 165, 109, 165, 0, 0, -59.583, -8.312, -86.727, 390),
    (109, 165, 109, 165, 0, 0, -59.583, -8.312, -86.727, 390),
    (113, 163, 113, 163, 0, 0, -59.583, -8.312, -85.546, 390),
    (113, 163, 113, 163, 0, 0, -59.583, -8.312, -85.341, 390),
    (113, 163, 113, 163, 0, 0, -59.583, -8.312, -85.341, 390),
    (113, 163, 113, 163, 0, 0, -59.583, -8.312, -85.341, 390),
    (113, 163, 113, 163, 0, 0, -59.583, -8.312, -85.341, 390),
    (115, 163, 115, 163, 0, 0, -59.583, -8.312, -85.221, 390),
    (115, 163, 115, 163, 0, 0, -59.583, -8.312, -85.136, 390),
    (115, 163, 115, 163, 0, 0, -59.583, -8.312, -85.136, 390),
    (115, 163, 115, 163, 0, 0, -59.583, -8.312, -85.136, 390),
    (115, 163, 115, 163, 0, 0, -59.583, -8.312, -85.136, 390),
    (115, 163, 115, 163, 0, 0, -59.583, -8.312, -85.136, 390),
    (115, 163, 115, 163, 0, 0, -59.583, -8.312, -85.136, 390),
    (115, 161, 115, 161, 0, 0, -59.583, -8.312, -85.016, 390),
    (115, 161, 115, 161, 0, 0, -59.583, -8.312, -85.016, 390),
    (115, 161, 115, 161, 0, 0, -59.583, -8.312, -85.016, 390),
    (115, 161, 115, 161, 0, 0, -59.583, -8.312, -85.016, 390),
    (115, 161, 115, 161, 0, 0, -59.583, -8.312, -85.016, 390),
    (115, 161, 115, 161, 0, 0, -59.583, -8.312, -85.016, 390),
    (115, 161, 115, 161, 0, 0, -59.583, -8.312, -85.016, 390),
    (113, 163, 113, 163, 0, 0, -59.583, -8.312, -85.546, 390),
    (113, 163, 113, 163, 0, 0, -59.583, -8.312, -85.666, 390),
    (113, 163, 113, 163, 0, 0, -59.583, -8.312, -85.75, 390),
    (113, 163, 113, 163, 0, 0, -59.583, -8.312, -85.75, 390),
    (113, 163, 113, 163, 0, 0, -59.583, -8.312, -85.75, 390),
    (111, 163, 111, 163, 0, 0, -59.583, -8.312, -85.992, 390),
    (111, 163, 111, 163, 0, 0, -59.583, -8.312, -86.075, 390),
    (111, 165, 111, 165, 0, 0, -59.583, -8.312, -86.523, 390),
)
_RECOVERY_MOVEMENT_PROFILES = None

def load_movement_profiles(path=MOVEMENT_PROFILE_FILE):
    """Offline reference loader; runtime movement uses the embedded table instead."""
    try:
        with open(path, "r", encoding="utf-8") as f:
            payload = json.load(f)
        if payload.get("format") != "captured_plain_24_movement_profiles_v1":
            return []
        profiles = []
        for row in payload.get("profiles", []):
            try:
                p = {
                    "stick_a": int(row["stick_a"]), "stick_b": int(row["stick_b"]),
                    "input_a": int(row["input_a"]), "input_b": int(row["input_b"]),
                    "physx_state": int(row.get("physx_state", 0)),
                    "physx_pose": int(row.get("physx_pose", 0)),
                    "facing_yaw": float(row["facing_yaw"]),
                    "facing_pitch": float(row.get("facing_pitch", 0.0)),
                    "relative_yaw": float(row["relative_yaw"]),
                    "speed": int(row["speed"]),
                }
                if (p["speed"] not in (390, 546)
                        or p["physx_state"] != 0 or p["physx_pose"] not in (0, 2)
                        or not all(0 <= p[k] <= 200 for k in ("stick_a", "stick_b", "input_a", "input_b"))
                        or (p["input_a"] == 0 and p["input_b"] == 0)
                        or not all(math.isfinite(p[k]) for k in ("facing_yaw", "facing_pitch", "relative_yaw"))
                        or not -180.0 <= p["facing_yaw"] <= 180.0
                        or not -90.0 <= p["facing_pitch"] <= 90.0
                        or not -180.0 <= p["relative_yaw"] <= 180.0):
                    continue
                profiles.append(p)
            except (KeyError, TypeError, ValueError, OverflowError):
                continue
        return profiles
    except (OSError, json.JSONDecodeError, AttributeError, TypeError):
        return []

def get_movement_profiles():
    """Return PC2 directional walking samples; no runtime JSON is needed."""
    global _MOVEMENT_PROFILES
    if _MOVEMENT_PROFILES is None:
        _MOVEMENT_PROFILES = [
            dict(zip(_BUILTIN_MOVEMENT_PROFILE_FIELDS, row))
            for row in _PC2_MOVEMENT_PROFILE_ROWS
        ]
    return _MOVEMENT_PROFILES

def get_recovery_movement_profiles():
    """Return embedded post-collision samples; no runtime JSON read is needed."""
    global _RECOVERY_MOVEMENT_PROFILES
    if _RECOVERY_MOVEMENT_PROFILES is None:
        _RECOVERY_MOVEMENT_PROFILES = [
            dict(zip(_BUILTIN_MOVEMENT_PROFILE_FIELDS, row))
            for row in _BUILTIN_RECOVERY_PROFILE_ROWS
        ]
    return _RECOVERY_MOVEMENT_PROFILES

JHUND_MAX_AGE = 8.0
# Keep chase offsets close, but large enough that four bots do not converge
# into the same small patch around a shared target.
JHUND_SLOT_MIN = 1500.0
JHUND_SLOT_MAX = 2800.0
JHUND_SLOT_REFRESH_MIN = 4.0
JHUND_SLOT_REFRESH_MAX = 8.0
LEADER_SLOT_MIN = 2000.0
LEADER_SLOT_MAX = 3500.0
LEADER_SLOT_REFRESH_MIN = 6.0
LEADER_SLOT_REFRESH_MAX = 12.0
SLOT_ANGLE_JITTER = 0.12
ROAM_GOAL_HOLD_MIN = 3.0
ROAM_GOAL_HOLD_MAX = 8.5
PROGRESS_ROAM_MIN = 2.5
PROGRESS_ROAM_MAX = 4.0
TARGET_SWITCH_RATIO = 0.75
LEADER_DEADZONE = 1500.0
_log_file_warning_shown = False

def _log(line, *, console=True):
    ts = datetime.now().strftime("%H:%M:%S.%f")[:-3]
    if console:
        with _log_lock:
            print(f"[{ts}] {line}", flush=True)
    _enqueue_udp_log(f"[{ts}] {line}\n")

def _tag(i, n):
    return f"{i:>2}/{n}"

def gen_nickname(prefix="vai"):
    chars = string.ascii_lowercase + string.digits
    suffix = ''.join(random.choices(chars, k=4))
    return f"{prefix}_{suffix}"

def enc_aes(data):
    return AES.new(KEY, AES.MODE_CBC, IV).encrypt(pad(data, 16))

def dec_aes(data):
    try:
        return unpad(AES.new(KEY, AES.MODE_CBC, IV).decrypt(data), 16)
    except ValueError:
        return AES.new(KEY, AES.MODE_CBC, IV).decrypt(data)

def sign_body(body):
    return hmac.new(SECRET.encode(), body.encode(), hashlib.sha256).hexdigest()

def encode_open_id(open_id):
    return bytes(ord(open_id[i]) ^ _KEYSTREAM[i % len(_KEYSTREAM)] for i in range(len(open_id)))

def decode_jwt_payload(token):
    try:
        parts = token.split(".")
        if len(parts) != 3:
            return {}
        p2 = parts[1] + "=" * (-len(parts[1]) % 4)
        return json.loads(base64.urlsafe_b64decode(p2))
    except Exception:
        return {}

def enc_varint(v):
    out = bytearray()
    while True:
        b = v & 0x7F
        v >>= 7
        out.append(b | (0x80 if v else 0))
        if not v:
            return bytes(out)

def read_varint(data, off):
    v, s = 0, 0
    while True:
        b = data[off]
        off += 1
        v |= (b & 0x7F) << s
        if not (b & 0x80):
            return v, off
        s += 7

def ptag(f, wt):
    return enc_varint((f << 3) | wt)

def f_vint(f, n):
    return ptag(f, 0) + enc_varint(n)

def f_bytes(f, b):
    return ptag(f, 2) + enc_varint(len(b)) + b

def f_str(f, s):
    b = s.encode("utf-8")
    return ptag(f, 2) + enc_varint(len(b)) + b

def parse_proto(data):
    fields = {}
    i = 0
    while i < len(data):
        try:
            key, i = read_varint(data, i)
        except Exception:
            break
        fn, wt = key >> 3, key & 7
        try:
            if wt == 0:
                v, i = read_varint(data, i)
                fields.setdefault(fn, []).append(("varint", v))
            elif wt == 1:
                v = int.from_bytes(data[i:i+8], "little")
                i += 8
                fields.setdefault(fn, []).append(("u64", v))
            elif wt == 2:
                ln, i = read_varint(data, i)
                raw = data[i:i+ln]
                i += ln
                s_ok = False
                try:
                    s = raw.decode("utf-8")
                    if s.isprintable():
                        fields.setdefault(fn, []).append(("string", s))
                        s_ok = True
                except UnicodeDecodeError:
                    pass
                if not s_ok:
                    fields.setdefault(fn, []).append(("bytes", raw.hex()))
            elif wt == 5:
                v = int.from_bytes(data[i:i+4], "little")
                i += 4
                fields.setdefault(fn, []).append(("u32", v))
            else:
                break
        except Exception:
            break
    return fields

def first_value(fields, field_num, want_kind=None):
    for kind, v in fields.get(field_num, []):
        if want_kind is None or kind == want_kind:
            return v
    return None

def _load_json_dict(path):
    if not os.path.exists(path):
        return {}
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}

from shared_accounts import load_accounts, append_account


def load_clan_tracker():
    return _load_json_dict(CLAN_TRACKER_FILE)

def save_clan_tracker(tracker):
    with _file_lock:
        with open(CLAN_TRACKER_FILE, "w", encoding="utf-8") as f:
            json.dump(tracker, f, indent=2, ensure_ascii=False)

def track_account_clan(uid, clan_id, account_name="", ingame_id=""):
    tracker = load_clan_tracker()
    if "clans" not in tracker:
        tracker["clans"] = {}
    if "accounts" not in tracker:
        tracker["accounts"] = {}
    clan_key = str(clan_id)
    if clan_key not in tracker["clans"]:
        tracker["clans"][clan_key] = {"accounts": [], "created_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S")}
    if uid not in tracker["clans"][clan_key]["accounts"]:
        tracker["clans"][clan_key]["accounts"].append(uid)
    tracker["accounts"][uid] = {
        "clan_id": clan_key,
        "name": account_name,
        "ingame_id": ingame_id,
        "joined_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    }
    save_clan_tracker(tracker)
    return True

def get_play_store_version():
    headers = {"User-Agent": USER_AGENT_WEB, "Accept-Language": "en-US,en;q=0.9"}
    response = requests.get(PLAYSTORE_URL, headers=headers, timeout=15,
                            verify=True, allow_redirects=False)
    if response.status_code != 200:
        raise RuntimeError("Play Store HTTP status was not 200")
    html = response.text
    versions = re.findall(r"\b(1\.\d{1,3}\.\d{1,3})\b", html)
    if not versions:
        raise RuntimeError("no version on playstore page")
    real = [v for v in versions if v != "1.000.000"]
    return (real or versions)[-1]

def fetch_ver_config(initial_version, region=None, lang=None):
    region = str(region or REGION).upper()
    lang = lang or REGION_LANG.get(region, "en")
    version = initial_version
    last = None
    channel_qs = "channel=android_max&appstore=googleplay" if region == "IND" else "channel=3rd_party&appstore=thirdparty"
    ver_base = VER_URL_IND if region == "IND" else VER_URL_BASE
    for attempt in range(1, VER_MAX_ATTEMPTS + 1):
        base_u = ver_base if (region != "IND" or attempt < VER_MAX_ATTEMPTS) else VER_URL_BASE
        url = (
            f"{base_u}?version={version}"
            f"&lang={lang}&device=android&{channel_qs}"
            f"&region={region}&whitelist_version=1.3.0&whitelist_sp_version=1.0.0"
            f"&device_name=vivo%20V2538"
            f"&device_CPU=ARM64%20FP%20ASIMD%20AES"
            f"&device_GPU=Adreno%20%28TM%29%20722"
            f"&device_mem=7282"
        )
        try:
            response = requests.get(url, timeout=15, verify=True, allow_redirects=False)
            if response.status_code != 200:
                raise RuntimeError("Version config HTTP status was not 200")
            cfg = response.json()
        except Exception as e:
            last = e
            time.sleep(1.0 * attempt)
            continue
        if cfg.get("code") == 0:
            grp = REGION_GROUP.get(region, "OTHERS")
            cfg["region"] = region
            cfg["lang"] = lang
            cfg["country_code"] = region
            cfg["server_url"] = REGION_URLS[grp]["server"]
            cfg["client_url"] = REGION_URLS[grp]["client"]
            return cfg
        if cfg.get("remote_version"):
            version = cfg["remote_version"]
        last = cfg
        time.sleep(1.0 * attempt)
    raise RuntimeError(f"ver.php failed: {last}")

def get_datadome(tag, force=False):
    global _dd_session_cookie, _dd_expires_at
    with _dd_lock:
        now = time.time()
        if not force and _dd_session_cookie and _dd_expires_at > now:
            return _dd_session_cookie
        headers = {
            "User-Agent": USER_AGENT_WEB,
            "Content-Type": "application/x-www-form-urlencoded",
            "Referer": "https://sso.garena.com/universal/register?locale=en-SG",
            "Origin": "https://sso.garena.com",
            "Accept": "application/json, text/plain, */*",
            "Accept-Language": "en-US,en;q=0.9",
        }
        payload = {
            "jsType": "le",
            "eventCounters": '{"mousemove":1,"click":1,"keydown":11}',
            "ddk": "AE3F04AD3F0D3A462481A337485081",
            "Referer": "https://sso.garena.com/universal/register?locale=en-SG",
            "request": "/universal/register?locale=en-SG",
            "responsePage": "origin",
            "ddv": "5.7.0",
        }
        last = None
        for attempt in range(1, DATADOME_MAX_RETRIES + 1):
            try:
                r = requests.post(DATADOME_URL, data=payload, headers=headers, timeout=15,
                                  verify=True, allow_redirects=False)
                if r.status_code != 200:
                    raise RuntimeError("DataDome HTTP status was not 200")
                result = r.json()
            except Exception as e:
                last = e
                time.sleep(1.5 * attempt)
                continue
            if result.get("status") == 200 and result.get("cookie"):
                for part in result["cookie"].split(";"):
                    if "datadome=" in part:
                        dd = part.replace("datadome=", "").strip()
                        if dd:
                            _dd_session_cookie = dd
                            _dd_expires_at = now + 300.0
                            return dd
            last = result
            time.sleep(1.5 * attempt)
        raise RuntimeError(f"DataDome failed: {last}")

def _normalize_uid(uid):
    s = str(uid).strip()
    if s.isdigit():
        return int(s)
    return s

def _wait_register_slot(tag):
    global _last_register_time
    while True:
        with _gate_lock:
            now = time.time()
            wait = MIN_REGISTER_INTERVAL - (now - _last_register_time)
            if wait <= 0:
                _last_register_time = now
                return
        time.sleep(min(wait, 0.5))

def guest_register(tag, device_id, max_retries=REGISTER_MAX_RETRIES):
    pwd = ''.join(random.choices(string.ascii_uppercase + string.digits, k=64))
    payload = {"app_id": APP_ID, "client_type": CLIENT_TYPE, "password": pwd, "source": SOURCE}
    body = json.dumps(payload, separators=(",", ":"))
    last_err = None
    for attempt in range(1, max_retries + 1):
        _wait_register_slot(tag)
        datadome = get_datadome(tag, force=(attempt > 1 and attempt % 3 == 0))
        headers = {
            "User-Agent": USER_AGENT_MSDK,
            "Authorization": f"Signature {sign_body(body)}",
            "Cookie": f"datadome={datadome}",
            "Accept": "application/json",
            "Content-Type": "application/json; charset=utf-8",
        }
        try:
            r = requests.post(REGISTER_URL, data=body, headers=headers, timeout=25)
            data = r.json()
        except Exception as e:
            last_err = e
            time.sleep(2.0 * attempt)
            continue
        code = data.get("code")
        if code == 0:
            return str(data["data"]["uid"]), pwd
        if code in (1006, 1005):
            wait = min(REGISTER_BACKOFF_START * (2 ** (attempt - 1)), REGISTER_BACKOFF_MAX)
            last_err = data
            time.sleep(wait)
            continue
        raise RuntimeError(f"guest:register failed: {data}")
    raise RuntimeError(f"guest:register gave up: {last_err}")

def guest_token(tag, uid, device_id, password):
    uid_val = _normalize_uid(uid)
    payload = {
        "client_id": APP_ID, "client_secret": SECRET, "client_type": CLIENT_TYPE,
        "device_id": device_id, "password": password, "response_type": "token", "uid": uid_val,
    }
    body = json.dumps(payload, separators=(",", ":"))
    datadome = get_datadome(tag)
    last_err = None
    for attempt in range(1, 5):
        headers = {
            "User-Agent": USER_AGENT_MSDK,
            "Authorization": f"Signature {sign_body(body)}",
            "Cookie": f"datadome={datadome}",
            "Accept": "application/json",
            "Content-Type": "application/json; charset=utf-8",
        }
        try:
            r = requests.post(GRANT_URL, data=body, headers=headers, timeout=20,
                              verify=True, allow_redirects=False)
            if r.status_code != 200:
                raise RuntimeError("Token grant HTTP status was not 200")
            data = r.json()
        except Exception as e:
            last_err = e
            time.sleep(2.0 * attempt)
            continue
        code = data.get("code")
        if code == 0:
            return data["data"]
        if code in (1006, 1005):
            wait = min(REGISTER_BACKOFF_START * (2 ** (attempt - 1)), REGISTER_BACKOFF_MAX)
            last_err = data
            time.sleep(wait)
            continue
        last_err = data
        if attempt < 4:
            datadome = get_datadome(tag, force=True)
            time.sleep(1.5 * attempt)
            continue
    raise RuntimeError(f"guest/token:grant failed: {last_err}")

def major_register(tag, open_id, access_token, name, password, cfg):
    url = cfg["server_url"].rstrip("/") + "/MajorRegister"
    lang = cfg.get("lang", "en")
    body = f_str(1, name)
    body += f_str(2, access_token)
    body += f_str(3, open_id)
    body += f_vint(5, 102000007)
    body += f_vint(6, 4)
    body += f_vint(7, 1)
    body += f_vint(13, 1)
    body += f_bytes(14, encode_open_id(open_id))
    body += f_str(15, lang)
    body += f_vint(16, 2)
    body += f_str(22, password)
    headers = {
        "User-Agent": USER_AGENT_UNITY,
        "Accept": "*/*",
        "Accept-Encoding": "deflate, gzip",
        "Authorization": "Bearer",
        "X-GA": "v1 1",
        "X-GA-SV": str(int(time.time())),
        "ReleaseVersion": cfg["latest_release_version"],
        "Content-Type": "application/x-www-form-urlencoded",
        "X-Unity-Version": "2018.4.12f1",
    }
    r = requests.post(url, data=enc_aes(body), headers=headers, timeout=20)
    try:
        fields = parse_proto(dec_aes(r.content))
    except Exception:
        fields = parse_proto(r.content)
    result = first_value(fields, 1, "varint")
    return result == 1

_OPENID_DEVICE_CACHE: dict[str, tuple[dict, dict]] = {}


def _get_or_create_device_entry(uid_or_oid, region="BD"):
    reg = str(region or "BD").upper()
    rot_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "device_rotation.json")
    key = hashlib.sha256(str(uid_or_oid or "anon").encode("utf-8")).hexdigest()
    with _dd_lock:
        state = {}
        if os.path.exists(rot_path):
            try:
                with open(rot_path, "r", encoding="utf-8") as fh:
                    loaded = json.load(fh)
                    if isinstance(loaded, dict):
                        state = loaded
            except Exception:
                state = {}
        used_ips = {
            v.get("reported_ip") for v in state.values()
            if isinstance(v, dict) and v.get("reported_ip")
        }
        existing = state.get(key)
        if isinstance(existing, dict):
            used_ips.discard(existing.get("reported_ip"))
            entry, changed = upgrade_device_entry(existing, reg, used_ips=used_ips)
        else:
            entry = build_device_identity(reg, used_ips=used_ips)
            changed = True
        if changed:
            state[key] = entry
            tmp_path = rot_path + ".tmp"
            try:
                with open(tmp_path, "w", encoding="utf-8") as fh:
                    json.dump(state, fh, indent=2)
                os.replace(tmp_path, rot_path)
            except Exception:
                pass
    prof = get_profile(entry.get("profile_id"), reg)
    return entry, prof


def _resolve_login_device(open_id, region="BD", device_entry=None, device_profile=None):
    reg = str(region or "BD").upper()
    if isinstance(device_entry, dict):
        entry = device_entry
        prof = device_profile if isinstance(device_profile, dict) else get_profile(
            entry.get("profile_id"), reg
        )
        return entry, prof
    cached = _OPENID_DEVICE_CACHE.get(str(open_id))
    if cached is not None:
        return cached
    entry = build_device_identity(reg)
    prof = get_profile(entry.get("profile_id"), reg)
    _OPENID_DEVICE_CACHE[str(open_id)] = (entry, prof)
    return entry, prof


def build_major_login_pb2(open_id, access_token, platform, client_version, region="IND",
                          country="IND", lang="en", *, device_entry=None, device_profile=None):
    reg = str(region or country or "IND").upper()
    entry, prof = _resolve_login_device(open_id, reg, device_entry=device_entry, device_profile=device_profile)
    ver = str(client_version or major_login_profile.client_version_for_region(reg))
    fields = major_login_profile.build_fields(
        open_id, access_token,
        device_id=entry["device_id"],
        reported_ip=entry["reported_ip"],
        platform=platform,
        device_profile=prof,
        device_meta=entry,
        lang=lang,
        region=reg,
        client_version=ver,
        include_login_data_fields=False,
    )
    return enc_aes(major_login_profile.serialize(fields))


def build_get_login_data_pb2(open_id, access_token, platform, client_version, jwt,
                             server_url, region="IND", country="IND", lang="en",
                             *, device_entry=None, device_profile=None):
    reg = str(region or country or "IND").upper()
    entry, prof = _resolve_login_device(open_id, reg, device_entry=device_entry, device_profile=device_profile)
    ver = str(client_version or major_login_profile.client_version_for_region(reg))
    fields = major_login_profile.build_fields(
        open_id, access_token,
        device_id=entry["device_id"],
        reported_ip=entry["reported_ip"],
        platform=platform,
        device_profile=prof,
        device_meta=entry,
        lang=lang,
        region=reg,
        client_version=ver,
        include_login_data_fields=True,
    )
    return enc_aes(major_login_profile.serialize(fields))


def major_login(tag, open_id, access_token, cfg, platform, region=None,
                *, device_entry=None, device_profile=None):
    url = cfg["server_url"].rstrip("/") + "/MajorLogin"
    selected_region = str(cfg.get("region") or region or "IND").upper()
    ver = str(cfg.get("remote_version") or major_login_profile.client_version_for_region(selected_region))
    plain = build_major_login_pb2(
        open_id, access_token, platform, ver, selected_region,
        cfg.get("country_code", selected_region), cfg.get("lang", "en"),
        device_entry=device_entry, device_profile=device_profile,
    )
    headers = {
        "User-Agent": USER_AGENT_UNITY,
        "Accept": "*/*",
        "Accept-Encoding": "deflate, gzip",
        "Authorization": "Bearer",
        "X-GA": "v1 1",
        "X-GA-SV": str(int(time.time())),
        "ReleaseVersion": cfg["latest_release_version"],
        "Content-Type": "application/x-www-form-urlencoded",
        "X-Unity-Version": "2018.4.12f1",
    }
    reference_profile = selected_region == "IND"
    if reference_profile:
        url = major_login_profile.MAJOR_LOGIN_URL
        headers = major_login_profile.major_login_headers()
    r = requests.post(url, data=plain, headers=headers,
                      timeout=30 if reference_profile else 20)
    if r.status_code != 200:
        raise RuntimeError(f"MajorLogin HTTP {r.status_code}")
    body = r.content

    def _try(blob):
        if len(blob) < 10:
            return None
        try:
            m = MajorLoginResponse()
            m.ParseFromString(blob)
            if getattr(m, "token", "") and getattr(m, "account_id", 0):
                return m
        except Exception:
            return None

    cand = _try(body)
    if not cand and len(body) > 64:
        cand = _try(body[64:])
    if not cand:
        for off in range(1, min(128, len(body))):
            cand = _try(body[off:])
            if cand:
                break
    if not cand:
        raise RuntimeError("MajorLogin parse failed")
    return {
        "account_id": cand.account_id,
        "jwt": cand.token,
        "game_url": getattr(cand, "server_url", "") or cfg["server_url"],
        "region": getattr(cand, "lock_region", "") or selected_region,
        "aes_key": getattr(cand, "ak", b""),
        "aes_iv": getattr(cand, "aiv", b""),
        "server_time": getattr(cand, "kts", 0),
    }

def get_login_data(tag, open_id, access_token, cfg, platform, jwt,
                   *, device_entry=None, device_profile=None):
    url = cfg["client_url"].rstrip("/") + "/GetLoginData"
    selected_region = str(cfg.get("region") or "IND").upper()
    ver = str(cfg.get("remote_version") or major_login_profile.client_version_for_region(selected_region))
    plain = build_get_login_data_pb2(
        open_id, access_token, platform, ver, jwt,
        cfg["client_url"], selected_region,
        cfg.get("country_code", selected_region), cfg.get("lang", "en"),
        device_entry=device_entry, device_profile=device_profile,
    )
    headers = {
        "User-Agent": USER_AGENT_UNITY,
        "Accept": "*/*",
        "Accept-Encoding": "deflate, gzip",
        "Authorization": f"Bearer {jwt}",
        "X-GA": "v1 1",
        "X-GA-SV": str(int(time.time())),
        "ReleaseVersion": cfg["latest_release_version"],
        "Content-Type": "application/x-www-form-urlencoded",
        "X-Unity-Version": "2018.4.12f1",
    }
    r = requests.post(url, data=plain, headers=headers, timeout=20)
    if r.status_code != 200:
        raise RuntimeError(f"GetLoginData HTTP {r.status_code}")
    body = r.content

    def _try(blob):
        try:
            m = PorTs_pb2.GetLoginData()
            m.ParseFromString(blob)
            if getattr(m, "AccountUID", 0) or getattr(m, "Online_IP_Port", ""):
                return m
        except Exception:
            return None

    cand = _try(body)
    if not cand and len(body) > 64:
        cand = _try(body[64:])
    if not cand:
        for off in range(1, min(128, len(body))):
            cand = _try(body[off:])
            if cand:
                break
    if not cand:
        raise RuntimeError("GetLoginData parse failed")
    return {
        "account_id": getattr(cand, "AccountUID", 0),
        "region": getattr(cand, "Region", "") or cfg.get("region", "IND"),
        "nickname": getattr(cand, "Nickname", ""),
        "game_server": getattr(cand, "Online_IP_Port", ""),
        "chat_server": getattr(cand, "Chat_IP_Port", ""),
        "event_url": getattr(cand, "Event_URL", ""),
    }

def build_region_cfg(region):
    region = region.upper()
    grp = REGION_GROUP.get(region, "OTHERS")
    cfg = dict(HARDCODED_CONFIG)
    cfg["region"] = region
    cfg["lang"] = REGION_LANG.get(region, "en")
    cfg["country_code"] = region
    cfg["remote_version"] = major_login_profile.client_version_for_region(region)
    cfg["version_code"] = major_login_profile.version_code_for_region(region)
    cfg["server_url"] = REGION_URLS[grp]["server"]
    cfg["client_url"] = REGION_URLS[grp]["client"]
    return cfg


def create_one_account(index, total, cfg, custom_name=None):
    tag = _tag(index, total)
    time.sleep(random.uniform(0.05, 0.5))
    try:
        print(f"  [{tag}] register...", end="", flush=True)
        device_id = "02-" + str(uuid.uuid4())
        uid, password = guest_register(tag, device_id)
        print(f" uid={uid}", end="", flush=True)

        print(f"  token...", end="", flush=True)
        tokens = guest_token(tag, uid, device_id, password)
        open_id = tokens["open_id"]
        access_token = tokens["access_token"]
        platform = int(tokens.get("platform", tokens.get("main_active_platform", 4)) or 4)
        print(f" ok", end="", flush=True)

        print(f"  nick...", end="", flush=True)
        nickname = gen_nickname(custom_name if custom_name else "vai")
        print(f" {nickname}", end="", flush=True)

        print(f"  majreg...", end="", flush=True)
        ok = major_register(tag, open_id, access_token, nickname, password, cfg)
        if not ok:
            print(f" skip", end="", flush=True)
        else:
            print(f" ok", end="", flush=True)

        print(f"  login...", end="", flush=True)
        login = major_login(tag, open_id, access_token, cfg, platform, region=cfg["country_code"])
        payload = decode_jwt_payload(login["jwt"]) if login.get("jwt") else {}
        lock_reg = (payload.get("lock_region") or cfg["country_code"]).upper()

        cfg_use = cfg
        if lock_reg != cfg.get("country_code", cfg["region"]):
            cfg_use = build_region_cfg(lock_reg)
            login = major_login(tag, open_id, access_token, cfg_use, platform, region=lock_reg)

        print(f"  data...", end="", flush=True)
        ld = get_login_data(tag, open_id, access_token, cfg_use, platform, login["jwt"])
        print(f" done", flush=True)

        account = {
            "uid": uid,
            "pass": password,
            "name": nickname,
            "ingame_id": login.get("account_id"),
            "region": lock_reg,
            "open_id": open_id,
            "access_token": access_token,
            "refresh_token": tokens.get("refresh_token"),
            "jwt": login.get("jwt"),
            "game_server": ld.get("game_server"),
            "chat_server": ld.get("chat_server"),
            "game_url": login.get("game_url") or cfg_use["server_url"],
            "created_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        }
        append_account(account)
        global _success_count
        with _count_lock:
            _success_count += 1
        return account
    except Exception as e:
        global _failure_count
        with _count_lock:
            _failure_count += 1
        print(f"  X [{tag}] FAILED: {e}")
        return None

def ask_region_menu(default="IND"):
    print(f"\n  Choose Region:")
    row = []
    for i, r in enumerate(REGION_LIST, 1):
        row.append(f"{i:>2}. {r}")
        if i % 3 == 0:
            print(f"      " + "      ".join(row))
            row = []
    if row:
        print(f"      " + "      ".join(row))
    while True:
        try:
            raw = input("  > ").strip().upper()
        except (EOFError, KeyboardInterrupt):
            sys.exit(0)
        if not raw:
            return default
        if raw in REGION_LIST:
            return raw
        if raw.isdigit() and 1 <= int(raw) <= len(REGION_LIST):
            return REGION_LIST[int(raw) - 1]
        print(f"  ! invalid, try again")

def generate_accounts_interactive():
    print(f"\n  Gen Count => ", end="")
    try:
        count = int(input().strip())
    except (ValueError, EOFError, KeyboardInterrupt):
        return []
    if count <= 0:
        return []

    print(f"  Name => ", end="")
    try:
        name_prefix = input().strip()
    except (EOFError, KeyboardInterrupt):
        return []
    if not name_prefix:
        name_prefix = "vai"

    global REGION, LANG_CODE
    REGION = ask_region_menu(default=REGION)
    LANG_CODE = REGION_LANG.get(REGION, "en")
    print(f"\n  Region => {REGION}\n")

    from oppy_guest import generate_batch
    return generate_batch(count, name_prefix=name_prefix, region=REGION)

async def EnC_Vr(N):
    if N < 0:
        return b''
    H = []
    while True:
        BesTo = N & 0x7F
        N >>= 7
        if N:
            BesTo |= 0x80
        H.append(BesTo)
        if not N:
            break
    return bytes(H)

async def CrEaTe_VarianT(field_number, value):
    field_header = (field_number << 3) | 0
    return await EnC_Vr(field_header) + await EnC_Vr(value)

async def CrEaTe_LenGTh(field_number, value):
    field_header = (field_number << 3) | 2
    encoded_value = value.encode() if isinstance(value, str) else value
    return await EnC_Vr(field_header) + await EnC_Vr(len(encoded_value)) + encoded_value

async def CrEaTe_ProTo(fields):
    packet = bytearray()
    for field, value in fields.items():
        if isinstance(value, list):
            for item in value:
                if isinstance(item, dict):
                    nested = await CrEaTe_ProTo(item)
                    packet.extend(await CrEaTe_LenGTh(field, nested))
                elif isinstance(item, int):
                    packet.extend(await CrEaTe_VarianT(field, item))
                elif isinstance(item, (str, bytes)):
                    packet.extend(await CrEaTe_LenGTh(field, item))
        elif isinstance(value, dict):
            nested_packet = await CrEaTe_ProTo(value)
            packet.extend(await CrEaTe_LenGTh(field, nested_packet))
        elif isinstance(value, int):
            packet.extend(await CrEaTe_VarianT(field, value))
        elif isinstance(value, (str, bytes)):
            packet.extend(await CrEaTe_LenGTh(field, value))
    return packet

async def encrypted_proto(encoded_hex):
    key = b'Yg&tc%DEuh6%Zc^8'
    iv = b'6oyZDr22E3ychjM%'
    cipher = AES.new(key, AES.MODE_CBC, iv)
    padded_message = pad(bytes(encoded_hex), AES.block_size)
    return cipher.encrypt(padded_message)

async def GeNeRaTeAccEss(uid, password):
    url = "https://100067.connect.garena.com/oauth/guest/token/grant"
    versions = ['4.0.18P6', '4.0.19P7', '4.0.20P1', '4.1.0P3', '4.1.5P2', '4.2.1P8',
                '4.2.3P1', '5.0.1B2', '5.0.2P4', '5.1.0P1', '5.2.0B1', '5.2.5P3',
                '5.3.0B1', '5.3.2P2', '5.4.0P1', '5.4.3B2', '5.5.0P1', '5.5.2P3']
    models = ['SM-A125F', 'SM-A225F', 'SM-A325M', 'SM-A515F', 'SM-A725F', 'SM-M215F', 'SM-M325FV',
              'Redmi 9A', 'Redmi 9C', 'POCO M3', 'POCO M4 Pro', 'RMX2185', 'RMX3085',
              'moto g(9) play', 'CPH2239', 'V2027', 'OnePlus Nord', 'ASUS_Z01QD']
    android_versions = ['9', '10', '11', '12', '13', '14']
    languages = ['en-US', 'es-MX', 'pt-BR', 'id-ID', 'ru-RU', 'hi-IN']
    countries = ['USA', 'MEX', 'BRA', 'IDN', 'RUS', 'IND']
    ua = (f"GarenaMSDK/{random.choice(versions)}({random.choice(models)};"
          f"Android {random.choice(android_versions)};"
          f"{random.choice(languages)};{random.choice(countries)};)")
    headers = {
        "Host": "100067.connect.garena.com",
        "User-Agent": ua,
        "Content-Type": "application/x-www-form-urlencoded",
        "Accept-Encoding": "gzip, deflate, br",
        "Connection": "close"
    }
    data = {
        "uid": uid, "password": password,
        "response_type": "token", "client_type": "2",
        "client_secret": SECRET,
        "client_id": "100067"
    }
    try:
        async with aiohttp.ClientSession() as session:
            async with session.post(url, headers=headers, data=data) as response:
                if response.status != 200:
                    return None, None, None
                response_data = await response.json()
                open_id = response_data.get("open_id")
                access_token = response_data.get("access_token")
                platform = response_data.get("platform")
                if open_id and access_token:
                    return open_id, access_token, platform
                return None, None, None
    except Exception:
        return None, None, None

async def SendRequestJoinClan(base_url, jwt, clan_id, region):
    url = f"{base_url}/RequestJoinClan"
    proto_body = await CrEaTe_ProTo({1: int(clan_id)})
    payload = await encrypted_proto(proto_body)
    headers = {
        "User-Agent": "UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)",
        "Accept": "*/*",
        "Accept-Encoding": "deflate, gzip",
        "X-Ga-Sv": "1789534056",
        "Authorization": f"Bearer {jwt}",
        "X-Ga": "v1 1",
        "ReleaseVersion": _OB_VERSION,
        "Content-Type": "application/x-www-form-urlencoded",
        "X-Unity-Version": "2018.4.12f1",
        "Connection": "Keep-Alive",
        "Expect": "100-continue",
        "X-Region": region,
    }
    ssl_context = ssl.create_default_context()
    ssl_context.check_hostname = False
    ssl_context.verify_mode = ssl.CERT_NONE
    async with aiohttp.ClientSession() as session:
        async with session.post(url, data=payload, headers=headers, ssl=ssl_context) as response:
            resp = await response.read()
            return response.status, resp

async def join_clan_for_account(account, clan_id):
    uid = str(account.get("uid") or "").strip()
    password = account.get("pass") or account.get("password")
    if not uid or not password:
        return False, "Missing uid or password"

    account_region = (account.get("region") or REGION).upper()

    try:
        open_id, access_token, platform = await GeNeRaTeAccEss(uid, password)
    except Exception as e:
        return False, f"Token grant failed: {e}"
    if not open_id or not access_token:
        return False, "Failed to get token"

    platform = int(platform or 4)
    cfg_local = build_region_cfg(account_region)

    try:
        login = await asyncio.to_thread(
            major_login, "[clan]", open_id, access_token,
            cfg_local, platform, account_region
        )
    except Exception as e:
        return False, f"MajorLogin failed: {e}"

    jwt = login.get("jwt")
    base_url = login.get("game_url") or cfg_local["server_url"]

    payload = decode_jwt_payload(jwt) if jwt else {}
    region_from_jwt = (payload.get("lock_region") or account_region).upper()

    try:
        status, resp = await SendRequestJoinClan(base_url, jwt, clan_id, region_from_jwt)
    except Exception as e:
        return False, f"JoinClan failed: {e}"

    if status == 200:
        track_account_clan(uid, clan_id, account.get("name", ""), account.get("ingame_id", ""))
        return True, "Successfully sent join request"
    return False, f"HTTP {status}"

async def join_clan_interactive():
    print(f"\n  Enter Guild Uid => ", end="")
    try:
        clan_id = input().strip()
    except (EOFError, KeyboardInterrupt):
        return
    if not clan_id or not clan_id.isdigit():
        print(f"  X Guild Uid must be numeric")
        return

    accounts = load_accounts()
    if not accounts:
        print(f"  X No accounts found.")
        return

    tracker = load_clan_tracker()
    accounts_in_clans = tracker.get("accounts", {})
    available = [a for a in accounts if a.get("uid") not in accounts_in_clans]

    if not available:
        print(f"  ! All accounts already in clans.")
        return

    print()
    for acc in available:
        ok_flag, msg = await join_clan_for_account(acc, clan_id)
        if ok_flag:
            print(f"  Joined => {acc.get('name', '?')}")
        else:
            print(f"  X {acc.get('name', '?')} => {msg}")
        await asyncio.sleep(1.0)

def _to_bytes(v):
    if isinstance(v, bytes):
        return v
    if isinstance(v, str):
        try:
            return bytes.fromhex(v)
        except ValueError:
            return v.encode()
    if v is None:
        raise ValueError("cannot convert None")
    return bytes(v)

AUTH_AES_KEY = bytes([0x19, 0x47, 0xB9, 0x74, 0xD9, 0x73, 0xF3, 0x7F,
                      0x42, 0x06, 0x01, 0x38, 0x42, 0x00, 0x10, 0x30])
AUTH_AES_IV = bytes([0x28, 0x7F, 0xCA, 0x7A, 0xF9, 0x67, 0xF3, 0x7A,
                     0x65, 0x02, 0x01, 0x10, 0x40, 0x40, 0x00, 0x30])
AUTH_CMD = 0x65

def _auth_region_byte(region):
    reg = str(region or "IND").upper()
    if reg == "IND":
        return 0x14
    if reg == "BD":
        return 0x19
    if reg == "ME":
        return 0x15
    return 0x15

async def build_auth_datagram(token, account_id, region=REGION):
    payload = token.encode("utf-8") if isinstance(token, str) else token
    p = 16 - (len(payload) % 16)
    data = AES.new(AUTH_AES_KEY, AES.MODE_CBC, AUTH_AES_IV).encrypt(
        payload + bytes([p]) * p)
    out = bytearray()
    out.append(AUTH_CMD & 0xFF)
    out.append(_auth_region_byte(region) & 0xFF)
    out += struct.pack(">Q", int(account_id) & 0xFFFFFFFFFFFFFFFF)
    out += struct.pack(">I", int(time.time()) & 0xFFFFFFFF)
    out += struct.pack(">i", len(data))
    out += data
    return bytes(out)

async def build_auth_packet(account_id, token, server_time, key, iv, region=REGION, typ="OnLine"):
    uid_hex = f"{int(account_id):016x}"
    ts_hex = f"{int(server_time):08x}"
    enc = AES.new(key, AES.MODE_CBC, iv).encrypt(pad(token.encode(), 16)).hex()
    enc_len = f"{len(enc) // 2:08x}"
    reg = str(region).upper()
    if reg in ("BD", "ID"):
        pre_on, pre_chat = "7719", "7219"
    elif reg == "IND":
        pre_on, pre_chat = "7714", "7214"
    else:
        pre_on, pre_chat = "7715", "7215"
    if typ == "OnLine":
        return bytes.fromhex(pre_on + uid_hex + ts_hex + "00000000" + ts_hex + enc_len + enc)
    return bytes.fromhex(pre_chat + uid_hex + ts_hex + enc_len + enc)

async def send_keep_alive(region=REGION):
    reg = str(region).upper()
    return bytes.fromhex("0214" if reg == "IND" else ("0219" if reg == "BD" else "0215"))

CRC7_TABLE = bytes([
    0,9,18,27,36,45,54,63,72,65,90,83,108,101,126,119,25,16,11,2,61,52,47,38,
    81,88,67,74,117,124,103,110,50,59,32,41,22,31,4,13,122,115,104,97,94,87,
    76,69,43,34,57,48,15,6,29,20,99,106,113,120,71,78,85,92,100,109,118,127,
    64,73,82,91,44,37,62,55,8,1,26,19,125,116,111,102,89,80,75,66,53,60,39,
    46,17,24,3,10,86,95,68,77,114,123,96,105,30,23,12,5,58,51,40,33,79,70,
    93,84,107,98,121,112,7,14,21,28,35,42,49,56,65,72,83,90,101,108,119,126,
    9,0,27,18,45,36,63,54,88,81,74,67,124,117,110,103,16,25,2,11,52,61,38,
    47,115,122,97,104,87,94,69,76,59,50,41,32,31,22,13,4,106,99,120,113,78,
    71,92,85,34,43,48,57,6,15,20,29,37,44,55,62,1,8,19,26,109,100,127,118,73,
    64,91,82,60,53,46,39,24,17,10,3,116,125,102,111,80,89,66,75,23,30,5,12,
    51,58,33,40,95,86,77,68,123,114,105,96,14,7,28,21,42,35,56,49,70,79,84,
    93,98,107,112,121,
])

_DELTA = 0x9E3779B9
_ROUNDS = 16
_FIELD_SIZES = {0: 1, 1: 2, 2: 2, 3: 1, 4: 2}
_FIELD_NAMES = {0: "sendOption", 1: "cmd", 2: "orderId", 3: "flags", 4: "length"}

HDR_RELIABLE = 10
UDP_HEAD_AND_ENCRY_SIZE = 40
MTU_LIMIT = 1300
_SALT_LEN, _ZERO_LEN = 2, 7

def optimize_udp_socket(sock):
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1048576)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 262144)
    except Exception:
        pass

def _crc7_sync(crc, buf):
    if _br_native is not None:
        return _br_native.crc7(crc & 0x7F, buf)
    c = crc & 0x7F
    table = CRC7_TABLE
    for b in buf:
        c = table[((2 * c) ^ b) & 0xFF] & 0x7F
    return c & 0x7F


async def crc7_buff(crc, buf):
    return _crc7_sync(crc, buf)


async def uleb_encode(n):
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


_STRUCT_2I = struct.Struct("<2I")
_STRUCT_4I = struct.Struct("<4I")
_STRUCT_H = struct.Struct("<H")
_OICQ_ZERO_TAIL = b"\x00" * 7


def _tea_enc_sync(v0, v1, k0, k1, k2, k3):
    s = 0
    for _ in range(_ROUNDS):
        s = (s + _DELTA) & 0xFFFFFFFF
        v0 = (v0 + (((((v1 << 4) + k0) & 0xFFFFFFFF) ^ ((v1 + s) & 0xFFFFFFFF) ^ (((v1 >> 5) + k1) & 0xFFFFFFFF)))) & 0xFFFFFFFF
        v1 = (v1 + (((((v0 << 4) + k2) & 0xFFFFFFFF) ^ ((v0 + s) & 0xFFFFFFFF) ^ (((v0 >> 5) + k3) & 0xFFFFFFFF)))) & 0xFFFFFFFF
    return v0, v1


def _tea_dec_sync(v0, v1, k0, k1, k2, k3):
    s = (_DELTA * _ROUNDS) & 0xFFFFFFFF
    for _ in range(_ROUNDS):
        v1 = (v1 - (((((v0 << 4) + k2) & 0xFFFFFFFF) ^ ((v0 + s) & 0xFFFFFFFF) ^ (((v0 >> 5) + k3) & 0xFFFFFFFF)))) & 0xFFFFFFFF
        v0 = (v0 - (((((v1 << 4) + k0) & 0xFFFFFFFF) ^ ((v1 + s) & 0xFFFFFFFF) ^ (((v1 >> 5) + k1) & 0xFFFFFFFF)))) & 0xFFFFFFFF
        s = (s - _DELTA) & 0xFFFFFFFF
    return v0, v1


async def tea_enc(v0, v1, k0, k1, k2, k3):
    return _tea_enc_sync(v0, v1, k0, k1, k2, k3)


async def tea_dec(v0, v1, k0, k1, k2, k3):
    return _tea_dec_sync(v0, v1, k0, k1, k2, k3)


def _tea_cbc_encrypt_sync(padded, key_bytes):
    if _br_native is not None:
        return _br_native.tea_cbc_encrypt(padded, key_bytes)
    k0, k1, k2, k3 = _STRUCT_4I.unpack_from(key_bytes, 0)
    n = len(padded)
    out = bytearray(n)
    unpack2 = _STRUCT_2I.unpack_from
    pack2 = _STRUCT_2I.pack_into
    delta = _DELTA
    pc0 = pc1 = 0
    pi0 = pi1 = 0
    for i in range(0, n, 8):
        p0, p1 = unpack2(padded, i)
        x0 = p0 ^ pc0
        x1 = p1 ^ pc1
        v0, v1 = x0, x1
        s = 0
        for _ in range(16):
            s = (s + delta) & 0xFFFFFFFF
            v0 = (v0 + ((((v1 << 4) + k0) & 0xFFFFFFFF) ^ ((v1 + s) & 0xFFFFFFFF) ^ (((v1 >> 5) + k1) & 0xFFFFFFFF))) & 0xFFFFFFFF
            v1 = (v1 + ((((v0 << 4) + k2) & 0xFFFFFFFF) ^ ((v0 + s) & 0xFFFFFFFF) ^ (((v0 >> 5) + k3) & 0xFFFFFFFF))) & 0xFFFFFFFF
        c0 = v0 ^ pi0
        c1 = v1 ^ pi1
        pack2(out, i, c0, c1)
        pc0, pc1 = c0, c1
        pi0, pi1 = x0, x1
    return bytes(out)


def _tea_cbc_decrypt_sync(body, key_bytes):
    if _br_native is not None:
        return _br_native.tea_cbc_decrypt(body, key_bytes)
    k0, k1, k2, k3 = _STRUCT_4I.unpack_from(key_bytes, 0)
    n = len(body)
    words = struct.unpack_from(f"<{n >> 2}I", body)
    out = bytearray(n)
    pack2 = _STRUCT_2I.pack_into
    delta = _DELTA
    init_s = (delta * 16) & 0xFFFFFFFF
    pc0 = pc1 = 0
    pi0 = pi1 = 0
    wlen = len(words)
    for idx in range(0, wlen, 2):
        b0 = words[idx]
        b1 = words[idx + 1]
        v0 = b0 ^ pi0
        v1 = b1 ^ pi1
        s = init_s
        for _ in range(4):
            v1 = (v1 - ((((v0 << 4) + k2) ^ (v0 + s) ^ ((v0 >> 5) + k3)) & 0xFFFFFFFF)) & 0xFFFFFFFF
            v0 = (v0 - ((((v1 << 4) + k0) ^ (v1 + s) ^ ((v1 >> 5) + k1)) & 0xFFFFFFFF)) & 0xFFFFFFFF
            s = (s - delta) & 0xFFFFFFFF
            v1 = (v1 - ((((v0 << 4) + k2) ^ (v0 + s) ^ ((v0 >> 5) + k3)) & 0xFFFFFFFF)) & 0xFFFFFFFF
            v0 = (v0 - ((((v1 << 4) + k0) ^ (v1 + s) ^ ((v1 >> 5) + k1)) & 0xFFFFFFFF)) & 0xFFFFFFFF
            s = (s - delta) & 0xFFFFFFFF
            v1 = (v1 - ((((v0 << 4) + k2) ^ (v0 + s) ^ ((v0 >> 5) + k3)) & 0xFFFFFFFF)) & 0xFFFFFFFF
            v0 = (v0 - ((((v1 << 4) + k0) ^ (v1 + s) ^ ((v1 >> 5) + k1)) & 0xFFFFFFFF)) & 0xFFFFFFFF
            s = (s - delta) & 0xFFFFFFFF
            v1 = (v1 - ((((v0 << 4) + k2) ^ (v0 + s) ^ ((v0 >> 5) + k3)) & 0xFFFFFFFF)) & 0xFFFFFFFF
            v0 = (v0 - ((((v1 << 4) + k0) ^ (v1 + s) ^ ((v1 >> 5) + k1)) & 0xFFFFFFFF)) & 0xFFFFFFFF
            s = (s - delta) & 0xFFFFFFFF
        pack2(out, idx << 2, v0 ^ pc0, v1 ^ pc1)
        pc0, pc1 = b0, b1
        pi0, pi1 = v0, v1
    return bytes(out)


async def tea_cbc_encrypt(padded, key_bytes):
    return _tea_cbc_encrypt_sync(padded, key_bytes)


async def tea_cbc_decrypt(body, key_bytes):
    return _tea_cbc_decrypt_sync(body, key_bytes)


def _build_padded_sync(content):
    pad_len = (8 - (len(content) + 10) % 8) % 8
    return bytes([pad_len, 0, 0]) + b"\x00" * pad_len + content + b"\x00" * 7


def _oicq_unpad_sync(padded):
    if not padded or len(padded) < 8 or not padded.endswith(_OICQ_ZERO_TAIL):
        return None
    pad_len = padded[0] & 0x07
    s = 3 + pad_len
    e = len(padded) - 7
    return padded[s:e] if s < e else b""


async def build_padded(content):
    return _build_padded_sync(content)


async def oicq_unpad(padded):
    return _oicq_unpad_sync(padded)


def _encode_header_sync(layout, so, cmd, oid, flags, length, k, v80):
    out = bytearray()
    for code in layout:
        if code == 0:
            out.append((so & 0xFF) ^ k)
        elif code == 3:
            out.append((flags & 0xFF) ^ k)
        else:
            val = cmd if code == 1 else (oid if code == 2 else length)
            v = (val & 0xFFFF) ^ v80
            out.append(v & 0xFF)
            out.append((v >> 8) & 0xFF)
    return bytes(out)


def _layouts_from_mask_sync(mask):
    s = str(mask).strip()
    try:
        ru = [int(c) for c in s]
    except ValueError:
        ru = [0, 1, 2, 3, 4]
    if sorted(ru) != [0, 1, 2, 3, 4]:
        ru = [0, 1, 2, 3, 4]
    return ru, [c for c in ru if c != 2]


async def encode_header(layout, so, cmd, oid, flags, length, k, v80):
    return _encode_header_sync(layout, so, cmd, oid, flags, length, k, v80)


async def layouts_from_mask(mask):
    return _layouts_from_mask_sync(mask)


def _ob56_rotl64(x, b):
    return ((x << b) | (x >> (64 - b))) & 0xFFFFFFFFFFFFFFFF


def _ob56_siphash(k0, k1, data, c_rounds=2, d_rounds=4):
    v0 = 0x736F6D6570736575 ^ k0
    v1 = 0x646F72616E646F6D ^ k1
    v2 = 0x6C7967656E657261 ^ k0
    v3 = 0x7465646279746573 ^ k1
    n = len(data)
    b = (n & 0xFF) << 56
    full = (n // 8) * 8
    for i in range(0, full, 8):
        m, = struct.unpack_from("<Q", data, i)
        v3 ^= m
        for _ in range(c_rounds):
            v0 = (v0 + v1) & 0xFFFFFFFFFFFFFFFF
            v1 = _ob56_rotl64(v1, 13) ^ v0
            v0 = _ob56_rotl64(v0, 32)
            v2 = (v2 + v3) & 0xFFFFFFFFFFFFFFFF
            v3 = _ob56_rotl64(v3, 16) ^ v2
            v0 = (v0 + v3) & 0xFFFFFFFFFFFFFFFF
            v3 = _ob56_rotl64(v3, 21) ^ v0
            v2 = (v2 + v1) & 0xFFFFFFFFFFFFFFFF
            v1 = _ob56_rotl64(v1, 17) ^ v2
            v2 = _ob56_rotl64(v2, 32)
        v0 ^= m
    tail = data[full:]
    for j, byte in enumerate(tail):
        b |= byte << (8 * j)
    v3 ^= b
    for _ in range(c_rounds):
        v0 = (v0 + v1) & 0xFFFFFFFFFFFFFFFF
        v1 = _ob56_rotl64(v1, 13) ^ v0
        v0 = _ob56_rotl64(v0, 32)
        v2 = (v2 + v3) & 0xFFFFFFFFFFFFFFFF
        v3 = _ob56_rotl64(v3, 16) ^ v2
        v0 = (v0 + v3) & 0xFFFFFFFFFFFFFFFF
        v3 = _ob56_rotl64(v3, 21) ^ v0
        v2 = (v2 + v1) & 0xFFFFFFFFFFFFFFFF
        v1 = _ob56_rotl64(v1, 17) ^ v2
        v2 = _ob56_rotl64(v2, 32)
    v0 ^= b
    v2 ^= 0xFF
    for _ in range(d_rounds):
        v0 = (v0 + v1) & 0xFFFFFFFFFFFFFFFF
        v1 = _ob56_rotl64(v1, 13) ^ v0
        v0 = _ob56_rotl64(v0, 32)
        v2 = (v2 + v3) & 0xFFFFFFFFFFFFFFFF
        v3 = _ob56_rotl64(v3, 16) ^ v2
        v0 = (v0 + v3) & 0xFFFFFFFFFFFFFFFF
        v3 = _ob56_rotl64(v3, 21) ^ v0
        v2 = (v2 + v1) & 0xFFFFFFFFFFFFFFFF
        v1 = _ob56_rotl64(v1, 17) ^ v2
        v2 = _ob56_rotl64(v2, 32)
    return v0 ^ v1 ^ v2 ^ v3


def _ob56_xor_keys(ukey):
    k0, k1 = struct.unpack_from("<QQ", ukey[:16].ljust(16, b"\x00"), 0)
    return (
        (_ob56_siphash(k0, k1, b"CNEX\x01\x00\x00\x00", 2, 4), _ob56_siphash(k0, k1, b"CNEX\x02\x00\x00\x00", 2, 4)),
        (_ob56_siphash(k0, k1, b"CAMX\x01\x00\x00\x00", 2, 4), _ob56_siphash(k0, k1, b"CAMX\x02\x00\x00\x00", 2, 4)),
    )


def ob56_xor_encrypt(ukey, cmd, plain, nonce=0):
    (enc0, enc1), (mac0, mac1) = _ob56_xor_keys(ukey)
    plen = len(plain)
    hdr_b = struct.pack("<Q", (nonce & 0xFFFFFFFF) | ((cmd & 0xFFFF) << 32) | ((plen & 0xFFFF) << 48))
    state = _ob56_siphash(enc0, enc1, hdr_b, 2, 4) or 0x9E3779B97F4A7C15
    ct = bytearray(plen)
    i = 0
    while i < plen:
        state ^= (state >> 12) & 0xFFFFFFFFFFFFFFFF
        state ^= (state << 25) & 0xFFFFFFFFFFFFFFFF
        state ^= (state >> 27) & 0xFFFFFFFFFFFFFFFF
        ks_b = struct.pack("<Q", (state * 0x2545F4914F6CDD1D) & 0xFFFFFFFFFFFFFFFF)
        take = min(8, plen - i)
        for j in range(take):
            ct[i + j] = plain[i + j] ^ ks_b[j]
        i += take
    ct_b = bytes(ct)
    h_mac = _ob56_siphash(mac0, mac1, hdr_b + ct_b, 1, 3)
    tag = ((h_mac >> 32) ^ h_mac) & 0xFFFFFFFF
    return struct.pack("<I", nonce & 0xFFFFFFFF) + ct_b + struct.pack("<I", tag)


def ob56_xor_decrypt(ukey, cmd, body):
    if len(body) < 8:
        return None
    (enc0, enc1), (mac0, mac1) = _ob56_xor_keys(ukey)
    nonce, = struct.unpack_from("<I", body, 0)
    ct = body[4:-4]
    tag, = struct.unpack_from("<I", body, len(body) - 4)
    plen = len(ct)
    hdr_b = struct.pack("<Q", (nonce & 0xFFFFFFFF) | ((cmd & 0xFFFF) << 32) | ((plen & 0xFFFF) << 48))
    h_mac = _ob56_siphash(mac0, mac1, hdr_b + ct, 1, 3)
    exp_tag = ((h_mac >> 32) ^ h_mac) & 0xFFFFFFFF
    if tag != exp_tag:
        return None
    state = _ob56_siphash(enc0, enc1, hdr_b, 2, 4) or 0x9E3779B97F4A7C15
    plain = bytearray(plen)
    i = 0
    while i < plen:
        state ^= (state >> 12) & 0xFFFFFFFFFFFFFFFF
        state ^= (state << 25) & 0xFFFFFFFFFFFFFFFF
        state ^= (state >> 27) & 0xFFFFFFFFFFFFFFFF
        ks_b = struct.pack("<Q", (state * 0x2545F4914F6CDD1D) & 0xFFFFFFFFFFFFFFFF)
        take = min(8, plen - i)
        for j in range(take):
            plain[i + j] = ct[i + j] ^ ks_b[j]
        i += take
    return bytes(plain)


def _build_packet_sync(msg_key, layout, so, cmd, oid, flags, content, key, encrypted=True, *, header_key=None, xor_nonce=None):
    if _br_native is not None and not (flags & 0x10):
        return _br_native.build_packet(
            int(msg_key) & 0xFF,
            list(layout),
            int(so) & 0xFFFF,
            int(cmd) & 0xFFFF,
            (int(oid) & 0xFFFF) if oid is not None else None,
            int(flags) & 0xFFFF,
            bytes(content) if not isinstance(content, bytes) else content,
            bytes(key) if not isinstance(key, bytes) else key,
            bool(encrypted),
            (bytes(header_key) if not isinstance(header_key, bytes) else header_key) if header_key is not None else None,
        )
    hk = header_key if header_key is not None else key
    k = hk[0]
    v80 = ((k << 8) | k) & 0xFFFF
    if flags & 0x10:
        nonce_val = random.getrandbits(32) if xor_nonce is None else (int(xor_nonce) & 0xFFFFFFFF)
        body = ob56_xor_encrypt(key, cmd, content, nonce=nonce_val)
    else:
        body = _tea_cbc_encrypt_sync(_build_padded_sync(content), key) if encrypted else content
    hdr = bytearray([msg_key, 0])
    hdr.extend(_encode_header_sync(layout, so, cmd, oid, flags, len(body), k, v80))
    packet = bytearray(hdr)
    packet.extend(body)
    packet[1] = _crc7_sync(0, memoryview(packet)[2:]) & 0x7F
    return bytes(packet)


async def build_packet(msg_key, layout, so, cmd, oid, flags, content, key, encrypted=True, *, header_key=None):
    return _build_packet_sync(msg_key, layout, so, cmd, oid, flags, content, key, encrypted=encrypted, header_key=header_key)


async def build_hello_packet(text, key, layout):
    data = text.encode("utf-8")[:25]
    content = len(data).to_bytes(4, "little") + data + (b"\x00" * 9) + struct.pack("<H", 437) + b"\x00\x05"
    r_lay, _ = _layouts_from_mask_sync(layout) if isinstance(layout, (str, int)) else (list(layout), list(layout))
    return _build_packet_sync(0x5C, r_lay, 1, 1, 0, 1, content, key, encrypted=True).hex()


import itertools as _itertools
_ALL_FALLBACK_LAYOUTS = tuple(
    [("RUDP", list(p)) for p in _itertools.permutations((0, 1, 2, 3, 4))]
    + [("nonRUDP", list(p)) for p in _itertools.permutations((0, 1, 3, 4))]
)


_FAST_SKIP_CRC_CMDS = frozenset({
    104, 105, 106, 108, 111, 112, 115, 121, 126, 133, 134, 168, 194,
    229, 230, 231, 248, 249, 251, 257, 400, 402, 535, 536, 537, 540,
    541, 543, 544, 545, 582, 693, 823, 2000, 2012, 20000, 20012,
})


def _decode_packet_sync(packet, key, mask=None, *, session_key=None, pre_layouts=None, decrypt_cmds=None):
    data = packet if isinstance(packet, (bytes, bytearray)) else bytes.fromhex(packet)
    n_data = len(data)
    if n_data < 8:
        return None
    k = key[0]
    v80 = ((k << 8) | k) & 0xFFFF
    crc_ok = None if (pre_layouts is not None and decrypt_cmds is not None) else ((data[1] & 0x7F) == _crc7_sync(0, memoryview(data)[2:]))
    if pre_layouts is not None:
        ru, nr = pre_layouts
        layouts = (("RUDP", ru), ("nonRUDP", nr))
    elif mask:
        ru, nr = _layouts_from_mask_sync(mask)
        layouts = (("RUDP", ru), ("nonRUDP", nr))
    else:
        layouts = _ALL_FALLBACK_LAYOUTS
    cands = []
    for kind, layout in layouts:
        off = 2
        so = cmd = flags = length = 0
        oid = None
        ok = True
        for code in layout:
            if code == 0:
                if off >= n_data:
                    ok = False
                    break
                so = data[off] ^ k
                off += 1
            elif code == 3:
                if off >= n_data:
                    ok = False
                    break
                flags = data[off] ^ k
                off += 1
            else:
                if off + 2 > n_data:
                    ok = False
                    break
                val = ((data[off] | (data[off + 1] << 8)) ^ v80) & 0xFFFF
                if code == 1:
                    cmd = val
                elif code == 2:
                    oid = val
                else:
                    length = val
                off += 2
        if not ok or flags > 0x1F or so > 7:
            continue
        extra = 3 if (flags & 4) else 0
        if off + extra > n_data or length != n_data - off - extra:
            continue
        ack_order = (((data[off] | (data[off + 1] << 8)) ^ v80) & 0xFFFF
                     if extra else None)
        if crc_ok is None:
            if decrypt_cmds is not None and cmd not in decrypt_cmds and cmd in _FAST_SKIP_CRC_CMDS:
                crc_ok_local = True
            else:
                crc_ok = (data[1] & 0x7F) == _crc7_sync(0, memoryview(data)[2:])
                crc_ok_local = crc_ok
        else:
            crc_ok_local = crc_ok
        body_start = off + extra
        body = data[body_start:body_start + length]
        if flags & 0x10:
            content = ob56_xor_decrypt(key, cmd, body)
            if content is None and session_key is not None and session_key != key:
                content = ob56_xor_decrypt(session_key, cmd, body)
            if content is None:
                continue
        elif flags & 1:
            if length < 8 or (length & 7) != 0:
                continue
            if decrypt_cmds is not None and crc_ok_local and cmd not in decrypt_cmds:
                content = b""
            else:
                use_orig = is_original_key_cmd(cmd)
                prim = key if use_orig else (session_key or key)
                alt = session_key if (prim is key and session_key is not None) else (key if prim is not key else None)
                content = _oicq_unpad_sync(_tea_cbc_decrypt_sync(body, prim))
                if content is None and alt is not None and alt != prim:
                    content = _oicq_unpad_sync(_tea_cbc_decrypt_sync(body, alt))
                if content is None:
                    continue
        else:
            content = body
        score = (1 if crc_ok_local else 0) + 1
        res = {"kind": kind, "layout": layout, "headerLen": off, "msgKey": data[0],
               "cmd": cmd, "flags": flags, "sendOrder": so,
               "orderId": oid, "ackOrder": ack_order, "length": length,
               "content": content, "crcOk": crc_ok_local, "score": score}
        if pre_layouts is not None and crc_ok_local:
            return res
        cands.append(res)
    if not cands:
        return None
    if len(cands) > 1:
        cands.sort(key=lambda c: c["score"], reverse=True)
    return cands[0]


async def decode_packet(packet, key, mask=None, *, session_key=None):
    return _decode_packet_sync(packet, key, mask=mask, session_key=session_key)


def _opaque_lifecycle_header_sync(packet, key, mask):
    if not isinstance(packet, (bytes, bytearray)) or not isinstance(key, (bytes, bytearray)) or len(key) != 16:
        return None
    if not isinstance(mask, str) or sorted(mask) != list('01234') or len(packet) < 8:
        return None
    data = bytes(packet)
    if 90 <= data[0] < 100:
        reliable = True
    elif 100 <= data[0] <= 110:
        reliable = False
    else:
        return None
    layout = [int(ch) for ch in mask if reliable or ch != '2']
    k = key[0]
    v80 = k | (k << 8)
    off = 2
    fields = {}
    for code in layout:
        size = _FIELD_SIZES[code]
        if off + size > len(data):
            return None
        fields[_FIELD_NAMES[code]] = (data[off] ^ k if size == 1 else
                                     int.from_bytes(data[off:off + 2], 'little') ^ v80)
        off += size
    cmd, flags, so = fields.get('cmd'), fields.get('flags'), fields.get('sendOption')
    if cmd not in (4, 101, 103, 107, 139, 256, 393) or flags is None or flags > 7 or not flags & 1:
        return None
    if reliable != (cmd != 2 and so in (1, 2, 5)):
        return None
    extra = 3 if flags & 4 else 0
    length = fields.get('length')
    if (off + extra > len(data) or length != len(data) - off - extra
            or length < 16 or length % 8):
        return None
    if data[1] != _crc7_sync(0, memoryview(data)[2:]):
        return None
    return cmd


async def opaque_lifecycle_header(packet, key, mask):
    """Return a strict header-only candidate, never decoded event evidence.

    Used only when the full decoder failed, after endpoint validation. The
    header convention follows the supplied ff_udp decoder and PC2 traffic;
    the CRC is not an authentication tag. No payload or ID is retained.
    """
    return _opaque_lifecycle_header_sync(packet, key, mask)

PROTOCOL = {0: "NONE", 1: "INIT", 2: "HEARTBEAT", 3: "MATCHMAKING", 4: "STATS", 5: "GROUP",
            6: "FRIEND", 7: "MAIL", 8: "INVENTORY", 9: "BACKPACK", 10: "ACTIVITY", 11: "ACCOUNT",
            12: "CLAN", 13: "PROFILE", 14: "ROOM", 15: "PRESENCE", 16: "ELITEPASS",
            17: "RECONNECTION", 18: "CHANNEL", 19: "STORE", 21: "PET", 22: "MANUAL",
            23: "CHAMPIONSHIP", 24: "ANTIADDICTION", 25: "FRESH", 26: "LINKAGE", 27: "ATTENDANCE",
            28: "LIMITEDEVENT", 29: "FFANTI", 30: "CHAT", 31: "CUP", 32: "VIPCARD", 34: "CREDITSCORE",
            35: "GAMESERVERMANAGER", 36: "MINIGAME", 37: "WORKSHOP", 38: "CUSTOMEVENT",
            39: "ACHIEVEMENT", 40: "GIN", 41: "WEAPONPOWER", 42: "CSRANKINGMATCH",
            43: "BRRANKINGMATCH", 44: "OCCUPATION", 45: "MODESTATS", 46: "HIPPOINVENTORY",
            47: "PRIME", 48: "TEAMTOPUP", 49: "RELAYMART", 50: "REMATCH", 51: "GOOGLE_PLAY",
            52: "LBS", 53: "SHAREDGACHA", 54: "ESPORTS", 55: "SOCIALHALL"}

GROUP_CMD = {0: "NONE", 1: "CREATE", 2: "INVITE", 3: "INVITE_NTF", 4: "ACCEPT", 5: "REFUSE",
             6: "JOIN_NTF", 7: "LEAVE", 8: "LEAVE_NTF", 9: "START", 10: "START_NTF", 11: "STOP",
             12: "STOP_NTF", 13: "DISMISS_NTF", 14: "GROUPINFO", 15: "READY", 16: "READY_NTF",
             17: "CHANGE", 18: "CHANGE_NTF", 19: "JOINROOM", 20: "SPECTATEROOM",
             21: "SHOWEMOTE", 22: "SHOWEMOTE_NTF", 33: "JOIN", 34: "JOINREQUEST_NTF",
             35: "KICKOUT", 44: "ACCEPTJOIN_NTF", 45: "START_ROOM_MATCHMAKING",
             46: "STOP_ROOM_MATCHMAKING", 47: "START_ROOM_MATCHMAKING_NTF",
             48: "STOP_ROOM_MATCHMAKING_NTF", 49: "CREATE_ROOM", 55: "MIGRATE_GROUP",
             56: "MIGRATE_GROUP_NTF", 57: "TRANSFER_LEADER", 58: "TRANSFER_LEADER_NTF",
             102: "GROUP_NOTIFY_102"}

MATCHMAKING_CMD = {0: "NONE", 1: "START", 2: "CANCEL", 3: "GROUPSTART", 4: "GROUPCANCEL",
                   5: "MATCHMAKINGSUSS_NTF", 6: "DROPMATCH", 7: "GAMEOPENINGINFO",
                   8: "CHECKINGAMEPLAYER", 9: "CLEARINGAMEPLAYER", 10: "ANTIADDICTION_NTF",
                   11: "START_NTF", 14: "STOP_NTF", 15: "RANKING_BANNED",
                   16: "TEAMMATE_RANKING_BANNED", 17: "CDT_HACKER_NTF",
                   18: "GETMATCHMAKINGINFO", 19: "PUNISHINGAMEPLAYER", 23: "SPECTATE"}

RECONNECTION_CMD = {0: "NONE", 1: "RECONNECT", 2: "TIMEOUT", 3: "MATCHMAKINGSUSS_NTF",
                    4: "CANCEL", 5: "GROUPINFO", 6: "LEAVEMATCH_NTF"}

STATS_CMD = {0: "NONE", 1: "MATCHSTATS_NTF", 2: "UPDATEMMR_NTF"}

CMD_TABLES = {3: MATCHMAKING_CMD, 4: STATS_CMD, 5: GROUP_CMD, 17: RECONNECTION_CMD}

UDP_CMD = {1: "UDP_HELLO", 2: "UDP_ACK", 3: "UDP_PING", 4: "UDP_BYEBYE", 5: "UDP_LONGTIMENOSEE",
           6: "MUDP_CONNECT_ACK", 100: "RUDP_JOIN_MATCH", 101: "RUDP_PLAYER_JOIN",
           102: "RUDP_PLAYER_QUIT", 103: "RUDP_MATCH_END", 107: "RUDP_DEAD",
           110: "RUDP_BATTLE_START", 116: "RUDP_SYNC_SCENE_INFO", 117: "RUDP_SAFE_ZONE",
           130: "RUDP_JOIN_MATCH_FINISHED", 551: "RUDP_QUICK_CHAT",
           1901: "RUDP_GRI_SYNC", 2000: "RUDP_SERVER_TIME",
           2001: "RUDP_MY_STATE", 2012: "RUDP_OTHER_STATES",
           447: "RUDP_JOIN_MATCH_PREPARE", 448: "RUDP_JOIN_MATCH_POST"}

LEAVE_REASONS = {0: "NORMAL", 1: "OFFLINE", 2: "DROPMATCH", 3: "ALLJOINROOM",
                 4: "SOLOJOINROOM", 5: "KICKOUT", 6: "MERGEGROUP", 7: "TIMEOUT"}

def describe(ptype, cmd):
    p = PROTOCOL.get(ptype, f"UNKNOWN_{ptype}")
    if isinstance(cmd, int):
        return f"{p}/{CMD_TABLES.get(ptype, {}).get(cmd, f'CMD_{cmd}')}"
    return p

def udp_cmd_name(cmd):
    return UDP_CMD.get(cmd, f"CMD_{cmd}")

def _rbyte(region):
    reg = str(region or "IND").upper()
    return 0x14 if reg == "IND" else (0x19 if reg == "BD" else 0x15)

def _idc_entries(region):
    reg = str(region or REGION).upper()
    return [{1: "IDC1", 2: 75, 3: reg}, {1: "IDC2", 2: 123, 3: reg}]

def _vi(n):
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)

def _one(field, v):
    if isinstance(v, dict):
        body = _pb(v)
        return _vi((field << 3) | 2) + _vi(len(body)) + body
    if isinstance(v, int):
        return _vi(field << 3) + _vi(v)
    if isinstance(v, (str, bytes)):
        b = v.encode() if isinstance(v, str) else v
        return _vi((field << 3) | 2) + _vi(len(b)) + b
    raise TypeError(type(v))

def _pb(fields):
    out = bytearray()
    for f, v in fields.items():
        if isinstance(v, list):
            for it in v:
                out += _one(f, it)
        else:
            out += _one(f, v)
    return bytes(out)

def _br_rbyte(region):
    r = str(region or "BD").upper()
    return 0x19 if r == "BD" else (0x14 if r == "IND" else 0x15)

def _br_frame(ptype, region, proto, key, iv):
    enc = AES.new(key, AES.MODE_CBC, iv).encrypt(pad(proto, 16))
    return bytes([ptype, _br_rbyte(region)]) + len(enc).to_bytes(4, "big") + enc

def _br_idc(reg, pings=None):
    if pings is None:
        pings = (random.randint(48, 108), random.randint(85, 152))
    return [{1: "IDC1", 2: int(pings[0]), 3: reg},
            {1: "IDC2", 2: int(pings[1]), 3: reg}]

_BRR_14_1 = "08FBA33B0522052002041B0222220007000C00010004000547E265AE1080779546762514110104076fa2e8770e748c3f6a68ed75000000ff08080500cacfa16d"
_BRR_14_3 = "0107090a0b120f19202729"
_BRR_14_7 = "1002"
_BRR_14_11 = "0362625351"


def _oppy_group_frame(plain, key, iv, region="BD"):
    return _br_frame(0x05, region, plain, key, iv)


def oppy_create_team(key, iv, game_version="1.135.8", region="IND", *,
                     game_mode=BR_MODE_ID, match_mode=BR_RANK_MODE, account_id=None):
    """Request OB56 team creation for BR (mode=1, type=1/2) or CS Ranked (mode=15, type=6)."""
    del account_id
    if type(game_mode) is not int or game_mode not in (BR_MODE_ID, CS_MODE_ID):
        raise ValueError("Team game mode must be 1 (BR) or 15 (CS)")
    if type(match_mode) is not int or match_mode not in (1, BR_RANK_MODE, CS_RANK_MODE):
        raise ValueError("Team match type must be 1 (classic), 2 (BR ranked) or 6 (CS ranked)")
    reg = str(region or "BD").upper()
    ver = str(game_version or "1.135.8")
    if not ver or ver in ("1.132.21", "1.135.1", "2.133.21"):
        ver = "2.135.8" if reg in ("IND", "IN") else "1.135.8"
    fields = {
        1: 1,
        2: {
            2: bytes.fromhex("01"), 3: game_mode, 4: 3, 5: "en",
            8: [{1: "IDC2", 3: reg}, {1: "IDC3", 3: reg}, {1: "IDC1", 3: reg}],
            9: match_mode,
            10: bytes.fromhex("01090a0b1219202729"),
            11: 1, 13: 1,
            14: {
                1: _BRR_14_1,
                2: 181,
                3: bytes.fromhex(_BRR_14_3),
                4: "vYY]", 6: 12,
                7: bytes.fromhex(_BRR_14_7),
                8: ver, 9: 6, 10: 1,
                11: b"\x03" + _BRR_14_11.encode(),
            },
            19: 329, 21: bytes.fromhex("374f521955"),
            24: [{1: 3, 2: 394}, {1: 4, 2: 391}, {1: 5, 2: 192},
                 {1: 29, 2: 204}, {1: 22, 2: 120}, {1: 14, 2: 175}, {1: 21}],
        },
    }
    return _br_frame(0x05, reg, _pb(fields), key, iv)


def br_invite_player_pkt(target_uid, region, key, iv):
    reg = str(region or "BD").upper()
    fields = {1: 2, 2: {1: int(target_uid), 3: {1: "IDC1", 2: 500, 3: reg}}}
    return _br_frame(0x05, reg, _pb(fields), key, iv)


def br_ready_game_pkt(uid, region, key, iv):
    reg = str(region or "BD").upper()
    fields = {1: 15, 2: {1: int(uid), 2: 1}}
    return _br_frame(0x05, reg, _pb(fields), key, iv)


def br_join_team_pkt(code_or_gid, region, client_version, key, iv, *,
                     account_id=None, leader_id=None, is_group_id=False):
    reg = str(region or "BD").upper()
    ver = str(client_version or "1.135.8")
    if not ver or ver in ("1.132.21", "1.135.1", "2.133.21"):
        ver = "2.135.8" if reg in ("IND", "IN") else "1.135.8"
    if is_group_id and leader_id is not None:
        tgt = int(leader_id)
        f = {
            1: 4,
            2: {
                1: tgt, 3: tgt,
                4: bytes.fromhex("0107090a0b120f19202729"), 8: 1,
                9: {
                    1: _BRR_14_1,
                    2: 235, 3: {14: 80, 11: 86}, 4: "{Y\\R", 6: 13, 7: {2: 4},
                    8: ver, 9: 2, 10: 1, 11: "0362625351",
                },
                10: str(code_or_gid), 11: {1: "IDC3", 2: 107, 3: reg},
                13: "en", 16: "374f5219", 20: {1: 21},
                23: f"a_{int(account_id or tgt)}",
                24: "https://dl-sg-production.freefiremobile.com/", 27: {1: 2, 2: 4},
            },
        }
        return _br_frame(0x05, reg, _pb(f), key, iv)
    f = {
        1: 4,
        2: {
            4: bytes.fromhex("01090a0b121619201d2729"),
            5: str(code_or_gid), 6: 6, 8: 1,
            9: {
                1: _BRR_14_1,
                2: 235, 3: {14: 80, 11: 86}, 4: "{Y\\R", 6: 13, 7: {2: 4},
                8: ver, 9: 6, 10: 2, 11: "0362625351",
            },
            11: {1: "IDC3", 2: 107, 3: reg},
            13: "en", 16: "374f5219", 20: {1: 21}, 27: {1: 2, 2: 4},
        },
    }
    if account_id is not None:
        f[2][23] = f"a_{int(account_id)}"
    return _br_frame(0x05, reg, _pb(f), key, iv)


def br_start_squad_pkt(uid, region, key, iv):
    reg = str(region or "BD").upper()
    fields = {1: 9, 2: {1: int(uid), 7: {1: "IDC3", 2: 410, 3: reg}}}
    return _br_frame(0x05, reg, _pb(fields), key, iv)


def br_leave_team_pkt(uid, region, key, iv):
    reg = str(region or "BD").upper()
    return _br_frame(0x05, reg, _pb({1: 7, 2: {1: int(uid)}}), key, iv)

async def send_op31(group_id, region, key, iv):
    fields = {1: 31, 2: {1: int(group_id)}}
    pkt = f"05{_rbyte(region):02x}"
    return await GeneRaTePk((await CrEaTe_ProTo(fields)).hex(), pkt, key, iv)

async def GeneRaTePk(Pk, N, K, V):
    PkEnc = await EnC_PacKeT(Pk, K, V)
    _ = await DecodE_HeX(int(len(PkEnc) // 2))
    if len(_) == 2:
        HeadEr = N + "000000"
    elif len(_) == 3:
        HeadEr = N + "00000"
    elif len(_) == 4:
        HeadEr = N + "0000"
    elif len(_) == 5:
        HeadEr = N + "000"
    else:
        HeadEr = N + "0000"
    return bytes.fromhex(HeadEr + _ + PkEnc)

async def EnC_PacKeT(HeX, K, V):
    return AES.new(K, AES.MODE_CBC, V).encrypt(pad(bytes.fromhex(HeX), 16)).hex()

async def DecodE_HeX(H):
    R = hex(H)
    F = str(R)[2:]
    if len(F) == 1:
        F = "0" + F
        return F
    else:
        return F

def _decode_frame_payload(payload):
    if not HAS_PARSER:
        return None
    try:
        parsed = Parser().parse(payload.hex())
        decoded = {}
        for r in parsed:
            wt = r.wire_type
            if wt == "length_delimited":
                try:
                    sub = r.data.results
                    nested = {}
                    for sr in sub:
                        if sr.wire_type == "length_delimited":
                            try:
                                inner = sr.data.results
                                nested_inner = {}
                                for ir in inner:
                                    if ir.wire_type == "length_delimited":
                                        nested_inner[str(ir.field)] = {"data": "nested"}
                                    else:
                                        nested_inner[str(ir.field)] = {"data": ir.data}
                                nested[str(sr.field)] = nested_inner
                            except Exception:
                                nested[str(sr.field)] = {"data": str(sr.data)}
                        else:
                            nested[str(sr.field)] = {"data": sr.data}
                    decoded[str(r.field)] = nested
                except Exception:
                    decoded[str(r.field)] = {"data": str(r.data)}
            else:
                decoded[str(r.field)] = {"data": r.data}
        return decoded
    except Exception:
        return None

def _unwrapped_proto_field(container, key):
    if not isinstance(container, dict):
        return None
    value = container.get(str(key), container.get(key))
    while isinstance(value, dict) and "data" in value:
        value = value["data"]
    return value

def _friend_request_target(decoded, own_id=None):
    """Read the incoming UID from the OPPY field-5 social envelope."""
    request = _unwrapped_proto_field(decoded, 5)
    if not isinstance(request, dict):
        return None
    try:
        own = str(int(own_id)) if own_id is not None else ""
    except (TypeError, ValueError, OverflowError):
        own = ""
    for field in (1, 2, 3, 4, 6):
        value = _unwrapped_proto_field(request, field)
        if isinstance(value, bool):
            continue
        if isinstance(value, int):
            value = str(value)
        elif isinstance(value, str):
            value = value.strip()
        else:
            continue
        if value.isdigit() and 6 <= len(value) <= 15 and value != own:
            return value
    return None

async def _confirm_friend_request(target, acct, tag):
    try:
        await asyncio.sleep(random.uniform(2.5, 7.5))
        from friend_request_api import confirm_friend_request
        account_data = {
            "token": acct.get("jwt"),
            "server_url": acct.get("server_url"),
            "release_version": acct.get("release_version"),
            "account_id": acct.get("ingame_id"),
        }
        ok = await confirm_friend_request(target, account_data, tag=tag)
        if ok:
            _log(f"{tag} Friend-request confirmation response received.")
        else:
            _log(f"{tag} Friend-request confirmation was not verified.")
        return bool(ok)
    except asyncio.CancelledError:
        raise
    except Exception as exc:
        _log(f"{tag} Friend-request handler failed: {type(exc).__name__}")
        return False

def _schedule_friend_request_acceptance(ptype, decoded, acct, tag, seen_targets):
    if not AUTO_ACCEPT_FRIEND_REQUESTS or ptype != 0x06:
        return None
    target = _friend_request_target(decoded, acct.get("ingame_id"))
    if not target or target in seen_targets:
        return None
    seen_targets.add(target)
    _log(f"{tag} Incoming friend-request notification; attempting confirmation.")
    task = asyncio.create_task(_confirm_friend_request(target, acct, tag))
    _PENDING_FRIEND_ACCEPT_TASKS.add(task)
    task.add_done_callback(_PENDING_FRIEND_ACCEPT_TASKS.discard)
    return task

def _extract_team_code(decoded, master_id):
    if not isinstance(decoded, dict):
        return None
    candidates = []
    r5 = decoded.get("5")
    if isinstance(r5, dict):
        for k in ("1", "2", "3", "4", "5", "6", "11"):
            v = r5.get(k)
            if isinstance(v, dict):
                v = v.get("data")
            if isinstance(v, (str, int)):
                candidates.append(str(v))
    for k in ("1", "2", "3"):
        v = decoded.get(k)
        if isinstance(v, dict):
            v = v.get("data")
        if isinstance(v, (str, int)):
            candidates.append(str(v))
    for c in candidates:
        if not c or c == str(master_id):
            continue
        if c.isdigit() and len(c) >= 12 and c != str(master_id):
            continue
        return c
    for c in candidates:
        if c and c != str(master_id):
            return c
    return None

def _match_info_from_frame(ptype, cmd, decoded, payload=None):
    is_matchmaking = (ptype == 0x03 and cmd == 5)
    is_reconnect = (ptype == 0x11 and cmd == 3)
    if not (is_matchmaking or is_reconnect):
        return None

    def _extract(d):
        if not isinstance(d, dict):
            return None
        r5 = d.get("5") or d.get(5) or {}
        if not isinstance(r5, dict):
            return None
        ip_port = r5.get("2") or r5.get(2)
        udp_key = r5.get("3") or r5.get(3)
        token = r5.get("4") or r5.get(4)
        mcode = r5.get("42") or r5.get(42)
        if isinstance(ip_port, dict):
            ip_port = ip_port.get("data")
        if isinstance(udp_key, dict):
            udp_key = udp_key.get("data")
        if isinstance(token, dict):
            token = token.get("data")
        if isinstance(mcode, dict):
            mcode = mcode.get("data")
        if (isinstance(ip_port, str) and ":" in ip_port
                and isinstance(udp_key, str)
                and isinstance(token, str)):
            r5_clean = dict(r5)
            r5_clean["2"] = ip_port
            r5_clean["3"] = udp_key
            r5_clean["4"] = token
            # Preserve the existing fallback, but record whether field 42 was
            # actually supplied. A guessed reliable layout may differ even if
            # non-reliable movement packets decode. The label is diagnostic
            # only: it never selects another decoder or changes match state.
            r5_clean["42"] = str(mcode) if mcode is not None else "03421"
            r5_clean["_local_layout_source"] = "assignment" if mcode is not None else "fallback"
            return r5_clean
        return None

    result = _extract(decoded)
    if result:
        return result

    if payload is not None:
        try:
            alt = parse_proto(payload)
            alt_norm = {}
            for k, vals in alt.items():
                for kind, v in vals:
                    if kind == "bytes":
                        try:
                            nested = parse_proto(bytes.fromhex(v))
                            alt_norm[str(k)] = {
                                str(nk): [{"data": nv} for _, nv in nv_list]
                                for nk, nv_list in nested.items()
                            }
                            break
                        except Exception:
                            pass
                    else:
                        alt_norm.setdefault(str(k), []).append({"data": v})
            return _extract(alt_norm)
        except Exception:
            pass
    return None

def _pput_varint(out, v):
    v = int(v)
    while v >= 0x80:
        out.append((v & 0x7F) | 0x80)
        v >>= 7
    out.append(v & 0x7F)

def _pput_zig(out, v):
    z = (int(v) << 1) ^ (int(v) >> 63)
    _pput_varint(out, z & 0xFFFFFFFFFFFFFFFF)

def _pput_float(o, f):
    bits = struct.unpack("<I", struct.pack("<f", f))[0]
    _pput_varint(o, bits)

def _prd_varint(b, p):
    v = i = 0
    while True:
        c = b[p + i]
        v |= (c & 0x7F) << (7 * i)
        i += 1
        if not c & 0x80:
            return v, p + i

def _pzag(v):
    return (v >> 1) ^ -(v & 1)

def _decode_other_states(body):
    players = {}
    if body is None or len(body) < 4:
        return players
    try:
        count = struct.unpack_from(">H", body, 0)[0]
    except struct.error:
        return players
    if count == 0 or count > 64:
        return players
    p = 2
    for _ in range(count):
        if p >= len(body):
            break
        try:
            sid = body[p]; p += 1
            x, p = _prd_varint(body, p); y, p = _prd_varint(body, p); z, p = _prd_varint(body, p)
            vx, p = _prd_varint(body, p); vy, p = _prd_varint(body, p); vz, p = _prd_varint(body, p)
            yr = body[p]; p += 1; ay = body[p]; p += 1; axz = body[p]; p += 1
            ps = body[p]; p += 1; pp = body[p]; p += 1
            plat, p = _prd_varint(body, p); cus = body[p]; p += 1
        except (IndexError, ValueError):
            break
        pos = (_pzag(x), _pzag(y), _pzag(z))
        if not (1 <= sid <= 64) or any(abs(v) > 4000000 for v in pos):
            break
        players[sid] = {
            "pos": pos,
            "vel": (_pzag(vx), _pzag(vy), _pzag(vz)),
            "yrot": yr, "aim_y": ay, "aim_xz": axz,
            "physx_state": ps, "physx_pose": pp,
            "platform": plat, "custom": cus,
        }
    return players

def _decode_my_state(body):
    if body is None or len(body) < 4:
        return None
    try:
        if body[:2] == b"\x00\x02":
            p = 3
        else:
            p = 0
            _pid, p = _prd_varint(body, p)
        x, p = _prd_varint(body, p)
        y, p = _prd_varint(body, p)
        z, p = _prd_varint(body, p)
    except (IndexError, ValueError):
        return None
    return (_pzag(x), _pzag(y), _pzag(z))

def _decode_player_join(body):
    if body is None or len(body) < 4:
        return None
    try:
        p = 0
        uid, p = _prd_varint(body, p); _s, p = _prd_varint(body, p)
        pid, p = _prd_varint(body, p); rl, p = _prd_varint(body, p)
        n = _pzag(rl)
        name = body[p:p+n].decode("utf-8", "replace")
    except (IndexError, ValueError):
        return None
    return uid, pid, name

def _decode_quick_chat(body):
    if body is None or len(body) < 3:
        return None
    try:
        p = 0
        cid, p = _prd_varint(body, p)
        _iid, p = _prd_varint(body, p)
        sender, p = _prd_varint(body, p)
    except (IndexError, ValueError):
        return None
    return cid, sender & 0xFF, sender

def _decode_server_time(body):
    if body is None or len(body) < 1:
        return None
    try:
        tick, _ = _prd_varint(body, 0)
    except (IndexError, ValueError):
        return None
    return tick


def _decode_safe_zone_117(body):
    """Decode S2C cmd=117 (message.OBBNICBBEEP): stage, current/next centers (mm) & radii (mm)."""
    if not body or len(body) < 10:
        return None
    try:
        p = 0
        stage_flag = int(body[p]); p += 1
        cx_r, p = _prd_varint(body, p)
        cz_r, p = _prd_varint(body, p)
        cur_r_raw, p = _prd_varint(body, p)
        nx_r, p = _prd_varint(body, p)
        nz_r, p = _prd_varint(body, p)
        next_r_raw, p = _prd_varint(body, p)
        zone_phase = int(body[p]) if p < len(body) else 0
    except (IndexError, ValueError):
        return None
    cx, cz = int(_pzag(cx_r)), int(_pzag(cz_r))
    nx, nz = int(_pzag(nx_r)), int(_pzag(nz_r))
    if stage_flag == 0 and cur_r_raw == 0 and next_r_raw == 0 and cx == 0 and cz == 0 and nx == 0 and nz == 0:
        return None
    if abs(cx) > 2500000 or abs(cz) > 2500000 or abs(nx) > 2500000 or abs(nz) > 2500000:
        return None
    # Scale meter-unit coordinates if a map sends meters instead of mm.
    if (cx != 0 or cz != 0) and abs(cx) <= 2500 and abs(cz) <= 2500:
        cx *= 1000
        cz *= 1000
    if (nx != 0 or nz != 0) and abs(nx) <= 2500 and abs(nz) <= 2500:
        nx *= 1000
        nz *= 1000
    cur_r_mm = float(cur_r_raw) * 1000.0 if cur_r_raw <= 5000 else float(cur_r_raw)
    next_r_mm = float(next_r_raw) * 1000.0 if next_r_raw <= 5000 else float(next_r_raw)
    has_cur = (cx != 0 or cz != 0)
    has_next = (nx != 0 or nz != 0)
    shift_dist_mm = math.hypot(nx - cx, nz - cz) if (has_cur and has_next) else 0.0
    is_moving_shift = bool(
        has_cur
        and has_next
        and shift_dist_mm > 1500.0
        and (
            zone_phase >= 6
            or next_r_mm <= 1000.0
            or shift_dist_mm > max(1000.0, cur_r_mm - max(0.0, next_r_mm))
        )
    )
    if (next_r_mm > 0.0 or has_next) and not (is_moving_shift and zone_phase < 6):
        target_center = (nx, nz)
        target_radius_mm = next_r_mm if next_r_mm > 0.0 else cur_r_mm
    else:
        target_center = (cx, cz)
        target_radius_mm = cur_r_mm
    return {
        "stage_flag": stage_flag,
        "phase": zone_phase,
        "cur_center": (cx, cz),
        "cur_radius_mm": cur_r_mm,
        "next_center": (nx, nz),
        "next_radius_mm": next_r_mm,
        "target_center": target_center,
        "target_radius_mm": target_radius_mm,
        "shift_dist_mm": shift_dist_mm,
        "is_moving_shift": is_moving_shift,
    }

def _build_player_state(pid, pos, rot, tdir, vel, aim, ps=0, pp=0, plat=0, ping=0):
    o = bytearray()
    _pput_varint(o, pid)
    _pput_zig(o, pos[0]); _pput_zig(o, pos[1]); _pput_zig(o, pos[2])
    _pput_zig(o, rot[0]); _pput_zig(o, rot[1]); _pput_zig(o, rot[2])
    _pput_zig(o, tdir[0]); _pput_zig(o, tdir[1])
    _pput_zig(o, vel[0]); _pput_zig(o, vel[1]); _pput_zig(o, vel[2])
    o.append(ps & 0xFF); o.append(pp & 0xFF)
    _pput_float(o, aim[0]); _pput_float(o, aim[1]); _pput_float(o, aim[2])
    _pput_varint(o, plat); o.append(0); _pput_varint(o, ping)
    o.append(0); _pput_varint(o, 0); o.append(0)
    return bytes(o)

def _build_c2s_state(pid, pos, rot, tdir, vel, aim, server_time, ps=0, pp=0, ping=0):
    o = bytearray()
    o += _build_player_state(pid, pos, rot, tdir, vel, aim, ps=ps, pp=pp, ping=ping)
    _pput_varint(o, server_time & 0xFFFFFFFF)
    return bytes(o)

def _captured_own_fields(body):
    # From the supplied decoded capture: S2C cmd 2001 starts with [0, 2,
    # slot] and has 23 varints. Do not invent a slot when this is absent.
    if not body or body[:2] != b"\x00\x02":
        return None
    try:
        values = []
        p = 0
        for _ in range(23):
            val, p = _prd_varint(body, p)
            values.append(val)
        slot = values[2]
        if not 0 <= slot <= 255:
            return None
        return {"slot": slot, "stick_a": values[6], "stick_aux": values[7], "stick_b": values[8],
                "input_a": values[9], "input_b": values[10], "physx_state": values[14],
                "srv_pose": values[15], "srv_fwd_x": _pzag(values[16]), "srv_fwd_y": _pzag(values[17]),
                "srv_fwd_z": _pzag(values[18])}
    except (IndexError, ValueError):
        return None


def _decode_self_state_update(body, previous_own_fields, predecoded_fields=None):
    """Refresh position on every valid echo while retaining the last known slot fields."""
    position = _decode_my_state(body)
    if position is None:
        return None, previous_own_fields
    current_fields = predecoded_fields if predecoded_fields is not None else _captured_own_fields(body)
    if current_fields is not None:
        previous_own_fields = current_fields
    return position, previous_own_fields


def _captured_move_body(entity_id, pos, fwd, tdir, velocity, pose, aim,
                        net_tick, counter_ms, physx_state=0, voice_mode=0):
    """Serialize C2S #20001 OB56 PlayerStateSync (BGOLCOIIMEN -> GOCEMLCKAAB)."""
    o = bytearray()
    _pput_varint(o, int(entity_id) & 0xFFFFFFFF)
    for v in pos:
        _pput_zig(o, int(round(v)))
    for v in fwd:
        _pput_zig(o, int(round(v)))
    _pput_zig(o, int(round(tdir[0])))
    _pput_zig(o, int(round(tdir[1])))
    for v in velocity:
        _pput_zig(o, int(round(v)))
    o.append(int(physx_state) & 0xFF)
    o.append(int(pose) & 0xFF)
    _pput_float(o, float(aim[0]))
    _pput_float(o, float(aim[1]))
    _pput_float(o, float(aim[2]))
    _pput_varint(o, 0)                      # 0x48: FootMovePlatfromID (u16 varint)
    o.append(0)                             # 0x4a: IsInLowGravityArea (bool)
    _pput_varint(o, int(net_tick) & 0xFFFF) # 0x4c: u16 varint
    o.append(0)                             # 0x4e: UGC u8
    _pput_varint(o, 0)                      # 0x50: BezierSlide u32 varint
    o.append(int(voice_mode) & 0xFF)        # 0x54: flags/voice mode u8
    _pput_varint(o, int(counter_ms) & 0xFFFFFFFF)
    return bytes(o)


def _facing_vector(yaw_deg, pitch_deg=0.0):
    yaw = math.radians(yaw_deg)
    pitch = math.radians(pitch_deg)
    cp = math.cos(pitch)
    return (math.sin(yaw) * cp, math.sin(pitch), math.cos(yaw) * cp)


def _build_position_body(pid, old_pos, new_pos, server_time, aim_yaw=0.0,
                         aim_pitch=0.0, speed=500, ping=50, own_fields=None,
                         movement_profile=None, speed_scale=1.0, jump=False,
                         dt_seconds=MOVE_INTERVAL, jump_vy_cm=None,
                         skydive_ps=None, skydive_pose=None, skydive_vy_cm=None,
                         skydive_fwd_y=None, knocked=False, jump_pose=None,
                         pose_override=None, passthrough=False, passthrough_vy=160):
    """Build one C2S #2001 movement/jump/skydive state in mm pos + cm/s vel."""
    if own_fields is None:
        return None
    new_pos = tuple(int(v) for v in new_pos)
    old_pos = tuple(int(v) for v in old_pos)
    dt_s = max(0.05, min(0.5, float(dt_seconds or MOVE_INTERVAL)))
    dx, dz = new_pos[0] - old_pos[0], new_pos[2] - old_pos[2]
    dist_xz = math.hypot(dx, dz)
    aim = _facing_vector(aim_yaw, aim_pitch)
    net_tick = max(16, int(ping))
    if skydive_ps is not None:
        physx_state = int(skydive_ps)
        pose = int(skydive_pose if skydive_pose is not None else 0)
        fwd_y = int(skydive_fwd_y) if skydive_fwd_y is not None else (-34 if physx_state == 2 else 0)
        if dist_xz >= 5.0:
            ux, uz = dx / dist_xz, dz / dist_xz
            vx = int(round(dx / (10.0 * dt_s)))
            vz = int(round(dz / (10.0 * dt_s)))
            fwd = (int(round(ux * 100.0)), fwd_y, int(round(uz * 100.0)))
        else:
            fx, _, fz = _facing_vector(aim_yaw, 0.0)
            vx, vz = 0, 0
            fwd = (int(round(fx * 100.0)), fwd_y, int(round(fz * 100.0)))
        tdir = (0, 0) if physx_state == 1 else (0, 100)
        vy = int(round(skydive_vy_cm if skydive_vy_cm is not None else -1200))
        velocity = (vx, vy, vz)
    elif dist_xz >= 5.0:
        ux, uz = dx / dist_xz, dz / dist_xz
        vx = int(round(dx / (10.0 * dt_s)))
        vz = int(round(dz / (10.0 * dt_s)))
        fwd = (int(round(ux * 100.0)), 0, int(round(uz * 100.0)))
        if jump and not knocked:
            vy = int(round(jump_vy_cm if jump_vy_cm is not None else JUMP_INITIAL_VELOCITY_Y))
            physx_state = JUMP_PHYSX_STATE
            pose = JUMP_PHYSX_POSE if jump_pose is None else int(jump_pose)
            tdir = (0, 0)
            velocity = (vx, vy, vz)
        elif knocked:
            vy = 0
            physx_state = int(own_fields.get("physx_state", 0))
            pose = POSE_STANDING
            tdir = (fwd[0], fwd[2])
            velocity = (vx, vy, vz)
        elif passthrough:
            vy = int(passthrough_vy)
            physx_state = 1
            pose = POSE_STANDING
            tdir = (fwd[0], fwd[2])
            velocity = (vx, vy, vz)
        else:
            vy = 0
            cur_ps = int(own_fields.get("physx_state", 0))
            physx_state = 0 if cur_ps in (0, 2, 3, 4) else cur_ps
            if physx_state == 6:
                pose = 4
            elif pose_override is not None:
                pose = int(pose_override)
            else:
                pose = POSE_DASHING
            tdir = (fwd[0], fwd[2])
            velocity = (vx, vy, vz)
    else:
        fx, _, fz = _facing_vector(aim_yaw, 0.0)
        fwd = (int(round(fx * 100.0)), 0, int(round(fz * 100.0)))
        if jump and not knocked:
            vy = int(round(jump_vy_cm if jump_vy_cm is not None else JUMP_INITIAL_VELOCITY_Y))
            physx_state = JUMP_PHYSX_STATE
            pose = JUMP_PHYSX_POSE if jump_pose is None else int(jump_pose)
        else:
            vy = 0
            cur_ps = int(own_fields.get("physx_state", 0))
            physx_state = 0 if cur_ps in (0, 2, 3, 4) else cur_ps
            pose = POSE_STANDING
        velocity = (0, vy, 0)
        tdir = (0, 0)
    slot_i = int(own_fields["slot"])
    pid_i = int(pid or 0)
    entity = pid_i if (0 < pid_i <= 0xFFFFFFFF and (pid_i & 0xFF) == slot_i) else (83886080 | slot_i)
    return _captured_move_body(
        entity, new_pos, fwd, tdir, velocity, pose, aim,
        net_tick & 0xFFFF, int(server_time) & 0xFFFFFFFF,
        physx_state=physx_state,
    )




_XOR_MSG_KEYS = (0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6A, 0x6B, 0x6C, 0x6D)


def _send_position_sync(sock, remote, udp_key_b, nr, pid, old_pos, new_pos,
                        server_time, aim_yaw=0.0, aim_pitch=0.0, speed=500, ping=90,
                        own_fields=None, movement_profile=None, speed_scale=1.0,
                        prepared_body=None, gameplay_gate=None, gameplay_ticket=None,
                        session_key=None, xor_nonce=None, msg_key=None):
    if sock is None:
        return False
    if gameplay_gate is not None and not gameplay_gate.valid(gameplay_ticket):
        return False
    body = prepared_body
    if body is None:
        body = _build_position_body(
            pid, old_pos, new_pos, server_time, aim_yaw=aim_yaw,
            aim_pitch=aim_pitch, speed=speed, ping=ping, own_fields=own_fields,
            movement_profile=movement_profile, speed_scale=speed_scale)
    if body is None:
        return False
    use_xor = session_key is not None
    mkey = msg_key if msg_key is not None else (random.choice(_XOR_MSG_KEYS) if use_xor else 0x6A)
    pkt = _build_packet_sync(
        mkey, nr, 0, CMD_PLAYER_STATE_UPLOAD, None,
        0x10 if use_xor else 0, body,
        session_key if use_xor else udp_key_b,
        encrypted=use_xor,
        header_key=udp_key_b if use_xor else None,
        xor_nonce=xor_nonce,
    )
    if gameplay_gate is not None and not gameplay_gate.valid(gameplay_ticket):
        return False
    try:
        if sock.fileno() == -1:
            return False
        sock.sendto(pkt, remote)
        return True
    except BlockingIOError:
        return False
    except OSError:
        return False


async def _send_position(loop, sock, remote, udp_key_b, nr, pid, old_pos, new_pos,
                         server_time, aim_yaw=0.0, aim_pitch=0.0, speed=500, ping=90,
                         own_fields=None, movement_profile=None, speed_scale=1.0,
                         prepared_body=None, gameplay_gate=None, gameplay_ticket=None):
    return _send_position_sync(
        sock, remote, udp_key_b, nr, pid, old_pos, new_pos, server_time,
        aim_yaw=aim_yaw, aim_pitch=aim_pitch, speed=speed, ping=ping,
        own_fields=own_fields, movement_profile=movement_profile,
        speed_scale=speed_scale, prepared_body=prepared_body,
        gameplay_gate=gameplay_gate, gameplay_ticket=gameplay_ticket,
    )


def _uleb_sync(n):
    out = bytearray()
    n = int(n) & 0xFFFFFFFFFFFFFFFF
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


def _build_loading_end_payload():
    """Build message.HODPBAIDDPG (cmd=899 RUDP_C2S_LOADING_END: 0 payload bytes)."""
    return b""


def _build_force_sync_confirm_payload(entity_id, seq_id=1, extra=0):
    """Build message.MIKJLPIHCGN (cmd=146 CONFIRM_SERVERFORCE_SYNC_PLAYER_STATE)."""
    out = bytearray()
    _pput_varint(out, int(entity_id) & 0xFFFFFFFF)
    _pput_varint(out, int(seq_id) & 0xFFFFFFFF)
    _pput_varint(out, int(extra) & 0xFFFFFFFF)
    return bytes(out)


def _build_active_skill_payload(entity_id, skill_id=SKILL_HOMER,
                                aim_dir=(0.0, 0.0, 1.0),
                                pos_mm=(0, 0, 0), extra_u32=0):
    """Build message.IBJLCGHLOJL (cmd=248 USE_ACTIVE_SKILL)."""
    out = bytearray()
    _pput_varint(out, int(entity_id) & 0xFFFFFFFF)
    _pput_varint(out, int(skill_id) & 0xFFFFFFFF)
    # CHBDLAKCLKD: Vec3i (mm), 3x ZigZag32 (game caller sends default 0,0,0).
    _pput_zig(out, int(pos_mm[0]))
    _pput_zig(out, int(pos_mm[1]))
    _pput_zig(out, int(pos_mm[2]))
    # FCJFOLMBKMH: Vec3s (normalized aim direction * 100, round((v + 1e-3) * 100)).
    ax, ay, az = float(aim_dir[0]), float(aim_dir[1]), float(aim_dir[2])
    mag = math.hypot(ax, math.hypot(ay, az))
    if mag > 1e-6:
        ax, ay, az = ax / mag, ay / mag, az / mag
    else:
        ax, ay, az = 0.0, 0.0, 1.0
    for v in (ax, ay, az):
        _pput_zig(out, int(round((v + 1e-3) * 100.0)))
    _pput_varint(out, int(extra_u32) & 0xFFFFFFFF)
    return bytes(out)


def _build_push_autoflight_enemy_payload(drone_oid, enemy_pid, enemy_pos_mm):
    """Build message.JKKNAJBDOBD (cmd=543 LevelAutoFlightBomb enemy lock)."""
    out = bytearray()
    _pput_varint(out, int(drone_oid) & 0xFFFFFFFF)
    _pput_varint(out, int(enemy_pid) & 0xFFFFFFFF)
    _pput_zig(out, int(enemy_pos_mm[0]))
    _pput_zig(out, int(enemy_pos_mm[1]))
    _pput_zig(out, int(enemy_pos_mm[2]))
    return bytes(out)


def _decode_active_skill_state(body):
    """Decode S2C cmd=250 (message.JHCILAHDBLB): (entity_id, skill_id, state)."""
    if not body or len(body) < 3:
        return None
    try:
        p = 0
        entity_id, p = _prd_varint(body, p)
        skill_id, p = _prd_varint(body, p)
        state, p = _prd_varint(body, p)
    except (IndexError, ValueError):
        return None
    return int(entity_id), int(skill_id), int(state)


def _decode_autoflight_spawn_538(body):
    """Decode S2C cmd=538 (message.AINHKMNHPAP -> BGPOAPLMHGD): (oid, owner_pid, target_pid)."""
    if not body or len(body) < 3:
        return None
    try:
        p = 0
        oid, p = _prd_varint(body, p)
        owner_pid, p = _prd_varint(body, p)
        target_pid, p = _prd_varint(body, p)
    except (IndexError, ValueError):
        return None
    return int(oid), int(owner_pid), int(target_pid)


def _decode_autoflight_spawn_list(body):
    """Decode S2C cmd=539/1090 (ADEKIKFEDOE / IDAMGKIMNKI -> FBJCEKOMDKK list)."""
    if not body or len(body) < 4:
        return []
    out = []
    try:
        p = 0
        raw_n, p = _prd_varint(body, p)
        n = _pzag(raw_n)
        if n <= 0 or n > 32:
            return []
        for _ in range(n):
            oid, p = _prd_varint(body, p)
            owner_pid, p = _prd_varint(body, p)
            target_pid, p = _prd_varint(body, p)
            p += 4  # f32
            _, p = _prd_varint(body, p)  # i32
            p += 8  # 2x f32
            for _ in range(3):  # Vec3i (pos)
                _, p = _prd_varint(body, p)
            _, p = _prd_varint(body, p)  # u32
            _, p = _prd_varint(body, p)  # u32
            p += 1  # bool
            sl_raw, p = _prd_varint(body, p)
            sl = _pzag(sl_raw)
            if sl > 0:
                p += sl
            out.append((int(oid), int(owner_pid), int(target_pid)))
    except (IndexError, ValueError):
        pass
    return out


def _decode_autoflight_state(body):
    """Decode S2C cmd=542 (message.PJKMNNBNAEP -> INMCJDOJKFM): (drone_oid, state)."""
    if not body or len(body) < 2:
        return None
    try:
        p = 0
        oid, p = _prd_varint(body, p)
        state, p = _prd_varint(body, p)
    except (IndexError, ValueError):
        return None
    return int(oid), int(state)


def _decode_vec3i_at(body, p):
    """Decode message.LDCJOLOBGGH (3x ZigZag32 mm): ((x, y, z), next_p)."""
    rx, p = _prd_varint(body, p)
    ry, p = _prd_varint(body, p)
    rz, p = _prd_varint(body, p)
    return (_pzag(rx), _pzag(ry), _pzag(rz)), p


def _decode_pickup_entry(body, p):
    """Decode message.GBJHNJPEGGA at offset p: (entry_dict, next_p)."""
    oid, p = _prd_varint(body, p)
    item_id, p = _prd_varint(body, p)
    count, p = _prd_varint(body, p)
    slot_key, p = _prd_varint(body, p)
    extra_u16, p = _prd_varint(body, p)
    extra_u32, p = _prd_varint(body, p)
    sub_a = body[p]
    item_type = body[p + 1]
    p += 2
    skin_u32, p = _prd_varint(body, p)
    slen_raw, p = _prd_varint(body, p)
    slen = _pzag(slen_raw)
    if slen < 0 or p + slen > len(body):
        raise IndexError("pickup string length out of bounds")
    tag_str = body[p:p + slen].decode("utf-8", "replace") if slen else ""
    p += slen
    sub_b = body[p]
    p += 1
    return {
        "oid": int(oid),
        "item_id": int(item_id),
        "count": int(count),
        "slot_key": int(slot_key),
        "extra_u16": int(extra_u16),
        "extra_u32": int(extra_u32),
        "sub_a": int(sub_a),
        "item_type": int(item_type),
        "skin_u32": int(skin_u32),
        "tag_str": tag_str,
        "sub_b": int(sub_b),
    }, p


def _decode_add_pickuplist_229(body):
    """Decode S2C cmd=229 (message.FNGHHFBKPBJ): list of ground pickup dicts."""
    out = []
    if not body or len(body) < 6:
        return out
    try:
        kind = body[0]
        p = 2
        pos, p = _decode_vec3i_at(body, p)
        n_raw, p = _prd_varint(body, p)
        n = _pzag(n_raw)
        if n <= 0 or n > 256:
            return out
        for _ in range(n):
            entry, p = _decode_pickup_entry(body, p)
            entry["pos"] = pos
            entry["kind"] = int(kind)
            out.append(entry)
    except (IndexError, ValueError):
        pass
    return out


def _decode_update_pickuplist_230(body):
    """Decode S2C cmd=230 (message.MAPEIKMJGPP -> List<PIJIKICNFCA>): list of pickup dicts."""
    out = []
    if not body or len(body) < 4:
        return out
    try:
        p = 0
        outer_raw, p = _prd_varint(body, p)
        outer_n = _pzag(outer_raw)
        if outer_n <= 0 or outer_n > 256:
            return out
        for _ in range(outer_n):
            p_key, p = _prd_varint(body, p)
            kind = body[p]
            p += 2  # BNCMKENECGL (u8), FAPMAJCCDIK (bool)
            pos, p = _decode_vec3i_at(body, p)
            n_raw, p = _prd_varint(body, p)
            n = _pzag(n_raw)
            if n < 0 or n > 256:
                break
            for _ in range(n):
                entry, p = _decode_pickup_entry(body, p)
                entry["pos"] = pos
                entry["list_key"] = int(p_key)
                entry["kind"] = int(kind)
                out.append(entry)
            _, p = _prd_varint(body, p)  # BFGIPCJILNA: u16
            m1_raw, p = _prd_varint(body, p)
            m1 = _pzag(m1_raw)
            if m1 < 0 or m1 > 256:
                break
            for _ in range(m1):
                _, p = _prd_varint(body, p)
                _, p = _prd_varint(body, p)
            _, p = _prd_varint(body, p)  # PKCKIPOJEOJ: u32
            m2_raw, p = _prd_varint(body, p)
            m2 = _pzag(m2_raw)
            if m2 < 0 or m2 > 256:
                break
            for _ in range(m2):
                _, p = _prd_varint(body, p)
            _, p = _prd_varint(body, p)  # DDCALPBFFFH: u32
            for _ in range(4):  # LPEKLBNOBEK (4x ZigZag16)
                _, p = _prd_varint(body, p)
    except (IndexError, ValueError):
        pass
    return out


def _decode_del_pickup_115(body):
    """Decode S2C cmd=115 (message.PGDBPFMOFNI): (pickup_oid, item_id, count)."""
    if not body or len(body) < 4:
        return None
    try:
        entry, _ = _decode_pickup_entry(body, 0)
        return entry["oid"], entry["item_id"], entry["count"]
    except (IndexError, ValueError):
        return None


def _decode_pickup_ack_111(body):
    """Decode S2C cmd=111 (message.EJCKLBPMGNE): dict of pickup result."""
    if not body or len(body) < 6:
        return None
    try:
        p = 0
        pid, p = _prd_varint(body, p)
        item_oid, p = _prd_varint(body, p)
        item_id, p = _prd_varint(body, p)
        count, p = _prd_varint(body, p)
        extra1, p = _prd_varint(body, p)
        extra2, p = _prd_varint(body, p)
        slen_raw, p = _prd_varint(body, p)
        slen = _pzag(slen_raw)
        if slen < 0 or p + slen > len(body):
            return None
        msg = body[p:p + slen].decode("utf-8", "replace") if slen else ""
        p += slen
        op = body[p]
        p += 1
        err, p = _prd_varint(body, p)
        ok = bool(body[p])
        return {
            "pid": int(pid),
            "item_oid": int(item_oid),
            "item_id": int(item_id),
            "count": int(count),
            "extra1": int(extra1),
            "extra2": int(extra2),
            "msg": msg,
            "op": int(op),
            "err": int(err),
            "ok": ok,
        }
    except (IndexError, ValueError):
        return None


def _decode_equip_ack_121(body):
    """Decode S2C cmd=121 (message.JIGJBAFEODD): weapon/equip slot update."""
    if not body or len(body) < 8:
        return None
    try:
        p = 0
        pid, p = _prd_varint(body, p)
        slot_u8 = body[p]
        p += 1
        prev_oid, p = _prd_varint(body, p)
        item_oid, p = _prd_varint(body, p)
        item_id, p = _prd_varint(body, p)
        u32_5, p = _prd_varint(body, p)
        u32_6, p = _prd_varint(body, p)
        return {
            "pid": int(pid),
            "slot": int(slot_u8),
            "prev_oid": int(prev_oid),
            "item_oid": int(item_oid),
            "item_id": int(item_id),
            "u32_5": int(u32_5),
            "u32_6": int(u32_6),
        }
    except (IndexError, ValueError):
        return None


def _build_pickup_payload(entity_id, pickup_oids, arg_bool=False, arg_u32=0,
                          flag1=False, flag2=True, flag3=True, extra_u32=0):
    """Build message.CLPMCNGEFLF (cmd=111 pickup request)."""
    oids = [int(x) & 0xFFFFFFFF for x in pickup_oids]
    out = bytearray()
    _pput_varint(out, int(entity_id) & 0xFFFFFFFF)
    _pput_zig(out, len(oids))
    for oid in oids:
        _pput_varint(out, oid)
    out.append(1 if arg_bool else 0)
    _pput_varint(out, int(arg_u32) & 0xFFFFFFFF)
    out.append(1 if flag1 else 0)
    out.append(1 if flag2 else 0)
    out.append(1 if flag3 else 0)
    _pput_varint(out, int(extra_u32) & 0xFFFFFFFF)
    return bytes(out)


def _build_enter_sky_falling_payload(entity_id, pos, server_tick=0):
    """Build protobuf payload for RUDP_ENTER_SKY_FALLING (cmd=582)."""
    out = bytearray()
    out += _uleb_sync((1 << 3) | 0) + _uleb_sync(int(entity_id))
    if pos is not None:
        vec = bytearray()
        vec += _uleb_sync((1 << 3) | 5) + struct.pack("<f", float(pos[0]) / 100.0)
        vec += _uleb_sync((2 << 3) | 5) + struct.pack("<f", float(pos[1]) / 100.0)
        vec += _uleb_sync((3 << 3) | 5) + struct.pack("<f", float(pos[2]) / 100.0)
        out += _uleb_sync((2 << 3) | 2) + _uleb_sync(len(vec)) + vec
    if server_tick:
        out += _uleb_sync((3 << 3) | 0) + _uleb_sync(int(server_tick) & 0xFFFFFFFF)
    return bytes(out)


def _build_switch_physx_state_3582_payload(entity_id, from_ps=3, to_ps=4, extra_u16=245, req_flag=1):
    """Build C2S cmd=3582 RUDP_C2S_CLIENT_REQUEST_SWITCH_PHYSX_STATE."""
    out = bytearray()
    _pput_varint(out, int(entity_id) & 0xFFFFFFFF)
    out.extend((int(req_flag) & 0xFF, int(from_ps) & 0xFF, int(to_ps) & 0xFF, 0, 0))
    _pput_varint(out, int(extra_u16) & 0xFFFF)
    return bytes(out)


def _decode_auth_switch_physx_3583(body):
    """Decode S2C cmd=3583 RUDP_S2C_SERVER_AUTHORIZED_SWITCH_PHYSX_STATE."""
    if not body or len(body) < 7:
        return None
    try:
        eid, p = _prd_varint(body, 0)
        if p + 6 > len(body):
            return None
        return {
            "entity_id": int(eid),
            "req_flag": int(body[p]),
            "err": int(body[p + 1]),
            "from_ps": int(body[p + 2]),
            "to_ps": int(body[p + 3]),
        }
    except (IndexError, ValueError):
        return None


def _build_system_info_1026_payload(seed_str="", cpu_str="ARM64 FP ASIMD AES | 2553 | 8"):
    """Build C2S cmd=1026 RUDP_C2S_SYSTEM_INFO (`VGoogle|<uuid>:<cpu>\\xa4w`)."""
    h = hashlib.sha256(str(seed_str or "default").encode("utf-8")).hexdigest()
    guid = f"{h[:8]}-{h[8:12]}-4{h[13:16]}-a{h[17:20]}-{h[20:32]}"
    txt = f"VGoogle|{guid}:{cpu_str}".encode("utf-8")
    return txt + b"\xa4\x77"


def _parse_rudp_ack_header(data, udp_key_b, ru, nr):
    """Extract sendOption and orderId from a CRC7-valid S2C packet header."""
    if not data or len(data) < 8:
        return None
    k = udp_key_b[0]
    v80 = ((k << 8) | k) & 0xFFFF
    c = 0
    for b in data[2:]:
        c = CRC7_TABLE[((2 * (c & 0xFF)) ^ (b & 0xFF)) & 0xFF] & 0x7F
    if (data[1] & 0x7F) != (c & 0x7F):
        return None
    for is_rudp, layout in ((True, ru), (False, nr)):
        off = 2
        f = {}
        ok = True
        for code in layout:
            sz = _FIELD_SIZES[code]
            if off + sz > len(data):
                ok = False
                break
            f[_FIELD_NAMES[code]] = (
                (data[off] ^ k) if sz == 1
                else (((data[off] | (data[off + 1] << 8)) ^ v80) & 0xFFFF)
            )
            off += sz
        if not ok or f["flags"] > 7 or f["sendOption"] > 7:
            continue
        extra = 3 if (f["flags"] & 4) else 0
        if off + extra <= len(data) and f["length"] == len(data) - off - extra:
            if is_rudp == (f["cmd"] != 2 and f["sendOption"] in (1, 2, 5)):
                return f["cmd"], f["sendOption"], f.get("orderId")
    return None


class _ReliableRudpOutbox:
    """Track unacknowledged so=2 RUDP commands and retransmit lost oids."""

    def __init__(self, start_oid=2, rto_base=0.75, max_retries=6):
        self._lock = threading.Lock()
        self._next_oid = int(start_oid) & 0xFFFF
        self._pending = {}
        self._rto_base = float(rto_base)
        self._max_retries = int(max_retries)
        self.retransmits = 0

    def alloc_oid(self):
        with self._lock:
            oid = self._next_oid
            self._next_oid = (self._next_oid + 1) & 0xFFFF
            return oid

    def track(self, order_id, cmd_id, pkt, now_mono=None):
        if order_id is None or not pkt:
            return
        now = time.monotonic() if now_mono is None else float(now_mono)
        with self._lock:
            if len(self._pending) >= 1024:
                oldest = min(self._pending.items(), key=lambda kv: kv[1]["sent_mono"])[0]
                self._pending.pop(oldest, None)
            self._pending[int(order_id) & 0xFFFF] = {
                "cmd": int(cmd_id),
                "pkt": bytes(pkt),
                "sent_mono": now,
                "next_retry": now + self._rto_base,
                "retries": 0,
            }

    def ack_up_to(self, next_expected_oid):
        if next_expected_oid is None:
            return 0
        ack_v = int(next_expected_oid) & 0xFFFF
        removed = 0
        with self._lock:
            for oid in list(self._pending):
                diff = (ack_v - oid) & 0xFFFF
                if 1 <= diff < 0x8000:
                    del self._pending[oid]
                    removed += 1
        return removed

    def next_timeout(self, default_timeout, now_mono=None):
        now = time.monotonic() if now_mono is None else float(now_mono)
        with self._lock:
            if not self._pending:
                return default_timeout
            earliest = min(item["next_retry"] for item in self._pending.values())
        return max(0.05, min(float(default_timeout), max(0.0, earliest - now) + 0.02))

    async def flush_retries(self, loop, sock, remote, now_mono=None):
        now = time.monotonic() if now_mono is None else float(now_mono)
        to_send = []
        with self._lock:
            for oid, item in list(self._pending.items()):
                if now < item["next_retry"]:
                    continue
                if item["retries"] >= self._max_retries:
                    del self._pending[oid]
                    continue
                item["retries"] += 1
                backoff = min(3.5, self._rto_base * (1.5 ** min(item["retries"], 4)))
                item["next_retry"] = now + backoff
                to_send.append(item["pkt"])
        for pkt in to_send:
            await loop.sock_sendto(sock, pkt, remote)
            self.retransmits += 1
        return len(to_send)


async def _send_rudp_command(loop, sock, remote, udp_key_b, layout, msg_key,
                             order_id, cmd_id, payload,
                             gameplay_gate=None, gameplay_ticket=None,
                             send_option=2, *, session_key=None, encrypted=True,
                             outbox=None):
    """Send an encrypted (flags=1 under session_key) RUDP command gated on gameplay."""
    so = int(send_option)
    oid = None if so == 0 else order_id
    body_key = udp_key_b if is_original_key_cmd(cmd_id) else (session_key or udp_key_b)
    flags = 1 if encrypted else 0

    async def send():
        pkt = await build_packet(
            msg_key, layout, so, int(cmd_id), oid, flags,
            payload, body_key, encrypted=bool(encrypted), header_key=udp_key_b)
        if gameplay_gate is not None and not gameplay_gate.valid(gameplay_ticket):
            return False
        if outbox is not None and so in (2, 5) and oid is not None:
            outbox.track(oid, cmd_id, pkt)
        await loop.sock_sendto(sock, pkt, remote)
        return True

    if gameplay_gate is None:
        return await send()
    return await gameplay_gate.run(gameplay_ticket, send)


async def _send_active_skill(loop, sock, remote, udp_key_b, ru, msg_key,
                             order_id, entity_id, skill_id=SKILL_HOMER,
                             aim_dir=(0.0, 0.0, 1.0), gameplay_gate=None,
                             gameplay_ticket=None, *, session_key=None,
                             outbox=None):
    """Send RUDP cmd 248 (USE_ACTIVE_SKILL) on ReliableOrdered stream (so=2)."""
    raw = _build_active_skill_payload(entity_id, skill_id=skill_id, aim_dir=aim_dir)
    return await _send_rudp_command(
        loop, sock, remote, udp_key_b, ru, msg_key,
        order_id, CMD_USE_ACTIVE_SKILL, raw,
        gameplay_gate=gameplay_gate, gameplay_ticket=gameplay_ticket,
        session_key=session_key, encrypted=True, outbox=outbox,
    )


async def _send_push_autoflight_enemy(loop, sock, remote, udp_key_b, ru, msg_key,
                                      order_id, drone_oid, enemy_pid, enemy_pos_mm,
                                      gameplay_gate=None, gameplay_ticket=None,
                                      *, session_key=None, outbox=None):
    """Send RUDP cmd 543 (LevelAutoFlightBomb target lock) on so=2."""
    raw = _build_push_autoflight_enemy_payload(drone_oid, enemy_pid, enemy_pos_mm)
    return await _send_rudp_command(
        loop, sock, remote, udp_key_b, ru, msg_key,
        order_id, CMD_PUSH_AUTOFLIGHT_ENEMY, raw,
        gameplay_gate=gameplay_gate, gameplay_ticket=gameplay_ticket,
        session_key=session_key, encrypted=True, outbox=outbox,
    )


async def _send_pickup(loop, sock, remote, udp_key_b, ru, msg_key,
                       order_id, entity_id, pickup_oids,
                       gameplay_gate=None, gameplay_ticket=None,
                       *, session_key=None, outbox=None):
    """Send RUDP cmd 111 (CLPMCNGEFLF pickup request) on so=2."""
    raw = _build_pickup_payload(entity_id, pickup_oids)
    return await _send_rudp_command(
        loop, sock, remote, udp_key_b, ru, msg_key,
        order_id, CMD_PICKUP, raw,
        gameplay_gate=gameplay_gate, gameplay_ticket=gameplay_ticket,
        session_key=session_key, encrypted=True, outbox=outbox,
    )


def _send_rudp_command_sync(sock, remote, udp_key_b, layout, msg_key,
                            order_id, cmd_id, payload,
                            gameplay_gate=None, gameplay_ticket=None,
                            send_option=2, *, session_key=None, encrypted=True,
                            outbox=None):
    """Send an encrypted so=2/5 RUDP command directly from a worker thread without loop hops."""
    if sock is None:
        return False
    if gameplay_gate is not None and not gameplay_gate.valid(gameplay_ticket):
        return False
    so = int(send_option)
    oid = None if so == 0 else order_id
    body_key = udp_key_b if is_original_key_cmd(cmd_id) else (session_key or udp_key_b)
    flags = 1 if encrypted else 0
    pkt = _build_packet_sync(
        msg_key, layout, so, int(cmd_id), oid, flags,
        payload, body_key, encrypted=bool(encrypted), header_key=udp_key_b)
    if gameplay_gate is not None and not gameplay_gate.valid(gameplay_ticket):
        return False
    try:
        if sock.fileno() == -1:
            return False
    except OSError:
        return False
    if outbox is not None and so in (2, 5) and oid is not None:
        outbox.track(oid, cmd_id, pkt)
    try:
        sock.sendto(pkt, remote)
        return True
    except (BlockingIOError, OSError):
        return False


def _send_active_skill_sync(sock, remote, udp_key_b, ru, msg_key,
                            order_id, entity_id, skill_id=SKILL_HOMER,
                            aim_dir=(0.0, 0.0, 1.0), gameplay_gate=None,
                            gameplay_ticket=None, *, session_key=None,
                            outbox=None):
    """Synchronous RUDP cmd 248 (USE_ACTIVE_SKILL) send for movement worker threads."""
    raw = _build_active_skill_payload(entity_id, skill_id=skill_id, aim_dir=aim_dir)
    return _send_rudp_command_sync(
        sock, remote, udp_key_b, ru, msg_key,
        order_id, CMD_USE_ACTIVE_SKILL, raw,
        gameplay_gate=gameplay_gate, gameplay_ticket=gameplay_ticket,
        session_key=session_key, encrypted=True, outbox=outbox,
    )


def _send_push_autoflight_enemy_sync(sock, remote, udp_key_b, ru, msg_key,
                                     order_id, drone_oid, enemy_pid, enemy_pos_mm,
                                     gameplay_gate=None, gameplay_ticket=None,
                                     *, session_key=None, outbox=None):
    """Synchronous RUDP cmd 543 (LevelAutoFlightBomb target lock) send for worker threads."""
    raw = _build_push_autoflight_enemy_payload(drone_oid, enemy_pid, enemy_pos_mm)
    return _send_rudp_command_sync(
        sock, remote, udp_key_b, ru, msg_key,
        order_id, CMD_PUSH_AUTOFLIGHT_ENEMY, raw,
        gameplay_gate=gameplay_gate, gameplay_ticket=gameplay_ticket,
        session_key=session_key, encrypted=True, outbox=outbox,
    )


def _send_pickup_sync(sock, remote, udp_key_b, ru, msg_key,
                      order_id, entity_id, pickup_oids,
                      gameplay_gate=None, gameplay_ticket=None,
                      *, session_key=None, outbox=None):
    """Synchronous RUDP cmd 111 pickup request send for worker threads."""
    raw = _build_pickup_payload(entity_id, pickup_oids)
    return _send_rudp_command_sync(
        sock, remote, udp_key_b, ru, msg_key,
        order_id, CMD_PICKUP, raw,
        gameplay_gate=gameplay_gate, gameplay_ticket=gameplay_ticket,
        session_key=session_key, encrypted=True, outbox=outbox,
    )


def _send_combat_cmd_sync(sock, remote, udp_key_b, ru, msg_key, order_id,
                          cmd_id, raw, gameplay_gate=None, gameplay_ticket=None,
                          *, session_key=None, outbox=None):
    """Synchronous encrypted so=2 combat RUDP command send for worker threads."""
    return _send_rudp_command_sync(
        sock, remote, udp_key_b, ru, msg_key,
        order_id, cmd_id, raw,
        gameplay_gate=gameplay_gate, gameplay_ticket=gameplay_ticket,
        session_key=session_key, encrypted=True, outbox=outbox,
    )


def _pput_vec3i(out, pos):
    """Encode LDCJOLOBGGH Vec3i (3x ZigZag32 millimeter coords)."""
    _pput_zig(out, int(pos[0]))
    _pput_zig(out, int(pos[1]))
    _pput_zig(out, int(pos[2]))


def _pput_bytes(out, data):
    """Encode ZigZag32-length-prefixed List<byte>/byte[] as written by FastBinaryWriter."""
    b = bytes(data or b"")
    _pput_zig(out, len(b))
    if b:
        out.extend(b)


def _combat_token_prefix(seed, length=10, insert_digit=7):
    """Encode COIFGGAINCK.DACGNPILNFL(length, insert_digit, seed) using binary alphabet SL[5659]."""
    sb = []
    while len(sb) < length:
        r = random.getrandbits(64)
        while r and len(sb) < length:
            sb.append(_COMBAT_TOKEN_ALPHABET[r & 0x1F])
            r >>= 5
    chars = sb[:length]
    chars[int(seed) % length] = str(int(insert_digit) % 10)
    return "".join(chars)


def _combat_token_xor(data, key_str):
    """Encode COIFGGAINCK.PEPHNHOLMAK reverse-indexed XOR over byte[] with key string."""
    key = str(key_str).encode("utf-8")
    if not data or not key:
        return bytes(data or b"")
    n = len(data)
    klen = len(key)
    return bytes(data[i] ^ key[(n - i) % klen] for i in range(n))


def _build_combat_damage_token(sim_tick, service_match_id):
    """Build TakeDamage field 19 (IEABEPHBPEA) validation blob from COIFGGAINCK."""
    t_int = int(sim_tick) & 0xFFFFFFFF
    plain = bytearray(b"\x0a")
    plain.extend(_combat_token_prefix(t_int, 10, 7).encode("utf-8"))
    plain.extend(str(int(service_match_id or 0)).encode("utf-8"))
    return _combat_token_xor(bytes(plain), str(t_int))


def _build_swap_weapon_payload(entity_id, weapon_oid):
    """Build message.MCCJBDLMFJG (cmd=108 SwapWeapon)."""
    out = bytearray()
    _pput_varint(out, int(entity_id) & 0xFFFFFFFF)
    _pput_varint(out, int(weapon_oid) & 0xFFFFFFFF)
    return bytes(out)


def _build_start_fire_payload(entity_id, weapon_oid, sim_tick, fire_state=1,
                              aim_delta=0.0, ac_bytes=b"", ext_u16=0, ext_f32=0.0):
    """Build message.BHOAIFKLBGM (cmd=104 StartFiring)."""
    out = bytearray()
    _pput_varint(out, int(entity_id) & 0xFFFFFFFF)
    _pput_varint(out, int(weapon_oid) & 0xFFFFFFFF)
    _pput_varint(out, int(sim_tick) & 0xFFFFFFFF)
    _pput_varint(out, int(fire_state) & 0xFFFFFFFF)
    _pput_float(out, float(aim_delta))
    _pput_bytes(out, ac_bytes)
    _pput_varint(out, int(ext_u16) & 0xFFFF)
    _pput_float(out, float(ext_f32))
    return bytes(out)


def _build_stop_fire_payload(entity_id, weapon_oid, clip_ammo, shots_or_tick,
                             extra_u32=0, hit_count=0, is_melee=False,
                             start_tick=None):
    """Build message.JDGANDKLCFO (cmd=105 StopFire)."""
    stop_tick = int(shots_or_tick) & 0xFFFFFFFF
    start_val = int(hit_count if start_tick is None else start_tick) & 0xFFFFFFFF
    out = bytearray()
    _pput_varint(out, int(entity_id) & 0xFFFFFFFF)
    _pput_varint(out, int(weapon_oid) & 0xFFFFFFFF)
    _pput_varint(out, int(clip_ammo) & 0xFFFF)
    _pput_varint(out, stop_tick)
    _pput_varint(out, int(extra_u32) & 0xFFFFFFFF)
    _pput_varint(out, start_val)
    out.append(1 if is_melee else 0)
    if (not is_melee) and int(hit_count) > 0 and int(weapon_oid) > 0:
        _pput_varint(out, 2)
        out.extend(b"\x0c\x0c")
    else:
        _pput_zig(out, 0)
    return bytes(out)


def _build_damage_extra_floats(shooter_pos_mm, hit_pos_mm, body_part=0,
                               sim_tick=0, uptime_s=10.0):
    """Build 124-float ballistic/LOS/raycast array (EEAJDJFLPMN) observed in OB55 cmd=106."""
    sx, sy, sz = (float(v) / 1000.0 for v in shooter_pos_mm)
    hx, hy, hz = (float(v) / 1000.0 for v in hit_pos_mm)
    dx, dy, dz = hx - sx, hy - sy, hz - sz
    dist_m = max(0.5, math.sqrt(dx * dx + dy * dy + dz * dz))
    ux, uz = dx / dist_m, dz / dist_m
    arr = [-1.0] * 124
    arr[0] = 1.0
    arr[1] = round(min(0.95, abs(uz)), 4)
    arr[2] = 0.09
    arr[3] = hy
    arr[4] = 1.0
    arr[5] = hx
    arr[6] = 6.0
    arr[7] = 0.07
    arr[8] = 0.7725
    arr[9] = 1.0
    arr[10] = 0.35
    arr[11] = 0.035
    arr[12] = 0.35
    arr[13] = 4.0
    arr[14] = 45.0
    arr[15] = 0.25
    arr[16] = 0.75
    arr[17] = 1.3105
    arr[18] = round(abs(ux), 4)
    arr[19] = 0.9092
    arr[20] = 0.0
    arr[22] = 1.34
    arr[23] = 0.05
    arr[24] = 1.0
    arr[27] = 1.14
    arr[28] = hz
    arr[29] = hy + 0.2
    arr[32] = 0.05
    arr[34] = 54.5455
    arr[35] = 0.0
    arr[36] = 1.5
    arr[37] = float(max(1, int(sim_tick)))
    arr[38] = 0.08
    arr[39] = 481.0
    arr[40] = round(sy, 3)
    arr[41] = 1.2
    arr[42] = hx - 0.1
    arr[43] = 0.22
    arr[44] = 0.4
    arr[45] = hx + 0.04
    arr[47] = 0.06
    arr[48] = 1.0
    arr[49] = 1.0
    arr[50] = 1.0
    arr[51] = 0.0
    arr[54] = 1.6
    arr[55] = 0.7725
    arr[56] = 2.3
    arr[57] = 0.0
    arr[58] = hz + 0.15
    arr[59] = 0.0
    arr[60] = sz
    arr[61] = 0.0
    arr[62] = 0.1
    arr[64] = 0.84
    arr[66] = 0.07
    arr[67] = 1.0
    arr[69] = 1.07
    arr[72] = round(sy - 1.2, 4)
    arr[73] = 0.0
    arr[74] = 532.0
    arr[76] = 1.14
    arr[78] = 0.0
    arr[79] = 0.0
    arr[81] = hy + 0.35
    arr[83] = 0.0
    arr[84] = -0.05
    arr[87] = 1.0
    arr[88] = 0.075
    arr[89] = 0.0
    arr[90] = round(sy, 2)
    arr[92] = 0.0005
    arr[93] = sx
    arr[94] = 0.0
    arr[95] = 0.0
    arr[96] = 0.26
    arr[99] = 0.0
    arr[100] = 0.0
    arr[102] = 15.0
    arr[104] = 1.5
    arr[105] = 5.0
    arr[106] = float(max(1, int(sim_tick)))
    arr[108] = 0.0
    arr[109] = 1.0
    arr[110] = 0.075
    arr[111] = 8.0
    arr[113] = 0.0
    arr[115] = 0.0
    arr[116] = 3.0
    arr[117] = round(1000.0 + min(0.9, dist_m / 200.0), 3)
    arr[118] = round(uptime_s, 3)
    arr[119] = hz
    arr[120] = 1.5 if body_part == 0 else 1.8
    arr[121] = 0.72
    arr[122] = 110.0
    arr[123] = float(max(1, int(round(dist_m))))
    return tuple(arr)


def _build_take_damage_payload(victim_pid, damage, body_part, raw_damage, attacker_pid,
                              weapon_oid, sim_tick, shooter_pos_mm, hit_pos_mm,
                              *, service_match_id=0, damager_type=2, negab=0,
                              kpj=0, extra_floats=(), oleol=0.0, andk=0x9956994999569C9C,
                              clol=0, fdj=False, pja=True, uptime_s=10.0,
                              acjan=False, ping=45):
    """Build message.EBEDJLFHHHP (cmd=106 TakeDamage, 22 fields)."""
    s_tick = int(sim_tick) & 0xFFFFFFFF
    out = bytearray()
    _pput_varint(out, int(victim_pid) & 0xFFFFFFFF)
    _pput_varint(out, int(damage) & 0xFFFF)
    _pput_varint(out, int(body_part) & 0xFFFF)
    _pput_varint(out, ((int(damager_type) & 0xFF) << 24) | (int(raw_damage) & 0xFFFFFF))
    _pput_varint(out, int(attacker_pid) & 0xFFFFFFFF)
    _pput_zig(out, int(negab))
    _pput_varint(out, int(weapon_oid) & 0xFFFFFFFF)
    out.append(int(damager_type) & 0xFF)
    _pput_varint(out, s_tick)
    _pput_vec3i(out, shooter_pos_mm)
    _pput_vec3i(out, hit_pos_mm)
    flist = [float(x) for x in (extra_floats or ())]
    _pput_zig(out, len(flist))
    for fv in flist:
        _pput_float(out, fv)
    _pput_varint(out, int(kpj) & 0xFFFFFFFF)
    _pput_float(out, float(oleol))
    _pput_varint(out, int(andk) & 0xFFFFFFFFFFFFFFFF)
    _pput_zig(out, int(clol))
    out.append(1 if fdj else 0)
    out.append(1 if pja else 0)
    _pput_bytes(out, _build_combat_damage_token(s_tick, service_match_id))
    _pput_float(out, float(uptime_s))
    out.append(1 if acjan else 0)
    _pput_varint(out, int(ping) & 0xFFFF)
    return bytes(out)


def _build_reload_start_payload(entity_id, weapon_oid, clip_ammo, duration=0.0,
                                offset=1.5, acjan=True, bjgk=False):
    """Build message.LNHOIHEJNFD (cmd=133 SendStartReload)."""
    out = bytearray()
    _pput_varint(out, int(entity_id) & 0xFFFFFFFF)
    _pput_float(out, float(offset))
    _pput_varint(out, int(weapon_oid) & 0xFFFFFFFF)
    out.append(1 if acjan else 0)
    out.append(1 if bjgk else 0)
    _pput_float(out, float(duration))
    _pput_varint(out, int(clip_ammo) & 0xFFFFFFFF)
    return bytes(out)


def _build_reload_end_payload(entity_id, clip_ammo, weapon_oid, finished=True):
    """Build message.DLEDINCMEGG (cmd=134 SendFinishReload)."""
    out = bytearray()
    _pput_varint(out, int(entity_id) & 0xFFFFFFFF)
    _pput_zig(out, int(clip_ammo))
    _pput_varint(out, int(weapon_oid) & 0xFFFFFFFF)
    out.append(1 if finished else 0)
    return bytes(out)


def _decode_fire_start_104(body):
    """Decode S2C cmd=104 (message.KFBACCJHEIF)."""
    if not body or len(body) < 2:
        return None
    try:
        pid, p = _prd_varint(body, 0)
        return {"pid": int(pid), "flag": int(body[p])}
    except (IndexError, ValueError):
        return None


def _decode_fire_stop_105(body):
    """Decode S2C cmd=105 (message.LNEEEFICEKD)."""
    if not body or len(body) < 3:
        return None
    try:
        pid, p = _prd_varint(body, 0)
        f1, p = _prd_varint(body, p)
        return {"pid": int(pid), "f1": int(f1), "flag": bool(body[p])}
    except (IndexError, ValueError):
        return None


def _decode_hit_106(body):
    """Decode S2C cmd=106 (message.DCGOKGBHMPD)."""
    if not body or len(body) < 6:
        return None
    try:
        victim, p = _prd_varint(body, 0)
        attacker, p = _prd_varint(body, p)
        v1, p = _prd_varint(body, p)
        v2, p = _prd_varint(body, p)
        f4_r, p = _prd_varint(body, p)
        f5_r, p = _prd_varint(body, p)
        f6_r, p = _prd_varint(body, p)
        flag = int(body[p]) if p < len(body) else 0
        return {
            "victim_pid": int(victim),
            "attacker_pid": int(attacker),
            "u16_2": int(v1),
            "u16_3": int(v2),
            "i32_4": _pzag(f4_r),
            "i32_5": _pzag(f5_r),
            "i16_6": _pzag(f6_r),
            "flag": flag,
        }
    except (IndexError, ValueError):
        return None


def _decode_kill_107_prefix(body):
    """Decode prefix fields of S2C cmd=107 (message.DOPMJCIGAJN)."""
    if not body or len(body) < 4:
        return None
    try:
        victim, p = _prd_varint(body, 0)
        attacker, p = _prd_varint(body, p)
        slen_r, p = _prd_varint(body, p)
        slen = _pzag(slen_r)
        weapon = ""
        if slen >= 0 and p + slen <= len(body):
            weapon = body[p:p + slen].decode("utf-8", "replace") if slen else ""
        return {"victim_pid": int(victim), "attacker_pid": int(attacker), "weapon": weapon}
    except (IndexError, ValueError):
        return None


def _decode_damage_ack_168(body):
    """Decode S2C cmd=168 (message.PLOKABDDKLJ)."""
    if not body or len(body) < 12:
        return None
    try:
        victim, p = _prd_varint(body, 0)
        attacker, p = _prd_varint(body, p)
        weapon_id, p = _prd_varint(body, p)
        f3, p = _prd_varint(body, p)
        hp_r, p = _prd_varint(body, p)
        b5 = bool(body[p]); p += 1
        delta_r, p = _prd_varint(body, p)
        bools = tuple(bool(body[p + i]) for i in range(5))
        p += 5
        f12, p = _prd_varint(body, p)
        slen_r, p = _prd_varint(body, p)
        slen = _pzag(slen_r)
        msg = ""
        if 0 < slen <= len(body) - p:
            msg = body[p:p + slen].decode("utf-8", "replace")
        return {
            "victim_pid": int(victim),
            "attacker_pid": int(attacker),
            "weapon_id": int(weapon_id),
            "f3": int(f3),
            "hp_zig": _pzag(hp_r),
            "b5": b5,
            "delta_zig": _pzag(delta_r),
            "flags": bools,
            "f12": int(f12),
            "msg": msg,
        }
    except (IndexError, ValueError):
        return None


async def _send_combat_cmd(loop, sock, remote, udp_key_b, ru, msg_key, order_id,
                           cmd_id, raw, gameplay_gate=None, gameplay_ticket=None,
                           *, session_key=None, outbox=None):
    """Send an encrypted so=2 combat RUDP command under session_key."""
    return await _send_rudp_command(
        loop, sock, remote, udp_key_b, ru, msg_key,
        order_id, cmd_id, raw,
        gameplay_gate=gameplay_gate, gameplay_ticket=gameplay_ticket,
        session_key=session_key, encrypted=True, outbox=outbox,
    )

SELF_STATE_STALE_SECONDS = 5.0
UDP_HANDSHAKE_TIMEOUT_SECONDS = 90.0
UDP_HANDSHAKE_RETRY_SECONDS = 3.0

# Phone-parity 10 Hz send cadence (median 99 ms in 194233.json).
MOVEMENT_MIN_INTERVAL = 0.095
MOVEMENT_MAX_INTERVAL = 0.105
# Missing authoritative state pauses sends at 5s and resets the account planner at 10s.
MOVEMENT_RECOVERY_AFTER_SECONDS = 10.0
# A blocked heading is rotated after 5.5s of little authoritative progress.
MOVEMENT_NO_PROGRESS_RECOVERY_SECONDS = 5.5
MOVEMENT_PROGRESS_RECOVERY_COOLDOWN_SECONDS = 6.0
# The collision capture showed one near-reversal (~177 degrees) and three
# near-right-angle detours (~92, 97, and 108 degrees) after its long stall.
MOVEMENT_RECOVERY_REVERSE_TURN_DEGREES = (165.0, 180.0)
MOVEMENT_RECOVERY_SIDESTEP_TURN_DEGREES = (90.0, 110.0)
MOVEMENT_RECOVERY_REVERSE_PROBABILITY = 0.25
# If the first capture-shaped detour still makes no progress, widen the next turn.
MOVEMENT_RECOVERY_ESCALATED_TURN_DEGREES = (150.0, 180.0)
MOVEMENT_OBSTACLE_HEADING_HOLD_SECONDS = (12.0, 16.0)
MOVEMENT_OBSTACLE_PROFILE_HOLD_SECONDS = (2.5, 4.0)
# Match server POSE_DASHING (545 cm/s) kinematics (~525-552 cm/s).
MOVEMENT_SPEED_SCALE = 0.97
MOVEMENT_SPEED_SCALE_MAX = 1.02
# Hold movement until mid-plane landing completes (~24-32s fallback if no plane eject event).
MOVEMENT_POSITION_START_DELAY_SECONDS = 28.0
MOVEMENT_POSITION_START_DELAY_RANGE = (24.0, 32.0)


def movement_settings_for_mode(match_mode):
    canonical = normalize_match_mode(match_mode)
    return {
        "interval": None,
        "speed_scale": MOVEMENT_SPEED_SCALE,
        "position_start_delay_seconds": 6.0 if canonical == "CS" else None,
    }


def _sample_obstacle_recovery_turn_degrees(rng):
    """Bias recovery turns to the reversal/sidestep bands seen in the capture."""
    if rng.random() < MOVEMENT_RECOVERY_REVERSE_PROBABILITY:
        low, high = MOVEMENT_RECOVERY_REVERSE_TURN_DEGREES
    else:
        low, high = MOVEMENT_RECOVERY_SIDESTEP_TURN_DEGREES
    return rng.uniform(low, high)

def _normalized_movement_speed_scale(value):
    try:
        scale = float(value)
        if not math.isfinite(scale):
            return 1.0
    except (TypeError, ValueError, OverflowError):
        return 1.0
    return min(1.0, max(0.0, scale))

def make_movement_rng():
    # One independently seeded PRNG per account's local match session.
    return random.Random()

def _movement_start_deadline(startup_mono, sleep_ms, first_position_mono=None,
                             position_delay_seconds=None):
    """Return the latest assignment or first-position not-before deadline."""
    try:
        delay_ms = float(sleep_ms or 0)
        if not math.isfinite(delay_ms):
            delay_ms = 0.0
    except (TypeError, ValueError, OverflowError):
        delay_ms = 0.0
    assignment_deadline = float(startup_mono) + max(0.0, delay_ms) / 1000.0
    if first_position_mono is None:
        return assignment_deadline
    try:
        position_time = float(first_position_mono)
        position_delay = (MOVEMENT_POSITION_START_DELAY_SECONDS
                          if position_delay_seconds is None
                          else float(position_delay_seconds))
        if not math.isfinite(position_time):
            return assignment_deadline
        if not math.isfinite(position_delay):
            position_delay = 0.0
    except (TypeError, ValueError, OverflowError):
        return assignment_deadline
    return max(assignment_deadline, position_time + max(0.0, position_delay))

def next_movement_interval(rng=random, interval=None):
    if interval is not None:
        return max(0.01, float(interval))
    return rng.uniform(MOVEMENT_MIN_INTERVAL, MOVEMENT_MAX_INTERVAL)

def next_movement_speed_scale(rng=random, minimum=MOVEMENT_SPEED_SCALE):
    minimum = _normalized_movement_speed_scale(minimum)
    return rng.uniform(minimum, max(minimum, MOVEMENT_SPEED_SCALE_MAX))


def _stale_movement_recovery_due(state_age, already_recovered=False):
    if already_recovered:
        return False
    try:
        age = float(state_age)
    except (TypeError, ValueError, OverflowError):
        return False
    return math.isfinite(age) and age >= MOVEMENT_RECOVERY_AFTER_SECONDS

def scale_movement_step(old_pos, new_pos, moving, distance, elapsed, speed_scale=1.0,
                        min_interval=None, max_interval=None):
    if not moving:
        return new_pos
    dx = new_pos[0] - old_pos[0]
    dz = new_pos[2] - old_pos[2]
    length = math.hypot(dx, dz)
    if length < 1:
        return new_pos
    min_interval = MOVEMENT_MIN_INTERVAL if min_interval is None else float(min_interval)
    max_interval = MOVEMENT_MAX_INTERVAL if max_interval is None else float(max_interval)
    # Planner step uses speed_cm_s * 10 (mm/s), so multiplying by dt yields mm displacement.
    dt = max(min_interval, min(max(max_interval, 0.25), float(elapsed)))
    ratio = dt * _normalized_movement_speed_scale(speed_scale)
    if distance is not None:
        ratio = min(ratio, max(0.0, distance) / length)
    return (int(old_pos[0] + dx * ratio), int(new_pos[1]),
            int(old_pos[2] + dz * ratio))


# Detect little server-reported horizontal progress and trigger a bounded
# heading change; movement still starts from authoritative position and speed.
class _ServerProgressWatchdog:
    def __init__(self, stall_seconds=MOVEMENT_NO_PROGRESS_RECOVERY_SECONDS,
                 min_distance=1500.0,
                 cooldown=MOVEMENT_PROGRESS_RECOVERY_COOLDOWN_SECONDS):
        self.stall_seconds = stall_seconds
        self.min_distance = min_distance
        self.cooldown = cooldown
        self.anchor = None
        self.progress_at = None
        self.last_recovery = None
        self.recovery_attempts = 0

    def observe(self, pos, now):
        if self.anchor is None:
            self.anchor = pos
            self.progress_at = now
            return False
        distance = math.hypot(pos[0] - self.anchor[0], pos[2] - self.anchor[2])
        if distance >= self.min_distance:
            self.anchor = pos
            self.progress_at = now
            self.recovery_attempts = 0
            return False
        if now - self.progress_at < self.stall_seconds:
            return False
        if self.last_recovery is not None and now - self.last_recovery < self.cooldown:
            return False
        self.last_recovery = now
        self.anchor = pos
        self.progress_at = now
        self.recovery_attempts += 1
        return True


_CS_OBSTACLE_MEMORY_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "cs_obstacle_memory.json")
_CS_OBSTACLE_SEEDS = (
    # Verified stall points observed across parallel CS Bermuda rounds (mm).
    (1164187, 9145, -440238, 4400),
    (1263232, 3801, 128526, 4400),
    (908136, 48919, 499400, 4200),
    (355950, 9229, 737600, 4200),
    (-136702, 28135, 368533, 4000),
    (146193, 5569, 341059, 3800),
    (-145249, -9283, -288949, 4400),
    (167888, 6156, 342291, 4400),
    (160831, 5619, 354328, 4400),
    (180980, 4953, 331372, 4400),
    (649906, 25450, -283884, 4400),
    (648790, 25450, -282180, 4600),
    (644572, 24878, -279737, 4600),
    (1173467, 8803, -408624, 4600),
    (1312910, 3712, 99436, 4600),
    (154307, 5532, 298393, 4600),
    (913175, 51750, 484368, 4600),
    (6859, 3452, 85234, 4600),
    (905747, 54694, 493338, 4600),
    (1275356, 3830, 126978, 4000),
    (1196243, 8910, -406537, 4000),
    (162612, 5715, 381783, 4600),
    (1500, -423, 85809, 4600),
    (-144977, 33418, 379087, 4600),
    (-145317, 33418, 383478, 4600),
    (-172650, -12390, -288849, 4000),
    (169732, 1920, 355086, 4600),
    (-162279, 32159, 383311, 4000),
    (926050, 48919, 509542, 4600),
    (262636, 5034, -111965, 4600),
    (1278670, -37, 129738, 4600),
    (-129722, 28135, 376816, 4600),
    (393019, 20795, -278339, 4600),
    (1280024, 3911, 115626, 4600),
    (171513, 5908, 333655, 4600),
    (645094, 24877, -269655, 4200),
    (648574, 27627, -285503, 4600),
    (-145436, 29838, 345171, 4200),
    (-141896, 29838, 319110, 4200),
    (665382, 28437, -255467, 4200),
    (180772, 5506, 354482, 4600),
    (349452, 9229, 743149, 4600),
    (350472, 9229, 739753, 4600),
    (349807, 9229, 733080, 4600),
    (357203, 9229, 741255, 4600),
    (604275, 28492, -287036, 4600),
    (580122, 18336, 490424, 4200),
)


class _CsObstacleMemory:
    """Shared session + disk keep-out memory for stubborn CS map obstacles."""

    def __init__(self, path=_CS_OBSTACLE_MEMORY_FILE):
        self._path = str(path)
        self._lock = threading.Lock()
        self._spots = []  # list of [x_mm, y_mm, z_mm, r_mm, hits]
        self._dirty = False
        self._last_save_mono = 0.0
        self._last_reload_mono = 0.0
        self._last_mtime = 0.0
        self._load()

    def _read_disk_spots(self):
        loaded = []
        try:
            if os.path.exists(self._path):
                with open(self._path, "r", encoding="utf-8") as fh:
                    raw = json.load(fh)
                if isinstance(raw, list):
                    for item in raw:
                        if isinstance(item, (list, tuple)) and len(item) >= 4:
                            loaded.append([
                                int(item[0]), int(item[1]), int(item[2]),
                                max(3200, min(6500, int(item[3]))),
                                max(1, int(item[4]) if len(item) >= 5 else 1),
                            ])
        except Exception:
            loaded = []
        return loaded

    def _merge_into_locked(self, entries):
        for item in entries:
            xi, yi, zi, ri = int(item[0]), int(item[1]), int(item[2]), int(item[3])
            hits = int(item[4]) if len(item) >= 5 else 1
            matched = False
            for spot in self._spots:
                if math.hypot(spot[0] - xi, spot[2] - zi) <= 2800.0:
                    spot[3] = max(spot[3], ri)
                    spot[4] = max(spot[4], hits)
                    matched = True
                    break
            if not matched:
                if len(self._spots) >= 256:
                    self._spots.pop(0)
                self._spots.append([xi, yi, zi, ri, hits])

    def _load(self):
        self._spots = [[x, y, z, r, 1] for (x, y, z, r) in _CS_OBSTACLE_SEEDS]
        self._merge_into_locked(self._read_disk_spots())
        try:
            if os.path.exists(self._path):
                self._last_mtime = os.path.getmtime(self._path)
        except Exception:
            pass
        self._last_reload_mono = time.monotonic()

    def _maybe_reload_locked(self):
        now_m = time.monotonic()
        if (now_m - self._last_reload_mono) < 4.0:
            return
        self._last_reload_mono = now_m
        try:
            if os.path.exists(self._path):
                mt = os.path.getmtime(self._path)
                if mt > self._last_mtime:
                    self._last_mtime = mt
                    self._merge_into_locked(self._read_disk_spots())
        except Exception:
            pass

    def _flush_locked(self, force=False):
        now_m = time.monotonic()
        if not self._dirty or (not force and (now_m - self._last_save_mono) < 5.0):
            return
        try:
            # Merge any new spots written by sibling shards before replacing file.
            self._merge_into_locked(self._read_disk_spots())
            tmp = f"{self._path}.{os.getpid()}.tmp"
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(self._spots, fh, separators=(",", ":"))
            os.replace(tmp, self._path)
            self._last_mtime = os.path.getmtime(self._path)
            self._dirty = False
            self._last_save_mono = now_m
        except Exception:
            pass

    def record(self, x, y, z, att=3):
        xi, yi, zi = int(round(x)), int(round(y)), int(round(z))
        if xi == 0 and zi == 0:
            return
        with self._lock:
            self._maybe_reload_locked()
            for spot in self._spots:
                if math.hypot(spot[0] - xi, spot[2] - zi) <= 3000.0:
                    spot[4] += 1
                    w = min(0.20, 1.0 / float(spot[4]))
                    spot[0] = int(round(spot[0] * (1.0 - w) + xi * w))
                    spot[2] = int(round(spot[2] * (1.0 - w) + zi * w))
                    if int(att) >= 6:
                        spot[3] = min(5600, max(spot[3], 4600))
                    self._dirty = True
                    self._flush_locked(force=False)
                    return
            rad = 4600 if int(att) >= 6 else 4000
            if len(self._spots) >= 256:
                self._spots.pop(0)
            self._spots.append([xi, yi, zi, rad, 1])
            self._dirty = True
            self._flush_locked(force=True)

    def near(self, x, z, margin=1400.0):
        xi, zi = float(x), float(z)
        with self._lock:
            self._maybe_reload_locked()
            for sx, _sy, sz, sr, _hits in self._spots:
                if math.hypot(xi - sx, zi - sz) <= (sr + margin):
                    return True
        return False

    def shift_anchor(self, cx, cz, zone_r, orbit_r):
        """Pick the clearest safe-zone courtyard anchor away from all nearby bad spots."""
        cx_f, cz_f = float(cx), float(cz)
        zr = float(zone_r or 0.0)
        orb = float(orbit_r or 0.0)
        max_shift = max(0.0, zr - orb - 2800.0)
        if max_shift < 1200.0:
            return cx_f, cz_f
        with self._lock:
            self._maybe_reload_locked()
            nearby = [
                (float(s[0]), float(s[2]), float(s[3]))
                for s in self._spots
                if math.hypot(float(s[0]) - cx_f, float(s[2]) - cz_f) <= (zr + 5000.0)
            ]
        if not nearby:
            return cx_f, cz_f

        def _min_clear(px, pz):
            # Worst margin against both anchor proximity and orbit ring crossing a bad spot.
            return min(math.hypot(px - bx, pz - bz) - (br + max(600.0, orb * 0.45)) for bx, bz, br in nearby)

        cur_clear = _min_clear(cx_f, cz_f)
        if cur_clear >= 1000.0:
            return cx_f, cz_f

        best_pt = (cx_f, cz_f)
        best_score = cur_clear
        radii = [r for r in (3200.0, 4800.0, 6400.0, 8200.0, 10200.0, min(max_shift, 12200.0)) if 1500.0 <= r <= max_shift]
        if not radii:
            radii = [max_shift]
        for rad in radii:
            ring_best_pt = None
            ring_best_clr = -1e9
            for k in range(16):
                ang = (2.0 * math.pi * k) / 16.0
                px = cx_f + math.cos(ang) * rad
                pz = cz_f + math.sin(ang) * rad
                clr = _min_clear(px, pz)
                if clr > ring_best_clr:
                    ring_best_clr = clr
                    ring_best_pt = (px, pz)
                score = clr - rad * 0.12
                if score > best_score:
                    best_score = score
                    best_pt = (px, pz)
            # Stop at the closest courtyard ring that cleanly avoids all known obstacles.
            if ring_best_pt is not None and ring_best_clr >= 900.0:
                return ring_best_pt
        return best_pt

    def steer_waypoint(self, mx, mz, tx, tz, safe_cx, safe_cz, safe_r, slot_index=0):
        """Return a safe tangent detour around the first blocking spot along my -> target."""
        dx = float(tx) - float(mx)
        dz = float(tz) - float(mz)
        seg_len = math.hypot(dx, dz)
        if seg_len < 2200.0:
            return float(tx), float(tz)
        ux, uz = dx / seg_len, dz / seg_len
        with self._lock:
            self._maybe_reload_locked()
            spots = [(float(s[0]), float(s[2]), float(s[3])) for s in self._spots]
        best = None
        best_proj = min(seg_len, 24000.0)
        for bx, bz, br in spots:
            vx, vz = bx - mx, bz - mz
            proj = vx * ux + vz * uz
            if proj <= 500.0 or proj >= best_proj:
                continue
            perp = abs(vx * (-uz) + vz * ux)
            clearance = br + 1500.0
            if perp < clearance:
                best = (bx, bz, clearance)
                best_proj = proj
        if best is None:
            return float(tx), float(tz)
        bx, bz, clearance = best
        px, pz = -uz, ux
        cand_a = (bx + px * clearance, bz + pz * clearance)
        cand_b = (bx - px * clearance, bz - pz * clearance)

        def _blocked_penalty(cx_p, cz_p):
            pen = 0.0
            for obx, obz, obr in spots:
                if abs(obx - bx) < 1.0 and abs(obz - bz) < 1.0:
                    continue
                d = math.hypot(cx_p - obx, cz_p - obz)
                if d < obr + 600.0:
                    pen += (obr + 600.0 - d)
            return pen

        pen_a = _blocked_penalty(*cand_a)
        pen_b = _blocked_penalty(*cand_b)
        da = math.hypot(cand_a[0] - safe_cx, cand_a[1] - safe_cz)
        db = math.hypot(cand_b[0] - safe_cx, cand_b[1] - safe_cz)
        if abs(pen_a - pen_b) > 400.0:
            chosen = cand_a if pen_a < pen_b else cand_b
        elif abs(da - db) <= 1500.0:
            chosen = cand_a if (slot_index % 2 == 0) else cand_b
        else:
            chosen = cand_a if da < db else cand_b
        lim = max(2500.0, float(safe_r or 0.0) - 2200.0)
        dc = math.hypot(chosen[0] - safe_cx, chosen[1] - safe_cz)
        if float(safe_r or 0.0) > 4000.0 and dc > lim and dc > 1.0:
            chosen = (
                safe_cx + (chosen[0] - safe_cx) * (lim / dc),
                safe_cz + (chosen[1] - safe_cz) * (lim / dc),
            )
        return chosen


_CS_OBS_MEMORY = _CsObstacleMemory()


class _BotBrain:
    def __init__(self, pid, squad_ids, squad_count, rng=None, roam_only=False,
                 teammate_slots=None, br_land_orbit=False, cs_mode=False):
        self.pid = pid
        self.squad_ids = set(squad_ids)
        self.teammate_slots = teammate_slots if teammate_slots is not None else set()
        self.squad_count = max(1, squad_count)
        # Each account owns its own source of randomness for movement targets;
        # it is not shared with other accounts' planner tasks.
        self.rng = rng if rng is not None else random.Random()
        self.roam_only = bool(roam_only)
        self.br_land_orbit = bool(br_land_orbit)
        self.cs_mode = bool(cs_mode)
        self.movement_profiles = get_movement_profiles()
        self.recovery_movement_profiles = get_recovery_movement_profiles()
        self.forward_movement_profiles = [
            p for p in self.movement_profiles
            if abs(float(p.get("relative_yaw", 0.0))) <= 12.0
        ] or list(self.movement_profiles)
        self.all_movement_profiles = (self.movement_profiles
                                      + self.recovery_movement_profiles)
        self.move_speed = DASH_VEL
        self.current_profile = None
        self.current_profile_until = 0.0
        self.recovery_profile_until = 0.0
        self.slot_index = 0
        idx = 0
        for sid in sorted(self.squad_ids):
            if sid == pid:
                self.slot_index = idx
                break
            idx += 1

        self.base_slot_ang = (2 * math.pi / self.squad_count) * self.slot_index
        self.slot_ang = self.base_slot_ang + self.rng.uniform(-SLOT_ANGLE_JITTER, SLOT_ANGLE_JITTER)
        self.enemy_off = self._random_offset(JHUND_SLOT_MIN, JHUND_SLOT_MAX)
        self.enemy_off_until = time.time() + self.rng.uniform(JHUND_SLOT_REFRESH_MIN, JHUND_SLOT_REFRESH_MAX)
        self.leader_off = self._random_offset(LEADER_SLOT_MIN, LEADER_SLOT_MAX, math.pi)
        self.leader_off_until = time.time() + self.rng.uniform(LEADER_SLOT_REFRESH_MIN, LEADER_SLOT_REFRESH_MAX)

        self.my_pos = None
        self.srv_pos = None
        self.server_tick = 0
        self.server_tick_at = 0.0
        self.joined_at = time.time()
        self.target_short = None
        self.target_pos = None
        self.target_vel = (0.0, 0.0)
        self.target_seen = 0.0
        self.teammates = {}
        self.teammate_seen_at = {}
        self.enemies = {}
        self.enemy_seen_at = {}
        self.enemy_pids = {}
        self.homer_skill_state = None
        self.homer_drones = {}
        self.seen_homer_drones = set()
        self.ground_pickups = {}
        self.inventory = {}
        self.weapons = {}
        self.requested_pickups = set()
        self.ground_loot_picked = 0
        self.loot_target_oid = None
        self.dead_pids = set()
        self.active_weapon_slot = None
        self.active_weapon_oid = 0
        self.active_weapon_id = 0
        self.weapon_clips = {}
        self.weapon_max_clips = {}
        self.first_fire_ac_done = False
        self.homer_last_cast_mono = 0.0
        self.homer_cast_pending_until = 0.0
        self.homer_cooldown_until = 0.0
        self.clip_ammo = COMBAT_MAG_SIZE
        self.firing_active = False
        self.fire_start_tick = 0
        self.fire_state_two_sent = False
        self.burst_shots_left = 0
        self.shots_fired_in_burst = 0
        self.reload_until_mono = 0.0
        self.next_fire_mono = 0.0
        self.combat_enabled_mono = 0.0
        self.yaw = 0.0
        self.my_short = pid & 0xFF
        self.my_team = (pid >> 24) & 0xFF
        self.random_goal = None
        self.random_until = 0.0
        self.roam_angle = None
        self.roam_angle_until = 0.0
        self.leader_pos = None
        self.identity_set = False
        self.force_roam_until = 0.0
        self.idle_until = 0.0
        self.next_idle_at = time.time() + self.rng.uniform(22.0, 42.0)
        self.recovery_sweep_dir = 1.0 if (self.slot_index % 2 == 0) else -1.0
        self.blocked_ang_anchor = None
        self.avoid_enemy_until = 0.0
        self.safe_zone_center = None
        self.safe_zone_radius_mm = 0.0
        self.safe_zone_phase = 0
        self.safe_zone_cur_center = None
        self.safe_zone_next_center = None
        self.safe_zone_shift_from = None
        self.safe_zone_shift_to = None
        self.safe_zone_shift_started_mono = 0.0
        self.safe_zone_shift_duration = 0.0
        self.zone_goal = None
        self.zone_goal_until = 0.0
        self.spawn_ground_pos = None
        self.knocked = False
        self.dead_107 = False
        self.zone_sector_shift = 0
        self.zone_orbit_ang = self.base_slot_ang
        self.zone_flank_until = 0.0
        self.zone_flank_rad = 0.0
        self.zone_flank_world_ang = None
        self.zone_flank_sign = 1.0 if (self.slot_index % 2 == 0) else -1.0
        self.land_orbit_dir = 1.0 if (self.slot_index % 2 == 0) else -1.0
        self.open_trail = []
        self.cs_escape_goal = None
        self.cs_escape_until = 0.0
        self.cs_escape_ps = False
        self._near_cs_bad_spot = False
        self.br_escape_goal = None
        self.br_escape_until = 0.0
        self.br_escape_origin = None
        self.br_escape_cooldown_until = 0.0
        self.br_escape_ang = 0.0
        self.br_escape_spoke_idx = 0
        self.br_escape_spoke_until = 0.0
        self.br_escape_phase = "probe"

    def _random_offset(self, min_radius, max_radius, angle_offset=0.0):
        angle = self.slot_ang + angle_offset + self.rng.uniform(-SLOT_ANGLE_JITTER, SLOT_ANGLE_JITTER)
        radius = self.rng.uniform(min_radius, max_radius)
        return math.cos(angle) * radius, math.sin(angle) * radius

    def _refresh_enemy_offset(self, now):
        if now >= self.enemy_off_until:
            self.enemy_off = self._random_offset(JHUND_SLOT_MIN, JHUND_SLOT_MAX)
            self.enemy_off_until = now + self.rng.uniform(
                JHUND_SLOT_REFRESH_MIN, JHUND_SLOT_REFRESH_MAX)

    def _refresh_leader_offset(self, now):
        if now >= self.leader_off_until:
            self.leader_off = self._random_offset(LEADER_SLOT_MIN, LEADER_SLOT_MAX, math.pi)
            self.leader_off_until = now + self.rng.uniform(
                LEADER_SLOT_REFRESH_MIN, LEADER_SLOT_REFRESH_MAX)

    def clear_safe_zone_shift(self):
        self.safe_zone_shift_from = None
        self.safe_zone_shift_to = None
        self.safe_zone_shift_started_mono = 0.0
        self.safe_zone_shift_duration = 0.0

    def advance_safe_zone_shift(self, now_mono=None):
        if self.safe_zone_shift_from is None or self.safe_zone_shift_to is None:
            return self.safe_zone_center
        dur = max(0.1, float(self.safe_zone_shift_duration or 0.0))
        now_m = float(now_mono) if now_mono is not None else time.monotonic()
        elapsed = max(0.0, now_m - float(self.safe_zone_shift_started_mono or now_m))
        frac = min(1.0, elapsed / dur)
        sx, sz = self.safe_zone_shift_from
        ex, ez = self.safe_zone_shift_to
        gx = int(round(sx + (ex - sx) * frac))
        gz = int(round(sz + (ez - sz) * frac))
        self.safe_zone_center = (gx, gz)
        return self.safe_zone_center

    def update_safe_zone(self, sz_info, now_mono=None):
        if not isinstance(sz_info, dict):
            return False
        tc = sz_info.get("target_center")
        if not tc or len(tc) != 2:
            return False
        phase = int(sz_info.get("phase", 0) or 0)
        cur_c = sz_info.get("cur_center")
        next_c = sz_info.get("next_center")
        cur_r = max(0.0, float(sz_info.get("cur_radius_mm", 0.0) or 0.0))
        next_r = max(0.0, float(sz_info.get("next_radius_mm", 0.0) or 0.0))
        rad = max(0.0, float(sz_info.get("target_radius_mm", 0.0) or 0.0))
        has_cur = bool(cur_c and len(cur_c) == 2 and (int(cur_c[0]) != 0 or int(cur_c[1]) != 0))
        has_next = bool(next_c and len(next_c) == 2 and (int(next_c[0]) != 0 or int(next_c[1]) != 0))
        shift_dist = (
            math.hypot(int(next_c[0]) - int(cur_c[0]), int(next_c[1]) - int(cur_c[1]))
            if (has_cur and has_next)
            else 0.0
        )
        is_moving_shift = bool(
            sz_info.get("is_moving_shift", False)
            or (
                has_cur
                and has_next
                and shift_dist > 1500.0
                and (
                    phase >= 6
                    or next_r <= 1000.0
                    or shift_dist > max(1000.0, cur_r - max(0.0, next_r))
                )
            )
        )
        now_m = float(now_mono) if now_mono is not None else time.monotonic()
        prev = self.safe_zone_center
        prev_phase = self.safe_zone_phase
        self.safe_zone_phase = phase
        self.safe_zone_radius_mm = rad
        self.safe_zone_cur_center = (int(cur_c[0]), int(cur_c[1])) if has_cur else None
        self.safe_zone_next_center = (int(next_c[0]), int(next_c[1])) if has_next else None

        if is_moving_shift and has_cur and has_next:
            cx_i, cz_i = int(cur_c[0]), int(cur_c[1])
            nx_i, nz_i = int(next_c[0]), int(next_c[1])
            if phase < 6:
                # Future zone center is announced early while live safe zone is still at cur_center.
                self.clear_safe_zone_shift()
                self.safe_zone_center = (cx_i, cz_i)
            else:
                same_dest = (
                    self.safe_zone_shift_to is not None
                    and math.hypot(nx_i - self.safe_zone_shift_to[0], nz_i - self.safe_zone_shift_to[1]) <= 1500.0
                )
                same_origin = (
                    self.safe_zone_shift_from is not None
                    and math.hypot(cx_i - self.safe_zone_shift_from[0], cz_i - self.safe_zone_shift_from[1]) <= 1500.0
                )
                if same_dest and same_origin:
                    # Keep the ongoing smooth glide without jumping ahead on phase 6 -> 7.
                    self.advance_safe_zone_shift(now_m)
                    return prev_phase != phase
                start_pt = (cx_i, cz_i)
                if (
                    same_dest
                    and self.safe_zone_center is not None
                    and math.hypot(self.safe_zone_center[0] - nx_i, self.safe_zone_center[1] - nz_i) < shift_dist
                ):
                    start_pt = (int(self.safe_zone_center[0]), int(self.safe_zone_center[1]))
                eff_dist = math.hypot(nx_i - start_pt[0], nz_i - start_pt[1])
                if self.cs_mode:
                    dur = 35.0 if eff_dist >= 8000.0 else max(12.0, eff_dist / 1000.0)
                else:
                    dur = max(12.0, min(65.0, eff_dist / 2200.0))
                self.safe_zone_shift_from = start_pt
                self.safe_zone_shift_to = (nx_i, nz_i)
                self.safe_zone_shift_started_mono = now_m
                self.safe_zone_shift_duration = dur
                self.safe_zone_center = start_pt
        else:
            self.clear_safe_zone_shift()
            nx, nz = int(tc[0]), int(tc[1])
            self.safe_zone_center = (nx, nz)

        if prev is None or (
            self.safe_zone_center is not None
            and math.hypot(self.safe_zone_center[0] - prev[0], self.safe_zone_center[1] - prev[1]) > 1500.0
        ):
            self.zone_goal = None
            self.zone_goal_until = 0.0
            self.zone_flank_until = 0.0
            self.zone_flank_rad = 0.0
            self.zone_flank_world_ang = None
            self.force_roam_until = 0.0
            self.clear_obstacle_recovery(keep_flank=False)
        return True

    def clear_obstacle_recovery(self, keep_flank=False):
        self.blocked_ang_anchor = None
        if not keep_flank:
            self.zone_flank_until = 0.0
            self.zone_flank_rad = 0.0
            self.zone_flank_world_ang = None
            self._recovery_slow_until = 0.0
            self._pending_recovery_slow_scale = 0.55
            self._recovery_slow_scale = 0.55
            self._pending_recovery_jump_cap = False
            self._recovery_jump_cap = False
            self._pending_settle_window = False
            self._recovery_settle_until = 0.0
        self.br_escape_goal = None
        self.br_escape_until = 0.0
        self.br_escape_origin = None
        self.br_escape_phase = "probe"
        self.br_escape_spoke_until = 0.0
        self.cs_escape_goal = None
        self.cs_escape_until = 0.0
        self.cs_escape_ps = False

    def begin_forced_roam(self, now, *, obstacle_recovery=False, recovery_attempt=1):
        if obstacle_recovery:
            detour_lo, detour_hi = MOVEMENT_OBSTACLE_HEADING_HOLD_SECONDS
            self.force_roam_until = now + self.rng.uniform(detour_lo, detour_hi)
        else:
            self.force_roam_until = now + self.rng.uniform(PROGRESS_ROAM_MIN, PROGRESS_ROAM_MAX)
        self.random_goal = None
        self.zone_goal = None
        # Anchor obstacle detours relative to the initial blocked heading so
        # attempt=2 sweeps the opposite perpendicular instead of turning back into the wall.
        yaw_rad = math.radians(float(self.yaw or 0.0))
        current_ang = math.atan2(math.cos(yaw_rad), math.sin(yaw_rad))
        if obstacle_recovery:
            if recovery_attempt <= 1 or self.blocked_ang_anchor is None:
                self.blocked_ang_anchor = current_ang
            if recovery_attempt >= 1:
                self.avoid_enemy_until = now + 20.0
            anchor = self.blocked_ang_anchor
            if recovery_attempt == 1:
                delta_deg = self.recovery_sweep_dir * self.rng.uniform(85.0, 110.0)
            elif recovery_attempt == 2:
                delta_deg = -self.recovery_sweep_dir * self.rng.uniform(85.0, 110.0)
            elif recovery_attempt == 3:
                delta_deg = 180.0 + self.rng.uniform(-22.0, 22.0)
            else:
                cycle = (135.0, -135.0, 58.0, -58.0, 160.0, -160.0, 25.0)
                base_deg = cycle[(recovery_attempt - 4) % len(cycle)]
                delta_deg = base_deg * self.recovery_sweep_dir + self.rng.uniform(-12.0, 12.0)
            self.roam_angle = (anchor + math.radians(delta_deg)) % (2.0 * math.pi)
        elif self.roam_angle is None:
            self.roam_angle = (self.base_slot_ang + self.rng.uniform(-0.7, 0.7)) % (2.0 * math.pi)
        else:
            direction = self.rng.choice((-1.0, 1.0))
            turn_degrees = self.rng.uniform(90.0, 180.0)
            self.roam_angle = (self.roam_angle + direction * math.radians(turn_degrees)) % (2.0 * math.pi)
        if obstacle_recovery:
            self.roam_angle_until = self.force_roam_until
        else:
            self.roam_angle_until = now + self.rng.uniform(
                ROAM_GOAL_HOLD_MIN, ROAM_GOAL_HOLD_MAX)
        if obstacle_recovery and self.recovery_movement_profiles:
            self.recovery_profile_until = now + self.rng.uniform(
                *MOVEMENT_OBSTACLE_PROFILE_HOLD_SECONDS)
        else:
            self.recovery_profile_until = 0.0

    def movement_profile_for(self, now):
        """Hold one captured control/speed sample briefly; keep normal walking forward-aligned."""
        use_recovery_profiles = (
            now < self.recovery_profile_until and bool(self.recovery_movement_profiles))
        profile_bank = (self.recovery_movement_profiles if use_recovery_profiles
                        else self.forward_movement_profiles)
        if not profile_bank:
            self.current_profile = None
            self.move_speed = DASH_VEL
            return None
        if (self.current_profile is None or now >= self.current_profile_until
                or self.current_profile not in profile_bank):
            # Keep the normal profile cadence and sample the correct bank for this phase.
            self.current_profile = self.rng.choice(profile_bank)
            self.current_profile_until = now + self.rng.uniform(0.7, 1.8)
        self.move_speed = max(int(DASH_VEL), int(self.current_profile["speed"]))
        return self.current_profile

    @staticmethod
    def movement_facing_yaw(movement_yaw, profile):
        if profile is None:
            return float(movement_yaw)
        # relative_yaw = velocity heading - captured facing yaw.
        return (float(movement_yaw) - float(profile["relative_yaw"])
                + 180.0) % 360.0 - 180.0

    def set_identity(self, full_id):
        self.my_short = full_id & 0xFF
        self.my_team = (full_id >> 24) & 0xFF
        self.pid = int(full_id)
        self.identity_set = True

    def is_teammate(self, short_id, roster):
        if short_id == self.my_short:
            return False
        if short_id in self.teammate_slots:
            return True
        ent = roster.get(short_id)
        if not ent:
            return False
        return ((ent[0] >> 24) & 0xFF) == self.my_team

    def update_positions(self, players, roster, now=None):
        now_ts = time.time() if now is None else now
        stale_t = [sid for sid, seen in self.teammate_seen_at.items() if (now_ts - seen) > JHUND_MAX_AGE]
        for sid in stale_t:
            self.teammates.pop(sid, None)
            self.teammate_seen_at.pop(sid, None)
        stale_e = [sid for sid, seen in self.enemy_seen_at.items() if (now_ts - seen) > JHUND_MAX_AGE]
        for sid in stale_e:
            self.enemies.pop(sid, None)
            self.enemy_seen_at.pop(sid, None)
            self.enemy_pids.pop(sid, None)
        for sid, info in players.items():
            if sid == self.my_short:
                continue
            pos = info.get("pos")
            if not pos:
                continue
            if self.is_teammate(sid, roster):
                self.teammates[sid] = pos
                self.teammate_seen_at[sid] = now_ts
                self.enemies.pop(sid, None)
                self.enemy_seen_at.pop(sid, None)
            else:
                ent = roster.get(sid)
                full_pid = int(ent[0]) if ent else int(self.enemy_pids.get(sid, 0))
                if info.get("physx_pose") == 8 or (full_pid and full_pid in self.dead_pids):
                    self.enemies.pop(sid, None)
                    self.enemy_seen_at.pop(sid, None)
                    if self.target_short == sid:
                        self.clear_target()
                    continue
                self.enemies[sid] = pos
                self.enemy_seen_at[sid] = now_ts
                if full_pid:
                    self.enemy_pids[sid] = full_pid
        if self.teammates and self.my_pos is not None:
            best = None
            best_d = None
            for sid, p in self.teammates.items():
                d = (p[0] - self.my_pos[0])**2 + (p[2] - self.my_pos[2])**2
                if best_d is None or d < best_d:
                    best_d = d
                    best = p
            self.leader_pos = best
        else:
            self.leader_pos = None

    def set_target(self, short_id):
        if short_id == self.my_short:
            return
        if short_id != self.target_short:
            self.target_pos = None
            self.target_seen = 0.0
            self.target_vel = (0.0, 0.0)
        self.target_short = short_id

    def clear_target(self):
        self.target_short = None
        self.target_pos = None
        self.target_seen = 0.0
        self.target_vel = (0.0, 0.0)

    def update_target_pos(self, info, now):
        prev = self.target_pos
        prev_seen = self.target_seen
        self.target_pos = info["pos"]
        self.target_seen = now
        if prev is not None and prev_seen > 0:
            dt = now - prev_seen
            if 0.01 < dt < 2.0:
                vx = (info["pos"][0] - prev[0]) / dt
                vz = (info["pos"][2] - prev[2]) / dt
                if abs(vx) < 30000 and abs(vz) < 30000:
                    self.target_vel = (vx, vz)

    def mark_dead_pid(self, pid):
        pid = int(pid)
        if pid <= 0:
            return
        self.dead_pids.add(pid)
        dead_sids = [sid for sid, ep in list(self.enemy_pids.items()) if ep == pid]
        for sid in dead_sids:
            self.enemies.pop(sid, None)
            self.enemy_seen_at.pop(sid, None)
            self.enemy_pids.pop(sid, None)
            if self.target_short == sid:
                self.clear_target()

    def has_primary_weapon(self):
        for slot in (0, 1):
            info = self.weapons.get(slot)
            if info and int(info.get("item_oid", 0)) > 0:
                iid = int(info.get("item_id", 0))
                if iid > 0 and iid not in _MELEE_IDS:
                    return True
        return False

    def best_weapon(self):
        candidates = []
        for slot in (0, 1, 2):
            info = self.weapons.get(slot)
            if not info:
                continue
            io_id = int(info.get("item_oid", 0))
            iid = int(info.get("item_id", 0))
            if io_id <= 0 or iid <= 0:
                continue
            prof = _weapon_profile(slot, iid, self.weapon_max_clips.get(io_id, info.get("mag_size", 0)))
            if prof is None:
                continue
            clip_left = self.weapon_clips.get(io_id, prof["mag"])
            rank = (
                1 if prof["is_primary"] else 0,
                1 if clip_left > 0 else 0,
                1 if (iid not in _SHOTGUN_IDS) else 0,
                prof["mag"],
                -slot,
            )
            candidates.append((rank, slot, io_id, iid))
        if candidates:
            candidates.sort(key=lambda x: x[0], reverse=True)
            _, slot, io_id, iid = candidates[0]
            return slot, io_id, iid
        return None, 0, 0

    def nearest_live_enemy_target(self, max_range_mm=COMBAT_RANGE_MM):
        if self.my_pos is None or not self.enemies:
            return None
        mx, my, mz = self.my_pos
        best = None
        best_d = max_range_mm + 1.0
        for sid, pos in list(self.enemies.items()):
            pid = int(self.enemy_pids.get(sid, 0))
            if pid <= 0 or pid in self.dead_pids:
                continue
            d_mm = math.hypot(pos[0] - mx, pos[2] - mz)
            if d_mm <= max_range_mm and d_mm < best_d:
                best_d = d_mm
                best = (sid, pid, pos, d_mm)
        return best

    def nearest_enemy(self):
        if self.my_pos is None or not self.enemies:
            return None
        my = self.my_pos
        best_sid = None
        best_d = 1e18
        for sid, pos in self.enemies.items():
            pid = int(self.enemy_pids.get(sid, 0))
            if pid and pid in self.dead_pids:
                continue
            dx = pos[0] - my[0]; dz = pos[2] - my[2]
            d = dx * dx + dz * dz
            if d < best_d:
                best_d = d
                best_sid = sid
        return best_sid

    def update_enemy_snapshot(self, players, roster, now):
        """Prefer nearby live enemies while keeping tracked targets across partial #2012 packets."""
        self.update_positions(players, roster, now=now)
        nearest = self.nearest_enemy()
        current = self.target_short
        if current not in self.enemies:
            self.clear_target()
            current = None
        if nearest is not None and current is not None and nearest != current:
            my = self.my_pos
            current_pos = self.enemies[current]
            new_pos = self.enemies[nearest]
            current_d2 = (current_pos[0] - my[0]) ** 2 + (current_pos[2] - my[2]) ** 2
            new_d2 = (new_pos[0] - my[0]) ** 2 + (new_pos[2] - my[2]) ** 2
            if new_d2 < current_d2 * TARGET_SWITCH_RATIO ** 2:
                current = nearest
        if current is None:
            current = nearest
        if current is not None:
            self.set_target(current)
            if current in players and players[current].get("pos"):
                self.update_target_pos(players[current], now)
            elif current in self.enemies:
                self.target_pos = self.enemies[current]
                self.target_seen = self.enemy_seen_at.get(current, now)

    def server_time_now(self, now):
        return int(max(0.0, now - self.joined_at) * 1000.0) & 0xFFFFFFFF

    def server_tick_now(self, now):
        if self.server_tick:
            elapsed = max(0.0, now - self.server_tick_at) if self.server_tick_at else 0.0
            return (self.server_tick + int(elapsed * 30.0)) & 0xFFFFFFFF
        return int(max(0.0, now - self.joined_at) * 30.0) & 0xFFFFFFFF

    def _plan_autonomous_random_direction(self, now):
        """Move along a held random heading with organic idle pauses and gentle drift."""
        my = self.my_pos
        if now >= self.next_idle_at and now >= self.force_roam_until:
            self.idle_until = now + self.rng.uniform(1.2, 4.2)
            self.next_idle_at = self.idle_until + self.rng.uniform(15.0, 36.0)
        if now < self.idle_until:
            self.yaw = (self.yaw + self.rng.uniform(-5.0, 5.0) + 180.0) % 360.0 - 180.0
            return (my[0], my[1], my[2]), 0.0, False
        if self.roam_angle is None or now >= self.roam_angle_until:
            self.roam_angle = self.rng.uniform(0.0, 2.0 * math.pi)
            self.roam_angle_until = now + self.rng.uniform(
                ROAM_GOAL_HOLD_MIN, ROAM_GOAL_HOLD_MAX)
        else:
            self.roam_angle = (self.roam_angle + math.radians(self.rng.uniform(-3.0, 3.0))) % (2.0 * math.pi)
        dx = math.cos(self.roam_angle)
        dz = math.sin(self.roam_angle)
        step = self.move_speed * 10.0
        self.yaw = math.degrees(math.atan2(dx, dz))
        nx = int(my[0] + dx * step)
        nz = int(my[2] + dz * step)
        return (nx, my[1], nz), None, True

    def _plan_random_roam(self, now):
        my = self.my_pos
        if self.random_goal is None or now >= self.random_until:
            if self.roam_angle is not None and now < self.roam_angle_until:
                ang = float(self.roam_angle)
            else:
                # Seed initial roam angle by squad slot so bots fan out in distinct directions.
                base = self.base_slot_ang if self.roam_angle is None else (self.roam_angle + self.rng.uniform(-1.6, 1.6))
                ang = (base + self.rng.uniform(-0.7, 0.7)) % (2.0 * math.pi)
                self.roam_angle = ang
                self.roam_angle_until = now + self.rng.uniform(
                    ROAM_GOAL_HOLD_MIN, ROAM_GOAL_HOLD_MAX)
            r = self.rng.uniform(14000.0, 26000.0)
            self.random_goal = (int(my[0] + math.cos(ang) * r),
                                my[1],
                                int(my[2] + math.sin(ang) * r))
            self.random_until = now + self.rng.uniform(
                ROAM_GOAL_HOLD_MIN, ROAM_GOAL_HOLD_MAX)
        tx, ty, tz = self.random_goal
        dx = tx - my[0]; dz = tz - my[2]
        dist = math.hypot(dx, dz)
        if dist < 500.0:
            self.random_goal = None
            return (my[0], my[1], my[2]), 0.0, False
        step = self.move_speed * 10.0
        move = step if dist > step else dist
        self.yaw = math.degrees(math.atan2(dx, dz))
        nx = int(my[0] + dx / dist * move)
        nz = int(my[2] + dz / dist * move)
        return (nx, my[1], nz), dist, True

    def _step_circle_orbit(self, cx, cz, my, orbit_r=750.0, max_r=950.0, ang_dir=1.0, goal_hold=1.0):
        step = self.move_speed * 10.0
        if orbit_r > 1000.0:
            # True tangential + spring-radius steering at full walk speed so
            # scale_movement_step (dt~0.1) glides smoothly around R~orbit_r (< max_r).
            rx = my[0] - cx
            rz = my[2] - cz
            r = math.hypot(rx, rz)
            if r < 250.0:
                self.zone_orbit_ang = (self.zone_orbit_ang + 0.12 * float(ang_dir)) % (2.0 * math.pi)
                ux, uz = math.cos(self.zone_orbit_ang), math.sin(self.zone_orbit_ang)
            else:
                rad_x, rad_z = rx / r, rz / r
                self.zone_orbit_ang = (math.atan2(rz, rx) + 0.31 * float(ang_dir)) % (2.0 * math.pi)
                tan_x = -rad_z * float(ang_dir)
                tan_z = rad_x * float(ang_dir)
                kr = max(-1.2, min(1.2, (orbit_r - r) / max(orbit_r * 0.4, 1.0)))
                dx_d = tan_x + kr * rad_x
                dz_d = tan_z + kr * rad_z
                dl = math.hypot(dx_d, dz_d) or 1.0
                ux, uz = dx_d / dl, dz_d / dl
            nx_i = int(round(my[0] + ux * step))
            nz_i = int(round(my[2] + uz * step))
            self.yaw = math.degrees(math.atan2(ux, uz))
            self.zone_goal = (int(round(cx + ux * orbit_r)), my[1], int(round(cz + uz * orbit_r)))
            self.zone_goal_until = time.time() + goal_hold
            return (nx_i, my[1], nz_i), step, True
        tick_step = max(250.0, float(self.move_speed))
        d_ang = min(0.48, max(0.26, tick_step / max(orbit_r, 1.0))) * float(ang_dir)
        cur_dx = my[0] - cx
        cur_dz = my[2] - cz
        cur_r = math.hypot(cur_dx, cur_dz)
        if cur_r >= max(300.0, orbit_r * 0.75):
            cur_ang = math.atan2(cur_dz, cur_dx)
            self.zone_orbit_ang = (cur_ang + d_ang) % (2.0 * math.pi)
        elif cur_r < 250.0:
            self.zone_orbit_ang = (self.zone_orbit_ang + d_ang * 0.25) % (2.0 * math.pi)
        gx = cx + math.cos(self.zone_orbit_ang) * orbit_r
        gz = cz + math.sin(self.zone_orbit_ang) * orbit_r
        odx = gx - my[0]
        odz = gz - my[2]
        odist = math.hypot(odx, odz)
        if odist < 1.0:
            self.zone_orbit_ang = (self.zone_orbit_ang + d_ang) % (2.0 * math.pi)
            gx = cx + math.cos(self.zone_orbit_ang) * orbit_r
            gz = cz + math.sin(self.zone_orbit_ang) * orbit_r
            odx = gx - my[0]
            odz = gz - my[2]
            odist = math.hypot(odx, odz)
        move = min(step, odist)
        nx = my[0] + odx / max(odist, 1.0) * move
        nz = my[2] + odz / max(odist, 1.0) * move
        off_x = nx - cx
        off_z = nz - cz
        off_d = math.hypot(off_x, off_z)
        if off_d > max_r:
            scale = max_r / off_d
            nx = cx + off_x * scale
            nz = cz + off_z * scale
        nx_i = int(round(nx))
        nz_i = int(round(nz))
        sdx = nx_i - my[0]
        sdz = nz_i - my[2]
        if abs(sdx) >= 1 or abs(sdz) >= 1:
            self.yaw = math.degrees(math.atan2(sdx, sdz))
        self.zone_goal = (int(round(gx)), my[1], int(round(gz)))
        self.zone_goal_until = time.time() + goal_hold
        return (nx_i, my[1], nz_i), max(1.0, math.hypot(sdx, sdz)), True

    def _plan_landing_circle_roam(self, now, my):
        """Stay at the landing spot spinning continuously inside a ~2m circle."""
        if self.br_escape_goal is not None:
            ex, _, ez = self.br_escape_goal
            edx = ex - my[0]
            edz = ez - my[2]
            edist = math.hypot(edx, edz)
            srv_moved_mm = (
                math.hypot(
                    self.srv_pos[0] - self.br_escape_origin[0],
                    self.srv_pos[2] - self.br_escape_origin[2],
                )
                if (self.br_escape_origin is not None and self.srv_pos is not None)
                else 0.0
            )
            srv_escaped = srv_moved_mm >= 2000.0
            if now < self.br_escape_until and edist > 800.0 and not srv_escaped:
                step = self.move_speed * 10.0
                ang = math.atan2(edz, edx)
                move = min(step, edist)
                nx = int(round(my[0] + math.cos(ang) * move))
                nz = int(round(my[2] + math.sin(ang) * move))
                sdx = nx - my[0]
                sdz = nz - my[2]
                if abs(sdx) >= 1 or abs(sdz) >= 1:
                    self.yaw = math.degrees(math.atan2(sdx, sdz))
                return (nx, my[1], nz), max(1.0, edist), True
            self.br_escape_goal = None
            self.br_escape_until = 0.0
            self.br_escape_origin = None
            self.br_escape_phase = "probe"
            self.br_escape_spoke_until = 0.0
            self.br_escape_cooldown_until = now + 1.5
            # Re-anchor to any clear server position (>= 0.65m moved) instead of walking back into the wall.
            if (srv_escaped or srv_moved_mm >= 650.0) and self.srv_pos is not None:
                self.spawn_ground_pos = self.srv_pos
        if self.spawn_ground_pos is None:
            self.spawn_ground_pos = my
        ax, _, az = self.spawn_ground_pos
        dx_a = ax - my[0]
        dz_a = az - my[2]
        dist_a = math.hypot(dx_a, dz_a)
        step = self.move_speed * 10.0
        if dist_a > 2700.0:
            ang = math.atan2(dz_a, dx_a)
            move = min(step, dist_a)
            nx = int(round(my[0] + math.cos(ang) * move))
            nz = int(round(my[2] + math.sin(ang) * move))
            sdx = nx - my[0]
            sdz = nz - my[2]
            if abs(sdx) >= 1 or abs(sdz) >= 1:
                self.yaw = math.degrees(math.atan2(sdx, sdz))
            return (nx, my[1], nz), max(1.0, dist_a), True
        return self._step_circle_orbit(
            ax, az, my, orbit_r=2100.0, max_r=2500.0, ang_dir=self.land_orbit_dir, goal_hold=1.0
        )

    def _safe_zone_orbit_bounds(self):
        zone_r = max(1200.0, float(self.safe_zone_radius_mm or 0.0))
        if self.cs_mode:
            if self.safe_zone_shift_to is not None or self.safe_zone_phase >= 6 or zone_r <= 14000.0:
                orbit_r = min(max(1400.0, 2000.0 + (self.slot_index % 2) * 700.0), max(1100.0, zone_r * 0.42))
                max_r = max(orbit_r + 500.0, min(orbit_r * 1.35, max(1500.0, zone_r * 0.55)))
                return orbit_r, max_r, orbit_r + 650.0
            # Keep inside central courtyard (2.2m-3.3m) while shift_anchor clears central props.
            orbit_r = min(max(1600.0, zone_r * 0.25), 2200.0 + self.slot_index * 360.0)
            max_r = orbit_r + 750.0
            return orbit_r, max_r, orbit_r + 900.0
        if self.safe_zone_shift_to is not None:
            orbit_r = 1200.0 + (self.slot_index % 2) * 400.0
            max_r = orbit_r + 450.0
            return orbit_r, max_r, orbit_r + 600.0
        orbit_r = min(max(3200.0, 3500.0 + self.slot_index * 1800.0), max(1200.0, zone_r * 0.40))
        max_r = max(orbit_r + 1200.0, min(orbit_r * 1.35, max(1600.0, zone_r * 0.55)))
        return orbit_r, max_r, orbit_r + 1500.0

    def _plan_safe_zone_roam(self, now, my):
        self.advance_safe_zone_shift()
        cx, cz = self.safe_zone_center
        zone_r = max(1200.0, float(self.safe_zone_radius_mm or 0.0))
        if self.cs_mode and self.cs_escape_goal is not None and now < self.cs_escape_until:
            ex, _, ez = self.cs_escape_goal
            edx = ex - my[0]
            edz = ez - my[2]
            edist = math.hypot(edx, edz)
            if edist > 1100.0:
                step = self.move_speed * 10.0
                move = min(step, edist)
                ang = math.atan2(edz, edx)
                nx = int(round(my[0] + math.cos(ang) * move))
                nz = int(round(my[2] + math.sin(ang) * move))
                sdx, sdz = nx - my[0], nz - my[2]
                if abs(sdx) >= 1 or abs(sdz) >= 1:
                    self.yaw = math.degrees(math.atan2(sdx, sdz))
                self.zone_goal = self.cs_escape_goal
                self.zone_goal_until = now + 1.0
                return (nx, my[1], nz), max(1.0, edist), True
            self.cs_escape_goal = None
            self.cs_escape_until = 0.0
            self.cs_escape_ps = False
        orbit_r, max_r, inner_enter_r = self._safe_zone_orbit_bounds()
        if self.cs_mode:
            ocx, ocz = _CS_OBS_MEMORY.shift_anchor(cx, cz, zone_r, orbit_r)
        else:
            ocx, ocz = float(cx), float(cz)
        dx_c = ocx - my[0]
        dz_c = ocz - my[2]
        dist_center = math.hypot(dx_c, dz_c)
        srv_dist = (
            math.hypot(ocx - self.srv_pos[0], ocz - self.srv_pos[2])
            if self.srv_pos is not None else dist_center
        )
        step = self.move_speed * 10.0
        if dist_center > inner_enter_r or srv_dist > (inner_enter_r + 500.0) or now < self.zone_flank_until:
            if self.cs_mode and now >= self.zone_flank_until:
                wx, wz = _CS_OBS_MEMORY.steer_waypoint(
                    my[0], my[2], ocx, ocz, cx, cz, zone_r, self.slot_index
                )
                base_ang = math.atan2(wz - my[2], wx - my[0])
            else:
                base_ang = math.atan2(dz_c, dx_c)
                if now < self.zone_flank_until:
                    base_ang += self.zone_flank_rad
                elif dist_center > 25000.0 and self.squad_count > 1:
                    fan_scale = min(1.0, (dist_center - 25000.0) / 80000.0)
                    base_ang += (self.slot_index - 0.5 * (self.squad_count - 1)) * 0.14 * fan_scale
            move = min(step, max(dist_center, srv_dist, step))
            nx = int(round(my[0] + math.cos(base_ang) * move))
            nz = int(round(my[2] + math.sin(base_ang) * move))
            sdx = nx - my[0]
            sdz = nz - my[2]
            if abs(sdx) >= 1 or abs(sdz) >= 1:
                self.yaw = math.degrees(math.atan2(sdx, sdz))
            self.zone_goal = (int(round(ocx)), my[1], int(round(ocz)))
            self.zone_goal_until = now + 2.0
            return (nx, my[1], nz), max(dist_center, srv_dist), True

        ang_dir = 1.0 if (self.slot_index % 2 == 0) else -1.0
        nxt_pos, n_dist, n_mov = self._step_circle_orbit(
            ocx, ocz, my, orbit_r=orbit_r, max_r=max_r, ang_dir=ang_dir, goal_hold=1.2
        )
        if self.cs_mode and _CS_OBS_MEMORY.near(nxt_pos[0], nxt_pos[2], margin=900.0):
            # Reverse orbit sweep around central obstacles instead of walking into them.
            self.recovery_sweep_dir *= -1.0
            nxt_pos, n_dist, n_mov = self._step_circle_orbit(
                ocx, ocz, my, orbit_r=orbit_r, max_r=max_r, ang_dir=-ang_dir, goal_hold=1.2
            )
        return nxt_pos, n_dist, n_mov

    def _plan_enemy_orbit(self, now, my):
        """Chase nearest live enemy (with obstacle flank support) and orbit tightly around them."""
        auto_e = self.nearest_enemy()
        if auto_e is None or auto_e not in self.enemies:
            return None
        ep = self.enemies[auto_e]
        dx_e = ep[0] - my[0]
        dz_e = ep[2] - my[2]
        dist_e = math.hypot(dx_e, dz_e)
        orbit_r = 1200.0 + (self.slot_index % 2) * 300.0
        max_r = orbit_r + 500.0
        if now < self.zone_flank_until or dist_e > (orbit_r + 450.0):
            step = self.move_speed * 10.0
            base_ang = math.atan2(dz_e, dx_e)
            if now < self.zone_flank_until:
                base_ang += self.zone_flank_rad
            move = min(step, max(dist_e, step))
            nx = int(round(my[0] + math.cos(base_ang) * move))
            nz = int(round(my[2] + math.sin(base_ang) * move))
            sdx = nx - my[0]
            sdz = nz - my[2]
            if abs(sdx) >= 1 or abs(sdz) >= 1:
                self.yaw = math.degrees(math.atan2(sdx, sdz))
            self.zone_goal = (ep[0], my[1], ep[2])
            self.zone_goal_until = now + 1.2
            return (nx, my[1], nz), max(1.0, dist_e), True
        ang_dir = 1.0 if (self.slot_index % 2 == 0) else -1.0
        return self._step_circle_orbit(
            ep[0], ep[2], my, orbit_r=orbit_r, max_r=max_r, ang_dir=ang_dir, goal_hold=0.6
        )

    def plan(self, now):
        if self.my_pos is None:
            return None
        self.advance_safe_zone_shift()
        if self.roam_only:
            return self._plan_autonomous_random_direction(now)
        my = self.my_pos
        if self.br_land_orbit:
            return self._plan_landing_circle_roam(now, my)

        if ENABLE_ENEMY_ORBIT and (self.cs_mode or ENABLE_ZONE_FOLLOW):
            ep_plan = self._plan_enemy_orbit(now, my)
            if ep_plan is not None:
                return ep_plan

        # Head toward SafeZone center once zone circle (phase >= 1) is active,
        # fanning out cleanly in distinct directions right after landing (phase 0).
        if ENABLE_ZONE_FOLLOW and self.safe_zone_center is not None and self.safe_zone_phase >= 1:
            return self._plan_safe_zone_roam(now, my)

        if now < self.force_roam_until:
            return self._plan_random_roam(now)

        if (ENABLE_COMBAT and (self.target_short is None
                or self.target_pos is None
                or (now - self.target_seen) > JHUND_MAX_AGE)):
            auto = self.nearest_enemy()
            if auto is not None:
                self.set_target(auto)

        if (ENABLE_COMBAT
                and self.target_short is not None
                and self.target_pos is not None
                and now >= self.avoid_enemy_until
                and (now - self.target_seen) <= JHUND_MAX_AGE):
            etx, _, etz = self.target_pos
            enemy_dist = math.hypot(etx - my[0], etz - my[2])
            if enemy_dist <= 85000.0:
                self._refresh_enemy_offset(now)
                eox, eoz = self.enemy_off
                tx, ty, tz = self.target_pos
                age = now - self.target_seen
                if 0.05 < age < 1.0:
                    vx, vz = self.target_vel
                    tx += vx * age
                    tz += vz * age
                tx += eox
                tz += eoz
                dx = tx - my[0]; dz = tz - my[2]
                dist = math.sqrt(dx * dx + dz * dz)
                new_y = int(my[1])
                if dist <= STICK_DIST:
                    if dist >= 1:
                        self.yaw = math.degrees(math.atan2(dx, dz))
                    return (my[0], new_y, my[2]), dist, False
                remaining = max(0.0, dist - STICK_DIST)
                step = self.move_speed * 10.0
                move = min(step, remaining)
                self.yaw = math.degrees(math.atan2(dx, dz))
                nx = int(my[0] + dx / dist * move)
                nz = int(my[2] + dz / dist * move)
                return (nx, new_y, nz), remaining, True

        if ENABLE_ZONE_FOLLOW and self.safe_zone_center is not None and self.safe_zone_phase >= 1:
            return self._plan_safe_zone_roam(now, my)

        return self._plan_random_roam(now)

    def add_ground_pickups(self, entries, now):
        for e in entries:
            oid = int(e.get("oid", 0))
            item_id = int(e.get("item_id", 0))
            count = int(e.get("count", 0))
            pos = e.get("pos")
            if oid <= 0 or item_id <= 0 or count <= 0 or not pos or pos == (0, 0, 0):
                continue
            if oid in self.inventory:
                continue
            prev = self.ground_pickups.get(oid)
            self.ground_pickups[oid] = {
                "oid": oid,
                "item_id": item_id,
                "count": count,
                "item_type": int(e.get("item_type", 0)),
                "pos": (int(pos[0]), int(pos[1]), int(pos[2])),
                "seen_at": prev["seen_at"] if prev else now,
                "attempts": prev["attempts"] if prev else 0,
                "last_try": prev["last_try"] if prev else 0.0,
            }
        if len(self.ground_pickups) > 300 and self.my_pos is not None:
            mx, _, mz = self.my_pos
            keep = sorted(
                self.ground_pickups.items(),
                key=lambda kv: (kv[1]["pos"][0] - mx) ** 2 + (kv[1]["pos"][2] - mz) ** 2,
            )[:240]
            self.ground_pickups = dict(keep)

    def remove_ground_pickup(self, oid):
        oid = int(oid)
        self.ground_pickups.pop(oid, None)
        if self.loot_target_oid == oid:
            self.loot_target_oid = None

    def _choose_loot_goal(self, now, my):
        if not self.ground_pickups:
            return None
        has_primary = self.has_primary_weapon()
        max_r = 35000.0 if has_primary else LOOT_SEEK_RADIUS_MM
        best = None
        best_score = None
        for oid, info in list(self.ground_pickups.items()):
            if info["attempts"] >= 4 and (now - info["last_try"]) < 10.0:
                continue
            iid = int(info.get("item_id", 0))
            if iid in _MELEE_IDS and has_primary:
                continue
            px, py, pz = info["pos"]
            if abs(py - my[1]) > 4500.0:
                continue
            dx = px - my[0]
            dz = pz - my[2]
            dist = math.hypot(dx, dz)
            if dist > max_r:
                continue
            priority_bonus = 0.0
            if not has_primary and iid in _PRIMARY_FIREARM_IDS:
                priority_bonus = 30000.0
            elif iid in _AMMO_IDS:
                priority_bonus = 12000.0
            elif iid in _PRIMARY_FIREARM_IDS:
                priority_bonus = 8000.0
            # Slight hysteresis toward current loot target to avoid flip-flopping.
            score = dist - priority_bonus - (1500.0 if oid == self.loot_target_oid else 0.0)
            if best_score is None or score < best_score:
                best_score = score
                best = dict(info)
                best["_dist_xz"] = dist
        if best is not None:
            self.loot_target_oid = best["oid"]
        return best

    def _steer_to_loot(self, loot, my):
        px, _, pz = loot["pos"]
        dx = px - my[0]
        dz = pz - my[2]
        dist = math.hypot(dx, dz)
        if dist >= 1.0:
            self.yaw = math.degrees(math.atan2(dx, dz))
        if dist <= 600.0:
            return (my[0], int(my[1]), my[2]), dist, False
        remaining = max(0.0, dist - 600.0)
        step = self.move_speed * 10.0
        move = min(step, remaining)
        nx = int(my[0] + dx / dist * move)
        nz = int(my[2] + dz / dist * move)
        return (nx, int(my[1]), nz), remaining, True

# TCP transport barrier: ready means connected and startup writes drained, not
# a server-side authentication acknowledgement.
TCP_READY_TIMEOUT = 90.0
TCP_CONNECT_TIMEOUT = 10.0
TCP_STABLE_SECONDS = 1.0

class TcpSquadBarrier:
    def __init__(self, expected_ids):
        self.expected = {int(uid) for uid in expected_ids}
        self.connections = {}
        self.changed = asyncio.Event()
        self.generation = 0

    def register(self, uid, reader, writer):
        self.connections[int(uid)] = (reader, writer)
        self.generation += 1
        self.changed.set()

    def unregister(self, uid, writer):
        item = self.connections.get(int(uid))
        if item and item[1] is writer:
            del self.connections[int(uid)]
            self.generation += 1
            self.changed.set()

    def ready(self):
        for uid in self.expected:
            item = self.connections.get(uid)
            if (item is None or item[1].is_closing() or item[0].at_eof()
                    or getattr(item[0], "_eof", False)):
                return False
        return True

    async def wait_ready(self, timeout=TCP_READY_TIMEOUT, stable=TCP_STABLE_SECONDS):
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout
        ready_since = None
        last_generation = self.generation
        while True:
            now = loop.time()
            if last_generation != self.generation:
                ready_since = None
                last_generation = self.generation
            if self.ready():
                if ready_since is None:
                    ready_since = now
                if now - ready_since >= stable:
                    return True
            else:
                ready_since = None
            remaining = deadline - now
            if remaining <= 0:
                return False
            self.changed.clear()
            try:
                await asyncio.wait_for(self.changed.wait(), min(0.25, remaining))
            except asyncio.TimeoutError:
                pass


# OPPY timing helpers. These are timing variations, not proven ban prevention.
SAFE_PLAY_MODE = True
BYPASS_TIMING_JITTER = True
BYPASS_PACKET_JITTER = True
BYPASS_HELLO_DELAY = True
BYPASS_KA_JITTER = True


def bypass_jitter(base, spread=0.35):
    if not (SAFE_PLAY_MODE and BYPASS_TIMING_JITTER): return base
    return max(0.05, base + random.uniform(-spread, spread))


def bypass_packet_jitter(base, spread_ratio=0.35):
    if not (SAFE_PLAY_MODE and BYPASS_PACKET_JITTER): return base
    return max(0.1, base + random.uniform(-base * spread_ratio, base * spread_ratio))


def bypass_hello_delay():
    if not (SAFE_PLAY_MODE and BYPASS_HELLO_DELAY): return 0.0
    return random.uniform(0.05, 0.45)


def bypass_ka_jitter(base=5.0):
    if not (SAFE_PLAY_MODE and BYPASS_KA_JITTER): return base
    return max(3.0, base + random.uniform(-0.8, 1.2))


def bypass_human_reconnect_delay(attempt):
    if not (SAFE_PLAY_MODE and BYPASS_TIMING_JITTER): return min(attempt * 0.5, 2.0)
    return max(0.05, min(attempt * 0.5, 2.0) + random.uniform(-0.4, 0.7))


async def _await_cleanup_safely(coro):
    """Finish resource cleanup before propagating any additional cancellation."""
    cleanup = asyncio.create_task(coro)
    interrupted = False
    while not cleanup.done():
        try:
            await asyncio.shield(cleanup)
        except asyncio.CancelledError:
            interrupted = True
    result = cleanup.result()
    if interrupted:
        raise asyncio.CancelledError
    return result


async def _close_tcp_resources(barrier, uid, writer, tasks=()):
    """Close owned TCP resources, even if cancellation arrives during cleanup."""
    if barrier is not None and writer is not None:
        barrier.unregister(uid, writer)
    tasks = tuple(task for task in tasks if task is not None)
    for task in tasks:
        if not task.done():
            task.cancel()
    if writer is not None:
        writer.close()
    if tasks:
        await asyncio.gather(*tasks, return_exceptions=True)
    if writer is not None:
        try:
            await asyncio.wait_for(writer.wait_closed(), timeout=0.35)
        except Exception:
            pass


_TCP_PROXY_SOCKS_PORTS = {1080, 1081, 10808}
_TCP_PROXY_LOCK = threading.Lock()
_TCP_PROXY_CACHE = {"path": "", "mtime": None, "entries": [], "cursor": 0}
_BLOCKED_TCP_PREFIXES = set()
_LOGGED_PROXY_ROUTES = set()


def _parse_tcp_proxy_line(line):
    txt = str(line or "").strip()
    if not txt or txt.startswith("#"):
        return None
    if " #" in txt:
        txt = txt.split(" #", 1)[0].strip()
    explicit_scheme = False
    scheme = "http"
    host = ""
    port = 0
    user = ""
    password = ""
    if "://" in txt:
        u = urlparse(txt)
        if not u.hostname or not u.port:
            return None
        explicit_scheme = True
        scheme = (u.scheme or "http").lower()
        host = u.hostname
        port = int(u.port)
        user = unquote(u.username or "")
        password = unquote(u.password or "")
    elif "@" in txt:
        left, right = txt.split("@", 1)
        lp = left.split(":", 1)
        rp = right.split(":", 1)
        if len(lp) == 2 and lp[1].isdigit() and len(rp) == 2:
            host, port = lp[0].strip(), int(lp[1])
            user, password = rp[0].strip(), rp[1].strip()
        elif len(rp) == 2 and rp[1].isdigit():
            host, port = rp[0].strip(), int(rp[1])
            if len(lp) == 2:
                user, password = lp[0].strip(), lp[1].strip()
        else:
            return None
    else:
        parts = txt.split(":")
        if len(parts) == 2 and parts[1].isdigit():
            host, port = parts[0].strip(), int(parts[1])
        elif len(parts) == 4 and parts[1].isdigit():
            host, port = parts[0].strip(), int(parts[1])
            user, password = parts[2].strip(), parts[3].strip()
        else:
            return None
    if not host or not (1 <= port <= 65535):
        return None
    if not explicit_scheme and port in _TCP_PROXY_SOCKS_PORTS:
        scheme = "socks5"
    kind = "socks5" if scheme.startswith("socks5") else "http"
    return {"kind": kind, "host": host, "port": port, "user": user, "pass": password}


def _load_tcp_proxies():
    cfg_path = os.environ.get("BR_PROXY_FILE") or os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "proxies.txt"
    )
    try:
        st = os.stat(cfg_path)
        mtime = (st.st_mtime_ns, st.st_size)
    except OSError:
        mtime = None
    with _TCP_PROXY_LOCK:
        if _TCP_PROXY_CACHE["path"] == cfg_path and _TCP_PROXY_CACHE["mtime"] == mtime:
            return list(_TCP_PROXY_CACHE["entries"])
        entries = []
        if mtime is not None:
            try:
                with open(cfg_path, "r", encoding="utf-8", errors="ignore") as fh:
                    raw_txt = fh.read()
                for raw_ln in raw_txt.replace(",", "\n").replace(";", "\n").splitlines():
                    ent = _parse_tcp_proxy_line(raw_ln)
                    if ent is not None:
                        entries.append(ent)
            except OSError:
                entries = []
        _TCP_PROXY_CACHE["path"] = cfg_path
        _TCP_PROXY_CACHE["mtime"] = mtime
        _TCP_PROXY_CACHE["entries"] = entries
        if _TCP_PROXY_CACHE["cursor"] >= len(entries):
            _TCP_PROXY_CACHE["cursor"] = 0
        return list(entries)


def _next_tcp_proxies(max_count=4):
    entries = _load_tcp_proxies()
    if not entries:
        return []
    with _TCP_PROXY_LOCK:
        n = len(entries)
        start = _TCP_PROXY_CACHE["cursor"] % n
        _TCP_PROXY_CACHE["cursor"] = (start + 1) % n
    return [entries[(start + i) % len(entries)] for i in range(min(max_count, len(entries)))]


def _tcp_ip_prefix(ip):
    parts = str(ip or "").strip().split(".")
    return ".".join(parts[:3]) if len(parts) == 4 else str(ip or "").strip()


async def _recv_exact_sock(loop, sock, n, timeout):
    buf = bytearray()
    while len(buf) < n:
        chunk = await asyncio.wait_for(loop.sock_recv(sock, n - len(buf)), timeout=timeout)
        if not chunk:
            raise ConnectionError("Proxy socket closed during handshake")
        buf.extend(chunk)
    return bytes(buf)


async def _open_via_proxy_async(proxy, target_ip, target_port, timeout):
    loop = asyncio.get_running_loop()
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setblocking(False)
    try:
        px_res = await loop.getaddrinfo(proxy["host"], int(proxy["port"]), family=socket.AF_INET, type=socket.SOCK_STREAM)
        px_addr = px_res[0][4]
        await asyncio.wait_for(loop.sock_connect(sock, px_addr), timeout=timeout)
        if proxy["kind"] == "socks5":
            has_auth = bool(proxy["user"] or proxy["pass"])
            await asyncio.wait_for(
                loop.sock_sendall(sock, b"\x05\x02\x00\x02" if has_auth else b"\x05\x01\x00"),
                timeout=timeout,
            )
            ver_meth = await _recv_exact_sock(loop, sock, 2, timeout)
            if ver_meth[0] != 5 or ver_meth[1] == 0xFF:
                raise OSError(f"SOCKS5 handshake rejected ({ver_meth[1]})")
            if ver_meth[1] == 2:
                if not has_auth:
                    raise OSError("SOCKS5 proxy requires authentication")
                ub = proxy["user"].encode("utf-8")
                pb = proxy["pass"].encode("utf-8")
                await asyncio.wait_for(
                    loop.sock_sendall(sock, bytes([1, len(ub)]) + ub + bytes([len(pb)]) + pb),
                    timeout=timeout,
                )
                auth_rep = await _recv_exact_sock(loop, sock, 2, timeout)
                if auth_rep[1] != 0:
                    raise OSError(f"SOCKS5 auth failed ({auth_rep[1]})")
            try:
                ip_raw = socket.inet_aton(target_ip)
                addr_pkt = b"\x01" + ip_raw
            except OSError:
                hb = str(target_ip).encode("idna")
                addr_pkt = b"\x03" + bytes([len(hb)]) + hb
            await asyncio.wait_for(
                loop.sock_sendall(sock, b"\x05\x01\x00" + addr_pkt + struct.pack(">H", int(target_port))),
                timeout=timeout,
            )
            rep = await _recv_exact_sock(loop, sock, 4, timeout)
            if rep[0] != 5 or rep[1] != 0:
                raise OSError(f"SOCKS5 connect failed (code {rep[1]})")
            atyp = rep[3]
            if atyp == 1:
                await _recv_exact_sock(loop, sock, 6, timeout)
            elif atyp == 3:
                ln = (await _recv_exact_sock(loop, sock, 1, timeout))[0]
                await _recv_exact_sock(loop, sock, ln + 2, timeout)
            elif atyp == 4:
                await _recv_exact_sock(loop, sock, 18, timeout)
            return await asyncio.open_connection(sock=sock)

        target_hp = f"{target_ip}:{int(target_port)}"
        hdr = f"CONNECT {target_hp} HTTP/1.1\r\nHost: {target_hp}\r\n"
        if proxy["user"] or proxy["pass"]:
            auth = base64.b64encode(f"{proxy['user']}:{proxy['pass']}".encode("utf-8")).decode("ascii")
            hdr += f"Proxy-Authorization: Basic {auth}\r\n"
        hdr += "Connection: keep-alive\r\n\r\n"
        await asyncio.wait_for(loop.sock_sendall(sock, hdr.encode("latin1")), timeout=timeout)
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = await asyncio.wait_for(loop.sock_recv(sock, 4096), timeout=timeout)
            if not chunk:
                raise ConnectionError("HTTP proxy closed during CONNECT")
            buf += chunk
            if len(buf) > 16384:
                raise ConnectionError("HTTP proxy CONNECT response too large")
        head, rest = buf.split(b"\r\n\r\n", 1)
        status_line = head.decode("latin1", "replace").splitlines()[0]
        parts = status_line.split()
        if len(parts) < 2 or parts[1] != "200":
            raise OSError(f"HTTP proxy CONNECT rejected: {status_line}")
        reader, writer = await asyncio.open_connection(sock=sock)
        if rest:
            reader.feed_data(rest)
        return reader, writer
    except BaseException:
        try:
            sock.close()
        except Exception:
            pass
        raise


async def _open_account_tcp(ip, port, auth_online, ka_bytes, *, fast_mode=False, leave_pkt=None):
    # Game TCP matchmaking always connects directly with full TCP_CONNECT_TIMEOUT;
    # proxies.txt is strictly reserved for Guest Generator.
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(ip, int(port)), timeout=float(TCP_CONNECT_TIMEOUT))
    try:
        raw_sock = writer.get_extra_info("socket")
        if raw_sock:
            try:
                raw_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                raw_sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
                raw_sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 131072)
                raw_sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 131072)
            except OSError:
                pass
        if fast_mode:
            blob = auth_online + ka_bytes + (leave_pkt or b"")
            writer.write(blob)
            await asyncio.wait_for(writer.drain(), timeout=TCP_CONNECT_TIMEOUT)
        else:
            # OPPY waits briefly before its lobby auth, then sends keepalive.
            await asyncio.sleep(bypass_hello_delay())
            writer.write(auth_online)
            await asyncio.wait_for(writer.drain(), timeout=TCP_CONNECT_TIMEOUT)
            writer.write(ka_bytes)
            await asyncio.wait_for(writer.drain(), timeout=TCP_CONNECT_TIMEOUT)
        if writer.is_closing() or reader.at_eof() or getattr(reader, "_eof", False):
            raise ConnectionError("TCP closed during startup")
        return reader, writer
    except BaseException:
        await _await_cleanup_safely(_close_tcp_resources(None, None, writer))
        raise


async def _account_tcp_keepalive(writer, ka_bytes):
    try:
        while True:
            await asyncio.sleep(bypass_ka_jitter(5.0))
            writer.write(ka_bytes)
            await writer.drain()
    except asyncio.CancelledError:
        raise
    except Exception:
        writer.close()


def _extract_tcp_cmd_and_err(decoded):
    cmd = None
    err_code = None
    if isinstance(decoded, dict):
        v = decoded.get("4")
        if isinstance(v, dict):
            v = v.get("data")
        if isinstance(v, int):
            cmd = v
        ev = decoded.get("3")
        if isinstance(ev, dict):
            ev = ev.get("data")
        if isinstance(ev, int) and ev != 0:
            err_code = ev
    return cmd, err_code


async def slave_loop(acct, holder, match_infos, stop_evt, *, fast_mode=False,
                     send_leave_first=False, preauth=None):
    tag = acct["tag"]
    region = acct.get("region", REGION)
    ip, port = acct["game_server"].split(":")
    key, iv = acct["key"], acct["iv"]
    ingame_id = int(acct["ingame_id"])
    if preauth is not None:
        auth_online, ka_bytes = preauth
    else:
        auth_online = await build_auth_packet(ingame_id, acct["jwt"], acct["ts"], key, iv, region, "OnLine")
        ka_bytes = await send_keep_alive(region)
    leave_pkt = br_leave_team_pkt(ingame_id, region, key, iv) if send_leave_first else None
    remote_version = acct.get("cfg", {}).get("remote_version") or major_login_profile.client_version_for_region(region)
    barrier = holder["tcp_barrier"]
    friend_request_targets = set()
    reconnect_attempts = 0
    if not fast_mode:
        await asyncio.sleep(random.uniform(0.1, 0.4))
    while not stop_evt.is_set():
        writer = None
        ka_task = None
        try:
            reader, writer = await _open_account_tcp(
                ip, port, auth_online, ka_bytes, fast_mode=fast_mode, leave_pkt=leave_pkt)
            barrier.register(ingame_id, reader, writer)
            reconnect_attempts = 0
            _log(f"[Lobby] {acct.get('name', tag)} connected to squad channel")
            ka_task = asyncio.create_task(_account_tcp_keepalive(writer, ka_bytes))
            # Keep waiting while this transport is alive; do not let an early
            # member time out while another account is still connecting.
            while not holder["team_code_ready"].is_set() and not stop_evt.is_set():
                if holder["team_failed"].is_set():
                    break
                if (writer.is_closing() or reader.at_eof()
                        or getattr(reader, "_eof", False) or ka_task.done()):
                    raise ConnectionError("TCP closed before team code")
                try:
                    await asyncio.wait_for(holder["team_code_ready"].wait(), timeout=(0.05 if fast_mode else 0.5))
                except asyncio.TimeoutError:
                    pass
            if stop_evt.is_set() or holder["team_failed"].is_set():
                break
            if not fast_mode:
                await asyncio.sleep(random.uniform(0.2, 0.7))
            if stop_evt.is_set() or holder["team_failed"].is_set():
                break
            team_code = holder["team_code"]
            server_gid = holder.get("server_group_id")
            master_id = holder.get("master_id")
            if tag not in match_infos:
                if server_gid and master_id:
                    writer.write(br_join_team_pkt(
                        server_gid, region, remote_version, key, iv,
                        account_id=ingame_id, leader_id=master_id, is_group_id=True))
                else:
                    writer.write(br_join_team_pkt(
                        team_code, region, remote_version, key, iv,
                        account_id=ingame_id))
                await writer.drain()
                writer.write(br_ready_game_pkt(ingame_id, region, key, iv))
                await writer.drain()
            joined = False
            buf = bytearray()
            while not stop_evt.is_set():
                try:
                    chunk = await asyncio.wait_for(reader.read(65536), timeout=1.0)
                except asyncio.TimeoutError:
                    continue
                except Exception:
                    break
                if not chunk:
                    break
                buf.extend(chunk)
                while len(buf) >= 5:
                    ptype = buf[0]
                    plen = int.from_bytes(buf[1:5], "big")
                    if plen > 100_000 or len(buf) < 5 + plen:
                        break
                    payload = bytes(buf[5:5 + plen])
                    del buf[:5 + plen]
                    decoded = _decode_frame_payload(payload)
                    _schedule_friend_request_acceptance(
                        ptype, decoded, acct, tag, friend_request_targets)
                    cmd, err_code = _extract_tcp_cmd_and_err(decoded)
                    if ptype == 0x05 and cmd == 3 and not joined:
                        sub5 = decoded.get("5", {}) if isinstance(decoded, dict) else {}
                        inv_id = _unwrapped_proto_field(sub5, 1) or master_id
                        sgid = _unwrapped_proto_field(sub5, 8) or server_gid
                        if inv_id and sgid:
                            writer.write(br_join_team_pkt(
                                str(sgid), region, remote_version, key, iv,
                                account_id=ingame_id, leader_id=int(inv_id), is_group_id=True))
                            await writer.drain()
                            writer.write(br_ready_game_pkt(ingame_id, region, key, iv))
                            await writer.drain()
                    if ptype == 0x05 and (cmd == 6 or plen >= 200) and err_code is None and not joined:
                        joined = True
                        holder["slave_joined"].add(ingame_id)
                        print(f"  [Party] Teammate ready: {acct.get('name', tag)}")
                    elif ptype == 0x05 and cmd is None and err_code in (1, 13, 46, 76):
                        if "err_evt" in holder:
                            holder["err_evt"].set()
                    elif ptype == 0x05 and cmd is None and err_code == 57:
                        print(f"  [Blocked] {tag} Honor Score too low or rank locked — cannot queue")
                        holder["rank_banned"] = True
                        holder["team_failed"].set()
                    elif ptype == 0x03 and cmd in (15, 16):
                        print(f"  [Blocked] {tag} queue restricted — cannot queue")
                        holder["rank_banned"] = True
                        holder["team_failed"].set()
                    minfo = _match_info_from_frame(ptype, cmd, decoded, payload)
                    if minfo is not None and tag not in match_infos:
                        match_infos[tag] = minfo
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            if not stop_evt.is_set():
                print(f"  [Lobby] {tag} reconnecting to squad channel ({exc})...")
        finally:
            holder["slave_joined"].discard(ingame_id)
            await _await_cleanup_safely(
                _close_tcp_resources(barrier, ingame_id, writer, (ka_task,)))
        if not stop_evt.is_set():
            reconnect_attempts += 1
            await asyncio.sleep(bypass_human_reconnect_delay(reconnect_attempts))

async def master_loop(acct, slave_ids, holder, match_infos, match_mode='BR', *,
                      fast_mode=False, send_leave_first=False, preauth=None):
    match_mode = normalize_match_mode(match_mode)
    tag = acct['tag']
    region = acct.get('region', REGION)
    ip, port = acct['game_server'].split(':')
    key, iv = (acct['key'], acct['iv'])
    jwt = acct['jwt']
    ingame_id = int(acct['ingame_id'])
    ts = acct['ts']
    slave_set = {int(x) for x in slave_ids}
    remote_version = acct.get("cfg", {}).get("remote_version") or major_login_profile.client_version_for_region(region)
    if preauth is not None:
        auth_online, ka_bytes = preauth
    else:
        auth_online = await build_auth_packet(ingame_id, jwt, ts, key, iv, region, 'OnLine')
        ka_bytes = await send_keep_alive(region)
    leave_pkt = br_leave_team_pkt(ingame_id, region, key, iv) if send_leave_first else None
    barrier = holder['tcp_barrier']
    writer = None
    ka_task = None
    start_task = None
    deadline = asyncio.get_running_loop().time() + TCP_READY_TIMEOUT
    reconnect_attempts = 0
    if not fast_mode:
        await asyncio.sleep(random.uniform(0.05, 0.25))
    while writer is None and asyncio.get_running_loop().time() < deadline:
        try:
            reader, writer = await _open_account_tcp(
                ip, port, auth_online, ka_bytes, fast_mode=fast_mode, leave_pkt=leave_pkt)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            print(f'  [Lobby] {tag} reconnecting to squad channel...')
            reconnect_attempts += 1
            await asyncio.sleep(bypass_human_reconnect_delay(reconnect_attempts))
    if writer is None:
        print('  [Lobby] Squad Leader failed to enter lobby — party canceled.')
        return
    barrier.register(ingame_id, reader, writer)
    _log(f"[Lobby] {acct.get('name', tag)} connected to squad channel")
    ka_task = asyncio.create_task(_account_tcp_keepalive(writer, ka_bytes))
    try:
        remaining = max(0.0, deadline - asyncio.get_running_loop().time())
        print(f'  [Party] Waiting for all {len(barrier.expected)} teammates in lobby...')
        while True:
            rem_now = deadline - asyncio.get_running_loop().time()
            if rem_now <= 0:
                print('  [Party] Lobby sync timed out — party not formed.')
                raise TimeoutError('TCP barrier timeout')
            if await barrier.wait_ready(timeout=min(2.0, rem_now), stable=(0.02 if fast_mode else TCP_STABLE_SECONDS)):
                break
            if writer.is_closing() or reader.at_eof() or getattr(reader, '_eof', False) or ka_task.done():
                print('  [Party] Leader squad channel dropped while syncing — reconnecting...')
                raise ConnectionError('Leader TCP closed before party ready')
        if not barrier.ready():
            print('  [Party] A teammate left the lobby — party not formed.')
            raise ConnectionError('TCP barrier lost')
        spec = mode_spec(match_mode)
        team_match_type = spec['match_mode']
        mode_label = spec['label']
        print(f'  [Party] Full squad in lobby — creating {mode_label} team...')
        c = oppy_create_team(key, iv, remote_version, region=region,
                             game_mode=spec['game_mode'], match_mode=team_match_type,
                             account_id=ingame_id)
        writer.write(c)
        await writer.drain()
        print('  [Party] Sending team invite & mode request...')
        print(f"  [Match] Queueing {mode_label} — finding servers...")
    except BaseException:
        await _await_cleanup_safely(
            _close_tcp_resources(barrier, ingame_id, writer, (ka_task,)))
        raise
    else:
        if not barrier.ready():
            print('  [Party] A teammate disconnected during team setup — canceling.')
            await _await_cleanup_safely(
                _close_tcp_resources(barrier, ingame_id, writer, (ka_task,)))
            return
    created = False
    op31_sent = False
    buf = bytearray()
    friend_request_targets = set()

    async def start_watcher():
        tc_wait = 2.5 if fast_mode else 25.0
        tc_retry_delay = 0.25 if fast_mode else 5.0
        for retry_idx in range(3):
            if holder['team_failed'].is_set():
                return
            try:
                await asyncio.wait_for(holder['team_code_ready'].wait(), tc_wait)
                break
            except asyncio.TimeoutError:
                if holder['team_failed'].is_set():
                    return
                if retry_idx >= 2 or not barrier.ready() or writer.is_closing():
                    print('  [Party] Could not get a team code — ending attempt.')
                    holder['team_failed'].set()
                    return
                print(f'  [Party] No team code yet — retrying setup in {tc_retry_delay:g}s...')
                await asyncio.sleep(tc_retry_delay)
                if holder['team_code_ready'].is_set() or holder['team_failed'].is_set():
                    break
                if not barrier.ready() or writer.is_closing():
                    print('  [Lobby] Teammate connection lost before retry.')
                    holder['team_failed'].set()
                    return
                try:
                    if fast_mode and not created:
                        writer.write(br_leave_team_pkt(ingame_id, region, key, iv))
                        await writer.drain()
                        await asyncio.sleep(0.08)
                    if created and holder['group_id']:
                        pkt = await send_op31(holder['group_id'], region, key, iv)
                    else:
                        pkt = oppy_create_team(key, iv, remote_version, region=region,
                                               game_mode=spec['game_mode'], match_mode=team_match_type,
                                               account_id=ingame_id)
                    writer.write(pkt)
                    await writer.drain()
                    print('  [Party] Retrying team creation...')
                except Exception:
                    holder['team_failed'].set()
                    return
        t0 = time.time()
        join_wait = 8.0 if fast_mode else 25.0
        join_poll = 0.05 if fast_mode else 0.4
        while time.time() - t0 < join_wait:
            if holder['team_failed'].is_set():
                return
            if holder['slave_joined'] >= slave_set:
                break
            await asyncio.sleep(join_poll)
        if not holder['slave_joined'] >= slave_set:
            print('  [Party] Some teammates did not join in time — retrying team.')
            holder['team_failed'].set()
            return
        if fast_mode:
            await asyncio.sleep(0.04)
        else:
            await asyncio.sleep(random.uniform(0.8, 1.8))
        if not barrier.ready() or not holder['slave_joined'] >= slave_set or holder['team_failed'].is_set():
            print('  [Party] Squad lost a member before queue — retrying team.')
            holder['team_failed'].set()
            return
        print('  [Match] Squad ready — searching for match...')
        try:
            writer.write(br_ready_game_pkt(ingame_id, region, key, iv))
            await writer.drain()
            await asyncio.sleep(0.08)
        except Exception:
            pass
        s = br_start_squad_pkt(ingame_id, region, key, iv)
        try:
            writer.write(s)
            await writer.drain()
        except Exception:
            holder['team_failed'].set()
            return
        if fast_mode and 'start_ntf' in holder:
            try:
                await asyncio.wait_for(holder['start_ntf'].wait(), timeout=3.5)
            except asyncio.TimeoutError:
                if not holder['team_failed'].is_set() and not match_infos:
                    print('  [Match] Matchmaking start timed out — resetting party.')
                    holder['team_failed'].set()
    start_task = asyncio.create_task(start_watcher())
    try:
        while True:
            try:
                chunk = await asyncio.wait_for(reader.read(65536), timeout=30)
            except asyncio.TimeoutError:
                continue
            except Exception:
                break
            if not chunk:
                break
            buf.extend(chunk)
            while len(buf) >= 5:
                ptype = buf[0]
                plen = int.from_bytes(buf[1:5], 'big')
                if plen > 100000 or len(buf) < 5 + plen:
                    break
                payload = bytes(buf[5:5 + plen])
                del buf[:5 + plen]
                decoded = _decode_frame_payload(payload)
                _schedule_friend_request_acceptance(ptype, decoded, acct, tag, friend_request_targets)
                cmd, err_code = _extract_tcp_cmd_and_err(decoded)
                if ptype == 5 and isinstance(decoded, dict):
                    data = decoded.get('5', {})
                    if cmd == 1 and plen <= 24 and err_code == 1 and (not created):
                        try:
                            writer.write(br_leave_team_pkt(ingame_id, region, key, iv))
                            await writer.drain()
                            await asyncio.sleep(0.25)
                            c_re = oppy_create_team(
                                key, iv, remote_version, region=region,
                                game_mode=spec['game_mode'], match_mode=team_match_type,
                                account_id=ingame_id)
                            writer.write(c_re)
                            await writer.drain()
                        except Exception:
                            holder['team_failed'].set()
                        continue
                    if cmd == 1 and (not created) and (plen >= 80):
                        gid = None
                        sgid = None
                        tcode = None
                        if isinstance(data, dict):
                            g = _unwrapped_proto_field(data, 1)
                            if isinstance(g, int):
                                gid = g
                            s_gid = _unwrapped_proto_field(data, 14)
                            if isinstance(s_gid, str) and s_gid:
                                sgid = s_gid
                            tc_c = _unwrapped_proto_field(data, 11)
                            if tc_c not in (None, ''):
                                tcode = str(tc_c)
                        if gid is None:
                            gid = ingame_id
                        created = True
                        holder['group_id'] = gid
                        holder['master_id'] = ingame_id
                        if sgid:
                            holder['server_group_id'] = sgid
                        for sid in slave_ids:
                            try:
                                writer.write(br_invite_player_pkt(sid, region, key, iv))
                                await writer.drain()
                            except Exception:
                                pass
                        if tcode and (not holder['team_code']):
                            holder['team_code'] = tcode
                            holder['team_code_ready'].set()
                            print(f'  [Party] Code: {tcode}')
                        elif sgid and (not holder['team_code_ready'].is_set()):
                            holder['team_code_ready'].set()
                    elif cmd == 32 and (not holder['team_code']):
                        tc_val = _extract_team_code(decoded, ingame_id)
                        if tc_val:
                            holder['team_code'] = tc_val
                            holder['master_id'] = ingame_id
                            holder['team_code_ready'].set()
                            print(f'  [Party] Code: {tc_val}')
                    elif cmd in (8, 13) and holder['team_code'] and not match_infos:
                        holder['team_failed'].set()
                    elif cmd == 102:
                        reason_s = ''
                        if isinstance(data, dict):
                            rv = data.get('2')
                            if isinstance(rv, dict):
                                rv = rv.get('data')
                            reason_s = str(rv or '')
                        print(f'  [Blocked] {tag} Match notice: {reason_s}')
                        if 'protection bypass' in reason_s.lower():
                            holder['rank_banned'] = True
                        holder['team_failed'].set()
                    elif cmd is None and err_code == 57:
                        print(f'  [Blocked] {tag} Honor Score too low or rank locked — cannot queue')
                        holder['rank_banned'] = True
                        holder['team_failed'].set()
                    elif cmd is None and err_code in (1, 13, 46, 76):
                        if 'err_evt' in holder:
                            holder['err_evt'].set()
                        if err_code in (13, 46) or (err_code == 1 and holder['team_code'] is None):
                            holder['team_failed'].set()
                    if created and (not op31_sent) and holder['group_id']:
                        op31_sent = True
                        try:
                            p31 = await send_op31(holder['group_id'], region, key, iv)
                            writer.write(p31)
                            await writer.drain()
                        except Exception:
                            pass
                    if cmd == 10:
                        if 'start_ntf' in holder:
                            holder['start_ntf'].set()
                        print('  [Match] Match found! Loading into game...')
                elif ptype == 3:
                    if cmd == 11:
                        if 'start_ntf' in holder:
                            holder['start_ntf'].set()
                    elif cmd == 14:
                        print(f'  [Match] {tag} Queue cancelled by server')
                        holder['team_failed'].set()
                    elif cmd in (15, 16):
                        print(f'  [Blocked] {tag} Honor Score or rank restriction active')
                        holder['rank_banned'] = True
                        holder['team_failed'].set()
                minfo = _match_info_from_frame(ptype, cmd, decoded, payload)
                if minfo is not None and tag not in match_infos:
                    match_infos[tag] = minfo
    finally:
        await _await_cleanup_safely(
            _close_tcp_resources(barrier, ingame_id, writer, (start_task, ka_task)))

# OPPY Match Stream Helpers
async def has_ssan_zig(n):
    z = (n << 1) & 0xFFFFFFFFFFFFFFFF
    out = bytearray()
    while z >= 0x80: out.append((z & 0x7F) | 0x80); z >>= 7
    out.append(z); return bytes(out)

async def oppy_build_hello_packet(text, key, layout):
    return await build_hello_packet(text, key, layout)


def ob56_build_447_2_packet(udp_key_bytes, match_code, key_id_hex=None,
                            payload=b"HACKINFO_NEW_UNAVAILABLE_ANDROID_V1"):
    """Build OB56 UDP cmd=447 orderId=1 handshake companion packet."""
    r_lay, _ = _layouts_from_mask_sync(match_code)
    kid_b = (key_id_hex or os.urandom(32).hex()).encode("ascii")
    inner = (
        b"\x00"
        + _pput_zig_bytes(len(kid_b)) + kid_b
        + _pput_zig_bytes(len(payload)) + payload
    )
    return _build_packet_sync(0x5C, r_lay, 2, 447, 1, 1, inner, udp_key_bytes, encrypted=True)


def _pput_zig_bytes(n):
    z = (int(n) << 1) & 0xFFFFFFFFFFFFFFFF
    out = bytearray()
    while z >= 0x80:
        out.append((z & 0x7F) | 0x80)
        z >>= 7
    out.append(z)
    return bytes(out)


async def oppy_build_match_startup_packets(token, udp_key, match_code, account_id, block_val,
                                      server_ip="", region="BD", client_version="1.135.8",
                                      client_version_code="2019121489", access_token="",
                                      mode_id=BR_MODE_ID, map_id=BR_MAP_ID, *,
                                      ranked_loading=None, match_mode_id=None,
                                      client_pub_hex=None, return_session_key=False):
    del ranked_loading
    join_match_mode = 1 if match_mode_id is None else assignment_mode(match_mode_id, 0)
    if isinstance(match_mode_id, bool) or join_match_mode not in (1, BR_RANK_MODE, CS_RANK_MODE):
        raise BrRankStartupError("Match loading type must be 1 (classic), 2 (BR ranked) or 6 (CS ranked)")
    if client_pub_hex:
        pub_hex = str(client_pub_hex)
        sess_key_hex = ""
    else:
        _, pub_hex, sess_key_b = generate_rudp_session_keys()
        sess_key_hex = sess_key_b.hex()
    token = (token or "").strip()
    t_jwt = token[:660] if len(token) > 660 else token
    s_jwt = token[660:] if len(token) > 660 else ""
    t_b, s_b = t_jwt.encode("utf-8"), s_jwt.encode("utf-8")
    p447 = _pput_zig_bytes(len(t_b)) + t_b + b"\x00\x00"

    ukey = bytes.fromhex(udp_key)
    reg_b = str(region or "BD").upper().encode("utf-8")
    ver = "1.135.8" if not client_version or client_version in ("1.132.21", "1.135.1", "2.133.21") else str(client_version)
    if ver == "2.135.1":
        ver = "2.135.8"
    vcode = "2019118527" if ver.startswith("2.") else ("2019121489" if not client_version_code or str(client_version_code) in ("2019121229", "2019118527") else str(client_version_code))
    ver_b, vcode_b = ver.encode("utf-8"), vcode.encode("utf-8")
    csov = b"csoversea.stronghold.freefiremobile.com;0.0.0.0;34.126.76.45;34.87.177.14;34.87.170.230;35.185.183.57"
    clean_ip = (str(server_ip).split(":")[0] if server_ip else "0.0.0.0").encode("utf-8")
    mid = (
        bytes.fromhex("0000000000000102030101")
        + _pput_zig_bytes(len(reg_b)) + reg_b
        + bytes.fromhex("0001030001000004")
        + _pput_zig_bytes(len(ver_b)) + ver_b
        + _pput_zig_bytes(len(vcode_b)) + vcode_b
        + _pput_zig_bytes(len(csov)) + csov
        + bytes.fromhex("00000100000001000000000000000000000000010000000000010002000003")
        + bytes((join_match_mode, 0))
        + bytes.fromhex("d8f28d9aaed1addf11")
        + bytes.fromhex("0200")
        + _pput_zig_bytes(len(clean_ip)) + clean_ip
        + _pput_zig_bytes(len(s_b)) + s_b
    )
    acc_int = int(account_id) if str(account_id).isdigit() else 0
    blk_int = int(block_val) if str(block_val).isdigit() else 0
    p448 = (
        _uleb_sync(acc_int)
        + _uleb_sync(blk_int)
        + _uleb_sync(1)
        + _uleb_sync(int(mode_id or 1))
        + _uleb_sync(blk_int)
        + _uleb_sync(int(map_id or 1))
        + mid
    )
    r_lay, _ = _layouts_from_mask_sync(match_code)
    pkt447 = _build_packet_sync(0x5F, r_lay, 2, 447, 0, 1, p447, ukey, encrypted=True)
    pkt447_2 = ob56_build_447_2_packet(ukey, match_code, key_id_hex=pub_hex)
    pkt448 = _build_packet_sync(0x5E, r_lay, 2, 448, 2, 1, p448, ukey, encrypted=True)
    if return_session_key:
        return [pkt447.hex(), pkt447_2.hex()], pkt448.hex(), sess_key_hex
    return [pkt447.hex(), pkt447_2.hex()], pkt448.hex()

async def oppy_classify(frame):
    return {1: "HELLO", 2: "ACK", 3: "PING", 100: "JOIN_MATCH"}.get(frame["cmd"], "DATA")

async def oppy_reply_for(frame, key, mask, ack_key=0x68, ping_key=0x6D, hello_key=0x5B, ack_style="short"):
    _, nr = await layouts_from_mask(mask)
    typ = await oppy_classify(frame)
    if typ == "HELLO":
        if ack_style == "echo":
            content = frame["content"] if frame["content"] else b"\x10\x00\x00\x00"
            return typ, await build_packet(hello_key, nr, 1, 1, None, 1, content, key)
        return typ, await build_packet(ack_key, nr, 0, 2, None, 1, b"\x01\x00", key)
    if typ == "ACK":
        content = frame["content"] if frame["content"] else b"\x01\x00"
        return typ, await build_packet(ack_key, nr, 0, 2, None, 1, content, key)
    if typ == "PING":
        c = frame["content"]
        counter = c[:4] if len(c) >= 4 else c
        return typ, await build_packet(ping_key, nr, 0, 3, None, 0, counter + b"\x00\x00\x00", key, encrypted=False)
    if typ == "JOIN_MATCH":
        return typ, await build_packet(ack_key, nr, 0, 2, None, 1, b"\x02\x00", key)
    return typ, None





async def oppy_keepalive_ping(sock, addr, key_bytes, mask, stop_event):
    nr = _layouts_from_mask_sync(mask)[1]
    ping_keys = [0x66, 0x6D, 0x69, 0x6C, 0x6B, 0x6E, 0x6F, 0x70]
    loop = asyncio.get_running_loop()
    i = random.randrange(len(ping_keys))
    try:
        await asyncio.wait_for(stop_event.wait(), timeout=random.uniform(0.1, 0.8))
        return
    except asyncio.TimeoutError:
        pass
    while not stop_event.is_set():
        counter = int(time.time() * 1000) & 0xFFFFFFFF
        pkt = _build_packet_sync(
            ping_keys[i % len(ping_keys)], nr, 0, 3, None, 0,
            struct.pack("<I", counter) + b"\x00\x00\x00",
            key_bytes, encrypted=False)
        try:
            sock.sendto(pkt, addr)
        except BlockingIOError:
            try:
                await loop.sock_sendto(sock, pkt, addr)
            except OSError:
                pass
        except OSError:
            pass
        i += 1
        try:
            await asyncio.wait_for(stop_event.wait(), timeout=bypass_packet_jitter(3.0, 0.4))
        except asyncio.TimeoutError:
            pass


async def play_game_idle(server_ip_port, prepare_packets, post_packet, udp_key, match_code,
                        account_id, player_region, client_version, tag="[?]",
                        account_jwt="", sleep_ms=0, squad_done=None, name="",
                        squad_ids=None, movement_interval=None, movement_speed_scale=None,
                        movement_position_start_delay_seconds=None,
                        movement_send_at_start=False, squad_lifecycle=None,
                        layout_source="unknown", match_deadline=None,
                        session_key=None, match_id=0, cs_mode=False,
                        startup_sent_evt=None, fast_mode=False,
                        join_confirmed_evt=None, handshake_failed_evt=None):
    account_id = int(account_id)
    life = BrSessionLife(account_id)
    if squad_lifecycle is None:
        # A direct single-session caller controls only this account. The squad
        # controller supplies one shared tracker for every authenticated member.
        squad_lifecycle = BrSquadLifecycle([account_id])
    handshake_timeout = UDP_HANDSHAKE_TIMEOUT_SECONDS
    session_movement_interval = (None if movement_interval is None
                                 else max(0.01, float(movement_interval)))
    session_min_interval = (MOVEMENT_MIN_INTERVAL if session_movement_interval is None
                            else session_movement_interval)
    session_max_interval = (MOVEMENT_MAX_INTERVAL if session_movement_interval is None
                            else session_movement_interval)
    session_movement_speed_scale = _normalized_movement_speed_scale(
        MOVEMENT_SPEED_SCALE if movement_speed_scale is None else movement_speed_scale)
    session_position_start_delay = (
        random.uniform(*MOVEMENT_POSITION_START_DELAY_RANGE)
        if movement_position_start_delay_seconds is None
        else max(0.0, float(movement_position_start_delay_seconds)))
    end_reason = "error"
    startup_mono = None
    seen_match_state = False
    match_status_printed = False
    captured_own_fields = None
    movement_updates = deque()
    first_state_evt = asyncio.Event()
    death_event_logged = False
    disconnect_mono = None
    watch = None
    ping_task = sock = None
    move_task = None
    phase_tick_task = None
    stop_event = asyncio.Event()
    ack_state = 'not_started'
    udp_counts = {'hello_sends': 0, 'ack_retries': 0, 'received': 0,
                  'wrong_source': 0, 'undecodable': 0, 'bad_crc': 0}
    cmd_hist = {}
    cmd_samples = {}
    hist_logged_8s = False

    def record_move_state_log(message):
        if ENABLE_MOVE_STATE_LOGS or ENABLE_VERBOSE_PACKET_LOGS or (not fast_mode):
            _enqueue_udp_log(f"[MOVE STATE] {tag}: {message}\n")

    def _push_movement_update(item):
        movement_updates.append(item)
        if not first_state_evt.is_set():
            first_state_evt.set()

    def report_end_status(now, reason=None):
        if watch is None:
            return
        message = watch.summary(
            now, tag=tag, phase=ack_state, startup_sent=startup_mono is not None,
            seen_match_state=seen_match_state, life=life,
            squad_lifecycle=squad_lifecycle, udp_counts=udp_counts, reason=reason)
        _log(message, console=False)

    shared_slots = squad_done.setdefault("squad_slots", set()) if isinstance(squad_done, dict) else set()
    use_land_orbit = (not cs_mode) and (not ENABLE_ZONE_FOLLOW)
    brain = _BotBrain(int(account_id), squad_ids or [int(account_id)],
                      len(squad_ids or [int(account_id)]), roam_only=False,
                      teammate_slots=shared_slots, br_land_orbit=use_land_orbit,
                      cs_mode=cs_mode)
    roster = {}
    rx_fd = None
    try:
        ip, port = server_ip_port.rsplit(":", 1)
        port = int(port)
        loop = asyncio.get_running_loop()
        resolved_ip = await loop.getaddrinfo(ip, port, family=socket.AF_INET, type=socket.SOCK_DGRAM)
        remote = resolved_ip[0][4]
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.bind(("0.0.0.0", 0))
        except OSError:
            pass
        optimize_udp_socket(sock)
        sock.setblocking(False)
        udp_key_b = bytes.fromhex(udp_key)
        session_key_b = (
            bytes.fromhex(session_key)
            if isinstance(session_key, str) and session_key
            else (bytes(session_key) if isinstance(session_key, (bytes, bytearray)) else None)
        )
        _xor_nonce_state = [random.getrandbits(31)]

        def next_xor_nonce():
            val = _xor_nonce_state[0]
            _xor_nonce_state[0] = (val + 1) & 0xFFFFFFFF
            return val
        ru, nr = _layouts_from_mask_sync(match_code)
        await asyncio.sleep(random.uniform(0.02, 0.08) if fast_mode else random.uniform(0.1, 0.45))
        hello = await oppy_build_hello_packet(f"{account_id}_2585", udp_key_b, match_code)
        hello_bytes = bytes.fromhex(hello)
        post_bytes = bytes.fromhex(post_packet)
        await loop.sock_sendto(sock, hello_bytes, remote)
        udp_counts['hello_sends'] += 1
        _log(f"[UDP {tag}] hello sent; waiting for server response", console=False)
        ping_task = asyncio.create_task(oppy_keepalive_ping(sock, remote, udp_key_b, match_code, stop_event))
        ack_state = "waiting_for_hello_reply"
        startup_sent = False
        startup_retry_at = 0.0
        startup_retries = 0
        match_ac_sent = False
        join_match_received = False
        handshake_started = time.monotonic()
        watch = BrEndWatch(handshake_started, layout_source=layout_source)
        handshake_retry_at = handshake_started + min(1.2, UDP_HANDSHAKE_RETRY_SECONDS)
        handshake_ack_packet = None
        seen_server_oids = set()
        highest_contig_server_oid = 0xFFFF
        has_contig_server_oid = False
        last_server_ack_sent = 0xFFFF
        last_dup_ack_mono = 0.0
        last_2012_decode_mono = 0.0
        last_2000_decode_mono = 0.0
        local_closed = False
        reliable_outbox = _ReliableRudpOutbox(start_oid=3)
        force_sync_146_sent = False
        self_full_pid = None
        battle_started_rx = False
        prev_cs_zone_center = None
        last_cs_round_reset_mono = -10.0
        cs_session_stats = {
            "obs": 0, "max_att": 0, "h248": 0, "h543": 0,
            "h8": 0, "zself": 0, "ekill": 0, "srv_trv": 0.0,
        }

        def report_in_match_once():
            nonlocal match_status_printed
            if not match_status_printed:
                print(f"  [Match] Player active in match: {name or tag}")
                match_status_printed = True

        async def move_loop():
            """Generate this account's movement bodies on the shard asyncio loop."""
            movement_rng = make_movement_rng()
            last_error_log = 0.0
            last_state_log = 0.0
            last_gate_log = 0.0
            sent_count = 0
            movement_was_paused = False
            movement_recovery_reset = False

            def _make_progress_watchdog():
                if cs_mode:
                    return _ServerProgressWatchdog(stall_seconds=3.5, cooldown=3.8)
                return _ServerProgressWatchdog(stall_seconds=5.0, cooldown=4.0)

            progress_watchdog = _make_progress_watchdog()
            latest_own_fields = None
            latest_state_ticket = None
            first_state_mono = None
            last_state_mono = None
            movement_start_at = None
            last_tick = None
            next_tick = None
            session_ping = movement_rng.randint(42, 96)
            was_intentionally_idle = False
            plane_started_mono = None
            plane_min_center_dist = None
            mid_plane_eject_at = None
            mid_plane_ejected = False
            plane_exited = False
            was_airborne = False
            touched_down = False
            touchdown_settle_ticks = 0
            prev_srv_small_locked = False
            touchdown_stable_y = None
            touchdown_stable_ps = None
            touchdown_stable_since = None
            eject_requested_at = None
            eject_3582_sent = False
            eject_582_sent_at = None
            eject_582_attempts = 0
            eject_402_sent = False
            eject_unfollow_sent = False
            skydive_eject_mono = None
            chute_ramp_idx = 0
            land_pose10_sent = False
            last_eject_pos_sent = 0.0
            jump_state = None
            recovery_jump_pending = False
            reconcile_walk_until = 0.0
            reconcile_stand_secs = 0.0
            reconcile_idle_cap_until = 0.0
            recovery_idle_until = 0.0
            lock_stand_until = 0.0
            srv_last_move_mono = 0.0
            hard_lock_cooldown_until = 0.0
            next_jump_at = 0.0
            next_skill_at = 0.0
            last_round_reset_mono = -10.0
            cs_barrier_hold_until = 0.0
            br_orbit_path_mm = 0.0
            sz_orbit_path_mm = 0.0

            def apply_movement_update(update):
                nonlocal latest_own_fields, first_state_mono, last_state_mono
                nonlocal latest_state_ticket, progress_watchdog, movement_start_at, last_tick, next_tick
                nonlocal plane_started_mono, plane_min_center_dist, mid_plane_eject_at, mid_plane_ejected, plane_exited, was_airborne
                nonlocal touched_down, touchdown_settle_ticks, prev_srv_small_locked, touchdown_stable_y, touchdown_stable_ps, touchdown_stable_since, next_skill_at, next_jump_at, jump_state
                nonlocal recovery_jump_pending, reconcile_walk_until, reconcile_stand_secs, reconcile_idle_cap_until, recovery_idle_until, lock_stand_until, srv_last_move_mono, hard_lock_cooldown_until, eject_3582_sent, last_round_reset_mono, cs_barrier_hold_until
                nonlocal skydive_eject_mono, chute_ramp_idx, land_pose10_sent, br_orbit_path_mm, sz_orbit_path_mm, eject_unfollow_sent, eject_402_sent, eject_582_sent_at, eject_582_attempts
                kind = update[0]
                if kind == "identity":
                    brain.set_identity(update[1])
                    return
                if kind == "eject_auth":
                    eject_3582_sent = True
                    mid_plane_ejected = True
                    return
                if kind == "plane_start":
                    was_airborne = True
                    record_move_state_log("battle start received; awaiting plane cruise altitude")
                    return
                if kind == "server_time":
                    brain.server_tick = int(update[1])
                    brain.server_tick_at = float(update[2])
                    return
                if kind == "players":
                    _kind, players, roster_snapshot, observed_at = update
                    brain.update_enemy_snapshot(players, roster_snapshot, observed_at)
                    return
                if kind == "round_reset":
                    mono = float(update[1]) if len(update) > 1 else time.monotonic()
                    if mono - last_round_reset_mono < 3.5:
                        return
                    last_round_reset_mono = mono
                    brain.zone_goal = None
                    brain.zone_goal_until = 0.0
                    brain.force_roam_until = 0.0
                    brain.avoid_enemy_until = 0.0
                    brain.zone_flank_until = 0.0
                    brain.zone_sector_shift = 0
                    brain.dead_pids.clear()
                    brain.enemies.clear()
                    brain.enemy_seen_at.clear()
                    brain.enemy_pids.clear()
                    brain.safe_zone_phase = 0
                    brain.clear_safe_zone_shift()
                    brain.homer_drones.clear()
                    brain.homer_cast_pending_until = 0.0
                    brain.homer_last_cast_mono = 0.0
                    brain.homer_cooldown_until = 0.0
                    brain.homer_skill_state = None
                    brain.clear_target()
                    brain.open_trail.clear()
                    brain.clear_obstacle_recovery()
                    if brain.srv_pos is not None:
                        brain.my_pos = brain.srv_pos
                    progress_watchdog = _make_progress_watchdog()
                    jump_state = None
                    recovery_jump_pending = False
                    movement_start_at = max(movement_start_at or mono, mono + 2.5)
                    cs_barrier_hold_until = (mono + 25.0) if cs_mode else 0.0
                    next_skill_at = max(movement_start_at + 1.0, mono + 3.0)
                    progress_watchdog.progress_at = max(movement_start_at, cs_barrier_hold_until if cs_mode else (mono + 11.0))
                    last_tick = max(last_tick or movement_start_at, movement_start_at)
                    next_tick = max(next_tick or movement_start_at, movement_start_at)
                    record_move_state_log("cs round reset; cleared goals & watchdog")
                    return
                if kind == "target":
                    brain.set_target(update[1])
                    return
                if kind == "dead_107":
                    brain.dead_107 = bool(update[1])
                    if not brain.dead_107:
                        movement_was_paused = False
                        movement_recovery_reset = False
                    return
                if kind == "knocked":
                    is_knocked = bool(update[1])
                    if brain.knocked != is_knocked:
                        brain.knocked = is_knocked
                        if is_knocked:
                            jump_state = None
                            recovery_jump_pending = False
                        elif brain.srv_pos is not None:
                            progress_watchdog.anchor = brain.srv_pos
                            progress_watchdog.progress_at = time.monotonic()
                    return
                if kind == "safe_zone":
                    sz = update[1]
                    prev_phase = brain.safe_zone_phase
                    if brain.update_safe_zone(sz):
                        tc = brain.safe_zone_center
                        now_sz = time.monotonic()
                        if cs_mode:
                            if brain.safe_zone_phase == 0 and prev_phase != 0:
                                cs_barrier_hold_until = max(cs_barrier_hold_until, now_sz + 18.0)
                                progress_watchdog.progress_at = max(
                                    progress_watchdog.progress_at or now_sz,
                                    cs_barrier_hold_until,
                                )
                            elif prev_phase == 0 and brain.safe_zone_phase == 1:
                                cs_barrier_hold_until = min(cs_barrier_hold_until or (now_sz + 5.0), now_sz + 5.0)
                                brain.clear_obstacle_recovery()
                                jump_state = None
                                recovery_jump_pending = False
                                progress_watchdog = _make_progress_watchdog()
                                if brain.srv_pos is not None:
                                    brain.my_pos = brain.srv_pos
                                    progress_watchdog.anchor = brain.srv_pos
                                progress_watchdog.progress_at = max(now_sz, cs_barrier_hold_until)
                            elif brain.safe_zone_phase >= 2:
                                cs_barrier_hold_until = 0.0
                                if prev_phase < 2:
                                    brain.clear_obstacle_recovery()
                                    jump_state = None
                                    recovery_jump_pending = False
                                    progress_watchdog = _make_progress_watchdog()
                                    if brain.srv_pos is not None:
                                        brain.my_pos = brain.srv_pos
                                        progress_watchdog.anchor = brain.srv_pos
                                    progress_watchdog.progress_at = now_sz
                        cc = sz.get("cur_center") if isinstance(sz, dict) else None
                        extra_sz = f" cur=({cc[0]},{cc[1]})" if cc and tuple(cc) != tuple(tc) else ""
                        if brain.safe_zone_shift_to is not None:
                            st = brain.safe_zone_shift_to
                            extra_sz += f" shift_to=({st[0]},{st[1]}) glide={brain.safe_zone_shift_duration:.1f}s"
                        record_move_state_log(
                            f"safezone update: phase={brain.safe_zone_phase} "
                            f"center=({tc[0]},{tc[1]}){extra_sz} radius_m={brain.safe_zone_radius_mm / 1000.0:.1f}")
                    return
                if kind == "skill_state":
                    _k, sk_ent, sk_id, sk_st = update
                    if brain.identity_set and int(sk_ent) == int(brain.pid) and int(sk_id) == SKILL_HOMER:
                        st_i = int(sk_st)
                        now_m = time.monotonic()
                        brain.homer_skill_state = st_i
                        if st_i == 4:
                            brain.homer_cast_pending_until = 0.0
                            brain.homer_cooldown_until = 0.0
                            brain.homer_drones.clear()
                            if movement_start_at is not None and next_skill_at > 0.0:
                                next_skill_at = min(next_skill_at, now_m + 0.5)
                        elif st_i != 4:
                            if brain.homer_last_cast_mono <= 0.0:
                                brain.homer_last_cast_mono = now_m
                            if st_i == 1:
                                brain.homer_cast_pending_until = 0.0
                                brain.homer_cooldown_until = now_m + ACTIVE_SKILL_INTERVAL_SECONDS[0]
                                next_skill_at = max(next_skill_at, now_m + movement_rng.uniform(*ACTIVE_SKILL_INTERVAL_SECONDS))
                    return
                if kind == "homer_spawn":
                    _k, drone_oid, owner_pid, target_pid, spawn_mono = update
                    d_oid = int(drone_oid)
                    if brain.identity_set and int(owner_pid) == int(brain.pid) and d_oid not in brain.seen_homer_drones:
                        brain.seen_homer_drones.add(d_oid)
                        brain.homer_cast_pending_until = 0.0
                        brain.homer_last_cast_mono = float(spawn_mono)
                        next_skill_at = max(next_skill_at, float(spawn_mono) + movement_rng.uniform(*ACTIVE_SKILL_INTERVAL_SECONDS))
                        brain.homer_drones[d_oid] = {
                            "target_pid": int(target_pid),
                            "spawn_mono": float(spawn_mono),
                            "expires_mono": float(spawn_mono) + 15.0,
                            "lock_ready": False,
                            "push_sent": False,
                            "next_push_mono": float(spawn_mono) + 3.2,
                        }
                        record_move_state_log(
                            f"homer drone spawned: oid={d_oid} owner={owner_pid} target={target_pid}")
                    return
                if kind == "homer_state":
                    _k, drone_oid, h_state = update
                    d_oid = int(drone_oid)
                    dinfo = brain.homer_drones.get(d_oid)
                    if dinfo is not None:
                        dinfo["lock_ready"] = True
                        if not dinfo.get("push_sent"):
                            dinfo["next_push_mono"] = 0.0
                        record_move_state_log(
                            f"homer drone state: oid={d_oid} state={h_state}")
                        if int(h_state) == 8:
                            cs_session_stats["h8"] += 1
                        if int(h_state) >= 10:
                            brain.homer_drones.pop(d_oid, None)
                    return
                if kind == "loot_add":
                    _k, entries, obs_time = update
                    brain.add_ground_pickups(entries, obs_time)
                    return
                if kind == "loot_del":
                    _k, oid = update
                    brain.remove_ground_pickup(oid)
                    return
                if kind == "loot_ack":
                    _k, ack = update
                    if brain.identity_set and int(ack.get("pid", 0)) == int(brain.pid):
                        io_id = int(ack.get("item_oid", 0))
                        iid = int(ack.get("item_id", 0))
                        cnt = int(ack.get("count", 0))
                        err = int(ack.get("err", 0))
                        was_ground = (io_id in brain.ground_pickups) or (io_id in brain.requested_pickups)
                        brain.remove_ground_pickup(io_id)
                        if ack.get("ok") or err == 0:
                            brain.inventory[io_id] = {"item_id": iid, "count": cnt}
                            if iid in _PISTOL_IDS and int(ack.get("extra1", 0)) > 0:
                                brain.weapon_clips.setdefault(io_id, int(ack.get("extra1", 0)))
                            if was_ground:
                                brain.ground_loot_picked += 1
                        record_move_state_log(
                            f"loot ack: cmd=111 pid={brain.pid} oid={io_id} item={iid} cnt={cnt} "
                            f"op={ack.get('op')} err={err} ok={ack.get('ok')} ground={was_ground} inv={len(brain.inventory)}")
                    return
                if kind == "equip_ack":
                    _k, eq = update
                    if brain.identity_set and int(eq.get("pid", 0)) == int(brain.pid):
                        slot = int(eq.get("slot", 0))
                        io_id = int(eq.get("item_oid", 0))
                        iid = int(eq.get("item_id", 0))
                        mag_hint = int(eq.get("u32_5", 0))
                        if io_id <= 0 or iid <= 0:
                            brain.weapons.pop(slot, None)
                            if brain.active_weapon_slot == slot:
                                brain.active_weapon_slot = None
                                brain.active_weapon_oid = 0
                                brain.active_weapon_id = 0
                        else:
                            brain.weapons[slot] = {
                                "prev_oid": int(eq.get("prev_oid", 0)),
                                "item_oid": io_id,
                                "item_id": iid,
                                "mag_size": mag_hint,
                            }
                            if mag_hint > 0:
                                brain.weapon_max_clips[io_id] = mag_hint
                                brain.weapon_clips.setdefault(io_id, mag_hint)
                            if io_id == brain.active_weapon_oid and mag_hint > 0:
                                brain.clip_ammo = mag_hint
                        record_move_state_log(
                            f"equip ack: cmd=121 slot={slot} oid={io_id} item={iid} mag={mag_hint} prev={eq.get('prev_oid')}")
                    return
                if kind == "player_dead":
                    _k, vpid, apid = update
                    brain.mark_dead_pid(vpid)
                    return
                if kind != "position":
                    return
                _kind, position, own_fields, state_mono, state_ticket = update
                if not life.gate.valid(state_ticket):
                    return
                if state_ticket != latest_state_ticket:
                    # Never interpret the inactive interval as an obstacle or
                    # reuse a pre-death planner position on revival.
                    progress_watchdog = _make_progress_watchdog()
                    if cs_mode and cs_barrier_hold_until > state_mono:
                        progress_watchdog.anchor = position
                        progress_watchdog.progress_at = cs_barrier_hold_until
                latest_state_ticket = state_ticket
                prev_state_mono = last_state_mono
                if first_state_mono is None:
                    first_state_mono = state_mono
                last_state_mono = state_mono
                if prev_state_mono is not None and (state_mono - prev_state_mono) >= 4.0 and touched_down and not cs_mode and brain.br_escape_goal is None:
                    progress_watchdog.anchor = position
                    progress_watchdog.progress_at = state_mono
                if own_fields is not None:
                    latest_own_fields = own_fields
                ps_revive = own_fields.get("physx_state") if own_fields else None
                if (touched_down and not cs_mode
                        and position[1] >= PLANE_ALTITUDE_MIN_CM
                        and ps_revive in (2, 3, 4)):
                    touched_down = False
                    touchdown_settle_ticks = 0
                    prev_srv_small_locked = False
                    was_airborne = True
                    skydive_eject_mono = None
                    chute_ramp_idx = 0
                    land_pose10_sent = False
                    jump_state = None
                    recovery_jump_pending = False
                    reconcile_walk_until = 0.0
                    reconcile_stand_secs = 0.0
                    reconcile_idle_cap_until = 0.0
                    recovery_idle_until = 0.0
                    lock_stand_until = 0.0
                    srv_last_move_mono = 0.0
                    hard_lock_cooldown_until = 0.0
                    brain.my_pos = position
                    brain.clear_obstacle_recovery()
                    if position[1] >= PLANE_CRUISE_MIN_CM:
                        plane_started_mono = None
                        plane_min_center_dist = None
                        mid_plane_eject_at = None
                        mid_plane_ejected = False
                        plane_exited = False
                        eject_3582_sent = False
                        eject_unfollow_sent = False
                        eject_402_sent = False
                        eject_582_sent_at = None
                        eject_582_attempts = 0
                    else:
                        plane_exited = True
                        mid_plane_ejected = True
                        movement_start_at = state_mono + 25.0
                    record_move_state_log(f"br revival airborne detected (y={position[1]}, ps={ps_revive}); resetting skydive")
                if position[1] >= PLANE_CRUISE_MIN_CM:
                    was_airborne = True
                    map_cx, map_cz = brain.safe_zone_center if brain.safe_zone_center is not None else (544000, 4000)
                    d_plane_ctr = math.hypot(position[0] - map_cx, position[2] - map_cz)
                    if plane_min_center_dist is None or d_plane_ctr < plane_min_center_dist:
                        plane_min_center_dist = d_plane_ctr
                    if plane_started_mono is None:
                        plane_started_mono = state_mono
                        delay_s = movement_rng.uniform(*MID_PLANE_JUMP_DELAY_SECONDS)
                        mid_plane_eject_at = state_mono + delay_s
                        if movement_start_at is None or movement_start_at < state_mono + 55.0:
                            movement_start_at = state_mono + 55.0
                        record_move_state_log(
                            f"plane altitude detected (y={position[1]}); mid-plane eject scheduled in {delay_s:.1f}s")
                elif not was_airborne and cs_mode and not touched_down and position[1] < PLANE_CRUISE_MIN_CM:
                    ps_now = own_fields.get("physx_state") if own_fields else None
                    touched_down = True
                    brain.spawn_ground_pos = position
                    brain.clear_obstacle_recovery()
                    if movement_start_at is None:
                        movement_start_at = state_mono + movement_rng.uniform(0.3, 0.8)
                    cs_barrier_hold_until = max(cs_barrier_hold_until, state_mono + 22.0) if cs_mode else 0.0
                    progress_watchdog = _make_progress_watchdog()
                    progress_watchdog.anchor = position
                    progress_watchdog.progress_at = max(movement_start_at, cs_barrier_hold_until if cs_mode else (state_mono + 11.0))
                    last_tick = max(last_tick or movement_start_at, movement_start_at)
                    next_tick = max(next_tick or movement_start_at, movement_start_at)
                    next_jump_at = max(state_mono + movement_rng.uniform(4.0, 9.0), movement_start_at + 1.0)
                    next_skill_at = max(state_mono + movement_rng.uniform(*ACTIVE_SKILL_INITIAL_DELAY_SECONDS), movement_start_at + 0.5)
                    brain.combat_enabled_mono = max(state_mono + COMBAT_INITIAL_DELAY_SECONDS, movement_start_at + 0.5)
                    record_move_state_log(f"cs ground spawn detected (y={position[1]}, ps={ps_now}); starting ground movement")
                elif was_airborne and position[1] < PLANE_CRUISE_MIN_CM:
                    if not plane_exited:
                        plane_exited = True
                        mid_plane_ejected = True
                        ground_delay = movement_rng.uniform(32.0, 40.0)
                        if movement_start_at is None or movement_start_at < state_mono + ground_delay:
                            movement_start_at = state_mono + ground_delay
                        record_move_state_log(f"plane exit detected (y={position[1]})")
                    if not touched_down and position[1] < 200000:
                        ps_now = own_fields.get("physx_state") if own_fields else None
                        is_air_ps = ps_now in (1, 2, 3, 4)
                        elapsed_plane = (state_mono - plane_started_mono) if plane_started_mono is not None else 999.0
                        instant_cand = (
                            ps_now == 0 and position[1] < 200000 and (mid_plane_ejected or elapsed_plane >= 18.0)
                        )
                        low_stable = (not is_air_ps) and position[1] < 180000
                        stable_hit = False
                        if instant_cand or low_stable:
                            tol_y = 120
                            hold_y = 0.35 if instant_cand else 0.8
                            if (touchdown_stable_y is None
                                    or touchdown_stable_ps != ps_now
                                    or abs(position[1] - touchdown_stable_y) > tol_y):
                                touchdown_stable_y = position[1]
                                touchdown_stable_ps = ps_now
                                touchdown_stable_since = state_mono
                            elif state_mono - touchdown_stable_since >= hold_y:
                                stable_hit = True
                        else:
                            touchdown_stable_y = None
                            touchdown_stable_ps = None
                            touchdown_stable_since = None
                        if stable_hit:
                            touched_down = True
                            touchdown_settle_ticks = 3
                            brain.my_pos = position
                            brain.spawn_ground_pos = position
                            brain.clear_obstacle_recovery()
                            touch_delay = movement_rng.uniform(0.15, 0.30)
                            movement_start_at = state_mono + touch_delay
                            brain._recovery_slow_until = 0.0
                            brain._recovery_slow_scale = 1.0
                            progress_watchdog = _make_progress_watchdog()
                            progress_watchdog.anchor = position
                            progress_watchdog.progress_at = movement_start_at
                            last_tick = movement_start_at
                            next_tick = movement_start_at
                            next_jump_at = max(
                                state_mono + movement_rng.uniform(3.0, 8.0),
                                movement_start_at + 1.0,
                            )
                            next_skill_at = max(
                                state_mono + movement_rng.uniform(*ACTIVE_SKILL_INITIAL_DELAY_SECONDS),
                                movement_start_at + 0.5,
                            )
                            brain.combat_enabled_mono = max(
                                state_mono + COMBAT_INITIAL_DELAY_SECONDS,
                                movement_start_at + 0.5,
                            )
                            record_move_state_log(
                                f"touchdown detected (y={position[1]}, ps={ps_now}); starting ground movement")
                was_small_locked = prev_srv_small_locked
                srv_pose_now_rx = int(own_fields.get("srv_pose", 0) or 0) if own_fields is not None else 0
                srv_small_locked = (
                    own_fields is not None
                    and srv_pose_now_rx == 2
                    and abs(int(own_fields.get("srv_fwd_x", 99))) <= 3
                    and abs(int(own_fields.get("srv_fwd_y", 99))) <= 3
                    and abs(int(own_fields.get("srv_fwd_z", 99))) <= 3
                )
                prev_srv_small_locked = srv_small_locked
                if brain.knocked:
                    progress_watchdog.anchor = position
                    progress_watchdog.progress_at = state_mono
                elif cs_mode and brain.safe_zone_phase <= 1 and state_mono < cs_barrier_hold_until:
                    # Buy-phase spawn barrier is still up; wait without pre-locking obstacle sweeps.
                    progress_watchdog.anchor = position
                    progress_watchdog.progress_at = cs_barrier_hold_until
                elif (not was_intentionally_idle
                        and (not was_airborne or touched_down)
                        and jump_state is None
                        and movement_start_at is not None and state_mono >= movement_start_at):
                    in_sz_orbit = (
                        brain.safe_zone_center is not None
                        and brain.safe_zone_phase >= 1
                        and not brain.br_land_orbit
                        and math.hypot(position[0] - brain.safe_zone_center[0], position[2] - brain.safe_zone_center[1]) <= (brain._safe_zone_orbit_bounds()[1] + 1500.0)
                    )
                    if in_sz_orbit and brain.srv_pos is not None:
                        sz_delta_mm = math.hypot(
                            position[0] - brain.srv_pos[0], position[2] - brain.srv_pos[2]
                        )
                        if sz_delta_mm >= 80.0:
                            sz_orbit_path_mm += sz_delta_mm
                            if sz_orbit_path_mm >= 900.0:
                                sz_orbit_path_mm = 0.0
                                progress_watchdog.anchor = position
                                progress_watchdog.progress_at = state_mono
                                progress_watchdog.recovery_attempts = 0
                                brain.clear_obstacle_recovery()
                    else:
                        sz_orbit_path_mm = 0.0
                    if brain.br_land_orbit and brain.srv_pos is not None:
                        srv_delta_mm = math.hypot(
                            position[0] - brain.srv_pos[0], position[2] - brain.srv_pos[2]
                        )
                        if brain.br_escape_goal is None:
                            if srv_delta_mm >= 80.0:
                                br_orbit_path_mm += srv_delta_mm
                            if br_orbit_path_mm >= 900.0:
                                br_orbit_path_mm = 0.0
                                progress_watchdog.anchor = position
                                progress_watchdog.progress_at = state_mono
                                progress_watchdog.recovery_attempts = 0
                                brain.clear_obstacle_recovery()
                        elif srv_delta_mm >= 120.0:
                            br_orbit_path_mm += srv_delta_mm
                            if br_orbit_path_mm >= 1400.0:
                                br_orbit_path_mm = 0.0
                                progress_watchdog.anchor = position
                                progress_watchdog.progress_at = state_mono
                                progress_watchdog.recovery_attempts = 0
                    prev_pos_for_move = brain.srv_pos
                    srv_delta_check = (
                        math.hypot(position[0] - prev_pos_for_move[0], position[2] - prev_pos_for_move[2])
                        if prev_pos_for_move is not None else 999.0
                    )
                    if srv_delta_check >= 80.0 or srv_last_move_mono <= 0.0:
                        srv_last_move_mono = state_mono
                        if srv_delta_check >= 80.0:
                            brain._hard_lock_last_pos = None
                        if (srv_delta_check >= 300.0
                                and progress_watchdog.recovery_attempts > 0):
                            if brain.br_land_orbit and brain.br_escape_goal is None:
                                brain.spawn_ground_pos = position
                            if progress_watchdog.progress_at is not None:
                                progress_watchdog.progress_at = max(progress_watchdog.progress_at, state_mono)
                            if lock_stand_until > 0.0 or recovery_idle_until > 0.0:
                                lock_stand_until = 0.0
                                reconcile_idle_cap_until = 0.0
                                recovery_idle_until = 0.0
                                brain._force_full_stand = False
                                brain.my_pos = position
                    cur_drift_now = (
                        math.hypot(brain.my_pos[0] - position[0], brain.my_pos[2] - position[2])
                        if brain.my_pos is not None else 0.0
                    )
                    def _trigger_small_lock_stand(force_snap=False):
                        nonlocal reconcile_walk_until, reconcile_stand_secs, recovery_idle_until, lock_stand_until, reconcile_idle_cap_until
                        brain._allow_small_stand = True
                        if force_snap or cur_drift_now <= 450.0:
                            # Empirical wire trace: short pose=0, vel=0 at srv_pos (no pose=2 walk-back)
                            # clears srv_pose==2 server velocity locks cleanly without triggering AFK timers.
                            brain.my_pos = position
                            reconcile_walk_until = 0.0
                            reconcile_stand_secs = 0.0
                            recovery_idle_until = 0.0
                            lock_stand_until = max(lock_stand_until, state_mono + 1.65)
                            reconcile_idle_cap_until = max(reconcile_idle_cap_until, state_mono + 2.25)
                        else:
                            reconcile_walk_until = max(reconcile_walk_until, state_mono + 1.8)
                            reconcile_stand_secs = max(reconcile_stand_secs, 1.65)

                    def _schedule_reconcile(stand_secs, allow_small_stand=True, force_snap=False):
                        nonlocal reconcile_walk_until, reconcile_stand_secs, reconcile_idle_cap_until, recovery_idle_until
                        brain._allow_small_stand = bool(allow_small_stand)
                        if (srv_small_locked or (not brain.br_land_orbit and srv_pose_now_rx == 2) or force_snap) and allow_small_stand:
                            _trigger_small_lock_stand(force_snap=force_snap or cur_drift_now > 450.0)
                            return
                        if force_snap and cur_drift_now > 450.0:
                            brain.my_pos = position
                            reconcile_walk_until = 0.0
                            reconcile_stand_secs = 0.0
                            recovery_idle_until = max(recovery_idle_until, state_mono + float(stand_secs))
                            reconcile_idle_cap_until = max(reconcile_idle_cap_until, state_mono + float(stand_secs))
                            return
                        if state_mono < recovery_idle_until and cur_drift_now <= 450.0:
                            recovery_idle_until = max(recovery_idle_until, state_mono + float(stand_secs))
                            reconcile_idle_cap_until = max(reconcile_idle_cap_until, state_mono + float(stand_secs))
                            return
                        reconcile_walk_until = max(reconcile_walk_until, state_mono + 2.5)
                        reconcile_stand_secs = max(reconcile_stand_secs, float(stand_secs))

                    if (srv_small_locked
                            and state_mono - srv_last_move_mono >= 0.85
                            and state_mono >= hard_lock_cooldown_until
                            and progress_watchdog.recovery_attempts == 0
                            and reconcile_walk_until <= 0.0 and lock_stand_until <= 0.0
                            and getattr(brain, "_hard_lock_last_pos", None) != position):
                        hard_lock_cooldown_until = state_mono + 24.0
                        brain._hard_lock_last_pos = position
                        brain._force_full_stand = True
                        if progress_watchdog.progress_at is not None:
                            progress_watchdog.progress_at = max(progress_watchdog.progress_at, state_mono + 1.5)
                        _trigger_small_lock_stand(force_snap=True)
                        recovery_jump_pending = False
                    if state_mono < lock_stand_until or state_mono < reconcile_walk_until or state_mono < recovery_idle_until:
                        obs_stalled = False
                    else:
                        obs_stalled = progress_watchdog.observe(position, state_mono)
                    if progress_watchdog.recovery_attempts == 0:
                        brain.clear_obstacle_recovery(keep_flank=True)
                        if (cs_mode and brain.safe_zone_phase >= 1
                                and not brain.knocked and not brain.dead_107
                                and not (brain.safe_zone_phase <= 1 and state_mono < cs_barrier_hold_until)):
                            if not brain.open_trail or math.hypot(
                                    position[0] - brain.open_trail[-1][0],
                                    position[2] - brain.open_trail[-1][2]) >= 2000.0:
                                brain.open_trail.append(position)
                                if len(brain.open_trail) > 16:
                                    del brain.open_trail[0]
                    if obs_stalled:
                        br_orbit_path_mm = 0.0
                        sz_orbit_path_mm = 0.0
                        recovery_attempt = progress_watchdog.recovery_attempts
                        mx_now = brain.my_pos[0] if brain.my_pos else position[0]
                        mz_now = brain.my_pos[2] if brain.my_pos else position[2]
                        drift_diag = math.hypot(mx_now - position[0], mz_now - position[2])
                        ps_now = own_fields.get("physx_state") if own_fields else None
                        srv_pose_i = int(own_fields.get("srv_pose", 0)) if own_fields is not None else 0
                        # Only perform a brief velocity-lock clear on true small_locked with cooldown;
                        # never freeze for 4.85s just because normal running srv_pose == 2.
                        srv_frozen_now = bool(
                            srv_small_locked
                            and (state_mono - srv_last_move_mono >= 0.85)
                            and state_mono >= hard_lock_cooldown_until
                        )
                        m5 = recovery_attempt % 5
                        jump_turn = (
                            (recovery_attempt >= 2 and (recovery_attempt % 2 == 0))
                            if brain.br_land_orbit
                            else (
                                (recovery_attempt >= 4 and (recovery_attempt % 4 == 0) and not srv_frozen_now)
                                if cs_mode
                                else (recovery_attempt >= 6 and (recovery_attempt % 6 == 0) and not srv_frozen_now)
                            )
                        )
                        tight_turn = (recovery_attempt >= 3 and m5 == 3)
                        med_turn = (recovery_attempt >= 2 and m5 == 2)
                        stand_reset_turn = False
                        want_stand = bool(srv_frozen_now)
                        idle_hold = 1.65 if srv_frozen_now else 0.0
                        if srv_frozen_now:
                            hard_lock_cooldown_until = state_mono + 24.0
                        brain._force_full_stand = bool(want_stand)
                        if want_stand and progress_watchdog.progress_at is not None:
                            progress_watchdog.progress_at = max(
                                progress_watchdog.progress_at,
                                state_mono + idle_hold,
                            )
                        brain._pending_recovery_jump_cap = False
                        brain._pending_settle_window = False
                        brain._recovery_settle_until = 0.0
                        if brain.br_land_orbit:
                            brain._pending_recovery_slow_s = 0.0
                            brain._pending_recovery_slow_scale = 0.80
                        elif tight_turn:
                            brain._pending_recovery_slow_s = 6.0
                            brain._pending_recovery_slow_scale = 0.65
                        elif med_turn:
                            brain._pending_recovery_slow_s = 6.0
                            brain._pending_recovery_slow_scale = 0.78
                        elif stand_reset_turn:
                            brain._pending_recovery_slow_s = 6.0
                            brain._pending_recovery_slow_scale = 0.90
                        elif want_stand and recovery_attempt >= 2:
                            brain._pending_recovery_slow_s = 4.5
                            brain._pending_recovery_slow_scale = 0.75
                        else:
                            brain._pending_recovery_slow_s = 0.0
                            brain._pending_recovery_slow_scale = 0.80
                        brain._recovery_slow_until = 0.0
                        if brain.br_land_orbit:
                            brain.land_orbit_dir *= -1.0
                            brain._stall_orbit_active = False
                            brain._stall_tang_sign = None
                            if drift_diag > 900.0 or recovery_attempt >= 2:
                                # Re-anchor my_pos to srv_pos so every spoke tests inside the server's valid radius.
                                brain.my_pos = position
                                brain.spawn_ground_pos = position
                            if recovery_attempt >= 2:
                                if brain.blocked_ang_anchor is None:
                                    brain.blocked_ang_anchor = math.pi * 0.5 - math.radians(float(brain.yaw or 0.0))
                                esc_cycle = (
                                    45.0, -45.0, 90.0, -90.0, 135.0, -135.0, 180.0,
                                    22.5, -22.5, 67.5, -67.5, 112.5, -112.5, 157.5, -157.5, 0.0,
                                )
                                sweep_deg = esc_cycle[(recovery_attempt - 2) % len(esc_cycle)]
                                esc_ang = brain.blocked_ang_anchor + math.radians(sweep_deg)
                                brain.br_escape_origin = position
                                brain.br_escape_ang = esc_ang
                                brain.br_escape_goal = (
                                    int(round(position[0] + math.cos(esc_ang) * 16000.0)),
                                    position[1],
                                    int(round(position[2] + math.sin(esc_ang) * 16000.0)),
                                )
                                if want_stand:
                                    brain.br_escape_until = time.time() + idle_hold + 6.0
                                    _schedule_reconcile(idle_hold, allow_small_stand=True, force_snap=True)
                                else:
                                    brain.br_escape_until = time.time() + 6.0
                                    reconcile_walk_until = 0.0
                                    reconcile_stand_secs = 0.0
                                    recovery_idle_until = 0.0
                                    lock_stand_until = 0.0
                                    reconcile_idle_cap_until = 0.0
                                    brain._force_full_stand = False
                                recovery_jump_pending = jump_turn if cs_mode else ((recovery_attempt % 2 == 0) or jump_turn)
                                strategy = f"br-orbit-escape-{recovery_attempt}({sweep_deg:+.0f}deg)"
                            else:
                                brain.br_escape_goal = None
                                brain.br_escape_until = 0.0
                                brain.br_escape_origin = None
                                brain.spawn_ground_pos = position
                                if srv_small_locked:
                                    _schedule_reconcile(idle_hold, allow_small_stand=True, force_snap=True)
                                else:
                                    reconcile_walk_until = 0.0
                                    reconcile_stand_secs = 0.0
                                    recovery_idle_until = 0.0
                                    lock_stand_until = 0.0
                                    reconcile_idle_cap_until = 0.0
                                    brain._force_full_stand = False
                                strategy = f"br-orbit-flip-{recovery_attempt}"
                        elif (ENABLE_ZONE_FOLLOW and brain.safe_zone_center is not None and brain.safe_zone_phase >= 1) or (ENABLE_ENEMY_ORBIT and (cs_mode or ENABLE_ZONE_FOLLOW)):
                            # Re-anchor my_pos to srv_pos so corner bypass steps start from server position, not wall ghost.
                            brain.my_pos = position
                            sign = brain.recovery_sweep_dir
                            if cs_mode and recovery_attempt >= 3 and brain.safe_zone_phase >= 2 and not brain.knocked:
                                _CS_OBS_MEMORY.record(position[0], position[1], position[2], recovery_attempt)
                                # Lock backtrack anchor ONCE at attempt 3 so subsequent attempts never spin with brain.yaw.
                                if brain.blocked_ang_anchor is None:
                                    bp = None
                                    for cand_bp in reversed(brain.open_trail):
                                        d_bp = math.hypot(cand_bp[0] - position[0], cand_bp[2] - position[2])
                                        if 3000.0 <= d_bp <= 18000.0:
                                            bp = cand_bp
                                            break
                                    if bp is not None:
                                        brain.blocked_ang_anchor = math.atan2(bp[2] - position[2], bp[0] - position[0])
                                    else:
                                        fwd_ang = math.pi * 0.5 - math.radians(float(brain.yaw or 0.0))
                                        brain.blocked_ang_anchor = fwd_ang + math.pi
                                back_ang = brain.blocked_ang_anchor
                                if recovery_attempt == 3:
                                    # Attempt 3: walk straight back onto the open breadcrumb trail with ps=1.
                                    side_deg = 0.0
                                    side_sign = 1.0
                                    ex = position[0] + math.cos(back_ang) * 11000.0
                                    ez = position[2] + math.sin(back_ang) * 11000.0
                                else:
                                    # Hold each sidestep direction across 2 consecutive attempts (~9s) before flipping.
                                    block = (recovery_attempt - 4) // 2
                                    side_sign = sign * (1.0 if (block % 2 == 0) else -1.0)
                                    side_deg = (90.0, 90.0, 125.0, 125.0, 55.0, 55.0)[block % 6]
                                    side_ang = back_ang + side_sign * math.radians(side_deg)
                                    ex = position[0] + math.cos(back_ang) * 5500.0 + math.cos(side_ang) * 10500.0
                                    ez = position[2] + math.sin(back_ang) * 5500.0 + math.sin(side_ang) * 10500.0
                                if brain.safe_zone_center is not None:
                                    sz_cx, sz_cz = brain.safe_zone_center
                                    sz_lim = max(3000.0, float(brain.safe_zone_radius_mm or 18000.0) - 2200.0)
                                    ed_sz = math.hypot(ex - sz_cx, ez - sz_cz)
                                    if ed_sz > sz_lim and ed_sz > 1.0:
                                        ex = sz_cx + (ex - sz_cx) * (sz_lim / ed_sz)
                                        ez = sz_cz + (ez - sz_cz) * (sz_lim / ed_sz)
                                brain.cs_escape_goal = (int(round(ex)), position[1], int(round(ez)))
                                brain.cs_escape_until = time.time() + 7.5
                                brain.cs_escape_ps = (recovery_attempt % 3 == 0)
                                brain.zone_flank_until = 0.0
                                brain.zone_flank_rad = 0.0
                                reconcile_walk_until = 0.0
                                reconcile_stand_secs = 0.0
                                recovery_idle_until = 0.0
                                lock_stand_until = 0.0
                                reconcile_idle_cap_until = 0.0
                                brain._force_full_stand = False
                                recovery_jump_pending = (not brain.cs_escape_ps and recovery_attempt >= 5 and (recovery_attempt % 2 == 1))
                                strategy = f"cs-backtrack-{'ps1' if brain.cs_escape_ps else 'ps0'}(side={side_sign * side_deg:+.0f}deg)"
                            else:
                                # Probe forward-glancing edges (+/-35, +/-70) first, then deep reverse (+/-140, 180) cleanly.
                                cycle_deg = (
                                    35.0, -35.0, 70.0, -70.0, 140.0, -140.0, 180.0,
                                    105.0, -105.0, 20.0, -20.0, 52.0, -52.0, 88.0, -88.0, 125.0, 0.0,
                                )
                                flank_deg = sign * cycle_deg[(recovery_attempt - 1) % len(cycle_deg)]
                                brain.zone_flank_rad = math.radians(flank_deg)
                                brain.zone_flank_world_ang = None
                                flank_hold = (
                                    max(8.0, progress_watchdog.cooldown + 3.0)
                                    + (2.5 if recovery_attempt >= 3 else 0.0)
                                    + (2.0 if want_stand else 0.0)
                                )
                                brain.zone_flank_until = time.time() + flank_hold
                                if srv_frozen_now:
                                    _schedule_reconcile(idle_hold, allow_small_stand=True, force_snap=True)
                                elif stand_reset_turn:
                                    reconcile_walk_until = 0.0
                                    reconcile_stand_secs = 0.0
                                    lock_stand_until = 0.0
                                    recovery_idle_until = max(recovery_idle_until, state_mono + idle_hold)
                                    reconcile_idle_cap_until = max(reconcile_idle_cap_until, state_mono + idle_hold)
                                else:
                                    reconcile_walk_until = 0.0
                                    reconcile_stand_secs = 0.0
                                    recovery_idle_until = 0.0
                                    lock_stand_until = 0.0
                                    reconcile_idle_cap_until = 0.0
                                    brain._force_full_stand = False
                                recovery_jump_pending = jump_turn if cs_mode else ((recovery_attempt % 2 == 0) or jump_turn)
                                strategy = f"zone-sweep-{flank_deg:+.0f}deg"
                        else:
                            brain.begin_forced_roam(
                                time.time(), obstacle_recovery=True,
                                recovery_attempt=recovery_attempt)
                            if recovery_attempt >= 2:
                                brain.zone_sector_shift = (brain.zone_sector_shift + 1) % 4
                                brain.zone_goal = None
                                brain.zone_goal_until = 0.0
                            if want_stand:
                                _schedule_reconcile(idle_hold, allow_small_stand=True, force_snap=True)
                            else:
                                reconcile_walk_until = 0.0
                                reconcile_stand_secs = 0.0
                                recovery_idle_until = 0.0
                                lock_stand_until = 0.0
                                reconcile_idle_cap_until = 0.0
                                brain._force_full_stand = False
                            recovery_jump_pending = jump_turn
                            strategy = (
                                "reverse-out" if recovery_attempt == 3
                                else ("opposite-turn" if recovery_attempt == 2
                                      else ("wide-turn" if recovery_attempt >= 4 else "sidestep-turn"))
                            )
                        cs_session_stats["obs"] += 1
                        if recovery_attempt > cs_session_stats["max_att"]:
                            cs_session_stats["max_att"] = recovery_attempt
                        record_move_state_log(
                            f"obstacle recovery attempt={recovery_attempt} strategy={strategy} "
                            f"srv=({position[0]},{position[1]},{position[2]}) my=({mx_now},{mz_now}) "
                            f"drift={drift_diag:.0f} yaw={brain.yaw:.0f} ps={ps_now} pose={srv_pose_i} pt={int(ENABLE_PASSTHROUGH_MOVE)}; "
                            f"no {MOVEMENT_NO_PROGRESS_RECOVERY_SECONDS:g}s horizontal progress")
                prev_srv_pos = brain.srv_pos
                brain.srv_pos = position
                if brain.my_pos is None:
                    brain.my_pos = position
                elif not touched_down:
                    if was_airborne and (mid_plane_ejected or plane_exited) and position[1] < 345000:
                        if (abs(brain.my_pos[1] - position[1]) > 18000
                                or math.hypot(brain.my_pos[0] - position[0], brain.my_pos[2] - position[2]) > 12000.0):
                            brain.my_pos = position
                        elif position[1] < brain.my_pos[1]:
                            brain.my_pos = (brain.my_pos[0], position[1], brain.my_pos[2])
                    else:
                        brain.my_pos = position
                else:
                    drift_xz = math.hypot(brain.my_pos[0] - position[0], brain.my_pos[2] - position[2])
                    srv_step = (
                        math.hypot(position[0] - prev_srv_pos[0], position[2] - prev_srv_pos[2])
                        if prev_srv_pos is not None else drift_xz
                    )
                    if prev_srv_pos is not None:
                        step_srv_now = math.hypot(position[0] - prev_srv_pos[0], position[2] - prev_srv_pos[2])
                        brain._srv_travel_mm = getattr(brain, "_srv_travel_mm", 0.0) + (step_srv_now if step_srv_now < 8000.0 else 0.0)
                        cs_session_stats["srv_trv"] = float(brain._srv_travel_mm)
                    snap_limit_mm = 2200.0
                    if (drift_xz > 12000.0 or srv_step > 12000.0
                            or (brain.br_land_orbit and movement_start_at is not None and state_mono >= movement_start_at and drift_xz > snap_limit_mm)
                            or (not brain.br_land_orbit and ENABLE_PASSTHROUGH_MOVE and drift_xz > snap_limit_mm)
                            or (srv_small_locked and not was_small_locked and drift_xz > 1400.0 and not ENABLE_PASSTHROUGH_MOVE)
                            or (movement_start_at is not None and state_mono < movement_start_at and drift_xz > 1200.0)):
                        brain.my_pos = position
                        if brain.br_land_orbit and brain.br_escape_goal is None and drift_xz > snap_limit_mm:
                            brain.spawn_ground_pos = position
                        if movement_start_at is not None and state_mono < movement_start_at:
                            touchdown_settle_ticks = max(touchdown_settle_ticks, 3)
                        elif (srv_small_locked and state_mono >= hard_lock_cooldown_until
                                and progress_watchdog.recovery_attempts == 0):
                            hard_lock_cooldown_until = state_mono + 24.0
                            brain._force_full_stand = True
                            if progress_watchdog.progress_at is not None:
                                progress_watchdog.progress_at = max(progress_watchdog.progress_at, state_mono + 1.5)
                            lock_stand_until = max(lock_stand_until, state_mono + 1.65)
                            reconcile_idle_cap_until = max(reconcile_idle_cap_until, state_mono + 2.25)
                    elif jump_state is None:
                        brain.my_pos = (brain.my_pos[0], position[1], brain.my_pos[2])

            def drain_movement_updates():
                while movement_updates:
                    apply_movement_update(movement_updates.popleft())

            def position_state_is_stale(now_mono):
                nonlocal last_state_log, movement_was_paused, movement_recovery_reset
                if brain.dead_107:
                    return True
                state_age = (float("inf") if last_state_mono is None
                             else now_mono - last_state_mono)
                rx_age = max(0.0, now_mono - float(watch.last_valid))
                # Keep C2S #2001 uploads flowing while the player is alive and UDP
                # server traffic is still active; blocking uploads at 5s induces 10-55s AFK gaps.
                live_udp_bridge = (
                    state_age <= 75.0 and rx_age <= 15.0
                    and (brain.my_pos is not None or brain.srv_pos is not None)
                )
                if state_age > SELF_STATE_STALE_SECONDS and not live_udp_bridge:
                    if (not movement_was_paused
                            or now_mono - last_state_log >= 30.0):
                        record_move_state_log(f"paused: self-state age={state_age:.1f}s")
                        last_state_log = now_mono
                    if _stale_movement_recovery_due(state_age, movement_recovery_reset):
                        # Stale-state recovery remains separate from the collision
                        # profile bank; never send from the last stale coordinate.
                        brain.begin_forced_roam(time.time())
                        movement_recovery_reset = True
                        record_move_state_log(
                            f"planner reset after {state_age:.1f}s without position; waiting for fresh state")
                    movement_was_paused = True
                    return True
                if movement_was_paused:
                    record_move_state_log("resumed: fresh authoritative self-state")
                movement_was_paused = False
                movement_recovery_reset = False
                return False

            # Identity and authoritative position updates arrive from the asyncio
            # receive loop through this account-local deque.
            while not stop_event.is_set() and first_state_mono is None:
                first_state_evt.clear()
                drain_movement_updates()
                if first_state_mono is not None or stop_event.is_set():
                    break
                try:
                    await asyncio.wait_for(first_state_evt.wait(), timeout=0.25)
                except asyncio.TimeoutError:
                    pass
                drain_movement_updates()
            if stop_event.is_set():
                return

            started_at = startup_mono if startup_mono is not None else time.monotonic()
            movement_start_at = _movement_start_deadline(
                started_at, sleep_ms, first_state_mono,
                position_delay_seconds=session_position_start_delay)
            wait_left = movement_start_at - time.monotonic()
            if wait_left > 0:
                record_move_state_log(f"waiting position/assignment gate {wait_left * 1000.0:.0f}ms")
            last_tick = movement_start_at
            next_tick = (last_tick if movement_send_at_start else
                         last_tick + next_movement_interval(movement_rng, session_movement_interval))
            next_jump_at = movement_start_at + movement_rng.uniform(*JUMP_INTERVAL_SECONDS)
            next_skill_at = movement_start_at + movement_rng.uniform(*ACTIVE_SKILL_INITIAL_DELAY_SECONDS)
            rudp_msg_idx = movement_rng.randint(0, len(_SKILL_MSG_KEYS) - 1)
            skill_sent_count = 0

            while not stop_event.is_set():
                now_mono = time.monotonic()
                timeout = min(0.25, max(0.0, next_tick - now_mono))
                if timeout > 0.0:
                    await asyncio.sleep(timeout)
                else:
                    await asyncio.sleep(0)
                drain_movement_updates()
                if stop_event.is_set():
                    break
                tick_now = time.monotonic()
                def _send_skyfall_step(eid, sky_ticket, *, pre_eject=False):
                    nonlocal last_eject_pos_sent, skydive_eject_mono, chute_ramp_idx, land_pose10_sent
                    if tick_now - last_eject_pos_sent < 0.10:
                        return
                    last_eject_pos_sent = tick_now
                    sky_dt = 0.10
                    cur_ps = latest_own_fields.get("physx_state")
                    sky_fwd_y = None
                    if pre_eject and cur_ps not in (2, 4) and brain.my_pos[1] >= 345000:
                        sky_ps, sky_pose, sky_vy, horiz_cm_s = 4, 0, -550, 0.0
                        target_glide = brain.my_pos
                        advance_pos = False
                    elif cur_ps == 1:
                        # Touchdown recovery lock (~0.9s): pose=10 for 1 tick then pose=0 with tdir=(0,0).
                        sky_ps, sky_vy, horiz_cm_s = 1, 0, 0.0
                        sky_pose = 0 if land_pose10_sent else 10
                        land_pose10_sent = True
                        target_glide = brain.srv_pos if brain.srv_pos is not None else brain.my_pos
                        brain.my_pos = target_glide
                        advance_pos = False
                    elif cur_ps == 0 and not pre_eject and brain.my_pos[1] < 200000:
                        # Already on ground on server while awaiting touchdown stability latch: hold pose=0 cleanly.
                        sky_ps, sky_pose, sky_vy, horiz_cm_s = 0, 0, 0, 0.0
                        target_glide = brain.srv_pos if brain.srv_pos is not None else brain.my_pos
                        brain.my_pos = target_glide
                        advance_pos = False
                    else:
                        if skydive_eject_mono is None:
                            skydive_eject_mono = tick_now
                        land_pose10_sent = False
                        if cur_ps == 2 or brain.my_pos[1] <= 135000:
                            ramp = (-3, -9, -14, -19, -24, -29, -34)
                            sky_fwd_y = ramp[min(chute_ramp_idx, len(ramp) - 1)]
                            chute_ramp_idx += 1
                            sky_ps, sky_pose, sky_vy, horiz_cm_s = 2, 0, -1200, 700.0
                        elif (tick_now - skydive_eject_mono) >= 0.20:
                            sky_ps, sky_pose, sky_vy, horiz_cm_s = 4, 5, -1500, 420.0
                        else:
                            sky_ps, sky_pose, sky_vy, horiz_cm_s = 4, 0, -550, 420.0
                        ctr = brain.safe_zone_center if brain.safe_zone_center is not None else (544000, 4000)
                        dx_c = float(ctr[0] - brain.my_pos[0])
                        dz_c = float(ctr[1] - brain.my_pos[2])
                        if math.hypot(dx_c, dz_c) > 160000.0 or brain.my_pos[1] < 8000:
                            inward_ang = math.atan2(dz_c, dx_c)
                            spread = ((brain.slot_ang % math.pi) - (math.pi * 0.5)) * 0.35
                            ang = inward_ang + spread
                        else:
                            ang = brain.slot_ang
                        dy_mm = int(round(sky_vy * 10.0 * sky_dt))
                        horiz_mm = horiz_cm_s * 10.0 * sky_dt
                        sky_floor_y = (
                            max(-4000, int(brain.srv_pos[1]) - 1500)
                            if (brain.srv_pos is not None and brain.srv_pos[1] < 60000)
                            else -4000
                        )
                        target_glide = (
                            int(brain.my_pos[0] + math.cos(ang) * horiz_mm),
                            max(sky_floor_y, int(brain.my_pos[1] + dy_mm)),
                            int(brain.my_pos[2] + math.sin(ang) * horiz_mm),
                        )
                        brain.yaw = math.degrees(math.atan2(math.cos(ang), math.sin(ang)))
                        advance_pos = True
                    sky_own = dict(latest_own_fields)
                    sky_own["physx_state"] = sky_ps
                    srv_ms = int(max(0.0, tick_now - started_at) * 1000.0)
                    sky_body = _build_position_body(
                        eid, brain.my_pos, target_glide, srv_ms,
                        aim_yaw=brain.yaw, aim_pitch=0.0,
                        speed=int(horiz_cm_s), ping=session_ping,
                        own_fields=sky_own, dt_seconds=sky_dt,
                        skydive_ps=sky_ps, skydive_pose=sky_pose, skydive_vy_cm=sky_vy,
                        skydive_fwd_y=sky_fwd_y,
                    )
                    if _send_position_sync(
                        sock, remote, udp_key_b, nr, eid,
                        brain.my_pos, target_glide, srv_ms,
                        aim_yaw=brain.yaw, aim_pitch=0.0,
                        speed=int(horiz_cm_s), ping=session_ping,
                        own_fields=sky_own, prepared_body=sky_body,
                        gameplay_gate=life.gate, gameplay_ticket=sky_ticket,
                        session_key=session_key_b, xor_nonce=next_xor_nonce(),
                    ) and advance_pos:
                        brain.my_pos = target_glide

                is_stale = position_state_is_stale(tick_now)
                if (not eject_unfollow_sent
                        and latest_own_fields is not None
                        and plane_started_mono is not None
                        and (tick_now - plane_started_mono) >= 1.5
                        and brain.my_pos is not None and brain.my_pos[1] >= 340000):
                    unfollow_ticket = life.gate.ticket()
                    if unfollow_ticket is not None and unfollow_ticket == latest_state_ticket:
                        eject_unfollow_sent = True
                        mkey_u1 = _SKILL_MSG_KEYS[rudp_msg_idx % len(_SKILL_MSG_KEYS)]
                        _send_rudp_command_sync(
                            sock, remote, udp_key_b, ru, mkey_u1,
                            0, CMD_REQUEST_PARACHUTE_LEADER, b"\x81\x80\x80\x08",
                            gameplay_gate=life.gate, gameplay_ticket=unfollow_ticket,
                            send_option=0, session_key=session_key_b, encrypted=False,
                        )
                        rudp_msg_idx += 1
                        mkey_u2 = _SKILL_MSG_KEYS[rudp_msg_idx % len(_SKILL_MSG_KEYS)]
                        _send_rudp_command_sync(
                            sock, remote, udp_key_b, ru, mkey_u2,
                            0, CMD_PARACHUTE_BECOME_FREE, b"\x01",
                            gameplay_gate=life.gate, gameplay_ticket=unfollow_ticket,
                            send_option=0, session_key=session_key_b, encrypted=False,
                        )
                        rudp_msg_idx += 1
                if (not mid_plane_ejected and mid_plane_eject_at is not None
                        and latest_own_fields is not None
                        and brain.my_pos is not None and brain.my_pos[1] >= 340000):
                    slot_self = int(latest_own_fields["slot"])
                    try:
                        squad_slot_list = list(shared_slots)
                    except RuntimeError:
                        squad_slot_list = []
                    is_eject_leader = (slot_self <= min(squad_slot_list)) if squad_slot_list else True
                    leader_max_delay = float(max(MID_PLANE_JUMP_DELAY_SECONDS)) + 2.0
                    elapsed_plane = tick_now - (plane_started_mono or tick_now)
                    eject_ctr = brain.safe_zone_center if brain.safe_zone_center is not None else (544000, 4000)
                    plane_pos_now = brain.srv_pos or brain.my_pos
                    d_plane_now = (
                        math.hypot(plane_pos_now[0] - eject_ctr[0], plane_pos_now[2] - eject_ctr[1])
                        if plane_pos_now is not None else 999999.0
                    )
                    inland_ready = (
                        d_plane_now <= (240000.0 if is_eject_leader else 230000.0)
                        or (plane_min_center_dist is not None
                            and plane_min_center_dist <= 380000.0
                            and d_plane_now > plane_min_center_dist + 18000.0)
                    )
                    # Followers jump slightly before Jump Leader after unfollow (1568+402) so leader never pulls a slave mid-eject.
                    min_plane_s = 13.8 if is_eject_leader else 12.0
                    max_plane_s = min(
                        (leader_max_delay + 3.0) if is_eject_leader else (leader_max_delay + 1.5),
                        22.8 if is_eject_leader else 21.0,
                    )
                    eject_due_ready = (
                        (tick_now >= mid_plane_eject_at and elapsed_plane >= min_plane_s and inland_ready)
                        or elapsed_plane >= max_plane_s
                    )
                    if not eject_due_ready:
                        pass
                    else:
                        eject_ticket = life.gate.ticket()
                        if eject_ticket is not None and eject_ticket == latest_state_ticket:
                            eject_entity_id = (
                                brain.pid if brain.identity_set
                                else ((1 << 24) | slot_self)
                            )
                            if eject_requested_at is None:
                                eject_requested_at = tick_now
                            cur_ps_now = latest_own_fields.get("physx_state")
                            if cur_ps_now in (2, 4):
                                eject_3582_sent = True
                            if not eject_3582_sent:
                                eject_3582_sent = True
                                mkey_e = _SKILL_MSG_KEYS[rudp_msg_idx % len(_SKILL_MSG_KEYS)]
                                oid_e = reliable_outbox.alloc_oid()
                                pay_3582 = _build_switch_physx_state_3582_payload(
                                    eject_entity_id, from_ps=3, to_ps=4,
                                    extra_u16=max(1, brain.server_tick_now(time.time()) & 0x3FF),
                                )
                                if _send_rudp_command_sync(
                                    sock, remote, udp_key_b, ru, mkey_e,
                                    oid_e, CMD_REQUEST_SWITCH_PHYSX_STATE, pay_3582,
                                    gameplay_gate=life.gate, gameplay_ticket=eject_ticket,
                                    session_key=session_key_b, outbox=reliable_outbox,
                                ):
                                    rudp_msg_idx += 1
                                    record_move_state_log(
                                        f"mid-plane eject request sent: cmd=3582 oid={oid_e} entity={eject_entity_id} y={brain.my_pos[1]}")
                            _send_skyfall_step(eject_entity_id, eject_ticket, pre_eject=True)
                            cur_ps = latest_own_fields.get("physx_state")
                            if cur_ps == 4 and not eject_402_sent:
                                eject_402_sent = True
                                mid_plane_ejected = True
                                ground_delay = movement_rng.uniform(24.0, 30.0)
                                movement_start_at = max(movement_start_at or 0.0, tick_now + ground_delay)
                                last_tick = max(last_tick, movement_start_at)
                                next_tick = max(next_tick, movement_start_at + next_movement_interval(movement_rng, session_movement_interval))
                                next_skill_at = movement_start_at + movement_rng.uniform(*ACTIVE_SKILL_INITIAL_DELAY_SECONDS)
                                record_move_state_log(
                                    f"mid-plane skydiving entered: ps=4 entity={eject_entity_id} y={brain.my_pos[1]}")
                            elif cur_ps != 4 and (tick_now - eject_requested_at) >= 4.0:
                                if eject_582_sent_at is None or (tick_now - eject_582_sent_at >= 6.0 and eject_582_attempts < 2):
                                    mkey = _SKILL_MSG_KEYS[rudp_msg_idx % len(_SKILL_MSG_KEYS)]
                                    oid = reliable_outbox.alloc_oid()
                                    payload_582 = _build_enter_sky_falling_payload(
                                        eject_entity_id, brain.my_pos, brain.server_tick_now(time.time()))
                                    if _send_rudp_command_sync(
                                        sock, remote, udp_key_b, ru, mkey,
                                        oid, CMD_ENTER_SKY_FALLING, payload_582,
                                        gameplay_gate=life.gate, gameplay_ticket=eject_ticket,
                                        session_key=session_key_b, outbox=reliable_outbox,
                                    ):
                                        rudp_msg_idx += 1
                                        eject_582_sent_at = tick_now
                                        eject_582_attempts += 1
                                        record_move_state_log(
                                            f"mid-plane fallback eject sent: cmd={CMD_ENTER_SKY_FALLING} oid={oid} entity={eject_entity_id} y={brain.my_pos[1]} attempt={eject_582_attempts}")
                                elif eject_582_attempts >= 2 and (tick_now - eject_582_sent_at) >= 8.0:
                                    mid_plane_ejected = True
                if (was_airborne and not touched_down
                        and (mid_plane_ejected or plane_exited)
                        and latest_own_fields is not None and brain.my_pos is not None
                        and brain.my_pos[1] < 345000):
                    sky_ticket = life.gate.ticket()
                    if sky_ticket is not None and sky_ticket == latest_state_ticket:
                        sky_eid = brain.pid if brain.identity_set else ((1 << 24) | latest_own_fields["slot"])
                        _send_skyfall_step(sky_eid, sky_ticket, pre_eject=False)
                airborne_ps = latest_own_fields.get("physx_state") if latest_own_fields else None
                srv_y_now = brain.srv_pos[1] if brain.srv_pos is not None else 999999
                airborne_ground_ready = (
                    (mid_plane_ejected or plane_exited)
                    and airborne_ps not in (1, 2, 3, 4)
                    and srv_y_now < 180000
                    and plane_started_mono is not None
                    and tick_now >= plane_started_mono + 32.0
                )
                airborne_hold = (
                    was_airborne and not touched_down
                    and not airborne_ground_ready
                    and (plane_started_mono is None or tick_now < plane_started_mono + 65.0
                         or airborne_ps in (1, 2, 3, 4))
                )
                if tick_now < movement_start_at or tick_now < next_tick or airborne_hold:
                    # Never re-enter drain_movement_updates(0.0) without bumping next_tick,
                    # otherwise airborne threads busy-spin 100% CPU and starve the asyncio loop.
                    if tick_now >= next_tick:
                        next_tick = tick_now + 0.08
                    continue
                if (was_airborne and not touched_down
                        and (mid_plane_ejected or plane_exited)
                        and airborne_ps not in (1, 2, 3, 4)
                        and brain.srv_pos is not None and brain.srv_pos[1] < 200000):
                    touched_down = True
                    touchdown_settle_ticks = 3
                    brain.my_pos = brain.srv_pos
                    brain.spawn_ground_pos = brain.srv_pos
                    brain.clear_obstacle_recovery()
                    progress_watchdog = _make_progress_watchdog()
                    progress_watchdog.anchor = brain.srv_pos
                    progress_watchdog.progress_at = tick_now
                    record_move_state_log(f"airborne fallback touchdown latched at srv_y={brain.srv_pos[1]} ps={airborne_ps}")

                elapsed = max(0.0, tick_now - last_tick)
                last_tick = tick_now
                now = time.time()
                try:
                    # Match both the live gate AND the position's epoch. A
                    # revival on the network loop must not authorize an old
                    # movement snapshot still queued on this worker thread.
                    gameplay_ticket = life.gate.ticket()
                    if gameplay_ticket is None or gameplay_ticket != latest_state_ticket:
                        next_tick = time.monotonic() + next_movement_interval(movement_rng, session_movement_interval)
                        continue
                    # Never generate movement without fresh authoritative state and
                    # the last known valid own-field/slot information.
                    if is_stale or brain.my_pos is None or latest_own_fields is None:
                        if not brain.dead_107 and tick_now - last_gate_log >= 15.0:
                            record_move_state_log(
                                f"send blocked: stale={is_stale} position={brain.my_pos is not None} "
                                f"slot_fields={latest_own_fields is not None}")
                            last_gate_log = tick_now
                        next_tick = time.monotonic() + next_movement_interval(movement_rng, session_movement_interval)
                        continue

                    # Normal sampling includes both regular and recovery profiles
                    # from the first movement tick. A detected stall temporarily
                    # favors the recovery-only bank in movement_profile_for().
                    movement_profile = brain.movement_profile_for(now)
                    planned = brain.plan(now)
                    if planned is None:
                        next_tick = time.monotonic() + next_movement_interval(movement_rng, session_movement_interval)
                        continue
                    new_pos, distance, moving = planned
                    if cs_mode and brain.safe_zone_phase <= 1 and tick_now < cs_barrier_hold_until:
                        # Hold still cleanly inside CS spawn until buy barrier opens.
                        stand_p = brain.srv_pos or brain.my_pos
                        if stand_p is not None:
                            brain.my_pos = stand_p
                            new_pos, distance, moving = stand_p, 0.0, False
                    reconciling = False
                    def _plan_reconcile_to_srv(cur_p, srv_p, keep_y=False):
                        rx_dx = srv_p[0] - cur_p[0]
                        rx_dz = srv_p[2] - cur_p[2]
                        rx_dist = math.hypot(rx_dx, rx_dz)
                        tgt_y = cur_p[1] if keep_y else srv_p[1]
                        if rx_dist <= 450.0:
                            return (srv_p[0], tgt_y, srv_p[2]), 0.0, False
                        scale_1s = 5000.0 / rx_dist
                        return (
                            int(round(cur_p[0] + rx_dx * scale_1s)),
                            tgt_y,
                            int(round(cur_p[2] + rx_dz * scale_1s)),
                        ), float(rx_dist), True

                    small_locked_now = (
                        latest_own_fields is not None
                        and int(latest_own_fields.get("srv_pose", 0) or 0) == 2
                        and abs(int(latest_own_fields.get("srv_fwd_x", 99) or 0)) <= 3
                        and abs(int(latest_own_fields.get("srv_fwd_y", 99) or 0)) <= 3
                        and abs(int(latest_own_fields.get("srv_fwd_z", 99) or 0)) <= 3
                    )
                    srv_pose_now = (
                        int(latest_own_fields.get("srv_pose", 0) or 0)
                        if latest_own_fields is not None else 0
                    )
                    if lock_stand_until > 0.0:
                        if ((not small_locked_now and srv_pose_now != 2
                                and not getattr(brain, "_force_full_stand", False)
                                and tick_now >= (lock_stand_until - 1.25))
                                or tick_now >= reconcile_idle_cap_until):
                            lock_stand_until = 0.0
                            reconcile_idle_cap_until = 0.0
                            brain._force_full_stand = False
                        else:
                            cur_p0 = (
                                brain.srv_pos
                                if (brain.srv_pos is not None and brain.my_pos is not None
                                    and math.hypot(brain.my_pos[0] - brain.srv_pos[0], brain.my_pos[2] - brain.srv_pos[2]) <= 450.0)
                                else (brain.my_pos or brain.srv_pos)
                            )
                            if cur_p0 is not None:
                                new_pos, distance, moving = cur_p0, 0.0, False
                                reconciling = True
                    if lock_stand_until <= 0.0 and reconcile_walk_until > 0.0 and brain.srv_pos is not None:
                        cur_p0 = brain.my_pos or brain.srv_pos
                        rx_p, rx_d, rx_mov = _plan_reconcile_to_srv(
                            cur_p0, brain.srv_pos, keep_y=(jump_state is not None)
                        )
                        if (not rx_mov) or tick_now >= reconcile_walk_until:
                            if not rx_mov:
                                brain.my_pos = rx_p
                                new_pos = rx_p
                                distance = 0.0
                                moving = False
                            else:
                                new_pos, distance, moving = cur_p0, 0.0, False
                            reconcile_walk_until = 0.0
                            hold_s = max(0.45, reconcile_stand_secs)
                            reconcile_stand_secs = 0.0
                            allow_stand = getattr(brain, "_allow_small_stand", True)
                            if hold_s >= 1.5 or (small_locked_now and allow_stand):
                                lock_stand_until = max(lock_stand_until, tick_now + max(1.65, hold_s))
                                reconcile_idle_cap_until = max(reconcile_idle_cap_until, tick_now + 2.25)
                            else:
                                recovery_idle_until = max(recovery_idle_until, tick_now + hold_s)
                                reconcile_idle_cap_until = max(reconcile_idle_cap_until, tick_now + hold_s)
                        else:
                            new_pos, distance, moving = rx_p, rx_d, True
                            reconciling = True
                    elif lock_stand_until <= 0.0 and recovery_idle_until > 0.0 and brain.srv_pos is not None:
                        if small_locked_now and getattr(brain, "_allow_small_stand", True):
                            recovery_idle_until = 0.0
                            lock_stand_until = tick_now + 1.65
                            reconcile_idle_cap_until = tick_now + 2.25
                            cur_p0 = brain.my_pos or brain.srv_pos
                            new_pos, distance, moving = cur_p0, 0.0, False
                            reconciling = True
                        elif tick_now < recovery_idle_until:
                            cur_p0 = brain.my_pos or brain.srv_pos
                            rx_p, rx_d, rx_mov = _plan_reconcile_to_srv(
                                cur_p0, brain.srv_pos, keep_y=(jump_state is not None)
                            )
                            if not rx_mov:
                                brain.my_pos = rx_p
                                new_pos = rx_p
                                distance = 0.0
                                moving = False
                            else:
                                new_pos, distance, moving = rx_p, rx_d, True
                                reconciling = True
                        else:
                            recovery_idle_until = 0.0
                            reconcile_idle_cap_until = 0.0
                    elif lock_stand_until <= 0.0:
                        reconcile_walk_until = 0.0
                        reconcile_stand_secs = 0.0
                        reconcile_idle_cap_until = 0.0
                        recovery_idle_until = 0.0
                    if not moving and not reconciling:
                        was_intentionally_idle = True
                    elif not reconciling:
                        if was_intentionally_idle:
                            if progress_watchdog.recovery_attempts == 0:
                                progress_watchdog.anchor = (brain.srv_pos or brain.my_pos)
                            progress_watchdog.progress_at = tick_now
                        was_intentionally_idle = False
                    old_pos = brain.my_pos
                    if old_pos is None:
                        next_tick = time.monotonic() + next_movement_interval(movement_rng, session_movement_interval)
                        continue
                    step_moving = moving
                    if touchdown_settle_ticks > 0 and jump_state is None:
                        stand_pos = brain.srv_pos or old_pos
                        brain.my_pos = stand_pos
                        old_pos = stand_pos
                        new_pos, distance, step_moving = stand_pos, 0.0, False
                        reconciling = True
                        touchdown_settle_ticks -= 1
                        if touchdown_settle_ticks == 0 and not getattr(brain, "_initial_ground_settled", False):
                            brain._initial_ground_settled = True
                            progress_watchdog.anchor = stand_pos
                            progress_watchdog.progress_at = tick_now
                    if (step_moving and not reconciling and jump_state is None and touched_down
                            and brain.srv_pos is not None):
                        slow_pend_s = float(getattr(brain, "_pending_recovery_slow_s", 0.0) or 0.0)
                        if slow_pend_s > 0.0:
                            brain._pending_recovery_slow_s = 0.0
                            brain._recovery_slow_until = tick_now + slow_pend_s
                            brain._recovery_slow_scale = float(
                                getattr(brain, "_pending_recovery_slow_scale", 0.55) or 0.55
                            )
                        if tick_now < getattr(brain, "_recovery_settle_until", 0.0):
                            new_pos, distance, step_moving = old_pos, 0.0, False
                        elif getattr(brain, "_pending_settle_window", False):
                            settle_drift = math.hypot(old_pos[0] - brain.srv_pos[0], old_pos[2] - brain.srv_pos[2])
                            if 850.0 <= settle_drift <= 1550.0:
                                brain._pending_settle_window = False
                                brain._recovery_settle_until = tick_now + 0.65
                                new_pos, distance, step_moving = old_pos, 0.0, False
                    dt_s = max(session_min_interval, min(0.20, elapsed if elapsed > 0.0 else MOVE_INTERVAL))
                    tick_speed_scale = 0.18 if brain.knocked else next_movement_speed_scale(movement_rng, session_movement_speed_scale)
                    if not brain.knocked and not reconciling:
                        if ((jump_state is not None and getattr(brain, "_recovery_jump_cap", False))
                                or (recovery_jump_pending and getattr(brain, "_pending_recovery_jump_cap", False))):
                            tick_speed_scale = min(tick_speed_scale, 0.36)
                        elif tick_now < getattr(brain, "_recovery_slow_until", 0.0):
                            slow_cap = max(
                                0.25,
                                min(1.0, float(getattr(brain, "_recovery_slow_scale", 0.55) or 0.55)),
                            )
                            tick_speed_scale = min(tick_speed_scale, slow_cap)
                    new_pos = scale_movement_step(
                        old_pos, new_pos, step_moving, distance, dt_s,
                        speed_scale=tick_speed_scale,
                        min_interval=session_min_interval,
                        max_interval=session_max_interval)
                    if (step_moving and not reconciling and jump_state is None and touched_down
                            and brain.srv_pos is not None
                            and not (cs_mode and brain.cs_escape_goal is not None and now < brain.cs_escape_until)
                            and not (brain.br_land_orbit and brain.br_escape_goal is not None and now < brain.br_escape_until)):
                        rx_off = float(old_pos[0] - brain.srv_pos[0])
                        rz_off = float(old_pos[2] - brain.srv_pos[2])
                        cur_drift_xz = math.hypot(rx_off, rz_off)
                        srv_stalled_s = (tick_now - srv_last_move_mono) if srv_last_move_mono > 0.0 else 0.0
                        cur_att = progress_watchdog.recovery_attempts
                        cur_m5 = cur_att % 5
                        if brain.br_land_orbit:
                            orbit_lo, orbit_r, orbit_rel = 1550.0, 1850.0, 1200.0
                        elif cur_att >= 3 and cur_m5 == 3:
                            orbit_lo, orbit_r, orbit_rel = 2600.0, 3000.0, 2000.0
                        elif cur_att >= 2 and cur_m5 == 2:
                            orbit_lo, orbit_r, orbit_rel = 3200.0, 3600.0, 2600.0
                        elif cur_att >= 4 and cur_m5 == 4:
                            orbit_lo, orbit_r, orbit_rel = 3600.0, 4100.0, 3000.0
                        else:
                            orbit_lo, orbit_r, orbit_rel = 4200.0, 4600.0, 3800.0
                        if cur_drift_xz < orbit_rel:
                            brain._stall_orbit_active = False
                            brain._stall_tang_sign = None
                        sx = float(new_pos[0] - old_pos[0])
                        sz = float(new_pos[2] - old_pos[2])
                        next_drift_xz = math.hypot(rx_off + sx, rz_off + sz)
                        step_len = math.hypot(sx, sz)
                        if cur_drift_xz >= orbit_lo and step_len > 1.0:
                            ux = rx_off / cur_drift_xz
                            uz = rz_off / cur_drift_xz
                            rad_out = sx * ux + sz * uz
                            anchor_p = progress_watchdog.anchor
                            anchor_prog_mm = (
                                math.hypot(brain.srv_pos[0] - anchor_p[0], brain.srv_pos[2] - anchor_p[2])
                                if anchor_p is not None else 0.0
                            )
                            if srv_stalled_s < 0.85 and (cur_att < 2 or anchor_prog_mm >= 320.0):
                                brain._stall_orbit_active = False
                                brain._stall_tang_sign = None
                            elif getattr(brain, "_stall_orbit_active", False) and getattr(brain, "_stall_tang_att", -1) == cur_att:
                                if rad_out <= -0.25 * step_len and cur_drift_xz < (orbit_r + 600.0):
                                    brain._stall_orbit_active = False
                            elif cur_drift_xz >= (orbit_r + 900.0) or (
                                    rad_out > 0.25 * step_len and (cur_drift_xz >= orbit_r or next_drift_xz > cur_drift_xz)):
                                tx = sx - rad_out * ux
                                tz = sz - rad_out * uz
                                tlen = math.hypot(tx, tz)
                                if tlen >= 0.15 * step_len:
                                    tang_dot = tx * (-uz) + tz * ux
                                    brain._stall_tang_sign = 1.0 if tang_dot >= 0.0 else -1.0
                                else:
                                    brain._stall_tang_sign = (1.0 if brain.slot_index % 2 == 0 else -1.0) * (
                                        1.0 if (cur_att % 2 == 0) else -1.0
                                    )
                                brain._stall_tang_att = cur_att
                                brain._stall_orbit_active = True
                            if getattr(brain, "_stall_orbit_active", False):
                                t_sign = brain._stall_tang_sign
                                utx, utz = t_sign * (-uz), t_sign * ux
                                if cur_drift_xz >= (orbit_r + 900.0):
                                    inward = step_len * 0.65
                                    tang_mag = math.sqrt(max(0.0, step_len * step_len - inward * inward))
                                    nx = utx * tang_mag - ux * inward
                                    nz = utz * tang_mag - uz * inward
                                else:
                                    secant_in = (step_len * step_len) / (2.0 * max(380.0, orbit_r))
                                    inward = min(step_len * 0.45, secant_in + max(0.0, cur_drift_xz - orbit_r) * 0.45)
                                    nx = utx * step_len - ux * inward
                                    nz = utz * step_len - uz * inward
                                new_pos = (int(round(old_pos[0] + nx)), new_pos[1], int(round(old_pos[2] + nz)))
                                if abs(nx) >= 1.0 or abs(nz) >= 1.0:
                                    brain.yaw = math.degrees(math.atan2(nx, nz))
                            elif cur_drift_xz >= 5200.0 and rad_out > 0.0 and next_drift_xz > cur_drift_xz:
                                keep_rad = max(0.0, min(1.0, (6400.0 - cur_drift_xz) / 1200.0))
                                drop_rad = rad_out * (1.0 - keep_rad)
                                overshoot_in = min(step_len * 0.25, max(0.0, cur_drift_xz - 6400.0) * 0.20)
                                nx = sx - (drop_rad + overshoot_in) * ux
                                nz = sz - (drop_rad + overshoot_in) * uz
                                if math.hypot(nx, nz) < 0.25 * step_len:
                                    tx = sx - rad_out * ux
                                    tz = sz - rad_out * uz
                                    tlen = math.hypot(tx, tz)
                                    if tlen >= 0.15 * step_len:
                                        tang_sign = 1.0 if (tx * (-uz) + tz * ux) >= 0.0 else -1.0
                                    else:
                                        tang_sign = 1.0 if brain.slot_index % 2 == 0 else -1.0
                                    nx = tang_sign * (-uz) * step_len - ux * overshoot_in
                                    nz = tang_sign * ux * step_len - uz * overshoot_in
                                new_pos = (int(round(old_pos[0] + nx)), new_pos[1], int(round(old_pos[2] + nz)))
                                if abs(nx) >= 1.0 or abs(nz) >= 1.0:
                                    brain.yaw = math.degrees(math.atan2(nx, nz))
                    else:
                        brain._stall_orbit_active = False
                        brain._stall_tang_sign = None
                    jump_drift_ok = (
                        not touched_down or brain.srv_pos is None
                        or math.hypot(new_pos[0] - brain.srv_pos[0], new_pos[2] - brain.srv_pos[2]) < 2600.0
                    )
                    if (jump_state is None and touched_down and step_moving
                            and not reconciling and reconcile_walk_until <= 0.0 and lock_stand_until <= 0.0
                            and jump_drift_ok and not brain.knocked
                            and tick_now >= recovery_idle_until
                            and (not brain.br_land_orbit or brain.br_escape_goal is not None)
                            and ((ENABLE_EXPERIMENTAL_JUMP and tick_now >= next_jump_at)
                                 or recovery_jump_pending)):
                        recovery_jump_pending = False
                        brain._recovery_jump_cap = bool(getattr(brain, "_pending_recovery_jump_cap", False))
                        brain._pending_recovery_jump_cap = False
                        jump_state = {
                            "ground_y": int(old_pos[1]),
                            "vy_cm": float(JUMP_INITIAL_VELOCITY_Y),
                            "first_frame": True,
                        }
                    jump_vy_cm = None
                    jumping = False
                    jump_pose_override = None
                    if jump_state is not None:
                        if jump_state["first_frame"]:
                            jump_state["first_frame"] = False
                            vy_prev = jump_state["vy_cm"]
                            vy_next = vy_prev - 970.0 * dt_s
                            jump_state["vy_cm"] = vy_next
                            jump_vy_cm = vy_prev
                            next_y = int(round(old_pos[1] + ((vy_prev + vy_next) * 0.5) * 10.0 * dt_s))
                        else:
                            vy_prev = jump_state["vy_cm"]
                            vy_next = vy_prev - 970.0 * dt_s
                            jump_state["vy_cm"] = vy_next
                            jump_vy_cm = vy_next
                            next_y = int(round(old_pos[1] + ((vy_prev + vy_next) * 0.5) * 10.0 * dt_s))
                        if next_y <= jump_state["ground_y"] and jump_state["vy_cm"] < 0.0:
                            new_pos = (new_pos[0], jump_state["ground_y"], new_pos[2])
                            jumping = False
                            jump_vy_cm = None
                            jump_pose_override = None
                            jump_state = None
                            brain._recovery_jump_cap = False
                            next_jump_at = tick_now + movement_rng.uniform(*JUMP_INTERVAL_SECONDS)
                        else:
                            jumping = True
                            new_pos = (new_pos[0], next_y, new_pos[2])
                    brain.my_pos = new_pos
                    if step_moving and movement_profile is not None:
                        if now < brain.recovery_profile_until and now >= brain.force_roam_until:
                            aim_yaw = brain.movement_facing_yaw(brain.yaw, movement_profile)
                            aim_pitch = movement_profile["facing_pitch"]
                        else:
                            aim_yaw = brain.yaw
                            aim_pitch = 0.0
                    else:
                        aim_yaw = brain.yaw
                        aim_pitch = 0.0
                        movement_profile = None
                    nearest_sid = brain.nearest_enemy()
                    nearest_dist_cm = None
                    if nearest_sid is not None and old_pos is not None:
                        epos = brain.enemies.get(nearest_sid)
                        if epos is not None:
                            nearest_dist_cm = math.hypot(
                                epos[0] - old_pos[0],
                                epos[2] - old_pos[2],
                            )
                            if nearest_dist_cm <= HOMER_EFFECTIVE_RANGE_CM and nearest_dist_cm >= 1.0:
                                aim_yaw = math.degrees(
                                    math.atan2(epos[0] - old_pos[0], epos[2] - old_pos[2])
                                )
                                aim_pitch = 0.0
                    in_cs_barrier = bool(cs_mode and brain.safe_zone_phase <= 1 and tick_now < cs_barrier_hold_until)
                    att_pt = progress_watchdog.recovery_attempts
                    pose_override_tick = None
                    near_cs_bad = bool(cs_mode and _CS_OBS_MEMORY.near(old_pos[0], old_pos[2], margin=1500.0))
                    cs_backtrack_ps1 = bool(
                        cs_mode and att_pt >= 3
                        and brain.cs_escape_goal is not None
                        and now < brain.cs_escape_until
                        and brain.cs_escape_ps
                    )
                    if cs_mode and att_pt >= 2 and not in_cs_barrier and not brain.knocked and not cs_backtrack_ps1:
                        alt_sprint = True
                        if att_pt < 5 or (att_pt % 2 == 0):
                            recovery_jump_pending = False
                        if att_pt < 6:
                            pose_override_tick = POSE_STANDING
                            tick_speed_scale = min(tick_speed_scale, 0.75)
                    elif cs_backtrack_ps1:
                        alt_sprint = False
                    else:
                        alt_sprint = (att_pt >= 3 and (att_pt % 3 == 0) and (tick_now - srv_last_move_mono >= 1.5))
                        if cs_mode and alt_sprint and (att_pt % 6 != 0):
                            recovery_jump_pending = False
                            pose_override_tick = POSE_STANDING
                    passthrough_now = bool(
                        ENABLE_PASSTHROUGH_MOVE and touched_down and not brain.knocked and not in_cs_barrier
                        and (cs_backtrack_ps1 or (not alt_sprint and not near_cs_bad))
                        and not jumping
                    )
                    pt_vy = 0 if (cs_backtrack_ps1 and att_pt >= 8) else 160
                    if passthrough_now:
                        pt_yaw = (float(getattr(brain, "_passthrough_yaw", brain.yaw)) + 42.0) % 360.0
                        brain._passthrough_yaw = pt_yaw
                        aim_yaw = pt_yaw
                        aim_pitch = 0.0
                    speed = int(round(brain.move_speed * tick_speed_scale)) if (step_moving and brain.knocked) else (brain.move_speed if step_moving else 0)
                    session_ping = max(36, min(68, session_ping + movement_rng.randint(-3, 3)))
                    client_clk_ms = int(max(0.0, tick_now - started_at) * 1000.0)
                    body = _build_position_body(
                        brain.pid, old_pos, new_pos, client_clk_ms,
                        aim_yaw=aim_yaw, aim_pitch=aim_pitch, speed=speed, ping=session_ping,
                        own_fields=latest_own_fields, movement_profile=movement_profile,
                        speed_scale=tick_speed_scale, jump=jumping,
                        dt_seconds=dt_s, jump_vy_cm=jump_vy_cm,
                        knocked=brain.knocked, jump_pose=jump_pose_override,
                        pose_override=pose_override_tick,
                        passthrough=passthrough_now,
                        passthrough_vy=pt_vy)
                    if body is None:
                        next_tick = time.monotonic() + next_movement_interval(movement_rng, session_movement_interval)
                        continue

                    actually_sent = _send_position_sync(
                        sock, remote, udp_key_b, nr, brain.pid,
                        old_pos, new_pos, client_clk_ms,
                        aim_yaw=aim_yaw, aim_pitch=aim_pitch, speed=speed, ping=session_ping,
                        own_fields=latest_own_fields, movement_profile=movement_profile,
                        speed_scale=tick_speed_scale, prepared_body=body,
                        gameplay_gate=life.gate, gameplay_ticket=gameplay_ticket,
                        session_key=session_key_b, xor_nonce=next_xor_nonce(),
                    )
                    if actually_sent:
                        sent_count += 1
                        if jumping and jump_state is not None and jump_vy_cm == float(JUMP_INITIAL_VELOCITY_Y):
                            record_move_state_log(f"jump arc started y={old_pos[1]} -> {new_pos[1]}")
                        if sent_count == 1 or sent_count % 300 == 0:
                            srv_str = (
                                f" srv=({brain.srv_pos[0]},{brain.srv_pos[1]},{brain.srv_pos[2]})"
                                if brain.srv_pos is not None else ""
                            )
                            pt_drift = (
                                math.hypot(new_pos[0] - brain.srv_pos[0], new_pos[2] - brain.srv_pos[2])
                                if brain.srv_pos is not None else 0.0
                            )
                            srv_trv = float(getattr(brain, "_srv_travel_mm", 0.0) or 0.0)
                            tag_pt = (
                                f"[PASSTHROUGH] trv={srv_trv:.0f}mm drift={pt_drift:.0f}mm "
                                if passthrough_now else ""
                            )
                            record_move_state_log(
                                f"{tag_pt}movement datagram sent locally; count={sent_count}{srv_str}")
                        homer_tgt = brain.nearest_live_enemy_target(HOMER_EFFECTIVE_RANGE_CM)
                        homer_epos = homer_tgt[2] if homer_tgt is not None else (
                            epos if (nearest_sid is not None and nearest_dist_cm is not None and nearest_dist_cm <= HOMER_EFFECTIVE_RANGE_CM) else None
                        )
                        homer_dist_cm = homer_tgt[3] if homer_tgt is not None else nearest_dist_cm
                        homer_ready = (
                            brain.homer_skill_state in (None, 4)
                            or (brain.homer_last_cast_mono > 0.0
                                and tick_now >= brain.homer_last_cast_mono + HOMER_FALLBACK_READY_SECONDS)
                        )
                        cs_homer_cap = (
                            HOMER_EFFECTIVE_RANGE_CM
                            if (not cs_mode or brain.safe_zone_phase >= 2)
                            else 55000.0
                        )
                        if (ENABLE_ACTIVE_SKILL and brain.identity_set
                                and not brain.knocked
                                and not in_cs_barrier
                                and (not cs_mode or brain.safe_zone_phase >= 1)
                                and (not was_airborne or touched_down)
                                and not brain.homer_drones
                                and tick_now >= next_skill_at
                                and tick_now >= brain.homer_cast_pending_until
                                and homer_ready
                                and homer_epos is not None and homer_dist_cm is not None
                                and homer_dist_cm <= cs_homer_cap):
                            skill_entity_id = int(brain.pid)
                            aim_dir = (homer_epos[0] - old_pos[0], 0.0, homer_epos[2] - old_pos[2])
                            enemy_dist_str = f"{homer_dist_cm / 1000.0:.1f}"
                            msg_key = _SKILL_MSG_KEYS[rudp_msg_idx % len(_SKILL_MSG_KEYS)]
                            oid = reliable_outbox.alloc_oid()
                            if _send_active_skill_sync(
                                sock, remote, udp_key_b, ru, msg_key,
                                oid, skill_entity_id, skill_id=SKILL_HOMER,
                                aim_dir=aim_dir, gameplay_gate=life.gate,
                                gameplay_ticket=gameplay_ticket,
                                session_key=session_key_b, outbox=reliable_outbox,
                            ):
                                rudp_msg_idx += 1
                                skill_sent_count += 1
                                cs_session_stats["h248"] += 1
                                brain.homer_cast_pending_until = tick_now + HOMER_RETRY_LOCK_SECONDS
                                next_skill_at = tick_now + HOMER_RETRY_LOCK_SECONDS
                                record_move_state_log(
                                    f"active skill sent: cmd=248 so=2 entity={skill_entity_id} "
                                    f"skill={SKILL_HOMER} oid={oid} enemy_m={enemy_dist_str} count={skill_sent_count}")
                        # Feed C2S #543 (LevelAutoFlightBomb enemy lock) once S2C #542 signals lock-ready.
                        if brain.homer_drones and brain.identity_set:
                            expired = [doid for doid, dinfo in brain.homer_drones.items()
                                       if tick_now >= dinfo["expires_mono"]]
                            for doid in expired:
                                brain.homer_drones.pop(doid, None)
                            for doid, dinfo in list(brain.homer_drones.items()):
                                if dinfo.get("push_sent"):
                                    continue
                                if not dinfo.get("lock_ready") and tick_now < dinfo["next_push_mono"]:
                                    continue
                                lock_tgt = brain.nearest_live_enemy_target(HOMER_LOCK_MAX_RANGE_MM)
                                if lock_tgt is None:
                                    continue
                                _lsid, lock_pid, lock_pos, dist_mm = lock_tgt
                                msg_key = _SKILL_MSG_KEYS[rudp_msg_idx % len(_SKILL_MSG_KEYS)]
                                oid543 = reliable_outbox.alloc_oid()
                                if _send_push_autoflight_enemy_sync(
                                    sock, remote, udp_key_b, ru, msg_key,
                                    oid543, doid, lock_pid, lock_pos,
                                    gameplay_gate=life.gate, gameplay_ticket=gameplay_ticket,
                                    session_key=session_key_b, outbox=reliable_outbox,
                                ):
                                    rudp_msg_idx += 1
                                    dinfo["push_sent"] = True
                                    cs_session_stats["h543"] += 1
                                    dinfo["next_push_mono"] = tick_now + 2.5
                                    record_move_state_log(
                                        f"autoflight target sent: cmd=543 so=2 oid={oid543} "
                                        f"drone={doid} enemy={lock_pid} dist_m={dist_mm / 1000.0:.1f}")
                        # Pick up nearby ground loot once on the ground via C2S #111 (up to 2 items/tick).
                        if (ENABLE_AUTO_LOOT and brain.identity_set
                                and (not was_airborne or touched_down)
                                and brain.ground_pickups and old_pos is not None):
                            now_w = time.time()
                            has_prim = brain.has_primary_weapon()
                            loot_candidates = []
                            for l_oid, l_info in list(brain.ground_pickups.items()):
                                if l_info["attempts"] >= 4:
                                    continue
                                if now_w < l_info["last_try"] + PICKUP_RETRY_SECONDS:
                                    continue
                                lx, ly, lz = l_info["pos"]
                                if abs(ly - old_pos[1]) > 4500.0:
                                    continue
                                d_mm = math.hypot(lx - old_pos[0], lz - old_pos[2])
                                if d_mm <= PICKUP_RANGE_MM:
                                    iid = int(l_info.get("item_id", 0))
                                    prio = (
                                        -20000.0 if (not has_prim and iid in _PRIMARY_FIREARM_IDS)
                                        else (-8000.0 if iid in _AMMO_IDS else 0.0)
                                    )
                                    sc = d_mm + prio
                                    loot_candidates.append((sc, d_mm, l_info))
                            loot_candidates.sort(key=lambda item: (item[0], item[1]))
                            for _sc, best_d, best_loot in loot_candidates[:2]:
                                l_oid = int(best_loot["oid"])
                                msg_key = _SKILL_MSG_KEYS[rudp_msg_idx % len(_SKILL_MSG_KEYS)]
                                oid111 = reliable_outbox.alloc_oid()
                                if _send_pickup_sync(
                                    sock, remote, udp_key_b, ru, msg_key,
                                    oid111, brain.pid, [l_oid],
                                    gameplay_gate=life.gate, gameplay_ticket=gameplay_ticket,
                                    session_key=session_key_b, outbox=reliable_outbox,
                                ):
                                    rudp_msg_idx += 1
                                    best_loot["attempts"] += 1
                                    best_loot["last_try"] = now_w
                                    brain.requested_pickups.add(l_oid)
                                    record_move_state_log(
                                        f"pickup sent: cmd=111 so=2 oid={oid111} "
                                        f"pickup_oid={l_oid} item_id={best_loot['item_id']} "
                                        f"dist_m={best_d / 1000.0:.2f} try={best_loot['attempts']}")
                        # Combat: equip best firearm (#108), start/stop fire (#104/#105), hit (#106), reload (#133/#134).
                        if (ENABLE_COMBAT and brain.identity_set
                                and (not was_airborne or touched_down)
                                and tick_now >= brain.combat_enabled_mono and new_pos is not None):
                            def _send_combat_sync(cid, raw_payload):
                                nonlocal rudp_msg_idx
                                mkey = _SKILL_MSG_KEYS[rudp_msg_idx % len(_SKILL_MSG_KEYS)]
                                oid_c = reliable_outbox.alloc_oid()
                                if _send_combat_cmd_sync(
                                    sock, remote, udp_key_b, ru, mkey,
                                    oid_c, cid, raw_payload,
                                    gameplay_gate=life.gate, gameplay_ticket=gameplay_ticket,
                                    session_key=session_key_b, outbox=reliable_outbox,
                                ):
                                    rudp_msg_idx += 1
                                    return oid_c
                                return None

                            def _stop_firing_if_active():
                                if brain.firing_active and brain.active_weapon_oid > 0:
                                    stop_tick = brain.server_tick_now(time.time())
                                    sf_oid = _send_combat_sync(
                                        CMD_STOP_FIRE,
                                        _build_stop_fire_payload(
                                            brain.pid, brain.active_weapon_oid,
                                            max(0, brain.clip_ammo), stop_tick,
                                            hit_count=brain.shots_fired_in_burst,
                                            start_tick=brain.fire_start_tick or stop_tick))
                                    brain.firing_active = False
                                    brain.fire_state_two_sent = False
                                    if sf_oid is not None:
                                        record_move_state_log(f"stop fire sent: cmd=105 oid={sf_oid}")

                            w_slot, w_oid, w_id = brain.best_weapon()
                            w_prof = _weapon_profile(
                                w_slot, w_id, brain.weapon_max_clips.get(w_oid, 0)
                            ) if w_oid > 0 else None
                            active_mag = w_prof["mag"] if w_prof else COMBAT_MAG_SIZE

                            def _start_reload():
                                rs_oid = _send_combat_sync(
                                    CMD_RELOAD_START,
                                    _build_reload_start_payload(
                                        brain.pid, brain.active_weapon_oid, 0,
                                        duration=0.0, offset=1.5, acjan=True))
                                brain.reload_until_mono = tick_now + COMBAT_RELOAD_SECONDS
                                if rs_oid is not None:
                                    record_move_state_log(
                                        f"reload start sent: cmd=133 oid={rs_oid} w_oid={brain.active_weapon_oid}")

                            if w_oid > 0 and w_prof is not None and w_oid != brain.active_weapon_oid:
                                _stop_firing_if_active()
                                sw_oid = _send_combat_sync(
                                    CMD_SWAP_WEAPON,
                                    _build_swap_weapon_payload(brain.pid, w_oid))
                                if sw_oid is not None:
                                    brain.active_weapon_slot = w_slot
                                    brain.active_weapon_oid = w_oid
                                    brain.active_weapon_id = w_id
                                    brain.clip_ammo = brain.weapon_clips.get(w_oid, active_mag)
                                    brain.weapon_clips[w_oid] = brain.clip_ammo
                                    brain.reload_until_mono = 0.0
                                    record_move_state_log(
                                        f"swap weapon sent: cmd=108 oid={sw_oid} slot={w_slot} w_oid={w_oid} item={w_id}")
                            if w_prof is None or brain.active_weapon_oid <= 0:
                                _stop_firing_if_active()
                            elif brain.reload_until_mono > 0.0:
                                if tick_now >= brain.reload_until_mono:
                                    re_oid = _send_combat_sync(
                                        CMD_RELOAD_END,
                                        _build_reload_end_payload(
                                            brain.pid, active_mag, brain.active_weapon_oid, True))
                                    brain.reload_until_mono = 0.0
                                    brain.clip_ammo = active_mag
                                    brain.weapon_clips[brain.active_weapon_oid] = active_mag
                                    if re_oid is not None:
                                        record_move_state_log(
                                            f"reload finish sent: cmd=134 oid={re_oid} w_oid={brain.active_weapon_oid}")
                            else:
                                tgt = None if now < brain.force_roam_until else brain.nearest_live_enemy_target(max_range_mm=w_prof["range_mm"])
                                if tgt is None or brain.clip_ammo <= 0:
                                    _stop_firing_if_active()
                                    if brain.clip_ammo <= 0:
                                        _start_reload()
                                elif tick_now >= brain.next_fire_mono:
                                    _tsid, victim_pid, victim_pos, dist_mm = tgt
                                    dx_c = victim_pos[0] - new_pos[0]
                                    dz_c = victim_pos[2] - new_pos[2]
                                    if dx_c or dz_c:
                                        brain.yaw = math.degrees(math.atan2(dx_c, dz_c))
                                    sim_tick = brain.server_tick_now(time.time())
                                    if not brain.firing_active:
                                        f_oid = _send_combat_sync(
                                            CMD_START_FIRE,
                                            _build_start_fire_payload(
                                                brain.pid, brain.active_weapon_oid, sim_tick, fire_state=1))
                                        if f_oid is not None:
                                            brain.first_fire_ac_done = True
                                            brain.firing_active = True
                                            brain.fire_start_tick = sim_tick
                                            brain.fire_state_two_sent = False
                                            brain.burst_shots_left = w_prof["burst"]
                                            brain.shots_fired_in_burst = 0
                                            record_move_state_log(
                                                f"start fire sent: cmd=104 oid={f_oid} w_oid={brain.active_weapon_oid} "
                                                f"tick={sim_tick} target={victim_pid} dist_m={dist_mm / 1000.0:.1f}")
                                    if brain.firing_active:
                                        if not brain.fire_state_two_sent:
                                            _send_combat_sync(
                                                CMD_START_FIRE,
                                                _build_start_fire_payload(
                                                    brain.pid, brain.active_weapon_oid, sim_tick, fire_state=2))
                                            brain.fire_state_two_sent = True
                                        shot_missed = (movement_rng.random() < 0.16)
                                        is_hs = (not shot_missed) and (movement_rng.random() < 0.14)
                                        dmg_val = w_prof["dmg_head"] if is_hs else w_prof["dmg_body"]
                                        bpart = 1 if is_hs else 0
                                        hit_pos = (
                                            int(victim_pos[0]),
                                            int(victim_pos[1]) + (1500 if is_hs else 1000),
                                            int(victim_pos[2]),
                                        )
                                        shoot_pos = (int(new_pos[0]), int(new_pos[1]) + 1400, int(new_pos[2]))
                                        up_s = max(1.0, tick_now - started_at)
                                        xfloats = _build_damage_extra_floats(
                                            shoot_pos, hit_pos, body_part=bpart,
                                            sim_tick=sim_tick, uptime_s=up_s)
                                        andk_val = 0x9956994999569C9C if brain.active_weapon_oid else 0x995699499956994A
                                        d_oid = None if shot_missed else _send_combat_sync(
                                            CMD_DAMAGE,
                                            _build_take_damage_payload(
                                                victim_pid, dmg_val, bpart, dmg_val,
                                                brain.pid, brain.active_weapon_oid,
                                                sim_tick, shoot_pos, hit_pos,
                                                service_match_id=int(match_id or 0),
                                                damager_type=2,
                                                negab=int(brain.active_weapon_id or 1),
                                                extra_floats=xfloats,
                                                andk=andk_val,
                                                pja=True,
                                                uptime_s=up_s,
                                                ping=session_ping))
                                        brain.clip_ammo -= 1
                                        brain.weapon_clips[brain.active_weapon_oid] = brain.clip_ammo
                                        brain.burst_shots_left -= 1
                                        brain.shots_fired_in_burst += 1
                                        brain.next_fire_mono = tick_now + movement_rng.uniform(*w_prof["interval"])
                                        if d_oid is not None:
                                            record_move_state_log(
                                                f"damage sent: cmd=106 oid={d_oid} victim={victim_pid} "
                                                f"dmg={dmg_val} part={bpart} w_oid={brain.active_weapon_oid} "
                                                f"item={brain.active_weapon_id} dist_m={dist_mm / 1000.0:.1f} clip={brain.clip_ammo}")
                                        if brain.burst_shots_left <= 0 or brain.clip_ammo <= 0:
                                            _stop_firing_if_active()
                                            if brain.clip_ammo <= 0:
                                                _start_reload()
                except Exception as e:
                    if time.monotonic() - last_error_log >= 30.0:
                        last_error_log = time.monotonic()
                        _enqueue_udp_log(f"[MOVE ERROR] {tag}: {type(e).__name__}: {e}\n")
                # Space sends from completion time so a slow encode/send cannot
                # cause catch-up packets faster than this account's fixed cadence.
                next_tick = time.monotonic() + next_movement_interval(movement_rng, session_movement_interval)

        async def run_move_task():
            try:
                await move_loop()
            except asyncio.CancelledError:
                pass
            except Exception as exc:
                _enqueue_udp_log(f"[MOVE ERROR] {tag}: {type(exc).__name__}: {exc}\n")

        async def phase_tick_loop():
            tick_val = 60
            prev_physx = None
            k = udp_key_b[0] if udp_key_b else 0x0A
            v80 = ((k << 8) | k) & 0xFFFF
            try:
                while not stop_event.is_set() and not local_closed:
                    if captured_own_fields is not None:
                        cur_px = captured_own_fields.get("physx_state")
                        if prev_physx is not None and cur_px != prev_physx and cur_px in (3, 4):
                            tick_val = 60
                        prev_physx = cur_px
                        tick_val += 60
                        body = _uleb_sync(tick_val)
                        use_xor_20k = session_key_b is not None
                        pkt = _build_packet_sync(
                            random.choice(_XOR_MSG_KEYS if use_xor_20k else _SKILL_MSG_KEYS),
                            nr, 0, CMD_PHASE_TICK_20000, None,
                            0x10 if use_xor_20k else 0,
                            body,
                            session_key_b if use_xor_20k else udp_key_b,
                            encrypted=use_xor_20k,
                            header_key=udp_key_b if use_xor_20k else None,
                            xor_nonce=next_xor_nonce(),
                        )
                        _udp_send_fast(pkt, remote)
                    try:
                        await asyncio.wait_for(stop_event.wait(), timeout=bypass_packet_jitter(1.85, 0.15))
                        return
                    except asyncio.TimeoutError:
                        pass
            except asyncio.CancelledError:
                return

        async def send_startup():
            nonlocal ack_state, startup_sent, move_task, phase_tick_task, startup_mono, startup_retry_at, startup_retries
            if startup_sent:
                return
            prep_list = list(prepare_packets) if isinstance(prepare_packets, (list, tuple)) else [prepare_packets]
            if not prep_list:
                raise ValueError("OB56 startup requires at least one 447 packet")
            for prep_hex in prep_list:
                _udp_send_fast(bytes.fromhex(prep_hex), remote)
            _udp_send_fast(post_bytes, remote)
            startup_sent = True
            startup_mono = time.monotonic()
            startup_retry_at = startup_mono + 2.5
            startup_retries = 0
            ack_state = "thunder_sharma_sent"
            if startup_sent_evt is not None:
                startup_sent_evt.set()
            if move_task is None:
                move_task = asyncio.create_task(run_move_task())
            if phase_tick_task is None:
                phase_tick_task = asyncio.create_task(phase_tick_loop())
            _log(f"[UDP {tag}] OB56 startup packets sent ({len(prep_list)}+448); awaiting match state", console=False)

        async def _send_force_sync_146_once():
            nonlocal force_sync_146_sent
            ticket = life.gate.ticket()
            target_pid = self_full_pid or (brain.pid if brain.identity_set else (
                ((1 << 24) | captured_own_fields["slot"]) if captured_own_fields is not None else 0
            ))
            if force_sync_146_sent or not target_pid or ticket is None:
                return
            oid146 = reliable_outbox.alloc_oid()
            pay146 = _build_force_sync_confirm_payload(
                target_pid, seq_id=max(1, brain.server_tick_now(time.time())), extra=0)
            sent_ok = await _send_rudp_command(
                loop, sock, remote, udp_key_b, ru, _SKILL_MSG_KEYS[oid146 % len(_SKILL_MSG_KEYS)],
                oid146, CMD_FORCE_SYNC_CONFIRM, pay146,
                gameplay_gate=life.gate, gameplay_ticket=ticket,
                session_key=session_key_b, encrypted=True, outbox=reliable_outbox,
            )
            if sent_ok:
                force_sync_146_sent = True
                record_move_state_log(f"force sync confirm sent: cmd=146 oid={oid146} pid={target_pid}")

        def _udp_send_fast(pkt, dest=remote):
            try:
                sock.sendto(pkt, dest)
            except BlockingIOError:
                loop.create_task(loop.sock_sendto(sock, pkt, dest))
            except OSError:
                pass

        def _ack_server_rudp_sync(cmd_id_rx, so_rx, oid_rx, dest_addr, mono_rx):
            nonlocal highest_contig_server_oid, has_contig_server_oid, last_server_ack_sent, last_dup_ack_mono
            if cmd_id_rx == 2 or so_rx not in (2, 5) or oid_rx is None:
                return
            oid_rx = int(oid_rx) & 0xFFFF
            behind = (highest_contig_server_oid - oid_rx) & 0xFFFF
            if has_contig_server_oid and behind < 32768:
                is_dup = True
            else:
                is_dup = oid_rx in seen_server_oids
                seen_server_oids.add(oid_rx)
                if len(seen_server_oids) > 1024:
                    # Advance past a permanently dropped RUDP gap instead of wiping buffered OIDs.
                    nearest = min(
                        seen_server_oids,
                        key=lambda o: (o - highest_contig_server_oid) & 0xFFFF,
                    )
                    highest_contig_server_oid = nearest
                    seen_server_oids.discard(nearest)
                    has_contig_server_oid = True
                while ((highest_contig_server_oid + 1) & 0xFFFF) in seen_server_oids:
                    highest_contig_server_oid = (highest_contig_server_oid + 1) & 0xFFFF
                    seen_server_oids.discard(highest_contig_server_oid)
                    has_contig_server_oid = True
            # Always ACK contig advances immediately; debounce duplicate/gap re-ACKs to 20Hz.
            advanced = (highest_contig_server_oid != last_server_ack_sent)
            diff_fwd = (oid_rx - highest_contig_server_oid) & 0xFFFF
            if advanced or ((is_dup or (0 < diff_fwd < 32768)) and (mono_rx - last_dup_ack_mono) >= 0.05):
                last_server_ack_sent = highest_contig_server_oid
                last_dup_ack_mono = mono_rx
                ack_oid_pkt = _build_packet_sync(
                    0x68, nr, 0, 2, None, 1,
                    _STRUCT_H.pack((highest_contig_server_oid + 1) & 0xFFFF),
                    udp_key_b,
                )
                _udp_send_fast(ack_oid_pkt, dest_addr)

        verbose_pkt_logs = ENABLE_VERBOSE_PACKET_LOGS or (not fast_mode)
        decode_2012_interval = 0.15 if (fast_mode and not ENABLE_COMBAT) else 0.05
        _base_cmds = {
            1, 2, 3, 4, 99, 100, 101, 102, 103, 107, 110, 117, 130, 139, 194,
            250, 256, 393, 538, 539, 542, 551, 1090, 2000, 2001, 20000, 20001, 20038, 3583,
        }
        if ENABLE_AUTO_LOOT or verbose_pkt_logs:
            _base_cmds.update((111, 112, 115, 121, 229, 230, 231))
        if ENABLE_COMBAT and verbose_pkt_logs:
            _base_cmds.update((104, 105, 106, 108, 133, 134, 168))
        if verbose_pkt_logs:
            _base_cmds.update((
                126, 400, 402, 582, 248, 249, 251, 257, 535, 536, 537,
                540, 541, 543, 544, 545, 693, 823,
            ))
        _cmds_base = frozenset(_base_cmds)
        _cmds_2012 = frozenset(_base_cmds | {2012, 20012})
        _cmds_2000 = frozenset(_base_cmds | {2000, 20000})
        _cmds_both = frozenset(_base_cmds | {2012, 20012, 2000, 20000})
        _decrypt_table = (_cmds_base, _cmds_2012, _cmds_2000, _cmds_both)
        # OB56 packets with flags&0x10 use SipHash+Xorshift64 XOR encryption; use pure-Python decoder.
        fast_decoder = None
        remote_ip4_bytes = socket.inet_aton(remote[0])

        rx_fd = None
        rx_waiter = None

        def _on_sock_readable():
            nonlocal rx_waiter
            w = rx_waiter
            if w is not None and not w.done():
                rx_waiter = None
                w.set_result(None)

        try:
            _fd_cand = sock.fileno()
            if _fd_cand >= 0:
                loop.add_reader(_fd_cand, _on_sock_readable)
                rx_fd = _fd_cand
        except (NotImplementedError, AttributeError, OSError, RuntimeError):
            rx_fd = None

        use_native_drain = (
            fast_decoder is not None
            and rx_fd is not None
            and hasattr(fast_decoder, "drain_udp")
        )

        async def _handle_decoded_frame(cmd, send_order, oid, ack_order_rx, crc_ok, content, saddr, mono_rx):
            nonlocal disconnect_mono, end_reason, local_closed, death_event_logged
            nonlocal seen_match_state, force_sync_146_sent, self_full_pid, captured_own_fields
            nonlocal last_2000_decode_mono, last_2012_decode_mono, battle_started_rx
            nonlocal prev_cs_zone_center, last_cs_round_reset_mono
            nonlocal ack_state, handshake_ack_packet, handshake_retry_at, join_match_received

            watch.note_frame(cmd, mono_rx, crc_ok=crc_ok, startup_sent=startup_sent)
            if not crc_ok:
                udp_counts['bad_crc'] += 1
                return False
            cmd_hist[cmd] = cmd_hist.get(cmd, 0) + 1
            if cmd not in cmd_samples and cmd not in (2, 3) and len(cmd_samples) < 20:
                cmd_samples[cmd] = (len(content) if content else 0, (content[:24].hex() if content else ""))
            if ack_order_rx is not None:
                reliable_outbox.ack_up_to(ack_order_rx)
            if cmd == 2 and content and len(content) >= 2:
                reliable_outbox.ack_up_to(int.from_bytes(content[:2], "little"))
            _ack_server_rudp_sync(cmd, send_order, oid, saddr, mono_rx)
            if cmd in (4, 103):
                # End markers must come from the assigned endpoint and have a
                # valid CRC. A disconnect is evidence, not confirmed match end.
                if saddr != remote or not crc_ok or not startup_sent:
                    return False
                if cmd == 4:
                    disconnect_mono = mono_rx
                    end_reason = "udp_disconnect"
                else:
                    end_reason = "match_end_103"
                    # Only the same endpoint/CRC/startup-accepted 103 that ends
                    # this receiver counts. Pings/position never touch the clock.
                    if match_deadline is not None:
                        match_deadline.accepted_end_103(tag)
                local_closed = True
                return True
            if cmd in (107, 139, 256, 393):
                if not startup_sent:
                    return False
                subject = read_subject_id(content)
                if not life.is_self(subject):
                    if cmd == 107:
                        if ENABLE_COMBAT or verbose_pkt_logs:
                            kill_info = _decode_kill_107_prefix(content)
                            if kill_info is not None:
                                _push_movement_update(
                                    ("player_dead", kill_info["victim_pid"], kill_info["attacker_pid"]))
                                if verbose_pkt_logs:
                                    _log(
                                        f"[COMBAT {tag}] cmd=107 kill victim={kill_info['victim_pid']} "
                                        f"attacker={kill_info['attacker_pid']} msg={kill_info['weapon']!r}",
                                        console=False,
                                    )
                        watch.unmatched107 += 1
                        if not death_event_logged:
                            _log(f"[UDP {tag}] unmatched/malformed cmd107 ignored; no self identity match", console=False)
                            death_event_logged = True
                    return False
                self_kill_info = None
                if cmd == 107:
                    self_kill_info = _decode_kill_107_prefix(content)
                    if self_kill_info is not None and (ENABLE_COMBAT or verbose_pkt_logs):
                        _push_movement_update(
                            ("player_dead", self_kill_info["victim_pid"], self_kill_info["attacker_pid"]))
                        if verbose_pkt_logs:
                            _log(
                                f"[COMBAT {tag}] cmd=107 kill victim={self_kill_info['victim_pid']} "
                                f"attacker={self_kill_info['attacker_pid']} msg={self_kill_info['weapon']!r}",
                                console=False,
                            )
                observed_at = mono_rx
                if cmd == 107:
                    watch.self107 += 1
                    seen_match_state = True
                    squad_lifecycle.seen(account_id, observed_at)
                    changed = life.death_107()
                    squad_lifecycle.dead_107(account_id, observed_at)
                    _push_movement_update(("dead_107", True))
                    _push_movement_update(("knocked", False))
                    if changed:
                        if self_kill_info is not None:
                            atk_p = self_kill_info["attacker_pid"]
                            z_self = (atk_p == self_kill_info["victim_pid"])
                            if z_self:
                                cs_session_stats["zself"] += 1
                            else:
                                cs_session_stats["ekill"] += 1
                            _log(f"[UDP {tag}] self cmd107 matched (attacker={atk_p}, zone_self={z_self}); movement paused", console=False)
                        else:
                            _log(f"[UDP {tag}] self cmd107 matched; movement paused", console=False)
                elif cmd in (139, 256):
                    changed = life.knock()
                    _push_movement_update(("knocked", True))
                    if changed:
                        _log(f"[UDP {tag}] self knock cmd={cmd}; keeping crawl heartbeat alive", console=False)
                else:
                    if squad_lifecycle.revived(account_id, observed_at) or life.knocked:
                        life.revive()
                        _push_movement_update(("dead_107", False))
                        _push_movement_update(("knocked", False))
                        if cs_mode:
                            force_sync_146_sent = False
                            _push_movement_update(("round_reset", observed_at))
                            await _send_force_sync_146_once()
                        _log(f"[UDP {tag}] self revive marker cmd={cmd}; awaiting fresh self-state", console=False)
                return False
            if cmd == 101:
                info = _decode_player_join(content)
                if info:
                    uid, full_id, pname = info
                    roster[full_id & 0xFF] = (full_id, pname)
                    if uid == int(account_id):
                        self_full_pid = int(full_id)
                        shared_slots.add(full_id & 0xFF)
                        life.learn_join(uid, full_id)
                        _push_movement_update(("identity", full_id))
                        if battle_started_rx and not force_sync_146_sent:
                            await _send_force_sync_146_once()
                if last_server_ack_sent == 0:
                    a = _build_packet_sync(0x68, nr, 0, 2, None, 1, b"\x01\x00", udp_key_b)
                    _udp_send_fast(a, saddr)
                return False
            if cmd in (2001, 20001):
                cur_fields = _captured_own_fields(content)
                if (self_full_pid is not None and cur_fields is not None
                        and int(cur_fields.get("slot", -1)) != (int(self_full_pid) & 0xFF)):
                    return False
                mp, updated_own_fields = _decode_self_state_update(
                    content, captured_own_fields, predecoded_fields=cur_fields)
                if mp is not None and startup_sent and saddr == remote and crc_ok:
                    seen_match_state = True
                    if join_confirmed_evt is not None:
                        join_confirmed_evt.set()
                    report_in_match_once()
                    captured_own_fields = updated_own_fields
                    state_mono = mono_rx
                    watch.self_state(state_mono)
                    squad_lifecycle.seen(account_id, state_mono)
                    squad_lifecycle.self_state(account_id, state_mono)
                    if captured_own_fields is not None:
                        shared_slots.add(captured_own_fields['slot'])
                        life.learn_echo_slot(captured_own_fields['slot'])
                    if life.fresh_self_state():
                        _push_movement_update(("position", mp, updated_own_fields,
                                              state_mono, life.gate.ticket()))
                        if (battle_started_rx or cs_mode or mp[1] >= PLANE_CRUISE_MIN_CM) and not force_sync_146_sent:
                            await _send_force_sync_146_once()
                return False
            if cmd in (2000, 20000):
                if content:
                    last_2000_decode_mono = mono_rx
                    srv_tick = _decode_server_time(content)
                    if srv_tick is not None:
                        _push_movement_update(("server_time", srv_tick, time.time()))
                return False
            if cmd in (2012, 20012):
                if (ENABLE_COMBAT or ENABLE_ACTIVE_SKILL or cs_mode or verbose_pkt_logs) and content and (last_2012_decode_mono == 0.0 or (mono_rx - last_2012_decode_mono) >= decode_2012_interval):
                    last_2012_decode_mono = mono_rx
                    players = _decode_other_states(content)
                    if players:
                        _push_movement_update(("players", players, dict(roster), time.time()))
                return False
            if cmd == 117:
                if startup_sent and saddr == remote and crc_ok:
                    sz = _decode_safe_zone_117(content)
                    if sz is not None:
                        _push_movement_update(("safe_zone", sz))
                        if cs_mode:
                            tc_sz = sz.get("target_center")
                            if (sz.get("phase") == 0 and tc_sz and prev_cs_zone_center is not None
                                    and math.hypot(tc_sz[0] - prev_cs_zone_center[0], tc_sz[1] - prev_cs_zone_center[1]) > 8000.0):
                                mono_rr = mono_rx
                                if mono_rr - last_cs_round_reset_mono >= 3.5:
                                    last_cs_round_reset_mono = mono_rr
                                    force_sync_146_sent = False
                                    _push_movement_update(("round_reset", mono_rr))
                                    await _send_force_sync_146_once()
                            if tc_sz:
                                prev_cs_zone_center = tuple(tc_sz)
                return False
            if cmd == 551:
                chat = _decode_quick_chat(content)
                if chat and chat[0] in CHAT_FOLLOW_TRIGGERS:
                    _push_movement_update(("target", chat[1]))
                return False
            if cmd == 130:
                if startup_sent and saddr == remote and crc_ok:
                    seen_match_state = True
                    if join_confirmed_evt is not None:
                        join_confirmed_evt.set()
                    squad_lifecycle.seen(account_id, mono_rx)
                    report_in_match_once()
                return False
            if cmd == 110:
                if startup_sent and saddr == remote and crc_ok:
                    battle_started_rx = True
                    mono_bs = mono_rx
                    _push_movement_update(("plane_start", mono_bs))
                    await _send_force_sync_146_once()
                    _log(f"[PLANE {tag}] cmd=110 RUDP_BATTLE_START received", console=False)
                return False
            if cmd in (126, 194, 400, 402, 582):
                if verbose_pkt_logs:
                    _log(
                        f"[PLANE {tag}] server response cmd={cmd} so={send_order} "
                        f"oid={oid} len={len(content) if content else 0} "
                        f"hex={(content[:16].hex() if content else '')}",
                        console=False,
                    )
                return False
            if cmd in (248, 249, 250, 251, 257, 535, 536, 537, 538, 539, 540, 541, 542, 543, 544, 545, 693, 823, 1090):
                if verbose_pkt_logs:
                    _log(
                        f"[SKILL {tag}] server response cmd={cmd} so={send_order} "
                        f"oid={oid} len={len(content) if content else 0} "
                        f"hex={(content[:24].hex() if content else '')}",
                        console=False,
                    )
                if cmd == 250:
                    sk = _decode_active_skill_state(content)
                    if sk is not None:
                        _push_movement_update(("skill_state", sk[0], sk[1], sk[2]))
                elif cmd == 538:
                    hb = _decode_autoflight_spawn_538(content)
                    if hb is not None:
                        _push_movement_update(("homer_spawn", hb[0], hb[1], hb[2], mono_rx))
                elif cmd in (539, 1090):
                    for hb in _decode_autoflight_spawn_list(content):
                        _push_movement_update(("homer_spawn", hb[0], hb[1], hb[2], mono_rx))
                elif cmd == 542:
                    st = _decode_autoflight_state(content)
                    if st is not None:
                        _push_movement_update(("homer_state", st[0], st[1]))
                return False
            if cmd in (111, 112, 115, 121, 229, 230, 231):
                if cmd == 229:
                    items = _decode_add_pickuplist_229(content)
                    if items:
                        _push_movement_update(("loot_add", items, time.time()))
                    if ENABLE_AUTO_LOOT and verbose_pkt_logs:
                        _log(
                            f"[LOOT {tag}] cmd=229 n={len(items)} len={len(content) if content else 0} "
                            f"hex={(content[:28].hex() if content else '')} "
                            f"sample={[(x['oid'], x['item_id'], x['count'], x['pos']) for x in items[:3]]}",
                            console=False,
                        )
                elif cmd == 230:
                    items = _decode_update_pickuplist_230(content)
                    if items:
                        _push_movement_update(("loot_add", items, time.time()))
                    if ENABLE_AUTO_LOOT and verbose_pkt_logs:
                        _log(
                            f"[LOOT {tag}] cmd=230 n={len(items)} len={len(content) if content else 0} "
                            f"hex={(content[:28].hex() if content else '')} "
                            f"sample={[(x['oid'], x['item_id'], x['count'], x['pos']) for x in items[:3]]}",
                            console=False,
                        )
                elif cmd == 115:
                    dl = _decode_del_pickup_115(content)
                    if dl is not None:
                        _push_movement_update(("loot_del", dl[0]))
                    if ENABLE_AUTO_LOOT and verbose_pkt_logs:
                        _log(f"[LOOT {tag}] cmd=115 del={dl}", console=False)
                elif cmd == 111:
                    ack = _decode_pickup_ack_111(content)
                    if ack is not None:
                        _push_movement_update(("loot_ack", ack))
                    if ENABLE_AUTO_LOOT and verbose_pkt_logs:
                        _log(
                            f"[LOOT {tag}] cmd=111 ack={ack} hex={(content[:24].hex() if content else '')}",
                            console=False,
                        )
                elif cmd == 121:
                    eq = _decode_equip_ack_121(content)
                    if eq is not None:
                        _push_movement_update(("equip_ack", eq))
                    if ENABLE_AUTO_LOOT and verbose_pkt_logs:
                        _log(
                            f"[LOOT {tag}] cmd=121 equip={eq} hex={(content[:24].hex() if content else '')}",
                            console=False,
                        )
                elif cmd == 112:
                    if content:
                        try:
                            del_oid, _ = _prd_varint(content, 0)
                            _push_movement_update(("loot_del", int(del_oid)))
                            if ENABLE_AUTO_LOOT and verbose_pkt_logs:
                                _log(f"[LOOT {tag}] cmd=112 del_oid={del_oid}", console=False)
                        except (IndexError, ValueError):
                            if ENABLE_AUTO_LOOT and verbose_pkt_logs:
                                _log(f"[LOOT {tag}] cmd=112 len={len(content)} hex={content[:24].hex()}", console=False)
                elif ENABLE_AUTO_LOOT and verbose_pkt_logs:
                    _log(
                        f"[LOOT {tag}] cmd={cmd} len={len(content) if content else 0} "
                        f"hex={(content[:24].hex() if content else '')}",
                        console=False,
                    )
                return False
            if cmd in (104, 105, 106, 108, 133, 134, 168):
                if ENABLE_COMBAT and verbose_pkt_logs:
                    extra = ""
                    if cmd == 104:
                        extra = f" parsed={_decode_fire_start_104(content)}"
                    elif cmd == 105:
                        extra = f" parsed={_decode_fire_stop_105(content)}"
                    elif cmd == 106:
                        extra = f" parsed={_decode_hit_106(content)}"
                    elif cmd == 168:
                        extra = f" parsed={_decode_damage_ack_168(content)}"
                    _log(
                        f"[COMBAT {tag}] server response cmd={cmd} so={send_order} "
                        f"len={len(content) if content else 0}{extra} "
                        f"hex={(content[:24].hex() if content else '')}",
                        console=False,
                    )
                return False
            if cmd == CMD_AUTH_SWITCH_PHYSX_STATE:
                auth3583 = _decode_auth_switch_physx_3583(content)
                own_eid_rx = self_full_pid or (brain.pid if brain.identity_set else (
                    ((1 << 24) | captured_own_fields["slot"]) if captured_own_fields is not None else 0
                ))
                if auth3583 and auth3583.get("err") == 0 and auth3583.get("to_ps") == 4:
                    auth_eid = int(auth3583.get("entity_id") or 0)
                    if own_eid_rx == 0 or auth_eid == 0 or auth_eid == int(own_eid_rx):
                        _push_movement_update(("eject_auth",))
                _log(f"[PLANE {tag}] cmd=3583 auth={auth3583}", console=False)
                return False
            if cmd == 3:
                counter_p = content[:4] if content and len(content) >= 4 else (content or b"")
                pong = _build_packet_sync(
                    0x6D, nr, 0, 3, None, 0,
                    counter_p + b"\x00\x00\x00", udp_key_b, encrypted=False,
                )
                _udp_send_fast(pong, saddr)
                return False
            if cmd == 1:
                if oid is not None:
                    ack_p = _build_packet_sync(
                        0x6B, nr, 0, 2, None, 1,
                        _STRUCT_H.pack((int(oid) + 1) & 0xFFFF),
                        udp_key_b,
                    )
                    _udp_send_fast(ack_p, saddr)
                else:
                    _, response = await oppy_reply_for({"cmd": cmd, "content": content}, udp_key_b, match_code, ack_style="short")
                    if response:
                        _udp_send_fast(response, saddr)
                if ack_state in ("waiting_for_hello_reply", "ack_sent_waiting"):
                    ack_state = "ready_to_send_thunder"
                    handshake_ack_packet = None
                if not startup_sent:
                    await send_startup()
                return False
            if cmd == 2:
                # Server ACK only updates reliable_outbox (done above); never echo cmd=2 or jump-start 447/448 before cmd=1.
                return False
            if cmd == 100:
                # Server RUDP cmd=100 (so=2, oid=0) is ACKed via _ack_server_rudp_sync with exact oid+1 (not hardcoded 0x0200).
                join_match_received = True
                return False
            return False

        while not local_closed:
            mono_now = time.monotonic()
            if watch.report_due(mono_now):
                report_end_status(mono_now)
            # Independent of socket activity: continuous echoes/pings after
            # elimination must not extend the all-controlled-members clock.
            if squad_lifecycle.should_close(mono_now):
                end_reason = LOCAL_SQUAD_DEATH_REASON
                break
            if squad_lifecycle.all_stale(mono_now) and (
                    squad_lifecycle.early or (mono_now - watch.last_valid) >= 45.0):
                end_reason = "udp_inactive"
                _log(f"[UDP {tag}] all squad self-state stale >= {squad_lifecycle.stale_seconds:g}s; ending local session", console=False)
                break
            # Check on EVERY loop iteration, not only a quiet recv timeout.
            # Invalid/wrong-source traffic cannot keep an idle session alive.
            timeout_reason = watch.timeout_reason(mono_now, startup_sent=startup_sent)
            if timeout_reason is not None:
                end_reason = timeout_reason
                break
            if not startup_sent and mono_now - handshake_started > handshake_timeout:
                end_reason = "handshake_timeout"
                break
            if startup_sent and not seen_match_state and startup_mono is not None:
                if not hist_logged_8s and (mono_now - startup_mono) >= 8.0:
                    hist_logged_8s = True
                    _top = sorted(cmd_hist.items(), key=lambda kv: -kv[1])[:12]
                    _log(f"[UDP-HIST {tag}] 8s cmds={_top} samples={cmd_samples}", console=False)
                if (mono_now - startup_mono) >= 45.0:
                    end_reason = "udp_inactive"
                    _log(f"[UDP {tag}] no match state within 45s after startup; ending local session", console=False)
                    break
                if mono_now >= startup_retry_at and startup_retries < 6:
                    startup_retries += 1
                    startup_retry_at = mono_now + 2.5
                    prep_list = list(prepare_packets) if isinstance(prepare_packets, (list, tuple)) else [prepare_packets]
                    for prep_hex in prep_list:
                        _udp_send_fast(bytes.fromhex(prep_hex), remote)
                    _udp_send_fast(post_bytes, remote)
                    _log(f"[UDP {tag}] retransmitted OB56 startup 447/448 retry={startup_retries}", console=False)
            # Retry handshake progress on its own clock. Incoming pings or
            # malformed datagrams must not suppress retransmission of a lost
            # hello/hello-ack packet.
            if (not startup_sent and ack_state in ("waiting_for_hello_reply", "ack_sent_waiting")
                    and mono_now >= handshake_retry_at):
                if ack_state == "ack_sent_waiting" and handshake_ack_packet:
                    _udp_send_fast(handshake_ack_packet, remote)
                    udp_counts['ack_retries'] += 1
                # Retrying the original hello can recover a lost handshake response.
                _udp_send_fast(hello_bytes, remote)
                udp_counts['hello_sends'] += 1
                handshake_retry_at = mono_now + UDP_HANDSHAKE_RETRY_SECONDS

            base_rx_timeout = watch.receive_timeout(
                mono_now, startup_sent=startup_sent,
                default=squad_lifecycle.receive_timeout(mono_now))
            wait_s = reliable_outbox.next_timeout(base_rx_timeout, mono_now)

            if use_native_drain:
                def _pick_tbl_idx(now_ts):
                    if startup_sent and not verbose_pkt_logs:
                        need_2012 = (ENABLE_COMBAT or ENABLE_ACTIVE_SKILL or cs_mode)
                        want_2012 = need_2012 and (
                            last_2012_decode_mono == 0.0
                            or (now_ts - last_2012_decode_mono) >= decode_2012_interval
                        )
                        want_2000 = (
                            last_2000_decode_mono == 0.0
                            or (now_ts - last_2000_decode_mono) >= 1.0
                        )
                        return (1 if want_2012 else 0) + (2 if want_2000 else 0)
                    return -1

                tbl_idx = _pick_tbl_idx(mono_now)
                n_rx, n_wrong, n_skip, hit_cap, ev_list = fast_decoder.drain_udp(
                    rx_fd, remote_ip4_bytes, remote[1],
                    udp_key_b, session_key_b, tbl_idx, 128,
                )
                if n_rx == 0:
                    rx_waiter = loop.create_future()
                    n_rx, n_wrong, n_skip, hit_cap, ev_list = fast_decoder.drain_udp(
                        rx_fd, remote_ip4_bytes, remote[1],
                        udp_key_b, session_key_b, tbl_idx, 128,
                    )
                    if n_rx == 0:
                        timed_out = False
                        def _on_rx_timeout(f=rx_waiter):
                            nonlocal timed_out
                            if not f.done():
                                timed_out = True
                                f.set_result(None)
                        timer_h = loop.call_later(wait_s, _on_rx_timeout)
                        try:
                            await rx_waiter
                        finally:
                            timer_h.cancel()
                            rx_waiter = None
                        if timed_out:
                            await reliable_outbox.flush_retries(loop, sock, remote, time.monotonic())
                            if ack_state == "ready_to_send_thunder" and not startup_sent:
                                await send_startup()
                            continue
                        tbl_idx = _pick_tbl_idx(time.monotonic())
                        n_rx, n_wrong, n_skip, hit_cap, ev_list = fast_decoder.drain_udp(
                            rx_fd, remote_ip4_bytes, remote[1],
                            udp_key_b, session_key_b, tbl_idx, 128,
                        )
                        if n_rx == 0:
                            await reliable_outbox.flush_retries(loop, sock, remote, time.monotonic())
                            if ack_state == "ready_to_send_thunder" and not startup_sent:
                                await send_startup()
                            continue
                    else:
                        rx_waiter = None

                mono_rx = time.monotonic()
                udp_counts['received'] += n_rx
                udp_counts['wrong_source'] += n_wrong
                if n_skip > 0:
                    watch.last_valid = mono_rx
                for is_dec, cmd, _flags, so, oid, ack_order_rx, crc_ok, content in ev_list:
                    if local_closed:
                        break
                    if not is_dec:
                        udp_counts['undecodable'] += 1
                        if startup_sent:
                            candidate = _opaque_lifecycle_header_sync(content, udp_key_b, match_code)
                            watch.note_opaque_header(candidate)
                        rudp_hdr = _parse_rudp_ack_header(content, udp_key_b, ru, nr)
                        if rudp_hdr is not None:
                            _ack_server_rudp_sync(rudp_hdr[0], rudp_hdr[1], rudp_hdr[2], remote, mono_rx)
                        continue
                    if await _handle_decoded_frame(cmd, so, oid, ack_order_rx, crc_ok, content, remote, mono_rx):
                        break
                if not local_closed:
                    await reliable_outbox.flush_retries(loop, sock, remote, time.monotonic())
                    if hit_cap or n_rx >= 64:
                        await asyncio.sleep(0)
                continue

            first_resp = first_saddr = None
            try:
                first_resp, first_saddr = sock.recvfrom(65535)
            except (BlockingIOError, InterruptedError):
                if rx_fd is not None:
                    rx_waiter = loop.create_future()
                    try:
                        first_resp, first_saddr = sock.recvfrom(65535)
                        rx_waiter = None
                    except (BlockingIOError, InterruptedError):
                        timed_out = False
                        def _on_rx_timeout(f=rx_waiter):
                            nonlocal timed_out
                            if not f.done():
                                timed_out = True
                                f.set_result(None)
                        timer_h = loop.call_later(wait_s, _on_rx_timeout)
                        try:
                            await rx_waiter
                        finally:
                            timer_h.cancel()
                            rx_waiter = None
                        if timed_out:
                            await reliable_outbox.flush_retries(loop, sock, remote, time.monotonic())
                            if ack_state == "ready_to_send_thunder" and not startup_sent:
                                await send_startup()
                            continue
                        try:
                            first_resp, first_saddr = sock.recvfrom(65535)
                        except (BlockingIOError, InterruptedError):
                            await reliable_outbox.flush_retries(loop, sock, remote, time.monotonic())
                            if ack_state == "ready_to_send_thunder" and not startup_sent:
                                await send_startup()
                            continue
                else:
                    try:
                        first_resp, first_saddr = await asyncio.wait_for(
                            loop.sock_recvfrom(sock, 65535), timeout=wait_s)
                    except asyncio.TimeoutError:
                        await reliable_outbox.flush_retries(loop, sock, remote, time.monotonic())
                        if ack_state == "ready_to_send_thunder" and not startup_sent:
                            await send_startup()
                        continue
            burst_count = 0
            for _burst_idx in range(512):
                if local_closed:
                    break
                if _burst_idx == 0 and first_resp is not None:
                    resp, saddr = first_resp, first_saddr
                else:
                    try:
                        resp, saddr = sock.recvfrom(65535)
                    except (BlockingIOError, InterruptedError, OSError):
                        break
                burst_count += 1
                if not resp:
                    continue
                udp_counts['received'] += 1
                if saddr != remote:
                    udp_counts['wrong_source'] += 1
                    continue

                mono_pre = time.monotonic()
                if startup_sent and not verbose_pkt_logs:
                    need_2012 = (ENABLE_COMBAT or ENABLE_ACTIVE_SKILL or cs_mode)
                    want_2012 = need_2012 and (last_2012_decode_mono == 0.0 or (mono_pre - last_2012_decode_mono) >= decode_2012_interval)
                    want_2000 = (last_2000_decode_mono == 0.0 or (mono_pre - last_2000_decode_mono) >= 1.0)
                    tbl_idx = (1 if want_2012 else 0) + (2 if want_2000 else 0)
                else:
                    tbl_idx = -1
                if fast_decoder is not None:
                    frame = fast_decoder.decode_pre(resp, udp_key_b, session_key_b, tbl_idx)
                else:
                    cur_decrypt_cmds = _decrypt_table[tbl_idx] if tbl_idx >= 0 else None
                    frame = _decode_packet_sync(
                        resp, udp_key_b, match_code, session_key=session_key_b,
                        pre_layouts=(ru, nr), decrypt_cmds=cur_decrypt_cmds)
                mono_rx = time.monotonic()
                if not frame:
                    udp_counts['undecodable'] += 1
                    if startup_sent:
                        candidate = _opaque_lifecycle_header_sync(resp, udp_key_b, match_code)
                        watch.note_opaque_header(candidate)
                    rudp_hdr = _parse_rudp_ack_header(resp, udp_key_b, ru, nr)
                    if rudp_hdr is not None:
                        _ack_server_rudp_sync(rudp_hdr[0], rudp_hdr[1], rudp_hdr[2], saddr, mono_rx)
                    continue
                if await _handle_decoded_frame(
                    frame.get("cmd"),
                    frame.get("sendOrder"),
                    frame.get("orderId"),
                    frame.get("ackOrder"),
                    bool(frame.get("crcOk")),
                    frame.get("content"),
                    saddr,
                    mono_rx,
                ):
                    break
            if not local_closed:
                await reliable_outbox.flush_retries(loop, sock, remote, time.monotonic())
                if burst_count >= 256:
                    await asyncio.sleep(0)
    except asyncio.CancelledError:
        end_reason = "cancelled"
        raise
    except Exception as exc:
        _log(f"[UDP {tag}] session error type={type(exc).__name__}", console=False)
        print(f"  {tag} UDP session error: {type(exc).__name__}")
    finally:
        # Close the gameplay gate before any cleanup await. This invalidates
        # queued thread tickets and cancels pending movement child I/O.
        life.gate.close()
        stop_event.set()
        first_state_evt.set()
        if not seen_match_state and handshake_failed_evt is not None:
            handshake_failed_evt.set()
        squad_lifecycle.ended(account_id, end_reason, time.monotonic())
        report_end_status(time.monotonic(), reason=end_reason)
        _log(f"[UDP {tag}] ended reason={end_reason} phase={ack_state} "
             f"startup_sent={startup_mono is not None} match_state={seen_match_state} "
             f"hello_sends={udp_counts['hello_sends']} ack_retries={udp_counts['ack_retries']} "
             f"received={udp_counts['received']} wrong_source={udp_counts['wrong_source']} "
             f"undecodable={udp_counts['undecodable']} bad_crc={udp_counts['bad_crc']}", console=False)
        if cmd_hist:
            _top_end = sorted(cmd_hist.items(), key=lambda kv: -kv[1])[:15]
            _log(f"[UDP-HIST {tag}] end cmds={_top_end} samples={cmd_samples}", console=False)
        if cs_mode:
            _log(
                f"[Match] CS Summary {tag} | player={account_id} end={end_reason} | "
                f"distance={cs_session_stats['srv_trv'] / 1000.0:.0f}m dodges={cs_session_stats['obs']} "
                f"homer={cs_session_stats['h248']} drone_hits={cs_session_stats['h8']} "
                f"zone_death={cs_session_stats['zself']} hits={cs_session_stats['ekill']}",
                console=False,
            )
        if squad_done is not None:
            squad_done.setdefault("reasons", {})[tag] = end_reason
            squad_done.setdefault("end_evidence", {})[tag] = {
                "startup_mono": startup_mono, "seen_match_state": seen_match_state,
                "disconnect_mono": disconnect_mono,
                "self_107_matched": life.inactive_107,
                "local_squad_death_policy": end_reason == LOCAL_SQUAD_DEATH_REASON,
            }
        tasks = [t for t in (ping_task, move_task, phase_tick_task) if t]
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        await life.gate.wait_idle()
        if rx_fd is not None:
            try:
                loop.remove_reader(rx_fd)
            except Exception:
                pass
        if sock:
            sock.close()
        if squad_done is not None:
            squad_done["count"] = squad_done.get("count", 0) + 1
            if squad_done["count"] >= squad_done["total"]:
                squad_done["event"].set()

async def _try_login_with_region(rec, account_region, tag):
    uid = rec.get("uid")
    password = rec.get("pass") or rec.get("password")
    open_id = rec.get("open_id")
    access_token = rec.get("access_token")
    platform = rec.get("platform")
    device_entry, device_profile = _get_or_create_device_entry(uid or open_id or tag, account_region)

    if not open_id or not access_token:
        open_id, access_token, platform = await get_guest_token(
            uid, password, region=account_region, device_profile=device_profile
        )
        rec["open_id"] = open_id
        rec["access_token"] = access_token
        rec["platform"] = platform
    platform = int(platform or 4)

    cfg_local = build_region_cfg(account_region)

    login = None
    last_err = None
    for attempt in range(1, 5):
        try:
            login = await asyncio.to_thread(
                major_login, tag, open_id, access_token, cfg_local, platform,
                account_region, device_entry=device_entry, device_profile=device_profile,
            )
            break
        except Exception as e:
            last_err = e
            await asyncio.sleep(min(2.0 * attempt, 10.0))
    if login is None:
        raise RuntimeError(f"{tag} major_login gave up: {last_err}")

    payload = decode_jwt_payload(login["jwt"]) if login.get("jwt") else {}
    lock_reg = (payload.get("lock_region") or "").upper()

    if lock_reg and lock_reg != account_region:
        account_region = lock_reg
        device_entry, device_profile = _get_or_create_device_entry(uid or open_id or tag, lock_reg)
        cfg_local = build_region_cfg(lock_reg)
        login = await asyncio.to_thread(
            major_login, tag, open_id, access_token, cfg_local, platform,
            lock_reg, device_entry=device_entry, device_profile=device_profile,
        )

    if login.get("game_url"):
        surl = str(login["game_url"]).strip()
        if not surl.startswith(("http://", "https://")):
            surl = "https://" + surl
        cfg_local = dict(cfg_local)
        cfg_local["client_url"] = surl.rstrip("/") + "/"

    ld = await asyncio.to_thread(
        get_login_data, tag, open_id, access_token, cfg_local, platform,
        login["jwt"], device_entry=device_entry, device_profile=device_profile,
    )
    return {
        "tag": tag, "uid": uid, "ingame_id": login["account_id"],
        "open_id": open_id, "access_token": access_token, "jwt": login["jwt"],
        "key": _to_bytes(login.get("aes_key") or b""),
        "iv": _to_bytes(login.get("aes_iv") or b""),
        "ts": login.get("server_time", 0),
        "game_server": ld["game_server"], "chat_server": ld["chat_server"],
        "server_url": login.get("game_url"), "name": rec.get("name", "?"),
        "cfg": cfg_local,
        "region": account_region,
        "client_version_code": cfg_local.get("version_code"),
        "device_meta": device_entry,
        "device_profile": device_profile,
    }

async def login_account(rec, cfg, tag):
    account_region = (rec.get("region") or REGION).upper()
    attempts = [account_region]
    for fallback in ("IND", "BD", "ME", "SG", "ID", "TH", "VN", "PK"):
        if fallback not in attempts:
            attempts.append(fallback)
    last_err = None
    for reg in attempts:
        try:
            acct = await _try_login_with_region(rec, reg, tag)
            if reg != account_region:
                rec["region"] = reg
            return acct
        except Exception as e:
            last_err = e
            if "implausible result" in str(e) or "HTTP" in str(e):
                rec["open_id"] = None
                rec["access_token"] = None
                rec["platform"] = None
                continue
            raise
    raise RuntimeError(f"{tag} login failed for all regions: {last_err}")

async def get_guest_token(uid, password, max_retries=6, *, region="BD", device_profile=None):
    url = "https://100067.connect.garena.com/oauth/guest/token/grant"
    reg = str(region or "BD").upper()
    lang = REGION_LANG.get(reg, "en")
    appv = major_login_profile.client_version_for_region(reg)
    vcode = major_login_profile.version_code_for_region(reg)
    if isinstance(device_profile, dict):
        dev = str(device_profile.get("model") or "SM-A155F")
        aver = str(device_profile.get("android_ver") or "14")
    else:
        prof = get_profile(None, reg)
        dev = str(prof.get("model") or "M2012K11AG")
        aver = str(prof.get("android_ver") or "16")
    ua = f"GarenaMSDK/4.0.44({dev} ;Android {aver};{lang};{reg};app {appv} {vcode};)"
    headers = {
        "Host": "100067.connect.garena.com",
        "User-Agent": ua,
        "Content-Type": "application/x-www-form-urlencoded",
        "Accept-Encoding": "gzip, deflate, br",
        "Connection": "close",
    }
    data = {
        "uid": _normalize_uid(uid), "password": password,
        "response_type": "token", "client_type": "2",
        "client_secret": SECRET, "client_id": "100067",
    }
    last_err = None
    for attempt in range(1, max_retries + 1):
        try:
            async with aiohttp.ClientSession() as session:
                async with session.post(url, headers=headers, data=data) as r:
                    if r.status != 200:
                        last_err = f"HTTP {r.status}"
                        await asyncio.sleep(min(2.0 * attempt, 10.0))
                        continue
                    j = await r.json()
                    oid = j.get("open_id")
                    tok = j.get("access_token")
                    plat = j.get("platform", 4)
                    if oid and tok:
                        return oid, tok, int(plat or 4)
                    last_err = f"missing fields: {j}"
        except Exception as e:
            last_err = str(e)
        await asyncio.sleep(min(2.0 * attempt, 10.0))
    raise RuntimeError(f"guest token grant failed: {last_err}")

# Every local UDP session must finish cleanup before requeue. BR's matched
# all-self-107 policy is local evidence, NOT proof of server match completion.
MATCH_ASSIGNMENT_TIMEOUT = 180.0
MATCH_RETRY_DELAY = 5.0
REQUEUE_MIN_DELAY = 1.0  # Existing CS delay range.
REQUEUE_MAX_DELAY = 15.0

def next_requeue_delay(rng=random, match_mode=MATCH_MODE):
    normalize_match_mode(match_mode)
    return next_br_requeue_delay(rng)

def squad_completion_result(expected_tags, reasons, evidence):
    expected = set(expected_tags)
    if not expected or set(reasons) != expected:
        return "unconfirmed"
    if all(reasons[t] == "match_end_103" for t in expected):
        return "confirmed_103"
    allowed = {"match_end_103", "oppy_death_or_end_107", "udp_disconnect", "udp_inactive",
               LOCAL_SQUAD_DEATH_REASON}
    if any(reasons[t] not in allowed for t in expected):
        return "unconfirmed"
    if any(not (evidence.get(t, {}).get("self_107_matched") and
                evidence.get(t, {}).get("seen_match_state"))
           for t in expected if reasons[t] == LOCAL_SQUAD_DEATH_REASON):
        return "unconfirmed"
    # Distinguish a locally observed match from a failed startup. Either way
    # a failed attempt may be retried, but it must not count as a played round.
    if not all(evidence.get(t, {}).get("seen_match_state") for t in expected
               if reasons[t] not in ("match_end_103", "oppy_death_or_end_107")):
        return "unconfirmed"
    return "local_sessions_ended_unconfirmed"



async def _drain_squad_attempt(attempt, match_deadline):
    # Do not inject another cancellation once its cleanup has begun. In
    # particular, a session may already be closing after a local end/disconnect.
    if not attempt.done() and not match_deadline.cleanup_started and not attempt.cancelling():
        attempt.cancel()

    async def drain():
        await asyncio.gather(attempt, return_exceptions=True)

    # Ctrl+C during timer cleanup must wait for the old attempt and then
    # propagate, rather than interrupting cleanup or starting another squad.
    await _await_cleanup_safely(drain())


def _resolve_match_timeout_seconds():
    timeout_sec = BR_MATCH_END_FALLBACK_SECONDS
    try:
        import gameplay_config as _gcfg_mod
        cfg_t = _gcfg_mod.load_config().get('match_timeout_seconds')
        if cfg_t is not None and float(cfg_t) >= 600:
            timeout_sec = float(cfg_t)
    except Exception:
        pass
    return timeout_sec


def _graceful_stop_requested() -> bool:
    p = os.environ.get('GLORY_GRACEFUL_STOP_FILE')
    return bool(p and os.path.exists(p))


async def run_one_squad(batch, region_hint=None, match_mode=MATCH_MODE, *, preauthenticated=False):
    """Run one attempt with a monotonic match-found deadline around all phases."""
    timeout_sec = _resolve_match_timeout_seconds()
    match_deadline = BrMatchEndDeadline(timeout_sec)

    async def attempt_once():
        try:
            return await _run_one_squad(
                batch, region_hint=region_hint, match_mode=match_mode,
                preauthenticated=preauthenticated, match_deadline=match_deadline)
        finally:
            # Close the clock at completion in this task, not later when the
            # caller happens to wake. Do not suppress an already-overdue timer.
            match_deadline.finish_attempt()
            if match_deadline.started_at is not None and not match_deadline.expired.done():
                _log(f'[BR TIMER] Attempt {match_deadline.attempt_id}: local attempt finished; '
                     'its fallback is stopped.', console=False)

    attempt = asyncio.create_task(attempt_once())
    try:
        completed, _ = await asyncio.wait(
            (attempt, match_deadline.expired), return_when=asyncio.FIRST_COMPLETED)
        if match_deadline.expired in completed:
            elapsed = max(0.0, match_deadline.loop.time() - match_deadline.started_at)
            message = (f'BR fallback: attempt {match_deadline.attempt_id} reached {elapsed:.1f} seconds '
                       f'after all squad assignments (limit {match_deadline.seconds:g}); '
                       'not all local ends confirmed. Closing local sessions; '
                       'server match end is unconfirmed.')
            _log('[BR TIMER] ' + message, console=False)
            print(f"  [{datetime.now().strftime('%H:%M:%S')}] {message}", flush=True)
            await _drain_squad_attempt(attempt, match_deadline)
            _log(f'[BR TIMER] Attempt {match_deadline.attempt_id}: fallback cleanup completed.', console=False)
            print('  BR fallback cleanup completed; retrying the same squad.')
            raise BrMatchDeadlineExpired('BR match-end deadline expired; server end unconfirmed')
        return await attempt
    finally:
        match_deadline.close()
        if not attempt.done():
            await _drain_squad_attempt(attempt, match_deadline)


async def _run_one_squad(batch, region_hint=None, match_mode=MATCH_MODE, *,
                         preauthenticated=False, match_deadline):
    # Only the stdin-bridged worker supplies True: its login adapter just copies
    # records that the frontend already authenticated. Direct engine callers
    # retain the old 1.5-second spacing between actual login attempts.
    if type(preauthenticated) is not bool:
        raise TypeError('preauthenticated must be a boolean')
    if not batch:
        return
    try:
        match_mode = normalize_match_mode(match_mode)
    except ValueError as exc:
        print(f'  [Squad] Unsupported match mode: {exc}')
        return False
    movement_settings = movement_settings_for_mode(match_mode)
    spec = mode_spec(match_mode)
    expected_game_mode = spec['game_mode']
    expected_map_id = spec['map_id']
    if region_hint:
        cfg = build_region_cfg(region_hint)
    else:
        cfg = build_region_cfg(batch[0].get('region', REGION))
    logged_in = []
    for i, rec in enumerate(batch):
        tag = '[M]' if i == 0 else f'[S{i}]'
        try:
            acct = await login_account(rec, cfg, tag)
            acct['tag'] = tag
            logged_in.append(acct)
        except Exception as exc:
            print(f'  [Player] {tag} sign-in failed')
        if not preauthenticated:
            await asyncio.sleep(1.5)
    if len(logged_in) != len(batch) or len(logged_in) < 2:
        print('  [Squad] Not all squad players signed in — skipping attempt.')
        return False
    master = logged_in[0]
    slaves = logged_in[1:]
    slave_ids = [int(s['ingame_id']) for s in slaves]
    squad_ids = [int(a['ingame_id']) for a in logged_in]
    try:
        br_lifecycle = BrSquadLifecycle(
            squad_ids,
            early=(False if (spec['game_mode'] == CS_MODE_ID or spec['match_mode'] == BR_RANK_MODE) else None),
        )
    except ValueError as exc:
        print(f'  [Squad] Invalid match timing settings ({exc}); cannot start.')
        return False
    print(f"  [Party] Leader: {master.get('name', '?')}")
    expected_tags = [a['tag'] for a in logged_in]
    match_deadline.expect(expected_tags)
    holder = {'group_id': None, 'team_code': None, 'team_code_ready': asyncio.Event(), 'team_failed': asyncio.Event(), 'slave_joined': set(), 'master_id': None, 'tcp_barrier': TcpSquadBarrier(squad_ids)}
    match_infos = BrMatchAssignments(
        match_deadline, on_started=lambda message: _log('[BR TIMER] ' + message, console=False))
    slave_stop = asyncio.Event()
    slave_tasks = [asyncio.create_task(slave_loop(s, holder, match_infos, slave_stop)) for s in slaves]
    master_task = asyncio.create_task(master_loop(master, slave_ids, holder, match_infos, match_mode=match_mode))
    deadline = time.monotonic() + MATCH_ASSIGNMENT_TIMEOUT
    try:
        while time.monotonic() < deadline:
            if holder['team_failed'].is_set():
                break
            if all((t in match_infos for t in expected_tags)):
                break
            if _graceful_stop_requested():
                print('  [Queue] Stop requested — leaving queue before match.', flush=True)
                break
            if master_task.done():
                try:
                    master_task.result()
                except asyncio.CancelledError:
                    pass
                except Exception as exc:
                    print(f'  [Party] Leader dropped from lobby ({type(exc).__name__})')
                break
            await asyncio.sleep(0.5)
    except BaseException:
        match_deadline.cleanup_started = True
        slave_stop.set()
        for task in slave_tasks + [master_task]:
            task.cancel()
        await asyncio.gather(*slave_tasks + [master_task], return_exceptions=True)
        raise
    missing = [t for t in expected_tags if t not in match_infos]
    if missing:
        match_deadline.cleanup_started = True
        slave_stop.set()
        for t in slave_tasks + [master_task]:
            t.cancel()
        await asyncio.gather(*slave_tasks + [master_task], return_exceptions=True)
        print(f"  [Match] Queue failed for {', '.join(missing)} — retrying soon.")
        return False
    squad_done = {'event': asyncio.Event(), 'count': 0, 'total': len(logged_in), 'started_at': time.time()}
    udp_tasks = []
    tcp_tasks = slave_tasks + [master_task]
    result = False
    try:

        def _u(v):
            return v.get('data') if isinstance(v, dict) else v
        assignments = [match_infos[a['tag']] for a in logged_in]
        endpoints = {_u(r['2']) for r in assignments}
        ids = {str(_u(r.get('1'))) for r in assignments if _u(r.get('1')) not in (None, '', 0)}
        if len(endpoints) != 1 or len(ids) > 1:
            print('  [Match] Players received different match servers — canceling join.')
            return False
        if not all((is_expected_br_assignment(_u(r.get('7')), _u(r.get('8')), expected_queue=match_mode) for r in assignments)):
            print(f"  [Match] Queue mode did not match {spec['label']} — aborting join.")
            return False
        print(f"  [Match] {spec['label']} lobby confirmed.")
        modes = [_u(r.get('7')) for r in assignments]
        resolved_modes = [assignment_mode(value, expected_game_mode) for value in modes]
        if any((value != expected_game_mode for value in resolved_modes)):
            print(f'  [Match] Unexpected game mode assigned — refusing join.')
            return False
        if any((value in (None, '', 0, '0') for value in modes)):
            pass
        br_startups = []
        for a, r5 in zip(logged_in, assignments):
            server_ip_port = _u(r5['2'])
            udp_key = _u(r5['3'])
            join_token = _u(r5['4'])
            match_code = str(_u(r5['42']))
            real_match_id = _u(r5.get('1')) or 0
            real_map_id = _u(r5.get('6')) or expected_map_id
            real_game_mode = assignment_mode(_u(r5.get('7')), expected_game_mode)
            real_match_mode = _u(r5.get('8')) or 1
            real_sleep_ms = _u(r5.get('5')) or 0
            ver_code = str(a.get('client_version_code') or major_login_profile.version_code_for_region(a['region']))
            play_ver = str(a.get('cfg', {}).get('remote_version') or major_login_profile.client_version_for_region(a['region']))
            prep_pkts, post_packet, sess_key_hex = await oppy_build_match_startup_packets(
                join_token, udp_key, match_code, int(a['ingame_id']), real_match_id,
                server_ip=server_ip_port, region=a['region'], client_version=play_ver,
                client_version_code=ver_code, access_token=a['access_token'],
                mode_id=real_game_mode, map_id=real_map_id,
                match_mode_id=real_match_mode,
                return_session_key=True,
            )
            br_startups.append(((server_ip_port, prep_pkts, post_packet, udp_key, match_code, int(a['ingame_id']), a['region'], play_ver), dict(tag=a['tag'], account_jwt=join_token, sleep_ms=real_sleep_ms, squad_done=squad_done, name=a.get('name', '?'), squad_ids=squad_ids, squad_lifecycle=br_lifecycle, layout_source=r5.get('_local_layout_source', 'unknown'), movement_interval=movement_settings['interval'], movement_speed_scale=movement_settings['speed_scale'], movement_position_start_delay_seconds=movement_settings['position_start_delay_seconds'], match_deadline=match_deadline, session_key=sess_key_hex, match_id=real_match_id, cs_mode=(real_game_mode == CS_MODE_ID))))
        for args, kwargs in br_startups:
            udp_tasks.append(asyncio.create_task(play_game_idle(*args, **kwargs)))
        print('  [Match] All players spawned — live gameplay running...')
        # Shield the sessions from an enclosing deadline cancellation. The
        # cleanup below cancels only sessions that are not already closing.
        session_results = await asyncio.shield(
            asyncio.gather(*udp_tasks, return_exceptions=True))
        reasons = squad_done.get('reasons', {})
        if any((isinstance(x, BaseException) for x in session_results)):
            print(f'  [Match] Connection lost during match — retrying')
            return False
        outcome = squad_completion_result(expected_tags, reasons, squad_done.get('end_evidence', {}))
        result = outcome != 'unconfirmed'
        if outcome == 'local_sessions_ended_unconfirmed':
            _log('[Match] local sessions ended; server match end unconfirmed', console=False)
            print('  [Match] Players left match (early finish).')
        elif not result:
            print('  [Match] Match ended before confirming completion — retrying.')
        else:
            _log('[Match] Match finished cleanly with server confirmation', console=False)
            print('  [Match] Match complete! Glory recorded.')
        return result
    except asyncio.CancelledError:
        raise
    except Exception as exc:
        print(f'  [Match] Unexpected match issue: {exc}')
        return False
    finally:
        match_deadline.cleanup_started = True
        # A receiver records its reason synchronously before its first cleanup
        # await. Do not cancel it a second time while its socket/thread cleanup
        # is already underway; cancel remaining live sessions once.
        closing_tags = squad_done.get('reasons', {})
        for account, task in zip(logged_in, udp_tasks):
            if not task.done() and account['tag'] not in closing_tags and not task.cancelling():
                task.cancel()
        await asyncio.gather(*udp_tasks, return_exceptions=True)
        slave_stop.set()
        for task in tcp_tasks:
            if not task.done() and not task.cancelling():
                task.cancel()
        await asyncio.gather(*tcp_tasks, return_exceptions=True)

async def run_squad_game(accounts, region_hint=None, retry_failures=False, match_mode=MATCH_MODE):
    match_mode = normalize_match_mode(match_mode)
    try:
        _reset_udp_log(f'# {datetime.now().isoformat()}\n')
    except Exception:
        pass
    if not accounts:
        return False
    batches = [accounts[i:i + SQUAD_PLAYERS] for i in range(0, len(accounts), SQUAD_PLAYERS)]
    if any((len(batch) < 2 for batch in batches)):
        print('  Each squad needs at least two accounts; cannot start a one-account batch.')
        return False
    for batch_index, batch in enumerate(batches):
        if batch_index:
            delay = next_requeue_delay(match_mode=match_mode)
            print(f'  Waiting {delay:.1f} seconds after the previous squad sessions closed.')
            await asyncio.sleep(delay)
        attempt = 0
        while True:
            attempt += 1
            try:
                if await run_one_squad(batch, region_hint=region_hint, match_mode=match_mode):
                    break
            except asyncio.CancelledError:
                raise
            except BrMatchDeadlineExpired:
                # This local fallback never consumes a requested round. Retry
                # this batch immediately after the completed local cleanup.
                continue
            except Exception as exc:
                print(f'  Squad attempt failed: {type(exc).__name__}')
            if not retry_failures:
                return False
            print(f'  Match attempt {attempt} failed or was unconfirmed; retrying the same squad in {MATCH_RETRY_DELAY:g} seconds. Server-side match state may be unknown.')
            await asyncio.sleep(MATCH_RETRY_DELAY)
    return True

async def start_match_interactive():
    match_mode = MATCH_MODE
    accounts = load_accounts()
    if len(accounts) < 2:
        print(f'  X Need at least 2 accounts (found {len(accounts)})')
        return
    while True:
        try:
            raw = input('  How many matches to run? (1-10000): ').strip()
            match_limit = int(raw)
            if 1 <= match_limit <= 10000:
                break
            print('  ! Enter a number between 1 and 10000')
        except ValueError:
            print('  ! Enter a valid whole number')
        except (EOFError, KeyboardInterrupt):
            print('  Match automation cancelled')
            return
    print(f'  Auto Match enabled: {match_limit} rounds. Press Ctrl+C to stop.')
    print('  WARNING: disconnects/retries do not prove server match completion; IDs may overlap or go offline.')
    for round_no in range(1, match_limit + 1):
        print(f'\n  ===== Match {round_no}/{match_limit} =====')
        try:
            completed = await run_squad_game(accounts, retry_failures=True, match_mode=match_mode)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            print(f'  ! Match {round_no} error: {exc}')
            completed = False
        if not completed:
            print('  Automatic matches stopped: the squad could not be run.')
            return
        if round_no < match_limit:
            delay = next_requeue_delay()
            print(f'  Next match starting {delay:.1f} seconds after local sessions closed...')
            await asyncio.sleep(delay)
    print(f'  Auto Match finished: {match_limit} rounds attempted.')

def main_menu():
    while True:
        print()
        print("                MR. OPPY")
        print()
        print("  1. Gen Accounts")
        print("  2. Join Guild")
        print("  3. Start Match")
        print()
        try:
            choice = input("  > ").strip()
        except (EOFError, KeyboardInterrupt):
            break
        if choice == "1":
            try:
                generate_accounts_interactive()
            except Exception as e:
                print(f"  X {e}")
        elif choice == "2":
            try:
                asyncio.run(join_clan_interactive())
            except Exception as e:
                print(f"  X {e}")
        elif choice == "3":
            try:
                asyncio.run(start_match_interactive())
            except Exception as e:
                print(f"  X {e}")
        else:
            print(f"  ! Invalid choice")
        print()
        try:
            input("  Press Enter to continue...")
        except (EOFError, KeyboardInterrupt):
            break

if __name__ == "__main__":
    try:
        main_menu()
    except KeyboardInterrupt:
        print("\n  interrupted")