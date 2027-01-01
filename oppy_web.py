"""MR. OPPY Web Control Panel."""
from __future__ import annotations

import argparse
import asyncio
import base64
from collections import deque
import csv
from datetime import datetime
import hashlib
import io
import json
import os
from pathlib import Path
import re
import signal
import sys
import threading
import time
import webbrowser

from aiohttp import web

os.environ.setdefault('PROTOCOL_BUFFERS_PYTHON_IMPLEMENTATION', 'python')
if sys.platform == 'win32':
    for _stream in (sys.stdout, sys.stderr):
        try:
            if hasattr(_stream, 'reconfigure'):
                _stream.reconfigure(encoding='utf-8', errors='replace')
        except Exception:
            pass

ROOT = Path(__file__).resolve().parent
os.chdir(ROOT)
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import oppy_engine as br_engine  # noqa: E402
import gameplay_config  # noqa: E402
import oppy_guest as guest_creator  # noqa: E402
import guild_tracker  # noqa: E402
import main as cli_main  # noqa: E402
import oppy_core as oppy  # noqa: E402
import oppy_shield  # noqa: E402
import proxy_pool  # noqa: E402
import rank_config  # noqa: E402
import shared_accounts  # noqa: E402
from shared_accounts import load_accounts  # noqa: E402
import token_cache_policy  # noqa: E402

OPPY_CREDIT = "MR. OPPY"
oppy_shield.verify_credits("oppy_web")

ASSETS_DIR = (ROOT / 'assets').resolve()
WEB_DIST_DIR = (ROOT / 'web_dist').resolve()
_ALLOWED_ASSET_EXTS = {
    '.png', '.jpg', '.jpeg', '.webp', '.svg',
    '.js', '.css', '.woff', '.woff2', '.ico', '.json',
}

ANSI_RE = re.compile(r'\x1b\[[0-9;]*m')
SQUAD_PREFIX_RE = re.compile(r'^\[Squad\s+(\d+)\]\s*(.*)$')
ROUND_RE = re.compile(r'(?:===\s*Round\s+|Match\s+)(\d+)/(\d+)[,\s·]+(?:match\s+)?attempt\s+(\d+)', re.I)
TEAMCODE_RE = re.compile(r'(?:Teamcode\s*=>|\[Party\]\s*Code:)\s*(\S+)')
TCP_CONN_RE = re.compile(r'(?:Tcp Connected\s*=>\s*(.+)|\[Lobby\]\s*(.+?)\s+connected to squad channel)$')
TEAM_RESP_RE = re.compile(r'(?:Team response observed\s*=>\s*(.+?)|\[Party\]\s*Teammate ready:\s*(.+?))\s*(?:\(|$)')
BOT_IN_MATCH_RE = re.compile(r'(?:Bot In Match\s*=>\s*|\[Match\]\s*Player active in match:\s*)(.+)$')
CACHE_OK_RE = re.compile(r'\[CACHE\]\s*(\d+)\s+loaded')
LOGIN_OK_RE = re.compile(r'\[OK\]\s*(\d+)\s*\|\s*(.+?)\s*\|\s*Lvl\d+')
LOGIN_UID_RE = re.compile(r'\[LOGIN\]\s*UID\s+(\d+)')
MEMBER_LOGIN_RE = re.compile(r'(?:\[LOGIN\]\s*Member|Signing in Player)\s+(\d+)/(\d+):')
GEN_LINE_RE = re.compile(r'(?:Gen\s*=>|Created player)\s*\[(\d+)/(\d+)\]')


def _strip_ansi(text: str) -> str:
    return ANSI_RE.sub('', text)


def _decode_jwt_meta(token: str) -> dict | None:
    if not isinstance(token, str) or '.' not in token:
        return None
    parts = token.split('.')
    if len(parts) != 3:
        return None
    try:
        padded = parts[1] + '=' * (-len(parts[1]) % 4)
        claims = json.loads(base64.urlsafe_b64decode(padded.encode('ascii')))
        if not isinstance(claims, dict):
            return None
        return {
            'account_id': claims.get('account_id'),
            'is_emulator': claims.get('is_emulator'),
            'emulator_score': claims.get('emulator_score'),
            'client_version': claims.get('client_version'),
            'release_channel': claims.get('release_channel'),
            'release_version': claims.get('release_version'),
            'exp': claims.get('exp'),
        }
    except Exception:
        return None


def _load_json_dict(path: Path) -> dict:
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding='utf-8'))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _rotation_key_for(rec: dict) -> str | None:
    identity = str(rec.get('uid') or rec.get('access_token') or '')
    if not identity:
        return None
    return hashlib.sha256(identity.encode()).hexdigest()


def _as_int(value, default: int = 0) -> int:
    try:
        return int(value) if value is not None and str(value).strip() != '' else default
    except (TypeError, ValueError):
        return default


def _safe_accounts_snapshot() -> list[dict]:
    accs_path = ROOT / 'accs.txt'
    accounts = load_accounts(str(accs_path), preserve_slots=True)
    cache = _load_json_dict(ROOT / 'token_cache.json')
    rotation = _load_json_dict(ROOT / 'device_rotation.json')
    now = time.time()
    out = []
    for idx, rec in enumerate(accounts, 1):
        if rec is None:
            out.append({
                'slot': idx,
                'squad_no': (idx - 1) // 4 + 1,
                'valid': False,
                'uid': '',
                'name': 'Invalid row',
                'region': '',
                'ingame_id': 0,
                'level': 0,
                'exp': 0,
                'likes': 0,
                'honor_score': None,
                'br_rank': 0,
                'clan_id': 0,
                'device_model': '',
                'device_id': '',
                'reported_ip': '',
                'cached': False,
                'cache_valid': False,
                'cache_ttl_left': 0,
                'skill_equipped': False,
                'jwt_meta': None,
            })
            continue
        uid = str(rec.get('uid') or '')
        rkey = _rotation_key_for(rec)
        rot = rotation.get(rkey, {}) if rkey else {}
        centry = cache.get(uid)
        cache_valid = False
        cache_ttl_left = 0
        jwt_meta = None
        if isinstance(centry, dict):
            # Rehydrate hex bytes just for valid_session check
            probe = dict(centry)
            for kf in ('aes_ak', 'iv_i'):
                val = probe.get(kf)
                if isinstance(val, dict) and '__bytes_hex__' in val:
                    try:
                        probe[kf] = bytes.fromhex(val['__bytes_hex__'])
                    except ValueError:
                        pass
                elif isinstance(val, str):
                    try:
                        probe[kf] = bytes.fromhex(val)
                    except ValueError:
                        pass
            if isinstance(probe.get('login_payload_data'), dict) and '__bytes_hex__' in probe['login_payload_data']:
                try:
                    probe['login_payload_data'] = bytes.fromhex(probe['login_payload_data']['__bytes_hex__'])
                except ValueError:
                    pass
            cache_valid = bool(
                token_cache_policy.valid_session(probe, now, oppy.TOKEN_CACHE_TTL)
                and probe.get('mobile_payload')
            )
            if cache_valid and isinstance(centry.get('cached_at'), (int, float)):
                cache_ttl_left = max(0, int((float(centry['cached_at']) + oppy.TOKEN_CACHE_TTL) - now))
            jwt_meta = _decode_jwt_meta(centry.get('token', ''))
        elif rec.get('jwt'):
            jwt_meta = _decode_jwt_meta(rec.get('jwt', ''))
        nickname = (centry.get('nickname') if isinstance(centry, dict) else None) or rec.get('name') or ''
        ingame_id = (
            (centry.get('account_id') if isinstance(centry, dict) else None)
            or rec.get('ingame_id')
            or (jwt_meta.get('account_id') if isinstance(jwt_meta, dict) else None)
            or 0
        )
        out.append({
            'slot': idx,
            'squad_no': (idx - 1) // 4 + 1,
            'valid': True,
            'uid': uid,
            'name': nickname,
            'region': str(rec.get('region') or 'IND').upper(),
            'ingame_id': _as_int(ingame_id),
            'level': _as_int(centry.get('level') if isinstance(centry, dict) else 0),
            'exp': _as_int(centry.get('exp') if isinstance(centry, dict) else 0),
            'likes': _as_int(centry.get('likes') if isinstance(centry, dict) else 0),
            'honor_score': (_as_int(centry.get('honor_score')) if isinstance(centry, dict) and centry.get('honor_score') is not None else None),
            'br_rank': _as_int(centry.get('br_rank') if isinstance(centry, dict) else 0),
            'clan_id': _as_int(centry.get('clan_id') if isinstance(centry, dict) else 0),
            'device_model': rot.get('profile_id', ''),
            'device_id': rot.get('device_id', ''),
            'reported_ip': rot.get('reported_ip', ''),
            'cached': isinstance(centry, dict),
            'cache_valid': cache_valid,
            'cache_ttl_left': cache_ttl_left,
            'skill_equipped': bool(rot.get('skill_equipped')),
            'jwt_meta': jwt_meta,
        })
    return out


class PanelController:
    def __init__(self):
        self.logs: deque[dict] = deque(maxlen=1200)
        self.next_log_id = 1
        self.rev: int = 1
        self.accounts_rev: int = 1
        self.subscribers: set[asyncio.Queue] = set()
        self._pending_logs: list[dict] = []
        self._dirty_squads: set[int] = set()
        self._flush_task: asyncio.Task | None = None
        self.proc: asyncio.subprocess.Process | None = None
        self.runner_task: asyncio.Task | None = None
        self.gen_proc: asyncio.subprocess.Process | None = None
        self.gen_task: asyncio.Task | None = None
        self.squad_procs: dict[int, asyncio.subprocess.Process] = {}
        self.squad_tasks: dict[int, asyncio.Task] = {}
        self.squad_graceful_files: dict[int, Path] = {}
        self.squad_stopping: set[int] = set()
        self.mode: str | None = None  # 'matches' | 'generate' | 'guild'
        self.match_mode: str = rank_config.MATCH_MODE
        self.status: str = 'idle'     # 'idle' | 'running' | 'stopping'
        self.graceful_stop: bool = False
        self._graceful_stop_file: Path | None = None
        self.rounds: int = 0
        self.completed_rounds: int = 0
        self.gen_created: int = 0
        self.gen_total: int = 0
        self.started_at: float | None = None
        self.squads: dict[int, dict] = {}
        self.guild_results: list[dict] = []
        self.tool_results: list[dict] = []
        self._init_squads_from_file()

    def _init_squads_from_file(self):
        accounts = _safe_accounts_snapshot()
        grouped: dict[int, list[dict]] = {}
        for acc in accounts:
            grouped.setdefault(acc['squad_no'], []).append(acc)
        new_squads: dict[int, dict] = {}
        for sq_no, members in sorted(grouped.items()):
            prev = self.squads.get(sq_no, {})
            eligibility_issue = None
            valid_members = [m for m in members if m['valid']]
            if len(members) < 2 or len(valid_members) < 2:
                eligibility_issue = 'Needs at least 2 valid accounts'
            elif len(valid_members) != len(members):
                eligibility_issue = 'Contains an invalid row'
            else:
                regions = {m['region'] for m in valid_members}
                uids = {m['uid'] for m in valid_members}
                if len(regions) != 1:
                    eligibility_issue = 'Mixed account regions'
                elif len(uids) != len(valid_members):
                    eligibility_issue = 'Duplicate UID in squad'
            prev_members = {m['uid']: m for m in prev.get('members', []) if m.get('uid')}
            member_rows = []
            for m in members:
                pm = prev_members.get(m['uid'], {})
                member_rows.append({
                    **m,
                    'live_status': pm.get('live_status', 'idle'),
                })
            new_squads[sq_no] = {
                'squad_no': sq_no,
                'eligible': eligibility_issue is None,
                'eligibility_issue': eligibility_issue,
                'phase': prev.get('phase', 'idle'),
                'round': prev.get('round', 0),
                'rounds': prev.get('rounds', 0),
                'completed_rounds': prev.get('completed_rounds', 0),
                'attempt': prev.get('attempt', 0),
                'teamcode': prev.get('teamcode', ''),
                'match_started_at': prev.get('match_started_at'),
                'running': bool(prev.get('running', False) or (sq_no in self.squad_tasks)),
                'stopping': bool(prev.get('stopping', False) or (sq_no in self.squad_stopping)),
                'match_mode': prev.get('match_mode', self.match_mode),
                'match_mode_label': prev.get('match_mode_label', rank_config.mode_spec(self.match_mode)['label']),
                'status_text': prev.get('status_text') or (eligibility_issue or 'Ready'),
                'members': member_rows,
            }
        self.squads = new_squads

    def _runner_payload(self, guilds_list: list[dict] | None = None) -> dict:
        guilds = guilds_list if guilds_list is not None else guild_tracker.cached_guild_summaries()
        weekly_glory_sum = sum(int(g.get('weekly_glory') or 0) for g in guilds)
        weekly_gained_sum = sum(int(g.get('weekly_gained') or 0) for g in guilds)
        return {
            'status': self.status,
            'graceful_stop': self.graceful_stop,
            'mode': self.mode,
            'match_mode': self.match_mode,
            'match_mode_label': rank_config.mode_spec(self.match_mode)['label'],
            'guilds_total_weekly_glory': weekly_glory_sum,
            'guilds_total_weekly_gained': weekly_gained_sum,
            'active_squad_nos': sorted(k for k, v in self.squads.items() if v.get('running')),
            'rounds': self.rounds,
            'completed_rounds': self.completed_rounds,
            'gen_created': self.gen_created,
            'gen_total': self.gen_total,
            'started_at': self.started_at,
            'pid': self.proc.pid if self.proc and self.proc.returncode is None else None,
            'rust_native': bool(getattr(br_engine, 'HAS_RUST_NATIVE', False)),
        }

    def snapshot(self) -> dict:
        self._init_squads_from_file()
        accounts = _safe_accounts_snapshot()
        guilds = guild_tracker.cached_guild_summaries(accounts)
        return {
            'rev': self.rev,
            'accounts_rev': self.accounts_rev,
            'runner': self._runner_payload(guilds),
            'supported_modes': rank_config.list_modes(),
            'accounts': accounts,
            'squads': [self.squads[k] for k in sorted(self.squads)],
            'guilds': guilds,
            'regions': list(br_engine.REGION_LIST),
            'gameplay': gameplay_config.load_config(),
            'guild_results': self.guild_results,
            'tool_results': self.tool_results,
            'proxies': proxy_pool.status_snapshot(),
            'logs': list(self.logs)[-250:],
        }

    def _broadcast(self, event: str, data: dict):
        dead = []
        for q in self.subscribers:
            try:
                q.put_nowait((event, data))
            except asyncio.QueueFull:
                try:
                    q.get_nowait()
                    q.put_nowait((event, data))
                except Exception:
                    dead.append(q)
        for q in dead:
            self.subscribers.discard(q)

    def _schedule_flush(self):
        if not self.subscribers:
            return
        if self._flush_task is not None and not self._flush_task.done():
            return
        try:
            loop = asyncio.get_running_loop()
            self._flush_task = loop.create_task(self._flush_soon())
        except RuntimeError:
            self._flush_now()

    async def _flush_soon(self):
        await asyncio.sleep(0.085)
        self._flush_now()

    def _flush_now(self):
        if not (self._pending_logs or self._dirty_squads):
            return
        logs_batch = self._pending_logs[:120]
        self._pending_logs = self._pending_logs[120:]
        squad_nos = sorted(self._dirty_squads)
        self._dirty_squads.clear()
        squads_batch = [self.squads[n] for n in squad_nos if n in self.squads]
        self._broadcast('batch', {
            'rev': self.rev,
            'logs': logs_batch,
            'squads': squads_batch,
            'runner': self._runner_payload(),
        })
        if self._pending_logs:
            self._schedule_flush()

    def push_state(self, *, accounts_changed: bool = True):
        self.rev += 1
        if accounts_changed:
            self.accounts_rev += 1
        if self._flush_task is not None and not self._flush_task.done():
            self._flush_task.cancel()
        self._pending_logs.clear()
        self._dirty_squads.clear()
        self._broadcast('state', self.snapshot())

    def add_log(self, raw_line: str, default_source: str = 'System'):
        clean = _strip_ansi(raw_line).rstrip('\r\n')
        if not clean.strip():
            return
        source = default_source
        squad_no = None
        body = clean.strip()
        m = SQUAD_PREFIX_RE.match(body)
        if m:
            squad_no = int(m.group(1))
            source = f'Squad {squad_no}'
            body = m.group(2).strip()

        lower = body.lower()
        level = 'info'
        if any(k in lower for k in (
            'error', 'failed', 'stopped at', 'http 4', 'http 5', 'missing', 'exception',
            'invalid', 'skipping this squad', '[blocked]', 'canceled', 'sign-in failed',
            'connection lost', 'dropped from lobby',
        )):
            level = 'err'
        elif any(k in lower for k in (
            'retry', 'retrying', 'fallback', 'incomplete', 'not received', 'falling back',
            'not confirmed', 'warning', 'cool-down', 'timed out', 'ended early', 'expired',
            'rate-limit', 'paused', 'reconnecting',
        )):
            level = 'warn'
        elif any(k in lower for k in (
            '[+] ', 'match started', 'match found!', 'match complete!', 'bot in match',
            'player active in match:', 'tcp connected', 'connected to squad channel',
            'teamcode =>', '[party] code:', 'requested rounds finished',
            'requested matches finished', 'request accepted', 'gen =>', 'created player',
            'account created', 'glory recorded', 'teammate ready:',
        )):
            level = 'ok'

        entry = {
            'id': self.next_log_id,
            'ts': time.time(),
            'time': datetime.now().strftime('%H:%M:%S'),
            'source': source,
            'squad_no': squad_no,
            'level': level,
            'text': body,
        }
        self.next_log_id += 1
        self.logs.append(entry)
        self._update_squad_from_line(squad_no, body)
        self._pending_logs.append(entry)
        gm = GEN_LINE_RE.search(body)
        if gm:
            self.gen_created = int(gm.group(1))
            self.gen_total = int(gm.group(2))
            self.push_state()
            return
        self._schedule_flush()

    def _update_squad_from_line(self, squad_no: int | None, body: str):
        if squad_no is None or squad_no not in self.squads:
            return
        sq = self.squads[squad_no]
        changed = False

        rm = ROUND_RE.search(body)
        if rm:
            sq['round'] = int(rm.group(1))
            sq['rounds'] = int(rm.group(2))
            sq['attempt'] = int(rm.group(3))
            sq['teamcode'] = ''
            sq['match_started_at'] = None
            sq['phase'] = 'logging_in'
            sq['status_text'] = f"Round {sq['round']}/{sq['rounds']} · Attempt {sq['attempt']} logging in"
            for mem in sq['members']:
                mem['live_status'] = 'waiting'
            changed = True

        mm = MEMBER_LOGIN_RE.search(body)
        if mm:
            idx = int(mm.group(1)) - 1
            if 0 <= idx < len(sq['members']):
                sq['members'][idx]['live_status'] = 'logging_in'
                changed = True

        cm = CACHE_OK_RE.search(body)
        if cm:
            acc_id = int(cm.group(1))
            for mem in sq['members']:
                if mem['ingame_id'] == acc_id or mem['live_status'] == 'logging_in':
                    if mem['ingame_id'] == acc_id:
                        mem['live_status'] = 'cached'
                        changed = True
                        break

        om = LOGIN_OK_RE.search(body)
        if om:
            acc_id = int(om.group(1))
            nick = om.group(2).strip()
            for mem in sq['members']:
                if mem['live_status'] == 'logging_in' or mem['ingame_id'] == acc_id:
                    mem['ingame_id'] = acc_id
                    mem['name'] = nick
                    mem['live_status'] = 'logged_in'
                    changed = True
                    break

        tcm = TCP_CONN_RE.search(body)
        if tcm:
            name = (tcm.group(1) or tcm.group(2) or '').strip()
            sq['phase'] = 'tcp_connecting'
            sq['status_text'] = 'Connecting squad to lobby channel'
            for mem in sq['members']:
                if mem['name'] == name or mem['uid'] == name:
                    mem['live_status'] = 'tcp_connected'
            changed = True

        if ('All TCP connections ready' in body or 'Team create packet sent' in body
                or '[Party] Full squad in lobby' in body or '[Party] Sending team invite' in body):
            sq['phase'] = 'creating_team'
            sq['status_text'] = f"Creating {rank_config.mode_spec(self.match_mode)['label']} squad"
            changed = True

        tcode = TEAMCODE_RE.search(body)
        if tcode:
            sq['teamcode'] = tcode.group(1)
            sq['phase'] = 'waiting_team'
            sq['status_text'] = f"Party {sq['teamcode']} · waiting for teammates"
            changed = True

        trm = TEAM_RESP_RE.search(body)
        if trm:
            name = (trm.group(1) or trm.group(2) or '').strip()
            for mem in sq['members']:
                if mem['name'] == name or mem['uid'] == name:
                    mem['live_status'] = 'team_joined'
            changed = True

        if 'Starting Match' in body or 'Match Started' in body or 'searching for match' in body or 'Match found!' in body:
            sq['phase'] = 'starting_match'
            if 'Match Started' in body or 'Match found!' in body or sq.get('match_started_at') is None:
                sq['match_started_at'] = time.time()
            sq['status_text'] = f"Party {sq['teamcode']} · match starting"
            changed = True

        bim = BOT_IN_MATCH_RE.search(body)
        if bim:
            name = bim.group(1).strip()
            sq['phase'] = 'in_match'
            if sq.get('match_started_at') is None:
                sq['match_started_at'] = time.time()
            sq['status_text'] = f"In match (Round {sq['round']}/{sq['rounds']})"
            for mem in sq['members']:
                if mem['name'] == name or mem['uid'] == name:
                    mem['live_status'] = 'in_match'
            changed = True

        if 'Next round begins after' in body or 'next match starts' in body:
            if sq.get('phase') not in ('cooldown', 'completed'):
                sq['completed_rounds'] = int(sq.get('completed_rounds') or 0) + 1
                self.completed_rounds += 1
            sq['match_started_at'] = None
            sq['phase'] = 'cooldown'
            sq['status_text'] = body
            changed = True
        elif 'retrying' in body.lower() or 'Team code not received' in body or 'No team code yet' in body:
            sq['match_started_at'] = None
            sq['phase'] = 'retrying'
            sq['status_text'] = body
            changed = True
        elif 'skipping this squad' in body or 'Worker stopped' in body or 'Squad stopped' in body:
            sq['match_started_at'] = None
            sq['phase'] = 'skipped'
            sq['status_text'] = body
            changed = True
        elif 'Requested rounds finished' in body or 'Requested matches finished' in body:
            if sq.get('phase') not in ('cooldown', 'completed'):
                sq['completed_rounds'] = int(sq.get('completed_rounds') or 0) + 1
                self.completed_rounds += 1
                sq['status_text'] = 'Completed all requested rounds'
            sq['match_started_at'] = None
            sq['phase'] = 'completed'
            changed = True

        if changed:
            self._dirty_squads.add(squad_no)

    async def _stream_process(self, proc: asyncio.subprocess.Process, source: str):
        pending = b''
        assert proc.stdout is not None
        while True:
            chunk = await proc.stdout.read(4096)
            if not chunk:
                break
            pending += chunk
            while b'\n' in pending:
                line, pending = pending.split(b'\n', 1)
                self.add_log(line.decode('utf-8', errors='replace'), source)
        if pending:
            self.add_log(pending.decode('utf-8', errors='replace'), source)

    def _sync_global_runner_state(self):
        if self.gen_task is not None and not self.gen_task.done():
            self.mode = 'generate'
            self.proc = self.gen_proc
            return
        active_nos = [n for n, t in self.squad_tasks.items() if not t.done()]
        if active_nos:
            self.mode = 'matches'
            if all(n in self.squad_stopping for n in active_nos):
                self.status = 'stopping'
            else:
                self.status = 'running'
            self.graceful_stop = bool(self.squad_stopping)
            first_proc = self.squad_procs.get(active_nos[0])
            self.proc = first_proc
            return
        self.proc = None
        self.status = 'idle'
        self.graceful_stop = False
        self.mode = None
        self.started_at = None

    async def start_matches(self, rounds: int, match_mode: str = rank_config.MATCH_MODE,
                            squad_nos: list[int] | None = None):
        if self.gen_task is not None and not self.gen_task.done():
            raise web.HTTPConflict(text='Stop Guest Generator before starting matches')
        if not 1 <= rounds <= 10000:
            raise web.HTTPBadRequest(text='Rounds must be between 1 and 10000')
        try:
            mode_code = rank_config.require_mode(match_mode)
        except ValueError as exc:
            raise web.HTTPBadRequest(text=str(exc)) from exc
        spec = rank_config.mode_spec(mode_code)
        self._init_squads_from_file()
        eligible_nos = [n for n, s in sorted(self.squads.items()) if s['eligible']]
        if not eligible_nos:
            raise web.HTTPBadRequest(text='No eligible squads in accs.txt (need 2-4 unique accounts per squad in the same region)')
        if squad_nos:
            req_set = {int(n) for n in squad_nos}
            target_nos = [n for n in eligible_nos if n in req_set]
            if not target_nos:
                raise web.HTTPBadRequest(text='None of the selected squads are eligible to start')
        else:
            target_nos = eligible_nos

        launch_nos = [
            n for n in target_nos
            if n not in self.squad_tasks or self.squad_tasks[n].done()
        ]
        if not launch_nos:
            raise web.HTTPConflict(text='Selected squad(s) are already running')

        self.mode = 'matches'
        self.match_mode = mode_code
        self.status = 'running'
        self.rounds = rounds
        if self.started_at is None:
            self.started_at = time.time()

        async def _run_one_squad_worker(sq_no: int, stop_flag: Path):
            env = dict(
                os.environ,
                PYTHONIOENCODING='utf-8',
                PYTHONUTF8='1',
                GLORY_GRACEFUL_STOP_FILE=str(stop_flag),
            )
            proc: asyncio.subprocess.Process | None = None
            try:
                cmd = [
                    sys.executable, '-u', str(Path(__file__).resolve()),
                    '--worker-matches', str(rounds),
                    '--worker-mode', mode_code,
                    '--worker-squads', str(sq_no),
                ]
                proc = await asyncio.create_subprocess_exec(
                    *cmd,
                    cwd=str(ROOT),
                    env=env,
                    stdin=asyncio.subprocess.PIPE,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.STDOUT,
                )
                self.squad_procs[sq_no] = proc
                self._sync_global_runner_state()
                self.push_state()
                await self._stream_process(proc, f'Squad {sq_no}')
                rc = await proc.wait()
                self.add_log(f'Match runner exited (code {rc}).', f'Squad {sq_no}')
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                self.add_log(f'Match runner error: {type(exc).__name__}: {exc}', f'Squad {sq_no}')
            finally:
                self.squad_procs.pop(sq_no, None)
                self.squad_tasks.pop(sq_no, None)
                self.squad_stopping.discard(sq_no)
                gf = self.squad_graceful_files.pop(sq_no, None)
                if gf is not None:
                    try:
                        gf.unlink(missing_ok=True)
                    except OSError:
                        pass
                sq = self.squads.get(sq_no)
                if sq is not None:
                    sq['running'] = False
                    sq['stopping'] = False
                    sq['match_started_at'] = None
                    if sq.get('phase') not in ('completed', 'skipped'):
                        sq['phase'] = 'idle'
                        sq['status_text'] = sq.get('eligibility_issue') or 'Stopped'
                self._sync_global_runner_state()
                self.push_state()

        now_ms = int(time.time() * 1000)
        for sq_no in launch_nos:
            stop_flag = ROOT / f'.graceful_stop_sq{sq_no}_{now_ms}.flag'
            try:
                stop_flag.unlink(missing_ok=True)
            except OSError:
                pass
            self.squad_graceful_files[sq_no] = stop_flag
            self.squad_stopping.discard(sq_no)
            sq = self.squads[sq_no]
            sq['running'] = True
            sq['stopping'] = False
            sq['match_mode'] = mode_code
            sq['match_mode_label'] = spec['label']
            sq['phase'] = 'starting'
            sq['rounds'] = rounds
            sq['round'] = 0
            sq['completed_rounds'] = 0
            sq['attempt'] = 0
            sq['teamcode'] = ''
            sq['match_started_at'] = None
            sq['status_text'] = f"Starting {spec['label']}..."
            t = asyncio.create_task(_run_one_squad_worker(sq_no, stop_flag))
            self.squad_tasks[sq_no] = t
        self._sync_global_runner_state()
        self.push_state()

    async def start_generate(self, count: int, name_prefix: str, region: str,
                             clan_id: str = '', threads: int = 3,
                             post_actions: dict | None = None,
                             use_proxy: bool | None = None):
        if (self.gen_task is not None and not self.gen_task.done()) or any(
            not t.done() for t in self.squad_tasks.values()
        ):
            raise web.HTTPConflict(text='Stop active runner before generating accounts')
        if not 1 <= count <= 100:
            raise web.HTTPBadRequest(text='Count must be between 1 and 100')
        proxy_on = (proxy_pool.is_enabled() if use_proxy is None else bool(use_proxy)) and proxy_pool.count() > 0
        max_threads = 100 if proxy_on else 10
        if not 1 <= threads <= max_threads:
            raise web.HTTPBadRequest(text=f'Threads must be between 1 and {max_threads}')
        region = region.upper().strip()
        if region not in br_engine.REGION_LIST:
            raise web.HTTPBadRequest(text=f'Unsupported region: {region}')
        name_prefix = (name_prefix or 'OPPY').strip() or 'OPPY'
        clan_id = str(clan_id or '').strip()
        if clan_id and not clan_id.isdigit():
            raise web.HTTPBadRequest(text='Auto-join Guild ID must be numeric')
        opts = dict(post_actions or {})
        friend_uid = str(opts.get('friend_uid') or '').strip()
        if friend_uid and not friend_uid.isdigit():
            raise web.HTTPBadRequest(text='Friend target UID must be numeric')

        self.mode = 'generate'
        self.status = 'running'
        self.rounds = count
        self.gen_created = 0
        self.gen_total = count
        self.started_at = time.time()
        self.push_state()

        async def _run():
            try:
                env = dict(os.environ, PYTHONIOENCODING='utf-8', PYTHONUTF8='1')
                cmd = [
                    sys.executable, '-u', str(Path(__file__).resolve()),
                    '--worker-generate', str(count), name_prefix, region,
                    '--worker-threads', str(threads),
                ]
                if clan_id:
                    cmd.extend(['--worker-clan', clan_id])
                cmd.extend(['--worker-proxy', '1' if proxy_on else '0'])
                if any(opts.get(k) for k in ('bio', 'c_bundle', 'emote', 'friend_uid')):
                    cmd.extend(['--worker-opts', json.dumps(opts)])
                self.gen_proc = await asyncio.create_subprocess_exec(
                    *cmd,
                    cwd=str(ROOT),
                    env=env,
                    stdin=asyncio.subprocess.PIPE,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.STDOUT,
                )
                self.proc = self.gen_proc
                self.push_state()
                await self._stream_process(self.gen_proc, 'Generator')
                rc = await self.gen_proc.wait()
                self.add_log(f'Guest generator finished (code {rc}).', 'Generator')
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                self.add_log(f'Generator error: {type(exc).__name__}: {exc}', 'Generator')
            finally:
                self.gen_proc = None
                self.gen_task = None
                self._sync_global_runner_state()
                self.push_state()

        self.gen_task = asyncio.create_task(_run())
        self.runner_task = self.gen_task

    async def _stop_proc(self, proc: asyncio.subprocess.Process):
        try:
            if proc.stdin and not proc.stdin.is_closing():
                proc.stdin.write(b'STOP\n')
                await proc.stdin.drain()
                proc.stdin.close()
        except Exception:
            pass
        try:
            await asyncio.wait_for(proc.wait(), timeout=10)
        except asyncio.TimeoutError:
            if proc.returncode is None:
                try:
                    proc.terminate()
                except ProcessLookupError:
                    pass
                try:
                    await asyncio.wait_for(proc.wait(), timeout=4)
                except asyncio.TimeoutError:
                    if proc.returncode is None:
                        try:
                            proc.kill()
                        except ProcessLookupError:
                            pass
                        await proc.wait()

    async def stop_runner(self, force: bool = False, squad_no: int | None = None):
        if squad_no is None and self.gen_task is not None and not self.gen_task.done() and self.gen_proc:
            self.status = 'stopping'
            self.add_log('Stopping Guest generator...', 'Generator')
            self.push_state()
            await self._stop_proc(self.gen_proc)
            return

        if squad_no is not None:
            target_nos = [int(squad_no)] if int(squad_no) in self.squad_tasks else []
        else:
            target_nos = sorted(n for n, t in self.squad_tasks.items() if not t.done())
        if not target_nos:
            return

        if not force:
            changed = False
            for sn in target_nos:
                if sn in self.squad_stopping:
                    continue
                self.squad_stopping.add(sn)
                gf = self.squad_graceful_files.get(sn)
                if gf is not None:
                    try:
                        gf.write_text('drain\n', encoding='utf-8')
                    except OSError:
                        pass
                proc = self.squad_procs.get(sn)
                if proc and proc.stdin and not proc.stdin.is_closing():
                    try:
                        proc.stdin.write(b'DRAIN\n')
                        await proc.stdin.drain()
                    except Exception:
                        pass
                sq = self.squads.get(sn)
                if sq is not None:
                    sq['stopping'] = True
                    sq['phase'] = 'draining'
                    sq['status_text'] = (
                        f"Graceful stop: finishing {int(sq.get('live_matches') or 1)} live match(es)..."
                    )
                self.add_log(
                    'Graceful stop requested: halted new matchmaking; waiting for live match(es) to finish...',
                    f'Squad {sn}',
                )
                changed = True
            if changed:
                self._sync_global_runner_state()
                self.push_state()
            return

        force_procs = []
        for sn in target_nos:
            self.squad_stopping.add(sn)
            sq = self.squads.get(sn)
            if sq is not None:
                sq['stopping'] = True
            proc = self.squad_procs.get(sn)
            if proc is not None:
                force_procs.append(proc)
            self.add_log('Force stopping runner and cleaning up child workers...', f'Squad {sn}')
        self._sync_global_runner_state()
        self.push_state()
        if force_procs:
            await asyncio.gather(*(self._stop_proc(p) for p in force_procs), return_exceptions=True)

    async def join_guild(self, guild_id: str, uids: list[str]) -> list[dict]:
        if not guild_id.isdigit():
            raise web.HTTPBadRequest(text='Guild ID must be numeric')
        accounts = load_accounts(str(ROOT / 'accs.txt'))
        selected = [a for a in accounts if not uids or str(a.get('uid')) in uids]
        if not selected:
            raise web.HTTPBadRequest(text='No matching accounts selected')
        self.add_log(f'Sending guild join requests to {guild_id} for {len(selected)} account(s)...', 'Guild')
        sem = asyncio.Semaphore(5)

        async def _one(rec):
            uid = str(rec.get('uid'))
            name = rec.get('name') or uid
            async with sem:
                try:
                    ad = await cli_main.login(rec)
                    ok, detail = await oppy.join_clan(
                        ad['token'], guild_id,
                        server_url=ad.get('server_url'),
                        release_version=ad.get('release_version') or 'OB56',
                        return_detail=True,
                    )
                    nick = ad.get('nickname') or name
                    ig_id = ad.get('account_id') or rec.get('ingame_id') or 0
                    self.add_log(f'{nick} ({uid}): {detail}', 'Guild')
                    return {'uid': uid, 'ingame_id': int(ig_id) if str(ig_id).isdigit() else 0, 'name': nick, 'ok': bool(ok), 'status': detail}
                except Exception as exc:
                    err = type(exc).__name__
                    self.add_log(f'{name} ({uid}): {err}', 'Guild')
                    return {'uid': uid, 'ingame_id': int(rec.get('ingame_id') or 0), 'name': name, 'ok': False, 'status': err}

        results = list(await asyncio.gather(*(_one(rec) for rec in selected)))
        self.guild_results = results
        first_reg = str((selected[0].get('region') if selected else '') or 'BD').upper()
        guild_tracker.add_watched_guild(guild_id, first_reg)
        ok_uids = [str(r['uid']) for r in results if r.get('ok') and r.get('uid')]
        rec_uids = ok_uids or [str(a.get('uid')) for a in selected if a.get('uid')]
        guild_tracker.record_guild_members(guild_id, rec_uids, first_reg)
        try:
            await guild_tracker.fetch_guild_info(guild_id, region=first_reg, force=True)
        except Exception:
            pass
        self.push_state()
        return results

    async def refresh_guilds(self, *, force: bool = False, broadcast: bool = True) -> list[dict]:
        clans = guild_tracker.discover_tracked_clans()
        if clans:
            await asyncio.gather(
                *(guild_tracker.fetch_guild_info(cid, region=reg, force=force) for cid, reg in clans),
                return_exceptions=True,
            )
        accounts = _safe_accounts_snapshot()
        guilds = guild_tracker.cached_guild_summaries(accounts)
        if broadcast and self.subscribers:
            self._broadcast('guilds', {'guilds': guilds, 'runner': self._runner_payload(guilds)})
        return guilds

    def reorder_accounts(self, ordered_uids: list[str]) -> int:
        if self.status == 'running':
            raise web.HTTPConflict(text='Stop active runner before reordering squads')
        path = ROOT / 'accs.txt'
        with shared_accounts._LOCK:
            lines = [ln.strip() for ln in path.read_text(encoding='utf-8').splitlines() if ln.strip()] if path.exists() else []
            if not lines:
                raise web.HTTPBadRequest(text='accs.txt is empty')
            by_uid: dict[str, str] = {}
            leftover: list[str] = []
            for ln in lines:
                row_uid = _uid_from_raw_line(ln)
                if row_uid and row_uid not in by_uid:
                    by_uid[row_uid] = ln
                else:
                    leftover.append(ln)
            new_lines: list[str] = []
            used_uids: set[str] = set()
            for req_uid in ordered_uids:
                suid = str(req_uid or '').strip()
                if suid and suid in by_uid and suid not in used_uids:
                    new_lines.append(by_uid[suid])
                    used_uids.add(suid)
            for row_uid, ln in by_uid.items():
                if row_uid not in used_uids:
                    new_lines.append(ln)
            new_lines.extend(leftover)
            _write_accs_lines(new_lines)
        self.add_log(f'Reordered {len(new_lines)} account slot(s) across squads.', 'System')
        self.push_state()
        return len(new_lines)

    async def check_accounts(self, uids: list[str]) -> list[dict]:
        accounts = load_accounts(str(ROOT / 'accs.txt'))
        selected = [a for a in accounts if not uids or str(a.get('uid')) in uids]
        if not selected:
            raise web.HTTPBadRequest(text='No matching accounts selected')
        self.add_log(f'Running fresh login & mobile fingerprint health check on {len(selected)} account(s)...', 'Health')
        sem = asyncio.Semaphore(4)

        async def _one(rec):
            uid = str(rec.get('uid'))
            name = rec.get('name') or uid
            async with sem:
                try:
                    ad = await cli_main.login(rec, force_fresh=True)
                    await oppy.refresh_account_profile(ad)
                    jm = _decode_jwt_meta(ad.get('token', '')) or {}
                    nick = ad.get('nickname') or name
                    ig_id = _as_int(ad.get('account_id') or rec.get('ingame_id'))
                    lvl = _as_int(ad.get('level'))
                    exp_v = _as_int(ad.get('exp'))
                    likes_v = _as_int(ad.get('likes'))
                    honor_v = ad.get('honor_score')
                    br_rank_v = _as_int(ad.get('br_rank'))
                    clan_v = _as_int(ad.get('clan_id'))
                    emu_flag = jm.get('is_emulator')
                    emu_score = jm.get('emulator_score')
                    verdict = 'Mobile' if emu_flag is False else f'emu={emu_flag}'
                    honor_txt = f' | Honor {honor_v}/100' if honor_v is not None else ''
                    self.add_log(f'{nick} ({uid}): Lvl {lvl}{honor_txt} | {verdict} (score {emu_score})', 'Health')
                    return {
                        'uid': uid,
                        'ingame_id': ig_id,
                        'name': nick,
                        'region': ad.get('region') or rec.get('region', ''),
                        'level': lvl,
                        'exp': exp_v,
                        'likes': likes_v,
                        'honor_score': honor_v,
                        'br_rank': br_rank_v,
                        'clan_id': clan_v,
                        'is_emulator': emu_flag,
                        'emulator_score': emu_score,
                        'ok': True,
                        'status': f'OK · {verdict}{f" · Honor {honor_v}" if honor_v is not None else ""}',
                    }
                except Exception as exc:
                    err = type(exc).__name__
                    self.add_log(f'{name} ({uid}): {err}', 'Health')
                    return {
                        'uid': uid,
                        'ingame_id': _as_int(rec.get('ingame_id')),
                        'name': name,
                        'region': rec.get('region', ''),
                        'ok': False,
                        'status': err,
                    }

        results = list(await asyncio.gather(*(_one(rec) for rec in selected)))
        self.push_state()
        return results

    async def check_honor_scores(self, uids: list[str]) -> list[dict]:
        accounts = load_accounts(str(ROOT / 'accs.txt'))
        selected = [a for a in accounts if not uids or str(a.get('uid')) in uids]
        if not selected:
            raise web.HTTPBadRequest(text='No matching accounts selected')
        self.add_log(f'Checking live Honor Score on {len(selected)} account(s)...', 'Honor')
        cache = _load_json_dict(ROOT / 'token_cache.json')
        sem = asyncio.Semaphore(5)

        async def _one(rec):
            uid = str(rec.get('uid'))
            name = rec.get('name') or uid
            async with sem:
                try:
                    centry = cache.get(uid) if isinstance(cache.get(uid), dict) else None
                    token = centry.get('token') if centry else None
                    srv = centry.get('server_url') if centry else None
                    acc_id = _as_int((centry.get('account_id') if centry else None) or rec.get('ingame_id'))
                    rel = (centry.get('release_version') if centry else None) or 'OB56'
                    nick = (centry.get('nickname') if centry else None) or name
                    if not (token and srv and acc_id):
                        ad = await cli_main.login(rec)
                        token = ad.get('token')
                        srv = ad.get('server_url')
                        acc_id = _as_int(ad.get('account_id') or rec.get('ingame_id'))
                        rel = ad.get('release_version') or rel
                        nick = ad.get('nickname') or nick
                    data = await oppy.get_player_personal_show(int(acc_id), token, srv, rel)
                    if not isinstance(data, dict):
                        raise RuntimeError('Profile unavailable')
                    f1 = data.get(1, {}) if isinstance(data.get(1), dict) else {}
                    f11 = data.get(11, {}) if isinstance(data.get(11), dict) else {}
                    honor_raw = f11.get(1)
                    honor_score = int(honor_raw) if honor_raw is not None else None
                    lvl = _as_int(f1.get(6), 1) if f1.get(6) is not None else None
                    exp_v = _as_int(f1.get(7), 0) if f1.get(7) is not None else None
                    br_rank = _as_int(f1.get(15), 0) if f1.get(15) is not None else None
                    nick = f1.get(3) or nick
                    oppy._update_cache_profile(
                        {'auth_uid': uid}, lvl, exp_v,
                        honor_score=honor_score, br_rank=br_rank,
                    )
                    if honor_score is not None:
                        self.add_log(
                            f'{nick} ({uid}): Honor {honor_score}/100 | Lvl {lvl if lvl is not None else "?"} | BR {br_rank if br_rank is not None else "?"}',
                            'Honor',
                        )
                    else:
                        self.add_log(f'{nick} ({uid}): Honor field unavailable', 'Honor')
                    return {
                        'uid': uid,
                        'ingame_id': acc_id,
                        'name': nick,
                        'action': 'honor',
                        'honor_score': honor_score,
                        'level': lvl,
                        'exp': exp_v,
                        'br_rank': br_rank,
                        'ok': honor_score is not None,
                        'status': (
                            f'Honor {honor_score}/100 · Lvl {lvl if lvl is not None else "?"} · BR {br_rank if br_rank is not None else "?"}'
                            if honor_score is not None else 'Honor unavailable'
                        ),
                    }
                except Exception as exc:
                    err = type(exc).__name__
                    self.add_log(f'{name} ({uid}) [honor]: {err}', 'Honor')
                    return {
                        'uid': uid,
                        'ingame_id': _as_int(rec.get('ingame_id')),
                        'name': name,
                        'action': 'honor',
                        'honor_score': None,
                        'ok': False,
                        'status': err,
                    }

        results = list(await asyncio.gather(*(_one(rec) for rec in selected)))
        self.tool_results = results
        self.push_state()
        return results

    async def run_account_tool(self, action: str, uids: list[str], value: str = '') -> list[dict]:
        action = str(action or '').strip().lower()
        if action == 'honor':
            return await self.check_honor_scores(uids)
        if action not in ('bio', 'c_bundle', 'homer', 'emote', 'friend'):
            raise web.HTTPBadRequest(text=f'Unsupported tool action: {action}')
        val = str(value or '').strip()
        if action == 'bio' and not val:
            raise web.HTTPBadRequest(text='Bio text is required')
        if action == 'friend' and not val.isdigit():
            raise web.HTTPBadRequest(text='Target UID must be numeric')

        accounts = load_accounts(str(ROOT / 'accs.txt'))
        selected = [a for a in accounts if not uids or str(a.get('uid')) in uids]
        if not selected:
            raise web.HTTPBadRequest(text='No matching accounts selected')
        self.add_log(f"Running '{action}' tool across {len(selected)} account(s)...", 'Tools')
        sem = asyncio.Semaphore(5)

        def _exec_sync(jwt_token: str, srv: str, rel: str, uid_str: str) -> tuple[bool, str]:
            with guest_creator._make_session() as s:
                if action == 'bio':
                    return guest_creator.update_bio(s, jwt_token, srv, val, rel_ver=rel)
                if action in ('c_bundle', 'homer'):
                    ok, detail = guest_creator.claim_starter_bundle(s, jwt_token, srv, rel_ver=rel)
                    if ok:
                        guest_creator._mark_skill_equipped(uid_str)
                    return ok, detail
                if action == 'emote':
                    return guest_creator.equip_emote(s, jwt_token, srv, rel_ver=rel)
                return guest_creator.send_friend_request(s, jwt_token, srv, val, rel_ver=rel)

        async def _one(rec):
            uid = str(rec.get('uid'))
            name = rec.get('name') or uid
            async with sem:
                try:
                    ad = await cli_main.login(rec)
                    rel = ad.get('release_version') or 'OB56'
                    ok, detail = await asyncio.to_thread(_exec_sync, ad['token'], ad['server_url'], rel, uid)
                    nick = ad.get('nickname') or name
                    ig_id = _as_int(ad.get('account_id') or rec.get('ingame_id'))
                    self.add_log(f'{nick} ({uid}) [{action}]: {detail}', 'Tools')
                    return {
                        'uid': uid,
                        'ingame_id': ig_id,
                        'name': nick,
                        'action': action,
                        'ok': bool(ok),
                        'status': detail,
                    }
                except Exception as exc:
                    err = type(exc).__name__
                    self.add_log(f'{name} ({uid}) [{action}]: {err}', 'Tools')
                    return {
                        'uid': uid,
                        'ingame_id': _as_int(rec.get('ingame_id')),
                        'name': name,
                        'action': action,
                        'ok': False,
                        'status': err,
                    }

        results = list(await asyncio.gather(*(_one(rec) for rec in selected)))
        self.tool_results = results
        self.push_state()
        return results


CONTROLLER = PanelController()


# ───────────────────────── HTTP ROUTES ─────────────────────────

async def handle_index(_request: web.Request) -> web.Response:
    dist_index = WEB_DIST_DIR / 'index.html'
    if dist_index.is_file():
        return web.Response(
            text=dist_index.read_text(encoding='utf-8'),
            content_type='text/html',
            headers={'Cache-Control': 'no-cache'},
        )
    html_path = ROOT / 'web_ui.html'
    return web.Response(text=html_path.read_text(encoding='utf-8'), content_type='text/html')


async def handle_asset(request: web.Request) -> web.StreamResponse:
    raw_name = request.match_info.get('filename', '')
    if not raw_name or '..' in raw_name or '/' in raw_name or '\\' in raw_name:
        raise web.HTTPForbidden(text='Invalid asset path')
    if not re.fullmatch(r'[A-Za-z0-9._-]+', raw_name):
        raise web.HTTPForbidden(text='Invalid asset filename')
    dist_assets = (WEB_DIST_DIR / 'assets').resolve()
    dist_target = (dist_assets / raw_name).resolve()
    if (
        dist_target.parent == dist_assets
        and dist_target.suffix.lower() in _ALLOWED_ASSET_EXTS
        and dist_target.is_file()
    ):
        return web.FileResponse(
            dist_target,
            headers={'Cache-Control': 'public, max-age=31536000, immutable'},
        )
    target = (ASSETS_DIR / raw_name).resolve()
    if target.parent != ASSETS_DIR or target.suffix.lower() not in _ALLOWED_ASSET_EXTS:
        raise web.HTTPForbidden(text='Forbidden asset')
    if not target.is_file():
        raise web.HTTPNotFound(text='Asset not found')
    return web.FileResponse(target, headers={'Cache-Control': 'public, max-age=3600'})


async def handle_state(_request: web.Request) -> web.Response:
    return web.json_response(CONTROLLER.snapshot())


async def handle_events(request: web.Request) -> web.StreamResponse:
    resp = web.StreamResponse(
        status=200,
        reason='OK',
        headers={
            'Content-Type': 'text/event-stream',
            'Cache-Control': 'no-cache, no-transform',
            'X-Accel-Buffering': 'no',
        },
    )
    await resp.prepare(request)
    queue: asyncio.Queue = asyncio.Queue(maxsize=256)
    CONTROLLER.subscribers.add(queue)
    try:
        init_payload = json.dumps(CONTROLLER.snapshot())
        await resp.write(f'event: state\ndata: {init_payload}\n\n'.encode('utf-8'))
        while True:
            try:
                event, data = await asyncio.wait_for(queue.get(), timeout=15)
                if event == 'shutdown':
                    break
                payload = json.dumps(data)
                await resp.write(f'event: {event}\ndata: {payload}\n\n'.encode('utf-8'))
            except asyncio.TimeoutError:
                await resp.write(b': keepalive\n\n')
    except (asyncio.CancelledError, ConnectionResetError, BrokenPipeError):
        pass
    finally:
        CONTROLLER.subscribers.discard(queue)
    return resp


async def handle_start_matches(request: web.Request) -> web.Response:
    body = await request.json()
    try:
        rounds = int(body.get('rounds', 100))
    except (TypeError, ValueError):
        raise web.HTTPBadRequest(text='Invalid rounds')
    mode = str(body.get('mode') or rank_config.MATCH_MODE)
    raw_squads = body.get('squad_nos')
    squad_nos: list[int] | None = None
    if isinstance(raw_squads, list) and raw_squads:
        squad_nos = []
        for s in raw_squads:
            try:
                squad_nos.append(int(s))
            except (TypeError, ValueError):
                raise web.HTTPBadRequest(text='Invalid squad number in squad_nos')
    await CONTROLLER.start_matches(
        rounds,
        match_mode=mode,
        squad_nos=squad_nos,
    )
    return web.json_response({'ok': True, 'state': CONTROLLER.snapshot()})


async def handle_stop_runner(request: web.Request) -> web.Response:
    force = False
    squad_no = None
    if request.can_read_body:
        try:
            body = await request.json()
            if isinstance(body, dict):
                force = bool(body.get('force', False))
                if body.get('squad_no') is not None:
                    squad_no = int(body['squad_no'])
        except Exception:
            force = False
    await CONTROLLER.stop_runner(force=force, squad_no=squad_no)
    return web.json_response({
        'ok': True,
        'force': force,
        'squad_no': squad_no,
        'graceful_stop': CONTROLLER.graceful_stop,
        'state': CONTROLLER.snapshot(),
    })


async def handle_start_generate(request: web.Request) -> web.Response:
    body = await request.json()
    try:
        count = int(body.get('count', 4))
    except (TypeError, ValueError):
        raise web.HTTPBadRequest(text='Invalid count')
    try:
        threads = int(body.get('threads', 3))
    except (TypeError, ValueError):
        raise web.HTTPBadRequest(text='Invalid threads count')
    name = str(body.get('name') or 'OPPY')
    region = str(body.get('region') or 'BD')
    clan_id = str(body.get('clan_id') or '').strip()
    post_actions = {
        'bio': str(body.get('bio') or '').strip()[:100],
        'c_bundle': bool(body.get('c_bundle')),
        'emote': bool(body.get('emote')),
        'friend_uid': str(body.get('friend_uid') or '').strip(),
    }
    use_proxy = body.get('use_proxy')
    await CONTROLLER.start_generate(
        count, name, region, clan_id=clan_id, threads=threads, post_actions=post_actions,
        use_proxy=(bool(use_proxy) if use_proxy is not None else None),
    )
    return web.json_response({'ok': True, 'state': CONTROLLER.snapshot()})


async def handle_join_guild(request: web.Request) -> web.Response:
    body = await request.json()
    guild_id = str(body.get('guild_id') or '').strip()
    uids = [str(u) for u in (body.get('uids') or [])]
    results = await CONTROLLER.join_guild(guild_id, uids)
    return web.json_response({'ok': True, 'results': results})


async def handle_guild_info(request: web.Request) -> web.Response:
    cid = str(request.rel_url.query.get('clan_id') or '').strip()
    reg = str(request.rel_url.query.get('region') or 'BD').strip().upper() or 'BD'
    refresh = request.rel_url.query.get('refresh') in ('1', 'true', 'yes')
    if cid:
        guild_tracker.add_watched_guild(cid, reg)
        await guild_tracker.fetch_guild_info(cid, region=reg, force=refresh)
        guilds = await CONTROLLER.refresh_guilds(force=False, broadcast=True)
        match = next((g for g in guilds if g.get('clan_id') == cid), None)
        return web.json_response({'ok': True, 'guild': match, 'guilds': guilds})
    guilds = await CONTROLLER.refresh_guilds(force=refresh, broadcast=True)
    return web.json_response({'ok': True, 'guilds': guilds})


async def handle_guild_watch(request: web.Request) -> web.Response:
    body = await request.json() if request.can_read_body else {}
    cid = str((body or {}).get('clan_id') or '').strip()
    reg = str((body or {}).get('region') or 'BD').strip().upper() or 'BD'
    if not cid.isdigit() or int(cid) <= 0:
        raise web.HTTPBadRequest(text='Guild ID must be numeric')
    guild_tracker.add_watched_guild(cid, reg)
    await guild_tracker.fetch_guild_info(cid, region=reg, force=True)
    CONTROLLER.push_state(accounts_changed=False)
    return web.json_response({'ok': True, 'guilds': guild_tracker.cached_guild_summaries(_safe_accounts_snapshot())})


async def handle_guild_reset_baseline(request: web.Request) -> web.Response:
    body = await request.json() if request.can_read_body else {}
    cid = str((body or {}).get('clan_id') or '').strip()
    if not cid.isdigit():
        raise web.HTTPBadRequest(text='Guild ID must be numeric')
    res = guild_tracker.reset_guild_baseline(cid)
    if not res.get('ok'):
        raise web.HTTPNotFound(text=res.get('error', 'Guild not found'))
    await guild_tracker.fetch_guild_info(cid, force=True)
    CONTROLLER.push_state(accounts_changed=False)
    return web.json_response({'ok': True, 'result': res, 'guilds': guild_tracker.cached_guild_summaries(_safe_accounts_snapshot())})


def _uid_from_raw_line(raw: str) -> str:
    line = raw.strip()
    if not line:
        return ''
    if line.startswith('{'):
        try:
            obj = json.loads(line)
            return str(obj.get('uid') or '').strip()
        except Exception:
            return ''
    if '|' in line:
        return line.split('|', 1)[0].strip()
    return ''


def _write_accs_lines(lines: list[str]):
    with shared_accounts._LOCK:
        path = ROOT / 'accs.txt'
        tmp = path.with_suffix('.tmp')
        content = '\n'.join(lines) + ('\n' if lines else '')
        tmp.write_text(content, encoding='utf-8')
        os.replace(tmp, path)


async def handle_accounts_add(request: web.Request) -> web.Response:
    body = await request.json()
    path = ROOT / 'accs.txt'
    added = 0
    with shared_accounts._LOCK:
        existing = path.read_text(encoding='utf-8').splitlines() if path.exists() else []
        existing = [ln.strip() for ln in existing if ln.strip()]
        existing_uids = {u for u in (_uid_from_raw_line(ln) for ln in existing) if u}

        raw_lines = body.get('lines')
        if isinstance(raw_lines, str) and raw_lines.strip():
            for raw in raw_lines.splitlines():
                line = raw.strip()
                if not line:
                    continue
                if line.startswith('{'):
                    uid = _uid_from_raw_line(line)
                    if not uid:
                        raise web.HTTPBadRequest(text=f'Invalid JSON account row: {line[:30]}')
                else:
                    parts = line.split('|')
                    if len(parts) < 9 or not parts[0].strip() or not parts[1].strip():
                        raise web.HTTPBadRequest(text=f'Invalid account row (need uid|pass|...|region||||||4): {line[:30]}')
                    uid = parts[0].strip()
                if uid in existing_uids:
                    continue
                existing.append(line)
                existing_uids.add(uid)
                added += 1
        else:
            uid = str(body.get('uid') or '').strip()
            password = str(body.get('password') or '').strip()
            region = str(body.get('region') or 'BD').strip().upper()
            name = str(body.get('name') or '').strip().replace('|', '_')
            if not uid or not password:
                raise web.HTTPBadRequest(text='UID and password are required')
            if uid in existing_uids:
                raise web.HTTPBadRequest(text=f'UID {uid} already exists in accs.txt')
            existing.append(f'{uid}|{password}|{name}|{region}||||||4')
            added += 1

        _write_accs_lines(existing)
    CONTROLLER.add_log(f'Added {added} account(s) to accs.txt.', 'System')
    CONTROLLER.push_state()
    return web.json_response({'ok': True, 'added': added, 'state': CONTROLLER.snapshot()})


async def handle_accounts_delete(request: web.Request) -> web.Response:
    if CONTROLLER.status == 'running':
        raise web.HTTPConflict(text='Stop active runner before editing accs.txt')
    body = await request.json() if request.can_read_body else {}
    body = body if isinstance(body, dict) else {}
    uid = str(body.get('uid') or '').strip()
    slot = body.get('slot')
    uids = {str(u).strip() for u in (body.get('uids') or []) if str(u).strip()}
    slots = {int(s) for s in (body.get('slots') or []) if s is not None}
    delete_all = bool(body.get('all'))
    filt = str(body.get('filter') or '').strip().lower()
    min_honor = int(body.get('min_honor') if body.get('min_honor') is not None else 90)
    if uid:
        uids.add(uid)
    if slot is not None:
        slots.add(int(slot))
    if filt == 'all':
        delete_all = True
    if not delete_all and not filt and not uids and not slots:
        raise web.HTTPBadRequest(text='Provide uid, slot, uids, slots, filter, or all to delete')

    cache = _load_json_dict(ROOT / 'token_cache.json')

    path = ROOT / 'accs.txt'
    removed_count = 0
    with shared_accounts._LOCK:
        lines = [ln.strip() for ln in path.read_text(encoding='utf-8').splitlines() if ln.strip()] if path.exists() else []
        kept = []
        for idx, ln in enumerate(lines, 1):
            row_uid = _uid_from_raw_line(ln)
            drop = False
            if delete_all or (row_uid and row_uid in uids) or (idx in slots):
                drop = True
            elif filt == 'invalid':
                drop = not row_uid or (not ln.startswith('{') and '|' in ln and len(ln.split('|')) < 2)
            elif filt == 'low_honor' and row_uid:
                ce = cache.get(row_uid)
                hs = ce.get('honor_score') if isinstance(ce, dict) else None
                if hs is not None and int(hs) < min_honor:
                    drop = True
            if drop:
                removed_count += 1
                continue
            kept.append(ln)
        if removed_count == 0 and not (delete_all or filt):
            raise web.HTTPNotFound(text='Account not found')
        if removed_count > 0:
            _write_accs_lines(kept)
    if removed_count > 0:
        CONTROLLER.add_log(f'Removed {removed_count} saved account(s) from accs.txt.', 'System')
    else:
        CONTROLLER.add_log('No saved accounts matched delete filter.', 'System')
    CONTROLLER.push_state()
    return web.json_response({'ok': True, 'removed': removed_count, 'state': CONTROLLER.snapshot()})


async def handle_gameplay_get(_request: web.Request) -> web.Response:
    return web.json_response(gameplay_config.load_config())


async def handle_gameplay_save(request: web.Request) -> web.Response:
    body = await request.json()
    if not isinstance(body, dict):
        raise web.HTTPBadRequest(text='Gameplay payload must be a JSON object')
    saved = gameplay_config.save_config(body)
    CONTROLLER.add_log('Updated gameplay settings.', 'System')
    CONTROLLER.push_state()
    return web.json_response({'ok': True, 'config': saved, 'state': CONTROLLER.snapshot()})


async def handle_accounts_reorder(request: web.Request) -> web.Response:
    body = await request.json()
    uids = [str(u) for u in (body.get('uids') or [])]
    count = CONTROLLER.reorder_accounts(uids)
    return web.json_response({'ok': True, 'count': count, 'state': CONTROLLER.snapshot()})


def _build_full_accounts_export() -> list[dict]:
    """Build full account export rows from accs.txt including uid, password, server, and tokens."""
    def _hex_bytes(v: Any) -> str:
        if isinstance(v, dict) and isinstance(v.get('__bytes_hex__'), str):
            return v['__bytes_hex__']
        if isinstance(v, (bytes, bytearray)):
            return bytes(v).hex()
        return str(v) if isinstance(v, str) else ''

    accounts = load_accounts(str(ROOT / 'accs.txt'), preserve_slots=True)
    cache = _load_json_dict(ROOT / 'token_cache.json')
    out: list[dict] = []
    for idx, rec in enumerate(accounts, 1):
        if rec is None:
            continue
        uid = str(rec.get('uid') or '')
        centry = cache.get(uid) if isinstance(cache.get(uid), dict) else {}
        reg = str(rec.get('region') or centry.get('region') or 'BD').strip().upper() or 'BD'
        srv = str(rec.get('game_url') or centry.get('server_url') or '').strip() or oppy._get_region_url(reg)
        jwt_tok = str(centry.get('token') or rec.get('jwt') or '').strip()
        out.append({
            'slot': idx,
            'squad_no': (idx - 1) // 4 + 1,
            'uid': uid,
            'password': str(rec.get('pass') or rec.get('password') or ''),
            'name': str(centry.get('nickname') or rec.get('name') or ''),
            'region': reg,
            'server': srv,
            'ingame_id': _as_int(centry.get('account_id') or rec.get('ingame_id')),
            'open_id': str(centry.get('open_id') or rec.get('open_id') or ''),
            'access_token': str(centry.get('access_token') or rec.get('access_token') or ''),
            'jwt': jwt_tok,
            'platform': _as_int(rec.get('platform'), 4),
            'level': _as_int(centry.get('level')),
            'honor_score': (_as_int(centry.get('honor_score')) if centry.get('honor_score') is not None else None),
            'functional_addrs': str(centry.get('functional_addrs') or ''),
            'informational_addrs': str(centry.get('informational_addrs') or ''),
            'aes_ak': _hex_bytes(centry.get('aes_ak')),
            'iv_i': _hex_bytes(centry.get('iv_i')),
            'server_time': _as_int(centry.get('server_time')),
        })
    return out


def _parse_import_records(raw_data: str, default_region: str = 'BD') -> list[dict]:
    """Parse accounts from JSON, CSV, pipe-delimited accs.txt, or uid:pass / uid|pass text."""
    text = str(raw_data or '').strip()
    if not text:
        return []
    def_reg = str(default_region or 'BD').strip().upper() or 'BD'
    parsed: list[dict] = []

    def _from_dict(d: dict):
        uid = str(d.get('uid') or '').strip()
        pw = str(d.get('password') or d.get('pass') or '').strip()
        if not uid:
            return
        reg = str(d.get('region') or def_reg).strip().upper() or def_reg
        parsed.append({
            'uid': uid,
            'pass': pw,
            'name': str(d.get('name') or d.get('nickname') or '').strip(),
            'region': reg,
            'open_id': str(d.get('open_id') or '').strip(),
            'access_token': str(d.get('access_token') or '').strip(),
            'jwt': str(d.get('jwt') or d.get('token') or '').strip(),
            'ingame_id': str(d.get('ingame_id') or d.get('account_id') or '').strip(),
            'game_url': str(d.get('server') or d.get('game_url') or d.get('server_url') or '').strip(),
            'platform': str(d.get('platform') or '4').strip() or '4',
        })

    # 1. Try full JSON array or {accounts: [...]}
    if text[0] in ('[', '{'):
        try:
            obj = json.loads(re.sub(r',\s*([}\]])', r'\1', text))
            if isinstance(obj, list):
                for item in obj:
                    if isinstance(item, dict):
                        _from_dict(item)
                if parsed:
                    return parsed
            elif isinstance(obj, dict):
                if 'uid' in obj:
                    _from_dict(obj)
                    if parsed:
                        return parsed
                for key in ('accounts', 'users', 'data', 'list'):
                    if isinstance(obj.get(key), list):
                        for item in obj[key]:
                            if isinstance(item, dict):
                                _from_dict(item)
                        if parsed:
                            return parsed
        except Exception:
            pass

    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    if not lines:
        return []

    # 2. Try CSV with header row containing 'uid'
    first_low = lines[0].lower()
    if ',' in lines[0] and 'uid' in first_low and ('pass' in first_low or 'region' in first_low):
        reader = csv.DictReader(io.StringIO(text))
        for row in reader:
            norm = {str(k or '').strip().lower(): (v or '').strip() for k, v in row.items()}
            _from_dict(norm)
        if parsed:
            return parsed

    # 3. Line-by-line (JSONL, pipe-delimited, colon-delimited, comma/whitespace-delimited)
    for ln in lines:
        if ln.startswith('#'):
            continue
        if ln.startswith('{'):
            try:
                item = json.loads(ln)
                if isinstance(item, dict):
                    _from_dict(item)
                    continue
            except Exception:
                pass
        if '|' in ln:
            parts = ln.split('|')
            if len(parts) >= 2 and parts[0].strip() and parts[1].strip():
                padded = parts + [''] * max(0, 10 - len(parts))
                parsed.append({
                    'uid': padded[0].strip(),
                    'pass': padded[1].strip(),
                    'name': padded[2].strip(),
                    'region': (padded[3].strip().upper() or def_reg),
                    'open_id': padded[4].strip(),
                    'access_token': padded[5].strip(),
                    'jwt': padded[6].strip(),
                    'ingame_id': padded[7].strip(),
                    'game_url': padded[8].strip(),
                    'platform': (padded[9].strip() or '4'),
                })
                continue
        if ':' in ln and not ln.startswith('http'):
            parts = [p.strip() for p in ln.split(':')]
            if len(parts) >= 2 and parts[0] and parts[1]:
                parsed.append({
                    'uid': parts[0],
                    'pass': parts[1],
                    'name': parts[2] if len(parts) > 2 else '',
                    'region': (parts[3].upper() if len(parts) > 3 and parts[3] else def_reg),
                    'open_id': '', 'access_token': '', 'jwt': '',
                    'ingame_id': '', 'game_url': '', 'platform': '4',
                })
                continue
        if ',' in ln:
            parts = [p.strip() for p in ln.split(',')]
            if len(parts) >= 2 and parts[0] and parts[1]:
                parsed.append({
                    'uid': parts[0],
                    'pass': parts[1],
                    'name': parts[2] if len(parts) > 2 else '',
                    'region': (parts[3].upper() if len(parts) > 3 and parts[3] else def_reg),
                    'open_id': '', 'access_token': '', 'jwt': '',
                    'ingame_id': '', 'game_url': '', 'platform': '4',
                })
                continue
        ws = ln.split()
        if len(ws) >= 2:
            parsed.append({
                'uid': ws[0],
                'pass': ws[1],
                'name': ws[2] if len(ws) > 2 else '',
                'region': (ws[3].upper() if len(ws) > 3 else def_reg),
                'open_id': '', 'access_token': '', 'jwt': '',
                'ingame_id': '', 'game_url': '', 'platform': '4',
            })
    return parsed


async def handle_accounts_import(request: web.Request) -> web.Response:
    if CONTROLLER.status == 'running':
        raise web.HTTPConflict(text='Stop active runner before importing accounts')
    body = await request.json()
    raw_data = str(body.get('data') or body.get('lines') or '')
    default_region = str(body.get('default_region') or 'BD').strip().upper() or 'BD'
    rows = _parse_import_records(raw_data, default_region=default_region)
    if not rows:
        raise web.HTTPBadRequest(text='No valid accounts detected in import payload')

    path = ROOT / 'accs.txt'
    added = 0
    skipped = 0
    with shared_accounts._LOCK:
        existing = path.read_text(encoding='utf-8').splitlines() if path.exists() else []
        existing = [ln.strip() for ln in existing if ln.strip()]
        existing_uids = {u for u in (_uid_from_raw_line(ln) for ln in existing) if u}
        for rec in rows:
            uid = shared_accounts._clean(rec.get('uid'))
            pw = shared_accounts._clean(rec.get('pass'))
            if not uid or not pw or uid in existing_uids:
                skipped += 1
                continue
            vals = [shared_accounts._clean(rec.get(k, '4' if k == 'platform' else '')) for k in shared_accounts._FIELDS]
            existing.append('|'.join(vals))
            existing_uids.add(uid)
            added += 1
        _write_accs_lines(existing)

    CONTROLLER.add_log(f'Imported {added} account(s) into accs.txt ({skipped} duplicate/invalid skipped).', 'System')
    CONTROLLER.push_state()
    return web.json_response({'ok': True, 'added': added, 'skipped': skipped, 'state': CONTROLLER.snapshot()})


async def handle_accounts_export(request: web.Request) -> web.Response:
    fmt = str(request.query.get('format') or 'txt').strip().lower()

    if fmt == 'full_json':
        rows = _build_full_accounts_export()
        return web.Response(
            text=json.dumps(rows, indent=2, ensure_ascii=False),
            content_type='application/json',
            headers={'Content-Disposition': 'attachment; filename="accounts_full_export.json"'},
        )
    if fmt == 'full_csv':
        rows = _build_full_accounts_export()
        buf = io.StringIO()
        cols = [
            'slot', 'uid', 'password', 'name', 'region', 'server',
            'ingame_id', 'open_id', 'access_token', 'jwt', 'platform',
            'level', 'honor_score',
        ]
        writer = csv.DictWriter(buf, fieldnames=cols, extrasaction='ignore')
        writer.writeheader()
        for r in rows:
            writer.writerow(r)
        return web.Response(
            text=buf.getvalue(),
            content_type='text/csv',
            headers={'Content-Disposition': 'attachment; filename="accounts_full_export.csv"'},
        )
    if fmt == 'uidpass':
        rows = _build_full_accounts_export()
        lines = [
            f"{r.get('uid', '')}:{r.get('password', '')}"
            for r in rows
            if r.get('uid') and r.get('password')
        ]
        return web.Response(
            text='\n'.join(lines) + ('\n' if lines else ''),
            content_type='text/plain',
            headers={'Content-Disposition': 'attachment; filename="accounts_uid_pass.txt"'},
        )
    if fmt == 'json':
        snap = _safe_accounts_snapshot()
        return web.Response(
            text=json.dumps(snap, indent=2),
            content_type='application/json',
            headers={'Content-Disposition': 'attachment; filename="accounts_safe_meta.json"'},
        )
    path = ROOT / 'accs.txt'
    with shared_accounts._LOCK:
        content = path.read_text(encoding='utf-8') if path.exists() else ''
    return web.Response(
        text=content,
        content_type='text/plain',
        headers={'Content-Disposition': 'attachment; filename="accs_backup.txt"'},
    )


async def handle_proxies_get(_request: web.Request) -> web.Response:
    return web.json_response({'ok': True, 'proxies': proxy_pool.status_snapshot()})


async def handle_proxies_save(request: web.Request) -> web.Response:
    body = await request.json()
    if 'enabled' in body and body['enabled'] is not None:
        proxy_pool.set_enabled(bool(body['enabled']))
    if 'hybrid_direct' in body and body['hybrid_direct'] is not None:
        proxy_pool.set_hybrid_direct(bool(body['hybrid_direct']))
    if 'smart_batch' in body and body['smart_batch'] is not None:
        proxy_pool.set_smart_batch(int(body['smart_batch']))
    raw_text = body.get('proxies_text')
    append_text = body.get('append_text')
    added = 0
    if isinstance(append_text, str) and append_text.strip():
        total, added = proxy_pool.save_proxies_text(append_text, append=True)
        CONTROLLER.add_log(f'Appended {added} proxy entry(s) ({total} total).', 'Proxies')
    elif isinstance(raw_text, str):
        total, added = proxy_pool.save_proxies_text(raw_text, append=False)
        CONTROLLER.add_log(f'Saved {total} proxy entry(s) to proxies.txt.', 'Proxies')
    else:
        CONTROLLER.add_log(f"Proxy Mode {'enabled' if proxy_pool.is_enabled() else 'disabled'}.", 'Proxies')
    CONTROLLER.push_state(accounts_changed=False)
    return web.json_response({'ok': True, 'added': added, 'proxies': proxy_pool.status_snapshot(), 'state': CONTROLLER.snapshot()})


async def handle_proxies_test(_request: web.Request) -> web.Response:
    summary = await asyncio.to_thread(proxy_pool.test_proxies, 7.0)
    CONTROLLER.add_log(
        f"Proxy test: {summary['ok']}/{summary['total']} OK (avg {summary['avg_ms']}ms).",
        'Proxies',
    )
    CONTROLLER.push_state(accounts_changed=False)
    return web.json_response({'ok': True, 'test': summary, 'proxies': proxy_pool.status_snapshot(), 'state': CONTROLLER.snapshot()})


async def handle_proxies_clear(_request: web.Request) -> web.Response:
    proxy_pool.clear_proxies()
    CONTROLLER.add_log('Cleared all proxies in proxies.txt.', 'Proxies')
    CONTROLLER.push_state(accounts_changed=False)
    return web.json_response({'ok': True, 'proxies': proxy_pool.status_snapshot(), 'state': CONTROLLER.snapshot()})


async def handle_accounts_check(request: web.Request) -> web.Response:
    body = await request.json() if request.can_read_body else {}
    uids = [str(u) for u in ((body or {}).get('uids') or [])]
    results = await CONTROLLER.check_accounts(uids)
    return web.json_response({'ok': True, 'results': results})


async def handle_accounts_honor(request: web.Request) -> web.Response:
    body = await request.json() if request.can_read_body else {}
    uids = [str(u) for u in ((body or {}).get('uids') or [])]
    results = await CONTROLLER.check_honor_scores(uids)
    return web.json_response({'ok': True, 'results': results})


async def handle_tools_run(request: web.Request) -> web.Response:
    body = await request.json()
    action = str(body.get('action') or '').strip().lower()
    value = str(body.get('value') or '').strip()
    uids = [str(u) for u in (body.get('uids') or [])]
    results = await CONTROLLER.run_account_tool(action, uids, value=value)
    return web.json_response({'ok': True, 'results': results})


async def handle_logs_download(_request: web.Request) -> web.Response:
    lines = [
        f"[{entry.get('time', '')}] [{entry.get('source', '')}] [{str(entry.get('level', '')).upper()}] {entry.get('text', '')}"
        for entry in CONTROLLER.logs
    ]
    return web.Response(
        text='\n'.join(lines) + ('\n' if lines else ''),
        content_type='text/plain',
        headers={'Content-Disposition': 'attachment; filename="mr_oppy_logs.txt"'},
    )


async def handle_cache_clear(request: web.Request) -> web.Response:
    body = await request.json() if request.can_read_body else {}
    uid = str(body.get('uid') or '').strip()
    cache_path = ROOT / 'token_cache.json'
    if uid:
        data = _load_json_dict(cache_path)
        data.pop(uid, None)
        cache_path.write_text(json.dumps(data, indent=2), encoding='utf-8')
        CONTROLLER.add_log(f'Cleared cached session for UID {uid}.', 'System')
    else:
        cache_path.write_text('{}\n', encoding='utf-8')
        CONTROLLER.add_log('Cleared all cached sessions in token_cache.json.', 'System')
    CONTROLLER.push_state()
    return web.json_response({'ok': True, 'state': CONTROLLER.snapshot()})


async def handle_logs_clear(_request: web.Request) -> web.Response:
    CONTROLLER.logs.clear()
    CONTROLLER.push_state()
    return web.json_response({'ok': True, 'state': CONTROLLER.snapshot()})


# ───────────────────────── SUBPROCESS WORKER ENTRYPOINTS ─────────────────────────

async def _run_matches_subprocess(
    rounds: int,
    match_mode: str = rank_config.MATCH_MODE,
    squad_nos: list[int] | None = None,
):
    mode_code = rank_config.require_mode(match_mode)
    spec = rank_config.mode_spec(mode_code)
    accounts = load_accounts(str(ROOT / 'accs.txt'), preserve_slots=True)
    plans = cli_main._plan_squads(accounts)
    if squad_nos:
        allowed = set(squad_nos)
        plans = [(num, sq) for num, sq in plans if num in allowed]
    if not plans:
        print('  [Queue] No eligible squads found — each squad needs at least two players in the same region.', flush=True)
        return
    print(f"  [Queue] Mode selected: {spec['label']} · MR. OPPY", flush=True)
    print(f'  [Queue] Launching {len(plans)} squad(s) ({sum(len(s) for _, s in plans)} players)...', flush=True)
    reservations = cli_main._SquadReservations()
    tasks = [
        asyncio.create_task(cli_main._run_squad(number, squad, rounds, mode_code, reservations))
        for number, squad in plans
    ]

    loop = asyncio.get_running_loop()

    def _watch_stdin():
        should_cancel = False
        for line in sys.stdin:
            cmd = line.strip().upper()
            if cmd == 'DRAIN':
                continue
            if cmd == 'STOP':
                should_cancel = True
                break
        if should_cancel:
            def _cancel():
                for t in tasks:
                    if not t.done() and not t.cancelling():
                        t.cancel()
            loop.call_soon_threadsafe(_cancel)

    import threading
    threading.Thread(target=_watch_stdin, daemon=True).start()

    try:
        outcomes = await asyncio.gather(*tasks)
        completed = sum(o == 'completed' for o in outcomes)
        print(f'  [Queue] Match run finished: {completed} squad(s) finished all rounds; '
              f'{len(plans) - completed} stopped or skipped.', flush=True)
    except asyncio.CancelledError:
        for t in tasks:
            if not t.done() and not t.cancelling():
                t.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        print('  [Queue] Match runner stopped cleanly.', flush=True)
    finally:
        try:
            await oppy.client.aclose()
        except Exception:
            pass


def _run_generate_subprocess(count: int, name_prefix: str, region: str,
                             clan_id: str | None = None, threads: int = 3,
                             post_actions: dict | None = None,
                             use_proxy: bool | None = None):
    from google_dns import install as _install_google_dns
    _install_google_dns()
    from oppy_guest import generate_batch
    generate_batch(
        count,
        name_prefix=name_prefix,
        region=region.upper(),
        threads=threads,
        clan_id=clan_id,
        post_actions=post_actions,
        use_proxy=use_proxy,
    )


async def _serve(host: str, port: int, open_browser: bool):
    shutdown_evt = asyncio.Event()

    async def handle_shutdown(request: web.Request) -> web.Response:
        peer = str(request.remote or '').strip()
        proxied = bool(
            request.headers.get('CF-Connecting-IP')
            or request.headers.get('X-Forwarded-For')
        )
        if peer not in ('127.0.0.1', '::1', 'localhost') or proxied:
            raise web.HTTPForbidden(text='Shutdown allowed only from localhost')
        CONTROLLER._broadcast('shutdown', {})
        shutdown_evt.set()
        return web.json_response({'ok': True, 'state': CONTROLLER.snapshot()})

    async def handle_health(_request: web.Request) -> web.Response:
        return web.json_response({'ok': True, 'status': 'alive'})

    app = web.Application()
    app.router.add_get('/', handle_index)
    app.router.add_get('/health', handle_health)
    app.router.add_get('/healthz', handle_health)
    app.router.add_get('/assets/{filename}', handle_asset)
    app.router.add_get('/api/state', handle_state)
    app.router.add_get('/api/events', handle_events)
    app.router.add_get('/api/gameplay', handle_gameplay_get)
    app.router.add_post('/api/gameplay', handle_gameplay_save)
    app.router.add_post('/api/matches/start', handle_start_matches)
    app.router.add_post('/api/runner/stop', handle_stop_runner)
    app.router.add_post('/api/generate/start', handle_start_generate)
    app.router.add_post('/api/guild/join', handle_join_guild)
    app.router.add_get('/api/guild/info', handle_guild_info)
    app.router.add_post('/api/guild/watch', handle_guild_watch)
    app.router.add_post('/api/guild/reset_baseline', handle_guild_reset_baseline)
    app.router.add_post('/api/accounts/add', handle_accounts_add)
    app.router.add_post('/api/accounts/import', handle_accounts_import)
    app.router.add_post('/api/accounts/delete', handle_accounts_delete)
    app.router.add_post('/api/accounts/reorder', handle_accounts_reorder)
    app.router.add_get('/api/accounts/export', handle_accounts_export)
    app.router.add_post('/api/accounts/check', handle_accounts_check)
    app.router.add_post('/api/accounts/honor', handle_accounts_honor)
    app.router.add_get('/api/proxies', handle_proxies_get)
    app.router.add_post('/api/proxies/save', handle_proxies_save)
    app.router.add_post('/api/proxies/test', handle_proxies_test)
    app.router.add_post('/api/proxies/clear', handle_proxies_clear)
    app.router.add_post('/api/tools/run', handle_tools_run)
    app.router.add_post('/api/cache/clear', handle_cache_clear)
    app.router.add_post('/api/logs/clear', handle_logs_clear)
    app.router.add_get('/api/logs/download', handle_logs_download)
    app.router.add_post('/api/shutdown', handle_shutdown)

    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, host, port)
    await site.start()
    url = f'http://{host}:{port}'
    print(f'  MR. OPPY Control Panel running at {url}', flush=True)
    print('  Press Ctrl+C to stop the server.', flush=True)
    if open_browser:
        try:
            webbrowser.open(url)
        except Exception:
            pass

    async def _guild_poll_loop():
        while True:
            try:
                await asyncio.sleep(20.0)
                await CONTROLLER.refresh_guilds(force=True, broadcast=True)
            except asyncio.CancelledError:
                raise
            except Exception:
                pass

    loop = asyncio.get_running_loop()
    for sig_name in ('SIGTERM', 'SIGINT'):
        sig_obj = getattr(signal, sig_name, None)
        if sig_obj is not None:
            try:
                loop.add_signal_handler(sig_obj, shutdown_evt.set)
            except (NotImplementedError, RuntimeError):
                pass

    guild_task = asyncio.create_task(_guild_poll_loop())
    try:
        try:
            await CONTROLLER.refresh_guilds(force=False, broadcast=False)
        except Exception:
            pass
        await shutdown_evt.wait()
    except (asyncio.CancelledError, KeyboardInterrupt):
        pass
    finally:
        guild_task.cancel()
        await asyncio.gather(guild_task, return_exceptions=True)
        await CONTROLLER.stop_runner(force=True)
        try:
            await oppy.client.aclose()
        except Exception:
            pass
        await runner.cleanup()


def _resolve_server_bind(
    host_arg: str | None = None,
    port_arg: int | None = None,
    *,
    env: dict[str, str] | None = None,
    no_browser: bool = False,
) -> tuple[str, int, bool]:
    """Resolve bind host, port, and browser-open flag from CLI args and PaaS env vars."""
    env_map = os.environ if env is None else env
    raw_port = str(
        env_map.get('SERVER_PORT')
        or env_map.get('PORT')
        or env_map.get('WEB_UI_PORT')
        or ''
    ).strip()
    env_host = str(env_map.get('HOST') or '').strip()

    if port_arg is not None:
        port = int(port_arg)
    else:
        try:
            port = int(raw_port) if raw_port else 8765
            if port <= 0 or port > 65535:
                port = 8765
        except (TypeError, ValueError):
            port = 8765

    if host_arg:
        host = host_arg
    elif env_host:
        host = env_host
    elif raw_port or env_map.get('BOT_HOSTING') or (sys.platform != 'win32' and not env_map.get('DISPLAY')):
        host = '0.0.0.0'
    else:
        host = '127.0.0.1'

    headless = bool(
        no_browser
        or raw_port
        or host == '0.0.0.0'
        or (sys.platform not in ('win32', 'darwin') and not env_map.get('DISPLAY'))
    )
    return host, port, (not headless)


def _seed_render_secret_files() -> None:
    """Copy Render Secret Files from /etc/secrets into ROOT if missing or empty."""
    secrets_dir = Path(os.environ.get('RENDER_SECRETS_DIR', '/etc/secrets'))
    if not secrets_dir.is_dir():
        return
    import shutil
    for name in (
        'accs.txt',
        'proxies.txt',
        'token_cache.json',
        'device_rotation.json',
        'gameplay_config.json',
        'proxy_config.json',
    ):
        src = secrets_dir / name
        dst = ROOT / name
        if not src.is_file() or (dst.exists() and dst.stat().st_size > 0):
            continue
        try:
            shutil.copyfile(src, dst)
            print(f'[Render] Seeded {name} from {src}', flush=True)
        except OSError as exc:
            print(f'[Render] Warning: failed to seed {name}: {exc}', flush=True)


def main():
    parser = argparse.ArgumentParser(description='MR. OPPY Web Control Panel')
    parser.add_argument('--host', default=None)
    parser.add_argument('--port', type=int, default=None)
    parser.add_argument('--no-browser', action='store_true')
    parser.add_argument('--worker-matches', type=int)
    parser.add_argument('--worker-mode', default=rank_config.MATCH_MODE)
    parser.add_argument('--worker-squads', default=None)
    parser.add_argument('--worker-generate', nargs=3, metavar=('COUNT', 'NAME', 'REGION'))
    parser.add_argument('--worker-clan', default=None)
    parser.add_argument('--worker-threads', type=int, default=3)
    parser.add_argument('--worker-proxy', default=None)
    parser.add_argument('--worker-opts', default=None)
    args = parser.parse_args()

    if args.worker_matches is not None:
        sq_filter = None
        if args.worker_squads:
            sq_filter = [int(x) for x in str(args.worker_squads).split(',') if x.strip().isdigit()]
        asyncio.run(_run_matches_subprocess(
            args.worker_matches,
            args.worker_mode,
            squad_nos=sq_filter,
        ))
        return
    if args.worker_generate is not None:
        opts = None
        if args.worker_opts:
            try:
                opts = json.loads(args.worker_opts)
            except Exception:
                opts = None
        upx = None if args.worker_proxy is None else (str(args.worker_proxy).strip() in ('1', 'true', 'True'))
        _run_generate_subprocess(
            int(args.worker_generate[0]),
            args.worker_generate[1],
            args.worker_generate[2],
            args.worker_clan,
            threads=args.worker_threads,
            post_actions=opts,
            use_proxy=upx,
        )
        return

    _seed_render_secret_files()
    bind_host, bind_port, open_browser = _resolve_server_bind(
        args.host,
        args.port,
        no_browser=args.no_browser,
    )
    try:
        asyncio.run(_serve(bind_host, bind_port, open_browser))
    except KeyboardInterrupt:
        print('\n  Web UI stopped.')


if __name__ == '__main__':
    main()
