"""MR. OPPY OB56 — CLI runner & squad launcher."""
import asyncio
from asyncio import create_task as _create_task, gather as _gather, shield as _shield
import hashlib
import importlib
import importlib.metadata
import importlib.util
import json
import os
from pathlib import Path
import random
import re
import signal
import subprocess
import sys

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

_REQUIREMENT_MODULES = {
    'httpx': 'httpx',
    'google-play-scraper': 'google_play_scraper',
    'pycryptodome': 'Crypto',
    'protobuf-decoder': 'protobuf_decoder',
    'protobuf': 'google.protobuf',
    'requests': 'requests',
    'aiohttp': 'aiohttp',
    'urllib3': 'urllib3',
    'unicorn': 'unicorn',
    'PySocks': 'socks',
}


def _missing_requirements(requirements_file):
    missing = []
    for raw in requirements_file.read_text(encoding='utf-8').splitlines():
        line = raw.strip()
        if not line or line.startswith('#'):
            continue
        name = re.split(r'[<>=!~;\s]', line, maxsplit=1)[0].strip()
        if not name:
            continue
        if name not in _REQUIREMENT_MODULES:
            raise ValueError(f'Unsupported requirement entry: {name}')
        if name == 'unicorn' and (ROOT / '.venv' / 'Scripts' / 'python.exe').exists():
            continue
        try:
            importlib.metadata.version(name)
            spec = importlib.util.find_spec(_REQUIREMENT_MODULES[name])
        except (importlib.metadata.PackageNotFoundError, ImportError, ModuleNotFoundError, ValueError):
            spec = None
        if spec is None:
            missing.append(name)
    return missing


def ensure_requirements():
    requirements_file = ROOT / 'requirements.txt'
    missing = _missing_requirements(requirements_file)
    if not missing:
        return
    print('  Missing requirements: ' + ', '.join(missing), flush=True)
    pip_bootstrap = ("import google_dns, runpy; google_dns.install(); "
                     "runpy.run_module('pip', run_name='__main__')")
    subprocess.run([sys.executable, '-c', pip_bootstrap, 'install', '--proxy=',
                    '-r', str(requirements_file)], cwd=str(ROOT), check=True)
    importlib.invalidate_caches()
    remaining = _missing_requirements(requirements_file)
    if remaining:
        raise RuntimeError('Requirements still unavailable after installation: ' + ', '.join(remaining))


if __name__ == '__main__':
    from google_dns import install as _install_google_dns
    _install_google_dns()
    try:
        ensure_requirements()
        _install_google_dns()
    except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError) as exc:
        print(f'  Could not install/check requirements: {exc}', file=sys.stderr)
        sys.exit(1)

from br_lifecycle import next_br_requeue_delay
from br_match_deadline import BR_MATCH_FALLBACK_EXIT_CODE
from device_profiles import PROFILES, build_device_identity
import gameplay_config
import oppy_core as oppy
import oppy_shield
from rank_config import MATCH_MODE, MODE_LABEL, WORKER_FILE, mode_spec, require_mode
from shared_accounts import load_accounts

OPPY_CREDIT = "MR. OPPY"
oppy_shield.verify_credits("main")

DEVICE_ROTATION_FILE = ROOT / 'device_rotation.json'


def banner():
    print()
    print(f'  MR. OPPY · OB56 GLORY SUITE [{MODE_LABEL}]')
    print('  ' + '-' * 36)
    print('  1. Generate guest accounts')
    print('  2. Join guild')
    print(f'  3. Start {MODE_LABEL} matches')
    print('  4. List saved accounts')
    print('  0. Exit')
    print()


def _load_rotation():
    if not DEVICE_ROTATION_FILE.exists():
        return {}
    try:
        data = json.loads(DEVICE_ROTATION_FILE.read_text(encoding='utf-8'))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _rotation_key(rec):
    identity = str(rec.get('uid') or rec.get('access_token') or '')
    return hashlib.sha256(identity.encode()).hexdigest()


def ensure_device_entry(rec):
    state = _load_rotation()
    key = _rotation_key(rec)
    entry = state.get(key)
    if isinstance(entry, dict) and entry.get('device_id'):
        return entry
    region = (rec.get('region') or 'BD').strip().upper()
    return build_device_identity(region)


class LoginFailure(RuntimeError):
    pass


async def login(rec, device_id=None, device_profile=None, reported_ip=None, force_fresh=False):
    del reported_ip
    region = (rec.get('region') or 'BD').upper()
    entry = ensure_device_entry(rec)
    if device_id is None:
        device_id = entry.get('device_id')
    if device_profile is None:
        device_profile = PROFILES.get(entry.get('profile_id', ''), next(iter(PROFILES.values())))
    if rec.get('uid') and (rec.get('pass') or rec.get('password')):
        ad = await oppy.process_account_uid_pass(
            str(rec['uid']), rec.get('pass') or rec.get('password'),
            region, device_id=device_id, device_profile=device_profile,
            force_fresh=force_fresh, device_meta=entry,
        )
    elif rec.get('access_token'):
        ad = await oppy.process_account_token(
            rec['access_token'], region, device_id=device_id,
            device_profile=device_profile, force_fresh=force_fresh, device_meta=entry,
        )
    else:
        raise ValueError('Account needs guest UID and password or access token')
    if not ad:
        raise LoginFailure('Login failed; check the stage and HTTP status above')
    ad.setdefault('device_meta', entry)
    ad.setdefault('device_profile', device_profile)
    return ad


def bridge_data(ad):
    def keyhex(name):
        k = ad.get(name)
        if isinstance(k, (bytes, bytearray)):
            return bytes(k).hex()
        if isinstance(k, str):
            return k
        raise ValueError(f'Login did not return {name}')

    return {
        'uid': str(ad.get('uid', '')),
        'account_id': ad['account_id'],
        'open_id': ad.get('open_id', ''),
        'access_token': ad.get('access_token', ''),
        'token': ad['token'],
        'server_time': ad['server_time'],
        'aes_key_hex': keyhex('aes_ak'),
        'aes_iv_hex': keyhex('iv_i'),
        'functional_addrs': ad['functional_addrs'],
        'informational_addrs': ad.get('informational_addrs', ''),
        'region': ad.get('region', 'BD'),
        'nickname': ad.get('nickname', '?'),
        'clan_id': ad.get('clan_id', 0),
        'client_version': ad.get('client_version', '1.135.8'),
        'client_version_code': ad.get('client_version_code', '2019121489'),
        'release_version': ad.get('release_version', 'OB56'),
        'server_url': ad.get('server_url', ''),
    }


def select_accounts():
    accounts = load_accounts(str(ROOT / 'accs.txt'))
    if not accounts:
        print('  No accounts in accs.txt.')
        return []
    print()
    for i, a in enumerate(accounts, 1):
        print(f"  {i}. {a.get('name') or 'Guest'} | UID {a.get('uid')} | {a.get('region') or 'BD'}")
    raw = input("  Select account numbers (e.g. 1,2,3 or 'all'): ").strip()
    if raw.lower() == 'all':
        return accounts
    selected = []
    for part in raw.split(','):
        part = part.strip()
        if part.isdigit():
            idx = int(part) - 1
            if 0 <= idx < len(accounts):
                selected.append(accounts[idx])
    return selected


async def join_guild():
    selected = select_accounts()
    if not selected:
        return
    guild = input('  Guild ID: ').strip()
    if not guild.isdigit():
        print('  Invalid guild ID.')
        return
    for rec in selected:
        try:
            ad = await login(rec)
            ok, detail = await oppy.join_clan(
                ad['token'], guild,
                server_url=ad.get('server_url'),
                release_version=ad.get('release_version') or 'OB56',
                return_detail=True,
            )
            print(f"  {rec.get('name') or rec['uid']}: {detail}")
        except Exception as exc:
            print(f"  {rec.get('name') or rec['uid']}: {type(exc).__name__}")


async def _await_cleanup_safely(coro):
    task = _create_task(coro)
    interrupted = False
    while not task.done():
        try:
            await _shield(task)
        except asyncio.CancelledError:
            interrupted = True
    result = task.result()
    if interrupted:
        raise asyncio.CancelledError
    return result


async def _relay_worker_output(reader, squad_no):
    pending = b''
    while True:
        chunk = await reader.read(4096)
        if not chunk:
            break
        pending += chunk
        while b'\n' in pending:
            line, pending = pending.split(b'\n', 1)
            print(f'  [Squad {squad_no}] ' + line.decode('utf-8', errors='replace').rstrip('\r'), flush=True)
        if len(pending) >= 8192:
            print(f'  [Squad {squad_no}] ' + pending.decode('utf-8', errors='replace'), flush=True)
            pending = b''
    if pending:
        print(f'  [Squad {squad_no}] ' + pending.decode('utf-8', errors='replace').rstrip('\r'), flush=True)


async def _stop_worker(proc, relay, isolated_session):
    try:
        if proc.stdin is not None:
            proc.stdin.close()
    except (OSError, RuntimeError):
        pass
    if proc.returncode is None:
        try:
            if isolated_session:
                proc.send_signal(signal.SIGINT)
            else:
                proc.terminate()
        except ProcessLookupError:
            pass
        try:
            await asyncio.wait_for(proc.wait(), 8)
        except asyncio.TimeoutError:
            if proc.returncode is None:
                try:
                    proc.terminate()
                except ProcessLookupError:
                    pass
            try:
                await asyncio.wait_for(proc.wait(), 3)
            except asyncio.TimeoutError:
                if proc.returncode is None:
                    try:
                        proc.kill()
                    except ProcessLookupError:
                        pass
                await proc.wait()
    if relay is not None:
        try:
            await asyncio.wait_for(_gather(relay, return_exceptions=True), 2)
        except asyncio.TimeoutError:
            relay.cancel()
            await _gather(relay, return_exceptions=True)


async def launch_worker(data, match_mode=MATCH_MODE, *, squad_no=None):
    match_mode = require_mode(match_mode)
    if squad_no is not None and (type(squad_no) is not int or not 1 <= squad_no <= 1000000):
        raise ValueError('Invalid squad number')
    payload = {'accounts': data, 'match_mode': match_mode}
    worker_env = dict(os.environ, PYTHONIOENCODING='utf-8', PYTHONUTF8='1')
    spawn = {'cwd': str(ROOT), 'stdin': asyncio.subprocess.PIPE, 'env': worker_env}
    if squad_no is not None:
        payload['squad_no'] = squad_no
        spawn.update(stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT)
    isolated_session = os.name == 'posix'
    if isolated_session:
        spawn['start_new_session'] = True
    spawn_task = _create_task(asyncio.create_subprocess_exec(
        sys.executable, '-u', str(ROOT / WORKER_FILE), **spawn))
    try:
        proc = await _shield(spawn_task)
    except BaseException:
        async def stop_if_spawned():
            try:
                child = await spawn_task
            except BaseException:
                return
            output = _create_task(_relay_worker_output(child.stdout, squad_no)) if squad_no is not None else None
            await _stop_worker(child, output, isolated_session)
        await _await_cleanup_safely(stop_if_spawned())
        raise
    relay = None
    try:
        if squad_no is not None:
            relay = _create_task(_relay_worker_output(proc.stdout, squad_no))
        proc.stdin.write((json.dumps(payload) + '\n').encode())
        await proc.stdin.drain()
        proc.stdin.close()
        await proc.stdin.wait_closed()
        code = await proc.wait()
        if relay is not None:
            await relay
        return code
    except BaseException:
        await _await_cleanup_safely(_stop_worker(proc, relay, isolated_session))
        raise


FAILED_RETRY_DELAY = 5.0


def next_requeue_delay(rng=random, match_mode=MATCH_MODE):
    require_mode(match_mode)
    cfg = gameplay_config.load_config()
    base = float(cfg.get('requeue_delay_seconds', 3.0) or 3.0)
    return max(0.5, min(60.0, max(base, next_br_requeue_delay(rng) * 0.25)))


def split_squads(accounts):
    return [accounts[i:i + 4] for i in range(0, len(accounts), 4)]


def _record_identity_keys(record):
    keys = set()
    for field in ('uid', 'open_id', 'ingame_id'):
        value = str(record.get(field) or '').strip()
        if value and value != '0':
            if field in ('uid', 'ingame_id') and value.isascii() and value.isdigit():
                value = value.lstrip('0') or '0'
            keys.add((field, value))
    token = record.get('access_token')
    if isinstance(token, str) and token:
        keys.add(('access_token_sha256', hashlib.sha256(token.encode('utf-8')).digest()))
    return keys


def _plan_squads(accounts):
    plans, claimed = [], set()
    for number, squad in enumerate(split_squads(accounts), 1):
        if len(squad) < 2:
            print(f'  [Squad {number}] Only one saved account remains; skipping this squad (minimum is two).')
            continue
        if any(not isinstance(rec, dict) for rec in squad):
            print(f'  [Squad {number}] Invalid account record in this fixed group; skipping this squad.')
            continue
        regions = {str(rec.get('region') or 'BD').strip().upper() for rec in squad}
        if len(regions) != 1 or not next(iter(regions)):
            print(f'  [Squad {number}] Saved account regions differ or are missing; skipping this squad.')
            continue
        local = set()
        duplicate = False
        for rec in squad:
            keys = _record_identity_keys(rec)
            if keys & (local | claimed):
                duplicate = True
            local.update(keys)
        if duplicate:
            print(f'  [Squad {number}] Duplicate account identity detected; skipping this squad.')
            continue
        claimed.update(local)
        plans.append((number, squad))
    return plans


_plan_parallel_squads = _plan_squads


class _SquadReservations:
    def __init__(self):
        self.owners = {}

    def claim(self, squad_no, rows):
        ids = []
        for row in rows:
            raw = row.get('account_id')
            if isinstance(raw, bool) or not isinstance(raw, (int, str)):
                return False
            text = str(raw)
            if not text.isascii() or not text.isdigit() or len(text) > 20:
                return False
            value = int(text)
            if not 0 < value < (1 << 64):
                return False
            ids.append(value)
        if len(ids) != len(set(ids)):
            return False
        if any(uid in self.owners and self.owners[uid] != squad_no for uid in ids):
            return False
        for uid in ids:
            self.owners[uid] = squad_no
        return True

    def release(self, squad_no):
        for uid, owner in tuple(self.owners.items()):
            if owner == squad_no:
                del self.owners[uid]


def _has_compatible_cache(rec):
    uid = rec.get('uid')
    password = rec.get('pass') or rec.get('password')
    region = (rec.get('region') or 'BD').upper()
    entry = ensure_device_entry(rec)
    device_id = entry.get('device_id')
    if uid and password:
        cached = oppy.cache_get(str(uid))
        return bool(cached and oppy._cached_login_compatible(
            cached, region, uid=str(uid), password=password, device_id=device_id))
    token = rec.get('access_token')
    if token:
        cached = oppy.cache_get(f'tok_{token[:20]}')
        return bool(cached and oppy._cached_login_compatible(
            cached, region, access_token=token, device_id=device_id))
    return False


def _graceful_stop_requested() -> bool:
    p = os.environ.get('GLORY_GRACEFUL_STOP_FILE')
    return bool(p and os.path.exists(p))


async def _sleep_or_graceful_stop(seconds: float) -> bool:
    remaining = max(0.0, float(seconds))
    while remaining > 0.0:
        if _graceful_stop_requested():
            return True
        step = min(0.25, remaining)
        await asyncio.sleep(step)
        remaining -= step
    return _graceful_stop_requested()


async def _run_squad(number, squad, rounds, match_mode, reservations):
    """Independent sequential round loop for one fixed squad of 2-4 accounts."""
    label = f'[Squad {number}]'
    try:
        if number > 1:
            start_stagger = (number - 1) * 0.5
            if await _sleep_or_graceful_stop(start_stagger):
                return 'stopped'
        for round_no in range(1, rounds + 1):
            if _graceful_stop_requested():
                print(f'  {label} Graceful stop active; skipping remaining rounds.', flush=True)
                return 'stopped'
            refreshed_after_cache_failure = False
            force_fresh_next = False
            after_fallback = False
            attempt_no = 0
            while True:
                if _graceful_stop_requested():
                    print(f'  {label} Graceful stop active; halting before next attempt.', flush=True)
                    return 'stopped'
                attempt_no += 1
                print(f'\n  {label} Match {round_no}/{rounds} · Attempt {attempt_no} ({len(squad)} players)', flush=True)
                used_cache = False
                force_this_attempt = force_fresh_next
                force_fresh_next = False
                authenticated = []
                for member_no, rec in enumerate(squad, 1):
                    print(f'  {label} Signing in Player {member_no}/{len(squad)}: ' +
                          ('getting fresh pass...' if force_this_attempt else 'checking saved pass...'), flush=True)
                    try:
                        ad = await login(rec, force_fresh=True) if force_this_attempt else await login(rec)
                    except asyncio.CancelledError:
                        raise
                    except Exception as exc:
                        if force_this_attempt and _has_compatible_cache(rec):
                            print(f'  {label} Fresh sign-in failed for Player {member_no}; using saved pass instead.', flush=True)
                            try:
                                ad = await login(rec, force_fresh=False)
                            except asyncio.CancelledError:
                                raise
                            except Exception as cache_exc:
                                print(f'  {label} Sign-in failed for Player {member_no}; skipping this squad.', flush=True)
                                return 'skipped'
                        else:
                            print(f'  {label} Sign-in failed for Player {member_no}; skipping this squad.', flush=True)
                            return 'skipped'
                    used_cache = used_cache or bool(ad.get('_cache_hit'))
                    authenticated.append(bridge_data(ad))
                    if member_no < len(squad):
                        gap = 0.25 if not ad.get('_cache_hit') else 0.05
                        if await _sleep_or_graceful_stop(gap):
                            return 'stopped'
                if _graceful_stop_requested():
                    return 'stopped'
                confirmed_regions = {str(a.get('region') or '').strip().upper() for a in authenticated}
                if len(confirmed_regions) != 1 or not next(iter(confirmed_regions)):
                    print(f'  {label} Player regions mismatch; skipping this squad.')
                    return 'skipped'
                if not reservations.claim(number, authenticated):
                    print(f'  {label} Duplicate player detected in squad; skipping this squad.')
                    return 'skipped'
                try:
                    code = await launch_worker(authenticated, match_mode=match_mode, squad_no=number)
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    print(f'  {label} Squad launch failed ({type(exc).__name__}).')
                    code = 1
                if _graceful_stop_requested():
                    print(f'  {label} Graceful stop complete; live match finished.', flush=True)
                    return 'stopped'
                if code == 0:
                    break
                if code == BR_MATCH_FALLBACK_EXIT_CODE:
                    after_fallback = True
                    print(f'  {label} Match timer expired; waiting 15.0s before next attempt.')
                    if await _sleep_or_graceful_stop(15.0):
                        return 'stopped'
                    continue
                if code == 130:
                    print(f'  {label} Squad stopped; skipping this squad.')
                    return 'skipped'
                if used_cache and not refreshed_after_cache_failure and not after_fallback:
                    force_fresh_next = True
                    refreshed_after_cache_failure = True
                    print(f'  {label} Saved pass expired; retrying once with a fresh sign-in.')
                retry_delay = min(30.0, 15.0 if after_fallback else FAILED_RETRY_DELAY * min(attempt_no, 4))
                print(f'  {label} Match ended early; retrying in {retry_delay:g}s.')
                if await _sleep_or_graceful_stop(retry_delay):
                    return 'stopped'
            if round_no < rounds:
                if _graceful_stop_requested():
                    return 'stopped'
                delay = next_requeue_delay(match_mode=match_mode)
                print(f'  {label} Cool-down: next match starts after {delay:.1f}s.')
                if await _sleep_or_graceful_stop(delay):
                    return 'stopped'
        print(f'  {label} Requested matches finished!')
        return 'completed'
    except asyncio.CancelledError:
        raise
    except Exception as exc:
        print(f'  {label} Unexpected issue ({type(exc).__name__}); skipping this squad.')
        return 'skipped'
    finally:
        reservations.release(number)


async def start_matches(match_mode=MATCH_MODE):
    match_mode = require_mode(match_mode)
    accounts = load_accounts(str(ROOT / 'accs.txt'), preserve_slots=True)
    plans = _plan_squads(accounts)
    if not plans:
        print('  No eligible squads: each fixed group needs at least two unique accounts in the same region.')
        return
    try:
        rounds = int(input('  Matches per squad (1-10000): ').strip())
        if not 1 <= rounds <= 10000:
            raise ValueError
    except ValueError:
        print('  Invalid match count.')
        return
    spec = mode_spec(match_mode)
    print(f"  [Queue] Mode selected: {spec['label']} · MR. OPPY")
    print(f'  [Queue] Launching {len(plans)} squad(s) ({sum(len(s) for _, s in plans)} players)...')
    reservations = _SquadReservations()
    tasks = [_create_task(_run_squad(number, squad, rounds, match_mode, reservations)) for number, squad in plans]
    try:
        outcomes = await _gather(*tasks)
    except BaseException:
        for task in tasks:
            if not task.done() and not task.cancelling():
                task.cancel()
        async def drain():
            await _gather(*tasks, return_exceptions=True)
        await _await_cleanup_safely(drain())
        raise
    completed = sum(outcome == 'completed' for outcome in outcomes)
    print(f'  Run finished: {completed} squad(s) completed requested rounds; '
          f'{len(plans) - completed} squad(s) skipped or stopped.')


async def main():
    try:
        while True:
            banner()
            try:
                choice = input('  Select: ').strip()
            except EOFError:
                break
            if choice == '0':
                break
            if choice == '1':
                subprocess.run([sys.executable, str(ROOT / 'generate_accounts.py')], cwd=str(ROOT), check=False)
            elif choice == '2':
                await join_guild()
            elif choice == '3':
                await start_matches()
            elif choice == '4':
                accounts = load_accounts(str(ROOT / 'accs.txt'))
                if not accounts:
                    print('  No saved accounts.')
                for i, a in enumerate(accounts, 1):
                    print(f"  {i}. {a.get('name') or 'Guest'} | UID {a.get('uid')} | {a.get('region') or 'BD'}")
            else:
                print('  Invalid option.')
    finally:
        try:
            await oppy.client.aclose()
        except Exception:
            pass


if __name__ == '__main__':
    if (
        os.environ.get('SERVER_PORT')
        or os.environ.get('BOT_HOSTING')
        or os.environ.get('PORT')
        or not sys.stdin.isatty()
    ) and len(sys.argv) == 1:
        import oppy_web as _oppy_web
        _oppy_web.main()
    else:
        try:
            asyncio.run(main())
        except KeyboardInterrupt:
            pass
