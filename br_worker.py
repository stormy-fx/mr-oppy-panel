"""Run BR/CS squad matches in a separate interpreter to isolate protobuf descriptors.

The only input is a single JSON line containing already-authenticated OB56
account data, transferred through a private stdin pipe, never via arguments.
"""
import asyncio
import json
import os
from pathlib import Path
import sys

os.environ.setdefault('PROTOCOL_BUFFERS_PYTHON_IMPLEMENTATION', 'python')
if sys.platform == 'win32':
    for _stream in (sys.stdout, sys.stderr):
        try:
            if hasattr(_stream, 'reconfigure'):
                _stream.reconfigure(encoding='utf-8', errors='replace')
        except Exception:
            pass
if __name__ == '__main__':
    from google_dns import install as _install_google_dns
    _install_google_dns()

import oppy_engine as br
import oppy_shield
OPPY_CREDIT = "MR. OPPY"
oppy_shield.verify_credits("br_worker")
from br_match_deadline import BR_MATCH_FALLBACK_EXIT_CODE, BrMatchDeadlineExpired
from rank_config import require_mode


def convert(ad):
    key = bytes.fromhex(ad['aes_key_hex'])
    iv = bytes.fromhex(ad['aes_iv_hex'])
    if len(key) != 16 or len(iv) != 16:
        raise ValueError('Login did not return a valid AES key and IV')
    if not ad.get('functional_addrs') or not ad.get('token'):
        raise ValueError('Login did not return the functional TCP address or token')
    reg = (ad.get('region') or 'BD').upper()
    account = {
        'uid': ad.get('uid', ''),
        'ingame_id': int(ad['account_id']),
        'open_id': ad.get('open_id', ''),
        'access_token': ad.get('access_token', ''),
        'jwt': ad['token'],
        'key': key,
        'iv': iv,
        'ts': int(ad['server_time']),
        'game_server': ad['functional_addrs'],
        'chat_server': ad.get('informational_addrs', ''),
        'server_url': ad.get('server_url', ''),
        'release_version': ad.get('release_version') or 'OB56',
        'name': ad.get('nickname', '?'),
        'cfg': {'remote_version': ad.get('client_version') or br._PLAY_VERSION},
        'region': reg,
    }
    if ad.get('client_version_code'):
        account['client_version_code'] = ad['client_version_code']
    return account


async def run(payload):
    mode = require_mode(payload.get('match_mode'))
    batch = [convert(ad) for ad in payload['accounts']]
    if not 2 <= len(batch) <= 4:
        raise ValueError('A squad needs 2-4 accounts')
    if len({x['ingame_id'] for x in batch}) != len(batch):
        raise ValueError('Duplicate in-game accounts')
    squad_no = payload.get('squad_no')
    if squad_no is not None:
        if type(squad_no) is not int or not 1 <= squad_no <= 1000000:
            raise ValueError('Invalid squad number')
        br.UDP_LOG_FILE = str(Path(__file__).resolve().parent / f'udp_logs_squad_{squad_no}.txt')
    try:
        import gameplay_config as _gcfg_mod
        import br_lifecycle_config as _lc_cfg
        _gcfg = _gcfg_mod.load_config()
        _mflags = _gcfg_mod.mode_feature_flags(_gcfg, mode)
        br.AUTO_ACCEPT_FRIEND_REQUESTS = bool(_gcfg.get('auto_accept_friends', True))
        br.ENABLE_EXPERIMENTAL_JUMP = bool(_mflags['enable_jump'])
        br.ENABLE_ZONE_FOLLOW = bool(_mflags['enable_zone_follow'])
        br.ENABLE_PASSTHROUGH_MOVE = bool(_mflags['enable_passthrough_move'])
        br.ENABLE_ENEMY_ORBIT = bool(_mflags['enable_enemy_orbit'])
        br.ENABLE_ACTIVE_SKILL = bool(_mflags['enable_active_skill'])
        br.ENABLE_PLANE_UNFOLLOW = bool(_mflags['enable_plane_unfollow'])
        _lc_cfg.EARLY_REQUEUE_ON_ALL_SELF_107 = bool(_gcfg.get('early_requeue_on_death', True))
    except Exception:
        pass

    async def preauth_login(rec, cfg, tag):
        del cfg
        return dict(rec, tag=tag)

    br.login_account = preauth_login
    return await br.run_one_squad(batch, match_mode=mode, preauthenticated=True)


if __name__ == '__main__':
    try:
        payload = json.loads(sys.stdin.readline())
        result = asyncio.run(run(payload))
        sys.exit(0 if result else 1)
    except KeyboardInterrupt:
        sys.exit(130)
    except BrMatchDeadlineExpired:
        sys.exit(BR_MATCH_FALLBACK_EXIT_CODE)
    except Exception as exc:
        print(f'Squad match session paused cleanly ({type(exc).__name__}).', flush=True)
        sys.exit(1)
