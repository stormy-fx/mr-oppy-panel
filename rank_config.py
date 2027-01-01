"""OB56 squad match mode specification.

Supported queue modes:
- CS         : Clash Squad Ranked (game_mode=15, match_mode=6, map_id=29)
- BR         : Battle Royale Ranked (game_mode=1, match_mode=2, map_id=1)
- BR_CLASSIC : Battle Royale Classic (game_mode=1, match_mode=1, map_id=1)
"""

MODE_SPECS = {
    'CS': {
        'mode_code': 'CS',
        'label': 'CS RANK',
        'game_mode': 15,
        'match_mode': 6,
        'map_id': 29,
        'worker_file': 'br_worker.py',
        'timeout_seconds': 1380,
    },
    'BR': {
        'mode_code': 'BR',
        'label': 'BR RANK',
        'game_mode': 1,
        'match_mode': 2,
        'map_id': 1,
        'worker_file': 'br_worker.py',
        'timeout_seconds': 1380,
    },
    'BR_CLASSIC': {
        'mode_code': 'BR_CLASSIC',
        'label': 'BR CLASSIC',
        'game_mode': 1,
        'match_mode': 1,
        'map_id': 1,
        'worker_file': 'br_worker.py',
        'timeout_seconds': 1380,
    },
}

DEFAULT_MATCH_MODE = 'CS'
MATCH_MODE = DEFAULT_MATCH_MODE
MODE_LABEL = MODE_SPECS[MATCH_MODE]['label']
GAME_MODE_ID = MODE_SPECS[MATCH_MODE]['game_mode']
MATCH_TYPE_ID = MODE_SPECS[MATCH_MODE]['match_mode']
MAP_ID = MODE_SPECS[MATCH_MODE]['map_id']
WORKER_FILE = MODE_SPECS[MATCH_MODE]['worker_file']


def normalize_mode(mode=None):
    raw = str(DEFAULT_MATCH_MODE if mode is None else mode).strip().upper()
    if raw in ('CS', 'CS_RANK', 'CSRANK', '15', '6'):
        return 'CS'
    if raw in ('BR', 'BR_RANK', 'BRRANK', 'RANKED'):
        return 'BR'
    if raw in ('BR_CLASSIC', 'CLASSIC', 'BRCLASSIC', 'NORMAL'):
        return 'BR_CLASSIC'
    return raw


def mode_spec(mode=None):
    code = normalize_mode(mode)
    if code not in MODE_SPECS:
        raise ValueError(f'Unsupported match mode: {mode!r} (expected CS, BR, or BR_CLASSIC)')
    return MODE_SPECS[code]


def require_mode(mode=None):
    return mode_spec(mode)['mode_code']


def list_modes():
    return [dict(MODE_SPECS['CS']), dict(MODE_SPECS['BR']), dict(MODE_SPECS['BR_CLASSIC'])]
