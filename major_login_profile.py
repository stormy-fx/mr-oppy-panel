"""MajorLogin and GetLoginData mobile request profile builder.

Produces internally consistent ARM64 device, app, network, and storage fields
across MajorLogin and GetLoginData for IND and BD/global regions.
"""
from datetime import datetime
import json
import random
import time

PROFILE_ID = 'major-py-ob56-1.135.8-v1'
PAYLOAD_VERSION = 3
CLIENT_VERSION = '1.135.8'
RELEASE_VERSION = 'OB56'
MAJOR_LOGIN_URL = 'https://loginbp.ppmainecoonghj.com/MajorLogin'

_LIVE_HOTUPDATE_HASH = 'e5ea19d4def411e51c9cf6d13cfbda5c'

_GLOBAL_DEFAULTS = {
    'pkg': 'com.dts.freefireth',
    'apk_hash': '2005116b63d621a3d42d55a46afff998',
    'field_57': '7428b253defc164018c604a1ebbfebdf',
    'field_73': 3,
    'field_76': 1,
    'field_78': 3,
    'client_version': '1.135.8',
    'version_code': '2019121489',
    'resolution': (2400, 1080),
    'graphics_api': 'OpenGLES2',
    'field_104': 72902,
    'release_channel': 'android',
    'extra_info': 'KqsHT3KM8zrchmyhQ5luI/GsCrcxQHoAnHX3jnQ9X3fOChAs1pdZd0Zh764GokL0BYVXBI2SuSO7ACEmSeyfk9LZuFA=',
    'field_102': bytes.fromhex('1650454e500f0c0630'),
    'field_106': f'https://dl-bs.ggpolarbear.com/live/ABHotUpdates/|https://core-bs.ggpolarbear.com/live/ABHotUpdates/|{_LIVE_HOTUPDATE_HASH}',
    'field_107': '1.1fc70e642585fce3',
    'install_dir_token': 'hlvXJge68A92Vtj3Ah6m9Q',
    'apk_dir_token': 'V8_GJ_EujTVNq5nS8BMK_Q',
    'city': 'Dhaka',
    'state': 'C',
}


_IND_DEFAULTS = {
    'pkg': 'com.dts.freefiremax',
    'apk_hash': '2005116b63d621a3d42d55a46afff998',
    'field_57': '7428b253defc164018c604a1ebbfebdf',
    'field_73': 3,
    'field_76': 1,
    'field_78': 3,
    'client_version': '2.135.8',
    'version_code': '2019118527',
    'resolution': (2400, 1080),
    'graphics_api': 'OpenGLES2',
    'field_104': 72902,
    'release_channel': 'android_max',
    'extra_info': 'KqsHT3KM8zrchmyhQ5luI/GsCrcxQHoAnHX3jnQ9X3fOChAs1pdZd0Zh764GokL0BYVXBI2SuSO7ACEmSeyfk9LZuFA=',
    'field_102': bytes.fromhex('1650454e500f0c0630'),
    'field_106': f'https://dl-tata.freefireind.in/live/ABHotUpdates/|https://core-tata.freefireind.in/live/ABHotUpdates/|{_LIVE_HOTUPDATE_HASH}',
    'field_107': '1.a23a9dca97f7cafc',
    'install_dir_token': 'hlvXJge68A92Vtj3Ah6m9Q',
    'apk_dir_token': 'V8_GJ_EujTVNq5nS8BMK_Q',
    'city': 'Mumbai',
    'state': 'MH',
}


def client_version_for_region(region='IND'):
    """Return the expected client version string for the target region."""
    reg = str(region or 'BD').strip().upper()
    if reg in ('IND', 'IN'):
        return '2.135.8'
    return '1.135.8'


def version_code_for_region(region='IND'):
    """Return the expected app version code for the target region."""
    reg = str(region or 'BD').strip().upper()
    if reg in ('IND', 'IN'):
        return '2019118527'
    return '2019121489'


def major_login_headers(release_version=None):
    """Return MajorLogin headers with a live X-GA-SV timestamp."""
    return {
        'User-Agent': 'UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)',
        'Accept': '*/*',
        'Accept-Encoding': 'deflate, gzip',
        'X-GA-SV': str(int(time.time())),
        'Authorization': 'Bearer ',
        'X-GA': 'v1 1',
        'ReleaseVersion': str(release_version or RELEASE_VERSION),
        'Content-Type': 'application/x-www-form-urlencoded',
        'X-Unity-Version': '2018.4.12f1',
    }


def _required_text(value, label):
    if value is None or not str(value):
        raise ValueError(label + ' is required')
    return str(value)


def build_fields(open_id, access_token, *, device_id, reported_ip, platform='4',
                 device_profile=None, device_meta=None, event_time=None,
                 lang='en', region='IND', client_version=None,
                 include_login_data_fields=False, ver_meta=None, field_108=None,
                 f90=None, f91=None):
    """Build mobile scalar fields consistently for MajorLogin and GetLoginData."""
    open_id = _required_text(open_id, 'open ID')
    access_token = _required_text(access_token, 'access token')
    device_id = _required_text(device_id, 'device ID')
    reported_ip = _required_text(reported_ip, 'reported IP')
    platform_text = _required_text(platform, 'platform')
    lang_text = str(lang or 'en')
    region_text = str(region or 'IND').upper()
    if not platform_text.isascii() or not platform_text.isdigit():
        raise ValueError('platform must be a nonnegative decimal integer')
    platform_number = int(platform_text)
    if platform_number > 0xffffffff:
        raise ValueError('platform out of range')

    reg_cfg = _IND_DEFAULTS if region_text == 'IND' else _GLOBAL_DEFAULTS
    meta = device_meta if isinstance(device_meta, dict) else {}

    carrier = str(meta.get('carrier') or 'Grameenphone')
    net_type = str(meta.get('network_type') or 'WIFI')
    conn_type = str(meta.get('conn_type') or ('WIFI' if net_type == 'WIFI' else '4G'))
    ram_mb = int(meta.get('ram_mb') or 7634)
    storage_total = int(meta.get('storage_total') or 230837)
    storage_avail = int(meta.get('storage_avail') or 22609)
    storage_avail_adj = storage_avail + 128
    internal_storage = int(meta.get('internal_storage') or 1220)
    install_tok = str(meta.get('install_dir_token') or reg_cfg['install_dir_token'])
    apk_tok = str(meta.get('apk_dir_token') or reg_cfg['apk_dir_token'])
    pkg = reg_cfg['pkg']
    apk_hash = reg_cfg['apk_hash']
    lib_path = f'/data/app/~~{install_tok}==/{pkg}-{apk_tok}==/lib/arm64'
    lib_token = f'{apk_hash}|/data/app/~~{install_tok}==/{pkg}-{apk_tok}==/base.apk'
    # field 104 is validated alongside resolution against extra_info (field 94).
    field_104 = reg_cfg['field_104']
    loading_time = random.randint(2500, 6500)

    refresh_rates = [120, 60]
    support_etc2 = False
    if isinstance(device_profile, dict):
        if device_profile.get('refresh_rates'):
            refresh_rates = list(device_profile['refresh_rates'])
        if 'support_etc2' in device_profile:
            support_etc2 = bool(device_profile['support_etc2'])
    field_96 = json.dumps({'cur_rate': refresh_rates, 'support_etc2': support_etc2}, separators=(',', ':'))

    storage_extra = 36 if 'internal_storage' not in meta else max(36, int(internal_storage) // 32)
    stamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S') if event_time is None else _required_text(event_time, 'event time')
    res_width, res_height = reg_cfg['resolution']
    fields = {
        3: stamp,
        4: 'free fire',
        5: 1,
        7: str(client_version or reg_cfg['client_version']),
        8: 'Android OS 16 / API-36 (BP4A.251205.006/1789014233)',
        9: 'Handheld',
        10: carrier,
        11: net_type,
        12: int(res_width),
        13: int(res_height),
        14: '421',
        15: 'ARM64 FP ASIMD AES | 2553 | 8',
        16: ram_mb,
        17: 'Adreno (TM) 650',
        18: 'OpenGL ES 3.2 V@0502.0 (GIT@db3d445dbc, Ia06b22fa1a, 1633355031) (Date:10/04/21)',
        19: device_id,
        20: reported_ip,
        21: lang_text,
        22: open_id,
        23: platform_text,
        24: 'Handheld',
        25: 'Xiaomi M2012K11AG',
        29: access_token,
        30: 1,
        41: carrier,
        42: conn_type,
        57: reg_cfg['field_57'],
        60: storage_total,
        61: storage_avail,
        62: internal_storage,
        63: storage_extra,
        64: storage_avail_adj,
        65: storage_total,
        66: storage_avail_adj,
        67: storage_total,
        73: reg_cfg['field_73'],
        74: lib_path,
        76: reg_cfg['field_76'],
        77: lib_token,
        78: reg_cfg['field_78'],
        79: 2,
        81: '64',
        83: reg_cfg['version_code'],
        85: 3,
        86: reg_cfg['graphics_api'],
        87: 4095,
        88: platform_number,
        92: loading_time,
        93: reg_cfg['release_channel'],
        94: reg_cfg['extra_info'],
        95: 21111107,
        96: field_96,
        97: 1,
        99: platform_text,
        100: platform_text,
        102: reg_cfg['field_102'],
        104: field_104,
        105: 1,
        106: (
            f"{ver_meta['cdn_url']}|{ver_meta['abhotupdate_cdn_url']}|{_LIVE_HOTUPDATE_HASH}"
            if isinstance(ver_meta, dict) and ver_meta.get('cdn_url') and ver_meta.get('abhotupdate_cdn_url')
            else reg_cfg['field_106']
        ),
        107: (
            str(ver_meta['vercfg_sign'])
            if isinstance(ver_meta, dict) and ver_meta.get('vercfg_sign')
            else reg_cfg['field_107']
        ),
    }
    if field_108:
        fields[108] = bytes(field_108)
    if region_text in ('IND', 'BD', 'SG'):
        fields[26] = region_text
    if device_profile is not None:
        # Keep fields 12/13 (resolution) paired with extra_info (field 94).
        dev_model = str(device_profile.get('model') or 'M2012K11AG')
        if dev_model == 'M2012K11AG':
            dev_model = 'Xiaomi M2012K11AG'
        fields.update({
            8: device_profile['os'],
            14: str(device_profile['dpi']),
            15: device_profile['cpu'],
            17: device_profile['gpu'],
            18: device_profile['renderer'],
            25: dev_model,
        })
    if include_login_data_fields:
        if f90 is not None or meta.get('city') or reg_cfg.get('city'):
            fields[90] = str(f90 if f90 is not None else (meta.get('city') or reg_cfg['city']))
        if f91 is not None or meta.get('state') or reg_cfg.get('state'):
            fields[91] = str(f91 if f91 is not None else (meta.get('state') or reg_cfg['state']))
        fields[99] = '0'
        fields[103] = 1
    return fields


def _varint(value):
    value = int(value)
    if value < 0:
        raise ValueError('negative unsigned protobuf value')
    out = bytearray()
    while value > 127:
        out.append((value & 127) | 128)
        value >>= 7
    out.append(value)
    return bytes(out)


def serialize(fields):
    """Encode reference-order integer and length-delimited scalar fields."""
    output = bytearray()
    for number, value in fields.items():
        number = int(number)
        if number <= 0:
            raise ValueError('invalid protobuf field number')
        if isinstance(value, int):
            output.extend(_varint(number << 3))
            output.extend(_varint(value))
        elif isinstance(value, (str, bytes)):
            data = value.encode('utf-8') if isinstance(value, str) else value
            output.extend(_varint((number << 3) | 2))
            output.extend(_varint(len(data)))
            output.extend(data)
        else:
            raise TypeError('unsupported protobuf field value')
    return bytes(output)
