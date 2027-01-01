"""Reported mobile login profiles, region-matched IPs, and persistent device builders."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import random
import re
import uuid

# Fallback reported protocol field, not the host machine's network address.
DEFAULT_REPORTED_IP = '27.61.46.111'

_BD_IP_PREFIXES = (
    (103, 78), (103, 108), (103, 230), (103, 144),
    (118, 179), (27, 147), (42, 0), (59, 152),
    (116, 204), (103, 121), (45, 248), (103, 84),
)

_IND_IP_PREFIXES = (
    (27, 56), (27, 61), (49, 36), (106, 200),
    (157, 48), (223, 178), (103, 21), (117, 198),
    (49, 37), (152, 58),
)

_OTHER_REGION_PREFIXES = {
    'ID': ((36, 68), (114, 124), (180, 244), (103, 10)),
    'TH': ((49, 228), (171, 96), (184, 22), (58, 8)),
    'VN': ((14, 161), (27, 72), (113, 161), (171, 224)),
    'SG': ((42, 60), (116, 14), (175, 156), (202, 166)),
    'PK': ((39, 32), (111, 88), (182, 176), (203, 82)),
    'ME': ((5, 107), (46, 152), (178, 80), (188, 48)),
    'BR': ((177, 18), (179, 108), (189, 40), (201, 16)),
    'US': ((24, 12), (72, 134), (98, 210), (174, 52)),
}

_FALLBACK_IP_PREFIXES = ((103, 108), (116, 204), (49, 228), (36, 68), (42, 60))

_REGION_CARRIERS = {
    'BD': ('Grameenphone', 'Robi', 'Banglalink', 'airtel', 'Teletalk'),
    'IND': ('airtel', 'Jio 4G', 'Vi India', 'BSNL'),
}
_DEFAULT_CARRIERS = ('airtel', 'Telkomsel', 'AIS', 'Viettel')

_REGION_LOCATIONS = {
    'BD': (('Dhaka', 'C'), ('Chattogram', 'B'), ('Sylhet', 'G'), ('Khulna', 'D'), ('Rajshahi', 'E')),
    'IND': (
        ('Mumbai', 'MH'), ('Bengaluru', 'KA'), ('Chennai', 'TN'),
        ('Delhi', 'DL'), ('Hyderabad', 'TS'), ('Kolkata', 'WB'), ('Pune', 'MH'),
    ),
}
_DEFAULT_LOCATION = ('Singapore', 'SG')

_STORAGE_RANGES = {
    64: (49000, 54000),
    128: (104000, 113000),
    256: (220000, 238000),
}


def pick_reported_ip(region='BD', exclude=None):
    """Return a region-matched ISP IPv4 address avoiding excluded addresses."""
    reg = str(region or 'BD').strip().upper()
    if reg == 'BD':
        prefixes = _BD_IP_PREFIXES
    elif reg in ('IND', 'IN'):
        prefixes = _IND_IP_PREFIXES
    else:
        prefixes = _OTHER_REGION_PREFIXES.get(reg, _FALLBACK_IP_PREFIXES)

    blocked = set(exclude) if exclude else set()
    candidate = DEFAULT_REPORTED_IP
    for _ in range(32):
        a, b = random.choice(prefixes)
        candidate = f'{a}.{b}.{random.randint(1, 254)}.{random.randint(2, 253)}'
        if candidate != DEFAULT_REPORTED_IP and candidate not in blocked:
            return candidate
    return candidate


PROFILES = {
    'moto-g96-5g': {
        'os': 'Android OS 15 / API-35 (V2UUIS35.39-21-7-5-1-5/319a58-a9271)',
        'android_ver': '15',
        'model': 'motorola moto g96 5G',
        'gpu': 'Adreno (TM) 710',
        'resolution': (2400, 1080),
        'dpi': '400',
        'cpu': 'ARM64 FP ASIMD AES | 4800 | 8',
        'renderer': 'OpenGL ES 3.2 V@0615.98 (GIT@0c393b63cf, I94e2bd5684, 1746191168) (Date:05/02/25)',
        'network': 'WIFI',
        'ram_range': (7300, 7800),
        'storage_gb': 128,
        'refresh_rates': [60, 90, 120, 144],
        'support_etc2': True,
    },
    'lobe-redmi-note10': {
        'os': 'Android OS 11 / API-30 (RKQ1.201022.002/V12.5.11.0.RKGMIXM)',
        'android_ver': '11',
        'model': 'Redmi Note 10',
        'gpu': 'Adreno (TM) 612',
        'resolution': (2400, 1080),
        'dpi': '440',
        'cpu': 'ARM64 FP ASIMD AES | 2200 | 8',
        'renderer': 'OpenGL ES 3.2 V@0502.0 (GIT@0a835a332b, I4f9f9c7b1e, 1630421520)',
        'network': '4G',
        'ram_range': (3600, 3950),
        'storage_gb': 64,
        'refresh_rates': [60],
        'support_etc2': True,
    },
    'lobe-samsung-a525f': {
        'os': 'Android OS 12 / API-31 (SP1A.210812.016/A525FXXU4BVG2)',
        'android_ver': '12',
        'model': 'Samsung SM-A525F',
        'gpu': 'Adreno (TM) 618',
        'resolution': (2400, 1080),
        'dpi': '420',
        'cpu': 'ARM64 FP ASIMD AES | 2300 | 8',
        'renderer': 'OpenGL ES 3.2 V@0530.0 (GIT@d8392be4c1, I9c8812d0ab, 1656930410)',
        'network': 'WIFI',
        'ram_range': (5500, 5850),
        'storage_gb': 128,
        'refresh_rates': [60, 90],
        'support_etc2': True,
    },
    'lobe-v2312': {
        'os': 'Android OS 13 / API-33 (TP1A.220624.014/PD2312F_EX_A_13.0.14.3)',
        'android_ver': '13',
        'model': 'vivo V2312',
        'gpu': 'Mali-G57 MC2',
        'resolution': (2400, 1080),
        'dpi': '440',
        'cpu': 'ARM64 FP ASIMD AES | 2400 | 8',
        'renderer': 'OpenGL ES 3.2 v1.r38p1-01eac0',
        'network': '4G',
        'ram_range': (7300, 7750),
        'storage_gb': 128,
        'refresh_rates': [60, 90, 120],
        'support_etc2': True,
    },
    'samsung-a15': {
        'os': 'Android OS 14 / API-34 (UP1A.231005.007/A155FXXU2BXE4)',
        'android_ver': '14',
        'model': 'samsung SM-A155F',
        'gpu': 'Mali-G57 MC2',
        'resolution': (2340, 1080),
        'dpi': '420',
        'cpu': 'ARM64 FP ASIMD AES | 2200 | 8',
        'renderer': 'OpenGL ES 3.2 v1.r38p1-01eac0',
        'network': '4G',
        'ram_range': (5450, 5850),
        'storage_gb': 128,
        'refresh_rates': [60, 90],
        'support_etc2': True,
    },
    'samsung-a34': {
        'os': 'Android OS 14 / API-34 (UP1A.231005.007/A346EXXS6CXD2)',
        'android_ver': '14',
        'model': 'samsung SM-A346E',
        'gpu': 'Mali-G68 MC4',
        'resolution': (2340, 1080),
        'dpi': '420',
        'cpu': 'ARM64 FP ASIMD AES | 2600 | 8',
        'renderer': 'OpenGL ES 3.2 v1.r43p0-01eac0',
        'network': 'WIFI',
        'ram_range': (7350, 7800),
        'storage_gb': 128,
        'refresh_rates': [60, 90, 120],
        'support_etc2': True,
    },
    'samsung-a54': {
        'os': 'Android OS 14 / API-34 (UP1A.231005.007/A546EXXU7CXD1)',
        'android_ver': '14',
        'model': 'samsung SM-A546E',
        'gpu': 'Xclipse 530',
        'resolution': (2340, 1080),
        'dpi': '420',
        'cpu': 'ARM64 FP ASIMD AES | 2400 | 8',
        'renderer': 'OpenGL ES 3.2 v1.r44p0-01eac0',
        'network': 'WIFI',
        'ram_range': (7400, 7850),
        'storage_gb': 256,
        'refresh_rates': [60, 90, 120],
        'support_etc2': True,
    },
    'samsung-a55': {
        'os': 'Android OS 14 / API-34 (UP1A.231005.007/A556EXXU3AXE2)',
        'android_ver': '14',
        'model': 'samsung SM-A556E',
        'gpu': 'Xclipse 530',
        'resolution': (2340, 1080),
        'dpi': '420',
        'cpu': 'ARM64 FP ASIMD AES | 2750 | 8',
        'renderer': 'OpenGL ES 3.2 v1.r46p0-01eac0',
        'network': 'WIFI',
        'ram_range': (7450, 7900),
        'storage_gb': 256,
        'refresh_rates': [60, 90, 120],
        'support_etc2': True,
    },
    'samsung-m34': {
        'os': 'Android OS 14 / API-34 (UP1A.231005.007/M346BXXU4CXE1)',
        'android_ver': '14',
        'model': 'samsung SM-M346B',
        'gpu': 'Mali-G68 MP4',
        'resolution': (2340, 1080),
        'dpi': '420',
        'cpu': 'ARM64 FP ASIMD AES | 2400 | 8',
        'renderer': 'OpenGL ES 3.2 v1.r41p0-01eac0',
        'network': '4G',
        'ram_range': (5500, 5850),
        'storage_gb': 128,
        'refresh_rates': [60, 90, 120],
        'support_etc2': True,
    },
    'samsung-s23': {
        'os': 'Android OS 14 / API-34 (UP1A.231005.007/S911BXXS5CXD3)',
        'android_ver': '14',
        'model': 'samsung SM-S911B',
        'gpu': 'Adreno (TM) 740',
        'resolution': (2340, 1080),
        'dpi': '420',
        'cpu': 'ARM64 FP ASIMD AES | 3360 | 8',
        'renderer': 'OpenGL ES 3.2 V@0676.42 (GIT@b4a2f8190e, I52e1ac38c9, 1712304512)',
        'network': 'WIFI',
        'ram_range': (7450, 7900),
        'storage_gb': 256,
        'refresh_rates': [60, 90, 120],
        'support_etc2': True,
    },
    'redmi-note12': {
        'os': 'Android OS 13 / API-33 (TKQ1.221114.001/V14.0.9.0.TMTMIXM)',
        'android_ver': '13',
        'model': 'Redmi 23021RAAEG',
        'gpu': 'Adreno (TM) 610',
        'resolution': (2400, 1080),
        'dpi': '440',
        'cpu': 'ARM64 FP ASIMD AES | 2800 | 8',
        'renderer': 'OpenGL ES 3.2 V@0530.51 (GIT@8a22f3c4b2, I1d4e7a203b, 1691482011)',
        'network': '4G',
        'ram_range': (5450, 5850),
        'storage_gb': 128,
        'refresh_rates': [60, 90, 120],
        'support_etc2': True,
    },
    'redmi-note13': {
        'os': 'Android OS 14 / API-34 (UKQ1.231207.002/OS1.0.5.0.UNHMIXM)',
        'android_ver': '14',
        'model': 'Xiaomi 23129RAA4G',
        'gpu': 'Adreno (TM) 610',
        'resolution': (2400, 1080),
        'dpi': '440',
        'cpu': 'ARM64 FP ASIMD AES | 2800 | 8',
        'renderer': 'OpenGL ES 3.2 V@0615.77 (GIT@4f2e189ab3, I7b31a5f420, 1710248310)',
        'network': 'WIFI',
        'ram_range': (7300, 7800),
        'storage_gb': 256,
        'refresh_rates': [60, 90, 120],
        'support_etc2': True,
    },
    'poco-x6': {
        'os': 'Android OS 14 / API-34 (UKQ1.231003.002/OS1.0.8.0.UNRMIXM)',
        'android_ver': '14',
        'model': 'Xiaomi 23122PCD1G',
        'gpu': 'Adreno (TM) 710',
        'resolution': (2712, 1220),
        'dpi': '480',
        'cpu': 'ARM64 FP ASIMD AES | 2400 | 8',
        'renderer': 'OpenGL ES 3.2 V@0615.84 (GIT@71c92a4e88, I2a64e91c10, 1714829012)',
        'network': 'WIFI',
        'ram_range': (7400, 7900),
        'storage_gb': 256,
        'refresh_rates': [60, 90, 120],
        'support_etc2': True,
    },
    'realme-11pro': {
        'os': 'Android OS 14 / API-34 (UKQ1.230924.001/RMX3771_14.0.0.700)',
        'android_ver': '14',
        'model': 'realme RMX3771',
        'gpu': 'Mali-G68 MC4',
        'resolution': (2412, 1080),
        'dpi': '440',
        'cpu': 'ARM64 FP ASIMD AES | 2600 | 8',
        'renderer': 'OpenGL ES 3.2 v1.r43p0-01eac0',
        'network': 'WIFI',
        'ram_range': (7350, 7850),
        'storage_gb': 256,
        'refresh_rates': [60, 90, 120],
        'support_etc2': True,
    },
    'oppo-reno10': {
        'os': 'Android OS 14 / API-34 (UKQ1.230924.001/CPH2531_14.0.0.610)',
        'android_ver': '14',
        'model': 'OPPO CPH2531',
        'gpu': 'Mali-G68 MC4',
        'resolution': (2412, 1080),
        'dpi': '440',
        'cpu': 'ARM64 FP ASIMD AES | 2600 | 8',
        'renderer': 'OpenGL ES 3.2 v1.r43p0-01eac0',
        'network': '4G',
        'ram_range': (7350, 7800),
        'storage_gb': 256,
        'refresh_rates': [60, 90, 120],
        'support_etc2': True,
    },
    'oneplus-nord-ce3': {
        'os': 'Android OS 14 / API-34 (UKQ1.230924.001/CPH2569_14.0.0.502)',
        'android_ver': '14',
        'model': 'OnePlus CPH2569',
        'gpu': 'Adreno (TM) 644',
        'resolution': (2412, 1080),
        'dpi': '440',
        'cpu': 'ARM64 FP ASIMD AES | 2700 | 8',
        'renderer': 'OpenGL ES 3.2 V@0615.69 (GIT@53d10f92c8, Ie81a90f32b, 1709624400)',
        'network': 'WIFI',
        'ram_range': (7400, 7900),
        'storage_gb': 128,
        'refresh_rates': [60, 90, 120],
        'support_etc2': True,
    },
    'bd-redmi-13c': {
        'os': 'Android OS 13 / API-33 (TP1A.220624.014/V14.0.6.0.TGPMIXM)',
        'android_ver': '13',
        'model': 'Xiaomi 23100RN82L',
        'gpu': 'Mali-G52 MC2',
        'resolution': (1600, 720),
        'dpi': '320',
        'cpu': 'ARM64 FP ASIMD AES | 2000 | 8',
        'renderer': 'OpenGL ES 3.2 v1.r38p1-01eac0',
        'network': '4G',
        'ram_range': (3600, 3950),
        'storage_gb': 128,
        'refresh_rates': [60, 90],
        'support_etc2': True,
    },
    'bd-realme-c53': {
        'os': 'Android OS 13 / API-33 (TP1A.220624.014/RMX3760_13_A.42)',
        'android_ver': '13',
        'model': 'realme RMX3760',
        'gpu': 'Mali-G57',
        'resolution': (1600, 720),
        'dpi': '320',
        'cpu': 'ARM64 FP ASIMD AES | 1820 | 8',
        'renderer': 'OpenGL ES 3.2 v1.r38p1-01eac0',
        'network': 'WIFI',
        'ram_range': (5400, 5800),
        'storage_gb': 128,
        'refresh_rates': [60, 90],
        'support_etc2': True,
    },
    'bd-samsung-a05': {
        'os': 'Android OS 14 / API-34 (UP1A.231005.007/A055FXXU3BXF1)',
        'android_ver': '14',
        'model': 'samsung SM-A055F',
        'gpu': 'Mali-G52 MC2',
        'resolution': (1600, 720),
        'dpi': '300',
        'cpu': 'ARM64 FP ASIMD AES | 2000 | 8',
        'renderer': 'OpenGL ES 3.2 v1.r38p1-01eac0',
        'network': '4G',
        'ram_range': (3600, 3950),
        'storage_gb': 64,
        'refresh_rates': [60],
        'support_etc2': True,
    },
    'bd-samsung-a05s': {
        'os': 'Android OS 14 / API-34 (UP1A.231005.007/A057FXXU2BXE3)',
        'android_ver': '14',
        'model': 'samsung SM-A057F',
        'gpu': 'Adreno (TM) 610',
        'resolution': (1610, 720),
        'dpi': '320',
        'cpu': 'ARM64 FP ASIMD AES | 2400 | 8',
        'renderer': 'OpenGL ES 3.2 V@0615.72 (GIT@3b94e1c209, Ia714d38021, 1713512400)',
        'network': 'WIFI',
        'ram_range': (3700, 5800),
        'storage_gb': 128,
        'refresh_rates': [60, 90],
        'support_etc2': True,
    },
    'bd-tecno-spark20': {
        'os': 'Android OS 13 / API-33 (TP1A.220624.014/KJ5-H6127ABC-T-240118)',
        'android_ver': '13',
        'model': 'TECNO KJ5',
        'gpu': 'Mali-G52 MC2',
        'resolution': (1612, 720),
        'dpi': '320',
        'cpu': 'ARM64 FP ASIMD AES | 2000 | 8',
        'renderer': 'OpenGL ES 3.2 v1.r38p1-01eac0',
        'network': 'WIFI',
        'ram_range': (7200, 7750),
        'storage_gb': 128,
        'refresh_rates': [60, 90],
        'support_etc2': True,
    },
    'bd-infinix-hot40i': {
        'os': 'Android OS 13 / API-33 (TP1A.220624.014/X6528-F069R-240221)',
        'android_ver': '13',
        'model': 'Infinix X6528',
        'gpu': 'Mali-G57',
        'resolution': (1612, 720),
        'dpi': '320',
        'cpu': 'ARM64 FP ASIMD AES | 1600 | 8',
        'renderer': 'OpenGL ES 3.2 v1.r38p1-01eac0',
        'network': '4G',
        'ram_range': (3700, 7700),
        'storage_gb': 128,
        'refresh_rates': [60, 90],
        'support_etc2': True,
    },
    'bd-vivo-y17s': {
        'os': 'Android OS 13 / API-33 (TP1A.220624.014/PD2310F_EX_A_13.0.10.2)',
        'android_ver': '13',
        'model': 'vivo V2310',
        'gpu': 'Mali-G52 MC2',
        'resolution': (1612, 720),
        'dpi': '320',
        'cpu': 'ARM64 FP ASIMD AES | 2000 | 8',
        'renderer': 'OpenGL ES 3.2 v1.r38p1-01eac0',
        'network': '4G',
        'ram_range': (5450, 5850),
        'storage_gb': 128,
        'refresh_rates': [60],
        'support_etc2': True,
    },
    'bd-oppo-a18': {
        'os': 'Android OS 13 / API-33 (TP1A.220624.014/CPH2591_13.1.0.410)',
        'android_ver': '13',
        'model': 'OPPO CPH2591',
        'gpu': 'Mali-G52 MC2',
        'resolution': (1612, 720),
        'dpi': '320',
        'cpu': 'ARM64 FP ASIMD AES | 2000 | 8',
        'renderer': 'OpenGL ES 3.2 v1.r38p1-01eac0',
        'network': 'WIFI',
        'ram_range': (3650, 3950),
        'storage_gb': 128,
        'refresh_rates': [60, 90],
        'support_etc2': True,
    },
    'poco-f3': {
        'os': 'Android OS 16 / API-36 (BP4A.251205.006/1789014233)',
        'android_ver': '16',
        'brand': 'Xiaomi',
        'board': 'qcom',
        'model': 'M2012K11AG',
        'gpu': 'Adreno (TM) 650',
        'resolution': (2400, 1080),
        'dpi': '421',
        'cpu': 'ARM64 FP ASIMD AES | 2553 | 8',
        'renderer': 'OpenGL ES 3.2 V@0502.0 (GIT@db3d445dbc, Ia06b22fa1a, 1633355031) (Date:10/04/21)',
        'network': 'WIFI',
        'ram_range': (7634, 7634),
        'storage_gb': 256,
        'refresh_rates': [120, 60],
        'support_etc2': False,
    },
    'bd-poco-f3': {
        'os': 'Android OS 16 / API-36 (BP4A.251205.006/1789014233)',
        'android_ver': '16',
        'brand': 'Xiaomi',
        'board': 'qcom',
        'model': 'M2012K11AG',
        'gpu': 'Adreno (TM) 650',
        'resolution': (2400, 1080),
        'dpi': '421',
        'cpu': 'ARM64 FP ASIMD AES | 2553 | 8',
        'renderer': 'OpenGL ES 3.2 V@0502.0 (GIT@db3d445dbc, Ia06b22fa1a, 1633355031) (Date:10/04/21)',
        'network': 'WIFI',
        'ram_range': (7634, 7634),
        'storage_gb': 256,
        'refresh_rates': [120, 60],
        'support_etc2': False,
    },
}

BD_PROFILE_IDS = tuple(k for k in PROFILES if k.startswith('bd-'))
IND_PROFILE_IDS = tuple(k for k in PROFILES if not k.startswith('bd-'))


def profile_ids_for_region(region='BD'):
    """Return appropriate device profile IDs for the target region."""
    reg = str(region or 'BD').strip().upper()
    return ('poco-f3',) if reg in ('IND', 'IN') else ('bd-poco-f3',)


def _gen_apk_dir_token():
    return base64.urlsafe_b64encode(os.urandom(16)).decode('ascii').rstrip('=')


_ANDROID_SDK_MAP = {
    '10': '29', '11': '30', '12': '31', '13': '33', '14': '34', '15': '35', '16': '36',
}


def _derive_mmsdk_fields(profile_id, profile):
    """Derive consistent Android Build/SoC fields matching Garena MSDK device-id:generate."""
    prof = profile if isinstance(profile, dict) else PROFILES['moto-g96-5g']
    os_str = str(prof.get('os') or '')
    aver = str(prof.get('android_ver') or '14')
    sdk_m = re.search(r'API-(\d+)', os_str)
    sdk_str = sdk_m.group(1) if sdk_m else _ANDROID_SDK_MAP.get(aver, '34')
    paren_m = re.search(r'\(([^)]+)\)', os_str)
    build_id = 'UP1A.231005.007'
    build_ver = build_id
    if paren_m:
        parts = paren_m.group(1).split('/', 1)
        build_id = parts[0].strip()
        build_ver = parts[1].strip() if len(parts) > 1 else build_id
    build_display = f'{build_id} release-keys'

    raw_model = str(prof.get('model') or 'SM-A155F').strip()
    brand = str(prof.get('brand') or '').strip()
    model = raw_model
    if not brand:
        low = raw_model.lower()
        if raw_model == 'M2012K11AG':
            brand, model = 'Xiaomi', 'M2012K11AG'
        elif low.startswith('samsung '):
            brand, model = 'samsung', raw_model.split(' ', 1)[1]
        elif low.startswith('motorola '):
            brand, model = 'motorola', raw_model.split(' ', 1)[1]
        elif low.startswith('xiaomi '):
            brand, model = 'Xiaomi', raw_model.split(' ', 1)[1]
        elif low.startswith('redmi'):
            brand, model = 'Redmi', raw_model
        elif low.startswith('vivo '):
            brand, model = 'vivo', raw_model.split(' ', 1)[1]
        elif low.startswith('realme '):
            brand, model = 'realme', raw_model.split(' ', 1)[1]
        elif low.startswith('oppo '):
            brand, model = 'OPPO', raw_model.split(' ', 1)[1]
        elif low.startswith('oneplus '):
            brand, model = 'OnePlus', raw_model.split(' ', 1)[1]
        elif low.startswith('tecno '):
            brand, model = 'TECNO', raw_model.split(' ', 1)[1]
        elif low.startswith('infinix '):
            brand, model = 'Infinix', raw_model.split(' ', 1)[1]
        else:
            brand = raw_model.split(' ', 1)[0]

    gpu = str(prof.get('gpu') or '')
    if raw_model == 'M2012K11AG':
        hardware, product_name, soc_mfg, soc_model = 'qcom', 'alioth_global', 'QTI', 'SM8250'
        fingerprint = 'POCO/alioth_global/alioth:13/TKQ1.221114.001/V816.0.5.0.TKHMIXM:user/release-keys'
        build_id = 'BP4A.251205.006'
        build_display = 'BP4A.251205.006 release-keys'
        build_date = '1789014233000'
    elif 'Xclipse' in gpu:
        soc_model = 's5e8845' if 'A556' in model else 's5e8835'
        hardware, product_name, soc_mfg = soc_model, model.lower().replace('-', ''), 'Samsung'
        fingerprint = f'{brand}/{product_name}/{product_name}:{aver}/{build_id}/{build_ver}:user/release-keys'
        build_date = '1714521600000'
    elif 'Adreno' in gpu:
        soc_map = {
            '710': 'SM7435', '650': 'SM8250', '644': 'SM7325',
            '618': 'SM7125', '612': 'SM6115', '610': 'SM6225',
        }
        gm = re.search(r'(\d{3})', gpu)
        soc_model = soc_map.get(gm.group(1), 'SM7325') if gm else 'SM7325'
        product_name = re.sub(r'[^a-z0-9_]+', '', model.lower()) or 'qcom'
        hardware, soc_mfg = 'qcom', 'QTI'
        fingerprint = f'{brand}/{product_name}/{product_name}:{aver}/{build_id}/{build_ver}:user/release-keys'
        build_date = '1735689600000'
    else:
        soc_model = 'MT6877' if 'G68' in gpu else 'MT6769'
        product_name = re.sub(r'[^a-z0-9_]+', '', model.lower()) or 'mtk'
        hardware, soc_mfg = soc_model.lower(), 'Mediatek'
        fingerprint = f'{brand}/{product_name}/{product_name}:{aver}/{build_id}/{build_ver}:user/release-keys'
        build_date = '1720051200000'

    return {
        'android_version_release': aver,
        'android_version_sdk': sdk_str,
        'brand': brand,
        'build_date': build_date,
        'build_display': build_display,
        'build_id': build_id,
        'cpu_abis': 'arm64-v8a,armeabi-v7a,armeabi',
        'drm_vendor': 'Google',
        'fingerprint': fingerprint,
        'hardware': str(prof.get('board') or hardware),
        'model': model,
        'product_name': product_name,
        'soc_manufacturer': soc_mfg,
        'soc_model': soc_model,
    }


def build_mmsdk_device_payload(device_entry, device_profile=None, *, app_id=100067):
    """Build deterministic compact JSON matching POST /device/api/v1/android/device-id:generate."""
    entry = device_entry if isinstance(device_entry, dict) else {}
    pid = str(entry.get('profile_id') or 'moto-g96-5g')
    prof = device_profile if isinstance(device_profile, dict) else PROFILES.get(pid, PROFILES['moto-g96-5g'])
    meta = _derive_mmsdk_fields(pid, prof)
    android_id = str(entry.get('android_id') or os.urandom(8).hex())
    drm_id = str(entry.get('drm_id') or hashlib.sha256(os.urandom(32)).hexdigest())
    random_uuid = str(entry.get('random_uuid') or uuid.uuid4())
    data = {
        'ad_aaid': '',
        'android_id': android_id,
        'android_version_release': meta['android_version_release'],
        'android_version_sdk': meta['android_version_sdk'],
        'brand': meta['brand'],
        'build_date': meta['build_date'],
        'build_display': meta['build_display'],
        'build_id': meta['build_id'],
        'cpu_abis': meta['cpu_abis'],
        'drm_id': drm_id,
        'drm_vendor': meta['drm_vendor'],
        'fingerprint': meta['fingerprint'],
        'gcbooster_uuid': '',
        'hardware': meta['hardware'],
        'imei': '',
        'model': meta['model'],
        'key_mqs_uuid': '',
        'product_name': meta['product_name'],
        'random_uuid': random_uuid,
        'soc_manufacturer': meta['soc_manufacturer'],
        'soc_model': meta['soc_model'],
    }
    return json.dumps({'app_id': int(app_id), 'data': data}, separators=(',', ':'))


def _pick_carrier_and_loc(region):
    reg = str(region or 'BD').strip().upper()
    carriers = _REGION_CARRIERS.get(reg, _DEFAULT_CARRIERS)
    locs = _REGION_LOCATIONS.get(reg)
    city, state = random.choice(locs) if locs else _DEFAULT_LOCATION
    return random.choice(carriers), city, state


def _pick_network():
    if random.random() < 0.6:
        return 'WIFI', 'WIFI'
    return 'CarrierDataNetwork', '4G'


def _gen_storage_metrics(profile):
    gb = int(profile.get('storage_gb', 128) or 128)
    lo, hi = _STORAGE_RANGES.get(gb, _STORAGE_RANGES[128])
    total = random.randint(lo, hi)
    avail = int(total * random.uniform(0.25, 0.72))
    ram_lo, ram_hi = profile.get('ram_range', (5400, 7600))
    return {
        'ram_mb': random.randint(int(ram_lo), int(ram_hi)),
        'storage_total': total,
        'storage_avail': avail,
        'internal_storage': random.randint(600, 4800),
    }


def build_device_identity(region='BD', *, profile_id=None, used_ips=None, used_profiles=None):
    """Build a complete persistent mobile identity entry for device_rotation.json."""
    reg = str(region or 'BD').strip().upper()
    allowed_pids = profile_ids_for_region(reg)
    if profile_id and profile_id in PROFILES:
        pid = profile_id
    else:
        unused = [p for p in allowed_pids if not used_profiles or p not in used_profiles]
        pid = random.choice(unused if unused else allowed_pids)
    prof = PROFILES[pid]
    carrier, city, state = _pick_carrier_and_loc(reg)
    if pid in ('poco-f3', 'bd-poco-f3'):
        net_type, conn_type = 'WIFI', 'WIFI'
        storage = {'ram_mb': 7634, 'storage_total': 230837, 'storage_avail': 22609, 'internal_storage': 1220}
    else:
        net_type, conn_type = _pick_network()
        storage = _gen_storage_metrics(prof)
    return {
        'device_id': 'Google|' + str(uuid.uuid4()),
        'profile_id': pid,
        'reported_ip': pick_reported_ip(reg, exclude=used_ips),
        'region': reg,
        'ram_mb': storage['ram_mb'],
        'storage_total': storage['storage_total'],
        'storage_avail': storage['storage_avail'],
        'internal_storage': storage['internal_storage'],
        'carrier': carrier,
        'network_type': net_type,
        'conn_type': conn_type,
        'city': city,
        'state': state,
        'install_dir_token': _gen_apk_dir_token(),
        'apk_dir_token': _gen_apk_dir_token(),
        'field_104': 72902,
        'ac_uuid': str(uuid.uuid4()),
        'android_id': os.urandom(8).hex(),
        'drm_id': hashlib.sha256(os.urandom(32)).hexdigest(),
        'random_uuid': str(uuid.uuid4()),
    }


def upgrade_device_entry(entry, region='BD', *, used_ips=None):
    """Fill missing hardware/install fields and replace stale default/duplicate IPs."""
    if not isinstance(entry, dict):
        return build_device_identity(region, used_ips=used_ips), True

    updated = dict(entry)
    changed = False
    reg = str(region or updated.get('region') or 'BD').strip().upper()
    if updated.get('region') != reg:
        updated['region'] = reg
        changed = True

    if not updated.get('device_id'):
        updated['device_id'] = 'Google|' + str(uuid.uuid4())
        changed = True

    allowed_pids = profile_ids_for_region(reg)
    pid = updated.get('profile_id')
    if not pid or pid not in PROFILES or pid not in allowed_pids:
        pid = random.choice(allowed_pids)
        updated['profile_id'] = pid
        prof = PROFILES[pid]
        storage = _gen_storage_metrics(prof)
        updated.update(storage)
        changed = True
    else:
        prof = PROFILES[pid]

    blocked = set(used_ips) if used_ips else set()
    cur_ip = updated.get('reported_ip')
    if not cur_ip or cur_ip == DEFAULT_REPORTED_IP or cur_ip in blocked:
        updated['reported_ip'] = pick_reported_ip(reg, exclude=blocked)
        changed = True

    if (not updated.get('ram_mb') or not updated.get('storage_total')
            or not updated.get('storage_avail') or not updated.get('internal_storage')):
        storage = _gen_storage_metrics(prof)
        for k, v in storage.items():
            if not updated.get(k):
                updated[k] = v
                changed = True

    if not updated.get('carrier') or not updated.get('city') or not updated.get('state'):
        carrier, city, state = _pick_carrier_and_loc(reg)
        if not updated.get('carrier'):
            updated['carrier'] = carrier
            changed = True
        if not updated.get('city'):
            updated['city'] = city
            changed = True
        if not updated.get('state'):
            updated['state'] = state
            changed = True

    if not updated.get('network_type') or not updated.get('conn_type'):
        net_type, conn_type = _pick_network()
        updated.setdefault('network_type', net_type)
        updated.setdefault('conn_type', conn_type)
        changed = True

    for tok_key in ('install_dir_token', 'apk_dir_token'):
        if not updated.get(tok_key):
            updated[tok_key] = _gen_apk_dir_token()
            changed = True

    if not updated.get('field_104'):
        updated['field_104'] = random.randint(28000, 62000)
        changed = True

    if not updated.get('ac_uuid'):
        updated['ac_uuid'] = str(uuid.uuid4())
        changed = True

    if not updated.get('android_id'):
        updated['android_id'] = os.urandom(8).hex()
        changed = True

    if not updated.get('drm_id'):
        updated['drm_id'] = hashlib.sha256(os.urandom(32)).hexdigest()
        changed = True

    if not updated.get('random_uuid'):
        updated['random_uuid'] = str(uuid.uuid4())
        changed = True

    return updated, changed


def dalvik_user_agent(device_profile=None):
    """Build a Dalvik User-Agent string matching the profile's Android version and model."""
    prof = device_profile if isinstance(device_profile, dict) else next(iter(PROFILES.values()))
    aver = str(prof.get('android_ver') or '14')
    model = str(prof.get('model') or 'SM-A155F')
    return f'Dalvik/2.1.0 (Linux; U; Android {aver}; {model})'


def get_profile(profile_id=None, region='BD'):
    if profile_id and profile_id in PROFILES:
        return PROFILES[profile_id]
    reg = str(region or 'BD').upper()
    ids = profile_ids_for_region(reg)
    return PROFILES[ids[0]] if ids else next(iter(PROFILES.values()))
