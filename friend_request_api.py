"""Minimal OPPY friend-confirm helper; intentionally avoids importing oppy_core.

This keeps the squad worker's protobuf descriptors isolated while reusing the
ConfirmFriendRequest encryption and protobuf field layout.
"""
import httpx
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad
from urllib.parse import urlsplit

AES_KEY = bytes([0x34, 0x3e, 0x21, 0x3f, 0x44, 0x4d, 0x46, 0x2a, 0x34, 0x55, 0x2b, 0x3a, 0x54, 0x24, 0x2e, 0x34])
AES_IV = bytes([0x74, 0x72, 0x75, 0x31, 0x2a, 0x65, 0x4e, 0x21, 0x74, 0x49, 0x43, 0x2e, 0x62, 0x7d, 0x6a, 0x7e])

def _encode_varint(value):
    value = int(value)
    if value < 0:
        value &= 0xFFFFFFFFFFFFFFFF
    out = bytearray()
    while value >= 0x80:
        out.append((value & 0x7F) | 0x80)
        value >>= 7
    out.append(value)
    return bytes(out)

def create_proto(fields):
    """Encode scalar integer fields using the OPPY protobuf wire format."""
    packet = bytearray()
    for field, value in fields.items():
        if isinstance(field, str):
            field = int(field)
        if isinstance(value, bool):
            value = int(value)
        if not isinstance(value, int):
            raise TypeError("friend confirmation only supports integer fields")
        packet.extend(_encode_varint((field << 3) | 0))
        packet.extend(_encode_varint(value))
    return bytes(packet)

def encrypt_api(plain_hex):
    return AES.new(AES_KEY, AES.MODE_CBC, AES_IV).encrypt(
        pad(bytes.fromhex(plain_hex), AES.block_size)).hex()

async def confirm_friend_request(target_id, account_data, tag="MAIN"):
    """Confirm one incoming friend request with verified HTTPS and no redirects."""
    if not isinstance(account_data, dict):
        return False
    try:
        target_id = int(target_id)
        own_id = int(account_data.get("account_id"))
    except (TypeError, ValueError, OverflowError):
        return False
    target_text = str(target_id)
    own_text = str(own_id)
    if (not target_text.isdigit() or not (6 <= len(target_text) <= 15)
            or not own_text.isdigit() or not (6 <= len(own_text) <= 15)
            or target_id == own_id):
        return False

    jwt = account_data.get("token")
    server_url = account_data.get("server_url")
    release_version = account_data.get("release_version")
    if not all(isinstance(value, str) and value.strip()
               for value in (jwt, server_url, release_version)):
        return False
    jwt = jwt.strip()
    server_url = server_url.strip()
    release_version = release_version.strip()
    try:
        parts = urlsplit(server_url)
        if (parts.scheme.lower() != "https" or not parts.netloc
                or parts.username or parts.password or parts.query or parts.fragment):
            return False
        base = f"{parts.scheme.lower()}://{parts.netloc}{parts.path.rstrip('/')}"
        url = f"{base}/ConfirmFriendRequest"
        payload = bytes.fromhex(encrypt_api(create_proto(
            {"1": target_id, "2": own_id}).hex()))
        headers = {
            "authorization": f"Bearer {jwt}",
            "host": parts.netloc,
            "x-ga": "v1 1", "content-type": "application/x-www-form-urlencoded",
            "accept-encoding": "deflate, gzip", "releaseversion": release_version,
            "user-agent": "UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)", "accept": "*/*",
            "x-unity-version": "2018.4.12f1",
        }
        # Do not forward a bearer token to an unverified endpoint or redirect.
        async with httpx.AsyncClient(timeout=8.0, follow_redirects=False) as session:
            response = await session.post(url, headers=headers, content=payload)
        if response.status_code == 200 and response.content:
            return True
    except Exception:
        return False
    return False
