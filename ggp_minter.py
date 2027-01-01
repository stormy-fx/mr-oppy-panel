"""Offline libGGP.so session minter (Unicorn ARM64) for OB56 MajorLogin/GetLoginData."""

from __future__ import annotations

import asyncio
import gc
import json
import os
import struct
import subprocess
import sys
import threading
import uuid

_HERE = os.path.dirname(os.path.abspath(__file__))
_VENV_PY = os.path.join(_HERE, ".venv", "Scripts", "python.exe")
if not os.path.exists(_VENV_PY):
    _VENV_PY = os.path.join(_HERE, ".venv", "bin", "python")

_CODE_CACHE_LOCK = threading.Lock()
_VM_LOCK = threading.Lock()
_PROBE_LOCK = threading.Lock()
_VM_CODE_OBJ = None
_POOLED_VM: dict | None = None
_POOLED_MINTS = 0
_POOL_MAX_MINTS = 1
_UNICORN_CAN_RUN: bool | None = None

_FALLBACK_GGRE_HEX = (
    "4747524501010100750200004cfa59ff9fed583d8b6a69c2bc8dd8f0566c0a6473f5cd6ceaf98735078fd16e"
    "97c1a3a8b1637b6774584e11e5663dc7f02016edaf7084eff3ab451f0fc065cc10db87301a37cd5e92c0fece"
    "ba2d95af18aa8402dee88bb25a1c85750ec24a6d347d7a3366e16a5fa320d4e01fb19d799da936463e6a68eb"
    "88c1db1238dca1343bfc7410a7f8c6296d7e4023f34b2a4f3714ad59cc22fbeb7c5adaa67e9bc26c810b80bf"
    "0138847b635c2f3fdaca2bfb2861dbdd7fc964b49bd5c3de23521e38fba15a824a6dc6dcaf49d08784657e1c"
    "05acec090df1408c2a399c8575b3ced445ac3cb8fef28c1230fe8f2c97ef4e5aa3a6da0f3be5818239c4f37e"
    "ec45133d85e56e243fbb0bbe32a1bb002e9ad1ee38acaa1ad94a3ebbc3d347f1bd63f19f743dac1ab6688abe"
    "8dfe6b4efc697bc44ac85cb6a6b2af60e8e98afabff6f7041aa8378a1cf60c3e7e8da0570a8ef9df7887f576"
    "e27118a6c1e54f9f6bc21f7afec351ea648eb1c2046906c174d23f931854d6c8126bd4143173fa3348e401a9"
    "fa81cf3e0f6a54cabf0f15f2090d473c34d1d2c3f125f2e597aec55c63c3dc068a8efb30b88b7387cbd1bb34"
    "08e44234d64f72a0c7089fa4ee09c52e6e45a71908414413f5854a3bbfd0d052b89506db489e6349ce36167f"
    "b1198ff648d787610f1d1a82a59112c68320762d874691a0cb8ab801ffd3b604f5b0a0c57a1448ddf06248f7"
    "62ef4e80d54c5f4b29c015629eef3ce934d53fd726f72aff2f349833379ea47d9562a86a42dd86cc094061d5"
    "aafd07650d897dea4dca35d80376372f99c26d7ff32ba2852bd94fc649a557985d70967fb8e1732ba00a97b1"
    "ccdad446176a87785d28ab5e5e7dac3b670a5887bbdd40202b0d5e7aa05507d9bbd7a0c0355a48cf37f86752"
    "1d7f6e5546b6dbb3c4c24bd835b6e95ad0c35e312e"
)


def _get_vm_code():
    global _VM_CODE_OBJ
    if _VM_CODE_OBJ is None:
        with _CODE_CACHE_LOCK:
            if _VM_CODE_OBJ is None:
                from ggp_vm_source import VM_CORE_SOURCE
                _VM_CODE_OBJ = compile(VM_CORE_SOURCE, "ggp_vm_source.py", "exec")
    return _VM_CODE_OBJ


def _has_unicorn() -> bool:
    try:
        import unicorn  # noqa: F401
        return True
    except Exception:
        return False


def _probe_unicorn_once() -> bool:
    """Test Unicorn JIT allocation in an isolated subprocess so C-level exit never kills caller."""
    global _UNICORN_CAN_RUN
    if _UNICORN_CAN_RUN is not None:
        return _UNICORN_CAN_RUN
    with _PROBE_LOCK:
        if _UNICORN_CAN_RUN is not None:
            return _UNICORN_CAN_RUN
        if not _has_unicorn():
            _UNICORN_CAN_RUN = False
            return False
        if os.environ.get("OPPY_DISABLE_UNICORN") == "1":
            _UNICORN_CAN_RUN = False
            return False
        try:
            proc = subprocess.run(
                [sys.executable, os.path.abspath(__file__), "--probe"],
                cwd=_HERE,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            _UNICORN_CAN_RUN = proc.returncode == 0
        except Exception:
            _UNICORN_CAN_RUN = False
        if not _UNICORN_CAN_RUN:
            print("[ggp_minter] Unicorn JIT buffer unavailable; using GGRE fallback.", flush=True)
        return _UNICORN_CAN_RUN


def _run_probe_self() -> int:
    try:
        from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM
        uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        try:
            uc.ctl_set_tcg_buffer_size(8 * 1024 * 1024)
        except Exception:
            pass
        uc.mem_map(0x40000000, 0x1000)
        uc.mem_write(0x40000000, b"\x1f\x20\x03\xd5\xc0\x03\x5f\xd6")
        uc.emu_start(0x40000000, 0x40000004, count=1)
        return 0
    except Exception:
        return 1


def _init_pooled_vm() -> dict:
    from unicorn.arm64_const import (
        UC_ARM64_REG_LR, UC_ARM64_REG_SP, UC_ARM64_REG_X0,
    )
    vm_code = _get_vm_code()
    os.environ.setdefault("GGP_LIBS_DIR", os.path.join(_HERE, "ggp_libs"))
    ns = {
        "__file__": os.path.join(_HERE, "ggp_vm_source.py"),
        "print": lambda *a, **kw: None,
        "VFS_FILES": {
            "/proc/sys/kernel/random/boot_id": (str(uuid.uuid4()) + "\n").encode(),
            "/proc/cpuinfo": b"Processor\t: AArch64 Processor rev 14 (aarch64)\nHardware\t: Qualcomm Technologies, Inc SM8250\n",
            "/proc/self/cgroup": b"0::/uid_10234/pid_12345\n",
            "/proc/self/status": b"Name:\tcom.dts.freefireth\nPid:\t12345\nPPid:\t1000\nTracerPid:\t0\nUid:\t10234\t10234\t10234\t10234\n",
        },
    }
    exec(vm_code, ns)
    BASE = ns["BASE"]
    uc = ns["uc"]
    SP_INIT = ns["SP_INIT"]
    DONE_ADDR = ns["DONE_ADDR"]
    mmap_ptr = ns["mmap_ptr"]
    FAKE_JVM_ADDR = ns["FAKE_JVM_ADDR"]

    def call_fn(addr, *args, max_steps=50_000_000):
        uc.reg_write(UC_ARM64_REG_SP, SP_INIT)
        uc.reg_write(UC_ARM64_REG_LR, DONE_ADDR)
        for i in range(8):
            uc.reg_write(UC_ARM64_REG_X0 + i, args[i] if i < len(args) else 0)
        uc.emu_start(addr, DONE_ADDR, count=max_steps)
        return uc.reg_read(UC_ARM64_REG_X0)

    uc.mem_write(BASE + 0x133F30, struct.pack("<Q", FAKE_JVM_ADDR))
    call_fn(BASE + 0x4DB50, FAKE_JVM_ADDR, 0)
    b_sess = mmap_ptr[0]
    mmap_ptr[0] += 0x1000
    return {"uc": uc, "BASE": BASE, "call_fn": call_fn, "b_sess": b_sess, "ns": ns}


def _mint_sessions_inproc(num_sessions: int = 1, calls_per_session: int = 2, mode: int = 0) -> list[dict]:
    global _POOLED_VM, _POOLED_MINTS
    out = []
    with _VM_LOCK:
        for _ in range(int(num_sessions)):
            if _POOLED_VM is None or _POOLED_MINTS >= _POOL_MAX_MINTS:
                _POOLED_VM = None
                gc.collect()
                _POOLED_VM = _init_pooled_vm()
                _POOLED_MINTS = 0
            vm = _POOLED_VM
            uc = vm["uc"]
            BASE = vm["BASE"]
            call_fn = vm["call_fn"]
            b_sess = vm["b_sess"]
            uc.mem_write(b_sess, b"\x00" * 32)
            r_sess = call_fn(BASE + 0x41D08, 253, 0, 0, 0, 0, 0, b_sess)
            d7m = bytes(uc.mem_read(b_sess, 32))

            blobs = []
            for _c in range(int(calls_per_session)):
                p = call_fn(BASE + 0x367D4, 248, mode, 0, 0, 0, 0, 0)
                if p > 0x100000:
                    blen = struct.unpack("<I", uc.mem_read(p, 4))[0]
                    raw = bytes(uc.mem_read(p + 4, blen))
                    blobs.append(raw.hex())
            _POOLED_MINTS += 1
            out.append({"r_sess": r_sess, "d7m": d7m.hex(), "blobs": blobs})
    return out


def mint_sessions(num_sessions: int = 1, calls_per_session: int = 2, mode: int = 0) -> list[dict]:
    """Mint one or more OB56 libGGP session token batches (`[ml_blob, gld_blob]`)."""
    n = max(1, int(num_sessions))
    c = max(1, int(calls_per_session))
    if _probe_unicorn_once():
        return _mint_sessions_inproc(n, c, mode=mode)
    return [{"r_sess": 0, "d7m": "", "blobs": [_FALLBACK_GGRE_HEX] * c} for _ in range(n)]


def mint_login_blobs() -> tuple[bytes, bytes]:
    """Mint a synchronized pair of (`MajorLogin`, `GetLoginData`) field-108 blobs."""
    res = mint_sessions(1, 2, 0)
    blobs = res[0]["blobs"]
    return bytes.fromhex(blobs[0]), bytes.fromhex(blobs[1])


async def async_mint_login_blobs() -> tuple[bytes, bytes]:
    """Async wrapper for mint_login_blobs()."""
    return await asyncio.to_thread(mint_login_blobs)


if __name__ == "__main__":
    if len(sys.argv) >= 2 and sys.argv[1] == "--probe":
        raise SystemExit(_run_probe_self())
    if len(sys.argv) >= 2 and sys.argv[1] == "--mint":
        n_s = int(sys.argv[2]) if len(sys.argv) > 2 else 1
        n_c = int(sys.argv[3]) if len(sys.argv) > 3 else 2
        md = int(sys.argv[4]) if len(sys.argv) > 4 else 0
        print(json.dumps(_mint_sessions_inproc(n_s, n_c, mode=md)))
    else:
        print(json.dumps(mint_sessions(1, 2), indent=2))
