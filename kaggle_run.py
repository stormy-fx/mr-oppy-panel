"""Kaggle & headless launcher with GPU check, dependency setup, and TryCloudflare tunnel."""
from __future__ import annotations

import argparse
import os
import platform
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

REQUIRED_MODULES: tuple[tuple[str, str], ...] = (
    ("aiohttp", "aiohttp"),
    ("httpx", "httpx"),
    ("requests", "requests"),
    ("urllib3", "urllib3"),
    ("google.protobuf", "protobuf"),
    ("Crypto.Cipher.AES", "pycryptodome"),
    ("google_play_scraper", "google-play-scraper"),
    ("protobuf_decoder", "protobuf-decoder"),
    ("unicorn", "unicorn>=2.1.0"),
)

OPPY_CREDIT = "MR. OPPY"

REQUIRED_PROJECT_FILES: tuple[str, ...] = (
    "oppy_web.py",
    "oppy_engine.py",
    "main.py",
    "oppy_core.py",
    "oppy_guest.py",
    "oppy_shield.py",
    "rank_config.py",
    "shared_accounts.py",
    "gameplay_config.py",
    "ggp_minter.py",
)

SEED_JSON_FILES: tuple[str, ...] = (
    "token_cache.json",
    "gameplay_config.json",
    "clan_history.json",
    "clan_tracker.json",
    "device_rotation.json",
)

TRYCF_URL_RE = re.compile(r"https://[a-zA-Z0-9-]+\.trycloudflare\.com")


def _read_linux_mem_gb() -> float | None:
    try:
        with open("/proc/meminfo", encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("MemTotal:"):
                    kb = int(line.split()[1])
                    return round(kb / (1024.0 * 1024.0), 1)
    except OSError:
        pass
    return None


def check_system_and_gpu(require_gpu: bool = False) -> dict[str, object]:
    """Inspect GPU availability (nvidia-smi / PyTorch CUDA), CPU count, and RAM."""
    gpus: list[str] = []
    cuda_backend = "none"

    smi = shutil.which("nvidia-smi")
    if smi:
        try:
            proc = subprocess.run(
                [smi, "--query-gpu=name,memory.total,driver_version", "--format=csv,noheader"],
                capture_output=True,
                text=True,
                timeout=8,
                check=False,
            )
            if proc.returncode == 0:
                for line in proc.stdout.splitlines():
                    clean = line.strip()
                    if clean:
                        gpus.append(clean)
                if gpus:
                    cuda_backend = "nvidia-smi"
        except Exception:
            pass

    torch_cuda = None
    try:
        import torch  # type: ignore

        torch_cuda = bool(torch.cuda.is_available())
        if torch_cuda and not gpus:
            for idx in range(torch.cuda.device_count()):
                gpus.append(str(torch.cuda.get_device_name(idx)))
            cuda_backend = f"torch-cuda-{torch.version.cuda or 'unknown'}"
        elif torch_cuda:
            cuda_backend = f"nvidia-smi + torch({torch.version.cuda or 'cuda'})"
    except Exception:
        pass

    mem_gb = _read_linux_mem_gb()
    info = {
        "os": f"{platform.system()} {platform.release()} ({platform.machine()})",
        "python": platform.python_version(),
        "cpus": os.cpu_count() or 1,
        "mem_gb": mem_gb,
        "gpu_available": bool(gpus),
        "gpus": gpus,
        "cuda_backend": cuda_backend,
        "torch_cuda": torch_cuda,
    }

    print("=" * 66, flush=True)
    print("  ENVIRONMENT & GPU CHECK", flush=True)
    print(f"  OS / Python : {info['os']} | Python {info['python']}", flush=True)
    mem_txt = f" | RAM: {mem_gb} GB" if mem_gb is not None else ""
    print(f"  CPU Cores   : {info['cpus']}{mem_txt}", flush=True)
    if gpus:
        for i, gpu in enumerate(gpus):
            print(f"  GPU [{i}]     : {gpu} ({cuda_backend})", flush=True)
    else:
        print("  GPU         : None detected (CPU/Network mode)", flush=True)
        print("                Enable Accelerator -> GPU T4 x2 / P100 in Kaggle if needed.", flush=True)
    print("  Engine Note : Match traffic uses async CPU/UDP/HTTP (GPU not required for packets).", flush=True)
    print("=" * 66, flush=True)

    if require_gpu and not gpus:
        raise RuntimeError("GPU check failed (--require-gpu set and no CUDA GPU detected).")
    return info


def _has_project_files(directory: Path) -> bool:
    return all((directory / name).is_file() for name in REQUIRED_PROJECT_FILES)


def _find_project_dir(explicit_dir: str | None) -> Path:
    candidates: list[Path] = []
    if explicit_dir:
        candidates.append(Path(explicit_dir).expanduser().resolve())

    script_dir = Path(__file__).resolve().parent
    candidates.extend([script_dir, Path.cwd().resolve()])

    kaggle_working = Path("/kaggle/working")
    if kaggle_working.is_dir():
        candidates.append(kaggle_working)
        try:
            candidates.extend(sorted(p for p in kaggle_working.iterdir() if p.is_dir()))
        except OSError:
            pass

    kaggle_input = Path("/kaggle/input")
    if kaggle_input.is_dir():
        try:
            for ui_py in sorted(kaggle_input.rglob("oppy_web.py")):
                candidates.append(ui_py.parent)
        except OSError:
            pass

    seen: set[Path] = set()
    for cand in candidates:
        resolved = cand.resolve()
        if resolved in seen:
            continue
        seen.add(resolved)
        if _has_project_files(resolved):
            return resolved

    raise FileNotFoundError(
        "Could not locate project files (oppy_web.py, oppy_engine.py, oppy_core.py, oppy_shield.py, etc.). "
        "Pass --app-dir <folder> or upload the files into /kaggle/working or a Kaggle Dataset."
    )


def _is_writable_dir(path: Path) -> bool:
    norm = str(path).replace("\\", "/")
    if norm.startswith("/kaggle/input"):
        return False
    return os.access(path, os.W_OK)


def prepare_runtime_dir(app_dir_arg: str | None, work_dir_arg: str | None) -> Path:
    """Resolve source dir and stage into a writable Kaggle working folder if needed."""
    src_dir = _find_project_dir(app_dir_arg)
    if work_dir_arg:
        work_dir = Path(work_dir_arg).expanduser().resolve()
    elif _is_writable_dir(src_dir):
        work_dir = src_dir
    elif Path("/kaggle/working").is_dir():
        work_dir = Path("/kaggle/working/glory_runtime")
    else:
        work_dir = Path.cwd().resolve() / "glory_runtime"

    if work_dir != src_dir:
        work_dir.mkdir(parents=True, exist_ok=True)
        for item in src_dir.iterdir():
            name = item.name
            if item.is_file() and (
                name.endswith(".py")
                or name in (
                    "requirements.txt",
                    "collision_recovery_movement_profiles.json",
                    "cs_obstacle_memory.json",
                    "proxies.txt",
                    "proxy_config.json",
                )
            ):
                shutil.copy2(item, work_dir / name)

        for sub_name in ("assets", "br_native_rs", "web_dist", "ggp_libs"):
            src_sub = src_dir / sub_name
            dst_sub = work_dir / sub_name
            if src_sub.is_dir():
                ignore = shutil.ignore_patterns("target", "__pycache__", "*.pyc")
                shutil.copytree(src_sub, dst_sub, dirs_exist_ok=True, ignore=ignore)

        if (src_dir / "accs.txt").is_file() and not (work_dir / "accs.txt").exists():
            shutil.copy2(src_dir / "accs.txt", work_dir / "accs.txt")
        for jf in SEED_JSON_FILES:
            src_jf = src_dir / jf
            dst_jf = work_dir / jf
            if src_jf.is_file() and not dst_jf.exists():
                shutil.copy2(src_jf, dst_jf)

    accs_path = work_dir / "accs.txt"
    if not accs_path.exists():
        accs_path.write_text("", encoding="utf-8")
    for jf in SEED_JSON_FILES:
        jf_path = work_dir / jf
        if not jf_path.exists():
            jf_path.write_text("{}", encoding="utf-8")

    print(f"[STAGE] Source : {src_dir}", flush=True)
    print(f"[STAGE] WorkDir: {work_dir}", flush=True)
    return work_dir


def ensure_python_deps(work_dir: Path) -> None:
    """Install only missing Python packages from requirements.txt."""
    missing: list[str] = []
    for mod_name, pkg_name in REQUIRED_MODULES:
        try:
            __import__(mod_name)
        except Exception:
            missing.append(pkg_name)

    if not missing:
        print("[DEPS] All Python dependencies already installed.", flush=True)
        return

    req_file = work_dir / "requirements.txt"
    print(f"[DEPS] Installing missing packages: {', '.join(missing)}", flush=True)
    cmd = [sys.executable, "-m", "pip", "install", "--quiet"]
    if req_file.is_file():
        cmd.extend(["-r", str(req_file)])
    else:
        cmd.extend(missing)
    subprocess.run(cmd, check=True)
    print("[DEPS] Dependencies installed.", flush=True)


def _find_or_install_cargo() -> tuple[str | None, dict[str, str]]:
    """Locate cargo, or bootstrap minimal Rust into /tmp on Linux for br_native.so."""
    env = dict(
        os.environ,
        PYO3_PYTHON=sys.executable,
        PYO3_USE_ABI3_FORWARD_COMPATIBILITY="1",
    )
    extra_bins = [
        "/tmp/cargo/bin",
        str(Path.home() / ".cargo" / "bin"),
    ]
    for bdir in extra_bins:
        cand = Path(bdir) / "cargo"
        if cand.is_file():
            env["PATH"] = f"{bdir}:{env.get('PATH', '')}"
            env.setdefault("CARGO_HOME", str(Path(bdir).parent))
            if Path("/tmp/rustup").is_dir():
                env.setdefault("RUSTUP_HOME", "/tmp/rustup")
            return str(cand), env

    cargo = shutil.which("cargo")
    if cargo:
        return cargo, env

    if platform.system().lower() != "linux":
        return None, env

    print("[NATIVE] Installing minimal Rust toolchain in /tmp to build br_native.so...", flush=True)
    env["RUSTUP_HOME"] = "/tmp/rustup"
    env["CARGO_HOME"] = "/tmp/cargo"
    env["PATH"] = f"/tmp/cargo/bin:{env.get('PATH', '')}"
    try:
        subprocess.run(
            [
                "sh", "-c",
                "curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | "
                "sh -s -- -y --profile minimal --default-toolchain stable --no-modify-path",
            ],
            env=env,
            timeout=180,
            check=True,
        )
        cand = Path("/tmp/cargo/bin/cargo")
        if cand.is_file():
            return str(cand), env
    except Exception as exc:
        print(f"[NATIVE] Rust bootstrap skipped ({type(exc).__name__}); using pure Python.", flush=True)
    return None, env


def ensure_native_ext(work_dir: Path, build_native: bool = True) -> None:
    """Compile br_native.so on Linux so Kaggle gets native Rust UDP/crypto speed."""
    sys.path.insert(0, str(work_dir))
    try:
        import br_native  # noqa: F401  # type: ignore

        print("[NATIVE] br_native module already available.", flush=True)
        return
    except Exception:
        pass

    if os.name == "nt" or not build_native:
        return

    crate_dir = work_dir / "br_native_rs"
    if not (crate_dir / "Cargo.toml").is_file():
        print("[NATIVE] br_native_rs source missing; using pure-Python engine.", flush=True)
        return

    if sys.version_info < (3, 11):
        print("[NATIVE] Python < 3.11 uses abi3-py311 mismatch; skipping Rust build, using pure Python.", flush=True)
        return

    cargo, env = _find_or_install_cargo()
    if not cargo:
        print("[NATIVE] Pure-Python packet engine active (br_native.so not built).", flush=True)
        return

    print("[NATIVE] Building br_native.so with cargo --release (one-time)...", flush=True)
    proc = subprocess.run([cargo, "build", "--release"], cwd=str(crate_dir), env=env, check=False)
    built_so = crate_dir / "target" / "release" / "libbr_native.so"
    if proc.returncode == 0 and built_so.is_file():
        shutil.copy2(built_so, work_dir / "br_native.so")
        print("[NATIVE] Built br_native.so successfully.", flush=True)
    else:
        print("[NATIVE] Cargo build skipped/failed; falling back cleanly to pure Python.", flush=True)


def bump_nofile_limit() -> None:
    """Raise soft RLIMIT_NOFILE on Linux for high-concurrency parallel sockets."""
    if os.name != "posix":
        return
    try:
        import resource

        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        target = 65536 if hard == resource.RLIM_INFINITY else min(65536, int(hard))
        if soft < target:
            resource.setrlimit(resource.RLIMIT_NOFILE, (target, hard))
            print(f"[LIMIT] RLIMIT_NOFILE raised {soft} -> {target}", flush=True)
    except Exception:
        pass


def _cloudflared_download_url() -> tuple[str, str]:
    sys_name = platform.system().lower()
    mach = platform.machine().lower()
    if sys_name == "windows":
        return (
            "https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-windows-amd64.exe",
            "cloudflared.exe",
        )
    if mach in ("aarch64", "arm64"):
        return (
            "https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-arm64",
            "cloudflared",
        )
    return (
        "https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-amd64",
        "cloudflared",
    )


def ensure_cloudflared(bin_dir: Path | None = None) -> Path:
    """Locate or download the official Cloudflare Tunnel (trycloudflare) binary."""
    existing = shutil.which("cloudflared")
    if existing:
        return Path(existing)

    url, fname = _cloudflared_download_url()
    target_dir = bin_dir or Path(tempfile.gettempdir())
    target_dir.mkdir(parents=True, exist_ok=True)
    dest = target_dir / fname
    if dest.is_file() and dest.stat().st_size > 1_000_000:
        if os.name == "posix":
            dest.chmod(0o755)
        return dest

    print(f"[TUNNEL] Downloading cloudflared from {url} ...", flush=True)
    tmp_dest = target_dir / f"{fname}.part"
    req = urllib.request.Request(url, headers={"User-Agent": "oppy-glory-kaggle/1.0"})
    with urllib.request.urlopen(req, timeout=120) as resp, open(tmp_dest, "wb") as out:
        shutil.copyfileobj(resp, out, length=1024 * 256)
    tmp_dest.replace(dest)
    if os.name == "posix":
        dest.chmod(0o755)
    print(f"[TUNNEL] Ready: {dest}", flush=True)
    return dest


def _wait_for_local_server(port: int, proc: subprocess.Popen[str], timeout_s: float = 35.0) -> None:
    url = f"http://127.0.0.1:{port}/api/state"
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"oppy_web.py exited early with code {proc.returncode}")
        try:
            with urllib.request.urlopen(url, timeout=2) as resp:
                if resp.status == 200:
                    return
        except (urllib.error.URLError, OSError):
            time.sleep(0.35)
    raise TimeoutError(f"oppy_web.py did not answer on {url} within {timeout_s:.0f}s")


def _stream_lines(proc: subprocess.Popen[str], prefix: str, on_line=None) -> threading.Thread:
    def _worker() -> None:
        assert proc.stdout is not None
        for raw in proc.stdout:
            line = raw.rstrip("\r\n")
            if line:
                print(f"[{prefix}] {line}", flush=True)
                if on_line is not None:
                    on_line(line)

    t = threading.Thread(target=_worker, daemon=True)
    t.start()
    return t


def _terminate_proc(proc: subprocess.Popen[str] | None, name: str) -> None:
    if proc is None or proc.poll() is not None:
        return
    try:
        if os.name == "posix":
            proc.send_signal(signal.SIGINT)
        else:
            proc.terminate()
        proc.wait(timeout=6)
    except Exception:
        try:
            proc.kill()
            proc.wait(timeout=3)
        except Exception:
            print(f"[STOP] Failed to cleanly stop {name} (pid={proc.pid})", flush=True)


def run_with_tunnel(
    work_dir: Path,
    port: int,
    cf_protocol: str,
    gpu_info: dict[str, object],
    use_tunnel: bool = True,
) -> int:
    """Start oppy_web.py and keep a TryCloudflare quick tunnel running cleanly."""
    cf_bin = ensure_cloudflared() if use_tunnel else None
    env = dict(
        os.environ,
        PYTHONUNBUFFERED="1",
        PYTHONIOENCODING="utf-8",
        PYTHONUTF8="1",
        PROTOCOL_BUFFERS_PYTHON_IMPLEMENTATION="python",
    )

    web_cmd = [
        sys.executable,
        "-u",
        str(work_dir / "oppy_web.py"),
        "--host",
        "127.0.0.1",
        "--port",
        str(port),
        "--no-browser",
    ]
    web_proc = subprocess.Popen(
        web_cmd,
        cwd=str(work_dir),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
        bufsize=1,
    )
    _stream_lines(web_proc, "WEB")
    _wait_for_local_server(port, web_proc)
    print(f"[WEB] Control panel active locally at http://127.0.0.1:{port}", flush=True)

    cf_proc: subprocess.Popen[str] | None = None
    stop_requested = False

    def _on_sig(_signum, _frame) -> None:
        nonlocal stop_requested
        stop_requested = True

    signal.signal(signal.SIGINT, _on_sig)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _on_sig)

    def _launch_cf() -> subprocess.Popen[str]:
        assert cf_bin is not None
        cmd = [str(cf_bin), "tunnel", "--no-autoupdate", "--url", f"http://127.0.0.1:{port}"]
        if cf_protocol and cf_protocol != "auto":
            cmd.extend(["--protocol", cf_protocol])
        proc = subprocess.Popen(
            cmd,
            cwd=str(work_dir),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
        )

        announced = False

        def _check_url(line: str) -> None:
            nonlocal announced
            match = TRYCF_URL_RE.search(line)
            if match and not announced:
                announced = True
                gpu_line = ", ".join(gpu_info["gpus"]) if gpu_info.get("gpus") else "CPU-only"
                print("", flush=True)
                print("=" * 66, flush=True)
                print("  MR. OPPY GLORY WEB PANEL READY (TRYCLOUDFLARE)", flush=True)
                print(f"  Public URL : {match.group(0)}", flush=True)
                print(f"  Local URL  : http://127.0.0.1:{port}", flush=True)
                print(f"  Hardware   : {gpu_info.get('cpus')} CPUs | GPU: {gpu_line}", flush=True)
                print("=" * 66, flush=True)
                print("", flush=True)

        _stream_lines(proc, "CF", on_line=_check_url)
        return proc

    try:
        if use_tunnel:
            cf_proc = _launch_cf()

        while not stop_requested:
            rc = web_proc.poll()
            if rc is not None:
                print(f"[WEB] Server exited with code {rc}.", flush=True)
                return int(rc)
            if cf_proc is not None and cf_proc.poll() is not None and not stop_requested:
                print(f"[CF] Tunnel exited (code {cf_proc.returncode}); restarting in 3s...", flush=True)
                time.sleep(3.0)
                if not stop_requested and web_proc.poll() is None:
                    cf_proc = _launch_cf()
            time.sleep(1.0)
    except KeyboardInterrupt:
        pass
    finally:
        print("\n[STOP] Shutting down tunnel and web control panel...", flush=True)
        _terminate_proc(cf_proc, "cloudflared")
        _terminate_proc(web_proc, "oppy_web.py")
    return 0


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Run MR. OPPY GLORY Web UI on Kaggle with GPU check & TryCloudflare")
    parser.add_argument("--app-dir", default=None, help="Directory containing oppy_web.py / oppy_engine.py")
    parser.add_argument("--work-dir", default=None, help="Writable runtime directory (default: /kaggle/working/glory_runtime when source is read-only)")
    parser.add_argument("--port", type=int, default=int(os.environ.get("PORT", "8765")), help="Local oppy_web port (default: 8765)")
    parser.add_argument("--cf-protocol", choices=("auto", "http2", "quic"), default="http2", help="Cloudflared transport protocol (default: http2 for cloud containers)")
    parser.add_argument("--require-gpu", action="store_true", default=(os.environ.get("GLORY_REQUIRE_GPU") == "1"), help="Fail startup if no CUDA GPU is attached")
    parser.add_argument("--no-native", action="store_true", default=(os.environ.get("GLORY_NO_NATIVE") == "1"), help="Skip building br_native.so on Linux")
    parser.add_argument("--no-tunnel", action="store_true", help="Run oppy_web.py without starting TryCloudflare")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    gpu_info = check_system_and_gpu(require_gpu=args.require_gpu)
    work_dir = prepare_runtime_dir(args.app_dir, args.work_dir)
    if str(work_dir) not in sys.path:
        sys.path.insert(0, str(work_dir))
    import oppy_shield
    oppy_shield.verify_credits("kaggle_run")
    ensure_python_deps(work_dir)
    ensure_native_ext(work_dir, build_native=(not args.no_native))
    bump_nofile_limit()
    return run_with_tunnel(
        work_dir=work_dir,
        port=args.port,
        cf_protocol=args.cf_protocol,
        gpu_info=gpu_info,
        use_tunnel=(not args.no_tunnel),
    )


if __name__ == "__main__":
    raise SystemExit(main())
