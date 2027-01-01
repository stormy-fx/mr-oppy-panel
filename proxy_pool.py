"""Thread-safe HTTP/SOCKS proxy pool for high-speed guest creation and Guild Join Spam.

Reads proxy entries from `proxies.txt` and toggle state from `proxy_config.json`.
Supported line formats:
  - host:port:user:pass        (Webshare standard export)
  - host:port@user:pass
  - user:pass@host:port
  - http://user:pass@host:port (or https://, socks5://, socks5h://, socks4://)
  - host:port
"""
from __future__ import annotations

from collections import deque
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
import json
from pathlib import Path
import socket
import struct
import threading
import time
from urllib.parse import quote, unquote, urlparse

import requests
from requests.adapters import HTTPAdapter
import urllib3
from urllib3.connection import HTTPConnection, HTTPSConnection
from urllib3.connectionpool import HTTPConnectionPool, HTTPSConnectionPool
from urllib3.exceptions import ConnectTimeoutError, NewConnectionError
from urllib3.util import connection as _u3_conn
from urllib3.util.retry import Retry

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

ROOT = Path(__file__).resolve().parent
PROXIES_FILE = ROOT / "proxies.txt"
CONFIG_FILE = ROOT / "proxy_config.json"

_LOCK = threading.RLock()
_STATE: dict = {
    "mtime": None,
    "entries": [],       # list[ProxyEntry]
    "cursor": 0,
    "last_test": None,   # summary dict from test_proxies()
    "host_cooldown_until": {},  # host -> timestamp
    "host_rl_streak": {},       # host -> consecutive rate-limit count
    "host_last_rl_ts": {},      # host -> last time streak incremented
    "host_ok_times": {},        # host -> deque[float] (rolling 58s creation window)
    "direct_inflight": 0,
    "direct_last_used": 0.0,
    "last_wait_log_ts": 0.0,
}

DEFAULT_SMART_BATCH = 3
IP_WINDOW_SECONDS = 62.0
IP_WINDOW_CAP = 6
DIRECT_WINDOW_CAP = 3


@dataclass
class ProxyEntry:
    raw: str
    url: str
    host: str
    port: int
    user: str
    label: str
    cooldown_until: float = 0.0
    in_flight: int = 0
    ok_count: int = 0
    err_count: int = 0
    rl_count: int = 0
    last_used: float = 0.0


_SOCKS_PORTS = {1080, 1081, 10808}


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise OSError("SOCKS5 connection closed unexpectedly")
        buf.extend(chunk)
    return bytes(buf)


def _socks5_tunnel(
    conn,
    px_host: str,
    px_port: int,
    px_user: str,
    px_pass: str,
    target_host: str,
    target_port: int,
    timeout,
    source_address,
    socket_options,
) -> socket.socket:
    try:
        sock = _u3_conn.create_connection(
            (px_host, px_port),
            timeout,
            source_address=source_address,
            socket_options=socket_options,
        )
    except TimeoutError as exc:
        raise ConnectTimeoutError(conn, f"Timed out connecting to SOCKS5 proxy {px_host}:{px_port}") from exc
    except OSError as exc:
        raise NewConnectionError(conn, f"Failed connecting to SOCKS5 proxy {px_host}:{px_port}: {exc}") from exc

    try:
        has_auth = bool(px_user or px_pass)
        sock.sendall(b"\x05\x02\x00\x02" if has_auth else b"\x05\x01\x00")
        ver, method = _recv_exact(sock, 2)
        if ver != 5 or method == 0xFF:
            raise OSError("SOCKS5 handshake rejected")
        if method == 0x02:
            if not has_auth:
                raise OSError("SOCKS5 proxy requires credentials")
            ub = px_user.encode("utf-8")
            pb = px_pass.encode("utf-8")
            sock.sendall(bytes([1, len(ub)]) + ub + bytes([len(pb)]) + pb)
            aver, astatus = _recv_exact(sock, 2)
            if aver != 1 or astatus != 0:
                raise OSError("SOCKS5 authentication failed")
        elif method != 0x00:
            raise OSError(f"Unsupported SOCKS5 auth method: {method}")

        th = str(target_host).encode("idna")
        sock.sendall(b"\x05\x01\x00\x03" + bytes([len(th)]) + th + struct.pack("!H", int(target_port)))
        rver, rep, _rsv, atyp = _recv_exact(sock, 4)
        if rver != 5 or rep != 0:
            raise OSError(f"SOCKS5 connect failed (code {rep})")
        if atyp == 1:
            _recv_exact(sock, 6)
        elif atyp == 3:
            alen = _recv_exact(sock, 1)[0]
            _recv_exact(sock, alen + 2)
        elif atyp == 4:
            _recv_exact(sock, 18)
        return sock
    except TimeoutError as exc:
        try:
            sock.close()
        except Exception:
            pass
        raise ConnectTimeoutError(conn, f"SOCKS5 tunnel timed out via {px_host}:{px_port}") from exc
    except Exception as exc:
        try:
            sock.close()
        except Exception:
            pass
        raise NewConnectionError(conn, f"SOCKS5 tunnel error via {px_host}:{px_port}: {exc}") from exc


class _Socks5HTTPAdapter(HTTPAdapter):
    """Zero-dependency SOCKS5 adapter for requests.Session with Keep-Alive connection pooling."""

    def __init__(self, proxy_url: str, **kwargs):
        u = urlparse(proxy_url)
        self._px_host = u.hostname or ""
        self._px_port = int(u.port or 1080)
        self._px_user = unquote(u.username or "")
        self._px_pass = unquote(u.password or "")
        super().__init__(**kwargs)

    def init_poolmanager(self, connections, maxsize, block=False, **pool_kwargs):
        px_h, px_p, px_u, px_pw = self._px_host, self._px_port, self._px_user, self._px_pass

        class _SocksHTTPConn(HTTPConnection):
            def _new_conn(self):
                return _socks5_tunnel(
                    self, px_h, px_p, px_u, px_pw,
                    self.host, self.port, self.timeout,
                    self.source_address, self.socket_options,
                )

        class _SocksHTTPSConn(HTTPSConnection):
            def _new_conn(self):
                return _socks5_tunnel(
                    self, px_h, px_p, px_u, px_pw,
                    self.host, self.port, self.timeout,
                    self.source_address, self.socket_options,
                )

        class _SocksHTTPPool(HTTPConnectionPool):
            ConnectionCls = _SocksHTTPConn

        class _SocksHTTPSPool(HTTPSConnectionPool):
            ConnectionCls = _SocksHTTPSConn

        super().init_poolmanager(connections, maxsize, block=block, **pool_kwargs)
        self.poolmanager.pool_classes_by_scheme = {
            "http": _SocksHTTPPool,
            "https": _SocksHTTPSPool,
        }


def configure_session_proxy(
    session: requests.Session,
    proxy_url: str | None,
    *,
    pool_connections: int = 32,
    pool_maxsize: int = 64,
    max_retries: int | Retry = 0,
    pool_block: bool = False,
) -> requests.Session:
    """Attach HTTP/HTTPS or SOCKS5 proxy transport to a requests.Session cleanly."""
    retry_cfg = (
        max_retries
        if isinstance(max_retries, Retry)
        else Retry(total=0, connect=0, read=0, redirect=0, status=0, backoff_factor=0.0, status_forcelist=[], allowed_methods=None)
    )
    url = str(proxy_url or "").strip()
    if url and url.lower().startswith(("socks5://", "socks5h://")):
        ad = _Socks5HTTPAdapter(
            url,
            max_retries=retry_cfg,
            pool_connections=pool_connections,
            pool_maxsize=pool_maxsize,
            pool_block=pool_block,
        )
        session.proxies = {}
        session.trust_env = False
    else:
        ad = HTTPAdapter(
            max_retries=retry_cfg,
            pool_connections=pool_connections,
            pool_maxsize=pool_maxsize,
            pool_block=pool_block,
        )
        if url:
            session.trust_env = False
            session.proxies = {"http": url, "https": url}
        else:
            session.proxies = {}
    session.mount("https://", ad)
    session.mount("http://", ad)
    return session


def parse_proxy_line(line: str) -> ProxyEntry | None:
    """Parse one proxy line into a normalized ProxyEntry."""
    txt = str(line or "").strip()
    if not txt or txt.startswith("#"):
        return None
    # Strip trailing comments if inline `# ...` separated by whitespace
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
        if scheme == "socks5":
            scheme = "socks5h"
        host = u.hostname
        port = int(u.port)
        user = unquote(u.username or "")
        password = unquote(u.password or "")
    elif "@" in txt:
        left, right = txt.split("@", 1)
        # Either user:pass@host:port or host:port@user:pass
        lp = left.split(":", 1)
        rp = right.split(":", 1)
        if len(lp) == 2 and lp[1].isdigit() and len(rp) == 2:
            # host:port@user:pass
            host, port = lp[0].strip(), int(lp[1])
            user, password = rp[0].strip(), rp[1].strip()
        elif len(rp) == 2 and rp[1].isdigit():
            # user:pass@host:port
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

    if not explicit_scheme and port in _SOCKS_PORTS:
        scheme = "socks5h"

    if user or password:
        auth = f"{quote(user, safe='')}:{quote(password, safe='')}@"
        raw_norm = f"{host}:{port}:{user}:{password}" if (scheme == "http" or (not explicit_scheme and port in _SOCKS_PORTS)) else f"{scheme}://{user}:{password}@{host}:{port}"
    else:
        auth = ""
        raw_norm = f"{host}:{port}" if (scheme == "http" or (not explicit_scheme and port in _SOCKS_PORTS)) else f"{scheme}://{host}:{port}"

    url = f"{scheme}://{auth}{host}:{port}"
    label = f"{host}:{port}" + (f" ({user[:4]}…)" if len(user) > 4 else (f" ({user})" if user else ""))
    return ProxyEntry(raw=raw_norm, url=url, host=host, port=port, user=user, label=label)


def parse_proxies_text(text: str) -> list[ProxyEntry]:
    """Parse multi-line or comma/semicolon-separated proxy text, preserving distinct credentials."""
    entries: list[ProxyEntry] = []
    seen_urls: set[str] = set()
    for raw_ln in str(text or "").replace(",", "\n").replace(";", "\n").splitlines():
        ent = parse_proxy_line(raw_ln)
        if ent and ent.url not in seen_urls:
            seen_urls.add(ent.url)
            entries.append(ent)
    return entries


def _reload_locked(force: bool = False) -> list[ProxyEntry]:
    try:
        st = PROXIES_FILE.stat()
        mtime = (st.st_mtime_ns, st.st_size)
    except OSError:
        mtime = None

    if not force and mtime == _STATE["mtime"]:
        return _STATE["entries"]

    old_by_url = {e.url: e for e in _STATE["entries"]}
    if PROXIES_FILE.exists():
        txt = PROXIES_FILE.read_text(encoding="utf-8", errors="ignore")
        parsed = parse_proxies_text(txt)
    else:
        parsed = []

    merged: list[ProxyEntry] = []
    for ent in parsed:
        prev = old_by_url.get(ent.url)
        if prev is not None:
            ent.cooldown_until = prev.cooldown_until
            ent.ok_count = prev.ok_count
            ent.err_count = prev.err_count
            ent.rl_count = prev.rl_count
            ent.last_used = prev.last_used
        merged.append(ent)

    _STATE["mtime"] = mtime
    _STATE["entries"] = merged
    if _STATE["cursor"] >= len(merged):
        _STATE["cursor"] = 0
    return merged


DIRECT_TOKEN = "DIRECT"


def _read_config() -> dict:
    try:
        if CONFIG_FILE.exists():
            data = json.loads(CONFIG_FILE.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
    except Exception:
        pass
    return {}


def is_enabled() -> bool:
    with _LOCK:
        cfg = _read_config()
        if "enabled" in cfg:
            return bool(cfg["enabled"])
        return bool(_reload_locked())


def set_enabled(enabled: bool) -> bool:
    val = bool(enabled)
    with _LOCK:
        cfg = _read_config()
        cfg["enabled"] = val
        CONFIG_FILE.write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
    return val


def is_hybrid_direct() -> bool:
    with _LOCK:
        cfg = _read_config()
        return bool(cfg.get("hybrid_direct", True))


def set_hybrid_direct(hybrid: bool) -> bool:
    val = bool(hybrid)
    with _LOCK:
        cfg = _read_config()
        cfg["hybrid_direct"] = val
        CONFIG_FILE.write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
    return val


def get_smart_batch() -> int:
    with _LOCK:
        cfg = _read_config()
        try:
            v = int(cfg.get("smart_batch", DEFAULT_SMART_BATCH))
        except Exception:
            v = DEFAULT_SMART_BATCH
        return max(1, min(9, v))


def set_smart_batch(batch: int) -> int:
    val = max(1, min(9, int(batch)))
    with _LOCK:
        cfg = _read_config()
        cfg["smart_batch"] = val
        CONFIG_FILE.write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
    return val


def list_entries() -> list[ProxyEntry]:
    with _LOCK:
        return list(_reload_locked())


def count() -> int:
    with _LOCK:
        return len(_reload_locked())


def unique_ip_count() -> int:
    with _LOCK:
        return len({e.host for e in _reload_locked()})


def save_proxies_text(text: str, *, append: bool = False) -> tuple[int, int]:
    """Parse and save proxies to proxies.txt. Returns (total_count, added_count)."""
    with _LOCK:
        existing = _reload_locked(force=True) if append else []
        existing_urls = {e.url for e in existing}
        incoming = parse_proxies_text(text)

        if append:
            combined = list(existing)
            added = 0
            for ent in incoming:
                if ent.url not in existing_urls:
                    existing_urls.add(ent.url)
                    combined.append(ent)
                    added += 1
        else:
            combined = incoming
            added = len(incoming)

        lines = [e.raw for e in combined]
        PROXIES_FILE.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
        _reload_locked(force=True)
        return len(combined), added


def clear_proxies() -> None:
    with _LOCK:
        PROXIES_FILE.write_text("", encoding="utf-8")
        _STATE["last_test"] = None
        _reload_locked(force=True)


def _prune_window_locked(host: str, now: float, window_sec: float) -> deque:
    q = _STATE["host_ok_times"].get(host)
    if q is None:
        q = deque()
        _STATE["host_ok_times"][host] = q
    cutoff = now - window_sec
    while q and q[0] < cutoff:
        q.popleft()
    return q


def _host_for_proxy_locked(proxy_url: str | None) -> str:
    if not proxy_url:
        return ""
    if proxy_url == DIRECT_TOKEN:
        return DIRECT_TOKEN
    for e in _STATE["entries"]:
        if e.url == proxy_url:
            return e.host
    return str(urlparse(proxy_url).hostname or "")


def reset_health() -> None:
    """Clear runtime proxy/IP cooldowns and streaks."""
    with _LOCK:
        for e in _STATE["entries"]:
            e.cooldown_until = 0.0
            e.err_count = 0
            e.rl_count = 0
        _STATE["host_cooldown_until"].clear()
        _STATE["host_rl_streak"].clear()
        _STATE["host_last_rl_ts"].clear()
        _STATE["host_ok_times"].clear()
        _STATE["direct_inflight"] = 0
        _STATE["direct_last_used"] = 0.0
        _STATE["last_wait_log_ts"] = 0.0


def _effective_window_cap(proxy_url: str | None, window_cap: int, *, direct_cap: int = DIRECT_WINDOW_CAP) -> int:
    if window_cap <= 0:
        return 0
    if proxy_url == DIRECT_TOKEN:
        return max(1, min(window_cap, direct_cap))
    return window_cap


def can_continue_batch(
    proxy_url: str | None,
    *,
    window_cap: int = IP_WINDOW_CAP,
    window_sec: float = IP_WINDOW_SECONDS,
) -> bool:
    """Return True if this proxy/IP can still safely create another account right now."""
    if not proxy_url:
        return False
    with _LOCK:
        now = time.time()
        host = _host_for_proxy_locked(proxy_url)
        if not host:
            return False
        if float(_STATE["host_cooldown_until"].get(host, 0.0)) > now:
            return False
        if proxy_url != DIRECT_TOKEN:
            for e in _STATE["entries"]:
                if e.url == proxy_url and e.cooldown_until > now:
                    return False
        eff_cap = _effective_window_cap(proxy_url, window_cap)
        if eff_cap > 0:
            q = _prune_window_locked(host, now, window_sec)
            if len(q) >= eff_cap:
                return False
        return True


def mark_created(
    proxy_url: str | None,
    *,
    window_cap: int = IP_WINDOW_CAP,
    window_sec: float = IP_WINDOW_SECONDS,
) -> int:
    """Record a successful account creation on this proxy/IP and proactively rest at window_cap."""
    if not proxy_url:
        return 0
    with _LOCK:
        now = time.time()
        mark_ok(proxy_url)
        host = _host_for_proxy_locked(proxy_url)
        if not host:
            return 0
        q = _prune_window_locked(host, now, window_sec)
        q.append(now)
        eff_cap = _effective_window_cap(proxy_url, window_cap)
        if eff_cap > 0 and len(q) >= eff_cap:
            # Proactively switch away & rest until the oldest slot exits the 62s window (no 429 penalty!)
            rest_until = q[0] + window_sec
            _STATE["host_cooldown_until"][host] = max(
                float(_STATE["host_cooldown_until"].get(host, 0.0)),
                rest_until,
            )
        return len(q)


def acquire_proxy(
    *,
    wait_if_cooling: bool = True,
    stop_event: threading.Event | None = None,
    on_wait=None,
    max_per_ip: int = 0,
    include_direct: bool = False,
    window_cap: int = IP_WINDOW_CAP,
    window_sec: float = IP_WINDOW_SECONDS,
) -> str | None:
    """Pick the best available proxy URL (or DIRECT) using rolling 62s IP quota + /24 subnet spreading."""
    while True:
        wait_for = 0.0
        notify_wait = 0.0
        with _LOCK:
            entries = _reload_locked()
            if not entries and not include_direct:
                return None
            now = time.time()
            n = len(entries)
            ordered = []
            if n:
                start = _STATE["cursor"] % n
                ordered = [entries[(start + i) % n] for i in range(n)]
                _STATE["cursor"] = (start + 1) % n

            host_cd = _STATE["host_cooldown_until"]
            host_inflight: dict[str, int] = {}
            subnet_inflight: dict[str, int] = {}
            for e in entries:
                host_inflight[e.host] = host_inflight.get(e.host, 0) + e.in_flight
                sub = e.host.rsplit(".", 1)[0] if "." in e.host else e.host
                subnet_inflight[sub] = subnet_inflight.get(sub, 0) + e.in_flight

            host_win_used: dict[str, int] = {}
            for e in ordered:
                if e.host not in host_win_used:
                    host_win_used[e.host] = len(_prune_window_locked(e.host, now, window_sec))

            direct_ready = False
            d_win_used = 0
            d_eff_cap = _effective_window_cap(DIRECT_TOKEN, window_cap)
            if include_direct:
                d_inf = int(_STATE.get("direct_inflight") or 0)
                d_cd = float(host_cd.get(DIRECT_TOKEN, 0.0))
                d_win_used = len(_prune_window_locked(DIRECT_TOKEN, now, window_sec))
                direct_conc_cap = 1 if max_per_ip > 0 else 2
                d_win_ok = (d_eff_cap <= 0 or (d_win_used + d_inf) < d_eff_cap)
                if d_cd <= now and d_inf < direct_conc_cap and d_win_ok:
                    direct_ready = True

            ready = [
                e for e in ordered
                if e.cooldown_until <= now
                and float(host_cd.get(e.host, 0.0)) <= now
                and (window_cap <= 0 or (host_win_used.get(e.host, 0) + host_inflight.get(e.host, 0)) < window_cap)
            ]
            if max_per_ip > 0:
                paced_ready = [e for e in ready if host_inflight.get(e.host, 0) < max_per_ip]
            else:
                paced_ready = ready

            if direct_ready and (not paced_ready or (d_win_used + int(_STATE.get("direct_inflight") or 0)) <= min(host_win_used.get(e.host, 0) + host_inflight.get(e.host, 0) for e in paced_ready)):
                _STATE["direct_inflight"] = int(_STATE.get("direct_inflight") or 0) + 1
                _STATE["direct_last_used"] = now
                return DIRECT_TOKEN

            if paced_ready:
                best = min(
                    paced_ready,
                    key=lambda e: (
                        host_inflight.get(e.host, 0),
                        subnet_inflight.get(e.host.rsplit(".", 1)[0] if "." in e.host else e.host, 0),
                        host_win_used.get(e.host, 0),
                        e.in_flight,
                        e.err_count,
                        e.last_used,
                    ),
                )
                best.in_flight += 1
                best.last_used = now
                return best.url

            if direct_ready:
                _STATE["direct_inflight"] = int(_STATE.get("direct_inflight") or 0) + 1
                _STATE["direct_last_used"] = now
                return DIRECT_TOKEN

            # If some IPs are eligible, they are only temporarily busy at max_per_ip — yield briefly
            if ready:
                wait_for = 0.06
            else:
                cd_candidates: list[float] = []
                for e in ordered:
                    t_rel = max(e.cooldown_until, float(host_cd.get(e.host, 0.0)))
                    if window_cap > 0 and host_win_used.get(e.host, 0) >= window_cap:
                        q_h = _STATE["host_ok_times"].get(e.host)
                        if q_h:
                            t_rel = max(t_rel, q_h[0] + window_sec)
                    cd_candidates.append(t_rel)
                if include_direct:
                    d_rel = float(host_cd.get(DIRECT_TOKEN, 0.0))
                    if d_eff_cap > 0 and d_win_used >= d_eff_cap:
                        q_d = _STATE["host_ok_times"].get(DIRECT_TOKEN)
                        if q_d:
                            d_rel = max(d_rel, q_d[0] + window_sec)
                    cd_candidates.append(d_rel)

                earliest = min(cd_candidates) if cd_candidates else (now + 0.1)
                wait_for = max(0.05, earliest - now)
                if not wait_if_cooling or (stop_event and stop_event.is_set()):
                    if ordered:
                        best = min(ordered, key=lambda e: (max(e.cooldown_until, float(host_cd.get(e.host, 0.0))), e.in_flight))
                        best.in_flight += 1
                        best.last_used = now
                        return best.url
                    return DIRECT_TOKEN if include_direct else None

                if wait_for >= 1.5 and (now - float(_STATE.get("last_wait_log_ts") or 0.0) >= 6.0):
                    _STATE["last_wait_log_ts"] = now
                    notify_wait = wait_for

        if notify_wait > 0 and on_wait:
            try:
                on_wait(notify_wait)
            except Exception:
                pass

        sleep_slice = min(0.25, wait_for)
        if stop_event is not None:
            if stop_event.wait(sleep_slice):
                return None
        else:
            time.sleep(sleep_slice)


def release_proxy(proxy_url: str | None) -> None:
    if not proxy_url:
        return
    with _LOCK:
        if proxy_url == DIRECT_TOKEN:
            _STATE["direct_inflight"] = max(0, int(_STATE.get("direct_inflight") or 0) - 1)
            return
        for e in _STATE["entries"]:
            if e.url == proxy_url:
                e.in_flight = max(0, e.in_flight - 1)
                break


def mark_ok(proxy_url: str | None) -> None:
    if not proxy_url:
        return
    with _LOCK:
        if proxy_url == DIRECT_TOKEN:
            _STATE["host_rl_streak"].pop(DIRECT_TOKEN, None)
            _STATE["host_cooldown_until"].pop(DIRECT_TOKEN, None)
            return
        for e in _STATE["entries"]:
            if e.url == proxy_url:
                e.ok_count += 1
                e.err_count = 0
                e.rl_count = 0
                e.cooldown_until = 0.0
                _STATE["host_rl_streak"].pop(e.host, None)
                _STATE["host_cooldown_until"].pop(e.host, None)
                break


def mark_rate_limited(proxy_url: str | None, cooldown: float = 3.5) -> None:
    """Apply short shared per-IP cooldown without stalling everything for long waves."""
    if not proxy_url:
        return
    with _LOCK:
        now = time.time()
        hit_host = DIRECT_TOKEN if proxy_url == DIRECT_TOKEN else ""
        if not hit_host:
            for e in _STATE["entries"]:
                if e.url == proxy_url:
                    e.rl_count += 1
                    hit_host = e.host
                    break
        if hit_host:
            prev_ts = float(_STATE["host_last_rl_ts"].get(hit_host, 0.0))
            streak = int(_STATE["host_rl_streak"].get(hit_host, 0))
            if now - prev_ts >= 4.5:
                streak = min(3, streak + 1)
                _STATE["host_rl_streak"][hit_host] = streak
                _STATE["host_last_rl_ts"][hit_host] = now
            wait = min(10.0, cooldown * (2 ** max(0, streak - 1)))
            _STATE["host_cooldown_until"][hit_host] = max(
                float(_STATE["host_cooldown_until"].get(hit_host, 0.0)),
                now + wait,
            )


def mark_error(proxy_url: str | None, cooldown: float = 3.0) -> None:
    if not proxy_url or proxy_url == DIRECT_TOKEN:
        return
    with _LOCK:
        now = time.time()
        for e in _STATE["entries"]:
            if e.url == proxy_url:
                e.err_count += 1
                wait = min(12.0, cooldown * min(e.err_count, 3))
                e.cooldown_until = max(e.cooldown_until, now + wait)
                break


def test_proxies(timeout: float = 6.0, test_url: str = "https://100067.connect.garena.com/") -> dict:
    """Concurrently verify all configured proxies against Garena HTTPS CONNECT tunnel."""
    entries = list_entries()
    if not entries:
        summary = {"tested_at": int(time.time()), "total": 0, "ok": 0, "failed": 0, "avg_ms": 0, "results": []}
        with _LOCK:
            _STATE["last_test"] = summary
        return summary

    def _probe(ent: ProxyEntry) -> dict:
        t0 = time.perf_counter()
        sess = requests.Session()
        sess.verify = False
        configure_session_proxy(sess, ent.url, pool_connections=4, pool_maxsize=4)
        try:
            r = sess.get(test_url, timeout=timeout, allow_redirects=False)
            ms = round((time.perf_counter() - t0) * 1000)
            ok = r.status_code < 500
            if ok:
                mark_ok(ent.url)
            else:
                mark_error(ent.url, cooldown=5.0)
            return {"label": ent.label, "host": ent.host, "port": ent.port, "ok": ok, "status": r.status_code, "ms": ms}
        except Exception as exc:
            ms = round((time.perf_counter() - t0) * 1000)
            mark_error(ent.url, cooldown=8.0)
            return {"label": ent.label, "host": ent.host, "port": ent.port, "ok": False, "status": type(exc).__name__, "ms": ms}
        finally:
            sess.close()

    results: list[dict] = []
    workers = min(40, max(1, len(entries)))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futs = [pool.submit(_probe, e) for e in entries]
        for fut in as_completed(futs):
            results.append(fut.result())

    ok_rows = [r for r in results if r["ok"]]
    avg_ms = round(sum(r["ms"] for r in ok_rows) / len(ok_rows)) if ok_rows else 0
    summary = {
        "tested_at": int(time.time()),
        "total": len(entries),
        "ok": len(ok_rows),
        "failed": len(entries) - len(ok_rows),
        "avg_ms": avg_ms,
        "results": sorted(results, key=lambda x: (not x["ok"], x["ms"])),
    }
    with _LOCK:
        _STATE["last_test"] = summary
    return summary


def status_snapshot() -> dict:
    with _LOCK:
        entries = _reload_locked()
        now = time.time()
        host_cd = _STATE["host_cooldown_until"]
        ready = sum(1 for e in entries if e.cooldown_until <= now and float(host_cd.get(e.host, 0.0)) <= now)
        unique_hosts = len({e.host for e in entries})
        return {
            "enabled": is_enabled(),
            "hybrid_direct": is_hybrid_direct(),
            "smart_batch": get_smart_batch(),
            "total": len(entries),
            "unique_ips": unique_hosts,
            "ready": ready,
            "cooldown": len(entries) - ready,
            "items": [
                {
                    "label": e.label,
                    "host": e.host,
                    "port": e.port,
                    "ok": e.ok_count,
                    "err": e.err_count,
                    "rl": e.rl_count,
                    "cooling": (e.cooldown_until > now or float(host_cd.get(e.host, 0.0)) > now),
                }
                for e in entries[:60]
            ],
            "last_test": _STATE.get("last_test"),
        }
