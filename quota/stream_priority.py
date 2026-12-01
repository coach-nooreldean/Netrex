"""Automatic live-stream bandwidth priority for the gateway host (e.g. OBS).

Detects when a live-streaming process (``obs`` / ``obs-ffmpeg-mux``) on the
gateway is actively pushing outbound video to a global endpoint via ``ss``,
measures its sustained upload rate, and computes reduced household WAN caps so
the stream keeps steady headroom while household devices share what remains.
"""

from __future__ import annotations

import ipaddress
import os
import re
import subprocess
import time
from dataclasses import dataclass
from typing import Callable

RunCommand = Callable[[list[str]], tuple[int, str]]

_PROC_RE = re.compile(r'users:\(\("([^"]+)"')
_STREAM_PROCS = frozenset({"obs", "obs-ffmpeg-mux"})
_BYTES_SENT_RE = re.compile(r"\bbytes_sent:(\d+)\b")
_LASTSND_RE = re.compile(r"\blastsnd:(\d+)\b")
_RATE_RE = re.compile(r"\b(?:delivery_rate|send)\s+([\d.]+)\s*([kKmMgG]?bps)\b")

_RATE_SCALE = {
    "bps": 1e-6,
    "kbps": 1e-3,
    "mbps": 1.0,
    "gbps": 1e3,
}


@dataclass(frozen=True)
class ObsStreamStatus:
    """Point-in-time live-stream detection result."""

    active: bool
    obs_up_mbps: float = 0.0
    peer: str = ""


def _default_run_command(argv: list[str]) -> tuple[int, str]:
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=3)
        return proc.returncode, proc.stdout or ""
    except (OSError, subprocess.SubprocessError) as exc:
        return 1, str(exc)


def _has_obs_process() -> bool:
    """Fast /proc scan so ticks skip ``ss`` completely when OBS is closed."""
    try:
        with os.scandir("/proc") as entries:
            for entry in entries:
                if not entry.name.isdigit():
                    continue
                try:
                    with open(f"/proc/{entry.name}/comm", encoding="utf-8",
                              errors="ignore") as fh:
                        name = fh.read().strip()
                    if name in _STREAM_PROCS:
                        return True
                except OSError:
                    continue
    except OSError:
        return True
    return False


def _extract_global_ip(endpoint: str) -> str | None:
    """Return IP string if *endpoint* (``ip:port`` or ``[ip]:port``) is global."""
    host = endpoint.rsplit(":", 1)[0] if ":" in endpoint else endpoint
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    host = host.split("%", 1)[0]
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        return None
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    return str(addr) if addr.is_global else None


def _parse_rate_mbps(detail: str) -> float:
    best = 0.0
    for match in _RATE_RE.finditer(detail):
        val = float(match.group(1)) * _RATE_SCALE[match.group(2).lower()]
        if match.group(0).startswith("delivery_rate"):
            return val
        best = max(best, val)
    return best


def _snap_half_mbps(value: float) -> float:
    return round(value * 2.0) / 2.0


def compute_stream_caps(
        total_down: float,
        total_up: float,
        obs_up_mbps: float,
        *,
        down_pct: float = 55.0,
        headroom_mbps: float = 0.6,
        min_down_mbps: float = 12.0,
        min_up_mbps: float = 1.0,
) -> tuple[float, float]:
    """Compute quantized household caps leaving headroom for an active stream.

    Snaps download to 1 Mbps and upload to 0.5 Mbps increments so tiny VBR
    bitrate fluctuations do not rebuild the kernel ``tc`` tree every tick.
    """
    out_down = float(total_down or 0.0)
    out_up = float(total_up or 0.0)
    if out_down > 0:
        pct = max(10.0, min(100.0, float(down_pct)))
        floor_down = min(out_down, max(0.5, float(min_down_mbps)))
        scaled = max(floor_down, out_down * (pct / 100.0))
        out_down = round(min(out_down, scaled), 0)
        out_down = max(floor_down, min(float(total_down), out_down))
    if out_up > 0:
        floor_up = min(out_up, max(0.25, float(min_up_mbps)))
        reserve = max(0.0, float(obs_up_mbps)) + max(0.0, float(headroom_mbps))
        rem_up = max(floor_up, out_up - reserve)
        snapped = _snap_half_mbps(rem_up)
        out_up = max(floor_up, min(float(total_up), snapped))
    return out_down, out_up


class ObsStreamMonitor:
    """Stateful ``ss`` monitor tracking active OBS outbound streams."""

    def __init__(
            self,
            *,
            run_command: RunCommand | None = None,
            proc_checker: Callable[[], bool] | None = None,
            min_active_mbps: float = 0.35,
            cooldown_s: float = 25.0,
            clock: Callable[[], float] | None = None,
    ) -> None:
        self._run = run_command or _default_run_command
        self._proc_checker = proc_checker or _has_obs_process
        self._min_active_mbps = float(min_active_mbps)
        self._cooldown_s = float(cooldown_s)
        self._clock = clock or time.monotonic
        self._prev_bytes: dict[tuple[str, str], tuple[float, int]] = {}
        self._last_active_ts: float = 0.0
        self._last_probe_ts: float = -999.0
        self._last_status = ObsStreamStatus(active=False)

    def probe(self) -> ObsStreamStatus:
        """Sample established OBS sockets and return current stream priority."""
        now = self._clock()
        if (now - self._last_probe_ts) < 1.0:
            return self._last_status
        self._last_probe_ts = now
        if not self._proc_checker():
            self._prev_bytes.clear()
            return self._cooldown_or_idle(now)

        code, out = self._run(["ss", "-H", "-tinp", "state", "established"])
        if code != 0:
            return self._cooldown_or_idle(now)

        sockets = self._parse_obs_sockets(out)
        live_mbps = 0.0
        top_peer = ""
        top_mbps = 0.0
        next_prev: dict[tuple[str, str], tuple[float, int]] = {}

        for key, peer_ip, bytes_sent, lastsnd_ms, rate_hint in sockets:
            next_prev[key] = (now, bytes_sent)
            if lastsnd_ms > 5000:
                continue
            sock_mbps = 0.0
            prev = self._prev_bytes.get(key)
            if prev is not None:
                dt = now - prev[0]
                delta = bytes_sent - prev[1]
                if dt > 0.2 and delta >= 0:
                    sock_mbps = (delta * 8.0) / (dt * 1_000_000.0)
            elif bytes_sent >= 500_000 and lastsnd_ms <= 3000:
                sock_mbps = min(rate_hint, 8.0) if rate_hint > 0 else 4.5

            if sock_mbps > 0:
                live_mbps += sock_mbps
                if sock_mbps > top_mbps:
                    top_mbps = sock_mbps
                    top_peer = peer_ip

        self._prev_bytes = next_prev
        if live_mbps >= self._min_active_mbps:
            self._last_active_ts = now
            self._last_status = ObsStreamStatus(
                active=True,
                obs_up_mbps=round(live_mbps, 2),
                peer=top_peer,
            )
            return self._last_status

        return self._cooldown_or_idle(now)

    def _cooldown_or_idle(self, now: float) -> ObsStreamStatus:
        if (self._last_status.active
                and self._last_active_ts > 0
                and (now - self._last_active_ts) < self._cooldown_s):
            return self._last_status
        self._last_status = ObsStreamStatus(active=False)
        return self._last_status

    @staticmethod
    def _parse_obs_sockets(
            output: str,
    ) -> list[tuple[tuple[str, str], str, int, int, float]]:
        entries: list[tuple[tuple[str, str], str, int, int, float]] = []
        pending: tuple[str, str, str] | None = None
        for line in (output or "").splitlines():
            if not line.strip():
                continue
            if not line[0].isspace():
                pending = None
                fields = line.split()
                if len(fields) < 5:
                    continue
                proc_m = _PROC_RE.search(" ".join(fields[4:]))
                if not proc_m or proc_m.group(1) not in _STREAM_PROCS:
                    continue
                peer_ip = _extract_global_ip(fields[3])
                if peer_ip is None:
                    continue
                pending = (fields[2], fields[3], peer_ip)
            elif pending is not None:
                local_ep, peer_ep, peer_ip = pending
                pending = None
                bs_m = _BYTES_SENT_RE.search(line)
                if not bs_m:
                    continue
                bytes_sent = int(bs_m.group(1))
                ls_m = _LASTSND_RE.search(line)
                lastsnd = int(ls_m.group(1)) if ls_m else 0
                rate_hint = _parse_rate_mbps(line)
                entries.append(
                    ((local_ep, peer_ep), peer_ip, bytes_sent, lastsnd, rate_hint)
                )
        return entries
