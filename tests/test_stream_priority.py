"""Unit and wiring tests for OBS live-stream bandwidth priority."""

from __future__ import annotations

import asyncio

from core import config as cfg_mod
from quota.stream_priority import ObsStreamMonitor, ObsStreamStatus, compute_stream_caps
from run import Gateway


def _ss_output(
        *,
        obs_bytes: int | None = None,
        obs_lastsnd: int = 10,
        obs_peer: str = "142.250.185.14:443",
        obs_rate_bps: int = 5_000_000,
        proc_name: str = "obs",
) -> str:
    lines = [
        '0      0             192.168.1.110:38768         74.125.206.188:443   users:(("chrome",pid=3069,fd=34))',
        f"\t cubic cwnd:10 bytes_sent:{10_000_000} lastsnd:5 delivery_rate 9000000bps",
        '0      0             192.168.1.110:42498              127.0.0.1:8080  users:(("obs",pid=9001,fd=12))',
        f"\t cubic cwnd:10 bytes_sent:{20_000_000} lastsnd:2 delivery_rate 90000000bps",
    ]
    if obs_bytes is not None:
        lines.extend([
            f'0      0             192.168.1.110:51234         {obs_peer}   users:(("{proc_name}",pid=9001,fd=41))',
            f"\t cubic cwnd:20 bytes_sent:{obs_bytes} lastsnd:{obs_lastsnd} delivery_rate {obs_rate_bps}bps",
        ])
    return "\n".join(lines)


def test_monitor_skips_ss_when_obs_not_running():
    calls = []
    mon = ObsStreamMonitor(
        proc_checker=lambda: False,
        run_command=lambda argv: (calls.append(argv) or 0, ""),
    )
    st = mon.probe()
    assert st.active is False
    assert calls == []


def test_monitor_ignores_non_obs_and_non_global_peers():
    t = [100.0]
    mon = ObsStreamMonitor(
        proc_checker=lambda: True,
        run_command=lambda _: (0, _ss_output(obs_bytes=None)),
        clock=lambda: t[0],
    )
    assert mon.probe().active is False
    t[0] = 115.0
    assert mon.probe().active is False


def test_monitor_measures_delta_and_respects_cooldown():
    t = [100.0]
    payload = [_ss_output(obs_bytes=100_000, obs_lastsnd=10)]
    mon = ObsStreamMonitor(
        proc_checker=lambda: True,
        run_command=lambda _: (0, payload[0]),
        cooldown_s=25.0,
        clock=lambda: t[0],
    )
    # First sample under 500 KB threshold establishes baseline without firing.
    assert mon.probe().active is False

    # Sub-second duplicate probe is ignored without losing baseline.
    t[0] = 100.5
    assert mon.probe().active is False

    # 10s later: +6,250,000 bytes == 5.0 Mbps
    t[0] = 110.0
    payload[0] = _ss_output(obs_bytes=6_350_000, obs_lastsnd=20)
    st = mon.probe()
    assert st.active is True
    assert 4.9 <= st.obs_up_mbps <= 5.1
    assert st.peer == "142.250.185.14"

    # Brief idle / reconnect inside 25s cooldown keeps priority on.
    t[0] = 125.0
    payload[0] = _ss_output(obs_bytes=6_350_000, obs_lastsnd=15000)
    assert mon.probe().active is True

    # Past 25s cooldown (110 + 25 = 135): drops priority cleanly.
    t[0] = 136.0
    assert mon.probe().active is False


def test_monitor_engages_first_tick_when_already_streaming():
    t = [50.0]
    mon = ObsStreamMonitor(
        proc_checker=lambda: True,
        run_command=lambda _: (
            0,
            _ss_output(obs_bytes=4_000_000, obs_lastsnd=15, obs_rate_bps=5_200_000),
        ),
        clock=lambda: t[0],
    )
    st = mon.probe()
    assert st.active is True
    assert st.obs_up_mbps == 5.2


def test_compute_stream_caps_math_and_quantization():
    # 35 / 7 line with 5.0 Mbps OBS + 0.6 headroom -> 19.0 / 1.5 Mbps for house
    down, up = compute_stream_caps(35.0, 7.0, 5.0)
    assert down == 19.0
    assert up == 1.5

    # Low bitrate stream (2.5 Mbps) leaves 4.0 Mbps upload for house
    down2, up2 = compute_stream_caps(35.0, 7.0, 2.5)
    assert down2 == 19.0
    assert up2 == 4.0

    # Saturation clamps cleanly at floors, never exceeding configured caps
    down3, up3 = compute_stream_caps(35.0, 7.0, 9.0)
    assert down3 == 19.0
    assert up3 == 1.0


def test_gateway_sync_shaping_applies_and_restores_stream_priority(tmp_path):
    cfg = cfg_mod.Config()
    cfg.db_path = str(tmp_path / "data" / "test.db")
    cfg.log_file = str(tmp_path / "logs" / "test.log")
    cfg.dhcp.enable = False
    cfg.dhcp.lease_file = str(tmp_path / "dnsmasq.leases")
    cfg.engine.enabled = False
    cfg.history.enabled = False
    cfg.updates.enabled = False

    loop = asyncio.new_event_loop()
    try:
        gw = Gateway(cfg, internet_probe=lambda: True)
        loop.run_until_complete(gw.startup())
        if gw._maintenance_task is not None:
            gw._maintenance_task.cancel()
            try:
                loop.run_until_complete(gw._maintenance_task)
            except BaseException:
                pass
            gw._maintenance_task = None

        loop.run_until_complete(
            gw.service.set_shaping(enabled=True, total_down_mbps=35.0, total_up_mbps=7.0, lan_rate_mbps=100.0)
        )

        calls = []

        class _FakeShaper:
            available = True
            applied = True

            def start(self):
                pass

            def stop(self):
                pass

            def update_state(self, rate_map, enabled, total_down, total_up, lan_rate_mbps=None, **_kw):
                calls.append((enabled, total_down, total_up, lan_rate_mbps))

        state = [ObsStreamStatus(active=False)]

        class _FakeMonitor:
            def probe(self):
                return state[0]

        gw.shaper = _FakeShaper()
        gw.stream_monitor = _FakeMonitor()  # type: ignore[assignment]

        # 1. Idle: full configured 35 / 7
        loop.run_until_complete(gw._sync_shaping({}))
        assert calls[-1] == (True, 35.0, 7.0, 100.0)

        # 2. OBS streaming at 5.0 Mbps: reserves headroom -> house gets 19.0 / 1.5
        state[0] = ObsStreamStatus(active=True, obs_up_mbps=5.0, peer="142.250.185.14")
        loop.run_until_complete(gw._sync_shaping({}))
        assert calls[-1] == (True, 19.0, 1.5, 100.0)

        # 3. OBS stops: restores full 35 / 7
        state[0] = ObsStreamStatus(active=False)
        loop.run_until_complete(gw._sync_shaping({}))
        assert calls[-1] == (True, 35.0, 7.0, 100.0)

        events = loop.run_until_complete(gw.database.list_events(limit=10))
        msgs = [e["message"] for e in events]
        assert any("Live stream priority ON" in m for m in msgs)
        assert any("Live stream priority OFF" in m for m in msgs)

        loop.run_until_complete(gw.shutdown())
    finally:
        loop.close()
