"""Tests for quota/scoped_dns.py (per-user/per-device DNS enforcement)."""

from __future__ import annotations

import asyncio
import ipaddress
import socket
import struct
from types import SimpleNamespace

from quota.dns_rules import resolve_domain_status
from quota.scoped_dns import (
    ScopedDnsFirewall,
    ScopedDnsMatcher,
    ScopedDnsServer,
    build_blocked_reply,
    extract_dns_ips,
    host_in_domains,
    parse_dns_query,
)


def _dns_query(domain: str, qtype: int = 1, txid: int = 0x1234) -> bytes:
    header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    labels = b"".join(
        bytes([len(p)]) + p.encode("ascii") for p in domain.split(".") if p
    ) + b"\x00"
    return header + labels + struct.pack("!HH", qtype, 1)


def _dns_a_answer(query: bytes, q_end: int, ip4: str) -> bytes:
    txid, req_flags = struct.unpack("!HH", query[:4])
    flags = 0x8180 | (req_flags & 0x0100)
    header = struct.pack("!HHHHHH", txid, flags, 1, 1, 0, 0)
    ans = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton(ip4)
    return header + query[12:q_end] + ans


def _rule(scope: str, action: str, domain: str, scope_id=None, target_ip=None, enabled=True):
    return SimpleNamespace(
        scope=scope,
        scope_id=scope_id,
        action=action,
        domain=domain,
        target_ip=target_ip,
        enabled=enabled,
    )


def test_parse_and_build_blocked_reply():
    q = _dns_query("www.instagram.com", qtype=1, txid=0xABCD)
    parsed = parse_dns_query(q)
    assert parsed is not None
    txid, qname, qtype, qclass, q_end = parsed
    assert txid == 0xABCD
    assert qname == "www.instagram.com"
    assert qtype == 1
    assert qclass == 1

    reply_a = build_blocked_reply(q, q_end, 1)
    r_txid, r_flags, qd, an, ns, ar = struct.unpack("!HHHHHH", reply_a[:12])
    assert r_txid == 0xABCD
    assert (r_flags & 0x800F) == 0x8000
    assert (qd, an, ns, ar) == (1, 1, 0, 0)
    assert socket.inet_ntoa(reply_a[-4:]) == "0.0.0.0"

    q6 = _dns_query("tiktok.com", qtype=28, txid=0x5555)
    parsed6 = parse_dns_query(q6)
    assert parsed6 is not None
    reply_aaaa = build_blocked_reply(q6, parsed6[4], 28)
    assert ipaddress.IPv6Address(reply_aaaa[-16:]) == ipaddress.IPv6Address("::")

    q_https = _dns_query("facebook.com", qtype=65)
    parsed_h = parse_dns_query(q_https)
    assert parsed_h is not None
    reply_https = build_blocked_reply(q_https, parsed_h[4], 65)
    assert struct.unpack("!HHHHHH", reply_https[:12])[3] == 0  # NODATA

    # Reject compression pointer / malformed packets
    assert parse_dns_query(b"\x00\x01") is None
    assert parse_dns_query(b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\xc0\x0c\x00\x01\x00\x01") is None


def test_scoped_matcher_matches_resolve_domain_status_semantics():
    rules = [
        _rule("global", "block", "ads.example.com"),
        _rule("global", "block", "ads.youtube.com"),
        _rule("user", "block", "facebook.com", scope_id=3),
        _rule("user", "block", "fbcdn.net", scope_id=3),
        _rule("user", "block", "instagram.com", scope_id=3),
        _rule("user", "block", "tiktok.com", scope_id=3),
        _rule("user", "allow", "whatsapp.net", scope_id=3),
        _rule("user", "allow", "youtube.com", scope_id=3),
        _rule("user", "allow", "ads.example.com", scope_id=3),
        _rule("device", "allow", "m.facebook.com", scope_id=99),
    ]
    matcher = ScopedDnsMatcher(rules)
    assert matcher.scoped_user_ids == {3}
    assert matcher.scoped_device_ids == {99}

    cases = [
        ("www.facebook.com", 3, 3, "blocked", False),
        ("instagram.fcai20-5.fna.fbcdn.net", 3, 3, "blocked", False),
        ("api16.tiktok.com", 3, 3, "blocked", False),
        ("g.whatsapp.net", 3, 3, "allowed", False),
        ("www.youtube.com", 3, 3, "allowed", False),
        ("ads.youtube.com", 3, 3, "blocked", False),  # global longer rule wins
        ("ads.example.com", 3, 3, "allowed", True),   # user allow overrides global block
        ("m.facebook.com", 99, 3, "allowed", False),  # device allow overrides user block
        ("www.facebook.com", 2, 2, "none", False),    # other users untouched
    ]
    for dom, did, uid, exp_status, exp_override in cases:
        status, _rule_obj, overrode = matcher.resolve(dom, device_id=did, user_id=uid)
        ref_status, _ = resolve_domain_status(dom, rules, device_id=did, user_id=uid)
        assert status == exp_status == ref_status, dom
        assert overrode is exp_override, dom


def test_scoped_dns_server_udp_and_tcp_roundtrip():
    async def _body():
        seen_upstream: list[tuple[str, str]] = []
        seen_bypass: list[tuple[str, str]] = []
        logged: list[tuple[str, str]] = []

        class MockDnsProto(asyncio.DatagramProtocol):
            def __init__(self, sink: list[tuple[str, str]], ip: str) -> None:
                self.sink = sink
                self.ip = ip
                self.transport = None

            def connection_made(self, transport):
                self.transport = transport

            def datagram_received(self, data, addr):
                p = parse_dns_query(data)
                if p:
                    self.sink.append((addr[0], p[1]))
                    self.transport.sendto(_dns_a_answer(data, p[4], self.ip), addr)

        async def _tcp_echo(reader, writer, sink, ip):
            try:
                hdr = await reader.readexactly(2)
                n = struct.unpack("!H", hdr)[0]
                data = await reader.readexactly(n)
                p = parse_dns_query(data)
                if p:
                    sink.append(("tcp", p[1]))
                    rep = _dns_a_answer(data, p[4], ip)
                    writer.write(struct.pack("!H", len(rep)) + rep)
                    await writer.drain()
            finally:
                writer.close()

        loop = asyncio.get_running_loop()
        u1, _ = await loop.create_datagram_endpoint(
            lambda: MockDnsProto(seen_upstream, "93.184.216.34"),
            local_addr=("127.0.0.1", 0),
        )
        up_port = u1.get_extra_info("socket").getsockname()[1]
        t1 = await asyncio.start_server(
            lambda r, w: _tcp_echo(r, w, seen_upstream, "93.184.216.34"),
            host="127.0.0.1",
            port=up_port,
        )
        u2, _ = await loop.create_datagram_endpoint(
            lambda: MockDnsProto(seen_bypass, "1.2.3.4"),
            local_addr=("127.0.0.1", 0),
        )
        by_port = u2.get_extra_info("socket").getsockname()[1]

        srv = ScopedDnsServer(
            host="127.0.0.1",
            port=0,
            listen_hosts=["127.0.0.1"],
            upstream=("127.0.0.1", up_port),
            bypass_upstream=("127.0.0.1", by_port),
            on_query=lambda ip, dom: logged.append((ip, dom)),
        )
        rules = [
            _rule("global", "block", "globalbad.test"),
            _rule("user", "block", "tiktok.com", scope_id=3),
            _rule("user", "allow", "globalbad.test", scope_id=3),
        ]
        srv.update_state(rules, {"127.0.0.1": (10, 3)})
        await srv.start()
        port = srv.bound_port

        async def _udp_rpc(payload: bytes) -> bytes:
            fut: asyncio.Future[bytes] = loop.create_future()

            class ClientProto(asyncio.DatagramProtocol):
                def datagram_received(self, data, _addr):
                    if not fut.done():
                        fut.set_result(data)

            tr, _ = await loop.create_datagram_endpoint(
                ClientProto, remote_addr=("127.0.0.1", port))
            try:
                tr.sendto(payload)
                return await asyncio.wait_for(fut, timeout=2)
            finally:
                tr.close()

        try:
            # 1. Blocked domain returns 0.0.0.0 locally without touching upstream
            resp = await _udp_rpc(_dns_query("v16.tiktok.com"))
            assert socket.inet_ntoa(resp[-4:]) == "0.0.0.0"

            # 2. Normal allowed query forwards to upstream (dnsmasq mock)
            resp = await _udp_rpc(_dns_query("g.whatsapp.net"))
            assert socket.inet_ntoa(resp[-4:]) == "93.184.216.34"

            # 3. User allow overriding global block goes to bypass_upstream
            resp = await _udp_rpc(_dns_query("globalbad.test"))
            assert socket.inet_ntoa(resp[-4:]) == "1.2.3.4"

            # 4. TCP blocked and forwarded queries work cleanly
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            q_tcp = _dns_query("youtube.com")
            writer.write(struct.pack("!H", len(q_tcp)) + q_tcp)
            await writer.drain()
            hdr = await asyncio.wait_for(reader.readexactly(2), timeout=2)
            rep = await asyncio.wait_for(reader.readexactly(struct.unpack("!H", hdr)[0]), timeout=2)
            assert socket.inet_ntoa(rep[-4:]) == "93.184.216.34"
            writer.close()

            assert any(dom == "g.whatsapp.net" for _, dom in seen_upstream)
            assert any(dom == "youtube.com" for _, dom in seen_upstream)
            assert all(dom != "v16.tiktok.com" for _, dom in seen_upstream)
            assert ("127.0.0.1", "v16.tiktok.com") in logged
            assert ("127.0.0.1", "g.whatsapp.net") in logged
        finally:
            await srv.stop()
            u1.close()
            u2.close()
            t1.close()
            await t1.wait_closed()

    asyncio.run(_body())


def test_scoped_dns_firewall_script_and_cache_gate():
    scripts: list[str] = []

    def fake_run(script: str) -> bool:
        scripts.append(script)
        return True

    fw = ScopedDnsFirewall(port=5354, target_ip4="192.168.2.1",
                           target_ip6="fd00:da7a:2::1", run_script=fake_run)
    assert fw.sync(["192.168.2.101", "fd00:da7a:2::10", "fe80::1", "127.0.0.1"]) is True
    assert len(scripts) == 1
    s = scripts[0]
    assert "priority -110" in s
    assert "add element inet quota_dns_scope devs4 { 192.168.2.101 }" in s
    assert "add element inet quota_dns_scope devs6 { fd00:da7a:2::10 }" in s
    assert "fe80::1" not in s
    assert "127.0.0.1" not in s
    assert "dnat ip to 192.168.2.1:5354" in s
    assert "dnat ip6 to [fd00:da7a:2::1]:5354" in s

    # Identical set -> cache hit, no nft invocation
    assert fw.sync(["192.168.2.101", "fd00:da7a:2::10"]) is True
    assert len(scripts) == 1

    # Clearing flushes sets/chain without adding redirect rules
    fw.clear()
    assert len(scripts) == 2
    assert "redirect" not in scripts[1] and "dnat" not in scripts[1]


def test_extract_dns_ips_and_host_in_domains():
    q = _dns_query("edge.whatsapp.net")
    parsed = parse_dns_query(q)
    assert parsed is not None
    txid, _qname, _qt, _qc, q_end = parsed
    # Build CNAME + A + AAAA answers using compressed pointer 0xc00c
    hdr = struct.pack("!HHHHHH", txid, 0x8180, 1, 3, 0, 0)
    cname_rdata = b"\x03cdn\xc0\x0c"
    rr_cname = b"\xc0\x0c" + struct.pack("!HHIH", 5, 1, 60, len(cname_rdata)) + cname_rdata
    rr_a = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton("157.240.1.54")
    rr_aaaa = b"\xc0\x0c" + struct.pack("!HHIH", 28, 1, 60, 16) + ipaddress.IPv6Address("2a03:2880::1").packed
    pkt = hdr + q[12:q_end] + rr_cname + rr_a + rr_aaaa
    assert extract_dns_ips(pkt) == (["157.240.1.54"], ["2a03:2880::1"])
    assert extract_dns_ips(q) == ([], [])  # queries yield nothing

    assert host_in_domains("e1.whatsapp.net", {"whatsapp.net"}) is True
    assert host_in_domains("whatsapp.net", {"whatsapp.net"}) is True
    assert host_in_domains("evilwhatsapp.net", {"whatsapp.net"}) is False


def test_scoped_dns_emits_exempt_ips_on_bypass_and_upstream():
    async def _body():
        loop = asyncio.get_running_loop()
        exempt_events: list[tuple[str, list[str], list[str]]] = []

        class MockDnsProto(asyncio.DatagramProtocol):
            def __init__(self, ip: str) -> None:
                self.ip = ip
                self.tr = None

            def connection_made(self, tr):
                self.tr = tr

            def datagram_received(self, data, addr):
                parsed = parse_dns_query(data)
                if parsed and self.tr:
                    self.tr.sendto(_dns_a_answer(data, parsed[4], self.ip), addr)

        u1, _ = await loop.create_datagram_endpoint(
            lambda: MockDnsProto("93.184.216.34"), local_addr=("127.0.0.1", 0))
        u2, _ = await loop.create_datagram_endpoint(
            lambda: MockDnsProto("1.2.3.4"), local_addr=("127.0.0.1", 0))
        up_port = u1.get_extra_info("socket").getsockname()[1]
        by_port = u2.get_extra_info("socket").getsockname()[1]

        srv = ScopedDnsServer(
            host="127.0.0.1",
            port=0,
            listen_hosts=["127.0.0.1"],
            upstream=("127.0.0.1", up_port),
            bypass_upstream=("127.0.0.1", by_port),
            on_exempt_ips=lambda dom, v4, v6: exempt_events.append((dom, v4, v6)),
        )
        rules = [
            _rule("global", "block", "globalbad.test"),
            _rule("user", "block", "tiktok.com", scope_id=3),
            _rule("user", "allow", "globalbad.test", scope_id=3),
        ]
        srv.update_state(
            rules,
            {"127.0.0.1": (10, 3)},
            exempt_domains=["whatsapp.net", "globalbad.test"],
        )
        await srv.start()
        port = srv.bound_port

        async def _udp_rpc(payload: bytes) -> bytes:
            fut: asyncio.Future[bytes] = loop.create_future()

            class ClientProto(asyncio.DatagramProtocol):
                def datagram_received(self, data, _addr):
                    if not fut.done():
                        fut.set_result(data)

            tr, _ = await loop.create_datagram_endpoint(
                ClientProto, remote_addr=("127.0.0.1", port))
            try:
                tr.sendto(payload)
                return await asyncio.wait_for(fut, timeout=2)
            finally:
                tr.close()

        try:
            await _udp_rpc(_dns_query("g.whatsapp.net"))
            await _udp_rpc(_dns_query("globalbad.test"))
            await _udp_rpc(_dns_query("youtube.com"))
            await _udp_rpc(_dns_query("v16.tiktok.com"))
            assert ("g.whatsapp.net", ["93.184.216.34"], []) in exempt_events
            assert ("globalbad.test", ["1.2.3.4"], []) in exempt_events
            assert all(dom not in ("youtube.com", "v16.tiktok.com")
                       for dom, _, _ in exempt_events)
        finally:
            await srv.stop()
            u1.close()
            u2.close()

    asyncio.run(_body())


def test_scoped_dns_safesearch_and_doh_nxdomain():
    from quota.dns_rules import DOH_BLOCK_DOMAINS, DOH_NXDOMAIN_DOMAINS, build_safesearch_host_map

    async def _body():
        loop = asyncio.get_running_loop()
        seen_upstream: list[str] = []

        class MockUp(asyncio.DatagramProtocol):
            def __init__(self) -> None:
                self.tr = None

            def connection_made(self, tr):
                self.tr = tr

            def datagram_received(self, data, addr):
                parsed = parse_dns_query(data)
                if parsed and self.tr:
                    seen_upstream.append(parsed[1])
                    self.tr.sendto(_dns_a_answer(data, parsed[4], "93.184.216.34"), addr)

        u1, _ = await loop.create_datagram_endpoint(MockUp, local_addr=("127.0.0.1", 0))
        up_port = u1.get_extra_info("socket").getsockname()[1]

        srv = ScopedDnsServer(
            host="127.0.0.1",
            port=0,
            listen_hosts=["127.0.0.1"],
            upstream=("127.0.0.1", up_port),
            bypass_upstream=("127.0.0.1", up_port),
        )
        srv.update_state(
            [],
            {"127.0.0.1": (10, 3)},
            safesearch_hosts=build_safesearch_host_map(),
            doh_block_domains=DOH_BLOCK_DOMAINS,
            doh_nxdomain_domains=DOH_NXDOMAIN_DOMAINS,
            safesearch_scope=(True, (), ()),
        )
        await srv.start()
        port = srv.bound_port

        async def _rpc(dom: str, qtype: int = 1) -> tuple[int, int, tuple[list[str], list[str]]]:
            fut: asyncio.Future[bytes] = loop.create_future()

            class ClientProto(asyncio.DatagramProtocol):
                def datagram_received(self, data, _addr):
                    if not fut.done():
                        fut.set_result(data)

            tr, _ = await loop.create_datagram_endpoint(
                ClientProto, remote_addr=("127.0.0.1", port))
            try:
                tr.sendto(_dns_query(dom, qtype=qtype))
                rep = await asyncio.wait_for(fut, timeout=2)
                _tx, flags, _qd, an, _ns, _ar = struct.unpack("!HHHHHH", rep[:12])
                return flags & 0xF, an, extract_dns_ips(rep)
            finally:
                tr.close()

        try:
            assert await _rpc("www.google.com.eg", 1) == (0, 1, (["216.239.38.120"], []))
            assert await _rpc("images.google.com", 28) == (0, 1, ([], ["2001:4860:4802:32::78"]))
            assert await _rpc("www.google.com", 65) == (0, 0, ([], []))
            assert await _rpc("use-application-dns.net", 1) == (3, 0, ([], []))
            assert await _rpc("_dns.resolver.arpa", 1) == (3, 0, ([], []))
            assert await _rpc("cloudflare-dns.com", 1) == (0, 1, (["0.0.0.0"], []))
            assert await _rpc("dns.google", 1) == (0, 1, (["0.0.0.0"], []))
            assert await _rpc("accounts.google.com", 1) == (0, 1, (["93.184.216.34"], []))
            assert seen_upstream == ["accounts.google.com"]
        finally:
            await srv.stop()
            u1.close()

    asyncio.run(_body())
