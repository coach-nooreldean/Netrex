"""Per-user and per-device DNS rule enforcement (lightweight scoped proxy + nftables).

dnsmasq has no per-client syntax for ``address=/domain/0.0.0.0``, so global
presets and global rules remain in dnsmasq while any device belonging to a user
or device with scoped rules is steered at nftables nat prerouting priority -110
(before ``inet quota_nat``'s -100 port-53 redirect) into this in-process UDP/TCP
forwarder.

Allowed / unmatched lookups forward straight to local dnsmasq (:53), keeping
``Ultra PRO``, adult DNS, ``dnsmasq`` caching, and browsing history intact;
scoped ``allow`` rules that override a global block bypass dnsmasq via upstream.
"""

from __future__ import annotations

import asyncio
import datetime as _dt
import ipaddress
import logging
import shutil
import socket
import struct
import subprocess
from typing import Any, Callable, Iterable, Optional

log = logging.getLogger("quota.scoped_dns")

FAMILY = "inet"
TABLE = "quota_dns_scope"
CHAIN_PRIORITY = -110
DEFAULT_PORT = 5354
DEFAULT_UPSTREAM = ("127.0.0.1", 53)
DEFAULT_BYPASS_UPSTREAM = ("1.1.1.1", 53)

DNS_QTYPE_A = 1
DNS_QTYPE_AAAA = 28

_SCOPE_ORDER = {"global": 0, "user": 1, "device": 2}
_MAC_NORMALIZE_DEFAULT = ("0.0.0.0", "::")

RunScript = Callable[[str], bool]
QueryCallback = Callable[[str, str], None]
ExemptIpsCallback = Callable[[str, list[str], list[str]], None]


def _default_run(script: str) -> bool:
    nft = shutil.which("nft") or "/usr/sbin/nft"
    try:
        proc = subprocess.run([nft, "-f", "-"], input=script, text=True,
                              capture_output=True, timeout=15)
    except (OSError, subprocess.SubprocessError) as exc:
        log.warning("scoped_dns: nft unavailable: %s", exc)
        return False
    if proc.returncode != 0:
        log.warning("scoped_dns: nft rejected the batch: %s",
                    (proc.stderr or "").strip()[:500])
        return False
    return True


def _norm_ip(ip: str) -> str:
    raw = (ip or "").strip()
    if raw.startswith("::ffff:") and "." in raw:
        raw = raw[7:]
    if "%" in raw:
        raw = raw.split("%", 1)[0]
    try:
        return str(ipaddress.ip_address(raw))
    except ValueError:
        return ""


def parse_dns_query(packet: bytes) -> tuple[int, str, int, int, int] | None:
    """Parse one RFC 1035 DNS query -> ``(txid, qname, qtype, qclass, q_end)``.

    Returns ``None`` for non-queries, truncated frames, compression pointers in
    the question section, or invalid labels.
    """
    if len(packet) < 12:
        return None
    txid, flags, qdcount, _an, _ns, _ar = struct.unpack("!HHHHHH", packet[:12])
    if (flags & 0x8000) != 0 or qdcount < 1:
        return None
    off = 12
    labels: list[str] = []
    total_len = 0
    while off < len(packet):
        length = packet[off]
        off += 1
        if length == 0:
            break
        if (length & 0xC0) != 0 or length > 63:
            return None
        if off + length > len(packet):
            return None
        total_len += length + 1
        if total_len > 255:
            return None
        try:
            label = packet[off:off + length].decode("ascii", errors="strict")
        except UnicodeDecodeError:
            label = packet[off:off + length].decode("utf-8", errors="replace")
        labels.append(label)
        off += length
    else:
        return None
    if off + 4 > len(packet):
        return None
    qtype, qclass = struct.unpack("!HH", packet[off:off + 4])
    qname = ".".join(labels).lower().rstrip(".")
    return txid, qname, qtype, qclass, off + 4


def _skip_dns_name(packet: bytes, off: int) -> Optional[int]:
    """Advance past an RFC 1035 domain name (supporting compression pointers)."""
    limit = len(packet)
    while off < limit:
        length = packet[off]
        if length == 0:
            return off + 1
        if (length & 0xC0) == 0xC0:
            return off + 2 if off + 2 <= limit else None
        if length > 63:
            return None
        off += 1 + length
    return None


def extract_dns_ips(packet: bytes) -> tuple[list[str], list[str]]:
    """Extract IPv4 (A) and IPv6 (AAAA) addresses from a DNS response answer section."""
    if len(packet) < 12:
        return [], []
    _txid, flags, qdcount, ancount, _ns, _ar = struct.unpack("!HHHHHH", packet[:12])
    if (flags & 0x8000) == 0 or (flags & 0x000F) != 0 or ancount == 0:
        return [], []
    off = 12
    for _ in range(qdcount):
        nxt = _skip_dns_name(packet, off)
        if nxt is None or nxt + 4 > len(packet):
            return [], []
        off = nxt + 4

    ips4: list[str] = []
    ips6: list[str] = []
    for _ in range(ancount):
        nxt = _skip_dns_name(packet, off)
        if nxt is None or nxt + 10 > len(packet):
            break
        rtype, rclass, _ttl, rdlen = struct.unpack("!HHIH", packet[nxt:nxt + 10])
        rdata_off = nxt + 10
        if rdata_off + rdlen > len(packet):
            break
        if rclass == 1:
            rdata = packet[rdata_off:rdata_off + rdlen]
            if rtype == DNS_QTYPE_A and rdlen == 4:
                ips4.append(str(ipaddress.IPv4Address(rdata)))
            elif rtype == DNS_QTYPE_AAAA and rdlen == 16:
                ips6.append(str(ipaddress.IPv6Address(rdata)))
        off = rdata_off + rdlen
    return list(dict.fromkeys(ips4)), list(dict.fromkeys(ips6))


def clean_domain_set(domains: Iterable[str]) -> set[str]:
    """Normalize an iterable of domain patterns into a lowercase set."""
    return {
        str(d).strip().lower().lstrip("*.").rstrip(".")
        for d in domains
        if str(d).strip()
    }


def host_in_domains(qname: str, domains: set[str]) -> bool:
    """Return True if *qname* equals or is a subdomain of any pattern in *domains*."""
    d = (qname or "").lower().rstrip(".")
    if not d or not domains:
        return False
    parts = d.split(".")
    return any(".".join(parts[i:]) in domains for i in range(len(parts)))


def build_blocked_reply(query: bytes, q_end: int, qtype: int,
                        target_ip: Optional[str] = None, ttl: int = 60) -> bytes:
    """Build a synthetic DNS reply for a blocked or redirected lookup."""
    txid, req_flags = struct.unpack("!HH", query[:4])
    resp_flags = 0x8080 | (req_flags & 0x0100)  # QR=1, RA=1, preserve RD, RCODE=0
    question = query[12:q_end]
    target = (target_ip or "").strip()

    rdata = b""
    rtype = qtype
    if qtype == DNS_QTYPE_A:
        addr_str = target or "0.0.0.0"
        try:
            addr = ipaddress.ip_address(addr_str)
            if addr.version == 4:
                rdata = addr.packed
        except ValueError:
            rdata = b""
    elif qtype == DNS_QTYPE_AAAA:
        addr_str = "::" if not target or target == "0.0.0.0" else target
        try:
            addr = ipaddress.ip_address(addr_str)
            if addr.version == 6:
                rdata = addr.packed
        except ValueError:
            rdata = b""

    if not rdata:
        header = struct.pack("!HHHHHH", txid, resp_flags, 1, 0, 0, 0)
        return header + question

    header = struct.pack("!HHHHHH", txid, resp_flags, 1, 1, 0, 0)
    answer = b"\xc0\x0c" + struct.pack("!HHIH", rtype, 1, ttl, len(rdata)) + rdata
    return header + question + answer


def build_nxdomain_reply(query: bytes, q_end: int) -> bytes:
    """Build an authoritative NXDOMAIN (RCODE=3) DNS response."""
    txid, req_flags = struct.unpack("!HH", query[:4])
    resp_flags = 0x8083 | (req_flags & 0x0100)
    return struct.pack("!HHHHHH", txid, resp_flags, 1, 0, 0, 0) + query[12:q_end]


def build_safesearch_reply(
    query: bytes, q_end: int, qtype: int,
    addrs_v4: list[str], addrs_v6: list[str], ttl: int = 300,
) -> bytes:
    """Build a synthetic NOERROR answer pinning A/AAAA records or empty for HTTPS/SVCB."""
    txid, req_flags = struct.unpack("!HH", query[:4])
    resp_flags = 0x8080 | (req_flags & 0x0100)
    question = query[12:q_end]
    wanted = addrs_v4 if qtype == DNS_QTYPE_A else (addrs_v6 if qtype == DNS_QTYPE_AAAA else [])
    expected_ver = 4 if qtype == DNS_QTYPE_A else 6
    answers: list[bytes] = []
    for raw in wanted:
        try:
            addr = ipaddress.ip_address(raw)
        except ValueError:
            continue
        if addr.version == expected_ver:
            answers.append(
                b"\xc0\x0c" + struct.pack("!HHIH", qtype, 1, ttl, len(addr.packed)) + addr.packed
            )
    header = struct.pack("!HHHHHH", txid, resp_flags, 1, len(answers), 0, 0)
    return header + question + b"".join(answers)


def _prefer_rule(candidate: Any, current: Optional[Any]) -> Any:
    """Choose the higher-precedence rule at identical scope and domain."""
    if current is None:
        return candidate
    c_allow = 1 if getattr(candidate, "action", "block") == "allow" else 0
    o_allow = 1 if getattr(current, "action", "block") == "allow" else 0
    return candidate if c_allow >= o_allow else current


class ScopedDnsMatcher:
    """Fast O(label-depth) suffix matcher equivalent to ``resolve_domain_status``."""

    def __init__(self, rules: Iterable[Any] = ()) -> None:
        self._global: dict[str, Any] = {}
        self._user: dict[int, dict[str, Any]] = {}
        self._device: dict[int, dict[str, Any]] = {}
        for rule in rules:
            if not getattr(rule, "enabled", True):
                continue
            domain = (getattr(rule, "domain", "") or "").lower().rstrip(".")
            if not domain:
                continue
            scope = getattr(rule, "scope", "global")
            scope_id = getattr(rule, "scope_id", None)
            if scope == "global":
                self._global[domain] = _prefer_rule(rule, self._global.get(domain))
            elif scope == "user" and scope_id is not None:
                bucket = self._user.setdefault(int(scope_id), {})
                bucket[domain] = _prefer_rule(rule, bucket.get(domain))
            elif scope == "device" and scope_id is not None:
                bucket = self._device.setdefault(int(scope_id), {})
                bucket[domain] = _prefer_rule(rule, bucket.get(domain))

    @property
    def scoped_user_ids(self) -> set[int]:
        return set(self._user)

    @property
    def scoped_device_ids(self) -> set[int]:
        return set(self._device)

    @property
    def has_scoped_rules(self) -> bool:
        return bool(self._user or self._device)

    def resolve(self, domain: str, device_id: Optional[int] = None,
                user_id: Optional[int] = None) -> tuple[str, Optional[Any], bool]:
        """Return ``(status, winning_rule, overrode_global_block)``."""
        d = (domain or "").lower().rstrip(".")
        if not d:
            return "none", None, False
        dev_map = self._device.get(device_id) if device_id is not None else None
        usr_map = self._user.get(user_id) if user_id is not None else None

        parts = d.split(".")
        winner = None
        winner_idx = -1
        for i in range(len(parts)):
            suffix = ".".join(parts[i:])
            cand_dev = dev_map.get(suffix) if dev_map else None
            cand_usr = usr_map.get(suffix) if usr_map else None
            cand_glb = self._global.get(suffix)
            # Pick highest-priority candidate at this longest matching suffix.
            winner = cand_dev or cand_usr or cand_glb
            if winner is not None:
                winner_idx = i
                break

        if winner is None:
            return "none", None, False
        action = getattr(winner, "action", "block")
        status = {"block": "blocked", "allow": "allowed",
                  "redirect": "redirected"}.get(action, "none")

        overrode_global = False
        if status == "allowed" and getattr(winner, "scope", "global") != "global":
            for i in range(winner_idx, len(parts)):
                g_rule = self._global.get(".".join(parts[i:]))
                if g_rule is not None and getattr(g_rule, "action", "block") in ("block", "redirect"):
                    overrode_global = True
                    break
        return status, winner, overrode_global


class ScopedDnsFirewall:
    """Kernel NAT prerouting redirects for clients with user/device DNS rules."""

    def __init__(self, port: int = DEFAULT_PORT,
                 target_ip4: str = "",
                 target_ip6: str = "",
                 run_script: Optional[RunScript] = None) -> None:
        self.port = int(port)
        self.target_ip4 = _norm_ip(target_ip4) if target_ip4 else ""
        self.target_ip6 = _norm_ip(target_ip6) if target_ip6 else ""
        self._run = run_script or _default_run
        self._last: Optional[tuple] = None

    @staticmethod
    def _clean_ips(addrs: Iterable[str]) -> tuple[list[str], list[str]]:
        v4: set[str] = set()
        v6: set[str] = set()
        for raw in addrs:
            norm = _norm_ip(raw)
            if not norm:
                continue
            try:
                ip = ipaddress.ip_address(norm)
            except ValueError:
                continue
            if ip.is_loopback or ip.is_multicast:
                continue
            if ip.version == 4:
                v4.add(str(ip))
            elif ip.version == 6 and not ip.is_link_local:
                v6.add(str(ip))
        return sorted(v4), sorted(v6)

    def build_script(self, ips4: list[str], ips6: list[str]) -> str:
        t = f"{FAMILY} {TABLE}"
        lines = [
            f"add table {t}",
            f"add set {t} devs4 {{ type ipv4_addr; }}",
            f"add set {t} devs6 {{ type ipv6_addr; }}",
            f"add chain {t} prerouting {{ type nat hook prerouting priority {CHAIN_PRIORITY}; policy accept; }}",
            f"flush chain {t} prerouting",
            f"flush set {t} devs4",
            f"flush set {t} devs6",
        ]
        if ips4:
            lines.append(f"add element {t} devs4 {{ {', '.join(ips4)} }}")
        if ips6:
            lines.append(f"add element {t} devs6 {{ {', '.join(ips6)} }}")
        if ips4 or ips6:
            act4 = (f"dnat ip to {self.target_ip4}:{self.port}"
                    if self.target_ip4 else f"redirect to :{self.port}")
            act6 = (f"dnat ip6 to [{self.target_ip6}]:{self.port}"
                    if self.target_ip6 else f"redirect to :{self.port}")
            lines.extend([
                f"add rule {t} prerouting ip saddr @devs4 udp dport 53 {act4}",
                f"add rule {t} prerouting ip saddr @devs4 tcp dport 53 {act4}",
                f"add rule {t} prerouting ip6 saddr @devs6 udp dport 53 {act6}",
                f"add rule {t} prerouting ip6 saddr @devs6 tcp dport 53 {act6}",
            ])
        return "\n".join(lines) + "\n"

    def sync(self, client_ips: Iterable[str]) -> bool:
        ips4, ips6 = self._clean_ips(client_ips)
        sig = (self.port, self.target_ip4, self.target_ip6, tuple(ips4), tuple(ips6))
        if sig == self._last:
            return True
        if self._run(self.build_script(ips4, ips6)):
            self._last = sig
            return True
        return False

    def clear(self) -> None:
        self._last = None
        self._run(self.build_script([], []))


class _UdpForwardProtocol(asyncio.DatagramProtocol):
    """Single-query non-blocking UDP upstream helper."""

    def __init__(self, loop: asyncio.AbstractEventLoop) -> None:
        self.future: asyncio.Future[bytes] = loop.create_future()

    def datagram_received(self, data: bytes, addr: tuple[Any, ...]) -> None:
        if not self.future.done():
            self.future.set_result(data)

    def error_received(self, exc: Exception) -> None:
        if not self.future.done():
            self.future.set_exception(exc)


class _UdpServerProtocol(asyncio.DatagramProtocol):
    def __init__(self, server: ScopedDnsServer) -> None:
        self._server = server
        self._transport: Optional[asyncio.DatagramTransport] = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self._transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: tuple[Any, ...]) -> None:
        if self._transport is None:
            return
        asyncio.create_task(self._server._handle_udp(self._transport, data, addr))


class ScopedDnsServer:
    """In-process async UDP+TCP DNS proxy enforcing scoped domain rules."""

    def __init__(
        self,
        host: str = "0.0.0.0",
        port: int = DEFAULT_PORT,
        listen_hosts: Optional[Iterable[str]] = None,
        upstream: tuple[str, int] = DEFAULT_UPSTREAM,
        bypass_upstream: tuple[str, int] = DEFAULT_BYPASS_UPSTREAM,
        on_query: Optional[QueryCallback] = None,
        on_exempt_ips: Optional[ExemptIpsCallback] = None,
    ) -> None:
        self.host = host
        self.port = int(port)
        self.listen_hosts = [h for h in dict.fromkeys(_norm_ip(x) for x in (listen_hosts or [])) if h]
        self.upstream = upstream
        self.bypass_upstream = bypass_upstream
        self.on_query = on_query
        self.on_exempt_ips = on_exempt_ips
        self._matcher = ScopedDnsMatcher()
        self._dev_by_ip: dict[str, tuple[int, Optional[int]]] = {}
        self._exempt_domains: set[str] = set()
        self._safesearch_hosts: dict[str, tuple[list[str], list[str]]] = {}
        self._doh_block_domains: set[str] = set()
        self._doh_nxdomain_domains: set[str] = set()
        self._safesearch_global = False
        self._safesearch_users: set[int] = set()
        self._safesearch_devices: set[int] = set()
        self._udp_transports: list[asyncio.DatagramTransport] = []
        self._tcp_servers: list[asyncio.Server] = []
        self._started = False

    @property
    def bound_port(self) -> int:
        if self._udp_transports:
            sock = self._udp_transports[0].get_extra_info("socket")
            if sock is not None:
                return int(sock.getsockname()[1])
        return self.port

    def update_state(
        self,
        rules: Iterable[Any],
        dev_by_ip: dict[str, tuple[int, Optional[int]]],
        bypass_upstream: Optional[tuple[str, int]] = None,
        exempt_domains: Optional[Iterable[str]] = None,
        safesearch_hosts: Optional[dict[str, tuple[list[str], list[str]]]] = None,
        doh_block_domains: Optional[Iterable[str]] = None,
        doh_nxdomain_domains: Optional[Iterable[str]] = None,
        safesearch_scope: Optional[tuple[bool, Iterable[int], Iterable[int]]] = None,
    ) -> None:
        self._matcher = ScopedDnsMatcher(rules)
        self._dev_by_ip = {_norm_ip(k): v for k, v in dev_by_ip.items() if _norm_ip(k)}
        if bypass_upstream is not None:
            self.bypass_upstream = bypass_upstream
        if exempt_domains is not None:
            self._exempt_domains = clean_domain_set(exempt_domains)
        if safesearch_hosts is not None:
            self._safesearch_hosts = {
                str(k).strip().lower().rstrip("."): (list(v[0]), list(v[1]))
                for k, v in safesearch_hosts.items() if str(k).strip()
            }
        if doh_block_domains is not None:
            self._doh_block_domains = clean_domain_set(doh_block_domains)
        if doh_nxdomain_domains is not None:
            self._doh_nxdomain_domains = clean_domain_set(doh_nxdomain_domains)
        if safesearch_scope is not None:
            glb, uids, dids = safesearch_scope
            self._safesearch_global = bool(glb)
            self._safesearch_users = {int(x) for x in uids}
            self._safesearch_devices = {int(x) for x in dids}

    def _client_has_safesearch(
        self, dev_id: Optional[int], usr_id: Optional[int]
    ) -> bool:
        return (
            self._safesearch_global
            or (usr_id is not None and usr_id in self._safesearch_users)
            or (dev_id is not None and dev_id in self._safesearch_devices)
        )

    async def _bind_pair(self, loop: asyncio.AbstractEventLoop, addr: str, port: int) -> bool:
        """Bind both UDP and TCP on a single explicit IPv4 or IPv6 address."""
        is_v6 = ":" in addr
        family = socket.AF_INET6 if is_v6 else socket.AF_INET
        udp_sock = socket.socket(family, socket.SOCK_DGRAM)
        tcp_sock = socket.socket(family, socket.SOCK_STREAM)
        try:
            udp_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            tcp_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if is_v6:
                udp_sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                tcp_sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            udp_sock.bind((addr, port))
            bound = int(udp_sock.getsockname()[1])
            udp_sock.setblocking(False)
            tcp_sock.bind((addr, bound))
            tcp_sock.listen(128)
            tcp_sock.setblocking(False)
            t, _ = await loop.create_datagram_endpoint(
                lambda: _UdpServerProtocol(self), sock=udp_sock)
            s = await asyncio.start_server(self._handle_tcp, sock=tcp_sock)
            self._udp_transports.append(t)
            self._tcp_servers.append(s)
            return True
        except OSError as exc:
            for sk in (udp_sock, tcp_sock):
                try:
                    sk.close()
                except OSError:
                    pass
            log.debug("scoped_dns bind %s:%d skipped: %s", addr, port, exc)
            return False

    async def start(self) -> None:
        if self._started:
            return
        loop = asyncio.get_running_loop()
        targets = list(self.listen_hosts) if self.listen_hosts else [self.host]
        if self.host in ("0.0.0.0", "::", "") and not self.listen_hosts:
            targets = ["0.0.0.0", "::"]
        bound_any = False
        port = self.port
        for addr in targets:
            if await self._bind_pair(loop, addr, port):
                bound_any = True
                port = self.bound_port
                self.port = port
        if not bound_any:
            raise OSError(f"could not bind scoped DNS listener on {targets}")
        self._started = True
        log.info("scoped DNS filter listening on %s port %d (upstream %s:%d)",
                 ",".join(targets), self.port, self.upstream[0], self.upstream[1])

    async def stop(self) -> None:
        self._started = False
        for t in self._udp_transports:
            t.close()
        self._udp_transports.clear()
        for s in self._tcp_servers:
            s.close()
        for s in self._tcp_servers:
            try:
                await s.wait_closed()
            except Exception:  # noqa: BLE001
                pass
        self._tcp_servers.clear()

    def _decide_reply(self, query: bytes, client_ip: str) -> tuple[Optional[bytes], tuple[str, int]]:
        parsed = parse_dns_query(query)
        if parsed is None:
            return None, self.upstream
        _txid, qname, qtype, _qclass, q_end = parsed
        if self.on_query is not None and qname:
            try:
                self.on_query(client_ip, qname)
            except Exception:  # noqa: BLE001
                pass
        dev_id, usr_id = self._dev_by_ip.get(client_ip, (None, None))
        status, rule, overrode_global = self._matcher.resolve(qname, dev_id, usr_id)
        if status == "blocked":
            return build_blocked_reply(query, q_end, qtype, None), self.upstream
        if status == "redirected" and rule is not None:
            return build_blocked_reply(query, q_end, qtype, getattr(rule, "target_ip", None)), self.upstream
        if self._client_has_safesearch(dev_id, usr_id):
            if host_in_domains(qname, self._doh_nxdomain_domains):
                return build_nxdomain_reply(query, q_end), self.upstream
            pinned = self._safesearch_hosts.get(qname)
            if pinned is not None:
                return build_safesearch_reply(
                    query, q_end, qtype, pinned[0], pinned[1]), self.upstream
            if status != "allowed" and host_in_domains(qname, self._doh_block_domains):
                return build_blocked_reply(query, q_end, qtype, None), self.upstream
        if overrode_global:
            return None, self.bypass_upstream
        return None, self.upstream

    async def _forward_udp(self, query: bytes, upstream: tuple[str, int], timeout: float = 3.0) -> Optional[bytes]:
        loop = asyncio.get_running_loop()
        transport = None
        try:
            proto = _UdpForwardProtocol(loop)
            transport, _ = await loop.create_datagram_endpoint(
                lambda: proto, remote_addr=upstream)
            transport.sendto(query)
            return await asyncio.wait_for(proto.future, timeout=timeout)
        except Exception:  # noqa: BLE001
            return None
        finally:
            if transport is not None:
                transport.close()

    async def _forward_tcp(self, query: bytes, upstream: tuple[str, int], timeout: float = 3.0) -> Optional[bytes]:
        writer = None
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(upstream[0], upstream[1]), timeout=timeout)
            writer.write(struct.pack("!H", len(query)) + query)
            await writer.drain()
            hdr = await asyncio.wait_for(reader.readexactly(2), timeout=timeout)
            length = struct.unpack("!H", hdr)[0]
            if length <= 0 or length > 65535:
                return None
            return await asyncio.wait_for(reader.readexactly(length), timeout=timeout)
        except Exception:  # noqa: BLE001
            return None
        finally:
            if writer is not None:
                writer.close()

    def _maybe_emit_exempt(self, query: bytes, reply: Optional[bytes]) -> None:
        """Forward resolved A/AAAA IPs for watched domains into kernel allow sets."""
        cb = self.on_exempt_ips
        domains = self._exempt_domains
        if cb is None or not domains or reply is None:
            return
        parsed = parse_dns_query(query)
        if parsed is None:
            return
        qname = parsed[1]
        if not host_in_domains(qname, domains):
            return
        ips4, ips6 = extract_dns_ips(reply)
        if not (ips4 or ips6):
            return
        try:
            cb(qname, ips4, ips6)
        except Exception:  # noqa: BLE001
            pass

    async def _handle_udp(self, transport: asyncio.DatagramTransport,
                          data: bytes, addr: tuple[Any, ...]) -> None:
        client_ip = _norm_ip(str(addr[0])) if addr else ""
        local_reply, target = self._decide_reply(data, client_ip)
        reply = local_reply if local_reply is not None else await self._forward_udp(data, target)
        if local_reply is None:
            self._maybe_emit_exempt(data, reply)
        if reply is not None:
            try:
                transport.sendto(reply, addr)
            except OSError:
                pass

    async def _handle_tcp(self, reader: asyncio.StreamReader,
                          writer: asyncio.StreamWriter) -> None:
        try:
            peer = writer.get_extra_info("peername")
            client_ip = _norm_ip(str(peer[0])) if peer else ""
            while True:
                try:
                    hdr = await asyncio.wait_for(reader.readexactly(2), timeout=5.0)
                except (asyncio.IncompleteReadError, asyncio.TimeoutError):
                    break
                length = struct.unpack("!H", hdr)[0]
                if length <= 0 or length > 65535:
                    break
                query = await asyncio.wait_for(reader.readexactly(length), timeout=5.0)
                local_reply, target = self._decide_reply(query, client_ip)
                reply = local_reply if local_reply is not None else await self._forward_tcp(query, target)
                if local_reply is None:
                    self._maybe_emit_exempt(query, reply)
                if reply is None:
                    break
                writer.write(struct.pack("!H", len(reply)) + reply)
                await writer.drain()
        except Exception:  # noqa: BLE001
            pass
        finally:
            writer.close()
