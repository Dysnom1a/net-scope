"""Pure network-plane read-only probes for net-scope (Clash API + Tailscale + Connectivity).

Designed to run identically in a Docker container (Linux host or macOS OrbStack)
or natively on macOS/Linux hosts. Obeys entities/SCOPE.md: strictly read-only,
no secrets collected or transmitted.
"""

from __future__ import annotations

import http.client
import json
import os
import re
import socket
import struct
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from .models import Fact, utc_now_iso

TAILSCALE_CLI_CANDIDATES = (
    "/Applications/Tailscale.app/Contents/MacOS/Tailscale",
    "/usr/bin/tailscale",
    "/usr/local/bin/tailscale",
    "/opt/homebrew/bin/tailscale",
)


def get_clash_api_url() -> str:
    return os.environ.get("NET_SCOPE_CLASH_API", "http://127.0.0.1:9090").rstrip("/")


def get_proxy_url() -> str:
    return os.environ.get("NET_SCOPE_PROXY_URL", "http://127.0.0.1:2080").strip()


def get_host_id() -> str:
    return os.environ.get("NET_SCOPE_HOST_ID", "mac-mini").strip() or "mac-mini"


def get_tailscale_sock() -> str:
    return os.environ.get("NET_SCOPE_TAILSCALE_SOCK", "/var/run/tailscale/tailscaled.sock")


def get_tailscale_bridge() -> str:
    return os.environ.get("NET_SCOPE_TAILSCALE_BRIDGE", "").rstrip("/")


def _find_tailscale_cli() -> str | None:
    for p in TAILSCALE_CLI_CANDIDATES:
        if Path(p).exists():
            return p
    return None


def _run(cmd: list[str], timeout: float = 5.0) -> tuple[bool, str, str]:
    try:
        env = dict(os.environ)
        env.setdefault("TERM", "dumb")
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            env=env,
        )
        return proc.returncode == 0, (proc.stdout or "").strip(), (proc.stderr or "").strip()
    except subprocess.TimeoutExpired:
        return False, "", f"timeout after {timeout}s"
    except FileNotFoundError:
        return False, "", f"binary not found: {cmd[0]}"
    except Exception as exc:  # noqa: BLE001
        return False, "", str(exc)


def _http_get(url: str, timeout: float = 3.5, proxy_url: str | None = None) -> tuple[bool, int, str, str]:
    """HTTP GET either direct (bypassing env proxies) or explicitly via proxy_url."""
    if proxy_url:
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url})
        )
    else:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    req = urllib.request.Request(url, headers={"User-Agent": "net-scope/0.2"})
    try:
        with opener.open(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", errors="replace")
            return True, resp.status, body, ""
    except urllib.error.HTTPError as exc:
        return True, exc.code, "", f"HTTP {exc.code}"
    except Exception as exc:  # noqa: BLE001
        return False, 0, "", str(exc)


def _unix_http_get(sock_path: str, path: str, timeout: float = 4.0) -> tuple[bool, int, str, str]:
    """HTTP GET over a Unix domain socket (used for Linux tailscaled.sock LocalAPI)."""
    class _UnixConn(http.client.HTTPConnection):
        def connect(self) -> None:
            self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self.sock.settimeout(timeout)
            self.sock.connect(sock_path)

    conn = _UnixConn("local-tailscaled.sock", timeout=timeout)
    try:
        conn.request("GET", path, headers={"Host": "local-tailscaled.sock"})
        resp = conn.getresponse()
        body = resp.read().decode("utf-8", errors="replace")
        return True, resp.status, body, ""
    except Exception as exc:  # noqa: BLE001
        return False, 0, "", str(exc)
    finally:
        conn.close()


def _tcp_check(host: str, port: int, timeout: float = 2.0) -> tuple[bool, float, str]:
    t0 = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            ms = round((time.perf_counter() - t0) * 1000, 1)
            return True, ms, f"TCP open ({ms}ms)"
    except Exception as exc:  # noqa: BLE001
        return False, 0.0, str(exc)


def _get_or_create(
    facts: dict[str, Fact],
    *,
    fact_id: str,
    domain: str,
    target: str,
    label: str,
    ttl_seconds: int = 180,
    declared_value: Any = None,
    declared_source: str | None = None,
) -> Fact:
    if fact_id not in facts:
        facts[fact_id] = Fact(
            id=fact_id,
            domain=domain,
            target=target,
            label=label,
            ttl_seconds=ttl_seconds,
            declared_value=declared_value,
            declared_source=declared_source,
        )
    return facts[fact_id]


def probe_proxy_plane(
    facts: dict[str, Fact],
    scope_targets: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    """Probe the proxy data plane purely via Clash API + proxy egress (sing-box / mihomo)."""
    host_id = get_host_id()
    clash_api = get_clash_api_url()
    proxy_url = get_proxy_url()

    meta: dict[str, Any] = {
        "host_id": host_id,
        "lan_ip": None,
        "gateway": None,
        "default_if": None,
        "dns_servers": [],
        "dns_guard_ok": None,
        "fakeip_ok": None,
        "singbox_running": False,
        "proxy_core_version": None,
        "singbox_config": {"clash_api": clash_api},
        "singbox_proxies": {},
        "selector_group": "proxy",
        "active_proxy": None,
        "egress_ip": None,
    }

    # 1. Clash API /version
    ok_v, code_v, body_v, err_v = _http_get(f"{clash_api}/version", timeout=3.0)
    if ok_v and code_v == 200 and body_v:
        try:
            vjson = json.loads(body_v)
            meta["proxy_core_version"] = vjson.get("version") or "online"
            meta["singbox_running"] = True
        except Exception:  # noqa: BLE001
            meta["singbox_running"] = True

    # 2. Clash API /proxies
    proxies_url = f"{clash_api}/proxies"
    ok_api, code_api, body_api, err_api = _http_get(proxies_url, timeout=3.0)
    if ok_api and code_api == 200 and body_api:
        try:
            pdata = json.loads(body_api).get("proxies", {})
            # Auto-detect primary Selector group (sing-box uses "proxy", mihomo often uses "PROXY" or "Proxy")
            sel_group = next(
                (k for k in ("proxy", "PROXY", "Proxy") if k in pdata and pdata[k].get("type") == "Selector"),
                None,
            )
            if not sel_group:
                sel_group = next((k for k, v in pdata.items() if v.get("type") == "Selector"), "proxy")
            meta["selector_group"] = sel_group
            selector_all = set((pdata.get(sel_group) or {}).get("all") or [])

            summary_proxies: dict[str, Any] = {}
            for k, v in pdata.items():
                ptype = v.get("type")
                if (
                    k == sel_group
                    or k in selector_all
                    or k == "auto"
                    or ptype in ("Selector", "URLTest", "Hysteria2", "VLESS", "Direct", "Shadowsocks", "Trojan", "AnyTLS", "TUIC", "WireGuard")
                ):
                    hist = v.get("history") or []
                    delay = hist[-1].get("delay") if hist else None
                    summary_proxies[k] = {
                        "type": ptype,
                        "now": v.get("now"),
                        "delay_ms": delay,
                        "all": v.get("all"),
                    }
            # Normalize primary selector under "proxy" key for UI compatibility while preserving original name
            if sel_group != "proxy" and sel_group in summary_proxies and "proxy" not in summary_proxies:
                summary_proxies["proxy"] = summary_proxies[sel_group]

            meta["singbox_proxies"] = summary_proxies
            meta["singbox_running"] = True
            active = (summary_proxies.get(sel_group) or {}).get("now")
            meta["active_proxy"] = active
            active_delay = (summary_proxies.get(active) or {}).get("delay_ms") if active else None

            f = _get_or_create(
                facts,
                fact_id=f"service.{host_id}.proxy.active",
                domain="service",
                target=host_id,
                label="当前生效代理出站",
                ttl_seconds=120,
            )
            f.add_observation(
                vantage=host_id,
                value=f"{active} ({active_delay}ms)" if active_delay else active,
                method="clash_api",
                command=f"GET {proxies_url}",
                evidence_summary=f"core={meta['proxy_core_version']} {sel_group}={active} delay={active_delay}ms",
                ok=bool(active),
                error=None if active else "no active selector outbound",
            )

            f_api = _get_or_create(
                facts,
                fact_id=f"service.{host_id}.clash_api",
                domain="service",
                target=host_id,
                label="Clash API 控制面",
                ttl_seconds=120,
            )
            f_api.add_observation(
                vantage=host_id,
                value=f"{meta['proxy_core_version'] or 'online'} ({len(summary_proxies)} entries)",
                method="clash_api",
                command=f"GET {proxies_url}",
                evidence_summary=f"HTTP 200, {len(summary_proxies)} proxy entries",
                ok=True,
            )
        except Exception as exc:  # noqa: BLE001
            err_api = str(exc)
            ok_api = False

    if not ok_api or code_api != 200:
        f_api = _get_or_create(
            facts,
            fact_id=f"service.{host_id}.clash_api",
            domain="service",
            target=host_id,
            label="Clash API 控制面",
            ttl_seconds=120,
        )
        f_api.add_observation(
            vantage=host_id,
            value=None,
            method="clash_api",
            command=f"GET {proxies_url}",
            evidence_summary=err_api or f"HTTP {code_api}",
            ok=False,
            error=err_api or f"HTTP {code_api}",
        )

    # 3. Mixed proxy port TCP check
    if proxy_url:
        parsed_p = urllib.parse.urlparse(proxy_url)
        p_host = parsed_p.hostname or "127.0.0.1"
        p_port = parsed_p.port or 2080
        ok_p, ms_p, msg_p = _tcp_check(p_host, p_port, timeout=2.0)
        f_m = _get_or_create(
            facts,
            fact_id=f"service.{host_id}.proxy.mixed",
            domain="service",
            target=host_id,
            label=f"代理入口 ({p_host}:{p_port})",
            ttl_seconds=120,
        )
        f_m.add_observation(
            vantage=host_id,
            value=f"listening ({ms_p}ms)" if ok_p else "unreachable",
            method="tcp_connect",
            command=f"tcp://{p_host}:{p_port}",
            evidence_summary=msg_p,
            ok=ok_p,
            error=None if ok_p else msg_p,
        )

    # 4. Real Public Egress IP (through configured proxy_url if present, else direct)
    ok_eg, code_eg, body_eg, err_eg = _http_get(
        "https://api.ipify.org",
        timeout=5.5,
        proxy_url=proxy_url or None,
    )
    egress_ip = body_eg.strip() if ok_eg and code_eg == 200 and re.match(r"^\d+\.\d+\.\d+\.\d+$", body_eg.strip()) else None
    meta["egress_ip"] = egress_ip
    f_eg = _get_or_create(
        facts,
        fact_id="network.egress.ip",
        domain="network",
        target="egress",
        label="代理公网出口 IP",
        ttl_seconds=180,
    )
    f_eg.add_observation(
        vantage=host_id,
        value=egress_ip,
        method="http_egress",
        command=f"GET https://api.ipify.org via {proxy_url or 'direct'}",
        evidence_summary=egress_ip or err_eg or f"HTTP {code_eg}",
        ok=bool(egress_ip),
        error=None if egress_ip else (err_eg or f"HTTP {code_eg}"),
    )

    return meta


def _fetch_tailscale_raw() -> tuple[str, dict[str, Any] | None, dict[str, Any], dict[str, Any], str]:
    """Fetch Tailscale status via http_bridge -> unix_sock -> cli (auto-selected)."""
    bridge = get_tailscale_bridge()
    if bridge:
        ok, code, body, err = _http_get(bridge, timeout=5.0)
        if ok and code == 200 and body:
            try:
                payload = json.loads(body)
                return "http_bridge", payload.get("status"), payload.get("netcheck") or {}, payload.get("host_net") or {}, ""
            except Exception as exc:  # noqa: BLE001
                return "http_bridge", None, {}, {}, f"bridge json error: {exc}"
        return "http_bridge", None, {}, {}, err or f"bridge HTTP {code}"

    sock = get_tailscale_sock()
    if Path(sock).exists():
        ok, code, body, err = _unix_http_get(sock, "/localapi/v0/status", timeout=4.0)
        if ok and code == 200 and body:
            try:
                return "unix_sock", json.loads(body), {}, {}, ""
            except Exception as exc:  # noqa: BLE001
                return "unix_sock", None, {}, {}, str(exc)
        return "unix_sock", None, {}, {}, err or f"localapi HTTP {code}"

    cli = _find_tailscale_cli()
    if cli:
        ok, out, err = _run([cli, "status", "--json"], timeout=6.0)
        if ok and out:
            try:
                return "cli", json.loads(out), {}, {}, ""
            except Exception as exc:  # noqa: BLE001
                return "cli", None, {}, {}, str(exc)
        return "cli", None, {}, {}, err or "tailscale status failed"

    return "none", None, {}, {}, "no Tailscale socket, bridge, or CLI available"


def _dns_query_a(domain: str, server: str = "127.0.0.1", port: int = 53, timeout: float = 1.5) -> str | None:
    """Minimal pure-Python UDP DNS A-record query (zero external binaries)."""
    try:
        txid = os.urandom(2)
        qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in domain.strip(".").split(".")) + b"\x00"
        packet = txid + b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + qname + b"\x00\x01\x00\x01"
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(timeout)
            s.sendto(packet, (server, port))
            resp, _ = s.recvfrom(512)
        if len(resp) < 12 or resp[:2] != txid:
            return None
        qdcount, ancount = struct.unpack("!HH", resp[4:8])
        if ancount < 1:
            return None
        idx = 12
        for _ in range(qdcount):
            while idx < len(resp):
                length = resp[idx]
                if length == 0:
                    idx += 1
                    break
                if (length & 0xC0) == 0xC0:
                    idx += 2
                    break
                idx += 1 + length
            idx += 4
        for _ in range(ancount):
            if idx >= len(resp):
                break
            if (resp[idx] & 0xC0) == 0xC0:
                idx += 2
            else:
                while idx < len(resp) and resp[idx] != 0:
                    idx += 1 + resp[idx]
                idx += 1
            if idx + 10 > len(resp):
                break
            rtype, rclass, _ttl, rdlen = struct.unpack("!HHIH", resp[idx:idx + 10])
            idx += 10
            if rtype == 1 and rclass == 1 and rdlen == 4 and idx + 4 <= len(resp):
                return socket.inet_ntoa(resp[idx:idx + 4])
            idx += rdlen
    except Exception:  # noqa: BLE001
        return None
    return None


def _probe_linux_host_net() -> dict[str, Any]:
    """Read host LAN IP, default gateway, DNS, and FakeIP natively on Linux (--network host)."""
    route_file = Path("/proc/net/route")
    if not route_file.exists():
        return {}

    gateway: str | None = None
    default_if: str | None = None
    best_metric: int | None = None
    try:
        for line in route_file.read_text(encoding="utf-8", errors="replace").splitlines()[1:]:
            parts = line.split()
            if len(parts) < 8:
                continue
            iface, dest, gw_hex, flags_hex, _, _, metric_s = parts[:7]
            if dest != "00000000":
                continue
            flags = int(flags_hex, 16)
            if not (flags & 0x2):  # RTF_GATEWAY
                continue
            metric = int(metric_s)
            if best_metric is None or metric < best_metric:
                best_metric = metric
                default_if = iface
                gateway = socket.inet_ntoa(struct.pack("<L", int(gw_hex, 16)))
    except Exception:  # noqa: BLE001
        pass

    lan_ip: str | None = None
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect((gateway or "1.1.1.1", 80))
            ip = s.getsockname()[0]
            if ip and not ip.startswith("127."):
                lan_ip = ip
    except Exception:  # noqa: BLE001
        pass

    dns_servers: list[str] = []
    resolv = Path("/etc/resolv.conf")
    if resolv.exists():
        try:
            for line in resolv.read_text(encoding="utf-8", errors="replace").splitlines():
                line = line.strip()
                if line.startswith("nameserver"):
                    parts = line.split()
                    if len(parts) >= 2:
                        dns_servers.append(parts[1])
        except Exception:  # noqa: BLE001
            pass

    dns_guard_ok = any(d in ("127.0.0.1", "::1") for d in dns_servers)
    fakeip_resolved = _dns_query_a("www.google.com", "127.0.0.1", 53, timeout=1.5)
    if not fakeip_resolved and dns_servers:
        fakeip_resolved = _dns_query_a("www.google.com", dns_servers[0], 53, timeout=1.5)
    fakeip_ok = bool(fakeip_resolved and (fakeip_resolved.startswith("198.18.") or fakeip_resolved.startswith("198.19.")))

    if not any((lan_ip, gateway, dns_servers, fakeip_resolved)):
        return {}
    return {
        "lan_ip": lan_ip,
        "gateway": gateway,
        "default_if": default_if,
        "dns_servers": dns_servers,
        "dns_guard_ok": dns_guard_ok,
        "fakeip_resolved": fakeip_resolved,
        "fakeip_ok": fakeip_ok,
    }


def probe_tailscale_plane(
    facts: dict[str, Fact],
    scope_targets: dict[str, dict[str, Any]],
    proxy_meta: dict[str, Any],
    last_netcheck: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Collect Tailnet peer states + optional host network metadata (vantage: tailscale)."""
    host_id = get_host_id()
    ts_meta: dict[str, Any] = {
        "adapter": "none",
        "self": None,
        "peers": [],
        "unscoped_peers": [],
        "netcheck": last_netcheck or {},
    }

    adapter, data, bridge_nc, host_net, err = _fetch_tailscale_raw()
    ts_meta["adapter"] = adapter

    # Merge host_net (LAN IP, gateway, DNS Guard, FakeIP) from host bridge or native Linux procfs
    if not host_net:
        host_net = _probe_linux_host_net()
    host_net_method = "host_bridge" if adapter == "http_bridge" else "linux_proc"
    if host_net:
        proxy_meta["lan_ip"] = host_net.get("lan_ip")
        proxy_meta["gateway"] = host_net.get("gateway")
        proxy_meta["default_if"] = host_net.get("default_if")
        proxy_meta["dns_servers"] = host_net.get("dns_servers") or []
        proxy_meta["dns_guard_ok"] = host_net.get("dns_guard_ok")
        proxy_meta["fakeip_ok"] = host_net.get("fakeip_ok")

        host_decl = scope_targets.get(host_id, {})
        if host_net.get("lan_ip"):
            f_lan = _get_or_create(
                facts,
                fact_id=f"host.{host_id}.lan_ip",
                domain="host",
                target=host_id,
                label=f"{host_id} LAN IP",
                ttl_seconds=180,
                declared_value=host_decl.get("lan"),
                declared_source="scope.yaml" if host_decl.get("lan") else None,
            )
            f_lan.add_observation(
                vantage=host_id,
                value=host_net["lan_ip"],
                method=host_net_method,
                command=f"{host_net_method}: lan_ip",
                evidence_summary=f"lan={host_net['lan_ip']} gw={host_net.get('gateway')}",
                ok=True,
            )
        if host_net.get("gateway"):
            f_gw = _get_or_create(
                facts,
                fact_id=f"network.{host_id}.default_gateway",
                domain="network",
                target=host_id,
                label=f"{host_id} 默认网关",
                ttl_seconds=180,
            )
            f_gw.add_observation(
                vantage=host_id,
                value=f"{host_net['gateway']} ({host_net.get('default_if') or 'lan'})",
                method=host_net_method,
                command=f"{host_net_method}: default_gateway",
                evidence_summary=f"gateway={host_net['gateway']}",
                ok=True,
            )
        if "dns_guard_ok" in host_net:
            f_dns = _get_or_create(
                facts,
                fact_id=f"network.{host_id}.dns",
                domain="network",
                target=host_id,
                label=f"{host_id} 系统 DNS",
                ttl_seconds=120,
            )
            ds = host_net.get("dns_servers") or []
            f_dns.add_observation(
                vantage=host_id,
                value=", ".join(ds) if ds else "DHCP (未静态指向本机)",
                method=host_net_method,
                command=f"{host_net_method}: dns",
                evidence_summary=f"dns={ds} guard_ok={host_net.get('dns_guard_ok')}",
                ok=True,
            )
        if host_net.get("fakeip_resolved"):
            f_fp = _get_or_create(
                facts,
                fact_id=f"network.{host_id}.fakeip_dns",
                domain="network",
                target=host_id,
                label="FakeIP DNS 解析 (www.google.com)",
                ttl_seconds=120,
            )
            ok_fp = bool(host_net.get("fakeip_ok"))
            f_fp.add_observation(
                vantage=host_id,
                value=f"{host_net['fakeip_resolved']} ({'FakeIP 正常' if ok_fp else '非 FakeIP'})",
                method=host_net_method,
                command=f"{host_net_method}: fakeip_dns",
                evidence_summary=f"www.google.com -> {host_net['fakeip_resolved']}",
                ok=True,
            )

    if not data:
        f = _get_or_create(
            facts,
            fact_id="service.tailscale.daemon",
            domain="service",
            target=host_id,
            label="Tailscale 控制面连接",
            ttl_seconds=120,
        )
        f.add_observation(
            vantage="tailscale",
            value=None,
            method=adapter,
            command=f"tailscale:{adapter}",
            evidence_summary=err or "unavailable",
            ok=False,
            error=err or "tailscale status unavailable",
        )
        return ts_meta

    self_info = data.get("Self") or {}
    self_ips = self_info.get("TailscaleIPs") or []
    ts_meta["self"] = {
        "hostname": self_info.get("HostName"),
        "tailscale_ip": self_ips[0] if self_ips else None,
        "online": self_info.get("Online", True),
        "exit_node_option": bool(self_info.get("ExitNodeOption")),
    }

    ip_to_scope = {str(t["tailscale"]): t for t in scope_targets.values() if t.get("tailscale")}
    peers_list: list[dict[str, Any]] = []
    unscoped: list[dict[str, Any]] = []

    for peer in (data.get("Peer") or {}).values():
        ips = peer.get("TailscaleIPs") or []
        ip4 = ips[0] if ips else ""
        matched_scope = ip_to_scope.get(ip4)
        peer_id = matched_scope["id"] if matched_scope else (peer.get("HostName") or ip4)
        cur_addr = peer.get("CurAddr") or ""
        relay = peer.get("Relay") or ""
        online = bool(peer.get("Online"))
        exit_opt = bool(peer.get("ExitNodeOption"))

        peer_obj = {
            "id": peer_id,
            "hostname": peer.get("HostName"),
            "dns_name": (peer.get("DNSName") or "").rstrip("."),
            "tailscale_ip": ip4,
            "os": peer.get("OS"),
            "online": online,
            "cur_addr": cur_addr,
            "relay": relay,
            "exit_node_option": exit_opt,
            "last_seen": peer.get("LastSeen"),
            "in_scope": bool(matched_scope),
            "may_probe": bool(matched_scope.get("may_probe")) if matched_scope else False,
        }
        peers_list.append(peer_obj)
        if not matched_scope:
            unscoped.append(peer_obj)

        if matched_scope or exit_opt:
            f = _get_or_create(
                facts,
                fact_id=f"host.{peer_id}.tailnet_online",
                domain="host",
                target=peer_id,
                label=f"{peer_id} Tailnet 在线状态",
                ttl_seconds=120,
            )
            conn_info = f"direct {cur_addr}" if cur_addr else (f"relay {relay}" if relay else "idle")
            f.add_observation(
                vantage="tailscale",
                value="online" if online else "offline",
                method=f"tailscale_{adapter}",
                command=f"tailscale:{adapter} status",
                evidence_summary=f"ip={ip4} online={online} {conn_info}" + (" [ExitNode]" if exit_opt else ""),
                ok=True,
            )
            if matched_scope and matched_scope.get("lan") and cur_addr.startswith("192.168."):
                observed_lan = cur_addr.split(":")[0]
                f_lan = _get_or_create(
                    facts,
                    fact_id=f"host.{peer_id}.lan_ip",
                    domain="host",
                    target=peer_id,
                    label=f"{peer_id} LAN IP",
                    ttl_seconds=180,
                    declared_value=matched_scope.get("lan"),
                    declared_source="scope.yaml",
                )
                f_lan.add_observation(
                    vantage="tailscale",
                    value=observed_lan,
                    method=f"tailscale_{adapter}",
                    command="tailscale status (CurAddr)",
                    evidence_summary=f"CurAddr={cur_addr}",
                    ok=True,
                )

    ts_meta["peers"] = sorted(peers_list, key=lambda p: (not p["in_scope"], not p["online"], p["id"]))
    ts_meta["unscoped_peers"] = unscoped

    if bridge_nc and bridge_nc.get("ok"):
        ts_meta["netcheck"] = bridge_nc
    elif adapter == "cli":
        now = time.time()
        if now - (last_netcheck or {}).get("checked_at", 0) > 300:
            cli = _find_tailscale_cli()
            if cli:
                ok_nc, out_nc, err_nc = _run([cli, "netcheck"], timeout=8.0)
                if ok_nc and out_nc:
                    derp_m = re.search(r"Nearest DERP:\s*(.+)", out_nc)
                    ts_meta["netcheck"] = {
                        "checked_at": now,
                        "checked_at_iso": utc_now_iso(),
                        "ipv6": "IPv6: yes" in out_nc,
                        "upnp": "UPnP: true" in out_nc,
                        "nearest_derp": derp_m.group(1).strip() if derp_m else None,
                        "ok": True,
                    }

    nc = ts_meta["netcheck"]
    if nc.get("ok"):
        f_nc = _get_or_create(
            facts,
            fact_id="network.tailscale.netcheck",
            domain="network",
            target=host_id,
            label="Tailscale NAT / IPv6 打洞条件",
            ttl_seconds=360,
        )
        f_nc.add_observation(
            vantage="tailscale",
            value=f"IPv6={'yes' if nc.get('ipv6') else 'no'}, UPnP={'yes' if nc.get('upnp') else 'no'}, DERP={nc.get('nearest_derp')}",
            method=f"tailscale_{adapter}",
            command="Tailscale netcheck",
            evidence_summary=f"ipv6={nc.get('ipv6')} upnp={nc.get('upnp')} derp={nc.get('nearest_derp')}",
            ok=True,
            observed_at=nc.get("checked_at"),
        )

    return ts_meta


def probe_connectivity(
    facts: dict[str, Fact],
    scope_targets: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    """Probe network reachability for may_probe=true targets (TCP + optional Tailscale ping)."""
    host_id = get_host_id()
    remote_meta: dict[str, Any] = {}
    cli = _find_tailscale_cli()

    for tid, target in scope_targets.items():
        if tid == host_id or not target.get("may_probe"):
            continue
        ts_ip = target.get("tailscale")
        pub_ip = target.get("public_ip")
        rm: dict[str, Any] = {"id": tid, "tailscale_ip": ts_ip, "ping_ms": None, "ping_via": None}

        if ts_ip and cli:
            ok_p, out_p, err_p = _run([cli, "ping", "-c", "1", "--timeout", "2s", str(ts_ip)], timeout=4.0)
            rtt = None
            via = None
            if ok_p and out_p:
                m_rtt = re.search(r"in\s+([\d.]+)(ms|s)", out_p)
                if m_rtt:
                    val = float(m_rtt.group(1))
                    rtt = round(val * 1000 if m_rtt.group(2) == "s" else val, 1)
                m_via = re.search(r"via\s+([^,\s]+)", out_p)
                if m_via:
                    via = m_via.group(1).strip()
            rm["ping_ms"] = rtt
            rm["ping_via"] = via
            f_p = _get_or_create(
                facts,
                fact_id=f"network.{tid}.tailscale_ping",
                domain="network",
                target=tid,
                label=f"{host_id} → {tid} Tailscale 连通与延迟",
                ttl_seconds=180,
            )
            f_p.add_observation(
                vantage=host_id,
                value=f"{rtt}ms ({via})" if rtt is not None else None,
                method="tailscale_ping",
                command=f"tailscale ping -c 1 {ts_ip}",
                evidence_summary=out_p or err_p or "no reply",
                ok=rtt is not None,
                error=None if rtt is not None else (err_p or out_p or "no reply"),
            )

        if pub_ip:
            pub_port = int(target.get("public_port") or 443)
            ok_t, ms_t, msg_t = _tcp_check(str(pub_ip), pub_port, timeout=2.5)
            f_t = _get_or_create(
                facts,
                fact_id=f"network.{tid}.public_{pub_port}",
                domain="network",
                target=tid,
                label=f"{tid} 公网 {pub_port}/tcp ({pub_ip})",
                ttl_seconds=180,
            )
            f_t.add_observation(
                vantage=host_id,
                value=f"open ({ms_t}ms)" if ok_t else "closed/timeout",
                method="tcp_connect",
                command=f"tcp://{pub_ip}:{pub_port}",
                evidence_summary=msg_t,
                ok=ok_t,
                error=None if ok_t else msg_t,
            )

        remote_meta[tid] = rm

    return remote_meta


def build_topology_graph(
    proxy_meta: dict[str, Any],
    ts_meta: dict[str, Any],
    remote_meta: dict[str, Any],
    evaluated_facts: list[dict[str, Any]],
) -> dict[str, Any]:
    """Build dynamic network topology graph purely from runtime observations."""
    host_id = get_host_id()
    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []

    gw = proxy_meta.get("gateway") or "LAN Gateway"
    lan_ip = proxy_meta.get("lan_ip") or "host"
    egress = proxy_meta.get("egress_ip") or "unknown"
    active_proxy = proxy_meta.get("active_proxy") or "unknown"
    proxies = proxy_meta.get("singbox_proxies") or {}
    active_info = proxies.get(active_proxy) or {}
    ob_proto = active_info.get("type") or "proxy"
    ts_self = ts_meta.get("self") or {}

    nodes.append({
        "id": "router",
        "label": "主路由 / 网关",
        "sub": gw,
        "role": "gateway",
        "status": "observed" if proxy_meta.get("gateway") else "unknown",
        "layer": 0,
    })

    nodes.append({
        "id": host_id,
        "label": host_id,
        "sub": f"{lan_ip} · {ts_self.get('tailscale_ip') or '—'}",
        "role": "proxy_host",
        "status": "observed" if proxy_meta.get("singbox_running") else "disputed",
        "dns_guard_ok": proxy_meta.get("dns_guard_ok"),
        "fakeip_ok": proxy_meta.get("fakeip_ok"),
        "layer": 1,
    })

    vps_id = "upstream-proxy"
    delay_ms = active_info.get("delay_ms")
    nodes.append({
        "id": vps_id,
        "label": active_proxy,
        "sub": f"{ob_proto}" + (f" · {delay_ms}ms" if delay_ms else ""),
        "role": "vps",
        "status": "observed" if proxy_meta.get("singbox_running") and active_proxy != "unknown" else "unknown",
        "rtt_ms": delay_ms,
        "layer": 2,
    })

    egress_fact = next((f for f in evaluated_facts if f["id"] == "network.egress.ip"), None)
    nodes.append({
        "id": "egress",
        "label": "公网出口",
        "sub": egress,
        "role": "egress",
        "status": egress_fact["status"] if egress_fact else "unknown",
        "layer": 3,
    })

    edges.append({
        "from": "router",
        "to": host_id,
        "label": f"LAN ({proxy_meta.get('default_if') or 'local'})",
        "kind": "lan",
        "active": bool(proxy_meta.get("gateway") or proxy_meta.get("singbox_running")),
    })
    edges.append({
        "from": host_id,
        "to": vps_id,
        "label": f"{active_proxy} ({ob_proto})",
        "kind": "proxy",
        "active": bool(proxy_meta.get("singbox_running")),
    })
    edges.append({
        "from": vps_id,
        "to": "egress",
        "label": "Internet",
        "kind": "egress",
        "active": egress != "unknown",
    })

    for peer in ts_meta.get("peers", []):
        pid = peer["id"]
        if not peer["in_scope"] and not peer.get("exit_node_option"):
            continue
        rm = remote_meta.get(pid) or {}
        nodes.append({
            "id": pid,
            "label": peer.get("hostname") or pid,
            "sub": peer["tailscale_ip"] + (f" · {peer['cur_addr'].split(':')[0]}" if peer.get("cur_addr") else ""),
            "role": "exit_node" if peer.get("exit_node_option") else "peer",
            "status": "observed" if peer["online"] else "unknown",
            "online": peer["online"],
            "may_probe": peer["may_probe"],
            "rtt_ms": rm.get("ping_ms"),
            "layer": 1 if peer.get("exit_node_option") else 0,
        })
        if peer.get("exit_node_option"):
            edges.append({
                "from": host_id,
                "to": pid,
                "label": "Exit Node",
                "kind": "tailscale",
                "active": peer["online"],
            })
        else:
            edges.append({
                "from": pid,
                "to": host_id,
                "label": f"Tailnet ({rm['ping_ms']}ms)" if rm.get("ping_ms") else ("Tailnet online" if peer["online"] else "offline"),
                "kind": "tailscale",
                "active": peer["online"],
            })

    return {"nodes": nodes, "edges": edges}
