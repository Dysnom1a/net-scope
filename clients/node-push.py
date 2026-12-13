#!/usr/bin/env python3
"""Read-only vantage pusher for a Linux workstation -> net-scope hub.

Zero external dependencies (Python 3 stdlib only).
Obeys SCOPE.md: strictly read-only, no secrets collected or transmitted.
"""

from __future__ import annotations

import json
import os
import re
import socket
import subprocess
import sys
import urllib.request

HUB_URL = os.environ.get("NET_SCOPE_HUB", "http://127.0.0.1:8787/api/ingest")
VANTAGE = os.environ.get("NET_SCOPE_VANTAGE", socket.gethostname())
LAN_IF = os.environ.get("NET_SCOPE_LAN_IF", "wlo1")
PROXY_URL = os.environ.get("NET_SCOPE_LOCAL_PROXY", "http://127.0.0.1:7890")
MIHOMO_API = os.environ.get("NET_SCOPE_MIHOMO_API", "http://127.0.0.1:9090/proxies")


def run(cmd: list[str], timeout: float = 4.0) -> tuple[bool, str, str]:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
        return p.returncode == 0, (p.stdout or "").strip(), (p.stderr or "").strip()
    except Exception as exc:  # noqa: BLE001
        return False, "", str(exc)


def http_get_direct(url: str, timeout: float = 3.0) -> tuple[bool, str, str]:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(url, timeout=timeout) as r:
            return True, r.read().decode("utf-8", errors="replace"), ""
    except Exception as exc:  # noqa: BLE001
        return False, "", str(exc)


def collect() -> list[dict]:
    obs: list[dict] = []

    # 1. LAN IP
    ok, out, err = run(["ip", "-4", "-o", "addr", "show", LAN_IF])
    lan_ip = None
    if ok and out:
        m = re.search(r"inet\s+(\d+\.\d+\.\d+\.\d+)/", out)
        if m:
            lan_ip = m.group(1)
    obs.append({
        "id": f"host.{VANTAGE}.lan_ip",
        "domain": "host",
        "target": VANTAGE,
        "label": f"{VANTAGE} LAN IP",
        "ttl_seconds": 180,
        "value": lan_ip,
        "method": "push_command",
        "command": f"ip -4 -o addr show {LAN_IF}",
        "evidence_summary": lan_ip or err or f"no IPv4 on {LAN_IF}",
        "ok": bool(lan_ip),
        "error": None if lan_ip else (err or f"no IPv4 on {LAN_IF}"),
    })

    # 2. Default gateway
    ok, out, err = run(["ip", "route", "show", "default"])
    gw = None
    if ok and out:
        m = re.search(r"default via (\S+) dev (\S+)", out)
        if m:
            gw = f"{m.group(1)} ({m.group(2)})"
    obs.append({
        "id": f"network.{VANTAGE}.default_gateway",
        "domain": "network",
        "target": VANTAGE,
        "label": f"{VANTAGE} 默认网关",
        "ttl_seconds": 180,
        "value": gw,
        "method": "push_command",
        "command": "ip route show default",
        "evidence_summary": out or err or "no default route",
        "ok": bool(gw),
        "error": None if gw else (err or "no default route"),
    })

    # 3. mihomo.service state
    ok, out, err = run(["systemctl", "--user", "is-active", "mihomo.service"])
    obs.append({
        "id": f"service.{VANTAGE}.mihomo",
        "domain": "service",
        "target": VANTAGE,
        "label": f"{VANTAGE} mihomo.service",
        "ttl_seconds": 180,
        "value": out or "inactive",
        "method": "push_command",
        "command": "systemctl --user is-active mihomo.service",
        "evidence_summary": out or err or "inactive",
        "ok": ok and out == "active",
        "error": None if (ok and out == "active") else (out or err or "inactive"),
    })

    # 4. mihomo Clash API active proxy
    ok_api, body_api, err_api = http_get_direct(MIHOMO_API, timeout=2.5)
    active_proxy = None
    if ok_api and body_api:
        try:
            pdata = json.loads(body_api).get("proxies", {})
            for key in ("PROXY", "Proxy", "proxy", "GLOBAL"):
                if key in pdata and pdata[key].get("now"):
                    active_proxy = pdata[key]["now"]
                    break
        except Exception as exc:  # noqa: BLE001
            err_api = str(exc)
    obs.append({
        "id": f"service.{VANTAGE}.mihomo.active_proxy",
        "domain": "service",
        "target": VANTAGE,
        "label": f"{VANTAGE} mihomo 当前出站",
        "ttl_seconds": 180,
        "value": active_proxy,
        "method": "push_http_api",
        "command": f"GET {MIHOMO_API}",
        "evidence_summary": f"active={active_proxy}" if active_proxy else (err_api or "unavailable"),
        "ok": bool(active_proxy),
        "error": None if active_proxy else (err_api or "mihomo API unavailable"),
    })

    # 5. Proxy egress IP (enables multi-vantage corroboration with hub)
    ok_eg, out_eg, err_eg = run(
        ["curl", "-s", "--max-time", "5", "-x", PROXY_URL, "https://api.ipify.org"],
        timeout=6.5,
    )
    egress = out_eg if ok_eg and re.match(r"^\d+\.\d+\.\d+\.\d+$", out_eg) else None
    obs.append({
        "id": "network.egress.ip",
        "domain": "network",
        "target": "egress",
        "label": "代理公网出口 IP",
        "ttl_seconds": 180,
        "value": egress,
        "method": "push_http_get",
        "command": f"curl -s -x {PROXY_URL} https://api.ipify.org",
        "evidence_summary": egress or err_eg or "failed",
        "ok": bool(egress),
        "error": None if egress else (err_eg or "failed to fetch egress IP"),
    })

    return obs


def main() -> int:
    payload = {
        "vantage": VANTAGE,
        "observations": collect(),
    }
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    req = urllib.request.Request(
        HUB_URL,
        data=data,
        method="POST",
        headers={"Content-Type": "application/json"},
    )
    try:
        with opener.open(req, timeout=5.0) as resp:
            print(resp.read().decode("utf-8", errors="replace"))
            return 0
    except Exception as exc:  # noqa: BLE001
        print(f"[node-push] failed to post to {HUB_URL}: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
