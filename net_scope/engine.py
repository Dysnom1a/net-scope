"""Fact Engine: schedules read-only network probes and maintains the live SSOT snapshot."""

from __future__ import annotations

import json
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from .models import Fact, utc_now_iso
from .probes import (
    build_topology_graph,
    get_clash_api_url,
    probe_connectivity,
    probe_proxy_plane,
    probe_tailscale_plane,
)
from .scope_loader import DEFAULT_SCOPE_PATH, load_scope


class FactEngine:
    def __init__(
        self,
        scope_path: Path = DEFAULT_SCOPE_PATH,
        poll_interval: int = 60,
    ) -> None:
        self.scope_path = scope_path
        self.poll_interval = poll_interval
        self._lock = threading.RLock()
        self._probe_lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

        self._facts: dict[str, Fact] = {}
        self._ingested: dict[str, list[dict[str, Any]]] = {}
        self._vantage_heartbeats: dict[str, str] = {}
        self._scope: dict[str, Any] = load_scope(scope_path)
        self._mac_meta: dict[str, Any] = {}
        self._ts_meta: dict[str, Any] = {}
        self._remote_meta: dict[str, Any] = {}
        self._last_probe_at: float | None = None
        self._last_probe_iso: str | None = None
        self._last_probe_duration_ms: int = 0
        self._probe_count: int = 0
        self._probing: bool = False

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._thread = threading.Thread(target=self._loop, name="net-scope-poller", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()

    def _loop(self) -> None:
        while not self._stop_event.is_set():
            self.run_probe_cycle()
            self._stop_event.wait(self.poll_interval)

    def run_probe_cycle(self) -> dict[str, Any]:
        with self._probe_lock:
            t0 = time.perf_counter()
            with self._lock:
                self._probing = True
                prev_netcheck = (self._ts_meta or {}).get("netcheck")

            scope = load_scope(self.scope_path)
            scope_targets = {t["id"]: t for t in scope.get("targets", [])}

            cycle_facts: dict[str, Fact] = {}
            proxy_meta = probe_proxy_plane(cycle_facts, scope_targets)
            ts_meta = probe_tailscale_plane(cycle_facts, scope_targets, proxy_meta, last_netcheck=prev_netcheck)
            remote_meta = probe_connectivity(cycle_facts, scope_targets)

            duration_ms = int((time.perf_counter() - t0) * 1000)
            now = time.time()
            now_iso = utc_now_iso()

            with self._lock:
                self._scope = scope
                self._merge_ingested_locked(cycle_facts)
                self._facts = cycle_facts
                self._mac_meta = proxy_meta
                self._ts_meta = ts_meta
                self._remote_meta = remote_meta
                self._last_probe_at = now
                self._last_probe_iso = now_iso
                self._last_probe_duration_ms = duration_ms
                self._probe_count += 1
                self._probing = False

            return self.get_snapshot()

    def _merge_ingested_locked(self, target_facts: dict[str, Fact]) -> None:
        for fid, entries in self._ingested.items():
            for item in entries:
                if fid not in target_facts:
                    target_facts[fid] = Fact(
                        id=fid,
                        domain=item["domain"],
                        target=item["target"],
                        label=item["label"],
                        ttl_seconds=item.get("ttl_seconds", 180),
                    )
                target_facts[fid].add_observation(
                    vantage=item["vantage"],
                    value=item["value"],
                    method=item.get("method", "push_ingest"),
                    command=item.get("command", "POST /api/ingest"),
                    evidence_summary=str(item.get("evidence_summary", "")),
                    ok=bool(item.get("ok", True)),
                    error=item.get("error"),
                    observed_at=item["observed_at"],
                )

    def ingest_observations(self, payload: dict[str, Any]) -> tuple[bool, dict[str, Any]]:
        """Accept read-only observations pushed by an authorized vantage (may_record=true)."""
        vantage = str(payload.get("vantage") or "").strip()
        observations = payload.get("observations")
        if not vantage or not isinstance(observations, list):
            return False, {"error": "vantage (str) and observations (list) are required"}

        with self._lock:
            scope = load_scope(self.scope_path)
            self._scope = scope
            allowed_vantages = {
                t["id"] for t in scope.get("targets", []) if t.get("may_record")
            }
            matched = vantage in allowed_vantages or any(
                tid.startswith(f"{vantage}-") for tid in allowed_vantages
            )
            if not matched:
                return False, {
                    "error": f"vantage '{vantage}' is not authorized (may_record=true required in scope.yaml)",
                    "allowed": sorted(allowed_vantages),
                }

            now = time.time()
            accepted = 0
            for raw in observations:
                if not isinstance(raw, dict):
                    continue
                fid = str(raw.get("id") or "").strip()
                if not fid:
                    continue
                domain = str(raw.get("domain") or "network")
                if domain not in ("network", "host", "service", "capability"):
                    continue
                entry = {
                    "id": fid,
                    "domain": domain,
                    "target": str(raw.get("target") or vantage),
                    "label": str(raw.get("label") or fid),
                    "ttl_seconds": int(raw.get("ttl_seconds") or 180),
                    "vantage": vantage,
                    "value": raw.get("value"),
                    "method": str(raw.get("method") or "push_ingest"),
                    "command": str(raw.get("command") or "remote-agent"),
                    "evidence_summary": str(raw.get("evidence_summary") or raw.get("value") or ""),
                    "ok": bool(raw.get("ok", True)),
                    "error": raw.get("error"),
                    "observed_at": float(raw.get("observed_at") or now),
                }
                existing = self._ingested.setdefault(fid, [])
                existing = [e for e in existing if e["vantage"] != vantage]
                existing.append(entry)
                self._ingested[fid] = existing
                accepted += 1

            self._vantage_heartbeats[vantage] = utc_now_iso()
            self._merge_ingested_locked(self._facts)

        snap = self.get_snapshot()
        return True, {
            "ok": True,
            "vantage": vantage,
            "accepted": accepted,
            "summary": snap["summary"],
        }

    def select_singbox_proxy(self, name: str, group: str = "") -> tuple[bool, dict[str, Any]]:
        """Switch active outbound in Clash API selector (sing-box / mihomo)."""
        name = (name or "").strip()
        if not name:
            return False, {"error": "name is required"}

        with self._lock:
            default_group = self._mac_meta.get("selector_group") or "proxy"
            target_group = (group or default_group).strip()
            proxies = self._mac_meta.get("singbox_proxies") or {}
            grp = proxies.get(target_group) or proxies.get("proxy") or {}
            allowed = grp.get("all") or []
            if allowed and name not in allowed:
                return False, {"error": f"'{name}' is not in selector '{target_group}'", "allowed": allowed}

        base = get_clash_api_url()
        url = f"{base}/proxies/{urllib.parse.quote(target_group, safe='')}"
        data = json.dumps({"name": name}).encode("utf-8")
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        req = urllib.request.Request(
            url,
            data=data,
            method="PUT",
            headers={"Content-Type": "application/json"},
        )
        try:
            with opener.open(req, timeout=3.0) as resp:
                if resp.status not in (200, 204):
                    return False, {"error": f"Clash API returned HTTP {resp.status}"}
        except urllib.error.HTTPError as exc:
            return False, {"error": f"Clash API HTTP {exc.code}: {exc.read().decode('utf-8', errors='replace')[:160]}"}
        except Exception as exc:  # noqa: BLE001
            return False, {"error": str(exc)}

        snap = self.run_probe_cycle()
        return True, snap

    def test_singbox_delays(self, group: str = "") -> dict[str, Any]:
        """Trigger Clash API delay test for candidates in selector group."""
        base = get_clash_api_url()
        with self._lock:
            default_group = self._mac_meta.get("selector_group") or "proxy"
            target_group = (group or default_group).strip()
            proxies = self._mac_meta.get("singbox_proxies") or {}
            candidates = (proxies.get(target_group) or proxies.get("proxy") or {}).get("all") or []

        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        results: dict[str, Any] = {}
        for name in candidates:
            if name.lower() in ("direct", "auto", "reject"):
                continue
            q = urllib.parse.urlencode({"timeout": "4000", "url": "https://www.gstatic.com/generate_204"})
            url = f"{base}/proxies/{urllib.parse.quote(name, safe='')}/delay?{q}"
            try:
                with opener.open(url, timeout=5.0) as resp:
                    body = json.loads(resp.read().decode("utf-8", errors="replace"))
                    results[name] = body.get("delay")
            except Exception:  # noqa: BLE001
                results[name] = None

        snap = self.run_probe_cycle()
        return {"ok": True, "delays": results, "snapshot": snap}

    def get_snapshot(self) -> dict[str, Any]:
        with self._lock:
            now = time.time()
            evaluated = [f.evaluate(now=now) for f in self._facts.values()]
            evaluated.sort(key=lambda x: (x["domain"], x["target"], x["id"]))

            status_counts: dict[str, int] = {
                "corroborated": 0,
                "observed": 0,
                "stale": 0,
                "disputed": 0,
                "unknown": 0,
                "asserted": 0,
            }
            drifts: list[dict[str, Any]] = []
            for item in evaluated:
                st = item["status"]
                status_counts[st] = status_counts.get(st, 0) + 1
                if item.get("drift"):
                    drifts.append({
                        "fact_id": item["id"],
                        "target": item["target"],
                        "label": item["label"],
                        **item["drift"],
                    })

            topology = build_topology_graph(
                self._mac_meta,
                self._ts_meta,
                self._remote_meta,
                evaluated,
            )

            return {
                "meta": {
                    "service": "net-scope",
                    "mode": "network-subsystem",
                    "scope_version": self._scope.get("version"),
                    "scope_path": self._scope.get("path"),
                    "tailscale_adapter": self._ts_meta.get("adapter"),
                    "generated_at": utc_now_iso(),
                    "last_probe_at": self._last_probe_iso,
                    "last_probe_duration_ms": self._last_probe_duration_ms,
                    "probe_count": self._probe_count,
                    "probing": self._probing,
                    "poll_interval_seconds": self.poll_interval,
                    "vantage_heartbeats": dict(self._vantage_heartbeats),
                },
                "summary": {
                    "total_facts": len(evaluated),
                    "status_counts": status_counts,
                    "drift_count": len(drifts),
                    "unscoped_peers_count": len(self._ts_meta.get("unscoped_peers", [])),
                    "dns_guard_ok": self._mac_meta.get("dns_guard_ok"),
                    "fakeip_ok": self._mac_meta.get("fakeip_ok"),
                    "active_proxy": self._mac_meta.get("active_proxy"),
                    "egress_ip": self._mac_meta.get("egress_ip"),
                },
                "drifts": drifts,
                "topology": topology,
                "mac": self._mac_meta,
                "tailscale": self._ts_meta,
                "scope": self._scope,
                "facts": evaluated,
            }
