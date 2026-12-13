"""Data models and SCOPE.md fact state engine."""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def evidence_hash(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()[:12]


@dataclass
class Observation:
    vantage: str
    value: Any
    observed_at: float
    observed_at_iso: str
    method: str
    command: str
    evidence_summary: str
    evidence_hash: str
    ok: bool = True
    error: str | None = None


@dataclass
class Fact:
    id: str
    domain: str  # network | host | service | capability
    target: str
    label: str
    ttl_seconds: int = 180
    observations: list[Observation] = field(default_factory=list)
    declared_value: Any = None  # optional static value from scope.yaml for drift detection
    declared_source: str | None = None

    def add_observation(
        self,
        *,
        vantage: str,
        value: Any,
        method: str,
        command: str,
        evidence_summary: str,
        ok: bool = True,
        error: str | None = None,
        observed_at: float | None = None,
    ) -> None:
        ts = observed_at if observed_at is not None else time.time()
        iso = datetime.fromtimestamp(ts, timezone.utc).astimezone().isoformat(timespec="seconds")
        obs = Observation(
            vantage=vantage,
            value=value,
            observed_at=ts,
            observed_at_iso=iso,
            method=method,
            command=command,
            evidence_summary=evidence_summary[:240],
            evidence_hash=evidence_hash(evidence_summary),
            ok=ok,
            error=error,
        )
        # Keep only the latest observation per vantage (SCOPE.md §4: same vantage repeated counts once)
        self.observations = [o for o in self.observations if o.vantage != vantage]
        self.observations.append(obs)

    def evaluate(self, now: float | None = None, ttl_floor: int = 0) -> dict[str, Any]:
        now = now if now is not None else time.time()
        effective_ttl = max(self.ttl_seconds, ttl_floor)
        ok_obs = [o for o in self.observations if o.ok]
        failed_obs = [o for o in self.observations if not o.ok]

        status: str
        reason: str | None = None
        value: Any = None
        conflicts: list[dict[str, Any]] = []

        if not ok_obs:
            if self.declared_value is not None and not failed_obs:
                status = "asserted"
                value = self.declared_value
                reason = f"仅静态声明（{self.declared_source or 'scope.yaml'}），未实测"
            else:
                status = "unknown"
                if failed_obs:
                    reasons = [f"{o.vantage}: {o.error or o.evidence_summary}" for o in failed_obs]
                    reason = "; ".join(reasons)
                else:
                    reason = "尚无观测记录"
        else:
            latest_ts = max(o.observed_at for o in ok_obs)
            is_stale = (now - latest_ts) > effective_ttl

            # Group by normalized value across distinct vantage points
            serialized_map: dict[str, list[Observation]] = {}
            for o in ok_obs:
                key = json.dumps(o.value, sort_keys=True, ensure_ascii=False)
                serialized_map.setdefault(key, []).append(o)

            if len(serialized_map) > 1:
                status = "disputed"
                # Pick most recent observation as primary value, expose all conflicting sides
                latest = max(ok_obs, key=lambda o: o.observed_at)
                value = latest.value
                conflicts = [
                    {
                        "vantage": o.vantage,
                        "value": o.value,
                        "observed_at": o.observed_at_iso,
                        "evidence": o.evidence_summary,
                    }
                    for o in ok_obs
                ]
                reason = "多个观测点结论不一致"
            else:
                latest = max(ok_obs, key=lambda o: o.observed_at)
                value = latest.value
                if is_stale:
                    status = "stale"
                    age = int(now - latest_ts)
                    reason = f"超过 TTL（{age}s > {effective_ttl}s）"
                elif len(ok_obs) >= 2:
                    status = "corroborated"
                else:
                    status = "observed"

        # Drift check against static scope.yaml declaration
        drift: dict[str, Any] | None = None
        if (
            self.declared_value is not None
            and value is not None
            and status in ("observed", "corroborated")
            and str(self.declared_value) != str(value)
        ):
            drift = {
                "declared": self.declared_value,
                "observed": value,
                "source": self.declared_source or "scope.yaml",
            }

        latest_obs = max(self.observations, key=lambda o: o.observed_at) if self.observations else None

        return {
            "id": self.id,
            "domain": self.domain,
            "target": self.target,
            "label": self.label,
            "value": value,
            "status": status,
            "reason": reason,
            "ttl_seconds": effective_ttl,
            "updated_at": latest_obs.observed_at_iso if latest_obs else None,
            "age_seconds": int(now - latest_obs.observed_at) if latest_obs else None,
            "vantages": [o.vantage for o in ok_obs],
            "conflicts": conflicts,
            "drift": drift,
            "observations": [asdict(o) for o in self.observations],
        }
