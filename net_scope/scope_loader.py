"""Read-only loader for entities/scope.yaml."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

DEFAULT_SCOPE_PATH = Path.home() / "work" / "entities" / "scope.yaml"


def load_scope(path: Path = DEFAULT_SCOPE_PATH) -> dict[str, Any]:
    if not path.exists():
        return {
            "version": 0,
            "updated": None,
            "defaults": {"may_probe": False, "may_record": False, "may_act": False},
            "targets": [],
            "services": [],
            "pending": [],
            "error": f"scope file not found: {path}",
        }
    with path.open("r", encoding="utf-8") as f:
        data = yaml.safe_load(f) or {}

    defaults = data.get("defaults") or {"may_probe": False, "may_record": False, "may_act": False}
    targets = []
    for raw in data.get("targets") or []:
        t = dict(raw)
        t.setdefault("may_probe", defaults.get("may_probe", False))
        t.setdefault("may_record", defaults.get("may_record", False))
        # SCOPE.md §5: may_act is always false in v0
        t["may_act"] = False
        targets.append(t)

    return {
        "version": data.get("version", 0),
        "updated": str(data.get("updated", "")),
        "path": str(path),
        "defaults": defaults,
        "targets": targets,
        "services": data.get("services") or [],
        "pending": data.get("pending") or [],
    }
