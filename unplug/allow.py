"""Allowlist: devices you've checked and know are real.

Text file, one per line:   <device id | object id | device name>   # optional reason
or JSON:                   {"devices": {"<id or name>": "reason", ...}}  or  ["<id or name>", ...]

Prefer device IDs. Names are chosen by whoever registers the device, so an allowlisted *name*
never hides a device that otherwise looks rogue."""
from __future__ import annotations

import json
from pathlib import Path

MAX_BYTES = 2_000_000


def parse(text: str) -> dict:
    text = text.lstrip("﻿").strip()
    out: dict[str, str] = {}
    if text[:1] in ("{", "["):
        obj = json.loads(text)
        items = obj.get("devices", obj) if isinstance(obj, dict) else obj
        if isinstance(items, dict):
            for k, v in items.items():
                if str(k).strip():
                    out[str(k).strip().lower()] = str(v or "")[:200]
        elif isinstance(items, list):
            for it in items:
                if isinstance(it, dict):
                    k = it.get("id") or it.get("deviceId") or it.get("name") or ""
                    if str(k).strip():
                        out[str(k).strip().lower()] = str(it.get("reason") or "")[:200]
                elif str(it).strip():
                    out[str(it).strip().lower()] = ""
        return {"devices": out}
    for line in text.splitlines():
        key, _, reason = line.partition("#")
        key = key.strip().strip(",").strip('"')
        if key:
            out[key.lower()] = reason.strip()[:200]
    return {"devices": out}


def load(path: str | Path | None) -> dict:
    if not path:
        return {}
    p = Path(path)
    if p.stat().st_size > MAX_BYTES:
        raise ValueError("allowlist is larger than 2 MB")
    return parse(p.read_text(encoding="utf-8-sig", errors="replace"))
