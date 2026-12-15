"""Turn alerts from different tools into one Alert shape.

Supported inputs (auto-detected per record):
- generic JSON: {"ts"|"timestamp", "rule"|"title", "severity", "host", "user", "src_ip", "dst_ip", ...}
- Suricata EVE style: {"event_type": "alert", "timestamp", "src_ip", "dest_ip", "alert": {"signature", "severity", "category"}}
- CSV with generic column names
"""
from __future__ import annotations

import csv
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

from .models import SEVERITY_RANK, TACTIC_ORDER, Alert

_SEV_ALIASES = {
    "informational": "info", "information": "info", "notice": "info",
    "warn": "medium", "warning": "medium", "moderate": "medium",
    "error": "high", "severe": "high", "crit": "critical", "emergency": "critical",
}

# Suricata: 1 = highest severity
_SURICATA_SEV = {1: "high", 2: "medium", 3: "low", 4: "info"}

# Keyword hints for tagging a tactic when the source does not give one.
_TACTIC_HINTS = [
    # most specific first: a phishing alert often also mentions a macro
    ("initial-access", ("phish", "malicious attachment", "exploit public", "suspicious login")),
    ("exfiltration", ("exfil", "large upload", "data transfer out", "dns tunnel")),
    ("lateral-movement", ("lateral", "psexec", "remote service", "smb admin share", "rdp to internal")),
    ("credential-access", ("brute", "password spray", "credential", "lsass", "kerberoast")),
    ("privilege-escalation", ("privilege", "sudo", "admin group", "uac bypass")),
    ("persistence", ("persistence", "scheduled task", "run key", "new service", "cron")),
    ("execution", ("powershell", "encoded command", "macro", "script execution", "rundll32")),
    ("command-and-control", ("beacon", "c2", "command and control", "known bad domain")),
    ("discovery", ("discovery", "enumeration", "net view", "whoami")),
    ("reconnaissance", ("scan", "recon", "probe")),
]


def _sev(value) -> str:
    if isinstance(value, (int, float)):
        n = int(value)
        return {0: "info", 1: "low", 2: "medium", 3: "high"}.get(n, "critical" if n >= 4 else "info")
    s = str(value or "low").strip().lower()
    s = _SEV_ALIASES.get(s, s)
    return s if s in SEVERITY_RANK else "low"


def _ts(value) -> datetime:
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(float(value), tz=timezone.utc)
    s = str(value).strip().replace("Z", "+00:00")
    # Suricata writes +0000 without a colon
    if len(s) > 5 and s[-5] in "+-" and s[-4:].isdigit() and s[-3] != ":":
        s = s[:-2] + ":" + s[-2:]
    dt = datetime.fromisoformat(s)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def guess_tactic(text: str) -> str | None:
    low = text.lower()
    for tactic, words in _TACTIC_HINTS:
        if any(w in low for w in words):
            return tactic
    return None


def _tactic(value, fallback_text: str) -> str | None:
    if value:
        t = str(value).strip().lower().replace(" ", "-").replace("_", "-")
        if t in TACTIC_ORDER:
            return t
    return guess_tactic(fallback_text)


def _clean(v):
    if v is None:
        return None
    s = str(v).strip()
    return s or None


def _make_id(rec: dict) -> str:
    raw = json.dumps(rec, sort_keys=True, default=str).encode()
    return "a-" + hashlib.sha1(raw).hexdigest()[:10]


def normalize(rec: dict, source: str = "generic") -> Alert | None:
    """Return an Alert, or None for records that are not alerts (e.g. Suricata flow events)."""
    if "event_type" in rec:
        if rec.get("event_type") != "alert":
            return None
        a = rec.get("alert") or {}
        rule = a.get("signature") or "suricata alert"
        text = f"{rule} {a.get('category', '')}"
        return Alert(
            id=_clean(rec.get("id")) or _make_id(rec),
            ts=_ts(rec["timestamp"]),
            source="suricata",
            rule=rule,
            severity=_SURICATA_SEV.get(int(a.get("severity", 3)), "low"),
            tactic=_tactic(a.get("tactic"), text),
            host=_clean(rec.get("host") or rec.get("hostname")),
            user=None,
            src_ip=_clean(rec.get("src_ip")),
            dst_ip=_clean(rec.get("dest_ip")),
            message=_clean(a.get("category")) or "",
        )
    ts = next((rec[k] for k in ("ts", "timestamp", "time") if rec.get(k) not in (None, "")), None)
    rule = rec.get("rule") or rec.get("title") or rec.get("name")
    if ts is None or not rule:
        raise ValueError(f"alert record needs a timestamp and a rule/title: {rec!r}")
    msg = _clean(rec.get("message") or rec.get("description")) or ""
    return Alert(
        id=_clean(rec.get("id")) or _make_id(rec),
        ts=_ts(ts),
        source=_clean(rec.get("source")) or source,
        rule=str(rule).strip(),
        severity=_sev(rec.get("severity", rec.get("level"))),
        tactic=_tactic(rec.get("tactic"), f"{rule} {msg}"),
        host=_clean(rec.get("host") or rec.get("hostname")),
        user=_clean(rec.get("user") or rec.get("username")),
        src_ip=_clean(rec.get("src_ip") or rec.get("source_ip")),
        dst_ip=_clean(rec.get("dst_ip") or rec.get("dest_ip")),
        message=msg,
    )


def _records(path: Path) -> Iterable[dict]:
    text = path.read_text(encoding="utf-8")
    if path.suffix.lower() == ".csv":
        yield from csv.DictReader(text.splitlines())
        return
    stripped = text.lstrip()
    if stripped.startswith("["):
        yield from json.loads(stripped)
        return
    for n, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        try:
            yield json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"{path}:{n}: not valid JSON ({exc.msg})") from None


def load_alerts(paths: Iterable[str | Path]) -> list[Alert]:
    alerts: list[Alert] = []
    seen: set[str] = set()
    for p in paths:
        p = Path(p)
        for rec in _records(p):
            a = normalize(rec, source=p.stem)
            if a is None or a.id in seen:
                continue
            seen.add(a.id)
            alerts.append(a)
    alerts.sort(key=lambda a: a.ts)
    return alerts
