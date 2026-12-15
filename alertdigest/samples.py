"""Write synthetic sample alerts (no real hosts, users or traffic) to a folder.

Scenario, all on 2026-03-02 UTC:
1. A phishing attachment on WS-FIN-07 leads to PowerShell, a scheduled task, PsExec to
   SRV-DB-02 and a large upload to a documentation-range IP (should be P1).
2. A password spray on VPN-GW-01 from 198.51.100.23 followed by one successful login (P2).
3. An approved internal scanner (10.0.0.5) probing hosts, from Suricata (low, P4).
4. A lone USB-connect notice on HR-LT-03 (P4).
"""
from __future__ import annotations

import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

T0 = datetime(2026, 3, 2, 9, 0, tzinfo=timezone.utc)


def _t(minutes: float) -> str:
    return (T0 + timedelta(minutes=minutes)).isoformat().replace("+00:00", "Z")


def generic_alerts() -> list[dict]:
    out = [
        {"id": "edr-001", "ts": _t(2), "source": "edr", "rule": "Malicious attachment opened", "severity": "high",
         "host": "WS-FIN-07", "user": "r.mehta", "message": "invoice_march.xlsm spawned excel macro"},
        {"id": "edr-002", "ts": _t(5), "source": "edr", "rule": "Encoded PowerShell command", "severity": "high",
         "host": "WS-FIN-07", "user": "r.mehta", "message": "powershell -enc ... (truncated)"},
        {"id": "edr-003", "ts": _t(10), "source": "edr", "rule": "Scheduled task created", "severity": "medium",
         "tactic": "persistence", "host": "WS-FIN-07", "user": "r.mehta", "message": "task 'OneDriveSync' every 15 min"},
        {"id": "edr-004", "ts": _t(25), "source": "edr", "rule": "PsExec remote service install", "severity": "high",
         "host": "WS-FIN-07", "user": "r.mehta", "dst_ip": "10.0.5.20", "message": "lateral to SRV-DB-02"},
        {"id": "edr-005", "ts": _t(40), "source": "edr", "rule": "Large upload to rare external IP", "severity": "critical",
         "tactic": "exfiltration", "host": "SRV-DB-02", "user": "r.mehta", "dst_ip": "203.0.113.50",
         "message": "1.8 GB over 6 minutes"},
        {"id": "edr-006", "ts": _t(45), "source": "edr", "rule": "USB device connected", "severity": "info",
         "host": "HR-LT-03", "user": "k.iyer", "message": "mass storage device"},
    ]
    users = ["a.shah", "b.rao", "c.das", "d.nair", "e.khan", "f.gill", "g.roy"]
    for n in range(24):
        out.append({"id": f"vpn-{n:03d}", "ts": _t(60 + n * 0.4), "source": "vpn", "rule": "Failed VPN login",
                    "severity": "medium", "tactic": "credential-access", "host": "VPN-GW-01",
                    "user": users[n % len(users)], "src_ip": "198.51.100.23",
                    "message": "password spray pattern"})
    out.append({"id": "vpn-ok", "ts": _t(70), "source": "vpn", "rule": "Suspicious login after failures",
                "severity": "high", "tactic": "initial-access", "host": "VPN-GW-01", "user": "d.nair",
                "src_ip": "198.51.100.23", "message": "success after 24 failures from same IP"})
    return out


def suricata_events() -> list[dict]:
    ev = []
    for n in range(6):
        ev.append({"timestamp": (T0 + timedelta(minutes=120 + n)).strftime("%Y-%m-%dT%H:%M:%S.000000+0000"),
                   "event_type": "alert", "src_ip": "10.0.0.5", "dest_ip": f"10.0.3.{10 + n}",
                   "alert": {"signature": "ET SCAN Nmap SYN scan", "category": "Attempted Information Leak",
                             "severity": 3}})
        ev.append({"timestamp": (T0 + timedelta(minutes=120 + n)).strftime("%Y-%m-%dT%H:%M:%S.000000+0000"),
                   "event_type": "flow", "src_ip": "10.0.0.5", "dest_ip": f"10.0.3.{10 + n}"})
    return ev


def write(folder: str | Path) -> list[Path]:
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    a = folder / "edr_vpn_alerts.jsonl"
    a.write_text("".join(json.dumps(r) + "\n" for r in generic_alerts()), encoding="utf-8")
    b = folder / "suricata_eve.json"
    b.write_text("".join(json.dumps(r) + "\n" for r in suricata_events()), encoding="utf-8")
    return [a, b]


if __name__ == "__main__":  # pragma: no cover
    for p in write(sys.argv[1] if len(sys.argv) > 1 else "examples"):
        print(p)
