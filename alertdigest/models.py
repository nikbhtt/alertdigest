from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional

SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

# Simplified kill-chain order (MITRE ATT&CK tactic names). Higher index = later stage.
TACTIC_ORDER = [
    "reconnaissance",
    "initial-access",
    "execution",
    "persistence",
    "privilege-escalation",
    "defense-evasion",
    "credential-access",
    "discovery",
    "lateral-movement",
    "collection",
    "command-and-control",
    "exfiltration",
    "impact",
]


@dataclass
class Alert:
    id: str
    ts: datetime
    source: str
    rule: str
    severity: str = "low"
    tactic: Optional[str] = None
    host: Optional[str] = None
    user: Optional[str] = None
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    message: str = ""

    @property
    def sev_rank(self) -> int:
        return SEVERITY_RANK.get(self.severity, 1)

    def entities(self) -> dict[str, str]:
        out = {}
        for key in ("host", "user", "src_ip", "dst_ip"):
            val = getattr(self, key)
            if val:
                out[key] = val
        return out

    def to_dict(self) -> dict:
        d = {k: getattr(self, k) for k in (
            "id", "source", "rule", "severity", "tactic", "host", "user", "src_ip", "dst_ip", "message")}
        d["ts"] = self.ts.isoformat()
        return d


@dataclass
class Incident:
    id: str
    alerts: list[Alert]
    score: int = 0
    priority: str = "P4"
    reasons: list[str] = field(default_factory=list)
    summary: str = ""
    summary_source: str = "template"

    @property
    def start(self) -> datetime:
        return min(a.ts for a in self.alerts)

    @property
    def end(self) -> datetime:
        return max(a.ts for a in self.alerts)

    @property
    def max_severity(self) -> str:
        return max(self.alerts, key=lambda a: a.sev_rank).severity

    def entity_values(self, kind: str) -> list[str]:
        return sorted({getattr(a, kind) for a in self.alerts if getattr(a, kind)})

    @property
    def tactics(self) -> list[str]:
        seen = {a.tactic for a in self.alerts if a.tactic}
        return [t for t in TACTIC_ORDER if t in seen]

    @property
    def rules(self) -> list[str]:
        return sorted({a.rule for a in self.alerts})

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "priority": self.priority,
            "score": self.score,
            "reasons": self.reasons,
            "start": self.start.isoformat(),
            "end": self.end.isoformat(),
            "alert_count": len(self.alerts),
            "max_severity": self.max_severity,
            "tactics": self.tactics,
            "rules": self.rules,
            "hosts": self.entity_values("host"),
            "users": self.entity_values("user"),
            "src_ips": self.entity_values("src_ip"),
            "dst_ips": self.entity_values("dst_ip"),
            "summary": self.summary,
            "summary_source": self.summary_source,
            "alert_ids": [a.id for a in self.alerts],
        }
