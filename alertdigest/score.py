"""Rank incidents so an analyst reads the dangerous ones first.

The score is additive and every point has a reason the analyst can see:
- highest severity in the incident (critical 40, high 30, medium 15, low 5, info 0)
- kill-chain spread: +10 per distinct tactic beyond the first (multi-stage beats noisy)
- late-stage tactics present (lateral movement, C2, exfiltration, impact): +15
- several distinct rules fired: +5 per extra rule, capped at +15
- volume: +5 if 20 or more alerts (bursts matter, but volume alone never makes a P1)
- several hosts involved: +10
"""
from __future__ import annotations

from .models import Incident

SEV_POINTS = {"critical": 40, "high": 30, "medium": 15, "low": 5, "info": 0}
LATE_STAGE = {"lateral-movement", "command-and-control", "exfiltration", "impact"}
PRIORITY_BANDS = [(70, "P1"), (45, "P2"), (20, "P3")]


def score_incident(inc: Incident) -> Incident:
    reasons: list[str] = []
    score = SEV_POINTS.get(inc.max_severity, 0)
    reasons.append(f"max severity {inc.max_severity} (+{score})")

    tactics = inc.tactics
    if len(tactics) > 1:
        pts = 10 * (len(tactics) - 1)
        score += pts
        reasons.append(f"{len(tactics)} attack stages: {' > '.join(tactics)} (+{pts})")
    late = LATE_STAGE.intersection(tactics)
    if late:
        score += 15
        reasons.append(f"late-stage activity: {', '.join(sorted(late))} (+15)")

    extra_rules = len(inc.rules) - 1
    if extra_rules > 0:
        pts = min(15, 5 * extra_rules)
        score += pts
        reasons.append(f"{len(inc.rules)} distinct rules (+{pts})")

    if len(inc.alerts) >= 20:
        score += 5
        reasons.append(f"burst of {len(inc.alerts)} alerts (+5)")

    hosts = inc.entity_values("host")
    if len(hosts) > 1:
        score += 10
        reasons.append(f"{len(hosts)} hosts involved (+10)")

    inc.score = score
    inc.priority = next((p for limit, p in PRIORITY_BANDS if score >= limit), "P4")
    inc.reasons = reasons
    return inc


def rank(incidents: list[Incident]) -> list[Incident]:
    for inc in incidents:
        score_incident(inc)
    return sorted(incidents, key=lambda i: (-i.score, i.start))
