from __future__ import annotations

import json

from .models import Incident

PRIORITY_ORDER = ["P1", "P2", "P3", "P4"]


def filter_priority(incidents: list[Incident], min_priority: str) -> list[Incident]:
    cut = PRIORITY_ORDER.index(min_priority)
    return [i for i in incidents if PRIORITY_ORDER.index(i.priority) <= cut]


def to_json(incidents: list[Incident], total_alerts: int) -> str:
    counts = {p: sum(1 for i in incidents if i.priority == p) for p in PRIORITY_ORDER}
    return json.dumps({
        "total_alerts": total_alerts,
        "incident_count": len(incidents),
        "by_priority": counts,
        "incidents": [i.to_dict() for i in incidents],
    }, indent=2)


def to_markdown(incidents: list[Incident], total_alerts: int) -> str:
    counts = {p: sum(1 for i in incidents if i.priority == p) for p in PRIORITY_ORDER}
    lines = [
        "# Alert digest",
        "",
        f"{total_alerts} alerts became {len(incidents)} incidents. "
        + ", ".join(f"{p}: {n}" for p, n in counts.items()) + ".",
        "",
        "| Priority | Incident | Score | Alerts | Stages | Hosts |",
        "|---|---|---|---|---|---|",
    ]
    for i in incidents:
        lines.append(
            f"| {i.priority} | {i.id} | {i.score} | {len(i.alerts)} | "
            f"{' > '.join(i.tactics) or '-'} | {', '.join(i.entity_values('host')) or '-'} |"
        )
    for i in incidents:
        lines += ["", f"## {i.priority} {i.id} (score {i.score})", "", i.summary, "",
                  f"Summary source: {i.summary_source}", "", "Why this priority:"]
        lines += [f"- {r}" for r in i.reasons]
    return "\n".join(lines) + "\n"
