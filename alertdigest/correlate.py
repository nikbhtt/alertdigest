"""Group alerts into incidents.

Two alerts land in the same incident when they share an entity (host, user or IP)
and occur within `window` of each other (chained, so a slow multi-stage attack still
joins up). Entities that touch everything (a DNS server, a proxy, a scanner you run
yourself) are listed in `ignore_entities` so they don't glue unrelated alerts together.
"""
from __future__ import annotations

from datetime import timedelta
from typing import Iterable

from .models import Alert, Incident

DEFAULT_KEYS = ("host", "user", "src_ip")


class _DSU:
    def __init__(self, n: int):
        self.parent = list(range(n))

    def find(self, x: int) -> int:
        while self.parent[x] != x:
            self.parent[x] = self.parent[self.parent[x]]
            x = self.parent[x]
        return x

    def union(self, a: int, b: int) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            self.parent[max(ra, rb)] = min(ra, rb)


def correlate(
    alerts: list[Alert],
    window: timedelta = timedelta(minutes=30),
    keys: Iterable[str] = DEFAULT_KEYS,
    ignore_entities: Iterable[str] = (),
) -> list[Incident]:
    alerts = sorted(alerts, key=lambda a: a.ts)
    ignore = {e.lower() for e in ignore_entities}
    keys = tuple(keys)
    dsu = _DSU(len(alerts))
    last_seen: dict[tuple[str, str], int] = {}
    for i, a in enumerate(alerts):
        for k in keys:
            v = getattr(a, k, None)
            if not v or v.lower() in ignore:
                continue
            ent = (k if k != "dst_ip" else "src_ip", v.lower())
            j = last_seen.get(ent)
            if j is not None and a.ts - alerts[j].ts <= window:
                dsu.union(i, j)
            last_seen[ent] = i
    groups: dict[int, list[Alert]] = {}
    for i, a in enumerate(alerts):
        groups.setdefault(dsu.find(i), []).append(a)
    incidents = []
    for n, members in enumerate(sorted(groups.values(), key=lambda g: g[0].ts), 1):
        incidents.append(Incident(id=f"INC-{n:03d}", alerts=members))
    return incidents
