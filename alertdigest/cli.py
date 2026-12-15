from __future__ import annotations

import argparse
import sys
from datetime import timedelta

from .correlate import correlate
from .normalize import load_alerts
from .report import PRIORITY_ORDER, filter_priority, to_json, to_markdown
from .score import rank
from .summarize import OpenAICompatibleSummarizer, summarize


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="alertdigest", description="Group security alerts into ranked incidents.")
    p.add_argument("inputs", nargs="+", help="JSON, JSONL (incl. Suricata eve.json) or CSV alert files")
    p.add_argument("--window", type=int, default=30, help="correlation window in minutes (default 30)")
    p.add_argument("--ignore", action="append", default=[], help="entity to ignore for correlation (repeatable)")
    p.add_argument("--min-priority", choices=PRIORITY_ORDER, default="P4")
    p.add_argument("--json", dest="json_out", help="write JSON report here")
    p.add_argument("--md", dest="md_out", help="write Markdown report here")
    p.add_argument("--llm", action="store_true", help="rewrite summaries with an OpenAI-compatible LLM (grounding-checked)")
    p.add_argument("--fail-on", choices=PRIORITY_ORDER, help="exit 2 if any incident is at or above this priority")
    args = p.parse_args(argv)

    try:
        alerts = load_alerts(args.inputs)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    incidents = rank(correlate(alerts, window=timedelta(minutes=args.window), ignore_entities=args.ignore))
    llm = OpenAICompatibleSummarizer() if args.llm else None
    for inc in incidents:
        summarize(inc, llm)
    shown = filter_priority(incidents, args.min_priority)

    md = to_markdown(shown, len(alerts))
    if args.md_out:
        with open(args.md_out, "w", encoding="utf-8") as fh:
            fh.write(md)
    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as fh:
            fh.write(to_json(shown, len(alerts)))
    if not args.md_out and not args.json_out:
        print(md)
    else:
        print(f"{len(alerts)} alerts -> {len(shown)} incidents shown")

    if args.fail_on:
        cut = PRIORITY_ORDER.index(args.fail_on)
        if any(PRIORITY_ORDER.index(i.priority) <= cut for i in incidents):
            return 2
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
