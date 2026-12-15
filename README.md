# alertdigest

Turn a pile of raw security alerts into a short, ranked list of incidents, each with a plain-English summary an analyst can act on.

## The problem

A small security team gets hundreds of alerts a day from EDR, VPN, IDS and cloud tools. Most are noise. The real attack is often five medium and high alerts spread over 40 minutes on two machines, and nobody joins them up until it is too late. Teams want:

- related alerts grouped into one incident, across tools;
- a priority they can trust, with the reason for it;
- a short summary and next steps, and an LLM is welcome only if it cannot make things up.

## What it does

1. **Normalizes** alerts from generic JSON/JSONL, CSV and Suricata `eve.json` into one shape. Severity words and numbers are mapped, timestamps go to UTC, flow events are skipped, duplicates are dropped, and each alert is tagged with a MITRE ATT&CK tactic (given by the source or guessed from the rule text).
2. **Correlates** alerts that share a host, user or IP within a time window (30 minutes by default, chained hop by hop, so a slow multi-stage attack still joins up). Entities that touch everything, like a DNS server or your own scanner, can be ignored so they don't glue unrelated alerts together.
3. **Scores** each incident with visible reasons: highest severity, how many attack stages, late-stage activity (lateral movement, C2, exfiltration, impact), number of distinct rules, hosts involved, and volume. Volume alone can never make a P1, so a noisy rule cannot drown a real attack.
4. **Summarizes** each incident with a deterministic template, always. With `--llm`, an OpenAI-compatible model (local Ollama, vLLM or hosted) may rewrite it, but the answer is only used if it passes grounding checks: every IP, host and user it names must be in the incident, it must keep the priority, and it must not contain instruction-like text. Otherwise the template stays and the reason is recorded.
5. **Reports** to Markdown and JSON, and can fail a pipeline with `--fail-on P1`.

## Quick start

```bash
pip install -e ".[dev]"
python -m alertdigest.samples examples          # synthetic alerts, no real data
alertdigest examples/edr_vpn_alerts.jsonl examples/suricata_eve.json --md report.md --json report.json
pytest -q
```

On the sample data, 37 alerts become 4 incidents:

| Priority | What it is |
|---|---|
| P1 | Phishing attachment, encoded PowerShell, scheduled task, PsExec to a server, then a 1.8 GB upload (5 alerts, 2 hosts) |
| P2 | Password spray on the VPN gateway followed by one successful login (25 alerts) |
| P4 | Internal Nmap scan seen by Suricata |
| P4 | A single USB-connect notice |

See [examples/sample_report.md](examples/sample_report.md) for the full output.

### Options

```
alertdigest FILES... [--window MIN] [--ignore ENTITY]... [--min-priority P1..P4]
                     [--json PATH] [--md PATH] [--llm] [--fail-on P1..P4]
```

LLM settings come from `ALERTDIGEST_LLM_URL`, `ALERTDIGEST_LLM_MODEL` and `ALERTDIGEST_LLM_KEY`. Nothing is sent anywhere unless you pass `--llm`.

## Design choices

- **Union-find over shared entities** keeps correlation linear in the number of alerts and easy to explain ("these alerts share host WS-FIN-07 within 30 minutes").
- **Additive scoring with reasons** instead of a black-box model: analysts can see why something is P1 and tune it.
- **Alert text is untrusted.** Attackers control user agents, file names and URLs that end up in alerts. The LLM gets alert fields as JSON data with long fields truncated, and its answer is checked against the incident before use.
- **No dependencies** beyond the standard library, so it runs on a locked-down jump box.
- Defensive only: it reads alerts you already have. Sample data is synthetic and uses documentation IP ranges.

## Tests

20 tests cover parsing (generic, CSV, Suricata, bad lines), correlation (chaining, window, ignored entities), scoring (sample scenario priorities, volume cap), summaries (template, grounded LLM accepted, four kinds of bad LLM output rejected, LLM errors) and the CLI gate. CI runs them on Python 3.10 and 3.12 and checks the sample run end to end.

## License

MIT
