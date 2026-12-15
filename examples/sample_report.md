# Alert digest

37 alerts became 4 incidents. P1: 1, P2: 1, P3: 0, P4: 2.

| Priority | Incident | Score | Alerts | Stages | Hosts |
|---|---|---|---|---|---|
| P1 | INC-001 | 120 | 5 | initial-access > execution > persistence > lateral-movement > exfiltration | SRV-DB-02, WS-FIN-07 |
| P2 | INC-003 | 50 | 25 | initial-access > credential-access | VPN-GW-01 |
| P4 | INC-004 | 5 | 6 | reconnaissance | - |
| P4 | INC-002 | 0 | 1 | - | HR-LT-03 |

## P1 INC-001 (score 120)

P1 INC-001: 5 alert(s) over 38 min, max severity critical. Stages seen: initial-access > execution > persistence > lateral-movement > exfiltration. Rules: Encoded PowerShell command, Large upload to rare external IP, Malicious attachment opened, PsExec remote service install and 1 more. Involves hosts SRV-DB-02, WS-FIN-07; users r.mehta; destination IPs 10.0.5.20, 203.0.113.50. Next: estimate data volume and destination, and start the data-loss process; then isolate the source host and check the target hosts.

Summary source: template

Why this priority:
- max severity critical (+40)
- 5 attack stages: initial-access > execution > persistence > lateral-movement > exfiltration (+40)
- late-stage activity: exfiltration, lateral-movement (+15)
- 5 distinct rules (+15)
- 2 hosts involved (+10)

## P2 INC-003 (score 50)

P2 INC-003: 25 alert(s) over 10 min, max severity high. Stages seen: initial-access > credential-access. Rules: Failed VPN login, Suspicious login after failures. Involves hosts VPN-GW-01; users a.shah, b.rao, c.das, d.nair and 3 more; source IPs 198.51.100.23. Next: reset the affected credentials and check for successful logins; then check the user's mailbox and sign-in history.

Summary source: template

Why this priority:
- max severity high (+30)
- 2 attack stages: initial-access > credential-access (+10)
- 2 distinct rules (+5)
- burst of 25 alerts (+5)

## P4 INC-004 (score 5)

P4 INC-004: 6 alert(s) over 5 min, max severity low. Stages seen: reconnaissance. Rules: ET SCAN Nmap SYN scan. Involves source IPs 10.0.0.5; destination IPs 10.0.3.10, 10.0.3.11, 10.0.3.12, 10.0.3.13 and 2 more. Next: confirm the scan source is not an approved scanner.

Summary source: template

Why this priority:
- max severity low (+5)

## P4 INC-002 (score 0)

P4 INC-002: 1 alert(s) over 1 min, max severity info. Rules: USB device connected. Involves hosts HR-LT-03; users k.iyer.

Summary source: template

Why this priority:
- max severity info (+0)
