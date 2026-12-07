from datetime import datetime, timezone
from pathlib import Path
from common import load
import audit_log

entries, problems = audit_log.check(load("server_cert.json"))

if not problems:
    print(f"[OK] {entries} log entries checked. Hash chain intact and every server signature valid.")
    print("[OK] No tampering detected.")
    raise SystemExit

now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
print(f"[ALERT] TAMPERING DETECTED in {audit_log.LOG} ({len(problems)} problem(s))")
for n, why in problems:
    print(f"  entry {n}: {why}")

report = [
    "NIS2 ARTICLE 23 - EARLY WARNING (INCIDENT REPORT)",
    f"Detected: {now}",
    f"System: Legacy Bank transaction log ({audit_log.LOG})",
    f"Entries checked: {entries}",
    "Findings:",
]
for n, why in problems:
    report.append(f"  - entry {n}: {why}")
report.append("Suspected cause: unauthorised modification of stored transaction records")
report.append("Next steps: early warning to the CSIRT within 24 hours, incident notification within 72 hours,")
report.append("            final report within one month; preserve the log copy as evidence.")
Path("audit/incident_report.txt").write_text("\n".join(report) + "\n")
print("Incident report written to audit/incident_report.txt")
