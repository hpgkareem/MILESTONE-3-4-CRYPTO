import json
import shutil
from audit_log import LOG, read_entries

lines = read_entries()
target = None
for i, line in enumerate(lines):
    if json.loads(line)["event"] == "TRANSACTION_ACCEPTED":
        target = i
        break
if target is None:
    print("No transactions in the log yet. Run server.py and client.py first.")
    raise SystemExit

shutil.copy(LOG, str(LOG) + ".bak")
entry = json.loads(lines[target])
before = entry["detail"]
if "1000" in before:
    entry["detail"] = before.replace("1000", "9000")
else:
    entry["detail"] = before + "0"
lines[target] = json.dumps(entry)
LOG.write_text("\n".join(lines) + "\n")

print(f"Hacker changed entry {entry['seq']}:")
print(f"  before: {before}")
print(f"  after:  {entry['detail']}")
print(f"Original saved as {LOG}.bak (copy it back to undo)")
