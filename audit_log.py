import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from rsa_pss import sign, verify

LOG = Path("audit/transactions.log")
GENESIS = "0" * 64


def entry_hash(prev, seq, time, event, detail):
    body = json.dumps({"seq": seq, "time": time, "event": event, "detail": detail}, sort_keys=True)
    return hashlib.sha256((prev + body).encode()).hexdigest()


def read_entries():
    if not LOG.exists():
        return []
    return [line for line in LOG.read_text().split("\n") if line.strip()]


def append(server_key, event, detail):
    LOG.parent.mkdir(exist_ok=True)
    lines = read_entries()
    seq, prev = 1, GENESIS
    if lines:
        last = json.loads(lines[-1])
        seq, prev = last["seq"] + 1, last["hash"]
    time = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    h = entry_hash(prev, seq, time, event, detail)
    entry = {"seq": seq, "time": time, "event": event, "detail": detail, "prev": prev, "hash": h,
             "sig": sign(server_key, h.encode()).hex()}
    with LOG.open("a") as f:
        f.write(json.dumps(entry) + "\n")


def check(server_cert):
    prev, problems = GENESIS, []
    lines = read_entries()
    for n, line in enumerate(lines, 1):
        try:
            e = json.loads(line)
        except ValueError:
            problems.append((n, "line is damaged and cannot be read"))
            continue
        if e["seq"] != n:
            problems.append((n, f"sequence number is {e['seq']}, expected {n} (entry deleted or inserted)"))
        if e["prev"] != prev:
            problems.append((n, "link to previous entry is broken"))
        if entry_hash(e["prev"], e["seq"], e["time"], e["event"], e["detail"]) != e["hash"]:
            problems.append((n, "contents were changed after writing (hash mismatch)"))
        if not verify(server_cert, bytes.fromhex(e["sig"]), e["hash"].encode()):
            problems.append((n, "server signature is not valid"))
        prev = e["hash"]
    return len(lines), problems
