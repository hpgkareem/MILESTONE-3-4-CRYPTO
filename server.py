import socket
import json
from common import dh_keypair, dh_shared, int_to_bytes, bytes_to_int, derive_key, fingerprint, load, send_msg, recv_msg
from rsa_pss import sign, verify
from aes_gcm import gcm_decrypt
from policy import SUITE, ROTATE_AFTER
import audit_log

HOST, PORT = "127.0.0.1", 5000

server_key = load("server_key.json")
server_cert = load("server_cert.json")
client_public = load("client_pub.json")

entries, problems = audit_log.check(server_cert)
if problems:
    print(f"[SERVER] ALERT: audit log has been tampered with ({len(problems)} problem(s), first at entry {problems[0][0]}).")
    print("[SERVER] Refusing to start. Run verify_log.py to produce the incident report.")
    raise SystemExit
print(f"[SERVER] Audit log verified: {entries} entries, chain intact")


def new_session_key(conn):
    dh_private, dh_public = dh_keypair()
    dh_public_bytes = int_to_bytes(dh_public)
    send_msg(conn, dh_public_bytes)
    send_msg(conn, sign(server_key, dh_public_bytes))
    client_dh = bytes_to_int(recv_msg(conn))
    return derive_key(dh_shared(dh_private, client_dh))


def log(event, detail):
    audit_log.append(server_key, event, detail)


server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
server.bind((HOST, PORT))
server.listen(1)
print(f"[SERVER] Listening on {HOST}:{PORT} ...")

conn, addr = server.accept()
print(f"[SERVER] Client connected from {addr}")
log("SESSION_START", f"client {addr[0]}:{addr[1]}, suite {SUITE}")

send_msg(conn, SUITE.encode())
send_msg(conn, json.dumps(server_cert).encode())
session_key = new_session_key(conn)
generation = 1
print(f"[SERVER] Key generation {generation}, fingerprint {fingerprint(session_key)}")
log("KEY_ESTABLISHED", f"generation {generation}, fingerprint {fingerprint(session_key)}")

counter = 0
while True:
    try:
        packet = recv_msg(conn)
    except ConnectionError:
        break
    counter += 1
    nonce, ciphertext = packet[:12], packet[12:]
    data = gcm_decrypt(session_key, nonce, ciphertext, f"gen-{generation}|txn-{counter}".encode())
    if data is None:
        print(f"[SERVER] REJECTED transaction {counter}: GCM tag check failed")
        log("TRANSACTION_REJECTED", f"#{counter} GCM tag check failed")
    elif not verify(client_public, data[:256], data[256:]):
        print(f"[SERVER] REJECTED transaction {counter}: client signature invalid")
        log("TRANSACTION_REJECTED", f"#{counter} client signature invalid")
    else:
        transaction = data[256:].decode()
        print(f"[SERVER] Transaction {counter} VERIFIED (key gen {generation}): {transaction}")
        log("TRANSACTION_ACCEPTED", f"#{counter} {transaction}")
    if counter % ROTATE_AFTER == 0:
        try:
            session_key = new_session_key(conn)
        except ConnectionError:
            break
        generation += 1
        print(f"[SERVER] KEY ROTATED after {ROTATE_AFTER} transactions: generation {generation}, fingerprint {fingerprint(session_key)}")
        log("KEY_ROTATION", f"generation {generation}, fingerprint {fingerprint(session_key)}")

log("SESSION_END", f"{counter} transactions, {generation} key generation(s)")
print("[SERVER] Session closed")
conn.close()
server.close()
