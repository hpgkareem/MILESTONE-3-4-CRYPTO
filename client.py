import json
import secrets
import socket
from common import dh_keypair, dh_shared, int_to_bytes, bytes_to_int, derive_key, fingerprint, load, cert_valid, send_msg, recv_msg
from rsa_pss import sign, verify
from aes_gcm import gcm_encrypt
from policy import SUITE, ROTATE_AFTER

HOST, PORT = "127.0.0.1", 5000

ca_cert = load("ca_cert.json")
client_key = load("client_key.json")

client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
client.connect((HOST, PORT))


def stop(message):
    print(message)
    client.close()
    raise SystemExit


def new_session_key():
    server_dh_bytes = recv_msg(client)
    signature = recv_msg(client)
    if not verify(server_cert, signature, server_dh_bytes):
        return None
    dh_private, dh_public = dh_keypair()
    send_msg(client, int_to_bytes(dh_public))
    return derive_key(dh_shared(dh_private, bytes_to_int(server_dh_bytes)))


offered = recv_msg(client).decode()
if offered != SUITE:
    stop(f"[CLIENT] Server offered '{offered}', which is not on the approved list. Closing connection.")
print(f"[CLIENT] Cipher suite approved: {offered}")

server_cert = json.loads(recv_msg(client))
if not cert_valid(server_cert, ca_cert) or server_cert["subject"] != "Legacy Bank Mainframe":
    stop("[CLIENT] Server certificate check FAILED. Possible MITM. Closing connection.")
session_key = new_session_key()
if session_key is None:
    stop("[CLIENT] Signature on server DH value FAILED. Possible MITM. Closing connection.")

print("[CLIENT] Server certificate and signed DH value VERIFIED")
generation = 1
print(f"[CLIENT] Key generation {generation}, fingerprint {fingerprint(session_key)}")

counter = 0
while True:
    text = input("Enter transaction (blank line to finish): ")
    if not text:
        break
    counter += 1
    transaction = text.encode()
    nonce = secrets.token_bytes(12)
    aad = f"gen-{generation}|txn-{counter}".encode()
    ciphertext = gcm_encrypt(session_key, nonce, sign(client_key, transaction) + transaction, aad)
    send_msg(client, nonce + ciphertext)
    print(f"  sent #{counter}: {ciphertext[:16].hex().upper()}... ({len(ciphertext)} bytes)")
    if counter % ROTATE_AFTER == 0:
        session_key = new_session_key()
        if session_key is None:
            stop("[CLIENT] Signature on new DH value FAILED during rotation. Closing connection.")
        generation += 1
        print(f"[CLIENT] KEY ROTATED: generation {generation}, fingerprint {fingerprint(session_key)}")

client.close()
