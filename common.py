import hashlib
import hmac
import json
import secrets
import struct
from datetime import date, timedelta
from pathlib import Path
from rsa_pss import sign, verify

P = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74"
    "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437"
    "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05"
    "98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB"
    "9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718"
    "3995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF", 16)
G = 2
Q = (P - 1) // 2


def dh_keypair():
    private = secrets.randbelow(Q - 2) + 2
    return private, pow(G, private, P)


def dh_shared(private, peer_public):
    if not 1 < peer_public < P - 1 or pow(peer_public, Q, P) != 1:
        raise ValueError("invalid DH public key")
    return pow(peer_public, private, P)


def int_to_bytes(n):
    return n.to_bytes(256, "big")


def bytes_to_int(b):
    return int.from_bytes(b, "big")


def derive_key(shared):
    prk = hmac.new(bytes(32), int_to_bytes(shared), hashlib.sha256).digest()
    return hmac.new(prk, b"LegacyBank M3" + b"\x01", hashlib.sha256).digest()


def fingerprint(key):
    return hashlib.sha256(key).hexdigest()[:16].upper()


def load(name):
    return json.loads(Path("keys", name).read_text())


def save(name, data):
    Path("keys").mkdir(exist_ok=True)
    Path("keys", name).write_text(json.dumps(data))


def cert_body(cert):
    body = dict(cert)
    body.pop("signature", None)
    return json.dumps(body, sort_keys=True).encode()


def make_cert(subject, public_key, issuer, issuer_key):
    cert = {"subject": subject, "issuer": issuer, "n": public_key["n"], "e": public_key["e"],
            "hash": "sha256", "valid_until": str(date.today() + timedelta(days=365))}
    cert["signature"] = sign(issuer_key, cert_body(cert)).hex()
    return cert


def cert_valid(cert, ca_cert):
    if cert["issuer"] != ca_cert["subject"] or cert["valid_until"] < str(date.today()):
        return False
    return verify(ca_cert, bytes.fromhex(cert["signature"]), cert_body(cert))


def send_msg(sock, data):
    sock.sendall(struct.pack(">I", len(data)) + data)


def recv_exact(sock, n):
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise ConnectionError("connection closed")
        data += chunk
    return data


def recv_msg(sock):
    length = struct.unpack(">I", recv_exact(sock, 4))[0]
    return recv_exact(sock, length)
