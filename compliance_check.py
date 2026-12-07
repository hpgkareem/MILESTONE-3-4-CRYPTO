from datetime import datetime, timezone
from pathlib import Path
from common import P, Q, derive_key, load
from rsa_pss import generate_keypair, sign
from aes_gcm import expand_key, encrypt_block, gcm_encrypt
from policy import SUITE, FORBIDDEN_NAMES, FORBIDDEN_CODE, MIN_RSA_BITS, MIN_DH_BITS, ALLOWED_HASHES
import audit_log


def cert_ok(cert):
    return cert["hash"] in ALLOWED_HASHES and cert["n"].bit_length() >= MIN_RSA_BITS


def describe(cert):
    return f"{cert['hash'].upper()} signature, RSA-{cert['n'].bit_length()}"


ca_cert = load("ca_cert.json")
server_cert = load("server_cert.json")
client_public = load("client_pub.json")
server_key = load("server_key.json")

found = []
for f in sorted(Path(".").glob("*.py")):
    if f.name in ("policy.py", "compliance_check.py"):
        continue
    for bad in FORBIDDEN_CODE:
        if bad in f.read_text():
            found.append(f"{f.name}: {bad}")

weak_in_suite = [name for name in FORBIDDEN_NAMES if name in SUITE]

aes_test = encrypt_block(expand_key(bytes(range(32))), bytes.fromhex("00112233445566778899aabbccddeeff"))
gcm_test = gcm_encrypt(bytes(32), bytes(12), bytes(16), b"")
weak_key = generate_keypair(1024)

checks = [
    (f"CA certificate: {describe(ca_cert)}", cert_ok(ca_cert)),
    (f"Server certificate: {describe(server_cert)}", cert_ok(server_cert)),
    (f"Client signing key: RSA-{client_public['n'].bit_length()}", client_public["n"].bit_length() >= MIN_RSA_BITS),
    (f"Diffie-Hellman group: {P.bit_length()}-bit safe prime", P.bit_length() >= MIN_DH_BITS and P == 2 * Q + 1),
    (f"Session cipher: AES-{len(derive_key(5)) * 8}-GCM, key from HKDF-SHA256", len(derive_key(5)) == 32),
    (f"Cipher suite: {SUITE}", not weak_in_suite),
    ("Code uses no DES, 3DES, RC4, MD5, SHA-1 or ECB" + (f" (found {found})" if found else ""), not found),
    ("Self-test: our AES-256 matches the FIPS 197 test vector", aes_test.hex() == "8ea2b7ca516745bfeafc49904b496089"),
    ("Self-test: our AES-GCM matches the published GCM test vector",
     gcm_test.hex() == "cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919"),
    ("Self-test: checker rejects a 1024-bit RSA certificate", not cert_ok(dict(ca_cert, n=weak_key["n"]))),
    ("Self-test: checker rejects a SHA-1 certificate", not cert_ok(dict(ca_cert, hash="sha1"))),
]

passed = all(ok for text, ok in checks)
now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
lines = ["LEGACY BANK - CRYPTOGRAPHY COMPLIANCE CERTIFICATE (NIS2)", f"Generated: {now}", ""]
for text, ok in checks:
    lines.append(f"[{'PASS' if ok else 'FAIL'}] {text}")
lines.append("")
lines.append("RESULT: " + ("PASS - no weak or outdated cryptography in use" if passed else "FAIL - see items above"))
report = "\n".join(lines) + "\n"

Path("audit").mkdir(exist_ok=True)
Path("audit/crypto_certificate.txt").write_text(report)
Path("audit/crypto_certificate.sig").write_text(sign(server_key, report.encode()).hex())
audit_log.append(server_key, "COMPLIANCE_CHECK", "PASS" if passed else "FAIL")

print(report)
print("Saved audit/crypto_certificate.txt and its server signature audit/crypto_certificate.sig")
