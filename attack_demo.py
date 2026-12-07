import secrets
from common import dh_keypair, dh_shared, int_to_bytes, derive_key, load, make_cert, cert_valid
from rsa_pss import generate_keypair, sign, verify
from aes_gcm import gcm_encrypt, gcm_decrypt

ca_cert = load("ca_cert.json")
server_cert = load("server_cert.json")
server_key = load("server_key.json")
client_key = load("client_key.json")
client_public = load("client_pub.json")
mallory_key = generate_keypair(2048)


def result(title, attack_worked):
    if attack_worked:
        print(f"[NOT BLOCKED] {title}")
    else:
        print(f"[BLOCKED]     {title}")


print("1. MITM on unauthenticated DH (no signatures)")
server_private, server_public = dh_keypair()
client_private, client_public_dh = dh_keypair()
mallory_private, mallory_public = dh_keypair()
client_session = derive_key(dh_shared(client_private, mallory_public))
server_session = derive_key(dh_shared(server_private, mallory_public))
mallory_with_client = derive_key(dh_shared(mallory_private, client_public_dh))
mallory_with_server = derive_key(dh_shared(mallory_private, server_public))
print("   Client key  == Mallory key:", client_session == mallory_with_client)
print("   Server key  == Mallory key:", server_session == mallory_with_server)
print("   Client key  == Server key: ", client_session == server_session)
print("   Mallory can decrypt, read and re-encrypt everything.\n")

print("2. Same MITM with RSA-signed DH (PKI)")
fake_dh = int_to_bytes(mallory_public)
result("Mallory swaps in her DH key, signed with her own RSA key",
       verify(server_cert, sign(mallory_key, fake_dh), fake_dh))
real_signature = sign(server_key, int_to_bytes(server_public))
result("Mallory swaps in her DH key, reusing the server's real signature",
       verify(server_cert, real_signature, fake_dh))
fake_cert = make_cert("Legacy Bank Mainframe", mallory_key, "Legacy Bank Root CA", mallory_key)
result("Mallory sends a fake 'Legacy Bank Mainframe' certificate claiming the CA issued it",
       cert_valid(fake_cert, ca_cert))
print()

print("3. Attacks on the transaction")
transaction = b"TO:ACC42 AMT:1000"
nonce = secrets.token_bytes(12)
good = gcm_encrypt(client_session, nonce, sign(client_key, transaction) + transaction, b"gen-1|txn-1")
flipped = bytearray(good)
flipped[-20] = flipped[-20] ^ 1
result("Attacker flips one bit of the ciphertext",
       gcm_decrypt(client_session, nonce, bytes(flipped), b"gen-1|txn-1") is not None)
result("Attacker replays transaction 1 as transaction 2",
       gcm_decrypt(client_session, nonce, good, b"gen-1|txn-2") is not None)
forged = b"TO:ACC99 AMT:9999"
result("Attacker sends a transaction signed with their own RSA key",
       verify(client_public, sign(mallory_key, forged), forged))
print()

print("4. ECB pattern leak is gone (same transaction encrypted twice)")
for _ in range(2):
    print("  ", gcm_encrypt(client_session, secrets.token_bytes(12), transaction, b"txn").hex().upper()[:32])
print()

print("5. Perfect forward secrecy (two sessions, same long-term keys)")
for session in (1, 2):
    a_private, a_public = dh_keypair()
    b_private, b_public = dh_keypair()
    print(f"   Session {session} key: {derive_key(dh_shared(a_private, b_public)).hex().upper()[:32]}...")
