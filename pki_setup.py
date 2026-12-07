from rsa_pss import generate_keypair
from common import make_cert, save

print("Making three 2048-bit RSA key pairs (CA, server, client). This takes a few seconds...")
ca_key = generate_keypair(2048)
server_key = generate_keypair(2048)
client_key = generate_keypair(2048)

ca_cert = make_cert("Legacy Bank Root CA", ca_key, "Legacy Bank Root CA", ca_key)
server_cert = make_cert("Legacy Bank Mainframe", server_key, "Legacy Bank Root CA", ca_key)

save("ca_key.json", ca_key)
save("ca_cert.json", ca_cert)
save("server_key.json", server_key)
save("server_cert.json", server_cert)
save("client_key.json", client_key)
save("client_pub.json", {"n": client_key["n"], "e": client_key["e"]})

print("Created in keys/:")
print("  ca_cert.json       Root CA certificate (client trusts this)")
print("  server_key.json    Server RSA private key")
print("  server_cert.json   Server certificate signed by the CA")
print("  client_key.json    Client RSA private key")
print("  client_pub.json    Client public key (server truststore)")
