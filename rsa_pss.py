import hashlib
import math
import secrets

SMALL_PRIMES = [3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47]


def is_prime(n):
    for p in SMALL_PRIMES:
        if n % p == 0:
            return n == p
    d, r = n - 1, 0
    while d % 2 == 0:
        d = d // 2
        r = r + 1
    for _ in range(40):
        x = pow(secrets.randbelow(n - 3) + 2, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def new_prime(bits):
    while True:
        n = secrets.randbits(bits) | (3 << (bits - 2)) | 1
        if is_prime(n):
            return n


def generate_keypair(bits):
    e = 65537
    while True:
        p = new_prime(bits // 2)
        q = new_prime(bits // 2)
        phi = (p - 1) * (q - 1)
        if p != q and math.gcd(e, phi) == 1:
            return {"n": p * q, "e": e, "d": pow(e, -1, phi)}


def mgf1(seed, length):
    out = b""
    counter = 0
    while len(out) < length:
        out += hashlib.sha256(seed + counter.to_bytes(4, "big")).digest()
        counter = counter + 1
    return out[:length]


def xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def sign(key, message):
    size = key["n"].bit_length() // 8
    salt = secrets.token_bytes(32)
    h = hashlib.sha256(bytes(8) + hashlib.sha256(message).digest() + salt).digest()
    db = bytes(size - 66) + b"\x01" + salt
    masked = bytearray(xor(db, mgf1(h, size - 33)))
    masked[0] = masked[0] & 0x7F
    encoded = bytes(masked) + h + b"\xbc"
    return pow(int.from_bytes(encoded, "big"), key["d"], key["n"]).to_bytes(size, "big")


def verify(key, signature, message):
    size = key["n"].bit_length() // 8
    s = int.from_bytes(signature, "big")
    if len(signature) != size or s >= key["n"]:
        return False
    encoded = pow(s, key["e"], key["n"]).to_bytes(size, "big")
    masked, h = encoded[:size - 33], encoded[size - 33:size - 1]
    if encoded[-1] != 0xBC or masked[0] & 0x80:
        return False
    db = bytearray(xor(masked, mgf1(h, size - 33)))
    db[0] = db[0] & 0x7F
    if db[:size - 66] != bytes(size - 66) or db[size - 66] != 1:
        return False
    salt = bytes(db[-32:])
    return h == hashlib.sha256(bytes(8) + hashlib.sha256(message).digest() + salt).digest()
