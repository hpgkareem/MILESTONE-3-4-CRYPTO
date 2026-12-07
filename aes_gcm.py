import hmac

SBOX = bytes.fromhex(
    "637c777bf26b6fc53001672bfed7ab76ca82c97dfa5947f0add4a2af9ca472c0"
    "b7fd9326363ff7cc34a5e5f171d8311504c723c31896059a071280e2eb27b275"
    "09832c1a1b6e5aa0523bd6b329e32f8453d100ed20fcb15b6acbbe394a4c58cf"
    "d0efaafb434d338545f9027f503c9fa851a3408f929d38f5bcb6da2110fff3d2"
    "cd0c13ec5f974417c4a77e3d645d197360814fdc222a908846eeb814de5e0bdb"
    "e0323a0a4906245cc2d3ac629195e479e7c8376d8dd54ea96c56f4ea657aae08"
    "ba78252e1ca6b4c6e8dd741f4bbd8b8a703eb5664803f60e613557b986c11d9e"
    "e1f8981169d98e949b1e87e9ce5528df8ca1890dbfe6426841992d0fb054bb16")
RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40]


def xtime(b):
    b = b << 1
    if b > 0xFF:
        b = b ^ 0x11B
    return b


def xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def expand_key(key):
    words = [list(key[i:i + 4]) for i in range(0, 32, 4)]
    for i in range(8, 60):
        temp = list(words[i - 1])
        if i % 8 == 0:
            temp = temp[1:] + temp[:1]
            temp = [SBOX[b] for b in temp]
            temp[0] = temp[0] ^ RCON[i // 8 - 1]
        elif i % 8 == 4:
            temp = [SBOX[b] for b in temp]
        words.append([a ^ b for a, b in zip(words[i - 8], temp)])
    round_keys = []
    for r in range(15):
        round_keys.append(words[4 * r] + words[4 * r + 1] + words[4 * r + 2] + words[4 * r + 3])
    return round_keys


def mix_column(a):
    return [xtime(a[0]) ^ xtime(a[1]) ^ a[1] ^ a[2] ^ a[3],
            a[0] ^ xtime(a[1]) ^ xtime(a[2]) ^ a[2] ^ a[3],
            a[0] ^ a[1] ^ xtime(a[2]) ^ xtime(a[3]) ^ a[3],
            xtime(a[0]) ^ a[0] ^ a[1] ^ a[2] ^ xtime(a[3])]


def encrypt_block(round_keys, block):
    state = [b ^ k for b, k in zip(block, round_keys[0])]
    for r in range(1, 15):
        state = [SBOX[b] for b in state]
        state = [state[(i + 4 * (i % 4)) % 16] for i in range(16)]
        if r < 14:
            state = mix_column(state[0:4]) + mix_column(state[4:8]) + mix_column(state[8:12]) + mix_column(state[12:16])
        state = [b ^ k for b, k in zip(state, round_keys[r])]
    return bytes(state)


def counter_mode(round_keys, nonce, data):
    out = b""
    for i in range(0, len(data), 16):
        counter_block = nonce + (i // 16 + 2).to_bytes(4, "big")
        out += xor(data[i:i + 16], encrypt_block(round_keys, counter_block))
    return out


def gf_multiply(x, y):
    z = 0
    for i in range(127, -1, -1):
        if (y >> i) & 1:
            z = z ^ x
        if x & 1:
            x = (x >> 1) ^ (0xE1 << 120)
        else:
            x = x >> 1
    return z


def pad16(data):
    return data + bytes(-len(data) % 16)


def make_tag(round_keys, nonce, ciphertext, aad):
    h = int.from_bytes(encrypt_block(round_keys, bytes(16)), "big")
    lengths = (len(aad) * 8).to_bytes(8, "big") + (len(ciphertext) * 8).to_bytes(8, "big")
    data = pad16(aad) + pad16(ciphertext) + lengths
    s = 0
    for i in range(0, len(data), 16):
        s = gf_multiply(s ^ int.from_bytes(data[i:i + 16], "big"), h)
    return xor(s.to_bytes(16, "big"), encrypt_block(round_keys, nonce + (1).to_bytes(4, "big")))


def gcm_encrypt(key, nonce, plaintext, aad):
    round_keys = expand_key(key)
    ciphertext = counter_mode(round_keys, nonce, plaintext)
    return ciphertext + make_tag(round_keys, nonce, ciphertext, aad)


def gcm_decrypt(key, nonce, data, aad):
    round_keys = expand_key(key)
    ciphertext, tag = data[:-16], data[-16:]
    if not hmac.compare_digest(make_tag(round_keys, nonce, ciphertext, aad), tag):
        return None
    return counter_mode(round_keys, nonce, ciphertext)
