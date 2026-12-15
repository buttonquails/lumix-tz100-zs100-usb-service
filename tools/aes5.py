def _xt(a):
    a <<= 1
    return (a ^ 0x11B) & 0xFF if a & 0x100 else a


def _mul(a, b):
    r = 0
    while b:
        if b & 1:
            r ^= a
        a = _xt(a)
        b >>= 1
    return r


SBOX = [0] * 256
INV = [0] * 256
for _v in range(256):
    _inv = 0
    if _v:
        _inv = 1
        for _ in range(254):
            _inv = _mul(_inv, _v)
    _s = _inv
    for _k in range(1, 5):
        _s ^= ((_inv << _k) | (_inv >> (8 - _k))) & 0xFF
    _s ^= 0x63
    SBOX[_v] = _s
    INV[_s] = _v
M2 = [_mul(x, 2) for x in range(256)]
M3 = [_mul(x, 3) for x in range(256)]
M9 = [_mul(x, 9) for x in range(256)]
M11 = [_mul(x, 11) for x in range(256)]
M13 = [_mul(x, 13) for x in range(256)]
M14 = [_mul(x, 14) for x in range(256)]

SHIFT = [(i + 4 * (i % 4)) % 16 for i in range(16)]
INV_SHIFT = [(i - 4 * (i % 4)) % 16 for i in range(16)]


def expand_key(key, rounds=5):
    assert len(key) == 16
    w = list(key)
    rcon = 1
    while len(w) < 16 * (rounds + 1):
        t = w[-4:]
        if len(w) % 16 == 0:
            t = [SBOX[t[1]] ^ rcon, SBOX[t[2]], SBOX[t[3]], SBOX[t[0]]]
            rcon = _xt(rcon)
        w += [w[-16 + i] ^ t[i] for i in range(4)]
    return [w[16 * r:16 * r + 16] for r in range(rounds + 1)]


def encrypt_block(block, rk):
    rounds = len(rk) - 1
    s = [b ^ k for b, k in zip(block, rk[0])]
    for r in range(1, rounds + 1):
        s = [SBOX[s[SHIFT[i]]] for i in range(16)]
        if r != rounds:
            t = s
            s = [0] * 16
            for c in range(0, 16, 4):
                a0, a1, a2, a3 = t[c:c + 4]
                s[c] = M2[a0] ^ M3[a1] ^ a2 ^ a3
                s[c + 1] = a0 ^ M2[a1] ^ M3[a2] ^ a3
                s[c + 2] = a0 ^ a1 ^ M2[a2] ^ M3[a3]
                s[c + 3] = M3[a0] ^ a1 ^ a2 ^ M2[a3]
        s = [b ^ k for b, k in zip(s, rk[r])]
    return bytes(s)


def decrypt_block(block, rk):
    rounds = len(rk) - 1
    s = [b ^ k for b, k in zip(block, rk[rounds])]
    for r in range(rounds - 1, -1, -1):
        s = [INV[s[INV_SHIFT[i]]] ^ rk[r][i] for i in range(16)]
        if r != 0:
            t = s
            s = [0] * 16
            for c in range(0, 16, 4):
                a0, a1, a2, a3 = t[c:c + 4]
                s[c] = M14[a0] ^ M11[a1] ^ M13[a2] ^ M9[a3]
                s[c + 1] = M9[a0] ^ M14[a1] ^ M11[a2] ^ M13[a3]
                s[c + 2] = M13[a0] ^ M9[a1] ^ M14[a2] ^ M11[a3]
                s[c + 3] = M11[a0] ^ M13[a1] ^ M9[a2] ^ M14[a3]
    return bytes(s)


def cbc_decrypt(data, key, iv, rounds=5):
    assert len(data) % 16 == 0
    rk = expand_key(key, rounds)
    out = bytearray()
    prev = iv
    for i in range(0, len(data), 16):
        c = data[i:i + 16]
        p = decrypt_block(c, rk)
        out += bytes(a ^ b for a, b in zip(p, prev))
        prev = c
    return bytes(out)


def cbc_encrypt(data, key, iv, rounds=5):
    assert len(data) % 16 == 0
    rk = expand_key(key, rounds)
    out = bytearray()
    prev = iv
    for i in range(0, len(data), 16):
        c = encrypt_block(bytes(a ^ b for a, b in zip(data[i:i + 16], prev)), rk)
        out += c
        prev = c
    return bytes(out)


def selftest():
    k = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    p = bytes.fromhex("00112233445566778899aabbccddeeff")
    c = bytes.fromhex("69c4e0d86a7b0430d8cdb78070b4c55a")
    rk = expand_key(k, 10)
    assert encrypt_block(p, rk) == c, "FIPS-197 encrypt"
    assert decrypt_block(c, rk) == p, "FIPS-197 decrypt"
    k5 = bytes.fromhex("350481b566d22d5b89dc46775e644622")
    c5 = bytes.fromhex("147069b0d8d7a35b439688d2b8e59278")
    p5 = bytes.fromhex("cd6a60a6c34c6893a76ad12db4d8bdf2")
    rk5 = expand_key(k5, 5)
    assert decrypt_block(c5, rk5) == p5, "GM1 5-round decrypt"
    assert encrypt_block(p5, rk5) == c5, "GM1 5-round encrypt"
    return True


if __name__ == "__main__":
    selftest()
    print("aes5 self-test passed (FIPS-197 10-round + GM1 5-round vectors)")
