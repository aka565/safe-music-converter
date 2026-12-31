"""Pure Python standard-library cryptographic primitives for NCM and QMC decryption.

Zero third-party dependencies, zero network code.
Includes:
- AES-128-ECB (NIST FIPS-197) + strict PKCS#7 padding
- NCM modified RC4 keystream box
- QMC v1 static mask stream cipher
- Tencent TEA tweaked-CBC (16 rounds)
- QMC v2 EKey derivation + Map / segmented RC4 stream ciphers
"""

from __future__ import annotations

import base64
import math
import struct

# ---------------------------------------------------------------------------
# AES-128 (NIST FIPS-197) - pure Python standard library implementation
# ---------------------------------------------------------------------------

_AES_SBOX = (
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
    0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
    0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
    0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
    0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
    0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
    0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
    0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
    0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
    0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
    0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
    0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
    0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
    0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
    0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
)

_AES_INV_SBOX = tuple(_AES_SBOX.index(i) for i in range(256))
_AES_RCON = (0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)


def _gmul(a: int, b: int) -> int:
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return p


_MUL2 = tuple(_gmul(i, 2) for i in range(256))
_MUL3 = tuple(_gmul(i, 3) for i in range(256))
_MUL9 = tuple(_gmul(i, 9) for i in range(256))
_MUL11 = tuple(_gmul(i, 11) for i in range(256))
_MUL13 = tuple(_gmul(i, 13) for i in range(256))
_MUL14 = tuple(_gmul(i, 14) for i in range(256))


def aes128_expand_key(key: bytes) -> tuple[bytes, ...]:
    """Expand a 16-byte AES-128 key into 11 16-byte round keys."""
    if len(key) != 16:
        raise ValueError(f"AES-128 requires a 16-byte key, got {len(key)} bytes")
    words = [list(key[i : i + 4]) for i in range(0, 16, 4)]
    for i in range(4, 44):
        temp = words[i - 1][:]
        if i % 4 == 0:
            temp = [
                _AES_SBOX[temp[1]] ^ _AES_RCON[i // 4],
                _AES_SBOX[temp[2]],
                _AES_SBOX[temp[3]],
                _AES_SBOX[temp[0]],
            ]
        prev = words[i - 4]
        words.append([prev[j] ^ temp[j] for j in range(4)])
    return tuple(
        bytes(words[r * 4] + words[r * 4 + 1] + words[r * 4 + 2] + words[r * 4 + 3])
        for r in range(11)
    )


def aes128_encrypt_block(block: bytes, round_keys: tuple[bytes, ...]) -> bytes:
    """Encrypt one 16-byte block with AES-128."""
    if len(block) != 16:
        raise ValueError("AES block must be 16 bytes")
    rk0 = round_keys[0]
    s = [block[i] ^ rk0[i] for i in range(16)]

    for r in range(1, 10):
        # SubBytes + ShiftRows
        t = [
            _AES_SBOX[s[0]],  _AES_SBOX[s[5]],  _AES_SBOX[s[10]], _AES_SBOX[s[15]],
            _AES_SBOX[s[4]],  _AES_SBOX[s[9]],  _AES_SBOX[s[14]], _AES_SBOX[s[3]],
            _AES_SBOX[s[8]],  _AES_SBOX[s[13]], _AES_SBOX[s[2]],  _AES_SBOX[s[7]],
            _AES_SBOX[s[12]], _AES_SBOX[s[1]],  _AES_SBOX[s[6]],  _AES_SBOX[s[11]],
        ]
        # MixColumns + AddRoundKey
        rk = round_keys[r]
        s = [0] * 16
        for c in range(0, 16, 4):
            a0, a1, a2, a3 = t[c], t[c + 1], t[c + 2], t[c + 3]
            s[c] = (_MUL2[a0] ^ _MUL3[a1] ^ a2 ^ a3) ^ rk[c]
            s[c + 1] = (a0 ^ _MUL2[a1] ^ _MUL3[a2] ^ a3) ^ rk[c + 1]
            s[c + 2] = (a0 ^ a1 ^ _MUL2[a2] ^ _MUL3[a3]) ^ rk[c + 2]
            s[c + 3] = (_MUL3[a0] ^ a1 ^ a2 ^ _MUL2[a3]) ^ rk[c + 3]

    rk10 = round_keys[10]
    return bytes((
        _AES_SBOX[s[0]] ^ rk10[0],   _AES_SBOX[s[5]] ^ rk10[1],
        _AES_SBOX[s[10]] ^ rk10[2],  _AES_SBOX[s[15]] ^ rk10[3],
        _AES_SBOX[s[4]] ^ rk10[4],   _AES_SBOX[s[9]] ^ rk10[5],
        _AES_SBOX[s[14]] ^ rk10[6],  _AES_SBOX[s[3]] ^ rk10[7],
        _AES_SBOX[s[8]] ^ rk10[8],   _AES_SBOX[s[13]] ^ rk10[9],
        _AES_SBOX[s[2]] ^ rk10[10],  _AES_SBOX[s[7]] ^ rk10[11],
        _AES_SBOX[s[12]] ^ rk10[12], _AES_SBOX[s[1]] ^ rk10[13],
        _AES_SBOX[s[6]] ^ rk10[14],  _AES_SBOX[s[11]] ^ rk10[15],
    ))


def aes128_decrypt_block(block: bytes, round_keys: tuple[bytes, ...]) -> bytes:
    """Decrypt one 16-byte block with AES-128."""
    if len(block) != 16:
        raise ValueError("AES block must be 16 bytes")
    rk10 = round_keys[10]
    s = [block[i] ^ rk10[i] for i in range(16)]

    for r in range(9, 0, -1):
        # InvShiftRows + InvSubBytes + AddRoundKey
        rk = round_keys[r]
        t = [
            _AES_INV_SBOX[s[0]] ^ rk[0],   _AES_INV_SBOX[s[13]] ^ rk[1],
            _AES_INV_SBOX[s[10]] ^ rk[2],  _AES_INV_SBOX[s[7]] ^ rk[3],
            _AES_INV_SBOX[s[4]] ^ rk[4],   _AES_INV_SBOX[s[1]] ^ rk[5],
            _AES_INV_SBOX[s[14]] ^ rk[6],  _AES_INV_SBOX[s[11]] ^ rk[7],
            _AES_INV_SBOX[s[8]] ^ rk[8],   _AES_INV_SBOX[s[5]] ^ rk[9],
            _AES_INV_SBOX[s[2]] ^ rk[10],  _AES_INV_SBOX[s[15]] ^ rk[11],
            _AES_INV_SBOX[s[12]] ^ rk[12], _AES_INV_SBOX[s[9]] ^ rk[13],
            _AES_INV_SBOX[s[6]] ^ rk[14],  _AES_INV_SBOX[s[3]] ^ rk[15],
        ]
        # InvMixColumns
        s = [0] * 16
        for c in range(0, 16, 4):
            a0, a1, a2, a3 = t[c], t[c + 1], t[c + 2], t[c + 3]
            s[c] = _MUL14[a0] ^ _MUL11[a1] ^ _MUL13[a2] ^ _MUL9[a3]
            s[c + 1] = _MUL9[a0] ^ _MUL14[a1] ^ _MUL11[a2] ^ _MUL13[a3]
            s[c + 2] = _MUL13[a0] ^ _MUL9[a1] ^ _MUL14[a2] ^ _MUL11[a3]
            s[c + 3] = _MUL11[a0] ^ _MUL13[a1] ^ _MUL9[a2] ^ _MUL14[a3]

    rk0 = round_keys[0]
    return bytes((
        _AES_INV_SBOX[s[0]] ^ rk0[0],   _AES_INV_SBOX[s[13]] ^ rk0[1],
        _AES_INV_SBOX[s[10]] ^ rk0[2],  _AES_INV_SBOX[s[7]] ^ rk0[3],
        _AES_INV_SBOX[s[4]] ^ rk0[4],   _AES_INV_SBOX[s[1]] ^ rk0[5],
        _AES_INV_SBOX[s[14]] ^ rk0[6],  _AES_INV_SBOX[s[11]] ^ rk0[7],
        _AES_INV_SBOX[s[8]] ^ rk0[8],   _AES_INV_SBOX[s[5]] ^ rk0[9],
        _AES_INV_SBOX[s[2]] ^ rk0[10],  _AES_INV_SBOX[s[15]] ^ rk0[11],
        _AES_INV_SBOX[s[12]] ^ rk0[12], _AES_INV_SBOX[s[9]] ^ rk0[13],
        _AES_INV_SBOX[s[6]] ^ rk0[14],  _AES_INV_SBOX[s[3]] ^ rk0[15],
    ))


def pkcs7_pad(data: bytes, block_size: int = 16) -> bytes:
    """Apply PKCS#7 padding."""
    pad_len = block_size - (len(data) % block_size)
    return data + bytes([pad_len]) * pad_len


def pkcs7_unpad(data: bytes, block_size: int = 16) -> bytes:
    """Remove and strictly validate PKCS#7 padding."""
    if not data or len(data) % block_size != 0:
        raise ValueError("Invalid padded data length")
    pad_len = data[-1]
    if pad_len < 1 or pad_len > block_size:
        raise ValueError("Invalid PKCS#7 padding byte")
    if data[-pad_len:] != bytes([pad_len]) * pad_len:
        raise ValueError("Corrupted PKCS#7 padding")
    return data[:-pad_len]


def aes128_ecb_encrypt(plaintext: bytes, key: bytes) -> bytes:
    """Encrypt arbitrary-length data using AES-128-ECB with PKCS#7 padding."""
    padded = pkcs7_pad(plaintext, 16)
    rks = aes128_expand_key(key)
    return b"".join(
        aes128_encrypt_block(padded[i : i + 16], rks) for i in range(0, len(padded), 16)
    )


def aes128_ecb_decrypt(ciphertext: bytes, key: bytes) -> bytes:
    """Decrypt AES-128-ECB ciphertext and strip verified PKCS#7 padding."""
    if not ciphertext or len(ciphertext) % 16 != 0:
        raise ValueError("AES-128-ECB ciphertext length must be a positive multiple of 16")
    rks = aes128_expand_key(key)
    plain = b"".join(
        aes128_decrypt_block(ciphertext[i : i + 16], rks)
        for i in range(0, len(ciphertext), 16)
    )
    return pkcs7_unpad(plain, 16)


# ---------------------------------------------------------------------------
# High-throughput XOR helper (standard library only)
# ---------------------------------------------------------------------------


def xor_repeating_key(data: bytes, key: bytes) -> bytes:
    """XOR data with a repeating key using big-int arithmetic for fast pure-Python speed."""
    if not data:
        return b""
    klen = len(key)
    if klen == 0:
        raise ValueError("XOR key cannot be empty")
    reps = (len(data) + klen - 1) // klen
    stream = (key * reps)[: len(data)]
    return (
        int.from_bytes(data, "little") ^ int.from_bytes(stream, "little")
    ).to_bytes(len(data), "little")


# ---------------------------------------------------------------------------
# NCM modified RC4 stream cipher
# ---------------------------------------------------------------------------


def ncm_build_audio_mask(rc4_key: bytes) -> bytes:
    """Build the 256-byte repeating audio XOR mask for NCM streams.

    The returned 256-byte table is pre-rotated so that audio byte at 0-based
    offset ``i`` is decrypted via ``data[i] ^ mask[i & 0xFF]``.
    """
    if not rc4_key:
        raise ValueError("NCM RC4 key is empty")
    sbox = bytearray(range(256))
    klen = len(rc4_key)
    j = 0
    for i in range(256):
        j = (j + sbox[i] + rc4_key[i % klen]) & 0xFF
        sbox[i], sbox[j] = sbox[j], sbox[i]

    box = bytearray(256)
    for i in range(256):
        box[i] = sbox[(sbox[i] + sbox[(i + sbox[i]) & 0xFF]) & 0xFF]
    # Audio byte i uses box[(i + 1) & 0xFF]; pre-rotate by 1 for direct indexing.
    return bytes(box[1:] + box[:1])


def ncm_transform_chunk(chunk: bytes, mask256: bytes, offset: int = 0) -> bytes:
    """Transform an NCM audio chunk starting at the given stream offset."""
    if not chunk:
        return b""
    phase = offset & 0xFF
    rotated = mask256 if phase == 0 else mask256[phase:] + mask256[:phase]
    return xor_repeating_key(chunk, rotated)


# ---------------------------------------------------------------------------
# QMC v1 static cipher
# ---------------------------------------------------------------------------

QMC1_KEY_LEN = 128
QMC1_BOUNDARY = 0x7FFF

QMC1_STATIC_KEY = bytes((
    0xC3, 0x4A, 0xD6, 0xCA, 0x90, 0x67, 0xF7, 0x52, 0xD8, 0xA1, 0x66, 0x62, 0x9F, 0x5B, 0x09, 0x00,
    0xC3, 0x5E, 0x95, 0x23, 0x9F, 0x13, 0x11, 0x7E, 0xD8, 0x92, 0x3F, 0xBC, 0x90, 0xBB, 0x74, 0x0E,
    0xC3, 0x47, 0x74, 0x3D, 0x90, 0xAA, 0x3F, 0x51, 0xD8, 0xF4, 0x11, 0x84, 0x9F, 0xDE, 0x95, 0x1D,
    0xC3, 0xC6, 0x09, 0xD5, 0x9F, 0xFA, 0x66, 0xF9, 0xD8, 0xF0, 0xF7, 0xA0, 0x90, 0xA1, 0xD6, 0xF3,
    0xC3, 0xF3, 0xD6, 0xA1, 0x90, 0xA0, 0xF7, 0xF0, 0xD8, 0xF9, 0x66, 0xFA, 0x9F, 0xD5, 0x09, 0xC6,
    0xC3, 0x1D, 0x95, 0xDE, 0x9F, 0x84, 0x11, 0xF4, 0xD8, 0x51, 0x3F, 0xAA, 0x90, 0x3D, 0x74, 0x47,
    0xC3, 0x0E, 0x74, 0xBB, 0x90, 0xBC, 0x3F, 0x92, 0xD8, 0x7E, 0x11, 0x13, 0x9F, 0x23, 0x95, 0x5E,
    0xC3, 0x00, 0x09, 0x5B, 0x9F, 0x62, 0x66, 0xA1, 0xD8, 0x52, 0xF7, 0x67, 0x90, 0xCA, 0xD6, 0x4A,
))


def qmc1_transform(data: bytes, key128: bytes, offset_start: int = 0) -> bytes:
    """Apply QMC v1 static/map transformation over a chunk starting at offset_start."""
    if not data:
        return b""
    out = bytearray(data)
    pos = offset_start
    idx = 0
    total = len(out)
    while idx < total:
        if pos <= QMC1_BOUNDARY:
            take = min(QMC1_BOUNDARY + 1 - pos, total - idx)
            phase = pos % QMC1_KEY_LEN
        else:
            rem = pos % QMC1_BOUNDARY
            take = min(QMC1_BOUNDARY - rem, total - idx)
            phase = rem % QMC1_KEY_LEN
        rotated = key128 if phase == 0 else key128[phase:] + key128[:phase]
        out[idx : idx + take] = xor_repeating_key(bytes(out[idx : idx + take]), rotated)
        idx += take
        pos += take
    return bytes(out)


# ---------------------------------------------------------------------------
# Tencent TEA (16-round tweaked CBC) & QMC v2 EKey derivation
# ---------------------------------------------------------------------------

_TEA_DELTA = 0x9E3779B9
_TEA_ROUNDS = 16
_TEA_SALT_LEN = 2
_TEA_ZERO_LEN = 7

_EKEY_V2_PREFIX = base64.b64encode(b"QQMusic EncV2,Key:")
_EKEY_V2_KEY1 = bytes((
    0x33, 0x38, 0x36, 0x5A, 0x4A, 0x59, 0x21, 0x40,
    0x23, 0x2A, 0x24, 0x25, 0x5E, 0x26, 0x29, 0x28,
))
_EKEY_V2_KEY2 = bytes((
    0x2A, 0x2A, 0x23, 0x21, 0x28, 0x23, 0x24, 0x25,
    0x26, 0x5E, 0x61, 0x31, 0x63, 0x5A, 0x2C, 0x54,
))


def _tea_mix(val: int, acc: int, k1: int, k2: int) -> int:
    left = ((val << 4) & 0xFFFFFFFF) + k1
    right = (val >> 5) + k2
    mid = (acc + val) & 0xFFFFFFFF
    return (left ^ mid ^ right) & 0xFFFFFFFF


def tea_decrypt_block(block: int, key_words: tuple[int, int, int, int]) -> int:
    """Decrypt a 64-bit big-endian block using 16-round TEA."""
    hi = (block >> 32) & 0xFFFFFFFF
    lo = block & 0xFFFFFFFF
    acc = (_TEA_DELTA * _TEA_ROUNDS) & 0xFFFFFFFF
    for _ in range(_TEA_ROUNDS):
        lo = (lo - _tea_mix(hi, acc, key_words[2], key_words[3])) & 0xFFFFFFFF
        hi = (hi - _tea_mix(lo, acc, key_words[0], key_words[1])) & 0xFFFFFFFF
        acc = (acc - _TEA_DELTA) & 0xFFFFFFFF
    return (hi << 32) | lo


def tea_cbc_decrypt(ciphertext: bytes, key16: bytes) -> bytes:
    """Decrypt Tencent tweaked-CBC TEA ciphertext and strip padding."""
    if len(key16) != 16:
        raise ValueError("TEA key must be 16 bytes")
    if len(ciphertext) < 16 or len(ciphertext) % 8 != 0:
        raise ValueError(f"Invalid TEA ciphertext length: {len(ciphertext)}")
    words = struct.unpack(">IIII", key16)
    iv_prev = 0
    iv_cur = 0
    plain = bytearray()
    for i in range(0, len(ciphertext), 8):
        block = int.from_bytes(ciphertext[i : i + 8], "big")
        mixed = (block ^ iv_cur) & 0xFFFFFFFFFFFFFFFF
        next_iv = tea_decrypt_block(mixed, words)
        chunk = (next_iv ^ iv_prev) & 0xFFFFFFFFFFFFFFFF
        plain.extend(chunk.to_bytes(8, "big"))
        iv_prev = block
        iv_cur = next_iv

    pad_len = plain[0] & 0b111
    body_start = 1 + pad_len + _TEA_SALT_LEN
    body_end = len(ciphertext) - _TEA_ZERO_LEN
    if body_start > body_end or any(plain[body_end:]):
        raise ValueError("TEA trailing zero verification failed")
    return bytes(plain[body_start:body_end])


def _f32(x: float) -> float:
    return struct.unpack("f", struct.pack("f", x))[0]


def _make_simple_key_8() -> bytes:
    out = bytearray()
    for i in range(8):
        val = abs(math.tan(_f32(106.0 + _f32(i * _f32(0.1)))))
        out.append(max(0, min(int(_f32(_f32(val) * 100.0)), 255)))
    return bytes(out)


_SIMPLE_KEY_8 = _make_simple_key_8()


def _decrypt_ekey_v1(ekey: bytes) -> bytes:
    decoded = base64.b64decode(ekey, validate=True)
    if len(decoded) < 16:
        raise ValueError("Decoded EKey v1 payload is too short")
    header, cipher = decoded[:8], decoded[8:]
    tea_key = bytearray()
    for sk, hk in zip(_SIMPLE_KEY_8, header):
        tea_key.append(sk)
        tea_key.append(hk)
    return header + tea_cbc_decrypt(cipher, bytes(tea_key))


def derive_qmc2_master_key(ekey: bytes) -> bytes:
    """Derive raw QMC v2 master key from an embedded EKey string."""
    if ekey.startswith(_EKEY_V2_PREFIX):
        payload = base64.b64decode(ekey[len(_EKEY_V2_PREFIX) :], validate=True)
        payload = tea_cbc_decrypt(payload, _EKEY_V2_KEY1)
        payload = tea_cbc_decrypt(payload, _EKEY_V2_KEY2)
        zero = payload.find(b"\x00")
        inner = payload if zero == -1 else payload[:zero]
        return _decrypt_ekey_v1(inner)
    return _decrypt_ekey_v1(ekey)


# ---------------------------------------------------------------------------
# QMC v2 stream ciphers (Map / segmented RC4)
# ---------------------------------------------------------------------------

_MAP_LEN = 128
_MAP_MAGIC = 71214
_RC4_FIRST_SEGMENT = 0x80
_RC4_SEGMENT = 0x1400
_RC4_STREAM_CACHE = _RC4_SEGMENT + 512


def _compress_map_key_legacy(long_key: bytes) -> bytes:
    """Exact QMC2 key-compression formula matching the public specification."""
    n = len(long_key)
    if n == 0:
        raise ValueError("Empty QMC2 Map key")
    out = bytearray(_MAP_LEN)
    for i in range(_MAP_LEN):
        idx = (i * i + _MAP_MAGIC) % n
        shift = (idx + 4) % 8
        val = long_key[idx]
        out[i] = ((val << shift) | (val >> shift)) & 0xFF
    return bytes(out)


def _qmc2_key_hash(key: bytes) -> float:
    h = 1
    for value in key:
        if value == 0:
            continue
        nxt = (h * value) & 0xFFFFFFFF
        if nxt == 0 or nxt <= h:
            break
        h = nxt
    return float(h)


def _qmc2_segment_key(seg_id: int, seed: int, key_hash: float) -> int:
    if seed == 0:
        return 0
    denom = ((seg_id + 1) * seed) & 0xFFFFFFFFFFFFFFFF
    return int(key_hash / float(denom) * 100.0)


class Qmc2MapStream:
    """QMC v2 Map stream cipher for master keys <= 300 bytes."""

    def __init__(self, master_key: bytes) -> None:
        self._key128 = _compress_map_key_legacy(master_key)

    def decrypt(self, data: bytes, offset: int = 0) -> bytes:
        return qmc1_transform(data, self._key128, offset)


class Qmc2Rc4Stream:
    """QMC v2 segmented RC4 stream cipher for master keys > 300 bytes."""

    def __init__(self, master_key: bytes) -> None:
        self._key = bytes(master_key)
        n = len(self._key)
        state = [i & 0xFF for i in range(n)]
        j = 0
        for i in range(n):
            j = (j + state[i] + self._key[i % n]) % n
            state[i], state[j] = state[j], state[i]
        self._state = state
        self._n = n
        self._i = 0
        self._j = 0
        self._hash = _qmc2_key_hash(self._key)
        self._stream = bytes(self._next_byte() for _ in range(_RC4_STREAM_CACHE))

    def _next_byte(self) -> int:
        n = self._n
        self._i = (self._i + 1) % n
        self._j = (self._j + self._state[self._i]) % n
        self._state[self._i], self._state[self._j] = (
            self._state[self._j],
            self._state[self._i],
        )
        return self._state[(self._state[self._i] + self._state[self._j]) % n]

    def decrypt(self, data: bytes, offset: int = 0) -> bytes:
        if not data:
            return b""
        out = bytearray(data)
        n = len(self._key)
        total = len(out)
        pos = offset
        start = 0

        if pos < _RC4_FIRST_SEGMENT:
            take = min(_RC4_FIRST_SEGMENT - pos, total)
            for idx in range(take):
                p = pos + idx
                k_idx = _qmc2_segment_key(p, self._key[p % n], self._hash) % n
                out[idx] ^= self._key[k_idx]
            start += take
            pos += take

        while start < total:
            seg_id = pos // _RC4_SEGMENT
            block_off = pos % _RC4_SEGMENT
            seed = self._key[seg_id % n]
            skip = _qmc2_segment_key(seg_id, seed, self._hash) & 0x1FF
            take = min(_RC4_SEGMENT - block_off, total - start)
            stream_slice = self._stream[skip + block_off : skip + block_off + take]
            out[start : start + take] = xor_repeating_key(
                bytes(out[start : start + take]), stream_slice
            )
            start += take
            pos += take

        return bytes(out)


def make_qmc2_stream(master_key: bytes) -> Qmc2MapStream | Qmc2Rc4Stream:
    """Create the appropriate QMC v2 stream cipher based on master key length."""
    if not master_key:
        raise ValueError("QMC v2 master key cannot be empty")
    if len(master_key) <= 300:
        return Qmc2MapStream(master_key)
    return Qmc2Rc4Stream(master_key)


# ---------------------------------------------------------------------------
# QQ Music legacy TM header repair (.tm0 / .tm2 / .tm3 / .tm6 -> M4A)
# ---------------------------------------------------------------------------

TM_M4A_HEADER = bytes((0x00, 0x00, 0x00, 0x20, 0x66, 0x74, 0x79, 0x70))


# ---------------------------------------------------------------------------
# KuGou KGM / KGMA / VPR offline stream cipher (v2/v3/v4, pure code tables)
# ---------------------------------------------------------------------------

KGM_MAGIC = bytes((
    0x7C, 0xD5, 0x32, 0xEB, 0x86, 0x02, 0x7F, 0x4B,
    0xA8, 0xAF, 0xA6, 0x8E, 0x0F, 0xFF, 0x99, 0x14,
))

VPR_MAGIC = bytes((
    0x05, 0x28, 0xBC, 0x96, 0xE9, 0xE4, 0x5A, 0x43,
    0x91, 0xAA, 0xBD, 0xD0, 0x7A, 0xF5, 0x36, 0x31,
))

KGM_TABLE_1 = bytes((
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x01, 0x21, 0x01, 0x61, 0x01, 0x21, 0x01, 0xE1, 0x01, 0x21, 0x01, 0x61, 0x01, 0x21, 0x01,
    0xD2, 0x23, 0x02, 0x02, 0x42, 0x42, 0x02, 0x02, 0xC2, 0xC2, 0x02, 0x02, 0x42, 0x42, 0x02, 0x02,
    0xD3, 0xD3, 0x02, 0x03, 0x63, 0x43, 0x63, 0x03, 0xE3, 0xC3, 0xE3, 0x03, 0x63, 0x43, 0x63, 0x03,
    0x94, 0xB4, 0x94, 0x65, 0x04, 0x04, 0x04, 0x04, 0x84, 0x84, 0x84, 0x84, 0x04, 0x04, 0x04, 0x04,
    0x95, 0x95, 0x95, 0x95, 0x04, 0x05, 0x25, 0x05, 0xE5, 0x85, 0xA5, 0x85, 0xE5, 0x05, 0x25, 0x05,
    0xD6, 0xB6, 0x96, 0xB6, 0xD6, 0x27, 0x06, 0x06, 0xC6, 0xC6, 0x86, 0x86, 0xC6, 0xC6, 0x06, 0x06,
    0xD7, 0xD7, 0x97, 0x97, 0xD7, 0xD7, 0x06, 0x07, 0xE7, 0xC7, 0xE7, 0x87, 0xE7, 0xC7, 0xE7, 0x07,
    0x18, 0x38, 0x18, 0x78, 0x18, 0x38, 0x18, 0xE9, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08,
    0x19, 0x19, 0x19, 0x19, 0x19, 0x19, 0x19, 0x19, 0x08, 0x09, 0x29, 0x09, 0x69, 0x09, 0x29, 0x09,
    0xDA, 0x3A, 0x1A, 0x3A, 0x5A, 0x3A, 0x1A, 0x3A, 0xDA, 0x2B, 0x0A, 0x0A, 0x4A, 0x4A, 0x0A, 0x0A,
    0xDB, 0xDB, 0x1B, 0x1B, 0x5B, 0x5B, 0x1B, 0x1B, 0xDB, 0xDB, 0x0A, 0x0B, 0x6B, 0x4B, 0x6B, 0x0B,
    0x9C, 0xBC, 0x9C, 0x7C, 0x1C, 0x3C, 0x1C, 0x7C, 0x9C, 0xBC, 0x9C, 0x6D, 0x0C, 0x0C, 0x0C, 0x0C,
    0x9D, 0x9D, 0x9D, 0x9D, 0x1D, 0x1D, 0x1D, 0x1D, 0x9D, 0x9D, 0x9D, 0x9D, 0x0C, 0x0D, 0x2D, 0x0D,
    0xDE, 0xBE, 0x9E, 0xBE, 0xDE, 0x3E, 0x1E, 0x3E, 0xDE, 0xBE, 0x9E, 0xBE, 0xDE, 0x2F, 0x0E, 0x0E,
    0xDF, 0xDF, 0x9F, 0x9F, 0xDF, 0xDF, 0x1F, 0x1F, 0xDF, 0xDF, 0x9F, 0x9F, 0xDF, 0xDF, 0x0E, 0x0F,
    0x00, 0x20, 0x00, 0x60, 0x00, 0x20, 0x00, 0xE0, 0x00, 0x20, 0x00, 0x60, 0x00, 0x20, 0x00, 0xF1,
))

KGM_TABLE_2 = bytes((
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x01, 0x23, 0x01, 0x67, 0x01, 0x23, 0x01, 0xEF, 0x01, 0x23, 0x01, 0x67, 0x01, 0x23, 0x01,
    0xDF, 0x21, 0x02, 0x02, 0x46, 0x46, 0x02, 0x02, 0xCE, 0xCE, 0x02, 0x02, 0x46, 0x46, 0x02, 0x02,
    0xDE, 0xDE, 0x02, 0x03, 0x65, 0x47, 0x65, 0x03, 0xED, 0xCF, 0xED, 0x03, 0x65, 0x47, 0x65, 0x03,
    0x9D, 0xBF, 0x9D, 0x63, 0x04, 0x04, 0x04, 0x04, 0x8C, 0x8C, 0x8C, 0x8C, 0x04, 0x04, 0x04, 0x04,
    0x9C, 0x9C, 0x9C, 0x9C, 0x04, 0x05, 0x27, 0x05, 0xEB, 0x8D, 0xAF, 0x8D, 0xEB, 0x05, 0x27, 0x05,
    0xDB, 0xBD, 0x9F, 0xBD, 0xDB, 0x25, 0x06, 0x06, 0xCA, 0xCA, 0x8E, 0x8E, 0xCA, 0xCA, 0x06, 0x06,
    0xDA, 0xDA, 0x9E, 0x9E, 0xDA, 0xDA, 0x06, 0x07, 0xE9, 0xCB, 0xE9, 0x8F, 0xE9, 0xCB, 0xE9, 0x07,
    0x19, 0x3B, 0x19, 0x7F, 0x19, 0x3B, 0x19, 0xE7, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08,
    0x18, 0x18, 0x18, 0x18, 0x18, 0x18, 0x18, 0x18, 0x08, 0x09, 0x2B, 0x09, 0x6F, 0x09, 0x2B, 0x09,
    0xD7, 0x39, 0x1B, 0x39, 0x5F, 0x39, 0x1B, 0x39, 0xD7, 0x29, 0x0A, 0x0A, 0x4E, 0x4E, 0x0A, 0x0A,
    0xD6, 0xD6, 0x1A, 0x1A, 0x5E, 0x5E, 0x1A, 0x1A, 0xD6, 0xD6, 0x0A, 0x0B, 0x6D, 0x4F, 0x6D, 0x0B,
    0x95, 0xB7, 0x95, 0x7B, 0x1D, 0x3F, 0x1D, 0x7B, 0x95, 0xB7, 0x95, 0x6B, 0x0C, 0x0C, 0x0C, 0x0C,
    0x94, 0x94, 0x94, 0x94, 0x1C, 0x1C, 0x1C, 0x1C, 0x94, 0x94, 0x94, 0x94, 0x0C, 0x0D, 0x2F, 0x0D,
    0xD3, 0xB5, 0x97, 0xB5, 0xD3, 0x3D, 0x1F, 0x3D, 0xD3, 0xB5, 0x97, 0xB5, 0xD3, 0x2D, 0x0E, 0x0E,
    0xD2, 0xD2, 0x96, 0x96, 0xD2, 0xD2, 0x1E, 0x1E, 0xD2, 0xD2, 0x96, 0x96, 0xD2, 0xD2, 0x0E, 0x0F,
    0x00, 0x22, 0x00, 0x66, 0x00, 0x22, 0x00, 0xEE, 0x00, 0x22, 0x00, 0x66, 0x00, 0x22, 0x00, 0xFE,
))

KGM_MASK_V2_PRE_DEF = bytes((
    0xB8, 0xD5, 0x3D, 0xB2, 0xE9, 0xAF, 0x78, 0x8C, 0x83, 0x33, 0x71, 0x51, 0x76, 0xA0, 0xCD, 0x37,
    0x2F, 0x3E, 0x35, 0x8D, 0xA9, 0xBE, 0x98, 0xB7, 0xE7, 0x8C, 0x22, 0xCE, 0x5A, 0x61, 0xDF, 0x68,
    0x69, 0x89, 0xFE, 0xA5, 0xB6, 0xDE, 0xA9, 0x77, 0xFC, 0xC8, 0xBD, 0xBD, 0xE5, 0x6D, 0x3E, 0x5A,
    0x36, 0xEF, 0x69, 0x4E, 0xBE, 0xE1, 0xE9, 0x66, 0x1C, 0xF3, 0xD9, 0x02, 0xB6, 0xF2, 0x12, 0x9B,
    0x44, 0xD0, 0x6F, 0xB9, 0x35, 0x89, 0xB6, 0x46, 0x6D, 0x73, 0x82, 0x06, 0x69, 0xC1, 0xED, 0xD7,
    0x85, 0xC2, 0x30, 0xDF, 0xA2, 0x62, 0xBE, 0x79, 0x2D, 0x62, 0x62, 0x3D, 0x0D, 0x7E, 0xBE, 0x48,
    0x89, 0x23, 0x02, 0xA0, 0xE4, 0xD5, 0x75, 0x51, 0x32, 0x02, 0x53, 0xFD, 0x16, 0x3A, 0x21, 0x3B,
    0x16, 0x0F, 0xC3, 0xB2, 0xBB, 0xB3, 0xE2, 0xBA, 0x3A, 0x3D, 0x13, 0xEC, 0xF6, 0x01, 0x45, 0x84,
    0xA5, 0x70, 0x0F, 0x93, 0x49, 0x0C, 0x64, 0xCD, 0x31, 0xD5, 0xCC, 0x4C, 0x07, 0x01, 0x9E, 0x00,
    0x1A, 0x23, 0x90, 0xBF, 0x88, 0x1E, 0x3B, 0xAB, 0xA6, 0x3E, 0xC4, 0x73, 0x47, 0x10, 0x7E, 0x3B,
    0x5E, 0xBC, 0xE3, 0x00, 0x84, 0xFF, 0x09, 0xD4, 0xE0, 0x89, 0x0F, 0x5B, 0x58, 0x70, 0x4F, 0xFB,
    0x65, 0xD8, 0x5C, 0x53, 0x1B, 0xD3, 0xC8, 0xC6, 0xBF, 0xEF, 0x98, 0xB0, 0x50, 0x4F, 0x0F, 0xEA,
    0xE5, 0x83, 0x58, 0x8C, 0x28, 0x2C, 0x84, 0x67, 0xCD, 0xD0, 0x9E, 0x47, 0xDB, 0x27, 0x50, 0xCA,
    0xF4, 0x63, 0x63, 0xE8, 0x97, 0x7F, 0x1B, 0x4B, 0x0C, 0xC2, 0xC1, 0x21, 0x4C, 0xCC, 0x58, 0xF5,
    0x94, 0x52, 0xA3, 0xF3, 0xD3, 0xE0, 0x68, 0xF4, 0x00, 0x23, 0xF3, 0x5E, 0x0A, 0x7B, 0x93, 0xDD,
    0xAB, 0x12, 0xB2, 0x13, 0xE8, 0x84, 0xD7, 0xA7, 0x9F, 0x0F, 0x32, 0x4C, 0x55, 0x1D, 0x04, 0x36,
    0x52, 0xDC, 0x03, 0xF3, 0xF9, 0x4E, 0x42, 0xE9, 0x3D, 0x61, 0xEF, 0x7C, 0xB6, 0xB3, 0x93, 0x50,
))

KGM_VPR_MASK_DIFF = bytes((
    0x25, 0xDF, 0xE8, 0xA6, 0x75, 0x1E, 0x75, 0x0E,
    0x2F, 0x80, 0xF3, 0x2D, 0xB8, 0xB6, 0xE3, 0x11,
    0x00,
))

_KGM_SCRAMBLE = bytes(v ^ ((v & 0x0F) << 4) for v in range(256))


def _kgm_block_pub_value(block_idx: int) -> int:
    offset = block_idx
    val = 0
    while offset >= 0x11:
        val ^= KGM_TABLE_1[offset % 272]
        offset >>= 4
        val ^= KGM_TABLE_2[offset % 272]
        offset >>= 4
    return val


class KgmStream:
    """Fast chunked stream decryptor for KuGou KGM / KGMA / VPR v2-v4."""

    def __init__(self, header_key16: bytes, *, is_vpr: bool = False) -> None:
        if len(header_key16) != 16:
            raise ValueError("KGM file key must be 16 bytes")
        self._own_key = header_key16 + b"\x00"  # 17 bytes
        self._is_vpr = is_vpr
        # Precompute 17 byte-translation tables for med8 = scramble(cipher ^ own_key[pos % 17])
        self._own_tables = tuple(
            bytes(_KGM_SCRAMBLE[v ^ self._own_key[k]] for v in range(256))
            for k in range(17)
        )
        # Precompute 17 phases x 256 pub values -> 16-byte mask block (includes VPR diff if needed)
        phase_blocks: list[list[bytes]] = []
        for phase in range(17):
            base_off = phase * 16
            per_pub: list[bytes] = []
            for pub_val in range(256):
                blk = bytearray(16)
                for col in range(16):
                    pos272 = base_off + col
                    m = _KGM_SCRAMBLE[KGM_MASK_V2_PRE_DEF[pos272] ^ pub_val]
                    if is_vpr:
                        m ^= KGM_VPR_MASK_DIFF[pos272 % 17]
                    blk[col] = m
                per_pub.append(bytes(blk))
            phase_blocks.append(per_pub)
        self._phase_blocks = phase_blocks

    def decrypt(self, data: bytes, offset: int = 0) -> bytes:
        if not data:
            return b""
        n = len(data)
        # Step 1: fast C-level per-stride translate for own_key + scramble
        med = bytearray(n)
        for lane in range(17):
            start = (lane - (offset % 17)) % 17
            if start < n:
                med[start::17] = data[start::17].translate(self._own_tables[lane])

        # Step 2: build 16-byte aligned mask stream across the chunk
        first_blk = offset >> 4
        last_blk = (offset + n - 1) >> 4
        lead_skip = offset & 0x0F
        phase_blocks = self._phase_blocks
        parts = [
            phase_blocks[bi % 17][_kgm_block_pub_value(bi)]
            for bi in range(first_blk, last_blk + 1)
        ]
        mask_stream = b"".join(parts)[lead_skip : lead_skip + n]
        return (
            int.from_bytes(med, "little") ^ int.from_bytes(mask_stream, "little")
        ).to_bytes(n, "little")


# ---------------------------------------------------------------------------
# KuWo KWM offline key derivation (32-byte repeating XOR mask)
# ---------------------------------------------------------------------------

KWM_MAGIC_1 = b"yeelion-kuwo-tme"
KWM_MAGIC_2 = b"yeelion-kuwo\x00\x00\x00\x00"
_KWM_PREDEFINED_KEY = b"MoOtOiTvINGwd2E6n0E1i7L5t2IoOoNk"


def kwm_derive_mask(file_key8: bytes) -> bytes:
    """Derive the 32-byte KuWo KWM repeating XOR key from header bytes 0x18..0x20."""
    if len(file_key8) != 8:
        raise ValueError("KWM header key must be 8 bytes")
    key_u64 = int.from_bytes(file_key8, "little", signed=False)
    key_str = str(key_u64).encode("ascii")
    trimmed = (key_str * ((32 // len(key_str)) + 2))[:32]
    return bytes(a ^ b for a, b in zip(_KWM_PREDEFINED_KEY, trimmed))


# ---------------------------------------------------------------------------
# Xiami XM offline byte-subtraction lookup table
# ---------------------------------------------------------------------------

XM_MAGIC = b"ifmt"
XM_MARKER = b"\xFE\xFE\xFE\xFE"


def xm_build_translate_table(mask: int) -> bytes:
    """Build 256-byte translation table for Xiami .xm payload byte unmasking."""
    m = mask & 0xFF
    return bytes((b - m) & 0xFF for b in range(256))

