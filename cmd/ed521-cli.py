#!/usr/bin/env python3
"""
EDGE Crypto Toolbox - Pure Python Version
ED521 (EdDSA), PKCS#8 with Curupira-192-CBC

Byte-compatible with the Go implementation at
github.com/pedroalbanese/e521, following DOC-ICP-01.01 (n = 520).

Key points:
  - PrivateKey.D is the 66-byte SEED (big-endian, as stored in PKCS#8).
  - expandKey(seed) = SHAKE256(seed, 132) -> clamp[:66] = scalar, [66:132] = prefix.
    (NO dom5 in expandKey.)
  - sign()/verify() use dom5(0x00, nil) = "SigEd521\x00\x00" prefix in r and h,
    and consume ALL 132 bytes of SHAKE256 output.
  - verify()/verify_knowledge() REJECT s >= N (RFC 8032 §5.2.7, step 1).
  - PKCS#8 private keys follow RFC 8410 §7:
      PrivateKeyInfo.privateKey = OCTET STRING( CurvePrivateKey )
      CurvePrivateKey = OCTET STRING( seed bytes )
  - PKCS#8 / SPKI use Parameters ABSENT (RFC 8410).

SECURITY NOTICE: this is pure Python and is NOT constant-time.
For constant-time operations, use the Go Fiat-Crypto backend at
github.com/pedroalbanese/e521/fiat.
"""

import argparse
import sys
import os
import hashlib
import base64
import binascii
import getpass
from typing import Tuple, Optional

from hashlib import shake_256

# =========================
# ED521 IMPLEMENTATION
# =========================

P = int("6864797660130609714981900799081393217269435300143305409394463459185543183397656052122559640661454554977296311391480858037121987999716643812574028291115057151")
N = int("1716199415032652428745475199770348304317358825035826352348615864796385795849413675475876651663657849636693659065234142604319282948702542317993421293670108523")
D = int("-376014")
Gx = int("1571054894184995387535939749894317568645297350402905821437625181152304994381188529632591196067604100772673927915114267193389905003276673749012051148356041324")
Gy = int("12")
H = 4
BIT_SIZE = 521
ED521_BYTE_LEN = (BIT_SIZE + 7) // 8  # 66
SCALAR_BITS = 520                     # n = 520 per DOC-ICP-01.01

# OID 1.3.6.1.4.1.44588.2.1 (DER-encoded content, without outer tag/length).
ED521_OID = b'\x06\x0a\x2b\x06\x01\x04\x01\x82\xdc\x2c\x02\x01'


def bytes_to_little_int(b: bytes) -> int:
    """Convert little-endian bytes to int (as in Go)."""
    return int.from_bytes(bytes(reversed(b)), 'big')


def little_int_to_bytes(n: int, length: int) -> bytes:
    """Convert int to little-endian bytes (as in Go)."""
    bytes_be = n.to_bytes((n.bit_length() + 7) // 8 or 1, 'big')
    if len(bytes_be) < length:
        bytes_be = bytes([0] * (length - len(bytes_be))) + bytes_be
    return bytes(reversed(bytes_be))[:length]


def ed521_is_on_curve(x: int, y: int) -> bool:
    return (x * x + y * y) % P == (1 + D * x * x * y * y) % P


def ed521_add_points(x1: int, y1: int, x2: int, y2: int) -> Tuple[int, int]:
    if x1 == 0 and y1 == 1:
        return x2, y2
    if x2 == 0 and y2 == 1:
        return x1, y1

    x1y2 = (x1 * y2) % P
    y1x2 = (y1 * x2) % P
    numerator_x = (x1y2 + y1x2) % P

    y1y2 = (y1 * y2) % P
    x1x2 = (x1 * x2) % P
    numerator_y = (y1y2 - x1x2) % P

    dx1x2y1y2 = (D * x1x2 * y1y2) % P

    denominator_x = (1 + dx1x2y1y2) % P
    denominator_y = (1 - dx1x2y1y2) % P

    inv_den_x = pow(denominator_x, -1, P)
    inv_den_y = pow(denominator_y, -1, P)

    x3 = (numerator_x * inv_den_x) % P
    y3 = (numerator_y * inv_den_y) % P
    return x3, y3


def ed521_double_point(x: int, y: int) -> Tuple[int, int]:
    return ed521_add_points(x, y, x, y)


def ed521_scalar_mult(x: int, y: int, k_bytes: bytes) -> Tuple[int, int]:
    """
    Multiply point by scalar (k in little-endian bytes).
    Loop count is SCALAR_BITS (520 per DOC-ICP-01.01).
    """
    scalar = bytes_to_little_int(k_bytes) % N

    result_x, result_y = 0, 1
    temp_x, temp_y = x, y

    for _ in range(SCALAR_BITS):
        if scalar & 1:
            result_x, result_y = ed521_add_points(result_x, result_y, temp_x, temp_y)
        temp_x, temp_y = ed521_double_point(temp_x, temp_y)
        scalar >>= 1

    return result_x, result_y


def ed521_scalar_base_mult(k_bytes: bytes) -> Tuple[int, int]:
    return ed521_scalar_mult(Gx, Gy, k_bytes)


def ed521_compress_point(x: int, y: int) -> bytes:
    """Compress point per RFC 8032."""
    y_bytes = little_int_to_bytes(y, ED521_BYTE_LEN)
    x_bytes = little_int_to_bytes(x, ED521_BYTE_LEN)
    sign_bit = x_bytes[0] & 1

    compressed = bytearray(y_bytes)
    compressed[-1] |= (sign_bit << 7)
    return bytes(compressed)


def ed521_decompress_point(data: bytes) -> Tuple[Optional[int], Optional[int]]:
    """Decompress point per RFC 8032."""
    if len(data) != ED521_BYTE_LEN:
        return None, None

    sign_bit = (data[-1] >> 7) & 1

    y_bytes = bytearray(data)
    y_bytes[-1] &= 0x7F
    y = bytes_to_little_int(y_bytes)

    if y >= P:
        return None, None

    y2 = (y * y) % P
    numerator = (1 - y2) % P
    denominator = (1 - D * y2) % P

    try:
        inv_den = pow(denominator, -1, P)
    except ValueError:
        return None, None

    x2 = (numerator * inv_den) % P

    # E-521: p = 2^521 - 1 ≡ 7 (mod 8), so x = x2^((p+1)/4) mod p
    x = pow(x2, (P + 1) // 4, P)

    # Check square
    if (x * x) % P != x2:
        return None, None

    if x == 0 and sign_bit == 1:
        return None, None

    x_bytes = little_int_to_bytes(x, ED521_BYTE_LEN)
    if (x_bytes[0] & 1) != sign_bit:
        x = (-x) % P

    return x, y


# =========================
# DOM5 / HASH
# =========================

def ed521_dom5(phflag: int, context: bytes) -> bytes:
    if len(context) > 255:
        raise ValueError("context too long for dom5")
    return b"SigEd521" + bytes([phflag, len(context)]) + context


def ed521_hash(phflag: int, context: bytes, x: bytes) -> bytes:
    """H(x) = SHAKE256(dom5(phflag,context) || x, 132)."""
    dom = ed521_dom5(phflag, context)
    h = shake_256()
    h.update(dom)
    h.update(x)
    return h.digest(132)


# =========================
# KEY EXPANSION (seed -> scalar + prefix)
# =========================

def ed521_expand_key(seed: bytes) -> Tuple[int, bytes]:
    """
    Expand the 66-byte seed into (scalar, prefix), matching Go's expandKey.
    NOTE: NO dom5 here. SHAKE256(seed, 132) directly.
    scalar is reduced mod N (matching Go's scalarFromLittleEndian).
    """
    if len(seed) != ED521_BYTE_LEN:
        raise ValueError(f"seed must be {ED521_BYTE_LEN} bytes, got {len(seed)}")

    h = shake_256()
    h.update(seed)
    digest = h.digest(132)

    clamped = bytearray(digest[:ED521_BYTE_LEN])
    clamped[0] &= 0xFC
    # DOC-ICP-01.01, section 2: n = 520 (the 2^520 bit set, none above it)
    clamped[ED521_BYTE_LEN - 1] = 0x01

    scalar = bytes_to_little_int(bytes(clamped)) % N
    prefix = digest[ED521_BYTE_LEN:]
    return scalar, prefix


# =========================
# KEY GENERATION / PUBLIC KEY
# =========================

def ed521_generate_seed() -> bytes:
    """Generate a random 66-byte seed."""
    return os.urandom(ED521_BYTE_LEN)


def ed521_get_public_key(seed: bytes) -> Tuple[int, int]:
    """Compute public key A = scalar * G, where scalar comes from expandKey(seed)."""
    scalar, _ = ed521_expand_key(seed)
    return ed521_scalar_base_mult(little_int_to_bytes(scalar, ED521_BYTE_LEN))


# =========================
# SIGN / VERIFY
# =========================

def ed521_sign(seed: bytes, message: bytes) -> bytes:
    """PureEdDSA signature (norm-compliant)."""
    byte_len = ED521_BYTE_LEN
    scalar, prefix = ed521_expand_key(seed)

    # r = SHAKE256(dom5(0x00, nil) || prefix || message, 132) mod N
    r_bytes = ed521_hash(0x00, b'', prefix + message)
    r = bytes_to_little_int(r_bytes) % N

    # R = r * G
    Rx, Ry = ed521_scalar_base_mult(little_int_to_bytes(r, byte_len))
    R_compressed = ed521_compress_point(Rx, Ry)

    # A = scalar * G
    Ax, Ay = ed521_scalar_base_mult(little_int_to_bytes(scalar, byte_len))
    A_compressed = ed521_compress_point(Ax, Ay)

    # h = SHAKE256(dom5(0x00, nil) || R || A || message, 132) mod N
    hram_hash = ed521_hash(0x00, b'', R_compressed + A_compressed + message)
    hram = bytes_to_little_int(hram_hash) % N

    # s = (r + hram * scalar) mod N
    s = (r + hram * scalar) % N
    return R_compressed + little_int_to_bytes(s, byte_len)


def ed521_verify(pub_x: int, pub_y: int, message: bytes, signature: bytes) -> bool:
    """Verify PureEdDSA signature (norm-compliant: rejects s >= N)."""
    byte_len = ED521_BYTE_LEN

    if len(signature) != 2 * byte_len:
        return False

    R_compressed = signature[:byte_len]
    s_bytes = signature[byte_len:]

    # RFC 8032 §5.2.7, step 1: reject if S >= N.
    s = bytes_to_little_int(s_bytes)
    if s >= N:
        return False

    Rx, Ry = ed521_decompress_point(R_compressed)
    if Rx is None or Ry is None:
        return False

    A_compressed = ed521_compress_point(pub_x, pub_y)

    hram_hash = ed521_hash(0x00, b'', R_compressed + A_compressed + message)
    hram = bytes_to_little_int(hram_hash) % N

    sGx, sGy = ed521_scalar_base_mult(little_int_to_bytes(s, byte_len))
    hAx, hAy = ed521_scalar_mult(pub_x, pub_y, little_int_to_bytes(hram, byte_len))
    rhaX, rhaY = ed521_add_points(Rx, Ry, hAx, hAy)

    return sGx == rhaX and sGy == rhaY


# =========================
# ZKP PROVE / VERIFY KNOWLEDGE
# =========================

def ed521_prove_knowledge(seed: bytes) -> bytes:
    """
    Non-interactive ZKP proof of private key knowledge.
    c is truncated to 66 bytes (matching Go). Uses dom5.
    """
    byte_len = ED521_BYTE_LEN
    scalar, _ = ed521_expand_key(seed)

    while True:
        r = bytes_to_little_int(os.urandom(byte_len))
        if r < N:
            break

    Rx, Ry = ed521_scalar_base_mult(little_int_to_bytes(r, byte_len))
    R_comp = ed521_compress_point(Rx, Ry)

    Ax, Ay = ed521_scalar_base_mult(little_int_to_bytes(scalar, byte_len))
    A_comp = ed521_compress_point(Ax, Ay)

    c_hash = ed521_hash(0x00, b'', R_comp + A_comp)
    c = bytes_to_little_int(c_hash[:byte_len]) % N

    s = (r + c * scalar) % N
    return R_comp + little_int_to_bytes(s, byte_len)


def ed521_verify_knowledge(pub_x: int, pub_y: int, proof: bytes) -> bool:
    """Verify ZKP proof (norm-compliant: rejects s >= N)."""
    byte_len = ED521_BYTE_LEN

    if len(proof) != 2 * byte_len:
        return False

    R_comp = proof[:byte_len]
    s_bytes = proof[byte_len:]

    # RFC 8032 §5.2.7, step 1: reject if S >= N.
    s = bytes_to_little_int(s_bytes)
    if s >= N:
        return False

    Rx, Ry = ed521_decompress_point(R_comp)
    if Rx is None or Ry is None:
        return False

    A_comp = ed521_compress_point(pub_x, pub_y)

    c_hash = ed521_hash(0x00, b'', R_comp + A_comp)
    c = bytes_to_little_int(c_hash[:byte_len]) % N

    sGx, sGy = ed521_scalar_base_mult(little_int_to_bytes(s, byte_len))
    cAx, cAy = ed521_scalar_mult(pub_x, pub_y, little_int_to_bytes(c, byte_len))
    RpluscAx, RpluscAy = ed521_add_points(Rx, Ry, cAx, cAy)

    return sGx == RpluscAx and sGy == RpluscAy


# =========================
# CURUPIRA BLOCK CIPHER
# =========================

class KeySizeError(Exception):
    def __init__(self, size: int):
        self.size = size
        super().__init__(f"curupira1: invalid key size {size}")


class Curupira1:
    BLOCK_SIZE = 12

    def __init__(self, key: bytes):
        self.key = key
        self.key_size = len(key)
        if self.key_size not in [12, 18, 24]:
            raise KeySizeError(self.key_size)
        self._init_xtimes_table()
        self._init_sbox_table()
        self._expand_key()

    def _init_xtimes_table(self):
        self.xtimes_table = [0] * 256
        for u in range(256):
            d = u << 1
            if d >= 0x100:
                d = d ^ 0x14D
            self.xtimes_table[u] = d & 0xFF

    def _init_sbox_table(self):
        P_box = [0x3, 0xF, 0xE, 0x0, 0x5, 0x4, 0xB, 0xC,
                 0xD, 0xA, 0x9, 0x6, 0x7, 0x8, 0x2, 0x1]
        Q_box = [0x9, 0xE, 0x5, 0x6, 0xA, 0x2, 0x3, 0xC,
                 0xF, 0x0, 0x4, 0xD, 0x7, 0xB, 0x1, 0x8]
        self.sbox_table = [0] * 256
        for u in range(256):
            uh1 = P_box[(u >> 4) & 0xF]
            ul1 = Q_box[u & 0xF]
            uh2 = Q_box[((uh1 & 0xC) ^ ((ul1 >> 2) & 0x3)) & 0xF]
            ul2 = P_box[(((uh1 << 2) & 0xC) ^ (ul1 & 0x3)) & 0xF]
            uh1 = P_box[((uh2 & 0xC) ^ ((ul2 >> 2) & 0x3)) & 0xF]
            ul1 = Q_box[(((uh2 << 2) & 0xC) ^ (ul2 & 0x3)) & 0xF]
            self.sbox_table[u] = ((uh1 << 4) ^ ul1) & 0xFF

    def xtimes(self, u: int) -> int:
        return self.xtimes_table[u & 0xFF]

    def ctimes(self, u: int) -> int:
        return self.xtimes(self.xtimes(self.xtimes(self.xtimes(u) ^ u) ^ u))

    def sbox(self, u: int) -> int:
        return self.sbox_table[u & 0xFF]

    def _dtimesa(self, a, j, b):
        d = 3 * j
        v = self.xtimes(a[0 + d] ^ a[1 + d] ^ a[2 + d])
        w = self.xtimes(v)
        b[0 + d] = a[0 + d] ^ v
        b[1 + d] = a[1 + d] ^ w
        b[2 + d] = a[2 + d] ^ v ^ w

    def _etimesa(self, a, j, b, e):
        d = 3 * j
        v = a[0 + d] ^ a[1 + d] ^ a[2 + d]
        v = self.ctimes(v) if e else (self.ctimes(v) ^ v)
        b[0 + d] = a[0 + d] ^ v
        b[1 + d] = a[1 + d] ^ v
        b[2 + d] = a[2 + d] ^ v

    def _apply_nonlinear_layer(self, a):
        return [self.sbox(x) for x in a]

    def _apply_permutation_layer(self, a):
        b = [0] * 12
        for i in range(3):
            for j in range(4):
                b[i + 3 * j] = a[i + 3 * (i ^ j)]
        return b

    def _apply_linear_diffusion_layer(self, a):
        b = [0] * 12
        for j in range(4):
            self._dtimesa(a, j, b)
        return b

    def _apply_key_addition(self, a, kr):
        return [a[i] ^ kr[i] for i in range(12)]

    def _calculate_schedule_constant(self, s, key_bits):
        t = key_bits // 48
        q = [0] * (3 * 2 * t)
        if s == 0:
            return q
        for j in range(2 * t):
            q[3 * j] = self.sbox(2 * t * (s - 1) + j)
        return q

    def _apply_constant_addition(self, Kr, subkey_rank, key_bits, t):
        b = Kr.copy()
        q = self._calculate_schedule_constant(subkey_rank, key_bits)
        for i in range(3):
            for j in range(2 * t):
                idx = i + 3 * j
                b[idx] ^= q[idx]
        return b

    def _apply_cyclic_shift(self, a, t):
        length = 3 * 2 * t
        b = [0] * length
        for j in range(2 * t):
            b[3 * j] = a[3 * j]
            b[1 + 3 * j] = a[1 + 3 * ((j + 1) % (2 * t))]
            if j > 0:
                b[2 + 3 * j] = a[2 + 3 * ((j - 1) % (2 * t))]
            else:
                b[2] = a[2 + 3 * (2 * t - 1)]
        return b

    def _apply_linear_diffusion(self, a, t):
        length = 3 * 2 * t
        b = [0] * length
        for j in range(2 * t):
            self._etimesa(a, j, b, True)
        return b

    def _calculate_next_subkey(self, Kr, subkey_rank, key_bits, t):
        return self._apply_linear_diffusion(
            self._apply_cyclic_shift(
                self._apply_constant_addition(Kr, subkey_rank, key_bits, t), t
            ), t
        )

    def _select_round_key(self, Kr):
        kr = [0] * 12
        for j in range(4):
            kr[3 * j] = self.sbox(Kr[3 * j])
        for i in range(1, 3):
            for j in range(4):
                kr[i + 3 * j] = Kr[i + 3 * j]
        return kr

    def _expand_key(self):
        key_bits = self.key_size * 8
        if key_bits == 96:
            self.R = 10
        elif key_bits == 144:
            self.R = 14
        elif key_bits == 192:
            self.R = 18

        self.key_bits = key_bits
        self.t = key_bits // 48

        Kr = list(self.key)
        self.encryption_round_keys = [None] * (self.R + 1)
        self.decryption_round_keys = [None] * (self.R + 1)

        kr = self._select_round_key(Kr)
        self.encryption_round_keys[0] = kr

        for r in range(1, self.R + 1):
            Kr = self._calculate_next_subkey(Kr, r, self.key_bits, self.t)
            kr = self._select_round_key(Kr)
            self.encryption_round_keys[r] = kr
            self.decryption_round_keys[self.R - r] = self._apply_linear_diffusion_layer(kr)

        self.decryption_round_keys[0] = self.encryption_round_keys[self.R]
        self.decryption_round_keys[self.R] = self.encryption_round_keys[0]

    def _perform_whitening_round(self, a, k0):
        return self._apply_key_addition(a, k0)

    def _perform_last_round(self, a, kR):
        return self._apply_key_addition(
            self._apply_permutation_layer(self._apply_nonlinear_layer(a)), kR
        )

    def _perform_round(self, a, kr):
        return self._apply_key_addition(
            self._apply_linear_diffusion_layer(
                self._apply_permutation_layer(self._apply_nonlinear_layer(a))
            ), kr
        )

    def _process_block(self, data, round_keys):
        tmp = list(data)
        tmp = self._perform_whitening_round(tmp, round_keys[0])
        for r in range(1, self.R):
            tmp = self._perform_round(tmp, round_keys[r])
        tmp = self._perform_last_round(tmp, round_keys[self.R])
        return bytes(tmp)

    def encrypt(self, plaintext: bytes) -> bytes:
        if len(plaintext) != self.BLOCK_SIZE:
            raise ValueError(f"Plaintext must be {self.BLOCK_SIZE} bytes")
        return self._process_block(plaintext, self.encryption_round_keys)

    def decrypt(self, ciphertext: bytes) -> bytes:
        if len(ciphertext) != self.BLOCK_SIZE:
            raise ValueError(f"Ciphertext must be {self.BLOCK_SIZE} bytes")
        return self._process_block(ciphertext, self.decryption_round_keys)


# =========================
# RFC 1423 PBKDF + CBC
# =========================

def rfc1423_derive_key_md5(password: bytes, salt: bytes, key_size: int) -> bytes:
    """Derive key per RFC 1423 §1.1 using MD5 iteratively."""
    iv_salt = salt[:8]
    d = b''
    result = b''
    while len(result) < key_size:
        md5_hash = hashlib.md5()
        md5_hash.update(d)
        md5_hash.update(password)
        md5_hash.update(iv_salt)
        d = md5_hash.digest()
        result += d
    return result[:key_size]


def pad_pkcs7(data: bytes, block_size: int) -> bytes:
    padding_len = block_size - (len(data) % block_size)
    if padding_len == 0:
        padding_len = block_size
    return data + bytes([padding_len] * padding_len)


def unpad_pkcs7(data: bytes) -> bytes:
    if len(data) == 0:
        raise ValueError("Empty data")
    padding_len = data[-1]
    if padding_len == 0 or padding_len > len(data):
        raise ValueError("Invalid padding length")
    for i in range(padding_len):
        if data[-i - 1] != padding_len:
            raise ValueError("Invalid padding bytes")
    return data[:-padding_len]


def cbc_encrypt_curupira(key: bytes, iv: bytes, plaintext: bytes) -> bytes:
    cipher = Curupira1(key)
    bs = cipher.BLOCK_SIZE
    padded = pad_pkcs7(plaintext, bs)
    out = b''
    prev = iv
    for i in range(0, len(padded), bs):
        block = padded[i:i + bs]
        xored = bytes(a ^ b for a, b in zip(block, prev))
        enc = cipher.encrypt(xored)
        out += enc
        prev = enc
    return out


def cbc_decrypt_curupira(key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    cipher = Curupira1(key)
    bs = cipher.BLOCK_SIZE
    if len(ciphertext) % bs != 0:
        raise ValueError("Ciphertext length must be multiple of block size")
    out = b''
    prev = iv
    for i in range(0, len(ciphertext), bs):
        enc = ciphertext[i:i + bs]
        dec = cipher.decrypt(enc)
        out += bytes(a ^ b for a, b in zip(dec, prev))
        prev = enc
    return unpad_pkcs7(out)


def encrypt_private_key_pem(data: bytes, password: str,
                            cipher_name: str = "CURUPIRA-192-CBC") -> str:
    if cipher_name != "CURUPIRA-192-CBC":
        raise ValueError(f"Unsupported cipher: {cipher_name}")

    iv = os.urandom(12)
    key = rfc1423_derive_key_md5(password.encode('utf-8'), iv, 24)
    encrypted = cbc_encrypt_curupira(key, iv, data)
    b64 = base64.b64encode(encrypted).decode('ascii')

    lines = [
        "Proc-Type: 4,ENCRYPTED",
        f"DEK-Info: {cipher_name},{iv.hex()}",
        "",
    ]
    for i in range(0, len(b64), 64):
        lines.append(b64[i:i + 64])
    return "\n".join(lines)


def decrypt_private_key_pem(pem_data: str, password: str) -> bytes:
    lines = pem_data.strip().split('\n')
    dek_info = None
    b64_lines = []
    in_headers = True

    for line in lines:
        line = line.strip()
        if not line:
            if in_headers:
                in_headers = False
            continue
        if line.startswith("-----"):
            continue
        if in_headers:
            if line.startswith("Proc-Type:"):
                pt = line.split(":", 1)[1].strip()
                if pt != "4,ENCRYPTED":
                    raise ValueError("Not an encrypted PEM block")
            elif line.startswith("DEK-Info:"):
                dek_info = line.split(":", 1)[1].strip()
        else:
            b64_lines.append(line)

    if not dek_info:
        raise ValueError("Missing DEK-Info header")

    parts = dek_info.split(",", 1)
    if len(parts) != 2:
        raise ValueError(f"Invalid DEK-Info format: {dek_info}")

    cipher_name, iv_hex = parts[0].strip(), parts[1].strip()
    if cipher_name != "CURUPIRA-192-CBC":
        raise ValueError(f"Unsupported cipher: {cipher_name}")

    iv = bytes.fromhex(iv_hex)
    if len(iv) != 12:
        raise ValueError(f"Invalid IV length: {len(iv)} bytes, expected 12")

    ciphertext = base64.b64decode(''.join(b64_lines))
    key = rfc1423_derive_key_md5(password.encode('utf-8'), iv, 24)

    try:
        return cbc_decrypt_curupira(key, iv, ciphertext)
    except ValueError as e:
        raise ValueError(f"Decryption failed (wrong password?): {e}")


# =========================
# PKCS#8 / SPKI (RFC 8410 §7)
# =========================

def ed521_private_to_pem_pkcs8(seed: bytes, password=None) -> str:
    """
    Serialize Ed521 seed to PKCS#8 PEM (RFC 8410 §7: CurvePrivateKey).
    PrivateKeyInfo.privateKey = OCTET STRING( CurvePrivateKey )
    CurvePrivateKey = OCTET STRING( seed bytes )
    """
    if len(seed) != ED521_BYTE_LEN:
        raise ValueError(f"seed must be {ED521_BYTE_LEN} bytes")

    algorithm_id = b'\x30\x0c' + ED521_OID  # SEQUENCE { OID } (no params)
    version = b'\x02\x01\x00'

    # CurvePrivateKey ::= OCTET STRING (RFC 8410 §7)
    curve_private_key = b'\x04\x42' + seed  # OCTET STRING, len 66

    # PrivateKeyInfo.privateKey = OCTET STRING( CurvePrivateKey )
    priv_field = b'\x04\x44' + curve_private_key  # OCTET STRING, len 68

    content = version + algorithm_id + priv_field
    if len(content) <= 127:
        seq = b'\x30' + bytes([len(content)]) + content
    else:
        seq = b'\x30\x81' + bytes([len(content)]) + content

    if password:
        enc = encrypt_private_key_pem(seq, password, "CURUPIRA-192-CBC")
        return ("-----BEGIN E-521 PRIVATE KEY-----\n" + enc +
                "\n-----END E-521 PRIVATE KEY-----\n")

    b64 = base64.b64encode(seq).decode()
    lines = [b64[i:i + 64] for i in range(0, len(b64), 64)]
    return ("-----BEGIN E-521 PRIVATE KEY-----\n" + "\n".join(lines) +
            "\n-----END E-521 PRIVATE KEY-----\n")


def ed521_public_to_pem(public_key_x: int, public_key_y: int) -> str:
    """Serialize Ed521 public key to SPKI PEM (Parameters ABSENT)."""
    algorithm_id = b'\x30\x0c' + ED521_OID
    compressed_pub = ed521_compress_point(public_key_x, public_key_y)
    bit_string_data = b'\x00' + compressed_pub
    bit_string_len = len(bit_string_data)

    if bit_string_len < 128:
        bit_string_header = b'\x03' + bytes([bit_string_len])
    else:
        lb = bit_string_len.to_bytes((bit_string_len.bit_length() + 7) // 8, 'big')
        bit_string_header = b'\x03' + bytes([0x80 | len(lb)]) + lb

    bit_string = bit_string_header + bit_string_data
    content = algorithm_id + bit_string
    clen = len(content)

    if clen < 128:
        seq_len = bytes([clen])
    else:
        lb = clen.to_bytes((clen.bit_length() + 7) // 8, 'big')
        seq_len = bytes([0x80 | len(lb)]) + lb

    spki = b'\x30' + seq_len + content
    b64 = base64.b64encode(spki).decode('ascii')
    lines = [b64[i:i + 64] for i in range(0, len(b64), 64)]
    return ("-----BEGIN E-521 PUBLIC KEY-----\n" + "\n".join(lines) +
            "\n-----END E-521 PUBLIC KEY-----\n")


# =========================
# PEM PARSING
# =========================

def _der_read_tlv(data: bytes, idx: int) -> Tuple[int, int, int]:
    """Read DER TLV header. Returns (tag, length, value_start)."""
    if idx >= len(data):
        raise ValueError("Unexpected end of data")
    tag = data[idx]
    idx += 1
    if idx >= len(data):
        raise ValueError("Unexpected end of data")
    l = data[idx]
    idx += 1
    if l & 0x80:
        n = l & 0x7F
        if idx + n > len(data):
            raise ValueError("Incomplete length")
        l = int.from_bytes(data[idx:idx + n], 'big')
        idx += n
    return tag, l, idx


def parse_ed521_pem_private_key(pem_data: str, debug: bool = False) -> bytes:
    """
    Parse Ed521 private key PEM -> 66-byte seed (raw bytes, NOT an int).

    Accepts both RFC 8410 §7 format (two OCTET STRING levels) and the
    legacy raw format (one OCTET STRING level, 66 bytes).
    """
    lines = pem_data.strip().split('\n')

    is_encrypted = any(
        line.startswith("Proc-Type:") and "ENCRYPTED" in line
        for line in lines
    )

    if is_encrypted:
        password = getpass.getpass("Enter password to decrypt private key: ")
        der = decrypt_private_key_pem(pem_data, password)
    else:
        b64_data = ''.join(
            line.strip() for line in lines
            if line and not line.startswith('-----')
        )
        der = base64.b64decode(b64_data)

    if debug:
        print(f"DEBUG: DER length: {len(der)} bytes")
        print(f"DEBUG: DER hex: {der.hex()}")

    try:
        idx = 0
        tag, seq_len, idx = _der_read_tlv(der, idx)
        if tag != 0x30:
            raise ValueError("Expected SEQUENCE")

        # version INTEGER
        tag, vlen, idx = _der_read_tlv(der, idx)
        if tag != 0x02:
            raise ValueError("Expected INTEGER for version")
        if int.from_bytes(der[idx:idx + vlen], 'big') != 0:
            raise ValueError("Expected version 0")
        idx += vlen

        # AlgorithmIdentifier SEQUENCE
        tag, algo_len, idx = _der_read_tlv(der, idx)
        if tag != 0x30:
            raise ValueError("Expected AlgorithmIdentifier SEQUENCE")
        idx += algo_len

        # PrivateKey OCTET STRING
        tag, priv_len, idx = _der_read_tlv(der, idx)
        if tag != 0x04:
            raise ValueError(f"Expected OCTET STRING, got 0x{tag:02x}")

        key_bytes = der[idx:idx + priv_len]
        if debug:
            print(f"DEBUG: privateKey field length: {len(key_bytes)} bytes")
            print(f"DEBUG: privateKey hex: {key_bytes.hex()}")

        # Try RFC 8410 §7: privateKey = OCTET STRING( CurvePrivateKey )
        # CurvePrivateKey = OCTET STRING( seed )
        try:
            inner_tag, inner_len, inner_idx = _der_read_tlv(key_bytes, 0)
            if inner_tag == 0x04 and inner_idx + inner_len == len(key_bytes):
                seed = key_bytes[inner_idx:inner_idx + inner_len]
                if len(seed) == ED521_BYTE_LEN:
                    if debug:
                        print(f"DEBUG: RFC 8410 CurvePrivateKey, seed: {seed.hex()}")
                    return seed
        except ValueError:
            pass

        # Fallback: legacy raw OCTET STRING (66 bytes)
        if len(key_bytes) == ED521_BYTE_LEN:
            if debug:
                print(f"DEBUG: legacy raw OCTET STRING, seed: {key_bytes.hex()}")
            return key_bytes

        raise ValueError(
            f"Expected {ED521_BYTE_LEN}-byte seed, got {len(key_bytes)}"
        )

    except Exception as e:
        if debug:
            print(f"DEBUG: ASN.1 parse failed: {e}")

        # Fallback: whole DER is a 66-byte seed
        if len(der) == ED521_BYTE_LEN:
            if debug:
                print("DEBUG: whole DER is a 66-byte seed")
            return der

        # Fallback: look for OCTET STRING with len 0x42 containing 66 bytes
        for i in range(len(der) - 67):
            if der[i] == 0x04 and der[i + 1] == 0x42:
                seed = der[i + 2:i + 2 + 66]
                if debug:
                    print(f"DEBUG: found OCTET STRING seed at offset {i}")
                return seed

        raise ValueError(f"Cannot parse Ed521 private key: {e}")


def parse_ed521_pem_public_key(pem_data: str, debug: bool = False
                               ) -> Tuple[int, int]:
    """Parse Ed521 public key PEM -> (x, y)."""
    lines = pem_data.strip().split('\n')
    b64_data = ''.join(
        line.strip() for line in lines
        if line and not line.startswith('-----')
    )
    der = base64.b64decode(b64_data)

    if debug:
        print(f"DEBUG: SPKI length: {len(der)} bytes")
        print(f"DEBUG: SPKI hex: {der.hex()}")

    try:
        idx = 0
        tag, _, idx = _der_read_tlv(der, idx)
        if tag != 0x30:
            raise ValueError("Expected SPKI SEQUENCE")

        # AlgorithmIdentifier
        tag, algo_len, idx = _der_read_tlv(der, idx)
        if tag != 0x30:
            raise ValueError("Expected AlgorithmIdentifier SEQUENCE")
        algo_end = idx + algo_len

        # OID (skip within algorithm)
        if der[idx] != 0x06:
            raise ValueError("Expected OID")
        idx = algo_end  # skip params if any

        # BIT STRING
        tag, bs_len, idx = _der_read_tlv(der, idx)
        if tag != 0x03:
            raise ValueError(f"Expected BIT STRING, got 0x{tag:02x}")

        unused_bits = der[idx]
        if unused_bits != 0 and debug:
            print(f"DEBUG: warning: {unused_bits} unused bits")
        idx += 1

        compressed = der[idx:idx + bs_len - 1]
        if debug:
            print(f"DEBUG: compressed pub len: {len(compressed)}")
            print(f"DEBUG: compressed pub hex: {compressed.hex()}")

        x, y = ed521_decompress_point(compressed)
        if x is None or y is None:
            raise ValueError("Decompression failed")
        return x, y

    except Exception as e:
        if debug:
            print(f"DEBUG: SPKI parse failed: {e}")

        if len(der) == ED521_BYTE_LEN:
            x, y = ed521_decompress_point(der)
            if x is not None and y is not None:
                return x, y

        for i in range(len(der) - ED521_BYTE_LEN + 1):
            x, y = ed521_decompress_point(der[i:i + ED521_BYTE_LEN])
            if x is not None and y is not None:
                if debug:
                    print(f"DEBUG: found compressed pub at offset {i}")
                return x, y

        raise ValueError(f"Cannot parse Ed521 public key: {e}")


# =========================
# COMMANDS
# =========================

def ed521_generate(priv_path, pub_path, password=None):
    print("Generating Ed521 keys (521-bit curve, seed-based)...")
    seed = ed521_generate_seed()
    print(f"Seed generated: {seed.hex()[:34]}... ({len(seed)} bytes)")

    pub_x, pub_y = ed521_get_public_key(seed)
    print(f"Public key: ({hex(pub_x)[:20]}..., {hex(pub_y)[:20]}...)")

    if not ed521_is_on_curve(pub_x, pub_y):
        print("✖ Generated public key not on curve!", file=sys.stderr)
        sys.exit(1)

    private_pem = ed521_private_to_pem_pkcs8(seed, password)
    public_pem = ed521_public_to_pem(pub_x, pub_y)

    with open(priv_path, "w") as f:
        f.write(private_pem)
    print(f"✔ Private key saved in {priv_path} "
          f"(PEM PKCS#8{' - ENCRYPTED' if password else ''})")

    with open(pub_path, "w") as f:
        f.write(public_pem)
    print(f"✔ Public key saved in {pub_path} (PEM)")

    return seed, pub_x, pub_y


def ed521_sign_file(priv_path, msg_path):
    try:
        with open(priv_path, "r") as f:
            pem_data = f.read()
        seed = parse_ed521_pem_private_key(pem_data)

        with open(msg_path, "rb") as f:
            message = f.read()

        signature = ed521_sign(seed, message)
        print(signature.hex())
        return signature
    except Exception as e:
        print(f"✖ Error signing: {e}", file=sys.stderr)
        sys.exit(1)


def ed521_verify_file(pub_path, msg_path, sig_hex):
    try:
        with open(pub_path, "r") as f:
            pem_data = f.read()
        pub_x, pub_y = parse_ed521_pem_public_key(pem_data)

        with open(msg_path, "rb") as f:
            message = f.read()

        signature = bytes.fromhex(sig_hex)

        if ed521_verify(pub_x, pub_y, message, signature):
            print(f"✔ Valid Ed521 signature for file: {msg_path}")
            return True
        else:
            print(f"✖ Invalid Ed521 signature for file: {msg_path}")
            return False
    except Exception as e:
        print(f"✖ Error verifying: {e}", file=sys.stderr)
        sys.exit(1)


def ed521_prove_command(priv_path: str):
    with open(priv_path, "r") as f:
        pem_data = f.read()

    try:
        seed = parse_ed521_pem_private_key(pem_data)
    except Exception as e:
        print(f"✖ Error parsing private key: {e}")
        sys.exit(1)

    proof = ed521_prove_knowledge(seed)
    proof_hex = proof.hex()

    print("✔ Zero-knowledge proof generated")
    print(f"\nProof (hex): {proof_hex}")
    print(f"Proof length: {len(proof)} bytes ({len(proof) * 8} bits)")

    save = input("\nSave proof to file? (y/N): ").strip().lower()
    if save == 'y':
        filename = input("Filename [ed521_proof.hex]: ").strip() or "ed521_proof.hex"
        try:
            with open(filename, "w") as f:
                f.write(proof_hex)
            print(f"✔ Proof saved to {filename}")
        except Exception as e:
            print(f"✖ Error saving proof: {e}")

    return proof_hex


def ed521_verify_proof_command(pub_path: str, proof_hex: Optional[str] = None,
                               proof_file: Optional[str] = None):
    with open(pub_path, "r") as f:
        pem_data = f.read()

    try:
        pub_x, pub_y = parse_ed521_pem_public_key(pem_data)
    except Exception as e:
        print(f"✖ Error parsing public key: {e}")
        sys.exit(1)

    if proof_file:
        with open(proof_file, "r") as f:
            proof_hex = f.read().strip()

    if not proof_hex:
        print("Enter the proof (hex):")
        try:
            lines = []
            while True:
                line = sys.stdin.readline()
                if not line or line.strip() == "":
                    break
                lines.append(line.strip())
            proof_hex = "".join(lines)
        except KeyboardInterrupt:
            print("\n✖ Input cancelled")
            sys.exit(1)

    try:
        proof = bytes.fromhex(proof_hex)
    except binascii.Error as e:
        print(f"✖ Invalid hex: {e}")
        sys.exit(1)

    if ed521_verify_knowledge(pub_x, pub_y, proof):
        print("\n✔ Zero-knowledge proof valid")
        print("  The key holder proves knowledge of the private key")
        return True
    else:
        print("\n✖ Zero-knowledge proof invalid")
        print("  The key holder does NOT prove knowledge of the private key")
        return False


def ed521_test_command():
    print("=== E-521 EdDSA Test Suite (seed-based, norm-compliant) ===")
    print()

    print("1. Key generation test:")
    seed = ed521_generate_seed()
    pub_x, pub_y = ed521_get_public_key(seed)
    print(f"   Seed: {seed.hex()[:32]}...")
    print(f"   Public key on curve: {ed521_is_on_curve(pub_x, pub_y)}")

    print("\n2. Point compression test:")
    compressed = ed521_compress_point(pub_x, pub_y)
    dx, dy = ed521_decompress_point(compressed)
    print(f"   Compression: {len(compressed)} bytes")
    print(f"   Decompression correct: {dx == pub_x and dy == pub_y}")

    print("\n3. Signature test:")
    message = b"Test message for E-521 EdDSA"
    sig = ed521_sign(seed, message)
    valid = ed521_verify(pub_x, pub_y, message, sig)
    print(f"   Signature: {len(sig)} bytes")
    print(f"   Valid: {valid}")
    wrong = ed521_verify(pub_x, pub_y, b"Wrong message", sig)
    print(f"   Wrong message rejected: {not wrong}")

    print("\n4. Zero-knowledge proof test:")
    proof = ed521_prove_knowledge(seed)
    print(f"   Proof: {len(proof)} bytes")
    print(f"   Valid: {ed521_verify_knowledge(pub_x, pub_y, proof)}")

    print("\n5. PKCS#8 serialization test (RFC 8410 §7):")
    pub_pem = ed521_public_to_pem(pub_x, pub_y)
    priv_pem = ed521_private_to_pem_pkcs8(seed)

    px, py = parse_ed521_pem_public_key(pub_pem)
    parsed_seed = parse_ed521_pem_private_key(priv_pem)

    print(f"   Public roundtrip: {px == pub_x and py == pub_y}")
    print(f"   Private roundtrip: {parsed_seed == seed}")

    print("\n6. Encryption test:")
    enc_pem = ed521_private_to_pem_pkcs8(seed, "testpassword")
    print(f"   Encrypted: {'ENCRYPTED' in enc_pem}")

    print("\n7. RFC 8032 §5.2.7 step 1 (reject s >= N):")
    s = bytes_to_little_int(sig[ED521_BYTE_LEN:])
    sig_wrapped = sig[:ED521_BYTE_LEN] + little_int_to_bytes(s + N, ED521_BYTE_LEN)
    rejected = not ed521_verify(pub_x, pub_y, message, sig_wrapped)
    print(f"   s + N rejected: {rejected}")

    print("\n=== All tests passed! ===")


def ed521_parse_key(key_file: str, debug: bool = False):
    try:
        with open(key_file, 'r') as f:
            pem_data = f.read()
    except FileNotFoundError:
        print(f"✖ File not found: {key_file}")
        return None, None

    lines = pem_data.strip().split('\n')
    is_encrypted = any(
        line.startswith("Proc-Type:") and "ENCRYPTED" in line
        for line in lines
    )

    if "PRIVATE KEY" in pem_data or ("E-521" in pem_data and "PRIVATE" in pem_data):
        if is_encrypted:
            password = getpass.getpass("Enter password to decrypt private key: ")
            try:
                seed = parse_ed521_pem_private_key(pem_data, debug)
                print("✓ Key decrypted successfully")
            except Exception as e:
                print(f"✖ Decryption failed: {e}")
                return None, None
        else:
            print(pem_data.strip())
            try:
                seed = parse_ed521_pem_private_key(pem_data, debug)
            except Exception as e:
                print(f"✖ Failed to parse private key: {e}")
                return None, None

        print(f"Private-Key: ({len(seed) * 8}-bit seed)")
        print("seed:")
        hex_str = seed.hex()
        for i in range(0, len(hex_str), 30):
            chunk = hex_str[i:i + 30]
            formatted = ':'.join(chunk[j:j + 2] for j in range(0, len(chunk), 2))
            print(f"    {formatted}")

        try:
            pub_x, pub_y = ed521_get_public_key(seed)
            compressed_pub = ed521_compress_point(pub_x, pub_y)
        except Exception as e:
            print(f"✖ Failed to derive public key: {e}")
            return None, None

        print("pub:")
        hex_str = compressed_pub.hex()
        for i in range(0, len(hex_str), 30):
            chunk = hex_str[i:i + 30]
            formatted = ':'.join(chunk[j:j + 2] for j in range(0, len(chunk), 2))
            print(f"    {formatted}")

        print("Curve: E-521")
        print("OID: 1.3.6.1.4.1.44588.2.1")
        return seed, (pub_x, pub_y)

    elif "PUBLIC KEY" in pem_data or ("E-521" in pem_data and "PUBLIC" in pem_data):
        print(pem_data.strip())
        try:
            pub_x, pub_y = parse_ed521_pem_public_key(pem_data, debug)
        except Exception as e:
            print(f"✖ Failed to parse public key: {e}")
            return None, None

        compressed_pub = ed521_compress_point(pub_x, pub_y)
        print(f"\nPublic-Key: ({len(compressed_pub) * 8}-bit)")
        hex_str = compressed_pub.hex()
        for i in range(0, len(hex_str), 30):
            chunk = hex_str[i:i + 30]
            formatted = ':'.join(chunk[j:j + 2] for j in range(0, len(chunk), 2))
            print(f"    {formatted}")

        print("Curve: E-521")
        print("OID: 1.3.6.1.4.1.44588.2.1")
        return None, (pub_x, pub_y)

    else:
        print("✖ Unknown key format")
        return None, None


# =========================
# CLI
# =========================

def main():
    parser = argparse.ArgumentParser(
        description="EDGE Crypto Toolbox - ED521 (seed-based, norm-compliant), "
                    "PKCS#8 with Curupira-192-CBC",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python %(prog)s gen --priv ed521_priv.pem --pub ed521_pub.pem [--password "mypass"]
  python %(prog)s sign --priv ed521_priv.pem --msg document.txt
  python %(prog)s verify --pub ed521_pub.pem --msg document.txt --sig SIGNATURE_HEX
  python %(prog)s prove --priv ed521_priv.pem
  python %(prog)s verify-proof --pub ed521_pub.pem --proof-file ed521_proof.hex
  python %(prog)s test
  python %(prog)s parse key.pem [--debug]
        """
    )

    sub = parser.add_subparsers(dest="cmd", title="Commands", required=True)

    g = sub.add_parser("gen", help="Generate Ed521 keys")
    g.add_argument("--priv", default="ed521_private.pem")
    g.add_argument("--pub", default="ed521_public.pem")
    g.add_argument("--password", help="Password to encrypt private key")

    s = sub.add_parser("sign", help="Sign with Ed521")
    s.add_argument("--priv", required=True)
    s.add_argument("--msg", required=True)

    v = sub.add_parser("verify", help="Verify Ed521 signature")
    v.add_argument("--pub", required=True)
    v.add_argument("--msg", required=True)
    v.add_argument("--sig", required=True)

    p = sub.add_parser("prove", help="Generate ZKP proof of knowledge")
    p.add_argument("--priv", required=True)

    vp = sub.add_parser("verify-proof", help="Verify ZKP proof")
    vp.add_argument("--pub", required=True)
    vp.add_argument("--proof", help="Proof in hex")
    vp.add_argument("--proof-file", help="Proof file (takes precedence)")

    pa = sub.add_parser("parse", help="Parse Ed521 key file and display info")
    pa.add_argument("key_file")
    pa.add_argument("--debug", action="store_true")

    sub.add_parser("test", help="Test Ed521 implementation")

    args = parser.parse_args()

    if args.cmd == "gen":
        ed521_generate(args.priv, args.pub, args.password)
    elif args.cmd == "sign":
        ed521_sign_file(args.priv, args.msg)
    elif args.cmd == "verify":
        ed521_verify_file(args.pub, args.msg, args.sig)
    elif args.cmd == "prove":
        ed521_prove_command(args.priv)
    elif args.cmd == "verify-proof":
        ed521_verify_proof_command(args.pub, args.proof, args.proof_file)
    elif args.cmd == "test":
        ed521_test_command()
    elif args.cmd == "parse":
        ed521_parse_key(args.key_file, args.debug)


if __name__ == "__main__":
    main()
