#!/usr/bin/env python3
# e521.py
# Pure Python implementation of ED521 (E-521 curve), byte-compatible with
# the Go implementation at github.com/pedroalbanese/e521 (seed + expandKey).
#
# PrivateKey is a 66-byte BIG-ENDIAN seed (bytes).
# Key expansion follows DOC-ICP-01.01, section 2 (as ECPy, except the bit set: n = 520):
#   h = SHAKE256(seed, 132)
#   a = h[:66] with a[0] &= 0xFC, a[65] = 0x01 (bit 520), interpreted little-endian
#   prefix = h[66:]
# The public key is A = a*G. Signing uses prefix for the nonce r.
#
# All scalar reductions are mod N (matching Go's scalarFromLittleEndian,
# which reduces at every double-add step).
#
# verify() and verify_knowledge() REJECT s >= N (RFC 8032 §5.2.7, step 1).
#
# PKCS#8 private keys follow RFC 8410 §7:
#   PrivateKeyInfo.privateKey = OCTET STRING( CurvePrivateKey )
#   CurvePrivateKey = OCTET STRING( seed bytes )
#
# SECURITY NOTICE: this is pure Python and is NOT constant-time.
# For constant-time operations, use the Go Fiat-Crypto backend at
# github.com/pedroalbanese/e521/fiat.

import os
import sys
import base64
import argparse
from hashlib import shake_256
from typing import Tuple, Optional

# ====================================================================
# E-521 curve parameters
# ====================================================================

P = int("6864797660130609714981900799081393217269435300143305409394463459185543183397656052122559640661454554977296311391480858037121987999716643812574028291115057151")
N = int("1716199415032652428745475199770348304317358825035826352348615864796385795849413675475876651663657849636693659065234142604319282948702542317993421293670108523")
D_RAW = int("-376014")
D = D_RAW % P

Gx = int("1571054894184995387535939749894317568645297350402905821437625181152304994381188529632591196067604100772673927915114267193389905003276673749012051148356041324")
Gy = 12
H = 4

BIT_SIZE = 521
BYTE_LEN = (BIT_SIZE + 7) // 8  # 66
SCALAR_BITS = 520               # n = 520 per DOC-ICP-01.01

OID = (1, 3, 6, 1, 4, 1, 44588, 2, 1)
OID_DER = bytes([0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01,
                 0x82, 0xdc, 0x2c, 0x02, 0x01])


# ====================================================================
# Byte helpers
# ====================================================================

def bytes_to_little_int(b: bytes) -> int:
    """Interpret b as a little-endian unsigned integer."""
    return int.from_bytes(bytes(reversed(b)), 'big')


def little_int_to_bytes(n: int, length: int) -> bytes:
    """Encode n as little-endian in exactly `length` bytes."""
    if n < 0:
        raise ValueError("negative not supported")
    if n == 0:
        return b'\x00' * length
    n_bytes = (n.bit_length() + 7) // 8
    if n_bytes > length:
        raise ValueError(f"integer too large for {length} bytes")
    be = n.to_bytes(n_bytes, 'big')
    be = b'\x00' * (length - len(be)) + be
    return bytes(reversed(be))


def hex_to_bytes(h: str) -> bytes:
    h = h.strip().replace(" ", "").replace("\n", "").replace("\r", "")
    if len(h) % 2:
        raise ValueError("odd hex length")
    return bytes.fromhex(h)


def bytes_to_hex(b: bytes) -> str:
    return b.hex()


# ====================================================================
# Square root modulo p
# ====================================================================

def sqrt_mod_p(a: int, p: int) -> Optional[int]:
    """Square root mod p for p ≡ 3 (mod 4). Returns None if not a QR."""
    a %= p
    if a == 0:
        return 0
    x = pow(a, (p + 1) // 4, p)
    if (x * x) % p == a:
        return x
    return None


# ====================================================================
# Curve operations (Edwards form, affine coordinates)
# ====================================================================

def is_on_curve(x: int, y: int) -> bool:
    return (x * x + y * y) % P == (1 + D * x * x * y * y) % P


def add_points(x1: int, y1: int, x2: int, y2: int) -> Tuple[int, int]:
    """Affine addition on Edwards curve. Identity is (0, 1)."""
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

    inv_x = pow(denominator_x, -1, P)
    inv_y = pow(denominator_y, -1, P)

    x3 = (numerator_x * inv_x) % P
    y3 = (numerator_y * inv_y) % P
    return x3, y3


def double_point(x: int, y: int) -> Tuple[int, int]:
    return add_points(x, y, x, y)


def scalar_mult(x: int, y: int, k_bytes: bytes) -> Tuple[int, int]:
    """
    Multiply point (x, y) by scalar k (little-endian bytes).
    Loop count is SCALAR_BITS (520 per DOC-ICP-01.01).
    """
    scalar = bytes_to_little_int(k_bytes) % N

    result_x, result_y = 0, 1          # identity
    temp_x, temp_y = x, y

    for _ in range(SCALAR_BITS):
        if scalar & 1:
            result_x, result_y = add_points(result_x, result_y, temp_x, temp_y)
        temp_x, temp_y = double_point(temp_x, temp_y)
        scalar >>= 1

    return result_x, result_y


def scalar_base_mult(k_bytes: bytes) -> Tuple[int, int]:
    return scalar_mult(Gx, Gy, k_bytes)


# ====================================================================
# Compression / decompression (RFC 8032 style)
# ====================================================================

def compress_point(x: int, y: int) -> bytes:
    """Compress (x, y) into 66 bytes: y little-endian with sign(x) in MSB."""
    y_bytes = little_int_to_bytes(y, BYTE_LEN)
    x_bytes = little_int_to_bytes(x, BYTE_LEN)
    sign_bit = x_bytes[0] & 1
    buf = bytearray(y_bytes)
    buf[-1] |= (sign_bit << 7)
    return bytes(buf)


def decompress_point(data: bytes) -> Tuple[Optional[int], Optional[int]]:
    """Decompress 66 bytes into (x, y). Returns (None, None) on failure."""
    if len(data) != BYTE_LEN:
        return None, None

    sign_bit = (data[-1] >> 7) & 1
    y_buf = bytearray(data)
    y_buf[-1] &= 0x7F
    y = bytes_to_little_int(bytes(y_buf))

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
    x = sqrt_mod_p(x2, P)
    if x is None:
        return None, None

    if x == 0 and sign_bit == 1:
        return None, None

    x_bytes = little_int_to_bytes(x, BYTE_LEN)
    if (x_bytes[0] & 1) != sign_bit:
        x = (-x) % P

    return x, y


# ====================================================================
# dom5 / hash_e521
# ====================================================================

def dom5(phflag: int, context: bytes) -> bytes:
    if len(context) > 255:
        raise ValueError("context too long for dom5")
    return b"SigEd521" + bytes([phflag, len(context)]) + context


def hash_e521(phflag: int, context: bytes, x: bytes) -> bytes:
    """SHAKE256(dom5(phflag, context) || x, 132)."""
    h = shake_256()
    h.update(dom5(phflag, context))
    h.update(x)
    return h.digest(132)


# ====================================================================
# Key expansion (DOC-ICP-01.01, n = 520; seed is BIG-ENDIAN bytes)
# ====================================================================

def expand_key(seed: bytes) -> Tuple[int, bytes]:
    if len(seed) != BYTE_LEN:
        raise ValueError(f"seed must be {BYTE_LEN} bytes")
    h = shake_256(seed).digest(132)
    clamped = bytearray(h[:BYTE_LEN])
    clamped[0] &= 0xFC
    # DOC-ICP-01.01, section 2: n = 520 (the 2^520 bit set, none above it)
    clamped[-1] = 0x01
    scalar = bytes_to_little_int(bytes(clamped)) % N
    prefix = h[BYTE_LEN:]
    return scalar, prefix


# ====================================================================
# Key generation (seed as big-endian bytes)
# ====================================================================

def generate_private_key() -> bytes:
    """Returns a 66-byte big-endian seed."""
    return os.urandom(BYTE_LEN)


def get_public_key(seed: bytes) -> Tuple[int, int]:
    scalar, _ = expand_key(seed)
    return scalar_base_mult(little_int_to_bytes(scalar, BYTE_LEN))


# ====================================================================
# Pure EdDSA over E-521 (seed + expandKey)
# ====================================================================

def sign(seed: bytes, message: bytes) -> bytes:
    scalar, prefix = expand_key(seed)

    # r = SHAKE256(dom5(0, nil) || prefix || message, 132) mod N
    r_bytes = hash_e521(0x00, b'', prefix + message)
    r = bytes_to_little_int(r_bytes) % N

    Rx, Ry = scalar_base_mult(little_int_to_bytes(r, BYTE_LEN))
    R_comp = compress_point(Rx, Ry)

    Ax, Ay = scalar_base_mult(little_int_to_bytes(scalar, BYTE_LEN))
    A_comp = compress_point(Ax, Ay)

    # h = SHAKE256(dom5(0, nil) || R || A || message, 132) mod N
    h_hash = hash_e521(0x00, b'', R_comp + A_comp + message)
    h = bytes_to_little_int(h_hash) % N

    # s = (h * scalar + r) mod N
    s = (h * scalar + r) % N
    return R_comp + little_int_to_bytes(s, BYTE_LEN)


def verify(pub_x: int, pub_y: int, message: bytes, signature: bytes) -> bool:
    if len(signature) != 2 * BYTE_LEN:
        return False

    R_comp = signature[:BYTE_LEN]
    s_raw = bytes_to_little_int(signature[BYTE_LEN:])

    # RFC 8032 §5.2.7, step 1: reject if S >= N.
    if s_raw >= N:
        return False

    Rx, Ry = decompress_point(R_comp)
    if Rx is None or Ry is None:
        return False

    A_comp = compress_point(pub_x, pub_y)
    h_hash = hash_e521(0x00, b'', R_comp + A_comp + message)
    h = bytes_to_little_int(h_hash) % N

    sGx, sGy = scalar_base_mult(little_int_to_bytes(s_raw, BYTE_LEN))
    hAx, hAy = scalar_mult(pub_x, pub_y, little_int_to_bytes(h, BYTE_LEN))
    rha_x, rha_y = add_points(Rx, Ry, hAx, hAy)

    return sGx == rha_x and sGy == rha_y


# ====================================================================
# ZKP of knowledge
# ====================================================================

def prove_knowledge(seed: bytes) -> bytes:
    """
    Non-interactive ZKP of private key knowledge.
    r is generated from 132 random bytes reduced mod N (matches Go).
    c is truncated to 66 bytes (matches Go).
    """
    scalar, _ = expand_key(seed)

    raw = os.urandom(132)
    r = bytes_to_little_int(raw) % N

    Rx, Ry = scalar_base_mult(little_int_to_bytes(r, BYTE_LEN))
    R_comp = compress_point(Rx, Ry)

    Ax, Ay = scalar_base_mult(little_int_to_bytes(scalar, BYTE_LEN))
    A_comp = compress_point(Ax, Ay)

    c_bytes = hash_e521(0x00, b'', R_comp + A_comp)
    c = bytes_to_little_int(c_bytes[:BYTE_LEN]) % N

    s = (c * scalar + r) % N
    return R_comp + little_int_to_bytes(s, BYTE_LEN)


def verify_knowledge(pub_x: int, pub_y: int, proof: bytes) -> bool:
    if len(proof) != 2 * BYTE_LEN:
        return False

    R_comp = proof[:BYTE_LEN]
    s_raw = bytes_to_little_int(proof[BYTE_LEN:])

    # RFC 8032 §5.2.7, step 1: reject if S >= N.
    if s_raw >= N:
        return False

    Rx, Ry = decompress_point(R_comp)
    if Rx is None or Ry is None:
        return False

    A_comp = compress_point(pub_x, pub_y)
    c_bytes = hash_e521(0x00, b'', R_comp + A_comp)
    c = bytes_to_little_int(c_bytes[:BYTE_LEN]) % N

    sGx, sGy = scalar_base_mult(little_int_to_bytes(s_raw, BYTE_LEN))
    cAx, cAy = scalar_mult(pub_x, pub_y, little_int_to_bytes(c, BYTE_LEN))
    rca_x, rca_y = add_points(Rx, Ry, cAx, cAy)

    return sGx == rca_x and sGy == rca_y


# ====================================================================
# Minimal DER encoder / decoder
# ====================================================================

def der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, 'big')
    return bytes([0x80 | len(b)]) + b


def der_seq(content: bytes) -> bytes:
    return b'\x30' + der_len(len(content)) + content


def der_int(n: int) -> bytes:
    if n == 0:
        return b'\x02\x01\x00'
    b = n.to_bytes((n.bit_length() + 7) // 8, 'big')
    if b[0] & 0x80:
        b = b'\x00' + b
    return b'\x02' + der_len(len(b)) + b


def der_octet_string(b: bytes) -> bytes:
    return b'\x04' + der_len(len(b)) + b


def der_bit_string(b: bytes, unused_bits: int = 0) -> bytes:
    content = bytes([unused_bits]) + b
    return b'\x03' + der_len(len(content)) + content


def der_read_tlv(data: bytes, idx: int) -> Tuple[int, bytes, int]:
    if idx >= len(data):
        raise ValueError("DER: unexpected end")
    tag = data[idx]
    idx += 1
    if idx >= len(data):
        raise ValueError("DER: unexpected end (length)")
    first = data[idx]
    idx += 1
    if first & 0x80:
        n = first & 0x7F
        if n == 0:
            raise ValueError("DER: indefinite length not supported")
        if idx + n > len(data):
            raise ValueError("DER: truncated length")
        length = int.from_bytes(data[idx:idx + n], 'big')
        idx += n
    else:
        length = first
    if idx + length > len(data):
        raise ValueError("DER: truncated value")
    value = data[idx:idx + length]
    return tag, value, idx + length


# ====================================================================
# PKCS#8 private key (RFC 8410 §7: CurvePrivateKey)
# ====================================================================

def private_key_to_pem(seed: bytes) -> str:
    if len(seed) != BYTE_LEN:
        raise ValueError(f"seed must be {BYTE_LEN} bytes")

    # CurvePrivateKey ::= OCTET STRING (RFC 8410 §7)
    curve_private_key = der_octet_string(seed)

    alg_id = der_seq(OID_DER)          # AlgorithmIdentifier, no parameters
    version = der_int(0)

    # PrivateKeyInfo.privateKey = OCTET STRING( CurvePrivateKey )
    priv_field = der_octet_string(curve_private_key)

    pkcs8 = der_seq(version + alg_id + priv_field)

    b64 = base64.b64encode(pkcs8).decode('ascii')
    lines = [b64[i:i + 64] for i in range(0, len(b64), 64)]
    return ("-----BEGIN E-521 PRIVATE KEY-----\n"
            + "\n".join(lines)
            + "\n-----END E-521 PRIVATE KEY-----\n")


def public_key_to_pem(pub_x: int, pub_y: int) -> str:
    compressed = compress_point(pub_x, pub_y)
    alg_id = der_seq(OID_DER)
    bit_str = der_bit_string(compressed, 0)
    spki = der_seq(alg_id + bit_str)

    b64 = base64.b64encode(spki).decode('ascii')
    lines = [b64[i:i + 64] for i in range(0, len(b64), 64)]
    return ("-----BEGIN E-521 PUBLIC KEY-----\n"
            + "\n".join(lines)
            + "\n-----END E-521 PUBLIC KEY-----\n")


# ====================================================================
# PEM parsing
# ====================================================================

def _load_pem_b64(path: str, expected_label: str) -> bytes:
    with open(path, 'r') as f:
        text = f.read()
    lines = text.strip().splitlines()
    body = []
    in_block = False
    found = False
    for line in lines:
        if line.startswith("-----BEGIN "):
            if expected_label in line:
                in_block = True
                found = True
            else:
                in_block = False
        elif line.startswith("-----END "):
            in_block = False
        elif in_block:
            body.append(line.strip())
    if not found:
        raise ValueError(f"PEM: no '{expected_label}' block found in {path}")
    return base64.b64decode("".join(body))


def read_private_key_from_pem(path: str) -> bytes:
    """
    Returns the 66-byte big-endian seed.

    Accepts both the RFC 8410 §7 format (two OCTET STRING levels) and the
    legacy raw format (one OCTET STRING level, 66 bytes) for backward
    compatibility.
    """
    der = _load_pem_b64(path, "PRIVATE KEY")
    tag, content, _ = der_read_tlv(der, 0)
    if tag != 0x30:
        raise ValueError("PKCS#8: expected SEQUENCE")

    idx = 0
    tag, _version_bytes, idx = der_read_tlv(content, idx)
    if tag != 0x02:
        raise ValueError("PKCS#8: expected INTEGER (version)")

    tag, _alg, idx = der_read_tlv(content, idx)
    if tag != 0x30:
        raise ValueError("PKCS#8: expected AlgorithmIdentifier")

    tag, key_bytes, idx = der_read_tlv(content, idx)
    if tag != 0x04:
        raise ValueError("PKCS#8: expected OCTET STRING")

    # Try RFC 8410 §7: privateKey = OCTET STRING( CurvePrivateKey )
    # CurvePrivateKey = OCTET STRING( seed )
    try:
        inner_tag, inner_bytes, inner_end = der_read_tlv(key_bytes, 0)
        if inner_tag == 0x04 and inner_end == len(key_bytes) \
                and len(inner_bytes) == BYTE_LEN:
            return inner_bytes
    except ValueError:
        pass

    # Fallback: legacy raw OCTET STRING (66 bytes)
    if len(key_bytes) == BYTE_LEN:
        return key_bytes

    raise ValueError(
        f"PKCS#8: unexpected private key length {len(key_bytes)}")


def read_public_key_from_pem(path: str) -> Tuple[int, int]:
    der = _load_pem_b64(path, "PUBLIC KEY")
    tag, content, _ = der_read_tlv(der, 0)
    if tag != 0x30:
        raise ValueError("SPKI: expected SEQUENCE")

    idx = 0
    tag, _alg, idx = der_read_tlv(content, idx)
    if tag != 0x30:
        raise ValueError("SPKI: expected AlgorithmIdentifier")

    tag, bs, idx = der_read_tlv(content, idx)
    if tag != 0x03:
        raise ValueError("SPKI: expected BIT STRING")

    if len(bs) < 1:
        raise ValueError("SPKI: empty BIT STRING")
    unused = bs[0]
    if unused != 0:
        raise ValueError(f"SPKI: unsupported unused bits ({unused})")

    compressed = bs[1:]
    if len(compressed) != BYTE_LEN:
        raise ValueError(f"SPKI: unexpected key length {len(compressed)}")

    x, y = decompress_point(compressed)
    if x is None or y is None:
        raise ValueError("SPKI: failed to decompress public key")
    return x, y


# ====================================================================
# Self-tests
# ====================================================================

def test_core():
    print("Testing ED521 (E-521) — seed + expandKey variant (norm-compliant)")
    print("=" * 70)

    seed = generate_private_key()
    pub_x, pub_y = get_public_key(seed)
    assert is_on_curve(pub_x, pub_y), "pub not on curve"
    print("1. Key generation: OK")

    compressed = compress_point(pub_x, pub_y)
    dx, dy = decompress_point(compressed)
    assert dx == pub_x and dy == pub_y, "compress/decompress mismatch"
    print("2. Compress/decompress: OK")

    msg = b"Test message"
    sig = sign(seed, msg)
    assert verify(pub_x, pub_y, msg, sig), "valid sig rejected"
    print("3. Sign/verify: VALID")

    other = b"Another message"
    assert not verify(pub_x, pub_y, other, sig), "tampered msg accepted"
    print("4. Tampered message rejected: OK")

    # RFC 8032 §5.2.7, step 1: S >= N must be REJECTED (not reduced).
    s = bytes_to_little_int(sig[BYTE_LEN:])
    sig_wrapped = sig[:BYTE_LEN] + little_int_to_bytes(s + N, BYTE_LEN)
    assert not verify(pub_x, pub_y, msg, sig_wrapped), \
        "s+N must be REJECTED (RFC 8032 §5.2.7 step 1)"
    print("5. s+N rejected (RFC 8032 §5.2.7): OK")

    proof = prove_knowledge(seed)
    assert verify_knowledge(pub_x, pub_y, proof), "valid proof rejected"
    print("6. ZKP: VALID")

    # Same S >= N rejection for ZKP
    s = bytes_to_little_int(proof[BYTE_LEN:])
    proof_wrapped = proof[:BYTE_LEN] + little_int_to_bytes(s + N, BYTE_LEN)
    assert not verify_knowledge(pub_x, pub_y, proof_wrapped), \
        "proof with s+N must be REJECTED (RFC 8032 §5.2.7 step 1)"
    print("7. ZKP s+N rejected (RFC 8032 §5.2.7): OK")

    # PKCS#8 (RFC 8410 §7) / SPKI round-trip
    priv_pem = private_key_to_pem(seed)
    pub_pem = public_key_to_pem(pub_x, pub_y)
    with open("/tmp/_ed521_priv.pem", "w") as f:
        f.write(priv_pem)
    with open("/tmp/_ed521_pub.pem", "w") as f:
        f.write(pub_pem)
    seed2 = read_private_key_from_pem("/tmp/_ed521_priv.pem")
    px2, py2 = read_public_key_from_pem("/tmp/_ed521_pub.pem")
    assert seed2 == seed, "seed round-trip failed"
    assert px2 == pub_x and py2 == pub_y, "pub round-trip failed"
    os.remove("/tmp/_ed521_priv.pem")
    os.remove("/tmp/_ed521_pub.pem")
    print("8. PKCS#8 (RFC 8410 §7) / SPKI round-trip: OK")

    # Legacy format (raw OCTET STRING) must still be readable
    legacy_priv_der = der_seq(
        der_int(0) + der_seq(OID_DER) + der_octet_string(seed)
    )
    with open("/tmp/_ed521_legacy.pem", "w") as f:
        b64 = base64.b64encode(legacy_priv_der).decode('ascii')
        lines = [b64[i:i + 64] for i in range(0, len(b64), 64)]
        f.write("-----BEGIN E-521 PRIVATE KEY-----\n"
                + "\n".join(lines)
                + "\n-----END E-521 PRIVATE KEY-----\n")
    seed3 = read_private_key_from_pem("/tmp/_ed521_legacy.pem")
    assert seed3 == seed, "legacy format not readable"
    os.remove("/tmp/_ed521_legacy.pem")
    print("9. Legacy PKCS#8 (raw OCTET STRING) readable: OK")

    print("=" * 70)
    print("All tests passed.")


def test_shake256():
    print(f'SHAKE256("test", 132) = {shake_256(b"test").hexdigest(132)}')
    print(f'SHAKE256("", 132)     = {shake_256(b"").hexdigest(132)}')


# ====================================================================
# CLI
# ====================================================================

def cmd_generate(args):
    seed = generate_private_key()
    pub_x, pub_y = get_public_key(seed)
    base = args.output or "ed521"
    priv_path = f"{base}_private.pem"
    pub_path = f"{base}_public.pem"
    with open(priv_path, "w") as f:
        f.write(private_key_to_pem(seed))
    with open(pub_path, "w") as f:
        f.write(public_key_to_pem(pub_x, pub_y))
    print(f"keys written to {priv_path} and {pub_path}")


def _read_message(args) -> bytes:
    if args.msg is not None and args.file is not None:
        sys.exit("error: use --msg OR --file, not both")
    if args.msg is not None:
        return args.msg.encode()
    if args.file is not None:
        if args.file == "-":
            return sys.stdin.buffer.read()
        with open(args.file, "rb") as f:
            return f.read()
    sys.exit("error: provide --msg or --file")


def _read_hex_arg(arg: str) -> bytes:
    if arg.startswith("@"):
        with open(arg[1:], "r") as f:
            return hex_to_bytes(f.read())
    return hex_to_bytes(arg)


def cmd_sign(args):
    if not args.priv:
        sys.exit("error: sign requires --priv")
    if args.pub or args.sig or args.proof:
        sys.exit("error: sign accepts only --priv, --msg/--file, --output")
    seed = read_private_key_from_pem(args.priv)
    msg = _read_message(args)
    sig_hex = bytes_to_hex(sign(seed, msg))
    if args.output:
        with open(args.output, "w") as f:
            f.write(sig_hex + "\n")
        print(f"signature written to: {args.output}")
    else:
        print(sig_hex)


def cmd_verify(args):
    if not args.pub:
        sys.exit("error: verify requires --pub")
    if not args.sig:
        sys.exit("error: verify requires --sig")
    if args.priv or args.proof:
        sys.exit("error: verify accepts only --pub, --sig, --msg/--file")
    pub_x, pub_y = read_public_key_from_pem(args.pub)
    msg = _read_message(args)
    sig = _read_hex_arg(args.sig)
    if verify(pub_x, pub_y, msg, sig):
        print("signature valid")
        sys.exit(0)
    print("signature invalid")
    sys.exit(1)


def cmd_prove(args):
    if not args.priv:
        sys.exit("error: prove requires --priv")
    if args.pub or args.sig or args.proof:
        sys.exit("error: prove accepts only --priv, --output")
    seed = read_private_key_from_pem(args.priv)
    proof_hex = bytes_to_hex(prove_knowledge(seed))
    if args.output:
        with open(args.output, "w") as f:
            f.write(proof_hex + "\n")
        print(f"proof written to: {args.output}")
    else:
        print(proof_hex)


def cmd_verify_proof(args):
    if not args.pub:
        sys.exit("error: verify-proof requires --pub")
    if not args.proof:
        sys.exit("error: verify-proof requires --proof")
    if args.priv or args.sig:
        sys.exit("error: verify-proof accepts only --pub, --proof")
    pub_x, pub_y = read_public_key_from_pem(args.pub)
    proof = _read_hex_arg(args.proof)
    if verify_knowledge(pub_x, pub_y, proof):
        print("proof valid")
        sys.exit(0)
    print("proof invalid")
    sys.exit(1)


def cmd_test(args):
    test_core()


def cmd_test_shake(args):
    test_shake256()


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="ed521",
        description="E-521 pure EdDSA (seed + expandKey, norm-compliant)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  ed521 generate --output mykey\n"
            "  ed521 sign --priv mykey_private.pem --file msg.txt\n"
            "  ed521 verify --pub mykey_public.pem --file msg.txt --sig @sig.hex\n"
        ),
    )
    sub = p.add_subparsers(dest="command", required=True)

    def add_common(sp, priv=True, pub=True, msg=True, sig=False, proof=False,
                   output=True):
        if priv:
            sp.add_argument("--priv", metavar="FILE", help="PEM private key")
        if pub:
            sp.add_argument("--pub", metavar="FILE", help="PEM public key")
        if msg:
            sp.add_argument("--msg", help="message text")
            sp.add_argument("--file", metavar="FILE",
                            help="message file ('-' = stdin)")
        if sig:
            sp.add_argument("--sig", metavar="HEX|@FILE",
                            help="signature hex or @file")
        if proof:
            sp.add_argument("--proof", metavar="HEX|@FILE",
                            help="proof hex or @file")
        if output:
            sp.add_argument("--output", metavar="FILE", help="output file")

    sp = sub.add_parser("generate", help="generate key pair")
    add_common(sp, priv=False, pub=False, msg=False, output=True)
    sp.set_defaults(func=cmd_generate)

    sp = sub.add_parser("sign", help="sign a message")
    add_common(sp, priv=True, pub=False, msg=True, output=True)
    sp.set_defaults(func=cmd_sign)

    sp = sub.add_parser("verify", help="verify a signature")
    add_common(sp, priv=False, pub=True, msg=True, sig=True, output=False)
    sp.set_defaults(func=cmd_verify)

    sp = sub.add_parser("prove", help="generate ZKP of knowledge")
    add_common(sp, priv=True, pub=False, msg=False, output=True)
    sp.set_defaults(func=cmd_prove)

    sp = sub.add_parser("verify-proof", help="verify ZKP of knowledge")
    add_common(sp, priv=False, pub=True, msg=False, proof=True, output=False)
    sp.set_defaults(func=cmd_verify_proof)

    sp = sub.add_parser("test", help="run core self-tests")
    sp.set_defaults(func=cmd_test)

    sp = sub.add_parser("test-shake", help="print SHAKE256 vectors")
    sp.set_defaults(func=cmd_test_shake)

    return p


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    args.func(args)


if __name__ == "__main__":
    main()
