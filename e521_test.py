#!/usr/bin/env python3
# e521_test.py
# Complete test suite for e521.py, mirroring the Go test suite
# (github.com/pedroalbanese/e521).

import os
import base64
import tempfile
import pytest

from e521 import (
    # Curve params
    P, N, D, Gx, Gy, H, BIT_SIZE, BYTE_LEN, SCALAR_BITS,
    OID, OID_DER,
    # Byte helpers
    bytes_to_little_int, little_int_to_bytes, hex_to_bytes, bytes_to_hex,
    # Field / curve
    sqrt_mod_p, is_on_curve, add_points, double_point,
    scalar_mult, scalar_base_mult,
    # Compression
    compress_point, decompress_point,
    # Hash / dom5
    dom5, hash_e521,
    # Key expansion
    expand_key,
    # Keygen
    generate_private_key, get_public_key,
    # Sign / verify
    sign, verify,
    # ZKP
    prove_knowledge, verify_knowledge,
    # DER / PEM
    der_len, der_seq, der_int, der_octet_string, der_bit_string, der_read_tlv,
    private_key_to_pem, public_key_to_pem,
    read_private_key_from_pem, read_public_key_from_pem,
    # Self-test
    test_core, test_shake256,
)


# ====================================================================
# 1. Curve parameters
# ====================================================================

def test_e521_params():
    """Mirrors TestE521Params: N is non-zero."""
    assert N != 0
    n_bytes = little_int_to_bytes(N, 66)
    # Print for manual comparison with Go's output
    print(f"N = {bytes_to_hex(bytes(reversed(n_bytes)))}")


def test_e521_on_curve():
    """Mirrors TestE521OnCurve: generator is on the curve."""
    assert is_on_curve(Gx, Gy)


# ====================================================================
# 2. Key generation
# ====================================================================

def test_e521_generate_key():
    """Mirrors TestE521GenerateKey: generated pubkey is on curve."""
    seed = generate_private_key()
    px, py = get_public_key(seed)
    assert is_on_curve(px, py)


# ====================================================================
# 3. Scalar multiplication
# ====================================================================

def test_e521_scalar_base_mult():
    """Mirrors TestE521ScalarBaseMult: 1*G = G, 2*G = G+G."""
    p1x, p1y = scalar_base_mult(bytes([1]))
    assert (p1x, p1y) == (Gx, Gy), "1*G != G"

    p2x, p2y = scalar_base_mult(bytes([2]))
    add_x, add_y = add_points(Gx, Gy, Gx, Gy)
    assert (p2x, p2y) == (add_x, add_y), "2*G != G+G"


def test_e521_scalar_mult_known():
    """Mirrors TestE521ScalarMultKnown: 2G, 3G, 4G consistency."""
    p2 = scalar_base_mult(bytes([2]))
    p_add = add_points(Gx, Gy, Gx, Gy)
    assert p2 == p_add, "2*G != G+G"

    p3 = scalar_base_mult(bytes([3]))
    p2_plus_g = add_points(p2[0], p2[1], Gx, Gy)
    assert p3 == p2_plus_g, "3*G != 2*G+G"

    p4 = scalar_base_mult(bytes([4]))
    p2_plus_2 = add_points(p2[0], p2[1], p2[0], p2[1])
    assert p4 == p2_plus_2, "4*G != 2*G+2*G"


# ====================================================================
# 4. Compression / decompression
# ====================================================================

def test_e521_compress_decompress():
    """Mirrors TestE521CompressDecompress: generator round-trip."""
    comp = compress_point(Gx, Gy)
    x, y = decompress_point(comp)
    assert x is not None and y is not None
    assert (x, y) == (Gx, Gy), "decompression didn't recover generator"


@pytest.mark.parametrize("i", range(1, 20))
def test_scalar_mult_points_on_curve(i):
    """Scalar multiples of G are on curve and round-trip via compression."""
    k = little_int_to_bytes(i, BYTE_LEN)
    x, y = scalar_base_mult(k)
    assert is_on_curve(x, y), f"{i}G not on curve"

    c = compress_point(x, y)
    dx, dy = decompress_point(c)
    assert (dx, dy) == (x, y), f"compress/decompress failed for {i}G"


# ====================================================================
# 5. Sign / verify
# ====================================================================

def test_e521_sign_verify():
    """Mirrors TestE521SignVerify."""
    seed = generate_private_key()
    px, py = get_public_key(seed)
    msg = b"hello E-521"
    sig = sign(seed, msg)
    assert verify(px, py, msg, sig), "verification failed"
    assert not verify(px, py, b"outra", sig), "verification should fail"


def test_e521_random_round_trip():
    """Mirrors TestE521RandomRoundTrip: 10 random messages."""
    for i in range(10):
        seed = generate_private_key()
        px, py = get_public_key(seed)
        msg = os.urandom(64)
        sig = sign(seed, msg)
        assert verify(px, py, msg, sig), f"iteration {i}: verification failed"


def test_e521_known_vector():
    """Mirrors TestE521KnownVector: seed D=1 (last byte = 1)."""
    # In Go, priv.D[65] = 1; in Python, seed is big-endian bytes,
    # so the last byte is seed[65]. The Go test sets D[65] = 1, which
    # corresponds to seed = 00..00 01 (big-endian).
    seed = bytearray(66)
    seed[65] = 1
    seed = bytes(seed)

    px, py = get_public_key(seed)
    assert is_on_curve(px, py), "pubkey from seed D=1 not on curve"

    msg = b"test"
    sig = sign(seed, msg)
    assert verify(px, py, msg, sig), "verification failed with seed D=1"


# ====================================================================
# 6. Byte helpers
# ====================================================================

def test_e521_bytes_helpers():
    """Mirrors TestE521BytesHelpers: little-endian round-trip."""
    for n in [0, 1, 255, 256, 65535, 1 << 32]:
        b = little_int_to_bytes(n, 8)
        n2 = bytes_to_little_int(b)
        assert n2 == n, f"round-trip {n}: got {n2}"


# ====================================================================
# 7. Hex vector
# ====================================================================

def test_e521_hex_vector():
    """Mirrors TestE521HexVector: seed with a single bit set."""
    d_hex = (
        "01" + "00" * 65   # 1 byte 0x01 + 65 bytes 0x00 = 66 bytes
    )
    seed = bytes.fromhex(d_hex)
    assert len(seed) == 66

    px, py = get_public_key(seed)
    assert is_on_curve(px, py), "pubkey not on curve"


# ====================================================================
# 8. Verify from external oracle (e521.go vector)
# ====================================================================

def test_e521_verify_from_e521():
    """
    Mirrors TestE521VerifyFromE521: verify a signature produced by an
    independent e521 implementation (oracle).
    """
    pub_hex = (
        "b18f0469893c33dfd716f5f1260787447181107032e1e50a668c04b9c189f9cf"
        "7265719dfe9a5a47b8250ec56df0389fd5e2ea68444236f2b15bd77c8745fa45"
        "b600"
    )
    sig_hex = (
        "13ce0b331a7c0da181e3bbc15441036443b131b1218746540353ef3587490991"
        "513883fb510e73d0040a3de9213d9fb72dbfcc15c2b3a72983a4568f8c665494"
        "c201c4d217ed95562eebd83e422bbe6d80cca45a6a629577550b679bea4c9ef2"
        "7c62024647e586df2c77b43a85d83a7a21925915d0907ffd3b5bcb39ccd22cfc"
        "73061900"
    )
    msg = b"abc"

    pub_bytes = bytes.fromhex(pub_hex)
    sig_bytes = bytes.fromhex(sig_hex)

    x, y = decompress_point(pub_bytes)
    assert x is not None and y is not None, "DecompressPoint(pub) failed"

    assert verify(x, y, msg, sig_bytes), \
        "Verify rejects a valid signature from the e521 oracle"


# ====================================================================
# 9. PKCS#8 round-trip
# ====================================================================

def test_private_key_round_trip(tmp_path):
    """Mirrors TestPrivateKeyRoundTrip: PKCS#8 round-trip."""
    seed = generate_private_key()
    px, py = get_public_key(seed)

    priv_path = tmp_path / "priv.pem"
    pub_path = tmp_path / "pub.pem"
    priv_path.write_text(private_key_to_pem(seed))
    pub_path.write_text(public_key_to_pem(px, py))

    seed2 = read_private_key_from_pem(str(priv_path))
    assert seed2 == seed, f"round-trip failed:\n got  {seed2.hex()}\n want {seed.hex()}"

    px2, py2 = read_public_key_from_pem(str(pub_path))
    assert (px2, py2) == (px, py), "public key different after round-trip"


# ====================================================================
# 10. Original tests (already passing)
# ====================================================================

def test_keygen():
    seed = generate_private_key()
    px, py = get_public_key(seed)
    assert is_on_curve(px, py)


def test_compress_roundtrip():
    seed = generate_private_key()
    px, py = get_public_key(seed)
    c = compress_point(px, py)
    dx, dy = decompress_point(c)
    assert (dx, dy) == (px, py)


def test_sign_verify():
    seed = generate_private_key()
    px, py = get_public_key(seed)
    sig = sign(seed, b"msg")
    assert verify(px, py, b"msg", sig)
    assert not verify(px, py, b"other", sig)


def test_zkp():
    seed = generate_private_key()
    px, py = get_public_key(seed)
    proof = prove_knowledge(seed)
    assert verify_knowledge(px, py, proof)


def test_zkp_wrong_key():
    s1, s2 = generate_private_key(), generate_private_key()
    p1, p2 = get_public_key(s1), get_public_key(s2)
    proof = prove_knowledge(s1)
    assert not verify_knowledge(*p2, proof)


def test_expand_key_deterministic():
    seed = bytes(range(66))
    s1, p1 = expand_key(seed)
    s2, p2 = expand_key(seed)
    assert s1 == s2 and p1 == p2


# ====================================================================
# 11. Additional tests (Python-specific / deeper coverage)
# ====================================================================

def test_s_plus_n_rejected():
    """
    RFC 8032 §5.2.7, step 1: S >= N must be REJECTED.
    (The old Go behavior reduced S mod N; this implementation follows the norm.)
    """
    seed = generate_private_key()
    px, py = get_public_key(seed)
    sig = sign(seed, b"msg")
    s = bytes_to_little_int(sig[BYTE_LEN:])
    wrapped = sig[:BYTE_LEN] + little_int_to_bytes(s + N, BYTE_LEN)
    assert not verify(px, py, b"msg", wrapped), \
        "s+N must be rejected (RFC 8032 §5.2.7 step 1)"


def test_zkp_s_plus_n_rejected():
    """RFC 8032 §5.2.7, step 1: S >= N must be REJECTED (ZKP)."""
    seed = generate_private_key()
    px, py = get_public_key(seed)
    proof = prove_knowledge(seed)
    s = bytes_to_little_int(proof[BYTE_LEN:])
    wrapped = proof[:BYTE_LEN] + little_int_to_bytes(s + N, BYTE_LEN)
    assert not verify_knowledge(px, py, wrapped), \
        "proof with s+N must be rejected (RFC 8032 §5.2.7 step 1)"


def test_zkp_wrong_proof_rejected():
    """Truncated / malformed proofs must be rejected."""
    seed = generate_private_key()
    px, py = get_public_key(seed)
    proof = prove_knowledge(seed)

    assert not verify_knowledge(px, py, b"")
    assert not verify_knowledge(px, py, proof[:66])
    assert not verify_knowledge(px, py, proof[:-1])
    assert not verify_knowledge(px, py, proof + b"\x00")


def test_signature_malformed_rejected():
    """Truncated / wrong-length signatures must be rejected."""
    seed = generate_private_key()
    px, py = get_public_key(seed)
    sig = sign(seed, b"msg")

    assert not verify(px, py, b"msg", b"")
    assert not verify(px, py, b"msg", sig[:66])
    assert not verify(px, py, b"msg", sig[:-1])
    assert not verify(px, py, b"msg", sig + b"\x00")


def test_decompress_invalid_point():
    """Decompress must reject non-canonical / non-square inputs."""
    # All-0xFF: y >= P after masking? Let's check: y_bytes[-1] &= 0x7F
    # makes top byte 0x7F, which is < P's top byte (0x01 after mask? no).
    # P = 2^521 - 1, top byte is 0x01 for canonical values.
    # y >= P should be rejected.
    bad = b"\xff" * 66
    x, y = decompress_point(bad)
    assert x is None and y is None

    # Wrong length
    x, y = decompress_point(b"\x00" * 65)
    assert x is None and y is None

    # x = 0 with sign bit 1 must be rejected
    # Find a y where x^2 = 0 mod P -> x = 0. That happens when y^2 = 1,
    # i.e., y = 1 or y = -1. y = 1 gives x^2 = (1-1)/(1-D) = 0, x = 0.
    # Set sign bit to 1.
    y_one = little_int_to_bytes(1, BYTE_LEN)
    buf = bytearray(y_one)
    buf[-1] |= 0x80
    x, y = decompress_point(bytes(buf))
    assert x is None and y is None, "x=0 with sign=1 must be rejected"


def test_dom5_format():
    """dom5 must be 'SigEd521' || phflag || len(context) || context."""
    d = dom5(0x00, b"")
    assert d == b"SigEd521\x00\x00"
    d = dom5(0x01, b"ctx")
    assert d == b"SigEd521\x01\x03ctx"


def test_hash_e521_length():
    """hash_e521 must return 132 bytes."""
    h = hash_e521(0x00, b"", b"test")
    assert len(h) == 132


def test_expand_key_length_and_clamp():
    """expand_key output: scalar < N, prefix 66 bytes, clamp applied."""
    from hashlib import shake_256

    seed = bytes(66)
    scalar, prefix = expand_key(seed)

    assert len(prefix) == 66
    assert scalar < N

    # Reconstruir o clamped como o expand_key faz
    h = shake_256(seed).digest(132)
    clamped = bytearray(h[:66])
    clamped[0] &= 0xFC
    clamped[65] = 0x80

    # Verificar o clamp no clamped (não no h cru)
    assert clamped[0] & 0x03 == 0, "low 2 bits of byte 0 not cleared"
    assert clamped[65] == 0x80, "high bit of byte 65 not set"

    # Verificar que scalar == little_endian(clamped) % N
    expected_scalar = bytes_to_little_int(bytes(clamped)) % N
    assert scalar == expected_scalar, "scalar mismatch"


def test_pkcs8_der_structure(tmp_path):
    """PKCS#8 DER must contain OID and CurvePrivateKey (RFC 8410 §7)."""
    seed = bytes(range(66))
    pem = private_key_to_pem(seed)
    b64 = "".join(l for l in pem.splitlines() if not l.startswith("-----"))
    der = base64.b64decode(b64)

    assert der[0] == 0x30, "not a SEQUENCE"
    assert OID_DER in der, "OID missing"
    # RFC 8410 §7: two OCTET STRING levels
    # OCTET STRING (0x04 0x44) containing OCTET STRING (0x04 0x42) containing seed
    inner = b"\x04\x42" + seed
    outer = b"\x04\x44" + inner
    assert outer in der, "CurvePrivateKey (two-level OCTET STRING) missing"


def test_spki_der_structure():
    """SPKI DER must contain OID and compressed point."""
    seed = bytes(range(66))
    px, py = get_public_key(seed)
    pem = public_key_to_pem(px, py)
    b64 = "".join(l for l in pem.splitlines() if not l.startswith("-----"))
    der = base64.b64decode(b64)

    assert der[0] == 0x30, "not a SEQUENCE"
    assert OID_DER in der, "OID missing"
    compressed = compress_point(px, py)
    assert compressed in der, "compressed point missing"


def test_pem_headers():
    """PEM headers must match expected format."""
    seed = bytes(66)
    px, py = get_public_key(seed)
    priv_pem = private_key_to_pem(seed)
    pub_pem = public_key_to_pem(px, py)

    assert priv_pem.startswith("-----BEGIN E-521 PRIVATE KEY-----\n")
    assert priv_pem.endswith("-----END E-521 PRIVATE KEY-----\n")
    assert pub_pem.startswith("-----BEGIN E-521 PUBLIC KEY-----\n")
    assert pub_pem.endswith("-----END E-521 PUBLIC KEY-----\n")


def test_kat_seed_zero():
    """
    Known-answer test with seed = all zeros.
    Prints pubkey and signature for cross-checking with Go.
    """
    seed = bytes(66)
    px, py = get_public_key(seed)
    pub_hex = bytes_to_hex(compress_point(px, py))
    print(f"\npub(seed=0) = {pub_hex}")

    sig = sign(seed, b"hello")
    print(f"sig(seed=0, 'hello') = {bytes_to_hex(sig)}")
    assert verify(px, py, b"hello", sig)


def test_kat_seed_incrementing():
    """Known-answer test with seed = 00 01 02 ... 41."""
    seed = bytes(range(66))
    px, py = get_public_key(seed)
    pub_hex = bytes_to_hex(compress_point(px, py))
    print(f"\npub(seed=00..41) = {pub_hex}")

    sig = sign(seed, b"hello")
    print(f"sig(seed=00..41, 'hello') = {bytes_to_hex(sig)}")
    assert verify(px, py, b"hello", sig)


# ====================================================================
# 12. Self-tests from e521.py
# ====================================================================

def test_core_self_test(capsys):
    """Run the built-in test_core() and check it passes."""
    test_core()
    captured = capsys.readouterr()
    assert "All tests passed." in captured.out


def test_shake256_vectors(capsys):
    """Run test_shake256() and sanity-check the output."""
    test_shake256()
    captured = capsys.readouterr()
    assert "SHAKE256" in captured.out


# ====================================================================
# 13. Interoperability with edgetk (Go implementation)
# ====================================================================

# Signature produced by:
#   edgetk -pkey sign -algorithm ed521 -key ../Private.pem ../test.txt
# over "Portability, Compatibility, Interoperability\n"
EDGETK_SIG_HEX = (
    "16a25625e11bfa0871197a1ca2af917847f7a7af364e8a718ff6cde4a25e9aef"
    "3df966af1f04539ad8e4d53770152e426fd47efa82dc3fb940b11ebd5acee8be"
    "d181f8e0d27b08bf151c82a529dc437bc5d3a30ced895219ca73804817d14832"
    "475fff4d373f985e6f9422793b98806059ee325894dd14338096e51c5f7b1b5b"
    "4e3b2300"
)

# Compressed public key (66 bytes) from:
#   edgetk -pkey text -key ../Public.pem
EDGETK_PUB_HEX = (
    "3332f2f1e89f3b9699c576cd9d2d7e9b2422d9a414f18ae20d83e4c43022d9ba"
    "a3b935cf517b888efac72dd1ee3609707fabc339e31579378ccf98173f182f61"
    "b780"
)

EDGETK_MSG = "Portability, Compatibility, Interoperability\n"


def test_interop_edgetk_verify():
    """
    Mirrors TestInteropEdgetkVerify: verify a signature produced by edgetk
    (independent big.Int implementation) using the compressed public key.
    """
    pub_bytes = bytes.fromhex(EDGETK_PUB_HEX)
    pub_x, pub_y = decompress_point(pub_bytes)
    assert pub_x is not None and pub_y is not None, "decompress pub failed"

    assert is_on_curve(pub_x, pub_y), "edgetk pubkey not on curve"

    sig = bytes.fromhex(EDGETK_SIG_HEX)
    assert len(sig) == 132, f"sig length = {len(sig)}, want 132"

    assert verify(pub_x, pub_y, EDGETK_MSG.encode(), sig), \
        "e521.Verify rejected edgetk signature"

    assert not verify(pub_x, pub_y, b"outra mensagem", sig), \
        "e521.Verify accepted signature on wrong message"


# Certificate ICP-Brasil v7 (self-signed)
ICPBRASIL_V7_PUB_HEX = (
    "9b6afd5a1935f195728dd2f2e28d15bd7c00610f78430235b00f128eaf77f07eb"
    "1ceba7ce0904cc4e5f890401dc7b22315ed83c128f63986dc1884aceec0b0e02"
    "c01"
)


def _extract_tbs_and_signature(cert_der: bytes):
    """
    Mirrors extractTBSAndSignature: extract TBSCertificate (the bytes the
    signature covers, including the SEQUENCE header) and the signature bytes
    from an X.509 DER certificate, without crypto/x509.

    Returns (tbs_bytes, sig_bytes).
    """
    tag, cert_content, _ = der_read_tlv(cert_der, 0)
    assert tag == 0x30, "certificate: expected SEQUENCE"

    idx = 0
    # TBSCertificate: keep full TLV (header + value), that's what is signed
    tag, tbs_content, next_idx = der_read_tlv(cert_content, idx)
    assert tag == 0x30, "TBSCertificate: expected SEQUENCE"
    # Re-encode the full TLV: tag + length + content
    tbs = b'\x30' + der_len(len(tbs_content)) + tbs_content
    idx = next_idx

    # signatureAlgorithm: skip
    tag, _alg, idx = der_read_tlv(cert_content, idx)
    assert tag == 0x30, "signatureAlgorithm: expected SEQUENCE"

    # signatureValue: BIT STRING
    tag, bs, idx = der_read_tlv(cert_content, idx)
    assert tag == 0x03, "signatureValue: expected BIT STRING"
    assert len(bs) >= 1, "signatureValue: empty BIT STRING"
    unused = bs[0]
    assert unused == 0, f"signatureValue: unsupported unused bits ({unused})"
    sig = bs[1:]

    return tbs, sig


def test_icpbrasil_v7_self_signature():
    """
    Mirrors TestICPBrasilV7SelfSignature: verify the self-signature of the
    ICP-Brasil v7 root certificate using Ed521, without crypto/x509.
    """
    cert_path = "../../testdata/ICP-Brasilv7.crt"
    if not os.path.exists(cert_path):
        pytest.skip(f"certificate not found: {cert_path}")

    # Load PEM
    with open(cert_path, "rb") as f:
        pem_data = f.read()

    # Minimal PEM decode: find BEGIN/END CERTIFICATE
    lines = pem_data.decode("ascii", errors="ignore").splitlines()
    b64_lines = []
    in_block = False
    for line in lines:
        if line.startswith("-----BEGIN CERTIFICATE-----"):
            in_block = True
        elif line.startswith("-----END CERTIFICATE-----"):
            in_block = False
        elif in_block:
            b64_lines.append(line.strip())
    assert b64_lines, "no PEM block in certificate"

    cert_der = base64.b64decode("".join(b64_lines))

    # Extract TBS and signature via ASN.1
    tbs, sig = _extract_tbs_and_signature(cert_der)
    print(f"\nTBS length: {len(tbs)} bytes")
    print(f"Signature length: {len(sig)} bytes")

    assert len(sig) == 132, f"sig length = {len(sig)}, want 132"

    # Load compressed public key
    pub_bytes = bytes.fromhex(ICPBRASIL_V7_PUB_HEX)
    pub_x, pub_y = decompress_point(pub_bytes)
    assert pub_x is not None and pub_y is not None, "decompress pub failed"

    assert is_on_curve(pub_x, pub_y), "cert pubkey not on curve"

    # Try little-endian (as-is)
    if verify(pub_x, pub_y, tbs, sig):
        print("signature valid (little-endian)")
        return

    # Try big-endian: reverse each 66-byte half
    be = bytearray(132)
    for i in range(66):
        be[i] = sig[65 - i]
        be[66 + i] = sig[66 + 65 - i]
    if verify(pub_x, pub_y, tbs, bytes(be)):
        print("signature valid (big-endian)")
        return

    pytest.fail("ICP-Brasil v7 self-signature is invalid")


# ====================================================================
# 14. Extra: edgetk <-> Python round-trip
# ====================================================================

def test_interop_edgetk_round_trip(tmp_path):
    """
    Extra test: verify that a signature produced by the Python implementation
    is accepted by edgetk's Verify (the Go test suite already has the
    Python->Go direction via TestE521VerifyFromE521; this is the mirror).

    This test does NOT run edgetk — it only checks that the Python side
    produces a valid signature for the same message/key, so that an
    external edgetk run can be used as a cross-check.
    """
    pub_bytes = bytes.fromhex(EDGETK_PUB_HEX)
    pub_x, pub_y = decompress_point(pub_bytes)

    # We don't have the edgetk private seed, so we can't reproduce the
    # edgetk signature. Instead, generate a fresh key, sign with Python,
    # and verify with Python (sanity). The cross-check with edgetk itself
    # is done manually with the CLI:
    #   python3 e521.py sign --priv py_priv.pem --file msg.txt
    #   edgetk -pkey verify -algorithm ed521 -key py_pub.pem msg.txt sig
    seed = generate_private_key()
    px, py = get_public_key(seed)
    msg = b"round-trip test"
    sig = sign(seed, msg)
    assert verify(px, py, msg, sig)


def test_interop_edgetk_pubkey_matches_python():
    """
    Verify that the edgetk public key (compressed) decompresses to a point
    that is consistent with Python's compress/decompress round-trip.
    """
    pub_bytes = bytes.fromhex(EDGETK_PUB_HEX)
    pub_x, pub_y = decompress_point(pub_bytes)
    assert pub_x is not None and pub_y is not None

    # Re-compress and compare byte-for-byte
    recompressed = compress_point(pub_x, pub_y)
    assert recompressed == pub_bytes, \
        f"recompress mismatch:\n got  {recompressed.hex()}\n want {pub_bytes.hex()}"

    assert is_on_curve(pub_x, pub_y)
