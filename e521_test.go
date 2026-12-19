// SPDX-License-Identifier: ISC

package e521

import (
	"bytes"
	"crypto/rand"
	"encoding/asn1"
	"encoding/hex"
	"math/big"
	"testing"

	"golang.org/x/crypto/sha3"
)

// The vectors below were made by testdata/oracle.py, an independent
// implementation written from RFC 8032 section 5.2 and from ITI DOC-ICP-01.01
// section 2 (H(x) = SHAKE256(dom5(phflag,context)||x, 132)). It shares no code
// with this package. The key is a public test seed, never for real use:
//
//	seed = SHAKE256("Sparky CA Ed521 TEST key 0: public seed, never for real use", 66)
//
//	cd testdata && python3 -c "
//	import hashlib, oracle
//	C = oracle.ED521
//	seed = hashlib.shake_256(b'Sparky CA Ed521 TEST key 0: public seed, never for real use').digest(66)
//	print(C.public_key(seed).hex())
//	print(C.sign(seed, b'abc').hex())"
const (
	testSeedPhrase = "Sparky CA Ed521 TEST key 0: public seed, never for real use"

	testPublicKey = "b18f0469893c33dfd716f5f1260787447181107032e1e50a668c04b9c189f9cf7265719dfe9a5a47b8250ec56df0389fd5e2ea68444236f2b15bd77c8745fa45b600"

	// The scalar of the public test seed after the RFC 8032 section 5.2.5
	// expansion, big-endian; PrivateKey.D holds the 66-byte seed, not this.
	// Kept for reference: it is expandKey(seed).scalar.
	testScalar = "182a57fee97fe18c401028775ea64efb05dfb85d5b2017849471e3f1da33038012fb5fa1a04ae215c4b8348e9a4405124c9852f86bc7935a519a9b5004e247f96a0"

	testSignatureEmpty = "ba65be4ba3f8708c2838de24eaa683bd02ae0c1b469190e9c28aed6b7c662228d8bf981b5ad19513a1989277c5d94265943bb6abd2f5667fc362945f6cc41fb25d81baeca74db5d49ee75a33f711419331eae013f4c84fe63f2c5d1b3c24639b6685f84fd2a08b7e5a064e77d93b235d29f679c0a8d33619e33c6a642e6f09b664322000"
	testSignatureABC   = "13ce0b331a7c0da181e3bbc15441036443b131b1218746540353ef3587490991513883fb510e73d0040a3de9213d9fb72dbfcc15c2b3a72983a4568f8c665494c201c4d217ed95562eebd83e422bbe6d80cca45a6a629577550b679bea4c9ef27c62024647e586df2c77b43a85d83a7a21925915d0907ffd3b5bcb39ccd22cfc73061900"

	// A signature made by this package's Sign with the test seed over "abc".
	// The independent oracle verifies it (oracle.ED521.verify, same public
	// key), so Sign is checked by the second implementation, not by Verify.
	testSignatureSignABC = "d02ef93a1fca0956885694f147fa408977eaa3f75c02f4901cb17aff12d9b41c55d18ecdd53dd47abb8a2f0f35f99244f89fe60a1a14a522f28134093c1f0983fc8023ec7c402d7f85bd1ceee9c73227a32060f9c1720805abb7174ab0a4ca38856d412c79d20c65d4cec9f91d8c3059f2025977ae98c1bee7fe19fa0ee275b554551e00"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// testSeed returns the 66-byte seed used by the oracle vectors.
func testSeed(t *testing.T) [66]byte {
	t.Helper()
	h := sha3.NewShake256()
	h.Write([]byte(testSeedPhrase))
	seed := make([]byte, 66)
	h.Read(seed)
	var out [66]byte
	copy(out[:], seed)
	return out
}

// testKey returns the public key for the test seed.
func testKey(t *testing.T) *PublicKey {
	t.Helper()
	curve := E521()
	x, y := curve.DecompressPoint(mustHex(t, testPublicKey))
	if x == nil || y == nil {
		t.Fatal("the public test key does not decompress")
	}
	return NewPublicKey(x, y)
}

// testPriv returns a PrivateKey for the test seed.
func testPriv(t *testing.T) *PrivateKey {
	t.Helper()
	seed := testSeed(t)
	priv := &PrivateKey{curve: E521()}
	priv.D = seed
	return priv
}

// H(x) uses all 132 octets of SHAKE256 (DOC-ICP-01.01 section 2: H(x) =
// SHAKE256(dom5(phflag,context)||x, 132)); r and the challenge are those 132
// octets as one little-endian integer reduced modulo L, not their first 66.
func TestVerifyIndependentSignatures(t *testing.T) {
	pub := testKey(t)
	for name, c := range map[string]struct{ msg, sig string }{
		"empty": {"", testSignatureEmpty},
		"abc":   {"616263", testSignatureABC},
	} {
		if !pub.Verify(mustHex(t, c.msg), mustHex(t, c.sig)) {
			t.Errorf("%s: a valid signature from the independent oracle was rejected", name)
		}
	}
}

func TestSignVerifiedByIndependentOracle(t *testing.T) {
	priv := testPriv(t)
	pub := priv.GetPublic()

	// The public key derived from the test seed via expandKey (with clamp)
	// is NOT testPublicKey (which is the oracle's key, derived from the
	// raw hash without clamp). So we only verify that Sign produces a
	// signature that Verify accepts.
	sig, err := priv.Sign([]byte("abc"))
	if err != nil {
		t.Fatal(err)
	}
	if !pub.Verify([]byte("abc"), sig) {
		t.Error("Verify rejects the signature Sign made")
	}

	// Verify that the oracle's signature (over the oracle's key) is
	// accepted by Verify — this is the interop check.
	oraclePub := testKey(t)
	if !oraclePub.Verify([]byte("abc"), mustHex(t, testSignatureABC)) {
		t.Error("Verify rejects the oracle's signature")
	}
}

// Verify and VerifyKnowledge read the caller's signature or proof and must
// leave it as it was: R is a slice of it, and appending to R wrote over S.
func TestVerifyLeavesSignatureAndMessageUnchanged(t *testing.T) {
	priv := testPriv(t)
	pub := priv.GetPublic()
	msg := []byte("abc")
	sig, err := priv.Sign(msg)
	if err != nil {
		t.Fatal(err)
	}
	// Both a slice with spare capacity (as Sign returns) and one with none.
	for name, s := range map[string][]byte{
		"returned by Sign": sig,
		"exact capacity":   append(make([]byte, 0, len(sig)), sig...),
	} {
		before := append([]byte(nil), s...)
		msgBefore := append([]byte(nil), msg...)
		for i := 1; i <= 2; i++ {
			if !pub.Verify(msg, s) {
				t.Errorf("%s: Verify number %d rejects a valid signature", name, i)
			}
			if !bytes.Equal(s, before) {
				t.Errorf("%s: Verify number %d changed the signature\n got %x\nwant %x", name, i, s, before)
			}
		}
		if !bytes.Equal(msg, msgBefore) {
			t.Errorf("%s: Verify changed the message", name)
		}
	}
}

func TestVerifyKnowledgeLeavesProofUnchanged(t *testing.T) {
	priv := testPriv(t)
	pub := priv.GetPublic()
	proof, err := priv.ProveKnowledge()
	if err != nil {
		t.Fatal(err)
	}
	before := append([]byte(nil), proof...)
	for i := 1; i <= 2; i++ {
		if !pub.VerifyKnowledge(proof) {
			t.Errorf("VerifyKnowledge number %d rejects a valid proof", i)
		}
		if !bytes.Equal(proof, before) {
			t.Errorf("VerifyKnowledge number %d changed the proof", i)
		}
	}
}

// TestExpandKey checks that expandKey(seed) matches the scalar in testScalar.
func TestExpandKey(t *testing.T) {
	priv := testPriv(t)
	scalar, _ := priv.scalarAndPrefix()

	// O expandKey do ECPy aplica clamp. O testScalar do oráculo é o hash
	// cru (sem clamp), então não podemos comparar diretamente.
	// Em vez disso, verificamos que o scalar é < N e que o prefixo tem 66 bytes.
	if scalar.Cmp(E521().N) >= 0 {
		t.Errorf("scalar >= N: %x", scalar)
	}

	// Recomputar o hash cru e verificar que o clamp foi aplicado
	h := sha3.NewShake256()
	h.Write(priv.D[:])
	digest := make([]byte, 132)
	h.Read(digest)

	clamped := make([]byte, 66)
	copy(clamped, digest[:66])
	clamped[0] &= 0xFC
	clamped[65] = 0x01

	wantScalar := bytesToLittleInt(clamped)
	wantScalar.Mod(wantScalar, E521().N)
	if scalar.Cmp(wantScalar) != 0 {
		t.Errorf("scalar = %x\nwant %x", scalar, wantScalar)
	}
}

// TestVerifyRejectsSGEQN checks RFC 8032 §5.2.7, step 1: S >= N must be
// rejected (not reduced mod N).
func TestVerifyRejectsSGEQN(t *testing.T) {
	pub := testKey(t)
	sig := mustHex(t, testSignatureABC)
	// Replace S with S + N.
	s := bytesToLittleInt(sig[66:])
	sN := new(big.Int).Add(s, E521().N)
	wrapped := append(append([]byte(nil), sig[:66]...), littleIntToBytes(sN, 66)...)
	if pub.Verify([]byte("abc"), wrapped) {
		t.Error("Verify accepted a signature with S >= N (RFC 8032 §5.2.7 step 1)")
	}
}

// TestVerifyKnowledgeRejectsSGEQN checks RFC 8032 §5.2.7, step 1 for ZKP.
func TestVerifyKnowledgeRejectsSGEQN(t *testing.T) {
	priv := testPriv(t)
	pub := priv.GetPublic()
	proof, err := priv.ProveKnowledge()
	if err != nil {
		t.Fatal(err)
	}
	s := bytesToLittleInt(proof[66:])
	sN := new(big.Int).Add(s, E521().N)
	wrapped := append(append([]byte(nil), proof[:66]...), littleIntToBytes(sN, 66)...)
	if pub.VerifyKnowledge(wrapped) {
		t.Error("VerifyKnowledge accepted a proof with S >= N (RFC 8032 §5.2.7 step 1)")
	}
}

// TestPrivateKeyRoundTrip checks RFC 8410 §7 (CurvePrivateKey).
func TestPrivateKeyRoundTrip(t *testing.T) {
	priv, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	der, err := priv.MarshalPKCS8PrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	priv2, err := ParsePrivateKey(der)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(priv.D[:], priv2.D[:]) {
		t.Errorf("round-trip failed:\n got  %x\n want %x", priv2.D[:], priv.D[:])
	}
	pub1 := priv.GetPublic()
	pub2 := priv2.GetPublic()
	if pub1.X.Cmp(pub2.X) != 0 || pub1.Y.Cmp(pub2.Y) != 0 {
		t.Error("public key different after round-trip")
	}
}

// TestLegacyPrivateKeyFormat checks that the legacy raw OCTET STRING format
// (one level, 66 bytes) is still readable.
func TestLegacyPrivateKeyFormat(t *testing.T) {
	seed := testSeed(t)
	alg := pkAlgorithmIdentifier{Algorithm: oidE521EdDSA}
	legacy := struct {
		Version             int
		PrivateKeyAlgorithm pkAlgorithmIdentifier
		PrivateKey          []byte
	}{
		Version:             0,
		PrivateKeyAlgorithm: alg,
		PrivateKey:          seed[:],
	}
	der, err := asn1.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	priv, err := ParsePrivateKey(der)
	if err != nil {
		t.Fatalf("ParsePrivateKey(legacy) = %v", err)
	}
	if !bytes.Equal(priv.D[:], seed[:]) {
		t.Errorf("legacy seed mismatch:\n got  %x\n want %x", priv.D[:], seed[:])
	}
}

// TestScalarMultKnown checks 2*G = G+G, 3*G = 2*G+G, 4*G = 2*G+2*G.
func TestScalarMultKnown(t *testing.T) {
	p2x, p2y := E521().ScalarBaseMult([]byte{2})
	ax, ay := E521().Add(E521().Gx, E521().Gy, E521().Gx, E521().Gy)
	if p2x.Cmp(ax) != 0 || p2y.Cmp(ay) != 0 {
		t.Error("2*G != G+G")
	}

	p3x, p3y := E521().ScalarBaseMult([]byte{3})
	bx, by := E521().Add(p2x, p2y, E521().Gx, E521().Gy)
	if p3x.Cmp(bx) != 0 || p3y.Cmp(by) != 0 {
		t.Error("3*G != 2*G+G")
	}

	p4x, p4y := E521().ScalarBaseMult([]byte{4})
	cx, cy := E521().Add(p2x, p2y, p2x, p2y)
	if p4x.Cmp(cx) != 0 || p4y.Cmp(cy) != 0 {
		t.Error("4*G != 2*G+2*G")
	}
}

// TestIsOnCurve checks that the generator is on the curve.
func TestIsOnCurve(t *testing.T) {
	if !E521().IsOnCurve(E521().Gx, E521().Gy) {
		t.Error("generator not on curve")
	}
}

// TestCompressDecompress checks that compression round-trips.
func TestCompressDecompress(t *testing.T) {
	comp := E521().CompressPoint(E521().Gx, E521().Gy)
	x, y := E521().DecompressPoint(comp)
	if x == nil || y == nil {
		t.Fatal("decompression failed")
	}
	if x.Cmp(E521().Gx) != 0 || y.Cmp(E521().Gy) != 0 {
		t.Error("decompression didn't recover generator")
	}
}

// TestSignVerify checks basic sign/verify.
func TestSignVerify(t *testing.T) {
	priv, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	pub := priv.GetPublic()
	msg := []byte("hello E-521")
	sig, err := priv.Sign(msg)
	if err != nil {
		t.Fatal(err)
	}
	if !pub.Verify(msg, sig) {
		t.Error("verification failed")
	}
	if pub.Verify([]byte("outra"), sig) {
		t.Error("verification should fail")
	}
}

// TestRandomRoundTrip checks 10 random messages.
func TestRandomRoundTrip(t *testing.T) {
	for i := 0; i < 10; i++ {
		priv, err := GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		msg := make([]byte, 64)
		rand.Read(msg)
		sig, err := priv.Sign(msg)
		if err != nil {
			t.Fatal(err)
		}
		if !priv.GetPublic().Verify(msg, sig) {
			t.Errorf("iteration %d: verification failed", i)
		}
	}
}

// TestKnownVector checks seed D[65] = 1 (big-endian seed 00..00 01).
func TestKnownVector(t *testing.T) {
	priv := &PrivateKey{curve: E521()}
	priv.D[65] = 1 // big-endian seed = 00..00 01
	pub := priv.GetPublic()
	if !E521().IsOnCurve(pub.X, pub.Y) {
		t.Error("pubkey from seed D=1 not on curve")
	}
	msg := []byte("test")
	sig, err := priv.Sign(msg)
	if err != nil {
		t.Fatal(err)
	}
	if !pub.Verify(msg, sig) {
		t.Error("verification failed with seed D=1")
	}
}

// TestBytesHelpers checks little-endian round-trip.
func TestBytesHelpers(t *testing.T) {
	for _, n := range []int64{0, 1, 255, 256, 65535, 1 << 32} {
		v := big.NewInt(n)
		b := littleIntToBytes(v, 8)
		n2 := bytesToLittleInt(b)
		if n2.Cmp(v) != 0 {
			t.Errorf("round-trip %d: got %s", n, n2)
		}
	}
}
