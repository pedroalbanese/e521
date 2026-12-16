package e521

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"testing"
)

func TestE521Params(t *testing.T) {
	if scalarIsZero(curveN) == 1 {
		t.Fatal("N nulo")
	}
	nBytes := littleIntToBytes(curveN, 66)
	for i, j := 0, len(nBytes)-1; i < j; i, j = i+1, j-1 {
		nBytes[i], nBytes[j] = nBytes[j], nBytes[i]
	}
	fmt.Printf("N = %x\n", nBytes)
}

func TestE521OnCurve(t *testing.T) {
	if !E521.IsOnCurve(Generator.X, Generator.Y) {
		t.Error("gerador não está na curva")
	}
}

func TestE521GenerateKey(t *testing.T) {
	priv, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	pub := priv.GetPublic()
	if !E521.IsOnCurve(pub.X, pub.Y) {
		t.Error("chave pública não está na curva")
	}
}

func TestE521ScalarBaseMult(t *testing.T) {
	p1 := E521.ScalarBaseMult([]byte{1})
	if p1.X.Equal(Generator.X) != 1 || p1.Y.Equal(Generator.Y) != 1 {
		t.Error("1*G != G")
	}
	p2 := E521.ScalarBaseMult([]byte{2})
	pAdd := E521.Add(Generator, Generator)
	if p2.X.Equal(pAdd.X) != 1 || p2.Y.Equal(pAdd.Y) != 1 {
		t.Error("2*G != G+G")
	}
}

func TestE521CompressDecompress(t *testing.T) {
	comp := E521.CompressPoint(Generator.X, Generator.Y)
	x, y, err := E521.DecompressPoint(comp)
	if err != nil {
		t.Fatal(err)
	}
	if x.Equal(Generator.X) != 1 || y.Equal(Generator.Y) != 1 {
		t.Error("descompressão não recuperou o gerador")
	}
}

func TestE521SignVerify(t *testing.T) {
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
		t.Error("verificação falhou")
	}
	if pub.Verify([]byte("outra"), sig) {
		t.Error("verificação deveria falhar")
	}
}

func TestE521RandomRoundTrip(t *testing.T) {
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
			t.Errorf("iteração %d: verificação falhou", i)
		}
	}
}

func TestE521KnownVector(t *testing.T) {
	priv := &PrivateKey{curve: E521}
	priv.D[65] = 1
	pub := priv.GetPublic()
	if !E521.IsOnCurve(pub.X, pub.Y) {
		t.Error("chave pública derivada da seed D=1 não está na curva")
	}
	msg := []byte("test")
	sig, err := priv.Sign(msg)
	if err != nil {
		t.Fatal(err)
	}
	if !pub.Verify(msg, sig) {
		t.Error("verificação falhou com seed D=1")
	}
}

func TestE521BytesHelpers(t *testing.T) {
	for _, n := range []int64{0, 1, 255, 256, 65535, 1 << 32} {
		var scalar Scalar
		scalar[0] = uint64(n)
		b := littleIntToBytes(scalar, 8)
		n2 := scalarFromLittleEndian(b)
		if scalarToUint64(n2) != uint64(n) {
			t.Errorf("round-trip %d: got %d", n, scalarToUint64(n2))
		}
	}
}

func TestE521HexVector(t *testing.T) {
	dHex := "010000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	d, err := hex.DecodeString(dHex)
	if err != nil {
		t.Fatal(err)
	}
	priv := &PrivateKey{curve: E521}
	copy(priv.D[:], d)
	pub := priv.GetPublic()
	if !E521.IsOnCurve(pub.X, pub.Y) {
		t.Error("chave pública não está na curva")
	}
}

func TestE521ScalarMultKnown(t *testing.T) {
	// 2*G = G + G
	p2 := E521.ScalarBaseMult([]byte{2})
	pAdd := E521.Add(Generator, Generator)
	if p2.X.Equal(pAdd.X) != 1 || p2.Y.Equal(pAdd.Y) != 1 {
		t.Error("2*G != G+G")
	}

	// 3*G = 2*G + G
	p3 := E521.ScalarBaseMult([]byte{3})
	p2plusG := E521.Add(p2, Generator)
	if p3.X.Equal(p2plusG.X) != 1 || p3.Y.Equal(p2plusG.Y) != 1 {
		t.Error("3*G != 2*G+G")
	}

	// 4*G = 2*G + 2*G
	p4 := E521.ScalarBaseMult([]byte{4})
	p2plus2 := E521.Add(p2, p2)
	if p4.X.Equal(p2plus2.X) != 1 || p4.Y.Equal(p2plus2.Y) != 1 {
		t.Error("4*G != 2*G+2*G")
	}
}

func TestE521VerifyFromE521(t *testing.T) {
	// Vetor do e521.go (oráculo independente)
	pubHex := "b18f0469893c33dfd716f5f1260787447181107032e1e50a668c04b9c189f9cf7265719dfe9a5a47b8250ec56df0389fd5e2ea68444236f2b15bd77c8745fa45b600"
	sigHex := "13ce0b331a7c0da181e3bbc15441036443b131b1218746540353ef3587490991513883fb510e73d0040a3de9213d9fb72dbfcc15c2b3a72983a4568f8c665494c201c4d217ed95562eebd83e422bbe6d80cca45a6a629577550b679bea4c9ef27c62024647e586df2c77b43a85d83a7a21925915d0907ffd3b5bcb39ccd22cfc73061900"
	msg := []byte("abc")

	pubBytes, _ := hex.DecodeString(pubHex)
	sigBytes, _ := hex.DecodeString(sigHex)

	// Decompress public key (formato: y little-endian + sign bit no MSB do último byte)
	x, y, err := E521.DecompressPoint(pubBytes)
	if err != nil {
		t.Fatalf("DecompressPoint(pub): %v", err)
	}
	pub := &PublicKey{X: x, Y: y}

	if !pub.Verify(msg, sigBytes) {
		t.Error("Verify rejects a valid signature from the e521 oracle")
	}
}
