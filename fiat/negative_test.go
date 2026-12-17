// SPDX-License-Identifier: ISC

package e521

import (
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"testing"
)

// Verify must refuse each signature of testdata/ed521-negative.json, as the
// math/big package does (see negative_test.go in the root folder); each vector
// names the rule it breaks.
type negativeVectors struct {
	Signatures []struct {
		Name      string `json:"name"`
		Public    string `json:"public"`
		Message   string `json:"message"`
		Signature string `json:"signature"`
		Rule      string `json:"rule"`
	} `json:"signatures"`
	Keys []struct {
		Name   string `json:"name"`
		Public string `json:"public"`
		Rule   string `json:"rule"`
	} `json:"keys"`
}

func negativeHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func readNegative(t *testing.T) negativeVectors {
	t.Helper()
	raw, err := os.ReadFile("../testdata/ed521-negative.json")
	if err != nil {
		t.Fatal(err)
	}
	var v negativeVectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Signatures) == 0 || len(v.Keys) == 0 {
		t.Fatal("no vectors")
	}
	return v
}

func TestVerifyRejectsOracleNegativeVectors(t *testing.T) {
	for _, c := range readNegative(t).Signatures {
		x, y, err := E521.DecompressPoint(negativeHex(t, c.Public))
		if err != nil {
			t.Errorf("%s: the public key does not decompress: %v", c.Name, err)
			continue
		}
		pub := &PublicKey{X: x, Y: y}
		if pub.Verify(negativeHex(t, c.Message), negativeHex(t, c.Signature)) {
			t.Errorf("%s: Verify accepts it (%s)", c.Name, c.Rule)
		}
	}
}

func TestDecompressPointRejectsOracleNegativeKeys(t *testing.T) {
	for _, c := range readNegative(t).Keys {
		if _, _, err := E521.DecompressPoint(negativeHex(t, c.Public)); err == nil {
			t.Errorf("%s: DecompressPoint accepts it (%s)", c.Name, c.Rule)
		}
	}
}

// plusN returns the 132 bytes R || S with S + N in the place of S: the same
// value modulo N, so only the range check can refuse it.
func plusN(t *testing.T, rs []byte) []byte {
	t.Helper()
	reverse := func(b []byte) []byte {
		out := make([]byte, len(b))
		for i := range b {
			out[len(b)-1-i] = b[i]
		}
		return out
	}
	n := new(big.Int).SetBytes(reverse(littleIntToBytes(curveN, 66)))
	s := new(big.Int).SetBytes(reverse(rs[66:]))
	s.Add(s, n)
	return append(append([]byte{}, rs[:66]...), reverse(s.FillBytes(make([]byte, 66)))...)
}

func TestVerifyRejectsSPlusN(t *testing.T) {
	priv, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	pub := priv.GetPublic()
	msg := []byte("Test message for digital signature")
	sig, err := priv.Sign(msg)
	if err != nil {
		t.Fatal(err)
	}
	if !pub.Verify(msg, sig) {
		t.Fatal("control: Verify rejects the signature Sign made")
	}
	if pub.Verify(msg, plusN(t, sig)) {
		t.Error("Verify accepts S + N (RFC 8032 5.2.7, step 1)")
	}

	proof, err := priv.ProveKnowledge()
	if err != nil {
		t.Fatal(err)
	}
	if !pub.VerifyKnowledge(proof) {
		t.Fatal("control: VerifyKnowledge rejects the proof ProveKnowledge made")
	}
	if pub.VerifyKnowledge(plusN(t, proof)) {
		t.Error("VerifyKnowledge accepts s + N")
	}
}
