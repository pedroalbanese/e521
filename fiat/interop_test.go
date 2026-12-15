package e521fiat

import (
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"os"
	"testing"
)

const (
	// Assinatura produzida por:
	//   edgetk -pkey sign -algorithm ed521 -key ../Private.pem ../test.txt
	// sobre "Portability, Compatibility, Interoperability\n"
	edgetkSigHex = "16a25625e11bfa0871197a1ca2af917847f7a7af364e8a718ff6cde4a25e9aef3df966af1f04539ad8e4d53770152e426fd47efa82dc3fb940b11ebd5acee8bed181f8e0d27b08bf151c82a529dc437bc5d3a30ced895219ca73804817d14832475fff4d373f985e6f9422793b98806059ee325894dd14338096e51c5f7b1b5b4e3b2300"

	// Chave pública comprimida (66 bytes) extraída de:
	//   edgetk -pkey text -key ../Public.pem
	edgetkPubHex = "3332f2f1e89f3b9699c576cd9d2d7e9b2422d9a414f18ae20d83e4c43022d9baa3b935cf517b888efac72dd1ee3609707fabc339e31579378ccf98173f182f61b780"

	edgetkMsg = "Portability, Compatibility, Interoperability\n"
)

// TestInteropEdgetkVerify verifica que o e521fiat.Verify aceita a assinatura
// produzida pelo edgetk (implementação big.Int independente), usando a chave
// pública comprimida extraída do Public.pem.
func TestInteropEdgetkVerify(t *testing.T) {
	pubBytes, err := hex.DecodeString(edgetkPubHex)
	if err != nil {
		t.Fatalf("decode pub: %v", err)
	}
	pubX, pubY, err := E521.DecompressPoint(pubBytes)
	if err != nil {
		t.Fatalf("decompress pub: %v", err)
	}
	pub := &PublicKey{X: pubX, Y: pubY}

	if !E521.IsOnCurve(pub.X, pub.Y) {
		t.Fatal("chave pública do edgetk não está na curva")
	}

	sig, err := hex.DecodeString(edgetkSigHex)
	if err != nil {
		t.Fatalf("decode sig: %v", err)
	}
	if len(sig) != 132 {
		t.Fatalf("sig length = %d, want 132", len(sig))
	}

	if !pub.Verify([]byte(edgetkMsg), sig) {
		t.Error("e521fiat.Verify rejeitou a assinatura do edgetk")
	}

	if pub.Verify([]byte("outra mensagem"), sig) {
		t.Error("e521fiat.Verify aceitou assinatura sobre mensagem errada")
	}
}

// certificateASN1 representa a estrutura ASN.1 externa de um certificado X.509.
// Usamos asn1.RawValue para preservar os bytes originais do TBS (que é o que
// a assinatura cobre) e asn1.BitString para a assinatura.
//
// Não usamos crypto/x509 porque ele não reconhece o OID Ed521
// (1.3.6.1.4.1.44588.2.1) e falha com "unknown public key algorithm".
type certificateASN1 struct {
	TBSCertificate     asn1.RawValue
	SignatureAlgorithm asn1.RawValue
	SignatureValue     asn1.BitString
}

// extractTBSAndSignature extrai os bytes do TBSCertificate e da assinatura
// de um certificado X.509 DER, sem usar crypto/x509.
//
// Retorna:
//   - tbs: bytes exatos do TBSCertificate (o que a assinatura cobre),
//     incluindo o cabeçalho da SEQUENCE
//   - sig: bytes da assinatura (R||S, 132 bytes para Ed521)
func extractTBSAndSignature(t *testing.T, certDER []byte) (tbs []byte, sig []byte) {
	t.Helper()

	var cert certificateASN1
	if _, err := asn1.Unmarshal(certDER, &cert); err != nil {
		t.Fatalf("unmarshal certificate: %v", err)
	}

	// FullBytes contém os bytes exatos do TBSCertificate, incluindo o
	// cabeçalho da SEQUENCE. É isso que a assinatura cobre.
	tbs = cert.TBSCertificate.FullBytes

	// BitString.Bytes contém os bytes da assinatura sem o byte de
	// "unused bits" do BIT STRING. Para Ed521, devem ser 132 bytes (R||S).
	sig = cert.SignatureValue.Bytes

	return tbs, sig
}

// Certificado ICP-Brasil v7 (autoassinado)
const (
	icpBrasilV7PubHex = "9b6afd5a1935f195728dd2f2e28d15bd7c00610f78430235b00f128eaf77f07eb1ceba7ce0904cc4e5f890401dc7b22315ed83c128f63986dc1884aceec0b0e02c01"
)

// TestICPBrasilV7SelfSignature verifica a assinatura autoassinada do
// certificado raiz ICP-Brasil v7 usando Ed521, sem usar crypto/x509.
func TestICPBrasilV7SelfSignature(t *testing.T) {
	// Carrega o certificado
	certPEM, err := os.ReadFile("../testdata/ICP-Brasilv7.crt")
	if err != nil {
		t.Fatalf("read cert: %v", err)
	}
	block, _ := pem.Decode(certPEM)
	if block == nil {
		t.Fatal("no PEM block in certificate")
	}

	// Extrai TBS e assinatura via ASN.1 (sem crypto/x509)
	tbs, sig := extractTBSAndSignature(t, block.Bytes)

	t.Logf("TBS length: %d bytes", len(tbs))
	t.Logf("Signature length: %d bytes", len(sig))

	if len(sig) != 132 {
		t.Fatalf("sig length = %d, want 132", len(sig))
	}

	// Carrega a chave pública (formato comprimido)
	pubBytes, err := hex.DecodeString(icpBrasilV7PubHex)
	if err != nil {
		t.Fatalf("decode pub: %v", err)
	}
	pubX, pubY, err := E521.DecompressPoint(pubBytes)
	if err != nil {
		t.Fatalf("decompress pub: %v", err)
	}
	pub := &PublicKey{X: pubX, Y: pubY}

	if !E521.IsOnCurve(pub.X, pub.Y) {
		t.Fatal("chave pública do certificado não está na curva")
	}

	// Tenta verificar com a assinatura como está (little-endian)
	if pub.Verify(tbs, sig) {
		t.Log("assinatura válida (little-endian)")
		return
	}

	// Tenta big-endian: inverte cada metade de 66 bytes
	be := make([]byte, 132)
	for i := 0; i < 66; i++ {
		be[i] = sig[65-i]
		be[66+i] = sig[66+65-i]
	}
	if pub.Verify(tbs, be) {
		t.Log("assinatura válida (big-endian)")
		return
	}

	t.Error("assinatura autoassinada do certificado ICP-Brasil v7 é inválida")
}
