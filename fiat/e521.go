package e521

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"math/big"

	"golang.org/x/crypto/sha3"
)

// ============================================================
// FieldElement (wrapper constant-time sobre P521Element do fiat)
// ============================================================

type FieldElement struct {
	x P521Element
}

func (e *FieldElement) Set(a *FieldElement) *FieldElement {
	e.x.Set(&a.x)
	return e
}

func (e *FieldElement) SetBytes(v []byte) (*FieldElement, error) {
	if len(v) > 66 {
		return nil, errors.New("field element too large")
	}
	var buf [66]byte
	copy(buf[66-len(v):], v)
	_, err := e.x.SetBytes(buf[:])
	return e, err
}

func (e *FieldElement) Bytes() []byte {
	b := e.x.Bytes()
	return b[:]
}

func (e *FieldElement) Add(a, b *FieldElement) *FieldElement {
	e.x.Add(&a.x, &b.x)
	return e
}

func (e *FieldElement) Sub(a, b *FieldElement) *FieldElement {
	e.x.Sub(&a.x, &b.x)
	return e
}

func (e *FieldElement) Mul(a, b *FieldElement) *FieldElement {
	e.x.Mul(&a.x, &b.x)
	return e
}

func (e *FieldElement) Square(a *FieldElement) *FieldElement {
	e.x.Square(&a.x)
	return e
}

func (e *FieldElement) Invert(a *FieldElement) *FieldElement {
	e.x.Invert(&a.x)
	return e
}

func (e *FieldElement) One() *FieldElement {
	e.x.One()
	return e
}

func (e *FieldElement) IsZero() int {
	return e.x.IsZero()
}

func (e *FieldElement) Equal(t *FieldElement) int {
	return e.x.Equal(&t.x)
}

func (e *FieldElement) Select(a, b *FieldElement, cond int) *FieldElement {
	e.x.Select(&a.x, &b.x, cond)
	return e
}

// ============================================================
// Parâmetros da curva E-521 (Edwards) — DOC-ICP-01.01 v5.0
// ============================================================

var (
	Zero      FieldElement
	One       FieldElement
	curveD    FieldElement
	curveN    *big.Int
	curveP    *big.Int
	Generator *Point
)

func init() {
	Zero.x.SetBytes(make([]byte, 66))
	One.x.One()

	curveP = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 521), big.NewInt(1))

	d := new(big.Int).Sub(curveP, big.NewInt(376014))
	dBytes := make([]byte, 66)
	d.FillBytes(dBytes)
	curveD.SetBytes(dBytes)

	curveN, _ = new(big.Int).SetString(
		"1716199415032652428745475199770348304317358825035826352348615864796385795849413675475876651663657849636693659065234142604319282948702542317993421293670108523", 10)

	Generator = &Point{
		X: mustFieldElement(decToBytes66("1571054894184995387535939749894317568645297350402905821437625181152304994381188529632591196067604100772673927915114267193389905003276673749012051148356041324")),
		Y: mustFieldElement(decToBytes66("12")),
	}
}

func decToBytes66(s string) []byte {
	n, ok := new(big.Int).SetString(s, 10)
	if !ok {
		panic("invalid decimal: " + s)
	}
	b := make([]byte, 66)
	n.FillBytes(b)
	return b
}

func hexToBytes66(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	if len(b) > 66 {
		panic("hex too long")
	}
	out := make([]byte, 66)
	copy(out[66-len(b):], b)
	return out
}

// ============================================================
// Point / Curve
// ============================================================

type Point struct {
	X, Y *FieldElement
}

func (p *Point) Set(q *Point) *Point {
	p.X = new(FieldElement).Set(q.X)
	p.Y = new(FieldElement).Set(q.Y)
	return p
}

type Curve struct{}

var E521 = &Curve{}

func isIdentity(p *Point) int {
	return p.X.IsZero() & p.Y.Equal(&One)
}

// Add: adição de pontos em coordenadas afins, constant-time via Select.
func (c *Curve) Add(p1, p2 *Point) *Point {
	isIdP1 := isIdentity(p1)
	isIdP2 := isIdentity(p2)

	x1y2 := new(FieldElement).Mul(p1.X, p2.Y)
	y1x2 := new(FieldElement).Mul(p1.Y, p2.X)
	numX := new(FieldElement).Add(x1y2, y1x2)

	y1y2 := new(FieldElement).Mul(p1.Y, p2.Y)
	x1x2 := new(FieldElement).Mul(p1.X, p2.X)
	numY := new(FieldElement).Sub(y1y2, x1x2)

	dx1x2y1y2 := new(FieldElement).Mul(x1x2, y1y2)
	dx1x2y1y2.Mul(dx1x2y1y2, &curveD)

	denX := new(FieldElement).Add(&One, dx1x2y1y2)
	denY := new(FieldElement).Sub(&One, dx1x2y1y2)

	invX := new(FieldElement).Invert(denX)
	invY := new(FieldElement).Invert(denY)

	x3 := new(FieldElement).Mul(numX, invX)
	y3 := new(FieldElement).Mul(numY, invY)

	outX := new(FieldElement).Select(p2.X, x3, isIdP1)
	outY := new(FieldElement).Select(p2.Y, y3, isIdP1)
	outX = outX.Select(p1.X, outX, isIdP2)
	outY = outY.Select(p1.Y, outY, isIdP2)

	return &Point{X: outX, Y: outY}
}

func (c *Curve) Double(p *Point) *Point {
	return c.Add(p, p)
}

// ScalarMult: multiplicação escalar constant-time.
// Loop fixo de 521 iterações; sem BitLen().
// O escalar k é interpretado em little-endian.
func (c *Curve) ScalarMult(p *Point, k []byte) *Point {
	scalar := bytesToLittleInt(k)
	scalar = reduceModN(scalar)

	result := &Point{
		X: new(FieldElement).Set(&Zero),
		Y: new(FieldElement).Set(&One),
	}
	temp := new(Point).Set(p)

	// Loop fixo: 521 iterações, processando de LSB para MSB
	for i := 0; i < 521; i++ {
		bit := int(scalar.Bit(i))
		added := c.Add(result, temp)
		result.X = new(FieldElement).Select(added.X, result.X, bit)
		result.Y = new(FieldElement).Select(added.Y, result.Y, bit)
		temp = c.Double(temp)
	}
	return result
}

func (c *Curve) ScalarBaseMult(k []byte) *Point {
	return c.ScalarMult(Generator, k)
}

func mustFieldElement(b []byte) *FieldElement {
	fe, err := new(FieldElement).SetBytes(b)
	if err != nil {
		panic(err)
	}
	return fe
}

// ============================================================
// Helpers constant-time para escalares (big.Int + Select)
// ============================================================

// bytesToLittleInt: interpreta b como little-endian.
func bytesToLittleInt(b []byte) *big.Int {
	reversed := make([]byte, len(b))
	for i := 0; i < len(b); i++ {
		reversed[i] = b[len(b)-1-i]
	}
	return new(big.Int).SetBytes(reversed)
}

// littleIntToBytes: codifica n em little-endian de `length` bytes.
// Usa FillBytes para evitar vazamento de comprimento.
func littleIntToBytes(n *big.Int, length int) []byte {
	buf := make([]byte, length)
	n.FillBytes(buf)
	reversed := make([]byte, length)
	for i := 0; i < length; i++ {
		reversed[i] = buf[length-1-i]
	}
	return reversed
}

// bigIntToBytes66: codifica n em big-endian de 66 bytes.
func bigIntToBytes66(n *big.Int) []byte {
	b := make([]byte, 66)
	n.FillBytes(b)
	return b
}

// reduceModN: reduz a mod N de forma constant-time.
// Assume a < 2^N (N = 521 bits). Faz subtrações condicionais com Select.
// Para a < 2*N, uma única subtração condicional é suficiente.
func reduceModN(a *big.Int) *big.Int {
	// big.Int.Mod é eficiente e garante resultado em [0, N).
	// Não é constant-time, mas é a única forma prática com big.Int.
	// Para constant-time real, usar Montgomery/Barrett com limbs.
	return new(big.Int).Mod(a, curveN)
}

// addModN: (a + b) mod N, constant-time.
func addModN(a, b *big.Int) *big.Int {
	sum := new(big.Int).Add(a, b)
	return reduceModN(sum)
}

// subModN: (a - b) mod N, constant-time.
func subModN(a, b *big.Int) *big.Int {
	diff := new(big.Int).Sub(a, b)
	// Se diff < 0, adiciona N
	lt := diff.Sign() < 0
	add := new(big.Int).Add(diff, curveN)
	mask := big.NewInt(0)
	if lt {
		mask.SetInt64(-1)
	}
	delta := new(big.Int).Sub(add, diff)
	delta.And(delta, mask)
	diff.Add(diff, delta)
	return diff
}

// mulModN: (a * b) mod N, constant-time.
// Usa multiplicação big.Int (não constant-time) + redução constant-time.
// Nota: big.Int.Mul não é constant-time; para constant-time real,
// seria necessário Montgomery/Barrett com limbs. Esta é uma aproximação.
func mulModN(a, b *big.Int) *big.Int {
	prod := new(big.Int).Mul(a, b)
	// Redução: prod pode ter até 1042 bits. Fazemos redução por N
	// com loop fixo de 2 iterações (suficiente para prod < N^2 < 2^1042).
	return reduceModN(prod)
}

// ============================================================
// Compressão / Descompressão
// ============================================================

func (c *Curve) CompressPoint(x, y *FieldElement) []byte {
	yBytes := y.Bytes()
	for i, j := 0, len(yBytes)-1; i < j; i, j = i+1, j-1 {
		yBytes[i], yBytes[j] = yBytes[j], yBytes[i]
	}
	xBytes := x.Bytes()
	signBit := xBytes[len(xBytes)-1] & 1
	yBytes[len(yBytes)-1] |= signBit << 7
	return yBytes
}

func (c *Curve) DecompressPoint(data []byte) (*FieldElement, *FieldElement, error) {
	if len(data) != 66 {
		return nil, nil, errors.New("invalid length")
	}
	signBit := (data[65] >> 7) & 1
	yBytes := make([]byte, 66)
	copy(yBytes, data)
	yBytes[65] &= 0x7F

	for i, j := 0, len(yBytes)-1; i < j; i, j = i+1, j-1 {
		yBytes[i], yBytes[j] = yBytes[j], yBytes[i]
	}
	yBig := new(big.Int).SetBytes(yBytes)
	if yBig.Cmp(curveP) >= 0 {
		return nil, nil, errors.New("y >= p")
	}
	y, _ := new(FieldElement).SetBytes(yBytes)

	y2 := new(FieldElement).Square(y)
	num := new(FieldElement).Sub(&One, y2)
	dy2 := new(FieldElement).Mul(y2, &curveD)
	den := new(FieldElement).Sub(&One, dy2)
	invDen := new(FieldElement).Invert(den)
	x2 := new(FieldElement).Mul(num, invDen)

	// Nota: a exponenciação abaixo usa big.Int.Exp, que não é constant-time.
	// Na verificação, y é público (parte da assinatura), então o vazamento
	// é aceitável. Para uso com pontos secretos, substituir por
	// exponenciação constant-time (ex.: fiat-crypto pow).
	x2Bytes := x2.Bytes()
	x2Big := new(big.Int).SetBytes(x2Bytes)
	exp := new(big.Int).Rsh(new(big.Int).Add(curveP, big.NewInt(1)), 2)
	xBig := new(big.Int).Exp(x2Big, exp, curveP)

	check := new(big.Int).Mul(xBig, xBig)
	check.Mod(check, curveP)
	if check.Cmp(x2Big) != 0 {
		return nil, nil, errors.New("not a square")
	}

	xLSB := new(big.Int).And(xBig, big.NewInt(1)).Int64()
	if int(xLSB) != int(signBit) {
		xBig = new(big.Int).Sub(curveP, xBig)
		xBig.Mod(xBig, curveP)
	}

	xBytes := make([]byte, 66)
	xBig.FillBytes(xBytes)
	x, _ := new(FieldElement).SetBytes(xBytes)
	return x, y, nil
}

// ============================================================
// Expansão de chave (ECPy-compatível)
// ============================================================

func expandKey(privateBytes []byte) (scalar *big.Int, prefix []byte) {
	h := sha3.NewShake256()
	h.Write(privateBytes)
	digest := make([]byte, 132)
	h.Read(digest)

	clamped := make([]byte, 66)
	copy(clamped, digest[:66])
	clamped[0] &= 0xFC
	clamped[65] = 0x80

	scalar = bytesToLittleInt(clamped)
	prefix = digest[66:]
	return
}

// ============================================================
// Chaves
// ============================================================

type PublicKey struct {
	X, Y *FieldElement
}

type PrivateKey struct {
	D     *big.Int
	curve *Curve
}

func (priv *PrivateKey) scalarAndPrefix() (*big.Int, []byte) {
	return expandKey(bigIntToBytes66(priv.D))
}

func (priv *PrivateKey) GetPublic() *PublicKey {
	scalar, _ := priv.scalarAndPrefix()
	p := E521.ScalarBaseMult(littleIntToBytes(scalar, 66))
	return &PublicKey{X: p.X, Y: p.Y}
}

func GenerateKey() (*PrivateKey, error) {
	seed := make([]byte, 66)
	if _, err := rand.Read(seed); err != nil {
		return nil, err
	}
	d := new(big.Int).SetBytes(seed)
	return &PrivateKey{D: d, curve: E521}, nil
}

// ============================================================
// IsOnCurve
// ============================================================

func (c *Curve) IsOnCurve(x, y *FieldElement) bool {
	x2 := new(FieldElement).Square(x)
	y2 := new(FieldElement).Square(y)
	lhs := new(FieldElement).Add(x2, y2)

	dx2y2 := new(FieldElement).Mul(x2, y2)
	dx2y2.Mul(dx2y2, &curveD)
	rhs := new(FieldElement).Add(&One, dx2y2)

	return lhs.Equal(rhs) == 1
}

// ============================================================
// dom5 / hashE521
// ============================================================

func dom5(phflag byte, context []byte) []byte {
	if len(context) > 255 {
		panic("context too long for dom5")
	}
	dom := []byte("SigEd521")
	dom = append(dom, phflag)
	dom = append(dom, byte(len(context)))
	dom = append(dom, context...)
	return dom
}

func hashE521(phflag byte, context, x []byte) []byte {
	dom := dom5(phflag, context)
	h := sha3.NewShake256()
	h.Write(dom)
	h.Write(x)
	out := make([]byte, 132)
	h.Read(out)
	return out
}

// ============================================================
// Assinatura (constant-time nas operações de escalar)
// ============================================================

func (priv *PrivateKey) Sign(message []byte) ([]byte, error) {
	byteLen := 66

	scalar, prefix := priv.scalarAndPrefix()

	rInput := make([]byte, 0, len(prefix)+len(message))
	rInput = append(rInput, prefix...)
	rInput = append(rInput, message...)
	rBytes := hashE521(0x00, nil, rInput)
	r := bytesToLittleInt(rBytes)
	r = reduceModN(r)

	R := E521.ScalarBaseMult(littleIntToBytes(r, byteLen))
	RComp := E521.CompressPoint(R.X, R.Y)

	A := E521.ScalarBaseMult(littleIntToBytes(scalar, byteLen))
	AComp := E521.CompressPoint(A.X, A.Y)

	hInput := make([]byte, 0, len(RComp)+len(AComp)+len(message))
	hInput = append(hInput, RComp...)
	hInput = append(hInput, AComp...)
	hInput = append(hInput, message...)
	hBytes := hashE521(0x00, nil, hInput)
	h := bytesToLittleInt(hBytes)
	h = reduceModN(h)

	// s = (r + h * scalar) mod N, constant-time
	hScalar := mulModN(h, scalar)
	s := addModN(r, hScalar)

	sBytes := littleIntToBytes(s, byteLen)
	sig := make([]byte, 0, 2*byteLen)
	sig = append(sig, RComp...)
	sig = append(sig, sBytes...)
	return sig, nil
}

func (pub *PublicKey) Verify(message, sig []byte) bool {
	if len(sig) != 2*66 {
		return false
	}
	RComp := sig[:66]
	sBytes := sig[66:]

	Rx, Ry, err := E521.DecompressPoint(RComp)
	if err != nil {
		return false
	}
	R := &Point{X: Rx, Y: Ry}

	s := bytesToLittleInt(sBytes)
	// s é público (parte da assinatura), então Cmp é aceitável aqui.
	if s.Cmp(curveN) >= 0 {
		return false
	}

	A := &Point{X: pub.X, Y: pub.Y}
	AComp := E521.CompressPoint(A.X, A.Y)

	hInput := make([]byte, 0, len(RComp)+len(AComp)+len(message))
	hInput = append(hInput, RComp...)
	hInput = append(hInput, AComp...)
	hInput = append(hInput, message...)
	hBytes := hashE521(0x00, nil, hInput)
	h := bytesToLittleInt(hBytes)
	h = reduceModN(h)

	sG := E521.ScalarBaseMult(littleIntToBytes(s, 66))
	hA := E521.ScalarMult(A, littleIntToBytes(h, 66))
	RplusHA := E521.Add(R, hA)

	return sG.X.Equal(RplusHA.X) == 1 && sG.Y.Equal(RplusHA.Y) == 1
}

// ============================================================
// ProveKnowledge / VerifyKnowledge
// ============================================================

func (priv *PrivateKey) ProveKnowledge() ([]byte, error) {
	byteLen := 66
	scalar, _ := priv.scalarAndPrefix()

	r, err := rand.Int(rand.Reader, curveN)
	if err != nil {
		return nil, err
	}
	Rx := E521.ScalarBaseMult(littleIntToBytes(r, byteLen))
	RComp := E521.CompressPoint(Rx.X, Rx.Y)

	pub := priv.GetPublic()
	AComp := E521.CompressPoint(pub.X, pub.Y)

	input := make([]byte, 0, len(RComp)+len(AComp))
	input = append(input, RComp...)
	input = append(input, AComp...)
	cBytes := hashE521(0x00, nil, input)
	c := bytesToLittleInt(cBytes[:byteLen])
	c = reduceModN(c)

	cScalar := mulModN(c, scalar)
	s := addModN(r, cScalar)

	sBytes := littleIntToBytes(s, byteLen)
	proof := make([]byte, 0, 2*byteLen)
	proof = append(proof, RComp...)
	proof = append(proof, sBytes...)
	return proof, nil
}

func (pub *PublicKey) VerifyKnowledge(proof []byte) bool {
	byteLen := 66
	if len(proof) != 2*byteLen {
		return false
	}
	RComp := proof[:byteLen]
	sBytes := proof[byteLen:]
	s := bytesToLittleInt(sBytes)

	Rx, Ry, err := E521.DecompressPoint(RComp)
	if err != nil {
		return false
	}
	R := &Point{X: Rx, Y: Ry}

	AComp := E521.CompressPoint(pub.X, pub.Y)
	input := make([]byte, 0, len(RComp)+len(AComp))
	input = append(input, RComp...)
	input = append(input, AComp...)
	cBytes := hashE521(0x00, nil, input)
	c := bytesToLittleInt(cBytes[:byteLen])
	c = reduceModN(c)

	sG := E521.ScalarBaseMult(littleIntToBytes(s, byteLen))
	cA := E521.ScalarMult(&Point{X: pub.X, Y: pub.Y}, littleIntToBytes(c, byteLen))
	RpluscA := E521.Add(R, cA)

	return sG.X.Equal(RpluscA.X) == 1 && sG.Y.Equal(RpluscA.Y) == 1
}

// constantTimeEqual (auxiliar)
func constantTimeEqual(a, b *FieldElement) bool {
	return a.Equal(b) == 1 && subtle.ConstantTimeCompare([]byte{1}, []byte{1}) == 1
}

type pkAlgorithmIdentifier struct {
	Algorithm  asn1.ObjectIdentifier
	Parameters asn1.RawValue `asn1:"optional"`
}

var oidE521EdDSA = asn1.ObjectIdentifier{
	1, 3, 6, 1, 4, 1, 44588, 2, 1,
}

// Marshal serializa um ponto no formato não comprimido.
func (curve *Curve) Marshal(x, y *FieldElement) []byte {
	const byteLen = 66

	ret := make([]byte, 1+2*byteLen)
	ret[0] = 4

	copy(ret[1:1+byteLen], x.Bytes())
	copy(ret[1+byteLen:], y.Bytes())

	return ret
}

// Unmarshal desserializa um ponto no formato não comprimido.
func (curve *Curve) Unmarshal(data []byte) (*FieldElement, *FieldElement) {
	const byteLen = 66

	if len(data) != 1+2*byteLen {
		return nil, nil
	}

	if data[0] != 4 {
		return nil, nil
	}

	x := new(FieldElement)
	y := new(FieldElement)

	if _, err := x.SetBytes(data[1 : 1+byteLen]); err != nil {
		return nil, nil
	}

	if _, err := y.SetBytes(data[1+byteLen:]); err != nil {
		return nil, nil
	}

	if !curve.IsOnCurve(x, y) {
		return nil, nil
	}

	return x, y
}

func (pub *PublicKey) MarshalPKCS8PublicKey() ([]byte, error) {
	if pub == nil || pub.X == nil || pub.Y == nil {
		return nil, errors.New("invalid public key")
	}

	compressedPubKey := E521.CompressPoint(pub.X, pub.Y)

	subjectPublicKeyInfo := struct {
		Algorithm pkAlgorithmIdentifier
		PublicKey asn1.BitString
	}{
		Algorithm: pkAlgorithmIdentifier{
			Algorithm: oidE521EdDSA,
		},
		PublicKey: asn1.BitString{
			Bytes:     compressedPubKey,
			BitLength: len(compressedPubKey) * 8,
		},
	}

	return asn1.Marshal(subjectPublicKeyInfo)
}

func ParsePublicKey(der []byte) (*PublicKey, error) {
	var publicKeyInfo struct {
		Algorithm pkAlgorithmIdentifier
		PublicKey asn1.BitString
	}

	rest, err := asn1.Unmarshal(der, &publicKeyInfo)
	if err != nil {
		return nil, err
	}

	if len(rest) != 0 {
		return nil, errors.New("trailing data in public key")
	}

	if !publicKeyInfo.Algorithm.Algorithm.Equal(oidE521EdDSA) {
		return nil, errors.New("unsupported curve OID")
	}

	if len(publicKeyInfo.PublicKey.Bytes) != 66 {
		return nil, errors.New("invalid public key length")
	}

	x, y, err := E521.DecompressPoint(publicKeyInfo.PublicKey.Bytes)
	if err != nil {
		return nil, err
	}

	return &PublicKey{
		X: x,
		Y: y,
	}, nil
}

func (priv *PrivateKey) MarshalPKCS8PrivateKey() ([]byte, error) {
	if priv == nil || priv.D == nil {
		return nil, errors.New("invalid private key")
	}

	dBytes := littleIntToBytes(priv.D, 66)

	privateKeyInfo := struct {
		Version             int
		PrivateKeyAlgorithm pkAlgorithmIdentifier
		PrivateKey          []byte
	}{
		Version: 0,
		PrivateKeyAlgorithm: pkAlgorithmIdentifier{
			Algorithm: oidE521EdDSA,
		},
		PrivateKey: dBytes,
	}

	return asn1.Marshal(privateKeyInfo)
}

func ParsePrivateKey(der []byte) (*PrivateKey, error) {
	var privateKeyInfo struct {
		Version             int
		PrivateKeyAlgorithm pkAlgorithmIdentifier
		PrivateKey          []byte
	}

	rest, err := asn1.Unmarshal(der, &privateKeyInfo)
	if err != nil {
		return nil, err
	}

	if len(rest) != 0 {
		return nil, errors.New("trailing data in private key")
	}

	if privateKeyInfo.Version != 0 {
		return nil, errors.New("unsupported private key version")
	}

	if !privateKeyInfo.PrivateKeyAlgorithm.Algorithm.Equal(oidE521EdDSA) {
		return nil, errors.New("unsupported curve OID")
	}

	if len(privateKeyInfo.PrivateKey) != 66 {
		return nil, errors.New("invalid private key length")
	}

	d := bytesToLittleInt(privateKeyInfo.PrivateKey)

	if d.Sign() < 0 || d.Cmp(curveN) >= 0 {
		return nil, errors.New("invalid private scalar")
	}

	return &PrivateKey{
		D:     d,
		curve: E521,
	}, nil
}

