package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
)

// XOR implements the TS 34.108 §8.1.2 test algorithm used by test USIMs.
type XOR struct{ k [16]byte }

// NewXOR creates an XOR test-algorithm instance.
func NewXOR(k []byte) (*XOR, error) {
	if len(k) != 16 {
		return nil, fmt.Errorf("%w: XOR requires a 128-bit K", ErrKeyLength)
	}
	x := &XOR{}
	copy(x.k[:], k)
	return x, nil
}

func (x *XOR) xdout(rand []byte) (o [16]byte) {
	for i := range o {
		o[i] = x.k[i] ^ rand[i]
	}
	return o
}

// F1 returns XMAC = XDOUT[0..63] xor (SQN || AMF).
func (x *XOR) F1(rand, sqn, amf []byte) []byte {
	xd := x.xdout(rand)
	mac := make([]byte, 8)
	cd := append(append([]byte(nil), sqn[:6]...), amf[:2]...)
	for i := range mac {
		mac[i] = xd[i] ^ cd[i]
	}
	return mac
}

// F1Star uses the same construction as F1 (the caller supplies AMF* = 0).
func (x *XOR) F1Star(rand, sqn, amf []byte) []byte { return x.F1(rand, sqn, amf) }

// F2345 returns RES = XDOUT, CK = XDOUT<<<8, IK = XDOUT<<<16, AK = XDOUT[24..71].
func (x *XOR) F2345(rand []byte) (res, ck, ik, ak []byte) {
	xd := x.xdout(rand)
	res = append([]byte(nil), xd[:]...)
	ck = append(append([]byte(nil), xd[1:]...), xd[0])
	ik = append(append([]byte(nil), xd[2:]...), xd[:2]...)
	ak = append([]byte(nil), xd[3:9]...)
	return
}

// F5Star equals F5 for the test algorithm.
func (x *XOR) F5Star(rand []byte) []byte {
	_, _, _, ak := x.F2345(rand)
	return ak
}

// KDF is the generic 3GPP key derivation function (TS 33.220 Annex B.2):
// HMAC-SHA-256(key, FC || P0 || L0 || ... || Pn || Ln).
func KDF(key []byte, fc byte, params ...[]byte) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte{fc})
	for _, p := range params {
		h.Write(p)
		h.Write([]byte{byte(len(p) >> 8), byte(len(p))})
	}
	return h.Sum(nil)
}

func concat(a, b []byte) []byte { return append(append(make([]byte, 0, len(a)+len(b)), a...), b...) }

// KASME derives the EPS master key (TS 33.401 Annex A.2).
func KASME(ck, ik, plmn, sqnXorAK []byte) []byte {
	return KDF(concat(ck, ik), 0x10, plmn, sqnXorAK)
}

// CKIKPrime derives CK' and IK' for EAP-AKA' (TS 33.402 Annex A.2, RFC 9048).
func CKIKPrime(ck, ik []byte, networkName string, sqnXorAK []byte) (ckp, ikp []byte) {
	k := KDF(concat(ck, ik), 0x20, []byte(networkName), sqnXorAK)
	return k[:16], k[16:]
}

// KAUSF derives the 5G AUSF key for 5G-AKA (TS 33.501 Annex A.2).
func KAUSF(ck, ik []byte, servingNetworkName string, sqnXorAK []byte) []byte {
	return KDF(concat(ck, ik), 0x6A, []byte(servingNetworkName), sqnXorAK)
}

// XRESStar derives RES*/XRES* (TS 33.501 Annex A.4): the 128 least
// significant bits of the KDF output.
func XRESStar(ck, ik []byte, servingNetworkName string, randV, xres []byte) []byte {
	k := KDF(concat(ck, ik), 0x6B, []byte(servingNetworkName), randV, xres)
	return k[16:]
}

// HXRESStar computes HXRES* = SHA-256(RAND || XRES*)[16:32] (TS 33.501 Annex A.5).
func HXRESStar(randV, xresStar []byte) []byte {
	s := sha256.Sum256(concat(randV, xresStar))
	return s[16:]
}

// KSEAF derives the SEAF anchor key from KAUSF (TS 33.501 Annex A.6).
func KSEAF(kausf []byte, servingNetworkName string) []byte {
	return KDF(kausf, 0x6C, []byte(servingNetworkName))
}

// C2 converts a UMTS XRES to a GSM SRES (TS 33.102 §6.8.2.3).
func C2(xres []byte) []byte {
	var x [16]byte
	copy(x[:], xres)
	s := make([]byte, 4)
	for i := range s {
		s[i] = x[i] ^ x[i+4] ^ x[i+8] ^ x[i+12]
	}
	return s
}

// C3 converts CK/IK to a GSM Kc (TS 33.102 §6.8.2.3).
func C3(ck, ik []byte) []byte {
	kc := make([]byte, 8)
	for i := range kc {
		kc[i] = ck[i] ^ ck[i+8] ^ ik[i] ^ ik[i+8]
	}
	return kc
}

// Quintuplet is a UMTS authentication vector plus derivation material.
type Quintuplet struct {
	RAND     []byte
	XRES     []byte
	AUTN     []byte
	CK       []byte
	IK       []byte
	AK       []byte
	SQN      uint64
	SQNxorAK []byte
}

// SQNBytes encodes a 48-bit sequence number.
func SQNBytes(sqn uint64) []byte {
	return []byte{byte(sqn >> 40), byte(sqn >> 32), byte(sqn >> 24), byte(sqn >> 16), byte(sqn >> 8), byte(sqn)}
}

// SQNFromBytes decodes a 48-bit sequence number.
func SQNFromBytes(b []byte) uint64 {
	var v uint64
	for _, c := range b[:6] {
		v = v<<8 | uint64(c)
	}
	return v
}

// NewRAND returns 128 random bits from the system CSPRNG.
func NewRAND() []byte {
	r := make([]byte, 16)
	if _, err := rand.Read(r); err != nil {
		panic(err)
	}
	return r
}

// Generate builds a quintuplet for the given RAND, SQN and AMF.
func Generate(alg Algorithm, randV []byte, sqn uint64, amf [2]byte) Quintuplet {
	sq := SQNBytes(sqn)
	mac := alg.F1(randV, sq, amf[:])
	res, ck, ik, ak := alg.F2345(randV)
	autn := make([]byte, 16)
	sx := make([]byte, 6)
	for i := 0; i < 6; i++ {
		sx[i] = sq[i] ^ ak[i]
	}
	copy(autn, sx)
	copy(autn[6:], amf[:])
	copy(autn[8:], mac[:8])
	return Quintuplet{RAND: randV, XRES: res, AUTN: autn, CK: ck, IK: ik, AK: ak, SQN: sqn, SQNxorAK: sx}
}

// AMF separation bit (TS 33.401 §6.1.1): bit 0 (MSB) of AMF.
const AMFSeparationBit = 0x80

// WithSeparationBit returns amf with the separation bit set or cleared.
func WithSeparationBit(amf [2]byte, set bool) [2]byte {
	if set {
		amf[0] |= AMFSeparationBit
	} else {
		amf[0] &^= AMFSeparationBit
	}
	return amf
}

// ErrMACFailure reports an AUTS whose MAC-S does not verify.
var ErrMACFailure = errors.New("auth: AUTS MAC-S verification failed")

// Resync recovers SQN_MS from AUTS (TS 33.102 §6.3.5) and verifies MAC-S
// computed with the dummy AMF* = 0x0000.
func Resync(alg Algorithm, randV, auts []byte) (uint64, error) {
	if len(randV) != 16 || len(auts) != 14 {
		return 0, fmt.Errorf("auth: invalid RAND/AUTS length %d/%d", len(randV), len(auts))
	}
	akStar := alg.F5Star(randV)
	sqnMS := make([]byte, 6)
	for i := range sqnMS {
		sqnMS[i] = auts[i] ^ akStar[i]
	}
	macS := alg.F1Star(randV, sqnMS, []byte{0, 0})
	if !hmac.Equal(macS[:8], auts[6:14]) {
		return 0, ErrMACFailure
	}
	return SQNFromBytes(sqnMS), nil
}

// NextSQN advances SEQ and applies the array index IND (TS 33.102 Annex C.3).
func NextSQN(current uint64, ind uint32, indBits uint) uint64 {
	mask := uint64(1)<<indBits - 1
	seq := (current >> indBits) + 1
	return ((seq << indBits) | (uint64(ind) & mask)) & 0xffffffffffff
}

// EncodePLMN encodes MCC/MNC in the 3-octet TBCD form used by
// Visited-PLMN-Id and the KASME derivation (TS 24.008 §10.5.1.3).
func EncodePLMN(mcc, mnc string) ([]byte, error) {
	if len(mcc) != 3 || (len(mnc) != 2 && len(mnc) != 3) {
		return nil, fmt.Errorf("auth: invalid PLMN %s/%s", mcc, mnc)
	}
	d := func(c byte) byte { return c - '0' }
	for _, c := range mcc + mnc {
		if c < '0' || c > '9' {
			return nil, fmt.Errorf("auth: invalid PLMN digit %q", c)
		}
	}
	mnc3 := byte(0xf)
	if len(mnc) == 3 {
		mnc3 = d(mnc[2])
	}
	return []byte{d(mcc[1])<<4 | d(mcc[0]), mnc3<<4 | d(mcc[2]), d(mnc[1])<<4 | d(mnc[0])}, nil
}

// DecodePLMN decodes a 3-octet TBCD PLMN identity into MCC and MNC.
func DecodePLMN(b []byte) (mcc, mnc string, err error) {
	if len(b) != 3 {
		return "", "", fmt.Errorf("auth: PLMN must be 3 octets, got %d", len(b))
	}
	dig := func(v byte) byte { return '0' + v }
	mccB := []byte{dig(b[0] & 0xf), dig(b[0] >> 4), dig(b[1] & 0xf)}
	mncB := []byte{dig(b[2] & 0xf), dig(b[2] >> 4)}
	if b[1]>>4 != 0xf {
		mncB = append(mncB, dig(b[1]>>4))
	}
	for _, c := range append(mccB, mncB...) {
		if c < '0' || c > '9' {
			return "", "", fmt.Errorf("auth: invalid TBCD PLMN %x", b)
		}
	}
	return string(mccB), string(mncB), nil
}
