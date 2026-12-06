package auth

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"strings"
)

// SUCI protection schemes (TS 33.501 Annex C).
const (
	SchemeNull     = 0
	SchemeProfileA = 1 // X25519
	SchemeProfileB = 2 // secp256r1
)

// HomeNetworkKey is a home network private key used to de-conceal SUCIs.
type HomeNetworkKey struct {
	ID     int
	Scheme int
	priv   *ecdh.PrivateKey
}

// NewHomeNetworkKey parses a raw private key for profile A (32-byte X25519
// scalar) or profile B (32-byte P-256 scalar).
func NewHomeNetworkKey(id, scheme int, raw []byte) (*HomeNetworkKey, error) {
	var curve ecdh.Curve
	switch scheme {
	case SchemeProfileA:
		curve = ecdh.X25519()
	case SchemeProfileB:
		curve = ecdh.P256()
	default:
		return nil, fmt.Errorf("auth: unsupported SUCI protection scheme %d", scheme)
	}
	k, err := curve.NewPrivateKey(raw)
	if err != nil {
		return nil, err
	}
	return &HomeNetworkKey{ID: id, Scheme: scheme, priv: k}, nil
}

// PublicKey returns the key to provision on USIMs (profile B compressed).
func (k *HomeNetworkKey) PublicKey() []byte {
	pub := k.priv.PublicKey().Bytes()
	if k.Scheme == SchemeProfileB {
		x, y := new(big.Int).SetBytes(pub[1:33]), new(big.Int).SetBytes(pub[33:])
		return elliptic.MarshalCompressed(elliptic.P256(), x, y)
	}
	return pub
}

func x963KDF(z, sharedInfo []byte, n int) []byte {
	var out []byte
	for c := uint32(1); len(out) < n; c++ {
		h := sha256.New()
		h.Write(z)
		_ = binary.Write(h, binary.BigEndian, c)
		h.Write(sharedInfo)
		out = h.Sum(out)
	}
	return out[:n]
}

// ErrSUCIMAC is returned when the SUCI MAC tag does not verify.
var ErrSUCIMAC = errors.New("auth: SUCI MAC verification failed")

// Deconceal recovers the MSIN digits from an ECIES scheme output.
func (k *HomeNetworkKey) Deconceal(out []byte) (string, error) {
	ephLen := 32
	if k.Scheme == SchemeProfileB {
		ephLen = 33
		if len(out) > 0 && out[0] == 0x04 {
			ephLen = 65
		}
	}
	if len(out) < ephLen+1+8 {
		return "", errors.New("auth: SUCI scheme output too short")
	}
	eph, ct, tag := out[:ephLen], out[ephLen:len(out)-8], out[len(out)-8:]
	var pub *ecdh.PublicKey
	var err error
	if k.Scheme == SchemeProfileB && ephLen == 33 {
		x, y := elliptic.UnmarshalCompressed(elliptic.P256(), eph)
		if x == nil {
			return "", errors.New("auth: invalid compressed ephemeral key")
		}
		u := make([]byte, 65)
		u[0] = 4
		x.FillBytes(u[1:33])
		y.FillBytes(u[33:])
		pub, err = ecdh.P256().NewPublicKey(u)
	} else {
		pub, err = k.priv.Curve().NewPublicKey(eph)
	}
	if err != nil {
		return "", err
	}
	z, err := k.priv.ECDH(pub)
	if err != nil {
		return "", err
	}
	km := x963KDF(z, eph, 64)
	mac := hmac.New(sha256.New, km[32:64])
	mac.Write(ct)
	if !hmac.Equal(mac.Sum(nil)[:8], tag) {
		return "", ErrSUCIMAC
	}
	block, _ := aes.NewCipher(km[:16])
	pt := make([]byte, len(ct))
	cipher.NewCTR(block, km[16:32]).XORKeyStream(pt, ct)
	return decodeBCD(pt), nil
}

// ConcealForTest performs the UE side of profile A/B (used in tests and the
// operator tools page to validate provisioned keys).
func ConcealForTest(scheme int, hnPub []byte, msin string) ([]byte, error) {
	var curve ecdh.Curve
	switch scheme {
	case SchemeProfileA:
		curve = ecdh.X25519()
	case SchemeProfileB:
		curve = ecdh.P256()
		if len(hnPub) == 33 {
			x, y := elliptic.UnmarshalCompressed(elliptic.P256(), hnPub)
			if x == nil {
				return nil, errors.New("auth: invalid home network key")
			}
			u := make([]byte, 65)
			u[0] = 4
			x.FillBytes(u[1:33])
			y.FillBytes(u[33:])
			hnPub = u
		}
	default:
		return nil, fmt.Errorf("auth: unsupported scheme %d", scheme)
	}
	hn, err := curve.NewPublicKey(hnPub)
	if err != nil {
		return nil, err
	}
	eph, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	z, err := eph.ECDH(hn)
	if err != nil {
		return nil, err
	}
	ephPub := eph.PublicKey().Bytes()
	if scheme == SchemeProfileB {
		x, y := new(big.Int).SetBytes(ephPub[1:33]), new(big.Int).SetBytes(ephPub[33:])
		ephPub = elliptic.MarshalCompressed(elliptic.P256(), x, y)
	}
	km := x963KDF(z, ephPub, 64)
	pt := encodeBCD(msin)
	ct := make([]byte, len(pt))
	block, _ := aes.NewCipher(km[:16])
	cipher.NewCTR(block, km[16:32]).XORKeyStream(ct, pt)
	mac := hmac.New(sha256.New, km[32:64])
	mac.Write(ct)
	return append(append(ephPub, ct...), mac.Sum(nil)[:8]...), nil
}

func encodeBCD(digits string) []byte {
	out := make([]byte, (len(digits)+1)/2)
	for i := range out {
		lo := digits[2*i] - '0'
		hi := byte(0xf)
		if 2*i+1 < len(digits) {
			hi = digits[2*i+1] - '0'
		}
		out[i] = hi<<4 | lo
	}
	return out
}

func decodeBCD(b []byte) string {
	var sb strings.Builder
	for _, c := range b {
		for _, d := range []byte{c & 0xf, c >> 4} {
			if d > 9 {
				return sb.String()
			}
			sb.WriteByte('0' + d)
		}
	}
	return sb.String()
}

// SUCI is a parsed subscription concealed identifier (TS 23.003 §28.7.3).
type SUCI struct {
	SUPIType         int
	MCC, MNC         string
	RoutingIndicator string
	Scheme           int
	HNKeyID          int
	SchemeOutput     []byte
	NullSchemeMSIN   string
}

// ParseSUCI parses "suci-0-<mcc>-<mnc>-<ri>-<scheme>-<keyid>-<output>".
func ParseSUCI(s string) (*SUCI, error) {
	parts := strings.Split(s, "-")
	if len(parts) != 8 || parts[0] != "suci" {
		return nil, fmt.Errorf("auth: malformed SUCI %q", s)
	}
	var out SUCI
	if _, err := fmt.Sscanf(parts[1]+" "+parts[5]+" "+parts[6], "%d %d %d", &out.SUPIType, &out.Scheme, &out.HNKeyID); err != nil {
		return nil, fmt.Errorf("auth: malformed SUCI %q: %w", s, err)
	}
	out.MCC, out.MNC, out.RoutingIndicator = parts[2], parts[3], parts[4]
	if out.Scheme == SchemeNull {
		out.NullSchemeMSIN = parts[7]
		return &out, nil
	}
	b, err := hex.DecodeString(parts[7])
	if err != nil {
		return nil, fmt.Errorf("auth: SUCI scheme output is not hex: %w", err)
	}
	out.SchemeOutput = b
	return &out, nil
}
