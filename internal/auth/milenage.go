// Package auth implements the 3GPP authentication and key agreement
// functions: MILENAGE (TS 35.205/35.206), TUAK (TS 35.231), the TS 34.108
// XOR test algorithm, SQN management (TS 33.102 Annex C), authentication
// vector construction for GERAN, UTRAN, E-UTRAN, IMS, non-3GPP (EAP-AKA')
// and 5G, and the key derivation functions of TS 33.220, 33.401, 33.402 and
// 33.501.
package auth

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/hex"
	"errors"
	"fmt"
)

// Algorithm computes the 3GPP f1, f1*, f2-f5 and f5* functions for one
// subscriber key.
type Algorithm interface {
	// F1 returns MAC-A.
	F1(rand, sqn, amf []byte) []byte
	// F1Star returns MAC-S (used to verify AUTS during re-synchronisation).
	F1Star(rand, sqn, amf []byte) []byte
	// F2345 returns RES, CK, IK and AK.
	F2345(rand []byte) (res, ck, ik, ak []byte)
	// F5Star returns AK* (used to conceal SQN_MS in AUTS).
	F5Star(rand []byte) []byte
}

// MilenageConstants are the operator-selectable rotations (r1-r5, in bits)
// and 128-bit constants (c1-c5, hex) of TS 35.206 §4.1.
type MilenageConstants struct {
	R [5]int    `json:"r"`
	C [5]string `json:"c"`
}

// DefaultMilenageConstants are the values used by TS 35.206 and its test data.
var DefaultMilenageConstants = MilenageConstants{
	R: [5]int{64, 0, 32, 64, 96},
	C: [5]string{
		"00000000000000000000000000000000", "00000000000000000000000000000001",
		"00000000000000000000000000000002", "00000000000000000000000000000004",
		"00000000000000000000000000000008"},
}

// ErrKeyLength reports a key or operator variant of the wrong size.
var ErrKeyLength = errors.New("auth: invalid key length")

// Milenage implements TS 35.206.
type Milenage struct {
	block cipher.Block
	opc   [16]byte
	r     [5]int
	c     [5][16]byte
}

// NewMilenage creates a MILENAGE instance with the standard constants. op is
// OPc when isOPc is true, otherwise OP from which OPc is derived.
func NewMilenage(k, op []byte, isOPc bool) (*Milenage, error) {
	return NewMilenageWithConstants(k, op, isOPc, nil)
}

// NewMilenageWithConstants creates a MILENAGE instance with operator-chosen
// constants; nil selects the TS 35.206 defaults.
func NewMilenageWithConstants(k, op []byte, isOPc bool, mc *MilenageConstants) (*Milenage, error) {
	if len(k) != 16 || len(op) != 16 {
		return nil, fmt.Errorf("%w: MILENAGE requires 128-bit K and OP/OPc", ErrKeyLength)
	}
	if mc == nil {
		mc = &DefaultMilenageConstants
	}
	b, err := aes.NewCipher(k)
	if err != nil {
		return nil, err
	}
	m := &Milenage{block: b}
	for i := 0; i < 5; i++ {
		if mc.R[i] < 0 || mc.R[i] > 127 {
			return nil, fmt.Errorf("auth: MILENAGE r%d must be 0-127", i+1)
		}
		m.r[i] = mc.R[i]
		cb, err := hex.DecodeString(mc.C[i])
		if err != nil || len(cb) != 16 {
			return nil, fmt.Errorf("auth: MILENAGE c%d must be 32 hex characters", i+1)
		}
		copy(m.c[i][:], cb)
	}
	if isOPc {
		copy(m.opc[:], op)
	} else {
		b.Encrypt(m.opc[:], op)
		for i := range m.opc {
			m.opc[i] ^= op[i]
		}
	}
	return m, nil
}

// ComputeOPc derives OPc = E_K(OP) xor OP.
func ComputeOPc(k, op []byte) ([]byte, error) {
	m, err := NewMilenage(k, op, false)
	if err != nil {
		return nil, err
	}
	return m.OPc(), nil
}

// OPc returns the derived or supplied OPc.
func (m *Milenage) OPc() []byte { return append([]byte(nil), m.opc[:]...) }

func (m *Milenage) temp(rand []byte) (t [16]byte) {
	for i := range t {
		t[i] = rand[i] ^ m.opc[i]
	}
	m.block.Encrypt(t[:], t[:])
	return t
}

// rot cyclically rotates a 128-bit value r bits towards the most significant
// bit: y[i] = x[(i + r) mod 128], bit 0 being the MSB (TS 35.206 §4.1).
func rot(x [16]byte, r int) (y [16]byte) {
	byteShift, bitShift := r/8, uint(r%8)
	for j := 0; j < 16; j++ {
		hi := x[(j+byteShift)%16]
		if bitShift == 0 {
			y[j] = hi
			continue
		}
		lo := x[(j+byteShift+1)%16]
		y[j] = hi<<bitShift | lo>>(8-bitShift)
	}
	return y
}

// out computes OUTi = E_K(rot(TEMP xor OPc, ri) xor ci) xor OPc.
func (m *Milenage) out(t [16]byte, i int) (o [16]byte) {
	var x [16]byte
	for j := range x {
		x[j] = t[j] ^ m.opc[j]
	}
	in := rot(x, m.r[i])
	for j := range in {
		in[j] ^= m.c[i][j]
	}
	m.block.Encrypt(o[:], in[:])
	for j := range o {
		o[j] ^= m.opc[j]
	}
	return o
}

func (m *Milenage) f1out(rand, sqn, amf []byte) [16]byte {
	t := m.temp(rand)
	var in1 [16]byte
	copy(in1[0:6], sqn)
	copy(in1[6:8], amf)
	copy(in1[8:14], sqn)
	copy(in1[14:16], amf)
	// OUT1 = E_K(TEMP xor rot(IN1 xor OPc, r1) xor c1) xor OPc.
	var x [16]byte
	for i := range x {
		x[i] = in1[i] ^ m.opc[i]
	}
	r := rot(x, m.r[0])
	var in [16]byte
	for i := range in {
		in[i] = t[i] ^ r[i] ^ m.c[0][i]
	}
	var o [16]byte
	m.block.Encrypt(o[:], in[:])
	for i := range o {
		o[i] ^= m.opc[i]
	}
	return o
}

// F1 returns MAC-A (64 bits).
func (m *Milenage) F1(rand, sqn, amf []byte) []byte {
	o := m.f1out(rand, sqn, amf)
	return append([]byte(nil), o[0:8]...)
}

// F1Star returns MAC-S (64 bits).
func (m *Milenage) F1Star(rand, sqn, amf []byte) []byte {
	o := m.f1out(rand, sqn, amf)
	return append([]byte(nil), o[8:16]...)
}

// F2345 returns RES (64 bits), CK, IK (128 bits) and AK (48 bits).
func (m *Milenage) F2345(rand []byte) (res, ck, ik, ak []byte) {
	t := m.temp(rand)
	o2 := m.out(t, 1)
	o3 := m.out(t, 2)
	o4 := m.out(t, 3)
	return append([]byte(nil), o2[8:16]...), o3[:], o4[:], append([]byte(nil), o2[0:6]...)
}

// F5Star returns AK* (48 bits).
func (m *Milenage) F5Star(rand []byte) []byte {
	t := m.temp(rand)
	o5 := m.out(t, 4)
	return append([]byte(nil), o5[0:6]...)
}
