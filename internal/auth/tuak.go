package auth

import (
	"encoding/binary"
	"fmt"
	"math/bits"
)

// TuakParams selects the TUAK output lengths (in bytes) and the number of
// Keccak iterations. Current 3GPP releases require MAC = 8, RES in 4..16 and
// CK = IK = 16; 32-byte variants are supported for future use.
type TuakParams struct {
	MACLen     int `json:"mac_len"`
	RESLen     int `json:"res_len"`
	CKLen      int `json:"ck_len"`
	IKLen      int `json:"ik_len"`
	Iterations int `json:"keccak_iterations"`
}

// DefaultTuakParams are the lengths used by EPS/UMTS USIMs.
var DefaultTuakParams = TuakParams{MACLen: 8, RESLen: 8, CKLen: 16, IKLen: 16, Iterations: 1}

// Tuak implements TS 35.231 (Keccak-f[1600] based).
type Tuak struct {
	k    []byte
	topc [32]byte
	p    TuakParams
}

var tuakAlgoName = []byte("TUAK1.0")

// NewTuak creates a TUAK instance. top is TOPc when isTOPc is true,
// otherwise TOP from which TOPc is derived. K may be 128 or 256 bits.
func NewTuak(k, top []byte, isTOPc bool, p TuakParams) (*Tuak, error) {
	if len(k) != 16 && len(k) != 32 {
		return nil, fmt.Errorf("%w: TUAK K must be 128 or 256 bits", ErrKeyLength)
	}
	if len(top) != 32 {
		return nil, fmt.Errorf("%w: TUAK TOP/TOPc must be 256 bits", ErrKeyLength)
	}
	if p == (TuakParams{}) {
		p = DefaultTuakParams
	}
	switch {
	case p.MACLen != 8 && p.MACLen != 16 && p.MACLen != 32:
		return nil, fmt.Errorf("auth: invalid TUAK MAC length %d", p.MACLen)
	case p.RESLen != 4 && p.RESLen != 8 && p.RESLen != 16 && p.RESLen != 32:
		return nil, fmt.Errorf("auth: invalid TUAK RES length %d", p.RESLen)
	case p.CKLen != 16 && p.CKLen != 32, p.IKLen != 16 && p.IKLen != 32:
		return nil, fmt.Errorf("auth: invalid TUAK CK/IK length")
	}
	if p.Iterations < 1 {
		p.Iterations = 1
	}
	t := &Tuak{k: append([]byte(nil), k...), p: p}
	if isTOPc {
		copy(t.topc[:], top)
	} else {
		var st [200]byte
		push(st[:], top, 0)
		st[32] = byte(len(k) >> 5)
		push(st[:], tuakAlgoName, 33)
		push(st[:], k, 64)
		st[96], st[135] = 0x1f, 0x80
		for i := 0; i < p.Iterations; i++ {
			keccakF1600Bytes(&st)
		}
		copy(t.topc[:], pull(st[:], 32, 0))
	}
	return t, nil
}

// TOPc returns the derived or supplied TOPc.
func (t *Tuak) TOPc() []byte { return append([]byte(nil), t.topc[:]...) }

// push stores data byte-reversed at offset loc (TS 35.231 Annex D PUSH_DATA).
func push(st, data []byte, loc int) {
	n := len(data)
	for i := 0; i < n; i++ {
		st[loc+i] = data[n-1-i]
	}
}

// pull extracts n bytes byte-reversed from offset loc (PULL_DATA).
func pull(st []byte, n, loc int) []byte {
	out := make([]byte, n)
	for i := 0; i < n; i++ {
		out[n-1-i] = st[loc+i]
	}
	return out
}

func (t *Tuak) main(instance byte, rand, amf, sqn []byte) [200]byte {
	var st [200]byte
	push(st[:], t.topc[:], 0)
	st[32] = instance
	push(st[:], tuakAlgoName, 33)
	push(st[:], rand, 40)
	if amf != nil {
		push(st[:], amf, 56)
	}
	if sqn != nil {
		push(st[:], sqn, 58)
	}
	push(st[:], t.k, 64)
	st[96], st[135] = 0x1f, 0x80
	for i := 0; i < t.p.Iterations; i++ {
		keccakF1600Bytes(&st)
	}
	return st
}

func (t *Tuak) keyBit() byte { return byte(len(t.k) >> 5) }

// F1 returns MAC-A.
func (t *Tuak) F1(rand, sqn, amf []byte) []byte {
	st := t.main(t.keyBit()|byte(t.p.MACLen), rand, amf, sqn)
	return pull(st[:], t.p.MACLen, 0)
}

// F1Star returns MAC-S.
func (t *Tuak) F1Star(rand, sqn, amf []byte) []byte {
	st := t.main(t.keyBit()|byte(t.p.MACLen)|0x80, rand, amf, sqn)
	return pull(st[:], t.p.MACLen, 0)
}

// F2345 returns RES, CK, IK and AK.
func (t *Tuak) F2345(rand []byte) (res, ck, ik, ak []byte) {
	inst := t.keyBit() | byte((t.p.IKLen>>4)&0x02) | byte((t.p.CKLen>>3)&0x04) | byte(t.p.RESLen&0x38) | 0x40
	st := t.main(inst, rand, nil, nil)
	return pull(st[:], t.p.RESLen, 0), pull(st[:], t.p.CKLen, 32), pull(st[:], t.p.IKLen, 64), pull(st[:], 6, 96)
}

// F5Star returns AK*.
func (t *Tuak) F5Star(rand []byte) []byte {
	st := t.main(t.keyBit()|0xc0, rand, nil, nil)
	return pull(st[:], 6, 96)
}

var keccakRC = [24]uint64{
	0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000,
	0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
	0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
	0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
	0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
	0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
}

var keccakRotc = [24]int{1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44}
var keccakPiln = [24]int{10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1}

// keccakF1600 applies the 24-round Keccak-f[1600] permutation.
func keccakF1600(st *[25]uint64) {
	var bc [5]uint64
	for round := 0; round < 24; round++ {
		for i := 0; i < 5; i++ {
			bc[i] = st[i] ^ st[i+5] ^ st[i+10] ^ st[i+15] ^ st[i+20]
		}
		for i := 0; i < 5; i++ {
			t := bc[(i+4)%5] ^ bits.RotateLeft64(bc[(i+1)%5], 1)
			for j := 0; j < 25; j += 5 {
				st[j+i] ^= t
			}
		}
		t := st[1]
		for i := 0; i < 24; i++ {
			j := keccakPiln[i]
			bc[0] = st[j]
			st[j] = bits.RotateLeft64(t, keccakRotc[i])
			t = bc[0]
		}
		for j := 0; j < 25; j += 5 {
			for i := 0; i < 5; i++ {
				bc[i] = st[j+i]
			}
			for i := 0; i < 5; i++ {
				st[j+i] ^= ^bc[(i+1)%5] & bc[(i+2)%5]
			}
		}
		st[0] ^= keccakRC[round]
	}
}

// keccakF1600Bytes permutes a 200-byte state using little-endian lanes.
func keccakF1600Bytes(b *[200]byte) {
	var st [25]uint64
	for i := range st {
		st[i] = binary.LittleEndian.Uint64(b[i*8:])
	}
	keccakF1600(&st)
	for i := range st {
		binary.LittleEndian.PutUint64(b[i*8:], st[i])
	}
}
