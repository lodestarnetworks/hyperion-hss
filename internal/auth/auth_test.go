package auth

import (
	"bytes"
	"crypto/sha3"
	"encoding/hex"
	"testing"
)

func h(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func eq(t *testing.T, name string, got, want []byte) {
	t.Helper()
	if !bytes.Equal(got, want) {
		t.Errorf("%s = %x, want %x", name, got, want)
	}
}

// TS 35.207/35.208 Test Set 1.
func TestMilenageTestSet1(t *testing.T) {
	k, randV := h("465b5ce8b199b49faa5f0a2ee238a6bc"), h("23553cbe9637a89d218ae64dae47bf35")
	sqn, amf := h("ff9bb4d0b607"), h("b9b9")
	opc, err := ComputeOPc(k, h("cdc202d5123e20f62b6d676ac72cb318"))
	if err != nil {
		t.Fatal(err)
	}
	eq(t, "OPc", opc, h("cd63cb71954a9f4e48a5994e37a02baf"))
	m, _ := NewMilenage(k, opc, true)
	eq(t, "f1", m.F1(randV, sqn, amf), h("4a9ffac354dfafb3"))
	eq(t, "f1*", m.F1Star(randV, sqn, amf), h("01cfaf9ec4e871e9"))
	res, ck, ik, ak := m.F2345(randV)
	eq(t, "f2", res, h("a54211d5e3ba50bf"))
	eq(t, "f3", ck, h("b40ba9a3c58b2a05bbf0d987b21bf8cb"))
	eq(t, "f4", ik, h("f769bcd751044604127672711c6d3441"))
	eq(t, "f5", ak, h("aa689c648370"))
	eq(t, "f5*", m.F5Star(randV), h("451e8beca43b"))
}

// Explicit default constants and bit-granular rotation reproduce test set 1;
// non-default constants change every output.
func TestMilenageConstants(t *testing.T) {
	k, randV, sqn, amf := h("465b5ce8b199b49faa5f0a2ee238a6bc"), h("23553cbe9637a89d218ae64dae47bf35"), h("ff9bb4d0b607"), h("b9b9")
	opc := h("cd63cb71954a9f4e48a5994e37a02baf")
	def := DefaultMilenageConstants
	m, err := NewMilenageWithConstants(k, opc, true, &def)
	if err != nil {
		t.Fatal(err)
	}
	eq(t, "f1", m.F1(randV, sqn, amf), h("4a9ffac354dfafb3"))
	eq(t, "f5*", m.F5Star(randV), h("451e8beca43b"))
	custom := def
	custom.R = [5]int{63, 3, 29, 70, 101}
	custom.C[1] = "0123456789abcdef0123456789abcdef"
	mc, _ := NewMilenageWithConstants(k, opc, true, &custom)
	if bytes.Equal(mc.F1(randV, sqn, amf), m.F1(randV, sqn, amf)) {
		t.Fatal("custom constants did not change f1")
	}
	var x [16]byte
	x[0] = 0x80
	if y := rot(x, 1); y[15] != 0x01 {
		t.Fatalf("rot by 1 bit = %x", y)
	}
}

// Keccak-f[1600] cross-checked through a SHA3-256 sponge against the stdlib.
func TestKeccakMatchesSHA3(t *testing.T) {
	for _, msg := range [][]byte{nil, []byte("abc"), bytes.Repeat([]byte{0xa3}, 135)} {
		var st [200]byte
		block := append([]byte(nil), msg...)
		block = append(block, 0x06)
		for len(block) < 136 {
			block = append(block, 0)
		}
		block[135] |= 0x80
		for i := 0; i < 136; i++ {
			st[i] ^= block[i]
		}
		keccakF1600Bytes(&st)
		want := sha3.Sum256(msg)
		eq(t, "sha3-256", st[:32], want[:])
	}
}

type tuakCase struct {
	name, k, rand, sqn, amf, top, topc string
	p                                  TuakParams
	f1, f1s, f2, f3, f4, f5, f5s       string
}

// TS 35.232 test sets (f1/f1* from clause 6, f2-f5* from clause 7).
var tuakCases = []tuakCase{
	{name: "set1-f1", k: "abababababababababababababababab", rand: "42424242424242424242424242424242",
		sqn: "111111111111", amf: "ffff", top: "5555555555555555555555555555555555555555555555555555555555555555",
		topc: "bd04d9530e87513c5d837ac2ad954623a8e2330c115305a73eb45d1f40cccbff",
		p:    TuakParams{MACLen: 8, RESLen: 4, CKLen: 16, IKLen: 16, Iterations: 1},
		f1:   "f9a54e6aeaa8618d", f1s: "e94b4dc6c7297df3",
		f2: "657acd64", f3: "d71a1e5c6caffe986a26f783e5c78be1", f4: "be849fa2564f869aecee6f62d4337e72",
		f5: "719f1e9b9054", f5s: "e7af6b3d0e38"},
	{name: "set2-f2345", k: "fffefdfcfbfaf9f8f7f6f5f4f3f2f1f0efeeedecebeae9e8e7e6e5e4e3e2e1e0",
		rand: "0123456789abcdef0123456789abcdef", sqn: "0123456789ab", amf: "abcd",
		top:  "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
		topc: "305425427e18c503c8a4b294ea72c95d0c36c6c6b29d0c65de5974d5977f8524",
		p:    TuakParams{MACLen: 16, RESLen: 8, CKLen: 16, IKLen: 16, Iterations: 1},
		f2:   "e9d749dc4eea0035", f3: "a4cb6f6529ab17f8337f27baa8234d47", f4: "2274155ccf4199d5e2abcbf621907f90",
		f5: "480a9345cc1e", f5s: "f84eb338848c"},
	{name: "set6-256bit-2iter", k: "1574ca56881d05c189c82880f789c9cd4244955f4426aa2b69c29f15770e5aa5",
		rand: "c570aac68cde651fb1e3088322498bef", sqn: "c89bb71f3a41", amf: "297d",
		top:  "e59f6eb10ea406813f4991b0b9e02f181edf4c7e17b480f66d34da35ee88c95e",
		topc: "b04a66f26c62fcd6c82de22a179ab65506ecf47f56245cd149966cfa9cec7a51",
		p:    TuakParams{MACLen: 32, RESLen: 32, CKLen: 32, IKLen: 32, Iterations: 2},
		f1:   "90d2289ed1ca1c3dbc2247bb480d431ac71d2e4a7677f6e997cfddb0cbad88b7",
		f1s:  "427355dbac30e825063aba61b556e87583abac638e3ab01c4c884ad9d458dc2f",
		f2:   "d67e6e64590d22eecba7324afa4af4460c93f01b24506d6e12047d789a94c867",
		f3:   "ede57edfc57cdffe1aae75066a1b7479bbc3837438e88d37a801cccc9f972b89",
		f4:   "48ed9299126e5057402fe01f9201cf25249f9c5c0ed2afcf084755daff1d3999",
		f5:   "6aae8d18c448", f5s: "8c5f33b61f4e"},
}

func TestTuakVectors(t *testing.T) {
	for _, c := range tuakCases {
		t.Run(c.name, func(t *testing.T) {
			tk, err := NewTuak(h(c.k), h(c.top), false, c.p)
			if err != nil {
				t.Fatal(err)
			}
			eq(t, "TOPc", tk.TOPc(), h(c.topc))
			if c.f1 != "" {
				eq(t, "f1", tk.F1(h(c.rand), h(c.sqn), h(c.amf)), h(c.f1))
				eq(t, "f1*", tk.F1Star(h(c.rand), h(c.sqn), h(c.amf)), h(c.f1s))
			}
			res, ck, ik, ak := tk.F2345(h(c.rand))
			eq(t, "f2", res, h(c.f2))
			eq(t, "f3", ck, h(c.f3))
			eq(t, "f4", ik, h(c.f4))
			eq(t, "f5", ak, h(c.f5))
			eq(t, "f5*", tk.F5Star(h(c.rand)), h(c.f5s))
		})
	}
}

// KDF outputs cross-checked against an independent Python hmac/hashlib run.
func TestKDFs(t *testing.T) {
	ck, ik := h("b40ba9a3c58b2a05bbf0d987b21bf8cb"), h("f769bcd751044604127672711c6d3441")
	sx := []byte{0xff ^ 0xaa, 0x9b ^ 0x68, 0xb4 ^ 0x9c, 0xd0 ^ 0x64, 0xb6 ^ 0x83, 0x07 ^ 0x70}
	plmn, _ := EncodePLMN("001", "01")
	eq(t, "plmn", plmn, h("00f110"))
	eq(t, "KASME", KASME(ck, ik, plmn, sx), h("48579af8781c742d5120e6ed8ccac13193f38c53ab7aa69396f49ca6e1b0562d"))
	ckp, ikp := CKIKPrime(ck, ik, "WLAN", sx)
	eq(t, "CK'||IK'", append(ckp, ikp...), h("f3b667d53efe3370358f5d13b32418561043a90c77fdac888b4be721dbff247f"))
	eq(t, "KAUSF", KAUSF(ck, ik, "5G:mnc001.mcc001.3gppnetwork.org", sx), h("474698caf02cc715db2ec0726510cfee6caa5bb1a649cb01224f2e23af94de1b"))
}

func TestPLMNRoundTrip(t *testing.T) {
	for _, c := range [][2]string{{"001", "01"}, {"234", "15"}, {"310", "260"}, {"999", "070"}} {
		b, err := EncodePLMN(c[0], c[1])
		if err != nil {
			t.Fatal(err)
		}
		mcc, mnc, err := DecodePLMN(b)
		if err != nil || mcc != c[0] || mnc != c[1] {
			t.Errorf("round trip %v -> %x -> %s/%s (%v)", c, b, mcc, mnc, err)
		}
	}
}

func TestResyncRoundTrip(t *testing.T) {
	k, opc := h("465b5ce8b199b49faa5f0a2ee238a6bc"), h("cd63cb71954a9f4e48a5994e37a02baf")
	m, _ := NewMilenage(k, opc, true)
	randV := NewRAND()
	sqnMS := uint64(0x0000000a1b20)
	// USIM side: AUTS = (SQN_MS xor AK*) || MAC-S with AMF* = 0.
	akS := m.F5Star(randV)
	sq := SQNBytes(sqnMS)
	auts := make([]byte, 14)
	for i := 0; i < 6; i++ {
		auts[i] = sq[i] ^ akS[i]
	}
	copy(auts[6:], m.F1Star(randV, sq, []byte{0, 0}))
	got, err := Resync(m, randV, auts)
	if err != nil || got != sqnMS {
		t.Fatalf("Resync = %x, %v; want %x", got, err, sqnMS)
	}
	auts[13] ^= 1
	if _, err := Resync(m, randV, auts); err != ErrMACFailure {
		t.Fatalf("tampered AUTS: err = %v", err)
	}
}

func TestSQNArithmetic(t *testing.T) {
	s := NextSQN(0, 3, 5)
	if s != 1<<5|3 {
		t.Fatalf("first SQN = %x", s)
	}
	s = NextSQN(s, 7, 5)
	if s>>5 != 2 || s&31 != 7 {
		t.Fatalf("second SQN = %x", s)
	}
}

func TestXORAndConversions(t *testing.T) {
	x, _ := NewXOR(h("000102030405060708090a0b0c0d0e0f"))
	randV := h("00000000000000000000000000000000")
	res, ck, ik, ak := x.F2345(randV)
	eq(t, "res", res, h("000102030405060708090a0b0c0d0e0f"))
	eq(t, "ck", ck, h("0102030405060708090a0b0c0d0e0f00"))
	eq(t, "ik", ik, h("02030405060708090a0b0c0d0e0f0001"))
	eq(t, "ak", ak, h("030405060708"))
	eq(t, "c2", C2(res), []byte{0x00 ^ 0x04 ^ 0x08 ^ 0x0c, 0x01 ^ 0x05 ^ 0x09 ^ 0x0d, 0x02 ^ 0x06 ^ 0x0a ^ 0x0e, 0x03 ^ 0x07 ^ 0x0b ^ 0x0f})
	if len(C3(ck, ik)) != 8 {
		t.Fatal("c3 length")
	}
}

func TestSUCIRoundTrip(t *testing.T) {
	for _, scheme := range []int{SchemeProfileA, SchemeProfileB} {
		raw := h("c53c22208b61860b06c62e5406a7b330c2b577aa5558981510d128247d38bd1d")
		k, err := NewHomeNetworkKey(1, scheme, raw)
		if err != nil {
			t.Fatal(err)
		}
		out, err := ConcealForTest(scheme, k.PublicKey(), "0123456789")
		if err != nil {
			t.Fatal(err)
		}
		msin, err := k.Deconceal(out)
		if err != nil || msin != "0123456789" {
			t.Fatalf("scheme %d: msin=%q err=%v", scheme, msin, err)
		}
		out[len(out)-1] ^= 1
		if _, err := k.Deconceal(out); err != ErrSUCIMAC {
			t.Fatalf("scheme %d: tamper err=%v", scheme, err)
		}
	}
}

// The TS 33.501 Annex C.4.3 profile A home network key pair.
func TestSUCIProfileAPublicKey(t *testing.T) {
	k, _ := NewHomeNetworkKey(1, SchemeProfileA, h("c53c22208b61860b06c62e5406a7b330c2b577aa5558981510d128247d38bd1d"))
	eq(t, "hn pub", k.PublicKey(), h("5a8d38864820197c3394b92613b20b91633cbd897119273bf8e4a6f4eec0a650"))
}
