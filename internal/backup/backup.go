// Package backup writes and restores Hyperion backup bundles (.hbk): every
// provisioning record, serving state, sequence number, metadata and audit
// entry, with subscriber keys (Ki, OPc, SIM administration secrets) opened
// from the source's sealing key so the bundle restores onto an HSS with a
// different master key.
//
// A bundle is a plaintext header line followed by a gzip'ed JSON-lines
// stream encrypted with AES-256-GCM in 64 KiB chunks. Each chunk nonce
// carries a counter and a final-chunk flag, and the header is bound into
// every chunk as associated data, so reordering, truncation, tampering and
// a wrong key are all detected.
package backup

import (
	"bufio"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"lodestarnetworks.co.uk/hyperion/internal/model"
	"lodestarnetworks.co.uk/hyperion/internal/store"
)

const (
	magic        = "HYPERION-BACKUP 1\n"
	hkdfInfo     = "hyperion backup v1"
	pbkdf2Rounds = 600_000
	maxChunk     = 1 << 20
)

// chunkSize is the plaintext size of each encrypted chunk (tests shrink it).
var chunkSize = 64 << 10

// Errors reported while opening a bundle.
var (
	ErrNotBundle = errors.New("backup: not a Hyperion backup bundle")
	ErrWrongKey  = errors.New("backup: the key does not open this bundle")
	ErrCorrupt   = errors.New("backup: bundle is corrupt, truncated or tampered with")
)

// Header is the plaintext bundle header.
type Header struct {
	Format     int       `json:"format"`
	Product    string    `json:"product"`
	Version    string    `json:"version"`
	Site       string    `json:"site"`
	Source     string    `json:"source"` // hyperion | vectorcore
	CreatedAt  time.Time `json:"created_at"`
	KDF        string    `json:"kdf"` // hkdf-sha256 | pbkdf2-sha256
	Salt       string    `json:"salt"`
	Iterations int       `json:"iterations,omitempty"`
	KeyCheck   string    `json:"key_check"`
	Nonce      string    `json:"nonce"`
	Chunk      int       `json:"chunk"`
}

// Trailer closes the encrypted stream with counts and the key digest.
type Trailer struct {
	Counts    map[string]int `json:"counts"`
	KeyDigest string         `json:"key_digest"`
}

// Key opens or seals a bundle: a 32-byte key (the HSS master key or a
// dedicated backup key) through HKDF, or a passphrase through PBKDF2.
type Key struct {
	Material   []byte
	Passphrase bool
}

// Record is one line of the bundle stream.
type Record struct {
	T        string              `json:"t"` // doc | secret | sqn | meta | audit | end
	Kind     string              `json:"kind,omitempty"`
	ID       string              `json:"id,omitempty"`
	Member   string              `json:"member,omitempty"`
	Body     json.RawMessage     `json:"body,omitempty"`
	Secret   *model.Secrets      `json:"secret,omitempty"`
	SQN      uint64              `json:"sqn,omitempty"`
	K        string              `json:"k,omitempty"`
	V        string              `json:"v,omitempty"`
	Audit    *model.AuditEntry   `json:"audit,omitempty"`
	Device   *store.TAC          `json:"device,omitempty"`
	Sighting *store.IMEISighting `json:"sighting,omitempty"`
	Trailer  *Trailer            `json:"trailer,omitempty"`
}

func derive(k Key, h *Header) ([]byte, error) {
	salt, err := hex.DecodeString(h.Salt)
	if err != nil || len(salt) < 16 {
		return nil, ErrNotBundle
	}
	switch h.KDF {
	case "hkdf-sha256":
		if len(k.Material) < 32 {
			return nil, errors.New("backup: key must be at least 32 bytes")
		}
		return hkdf.Key(sha256.New, k.Material, salt, hkdfInfo, 32)
	case "pbkdf2-sha256":
		if len(k.Material) < 12 {
			return nil, errors.New("backup: passphrase must be at least 12 characters")
		}
		return pbkdf2.Key(sha256.New, string(k.Material), salt, h.Iterations, 32)
	}
	return nil, fmt.Errorf("backup: unknown key derivation %q", h.KDF)
}

func keyCheck(key []byte) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte("hyperion backup key check"))
	return hex.EncodeToString(m.Sum(nil)[:8])
}

func chunkNonce(prefix []byte, ctr uint32, last bool) []byte {
	n := make([]byte, 12)
	copy(n, prefix)
	binary.BigEndian.PutUint32(n[7:11], ctr)
	if last {
		n[11] = 1
	}
	return n
}

// --- writing ---------------------------------------------------------------------------

type chunkWriter struct {
	w      io.Writer
	aead   cipher.AEAD
	prefix []byte
	aad    []byte
	ctr    uint32
	buf    []byte
	size   int
	chunks int
}

func (c *chunkWriter) seal(data []byte, last bool) error {
	ct := c.aead.Seal(nil, chunkNonce(c.prefix, c.ctr, last), data, c.aad)
	c.ctr++
	c.chunks++
	var l [4]byte
	binary.BigEndian.PutUint32(l[:], uint32(len(ct)))
	if _, err := c.w.Write(l[:]); err != nil {
		return err
	}
	_, err := c.w.Write(ct)
	return err
}

func (c *chunkWriter) Write(p []byte) (int, error) {
	c.buf = append(c.buf, p...)
	for len(c.buf) > c.size { // keep a remainder so the final chunk is always flagged
		if err := c.seal(c.buf[:c.size], false); err != nil {
			return 0, err
		}
		c.buf = append(c.buf[:0], c.buf[c.size:]...)
	}
	return len(p), nil
}

func (c *chunkWriter) Close() error { return c.seal(c.buf, true) }

// Writer produces a bundle.
type Writer struct {
	cw      *chunkWriter
	gz      *gzip.Writer
	enc     *json.Encoder
	counts  map[string]int
	digest  KeyDigest
	trailer *Trailer
}

// NewWriter writes the header and returns a writer for the records.
func NewWriter(w io.Writer, k Key, h Header) (*Writer, error) {
	salt, prefix := make([]byte, 16), make([]byte, 7)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	if _, err := rand.Read(prefix); err != nil {
		return nil, err
	}
	h.Format, h.Salt, h.Nonce, h.Chunk = 1, hex.EncodeToString(salt), hex.EncodeToString(prefix), chunkSize
	if h.Product == "" {
		h.Product = "Hyperion HSS"
	}
	if h.CreatedAt.IsZero() {
		h.CreatedAt = time.Now().UTC()
	}
	if k.Passphrase {
		h.KDF, h.Iterations = "pbkdf2-sha256", pbkdf2Rounds
	} else {
		h.KDF = "hkdf-sha256"
	}
	key, err := derive(k, &h)
	if err != nil {
		return nil, err
	}
	h.KeyCheck = keyCheck(key)
	line, err := json.Marshal(h)
	if err != nil {
		return nil, err
	}
	if _, err := io.WriteString(w, magic); err != nil {
		return nil, err
	}
	if _, err := w.Write(append(line, '\n')); err != nil {
		return nil, err
	}
	block, _ := aes.NewCipher(key)
	aead, _ := cipher.NewGCM(block)
	aad := sha256.Sum256(line)
	cw := &chunkWriter{w: w, aead: aead, prefix: prefix, aad: aad[:], size: h.Chunk}
	gz, _ := gzip.NewWriterLevel(cw, gzip.BestCompression)
	return &Writer{cw: cw, gz: gz, enc: json.NewEncoder(gz), counts: map[string]int{}}, nil
}

func (w *Writer) put(r *Record, count string) error {
	w.counts[count]++
	return w.enc.Encode(r)
}

// Doc adds a document.
func (w *Writer) Doc(kind, id string, body json.RawMessage) error {
	return w.put(&Record{T: "doc", Kind: kind, ID: id, Body: body}, kind)
}

// Secret adds a subscriber's key material in the clear (inside the encrypted stream).
func (w *Writer) Secret(member string, sec *model.Secrets) error {
	w.digest.Add(sec.IMSI, sec.K, sec.OP)
	return w.put(&Record{T: "secret", ID: sec.IMSI, Member: member, Secret: sec}, "secret")
}

// SQN adds an authentication sequence number.
func (w *Writer) SQN(imsi string, v uint64) error {
	return w.put(&Record{T: "sqn", ID: imsi, SQN: v}, "sqn")
}

// Meta adds a metadata value.
func (w *Writer) Meta(k, v string) error { return w.put(&Record{T: "meta", K: k, V: v}, "meta") }

// Audit adds an audit entry.
func (w *Writer) Audit(e model.AuditEntry) error {
	e.ID = 0
	return w.put(&Record{T: "audit", Audit: &e}, "audit")
}

// Device adds a device database (TAC) entry.
func (w *Writer) Device(t store.TAC) error { return w.put(&Record{T: "tac", Device: &t}, "tac") }

// Sighting adds an IMSI and IMEI pairing.
func (w *Writer) Sighting(x store.IMEISighting) error {
	return w.put(&Record{T: "imei", Sighting: &x}, "imei")
}

// Chunks reports how many encrypted chunks have been written.
func (w *Writer) Chunks() int { return w.cw.chunks }

// Close writes the trailer and the final chunk.
func (w *Writer) Close() (*Trailer, error) {
	t := &Trailer{Counts: w.counts, KeyDigest: w.digest.Sum()}
	if err := w.enc.Encode(&Record{T: "end", Trailer: t}); err != nil {
		return nil, err
	}
	if err := w.gz.Close(); err != nil {
		return nil, err
	}
	return t, w.cw.Close()
}

// --- reading ---------------------------------------------------------------------------

type chunkReader struct {
	r      *bufio.Reader
	aead   cipher.AEAD
	prefix []byte
	aad    []byte
	ctr    uint32
	buf    []byte
	done   bool
	size   int
}

func (c *chunkReader) Read(p []byte) (int, error) {
	for len(c.buf) == 0 {
		if c.done {
			return 0, io.EOF
		}
		var l [4]byte
		if _, err := io.ReadFull(c.r, l[:]); err != nil {
			return 0, ErrCorrupt
		}
		n := binary.BigEndian.Uint32(l[:])
		if n < 16 || int(n) > c.size+16 {
			return 0, ErrCorrupt
		}
		ct := make([]byte, n)
		if _, err := io.ReadFull(c.r, ct); err != nil {
			return 0, ErrCorrupt
		}
		pt, err := c.aead.Open(nil, chunkNonce(c.prefix, c.ctr, false), ct, c.aad)
		if err != nil {
			if pt, err = c.aead.Open(nil, chunkNonce(c.prefix, c.ctr, true), ct, c.aad); err != nil {
				return 0, ErrCorrupt
			}
			c.done = true
			if _, err := c.r.ReadByte(); err != io.EOF {
				return 0, ErrCorrupt // data after the final chunk
			}
		}
		c.ctr++
		c.buf = pt
	}
	n := copy(p, c.buf)
	c.buf = c.buf[n:]
	return n, nil
}

// Reader reads a bundle.
type Reader struct {
	h       Header
	gz      *gzip.Reader
	dec     *json.Decoder
	trailer *Trailer
	counts  map[string]int
	digest  KeyDigest
}

// ReadHeader reads only the plaintext header.
func ReadHeader(r *bufio.Reader) (*Header, []byte, error) {
	m := make([]byte, len(magic))
	if _, err := io.ReadFull(r, m); err != nil || string(m) != magic {
		return nil, nil, ErrNotBundle
	}
	line, err := r.ReadBytes('\n')
	if err != nil {
		return nil, nil, ErrNotBundle
	}
	line = line[:len(line)-1]
	var h Header
	if err := json.Unmarshal(line, &h); err != nil || h.Format != 1 {
		return nil, nil, ErrNotBundle
	}
	return &h, line, nil
}

// Open checks the key and prepares to stream records.
func Open(r io.Reader, k Key) (*Reader, error) {
	br := bufio.NewReaderSize(r, 1<<16)
	h, line, err := ReadHeader(br)
	if err != nil {
		return nil, err
	}
	key, err := derive(k, h)
	if err != nil {
		return nil, err
	}
	if !hmac.Equal([]byte(keyCheck(key)), []byte(h.KeyCheck)) {
		return nil, ErrWrongKey
	}
	prefix, err := hex.DecodeString(h.Nonce)
	if err != nil || len(prefix) != 7 || h.Chunk < 1 || h.Chunk > maxChunk {
		return nil, ErrNotBundle
	}
	block, _ := aes.NewCipher(key)
	aead, _ := cipher.NewGCM(block)
	aad := sha256.Sum256(line)
	gz, err := gzip.NewReader(&chunkReader{r: br, aead: aead, prefix: prefix, aad: aad[:], size: h.Chunk})
	if err != nil {
		return nil, ErrCorrupt
	}
	return &Reader{h: *h, gz: gz, dec: json.NewDecoder(gz), counts: map[string]int{}}, nil
}

// Header returns the bundle header.
func (r *Reader) Header() Header { return r.h }

// Next returns the next record, or io.EOF after a verified trailer.
func (r *Reader) Next() (*Record, error) {
	if r.trailer != nil {
		return nil, io.EOF
	}
	var rec Record
	if err := r.dec.Decode(&rec); err != nil {
		if errors.Is(err, ErrCorrupt) {
			return nil, err
		}
		return nil, fmt.Errorf("%w: %v", ErrCorrupt, err)
	}
	switch rec.T {
	case "end":
		if rec.Trailer == nil {
			return nil, ErrCorrupt
		}
		if len(rec.Trailer.Counts) != len(r.counts) {
			return nil, fmt.Errorf("%w: record counts differ from the trailer", ErrCorrupt)
		}
		for k, v := range rec.Trailer.Counts {
			if r.counts[k] != v {
				return nil, fmt.Errorf("%w: %s count %d, trailer says %d", ErrCorrupt, k, r.counts[k], v)
			}
		}
		if d := r.digest.Sum(); rec.Trailer.KeyDigest != d {
			return nil, fmt.Errorf("%w: key digest mismatch", ErrCorrupt)
		}
		// Drain to the end so the gzip checksum and the final-chunk flag are verified.
		rest, _ := io.ReadAll(r.dec.Buffered())
		more, err := io.ReadAll(r.gz)
		if err != nil || strings.TrimSpace(string(rest)+string(more)) != "" {
			return nil, fmt.Errorf("%w: data after the trailer", ErrCorrupt)
		}
		r.trailer = rec.Trailer
		return nil, io.EOF
	case "doc":
		r.counts[rec.Kind]++
	case "secret":
		if rec.Secret == nil {
			return nil, ErrCorrupt
		}
		r.digest.Add(rec.Secret.IMSI, rec.Secret.K, rec.Secret.OP)
		r.counts["secret"]++
	default:
		r.counts[rec.T]++
	}
	return &rec, nil
}

// Trailer is available once Next has returned io.EOF.
func (r *Reader) Trailer() *Trailer { return r.trailer }

// --- key digest ------------------------------------------------------------------------

// KeyDigest summarises a set of subscriber keys without revealing them: the
// SHA-256 of the sorted lines "imsi:SHA-256(K):SHA-256(OP/OPc)". Two systems
// holding identical keys produce the same digest.
type KeyDigest struct{ lines []string }

// Add includes one subscriber.
func (d *KeyDigest) Add(imsi string, k, op []byte) {
	hk, ho := sha256.Sum256(k), sha256.Sum256(op)
	d.lines = append(d.lines, imsi+":"+hex.EncodeToString(hk[:])+":"+hex.EncodeToString(ho[:]))
}

// Len returns the number of subscribers included.
func (d *KeyDigest) Len() int { return len(d.lines) }

// Sum returns the digest in hex.
func (d *KeyDigest) Sum() string {
	lines := append([]string(nil), d.lines...)
	sort.Strings(lines)
	h := sha256.Sum256([]byte(strings.Join(lines, "\n")))
	return hex.EncodeToString(h[:])
}
