// SPDX-License-Identifier: Apache-2.0

package sealv2

import (
	"bytes"
	"crypto/hpke"
	"crypto/mldsa"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/binary"
	"hash"
	"io"
	"os"
	"path/filepath"
	"slices"
	"time"
)

const ioBlock = 1 << 16

// ---------------------------------------------------------------------------
// Sealing (SPEC-v2.md 10)
// ---------------------------------------------------------------------------

// SealOptions are the optional sealing parameters. The zero value seals an
// unsigned, unpadded, tagged envelope stamped with the current time.
type SealOptions struct {
	// Signer adds the ML-DSA-87 trailer (FLAGS.SIGNED).
	Signer *SignerKey
	// SignerRecipientKIDs is the trailer's recipient list; by default the
	// kids of the recipients (for an epoch recipient from EpochRecipient, the
	// bundle's IDENTITY_KID, SPEC-v2.md 9.3). Only valid with Signer.
	SignerRecipientKIDs [][]byte
	// Pad sets FLAGS.PADDED (Padmé). It needs the message length up front:
	// Length, or a src that implements io.Seeker (its remaining length).
	Pad bool
	// Anonymous sets FLAGS.ANONYMOUS: every tag is zero.
	Anonymous bool
	// Length, if non-nil, is the exact message length; a source that yields
	// a different number of bytes aborts with ErrInvalidFormat.
	Length *int64
	// TimestampMS, if non-nil, is written as TS; pass 0 to hide the sealing
	// time. Nil means the current time.
	TimestampMS *uint64
}

func checkRecipients(profile byte, recipients []*RecipientPublicKey) error {
	if len(recipients) < 1 || len(recipients) > MaxRecipients {
		return errf(ErrInvalidFormat, "number of recipients outside 1..1 024")
	}
	seen := make(map[string]struct{}, len(recipients))
	for _, r := range recipients {
		if r == nil {
			return errf(ErrBadKey, "nil recipient")
		}
		if r.profile != profile {
			return errf(ErrBadKey, "recipient key of profile 0x%02x under profile 0x%02x", r.profile, profile)
		}
		if _, dup := seen[string(r.raw)]; dup {
			return errf(ErrBadKey, "duplicate recipient public key")
		}
		seen[string(r.raw)] = struct{}{}
	}
	// An epoch recipient's window is checked again here, at sealing (or
	// re-wrapping) time, before anything is written (SPEC-v2.md 10 step 1,
	// TSEAL-00102).
	for _, r := range recipients {
		if err := r.checkEpochWindow(); err != nil {
			return err
		}
	}
	return nil
}

func normaliseKIDs(kids [][]byte) ([][]byte, error) {
	if len(kids) < 1 || len(kids) > MaxRecipients {
		return nil, errf(ErrInvalidFormat, "signer recipient list must have 1..1 024 kids")
	}
	out := make([][]byte, len(kids))
	for i, k := range kids {
		if len(k) != KeyIDLen {
			return nil, errf(ErrInvalidFormat, "a recipient kid is not 48 bytes")
		}
		out[i] = bytes.Clone(k)
	}
	slices.SortFunc(out, bytes.Compare)
	for i := 1; i < len(out); i++ {
		if bytes.Equal(out[i-1], out[i]) {
			return nil, errf(ErrInvalidFormat, "duplicate recipient kid")
		}
	}
	return out, nil
}

func sigMsg(profile byte, signerKID, ad []byte, kids [][]byte, mSHA512 []byte, mLen uint64) []byte {
	adHash := sha512.Sum512(ad)
	m := make([]byte, 0, len(sigLabel)+1+KeyIDLen+64+2+KeyIDLen*len(kids)+64+8)
	m = append(m, sigLabel...)
	m = append(m, profile)
	m = append(m, signerKID...)
	m = append(m, adHash[:]...)
	m = binary.BigEndian.AppendUint16(m, uint16(len(kids)))
	for _, k := range kids {
		m = append(m, k...)
	}
	m = append(m, mSHA512...)
	return binary.BigEndian.AppendUint64(m, mLen)
}

func sourceLength(src io.Reader) (int64, bool) {
	s, ok := src.(io.Seeker)
	if !ok {
		return 0, false
	}
	here, err := s.Seek(0, io.SeekCurrent)
	if err != nil {
		return 0, false
	}
	end, err := s.Seek(0, io.SeekEnd)
	if err != nil {
		return 0, false
	}
	if _, err := s.Seek(here, io.SeekStart); err != nil {
		return 0, false
	}
	return end - here, true
}

// shuffled returns the recipients in a uniformly random order drawn from the
// OS CSPRNG (Fisher-Yates), SPEC-v2.md 6.4.
func shuffled(rs []*RecipientPublicKey) []*RecipientPublicKey {
	out := slices.Clone(rs)
	for i := len(out) - 1; i > 0; i-- {
		j := randIntn(i + 1)
		out[i], out[j] = out[j], out[i]
	}
	return out
}

func buildStanzas(fileKey []byte, recipients []*RecipientPublicKey, fixed []byte, anonymous bool) ([][]byte, error) {
	order := shuffled(recipients)
	stanzas := make([][]byte, len(order))
	for i, r := range order {
		s, err := makeStanza(fileKey, r, fixed, anonymous)
		if err != nil {
			return nil, err
		}
		stanzas[i] = s
	}
	return stanzas, nil
}

func writeHeader(dst io.Writer, fixed []byte, stanzas [][]byte, mac, ad []byte) error {
	if _, err := dst.Write(fixed); err != nil {
		return err
	}
	for _, s := range stanzas {
		if _, err := dst.Write(s); err != nil {
			return err
		}
	}
	if _, err := dst.Write(mac); err != nil {
		return err
	}
	_, err := dst.Write(ad)
	return err
}

// SealStream seals the message read from src to recipients (1 to 1 024 keys
// of the profile) and writes the envelope to dst, in constant memory.
//
// On an error after the header was written, dst holds a partial, unopenable
// envelope; the caller must discard it.
func SealStream(dst io.Writer, src io.Reader, profile byte, recipients []*RecipientPublicKey, ad []byte, opts *SealOptions) error {
	if opts == nil {
		opts = &SealOptions{}
	}
	if _, err := profileOf(profile); err != nil { // step 1
		return err
	}
	if err := checkRecipients(profile, recipients); err != nil {
		return err
	}
	if len(ad) > MaxADLen {
		return errf(ErrInvalidFormat, "AD exceeds 65 536 bytes")
	}
	ts := uint64(time.Now().UnixMilli())
	if opts.TimestampMS != nil {
		ts = *opts.TimestampMS
	}
	if ts >= 1<<48 {
		return errf(ErrInvalidFormat, "timestamp outside the 48-bit range")
	}
	var kids [][]byte
	if opts.Signer != nil {
		list := opts.SignerRecipientKIDs
		if list == nil {
			for _, r := range recipients {
				list = append(list, r.trailerKID())
			}
		}
		var err error
		if kids, err = normaliseKIDs(list); err != nil {
			return err
		}
	} else if opts.SignerRecipientKIDs != nil {
		return errf(ErrInvalidFormat, "SignerRecipientKIDs without a Signer")
	}
	trailerLen := uint64(0)
	if kids != nil {
		trailerLen = uint64(TrailerFixedLen + KeyIDLen*len(kids))
	}
	length, known := int64(0), false
	if opts.Length != nil {
		length, known = *opts.Length, true
	} else if opts.Pad {
		length, known = sourceLength(src)
		if !known {
			return errf(ErrInvalidFormat, "Pad needs a source of known length")
		}
	}
	if known && length < 0 {
		return errf(ErrInvalidFormat, "negative length")
	}
	maxMsg := uint64((MaxChunks - 1) * ChunkSize)
	// Declared-length checks (SPEC-v2.md 10 step 1, TSEAL-00102), before any
	// byte is written. maxMsg < 2^52 and trailerLen < 2^16, so once length <=
	// maxMsg the sums below cannot overflow; Padme is itself checked.
	if known {
		l := uint64(length)
		if l > maxMsg {
			return errf(ErrInvalidFormat, "declared length exceeds the payload limit")
		}
		plen := l + trailerLen
		if opts.Pad {
			var err error
			if plen, err = Padme(8 + plen); err != nil {
				return err
			}
		}
		if plen > maxMsg {
			return errf(ErrInvalidFormat, "payload for the declared length exceeds the payload limit")
		}
	}

	var flags uint16
	if kids != nil {
		flags |= FlagSigned
	}
	if opts.Anonymous {
		flags |= FlagAnonymous
	}
	if opts.Pad {
		flags |= FlagPadded
	}
	fixed := fixedHeader(ts, profile, flags, len(ad), len(recipients))       // step 3
	fileKey := randBytes(FileKeyLen)                                         // step 2
	defer clear(fileKey)                                                     // step 8
	stanzas, err := buildStanzas(fileKey, recipients, fixed, opts.Anonymous) // step 4
	if err != nil {
		return err
	}
	if err := writeHeader(dst, fixed, stanzas, headerMAC(fileKey, fixed, stanzas, ad), ad); err != nil { // step 5
		return err
	}

	salt := randBytes(SaltLen) // step 6
	aead, base, commitment, err := cobblestoneKeys(fileKey, salt, payloadContext(fixed[:PrefixLen], ad))
	if err != nil {
		return err
	}
	if _, err := dst.Write(append(salt, commitment...)); err != nil {
		return err
	}
	w := newChunkWriter(dst, aead, base) // step 7
	if opts.Pad {
		var lp [8]byte
		binary.BigEndian.PutUint64(lp[:], uint64(length)+trailerLen)
		if _, err := w.Write(lp[:]); err != nil {
			return err
		}
	}
	var mHash hash.Hash
	if kids != nil {
		mHash = sha512.New()
	}
	mLen := uint64(0)
	block := make([]byte, ioBlock)
	for {
		want := ioBlock
		if known {
			want = int(min(int64(ioBlock), length-int64(mLen)+1))
		}
		n, rerr := src.Read(block[:want])
		if n > 0 {
			mLen += uint64(n)
			if known && mLen > uint64(length) {
				return errf(ErrInvalidFormat, "source is longer than the declared length")
			}
			if mLen > maxMsg {
				return errf(ErrInvalidFormat, "message exceeds the payload limit")
			}
			if mHash != nil {
				mHash.Write(block[:n])
			}
			if _, err := w.Write(block[:n]); err != nil {
				return err
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return rerr
		}
	}
	if known && mLen != uint64(length) {
		return errf(ErrInvalidFormat, "source is shorter than the declared length")
	}
	if kids != nil {
		signerKID := opts.Signer.PublicKey().KeyID()
		sig, err := opts.Signer.sign(sigMsg(profile, signerKID, ad, kids, mHash.Sum(nil), mLen))
		if err != nil {
			return err
		}
		tr := make([]byte, 0, trailerLen)
		tr = append(tr, signerKID...)
		for _, k := range kids {
			tr = append(tr, k...)
		}
		tr = binary.BigEndian.AppendUint16(tr, uint16(len(kids)))
		tr = append(tr, sig...)
		if _, err := w.Write(tr); err != nil {
			return err
		}
	}
	if opts.Pad {
		plen := 8 + uint64(length) + trailerLen
		total, err := Padme(plen) // checked above; cannot fail here
		if err != nil {
			return err
		}
		zeros := total - plen
		zb := make([]byte, min(zeros, ioBlock))
		for zeros > 0 {
			k := min(zeros, uint64(len(zb)))
			if _, err := w.Write(zb[:k]); err != nil {
				return err
			}
			zeros -= k
		}
	}
	return w.Finish()
}

// Seal is the one-shot SealStream over an in-memory message.
func Seal(message []byte, profile byte, recipients []*RecipientPublicKey, ad []byte, opts *SealOptions) ([]byte, error) {
	o := SealOptions{}
	if opts != nil {
		o = *opts
	}
	n := int64(len(message))
	o.Length = &n
	var out bytes.Buffer
	if err := SealStream(&out, bytes.NewReader(message), profile, recipients, ad, &o); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// ---------------------------------------------------------------------------
// Header parsing (opening step 1), no secrets
// ---------------------------------------------------------------------------

type header struct {
	fixed   []byte
	ts      uint64
	profile *profileInfo
	flags   uint16
	nrecip  int
	stanzas [][]byte
	mac     []byte
	ad      []byte
}

func (h *header) prefix() []byte { return h.fixed[:PrefixLen] }

func (h *header) length() int {
	return FixedLen + h.nrecip*h.profile.stanzaLen() + HeaderMACLen + len(h.ad)
}

func readHeader(src io.Reader, maxAnonymous int) (*header, error) {
	fixed := make([]byte, FixedLen)
	if _, err := io.ReadFull(src, fixed); err != nil {
		return nil, ioErr(err, errf(ErrInvalidFormat, "truncated fixed header"))
	}
	if fixed[6] != Variant {
		return nil, errf(ErrInvalidFormat, "variant byte 0x%02x is not OstrakonSeal v2 (0x06)", fixed[6])
	}
	p, err := profileOf(fixed[7])
	if err != nil {
		return nil, err
	}
	flags := binary.BigEndian.Uint16(fixed[8:10])
	if flags&reservedFlags != 0 {
		return nil, errf(ErrInvalidFormat, "reserved FLAGS bit set")
	}
	adLen := binary.BigEndian.Uint32(fixed[10:14])
	if adLen > MaxADLen {
		return nil, errf(ErrInvalidFormat, "AD_LEN exceeds 65 536")
	}
	nrecip := int(binary.BigEndian.Uint16(fixed[14:16]))
	if nrecip < 1 || nrecip > MaxRecipients {
		return nil, errf(ErrInvalidFormat, "NRECIP outside 1..1 024")
	}
	anonymous := flags&FlagAnonymous != 0
	if anonymous && nrecip > maxAnonymous {
		return nil, errf(ErrInvalidFormat, "anonymous envelope has more than %d stanzas", maxAnonymous)
	}
	sl := p.stanzaLen()
	blob := make([]byte, nrecip*sl+HeaderMACLen+int(adLen))
	if _, err := io.ReadFull(src, blob); err != nil {
		return nil, ioErr(err, errf(ErrInvalidFormat, "truncated header"))
	}
	h := &header{fixed: fixed, profile: p, flags: flags, nrecip: nrecip}
	h.ts = uint64(fixed[0])<<40 | uint64(fixed[1])<<32 | uint64(binary.BigEndian.Uint32(fixed[2:6]))
	for k := range nrecip {
		h.stanzas = append(h.stanzas, blob[k*sl:(k+1)*sl:(k+1)*sl])
	}
	h.mac = blob[nrecip*sl : nrecip*sl+HeaderMACLen]
	h.ad = blob[nrecip*sl+HeaderMACLen:]
	if anonymous {
		for _, s := range h.stanzas {
			if !bytes.Equal(s[:TagLen], make([]byte, TagLen)) {
				return nil, errf(ErrInvalidFormat, "ANONYMOUS envelope with a non-zero tag")
			}
		}
	}
	return h, nil
}

type candidate struct {
	id     *Identity
	stanza []byte
}

// anonymousBound resolves a MaxAnonymousStanzas setting (SPEC-v2.md 6.3,
// TSEAL-00102): nil is the default (1 024), n >= 1 refuses an anonymous
// envelope with NRECIP > n, 0 refuses every anonymous envelope, a negative
// value is ErrInvalidFormat.
func anonymousBound(p *int) (int, error) {
	if p == nil {
		return DefaultMaxAnonymousStanzas, nil
	}
	if *p < 0 {
		return 0, errf(ErrInvalidFormat, "MaxAnonymousStanzas is negative")
	}
	return *p, nil
}

// openHeader runs opening steps 1-5 and returns the header, the file key and
// the identity that opened it.
func openHeader(src io.Reader, identities []*Identity, maxAnonymousStanzas *int) (*header, []byte, *Identity, error) {
	maxAnonymous, err := anonymousBound(maxAnonymousStanzas)
	if err != nil {
		return nil, nil, nil, err
	}
	h, err := readHeader(src, maxAnonymous) // step 1
	if err != nil {
		return nil, nil, nil, err
	}
	p := h.profile
	var kept []*Identity // step 2
	for _, id := range identities {
		if id != nil && id.profile == p.value {
			kept = append(kept, id)
		}
	}
	if len(kept) == 0 {
		return nil, nil, nil, errf(ErrBadKey, "no identity of profile 0x%02x", p.value)
	}
	// Step 3: stanza position first, then identity order. Tagged mode keeps,
	// per identity, only its first MaxTaggedCandidates matches (SPEC-v2.md
	// 6.5); the rest are never attempted (no decapsulation, no custodian
	// call). NoMatchingRecipient is decided before the bound applies. The
	// count is kept per index in the identity list (perID[k]), so an
	// identity listed twice counts twice, as in every other port.
	anonymous := h.flags&FlagAnonymous != 0
	var cands []candidate
	matched := false
	perID := make([]int, len(kept))
	for _, s := range h.stanzas {
		enc := s[TagLen : TagLen+p.nenc]
		for k, id := range kept {
			if anonymous {
				cands = append(cands, candidate{id, s})
				continue
			}
			if !bytes.Equal(s[:TagLen], stanzaTag(id.public.raw, enc)) {
				continue
			}
			matched = true
			if perID[k] < MaxTaggedCandidates {
				perID[k]++
				cands = append(cands, candidate{id, s})
			}
		}
	}
	if !anonymous && !matched {
		return nil, nil, nil, errf(ErrNoMatchingRecipient, "no stanza tag matches any identity")
	}
	info := append([]byte(wrapInfo), h.fixed...)
	for _, c := range cands { // step 4
		enc := c.stanza[TagLen : TagLen+p.nenc]
		if p.value == ProfileMLKEM1024P384 && !validHybridPoint(enc) {
			continue // invalid P-384 point: failed candidate, no custodian call (I2)
		}
		key, st, err := c.id.hpkeKey()
		if err != nil {
			return nil, nil, nil, err
		}
		fileKey, err := hpke.Open(key, hpke.HKDFSHA384(), hpke.AES256GCM(), info, c.stanza[TagLen:])
		if err != nil {
			if st != nil && st.err != nil {
				return nil, nil, nil, custodyErr(st)
			}
			continue
		}
		if len(fileKey) != FileKeyLen {
			return nil, nil, nil, ErrDecrypt
		}
		// Step 5: only the first stanza that opens is checked; no retry after
		// a MAC failure.
		if subtle.ConstantTimeCompare(h.mac, headerMAC(fileKey, h.fixed, h.stanzas, h.ad)) != 1 {
			clear(fileKey)
			return nil, nil, nil, ErrDecrypt
		}
		return h, fileKey, c.id, nil
	}
	return nil, nil, nil, ErrDecrypt
}

// ---------------------------------------------------------------------------
// Opening (SPEC-v2.md 11)
// ---------------------------------------------------------------------------

// SignerStatus is how a successful open reports the signer.
type SignerStatus int

const (
	// Unsigned: FLAGS.SIGNED was not set.
	Unsigned SignerStatus = iota
	// SignerVerified: signed by SignerKID, which is in TrustedSigners, and the
	// signature verified.
	SignerVerified
	// SignerUnverified: signed by SignerKID, which is not in TrustedSigners.
	// Neither the signature nor the recipient binding was checked (the
	// trailer is unauthenticated, SPEC-v2.md 9.3 step 3, TSEAL-00102).
	// Never treat it as authenticated.
	SignerUnverified
)

func (s SignerStatus) String() string {
	switch s {
	case SignerVerified:
		return "verified"
	case SignerUnverified:
		return "unverified"
	}
	return "unsigned"
}

// OpenOptions are the optional opening parameters.
type OpenOptions struct {
	// TrustedSigners are the ML-DSA-87 keys whose signatures are verified.
	TrustedSigners []*SignerPublicKey
	// RequireSigner fails with ErrSigner unless the envelope is signed by a
	// trusted signer.
	RequireSigner bool
	// RecipientKID overrides the kid checked against a signed envelope's
	// recipient list (SPEC-v2.md 9.3 step 3: opening through an archive key
	// after re-wrap). Without it the kid is derived from the identity that
	// opened the stanza (Identity.RecipientKID: for an epoch identity the
	// IDENTITY_KID of its verified bundle). It is TRUSTED INPUT: recipient
	// binding on this path holds only for a kid from the opener's own
	// records (an archive record this identity wrote when it re-wrapped its
	// own envelope), never for one received with the envelope or from its
	// sender (SPEC-v2.md 9.3, security-argument issue I7).
	//
	// Since TSEAL-00102 it must be 48 bytes, exactly one identity must be
	// passed (the one the kid belongs to), and that identity may not be an
	// epoch identity (its kid is derived from the verified bundle, never
	// supplied); anything else is ErrInvalidFormat, checked before any
	// secret is used. Binding is checked only when the trailer's signer is
	// in TrustedSigners and its signature verified (SPEC-v2.md 9.3 step 3).
	RecipientKID []byte
	// MaxAnonymousStanzas is this opener's bound for ANONYMOUS envelopes
	// (SPEC-v2.md 6.3, TSEAL-00102). nil: the default, 1 024 (the format
	// maximum). n >= 1: an anonymous envelope with NRECIP > n is refused,
	// so each identity is tried against at most n stanzas. 0: every
	// anonymous envelope is refused. Negative: ErrInvalidFormat. Refusals
	// are ErrInvalidFormat at parse, before any secret is used. A
	// deployment whose custodian is billed or rate-limited per call should
	// set a low bound (or 0). Tagged envelopes are bounded separately by the
	// constant MaxTaggedCandidates.
	MaxAnonymousStanzas *int
}

// OpenResult is what a successful open reports.
type OpenResult struct {
	Profile       byte
	Flags         uint16
	TimestampMS   uint64
	AD            []byte
	NRecip        int
	RecipientKID  []byte
	MessageLength uint64
	Signer        SignerStatus
	SignerKID     []byte // nil when Unsigned
}

// framer removes padding and holds back the signer trailer (SPEC-v2.md 9).
type framer struct {
	out      io.Writer
	padded   bool
	signed   bool
	pLen     uint64
	prefix   []byte
	haveLen  bool
	bodyLen  uint64
	bodySeen uint64
	padOK    bool
	hold     []byte
	mHash    hash.Hash
	mLen     uint64
}

func newFramer(out io.Writer, padded, signed bool) *framer {
	f := &framer{out: out, padded: padded, signed: signed, padOK: true, mHash: sha512.New()}
	if signed {
		f.hold = make([]byte, 0, TrailerMaxLen+ChunkSize)
	}
	return f
}

func (f *framer) feed(data []byte) error {
	f.pLen += uint64(len(data))
	if !f.padded {
		return f.body(data)
	}
	if !f.haveLen {
		k := min(8-len(f.prefix), len(data))
		f.prefix = append(f.prefix, data[:k]...)
		data = data[k:]
		if len(f.prefix) < 8 {
			return nil
		}
		f.bodyLen = binary.BigEndian.Uint64(f.prefix)
		f.haveLen = true
	}
	take := min(uint64(len(data)), f.bodyLen-f.bodySeen)
	body, padding := data[:take], data[take:]
	f.bodySeen += take
	for _, b := range padding {
		if b != 0 {
			f.padOK = false
			break
		}
	}
	return f.body(body)
}

func (f *framer) body(data []byte) error {
	if !f.signed {
		return f.release(data)
	}
	f.hold = append(f.hold, data...)
	if excess := len(f.hold) - TrailerMaxLen; excess > 0 {
		if err := f.release(f.hold[:excess]); err != nil {
			return err
		}
		n := copy(f.hold, f.hold[excess:])
		f.hold = f.hold[:n]
	}
	return nil
}

func (f *framer) release(data []byte) error {
	if len(data) == 0 {
		return nil
	}
	f.mHash.Write(data)
	f.mLen += uint64(len(data))
	_, err := f.out.Write(data)
	return err
}

func (f *framer) checkPadding() error {
	if !f.padded {
		return nil
	}
	// LEN <= len(P) - 8 is checked first, so 8 + LEN cannot overflow
	// (SPEC-v2.md 9.2).
	if !f.haveLen || f.pLen < 8 || f.bodyLen > f.pLen-8 || !f.padOK {
		return ErrDecrypt
	}
	if want, err := Padme(8 + f.bodyLen); err != nil || f.pLen != want {
		return ErrDecrypt
	}
	return nil
}

func (f *framer) finishTrailer(h *header, trusted map[string]*SignerPublicKey, myKID []byte, requireSigner bool) (SignerStatus, []byte, error) {
	hold := f.hold
	if len(hold) < TrailerMinLen {
		return 0, nil, errf(ErrSigner, "signer trailer too short")
	}
	sig := hold[len(hold)-MLDSA87SigLen:]
	n := int(binary.BigEndian.Uint16(hold[len(hold)-MLDSA87SigLen-2:]))
	if n < 1 || n > MaxRecipients {
		return 0, nil, errf(ErrSigner, "signer trailer recipient count outside 1..1 024")
	}
	tlen := TrailerFixedLen + KeyIDLen*n
	if len(hold) < tlen {
		return 0, nil, errf(ErrSigner, "signer trailer too short")
	}
	trailer := hold[len(hold)-tlen:]
	signerKID := bytes.Clone(trailer[:KeyIDLen])
	kids := make([][]byte, n)
	for k := range n {
		kids[k] = trailer[KeyIDLen*(k+1) : KeyIDLen*(k+2)]
	}
	for k := 1; k < n; k++ {
		if bytes.Compare(kids[k-1], kids[k]) >= 0 {
			return 0, nil, errf(ErrSigner, "signer trailer recipient kids not strictly ascending")
		}
	}
	rest := hold[:len(hold)-tlen]
	f.mHash.Write(rest)
	mDigest := f.mHash.Sum(nil)
	mLen := f.mLen + uint64(len(rest))
	pk := trusted[string(signerKID)]
	if pk != nil {
		if err := mldsa.Verify(pk.pk, sigMsg(h.profile.value, signerKID, h.ad, kids, mDigest, mLen), sig, nil); err != nil {
			return 0, nil, errf(ErrSigner, "signature does not verify")
		}
		// Recipient binding only for a verified trailer (SPEC-v2.md 9.3 step
		// 3, TSEAL-00102): for an unknown signer the trailer is
		// unauthenticated, so binding proves nothing and is skipped.
		if !slices.ContainsFunc(kids, func(k []byte) bool { return bytes.Equal(k, myKID) }) {
			return 0, nil, errf(ErrSigner, "this recipient is not in the signer's recipient list")
		}
	}
	if pk == nil && requireSigner {
		return 0, nil, errf(ErrSigner, "signer is not trusted")
	}
	// rest is already hashed: write it and count it without hashing again.
	f.mLen = mLen
	if len(rest) > 0 {
		if _, err := f.out.Write(rest); err != nil {
			return 0, nil, err
		}
	}
	if pk != nil {
		return SignerVerified, signerKID, nil
	}
	return SignerUnverified, signerKID, nil
}

// OpenStream opens an envelope from src, streaming the message to dst.
//
// WARNING (SPEC-v2.md 11, "Release of plaintext"): bytes are written to dst
// as soon as their chunk verifies, after the header MAC, AD and payload
// commitment have verified. A failure at a later chunk, in the padding or in
// the signer trailer returns an error and INVALIDATES everything already
// written; the caller must discard it. With FLAGS.SIGNED the last 53 829
// message bytes are held back until the signature has verified. Use OpenFile
// (temporary name + rename) or Open to never see unauthenticated output.
//
// expectedAD is compared in constant time with the envelope's AD.
func OpenStream(dst io.Writer, src io.Reader, identities []*Identity, expectedAD []byte, opts *OpenOptions) (*OpenResult, error) {
	if opts == nil {
		opts = &OpenOptions{}
	}
	if opts.RecipientKID != nil {
		if len(opts.RecipientKID) != KeyIDLen {
			return nil, errf(ErrInvalidFormat, "RecipientKID must be 48 bytes")
		}
		if len(identities) != 1 {
			return nil, errf(ErrInvalidFormat, "RecipientKID needs exactly one identity, the one it belongs to")
		}
		for _, id := range identities {
			if id != nil && id.epochKID != nil {
				return nil, errf(ErrInvalidFormat, "RecipientKID cannot be supplied for an epoch identity (its kid is derived from the verified bundle)")
			}
		}
	}
	trusted := make(map[string]*SignerPublicKey, len(opts.TrustedSigners))
	for _, pk := range opts.TrustedSigners {
		if pk == nil {
			return nil, errf(ErrBadKey, "nil trusted signer")
		}
		trusted[string(pk.KeyID())] = pk
	}
	h, fileKey, id, err := openHeader(src, identities, opts.MaxAnonymousStanzas) // steps 1-5
	if err != nil {
		return nil, err
	}
	defer clear(fileKey)
	// Step 6: lengths are public; bytes compared in constant time.
	if len(expectedAD) != len(h.ad) || subtle.ConstantTimeCompare(h.ad, expectedAD) != 1 {
		return nil, ErrDecrypt
	}
	signed := h.flags&FlagSigned != 0
	f := newFramer(dst, h.flags&FlagPadded != 0, signed)
	if err := chunkedOpen(src, f.feed, fileKey, payloadContext(h.prefix(), h.ad)); err != nil { // steps 7-8
		return nil, err
	}
	if err := f.checkPadding(); err != nil { // step 9
		return nil, err
	}
	myKID := opts.RecipientKID
	if myKID == nil {
		myKID = id.RecipientKID()
	}
	res := &OpenResult{
		Profile: h.profile.value, Flags: h.flags, TimestampMS: h.ts, AD: bytes.Clone(h.ad),
		NRecip: h.nrecip, RecipientKID: bytes.Clone(myKID), Signer: Unsigned,
	}
	if signed {
		st, kid, err := f.finishTrailer(h, trusted, myKID, opts.RequireSigner)
		if err != nil {
			return nil, err
		}
		res.Signer, res.SignerKID = st, kid
	} else if opts.RequireSigner {
		return nil, errf(ErrSigner, "envelope is not signed")
	}
	res.MessageLength = f.mLen
	return res, nil
}

// Open is the one-shot OpenStream. It returns the message only on success.
func Open(envelope []byte, identities []*Identity, expectedAD []byte, opts *OpenOptions) ([]byte, *OpenResult, error) {
	var out bytes.Buffer
	res, err := OpenStream(&out, bytes.NewReader(envelope), identities, expectedAD, opts)
	if err != nil {
		return nil, nil, err
	}
	return out.Bytes(), res, nil
}

// OpenFile opens the envelope at srcPath into dstPath (SPEC-v2.md 11, the
// default file API): the message is written to a temporary file in the
// destination directory and renamed to dstPath only after the final chunk
// (and, if signed, the signature and recipient binding) verified; on any
// failure the temporary file is removed and dstPath is untouched.
//
// The temporary file (SPEC-v2.md 11, "Release of plaintext"; TSEAL-00102) is
// created exclusively (os.CreateTemp: O_CREATE|O_EXCL, so an existing name or
// a symbolic link planted there is never followed), with mode 0600 on POSIX
// systems, written only through the handle that created it, and flushed to
// stable storage (File.Sync) before the rename.
func OpenFile(srcPath, dstPath string, identities []*Identity, expectedAD []byte, opts *OpenOptions) (res *OpenResult, err error) {
	in, err := os.Open(srcPath)
	if err != nil {
		return nil, err
	}
	defer in.Close()
	tmp, err := os.CreateTemp(filepath.Dir(dstPath), "."+filepath.Base(dstPath)+".*.partial")
	if err != nil {
		return nil, err
	}
	// CreateTemp already uses 0600; Chmod through the same handle makes it
	// explicit and independent of that implementation detail.
	if err = tmp.Chmod(0o600); err != nil {
		tmp.Close()
		os.Remove(tmp.Name())
		return nil, err
	}
	defer func() {
		if err != nil {
			tmp.Close()
			os.Remove(tmp.Name())
		}
	}()
	if res, err = OpenStream(tmp, in, identities, expectedAD, opts); err != nil {
		return nil, err
	}
	if err = tmp.Sync(); err != nil {
		return nil, err
	}
	if err = tmp.Close(); err != nil {
		return nil, err
	}
	if err = os.Rename(tmp.Name(), dstPath); err != nil {
		return nil, err
	}
	return res, nil
}

// ---------------------------------------------------------------------------
// Re-wrapping (SPEC-v2.md 12)
// ---------------------------------------------------------------------------

// RewrapStream re-wraps the envelope in src to newRecipients and writes it to
// dst. It runs opening steps 1-5 and the payload-commitment check (step 7),
// wraps the same file key to the new recipients under FIXED' (NRECIP changed,
// every other field kept, ANONYMOUS included), and copies the payload byte
// for byte. maxAnonymousStanzas is the opener's anonymous bound with the
// meaning of OpenOptions.MaxAnonymousStanzas (nil = 1 024, 0 refuses every
// anonymous envelope, negative is ErrInvalidFormat; TSEAL-00102); tagged
// envelopes are bounded by MaxTaggedCandidates. An epoch recipient among
// newRecipients has its validity window checked again, as in SealStream.
//
// Forward secrecy (SPEC-v2.md 13): a recipient re-wraps each envelope it
// received under an epoch key to its archive key, records the epoch
// identity's RecipientKID (the bundle's IDENTITY_KID) in its own archive
// record for later signed opens, and destroys the epoch seed at NOT_AFTER
// plus its grace period.
func RewrapStream(dst io.Writer, src io.Reader, identities []*Identity, newRecipients []*RecipientPublicKey, maxAnonymousStanzas *int) error {
	h, fileKey, _, err := openHeader(src, identities, maxAnonymousStanzas)
	if err != nil {
		return err
	}
	defer clear(fileKey)
	if err := checkRecipients(h.profile.value, newRecipients); err != nil {
		return err
	}
	head := make([]byte, SaltLen+CommitmentLen)
	if _, err := io.ReadFull(src, head); err != nil {
		return ioErr(err, ErrDecrypt)
	}
	_, _, commitment, err := cobblestoneKeys(fileKey, head[:SaltLen], payloadContext(h.prefix(), h.ad))
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare(head[SaltLen:], commitment) != 1 {
		return ErrDecrypt
	}
	fixed2 := slices.Clone(h.fixed)
	binary.BigEndian.PutUint16(fixed2[14:16], uint16(len(newRecipients)))
	stanzas, err := buildStanzas(fileKey, newRecipients, fixed2, h.flags&FlagAnonymous != 0)
	if err != nil {
		return err
	}
	if err := writeHeader(dst, fixed2, stanzas, headerMAC(fileKey, fixed2, stanzas, h.ad), h.ad); err != nil {
		return err
	}
	if _, err := dst.Write(head); err != nil {
		return err
	}
	_, err = io.Copy(dst, src)
	return err
}

// Rewrap is the one-shot RewrapStream with the default anonymous bound.
func Rewrap(envelope []byte, identities []*Identity, newRecipients []*RecipientPublicKey) ([]byte, error) {
	var out bytes.Buffer
	if err := RewrapStream(&out, bytes.NewReader(envelope), identities, newRecipients, nil); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// ---------------------------------------------------------------------------
// Inspection
// ---------------------------------------------------------------------------

// Inspection holds the public header fields. NOTHING here is authenticated:
// the header MAC can be checked only with a file key (Open or Rewrap).
type Inspection struct {
	TimestampMS     uint64
	Profile         byte
	Flags           uint16
	Signed          bool
	Anonymous       bool
	Padded          bool
	NRecip          int
	Tags            [][]byte
	AD              []byte
	HeaderLength    int
	PayloadLength   int
	MatchingStanzas [][]int // per recipient given, the stanza indices whose tag matches
}

// Inspect parses the header without secrets. With recipients, it also
// reports the stanza indices whose tag matches each recipient public key
// (what anyone holding that public key can learn, SPEC-v2.md 19).
func Inspect(envelope []byte, recipients ...*RecipientPublicKey) (*Inspection, error) {
	h, err := readHeader(bytes.NewReader(envelope), MaxRecipients)
	if err != nil {
		return nil, err
	}
	p := h.profile
	ins := &Inspection{
		TimestampMS: h.ts, Profile: p.value, Flags: h.flags,
		Signed: h.flags&FlagSigned != 0, Anonymous: h.flags&FlagAnonymous != 0, Padded: h.flags&FlagPadded != 0,
		NRecip: h.nrecip, AD: bytes.Clone(h.ad), HeaderLength: h.length(),
		PayloadLength: len(envelope) - h.length(),
	}
	for _, s := range h.stanzas {
		ins.Tags = append(ins.Tags, bytes.Clone(s[:TagLen]))
	}
	if !ins.Anonymous {
		for _, r := range recipients {
			var m []int
			if r != nil && r.profile == p.value {
				for k, s := range h.stanzas {
					if bytes.Equal(s[:TagLen], stanzaTag(r.raw, s[TagLen:TagLen+p.nenc])) {
						m = append(m, k)
					}
				}
			}
			ins.MatchingStanzas = append(ins.MatchingStanzas, m)
		}
	}
	return ins, nil
}
