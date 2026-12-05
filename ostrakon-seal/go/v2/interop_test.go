// SPDX-License-Identifier: Apache-2.0

package sealv2

// Interop with the merged Python reference (TSEAL-00065): Go opens envelopes
// sealed by ostrakon-seal/python/ostrakon_seal_v2.py and Python opens Go's,
// for both profiles and every flag. Fixtures are generated inside the test by
// a Python helper process (testdata/py_interop.py) driven over a JSON-lines
// pipe; nothing is frozen (draft vectors are V2.3).
//
// The test needs a Python 3.11+ with `cryptography` >= 51 (HPKE ML-KEM-1024,
// MLKEM1024-P384, ML-DSA-87). Interpreter: $OSTRAKON_PYTHON, else python3.
// Without it the test skips, unless OSTRAKON_SEAL_V2_INTEROP=require, which
// turns the skip into a failure.

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

type pyHelper struct {
	t   *testing.T
	cmd *exec.Cmd
	in  io.WriteCloser
	out *bufio.Reader
}

func startPython(t *testing.T) *pyHelper {
	t.Helper()
	py := os.Getenv("OSTRAKON_PYTHON")
	if py == "" {
		py = "python3"
	}
	required := os.Getenv("OSTRAKON_SEAL_V2_INTEROP") == "require"
	probe := exec.Command(py, "-I", "-B", "-c",
		"import sys; assert sys.version_info >= (3, 11); "+
			"from cryptography.hazmat.primitives import hpke; "+
			"from cryptography.hazmat.primitives.asymmetric import mldsa; "+
			"hpke.KEM.MLKEM1024_P384")
	if out, err := probe.CombinedOutput(); err != nil {
		msg := "Python with cryptography >= 51 not available (" + py + "): " + string(bytes.TrimSpace(out))
		if required {
			t.Fatal(msg)
		}
		t.Skip(msg + "; set OSTRAKON_PYTHON, or OSTRAKON_SEAL_V2_INTEROP=require to fail instead")
	}
	script, err := filepath.Abs(filepath.Join("testdata", "py_interop.py"))
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(py, "-I", "-B", script)
	cmd.Env = append(os.Environ(), "PYTHONDONTWRITEBYTECODE=1")
	cmd.Stderr = os.Stderr
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	h := &pyHelper{t: t, cmd: cmd, in: in, out: bufio.NewReaderSize(out, 1<<20)}
	t.Cleanup(func() {
		in.Close()
		cmd.Wait()
	})
	return h
}

func (p *pyHelper) call(req map[string]any) map[string]any {
	p.t.Helper()
	b, _ := json.Marshal(req)
	if _, err := p.in.Write(append(b, '\n')); err != nil {
		p.t.Fatal(err)
	}
	line, err := p.out.ReadBytes('\n')
	if err != nil {
		p.t.Fatalf("python helper: %v", err)
	}
	var resp map[string]any
	if err := json.Unmarshal(line, &resp); err != nil {
		p.t.Fatalf("python helper: %v: %.200s", err, line)
	}
	return resp
}

// must returns a response that carries no error.
func (p *pyHelper) must(req map[string]any) map[string]any {
	p.t.Helper()
	r := p.call(req)
	if e, ok := r["error"]; ok {
		p.t.Fatalf("python %s: %v: %v", req["op"], e, r["detail"])
	}
	return r
}

func hx(b []byte) string { return hex.EncodeToString(b) }

func unhx(t *testing.T, v any) []byte {
	t.Helper()
	s, _ := v.(string)
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestInteropPython(t *testing.T) {
	py := startPython(t)
	signer, err := GenerateSignerKey()
	if err != nil {
		t.Fatal(err)
	}
	trusted := &OpenOptions{TrustedSigners: []*SignerPublicKey{signer.PublicKey()}}

	// Signer keys from one seed agree, and so do their kids.
	r := py.must(map[string]any{"op": "signer", "seed": hx(signer.Seed())})
	if !bytes.Equal(unhx(t, r["pk"]), signer.PublicKey().Bytes()) || !bytes.Equal(unhx(t, r["kid"]), signer.PublicKey().KeyID()) {
		t.Fatal("ML-DSA-87 key from seed or kid differs between Go and Python")
	}

	type flagset struct {
		name      string
		pad, anon bool
		signed    bool
	}
	flagsets := []flagset{{"plain", false, false, false}, {"padded", true, false, false},
		{"anonymous", false, true, false}, {"signed", false, false, true}, {"all", true, true, true}}
	msgs := [][]byte{{}, []byte("hello"), rnd(chunk), rnd(3*chunk + 777)}
	ad := []byte("record-0001")

	for _, profile := range []byte{ProfileMLKEM1024, ProfileMLKEM1024P384} {
		goID, err := GenerateIdentity(profile)
		if err != nil {
			t.Fatal(err)
		}
		g := py.must(map[string]any{"op": "gen", "profile": profile})
		pyHandle := g["handle"].(string)
		pyPK, err := ParseRecipientPublicKey(profile, unhx(t, g["pk"]))
		if err != nil {
			t.Fatalf("profile %d: Go rejects the Python public key: %v", profile, err)
		}
		// Key identifiers agree.
		r := py.must(map[string]any{"op": "kid", "profile": profile, "pk": hx(goID.PublicKey().Bytes())})
		if !bytes.Equal(unhx(t, r["kid"]), goID.PublicKey().KeyID()) {
			t.Fatalf("profile %d: kid differs", profile)
		}
		// Seeds are interchangeable for both profiles (profile 0x02 since
		// TSEAL-00098: the Python reference expands the 32-byte
		// MLKEM1024-P384 seed itself, as crypto/hpke does).
		{
			r := py.must(map[string]any{"op": "import", "profile": profile, "seed": hx(goID.Seed())})
			if !bytes.Equal(unhx(t, r["pk"]), goID.PublicKey().Bytes()) {
				t.Fatalf("profile %d: seed expands differently in Go and Python", profile)
			}
			fromPy, err := NewIdentityFromSeed(profile, unhx(t, g["seed"]))
			if err != nil || !fromPy.PublicKey().Equal(pyPK) {
				t.Fatalf("profile %d: Python seed expands differently in Go", profile)
			}
		}

		for _, fs := range flagsets {
			for i, m := range msgs {
				name := func(dir string) string {
					return dir + " profile " + string(rune('0'+profile)) + " " + fs.name + " msg " + string(rune('0'+i))
				}
				signerSeed := ""
				if fs.signed {
					signerSeed = hx(signer.Seed())
				}
				// Python seals to Go (and itself); Go opens.
				r := py.must(map[string]any{"op": "seal", "profile": profile, "recipients": []string{hx(goID.PublicKey().Bytes()), hx(pyPK.Bytes())},
					"ad": hx(ad), "msg": hx(m), "pad": fs.pad, "anonymous": fs.anon, "signer_seed": signerSeed})
				env := unhx(t, r["env"])
				pt, res, err := Open(env, []*Identity{goID}, ad, trusted)
				if err != nil || !bytes.Equal(pt, m) {
					t.Fatalf("%s: Go cannot open: %v", name("py->go"), err)
				}
				wantSigner := Unsigned
				if fs.signed {
					wantSigner = SignerVerified
				}
				if res.Signer != wantSigner || res.NRecip != 2 {
					t.Fatalf("%s: result %+v", name("py->go"), res)
				}
				ins, err := Inspect(env, goID.PublicKey())
				if err != nil || ins.Padded != fs.pad || ins.Anonymous != fs.anon || ins.Signed != fs.signed {
					t.Fatalf("%s: inspect %+v %v", name("py->go"), ins, err)
				}
				// Random access (TSEAL-00099) on Python's envelope.
				spans := [][2]int{{0, 3}, {len(m) / 2, chunk + 5}, {max(len(m)-2, 0), 10}}
				ra, err := OpenRandomAccess(bytes.NewReader(env), int64(len(env)), []*Identity{goID}, ad, nil)
				if err != nil || ra.MessageLength() != uint64(len(m)) || ra.Signed() != fs.signed {
					t.Fatalf("%s: random access: %v", name("py->go"), err)
				}
				for _, sp := range spans {
					got := make([]byte, sp[1])
					k, _ := ra.ReadAt(got, int64(sp[0]))
					if !bytes.Equal(got[:k], clamp(m, sp[0], sp[1])) {
						t.Fatalf("%s: random-access read %v", name("py->go"), sp)
					}
				}
				if bad := flip(env, len(env)-1, 1); true {
					if _, _, err := Open(bad, []*Identity{goID}, ad, trusted); err != ErrDecrypt {
						t.Fatalf("%s: tampered envelope: %v", name("py->go"), err)
					}
				}

				// Go seals to Python (and itself); Python opens.
				o := &SealOptions{Pad: fs.pad, Anonymous: fs.anon}
				if fs.signed {
					o.Signer = signer
				}
				genv, err := Seal(m, profile, []*RecipientPublicKey{pyPK, goID.PublicKey()}, ad, o)
				if err != nil {
					t.Fatal(err)
				}
				r = py.must(map[string]any{"op": "open", "env": hx(genv), "handles": []string{pyHandle}, "ad": hx(ad),
					"trusted": []string{hx(signer.PublicKey().Bytes())}})
				if r["ok"] != true || !bytes.Equal(unhx(t, r["msg"]), m) {
					t.Fatalf("%s: Python cannot open: %v", name("go->py"), r)
				}
				if r["signer"] != wantSigner.String() {
					t.Fatalf("%s: Python signer %v", name("go->py"), r["signer"])
				}
				if !bytes.Equal(unhx(t, r["recipient_kid"]), pyPK.KeyID()) {
					t.Fatalf("%s: recipient kid", name("go->py"))
				}
				// Python random access on Go's envelope (TSEAL-00099).
				r = py.must(map[string]any{"op": "range", "env": hx(genv), "handles": []string{pyHandle}, "ad": hx(ad), "reads": spans})
				if int(r["message_length"].(float64)) != len(m) || r["signed"] != fs.signed {
					t.Fatalf("%s: Python random access: %v", name("go->py"), r)
				}
				for k, sp := range spans {
					if !bytes.Equal(unhx(t, r["reads"].([]any)[k]), clamp(m, sp[0], sp[1])) {
						t.Fatalf("%s: Python random-access read %v", name("go->py"), sp)
					}
				}
				r = py.call(map[string]any{"op": "open", "env": hx(flip(genv, len(genv)-1, 1)), "handles": []string{pyHandle}, "ad": hx(ad)})
				if r["error"] != "DecryptionError" {
					t.Fatalf("%s: Python on a tampered Go envelope: %v", name("go->py"), r)
				}
				r = py.call(map[string]any{"op": "open", "env": hx(genv), "handles": []string{pyHandle}, "ad": hx([]byte("other"))})
				if r["error"] != "DecryptionError" {
					t.Fatalf("%s: Python with the wrong AD: %v", name("go->py"), r)
				}
			}
		}

		// Rewrap across implementations: Go re-wraps a Python envelope to
		// Python, Python re-wraps a Go envelope to Go; payload bytes unchanged.
		m := rnd(2*chunk + 3)
		r = py.must(map[string]any{"op": "seal", "profile": profile, "recipients": []string{hx(goID.PublicKey().Bytes())},
			"ad": hx(ad), "msg": hx(m), "pad": false, "anonymous": false, "signer_seed": ""})
		env := unhx(t, r["env"])
		env2, err := Rewrap(env, []*Identity{goID}, []*RecipientPublicKey{pyPK})
		if err != nil {
			t.Fatal(err)
		}
		i1, _ := Inspect(env)
		i2, _ := Inspect(env2)
		if !bytes.Equal(env[i1.HeaderLength:], env2[i2.HeaderLength:]) {
			t.Fatal("Go rewrap changed the payload")
		}
		r = py.must(map[string]any{"op": "open", "env": hx(env2), "handles": []string{pyHandle}, "ad": hx(ad)})
		if !bytes.Equal(unhx(t, r["msg"]), m) {
			t.Fatal("Python cannot open Go's rewrap")
		}
		genv, _ := Seal(m, profile, []*RecipientPublicKey{pyPK}, ad, nil)
		r = py.must(map[string]any{"op": "rewrap", "env": hx(genv), "handles": []string{pyHandle},
			"recipients": []string{hx(goID.PublicKey().Bytes())}})
		if pt, _, err := Open(unhx(t, r["env"]), []*Identity{goID}, ad, nil); err != nil || !bytes.Equal(pt, m) {
			t.Fatalf("Go cannot open Python's rewrap: %v", err)
		}
		// Python's header parse agrees with Go's.
		r = py.must(map[string]any{"op": "inspect", "env": hx(genv)})
		ig, _ := Inspect(genv)
		if int(r["header_length"].(float64)) != ig.HeaderLength {
			t.Fatal("header length differs")
		}
	}
}
