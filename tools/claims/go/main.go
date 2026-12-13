// SPDX-License-Identifier: Apache-2.0

//go:build ostrakon_testhooks

// Command claims is the Go leg of the TESS-00091 claim validation. It tests every claim of
// tools/claims/claims.json whose "languages" list contains "go", adversarially: a claim is
// "confirmed" only when the measurement supports it as worded.
//
//	go run ./tools/claims/go -out tools/claims/results/go.json   # regenerate
//	go run ./tools/claims/go -check                              # verdicts must match the file
//
// The program needs the OstrakonID test clock (-tags ostrakon_testhooks); a build without the tag
// re-runs itself with it (reexec.go).
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
)

// Result is one claim's verdict.
type Result struct {
	ID       string `json:"id"`
	Verdict  string `json:"verdict"`
	Measured string `json:"measured"`
	Expected string `json:"expected"`
	Evidence string `json:"evidence"`
	Notes    string `json:"notes"`
}

// Output is the results file.
type Output struct {
	Language  string   `json:"language"`
	Toolchain string   `json:"toolchain"`
	Claims    []Result `json:"claims"`
}

type claimFn func() Result

var registry = map[string]claimFn{}

func register(id string, fn claimFn) {
	if _, dup := registry[id]; dup {
		panic("duplicate claim " + id)
	}
	registry[id] = fn
}

// root is the repository root (the directory holding go.work).
var root string

func findRoot() string {
	dir, err := os.Getwd()
	if err != nil {
		panic(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.work")); err == nil {
			if _, err := os.Stat(filepath.Join(dir, "tools", "claims", "claims.json")); err == nil {
				return dir
			}
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			panic("repository root (go.work + tools/claims/claims.json) not found above the working directory")
		}
		dir = parent
	}
}

type claimDef struct {
	ID        string   `json:"id"`
	Languages []string `json:"languages"`
	Expected  string   `json:"expected"`
}

func goClaims() []claimDef {
	var f struct {
		Claims []claimDef `json:"claims"`
	}
	b, err := os.ReadFile(filepath.Join(root, "tools", "claims", "claims.json"))
	if err != nil {
		panic(err)
	}
	if err := json.Unmarshal(b, &f); err != nil {
		panic(err)
	}
	var out []claimDef
	for _, c := range f.Claims {
		for _, l := range c.Languages {
			if l == "go" {
				out = append(out, c)
				break
			}
		}
	}
	return out
}

func runOne(c claimDef) (r Result) {
	fn, ok := registry[c.ID]
	if !ok {
		return Result{ID: c.ID, Verdict: "untestable-here", Expected: c.Expected,
			Notes: "no Go test registered (programming gap in the Go leg)"}
	}
	defer func() {
		if p := recover(); p != nil {
			r = Result{ID: c.ID, Verdict: "refuted", Expected: c.Expected,
				Measured: fmt.Sprintf("test panicked: %v", p), Evidence: "panic",
				Notes: "the test crashed; treat as a failure until investigated"}
		}
	}()
	r = fn()
	r.ID = c.ID
	if r.Expected == "" {
		r.Expected = c.Expected
	}
	return r
}

func main() {
	out := flag.String("out", "", "write the results JSON to this path (relative to the repository root)")
	check := flag.Bool("check", false, "exit non-zero if any verdict differs from tools/claims/results/go.json")
	only := flag.String("only", "", "comma-separated claim ids to run (debugging; never write the committed results file with it)")
	probe := flag.String("probe", "", "internal: run a child-process probe and exit")
	flag.Parse()

	if *probe != "" {
		runProbe(*probe)
		return
	}
	root = findRoot()
	start := time.Now()
	defs := goClaims()
	if *only != "" {
		want := map[string]bool{}
		for _, id := range strings.Split(*only, ",") {
			want[strings.TrimSpace(id)] = true
		}
		var sel []claimDef
		for _, d := range defs {
			if want[d.ID] {
				sel = append(sel, d)
			}
		}
		defs = sel
	}
	known := map[string]bool{}
	for _, d := range defs {
		known[d.ID] = true
	}
	if *only == "" {
		for id := range registry {
			if !known[id] {
				fmt.Fprintf(os.Stderr, "registered test %s is not a go-listed claim\n", id)
				os.Exit(2)
			}
		}
	}
	res := Output{Language: "go", Toolchain: runtime.Version() + " " + runtime.GOOS + "/" + runtime.GOARCH}
	for _, d := range defs {
		t0 := time.Now()
		r := runOne(d)
		fmt.Fprintf(os.Stderr, "%-12s %-16s %6.1fs  %s\n", r.ID, r.Verdict, time.Since(t0).Seconds(), short(r.Measured))
		res.Claims = append(res.Claims, r)
	}
	counts := map[string]int{}
	for _, r := range res.Claims {
		counts[r.Verdict]++
	}
	keys := make([]string, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	fmt.Fprintf(os.Stderr, "\n%d claims in %.1fs:", len(res.Claims), time.Since(start).Seconds())
	for _, k := range keys {
		fmt.Fprintf(os.Stderr, " %s=%d", k, counts[k])
	}
	fmt.Fprintln(os.Stderr)

	if *out != "" {
		b, err := json.MarshalIndent(res, "", "  ")
		if err != nil {
			panic(err)
		}
		p := *out
		if !filepath.IsAbs(p) {
			p = filepath.Join(root, p)
		}
		if err := os.WriteFile(p, append(b, '\n'), 0o644); err != nil {
			panic(err)
		}
		fmt.Fprintf(os.Stderr, "wrote %s\n", p)
	}
	if *check {
		os.Exit(compare(res))
	}
}

// compare checks verdicts against the committed file; measured numbers may differ (noise).
func compare(res Output) int {
	b, err := os.ReadFile(filepath.Join(root, "tools", "claims", "results", "go.json"))
	if err != nil {
		fmt.Fprintln(os.Stderr, "check: ", err)
		return 1
	}
	var old Output
	if err := json.Unmarshal(b, &old); err != nil {
		fmt.Fprintln(os.Stderr, "check: ", err)
		return 1
	}
	prev := map[string]string{}
	for _, r := range old.Claims {
		prev[r.ID] = r.Verdict
	}
	bad := 0
	for _, r := range res.Claims {
		if v, ok := prev[r.ID]; !ok || v != r.Verdict {
			fmt.Fprintf(os.Stderr, "check: %s verdict %q, committed %q\n", r.ID, r.Verdict, v)
			bad++
		}
		delete(prev, r.ID)
	}
	for id := range prev {
		fmt.Fprintf(os.Stderr, "check: %s in the committed file but not run\n", id)
		bad++
	}
	if bad > 0 {
		return 1
	}
	fmt.Fprintln(os.Stderr, "check: every verdict matches tools/claims/results/go.json")
	return 0
}

func short(s string) string {
	if len(s) > 90 {
		return s[:90] + "..."
	}
	return s
}
