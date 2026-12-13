// SPDX-License-Identifier: Apache-2.0

//go:build ostrakon_testhooks

package main

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"

	ohash "github.com/barum/ostrakon/ostrakon-hash/go"
	oid "github.com/barum/ostrakon/ostrakon-id/go"
)

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errors.New("planted CSPRNG failure") }

// runProbe runs in a child process (see childProbe).
func runProbe(name string) {
	switch name {
	case "id-csprng-fail":
		rand.Reader = failingReader{}
		id, err := oid.New()
		// Reaching this line means the failure did not stop the generator.
		fmt.Printf("OUTPUT %x %v\n", id, err)
	case "hash-pin":
		t := ohash.HashOnly([]byte("4821"))
		fmt.Println(hex.EncodeToString(t[:]))
	default:
		fmt.Fprintln(os.Stderr, "unknown probe", name)
		os.Exit(2)
	}
}

// childProbe re-runs this binary with -probe name and returns stdout, stderr and the exit code.
func childProbe(name string) (string, string, int) {
	exe, err := os.Executable()
	if err != nil {
		panic(err)
	}
	cmd := exec.Command(exe, "-probe", name)
	var so, se strings.Builder
	cmd.Stdout, cmd.Stderr = &so, &se
	err = cmd.Run()
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		code = -1
	}
	return so.String(), se.String(), code
}
