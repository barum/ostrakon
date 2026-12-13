// SPDX-License-Identifier: Apache-2.0

//go:build !ostrakon_testhooks

// Without -tags ostrakon_testhooks the OstrakonID test clock (SetNowMSForTesting) does not exist, so
// this build only re-runs the program with the tag, passing every argument through.
package main

import (
	"fmt"
	"os"
	"os/exec"
	"runtime/debug"
)

func main() {
	pkg := "github.com/barum/ostrakon/tools/claims/go"
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Path != "" {
		pkg = bi.Path
	}
	args := append([]string{"run", "-tags", "ostrakon_testhooks", pkg}, os.Args[1:]...)
	cmd := exec.Command("go", args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if err := cmd.Run(); err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			os.Exit(ee.ExitCode())
		}
		fmt.Fprintln(os.Stderr, "claims: re-running with -tags ostrakon_testhooks:", err)
		os.Exit(1)
	}
}
