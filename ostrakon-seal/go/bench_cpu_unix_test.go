// SPDX-License-Identifier: Apache-2.0

//go:build unix

package ostrakonseal

import "syscall"

// processCPUSeconds returns user + system CPU time of the whole process
// (all threads, so the Go runtime's GC workers count too), or -1.
func processCPUSeconds() float64 {
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
		return -1
	}
	tv := func(t syscall.Timeval) float64 { return float64(t.Sec) + float64(t.Usec)*1e-6 }
	return tv(ru.Utime) + tv(ru.Stime)
}
