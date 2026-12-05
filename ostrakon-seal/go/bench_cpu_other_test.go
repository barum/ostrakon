// SPDX-License-Identifier: Apache-2.0

//go:build !unix

package ostrakonseal

// processCPUSeconds has no implementation off unix; the harness prints n/a.
func processCPUSeconds() float64 { return -1 }
