// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build (!amd64 && !arm64) || purego

package fec

// No kernels here: the table of products does the work.
var kernels []kernel

// sumRuns is not called: no kernel here has sum.
func sumRuns(dsts, srcs, coeffs [][]byte, l int) { panic("fec: no kernel adds many sources") }
