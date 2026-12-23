// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build race

package stream

// underRace is true when the tests run under the race detector, which slows
// the code several times over. What a test holds to the clock -- a rate, a
// loss found only because an acknowledgement came late -- then says nothing
// of the code; such a test runs all the same, for the detector's sake, and
// leaves that one check out.
const underRace = true
