// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package stream

import "sort"

// rangeSet is a set of uint64 values kept as sorted, disjoint, non-adjacent
// half-open ranges [start, end). It holds packet numbers received, stream bytes
// acknowledged, and stream bytes to send again.
//
// On a clean path a set is a few ranges. On one that loses a fifth of its
// packets, every lost packet of a window of megabytes is a range of its own
// in the bytes to send again and a gap in the bytes acknowledged: thousands
// of ranges, looked up and changed for every packet. So a lookup is a binary
// search and a change is made in place, moving only what lies after it; what
// is taken from the front, as the bytes sent again are, moves nothing.
type rangeSet struct {
	r []span
	n uint64 // how many values the ranges hold
}

type span struct{ start, end uint64 }

// from is the index of the first range that ends after v: the one v is in,
// or the first one above it.
func (s *rangeSet) from(v uint64) int {
	return sort.Search(len(s.r), func(i int) bool { return s.r[i].end > v })
}

// add inserts [start, end), merging what it touches.
func (s *rangeSet) add(start, end uint64) {
	if start >= end {
		return
	}
	// The first range that reaches start: it overlaps or is adjacent.
	i := sort.Search(len(s.r), func(i int) bool { return s.r[i].end >= start })
	j := i
	var had uint64
	for j < len(s.r) && s.r[j].start <= end {
		if s.r[j].start < start {
			start = s.r[j].start
		}
		if s.r[j].end > end {
			end = s.r[j].end
		}
		had += s.r[j].end - s.r[j].start
		j++
	}
	s.n += end - start - had
	if j == i { // it touches none: a range of its own
		s.r = append(s.r, span{})
		copy(s.r[i+1:], s.r[i:])
		s.r[i] = span{start, end}
		return
	}
	s.r[i] = span{start, end}
	if j > i+1 {
		s.r = append(s.r[:i+1], s.r[j:]...)
	}
}

// remove deletes [start, end).
func (s *rangeSet) remove(start, end uint64) {
	if start >= end {
		return
	}
	i := s.from(start)
	if i == len(s.r) || s.r[i].start >= end {
		return // none of it is in the set
	}
	j := i
	var had uint64
	for j < len(s.r) && s.r[j].start < end {
		had += s.r[j].end - s.r[j].start
		j++
	}
	// What stays of the first range touched and of the last.
	var keep [2]span
	k := 0
	if s.r[i].start < start {
		keep[k] = span{s.r[i].start, start}
		k++
	}
	if s.r[j-1].end > end {
		keep[k] = span{end, s.r[j-1].end}
		k++
	}
	for _, x := range keep[:k] {
		had -= x.end - x.start
	}
	s.n -= had
	switch {
	case k == j-i: // trimmed where they are
		copy(s.r[i:j], keep[:k])
	case k < j-i:
		if i == 0 && k == 0 {
			s.r = s.r[j:] // from the front: nothing moves
			return
		}
		copy(s.r[i:], keep[:k])
		s.r = append(s.r[:i+k], s.r[j:]...)
	default: // one range cut in two
		s.r = append(s.r, span{})
		copy(s.r[i+2:], s.r[i+1:])
		s.r[i], s.r[i+1] = keep[0], keep[1]
	}
}

// contains reports whether v is in the set.
func (s *rangeSet) contains(v uint64) bool {
	i := s.from(v)
	return i < len(s.r) && s.r[i].start <= v
}

// covers reports whether all of [start, end) is in the set.
func (s *rangeSet) covers(start, end uint64) bool {
	if start >= end {
		return true
	}
	i := s.from(start)
	return i < len(s.r) && s.r[i].start <= start && end <= s.r[i].end
}

// prefixEnd is the end of the range that starts at from, or from itself when
// from is not in the set: how far the set runs on unbroken from there.
func (s *rangeSet) prefixEnd(from uint64) uint64 {
	if i := s.from(from); i < len(s.r) && s.r[i].start <= from {
		return s.r[i].end
	}
	return from
}

// overlapping returns the ranges that have values in [start, end). They are
// the set's own: to read, not to keep across a change to it.
func (s *rangeSet) overlapping(start, end uint64) []span {
	if start >= end {
		return nil
	}
	i := s.from(start)
	j := i
	for j < len(s.r) && s.r[j].start < end {
		j++
	}
	return s.r[i:j]
}

// first returns the lowest range.
func (s *rangeSet) first() (span, bool) {
	if len(s.r) == 0 {
		return span{}, false
	}
	return s.r[0], true
}

// trimBelow drops everything below v.
func (s *rangeSet) trimBelow(v uint64) { s.remove(0, v) }

// keepNewest drops the lowest ranges until at most n remain.
func (s *rangeSet) keepNewest(n int) {
	if len(s.r) > n {
		for _, x := range s.r[:len(s.r)-n] {
			s.n -= x.end - x.start
		}
		s.r = append(s.r[:0:0], s.r[len(s.r)-n:]...)
	}
}

// size is how many values the set holds.
func (s *rangeSet) size() uint64 { return s.n }
