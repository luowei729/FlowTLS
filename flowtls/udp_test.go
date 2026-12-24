package flowtls

import (
	"bytes"
	"net/netip"
	"testing"
	"time"
)

func TestUDPFragmentsSingleAndMulti(t *testing.T) {
	addrFrame, err := EncodeAddressFrame(netip.MustParseAddrPort("203.0.113.10:5353"))
	if err != nil {
		t.Fatalf("EncodeAddressFrame: %v", err)
	}
	const maxDatagram = 1089

	// 1. 单包快速路径（无需分片）
	small := bytes.Repeat([]byte("A"), 200)
	frags, ok := EncodeUDPFragments(42, 7, addrFrame, small, maxDatagram)
	if !ok || len(frags) != 1 {
		t.Fatalf("expected 1 fragment, got ok=%v len=%d", ok, len(frags))
	}
	defrag := NewUDPDefragger()
	sid, gotAddr, gotPayload, ready := defrag.Feed(frags[0])
	if !ready || sid != 42 || !bytes.Equal(gotAddr, addrFrame) || !bytes.Equal(gotPayload, small) {
		t.Fatalf("single packet mismatch: ready=%v sid=%d len=%d", ready, sid, len(gotPayload))
	}

	// 2. 1472B 满载以太网/QUIC 大包（应拆为 2 片，支持乱序 + 重复分片）
	large := make([]byte, 1472)
	for i := range large {
		large[i] = byte(i*31 + 7)
	}
	frags, ok = EncodeUDPFragments(99, 0, addrFrame, large, maxDatagram)
	if !ok || len(frags) != 2 {
		t.Fatalf("expected 2 fragments for 1472B, got ok=%v len=%d", ok, len(frags))
	}
	for i, f := range frags {
		if len(f) > maxDatagram {
			t.Fatalf("frag %d exceeds maxDatagram: %d > %d", i, len(f), maxDatagram)
		}
	}
	// 先喂第 1 片（乱序）+ 重复第 1 片，不应提前重组。
	if _, _, _, ready := defrag.Feed(frags[1]); ready {
		t.Fatalf("should not assemble after only frag 1")
	}
	if _, _, _, ready := defrag.Feed(frags[1]); ready {
		t.Fatalf("duplicate frag 1 must not trigger assembly")
	}
	// 再喂第 0 片，立即完整重组。
	sid, gotAddr, gotPayload, ready = defrag.Feed(frags[0])
	if !ready || sid != 99 || !bytes.Equal(gotAddr, addrFrame) || !bytes.Equal(gotPayload, large) {
		t.Fatalf("reassembled mismatch: ready=%v sid=%d len=%d", ready, sid, len(gotPayload))
	}
}

func TestUDPDefraggerTimeoutAndLimit(t *testing.T) {
	addrFrame, err := EncodeAddressFrame(netip.MustParseAddrPort("198.51.100.1:443"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1000, 0)
	defrag := NewUDPDefragger()
	defrag.nowFn = func() time.Time { return now }

	// 喂入超过上限的残缺分片，验证槽位不会无限增长。
	payload := make([]byte, 1500)
	for i := 1; i <= defragMaxSlots+50; i++ {
		frags, ok := EncodeUDPFragments(uint32(i), uint16(i), addrFrame, payload, 1089)
		if !ok || len(frags) < 2 {
			t.Fatal("encode failed")
		}
		defrag.Feed(frags[0])
		now = now.Add(time.Millisecond)
	}
	if len(defrag.entries) > defragMaxSlots {
		t.Fatalf("entries exceeded cap: %d > %d", len(defrag.entries), defragMaxSlots)
	}

	// 时间前进超过 defragTimeout，再喂一个新包触发淘汰。
	now = now.Add(defragTimeout + time.Second)
	frags, _ := EncodeUDPFragments(99999, 1, addrFrame, payload, 1089)
	defrag.Feed(frags[0])
	if len(defrag.entries) != 1 {
		t.Fatalf("expected expired entries to be purged, got %d", len(defrag.entries))
	}
}
