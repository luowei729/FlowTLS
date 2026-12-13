package flowtls

// 本文件为核心传输层缺陷修复的回归测试（全部非 root、可在 -race 下稳定运行）。

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"
)

// TestBuildPacketInto4In6NoPanic 钉住 4-in-6 地址（::ffff:a.b.c.d）不触发 As4() panic。
func TestBuildPacketInto4In6NoPanic(t *testing.T) {
	src4in6 := netip.MustParseAddr("::ffff:198.51.100.1")
	dst4in6 := netip.MustParseAddr("::ffff:203.0.113.2")

	pkt := BuildPacket(src4in6, dst4in6, 51234, 8443, TcpSeg{
		Seq:     0x12345678,
		Ack:     0x9abcdef0,
		Flags:   TCPPSH | TCPACK,
		IPID:    0x1234,
		Window:  32768,
		Payload: []byte("hello"),
	})
	if len(pkt) < IPHdrLen+TCPHdrWithTS+5 {
		t.Fatalf("构造出的 IPv4 报文过短：%d", len(pkt))
	}
	if pkt[0]>>4 != 4 {
		t.Fatalf("4-in-6 地址必须按 IPv4 构造，得到版本 %d", pkt[0]>>4)
	}
}

// TestBuildPacketIntoIPv6ClearsFlowLabel 钉住 IPv6 复用脏缓冲时清零 out[1:4]。
func TestBuildPacketIntoIPv6ClearsFlowLabel(t *testing.T) {
	src := netip.MustParseAddr("2001:db8::1")
	dst := netip.MustParseAddr("2001:db8::2")

	// 故意填满 0xFF 模拟被其它报文写过的复用切片。
	dirty := make([]byte, 256)
	for i := range dirty {
		dirty[i] = 0xFF
	}
	pkt := BuildPacketInto(dirty[:0], src, dst, 51234, 8443, TcpSeg{
		Seq:     1,
		Flags:   TCPACK,
		Window:  32768,
		Payload: []byte("v6"),
	})
	if pkt[0] != 0x60 || pkt[1] != 0 || pkt[2] != 0 || pkt[3] != 0 {
		t.Fatalf("IPv6 头前 4 字节应为 60 00 00 00，实际 %02x %02x %02x %02x",
			pkt[0], pkt[1], pkt[2], pkt[3])
	}
}

// TestSessionSetReadDeadlineWakesBlockedRead 钉住 SetReadDeadline 能立刻唤醒阻塞中的 ReadFrom。
func TestSessionSetReadDeadlineWakesBlockedRead(t *testing.T) {
	peer := netip.MustParseAddrPort("203.0.113.9:8443")
	s := newTestSession(peer, 100)
	defer s.Close()

	errCh := make(chan error, 1)
	go func() {
		buf := make([]byte, 128)
		_, _, err := s.ReadFrom(buf)
		errCh <- err
	}()

	// 确保 ReadFrom 已进入无超时阻塞态。
	time.Sleep(30 * time.Millisecond)
	select {
	case err := <-errCh:
		t.Fatalf("未设置 deadline 前 ReadFrom 不应返回：%v", err)
	default:
	}

	// 另一协程将 deadline 设为当前时刻，ReadFrom 必须立即返回超时错误。
	_ = s.SetReadDeadline(time.Now())
	select {
	case err := <-errCh:
		var ne net.Error
		if !errors.As(err, &ne) || !ne.Timeout() {
			t.Fatalf("应返回 net.Error 超时，实际：%v", err)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("SetReadDeadline(time.Now()) 没有唤醒阻塞中的 ReadFrom")
	}

	// 清除 deadline 后再次 ReadFrom，能正常收到新投递的数据。
	_ = s.SetReadDeadline(time.Time{})
	s.rx <- []byte("ok")
	buf := make([]byte, 16)
	n, _, err := s.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "ok" {
		t.Fatalf("清零 deadline 后读取失败：n=%d err=%v", n, err)
	}
}

// TestHandleFirstPacketAdvancesPeerSeq 钉住首包推进 peerSeq（含 HandshakeNone 高半区 ISN）。
func TestHandleFirstPacketAdvancesPeerSeq(t *testing.T) {
	const pw = "test-peer-seq-pw"
	tbl, err := newUserTable([]string{pw})
	if err != nil {
		t.Fatal(err)
	}
	clientCodec, err := NewClientCodec(pw)
	if err != nil {
		t.Fatal(err)
	}

	// 1) HandshakeNone 场景：没有 pending，客户端首包序列号落在高半区（> 0x80000000）。
	l := newTestListener()
	l.creds = tbl
	l.acceptCh = make(chan *Session, 4)
	l.ctx, l.cancel = context.WithCancel(context.Background())
	defer l.cancel()

	clientAddr := netip.MustParseAddrPort("203.0.113.11:55001")
	firstPayload := clientCodec.Seal([]byte("quic-initial"))
	const highSeq uint32 = 0x9000_0001
	consumed := l.handleFirstPacket(clientAddr, ParsedPacket{
		Src:     clientAddr.Addr(),
		Dst:     netip.MustParseAddr("10.0.0.10"),
		SrcPort: clientAddr.Port(),
		DstPort: 8443,
		Seq:     highSeq,
		Flags:   TCPPSH | TCPACK,
		Payload: firstPayload,
	})
	if !consumed {
		t.Fatal("合法首包应被消费")
	}
	sess := l.sessionFor(clientAddr)
	if sess == nil {
		t.Fatal("首包应建立会话")
	}
	defer sess.Close()

	wantSeq := highSeq + uint32(len(firstPayload))
	sess.mu.Lock()
	gotSeq := sess.peerSeq
	sess.mu.Unlock()
	if gotSeq != wantSeq {
		t.Fatalf("HandshakeNone 首包后 peerSeq=%#x，期望 %#x（未推进会卡死在 1）", gotSeq, wantSeq)
	}

	// 下一个数据包必须继续正常推进 peerSeq。
	nextPayload := clientCodec.Seal([]byte("quic-pkt-2"))
	sess.handleIncoming(ParsedPacket{
		Src:     clientAddr.Addr(),
		Dst:     netip.MustParseAddr("10.0.0.10"),
		SrcPort: clientAddr.Port(),
		DstPort: 8443,
		Seq:     wantSeq,
		Flags:   TCPPSH | TCPACK,
		Payload: nextPayload,
	})
	sess.mu.Lock()
	gotSeq2 := sess.peerSeq
	sess.mu.Unlock()
	if gotSeq2 != wantSeq+uint32(len(nextPayload)) {
		t.Fatalf("后续包未推进 peerSeq：得到 %#x，期望 %#x", gotSeq2, wantSeq+uint32(len(nextPayload)))
	}
}

// TestListenerFlushPendingACKsKeepsUnflushedSession 钉住服务端延迟 ACK 集合不被过早清空。
func TestListenerFlushPendingACKsKeepsUnflushedSession(t *testing.T) {
	peer := netip.MustParseAddrPort("203.0.113.12:55002")
	s := newTestSession(peer, 1)
	defer s.Close()

	// 模拟本轮仅收到 1 个数据段、刚发过 ACK（未满 40ms）。
	s.mu.Lock()
	s.ackPend = 1
	s.lastAck = time.Now()
	s.mu.Unlock()

	pending := map[*Session]struct{}{s: {}}
	flushPendingACKs(pending)

	if _, still := pending[s]; !still {
		t.Fatal("未满 40ms 且仅 1 包时，会话必须留在 pendingAck 等待 5ms 心跳补发")
	}
	if !s.hasPendingACK() {
		t.Fatal("未满 40ms 时 ackPend 不应被清零")
	}

	// 模拟已过 50ms，下一次心跳必须触发 sendPureACK 并移出集合。
	s.mu.Lock()
	s.lastAck = time.Now().Add(-50 * time.Millisecond)
	s.mu.Unlock()

	flushPendingACKs(pending)
	if _, still := pending[s]; still {
		t.Fatal("触发延迟 ACK 后会话应从 pendingAck 移出")
	}
	if s.hasPendingACK() {
		t.Fatal("超过 40ms 后必须发送纯 ACK 并清零 ackPend")
	}
}

// TestListenerAcceptQueueFullDoesNotBlock 钉住 acceptCh 满时不阻塞全局 recvLoop。
func TestListenerAcceptQueueFullDoesNotBlock(t *testing.T) {
	const pw = "test-accept-full-pw"
	tbl, err := newUserTable([]string{pw})
	if err != nil {
		t.Fatal(err)
	}
	clientCodec, err := NewClientCodec(pw)
	if err != nil {
		t.Fatal(err)
	}

	l := newTestListener()
	l.creds = tbl
	l.acceptCh = make(chan *Session, 1)
	l.ctx, l.cancel = context.WithCancel(context.Background())
	defer l.cancel()

	// 先占满 acceptCh。
	dummy := newTestSession(netip.MustParseAddrPort("203.0.113.1:50000"), 1)
	defer dummy.Close()
	l.acceptCh <- dummy

	done := make(chan bool, 1)
	clientAddr := netip.MustParseAddrPort("203.0.113.13:55003")
	go func() {
		ok := l.handleFirstPacket(clientAddr, ParsedPacket{
			Src:     clientAddr.Addr(),
			Dst:     netip.MustParseAddr("10.0.0.10"),
			SrcPort: clientAddr.Port(),
			DstPort: 8443,
			Seq:     1000,
			Flags:   TCPPSH | TCPACK,
			Payload: clientCodec.Seal([]byte("initial")),
		})
		done <- ok
	}()

	select {
	case ok := <-done:
		if !ok {
			t.Fatal("合法首包应返回 consumed=true")
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("acceptCh 满时 handleFirstPacket 阻塞了全局收包协程")
	}
	if l.sessionFor(clientAddr) != nil {
		t.Fatal("因 acceptCh 满而放弃的会话必须从 byAddr 清理")
	}
}
