package flowtls

// 本文件是 2026-12-15 传输层缺陷修复的回归测试（全部非 root、可 -race 运行）。
//
// 覆盖的缺陷：
//   - 服务端首包多条 AppData 记录被丢弃
//   - Windows pending 握手包被回注内核（ACK / 伪 ClientHello）
//   - 客户端未校验 SYN-ACK 的 ISN 标记
//   - deadlineSignal 旧定时器回调误关新 channel
//   - DynamicUsers 空凭据返回公开可推导的兜底 ISN 标记
//   - RemovePasswords 关闭会话但未清理 byAddr
//   - TcpClock.Observe 时间戳回退覆盖
//   - LocalAddr 未使用会话 localIP
//   - IPv6 通配伪装站被强制绑成 IPv4
//   - SNI 仅用于外观（填错不影响配置校验/握手）

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// TestFirstPacketDeliversAllAppDataRecords 钉住首包同段内多条 AppData 全部交付。
func TestFirstPacketDeliversAllAppDataRecords(t *testing.T) {
	const pw = "first-packet-multi-pw"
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
	l.acceptCh = make(chan *Session, 4)
	l.ctx, l.cancel = context.WithCancel(context.Background())
	defer l.cancel()

	// 同一 TCP 段里放两条首包格式的 AppData 记录（模拟 GRO 合并）。
	rec1 := clientCodec.Seal([]byte("pkt-1"))
	rec2 := clientCodec.Seal([]byte("pkt-2"))
	payload := append(append([]byte{}, rec1...), rec2...)

	addr := netip.MustParseAddrPort("203.0.113.21:55011")
	ok := l.handleFirstPacket(addr, ParsedPacket{
		Src: addr.Addr(), Dst: netip.MustParseAddr("10.0.0.10"),
		SrcPort: addr.Port(), DstPort: 8443, Seq: 1000,
		Flags: TCPPSH | TCPACK, Payload: payload,
	})
	if !ok {
		t.Fatal("合法首包应被消费")
	}
	sess := l.sessionFor(addr)
	if sess == nil {
		t.Fatal("首包应建立会话")
	}
	defer sess.Close()

	// 直接从 rx 队列取两条明文字节，验证顺序与内容都保留。
	if got := len(sess.rx); got != 2 {
		t.Fatalf("首包内 2 条 AppData 都应交付，rx 队列中只有 %d 条", got)
	}
	if got := string(<-sess.rx); got != "pkt-1" {
		t.Fatalf("第一条明文应为 pkt-1，得到 %q", got)
	}
	if got := string(<-sess.rx); got != "pkt-2" {
		t.Fatalf("第二条明文应为 pkt-2，得到 %q", got)
	}
}

// TestPendingHandshakePacketsConsumed 钉住 pending 窗口内的纯 ACK 与伪
// ClientHello 被标记为 consumed，避免 Windows 回注内核触发 RST。
func TestPendingHandshakePacketsConsumed(t *testing.T) {
	const pw = "pending-consume-pw"
	tbl, err := newUserTable([]string{pw})
	if err != nil {
		t.Fatal(err)
	}
	l := newTestListener()
	l.creds = tbl
	addr := netip.MustParseAddrPort("203.0.113.22:55012")
	l.pending[addr] = &synState{
		peerISN: 100, ourISN: 200, ts: 1, at: time.Now(),
		isnMark: l.marks()[0],
	}

	// 1) 三次握手第 3 包（纯 ACK）
	if _, consumed := l.handlePacket(ParsedPacket{
		Src: addr.Addr(), Dst: netip.MustParseAddr("10.0.0.10"),
		SrcPort: addr.Port(), DstPort: 8443, Seq: 101, Ack: 201, Flags: TCPACK,
	}); !consumed {
		t.Fatal("pending 四元组的纯 ACK 必须 consumed，否则 Windows 回注触发内核 RST")
	}
	// 2) 伪 ClientHello（0x16 记录，不是 AppData 首包）
	hello := []byte{RecHandshake, 0x03, 0x01, 0x00, 0x02, 0x01, 0x00}
	if _, consumed := l.handlePacket(ParsedPacket{
		Src: addr.Addr(), Dst: netip.MustParseAddr("10.0.0.10"),
		SrcPort: addr.Port(), DstPort: 8443, Seq: 101, Flags: TCPPSH | TCPACK,
		Payload: hello,
	}); !consumed {
		t.Fatal("pending 四元组的伪 ClientHello 必须 consumed")
	}
	// 3) 不在 pending 内的未知包仍不消费（伪装站真实流量要还给内核）
	delete(l.pending, addr)
	if _, consumed := l.handlePacket(ParsedPacket{
		Src: addr.Addr(), Dst: netip.MustParseAddr("10.0.0.10"),
		SrcPort: addr.Port(), DstPort: 8443, Seq: 101, Flags: TCPPSH | TCPACK,
		Payload: hello,
	}); consumed {
		t.Fatal("非 pending、非本协议的数据包不应消费（伪装站依赖回注）")
	}
}

// TestClientAcceptsRewrittenSYNACK 钉住客户端「不校验 SYN-ACK 的 ISN 标记」。
//
// 透明 TCP 代理会改写 SYN-ACK 的 seq/TSval（47→hk1 实测），rev.25 引入的
// 标记校验会把有效 SYN-ACK 静默丢弃、导致握手超时；rev.20 只看 SYN+ACK
// 标志位，这类链路能正常建连。安全由后续首包 AEAD 鉴权保证。
func TestClientAcceptsRewrittenSYNACK(t *testing.T) {
	peer := netip.MustParseAddrPort("203.0.113.23:8443")
	s := newTestSession(peer, 1)
	defer s.Close()
	s.isnMark = 0xABCD

	// 低 16 位等于标记：通过
	if !s.isSYNACKFor(ParsedPacket{Flags: TCPSYN | TCPACK, Seq: 0x1234ABCD}) {
		t.Fatal("ISN 低位等于客户端标记的 SYN-ACK 应通过")
	}
	// 低 16 位被中间设备改写：仍须通过，否则代理链路上永远握不上手
	if !s.isSYNACKFor(ParsedPacket{Flags: TCPSYN | TCPACK, Seq: 0x1234FFFF}) {
		t.Fatal("被改写 ISN 的 SYN-ACK 必须接受（透明 TCP 代理会改写 seq）")
	}
	if s.isSYNACKFor(ParsedPacket{Flags: TCPACK, Seq: 0x1234ABCD}) {
		t.Fatal("非 SYN+ACK 不能当 SYN-ACK")
	}
}

// TestRewrittenMarkSYNACKCompletesHandshake 钉住被中间设备改写 ISN 的
// SYN-ACK 也能推进握手（peerSeq = seq+1、awaitingSYNACK 复位、门闩关闭）。
func TestRewrittenMarkSYNACKCompletesHandshake(t *testing.T) {
	peer := netip.MustParseAddrPort("203.0.113.27:8443")
	s := newTestSession(peer, 1)
	defer s.Close()
	s.awaitingSYNACK.Store(true)
	s.isnMark = 0xABCD
	s.synISN = 0x11110000
	// handleSYNACK 会 close(s.handshakeDone)，手工构造的 Session 必须显式建好
	// 这个 channel，否则会 close(nil) panic。
	s.handshakeDone = make(chan struct{})

	pkt := BuildPacket(peer.Addr(), netip.MustParseAddr("10.0.0.10"),
		peer.Port(), s.localPort, TcpSeg{
			Seq:   0x2222FFFF, // 低 16 位不是 0xABCD（模拟被代理改写）
			Ack:   0x11110001,
			Flags: TCPSYN | TCPACK,
		})
	s.recvFrame(wrapEthernet(pkt))

	s.mu.Lock()
	peerSeq := s.peerSeq
	s.mu.Unlock()
	if peerSeq != 0x22230000 {
		t.Fatalf("被改写的 SYN-ACK 应推进 peerSeq 为 seq+1 (0x22230000)，实际 %#x", peerSeq)
	}
	if s.awaitingSYNACK.Load() {
		t.Fatal("握手完成后 awaitingSYNACK 必须复位为 false")
	}
	select {
	case <-s.handshakeDone:
	default:
		t.Fatal("握手完成后 handshakeDone 必须关闭，否则 exchangeSYN 永久阻塞")
	}
}

// TestDeadlineSignalResetAfterFire 钉住 deadline 复位后不会被已触发但待执行的
// 旧定时器回调提前关闭（generation 防护）。
func TestDeadlineSignalResetAfterFire(t *testing.T) {
	var d deadlineSignal
	// 立刻到期 → 关闭当前 channel
	d.set(time.Now())
	if !isClosedChan(d.wait()) {
		t.Fatal("过去的 deadline 应立即到期")
	}
	// 复位为远期 deadline → 必须生成新 channel 且保持未关闭
	d.set(time.Now().Add(time.Hour))
	ch := d.wait()
	if isClosedChan(ch) {
		t.Fatal("复位为未来 deadline 后不应仍是已关闭状态")
	}
	// 等待一小段时间，验证没有旧回调误关这个新 channel
	time.Sleep(20 * time.Millisecond)
	if isClosedChan(ch) {
		t.Fatal("新 deadline 的 channel 被旧定时器回调误关")
	}
	d.stop()
}

// TestDynamicUsersEmptyMarks 钉住动态用户空凭据时不返回公开可推导的兜底标记。
func TestDynamicUsersEmptyMarks(t *testing.T) {
	cfg := &ServerConfig{
		Listen:       netip.MustParseAddrPort("0.0.0.0:8443"),
		DynamicUsers: true,
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("动态用户空凭据应允许启动: %v", err)
	}
	if marks := cfg.ISNMarks(); len(marks) != 0 {
		t.Fatalf("空凭据不应产生任何 ISN 标记（公开兜底标记等于指纹），得到 %v", marks)
	}
}

// TestRemovePasswordsCleansSessions 钉住删除凭据后会话从 byAddr 立即移除。
func TestRemovePasswordsCleansSessions(t *testing.T) {
	tbl, err := newUserTable([]string{"keep-pw", "drop-pw"})
	if err != nil {
		t.Fatal(err)
	}
	l := newTestListener()
	l.creds = tbl
	// 固定标记让 refreshMarksLocked 直接返回，测试不需要 root/防火墙。
	l.fixedMark = 0xF107

	addrDrop := netip.MustParseAddrPort("203.0.113.24:55014")
	addrKeep := netip.MustParseAddrPort("203.0.113.25:55015")
	dropSess := newTestSession(addrDrop, 1)
	dropSess.credentialPassword = "drop-pw"
	keepSess := newTestSession(addrKeep, 2)
	keepSess.credentialPassword = "keep-pw"
	l.byAddr[addrDrop] = dropSess
	l.byAddr[addrKeep] = keepSess
	defer keepSess.Close()

	if err := l.RemovePasswords([]string{"drop-pw"}); err != nil {
		t.Fatal(err)
	}
	if l.sessionFor(addrDrop) != nil {
		t.Fatal("删除凭据后旧会话必须从 byAddr 移除")
	}
	if !dropSess.closed.Load() {
		t.Fatal("删除凭据后旧会话必须关闭")
	}
	if l.sessionFor(addrKeep) != keepSess || keepSess.closed.Load() {
		t.Fatal("未删除凭据的会话必须保留")
	}
}

// TestTcpClockObservePAWSMonotonic 钉住时间戳回退会被忽略。
func TestTcpClockObservePAWSMonotonic(t *testing.T) {
	clock := NewTcpClock()
	clock.Observe(0xDEADBEEF, true)
	if clock.PeerTS != 0xDEADBEEF {
		t.Fatalf("首次时间戳应记录，得到 %#x", clock.PeerTS)
	}
	// 真实链路里乱序回退只会是相邻的毫秒值（差值远小于 2^31），
	// 不能用跨越半个序列空间的差值测（那在 RFC 7323 序列比较里算「前进」）。
	clock.Observe(0xDEADBE00, true) // 旧包回退
	if clock.PeerTS != 0xDEADBEEF {
		t.Fatalf("回退的时间戳不应覆盖 PeerTS，得到 %#x", clock.PeerTS)
	}
	clock.Observe(0xDEADBEF0, true) // 前进
	if clock.PeerTS != 0xDEADBEF0 {
		t.Fatalf("更新的时间戳应被记录，得到 %#x", clock.PeerTS)
	}
	// 32 位回绕：PeerTS 接近最大值时较小的新值应视为更新
	wrap := &TcpClock{PeerTS: 0xFFFFFFF0}
	wrap.Observe(0x10, true)
	if wrap.PeerTS != 0x10 {
		t.Fatalf("回绕后的新时间戳应被记录，得到 %#x", wrap.PeerTS)
	}
}

// TestSessionLocalAddrUsesSessionLocalIP 钉住 LocalAddr 使用会话 localIP。
func TestSessionLocalAddrUsesSessionLocalIP(t *testing.T) {
	peer := netip.MustParseAddrPort("203.0.113.26:8443")
	s := newTestSession(peer, 1)
	defer s.Close()
	// 会话 localIP 模拟服务端从入包 Dst 继承的地址（与 raw.localIP 故意不同）
	s.localIP = netip.MustParseAddr("203.0.113.99")
	if got := s.LocalAddr().String(); got != "203.0.113.99:8443" {
		t.Fatalf("LocalAddr 应使用会话 localIP，得到 %s", got)
	}
}

// TestMasqueradeIPv6WildcardKeepsV6 钉住 IPv6 通配监听不会被改写成 IPv4。
func TestMasqueradeIPv6WildcardKeepsV6(t *testing.T) {
	crt, key := writeTestCert(t)
	m, err := NewMasquerade("::", 0, MasqueradeConfig{CertificatePath: crt, KeyPath: key}, nil)
	if err != nil {
		t.Skipf("当前环境不支持 IPv6 通配监听，跳过: %v", err)
	}
	defer m.Close()
	if addr := m.Addr().String(); !strings.HasPrefix(addr, "[::]") {
		t.Fatalf("IPv6 通配伪装站应监听 [::]，得到 %s", addr)
	}
}

// TestBuildClientHelloSNIIsCosmetic 钉住 SNI 只是外观：任意（填错的）SNI 都
// 不会让 ClientHello 构造失败，且配置校验不检查 SNI 与服务器是否匹配。
func TestBuildClientHelloSNIIsCosmetic(t *testing.T) {
	hello := BuildClientHello("totally-mismatched.invalid")
	if len(hello) < 5 || hello[0] != RecHandshake {
		t.Fatalf("任意 SNI 都应构造出合法 ClientHello 记录，得到 %d 字节", len(hello))
	}
	// IP 形式的 SNI 按 RFC 6066 省略 SNI 扩展，但同样不报错
	if ipHello := BuildClientHello("203.0.113.7"); len(ipHello) < 5 || ipHello[0] != RecHandshake {
		t.Fatal("IP 形式 SNI 也应构造出合法 ClientHello")
	}
	cfg := ClientConfig{
		Server:   netip.MustParseAddrPort("203.0.113.28:8443"),
		Password: "pw",
		SNI:      "wrong.example.com",
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("SNI 填错不应影响连接配置校验: %v", err)
	}
}

// TestListenFamiliesMatchesAnytls 钉住 ListenIP 地址族语义与 anytls/sing-box 一致：
//   - 0.0.0.0 只启用 IPv4（sing-box 会显式转成 tcp4）；
//   - :: 启用双栈（sing-box 对 :: 使用 tcp + [::]，Go/Linux 下为 v4+v6）；
//   - 具体地址只启用对应族。
func TestListenFamiliesMatchesAnytls(t *testing.T) {
	cases := []struct {
		addr   string
		wantV4 bool
		wantV6 bool
	}{
		{"0.0.0.0", true, false},
		{"::", true, true},
		{"127.0.0.1", true, false},
		{"203.0.113.10", true, false},
		{"::1", false, true},
		{"2001:db8:3e8::1", false, true},
	}
	for _, tc := range cases {
		addr := netip.MustParseAddr(tc.addr)
		v4, v6 := listenFamilies(addr)
		if v4 != tc.wantV4 || v6 != tc.wantV6 {
			t.Errorf("listenFamilies(%s)=(%v,%v)，期望 (%v,%v)",
				tc.addr, v4, v6, tc.wantV4, tc.wantV6)
		}
	}
}

// TestNewServerSessionPreallocWPkt 钉住握手缓冲预分配（避免每包重新分配）。
func TestNewServerSessionPreallocWPkt(t *testing.T) {
	codec, err := NewServerCodec("pw")
	if err != nil {
		t.Fatal(err)
	}
	sess := newServerSession(newTestRawSocket(), codec,
		netip.MustParseAddrPort("203.0.113.29:55019"), 8443,
		1, 2, 3, NewTcpClock(), 0xF107,
		netip.MustParseAddr("10.0.0.10"), "pw", nopLogger{})
	defer sess.Close()
	if cap(sess.wPkt) < txBufCap {
		t.Fatalf("wPkt 应预分配容量 >= %d，实际 %d", txBufCap, cap(sess.wPkt))
	}
}

// TestFrameBudgetLimitsBytes 钉住收包交接队列的字节预算不会超发/泄漏。
func TestFrameBudgetLimitsBytes(t *testing.T) {
	b := newFrameBudget()
	stop := make(chan struct{})

	// 拿光全部预算
	if !b.acquire(frameQueueByteBudget, stop) {
		t.Fatal("空预算应能拿满")
	}
	// 再申请 1 字节应阻塞；关闭 stop 后返回 false 且不泄漏令牌。
	done := make(chan bool, 1)
	go func() { done <- b.acquire(1, stop) }()
	select {
	case <-done:
		t.Fatal("预算用尽后 acquire 不应立即成功")
	case <-time.After(20 * time.Millisecond):
	}
	close(stop)
	select {
	case ok := <-done:
		if ok {
			t.Fatal("stop 关闭后 acquire 应返回 false")
		}
	case <-time.After(time.Second):
		t.Fatal("acquire 未被 stop 唤醒")
	}
	// 归还全部后应可重新拿满
	b.release(frameQueueByteBudget)
	if !b.acquire(frameQueueByteBudget, make(chan struct{})) {
		t.Fatal("释放后预算应恢复可用")
	}
}
