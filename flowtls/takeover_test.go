package flowtls

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestClientHelloAuthRoundTripAndTamper 验证方案 B 的 ClientHello HMAC 鉴权编解码、
// 错密码拒绝与篡改检测。
func TestClientHelloAuthRoundTripAndTamper(t *testing.T) {
	c, err := NewClientCodec("secret-plan-b")
	if err != nil {
		t.Fatal(err)
	}
	other, err := NewServerCodec("other-password")
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewServerCodec("secret-plan-b")
	if err != nil {
		t.Fatal(err)
	}

	ch := BuildClientHelloWithAuth("example.com", c.AuthID(), c.ClientHelloKey())
	rnd, sid, ok := ParseClientHelloAuth(ch)
	if !ok {
		t.Fatalf("ParseClientHelloAuth 应成功解析带鉴权的 ClientHello（len=%d）", len(ch))
	}
	if !VerifyClientHelloAuth(rnd, sid, srv.AuthID(), srv.ClientHelloKey()) {
		t.Fatal("同密码服务端应通过 ClientHello HMAC 校验")
	}
	if VerifyClientHelloAuth(rnd, sid, other.AuthID(), other.ClientHelloKey()) {
		t.Fatal("不同密码绝不应通过 ClientHello HMAC 校验")
	}

	// 篡改 random 任意 1 bit，HMAC 必须失败（防重放与完整性保护）
	badRnd := rnd
	badRnd[15] ^= 0x01
	if VerifyClientHelloAuth(badRnd, sid, srv.AuthID(), srv.ClientHelloKey()) {
		t.Fatal("篡改 random 后 HMAC 必须失败")
	}
	// 篡改 session_id 的 HMAC 段，必须失败
	badSid := sid
	badSid[31] ^= 0x80
	if VerifyClientHelloAuth(rnd, badSid, srv.AuthID(), srv.ClientHelloKey()) {
		t.Fatal("篡改 session_id 后 HMAC 必须失败")
	}

	// 无鉴权的普通随机 ClientHello 不应通过校验
	plainCH := BuildClientHello("example.com")
	pRnd, pSid, ok := ParseClientHelloAuth(plainCH)
	if !ok {
		t.Fatal("普通 ClientHello 也应能解析出 random 与 session_id")
	}
	if VerifyClientHelloAuth(pRnd, pSid, srv.AuthID(), srv.ClientHelloKey()) {
		t.Fatal("随机 session_id 不应误通过 HMAC 校验")
	}
}

// TestUserTableVerifyClientHello 验证多凭据表在增删用户后 ClientHello HMAC 查表准确无误。
func TestUserTableVerifyClientHello(t *testing.T) {
	tbl, err := newUserTable([]string{"pw-alpha", "pw-beta"})
	if err != nil {
		t.Fatal(err)
	}
	cAlpha, _ := NewClientCodec("pw-alpha")
	cGamma, _ := NewClientCodec("pw-gamma")

	chAlpha := BuildClientHelloWithAuth("example.com", cAlpha.AuthID(), cAlpha.ClientHelloKey())
	rndA, sidA, ok := ParseClientHelloAuth(chAlpha)
	if !ok {
		t.Fatal("解析 chAlpha 失败")
	}
	e, hit := tbl.verifyClientHello(rndA, sidA)
	if !hit || e.password != "pw-alpha" {
		t.Fatalf("应命中 pw-alpha，得到 hit=%v entry=%v", hit, e)
	}

	// 动态添加 pw-gamma 后应能命中
	if err := tbl.add("pw-gamma"); err != nil {
		t.Fatal(err)
	}
	chGamma := BuildClientHelloWithAuth("example.com", cGamma.AuthID(), cGamma.ClientHelloKey())
	rndG, sidG, _ := ParseClientHelloAuth(chGamma)
	if e, hit := tbl.verifyClientHello(rndG, sidG); !hit || e.password != "pw-gamma" {
		t.Fatalf("动态添加后应命中 pw-gamma，得到 hit=%v", hit)
	}

	// 删除 pw-alpha 后应立即拒绝
	if !tbl.remove("pw-alpha") {
		t.Fatal("删除 pw-alpha 应返回 true")
	}
	if _, hit := tbl.verifyClientHello(rndA, sidA); hit {
		t.Fatal("删除后的凭据不应再通过 ClientHello 鉴权")
	}
}

// TestMasqueradeTakeoverVsRealBrowser 验证方案 B 同端口伪装站双路径：
//  1. 携带合法 HMAC 的 ClientHello 被 Takeover 静默接管，伪装站不发送 TLS Alert（客户端立即读到 0 字节 EOF）；
//  2. 真实浏览器 TLS 1.3 连接经 prefixConn 回放后，正常完成握手并拿到 HTTP 200 nginx 响应。
func TestMasqueradeTakeoverVsRealBrowser(t *testing.T) {
	certPath, keyPath := writeSelfSignedCert(t)
	cliCodec, err := NewClientCodec("masq-takeover-secret")
	if err != nil {
		t.Fatal(err)
	}
	srvTable, err := newUserTable([]string{"masq-takeover-secret"})
	if err != nil {
		t.Fatal(err)
	}

	tookOver := make(chan netip.AddrPort, 4)
	masq, err := NewMasquerade("127.0.0.1", 0, MasqueradeConfig{
		CertificatePath: certPath,
		KeyPath:         keyPath,
		Takeover: func(client netip.AddrPort, hello []byte) bool {
			rnd, sid, ok := ParseClientHelloAuth(hello)
			if !ok {
				return false
			}
			if _, matched := srvTable.verifyClientHello(rnd, sid); !matched {
				return false
			}
			tookOver <- client
			return true
		},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer masq.Close()
	go masq.Serve()

	addr := masq.Addr().String()

	// 场景 1：FlowTLS 客户端发送带 HMAC 的 ClientHello → 被 Takeover 静默接管，绝无 TLS Alert
	rawConn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	ch := BuildClientHelloWithAuth("example.com", cliCodec.AuthID(), cliCodec.ClientHelloKey())
	if _, err := rawConn.Write(ch); err != nil {
		_ = rawConn.Close()
		t.Fatal(err)
	}
	_ = rawConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	resp, readErr := io.ReadAll(rawConn)
	_ = rawConn.Close()
	if readErr != nil {
		t.Fatalf("静默接管后应干净 EOF，不应出错: %v", readErr)
	}
	if len(resp) != 0 {
		t.Fatalf("静默接管绝不能发送 TLS Alert 或响应数据，实际收到 %d 字节: %x", len(resp), resp)
	}
	select {
	case got := <-tookOver:
		if !got.IsValid() || got.Port() == 0 {
			t.Fatalf("Takeover 收到的客户端地址非法: %v", got)
		}
	case <-time.After(time.Second):
		t.Fatal("未收到预期的 Takeover 回调")
	}

	// 场景 2：真实浏览器 TLS 1.3 请求 → 放行并正常返回 nginx 欢迎页
	tlsConn, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", addr, &tls.Config{
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS13,
	})
	if err != nil {
		t.Fatalf("真实浏览器 TLS 1.3 握手失败: %v", err)
	}
	defer tlsConn.Close()
	_ = tlsConn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := tlsConn.Write([]byte("GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(tlsConn)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), "HTTP/1.1 200 OK") || !strings.Contains(string(body), "Server: nginx") {
		t.Fatalf("真实浏览器未收到预期的伪装站响应:\n%s", string(body))
	}
}

// TestTakeoverDoesNotKillNewSession 回归测试：若 AF_PACKET 的 handleFirstPacket
// 先于 Masquerade.TakeoverClientHello 建立新会话，TakeoverClientHello 绝不能误杀它。
func TestTakeoverDoesNotKillNewSession(t *testing.T) {
	tbl, err := newUserTable([]string{"race-secret"})
	if err != nil {
		t.Fatal(err)
	}
	cliCodec, err := NewClientCodec("race-secret")
	if err != nil {
		t.Fatal(err)
	}
	peer := netip.MustParseAddrPort("198.51.100.7:54321")
	sess := &Session{
		peer:    peer,
		closeCh: make(chan struct{}),
		rx:      make(chan []byte, 4),
	}
	l := &Listener{
		port:   443,
		creds:  tbl,
		byAddr: map[netip.AddrPort]*Session{peer: sess},
	}

	prev := rulesBackendEnabled
	rulesBackendEnabled = false
	defer func() { rulesBackendEnabled = prev }()

	ch := BuildClientHelloWithAuth("example.com", cliCodec.AuthID(), cliCodec.ClientHelloKey())
	if !l.TakeoverClientHello(peer, ch) {
		t.Fatal("合法 ClientHello 应返回 true")
	}
	if sess.closed.Load() {
		t.Fatal("TakeoverClientHello 绝不能关闭刚刚建立的新会话")
	}
	if got := l.sessionFor(peer); got != sess {
		t.Fatal("TakeoverClientHello 绝不能把刚建立的新会话从 byAddr 移除")
	}
}

// TestFirstPacketClockLeadsKernelTSForPAWS 回归测试：内核代握接管后，
// 服务端初始 TSval 必须显著超前于 p.TSecr（至少 5000ms），避免比内核
// 刚发出的纯 ACK TSval 小而触发 RFC 7323 PAWS 丢包。
func TestFirstPacketClockLeadsKernelTSForPAWS(t *testing.T) {
	const tsecr uint32 = 2241148134
	clock := NewTcpClockAt(tsecr + 5000 + 2)
	got := clock.TSVal()
	// 无符号差值应在 [5000, 10000] 毫秒区间内
	diff := got - tsecr
	if diff < 5000 || diff > 10000 {
		t.Fatalf("接管后初始 TSval 应超前 p.TSecr 5000ms 以上，p.TSecr=%d got=%d diff=%d", tsecr, got, diff)
	}
}

// TestSessionReassemblesSplitTCPRecords 回归测试：模拟 Split-TCP 透明代理（MSS=1400）
// 将 50 条 1200B 载荷的 TLS Record 重新切段为固定 1400B TCP 段发送，验证接收侧
// 50/50 全部正确解密（0% 假丢包），以及中间发生真实丢包时能立刻丢弃残片不卡死。
func TestSessionReassemblesSplitTCPRecords(t *testing.T) {
	srvCodec, err := NewServerCodec("repack-secret")
	if err != nil {
		t.Fatal(err)
	}
	cliCodec, err := NewClientCodec("repack-secret")
	if err != nil {
		t.Fatal(err)
	}
	cliCodec.MarkEstablished()

	sess := &Session{
		codec:   cliCodec,
		clock:   NewTcpClock(),
		rx:      make(chan []byte, 128),
		closeCh: make(chan struct{}),
	}

	const count = 50
	var stream []byte
	for i := 0; i < count; i++ {
		plain := make([]byte, 1200)
		plain[0] = byte(i)
		plain[1199] = byte(i ^ 0xA5)
		stream = append(stream, srvCodec.Seal(plain)...)
	}

	// 按 MSS=1400 字节强行切段喂给 handleIncoming
	var seq uint32 = 10000
	for off := 0; off < len(stream); off += 1400 {
		end := off + 1400
		if end > len(stream) {
			end = len(stream)
		}
		seg := stream[off:end]
		sess.handleIncoming(ParsedPacket{
			Seq:     seq,
			Flags:   TCPPSH | TCPACK,
			Payload: seg,
		})
		seq += uint32(len(seg))
	}

	if got := len(sess.rx); got != count {
		t.Fatalf("Split-TCP 重切后应完整解出 %d 条记录，实际解出 %d 条", count, got)
	}
	for i := 0; i < count; i++ {
		plain := <-sess.rx
		if len(plain) != 1200 || plain[0] != byte(i) || plain[1199] != byte(i^0xA5) {
			t.Fatalf("第 %d 条解密内容不匹配", i)
		}
	}

	// 验证真实丢包后不卡死：先喂半截记录，再跳序号喂一条「半截垃圾密文 + 完整记录 B」
	// 确认失步重同步扫描能跳过开头垃圾字节，立即解出紧随其后的完整记录 B（不发生连锁丢包）。
	recA := srvCodec.Seal([]byte("packet-A-partial"))
	recB := srvCodec.Seal([]byte("packet-B-after-gap"))
	sess.handleIncoming(ParsedPacket{Seq: seq, Flags: TCPPSH | TCPACK, Payload: recA[:10]})
	mixed := append([]byte{0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33}, recB...)
	// 跳过 500 字节模拟丢包；单个乱序包会暂存至 rxOOO，超过 rxOOOMaxWait(10ms) 自动跳过空洞并重同步解包。
	sess.handleIncoming(ParsedPacket{Seq: seq + 500, Flags: TCPPSH | TCPACK, Payload: mixed})
	sess.flushExpiredOOO(time.Now().Add(rxOOOMaxWait + time.Millisecond))
	select {
	case got := <-sess.rx:
		if string(got) != "packet-B-after-gap" {
			t.Fatalf("丢包跳序号+半截密文开头后应重同步解出下一条记录，实际得到 %q", string(got))
		}
	default:
		t.Fatal("丢包跳序号+半截密文开头后未能重同步恢复解包")
	}
}

// TestSessionReassemblesOutOfOrderSplitTCP 回归测试：
// 模拟 Split-TCP 透明代理按 1388B 重切后又经公网 ECMP 产生高频 1~3 包微乱序
// （按真实抓包序列 [0, 2, 3, 1, 4, 6, 5, ...] 乱序投递），验证 100%（0 丢包）还原全部记录。
func TestSessionReassemblesOutOfOrderSplitTCP(t *testing.T) {
	srvCodec, err := NewServerCodec("ooo-repack-secret")
	if err != nil {
		t.Fatal(err)
	}
	cliCodec, err := NewClientCodec("ooo-repack-secret")
	if err != nil {
		t.Fatal(err)
	}
	cliCodec.MarkEstablished()

	sess := &Session{
		codec:   cliCodec,
		clock:   NewTcpClock(),
		rx:      make(chan []byte, 128),
		closeCh: make(chan struct{}),
	}

	const count = 40
	var stream []byte
	for i := 0; i < count; i++ {
		plain := make([]byte, 1164)
		plain[0] = byte(i)
		plain[1163] = byte(i ^ 0x5A)
		stream = append(stream, srvCodec.Seal(plain)...)
	}

	// 按 1388B 切段
	type segItem struct {
		seq  uint32
		data []byte
	}
	var segs []segItem
	var seq uint32 = 50000
	for off := 0; off < len(stream); off += 1388 {
		end := off + 1388
		if end > len(stream) {
			end = len(stream)
		}
		segs = append(segs, segItem{seq: seq, data: stream[off:end]})
		seq += uint32(end - off)
	}

	// 按真实 ECMP 抓包模式打乱顺序：每 4 个包重排为 [0, 2, 3, 1]
	var order []segItem
	for i := 0; i < len(segs); i += 4 {
		if i+3 < len(segs) {
			order = append(order, segs[i], segs[i+2], segs[i+3], segs[i+1])
		} else {
			order = append(order, segs[i:]...)
		}
	}

	for _, sg := range order {
		sess.handleIncoming(ParsedPacket{
			Seq:     sg.seq,
			Flags:   TCPPSH | TCPACK,
			Payload: sg.data,
		})
	}

	if got := len(sess.rx); got != count {
		t.Fatalf("ECMP 乱序 + Split-TCP 切段后应 100%% 解出 %d 条记录，实际 %d 条", count, got)
	}
	for i := 0; i < count; i++ {
		plain := <-sess.rx
		if len(plain) != 1164 || plain[0] != byte(i) || plain[1163] != byte(i^0x5A) {
			t.Fatalf("第 %d 条乱序重组后解密内容不匹配", i)
		}
	}
}

// TestSessionPeerWindowThrottle 验证透明代理小初始窗口防超窗护栏：
//   - 小窗口满载时会等待新 ACK 并在收到 ACK 后立刻唤醒放行；
//   - 无 ACK 时最多等待 peerWinMaxWait(15ms) 自动放行，绝不死锁；
//   - 直连大窗口（>= 2MB）直接零延迟放行。
func TestSessionPeerWindowThrottle(t *testing.T) {
	sess := &Session{
		clock:      NewTcpClock(),
		seq:        100000,
		peerAck:    34000, // 在途 66000B，已超过 65536B 小窗口
		peerWScale: 9,
		peerWin:    128 << 9, // 65536B（模拟 Split-TCP 透明代理初期窗口）
		peerWinCh:  make(chan struct{}, 1),
		closeCh:    make(chan struct{}),
	}

	// 1. 收到 ACK 推进 peerAck 后应立刻唤醒，耗时远小于 peerWinMaxWait
	go func() {
		time.Sleep(2 * time.Millisecond)
		sess.handleIncoming(ParsedPacket{
			Flags:  TCPACK,
			Ack:    100000,
			Window: 256,
		})
	}()
	start := time.Now()
	sess.waitPeerWindow(1200)
	if elapsed := time.Since(start); elapsed >= 12*time.Millisecond {
		t.Fatalf("收到新 ACK 后应立即唤醒，实际耗时 %v", elapsed)
	}

	// 2. 无 ACK 时最多等待 peerWinMaxWait(60ms) 自动放行，不死锁
	sess.mu.Lock()
	sess.seq = 200000
	sess.peerAck = 100000
	sess.peerWin = 65536
	sess.mu.Unlock()
	start = time.Now()
	sess.waitPeerWindow(1200)
	if elapsed := time.Since(start); elapsed < 45*time.Millisecond || elapsed > 200*time.Millisecond {
		t.Fatalf("无 ACK 时应在 ~60ms 后超时放行，实际耗时 %v", elapsed)
	}

	// 3. 大窗口（>= 2MB，直连 FakeTCP）直接零等待放行
	sess.mu.Lock()
	sess.peerWin = 65535 << 9
	sess.mu.Unlock()
	start = time.Now()
	sess.waitPeerWindow(1200)
	if elapsed := time.Since(start); elapsed > 2*time.Millisecond {
		t.Fatalf("直连大窗口应零等待放行，实际耗时 %v", elapsed)
	}

	// 4. Timestamp 选项自适应：NoTS=true 时应产出 20 字节标准 TCP 头（不含 TS）
	src := netip.MustParseAddr("198.51.100.1")
	dst := netip.MustParseAddr("203.0.113.10")
	pkt := BuildPacketInto(nil, src, dst, 50000, 443, TcpSeg{
		Seq:     1,
		Ack:     2,
		Flags:   TCPPSH | TCPACK,
		Window:  1024,
		NoTS:    true,
		Payload: []byte("hello"),
	})
	if len(pkt) != IPHdrLen+20+5 {
		t.Fatalf("NoTS=true 应生成 20B TCP 头（总长 %d），实际 %d", IPHdrLen+20+5, len(pkt))
	}
}

// TestL3SACKAndDupAckRetransmit 验证方案 A（L3 双态自适应精准补洞）：
//  1. parseTCPHeader 正确解析 RFC 2018 TCP SACK（kind=5）多组区间且零堆分配；
//  2. 小窗口激活 l3Mode 后，发出的段记录在 txRing 中；收到 SACK 时毫秒级精准重发缺失段，
//     携带最新 TSval（防 PAWS 丢弃）且不推进 s.seq；
//  3. 收到 3×DUP-ACK 时重发队头最早未确认段；收到推进 ACK 后自动回收 txRing；
//  4. 直连大窗口（>= 2MB）且无 SACK 时 l3Mode=false，txRing 为空、零重传零开销。
func TestL3SACKAndDupAckRetransmit(t *testing.T) {
	// 1) 验证 TCP SACK 选项（kind=5）解析
	src := netip.MustParseAddr("203.0.113.10")
	dst := netip.MustParseAddr("198.51.100.7")
	// 构造含 TS(12B) + NOP,NOP + SACK(2+16=18B) 共 32B TCP 选项的报文
	opts := make([]byte, 32)
	writeTSOption(opts[0:12], 123456, 654321)
	opts[12] = 0x01 // NOP
	opts[13] = 0x01 // NOP
	opts[14] = 0x05 // SACK kind
	opts[15] = 18   // 2 + 2*8
	binary.BigEndian.PutUint32(opts[16:20], 2000)
	binary.BigEndian.PutUint32(opts[20:24], 3000)
	binary.BigEndian.PutUint32(opts[24:28], 4000)
	binary.BigEndian.PutUint32(opts[28:32], 5000)
	rawIP := BuildPacket(src, dst, 443, 50000, TcpSeg{
		Seq:     100,
		Ack:     1000,
		Flags:   TCPACK,
		Window:  129,
		Options: opts,
	})
	// 拼 14B 以太网头送入 ParseFrame
	eth := make([]byte, 14+len(rawIP))
	binary.BigEndian.PutUint16(eth[12:14], 0x0800)
	copy(eth[14:], rawIP)
	parsed, ok := ParseFrame(eth)
	if !ok {
		t.Fatal("ParseFrame 解析含 SACK 的报文失败")
	}
	if parsed.SACKCount != 2 || parsed.SACKs[0] != [2]uint32{2000, 3000} || parsed.SACKs[1] != [2]uint32{4000, 5000} {
		t.Fatalf("SACK 解析结果错误: count=%d sacks=%v", parsed.SACKCount, parsed.SACKs)
	}

	// 2) 验证 L3 模式下 SACK 精准补洞 + 最新 TSval（防 PAWS）+ 不推进 seq
	var captured [][]byte
	sess := &Session{
		localIP:    src,
		peer:       netip.AddrPortFrom(dst, 50000),
		localPort:  443,
		remotePort: 50000,
		clock:      NewTcpClockAt(10000),
		seq:        1000,
		peerAck:    1000,
		peerSeq:    500,
		peerWScale: 9,
		peerWin:    129 << 9, // 66KB 小窗口
		l3Mode:     true,
		rx:         make(chan []byte, 16),
		closeCh:    make(chan struct{}),
		retxSink: func(pkts [][]byte) {
			for _, p := range pkts {
				cp := make([]byte, len(p))
				copy(cp, p)
				captured = append(captured, cp)
			}
		},
	}

	// 连续发出 3 段：[1000,1100)、[1100,1200)、[1200,1300)
	sess.mu.Lock()
	sess.appendSegmentAtLocked(nil, make([]byte, 100), TCPPSH|TCPACK, 10001)
	sess.appendSegmentAtLocked(nil, make([]byte, 100), TCPPSH|TCPACK, 10002)
	sess.appendSegmentAtLocked(nil, make([]byte, 100), TCPPSH|TCPACK, 10003)
	seqAfterSend := sess.seq
	sess.mu.Unlock()
	if seqAfterSend != 1300 || len(sess.txRing) != 3 {
		t.Fatalf("发出 3 段后 seq=%d txRing=%d，预期 1300 / 3", seqAfterSend, len(sess.txRing))
	}

	// 模拟透明代理收到段 1 和段 3，唯独丢了段 2 [1100,1200)：发 Ack=1100 + SACK=[1200,1300)
	time.Sleep(5 * time.Millisecond)
	sess.handleIncoming(ParsedPacket{
		Flags:     TCPACK,
		Seq:       500,
		Ack:       1100,
		Window:    129,
		HasTS:     true,
		TSVal:     88888,
		SACKCount: 1,
		SACKs:     [4][2]uint32{{1200, 1300}},
	})

	if len(captured) != 1 {
		t.Fatalf("SACK 应精确补发 1 个缺失段，实际补发 %d 个", len(captured))
	}
	retxEth := make([]byte, 14+len(captured[0]))
	binary.BigEndian.PutUint16(retxEth[12:14], 0x0800)
	copy(retxEth[14:], captured[0])
	rp, ok := ParseFrame(retxEth)
	if !ok {
		t.Fatal("补发报文无法解析")
	}
	if rp.Seq != 1100 || len(rp.Payload) != 100 {
		t.Fatalf("补发段应为 [1100,1200)，实际 seq=%d len=%d", rp.Seq, len(rp.Payload))
	}
	if rp.TSVal <= 10003 || rp.TSecr != 88888 {
		t.Fatalf("补发段必须带最新 TSval(>10003) 与最新 TSecr(88888) 防 PAWS，实际 tsval=%d tsecr=%d", rp.TSVal, rp.TSecr)
	}
	if sess.seq != 1300 {
		t.Fatalf("补发旧段绝不能推进 s.seq，实际 seq=%d", sess.seq)
	}
	if len(sess.txRing) != 2 {
		t.Fatalf("Ack=1100 后应回收第 1 段，txRing 预期剩 2 段，实际 %d", len(sess.txRing))
	}

	// 3) 收到 Ack=1300 确认全部段后，txRing 应彻底清空
	sess.handleIncoming(ParsedPacket{
		Flags:  TCPACK,
		Seq:    500,
		Ack:    1300,
		Window: 256,
	})
	if len(sess.txRing) != 0 {
		t.Fatalf("Ack=1300 后 txRing 应清空，实际剩 %d", len(sess.txRing))
	}

	// 4) 直连大窗口（33.5MB）无 SACK：l3Mode=false，发包不写入 txRing，零开销
	direct := &Session{
		localIP:    src,
		peer:       netip.AddrPortFrom(dst, 50001),
		localPort:  443,
		remotePort: 50001,
		clock:      NewTcpClock(),
		seq:        2000,
		peerAck:    2000,
		peerWScale: 9,
		peerWin:    65535 << 9,
		rx:         make(chan []byte, 16),
		closeCh:    make(chan struct{}),
	}
	direct.mu.Lock()
	direct.appendSegmentAtLocked(nil, make([]byte, 100), TCPPSH|TCPACK, 100)
	direct.mu.Unlock()
	if direct.l3Mode || len(direct.txRing) != 0 {
		t.Fatalf("直连大窗口不应激活 l3Mode 或分配 txRing: l3Mode=%v len=%d", direct.l3Mode, len(direct.txRing))
	}

	// 5) 验证接收侧乱序时不跳号确认（peerSeq 停在连续边界）且 L3 模式下自动发带 SACK 的 DUP-ACK
	srvCodec, _ := NewServerCodec("sack-rx-secret")
	cliCodec, _ := NewClientCodec("sack-rx-secret")
	cliCodec.MarkEstablished()
	var sackAcks [][]byte
	rxSess := &Session{
		localIP:    dst,
		peer:       netip.AddrPortFrom(src, 443),
		localPort:  50002,
		remotePort: 443,
		codec:      cliCodec,
		clock:      NewTcpClock(),
		seq:        500,
		peerSeq:    10000,
		peerWScale: 9,
		peerWin:    250 << 9,
		l3Mode:     true,
		rx:         make(chan []byte, 16),
		closeCh:    make(chan struct{}),
		retxSink: func(pkts [][]byte) {
			for _, p := range pkts {
				cp := make([]byte, len(p))
				copy(cp, p)
				sackAcks = append(sackAcks, cp)
			}
		},
	}
	rec1 := srvCodec.Seal([]byte("seg-1"))
	rec2 := srvCodec.Seal([]byte("seg-2"))
	rec3 := srvCodec.Seal([]byte("seg-3"))
	// 先收段 1（按序）
	rxSess.handleIncoming(ParsedPacket{Seq: 10000, Flags: TCPPSH | TCPACK, Payload: rec1})
	wantAck := uint32(10000 + len(rec1))
	if rxSess.peerSeq != wantAck {
		t.Fatalf("段 1 按序到达后 peerSeq 应为 %d，实际 %d", wantAck, rxSess.peerSeq)
	}
	// 跳过段 2，先收段 3（乱序）：peerSeq 必须停在 wantAck 绝不能跳号，且应立即发出带 SACK 的 DUP-ACK
	seg3Seq := wantAck + uint32(len(rec2))
	rxSess.handleIncoming(ParsedPacket{Seq: seg3Seq, Flags: TCPPSH | TCPACK, Payload: rec3})
	if rxSess.peerSeq != wantAck {
		t.Fatalf("乱序到达段 3 时 peerSeq 绝不能跳号确认空洞，预期 %d 实际 %d", wantAck, rxSess.peerSeq)
	}
	if len(sackAcks) != 1 {
		t.Fatalf("L3 模式收到乱序段应立即发出 1 个 SACK DUP-ACK，实际 %d 个", len(sackAcks))
	}
	se := make([]byte, 14+len(sackAcks[0]))
	binary.BigEndian.PutUint16(se[12:14], 0x0800)
	copy(se[14:], sackAcks[0])
	sp, ok := ParseFrame(se)
	if !ok || sp.Ack != wantAck || sp.SACKCount != 1 || sp.SACKs[0] != [2]uint32{seg3Seq, seg3Seq + uint32(len(rec3))} {
		t.Fatalf("SACK DUP-ACK 内容错误: ok=%v ack=%d(want %d) sackCnt=%d sacks=%v", ok, sp.Ack, wantAck, sp.SACKCount, sp.SACKs)
	}
	// 补齐段 2 后，peerSeq 一次性推进到段 3 末尾，且 3 条记录全部无损解出
	rxSess.handleIncoming(ParsedPacket{Seq: wantAck, Flags: TCPPSH | TCPACK, Payload: rec2})
	wantEnd := seg3Seq + uint32(len(rec3))
	if rxSess.peerSeq != wantEnd || len(rxSess.rx) != 3 {
		t.Fatalf("补齐段 2 后 peerSeq 应推进至 %d 且解出 3 条记录，实际 peerSeq=%d rx=%d", wantEnd, rxSess.peerSeq, len(rxSess.rx))
	}
}

// writeSelfSignedCert 为本地伪装站单测生成临时 ECDSA 证书。
func writeSelfSignedCert(t *testing.T) (string, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"example.com"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath
}
