package tsubasa

// 本文件在不依赖 root / raw socket 的环境下，通过内存有损双工信道
// 端到端测试 flowtls/tsubasa 传输核心：
//   1. 路径计量与 Report 闭环（cc.Estimator 正确测出 RTT 与交付率）；
//   2. 15% 双向随机丢包下通过 Stripe RLNC FEC 完整无损传输 1MB 数据；
//   3. 并发多流与半关闭（CloseWrite）语义；
//   4. 专用控制流承载的 UDP 数据报双向收发与 SetReadDeadline 超时。

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	mrand "math/rand/v2"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"

	"github.com/luowei729/flowtls"
	"github.com/luowei729/flowtls/tsubasa/internal/cc"
	rstream "github.com/luowei729/flowtls/tsubasa/internal/stream"
)

// memPipeEndpoint 模拟一段带固定延迟与随机丢包的双工数据报信道，
// 用于在单元测试中替代 *flowtls.Session 的收发能力。
type memPipeEndpoint struct {
	peer    *memPipeEndpoint
	rx      chan []byte
	closeCh chan struct{}
	closed  atomic.Bool
	once    sync.Once

	lossRate float64
	delay    time.Duration
	rngMu    sync.Mutex
	rng      *mrand.Rand
}

func newMemPipePair(lossRate float64, delay time.Duration) (*memPipeEndpoint, *memPipeEndpoint) {
	a := &memPipeEndpoint{
		rx:       make(chan []byte, 4096),
		closeCh:  make(chan struct{}),
		lossRate: lossRate,
		delay:    delay,
		rng:      mrand.New(mrand.NewPCG(1, 2)),
	}
	b := &memPipeEndpoint{
		rx:       make(chan []byte, 4096),
		closeCh:  make(chan struct{}),
		lossRate: lossRate,
		delay:    delay,
		rng:      mrand.New(mrand.NewPCG(3, 4)),
	}
	a.peer = b
	b.peer = a
	return a, b
}

func (e *memPipeEndpoint) send(p []byte) error {
	if e.closed.Load() {
		return net.ErrClosed
	}
	if e.lossRate > 0 {
		e.rngMu.Lock()
		drop := e.rng.Float64() < e.lossRate
		e.rngMu.Unlock()
		if drop {
			return nil
		}
	}
	cp := append([]byte(nil), p...)
	deliver := func() {
		select {
		case e.peer.rx <- cp:
		case <-e.peer.closeCh:
		default:
		}
	}
	if e.delay > 0 {
		time.AfterFunc(e.delay, deliver)
	} else {
		deliver()
	}
	return nil
}

func (e *memPipeEndpoint) recv() ([]byte, error) {
	select {
	case p := <-e.rx:
		return p, nil
	case <-e.closeCh:
		return nil, net.ErrClosed
	}
}

func (e *memPipeEndpoint) close() error {
	e.once.Do(func() {
		e.closed.Store(true)
		close(e.closeCh)
	})
	return nil
}

// newTestConnPair 用内存有损信道构造一对互通的客户端/服务端 *Conn，
// 复用与生产完全一致的 wireTransport 帧编解码与 cc.Estimator 反馈闭环。
func newTestConnPair(t *testing.T, lossRate float64, delay time.Duration) (*Conn, *Conn) {
	t.Helper()
	epC, epS := newMemPipePair(lossRate, delay)

	build := func(isClient bool, ep *memPipeEndpoint) *Conn {
		now := time.Now()
		est := cc.NewAt(now)
		est.Sizes(innerMTUBudget + outerWireOverhead)

		wt := &wireTransport{
			est:       est,
			epoch:     now,
			stopCh:    make(chan struct{}),
			rxDone:    make(chan struct{}),
			statsDone: make(chan struct{}),
		}
		wt.sc = rstream.New(rstream.Config{
			Client: isClient,
			Send:   func(_ uint8, p []byte, filler bool) error { return ep.send(wt.buildWirePacket(p, filler)) },
			SendBatch: func(_ uint8, pkts [][]byte, filler []bool) error {
				for i, p := range pkts {
					f := i < len(filler) && filler[i]
					if err := ep.send(wt.buildWirePacket(p, f)); err != nil {
						return err
					}
				}
				return nil
			},
			Overhead:     wireHeaderLen + outerWireOverhead,
			Paths:        rstream.OnePath(wt.est),
			Reporting:    wt.requestReport,
			Reads312:     func() bool { return true },
			Reads310:     func() bool { return true },
			MaxPacket:    wt.maxStreamPacket,
			StreamWindow: defaultStreamWindow,
			ConnWindow:   defaultConnWindow,
			SendBuffer:   defaultSendBuffer,
			MaxStreams:   1024,
			TailRepair:   true,
			IdleTimeout:  defaultIdleTimeout,
			Keepalive:    func() time.Duration { return defaultClientKeepalive },
		})

		// 直接复用生产的 handleIncomingPacket 逻辑，确保测试与生产完全一致。
		go func() {
			defer close(wt.rxDone)
			defer wt.sc.Close()
			for {
				pkt, err := ep.recv()
				if err != nil {
					return
				}
				wt.handleIncomingPacket(pkt, time.Now())
			}
		}()
		close(wt.statsDone)

		c := newConn(wt, isClient)
		t.Cleanup(func() {
			_ = c.Close()
			_ = ep.close()
		})
		return c
	}

	return build(true, epC), build(false, epS)
}

func be64(b []byte) uint64 {
	return uint64(b[0])<<56 | uint64(b[1])<<48 | uint64(b[2])<<40 | uint64(b[3])<<32 |
		uint64(b[4])<<24 | uint64(b[5])<<16 | uint64(b[6])<<8 | uint64(b[7])
}

func be32(b []byte) uint32 {
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
}

// TestStreamLossyTransferAndHalfClose 验证在 15% 双向丢包 + 15ms 单向延迟下，
// tsubasa 流核心可以通过 FEC 完整传输 512KB 数据并正确传递半关闭 EOF。
func TestStreamLossyTransferAndHalfClose(t *testing.T) {
	cli, srv := newTestConnPair(t, 0.15, 15*time.Millisecond)

	payload := make([]byte, 512*1024)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	srvErr := make(chan error, 1)
	go func() {
		st, err := srv.AcceptStream(ctx)
		if err != nil {
			srvErr <- err
			return
		}
		defer st.Close()
		if st.Addr() != "example.com:443" {
			srvErr <- errors.New("unexpected addr: " + st.Addr())
			return
		}
		got, err := io.ReadAll(st)
		if err != nil {
			srvErr <- err
			return
		}
		if !bytes.Equal(got, payload) {
			srvErr <- errors.New("server received corrupted payload")
			return
		}
		if _, err := st.Write(got); err != nil {
			srvErr <- err
			return
		}
		srvErr <- st.CloseWrite()
	}()

	st, err := cli.OpenStream("example.com:443")
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	defer st.Close()

	if _, err := st.Write(payload); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if err := st.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite: %v", err)
	}

	echo, err := io.ReadAll(st)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if !bytes.Equal(echo, payload) {
		t.Fatalf("echo mismatch: got %d bytes, want %d", len(echo), len(payload))
	}
	if err := <-srvErr; err != nil {
		t.Fatalf("server err: %v", err)
	}

	// 验证 cc.Estimator 已收到路径报告并测出有效 RTT 与 FEC 统计。
	if rtt := cli.wt.est.LastRTT(); rtt <= 0 {
		t.Fatalf("expected positive RTT from report loop, got %v", rtt)
	}
	stats := cli.wt.sc.Stats()
	t.Logf("15%% 双向丢包 512KB 往返通过: rtt=%v repairs=%d rebuilt=%d",
		cli.wt.est.LastRTT().Round(time.Millisecond), stats.Repairs, stats.Rebuilt)
}

// TestDatagramMuxAndDeadline 验证专用流承载的 UDP 数据报双向收发与读超时。
func TestDatagramMuxAndDeadline(t *testing.T) {
	cli, srv := newTestConnPair(t, 0, 2*time.Millisecond)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// 服务端回显 UDP 数据报。
	go func() {
		for {
			pkt, err := srv.ReceiveDatagram(ctx)
			if err != nil {
				return
			}
			_ = srv.SendDatagram(pkt)
		}
	}()

	want := []byte("hello-tsubasa-udp-datagram")
	if err := cli.SendDatagram(want); err != nil {
		t.Fatalf("SendDatagram: %v", err)
	}
	got, err := cli.ReceiveDatagram(ctx)
	if err != nil {
		t.Fatalf("ReceiveDatagram: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("datagram mismatch: got %q want %q", got, want)
	}

	// 验证读超时能正常唤醒。
	st, err := cli.OpenStream("example.com:80")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	_ = st.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	var b [8]byte
	_, err = st.Read(b[:])
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("expected deadline exceeded, got %v", err)
	}
}

// TestGameUDPLossyRecovery 模拟 15% 双向随机丢包（裸 UDP 往返丢包 ~27.8%）+ 40ms RTT
// 下的高频游戏小包（60Hz，每包 120B），实测通过 tsubasa 隧道 + 尾部 FEC 保护后的
// 实际往返到达率与重建效果。
func TestGameUDPLossyRecovery(t *testing.T) {
	cli, srv := newTestConnPair(t, 0.15, 20*time.Millisecond)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// 服务端回显游戏 UDP 包。
	go func() {
		for {
			pkt, err := srv.ReceiveDatagram(ctx)
			if err != nil {
				return
			}
			_ = srv.SendDatagram(pkt)
		}
	}()

	const totalPkts = 120
	var gotCount atomic.Int32
	recvDone := make(chan struct{})
	go func() {
		defer close(recvDone)
		for {
			_, err := cli.ReceiveDatagram(ctx)
			if err != nil {
				return
			}
			if gotCount.Add(1) >= totalPkts {
				return
			}
		}
	}()

	// 按 60Hz（每 16ms 一帧）发送 120 字节游戏状态包。
	pkt := make([]byte, 120)
	for i := 0; i < totalPkts; i++ {
		pkt[0] = byte(i)
		if err := cli.SendDatagram(pkt); err != nil {
			t.Fatalf("SendDatagram #%d: %v", i, err)
		}
		time.Sleep(16 * time.Millisecond)
	}
	// 等待最后几帧在途包及尾部修复包到达。
	select {
	case <-recvDone:
	case <-time.After(400 * time.Millisecond):
	}
	cancel()
	<-recvDone

	got := int(gotCount.Load())
	residualLoss := float64(totalPkts-got) / float64(totalPkts) * 100
	cliStats := cli.wt.sc.Stats()
	srvStats := srv.wt.sc.Stats()
	t.Logf("15%% 双向丢包游戏 UDP(60Hz×120B): 发送=%d 往返收到=%d 残余丢包=%.2f%% (裸UDP期望~27.8%%) | cli_repairs=%d cli_rebuilt=%d srv_repairs=%d srv_rebuilt=%d",
		totalPkts, got, residualLoss, cliStats.Repairs, cliStats.Rebuilt, srvStats.Repairs, srvStats.Rebuilt)
	if got < int(float64(totalPkts)*0.90) {
		t.Fatalf("游戏 UDP 抗丢包到达率偏低: %d/%d (残余丢包 %.2f%%)", got, totalPkts, residualLoss)
	}
}

// TestWireRejectsLegacyQUICPacket 钉住 2026-12-23 线上 CPU 100% 事故的回归防线：
// 未升级的旧版（rev.28 及更早）QUIC 客户端首包（0xc3 开头）以及伪造超大 highCtr
// 的非法报告包，必须被魔数与 txCtr 上界防线直接丢弃，绝不能让 cc.Estimator.Fated
// 暴涨导致 stream.lossShare.fates 陷入死循环。
func TestWireRejectsLegacyQUICPacket(t *testing.T) {
	_, srv := newTestConnPair(t, 0, time.Millisecond)

	// 1. 构造模拟的旧版 QUIC Initial 首包（首字节 0xc3，尾部为随机字节）。
	legacyQUIC := make([]byte, 1200)
	legacyQUIC[0] = 0xc3
	if _, err := rand.Read(legacyQUIC[1:]); err != nil {
		t.Fatal(err)
	}
	srv.wt.handleIncomingPacket(legacyQUIC, time.Now())

	// 2. 构造魔数合法但伪造超大 highCtr（0x1e923112a50cae9a）的恶意/损坏报告包。
	forged := make([]byte, wireHeaderLen+wireReportLen)
	forged[0] = wireMagic0
	forged[1] = wireMagic1
	forged[2] = flagHasReport
	forged[10] = 1 // ctr = 1
	// highCtr = 0x1e923112a50cae9a
	copy(forged[wireHeaderLen:wireHeaderLen+8], []byte{0x1e, 0x92, 0x31, 0x12, 0xa5, 0x0c, 0xae, 0x9a})
	srv.wt.handleIncomingPacket(forged, time.Now())

	// 验证 cc.Estimator 未被污染，且 stream.Conn 未卡死。
	if v := srv.wt.est.View(); v.Fated != 0 {
		t.Fatalf("非法包污染了 cc.Estimator: Fated=%d, want 0", v.Fated)
	}
	// 确认 stream.Conn 的主循环仍然瞬间响应。
	done := make(chan struct{})
	go func() {
		_ = srv.wt.sc.Stats()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("stream.Conn 主循环疑似卡死")
	}
}

// TestClientAutoClosesWhenPeerGone 模拟服务端容器重建（静默丢弃旧会话所有数据包），
// 验证客户端发包后在 deadPeerTimeout 内自动关闭僵尸连接，触发 Done() 以便上层重建。
func TestClientAutoClosesWhenPeerGone(t *testing.T) {
	now := time.Now()
	est := cc.NewAt(now)
	est.Sizes(innerMTUBudget + outerWireOverhead)

	wt := &wireTransport{
		client:          true,
		est:             est,
		epoch:           now,
		deadPeerTimeout: 200 * time.Millisecond,
		stopCh:          make(chan struct{}),
		rxDone:          make(chan struct{}),
		statsDone:       make(chan struct{}),
	}
	wt.sc = rstream.New(rstream.Config{
		Client:       true,
		Send:         func(_ uint8, p []byte, filler bool) error { _ = wt.buildWirePacket(p, filler); return nil },
		Overhead:     wireHeaderLen + outerWireOverhead,
		Paths:        rstream.OnePath(wt.est),
		Reporting:    wt.requestReport,
		Reads312:     func() bool { return true },
		Reads310:     func() bool { return true },
		MaxPacket:    wt.maxStreamPacket,
		StreamWindow: defaultStreamWindow,
		ConnWindow:   defaultConnWindow,
		SendBuffer:   defaultSendBuffer,
		MaxStreams:   1024,
		TailRepair:   true,
		IdleTimeout:  defaultIdleTimeout,
		Keepalive:    func() time.Duration { return defaultClientKeepalive },
	})
	close(wt.rxDone)
	go wt.statsLoop()
	conn := newConn(wt, true)
	defer conn.Close()

	// 打开一条流并发数据（模拟服务端重建后客户端发起新请求，数据包石沉大海）。
	st, err := conn.OpenStream("example.com:443")
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	if _, err := st.Write([]byte("GET / HTTP/1.1\r\n\r\n")); err != nil {
		t.Fatalf("Write: %v", err)
	}

	select {
	case <-conn.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("服务端无响应后客户端未在超时内自动关闭旧连接")
	}
}

// TestUDPFullConeMultiTargetAndFragmentation 验证：
//  1. 客户端同一条 udpSession 向不同目标 A/B 发送数据包时，服务端收到的目标地址准确不串包；
//  2. 1472B 大包（模拟 QUIC Initial / 游戏满载 UDP）自动透明分片并无损重组往返；
//  3. FullCone：服务端由第三方源地址 C 回包时，客户端 ReadPacket 准确还原源地址 C；
//  4. udpSession.Close() 后调用 SetReadDeadline 不再创建残留定时器。
func TestUDPFullConeMultiTargetAndFragmentation(t *testing.T) {
	cliConn, srvConn := newTestConnPair(t, 0, 2*time.Millisecond)
	client := &Client{
		conn:      cliConn,
		udpDefrag: flowtls.NewUDPDefragger(),
	}
	client.udpNext.Store(100)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	destA := M.ParseSocksaddrHostPort("203.0.113.10", 40001)
	destB := M.ParseSocksaddrHostPort("198.51.100.20", 40002)
	srcC := netip.MustParseAddrPort("192.0.2.30:40003")

	type rxRecord struct {
		target  string
		payload []byte
	}
	srvGot := make(chan rxRecord, 8)
	// 服务端模拟 FullCone：重组上行包并记录真实目标地址，随后用真实目标或第三方源地址 C 回包。
	go func() {
		defrag := flowtls.NewUDPDefragger()
		for {
			data, err := srvConn.ReceiveDatagram(ctx)
			if err != nil {
				return
			}
			sid, addrFrame, payload, ready := defrag.Feed(data)
			if !ready {
				continue
			}
			host, port, err := flowtls.DecodeAddressFrame(addrFrame)
			if err != nil {
				continue
			}
			target := M.ParseSocksaddrHostPort(host, port).String()
			srvGot <- rxRecord{target: target, payload: append([]byte(nil), payload...)}

			// 模拟 FullCone：若收到发往 destB 的大包，改由第三方地址 srcC 回传同样 1472B 大包。
			replyFrame := addrFrame
			if host == "198.51.100.20" {
				replyFrame, _ = flowtls.EncodeAddressFrame(srcC)
			}
			_ = srvConn.SendUDP(sid, replyFrame, payload)
		}
	}()

	pktConn, err := client.ListenPacket(ctx, destA.AddrString(), destA.Port)
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	sess := pktConn.(*udpSession)

	// 1. 发送小包到 destA。
	msgA := []byte("hello-target-A")
	bA := buf.NewSize(len(msgA))
	_, _ = bA.Write(msgA)
	if err := sess.WritePacket(bA, destA); err != nil {
		t.Fatalf("WritePacket A: %v", err)
	}

	// 2. 同一条会话发送 1472B 大包到不同目标 destB（触发 2 片透明分片）。
	msgB := make([]byte, 1472)
	for i := range msgB {
		msgB[i] = byte(i*17 + 3)
	}
	bB := buf.NewSize(len(msgB))
	_, _ = bB.Write(msgB)
	if err := sess.WritePacket(bB, destB); err != nil {
		t.Fatalf("WritePacket B: %v", err)
	}

	// 校验服务端收到的两条包目标地址完全准确，没有串包（UDP 本身不保序，按目标地址匹配）。
	srvByTarget := make(map[string][]byte, 2)
	for i := 0; i < 2; i++ {
		r := <-srvGot
		srvByTarget[r.target] = r.payload
	}
	if !bytes.Equal(srvByTarget["203.0.113.10:40001"], msgA) {
		t.Fatalf("server pktA mismatch: got len=%d", len(srvByTarget["203.0.113.10:40001"]))
	}
	if !bytes.Equal(srvByTarget["198.51.100.20:40002"], msgB) {
		t.Fatalf("server pktB mismatch: got len=%d", len(srvByTarget["198.51.100.20:40002"]))
	}

	// 校验客户端收到的回包（来自 destA 的小包与来自第三方 srcC 的 FullCone 大包，允许乱序）。
	cliBySrc := make(map[string][]byte, 2)
	for i := 0; i < 2; i++ {
		rb := buf.NewSize(2048)
		gotSrc, err := sess.ReadPacket(rb)
		if err != nil {
			rb.Release()
			t.Fatalf("ReadPacket %d: %v", i+1, err)
		}
		cliBySrc[gotSrc.String()] = append([]byte(nil), rb.Bytes()...)
		rb.Release()
	}
	if !bytes.Equal(cliBySrc[destA.String()], msgA) {
		t.Fatalf("client pktA mismatch: src=%s got len=%d", destA, len(cliBySrc[destA.String()]))
	}
	if !bytes.Equal(cliBySrc[srcC.String()], msgB) {
		t.Fatalf("client FullCone pktB mismatch: src=%s got len=%d", srcC, len(cliBySrc[srcC.String()]))
	}

	// 3. 验证 Close() 后 SetReadDeadline 不再创建定时器。
	if err := sess.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	_ = sess.SetReadDeadline(time.Now().Add(time.Hour))
	sess.deadlineMu.Lock()
	tmr := sess.deadlineTmr
	sess.deadlineMu.Unlock()
	if tmr != nil {
		t.Fatal("Close() 后 SetReadDeadline 不应创建残留定时器")
	}
}

// TestUDPGameDatagramHighLossFECRecovery 模拟 10% 物理丢包链路上持续发送游戏 UDP 包
// （每包 700B，大于 small=512B 阈值），验证含 DATAGRAM 条带提升至 certain(0.999) 后，
// 无需重传即可通过 0-RTT 尾部 FEC 将游戏到达率拉到 >= 98%（残余丢包 <= 2%）。
func TestUDPGameDatagramHighLossFECRecovery(t *testing.T) {
	// 10% 随机丢包、20ms 单向延迟（RTT=40ms）。
	cli, srv := newTestConnPair(t, 0.10, 20*time.Millisecond)
	defer cli.Close()
	defer srv.Close()

	// 先通过一条短 TCP 流预热路径丢包率估计（让 cc.Estimator 测出 ~10% 丢包）。
	warmDone := make(chan error, 1)
	go func() {
		sc, err := srv.AcceptStream(context.Background())
		if err != nil {
			warmDone <- err
			return
		}
		defer sc.Close()
		_, err = io.Copy(io.Discard, sc)
		warmDone <- err
	}()
	wsc, err := cli.OpenStream("203.0.113.10:443")
	if err != nil {
		t.Fatalf("OpenStream warmup: %v", err)
	}
	warmBuf := make([]byte, 64*1024)
	if _, err := wsc.Write(warmBuf); err != nil {
		t.Fatalf("warmup write: %v", err)
	}
	_ = wsc.CloseWrite()
	if err := <-warmDone; err != nil {
		t.Fatalf("warmup server: %v", err)
	}
	_ = wsc.Close()

	// 连续发送 100 个 700B 游戏 UDP 包（每 10ms 一帧，模拟 Dota2/FPS 帧率）。
	const total = 100
	gotCh := make(chan int, total)
	go func() {
		seen := 0
		for {
			_, err := srv.ReceiveDatagram(context.Background())
			if err != nil {
				gotCh <- seen
				return
			}
			seen++
			if seen == total {
				gotCh <- seen
				return
			}
		}
	}()

	payload := make([]byte, 700)
	for i := 0; i < total; i++ {
		payload[0] = byte(i)
		if err := cli.SendDatagram(payload); err != nil {
			t.Fatalf("SendDatagram %d: %v", i, err)
		}
		time.Sleep(10 * time.Millisecond)
	}

	// 等最后一个包的尾部 FEC 到达。
	var received int
	select {
	case received = <-gotCh:
	case <-time.After(300 * time.Millisecond):
		_ = srv.Close()
		received = <-gotCh
	}
	lossPct := float64(total-received) / float64(total) * 100
	t.Logf("10%% 物理丢包下 100 个 700B 游戏 UDP 包：收到 %d/%d（残余丢包 %.1f%%）", received, total, lossPct)
	if received < 98 {
		t.Fatalf("10%% 物理丢包下游戏 UDP 到达率过低：%d/%d（期望 >= 98）", received, total)
	}
}

// TestUDPGameBurstLossInterleaving 模拟晚高峰突发连丢（Burst Loss）：
// 在 15% 基础随机丢包之上，每 60ms 注入一次持续 5ms 的 100% 全丢黑洞，
// 验证含 DATAGRAM 条带时间交织尾部 FEC 能错开突发窗口、救回游戏 UDP 包。
func TestUDPGameBurstLossInterleaving(t *testing.T) {
	epC, epS := newMemPipePair(0.15, 20*time.Millisecond)
	start := time.Now()
	// 注入周期性 5ms 100% 上行黑洞（每 60ms 出现一次，覆盖原包 + 2ms 后紧挨着的修复包）。
	inBlackout := func() bool {
		return time.Since(start)%(60*time.Millisecond) < 5*time.Millisecond
	}

	build := func(isClient bool, ep *memPipeEndpoint, blackout bool) *Conn {
		now := time.Now()
		est := cc.NewAt(now)
		est.Sizes(innerMTUBudget + outerWireOverhead)
		wt := &wireTransport{
			est:       est,
			epoch:     now,
			stopCh:    make(chan struct{}),
			rxDone:    make(chan struct{}),
			statsDone: make(chan struct{}),
		}
		sendPkt := func(_ uint8, p []byte, filler bool) error {
			pkt := wt.buildWirePacket(p, filler)
			if blackout && inBlackout() {
				return nil // 模拟 5ms 连续突发全丢
			}
			return ep.send(pkt)
		}
		wt.sc = rstream.New(rstream.Config{
			Client: isClient,
			Send:   sendPkt,
			SendBatch: func(path uint8, pkts [][]byte, filler []bool) error {
				for i, p := range pkts {
					f := i < len(filler) && filler[i]
					if err := sendPkt(path, p, f); err != nil {
						return err
					}
				}
				return nil
			},
			Overhead:     wireHeaderLen + outerWireOverhead,
			Paths:        rstream.OnePath(wt.est),
			Reporting:    wt.requestReport,
			Reads312:     func() bool { return true },
			Reads310:     func() bool { return true },
			MaxPacket:    wt.maxStreamPacket,
			StreamWindow: defaultStreamWindow,
			ConnWindow:   defaultConnWindow,
			SendBuffer:   defaultSendBuffer,
			MaxStreams:   1024,
			TailRepair:   true,
			IdleTimeout:  defaultIdleTimeout,
			Keepalive:    func() time.Duration { return defaultClientKeepalive },
		})
		go func() {
			defer close(wt.rxDone)
			defer wt.sc.Close()
			for {
				pkt, err := ep.recv()
				if err != nil {
					return
				}
				wt.handleIncomingPacket(pkt, time.Now())
			}
		}()
		close(wt.statsDone)
		c := newConn(wt, isClient)
		t.Cleanup(func() {
			_ = c.Close()
			_ = ep.close()
		})
		return c
	}

	cli := build(true, epC, true)
	srv := build(false, epS, false)

	// 预热路径丢包率估计。
	warmDone := make(chan error, 1)
	go func() {
		sc, err := srv.AcceptStream(context.Background())
		if err != nil {
			warmDone <- err
			return
		}
		defer sc.Close()
		_, err = io.Copy(io.Discard, sc)
		warmDone <- err
	}()
	wsc, err := cli.OpenStream("203.0.113.10:443")
	if err != nil {
		t.Fatalf("OpenStream warmup: %v", err)
	}
	_, _ = wsc.Write(make([]byte, 64*1024))
	_ = wsc.CloseWrite()
	if err := <-warmDone; err != nil {
		t.Fatalf("warmup: %v", err)
	}
	_ = wsc.Close()

	const total = 80
	gotCh := make(chan int, 1)
	go func() {
		seen := 0
		for {
			_, err := srv.ReceiveDatagram(context.Background())
			if err != nil {
				gotCh <- seen
				return
			}
			seen++
			if seen == total {
				gotCh <- seen
				return
			}
		}
	}()

	payload := make([]byte, 300)
	for i := 0; i < total; i++ {
		payload[0] = byte(i)
		if err := cli.SendDatagram(payload); err != nil {
			t.Fatalf("SendDatagram %d: %v", i, err)
		}
		time.Sleep(15 * time.Millisecond)
	}

	var received int
	select {
	case received = <-gotCh:
	case <-time.After(350 * time.Millisecond):
		_ = srv.Close()
		received = <-gotCh
	}
	lossPct := float64(total-received) / float64(total) * 100
	t.Logf("15%% 随机丢包 + 每60ms 5ms突发黑洞下 80 个游戏 UDP 包：收到 %d/%d（残余丢包 %.1f%%）", received, total, lossPct)
	if received < 76 {
		t.Fatalf("抗突发连丢到达率过低：%d/%d（期望 >= 76）", received, total)
	}
}
