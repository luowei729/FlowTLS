package tsubasa

import (
	"encoding/binary"
	"testing"
	"time"

	"github.com/luowei729/flowtls/tsubasa/internal/cc"
	rstream "github.com/luowei729/flowtls/tsubasa/internal/stream"
)

// TestRxDeduperWindow 验证滑动窗口去重器在按序、重复、乱序与跨 512 窗口跳跃下的正确性。
func TestRxDeduperWindow(t *testing.T) {
	var d rxDeduper
	if d.mark(0) {
		t.Fatal("ctr=0 不应被视为合法新包")
	}
	// 按序到达 1..10
	for c := uint64(1); c <= 10; c++ {
		if !d.mark(c) {
			t.Fatalf("首次收到 ctr=%d 应返回 true", c)
		}
		if d.mark(c) {
			t.Fatalf("重复收到 ctr=%d 应返回 false", c)
		}
	}
	// 乱序跳跃到 600，随后补到窗口内的 100（diff=500 < 512）与窗口外的 88（diff=512）
	if !d.mark(600) {
		t.Fatal("跳跃到 ctr=600 应返回 true")
	}
	if !d.mark(100) {
		t.Fatal("窗口内乱序 ctr=100 应返回 true")
	}
	if d.mark(100) {
		t.Fatal("重复窗口内乱序 ctr=100 应返回 false")
	}
	if d.mark(88) {
		t.Fatal("窗口外过旧 ctr=88（diff=512）应返回 false")
	}
	// 跨超大窗口（shift >= 512）应清空旧位并允许新包
	if !d.mark(2000) {
		t.Fatal("大幅跳跃 ctr=2000 应返回 true")
	}
	if d.mark(2000) {
		t.Fatal("重复 ctr=2000 应返回 false")
	}
	if d.mark(100) {
		t.Fatal("大幅跳跃后旧 ctr=100 应返回 false")
	}
}

// TestDuplicatePacketDoesNotPoisonReport 回归测试：
// 模拟 Split-TCP 透明代理在 0 丢包路径上重传旧包（重复 ctr），
// 验证接收侧 rxPkts 始终 <= rxHighCtr，不会导致对端路径报告被永久丢弃、InFlight 锁死。
func TestDuplicatePacketDoesNotPoisonReport(t *testing.T) {
	now := time.Now()

	// 构造最小化的成对 wireTransport（不依赖真实 raw socket）
	makeWT := func(client bool) *wireTransport {
		est := cc.NewAt(now)
		est.Sizes(innerMTUBudget + outerWireOverhead)
		wt := &wireTransport{
			client: client,
			est:    est,
			epoch:  now,
			stopCh: make(chan struct{}),
		}
		wt.sc = rstream.New(rstream.Config{
			Client:       client,
			Send:         func(_ uint8, _ []byte, _ bool) error { return nil },
			Overhead:     wireHeaderLen + outerWireOverhead,
			Paths:        rstream.OnePath(est),
			Reporting:    wt.requestReport,
			Reads312:     func() bool { return true },
			Reads310:     func() bool { return true },
			MaxPacket:    wt.maxStreamPacket,
			StreamWindow: defaultStreamWindow,
			ConnWindow:   defaultConnWindow,
			SendBuffer:   defaultSendBuffer,
			MaxStreams:   1024,
			IdleTimeout:  defaultIdleTimeout,
		})
		t.Cleanup(func() { wt.sc.Close() })
		return wt
	}

	cli := makeWT(true)
	srv := makeWT(false)

	// 1. 客户端发出 5 个数据包（!filler），模拟正常请求
	pkts := make([][]byte, 5)
	payload := make([]byte, 100)
	for i := range pkts {
		pkts[i] = append([]byte(nil), cli.buildWirePacket(payload, false)...)
	}
	if inflight := cli.est.View().InFlight; inflight <= 0 {
		t.Fatalf("发出 5 个数据包后 InFlight 应 > 0，实际 %d", inflight)
	}

	// 2. 服务端收到这 5 个包，并额外收到 3 次重传的旧包（模拟透明代理重传）
	for _, p := range pkts {
		srv.handleIncomingPacket(p, now.Add(10*time.Millisecond))
	}
	for i := 0; i < 3; i++ {
		srv.handleIncomingPacket(pkts[2], now.Add(15*time.Millisecond))
	}

	srv.rxMu.Lock()
	rxPkts, rxHigh := srv.rxPkts, srv.rxHighCtr
	srv.rxMu.Unlock()
	if rxHigh != 5 {
		t.Fatalf("期望 rxHighCtr=5，实际 %d", rxHigh)
	}
	if rxPkts != 5 {
		t.Fatalf("重复包不应累加 rxPkts：期望 5，实际 %d（若 >5 会毒化路径报告）", rxPkts)
	}

	// 3. 服务端触发路径报告并在满载载荷（maxStreamPacket）下打包回传
	srv.requestReport(0, false)
	fullPayload := make([]byte, srv.maxStreamPacket())
	reply := srv.buildWirePacket(fullPayload, false)
	if reply[2]&flagHasReport == 0 {
		t.Fatal("满载 maxStreamPacket() 载荷时也必须能成功捎带 36B 路径报告")
	}
	if len(reply) > innerMTUBudget {
		t.Fatalf("捎带报告后总包长 %d 超过 innerMTUBudget %d", len(reply), innerMTUBudget)
	}

	// 4. 客户端收到回包后，OnAck 必须成功执行并把 InFlight 归零
	cli.handleIncomingPacket(reply, now.Add(40*time.Millisecond))
	if inflight := cli.est.View().InFlight; inflight != 0 {
		// 打印报告字段方便定位
		repOff := len(reply) - wireReportLen
		t.Fatalf("收到回包后 InFlight 应归零，实际 %d (highCtr=%d pkts=%d)",
			inflight,
			binary.BigEndian.Uint64(reply[repOff:repOff+8]),
			binary.BigEndian.Uint64(reply[repOff+8:repOff+16]))
	}

	// 5. 兼容旧版对端（未去重导致回传 pkts > highCtr）：客户端再发一包并收到 pkts=highCtr+3 的报告，
	// 应钳位而非丢弃报告，InFlight 仍须正常归零。
	_ = cli.buildWirePacket(payload, false)
	if cli.est.View().InFlight <= 0 {
		t.Fatal("新发包后 InFlight 应 > 0")
	}
	legacyRep := make([]byte, wireHeaderLen+wireReportLen)
	legacyRep[0] = wireMagic0
	legacyRep[1] = wireMagic1
	legacyRep[2] = flagHasReport
	binary.BigEndian.PutUint64(legacyRep[3:11], 2)
	repOff := wireHeaderLen
	binary.BigEndian.PutUint64(legacyRep[repOff:repOff+8], 6)        // highCtr=6
	binary.BigEndian.PutUint64(legacyRep[repOff+8:repOff+16], 9)     // pkts=9 > highCtr（模拟旧版未去重）
	binary.BigEndian.PutUint64(legacyRep[repOff+16:repOff+24], 2000) // > 前 5 包的累计字节数（980）
	binary.BigEndian.PutUint64(legacyRep[repOff+24:repOff+32], 50000)
	binary.BigEndian.PutUint32(legacyRep[repOff+32:repOff+36], 100)
	cli.handleIncomingPacket(legacyRep, now.Add(80*time.Millisecond))
	if inflight := cli.est.View().InFlight; inflight != 0 {
		t.Fatalf("兼容旧版 pkts>highCtr 报告后 InFlight 应归零，实际 %d", inflight)
	}
}
