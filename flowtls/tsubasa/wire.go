package tsubasa

// 本文件实现 FlowTLS 伪 TCP 会话（*flowtls.Session）与 tsubasa 核心
// （internal/stream + internal/cc）之间的轻量路径计量桥接层。
//
// 为什么需要这一层：
//   - tsubasa/internal/stream 本身不测量 RTT、单向排队延迟和路径交付率，
//     而是通过 Config.Path() *cc.Estimator 与 Config.Reporting(again) 依赖外层
//     提供路径报告。
//   - FlowTLS 外层（flowtls.Session）已经完成了伪 TCP 握手与 AES-128-GCM
//     加密鉴权，因此这里**不引入** tsubasa/link 与 tsubasa/crypto（避免双重加密、
//     双重握手和 Argon2id 64MB 内存开销），只加一个极薄的 9 字节包号头与可选的
//     36 字节尾随路径报告，直接驱动 cc.Estimator。
//
// 线上帧格式（作为 flowtls.Session 的 AEAD 明文载荷）：
//   [0..1]     magic [2]byte = {'T', 'S'}（协议魔数，拒绝旧版 QUIC Initial 等非 tsubasa 报文）
//   [2]        flags u8
//                bit 0 (0x01): hasReport（尾部附带 36 字节路径报告）
//                bit 1 (0x02): hasPayload（携带 stream 层载荷；0 表示纯报告包）
//                高 6 位恒为 0，否则视为非法包丢弃
//   [3..10]    ctr u64（大端，本端单调递增的包序号，从 1 开始）
//   [11..N]    streamPayload（仅当 hasPayload=1 时存在）
//   [尾部36B]  report（仅当 hasReport=1 时存在）：
//                highCtr  u64  接收端见过的最大 ctr（必须 <= 本端当前 txCtr）
//                pkts     u64  接收端累计收到的总包数（必须 <= highCtr）
//                bytes    u64  接收端累计收到的总字节数（含外层开销）
//                recvAtUs u64  接收端本地单调时钟（距 epoch 的微秒数）
//                heldUs   u32  从 highCtr 到达至发出本 report 的停留微秒数

import (
	"encoding/binary"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/luowei729/flowtls"
	"github.com/luowei729/flowtls/tsubasa/internal/cc"
	rstream "github.com/luowei729/flowtls/tsubasa/internal/stream"
)

const (
	wireMagic0 byte = 'T'
	wireMagic1 byte = 'S'

	flagHasReport  byte = 1 << 0
	flagHasPayload byte = 1 << 1
	flagValidMask  byte = flagHasReport | flagHasPayload

	// wireHeaderLen 是每个内层包固定的包头长度（magic 2B + flags 1B + ctr 8B = 11B）。
	wireHeaderLen = 11
	// wireReportLen 是尾随路径报告的固定长度（4×u64 + 1×u32 = 36B）。
	wireReportLen = 36

	// innerMTUBudget 与 flowtls/session.go 的 minQUICPayload（1200）对齐：
	// 保证在 IPv4/IPv6 路径下总报文都不超过 1305 字节，避免路径 MTU 黑洞。
	innerMTUBudget = 1200

	// outerWireOverhead 是 FlowTLS 外层封装的近似开销：
	// 伪 TLS 头 + AEAD nonce/tag (33B) + IPv4/TCP 头 (52B) ≈ 85B。
	// 用于让 cc.Estimator 对齐真实线上字节数。
	outerWireOverhead = 85

	// defaultConnWindow 与 flowtls.RxQueueCapacity()（19.6MB）对齐：
	// 接收窗口 16MB 小于收包队列容量，避免收包队列满导致死锁。
	defaultConnWindow   = 16 << 20
	defaultStreamWindow = 4 << 20

	// defaultIdleTimeout / defaultClientKeepalive 对齐 tsubasa 原版 relay/streams.go：
	// 2 分钟空闲超时避免浏览/健康检查间歇频繁拆建连接；仅客户端发 20s Keepalive。
	defaultIdleTimeout     = 2 * time.Minute
	defaultClientKeepalive = 20 * time.Second

	// reportFallbackInterval / reportFallbackPkts 是纯单向接收时的兜底回报阈值：
	// 正常情况下 stream.Conn 会调用 Reporting() 顺路捎带 report；
	// 当对端只发不收（或本端长时间无下行包）时，靠兜底定时发出纯 report 包，
	// 确保发送端的 cc.Estimator 持续收到新鲜样本。
	reportFallbackInterval = 50 * time.Millisecond
	reportFallbackPkts     = 16
)

// wireTransport 把 *flowtls.Session 与 *cc.Estimator、*rstream.Conn 绑定为一条通道。
type wireTransport struct {
	session *flowtls.Session
	est     *cc.Estimator
	sc      *rstream.Conn
	epoch   time.Time

	txMu  sync.Mutex
	txCtr uint64

	rxMu           sync.Mutex
	rxHighCtr      uint64
	rxHighAt       time.Time
	rxPkts         uint64
	rxBytes        uint64
	rxReportedPkts uint64
	reportPending  bool
	lastReportSent time.Time

	onStats   func(PathStats)
	connsFn   func() int
	stopCh    chan struct{}
	closeOnce sync.Once
	rxDone    chan struct{}
	statsDone chan struct{}
}

// wireTransportOptions 构造底层桥接参数。
type wireTransportOptions struct {
	Client     bool
	Session    *flowtls.Session
	SendBPS    uint64
	TailRepair bool
	OnStats    func(PathStats)
	ConnsFn    func() int
}

func newWireTransport(opts wireTransportOptions) *wireTransport {
	now := time.Now()
	est := cc.NewAt(now)
	est.Sizes(innerMTUBudget + outerWireOverhead)

	wt := &wireTransport{
		session:   opts.Session,
		est:       est,
		epoch:     now,
		onStats:   opts.OnStats,
		connsFn:   opts.ConnsFn,
		stopCh:    make(chan struct{}),
		rxDone:    make(chan struct{}),
		statsDone: make(chan struct{}),
	}

	var reserve func(int) time.Time
	if rl := newRateLimiter(opts.SendBPS); rl != nil {
		reserve = rl.Reserve
	}

	var keepalive time.Duration
	if opts.Client {
		keepalive = defaultClientKeepalive
	}

	wt.sc = rstream.New(rstream.Config{
		Client:       opts.Client,
		Send:         wt.sendOne,
		SendBatch:    wt.sendBatch,
		Overhead:     wireHeaderLen + outerWireOverhead,
		Path:         func() *cc.Estimator { return wt.est },
		Reporting:    wt.requestReport,
		MaxPacket:    wt.maxStreamPacket,
		StreamWindow: defaultStreamWindow,
		ConnWindow:   defaultConnWindow,
		SendBuffer:   4 << 20,
		MaxStreams:   1024,
		Reserve:      reserve,
		TailRepair:   opts.TailRepair,
		IdleTimeout:  defaultIdleTimeout,
		Keepalive:    keepalive,
	})

	go wt.rxLoop()
	go wt.statsLoop()
	// 监控 stream.Conn 关闭：无论空闲超时还是主动关闭，都要回收底层 Session。
	go func() {
		select {
		case <-wt.sc.Done():
			wt.Close()
		case <-wt.stopCh:
		}
	}()
	return wt
}

// requestReport 由 stream.Conn 在即将发 ACK/Report 前调用，标记需要顺路捎带路径报告。
func (wt *wireTransport) requestReport(_ bool) {
	wt.rxMu.Lock()
	if wt.rxPkts > 0 {
		wt.reportPending = true
	}
	wt.rxMu.Unlock()
}

// maxStreamPacket 返回当前包可供 stream 层使用的最大净载荷字节数。
// 当有待捎带的 36 字节路径报告时，提前扣掉报告长度，确保总包不超过 MTU。
func (wt *wireTransport) maxStreamPacket() int {
	wt.rxMu.Lock()
	pending := wt.reportPending
	wt.rxMu.Unlock()
	if pending {
		return innerMTUBudget - wireHeaderLen - wireReportLen
	}
	return innerMTUBudget - wireHeaderLen
}

// takeReportLocked 在已持有 rxMu 时尝试取出待捎带的路径报告。
func (wt *wireTransport) takeReportLocked(now time.Time, force bool) (highCtr, pkts, bytes uint64, recvAtUs uint64, heldUs uint32, ok bool) {
	if wt.rxPkts == 0 {
		return 0, 0, 0, 0, 0, false
	}
	if !wt.reportPending && !force {
		return 0, 0, 0, 0, 0, false
	}
	wt.reportPending = false
	wt.rxReportedPkts = wt.rxPkts
	wt.lastReportSent = now
	highCtr = wt.rxHighCtr
	pkts = wt.rxPkts
	bytes = wt.rxBytes
	if !wt.rxHighAt.IsZero() {
		if d := wt.rxHighAt.Sub(wt.epoch); d > 0 {
			recvAtUs = uint64(d / time.Microsecond)
		}
		if h := now.Sub(wt.rxHighAt); h > 0 {
			us := h / time.Microsecond
			if us > 0xFFFFFFFF {
				us = 0xFFFFFFFF
			}
			heldUs = uint32(us)
		}
	}
	return highCtr, pkts, bytes, recvAtUs, heldUs, true
}

// buildWirePacket 组装单个内层数据报并登记到 cc.Estimator。
func (wt *wireTransport) buildWirePacket(payload []byte, filler bool, forceReport bool) []byte {
	now := time.Now()

	var (
		hasRep   bool
		highCtr  uint64
		pkts     uint64
		bytes    uint64
		recvAtUs uint64
		heldUs   uint32
	)
	// 若 payload 留得下 36B report，就顺路捎带。
	if len(payload) == 0 || wireHeaderLen+len(payload)+wireReportLen <= innerMTUBudget {
		wt.rxMu.Lock()
		highCtr, pkts, bytes, recvAtUs, heldUs, hasRep = wt.takeReportLocked(now, forceReport)
		wt.rxMu.Unlock()
	}

	flags := byte(0)
	if len(payload) > 0 {
		flags |= flagHasPayload
	}
	totalLen := wireHeaderLen + len(payload)
	if hasRep {
		flags |= flagHasReport
		totalLen += wireReportLen
	}

	wt.txMu.Lock()
	wt.txCtr++
	ctr := wt.txCtr
	wt.txMu.Unlock()

	pkt := make([]byte, totalLen)
	pkt[0] = wireMagic0
	pkt[1] = wireMagic1
	pkt[2] = flags
	binary.BigEndian.PutUint64(pkt[3:11], ctr)
	if len(payload) > 0 {
		copy(pkt[wireHeaderLen:], payload)
	}
	if hasRep {
		off := wireHeaderLen + len(payload)
		binary.BigEndian.PutUint64(pkt[off:off+8], highCtr)
		binary.BigEndian.PutUint64(pkt[off+8:off+16], pkts)
		binary.BigEndian.PutUint64(pkt[off+16:off+24], bytes)
		binary.BigEndian.PutUint64(pkt[off+24:off+32], recvAtUs)
		binary.BigEndian.PutUint32(pkt[off+32:off+36], heldUs)
	}

	wt.est.OnSend(ctr, len(pkt)+outerWireOverhead, now, filler)
	return pkt
}

// sendOne 发送单个 stream 包。
func (wt *wireTransport) sendOne(p []byte, filler bool) error {
	pkt := wt.buildWirePacket(p, filler, false)
	_, err := wt.session.WriteTo(pkt, wt.session.RemoteAddr())
	return err
}

// sendBatch 批量发送一组 stream 包，直通 flowtls.Session.WriteBatch -> sendmmsg。
func (wt *wireTransport) sendBatch(pkts [][]byte, filler []bool) error {
	if len(pkts) == 0 {
		return nil
	}
	out := make([][]byte, len(pkts))
	for i, p := range pkts {
		f := false
		if i < len(filler) {
			f = filler[i]
		}
		out[i] = wt.buildWirePacket(p, f, false)
	}
	return wt.session.WriteBatch(out)
}

// sendPureReport 发送一个纯路径报告包（不含 stream 载荷，filler=true）。
func (wt *wireTransport) sendPureReport() {
	pkt := wt.buildWirePacket(nil, true, true)
	_, _ = wt.session.WriteTo(pkt, wt.session.RemoteAddr())
}

// currentTxCtr 返回本端当前已发出的最大包序号，用于校验对端回报的合法性。
func (wt *wireTransport) currentTxCtr() uint64 {
	wt.txMu.Lock()
	c := wt.txCtr
	wt.txMu.Unlock()
	return c
}

// handleIncomingPacket 解析并分发单条解密后的内层数据报（供 rxLoop 与单测共用）。
//
// 必须先校验 2 字节魔数 "TS" 与 flags 保留位，再对 report.highCtr 做上界检查
// （<= 本端已发出的 txCtr）：如果未升级的旧版 QUIC 客户端连上同密码服务端，
// 其 QUIC Initial 包密文若被误解析为 report，会让 cc.Estimator.fated 变成
// 64 位随机数，进而触发 stream.lossShare.fates 无限循环打满 CPU。
func (wt *wireTransport) handleIncomingPacket(pkt []byte, now time.Time) (needFallbackReport bool) {
	if len(pkt) < wireHeaderLen {
		return false
	}
	if pkt[0] != wireMagic0 || pkt[1] != wireMagic1 {
		return false
	}
	flags := pkt[2]
	if flags&^flagValidMask != 0 {
		return false
	}
	ctr := binary.BigEndian.Uint64(pkt[3:11])
	if ctr == 0 {
		return false
	}

	bodyEnd := len(pkt)
	if flags&flagHasReport != 0 {
		if bodyEnd < wireHeaderLen+wireReportLen {
			return false
		}
		repOff := bodyEnd - wireReportLen
		highCtr := binary.BigEndian.Uint64(pkt[repOff : repOff+8])
		pkts := binary.BigEndian.Uint64(pkt[repOff+8 : repOff+16])
		bytes := binary.BigEndian.Uint64(pkt[repOff+16 : repOff+24])
		recvAtUs := binary.BigEndian.Uint64(pkt[repOff+24 : repOff+32])
		heldUs := binary.BigEndian.Uint32(pkt[repOff+32 : repOff+36])
		// 硬防线：回报的包序号绝不可能超过本端实际发出过的 txCtr，
		// 累计收包数也不可能超过 highCtr。
		if maxCtr := wt.currentTxCtr(); highCtr > 0 && highCtr <= maxCtr && pkts <= highCtr {
			ack := cc.Ack{
				Ctr:     highCtr,
				Number:  highCtr,
				Packets: pkts,
				Bytes:   bytes,
				RecvAt:  time.Duration(recvAtUs) * time.Microsecond,
				Hold:    time.Duration(heldUs) * time.Microsecond,
			}
			wt.est.OnAck(ack, now)
			// 对齐原版 tsubasa/relay/streams.go 的 onReport -> c.Wake()：
			// 报告释放窗口或更新速率后立刻唤醒 stream.Conn 发送循环。
			wt.sc.Wake()
		}
		bodyEnd = repOff
	}

	wt.rxMu.Lock()
	wt.rxPkts++
	wt.rxBytes += uint64(len(pkt) + outerWireOverhead)
	if ctr > wt.rxHighCtr {
		wt.rxHighCtr = ctr
		wt.rxHighAt = now
	}
	// 只有携带实际载荷的包才触发兜底回报，避免两端互相发纯报告包形成死循环。
	if flags&flagHasPayload != 0 {
		unreported := wt.rxPkts - wt.rxReportedPkts
		if unreported >= reportFallbackPkts ||
			(!wt.lastReportSent.IsZero() && now.Sub(wt.lastReportSent) >= reportFallbackInterval) ||
			wt.lastReportSent.IsZero() {
			wt.reportPending = true
			if now.Sub(wt.lastReportSent) >= reportFallbackInterval {
				needFallbackReport = true
			}
		}
	}
	wt.rxMu.Unlock()

	if flags&flagHasPayload != 0 && bodyEnd > wireHeaderLen {
		// stream.Conn.Receive 可能异步持有切片，必须拷贝独立缓冲。
		payload := make([]byte, bodyEnd-wireHeaderLen)
		copy(payload, pkt[wireHeaderLen:bodyEnd])
		wt.sc.Receive(payload)
	}
	return needFallbackReport
}

// rxLoop 持续从 flowtls.Session 读取解密后的内层包，喂给 cc.Estimator 与 stream.Conn。
func (wt *wireTransport) rxLoop() {
	defer close(wt.rxDone)
	defer wt.sc.Close()

	buf := make([]byte, 4096)
	for {
		n, _, err := wt.session.ReadFrom(buf)
		if err != nil {
			return
		}
		if wt.handleIncomingPacket(buf[:n], time.Now()) {
			wt.sendPureReport()
		}
	}
}

// statsLoop 每 2 秒采样一次路径指标并回调给上层（仅当配置了 OnStats 时生效）。
func (wt *wireTransport) statsLoop() {
	defer close(wt.statsDone)
	if wt.onStats == nil {
		return
	}
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-wt.stopCh:
			return
		case <-ticker.C:
			st := wt.sc.Stats()
			view := wt.est.View()
			lossPct := int(wt.sc.PacketLoss()*100 + 0.5)
			if l, ok := wt.est.Loss(); ok && int(l*100+0.5) > lossPct {
				lossPct = int(l*100 + 0.5)
			}
			conns := 1
			if wt.connsFn != nil {
				conns = wt.connsFn()
			}
			wt.onStats(PathStats{
				Remote:      wt.session.RemoteAddr().String(),
				RTT:         wt.est.LastRTT(),
				SmoothedRTT: wt.est.MinRTT(),
				BtlBw:       uint64(wt.est.BtlBw()),
				InFlight:    int64(view.InFlight),
				SentPackets: st.SentPackets,
				LostPackets: st.Lost,
				LossPct:     lossPct,
				RepairsSent: st.Repairs,
				Rebuilt:     st.Rebuilt,
				Conns:       conns,
			})
		}
	}
}

// Close 幂等关闭整条桥接通道，确保先停 stream 再关底层 Session，避免协程与 fd 泄漏。
func (wt *wireTransport) Close() error {
	var err error
	wt.closeOnce.Do(func() {
		close(wt.stopCh)
		if wt.sc != nil {
			wt.sc.Close()
		}
		if wt.session != nil {
			err = wt.session.Close()
		}
	})
	return err
}

// LocalAddr / RemoteAddr 代理到底层 Session（单测无真实 Session 时返回占位地址）。
func (wt *wireTransport) LocalAddr() net.Addr {
	if wt.session == nil {
		return streamRemoteAddr("127.0.0.1:0")
	}
	return wt.session.LocalAddr()
}

func (wt *wireTransport) RemoteAddr() net.Addr {
	if wt.session == nil {
		return streamRemoteAddr("127.0.0.1:0")
	}
	return wt.session.RemoteAddr()
}

// connCountHelper 供服务端原子统计活跃连接数。
type connCounter struct {
	n atomic.Int64
}

func (c *connCounter) Inc()     { c.n.Add(1) }
func (c *connCounter) Dec()     { c.n.Add(-1) }
func (c *connCounter) Get() int { return int(c.n.Load()) }
