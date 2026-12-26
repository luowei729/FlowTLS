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
	// 接收窗口 16MB 小于收包队列容量，避免收包队列满导致死锁；
	// 单流窗口与发送缓冲对齐 tsubasa 原版默认（8MB）。
	defaultConnWindow   = 16 << 20
	defaultStreamWindow = 8 << 20
	defaultSendBuffer   = 8 << 20

	// defaultIdleTimeout / defaultClientKeepalive 对齐 tsubasa 原版 relay/streams.go：
	// 2 分钟空闲超时避免浏览/健康检查间歇频繁拆建连接；仅客户端发 20s Keepalive。
	defaultIdleTimeout     = 2 * time.Minute
	defaultClientKeepalive = 20 * time.Second

	// clientDeadPeerTimeout 是客户端「已发包但连续无任何回包」的断连上限。
	//
	// 当服务端（如 V2bX 容器）重启/重建后，旧四元组会话在服务端内存消失，
	// 后续数据包会被静默丢弃；stream.Conn 本身仅靠 2 分钟 IdleTimeout 退出。
	// 仅在客户端侧记录「自上次收到对端合法包以来首次发包」的时刻：
	//   - 空闲不发包时计时为 0，绝不误杀长连接；
	//   - 只要发出请求/数据且连续 10 秒未收到服务端任何回包，立即关闭僵尸连接，
	//     由上层 Outbound.channel() 秒级重建新隧道。
	clientDeadPeerTimeout = 10 * time.Second
)

// wireTransport 把 *flowtls.Session 与 *cc.Estimator、*rstream.Conn 绑定为一条通道。
type wireTransport struct {
	client  bool
	session *flowtls.Session
	est     *cc.Estimator
	sc      *rstream.Conn
	epoch   time.Time

	txMu  sync.Mutex
	txCtr uint64

	rxMu          sync.Mutex
	rxHighCtr     uint64
	rxHighAt      time.Time
	rxPkts        uint64
	rxBytes       uint64
	reportPending bool

	// unansweredSinceNano 记录「发包后尚未收到对端任何回包」的起始纳秒时间戳（0=正常）。
	// 仅用于客户端快速感知服务端重启/NAT 失效，不干预任何流控与拥塞控制逻辑。
	unansweredSinceNano atomic.Int64
	deadPeerTimeout     time.Duration

	// rxDedup 在 rxMu 保护下按 ctr 去重，防止中间代理重传 TCP 段导致
	// rxPkts > rxHighCtr 永久毒化路径报告。
	rxDedup rxDeduper

	onStats   func(PathStats)
	connsFn   func() int
	stopCh    chan struct{}
	closeOnce sync.Once
	rxDone    chan struct{}
	statsDone chan struct{}

	// wirePktPool 复用内层发包缓冲，消除高吞吐发包时每包一次 make([]byte, totalLen) 的堆分配。
	// Session.WriteTo / WriteBatch 在返回前同步完成 AEAD 加密，因此返回后即可安全归还。
	wirePktPool sync.Pool
}

// rxDedupWords 是滑动去重位图的 uint64 槽位数（8 × 64 = 512 个包）。
// 512 包覆盖约 600KB 乱序跨度，零堆分配且 O(1) 判定。
const (
	rxDedupWords = 8
	rxDedupBits  = rxDedupWords * 64
)

// rxDeduper 按单调递增的 64 位包序号 ctr 做滑动窗口去重。
//
// 为什么必须按 ctr 去重：
//
//	在存在 Split-TCP 透明代理（会重传旧 TCP 段）或网络重复包的路径上，
//	对端可能多次收到同一个 ctr 的合法 AEAD 数据报。若不去重直接 rxPkts++，
//	会导致 rxPkts > rxHighCtr，从而让对端在校验 pkts <= highCtr 时永久丢弃
//	此后所有 36B 路径报告，使 cc.Estimator.OnAck 停摆、InFlight 超过 cwnd 锁死整条隧道。
type rxDeduper struct {
	high uint64
	bits [rxDedupWords]uint64
}

// mark 记录收到的 ctr；首次见到返回 true，重复或早于窗口 512 包返回 false。
func (d *rxDeduper) mark(ctr uint64) bool {
	if ctr == 0 {
		return false
	}
	if ctr > d.high {
		shift := ctr - d.high
		if shift >= rxDedupBits {
			// 跨度超过整个窗口，直接清空位图后标记当前位。
			d.bits = [rxDedupWords]uint64{}
		} else {
			// 仅清理 (d.high, ctr] 区间内将被复用的环形位，保留窗口内历史记录。
			for c := d.high + 1; c <= ctr; c++ {
				d.bits[(c>>6)&(rxDedupWords-1)] &^= 1 << (c & 63)
			}
		}
		d.bits[(ctr>>6)&(rxDedupWords-1)] |= 1 << (ctr & 63)
		d.high = ctr
		return true
	}
	diff := d.high - ctr
	if diff >= rxDedupBits {
		// 落后超过 512 包的过旧包按重复丢弃，防止环形位图回绕误判。
		return false
	}
	word := (ctr >> 6) & (rxDedupWords - 1)
	mask := uint64(1) << (ctr & 63)
	if d.bits[word]&mask != 0 {
		return false
	}
	d.bits[word] |= mask
	return true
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
		client:          opts.Client,
		session:         opts.Session,
		est:             est,
		epoch:           now,
		deadPeerTimeout: clientDeadPeerTimeout,
		onStats:         opts.OnStats,
		connsFn:         opts.ConnsFn,
		stopCh:          make(chan struct{}),
		rxDone:          make(chan struct{}),
		statsDone:       make(chan struct{}),
	}

	var reserve func(int) time.Time
	if rl := newRateLimiter(opts.SendBPS); rl != nil {
		reserve = rl.Reserve
	}

	var keepalive func() time.Duration
	if opts.Client {
		keepalive = func() time.Duration { return defaultClientKeepalive }
	}

	wt.sc = rstream.New(rstream.Config{
		Client:       opts.Client,
		Send:         wt.sendOne,
		SendBatch:    wt.sendBatch,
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
func (wt *wireTransport) requestReport(_ uint8, _ bool) {
	wt.rxMu.Lock()
	if wt.rxPkts > 0 {
		wt.reportPending = true
	}
	wt.rxMu.Unlock()
}

// maxStreamPacket 返回当前包可供 stream 层使用的最大净载荷字节数。
//
// 始终预留 36 字节路径报告空间（innerMTUBudget - wireHeaderLen - wireReportLen = 1153）：
//
//	stream.Conn.sendAll() 在 1024 次发包循环外只调用一次 MaxPacket()，
//	若动态按 reportPending 在 1189 与 1153 间切换，循环内 c.reporting() 置位后
//	仍会按 1189 打包，导致 11+1189+36 > 1200 跳过捎带报告，在满速下载时饿死对端
//	的 cc.Estimator.OnAck 与 InFlight 回收。恒定预留 36B 仅减少 3% 单包净载荷，
//	却保证任意满速场景下路径报告 100% 即时捎带。
func (wt *wireTransport) maxStreamPacket() int {
	return innerMTUBudget - wireHeaderLen - wireReportLen
}

// takeReportLocked 在已持有 rxMu 时尝试取出待捎带的路径报告。
func (wt *wireTransport) takeReportLocked(now time.Time) (highCtr, pkts, bytes uint64, recvAtUs uint64, heldUs uint32, ok bool) {
	if wt.rxPkts == 0 || !wt.reportPending {
		return 0, 0, 0, 0, 0, false
	}
	wt.reportPending = false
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

// wirePktPoolCap 是内层发包缓冲池的标准容量，足以装下整个 innerMTUBudget。
const wirePktPoolCap = innerMTUBudget + wireHeaderLen + wireReportLen

func (wt *wireTransport) getWireBuf(n int) []byte {
	if n <= wirePktPoolCap {
		if v := wt.wirePktPool.Get(); v != nil {
			b := v.([]byte)
			if cap(b) >= n {
				return b[:n]
			}
		}
		return make([]byte, n, wirePktPoolCap)
	}
	return make([]byte, n)
}

func (wt *wireTransport) putWireBuf(b []byte) {
	if cap(b) == wirePktPoolCap {
		wt.wirePktPool.Put(b[:wirePktPoolCap]) //nolint:staticcheck // 复用发包缓冲消除热路径 GC
	}
}

// buildWirePacket 组装单个内层数据报并登记到 cc.Estimator。
// 所有发包均由 stream.Conn 事件循环单通道驱动，不再由 rxLoop 并发插队发包。
func (wt *wireTransport) buildWirePacket(payload []byte, filler bool) []byte {
	now := time.Now()

	var (
		hasRep   bool
		highCtr  uint64
		pkts     uint64
		bytes    uint64
		recvAtUs uint64
		heldUs   uint32
	)
	// 若 payload 留得下 36B report，就顺路捎带（与 stream.Conn 的 Reporting -> MaxPacket 配合）。
	if len(payload) == 0 || wireHeaderLen+len(payload)+wireReportLen <= innerMTUBudget {
		wt.rxMu.Lock()
		highCtr, pkts, bytes, recvAtUs, heldUs, hasRep = wt.takeReportLocked(now)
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

	pkt := wt.getWireBuf(totalLen)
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
	if wt.client && !filler {
		wt.unansweredSinceNano.CompareAndSwap(0, now.UnixNano())
	}
	return pkt
}

// sendOne 发送单个 stream 包（单路径固定忽略 path）。
func (wt *wireTransport) sendOne(_ uint8, p []byte, filler bool) error {
	pkt := wt.buildWirePacket(p, filler)
	_, err := wt.session.WriteTo(pkt, wt.session.RemoteAddr())
	wt.putWireBuf(pkt)
	return err
}

// sendBatch 批量发送一组 stream 包，直通 flowtls.Session.WriteBatch -> sendmmsg。
func (wt *wireTransport) sendBatch(_ uint8, pkts [][]byte, filler []bool) error {
	if len(pkts) == 0 {
		return nil
	}
	// 常规批量使用栈上切片数组，避免热路径堆分配。
	var stackOut [64][]byte
	out := stackOut[:0]
	if len(pkts) > len(stackOut) {
		out = make([][]byte, 0, len(pkts))
	}
	for i, p := range pkts {
		f := false
		if i < len(filler) {
			f = filler[i]
		}
		out = append(out, wt.buildWirePacket(p, f))
	}
	err := wt.session.WriteBatch(out)
	for _, pkt := range out {
		wt.putWireBuf(pkt)
	}
	return err
}

// currentTxCtr 返回本端当前已发出的最大包序号，用于校验对端回报的合法性。
func (wt *wireTransport) currentTxCtr() uint64 {
	wt.txMu.Lock()
	c := wt.txCtr
	wt.txMu.Unlock()
	return c
}

// handleIncomingPacket 解析并分发单条解密后的内层数据报（供单测与借用缓冲调用方使用）。
// 会为 stream.Conn.Receive 拷贝独立 payload 切片，保证调用方复用 pkt 缓冲安全。
func (wt *wireTransport) handleIncomingPacket(pkt []byte, now time.Time) {
	wt.handleIncomingPacketInternal(pkt, now, false)
}

// handleIncomingPacketOwned 解析并分发已移交所有权的内层数据报（供 rxLoop 零拷贝热路径使用）。
// pkt 不再被调用方复用，因此可直接切子切片交给 stream.Conn.Receive，省去每包一次堆分配与拷贝。
func (wt *wireTransport) handleIncomingPacketOwned(pkt []byte, now time.Time) {
	wt.handleIncomingPacketInternal(pkt, now, true)
}

func (wt *wireTransport) handleIncomingPacketInternal(pkt []byte, now time.Time, owned bool) {
	if len(pkt) < wireHeaderLen {
		return
	}
	if pkt[0] != wireMagic0 || pkt[1] != wireMagic1 {
		return
	}
	flags := pkt[2]
	if flags&^flagValidMask != 0 {
		return
	}
	ctr := binary.BigEndian.Uint64(pkt[3:11])
	if ctr == 0 {
		return
	}
	// 收到通过 AEAD 与 "TS" 魔数校验的合法回包：重置客户端无应答计时。
	wt.unansweredSinceNano.Store(0)

	bodyEnd := len(pkt)
	if flags&flagHasReport != 0 {
		if bodyEnd < wireHeaderLen+wireReportLen {
			return
		}
		repOff := bodyEnd - wireReportLen
		highCtr := binary.BigEndian.Uint64(pkt[repOff : repOff+8])
		pkts := binary.BigEndian.Uint64(pkt[repOff+8 : repOff+16])
		bytes := binary.BigEndian.Uint64(pkt[repOff+16 : repOff+24])
		recvAtUs := binary.BigEndian.Uint64(pkt[repOff+24 : repOff+32])
		heldUs := binary.BigEndian.Uint32(pkt[repOff+32 : repOff+36])
		// 硬防线：回报的包序号绝不可能超过本端实际发出过的 txCtr。
		// 若对端为尚未升级去重的旧版本（因中间透明代理重传 TCP 段导致 pkts > highCtr），
		// 将 pkts 钳位到 highCtr 而不是丢弃整份报告，避免 cc.Estimator.OnAck 停摆导致
		// InFlight 只增不减、锁死整条连接。
		if maxCtr := wt.currentTxCtr(); highCtr > 0 && highCtr <= maxCtr {
			if pkts > highCtr {
				pkts = highCtr
			}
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
	if !wt.rxDedup.mark(ctr) {
		// 重复或过旧的 ctr：不累加 rxPkts/rxBytes，也不重复交付 stream 层，
		// 从数学上保证 rxPkts <= rxHighCtr 恒成立，避免毒化对端路径报告。
		wt.rxMu.Unlock()
		return
	}
	wt.rxPkts++
	wt.rxBytes += uint64(len(pkt) + outerWireOverhead)
	if ctr > wt.rxHighCtr {
		wt.rxHighCtr = ctr
		wt.rxHighAt = now
	}
	wt.rxMu.Unlock()

	if flags&flagHasPayload != 0 && bodyEnd > wireHeaderLen {
		var payload []byte
		if owned {
			// 调用方已移交 pkt 独立所有权，直接零拷贝切出净载荷视图。
			payload = pkt[wireHeaderLen:bodyEnd]
		} else {
			// stream.Conn.Receive 可能异步持有切片，借用缓冲必须拷贝独立副本。
			payload = make([]byte, bodyEnd-wireHeaderLen)
			copy(payload, pkt[wireHeaderLen:bodyEnd])
		}
		wt.sc.Receive(payload)
	}
}

// rxLoop 持续从 flowtls.Session 零拷贝读取解密后的内层包，喂给 cc.Estimator 与 stream.Conn。
func (wt *wireTransport) rxLoop() {
	defer close(wt.rxDone)
	defer wt.sc.Close()

	for {
		pkt, err := wt.session.ReadPacket()
		if err != nil {
			return
		}
		wt.handleIncomingPacketOwned(pkt, time.Now())
	}
}

// statsLoop 每 2 秒执行一次路径采样（若配置了 OnStats）以及客户端无应答健康检查。
func (wt *wireTransport) statsLoop() {
	defer close(wt.statsDone)
	if wt.onStats == nil && !wt.client {
		return
	}
	interval := 2 * time.Second
	if wt.client && wt.deadPeerTimeout > 0 && wt.deadPeerTimeout/4 < interval {
		interval = max(wt.deadPeerTimeout/4, 20*time.Millisecond)
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-wt.stopCh:
			return
		case <-ticker.C:
			if wt.client && wt.deadPeerTimeout > 0 {
				if since := wt.unansweredSinceNano.Load(); since > 0 &&
					time.Since(time.Unix(0, since)) >= wt.deadPeerTimeout {
					// 服务端已无响应（如容器重建丢弃旧会话）：关闭当前通道触发上层自动重连。
					go wt.Close()
					return
				}
			}
			if wt.onStats == nil {
				continue
			}
			st := wt.sc.Stats()
			view := wt.est.View()
			lossPct := int(st.PacketLoss*100 + 0.5)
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
				Mode:        st.Mode,
				Knee:        uint64(st.Knee),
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
