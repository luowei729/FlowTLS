package flowtls

// 本文件对应 legacy-rust:src/client.rs 的 `SendCtx` 结构，以及
// `run_session` 里「收包线程 + 三层握手」的部分。
//
// 为什么单独一个文件：quic-go 要求一个 `net.PacketConn`，而 quinn-proto 是
// 同步状态机、Rust 直接驱动。这一层是**库边界所必需的适配**，
// 不是设计选择，所以要把它的职责压到最小：
//
//	ReadFrom   ← Rust 收包线程投递的 payload（带 deadline 支持）
//	WriteTo    ← Rust 的 build_datagram + send_batch(n=1)，同步发送
//	Close      ← Rust 的 Drop + send_fin
//
// 明确**不做**的事（Go v1/v2 都在这里走过弯路）：
//   - 不排发送队列、不起 flush 协程：quic-go 在调用 WriteTo 之前就记录了
//     发送时刻，本地排队会被它算成网络 RTT（实测 213ms vs 链路 73ms）。
//   - 不做存活判定：Rust 没有 lastSeenAt / Probe，只有 QUIC idle timeout。

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

// rxQueueDepth 是收包通道深度。
//
// **必须装得下整个 QUIC 连接级接收窗口**（quic 包的 receiveWindow = 16MB），
// 即 rxQueueDepth × 最小包长 ≥ 16MB。否则是死锁而不是普通背压：
//
//	对端按窗口把 16MB 发满
//	→ 队列（8192 × 1332 ≈ 10.9MB）先满
//	→ deliver 阻塞（这里不能丢包，丢了 quic-go 会误判已交付）
//	→ recvLoop 停：不再读 socket，也不再发纯 ACK
//	→ 对端的发送窗口等不到 MAX_DATA，永远不释放
//	→ 这条连接上的新流全部打不开，只能重启进程
//
// 真机（2026-11-17，端口 2002，无限刷新测速页）：
// 日志里每条都是「connection download closed: stream N canceled by local
// with error code 0」，随后新请求全部超时，而套接字队列是空的——
// 数据堵在用户态队列里，内核侧看不出来。
//
// 16384 × 1200 ≈ 19.6MB，比 16MB 窗口多 22%。
// 客户端只有 1 条会话；服务端按会话计。
// **不要照抄 Rust 的 8192**：Rust 侧 quinn 的窗口与这里不同。
const rxQueueDepth = 16384

// minQUICPayload 是一个 QUIC 包的最小净载荷（保守值）。
//
// 真实载荷通常更大，所以按它算出的容量是上界，
// 拿去和接收窗口比不会把不够装误判成够装。
// 必须与 quic/config.go 的 initialMTU（1200）保持一致。
const minQUICPayload = 1200

// RxQueueCapacity 返回收包队列能缓存的最大字节数。
//
// 导出是为了让 quic 包的单测能断言「队列容量 ≥ 连接级接收窗口」。
// 两个值分属不同的包，只写在注释里的话，以后改窗口的人不会想起改队列。
func RxQueueCapacity() int { return rxQueueDepth * minQUICPayload }

// Session 是一条伪造 TCP 连接，实现 quic-go 需要的 net.PacketConn。
type Session struct {
	raw   *rawSocket
	codec *Codec
	// H3 / UDP 伪装模式字段：仅在 h3Mode=true 时启用，零特权走标准 UDPConn 或自定义 PacketConn（TUN/detour）。
	// h3RawUDP=false 表示 RFC 9001 QUIC/HTTP3 伪装；h3RawUDP=true 表示纯随机无 QUIC 特征加密 UDP。
	// h3Connected=true 表示 h3Conn 为已 DialUDP 的连接态 socket（无需传目的地址）；false 表示未连接态（ListenPacket/服务端共享）。
	h3Mode      bool
	h3RawUDP    bool
	h3Connected bool
	h3Conn      *net.UDPConn
	h3PktConn   net.PacketConn
	h3DCID      [h3DCIDLen]byte
	h3SCID      [h3SCIDLen]byte
	h3Peer      atomic.Pointer[netip.AddrPort]
	// logger 是诊断日志出口，恒非 nil（构造时经 loggerOr 归一）。
	//
	// 它来自 ClientConfig/ServerConfig.Logger，也就是 sing-box 的 logger，
	// 因此这里的每一行日志都受 `log.level` 控制。
	logger Logger
	// ownsRaw 表示本会话是否拥有 raw socket 的生命周期。
	//
	// **客户端必须显式设为 true**：Go 的 bool 零值是 false，而 false 的语义
	// 是「共享 socket，绝不关闭」。漏设会让每次重连泄漏 3 个 fd，
	// 其中接收 fd 带 8MB SO_RCVBUF 且仍在复制整机流量——
	// 表现为「跑一段时间后 RTT 逐步恶化」，而应用日志里毫无异常。
	//
	// 服务端所有会话共享 Listener 的 socket，绝不能在这里关。
	ownsRaw bool

	// autoPort 表示 localPort 是自动分配的，Close 时要归还。
	//
	// 不能把「归还」放在 Dial 的 defer 里：defer 在 Dial 返回时就执行，
	// 而 Dial 返回成功正是隧道要开始工作的时候 —— 那样端口会立刻被
	// 释放，另一个实例就能抢到同一个端口，四元组又撞车了。
	autoPort bool
	peer     netip.AddrPort
	// localPort 是本端端口，remotePort 是对端端口
	localPort  uint16
	remotePort uint16
	// localIP 是回包使用的源地址。空（零值）表示用 raw socket 的探测值。
	//
	// 为什么需要它：多 IP 主机（云主机的公网 IP + 内网 IP 都在同一张网卡上）
	// 时，路由探测只能拿到「内核默认选的那个源 IP」，不一定是客户端发往的
	// 那个地址。回包源 IP 一旦不对，客户端会把包当作无关流量丢掉。
	//
	// 服务端在收包时就已经知道对端发往的是哪个地址（ParsedPacket.Dst），
	// 直接沿用它就是**零配置且永远正确**的源地址。
	localIP netip.Addr

	// credentialPassword 是本会话所用凭据的明文。
	//
	// **只给上层做身份映射，不参与任何日志。**
	// 用法见 userEntry.password 的注释：上层把用户 uuid 当作密码，
	// 于是它就能把连接归到具体用户上（计费/限速）。
	//
	// 客户端会话留空（客户端不知道也不需要知道自己用的是哪条凭据的
	// “别人视角”）；服务端在建会话时填入。
	credentialPassword string

	// mu 保护下面所有 TCP 状态与写缓冲。
	//
	// quic-go 的发送协程调 WriteTo（改 seq/ipid）与我们的收包协程
	// 发纯 ACK 会并发，必须加锁。
	mu      sync.Mutex
	seq     uint32
	peerSeq uint32
	// peerAck / peerWin / peerWScale 跟踪对端（或中间 Split-TCP 透明代理）通告的
	// TCP 接收窗口，受 mu 保护。
	//
	// 为什么需要它：Split-TCP 透明代理刚建连时 TCP 接收窗口通常只有 64KB~150KB
	// （win=129 << 9），若发送端直接突发灌入数百 KB，超窗包会被透明代理内核直接
	// 静默丢弃（造成 50%~72% 假丢包并卡死窗口自动放大）。在窗口 < 2MB 时轻度节流
	// 使在途量不越过 peerWin，透明代理在 1~2 个 RTT 内就会自动把窗口放大至 8MB+；
	// 直连 FakeTCP 对端窗口恒为 33.5MB，自动跳过零开销。
	peerAck    uint32
	peerWin    uint32
	peerWScale uint8
	// peerNoTS 表示对端（或中间防火墙）在握手中剥离了 TCP Timestamp 选项，
	// 置位后数据段自动切回 20 字节标准 TCP 头，不再硬塞 TS 选项。
	peerNoTS  bool
	peerWinCh chan struct{}
	// l3Mode / txRing / dupAckCnt / lastAckAdvance 构成双态自适应 L3 精准补洞状态（受 mu 保护）。
	//   - 直连 FakeTCP 对端通告 33.5MB 大窗口且永不发 SACK / DUP-ACK，l3Mode 恒为 false，
	//     txRing 零分配、零拷贝、零重传，保持 100% 纯粹 UDP 级无队头阻塞体验；
	//   - 经 Split-TCP 透明代理（初始小窗口 < 2MB、或收到 SACK / 3×DUP-ACK）时自动激活并锁存
	//     l3Mode，用最新 TSval/Ack 毫秒级精准填平透明代理 TCP 接收栈空洞，避免 64% 假丢包锁死。
	l3Mode         bool
	txRing         []txRetxSeg
	dupAckCnt      int
	lastAckAdvance time.Time
	// retxSink 仅用于单测拦截并校验补洞重发包（生产环境恒为 nil）。
	retxSink func(pkts [][]byte)
	// peerISN 是对端 SYN 的序号，**创建后永不改变**。
	//
	// 服务端用它识别「四元组复用」：客户端源端口固定，重启后 SYN 的 ISN
	// 一定和旧会话不同。这是 Rust `conns.retain(|_, c| c.client != client)`
	// 在本移植里的等价判据——Rust 由 quinn 报 NewConnection 时清理，
	// 我们的分流是按四元组做的，所以要在握手一开始就判断。
	peerISN uint32
	ipid    uint16
	// isnMark 是本条会话在 SYN 上使用的分流标记（0 表示本端是客户端
	// 且用的是 cfg.ISNMark，或本端是服务端但从对端 SYN 里没提取到）。
	//
	// 服务端回 SYN-ACK 时会把同一个标记写回自己这一侧的 ISN；
	// **客户端不再用它校验 SYN-ACK**（透明 TCP 代理会改写 seq，
	// 严格校验会让有效 SYN-ACK 被丢弃，见 isSYNACKFor 注释）。
	// 后续数据包不带任何标记 —— 序列号从 ISN+1 正常递增。
	isnMark uint16
	clock   *TcpClock
	ackPend int
	lastAck time.Time

	// rx 是已解密的 QUIC 数据报队列（Rust `pkt_rx` 的下游）
	rx      chan []byte
	closeCh chan struct{}
	closed  atomic.Bool
	once    sync.Once

	// ---- 发送队列（Rust `drain_transmits` + `send_batch` 的对应物）----
	//
	// 为什么要队列：单个 `sendto` 在真实 ONX 上非常贵（实测 Oracle ARM
	// 单包 34µs，一万多包/秒就把 1 核吃满），而 `sendmmsg` 一次带
	// 32 个包能把每包降到 20.6µs。Rust 的做法正是把本轮所有要发的报文
	// 收集到 `PacketBatch`，一次 `send_batch` 发出。
	//
	// **深度刻意很小**：它只是发送协程与 txLoop 之间的交接点，支持单包与整批
	// 两种形态（共用同一 FIFO 通道，严格保证 ACK/FIN 不越过数据包乱序）。
	txCh   chan txItem
	txStop chan struct{}
	txDone chan struct{}
	txOnce sync.Once
	// txPool 复用发送缓冲：稳态下除 syscall 外零分配。
	// 容量要能装下 MTU 1500 + 以太网头余量，构包时 BuildPacketInto 会自己扩。
	txPool sync.Pool
	// txBatchPool 复用 WriteBatch 交给 txLoop 的切片壳，消除每批堆分配。
	txBatchPool sync.Pool

	// ---- 三次握手状态（仅客户端使用）----
	//
	// 与 Rust 事件循环里的 `awaiting_syn_ack` + `next_syn_at` 等价：
	// 收包协程是唯一读 socket 的地方，所以把判定放在那里。
	synISN uint32
	// awaitingSYNACK 表示还在等 SYN-ACK（Rust `awaiting_syn_ack`）。
	// 等待期间**不得发送任何 QUIC 数据**，否则严格 NAT 会当成非法包丢弃。
	awaitingSYNACK atomic.Bool
	// handshakeDone 在握手完成时关闭，唤醒 exchangeSYN。
	handshakeDone chan struct{}
	onceHandshake sync.Once
	// sni 是伪 ClientHello 携带的 SNI（不参与握手校验）。
	sni string
	// readDeadline 是可唤醒的读超时控制器。
	//
	// quic-go 靠 SetReadDeadline 驱动握手超时、idle 超时与关闭唤醒：
	// 若只存原子时间戳，正在无超时阻塞或等待长 timer 的 ReadFrom 无法被
	// 提前唤醒（SetReadDeadline(time.Now()) 失效）。
	readDeadline deadlineSignal

	// 收发缓冲复用（受 mu 保护）
	wRecord []byte
	// wPkt 是握手阶段的单包缓冲（ClientHello / ServerHello 直接发送时复用）。
	//
	// 稳态数据面**不能**用它：数据包要交给发送协程批量发出，缓冲在
	// 发出去之前不能被下一包覆盖，所以走 txPool 每包一块。
	wPkt []byte

	// rxFrag / rxFragNextSeq / rxOOO 用于跨连续 TCP 段拼接被 Split-TCP 透明代理切开的
	// 残缺 TLS Record，并吸收公网 ECMP 造成的微秒级乱序（10ms 极速非阻塞交付，无队头阻塞）。
	// rxRcvNxt / rxSackSpans 是 L3 模式下的外层纯序号记分板（不缓存载荷字节），
	// 与内层交付彻底解耦：保证回程 ACK/SACK 100% 符合真实 TCP 语义（让透明代理拥塞控制收敛），
	// 同时绝不扣压内层数据制造 TCP-over-TCP 队头阻塞。
	// 均仅由唯一的收包分发协程访问，无需加锁。
	rxFrag         []byte
	rxFragNextSeq  uint32
	rxStreamInited bool
	rxOOO          []rxOOOSeg
	rxOOOBytes     int
	rxRcvNxt       uint32
	rxRcvInited    bool
	rxSackSpans    []rxSackSpan

	// 统计（供上层日志）
	pktsSent atomic.Uint64
	pktsRecv atomic.Uint64
	txErr    atomic.Uint64
	// rxShort 统计「明文比调用方缓冲长」的次数。
	//
	// 正常为 0：quic-go 提供的缓冲 >= MTU。非 0 说明缓冲假设被破坏，
	// 必须能看见（静默截断会让 QUIC 收到半个包）。
	rxShort atomic.Uint64
	// lastSeenAt 只用于日志/诊断，**不参与任何存活判定**
	// （Rust 没有存活判定，见文件头）。
	lastSeenAt atomic.Int64
}

// CredentialPassword 返回本会话所用凭据的明文，供上层映射用户身份。
//
// **调用方绝不能把它写进日志。**
// 日志里要标识凭据请用 flowtls 自己打印的 id（uXXXXXXXX），
// 那是 authID 的短摘要，能对上下游但不泄露密钥。
//
// 返回空串表示本端是客户端，或服务端没能定位凭据
// （正常情况下不会发生：服务端会话一定经过首包鉴权）。
func (s *Session) CredentialPassword() string { return s.credentialPassword }

// net.PacketConn 接口断言。编译期即可发现签名不一致。
var _ net.PacketConn = (*Session)(nil)

// timeoutError 是 net.Error 的最小实现，Timeout() 返回 true。
//
// quic-go 靠 `err.(net.Error).Timeout()` 区分「读超时」与真错误：
// 前者是正常的 deadline 到期，后者才需要上报。
type timeoutError struct{}

func (timeoutError) Error() string   { return "flowtls: i/o timeout" }
func (timeoutError) Timeout() bool   { return true }
func (timeoutError) Temporary() bool { return true }

var _ net.Error = timeoutError{}

// deadlineSignal 是零依赖、零值安全的可唤醒 deadline 控制器。
//
// 语义对齐 net.PacketConn.SetReadDeadline：调用 set(t) 设定或缩短截止时间时，
// 会通过关闭内部 channel 立即唤醒正在阻塞的 ReadFrom；零值未初始化时懒创建
// channel，避免单测手工构造 Session{} 时触发 close(nil) panic。
type deadlineSignal struct {
	mu    sync.Mutex
	timer *time.Timer
	ch    chan struct{}
	// gen 是代际计数器，每次 set/stop 递增。
	//
	// 定时回调只允许关闭自己那一代的 channel：只靠 timer.Stop()
	// 无法阻止「已到期但尚未执行」的旧回调，它会在新 set 复用
	// 同一个 channel 后把它关闭，导致新的 deadline 提前失效。
	gen uint64
}

func isClosedChan(ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

func (d *deadlineSignal) ensureLocked() {
	if d.ch == nil {
		d.ch = make(chan struct{})
	}
}

func (d *deadlineSignal) wait() <-chan struct{} {
	d.mu.Lock()
	d.ensureLocked()
	ch := d.ch
	d.mu.Unlock()
	return ch
}

func (d *deadlineSignal) set(t time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.gen++ // 使旧定时器的待执行回调失效
	if d.timer != nil {
		d.timer.Stop()
		d.timer = nil
	}
	d.ensureLocked()
	closed := isClosedChan(d.ch)
	if t.IsZero() {
		if closed {
			d.ch = make(chan struct{})
		}
		return
	}
	if dur := time.Until(t); dur > 0 {
		if closed {
			d.ch = make(chan struct{})
		}
		cur := d.ch
		myGen := d.gen
		d.timer = time.AfterFunc(dur, func() {
			d.mu.Lock()
			defer d.mu.Unlock()
			// 仅当仍属于同一代且 channel 未被替换时才关闭，
			// 避免旧回调误关新 deadline 的 channel。
			if d.gen == myGen && d.ch == cur && !isClosedChan(cur) {
				close(cur)
			}
		})
		return
	}
	// 截止时间已在过去：立即关闭通道唤醒正在阻塞的 ReadFrom。
	if !closed {
		close(d.ch)
	}
}

func (d *deadlineSignal) stop() {
	d.mu.Lock()
	d.gen++ // 使待执行的定时回调失效
	if d.timer != nil {
		d.timer.Stop()
		d.timer = nil
	}
	d.mu.Unlock()
}

// ReadPacket 零拷贝读取一个已解密的内层数据报，直接移交切片所有权给调用方。
//
// 相比 net.PacketConn.ReadFrom(p)，省去了「从 s.rx 拷进临时缓冲 + 上层再次拷贝」
// 的两轮整包内存拷贝，专供 flowtls/tsubasa rxLoop 热路径使用。
func (s *Session) ReadPacket() ([]byte, error) {
	dlCh := s.readDeadline.wait()
	if isClosedChan(dlCh) {
		return nil, timeoutError{}
	}
	select {
	case data := <-s.rx:
		return data, nil
	default:
	}
	select {
	case data := <-s.rx:
		return data, nil
	case <-dlCh:
		return nil, timeoutError{}
	case <-s.closeCh:
		return nil, net.ErrClosed
	}
}

// ReadFrom 读取一个 QUIC 数据报。
//
// 返回的 addr 恒为对端地址：伪造 TCP 是点对点的。
// **必须实现可唤醒的 deadline**：quic-go 把握手超时、idle 超时和
// 关闭取消都挂在 SetReadDeadline 上。
func (s *Session) ReadFrom(p []byte) (int, net.Addr, error) {
	dlCh := s.readDeadline.wait()
	// 若 deadline 已到期，立刻返回超时（与 net.PacketConn 约定一致）。
	if isClosedChan(dlCh) {
		return 0, nil, timeoutError{}
	}
	// 快路径：已有数据就直接返回。
	select {
	case data := <-s.rx:
		return s.finishRead(p, data), s.peerUDPAddr(), nil
	default:
	}

	select {
	case data := <-s.rx:
		return s.finishRead(p, data), s.peerUDPAddr(), nil
	case <-dlCh:
		return 0, nil, timeoutError{}
	case <-s.closeCh:
		return 0, nil, net.ErrClosed
	}
}

// finishRead 把数据拷进调用方缓冲并记账。
//
// 拷贝长度以 p 的长度为上限（Rust 侧由 quinn 提供足够大的缓冲；
// quic-go 也会给 MTU 大小的缓冲，不会截断）。
func (s *Session) finishRead(p, data []byte) int {
	n := copy(p, data)
	if n < len(data) {
		// 截断是异常：quic-go 的缓冲应该 >= MTU。计数而不是静默。
		s.rxShort.Add(1)
	}
	return n
}

// txQueueDepth 是发送队列深度。
//
// 它只用于衔接「quic-go 发送协程」与「发送协程」，不是用来吸收积压的：
// 发送协程每次醒来都会把能拿到的一次性发完（最多 maxSendBatch 个）。
const txQueueDepth = 64

// txBufCap 是一个发送缓冲的初始容量（MTU 上限 + 余量）。
const txBufCap = 2048

// txItem 是 txCh 里的一条有序发送任务：要么单包，要么已构好的整批。
type txItem struct {
	single []byte
	batch  [][]byte
}

// txRetxSeg 缓存一条已发出但尚未被对端 TCP ACK 确认的有载荷段，
// 仅在 l3Mode（Split-TCP 透明代理路径）激活时启用。
type txRetxSeg struct {
	seq     uint32
	endSeq  uint32
	payload []byte
	sentAt  time.Time
	retries uint8
}

// peerWinThrottleMax 是启用对端窗口保护与 L3 透明代理探测的阈值（2MB）。
// 直连 FakeTCP 对端通告 65535<<9 ≈ 33.5MB，远高于此阈值，快路径零开销直接跳过；
// Split-TCP 透明代理起步窗口仅 64KB~150KB，小于此阈值时自动激活 L3 精准补洞与小窗分批流控，
// 让透明代理的 TCP autotuning 顺利把窗口放大到 8MB+ 而非因超窗丢包卡死。
const (
	peerWinThrottleMax = 2 << 20
	// peerWinMaxWait 取 60ms（覆盖常见跨境链路完整 1 个 RTT 的 ACK 往返），
	// 防止过早超时放行把超窗包砸进 Split-TCP 透明代理 66KB 初始接收缓冲。
	peerWinMaxWait = 60 * time.Millisecond

	// L3 透明代理精准补洞参数（直连模式完全不触发）：
	//   - txRingMaxSegs: 最多缓存 512 个未确认段（~600KB 上限，防内存失控）
	//   - txRetxCooldown: 单段补发最小冷却 5ms，防止连续到达的 SACK 重复轰炸同一段
	//   - txRetxMaxRetries: 单段最多补发 6 次，避免死连接无限重传
	//   - txRetxMaxBurst: 单次 SACK 最多补发 8 段，防止突发冲击透明代理缓冲
	//   - txRetxRTO: 尾部单包丢失无后续 SACK 时的兜底重传超时（100ms）
	txRingMaxSegs    = 512
	txRetxCooldown   = 5 * time.Millisecond
	txRetxMaxRetries = 6
	txRetxMaxBurst   = 8
	txRetxRTO        = 100 * time.Millisecond
)

// isSmallWindow 返回当前对端通告窗口是否处于小窗阶段（0 < peerWin < 2MB）。
func (s *Session) isSmallWindow() bool {
	s.mu.Lock()
	small := s.peerWin > 0 && s.peerWin < peerWinThrottleMax
	s.mu.Unlock()
	return small
}

// waitPeerWindow 在对端通告小窗口（< 2MB，如 Split-TCP 透明代理初期）且在途 TCP 字节
// 已顶满 peerWin 时短时等待新 ACK 推进窗口，最多等 15ms 绝不死锁。
func (s *Session) waitPeerWindow(need uint32) {
	if s.peerWinCh == nil {
		return
	}
	var deadline time.Time
	for {
		s.mu.Lock()
		win := s.peerWin
		inFlight := int32(s.seq - s.peerAck)
		s.mu.Unlock()

		// 未收到有效小窗口、窗口已涨过 2MB、或在途量尚有空间：直接放行。
		if win == 0 || win >= peerWinThrottleMax || inFlight <= 0 || uint32(inFlight)+need <= win {
			return
		}
		if deadline.IsZero() {
			deadline = time.Now().Add(peerWinMaxWait)
		}
		rem := time.Until(deadline)
		if rem <= 0 {
			return
		}
		timer := time.NewTimer(rem)
		select {
		case <-s.peerWinCh:
			timer.Stop()
		case <-timer.C:
			return
		case <-s.closeCh:
			timer.Stop()
			return
		}
	}
}

// WriteTo 发送一个内层数据报（对应 Rust `build_datagram` + `send_batch`）。
//
// 构包在锁内完成（要推进 seq/ipid，必须串行），实际发包交给发送协程
// 批量发出——对应 Rust 的 `drain_transmits` 把报文攒进 `PacketBatch` 再
// 一次 `send_batch`。
func (s *Session) WriteTo(p []byte, addr net.Addr) (int, error) {
	if s.closed.Load() {
		return 0, net.ErrClosed
	}
	if s.h3Mode {
		if err := s.h3WritePacket(p); err != nil {
			return 0, err
		}
		return len(p), nil
	}
	s.waitPeerWindow(uint32(len(p) + 33))
	buf := s.getTxBuf()
	now := time.Now()
	s.mu.Lock()
	s.wRecord = s.codec.SealInto(s.wRecord[:0], p)
	// 数据包 TCP 头已携带最新 Ack（Piggyback 捎带确认），清零待确认计数避免多发纯 ACK。
	s.ackPend = 0
	s.lastAck = now
	pkt := s.appendSegmentAtLocked(buf, s.wRecord, TCPPSH|TCPACK, s.clock.TSVal())
	s.mu.Unlock()

	// 与 Rust `drain_transmits` 一致：发送失败只记日志，不打断连接。
	// 返回错误会让上层发送循环退出（整条连接失效），
	// 而伪 TCP 层的一次 send 失败往往是瞬时的。
	if !s.enqueueTx(pkt) {
		s.putTxBuf(pkt)
		return len(p), nil
	}
	return len(p), nil
}

// WriteBatch 批量发送多个明文数据报（供 tsubasa stream.Config.SendBatch 使用）。
//
// 整批报文在一次持锁内连续推进 seq/ipid、共享单次时间戳并完成 AEAD 加密封装，
// 同时清零 ackPend（数据包已捎带确认）；随后作为单个 txItem 整批推入 txCh，
// 把 N 次 channel 通信压缩为 1 次，由 txLoop 直接 sendmmsg 发出。
func (s *Session) WriteBatch(pkts [][]byte) error {
	if len(pkts) == 0 {
		return nil
	}
	if s.closed.Load() {
		return net.ErrClosed
	}
	if s.h3Mode {
		return s.h3WriteBatch(pkts)
	}
	if len(pkts) == 1 {
		_, err := s.WriteTo(pkts[0], nil)
		return err
	}
	// 小窗阶段（如 Split-TCP 透明代理 66KB 起步窗口）按 4 包微批切分并逐批校验窗口，
	// 避免一次把 32 包（~38KB）整批砸穿初始缓冲造成超窗丢包；窗口放大至 >= 2MB 后自动切回极速整批。
	if s.isSmallWindow() && len(pkts) > 4 {
		for off := 0; off < len(pkts); off += 4 {
			end := off + 4
			if end > len(pkts) {
				end = len(pkts)
			}
			if err := s.writeBatchChunk(pkts[off:end]); err != nil {
				return err
			}
		}
		return nil
	}
	return s.writeBatchChunk(pkts)
}

// writeBatchChunk 将一批明文数据报在单次持锁内封装并推入发送队列。
func (s *Session) writeBatchChunk(pkts [][]byte) error {
	var estBytes uint32
	for _, p := range pkts {
		estBytes += uint32(len(p) + 33)
	}
	s.waitPeerWindow(estBytes)
	built := s.getTxBatch(len(pkts))
	now := time.Now()
	s.mu.Lock()
	tsVal := s.clock.TSVal()
	// 数据包已捎带最新 Ack，清零待确认计数避免高速发送方向多发纯 ACK。
	s.ackPend = 0
	s.lastAck = now
	for _, p := range pkts {
		buf := s.getTxBuf()
		s.wRecord = s.codec.SealInto(s.wRecord[:0], p)
		pkt := s.appendSegmentAtLocked(buf, s.wRecord, TCPPSH|TCPACK, tsVal)
		built = append(built, pkt)
	}
	s.mu.Unlock()

	if !s.enqueueTxBatch(built) {
		for _, pkt := range built {
			s.putTxBuf(pkt)
		}
		s.putTxBatch(built)
		return net.ErrClosed
	}
	return nil
}

func (s *Session) getTxBatch(n int) [][]byte {
	if v := s.txBatchPool.Get(); v != nil {
		b := v.([][]byte)[:0]
		if cap(b) >= n {
			return b
		}
	}
	capN := maxSendBatch
	if n > capN {
		capN = n
	}
	return make([][]byte, 0, capN)
}

func (s *Session) putTxBatch(b [][]byte) {
	if cap(b) <= maxSendBatch*2 {
		clear(b[:cap(b)])
		s.txBatchPool.Put(b[:0]) //nolint:staticcheck // 复用批切片壳减少热路径分配
	}
}

// getTxBuf / putTxBuf 复用发送缓冲。
func (s *Session) getTxBuf() []byte {
	if v := s.txPool.Get(); v != nil {
		return v.([]byte)[:0]
	}
	return make([]byte, 0, txBufCap)
}

func (s *Session) putTxBuf(b []byte) {
	// 只回收容量合适的，避免把异常大的缓冲一直留在池里
	if cap(b) == txBufCap || cap(b) < 2*txBufCap {
		s.txPool.Put(b[:0]) //nolint:staticcheck // 存 []byte 进 sync.Pool 是既定用法
	}
}

// startTx 启动发送协程（幂等）。
func (s *Session) startTx() {
	s.txOnce.Do(func() {
		s.txCh = make(chan txItem, txQueueDepth)
		s.txStop = make(chan struct{})
		s.txDone = make(chan struct{})
		go s.txLoop()
	})
}

// enqueueTx 把单个构好的报文交给发送协程。
//
// 返回 false 表示会话正在关闭，调用方负责回收缓冲。
// 队列满时**阻塞**而不是丢弃：丢弃会让上层误判为链路丢包。
func (s *Session) enqueueTx(pkt []byte) bool {
	s.startTx()
	select {
	case s.txCh <- txItem{single: pkt}:
		return true
	case <-s.closeCh:
		return false
	}
}

// enqueueTxBatch 把一整批已构好的报文作为单个元素推入 txCh。
func (s *Session) enqueueTxBatch(batch [][]byte) bool {
	s.startTx()
	select {
	case s.txCh <- txItem{batch: batch}:
		return true
	case <-s.closeCh:
		return false
	}
}

// txLoop 是发送协程：醒来后把队列里已有的单包/整批凑成批次，一次 sendmmsg 发出。
//
// 与 Rust `drain_transmits` 一致：每轮最多 maxSendBatch 个，凑不满立即发，
// 不做任何等待或定时排空——凑批不能引入额外延迟。
func (s *Session) txLoop() {
	defer close(s.txDone)
	dst := s.peer.Addr()
	batch := make([][]byte, 0, maxSendBatch)
	for {
		var first txItem
		select {
		case <-s.txStop:
			s.flushTx(dst)
			return
		case first = <-s.txCh:
		}
		if first.batch != nil {
			s.sendAndRecycle(first.batch, dst)
			s.putTxBatch(first.batch)
			continue
		}
		batch = append(batch[:0], first.single)
		// 非阻塞地再凑一些单包：遇到整批则先发掉手头单包再发整批，严格保序。
	fill:
		for len(batch) < maxSendBatch {
			select {
			case item := <-s.txCh:
				if item.batch != nil {
					s.sendAndRecycle(batch, dst)
					batch = batch[:0]
					s.sendAndRecycle(item.batch, dst)
					s.putTxBatch(item.batch)
					break fill
				}
				batch = append(batch, item.single)
			default:
				break fill
			}
		}
		if len(batch) > 0 {
			s.sendAndRecycle(batch, dst)
			batch = batch[:0]
		}
	}
}

func (s *Session) sendAndRecycle(pkts [][]byte, dst netip.Addr) {
	sent, err := s.raw.SendBatch(pkts, dst)
	if sent > 0 {
		s.pktsSent.Add(uint64(sent))
	}
	if err != nil {
		s.noteSendError(err)
	}
	for _, p := range pkts {
		s.putTxBuf(p)
	}
}

// flushTx 在退出前排空队列（Close 时 FIN 必须真的发出去）。
func (s *Session) flushTx(dst netip.Addr) {
	batch := make([][]byte, 0, maxSendBatch)
	for {
		select {
		case item := <-s.txCh:
			if item.batch != nil {
				if len(batch) > 0 {
					s.sendAndRecycle(batch, dst)
					batch = batch[:0]
				}
				s.sendAndRecycle(item.batch, dst)
				s.putTxBatch(item.batch)
				continue
			}
			batch = append(batch, item.single)
			if len(batch) < maxSendBatch {
				continue
			}
		default:
		}
		if len(batch) == 0 {
			return
		}
		s.sendAndRecycle(batch, dst)
		batch = batch[:0]
	}
}

// noteSendError 记录发送失败，最多每秒打一条日志（避免刷屏）。
func (s *Session) noteSendError(err error) {
	// 关闭后的发送失败是正常路径（Close 与收包协程发纯 ACK 存在竞态），
	// 不能计入链路故障。
	if errors.Is(err, errSocketClosed) || errors.Is(err, net.ErrClosed) {
		return
	}
	n := s.txErr.Add(1)
	if n == 1 || n%1000 == 0 {
		s.logger.Error("发送失败（累计 ", n, " 次）: ", err)
	}
}

// appendSegmentLocked 把 TLS 记录封装成一个 TCP 段（含 IP 头）。
// 调用方必须持有 s.mu。对应 Rust `SendCtx::build_datagram` 的报文部分。
func (s *Session) appendSegmentLocked(dst, payload []byte, flags uint8) []byte {
	return s.appendSegmentAtLocked(dst, payload, flags, s.clock.TSVal())
}

// appendSegmentAtLocked 允许调用方在一整批报文内复用同一 tsVal，避免每包调 time.Since。
func (s *Session) appendSegmentAtLocked(dst, payload []byte, flags uint8, tsVal uint32) []byte {
	seg := TcpSeg{
		Seq:   s.seq,
		Ack:   s.peerSeq,
		Flags: flags,
		IPID:  s.ipid,
		// 窗口随未读包数变化：恒为 65535 是明显的伪造特征。
		// unread 用「已投递但未被 ReadFrom 取走的包数 × 1400」估算，
		// 与 Rust 事件循环里 `streams.pending + pkt_rx.len()*1400` 同口径。
		Window:  AdvertisedWindow(len(s.rx) * 1400),
		TSVal:   tsVal,
		TSecr:   s.clock.PeerTS,
		NoTS:    s.peerNoTS,
		Payload: payload,
	}
	// 源地址：会话若自带就用它（服务端从入包目的地址继承而来），
	// 否则回落到 raw socket 的路由探测值（客户端的正常路径）。
	src := s.localIP
	if !src.IsValid() {
		src = s.raw.localIP
	}
	dst = BuildPacketInto(dst, src, s.peer.Addr(),
		s.localPort, s.remotePort, seg)
	// L3 透明代理模式下缓存已发有载荷段副本，供 SACK / 3×DUP-ACK / RTO 毫秒级精准补洞。
	// 直连 FakeTCP 对端 l3Mode 恒为 false，此处直接跳过零拷贝零开销。
	segSeq := s.seq
	nSeq := seqLen(flags, len(payload))
	if s.l3Mode && len(payload) > 0 {
		s.recordTxSegLocked(segSeq, segSeq+nSeq, payload, time.Now())
	}
	// TCP 语义：序号按载荷推进
	s.seq += nSeq
	s.ipid = NextIPID(s.ipid)
	return dst
}

// recordTxSegLocked 在 l3Mode 下将一条已发有载荷段记入环形缓存（调用方必须持有 s.mu）。
func (s *Session) recordTxSegLocked(seq, endSeq uint32, payload []byte, now time.Time) {
	if len(s.txRing) >= txRingMaxSegs {
		// 超出容量上限时淘汰最老的一段，保证内存有严格上界。
		copy(s.txRing, s.txRing[1:])
		s.txRing[len(s.txRing)-1] = txRetxSeg{}
		s.txRing = s.txRing[:len(s.txRing)-1]
	}
	cp := make([]byte, len(payload))
	copy(cp, payload)
	s.txRing = append(s.txRing, txRetxSeg{
		seq:     seq,
		endSeq:  endSeq,
		payload: cp,
		sentAt:  now,
	})
}

// buildRetxPacketLocked 用原 seq 但最新 Ack / TSVal / IPID 重封一条缺失段（调用方必须持有 s.mu）。
// 绝不能复发旧原始报文：携带过期 TSval 会触发对端/透明代理 RFC 7323 PAWS 静默丢弃；
// 同时绝不能推进 s.seq，避免序号空间错位。
func (s *Session) buildRetxPacketLocked(seg *txRetxSeg, tsVal uint32) []byte {
	buf := s.getTxBuf()
	src := s.localIP
	if !src.IsValid() && s.raw != nil {
		src = s.raw.localIP
	}
	pkt := BuildPacketInto(buf, src, s.peer.Addr(),
		s.localPort, s.remotePort, TcpSeg{
			Seq:     seg.seq,
			Ack:     s.peerSeq,
			Flags:   TCPPSH | TCPACK,
			IPID:    s.ipid,
			Window:  AdvertisedWindow(len(s.rx) * 1400),
			TSVal:   tsVal,
			TSecr:   s.clock.PeerTS,
			NoTS:    s.peerNoTS,
			Payload: seg.payload,
		})
	s.ipid = NextIPID(s.ipid)
	return pkt
}

// trimTxRingLocked 清理所有已被 ack 确认的已发段（调用方必须持有 s.mu）。
func (s *Session) trimTxRingLocked(ack uint32) {
	drop := 0
	for drop < len(s.txRing) && int32(s.txRing[drop].endSeq-ack) <= 0 {
		s.txRing[drop] = txRetxSeg{}
		drop++
	}
	if drop == 0 {
		return
	}
	rem := len(s.txRing) - drop
	if rem == 0 {
		s.txRing = s.txRing[:0]
		return
	}
	copy(s.txRing, s.txRing[drop:])
	for i := rem; i < len(s.txRing); i++ {
		s.txRing[i] = txRetxSeg{}
	}
	s.txRing = s.txRing[:rem]
}

// isCoveredBySACK 判断 [seq, endSeq) 是否已被任一 SACK 块完整覆盖。
func isCoveredBySACK(seq, endSeq uint32, sacks [4][2]uint32, count int) bool {
	for i := 0; i < count; i++ {
		if int32(seq-sacks[i][0]) >= 0 && int32(endSeq-sacks[i][1]) <= 0 {
			return true
		}
	}
	return false
}

// sendRetxBatch 将精准补洞构造好的重发包送入发送队列（或单测钩子）。
func (s *Session) sendRetxBatch(pkts [][]byte) {
	if len(pkts) == 0 {
		return
	}
	if s.retxSink != nil {
		s.retxSink(pkts)
		return
	}
	if s.raw == nil || s.closed.Load() {
		for _, p := range pkts {
			s.putTxBuf(p)
		}
		return
	}
	if len(pkts) == 1 {
		if !s.enqueueTx(pkts[0]) {
			s.putTxBuf(pkts[0])
		}
		return
	}
	built := s.getTxBatch(len(pkts))
	built = append(built, pkts...)
	if !s.enqueueTxBatch(built) {
		for _, p := range built {
			s.putTxBuf(p)
		}
		s.putTxBatch(built)
	}
}

// checkRetransmit 在 5ms 心跳时检查 L3 模式下是否存在尾部滞留未确认段（RTO 兜底）。
// 仅在 l3Mode 激活且 txRing 非空时运行，直连模式直接返回零开销。
func (s *Session) checkRetransmit(now time.Time) {
	if s.closed.Load() {
		return
	}
	var retx [][]byte
	s.mu.Lock()
	if s.l3Mode && len(s.txRing) > 0 && now.Sub(s.lastAckAdvance) >= txRetxRTO {
		tsVal := s.clock.TSVal()
		for i := 0; i < len(s.txRing) && len(retx) < 2; i++ {
			seg := &s.txRing[i]
			if seg.retries >= txRetxMaxRetries {
				continue
			}
			if now.Sub(seg.sentAt) < txRetxRTO {
				continue
			}
			seg.sentAt = now
			seg.retries++
			retx = append(retx, s.buildRetxPacketLocked(seg, tsVal))
		}
	}
	s.mu.Unlock()
	if len(retx) > 0 {
		s.sendRetxBatch(retx)
	}
}

// sendPureACK 发一个纯 ACK（无载荷）。
//
// 真实 TCP 是双向确认的：下载方向必须有反向纯 ACK，否则一眼就是伪造。
// ACK 与数据走**同一个队列**，否则 ACK 可能越过数据发出，
// 序号就倒挂了。
func (s *Session) sendPureACK() {
	if s.closed.Load() {
		return
	}
	buf := s.getTxBuf()
	s.mu.Lock()
	s.ackPend = 0
	s.lastAck = time.Now()
	pkt := s.appendSegmentLocked(buf, nil, TCPACK)
	s.mu.Unlock()
	if !s.enqueueTx(pkt) {
		s.putTxBuf(pkt)
	}
}

// sendFIN 发 FIN 拆除连接，让拆除过程像真实 TCP（对应 Rust `send_fin`）。
func (s *Session) sendFIN() {
	if s.closed.Load() {
		return
	}
	buf := s.getTxBuf()
	s.mu.Lock()
	pkt := s.appendSegmentLocked(buf, nil, TCPFIN|TCPACK)
	s.mu.Unlock()
	if !s.enqueueTx(pkt) {
		s.putTxBuf(pkt)
	}
}

// Close 关闭会话（对应 Rust 的 `Drop for SendCtx` + `send_fin`）。
//
// 顺序要求：先发 FIN（让线上像正常拆连），再置 closed、唤醒所有阻塞方、
// 最后关 raw socket（客户端独占）。
func (s *Session) Close() error {
	s.once.Do(func() {
		if s.h3Mode {
			s.closed.Store(true)
			s.readDeadline.stop()
			close(s.closeCh)
			// 客户端独占 h3Conn/h3PktConn，必须关闭；服务端共享 Listener 的 h3Conn，绝不在这里关。
			if s.ownsRaw {
				if s.h3Conn != nil {
					_ = s.h3Conn.Close()
				}
				if s.h3PktConn != nil {
					_ = s.h3PktConn.Close()
				}
			}
			return
		}
		// 发送协程必须先起来：sendFIN 要靠它把 FIN 真的发出去，
		// 而从未发送过数据的会话还没启动过它。
		s.startTx()
		s.sendFIN()
		s.closed.Store(true)
		s.readDeadline.stop()
		close(s.closeCh)
		// 通知发送协程排空后退出，并等它把 FIN 发完（有上限，不无限等）。
		close(s.txStop)
		select {
		case <-s.txDone:
		case <-time.After(200 * time.Millisecond):
		}
		// 只在自己拥有 socket 时才关。
		//
		// 客户端每个 Session 独占一个 rawSocket（3 个 fd），必须有归属方；
		// 服务端所有会话共享 Listener 的 socket，绝不能在这里关。
		if s.ownsRaw {
			_ = s.raw.Close()
		}
		// 归还自动分配的源端口。放在最后：先关 socket 再放端口，
		// 避免新会话拿到端口时旧 socket 还在往同一个四元组发包。
		if s.autoPort {
			ReleaseSourcePort(s.localPort)
		}
	})
	return nil
}

// LocalAddr 返回本端地址。
//
// 优先用会话自己的 localIP（服务端从入包目的地址继承而来），
// 多 IP 主机上才能与 appendSegmentLocked 实际写入的源地址一致；
// 客户端会话 localIP 为空，回落到 raw socket 的路由探测值。
func (s *Session) LocalAddr() net.Addr {
	ip := s.localIP
	if !ip.IsValid() && s.raw != nil {
		ip = s.raw.localIP
	}
	return net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, s.localPort))
}

// peerUDPAddr 返回对端地址的 net.Addr 视图（每次分配一个，量很小）。
func (s *Session) peerUDPAddr() net.Addr {
	return net.UDPAddrFromAddrPort(s.peer)
}

// RemoteAddr 返回对端地址。quic.Transport 的 Dial 需要它作为目的地址。
func (s *Session) RemoteAddr() net.Addr {
	return net.UDPAddrFromAddrPort(s.peer)
}

// SendMode 返回底层发送路径描述（供上层记启动日志）。
func (s *Session) SendMode() string {
	if s.h3Mode {
		if s.h3RawUDP {
			return "udp_plain"
		}
		return "udp_h3"
	}
	if s.raw == nil {
		return "none"
	}
	return s.raw.SendMode()
}

// idleFor 返回距最后一次收到对端包已过去多久（供服务端空闲回收使用）。
//
// 与 Rust 服务端一致：按「多久没收到任何包」判断死活
// （UDP 无连接，客户端可能直接消失）。零值视为刚建立。
func (s *Session) idleFor() time.Duration {
	v := s.lastSeenAt.Load()
	if v == 0 {
		return 0
	}
	return time.Since(time.Unix(0, v))
}

// SetDeadline 实现 net.PacketConn。
func (s *Session) SetDeadline(t time.Time) error {
	if err := s.SetReadDeadline(t); err != nil {
		return err
	}
	return s.SetWriteDeadline(t)
}

// SetReadDeadline 设置读超时。零值表示不超时；过去时间立即唤醒阻塞中的 ReadFrom。
func (s *Session) SetReadDeadline(t time.Time) error {
	s.readDeadline.set(t)
	return nil
}

// SetWriteDeadline 设置写超时。
//
// 写方向不需要真实现：底层 sendto 在阻塞 fd 上是同步完成的
// （Rust 同样没有写超时），这里只接受值不做事，避免调用方因返回错误中断。
func (s *Session) SetWriteDeadline(t time.Time) error { return nil }

// StartReceiver 启动常驻收包协程（对应 Rust 的收包线程）。
//
// 必须在握手完成后调用：握手阶段由 Dial 独占 raw socket。
func (s *Session) StartReceiver() {
	go s.recvLoop()
}

// rxOOOSeg 暂存一条微乱序提前到达的 TCP 载荷段，供缺失段在微秒级补齐后无缝拼接。
type rxOOOSeg struct {
	seq  uint32
	data []byte
	at   time.Time
}

// rxSackSpan 是 L3 模式下外层 TCP 接收记分板的一段已收到序号区间 [start, end)。
// 仅存 16 字节元数据（不存载荷），与内层 10ms 非阻塞交付彻底解耦。
type rxSackSpan struct {
	start uint32
	end   uint32
	at    time.Time
}

const (
	// rxOOOMaxSegs / rxOOOMaxBytes / rxOOOMaxWait / rxOOOMaxSpan 共同约束内层乱序重组器上限：
	//   - ECMP 引起的常见微乱序跨度仅 1~4 包（< 1ms），16 槽位 / 64KB 足以 100% 吸收；
	//   - 遇真实网络丢包时，满 16 槽位、满 64KB 或等待满 10ms 即自动跳过空洞强推交付，
	//     并借助 resyncTLSRecord 重新对齐下一条 TLS Record，绝不引入外层队头阻塞。
	rxOOOMaxSegs  = 16
	rxOOOMaxBytes = 64 * 1024
	rxOOOMaxWait  = 10 * time.Millisecond
	rxOOOMaxSpan  = 128 * 1024

	// rxSackMaxSpans / rxSackMaxWait 约束 L3 外层 SACK 记分板上限：
	// 空洞若超过 300ms 仍未被透明代理重传填平则强制推进 rxRcvNxt，彻底防死锁。
	rxSackMaxSpans = 16
	rxSackMaxWait  = 300 * time.Millisecond
)

// recvBufSize 是收包缓冲大小。
//
// Rust 用 `vec![0u8; 65536]`，但那正好是 GRO 聚合后的上限：一个 skb
// 带上 IP/TCP 头后可以超过 64KB，`recvfrom` 就会**静默截断**，包因此消失。
// 实测（Go×Go 真链路）表现为吞吐只有对端实现的 一半、且抓包可见周期
// 50~160ms 的停顿（截断 → QUIC 重传），而 `lost` 计数恒为 0。
//
// 取 256KB 并配 `MSG_TRUNC` 检测（见 socket_linux.go 的 Recv），
// 与 AGENTS.md 约束 15 一致。
const recvBufSize = 256 * 1024

// maxRecvBatch 是单轮最多消化的收包帧数（Rust `while batch.len() < 256`）。
//
// 为什么要批量：Rust 的事件循环是「阻塞收 1 帧 + 非阻塞再凑最多 256 帧」，
// 一轮结束才做一次延迟确认判定。逐帧独立处理时，256 个数据帧会触发
// 128 次纯 ACK 发送（每 2 帧一次），回程包数量凭空翻倍；Rust 里同样的
// 256 帧只发 1 个纯 ACK。这不是「优化」，而是对齐 Rust 的既有行为
// （见 `client.rs:754` / `server.rs:456` 的注释）。
const maxRecvBatch = 256

// recvSlotCount 是一次 recvmmsg 最多带多少个槽位。
//
// 与接收批量（maxRecvBatch=256）解耦：一轮排空会连续调几次 recvmmsg。
// 取 8 是把 syscall 数直接降到 1/8，而内存代价可控（见 recvSlotCap）。
const recvSlotCount = 8

// recvSlotCap 是单个槽位的缓冲容量。
//
// **不能等于 recvBufSize（256KB）**：8 × 256KB = 2MB/会话，服务端多会话时
// 内存会失控。取 128KB 是折中——网卡 GRO 的聚合上限通常是 64KB
// （`GRO_MAX_SIZE`），128KB 留了一倍余量，同时 8 槽位共 1MB/会话。
//
// 若某个极端聚合包真的超过 128KB，会被 MSG_TRUNC 检测到（计数 + 一次性
// Warn），由 QUIC 重传覆盖；看到那条告警就设置 FLOWTLS_RECVMMSG=0 关掉批量。
const recvSlotCap = 128 * 1024

// recvSlots 是批量收包用的槽位集合（调用方复用，稳态零分配）。
//
// 每个槽位独立缓冲而不是共用一块：recvmmsg 要把 8 个不同的 iovec 交给内核，
// 共用一块会让 8 个报文写进同一地址互相覆盖。
type recvSlots struct {
	bufs [recvSlotCount][]byte
	lens [recvSlotCount]int
}

// newRecvSlots 分配槽位。只在开启批量收包时调用（关闭时零内存开销）。
func newRecvSlots() *recvSlots {
	r := &recvSlots{}
	for i := range r.bufs {
		r.bufs[i] = make([]byte, recvSlotCap)
	}
	return r
}

// framePoolCap 是收包帧缓冲池的固定容量（2048 字节，覆盖标准以太网帧与 802.1Q VLAN）。
// 超过此长度的偶发 GRO 大帧仍走独立分配且不归还池中，避免把 64KB 缓冲长期滞留在池里。
const framePoolCap = 2048

var framePool = sync.Pool{
	New: func() any {
		return make([]byte, framePoolCap)
	},
}

// allocFrameCopy 从对象池取出缓冲并拷贝原始帧；超长帧按需堆分配。
func allocFrameCopy(src []byte) []byte {
	n := len(src)
	if n <= framePoolCap {
		buf := framePool.Get().([]byte)[:n]
		copy(buf, src)
		return buf
	}
	buf := make([]byte, n)
	copy(buf, src)
	return buf
}

// recycleFrameBuf 将由 allocFrameCopy 分配的帧缓冲归还对象池（安全忽略 nil 与超长帧）。
func recycleFrameBuf(b []byte) {
	if cap(b) == framePoolCap {
		framePool.Put(b[:framePoolCap]) //nolint:staticcheck // 复用标准帧缓冲减少收包热路径 GC
	}
}

// recvResult 是收包协程交给循环的一帧。frame 为 nil 表示这次读取失败。
//
// h 是这一帧的注入句柄（见 frameHandle），与 frame 严格配对：
// 收包协程在 Recv 之后**立刻**取快照，再由 channel 一起交出去。
//
// **Session 这条路径从不填 h，这是有意的**：只有服务端需要「把不是本协议的包
// 还给内核」（伪装站共存），而服务端的收包全部在 Listener 里完成（约束：
// Session 在服务端不启动 recvLoop）。客户端扣留下来的包都是自己的，丢弃才是
// 正确动作，也就不需要句柄。
type recvResult struct {
	frame []byte
	h     frameHandle
	err   error
	// cost 是交给 frameBudget 的字节数（与 acquire 的 n 一致）；
	// 错误帧或无数据帧为 0。消费方处理完必须 release(cost) 归还预算。
	cost int
	// source 是服务端收包时该帧来自的 raw 通道（双栈时区分 v4/v6），
	// 用于按对应通道回注（Windows）；客户端单栈会话为 nil。
	source *rawSocket
}

// recvLoop 是收包协程：读原始帧 → 过滤 → 解密 → 投递（对应 Rust 收包线程）。
//
// 单一 socket 读取者原则：只有内部读协程访问 s.raw.Recv / recvBatch 并按序
// 写入 frames，主循环只从 frames 排空（最多 maxRecvBatch 帧）。
// 之前主循环在取完 1 帧后又直接调 s.raw.recvAvailable 读同一个 recvFD，
// 会越过 frames 中已排队的帧造成大跨度乱序（触发 QUIC 虚假丢包重传），
// 且在 WinDivert 下会并发覆写 lastAddr。
func (s *Session) recvLoop() {
	// 批量收包的槽位：仅当 FLOWTLS_RECVMMSG=1 时分配，由唯一读协程独占使用。
	var slots *recvSlots
	if recvBatchEnabled() {
		slots = newRecvSlots()
	}
	frames := make(chan recvResult, recvHandoffDepth)
	// 交接队列在途帧的总字节预算：避免主循环阻塞时 frames 堆满数百 MB
	// 大帧（GRO 合并包），同时保留 8192 个小帧的抗抖动能力。
	budget := newFrameBudget()
	go func() {
		scratch := make([]byte, recvBufSize)
		for {
			if s.closed.Load() {
				return
			}
			n, err := s.raw.Recv(scratch)
			if errors.Is(err, errSocketClosed) || s.closed.Load() {
				return
			}
			var frame []byte
			if err == nil && n > 0 {
				// 先拿预算再分配拷贝：预算不足时阻塞读协程（背压），
				// 与 channel 满时的行为一致，不会丢包。
				if !budget.acquire(n, s.closeCh) {
					return
				}
				frame = allocFrameCopy(scratch[:n])
			}
			select {
			case frames <- recvResult{frame: frame, err: err, cost: len(frame)}:
			case <-s.closeCh:
				recycleFrameBuf(frame)
				budget.release(len(frame))
				return
			}
			if err != nil {
				// 读失败短暂退避，避免异常 fd 空转刷 CPU。
				select {
				case <-time.After(10 * time.Millisecond):
				case <-s.closeCh:
					return
				}
				continue
			}
			// 若开启 recvmmsg 批量收包，在同一个读协程内顺序排空并送入 frames，
			// 保证所有帧严格按内核到达顺序进入主循环。
			if slots != nil {
				for done := 1; done < maxRecvBatch; {
					if s.closed.Load() {
						return
					}
					cnt, berr := s.raw.recvBatch(slots)
					if berr != nil {
						if errors.Is(berr, errSocketClosed) || s.closed.Load() {
							return
						}
						select {
						case frames <- recvResult{err: berr}:
						case <-s.closeCh:
							return
						}
						break
					}
					if cnt == 0 {
						break
					}
					for i := 0; i < cnt; i++ {
						if slots.lens[i] <= 0 {
							continue
						}
						sz := slots.lens[i]
						if !budget.acquire(sz, s.closeCh) {
							return
						}
						f := allocFrameCopy(slots.bufs[i][:sz])
						select {
						case frames <- recvResult{frame: f, cost: sz}:
						case <-s.closeCh:
							recycleFrameBuf(f)
							budget.release(sz)
							return
						}
					}
					done += cnt
				}
			}
		}
	}()
	wake := time.NewTimer(5 * time.Millisecond)
	defer wake.Stop()
	for {
		if s.closed.Load() {
			return
		}
		var res recvResult
		got := false
		select {
		case res = <-frames:
			got = true
		case <-wake.C:
		case <-s.closeCh:
			return
		}
		if !wake.Stop() {
			select {
			case <-wake.C:
			default:
			}
		}
		wake.Reset(5 * time.Millisecond)
		if !got {
			now := time.Now()
			s.flushExpiredOOO(now)
			s.checkRetransmit(now)
			s.flushDelayedACK()
			continue
		}
		if res.err != nil {
			budget.release(res.cost)
			if s.closed.Load() || errors.Is(res.err, errSocketClosed) {
				return
			}
			s.logger.Error("raw recv 失败: ", res.err)
			continue
		}
		if len(res.frame) > 0 {
			s.recvFrame(res.frame)
			recycleFrameBuf(res.frame)
		}
		budget.release(res.cost)
		// 从 frames 顺序排空已到达的帧（绝不直接读 s.raw，避免乱序）。
		s.drainFrames(frames, budget)
		// 一轮收包结束才判定一次延迟确认（对应 Rust 批末的 `due` 判定）
		s.flushDelayedACK()
	}
}

// drainFrames 非阻塞地从 frames 通道顺序消化已到达的帧（每轮最多 maxRecvBatch 帧）。
func (s *Session) drainFrames(frames <-chan recvResult, budget *frameBudget) {
	for i := 1; i < maxRecvBatch; i++ {
		if s.closed.Load() {
			return
		}
		select {
		case res := <-frames:
			if res.err != nil {
				recycleFrameBuf(res.frame)
				budget.release(res.cost)
				if !s.closed.Load() && !errors.Is(res.err, errSocketClosed) {
					s.logger.Error("raw recv 失败: ", res.err)
				}
				return
			}
			if len(res.frame) > 0 {
				s.recvFrame(res.frame)
				recycleFrameBuf(res.frame)
			}
			budget.release(res.cost)
		default:
			return
		}
	}
}

// recvFrame 处理一帧原始报文：解析 → 过滤 → 握手判定或数据投递。
//
// 对应 Rust 收包线程里的 `parse_frame` + 两个过滤条件。
func (s *Session) recvFrame(raw []byte) {
	p, ok := ParseFrame(raw)
	if !ok {
		return
	}
	// 先做端口/IP 过滤，避免把无关流量送进解密路径
	if !s.matchPeer(p) {
		return
	}
	// 等待 SYN-ACK 阶段：先完成三次握手，这个包不再送进 QUIC。
	//
	// 只接受 SYN+ACK 标志位，**不校验 ISN 标记**：透明 TCP 代理会改写
	// SYN-ACK 的 seq/TSval，严格校验会让有效 SYN-ACK 被静默丢弃。
	// 非 SYN+ACK 的包在这里直接返回，不会落到 handleIncoming 污染握手状态。
	if s.awaitingSYNACK.Load() && p.Flags&TCPSYN != 0 && p.Flags&TCPACK != 0 {
		if s.isSYNACKFor(p) {
			s.handleSYNACK(p)
		}
		return
	}
	s.handleIncoming(p)
}

// matchPeer 判断这个包是否属于本会话。
//
// 与 Rust 收包线程的三个条件一致：源端口 == 对端端口、目的端口 == 本端端口、
// 源 IP == 对端 IP。
func (s *Session) matchPeer(p ParsedPacket) bool {
	return p.Src == s.peer.Addr() &&
		p.SrcPort == s.remotePort &&
		p.DstPort == s.localPort
}

// handleIncoming 处理一个属于本会话的包：更新 TCP 状态 + 解密交付。
//
// 对应 Rust `handle_incoming`：只处理 ApplicationData 记录，
// 0x16 的握手表演包直接忽略。
//
// **本协议从不发 RST**（只有 SYN/SYN-ACK/ACK/PSH/FIN），所以收到 RST
// 只可能来自对端内核或中间设备，必须在函数入口就丢掉：既不推进
// peerSeq，也不刷新 lastSeenAt（把 RST 当「对端存活」会让死连接被长期
// 复用，AGENTS.md 约束 17）。
func (s *Session) handleIncoming(p ParsedPacket) {
	// **RST 直接忽略，连 lastSeenAt 都不能更新**（AGENTS.md 约束 17）。
	//
	// 本协议从不发 RST，所以能收到 RST 只有两种来源：
	//   - 对端内核（没有对应 socket）；
	//   - 中间设备伪造。
	// 两种都不能当成「对端存活」的证据：原实现先更新 lastSeenAt 再判空载荷，
	// 结果一条已死连接只要被内核 RST 蹭一下，空闲回收就被无限推迟；
	// 伪 RST 还能把 peerSeq 推到任意值，把后续真数据全判成乱序。
	if p.Flags&TCPRST != 0 {
		return
	}
	now := time.Now()
	s.lastSeenAt.Store(now.UnixNano())

	var retxPkts [][]byte
	s.mu.Lock()
	// 无载荷控制段（如 FIN / 纯 ACK）按常规推进 peerSeq；
	// 有载荷数据段的 peerSeq 必须严格跟随下方连续字节流边界 rxFragNextSeq 推进，
	// 绝不能在乱序/丢包时跳号确认，否则透明代理的 TCP 拥塞控制会误判 0% 丢包并无限拉爆 cwnd 砸穿队列。
	if len(p.Payload) == 0 {
		next := p.Seq + seqLen(p.Flags, 0)
		if next-s.peerSeq < 0x8000_0000 {
			s.peerSeq = next
		}
	}
	// 先更新时间戳回显，确保下方若触发补洞重发，重发包携带最新的 TSecr。
	if p.HasTS && s.peerNoTS {
		s.peerNoTS = false
	}
	s.clock.Observe(p.TSVal, p.HasTS)

	// 更新对端最新确认号、通告窗口与 L3 精准补洞状态。
	winUpdated := false
	if p.Flags&TCPACK != 0 {
		ackDiff := int32(p.Ack - s.peerAck)
		if ackDiff > 0 {
			s.peerAck = p.Ack
			s.dupAckCnt = 0
			s.lastAckAdvance = now
			winUpdated = true
			if len(s.txRing) > 0 {
				s.trimTxRingLocked(p.Ack)
			}
		} else if ackDiff == 0 && len(p.Payload) == 0 && int32(s.seq-s.peerAck) > 0 {
			// 纯重复 ACK 且仍有未确认在途数据：透明代理或中间 TCP 栈正在请求补洞。
			s.dupAckCnt++
			if s.dupAckCnt >= 3 && !s.l3Mode {
				s.l3Mode = true
				s.lastAckAdvance = now
			}
		}
		newWin := uint32(p.Window) << s.peerWScale
		if newWin != s.peerWin {
			s.peerWin = newWin
			winUpdated = true
		}
		if newWin > 0 && newWin < peerWinThrottleMax && !s.l3Mode {
			s.l3Mode = true
			s.lastAckAdvance = now
		}

		// 触发路径 1：TCP SACK 精准补洞（最高优先级，< 1ms 精确填平缺失空洞）
		if p.SACKCount > 0 {
			if !s.l3Mode {
				s.l3Mode = true
				s.lastAckAdvance = now
			}
			if len(s.txRing) > 0 {
				maxRight := p.SACKs[0][1]
				for i := 1; i < p.SACKCount; i++ {
					if int32(p.SACKs[i][1]-maxRight) > 0 {
						maxRight = p.SACKs[i][1]
					}
				}
				tsVal := s.clock.TSVal()
				for i := range s.txRing {
					if len(retxPkts) >= txRetxMaxBurst {
						break
					}
					seg := &s.txRing[i]
					// 只补落在 [peerAck, maxRight) 区间内且未被任何 SACK 块覆盖的真实空洞。
					if int32(seg.endSeq-s.peerAck) <= 0 {
						continue
					}
					if int32(seg.endSeq-maxRight) > 0 {
						break
					}
					if isCoveredBySACK(seg.seq, seg.endSeq, p.SACKs, p.SACKCount) {
						continue
					}
					if seg.retries >= txRetxMaxRetries {
						continue
					}
					// 首次补洞（retries==0）零延迟立即响应，适配 <1ms 机房近端透明代理；
					// 已补发过（retries>0）才施加 5ms 冷却，防止连续 SACK 风暴轰炸同一段。
					if seg.retries > 0 && now.Sub(seg.sentAt) < txRetxCooldown {
						continue
					}
					seg.sentAt = now
					seg.retries++
					retxPkts = append(retxPkts, s.buildRetxPacketLocked(seg, tsVal))
				}
			}
		} else if s.dupAckCnt >= 3 && (s.dupAckCnt == 3 || (s.dupAckCnt-3)%2 == 0) && len(s.txRing) > 0 {
			// 触发路径 2：无 SACK 时的 3×DUP-ACK 快速重传队头最早未确认段。
			seg := &s.txRing[0]
			if int32(seg.endSeq-s.peerAck) > 0 && seg.retries < txRetxMaxRetries &&
				(seg.retries == 0 || now.Sub(seg.sentAt) >= txRetxCooldown) {
				seg.sentAt = now
				seg.retries++
				retxPkts = append(retxPkts, s.buildRetxPacketLocked(seg, s.clock.TSVal()))
			}
		}
	}
	if len(p.Payload) > 0 {
		s.ackPend++
	}
	s.mu.Unlock()
	if len(retxPkts) > 0 {
		s.sendRetxBatch(retxPkts)
	}
	if winUpdated && s.peerWinCh != nil {
		select {
		case s.peerWinCh <- struct{}{}:
		default:
		}
	}

	// 纯 ACK 帧（无载荷）到此为止：延迟确认不在逐帧路径里判定，
	// 统一放到「一轮收包结束」的 flushDelayedACK，
	// 与 Rust 把 `due` 判定放在整批之后（`client.rs:815` / `server.rs:501`）一致。
	if len(p.Payload) == 0 {
		return
	}
	s.pktsRecv.Add(1)

	// L3 模式下更新外层纯序号 SACK 记分板（与下方内层 10ms 交付彻底解耦）：
	// 透明代理看到 100% 合规的连续 ACK + SACK，拥塞控制健康收敛、绝不砸穿队列。
	l3 := s.isL3Mode()
	if l3 {
		hasHole := s.recordRxSackSpan(p.Seq, p.Seq+uint32(len(p.Payload)), now)
		s.advancePeerSeq(s.rxRcvNxt)
		if hasHole {
			s.sendSackDupACK()
		}
	}

	// 首次收到带载荷分段时建立连续字节流基准序号。
	if !s.rxStreamInited {
		s.rxStreamInited = true
		s.rxFragNextSeq = p.Seq
	}

	diff := int32(p.Seq - s.rxFragNextSeq)
	switch {
	case diff == 0:
		// 快路径：严格按序到达，零拷贝直接解包，并顺带冲刷已就绪的乱序缓存段。
		s.consumeOrderedPayload(p.Seq, p.Payload)
		s.drainReadyOOO()
		if !l3 {
			s.advancePeerSeq(s.rxFragNextSeq)
		}
	case diff < 0:
		// 重复或透明代理 1 RTT 后重传回来的历史补洞段：
		// 若尾部越过 rxFragNextSeq 则无缝衔接；否则（属于此前 10ms 跳过空洞后补到的旧段）
		// 直接尝试解出其中完整 TLS Record 交付给 tsubasa（重复包由 rxDeduper 自动去重，
		// 缺失包正好补上），零拷贝不污染当前连续流 rxFrag。
		end := p.Seq + uint32(len(p.Payload))
		if int32(end-s.rxFragNextSeq) <= 0 {
			if l3 {
				s.deliverDetachedPayload(p.Payload)
			}
			return
		}
		skip := int(s.rxFragNextSeq - p.Seq)
		s.consumeOrderedPayload(s.rxFragNextSeq, p.Payload[skip:])
		s.drainReadyOOO()
		if !l3 {
			s.advancePeerSeq(s.rxFragNextSeq)
		}
	default:
		// 乱序提前到达（p.Seq > rxFragNextSeq）：
		// 内层始终保持 16 段 / 64KB / 10ms 极速非阻塞交付，绝不扣压内层制造队头阻塞。
		if uint32(diff) > rxOOOMaxSpan {
			s.flushOOOGap()
			s.rxFrag = s.rxFrag[:0]
			s.rxFragNextSeq = p.Seq
			s.consumeOrderedPayload(p.Seq, p.Payload)
			s.drainReadyOOO()
			if !l3 {
				s.advancePeerSeq(s.rxFragNextSeq)
			}
			return
		}
		s.insertOOO(p.Seq, p.Payload, now)
		if !l3 {
			s.advancePeerSeq(s.rxFragNextSeq)
		}
		if len(s.rxOOO) >= rxOOOMaxSegs || s.rxOOOBytes >= rxOOOMaxBytes || now.Sub(s.rxOOO[0].at) >= rxOOOMaxWait {
			s.flushOOOGap()
		}
	}
}

// isL3Mode 返回当前会话是否处于 L3 透明代理自适应模式。
func (s *Session) isL3Mode() bool {
	s.mu.Lock()
	v := s.l3Mode
	s.mu.Unlock()
	return v
}

// deliverDetachedPayload 对透明代理重传回来的历史段做独立无状态解包交付（不触碰 rxFrag）。
// 重传段中若含完整 TLS Record 则解密交付给 tsubasa（缺失包正好补上，重复包由 rxDeduper 去重）。
func (s *Session) deliverDetachedPayload(payload []byte) {
	if s.codec == nil || len(payload) == 0 {
		return
	}
	established := s.codec.IsEstablished()
	ForEachRecordConsumed(payload, func(rec TlsRecord) bool {
		if rec.Type != RecAppData {
			return true
		}
		var (
			plain []byte
			ok    bool
		)
		if established {
			plain, ok = s.codec.Open(rec.Payload)
		} else {
			plain, ok = s.codec.OpenFirst(rec.Payload)
			if !ok {
				plain, ok = s.codec.Open(rec.Payload)
			}
		}
		if ok {
			s.deliverOwned(plain)
		}
		return true
	})
}

// recordRxSackSpan 将新到达的字节区间 [start, end) 合并进外层 TCP SACK 记分板，
// 返回当前是否存在尚未补齐的空洞（需要立即回发 SACK DUP-ACK）。
func (s *Session) recordRxSackSpan(start, end uint32, now time.Time) bool {
	if int32(end-start) <= 0 {
		return len(s.rxSackSpans) > 0
	}
	if !s.rxRcvInited {
		s.rxRcvInited = true
		s.rxRcvNxt = end
		return false
	}
	// 整段已在连续边界左侧（纯重复旧段）
	if int32(end-s.rxRcvNxt) <= 0 {
		return len(s.rxSackSpans) > 0
	}
	// 紧贴或覆盖连续边界：直接推进 rxRcvNxt 并吞并已接壤的后续区间
	if int32(start-s.rxRcvNxt) <= 0 {
		s.rxRcvNxt = end
		s.drainRxSackSpans()
		return len(s.rxSackSpans) > 0
	}
	// 落在空洞右侧：插入并合并进 rxSackSpans
	inserted := false
	for i := 0; i < len(s.rxSackSpans); i++ {
		sp := &s.rxSackSpans[i]
		// 在 sp 左侧且不重叠
		if int32(end-sp.start) < 0 {
			s.rxSackSpans = append(s.rxSackSpans, rxSackSpan{})
			copy(s.rxSackSpans[i+1:], s.rxSackSpans[i:])
			s.rxSackSpans[i] = rxSackSpan{start: start, end: end, at: now}
			inserted = true
			break
		}
		// 与 sp 重叠或相邻：合并扩展，并向后吞并所有相邻区间
		if int32(start-sp.end) <= 0 {
			if int32(start-sp.start) < 0 {
				sp.start = start
			}
			if int32(end-sp.end) > 0 {
				sp.end = end
			}
			for i+1 < len(s.rxSackSpans) && int32(s.rxSackSpans[i+1].start-sp.end) <= 0 {
				if int32(s.rxSackSpans[i+1].end-sp.end) > 0 {
					sp.end = s.rxSackSpans[i+1].end
				}
				copy(s.rxSackSpans[i+1:], s.rxSackSpans[i+2:])
				s.rxSackSpans = s.rxSackSpans[:len(s.rxSackSpans)-1]
			}
			inserted = true
			break
		}
	}
	if !inserted {
		s.rxSackSpans = append(s.rxSackSpans, rxSackSpan{start: start, end: end, at: now})
	}
	// 防止极端丢包时区间数无限增长或空洞永久卡死：超限时强制跳过最老空洞。
	if len(s.rxSackSpans) > rxSackMaxSpans || now.Sub(s.rxSackSpans[0].at) >= rxSackMaxWait {
		s.rxRcvNxt = s.rxSackSpans[0].end
		s.drainRxSackSpans()
	}
	return len(s.rxSackSpans) > 0
}

// drainRxSackSpans 将所有与 rxRcvNxt 接壤或重叠的队头区间合并进 rxRcvNxt。
func (s *Session) drainRxSackSpans() {
	for len(s.rxSackSpans) > 0 && int32(s.rxSackSpans[0].start-s.rxRcvNxt) <= 0 {
		if int32(s.rxSackSpans[0].end-s.rxRcvNxt) > 0 {
			s.rxRcvNxt = s.rxSackSpans[0].end
		}
		copy(s.rxSackSpans, s.rxSackSpans[1:])
		s.rxSackSpans = s.rxSackSpans[:len(s.rxSackSpans)-1]
	}
}

// advancePeerSeq 将回程 TCP ACK 号单调推进到连续已接收字节流边界 target。
func (s *Session) advancePeerSeq(target uint32) {
	s.mu.Lock()
	if target-s.peerSeq < 0x8000_0000 {
		s.peerSeq = target
	}
	s.mu.Unlock()
}

// buildRxSackBlocks 从外层 SACK 记分板取出前最多 3 组连续的 RFC 2018 SACK 区间 [left, right)。
func (s *Session) buildRxSackBlocks() ([3][2]uint32, int) {
	var blocks [3][2]uint32
	n := len(s.rxSackSpans)
	if n > len(blocks) {
		n = len(blocks)
	}
	for i := 0; i < n; i++ {
		blocks[i] = [2]uint32{s.rxSackSpans[i].start, s.rxSackSpans[i].end}
	}
	return blocks, n
}

// sendSackDupACK 构造并发送一个携带 RFC 2018 SACK 块的纯 DUP-ACK（ack = s.peerSeq = rxFragNextSeq）。
// 让 Split-TCP 透明代理的真实 TCP 栈立即感知丢包并收敛拥塞窗口，同时在 1 RTT 内重传缺失段。
func (s *Session) sendSackDupACK() {
	if s.closed.Load() {
		return
	}
	blocks, n := s.buildRxSackBlocks()
	if n == 0 {
		return
	}
	s.mu.Lock()
	tsVal := s.clock.TSVal()
	tsecr := s.clock.PeerTS
	// 按 RFC 7323 + RFC 2018 拼装 4 字节对齐的 TCP 选项表：
	//   - 有 TS：12B TS + 2B NOP + 2B SACK 头 + 8B*n（n<=3，总长 <= 40B）
	//   - 无 TS：2B NOP + 2B SACK 头 + 8B*n（总长 <= 28B）
	var optsBuf [40]byte
	off := 0
	if !s.peerNoTS {
		writeTSOption(optsBuf[0:TSOptLen], tsVal, tsecr)
		off = TSOptLen
	}
	optsBuf[off] = 0x01 // NOP
	optsBuf[off+1] = 0x01
	optsBuf[off+2] = 0x05 // SACK kind
	optsBuf[off+3] = uint8(2 + 8*n)
	off += 4
	for i := 0; i < n; i++ {
		binary.BigEndian.PutUint32(optsBuf[off:off+4], blocks[i][0])
		binary.BigEndian.PutUint32(optsBuf[off+4:off+8], blocks[i][1])
		off += 8
	}

	buf := s.getTxBuf()
	src := s.localIP
	if !src.IsValid() && s.raw != nil {
		src = s.raw.localIP
	}
	pkt := BuildPacketInto(buf, src, s.peer.Addr(),
		s.localPort, s.remotePort, TcpSeg{
			Seq:     s.seq,
			Ack:     s.peerSeq,
			Flags:   TCPACK,
			IPID:    s.ipid,
			Window:  AdvertisedWindow(len(s.rx) * 1400),
			TSVal:   tsVal,
			TSecr:   tsecr,
			NoTS:    s.peerNoTS,
			Options: optsBuf[:off],
		})
	s.ipid = NextIPID(s.ipid)
	s.ackPend = 0
	s.lastAck = time.Now()
	s.mu.Unlock()

	s.sendRetxBatch([][]byte{pkt})
}

// consumeOrderedPayload 解析从 rxFragNextSeq 严丝合缝衔接的一段连续 TCP 载荷。
func (s *Session) consumeOrderedPayload(seq uint32, payload []byte) {
	established := s.codec.IsEstablished()
	data := payload
	if len(s.rxFrag) > 0 {
		// 上限放宽至 recvBufSize（256KB），避免大流量下网卡 GRO 聚合帧（常见 20~64KB）
		// 误触发上限清空 rxFrag，导致整帧开头半截密文失步丢弃。
		if seq == s.rxFragNextSeq && len(s.rxFrag)+len(payload) <= recvBufSize {
			s.rxFrag = append(s.rxFrag, payload...)
			data = s.rxFrag
		} else {
			s.rxFrag = s.rxFrag[:0]
		}
	}

	consumed := ForEachRecordConsumed(data, func(rec TlsRecord) bool {
		if rec.Type != RecAppData {
			return true
		}
		var (
			plain []byte
			ok    bool
		)
		if established {
			// 稳态直走 Open，避免每包先试一次无意义的 OpenFirst。
			plain, ok = s.codec.Open(rec.Payload)
		} else {
			// 首包阶段（服务端不带首包头，客户端带）：先试 OpenFirst，失败再试 Open。
			plain, ok = s.codec.OpenFirst(rec.Payload)
			if !ok {
				plain, ok = s.codec.Open(rec.Payload)
			}
			if ok {
				s.codec.MarkEstablished()
				established = true
			}
		}
		if !ok {
			return true
		}
		// Open / OpenFirst 返回的 plain 本身就是独立新分配切片，直接移交所有权免二次拷贝。
		s.deliverOwned(plain)
		return true
	})

	s.rxFragNextSeq = seq + uint32(len(payload))
	// 仅当末尾确实残留合法不完整 TLS Record 时缓存供下一连续段拼接；否则清零。
	if consumed < len(data) && len(data)-consumed <= maxReassembleRecordLen {
		rem := len(data) - consumed
		if cap(s.rxFrag) < rem {
			s.rxFrag = make([]byte, rem, maxReassembleRecordLen)
		} else {
			s.rxFrag = s.rxFrag[:rem]
		}
		copy(s.rxFrag, data[consumed:])
	} else if len(s.rxFrag) > 0 {
		s.rxFrag = s.rxFrag[:0]
	}
}

// insertOOO 按 TCP 序号升序将乱序提前到达的载荷段拷贝存入 rxOOO。
func (s *Session) insertOOO(seq uint32, payload []byte, now time.Time) {
	pos := 0
	for pos < len(s.rxOOO) && int32(s.rxOOO[pos].seq-seq) < 0 {
		pos++
	}
	// 若同起点已有段：更短的直接忽略，更长的原地替换。
	if pos < len(s.rxOOO) && s.rxOOO[pos].seq == seq {
		if len(s.rxOOO[pos].data) >= len(payload) {
			return
		}
		s.rxOOOBytes -= len(s.rxOOO[pos].data)
		cp := make([]byte, len(payload))
		copy(cp, payload)
		s.rxOOO[pos].data = cp
		s.rxOOO[pos].at = now
		s.rxOOOBytes += len(cp)
		return
	}
	cp := make([]byte, len(payload))
	copy(cp, payload)
	s.rxOOO = append(s.rxOOO, rxOOOSeg{})
	copy(s.rxOOO[pos+1:], s.rxOOO[pos:])
	s.rxOOO[pos] = rxOOOSeg{seq: seq, data: cp, at: now}
	s.rxOOOBytes += len(cp)
}

// drainReadyOOO 将 rxOOO 队头所有已与 rxFragNextSeq 连续或重叠的段顺序消费完。
func (s *Session) drainReadyOOO() {
	for len(s.rxOOO) > 0 {
		seg := s.rxOOO[0]
		d := int32(seg.seq - s.rxFragNextSeq)
		if d > 0 {
			return
		}
		// 弹出队头
		copy(s.rxOOO, s.rxOOO[1:])
		s.rxOOO[len(s.rxOOO)-1] = rxOOOSeg{}
		s.rxOOO = s.rxOOO[:len(s.rxOOO)-1]
		s.rxOOOBytes -= len(seg.data)

		if d == 0 {
			s.consumeOrderedPayload(seg.seq, seg.data)
			continue
		}
		end := seg.seq + uint32(len(seg.data))
		if int32(end-s.rxFragNextSeq) <= 0 {
			continue
		}
		skip := int(s.rxFragNextSeq - seg.seq)
		s.consumeOrderedPayload(s.rxFragNextSeq, seg.data[skip:])
	}
}

// flushOOOGap 在确认空洞为真丢包（达到槽位/字节/时间上限）时跳过空洞，
// 清空旧残片并以 rxOOO[0] 为新起点冲刷所有连续段，由 resyncTLSRecord 自动对齐记录边界。
// 非 L3 模式下同步推进 peerSeq 防止死锁；L3 模式下 peerSeq 由外层 SACK 记分板独立管理。
func (s *Session) flushOOOGap() {
	if len(s.rxOOO) == 0 {
		return
	}
	s.rxFrag = s.rxFrag[:0]
	s.rxFragNextSeq = s.rxOOO[0].seq
	s.drainReadyOOO()
	if !s.isL3Mode() {
		s.advancePeerSeq(s.rxFragNextSeq)
	}
}

// flushExpiredOOO 在定时唤醒路径冲刷等待超过上限的乱序尾包与超时 SACK 空洞，防止滞留与死锁。
func (s *Session) flushExpiredOOO(now time.Time) {
	if len(s.rxOOO) > 0 && now.Sub(s.rxOOO[0].at) >= rxOOOMaxWait {
		s.flushOOOGap()
	}
	if len(s.rxSackSpans) > 0 && now.Sub(s.rxSackSpans[0].at) >= rxSackMaxWait {
		s.rxRcvNxt = s.rxSackSpans[0].end
		s.drainRxSackSpans()
		s.advancePeerSeq(s.rxRcvNxt)
	}
}

// hasPendingACK 返回本会话是否还有尚未确认的数据段（供 Listener 延迟确认集合判定）。
func (s *Session) hasPendingACK() bool {
	s.mu.Lock()
	pending := s.ackPend > 0
	s.mu.Unlock()
	return pending
}

// flushDelayedACK 在一轮收包结束时判定一次延迟确认。
//
// 规则：
//   - 小窗/透明代理路径（0 < peerWin < 2MB）：遵循 RFC 5681 每 2 个数据段或 10ms
//     立即回 1 个纯 ACK，驱动透明代理在 1~2 个 RTT 内快速将接收/发送窗口放大至 8MB+；
//   - 直连大窗路径：累计 8 个数据段或 40ms 回 1 个纯 ACK，减少高吞吐回程包数。
//
// 当本端正在高速发送数据时，WriteTo/WriteBatch 会清零 ackPend（Piggyback 捎带确认）。
func (s *Session) flushDelayedACK() {
	s.mu.Lock()
	thresh := 8
	maxDelay := 40 * time.Millisecond
	if s.peerWin > 0 && s.peerWin < peerWinThrottleMax {
		thresh = 2
		maxDelay = 10 * time.Millisecond
	}
	due := s.ackPend >= thresh ||
		(s.ackPend > 0 && time.Since(s.lastAck) >= maxDelay)
	s.mu.Unlock()
	if due {
		s.sendPureACK()
	}
}

// deliver 把解密后的数据报拷贝一份投进 rx（保留给外部/借用缓冲调用方）。
func (s *Session) deliver(payload []byte) {
	buf := make([]byte, len(payload))
	copy(buf, payload)
	s.deliverOwned(buf)
}

// deliverOwned 直接移交独立明文切片的所有权投进 rx，省去每包一次冗余拷贝与堆分配。
// 调用方必须保证传入后不再读写该切片（Codec.Open / OpenFirst 返回值满足此条件）。
func (s *Session) deliverOwned(payload []byte) {
	select {
	case s.rx <- payload:
	case <-s.closeCh:
		// 会话已关闭：直接丢弃，不阻塞退出
	}
}
