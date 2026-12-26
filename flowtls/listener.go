package flowtls

// 本文件对应 legacy-rust:src/server.rs 的这几部分：
//
//	run() 里「raw socket + 收包线程 + 分流」
//	handle_packet()：纯 SYN / 已有连接 / 首包三条路径
//	syn_pending：SYN 与首包之间的临时握手状态
//
// 服务端的三个结构性决定（与 Rust 一致）：
//
//  1. **共享一个 raw socket**（不是每客户端一个）：每个 AF_PACKET socket
//     带 8MB 接收缓冲，100 个客户端就是 800MB 内核内存。
//  2. **一个收包协程**按四元组分发：收包路径只有一处，调试时看日志就知道
//     每个包去了哪。
//  3. **每客户端一个 Session**：QUIC 与伪造 TCP 都要求 seq/ack 是连续
//     字节流，多个客户端共用一个 Session 会让序号互相拉扯。

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

// synState 是收到 SYN 后、首包到达前的临时状态。
//
// 三样信息必须一起存：
//   - peerISN：回 SYN-ACK 时用的 ack；
//   - ourISN：SYN-ACK 的 seq（首包响应必须紧接着它，序号才连续）；
//   - ts：SYN-ACK 用的 TSval（后续包的 TSval 必须不小于它，
//     否则时间戳类 DPI 一眼看出回退）。
//
// 与 Rust `SynState` 逐字段一致。
type synState struct {
	peerISN uint32
	ourISN  uint32
	ts      uint32
	at      time.Time
	// isnMark 是这条 SYN 命中的 ISN 分流标记（0 表示未命中）。
	//
	// 回 SYN-ACK 时必须把自己这一侧的 ISN 也打上同一个标记，
	// 客户端才能确认对面是我们的服务端（而不是同端口的真网站）。
	isnMark uint16
}

// synStateTTL 是 pending 复用窗口（Rust `s.at.elapsed() < 10s`）。
const synStateTTL = 10 * time.Second

// listenFamilies 根据 listen 地址返回需要建立的地址族通道。
//
// 语义对齐 anytls 使用的 sing-box common/listener（M.NetworkFromNetAddr）：
//   - 0.0.0.0 → 网络 "tcp4"，只监听 IPv4；
//   - ::      → 网络 "tcp" + "[::]:port"，Go/Linux 上是 IPv4+IPv6 双栈
//     （v4-mapped 也接受）；
//   - 具体地址 → 只监听对应地址族。
//
// 伪 TCP 的 raw socket 一次只能绑一个地址族，所以把 :: 拆成 raw4 + raw6
// 两条通道；不能把 0.0.0.0 也当成双栈，那与 anytls 的 tcp4 语义相反。
func listenFamilies(listen netip.Addr) (wantV4, wantV6 bool) {
	if !listen.IsValid() {
		return true, false
	}
	listen = listen.Unmap()
	if listen.IsUnspecified() {
		if listen.Is4() {
			return true, false // 0.0.0.0：只 IPv4
		}
		return true, true // ::：对齐 anytls/[::] 的双栈行为
	}
	return listen.Is4(), listen.Is6()
}

// ListenerOptions 是 NewListener 的参数。
type ListenerOptions struct {
	// IdleTimeout 是单条会话的空闲回收时间，默认 120s。
	IdleTimeout time.Duration
	// HandshakeTimeout 是 SYN 到首包的等待上限，默认 5s。
	HandshakeTimeout time.Duration
	// AcceptQueue 是待上层接管的会话队列长度，默认 64。
	AcceptQueue int
}

// Listener 是服务端入口：接收伪造 TCP 连接并交给上层（quic.Transport）。
type Listener struct {
	// raw 是主 raw 通道（单栈与旧测试的兼容别名）。
	//
	// 伪 TCP 走 raw socket，一个 raw socket 只能绑定一个地址族。地址族语义
	// 对齐 anytls/sing-box 的 ListenIP：
	//   - 0.0.0.0 → 只建 IPv4 raw；
	//   - ::      → raw4 + raw6（Go 的 [::] 是双栈监听，anytls 的 :: 同样如此）；
	//   - 具体地址 → 只建对应族。
	raw  *rawSocket
	raw4 *rawSocket
	raw6 *rawSocket
	// H3 / UDP 伪装模式字段：仅在 h3Mode=true 或双模叠加时启用，零特权共享单个 UDPConn。
	// 同端口同时维护 h3ByCID（QUIC 1-RTT 会话）与 udpByCID（纯加密无特征 UDP 会话）。
	h3Mode   bool
	h3Conn   *net.UDPConn
	h3Demux  *h3DemuxConn
	h3ByCID  map[[h3DCIDLen]byte]*Session
	udpByCID map[[h3DCIDLen]byte]*Session
	// creds 是凭据表（authID → 该凭据的编解码器）。
	//
	// 叫 creds 而不是 users：本轮改动去掉了用户名，服务端认识的是
	// **密码**（凭据），不是「人」。多条客户端共用同一条密码时，
	// 它们在这里就是同一条记录，本来就应当不可区分。
	creds *userTable
	port  uint16
	// isnMarks 是本服务端接受的**全部** TCP ISN 分流标记（每条凭据一个）。
	//
	// 为什么是一组：内核层要判断「这个包是不是我们的」时还没解密，
	// 不知道对方用的是哪条凭据，所以只能把每条凭据的派生标记都纳入范围
	// （见 ServerConfig.ISNMarks）。这是多凭据部署下「标记从 password
	// 派生」能成立的关键 —— 服务端不需要预先知道谁来连。
	//
	// **用原子快照而不是普通切片**：AddPasswords/RemovePasswords 会在
	// 运行期换掉整份列表（面板加用户），而 isnMarkOf 在收包协程的每帧
	// 热路径上读它。普通切片换写会产生数据竞争。
	isnMarks atomic.Pointer[[]uint16]
	// fixedMark 是配置里显式钉死的标记（0 表示按凭据派生）。
	// 非 0 时增删用户不改变标记集合。
	fixedMark uint16
	// firewallV4 / firewallV6 表示需要写入哪个地址族的防火墙规则
	// （仅 nft 不可用时的 iptables 回落需要区分；nft 脚本本身双栈）。
	firewallV4 bool
	firewallV6 bool
	// logger 是诊断日志出口，恒非 nil（构造时经 loggerOr 归一）。
	//
	// 服务端所有会话共享它：收包路径是单协程共享 socket，
	// 按会话注入只会让同一份日志被重复打出来。
	logger Logger

	idleTimeout      time.Duration
	handshakeTimeout time.Duration

	// credsMu 串行化凭据增删与 ISN 标记/防火墙刷新。
	//
	// 不加这把锁时，并发 AddPasswords/RemovePasswords 会各自读取
	// creds.passwords() 后在锁外重写 isnMarks 与 nft 规则，后写者可能
	// 用旧快照覆盖新凭据的标记，导致新用户 SYN 被内核回 RST。
	// 凭据变动是低频操作（面板用户同步），串行化代价可忽略。
	credsMu sync.Mutex

	mu sync.RWMutex
	// byAddr 是四元组 → 会话。服务端所有包的查表依据。
	byAddr map[netip.AddrPort]*Session
	// pending 是「已回 SYN-ACK、还没收到首包」的中间状态。
	pending map[netip.AddrPort]*synState
	// synWScale 记录纯 SYN 到达时对端（或中间透明代理）实际宣告的 TCP Window Scale，
	// 供 handleFirstPacket 建会话时精确计算 peerWin（避免盲猜 wscale=9 导致超窗）。
	synWScale map[netip.AddrPort]uint8

	acceptCh    chan *Session
	sessionDone chan netip.AddrPort

	ctx       context.Context
	cancel    context.CancelFunc
	closeOnce sync.Once
	wg        sync.WaitGroup
}

// NewListener 绑定端口并启动收包协程。
//
// 会立刻申请 raw socket（需要 root 或 CAP_NET_RAW），因此适配层必须在
// Start(StartStateStart) 里调用，绝不能在 NewInbound 里——否则
// `sing-box check` 也会要求 root。
func NewListener(cfg ServerConfig, opts ListenerOptions) (*Listener, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if opts.IdleTimeout <= 0 {
		opts.IdleTimeout = 120 * time.Second
	}
	if opts.HandshakeTimeout <= 0 {
		opts.HandshakeTimeout = 5 * time.Second
	}
	if opts.AcceptQueue <= 0 {
		opts.AcceptQueue = 64
	}

	// 凭据：Validate 已经校验过一次，这里取实际生效的列表。
	//
	// 再调一遍而不复用 Validate 的中间结果，是因为 NormalizePasswords
	// 是纯函数、开销只有几次 map 操作，而把结果缓存到 ServerConfig
	// 里会让「配置结构体被调用方复用」时出现脏值。
	passwords, err := NormalizePasswords(cfg.Password, cfg.Passwords, nil)
	if err != nil {
		return nil, err
	}
	creds, err := newUserTable(passwords)
	if err != nil {
		return nil, err
	}
	// 日志出口先归一：后面 newRawSocket 与收包协程都要用。
	logger := loggerOr(cfg.Logger)

	// 纯 UDP 零特权模式（h3 或 udp）：不申请 raw socket，直接监听标准 UDP 并同时支持 h3 + udp + HTTP/3 伪装。
	if cfg.Transport == TransportH3 || cfg.Transport == TransportUDP {
		return newH3Listener(cfg, opts, creds, logger)
	}

	// isnMarks 是每条 password 派生出的 ISN 标记（见 ServerConfig.ISNMarks）。
	// 服务端在内核层判断「是不是我们的包」时还没解密，所以必须把所有
	// 凭据的标记都纳入识别范围。
	isnMarks := cfg.ISNMarks()

	// 监听地址与地址族（对齐 anytls/sing-box 的 ListenIP 语义）：
	//   - 0.0.0.0 → 只建 IPv4 raw（sing-box 的 NetworkFromNetAddr 会转成 tcp4）；
	//   - :: → raw4 + raw6（Go 的 [::] 是双栈监听，anytls 配置 :: 即靠此）；
	//   - 具体地址 → 只有对应那一族。
	// 若配置写 0.0.0.0 却期望 IPv6，nft 仍会 DROP 带标记的 v6 SYN，但没有
	// v6 raw 去回 SYN-ACK，现象就是「IPv6 节点 Ping 通但 TCPing/URL 全超时」。
	listenAddr := cfg.Listen.Addr().Unmap()
	wantV4, wantV6 := listenFamilies(listenAddr)
	wildcard6 := !listenAddr.IsValid() || (listenAddr.IsUnspecified() && listenAddr.Is6())

	// local_ip 只对同地址族生效；跨族时留空让 newRawSocket 各自路由探测。
	localV4 := cfg.LocalIP
	if localV4.IsValid() && localV4.Unmap().Is6() {
		localV4 = netip.Addr{}
	}
	localV6 := cfg.LocalIP
	if localV6.IsValid() && !localV6.Unmap().Is6() {
		localV6 = netip.Addr{}
	}
	if !localV4.IsValid() && listenAddr.Is4() && !listenAddr.IsUnspecified() {
		localV4 = listenAddr
	}
	if !localV6.IsValid() && listenAddr.Is6() && !listenAddr.IsUnspecified() {
		localV6 = listenAddr
	}

	// 探测目的：listen 是具体地址时用它（回环/单 IP 机器可离线建 socket）；
	// 通配地址则用公网地址逼出默认路由（与远端探测逻辑一致）。
	dstV4 := netip.MustParseAddr("8.8.8.8")
	if listenAddr.Is4() && !listenAddr.IsUnspecified() {
		dstV4 = listenAddr
	}
	dstV6 := netip.MustParseAddr("2001:4860:4860::8888")
	if listenAddr.Is6() && !listenAddr.IsUnspecified() {
		dstV6 = listenAddr
	}

	// 服务端传 true：下载方向的服务端要发全部数据，
	// AF_PACKET 在 1 核 ARM 上比 IPPROTO_RAW 快 3~4 倍（见 socket_linux.go 文件头）。
	//
	// role 只有 Windows 用（WinDivert 过滤器在 Open() 时固定，需要监听端口）。
	role := socketRole{server: true, listenPort: cfg.Listen.Port()}
	var (
		raw4 *rawSocket
		raw6 *rawSocket
		err4 error
		err6 error
	)
	if wantV4 {
		raw4, err4 = newRawSocket(dstV4, localV4, logger, true, role)
	}
	if wantV6 {
		raw6, err6 = newRawSocket(dstV6, localV6, logger, true, role)
	}
	if wantV4 && raw4 == nil {
		if !wildcard6 {
			// 显式 IPv4（含 0.0.0.0）建不出来：必须报错，不能静默换族。
			return nil, err4
		}
		logger.Warn("flowtls: IPv4 raw socket 不可用，仅监听 IPv6: ", err4)
	}
	if wantV6 && raw6 == nil {
		if !wildcard6 {
			// 显式 IPv6 具体地址建不出来：直接报错。
			if raw4 != nil {
				_ = raw4.Close()
			}
			return nil, err6
		}
		// :: 是双栈通配：若本机/平台不支持 IPv6（如没有 v6 路由、Windows
		// 只有 v4 WinDivert），降级为只监听 IPv4，而不是让服务起不来。
		// 这也与 rev.25 之前 0.0.0.0 的旧行为兼容。
		if raw4 != nil {
			logger.Warn("flowtls: IPv6 raw socket 不可用，仅监听 IPv4: ", err6)
		}
	}
	if raw4 == nil && raw6 == nil {
		if err4 != nil {
			return nil, err4
		}
		if err6 != nil {
			return nil, err6
		}
		return nil, errors.New("flowtls: 无法创建 IPv4/IPv6 raw socket")
	}
	// 主 raw（对外 Addr/LocalIP 与旧测试的兼容别名）：
	// 与 listen 地址族一致优先（:: 时选 v6 为主），否则落到可用的那一族。
	raw := raw4
	if listenAddr.Is6() && raw6 != nil {
		raw = raw6
	} else if raw == nil {
		raw = raw6
	}

	ctx, cancel := context.WithCancel(context.Background())

	// 规则的作用是「让内核别碰我们的伪包」。
	// 顺序理由：先有能收包的能力，再去改防火墙，失败时顺序可回退。
	//
	// **没有开关**（同客户端）：这些规则是协议能工作的前提，不是可选优化。
	// 少了它们内核会自己回 SYN-ACK / RST，把伪连接和同端口的真实网站都搞乱。
	// 写不进去就带着原因失败，比静默不通强。
	//
	// nft 脚本本身双栈；nft 不可用时按实际启用的地址族写 iptables/ip6tables。
	if err := EnsureServerFamilies(cfg.Listen.Port(), isnMarks, raw4 != nil, raw6 != nil); err != nil {
		if raw4 != nil {
			_ = raw4.Close()
		}
		if raw6 != nil && raw6 != raw4 {
			_ = raw6.Close()
		}
		cancel()
		return nil, err
	}
	// 同客户端：fw4 的 ct invalid DROP 会静默吞掉我们的伪包。
	for _, r := range NftRules(cfg.Listen.Port(), isnMarks) {
		logger.Info("防火墙规则: ", r)
	}

	l := &Listener{
		raw:    raw,
		raw4:   raw4,
		raw6:   raw6,
		port:   cfg.Listen.Port(),
		creds:  creds,
		logger: logger,
		// 这两个必须从 opts 抄过来。漏掉时字段是 0，
		// maintainLoop 里 `idleFor() > 0` 对任何刚收到包的会话都成立，
		// 下一秒就把会话关掉。客户端还以为隧道在，请求全部超时，
		// 服务端日志里看不到新连接。rev.6 有这两行，rev.8 重组字面量时丢了。
		idleTimeout:      opts.IdleTimeout,
		handshakeTimeout: opts.HandshakeTimeout,
		byAddr:           make(map[netip.AddrPort]*Session),
		pending:          make(map[netip.AddrPort]*synState),
		acceptCh:         make(chan *Session, opts.AcceptQueue),
		sessionDone:      make(chan netip.AddrPort, opts.AcceptQueue),
		ctx:              ctx,
		cancel:           cancel,
		// 显式钉死的标记在增删用户时保持不变（兼容已冻结的部署）。
		fixedMark: cfg.ISNMark,
		// 仅用于 nft 不可用时的 iptables 回落：实际启用了哪个族就写哪个族。
		firewallV4: raw4 != nil,
		firewallV6: raw6 != nil,
	}
	// isnMarks 漏传时 `isnMarkOf` 恒返回 0，现象是「服务端永远不回 SYN-ACK」，
	// 而且日志上完全看不出原因。先存一份初始快照。
	l.storeMarks(isnMarks)

	l.wg.Add(2)
	go l.recvLoop()
	go l.maintainLoop()

	// 默认同时叠加同端口 UDP H3 通道：TCP 走 FakeTCP + HTTPS 伪装站，UDP 走 H3 + HTTP/3 伪装站，
	// 客户端可按面板下发或手动在 tcptls / h3 间无缝切换；UDP 绑定失败时仅告警不阻断 TCP 主路径。
	if herr := l.startH3Overlay(cfg.Listen); herr != nil {
		logger.Warn(herr)
	}

	return l, nil
}

// Addr 返回监听地址。
func (l *Listener) Addr() netip.AddrPort {
	if l.h3Mode && l.h3Conn != nil {
		if la, ok := l.h3Conn.LocalAddr().(*net.UDPAddr); ok {
			return la.AddrPort()
		}
	}
	return netip.AddrPortFrom(l.raw.localIP, l.port)
}

// LocalIP 返回对外使用的源 IP。
func (l *Listener) LocalIP() netip.Addr {
	if l.h3Mode && l.h3Conn != nil {
		if la, ok := l.h3Conn.LocalAddr().(*net.UDPAddr); ok {
			return la.AddrPort().Addr()
		}
		return netip.Addr{}
	}
	return l.raw.localIP
}

// SendMode 返回底层发送路径描述，供上层记启动日志。
//
// 双栈时同时报告两族的路径，避免启动日志只看到 IPv4 而误以为没有 IPv6。
func (l *Listener) SendMode() string {
	if l.h3Mode {
		return "udp_h3"
	}
	base := "none"
	if l.raw4 != nil && l.raw6 != nil && l.raw4 != l.raw6 {
		base = "v4[" + l.raw4.SendMode() + "] v6[" + l.raw6.SendMode() + "]"
	} else if l.raw != nil {
		base = l.raw.SendMode()
	}
	if l.h3Conn != nil {
		return base + " + udp_h3"
	}
	return base
}

// MasqueradePacketConn 在启用了同端口 UDP H3 通道（纯 H3 或默认 TCP+UDP 双模）时，
// 返回未认证 UDP 流量的 net.PacketConn 分流口，供上层 quic-go/http3 启动真实 HTTP/3 伪装站。
func (l *Listener) MasqueradePacketConn() net.PacketConn {
	if l.h3Demux == nil {
		return nil
	}
	return l.h3Demux
}

// rawFor 返回处理该地址族使用的 raw socket。
//
// 测试手工构造的 Listener 通常只有 raw 字段（raw4/raw6 为 nil），
// 此时一律回退到 raw，保持旧行为不变。
func (l *Listener) rawFor(addr netip.Addr) *rawSocket {
	addr = addr.Unmap()
	if addr.Is6() {
		if l.raw6 != nil {
			return l.raw6
		}
	} else if addr.Is4() {
		if l.raw4 != nil {
			return l.raw4
		}
	}
	if l.raw != nil {
		return l.raw
	}
	if addr.Is6() {
		return l.raw6
	}
	return l.raw4
}

// uniqueRaws 返回去重后的 raw socket 列表（双栈时为 v4 与 v6 两条）。
//
// l.raw 是单栈兼容别名，双栈时它等于 raw4 或 raw6，必须去重后再关闭/读包，
// 否则同一 fd 会被关闭两次或同一个 socket 被两个协程并发读。
func (l *Listener) uniqueRaws() []*rawSocket {
	var out []*rawSocket
	add := func(r *rawSocket) {
		if r == nil {
			return
		}
		for _, x := range out {
			if x == r {
				return
			}
		}
		out = append(out, r)
	}
	add(l.raw)
	add(l.raw4)
	add(l.raw6)
	return out
}

// Credentials 返回凭据条数（供启动日志展示）。
//
// 它是**密码的条数**，不是在线客户端数：多条客户端共用一条密码时
// 这里仍然是 1。这个语义是刻意的 —— 共用密码的设备本来就不可区分。
func (l *Listener) Credentials() int { return l.creds.len() }

// AddPasswords 运行期追加凭据（面板新增用户）。
//
// 做三件事，缺一不可：
//  1. 插进凭据表（鉴权用）；
//  2. 重算 ISN 标记集合并重写防火墙规则 —— 少了这步，新用户的 SYN
//     在内核层就被放行到 TCP 栈，内核回 RST，隧道完全连不上，
//     而服务端日志里只有「没有新连接」，看起来像客户端没发；
//  3. 记住新标记供 protocolOwned 识别。
//
// 幂等：同一条密码重复添加不报错（面板可能重复下发全量列表）。
func (l *Listener) AddPasswords(passwords []string) error {
	// 凭据表、ISN 标记与防火墙规则必须作为一组原子变更：
	// 否则并发增删会让后写者用旧凭据快照覆盖新标记。
	l.credsMu.Lock()
	defer l.credsMu.Unlock()
	added := 0
	for _, p := range passwords {
		before := l.creds.len()
		if err := l.creds.add(p); err != nil {
			return err
		}
		if l.creds.len() != before {
			added++
		}
	}
	if added == 0 {
		return nil
	}
	l.refreshMarksLocked()
	l.logger.Info("flowtls: 已追加 ", added, " 条凭据，当前共 ", l.creds.len(), " 条")
	return nil
}

// RemovePasswords 运行期删除凭据（面板删除用户）。
//
// 删除后会**主动关闭**使用该凭据的会话：只从表里删掉的话，
// 已建立的 QUIC 连接会继续跑（密钥已经在内存里），
// 用户被删了还能继续用直到连接自然结束 —— 那是计费漏洞。
func (l *Listener) RemovePasswords(passwords []string) error {
	l.credsMu.Lock()
	removed := 0
	gone := make(map[string]struct{}, len(passwords))
	for _, p := range passwords {
		if l.creds.remove(p) {
			removed++
			gone[p] = struct{}{}
		}
	}
	if removed == 0 {
		l.credsMu.Unlock()
		return nil
	}
	l.refreshMarksLocked()
	l.credsMu.Unlock()

	// 关闭受影响会话并同步从 byAddr 移除：
	// 只 Close 不删表会让已死会话留在表里，后续同四元组包走「已有会话」
	// 分支再触发 dropSession，且旧会话可能迟至 120s 空闲回收才消失。
	l.mu.Lock()
	var victims []*Session
	for addr, s := range l.byAddr {
		if _, hit := gone[s.credentialPassword]; hit {
			delete(l.byAddr, addr)
			if s.h3Mode {
				if s.h3RawUDP && l.udpByCID != nil {
					delete(l.udpByCID, s.h3DCID)
				} else if l.h3ByCID != nil {
					delete(l.h3ByCID, s.h3DCID)
				}
			}
			victims = append(victims, s)
		}
	}
	l.mu.Unlock()
	for _, s := range victims {
		_ = s.Close()
	}
	l.logger.Info("flowtls: 已删除 ", removed, " 条凭据，关闭 ", len(victims),
		" 条会话，当前共 ", l.creds.len(), " 条")
	return nil
}

// refreshMarksLocked 按当前凭据表重算标记并重写防火墙。
//
// 调用方必须持有 l.credsMu（见 AddPasswords/RemovePasswords）：
// 标记快照与防火墙规则必须对应同一份凭据表。
//
// 显式钉死标记（fixedMark != 0）时保持原值不变：
// 那种部署的客户端配置写死了同一个 mark，换掉会让所有客户端失联。
func (l *Listener) refreshMarksLocked() {
	if l.fixedMark != 0 {
		return // 标记固定，增删用户不影响分流
	}
	seen := make(map[uint16]struct{})
	var marks []uint16
	for _, p := range l.creds.passwords() {
		m := DeriveISNMark(p)
		if _, dup := seen[m]; dup {
			continue
		}
		seen[m] = struct{}{}
		marks = append(marks, m)
	}
	l.storeMarks(marks)
	// 方案 B 下服务端 nft 规则不再按用户凭据/ISN 标记分流，
	// 增删凭据只需刷新内存凭据表，无需重写防火墙规则。
}

// storeMarks 原子替换标记快照。
//
// 必须拷贝一份再存：调用方可能复用同一个切片，
// 直接存指针会让后续修改在不加锁的情况下影响收包协程。
func (l *Listener) storeMarks(marks []uint16) {
	cp := append([]uint16(nil), marks...)
	l.isnMarks.Store(&cp)
}

// Accept 阻塞等待一条已鉴权的会话。
//
// 返回的 Session 已经解出过首包（用户身份已验证），可以直接交给
// quic.Transport 使用。调用方负责在结束时 Close 它。
func (l *Listener) Accept(ctx context.Context) (*Session, error) {
	select {
	case s := <-l.acceptCh:
		return s, nil
	case <-l.ctx.Done():
		return nil, ErrSessionClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// Close 关闭监听并释放所有会话。
func (l *Listener) Close() error {
	var err error
	l.closeOnce.Do(func() {
		l.cancel()
		// 无论纯 H3 还是 TCP+UDP 双模，只要启用了 UDP H3 通道都必须先关 demux 与 udpConn。
		if l.h3Demux != nil {
			_ = l.h3Demux.Close()
		}
		if l.h3Conn != nil {
			if cerr := l.h3Conn.Close(); cerr != nil && err == nil {
				err = cerr
			}
		}
		// 关所有 raw socket 会唤醒阻塞在 Recv 上的读协程（双栈有两条）。
		for _, r := range l.uniqueRaws() {
			if cerr := r.Close(); cerr != nil && err == nil {
				err = cerr
			}
		}
	})
	l.wg.Wait()

	l.mu.Lock()
	sessions := make([]*Session, 0, len(l.byAddr))
	for _, s := range l.byAddr {
		sessions = append(sessions, s)
	}
	l.byAddr = make(map[netip.AddrPort]*Session)
	l.pending = make(map[netip.AddrPort]*synState)
	if l.h3ByCID != nil {
		l.h3ByCID = make(map[[h3DCIDLen]byte]*Session)
	}
	if l.udpByCID != nil {
		l.udpByCID = make(map[[h3DCIDLen]byte]*Session)
	}
	l.mu.Unlock()

	for _, s := range sessions {
		_ = s.Close()
	}
	return err
}

// recvLoop 是唯一的收包分发协程：每个 raw 通道一个子协程读原始帧入队，
// 主循环按序解析分发。
//
// 单一 socket 读取者原则：每个 raw 通道只有自己的读协程访问，
// 避免主循环与子协程并发读同一 recvFD 造成帧乱序（握手 SYN 与首包倒置、QUIC 虚假丢包）
// 以及 WinDivert 下 lastAddr 的并发覆写竞争。双栈时 v4/v6 各一个读协程，
// 各自持有独立的 recvmmsg 槽位与接收缓冲，互不共享。
//
// 延迟确认追踪：用 pendingAck 集合保留仍有未确认数据段的会话，
// 只有 flushDelayedACK 确认已清空（或会话已关闭）后才移出，
// 避免每轮清空 touched 后 5ms 心跳永远遍历空切片导致单包尾包永不发 ACK。
func (l *Listener) recvLoop() {
	defer l.wg.Done()
	pendingAck := make(map[*Session]struct{}, 16)
	frames := make(chan recvResult, recvHandoffDepth)
	// 交接队列在途帧总字节预算（与客户端一致）：避免一条慢会话阻塞
	// deliver 时 frames 堆满数百 MB 的 GRO 大帧。
	budget := newFrameBudget()
	// 每个启用的 raw 通道各起一个读协程；纳入 l.wg 保证 Close 返回时无残留。
	for _, raw := range l.uniqueRaws() {
		l.wg.Add(1)
		go func(raw *rawSocket) {
			defer l.wg.Done()
			l.readRawFrames(raw, frames, budget)
		}(raw)
	}
	wake := time.NewTimer(5 * time.Millisecond)
	defer wake.Stop()
	for {
		if l.ctx.Err() != nil {
			return
		}
		var res recvResult
		got := false
		select {
		case res = <-frames:
			got = true
		case <-wake.C:
		case <-l.ctx.Done():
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
			flushPendingACKs(pendingAck)
			l.tickSessions(time.Now())
			continue
		}
		if res.err != nil {
			recycleFrameBuf(res.frame)
			budget.release(res.cost)
			if l.ctx.Err() != nil || errors.Is(res.err, errSocketClosed) {
				return
			}
			l.logger.Error("raw recv 失败: ", res.err)
			continue
		}
		if len(res.frame) > 0 {
			if sess := l.recvFrame(res.frame, res.h, res.source); sess != nil {
				pendingAck[sess] = struct{}{}
			}
			recycleFrameBuf(res.frame)
		}
		budget.release(res.cost)
		l.drainFrames(frames, pendingAck, budget)
		// 一轮收包结束：对仍有待确认数据段的会话判定延迟确认；
		// 本轮未满 40ms/2 包的会话会继续留在 pendingAck，等待 5ms 心跳补发。
		flushPendingACKs(pendingAck)
	}
}

// readRawFrames 是单个 raw 通道的读协程主体：读原始帧、做字节预算、入队 frames。
//
// 每个 raw 通道独占自己的 recvmmsg 槽位与接收缓冲；双栈时 v4/v6 两个读协程
// 并行运行，但各自只读自己的 socket，不会并发访问同一 recvFD。
func (l *Listener) readRawFrames(raw *rawSocket, frames chan<- recvResult, budget *frameBudget) {
	// 批量收包的槽位：仅当 FLOWTLS_RECVMMSG=1 时分配，由本读协程独占使用。
	var slots *recvSlots
	if recvBatchEnabled() {
		slots = newRecvSlots()
	}
	scratch := make([]byte, recvBufSize)
	for {
		if l.ctx.Err() != nil {
			return
		}
		n, err := raw.Recv(scratch)
		if errors.Is(err, errSocketClosed) || l.ctx.Err() != nil {
			return
		}
		var frame []byte
		if err == nil && n > 0 {
			if !budget.acquire(n, l.ctx.Done()) {
				return
			}
			frame = allocFrameCopy(scratch[:n])
		}
		// **必须在这里立刻取句柄**：Recv 一返回，下一次循环就可能把它覆盖。
		// 因为只有本协程读该 raw，TakeFrameHandle 无并发竞争。
		h := raw.TakeFrameHandle()
		select {
		case frames <- recvResult{frame: frame, h: h, err: err, cost: len(frame), source: raw}:
		case <-l.ctx.Done():
			recycleFrameBuf(frame)
			budget.release(len(frame))
			return
		}
		if err != nil {
			select {
			case <-time.After(10 * time.Millisecond):
			case <-l.ctx.Done():
				return
			}
			continue
		}
		// 开启 recvmmsg 时在同一读协程内顺序排空，保证帧序严格一致。
		if slots != nil {
			for done := 1; done < maxRecvBatch; {
				if l.ctx.Err() != nil {
					return
				}
				cnt, berr := raw.recvBatch(slots)
				if berr != nil {
					if errors.Is(berr, errSocketClosed) || l.ctx.Err() != nil {
						return
					}
					select {
					case frames <- recvResult{err: berr, source: raw}:
					case <-l.ctx.Done():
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
					if !budget.acquire(sz, l.ctx.Done()) {
						return
					}
					f := allocFrameCopy(slots.bufs[i][:sz])
					select {
					case frames <- recvResult{frame: f, cost: sz, source: raw}:
					case <-l.ctx.Done():
						recycleFrameBuf(f)
						budget.release(sz)
						return
					}
				}
				done += cnt
			}
		}
	}
}

// flushPendingACKs 遍历待确认会话集合并触发延迟确认，已清空或已关闭的移出集合。
func flushPendingACKs(pendingAck map[*Session]struct{}) {
	for sess := range pendingAck {
		if sess.closed.Load() {
			delete(pendingAck, sess)
			continue
		}
		sess.flushDelayedACK()
		if !sess.hasPendingACK() || sess.closed.Load() {
			delete(pendingAck, sess)
		}
	}
}

// tickSessions 在 5ms 心跳时检查所有活跃会话的乱序超时冲刷与 L3 尾部 RTO 补洞。
// 直连会话（l3Mode=false 且无乱序缓存）直接跳过，零开销；
// 处于 Split-TCP 透明代理路径的服务端下行会话可借此防止尾部单包丢失卡死透明代理。
func (l *Listener) tickSessions(now time.Time) {
	l.mu.RLock()
	if len(l.byAddr) == 0 {
		l.mu.RUnlock()
		return
	}
	sessions := make([]*Session, 0, len(l.byAddr))
	for _, s := range l.byAddr {
		sessions = append(sessions, s)
	}
	l.mu.RUnlock()
	for _, s := range sessions {
		if s.h3Mode || s.closed.Load() {
			continue
		}
		s.flushExpiredOOO(now)
		s.checkRetransmit(now)
	}
}

// drainFrames 非阻塞地从 frames 通道顺序排空已到达的帧（每轮最多 maxRecvBatch 帧）。
func (l *Listener) drainFrames(frames <-chan recvResult, pendingAck map[*Session]struct{}, budget *frameBudget) {
	for i := 1; i < maxRecvBatch; i++ {
		if l.ctx.Err() != nil {
			return
		}
		select {
		case res := <-frames:
			if res.err != nil {
				recycleFrameBuf(res.frame)
				budget.release(res.cost)
				if l.ctx.Err() == nil && !errors.Is(res.err, errSocketClosed) {
					l.logger.Error("raw recv 失败: ", res.err)
				}
				return
			}
			if len(res.frame) > 0 {
				if sess := l.recvFrame(res.frame, res.h, res.source); sess != nil {
					pendingAck[sess] = struct{}{}
				}
				recycleFrameBuf(res.frame)
			}
			budget.release(res.cost)
		default:
			return
		}
	}
}

// recvFrame 解析一帧并分发给 handlePacket。
//
// 返回被投递数据帧的会话（供批末做延迟确认）；SYN / 首包路径不需要确认，
// 返回 nil。
// h 是这一帧的注入句柄（Windows 需要，Linux 恒为 nil），与 raw 严格配对。
// source 是收到这一帧的 raw 通道（双栈时区分 v4/v6），nil 时回退到 l.raw。
func (l *Listener) recvFrame(raw []byte, h frameHandle, source *rawSocket) *Session {
	p, ok := ParseFrame(raw)
	if !ok {
		return nil
	}
	// 只处理发往本端口的包。绑定的是 AF_PACKET（收到整机所有 IP 包），
	// 不过滤会把 Docker/SSH/伪装站的流量都走进来。
	if p.DstPort != l.port {
		return nil
	}
	sess, consumed := l.handlePacket(p)
	srcRaw := source
	if srcRaw == nil {
		srcRaw = l.raw
	}
	if !consumed && srcRaw != nil && srcRaw.reinjectUnmatched && !l.protocolOwned(p) {
		// 只有「不属于本协议族」的包才还给内核——典型情况就是同端口伪装站
		// 的真实浏览器流量。WinDivert 把这些包扣留了，不还回去内核永远看不到，
		// 伪装站会静默失效。
		//
		// **带标记但没被消费的包绝不能还**（认证失败、乱序、已关闭会话）：
		// 内核里没有对应 socket，会回一个 RST，而 RST 是协议合法的终止信号，
		// 中间设备看到就拆 NAT 映射，正在重建的同一四元组直接断掉。
		// 这与 Linux 侧 iptables 用 u32 匹配 IP ID 标记后 DROP 是同一条判据
		// （见 rules.go 的 serverRules）。
		//
		// Linux 上 reinjectUnmatched 恒为 false：AF_PACKET 只是内核处理的副本，
		// 忽略它不影响内核继续处理。
		if err := srcRaw.Reinject(raw, h); err != nil {
			l.logger.Warn("重新注入未识别的包失败: ", err)
		}
	}
	return sess
}

// shouldReinject 报告「这个包必须还给内核」。
//
// 抽成独立函数是为了能单测：这是整个 Windows 移植里唯一一处
// 「判错就会造成真实故障」的决策，而它在 Linux 上恒为 false（跑不到），
// 不写成纯函数就没有任何测试能覆盖它。
//
// 真值表（服务端，reinjectUnmatched=true）：
//
//	包的类型                     consumed  带标记   还给内核
//	伪装站真实浏览器流量            false    false    **是**（否则伪装站死掉）
//	探测器/认证失败的首包           false    true     否（否则内核回 RST）
//	已关闭会话残留包                true     true     否（同上）
//	正常会话数据 / SYN              true     true     否
//
// 「带标记 + 未消费」绝不能还：内核里没有对应 socket，会回一个 RST，
// 中间设备看到 RST 就拆 NAT 映射，正在重建的同一四元组直接断掉。
func (l *Listener) shouldReinject(p ParsedPacket, consumed bool) bool {
	if !l.raw.reinjectUnmatched || consumed {
		return false
	}
	return !l.protocolOwned(p)
}

// protocolOwned 报告这个包是否属于本协议族。
//
// 判据是 **TCP ISN 低 16 位标记**，且只对纯 SYN 成立。
//
// 为什么不用 IP ID（早期实现的做法）：IP ID 会被中间设备随机化，
// 一旦发生这条判据就永远不成立 —— 见 packet.go 的
// `---- TCP ISN 分流标记 ----` 里的三角测量实测。
//
// 为什么数据包不用判：ISN 标记只写在 SYN 上，数据包的序列号是
// ISN+1 之后正常递增的，低位早已打散，无法静态匹配。数据包靠
// **四元组会话表**归属（handlePacket 第 2 分支），这本来就够了 ——
// 判「是不是本协议」只在建连时需要。
//
// 注意：带标记 ≠ 认证通过。标记只是「这个包被本协议占用」的声明，
// 真正的鉴权是握手首包的 AEAD 认证。两件事不能混。
//
// 多标记：任一用户的派生标记命中即算本协议（见 Listener.isnMarks）。
func (l *Listener) protocolOwned(p ParsedPacket) bool {
	if len(p.Payload) != 0 || p.Flags&TCPSYN == 0 {
		// 非纯 SYN 一律不算「本协议族」：
		//   - Windows 上未归属会话的数据包要重新注入给内核
		//     （伪装站靠这个工作），这里返回 false 正是那个语义。
		//   - 已归属会话的数据包根本走不到这里（handlePacket 第 2 分支
		//     已返回 consumed=true）。
		return false
	}
	return l.isnMarkOf(p) != 0
}

// isnMarkOf 返回这个包的 TCP 序列号命中的 ISN 标记；未命中返回 0。
//
// **只对纯 SYN 有意义**：ISN 标记只在 SYN 上写（ApplyISNMark），
// 数据包的序列号是 ISN+1 之后正常递增的，低位早已打散。
// 所以调用方必须先判 `SYN && 无载荷`，与 IP ID 分支的判据一致
// （见 handlePacket 第 1 分支）。
func (l *Listener) isnMarkOf(p ParsedPacket) uint16 {
	marks := l.marks()
	if len(marks) == 0 {
		return 0
	}
	m := ISNMarkOf(p.Seq)
	if m == 0 {
		return 0
	}
	for _, want := range marks {
		if m == want {
			return m
		}
	}
	return 0
}

// marks 返回当前生效的标记快照（nil 安全）。
func (l *Listener) marks() []uint16 {
	if p := l.isnMarks.Load(); p != nil {
		return *p
	}
	return nil
}

// handlePacket 是分流核心（对应 Rust `handle_packet`）。
//
// 三条路径，顺序很重要：
//  1. 纯 SYN（且带 IP ID 标记）→ 回 SYN-ACK 并登记 pending
//  2. 已有会话 → 直接投递（热路径）
//  3. 未知来源的数据包 → 尝试按「首包」鉴权并建会话
//
// 顺序不能反：「先试首包」会让已建立会话的每个包都多跑一次 authID 查表 +
// 首包解密（必然失败），高包速率下白烧 CPU。
//
// 返回值：
//   - sess：本帧被投递进去的会话，供 recvLoop 在批末统一做延迟确认。
//   - consumed：本帧是否已归属本协议。**Windows 上未消费的包必须重新注入**，
//     否则 WinDivert 扣留的包会被销毁（伪装站失效）。
//     Linux 上 AF_PACKET 是被动复制，未消费即"内核照常处理"，天然正确。
//
// TakeoverClientHello 由同端口 Masquerade 在内核完成三次握手并读到首条 ClientHello 后调用。
//
// 校验逻辑：
//  1. 从 ClientHello 提取 random(32B) 与 legacy_session_id(32B)；
//  2. 用 session_id[:8] 查凭据表并校验 HMAC-SHA256(chKey, random)[:24]；
//  3. 验签通过后同步写入服务端 nft 动态集合
//     （in 链丢后续入站包，out 链丢伪装站 Close() 产生的内核 FIN/RST）；
//  4. 返回 true 通知 Masquerade 静默关闭内核 socket，后续数据由 Listener 无缝接管。
//
// **绝不能在这里删除 l.byAddr[client]**：AF_PACKET 路径的 handleFirstPacket 可能比
// 内核 TCP 栈读完 ClientHello 早不到 1ms，若在此清理会把刚刚建立好的新会话误杀。
// 旧四元组会话已在纯 SYN 到达时（早 1 RTT）与 handleFirstPacket 建连前清理完毕。
func (l *Listener) TakeoverClientHello(client netip.AddrPort, record []byte) bool {
	if !client.IsValid() || client.Port() == 0 {
		return false
	}
	client = netip.AddrPortFrom(client.Addr().Unmap(), client.Port())
	rnd, sid, ok := ParseClientHelloAuth(record)
	if !ok {
		return false
	}
	if _, matched := l.creds.verifyClientHello(rnd, sid); !matched {
		return false
	}
	// 同步写入 nft 动态集合，确保 Masquerade 随后 raw.Close() 产生的 FIN/RST 被 out 链拦截。
	_ = registerServerFlow(l.port, client)
	return true
}

func (l *Listener) handlePacket(p ParsedPacket) (*Session, bool) {
	client := netip.AddrPortFrom(p.Src, p.SrcPort)

	// 1) 纯 SYN：方案 B 下三次握手交由同端口内核 Masquerade 原生完成，
	//    Listener 不再依赖 ISN 标记抢答 SYN-ACK（100% 免疫清洗网关改写 ISN/TS 与 SYN-Proxy）。
	//    唯一要处理的是四元组复用：若该四元组当前存在旧会话，立即清理旧会话与 nft 集合残留条目，
	//    确保紧随其后的新 ClientHello 能正常到达内核 Masquerade。
	if len(p.Payload) == 0 && p.Flags&TCPSYN != 0 {
		// 记录对端 SYN 实际携带的 TCP Window Scale（无此选项则按 RFC 7323 取 0），
		// 供随后的 handleFirstPacket 精确计算对端接收窗口。
		ws := uint8(0)
		if p.WScale >= 0 && p.WScale <= 14 {
			ws = uint8(p.WScale)
		}
		l.mu.Lock()
		if l.synWScale == nil {
			l.synWScale = make(map[netip.AddrPort]uint8, 64)
		} else if len(l.synWScale) > 1024 {
			clear(l.synWScale)
		}
		l.synWScale[client] = ws
		l.mu.Unlock()
		if sess := l.sessionFor(client); sess != nil && sess.peerISN != p.Seq {
			l.dropSession(client)
		}
		return nil, false
	}

	// 2) 已有会话
	if sess := l.sessionFor(client); sess != nil {
		if sess.closed.Load() {
			l.dropSession(client)
			// **必须返回 consumed=true**：这个四元组是我们的（只是会话刚关），
			// 还给内核会怎样？内核没有对应 socket，会回一个 RST 给对端。
			// 中间设备看到自己跟踪的连接被 RST 就拆 NAT 映射，
			// 而我们正在重建同一四元组（客户端源端口固定）。
			// 所以这里是「我们认识，主动丢弃」，不是「不是我的，还回去」。
			return nil, true
		}
		sess.handleIncoming(p)
		if sess.closed.Load() {
			l.dropSession(client)
			return nil, true // 同上：认识的四元组，消费掉
		}
		return sess, true
	}

	// 3) 未知来源的数据包：可能是首包
	if len(p.Payload) > 0 {
		if l.handleFirstPacket(client, p) {
			return nil, true
		}
	}
	// 4) pending 四元组在握手阶段产生的非首包流量，例如纯 ACK 和伪
	// ClientHello（0x16 记录）：它们没有 AppData 首包头，handleFirstPacket
	// 解不开，但确实属于正在建立的伪连接。
	//
	// **必须返回 consumed=true**：Linux 上 nft 动态集合会 DROP 它们，
	// 但 Windows 走 WinDivert，若判成无关流量回注给内核，内核找不到 socket
	// 会回 RST，中间设备拆 NAT 映射，握手直接失败。
	if l.hasPending(client) {
		return nil, true
	}
	// 不认识：不消费（Windows 会重新注入给内核）。
	return nil, false
}

// sessionFor 查已有会话。
func (l *Listener) sessionFor(client netip.AddrPort) *Session {
	l.mu.RLock()
	sess := l.byAddr[client]
	l.mu.RUnlock()
	return sess
}

// hasPending 报告这个四元组是否处于「已回 SYN-ACK、等待首包」的握手窗口内。
//
// 窗口比 synStateTTL 短时不拒绝（返回 true 即可消费掉握手包）：
// 超时由 maintainLoop 回收，这里只判断存在性与存活时间，
// 避免过期 pending 永远吞掉同四元组的后续真实流量。
func (l *Listener) hasPending(client netip.AddrPort) bool {
	l.mu.RLock()
	st, ok := l.pending[client]
	l.mu.RUnlock()
	if !ok {
		return false
	}
	return time.Since(st.at) < synStateTTL
}

// handleSYN 回应 SYN-ACK 并登记 pending（对应 Rust 的 SYN 分支）。
//
// isnMark 是从客户端 SYN 里提取到的分流标记。回 SYN-ACK 时把自己这一侧的
// ISN 也打上同一个标记，客户端据此确认「对面是我们的服务端」而不是
// 同端口的真网站（真网站的内核不会产生带标记的 ISN）。
func (l *Listener) handleSYN(client netip.AddrPort, p ParsedPacket, isnMark uint16) {
	now := time.Now()
	l.mu.Lock()
	// 客户端重启后四元组会复用（源端口固定），旧会话必须先清掉。
	//
	// 不清的后果非常隐蔽：新连接的首包在 handlePacket 的第 2 分支被
	// 「已有会话」接走，交给旧会话的 ack 判定当乱序包丢弃，
	// 于是服务端永远走不到 handleFirstPacket，表现为
	// 「客户端显示通道已建立，但一个字都传不过去，直到 120 秒空闲回收」。
	//
	// 判据是 SYN 的 ISN：同一次握手的 SYN 重传复用同一个 ISN，
	// 客户端重启则一定是新随机值。
	// 对应 Rust `conns.retain(|_, c| c.client != client)`。
	var stale *Session
	if old, ok := l.byAddr[client]; ok && old.peerISN != p.Seq {
		delete(l.byAddr, client)
		stale = old
	}
	// 重复 SYN（客户端重传）：复用原 ISN 与 TSval。
	//
	// 真实 TCP 对重传的 SYN 回**一模一样**的 SYN-ACK（ISN 不变），
	// 客户端才能用同一个 ACK 完成握手。
	//
	// **ISN 必须在存入 pending 之前就把标记打上**：会话的首字节 seq 取自
	// `pending.ourISN + 1`（见 handleFirstPacket），必须与线上 SYN-ACK 的
	// `seq + 1` 完全相等，否则服务端→客户端的 TCP 字节流从第一个数据包起
	// 就不连续（客户端会把它当乱序/重叠段，约一半概率判定为序号回退，
	// 从此 peerSeq 不再前进）。
	// 复用条件里必须带 `st.isnMark == isnMark`：同一四元组换了凭据时
	// 标记会变，旧 ISN 的低 16 位属于另一个标记，不能再复用。
	var isn, ts uint32
	st, hasPending := l.pending[client]
	if hasPending && now.Sub(st.at) < synStateTTL && st.isnMark == isnMark {
		isn, ts = st.ourISN, st.ts
	} else {
		isn, ts = randomUint32(), randomUint32()
		if isnMark != 0 {
			// 自己这一侧的 ISN 也带上标记：客户端若按 ISN 通道识别回程包
			// （中间设备把 IP ID 改写掉的那种场景），必须能在这个 SYN-ACK 上
			// 看到它。isnMark 为 0 表示客户端没走 ISN 通道，保持纯随机。
			isn = ApplyISNMark(isn, isnMark)
		}
	}
	l.pending[client] = &synState{
		peerISN: p.Seq,
		ourISN:  isn,
		ts:      ts,
		at:      now,
		isnMark: isnMark,
	}
	l.mu.Unlock()

	// 关闭旧会话必须放在锁外：Close 会等待收包协程退出。
	if stale != nil {
		l.logger.Info("清理同一客户端的旧会话 ", client, "（四元组复用）")
		_ = stale.Close()
	}

	// SYN-ACK 的 TSecr 回显客户端 SYN 的 TSval（RFC 7323 要求）
	tsecr := uint32(0)
	if p.HasTS {
		tsecr = p.TSVal
	}
	// SYN-ACK 的 MSS 按客户端地址族取（IPv4 1460 / IPv6 1440）。
	opts := SynOptionsFor(client.Addr(), ts, tsecr)
	// 回包走与客户端地址族匹配的 raw 通道；双栈时 v4/v6 必须各用各的 fd。
	raw := l.rawFor(client.Addr())
	if raw == nil {
		l.logger.Error("发送 SYN-ACK 失败: 没有匹配的 raw 通道 ", client.Addr())
		return
	}
	// 回包源地址用入包的 Dst：客户端发往哪个地址，就从哪个地址回。
	// 这比路由探测更准（多 IP 主机上探测值未必是客户端访问的那个）。
	srcIP := p.Dst
	if !srcIP.IsValid() {
		srcIP = raw.localIP
	}
	// 上面生成 ISN 时已经打过标记（**不能在发送前再打**：pending 里存的就是
	// 线上值，会话首字节 seq = 它 + 1，重新打标记会让两者错位）。
	// 回包的 IP ID 不再承载任何标记：它就是个普通的随机起始值，
	// 与真实内核的行为一致（内核用 per-destination 计数器）。
	// 承载标记的责任完全在 ISN 上。
	synIPID := uint16(randomUint32())
	pkt := BuildPacket(srcIP, client.Addr(), l.port, client.Port(), TcpSeg{
		Seq:   isn,
		Ack:   p.Seq + 1,
		Flags: TCPSYN | TCPACK,
		IPID:  synIPID,
		// SYN 阶段用未缩放的原始窗口（缩放因子在 ESTABLISHED 后才生效）
		Window:  65535,
		TSVal:   ts,
		TSecr:   tsecr,
		Options: opts[:],
	})
	if err := raw.Send(pkt, client.Addr()); err != nil {
		l.logger.Error("发送 SYN-ACK 失败: ", err)
	}
}

// handleFirstPacket 尝试把未知来源的数据包当作首包处理。
//
// 服务端在不知道用户是谁时必须先读明文头（ver + authID）查表选密钥，
// 解析本身不构成信任——真正的鉴权是随后的 AEAD 认证（OpenFirst）。
// 返回值 consumed 表示「本帧已归属本协议」。
//
// **这个返回值在 Windows 上是必需的**：WinDivert 扣留的包若不归还内核就等于
// 丢弃，未消费的包必须重新注入（见 socket_windows.go 的 Reinject）。
// Linux 上它只用于日志/正确性表达，AF_PACKET 是内核的被动复制。
func (l *Listener) handleFirstPacket(client netip.AddrPort, p ParsedPacket) (consumed bool) {
	var (
		// plains 收集本段里所有已认证的 AppData 明文。
		//
		// **不能只取第一条就 break**：网卡 GRO 会把多个 TCP 段合并成一个
		// skb，客户端首包响应里也可能同时带多条 QUIC Initial/Data 记录。
		// 只交付第一条会静默丢掉同段后续 QUIC 包，而 peerSeq 仍按整段末尾
		// 推进，相当于在 TCP 层把它们确认掉了（丢失不可见、只表现为重传/卡顿）。
		plains  [][]byte
		entry   *userEntry
		firstOK bool
	)
	for _, rec := range ParseRecords(p.Payload) {
		if rec.Type != RecAppData {
			continue
		}
		if !firstOK {
			// 第一条 AppData 必须带首包头并用对应凭据的密钥认证，
			// 认证成功才算选定了本研究中的凭据（entry）。
			ver, authID, ok := ParseFirstHeader(rec.Payload)
			if !ok || ver != ProtocolVersion {
				continue
			}
			e, found := l.creds.lookup(authID)
			if !found {
				continue
			}
			out, ok := e.codec.OpenFirst(rec.Payload)
			if !ok {
				continue
			}
			plain := make([]byte, len(out))
			copy(plain, out)
			plains = append(plains, plain)
			entry = e
			firstOK = true
			continue
		}
		// 同段后续记录：客户端在收到服务端首个可解密包之前每个包都带
		// 首包头（established 为 false），所以优先按首包解；兼容已建立
		// 标志的情况再退回后续包格式。
		out, ok := entry.codec.OpenFirst(rec.Payload)
		if !ok {
			out, ok = entry.codec.Open(rec.Payload)
		}
		if !ok {
			continue
		}
		plain := make([]byte, len(out))
		copy(plain, out)
		plains = append(plains, plain)
	}
	if !firstOK {
		// 不是我们的客户端，或密钥不对：不消费本帧（Windows 会把它还给内核）。
		// 公网端口每天大量探测，Linux 上这里等于静默丢弃。
		return false
	}

	l.mu.Lock()
	// 拿到 pending 里的握手状态（没走过标准握手也行，那就现取随机值）
	st, hasPending := l.pending[client]
	if hasPending {
		delete(l.pending, client)
	}
	// 同一地址的旧会话必须清掉：客户端重启后四元组会复用，
	// 两条会话共用 seq/ack 会互相干扰，抓包可见异常。
	// 与 Rust `conns.retain(|_, c| c.client != client)` 一致。
	if old, ok := l.byAddr[client]; ok {
		delete(l.byAddr, client)
		l.mu.Unlock()
		_ = old.Close()
		l.mu.Lock()
	}
	l.mu.Unlock()

	var peerISN, ourISN, ts uint32
	isnMark := uint16(0)
	if hasPending {
		peerISN, ourISN, ts = st.peerISN, st.ourISN, st.ts
		if st.isnMark != 0 {
			isnMark = st.isnMark
		}
	} else {
		// 方案 B（内核代握接管）：
		//   - 客户端首包中的 p.Ack 恰好等于内核 SYN-ACK 的 ServerSeq + 1，
		//     用 ourISN = p.Ack - 1 使后续 sess.seq = p.Ack，与内核三次握手 100% 连续衔接；
		//   - 客户端首包中的 p.TSecr 恰好等于内核 SYN-ACK 的 TSval，
		//     用 ts = p.TSecr 使 TcpClock 从 p.TSecr + 2 起步，避免触发对端/中间设备 PAWS 丢包。
		peerISN = 0
		if p.Ack != 0 {
			ourISN = p.Ack - 1
		} else {
			ourISN = randomUint32()
		}
		if p.HasTS && p.TSecr != 0 {
			// 必须超前 p.TSecr 至少数秒（这里取 5000ms）：
			// p.TSecr 是 1 个 RTT 前内核发 SYN-ACK 时的旧 TSval（T0），而 ClientHello
			// 到达服务端时内核刚回过纯 ACK（TSval ≈ T0 + RTT）。若只从 T0 + 2 起步，
			// 接管后前 1 个 RTT 内发出的 ServerHello 与首波数据包会因 TSval < ts_recent
			// 被开启 PAWS（RFC 7323）的透明代理/防火墙静默丢弃，进而引发 SACK 死锁。
			ts = p.TSecr + 5000
		} else {
			ts = randomUint32()
		}
		// 幂等兜底：防止极罕见竞态下首包 AppData 先于 Masquerade.TakeoverClientHello 到达时
		// nft 动态集合尚未登记，确保后续数据包立即被内核屏蔽。
		_ = registerServerFlow(l.port, client)
	}

	clock := NewTcpClockAt(ts + 2)
	clock.Observe(p.TSVal, p.HasTS)

	// peerSeq 必须推进到首包末尾（含此前可能跳过的 ClientHello 字节）：
	//  1. 正常握手模式下，若只设为 peerISN+1，ServerHello 与首波回包的 Ack
	//     会漏确认 ClientHello 和首包；
	//  2. HandshakeNone 模式下 peerISN=0，若 peerSeq 留在 1，客户端随机 ISN
	//     落入 [0x80000001, 0xFFFFFFFF]（50% 概率）时，后续包的回绕保护判定
	//     `next - peerSeq < 0x80000000` 恒不成立，Ack 将整条连接卡死在 1。
	peerSeq := p.Seq + seqLen(p.Flags, len(p.Payload))
	// 会话绑定与客户端同地址族的 raw 通道（双栈时决定后续 SendBatch 用哪个 fd）。
	raw := l.rawFor(client.Addr())
	if raw == nil {
		l.logger.Error("创建会话失败: 没有匹配的 raw 通道 ", client.Addr())
		return false
	}
	sess := newServerSession(raw, entry.codec, client, l.port, ourISN+1, peerSeq, peerISN, clock, isnMark, p.Dst, entry.password, l.logger)
	// 从纯 SYN 记录的真实 Window Scale 与首包的 Window/HasTS 初始化流控与 TS 自适应状态。
	l.mu.Lock()
	ws, hasWS := l.synWScale[client]
	if hasWS {
		delete(l.synWScale, client)
	}
	l.mu.Unlock()
	sess.mu.Lock()
	if hasWS {
		sess.peerWScale = ws
	}
	if !p.HasTS {
		sess.peerNoTS = true
	}
	if p.Flags&TCPACK != 0 {
		sess.peerWin = uint32(p.Window) << sess.peerWScale
		if sess.peerWin > 0 && sess.peerWin < peerWinThrottleMax {
			// 首包即检测到小接收窗口（Split-TCP 透明代理典型特征），
			// 立即激活 L3 精准补洞模式，保护紧随其后的 ServerHello 与下行数据。
			sess.l3Mode = true
			sess.lastAckAdvance = time.Now()
		}
	}
	sess.mu.Unlock()

	// ---- 发伪 ServerHello（与 Rust 一致）----
	//
	// 客户端握手完成后，服务端按真实 TLS 1.3 的顺序回三段：
	//   16 03 03 ServerHello（明文，含 key_share）
	//   14 03 03 00 01 01 ChangeCipherSpec
	//   17 03 03 <随机密文> 加密握手消息
	//
	// 用 appendSegmentLocked 发送因为它会推进 seq：ServerHello 占用的字节
	// 必须计入序号，否则后续 QUIC 数据的 seq 与对端看到的字节流对不上
	// （ack 与 seq+len 不衔接 = 可检测特征）。
	serverHello := BuildServerHello()
	sess.mu.Lock()
	helloPkt := sess.appendSegmentLocked(sess.wPkt[:0], serverHello, TCPPSH|TCPACK)
	err := sess.raw.Send(helloPkt, sess.peer.Addr())
	sess.mu.Unlock()
	if err != nil {
		l.logger.Error("发送 ServerHello 失败: ", err)
	}

	l.mu.Lock()
	l.byAddr[client] = sess
	l.mu.Unlock()

	// 启动收包？**不能**：服务端所有会话共享 Listener 的收包协程，
	// 会话自己再起一个会把别家会话的包抢走（见 AGENTS.md 约束 3）。

	// 把首包里的全部已认证记录按原顺序投进队列，让上层的
	// quic.Transport 一启动就能读到。
	sess.lastSeenAt.Store(time.Now().UnixNano())
	for _, plain := range plains {
		sess.pktsRecv.Add(1)
		sess.deliverOwned(plain)
	}

	// 非阻塞投递到 acceptCh：recvLoop 是全服唯一的收包协程，若上层 Accept 积压，
	// 在这里阻塞会把全服所有已有连接全部冻结；队列满时放弃该新会话并清理表项。
	select {
	case l.acceptCh <- sess:
	default:
		l.logger.Warn("flowtls: accept 队列已满，丢弃来自 ", client, " 的新会话")
		l.mu.Lock()
		if l.byAddr[client] == sess {
			delete(l.byAddr, client)
		}
		l.mu.Unlock()
		_ = sess.Close()
	}
	return true
}

// newServerSession 构造服务端方向的会话。
//
// logger 由 Listener 传入而不是从 ServerConfig 重新取：
// 同一进程里可能有多个 inbound，从配置取会让日志打错 tag。
//
// peerSeq 是已确认到的对端序号（推进到首包末尾）；peerISN 是对端 SYN 的原始 ISN
// （HandshakeNone 时为 0），两者必须分开传，供四元组复用判据准确识别重启。
//
// credentialPassword 是本会话所用凭据的明文，只给上层做用户映射（见 Session 字段）。
func newServerSession(raw *rawSocket, codec *Codec, peer netip.AddrPort,
	localPort uint16, seq, peerSeq, peerISN uint32, clock *TcpClock, mark uint16,
	localIP netip.Addr, credentialPassword string, logger Logger) *Session {
	s := &Session{
		raw:   raw,
		codec: codec,
		// logger 恒非 nil：收包/发送路径的错误日志直接调，不需判空。
		logger: loggerOr(logger),
		// 服务端所有会话共享 Listener 的 socket，绝不能在这里关。
		ownsRaw: false,
		peer:    peer,
		// 回包源地址 = 客户端本次发往的地址（即入包的 Dst）。
		//
		// 这是「零配置且永远正确」的源地址：多 IP 主机（公网 + 内网同在
		// 一张网卡）时路由探测拿到的未必是客户端访问的那个 IP，用错
		// 源地址回包会被客户端当无关流量丢掉。
		localIP:    localIP,
		localPort:  localPort,
		remotePort: peer.Port(),
		seq:        seq,
		peerAck:    seq,
		peerWScale: 9,
		peerWinCh:  make(chan struct{}, 1),
		peerSeq:    peerSeq,
		peerISN:    peerISN,
		ipid:       uint16(randomUint32()),
		isnMark:    mark,
		clock:      clock,
		lastAck:    time.Now(),
		rx:         make(chan []byte, rxQueueDepth),
		closeCh:    make(chan struct{}),
		// 握手阶段单包缓冲预分配：wPkt 为零值时每次都重新分配，
		// 这里按 MTU 余量预放置，让 ServerHello/ACK 构包复用同一块内存。
		wPkt: make([]byte, 0, txBufCap),
		// 只给上层做身份映射，任何日志都不能引用它。
		credentialPassword: credentialPassword,
	}
	// 首包已确认鉴权：服务端方向本来就不带首包头
	codec.MarkEstablished()
	return s
}

// dropSession 移除并关闭一条会话，同时即时清理服务端 nft 动态集合中的残留四元组。
func (l *Listener) dropSession(client netip.AddrPort) {
	l.mu.Lock()
	s, ok := l.byAddr[client]
	if ok {
		delete(l.byAddr, client)
	}
	l.mu.Unlock()
	if ok && s != nil {
		_ = s.Close()
		// 即时移除动态集合条目，避免固定源端口快速重连时新 ClientHello 被旧条目误 DROP。
		_ = unregisterServerFlow(l.port, client)
	}
	select {
	case l.sessionDone <- client:
	default:
	}
}

// maintainLoop 负责 pending 超时回收与会话空闲回收。
//
// 单独一个低频协程而不是在 recvLoop 里做：收包路径每包都要跑，
// 加进任何「遍历全表」的操作都会直接拖慢热路径。
//
// 与 Rust 一致：会话空闲超时按「多久没收到任何包」判断
// （UDP 无连接、客户端可能直接消失）。
func (l *Listener) maintainLoop() {
	defer l.wg.Done()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-l.ctx.Done():
			return
		case <-ticker.C:
		}

		now := time.Now()

		// pending 超时：客户端发了 SYN 却不继续握手（扫描/半开连接）。
		// 超时未配置（0）时不回收：0 比任何正的时间差都小，
		// 一到点就会把还没完成的握手状态删掉。
		l.mu.Lock()
		for addr, st := range l.pending {
			if l.handshakeTimeout > 0 && now.Sub(st.at) > l.handshakeTimeout*2 {
				delete(l.pending, addr)
			}
		}
		l.mu.Unlock()

		// 会话空闲超时。同样：未配置时不回收。
		// 否则刚收到包的会话 idleFor 只有几毫秒，照样大于 0，会被立刻关掉。
		var expired []*Session
		l.mu.Lock()
		for addr, s := range l.byAddr {
			if s.h3Mode {
				continue
			}
			if l.idleTimeout > 0 && s.idleFor() > l.idleTimeout {
				delete(l.byAddr, addr)
				expired = append(expired, s)
			}
		}
		l.mu.Unlock()
		for _, s := range expired {
			_ = s.Close()
		}
	}
}

// userEntry 是一条凭据的服务端记录（密码 + 该凭据专属的编解码器）。
type userEntry struct {
	// id 是给日志用的公开短标识，由 authID 前 4 字节派生（形如 u3f1c2d4）。
	//
	// 为什么从 authID 派生而不是随机生成：
	//   - 稳定：同一条密码在重启前后是同一个 id，日志能对上；
	//   - 不额外泄漏：authID 本来就明文出现在首包里，写进日志不增加暴露面；
	//   - 语义正确：它标识的是**凭据**而不是「人」。共用一条密码的客户端
	//     本来就应当显示成同一个 id —— 这也正是去掉用户名的理由。
	//
	// 4 字节是折中：65536 个取值下多条凭据撞 id 的概率约 n²/2^33，
	// 十条以内可以忽略；真撞了也只是日志里两行同名，不影响鉴权。
	id    string
	codec *Codec
	// password 是这条凭据的明文。
	//
	// **只用于把连接映射回调用方的用户标识，绝不能进日志。**
	// 上层（V2bX / v2board）把「用户 uuid」当作 password 用，
	// 于是这里拿到的就是那个 uuid —— 那是计费与限速需要的身份。
	// 而本包自己的所有日志一律只用 id（uXXXXXXXX），
	// 这样「共用密码的设备不可区分」与「能按用户计费」两件事同时成立。
	password string
}

// userTable 用 authID 做 O(1) 查表。
//
// 不能遍历试解：100 条凭据就是 100 倍 AEAD 开销，且试验次数可被计时。
//
// **并发安全**：收包协程在热路径上 lookup（RLock），
// 而 AddPasswords/RemovePasswords 来自另一个协程（V2bX 的用户同步任务）。
// 用读写锁而不是 atomic.Pointer 换整张表：增删是低频操作（用户变动几分钟一次），
// 而 lookup 只需要读锁，开销与原子读同量级。
type userTable struct {
	mu       sync.RWMutex
	byAuthID map[[AuthIDLen]byte]*userEntry
	// byPrefix 按 authID[:8] 建立 O(1) 索引，供 ClientHello HMAC 鉴权快速查找候选凭据。
	byPrefix map[[8]byte][]*userEntry
}

func newUserTable(passwords []string) (*userTable, error) {
	t := &userTable{
		byAuthID: make(map[[AuthIDLen]byte]*userEntry, len(passwords)),
		byPrefix: make(map[[8]byte][]*userEntry, len(passwords)),
	}
	for i, password := range passwords {
		if err := t.addLocked(password); err != nil {
			return nil, fmt.Errorf("flowtls: 第 %d 条 password: %w", i+1, err)
		}
	}
	return t, nil
}

// addLocked 插入一条凭据，调用方必须持有写锁（构造期除外）。
func (t *userTable) addLocked(password string) error {
	if password == "" {
		return errors.New("密码不能为空")
	}
	c, err := NewServerCodec(password)
	if err != nil {
		return err
	}
	authID := c.AuthID()
	if prev, dup := t.byAuthID[authID]; dup {
		return fmt.Errorf(
			"与凭据 %s 派生出同一个 authID（密码重复？）", prev.id)
	}
	entry := &userEntry{id: credentialID(authID), codec: c, password: password}
	t.byAuthID[authID] = entry
	var pfx [8]byte
	copy(pfx[:], authID[:8])
	t.byPrefix[pfx] = append(t.byPrefix[pfx], entry)
	return nil
}

// add 运行期插入一条凭据（幂等：同一条密码重复添加视为成功）。
//
// 幂等很重要：面板的用户同步任务可能把「全量列表」重复下发，
// 第二次遇到同一密码时报错会让整轮同步失败，而用户实际没变。
func (t *userTable) add(password string) error {
	if password == "" {
		return errors.New("flowtls: 密码不能为空")
	}
	c, err := NewServerCodec(password)
	if err != nil {
		return err
	}
	authID := c.AuthID()
	t.mu.Lock()
	defer t.mu.Unlock()
	if prev, dup := t.byAuthID[authID]; dup {
		if prev.password == password {
			return nil // 已存在，幂等
		}
		return fmt.Errorf("flowtls: 新密码与凭据 %s 派生出同一个 authID", prev.id)
	}
	entry := &userEntry{id: credentialID(authID), codec: c, password: password}
	t.byAuthID[authID] = entry
	var pfx [8]byte
	copy(pfx[:], authID[:8])
	t.byPrefix[pfx] = append(t.byPrefix[pfx], entry)
	return nil
}

// remove 运行期删除一条凭据，返回是否真的删掉了。
func (t *userTable) remove(password string) bool {
	if password == "" {
		return false
	}
	c, err := NewServerCodec(password)
	if err != nil {
		return false
	}
	authID := c.AuthID()
	t.mu.Lock()
	defer t.mu.Unlock()
	entry, ok := t.byAuthID[authID]
	if !ok {
		return false
	}
	delete(t.byAuthID, authID)
	var pfx [8]byte
	copy(pfx[:], authID[:8])
	list := t.byPrefix[pfx]
	for i, e := range list {
		if e == entry {
			list = append(list[:i], list[i+1:]...)
			break
		}
	}
	if len(list) == 0 {
		delete(t.byPrefix, pfx)
	} else {
		t.byPrefix[pfx] = list
	}
	return true
}

// verifyClientHello 按 session_id 前 8 字节查找候选凭据并校验 HMAC 标签。
func (t *userTable) verifyClientHello(random, sessionID [32]byte) (*userEntry, bool) {
	var pfx [8]byte
	copy(pfx[:], sessionID[:8])
	t.mu.RLock()
	defer t.mu.RUnlock()
	for _, e := range t.byPrefix[pfx] {
		if VerifyClientHelloAuth(random, sessionID, e.codec.AuthID(), e.codec.ClientHelloKey()) {
			return e, true
		}
	}
	return nil, false
}

// passwords 返回当前全部凭据明文（重算 ISN 标记用）。
func (t *userTable) passwords() []string {
	t.mu.RLock()
	defer t.mu.RUnlock()
	out := make([]string, 0, len(t.byAuthID))
	for _, e := range t.byAuthID {
		out = append(out, e.password)
	}
	return out
}

// credentialID 把 authID 压成日志用的短标识：u + 前 4 字节十六进制。
func credentialID(authID [AuthIDLen]byte) string {
	return "u" + hex.EncodeToString(authID[:4])
}

func (t *userTable) lookup(authID [AuthIDLen]byte) (*userEntry, bool) {
	t.mu.RLock()
	e, ok := t.byAuthID[authID]
	t.mu.RUnlock()
	return e, ok
}

func (t *userTable) len() int {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return len(t.byAuthID)
}
