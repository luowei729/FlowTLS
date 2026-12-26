package flowtls

// sing-box 入站适配层。
//
// 本文件**只做协议 ↔ sing-box 的翻译**，与 Rust 的对应关系：
//
//	Rust server.rs handle_packet「每客户端一条连接」
//	  → 这里 ftquic.Server.Accept 返回的 *quic.Conn
//	Rust server.rs read_stream + outbound
//	  → sing-box router（RouteConnectionEx 直接接管流）
//	Rust server.rs handle_udp_datagrams + udp_outbound
//	  → sing-box router（RoutePacketConnectionEx + canceler 管生命周期）
//
// Rust 自己实现 SOCKS5/HTTP 入口与出站拨号，Go 侧全部由 sing-box 提供，
// 所以这里的代码量比 Rust 小得多——但**协议行为完全一致**。

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/canceler"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/pipe"

	ft "github.com/luowei729/flowtls"
	fttsubasa "github.com/luowei729/flowtls/tsubasa"
)

// RegisterInbound 把 flowtls 入站注册进 registry。
func RegisterInbound(registry *inbound.Registry) {
	inbound.Register[option.FlowTLSInboundOptions](registry, C.TypeFlowTLS, NewInbound)
}

var _ adapter.Inbound = (*Inbound)(nil)

// Inbound 是 flowtls 入站。
type Inbound struct {
	inbound.Adapter
	ctx    context.Context
	router adapter.Router
	logger log.ContextLogger
	opts   option.FlowTLSInboundOptions

	server *fttsubasa.Server
	masq   *ft.Masquerade
	h3Masq *h3Masquerade

	// udpOn 对应 Rust `udp.enabled`；udpIdleTimeout / udpMaxSessions 对应
	// `udp.timeout_secs` / `udp.max_sessions`。
	udpOn          bool
	udpIdleTimeout time.Duration
	udpMaxSessions int

	cancel    context.CancelFunc
	wg        sync.WaitGroup
	closeOnce sync.Once

	// usersMu 保护 server / pendingPasswords 的并发访问。
	//
	// 面板（V2bX）会在运行期调 AddUsers/DelUsers（用户同步任务），
	// 而 Start 可能同时发生（节点重建）。不用锁的话，
	// 「Start 刚赋值 server」与「AddUsers 读到 nil 于是写进 pending」
	// 会交错，结果是那批用户被遗留在 pending 里永不生效 ——
	// 症状是「面板显示用户已添加，客户端却一直是密码错误」。
	usersMu sync.Mutex
	// pendingPasswords 是 Start 之前收到的凭据（见 AddUsers）。
	pendingPasswords []string
}

// NewInbound 只校验参数。真正的监听在 Start(StartStateStart)。
func NewInbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.FlowTLSInboundOptions) (adapter.Inbound, error) {
	// 凭据：password（单密码）/ passwords（多密码）/ users（旧写法）
	// **三者互斥**，且空值、重复项都要在这里拦住。
	//
	// 放在 NewInbound 而不只在 flowtls.ServerConfig.Validate 里，是因为
	// `sing-box check` 只走 NewInbound、不走 Start —— 而"配置校验不需要
	// root"是项目的硬要求，错误必须在 check 阶段就暴露。
	//
	// 同时填多个来源必须报错而不是"以某个为准"：被忽略的那个既不参与
	// 登录、也不参与 ISN 标记派生，留着只会让人以为它是兜底凭据，
	// 而 mark 不一致的症状是隧道完全不通（DEVTIPS 149）。
	//
	// 复用 ft.NormalizePasswords 而不是在这里重写一遍判断：
	// 互斥/空值/去重三套规则分散在两层各写一份，一旦走偏就会出现
	// 「check 通过但起不来」这种最难查的不一致。
	initialPasswords, err := ft.NormalizePasswords(options.Password, options.Passwords, legacyPasswords(options.Users))
	if err != nil {
		return nil, err
	}
	// 静态配置（非 dynamic_users）必须至少一条凭据：
	// 忘了写 password 时不能静默变成一个谁都连不上的服务端。
	// 动态模式（V2bX 等面板）允许先空着，凭据随后从 AddPasswords 进来。
	if len(initialPasswords) == 0 && !options.DynamicUsers {
		return nil, E.New("flowtls: 服务端必须配置 password 或 passwords" +
			"（若凭据由面板下发，请设 dynamic_users=true）")
	}
	if options.ListenPort == 0 {
		return nil, E.New("flowtls: listen_port is required")
	}
	// ISNMark 保持 0（表示按每个用户的 password 各自派生）。
	//
	// 服务端是**多用户**的：它不能只算一个标记，而要把每个用户的都纳入
	// 识别范围（内核层判断「是不是我们的包」时还没解密）。这件事由
	// flowtls.ServerConfig.Marks() 统一处理，这里不预先填值。
	//
	// 握手参数在这里就校验，让 `sing-box check` 能拓出拼写错误
	// （Rust config 校验同样在建连前）。
	if _, err := ft.ParseHandshake(options.Handshake); err != nil {
		return nil, err
	}
	if _, err := ft.ParseTransport(options.Transport); err != nil {
		return nil, err
	}
	// 方案 B（内核代握 + ClientHello HMAC 静默接管）必须启用内置伪装站：
	// 三次握手由内核伪装站原生完成，首条 ClientHello 验签通过后再静默移交 FlowTLS，
	// 彻底摆脱对 SYN ISN 标记的依赖。
	if options.Masquerade == nil {
		return nil, E.New("flowtls: 服务端必须配置 masquerade（含 certificate_path 与 key_path，用于内核三次握手与伪装站分流）")
	}
	if options.Masquerade.CertificatePath == "" || options.Masquerade.KeyPath == "" {
		return nil, E.New("flowtls: masquerade 需要 certificate_path 与 key_path（必须是真证书）")
	}

	udpIdle := time.Duration(options.UDPSessionTimeout) * time.Second
	if udpIdle <= 0 {
		udpIdle = 120 * time.Second // Rust default_udp_timeout
	}
	udpMax := options.UDPMaxSessions
	if udpMax <= 0 {
		udpMax = 256 // Rust default_udp_sessions
	}

	return &Inbound{
		Adapter:        inbound.NewAdapter(C.TypeFlowTLS, tag),
		ctx:            ctx,
		router:         router,
		logger:         logger,
		opts:           options,
		udpOn:          udpOn(options.UDPEnabled),
		udpIdleTimeout: udpIdle,
		udpMaxSessions: udpMax,
	}, nil
}

// legacyPasswords 把已废弃的 users[] 压成密码列表。
//
// name 被丢弃：服务端从 rev.12 起只有「凭据」概念，没有「用户」。
// 留在结构里只为让旧配置能被解析（删字段会触发 unknown field 拒绝启动）。
func legacyPasswords(users []option.FlowTLSUser) []string {
	if len(users) == 0 {
		return nil
	}
	out := make([]string, 0, len(users))
	for _, u := range users {
		out = append(out, u.Password)
	}
	return out
}

// Start 在 StartStateStart 阶段监听。
//
// 必须在 Start 里调用 NewServer：它会申请 raw socket（需要 root），
// 放在 NewInbound 里会让 `sing-box check` 也要求 root。
func (h *Inbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateStart {
		return nil
	}

	listenAddr, err := h.listenAddrPort()
	if err != nil {
		return err
	}
	handshake, err := ft.ParseHandshake(h.opts.Handshake)
	if err != nil {
		return err
	}
	transport, err := ft.ParseTransport(h.opts.Transport)
	if err != nil {
		return err
	}
	// 凭据归一（NewInbound 已校验过一次，这里拿到实际生效的列表）。
	// 两处都调同一个函数，所以不会出现「check 用一套规则、启动用另一套」。
	passwords, err := ft.NormalizePasswords(h.opts.Password, h.opts.Passwords, legacyPasswords(h.opts.Users))
	if err != nil {
		return err
	}

	cfg := ft.ServerConfig{
		Listen:         listenAddr,
		Passwords:      passwords,
		Handshake:      handshake,
		Transport:      transport,
		ISNMark:        h.opts.ISNMark,
		UDPEnabled:     &h.udpOn,
		UDPTimeoutSecs: int(h.udpIdleTimeout / time.Second),
		UDPMaxSessions: h.udpMaxSessions,
		// 面板模式下允许零凭据启动（凭据随后从 AddUsers 进来）。
		DynamicUsers: h.opts.DynamicUsers,
		// 直接注入 sing-box 的 logger：它的 Debug/Info/Warn/Error
		// 签名与 ft.Logger 逐字一致，因此不需要适配器。
		//
		// 注入之后，flowtls 传输层（握手上失败、收包失败、截断告警、
		// 清理旧会话等）全部受 `log.level` 控制；不注入则完全静默。
		Logger: h.logger,
	}
	if h.opts.LocalIP != "" {
		a, perr := netip.ParseAddr(h.opts.LocalIP)
		if perr != nil || (!a.Unmap().Is4() && !a.Unmap().Is6()) {
			return E.New("flowtls: local_ip 不是合法 IP: ", h.opts.LocalIP)
		}
		cfg.LocalIP = a.Unmap()
	}

	onStats := func(s fttsubasa.PathStats) {
		h.logger.Debug("flowtls: tsubasa 路径统计 peer=", s.Remote,
			" rtt=", s.RTT.Round(time.Millisecond),
			" min_rtt=", s.SmoothedRTT.Round(time.Millisecond),
			" btlbw=", s.BtlBw, " inflight=", s.InFlight,
			" sent=", s.SentPackets, " lost=", s.LostPackets,
			" loss_pct=", s.LossPct,
			" repairs=", s.RepairsSent, " rebuilt=", s.Rebuilt,
			" conns=", s.Conns, " mode=", s.Mode, " knee=", s.Knee)
	}

	srv, err := fttsubasa.NewServer(fttsubasa.ServerOptions{
		FlowTLS: cfg,
		// up_mbps 作为可选发送速率上限；0 表示交由 cc.Estimator 自动探测。
		SendBPS: mbpsToBPS(h.opts.UpMbps),
		OnStats: onStats,
	})
	if err != nil {
		return E.Cause(err, "flowtls: start server on ", listenAddr)
	}
	// 把 Start 之前收到的凭据一并建进表，再发布 server。
	// 顺序不能反：先发布 server 会让并发的 AddUsers 走 AddPasswords，
	// 而 pendingPasswords 又在下一次被合入时重复添加（虽然幂等，
	// 但会掩盖「哪条路径生效了」这个排查线索）。
	h.usersMu.Lock()
	pending := h.pendingPasswords
	h.pendingPasswords = nil
	h.server = srv
	h.usersMu.Unlock()
	if len(pending) > 0 {
		if uerr := srv.AddPasswords(pending); uerr != nil {
			_ = srv.Close()
			return E.Cause(uerr, "flowtls: 导入待建凭据")
		}
		h.logger.Info("flowtls: 已导入 ", len(pending), " 条启动前收到的凭据")
	}
	h.logger.Info("flowtls 服务端已就绪 ", srv.Addr(),
		"（凭据 ", srv.Credentials(), " 条）; 发送路径: ", srv.SendMode())

	// 同端口内置伪装网站（必选）：
	//   - TCP：内核原生完成三次握手，tcptls 模式下挂载 ClientHello HMAC 静默接管；
	//   - UDP：若已启用同端口 H3 通道，同步挂起真实 HTTP/3 伪装站响应 `curl --http3` 主动探测。
	if h.opts.Masquerade != nil {
		var takeover func(netip.AddrPort, []byte) bool
		if transport != ft.TransportH3 && transport != ft.TransportUDP {
			takeover = srv.TakeoverClientHello
		}
		m, merr := newMasquerade(h.masqueradeHost(), h.opts.ListenPort, h.opts.Masquerade, takeover, h.logger)
		if merr != nil {
			_ = srv.Close()
			return merr
		}
		h.masq = m
		h.wg.Add(1)
		go func() {
			defer h.wg.Done()
			m.Serve()
		}()
		if pconn := srv.MasqueradePacketConn(); pconn != nil {
			h3m, h3err := startH3Masquerade(pconn, h.opts.Masquerade, h.logger)
			if h3err != nil {
				h.logger.Warn("flowtls(h3): 同端口 HTTP/3 伪装站启动失败（不影响隧道）: ", h3err)
			} else {
				h.h3Masq = h3m
			}
		}
	}

	ctx, cancel := context.WithCancel(h.ctx)
	h.cancel = cancel
	h.wg.Add(1)
	go h.acceptLoop(ctx)

	scope.Add(h.Close)
	return nil
}

// listenAddrPort 把配置里的 listen / listen_port 归一成 netip.AddrPort。
//
// 空 listen 视为全部 IPv4 地址（0.0.0.0），与 Rust 的默认值一致；
// 要 IPv6 就显式写 `"listen": "::"`（或具体的 v6 地址）。
//
// 地址族语义对齐 anytls/sing-box：`0.0.0.0` 只服务 IPv4；`::` 由库内部
// 同时建立 IPv4 + IPv6 raw 通道（Go 的 `[::]` 双栈监听行为）；具体地址只服务
// 对应地址族。单地址族部署仍可配具体 IPv4/IPv6 地址。
func (h *Inbound) listenAddrPort() (netip.AddrPort, error) {
	addr, err := h.listenAddr()
	if err != nil {
		return netip.AddrPort{}, err
	}
	return netip.AddrPortFrom(addr, h.opts.ListenPort), nil
}

// listenAddr 只是 listenAddrPort 的拆解，mask/伪装站 也要用。
func (h *Inbound) listenAddr() (netip.Addr, error) {
	// Rust 的 `[server] listen` 默认 0.0.0.0:8443；这里用同一个默认值。
	addr := h.opts.Listen.Build(netip.IPv4Unspecified()).Unmap()
	if !addr.Is4() && !addr.Is6() {
		return netip.Addr{}, E.New("flowtls: listen 必须是 IPv4 或 IPv6 地址，得到 ", addr)
	}
	return addr, nil
}

// masqueradeHost 给出伪装站 bind 的 IP 文本。
//
// 伪装站是**真 TLS**，走内核 TCP，所以它可以和隧道不同地址族
// ——但保持同族更符合「同一个端口上服务同一批访客」的预期，
// 也避免 v6 隧道配 v4 站点时访客从 v6 访问不到。
func (h *Inbound) masqueradeHost() string {
	addr, err := h.listenAddr()
	if err != nil || addr.IsUnspecified() {
		if addr.Is6() {
			return "::"
		}
		return "0.0.0.0"
	}
	return addr.String()
}

// AddUsers 运行期追加凭据（面板同步用）。
//
// 参数语义与其它协议的 AddUsers 一致：**每条密码就是一个用户**。
// V2bX / v2board 把用户 uuid 当密码下发，所以这里的密码同时也是
// 路由层的 user 标识（见 handleStream 里的 metadata.User）。
//
// 未启动时（server == nil）缓存起来，Start 时一并建表 ——
// 这样 AddUsers 先于 Start 调用也不会丢用户。
func (h *Inbound) AddUsers(passwords []string) error {
	if len(passwords) == 0 {
		return nil
	}
	h.usersMu.Lock()
	server := h.server
	if server == nil {
		h.pendingPasswords = append(h.pendingPasswords, passwords...)
		h.usersMu.Unlock()
		return nil
	}
	h.usersMu.Unlock()
	return server.AddPasswords(passwords)
}

// DelUsers 运行期删除凭据（面板删除用户）。
//
// 同时关闭使用这些凭据的现有会话：不关的话密钥已在内存里，
// 被删的用户能继续用完这条连接（计费漏洞）。
func (h *Inbound) DelUsers(passwords []string) error {
	if len(passwords) == 0 {
		return nil
	}
	h.usersMu.Lock()
	server := h.server
	if server == nil {
		// 还没启动：从待建表里摘掉即可。
		drop := make(map[string]struct{}, len(passwords))
		for _, p := range passwords {
			drop[p] = struct{}{}
		}
		kept := h.pendingPasswords[:0]
		for _, p := range h.pendingPasswords {
			if _, hit := drop[p]; !hit {
				kept = append(kept, p)
			}
		}
		h.pendingPasswords = kept
		h.usersMu.Unlock()
		return nil
	}
	h.usersMu.Unlock()
	// 会话关闭由 Listener 负责（见 RemovePasswords）：它持有会话表，
	// 能精确挑出「使用这条凭据」的那些连接；在这里 cancel 整机上下文
	// 会把所有用户的连接一起断掉。
	return server.RemovePasswords(passwords)
}

// Close 停止服务。
func (h *Inbound) Close() error {
	h.closeOnce.Do(func() {
		if h.cancel != nil {
			h.cancel()
		}
		if h.h3Masq != nil {
			h.h3Masq.Close()
		}
		if h.masq != nil {
			h.masq.Close()
		}
		if h.server != nil {
			_ = h.server.Close()
		}
	})
	h.wg.Wait()
	return nil
}

// acceptLoop 不断接受新的 QUIC 连接。
//
// 一条 QUIC 连接 = 一个客户端（一个伪造 TCP 四元组会话），
// 里面的多流复用由 quic-go 负责。
func (h *Inbound) acceptLoop(ctx context.Context) {
	defer h.wg.Done()
	for {
		conn, err := h.server.Accept(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			// 单条会话失败不影响监听（可能是对端异常断开）
			h.logger.DebugContext(ctx, "flowtls: accept: ", err)
			continue
		}
		h.wg.Add(1)
		go func() {
			defer h.wg.Done()
			h.serveConn(ctx, conn)
		}()
	}
}

// serveConn 在一条 tsubasa 连接上同时处理 TCP 流与 UDP 数据报。
func (h *Inbound) serveConn(ctx context.Context, conn *fttsubasa.Conn) {
	defer func() { _ = conn.Close() }()
	h.logger.DebugContext(ctx, "flowtls: connection from ", conn.RemoteAddr())

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		h.serveStreams(ctx, conn)
	}()
	go func() {
		defer wg.Done()
		h.serveDatagrams(ctx, conn)
	}()
	wg.Wait()
}

// serveStreams 接受流并把每条流交给 router。
func (h *Inbound) serveStreams(ctx context.Context, conn *fttsubasa.Conn) {
	for {
		stream, err := conn.AcceptStream(ctx)
		if err != nil {
			return
		}
		go h.handleStream(ctx, conn, stream)
	}
}

// handleStream 直接从 tsubasa 流元数据读取目标地址并交给 router。
//
// tsubasa 流在客户端 Open(addr) 时已携带目标地址，无需再在流内读首帧地址。
func (h *Inbound) handleStream(ctx context.Context, conn *fttsubasa.Conn, stream *fttsubasa.StreamConn) {
	addr := stream.Addr()
	if addr == "" {
		_ = stream.Close()
		return
	}
	destination := M.ParseSocksaddr(addr)
	if !destination.IsValid() {
		h.logger.DebugContext(ctx, "flowtls: invalid stream target addr: ", addr)
		_ = stream.Close()
		return
	}

	var metadata adapter.InboundContext
	metadata.Inbound = h.Tag()
	metadata.InboundType = h.Type()
	metadata.Source = M.SocksaddrFromNet(conn.RemoteAddr())
	metadata.Destination = destination
	// 用户标识 = 这条连接使用的凭据明文（供 V2bX / 路由层计费与限速，不进日志）。
	metadata.User = h.server.CredentialOf(conn)

	h.logger.InfoContext(ctx, "inbound connection to ", destination)
	h.router.RouteConnectionEx(ctx, &streamConn{StreamConn: stream, conn: conn}, metadata, nil)
}

// serveDatagrams 接收 UDP 数据报并按 session 分发。
func (h *Inbound) serveDatagrams(ctx context.Context, conn *fttsubasa.Conn) {
	var (
		mu      sync.Mutex
		session = make(map[uint32]*inboundPacketConn)
	)

	// 连接结束时统一关闭所有会话。
	defer func() {
		mu.Lock()
		sessions := make([]*inboundPacketConn, 0, len(session))
		for _, pc := range session {
			sessions = append(sessions, pc)
		}
		mu.Unlock()
		for _, pc := range sessions {
			_ = pc.Close()
		}
	}()

	defrag := ft.NewUDPDefragger()
	for {
		data, err := conn.ReceiveDatagram(ctx)
		if err != nil {
			return
		}
		if !h.udpOn {
			// Rust 行为：关掉时不留在缓冲里（否则接收队列一直满），读出即丢。
			continue
		}
		id, targetFrame, payload, ready := defrag.Feed(data)
		if !ready {
			continue
		}
		host, port, derr := ft.DecodeAddressFrame(targetFrame)
		if derr != nil {
			continue
		}
		target := M.ParseSocksaddrHostPort(host, port)

		mu.Lock()
		pc, exists := session[id]
		// 已超时/已关闭的会话不能复用：它可能正在被 router 拆除，
		// 复用会让新包投进一个死连接。
		if !exists || pc.ctx.Err() != nil {
			// 上限只拦**新建**，不驱逐已有会话（与 Rust 同样取舍）：
			// 驱逐正在传数据的会话会无故丢流，拒绝新会话只影响新发起的那一条。
			if len(session) >= h.udpMaxSessions {
				mu.Unlock()
				h.logger.DebugContext(ctx, "flowtls: UDP 会话数已达上限 ",
					h.udpMaxSessions, "，丢弃新会话 ", id)
				continue
			}
			var created *inboundPacketConn
			created = newInboundPacketConn(h.ctx, conn, id, target, func() {
				mu.Lock()
				// 仅在表项仍是自己时删除：旧会话超时被同名新会话覆盖后，
				// 旧会话延迟收尾绝不能误删刚建立的新会话（否则新会话泄漏）。
				if session[id] == created {
					delete(session, id)
				}
				mu.Unlock()
			})
			pc = created
			session[id] = pc
			mu.Unlock()

			// 新会话：交给 router 决定出站。
			// metadata.Destination 供路由匹配，实际每包目标由 ReadPacket 透传以支持多目标 FullCone。
			var metadata adapter.InboundContext
			metadata.Inbound = h.Tag()
			metadata.InboundType = h.Type()
			metadata.Source = M.SocksaddrFromNet(conn.RemoteAddr())
			metadata.Destination = target
			// UDP 同样按凭据归集（理由见 handleStream 里的说明）。
			metadata.User = h.server.CredentialOf(conn)
			h.logger.DebugContext(ctx, "inbound UDP to ", target, " session=", id)

			sessCtx, sessConn := canceler.NewPacketConn(pc.ctx, pc, h.udpIdleTimeout)
			go h.router.RoutePacketConnectionEx(sessCtx, sessConn, metadata, nil)
		} else {
			mu.Unlock()
		}
		// 投递载荷及本包真实目标地址。队列满说明应用侧消费不过来，按 UDP 语义直接丢。
		pc.push(target, payload)
	}
}

type inboundUDPPacket struct {
	dest    M.Socksaddr
	payload []byte
}

// inboundPacketConn 把一条 UDP session 包装成 network.PacketConn。
//
// 结构与生命周期照 hysteria2 的 udpPacketConn：
//
//	ctx + cancel  —— 管生命周期。Close / 超时 / 连接断开都走 cancel，
//	                 读方 select 到 ctx.Done() 就退出。
//	readDeadline  —— 管读超时。canceler.NewPacketConn 靠它实现空闲回收，
//	                 所以 SetReadDeadline **必须真的生效**。
//	onDestroy     —— 从会话表里删除自己，避免表无限增长。
//
// 为什么不用「关闭通道」：读方与写方是两个协程，关通道会让写方 panic。
// ctx 没有这个问题。
type inboundPacketConn struct {
	ctx    context.Context
	cancel context.CancelCauseFunc

	conn *fttsubasa.Conn
	id   uint32
	dest M.Socksaddr
	data chan inboundUDPPacket

	closeOnce sync.Once
	onDestroy func()
	// readDeadline 由 canceler 驱动。用 sing 的 pipe.Deadline，
	// 与 hy2 同一实现，不自己造定时器。
	readDeadline pipe.Deadline
}

func newInboundPacketConn(ctx context.Context, conn *fttsubasa.Conn, id uint32, dest M.Socksaddr, onDestroy func()) *inboundPacketConn {
	// 父 ctx 取 Inbound 的 ctx：入站关闭时所有会话一起作废。
	childCtx, cancel := context.WithCancelCause(ctx)
	return &inboundPacketConn{
		ctx:    childCtx,
		cancel: cancel,
		conn:   conn,
		id:     id,
		dest:   dest,
		// 队列深度按「一次往返可能堆多少包」估：
		// 64 × 1200B ≈ 77KB，与 hy2 取值一致。
		data:         make(chan inboundUDPPacket, 64),
		onDestroy:    onDestroy,
		readDeadline: pipe.MakeDeadline(),
	}
}

// push 投递一个上行载荷及其真实目的地址。满则丢。
//
// **不能返回错误也不能阻塞**：UDP 不重传，阻塞会让一条慢会话拖死
// 整条连接的 DATAGRAM 接收循环（所有会话一起受影响）。
func (p *inboundPacketConn) push(dest M.Socksaddr, payload []byte) {
	select {
	case p.data <- inboundUDPPacket{dest: dest, payload: append([]byte(nil), payload...)}:
	case <-p.ctx.Done():
		// 会话已回收：丢弃（UDP 语义）
	default:
		// 队列满：丢弃（UDP 语义）
	}
}

// ReadPacket 实现 network.PacketReader。
//
// 按包返回客户端携带的真实目的地址，支持单会话向多个目标发包（FullCone / 透明代理）。
func (p *inboundPacketConn) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	select {
	case pkt := <-p.data:
		_, err := buffer.Write(pkt.payload)
		if err != nil {
			return M.Socksaddr{}, err
		}
		return pkt.dest, nil
	case <-p.ctx.Done():
		return M.Socksaddr{}, io.ErrClosedPipe
	case <-p.readDeadline.Wait():
		return M.Socksaddr{}, os.ErrDeadlineExceeded
	}
}

// WritePacket 把下行载荷及真实源地址封装成 DATAGRAM（超长自动透明分片）发回客户端。
func (p *inboundPacketConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	defer buffer.Release()
	if !destination.IsValid() {
		destination = p.dest
	}
	var (
		addrFrame []byte
		err       error
	)
	if destination.IsIP() {
		addrFrame, err = ft.EncodeAddressFrame(netip.AddrPortFrom(destination.Addr.Unmap(), destination.Port))
	} else {
		addrFrame, err = ft.EncodeDomainFrame(destination.Fqdn, destination.Port)
	}
	if err != nil {
		return nil
	}
	err = p.conn.SendUDP(p.id, addrFrame, buffer.Bytes())
	// 仅在超出最大分片上限时按 UDP 语义忽略，避免单个超大包杀掉健康会话；
	// 若底层连接已关闭则正常返回错误，让 router 立即退出拷贝并释放出站 socket。
	if errors.Is(err, fttsubasa.ErrDatagramTooLarge) {
		return nil
	}
	return err
}

// Close 关闭会话。
func (p *inboundPacketConn) Close() error {
	p.closeOnce.Do(func() {
		p.cancel(os.ErrClosed)
		p.onDestroy()
	})
	return nil
}

func (p *inboundPacketConn) LocalAddr() net.Addr { return p.conn.LocalAddr() }

func (p *inboundPacketConn) SetDeadline(t time.Time) error {
	return p.SetReadDeadline(t)
}
func (p *inboundPacketConn) SetWriteDeadline(t time.Time) error { return nil }

// SetReadDeadline **必须真的生效**，不能空实现。
//
// sing-box 的 canceler.NewPacketConn 会先试 SetReadDeadline：
// 返回 nil 就走 deadline 分支（靠它判断空闲）。空实现返回 nil 会让那条分支
// 永不超时——会话不回收、出站 UDP socket 不释放，最终吃光整机临时端口。
func (p *inboundPacketConn) SetReadDeadline(t time.Time) error {
	p.readDeadline.Set(t)
	return nil
}

var _ N.PacketConn = (*inboundPacketConn)(nil)

// streamConn 把 tsubasa.StreamConn 接入 sing-box 路由层（附带写目标停滞保护）。
type streamConn struct {
	*fttsubasa.StreamConn
	conn        *fttsubasa.Conn
	writeClosed atomic.Bool
}

func (c *streamConn) LocalAddr() net.Addr  { return c.conn.LocalAddr() }
func (c *streamConn) RemoteAddr() net.Addr { return c.conn.RemoteAddr() }

// targetWriteStallTimeout 是「写 dial 出去的目标连续零进展」的上限。
const targetWriteStallTimeout = 8 * time.Second

// CloseWrite 只关写方向（发 FIN）。
func (c *streamConn) CloseWrite() error {
	c.writeClosed.Store(true)
	if c.StreamConn == nil {
		return nil
	}
	return c.StreamConn.CloseWrite()
}

// CloseRead 只关读方向。
func (c *streamConn) CloseRead() error {
	if c.StreamConn == nil {
		return nil
	}
	return c.StreamConn.CloseRead()
}

// Close 关闭双向流。
func (c *streamConn) Close() error {
	c.writeClosed.Store(true)
	if c.StreamConn == nil {
		return nil
	}
	return c.StreamConn.Close()
}

// GuardLocalWrite 包住 relay 写入的另一端。
//
// 服务端的另一端是 dial 出去的目标。客户端上传、目标停读时，
// 这一写堵在目标连接的内核缓冲里，QUIC 流上的超时都不会被调用，
// 这条流占的接收窗口就还不回去。
//
// 连续 targetWriteStallTimeout 一个字节都写不进目标，就关闭本条流。
// CancelRead 归还窗口，同连接上的其它流继续。
func (c *streamConn) GuardLocalWrite(peer net.Conn) net.Conn {
	return &stalledPeerConn{Conn: peer, stream: c}
}

// stalledPeerConn 只改写的超时，读、关闭、地址都交给被包的连接。
type stalledPeerConn struct {
	net.Conn
	stream *streamConn
}

func (c *stalledPeerConn) Write(p []byte) (int, error) {
	// 循环写满整段 p：每次写入有进展就重置超时继续写剩余字节，
	// 避免短写返回 (n, nil) 导致 sing-box WriteBuffer 丢弃剩余数据。
	written := 0
	for written < len(p) {
		_ = c.Conn.SetWriteDeadline(time.Now().Add(targetWriteStallTimeout))
		n, err := c.Conn.Write(p[written:])
		_ = c.Conn.SetWriteDeadline(time.Time{})
		written += n
		if err == nil {
			if n == 0 {
				return written, io.ErrShortWrite
			}
			continue
		}
		if n > 0 && errors.Is(err, os.ErrDeadlineExceeded) {
			continue
		}
		if errors.Is(err, os.ErrDeadlineExceeded) {
			_ = c.stream.Close()
			return written, E.Cause(err, "flowtls: 写目标连接连续 ", targetWriteStallTimeout, " 零进展，放弃该流")
		}
		return written, err
	}
	return written, nil
}

// CloseWrite 转给内层。包装不能盖住目标连接自己的半关闭，
// 否则 relay 在一个方向结束时会把整条连接关掉。
func (c *stalledPeerConn) CloseWrite() error {
	if w, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return w.CloseWrite()
	}
	return c.Conn.Close()
}

func (c *stalledPeerConn) CloseRead() error {
	if r, ok := c.Conn.(interface{ CloseRead() error }); ok {
		return r.CloseRead()
	}
	return nil
}

var (
	_ net.Conn = (*streamConn)(nil)
	// 半关闭能力：缺了 relay 就会整条关闭，详见 CloseWrite。
	_ interface{ CloseRead() error }  = (*streamConn)(nil)
	_ interface{ CloseWrite() error } = (*streamConn)(nil)
)

// 屏蔽未使用告警：N 包在本文件里只用于接口断言。
var _ = N.NetworkName
