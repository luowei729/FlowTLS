package flowtls

// 本文件对应 legacy-rust:src/client.rs 中「建立伪 TCP 连接」的部分：
// `SendCtx` 的初始化、标准三次握手、SYN 退避重传。
//
// Rust 把这些放在 `run_session` 的事件循环里（`awaiting_syn_ack` 状态 +
// `next_syn_at` 定时器）。Go 侧没有用户级事件循环，所以把握手判定放进
// 收包协程（`recvLoop`）——那是唯一读 socket 的地方，与 Rust
// 「收包线程 → channel → 事件循环判定 SYN-ACK」结构等价。

import (
	"context"
	"errors"
	"net/netip"
	"time"
)

// 握手参数（与 Rust client.rs 逐项一致）。
const (
	// handshakeTimeout 是「拿到 SYN-ACK」的总时长上限（Rust HANDSHAKE_TIMEOUT）。
	handshakeTimeout = 15 * time.Second
	// synInitialBackoff 是 SYN 首次重传间隔，之后按 1/2/4/8 秒退避。
	synInitialBackoff = 1 * time.Second
	// synMaxBackoff 是退避上限（Rust `syn_backoff = (syn_backoff*2).min(8)`）。
	synMaxBackoff = 8 * time.Second
)

// Dial 建立一条伪造 TCP 连接，返回可直接交给 quic.Transport 的 net.PacketConn。
//
// 握手必须在这里**同步完成**，返回的 Session 已经是 ESTABLISHED 状态：
// quic-go 的 Dial 会立刻写 Initial，如果握手还没完成，
// 服务端（严格 NAT 后的状态防火墙）会直接丢弃这些包。
func Dial(ctx context.Context, cfg ClientConfig) (*Session, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if cfg.Transport == TransportH3 || cfg.Transport == TransportUDP {
		return dialH3(ctx, cfg)
	}
	// 日志出口先归一：rawSocket 与 Session 都要用同一个实例。
	logger := loggerOr(cfg.Logger)

	// 源端口：0 表示自动分配一个当前未在用的端口。
	//
	// 为什么要自动分配：一条 FlowTLS 隧道就是一个固定四元组，服务端靠它
	// 定位会话。固定源端口等于「一条隧道占一个端口」，两台机器经同一个
	// NAT 去同一台服务端时四元组会撞车，服务端只认一个会话，新 SYN 把
	// 旧会话踢掉（真机踩过：haproxy 里 FlowTLS 后端被反复标 DOWN）。
	//
	// 显式配置非 0 值时不动它：部署方需要对端按源端口放行时可以钉死。
	sourcePort := cfg.SourcePort
	autoPort := false
	// portHandedOver 见下方 defer 的说明：Session 建立后归还责任转移。
	portHandedOver := false
	if sourcePort == 0 {
		sourcePort = AllocSourcePort()
		if sourcePort == 0 {
			return nil, errors.New("flowtls: 没有可用的源端口（动态端口段已耗尽）")
		}
		autoPort = true
		// 分配之后、Session 建立之前还有若干可能失败的步骤（raw socket、
		// 防火墙规则、codec）。这段区间里的失败必须归还端口，否则每次
		// 失败都泄漏一个端口，长时间运行会把动态端口段耗光。
		//
		// 一旦 Session 建立（两个 return s, nil 处）就把 portHandedOver
		// 置 true，归还责任转交 Session.Close。
		defer func() {
			if !portHandedOver {
				ReleaseSourcePort(sourcePort)
			}
		}()
	}

	// 客户端传 false：下载方向客户端只发 ACK，发送量极小，
	// 用 AF_PACKET 无收益却要付 ARP 探测与 NAT 风险（见 socket_linux.go 文件头）。
	//
	// role 只有 Windows 用：WinDivert 的过滤器在 Open() 时固定，
	// 必须知道本端是客户端才能按四元组端口建过滤器。
	raw, err := newRawSocket(cfg.Server.Addr(), netip.Addr{}, logger, false, socketRole{
		serverPort: cfg.Server.Port(),
		sourcePort: sourcePort,
	})
	if err != nil {
		return nil, err
	}
	// 与 Rust `tracing::info!(%server_ip, %server_port, %local_ip, ...)` 对位：
	// 这两行是排查「包发到哪去了」的第一现场证据。
	logger.Info("FakeTCP 通道已就绪 server=", cfg.Server,
		" local=", raw.LocalIP(), " 源端口=", sourcePort,
		" 模式=", raw.SendMode())

	// 客户端规则必须在**第一个包发出之前**就位。
	//
	// SYN-ACK 一回，内核就会发现没有对应 socket 并回 RST，
	// 而 RST 是协议合法的终止信号，中间设备会立即拆掉 NAT 映射。
	//
	// 规则按**服务端地址**匹配（不是按源端口），所以源端口动态分配
	// 不影响规则：同一台机器上的所有 FlowTLS 实例去同一个服务端时
	// 共享同一组规则，去不同服务端时各有一组，互不干扰。
	//
	// **没有开关**：这两条规则不是「可选优化」，而是协议能工作的前提。
	// 少了 notrack，fw4 会把伪包判成 ct invalid 丢掉（现象是 sendto 返回
	// EPERM，看着像权限问题）；少了 RST 抑制，第一个 SYN-ACK 就把 NAT
	// 映射拆掉。所以这里不做 `if 配置==auto` 判断 —— 直接写，写不进去
	// 就带着原因失败，比静默不通强。
	if err := EnsureClient(cfg.Server, sourcePort, cfg.ISNMark); err != nil {
		_ = raw.Close()
		return nil, err
	}
	// 不再依赖 SYN ISN 记账：在发送首个 SYN 之前直接将本次 (serverIP . sourcePort)
	// 预写入客户端 nft 动态集合，确保内核在 input 链 DROP 所有回程包而不发 RST。
	_ = registerClientFlow(cfg.Server, sourcePort)
	// 把实际生效的规则打出来。这一层出问题时现象极隐蔽，
	// 不写日志就永远查不到。
	for _, r := range ClientNftRules(cfg.Server, sourcePort, cfg.ISNMark) {
		logger.Info("防火墙规则: ", r)
	}

	codec, err := NewClientCodec(cfg.Password)
	if err != nil {
		_ = raw.Close()
		return nil, err
	}
	// 纯随机初始序列号（不再写 ISN 分流标记）：与真实 Linux 客户端完全一致，
	// 彻底免疫中间清洗网关对 SYN ISN 的改写。
	isn := RandomISN()
	s := &Session{
		raw:   raw,
		codec: codec,
		// logger 恒非 nil：收包/发送路径的错误日志直接调，不需判空。
		logger: logger,
		// **必须显式设为 true**：零值 false 表示「共享 socket，绝不关闭」，
		// 那是服务端的语义。漏设会让每次重连泄漏 3 个 fd。
		ownsRaw:    true,
		peer:       cfg.Server,
		localPort:  sourcePort,
		autoPort:   autoPort,
		remotePort: cfg.Server.Port(),
		ipid:       uint16(randomUint32()),
		clock:      NewTcpClock(),
		// isnMark 记录本端 SYN 使用的分流标记，保留作会话状态；
		// **不用于校验 SYN-ACK**：中间设备（透明 TCP 代理）会改写
		// SYN-ACK 的 seq，校验它会让有效 SYN-ACK 被静默丢弃
		// （见 isSYNACKFor 的注释）。
		isnMark: cfg.ISNMark,
		// 握手单包缓冲预分配，避免 ClientHello 构包时重复分配。
		wPkt: make([]byte, 0, txBufCap),
		// Rust 在 SYN 之前就把 seq 设为 isn+1（SYN 占 1 个序号）
		seq:        isn + 1,
		peerAck:    isn + 1,
		peerWScale: 9,
		peerWinCh:  make(chan struct{}, 1),
		lastAck:    time.Now(),
		rx:         make(chan []byte, rxQueueDepth),
		closeCh:    make(chan struct{}),
		// 握手门闩与 SNI：漏了这两个会导致 exchangeSYN 永久阻塞
		// （handshakeDone 为 nil 时 close 会 panic / 接收会永远挂起）。
		handshakeDone: make(chan struct{}),
		sni:           cfg.SNI,
	}
	s.synISN = isn
	s.awaitingSYNACK.Store(cfg.Handshake != HandshakeNone)

	// 收包协程必须先起来：握手判定在它里面完成（见文件头说明）。
	s.StartReceiver()

	if cfg.Handshake == HandshakeNone {
		// 跳过握手（要求客户端有公网 IP，且链路无状态防火墙）。
		// Rust 同样把 peer_seq 留 0 后直接开始 drain_transmits。
		s.peerSeq = 0
		// Session 已建立：端口归还责任交给 Session.Close。
		portHandedOver = true
		return s, nil
	}

	if err := s.exchangeSYN(ctx); err != nil {
		_ = s.Close()
		return nil, err
	}
	// Session 已建立：端口归还责任交给 Session.Close。
	portHandedOver = true
	return s, nil
}

// exchangeSYN 发送 SYN 并等待收包协程完成三次握手（对应 Rust 的握手状态机）。
//
// 重传策略与 Rust 一致：1/2/4/8 秒退避，总时长 15 秒。
// 必须复用同一个 ISN——真实 TCP 重传 SYN 用同一序号，
// 换新值会让服务端的 SYN 缓存对不上，也不会回我们的 ACK。
func (s *Session) exchangeSYN(ctx context.Context) error {
	// 持锁取用并递增 ipid，避免首次 SYN 与第一次重传共用同一 IP ID，
	// 也避免与并发收包协程的 handleSYNACK 产生 Data Race。
	s.mu.Lock()
	tsval := s.clock.TSVal()
	ipid := s.ipid
	s.ipid = NextIPID(s.ipid)
	s.mu.Unlock()

	// SYN 的 MSS 按目标地址族取（IPv4 1460 / IPv6 1440）。
	opts := SynOptionsFor(s.peer.Addr(), tsval, 0)
	syn := BuildPacket(s.raw.localIP, s.peer.Addr(), s.localPort, s.remotePort, TcpSeg{
		Seq:   s.synISN,
		Ack:   0,
		Flags: TCPSYN,
		IPID:  ipid,
		// SYN 阶段真实 Linux 通告的是 65535，缩放因子要到 ESTABLISHED 才生效
		Window:  65535,
		TSVal:   tsval,
		TSecr:   0,
		Options: opts[:],
	})
	if err := s.raw.Send(syn, s.peer.Addr()); err != nil {
		return err
	}
	s.pktsSent.Add(1)

	deadline := time.NewTimer(handshakeTimeout)
	defer deadline.Stop()
	backoff := synInitialBackoff
	retry := time.NewTimer(backoff)
	defer retry.Stop()

	for {
		select {
		case <-s.handshakeDone:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		case <-s.closeCh:
			return ErrSessionClosed
		case <-deadline.C:
			s.logger.Error("握手超时（SYN-ACK 未到达），放弃本次连接")
			return ErrHandshakeTimeout
		case <-retry.C:
			// 重传 SYN：序号不变、选项不变，只有 TSval 推进、IP ID 递增。
			s.mu.Lock()
			tsval := s.clock.TSVal()
			ipid := s.ipid
			s.ipid = NextIPID(s.ipid)
			s.mu.Unlock()

			opts := SynOptionsFor(s.peer.Addr(), tsval, 0)
			syn := BuildPacket(s.raw.localIP, s.peer.Addr(), s.localPort, s.remotePort, TcpSeg{
				Seq:     s.synISN,
				Flags:   TCPSYN,
				IPID:    ipid,
				Window:  65535,
				TSVal:   tsval,
				Options: opts[:],
			})
			if err := s.raw.Send(syn, s.peer.Addr()); err == nil {
				s.pktsSent.Add(1)
			}
			backoff *= 2
			if backoff > synMaxBackoff {
				backoff = synMaxBackoff
			}
			retry.Reset(backoff)
		}
	}
}

// handleSYNACK 处理 SYN-ACK：完成三次握手并发出伪 ClientHello。
//
// 对应 Rust 事件循环里的 SYN-ACK 分支：
//
//	ctx.peer_seq = seq + 1;
//	ctx.send_pure_ack(advertised_window(0));
//	发送伪 ClientHello（payload = hello）;
//	awaiting_syn_ack = false;
func (s *Session) handleSYNACK(p ParsedPacket) {
	// 三次握手第 3 包（纯 ACK）与带 HMAC 鉴权的伪 ClientHello 必须严格按先后顺序同步发出：
	// 服务端内核 masquerade 收到该 ClientHello 后校验 session_id 中的 HMAC 标签，
	// 验签通过即静默写入 nft 动态集合并移交连接给 FlowTLS Listener。
	var hello []byte
	if s.codec != nil {
		hello = BuildClientHelloWithAuth(s.sni, s.codec.AuthID(), s.codec.ClientHelloKey())
	} else {
		hello = BuildClientHello(s.sni)
	}
	s.mu.Lock()
	s.peerSeq = p.Seq + 1
	if p.WScale >= 0 && p.WScale <= 14 {
		s.peerWScale = uint8(p.WScale)
	}
	if !p.HasTS {
		s.peerNoTS = true
	}
	if p.Flags&TCPACK != 0 {
		s.peerAck = p.Ack
		s.peerWin = uint32(p.Window) << s.peerWScale
		if s.peerWin > 0 && s.peerWin < peerWinThrottleMax {
			// 握手阶段即检测到小接收窗口（如 Split-TCP 透明代理 66KB 初始窗口），
			// 立即激活 L3 精准补洞模式，确保首波数据段即受 txRing 保护。
			s.l3Mode = true
			s.lastAckAdvance = time.Now()
		}
	}
	s.clock.Observe(p.TSVal, p.HasTS)
	s.ackPend = 0
	s.lastAck = time.Now()
	ackPkt := s.appendSegmentLocked(s.wPkt[:0], nil, TCPACK)
	ackErr := s.raw.Send(ackPkt, s.peer.Addr())
	helloPkt := s.appendSegmentLocked(s.wPkt[:0], hello, TCPPSH|TCPACK)
	helloErr := s.raw.Send(helloPkt, s.peer.Addr())
	s.mu.Unlock()

	if ackErr != nil {
		s.noteSendError(ackErr)
	} else {
		s.pktsSent.Add(1)
	}
	if helloErr != nil {
		s.noteSendError(helloErr)
	} else {
		s.pktsSent.Add(1)
	}

	// 握手完成：唤醒 exchangeSYN
	s.awaitingSYNACK.Store(false)
	s.onceHandshake.Do(func() { close(s.handshakeDone) })
}

// isSYNACKFor 判断这个包是否是我们正在等待的 SYN-ACK。
//
// 判定条件与 Rust `client.rs:767` 逐字对齐：
//
//	if flags & TCP_SYN != 0 && flags & TCP_ACK != 0 && awaiting_syn_ack
//
// **刻意不校验 `p.Ack == synISN+1`，也不校验 SYN-ACK 的 ISN 低 16 位
// 是否等于本端分流标记**。
//
// 为什么连 ISN 标记也不校验：rev.25 曾用 `ISNMarkOf(p.Seq) == s.isnMark`
// 确认「对面是本协议服务端」，但在存在透明 TCP 代理的链路上失败
// （47→hk1 实测：代理会把 SYN 与 SYN-ACK 的 seq、TSval、wscale 全部改写，
// 客户端看到的 SYN-ACK 低 16 位不是标记值，于是有效 SYN-ACK 被静默丢弃，
// 只能按 1/2/4/8 秒退避重传 SYN，15 秒后报
// `flowtls 握手失败: context deadline exceeded`）。rev.20 及更早只看
// SYN+ACK 标志位，这类链路能正常建连。
//
// 四元组已经由 matchPeer 过滤过（IP/端口都对得上，能走到这里只可能来自
// 同一个对端）；真正的鉴权是后续首包 AEAD（handleFirstPacket 解不开就丢弃），
// 不靠这个字段，所以放宽不会降低安全性。
func (s *Session) isSYNACKFor(p ParsedPacket) bool {
	return p.Flags&TCPSYN != 0 && p.Flags&TCPACK != 0
}
