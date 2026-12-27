package flowtls

// 本文件实现 FlowTLS 的两种零特权 UDP 传输模式（服务端同端口自动同时支持两种 + TCP FakeTCP）：
//
//  1. h3（RFC 9001 QUIC v1 / HTTP/3 伪装，携带真实 SNI 与 h3 ALPN）：
//     - 客户端首包发送 100% 合规的 RFC 9001 QUIC v1 Initial（>=1200B，CRYPTO 帧内含带真实 SNI 与
//       32B legacy_session_id HMAC 鉴权的 TLS 1.3 ClientHello，经公开 Initial Salt + DCID 加密与
//       Header Protection 保护），任何深度 QUIC DPI 解密后看到的都是真 Chrome HTTP/3 ClientHello + SNI；
//     - 服务端解密 CRYPTO 帧验签 HMAC 命中即建立会话并回 1-RTT 确认帧（1 RTT 完成握手），
//       未命中则将原始 UDP 包原封不动转交同端口真实 HTTP/3 伪装站（h3DemuxConn）；
//     - 稳态数据包走标准 QUIC 1-RTT Short Header（Fixed Bit=1 + 8B DCID + AES-128-GCM，仅 37B 开销）。
//
//  2. udp（无 QUIC/H3 特征纯加密 UDP，应对阻断 QUIC 的防火墙）：
//     - 零固定标志位、零 QUIC Version、零明文协议头：首字节为完全随机的 8B CID 首字节（均匀分布 0x00..0xFF）；
//     - 0-RTT 建连：首包为 [8B 随机 CID] + SealFirstRawInto，稳态包为 [8B CID] + SealRawInto（仅 36B 开销）；
//     - 服务端同端口自动区分 h3 稳态包、udp 稳态包、RFC 9001 Initial（与真实 HTTP/3 探测）及 udp 首包。

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// QUIC v1（RFC 9000）协议常量
	h3QUICVersionV1  uint32 = 0x00000001
	h3DCIDLen               = 8
	h3SCIDLen               = 8
	h3InitialHdrLen         = 1 + 4 + 1 + h3DCIDLen + 1 + h3SCIDLen + 1 + 2 // 26B
	h3InitialMinSize        = 1200                                          // RFC 9000 §14.1 最小 Initial 长度
	h3ShortHdrLen           = 1 + h3DCIDLen                                 // 9B
	h3NonceLen              = 12
	h3TagLen                = 16

	// h3UDPSockBufSize 是 UDP 模式收发缓冲目标大小（8MB），防止高吞吐突发丢包。
	h3UDPSockBufSize = 8 << 20
	// h3DemuxQueueDepth 是转交同端口 HTTP/3 伪装站的未认证包队列深度；
	// 满时直接丢弃探测包，绝不阻塞主收包协程影响合法隧道。
	h3DemuxQueueDepth = 2048
	// h3MaxUDPPacket 是单次 ReadFromUDPAddrPort 的接收缓冲大小（兼容巨帧与 QUIC 合并包）。
	h3MaxUDPPacket = 4096

	// h3HandshakeRetryInterval 是 H3 Initial 首包握手重传间隔。
	h3HandshakeRetryInterval = 250 * time.Millisecond
)

// h3AckPayload 是服务端收到合法 RFC 9001 Initial 后回给客户端的 1-RTT 建连确认明文。
// 内部不会与 tsubasa（magic='T','S'）混淆，客户端收到后立刻结束握手进入稳态。
var h3AckPayload = []byte{'H', '3', 'O', 'K'}

// encodeH3Short 将稳态密文封装为符合 RFC 9000 的 QUIC 1-RTT Short Header 数据报（开销 37B）。
func encodeH3Short(dst []byte, dcid [h3DCIDLen]byte, sealed []byte, spin bool) []byte {
	total := h3ShortHdrLen + len(sealed)
	if cap(dst) < total {
		dst = make([]byte, total)
	} else {
		dst = dst[:total]
	}
	// Short Header(0) | Fixed Bit(1) | Spin Bit | Reserved(00) | Key Phase(0) | PN Len(01)
	var flags byte = 0x41
	if spin {
		flags |= 0x20
	}
	dst[0] = flags
	copy(dst[1:9], dcid[:])
	copy(dst[9:total], sealed)
	return dst
}

// parseH3Short 解析 QUIC 1-RTT Short Header 稳态数据包。
func parseH3Short(pkt []byte) (dcid [h3DCIDLen]byte, payload []byte, ok bool) {
	if len(pkt) < h3ShortHdrLen+h3NonceLen+h3TagLen {
		return dcid, nil, false
	}
	// 必须是 Short Header (bit7=0) 且 Fixed Bit (bit6=1)
	if pkt[0]&0xC0 != 0x40 {
		return dcid, nil, false
	}
	copy(dcid[:], pkt[1:9])
	return dcid, pkt[h3ShortHdrLen:], true
}

// encodeRawUDP 将密文封装为无 QUIC/H3 特征的纯随机加密 UDP 包：[8B CID] + sealed（稳态开销仅 36B）。
func encodeRawUDP(dst []byte, cid [h3DCIDLen]byte, sealed []byte) []byte {
	total := h3DCIDLen + len(sealed)
	if cap(dst) < total {
		dst = make([]byte, total)
	} else {
		dst = dst[:total]
	}
	copy(dst[0:h3DCIDLen], cid[:])
	copy(dst[h3DCIDLen:total], sealed)
	return dst
}

// randomH3CID 生成随机 8 字节连接 ID。
func randomH3CID() [h3DCIDLen]byte {
	var cid [h3DCIDLen]byte
	_, _ = rand.Read(cid[:])
	return cid
}

// ---- 客户端 H3 / 纯加密 UDP 拨号与收发 ----

// dialH3 建立 H3 (RFC 9001 QUIC/HTTP3 + SNI) 或纯加密 UDP 客户端会话（零特权）。
func dialH3(ctx context.Context, cfg ClientConfig) (*Session, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	logger := loggerOr(cfg.Logger)
	codec, err := NewClientCodec(cfg.Password)
	if err != nil {
		return nil, err
	}

	var (
		conn      *net.UDPConn
		pktConn   net.PacketConn
		connected bool
		localAP   netip.AddrPort
	)
	if cfg.ListenUDP != nil {
		// 优先使用上层（如 sing-box N.Dialer）创建的 UDP PacketConn：
		// 自动携带 TUN 防回环（SO_BINDTODEVICE / IP_BOUND_IF / IP_UNICAST_IF / Android protect / routing_mark）
		// 以及 detour 链式代理能力。
		pc, err := cfg.ListenUDP(ctx, cfg.Server)
		if err != nil {
			return nil, fmt.Errorf("flowtls(%s): 创建 UDP PacketConn 失败: %w", cfg.Transport, err)
		}
		if uc, ok := pc.(*net.UDPConn); ok {
			// 直连 TUN 场景底层仍是标准 *net.UDPConn，继续享受 8MB 缓冲 + Linux GSO + recvmmsg 满速路径。
			conn = uc
			setUDPSocketBuffers(conn, h3UDPSockBufSize)
		} else {
			pktConn = pc
		}
		if la, ok := pc.LocalAddr().(*net.UDPAddr); ok {
			localAP = la.AddrPort()
		}
	} else {
		raddr := net.UDPAddrFromAddrPort(cfg.Server)
		var laddr *net.UDPAddr
		if cfg.SourcePort != 0 {
			laddr = &net.UDPAddr{Port: int(cfg.SourcePort)}
		}
		network := "udp4"
		if cfg.Server.Addr().Unmap().Is6() {
			network = "udp6"
		}
		var err error
		conn, err = net.DialUDP(network, laddr, raddr)
		if err != nil {
			return nil, fmt.Errorf("flowtls(%s): 连接 UDP 失败: %w", cfg.Transport, err)
		}
		connected = true
		setUDPSocketBuffers(conn, h3UDPSockBufSize)
		if la, ok := conn.LocalAddr().(*net.UDPAddr); ok {
			localAP = la.AddrPort()
		}
	}

	rawUDP := cfg.Transport == TransportUDP
	dcid := randomH3CID()
	scid := randomH3CID()
	// 纯加密 UDP 模式下主动避开 QUIC Long/Short Header 特征高位（0xC0/0x40），
	// 确保即使首字节也不会被误判成 QUIC 报文。
	if rawUDP && (dcid[0]&0x40 != 0) {
		dcid[0] &^= 0x40
	}

	s := &Session{
		codec:         codec,
		logger:        logger,
		ownsRaw:       true,
		h3Mode:        true,
		h3RawUDP:      rawUDP,
		h3Connected:   connected,
		h3Conn:        conn,
		h3PktConn:     pktConn,
		h3DCID:        dcid,
		h3SCID:        scid,
		peer:          cfg.Server,
		localIP:       localAP.Addr(),
		localPort:     localAP.Port(),
		remotePort:    cfg.Server.Port(),
		sni:           cfg.SNI,
		rx:            make(chan []byte, rxQueueDepth),
		closeCh:       make(chan struct{}),
		handshakeDone: make(chan struct{}),
		wPkt:          make([]byte, 0, txBufCap),
	}
	s.h3Peer.Store(&cfg.Server)

	go s.h3RecvLoop()

	if !rawUDP {
		// H3 模式：发送 100% 合规的 RFC 9001 QUIC v1 Initial（含真实 SNI + h3 ALPN + HMAC 鉴权），
		// 等待服务端回 1 个 1-RTT 确认包（仅 1 RTT）后即进入 37B 极速 1-RTT 稳态。
		sni := cfg.SNI
		if sni == "" {
			sni = "www.cloudflare.com"
		}
		initPkt := buildRFC9001InitialPacket(dcid, scid, sni, codec.AuthID(), codec.ClientHelloKey())
		if err := s.exchangeH3Initial(ctx, initPkt); err != nil {
			_ = s.Close()
			return nil, err
		}
		codec.MarkEstablished()
		logger.Info("H3(QUIC/HTTP3) 通道已就绪 server=", cfg.Server,
			" local=", localAP, " sni=", sni, " 模式=udp_h3")
		return s, nil
	}

	// 纯加密 UDP 模式：0-RTT 建连，首包即以纯随机无特征密文发出。
	logger.Info("纯加密 UDP 通道已就绪 server=", cfg.Server,
		" local=", localAP, " 模式=udp_plain")
	return s, nil
}

// h3WriteRaw 向底层 UDPConn（连接态或未连接态）或自定义 PacketConn 写出单个已封装报文。
func (s *Session) h3WriteRaw(pkt []byte) error {
	if s.h3Conn != nil {
		if s.h3Connected {
			_, err := s.h3Conn.Write(pkt)
			return err
		}
		if ap := s.h3Peer.Load(); ap != nil && ap.IsValid() {
			_, err := s.h3Conn.WriteToUDPAddrPort(pkt, *ap)
			return err
		}
		return nil
	}
	if s.h3PktConn != nil {
		if ap := s.h3Peer.Load(); ap != nil && ap.IsValid() {
			_, err := s.h3PktConn.WriteTo(pkt, net.UDPAddrFromAddrPort(*ap))
			return err
		}
	}
	return nil
}

// exchangeH3Initial 发送 RFC 9001 QUIC Initial 并等待服务端回 1-RTT 确认帧（超时退避重传）。
func (s *Session) exchangeH3Initial(ctx context.Context, initPkt []byte) error {
	if err := s.h3WriteRaw(initPkt); err != nil {
		return fmt.Errorf("flowtls(h3): 发送 Initial 失败: %w", err)
	}
	s.pktsSent.Add(1)

	retry := time.NewTicker(h3HandshakeRetryInterval)
	defer retry.Stop()
	for {
		select {
		case <-s.handshakeDone:
			return nil
		case <-ctx.Done():
			return fmt.Errorf("flowtls(h3): Initial 握手超时: %w", ctx.Err())
		case <-s.closeCh:
			return ErrSessionClosed
		case <-retry.C:
			if err := s.h3WriteRaw(initPkt); err == nil {
				s.pktsSent.Add(1)
			}
		}
	}
}

// h3WritePacket 将单个内层明文数据报按当前 UDP 模式封装发出：
//   - h3 模式：37B QUIC 1-RTT Short Header；
//   - udp 模式：首包带 authID，稳态为 36B 无特征纯加密 UDP。
func (s *Session) h3WritePacket(p []byte) error {
	if s.closed.Load() {
		return net.ErrClosed
	}
	s.mu.Lock()
	var pkt []byte
	if s.h3RawUDP {
		if !s.codec.IsEstablished() {
			s.wRecord = s.codec.SealFirstRawInto(s.wRecord[:0], p)
		} else {
			s.wRecord = s.codec.SealRawInto(s.wRecord[:0], p)
		}
		pkt = encodeRawUDP(s.wPkt[:0], s.h3DCID, s.wRecord)
	} else {
		s.wRecord = s.codec.SealRawInto(s.wRecord[:0], p)
		spin := (s.pktsSent.Load()>>4)&1 == 1
		pkt = encodeH3Short(s.wPkt[:0], s.h3DCID, s.wRecord, spin)
	}
	err := s.h3WriteRaw(pkt)
	s.mu.Unlock()
	if err != nil {
		s.noteSendError(err)
		return nil
	}
	s.pktsSent.Add(1)
	return nil
}

// h3WriteBatch 将一批内层明文数据报在单次持锁内批量加密封装，再经 udpSendBatch（Linux 下
// SYS_SENDMMSG 最多 32 包/次系统调用）一次性发出，彻底消除 1 核 ARM 上逐包 sendto 与加锁瓶颈。
func (s *Session) h3WriteBatch(pkts [][]byte) error {
	if len(pkts) == 0 {
		return nil
	}
	if s.closed.Load() {
		return net.ErrClosed
	}
	if len(pkts) == 1 {
		return s.h3WritePacket(pkts[0])
	}

	built := s.getTxBatch(len(pkts))
	s.mu.Lock()
	established := s.codec.IsEstablished()
	rawUDP := s.h3RawUDP
	cid := s.h3DCID
	spin := (s.pktsSent.Load()>>4)&1 == 1
	for _, p := range pkts {
		buf := s.getTxBuf()
		if rawUDP {
			if !established {
				s.wRecord = s.codec.SealFirstRawInto(s.wRecord[:0], p)
			} else {
				s.wRecord = s.codec.SealRawInto(s.wRecord[:0], p)
			}
			buf = encodeRawUDP(buf[:0], cid, s.wRecord)
		} else {
			s.wRecord = s.codec.SealRawInto(s.wRecord[:0], p)
			buf = encodeH3Short(buf[:0], cid, s.wRecord, spin)
		}
		built = append(built, buf)
	}
	s.mu.Unlock()

	var (
		peer netip.AddrPort
		sent int
		err  error
	)
	if !s.h3Connected {
		if ap := s.h3Peer.Load(); ap != nil {
			peer = *ap
		}
	}
	if s.h3Conn != nil {
		sent, err = udpSendBatch(s.h3Conn, s.h3Connected, peer, built)
	} else if s.h3PktConn != nil && peer.IsValid() {
		raddr := net.UDPAddrFromAddrPort(peer)
		for _, b := range built {
			if _, werr := s.h3PktConn.WriteTo(b, raddr); werr != nil {
				err = werr
				break
			}
			sent++
		}
	}
	for _, b := range built {
		s.putTxBuf(b)
	}
	s.putTxBatch(built)
	if sent > 0 {
		s.pktsSent.Add(uint64(sent))
	}
	if err != nil {
		s.noteSendError(err)
	}
	return nil
}

// h3RecvLoop 是客户端 UDP 模式（h3 / udp）的收包协程（Linux 下走 recvmmsg 批量收包）。
func (s *Session) h3RecvLoop() {
	bufs := make([][]byte, h3RecvBatchSize)
	for i := range bufs {
		bufs[i] = make([]byte, h3MaxUDPPacket)
	}
	lens := make([]int, h3RecvBatchSize)
	var addrs []netip.AddrPort
	if s.h3Conn != nil && !s.h3Connected {
		addrs = make([]netip.AddrPort, h3RecvBatchSize)
	}
	for {
		if s.closed.Load() {
			return
		}
		var (
			cnt int
			err error
		)
		if s.h3Conn != nil {
			cnt, err = udpRecvBatch(s.h3Conn, bufs, addrs, lens)
		} else if s.h3PktConn != nil {
			var n int
			n, _, err = s.h3PktConn.ReadFrom(bufs[0])
			if err == nil {
				lens[0] = n
				cnt = 1
			}
		} else {
			return
		}
		if err != nil {
			if s.closed.Load() || errors.Is(err, net.ErrClosed) {
				return
			}
			s.logger.Error("flowtls(udp): 读取失败: ", err)
			continue
		}
		nowNano := time.Now().UnixNano()
		for i := 0; i < cnt; i++ {
			n := lens[i]
			if n <= 0 {
				continue
			}
			buf := bufs[i][:n]
			var sealed []byte
			if s.h3RawUDP {
				if n < h3DCIDLen+h3NonceLen+h3TagLen {
					continue
				}
				var cid [h3DCIDLen]byte
				copy(cid[:], buf[:h3DCIDLen])
				if cid != s.h3DCID {
					continue
				}
				sealed = buf[h3DCIDLen:n]
			} else {
				dcid, pay, ok := parseH3Short(buf)
				if !ok || dcid != s.h3DCID {
					continue
				}
				sealed = pay
			}
			plain, ok := s.codec.Open(sealed)
			if !ok {
				continue
			}
			s.lastSeenAt.Store(nowNano)
			s.pktsRecv.Add(1)
			if !s.h3RawUDP && bytes.Equal(plain, h3AckPayload) {
				// 服务端 1-RTT 握手确认包：唤醒 exchangeH3Initial，不投递给 tsubasa。
				s.onceHandshake.Do(func() { close(s.handshakeDone) })
				continue
			}
			if !s.codec.IsEstablished() {
				s.codec.MarkEstablished()
			}
			s.deliverOwned(plain)
		}
	}
}

// ---- 服务端 H3 + 纯加密 UDP 监听与同端口 HTTP/3 伪装分流 ----

// h3DemuxPacket 是转交给同端口真实 HTTP/3 伪装站的一条未认证 UDP 数据报。
type h3DemuxPacket struct {
	data []byte
	addr *net.UDPAddr
}

// h3DemuxConn 实现 net.PacketConn，供同端口 quic-go/http3 伪装站直接 Serve：
//   - ReadFrom 读取所有未命中 FlowTLS H3 鉴权的真实浏览器/探测器 UDP 包；
//   - WriteTo 直接通过同一个底层 *net.UDPConn 回写给探测器，保持源 IP:Port 完全一致。
type h3DemuxConn struct {
	udpConn      *net.UDPConn
	rx           chan h3DemuxPacket
	closeCh      chan struct{}
	closed       atomic.Bool
	closeOnce    sync.Once
	readDeadline deadlineSignal
}

var _ net.PacketConn = (*h3DemuxConn)(nil)

func newH3DemuxConn(udpConn *net.UDPConn) *h3DemuxConn {
	return &h3DemuxConn{
		udpConn: udpConn,
		rx:      make(chan h3DemuxPacket, h3DemuxQueueDepth),
		closeCh: make(chan struct{}),
	}
}

// push 非阻塞投递一条未认证 UDP 包；队列满时静默丢弃，绝不阻塞主收包循环。
func (d *h3DemuxConn) push(raw []byte, from netip.AddrPort) {
	if d.closed.Load() {
		return
	}
	cp := make([]byte, len(raw))
	copy(cp, raw)
	select {
	case d.rx <- h3DemuxPacket{data: cp, addr: net.UDPAddrFromAddrPort(from)}:
	default:
	}
}

func (d *h3DemuxConn) ReadFrom(p []byte) (int, net.Addr, error) {
	dlCh := d.readDeadline.wait()
	if isClosedChan(dlCh) {
		return 0, nil, timeoutError{}
	}
	select {
	case pkt := <-d.rx:
		return copy(p, pkt.data), pkt.addr, nil
	default:
	}
	select {
	case pkt := <-d.rx:
		return copy(p, pkt.data), pkt.addr, nil
	case <-dlCh:
		return 0, nil, timeoutError{}
	case <-d.closeCh:
		return 0, nil, net.ErrClosed
	}
}

func (d *h3DemuxConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if d.closed.Load() {
		return 0, net.ErrClosed
	}
	ua, ok := addr.(*net.UDPAddr)
	if !ok {
		return 0, fmt.Errorf("flowtls(h3): 不支持的目标地址类型 %T", addr)
	}
	return d.udpConn.WriteToUDPAddrPort(p, ua.AddrPort())
}

func (d *h3DemuxConn) Close() error {
	d.closeOnce.Do(func() {
		d.closed.Store(true)
		d.readDeadline.stop()
		close(d.closeCh)
	})
	return nil
}

func (d *h3DemuxConn) LocalAddr() net.Addr {
	return d.udpConn.LocalAddr()
}

func (d *h3DemuxConn) SetDeadline(t time.Time) error {
	return d.SetReadDeadline(t)
}

func (d *h3DemuxConn) SetReadDeadline(t time.Time) error {
	d.readDeadline.set(t)
	return nil
}

func (d *h3DemuxConn) SetWriteDeadline(t time.Time) error {
	return nil
}

// startH3Overlay 在已有 FakeTCP Listener 上叠加同端口 UDP 监听（同时支持 h3 + udp + HTTP/3 伪装分流），
// 使服务端默认同端口同时兼容 tcptls / h3 / udp 三种客户端。
func (l *Listener) startH3Overlay(listen netip.AddrPort) error {
	listenAddr := listen.Addr().Unmap()
	network := "udp"
	if listenAddr.Is4() {
		network = "udp4"
	} else if listenAddr.Is6() && !listenAddr.IsUnspecified() {
		network = "udp6"
	}
	udpConn, err := net.ListenUDP(network, net.UDPAddrFromAddrPort(listen))
	if err != nil {
		return fmt.Errorf("flowtls(h3): 同端口叠加监听 UDP %s 失败: %w", listen, err)
	}
	setUDPSocketBuffers(udpConn, h3UDPSockBufSize)

	l.h3Conn = udpConn
	l.h3Demux = newH3DemuxConn(udpConn)
	l.h3ByCID = make(map[[h3DCIDLen]byte]*Session, 64)
	l.udpByCID = make(map[[h3DCIDLen]byte]*Session, 64)

	l.wg.Add(2)
	go l.h3RecvLoop()
	go l.h3MaintainLoop()

	l.logger.Info("flowtls(h3/udp) 同端口 UDP 通道已叠加就绪 ", udpConn.LocalAddr(),
		" (同端口同时支持 tcptls + h3 + udp 三模客户端与 HTTP/3 伪装分流)")
	return nil
}

// newH3Listener 创建纯 UDP 零特权服务端监听（同时支持 h3 + udp 客户端与同端口 HTTP/3 伪装站）。
func newH3Listener(cfg ServerConfig, opts ListenerOptions, creds *userTable, logger Logger) (*Listener, error) {
	listenAddr := cfg.Listen.Addr().Unmap()
	network := "udp"
	if listenAddr.Is4() {
		network = "udp4"
	} else if listenAddr.Is6() && !listenAddr.IsUnspecified() {
		network = "udp6"
	}
	udpConn, err := net.ListenUDP(network, net.UDPAddrFromAddrPort(cfg.Listen))
	if err != nil {
		return nil, fmt.Errorf("flowtls(h3/udp): 监听 UDP %s 失败: %w", cfg.Listen, err)
	}
	setUDPSocketBuffers(udpConn, h3UDPSockBufSize)

	ctx, cancel := context.WithCancel(context.Background())
	demux := newH3DemuxConn(udpConn)
	l := &Listener{
		h3Mode:           true,
		h3Conn:           udpConn,
		h3Demux:          demux,
		h3ByCID:          make(map[[h3DCIDLen]byte]*Session, 64),
		udpByCID:         make(map[[h3DCIDLen]byte]*Session, 64),
		creds:            creds,
		port:             cfg.Listen.Port(),
		logger:           logger,
		idleTimeout:      opts.IdleTimeout,
		handshakeTimeout: opts.HandshakeTimeout,
		byAddr:           make(map[netip.AddrPort]*Session, 64),
		acceptCh:         make(chan *Session, opts.AcceptQueue),
		sessionDone:      make(chan netip.AddrPort, 64),
		ctx:              ctx,
		cancel:           cancel,
	}

	l.wg.Add(2)
	go l.h3RecvLoop()
	go l.h3MaintainLoop()

	logger.Info("flowtls(h3/udp) 服务端已就绪 ", udpConn.LocalAddr(), " (同时支持 h3 + udp 与同端口 HTTP/3 伪装分流)")
	return l, nil
}

// h3RecvLoop 是服务端唯一的 UDP 收包分发协程（Linux 下走 SYS_RECVMMSG 批量收包），
// 按 O(1) 无歧义顺序同时服务 3 类流量：
//  1. 已建立的 h3 (QUIC 1-RTT) 与 udp (纯加密无特征) 会话（自动支持 NAT 漂移漫游）；
//  2. RFC 9001 QUIC v1 Initial 首包（解密 CRYPTO 帧验签 HMAC → 命中建 h3 会话，未命中转交 HTTP/3 伪装站）；
//  3. 纯加密 UDP 0-RTT 首包（验签 OpenFirst → 命中建 udp 会话，未命中则非 QUIC 垃圾包静默丢弃）。
func (l *Listener) h3RecvLoop() {
	defer l.wg.Done()
	bufs := make([][]byte, h3RecvBatchSize)
	for i := range bufs {
		bufs[i] = make([]byte, h3MaxUDPPacket)
	}
	addrs := make([]netip.AddrPort, h3RecvBatchSize)
	lens := make([]int, h3RecvBatchSize)
	for {
		if l.ctx.Err() != nil {
			return
		}
		cnt, err := udpRecvBatch(l.h3Conn, bufs, addrs, lens)
		if err != nil {
			if l.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			l.logger.Error("flowtls(h3/udp): UDP 收包失败: ", err)
			continue
		}
		nowNano := time.Now().UnixNano()
		for i := 0; i < cnt; i++ {
			n := lens[i]
			if n <= 0 {
				continue
			}
			from := addrs[i]
			if !from.IsValid() {
				continue
			}
			pkt := bufs[i][:n]

			// 1a) 热路径：h3 QUIC 1-RTT Short Header 按 DCID 路由
			if dcid, sealed, ok := parseH3Short(pkt); ok {
				l.mu.RLock()
				sess := l.h3ByCID[dcid]
				l.mu.RUnlock()
				if sess != nil {
					if sess.closed.Load() {
						l.dropUDPSession(dcid, sess, false)
						continue
					}
					if plain, decOK := sess.codec.Open(sealed); decOK {
						if cur := sess.h3Peer.Load(); cur == nil || *cur != from {
							cp := from
							sess.h3Peer.Store(&cp)
						}
						sess.lastSeenAt.Store(nowNano)
						sess.pktsRecv.Add(1)
						sess.deliverOwned(plain)
						continue
					}
				}
			}

			// 1b) 热路径：纯加密无特征 UDP 稳态包按前 8B CID 路由
			if len(pkt) >= h3DCIDLen+h3NonceLen+h3TagLen {
				var cid [h3DCIDLen]byte
				copy(cid[:], pkt[:h3DCIDLen])
				l.mu.RLock()
				sess := l.udpByCID[cid]
				l.mu.RUnlock()
				if sess != nil {
					if sess.closed.Load() {
						l.dropUDPSession(cid, sess, true)
						continue
					}
					if plain, decOK := sess.codec.Open(pkt[h3DCIDLen:]); decOK {
						if cur := sess.h3Peer.Load(); cur == nil || *cur != from {
							cp := from
							sess.h3Peer.Store(&cp)
						}
						sess.lastSeenAt.Store(nowNano)
						sess.pktsRecv.Add(1)
						sess.deliverOwned(plain)
						continue
					}
				}
			}

			// 2) 首包路径 A：RFC 9001 QUIC v1 Initial（含 SNI + session_id HMAC 鉴权）
			if dcid, rnd, sid, _, ok := parseRFC9001InitialClientHello(pkt); ok {
				if l.handleH3RFC9001Initial(from, dcid, rnd, sid) {
					continue
				}
			}

			// 3) 首包路径 B：纯加密无特征 UDP 0-RTT 首包鉴权
			if len(pkt) >= h3DCIDLen+FirstHeaderLen+h3NonceLen+h3TagLen {
				var cid [h3DCIDLen]byte
				copy(cid[:], pkt[:h3DCIDLen])
				if l.handleRawUDPFirst(from, cid, pkt[h3DCIDLen:]) {
					continue
				}
			}

			// 4) 其余所有未认证 UDP 包（真实浏览器/探测器 HTTP/3 请求）原样交给同端口 HTTP/3 伪装站
			l.h3Demux.push(pkt, from)
		}
	}
}

// handleH3RFC9001Initial 校验 RFC 9001 QUIC Initial 中的 ClientHello HMAC，命中即建连并回 1-RTT 确认。
func (l *Listener) handleH3RFC9001Initial(from netip.AddrPort, dcid [h3DCIDLen]byte, rnd, sid [32]byte) bool {
	entry, matched := l.creds.verifyClientHello(rnd, sid)
	if !matched {
		return false
	}

	// 客户端重传 Initial：直接复用已有会话并重发 1-RTT 确认。
	l.mu.RLock()
	existing := l.h3ByCID[dcid]
	l.mu.RUnlock()
	if existing != nil && !existing.closed.Load() {
		if cur := existing.h3Peer.Load(); cur == nil || *cur != from {
			cp := from
			existing.h3Peer.Store(&cp)
		}
		existing.lastSeenAt.Store(time.Now().UnixNano())
		_ = existing.h3WritePacket(h3AckPayload)
		return true
	}

	sess := l.newServerUDPSession(from, dcid, entry, false)
	l.registerUDPSession(from, dcid, sess, false)
	// 立即回复 1-RTT 确认包唤醒客户端 exchangeH3Initial
	_ = sess.h3WritePacket(h3AckPayload)
	return true
}

// handleRawUDPFirst 校验纯加密无特征 UDP 首包并 0-RTT 建连交付首包。
func (l *Listener) handleRawUDPFirst(from netip.AddrPort, cid [h3DCIDLen]byte, sealedFirst []byte) bool {
	ver, authID, ok := ParseFirstHeader(sealedFirst)
	if !ok || ver != ProtocolVersion {
		return false
	}
	entry, found := l.creds.lookup(authID)
	if !found {
		return false
	}
	plain, ok := entry.codec.OpenFirst(sealedFirst)
	if !ok {
		return false
	}
	owned := make([]byte, len(plain))
	copy(owned, plain)

	l.mu.RLock()
	existing := l.udpByCID[cid]
	l.mu.RUnlock()
	if existing != nil && !existing.closed.Load() {
		if cur := existing.h3Peer.Load(); cur == nil || *cur != from {
			cp := from
			existing.h3Peer.Store(&cp)
		}
		existing.lastSeenAt.Store(time.Now().UnixNano())
		existing.pktsRecv.Add(1)
		existing.deliverOwned(owned)
		return true
	}

	sess := l.newServerUDPSession(from, cid, entry, true)
	sess.pktsRecv.Add(1)
	sess.deliverOwned(owned)
	l.registerUDPSession(from, cid, sess, true)
	return true
}

func (l *Listener) newServerUDPSession(from netip.AddrPort, cid [h3DCIDLen]byte, entry *userEntry, rawUDP bool) *Session {
	srvCodec := entry.codec.CloneEstablished()
	localAP := netip.AddrPort{}
	if la, ok := l.h3Conn.LocalAddr().(*net.UDPAddr); ok {
		localAP = la.AddrPort()
	}
	sess := &Session{
		codec:              srvCodec,
		logger:             l.logger,
		ownsRaw:            false,
		h3Mode:             true,
		h3RawUDP:           rawUDP,
		h3Conn:             l.h3Conn,
		h3DCID:             cid,
		peer:               from,
		localIP:            localAP.Addr(),
		localPort:          l.port,
		remotePort:         from.Port(),
		credentialPassword: entry.password,
		rx:                 make(chan []byte, rxQueueDepth),
		closeCh:            make(chan struct{}),
		wPkt:               make([]byte, 0, txBufCap),
	}
	cp := from
	sess.h3Peer.Store(&cp)
	sess.lastSeenAt.Store(time.Now().UnixNano())
	return sess
}

func (l *Listener) registerUDPSession(from netip.AddrPort, cid [h3DCIDLen]byte, sess *Session, rawUDP bool) {
	l.mu.Lock()
	targetMap := l.h3ByCID
	if rawUDP {
		targetMap = l.udpByCID
	}
	if old := targetMap[cid]; old != nil {
		delete(targetMap, cid)
		if l.byAddr[old.peer] == old {
			delete(l.byAddr, old.peer)
		}
		l.mu.Unlock()
		_ = old.Close()
		l.mu.Lock()
	}
	targetMap[cid] = sess
	l.byAddr[from] = sess
	l.mu.Unlock()

	select {
	case l.acceptCh <- sess:
	case <-l.ctx.Done():
		l.dropUDPSession(cid, sess, rawUDP)
	default:
		l.logger.Warn("flowtls(h3/udp): accept 队列已满，丢弃新连接 ", from)
		l.dropUDPSession(cid, sess, rawUDP)
	}
}

func (l *Listener) dropUDPSession(cid [h3DCIDLen]byte, sess *Session, rawUDP bool) {
	l.mu.Lock()
	if rawUDP {
		if l.udpByCID[cid] == sess {
			delete(l.udpByCID, cid)
		}
	} else {
		if l.h3ByCID[cid] == sess {
			delete(l.h3ByCID, cid)
		}
	}
	if sess != nil && l.byAddr[sess.peer] == sess {
		delete(l.byAddr, sess.peer)
	}
	l.mu.Unlock()
	if sess != nil {
		_ = sess.Close()
	}
}

// h3MaintainLoop 定期回收空闲超时的 h3 与 udp 会话。
func (l *Listener) h3MaintainLoop() {
	defer l.wg.Done()
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-l.ctx.Done():
			return
		case <-ticker.C:
			var expired []*Session
			l.mu.Lock()
			for cid, s := range l.h3ByCID {
				if s.closed.Load() || s.idleFor() > l.idleTimeout {
					delete(l.h3ByCID, cid)
					if l.byAddr[s.peer] == s {
						delete(l.byAddr, s.peer)
					}
					expired = append(expired, s)
				}
			}
			for cid, s := range l.udpByCID {
				if s.closed.Load() || s.idleFor() > l.idleTimeout {
					delete(l.udpByCID, cid)
					if l.byAddr[s.peer] == s {
						delete(l.byAddr, s.peer)
					}
					expired = append(expired, s)
				}
			}
			l.mu.Unlock()
			for _, s := range expired {
				_ = s.Close()
			}
		}
	}
}
