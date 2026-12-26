package flowtls

// 本文件实现 FlowTLS 的可选 H3（QUIC v1 / HTTP/3）UDP 伪装传输模式。
//
// 为什么提供 H3 模式（与默认 tcptls 模式二选一）：
//   - 在机房入口存在 Split-TCP 透明代理或 TCP QoS 限速的节点（如部分香港/跨境机房），
//     UDP 流量完全绕过 TCP 透明代理，吞吐与稳定性显著优于 TCP；
//   - 走标准用户态 UDP socket，完全不需要 root / CAP_NET_RAW / nftables / WinDivert 驱动，
//     全平台零特权即开即用；
//   - 外层报文严格遵循 RFC 9000 QUIC v1 形态（首包为 >=1200B 的 QUIC Initial Long Header，
//     稳态为 Fixed Bit=1 + 8B DCID 的 QUIC 1-RTT Short Header），外层开销仅 37 字节且 0-RTT；
//   - 服务端同端口接收的所有未认证 UDP 探测报文（如 `curl --http3` / 浏览器探测），
//     通过 h3DemuxConn（net.PacketConn）零修改转交给同端口真实 HTTP/3 伪装站应答。

import (
	"context"
	"crypto/rand"
	"encoding/binary"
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

	// h3UDPSockBufSize 是 H3 模式 UDP 收发缓冲目标大小（8MB），防止高吞吐突发丢包。
	h3UDPSockBufSize = 8 << 20
	// h3DemuxQueueDepth 是转交同端口 HTTP/3 伪装站的未认证包队列深度；
	// 满时直接丢弃探测包，绝不阻塞主收包协程影响合法隧道。
	h3DemuxQueueDepth = 2048
	// h3MaxUDPPacket 是单次 ReadFromUDPAddrPort 的接收缓冲大小（兼容巨帧与 QUIC 合并包）。
	h3MaxUDPPacket = 4096
)

// encodeH3Initial 将带首包头的密文封装为符合 RFC 9000 的 QUIC v1 Initial 数据报（>= 1200B）。
func encodeH3Initial(dst []byte, dcid, scid [h3DCIDLen]byte, sealedFirst []byte) []byte {
	payLen := len(sealedFirst)
	total := h3InitialHdrLen + payLen
	if total < h3InitialMinSize {
		total = h3InitialMinSize
	}
	if cap(dst) < total {
		dst = make([]byte, total)
	} else {
		dst = dst[:total]
	}
	// Long Header(1) | Fixed Bit(1) | Type=00 Initial | Reserved=00 | PN Len=11 (4B)
	dst[0] = 0xC3
	binary.BigEndian.PutUint32(dst[1:5], h3QUICVersionV1)
	dst[5] = h3DCIDLen
	copy(dst[6:14], dcid[:])
	dst[14] = h3SCIDLen
	copy(dst[15:23], scid[:])
	dst[23] = 0 // Token Length = 0
	// 2 字节 QUIC VarInt（前 2 位 01 表示 14 位无符号长度）
	binary.BigEndian.PutUint16(dst[24:26], 0x4000|uint16(payLen))
	copy(dst[26:26+payLen], sealedFirst)
	// 不足 1200B 部分填 0x00（合法 QUIC PADDING 帧），同时清除复用缓冲尾部残留字节。
	if 26+payLen < total {
		clear(dst[26+payLen : total])
	}
	return dst
}

// parseH3Initial 解析 QUIC v1 Initial 伪装首包，提取 DCID 与内嵌密文载荷。
func parseH3Initial(pkt []byte) (dcid [h3DCIDLen]byte, payload []byte, ok bool) {
	if len(pkt) < h3InitialHdrLen {
		return dcid, nil, false
	}
	// 必须是 Long Header + Fixed Bit=1 + Type=00 (Initial)
	if pkt[0]&0xF0 != 0xC0 {
		return dcid, nil, false
	}
	if binary.BigEndian.Uint32(pkt[1:5]) != h3QUICVersionV1 {
		return dcid, nil, false
	}
	if pkt[5] != h3DCIDLen || pkt[14] != h3SCIDLen || pkt[23] != 0 {
		return dcid, nil, false
	}
	// 2 字节 VarInt 校验
	if pkt[24]&0xC0 != 0x40 {
		return dcid, nil, false
	}
	payLen := int(binary.BigEndian.Uint16(pkt[24:26]) & 0x3FFF)
	if payLen < FirstHeaderLen+h3NonceLen+h3TagLen || h3InitialHdrLen+payLen > len(pkt) {
		return dcid, nil, false
	}
	copy(dcid[:], pkt[6:14])
	return dcid, pkt[h3InitialHdrLen : h3InitialHdrLen+payLen], true
}

// encodeH3Short 将稳态密文封装为符合 RFC 9000 的 QUIC 1-RTT Short Header 数据报。
// 总外层开销仅 9B 头 + 12B Nonce + 16B Tag = 37 字节。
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

// randomH3CID 生成随机 8 字节 QUIC Connection ID。
func randomH3CID() [h3DCIDLen]byte {
	var cid [h3DCIDLen]byte
	_, _ = rand.Read(cid[:])
	return cid
}

// ---- 客户端 H3 拨号与收发 ----

// dialH3 建立 H3 (QUIC/UDP) 伪装客户端会话（零特权，无需 raw socket 与防火墙规则）。
func dialH3(ctx context.Context, cfg ClientConfig) (*Session, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	logger := loggerOr(cfg.Logger)
	codec, err := NewClientCodec(cfg.Password)
	if err != nil {
		return nil, err
	}

	raddr := net.UDPAddrFromAddrPort(cfg.Server)
	var laddr *net.UDPAddr
	if cfg.SourcePort != 0 {
		laddr = &net.UDPAddr{Port: int(cfg.SourcePort)}
	}
	network := "udp4"
	if cfg.Server.Addr().Unmap().Is6() {
		network = "udp6"
	}
	conn, err := net.DialUDP(network, laddr, raddr)
	if err != nil {
		return nil, fmt.Errorf("flowtls(h3): 连接 UDP 失败: %w", err)
	}
	_ = conn.SetReadBuffer(h3UDPSockBufSize)
	_ = conn.SetWriteBuffer(h3UDPSockBufSize)

	localAP := netip.AddrPort{}
	if la, ok := conn.LocalAddr().(*net.UDPAddr); ok {
		localAP = la.AddrPort()
	}

	dcid := randomH3CID()
	scid := randomH3CID()
	s := &Session{
		codec:      codec,
		logger:     logger,
		ownsRaw:    true,
		h3Mode:     true,
		h3Conn:     conn,
		h3DCID:     dcid,
		h3SCID:     scid,
		peer:       cfg.Server,
		localIP:    localAP.Addr(),
		localPort:  localAP.Port(),
		remotePort: cfg.Server.Port(),
		rx:         make(chan []byte, rxQueueDepth),
		closeCh:    make(chan struct{}),
		wPkt:       make([]byte, 0, txBufCap),
	}
	s.h3Peer.Store(&cfg.Server)

	logger.Info("H3(QUIC/UDP) 通道已就绪 server=", cfg.Server,
		" local=", localAP, " 模式=udp_h3")

	// 启动客户端 UDP 收包协程（0-RTT：首个 tsubasa 数据报即以 QUIC Initial 发出并鉴权）。
	go s.h3RecvLoop()
	return s, nil
}

// h3WritePacket 将单个内层明文数据报封装为 QUIC Initial（首包阶段）或 1-RTT Short Header 发出。
func (s *Session) h3WritePacket(p []byte) error {
	if s.closed.Load() {
		return net.ErrClosed
	}
	s.mu.Lock()
	var pkt []byte
	if !s.codec.IsEstablished() {
		s.wRecord = s.codec.SealFirstRawInto(s.wRecord[:0], p)
		pkt = encodeH3Initial(s.wPkt[:0], s.h3DCID, s.h3SCID, s.wRecord)
	} else {
		s.wRecord = s.codec.SealRawInto(s.wRecord[:0], p)
		spin := (s.pktsSent.Load()>>4)&1 == 1
		pkt = encodeH3Short(s.wPkt[:0], s.h3DCID, s.wRecord, spin)
	}
	// 发送在锁内完成，复用 wPkt 避免每包堆分配；UDP Write 非阻塞快速返回。
	var err error
	if s.ownsRaw {
		_, err = s.h3Conn.Write(pkt)
	} else {
		if ap := s.h3Peer.Load(); ap != nil && ap.IsValid() {
			_, err = s.h3Conn.WriteToUDPAddrPort(pkt, *ap)
		}
	}
	s.mu.Unlock()
	if err != nil {
		s.noteSendError(err)
		return nil
	}
	s.pktsSent.Add(1)
	return nil
}

// h3RecvLoop 是客户端 H3 模式的收包协程：读取服务端回包，解 QUIC 1-RTT 封装后交付给 tsubasa。
func (s *Session) h3RecvLoop() {
	buf := make([]byte, h3MaxUDPPacket)
	for {
		if s.closed.Load() {
			return
		}
		n, err := s.h3Conn.Read(buf)
		if err != nil {
			if s.closed.Load() || errors.Is(err, net.ErrClosed) {
				return
			}
			s.logger.Error("flowtls(h3): UDP 读取失败: ", err)
			continue
		}
		dcid, sealed, ok := parseH3Short(buf[:n])
		if !ok || dcid != s.h3DCID {
			continue
		}
		plain, ok := s.codec.Open(sealed)
		if !ok {
			continue
		}
		// 收到服务端首个合法回包即标记通道已建立，后续发送切换为 37B 轻量 1-RTT Short Header。
		if !s.codec.IsEstablished() {
			s.codec.MarkEstablished()
		}
		s.lastSeenAt.Store(time.Now().UnixNano())
		s.pktsRecv.Add(1)
		s.deliverOwned(plain)
	}
}

// ---- 服务端 H3 监听与同端口 HTTP/3 伪装分流 ----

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

// startH3Overlay 在已有 FakeTCP Listener 上叠加同端口 H3 (QUIC/UDP) 监听与 HTTP/3 伪装分流，
// 使服务端默认同端口同时支持 tcptls (TCP) + h3 (UDP) 双模接入，且对外展现完整的 HTTPS + HTTP/3 伪装站。
// 若同端口 UDP 绑定失败（如被其它进程占用），仅返回错误由调用方记录告警，不影响 FakeTCP 主路径。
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
	_ = udpConn.SetReadBuffer(h3UDPSockBufSize)
	_ = udpConn.SetWriteBuffer(h3UDPSockBufSize)

	l.h3Conn = udpConn
	l.h3Demux = newH3DemuxConn(udpConn)
	l.h3ByCID = make(map[[h3DCIDLen]byte]*Session, 64)

	l.wg.Add(2)
	go l.h3RecvLoop()
	go l.h3MaintainLoop()

	l.logger.Info("flowtls(h3) 同端口 UDP 通道已叠加就绪 ", udpConn.LocalAddr(),
		" (TCP+UDP 双模共存，支持同端口 HTTP/3 伪装分流)")
	return nil
}

// newH3Listener 创建纯 H3 (QUIC/UDP) 服务端监听（零特权、零防火墙规则、同端口支持 HTTP/3 伪装站）。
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
		return nil, fmt.Errorf("flowtls(h3): 监听 UDP %s 失败: %w", cfg.Listen, err)
	}
	_ = udpConn.SetReadBuffer(h3UDPSockBufSize)
	_ = udpConn.SetWriteBuffer(h3UDPSockBufSize)

	ctx, cancel := context.WithCancel(context.Background())
	demux := newH3DemuxConn(udpConn)
	l := &Listener{
		h3Mode:           true,
		h3Conn:           udpConn,
		h3Demux:          demux,
		h3ByCID:          make(map[[h3DCIDLen]byte]*Session, 64),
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

	logger.Info("flowtls(h3) 服务端已就绪 ", udpConn.LocalAddr(), " (模式: udp_h3, 同端口支持 HTTP/3 伪装分流)")
	return l, nil
}

// h3RecvLoop 是 H3 服务端的唯一 UDP 收包分发协程：
//   - 稳态 1-RTT Short Header 按 DCID O(1) 查表路由（支持客户端 NAT 漂移漫游）；
//   - QUIC v1 Initial 首包验签通过则 0-RTT 建立新会话并交付首包；
//   - 其余所有未认证 UDP 报文原封不动投递给 h3Demux（同端口真实 HTTP/3 伪装站）。
func (l *Listener) h3RecvLoop() {
	defer l.wg.Done()
	buf := make([]byte, h3MaxUDPPacket)
	for {
		if l.ctx.Err() != nil {
			return
		}
		n, from, err := l.h3Conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			if l.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			l.logger.Error("flowtls(h3): UDP 收包失败: ", err)
			continue
		}
		if n <= 0 {
			continue
		}
		from = netip.AddrPortFrom(from.Addr().Unmap(), from.Port())
		pkt := buf[:n]

		// 1) 热路径：QUIC 1-RTT Short Header 按 DCID 路由
		if dcid, sealed, ok := parseH3Short(pkt); ok {
			l.mu.RLock()
			sess := l.h3ByCID[dcid]
			l.mu.RUnlock()
			if sess != nil {
				if sess.closed.Load() {
					l.dropH3Session(dcid, sess)
					continue
				}
				plain, decOK := sess.codec.Open(sealed)
				if decOK {
					// 客户端 NAT 端口或 IP 漂移时自动更新回包地址（QUIC Connection Migration）。
					if cur := sess.h3Peer.Load(); cur == nil || *cur != from {
						cp := from
						sess.h3Peer.Store(&cp)
					}
					sess.lastSeenAt.Store(time.Now().UnixNano())
					sess.pktsRecv.Add(1)
					sess.deliverOwned(plain)
					continue
				}
				// DCID 撞巧但验签失败：当作未认证包交给伪装站
			}
		}

		// 2) 首包路径：QUIC v1 Initial 0-RTT 鉴权建连
		if dcid, sealedFirst, ok := parseH3Initial(pkt); ok {
			if l.handleH3Initial(from, dcid, sealedFirst) {
				continue
			}
		}

		// 3) 未认证流量（真实浏览器/探测器 HTTP/3 请求）：无损转发给同端口 HTTP/3 伪装站
		l.h3Demux.push(pkt, from)
	}
}

// handleH3Initial 尝试按 FlowTLS H3 首包鉴权并 0-RTT 建立会话。
func (l *Listener) handleH3Initial(from netip.AddrPort, dcid [h3DCIDLen]byte, sealedFirst []byte) bool {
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
	// 拷贝独立明文切片移交 Session
	owned := make([]byte, len(plain))
	copy(owned, plain)

	// 若同 DCID 会话已存在（客户端在收到首个回包前重发了多条 Initial 帧），直接复用并投递！
	l.mu.RLock()
	existing := l.h3ByCID[dcid]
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

	// 新建服务端 H3 会话（服务端发送直接走 1-RTT Short Header，客户端收到即标记 established）。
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
		h3Conn:             l.h3Conn,
		h3DCID:             dcid,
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
	sess.pktsRecv.Add(1)
	sess.deliverOwned(owned)

	l.mu.Lock()
	if old := l.h3ByCID[dcid]; old != nil {
		delete(l.h3ByCID, dcid)
		delete(l.byAddr, old.peer)
		l.mu.Unlock()
		_ = old.Close()
		l.mu.Lock()
	}
	l.h3ByCID[dcid] = sess
	l.byAddr[from] = sess
	l.mu.Unlock()

	select {
	case l.acceptCh <- sess:
	case <-l.ctx.Done():
		l.dropH3Session(dcid, sess)
	default:
		l.logger.Warn("flowtls(h3): accept 队列已满，丢弃新连接 ", from)
		l.dropH3Session(dcid, sess)
	}
	return true
}

func (l *Listener) dropH3Session(dcid [h3DCIDLen]byte, sess *Session) {
	l.mu.Lock()
	if l.h3ByCID[dcid] == sess {
		delete(l.h3ByCID, dcid)
	}
	if sess != nil && l.byAddr[sess.peer] == sess {
		delete(l.byAddr, sess.peer)
	}
	l.mu.Unlock()
	if sess != nil {
		_ = sess.Close()
	}
}

// h3MaintainLoop 定期回收空闲超时的 H3 会话。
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
			l.mu.Unlock()
			for _, s := range expired {
				_ = s.Close()
			}
		}
	}
}
