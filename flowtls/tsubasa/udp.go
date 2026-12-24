package tsubasa

// 本文件实现客户端侧的 UDP 代理会话（net.PacketConn + sing N.NetPacketConn）。
//
// 复用 flowtls/udp.go 的双向对称数据报帧格式（带源/目的地址与透明分片）：
//   客户端 → 服务端：[session u32][pktID u16][fragID u8][fragCount u8][addrFrame][payload]
//   服务端 → 客户端：[session u32][pktID u16][fragID u8][fragCount u8][srcAddrFrame][payload]
//
// 承载层换成 tsubasa 的 Conn.SendUDP / ReceiveDatagram（经专用控制流），
// 既 100% 保持 sing-box 的完整 FullCone UDP 语义（支持域名目标、单会话多目标不串包、
// 1200B+ QUIC/游戏大包自动分片重组），又让 UDP 报文获得 tsubasa 的尾部 FEC 保护与统一拥塞控制。

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/luowei729/flowtls"
)

// udpRecvDepth 是单条客户端 UDP 会话的下行队列深度。
const udpRecvDepth = 64

// ListenPacket 创建一条 UDP 代理会话（同时满足 net.PacketConn 与 N.NetPacketConn）。
func (c *Client) ListenPacket(ctx context.Context, target string, port uint16) (net.PacketConn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	select {
	case <-c.conn.Done():
		return nil, flowtls.ErrSessionClosed
	default:
	}

	// 确保 UDP 专用控制流在会话创建时即已建立，避免首个回包丢路径。
	if _, err := c.conn.ensureUDPStream(); err != nil {
		return nil, err
	}

	id := c.udpNext.Add(1)
	if id == 0 {
		id = c.udpNext.Add(1)
	}

	var defaultFrame []byte
	var defaultDest M.Socksaddr
	if target != "" && port != 0 {
		frame, err := encodeUDPAddrFrame(target, port)
		if err != nil {
			return nil, err
		}
		defaultFrame = frame
		defaultDest = M.ParseSocksaddrHostPort(target, port)
	}

	s := &udpSession{
		client:       c,
		id:           id,
		defaultFrame: defaultFrame,
		defaultDest:  defaultDest,
		recvCh:       make(chan udpPacket, udpRecvDepth),
		closeCh:      make(chan struct{}),
		deadlineCh:   make(chan struct{}),
	}
	c.udpRoutes.Store(id, s)
	c.dispatcherOnce.Do(func() { go c.udpDispatchLoop() })
	return s, nil
}

// udpDispatchLoop 单协程读取全部下行 UDP 数据报，经分片重组后按 sessionID 分发。
func (c *Client) udpDispatchLoop() {
	defrag := c.udpDefrag
	if defrag == nil {
		defrag = flowtls.NewUDPDefragger()
	}
	for {
		data, err := c.conn.ReceiveDatagram(c.conn.Context())
		if err != nil {
			// 连接断开：唤醒所有阻塞在读的 UDP 会话。
			c.udpRoutes.Range(func(k, v any) bool {
				if s, ok := v.(*udpSession); ok {
					_ = s.Close()
				}
				return true
			})
			return
		}
		id, srcFrame, payload, ready := defrag.Feed(data)
		if !ready {
			continue
		}
		v, ok := c.udpRoutes.Load(id)
		if !ok {
			continue
		}
		var srcDest M.Socksaddr
		if host, port, derr := flowtls.DecodeAddressFrame(srcFrame); derr == nil {
			srcDest = M.ParseSocksaddrHostPort(host, port)
		}
		s := v.(*udpSession)
		s.deliver(payload, srcDest)
	}
}

type udpPacket struct {
	data []byte
	dest M.Socksaddr
}

type udpSession struct {
	client       *Client
	id           uint32
	defaultFrame []byte
	defaultDest  M.Socksaddr

	recvCh  chan udpPacket
	closeCh chan struct{}
	closed  atomic.Bool
	once    sync.Once

	// deadlineMu 保护可唤醒的读超时控制器。
	deadlineMu   sync.Mutex
	readDeadline time.Time
	deadlineCh   chan struct{}
	deadlineTmr  *time.Timer
}

// deliver 投递一条下行回包，直接使用服务端回传的真实源地址 src，
// 避免单会话多目标场景下用 lastDest 伪造来源地址造成串包。
func (s *udpSession) deliver(payload []byte, src M.Socksaddr) {
	if !src.IsValid() {
		src = s.defaultDest
	}
	pkt := udpPacket{
		data: append([]byte(nil), payload...),
		dest: src,
	}
	select {
	case s.recvCh <- pkt:
	case <-s.closeCh:
	default:
		// 队列满按 UDP 语义直接丢弃。
	}
}

// ReadFrom 实现 net.PacketConn。
func (s *udpSession) ReadFrom(p []byte) (int, net.Addr, error) {
	pkt, err := s.recv()
	if err != nil {
		return 0, nil, err
	}
	n := copy(p, pkt.data)
	// 若来源为域名，直接返回实现了 net.Addr 的 Socksaddr，避免返回 IP==nil 的非法 *net.UDPAddr。
	if pkt.dest.IsFqdn() {
		return n, pkt.dest, nil
	}
	return n, pkt.dest.UDPAddr(), nil
}

// WriteTo 实现 net.PacketConn，支持 *net.UDPAddr 与 M.Socksaddr（含域名目标）。
func (s *udpSession) WriteTo(p []byte, addr net.Addr) (int, error) {
	if s.closed.Load() {
		return 0, net.ErrClosed
	}
	dest, err := socksaddrFromNetAddr(addr)
	if err != nil {
		if len(s.defaultFrame) == 0 {
			return 0, err
		}
		dest = s.defaultDest
	}
	if err := s.sendTo(p, dest); err != nil {
		return 0, err
	}
	return len(p), nil
}

// ReadPacket 实现 sing N.NetPacketConn。
func (s *udpSession) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	pkt, err := s.recv()
	if err != nil {
		return M.Socksaddr{}, err
	}
	if _, err := buffer.Write(pkt.data); err != nil {
		return M.Socksaddr{}, err
	}
	return pkt.dest, nil
}

// WritePacket 实现 sing N.NetPacketConn（保留域名目标不降级）。
func (s *udpSession) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	defer buffer.Release()
	if s.closed.Load() {
		return net.ErrClosed
	}
	return s.sendTo(buffer.Bytes(), destination)
}

func (s *udpSession) sendTo(payload []byte, dest M.Socksaddr) error {
	var frame []byte
	if dest.IsValid() {
		f, err := encodeUDPAddrFrame(dest.AddrString(), dest.Port)
		if err != nil {
			return err
		}
		frame = f
	} else if len(s.defaultFrame) > 0 {
		frame = s.defaultFrame
	} else {
		return errors.New("tsubasa: UDP 目标地址无效")
	}

	err := s.client.conn.SendUDP(s.id, frame, payload)
	// 仅在超出最大分片上限时按 UDP 语义静默丢弃，避免报错打断健康会话；
	// 若底层连接已关闭则正常返回错误，让上层尽快退出。
	if errors.Is(err, ErrDatagramTooLarge) {
		return nil
	}
	return err
}

func (s *udpSession) recv() (udpPacket, error) {
	for {
		s.deadlineMu.Lock()
		dl := s.readDeadline
		dlCh := s.deadlineCh
		s.deadlineMu.Unlock()

		if !dl.IsZero() && !time.Now().Before(dl) {
			return udpPacket{}, os.ErrDeadlineExceeded
		}
		select {
		case pkt := <-s.recvCh:
			return pkt, nil
		case <-s.closeCh:
			return udpPacket{}, net.ErrClosed
		case <-dlCh:
			// deadline 被更新或已到期，回到循环头部重新检查。
		}
	}
}

func (s *udpSession) Close() error {
	s.once.Do(func() {
		s.closed.Store(true)
		s.client.udpRoutes.Delete(s.id)
		s.deadlineMu.Lock()
		if s.deadlineTmr != nil {
			s.deadlineTmr.Stop()
			s.deadlineTmr = nil
		}
		s.deadlineMu.Unlock()
		close(s.closeCh)
	})
	return nil
}

func (s *udpSession) LocalAddr() net.Addr                { return s.client.LocalAddr() }
func (s *udpSession) SetDeadline(t time.Time) error      { return s.SetReadDeadline(t) }
func (s *udpSession) SetWriteDeadline(t time.Time) error { return nil }

func (s *udpSession) SetReadDeadline(t time.Time) error {
	s.deadlineMu.Lock()
	defer s.deadlineMu.Unlock()
	// 会话已关闭时直接返回，防止外部 canceler 竞态重置 deadline 泄漏 time.AfterFunc 定时器。
	if s.closed.Load() {
		return nil
	}
	if s.deadlineTmr != nil {
		s.deadlineTmr.Stop()
		s.deadlineTmr = nil
	}
	s.readDeadline = t
	close(s.deadlineCh)
	s.deadlineCh = make(chan struct{})
	if !t.IsZero() {
		d := time.Until(t)
		if d > 0 {
			ch := s.deadlineCh
			s.deadlineTmr = time.AfterFunc(d, func() {
				s.deadlineMu.Lock()
				if s.deadlineCh == ch {
					close(s.deadlineCh)
					s.deadlineCh = make(chan struct{})
				}
				s.deadlineMu.Unlock()
			})
		}
	}
	return nil
}

func socksaddrFromNetAddr(addr net.Addr) (M.Socksaddr, error) {
	if addr == nil {
		return M.Socksaddr{}, errors.New("tsubasa: nil UDP address")
	}
	switch a := addr.(type) {
	case M.Socksaddr:
		return a, nil
	case *M.Socksaddr:
		if a == nil {
			return M.Socksaddr{}, errors.New("tsubasa: nil Socksaddr")
		}
		return *a, nil
	case *net.UDPAddr:
		if a == nil {
			return M.Socksaddr{}, errors.New("tsubasa: nil UDPAddr")
		}
		ap := a.AddrPort()
		return M.SocksaddrFrom(ap.Addr().Unmap(), ap.Port()), nil
	default:
		host, portStr, err := net.SplitHostPort(addr.String())
		if err != nil {
			return M.Socksaddr{}, err
		}
		p, err := strconv.Atoi(portStr)
		if err != nil || p < 0 || p > 65535 {
			return M.Socksaddr{}, errors.New("tsubasa: invalid UDP port")
		}
		if ip, perr := netip.ParseAddr(host); perr == nil {
			return M.SocksaddrFrom(ip.Unmap(), uint16(p)), nil
		}
		return M.ParseSocksaddrHostPort(host, uint16(p)), nil
	}
}

// encodeUDPAddrFrame 把 IP 或域名目标编码为不含长度前缀的地址帧，
// 供 UDP DATAGRAM 上行复用。
func encodeUDPAddrFrame(host string, port uint16) ([]byte, error) {
	if a, err := netip.ParseAddr(host); err == nil {
		return flowtls.EncodeAddressFrame(netip.AddrPortFrom(a.Unmap(), port))
	}
	return flowtls.EncodeDomainFrame(host, port)
}

var (
	_ net.PacketConn  = (*udpSession)(nil)
	_ N.NetPacketConn = (*udpSession)(nil)
)
