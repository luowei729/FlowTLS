package tsubasa

// 本文件封装对外暴露的 Conn 与 StreamConn。
//
// 设计目标：
//   1. Conn 承载单条 FlowTLS 会话上的所有并发 TCP 流与 UDP 数据报；
//   2. StreamConn 把 tsubasa 的 *stream.Stream 适配为完整的 net.Conn
//      （附带 CloseWrite / CloseRead / Addr），直接对接 sing-box router 与 V2bX；
//   3. UDP 数据报经由一条约定地址（udpMuxStreamAddr）的专用流承载，
//      上层（sing-box / V2bX）仍使用熟悉的 ReceiveDatagram / SendDatagram，
//      同时自动享受 tsubasa 的统一拥塞控制与尾部 FEC 修复保护。

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/luowei729/flowtls"
	rstream "github.com/luowei729/flowtls/tsubasa/internal/stream"
)

// udpMuxStreamAddr 是承载所有 UDP 数据报的专用控制流地址。
//
// 普通代理流的地址格式为 "host:port"（必定含冒号），因此本保留名不会与任何
// 合法目标地址冲突。
const udpMuxStreamAddr = "__flowtls_udp__"

// ErrDatagramTooLarge 透出底层 stream 层的单包超长错误，供上层区分「超 MTU 静默丢弃」与「连接已关闭」。
var ErrDatagramTooLarge = rstream.ErrDatagramTooLarge

// safeDatagramBudget 是扣除 wireHeaderLen、wireReportLen 与 stream 层 datagramOverhead(64B)
// 后的最保守单包数据报上限（1200 - 11 - 36 - 64 = 1089B）。
// 按此阈值做 UDP 分片，可保证即使发送瞬间恰好捎带 36B 路径报告，也不会在 fillDatagrams 中被丢弃。
const safeDatagramBudget = innerMTUBudget - wireHeaderLen - wireReportLen - 64

// Conn 是一条基于 tsubasa 核心的多路复用隧道连接。
type Conn struct {
	wt     *wireTransport
	client bool

	ctx       context.Context
	cancel    context.CancelFunc
	closeOnce sync.Once

	// acceptCh 存放非 UDP 控制流的普通代理流，由 acceptRouter 统一分发。
	acceptCh chan *StreamConn

	// dgRecvCh 存放从 UDP 专用流收到的所有数据报，供 ReceiveDatagram 消费。
	dgRecvCh chan []byte

	// udpMu 保护客户端/服务端侧的 UDP 专用流引用。
	udpMu     sync.Mutex
	udpStream *rstream.Stream
	// udpPktSeq 为需要透明分片的 UDP 报文生成单调递增的非零 packetID。
	udpPktSeq atomic.Uint32
}

func newConn(wt *wireTransport, client bool) *Conn {
	ctx, cancel := context.WithCancel(context.Background())
	c := &Conn{
		wt:       wt,
		client:   client,
		ctx:      ctx,
		cancel:   cancel,
		acceptCh: make(chan *StreamConn, 64),
		dgRecvCh: make(chan []byte, 256),
	}
	go c.watchDone()
	go c.acceptRouter()
	return c
}

// watchDone 在底层 stream.Conn 结束时同步取消 Conn.ctx。
func (c *Conn) watchDone() {
	select {
	case <-c.wt.sc.Done():
		c.cancel()
	case <-c.ctx.Done():
	}
}

// acceptRouter 接收对端打开的所有流：
//   - 若地址为 udpMuxStreamAddr，接管为 UDP 数据报专用流并启动读协程；
//   - 其余均视为普通 TCP 代理流，投递给 AcceptStream。
func (c *Conn) acceptRouter() {
	for {
		str, err := c.wt.sc.Accept(c.ctx)
		if err != nil {
			return
		}
		if str.Addr() == udpMuxStreamAddr {
			c.attachUDPStream(str)
			continue
		}
		sc := &StreamConn{
			stream: str,
			local:  c.wt.LocalAddr(),
			remote: streamRemoteAddr(str.Addr()),
		}
		select {
		case c.acceptCh <- sc:
		case <-c.ctx.Done():
			_ = sc.Close()
			return
		}
	}
}

// attachUDPStream 绑定 UDP 专用流并启动单协程读循环。
func (c *Conn) attachUDPStream(str *rstream.Stream) {
	c.udpMu.Lock()
	if c.udpStream == nil {
		c.udpStream = str
	}
	c.udpMu.Unlock()

	go func() {
		for {
			pkt, err := str.ReadDatagram()
			if err != nil {
				return
			}
			select {
			case c.dgRecvCh <- pkt:
			case <-c.ctx.Done():
				return
			default:
				// 队列满时按 UDP 语义丢弃，绝不阻塞整条连接。
			}
		}
	}()
}

// ensureUDPStream 获取（或懒创建）客户端侧的 UDP 专用流。
func (c *Conn) ensureUDPStream() (*rstream.Stream, error) {
	c.udpMu.Lock()
	if c.udpStream != nil {
		str := c.udpStream
		c.udpMu.Unlock()
		return str, nil
	}
	if !c.client {
		c.udpMu.Unlock()
		return nil, errors.New("tsubasa: 服务端尚未收到客户端的 UDP 专用流")
	}
	str, err := c.wt.sc.Open(udpMuxStreamAddr)
	if err != nil {
		c.udpMu.Unlock()
		return nil, err
	}
	c.udpStream = str
	c.udpMu.Unlock()

	// 客户端也需要收服务端回来的 UDP 数据报，立即启动读协程。
	go func() {
		for {
			pkt, rerr := str.ReadDatagram()
			if rerr != nil {
				return
			}
			select {
			case c.dgRecvCh <- pkt:
			case <-c.ctx.Done():
				return
			default:
			}
		}
	}()
	return str, nil
}

// OpenStream 打开一条到目标地址 addr（"host:port"）的可靠有序流。
func (c *Conn) OpenStream(addr string) (*StreamConn, error) {
	str, err := c.wt.sc.Open(addr)
	if err != nil {
		return nil, err
	}
	return &StreamConn{
		stream: str,
		local:  c.wt.LocalAddr(),
		remote: streamRemoteAddr(addr),
	}, nil
}

// AcceptStream 阻塞等待对端打开的一条代理流。
func (c *Conn) AcceptStream(ctx context.Context) (*StreamConn, error) {
	select {
	case s := <-c.acceptCh:
		return s, nil
	case <-c.ctx.Done():
		return nil, rstream.ErrClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// SendDatagram 发送一条 UDP 数据报载荷（由外层负责 UDP 帧编解码）。
func (c *Conn) SendDatagram(p []byte) error {
	str, err := c.ensureUDPStream()
	if err != nil {
		return err
	}
	return str.SendDatagram(p)
}

// ReceiveDatagram 阻塞等待一条收到的 UDP 数据报载荷。
func (c *Conn) ReceiveDatagram(ctx context.Context) ([]byte, error) {
	select {
	case pkt := <-c.dgRecvCh:
		return pkt, nil
	case <-c.ctx.Done():
		return nil, rstream.ErrClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// MaxDatagram 返回当前单条 UDP 数据报载荷的最大字节数。
func (c *Conn) MaxDatagram() int {
	return c.wt.sc.MaxDatagram()
}

// SafeMaxDatagram 返回最保守的单条 UDP 数据报上限（始终预留 36B 路径报告空间）。
// 分片编码必须使用此值，避免入队时无报告、打包瞬间有报告导致分片被静默丢弃。
func (c *Conn) SafeMaxDatagram() int {
	maxD := c.wt.sc.MaxDatagram()
	if maxD <= 0 || maxD > safeDatagramBudget {
		return safeDatagramBudget
	}
	return maxD
}

// SendUDP 将一条完整 UDP 报文（地址帧 + 载荷）按 SafeMaxDatagram 透明分片并逐片发出。
//   - 小包单片直发，零分片开销；
//   - 1200B QUIC / 1472B 游戏大包自动拆为 2 片发出，接收端经 UDPDefragger 重组；
//   - 若总片数超出 UDPMaxFrags 返回 ErrDatagramTooLarge（上层可按 UDP 语义忽略而不杀会话）；
//   - 若底层连接已关闭则返回底层关闭错误。
func (c *Conn) SendUDP(session uint32, addrFrame, payload []byte) error {
	pktID := uint16(c.udpPktSeq.Add(1))
	if pktID == 0 {
		pktID = uint16(c.udpPktSeq.Add(1))
	}
	frags, ok := flowtls.EncodeUDPFragments(session, pktID, addrFrame, payload, c.SafeMaxDatagram())
	if !ok {
		return ErrDatagramTooLarge
	}
	for _, frag := range frags {
		if err := c.SendDatagram(frag); err != nil {
			return err
		}
	}
	return nil
}

// Context 返回随连接关闭而取消的上下文。
func (c *Conn) Context() context.Context { return c.ctx }

// Done 返回连接关闭时关闭的通道。
func (c *Conn) Done() <-chan struct{} { return c.ctx.Done() }

// LocalAddr 返回本端地址。
func (c *Conn) LocalAddr() net.Addr { return c.wt.LocalAddr() }

// RemoteAddr 返回对端地址。
func (c *Conn) RemoteAddr() net.Addr { return c.wt.RemoteAddr() }

// Close 关闭整条连接及底层伪 TCP 会话。
func (c *Conn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		c.cancel()
		err = c.wt.Close()
	})
	return err
}

// StreamConn 把 *rstream.Stream 包装成标准 net.Conn，并支持半关闭。
type StreamConn struct {
	stream      *rstream.Stream
	local       net.Addr
	remote      net.Addr
	writeClosed atomic.Bool
}

// Addr 返回对端打开本流时携带的目标地址（"host:port"）。
func (s *StreamConn) Addr() string { return s.stream.Addr() }

func (s *StreamConn) Read(p []byte) (int, error)  { return s.stream.Read(p) }
func (s *StreamConn) Write(p []byte) (int, error) { return s.stream.Write(p) }

// CloseWrite 只关闭写方向（发 FIN），保留读方向继续接收对端未发完的数据。
func (s *StreamConn) CloseWrite() error {
	s.writeClosed.Store(true)
	return s.stream.CloseWrite()
}

// CloseRead 关闭读方向。
//
// 注意：tsubasa/internal/stream 的 Reset() 会同时中止读写两个方向，
// 因此绝不能在这里调 Reset()——否则 HTTP 请求等半关闭场景（客户端发完请求
// CloseWrite，服务端读到 EOF 后调 CloseRead）会把正在回传的下行响应掐断。
// 仅当写方向也已关闭时才整体 Close()；否则由后续的 Close() 统一回收。
func (s *StreamConn) CloseRead() error {
	if s.writeClosed.Load() {
		return s.stream.Close()
	}
	return nil
}

// Close 关闭双向流。
func (s *StreamConn) Close() error {
	s.writeClosed.Store(true)
	return s.stream.Close()
}

func (s *StreamConn) LocalAddr() net.Addr                { return s.local }
func (s *StreamConn) RemoteAddr() net.Addr               { return s.remote }
func (s *StreamConn) SetDeadline(t time.Time) error      { return s.stream.SetDeadline(t) }
func (s *StreamConn) SetReadDeadline(t time.Time) error  { return s.stream.SetReadDeadline(t) }
func (s *StreamConn) SetWriteDeadline(t time.Time) error { return s.stream.SetWriteDeadline(t) }

type streamRemoteAddr string

func (a streamRemoteAddr) Network() string { return "tcp" }
func (a streamRemoteAddr) String() string  { return string(a) }

var (
	_ net.Conn                        = (*StreamConn)(nil)
	_ interface{ CloseWrite() error } = (*StreamConn)(nil)
	_ interface{ CloseRead() error }  = (*StreamConn)(nil)
)
