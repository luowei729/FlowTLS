package tsubasa

// 本文件实现基于 tsubasa 核心的服务端封装。
//
// 职责：
//   - 持有唯一的 *flowtls.Listener（共享 raw socket + 四元组分流 + 动态凭据管理）；
//   - 每条已鉴权的 *flowtls.Session 直接包装成一条 *tsubasa.Conn（0-RTT，无内层 TLS 握手）；
//   - 维护连接 → 凭据明文映射（CredentialOf），供 sing-box / V2bX 做按用户计费与限速。

import (
	"context"
	"net"
	"net/netip"
	"sync"

	"github.com/luowei729/flowtls"
)

// ServerOptions 是 tsubasa 服务端参数。
type ServerOptions struct {
	// FlowTLS 是底层监听参数（端口、凭据表、ISN 标记、空闲回收等）。
	FlowTLS flowtls.ServerConfig
	// Listener 是底层监听参数。
	Listener flowtls.ListenerOptions
	// SendBPS 是可选的服务端单连接最大发送速率（字节/秒）。
	// 0 表示不额外限速，完全由 cc.Estimator 自动探测路径带宽。
	SendBPS uint64
	// TailRepair 控制是否开启主动尾部 FEC 修复；nil 默认开启（true）。
	TailRepair *bool
	// OnStats 是每 2 秒一次的路径统计回调，可为 nil。
	OnStats func(PathStats)
}

// Server 是 flowtls + tsubasa 服务端。
type Server struct {
	opts     ServerOptions
	listener *flowtls.Listener
	acceptCh chan *Conn

	ctx       context.Context
	cancel    context.CancelFunc
	wg        sync.WaitGroup
	closeOnce sync.Once

	mu        sync.Mutex
	conns     map[*Conn]struct{}
	credOf    map[*Conn]string
	activeCnt connCounter
}

// NewServer 启动服务端（会申请 raw socket，只能在 Start(StartStateStart) 中调用）。
func NewServer(opts ServerOptions) (*Server, error) {
	ln, err := flowtls.NewListener(opts.FlowTLS, opts.Listener)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &Server{
		opts:     opts,
		listener: ln,
		acceptCh: make(chan *Conn, 64),
		ctx:      ctx,
		cancel:   cancel,
		conns:    make(map[*Conn]struct{}),
		credOf:   make(map[*Conn]string),
	}
	s.wg.Add(1)
	go s.acceptLoop()
	return s, nil
}

// Accept 阻塞等待一条已就绪的 tsubasa 连接。
func (s *Server) Accept(ctx context.Context) (*Conn, error) {
	select {
	case c := <-s.acceptCh:
		return c, nil
	case <-s.ctx.Done():
		return nil, flowtls.ErrSessionClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// CredentialOf 返回这条连接使用的凭据明文；未知连接返回空串。
// 仅用于上层按用户计费与限速，绝不写入日志。
func (s *Server) CredentialOf(conn *Conn) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.credOf[conn]
}

// Addr 返回监听地址。
func (s *Server) Addr() string { return s.listener.Addr().String() }

// SendMode 返回底层发送路径描述。
func (s *Server) SendMode() string { return s.listener.SendMode() }

// LocalIP 返回回包实际使用的源 IP。
func (s *Server) LocalIP() netip.Addr { return s.listener.LocalIP() }

// Credentials 返回当前凭据条数。
func (s *Server) Credentials() int { return s.listener.Credentials() }

// AddPasswords 运行期追加凭据（面板新增用户）。
func (s *Server) AddPasswords(passwords []string) error {
	return s.listener.AddPasswords(passwords)
}

// RemovePasswords 运行期删除凭据，并关闭使用它们的现有会话。
func (s *Server) RemovePasswords(passwords []string) error {
	return s.listener.RemovePasswords(passwords)
}

// TakeoverClientHello 供同端口 Masquerade 在内核完成三次握手后校验首条 ClientHello 并静默接管。
func (s *Server) TakeoverClientHello(client netip.AddrPort, record []byte) bool {
	return s.listener.TakeoverClientHello(client, record)
}

// MasqueradePacketConn 在 H3 模式下返回同端口未认证 UDP 流量的 net.PacketConn 分流口，
// 供上层 quic-go/http3 启动真实 HTTP/3 伪装站；tcptls 模式返回 nil。
func (s *Server) MasqueradePacketConn() net.PacketConn {
	return s.listener.MasqueradePacketConn()
}

// Close 停止服务并关闭所有连接。
func (s *Server) Close() error {
	var err error
	s.closeOnce.Do(func() {
		s.cancel()
		err = s.listener.Close()
	})
	s.wg.Wait()

	s.mu.Lock()
	conns := make([]*Conn, 0, len(s.conns))
	for c := range s.conns {
		conns = append(conns, c)
	}
	s.conns = make(map[*Conn]struct{})
	s.credOf = make(map[*Conn]string)
	s.mu.Unlock()

	for _, c := range conns {
		_ = c.Close()
	}
	return err
}

func (s *Server) acceptLoop() {
	defer s.wg.Done()
	for {
		sess, err := s.listener.Accept(s.ctx)
		if err != nil {
			return
		}
		s.wg.Add(1)
		go func(sess *flowtls.Session) {
			defer s.wg.Done()
			s.serveSession(sess)
		}(sess)
	}
}

func (s *Server) serveSession(sess *flowtls.Session) {
	tailRepair := true
	if s.opts.TailRepair != nil {
		tailRepair = *s.opts.TailRepair
	}

	s.activeCnt.Inc()
	defer s.activeCnt.Dec()

	wt := newWireTransport(wireTransportOptions{
		Client:     false,
		Session:    sess,
		SendBPS:    s.opts.SendBPS,
		TailRepair: tailRepair,
		OnStats:    s.opts.OnStats,
		ConnsFn:    s.activeCnt.Get,
	})
	conn := newConn(wt, false)

	s.mu.Lock()
	s.conns[conn] = struct{}{}
	if cp := sess.CredentialPassword(); cp != "" {
		s.credOf[conn] = cp
	}
	s.mu.Unlock()

	select {
	case s.acceptCh <- conn:
	case <-s.ctx.Done():
		_ = conn.Close()
	}

	// 等连接结束或服务端退出，然后清理引用。
	select {
	case <-conn.Done():
	case <-s.ctx.Done():
		_ = conn.Close()
	}

	s.mu.Lock()
	delete(s.conns, conn)
	delete(s.credOf, conn)
	s.mu.Unlock()
}
