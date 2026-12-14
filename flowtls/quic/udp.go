package quic

// 本文件是 UDP 中继在 Go 侧的适配，对应 Rust 的两块代码：
//
//   - legacy-rust:src/proxy/socks5.rs 的 `relay` / `UdpPeer`：
//     反向索引 `(peer, target) -> session`，同一个目标不必重复建会话；
//   - legacy-rust:src/client.rs 的 `ProxyClient.udp_routes` / `udp_next`：
//     session id 分配 + 下行按 session 路由。
//
// Rust 客户端自己就是 SOCKS5 服务端，所以它直接持有本地 UDP socket；
// Go 侧本地 socket 由 sing-box 提供，因此这里只负责「session 编号 + 路由」，
// 对外暴露 net.PacketConn 语义。**业务语义完全照搬**：
//   - 上行每包都带目标地址（服务端因此完全无状态）；
//   - 每个不同目标一条独立 session；
//   - 队列满即丢，绝不阻塞分发协程。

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

	quicgo "github.com/sagernet/quic-go"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/pipe"

	"github.com/luowei729/flowtls"
)

// udpSessionIdle 是客户端 UDP 会话的空闲回收时间。
//
// Rust `proxy/socks5.rs` 每 30 秒扫一次、空闲 `timeout_secs.max(10)` 回收；
// 客户端侧取 60 秒下限，避免 DNS 这类低频会话刚建就被回收。
const udpSessionIdle = 60 * time.Second

// udpRxQueueDepth 是下行合并队列深度（与旧实现同量级，够吸收突发）。
const udpRxQueueDepth = 256

// udpPacket 是合并下行队列里的一帧。
type udpPacket struct {
	// dest 是该下行包所属会话的目标地址。
	//
	// **必须存 Socksaddr 而不是 net.UDPAddr**：域名目标（如 DNS-over-UDP）
	// 需要原样回传给 sing-box 的 ReadPacket，转成 UDPAddr 会丢掉 Fqdn，
	// 后续回包写回时就会变成非法地址（WritePacket/WriteTo 直接失败）。
	dest M.Socksaddr
	data []byte
}

// udpSession 是「本地 relay + 目标地址」映射出来的一条会话。
type udpSession struct {
	id uint32
	// dest 是该会话的目标地址（保留域名，作为下行源地址回传）。
	dest M.Socksaddr
	// targetFrame 是目标地址帧（不含长度前缀），每个上行包都要带。
	targetFrame []byte
	// sink 是本会话所属 udpConn 的合并下行队列。
	sink chan udpPacket
	// lastUsed 是最近一次收发包的 UnixNano，供空闲回收使用。
	lastUsed atomic.Int64

	ctx    context.Context
	cancel context.CancelCauseFunc
}

// udpConn 实现 net.PacketConn，对应一次 UDP 中继。
//
// 内部按目标地址维护多条 udpSession（对齐 Rust `(peer, target) -> session`），
// 但对外仍是单一 PacketConn：下行各会话的包合并进 rx，
// ReadFrom 带回各自的目标地址。
type udpConn struct {
	client *Client

	// defaultFrame / defaultTarget 来自 ListenPacket 的初始目标，
	// 供 addr 为 nil 的 WriteTo/WritePacket 使用。
	defaultFrame  []byte
	defaultTarget M.Socksaddr

	mu       sync.Mutex
	sessions map[string]*udpSession // key = 目标地址帧
	rx       chan udpPacket

	ctx          context.Context
	cancel       context.CancelCauseFunc
	readDeadline pipe.Deadline

	closed atomic.Bool
}

// 同时钉住标准库 PacketConn 与 sing-box 的 NetPacketConn：
//
// 少了 ReadPacket/WritePacket 时，sing-box 的 bufio.NewPacketConn 会退化成
// ExtendedPacketConn，把 M.Socksaddr 转成 *net.UDPAddr（域名 Fqdn 丢失），
// 于是域名 UDP 目标必然报「地址帧格式错误」，一个包就关掉整条 UDP 中继。
var (
	_ net.PacketConn  = (*udpConn)(nil)
	_ N.NetPacketConn = (*udpConn)(nil)
)

// ListenPacket 建立一条 UDP 中继，返回可直接当 net.PacketConn 使用的对象。
//
// 与 hysteria2 的差异：hy2 的 ListenPacket 是「一个会话一个固定目标」，
// 本协议上行**每包都带目标地址**，所以这里的目标只是默认值——
// 之后每次 WriteTo 都可以指定不同目标，**每个不同目标自动分配一条独立会话**。
func (c *Client) ListenPacket(ctx context.Context, target string, port uint16) (net.PacketConn, error) {
	if c.conn == nil {
		return nil, ErrNoSession
	}
	// 目标统一解析成 Socksaddr：保留域名（不本地解析），
	// 这样上行地址帧与下行回包地址都能原样带回域名。
	dest := M.ParseSocksaddrHostPort(target, port).Unwrap()
	if !dest.IsValid() {
		return nil, flowtls.ErrBadAddress
	}
	frame, err := encodeSocksaddrFrame(dest)
	if err != nil {
		return nil, err
	}
	// 父 ctx 取 QUIC 连接：连接断了所有会话自动作废，不需要额外通知。
	parentCtx, parentCancel := context.WithCancelCause(c.conn.Context())
	u := &udpConn{
		client:        c,
		defaultFrame:  frame,
		defaultTarget: dest,
		sessions:      make(map[string]*udpSession),
		rx:            make(chan udpPacket, udpRxQueueDepth),
		ctx:           parentCtx,
		cancel:        parentCancel,
		// 必须调用 pipe.MakeDeadline() 初始化内部 cancel 通道：
		// 零值 Deadline 的 cancel 为 nil，SetReadDeadline 触发超时时会 close(nil) panic。
		readDeadline: pipe.MakeDeadline(),
	}

	// 第一次用到 UDP 时才启动分发协程与回收协程：纯 TCP 用户不付这个成本。
	c.dispatcherOnce.Do(func() { go c.dispatchDatagrams() })
	go u.reapLoop()

	return u, nil
}

// encodeSocksaddrFrame 生成不含长度前缀的地址帧（UDP 上行用它）。
//
// 域名的场景不能先解析成 IP：FlowTLS 的设计是「域名原样传给服务端解析」，
// 客户端本地解析会泄漏 DNS 并破坏该语义。
func encodeSocksaddrFrame(dest M.Socksaddr) ([]byte, error) {
	dest = dest.Unwrap()
	if dest.IsIP() {
		return flowtls.EncodeAddressFrame(netip.AddrPortFrom(dest.Addr, dest.Port))
	}
	if dest.Fqdn == "" {
		return nil, flowtls.ErrBadAddress
	}
	return flowtls.EncodeDomainFrame(dest.Fqdn, dest.Port)
}

// sessionFor 取得（必要时创建）某个目标对应的会话。
func (u *udpConn) sessionFor(frame []byte, dest M.Socksaddr) *udpSession {
	key := string(frame)

	u.mu.Lock()
	if s, ok := u.sessions[key]; ok {
		s.lastUsed.Store(time.Now().UnixNano())
		u.mu.Unlock()
		return s
	}
	if u.closed.Load() {
		u.mu.Unlock()
		return nil
	}
	id := u.client.udpNext.Add(1) - 1
	// 会话 ctx 挂在 udpConn 的 ctx 下：中继关闭时所有会话一起作废。
	sessCtx, sessCancel := context.WithCancelCause(u.ctx)
	s := &udpSession{
		id:          id,
		dest:        dest,
		targetFrame: frame,
		sink:        u.rx,
		ctx:         sessCtx,
		cancel:      sessCancel,
	}
	s.lastUsed.Store(time.Now().UnixNano())
	u.sessions[key] = s
	u.mu.Unlock()

	u.client.udpRoutes.Store(id, s)
	return s
}

// dropSession 注销一条会话（下发路由 + ctx）。
func (u *udpConn) dropSession(key string) {
	u.mu.Lock()
	s, ok := u.sessions[key]
	delete(u.sessions, key)
	u.mu.Unlock()
	if !ok {
		return
	}
	u.client.udpRoutes.Delete(s.id)
	s.cancel(net.ErrClosed)
}

// reapLoop 定期回收空闲会话（对齐 Rust 每 30 秒扫描一次的做法）。
//
// 必须有：一个 UDP 中继可能先后访问成百上千个目标（DNS、QUIC、P2P），
// 不回收会让客户端路由表无限增长，服务端也会为每个会话常驻一个 UDP socket。
func (u *udpConn) reapLoop() {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-u.ctx.Done():
			return
		case <-ticker.C:
		}
		deadline := time.Now().Add(-udpSessionIdle).UnixNano()
		var stale []string
		u.mu.Lock()
		for key, s := range u.sessions {
			if s.lastUsed.Load() < deadline {
				stale = append(stale, key)
			}
		}
		u.mu.Unlock()
		for _, key := range stale {
			u.dropSession(key)
		}
	}
}

// dispatchDatagrams 把 conn 收到的 DATAGRAM 按 session 分发到各自中继。
//
// 单独一个协程而不是让每个 udpConn 自己去 ReceiveDatagram：
// quic-go 的 ReceiveDatagram 是**单消费者**语义，多个协程同时读会互相抢包。
func (c *Client) dispatchDatagrams() {
	for {
		data, err := c.conn.ReceiveDatagram(c.conn.Context())
		if err != nil {
			// 连接关闭：取消所有会话。
			// 不 close 通道——写方可能在 select 里等，关通道会 panic。
			c.udpRoutes.Range(func(_, v any) bool {
				v.(*udpSession).cancel(net.ErrClosed)
				return true
			})
			return
		}
		session, payload, ok := flowtls.ParseServerDatagram(data)
		if !ok {
			continue
		}
		v, loaded := c.udpRoutes.Load(session)
		if !loaded {
			// 会话已关闭或从未存在：丢弃（UDP 语义，不报错）
			continue
		}
		s := v.(*udpSession)
		// 拷贝：data 由 quic-go 复用，下一轮会被覆盖
		buf := make([]byte, len(payload))
		copy(buf, payload)
		s.lastUsed.Store(time.Now().UnixNano())
		select {
		case s.sink <- udpPacket{dest: s.dest, data: buf}:
		case <-s.ctx.Done():
			// 会话已关：丢弃（UDP 语义）
		default:
			// 队列满：丢弃（UDP 不重传，绝不阻塞分发协程，
			// 否则一条慢会话会拖死所有会话）
		}
	}
}

// socksaddrToNetAddr 把 Socksaddr 转成 net.Addr。
//
// IP 目标返回 *net.UDPAddr（兼容期望 UDPAddr 的调用方），
// 域名目标返回 Socksaddr 本身（实现 net.Addr，String() 为 host:port），
// 不能返回 UDPAddr —— 那会把 Fqdn 丢掉。
func socksaddrToNetAddr(dest M.Socksaddr) net.Addr {
	dest = dest.Unwrap()
	if dest.IsIP() {
		return dest.UDPAddr()
	}
	return dest
}

// ReadFrom 实现 net.PacketConn。
func (u *udpConn) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case pkt := <-u.rx:
		n := copy(p, pkt.data)
		return n, socksaddrToNetAddr(pkt.dest), nil
	case <-u.ctx.Done():
		return 0, nil, net.ErrClosed
	case <-u.readDeadline.Wait():
		return 0, nil, os.ErrDeadlineExceeded
	}
}

// ReadPacket 实现 sing-box 的 N.PacketReader。
//
// 用 Socksaddr 直接返回目标地址，保留域名（见 udpPacket.dest 的说明）。
func (u *udpConn) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	select {
	case pkt := <-u.rx:
		if _, err := buffer.Write(pkt.data); err != nil {
			return M.Socksaddr{}, err
		}
		return pkt.dest, nil
	case <-u.ctx.Done():
		return M.Socksaddr{}, net.ErrClosed
	case <-u.readDeadline.Wait():
		return M.Socksaddr{}, os.ErrDeadlineExceeded
	}
}

// SetDeadline / SetReadDeadline 必须真正生效：上层靠它实现 UDP 空闲超时。
func (u *udpConn) SetDeadline(t time.Time) error {
	u.readDeadline.Set(t)
	return nil
}

func (u *udpConn) SetReadDeadline(t time.Time) error {
	u.readDeadline.Set(t)
	return nil
}

func (u *udpConn) SetWriteDeadline(t time.Time) error { return nil }

// LocalAddr 返回本端地址（伪造 TCP 的源地址）。
func (u *udpConn) LocalAddr() net.Addr {
	if u.client.session != nil {
		return u.client.session.LocalAddr()
	}
	return nil
}

// WritePacket 实现 sing-box 的 N.PacketWriter。
//
// 这是 sing-box 路由层实际调用的入口：它携带 M.Socksaddr，域名目标
// 不会被转成 *net.UDPAddr（否则 Fqdn 丢失，必然失败）。
func (u *udpConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	// 所有权归写方：与 sing-box 其它 PacketWriter 一致，无论成功失败都释放缓冲。
	defer buffer.Release()
	if u.closed.Load() {
		return net.ErrClosed
	}
	dest := destination.Unwrap()
	if !dest.IsValid() {
		dest = u.defaultTarget
	}
	frame, err := encodeSocksaddrFrame(dest)
	if err != nil {
		return err
	}
	return u.write(frame, dest, buffer.Bytes())
}

// WriteTo 发送一个 UDP 数据报。
//
// addr 允许为 nil（沿用 ListenPacket 时给的目标），也允许指定不同目标：
// **每个不同目标对应一条独立会话**——服务端按 session id 只建一次出站
// socket，目标只在建会话时读一次。
func (u *udpConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if u.closed.Load() {
		return 0, net.ErrClosed
	}
	dest := u.defaultTarget
	if addr != nil {
		d, ok := addrToTarget(addr)
		if !ok {
			// **不能静默回退到默认目标**：那会把包发到错误的地方，
			// 这类串流在代理场景下极难排查。
			return 0, errors.New("flowtls: 不支持的 UDP 地址类型")
		}
		dest = d
	}
	frame, err := encodeSocksaddrFrame(dest)
	if err != nil {
		return 0, err
	}
	if err := u.write(frame, dest, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

// write 是 WriteTo / WritePacket 的共同发送路径。
//
// 超 MTU 时**返回 nil（丢弃该包）**：UDP 语义是不重传、不分片，
// 但绝不能返回错误——sing-box 的 bufio.CopyPacket 只把 unix.EMSGSIZE
// 当可忽略，其它错误会关闭整条 UDP 会话，变成「一个过大的包杀掉全部 UDP」。
func (u *udpConn) write(frame []byte, dest M.Socksaddr, payload []byte) error {
	s := u.sessionFor(frame, dest)
	if s == nil {
		return net.ErrClosed
	}
	// 每包带 session + 地址帧
	pkt := flowtls.EncodeClientDatagram(nil, s.id, frame, payload)
	if err := u.client.conn.SendDatagram(pkt); err != nil {
		var tooLarge *quicgo.DatagramTooLargeError
		if errors.As(err, &tooLarge) {
			// 超 MTU：按 UDP 语义直接丢弃，不杀会话。
			return nil
		}
		return err
	}
	return nil
}

// Close 关闭中继。
func (u *udpConn) Close() error {
	if u.closed.Swap(true) {
		return nil
	}
	// 先注销所有会话的路由（后续下行包直接丢），再取消 ctx
	// （唤醒阻塞中的 ReadFrom，并让 reapLoop 退出）。
	u.mu.Lock()
	sessions := make([]*udpSession, 0, len(u.sessions))
	for _, s := range u.sessions {
		sessions = append(sessions, s)
	}
	u.sessions = make(map[string]*udpSession)
	u.mu.Unlock()
	for _, s := range sessions {
		u.client.udpRoutes.Delete(s.id)
	}
	u.cancel(net.ErrClosed)
	return nil
}

// addrToTarget 从 net.Addr 提取目标 Socksaddr（IP 或域名）。
//
// 与旧的 addrPortOf 不同，这里**保留域名**：sing-box 的
// ExtendedPacketConn 等上层可能把域名包装成字符串地址（host:port），
// 只解析 netip.AddrPort 会丢掉它。
func addrToTarget(addr net.Addr) (M.Socksaddr, bool) {
	switch a := addr.(type) {
	case M.Socksaddr:
		a = a.Unwrap()
		return a, a.IsValid()
	case *net.UDPAddr:
		if a == nil {
			return M.Socksaddr{}, false
		}
		if a.Port < 0 || a.Port > 65535 {
			return M.Socksaddr{}, false
		}
		ap := a.AddrPort()
		if !ap.Addr().IsValid() {
			return M.Socksaddr{}, false
		}
		return M.SocksaddrFrom(ap.Addr().Unmap(), uint16(a.Port)), true
	case *net.TCPAddr:
		if a == nil {
			return M.Socksaddr{}, false
		}
		if a.Port < 0 || a.Port > 65535 {
			return M.Socksaddr{}, false
		}
		ap := a.AddrPort()
		if !ap.Addr().IsValid() {
			return M.Socksaddr{}, false
		}
		return M.SocksaddrFrom(ap.Addr().Unmap(), uint16(a.Port)), true
	}
	if addr == nil {
		return M.Socksaddr{}, false
	}
	host, portStr, err := net.SplitHostPort(addr.String())
	if err != nil {
		return M.Socksaddr{}, false
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		return M.Socksaddr{}, false
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return M.SocksaddrFrom(ip.Unmap(), uint16(port)), true
	}
	if host == "" {
		return M.Socksaddr{}, false
	}
	return M.Socksaddr{Fqdn: host, Port: uint16(port)}, true
}
