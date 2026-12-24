package tsubasa

// 本文件实现基于 tsubasa 核心的客户端封装。
//
// 与原 QUIC 客户端的根本区别：
//   - flowtls.Dial 完成伪 TCP 三次握手后，直接启用 tsubasa stream 核心（0-RTT），
//     不再执行内层 QUIC TLS 1.3 握手、不再需要带宽协商流；
//   - 目标地址直接随 stream.Conn.Open(addr) 发出，不再需要额外写入地址帧。

import (
	"context"
	"fmt"
	mrand "math/rand/v2"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/luowei729/flowtls"
)

// ClientOptions 是 tsubasa 客户端参数。
type ClientOptions struct {
	// FlowTLS 是底层伪造 TCP 参数。
	FlowTLS flowtls.ClientConfig
	// DialTimeout 限制伪造 TCP 握手的总时长（默认 15s）。
	DialTimeout time.Duration
	// SendBPS 是可选的本端最大发送速率（字节/秒）。
	// 0 表示不额外限速，完全由 cc.Estimator 自动探测路径带宽。
	SendBPS uint64
	// TailRepair 控制是否开启主动尾部 FEC 修复；nil 默认开启（true）。
	TailRepair *bool
	// OnStats 是每 2 秒一次的路径统计回调，可为 nil。
	OnStats func(PathStats)
}

// Client 是一条已建立的 flowtls + tsubasa 客户端通道。
type Client struct {
	session *flowtls.Session
	conn    *Conn

	// udpNext 是 UDP 会话 ID 分配器（随机起点，避免跨实例固定模式）。
	udpNext atomic.Uint32
	// udpRoutes 保存下行路由表：sessionID → *udpSession。
	udpRoutes sync.Map
	// udpDefrag 重组服务端下发的分片 UDP 数据报（单包零锁直通）。
	udpDefrag *flowtls.UDPDefragger
	// dispatcherOnce 保证下行 UDP 分发协程只启动一次。
	dispatcherOnce sync.Once
}

// NewClient 建立伪 TCP 通道并立即就绪 tsubasa 流引擎（0-RTT 内层建连）。
func NewClient(ctx context.Context, opts ClientOptions) (*Client, error) {
	timeout := opts.DialTimeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	session, err := flowtls.Dial(dialCtx, opts.FlowTLS)
	if err != nil {
		return nil, fmt.Errorf("flowtls 握手失败: %w", err)
	}

	tailRepair := true
	if opts.TailRepair != nil {
		tailRepair = *opts.TailRepair
	}

	wt := newWireTransport(wireTransportOptions{
		Client:     true,
		Session:    session,
		SendBPS:    opts.SendBPS,
		TailRepair: tailRepair,
		OnStats:    opts.OnStats,
	})
	conn := newConn(wt, true)

	c := &Client{
		session:   session,
		conn:      conn,
		udpDefrag: flowtls.NewUDPDefragger(),
	}
	c.udpNext.Store(mrand.Uint32())
	return c, nil
}

// Close 关闭通道并释放底层伪 TCP 会话。
func (c *Client) Close() error {
	if c.conn != nil {
		return c.conn.Close()
	}
	if c.session != nil {
		return c.session.Close()
	}
	return nil
}

// Done 返回连接关闭时关闭的通道。
func (c *Client) Done() <-chan struct{} { return c.conn.Done() }

// Err 返回连接关闭的原因。
func (c *Client) Err() error { return context.Cause(c.conn.Context()) }

// SendMode 返回传输层发送路径描述，供上层记建连日志。
func (c *Client) SendMode() string { return c.session.SendMode() }

// LocalAddr 返回本端地址。
func (c *Client) LocalAddr() net.Addr { return c.session.LocalAddr() }

// RemoteAddr 返回对端地址。
func (c *Client) RemoteAddr() net.Addr { return c.session.RemoteAddr() }

// DialConn 打开一条新流并连到 target:port。
//
// target 可以是 IP 或域名：原样随流打开帧传给服务端，由服务端做远端解析，
// 避免客户端 DNS 泄漏并可命中服务端路由规则。
func (c *Client) DialConn(ctx context.Context, target string, port uint16) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	addr := net.JoinHostPort(target, strconv.Itoa(int(port)))
	sc, err := c.conn.OpenStream(addr)
	if err != nil {
		return nil, fmt.Errorf("打开 tsubasa 流失败: %w", err)
	}
	return sc, nil
}
