package quic

// 客户端 UDP 中继的回归测试（2026-12-15）：
//   - 域名目标必须经 NetPacketConn 完整保留，不能被转成 UDPAddr 丢掉 Fqdn
//   - 超过 MTU 的 UDP 包按 UDP 语义丢弃，不能返回错误让 sing-box 关掉整个会话

import (
	"context"
	"crypto/tls"
	"net"
	"testing"
	"time"

	quicgo "github.com/sagernet/quic-go"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/luowei729/flowtls"
)

// TestUDPConnImplementsNetPacketConn 钉住 udpConn 满足 sing-box 的 NetPacketConn。
//
// 不满足时 bufio.NewPacketConn 会退化成 ExtendedPacketConn，
// 把 Socksaddr 转成 *net.UDPAddr（域名丢失），域名 UDP 目标必然失败。
func TestUDPConnImplementsNetPacketConn(t *testing.T) {
	var pc net.PacketConn = (*udpConn)(nil)
	if _, ok := pc.(N.NetPacketConn); !ok {
		t.Fatal("udpConn 必须实现 N.NetPacketConn（ReadPacket/WritePacket）以保留域名目标")
	}
}

// TestUDPConnDomainTargetRoundTrip 钉住域名目标的 WritePacket/ReadPacket 往返
// 不丢失域名，且超 MTU 包被静默丢弃而不返回错误。
func TestUDPConnDomainTargetRoundTrip(t *testing.T) {
	server, client := newDatagramPair(t)
	defer server.conn.CloseWithError(0, "")
	defer client.conn.CloseWithError(0, "")

	c := &Client{conn: client.conn}
	pc, err := c.ListenPacket(context.Background(), "dns.example.com", 53)
	if err != nil {
		t.Fatalf("ListenPacket 失败: %v", err)
	}
	defer pc.Close()

	// 模拟 sing-box 路由层拿到的是 NetPacketConn 快速路径
	wrapped, ok := bufio.NewPacketConn(pc).(N.NetPacketConn)
	if !ok {
		t.Fatal("bufio.NewPacketConn 未走 NetPacketConn 路径（域名会被丢弃）")
	}

	// ---- 1) WritePacket 携带域名目标 ----
	b := buf.NewPacket()
	if _, err := b.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	dest := M.ParseSocksaddrHostPort("dns.example.com", 53)
	if err := wrapped.WritePacket(b, dest); err != nil {
		t.Fatalf("域名目标 WritePacket 不应失败: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	data, err := server.conn.ReceiveDatagram(ctx)
	if err != nil {
		t.Fatalf("服务端未收到 DATAGRAM: %v", err)
	}
	_, targetFrame, payload, ok := flowtls.ParseClientDatagram(data)
	if !ok {
		t.Fatal("服务端无法解析客户端 DATAGRAM")
	}
	host, port, err := flowtls.DecodeAddressFrame(targetFrame)
	if err != nil {
		t.Fatalf("目标地址帧解析失败: %v", err)
	}
	if host != "dns.example.com" || port != 53 {
		t.Fatalf("域名目标丢失：得到 %s:%d", host, port)
	}
	if string(payload) != "hello" {
		t.Fatalf("载荷不符：得到 %q", payload)
	}

	// ---- 2) 超 MTU：按 UDP 语义丢弃，必须返回 nil（不能杀会话）----
	big := buf.NewPacket()
	if _, err := big.Write(make([]byte, 2000)); err != nil {
		t.Fatal(err)
	}
	if err := wrapped.WritePacket(big, dest); err != nil {
		t.Fatalf("超 MTU 的 UDP 包应静默丢弃而不是返回错误（否则 sing-box 关闭整条会话）: %v", err)
	}

	// ---- 3) ReadPacket 返回目标域名 ----
	u := pc.(*udpConn)
	u.rx <- udpPacket{dest: dest, data: []byte("resp")}
	out := buf.NewPacket()
	gotDest, err := wrapped.ReadPacket(out)
	if err != nil {
		t.Fatalf("ReadPacket 失败: %v", err)
	}
	if gotDest.Fqdn != "dns.example.com" || gotDest.Port != 53 {
		t.Fatalf("ReadPacket 应保留域名，得到 %v", gotDest)
	}
	if string(out.Bytes()) != "resp" {
		t.Fatalf("ReadPacket 载荷不符：%q", out.Bytes())
	}
	out.Release()

	// ---- 4) WriteTo 直接传 Socksaddr（域名）同样可用 ----
	ctx2, cancel2 := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel2()
	if _, err := pc.WriteTo([]byte("via-writeto"), M.ParseSocksaddrHostPort("udp.example.com", 5353)); err != nil {
		t.Fatalf("WriteTo 域名地址失败: %v", err)
	}
	data2, err := server.conn.ReceiveDatagram(ctx2)
	if err != nil {
		t.Fatalf("服务端未收到 WriteTo 的 DATAGRAM: %v", err)
	}
	_, targetFrame2, payload2, ok := flowtls.ParseClientDatagram(data2)
	if !ok {
		t.Fatal("WriteTo DATAGRAM 无法解析")
	}
	host2, port2, err := flowtls.DecodeAddressFrame(targetFrame2)
	if err != nil {
		t.Fatal(err)
	}
	if host2 != "udp.example.com" || port2 != 5353 || string(payload2) != "via-writeto" {
		t.Fatalf("WriteTo 域名目标不符：%s:%d %q", host2, port2, payload2)
	}
}

// newDatagramPair 建一对启用 DATAGRAM 的回环 QUIC 连接。
func newDatagramPair(t *testing.T) (server, client flowControlPair) {
	t.Helper()
	tlsConf := &tls.Config{
		InsecureSkipVerify: true,
		NextProtos:         []string{"flowtls-udp-test"},
		Certificates:       []tls.Certificate{testCert(t)},
	}
	cfg := &quicgo.Config{
		EnableDatagrams:                true,
		MaxDatagramFrameSize:           1200,
		InitialStreamReceiveWindow:     64 * 1024,
		MaxStreamReceiveWindow:         64 * 1024,
		InitialConnectionReceiveWindow: 64 * 1024,
		MaxConnectionReceiveWindow:     64 * 1024,
		MaxIdleTimeout:                 10 * time.Second,
	}
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("监听失败: %v", err)
	}
	t.Cleanup(func() { _ = udp.Close() })

	tr := &quicgo.Transport{Conn: udp}
	ln, err := tr.Listen(tlsConf, cfg)
	if err != nil {
		t.Fatalf("起服务端失败: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	accepted := make(chan *quicgo.Conn, 1)
	go func() {
		c, aerr := ln.Accept(context.Background())
		if aerr == nil {
			accepted <- c
		}
	}()

	cdial, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("客户端监听失败: %v", err)
	}
	t.Cleanup(func() { _ = cdial.Close() })
	ctr := &quicgo.Transport{Conn: cdial}
	t.Cleanup(func() { _ = ctr.Close() })

	cc, err := ctr.Dial(context.Background(), udp.LocalAddr(), tlsConf, cfg)
	if err != nil {
		t.Fatalf("拨号失败: %v", err)
	}
	select {
	case sc := <-accepted:
		return flowControlPair{sc}, flowControlPair{cc}
	case <-time.After(5 * time.Second):
		t.Fatal("服务端没有接受到连接")
		return flowControlPair{}, flowControlPair{}
	}
}
