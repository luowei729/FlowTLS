package flowtls

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"testing"
	"time"
)

// TestH3RFC9001InitialSNIAndWireFormat 验证：
//  1. H3 模式首包为 100% 合规的 RFC 9001 QUIC v1 Initial（>= 1200B），
//     用标准 Initial Salt + DCID 解密后可准确提取明文 SNI 与 HMAC 鉴权标签；
//  2. H3 稳态 1-RTT Short Header 开销为 37B；
//  3. UDP 纯加密模式稳态开销为 36B，不含 QUIC Version 特征。
func TestH3RFC9001InitialSNIAndWireFormat(t *testing.T) {
	cli, err := NewClientCodec("h3-rfc9001-secret")
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewServerCodec("h3-rfc9001-secret")
	if err != nil {
		t.Fatal(err)
	}
	dcid := randomH3CID()
	scid := randomH3CID()

	// 1) RFC 9001 QUIC v1 Initial 首包（含 SNI + h3 ALPN + HMAC）
	initPkt := buildRFC9001InitialPacket(dcid, scid, "cdn.example.com", cli.AuthID(), cli.ClientHelloKey())
	if len(initPkt) < h3InitialMinSize {
		t.Fatalf("QUIC Initial 首包长度应 >= %d，实际 %d", h3InitialMinSize, len(initPkt))
	}
	gotCID, rnd, sid, gotSNI, ok := parseRFC9001InitialClientHello(initPkt)
	if !ok || gotCID != dcid {
		t.Fatalf("parseRFC9001InitialClientHello 失败: ok=%v cidMatch=%v", ok, gotCID == dcid)
	}
	if gotSNI != "cdn.example.com" {
		t.Fatalf("RFC 9001 Initial 解出的 SNI 应为 cdn.example.com，实际 %q", gotSNI)
	}
	if !VerifyClientHelloAuth(rnd, sid, srv.AuthID(), srv.ClientHelloKey()) {
		t.Fatal("同密码服务端应通过 RFC 9001 Initial 的 ClientHello HMAC 校验")
	}

	// 2) H3 稳态 1-RTT Short Header：开销精确为 9B 头 + 12B nonce + 16B tag = 37B
	plain := []byte("hello-tsubasa-steady")
	sealed := cli.SealRawInto(nil, plain)
	shortPkt := encodeH3Short(nil, dcid, sealed, true)
	if len(shortPkt) != len(plain)+37 {
		t.Fatalf("1-RTT Short Header 总长预期 %d，实际 %d", len(plain)+37, len(shortPkt))
	}
	gotCID2, gotPayload2, ok := parseH3Short(shortPkt)
	if !ok || gotCID2 != dcid {
		t.Fatalf("parseH3Short 失败: ok=%v cidMatch=%v", ok, gotCID2 == dcid)
	}
	dec2, ok := srv.Open(gotPayload2)
	if !ok || !bytes.Equal(dec2, plain) {
		t.Fatalf("Open 解密失败: ok=%v got=%q", ok, dec2)
	}

	// 3) UDP 纯加密模式：开销精确为 8B CID + 12B nonce + 16B tag = 36B
	rawCID := randomH3CID()
	rawCID[0] &^= 0x40
	rawPkt := encodeRawUDP(nil, rawCID, sealed)
	if len(rawPkt) != len(plain)+36 {
		t.Fatalf("纯加密 UDP 总长预期 %d，实际 %d", len(plain)+36, len(rawPkt))
	}
	if rawPkt[0]&0x40 != 0 {
		t.Fatalf("纯加密 UDP 首字节不应带 QUIC Fixed Bit: 0x%02x", rawPkt[0])
	}
}

// TestH3AndRawUDPEndToEndWithMasqueradeDemux 验证同一服务端端口同时并发接入：
//  1. H3 (RFC 9001 QUIC/HTTP3 + SNI) 客户端 1-RTT 建连与双向收发；
//  2. UDP (无 QUIC 特征纯加密) 客户端 0-RTT 建连与双向收发；
//  3. 未认证浏览器 HTTP/3 探测报文无损分流给 MasqueradePacketConn 并原路回包。
func TestH3AndRawUDPEndToEndWithMasqueradeDemux(t *testing.T) {
	probe, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	port := uint16(probe.LocalAddr().(*net.UDPAddr).Port)
	_ = probe.Close()

	ln, err := NewListener(ServerConfig{
		Listen:    netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port),
		Password:  "tri-mode-secret",
		Transport: TransportH3,
	}, ListenerOptions{})
	if err != nil {
		t.Fatalf("NewListener(h3) 失败: %v", err)
	}
	defer ln.Close()

	masqConn := ln.MasqueradePacketConn()
	if masqConn == nil {
		t.Fatal("UDP 监听必须提供非空 MasqueradePacketConn")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// 场景 1：H3 (RFC 9001 + SNI) 客户端建连与双向收发
	h3Cli, err := Dial(ctx, ClientConfig{
		Server:    netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port),
		Password:  "tri-mode-secret",
		SNI:       "www.example.com",
		Transport: TransportH3,
	})
	if err != nil {
		t.Fatalf("Dial(h3) 失败: %v", err)
	}
	defer h3Cli.Close()

	h3Srv, err := ln.Accept(ctx)
	if err != nil {
		t.Fatalf("服务端 Accept(h3) 失败: %v", err)
	}
	defer h3Srv.Close()
	if h3Srv.CredentialPassword() != "tri-mode-secret" || h3Srv.h3RawUDP {
		t.Fatalf("H3 服务端会话属性错误: cred=%q rawUDP=%v", h3Srv.CredentialPassword(), h3Srv.h3RawUDP)
	}

	if _, err := h3Cli.WriteTo([]byte("h3-client-msg"), nil); err != nil {
		t.Fatal(err)
	}
	if got, err := h3Srv.ReadPacket(); err != nil || string(got) != "h3-client-msg" {
		t.Fatalf("H3 上行失败: err=%v got=%q", err, got)
	}
	if _, err := h3Srv.WriteTo([]byte("h3-server-msg"), nil); err != nil {
		t.Fatal(err)
	}
	if got, err := h3Cli.ReadPacket(); err != nil || string(got) != "h3-server-msg" {
		t.Fatalf("H3 下行失败: err=%v got=%q", err, got)
	}

	// 场景 2：同一端口接入纯加密 UDP（无 QUIC 特征）客户端 0-RTT 建连与双向收发
	udpCli, err := Dial(ctx, ClientConfig{
		Server:    netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port),
		Password:  "tri-mode-secret",
		Transport: TransportUDP,
	})
	if err != nil {
		t.Fatalf("Dial(udp) 失败: %v", err)
	}
	defer udpCli.Close()

	if _, err := udpCli.WriteTo([]byte("udp-0rtt-msg"), nil); err != nil {
		t.Fatal(err)
	}
	udpSrv, err := ln.Accept(ctx)
	if err != nil {
		t.Fatalf("服务端 Accept(udp) 失败: %v", err)
	}
	defer udpSrv.Close()
	if !udpSrv.h3RawUDP || udpSrv.CredentialPassword() != "tri-mode-secret" {
		t.Fatalf("UDP 服务端会话属性错误: rawUDP=%v cred=%q", udpSrv.h3RawUDP, udpSrv.CredentialPassword())
	}
	if got, err := udpSrv.ReadPacket(); err != nil || string(got) != "udp-0rtt-msg" {
		t.Fatalf("UDP 首包失败: err=%v got=%q", err, got)
	}
	if _, err := udpSrv.WriteTo([]byte("udp-reply"), nil); err != nil {
		t.Fatal(err)
	}
	if got, err := udpCli.ReadPacket(); err != nil || string(got) != "udp-reply" {
		t.Fatalf("UDP 回包失败: err=%v got=%q", err, got)
	}
	if !udpCli.codec.IsEstablished() {
		t.Fatal("UDP 客户端收到首包回复后应切换为 established 稳态")
	}

	// 场景 3：未认证浏览器 HTTP/3 探测报文无损转交 MasqueradePacketConn 并原路回包
	attacker, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(port)})
	if err != nil {
		t.Fatal(err)
	}
	defer attacker.Close()

	fakeBrowserQUIC := append([]byte{0xC3, 0x00, 0x00, 0x00, 0x01, 0x08}, make([]byte, 1200)...)
	copy(fakeBrowserQUIC[20:], []byte("REAL-BROWSER-H3-PROBE"))
	if _, err := attacker.Write(fakeBrowserQUIC); err != nil {
		t.Fatal(err)
	}

	_ = masqConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 2048)
	n, from, err := masqConn.ReadFrom(buf)
	if err != nil || n != len(fakeBrowserQUIC) || !bytes.Equal(buf[:n], fakeBrowserQUIC) {
		t.Fatalf("MasqueradePacketConn 分流失败: err=%v n=%d", err, n)
	}
	if _, err := masqConn.WriteTo([]byte("HTTP3-SERVER-HELLO"), from); err != nil {
		t.Fatal(err)
	}
	_ = attacker.SetReadDeadline(time.Now().Add(2 * time.Second))
	resp := make([]byte, 64)
	rn, err := attacker.Read(resp)
	if err != nil || string(resp[:rn]) != "HTTP3-SERVER-HELLO" {
		t.Fatalf("探测器未收到伪装站回包: err=%v got=%q", err, resp[:rn])
	}
}

// TestH3AndUDPBatchedTransfer 验证 Linux sendmmsg / recvmmsg 批量收发路径在双栈 [::] 监听下
// 对 IPv4 映射地址与批量 WriteBatch（32 包/批 × 4 批）的 100% 双向正确性。
func TestH3AndUDPBatchedTransfer(t *testing.T) {
	probe, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv6unspecified, Port: 0})
	if err != nil {
		t.Skipf("环境不支持双栈 UDP 监听: %v", err)
	}
	port := uint16(probe.LocalAddr().(*net.UDPAddr).Port)
	_ = probe.Close()

	ln, err := NewListener(ServerConfig{
		Listen:    netip.AddrPortFrom(netip.IPv6Unspecified(), port),
		Password:  "batch-udp-secret",
		Transport: TransportH3,
	}, ListenerOptions{})
	if err != nil {
		t.Fatalf("双栈 NewListener 失败: %v", err)
	}
	defer ln.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	for _, mode := range []string{TransportH3, TransportUDP} {
		cli, err := Dial(ctx, ClientConfig{
			Server:    netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port),
			Password:  "batch-udp-secret",
			SNI:       "batch.example.com",
			Transport: mode,
		})
		if err != nil {
			t.Fatalf("Dial(%s) 失败: %v", mode, err)
		}
		// UDP 模式需发 1 个首包触发 Accept
		if mode == TransportUDP {
			if _, err := cli.WriteTo([]byte("init"), nil); err != nil {
				t.Fatal(err)
			}
		}
		srv, err := ln.Accept(ctx)
		if err != nil {
			t.Fatalf("Accept(%s) 失败: %v", mode, err)
		}
		if mode == TransportUDP {
			if _, err := srv.ReadPacket(); err != nil {
				t.Fatal(err)
			}
		}

		// 服务端向客户端（IPv4 连双栈 [::]）连续 WriteBatch 发送 64 个包（验证 v4-in-v6 sendmmsg + recvmmsg）
		const total = 64
		batch := make([][]byte, 32)
		for round := 0; round < 2; round++ {
			for i := 0; i < 32; i++ {
				b := make([]byte, 512)
				b[0] = byte(round*32 + i)
				b[511] = byte((round*32 + i) ^ 0xAA)
				batch[i] = b
			}
			if err := srv.WriteBatch(batch); err != nil {
				t.Fatalf("srv.WriteBatch(%s) 失败: %v", mode, err)
			}
		}
		seen := make(map[byte]bool, total)
		_ = cli.SetReadDeadline(time.Now().Add(3 * time.Second))
		for i := 0; i < total; i++ {
			got, err := cli.ReadPacket()
			if err != nil {
				t.Fatalf("cli.ReadPacket(%s) 第 %d 包失败: %v", mode, i, err)
			}
			if len(got) != 512 || got[511] != got[0]^0xAA {
				t.Fatalf("cli.ReadPacket(%s) 内容损坏: len=%d", mode, len(got))
			}
			seen[got[0]] = true
		}
		if len(seen) != total {
			t.Fatalf("%s 批量收包去重后应收到 %d 个，实际 %d 个", mode, total, len(seen))
		}

		// 客户端向服务端（connected=true 的 UDP socket）连续 WriteBatch 批量上传 64 个包，
		// 覆盖 Linux UDP_SEGMENT(GSO) 在已连接 socket 上调用 WriteMsgUDP(..., nil) 的路径。
		for round := 0; round < 2; round++ {
			for i := 0; i < 32; i++ {
				b := make([]byte, 512)
				b[0] = byte(round*32 + i)
				b[511] = byte((round*32 + i) ^ 0x55)
				batch[i] = b
			}
			if err := cli.WriteBatch(batch); err != nil {
				t.Fatalf("cli.WriteBatch(%s) 失败: %v", mode, err)
			}
		}
		upSeen := make(map[byte]bool, total)
		_ = srv.SetReadDeadline(time.Now().Add(3 * time.Second))
		for i := 0; i < total; i++ {
			got, err := srv.ReadPacket()
			if err != nil {
				t.Fatalf("srv.ReadPacket(%s) 第 %d 包失败: %v", mode, i, err)
			}
			if len(got) != 512 || got[511] != got[0]^0x55 {
				t.Fatalf("srv.ReadPacket(%s) 内容损坏: len=%d", mode, len(got))
			}
			upSeen[got[0]] = true
		}
		if len(upSeen) != total {
			t.Fatalf("%s 客户端批量上传去重后应收到 %d 个，实际 %d 个", mode, total, len(upSeen))
		}
		_ = cli.Close()
		_ = srv.Close()
	}
}

// TestH3AndUDPWithCustomListenUDP 验证通过 ClientConfig.ListenUDP 注入未连接 UDP PacketConn
// （对应 sing-box 全平台 TUN 防回环与 detour 场景）时，h3 与 udp 模式的握手及双向批量收发正确性。
func TestH3AndUDPWithCustomListenUDP(t *testing.T) {
	probe, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	port := uint16(probe.LocalAddr().(*net.UDPAddr).Port)
	_ = probe.Close()

	ln, err := NewListener(ServerConfig{
		Listen:    netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port),
		Password:  "tun-dialer-secret",
		Transport: TransportH3,
	}, ListenerOptions{})
	if err != nil {
		t.Fatalf("NewListener 失败: %v", err)
	}
	defer ln.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	for _, mode := range []string{TransportH3, TransportUDP} {
		cli, err := Dial(ctx, ClientConfig{
			Server:    netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port),
			Password:  "tun-dialer-secret",
			SNI:       "tun.example.com",
			Transport: mode,
			ListenUDP: func(ctx context.Context, server netip.AddrPort) (net.PacketConn, error) {
				// 模拟 sing-box N.Dialer.ListenPacket 返回未连接 *net.UDPConn
				return net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
			},
		})
		if err != nil {
			t.Fatalf("Dial(%s, ListenUDP) 失败: %v", mode, err)
		}
		if mode == TransportUDP {
			if _, err := cli.WriteTo([]byte("tun-init"), nil); err != nil {
				t.Fatal(err)
			}
		}
		srv, err := ln.Accept(ctx)
		if err != nil {
			t.Fatalf("Accept(%s) 失败: %v", mode, err)
		}
		if mode == TransportUDP {
			if _, err := srv.ReadPacket(); err != nil {
				t.Fatal(err)
			}
		}

		// 客户端批量上行 16 包
		batch := make([][]byte, 16)
		for i := range batch {
			b := make([]byte, 400)
			b[0] = byte(i)
			batch[i] = b
		}
		if err := cli.WriteBatch(batch); err != nil {
			t.Fatalf("cli.WriteBatch(%s) 失败: %v", mode, err)
		}
		_ = srv.SetReadDeadline(time.Now().Add(2 * time.Second))
		for i := 0; i < len(batch); i++ {
			if _, err := srv.ReadPacket(); err != nil {
				t.Fatalf("srv.ReadPacket(%s) 第 %d 包失败: %v", mode, i, err)
			}
		}
		// 服务端批量下行 16 包
		if err := srv.WriteBatch(batch); err != nil {
			t.Fatalf("srv.WriteBatch(%s) 失败: %v", mode, err)
		}
		_ = cli.SetReadDeadline(time.Now().Add(2 * time.Second))
		for i := 0; i < len(batch); i++ {
			if _, err := cli.ReadPacket(); err != nil {
				t.Fatalf("cli.ReadPacket(%s) 第 %d 包失败: %v", mode, i, err)
			}
		}
		_ = cli.Close()
		_ = srv.Close()
	}
}
