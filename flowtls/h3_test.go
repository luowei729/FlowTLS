package flowtls

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"testing"
	"time"
)

// TestH3PacketWireFormat 验证 H3 伪装模式的 QUIC v1 Initial 与 1-RTT Short Header 编解码。
func TestH3PacketWireFormat(t *testing.T) {
	cli, err := NewClientCodec("h3-wire-secret")
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewServerCodec("h3-wire-secret")
	if err != nil {
		t.Fatal(err)
	}
	dcid := randomH3CID()
	scid := randomH3CID()

	// 1) Initial 首包必须 >= 1200 字节（RFC 9000 §14.1），且版本为 QUIC v1 (0x00000001)
	plain := []byte("hello-tsubasa-0rtt")
	sealedFirst := cli.SealFirstRawInto(nil, plain)
	initPkt := encodeH3Initial(nil, dcid, scid, sealedFirst)
	if len(initPkt) < h3InitialMinSize {
		t.Fatalf("QUIC Initial 首包长度应 >= %d，实际 %d", h3InitialMinSize, len(initPkt))
	}
	gotCID, gotPayload, ok := parseH3Initial(initPkt)
	if !ok || gotCID != dcid {
		t.Fatalf("parseH3Initial 失败: ok=%v cidMatch=%v", ok, gotCID == dcid)
	}
	dec, ok := srv.OpenFirst(gotPayload)
	if !ok || !bytes.Equal(dec, plain) {
		t.Fatalf("OpenFirst 解密失败: ok=%v got=%q", ok, dec)
	}

	// 2) 稳态 1-RTT Short Header：开销应精确为 9B 头 + 12B nonce + 16B tag = 37B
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
}

// TestH3EndToEndAndMasqueradeDemux 验证 H3 模式端到端 0-RTT 建连、双向收发、
// 以及同端口未认证 UDP 探测报文精准分流给 MasqueradePacketConn 并原路回包。
func TestH3EndToEndAndMasqueradeDemux(t *testing.T) {
	// 先借一个本地空闲 UDP 端口
	probe, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	port := uint16(probe.LocalAddr().(*net.UDPAddr).Port)
	_ = probe.Close()

	ln, err := NewListener(ServerConfig{
		Listen:    netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port),
		Password:  "h3-e2e-password",
		Transport: TransportH3,
	}, ListenerOptions{})
	if err != nil {
		t.Fatalf("NewListener(h3) 失败: %v", err)
	}
	defer ln.Close()

	masqConn := ln.MasqueradePacketConn()
	if masqConn == nil {
		t.Fatal("H3 模式必须提供非空 MasqueradePacketConn")
	}

	// 1) 合法 FlowTLS H3 客户端 0-RTT 建连与双向收发
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cliSess, err := Dial(ctx, ClientConfig{
		Server:    netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port),
		Password:  "h3-e2e-password",
		Transport: TransportH3,
	})
	if err != nil {
		t.Fatalf("Dial(h3) 失败: %v", err)
	}
	defer cliSess.Close()

	if _, err := cliSess.WriteTo([]byte("ping-0rtt"), nil); err != nil {
		t.Fatalf("客户端发送首包失败: %v", err)
	}

	srvSess, err := ln.Accept(ctx)
	if err != nil {
		t.Fatalf("服务端 Accept 失败: %v", err)
	}
	defer srvSess.Close()

	gotFirst, err := srvSess.ReadPacket()
	if err != nil || string(gotFirst) != "ping-0rtt" {
		t.Fatalf("服务端首包读取错误: err=%v got=%q", err, gotFirst)
	}
	if srvSess.CredentialPassword() != "h3-e2e-password" {
		t.Fatalf("服务端凭据映射错误: %q", srvSess.CredentialPassword())
	}

	// 服务端回包 → 客户端收到后切换为 1-RTT 稳态
	if _, err := srvSess.WriteTo([]byte("pong-1rtt"), nil); err != nil {
		t.Fatalf("服务端回包失败: %v", err)
	}
	gotReply, err := cliSess.ReadPacket()
	if err != nil || string(gotReply) != "pong-1rtt" {
		t.Fatalf("客户端读回包错误: err=%v got=%q", err, gotReply)
	}
	if !cliSess.codec.IsEstablished() {
		t.Fatal("客户端收到服务端首个回包后应切换为 established 1-RTT 稳态")
	}
	// 稳态二次发送
	if _, err := cliSess.WriteTo([]byte("steady-data"), nil); err != nil {
		t.Fatal(err)
	}
	gotSteady, err := srvSess.ReadPacket()
	if err != nil || string(gotSteady) != "steady-data" {
		t.Fatalf("稳态数据读取错误: err=%v got=%q", err, gotSteady)
	}

	// 2) 未认证探测器发来的模拟 HTTP/3 QUIC Initial 包 → 必须无损进入 MasqueradePacketConn 并可原路回包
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
	if err != nil {
		t.Fatalf("MasqueradePacketConn 未收到未认证探测包: %v", err)
	}
	if n != len(fakeBrowserQUIC) || !bytes.Equal(buf[:n], fakeBrowserQUIC) {
		t.Fatalf("分流给伪装站的探测包内容被破坏: n=%d", n)
	}
	// 模拟伪装站回包给探测器
	if _, err := masqConn.WriteTo([]byte("HTTP3-SERVER-HELLO"), from); err != nil {
		t.Fatalf("MasqueradePacketConn 回包失败: %v", err)
	}
	_ = attacker.SetReadDeadline(time.Now().Add(2 * time.Second))
	resp := make([]byte, 64)
	rn, err := attacker.Read(resp)
	if err != nil || string(resp[:rn]) != "HTTP3-SERVER-HELLO" {
		t.Fatalf("探测器未收到伪装站回包: err=%v got=%q", err, resp[:rn])
	}
}
