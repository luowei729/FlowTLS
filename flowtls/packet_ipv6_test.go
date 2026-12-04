package flowtls

// IPv6 报文的字节级单测。
//
// 为什么单独一个文件而不是往 packet_test.go 里加：packet_test.go 是
// Rust 测试的逐条翻译（有对照价值），而 IPv6 是新能力，没有 Rust 对应物。
// 混在一起会让「哪些是移植基线、哪些是后来加的」看不出来。

import (
	"bytes"
	"net/netip"
	"testing"
)

// wrapEthernet6 把 IPv6 报文封进以太网帧（EtherType 0x86DD）。
func wrapEthernet6(ip []byte) []byte {
	frame := make([]byte, 14+len(ip))
	copy(frame[0:6], []byte{1, 2, 3, 4, 5, 6})
	copy(frame[6:12], []byte{7, 8, 9, 10, 11, 12})
	frame[12], frame[13] = 0x86, 0xDD
	copy(frame[14:], ip)
	return frame
}

// TestBuildIPv6HeaderLayout 钉住 IPv6 固定头的 40 个字节。
//
// IPv6 头没有校验和、没有 ID、没有 DF 位。如果照抄 IPv4 的写法，
// 写出来的包到网关就被丢，而对端看到的只是「什么都没收到」——
// 所以每个字段都必须逐字节确认。
func TestBuildIPv6HeaderLayout(t *testing.T) {
	src := netip.MustParseAddr("2603:c024:4512:5dee::1")
	dst := netip.MustParseAddr("2001:4860:4860::8888")
	payload := []byte{1, 2, 3, 4, 5}
	seg := TcpSeg{
		Seq:     0x11223344,
		Ack:     0,
		Flags:   TCPSYN,
		Window:  65535,
		TSVal:   0xAABBCCDD,
		Payload: payload,
	}
	ip := BuildPacket(src, dst, 40000, 8443, seg)

	if len(ip) < IPv6HdrLen {
		t.Fatalf("报文短于 IPv6 固定头: %d", len(ip))
	}
	if ip[0]>>4 != 6 {
		t.Fatalf("版本位应为 6，得到 %d", ip[0]>>4)
	}
	// payload length 只算 TCP 头 + 载荷，不含 40 字节头。
	wantTCPLen := 20 + TSOptLen + len(payload)
	if got := int(ip[4])<<8 | int(ip[5]); got != wantTCPLen {
		t.Fatalf("payload length = %d，期望 %d", got, wantTCPLen)
	}
	if ip[6] != 6 {
		t.Fatalf("next header 应为 6(TCP)，得到 %d", ip[6])
	}
	if ip[7] != 64 {
		t.Fatalf("hop limit 应为 64，得到 %d", ip[7])
	}
	srcOct := src.As16()
	dstOct := dst.As16()
	if !bytes.Equal(ip[8:24], srcOct[:]) {
		t.Fatal("源地址字段错误")
	}
	if !bytes.Equal(ip[24:40], dstOct[:]) {
		t.Fatal("目的地址字段错误")
	}
	// 总长必须精确：多写一个字节就是把后面的数据当成载荷。
	if want := IPv6HdrLen + wantTCPLen; len(ip) != want {
		t.Fatalf("报文长度 %d，期望 %d", len(ip), want)
	}
}

// TestIPv6TCPChecksum 校验 IPv6 伪头下的 TCP 校验和。
//
// 伪头布局与 IPv4 完全不同（40 字节 vs 12 字节），
// 用错那个布局时校验和必然错，而现象是「对端内核直接丢包」。
func TestIPv6TCPChecksum(t *testing.T) {
	src := netip.MustParseAddr("2603:c024:4512:5dee::1")
	dst := netip.MustParseAddr("2001:4860:4860::8888")
	ip := BuildPacket(src, dst, 40000, 8443, TcpSeg{
		Seq: 1, Flags: TCPACK, Window: 1000, TSVal: 1,
	})

	// 重建伪头独立算一遍，与构包函数里的内联计算对照。
	srcOct := src.As16()
	dstOct := dst.As16()
	tcpLen := len(ip) - IPv6HdrLen
	var pseudo [40]byte
	copy(pseudo[0:16], srcOct[:])
	copy(pseudo[16:32], dstOct[:])
	pseudo[32] = byte(tcpLen >> 24)
	pseudo[33] = byte(tcpLen >> 16)
	pseudo[34] = byte(tcpLen >> 8)
	pseudo[35] = byte(tcpLen)
	pseudo[39] = 6

	// 取出报文里的校验和，把它清零后重算，结果必须等于 0xFFFF
	// （反码求和的经典自校验性质），或者与字段值相同。
	got := uint16(ip[IPv6HdrLen+16])<<8 | uint16(ip[IPv6HdrLen+17])
	saved0, saved1 := ip[IPv6HdrLen+16], ip[IPv6HdrLen+17]
	ip[IPv6HdrLen+16], ip[IPv6HdrLen+17] = 0, 0
	sum := sum16(pseudo[:]) + sum16(ip[IPv6HdrLen:])
	want := fold(sum)
	ip[IPv6HdrLen+16], ip[IPv6HdrLen+17] = saved0, saved1

	if got != want {
		t.Fatalf("TCP 校验和 0x%04x，期望 0x%04x", got, want)
	}
}

// TestIPv6BuildParseRoundTrip 验证「构造 → 解析」逐字段一致。
func TestIPv6BuildParseRoundTrip(t *testing.T) {
	src := netip.MustParseAddr("2603:c024:4512:5dee::1")
	dst := netip.MustParseAddr("2001:4860:4860::8888")
	payload := make([]byte, 1200)
	for i := range payload {
		payload[i] = byte(i)
	}
	seg := TcpSeg{
		Seq:     1234567,
		Ack:     7654321,
		Flags:   TCPPSH | TCPACK,
		Window:  32768,
		TSVal:   1111,
		TSecr:   2222,
		Payload: payload,
	}
	ip := BuildPacket(src, dst, 44300, 8443, seg)
	p, ok := ParseFrame(wrapEthernet6(ip))
	if !ok {
		t.Fatal("ParseFrame 拒绝了自己构造的 IPv6 报文")
	}
	if p.Src != src || p.Dst != dst {
		t.Fatalf("地址不符: %v -> %v", p.Src, p.Dst)
	}
	if p.SrcPort != 44300 || p.DstPort != 8443 {
		t.Fatalf("端口不符: %d -> %d", p.SrcPort, p.DstPort)
	}
	if p.Seq != seg.Seq || p.Ack != seg.Ack {
		t.Fatalf("序号不符: seq=%d ack=%d", p.Seq, p.Ack)
	}
	if p.Flags != seg.Flags {
		t.Fatalf("标志不符: 0x%02x", p.Flags)
	}
	// IPv6 没有 IP ID，解析结果必须是 0 而不是残留垃圾。
	if p.IPID != 0 {
		t.Fatalf("IPv6 报文的 IPID 应为 0，得到 0x%04x", p.IPID)
	}
	if p.Window != seg.Window {
		t.Fatalf("窗口不符: %d", p.Window)
	}
	if !p.HasTS || p.TSVal != seg.TSVal || p.TSecr != seg.TSecr {
		t.Fatalf("时间戳不符: hasTS=%v tsval=%d tsecr=%d", p.HasTS, p.TSVal, p.TSecr)
	}
	if !bytes.Equal(p.Payload, payload) {
		t.Fatal("载荷不一致")
	}
}

// TestParseIPv6Rejects 钉住 IPv6 解析的拒绝条件。
//
// 宽松解析会把无关流量当成伪包：例如跳过扩展头时一旦偏移算错，
// 后续字段全是错位的「看起来合理」的值，会让 listener 认下错误的四元组。
func TestParseIPv6Rejects(t *testing.T) {
	src := netip.MustParseAddr("2603:c024:4512:5dee::1")
	dst := netip.MustParseAddr("2001:4860:4860::8888")
	base := BuildPacket(src, dst, 40000, 8443, TcpSeg{
		Seq: 1, Flags: TCPSYN, Window: 1000, TSVal: 1,
	})

	cases := []struct {
		name   string
		mutate func([]byte)
	}{
		{"非 TCP next header", func(b []byte) { b[6] = 17 }},
		{"扩展头(hop-by-hop)", func(b []byte) { b[6] = 0 }},
		{"版本位不是 6", func(b []byte) { b[0] = 0x40 }},
		{"payload length 超出实际", func(b []byte) {
			b[4], b[5] = 0xFF, 0xFF
		}},
		{"报文短于固定头", func(b []byte) { /* 由下面的长度截断处理 */ }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			buf := append([]byte(nil), base...)
			c.mutate(buf)
			if c.name == "报文短于固定头" {
				buf = buf[:IPv6HdrLen-1]
			}
			if _, ok := ParseFrame(wrapEthernet6(buf)); ok {
				t.Fatal("应当被拒绝，但解析成功了")
			}
		})
	}
}

// TestParseFrameIPv4Unaffected 确认 IPv6 支持没有改变 IPv4 路径。
//
// 这条是回归保护：ParseFrame 从「只认 0x0800」改成分发后，
// 最容易出的错是 EtherType 判断写错，导致 v4 包被当成未知流量丢掉。
func TestParseFrameIPv4Unaffected(t *testing.T) {
	src := netip.MustParseAddr("10.0.0.1")
	dst := netip.MustParseAddr("203.0.113.10")
	ip := BuildPacket(src, dst, 40000, 8443, TcpSeg{
		Seq: 42, Flags: TCPSYN, IPID: 0x1234, Window: 1000, TSVal: 1,
	})
	p, ok := ParseFrame(wrapEthernet(ip))
	if !ok {
		t.Fatal("IPv4 报文解析失败")
	}
	if p.Src != src || p.Dst != dst || p.Seq != 42 || p.IPID != 0x1234 {
		t.Fatalf("IPv4 解析结果异常: %+v", p)
	}
}

// TestISNMarkSurvivesIPv6 确认 ISN 标记在 IPv6 上同样可提取。
//
// 分流机制是「SYN 的序列号低 16 位 == mark」，与 IP 头完全无关，
// 所以 IPv6 不需要第二套标记逻辑。这个测试把那条结论钉死：
// 将来若有人想给 v6 换用别的判据（例如流量类别位），会先看到它失败。
func TestISNMarkSurvivesIPv6(t *testing.T) {
	const mark uint16 = 0xC5A3
	src := netip.MustParseAddr("2603:c024:4512:5dee::1")
	dst := netip.MustParseAddr("2001:4860:4860::8888")
	isn := ApplyISNMark(0xDEADBEEF, mark)
	ip := BuildPacket(src, dst, 40000, 8443, TcpSeg{
		Seq: isn, Flags: TCPSYN, Window: 1000, TSVal: 1,
	})
	p, ok := ParseFrame(wrapEthernet6(ip))
	if !ok {
		t.Fatal("解析失败")
	}
	if got := ISNMarkOf(p.Seq); got != mark {
		t.Fatalf("ISN 标记 = 0x%04x，期望 0x%04x", got, mark)
	}
}
