package flowtls

import (
	"encoding/binary"
	"testing"
)

// evalBPF 是用于单测的轻量经典 BPF 解释器，完整支持本包生成的指令子集
// （LD/LDX/JMP/RET 与 SKF_AD_PKTTYPE），用于逐帧校验跳转偏移与匹配逻辑。
func evalBPF(t *testing.T, insns []bpfInsn, pkt []byte, pktType uint32) uint32 {
	t.Helper()
	var a, x uint32
	for pc := 0; pc < len(insns); {
		in := insns[pc]
		switch in.Code {
		case bpfLD | bpfB | bpfABS:
			if in.K == bpfAncPktType {
				a = pktType
			} else {
				if int(in.K) >= len(pkt) {
					return 0
				}
				a = uint32(pkt[in.K])
			}
			pc++
		case bpfLD | bpfH | bpfABS:
			if int(in.K)+2 > len(pkt) {
				return 0
			}
			a = uint32(binary.BigEndian.Uint16(pkt[in.K : in.K+2]))
			pc++
		case bpfLD | bpfH | bpfIND:
			off := x + in.K
			if int(off)+2 > len(pkt) {
				return 0
			}
			a = uint32(binary.BigEndian.Uint16(pkt[off : off+2]))
			pc++
		case bpfLDX | bpfB | bpfMSH:
			if int(in.K) >= len(pkt) {
				return 0
			}
			x = uint32(pkt[in.K]&0x0f) * 4
			pc++
		case bpfJMP | bpfJEQ | bpfK:
			if a == in.K {
				pc += 1 + int(in.Jt)
			} else {
				pc += 1 + int(in.Jf)
			}
		case bpfJMP | bpfJSET | bpfK:
			if a&in.K != 0 {
				pc += 1 + int(in.Jt)
			} else {
				pc += 1 + int(in.Jf)
			}
		case bpfRET | bpfK:
			return in.K
		default:
			t.Fatalf("未实现的 BPF 操作码: 0x%x (pc=%d)", in.Code, pc)
		}
	}
	t.Fatalf("BPF 程序未遇到 RET 指令即结束")
	return 0
}

// makeEthIPv4Frame 构造带可选 VLAN 和可选 IPv4 选项头的以太网测试帧。
func makeEthIPv4Frame(vlan bool, ihlWords int, proto uint8, fragField uint16, srcPort, dstPort uint16) []byte {
	l2 := 14
	if vlan {
		l2 = 18
	}
	ihl := ihlWords * 4
	buf := make([]byte, l2+ihl+20)
	if vlan {
		binary.BigEndian.PutUint16(buf[12:14], etherTypeVLAN)
		binary.BigEndian.PutUint16(buf[16:18], etherTypeIPv4)
	} else {
		binary.BigEndian.PutUint16(buf[12:14], etherTypeIPv4)
	}
	buf[l2] = byte(0x40 | (ihlWords & 0x0f))
	binary.BigEndian.PutUint16(buf[l2+6:l2+8], fragField)
	buf[l2+9] = proto
	binary.BigEndian.PutUint16(buf[l2+ihl:l2+ihl+2], srcPort)
	binary.BigEndian.PutUint16(buf[l2+ihl+2:l2+ihl+4], dstPort)
	return buf
}

// makeEthIPv6Frame 构造带可选 VLAN 的 IPv6 以太网测试帧。
func makeEthIPv6Frame(vlan bool, nextHdr uint8, srcPort, dstPort uint16) []byte {
	l2 := 14
	if vlan {
		l2 = 18
	}
	buf := make([]byte, l2+40+20)
	if vlan {
		binary.BigEndian.PutUint16(buf[12:14], etherTypeVLAN)
		binary.BigEndian.PutUint16(buf[16:18], etherTypeIPv6)
	} else {
		binary.BigEndian.PutUint16(buf[12:14], etherTypeIPv6)
	}
	buf[l2] = 0x60
	buf[l2+6] = nextHdr
	binary.BigEndian.PutUint16(buf[l2+40:l2+42], srcPort)
	binary.BigEndian.PutUint16(buf[l2+42:l2+44], dstPort)
	return buf
}

func TestDropAllBPF(t *testing.T) {
	prog := buildDropAllBPF()
	pkt := makeEthIPv4Frame(false, 5, ipProtoTCP, 0x4000, 12345, 8443)
	if got := evalBPF(t, prog, pkt, 0); got != 0 {
		t.Fatalf("drop-all BPF 应返回 0，实际 %d", got)
	}
}

func TestServerIPv4BPF(t *testing.T) {
	prog := buildRecvBPF(false, socketRole{server: true, listenPort: 8443})
	if len(prog) == 0 {
		t.Fatal("服务端 IPv4 BPF 不应为空")
	}

	cases := []struct {
		name    string
		pkt     []byte
		pktType uint32
		want    bool
	}{
		{"正常目标端口入包", makeEthIPv4Frame(false, 5, ipProtoTCP, 0x4000, 50000, 8443), 0, true},
		{"带 IPv4 选项头(IHL=7)", makeEthIPv4Frame(false, 7, ipProtoTCP, 0x4000, 50000, 8443), 0, true},
		{"802.1Q VLAN 入包", makeEthIPv4Frame(true, 5, ipProtoTCP, 0x4000, 50000, 8443), 0, true},
		{"802.1Q VLAN + 选项头", makeEthIPv4Frame(true, 6, ipProtoTCP, 0x4000, 50000, 8443), 0, true},
		{"本机发出的包必须丢弃", makeEthIPv4Frame(false, 5, ipProtoTCP, 0x4000, 8443, 50000), pktTypeOut, false},
		{"本机发往8443的出向包也丢弃", makeEthIPv4Frame(false, 5, ipProtoTCP, 0x4000, 50000, 8443), pktTypeOut, false},
		{"非目标端口回源包", makeEthIPv4Frame(false, 5, ipProtoTCP, 0x4000, 443, 54321), 0, false},
		{"UDP 包丢弃", makeEthIPv4Frame(false, 5, 17, 0x4000, 50000, 8443), 0, false},
		{"后续分片丢弃", makeEthIPv4Frame(false, 5, ipProtoTCP, 0x0001, 50000, 8443), 0, false},
		{"IPv6 帧丢弃", makeEthIPv6Frame(false, ipProtoTCP, 50000, 8443), 0, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := evalBPF(t, prog, tc.pkt, tc.pktType) != 0
			if got != tc.want {
				t.Fatalf("got=%v want=%v", got, tc.want)
			}
		})
	}
}

func TestClientIPv4BPF(t *testing.T) {
	prog := buildRecvBPF(false, socketRole{server: false, serverPort: 8443, sourcePort: 41234})
	cases := []struct {
		name    string
		pkt     []byte
		pktType uint32
		want    bool
	}{
		{"匹配服务端回包", makeEthIPv4Frame(false, 5, ipProtoTCP, 0x4000, 8443, 41234), 0, true},
		{"VLAN 匹配回包", makeEthIPv4Frame(true, 6, ipProtoTCP, 0x4000, 8443, 41234), 0, true},
		{"源端口不匹配", makeEthIPv4Frame(false, 5, ipProtoTCP, 0x4000, 443, 41234), 0, false},
		{"目的端口不匹配", makeEthIPv4Frame(false, 5, ipProtoTCP, 0x4000, 8443, 41235), 0, false},
		{"本机出向包丢弃", makeEthIPv4Frame(false, 5, ipProtoTCP, 0x4000, 8443, 41234), pktTypeOut, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := evalBPF(t, prog, tc.pkt, tc.pktType) != 0
			if got != tc.want {
				t.Fatalf("got=%v want=%v", got, tc.want)
			}
		})
	}
}

func TestIPv6BPF(t *testing.T) {
	srvProg := buildRecvBPF(true, socketRole{server: true, listenPort: 8443})
	cliProg := buildRecvBPF(true, socketRole{server: false, serverPort: 8443, sourcePort: 51234})

	if evalBPF(t, srvProg, makeEthIPv6Frame(false, ipProtoTCP, 51234, 8443), 0) == 0 {
		t.Fatal("服务端 IPv6 应放行目标端口 8443")
	}
	if evalBPF(t, srvProg, makeEthIPv6Frame(true, ipProtoTCP, 51234, 8443), 0) == 0 {
		t.Fatal("服务端 IPv6 VLAN 应放行目标端口 8443")
	}
	if evalBPF(t, srvProg, makeEthIPv6Frame(false, 17, 51234, 8443), 0) != 0 {
		t.Fatal("服务端 IPv6 应丢弃 UDP")
	}
	if evalBPF(t, srvProg, makeEthIPv6Frame(false, ipProtoTCP, 51234, 8443), pktTypeOut) != 0 {
		t.Fatal("服务端 IPv6 应丢弃 PACKET_OUTGOING")
	}
	if evalBPF(t, cliProg, makeEthIPv6Frame(false, ipProtoTCP, 8443, 51234), 0) == 0 {
		t.Fatal("客户端 IPv6 应放行匹配四元组端口的回包")
	}
	if evalBPF(t, cliProg, makeEthIPv6Frame(false, ipProtoTCP, 8443, 51235), 0) != 0 {
		t.Fatal("客户端 IPv6 应丢弃不匹配目的端口的包")
	}
}
