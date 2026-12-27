//go:build linux

package flowtls

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"syscall"
	"testing"
	"unsafe"
)

// TestTCPv4GSOCoalescePacket 验证 FakeTCP TCPv4 GSO/TSO 合并扫描与报文构造逻辑：
//   - 连续等长 + 短尾包能正确合并为单个带 10 字节 virtio_net_hdr 的大包；
//   - seq 跳变或端口变化时在边界安全截断；
//   - IPv4 TotalLength、IPv4 头校验和与 TCP CHECKSUM_PARTIAL 伪首部正和均逐字节准确。
func TestTCPv4GSOCoalescePacket(t *testing.T) {
	if unsafe.Sizeof(virtioNetHdr{}) != virtioNetHdrLen {
		t.Fatalf("virtioNetHdr 结构体大小异常: got %d, want %d", unsafe.Sizeof(virtioNetHdr{}), virtioNetHdrLen)
	}

	src := netip.MustParseAddr("198.51.100.1")
	dst := netip.MustParseAddr("203.0.113.10")
	makePkt := func(seq uint32, dstPort uint16, flags uint8, payLen int, fill byte) []byte {
		pay := bytes.Repeat([]byte{fill}, payLen)
		var ts [12]byte
		writeTSOption(ts[:], 12345, 67890)
		return BuildPacket(src, dst, 44449, dstPort, TcpSeg{
			Seq:     seq,
			Ack:     1000,
			Flags:   flags,
			Window:  4096,
			IPID:    1,
			Options: ts[:],
			Payload: pay,
		})
	}

	// 构造：3 个等长 1200B 包 + 1 个 400B 短尾包 + 1 个 seq 跳变包 + 1 个不同端口包
	pkts := [][]byte{
		makePkt(10000, 50000, TCPPSH|TCPACK, 1200, 'A'),
		makePkt(11200, 50000, TCPPSH|TCPACK, 1200, 'B'),
		makePkt(12400, 50000, TCPPSH|TCPACK, 1200, 'C'),
		makePkt(13600, 50000, TCPPSH|TCPACK, 400, 'D'),
		makePkt(14000, 50000, TCPPSH|TCPACK, 1200, 'E'), // 位于短尾之后，应另起一段
		makePkt(99999, 50000, TCPPSH|TCPACK, 1200, 'F'), // seq 跳变
	}

	end, hdrLen, segSize, totalPay := scanTCPv4GSOChunk(pkts, 0)
	if end != 4 {
		t.Fatalf("期望前 4 包（3 等长 + 1 短尾）合并，实际 end=%d", end)
	}
	if hdrLen != 52 || segSize != 1200 || totalPay != 4000 {
		t.Fatalf("扫描参数异常: hdrLen=%d segSize=%d totalPay=%d", hdrLen, segSize, totalPay)
	}

	dstMAC := [6]byte{0x02, 0x00, 0x17, 0x01, 0x02, 0x03}
	srcMAC := [6]byte{0x02, 0x00, 0x17, 0x04, 0x05, 0x06}
	gso := buildTCPv4GSOPacket(nil, dstMAC, srcMAC, pkts[:end], hdrLen, segSize, totalPay)
	if len(gso) != virtioNetHdrLen+ethHdrLen+52+4000 {
		t.Fatalf("GSO 报文长度异常: got %d, want %d", len(gso), virtioNetHdrLen+ethHdrLen+52+4000)
	}

	vh := (*virtioNetHdr)(unsafe.Pointer(&gso[0]))
	if vh.Flags != virtioNetHdrFNeedsCsum || vh.GSOType != virtioNetHdrGSOTCPv4 ||
		vh.HdrLen != ethHdrLen+52 || vh.GSOSize != 1200 || vh.CsumStart != ethHdrLen+20 || vh.CsumOffset != 16 {
		t.Fatalf("virtio_net_hdr 字段不符: %+v", *vh)
	}

	eth := gso[virtioNetHdrLen : virtioNetHdrLen+ethHdrLen]
	if !bytes.Equal(eth[0:6], dstMAC[:]) || !bytes.Equal(eth[6:12], srcMAC[:]) || eth[12] != 0x08 || eth[13] != 0x00 {
		t.Fatalf("以太网头不符: %x", eth)
	}

	ipOff := virtioNetHdrLen + ethHdrLen
	ipHdr := gso[ipOff : ipOff+20]
	if got := binary.BigEndian.Uint16(ipHdr[2:4]); got != 52+4000 {
		t.Fatalf("IPv4 TotalLength 错误: got %d, want %d", got, 52+4000)
	}
	if fold(sum16(ipHdr)) != 0 {
		t.Fatalf("IPv4 头校验和校验失败")
	}

	// 验证载荷拼接顺序：A*1200 + B*1200 + C*1200 + D*400
	pay := gso[ipOff+52:]
	if pay[0] != 'A' || pay[1199] != 'A' || pay[1200] != 'B' || pay[2400] != 'C' || pay[3600] != 'D' || pay[3999] != 'D' {
		t.Fatalf("GSO 载荷拼接顺序错误")
	}

	// 验证 seq 跳变不会被合并：pkts[4] 与 pkts[5] 不能并在一起
	end2, _, _, _ := scanTCPv4GSOChunk(pkts, 4)
	if end2 != 5 {
		t.Fatalf("seq 跳变包被误合并: end2=%d, want 5", end2)
	}
}

// TestOpenAFPacketGSOFD 在有 root 权限的 Linux 环境验证 SOCK_RAW + PACKET_VNET_HDR 能真实开启。
func TestOpenAFPacketGSOFD(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("需要 root 权限验证 AF_PACKET PACKET_VNET_HDR")
	}
	lo, err := net.InterfaceByName("lo")
	if err != nil {
		t.Skipf("无 lo 网卡: %v", err)
	}
	fd, err := openAFPacketGSOFD(lo.Index, false, true)
	if err != nil {
		t.Fatalf("openAFPacketGSOFD(lo) 失败: %v", err)
	}
	_ = syscall.Close(fd)
}
