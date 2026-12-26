package flowtls

// 本文件是 legacy-rust:src/faketcp/packet.rs 的逐函数翻译。
//
// 对应关系：
//
//	TCP_FIN/TCP_SYN/TCP_RST/TCP_PSH/TCP_ACK  → TCPFIN/TCPSYN/TCPRST/TCPPSH/TCPACK
//	IPID_MARK / IPID_LOW_MASK                → IPIDMark / IPIDLowMask
//	ipid_mark / next_ipid / random_ipid      → IPIDMarkOf / NextIPID / RandomIPID
//	ParsedPacket                             → ParsedPacket
//	sum16 / fold                             → sum16 / fold
//	parse_frame                              → ParseFrame
//	TS_OPT_LEN / TCP_HDR_WITH_TS / WSCALE    → TSOptLen / TCPHdrWithTS / WScale
//	write_ts_option                          → writeTSOption
//	syn_options                              → SynOptions
//	TcpSeg                                   → TcpSeg
//	TcpClock::{new,new_at,tsval,observe}     → TcpClock/{NewTcpClock,NewTcpClockAt,TSVal,Observe}
//	advertised_window                        → AdvertisedWindow
//	seq_len                                  → seqLen
//	build_packet / build_packet_into         → BuildPacket / BuildPacketInto
//
// 刻意**不**引入 Rust 没有的抽象：没有 AppendPacket，没有"零拷贝视图"之类。
// Rust 的 build_packet_into 是「把 out 调整到 total_len 再从偏移 0 覆写」，
// 本实现同样如此（不是追加）。

import (
	"crypto/rand"
	"encoding/binary"
	mrand "math/rand/v2"
	"net/netip"
	"time"
)

// TCP 标志位定义，构造和解析时共用，避免魔法数字散落各处。
const (
	TCPFIN uint8 = 0x01
	TCPSYN uint8 = 0x02
	// TCPRST 当前不主动发（连接拆除用 FIN），保留常量供解析侧比对。
	TCPRST uint8 = 0x04
	TCPPSH uint8 = 0x08
	TCPACK uint8 = 0x10
)

// ---- TCP ISN 分流标记 ----
//
// # 为什么不用 IP ID
//
// 本协议必须在两端把伪造包挡在内核 TCP 栈之外（服务端防内核回
// SYN-ACK/RST，客户端防内核回 RST），而防火墙需要一个「静态可匹配」的特征。
//
// 早期实现把标记放在 **IP ID 高字节**。这在真实网络里**不可靠**：
// 中间设备会改写 IP ID —— RFC 6528 要求用它做防侧信道 hash，而多数
// NAT / 云网关实现得更粗暴，直接随机化或用计数器覆盖。
//
// 2026-11-28 三角测量实测（同一客户端二进制，只换目标）：
//
//	家宽 198.51.100.7 → tk3:8443     IP ID 保留    隧道正常
//	hk1 203.0.113.10  → sg1:8443     IP ID 保留    隧道正常
//	hk1 203.0.113.10  → tk3:8443     IP ID 被随机化  握手超时
//
// 同一台 hk1、同一条出向链路，差别只在中间路径有没有改写 IP ID 的设备。
// 一旦被改写：nft 的 drop 规则不命中 → 伪包进内核 → 内核回 SYN-ACK/RST
// → 客户端看到一个抢答的陌生 TCP 栈 → 隧道彻底不通，且日志上毫无线索。
//
// # 为什么选 TCP 序列号
//
// 需要满足三条：① 中间设备绝不改写；② 不改变协议语义；③ 内核能静态匹配。
//
//	字段              ①不被改写  ②语义无影响  ③可静态匹配
//	IP ID             ✗ 会被随机化  ✓           ✓
//	TCP 窗口          △ NAT 可能改  ✓           ✓
//	wscale            ✗ 必须像真 Linux（AGENTS 已否决）
//	TCP 时间戳        ✓ 改了破坏 PAWS  △ nft 要算选项偏移，脆弱
//	TCP 序列号 ISN    ✓ 改了 TCP 就废了  ✓          ✓
//
// **ISN 是唯一同时满足三条的载体**：任何中间设备改写序列号都会立刻破坏
// TCP 自身（它自己也要靠序列号做重传与去重），所以现实中没有设备会动它。
//
// 而 ISN 本来就是随机数（Linux 用 `hash(四元组) + 时间` 生成），从未规定
// 低位必须是什么。指定低 16 位不改变任何语义，握手仍完全符合 RFC 793。
//
// # 为什么比 IP ID 更隐蔽
//
//	IP ID 标记：**每一个包**都带（高字节恒定），DPI 抓几百个包就能统计出
//	            这个特征。
//	ISN 标记：  只有 **SYN 一个包**带；后续数据包的 seq 从 ISN+1 正常递增，
//	            低位立刻打散，看不出规律。
//
// 标记值从 password 派生（见 mark.go），每个部署不同 —— DPI 无法写出一条
// 通用规则命中所有部署（AGENTS 约束 18）。
//
// # 16 位而不是 8 位
//
// IP ID 只能用高字节（低字节按包递增），256 个值 → 真实探测流量有
// 1/256 ≈ 0.39% 的概率被误 DROP（表现为「探测偶尔无响应」）。
// ISN 可以自由用低 16 位，65536 个值 → 误判率 1/65536 ≈ 0.0015%。

// ISNMarkMask 是 ISN 里承载标记的位区间（低 16 位）。
const ISNMarkMask uint32 = 0x0000_FFFF

// ApplyISNMark 把标记写进 ISN 的低 16 位，保留高 16 位的随机性。
//
// 为什么不整个 ISN 定死：ISN 需要足够随机性（RFC 6528 的初衷是防序列号
// 预测攻击）。固定低 16 位后仍有 2^16 种取值 × 高 16 位随机，且这个 ISN
// 只在 SYN 上用一次（后续 seq 从 ISN+1 递增），无法据此预测后续序列号。
func ApplyISNMark(isn uint32, mark uint16) uint32 {
	return (isn &^ ISNMarkMask) | uint32(mark)
}

// ISNMarkOf 取出 ISN 里的标记；0 表示未携带。
func ISNMarkOf(seq uint32) uint16 {
	return uint16(seq & ISNMarkMask)
}

// RandomISN 返回一个随机 ISN（不含标记）。
func RandomISN() uint32 {
	return randomUint32()
}

// NextIPID 推进 IP ID 计数器。
//
// **不再承载任何标记**：IP ID 现在就是普通的每包递增序号，与真实 Linux
// 的行为一致（Linux 用 per-destination 计数器）。承载标记的责任已移到
// TCP ISN（见上方长注释）。
//
// 保留为函数而不是内联 `cur+1`：README 与 DEVTIPS 里多处引用这个名字，
// 且回绕语义（uint16 自然回绕）值得有一个说明位置。
func NextIPID(cur uint16) uint16 {
	return cur + 1 // uint16 自然回绕，与内核行为一致
}

// ParsedPacket 是解析后的 IPv4/IPv6 + TCP 报文视图。
//
// Payload 直接借用接收缓冲区，零拷贝。
// 部分字段当前没有读取（Ack/Window/TSecr），但保留它们是有意的：
// 排查伪装效果时要能直接从解析结果核对窗口值和时间戳回显。
type ParsedPacket struct {
	Src, Dst         netip.Addr
	SrcPort, DstPort uint16
	Seq, Ack         uint32
	Flags            uint8
	// IPID 只对 IPv4 有意义；IPv6 头没有 ID 字段，恒为 0。
	//
	// 分流早已不用它（改用 TCP ISN，见 mark.go），
	// 保留字段只为「抓包对照」时能看清对端设了什么值。
	IPID uint16
	// Window 是 TCP 窗口字段（未经 wscale 放大）
	Window uint16
	// WScale 是 TCP 选项里的窗口缩放因子（kind=3）；-1 表示未携带。
	//
	// 与 Rust 的 Option<u8> 对应：Go 用 -1 表示 None。
	// 服务端靠它分流（客户端的 NAT 会改写 IP ID，但不动 TCP 选项）。
	WScale int
	// TSVal/TSecr 是 TCP 时间戳选项；HasTS 表示是否存在。
	// TSVal 必须回显到回包的 TSecr 里，否则对端/中间盒会认为时间戳不合法。
	TSVal, TSecr uint32
	HasTS        bool
	// SACKs 记录 TCP SACK 选项（kind=5，RFC 2018）携带的已收到不连续字节区间 [left, right)，
	// 最多解析 4 组，零堆分配。直连 FakeTCP 对端从不发 SACK，SACKCount 恒为 0；
	// 经 Split-TCP 透明代理时，透明代理靠它精确通告缺失的 TCP 段空洞。
	SACKs     [4][2]uint32
	SACKCount int
	Payload   []byte
}

// sum16 做 16 位反码求和，IP 头和 TCP 伪头校验共用。
//
// 采用 8 字节循环展开（累加到 uint64 避免 32 位进位检查），
// 相比逐 2 字节循环在 64 位 ARM/x86 上可提速 3~4 倍，数学结果与逐 16 位累加完全等价。
func sum16(data []byte) uint32 {
	var sum uint64
	i := 0
	n := len(data)
	for ; i+8 <= n; i += 8 {
		sum += uint64(binary.BigEndian.Uint16(data[i:i+2])) +
			uint64(binary.BigEndian.Uint16(data[i+2:i+4])) +
			uint64(binary.BigEndian.Uint16(data[i+4:i+6])) +
			uint64(binary.BigEndian.Uint16(data[i+6:i+8]))
	}
	for ; i+2 <= n; i += 2 {
		sum += uint64(binary.BigEndian.Uint16(data[i : i+2]))
	}
	// 奇数长度时最后一个字节补到高 8 位
	if i < n {
		sum += uint64(data[i]) << 8
	}
	// 折叠高 32 位到低 32 位（返回 uint32 保持既有签名不变）
	for sum>>32 != 0 {
		sum = (sum & 0xFFFFFFFF) + (sum >> 32)
	}
	return uint32(sum)
}

// fold 把 32 位累加和折叠成 16 位反码，作为最终校验和。
func fold(sum uint32) uint16 {
	for sum>>16 != 0 {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	return ^uint16(sum)
}

// ParseFrame 解析 AF_PACKET 收到的以太网帧，提取 IPv4/IPv6 + TCP 视图。
//
// 支持无分片的 IPv4 与无扩展头的 IPv6 单播报文；
// 分片、带扩展头、非 TCP 一律返回 false。
//
// **IPv6 扩展头直接拒绝而不是跳过**：本协议自己构造的包永远不带扩展头
// （BuildPacketInto 只写 40 字节固定头），所以正常流量不会走到这条路径。
// 而跳过扩展头要处理长度可变的链式结构，任何一处算错都会让后续偏移错位 ——
// 那种错误会把无关流量解析成「看起来合理」的伪包，比直接拒绝危险得多。
func ParseFrame(frame []byte) (ParsedPacket, bool) {
	var zero ParsedPacket
	// 以太网头最短 14 字节
	if len(frame) < 14 {
		return zero, false
	}
	// 跳过目的 MAC(6) + 源 MAC(6)，读 EtherType
	off := 12
	etherType := binary.BigEndian.Uint16(frame[off : off+2])
	off += 2
	// 处理单层 802.1Q VLAN 标签，部分云主机/虚拟化环境会带
	if etherType == 0x8100 {
		if len(frame) < off+4 {
			return zero, false
		}
		etherType = binary.BigEndian.Uint16(frame[off+2 : off+4])
		off += 4
	}
	switch etherType {
	case 0x0800:
		return parseIPv4TCP(frame[off:])
	case 0x86dd:
		return parseIPv6TCP(frame[off:])
	default:
		return zero, false
	}
}

// parseIPv4TCP 解析 IPv4 + TCP（无分片）。
func parseIPv4TCP(ip []byte) (ParsedPacket, bool) {
	var zero ParsedPacket
	if len(ip) < IPHdrLen {
		return zero, false
	}
	if ip[0]>>4 != 4 {
		return zero, false
	}
	// IHL 以 4 字节为单位，正常是 5（20 字节）
	ihl := int(ip[0]&0x0F) * 4
	if ihl < 20 || len(ip) < ihl {
		return zero, false
	}
	totalLen := int(binary.BigEndian.Uint16(ip[2:4]))
	if totalLen < ihl || totalLen > len(ip) {
		return zero, false
	}
	// 分片报文直接丢弃：QUIC 数据报必须保持单包，否则无法按记录解析
	if binary.BigEndian.Uint16(ip[6:8])&0x3fff != 0 {
		return zero, false
	}
	// 协议号必须为 6（TCP）
	if ip[9] != 6 {
		return zero, false
	}
	var srcOct, dstOct [4]byte
	copy(srcOct[:], ip[12:16])
	copy(dstOct[:], ip[16:20])
	return parseTCPHeader(ip[ihl:totalLen], netip.AddrFrom4(srcOct),
		netip.AddrFrom4(dstOct), binary.BigEndian.Uint16(ip[4:6]))
}

// parseIPv6TCP 解析 IPv6 + TCP（固定头，无扩展头）。
func parseIPv6TCP(ip []byte) (ParsedPacket, bool) {
	var zero ParsedPacket
	if len(ip) < IPv6HdrLen {
		return zero, false
	}
	if ip[0]>>4 != 6 {
		return zero, false
	}
	// Next Header 在固定头偏移 6；必须是 TCP。
	// 6/17/43/44/50/51/60 都是扩展头，一律拒绝（见 ParseFrame 注释）。
	if ip[6] != 6 {
		return zero, false
	}
	payloadLen := int(binary.BigEndian.Uint16(ip[4:6]))
	totalLen := IPv6HdrLen + payloadLen
	if totalLen > len(ip) {
		return zero, false
	}
	var srcOct, dstOct [16]byte
	copy(srcOct[:], ip[8:24])
	copy(dstOct[:], ip[24:40])
	return parseTCPHeader(ip[IPv6HdrLen:totalLen], netip.AddrFrom16(srcOct),
		netip.AddrFrom16(dstOct), 0)
}

// parseTCPHeader 解析 TCP 头与选项，ipID 只对 IPv4 传入非零值。
//
// 两种 IP 版本共用这一段：TCP 头与选项的解析完全相同，
// 分开放两份必然会在「改一处忘另一处」时表现出只在某个地址族上失灵。
func parseTCPHeader(tcp []byte, src, dst netip.Addr, ipID uint16) (ParsedPacket, bool) {
	var zero ParsedPacket
	if len(tcp) < 20 {
		return zero, false
	}
	dataOff := int(tcp[12]>>4) * 4
	if dataOff < 20 || len(tcp) < dataOff {
		return zero, false
	}

	p := ParsedPacket{
		Src:     src,
		Dst:     dst,
		SrcPort: binary.BigEndian.Uint16(tcp[0:2]),
		DstPort: binary.BigEndian.Uint16(tcp[2:4]),
		Seq:     binary.BigEndian.Uint32(tcp[4:8]),
		Ack:     binary.BigEndian.Uint32(tcp[8:12]),
		Flags:   tcp[13],
		IPID:    ipID,
		Window:  binary.BigEndian.Uint16(tcp[14:16]),
		WScale:  -1,
	}
	// 解析 TCP 选项里的窗口缩放因子（kind=3）与时间戳（kind=8）。
	// 解析器与 Rust 逐条一致：EOL 直接 break，NOP 前进一字节，
	// 长度非法也 break（宽松，宁可放过不可错杀）。
	for i := 20; i < dataOff; {
		kind := tcp[i]
		if kind == 0 { // EOL
			break
		}
		if kind == 1 { // NOP
			i++
			continue
		}
		if i+1 >= dataOff {
			break
		}
		l := int(tcp[i+1])
		if l < 2 || i+l > dataOff {
			break
		}
		if kind == 3 && l == 3 {
			p.WScale = int(tcp[i+2])
		}
		// SACK 块：kind=5，长度按 RFC 2018 必为 2 + 8*k（k >= 1），每组为 [leftEdge, rightEdge)
		if kind == 5 && l >= 10 && (l-2)%8 == 0 {
			for off := i + 2; off+8 <= i+l && p.SACKCount < len(p.SACKs); off += 8 {
				p.SACKs[p.SACKCount][0] = binary.BigEndian.Uint32(tcp[off : off+4])
				p.SACKs[p.SACKCount][1] = binary.BigEndian.Uint32(tcp[off+4 : off+8])
				p.SACKCount++
			}
		}
		// 时间戳：kind=8 len=10，后跟 TSval(4) + TSecr(4)
		if kind == 8 && l == 10 {
			p.TSVal = binary.BigEndian.Uint32(tcp[i+2 : i+6])
			p.TSecr = binary.BigEndian.Uint32(tcp[i+6 : i+10])
			p.HasTS = true
		}
		i += l
	}
	p.Payload = tcp[dataOff:]
	return p, true
}

const (
	// TSOptLen 是数据段携带的 TCP 时间戳选项长度：
	// `nop,nop,kind=8,len=10,TSval(4),TSecr(4)`，12 字节，正好 4 字节对齐。
	TSOptLen = 12
	// TCPHdrWithTS 是帧里数据段的最大 TCP 头长度（20 基础 + 12 时间戳）。
	TCPHdrWithTS = 20 + TSOptLen
	// IPHdrLen 是 IPv4 基础头长度。
	IPHdrLen = 20
	// IPv6HdrLen 是 IPv6 固定头长度。
	//
	// **IPv6 头没有校验和、没有 IP ID、没有选项**：
	// 长度固定 40 字节，扩展头链不参与（我们从不发送扩展头，
	// 解析侧也直接拒绝，见 ParseFrame）。
	IPv6HdrLen = 40

	// WScale 是伪 SYN / SYN-ACK 携带的 TCP 窗口缩放因子。
	//
	// **必须与 Rust 一致（9），不要改。**
	// 真实 Linux 实测值就是 9；早期用 12（256MB 窗口）是明显异常值，
	// 任何 DPI 都能一眼判定。分流由 IP ID 高字节承担（见 IPIDMark）。
	WScale uint8 = 9
)

// writeTSOption 写一个 TCP 时间戳选项到 dst（必须正好 12 字节）。
// 开头两个 NOP 是为了对齐，和 Linux 的 `nop,nop,TS val .. ecr ..` 逐字节一致。
func writeTSOption(dst []byte, tsval, tsecr uint32) {
	dst[0] = 0x01 // NOP
	dst[1] = 0x01 // NOP
	dst[2] = 0x08 // kind = 时间戳
	dst[3] = 0x0a // len = 10
	binary.BigEndian.PutUint32(dst[4:8], tsval)
	binary.BigEndian.PutUint32(dst[8:12], tsecr)
}

// SynOptions 构造 SYN / SYN-ACK 的 TCP 选项（20 字节，与真实 Linux 开启
// 时间戳后完全一致）：MSS 1460 + SACK permitted + TS + NOP + wscale 9。
//
// 地址族相关的 MSS 请用 SynOptionsFor；本函数保留给 IPv4 默认值与既有测试。
//
// 字节布局（相对选项起点）：
//
//	 0..4   02 04 05 b4             MSS 1460
//	 4..6   04 02                   SACK permitted
//	 6..16  08 0a <tsval> <tsecr>   TCP 时间戳
//	16..17  01                      NOP
//	17..20  03 03 09                window scale = 9
func SynOptions(tsval, tsecr uint32) [20]byte {
	var o [20]byte
	copy(o[0:4], []byte{0x02, 0x04, 0x05, 0xb4}) // MSS 1460
	copy(o[4:6], []byte{0x04, 0x02})             // SACK permitted
	o[6] = 0x08                                  // TS kind
	o[7] = 0x0a                                  // TS len = 10
	binary.BigEndian.PutUint32(o[8:12], tsval)
	binary.BigEndian.PutUint32(o[12:16], tsecr)
	o[16] = 0x01 // NOP 对齐
	o[17] = 0x03 // wscale kind
	o[18] = 0x03 // wscale len = 3
	o[19] = WScale
	return o
}

// SynOptionsFor 按目标地址族构造 SYN / SYN-ACK 选项。
//
// IPv4 的最大段长是 1500 - 20(IP) - 20(TCP) = 1460；
// IPv6 是 1500 - 40(IPv6) - 20(TCP) = 1440。
// 之前 IPv6 的 SYN-ACK 也填 1460，与真实 IPv6 主机不符，可作为伪造特征被识别。
func SynOptionsFor(dstIP netip.Addr, tsval, tsecr uint32) [20]byte {
	o := SynOptions(tsval, tsecr)
	if dstIP.Unmap().Is6() {
		// MSS 占选项前 4 字节：kind=2, len=4, 值(2 字节)
		binary.BigEndian.PutUint16(o[2:4], 1440)
	}
	return o
}

// TcpSeg 是构造一个 TCP 段所需的全部可变字段。
// 用结构体而不是十几个参数，避免调用点错位。
type TcpSeg struct {
	Seq, Ack uint32
	Flags    uint8
	IPID     uint16
	// Window 是通告窗口（未经 wscale 放大）
	Window uint16
	TSVal  uint32
	TSecr  uint32
	// NoTS 为 true 且 Options 为空时，构造 20 字节纯标准 TCP 头（不自动附加 TS 选项），
	// 用于适配剥离 TCP Timestamp 选项的有状态防火墙或中间盒。
	NoTS bool
	// Options 是 SYN / SYN-ACK 的完整选项表；数据包与纯 ACK 留空，
	// 由构造函数自动追加 12 字节时间戳选项（除非 NoTS=true）。
	Options []byte
	Payload []byte
}

// TcpClock 是一条伪造 TCP 连接的时间戳时钟。
//
// 真实 TCP 的 TSval 是「内核启动以来的毫秒数 + 随机偏移」，单调递增；
// TSecr 回显对端最近一次的 TSval。中间盒与时间戳校验类 DPI 会检查：
// 1) TSval 单调不回退；2) TSecr 必须等于自己最近发出的 TSval。
type TcpClock struct {
	// t0 是连接建立时刻，用于计算已过去的毫秒数
	t0 time.Time
	// base 是随机基准值，让每条连接的 TSval 起点不同
	base uint32
	// PeerTS 是对端最近一次的 TSval，回包时填进 TSecr
	PeerTS uint32
}

// NewTcpClock 用随机基准构造（客户端用）。
func NewTcpClock() *TcpClock {
	return &TcpClock{t0: time.Now(), base: mrand.Uint32()}
}

// NewTcpClockAt 用指定的 TSval 基准构造（服务端用）。
//
// 为什么需要它：同一条连接里所有报文的 TSval 必须**单调不减**
// （RFC 7323 的 PAWS 靠这个丢旧包）。握手阶段的 SYN-ACK 与 ServerHello
// 由服务端直接发、不走时钟；如果连接建立后再取随机基准，
// 第一个数据包的 TSval 就可能小于握手包，出现「时间戳回退」——
// 这是时间戳类 DPI 最容易抓的伪造特征。传握手用的 TSval（+2 留空隙）即可。
func NewTcpClockAt(base uint32) *TcpClock {
	return &TcpClock{t0: time.Now(), base: base}
}

// TSVal 返回当前应发送的 TSval，步长是真实毫秒数（不回退）。
func (c *TcpClock) TSVal() uint32 {
	return c.base + uint32(time.Since(c.t0).Milliseconds())
}

// Observe 记录对端的时间戳，供后续回包回显。
//
// 按 RFC 7323 PAWS 的单调规则忽略回退的时间戳：乱序重传的旧包携带的
// TSval 可能小于已记录值，直接覆盖会让后续回包的 TSecr 回退，
// 成为时间戳类 DPI 可立即识别的伪造特征。
func (c *TcpClock) Observe(tsval uint32, ok bool) {
	if !ok {
		return
	}
	// 32 位回绕安全的符号比较：tsval 比当前值新（或首包 PeerTS=0）就更新。
	if c.PeerTS == 0 || int32(tsval-c.PeerTS) > 0 {
		c.PeerTS = tsval
	}
}

// AdvertisedWindow 根据「已收下但还没被上层消费的字节数」计算要通告的窗口
// （未缩放值）。
//
// 恒为 65535 是明显的伪造特征：真实 TCP 的窗口会随接收缓冲占用持续变化。
// 按真实语义计算：接收缓冲总量（与 QUIC 的 receive_window 一致，16MB）
// 减去未消费字节，再换算回未缩放值。空载时正好是 16MB >> 9 = 32768，
// 与真实 Linux 在 16MB rmem 下的通告值一致。
func AdvertisedWindow(unread int) uint16 {
	// 接收缓冲总量，与 quic/config.go 里的 receive_window 对齐
	const rcvTotal = 16 * 1024 * 1024
	free := rcvTotal - unread
	if free < 0 {
		free = 0
	}
	// 换算回未缩放值；至少保留 1，避免声明零窗口把对端卡死
	w := free >> WScale
	if w < 1 {
		return 1
	}
	if w > 65535 {
		return 65535
	}
	return uint16(w)
}

// seqLen 计算一个 TCP 段占用的序号长度（SYN 与 FIN 各占 1）。
func seqLen(flags uint8, payloadLen int) uint32 {
	n := uint32(payloadLen)
	if flags&(TCPSYN|TCPFIN) != 0 {
		n++
	}
	return n
}

// BuildPacket 构造一个完整的 IP + TCP 报文（不含以太网头）。
//
// 地址族由 dstIP 决定：IPv4 写 20 字节头（带校验和），
// IPv6 写 40 字节固定头（无校验和）。
// 分配一块刚好够用的缓冲；热路径请用 BuildPacketInto 复用缓冲。
func BuildPacket(srcIP, dstIP netip.Addr, srcPort, dstPort uint16, seg TcpSeg) []byte {
	optsLen := TSOptLen
	if len(seg.Options) != 0 {
		optsLen = len(seg.Options)
	}
	ipHdrLen := IPHdrLen
	if dstIP.Is6() && !dstIP.Is4In6() {
		ipHdrLen = IPv6HdrLen
	}
	out := make([]byte, 0, ipHdrLen+20+optsLen+len(seg.Payload))
	return BuildPacketInto(out, srcIP, dstIP, srcPort, dstPort, seg)
}

// BuildPacketInto 把一个完整的 IP + TCP 报文写进 out。
//
// **语义与 Rust `build_packet_into` 一致：把 out 调整到 total_len，
// 然后从偏移 0 覆写（不是 append）。** 这样稳态可以复用同一块缓冲：
// 传入 out[:0] 或已用过的切片都能工作（cap 足够时不重新分配）。
//
// 选项为空 = 数据包/纯 ACK，统一带 12 字节时间戳；
// 否则用调用方给的完整选项表（SYN / SYN-ACK）。
//
// **地址族跟 dstIP 走，不看 srcIP**：dstIP 决定了包要发到哪里，
// 而 srcIP 在「配置写错被自动纠正」的路径上可能还是旧值。
// 两者不一致时以 dst 为准至少能保证包发得出去（源地址会在
// newRawSocket 里被纠正到同族）。
func BuildPacketInto(out []byte, srcIP, dstIP netip.Addr, srcPort, dstPort uint16, seg TcpSeg) []byte {
	autoTS := len(seg.Options) == 0 && !seg.NoTS
	headerLen := TCPHdrWithTS
	if !autoTS {
		headerLen = 20 + len(seg.Options)
	}
	tcpLen := headerLen + len(seg.Payload)

	// IPv6 判定先统一 Unmap，避免 ::ffff:1.2.3.4 这种 4-in-6 地址走 IPv4 分支时
	// 直接调用 As4() 触发 panic（netip.Addr.As4 仅接受纯 IPv4）。
	srcIP = srcIP.Unmap()
	dstIP = dstIP.Unmap()
	isV6 := dstIP.Is6()
	ipHdrLen := IPHdrLen
	if isV6 {
		ipHdrLen = IPv6HdrLen
	}
	totalLen := ipHdrLen + tcpLen

	// 复用容量：resize 只改长度，已分配的堆内存保留；下面每个字节都会被覆盖，
	// 因此不需要先清零（少一次 memset）。
	if cap(out) < totalLen {
		out = make([]byte, totalLen)
	} else {
		out = out[:totalLen]
	}

	// 伪头缓冲按最大需求（IPv6 的 40 字节）在栈上开，
	// 两个分支共用，避免在热路径上多一次分配。
	var pseudo [40]byte
	var pseudoLen int

	if isV6 {
		// ---- IPv6 固定头 ----
		//
		// 没有校验和、没有 ID、没有 DF 位：这些字段在 v6 里根本不存在，
		// 抄 IPv4 的写法会写出损坏的包。
		src16 := srcIP.As16()
		dst16 := dstIP.As16()
		out[0] = 0x60 // 版本 6，无流量类别（TOS 等价位全 0，与普通站点流量一致）
		// 显式清零 Traffic Class 低 4 位与 Flow Label 20 位：
		// out 是复用的缓冲，不覆写会残留上一次报文的脏字节。
		out[1], out[2], out[3] = 0, 0, 0
		binary.BigEndian.PutUint16(out[4:6], uint16(tcpLen)) // payload length
		out[6] = 6                                           // next header = TCP
		out[7] = 64                                          // hop limit，与 IPv4 的 TTL 64 对齐
		copy(out[8:24], src16[:])
		copy(out[24:40], dst16[:])

		// 伪头：源(16) + 目的(16) + 长度(4) + 零(3) + next header(1)
		copy(pseudo[0:16], src16[:])
		copy(pseudo[16:32], dst16[:])
		binary.BigEndian.PutUint32(pseudo[32:36], uint32(tcpLen))
		pseudo[39] = 6
		pseudoLen = 40
	} else {
		// ---- IPv4 头 ----
		// 防御：若 srcIP 尚未纠正到同族，用零地址兜底而不是让 As4() panic。
		var srcOct [4]byte
		if srcIP.Is4() {
			srcOct = srcIP.As4()
		}
		dstOct := dstIP.As4()
		out[0] = 0x45 // 版本 4，头长 5*4=20
		out[1] = 0    // TOS 普通
		binary.BigEndian.PutUint16(out[2:4], uint16(totalLen))
		binary.BigEndian.PutUint16(out[4:6], seg.IPID)
		binary.BigEndian.PutUint16(out[6:8], 0x4000) // DF 位，禁止分片
		out[8] = 64                                  // TTL
		out[9] = 6                                   // TCP
		out[10], out[11] = 0, 0                      // 校验和先占位
		copy(out[12:16], srcOct[:])
		copy(out[16:20], dstOct[:])
		binary.BigEndian.PutUint16(out[10:12], fold(sum16(out[:IPHdrLen])))

		// 伪头：源(4) + 目的(4) + 零(1) + 协议(1) + TCP 长度(2)
		copy(pseudo[0:4], srcOct[:])
		copy(pseudo[4:8], dstOct[:])
		pseudo[9] = 6
		binary.BigEndian.PutUint16(pseudo[10:12], uint16(tcpLen))
		pseudoLen = 12
	}

	// ---- TCP 头 ----
	t := out[ipHdrLen : ipHdrLen+headerLen]
	binary.BigEndian.PutUint16(t[0:2], srcPort)
	binary.BigEndian.PutUint16(t[2:4], dstPort)
	binary.BigEndian.PutUint32(t[4:8], seg.Seq)
	binary.BigEndian.PutUint32(t[8:12], seg.Ack)
	// 数据偏移按 4 字节为单位，包含选项
	t[12] = byte(headerLen/4) << 4
	t[13] = seg.Flags
	// 窗口必须随接收缓冲变化，恒为 65535 是明显的伪造特征。
	binary.BigEndian.PutUint16(t[14:16], seg.Window)
	t[16], t[17] = 0, 0 // 校验和占位
	t[18], t[19] = 0, 0 // 紧急指针
	if autoTS {
		writeTSOption(t[20:TCPHdrWithTS], seg.TSVal, seg.TSecr)
	} else {
		copy(t[20:], seg.Options)
	}

	// 载荷拷贝到 TCP 头之后
	copy(out[ipHdrLen+headerLen:], seg.Payload)

	// ---- TCP 校验和（伪头 + TCP 头 + 载荷，全程零额外拷贝）----
	//
	// 伪头已经在上面按地址族填好（12 字节 v4 / 40 字节 v6）。
	// TCP 头里的校验和字段此刻是 0，正好符合反码求和规则；
	// TCP 头与载荷在 out 中是连续的，一次遍历覆盖两段。
	sum := sum16(pseudo[:pseudoLen]) + sum16(out[ipHdrLen:totalLen])
	binary.BigEndian.PutUint16(out[ipHdrLen+16:ipHdrLen+18], fold(sum))

	return out
}

// randomUint32 生成一个随机 32 位值。
//
// 用途：伪造 TCP 的初始序号（ISN）。真实 TCP 的 ISN 是随机化的，
// 固定值会让连接可被预测，也是中间盒判定「非真实栈」的明显特征。
func randomUint32() uint32 { return mrand.Uint32() }

// newNoncePrefix 生成 4 字节随机 nonce 前缀（供 codec 使用）。
func newNoncePrefix() [4]byte {
	var p [4]byte
	if _, err := rand.Read(p[:]); err != nil {
		// crypto/rand 在 Linux 上不会失败；真失败时退回数学随机，
		// 至少保证进程能起来（nonce 唯一性由计数器单调性兜底）。
		binary.BigEndian.PutUint32(p[:], mrand.Uint32())
	}
	return p
}
