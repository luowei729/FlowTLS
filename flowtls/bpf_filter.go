package flowtls

// 本文件构造 Linux AF_PACKET 使用的经典 BPF（cBPF）过滤字节码。
//
// 为什么不加 linux build tag：
//   - 与 windivert_filter.go 同理，把「纯指令构造」和「syscall.Setsockopt 挂载」
//     拆开后，macOS/Windows 也能编译并运行字节级单测（内置 cBPF 解释器直接验证
//     每条跳转偏移与匹配逻辑），避免改错一条相对偏移导致线上静默丢包。
//
// 为什么必须挂 cBPF：
//   - AF_PACKET(SOCK_RAW, ETH_P_IP/IPV6) 默认捕获整机所有进出报文，包括本进程刚
//     发出去的伪 TCP 包、回源 TCP 大包、以及其他服务的流量。在 1 核 ARM 云主机上，
//     这些无关包每秒产生数万次 recvfrom 与堆拷贝，直接把单核 CPU 和 GC 打满。
//   - AF_PACKET(SOCK_DGRAM) 发送 socket 同样会因为 bind(ETH_P_IP) 收到内核克隆的
//     入包，没人读就会把 32MB Rmem 队列塞满。挂上「RET 0」可让内核第一条指令即丢弃。

// bpfInsn 与 Linux 内核 struct sock_filter 布局逐字段一致（8 字节）。
type bpfInsn struct {
	Code uint16
	Jt   uint8
	Jf   uint8
	K    uint32
}

// 经典 BPF 操作码与辅助常量（摘自 linux/filter.h，内核 ABI 永久稳定）。
const (
	bpfLD   = 0x00
	bpfLDX  = 0x01
	bpfJMP  = 0x05
	bpfRET  = 0x06

	bpfW = 0x00 // 32 位字
	bpfH = 0x08 // 16 位半字
	bpfB = 0x10 // 8 位字节

	bpfABS = 0x20 // 绝对偏移 pkt[k]
	bpfIND = 0x40 // 相对偏移 pkt[X + k]
	bpfMSH = 0xa0 // 4 * (pkt[k] & 0x0f)，用于计算变长 IPv4 头长度

	bpfJEQ  = 0x10 // A == k
	bpfJSET = 0x40 // (A & k) != 0
	bpfK    = 0x00

	// Linux cBPF 扩展偏移：SKF_AD_OFF (-0x1000) + SKF_AD_PKTTYPE (4)
	// 用 BPF_LD|BPF_B|BPF_ABS 加载 skb->pkt_type（0=HOST, 4=OUTGOING）。
	bpfAncPktType = 0xfffff004
	pktTypeOut    = 4 // PACKET_OUTGOING

	// bpfAcceptAll 返回最大保留长度，确保 GRO 聚合大帧不会被 BPF 截断。
	bpfAcceptAll = 0x00040000 // 262144B，与 recvBufSize 对齐

	etherTypeIPv4 = 0x0800
	etherTypeIPv6 = 0x86dd
	etherTypeVLAN = 0x8100
	ipProtoTCP    = 6
)

func bpfStmt(code uint16, k uint32) bpfInsn {
	return bpfInsn{Code: code, K: k}
}

func bpfJump(code uint16, k uint32, jt, jf uint8) bpfInsn {
	return bpfInsn{Code: code, Jt: jt, Jf: jf, K: k}
}

// buildDropAllBPF 返回丢弃一切入包的单指令过滤器。
// 用于只发不收的 AF_PACKET sendFD，防止内核持续克隆 skb 填满接收队列。
func buildDropAllBPF() []bpfInsn {
	return []bpfInsn{
		bpfStmt(bpfRET|bpfK, 0),
	}
}

// buildRecvBPF 按角色与地址族构造 AF_PACKET recvFD 的内核过滤器。
//
// 过滤规则（严格不比上层 ParseFrame / matchPeer 更严，绝不误杀合法包）：
//   1. 丢弃 PACKET_OUTGOING（本机发出去的包；本机回环 lo 的接收副本是 PACKET_HOST，不受影响）；
//   2. 匹配 EtherType（IPv4=0x0800 / IPv6=0x86dd），同时兼容单层 802.1Q VLAN（0x8100）；
//   3. 只放行 TCP（IPv4 额外要求非后续分片，且用 MSH 兼容变长 IP 选项头）；
//   4. 服务端要求 tcp.dstPort == listenPort；
//      客户端要求 tcp.srcPort == serverPort && tcp.dstPort == sourcePort。
//
// 当端口参数为 0（如单测未指定端口）时返回 nil，调用方跳过挂载。
func buildRecvBPF(isV6 bool, role socketRole) []bpfInsn {
	if role.server {
		if role.listenPort == 0 {
			return nil
		}
		if isV6 {
			return buildIPv6TCPBPF(0, role.listenPort)
		}
		return buildIPv4TCPBPF(0, role.listenPort)
	}
	if role.serverPort == 0 || role.sourcePort == 0 {
		return nil
	}
	if isV6 {
		return buildIPv6TCPBPF(role.serverPort, role.sourcePort)
	}
	return buildIPv4TCPBPF(role.serverPort, role.sourcePort)
}

// buildIPv4TCPBPF 构造 IPv4+TCP 端口过滤字节码（兼容普通以太网与单层 802.1Q VLAN）。
// srcPort == 0 表示只过滤 dstPort（服务端模式）；两者皆非 0 时同时匹配（客户端模式）。
func buildIPv4TCPBPF(srcPort, dstPort uint16) []bpfInsn {
	checkSrc := srcPort != 0

	// 每条分支（无 VLAN 偏移 14 / 有 VLAN 偏移 18）的结构完全相同，
	// 长度固定便于计算相对跳转偏移：
	//   [0] LD B [l3+9]              -> IP proto
	//   [1] JEQ #6, 0, drop
	//   [2] LD H [l3+6]              -> flags + frag_off
	//   [3] JSET #0x1fff, drop, 0    -> 丢弃后续分片（确保存在 TCP 端口字段）
	//   [4] LDX 4*([l3]&0xf)         -> X = IPv4 头长
	//   (若 checkSrc):
	//   [5] LD H [X + l3 + 0]        -> TCP srcPort
	//   [6] JEQ #srcPort, 0, drop
	//   [+0] LD H [X + l3 + 2]       -> TCP dstPort
	//   [+1] JEQ #dstPort, accept, drop
	branchLen := 7
	if checkSrc {
		branchLen = 9
	}

	// 整体布局：
	//   0: LD B [SKF_AD_PKTTYPE]
	//   1: JEQ #PACKET_OUTGOING, ->drop, 0
	//   2: LD H [12]                 -> EtherType
	//   3: JEQ #0x0800, 0, ->vlanChk (jf = branchLen)
	//   4 .. 4+branchLen-1:          -> 无 VLAN 分支 (l3 = 14)
	//   vlanChk = 4 + branchLen:
	//      JEQ #0x8100, 0, ->drop
	//      LD H [16]                 -> 内层 EtherType
	//      JEQ #0x0800, 0, ->drop
	//      ...                       -> VLAN 分支 (l3 = 18)
	//   accept: RET #bpfAcceptAll
	//   drop:   RET #0
	vlanChkIdx := 4 + branchLen
	acceptIdx := vlanChkIdx + 3 + branchLen
	dropIdx := acceptIdx + 1

	insns := make([]bpfInsn, 0, dropIdx+1)
	// 0..1: 丢弃所有本机发出的包
	insns = append(insns,
		bpfStmt(bpfLD|bpfB|bpfABS, bpfAncPktType),
		bpfJump(bpfJMP|bpfJEQ|bpfK, pktTypeOut, uint8(dropIdx-2), 0),
	)
	// 2..3: 检查外层 EtherType
	insns = append(insns,
		bpfStmt(bpfLD|bpfH|bpfABS, 12),
		bpfJump(bpfJMP|bpfJEQ|bpfK, etherTypeIPv4, 0, uint8(vlanChkIdx-4)),
	)

	appendBranch := func(l3 uint32) {
		// proto == TCP
		cur := len(insns)
		insns = append(insns,
			bpfStmt(bpfLD|bpfB|bpfABS, l3+9),
			bpfJump(bpfJMP|bpfJEQ|bpfK, ipProtoTCP, 0, uint8(dropIdx-(cur+2))),
		)
		// 非后续分片
		cur = len(insns)
		insns = append(insns,
			bpfStmt(bpfLD|bpfH|bpfABS, l3+6),
			bpfJump(bpfJMP|bpfJSET|bpfK, 0x1fff, uint8(dropIdx-(cur+2)), 0),
		)
		// X = IHL * 4
		insns = append(insns, bpfStmt(bpfLDX|bpfB|bpfMSH, l3))
		if checkSrc {
			cur = len(insns)
			insns = append(insns,
				bpfStmt(bpfLD|bpfH|bpfIND, l3),
				bpfJump(bpfJMP|bpfJEQ|bpfK, uint32(srcPort), 0, uint8(dropIdx-(cur+2))),
			)
		}
		cur = len(insns)
		insns = append(insns,
			bpfStmt(bpfLD|bpfH|bpfIND, l3+2),
			bpfJump(bpfJMP|bpfJEQ|bpfK, uint32(dstPort), uint8(acceptIdx-(cur+2)), uint8(dropIdx-(cur+2))),
		)
	}

	// 普通以太网分支（l3 = 14）
	appendBranch(14)

	// 单层 802.1Q VLAN 检查
	cur := len(insns)
	insns = append(insns,
		bpfJump(bpfJMP|bpfJEQ|bpfK, etherTypeVLAN, 0, uint8(dropIdx-(cur+1))),
		bpfStmt(bpfLD|bpfH|bpfABS, 16),
		bpfJump(bpfJMP|bpfJEQ|bpfK, etherTypeIPv4, 0, uint8(dropIdx-(cur+3))),
	)
	// VLAN 分支（l3 = 18）
	appendBranch(18)

	// accept / drop 出口
	insns = append(insns,
		bpfStmt(bpfRET|bpfK, bpfAcceptAll),
		bpfStmt(bpfRET|bpfK, 0),
	)
	return insns
}

// buildIPv6TCPBPF 构造 IPv6+TCP 端口过滤字节码（兼容普通以太网与单层 802.1Q VLAN）。
// 与 ParseFrame 一致，只接受无扩展头的固定 40 字节 IPv6 头（Next Header == 6）。
func buildIPv6TCPBPF(srcPort, dstPort uint16) []bpfInsn {
	checkSrc := srcPort != 0

	// 每条分支长度：
	//   [0] LD B [l3+6]              -> Next Header
	//   [1] JEQ #6, 0, drop
	//   (若 checkSrc):
	//   [2] LD H [l3+40]             -> TCP srcPort
	//   [3] JEQ #srcPort, 0, drop
	//   [+0] LD H [l3+42]            -> TCP dstPort
	//   [+1] JEQ #dstPort, accept, drop
	branchLen := 4
	if checkSrc {
		branchLen = 6
	}

	vlanChkIdx := 4 + branchLen
	acceptIdx := vlanChkIdx + 3 + branchLen
	dropIdx := acceptIdx + 1

	insns := make([]bpfInsn, 0, dropIdx+1)
	insns = append(insns,
		bpfStmt(bpfLD|bpfB|bpfABS, bpfAncPktType),
		bpfJump(bpfJMP|bpfJEQ|bpfK, pktTypeOut, uint8(dropIdx-2), 0),
		bpfStmt(bpfLD|bpfH|bpfABS, 12),
		bpfJump(bpfJMP|bpfJEQ|bpfK, etherTypeIPv6, 0, uint8(vlanChkIdx-4)),
	)

	appendBranch := func(l3 uint32) {
		cur := len(insns)
		insns = append(insns,
			bpfStmt(bpfLD|bpfB|bpfABS, l3+6),
			bpfJump(bpfJMP|bpfJEQ|bpfK, ipProtoTCP, 0, uint8(dropIdx-(cur+2))),
		)
		if checkSrc {
			cur = len(insns)
			insns = append(insns,
				bpfStmt(bpfLD|bpfH|bpfABS, l3+40),
				bpfJump(bpfJMP|bpfJEQ|bpfK, uint32(srcPort), 0, uint8(dropIdx-(cur+2))),
			)
		}
		cur = len(insns)
		insns = append(insns,
			bpfStmt(bpfLD|bpfH|bpfABS, l3+42),
			bpfJump(bpfJMP|bpfJEQ|bpfK, uint32(dstPort), uint8(acceptIdx-(cur+2)), uint8(dropIdx-(cur+2))),
		)
	}

	appendBranch(14)

	cur := len(insns)
	insns = append(insns,
		bpfJump(bpfJMP|bpfJEQ|bpfK, etherTypeVLAN, 0, uint8(dropIdx-(cur+1))),
		bpfStmt(bpfLD|bpfH|bpfABS, 16),
		bpfJump(bpfJMP|bpfJEQ|bpfK, etherTypeIPv6, 0, uint8(dropIdx-(cur+3))),
	)
	appendBranch(18)

	insns = append(insns,
		bpfStmt(bpfRET|bpfK, bpfAcceptAll),
		bpfStmt(bpfRET|bpfK, 0),
	)
	return insns
}
