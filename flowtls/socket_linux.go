//go:build linux

package flowtls

// 本文件是 legacy-rust:src/faketcp/socket.rs 的逐函数翻译。
//
// 对应关系：
//
//	RawSocket::new_with_local      → newRawSocket
//	RawSocket::dest_addr           → (内联在 send / sendBatch 里)
//	RawSocket::send                → (*rawSocket).Send
//	RawSocket::send_batch          → (*rawSocket).SendBatch
//	RawSocket::recv                → (*rawSocket).Recv
//	impl Drop for RawSocket        → (*rawSocket).Close
//	default_route                  → defaultRoute
//	resolve_neighbor_mac           → resolveNeighborMAC
//	arp_lookup                     → arpLookup
//	trigger_arp                    → triggerARP
//	local_ip_for                   → localIPFor
//
// 只用标准库 syscall：sing-box 锁定的 x/sys 版本里 Sendmmsg 等符号已变动，
// 且它的 go 指令会顶高整个模块的 Go 版本。标准库足够覆盖本层所需。
//
// ## 发送路径：服务端 AF_PACKET，客户端 IPPROTO_RAW（默认）
//
// v1 起这份代码一直**实际上走 IPPROTO_RAW**：`arpLookup` 照抄 Rust 的
// `u32::from_str_radix("0x2", 16)`，而 `/proc/net/arp` 的 Flags 列带 "0x" 前缀，
// 解析必然失败 → `next_hop_mac` 恒为全零 → AF_PACKET 发送 fd 从未被创建。
//
// 代价是一笔已经量到的建连开销：`resolveNeighborMAC` 在 ARP 查不到时会
// triggerARP + 25×20ms 轮询，而查表本身永远失败 → 每次建连白等 ~514ms
// （DEVTIPS 108）。现在 ARP 只在**真要 AF_PACKET 时**才查，
// IPPROTO_RAW 路径完全不碰 /proc/net/arp，这笔等待直接消失。
//
// 两端默认值**不同**，因为收益不同：
//
//	服务端  AF_PACKET   下载方向的服务端要发全部数据。同一台 1 核 ARM 实测
//	                    IPPROTO_RAW 5 MB/s vs AF_PACKET 15~23 MB/s（DEVTIPS 96）。
//	客户端  IPPROTO_RAW 客户端在下载方向只发 ACK，发送量极小。
//	                    实测把客户端换成 AF_PACKET 后吞吐**无差别**
//	                    （19.8 vs 18.4 MB/s，在链路漂移范围内），
//	                    却要付上面那笔 ARP 钱与旁路 conntrack 的风险（DEVTIPS 86）。
//
// 两个环境变量用于 A/B 与现场回退（都不进配置文件，属于排查旋钮）：
//
//	FLOWTLS_AF_PACKET=1     强制开启（客户端也开）
//	FLOWTLS_AF_PACKET=0     强制关闭（服务端也回退 IPPROTO_RAW）
//	FLOWTLS_QDISC_BYPASS=1  给 AF_PACKET 发送开 PACKET_QDISC_BYPASS
//
// **PACKET_QDISC_BYPASS 默认关闭**：在 e1000/QEMU 虚拟网卡上它会让 sendto
// 返回成功但包不上线（DEVTIPS 84），本机客户端正是 e1000。

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

// packetQdiscBypass 把发送直接交给驱动的 ndo_start_xmit，绕过 qdisc。
// syscall 包未导出该常量，按内核头文件取值 20。
// 队列满时直接丢包而不是排队——QUIC 会重传，排队反而把延迟和内存拖坏。
const (
	packetQdiscBypass    = 20
	packetVnetHdr        = 15 // Linux uapi/linux/if_packet.h: PACKET_VNET_HDR
	packetIgnoreOutgoing = 23 // Linux uapi/linux/if_packet.h: PACKET_IGNORE_OUTGOING (4.20+)

	virtioNetHdrLen        = 10 // sizeof(struct virtio_net_hdr)
	virtioNetHdrFNeedsCsum = 1  // VIRTIO_NET_HDR_F_NEEDS_CSUM
	virtioNetHdrGSOTCPv4   = 1  // VIRTIO_NET_HDR_GSO_TCPV4

	tcpGSOMaxSegs    = 48
	tcpGSOMaxPayload = 60000
)

// rawSocket 是裸 socket 收发封装。
//
// 接收用 AF_PACKET：它在 netfilter 之前拿到报文，因此即使 iptables 把
// 这些包 DROP 掉（不让内核协议栈处理），我们依然能收到。
//
// 发送优先 AF_PACKET/SOCK_DGRAM（跳过 IP 层路由、netfilter、qdisc），
// 不可用时回退 IPPROTO_RAW。两条路径的取舍与服务端/客户端的默认值
// 见文件头「发送路径」那一节。
type rawSocket struct {
	// sendMu / recvMu 分别保护 sendFD / recvFD 的关闭与并发访问：
	// 收发互不阻塞；Close() 拿写锁安全关 fd 并置 -1，避免并发读 fd 的
	// Data Race 以及 fd 关闭被复用后误读/误发到其它 socket。
	sendMu sync.RWMutex
	sendFD int
	// gsoFD 是开启了 PACKET_VNET_HDR 的专用 AF_PACKET IPv4 发送 fd（-1 表示未启用）。
	// 独立于 sendFD，避免影响 SYN/ACK/零散控制包，仅用于 SendBatch 中 >=2 包的连续 TCPv4 GSO/TSO 合并发送。
	gsoFD       int
	gsoDisabled atomic.Bool
	// sendIsPacket 表示 sendFD 是否为 AF_PACKET 模式
	// （决定 sendto 用 sockaddr_ll 还是 sockaddr_in）
	sendIsPacket bool
	// isV6 表示这个 socket 工作在 IPv6 上。
	//
	// **一个 rawSocket 只服务一个地址族**，与 sing-box 其它 inbound 的
	// listen 语义一致：要双栈就配两个 inbound（不同 listen / tag）。
	// 混用一个 socket 需要双 fd + 双地址族 sockaddr 分支，
	// 而真正收益只有「少开一个 fd」—— 不值得把热路径变复杂。
	isV6 bool
	// qdiscBypass 表示发送 fd 是否真的开了 PACKET_QDISC_BYPASS。
	//
	// 它只用于 SendMode 的如实报告：这个开关在错误驱动上会静默丢包，
	// 所以「以为开了/以为没开」是排查时必须能立刻看清的信息。
	qdiscBypass bool
	// bpfAttached 表示 recvFD 是否成功挂载了内核 cBPF 过滤器。
	bpfAttached bool
	// ignoreOutgoing 表示 recvFD 是否成功启用了 PACKET_IGNORE_OUTGOING（Linux 4.20+）。
	ignoreOutgoing bool
	// ifindex 是出口网卡索引，AF_PACKET 发送必须指定
	ifindex int
	// nextHopMAC 是下一跳 MAC。
	//
	// AF_PACKET/SOCK_DGRAM 只让内核帮我们加以太网头，**但内核不会替我们做 ARP**：
	// 不给目的 MAC 就会发成全零地址，包在网关直接被丢。
	nextHopMAC [6]byte
	// srcMAC 是本机出口网卡的 MAC，供 SOCK_RAW + PACKET_VNET_HDR 构造 14 字节以太网头使用。
	srcMAC [6]byte
	recvMu sync.RWMutex
	recvFD int
	// localIP 是本机出口 IP，构造 IP 头时作为源地址
	localIP netip.Addr
	// closed 保证 Close 幂等（Go 没有析构函数，Close 可能被多条路径调用）。
	closed atomic.Bool
	// truncated 统计被截断的报文数（should be 0）。
	//
	// 网卡 GRO 会把多个 TCP 段聚合成一个 skb，报文可以超过收包缓冲；
	// `recvfrom` 默认**静默截断**，包就无声无息地消失——
	// 而伪 TCP 层没有重传，现象只是「吞吐偏低 + 周期性」。
	// 必须靠 MSG_TRUNC 把真实长度拿回来才能发现。
	truncated atomic.Uint64
	truncLog  atomic.Bool
	// logger 是诊断日志出口，恒非 nil（由 newRawSocket 经 loggerOr 归一）。
	//
	// 收包截断告警是本层唯一的日志点，级别为 Warn：
	// 它意味着吞吐异常，但连接仍然可用，不应计入 Error。
	logger Logger

	// reinjectUnmatched 表示「未消费的包必须还给内核」。
	//
	// **Linux 恒为 false**：AF_PACKET 是内核处理的**被动复制**，
	// 我们忽略一个包不影响内核继续处理同一份包。
	// Windows 上才是 true（WinDivert 是扣留语义），两者的差异见
	// PROJECT_PLAN.md §W2。
	reinjectUnmatched bool
}

// newRawSocket 创建收发 socket（对应 Rust `RawSocket::new_with_local`）。
//
// dst 用于探测出口 IP 与（需要时）出口网卡；服务端可传任意外部地址。
// local 是配置里显式指定的源 IP（为空时按路由探测）。
// wantAFPacket 是**调用方对该方向的发送路径偏好**：服务端传 true，客户端传 false
// （理由见文件头）。FLOWTLS_AF_PACKET 环境变量可以覆盖它。
// logger 可为 nil，语义为静默。
func newRawSocket(dst netip.Addr, local netip.Addr, logger Logger, wantAFPacket bool, role socketRole) (*rawSocket, error) {
	if !dst.IsValid() || dst.Is4In6() || (!dst.Is4() && !dst.Is6()) {
		return nil, ErrPlatformUnsupported
	}
	logger = loggerOr(logger)
	// 优先用配置指定的源 IP，未指定时回退到路由探测。
	//
	// 关键：配置值**不在本机任何网卡上**时必须换成探测值。
	// 走 IPPROTO_RAW 时内核会用出接口地址回填 saddr，所以配错了也能跑；
	// 但走 AF_PACKET 时包里就是配置值本身，NAT 云主机填公网地址会被网关
	// 反欺骗静默丢弃（现象：本端抓包看得到 SYN-ACK 发出，对端一个包都收不到）。
	// 这条纠正是启用 AF_PACKET 的前提条件，不能省（DEVTIPS 87）。
	//
	// **地址族也必须一致**：v6 隧道里填一个 v4 源地址，写出来的包源字段是
	// ::ffff:a.b.c.d（v4-mapped），对端回包会按 that 地址路由，而真实网卡上
	// 并没有它 —— 现象是「SYN-ACK 发出去了，客户端一个都收不到」。
	// 配置里写错族（常见于从 IPv4 部署直接改 listen 到 v6）时必须探测纠正。
	localIP := local
	if localIP.IsValid() && (!addrOnHost(localIP) || !sameFamily(localIP, dst)) {
		probed, err := localIPFor(dst)
		if err != nil {
			return nil, err
		}
		if !addrOnHost(localIP) {
			logger.Warn("配置的源 IP ", localIP, " 不在本机网卡上，改用出口地址 ", probed,
				"（AF_PACKET 不会自动回填源地址）")
		} else {
			logger.Warn("配置的源 IP ", localIP, " 与隧道地址族不一致，改用出口地址 ", probed)
		}
		localIP = probed
	}
	if !localIP.IsValid() {
		probed, err := localIPFor(dst)
		if err != nil {
			return nil, err
		}
		localIP = probed
	}

	// 只有真要 AF_PACKET 时才去读路由表 / 查 ARP。
	//
	// 这不是微优化：`resolveNeighborMAC` 在查不到时会 triggerARP + 25×20ms
	// 轮询，是**每次建连**的固定开销（DEVTIPS 108 量到 514ms）。
	// IPPROTO_RAW 根本不需要 MAC，就不该付这笔钱。
	//
	// **IPv6 恒不走 AF_PACKET 发送**：v6 的下一跳 MAC 要靠邻居发现
	// （NDP/ndisc_cache），而 /proc/net/arp 只有 v4 条目。
	// IPv6 发送统一用 AF_INET6 + IPPROTO_RAW（内核自己走 NDP），
	// 因此这里对 v6 直接短路，不读路由表也不查邻居。
	isV6 := dst.Is6()
	ifindex := 0
	var nextHop [6]byte
	// ifname 只用于 qdisc bypass 的驱动白名单判断与 TX_RING 的源 MAC。
	var ifname string
	if !isV6 && afPacketWanted(wantAFPacket) {
		if route, err := defaultRoute(); err == nil {
			ifindex = route.ifindex
			ifname = route.ifname
			if mac, ok := resolveNeighborMAC(route.gateway, dst, route.ifname); ok {
				nextHop = mac
			}
		}
	}

	sendFD := -1
	gsoFD := -1
	var srcMAC [6]byte
	sendIsPacket := false
	// qdiscBypass 仅用于向启动日志如实报告实际生效的设置。
	qdiscBypass := false
	// bpfAttached 记录 recvFD 是否成功挂载了内核 cBPF 过滤器，供诊断日志展示。
	bpfAttached := false
	ignoreOutgoing := false
	// 没有下一跳 MAC 时不能用 AF_PACKET：内核补的以太网头目的地址会是全 0。
	//
	// 另外**本机/回环目标必须继续走 IPPROTO_RAW**：AF_PACKET 的下一跳是从
	// 默认路由算出来的（网关 MAC + 物理网卡），把发往 127.0.0.1 或本机网卡
	// 地址的包按这个下一跳送出去，包会跑到网关而不是 lo——本机联调直接断。
	// 这条判断只在「本机既是客户端又是服务端」时生效，生产（跨境）不受影响。
	//
	// isV6 已经让 ifindex 保持 0，所以这里自然为 false（见上面的短路注释）。
	afPacketUsable := !isV6 && ifindex > 0 && nextHop != ([6]byte{}) && !isLocalDst(dst)
	if afPacketUsable {
		fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_DGRAM,
			int(htons(syscall.ETH_P_IP)))
		if err == nil {
			sll := &syscall.SockaddrLinklayer{
				Protocol: htons(syscall.ETH_P_IP),
				Ifindex:  ifindex,
			}
			if err = syscall.Bind(fd, sll); err == nil {
				// 绕过 qdisc：少一次入队/出队和软中断唤醒。
				// **不是无条件开**：它在 e1000/QEMU 上会静默丢包（DEVTIPS 84），
				// 所以走驱动白名单（见 qdiscBypassEnabled 的注释）。
				if qdiscBypassEnabled(ifname) {
					if err := syscall.SetsockoptInt(fd, syscall.SOL_PACKET, packetQdiscBypass, 1); err == nil {
						qdiscBypass = true
					}
				}
				// 发送缓冲调大（优先 SO_SNDBUFFORCE 突破路由器 208KB wmem_max 截断），减少突发 ENOBUFS
				setRawSockBuf(fd, syscall.SO_SNDBUFFORCE, syscall.SO_SNDBUF, 8*1024*1024)
				// 该 AF_PACKET socket 只发不收：忽略出向包 + 挂 RET 0 过滤器 + 接收缓冲压到最小，
				// 阻止内核把整机流量克隆进它的接收队列（否则 Rmem 会持续塞满并消耗软中断 CPU）。
				_ = syscall.SetsockoptInt(fd, syscall.SOL_PACKET, packetIgnoreOutgoing, 1)
				_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, 4096)
				if bpfFilterEnabled() {
					if err := attachBPF(fd, buildDropAllBPF()); err != nil {
						logger.Warn("AF_PACKET sendFD 挂载丢弃过滤器失败: ", err)
					}
				}
				sendFD = fd
				sendIsPacket = true

				// 尝试再开一个启用 PACKET_VNET_HDR 的专用 SOCK_RAW GSO 发送 fd：
				// 批量发送连续 TCPv4 数据包时合并为单次 sendto（最多 48 包 / 60KB），
				// 由内核/virtio-net 驱动自动切分并硬件计算 IP/TCP 校验和；失败时记日志并降级回 sendFD。
				if ifi, ierr := net.InterfaceByIndex(ifindex); ierr == nil && len(ifi.HardwareAddr) >= 6 {
					copy(srcMAC[:], ifi.HardwareAddr[:6])
					if gfd, gerr := openAFPacketGSOFD(ifindex, qdiscBypass, bpfFilterEnabled()); gerr == nil {
						gsoFD = gfd
					} else {
						logger.Warn("AF_PACKET gsoFD 开启 PACKET_VNET_HDR 失败（自动降级 sendmmsg）: ", gerr)
					}
				}
			} else {
				_ = syscall.Close(fd)
			}
		}
	}

	// ---- 回退：AF_INET(SOCK_RAW, IPPROTO_RAW) 或 AF_INET6(SOCK_RAW, IPV6_HDRINCL) ----
	//
	// IPv6 走这条路径是**必然**而不是回退（见上面 isV6 的短路理由）。
	// 两条都靠内核补以太网头：它替我们做 ARP/NDP，源地址也由路由决定，
	// 代价是每个包多走一遍 IP 层与 netfilter（吞吐低于 AF_PACKET）。
	if sendFD < 0 {
		if isV6 {
			fd, err := syscall.Socket(syscall.AF_INET6, syscall.SOCK_RAW, syscall.IPPROTO_RAW)
			if err != nil {
				return nil, os.NewSyscallError("socket AF_INET6", err)
			}
			// IPV6_HDRINCL：告诉内核「IPv6 头我自己写」。
			//
			// syscall 包在部分架构上没有导出 IPV6_HDRINCL，
			// 按内核 uapi 的固定值 36 写（Linux 自 2.6.14 起未变）。
			if err = syscall.SetsockoptInt(fd, syscall.IPPROTO_IPV6, ipv6HdrIncl, 1); err != nil {
				_ = syscall.Close(fd)
				return nil, os.NewSyscallError("setsockopt IPV6_HDRINCL", err)
			}
			setRawSockBuf(fd, syscall.SO_SNDBUFFORCE, syscall.SO_SNDBUF, 4*1024*1024)
			// 打上 SO_MARK，使服务端 nft out_<port> 链放行自身发包、仅拦截内核 FIN/RST。
			_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_MARK, flowtlsSocketMark)
			sendFD = fd
		} else {
			fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW, syscall.IPPROTO_RAW)
			if err != nil {
				return nil, os.NewSyscallError("socket", err)
			}
			// 开启 IP_HDRINCL，告诉内核「IP 头我自己写」
			if err = syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, syscall.IP_HDRINCL, 1); err != nil {
				_ = syscall.Close(fd)
				return nil, os.NewSyscallError("setsockopt IP_HDRINCL", err)
			}
			setRawSockBuf(fd, syscall.SO_SNDBUFFORCE, syscall.SO_SNDBUF, 4*1024*1024)
			// 同 IPv6：IPv4 回退 IPPROTO_RAW 时靠 SO_MARK 与内核自身回包区分。
			_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_MARK, flowtlsSocketMark)
			// **不加 O_NONBLOCK**：与 Rust 一致。
			// 非阻塞 + EAGAIN 静默丢弃会让握手包随机丢失（实测握手 851ms，
			// 而链路 RTT 只有 73ms），因为伪 TCP 层没有任何重传。
			sendFD = fd
		}
	}

	// 发送 fd 配 2 秒 SO_SNDTIMEO 兜底：保持阻塞语义（不丢握手包），
	// 同时避免网卡队列异常堵死时 Close() 永久卡在 sendMu 上（AGENTS 约束 16）。
	sndTimeout := syscall.Timeval{Sec: 2}
	_ = syscall.SetsockoptTimeval(sendFD, syscall.SOL_SOCKET, syscall.SO_SNDTIMEO, &sndTimeout)

	// ---- 接收 fd：AF_PACKET / SOCK_RAW / ETH_P_IP(6) ----
	//
	// 地址族必须与发送侧一致：绑 ETH_P_IP 的 socket 收不到 IPv6 帧，
	// 现象是「客户端 SYN-ACK 收不到、服务端首包收不到」而两边日志全静。
	proto := uint16(syscall.ETH_P_IP)
	if isV6 {
		proto = syscall.ETH_P_IPV6
	}
	recvFD, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW,
		int(htons(proto)))
	if err != nil {
		_ = syscall.Close(sendFD)
		if gsoFD >= 0 {
			_ = syscall.Close(gsoFD)
		}
		return nil, os.NewSyscallError("socket AF_PACKET", err)
	}
	// 不绑定特定网卡：服务端可能收多个网卡/回环，绑定 ifindex 会漏包。
	// 端口过滤交给上层逻辑，性能损失可忽略。
	// 接收缓冲调大（优先 SO_RCVBUFFORCE 突破 OpenWrt 默认 208KB rmem_max 截断），减少高速流量丢包。
	setRawSockBuf(recvFD, syscall.SO_RCVBUFFORCE, syscall.SO_RCVBUF, 8*1024*1024)
	// 开启 PACKET_IGNORE_OUTGOING（Linux 4.20+）：在进入 BPF 前直接跳过本机发出的出向包，
	// 避免高速下载时将数万包/秒的下行包送进接收队列过滤器白白消耗 si 软中断 CPU。
	if err := syscall.SetsockoptInt(recvFD, syscall.SOL_PACKET, packetIgnoreOutgoing, 1); err == nil {
		ignoreOutgoing = true
	}
	// 接收 fd 配 100ms SO_RCVTIMEO：Linux 上 close(fd) 不保证唤醒另一线程
	// 阻塞中的 recvfrom，配短超时可让 Close() 在最多 100ms 内安全唤醒并退出
	// 读协程，消除重连时的协程泄漏与 fd 关闭竞态；空闲时仅每秒 10 次极轻量检查。
	rcvTimeout := syscall.Timeval{Usec: 100 * 1000}
	_ = syscall.SetsockoptTimeval(recvFD, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &rcvTimeout)
	// 为 recvFD 挂载内核 cBPF 过滤器：在内核态直接丢弃 PACKET_OUTGOING（本机发出包）、
	// 非 TCP、非目标端口的全部无关流量，避免单核 CPU 浪费在无效 recvfrom 与堆拷贝上。
	if bpfFilterEnabled() {
		if insns := buildRecvBPF(isV6, role); len(insns) > 0 {
			if err := attachBPF(recvFD, insns); err != nil {
				logger.Warn("AF_PACKET recvFD 挂载 BPF 过滤器失败（降级用户态过滤）: ", err)
			} else {
				bpfAttached = true
			}
		}
	}

	return &rawSocket{
		sendFD:       sendFD,
		gsoFD:        gsoFD,
		sendIsPacket: sendIsPacket,
		isV6:         isV6,
		ifindex:      ifindex,
		nextHopMAC:   nextHop,
		srcMAC:       srcMAC,
		recvFD:       recvFD,
		localIP:      localIP,
		// logger 已在函数开头归一，这里直接复用。
		logger:         logger,
		qdiscBypass:    qdiscBypass,
		bpfAttached:    bpfAttached,
		ignoreOutgoing: ignoreOutgoing,
	}, nil
}

// ipv6HdrIncl 是 IPV6_HDRINCL 的选项号。
//
// syscall 包没有导出它（不同架构的 zerrors 生成范围不一致），
// 取值来自内核 uapi/linux/in6.h：`#define IPV6_HDRINCL 36`。
const ipv6HdrIncl = 36

// Reinject 在 Linux 上是 no-op，**这是语义正确的，不是占位**。
//
// AF_PACKET 拿到的是内核正在处理的同一份包的副本：我们「忽略」一个包，
// 内核依然会把它交给协议栈（伪装站的连接因此正常工作）。
// 只有在 WinDivert 的扣留语义下才需要真的把包还回去，见 socket_windows.go。
func (s *rawSocket) Reinject(pkt []byte, h frameHandle) error {
	// 语义正确的空实现：**必须返回 nil，不能返回「不支持」**。
	//
	// AF_PACKET 是内核对报文的被动复制 —— 内核手里本来就有这个包，
	// 我们再注入一次等于发重复包。所以「不做事」就是正确行为。
	return nil
}

// LocalIP 返回构造 IP 头时使用的源地址。
func (s *rawSocket) LocalIP() netip.Addr { return s.localIP }

// SendMode 返回发送路径描述，供上层打进启动日志。
//
// 这一层的「af_packet 还是 ipproto_raw」「源地址用了谁」直接决定链路能不能通，
// 而两者失败时的现象完全一样（对端都收不到包），所以必须能看到。
func (s *rawSocket) SendMode() string {
	mode := "ipproto_raw"
	if s.sendIsPacket {
		mode = "af_packet"
		if s.qdiscBypass {
			mode += "+qdisc_bypass"
		}
		if s.gsoFD >= 0 && !s.gsoDisabled.Load() {
			mode += "+tso"
		}
	}
	if s.bpfAttached {
		mode += "+bpf"
	}
	if s.ignoreOutgoing {
		mode += "+no_out"
	}
	return fmt.Sprintf("%s; 源 IP=%s", mode, s.localIP)
}

// Close 关闭收发 fd（对应 Rust 的 `impl Drop for RawSocket`）。
//
// 幂等：Go 没有析构函数，客户端会话关闭与连接重建都可能调用到这里。
// 分别对 sendMu / recvMu 加写锁再关 fd：保证此时没有任何在途 syscall 持有该 fd，
// 既消除 Data Race，也杜绝 fd 被操作系统立刻复用后误操作的隐患。
func (s *rawSocket) Close() error {
	if s.closed.Swap(true) {
		return nil
	}
	var firstErr error
	s.sendMu.Lock()
	if s.sendFD >= 0 {
		if err := syscall.Close(s.sendFD); err != nil {
			firstErr = err
		}
		s.sendFD = -1
	}
	if s.gsoFD >= 0 {
		if err := syscall.Close(s.gsoFD); err != nil && firstErr == nil {
			firstErr = err
		}
		s.gsoFD = -1
	}
	s.sendMu.Unlock()

	s.recvMu.Lock()
	if s.recvFD >= 0 {
		if err := syscall.Close(s.recvFD); err != nil && firstErr == nil {
			firstErr = err
		}
		s.recvFD = -1
	}
	s.recvMu.Unlock()
	return firstErr
}

// htons 把主机序的 16 位常量转成网络序（AF_PACKET 的 protocol 字段要求）。
func htons(v uint16) uint16 { return v<<8 | v>>8 }

// Send 发送一个完整的 IPv4/IPv6 报文（不含以太网头）。
//
// 对应 Rust `RawSocket::send`：flags 恒为 0（阻塞语义），与 Rust 完全一致。
// 失败原样上报，绝不静默丢弃——伪 TCP 层没有重传，丢一个 SYN-ACK 就要等
// 对端重传定时器。
func (s *rawSocket) Send(pkt []byte, dst netip.Addr) error {
	if !addrFamilyMatches(s.isV6, dst) {
		return ErrPlatformUnsupported
	}
	// 统一 Unmap：addrFamilyMatches 允许 ::ffff:a.b.c.d 通过，
	// 必须先 Unmap 再调用 As4()，否则 netip.Addr.As4() 会 panic。
	dst = dst.Unmap()

	s.sendMu.RLock()
	defer s.sendMu.RUnlock()
	if s.closed.Load() || s.sendFD < 0 {
		return errSocketClosed
	}
	sa := s.destSockaddr(dst)
	for {
		err := syscall.Sendto(s.sendFD, pkt, 0, sa)
		if err == nil {
			return nil
		}
		// Go 异步抢占（SIGURG）可能打断阻塞 sendto 返回 EINTR / ERESTARTSYS(512)；
		// 内核尚未消费数据，重试安全，否则会随机丢握手包（SYN / SYN-ACK / ClientHello）。
		if errors.Is(err, syscall.EINTR) || errors.Is(err, erestartSys) {
			if s.closed.Load() {
				return errSocketClosed
			}
			continue
		}
		return os.NewSyscallError("sendto", err)
	}
}

// addrFamilyMatches 判断目的地址与 socket 地址族是否一致。
//
// 不直接写 Is4()/Is6()：netip 的 Is4() 对 ::ffff:1.2.3.4 返回 true（它是 v4-mapped），
// 而那个地址写进 v4 sockaddr 时 As4() 会返回全零。
// 这种包发出去是垃圾，必须在入口拦住。
func addrFamilyMatches(socketIsV6 bool, dst netip.Addr) bool {
	if dst.Is4In6() {
		dst = dst.Unmap()
	}
	if socketIsV6 {
		return dst.Is6() && !dst.Is4()
	}
	return dst.Is4()
}

// destSockaddr 构造发送用的目的地址（对应 Rust `dest_addr`）。
func (s *rawSocket) destSockaddr(dst netip.Addr) syscall.Sockaddr {
	if s.sendIsPacket {
		// 目的 MAC 必须显式给出，否则内核补的是全零以太网头
		sa := &syscall.SockaddrLinklayer{
			Protocol: htons(syscall.ETH_P_IP),
			Ifindex:  s.ifindex,
			Halen:    6,
		}
		copy(sa.Addr[:6], s.nextHopMAC[:])
		return sa
	}
	if s.isV6 {
		return &syscall.SockaddrInet6{Addr: dst.Unmap().As16()}
	}
	return &syscall.SockaddrInet4{Addr: dst.Unmap().As4()}
}

// SendBatch 批量发送多个完整 IP 报文（同目的 IP），一次系统调用。
//
// 对应 Rust `send_batch`。返回成功递交的报文数；内核发送队列满（ENOBUFS）时
// 可能小于 len(pkts)——**与原实现一致，不在这里重试**，余下的由 QUIC 下一轮
// 重传覆盖。
func (s *rawSocket) SendBatch(pkts [][]byte, dst netip.Addr) (int, error) {
	if len(pkts) == 0 {
		return 0, nil
	}
	if !addrFamilyMatches(s.isV6, dst) {
		return 0, ErrPlatformUnsupported
	}
	// 统一 Unmap，避免 4-in-6 地址触发 As4() panic。
	dst = dst.Unmap()

	s.sendMu.RLock()
	defer s.sendMu.RUnlock()
	if s.closed.Load() || s.sendFD < 0 {
		return 0, errSocketClosed
	}

	// IPv4 AF_PACKET 开启 PACKET_VNET_HDR 时优先走 TCPv4 GSO/TSO 合并发送：
	// 把连续等长（支持短尾）、同四元组、seq 严格递增的数据包合并为单次 sendto（最多 48 包 / 60KB），
	// 将 1 核 ARM 的内核 sy+si 开销降低 20~30 倍；不支持时自动原子降级到 sendmmsg。
	if s.sendIsPacket && !s.isV6 && s.gsoFD >= 0 && !s.gsoDisabled.Load() && len(pkts) >= 2 {
		return s.sendBatchGSOLocked(pkts, dst)
	}

	return s.sendBatchMmsgLocked(pkts, dst)
}

// sendBatchMmsgLocked 走原有的 SYS_SENDMMSG 批量发送路径（调用方须持有 sendMu.RLock）。
func (s *rawSocket) sendBatchMmsgLocked(pkts [][]byte, dst netip.Addr) (int, error) {
	if len(pkts) == 0 {
		return 0, nil
	}
	trap := sysSendmmsg()
	if trap == 0 {
		// 未知架构：退化为逐包 sendto
		return s.sendLoopLocked(pkts, dst)
	}

	// 目的地址必须按内核布局重建，见 rawSockaddrIn 的注释。
	var (
		namePtr uintptr
		nameLen uint32
		sll     rawSockaddrLL
		sin     rawSockaddrIn
		sin6    rawSockaddrIn6
	)
	if s.sendIsPacket {
		sll = rawSockaddrLL{
			Family:   syscall.AF_PACKET,
			Protocol: htons(syscall.ETH_P_IP),
			Ifindex:  int32(s.ifindex),
			Halen:    6,
		}
		copy(sll.Addr[:6], s.nextHopMAC[:])
		namePtr = uintptr(unsafe.Pointer(&sll))
		nameLen = uint32(unsafe.Sizeof(sll))
	} else if s.isV6 {
		sin6 = rawSockaddrIn6{Family: syscall.AF_INET6, Addr: dst.As16()}
		namePtr = uintptr(unsafe.Pointer(&sin6))
		nameLen = uint32(unsafe.Sizeof(sin6))
	} else {
		sin = rawSockaddrIn{Family: syscall.AF_INET, Addr: dst.As4()}
		namePtr = uintptr(unsafe.Pointer(&sin))
		nameLen = uint32(unsafe.Sizeof(sin))
	}

	// iovec 与 mmsghdr 都放栈上：批量发送本身不能引入分配，
	// 否则省下的 syscall 开销又被 malloc 吃掉。
	var iovs [maxSendBatch]iovec
	var msgs [maxSendBatch]mmsgHdr

	total := 0
	for len(pkts) > 0 {
		n := len(pkts)
		if n > maxSendBatch {
			n = maxSendBatch
		}
		for i := 0; i < n; i++ {
			if len(pkts[i]) > 0 {
				iovs[i].Base = uintptr(unsafe.Pointer(&pkts[i][0]))
			}
			iovs[i].Len = uintptr(len(pkts[i]))
			msgs[i].Hdr.Name = namePtr
			msgs[i].Hdr.Namelen = nameLen
			msgs[i].Hdr.Iov = uintptr(unsafe.Pointer(&iovs[i]))
			msgs[i].Hdr.Iovlen = 1
			msgs[i].Hdr.Control = 0
			msgs[i].Hdr.Controllen = 0
			msgs[i].Hdr.Flags = 0
			msgs[i].MsgLen = 0
		}

		var (
			r0    uintptr
			errno syscall.Errno
		)
		for {
			r0, _, errno = syscall.Syscall6(trap,
				uintptr(s.sendFD),
				uintptr(unsafe.Pointer(&msgs[0])),
				uintptr(n), 0, 0, 0)
			// Go 的异步抢占会用 SIGURG 打断阻塞 syscall，返回 ERESTARTSYS(512)。
			// 内核没有消费任何数据，重试安全；不重试会静默丢一批报文。
			if errno == 0 || !isInterrupted(errno) {
				break
			}
		}
		if errno != 0 {
			// 已经发出部分就直接返回成功计数，避免上层把已发的包再发一遍
			if total > 0 {
				return total, nil
			}
			return 0, os.NewSyscallError("sendmmsg", errno)
		}
		sent := int(r0)
		total += sent
		// 内核没全收下：qdisc 队列满，剩下的留给下一轮（QUIC 会重传）
		if sent < n {
			break
		}
		pkts = pkts[n:]
	}
	return total, nil
}

// sendLoopLocked 是 sendmmsg 不可用时的退化路径：逐包 sendto（调用方须持有 sendMu.RLock）。
func (s *rawSocket) sendLoopLocked(pkts [][]byte, dst netip.Addr) (int, error) {
	sa := s.destSockaddr(dst)
	sent := 0
	for _, pkt := range pkts {
		for {
			err := syscall.Sendto(s.sendFD, pkt, 0, sa)
			if err == nil {
				break
			}
			if errors.Is(err, syscall.EINTR) || errors.Is(err, erestartSys) {
				if s.closed.Load() {
					if sent > 0 {
						return sent, nil
					}
					return 0, errSocketClosed
				}
				continue
			}
			if sent > 0 {
				return sent, nil
			}
			return 0, os.NewSyscallError("sendto", err)
		}
		sent++
	}
	return sent, nil
}

// recvOnce 是一次收包尝试，由 flags 决定阻塞还是非阻塞。
//
// 阻塞与非阻塞两条路径共用它，避免 MSG_TRUNC 截断检测被抄成两份后走样——
// 截断检测一旦漏掉，表现是「丢包但 lost 计数为 0」，极难定位。
//
// 返回 ok=false 有两种含义（都不算错误）：
//   - 非阻塞调用时队列为空（EAGAIN）；
//   - 报文超过缓冲被截断，已计数并丢弃。
func (s *rawSocket) recvOnce(buf []byte, flags int) (int, bool, error) {
	for {
		s.recvMu.RLock()
		if s.closed.Load() || s.recvFD < 0 {
			s.recvMu.RUnlock()
			return 0, false, errSocketClosed
		}
		// MSG_TRUNC 让 recvfrom 返回**真实**报文长度（脏数据仍然只有 len(buf)）
		// 这是唯一能发现静默截断的办法：默认行为下返回值会封顶到 len(buf)。
		n, _, err := syscall.Recvfrom(s.recvFD, buf, flags)
		s.recvMu.RUnlock()
		if err == nil {
			if n > len(buf) {
				// 报文比缓冲还大：数据已被截断，解析必然失败。
				// 计数并丢弃，不返回错误（否则上层会刷日志）。
				s.truncated.Add(1)
				if s.truncLog.CompareAndSwap(false, true) {
					s.logger.Warn("收包缓冲不足（", len(buf), " 字节），报文被截断；",
						"请把 recvBufSize 调到 ≥ 256KB")
				}
				return 0, false, nil
			}
			return n, true, nil
		}
		// 被信号打断：内核没有消费数据，直接重试。
		if errors.Is(err, syscall.EINTR) || errors.Is(err, erestartSys) {
			if s.closed.Load() {
				return 0, false, errSocketClosed
			}
			continue
		}
		if err == syscall.EAGAIN || err == syscall.EWOULDBLOCK {
			// 非阻塞调用：队列为空，立刻返回。
			if flags&syscall.MSG_DONTWAIT != 0 {
				return 0, false, nil
			}
			// 阻塞调用：SO_RCVTIMEO 到期，检查关闭标记；已关则立刻退出，未关继续等。
			if s.closed.Load() {
				return 0, false, errSocketClosed
			}
			continue
		}
		if s.closed.Load() {
			return 0, false, errSocketClosed
		}
		return 0, false, err
	}
}

// Recv 阻塞接收一个以太网帧，返回实际长度（对应 Rust `RawSocket::recv`）。
// 调用方负责解析并过滤非目标流量。
func (s *rawSocket) Recv(buf []byte) (int, error) {
	n, ok, err := s.recvOnce(buf, syscall.MSG_TRUNC)
	if err != nil {
		return 0, err
	}
	if !ok {
		// 截断（已计数并打日志）：交给调用方丢弃这一帧。
		return 0, nil
	}
	return n, nil
}

// recvAvailable 非阻塞收一个帧：队列里没有包时立即返回 ok=false。
//
// 为什么需要它：Rust 的事件循环是「阻塞 recv 一个 + try_recv 再凑最多 256 个」，
// 一轮收包结束才做一次延迟确认判定。Go 侧要做出同样语义，就必须能在
// 「阻塞等到第一帧之后」把已到达的帧一次性取干——而不是每帧都跑一遍
// 完整的一轮逻辑（那样 256 帧会发出 128 个纯 ACK，回程包数凭空翻倍）。
//
// 注意 MSG_DONTWAIT 是**单次调用**的语义，不会改变 fd 的阻塞属性，
// 因此不影响 Recv 的阻塞行为，也不违反「发送 fd 必须阻塞」那条约束
// （那是 sendFD，不是 recvFD）。
func (s *rawSocket) recvAvailable(buf []byte) (int, bool, error) {
	return s.recvOnce(buf, syscall.MSG_TRUNC|syscall.MSG_DONTWAIT)
}

// recvBatch 用 recvmmsg 一次取多个报文（非阻塞）。
//
// 返回 (收到的报文数, error)。被截断的槽位在 lens 里标成 -1，调用方必须跳过
// ——截断帧的前缀可能是任意流量，解析它只会得到垃圾。
//
// 调用方必须保证 r != nil 且 recvFD 有效。
func (s *rawSocket) recvBatch(r *recvSlots) (int, error) {
	trap := sysRecvmmsg()
	if trap == 0 {
		// 未知架构：退化为逐帧非阻塞收，语义完全一致、只是没有批量收益。
		n, ok, err := s.recvOnce(r.bufs[0], syscall.MSG_TRUNC|syscall.MSG_DONTWAIT)
		if err != nil {
			return 0, err
		}
		if !ok {
			return 0, nil
		}
		r.lens[0] = n
		return 1, nil
	}

	// iovec 与 mmsghdr 放栈上：批量收包不能引入分配，
	// 否则省下的 syscall 开销又被 GC 吃掉。
	var iovs [recvSlotCount]iovec
	var msgs [recvSlotCount]mmsgHdr
	for i := 0; i < recvSlotCount; i++ {
		iovs[i].Base = uintptr(unsafe.Pointer(&r.bufs[i][0]))
		iovs[i].Len = uintptr(recvSlotCap)
		msgs[i].Hdr.Name = 0
		msgs[i].Hdr.Namelen = 0
		msgs[i].Hdr.Iov = uintptr(unsafe.Pointer(&iovs[i]))
		msgs[i].Hdr.Iovlen = 1
		msgs[i].Hdr.Control = 0
		msgs[i].Hdr.Controllen = 0
		msgs[i].Hdr.Flags = 0
		msgs[i].MsgLen = 0
	}

	const flags = syscall.MSG_TRUNC | syscall.MSG_DONTWAIT
	var (
		r0    uintptr
		errno syscall.Errno
	)
	s.recvMu.RLock()
	if s.closed.Load() || s.recvFD < 0 {
		s.recvMu.RUnlock()
		return 0, errSocketClosed
	}
	for {
		// 签名 recvmmsg(fd, msgvec, vlen, flags, timeout)：
		// flags 是**第 4 个参数**，不是 msghdr.msg_flags（那是输出字段）。
		r0, _, errno = syscall.Syscall6(trap,
			uintptr(s.recvFD),
			uintptr(unsafe.Pointer(&msgs[0])),
			uintptr(recvSlotCount), flags, 0, 0)
		if errno == 0 || !isInterrupted(errno) {
			break
		}
	}
	s.recvMu.RUnlock()
	if errno == syscall.EAGAIN || errno == syscall.EWOULDBLOCK {
		return 0, nil
	}
	if errno != 0 {
		return 0, os.NewSyscallError("recvmmsg", errno)
	}

	n := int(r0)
	for i := 0; i < n; i++ {
		got := int(msgs[i].MsgLen)
		if got > recvSlotCap {
			// 超过槽位：报文被截断，数据已丢失。计数并丢弃本槽位。
			s.truncated.Add(1)
			if s.truncLog.CompareAndSwap(false, true) {
				s.logger.Warn("批量收包槽位不足（", recvSlotCap, " 字节），报文被截断；",
					"请设置 FLOWTLS_RECVMMSG=0 关闭批量收包")
			}
			r.lens[i] = -1
			continue
		}
		r.lens[i] = got
	}
	return n, nil
}

// recvBatchEnabled 决定是否使用 recvmmsg 批量收包。
//
// 默认开启：挂上内核 cBPF 过滤后，到达 recvFD 的均为本隧道目标端口的 TCP 报文，
// 开启 recvmmsg 可将单轮 256 帧的系统调用次数降到 1/8，显著降低单核 CPU 开销；
// 仍保留环境变量作为紧急回退与 A/B 测试旋钮：
//
//	FLOWTLS_RECVMMSG=1  开启（默认）
//	FLOWTLS_RECVMMSG=0  关闭（退化为逐帧 recvfrom）
func recvBatchEnabled() bool {
	v, ok := os.LookupEnv("FLOWTLS_RECVMMSG")
	if !ok {
		return true
	}
	return v != "0" && v != "false"
}

// erestartSys 是内核内部的「系统调用应当被重启」返回码。
//
// 它**不在**用户空间的 errno 表里（标准 errno 最大约 133），所以 syscall
// 包的常量里没有它，但内核会把它返回给用户态。Go 运行时的异步抢占
// （GC/调度器发 SIGURG）正是这种情形：实测偶发 `recvfrom: errno 512`。
const erestartSys = syscall.Errno(512)

// isInterrupted 判断一次 syscall 是否只是被信号打断（可安全重试）。
func isInterrupted(errno syscall.Errno) bool {
	return errno == syscall.EINTR || errno == erestartSys
}

// sysSendmmsg 返回当前架构上 sendmmsg 的 syscall 编号。
//
// 标准库 syscall 包的 SYS_* 常量不能直接用：amd64 的 zsysnum 只生成到 303，
// 而 sendmmsg 是 307；arm64 上倒是有（269）。取值来自各架构 unistd.h。
func sysSendmmsg() uintptr {
	switch runtime.GOARCH {
	case "amd64":
		return 307
	case "arm64", "riscv64", "loong64":
		return 269
	case "arm":
		return 374
	case "386":
		return 345
	case "ppc64", "ppc64le":
		return 349
	case "s390x":
		return 358
	default:
		return 0
	}
}

// sysRecvmmsg 返回当前架构上 recvmmsg 的 syscall 编号。
//
// 与 sysSendmmsg 同理：标准库 syscall 包的 SYS_* 常量不完整
// （amd64 的 zsysnum 只生成到 303），取值来自各架构 unistd.h。
func sysRecvmmsg() uintptr {
	switch runtime.GOARCH {
	case "amd64":
		return 299
	case "arm64", "riscv64", "loong64":
		return 243
	case "arm":
		return 365
	case "386":
		return 337
	case "ppc64", "ppc64le":
		return 343
	case "s390x":
		return 357
	default:
		return 0
	}
}

// msgHdr / mmsgHdr / iovec 的结构体定义按 32/64 位架构拆分在
// socket_linux_32.go 与 socket_linux_64.go 中，确保与各架构内核 ABI 一致。

// rawSockaddrLL 是内核 struct sockaddr_ll 的精确布局（20 字节）。
//
// **不能用 syscall.SockaddrLinklayer 代替**，两个原因都是致命的：
//
//  1. 它的字段顺序不是 family 开头（第一个字段是 Protocol），
//     直接传给内核会把协议号当成地址族，调用返回 EAFNOSUPPORT；
//  2. 它末尾带一个 `raw` 字段（RawSockaddrLinklayer），
//     unsafe.Sizeof 得到 48 而内核只认 20。msg_namelen 传大了，
//     内核会读到结构体之外的内存。
//
// 实测后果：sendmmsg 每次返回错误；若调用方吞掉错误，报文就全部静默丢失
// ——表现是「TCP 握手成功但 QUIC 永远超时」。
type rawSockaddrLL struct {
	Family   uint16 // sll_family = AF_PACKET
	Protocol uint16 // sll_protocol = htons(ETH_P_IP)
	Ifindex  int32  // sll_ifindex
	Hatype   uint16 // sll_hatype
	Pkttype  uint8  // sll_pkttype
	Halen    uint8  // sll_halen
	Addr     [8]byte
}

// rawSockaddrIn 是内核 struct sockaddr_in 的精确布局（16 字节）。
//
// 同样不能用 syscall.SockaddrInet4：它的第一个字段是 Port，family 在末尾的
// `raw` 里，直接传会得到 EAFNOSUPPORT。
type rawSockaddrIn struct {
	Family uint16 // sin_family = AF_INET
	Port   uint16 // sin_port（sendto 时可为 0）
	Addr   [4]byte
	Zero   [8]byte
}

// rawSockaddrIn6 是内核 struct sockaddr_in6 的精确布局（28 字节）。
//
// 与 rawSockaddrIn 同理不能直接用 syscall.SockaddrInet6：
// 它的 family 也在末尾的 raw 里。注意 Flowinfo 与 Scope_id
// **必须显式清零**（Go 零值满足），否则内核可能按旧 scope 选错网卡。
type rawSockaddrIn6 struct {
	Family   uint16   // sin6_family = AF_INET6
	Port     uint16   // sin6_port（sendto 时可为 0）
	Flowinfo uint32   // sin6_flowinfo，恒 0
	Addr     [16]byte // sin6_addr
	ScopeID  uint32   // sin6_scope_id，链路本地地址才需要
}

// defaultRouteInfo 是默认路由信息（对应 Rust `DefaultRoute`）。
type defaultRouteInfo struct {
	ifindex int
	ifname  string
	gateway netip.Addr
}

// defaultRoute 取默认路由所在的网卡索引与网关。
//
// AF_PACKET 发送必须指定 ifindex，而服务端常处于 NAT 后面（本机地址 10.x、
// 出口是公网 IP），不能靠「接口地址等于 local_ip」去找。直接读内核路由表
// 取默认路由那一块最可靠。
func defaultRoute() (defaultRouteInfo, error) {
	content, err := os.ReadFile("/proc/net/route")
	if err != nil {
		return defaultRouteInfo{}, err
	}
	var best *defaultRouteInfo
	bestMetric := ^uint32(0)
	for _, line := range strings.Split(string(content), "\n")[1:] {
		f := strings.Fields(line)
		// 格式：Iface Destination Gateway Flags RefCnt Use Metric Mask ...
		// 必须同时校验 Destination == 00000000、Mask == 00000000 且 Flags 含 RTF_UP(0x1)，
		// 否则 VPN 常见的 0.0.0.0/1 路由（Mask=00000080）或已停用路由会被误选为默认路由。
		if len(f) < 8 || f[1] != "00000000" || f[7] != "00000000" {
			continue
		}
		flags, err := parseHexUint32(f[3])
		if err != nil || flags&0x1 == 0 {
			continue
		}
		metric, _ := parseUint32(f[6])
		// 网关字段是 8 位十六进制、主机字节序（小端），例如 0100000A → 10.0.0.1
		gw, err := parseHexUint32(f[2])
		if err != nil {
			continue
		}
		var gwOct [4]byte
		binary.LittleEndian.PutUint32(gwOct[:], gw)
		// 用 net.InterfaceByName 而不是 syscall.IfNametoindex：
		// 后者在这个 Go 版本的 syscall 包里已不导出。
		iface, err := net.InterfaceByName(f[0])
		if err != nil || iface.Index <= 0 {
			continue
		}
		if metric < bestMetric {
			bestMetric = metric
			best = &defaultRouteInfo{
				ifindex: iface.Index,
				ifname:  f[0],
				gateway: netip.AddrFrom4(gwOct),
			}
		}
	}
	if best == nil {
		return defaultRouteInfo{}, fmt.Errorf("无默认路由")
	}
	return *best, nil
}

func parseUint32(s string) (uint32, error) {
	var v uint32
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, fmt.Errorf("非数字: %q", s)
		}
		v = v*10 + uint32(c-'0')
	}
	return v, nil
}

// parseHexUint32 解析 8 位十六进制（/proc/net/route 的 Gateway 列，
// 无 0x 前缀）。**故意不剥前缀**：这是 Rust 的原始实现，见文件头说明。
func parseHexUint32(s string) (uint32, error) {
	var v uint32
	for _, c := range s {
		var d uint32
		switch {
		case c >= '0' && c <= '9':
			d = uint32(c - '0')
		case c >= 'a' && c <= 'f':
			d = uint32(c-'a') + 10
		case c >= 'A' && c <= 'F':
			d = uint32(c-'A') + 10
		default:
			return 0, fmt.Errorf("非十六进制: %q", s)
		}
		v = v<<4 | d
	}
	return v, nil
}

// resolveNeighborMAC 解析下一跳的 MAC 地址（对应 Rust `resolve_neighbor_mac`）。
//
// 下一跳判定：目的 IP 与默认网关同网段直接用目的本身，否则走网关。
// 实际场景（家庭宽带 ↔ 云主机）几乎总是走网关。
// 邻居表里没有条目时先发一个 UDP 包触发内核 ARP，再轮询一会儿。
func resolveNeighborMAC(gateway, dst netip.Addr, ifname string) ([6]byte, bool) {
	var zero [6]byte
	if !gateway.Is4() || !dst.Is4() {
		return zero, false
	}
	g := gateway.As4()
	d := dst.As4()
	// 目的与网关的 /24 是否相同（Rust 用前 3 字节的简单启发式）
	nextHop := gateway
	if g[0] == d[0] && g[1] == d[1] && g[2] == d[2] {
		nextHop = dst
	}
	if mac, ok := arpLookup(nextHop, ifname); ok {
		return mac, true
	}
	// 触发内核 ARP：UDP connect + 发一个字节，内核会解析邻居
	triggerARP(nextHop)
	// 最多等 500ms；ARP 通常 10ms 内回来
	for i := 0; i < 25; i++ {
		time.Sleep(20 * time.Millisecond)
		if mac, ok := arpLookup(nextHop, ifname); ok {
			return mac, true
		}
	}
	return zero, false
}

// arpLookup 从 /proc/net/arp 查指定 IP 的 MAC（对应 Rust `arp_lookup`）。
//
// **与 Rust 的唯一差异**：Flags 列用 parseARPFlags 剥掉 "0x" 前缀再解析。
//
// Rust 用 `u32::from_str_radix(flags, 16)`，而该列实际内容是 "0x2"（带前缀），
// 解析必然失败 → 本函数在 Linux 上永远返回 false → 发送永远退化成 IPPROTO_RAW。
// 对岸代价是每次建连白等 514ms（ARN 查不到 → 25×20ms 轮询）+ 吞吐只有 1/3~1/4。
//
// 启用 AF_PACKET 需要同时满足两个条件，两件都已经做了：
//  1. 剥前缀修正解析（本函数）；
//  2. 保证 IP 头里的源地址是本机网卡地址（newRawSocket 的自动纠正）。
func arpLookup(ip netip.Addr, ifname string) ([6]byte, bool) {
	var zero [6]byte
	content, err := os.ReadFile("/proc/net/arp")
	if err != nil {
		return zero, false
	}
	// 格式：IP address  HW type  Flags  HW address  Mask  Device
	// Flags 0x2 表示 ATF_COM（已完成），0x0 是未完成
	for _, line := range strings.Split(string(content), "\n")[1:] {
		f := strings.Fields(line)
		if len(f) < 6 || f[5] != ifname {
			continue
		}
		addr, err := netip.ParseAddr(f[0])
		if err != nil || addr != ip {
			continue
		}
		flags, err := parseARPFlags(f[2])
		if err != nil {
			return zero, false
		}
		if flags&0x2 == 0 {
			continue
		}
		parts := strings.Split(f[3], ":")
		if len(parts) != 6 {
			return zero, false
		}
		var mac [6]byte
		for i, p := range parts {
			v, err := parseHexUint32(p)
			if err != nil || v > 0xFF {
				return zero, false
			}
			mac[i] = byte(v)
		}
		return mac, true
	}
	return zero, false
}

// parseARPFlags 解析 /proc/net/arp 的 Flags 列，允许 "0x" / "0X" 前缀。
//
// 单独一个函数而不是改 parseHexUint32：后者还服务 /proc/net/route 的
// Gateway 列（那列**没有**前缀），改它会连带影响路由解析。
func parseARPFlags(s string) (uint32, error) {
	if len(s) > 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X') {
		s = s[2:]
	}
	if s == "" {
		return 0, fmt.Errorf("空的 ARP flags")
	}
	return parseHexUint32(s)
}

// sameFamily 判断两个地址是否属于同一地址族。
//
// ::ffff:a.b.c.d 这种 v4-mapped 必须先 Unmap 再判族：
// 它在 netip 里 Is6() 为 true，但语义上是 IPv4，
// 拿它去当 v6 隧道的源地址会写出一个对端无法回包的伪包。
func sameFamily(a, b netip.Addr) bool {
	a = a.Unmap()
	b = b.Unmap()
	return a.Is4() == b.Is4()
}

// addrOnHost 判断 ip 是否配置在本机任一网卡上。
// 只用于决定「配置的源地址能不能直接写进 IP 头」，
// 不参与任何转发决策，因此网卡列表取一次就够（不缓存：
// 建连频率很低，而源地址被热插拔改掉的场景更难排查）。
func addrOnHost(ip netip.Addr) bool {
	ip = ip.Unmap()
	ifaces, err := net.Interfaces()
	if err != nil {
		// 拿不到网卡列表时保守返回 true：宁可保持配置值，
		// 也不要因为一次枚举失败就把用户明确写的源地址改掉。
		return true
	}
	for _, iface := range ifaces {
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			addr, ok := netip.AddrFromSlice(ipNet.IP)
			if ok && addr.Unmap() == ip {
				return true
			}
		}
	}
	return false
}

// isLocalDst 判断目的地址是否属于本机（回环或本机网卡地址）。
//
// 这类目标必须走 IPPROTO_RAW：AF_PACKET 的下一跳是按默认路由算的
// （网关 MAC + 物理网卡），把发往 lo 的包按那个下一跳送出去会直接断掉本机联调。
func isLocalDst(dst netip.Addr) bool {
	if dst.IsLoopback() {
		return true
	}
	return addrOnHost(dst)
}

// afPacketWanted 决定这个方向是否尝试使用 AF_PACKET 发送。
//
// want 是调用方按方向给出的默认偏好（服务端 true / 客户端 false，
// 理由见文件头）；FLOWTLS_AF_PACKET 可以强制覆盖。
func afPacketWanted(want bool) bool {
	v, ok := os.LookupEnv("FLOWTLS_AF_PACKET")
	if !ok {
		return want
	}
	return v != "0" && v != "false"
}

// qdiscBypassEnabled 决定 AF_PACKET 发送是否开 PACKET_QDISC_BYPASS。
//
// # 为什么不是简单的开关
//
// 它省掉 qdisc 的入队/出队与软中断唤醒，实测有效：生产服务端（virtio_net，
// 1 核 ARM）传 100MB 的 CPU 成本从 0.044 降到 0.039 CPU秒/MB（约 −10%）。
//
// 但它在**某些驱动上会让 sendto 返回成功、包却不上线**（e1000/QEMU，
// DEVTIPS 84）。那种失败是完全静默的：伪 TCP 层没有重传，现象只是
// 「握手永远超时」，日志里一个字都没有——排查代价极高。
//
// 所以这里用**驱动白名单**而不是默认开启：只有经过实测验证的驱动才开。
// 目前只有 virtio_net。将来验证了别的驱动就往 allowedQdiscBypassDrivers 里加，
// 而不是把默认值改成 true。
//
// 环境变量仍然优先，用于现场 A/B 与回退：
//
//	FLOWTLS_QDISC_BYPASS=1  强制开（自担风险）
//	FLOWTLS_QDISC_BYPASS=0  强制关
func qdiscBypassEnabled(ifname string) bool {
	if v, ok := os.LookupEnv("FLOWTLS_QDISC_BYPASS"); ok {
		return v != "0" && v != "false"
	}
	return allowedQdiscBypassDrivers[interfaceDriver(ifname)]
}

// allowedQdiscBypassDrivers 是已验证 PACKET_QDISC_BYPASS 可用的网卡驱动。
//
// virtio_net：生产服务端（Oracle Cloud，1 核 ARM）实测 0.044 → 0.039 CPU秒/MB，
// 且吞吐与 RTT 均无异常。
var allowedQdiscBypassDrivers = map[string]bool{
	"virtio_net": true,
}

// interfaceDriver 返回网卡的内核驱动名（读 /sys/class/net/<if>/device/driver
// 的符号链接名）。读不到时返回空串——空串不在白名单里，等同「不开 bypass」，
// 这是安全的默认方向。
func interfaceDriver(ifname string) string {
	if ifname == "" {
		return ""
	}
	link, err := os.Readlink("/sys/class/net/" + ifname + "/device/driver")
	if err != nil {
		return ""
	}
	// link 形如 "../../../bus/pci/drivers/virtio_net"
	if i := strings.LastIndexByte(link, '/'); i >= 0 {
		return link[i+1:]
	}
	return link
}

// triggerARP 用 UDP 包触发内核做一次 ARP 解析（不关心是否送达）。
func triggerARP(target netip.Addr) {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, 0)
	if err != nil {
		return
	}
	defer syscall.Close(fd)
	sa := &syscall.SockaddrInet4{Port: 9, Addr: target.As4()} // discard 端口
	_ = syscall.Sendto(fd, []byte{'x'}, 0, sa)
}

// localIPFor 通过一个临时 UDP socket 让内核选路，拿到出口 IP
// （对应 Rust `local_ip_for`）。
//
// 地址族跟 dst 走：IPv4 用 AF_INET，IPv6 用 AF_INET6。
// v6 这条例程是 IPv6 能用的前提之一 —— 客户端与服务端都要靠它
// 填 IP 头里的源地址，而 AF_INET socket 对 v6 目的地址直接返回
// 「网络不可达」。
func localIPFor(dst netip.Addr) (netip.Addr, error) {
	if dst.Is4In6() {
		dst = dst.Unmap()
	}
	if dst.Is6() {
		fd, err := syscall.Socket(syscall.AF_INET6, syscall.SOCK_DGRAM, 0)
		if err != nil {
			return netip.Addr{}, err
		}
		defer syscall.Close(fd)
		// UDP connect 不会真的发包，只触发路由查询
		sa := &syscall.SockaddrInet6{Port: 443, Addr: dst.As16()}
		if err = syscall.Connect(fd, sa); err != nil {
			return netip.Addr{}, err
		}
		raw, err := syscall.Getsockname(fd)
		if err != nil {
			return netip.Addr{}, err
		}
		in6, ok := raw.(*syscall.SockaddrInet6)
		if !ok {
			return netip.Addr{}, fmt.Errorf("意外的 sockaddr 类型 %T", raw)
		}
		return netip.AddrFrom16(in6.Addr), nil
	}

	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, 0)
	if err != nil {
		return netip.Addr{}, err
	}
	defer syscall.Close(fd)
	// UDP connect 不会真的发包，只触发路由查询
	sa := &syscall.SockaddrInet4{Port: 443, Addr: dst.As4()}
	if err = syscall.Connect(fd, sa); err != nil {
		return netip.Addr{}, err
	}
	raw, err := syscall.Getsockname(fd)
	if err != nil {
		return netip.Addr{}, err
	}
	in, ok := raw.(*syscall.SockaddrInet4)
	if !ok {
		return netip.Addr{}, fmt.Errorf("意外的 sockaddr 类型 %T", raw)
	}
	return netip.AddrFrom4(in.Addr), nil
}

// TakeFrameHandle 返回最近一帧的注入句柄。
//
// Linux 恒为 nil：AF_PACKET 不需要注入，没有 WINDIVERT_ADDRESS 这类东西。
// 保留这个方法是为了让 listener.go 的收包路径保持单一份代码。
func (s *rawSocket) TakeFrameHandle() frameHandle { return nil }

// ---- FakeTCP Linux 内核加速辅助：强制大缓冲 + PACKET_VNET_HDR TCPv4 GSO/TSO ----

// setRawSockBuf 优先使用 SO_RCVBUFFORCE / SO_SNDBUFFORCE 强制申请大缓冲，
// 突破 OpenWrt 等路由器默认 net.core.rmem_max=208KB 截断；无 CAP_NET_ADMIN 时自动回退普通选项。
func setRawSockBuf(fd, optForce, optNormal, size int) {
	if syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, optForce, size) != nil {
		_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, optNormal, size)
	}
}

// openAFPacketGSOFD 创建并初始化带 PACKET_VNET_HDR 的专用 IPv4 AF_PACKET(SOCK_RAW) 发送 fd。
func openAFPacketGSOFD(ifindex int, qdiscBypass, attachDropBPF bool) (int, error) {
	// 注意 Linux net/packet/af_packet.c 两条硬约束：
	//   1. PACKET_VNET_HDR 仅允许 SOCK_RAW（SOCK_DGRAM 返回 EINVAL）；
	//   2. socket() 时 protocol 必须传 0，先 setsockopt(PACKET_VNET_HDR) 再 Bind，
	//      否则内核 packet_create() 会立刻置位 po->running=1 导致返回 EBUSY。
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, 0)
	if err != nil {
		return -1, err
	}
	// 开启 PACKET_VNET_HDR：允许在以太网帧前附加 10 字节 virtio_net_hdr 指示内核/网卡做 TCPv4 GSO/TSO。
	if err := syscall.SetsockoptInt(fd, syscall.SOL_PACKET, packetVnetHdr, 1); err != nil {
		_ = syscall.Close(fd)
		return -1, err
	}
	sll := &syscall.SockaddrLinklayer{
		Protocol: htons(syscall.ETH_P_IP),
		Ifindex:  ifindex,
	}
	if err := syscall.Bind(fd, sll); err != nil {
		_ = syscall.Close(fd)
		return -1, err
	}
	if qdiscBypass {
		_ = syscall.SetsockoptInt(fd, syscall.SOL_PACKET, packetQdiscBypass, 1)
	}
	setRawSockBuf(fd, syscall.SO_SNDBUFFORCE, syscall.SO_SNDBUF, 8*1024*1024)
	_ = syscall.SetsockoptInt(fd, syscall.SOL_PACKET, packetIgnoreOutgoing, 1)
	_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, 4096)
	if attachDropBPF {
		_ = attachBPF(fd, buildDropAllBPF())
	}
	sndTimeout := syscall.Timeval{Sec: 2}
	_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_SNDTIMEO, &sndTimeout)
	return fd, nil
}

// virtioNetHdr 对应 Linux include/uapi/linux/virtio_net.h 的 struct virtio_net_hdr（10 字节，主机字节序）。
type virtioNetHdr struct {
	Flags      uint8
	GSOType    uint8
	HdrLen     uint16
	GSOSize    uint16
	CsumStart  uint16
	CsumOffset uint16
}

const ethHdrLen = 14

// tcpGSOBufPool 复用 64KB 连续拼接缓冲，消除 TCPv4 GSO 发送热路径堆分配。
var tcpGSOBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, virtioNetHdrLen+ethHdrLen+tcpGSOMaxPayload+2048)
		return &b
	},
}

// tcpPseudoHeaderPartialSum 计算 IPv4 TCP 伪首部不含长度字段的 16 位一补数和（不取反）。
// Linux CHECKSUM_PARTIAL + VIRTIO_NET_HDR_GSO_TCPV4 约定：TCP 头 checksum 预填此值，
// 由内核 tcp4_gso_segment / 网卡 TSO 为每个切片自动补齐该片长度并累加载荷取反。
func tcpPseudoHeaderPartialSum(srcIP, dstIP []byte) uint16 {
	sum := uint32(binary.BigEndian.Uint16(srcIP[0:2])) +
		uint32(binary.BigEndian.Uint16(srcIP[2:4])) +
		uint32(binary.BigEndian.Uint16(dstIP[0:2])) +
		uint32(binary.BigEndian.Uint16(dstIP[2:4])) +
		uint32(6) // IPPROTO_TCP
	for sum > 0xffff {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return uint16(sum)
}

// scanTCPv4GSOChunk 从 pkts[start:] 向后扫描可合并进同一 TCPv4 GSO 大包的连续报文段 [start:end)。
// 返回 end、基础头部长度 hdrLen（IPv4 20B + TCP 头）、单段载荷长度 segSize 与总载荷字节数 totalPay。
func scanTCPv4GSOChunk(pkts [][]byte, start int) (end, hdrLen, segSize, totalPay int) {
	p0 := pkts[start]
	if len(p0) <= 40 || p0[0] != 0x45 || p0[9] != 6 {
		return start + 1, 0, 0, 0
	}
	tcpHdrLen := int(p0[20+12]>>4) * 4
	if tcpHdrLen < 20 || tcpHdrLen > 60 {
		return start + 1, 0, 0, 0
	}
	hdrLen = 20 + tcpHdrLen
	segSize = len(p0) - hdrLen
	if segSize <= 0 || hdrLen+segSize > tcpGSOMaxPayload {
		return start + 1, 0, 0, 0
	}
	// 仅合并纯数据包（不含 SYN / FIN / RST）
	flags0 := p0[20+13]
	if flags0&(TCPSYN|TCPFIN|TCPRST) != 0 {
		return start + 1, 0, 0, 0
	}

	expectedSeq := binary.BigEndian.Uint32(p0[20+4:20+8]) + uint32(segSize)
	totalPay = segSize
	end = start + 1

	for end < len(pkts) && end-start < tcpGSOMaxSegs {
		pk := pkts[end]
		if len(pk) <= hdrLen || pk[0] != 0x45 || pk[9] != 6 {
			break
		}
		if int(pk[20+12]>>4)*4 != tcpHdrLen {
			break
		}
		// 必须同一四元组、同一 Ack、同一 Flags 且 seq 严格连续
		if !bytes.Equal(pk[12:20], p0[12:20]) ||
			!bytes.Equal(pk[20:24], p0[20:24]) ||
			!bytes.Equal(pk[20+8:20+12], p0[20+8:20+12]) ||
			pk[20+13] != flags0 {
			break
		}
		if binary.BigEndian.Uint32(pk[20+4:20+8]) != expectedSeq {
			break
		}
		payLen := len(pk) - hdrLen
		if payLen <= 0 || payLen > segSize || hdrLen+totalPay+payLen > tcpGSOMaxPayload {
			break
		}
		totalPay += payLen
		expectedSeq += uint32(payLen)
		end++
		if payLen < segSize {
			// Linux TCP GSO 仅允许最后一个分段短于 gso_size，遇到短尾即截断本段。
			break
		}
	}
	return end, hdrLen, segSize, totalPay
}

// buildTCPv4GSOPacket 将连续的 IPv4/TCP 数据包切片合并为一个带 10 字节 virtio_net_hdr
// 和 14 字节以太网头的 SOCK_RAW 大包。
func buildTCPv4GSOPacket(dst []byte, dstMAC, srcMAC [6]byte, chunk [][]byte, hdrLen, segSize, totalPay int) []byte {
	totalLen := virtioNetHdrLen + ethHdrLen + hdrLen + totalPay
	if cap(dst) < totalLen {
		dst = make([]byte, totalLen)
	} else {
		dst = dst[:totalLen]
	}
	// 1. 写入 10 字节 virtio_net_hdr（主机字节序，SOCK_RAW 偏移包含 14 字节以太网头）
	vh := (*virtioNetHdr)(unsafe.Pointer(&dst[0]))
	*vh = virtioNetHdr{
		Flags:      virtioNetHdrFNeedsCsum,
		GSOType:    virtioNetHdrGSOTCPv4,
		HdrLen:     uint16(ethHdrLen + hdrLen),
		GSOSize:    uint16(segSize),
		CsumStart:  ethHdrLen + 20,
		CsumOffset: 16,
	}
	// 2. 写入 14 字节以太网头（dstMAC + srcMAC + EtherType IPv4 0x0800）
	eth := dst[virtioNetHdrLen : virtioNetHdrLen+ethHdrLen]
	copy(eth[0:6], dstMAC[:])
	copy(eth[6:12], srcMAC[:])
	eth[12], eth[13] = 0x08, 0x00

	// 3. 复制首包 IPv4+TCP 头，并顺次拼接所有分段载荷
	ipOff := virtioNetHdrLen + ethHdrLen
	copy(dst[ipOff:ipOff+hdrLen], chunk[0][:hdrLen])
	off := ipOff + hdrLen
	for _, p := range chunk {
		n := copy(dst[off:], p[hdrLen:])
		off += n
	}
	// 4. 更新 IPv4 TotalLength 与头校验和，TCP Checksum 置为不含长度的伪首部正和（CHECKSUM_PARTIAL）
	ipHdr := dst[ipOff : ipOff+20]
	binary.BigEndian.PutUint16(ipHdr[2:4], uint16(hdrLen+totalPay))
	ipHdr[10], ipHdr[11] = 0, 0
	binary.BigEndian.PutUint16(ipHdr[10:12], fold(sum16(ipHdr)))
	tcpCsum := tcpPseudoHeaderPartialSum(ipHdr[12:16], ipHdr[16:20])
	binary.BigEndian.PutUint16(dst[ipOff+20+16:ipOff+20+18], tcpCsum)
	return dst
}

// sendBatchGSOLocked 在已持有 sendMu.RLock 时使用 gsoFD 合并发送连续 TCPv4 数据包段。
// 若底层驱动/内核不支持 PACKET_VNET_HDR GSO，自动原子禁用并无缝降级到 sendBatchMmsgLocked。
func (s *rawSocket) sendBatchGSOLocked(pkts [][]byte, dst netip.Addr) (int, error) {
	sa := s.destSockaddr(dst)
	sent := 0
	i := 0
	for i < len(pkts) {
		end, hdrLen, segSize, totalPay := scanTCPv4GSOChunk(pkts, i)
		if end-i >= 2 {
			bp := tcpGSOBufPool.Get().(*[]byte)
			gsoPkt := buildTCPv4GSOPacket(*bp, s.nextHopMAC, s.srcMAC, pkts[i:end], hdrLen, segSize, totalPay)
			var err error
			for {
				err = syscall.Sendto(s.gsoFD, gsoPkt, 0, sa)
				if err == nil {
					break
				}
				if errors.Is(err, syscall.EINTR) || errors.Is(err, erestartSys) {
					if s.closed.Load() {
						err = errSocketClosed
						break
					}
					continue
				}
				break
			}
			*bp = gsoPkt[:0]
			tcpGSOBufPool.Put(bp)

			if err != nil {
				// 若驱动/内核拒绝 VNET_HDR GSO（EINVAL/EIO/EOPNOTSUPP/EMSGSIZE），
				// 永久降级到 sendmmsg 并把剩余所有包无损发完。
				if errors.Is(err, syscall.EINVAL) || errors.Is(err, syscall.EIO) ||
					errors.Is(err, syscall.EOPNOTSUPP) || errors.Is(err, syscall.EMSGSIZE) {
					s.gsoDisabled.Store(true)
					n, merr := s.sendBatchMmsgLocked(pkts[i:], dst)
					return sent + n, merr
				}
				if sent > 0 {
					return sent, nil
				}
				return 0, os.NewSyscallError("sendto(tso)", err)
			}
			sent += end - i
			i = end
			continue
		}
		// 零散包（单包/控制包/不连续包）走原 sendFD 的 sendmmsg。
		n, err := s.sendBatchMmsgLocked(pkts[i:i+1], dst)
		sent += n
		if err != nil {
			if sent > 0 {
				return sent, nil
			}
			return 0, err
		}
		i++
	}
	return sent, nil
}
