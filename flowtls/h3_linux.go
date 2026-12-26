//go:build linux

package flowtls

// 本文件为 H3 / 纯加密 UDP 模式提供 Linux 平台的 sendmmsg / recvmmsg 批量收发加速：
//   - 通过 net.UDPConn.SyscallConn() 接入 Go runtime netpoller，保留非阻塞 epoll 唤醒与
//     conn.Close() 安全退出语义，绝不忙等也无 fd 竞态；
//   - 发送侧一次 SYS_SENDMMSG 最多发出 maxSendBatch(32) 个 UDP 报文；
//   - 接收侧一次 SYS_RECVMMSG 最多收取 h3RecvBatchSize(16) 个 UDP 报文；
//   - 复用 socket_linux.go 中已验证全架构对齐的 iovec / mmsgHdr / rawSockaddrIn / rawSockaddrIn6。

import (
	"encoding/binary"
	"net"
	"net/netip"
	"syscall"
	"unsafe"
)

// h3RecvBatchSize 是 H3/UDP 模式单次 recvmmsg 最多收取的报文槽位数。
const h3RecvBatchSize = 16

// fillUDPSockaddr 按底层 UDP socket 地址族填充 sendmmsg 所需的目的 sockaddr。
// 双栈 IPv6 socket（[::]:port）发往 IPv4 目标时必须填 IPv4-mapped IPv6（::ffff:a.b.c.d），
// 否则内核返回 EAFNOSUPPORT。
func fillUDPSockaddr(isV6Sock bool, dst netip.AddrPort, sin *rawSockaddrIn, sin6 *rawSockaddrIn6) (uintptr, uint32) {
	ip := dst.Addr().Unmap()
	portBE := htons(dst.Port())
	if isV6Sock {
		var addr16 [16]byte
		if ip.Is4() {
			a4 := ip.As4()
			addr16[10] = 0xff
			addr16[11] = 0xff
			copy(addr16[12:16], a4[:])
		} else {
			addr16 = ip.As16()
		}
		*sin6 = rawSockaddrIn6{
			Family: syscall.AF_INET6,
			Port:   portBE,
			Addr:   addr16,
		}
		return uintptr(unsafe.Pointer(sin6)), uint32(unsafe.Sizeof(*sin6))
	}
	*sin = rawSockaddrIn{
		Family: syscall.AF_INET,
		Port:   portBE,
		Addr:   ip.As4(),
	}
	return uintptr(unsafe.Pointer(sin)), uint32(unsafe.Sizeof(*sin))
}

// isIPv6UDPSock 判断 *net.UDPConn 是否为 IPv6/双栈 socket。
func isIPv6UDPSock(conn *net.UDPConn) bool {
	if la, ok := conn.LocalAddr().(*net.UDPAddr); ok && la.IP != nil {
		return la.IP.To4() == nil
	}
	return false
}

// udpSendBatch 在 Linux 上使用 SYS_SENDMMSG 批量发送多个 UDP 报文（一次最多 maxSendBatch 个）。
// connected=true 表示客户端已 DialUDP 的连接态 socket（无需传目的地址）；
// connected=false 表示服务端共享监听 socket（全部发往 peer）。
func udpSendBatch(conn *net.UDPConn, connected bool, peer netip.AddrPort, pkts [][]byte) (int, error) {
	if len(pkts) == 0 {
		return 0, nil
	}
	trap := sysSendmmsg()
	if trap == 0 || len(pkts) == 1 {
		return udpSendFallback(conn, connected, peer, pkts)
	}
	rawConn, err := conn.SyscallConn()
	if err != nil {
		return udpSendFallback(conn, connected, peer, pkts)
	}

	var (
		namePtr uintptr
		nameLen uint32
		sin     rawSockaddrIn
		sin6    rawSockaddrIn6
	)
	if !connected {
		if !peer.IsValid() {
			return 0, nil
		}
		namePtr, nameLen = fillUDPSockaddr(isIPv6UDPSock(conn), peer, &sin, &sin6)
	}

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
				iovs[i].Len = uintptr(len(pkts[i]))
			} else {
				iovs[i].Base = 0
				iovs[i].Len = 0
			}
			msgs[i].Hdr.Name = namePtr
			msgs[i].Hdr.Namelen = nameLen
			msgs[i].Hdr.Iov = uintptr(unsafe.Pointer(&iovs[i]))
			msgs[i].Hdr.Iovlen = 1
			msgs[i].Hdr.Control = 0
			msgs[i].Hdr.Controllen = 0
			msgs[i].Hdr.Flags = 0
			msgs[i].MsgLen = 0
		}

		var sent int
		var serr error
		cerr := rawConn.Write(func(fd uintptr) bool {
			r, _, errno := syscall.Syscall6(
				trap, fd,
				uintptr(unsafe.Pointer(&msgs[0])),
				uintptr(n),
				syscall.MSG_DONTWAIT, 0, 0,
			)
			if errno == syscall.EAGAIN || errno == syscall.EWOULDBLOCK {
				return false
			}
			if errno == syscall.EINTR {
				return false
			}
			if errno != 0 {
				serr = errno
				return true
			}
			sent = int(r)
			return true
		})
		if cerr != nil {
			return total, cerr
		}
		if serr != nil {
			return total, serr
		}
		total += sent
		if sent < n {
			return total, nil
		}
		pkts = pkts[n:]
	}
	return total, nil
}

func udpSendFallback(conn *net.UDPConn, connected bool, peer netip.AddrPort, pkts [][]byte) (int, error) {
	sent := 0
	for _, p := range pkts {
		var err error
		if connected {
			_, err = conn.Write(p)
		} else if peer.IsValid() {
			_, err = conn.WriteToUDPAddrPort(p, peer)
		}
		if err != nil {
			return sent, err
		}
		sent++
	}
	return sent, nil
}

// parseRawSockaddr 将 recvmmsg 写回的内核 sockaddr_in / sockaddr_in6 解析为 netip.AddrPort。
func parseRawSockaddr(raw *[128]byte, n uint32) netip.AddrPort {
	if n < 8 {
		return netip.AddrPort{}
	}
	family := *(*uint16)(unsafe.Pointer(&raw[0]))
	port := binary.BigEndian.Uint16(raw[2:4])
	switch family {
	case syscall.AF_INET:
		var a4 [4]byte
		copy(a4[:], raw[4:8])
		return netip.AddrPortFrom(netip.AddrFrom4(a4), port)
	case syscall.AF_INET6:
		if n < 24 {
			return netip.AddrPort{}
		}
		var a16 [16]byte
		copy(a16[:], raw[8:24])
		return netip.AddrPortFrom(netip.AddrFrom16(a16).Unmap(), port)
	default:
		return netip.AddrPort{}
	}
}

// udpRecvBatch 在 Linux 上使用 SYS_RECVMMSG 一次收取最多 len(bufs)（<= h3RecvBatchSize）个 UDP 报文。
// addrs 可为 nil（客户端 connected socket 不需要解析对端地址）。
func udpRecvBatch(conn *net.UDPConn, bufs [][]byte, addrs []netip.AddrPort, lens []int) (int, error) {
	trap := sysRecvmmsg()
	n := len(bufs)
	if n > h3RecvBatchSize {
		n = h3RecvBatchSize
	}
	if trap == 0 || n <= 1 {
		if addrs != nil {
			rn, ap, err := conn.ReadFromUDPAddrPort(bufs[0])
			if err != nil {
				return 0, err
			}
			addrs[0] = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
			lens[0] = rn
			return 1, nil
		}
		rn, err := conn.Read(bufs[0])
		if err != nil {
			return 0, err
		}
		lens[0] = rn
		return 1, nil
	}
	rawConn, err := conn.SyscallConn()
	if err != nil {
		return 0, err
	}

	var iovs [h3RecvBatchSize]iovec
	var msgs [h3RecvBatchSize]mmsgHdr
	var rawAddrs [h3RecvBatchSize][128]byte
	for i := 0; i < n; i++ {
		iovs[i].Base = uintptr(unsafe.Pointer(&bufs[i][0]))
		iovs[i].Len = uintptr(len(bufs[i]))
		if addrs != nil {
			msgs[i].Hdr.Name = uintptr(unsafe.Pointer(&rawAddrs[i][0]))
			msgs[i].Hdr.Namelen = uint32(len(rawAddrs[i]))
		}
		msgs[i].Hdr.Iov = uintptr(unsafe.Pointer(&iovs[i]))
		msgs[i].Hdr.Iovlen = 1
	}

	var got int
	var rerr error
	cerr := rawConn.Read(func(fd uintptr) bool {
		r, _, errno := syscall.Syscall6(
			trap, fd,
			uintptr(unsafe.Pointer(&msgs[0])),
			uintptr(n),
			syscall.MSG_DONTWAIT, 0, 0,
		)
		if errno == syscall.EAGAIN || errno == syscall.EWOULDBLOCK || errno == syscall.EINTR {
			return false
		}
		if errno != 0 {
			rerr = errno
			return true
		}
		got = int(r)
		return true
	})
	if cerr != nil {
		return 0, cerr
	}
	if rerr != nil {
		return 0, rerr
	}
	for i := 0; i < got; i++ {
		lens[i] = int(msgs[i].MsgLen)
		if addrs != nil {
			addrs[i] = parseRawSockaddr(&rawAddrs[i], msgs[i].Hdr.Namelen)
		}
	}
	return got, nil
}

// setUDPSocketBuffers 为 Linux UDP socket 设置大收发缓冲：
// 优先尝试 SO_RCVBUFFORCE / SO_SNDBUFFORCE（需 CAP_NET_ADMIN/root，可突破 OpenWrt 等
// 路由器默认 net.core.rmem_max=208KB 的静默截断，防止 300+Mbps 高吞吐下内核丢包）；
// 无特权时静默回退到标准 SetReadBuffer / SetWriteBuffer。
func setUDPSocketBuffers(conn *net.UDPConn, size int) {
	if conn == nil || size <= 0 {
		return
	}
	var setR, setW bool
	if rawConn, err := conn.SyscallConn(); err == nil {
		_ = rawConn.Control(func(fd uintptr) {
			// Linux asm-generic/socket.h: SO_SNDBUFFORCE=32, SO_RCVBUFFORCE=33
			if syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUFFORCE, size) == nil {
				setR = true
			}
			if syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_SNDBUFFORCE, size) == nil {
				setW = true
			}
		})
	}
	if !setR {
		_ = conn.SetReadBuffer(size)
	}
	if !setW {
		_ = conn.SetWriteBuffer(size)
	}
}
