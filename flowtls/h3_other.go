//go:build !linux

package flowtls

// 非 Linux 平台（Windows / macOS / FreeBSD）的 H3/UDP 收发回退实现：
// 保持与 h3_linux.go 完全一致的函数签名，确保全平台交叉编译通过。

import (
	"net"
	"net/netip"
)

const h3RecvBatchSize = 16

func udpSendBatch(conn *net.UDPConn, connected bool, peer netip.AddrPort, pkts [][]byte) (int, error) {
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

func udpRecvBatch(conn *net.UDPConn, bufs [][]byte, addrs []netip.AddrPort, lens []int) (int, error) {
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

// setUDPSocketBuffers 在非 Linux 平台直接使用标准 SetReadBuffer / SetWriteBuffer。
func setUDPSocketBuffers(conn *net.UDPConn, size int) {
	if conn == nil || size <= 0 {
		return
	}
	_ = conn.SetReadBuffer(size)
	_ = conn.SetWriteBuffer(size)
}
