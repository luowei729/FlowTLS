// Command ftserver 是 flowtls 的联调服务端：真正转发出站 TCP/UDP。
//
// 它存在的意义不是「给用户用的服务端」，而是**跨语言互通的执行器**：
//
//	ftserver -listen 0.0.0.0:8443 -password xxx
//
// 跑通它 + ftdial 就等于证明传输层能在真实链路上工作（而不仅是单测自洽）。
// 需要 root 或 CAP_NET_RAW（raw socket）。
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/luowei729/flowtls"
	fttsubasa "github.com/luowei729/flowtls/tsubasa"
)

// passwordList 让 -password 可以重复给出（flag.Var）。
//
// 每给一次就是一条**独立凭据**（各自派生 authID 与 ip_id_mark）：
//
//	ftserver -password shared -password my-phone
//
// 只给一次时等价于单密码模式，多个客户端可以共用它。
type passwordList []string

func (p *passwordList) String() string { return strings.Join(*p, ",") }

func (p *passwordList) Set(v string) error {
	*p = append(*p, v)
	return nil
}

func main() {
	var (
		listen = flag.String("listen", "0.0.0.0:8443", "监听地址")
		// 可重复：每次一条凭据。用引号包住含空格的密码。
		passwords passwordList
		localIP   = flag.String("local-ip", "", "回包源 IP（NAT 云主机填内网地址；留空按路由探测）")
		isnMark   = flag.Uint("isn-mark", 0, "TCP ISN 分流标记（0=从 password 派生）")

		upMbps   = flag.Int("up", 0, "发往客户端的速率上限 Mbps（0=自动探测）")
		downMbps = flag.Int("down", 0, "兼容保留参数（tsubasa 自动探测接收速率）")
		verbose  = flag.Bool("v", false, "打印每 2 秒的路径统计")
	)
	flag.Var(&passwords, "password", "密码（可重复，每次一条凭据）")
	flag.Parse()

	if len(passwords) == 0 {
		flag.Usage()
		os.Exit(2)
	}
	addr, err := netip.ParseAddrPort(*listen)
	if err != nil {
		fmt.Fprintf(os.Stderr, "解析 listen 失败: %v\n", err)
		os.Exit(2)
	}
	cfg := flowtls.ServerConfig{
		Listen:    addr,
		Passwords: passwords,
		ISNMark:   uint16(*isnMark),

		LocalIP:        parseLocalIP(*localIP),
		UDPTimeoutSecs: 120,
		UDPMaxSessions: 256,
		// 联调工具不接 sing-box，显式用标准库输出。
		Logger: flowtls.StdLogger(),
	}

	_ = *downMbps
	var onStats func(fttsubasa.PathStats)
	if *verbose {
		onStats = func(s fttsubasa.PathStats) { fttsubasa.LogStats(s) }
	}
	srv, err := fttsubasa.NewServer(fttsubasa.ServerOptions{
		FlowTLS: cfg,
		SendBPS: mbpsFlag(*upMbps),
		OnStats: onStats,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "启动失败: %v\n", err)
		os.Exit(1)
	}
	defer srv.Close()
	fmt.Printf("✓ flowtls 服务端已就绪 %s（凭据 %d 条）\n", srv.Addr(), srv.Credentials())
	fmt.Printf("  发送路径: %s\n", srv.SendMode())

	for {
		conn, err := srv.Accept(context.Background())
		if err != nil {
			fmt.Fprintf(os.Stderr, "accept 结束: %v\n", err)
			return
		}
		fmt.Printf("✓ 新连接 %s\n", conn.RemoteAddr())
		go serveConn(conn, *verbose)
	}
}

// serveConn 在一条 tsubasa 连接上同时处理 TCP 流与 UDP 数据报。
func serveConn(conn *fttsubasa.Conn, verbose bool) {
	defer func() { _ = conn.Close() }()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		serveStreams(conn, verbose)
	}()
	go func() {
		defer wg.Done()
		serveDatagrams(conn)
	}()
	wg.Wait()
}

// serveStreams 接受流并把每条流交给拨号+转发逻辑。
func serveStreams(conn *fttsubasa.Conn, verbose bool) {
	for {
		stream, err := conn.AcceptStream(context.Background())
		if err != nil {
			return
		}
		go handleStream(stream, verbose)
	}
}

// handleStream 从流元数据直接取出目标地址，建立出站 TCP 并双向拷贝。
// tsubasa 流在 Open(addr) 时已随流打开帧携带目标地址，无需再读首帧地址。
func handleStream(stream *fttsubasa.StreamConn, verbose bool) {
	target := stream.Addr()
	if target == "" {
		_ = stream.Close()
		return
	}
	out, err := net.DialTimeout("tcp", target, 10*time.Second)
	if err != nil {
		if verbose {
			fmt.Printf("  出站连接失败 %s: %v\n", target, err)
		}
		_ = stream.Close()
		return
	}
	defer out.Close()

	var once sync.Once
	closeBoth := func() {
		once.Do(func() {
			_ = out.Close()
			_ = stream.Close()
		})
	}
	go func() {
		_, _ = io.Copy(out, stream)
		// 上行结束：半关闭出站写方向，让对端知道 EOF
		if c, ok := out.(*net.TCPConn); ok {
			_ = c.CloseWrite()
		}
	}()
	_, _ = io.Copy(stream, out)
	closeBoth()
}

// serveDatagrams 接收 UDP 数据报并按 session 分发到出站 UDP socket。
func serveDatagrams(conn *fttsubasa.Conn) {
	type session struct {
		pc       *net.UDPConn
		lastUsed time.Time
	}
	sessions := make(map[uint32]*session)
	var mu sync.Mutex

	// 回收协程：与 Rust `udp.timeout_secs` 同语义。
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		ticker := time.NewTicker(10 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
			}
			mu.Lock()
			for id, s := range sessions {
				if time.Since(s.lastUsed) > 120*time.Second {
					_ = s.pc.Close()
					delete(sessions, id)
				}
			}
			mu.Unlock()
		}
	}()

	defrag := flowtls.NewUDPDefragger()
	for {
		data, err := conn.ReceiveDatagram(context.Background())
		if err != nil {
			mu.Lock()
			for id, s := range sessions {
				_ = s.pc.Close()
				delete(sessions, id)
			}
			mu.Unlock()
			return
		}
		id, targetFrame, payload, ready := defrag.Feed(data)
		if !ready {
			continue
		}
		host, port, err := flowtls.DecodeAddressFrame(targetFrame)
		if err != nil {
			continue
		}
		raddr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(host, strconv.Itoa(int(port))))
		if err != nil {
			continue
		}

		mu.Lock()
		s, exists := sessions[id]
		if !exists {
			// 使用未连接 UDP socket 实现单会话多目标与 FullCone 回包透传。
			pc, derr := net.ListenUDP("udp", nil)
			if derr != nil {
				pc, derr = net.ListenUDP("udp4", nil)
				if derr != nil {
					mu.Unlock()
					continue
				}
			}
			s = &session{pc: pc}
			sessions[id] = s
			// 下行：从出站 socket 读，携带真实源地址并按需分片发回客户端。
			go func(id uint32, pc *net.UDPConn) {
				buf := make([]byte, 65535)
				for {
					n, src, rerr := pc.ReadFromUDPAddrPort(buf)
					if rerr != nil {
						return
					}
					srcFrame, ferr := flowtls.EncodeAddressFrame(netip.AddrPortFrom(src.Addr().Unmap(), src.Port()))
					if ferr != nil {
						continue
					}
					if serr := conn.SendUDP(id, srcFrame, buf[:n]); serr != nil && !errors.Is(serr, fttsubasa.ErrDatagramTooLarge) {
						return
					}
				}
			}(id, pc)
		}
		s.lastUsed = time.Now()
		mu.Unlock()

		_, _ = s.pc.WriteToUDP(payload, raddr)
	}
}

// mbpsFlag 把命令行的 Mbps 换成字节/秒。0 表示用库的默认 1 Gbps。
func mbpsFlag(mbps int) uint64 {
	if mbps <= 0 {
		return 0
	}
	return uint64(mbps) * 1_000_000 / 8
}

// parseLocalIP 解析配置里的源 IP；空串返回无效地址（由 NewListener 探测）。
func parseLocalIP(s string) netip.Addr {
	if s == "" {
		return netip.Addr{}
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		fmt.Fprintf(os.Stderr, "local-ip 不是合法 IPv4: %s\n", s)
		os.Exit(2)
	}
	return a
}
