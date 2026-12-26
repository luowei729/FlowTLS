package flowtls

// 同端口真网站（`masquerade`）。
//
// 对应 `legacy-rust:src/site/mod.rs`，行为逐条对齐：
//
//	TLS 1.3，ALPN 只宣告 http/1.1（真实世界大量站点如此，不成为指纹特征）
//	TLS 握手 10s 超时，连接总时长 30s 超时
//	单次请求头上限 16KB（防止被恶意超长请求拖垮）
//	GET/HEAD      → 静态文件 → 目录 index.html → 编译时嵌入的 web/index.html
//	/robots.txt   → Allow: /
//	/favicon.ico  → 204（比 404 更像正常站点）
//	其它方法      → 405
//	keep-alive 由 Connection 头决定
//	响应头固定 Server: nginx + Cache-Control: public, max-age=300
//
// # 为什么这一层在库里而不是各适配层各写一份
//
// 伪装站是**协议的一部分**，不是某个宿主的特性：主动探测者连上端口时，
// 如果看不到一个正常的 HTTPS 站点，FlowTLS 就等于自报家门。
// 因此 sing-box 适配层与 V2bX 的 core 必须表现得完全一样 ——
// 两份实现迟早会在响应头、超时、404 页这些细节上走偏，
// 而「外观不一致」正是伪装最怕的事。
//
// # 为什么要和隧道同端口
//
// 443/8443 的主动探测必须看到一个真实的 HTTPS 站点。
// 伪包在 raw 表被防火墙 DROP，剩下的包才落到内核 TCP，由这里应答。
//
// # 没有反代（proxy_url）
//
// Rust 不做，Go v1/v2 加过，已删除。
// 静态站点的目录结构、响应头、404 页都是可枚举的，确实不如反代隐蔽；
// 但「原样移植」优先——要反代请用 nginx 监听别的端口再 detour。

import (
	"crypto/tls"
	_ "embed"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// 默认伪装页直接嵌入二进制，省略 SiteDir 时使用仓库维护的页面。
//
// 内容就是 nginx 的默认欢迎页：端口探测者看到的应该是一个
// 「装好还没配置」的普通 web 服务器，这是公网上最常见、最不引起怀疑的形态。
//
//go:embed web/index.html
var builtinIndexHTML string

// BuiltinIndexHTML 返回内置的默认页（供适配层做「是否用了内置页」的断言）。
func BuiltinIndexHTML() string { return builtinIndexHTML }

// MasqueradeHTTPHandler 返回与 TCP 伪装站行为一致的标准 http.Handler，
// 供同端口 HTTP/3 (quic-go/http3) 伪装站直接复用，确保 TCP HTTPS 与 UDP HTTP/3
// 对外呈现完全一致的 Server: nginx 响应头、静态页面与状态码。
func MasqueradeHTTPHandler(siteDir string) http.Handler {
	var fs http.Handler
	if siteDir != "" {
		fs = http.FileServer(http.Dir(siteDir))
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "nginx")
		w.Header().Set("Cache-Control", "public, max-age=300")
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		switch r.URL.Path {
		case "/robots.txt":
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			if r.Method == http.MethodGet {
				_, _ = io.WriteString(w, robotsTXT)
			}
			return
		case "/favicon.ico":
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if fs != nil {
			fs.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_, _ = io.WriteString(w, builtinIndexHTML)
		}
	})
}

const (
	// 与 Rust 常量一致
	masqueradeTLSTimeout    = 10 * time.Second
	masqueradeConnTimeout   = 30 * time.Second
	masqueradeMaxHeaderSize = 16 * 1024
	masqueradeReadChunk     = 4096

	// masqueradeAcceptBackoff 是 Accept 连续失败时的最小退避。
	//
	// 只为避开忙循环（见 Serve 注释），不是重试策略：真正的恢复靠
	// 下一次 Accept 自己成功。100ms 足以把 CPU 占用从 100% 降到可忽略，
	// 又不会让新建连接感知到延迟（backlog 里的连接会立即被下一次取走）。
	masqueradeAcceptBackoff = 100 * time.Millisecond

	robotsTXT = "User-agent: *\nAllow: /\n"
)

// MasqueradeConfig 是同端口伪装站的配置。
//
// 字段与 sing-box 的 option.FlowTLSMasqueradeOptions 一一对应，
// 适配层只做字段搬运，不重新实现逻辑。
type MasqueradeConfig struct {
	// SiteDir 是静态站点根目录。
	// 留空返回内置的 nginx 欢迎页——生产环境建议填真实内容，
	// 因为「所有部署都是同一个 nginx 默认页」本身就是一种指纹。
	SiteDir string
	// CertificatePath / KeyPath 是**真证书**（Let's Encrypt / CF Origin 等）。
	// 自签证书等于自报家门：探测者能直接看到证书链。
	CertificatePath string
	KeyPath         string
	// Takeover 是内核完成三次握手后、在 TLS 握手之前对首条 TLS Record（ClientHello）的
	// 鉴权接管回调（方案 B）。返回 true 表示该连接已确认是合法 FlowTLS 客户端且已同步
	// 写入服务端 nft 动态集合，伪装站必须静默关闭内核 socket（绝不发送 TLS Alert 或数据）。
	Takeover func(client netip.AddrPort, clientHello []byte) bool
}

// Masquerade 是同端口伪装站点。
type Masquerade struct {
	listener net.Listener
	logger   Logger
	siteDir  string
	certs    []tls.Certificate
	takeover func(client netip.AddrPort, clientHello []byte) bool

	closeOnce sync.Once
	mu        sync.Mutex
	conns     map[net.Conn]struct{}
}

// NewMasquerade 加载证书并 bind 内核 TCP 端口。
//
// **这是 flowtls 唯一 bind 内核 TCP 的地方**，且只在配了 masquerade 时发生。
// 不配时端口留给 nginx/caddy，入站只做隧道。
//
// host 为 0.0.0.0 / :: / 空时按通配处理。
func NewMasquerade(host string, port uint16, cfg MasqueradeConfig, logger Logger) (*Masquerade, error) {
	if cfg.CertificatePath == "" || cfg.KeyPath == "" {
		return nil, fmt.Errorf("flowtls: masquerade 需要证书与私钥路径（必须是真证书）")
	}
	cert, err := tls.LoadX509KeyPair(cfg.CertificatePath, cfg.KeyPath)
	if err != nil {
		return nil, fmt.Errorf("flowtls: 加载伪装站证书失败: %w", err)
	}
	// 只有空串按 IPv4 通配处理；IPv6 通配 "::" 必须原样保留。
	//
	// 之前把 "::" 也改成 "0.0.0.0"，导致 IPv6 inbound 的同端口伪装站
	// 只监听 IPv4，探测方走 v6 连端口会出现「TCP 能连、TLS 不应答」，
	// 反而成为明显的代理特征。
	if host == "" {
		host = "0.0.0.0"
	}
	listenAddr := net.JoinHostPort(host, fmt.Sprint(port))
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return nil, fmt.Errorf("flowtls: 伪装站监听失败 %s: %w", listenAddr, err)
	}
	logger = loggerOr(logger)
	logger.Info("flowtls 伪装网站已启动 ", listenAddr,
		" (TLS 1.3, ALPN http/1.1, 站点目录: ", displayDir(cfg.SiteDir), ")")

	return &Masquerade{
		listener: ln,
		logger:   logger,
		siteDir:  cfg.SiteDir,
		certs:    []tls.Certificate{cert},
		takeover: cfg.Takeover,
		conns:    make(map[net.Conn]struct{}),
	}, nil
}

func displayDir(dir string) string {
	if dir == "" {
		return "内置页面（nginx 默认欢迎页）"
	}
	return dir
}

// Serve 接受连接，阻塞直到 Close。
func (m *Masquerade) Serve() {
	for {
		conn, err := m.listener.Accept()
		if err != nil {
			// 已关闭：正常退出。
			if m.isClosed() {
				return
			}
			// **不能直接 continue**：Close() 里是「先关 listener、再置
			// conns=nil」，两步之间 isClosed() 仍返回 false。那一瞬间
			// Accept 会持续返回同样的错误，本循环会空转吃满一个核；
			// 若 listener 因别的原因失效（fd 被外力关闭）更会永久忙等。
			//
			// 用 errClosed 判定 + 退避：临时性错误（EMFILE 等）也能
			// 慢慢恢复，而不是把 CPU 烧在一个永远不会成功的调用上。
			if errors.Is(err, net.ErrClosed) {
				return
			}
			m.logger.Debug("flowtls: 伪装站 accept: ", err)
			time.Sleep(masqueradeAcceptBackoff)
			continue
		}
		go m.handle(conn)
	}
}

// Addr 返回实际监听地址（测试与日志用）。
func (m *Masquerade) Addr() net.Addr { return m.listener.Addr() }

func (m *Masquerade) isClosed() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.conns == nil
}

func (m *Masquerade) track(conn net.Conn) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.conns == nil {
		return false
	}
	m.conns[conn] = struct{}{}
	return true
}

func (m *Masquerade) untrack(conn net.Conn) {
	m.mu.Lock()
	if m.conns != nil {
		delete(m.conns, conn)
	}
	m.mu.Unlock()
}

// prefixConn 把嗅探阶段已从底层连接读出的前缀字节原样回放给后续的 tls.Server，
// 保证真浏览器 / 探测器走完完整的原生 TLS 1.3 握手。
type prefixConn struct {
	net.Conn
	prefix []byte
}

func (c *prefixConn) Read(p []byte) (int, error) {
	if len(c.prefix) > 0 {
		n := copy(p, c.prefix)
		c.prefix = c.prefix[n:]
		return n, nil
	}
	return c.Conn.Read(p)
}

// readFirstTLSRecord 尝试读取首条完整 TLS Record 供 ClientHello 鉴权。
// 返回已读出的原始字节（无论是否是合法 Handshake Record，都会原样返回以便回放给 tls.Server）。
func readFirstTLSRecord(conn net.Conn, maxLen int) (rawBytes []byte, isHandshake bool, err error) {
	var hdr [tlsRecordHeaderLen]byte
	n, err := io.ReadFull(conn, hdr[:])
	if err != nil {
		return hdr[:n], false, err
	}
	recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
	// 仅对长度合理的 TLS Handshake Record (0x16) 完整读取，非 TLS 或超长记录直接交回 tls.Server。
	if hdr[0] != RecHandshake || recLen < 71 || recLen > maxLen {
		return hdr[:], false, nil
	}
	buf := make([]byte, tlsRecordHeaderLen+recLen)
	copy(buf[:tlsRecordHeaderLen], hdr[:])
	n, err = io.ReadFull(conn, buf[tlsRecordHeaderLen:])
	if err != nil {
		return buf[:tlsRecordHeaderLen+n], false, err
	}
	return buf, true, nil
}

// handle 完成 ClientHello 嗅探分流、TLS 握手并处理 HTTP/1.1 请求。
func (m *Masquerade) handle(raw net.Conn) {
	defer raw.Close()
	if !m.track(raw) {
		return
	}
	defer m.untrack(raw)

	// TLS 握手失败通常说明对方不是浏览器（或指纹异常），直接断开即可。
	// 不记录 Info 级日志：扫描器会刷满日志。
	_ = raw.SetDeadline(time.Now().Add(masqueradeTLSTimeout))

	conn := raw
	if m.takeover != nil {
		peeked, isHS, err := readFirstTLSRecord(raw, masqueradeMaxHeaderSize)
		if err != nil {
			return
		}
		if isHS {
			if tcpAddr, ok := raw.RemoteAddr().(*net.TCPAddr); ok {
				ap := tcpAddr.AddrPort()
				client := netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
				if m.takeover(client, peeked) {
					// 鉴权通过：nft 动态集合已由 Takeover 同步写入（in 链丢入站包，out 链丢内核 FIN/RST）。
					// 静默返回触发 defer raw.Close() 回收内核 socket，绝不发送任何 TLS Alert。
					return
				}
			}
		}
		conn = &prefixConn{Conn: raw, prefix: peeked}
	}

	tlsConn := tls.Server(conn, m.tlsConfigFor())
	_ = tlsConn.SetDeadline(time.Now().Add(masqueradeTLSTimeout))
	if err := tlsConn.Handshake(); err != nil {
		return
	}
	_ = tlsConn.SetDeadline(time.Now().Add(masqueradeConnTimeout))
	m.serveHTTP(tlsConn)
	m.logger.Debug("flowtls: 伪装站连接结束 ", raw.RemoteAddr())
}

// tlsConfigFor 构造 TLS 配置。
//
// 单独提出成函数是为了让每次握手拿到的 *tls.Config 互不共享可变状态
// （Go 的 tls.Server 会在内部写 handshake 状态）。
func (m *Masquerade) tlsConfigFor() *tls.Config {
	return &tls.Config{
		Certificates: m.certs,
		MinVersion:   tls.VersionTLS13,
		// 只宣告 http/1.1：实现简单，且真实世界大量站点如此，不会成为指纹。
		NextProtos: []string{"http/1.1"},
	}
}

// serveHTTP 处理一条 TLS 连接上的 HTTP/1.1 请求，支持 keep-alive。
func (m *Masquerade) serveHTTP(conn *tls.Conn) {
	buf := make([]byte, 0, masqueradeReadChunk)
	chunk := make([]byte, masqueradeReadChunk)

	for {
		// 每次请求最多读 16KB 头部，防止被恶意超长请求拖垮。
		var headerEnd int
		for {
			n, err := conn.Read(chunk)
			if n > 0 {
				buf = append(buf, chunk[:n]...)
				if pos := findHeadersEnd(buf); pos >= 0 {
					headerEnd = pos
					break
				}
				if len(buf) > masqueradeMaxHeaderSize {
					return
				}
			}
			if err != nil {
				return
			}
		}

		head := string(buf[:headerEnd])
		requestLine := head
		if idx := strings.IndexAny(head, "\r\n"); idx >= 0 {
			requestLine = head[:idx]
		}
		parts := strings.Fields(requestLine)
		method, path := "GET", "/"
		if len(parts) > 0 {
			method = parts[0]
		}
		if len(parts) > 1 {
			path = parts[1]
		}
		// 绝对 URI 形式（GET http://host/path HTTP/1.1）只取 path 部分。
		if idx := strings.Index(path, "://"); idx >= 0 {
			if slash := strings.Index(path[idx+3:], "/"); slash >= 0 {
				path = path[idx+3+slash:]
			} else {
				path = "/"
			}
		}

		status, body, ctype := m.route(method, path)

		// 保持连接，除非客户端明确要求关闭。
		keepAlive := !strings.Contains(strings.ToLower(head), "connection: close")
		connState := "keep-alive"
		if !keepAlive {
			connState = "close"
		}
		resp := fmt.Sprintf(
			"HTTP/1.1 %s\r\nContent-Type: %s\r\nContent-Length: %d\r\nConnection: %s\r\nServer: nginx\r\nCache-Control: public, max-age=300\r\n\r\n",
			status, ctype, len(body), connState)
		payload := append([]byte(resp), body...)
		if method == "HEAD" {
			payload = []byte(resp)
		}
		if _, err := conn.Write(payload); err != nil {
			return
		}

		// 丢掉已处理的请求，保留可能粘在后面的下一请求。
		buf = append(buf[:0], buf[headerEnd:]...)
		if !keepAlive {
			return
		}
	}
}

// route 决定响应。返回 status / body / content-type。
func (m *Masquerade) route(method, path string) (string, []byte, string) {
	if method != "GET" && method != "HEAD" {
		// 只允许常规只读方法，异常方法返回 405，
		// 避免看起来像可写的业务系统。
		return "405 Method Not Allowed", []byte("Method Not Allowed"), "text/plain; charset=utf-8"
	}
	switch path {
	case "/robots.txt":
		return "200 OK", []byte(robotsTXT), "text/plain; charset=utf-8"
	case "/favicon.ico":
		// 返回 204 比返回 404 更像正常站点。
		return "204 No Content", nil, "image/x-icon"
	}

	// 静态文件优先：也用于带宽对比测试。
	rel := strings.TrimPrefix(path, "/")
	if m.siteDir != "" && rel != "" && !strings.Contains(rel, "..") {
		fp := filepath.Join(m.siteDir, rel)
		if data, err := os.ReadFile(fp); err == nil {
			return "200 OK", data, contentTypeOf(rel)
		}
	}

	// 目录首页。
	if m.siteDir != "" {
		if data, err := os.ReadFile(filepath.Join(m.siteDir, "index.html")); err == nil {
			return "200 OK", data, "text/html; charset=utf-8"
		}
	}
	return "200 OK", []byte(builtinIndexHTML), "text/html; charset=utf-8"
}

// contentTypeOf 按扩展名给出 Content-Type，与 Rust 一致。
func contentTypeOf(rel string) string {
	switch {
	case strings.HasSuffix(rel, ".bin"):
		return "application/octet-stream"
	case strings.HasSuffix(rel, ".png"):
		return "image/png"
	case strings.HasSuffix(rel, ".jpg"), strings.HasSuffix(rel, ".jpeg"):
		return "image/jpeg"
	case strings.HasSuffix(rel, ".css"):
		return "text/css"
	case strings.HasSuffix(rel, ".js"):
		return "application/javascript"
	case strings.HasSuffix(rel, ".html"):
		return "text/html; charset=utf-8"
	default:
		return "application/octet-stream"
	}
}

// findHeadersEnd 找到 HTTP 头结束位置（\r\n\r\n），返回结束后的偏移。
func findHeadersEnd(buf []byte) int {
	for i := 0; i+3 < len(buf); i++ {
		if buf[i] == '\r' && buf[i+1] == '\n' && buf[i+2] == '\r' && buf[i+3] == '\n' {
			return i + 4
		}
	}
	return -1
}

// Close 停止监听并断开所有连接。
func (m *Masquerade) Close() {
	m.closeOnce.Do(func() {
		_ = m.listener.Close()
		m.mu.Lock()
		conns := make([]net.Conn, 0, len(m.conns))
		for c := range m.conns {
			conns = append(conns, c)
		}
		m.conns = nil
		m.mu.Unlock()
		for _, c := range conns {
			_ = c.Close()
		}
	})
}
