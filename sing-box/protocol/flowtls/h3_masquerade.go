package flowtls

// 同端口真实 HTTP/3 (QUIC) 伪装站：
// 接收 *fttsubasa.Server.MasqueradePacketConn() 分流出的未认证 UDP 探测报文，
// 复用同一份真证书（ALPN: h3）与 flowtls.MasqueradeHTTPHandler 响应真实 HTTP/3 请求，
// 使同端口在 TCP (HTTPS) 与 UDP (HTTP/3) 上呈现出完全一致的真实 nginx 站点。

import (
	"crypto/tls"
	"fmt"
	"net"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/http3"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"

	ft "github.com/luowei729/flowtls"
)

type h3Masquerade struct {
	quicLn *quic.Listener
	server *http3.Server
	logger log.ContextLogger
}

func startH3Masquerade(pconn net.PacketConn, opts *option.FlowTLSMasqueradeOptions, logger log.ContextLogger) (*h3Masquerade, error) {
	if pconn == nil || opts == nil || opts.CertificatePath == "" || opts.KeyPath == "" {
		return nil, nil
	}
	cert, err := tls.LoadX509KeyPair(opts.CertificatePath, opts.KeyPath)
	if err != nil {
		return nil, fmt.Errorf("flowtls(h3): 加载 HTTP/3 伪装站证书失败: %w", err)
	}
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{"h3"},
	}
	qLn, err := quic.Listen(pconn, tlsCfg, &quic.Config{
		MaxIncomingStreams: 64,
		DisablePathManager: true,
	})
	if err != nil {
		return nil, fmt.Errorf("flowtls(h3): 启动 HTTP/3 伪装站监听失败: %w", err)
	}
	h3Srv := &http3.Server{
		Handler: ft.MasqueradeHTTPHandler(opts.SiteDir),
	}
	m := &h3Masquerade{
		quicLn: qLn,
		server: h3Srv,
		logger: logger,
	}
	go func() {
		if serr := h3Srv.ServeListener(qLn); serr != nil {
			logger.Debug("flowtls(h3): HTTP/3 伪装站退出: ", serr)
		}
	}()
	logger.Info("flowtls HTTP/3 伪装网站已启动 ", pconn.LocalAddr(), " (QUIC v1, ALPN h3)")
	return m, nil
}

func (m *h3Masquerade) Close() {
	if m == nil {
		return
	}
	if m.server != nil {
		_ = m.server.Close()
	}
	if m.quicLn != nil {
		_ = m.quicLn.Close()
	}
}
