package quic

// 本文件钉住 FlowTLS 内层 QUIC TLS 的「允许不安全」语义，定义与 v2board
// anytls 的 insecure 一致：
//   - insecure=true  → 不校验服务端证书（自签证书场景）
//   - insecure=false → 要求校验证书（serverName 作为校验主机名）
//
// 另验证服务端可从证书文件加载内层 QUIC 证书（供严格校验模式使用）。

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	quicgo "github.com/sagernet/quic-go"
)

// TestClientTLSConfigForSemantics 钉住 insecure 开关映射到 InsecureSkipVerify
// 与 ServerName，避免与 anytls 定义相反。
func TestClientTLSConfigForSemantics(t *testing.T) {
	strict := ClientTLSConfigFor("example.com", false)
	if strict.InsecureSkipVerify {
		t.Fatal("allowInsecure=false 必须校验证书（InsecureSkipVerify=false）")
	}
	if strict.ServerName != "example.com" {
		t.Fatalf("严格模式 ServerName 应为 sni/证书域名，得到 %q", strict.ServerName)
	}
	if !slices.Contains(strict.NextProtos, ALPN) || strict.MinVersion != tls.VersionTLS13 {
		t.Fatalf("TLS 基础参数不对: NextProtos=%v MinVersion=%#x", strict.NextProtos, strict.MinVersion)
	}

	insecure := ClientTLSConfigFor("example.com", true)
	if !insecure.InsecureSkipVerify {
		t.Fatal("allowInsecure=true 必须跳过证书校验")
	}
	if insecure.ServerName != "example.com" {
		t.Fatalf("允许不安全时仍应保留 SNI，得到 %q", insecure.ServerName)
	}
}

// TestQUICHandshakeRespectsInsecureSwitch 用真实 QUIC 握手验证开关确实生效：
// 自签服务端证书下，严格校验必须失败，允许不安全必须成功。
func TestQUICHandshakeRespectsInsecureSwitch(t *testing.T) {
	serverTLS, err := ServerTLSConfig()
	if err != nil {
		t.Fatal(err)
	}
	addr, stop := startTestQUICServer(t, serverTLS)
	defer stop()

	cfg := &quicgo.Config{
		EnableDatagrams:      true,
		HandshakeIdleTimeout: 800 * time.Millisecond,
		MaxIdleTimeout:       3 * time.Second,
	}

	// 1) 严格校验：服务端是运行时自签证书，必然因不受信任而失败。
	{
		udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		tr := &quicgo.Transport{Conn: udp}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		conn, dialErr := tr.Dial(ctx, addr, ClientTLSConfigFor("flowtls", false), cfg)
		cancel()
		if dialErr == nil {
			_ = conn.CloseWithError(0, "")
			_ = tr.Close()
			_ = udp.Close()
			t.Fatal("严格模式不应接受自签证书")
		}
		_ = tr.Close()
		_ = udp.Close()
	}

	// 2) 允许不安全：跳过校验，必须握手成功。
	{
		udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		tr := &quicgo.Transport{Conn: udp}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		conn, dialErr := tr.Dial(ctx, addr, ClientTLSConfigFor("flowtls", true), cfg)
		cancel()
		if dialErr != nil {
			_ = tr.Close()
			_ = udp.Close()
			t.Fatalf("允许不安全时应能连上自签服务端: %v", dialErr)
		}
		_ = conn.CloseWithError(0, "")
		_ = tr.Close()
		_ = udp.Close()
	}
}

// startTestQUICServer 在回环 UDP 上起一个最小 QUIC listener，只接受连接。
func startTestQUICServer(t *testing.T, tlsConf *tls.Config) (net.Addr, func()) {
	t.Helper()
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	tr := &quicgo.Transport{Conn: udp}
	cfg := &quicgo.Config{
		EnableDatagrams:      true,
		HandshakeIdleTimeout: 800 * time.Millisecond,
		MaxIdleTimeout:       3 * time.Second,
	}
	ln, err := tr.Listen(tlsConf, cfg)
	if err != nil {
		_ = tr.Close()
		_ = udp.Close()
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		for {
			conn, aerr := ln.Accept(ctx)
			if aerr != nil {
				return
			}
			go func(c *quicgo.Conn) {
				<-c.Context().Done()
			}(conn)
		}
	}()
	stop := func() {
		cancel()
		_ = ln.Close()
		_ = tr.Close()
		_ = udp.Close()
	}
	t.Cleanup(stop)
	return udp.LocalAddr(), stop
}

// TestLoadServerTLSCertFromFiles 钉住服务端可从文件加载真证书，并保持
// ALPN/TLS1.3 配置与自签版一致。
func TestLoadServerTLSCertFromFiles(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := writeTLSCertFiles(t, dir)

	tlsConf, err := LoadServerTLSConfig(certPath, keyPath)
	if err != nil {
		t.Fatalf("加载证书失败: %v", err)
	}
	if len(tlsConf.Certificates) != 1 {
		t.Fatalf("应加载 1 张证书，得到 %d", len(tlsConf.Certificates))
	}
	if !slices.Contains(tlsConf.NextProtos, ALPN) {
		t.Fatalf("NextProtos 必须含 ALPN %q，得到 %v", ALPN, tlsConf.NextProtos)
	}
	if tlsConf.MinVersion != tls.VersionTLS13 {
		t.Fatalf("MinVersion 应为 TLS1.3，得到 %#x", tlsConf.MinVersion)
	}
	if _, err := LoadServerTLSConfig(certPath, filepath.Join(dir, "missing.key")); err == nil {
		t.Fatal("缺失私钥文件应报错")
	}
}

// writeTLSCertFiles 生成一张临时自签证书并写成 PEM 文件。
func writeTLSCertFiles(t *testing.T, dir string) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "flowtls-test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"flowtls-test"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath
}
