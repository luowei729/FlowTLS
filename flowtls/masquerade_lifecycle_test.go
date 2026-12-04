package flowtls

// 伪装站的**生命周期**单测。
//
// 行为断言（响应头、状态码）在 masquerade_test.go 里；
// 这里只测「起了能关、关了不空转」—— 那类问题不会体现在响应内容上，
// 只会在生产里表现为一个吃满 CPU 的核，很难在别处发现。

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// writeTestCert 生成一张临时自签证书，返回 crt/key 路径。
//
// 用 t.TempDir() 而不是固定路径：并行跑测试时不会互相覆盖。
func writeTestCert(t *testing.T) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "masquerade-test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"masquerade-test"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	crtPath := filepath.Join(dir, "t.crt")
	keyPath := filepath.Join(dir, "t.key")
	if err := os.WriteFile(crtPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return crtPath, keyPath
}

// TestMasqueradeServeStopsOnClose 确认 Close 之后 Serve 会**返回**。
//
// 这条断言防的是「Accept 失败后 continue」那种写法：listener 关了以后
// Accept 立刻返回同样的错误，循环就变成忙等，Serve 永不返回。
// 用超时判定：正常应在毫秒级返回。
func TestMasqueradeServeStopsOnClose(t *testing.T) {
	crt, key := writeTestCert(t)
	m, err := NewMasquerade("127.0.0.1", 0, MasqueradeConfig{CertificatePath: crt, KeyPath: key}, nil)
	if err != nil {
		t.Fatal(err)
	}

	done := make(chan struct{})
	go func() {
		m.Serve()
		close(done)
	}()

	// 给它一点时间真正进入 Accept。
	time.Sleep(20 * time.Millisecond)
	m.Close()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Close 之后 Serve 没有返回（多半是 Accept 失败的忙循环）")
	}
}

// TestMasqueradeServesHTTPS 确认端到端能完成 TLS 握手并拿到响应。
func TestMasqueradeServesHTTPS(t *testing.T) {
	crt, key := writeTestCert(t)
	m, err := NewMasquerade("127.0.0.1", 0, MasqueradeConfig{CertificatePath: crt, KeyPath: key}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	go m.Serve()

	conn, err := tls.Dial("tcp", m.Addr().String(), &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	if _, err := conn.Write([]byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	resp := string(buf[:n])
	if len(resp) < 12 || resp[:12] != "HTTP/1.1 200" {
		t.Fatalf("响应不是 200：%q", resp)
	}
	// 响应头必须像 nginx：探测方看的就是这几个字段。
	if !contains(resp, "Server: nginx") || !contains(resp, "Welcome to nginx!") {
		t.Fatalf("响应头或页面不像 nginx：%q", resp)
	}
}

// TestMasqueradeRequiresCert 确认没有证书时明确报错而不是起一个裸 TCP。
func TestMasqueradeRequiresCert(t *testing.T) {
	if _, err := NewMasquerade("127.0.0.1", 0, MasqueradeConfig{}, nil); err == nil {
		t.Fatal("缺少证书时应当报错")
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
