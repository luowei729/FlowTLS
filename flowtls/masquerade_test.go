package flowtls

// 伪装站（同端口真网站）的单测。
//
// 断言的重点不是「能不能跑」，而是**外观是否像一个普通 nginx**：
// 探测者看到的每个响应头、每个状态码都会影响判断，
// 所以这些细节一旦被改就会在这里失败。

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

// TestMasqueradeDefaultPageIsNginxIndex 钉住「默认页 = nginx 欢迎页」。
//
// 为什么这个断言重要：省略 site_dir 是**默认行为**，
// 如果内置页变成 FlowTLS 的自制页面，所有没配站点目录的部署
// 会共享同一个非 nginx 页面 —— 那本身就是一种公开指纹。
func TestMasqueradeDefaultPageIsNginxIndex(t *testing.T) {
	expected, err := os.ReadFile("web/index.html")
	if err != nil {
		t.Fatal(err)
	}

	m := &Masquerade{}
	status, body, contentType := m.route("GET", "/")
	if status != "200 OK" {
		t.Fatalf("状态码应为 200 OK，得到 %s", status)
	}
	if contentType != "text/html; charset=utf-8" {
		t.Fatalf("Content-Type 应为 text/html; charset=utf-8，得到 %s", contentType)
	}
	if !bytes.Equal(body, expected) {
		t.Fatal("默认页与 web/index.html 不一致（内置页被改过？）")
	}
	// 内容层面的兜底：确认它真的长得像 nginx 默认页。
	if !strings.Contains(string(body), "Welcome to nginx!") {
		t.Fatal("默认页里没有 nginx 欢迎语")
	}
}

// TestMasqueradeRoutes 钉住特殊路径的行为。
func TestMasqueradeRoutes(t *testing.T) {
	m := &Masquerade{}

	// robots.txt 允许全站：真实站点几乎都这样，404 反而可疑。
	if status, body, _ := m.route("GET", "/robots.txt"); status != "200 OK" ||
		!strings.Contains(string(body), "Allow: /") {
		t.Fatalf("robots.txt 应当返回 Allow: /，得到 %s / %q", status, body)
	}

	// favicon 返回 204 而不是 404：多数真实站点都有图标。
	if status, body, _ := m.route("GET", "/favicon.ico"); status != "204 No Content" || len(body) != 0 {
		t.Fatalf("favicon.ico 应当返回 204 且无 body，得到 %s / %d 字节", status, len(body))
	}

	// 非只读方法返回 405：避免看来像可写的业务系统。
	if status, _, _ := m.route("POST", "/api"); status != "405 Method Not Allowed" {
		t.Fatalf("POST 应当返回 405，得到 %s", status)
	}

	// HEAD 与 GET 走同一条路由（响应头一致，只是不发 body）。
	if status, _, _ := m.route("HEAD", "/"); status != "200 OK" {
		t.Fatalf("HEAD 应当返回 200 OK，得到 %s", status)
	}
}

// TestMasqueradeSiteDir 确认自定义站点目录优先于内置页。
func TestMasqueradeSiteDir(t *testing.T) {
	dir := t.TempDir()
	custom := []byte("<html><body>my real site</body></html>")
	if err := os.WriteFile(dir+"/index.html", custom, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir+"/app.css", []byte("body{}"), 0o644); err != nil {
		t.Fatal(err)
	}

	m := &Masquerade{siteDir: dir}

	if _, body, _ := m.route("GET", "/"); !bytes.Equal(body, custom) {
		t.Fatal("根路径应返回 site_dir/index.html")
	}
	if _, body, ctype := m.route("GET", "/app.css"); string(body) != "body{}" || ctype != "text/css" {
		t.Fatalf("静态文件应被正确返回，得到 %q / %s", body, ctype)
	}

	// 目录穿越必须被拒绝：不拒绝就等于把整台设备的文件系统暴露出去。
	//
	// 这里用 index.html 兜底（而不是返回 /etc/passwd 之类），
	// 所以断言的是「没有返回穿越目标」，不是「返回 404」。
	if _, body, _ := m.route("GET", "/../../../../etc/passwd"); bytes.Contains(body, []byte("root:")) {
		t.Fatal("目录穿越未被阻止")
	}
}

// TestFindHeadersEnd 钉住 HTTP 头结束位置的识别。
func TestFindHeadersEnd(t *testing.T) {
	// "GET / HTTP/1.1"(14) + CRLF(2) + "Host: a"(7) + CRLF(2) + CRLF(2) = 27
	if got := findHeadersEnd([]byte("GET / HTTP/1.1\r\nHost: a\r\n\r\nbody")); got != 27 {
		t.Fatalf("头部结束偏移应为 27，得到 %d", got)
	}
	if got := findHeadersEnd([]byte("GET / HTTP/1.1\r\nHost: a\r\n")); got != -1 {
		t.Fatalf("头部未完成时应返回 -1，得到 %d", got)
	}
}
