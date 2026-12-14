package quic

import (
	"context"
	"errors"
	"net"
	"os"
	"testing"
	"time"
)

// TestUDPConnReadDeadlineDoesNotPanic 钉住客户端 udpConn.readDeadline 必须经
// pipe.MakeDeadline() 初始化，触发读超时时返回 os.ErrDeadlineExceeded 而不是
// close(nil) panic。
func TestUDPConnReadDeadlineDoesNotPanic(t *testing.T) {
	server, client := newFlowControlPair(t, 64*1024)
	defer server.conn.CloseWithError(0, "")
	defer client.conn.CloseWithError(0, "")

	c := &Client{conn: client.conn}
	pc, err := c.ListenPacket(context.Background(), "203.0.113.53", 53)
	if err != nil {
		t.Fatalf("ListenPacket 失败: %v", err)
	}
	defer pc.Close()

	// 1) 过去时间：之前会立刻 close(nil) panic。
	if err := pc.SetReadDeadline(time.Now().Add(-time.Second)); err != nil {
		t.Fatalf("SetReadDeadline 失败: %v", err)
	}
	buf := make([]byte, 64)
	if _, _, err := pc.ReadFrom(buf); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("过去 deadline 应返回 ErrDeadlineExceeded，实际: %v", err)
	}

	// 2) 未来时间：之前定时器到期回调会 close(nil) panic。
	if err := pc.SetReadDeadline(time.Now().Add(30 * time.Millisecond)); err != nil {
		t.Fatalf("SetReadDeadline 失败: %v", err)
	}
	if _, _, err := pc.ReadFrom(buf); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("未来 deadline 到期应返回 ErrDeadlineExceeded，实际: %v", err)
	}
}

// TestUDPConnDomainDefaultFromNotNil 钉住域名默认目标回包时 ReadFrom 返回非 nil 地址。
func TestUDPConnDomainDefaultFromNotNil(t *testing.T) {
	server, client := newFlowControlPair(t, 64*1024)
	defer server.conn.CloseWithError(0, "")
	defer client.conn.CloseWithError(0, "")

	c := &Client{conn: client.conn}
	pc, err := c.ListenPacket(context.Background(), "dns.example.com", 53)
	if err != nil {
		t.Fatalf("ListenPacket 失败: %v", err)
	}
	defer pc.Close()

	u := pc.(*udpConn)
	u.rx <- udpPacket{dest: u.defaultTarget, data: []byte("resp")}

	buf := make([]byte, 16)
	n, addr, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatalf("ReadFrom 失败: %v", err)
	}
	if n != 4 || string(buf[:n]) != "resp" {
		t.Fatalf("读取数据不对: %q", buf[:n])
	}
	if addr == nil || addr.String() != "dns.example.com:53" {
		t.Fatalf("域名目标回包地址不应为 nil，实际: %v", addr)
	}
}

// TestStalledLocalConnPartialWriteDoesNotDropTail 钉住 GuardLocalWrite 在慢速对端
// 每次只消费部分字节并触发单次写超时时，必须循环写完整个切片而不丢弃尾字节。
func TestStalledLocalConnPartialWriteDoesNotDropTail(t *testing.T) {
	// 用慢速读取的假 net.Conn 模拟「每次写出部分字节后触发写超时」。
	fake := &partialTimeoutConn{chunk: 4}
	c := &StreamConn{}
	guarded := c.GuardLocalWrite(fake)

	want := []byte("0123456789ABCDEF")
	n, err := guarded.Write(want)
	if err != nil {
		t.Fatalf("有进展的部分写不应报错: %v", err)
	}
	if n != len(want) {
		t.Fatalf("必须写完整个切片 %d 字节，实际 n=%d（否则上层 WriteBuffer 会丢弃尾字节）", len(want), n)
	}
	if string(fake.got) != string(want) {
		t.Fatalf("收到内容不完整: got=%q want=%q", fake.got, want)
	}
}

// partialTimeoutConn 每次 Write 只接收至多 chunk 字节并返回 os.ErrDeadlineExceeded，
// 用来精确复现「部分写入后超时」边界。
type partialTimeoutConn struct {
	net.Conn
	chunk int
	got   []byte
}

func (p *partialTimeoutConn) SetWriteDeadline(time.Time) error { return nil }

func (p *partialTimeoutConn) Write(b []byte) (int, error) {
	if len(b) <= p.chunk {
		p.got = append(p.got, b...)
		return len(b), nil
	}
	p.got = append(p.got, b[:p.chunk]...)
	return p.chunk, os.ErrDeadlineExceeded
}
