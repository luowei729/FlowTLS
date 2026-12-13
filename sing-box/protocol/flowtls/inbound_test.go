package flowtls

import (
	"context"
	"errors"
	"net"
	"os"
	"testing"
	"time"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
)

// partialTimeoutPeer 每次写仅消费部分字节并返回超时，用来复现 sing-box WriteBuffer
// 静默丢弃尾字节的回归场景。
type partialTimeoutPeer struct {
	net.Conn
	chunk int
	got   []byte
}

func (p *partialTimeoutPeer) SetWriteDeadline(time.Time) error { return nil }

func (p *partialTimeoutPeer) Write(b []byte) (int, error) {
	if len(b) <= p.chunk {
		p.got = append(p.got, b...)
		return len(b), nil
	}
	p.got = append(p.got, b[:p.chunk]...)
	return p.chunk, os.ErrDeadlineExceeded
}

func TestStalledPeerConnPartialWriteCompletes(t *testing.T) {
	peer := &partialTimeoutPeer{chunk: 5}
	sc := &streamConn{}
	guarded := sc.GuardLocalWrite(peer)

	want := []byte("0123456789abcdefghij")
	n, err := guarded.Write(want)
	if err != nil {
		t.Fatalf("有进展的部分写不应返回错误: %v", err)
	}
	if n != len(want) || string(peer.got) != string(want) {
		t.Fatalf("未写满整段载荷：n=%d got=%q want=%q", n, peer.got, want)
	}
}

func TestInboundPacketConnSetDeadlineWorks(t *testing.T) {
	pc := newInboundPacketConn(context.Background(), nil, 1, M.ParseSocksaddr("203.0.113.53:53"), func() {})
	defer pc.Close()

	if err := pc.SetDeadline(time.Now().Add(-time.Second)); err != nil {
		t.Fatalf("SetDeadline 失败: %v", err)
	}
	b := buf.NewPacket()
	defer b.Release()
	if _, err := pc.ReadPacket(b); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("SetDeadline 应触发读超时，实际: %v", err)
	}
}

func TestOutboundChannelRejectsAfterClose(t *testing.T) {
	o := &Outbound{ctx: context.Background()}
	if err := o.Close(); err != nil {
		t.Fatalf("Close 失败: %v", err)
	}
	if _, err := o.channel(context.Background()); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Close 后 channel() 应返回 net.ErrClosed，实际: %v", err)
	}
}
