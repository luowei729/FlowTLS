package flowtls

// 发送侧 nonce 的性质测试。
//
// 这里钉住三件事，任何一条被破坏都会让 GCM 的 nonce 唯一性失去保证
// （nonce 复用 = 可恢复明文与认证密钥）：
//
//  1. 每条连接（每次 NewClientCodec）的计数器起点不同 —— 只靠 4 字节随机
//     前缀时，一万次重连撞前缀的概率约 1.2%，十万次几乎必然；
//  2. 客户端与服务端（同一个 AEAD 密钥！）的计数器分处两个不重叠的半区；
//  3. 计数器单调递增，相邻包 nonce 不重复。

import (
	"encoding/binary"
	"testing"
)

// nonceOf 返回 codec 下一个发送 nonce 的 12 字节表示。
func nonceOf(c *Codec) [12]byte { return c.nextNonce() }

// TestNonceCounterRandomStart 钉住「不同 codec 的计数器起点不同」。
func TestNonceCounterRandomStart(t *testing.T) {
	const n = 64
	starts := make(map[uint64]struct{}, n)
	for i := 0; i < n; i++ {
		c, err := NewClientCodec("nonce-test")
		if err != nil {
			t.Fatal(err)
		}
		v := c.nextNonce()
		ctr := binary.BigEndian.Uint64(v[4:])
		if _, dup := starts[ctr]; dup {
			t.Fatalf("两次构造的客户端 codec 得到同一计数器初值 %#x："+
				"随机性不足会让重连后 nonce 重复", ctr)
		}
		starts[ctr] = struct{}{}
	}
}

// TestNonceDirectionIsolation 钉住「两个方向的计数器不重叠」。
//
// 两端用同一个 AEAD 密钥（同一个 password 派生），所以 nonce 空间必须靠
// 方向位隔离：服务端固定高半区、客户端固定低半区。否则同一前缀下两个
// 方向撞上同一个计数器值就是 nonce 复用。
func TestNonceDirectionIsolation(t *testing.T) {
	const rounds = 32
	for i := 0; i < rounds; i++ {
		cli, err := NewClientCodec("dir-test")
		if err != nil {
			t.Fatal(err)
		}
		srv, err := NewServerCodec("dir-test")
		if err != nil {
			t.Fatal(err)
		}
		if v := nonceOf(cli); binary.BigEndian.Uint64(v[4:])&(1<<63) != 0 {
			t.Fatalf("客户端计数器必须落在低半区，得到 %#x", binary.BigEndian.Uint64(v[4:]))
		}
		if v := nonceOf(srv); binary.BigEndian.Uint64(v[4:])&(1<<63) == 0 {
			t.Fatalf("服务端计数器必须落在高半区，得到 %#x", binary.BigEndian.Uint64(v[4:]))
		}
	}
}

// TestNonceMonotonic 钉住同一 codec 的 nonce 严格递增（前缀不变、计数器 +1）。
func TestNonceMonotonic(t *testing.T) {
	c, err := NewClientCodec("mono-test")
	if err != nil {
		t.Fatal(err)
	}
	prev := nonceOf(c)
	for i := 0; i < 8; i++ {
		cur := nonceOf(c)
		if string(cur[:4]) != string(prev[:4]) {
			t.Fatal("同一 codec 的 nonce 前缀不能变化（前缀是连接级常量）")
		}
		a := binary.BigEndian.Uint64(prev[4:])
		b := binary.BigEndian.Uint64(cur[4:])
		if b <= a {
			t.Fatalf("nonce 计数器必须严格递增：%#x → %#x", a, b)
		}
		prev = cur
	}
}

// TestSealOpenAcrossDirections 端到端：两端各自用自己的 nonce 空间也能互解。
//
// 这条测试同时覆盖「方向位隔离不影响解密」：解密方不关心发送方计数器的
// 高半区，nonce 是明文随包传输的。
func TestSealOpenAcrossDirections(t *testing.T) {
	cli, err := NewClientCodec("cross-test")
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewServerCodec("cross-test")
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("hello-over-faketcp")

	// 客户端 → 服务端：首包（带 ver + authID）
	recs := ParseRecords(cli.Seal(payload))
	if len(recs) != 1 || recs[0].Type != RecAppData {
		t.Fatalf("首包应是一条 ApplicationData，得到 %+v", recs)
	}
	got, ok := srv.OpenFirst(recs[0].Payload)
	if !ok || string(got) != string(payload) {
		t.Fatalf("服务端无法解开客户端首包: ok=%v got=%q", ok, got)
	}

	// 服务端 → 客户端：后续包（不带首包头，客户端 MarkEstablished 后也一样）
	cli.MarkEstablished()
	recs = ParseRecords(cli.Seal(payload))
	if _, ok := srv.Open(recs[0].Payload); !ok {
		t.Fatal("服务端无法解开客户端的后续包")
	}
	sealed := srv.Seal(payload)
	recs = ParseRecords(sealed)
	if len(recs) != 1 {
		t.Fatalf("服务端封包应产生一条记录，得到 %d", len(recs))
	}
	got, ok = cli.Open(recs[0].Payload)
	if !ok || string(got) != string(payload) {
		t.Fatalf("客户端无法解开服务端包: ok=%v got=%q", ok, got)
	}
}
