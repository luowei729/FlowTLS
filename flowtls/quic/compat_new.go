//go:build !flowtls_olddeps

package quic

// 依赖新版 sing-quic / quic-go 时的适配层（默认）。
//
// 背景：FlowTLS 主仓的 sing-box 用 sing-quic v0.7.x + quic-go v0.61，
// 而 V2bX 用 sing-quic v0.6.0-beta.4 + quic-go v0.55。两套 API 有三处差异，
// 差异全部收在这个文件的三个小函数里，brutal.go 一行不改。
//
// V2bX 构建时加 `-tags flowtls_olddeps` 切到 compat_old.go。
// 这样主仓行为不受任何影响，也不需要维护两份 brutal.go。

import (
	"time"

	quicgo "github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/congestion"
	"github.com/sagernet/quic-go/monotime"
	hycongestion "github.com/sagernet/sing-quic/hysteria/congestion"
)

// newBrutalSenderCompat 构造 Brutal 发送控制器（新版签名带 ByteCount 与 bool）。
func newBrutalSenderCompat(bps uint64, initialPacketSize congestion.ByteCount) *hycongestion.BrutalSender {
	return hycongestion.NewBrutalSender(bps, initialPacketSize, false, nil)
}

// congestionEventTimeCompat 把事件时间转成底层需要的类型。
func congestionEventTimeCompat(t time.Time) monotime.Time {
	return monotime.Time(t.UnixNano())
}

// initialPacketSizeCompat 返回连接初始包大小。
func initialPacketSizeCompat(conn *quicgo.Conn) congestion.ByteCount {
	return conn.InitialPacketSize()
}

// 编译期断言：quic-go 只在控制器满足 CongestionControlEx 时才调用
// OnCongestionEventEx（SetCongestionControl 里是运行时类型断言，失败不报错，
// 只会悄悄退化成普通 ccAdapter）。签名一旦写错，lost= / loss_pct= 会恒为 0
// 且 Brutal 的送达率不再更新，而运行时没有任何提示 —— 所以这里让它在
// 编译期就炸。两个 compat 文件都必须有这一行。
var _ congestion.CongestionControlEx = (*brutalSender)(nil)

// OnCongestionEventEx 先记丢包，再交给 Brutal 更新送达率（新版签名）。
func (b *brutalSender) OnCongestionEventEx(
	priorInFlight congestion.ByteCount,
	eventTime monotime.Time,
	ackedPackets []congestion.AckedPacketInfo,
	lostPackets []congestion.LostPacketInfo,
) {
	if len(lostPackets) > 0 {
		b.lostPackets.Add(uint64(len(lostPackets)))
	}
	b.BrutalSender.OnCongestionEventEx(priorInFlight, eventTime, ackedPackets, lostPackets)
}
