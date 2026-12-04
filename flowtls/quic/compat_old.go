//go:build flowtls_olddeps

package quic

// 依赖旧版 sing-quic / quic-go 时的适配层（V2bX 构建用）。
//
// 与 compat_new.go 一一对应，只有三处 API 差异：
//
//	1. NewBrutalSender(bps, bool, logger)            ← 旧版没有 initialPacketSize
//	2. OnCongestionEventEx(..., time.Time, ...)      ← 旧版不用 monotime
//	3. Conn 没有 InitialPacketSize()                 ← 用 QUIC 最小初始包长 1200
//
// 为什么固定 1200：RFC 9000 规定初始包至少 1200 字节，而 Brutal 只用它
// 把「字节/秒」折算成「字节/往返」，取最小合法值只会让控制器略微保守，
// 不会造成超发。新版能拿到真实值（通常 1252/1332），差异在 4% 以内。
//
// **不要试图在两个版本间统一 API**：那是上游 quic-go 的内部演进，
// 我们只是使用者；把差异压在两个 8 行文件里，比在 brutal.go 里到处判断
// 要清楚得多。

import (
	"time"

	quicgo "github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/congestion"
	"github.com/sagernet/quic-go/monotime"
	hycongestion "github.com/sagernet/sing-quic/hysteria/congestion"
)

// oldInitialPacketSize 是旧版 quic-go 拿不到真实初始包长时的替代值。
const oldInitialPacketSize congestion.ByteCount = 1200

// newBrutalSenderCompat 构造 Brutal 发送控制器（旧版签名）。
func newBrutalSenderCompat(bps uint64, initialPacketSize congestion.ByteCount) *hycongestion.BrutalSender {
	return hycongestion.NewBrutalSender(bps, false, nil)
}

// congestionEventTimeCompat 旧版直接用 time.Time。
func congestionEventTimeCompat(t time.Time) time.Time { return t }

// initialPacketSizeCompat 旧版连接没有该接口，返回 RFC 下限。
func initialPacketSizeCompat(conn *quicgo.Conn) congestion.ByteCount {
	return oldInitialPacketSize
}

// 编译期断言：类型对不上就别想跑。
//
// 为什么必须有：quic-go 在 SetCongestionControl 里做的是
// `cc.(CongestionControlEx)`，**断言失败不报错**，只是悄悄换成普通
// ccAdapter —— Ex 回调从此永不触发。表现是日志里 lost= / loss_pct=
// 恒为 0（真实丢包也统计不到），而 Brutal 的送达率更新同样不会走。
// 这个错误在运行时没有任何日志，只加断言才能让它在编译期炸出来。
var _ congestion.CongestionControlEx = (*brutalSender)(nil)

// OnCongestionEventEx 先记丢包，再交给 Brutal 更新送达率。
//
// **签名里的 eventTime 必须是 monotime.Time**：接口是 quic-go 定义的，
// v0.47 之后就从 time.Time 换成了 8 字节的 monotime.Time。写成 time.Time
// 不会报错，只会让类型断言失败、回调永远不来（见上面的断言与
// DEVTIPS「lost= 恒为 0」条）。
//
// 内层 sing-quic v0.6 的 BrutalSender 仍按老签名收 time.Time（它只用
// eventTime.Unix() 做 1 秒槽位分桶），所以这里转一次。monotime.Time 的
// 绝对值是「进程启动基准 + 经过时间」，ToTime() 换算出来的时刻与实际
// 时刻一致，分桶语义不受影响。
func (b *brutalSender) OnCongestionEventEx(
	priorInFlight congestion.ByteCount,
	eventTime monotime.Time,
	ackedPackets []congestion.AckedPacketInfo,
	lostPackets []congestion.LostPacketInfo,
) {
	if len(lostPackets) > 0 {
		b.lostPackets.Add(uint64(len(lostPackets)))
	}
	b.BrutalSender.OnCongestionEventEx(priorInFlight, eventTime.ToTime(), ackedPackets, lostPackets)
}
