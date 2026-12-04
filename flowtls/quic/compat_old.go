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

// OnCongestionEventEx 先记丢包，再交给 Brutal 更新送达率（旧版签名用 time.Time）。
func (b *brutalSender) OnCongestionEventEx(
	priorInFlight congestion.ByteCount,
	eventTime time.Time,
	ackedPackets []congestion.AckedPacketInfo,
	lostPackets []congestion.LostPacketInfo,
) {
	if len(lostPackets) > 0 {
		b.lostPackets.Add(uint64(len(lostPackets)))
	}
	b.BrutalSender.OnCongestionEventEx(priorInFlight, eventTime, ackedPackets, lostPackets)
}
