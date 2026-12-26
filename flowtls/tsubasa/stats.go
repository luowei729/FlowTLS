package tsubasa

// 本文件定义 tsubasa 核心的路径统计结构（供 sing-box / V2bX / 联调工具观测）
// 以及可选的发送速率上限令牌桶（对接 stream.Config.Reserve）。

import (
	"fmt"
	"os"
	"sync"
	"time"
)

// PathStats 是单条连接每隔 2 秒采样一次的传输层路径快照。
//
// 与旧 QUIC 版相比，增加了 tsubasa 特有的 BtlBw（自动探测带宽）、
// RepairsSent（发出的 FEC 修复包数）与 Rebuilt（接收端原地重建的包数），
// 方便在弱网下直观判断 FEC 与拥塞控制的实际效果。
type PathStats struct {
	// Remote 是对端地址。
	Remote string
	// RTT 是最近一次报告测得的往返时延。
	RTT time.Duration
	// SmoothedRTT 是平滑往返时延（或最小 RTT 基准）。
	SmoothedRTT time.Duration
	// BtlBw 是 cc.Estimator 自动测得的路径瓶颈带宽（字节/秒）。
	BtlBw uint64
	// InFlight 是当前在途未确认字节数。
	InFlight int64
	// SentPackets 是累计发出的底层包数。
	SentPackets uint64
	// LostPackets 是累计判定的底层丢包数。
	LostPackets uint64
	// LossPct 是近期丢包百分比（0~100）。
	LossPct int
	// RepairsSent 是本端累计发出的 FEC 修复符号数。
	RepairsSent uint64
	// Rebuilt 是本端从 FEC 修复符号原地重建的包数。
	Rebuilt uint64
	// Conns 是当前活跃连接数（客户端恒为 1，服务端为在线连接数）。
	Conns int
	// Mode 是当前 cc.Rate 拥塞控制所处阶段（startup / drain / probe-bw / probe-rtt）。
	Mode string
	// Knee 是 cc.Rate 检测到的链路限速拐点（字节/秒，0 表示未触发限速锁定）。
	Knee uint64
}

// LogStats 把一条路径统计输出到 stderr，供 cmd/ftdial 与 cmd/ftserver 使用。
func LogStats(s PathStats) {
	fmt.Fprintf(os.Stderr,
		"tsubasa 路径统计 peer=%s rtt=%v min_rtt=%v btlbw=%dB/s inflight=%d sent=%d lost=%d loss_pct=%d%% repairs=%d rebuilt=%d conns=%d mode=%s knee=%d\n",
		s.Remote, s.RTT.Round(time.Millisecond), s.SmoothedRTT.Round(time.Millisecond),
		s.BtlBw, s.InFlight, s.SentPackets, s.LostPackets, s.LossPct,
		s.RepairsSent, s.Rebuilt, s.Conns, s.Mode, s.Knee)
}

// rateLimiter 实现简单的发送速率上限控制，用于对接 stream.Config.Reserve。
//
// 当用户未配置 up_mbps（SendBPS == 0）时不会创建本结构，完全交给
// cc.Estimator 自动探测路径真实带宽；仅当用户显式配置端口速率上限时启用，
// 避免超过 VPS 限速阈值触发运营商硬丢包。
type rateLimiter struct {
	mu      sync.Mutex
	bps     float64   // 允许的最大字节/秒
	next    time.Time // 下一个包最早可发送的时刻
	maxDebt time.Duration
}

func newRateLimiter(bps uint64) *rateLimiter {
	if bps == 0 {
		return nil
	}
	return &rateLimiter{
		bps:     float64(bps),
		maxDebt: 20 * time.Millisecond,
	}
}

// Reserve 记录发出 n 字节，并返回下一次发送最早允许的时刻。
// 语义与 tsubasa/internal/stream.Config.Reserve 完全一致。
func (r *rateLimiter) Reserve(n int) time.Time {
	if r == nil || n <= 0 {
		return time.Time{}
	}
	now := time.Now()
	cost := time.Duration(float64(n) / r.bps * float64(time.Second))

	r.mu.Lock()
	defer r.mu.Unlock()
	if r.next.Before(now.Add(-r.maxDebt)) {
		r.next = now.Add(-r.maxDebt)
	}
	r.next = r.next.Add(cost)
	if r.next.After(now) {
		return r.next
	}
	return time.Time{}
}
