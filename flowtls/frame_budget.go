package flowtls

// 收包交接队列的字节预算。
//
// 「读协程 → 主循环」交接用的 frames channel 深度是 recvHandoffDepth（8192），
// 但 channel 只限制**帧数**不限制**字节数**：网卡 GRO 会把多个 TCP 段合并
// 成几十 KB 的大 skb，8192 帧最多可能堆到数百 MB。
// 服务端主循环在 deliver 阻塞（某条会话 rx 满）时会停止消费 frames，
// 读协程于是能把队列填满 —— 内存会被几条慢连接无限制抬高。
//
// 这里给队列加一个总字节预算（32MB）：小帧仍允许排满 8192 个（与 Rust 一致，
// 抗抖动能力不变），大帧按 4KB 单位扣额度，避免内存失控。
const (
	// frameQueueByteBudget 是交接队列在途帧的总字节上限。
	frameQueueByteBudget = 32 << 20
	// frameBudgetUnit 是每个额度令牌代表的字节数。
	// 32MB / 4KB = 8192 个令牌，刚好与 recvHandoffDepth 对齐。
	frameBudgetUnit = 4 << 10
	// frameBudgetTokenCount 是令牌总数。
	frameBudgetTokenCount = frameQueueByteBudget / frameBudgetUnit
)

// frameBudget 是基于令牌 channel 的字节预算器。
//
// 用 channel 而不是计数器 + 条件变量：读协程需要在「额度不足」时阻塞，
// 同时还要能被会话/监听器关闭信号唤醒 —— select 可以直接覆盖这两条路径。
type frameBudget struct {
	tokens chan struct{}
}

func newFrameBudget() *frameBudget {
	return &frameBudget{tokens: make(chan struct{}, frameBudgetTokenCount)}
}

// frameBudgetUnits 把字节数换算成令牌数（向上取整）。
//
// 超过总预算的异常大帧按总预算封顶，避免永远拿不齐令牌。
func frameBudgetUnits(n int) int {
	if n <= 0 {
		return 0
	}
	units := (n + frameBudgetUnit - 1) / frameBudgetUnit
	if units > frameBudgetTokenCount {
		units = frameBudgetTokenCount
	}
	return units
}

// acquire 获取 n 字节对应的令牌；stop 关闭或额度被等待期间释放失败时返回 false。
//
// 中途失败必须把已取得的令牌还回去，否则预算会永久泄漏。
func (b *frameBudget) acquire(n int, stop <-chan struct{}) bool {
	units := frameBudgetUnits(n)
	for i := 0; i < units; i++ {
		select {
		case b.tokens <- struct{}{}:
		case <-stop:
			for j := 0; j < i; j++ {
				<-b.tokens
			}
			return false
		}
	}
	return true
}

// release 归还 n 字节对应的令牌（幂等，最多归还当前已持有的数量）。
func (b *frameBudget) release(n int) {
	units := frameBudgetUnits(n)
	for i := 0; i < units; i++ {
		select {
		case <-b.tokens:
		default:
			return
		}
	}
}
