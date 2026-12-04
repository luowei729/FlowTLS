// Modified by FlowTLS (2026-12-04): 面板模式下动态创建 inbound 的启动支持。
//
// # 为什么需要这个文件
//
// 上游 sing-box 的 InboundManager 假设所有 inbound 都在配置文件里，
// 于是 Create 只做「构造并登记」，启动只在 Box.Start 的那几轮里发生。
//
// 面板（V2bX 等）不是这个模型：它在 Box 已经启动之后，按面板下发的节点
// 逐个 Create。若 Create 不启动，节点会静静躺在 inbounds 列表里，
// 永远不 listen —— 现象是「面板显示节点在线，客户端连不上」，
// 而日志里连一个错误都没有。
//
// V2bX 过去依赖第三方 fork（wyx2685/sing-box_mod）提供的正是这个行为。
// 这里用**新文件**补上同样的语义，而不是把上游 manager.go 改得面目全非：
//
//   - 新文件在 `git subtree pull` 时永不冲突；
//   - 上游改动 manager.go 也不会冲掉这里的逻辑（它在独立文件里）；
//   - manager.go 里只留两处带 `Modified by FlowTLS` 标记的最小改动。
//
// # 为什么按 stage 循环启动
//
// inbound 的 Start 对同一个 stage 可能做不同的事（如 PostStart 才 bind
// 监听端口，Started 才打印就绪日志）。v1.13 的 fork 也是遍历
// ListStartStages，这里保持一致，免得「动态节点少跑一个阶段」这种
// 只在某一阶段生效的能力悄悄缺失。
package inbound

import (
	"github.com/sagernet/sing-box/adapter"
)

// startDynamicLocked 在 manager 已启动时，把新建的 inbound 补齐所有启动阶段。
//
// 调用方必须持有 m.access 写锁（Create 里就是持锁调用的）。
//
// 未启动时直接返回 nil：Start 会在后续的 Box.Start 里统一启动它，
// 这里抢先启动会让同一个 inbound 被 Start 两次（部分实现会重复 bind）。
func (m *Manager) startDynamicLocked(inbound adapter.Inbound) error {
	if !m.started || m.scope == nil {
		return nil
	}
	name := "inbound/" + inbound.Type() + "[" + inbound.Tag() + "]"
	for _, stage := range adapter.ListStartStages {
		if err := m.scope.Start(name, inbound, stage); err != nil {
			return err
		}
	}
	return nil
}
