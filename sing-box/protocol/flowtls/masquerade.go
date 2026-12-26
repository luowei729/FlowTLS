package flowtls

// 同端口真网站（`masquerade`）的**适配层薄封装**。
//
// 实现本体已经下沉到 flowtls 库（flowtls/masquerade.go），
// 原因是伪装站属于协议的一部分而不是某个宿主的特性：
// sing-box 适配层与 V2bX 的 core 必须表现得**完全一样**，
// 两份实现迟早会在响应头、超时、404 页这些细节上走偏，
// 而「外观不一致」正是伪装最怕的事。
//
// 本文件只做一件事：把 option.FlowTLSMasqueradeOptions 搬成
// flowtls.MasqueradeConfig。行为细节（TLS 1.3 / ALPN http/1.1 /
// Server: nginx 响应头 / 16KB 请求头上限 / 30s 连接超时）全部在库里。

import (
	"net/netip"

	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"

	ft "github.com/luowei729/flowtls"
)

// newMasquerade 把 sing-box 的配置结构搬成库结构并启动监听。
//
// takeover 是方案 B 的核心接管回调（来自 *tsubasa.Server.TakeoverClientHello）：
// 内核完成三次握手后，伪装站对首条 ClientHello 做 HMAC 鉴权，命中即写入 nft
// 动态集合并静默关闭内核 socket，由 FlowTLS Listener 无缝接管。
//
// 返回的 *ft.Masquerade 由调用方负责 Serve() 与 Close()。
func newMasquerade(host string, port uint16, opts *option.FlowTLSMasqueradeOptions, takeover func(netip.AddrPort, []byte) bool, logger log.ContextLogger) (*ft.Masquerade, error) {
	return ft.NewMasquerade(host, port, ft.MasqueradeConfig{
		SiteDir:         opts.SiteDir,
		CertificatePath: opts.CertificatePath,
		KeyPath:         opts.KeyPath,
		Takeover:        takeover,
	}, logger)
}
