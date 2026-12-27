package flowtls

// 本文件对应 legacy-rust:src/config.rs 里传输层关心的字段，以及
// legacy-rust:src/check.rs 里的取值校验。
//
// 只保留协议本身需要的项；TLS 证书、伪装站点等属于 sing-box 适配层
// （option/flowtls.go）的职责，不在这里重复定义。

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
)

// 传输伪装模式。
const (
	// TransportTCPTLS 是默认模式：FakeTCP + 伪 TLS 1.3 记录（需 root/CAP_NET_RAW 或 WinDivert）。
	TransportTCPTLS = "tcptls"
	// TransportH3 是可选模式：标准 UDP + 合规 RFC 9001 QUIC v1 / HTTP/3 报文外观（携带真实 SNI 与 h3 ALPN）。
	TransportH3 = "h3"
	// TransportUDP 是可选模式：标准 UDP + 纯随机无特征加密报文（零 QUIC/H3 特征，应对阻断 QUIC 的防火墙）。
	TransportUDP = "udp"
)

// ParseTransport 校验 transport 取值，空串默认返回 TransportTCPTLS。
func ParseTransport(mode string) (string, error) {
	switch mode {
	case "", TransportTCPTLS:
		return TransportTCPTLS, nil
	case TransportH3, TransportUDP:
		return mode, nil
	default:
		return "", fmt.Errorf("flowtls: 未知 transport %q（可选 tcptls / h3 / udp）", mode)
	}
}

// 握手模式。取值与 Rust `faketcp.handshake` 一致。
const (
	// HandshakeSymbolic 执行标准三次握手（默认）。
	//
	// 严格 NAT/状态防火墙只放行「SYN → SYN-ACK → ACK」之后的流量，
	// 不握手会被直接丢弃。代价是建连多 1 个 RTT。
	HandshakeSymbolic = "symbolic"
	// HandshakeNone 跳过握手（要求客户端有公网 IP，且链路无状态防火墙）。
	HandshakeNone = "none"
)

// ParseHandshake 校验 faketcp.handshake 取值（Rust check.rs:497）。
func ParseHandshake(mode string) (string, error) {
	switch mode {
	case "":
		return HandshakeSymbolic, nil
	case HandshakeSymbolic, HandshakeNone:
		return mode, nil
	default:
		return "", fmt.Errorf("flowtls: 未知 handshake %q（可选 symbolic / none）", mode)
	}
}

// validatePortRange 已不需要：SourcePort 是 uint16，不可能超出上界，
// 而 0 现在有明确语义（自动分配）。保留这条注释是为了不让后来的人
// 以为漏了校验。

// ClientConfig 是客户端的传输层参数。
type ClientConfig struct {
	// Server 是服务端地址（只支持 IPv4）。
	Server netip.AddrPort
	// Password 是外层 AEAD 的密钥来源。
	Password string
	// SNI 用于伪 ClientHello 的 server_name 扩展；sing-box 适配层在
	// 内层 QUIC TLS 要求校验证书（insecure=false）时也用它作为 ServerName。
	// 协议层自己不做证书校验（安全由外层 AEAD 保证）。
	SNI string
	// SourcePort 是客户端源端口。**0 表示自动分配**（推荐）。
	//
	// 自动分配的必要性：一条 FlowTLS 隧道就是一个固定四元组
	// （客户端 IP:源端口 → 服务端 IP:端口），服务端靠它定位会话。
	// 固定源端口等于「一条隧道占一个端口」，当两台机器经同一个 NAT
	// 去同一台服务端时，源端口相同就会四元组撞车，服务端只能看到一个
	// 会话，新 SYN 会把旧会话踢掉（真机踩过：haproxy 反复把后端标 DOWN）。
	//
	// 旧版必须固定，是因为防火墙规则按源端口匹配内核回的 RST。
	// 现在规则改成按服务端地址匹配（见 rules.go 的 clientRules），
	// 与源端口无关，这个限制已消失。
	//
	// 显式填一个非 0 值仍然有效：部署方需要可预测的四元组时（例如
	// 对端防火墙按源端口放行）可以钉死，此时行为与旧版完全一致。
	SourcePort uint16
	// ISNMark 是 TCP ISN 分流标记（用低 16 位）。
	//
	// 客户端把它写进 SYN 的序列号低 16 位，服务端靠它判断
	// 「这个纯 SYN 是不是我们的客户端」。**不再使用 IP ID** ——
	// IP ID 会被中间设备随机化，是不可靠的载体
	// （完整论证见 packet.go 的 `---- TCP ISN 分流标记 ----`）。
	// 0 表示从 password 派生（推荐也是默认）。
	ISNMark uint16
	// Handshake 是握手模式（HandshakeSymbolic / HandshakeNone）。
	Handshake string
	// Transport 是外层传输伪装模式：tcptls（默认）/ h3 / udp。
	Transport string
	// ListenUDP 是可选的自定义 UDP PacketConn 工厂（仅 h3 / udp 模式生效）：
	// 供 sing-box 注入基于 N.Dialer 的 UDP socket，使 Linux/Windows/macOS/FreeBSD/Android/iOS
	// 在 TUN VPN 模式下自动绑定物理出口网卡、打 routing_mark 或调用 Android protect(fd) 防止回环，
	// 并天然支持 detour 链式代理；为 nil 时回退 Go 标准库 net.DialUDP。
	ListenUDP func(ctx context.Context, server netip.AddrPort) (net.PacketConn, error)
	// Logger 是诊断日志出口；nil 表示静默（见 log.go 的说明）。
	//
	// 适配层直接传 sing-box 的 logger，日志级别因此完全由 `log.level` 控制，
	// flowtls 不需要自己的开关。**不要在 Validate 里给它赋默认值**：
	// 静默是刻意的默认行为，回退到标准库会让「不注入」等于「照样吵」。
	Logger Logger
}

// Validate 校验客户端配置（对应 Rust check.rs 的客户端分支）。
func (c *ClientConfig) Validate() error {
	if !c.Server.IsValid() {
		return errors.New("flowtls: server 不能为空")
	}
	// 必须是具体的单播地址：支持 IPv4 与 IPv6。
	//
	// 拒绝通配/多播/映射地址：伪 TCP 要把对端地址写进 IP 头，
	// 0.0.0.0 / :: 这类地址写进去的包没有任何路由器会转发，
	// 现象是「日志说握手已发出，对端一个包都收不到」。
	a := c.Server.Addr().Unmap()
	if !a.Is4() && !a.Is6() {
		return fmt.Errorf("flowtls: server 必须是 IPv4 或 IPv6 地址，得到 %s", c.Server.Addr())
	}
	if a.IsUnspecified() || a.IsMulticast() {
		return fmt.Errorf("flowtls: server 不能是通配或多播地址，得到 %s", a)
	}
	if c.Server.Port() == 0 {
		return errors.New("flowtls: server_port 不能为 0")
	}
	if c.Password == "" {
		return errors.New("flowtls: password 不能为空")
	}
	// SourcePort == 0 是合法的：表示让 Dial 自动分配一个未在用的端口。
	// 参数是 uint16，不存在超出 65535 的可能，所以无需额外范围校验。
	//
	// ISNMark（含 0）的意义：0 表示**从 password 派生**，这是推荐值也是默认值。
	//
	// 为什么可以派生而 source_port 不行：source_port 是本机资源，只需本地
	// 唯一；而 ISN 标记是两端共享的标识，必须两端算出同一个值。
	// password 本来就两端共享且每个部署不同，所以它是最合适的派生源
	// （见 mark.go 的 DeriveISNMark）。
	//
	// 显式填非 0 值仍然有效：需要与已冻结的部署对齐时可以钉死。
	if c.ISNMark == 0 {
		c.ISNMark = DeriveISNMark(c.Password)
	}
	if _, err := ParseHandshake(c.Handshake); err != nil {
		return err
	}
	if c.Handshake == "" {
		c.Handshake = HandshakeSymbolic
	}
	tr, err := ParseTransport(c.Transport)
	if err != nil {
		return err
	}
	c.Transport = tr
	return nil
}

// ServerConfig 是服务端的传输层参数。
type ServerConfig struct {
	// Listen 是监听地址（只用于计算规则与端口，不会 bind 内核端口）。
	Listen netip.AddrPort
	// Password 是**单密码**凭据（与 Passwords 互斥）。
	//
	// 多个客户端可以共用同一个密码：凭据只有一份，谁拿到都能连，
	// 服务端不区分设备。这是「一台服务端 + 多台设备」最省事的形态。
	Password string
	// Passwords 是**多密码**凭据表（与 Password 互斥）。
	//
	// 每个元素是一条独立凭据，各自派生自己的 authID 与 ISN 标记。
	// 多个客户端也可以共用**其中一条**（典型的「默认密码」），
	// 所以下面这种配置同时表达了「朋友共用一个」与「自己的设备可单独吊销」：
	//
	//	Passwords: []string{"family-default", "my-phone", "my-laptop"}
	//
	// **不要重复填同一个密码**：同一条密码本来就支持任意多个客户端，
	// 重复项不会带来额外能力，反而容易被误读成「多用户」。
	// Validate（NormalizePasswords）会直接拒绝重复项。
	Passwords []string
	// LocalIP 是回包时使用的源 IP；为空时按路由探测。
	//
	// 与 Rust 一致：**不做「是否真的配在本机网卡上」的校验**。
	// 走 IPPROTO_RAW 时内核会用出接口地址回填 saddr，
	// 所以 NAT 云主机填公网地址也能正常工作。
	LocalIP netip.Addr
	// ISNMark 是 TCP ISN 分流标记（用低 16 位）。
	//
	// 服务端用它判断「这个纯 SYN 是不是我们的客户端」。
	// 0 表示按每条 password 各自派生（见 ISNMarks）。
	ISNMark uint16
	// Handshake 对应 Rust `faketcp.handshake`（两端共用同一个配置结构）。
	//
	// 服务端本身不使用它（服务端总是被动的），但 Rust 的 `FakeTcpFile`
	// 两端共用，`check.rs:497` 对两端都做取值校验，因此这里保留以保持
	// 配置语义一致（写错值会在两端都报错，而不是只在客户端报）。
	Handshake string
	// Transport 是外层传输伪装模式：tcptls（默认）/ h3。
	Transport string
	// UDPEnabled 对应 Rust `udp.enabled`（默认 true）。
	//
	// 默认值在 Rust 里是 true，而 Go 的 bool 零值是 false，所以这里用指针
	// 让调用方显式表达「没填」，由 UDPOn() 统一解释。
	UDPEnabled *bool
	// UDPMaxSessions 是每条连接上同时存在的 UDP 会话上限。
	UDPMaxSessions int
	// UDPTimeoutSecs 是 UDP 会话空闲回收秒数。
	UDPTimeoutSecs int
	// Logger 是诊断日志出口；nil 表示静默（语义与 ClientConfig.Logger 相同）。
	//
	// 服务端所有会话共享 Listener 的 logger：伪造 TCP 的收包路径是
	// 单协程共享 socket，按会话注入只会让同一份日志被重复打出来。
	Logger Logger
	// DynamicUsers 表示凭据由上层在**运行期**下发（面板模式）。
	//
	// 为 true 时允许 `Password` / `Passwords` 全空：先建监听，
	// 随后用 AddPasswords 逐个加用户。为 false（默认）时仍然强制要求
	// 至少一条凭据 —— 静态配置忘了写 password 必须报错，
	// 不能静默变成一个「谁都能连」或「谁都连不上」的服务端。
	//
	// 空表本身不会放行任何人：鉴权仍然逐包 AEAD，表为空就是全拒。
	DynamicUsers bool
}

// UDPOn 返回 UDP 是否启用（默认 true，与 Rust `default_udp_enabled` 一致）。
func (s *ServerConfig) UDPOn() bool {
	return s.UDPEnabled == nil || *s.UDPEnabled
}

// Validate 校验服务端配置（对应 Rust check.rs 的服务端分支）。
func (s *ServerConfig) Validate() error {
	if !s.Listen.IsValid() || s.Listen.Port() == 0 {
		return errors.New("flowtls: listen/listen_port 不合法")
	}
	// 凭据：互斥来源、空值、重复项都收在 NormalizePasswords 里。
	// 这里不重复实现，避免与 option 层的检查走偏。
	//
	// 动态用户模式（面板下发）允许全空：真实凭据在 AddPasswords 时进来。
	passwords, err := NormalizePasswords(s.Password, s.Passwords, nil)
	if err != nil {
		return err
	}
	if len(passwords) == 0 && !s.DynamicUsers {
		return errors.New("flowtls: 服务端必须配置 password 或 passwords" +
			"（若凭据由面板下发，请设 dynamic_users=true）")
	}
	// ISNMark 参见 ISNMarks()：0 表示按每条密码各自派生。
	// 显式配置时所有凭据共用一个标记（兼容已经钉死标记的部署）。
	// ISN 用满 16 位，所以不做 & 0xFF00 归一化，也不拒绝任何非 0 值。
	if _, err := ParseHandshake(s.Handshake); err != nil {
		return err
	}
	if s.Handshake == "" {
		s.Handshake = HandshakeSymbolic
	}
	tr, err := ParseTransport(s.Transport)
	if err != nil {
		return err
	}
	s.Transport = tr
	if s.UDPMaxSessions <= 0 {
		s.UDPMaxSessions = 256
	}
	if s.UDPTimeoutSecs <= 0 {
		s.UDPTimeoutSecs = 120
	}
	return nil
}

// NormalizePasswords 归一并校验凭据来源。
//
// 三个参数是**互斥**的来源：单密码、多密码、旧版 users[] 的密码列表
// （legacy 已废弃，只为让 rev.11 及更早的配置继续能启动）。
// 必须恰好填一个，返回实际生效的密码列表（保持原顺序）。
// 三个都空时返回空列表、不报错（见下面 default 分支的说明）。
//
// 两种来源走完全相同的校验：
//   - 空元素：直接拒绝。空密码等于「谁都能连」，不能靠用户自觉。
//   - 重复项：直接拒绝。重复的密码会派生出同一个 authID，
//     而 userTable 以 authID 为 key，后一条会**静默覆盖**前一条 ——
//     症状是「配了 5 条，启动日志说只有 4 条」，且不说少的是哪条。
//
// 为什么把三种来源合到一个函数：互斥判断、空值判断、去重判断分散在
// option 层和 flowtls 层各写一遍时，`sing-box check` 走的是 option 层、
// 真正启动走的是 flowtls 层，两边一旦不一致就出现「check 通过但起不来」。
func NormalizePasswords(single string, multi []string, legacy []string) ([]string, error) {
	sources := 0
	if single != "" {
		sources++
	}
	if len(multi) > 0 {
		sources++
	}
	if len(legacy) > 0 {
		sources++
	}
	if sources > 1 {
		return nil, errors.New(
			"flowtls: password、passwords、users 三者互斥，只能填一个 —— " +
				"单密码填 password；多密码填 passwords（字符串数组）；" +
				"users 是 rev.11 及更早的旧写法，等价于 passwords")
	}
	var list []string
	switch {
	case single != "":
		list = []string{single}
	case len(multi) > 0:
		list = multi
	case len(legacy) > 0:
		list = legacy
	default:
		// 三个来源都空：返回空列表而不是报错。
		//
		// **是否允许空由调用方决定**：静态配置（ServerConfig.Validate /
		// option 层的 check）必须拒绝，否则用户忘了写 password 会得到一个
		// “谁都连不上”的服务端而毫无提示；而面板模式
		// （DynamicUsers=true）必须允许，因为凭据是随后 AddPasswords 进来的。
		// 把这个判断留在本函数会让两种调用方永远只有一种正确行为。
		return nil, nil
	}
	seen := make(map[string]int, len(list))
	out := make([]string, 0, len(list))
	for i, p := range list {
		if p == "" {
			return nil, fmt.Errorf("flowtls: 第 %d 条 password 不能为空", i+1)
		}
		if prev, dup := seen[p]; dup {
			return nil, fmt.Errorf(
				"flowtls: 第 %d 条与第 %d 条 password 相同 —— "+
					"同一条密码本来就支持任意多个客户端，重复项不会带来额外能力",
				i+1, prev)
		}
		seen[p] = i + 1
		out = append(out, p)
	}
	return out, nil
}

// ISNMarks 返回本服务端会接受的全部 TCP ISN 标记。
//
// 为什么是一组：服务端在内核层就要判断「这个包是不是我们的」
// （rules.go 写 drop 规则）和「这个 SYN 要不要回 SYN-ACK」
// （listener.go 的 protocolOwned），而这两件事都发生在**解密之前** ——
// 那时还不知道对方用的是哪条凭据。
//
// 所以只能把每条密码都派生一遍，全部纳入识别范围：
//
//	凭据 A → password_A → mark_A
//	凭据 B → password_B → mark_B
//	服务端接受 mark_A 与 mark_B
//
// 凭据数很少（几条到几十条量级），所以 nft 规则数与 map 大小都可忽略。
//
// 显式配置了 isn_mark 时只返回那一个值（兼容已经钉死标记的部署）。
func (s *ServerConfig) ISNMarks() []uint16 {
	if s.ISNMark != 0 {
		return []uint16{s.ISNMark}
	}
	passwords, err := NormalizePasswords(s.Password, s.Passwords, nil)
	if err != nil || len(passwords) == 0 {
		// 空凭据（DynamicUsers 启动窗口，或 Register 意外失败）：
		// 返回空集而**不是公开可推导的兜底标记**。
		//
		// 兜底 seed 写在开源代码里，等于公开指纹：面板动态用户模式下
		// 启动到 AddUsers 之间会把该标记写进 nft 并接受其 SYN，
		// 任何知道仓库的人都能探测到；空集则「谁都不认」，直到 AddPasswords
		// 重新刷新真实标记。
		return nil
	}
	out := make([]uint16, 0, len(passwords))
	seen := make(map[uint16]struct{}, len(passwords))
	for _, p := range passwords {
		m := DeriveISNMark(p)
		if _, dup := seen[m]; dup {
			continue
		}
		seen[m] = struct{}{}
		out = append(out, m)
	}
	return out
}
