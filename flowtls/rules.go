package flowtls

// 本文件是内核分流规则的构造与执行（对应 Rust `src/rules.rs`）。
//
// # 规则要解决的唯一问题
//
// 伪 TCP 走 raw socket 自己收发，但**内核并不知道这些连接存在**。
// 于是同一个包会被两方同时处理：
//
//	方向            内核会做什么                          必须怎么拦
//	服务端收到 SYN   没有监听 socket → 回 RST；有伪装站则抢答   在 raw 优先级 DROP
//	服务端收到数据   没有 socket → 每个包回一个 RST            在 raw 优先级 DROP
//	客户端收到回程   没有 socket → 每个包回一个 RST            在 input 优先级 DROP
//	客户端发出伪包   fw4 判 ct invalid → DROP（sendto 报 EPERM） 出向 notrack
//
// # 识别依据是 TCP ISN，不是 IP ID
//
// 早期实现把标记放在 **IP ID 高字节**，靠 `ip id & 0xff00 == <mark>` 匹配。
// 这在真实网络里不可靠：中间设备会随机化 IP ID（RFC 6528 的防侧信道要求）。
// 2026-11-28 三角测量实测（同一客户端二进制，只换目标服务器）：
//
//	家宽 198.51.100.7 → tk3:8443     IP ID 保留      隧道正常
//	hk1 203.0.113.10  → sg1:8443     IP ID 保留      隧道正常
//	hk1 203.0.113.10  → tk3:8443     IP ID 被随机化  握手超时
//
// 被改写后这条规则永远不命中 → 伪包进内核 → 内核抢答/回 RST → 隧道死，
// 而两端日志毫无线索。**TCP 序列号没有任何设备会改写**（改了 TCP 就废了），
// 是唯一可靠且内核能静态匹配的载体。完整字段对比表见 packet.go 的
// `---- TCP ISN 分流标记 ----`。
//
// # 为什么需要「动态集合」才能只靠 SYN 上的标记
//
// ISN 标记只写在 **SYN 一个包**上；后续数据包的序列号从 ISN+1 正常递增，
// 低位早已打散，无法静态匹配。但数据包同样必须被 DROP（否则内核逐包回
// RST，既暴露特征又拆 NAT 映射）。
//
// 解法：在对 SYN 下 DROP 的同时，把它的**四元组**记进一个带超时的动态
// 集合；随后所有同四元组的包按集合匹配 DROP。真实浏览器（同端口的伪装站）
// 不命中任何一条，落到最后的 notrack 兜底规则上，行为与改造前一致。

import (
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"strconv"
	"strings"
)

// rule 是一条 iptables 规则：表名 + 匹配条件与动作。
//
// Rust 用 `Vec<String>` 并把 `-A` 放在固定下标上做 `-C` 替换
// （服务端下标 2、客户端下标 0）。那样容易错位，这里把动作单独拿出来，
// 由 command 统一拼装——语义完全相同，但不是新增机制。
type rule struct {
	// table 为空表示 filter 表（iptables 默认），raw 表必须显式指定。
	table string
	// isV6 表示这条规则属于 IPv6（执行时用 ip6tables）。
	//
	// 为什么把地址族放在规则上而不是执行时统一传：
	// 两种族的规则字符串只差在 u32 偏移和命令名，
	// 分开放到两处传递必然会出现「规则是 v4 的、命令是 ip6tables」这种组合，
	// 而它的现象是规则写成功但永不命中（极难排查）。
	isV6 bool
	// spec 是「链名 + 匹配条件 + 动作」，**不含 -t / -A / -C / -D**。
	//
	// 动作词（-A/-C/-D）由 command 统一插入到链名之前，这样增删查三
	// 种命令除动作外完全一致——卸载时不会因为少一个字段而失败。
	spec []string
}

// bin 返回这条规则应当使用的命令名。
func (r rule) bin() string {
	if r.isV6 {
		return "ip6tables"
	}
	return "iptables"
}

// command 返回带指定动作（-A / -C / -D）的完整参数列表。
//
// 参数以切片形式交给 exec，不经过 shell：u32 表达式里的 `&` 和 `=`
// 因此不需要转义，也不会被 shell 拆开。
func (r rule) command(op string) []string {
	args := make([]string, 0, len(r.spec)+4)
	if r.table != "" {
		args = append(args, "-t", r.table)
	}
	args = append(args, op)
	return append(args, r.spec...)
}

// String 返回可直接粘到 shell 里的命令（用于日志）。
func (r rule) String() string {
	return r.bin() + " " + strings.Join(r.command("-A"), " ")
}

// iptablesISNExpr 是 TCP 序列号低 16 位的 `-m u32` 匹配表达式。
//
// iptables 的 u32 用**字节偏移**（不是 nft 的位偏移）：
//   - IPv4：无 IP 选项时 TCP 头从偏移 20 开始，序列号在 TCP 头内偏移 4，
//     所以序列号是偏移 24..27，取低 16 位 → `24&0x0000FFFF`。
//   - IPv6：固定头 40 字节，序列号在 44..47 → `44&0x0000FFFF`。
//
// **两个偏移相差 20 字节，不能混用**：写错时规则永不命中，
// 而 `ip6tables -C` 依然报告规则存在（与 DEVTIPS 74 同一类故障）。
//
// 只用于 **iptables 回落路径**（老固件没有 nft）。主路径用 nft 的
// `@th,48,16`，那是传输层相对偏移，与 IP 版本无关。
func iptablesISNExpr(mark uint16, isV6 bool) string {
	offset := 24
	if isV6 {
		offset = 44
	}
	return fmt.Sprintf("%d&0x0000FFFF=0x%04x", offset, mark)
}

// serverRules 构造服务端 iptables 回落规则。
//
// 结构：
//   - 每个非零标记 1 条：`raw PREROUTING ... --syn -m u32 ... --set -j DROP`
//     负责认出我们的 SYN 并把来源记入 recent 列表；
//   - 公共 1 条：`raw PREROUTING ... -m recent --rcheck -j DROP`
//     负责把同来源后续数据包一并丢弃（不在循环里按标记重复追加）；
//   - 公共 1 条：`raw OUTPUT -p tcp --sport <port> -j NOTRACK`
//     避免服务端发出的伪包被老防火墙的 ct state invalid 规则丢弃（EPERM）。
func serverRules(port uint16, marks []uint16, isV6 bool) []rule {
	portStr := strconv.Itoa(int(port))
	list := recentListName(port, isV6)
	out := make([]rule, 0, len(marks)+2)
	for _, m := range marks {
		if m == 0 {
			// 防御：标记为 0 时 u32 表达式会匹配大量无关流量，等于无差别丢包。
			// Validate 已挡住，这里再兜一层。
			continue
		}
		out = append(out, rule{
			table: "raw",
			isV6:  isV6,
			spec: []string{
				"PREROUTING",
				"-p", "tcp",
				"--dport", portStr,
				"--syn",
				"-m", "u32",
				"--u32", iptablesISNExpr(m, isV6),
				"-m", "recent",
				"--name", list,
				"--set",
				"-j", "DROP",
			},
		})
	}
	if len(out) == 0 {
		return out
	}
	out = append(out,
		rule{
			table: "raw",
			isV6:  isV6,
			spec: []string{
				"PREROUTING",
				"-p", "tcp",
				"--dport", portStr,
				"-m", "recent",
				"--name", list,
				"--rcheck",
				"-j", "DROP",
			},
		},
		rule{
			table: "raw",
			isV6:  isV6,
			spec: []string{
				"OUTPUT",
				"-p", "tcp",
				"--sport", portStr,
				"-j", "NOTRACK",
			},
		},
	)
	return out
}

// clientRules 构造客户端 iptables 回落规则。
//
//	raw OUTPUT   -p tcp -d <server> --dport <port> --syn -m u32 --u32 <ISN> \
//	             -m recent --name <list> --rdest --set
//	raw OUTPUT   -p tcp -d <server> --dport <port> --tcp-flags RST RST -j DROP
//	filter INPUT -p tcp -s <server> --sport <port> -m recent --name <list> \
//	             --rsource --rcheck -j DROP
//
// 第一条**只记录不丢弃**（我们自己发的 SYN 必须真的发出去）；
// 用 `--rdest` 把**服务端地址**记进列表，INPUT 侧再用 `--rsource`
// 按源地址查回来。
//
// **入向规则挂 `input` 钩子，不能挂 `prerouting`**：prerouting 阶段
// （raw 优先级，早于 dstnat）看到的回程包目的地址都还是本机 WAN 地址，
// `fib daddr type local` 对「本机回程」和「转发的回程」同时成立，一条都
// 区分不出来（实测两条规则计数完全相同）。`input` 钩子只在内核判定
// 「这个包要交给本机」之后才执行，转发路径根本不会进它（实测
// prerouting=2 / input=0）。少了这一条，路由器会把它替 LAN 客户端转发
// 回来的 SYN-ACK 一并 drop（DEVTIPS 第 167 条）。
//
// **规则按服务端地址匹配，不按源端口**：源端口允许动态分配，按它命名会
// 让规则越积越多且永远清不干净。
func clientRules(server netip.AddrPort, magic uint16) []rule {
	isV6 := server.Addr().Unmap().Is6()
	dst := []string{"-p", "tcp", "-d", server.Addr().String(),
		"--dport", strconv.Itoa(int(server.Port()))}
	src := []string{"-p", "tcp", "-s", server.Addr().String(),
		"--sport", strconv.Itoa(int(server.Port()))}
	list := recentListName(server.Port(), isV6)

	setRule := append(append([]string{"OUTPUT"}, dst...),
		"--syn",
		"-m", "u32", "--u32", iptablesISNExpr(magic, isV6),
		"-m", "recent", "--name", list, "--rdest", "--set")

	return []rule{
		// 记录来源（不丢弃：SYN 必须真的发出去）。
		{table: "raw", isV6: isV6, spec: setRule},
		// 挡内核对伪连接回的 RST。
		{
			table: "raw",
			isV6:  isV6,
			spec: append(append([]string{"OUTPUT"}, dst...),
				"--tcp-flags", "RST", "RST", "-j", "DROP"),
		},
		// 伪包不进 conntrack，防止老防火墙（fw3 等）按 ct state invalid 丢弃报 EPERM。
		{
			table: "raw",
			isV6:  isV6,
			spec: append(append([]string{"OUTPUT"}, dst...),
				"-j", "NOTRACK"),
		},
		// 挡内核处理回程包。
		{
			isV6: isV6,
			spec: append(append([]string{"INPUT"}, src...),
				"-m", "recent", "--name", list, "--rsource", "--rcheck",
				"-j", "DROP"),
		},
	}
}

// recentListName 返回 iptables recent 模块的列表名。
//
// 名字带端口与地址族，多个 FlowTLS 实例（v4/v6 同时跑、或多端口）
// 各自维护自己的列表，互不干扰。
func recentListName(port uint16, isV6 bool) string {
	if isV6 {
		return "flowtls6_" + strconv.Itoa(int(port))
	}
	return "flowtls_" + strconv.Itoa(int(port))
}

// ServerRules 返回服务端规则的文本形式（供日志展示）。
func ServerRules(port uint16, marks []uint16, isV6 bool) []string {
	rules := serverRules(port, marks, isV6)
	out := make([]string, 0, len(rules))
	for _, r := range rules {
		out = append(out, r.String())
	}
	return out
}

// ClientRules 返回客户端规则的文本形式（供日志展示）。
func ClientRules(server netip.AddrPort, magic uint16) []string {
	rules := clientRules(server, magic)
	out := make([]string, 0, len(rules))
	for _, r := range rules {
		out = append(out, r.String())
	}
	return out
}

// rulesBackendEnabled 决定 Ensure*/Check* 是否真的操作防火墙。
//
// 为什么需要这个开关：本文件是平台中性的（`sing-box check` 要在所有平台
// 都能编译），但 iptables/nft 只在 Linux 上存在。Windows 用 WinDivert 的
// **扣留**语义天然屏蔽了内核对伪包的处理，完全不需要任何防火墙规则
// （详见 rules_windows.go 文件头）。
//
// 默认 true（Linux 行为）；rules_windows.go 在 init 里改成 false。
// 这样调用点不必按平台分叉，避免移植走样。
var rulesBackendEnabled = true

// runIPTables 执行一条 iptables/ip6tables 命令，返回是否成功
// （对应 Rust `iptables`）。
//
// 规则已存在时 `-A` 会报错，这里视为成功，保证幂等。
// 返回的 error 只表示「iptables 本身跑不起来」（可执行文件缺失、无权限
// 创建进程），规则不存在的退出码 1 不算错误——调用方要回落到下一层。
//
// 命令名由调用方给（“iptables” / “ip6tables”）：v6 不能把
// v4 规则喂给 ip6tables，两边是两套独立的表和链。
func runIPTables(bin string, args []string) (bool, error) {
	out, err := exec.Command(bin, args...).CombinedOutput()
	if err == nil {
		return true, nil
	}
	// 规则已存在 / 不存在：幂等路径，不算错误
	if strings.Contains(string(out), "already exists") {
		return true, nil
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		// iptables 跑起来了，只是判定为「不存在」或执行被内核拒绝：
		// 这是正常的幂等分支，交给调用方决定回落到哪一层。
		return false, nil
	}
	// 进程根本起不来（ENOENT / EACCES / 被 SELinux 拦）：
	// 必须冒泡，否则用户只能看到一句「写入规则失败」，看不出是「没装 iptables」。
	return false, err
}

// EnsureServer 幂等写入服务端规则（对应 Rust `ensure_server`）。
//
// **nft 优先**：本机有 nft 就用 nft 写全套规则（notrack + SYN 识别 +
// 动态集合 DROP），成功即返回，完全不碰 iptables。
// 只有 nft 不存在或写入失败时才回退到 iptables（老固件 fw3）。
//
// 为什么这个顺序很重要：OpenWrt 22.03+ 默认只装 `iptables-nft`，
// 而 nftables 没有 u32 扩展 —— 走 iptables 分支会直接失败，隧道起不来，
// 用户被迫去装三个包。改用 nft 之后这条路不再需要（DEVTIPS 165）。
func EnsureServer(port uint16, marks []uint16, isV6 bool) error {
	return EnsureServerFamilies(port, marks, !isV6, isV6)
}

// EnsureServerFamilies 幂等写入服务端规则，可同时覆盖 IPv4 与 IPv6 的
// iptables 回落。
//
// nft 脚本本身是双栈的（一个 inet 表同时写 v4/v6 规则），成功时只跑一遍；
// 只有 nft 不可用、回退到 iptables/ip6tables 时才需要按实际启用的地址族
// 分别写入。
func EnsureServerFamilies(port uint16, marks []uint16, wantV4, wantV6 bool) error {
	if !rulesBackendEnabled {
		return nil // Windows：WinDivert 已扣留伪包，内核看不到（见 rules_windows.go）
	}
	if ensureNftServer(port, marks) {
		return nil
	}
	var rules []rule
	if wantV4 {
		rules = append(rules, serverRules(port, marks, false)...)
	}
	if wantV6 {
		rules = append(rules, serverRules(port, marks, true)...)
	}
	if len(rules) == 0 {
		return nil
	}
	return ensureIPTables(rules, "服务端")
}

// EnsureClient 幂等写入客户端规则（对应 Rust `ensure_client`）。
//
// 与 EnsureServer 同样 nft 优先；客户端额外多一条「挡住内核为此伪连接
// 回的 RST」，因为 SYN-ACK 一到内核就找不到对应 socket。
//
// 参数是**服务端地址**而不是源端口：源端口允许动态分配，规则不能依赖它。
// sourcePort 只用于日志与集合键的说明（nft 读的是实际发出的包）。
func EnsureClient(server netip.AddrPort, sourcePort uint16, magic uint16) error {
	if !rulesBackendEnabled {
		return nil // Windows：同 EnsureServer
	}
	if ensureNftClient(server, sourcePort, magic) {
		return nil
	}
	return ensureIPTables(clientRules(server, magic), "客户端")
}

// ensureIPTables 逐条幂等写入规则（回退路径，nft 不可用时走这里）。
//
// why 只用于报错文案（"服务端"/"客户端"），让用户一眼知道是哪一端失败。
func ensureIPTables(rules []rule, why string) error {
	for _, r := range rules {
		ok, err := runIPTables(r.bin(), r.command("-C"))
		if err != nil {
			return iptablesUnavailable(why, err)
		}
		if ok {
			continue
		}
		ok, err = runIPTables(r.bin(), r.command("-A"))
		if err != nil {
			return iptablesUnavailable(why, err)
		}
		if !ok {
			return fmt.Errorf("flowtls: %s写入规则失败: %s", why, r.String())
		}
	}
	return nil
}

// iptablesUnavailable 把底层错误转成可执行的提示。
//
// 这条路径只在本机既没有可用的 nft、又执行不动 iptables 时走到 ——
// 典型原因是缺少 root/CAP_NET_ADMIN，或者固件真的一套防火墙工具都没装。
// 报错必须说清楚两件事：现在不通的原因，以及怎么修。
func iptablesUnavailable(why string, err error) error {
	return errors.New("flowtls: " + why +
		"缺少可用的防火墙后端（nft 与 iptables 都不可用）: " + err.Error() +
		"；需要 root/CAP_NET_ADMIN，或安装 nftables")
}

// ---- nftables ----

// notrackTable 是 FlowTLS 专用的 nft 表名。
//
// 用独立表而不是往 fw4 的表里插规则：fw4 每次 reload 都会重建自己的表，
// 插进去的规则会消失；独立表不受它管理，重启服务时我们自己重建。
const notrackTable = "flowtls"

// notrackChains 返回本端口对应的两条链名 + 动态集合名（IPv4）。
//
// 名字都带端口，多个 FlowTLS 实例（客户端 + 服务端在同一台机器上）
// 各自维护自己的链与集合，谁都不会清掉别人的规则。
//
// 集合名按**端口 + 地址族**区分：同一个 inet 表里 v4/v6 是两个不同
// 类型的集合（`ipv4_addr` vs `ipv6_addr`），不能共用一个。
func notrackChains(port uint16) (outChain, inChain, set string) {
	p := strconv.Itoa(int(port))
	return "out_" + p, "in_" + p, "ft_" + p
}

// notrackChains6 返回 IPv6 的动态集合名（链与 v4 共用）。
func notrackChains6(port uint16) string {
	return "ft6_" + strconv.Itoa(int(port))
}

// clientChains 返回客户端两条链名 + 动态集合名，按**服务端地址**命名。
//
// 为什么不按源端口命名：源端口现在允许自动分配（每次重连都可能不同），
// 按它命名会让链越积越多、也永远清不干净。
// 服务端地址在一台机器上是稳定的，不同服务端天然得到不同链名，互不干扰。
//
// 名字里用 IP 的字节十六进制 + 端口，保证是合法的 nft 标识符
// （不能直接塞点号，虽然 nft 允许但引号/转义容易出错）。
// IPv6 用 16 字节 → 32 个十六进制字符，仍在 NFT_NAME_MAXLEN（255）以内。
func clientChains(server netip.AddrPort) (outChain, inChain, set string) {
	addr := server.Addr().Unmap()
	var base string
	if addr.Is6() {
		a := addr.As16()
		base = fmt.Sprintf("6%x_%d", a, server.Port())
	} else {
		a := addr.As4()
		base = fmt.Sprintf("%x_%d", a, server.Port())
	}
	return "cout_" + base, "cin_" + base, "cft_" + base
}

// nftISNMatch 返回「TCP 序列号低 16 位 == 标记」的 nft 匹配片段。
//
// `@th,48,16` 读的是 TCP 头第 48 位起的 16 位 —— TCP 头布局：
//
//	偏移(位)  0..15   16..31   32..47     48..63
//	字段      源端口   目的端口  序列号高16  序列号低16
//
// **单位是 bit 不是 byte**。写成 `@th,32,16` 会读到序列号的**高** 16 位，
// 规则永不命中（实测：nft 还把它优化显示成 `tcp sequence 1694498816/16`，
// 那个数字是 0x65000000，一眼能看出错位）。
func nftISNMatch(mark uint16) string {
	return " @th,48,16 0x" + strconv.FormatUint(uint64(mark), 16)
}

// nftServerScript 生成服务端 nft 批处理脚本。
//
// 链（prerouting, priority raw —— 早于 conntrack，也早于内核 TCP 栈）：
//
//	# 1. 我们的纯 SYN：记下四元组，然后 DROP（内核看不见 → 不会抢答）
//	fib daddr type local tcp dport <port> tcp flags syn @th,48,16 <mark> \
//	    update @<set> { ip saddr . tcp sport } drop
//	# 2. 该流后续的数据包：按集合 DROP（否则内核逐包回 RST）
//	fib daddr type local tcp dport <port> ip saddr . tcp sport @<set> drop
//	# 3. 其它（真实浏览器）：notrack 交给内核 → 伪装站正常工作
//	fib daddr type local tcp dport <port> notrack
//
// 另有 output 侧的 `tcp sport <port> notrack`：服务端回的 SYN-ACK 与数据
// 走 raw socket，若被 fw4 判成 ct invalid 会 DROP（sendto 报 EPERM）。
//
// **入向规则限定 `fib daddr type local`**：服务端通常不转发，但一旦跑在
// 软路由上，prerouting 会同时看到「替 LAN 主机转发出去」的包。
// 伪包的目的地址永远是本机（客户端发往的就是这个监听端口），
// 所以限定 local 不削弱任何防护，却避免误伤转发流量。
//
// marks 是一组值（每个用户一个），每个标记各写一条「集合记账」规则，
// 全部写进同一个集合 —— 集合的键是四元组，与标记无关。
//
// 用 `add table` / `add chain` + `flush chain` 而不是 `delete table`：
// 前者在表已存在时幂等，后者在表不存在时会让整批 abort。
// 先 flush 再 add rule 保证重复执行不叠加重复规则。
func nftServerScript(port uint16, marks []uint16) string {
	outChain, inChain, set := notrackChains(port)
	set6 := notrackChains6(port)
	portStr := strconv.Itoa(int(port))
	inLocal := " fib daddr type local tcp dport " + portStr

	lines := []string{
		"add table inet " + notrackTable,
		// 动态集合：键是「客户端 IP . 客户端源端口」，条目带超时自动回收。
		//
		// 超时必须 ≥ 会话空闲回收时间（默认 120s）：QUIC 连接在低流量时
		// 可能几十秒没有数据包，集合提前过期会让内核重新看到数据包并回 RST。
		// 这里取 10 分钟。
		//
		// **超时是「多久没刷新」而不是「创建后多久」**：下面的记账规则（SYN）
		// 与查表规则（后续数据包）**都带 update**，所以只要这条流还在跑，
		// 条目就会被每个包推到 10 分钟之后。
		// 只在 SYN 上 update 是不够的 —— QUIC 长连接不会再有 SYN，条目必然在
		// 「建连 + 10 分钟」过期，然后伪包落到内核 TCP 栈、内核开始逐包回 RST，
		// 表现为隧道每 10 分钟断一次、重连后恢复正常（DEVTIPS 第 205 条）。
		// **绝不能 flush set**：运行期 AddPasswords/RemovePasswords（面板增删用户）
		// 与双栈同端口启动第二个 inbound 都会重跑 EnsureServer。一旦 flush set，
		// 当前所有在线客户端的四元组瞬间失去 DROP 保护，内核逐包回 RST，导致全服
		// 在线用户同时断线。条目自带 10 分钟无流量超时，死会话会自动回收。
		"add set inet " + notrackTable + " " + set +
			" { type ipv4_addr . inet_service; flags dynamic,timeout; timeout 10m; }",
		// IPv6 集合同端口共存，类型必须是 ipv6_addr。
		"add set inet " + notrackTable + " " + set6 +
			" { type ipv6_addr . inet_service; flags dynamic,timeout; timeout 10m; }",

		"add chain inet " + notrackTable + " " + outChain +
			" { type filter hook output priority raw; policy accept; }",
		"flush chain inet " + notrackTable + " " + outChain,
		// `tcp sport <port>` 在两族上都命中（不是 `ip` 限定），
		// 所以服务端的回包在 v4/v6 下都能被 notrack。
		"add rule inet " + notrackTable + " " + outChain +
			" tcp sport " + portStr + " notrack",

		"add chain inet " + notrackTable + " " + inChain +
			" { type filter hook prerouting priority raw; policy accept; }",
		"flush chain inet " + notrackTable + " " + inChain,
	}
	for _, m := range marks {
		if m == 0 {
			// 防御：标记为 0 时匹配片段是 `@th,48,16 0x0`，会命中所有
			// ISN 低 16 位为 0 的流量。Validate 已挡住，这里再兜一层。
			continue
		}
		// 两条记账规则：v4 与 v6 各一条。
		//
		// `meta nfproto` 不是多余的：`update @set { ip saddr ... }`
		// 在 v6 包上取不到 `ip saddr`，nft 会整条规则不命中，
		// 而显式声明 nfproto 能让内核把不相关的规则直接跳过（性能也更好）。
		lines = append(lines,
			"add rule inet "+notrackTable+" "+inChain+inLocal+
				" meta nfproto ipv4 tcp flags syn"+nftISNMatch(m)+
				" update @"+set+" { ip saddr . tcp sport } drop",
			"add rule inet "+notrackTable+" "+inChain+inLocal+
				" meta nfproto ipv6 tcp flags syn"+nftISNMatch(m)+
				" update @"+set6+" { ip6 saddr . tcp sport } drop",
		)
	}
	lines = append(lines,
		// 查表规则同时**刷新**条目：每次命中都把过期时间推到 10 分钟后。
		// 不带 update 时条目只在 SYN 时记账，长连接必然在 10 分钟后过期
		// （2026-11-28 真机：每条 QUIC 连接恰好活 10.7 分钟）。
		"add rule inet "+notrackTable+" "+inChain+inLocal+
			" ip saddr . tcp sport @"+set+
			" update @"+set+" { ip saddr . tcp sport } drop",
		"add rule inet "+notrackTable+" "+inChain+inLocal+
			" ip6 saddr . tcp sport @"+set6+
			" update @"+set6+" { ip6 saddr . tcp sport } drop",
		"add rule inet "+notrackTable+" "+inChain+inLocal+" notrack",
	)
	return strings.Join(append(lines, ""), "\n")
}

// nftClientScript 生成客户端 nft 批处理脚本，按服务端地址匹配。
//
//	链       规则                                                作用
//	output   daddr=<server> dport=<port> notrack                 伪包不进 conntrack
//	output   daddr=<server> dport=<port> rst drop                挡内核回的 RST
//	output   daddr=<server> dport=<port> syn @th,48,16 <mark> \
//	             update @<set> { ip daddr . tcp sport }           记下本次流的源端口
//	input    saddr=<server> sport=<port> ip saddr . tcp dport \
//	             @<set> update @<set> { ip saddr . tcp dport } drop  挡内核处理回程包，
//	                                                            同时刷新条目
//
// 入向规则用**集合**而不是 IP ID 标记，原因有二：
//  1. IP ID 会被中间设备随机化（服务端回包的 IP ID 同理），不可靠；
//  2. 集合的键含**本端源端口**，因此只影响我们自己那条流 ——
//     同一台机器上主动访问服务端伪装站的真实连接照常工作。
//
// **入向规则必须挂在 `input` 钩子，不能挂 `prerouting`**。
// 这一条是 2026-11-26 真机事故的结论：prerouting 阶段（raw 优先级，
// 早于 dstnat）看到的回程包目的地址都还是本机 WAN 地址，
// `fib daddr type local` 对「本机回程」和「转发的回程」同时成立，
// 一条都区分不出来（实测两条规则计数完全相同）。而 `input` 钩子只在
// 内核判定「这个包要交给本机」之后才执行，转发路径根本不会进它
// （实测 prerouting=2 / input=0）。少了这一条，路由器会把它替 LAN 客户端
// 转发回来的 SYN-ACK 一并 drop，表现为「LAN 客户端握手超时，两端日志都正常」。
//
// sourcePort 参数只用于注释与日志：记账规则读的是**实际发出的包**的
// `tcp sport`，所以源端口由内核动态分配时规则同样正确。
func nftClientScript(server netip.AddrPort, sourcePort, magic uint16) string {
	outChain, inChain, set := clientChains(server)
	// 地址族决定匹配表达式与集合类型：
	// `ip daddr` 在 v6 包上永不命中，反之亦然。
	addr := server.Addr().Unmap()
	isV6 := addr.Is6()
	ip := addr.String()
	portStr := strconv.Itoa(int(server.Port()))
	// addrKey 是集合键里的地址字段（`ip daddr` / `ip6 daddr`）。
	addrKey := "ip daddr"
	inAddrKey := "ip saddr"
	setType := "ipv4_addr"
	if isV6 {
		addrKey = "ip6 daddr"
		inAddrKey = "ip6 saddr"
		setType = "ipv6_addr"
	}
	dst := " " + addrKey + " " + ip + " tcp dport " + portStr
	inSrc := " " + inAddrKey + " " + ip + " tcp sport " + portStr
	_ = sourcePort

	lines := []string{
		"add table inet " + notrackTable,
		// **不能 flush set**：集合名按「服务端地址 + 端口」生成，同一台机器上
		// 所有去同一服务端的 FlowTLS 实例**共享**这一个集合。而 EnsureClient
		// 在每次重连（Dial）时都会执行，flush 一次就会清掉同机其它隧道的条目：
		// 它们的回程包立刻失去 input 侧 DROP 保护，内核开始逐包回 RST，
		// 中间设备看到 RST 就拆 NAT 映射——正是本文件的规则要防的那个故障。
		//
		// 不清也不会累积：集合条目带 10 分钟无流量超时（flags dynamic,timeout），
		// 死四元组会自动消失。
		"add set inet " + notrackTable + " " + set +
			" { type " + setType + " . inet_service; flags dynamic,timeout; timeout 10m; }",

		"add chain inet " + notrackTable + " " + outChain +
			" { type filter hook output priority raw; policy accept; }",
		"flush chain inet " + notrackTable + " " + outChain,
	}
	// 记账规则单独挂在按 (server, magic) 命名的出向链上：
	// 同机若配置了多条不同密码的 outbound 连同一台服务端，共用 outChain 会在
	// flush chain 时把其他密码的 SYN 记账规则清掉；按 magic 拆链后彼此互不覆盖，
	// 而与密码无关的 rst drop / notrack / input drop 仍共享 outChain / inChain / set。
	if magic != 0 {
		synChain := "csyn_" + strings.TrimPrefix(outChain, "cout_") + "_" + strconv.FormatUint(uint64(magic), 16)
		lines = append(lines,
			"add chain inet "+notrackTable+" "+synChain+
				" { type filter hook output priority raw; policy accept; }",
			"flush chain inet "+notrackTable+" "+synChain,
			"add rule inet "+notrackTable+" "+synChain+dst+
				" tcp flags syn"+nftISNMatch(magic)+
				" update @"+set+" { "+addrKey+" . tcp sport }",
		)
	}
	lines = append(lines,
		"add rule inet "+notrackTable+" "+outChain+dst+
			" tcp flags & rst == rst drop",
		// **out 链的 notrack 是按「目的地址 + 端口」无条件匹配的**，
		// 因此同机主动访问服务端伪装站的正常连接也会被 notrack。
		// 为什么不改成「只对集合里的源端口 notrack」：那样首次 SYN 必须
		// 先 notrack 才能避开 fw4 的 ct invalid 丢弃，而集合条目在极低
		// 流量下可能过期——一旦过期就变成 EPERM（sendto 被内核拒绝），
		// 属于「偶发、无日志、完全不通」的故障。取舍是：宁可让极少数
		// 目的恰为服务端伪装站的正常连接失去 conntrack（后果只是它不受
		// 状态防火墙跟踪，TCP 本身仍能工作），也不要让隧道有丢包风险。
		"add rule inet "+notrackTable+" "+outChain+dst+" notrack",

		"add chain inet "+notrackTable+" "+inChain+
			" { type filter hook input priority raw; policy accept; }",
		"flush chain inet "+notrackTable+" "+inChain,
		// 入向规则同时刷新条目。回程包是长连接最主要的流量来源
		// （服务端 → 客户端方向），只靠出向 SYN 记账的话，客户端这边
		// 同样会在「建连 + 10 分钟」丢掉保护，内核回 RST 打断隧道。
		"add rule inet "+notrackTable+" "+inChain+inSrc+
			" "+inAddrKey+" . tcp dport @"+set+
			" update @"+set+" { "+inAddrKey+" . tcp dport } drop",
	)
	return strings.Join(append(lines, ""), "\n")
}

// ClientNftRules 返回客户端实际写进 nft 的规则（供启动日志展示）。
func ClientNftRules(server netip.AddrPort, sourcePort, magic uint16) []string {
	if !nftAvailable() {
		return nil
	}
	return nftRuleLines(nftClientScript(server, sourcePort, magic))
}

// nftClientAddElementScript 生成把单个 (serverIP . sourcePort) 预插入动态集合的 nft 脚本。
//
// 用于 HandshakeNone 模式：客户端跳过三次握手不发 SYN，出向 SYN 记账规则
// 不会触发，提前把本条流的集合键写进去，入向回程包才能被 input 链 DROP。
func nftClientAddElementScript(server netip.AddrPort, sourcePort uint16) string {
	_, _, set := clientChains(server)
	addr := server.Addr().Unmap()
	return fmt.Sprintf("add element inet %s %s { %s . %d }\n",
		notrackTable, set, addr.String(), sourcePort)
}

// registerClientFlow 在 HandshakeNone 模式下把本条流的源端口预写入客户端 nft 动态集合。
func registerClientFlow(server netip.AddrPort, sourcePort uint16) bool {
	if !rulesBackendEnabled || sourcePort == 0 {
		return false
	}
	return runNftScript(nftClientAddElementScript(server, sourcePort))
}

// ensureNftClient 写入客户端 nft 规则，返回是否真的成功。
func ensureNftClient(server netip.AddrPort, sourcePort, magic uint16) bool {
	return runNftScript(nftClientScript(server, sourcePort, magic))
}

// nftRuleLines 从批处理脚本里挑出 add rule / add set 行并加 nft 前缀（日志用）。
func nftRuleLines(script string) []string {
	var out []string
	for _, ln := range strings.Split(script, "\n") {
		if strings.HasPrefix(ln, "add rule ") || strings.HasPrefix(ln, "add set ") {
			out = append(out, "nft "+ln)
		}
	}
	return out
}

// NftRules 返回服务端实际写进 nft 的规则（供启动日志展示）。
//
// 返回空切片表示本机没有 nft（老系统），此时走 iptables 分支。
func NftRules(port uint16, marks []uint16) []string {
	if !nftAvailable() {
		return nil
	}
	return nftRuleLines(nftServerScript(port, marks))
}

// nftPath 缓存 nft 可执行文件路径（空串表示没有）。
//
// 只查一次：EnsureClient/EnsureServer 在每次建连都会走到，
// 每次都 exec.LookPath 是没必要的系统调用开销。
var nftPath = func() string {
	p, err := exec.LookPath("nft")
	if err != nil {
		return ""
	}
	return p
}()

// nftAvailable 报告本机有没有 nft。
func nftAvailable() bool { return nftPath != "" }

// ensureNftServer 写入服务端 nft 规则，返回是否真的成功。
//
// **返回值必须被检查**：如果本机有 nft 但写入失败（缺 CAP_NET_ADMIN、
// 内核没编 nf_tables），不能假装成功 —— 调用方要回退到 iptables 或报错。
func ensureNftServer(port uint16, marks []uint16) bool {
	return runNftScript(nftServerScript(port, marks))
}

// runNftScript 执行一段 nft 批处理脚本，返回是否成功。
func runNftScript(script string) bool {
	if !rulesBackendEnabled || !nftAvailable() {
		return false
	}
	cmd := exec.Command(nftPath, "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return false
	}
	// nft 的语法错误只体现在 stderr，退出码可能是 0（批量输入时）
	return !strings.Contains(string(out), "Error:")
}

// chainHasRules 已删除。
//
// 它原本靠 `nft list chain` 的文本匹配判断「规则是否已就位」，但 nft 会在
// 80 列处折行（实测 `@th,48,16 0xf1\n07`），mark 匹配不可靠；
// 而漏判 mark 意味着「密码改了但规则不更新」，症状是隧道完全不通。
// 唯一安全的做法是每次启动/重连都整批重写（nft -f 是原子事务，无空窗），
// 所以调用方从未真正用它，本次直接删除。
//
// 服务端脚本已不需要它：EnsureServer 只在启动时跑，每次都重写即可。
// 客户端重写时**不清空动态集合**（见 nftClientScript 的注释）。

// checkNftServer 已删除，理由同上。
