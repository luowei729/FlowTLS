# AGENTS.md — FlowTLS 开发指南

- 请使用中文回复 思考也要显示中文 永远使用中文 命令要记得增加超时时限不然执行卡住浪费时间
- 首先阅读AGENTS.md 优先使用codegraph检索代码 确保阅读过项目根目录下的所有md文档
- 维护项目的所有md文档，有些文档内容可能过时要分辨，根目录下原则上只存放 AGENTS.md CHANGELOG.md DEPLOY_CREDENTIALS.md DEVTIPS.md PROJECT_PLAN.md 其他md文档存放在项目根目录下的docs文件夹下
- 要求代码里每步都要中文注释功能的实现和实现的原因，为后期排查问题和开发做好基础
- 按照项目代码功能结构,功能区域划分规则，进行开发修改，不要擅自改变代码架构和功能划分结构。
- 你先规划架构，不明白的细节可以先用调用选择提问模块我提问确认，再写代码，你开发阶段可以打开无头浏览器访问页面调试验证。
- 每次写代码前先给"改动前总结"，完成修改后先审查代码,然后给"改动后总结" 及时更新必要的记忆 
- 每次更改变动要按照格式中文写入项目对应根目录下的DEVTIPS.md CHANGELOG.md DEPLOY_CREDENTIALS.md PROJECT_PLAN.md 和其他所有md文档，记录写入北京时间和日期，方便后期再开发修改的时候快速定位问题
- ssh命令已经加入免密了，不需要输入密码，输入明文密码的命令会被拦截导致对话中断，如果发现没免密告诉用户添加命令要求添加
- 写完代码必须自己先审查一遍,排除bug
- 6./root/FlowTLS /root/v2board /root/V2bX /root/LkzBox /root/FlowTLS/passwall-flowtls-patchpackage 是一套依赖项目组 修改要做各个项目的匹配 

## 项目是什么

FlowTLS 是一个「外观是 TCP + TLS、内部是 QUIC 数据报」的代理。

它与 hysteria2 / anytls 同一形态：**sing-box 的一个独立协议库**。
发行版从本仓库构建，二进制名保持 `sing-box`，只靠版本号
`<上游版本>-rev.N` 与官方版区分。sing-box 源码和依赖由开发者手动从正式
Release 同步；确认后在 GitHub Actions 手动启动全架构构建，所有门禁通过才发布。

同端口（默认 8443）还需要一个真证书网站用于应对主动端口探测——
注意 Go 版里这是**独立进程**，不在 flowtls inbound 内（见「已知限制」）。
443 端口实测不可用：国内出口设备对 443 的伪造 TCP 检查更严，包发不出去。

**Rust 实现已冻结**：最早用 Rust 验证了协议（wire format v2），
现在源码只在 `legacy-rust` 分支，主分支只维护 Go。
为什么换、冻结在哪、怎么查历史 → [`docs/EVOLUTION.md`](docs/EVOLUTION.md)。

## 架构

```
sing-box 入口（socks / mixed / tun / ...，全部由 sing-box 提供）
        │
        ▼
sing-box 路由（route.rules / DNS / rule_set）
        │
        ▼
protocol/flowtls 适配层（adapter.Outbound / adapter.Inbound）
        │
        ▼
flowtls/tsubasa（rev.29 起取代 quic-go：单连接多流 + Stripe RLNC FEC + OWD 拥塞控制）
        │  内层数据报（TCP 走有序可靠流，UDP 走专用控制流 DATAGRAM + 尾部 FEC）
        ▼
flowtls 传输层
  - 伪 TLS 记录外观：17 03 03 len + nonce + AES-128-GCM(QUIC)
    （wire format v3；v2 是 ChaCha20-Poly1305，在 ARM 上慢 5.2 倍而废弃）
  - 标准三次握手：SYN → SYN-ACK → ACK，之后才发数据
    （严格 NAT 会丢弃握手完成前的数据包；零等待版本已废弃）
  - AEAD 密钥 = HKDF-SHA256(password)，解密成功即鉴权
  - 伪包识别特征 = **TCP ISN 低 16 位标记**（rev.17 起，不再用 IP ID）
    SYN 的序列号低 16 位 == mark 且无载荷；mark 由
    `HKDF-SHA256(password, "flowtls isn mark v1")` **派生**（见
    `flowtls/mark.go`），两端自动一致、部署间自动不同。
    每条凭据各派生一个，全部纳入识别范围。
    **为什么不用 IP ID（早期做法，已废弃）**：IP ID 会被中间设备
    随机化（RFC 6528 的防侧信道要求），一旦被改写服务端就认不出伪包，
    且两端日志毫无线索。TCP 序列号没有任何设备会改写（改了 TCP 就废了）。
    2026-11-28 实测：`hk1→tk3` 路径同时改写 IP ID 与 ISN（源端口保留、
    ISN 全变、MSS 被钳制），这种路径上伪 TCP 根本无法工作；
    而 `家宽→tk3`、`hk1→sg1` 两条路径 ISN 完好，隧道正常。
    **数据包不靠标记**：ISN 标记只在 SYN 上一个包；同一条流的后续包靠
    nft **动态集合**（键 `ip saddr . tcp sport`，超时10m）匹配 DROP。
    真实浏览器（同端口的伪装站）不命中任何标记规则，落到 `notrack` 兜底。
    **凭据三选一**：`password`（单密码）与 `passwords`（多密码数组）
    **不能同时配置**，同填会直接报错；`users` 是已废弃的旧写法
    （等价于 `passwords`，`name` 被忽略，删字段会让旧配置以
    unknown field 起不来，所以保留）。
    一条密码**支持任意多个客户端共用**，所以「多设备共用一个默认密码」
    只需要一条 `password`；把它复制成多行会被直接拒绝——
    重复密码派生出同一个 authID，静默去重会让日志里的凭据数少于配置项
    （`DEVTIPS.md` 第 149、166 条）。
    **不要加回用户名字段**：服务端只有「凭据」没有「用户」，
    日志里的 `uXXXXXXXX` 由 authID 派生，共用密码的设备天然不可区分。
    **客户端入向 nft 规则必须挂 `input` 钩子，不能挂 `prerouting`**：
    prerouting 是「所有进机包」的入口，路由器上它也管转发；而客户端做 NAT 后，
    转发给 LAN 主机的回程包在 prerouting 阶段（早于 dstnat）目的地址仍是本机
    WAN 地址，所以 `fib daddr type local` **区分不出来**（实测计数相同）。
    入向 drop 挂 input 钩子则天然排除转发流量（实测 prerouting=2/input=0）。
    漏了这条，路由器会把它替 LAN 客户端转发回来的 SYN-ACK 一并 drop
    （服务端 SYN-ACK 的 IP ID 就是 mark，同密码即同 mark），现象是
    「LAN 客户端握手超时，而两端日志都正常」（`DEVTIPS.md` 第 167 条）。
    **服务端侧相反**：它不做 NAT，`fib daddr type local` 有效且必须保留。
    **不要改回「配置里手填一个固定值」**：那会重新引入公开指纹。
    **不要改成 wscale 判断**：v1 曾用 `wscale=12`，但 wscale 必须做得和真实
    Linux 一样（9~10）才不像伪造，一旦改成真实的就失去了识别能力。
        │  原始 IPv4 报文
        ▼
================ TCP 8443 ================
        │  原始 IPv4 报文
        ▼
flowtls 传输层（服务端，AEAD 验签失败静默丢弃）
        │
        ▼
flowtls/quic → 流 / DATAGRAM 交回 router → 出站

同端口的真证书网站（可选，masquerade）：
  内核 TCP listener 绑同一个端口，靠 raw/PREROUTING 那条 DROP 规则分流——
  带标记的伪造包被 DROP 后内核看不到，AF_PACKET 在 netfilter 之前照旧收包；
  其余包（真实浏览器）落到内核 TCP，由伪装站回应。
```

## 目录结构

```
flowtls/                    独立 Go 模块 github.com/luowei729/flowtls
  packet.go                 IP/TCP 头构造解析、校验和、TS/wscale 选项
  codec.go                  wire format v2：伪 TLS 记录 + AEAD + 多用户 authID
  addr.go                   地址帧编解码（流首帧 / DATAGRAM 内嵌）
  udp.go                    UDP 会话帧编解码
  socket_linux.go           AF_PACKET 收包 / IPPROTO_RAW 发包 / 默认路由与 ARP
  socket_windows.go         WinDivert 收发包（扣留语义，见 DEVTIPS 133）
  socket_common.go          平台共用的常量/类型（maxSendBatch、socketRole）
  socket_stub.go            其余平台空实现（只保证能交叉编译，运行必失败）
  windivert_filter.go       WinDivert 过滤器 VM 编码 + 批量拼接（无 build tag，可单测）
  windivert_filter_test.go  9 个字节级单测（在 Linux 上就能跑）
  windivert_windows.go      驱动句柄 / IOCTL / 驱动安装
  windivert_assets/         随二进制内嵌的 WinDivert 驱动（LGPLv3）
  rules_windows.go          Windows 不需要 iptables（扣留语义的副产品，仅指伪包分流）
  firewall_windows.go       ← 自动放行入站代理端口（netsh，域/专用/公用全覆盖）
  session.go                单条会话，net.PacketConn 语义
  listener.go               服务端：共享 raw socket + 单收包协程 + 四元组分发
  rules.go                  iptables 规则构造（u32 匹配 IP ID 标记）+ auto/none
  rules_linux.go            Linux 上执行 iptables / 非 Linux 为 rules_stub.go
  tsubasa/wire.go           轻量路径计量与 Report 反馈帧（0-RTT、无二次加密）
  tsubasa/conn.go           多路复用 Conn / StreamConn / UDP 控制流路由
  tsubasa/client.go         tsubasa 客户端
  tsubasa/server.go         tsubasa 服务端
  tsubasa/udp.go            客户端 UDP PacketConn（复用 flowtls/udp.go 帧）
  tsubasa/internal/         迁入的 tsubasa 核心（stream / cc / fec）
  cmd/ftdial/               联调：TCP（-streams N）
  cmd/ftudp/                联调：UDP（-sessions N -rounds N）
  cmd/ftserver/             联调：服务端
  testdata/                 wire format v2 冻结向量（兼容性基线，勿删）

sing-box/                   git subtree，上游源码 + 最小补丁
  protocol/flowtls/         outbound.go / inbound.go / masquerade.go（适配层）
  option/flowtls.go         配置结构
  constant/flowtls.go       类型常量与错误
  include/flowtls.go        编译期开关（with_flowtls tag）+ stub
  include/registry.go       ← 补丁（4 行）
  constant/proxy.go         ← 补丁（3 行）

docs/
  DESIGN.md                 wire format 权威文档
  EVOLUTION.md              Rust → Go 演进与冻结点
  MIGRATION.md              Rust YAML → sing-box JSON 字段对照
  SINGBOX_INTEGRATION.md    接入 sing-box 的工程细节
  interop_check.sh          冻结向量门禁（无需 root / 无需 Rust）
  e2e_matrix.sh             真链路矩阵（需要 root）
  test_udp.py               SOCKS5 UDP 端到端测试
  bench.sh                  延迟分层体检

web/index.html              伪装网站页面素材
Makefile + VERSION          rev 发行版构建（版本号唯一真源）
```

## 开发命令

```bash
export PATH=/usr/local/go/bin:$PATH GOPATH=/root/go GOTOOLCHAIN=local

# 全量构建（唯一发行入口）
make build
make verify                       # 验收：版本号带 rev、tags 带 with_flowtls、全平台编译、泄露检查
make platforms                    # 8 个 GOOS/GOARCH 组合的编译门禁（几秒，无需特权）

# Go 模块单测
cd flowtls && go test -race ./...

# 冻结向量门禁（不需要 root / 不需要 Rust）
bash docs/interop_check.sh

# 泄露检查（不需要 root；确认真实 IP/域名/凭据没进仓库）
bash docs/leak_check.sh

# 真链路矩阵（需要 root；未设 RUST_FLOWTLS 时只跑 Go↔Go）
bash docs/e2e_matrix.sh
RUST_FLOWTLS=/tmp/flowtls-rust/target/debug/flowtls bash docs/e2e_matrix.sh

# 配置校验（不需要 root，这是硬要求）
./dist/sing-box-1.14.4-rev.1-linux-amd64 check -c client.json
```

## 部署命令

```bash
sudo ./dist/sing-box-1.14.4-rev.1-linux-amd64 run -c server.json   # 服务端
sudo ./dist/sing-box-1.14.4-rev.1-linux-amd64 run -c client.json   # 客户端
```

配置示例见 `deploy.example/`，字段说明见 `docs/MIGRATION.md`。

## 必须遵守的约束

1. **wire format 不许悄悄改**。改动必须同时更新 `flowtls/testdata/` 里的冻结向量
   与 `docs/DESIGN.md`，并在 `CHANGELOG.md` 记为破坏性变更。
2. **raw socket 只能在 `Start(StartStateStart)` 里申请**。
   `sing-box check` 会完整走一遍构造再关闭，构造函数里开 raw socket
   会让纯语法检查也要求 root。
3. **服务端只有 `Listener` 能收包**。`Session` 在服务端绝不能启动自己的
   `recvLoop`（会抢同一个 socket 的包），详见 `DEVTIPS.md` 第 69 条。
4. **纯 SYN 判断要优先于「已有会话」**。客户端源端口固定，重启后四元组完全相同，
   否则新 SYN 会被旧会话当乱序包吞掉（`DEVTIPS.md` 第 70 条）。
5. 代码每步写中文注释，说明「做什么」和「为什么」。
6. 改动前输出「改动前总结」，改动后输出「改动后总结」。
7. 每次改动按北京时间更新 `CHANGELOG.md`、`DEVTIPS.md`、`PROJECT_PLAN.md`。
8. 根目录只放 `AGENTS.md` / `CHANGELOG.md` / `DEPLOY_CREDENTIALS.md` /
   `DEVTIPS.md` / `PROJECT_PLAN.md` / `README.md` / `Makefile` / `VERSION`，
   其他文档放 `docs/`。
9. 依赖版本必须与 sing-box 完全一致（`github.com/sagernet/quic-go`、
   `github.com/sagernet/sing` 的 pseudoversion 要逐字节对齐），
   否则 `M.Socksaddr` 这类类型会不兼容。
10. **不要引入 `golang.org/x/sys`**：它缺 `Sendmmsg` / `IfNametoindex`，
    且 go directive 会强制升到 1.26。用标准库 `syscall` + `net.InterfaceByName`。
11. 不要为了省事删除已有功能或绕过 iptables 分支。
12. **u32 的右值必须带 `0x` 前缀**（`...=0xf1004000`）：内核用
    `simple_strtoul(base=0)` 解析，不带前缀会失败返回 0，规则永不命中，
    而 `iptables -C` 依然报告规则存在（`DEVTIPS.md` 第 74 条）。
13. **iptables 规则刻意不自动删除**。重启期间规则必须继续生效，
    否则内核会回 RST 打断重建中的隧道。`mode` 只有 `auto` / `none`
    两个合法值（与 Rust 一致），没有 `print`。
14. **服务端分流必须按 TCP ISN 低 16 位判断**（rev.17 起，不再用 IP ID），
    且**纯 SYN 判断要优先于「已有会话」**。ISN 标记用满 16 位（不做
    归一化），数据包的归属靠 nft 动态集合而不是标记。
15. **收包缓冲必须 ≥ 256KB**：网卡 GRO 会把多个 TCP 段合并成超过 64KB 的
    skb，缓冲不足时 `recvmmsg` **静默截断**（QUIC 的 `lost=` 恒为 0，
    只表现为握手慢、RTT 虚高）。同时必须保留 `MSG_TRUNC` 检测
    （`DEVTIPS.md` 第 98 条）。
16. **AF_PACKET 发送 fd 必须是阻塞的**（配 `SO_SNDTIMEO` 兜底）。
    非阻塞 fd + `EAGAIN` 静默丢弃会让握手包随机丢失，
    而伪 TCP 层没有重传（`DEVTIPS.md` 第 98 条）。
17. **`handleIncoming` 必须忽略 RST**：本协议从不发 RST，
    收到 RST 只可能来自对端内核。把它当「对端存活」会让死连接被长期复用
    （`DEVTIPS.md` 第 98 条）。
18. **真实 IP、域名、凭据一律不许写进仓库**。文档、测试、注释统一用
    `203.0.113.x` / `198.51.100.x` / `192.0.2.x`（RFC 5737 文档段）和
    `example.com`；真实值只放在被忽略的 `deploy/` 与 `DEPLOY_CREDENTIALS.md`。
    FakeTCP 的抗探测能力全靠「IP + SNI + password 都不公开」，三者同时
    泄露等于把部署指纹交出去（ISN 标记由 password 派生，所以它跟着
    password 一起安全或一起泄露）。`docs/leak_check.sh` 用白名单扫描被跟踪文件，
    `make verify` 与 CI 每次都会跑（`DEVTIPS.md` 第 119 条）。
    **测量/运维脚本连接哪台机器必须从环境变量取**（如 `FLOWTLS_SERVER`），
    不许写死地址或 `ssh -J 跳板`（`DEVTIPS.md` 第 131 条）。
19. **平台相关文件分三类**：`.go` 平台中性（能编译到所有平台）/
    `_linux.go`、`_windows.go` 真实实现 / `socket_stub.go` 空实现。
    空实现的**字段与方法集合必须与真实实现对齐**——上层按字段读
    `s.raw.localIP`，stub 里只有 `LocalIP()` 方法就会让 macOS 编译不过。
    这类错不会在 Linux 上暴露，所以 `make platforms` 是 `make verify` 的一部分
    （`DEVTIPS.md` 第 135 条）。
20. **本地客户端入口必须 `listen: "0.0.0.0"`**，不能写 `127.0.0.1`。
    这是部署要求，不是偏好：写回环时只有本机能连，局域网设备、Docker 容器、
    WSL、另一台虚机、手机热点共享全部连不上，而现象只是「连接被拒」，
    `sing-box check` 不会报任何问题。
    代价是入口对整个局域网可达，所以 `users` 里的口令**必须改掉默认值**；
    要限制暴露面就用防火墙限网段，不要把口令当唯一防线
    （`DEVTIPS.md` 第 128 条）。
21. **防火墙规则必须优先用 nft，iptables 只是回落**。
    OpenWrt 22.03+ 是 fw4/nftables，`xtables-legacy` 的表**不在 hook 链上**：
    规则写成功、`iptables-save` 能看到，但一个包都不会经过它。
    后果是 `sendmmsg: operation not permitted`——看起来像权限问题，
    实际是 fw4 的 `ct state invalid ... drop` 把伪包丢了，netfilter 的
    DROP 翻译成 `-EPERM`。**看到 EPERM 先查 `nft list ruleset`，
    不要查权限**（`DEVTIPS.md` 第 145 条）。
    `notrack` 同时是**抗劫持**的硬保证：其它代理的劫持都写在 nat 钩子，
    而 `nf_nat_inet_fn()` 在没有 conntrack 条目时直接 `NF_ACCEPT`。
22. **PassWall 补丁包只许「薄注入」**（`passwall-flowtls-patchpackage/`）：
    逻辑全部住在本包自己的三个 `flowtls_*.lua` 里，PassWall 源码中
    只留带 `FLOWTLS-PATCH` 标记的 5 行调用；注入必须 `awk` 生成 + `cmp` 比较，
    内容没变时**不写盘**（cron 每 5 分钟跑一次，写盘会磨损 flash）；
    `uninstall` 后三个文件必须与官方包**逐字节一致**；
    锚点找不到时**明确报错并跳过**，绝不写坏文件。
    三个已知的 PassWall 内部约束（改之前必读）：
    版本号比较的 `"[^v]+"` 会在字母 v 处截断，所以本机版本与元数据
    `tag_name` 两端都不能带 v；共享字段（`address` / `port` /
    `domain_resolver` / `domain_strategy`）的 `depends` 是逐协议登记的，
    新协议必须手动补；注入文件必须 `loadfile` + `setfenv(getfenv(1))`
    加载，`dofile` 看不到 CBI 注入的 `translate` / `Value`
    （`DEVTIPS.md` 第 146~148 条）。

## 已知限制

- **FakeTCP 支持 IPv4 与 IPv6，监听地址语义对齐 anytls/sing-box 的 ListenIP**：
  `0.0.0.0` 只服务 IPv4（sing-box 会转成 tcp4）；`::` 由库内部同时建立
  IPv4 + IPv6 两条 raw 通道（Go 的 `[::]` 双栈监听行为）；具体地址只服务对应
  地址族。IPv6 发送恒走 `AF_INET6 + IPPROTO_RAW`
  （不做 NDP 邻居发现），因此吞吐低于 IPv4 的 AF_PACKET 路径；
  带扩展头的 IPv6 报文一律不解析（本协议从不发送扩展头）。
  分流机制不变：ISN 标记在 TCP 头里，与 IP 版本无关。
- **内层 QUIC 载荷 MTU 统一为 1200（IPv4/IPv6 共用），不要改回 1332**：
  伪 TCP 层没有 PMTUD、也不处理 ICMPv6 Packet Too Big。IPv6 路径实测 MTU
  常见 1400~1436，1332 载荷加外层 33B + IPv6 头 40B + TCP 头 32B = 1454B
  会被路径静默丢弃，现象是「IPv4 通、IPv6 一直 QUIC 握手超时」；IPv4 也有
  PPPoE/隧道/移动网络低于 1500 的路径。1200 是 RFC 9000 最小初始包长，
  IPv4/IPv6 总包分别 1285/1305。SYN/SYN-ACK 的 MSS 按地址族取（v4 1460 /
  v6 1440，见 `SynOptionsFor`）。详见 `DEVTIPS.md` 第 187 条。
- **平台支持**：Linux 是唯一「完整验证」的目标；Windows 走 WinDivert 驱动，
  **代码从未在真机上跑过**——只有交叉编译和过滤器编码的字节级单测通过。
  首次部署必须按 `PROJECT_PLAN.md` §W9 的手工清单验证（管理员权限、
  `sc query WinDivert`、curl 过 1080、伪装站可达）。风险：杀软拦驱动（高）、
  必须管理员（中）、性能预期低于 Linux（中）、仅 amd64/386（无 arm64 驱动）。
  macOS/FreeBSD 只能编译不能运行。**WSL2 仍是更省事的 Windows 方案**。
- **UDP 不走重传也不分片**：QUIC DATAGRAM 语义，队列满/超 MTU 即丢（对齐 hysteria2）；
  单包上限约 1200 字节，更大的 UDP 报文直接丢弃。
- 需要 root 或 CAP_NET_RAW。
- **NAT 云主机可用**（Oracle Cloud 已验证）：网卡只有内网地址时，
  包里必须填**内网地址**，让网关做 1:1 SNAT。填公网地址会被网关
  反欺骗**静默丢弃**（服务端抓包看得到 SYN-ACK 发出，客户端一个包都收不到）。
  **本移植不做自动纠正**（Rust 也不做），`local_ip` 写错就是连不上。
- **443 端口不可用**：国内出口设备对 443 的伪造 TCP 检查更严，建议用 8443/9443。
- **单流窗口受 quic-go 组装器约束**：高丢包时窗口过大会积累大量乱序空洞，
  因此用自适应窗口规避。
- **伪装网站必须用真证书**：不开 `masquerade` 时 inbound 只做隧道，
  需另起进程监听同端口；开了则由 inbound 自己 bind（唯一会 bind 内核 TCP 的地方）。
  自签证书等于自报家门，两种方式都不行。
- **iptables 规则不会自动删除**：`auto` 幂等写入但不清理，
  升级/卸载后按启动日志里打印的命令手工清。
- 内层 QUIC 证书是运行时自签，安全由外层 AEAD 保证。
- **发送路径固定是 IPPROTO_RAW**（保留 Rust 的 ARP 解析缺陷，见
  `PROJECT_PLAN.md` §7）。单次 `sendto` 在 Oracle ARM 实测 34µs，
  因此发送必须走 sendmmsg 批量（`Session.txLoop`，一次最多 32 个）。
- **真链路没有稳定的 2 倍差距**。早先的「6~7 vs 15~16」是非同时刻测量
  （2026-11-14 16:35）。17:04 曾在 `cappedBbr` 加过「一个 RTT 突发一窗」的
  发送等待，18:30 已删除：它会把 ACK 一起挡住，且不是 RTT 偏高的原因。
  真正的原因是延迟确认只在下一个包到达时才发（19:05 修）。
  19:10 同窗口对照：首字节 Go p50 77ms、Rust 98ms；下载 Go 8.5 MB/s、
  Rust 6.7 MB/s；上传两边都约 5.8 MB/s。
