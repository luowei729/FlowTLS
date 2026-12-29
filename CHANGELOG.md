# CHANGELOG

## 2026-12-29 13:45 (北京时间) — 1.14.4-rev.54

### 新增 KWall 补丁包 (`kwall-flowtls`) 自动随 Release 发布，修复 KWall 组件更新识别与 Hy1 丢密码

- **新增 [`kwall-flowtls-patchpackage/`](file:///root/FlowTLS/kwall-flowtls-patchpackage/)** 并接入 [`.github/workflows/build.yml`](file:///root/FlowTLS/.github/workflows/build.yml) 随正式 Release 一并产出 `kwall-flowtls_<ver>_all.ipk`；
- **修复 KWall「组件更新」检查不到 FlowTLS 核心**（`flowtls_com.lua`）：
  - 关闭 KWall 原生 `pkg_manager = true`（改走 GitHub Release 元数据下载 `tar.gz`）；
  - `cmd_version` 保留完整 `Tags` 输出供 `get_singbox_tags()` 解析，未含 `with_flowtls` 时首行返回 `0.0.0-upstream` 确保 `has_update = true` 立即检测到 FlowTLS 核心；
- **修复 KWall Hysteria v1 (`hy1`) 节点报「TLS 握手失败」**（`flowtls_clash.lua`）：兼容回填 `auth-str / auth_str / auth / password` 并支持 Clash YAML `type: flowtls`；
- **联动 `/root/v2board/app/Protocols/ClashMeta.php`**：新增 `buildFlowtls()` 输出 `type: flowtls` 节点供 KWall / Clash 订阅消费。

## 2026-12-29 13:36 (北京时间) — 新增 KWall 薄注入补丁包 (`kwall-flowtls-patchpackage`) 并修复 KWall Hysteria v1 丢密码

- **新增 [`kwall-flowtls-patchpackage/`](file:///root/FlowTLS/kwall-flowtls-patchpackage/)**：
  - 遵循「薄注入」约束，在 KWall 的 5 个上游文件（`com.lua`、`util_sing-box.lua`、`1_sing-box.lua`、`subscribe.lua`、`clash_subconverter.lua`）仅保留带 `FLOWTLS-PATCH` 标记的委托调用，全部逻辑收口于 `/usr/lib/lua/luci/kwall/flowtls_*.lua`；
  - `kwall-flowtls` 支持 `apply / verify / uninstall / status`（`awk` + `cmp` 零无谓写盘、每 5 分钟 cron 与 WAN `ifup` 自愈，`uninstall` 经 `sha256sum` 实测 5 个原始文件逐字节 100% 还原）；
  - `scripts/pack.sh` 采用 OpenWrt 22.03+ / Kwrt 标准 `tar.gz` 格式打包架构无关单包 `kwall-flowtls_<ver>_all.ipk`；
- **修复 KWall Hysteria v1 (`hy1`) 节点测试报「TLS 握手失败」**（`flowtls_clash.lua`）：
  - 根因：KWall 原生 `clash_subconverter.lua` 的 `encode_hysteria` 只认 `node["auth-str"]`（连字符），忽略 `v2board` 等面板下发的 `node["auth_str"]`（下划线），导致所有 `hy1` 节点入库时 `hysteria_auth_password` 为空而被服务端拒绝握手；
  - 修复：`flowtls_clash.lua` 统一兼容回填 `auth-str / auth_str / auth / password` 并同时支持 Clash YAML `type: flowtls` 转换；在 `Kwrt 25.12.7` 实机 `opkg install` + 刷新订阅后，`hy1` 节点 `test.sh url_test_node` 全部实测返回 `HTTP 204`（43ms~156ms）。

## 2026-12-28 09:24 (北京时间) — 多项目联动：LkzBox v2.2.24 全平台深度审查与稳定性修复

- **联动 `/root/LkzBox`（v2.2.24）**：完成全平台核心与 UI 深度排查，修复 Windows 孤儿进程清理/系统代理超时/HTTP 入站解耦/配置重载丢单/存储写队列竞态、Android VPN 启停串行化与后台重开状态同步、主页弹窗测速实时刷新、日志满 500 条自动跟随及弹窗控制器内存释放等 12 项隐藏 Bug，Go `-race`、`flutter analyze`（0 issues）、`flutter test`（10/10）全绿通过。

## 2026-12-27 12:55 (北京时间) — 多项目联动：LkzBox 全平台客户端与 v2board UA 匹配

- **联动 `/root/LkzBox`（v2.0.0）**：基于本仓库 `sing-box 1.14.4-rev.53` 重构为 Flutter + Go (`core-go`) 全平台客户端（Windows / macOS / Linux / Android / Android TV / HarmonyOS 7），统一注册 `with_flowtls`（三模 `tcptls`/`h3`/`udp`）与 `hysteria` (Hy1)，对接 `luowei729/LkzBox` 自动更新；
- **联动 `/root/v2board`**（`app/Http/Controllers/V1/Client/ClientController.php`）：新增 `lkzbox` UA 识别（直出新版 `Singbox` 订阅，含 `flowtls` 三模与 `hysteria` Hy1），并修复 `sing-box` 版本比较逻辑为 `version_compare`。

## 2026-12-27 12:20 (北京时间) — 1.14.4-rev.53

### 新特性：`h3` / `udp` 完整支持全平台 TUN VPN 防回环 + `detour` 链式代理 + 新增 macOS/FreeBSD 官方预编译发布

- **[flowtls/config.go](file:///root/FlowTLS/flowtls/config.go)**、[flowtls/session.go](file:///root/FlowTLS/flowtls/session.go)、[flowtls/h3.go](file:///root/FlowTLS/flowtls/h3.go)：
  - `ClientConfig` 新增可选 `ListenUDP` 回调，允许上层注入自定义 UDP `net.PacketConn`；
  - `Session` 新增 `h3Connected`（区分已 `DialUDP` 连接态与 `ListenPacket` 未连接态）与 `h3PktConn`（兼容 `detour` 链式代理封装），直连 TUN 场景下底层 `*net.UDPConn` 依然 100% 享受 8MB 缓冲 + Linux `UDP_SEGMENT` GSO + `recvmmsg` 满速路径，`Close()` 同步释放零泄漏；
- **[sing-box/protocol/flowtls/outbound.go](file:///root/FlowTLS/sing-box/protocol/flowtls/outbound.go)**：
  - `NewOutbound` 接入 `dialer.NewWithOptions`，并在 `h3` / `udp` 拨号时注入 `o.dialer.ListenPacket`：自动支持 Linux `SO_BINDTODEVICE`/`routing_mark`、macOS/iOS `IP_BOUND_IF`、Windows `IP_UNICAST_IF`、Android `protect(fd)` 等全平台 TUN VPN 防回环机制以及 `detour` 链式代理；
- **[flowtls/h3_test.go](file:///root/FlowTLS/flowtls/h3_test.go)**：新增 `TestH3AndUDPWithCustomListenUDP` 回归验证自定义未连接 `PacketConn` 下的双向批量收发；
- **[.github/workflows/build.yml](file:///root/FlowTLS/.github/workflows/build.yml)**：全平台发布矩阵新增 **`darwin/arm64`**（Apple Silicon macOS）、**`darwin/amd64`**（Intel macOS）与 **`freebsd/amd64`** 预编译产物。

## 2026-12-27 08:56 (北京时间) — 1.14.4-rev.52

### 紧急修复：`h3` / `udp` 客户端上传批量发送（UDP GSO）报错 `invalid AddrPort` 导致上传卡死

- **[flowtls/h3_linux.go](file:///root/FlowTLS/flowtls/h3_linux.go)**：
  - 修复 `sendUDPGSOChunk` 在已 `DialUDP` 连接态 socket（`connected=true`，客户端上行路径）下向 `WriteMsgUDPAddrPort` 传空 `netip.AddrPort{}` 触发 Go 标准库报 `address invalid IP: non-IPv4 address` 的 bug，改为 `connected=true` 时调用 `conn.WriteMsgUDP(buf, oob, nil)`；
  - 将 `syscall.EMSGSIZE` 纳入 `isGSOUnsupportedErr` 自动降级回 `sendmmsg` 的兜底列表，防止 PPPoE/小 MTU 网卡下 GSO 报错导致丢包。
- **[flowtls/h3_test.go](file:///root/FlowTLS/flowtls/h3_test.go)**：在 `TestH3AndUDPBatchedTransfer` 补齐客户端 → 服务端 64 包等长批量上传回归测试（覆盖 `connected=true` 的 `WriteMsgUDP` + `UDP_SEGMENT` 路径）。

## 2026-12-27 08:18 (北京时间) — 1.14.4-rev.51

### 修复：`AF_PACKET` `PACKET_VNET_HDR` 改用 `SOCK_RAW` + 14 字节以太网头，使 `tcptls` `+tso` 在 Linux 内核真正生效

- **[flowtls/socket_linux.go](file:///root/FlowTLS/flowtls/socket_linux.go)**：
  - Linux 内核 `packet_setsockopt(PACKET_VNET_HDR)` 仅支持 `SOCK_RAW`（`SOCK_DGRAM` 返回 `EINVAL`）；将 `openAFPacketGSOFD` 改为 `AF_PACKET/SOCK_RAW` 并在 `virtio_net_hdr` 后补齐 14 字节以太网头（`nextHopMAC + srcMAC + 0x0800`，`HdrLen += 14`，`CsumStart = 34`）；
- **[flowtls/socket_gso_linux_test.go](file:///root/FlowTLS/flowtls/socket_gso_linux_test.go)**：新增真内核单测 `TestOpenAFPacketGSOFD` 断言 `SOCK_RAW + PACKET_VNET_HDR` 开启成功。

## 2026-12-27 08:15 (北京时间) — 1.14.4-rev.50

### 修复：`AF_PACKET` `PACKET_VNET_HDR` 开启顺序修复，使 `tcptls` TCPv4 GSO/TSO (`+tso`) 真正生效

- **[flowtls/socket_linux.go](file:///root/FlowTLS/flowtls/socket_linux.go)**：
  - 修复 `openAFPacketGSOFD` 初始化顺序：创建 `AF_PACKET/SOCK_DGRAM` 时 `protocol` 先传 `0`，在 `Bind()` 之前调用 `setsockopt(SOL_PACKET, PACKET_VNET_HDR, 1)`，随后再 `Bind(ifindex, ETH_P_IP)`，消除此前 `Bind` 后 `po->running=1` 返回 `EBUSY` 导致 `+tso` 未启用的问题，并补充失败时的 Warn 日志。

## 2026-12-27 08:08 (北京时间) — 1.14.4-rev.49

### 性能突破：`tcptls` (FakeTCP) 补齐三重 Linux 内核加速（`PACKET_VNET_HDR` TCPv4 GSO/TSO + `PACKET_IGNORE_OUTGOING` + 强制 8MB 缓冲）

- **[flowtls/socket_linux.go](file:///root/FlowTLS/flowtls/socket_linux.go)**：
  - **FakeTCP TCPv4 GSO/TSO**：IPv4 `AF_PACKET` 路径额外开启专用 `PACKET_VNET_HDR` 发送 fd（`gsoFD`，独立于原有 `sendFD`，不影响 SYN/ACK/小包），`SendBatch` 自动合并连续等长（支持短尾）、同四元组、`seq` 严格递增的最多 48 包（~60KB）为单次 `sendto` + 10 字节 `virtio_net_hdr`（`VIRTIO_NET_HDR_GSO_TCPV4` + `CHECKSUM_PARTIAL`），由内核/virtio-net 驱动自动切分并硬件计算 IP/TCP 校验和，不支持时自动原子降级回 `sendmmsg`（零 wire format 改动，100% 兼容老客户端）；
  - **跳过出向包软中断开销**：为 `recvFD` 与只发不收的 `sendFD`/`gsoFD` 开启 Linux 4.20+ `PACKET_IGNORE_OUTGOING=1`，避免高速下载时将本机发出的数万包/秒下行包拖入接收 BPF 过滤器；
  - **强制大缓冲**：`sendFD`/`gsoFD`/`recvFD` 优先走 `SO_SNDBUFFORCE` / `SO_RCVBUFFORCE` 申请 8MB 缓冲，突破 OpenWrt 等路由器默认 `net.core.rmem_max=208KB` 截断；
  - `SendMode()` 新增 `+tso` 与 `+no_out` 状态标识。
- **[flowtls/socket_gso_linux_test.go](file:///root/FlowTLS/flowtls/socket_gso_linux_test.go)**：新增 `TestTCPv4GSOCoalescePacket` 验证等长/短尾合并、`seq` 跳变截断、`virtio_net_hdr` 布局及 IPv4/TCP 校验和构造。

## 2026-12-27 07:50 (北京时间) — 1.14.4-rev.48

### 性能突破：Linux `UDP_SEGMENT` (UDP GSO) 批量发送加速，单核吞吐翻倍至 908 Mbps

- **[flowtls/h3_linux.go](file:///root/FlowTLS/flowtls/h3_linux.go)**：
  - 为 `h3` / `udp` 模式的 `udpSendBatch` 新增 Linux `UDP_SEGMENT`（UDP GSO）极速路径：自动扫描连续等长（支持短尾包）报文段（单段最多 48 包 / 60KB），复用 `sync.Pool` 64KB 缓冲并经 `WriteMsgUDPAddrPort` 携带 `SOL_UDP / UDP_SEGMENT` 控制消息一次发完，将单核 ARM 服务端 83% 的内核 `sy+si` 逐包发包开销降低 25~30 倍；
  - 发出的每个 UDP 报文与原版逐字节完全一致（零 wire format 改动，100% 兼容老客户端）；若底层内核/网卡不支持 GSO（`EIO`/`EINVAL`/`ENOPROTOOPT`/`EOPNOTSUPP`），自动原子降级回 `SYS_SENDMMSG` 零丢包发送；
  - 本机单核（`GOMAXPROCS=1`）200MB 基准实测从 `54.74 MB/s`（`438 Mbps`）翻倍提升至 **`113.47 MB/s`（`907.8 Mbps`）**。
- **[flowtls/tsubasa/internal/stream/conn.go](file:///root/FlowTLS/flowtls/tsubasa/internal/stream/conn.go)** 与 **[flowtls/tsubasa/internal/stream/lane.go](file:///root/FlowTLS/flowtls/tsubasa/internal/stream/lane.go)**：
  - 恢复 `maxBatch = 64`、`pacingQuantum = 1ms`、空闲信用 `floor = -2ms`，配合 48 包 UDP GSO 大段最大化降低系统调用频次。

## 2026-12-26 20:15 (北京时间) — 1.14.4-rev.47

### 性能优化：平滑 `tsubasa` 发送微突发 + Linux UDP 强制 8MB 缓冲 + 补齐拥塞诊断指标

- **[flowtls/tsubasa/internal/stream/conn.go](file:///root/FlowTLS/flowtls/tsubasa/internal/stream/conn.go)** 与 **[flowtls/tsubasa/internal/stream/lane.go](file:///root/FlowTLS/flowtls/tsubasa/internal/stream/lane.go)**：
  - 将 `maxBatch` 从 `64` 收紧至 `16`（单次 `sendmmsg` 背靠背突发上限从 ~76 KB 降至 ~19 KB，对齐 `quic-go` 平滑发包节奏，避免砸穿跨境网关 policer 触发 ~16% 尾丢与 `cc.Rate.setKnee` 锁速，同时仍保留 16× 系统调用合并收益）；
  - 将 `pacingQuantum` 从 `1ms` 收紧至 `500µs`（发放窗口 `1ms`），空闲补发信用 `floor` 从 `-2ms` 收紧至 `-1ms`，提升 300+ Mbps 高吞吐下的发包均匀度。
- **[flowtls/h3_linux.go](file:///root/FlowTLS/flowtls/h3_linux.go)**、[flowtls/h3_other.go](file:///root/FlowTLS/flowtls/h3_other.go)、[flowtls/h3.go](file:///root/FlowTLS/flowtls/h3.go)：
  - 新增 `setUDPSocketBuffers`：Linux 下优先尝试 `SO_RCVBUFFORCE` / `SO_SNDBUFFORCE` 强制申请 8MB 收发缓冲，突破 OpenWrt 等路由器默认 `net.core.rmem_max=208KB` 的静默截断，无特权时自动回退标准 `SetReadBuffer` / `SetWriteBuffer`。
- **[flowtls/tsubasa/stats.go](file:///root/FlowTLS/flowtls/tsubasa/stats.go)**、[flowtls/tsubasa/wire.go](file:///root/FlowTLS/flowtls/tsubasa/wire.go) 及 `sing-box` / `V2bX` 适配层：
  - `PathStats` 与路径统计日志新增 `mode`（BBR 阶段）与 `knee`（限速拐点字节/秒），便于线上直接判定是否被链路限速锁定。

## 2026-12-26 19:26 (北京时间) — 1.14.4-rev.46

### 性能优化：`h3` / `udp` 模式补齐 Linux `sendmmsg` / `recvmmsg` 批量收发加速

- **[flowtls/h3_linux.go](file:///root/FlowTLS/flowtls/h3_linux.go)**（新增，非 Linux 回退 **[flowtls/h3_other.go](file:///root/FlowTLS/flowtls/h3_other.go)**）：
  - 基于 `net.UDPConn.SyscallConn()` 接入 Go netpoller 与 `SYS_SENDMMSG`（32 包/次 syscall）/ `SYS_RECVMMSG`（16 包/次 syscall），自动兼容服务端 `[::]` 双栈 socket 发往 IPv4 客户端的 `v4-in-v6` 地址映射，零堆分配且保留 `Close()` 立即唤醒语义；
- **[flowtls/h3.go](file:///root/FlowTLS/flowtls/h3.go)** 与 **[flowtls/session.go](file:///root/FlowTLS/flowtls/session.go)**：
  - 新增 `Session.h3WriteBatch`：`WriteBatch` 在 `h3` / `udp` 模式下一次持锁批量加密最多 32 包并经单次 `sendmmsg` 发出，彻底消除 1 核 ARM（如 Oracle ARM）逐包加锁与逐包 `sendto` syscall 瓶颈（此前造成 `h3`/`udp` 服务端 `btlbw` 较 `tcptls` 低 24%）；
  - 客户端与服务端 `h3RecvLoop` 同步升级为 `recvmmsg` 16 槽位批量收包。
- **[flowtls/h3_test.go](file:///root/FlowTLS/flowtls/h3_test.go)**：新增 `TestH3AndUDPBatchedTransfer` 验证双栈 `[::]` 监听 + IPv4 客户端下的 `sendmmsg`/`recvmmsg` 批量双向收发。

## 2026-12-26 14:48 (北京时间) — 1.14.4-rev.45

### 新特性：H3 升级为 RFC 9001 真 QUIC Initial (含真实 SNI + h3 ALPN) + 新增无 QUIC 特征纯加密 `udp` 模式

- **H3 模式补齐 RFC 9001 真 QUIC Initial + SNI（[flowtls/quic_initial.go](file:///root/FlowTLS/flowtls/quic_initial.go)）**：
  - 客户端首包按 RFC 9001 §5.2/§5.3/§5.4 使用公开 Initial Salt + DCID 派生标准 `initial_key` / `initial_iv` / `initial_hp`，将携带真实 **SNI**、**`h3` ALPN** 与 32B `legacy_session_id` HMAC 鉴权标签的 Chrome TLS 1.3 `ClientHello` 封装进标准 QUIC `CRYPTO` 帧并补齐至 `>= 1200B`；
  - 深度 QUIC DPI 解开首包看到的是 100% 合规的 Chrome HTTP/3 `ClientHello` 与真实 SNI；服务端解密 `CRYPTO` 帧验签命中即建立 H3 会话并回 1-RTT 确认，未命中原样交给同端口真实 HTTP/3 伪装站。
- **新增 `udp` 传输模式（无 QUIC/H3 特征纯加密 UDP，应对阻断 QUIC 的防火墙）**：
  - `transport` 升级为三选一：`tcptls`（默认 FakeTCP+TLS）/ `h3`（RFC 9001 QUIC/HTTP3 + SNI）/ `udp`（零 QUIC 特征纯加密 UDP，首字节主动避开 QUIC Fixed Bit、无 QUIC Version、0-RTT 建连、稳态 36B 极简开销）；
  - 服务端同端口自动同时兼容 `tcptls` + `h3` + `udp` 三模客户端 + 同端口 HTTPS/HTTP3 双伪装站，面板选择用于订阅默认下发，客户端可随时手动切换。
- **全生态同步适配**：`sing-box`、`V2bX`、`v2board`（控制器、订阅、后台表单三选一）、`PassWall` 补丁包与 `plugin-node-convert.js`。

## 2026-12-26 13:55 (北京时间) — 1.14.4-rev.44

### 新特性：可选 H3 (QUIC v1 / HTTP/3) UDP 伪装模式 + 服务端默认 TCP+UDP 同端口双模监听与真实 HTTP/3 伪装站

- **全生态新增 `transport` 字段（默认 `tcptls`，可选 `h3`）**：
  - 服务端（`flowtls/listener.go` + `flowtls/h3.go`）默认在同端口同时监听 **TCP FakeTCP (`tcptls`) + UDP H3 (`h3`)**，并同时挂起同端口真实 **HTTPS (TCP)** 与 **HTTP/3 (UDP, `quic-go/http3`, ALPN `h3`)** 伪装站（未认证 UDP 探测报文经 `MasqueradePacketConn()` 零修改转交给真实 HTTP/3 站返回 `Server: nginx` 响应）；客户端可按面板订阅下发或在本地随时手动切换 `tcptls` / `h3`，服务端零重启无缝兼容；
  - `h3` 模式走标准用户态 UDP socket（零 root、零 `CAP_NET_RAW`、零 nftables、零 WinDivert 驱动），外层严格遵循 RFC 9000 QUIC v1 外观（首包 `>= 1200B` QUIC Initial 0-RTT 鉴权，稳态为 `Fixed Bit=1` + 8B DCID 1-RTT Short Header，外层开销仅 37 字节且原生支持 NAT 漂移漫游），内层 100% 复用 `tsubasa` FEC 与 OWD 拥塞控制；实测在带 TCP 透明代理/限速的机房高端口上 5/5 轮冷启动稳定跑出 `6.74 ~ 9.92 MB/s`（RTT `39ms`）。
- **新增/更新文件**：
  - `flowtls/h3.go`、`flowtls/h3_test.go`、`flowtls/config.go`、`flowtls/codec.go`、`flowtls/masquerade.go`、`flowtls/session.go`、`flowtls/client.go`、`flowtls/listener.go`、`flowtls/tsubasa/server.go`；
  - `sing-box/option/flowtls.go`、`sing-box/protocol/flowtls/outbound.go`、`sing-box/protocol/flowtls/inbound.go`、`sing-box/protocol/flowtls/h3_masquerade.go`；
  - `plugin-node-convert.js`、`passwall-flowtls-patchpackage/root/usr/lib/lua/luci/passwall/flowtls_{fields,outbound,subscribe}.lua`；
  - 同步适配 V2bX（`api/panel/node.go`、`core/flowtls/{node,h3_masquerade}.go`）与 v2board（`v2_server_flowtls.transport`、控制器、订阅输出与后台管理表单）。

### 优化：`tcptls` 模式双态自适应 L3 精准补洞与外层 SACK 记分板解耦（方案 A）

- **`flowtls/packet.go`**：`ParsedPacket` 新增零堆分配 RFC 2018 TCP SACK 解析（`kind=5`，最多 4 组）。
- **`flowtls/session.go`、`flowtls/client.go`、`flowtls/listener.go`**：
  - **双态自动切换（`l3Mode`）**：检测到小窗（`< 2MB`）、`SACK` 或 `3×DUP-ACK` 时激活并锁存；直连 FakeTCP 对端（`33.5MB` 窗口、无 SACK）零分配、零重传、零开销；
  - **发送端毫秒级精准补洞（`txRing`）**：`l3Mode` 下缓存最多 512 段已发载荷；收到 `SACK` 首次补洞 0ms 延迟立即重发（后续 5ms 防风暴冷却），重发包用最新 `peerSeq` 与 `TSVal` 重封彻底规避 RFC 7323 PAWS 丢弃且不推进 `seq`；同步支持 `3×DUP-ACK` 与 100ms 尾部 RTO 兜底；小窗阶段 `WriteBatch` 按 4 包微批防超窗；
  - **接收端外层 SACK 记分板与内层 10ms 交付彻底解耦**：`l3Mode` 下以纯序号区间记分板 `rxRcvNxt` / `rxSackSpans` 严格维护连续确认并主动回发 RFC 2018 `SACK DUP-ACK`（300ms 超时防死锁），内层 `rxOOO` 保持 `16 段 / 64KB / 10ms` 非阻塞极速交付，避免 TCP-over-TCP 队头阻塞。
- **`flowtls/takeover_test.go`**：新增 `TestL3SACKAndDupAckRetransmit` 覆盖 SACK 解析、防 PAWS 重封补洞、接收侧连续确认与 SACK DUP-ACK 及直连零开销。

## 2026-12-26 12:25 (北京时间) — 1.14.4-rev.43

### 优化：体系化 RFC 793 / 7323 / 5681 合规加固（真实 SYN WScale + 完整 RTT 防超窗 + 小窗快速 ACK + TS 选项自适应）

- **`flowtls/listener.go`**：纯 SYN 到达时从原始 SYN 报文精确提取并暂存对端实际宣告的 `WScale`（`synWScale`），`handleFirstPacket` 建会话时按真实缩放因子与首包 `p.Window`/`p.HasTS` 初始化，彻底消除盲猜 `wscale=9` 在 `wscale=7` 防火墙/代理下高估窗口 4 倍的问题。
- **`flowtls/session.go`**：
  - `peerWinMaxWait` 由 `15ms` 提升至 `60ms`（覆盖完整 1 个 RTT 的 ACK 往返），避免过早超时放行将超窗包砸进透明代理 `66KB` 初始接收缓冲；
  - `flushDelayedACK` 在检测到小窗/透明代理路径（`0 < peerWin < 2MB`）时自动按 RFC 5681 提频为每 **2 个数据段或 10ms** 回 1 次纯 ACK，驱动透明代理快速将窗口放大至 `8MB+`；直连大窗路径保持每 8 段 / 40ms；
  - 新增 `peerNoTS` 跟踪，与 **`flowtls/packet.go`** 的 `TcpSeg.NoTS` 与 **`flowtls/client.go`** 配合，遇到握手中剥离 TCP Timestamp 选项的防火墙自动切回 20 字节标准 TCP 头。
- **`flowtls/takeover_test.go`**：更新 `TestSessionPeerWindowThrottle` 并新增 `NoTS=true` 20B TCP 头自适应断言。

## 2026-12-26 11:58 (北京时间) — 1.14.4-rev.42

### 优化：非阻塞 16 槽位微乱序重组 + 透明代理小初始窗口防超窗保护 + Windows WinDivert 队列扩容

- **`flowtls/session.go`、`flowtls/client.go`、`flowtls/listener.go`**：
  - **透明代理小初始窗口防超窗护栏（`waitPeerWindow`）**：
    - 抓包发现 Split-TCP 透明代理刚建连时通告的 TCP 接收窗口仅 `66KB~150KB`（`win=129<<9`），原先发送端忽略 `p.Window` 直接突发灌入数百 KB，导致超窗包被透明代理内核直接静默丢弃（造成 `51%~72%` 假丢包并卡死窗口自动放大，吞吐跌至 `350 KB/s` 甚至断流重连）；
    - 在 `Session` 中跟踪对端 `peerAck`、`peerWScale` 与 `peerWin`：仅当检测到小窗口（`< 2MB`）且在途字节触及 `peerWin` 时，在 `WriteTo`/`WriteBatch` 构包前短时等待新 ACK 唤醒（最多 `15ms` 绝不死锁，绝不阻塞纯 ACK），帮助透明代理在 1~2 个 RTT 内顺利将接收窗口自动放大至 `8MB+`；直连 FakeTCP 对端窗口恒为 `33.5MB`，快路径零开销跳过。
  - **非阻塞 16 槽位微乱序重组器（`rxOOO`）**：
    - 针对 Split-TCP 切段叠加公网 ECMP 产生的高频微秒级 1~3 包乱序，暂存最多 16 槽位 / 64KB / 最长 10ms 的乱序段，缺失段补齐后无缝还原全部跨段 TLS Record；遇真丢包时满槽或超 10ms 自动跳过空洞并借助 `resyncTLSRecord` 重同步，绝不引入队头阻塞。
- **`flowtls/socket_windows.go`**：将 Windows `WinDivert` 内部收包队列 `wdivRxQueue` 从 `512` 提升至 `4096`（约 6MB 突发吸收），降低 Windows 高速下载时的缓冲溢丢风险。
- **`flowtls/takeover_test.go`**：新增 `TestSessionReassemblesOutOfOrderSplitTCP` 与 `TestSessionPeerWindowThrottle` 回归单测。

## 2026-12-26 11:16 (北京时间) — 1.14.4-rev.41

### 修复：透明代理重传包毒化路径报告导致 `InFlight` 锁死整条隧道（打开 Google 后其他网页全打不开）

- **`flowtls/tsubasa/wire.go`**：
  - 新增零分配 512-bit 滑动窗口去重器 `rxDeduper`，在 `handleIncomingPacketInternal` 中按内层单调包号 `ctr` 精确去重：
    - 彻底解决经过 Split-TCP 透明代理（会重传旧 TCP 段）时，重复包无条件累加 `rxPkts` 导致 `rxPkts > rxHighCtr`、触发对端 `pkts <= highCtr` 永久丢弃所有后续 36B 路径报告的问题（此前一旦触发，`cc.Estimator.OnAck` 永久停摆、`InFlight` 单调暴涨超过 `cwnd` 锁死所有新流，表现为「只能打开一次网页，随后所有新连接全部超时 0 字节」）；
    - 对尚未升级的旧版对端增加兼容保护：收到 `pkts > highCtr` 的报告时将 `pkts` 钳位至 `highCtr` 而非丢弃整份报告，确保单端先升级也能彻底免疫死锁。
  - `maxStreamPacket()` 改为恒定预留 36B 路径报告空间（`innerMTUBudget - wireHeaderLen - wireReportLen = 1153`），修复 `stream.Conn.sendAll()` 在循环外缓存 `MaxPacket()` 导致满速下载期间长期跳过捎带 36B 路径报告的问题。
- **`flowtls/tsubasa/wire_test.go`**：新增 `TestRxDeduperWindow` 与 `TestDuplicatePacketDoesNotPoisonReport` 回归测试，覆盖按序/重复/乱序/跨 512 窗口、重复包不毒化 `rxPkts`、满载载荷捎带报告以及兼容旧版 `pkts > highCtr` 报告场景。
- **Windows 真机复现验证**：同一台 Windows 客户端（WinDivert）连带 Split-TCP 透明代理的 443 节点跑 3 轮 × 20 并发网页压测，修复前第 1 轮后 `InFlight` 锁死在 `102,383 > cwnd(62,662)`、后续请求全部 0 字节超时；修复后累计发送 19,480 包 `InFlight` 全程归零、3 轮后 9/9 验收请求全部 0.13s~0.40s 秒开。

## 2026-12-26 10:34 (北京时间) — 1.14.4-rev.40

### 优化：跨 TCP 段残缺 TLS Record 拼接与失步重同步扫描（丝滑穿透 Split-TCP 透明代理）

- **`flowtls/codec.go`、`flowtls/session.go`**：
  - 新增 `ForEachRecordConsumed` 与 `resyncTLSRecord`，配合 `Session` 接收侧轻量级 `rxFrag` / `rxFragNextSeq`（上限对齐 `recvBufSize` 256KB 以兼容 GRO 大帧）：
    - 正常无切段路径保持零拷贝、零开销；
    - 穿过 Split-TCP 透明代理（如按 `1388B` 重新切段）时，自动跨连续 TCP 段无缝拼接被切开的残缺 TLS Record；
    - 遇真实网络丢包导致下一段以半截密文开头时，立即向后定位下一个合法 `17 03 03 <len>` 记录边界重同步，彻底消除单包丢弃引发的多段连锁雪崩失步，且绝不引入队头阻塞。
- **`flowtls/takeover_test.go`**：新增 `TestSessionReassemblesSplitTCPRecords` 回归测试，覆盖 `MSS=1400` 切段 50/50 还原与丢包后半截密文重同步恢复。
- **实测提升**（带 Split-TCP 透明代理机房 443 IPv4 实测 10MB 下载）：
  - 修复前：`359 ~ 413 KB/s`（25s 超时失败，下行假丢包 51%~79%）；
  - 修复后：**`7.55 ~ 9.48 MB/s`（76 Mbps，1.10s 下完 10MB，提速 24 倍）**。

## 2026-12-26 10:14 (北京时间) — 1.14.4-rev.39

### 修复：方案 B 内核代握接管后初始 `TSval` 落后于内核 ACK 触发 TCP PAWS 丢包

- **`flowtls/listener.go`**：`handleFirstPacket` 在内核代握接管路径中，将 `TcpClock` 初始基准从 `p.TSecr` 调整为 `p.TSecr + 5000`（超前 5 秒），彻底消除接管后前 1 个 RTT 内 `ServerHello` 与首波数据包因 `TSval < ts_recent` 被开启 RFC 7323 PAWS 的透明代理/状态防火墙静默丢弃的问题。
- **`flowtls/takeover_test.go`**：新增 `TestFirstPacketClockLeadsKernelTSForPAWS` 回归单测。

## 2026-12-26 09:55 (北京时间) — 1.14.4-rev.38

### 破坏性升级（方案 B）：彻底移除 SYN ISN 分流标记，改为内核代握 + ClientHello HMAC 静默接管

**破坏性变更（彻底移除旧版 SYN ISN 分流与兼容，客户端与服务端需同步升级，服务端默认强制开启同端口内置伪装站）**；外层 AEAD 数据面 wire format v3 未变（`docs/interop_check.sh` 冻结向量门禁 PASS）。

### 改动

- **`flowtls/codec.go`、`flowtls/handshake.go`**：
  - `Codec` 新增从密码独立派生的 32 字节 `chKey`（HKDF info `"flowtls clienthello auth v1"`）；
  - 新增 `BuildClientHelloWithAuth` / `ParseClientHelloAuth` / `VerifyClientHelloAuth`：客户端在 TLS 1.3 `ClientHello` 的 32 字节 `legacy_session_id` 中写入 `authID[:8] || HMAC-SHA256(chKey, random)[:24]`（外观与随机值不可区分，天然防重放）。
- **`flowtls/socket_common.go`、`flowtls/socket_linux.go`、`flowtls/rules.go`**：
  - 给 `IPPROTO_RAW` 发送 socket（IPv6 及 IPv4 回退路径）设置 `SO_MARK = 0x4654`；
  - 彻底移除服务端与客户端 `nft` 脚本中所有 `@th,48,16` SYN ISN 标记规则及 `csyn_*` 链：
    - 服务端 `in_<port>` 仅对 `@ft_<port>` 集合中非 SYN 包（`tcp flags & syn == 0`）做 `update + drop`，所有新连接 SYN 直达内核伪装站原生握手，100% 免疫机房清洗网关改写 ISN/TS 与 SYN-Proxy；
    - 服务端 `out_<port>` 对 `@ft_<port>` 集合中 `meta mark != 0x4654` 且非 SYN 包执行 `drop`，彻底拦截伪装站静默关连接时内核发出的 `FIN`/`RST`；
    - 客户端 `Dial` 改为纯随机 ISN，并在发 SYN 前直接调用 `registerClientFlow` 预写入 `cft_*` 集合。
- **`flowtls/masquerade.go`、`flowtls/listener.go`、`flowtls/client.go`、`flowtls/tsubasa/server.go`**：
  - `MasqueradeConfig` 新增 `Takeover` 回调：`handle()` 先读首条 TLS Record，若 `Listener.TakeoverClientHello` 验签通过则同步写入 `ft_<port>` 并静默关闭内核 socket（绝不发 TLS Alert）；否则经 `prefixConn` 原样回放给 `tls.Server` 正常提供真网站；
  - `Listener.handleFirstPacket` 直接以首包 `p.Ack` 衔接内核 SYN-ACK 的 `ServerSeq+1`、以 `p.TSecr` 衔接内核 `TSval`，实现与内核三次握手的 100% 序列号/时间戳连续衔接；
  - `dropSession` 与同四元组新 SYN 到达时即时调用 `unregisterServerFlow` 清理残留集合条目。
- **`sing-box/protocol/flowtls/{inbound.go,masquerade.go}`、`V2bX/core/flowtls/node.go`**：
  - 服务端强制开启同端口内置伪装站并将 `srv.TakeoverClientHello` 接入 `MasqueradeConfig.Takeover`。
- **`flowtls/takeover_test.go`、`flowtls/rules_test.go`**：
  - 新增 ClientHello HMAC 鉴权/篡改检测、多凭据表增删查表、本地真伪装站静默接管 vs 真实浏览器 TLS 1.3 200 OK 回归单测；更新 nft 规则断言并在 `nftables v1.0.2` 实机 `nft -c` 验证通过。

## 2026-12-26 07:36 (北京时间) — 1.14.4-rev.37

### 升级：内层核心适配 `AFK-in-RL/tsubasa v312.25`

**破坏性升级（内层启用 `Reads312` 新帧格式，需客户端与服务端同步升级）**；外层 FakeTCP + AES-128-GCM wire format v3 未变（`docs/interop_check.sh` 冻结向量门禁 PASS）。

### 改动

- **`flowtls/tsubasa/internal/{cc,fec,near,stream}`**：
  - 完整同步上游 `tsubasa v312.25` 核心引擎，引入纯标准库子包 `internal/near`（不新增外部依赖，兼容 Go 1.25.5 全 9 平台交叉编译）；
  - 核心提升（上游实测）：高延迟丢包大下载提速至 ~2×、服务端每 GB CPU 耗时降 29%、并发下载旁路网页延迟腰斩（176ms→80ms）、10%/30%/50% 双向丢包下游戏 UDP 延迟稳在 62ms（`brief.go` 独立短条带 + `haste.go` 突发速率学习）、FEC 整包编码与 SIMD 重建（新增 `sum256_amd64.s` / `kernel_ssse3_amd64.s`）提速 2%~18%、以及 `aside.go` 异步批量发送流水线。
- **`flowtls/tsubasa/wire.go`、`flowtls/tsubasa/tsubasa_test.go`**：
  - 适配 `stream.Config` 新签名：`Send(path, p, filler)`、`SendBatch(path, pkts, filler)`、`Paths: rstream.OnePath(wt.est)`、`Reporting(path, again)`、`Keepalive: func() time.Duration`，并开启 `Reads312` / `Reads310`；
  - `statsLoop` 改读 `st.PacketLoss`（替代已移除的 `wt.sc.PacketLoss()`）。

### 验证

- `TestUDPGameDatagramHighLossFECRecovery`（10% 物理丢包 100 包）：**100/100（残余丢包 0.0%）**；
- `TestUDPGameBurstLossInterleaving`（15% 丢包 + 每 60ms 5ms 突发黑洞 80 包）：**80/80（残余丢包 0.0%）**；
- `docs/interop_check.sh`、`docs/leak_check.sh`、`make platforms` + `linux/386`（9 平台）：**全部 PASS**；
- 本机单核（`taskset -c 0`）100MB 0 丢包回环压测：中位数 **45.8 MB/s（367 Mbps）**，服务端 CPU **19.50 ms/MB**。

## 2026-12-25 19:45 (北京时间) — 1.14.4-rev.36

### 优化：游戏 UDP（DATAGRAM）尾部 FEC 时间交织抗突发连丢

**wire format 未改动，不引入 UDP 重传，普通单包丢包 0ms 额外延迟，不影响纯 TCP 大流量下载**。

- **`flowtls/tsubasa/internal/stream/{stripe.go,conn.go}`**：
  - 新增 `datagramRepairGap = 2ms` 与 `stripe.nextRepairAt`：仅对含游戏 UDP DATAGRAM 的尾部主动修复（`hasDatagram && tail`），前 2 个修复符号立即发出（保证普通单包丢包零额外延迟），从第 3 个修复符号起每发 1 个错开 `2ms`，将冗余符号分散到 ~10ms 时间窗以错开晚高峰 5~10ms 连续突发全丢黑洞；
  - `stripeOwing(now)` 跳过交织等待中的条带（绝不阻塞新游戏包或 TCP 流），`wantSend(now)` / `nextDeadline(now)` 接入 `nextRepairDue()` 实现精准唤醒、零空转。
- **`flowtls/tsubasa/tsubasa_test.go`**：新增 `TestUDPGameBurstLossInterleaving` 回归测试，在「15% 随机丢包 + 每 60ms 5ms 100% 突发黑洞」下 80 个游戏 UDP 包实测 **80/80 完整到达（残余丢包 0.0%）**。

## 2026-12-25 17:23 (北京时间) — 优化：`deploy.example/relay.sh` 自动适配 Docker / `FORWARD policy drop` 宿主机

- **`deploy.example/relay.sh`**：
  - 新增 `ensure_forward_allow()` 并在 `apply_runtime` 自动调用：宿主机存在 `DOCKER-USER` 链或 `FORWARD` 默认策略为 `DROP` 时，幂等放行 `--ctstate RELATED,ESTABLISHED` 与 `--ctstate DNAT`，避免装有 Docker 的中转机在 DNAT 之后把转发包全部丢弃；
  - `systemd` unit 的 `After=` 增加 `docker.service`，确保开机后在 Docker 创建 `DOCKER-USER` 链之后重建规则；
  - `status` 体检新增 `FORWARD` 链放行状态与 `raw notrack` 冲突检查。

## 2026-12-25 13:08 (北京时间) — 1.14.4-rev.35

### 优化：游戏 UDP（DATAGRAM）条带尾部 FEC 置信度提升至 99.9%

**wire format 未改动，不引入 UDP 重传与额外延迟，不影响纯 TCP 大流量 FEC 冗余率**。

- **`flowtls/tsubasa/internal/stream/{stripe.go,conn.go}`**：
  - `stripe` 新增 `hasDatagram` 标记（只要条带内包含 `fDatagram` 帧即置位）；
  - 含 UDP DATAGRAM 的条带因绝不走 ARQ 重传，将尾部主动 FEC 置信度由 `sure (0.97)` 提升至 `certain (0.999)`，并在 `stripeGrants` 启用 1 个标准误差安全余量（`sized(true)`），且并发下载满条带关闭时同样走 `aheadConfFor` 按 `certain` 补足；纯 TCP 条带保持原策略不变。
- **`flowtls/tsubasa/tsubasa_test.go`**：新增 `TestUDPGameDatagramHighLossFECRecovery` 回归测试，10% 物理丢包下 100 个 700B 游戏 UDP 包实测 **100/100（残余丢包 0.0%）**。

## 2026-12-25 11:47 (北京时间) — 1.14.4-rev.34

### 优化：AF_PACKET 内核 cBPF 过滤、收发零拷贝、整批发送队列与 ACK Piggyback

**wire format 未改动，MTU 维持 1200B 兼容所有 IPv4/IPv6 路径**（冻结向量门禁 `docs/interop_check.sh` 与 8 平台编译 `make platforms` 全部 PASS），与 rev.33 完全互通。

### 问题背景

单核 ARM64 云主机（支持硬件 `aes+pmull`）上，FlowTLS 实测吞吐受限在 100 多 Mbps，而同机 Hysteria2/1 可跑数百 Mbps。经线上排查（`/proc/net/packet`）与热路径审查确认**并非加解密瓶颈**（1200B AES-128-GCM 硬件加速仅占 ~2.7% CPU），核心瓶颈在于：
1. `AF_PACKET` `recvFD` 未挂载内核 cBPF 过滤器且默认关闭 `recvmmsg`，全机进出流量被逐包 `recvfrom` 拷贝到用户态并堆分配后才丢弃；
2. 只发不收的 `AF_PACKET` `sendFD` 未禁收包，内核持续克隆 skb 导致 `Rmem` 长期塞满 32MB；
3. 收发热路径存在多重整包拷贝与堆分配（`sealIntoWith` 多余 2 次 copy、`deliver` 二次拷贝、`rxLoop` `ReadFrom` 二次拷贝、`ParseRecords` 切片分配、`WriteBatch` 逐包过 `txCh`）；
4. `WriteTo`/`WriteBatch` 发出数据包（已捎带最新 `Ack`）时未清零 `ackPend`，导致高速发送方向仍多发纯 ACK。

### 改动

- **新增 `flowtls/bpf_filter.go`、`flowtls/bpf_linux.go`、`flowtls/bpf_filter_test.go`**：
  - 为 `AF_PACKET` `sendFD` 挂载 `RET 0` cBPF 并压缩 `SO_RCVBUF=4096`，阻止内核向发包 socket 克隆 skb；
  - 为 `AF_PACKET` `recvFD` 挂载按角色区分的 cBPF（过滤 `PACKET_OUTGOING`、非 TCP、IPv4 后续分片及非目标端口，兼容 IPv4/IPv6、变长 IPv4 选项与单层 802.1Q VLAN），保留 `FLOWTLS_BPF=0` 回退开关；
  - 内置轻量 cBPF 解释器完成全覆盖字节级单测。
- **`flowtls/socket_linux.go`**：接入 cBPF 挂载并在 `SendMode()` 展示 `+bpf`；将 `FLOWTLS_RECVMMSG` 改为默认开启（`FLOWTLS_RECVMMSG=0` 可关闭）。
- **`flowtls/codec.go`**：
  - `sealIntoWith` 直接 `aead.Seal(out[pos:pos], nonce, plaintext, aad)`，消除先拷贝明文再原地加密再拷贝密文的 2 次多余拷贝；
  - 新增零分配 `ForEachRecord` 与 `IsEstablished()`，稳态收包跳过 `OpenFirst` 分支与切片堆分配。
- **`flowtls/session.go`、`flowtls/listener.go`、`flowtls/tsubasa/wire.go`**：
  - 新增 `framePool`（2048B 标准帧池）、`wirePktPool`（内层发包缓冲池）与 `txBatchPool`；
  - 新增 `deliverOwned` 与零拷贝 `Session.ReadPacket()`，配合 `wireTransport.handleIncomingPacketOwned` 把收包热路径从「3 次堆分配 + 4 次拷贝」压到「1 次堆分配 + 0 次额外拷贝」；
  - `txCh` 升级为单包/整批混合有序 FIFO 队列，`WriteBatch` 批内仅取 1 次 `TSVal()` 并整批交接；
  - `WriteTo`/`WriteBatch` 发包时清零 `ackPend` 并更新 `lastAck`（TCP Piggyback 捎带确认），纯接收方向延迟确认阈值调为 `8 包 / 40ms`。
- **`flowtls/packet.go`**：`sum16` 改为 8 字节循环展开 + `uint64` 累加折叠加速校验和计算。
- **`flowtls/tsubasa/tsubasa_test.go`**：`TestUDPFullConeMultiTargetAndFragmentation` 按目标/源地址校验，消除 `-race` 下 UDP 乱序导致的偶发测试失败。

### 实测对比（本机单核 `taskset -c 0` 100MB 真链路 5 轮对照压测）

- 原版 rev.33（HEAD）：中位数 **35.0 MB/s（280 Mbps）**，最高 36.4 MB/s，服务端 CPU **25.70 ms/MB**；
- 完整优化版：中位数 **48.6 MB/s（389 Mbps）**，最高 **50.6 MB/s（405 Mbps）**，服务端 CPU **18.50 ms/MB**；
- **净提升**：单核吞吐 **+39.0%**，服务端单 MB CPU 耗时 **-28.0%**。

## 2026-12-25 (北京时间) — 运维：hk1 vb 容器启动 panic 与 flowtls 防火墙权限修复

- 香港 `203.0.113.183` 的 `vb` 容器升级最新镜像（rev.33）后启动即 panic
  （`core/sing/node.go:61` `c.SingOptions` nil）：`/opt/vb-docker/config/config.json`
  的 `Cores` 只有 `sing` 却新增了 `"Core":"flowtls"` 节点 → `NewCore` 不建 Selector，
  flowtls 节点被送进 `sing.AddNode`；补 `{"Type":"flowtls","Name":"flowtls"}` 后恢复。
- 同机 compose 缺 `cap_add: [NET_RAW, NET_ADMIN]` 导致容器内 nft EPERM、
  flowtls 防火墙规则写不进去；补齐后 `nft list table inet flowtls` 出现 8443 的
  `chain in_8443` / `set ft_8443`。详见 `DEVTIPS.md` 第 192 条。

## 2026-12-24 (北京时间) — 1.14.4-rev.33

### 修复：UDP 代理全面升级（FullCone 多目标源地址透传 + 超长 UDP 透明分片重组 + 边界修复）

- **`flowtls/udp.go`（破坏性变更，需客户端与服务端同步升级至 rev.33）**：
  - 上下行 UDP 数据报帧统一为双向对称格式：`[sessionID u32][packetID u16][fragID u8][fragCount u8]`，第 0 片携带 `[addrLen u16][addrFrame]`（上行=目的地址，下行=真实源地址），彻底消除单会话多目标串包并支持 FullCone NAT；
  - 新增 `EncodeUDPFragments` / `ParseUDPFragment` / `UDPDefragger`（单包无锁直通、超长包按保守 MTU 自动拆分为最多 16 片，支持乱序到达、重复分片去重、2 秒超时与 256 槽位上限防泄漏），使 1200B HTTP/3 QUIC Initial 与 1472B 游戏满载 UDP 包仅需 2 片即可完整送达，不再被静默黑洞丢弃。
- **`flowtls/tsubasa/conn.go`、`client.go`、`udp.go`**：
  - 导出 `ErrDatagramTooLarge`、`SafeMaxDatagram()`（固定预留 36B 尾随路径报告空间，消除 `reportPending` 抖动导致的入队后打包丢弃竞态）与统一分片发送入口 `SendUDP()`；
  - 客户端下行经 `UDPDefragger` 重组后直接还原服务端回传的真实源地址（删除会串包的 `lastDest` 伪造逻辑）；
  - 修复 `udpSession.SetReadDeadline` 在 `Close()` 后仍创建残留定时器的泄漏；
  - 修复 `udpSession.ReadFrom` 遇到域名目标时返回 `IP == nil` 非法 `*net.UDPAddr` 的问题。
- **`sing-box/protocol/flowtls/inbound.go`、`flowtls/cmd/ftserver/main.go`、`V2bX/core/flowtls/server.go`**：
  - `sing-box` 服务端 `inboundPacketConn` 按包保存真实目标地址，`WritePacket` 编码真实回包源地址并经 `SendUDP` 透明分片发送，且仅忽略 `ErrDatagramTooLarge`，底层连接关闭时正常返回错误释放会话与出站 socket；
  - `V2bX` 与 `ftserver` 改用未连接 `ListenUDP` + `WriteToUDP` / `ReadFromUDPAddrPort`，实现单会话多目标与 FullCone 回包透传。
- **回归测试**：新增 `flowtls/udp_test.go`（`TestUDPFragmentsSingleAndMulti`、`TestUDPDefraggerTimeoutAndLimit`）与 `flowtls/tsubasa/tsubasa_test.go`（`TestUDPFullConeMultiTargetAndFragmentation`）。

## 2026-12-23 (北京时间) — 1.14.4-rev.32

### 修复：服务端容器重建后客户端 10 秒内自动感知断链并重连恢复

- **`flowtls/tsubasa/wire.go`**：客户端侧增加 `unansweredSinceNano` 无应答检测
  （`clientDeadPeerTimeout = 10s`），仅在发出业务包后连续 10 秒未收到服务端任何通过
  AEAD + `"TS"` 魔数校验的回包时主动关闭僵尸连接，触发 `Outbound.channel()` 自动重建
  隧道；空闲无发包时绝不误杀长连接，且不干预 `tsubasa` 原版流控与拥塞控制。
- **`flowtls/tsubasa/tsubasa_test.go`**：新增 `TestClientAutoClosesWhenPeerGone` 回归测试。

## 2026-12-23 (北京时间) — 1.14.4-rev.31

### 优化：移除 `wire.go` 自造兜底纯报告发包，100% 对齐 `tsubasa` 原版单通道流控驱动

- **`flowtls/tsubasa/wire.go`**：移除 `rxLoop` 自行触发的 `sendPureReport()` / `reportFallbackInterval`
  兜底发包机制，完全交由 `stream.Conn` 的 `Config.Reporting` 单通道顺路捎带路径报告，
  消除并发争抢 `txCtr` 与 `est.OnSend` 的隐患；`StreamWindow` 与 `SendBuffer` 恢复为
  `tsubasa` 原版默认 `8MB`。
- **`v2board`**：`resources/views/admin.blade.php` 为 `umi.js` 增加 `filemtime` 破缓存后缀，
  彻底解决 CDN/浏览器缓存旧后台页面导致仍显示已删除带宽表单项的问题。

## 2026-12-23 (北京时间) — 1.14.4-rev.30

### 修复：tsubasa 内层包头魔数校验与 `highCtr` 防线（根治旧版 QUIC 客户端触发服务端 CPU 100% 死循环）

#### 问题背景

部署 rev.29 后，线上单核云主机出现 `vb` 进程空载 CPU 70%~100%、正常连接延迟飙到 1.5~2s、
`btlbw` 被压死到 ~30 KB/s。抓取 `SIGQUIT` 堆栈定位到 `stream.(*lossShare).fates(0x1e923112a50cae9a, 0)`：
未升级的旧版（rev.28）QUIC 客户端仍通过外层 AEAD 鉴权，其 QUIC Initial 首字节 `0xc3`
恰好命中 `flagHasReport | flagHasPayload`，导致尾部 36 字节随机密文被误当成路径报告喂给
`cc.Estimator.OnAck`，使 `v.Fated` 变成 64 位大数，单条连接即可把服务端 CPU 永久打满。

#### 改动

- **`flowtls/tsubasa/wire.go`**：
  - 内层包头升级为 11 字节：`['T','S'][flags][ctr u64]`，魔数与 `flags` 保留位严格校验；
  - `report` 喂给 `est.OnAck` 前硬校验 `0 < highCtr <= currentTxCtr` 且 `pkts <= highCtr`；
  - 收到有效报告调用 `est.OnAck` 后立即调用 `wt.sc.Wake()`（对齐原版 `tsubasa/relay/streams.go`）；
  - 对齐原版 `IdleTimeout = 2m`（原 30s 过短导致空闲频繁重连）与仅客户端 `Keepalive = 20s`。
- **`flowtls/tsubasa/tsubasa_test.go`**：新增 `TestWireRejectsLegacyQUICPacket` 回归测试。

## 2026-12-23 (北京时间) — 1.14.4-rev.29

### 破坏性变更：内层传输核心从 `quic-go + Brutal` 彻底替换为 `tsubasa`（`stream + cc + fec`）

**破坏性变更（不兼容 rev.28 及更早版本）**：外层伪 TCP 与 AES-128-GCM wire format
不变（`docs/interop_check.sh` 冻结向量仍 PASS），内层承载由 QUIC 切换为
`tsubasa` 可靠流引擎，客户端与服务端（含 V2bX）须同步升级。

#### 背景与收益

- 放弃 `quic-go + Brutal`：消除高丢包下 ARQ 重传拖死整条流、`packetThreshold=3`
  把跨国乱序误判为丢包、未配 `up_mbps/down_mbps` 时 1Gbps 兜底超发以及内层
  TLS 1.3 握手/二次加密开销。
- 引入 `tsubasa` 核心（`flowtls/tsubasa/internal/{stream,cc,fec}`）：
  - 条带化前向纠错（Stripe RLNC FEC over GF(256)，含 AVX-512/AVX2/GFNI/NEON
    汇编加速），丢包原地 0-RTT 重建，小请求按 99.9% 置信度加尾包保护；
  - `cc.Estimator` 基于接收端时钟与单向延迟（OWD）自动探测真实瓶颈带宽，
    不再强制配置上下行带宽（`up_mbps` 仅作为可选发送上限，0 表示全自动）；
  - 0-RTT 内层建连、无二次加密、流打开帧自带目标地址；
  - UDP 数据报复用 `flowtls/udp.go` 帧格式，经专用控制流 `SendDatagram` /
    `ReadDatagram` 承载，兼得 sing-box 完整 UDP 语义与尾部 FEC 抗丢包保护。

#### 改动

- **移除 `flowtls/quic/`**，从 `flowtls/go.mod` 移除 `sagernet/quic-go` 与
  `sagernet/sing-quic` 依赖。
- **新增 `flowtls/tsubasa/`**：
  - `internal/{fec,cc,stream}`：迁入 `tsubasa` 核心并适配 Go 1.25.5 全平台编译；
  - `wire.go`：9B 包号头 + 可选 36B 尾随路径报告，驱动 `cc.Estimator`，对接
    `flowtls.Session.WriteBatch`（`sendmmsg` 批量发送）；
  - `conn.go` / `client.go` / `server.go` / `udp.go` / `stats.go` / `tsubasa_test.go`。
- **`flowtls/session.go`**：新增 `WriteBatch(pkts [][]byte) error` 支撑批量封包发送。
- **`sing-box/protocol/flowtls/{outbound,inbound}.go`** 与 **`flowtls/cmd/{ftdial,ftserver}/main.go`**：
  全面切至 `flowtls/tsubasa`。
- **关联仓库与周边同步适配**：
  - `passwall-flowtls-patchpackage/` 与 `plugin-node-convert.js`：移除 `up_mbps` / `down_mbps` / `insecure` 界面字段并清理旧配置残留，`make passwall-test` 全部通过；
  - `/root/V2bX`：`core/flowtls/{node.go,server.go,node_test.go}` 切至 `flowtls/tsubasa`，
    同步 `flowtls_mod/flowtls`；
  - `/root/v2board`：`FlowtlsController.php`、`ServerFlowtls.php`、`Singbox.php`、
    `Helper.php` 同步参数校验与注释语义（`insecure` 改为可选兼容保留，`up_mbps` 为可选上限）。

#### 实测验证

- 跨国真链路（RTT ~76ms）：HTTPS TTFB 171~176ms，单流 25MB 下载 11.32 MB/s，
  4 路并发 40MB 下载 13.8 MB/s（4 流均分无卡死），单流 10MB 上传 10.12 MB/s，
  SOCKS5 UDP DNS 20/20（100%）往返成功、平均 RTT 76.2ms（抖动 2.5ms）；
  期间真实丢包 417 包中 407 包由 Stripe RLNC FEC 0-RTT 原地重建，两端零 ERROR/WARN。

## 2026-12-16 (北京时间) — 1.14.4-rev.28

### 修复：放宽客户端 SYN-ACK 的 ISN 标记校验（兼容透明 TCP 代理链路）

**wire format 未改动**（冻结向量门禁 `docs/interop_check.sh` 仍 PASS）。
rev.27 ↔ rev.28 可互通；只改客户端握手判定。

#### 问题背景

198.51.100.47 → hk1（203.0.113.183:4443）升级到 rev.25+ 后持续
`flowtls 握手失败: context deadline exceeded`，而同一配置用 rev.20 客户端
正常。两端同时抓包（同一源端口）确认该链路存在透明 TCP 代理：SYN 的
ISN 标记 `0xb481` 到达 hk1 时被改写成别的值，SYN-ACK 的 seq/TSval/MSS 也被
改写（47 发出 SYN 低 16 位 `0xb481` → hk1 收到 `0x4239`；hk1 发出 SYN-ACK
低 16 位 `0x7550` → 47 收到 `0x3870`）。hk1 上 `@th,48,16 0xb481`
的 nft 计数恒为 0，带标记的 SYN 从未到达。

根因是 rev.25 在 `isSYNACKFor` 增加的 SYN-ACK ISN 标记校验：被改写的
SYN-ACK 全部被静默丢弃，客户端只能按 1/2/4/8 秒退避重传 SYN，15 秒后超时。

#### 改动

- **`flowtls/client.go`**：`isSYNACKFor` 恢复为只判 `SYN+ACK` 标志位，
  不再校验 SYN-ACK 的 ISN 低 16 位（也不校验 ack 号）。安全性不变：四元组
  已由 `matchPeer` 过滤，真正鉴权是后续首包 AEAD。
- **`flowtls/session.go`**：`recvFrame` / `isnMark` 注释同步，明确客户端
  不校验 SYN-ACK 标记。
- **测试**：`TestClientValidatesSYNACKMark` → `TestClientAcceptsRewrittenSYNACK`；
  `TestWrongMarkSYNACKDoesNotPolluteSession` → `TestRewrittenMarkSYNACKCompletesHandshake`
  （验证被改写 ISN 的 SYN-ACK 仍能推进 peerSeq、复位 awaitingSYNACK、关闭门闩）。

#### 验证

- `flowtls` 模块 `go test -race ./...` PASS；
- 本机回环（rev.27 服务端 ↔ rev.27 客户端）：握手成功，
  SOCKS 访问 `https://www.cloudflare.com` HTTP 200，证明 rev.27 代码
  本身可用；
- rev.28 客户端在 47→hk1 真实代理链路上握手成功（部署后见 `DEVTIPS.md` 188）。

## 2026-12-15 (北京时间) — 1.14.4-rev.27

### 修复：QUIC 载荷 MTU 统一降为 1200（解决 IPv6 在低 MTU 路径 QUIC 握手超时）

**wire format 未改动**（冻结向量门禁 `docs/interop_check.sh` 仍 PASS）。
rev.26 ↔ rev.27 可互通：新端发出的包更小，旧端接收缓冲足够。

#### 问题背景

东京节点 IPv6 直连时 FlowTLS 一直 QUIC 握手超时，而 IPv4 正常。路由器与服务端双边
抓包定位到根因是**路径 MTU 黑洞**：

- QUIC 初始 MTU 1332 + 外层记录 33B + TCP 头 32B + IP 头（v4 20B / v6 40B）
  得到总包 IPv4 1417 字节、IPv6 **1454 字节**；
- 路由器→东京 IPv6 路径实测 MTU 约 1400~1436（ping 1428 通、1448 以上不通），
  1454 字节的伪 TLS 数据段被路径静默丢弃；
- 伪 TCP 层没有 PMTUD、也不处理 ICMPv6 Packet Too Big，所以握手永远停在
  「SYN/SYN-ACK/ClientHello 已到、后续 AppData 丢光」；同端口普通内核 TCP（伪装站、
  普通 HTTP）会自动降 MSS / 处理 ICMPv6 PTB，所以能通，很容易误判成 IDC 防火墙按
  协议特征拦截。
- IPv4 也存在 PPPoE（1492）、隧道、移动网络等低于 1500 的路径，1332 载荷产生的
  1417 字节包同样有风险。

#### 改动

- **`flowtls/quic/config.go`**：`initialMTU` 从 1332 改为 **1200**（IPv4/IPv6 统一），
  不再沿用 Rust 的 1332。新总包 IPv4 1285 字节 / IPv6 1305 字节；
  `InitialPacketSize` 同步降为 1200；更新常量注释说明原因。
- **`flowtls/session.go`**：`minQUICPayload` 同步 1332 → 1200（收包队列容量
  16384 × 1200 ≈ 19.6MB，仍大于 16MB 连接级接收窗口）。
- **`flowtls/packet.go`**：新增 `SynOptionsFor(dst netip.Addr, tsval, tsecr)`，
  按目标地址族选 MSS：IPv4 1460、IPv6 **1440**（之前 IPv6 的 SYN/SYN-ACK 也填 1460，
  与真实 IPv6 主机不符，属可识别指纹）。`SynOptions` 保留 IPv4 默认值给旧测试。
- **`flowtls/client.go` / `flowtls/listener.go`**：SYN 与 SYN-ACK 改用
  `SynOptionsFor` 传入对端地址。
- **`flowtls/codec_bench_test.go`**：基准载荷 1332 → 1200 与 `initialMTU` 对齐；
  `flowtls/quic/compat_old.go` 注释同步。
- **测试**：新增 `TestSynOptionsForFamilyMSS`（IPv4 1460 / IPv6 1440 / 4-in-6 按 IPv4）。

#### 验证

- `flowtls` / `sing-box` 适配层 `go test -race`、`make platforms`（8 平台）、
  `interop_check.sh`、`leak_check.sh`、`make verify` 全部 PASS；
- 东京 IPv6 真实链路对比实验（同一服务端、同一端口）：QUIC MTU 1332 时握手超时，
  抓包只收到 ClientHello；改为 MTU 1200 后建连 373ms、HTTP 200 正常。

#### 影响

单包有效载荷从 1332 降到 1200（约 -10%），相同吞吐下包数约 +11%；当前节点多为
100~300Mbps，对 CPU 影响可忽略。统一 1200 同时覆盖 IPv4 的 PPPoE/隧道路径与
`DEVTIPS.md` 第 173 条中 `hk1→tk3` IPv6 GRE 隧道方案对 MTU 1200 的硬要求。

## 2026-12-15 (北京时间) — 1.14.4-rev.26

### 修复：服务端监听地址语义与 anytls/sing-box 对齐（`0.0.0.0` 仅 IPv4、`::` 双栈）

**wire format 未改动**（冻结向量门禁 `docs/interop_check.sh` 仍 PASS）。
`flowtls` 协议库与服务端内部改动，客户端/服务端可混用 rev.25 ↔ rev.26。

#### 问题背景

洛杉矶节点（V2bX，flowtls 节点 `ListenIP: "0.0.0.0"`）在 IPv6 客户端上完全不通：
路由器抓包看到客户端发出带 ISN 标记的 IPv6 SYN，却没有任何 SYN-ACK；同端口伪装站
的普通内核 TCP(v6) 却有 SYN-ACK。根因是服务端只创建了 IPv4 raw socket，但 nft 规则
仍是双栈的（按 ISN 标记 DROP 了 v6 SYN），于是 v6 握手永远停在 SYN 阶段。

#### 改动

- **地址族语义对齐 anytls/sing-box 的 ListenIP**（`flowtls/listener.go`）：
  - 新增 `listenFamilies(netip.Addr) (wantV4, wantV6 bool)`：
    `0.0.0.0` → 仅 IPv4（sing-box `M.NetworkFromNetAddr` 会转成 `tcp4`）；
    `::` → 双栈（sing-box 对 `::` 用 `tcp` + `[::]`，Go/Linux 上同时接受 v4 与 v6）；
    具体地址 → 只服务对应地址族；空 listen 按旧默认仅 IPv4。
  - `Listener` 持有 `raw4`/`raw6`（`raw` 保留为主通道兼容别名）；`::` 时
    `newRawSocket` 分别为 v4/v6 建 raw，v4 仍走 AF_PACKET 快路径，v6 走
    `AF_INET6 + IPPROTO_RAW`。
  - 读包：每个启用的 raw 通道各起一个读协程（`readRawFrames`，各自独占
    `recvmmsg` 槽位与接收缓冲），帧带 `source *rawSocket` 交给主循环；
    `handleSYN`/`handleFirstPacket` 用 `rawFor(client.Addr())` 选同族通道回包
    与建会话；Windows 回注（`Reinject`）也按来源通道执行。
  - `SendMode()` 双栈时同时报告 `v4[...] v6[...]`，启动日志不再只显示 IPv4；
    `Close()` 去重关闭全部 raw；`recvResult.source` 透传来源通道
    （`flowtls/session.go`）。
- **防火墙规则按实际启用地址族写入**（`flowtls/rules.go`）：
  `EnsureServer` 保留旧签名转调新 `EnsureServerFamilies(port, marks, wantV4, wantV6)`；
  nft 脚本本身双栈（一个 `inet` 表同时写 v4/v6 规则），只在 nft 不可用回落
  iptables 时才按族拼接 `serverRules`（`iptables` + `ip6tables`）。
- **优雅降级（保持旧部署兼容）**：
  - `::` 且本机/平台不支持 IPv6（无 v6 路由、Windows WinDivert 仅 v4）：Warn 后
    只监听 IPv4，不让服务起不来；
  - `::` 且 IPv4 raw 建不出来：Warn 后只监听 IPv6；
  - 显式具体地址/ `0.0.0.0` 建不出对应 raw 时直接报错，不静默换族。
- **测试与文档**：`flowtls/transport_v25_test.go` 新增 `TestListenFamiliesMatchesAnytls`
  钉住六种地址的族映射；`sing-box/protocol/flowtls/inbound.go` 注释与 `AGENTS.md`
  已知限制同步为新的双栈语义。

#### 验证

- `flowtls` `go test -race ./...`、`sing-box` `go test -race ./protocol/flowtls/...` PASS；
- `make platforms` 8 个 GOOS/GOARCH 组合均编译通过；`interop_check.sh`、`leak_check.sh` PASS；
- 路由器真实链路实测同一 `[::]:19443` 双栈服务端：IPv6 客户端 8ms 建连并收到
  HTTP 200，IPv4 客户端 18ms 建连并收到 HTTP 200，两族共存互不影响。

#### 部署提示

需要同时提供 IPv4 与 IPv6 的服务端请把 `listen` / V2bX `ListenIP` 配成 `"::"`；
`"0.0.0.0"` 按 anytls 语义仍只服务 IPv4。

## 2026-12-15 (北京时间) — 1.14.4-rev.25

### 修复：核心传输层审查项全部落地 + FlowTLS「允许不安全」与 anytls 对齐

**wire format 未改动**（冻结向量门禁 `docs/interop_check.sh` 仍 PASS）。
内层 QUIC TLS 的证书行为有增强：服务端配置了真证书时复用它供客户端严格校验，
未配置时回落自签（兼容旧行为）。

#### P0（数据面 / 静默丢包 / 握手失败）

1. **客户端 UDP 域名目标必然失败并关掉整条 UDP 中继**（`flowtls/quic/udp.go`）
   - `udpConn` 未实现 sing-box 的 `N.NetPacketConn`，`bufio.NewPacketConn` 退化成
     `ExtendedPacketConn`，把 `M.Socksaddr` 转成 `*net.UDPAddr` 丢掉域名（`Fqdn`），
     `EncodeAddressFrame` 报错后 `packetConnectionCopy` 直接关闭整个 UDP 会话。
   - 现实现 `ReadPacket`/`WritePacket`（域名原样传递），`WriteTo` 也支持域名地址；
     `udpPacket`/`udpSession` 用 `M.Socksaddr` 保存目标。
2. **UDP 超过 MTU 返回错误会杀掉整条 UDP 中继**（`flowtls/quic/udp.go`）
   - 改为按 UDP 语义静默丢弃该包（`WritePacket`/`WriteTo` 返回成功），与 hysteria2
     / 服务端 `inboundPacketConn.WritePacket` 一致；sing-box 只把 `EMSGSIZE` 当可忽略，
     自定义错误会导致整条 packet conn 被关闭。
3. **服务端首包只交付第一条 AppData，GRO 合并帧会静默丢弃后续 QUIC 包**
   （`flowtls/listener.go`）
   - `handleFirstPacket` 解出第一条记录就 `break`，同段后续记录丢弃而 `peerSeq`
     仍按整段推进（相当于 TCP 层确认了丢失数据）。现认证首条凭据后，按顺序交付
     本段全部已解密 AppData 记录。
4. **Windows 服务端把握手 ACK / 伪 ClientHello 回注内核触发 RST**
   （`flowtls/listener.go`）
   - `pending` 四元组在首包到达前的纯 ACK 与 0x16 握手记录既不是首包也不命中
     `protocolOwned`（只认纯 SYN+ISN 标记），Windows WinDivert 会 Reinject 给内核，
     内核无 socket 回 RST 拆 NAT。现 `pending` 窗口内的包一律标记 consumed。

#### P1（协议状态机 / 竞态 / 凭据管理）

5. **客户端未校验服务端 SYN-ACK 的 ISN 标记**（`flowtls/client.go`、
   `flowtls/session.go`）
   - `Dial` 未给 `Session.isnMark` 赋值、`isSYNACKFor` 只判 SYN+ACK，同端口真网站
     或错误目标的 SYN-ACK 会被接受。现按服务端 SYN-ACK 的 ISN 低 16 位校验标记；
     标记不匹配的 SYN-ACK 直接丢弃，不再落入 `handleIncoming` 污染 `peerSeq`/时间戳。
6. **`deadlineSignal` 旧定时器回调误关新 deadline 的 channel**
   （`flowtls/session.go`）
   - 增加 generation 计数，旧 `time.AfterFunc` 回调只能关闭自己那代的 channel，
     消除「新 deadline 被提前判超时」。
7. **`DynamicUsers` 空凭据使用公开可推导的兜底 ISN 标记**
   （`flowtls/config.go`）
   - 删除开源代码里的 `defaultISNMarkSeed` 兜底；空凭据返回空标记集合（谁都不认），
     等 `AddPasswords` 刷新真实标记，避免面板启动窗口暴露固定指纹。
8. **`RemovePasswords` 未清理已关闭会话；并发增删凭据会丢标记刷新**
   （`flowtls/listener.go`）
   - 删除凭据时同步从 `byAddr` 移除受害者会话；`AddPasswords`/`RemovePasswords`
     与 ISN 标记/防火墙刷新用 `credsMu` 串行化（`refreshMarksLocked`）。

#### P2（边界与资源）

9. **IPv6 通配伪装站被强制改绑 IPv4**（`flowtls/masquerade.go`）
   - `NewMasquerade` 只把空 host 转 `0.0.0.0`，保留 `"::"`，避免 IPv6 探测看到
     「TCP 可连、TLS 不应答」。
10. **`TcpClock.Observe` 允许时间戳回退**（`flowtls/packet.go`）
    - 按 RFC 7323 PAWS 单调规则忽略乱序旧包的 TSval，防止回包 `TSecr` 回退特征。
11. **`Session.LocalAddr` 未使用会话 `localIP`**（`flowtls/session.go`）
    - 多 IP 主机上 `LocalAddr` 与 `appendSegmentLocked` 实际源地址不一致；现优先
      会话 `localIP`。
12. **握手单包缓冲 `wPkt` 从未预分配、收包交接队列无字节上限**
    （`flowtls/session.go`、`flowtls/listener.go`、新增 `flowtls/frame_budget.go`）
    - `wPkt` 在构造会话时预分配；交接队列保留 8192 帧深度，同时加 32MB 字节预算，
      避免慢会话阻塞 `deliver` 时被 GRO 大帧撑到数百 MB。

#### 面板 / 订阅 / 证书校验（与 anytls 定义对齐）

13. **v2board「允许不安全」定义以 anytls 为准**（`v2board` +
    `flowtls/quic` + `sing-box` + 订阅插件 + PassWall）
    - anytls 的定义：`insecure=1`（面板「是」）→ **不校验服务端证书**；
      `insecure=0`（面板「否」）→ **要求校验证书**；`server_name` 在校验时作为
      TLS ServerName。
    - v2board：`v2_server_flowtls` 补 `insecure` 列（`install.sql`/`update.sql`，
      默认 1 兼容旧部署的「不校验」历史行为；选「否」保存后为 0），
      `FlowtlsController` 验证 `required|in:0,1`，`buildFlowtls` 输出顶层
      `insecure` 布尔，`Helper::buildFlowtlsUri` 输出 `insecure=1/0`，缺列时
      回退默认 1。
    - sing-box：`FlowTLSOutboundOptions` 新增 `Insecure *bool`（`json:"insecure"`）；
      `insecure=true` 不校验证书，`insecure=false` 用 `sni`（为空时用 server）
      作为 `ServerName` 校验证书；未填保持历史默认不校验，兼容旧配置。
      出站通过 `flowtls/quic.ClientTLSConfigFor` 传给内层 QUIC。
    - 服务端：sing-box inbound 复用 `masquerade` 证书、V2bX `core/flowtls`
      复用 `CertConfig` 证书作为内层 QUIC 证书（加载失败时回落自签），
      这样「允许不安全=否」可以真正完成证书链校验；自签场景必须选「是」。
    - 订阅插件 `plugin-node-convert.js`、PassWall 补丁包同步解析/透传
      `insecure`（`insecure=1/0` 或 `allow_insecure=1/0`），并新增 PassWall
      「允许不安全」字段与出站映射。
    - `sni` 说明更新：既是伪 ClientHello 的 SNI，也是内层 QUIC 严格校验时的
      `ServerName`（填错域名在 `insecure=false` 时会校验失败，`insecure=true`
      时不影响连接）。
    - 回归测试：`flowtls/quic/tls_test.go`（映射语义 + 真实 QUIC 握手严格失败/
      宽松成功 + 证书文件加载）、`sing-box/protocol/flowtls/outbound_test.go`、
      `flowtls/transport_v25_test.go`、`flowtls/quic/udp_v25_test.go`、
      PassWall `scripts/luatest.lua`。

### 验证

- `cd flowtls && go test -race ./...`：PASS（含新增测试）
- `cd sing-box && go test -race ./protocol/flowtls/...`：PASS
- `make platforms`（8 个平台组合）：PASS
- `bash docs/interop_check.sh`：PASS
- `bash docs/leak_check.sh`：PASS
- `cd V2bX && GOEXPERIMENT=jsonv2 go test -tags "flowtls flowtls_olddeps" ./core/flowtls/`：PASS
- PassWall `lua scripts/luatest.lua .`：全部通过
- `php -l`（v2board 改动文件）与 `node --check plugin-node-convert.js`：PASS

## 2026-12-13 (北京时间) — 1.14.4-rev.24

### 修复：FlowTLS 核心传输层与适配层全量深度审查（15 项 Bug 修复）

**wire format 未改动**（冻结向量门禁 `docs/interop_check.sh` 100% 通过），两端无需破坏性切换，可平滑升级。

#### P0（致命：崩溃 / 静默丢数据 / 全服断连 / 32 位瘫痪）

1. **客户端 UDP `udpConn.readDeadline` 未初始化导致 `close(nil)` panic**（`flowtls/quic/udp.go`）
   - `ListenPacket` 构造 `udpConn` 漏写 `readDeadline: pipe.MakeDeadline()`，触发任意读超时时对 nil channel 调用 `close` 直接崩溃客户端进程；现已补齐初始化，并修复域名默认目标回包返回 `nil` 地址、4-in-6 目标未 `Unmap()` 误编成 `ATYPIPv6` 的问题。
2. **4 处流写包装部分写超时返回 `(n, nil)` 导致 sing-box 静默丢弃尾字节**（`flowtls/quic/client.go`、`sing-box/protocol/flowtls/inbound.go`）
   - `StreamConn.Write`、`stalledLocalConn.Write`、`streamConn.Write`、`stalledPeerConn.Write` 原实现在部分写后超时直接返回 `(n, nil)`，违反 `io.Writer` 契约；而 sing-box 的 `ExtendedWriterWrapper.WriteBuffer` 忽略 `n` 并立即 `Release()`，造成剩余 `p[n:]` 永久丢失（TCP 字节流损坏）。现改为内部循环写满（有进展即重置超时继续写，关闭后立即退出）。
3. **32 位 Linux（`linux/arm` / `linux/386`）`sendmmsg`/`recvmmsg` 结构体 ABI 布局错误**（`flowtls/socket_linux_32.go`、`flowtls/socket_linux_64.go`、`flowtls/socket_linux.go`）
   - 此前所有架构共用 64 位 `msgHdr`/`mmsgHdr`/`iovec`（含 4 字节填充与 `uint64` `size_t`），导致 ARMv7 路由器等 32 位 Linux 上 `sendmmsg` 读到 `msg_iov = NULL` 数据面瘫痪。现按 32/64 位架构拆分精确内核 ABI 定义并新增 `unsafe.Sizeof` 单测校验。
4. **服务端动态增删凭据时 `nftServerScript` 执行 `flush set` 导致全服掉线**（`flowtls/rules.go`）
   - 移除 `nftServerScript` 的两条 `flush set`，避免运行期 `AddPasswords`/`RemovePasswords` 或双栈同端口启动清空所有在线客户端四元组（条目自带 `timeout 10m` 会自动回收）。

#### P1（高危：并发竞态 / 乱序重传 / 握手与协议状态机 / Windows 并发安全）

5. **消除双协程并发读同一个 `recvFD`**（`flowtls/session.go`、`flowtls/listener.go`）：主循环不再直接调用 `raw.recvAvailable`/`raw.recvBatch`，仅由唯一读子协程顺序读 socket 并送入 `frames`，主循环从 `frames` 顺序排空，消除突发流量乱序、握手 SYN/首包错杀与 WinDivert `lastAddr` 竞争。
6. **修复服务端 5ms 延迟 ACK 心跳失效**（`flowtls/listener.go`）：用 `pendingAck` 集合替代批末清空的 `touched` 切片，未满 40ms/2 包的会话保留至心跳触发补发后才移除。
7. **修复客户端握手第 3 包（ACK）与伪 ClientHello 乱序**（`flowtls/client.go`）：`handleSYNACK` 将纯 ACK 与伪 `ClientHello` 同步顺序经 `raw.Send` 发出，避免 `ClientHello` 抢跑。
8. **修复服务端首包未推进 `peerSeq`**（`flowtls/listener.go`）：`handleFirstPacket` 以首包末尾推进 `peerSeq`（`peerISN` 仍单独保留供四元组复用判据），消除 `ServerHello` 漏确认及 `HandshakeNone` 下 50% 概率 `Ack` 卡死在 `1`。
9. **修复 Windows WinDivert 并发发送无锁共享 `sendOv`/`sendEvent`/`txBuf`**（`flowtls/socket_windows.go`、`flowtls/windivert_windows.go`）：发送/回注路径加 `sendMu` 串行化，补 `runtime.KeepAlive(addr)`，修正 `SendBatch` 返回包数而非字节数。
10. **修复 `exchangeSYN` 读写 `s.ipid` Data Race、`rawSocket.Close` 并发关 fd 竞态及 `Send` 缺少 `EINTR/ERESTARTSYS` 重试**（`flowtls/client.go`、`flowtls/socket_linux.go`）：`rawSocket` 分离 `sendMu`/`recvMu` 并配 `SO_SNDTIMEO(2s)`/`SO_RCVTIMEO(100ms)`，`Listener.recvLoop` 读协程纳入 `wg` 防止泄漏，`txLoop` 按实际 `sent` 记账。

#### P2（中危：边界 Panic / Deadline 语义 / 防火墙与 Outbound 生命周期）

11. **`BuildPacketInto` 与 Linux `Send`/`SendBatch` 4-in-6 地址 `Unmap()` 防 `As4()` panic，IPv6 复用缓冲清零 `out[1:4]`**（`flowtls/packet.go`、`flowtls/socket_linux.go`）。
12. **`Session.SetReadDeadline` 改为可唤醒信号机制**（`flowtls/session.go`），提前缩短或立即超时时可立刻唤醒阻塞中的 `ReadFrom`。
13. **服务端 UDP `inboundPacketConn` 的 `onDestroy` 仅在表项仍为自身时删除，避免误删同名新会话；补齐 `SetDeadline`**（`sing-box/protocol/flowtls/inbound.go`）。
14. **客户端 nft SYN 记账按 `(server, magic)` 独立建链避免同机多密码互相覆盖；`HandshakeNone` 预插集合元素；`iptables` 回落补齐 `OUTPUT NOTRACK` 并去重 `--rcheck`**（`flowtls/rules.go`、`flowtls/client.go`）。
15. **`defaultRoute()` 校验掩码 `00000000` 与 `RTF_UP`；`Outbound.Close()`/`InterfaceUpdated()` 取消并作废在途拨号；`Listener.acceptCh` 改非阻塞防止拖死全局 `recvLoop`；修正 `socket_stub.go` 支持 `windows/arm64` 编译**。

## 2026-12-04 (北京时间)

### 修复：V2bX 构建里 `lost=` / `loss_pct=` 恒为 0（`OnCongestionEventEx` 签名不匹配）

**wire format 与协议行为未改动**，但**改变了 Brutal 的窗口计算**（见下）。

#### 症状

V2bX 的 flowtls 节点在 debug 下：

```
flowtls: QUIC 路径统计 peer=... rtt=75ms srtt=74ms cwnd=3714400 inflight=10796
        sent=148076 lost=0 loss_pct=0 win_cap=25000000 conns=2
```

`sent` 一路涨，`lost` 恒 0；且 `cwnd` 恰好等于
`win_cap × srtt × 2 = 25e6 × 0.074 × 2 ≈ 3.7MB`，正是 `ackRate = 1.0`
时的退化值。

#### 根因

`flowtls/quic/compat_old.go`（V2bX 构建加 `-tags flowtls_olddeps`）把
`OnCongestionEventEx` 的 `eventTime` 写成了 `time.Time`，而 V2bX 的
`replace` 把 quic-go 钉在 **v0.55.0-sing-box-mod.2**，该版本的
`congestion.CongestionControlEx` 要求 `monotime.Time`。

quic-go 的 `SetCongestionControl` 用**运行时类型断言**：

```go
if ccEx, isEx := cc.(congestionExt.CongestionControlEx); isEx {
    h.congestion = &ccAdapterEx{ccEx}
} else {
    h.congestion = &ccAdapter{cc}   // ← 这里，静默退化
}
```

断言失败不报错，于是 Ex 回调永不触发：

- 外层 `brutalSender.lostPackets` 永不累加 → `lost=0`、`loss_pct=0`；
- 内层 Brutal 的 `updateAckRate` 永不调用 → `ackRate` 恒 1.0，
  窗口少了「按丢包补偿」的 1/0.8 倍（丢包链路上偏保守）。

主仓（sing-box 侧，quic-go v0.61 + `compat_new.go`）用的是
`monotime.Time`，一直是正确的 —— 所以同一条链路在 sing-box 部署里
`lost` 有数字，在 V2bX 里没有。

#### 修法

1. `compat_old.go`：签名改为 `monotime.Time`，调用 sing-quic v0.6 的
   `BrutalSender` 时用 `eventTime.ToTime()` 转回 `time.Time`
   （它只用 `Unix()` 做 1 秒槽位分桶）。
2. 两个 compat 文件都加**编译期断言**，让签名错误再也不可能静默通过：

```go
var _ congestion.CongestionControlEx = (*brutalSender)(nil)
```

加断言后用 V2bX 的真实依赖编译会直接报错（`have time.Time / want
monotime.Time`），改完即通过。

#### 验证

| 检查 | 结果 |
|---|---|
| `cd V2bX && go build -tags "flowtls flowtls_olddeps" ./core/flowtls/` | 通过（断言在） |
| 加断言的旧代码同命令 | **编译失败**，错误正是签名不匹配 |
| `cd flowtls && go build ./... && go test ./quic/` | 通过（v0.61 路径） |

#### 生效前提

线上 `vb` 容器里的二进制是本次修复**之前**构建的，需要重新构建镜像
（CI 或本地交叉编译）并重启容器，`lost=` 才会开始有真实数字。

## 2026-12-04 (北京时间)

### 路径统计日志**不做节流**（回滚上一版的节流改动）

**wire format 与协议行为未改动**。

#### 决定

`OnStats` 每 2 秒 × 每个连接直接打一行，**不加任何过滤**。
上一版按「字段变化阈值」做过节流，已回滚。

#### 为什么不能用阈值节流

debug 的用途就是**实时观察**。而按阈值过滤恰好会把最需要看的场景滤掉：

- **缓慢恶化**：RTT 每 2 秒只涨 1ms，十分钟后翻倍 —— 每一条采样都
  「没超过 30ms 阈值」，于是全程静默，等你发现时已经晚了；
- **按比例抽样**（每 N 次打一次）更糟：会在故障瞬间正好遇到采样，
  偏偏丢掉那一条。

「只在有变化时打」听起来合理，实际是**用统计显著性换掉了观测连续性**，
而 Debug 级存在的意义正是后者。

#### 日志量靠**级别**控制，不靠内容过滤

默认 `Log.Level=error` 时这行根本不产生，开销为零。
只有排查时手动调到 `debug`，此时全量输出是**预期的**：

| 场景 | 每天 | 150 MB（50m×3）能撑 |
|---|---|---|
| `error`（生产默认） | ≈ 0 | 永不轮转 |
| `debug`，1 客户端常连 | ~10 MB | 15 天 |
| `debug`，10 客户端常连 | ~100 MB | 1.5 天 |

即使 10 客户端 debug 常开，一天半才轮转一次 —— 排查窗口足够。
真嫌转得快就把 `max-size` 调大，而不是去改日志内容。

#### 替补方案（如果确实需要长期 debug）

不要改代码，用 `docker logs --since/--tail` 限定范围，或
`docker logs -f vb | grep "QUIC 路径统计" > /tmp/rtt.log` 单独落盘，
保留期由你自己控制。

## 2026-12-04 (北京时间)

### 补齐 V2bX flowtls 的连接级与 QUIC 路径统计日志

**wire format 与二进制协议行为未改动**，只加日志。

#### 症状

`Log.Level` 调到 `debug` 也看不到 flowtls 的任何连接信息，只有
「防火墙规则」「节点已启动」「已追加 N 条凭据」三类。而同机 hysteria2
节点有 `inbound connection to <target>`，8443 那条 sing-box 链路也有
`flowtls: QUIC 路径统计 ...`。

#### 根因

V2bX 的 `core/flowtls/` 里 `acceptLoop` / `serveConn` / `serveStreams` /
`handleStream` **一条日志都没有**；且 `ftquic.ServerOptions.OnStats`
从未赋值（默认 nil，每 2 秒的统计直接被丢弃）。
实现写在库里、宿主忘了接线 —— 与第 177 条「伪装站住在库里」是同一类问题。

#### 补齐（级别与格式对齐其它 core）

Info（常开，与 hysteria2 的 `inbound connection` 同级别）：

- `flowtls: 新连接` — `peer` / `user`，确认客户端到底有没有连上来
- `flowtls: 连接结束` — `peer` / `user` / `elapsed`，
  频繁秒级断开意味着 IM 层握手失败，而不是空闲回收
- `inbound connection to <target>` — 逐条代理流的目标地址（**原样沿用
  这个措辞**，这样 vb 里 flowtls 与 hysteria2 的日志可以同一条 grep）

Debug（量大，排查时开）：

- `flowtls: QUIC 路径统计 peer=.. rtt=.. srtt=.. cwnd=.. inflight=..
  sent=.. lost=.. loss_pct=.. win_cap=.. conns=..`
  **字段名与顺序逐字对齐 sing-box 适配层的 `onStats`**：同一次统计在
  两个宿主里长得不一样，运维就得学两套
- `flowtls: UDP 会话建立` — `target` / `sid`，UDP 通不通的唯一线索

#### 真机验证（44441）

```
INFO  flowtls: 新连接 peer=198.51.100.18:3889 user=...
INFO  inbound connection to www.cloudflare.com:443
INFO  inbound connection to 203.0.113.119:443
DEBUG flowtls: QUIC 路径统计 peer=198.51.100.18:3889 rtt=72ms srtt=72ms
      cwnd=1800550 inflight=0 sent=24623 lost=0 loss_pct=0
      win_cap=12500000 conns=2
```

TCP 三次全 200、UDP ASSOCIATE 成功；`win_cap=12500000` 证实 Brutal 协商
到了 min(100 Mbps 本端, 100 Mbps 对端) = 100 Mbps ≈ 12.5 MB/s，
不是配置原值 —— 这正是这条日志的价值。

## 2026-12-04 (北京时间)

### 版面变更：FlowTLS 端口 2053 → 44441（部署侧，无代码改动）

面板里把节点端口从 2053 改成了 44441（443/8443 在国内出口被拦，
见「已知限制」）。切端口时踩到一个**上游 bug**：vb 进程直接 panic
重启 —— 根因与修法记在下面「面板改节点配置会让 vb 进程 panic 退出」。
V2bX 侧已修（`core/selector.go` / `node/task.go` / `node/controller.go`）。

切端口后实测：伪装站 `HTTP=200` / `Server: nginx` /
证书 `CN=outlook.live.com`；外网探测 200；隧道 socks5 三次全部 200
（0.18~0.27s，出口 `loc=SG`）；订阅链接已同步为新端口。

## 2026-12-04 (北京时间)

### 全量代码审查（今日改动）—— 修 4 个缺陷

审查范围为今天全部提交：flowtls 库（IPv6/动态用户/masquerade）、
sing-box 适配层、V2bX `core/flowtls`、v2board PHP、passwall 补丁包、
`plugin-node-convert.js`。**wire format 未改动**，rev.23 ↔ 本次可互通。

#### 1. `flowtls/masquerade.go`：`Serve()` 可能忙循环（吃满一个核）

原实现是 `Accept` 出错 → `isClosed()` 为 false → `continue`。
而 `Close()` 的顺序是「先关 listener、再置 `conns = nil`」，
两步之间 `isClosed()` 仍返回 false，那一瞬间 `Accept` 会持续返回
同一个错误，循环空转；若 listener 因外力失效（fd 被关）则永久忙等。

改为 `errors.Is(err, net.ErrClosed)` 直接退出 + 100ms 退避兜其它错误。
新增 `masquerade_lifecycle_test.go` 三条断言钉住：`Close` 后 `Serve`
必须返回、端到端 TLS 能拿到含 `Server: nginx` 的 200、缺证书必须报错。

#### 2. `V2bX/core/flowtls/node.go`：AddNode 与 DelNode 的竞态

原顺序是「先写入 `f.nodes` → 启动 acceptLoop → 启动伪装站」。
面板若在中间删节点：`DelNode` 取到 `n`（此时 `n.masq` 还是 nil）、
`close()` 返回，随后 AddNode 继续起一个**没人持有**的监听 ——
端口泄漏，且重建同名节点时 bind 失败（日志只说「伪装站启动失败」）。

改为「acceptLoop → 伪装站 → 最后注册」，借 `f.mu` 建立 happens-before，
`DelNode` 看到的 `n.masq` 一定是最终值（同时消除无锁读字段的竞争）。

#### 3. `plugin-node-convert.js`：排序锚点在两种真实场景下必错

改用「下标锚点优先、名字兜底」（`__afterIndex` / `__after`）：

- **vmess 链接没有 `#`**（名字在 base64 JSON 的 `ps` 里），
  按名字找不到锚点 → flowtls 被插到更早的位置；
- **面板允许重名节点**（两个都叫「香港」），`findIndex` 永远命中第一个。

下标锚点 = 「前面出现过多少条非 flowtls 链接」。
Clash 输出只是去掉 mihomo 不认识的协议，其余顺序与分享链接列表一致，
所以两边同一个序号指向同一个节点（实测面板 26 条 → clash 25 条）。

另修：连续两个 flowtls 时锚点必须加 `pending`（已产出的 flowtls 数），
否则第二条会插到第一条**前面**（实测 `A1,FL1,FL2` → `A1,FL2,FL1`）。

#### 4. `sing-box/protocol/flowtls/inbound.go`：无用的 `cancel` 变量

`DelUsers` 里 `cancel := h.cancel` 后接 `_ = cancel`，是遗留物。
删掉并补注释说明「为什么不能在这里 cancel 整机上下文」。

#### 验证

| 项 | 结果 |
|---|---|
| 库层 `go vet` / `go test -race` | 通过 |
| 冻结向量门禁 `interop_check.sh` | PASS（3/3） |
| 泄露检查 `leak_check.sh` | PASS |
| 跨平台编译 `make platforms` | 8/8 通过 |
| masquerade 单测（7 条） | 通过 |
| 插件排序回归（6 例，含 vmess/重名/连续） | 6/6 通过 |
| 插件端到端（真实订阅 26 条 + 三个导出钩子） | 全部一致 |
| V2bX 完整构建 | 通过 |
| v2board PHP `php -l` | 无语法错误 |
| passwall lua / shell | 无语法错误 |

**已知环境限制**（非本次引入，已用 stash 对照确认）：本机 `make build`
失败于 `with_tailscale` 下 `go-json-experiment/json` 版本不匹配，
改动前后现象一致；CI 上 rev.23 构建成功即为该路径可用的证据。

## 2026-12-04 (北京时间)

### 修复：GUI for sing-box 订阅不到 FlowTLS 节点（插件，无版本变更）

**wire format 与二进制均未改动**，只改 `plugin-node-convert.js`。

#### 症状

GFS 里订阅更新成功、其它节点都在，唯独没有 FlowTLS。

#### 根因（与解析无关）

GFS 新建订阅时**默认请求头就是 `User-Agent: clash.meta/mihomo`**
（源码 `stores/subscribes.ts` 的 `getSubscribeTemplate` 里写死），
面板对 clash 只能输出 mihomo 认识的协议 —— flowtls 不在其中。
于是 `onSubscribe` 收到的 `proxies` 里**从来没有过 flowtls**，
原实现「从内容里挑出 flowtls 链接」再完美也挑不到。

实测证据：把面板返回的 26 行原始链接喂给 proxy-utils，日志明确打出
`ERROR: Failed to parse line: flowtls://...`，结果只剩 25 个节点 ——
与用户截图完全一致（AnyTLS 6 + Hy2 9 + Hy 10）。

#### 修复

`onSubscribe` 在「本次订阅内容不含 flowtls」时，用 `User-Agent: v2rayN`
**再抓一次同一份订阅**（面板对这种 UA 返回 base64 分享链接列表，
里面有 `flowtls://`），只取其中的 flowtls 行：

- 请求头**沿用订阅自己的配置**再覆盖 UA（面板常用自定义 token 头鉴权）；
- 不传 `Proxy`，交给 GFS 补全局默认值，避免写死直连；
- 抓取失败只影响 flowtls：打 Warn、其它节点照常导入、**不清老缓存**；
- 只有确实「抓到了但没有 flowtls」才清缓存（面板删节点要能体现）；
- base64 输入（用户改过 UA）走 in-band，**不产生额外请求**。

顺带修的两处：

- `ProxyUtils.parse` 在单条链接时可能返回**单个对象**而不是数组，
  后面所有 `.some/.forEach/.push` 都假设数组 → 统一归一化；
- 「导出为 URI」把 proxy-utils 的整段 base64 与明文 flowtls 链接拼在一起，
  客户端只可能认其中一种 → 先解 base64 再追加，输出真正的「链接列表」。

#### 追加修复：排序错位 + 每次更新都提示

用户反馈两点：**节点顺序乱了**、**每次更新都提示「已导入 N 个 FlowTLS 节点」**。

排序：原实现一律 `proxies.push(...)` 追加到末尾，而面板是有序的
（`v2_server_*.sort`），本次实测 `FlowTLS-新加坡` 的 `sort=0` 是**第一条** ——
追加正好错到最远。改为按**锚点**插回原位：

- 解析时给每个节点记 `__after`（同一份订阅里它前面那条链接的名字）；
- 名字比下标稳：Clash 输出会过滤掉 mihomo 不认识的协议，两边条数不一定相同；
- `__after` 为空串表示「面板第一条」→ 插到 0；字段缺失（旧缓存）才追加末尾；
- 连续两个 flowtls 时锚点要前移，否则顺序被颠倒。

提示：改为与上次状态比对，**只在变化时**提示并落盘。
状态只记「抓取是否成功 + 节点名列表」—— 节点换端口/换密码不该触发提示，
排查时也不用被几条重复 toast 干扰；内容没变就不写 flash。

#### 验证

用真实订阅 + 真实 `proxy-utils.esm.mjs` 在 Node 里复现 GFS 的调用方式
（模拟 `window.Plugins`）：

| 用例 | 结果 |
|---|---|
| flowtls 在第 0 / 1 / 3 / 5 位 | 输出顺序与面板逐条一致 |
| 连续两个 flowtls | 不颠倒 |
| 真实订阅 26 条端到端 | **完全一致** |
| 第 1 次更新 | 提示 1 个节点 |
| 第 2、3 次（内容没变） | 静默，不写盘 |
| 面板新增 1 个 | 提示 2 个，顺序正确 |
| 面板删光 | 静默，缓存清掉 |
| ExportAsSingBox / ExportAsURI | 顺序均与面板一致（26 条） |

#### 附带确认

服务端 sing-box 格式（`UA: sing-box <版本>`）以外的请求走 `SingboxOld`，
它没有 anytls / flowtls 分支——这是**对的**：旧核心（<1.12.0）本来就不支持
这两个协议，下发只会让核心拒绝启动。所以插件必须自己兜底，不能指望服务端。

## 2026-12-04 (北京时间)

### 伪装站下沉到库 + V2bX 启用同端口网页伪装（rev.23）

**wire format 未改动**：记录布局、AAD、HKDF 参数、nonce 布局、ISN 标记
语义全部不变，rev.22 ↔ 本次可互通。

#### 为什么动这个

伪装站（同端口真证书网站）此前**只**在 `sing-box/protocol/flowtls/`
里实现。V2bX 走的是自己的 `core/flowtls`，完全拿不到这份能力，
于是面板下发到 vb 的 flowtls 节点**没有伪装站**——端口上「TCP 能连、
TLS 不应答」，主动探测一眼就能认出来。这正是本协议最怕的指纹。

#### 1. 实现下沉到库（`flowtls/masquerade.go`，新文件）

伪装站是**协议的一部分**，不是某个宿主的特性：探测方看到的响应
必须与「这是个普通 nginx」完全一致，两份实现迟早会在响应头、
超时、404 页上走偏，而「外观不一致」本身就是线索。所以：

- 新增 `MasqueradeConfig{SiteDir, CertificatePath, KeyPath}`；
- 新增 `Masquerade` 类型与 `NewMasquerade(host, port, cfg, logger)`、
  `Serve()`、`Addr()`、`Close()`、`BuiltinIndexHTML()`；
- 内置页用 `//go:embed web/index.html`，内容**就是 nginx 默认欢迎页**。
  用自建页面会成为跨部署的公开指纹，所以不自己画；
- 行为与原 sing-box 实现逐条对齐：TLS 1.3 + ALPN `http/1.1`；
  `Server: nginx` + `Cache-Control: public, max-age=300`；
  `/robots.txt` → 200（`Allow: /`）、`/favicon.ico` → 204、
  非 GET/HEAD → 405；16KB 请求头上限、30s 连接超时、支持 keep-alive。

`sing-box/protocol/flowtls/masquerade.go` 从 329 行缩到 20 行薄封装
（只把 `option.FlowTLSMasqueradeOptions` 搬成 `ft.MasqueradeConfig`），
`inbound.go` 的 `h.masq` 类型改为 `*ft.Masquerade`，调用
`m.Serve()` / `h.masq.Close()`。原来的 25 行单测搬进库
（`flowtls/masquerade_test.go`，4 个用例：内置页 = nginx 首页、
特殊路径、site_dir 优先且拒绝目录穿越、HTTP 头结束位置）。

#### 2. V2bX 接线（`core/flowtls/node.go`）

`AddNode` 在隧道就绪后调 `startMasquerade(listenIP, port, CertConfig)`：

- 证书来自节点配置的 `CertConfig.CertFile/KeyFile`（与其它协议同一份）；
- **默认开启**：有证书就起站点，没证书记一条 Warn 说明「主动探测可直接
  识别」，节点照常只跑隧道；
- **失败不影响节点**：证书路径写错、端口被占都只记日志。放在隧道之后
  是刻意的——不能让一个伪装站把整台机器的代理打挂；
- `close()` 先关伪装站再关隧道，否则残留的监听会让重建节点时端口冲突；
- 启动日志多一个 `masquerade=true/false` 字段，方便一眼确认。

## 2026-12-04 (北京时间)

### IPv6 支持 + 动态用户 + 面板（V2bX / v2board）对接

**wire format 未改动**：记录布局、AAD、HKDF 参数、nonce 布局、ISN 标记
语义全部不变（ISN 在 IPv4/IPv6 上是同一个字段），rev.20 ↔ 本次可互通。

#### IPv6

1. **报文层双栈**（`flowtls/packet.go`）。`ParseFrame` 按 EtherType 分发：
   0x0800 → IPv4（20 字节头，分片丢弃），0x86DD → IPv6（40 字节固定头，
   **带扩展头一律拒绝**）。构包 `BuildPacketInto` 按地址族写头：
   IPv6 没有校验和/ID/DF，TCP 伪头是 40 字节（源16+目的16+长度4+零3+协议1）。
   共用 `parseTCPHeader` 与 TCP 校验和计算，避免两个地址族解析走样。
   **分流不需要第二套机制**：ISN 标记在 TCP 头里，与 IP 版本无关。

2. **收发层**（`flowtls/socket_linux.go`）。一个 `rawSocket` 只服务一个地址族
   （要双栈请配两个 inbound，与 sing-box 其它协议一致）：
   - 接收：AF_PACKET 按族绑 `ETH_P_IP` / `ETH_P_IPV6`；
   - 发送：IPv4 维持 AF_PACKET 优先（性能），**IPv6 恒走
     `AF_INET6 + IPPROTO_RAW + IPV6_HDRINCL`** —— v6 的下一跳 MAC 要靠 NDP，
     而 `/proc/net/arp` 只有 v4 条目；AF_PACKET 发 v6 需要自己实现邻居发现，
     成本远大于收益（内核替我们做，代价是多走一遍 IP 层）。
   - `localIPFor` 按族建 socket（v6 用 AF_INET6），源地址族不匹配时强制
     重新探测：v6 隧道里填 v4 源地址会写出 `::ffff:a.b.c.d`，对端无法回包。

3. **服务端地址选取修正**（`flowtls/listener.go`）。原来无条件用 8.8.8.8
   探测出口，在「只有 link-local / 还没配全局 v6」的机器上直接
   `network is unreachable`，连 `listen: ::1` 的本机联调都起不来。
   现在：源地址优先用 `listen` 的具体地址，探测目的也优先用它；
   只有 listen 是通配地址时才用公网地址逼出默认路由。

4. **防火墙**（`flowtls/rules.go`）。nft 服务端脚本**双栈**：同端口同时写
   `ft_<port>`（ipv4_addr）与 `ft6_<port>`（ipv6_addr）两个集合，
   每条凭据两对规则（`meta nfproto ipv4/ipv6` + `ip saddr`/`ip6 saddr`）。
   iptables 回落按族切 `iptables`/`ip6tables`，u32 偏移 v4=24、v6=44
   （IPv6 固定头多 20 字节）。客户端的 `ip daddr`/`ip6 daddr` 与集合类型
   都按服务端地址族生成。

5. **适配层**（`sing-box/protocol/flowtls/`）。`listen` 接受任意 IPv4/IPv6
   地址；`local_ip` 同样；客户端 `resolveServer` 支持 v6 与只含 AAAA 的域名。

#### 动态用户（面板必需）

6. **凭据表支持运行期增删**（`flowtls/listener.go`）。`userTable` 加读写锁，
   `Listener` 新增 `AddPasswords` / `RemovePasswords`：
   - 幂等（面板可能重复下发全量列表）；
   - 增删后**重算 ISN 标记并重写防火墙** —— 少了这步新用户的 SYN 在内核层
     就被 RST，而服务端日志里只有「没有新连接」；
   - 删除时**主动关闭使用该凭据的会话**（密钥已在内存里，不关就是计费漏洞）。
   `isnMarks` 改成 `atomic.Pointer` 快照（收包热路径读，另一个协程写）。
   显式配置的 `isn_mark` 在增删时保持不变（兼容冻结部署）。

7. **`dynamic_users` 开关**（`flowtls/config.go` + `option/flowtls.go`）。
   为 true 时允许零凭据启动（先监听、随后加用户），并保证**空表 = 全拒**
   （鉴权仍逐包 AEAD）。静态配置仍强制要求至少一条密码，
   否则「忘了写 password」会变成没有任何提示的不可用服务端。

8. **连接身份**（`flowtls/session.go` + `quic/server.go`）。
   `Session.CredentialPassword()` 与 `quic.Server.CredentialOf(conn)` 暴露
   「这条连接用的是哪条凭据」，sing-box 适配层把它填进 `metadata.User`。
   这是面板按用户计费/限速的唯一入口；明文只用于身份映射，**不进任何日志**
   （flowtls 自己的日志仍只用 authID 派生的 uXXXXXXXX）。

#### sing-box 子模块

9. **动态创建的 inbound 当场启动**（`sing-box/adapter/inbound/dynamic_start.go`
   + manager.go 两行）。上游假设 inbound 全部来自配置文件，Create 只构造不启动；
   面板在 Box.Start 之后才 Create 节点，那批 inbound 会静静躺着永不 listen
   （现象：「面板显示在线，客户端连不上」，日志无错误）。用**新文件**补齐
   同样的语义，`git subtree pull` 不冲突。

10. **`flowtls_olddeps` 构建标签**（`flowtls/quic/compat_*.go`）。
    V2bX 依赖 sing-box 1.13 生态（quic-go v0.55 / sing v0.8 / sing-quic v0.6），
    而 FlowTLS 主仓是 v0.61 / v0.9 / v0.7。三处 API 差异（Brutal 构造签名、
    拥塞事件时间类型、`InitialPacketSize`）全部收进两个 8 行文件；
    V2bX 构建加 `-tags flowtls_olddeps`，主仓默认路径不变。

#### 面板对接

11. **v2board**（`v2board` 仓库）：新增 `ServerFlowtls` 模型、
    `FlowtlsController`（save/drop/update/copy）、4 条后台路由、
    `ServerService` 三个查询、`UniProxyController::config` 的 `flowtls` 分支、
    `CacheKey` 三个键、建表 SQL（install/update）、后台页签与表单
    （`update-flowtls.sh` 一键更新）。
    **节点不下发 password**：凭据按用户下发（uuid 即密码），
    否则所有用户共用一条凭据，计费与限速整体失效。
    订阅生成（Singbox）新增 `buildFlowtls`，**不输出 tls 块**（外层是伪 TLS）。

12. **V2bX**：新增**独立 core**（`core/flowtls/`），与 `core/hy2` 同构。
    为什么不塞进 `core/sing`：实测把 sing-box 换成 1.14 后，上游移除了
    `Inbound.AddUsers` / `InboundManager.Remove` / `RealityOptions.Xver`，
    V2bX 的整棵依赖树（含 xray、sing-tun）也会因为 quic-go/qpack 升版本
    而编译失败。独立 core 只依赖 flowtls 库本身：
    `AddNode` 建监听、`AddUsers` 加凭据、`DelUsers` 吊销并断连、
    双向计数上报、限速走 `limiter.CheckLimit`、UDP 走 DATAFRAM 会话表。

#### 已知限制（新增）

- 一个 flowtls inbound 只服务一个地址族；双栈请配两个 inbound
  （同端口不同 listen 地址，或不同端口）。
- IPv6 发送恒走 IPPROTO_RAW，吞吐低于 IPv4 的 AF_PACKET 路径
  （IPv4 已有的性能结论不适用于 v6）。
- IPv6 报文带扩展头一律不解析（本协议从不发送扩展头）。

## 2026-11-30 (北京时间)

### 全量代码审查修复 + rev.20 发行

**wire format 未改动**：记录布局、AAD、HKDF 参数、nonce 布局全部不变，
rev.19 ↔ rev.20 可互通（冻结向量门禁 `docs/interop_check.sh` 通过）。
**但两端都建议升级**：第 1~4 条缺陷服务端与客户端都有。

审查范围：`flowtls/`（主模块 + quic）、`sing-box/protocol/flowtls/`、
`sing-box/option|constant`、`passwall-flowtls-patchpackage/`、`docs/DESIGN.md`。

#### 修复（按严重程度）

1. **服务端 SYN-ACK 的 ISN 与会话起始 seq 不一致**（`listener.go handleSYN`）。
   原实现把「打标记前」的随机值存进 `pending.ourISN`，却在发送前才对局部
   变量 `ApplyISNMark` 并写进 SYN-ACK；而会话首字节 seq 取自
   `pending.ourISN + 1`。结果**每一条连接**的服务端→客户端字节流都不是
   `SYN-ACK.seq + 1` 起算，约一半概率还落在「序号回退」一侧（差值 > 2³¹），
   客户端 `handleIncoming` 的窗口判定从此不再前进。虽然当前 `p.Ack` 不被
   任何逻辑读取（纯外观），但这是抓包可一眼判定的协议违规（新连接立即
   乱序/重叠），严格状态防火墙/DPI 可能据此丢弃服务端数据段。
   **修法**：生成 ISN 时就打标记，`pending` 里存的就是线上值；复用条件
   增加 `isnMark` 相等（换凭据不能复用旧 ISN）。
   回归测试：`TestSYNACKSeqMatchesSessionStart`。

2. **客户端 AEAD nonce 只有 32 位随机性**（`codec.go`）。原实现 nonce =
   4 字节随机前缀 + 从 0 开始的计数器，而每次重连都新建 codec：N 次重连
   撞前缀的概率约 N²/2³³（一万次 1.2%，十万次几乎必然），撞上即 GCM
   nonce 复用（可恢复明文与认证密钥）。
   **修法**：计数器初值改为密码学随机 64 位，并把最高位用作方向位
   （服务端固定高半区、客户端固定低半区）—— 两端共用同一个 AEAD 密钥，
   靠方向隔离保证两个方向的计数器区间永不相交。随机性从 32 位扩到 96 位。
   非破坏性：nonce 仍是「4 字节前缀 + 8 字节大端计数器」，布局不变。
   测试：新增 `codec_test.go`（4 条）。

3. **客户端 nft 脚本每次 `Dial` 都 `flush set`，会清掉同机其它隧道的条目**
   （`rules.go nftClientScript`）。集合名按「服务端地址 + 端口」生成（设计
   意图就是同机多实例共享），`EnsureClient` 在每次重连时执行 —— flush 一次
   就让另一条隧道的回程包失去 `input` 侧 DROP 保护，内核开始回 RST，中间
   设备拆 NAT 映射。**修法**：客户端脚本删除 `flush set`（条目本就有 10 分钟
   无流量超时）。
   回归测试：`TestClientNftRulesByServerAddr` 现在断言脚本不含 `flush set`。
   真机验证：同机两个实例 → 集合里 3 个条目共存、并发下载互不影响。

4. **`handleIncoming` 没有真正忽略 RST**（`session.go`）。原实现先更新
   `lastSeenAt`、推进 `peerSeq`，之后才因「载荷为空」返回 —— 与
   AGENTS.md 约束 17 的语义相反：死连接只要被内核 RST 蹭一下，空闲回收就
   被无限推迟；伪 RST 还能把 `peerSeq` 推到任意值，把后续真数据全判成乱序。
   **修法**：函数入口直接丢弃 RST（两个字段都不动）。

5. **`brutalController` 数据竞争**（`quic/brutal.go`）。`SetRate` 在锁内替换
   `entry.cc`，而统计循环在锁外直接读它。改为 `atomic.Pointer[brutalSender]`，
   `loop` 先 `Load` 再使用。

6. **Windows `OVERLAPPED` 放在栈上**（`windivert_windows.go ioctl`）。
   `DeviceIoControl` 返回 `ERROR_IO_PENDING` 后内核会**异步写**这个结构，
   而局部变量的栈帧届时可能已失效（Go 栈会增长/搬移），表现为「Send 成功但
   Recv 永远阻塞 / 握手超时且无日志」。改为 `wdivHandle` 的字段（堆上），
   每个方向一个、每次请求前清零。

7. **`runIPTables` 永不返回 error**（`rules.go`），导致
   `iptablesUnavailable()` 是死代码：缺 iptables / 无权限时用户只看到
   「写入规则失败」。现在「进程根本起不来」会冒泡，报错带上
   「需要 root/CAP_NET_ADMIN，或安装 nftables」。

8. **PassWall 补丁包三处**：
   - `verify/status` 把**所有**匿名 nodes 都算成待修复，而 `apply` 只处理
     `protocol=flowtls` —— 有非 flowtls 匿名节点时永久「需要修复」；
     现在只统计 flowtls 节点。
   - `flowtls_fields.lua` 的 `o = opt(...)` 没有 `local`，会写 PassWall 环境
     的全局 `o`（1_sing-box.lua 的循环也用它）；已声明 `local o`。
   - `flowtls_log.lua` 包装器写死 `function(var)` 并只 `orig(var)`，上游给
     `gen_config` 加参数时会被静默丢弃；改为可变参数转发 `orig(...)`。

#### 删除的死代码

- `flowtls/quic/capped.go`（`cappedBbr` + `windowController`，567 行）：
  按 `PROJECT_PLAN.md` 已停用（Brutal 取代），且带着一个 2 秒 ticker 的
  循环让「看起来还在生效」。`statsInterval` / `PathStats` / `LogStats`
  移到 `brutal.go`（实际使用方）。
- `rules.go` 的 `checkNftClient` / `checkNftServer` / `chainHasRules`：
  从未被调用，且靠 `nft list chain` 文本匹配判断（实测输出在 80 列处折行，
  `@th,48,16 0xf1\n07`，mark 匹配不可靠）。唯一安全做法是每次整批重写
  （`nft -f` 是原子事务），所以直接删除。
- `constant/flowtls.go` 的 `ErrFlowTLSNotImplemented`（P0 骨架占位）。

#### 其它

- `udpNext` 按注释所述改为随机起点（原注释写「同 Rust」但实现从 0 开始）。
- `docs/DESIGN.md` 与实现同步：§2 改为 ISN 低 16 位标记方案（保留
  IP ID / wscale 两代教训）、§3 握手时序补「pending.ourISN 已带标记」、
  §4 salt 改 v3 并补 nonce 方向隔离、§5 换成现行 nft 规则（含
  input 钩子与「不得 flush 集合」的约束）、§7~§10 加「Rust 时代」标注、
  §1 窗口与 IP ID 描述更新。

#### 真链路验证（本机 ↔ sg1，2026-11-30 16:00~16:06 北京时间）

| 项 | 结果 |
|---|---|
| 建连时序 | tcpdump：SYN-ACK `seq X` → 服务端首个数据段 `seq X+1`（相对序号 1:717）**连续** |
| 出口 IP | `203.0.113.10`（sg1，真实地址见 DEPLOY_CREDENTIALS） |
| 下载吞吐 | 11.4 MB/s（单流，sg1 100M 上限内）；两实例并发各 5.5 MB/s |
| UDP（DNS via DATAGRAM） | 204 / 2081 / 2082 三个入口均返回 2 个 answer，RTT 225~285ms |
| 重连 5 次 | 全部 204，首请求 166~520ms，零 ERROR |
| nft 集合共存 | 同机两实例 + 多次重连后集合里 3 个源端口条目同时在 |
| 生产升级 | sg1 `/opt/singbox/sing-box` → rev.20，`check` 通过、systemd active、真实流量正常 |

测试用的 9443 实例与 nft 规则已清理；生产 8443 由 rev.19 直接切到 rev.20
（备份 `sing-box.bak.1605`）。

#### 抓包级证据（第二次验证：独立隧道 + 精确四元组，16:26~16:35）

第一次验证与家宽 PassWall 的流量共享同一公网出口，抓包里混着 5 条
到同一 `server:8443` 的流，无法把序号断言收敛到「我们这条」。因此又起了一条
**专用测试隧道**：客户端钉死 `source_port=45001` + 专用 socks 端口，
服务端仍是 sg1:8443，抓包按精确四元组过滤。

```
[1] 客户端 SYN        seq=1287173249  低 16 位=0xb481  匹配标记=True
[2] 服务端 SYN-ACK    seq=2445915265  低 16 位=0xb481  匹配标记=True
                      ack=1287173250  = SYN.seq+1        ✔
[3] 服务端首个数据段  seq=2445915266..2445916091  len=825
                      = SYN-ACK.seq+1                  ✔  ← 本轮修复点
[4] 客户端首个 ACK    ack=2445915266 = SYN-ACK.seq+1    ✔
[5] 客户端 ACK 单调性 ✔ 无回退
```

第 [3] 项是修复前**必然失败**的断言（实测差值 `0xffff727e`）；
第 [4] 项证明客户端 `peerSeq` 真的在前进（修复前约一半连接会永久停在
SYN-ACK 那一格）。

同一轮还顺带验证了「不得 `flush set`」：

| 项 | 结果 |
|---|---|
| 第二实例启动 + 5 次重连（每次都会整批重写 nft 规则） | 5/5 HTTP 200，首请求 164ms |
| 重连后 nft 集合元素 | 5 条全在（含另一隧道的 61567、45001） |
| 另一条隧道可用性 | 全程 200，未被打断 |
| 独立隧道吞吐 | 12.7 MB/s（`down_mbps=300`） |
| 独立隧道 UDP | DNS 78ms / 2 个 answer，900B 载荷回程正常 |
| 两端日志 | 零 ERROR / WARN（服务端与两条客户端） |

清理：两条测试客户端、`/tmp/ft-test`（含凭据副本）与 sg1 侧
`/tmp/rev20`、`/tmp/isn.txt` 已全部删除。

## 2026-11-29 (北京时间)

### 诊断：把「节点中断」拆成三个独立问题（无协议改动，未升版本）

rev.19 修掉了 10.7 分钟周期断线（见下一条）。之后又观察到中断，逐一判定：

| 现象 | 判定 | 处理 |
|---|---|---|
| 10.7 分钟周期断线 | nft 集合只在 SYN 续期 | **rev.19 已修**，实测连接存活 287.9 / 640.8 分钟 |
| 服务端重启后掉线 ~31 秒 | QUIC `maxIdleTimeout=30s`，无 RST 可依赖 | **设计代价**，不改；运维须知 |
| sg1 一次 101 秒中断 | 单核争抢导致阻塞投递停摆（连接健康、只是没新流） | 加优先级 + 清残留进程 |

第三种中断的证据很干净：服务端「QUIC 路径统计」每 2 秒无间断、
`sent` 持续增长、`rtt=77~81ms`、`cwnd≈10MB`，但 `inbound connection`
（新流）从 21:16:33 到 21:18:14 **完全空白 101 秒**。sg1 是 1 核，
同时跑 6 个 Docker 容器和两个 `php artisan horizon:work`，`load 0.36~0.65`
（tk3 0.21 / hk1 0.22）。flowtls 的 `deliver` 是阻塞投递，单核被抢占时
整条通道停住而保活流量很小、不受影响 —— 所以「连接活着但新流建不起来」。

#### 改动

**没有代码改动，也不升版本**（rev.19 仍是当前版本）。做的是运维侧四项：

1. `sg1` 加 systemd drop-in：`Nice=-5` + `CPUWeight=500`，单核争抢时优先调度。
2. 停掉 `sg1` 上跑了 14 天的孤立 `./flowtls server -c server-8445.yaml`
   （工作目录已是 `(deleted)`，二进制和配置都从磁盘消失），负载从 0.65 降到 0.08。
3. **客户端日志开关**：PassWall 的 haproxy 后端由 `haproxy.lua` 起，
   那次 `run_socks` 调用不传 `log_file`，所以配置被固定成
   `"disabled": true, "output": "/dev/null"` —— 客户端侧出问题**完全无记录**。
   现在通过 `flowtls_log.lua` 在已有的 `FLOWTLS-PATCH` 注入块里多包一层
   `gen_config`，由 `/etc/passwall-flowtls-log.on` 控制，
   **只开 warn 级**（单核路由器，开 info 会反过来加重正在排查的 CPU 争抢）。
4. 新增 `scripts/flowtls-watch.sh`（部署到路由器 `/usr/bin/passwall-flowtls-watch`，
   cron 每分钟一轮）：外部探针，带**直连控制变量**（区分 WAN 故障与 FlowTLS 故障）、
   失败时抓 `/proc/PID/stat` 的 CPU 时间增量（区分「进程卡住」与「网络丢包」）、
   并单独记录 `SLOW`（>2s 但成功，是卡住的前兆）。
   **为什么必须外部探测**：卡住 100 秒的事件不产生任何日志行，
   日志开多细都抓不到。

#### 顺手修的坑：路由器时钟漂移 3 分 28 秒

`sysntpd` 从开机起就没同步成功（开机时 WAN 未就绪），42 小时漂移 3.5 分钟
（≈83 ppm）。这会让跨机日志对齐直接对错对象。`/etc/init.d/sysntpd restart`
后立刻对齐。**排查跨机问题前先 `ssh <host> date` 比一次时钟。**

完整过程与判据见 `DEVTIPS.md` 第 175 条。

## 2026-11-28 (北京时间)

### 修复：nft 动态集合只在 SYN 上续期，导致隧道每 10 分钟断一次（rev.19）

**wire format 未改动**，rev.17 ↔ rev.19 可互通（只改防火墙规则形态）。
但**两端都应升级**：这个缺陷服务端和客户端都有。

#### 现象

用户的面板（haproxy `:1188`）里节点反复出现 `DOWN` 几十秒后自愈。
本次抓到的窗口：`downtime=93`（11:00:14 → 11:01:47）。
节点本身没有重启（`uptime` 778 天），服务端日志显示旧连接在
11:00:12 之后一个包都收不到，11:01:32 换了源端口重建。

#### 根因

rev.17 把分流标记从 IP ID 换成 TCP ISN 后，**数据包的归属完全依赖
nft 动态集合**（`@ft_8443` / `@cft_<ip>_8443`）。但脚本里 `update`
只写在「纯 SYN 记账」那条规则上，靠集合 DROP 的那条**只匹配、不刷新**：

```nft
tcp flags syn @th,48,16 <mark> update @ft_8443 { ip saddr . tcp sport } drop  # 记账
ip saddr . tcp sport @ft_8443 drop                                            # 查表
```

nft 的 `timeout` 是「最后一次刷新后经过多久过期」。QUIC 长连接**永远不会
再发 SYN**，所以条目必定在 `建连 + 10 分钟`过期 → 伪包落到内核 → 服务端
8443 上有 masquerade 的真 listener，内核逐包回 RST（实测 `OutRsts`
10 秒 +15）→ 隧道死锁，等 QUIC `maxIdleTimeout`(30s) 超时后重建。

实测证据：把服务端日志按 `peer=` 分组算每条连接存活时长，得到
**10.6 / 10.7 / 10.7 / 10.7 / 10.8 / 10.8 / 10.7 / 10.7 / 10.6 / 10.7 / 10.8
分钟**，与流量大小完全无关；同一时刻 `nft list set inet flowtls ft_8443`
已经是空的。

#### 改动

`flowtls/rules.go`：服务端 `nftServerScript` 与客户端 `nftClientScript`
的**查表规则都加上 `update`**，超时语义从「创建后多久」变成「多久没看到
这条流」—— 空闲流照旧自动回收，活跃流永不过期。

```nft
# 服务端
fib daddr type local tcp dport 8443 ip saddr . tcp sport @ft_8443 \
    update @ft_8443 { ip saddr . tcp sport } drop
# 客户端
ip saddr <server> tcp sport 8443 ip saddr . tcp dport @cft_x \
    update @cft_x { ip saddr . tcp dport } drop
```

`flowtls/rules_test.go`：更新两条断言，新增 `TestNftSetMatchRulesRefresh`
钉住「两条规则都必须带 `update`」。

#### 已生效范围（热补丁，不等升级）

- 服务端 tk3 `203.0.113.38` 与客户端路由器 `10.0.100.1` 已用单个 `nft -f`
  事务热替换入向链，**未重启进程、未断现有连接**。
- 验证：`nft list set ... | grep expires` 稳定在 `9m5x s`（修补前会一路
  倒数到过期），生产隧道不再每 10 分钟断一次。
- 注意：进程重启会从代码重建规则，所以**升级到 rev.19 才算永久修好**。

完整排查过程与热补丁命令见 `DEVTIPS.md` 第 174 条。

### 诊断：`hk1→tk3` 是透明 TCP 代理，IPv6 二层隧道方案已验证（未部署）

同一次运行的双点抓包证明：`hk1 → tk3` 保留源端口、窗口、wscale，
但双向映射 seq / TSval、钳制 MSS，且 TLS payload 逐字节不变。
普通 TCP 可用，是因为它被代理终结重建；FlowTLS 的 raw 回程被截断，
所以「只换 ISN / 源端口 / 窗口标记」即使识别成功也无法完成 QUIC。

已验证绕过方案：**`ip6gretap` 二层 GRE-over-IPv6 + tk3 `IPPROTO_RAW`
回包 + QUIC MTU 1200**。IPv6 路径 seq/TSval 原样、RTT 约 48ms；
隧道内 rev.17 实测 20.7MB / 23s、`lost=0`。完整证据与落地清单见
`DEVTIPS.md` 第 173 条。**未改协议、未升版本、未部署**，生产仍为 rev.17。

### 发布：v1.14.4-rev.17 —— 分流标记从 IP ID 换成 TCP ISN（**破坏性变更**）

**wire format 未改动**（载荷层 `17 03 03` + AEAD 与 rev.16 完全一致，
冻结向量仍 PASS）。但**分流标记换了载体**，所以：

> rev.16 ↔ rev.17 **不能互通**。两端必须同时升级。
> 混部时的表现是「服务端不回 SYN-ACK、握手超时」—— 明显且好判断，
> 不会出现半通不通。

#### 为什么要换：IP ID 会被中间设备改写

旧方案把标记放在 **IP ID 高字节**（`ip id & 0xff00 == mark`），
这是从 Rust 参考实现一路沿用下来的。但它在真实网络里**不可靠**。

2026-11-28 三角测量实测（同一客户端二进制，只换目标服务器）：

| 路径 | IP ID | 结果 |
|---|---|---|
| 家宽 `198.51.100.7` → tk3:8443 | 保留 | ✅ 正常 |
| hk1 `203.0.113.10` → sg1:8443 | 保留 | ✅ 正常 |
| hk1 `203.0.113.10` → tk3:8443 | **被随机化** | ❌ 握手超时 |

同一条 hk1 出向链路、同一个客户端，差别只在中间路径有没有改写 IP ID
的设备。被改写后：nft 的 drop 规则永不命中 → 伪包进内核 → 内核抢答
SYN-ACK / 逐包回 RST → 隧道死，而**两端日志毫无线索**（服务端只是
「不回 SYN-ACK」，客户端只是「握手超时」）。

#### 换成什么：TCP 序列号低 16 位

需要同时满足三条：① 中间设备绝不改写；② 不改变协议语义；
③ 内核能在解密之前静态匹配（nft / WinDivert 都要能写规则）。

| 字段 | ①不被改写 | ②语义无影响 | ③可静态匹配 | 结论 |
|---|---|---|---|---|
| IP ID | ❌ 会被随机化 | ✅ | ✅ | 旧方案，不可靠 |
| TCP 窗口 | ⚠️ NAT 可能改 | ✅ | ✅ | 有风险 |
| wscale | ❌ 必须像真 Linux（AGENTS 已否决） | — | — | 不可用 |
| TCP 时间戳 | ✅ | ⚠️ 改了破坏 PAWS | ⚠️ nft 要算选项偏移 | 脆弱 |
| **TCP 序列号 ISN** | **✅ 改了 TCP 就废了** | **✅** | **✅** | **采用** |

ISN 本来就是随机数（Linux 用 `hash(四元组)+时间` 生成），从未规定低位
必须是什么。指定低 16 位不改变任何语义，握手仍完全符合 RFC 793。

#### 顺带的三个改善

1. **误判率从 1/256 降到 1/65536**：IP ID 只能用高字节（低字节按包递增），
   256 个值；ISN 可用满 16 位，65536 个值。
2. **更隐蔽**：IP ID 标记是**每一个包**都带（高字节恒定，DPI 抓几百个包
   就能统计出这个特征）；ISN 标记只写在 **SYN 一个包**上，后续数据包的
   seq 从 ISN+1 正常递增，低位立刻打散。
3. **IP ID 回归真实行为**：现在就是普通的每包递增计数器，与 Linux 内核
   的 per-destination 计数器一致。

#### 关键实现：只有 SYN 带标记，数据包靠动态集合

标记只在 SYN 上一个包，而后续数据包同样必须被 DROP（否则内核逐包回
RST，既暴露特征又拆 NAT 映射）。解法是 nft **动态集合**：

```nft
# 1. 我们的纯 SYN：记下四元组，然后 DROP
fib daddr type local tcp dport 8443 tcp flags syn @th,48,16 <mark> \
    update @ft_8443 { ip saddr . tcp sport } drop
# 2. 该流后续数据包：按集合 DROP
fib daddr type local tcp dport 8443 ip saddr . tcp sport @ft_8443 drop
# 3. 其它（真实浏览器）：notrack 交给内核 → 伪装站正常工作
fib daddr type local tcp dport 8443 notrack
```

`@th,48,16` 的单位是 **bit 不是 byte**：TCP 头 0..15 源端口、16..31 目的
端口、32..47 序列号高 16、48..63 序列号低 16。写成 `@th,32,16` 读的是
**高** 16 位（nft 会把它优化显示成 `tcp sequence 1694498816/16`，
那个数字是 `0x65000000`，一眼能看出错位）。

iptables 回落路径（老固件无 nft）用 `-m u32 --u32 "24&0x0000FFFF=0x<mark>"`
配 `-m recent`。recent 列表只能按**源 IP** 索引（模块不支持端口），
粒度比 nft 集合粗，这是回落路径的已知代价。

#### 配置字段改名：`ip_id_mark` → `isn_mark`

```json
{ "type": "flowtls", "isn_mark": 50217 }
```

**留空即从 password 派生**（推荐）。派生用
`HKDF-SHA256(password, "flowtls isn mark v1")`，与 AEAD 密钥、authID
各用不同的 info，三者在密码学上互不相关。

#### 删除的东西（按「不考虑老版本」的要求）

- `IPIDMark` / `IPIDMarkOf` / `IsDefaultIPIDMark` / `RandomIPID` /
  `IPIDLowMask` / `DeriveIPIDMark` —— 全部移除
- 配置字段 `ip_id_mark`
- 所有 `ip id & 0xff00` 形式的 nft / iptables 规则
- 测试 `TestMarkOfIgnoresLowByte` / `TestReinjectIgnoresIPIDLowByte` /
  `TestWindivertIPIDRange` / `TestU32IgnoresIPIDLowByte`

`NextIPID(cur)` 保留但语义变了：**不再承载标记**，就是 `cur + 1`。

#### 一个改不动的场景（已知限制）

`hk1 → tk3` 这条路径除了改写 IP ID，还**改写 TCP ISN**。
同源端口双点抓包的铁证：

| 源端口 | hk1 发出 | tk3 收到 |
|---|---|---|
| 60894 | `seq 4010521729`（低16位 `0xB481` = 标记 ✅） | `seq 1807421946`（低16位 `0x11FA`） |
| mss | 1460 | 1394（被钳制） |

tk3 侧 nft 计数器同时给出佐证：`tcp flags syn` 累计 2 个包，
`tcp flags syn @th,48,16 0xb481` 累计 **0** 个包。

源端口保留、ISN 全变、MSS 被钳制 —— 这是**序列号改写型中间设备**。
在它面前任何 TCP/IP 头字段都不能存活，伪 TCP 从原理上无法工作。
这不是代码问题，属于协议层的固有边界；可行方向是「服务端同时支持
真实 TCP 监听」（anytls 形态），属于另一个量级的改动。

#### 验证结果（rev.17 实机）

| 路径 | 结果 |
|---|---|
| Linux `10.0.0.253` → tk3:8443 直连 | ✅ 40MB / 5.5s |
| Linux → hk1:9443 → sg1:8443（relay） | ✅ 40MB / 5.8s、4.3s |
| hk1 本机 → tk3:8443 | ❌ ISN 被改写（见上） |

门禁：`go test -race ./...` 全过、`make verify` 全过、
`nft -c -f` 语法检查通过、冻结向量 PASS。

## 2026-11-28 (北京时间)

### 发布：v1.14.4-rev.16 —— loss_pct 改为按连接统计 + 未配带宽时明确告警

**wire format 未改动。** rev.16 = rev.15 + 两处**诊断与日志**修正，
不改任何传输语义（不碰 ACK、不碰拥塞控制、不碰收包路径）。

#### 1. `loss_pct` 改为每条连接各自计算（纯显示修复）

`flowtls/quic/capped.go` 与 `brutal.go` 的统计循环原来把**全部连接加总**的
`Δlost/Δsent` 打印到每一行。多客户端时这会输出荒谬结果，真机日志为证：

```
peer=198.51.100.7:3657  sent=1368  lost=0  loss_pct=26   ← 一个包没丢却报 26%
三个不同 peer 在同一采样周期都显示 loss_pct=38
```

改法：`connEntry` / `brutalEntry` 各加一份 `prevSent`/`prevLost` 基线，
上报时用本连接自己的周期增量。**全局聚合的 `loss` 仍保留**，
但只供 `windowController` 做窗口自适应（窗口本身是全局的，这部分语义不变）。

#### 2. 未配 `up_mbps`/`down_mbps` 时输出明确 Warn

新增 `warnIfNoBandwidth`（`sing-box/protocol/flowtls/outbound.go`），
在 `NewOutbound` / `NewInbound` 构造时检查。原因：

`flowtls/quic/brutal.go` 在 `bps == 0` 时静默兑底 `defaultBrutalRate`
= 1000 Mbps。1000 Mbps 目标速率下在途字节 ≈ 125MB/s × 0.08s ≈ 10MB，
远超链路实际缓冲，包在中间设备排队；排队延迟抖动让后发的包先到，
quic-go 的 `packetThreshold = 3`（`internal/ackhandler`，const 不可调）
把乱序当丢包，于是 `loss_pct` 被高估——**而链路本身零丢包**。

**不改成 hysteria2 式的报错启动**（`missing upload speed`）：
现有部署的配置里全都没这个字段，报错会让升级后直接起不来。
告警是折中：不改行为，但把「静默超发」变成可见风险。

#### 实战结论：链路不丢包，是配置问题

本次排查的完整证据链（Windows 客户端经跳板机 `9443` → sg1 `8443`）：

| 测量点 | 数值 | 结论 |
|---|---|---|
| 跳板机 nft 内核计数（入→出） | 255,984 → 255,968 包（**丢 0.006%**） | 转发几乎无损 |
| 跳板机网卡 | `dropped=0 errors=0` | 无溢出 |
| sg1 服务端同期上报 | `sent=809570 lost=283984 loss_pct=35` | **误判** |
| 服务端 `inflight`（空闲→传输） | 43KB → **3.8MB** | 兑底超发堆积 |
| 服务端 `rtt`（空闲→传输） | 79ms → **132ms** | 排队延迟 |

给四个节点配上 `up_mbps: 30` / `down_mbps: 150` 后**高丢包显示消失、
速度从 5.83 回到 12.77 MB/s**。

#### 为什么「系统代理丢、TUN 不丢」

两种模式的 flowtls 出站路径完全相同，差别在流量¼入的胆量：TUN 经 gvisor
重新分片，把突发摊平；系统代理由内核 TCP 直接灌入，突发更陆。因此在
厌倦的 `inflight` 高位上，系统代理更容易把包排到队列深处、造成乱序，
从而更容易触发误判。**不是 TUN 更正确，而是系统代理更容易暴露配置缺陷。**

## 2026-11-28 (北京时间)

### 发布：v1.14.4-rev.15 —— 收包交接队列恢复为 Rust 的 8192（移植疏漏）

**wire format 未改动。服务端已升级（新加坡机，md5 `ffe31a2f...`）。**

rev.15 = rev.14 + 一处移植修正，**不改任何协议语义**：

```go
// flowtls/session.go / listener.go
- frames := make(chan recvResult, 1)
+ frames := make(chan recvResult, recvHandoffDepth)   // 8192
```

Rust 原版（`legacy-rust:src/client.rs:485`）的原文：

```rust
// 用有界 channel：下行大流量时最多积压 8192 个包，超过后收包线程阻塞，
// 由内核 socket 缓冲区兜底丢包（QUIC 会重传），避免 unbounded 把内存吃光。
let (pkt_tx, mut pkt_rx) = mpsc::channel::<...>(8192);
```

Go 移植时被改成 1。容量为 1 时：主循环一旦卡在 `deliver`（rx 满时阻塞），
读协程最多再塞 1 个包就阻塞，socket 不再被读 → 内核队列积压丢包；
同时主循环回不到 select，5ms 心跳失效，延迟确认也跟着停摆。
Rust 的抗抖动能力是 Go 的 8192 倍。

验证（经跳板机，交替 A/B）：

- 握手 12/12 成功，64KB 队列未引入任何回归。
- 吞吐：改前 8 轮里 4 轮落在 5.7~6.9 MB/s 低速档，改后同批测量全部
  10.7~11.5 MB/s。但**第二轮反向交替时该差异消失**——低速档由运营商
  ECMP 选路决定（约 6 MB/s 与 11.5 MB/s 两条路径），样本不足时容易
  误判为代码收益。因此本项**不宣称吞吐提升**，只作为移植对齐。

### 结论：不做 ACK/OFO 重排改造（已试并回退）

针对 `peerSeq` 跳过空洞（Rust 与 Go 共有的设计妥协，见 `DEVTIPS.md`
第 172 条），实现了完整版 OFO 重排 + 累积确认（`pushInOrder` /
`drainOOO` / `flushOOO`），但**经跳板机握手成功率从 12/12 掉到 4~5/12，
已整体回退**。

根因（诊断日志证实）：同一客户端 4 元组会收到**不同 ISN 基线**的包
（跳板机 SNAT 端口复用 + 上一轮连接残留），日志里可见
`seq=2626416895` 紧接 `seq=796389761`。新的重排逻辑把「落后于基准」
的包当重复丢弃，于是本轮真实数据被全部丢弃、连接永久卡住。

要正确解决必须引入接收窗口校验（只接受窗口内的序号），那是协议层改造，
不属于最小侵入范围。**当前维持 rev.14 的 ACK 语义不变。**

### 有效的缓解手段是配置，不是代码

实测（经跳板机，同工具同目标，40MB × 2 流）：

| down_mbps | 速度 |
|---|---|
| 不配（默认 1000） | 5.83 MB/s |
| 100 | 10.99 MB/s |
| **150** | **12.77 MB/s** |
| 200 | 11.55 MB/s |
| 300 | 5.43 MB/s |

原因见 `DEVTIPS.md` 第 172 条：不配带宽时 `defaultBrutalRate` 兜底为
1000 Mbps，链路只有 ~100 Mbps 时数据堆在跳板机队列，RTT 被撑到 4 秒，
Brutal 又用这个假 RTT 算出更大窗口。**hy2 的做法是直接报错拒绝启动
（`missing upload speed`），我们多了一条 hy2 没有的静默兜底**。

## 2026-11-27 (北京时间)

### 运维：经跳板机 `9443` → `8443` 的三层转发打通（无代码改动）

**wire format 未改动，二进制未改动，两端都不需要升级或重启。**

- 跳板机 `203.0.113.20`：`9443` DNAT 到 `198.51.100.20:8443`，配套
  POSTROUTING SNAT 回跳板机（TCP/UDP 各一条），`ip_forward=1`，FORWARD 放行。
- 新增 `/etc/sysctl.d/99-flowtls-relay.conf` 并立即生效：
  `nf_conntrack_tcp_be_liberal=1`（伪 TCP 不被 conntrack 判 INVALID）、
  `nf_conntrack_max=65536`（原 8192）。用 `sysctl --system` 复验，
  开机路径下取值一致。
- 实测：`curl -k https://203.0.113.20:9443/` → 200，TCP 84ms / TLS 180ms；
  服务端日志出现 `connection from 203.0.113.20` 与 `connection download finished`。
- 四条硬约束（DNAT/SNAT 成对、不能在本机测、只能三层转发、不能加 `notrack`）
  见 `DEVTIPS.md` 第 168 条。
- 客户端改法：`server` 填 `203.0.113.20`、`server_port` 填 `9443`，
  其余字段不变（服务端看到的源 IP 全变成跳板机地址）。

### 新增：`deploy.example/relay.sh` 跳板机一键脚本

**wire format 未改动，不影响任何已有部署。** 只是一个部署辅助脚本。

```bash
./relay.sh add 9443 198.51.100.20 8443   # 加转发（**默认自动持久化**）
./relay.sh list / status / del 9443
./relay.sh install / uninstall [--purge]  # 只重装持久化 / 撤销
```

- **持久化是默认行为**，不需要额外步骤：`add` 自动装脚本到
  `/usr/local/sbin/flowtls-relay`、写 `sysctl.d`、写并启用 systemd unit。
  三个文件内容没变就不重写（不磨损 flash、不白跑 `daemon-reload`），
  所以重复 `add` / `install` 零副作用。临时试验用 `--no-persist`。
- 规则写在独立 nft 表 `table ip flowtls_relay` 里，**不碰 `ip nat` 表**。
  原因很硬：1Panel 的 `dnat.service` 会 `iptables -t nat -F PREROUTING` /
  `-F POSTROUTING` 后重写全部规则（在服务重启、首轮、或其 conf 变化时触发），
  写在那里的规则会被一并抹掉。
- SNAT 源地址用 `ip route get <目标>` 推导，NAT 云主机（网卡只有内网地址）
  也能正确工作；DNAT 带 `fib daddr type local`，只劫持发往本机的包。
- `install` 写 `net.ipv4.ip_forward`、`nf_conntrack_tcp_be_liberal=1`、
  `nf_conntrack_max=65536` 三条 sysctl，并用 systemd oneshot 开机重建规则表；
  `ExecStop=/bin/true`（规则写后不清理，与服务端一致，要撤销请用 `uninstall`）。
  运行中若有人手工 `sysctl -w` 改回去，下次 `add` / `install` 会自动补回。
- unit 是 oneshot + `RemainAfterExit`，**必须 start 过一次才 active**，否则
  `systemctl reload` 报 `is not active`；`install` / `add` 会顺手启动它。
- conf 为空时不留空表（`add table` + `delete table` 同一事务）。
- `status` 自带体检：`ip_forward` / conntrack 参数 / DNAT↔SNAT 计数是否配对 /
  与其它转发工具的端口冲突 / 持久化是否已装。
- 沙箱与真链路验证：临时表 `ftrelay_test` + 临时端口 `19443`，
  `curl -k` 得到 200，DNAT/SNAT 计数各 1 包 60 字节，验证后立即删除；
  生产 `9443` 的 handle 47~50 全程未变。详 `DEVTIPS.md` 第 168 条。

### 运维：跳板机 `9443` 从 1Panel `dnat.service` 迁到 `flowtls-relay`（无代码改动）

**wire format 未改动，客户端配置不变（仍然连 9443）。**

顺序：**先加新的、再摘旧的**，全程零中断：

```
1. flowtls-relay add 9443 <服务端> 8443       # 两套并存，安全
2. 实测新连接已被新表接住（新表 counter +1，旧表停在 14254）
3. grep -v '^9443>' /etc/dnat/conf > …        # 从 1Panel 摘掉
   systemctl restart dnat                      # 触发 flush 重写
4. rm -f /etc/dnat/9443IP                      # 清陈旧标记文件
```

并存为何安全：两条都是 DNAT，先匹配者改完地址后后一条条件
（端口 / `fib daddr type local`）不再成立，不会双重 DNAT；SNAT 重复幂等。

验证结果：

- `curl -k https://<跳板机>:9443/` → 200，TCP 78ms / TLS 167ms；
  DNAT 2 包 ↔ SNAT 2 包完美配对。
- `systemctl restart dnat` **两次**后 `table ip flowtls_relay` 仍完整持有 4 条
  规则 —— 证实独立表方案不会被 iptables 兼容层 flush 波及。
- `ip nat` 表里已无 9443，1Panel 只剩 `34444`。
- 持久化：`/etc/flowtls-relay/conf` 一条 `9443 …`，unit `enabled` + `active`。

踩到的细节：`dnat.service` 重启后要 ~3 秒才走到 flush（卡在
`apt install dnsutils`），用 `nft -a` 的 handle 变化判断比 `sleep` 可靠——
本次 34444 拿到新 handle、9443 仍留旧 handle，就是“还没 flush”的铁证。

## 2026-11-26 (北京时间)

### 发布：v1.14.4-rev.14 —— 客户端入向规则改挂 input 钩子（rev.13 的修法是错的）

**wire format 未改动。** 只改 nft 规则的钩子位置。

**rev.13 的修法无效，不要用。** rev.13 给 prerouting 规则加了
`fib daddr type local`，实测**完全挡不住**：客户端做了 NAT 后，转发给 LAN
主机的回程包在 prerouting 阶段（raw 优先级，早于 dstnat）目的地址**仍然
是本机的 WAN 地址**，`fib daddr type local` 对「本机回程」与「转发的回程」
同时成立。实测对比（op 上带 counter 的两条等价规则）：

```
规则 A  ip saddr <服务端> tcp sport 8443                    counter  → 2
规则 B  ip saddr <服务端> tcp sport 8443 fib daddr type local counter  → 2
```

正确修法：客户端入向规则改挂 **input 钩子**。input 钩子只在内核判定
「这个包交给本机」之后才执行，转发路径根本不进它。实测对比：

```
流量来源            prerouting 计数   input 计数
LAN 主机（转发）          2              0
本机自己                  9              9
```

同时去掉入向的 `notrack`：一是它在 input 钩子已经晚于 conntrack，做了
也没用；二是它在 prerouting 时会误伤转发流量。去掉之后伪包回程会被
conntrack 判成 INVALID，但本规则在 input 钩子的 raw 优先级（-300）就把包
丢掉了，早于 fw4 的 filter 链（0），而 AF_PACKET 更是在 netfilter 之前就
拿走了数据，收包不受影响。fw4 的 input 本就是 `policy drop`，作了一层兜底。

服务端侧**保留** `fib daddr type local`：服务端不做 NAT，转发流量的 daddr
不是本机，local 判定有效（软路由上做服务端时确实需要它）。

`chainHasRules` 改为可变条件：客户端入场链只需 `drop`（不再要求 `notrack`），
服务端两条链仍要 `notrack`。

回归测试 `TestClientIngressUsesInputHook` 同时钉住两件事：
客户端入向必须在 input 钩子、且不能用 `fib daddr type local`；
服务端入向必须带 `fib daddr type local`。

## 2026-11-26 (北京时间)

### 发布：v1.14.4-rev.13 —— （作废）修复路由器上客户端规则误伤转发流量

**wire format 未改动。** 只改 nft 规则的匹配条件。

真机故障：OpenWrt 路由器上开了一个 FlowTLS 客户端，它下面的 PC 也开一个
（**同一个密码**，连**同一台服务端**），PC 一直
`flowtls 握手失败: context deadline exceeded`，而服务端日志里能看到
SYN 到达、SYN-ACK 也发了出去——两端都说自己没错。

根因在客户端写的那条 nft 规则：

```
prerouting  ip saddr <服务端> tcp sport 8443 ip id & 0xff00 == <mark> drop
```

`prerouting` 是**所有进机包**的入口，路由器上它也管转发。而 FlowTLS
服务端发的 SYN-ACK 的 IP ID 就是**它自己凭据的 mark**
（`listener.go`：`IPID: RandomIPID(mark)`）。于是路由器把替 LAN 客户端
转发回来的 SYN-ACK 一并丢掉了。

同一条链上的 `notrack` 同样有害：转发流量绕过 conntrack 后，fw4 匹配
不到 established，按默认策略丢掉。

修法：prerouting 侧每条规则加 `fib daddr type local`。伪包的目的地址
永远是本机（回程发往本机的伪源端口），所以不削弱任何防护，只放过转发
流量。服务端的同类规则（`tcp dport <port>`）一并加上——软路由上做服务端
时会遇到同样的问题。

**自愈**：`EnsureClient` 每次建连都会 flush 并重写链，所以升级后第一次
连接就会把旧的错误规则换成新的，不需要手工清理。

新增回归测试 `TestPreroutingScopedToLocal`，逐行检查 prerouting 链里
每条规则都带 local 限定。

## 2026-11-26 (北京时间)

### 发布：v1.14.4-rev.12 —— 去掉用户名，凭据改为单密码 / 多密码

**外层伪 TCP 报文格式未改动，也没有 wire format 变更。**
服务端查表仍是 `authID = HKDF(password)`，只是配置形态变了。

需求来自真实部署：多台设备要共用一个默认密码。改动：

- **去掉用户名**：`users[].name` 不再参与任何逻辑。字段仍能解析
  （删了会让旧配置以 `unknown field` 拒绝启动），但配了也不会发送、
  不进日志。
- 新增 **`passwords`**（字符串数组），与 `password`（单密码）**互斥**。
  `users` 作为 rev.11 及更早的旧写法保留，等价于 `passwords`。
  三者同填会直接报错，判断收在 `flowtls.NormalizePasswords` 一处，
  `sing-box check` 与真正启动共用同一套规则。
- **一条密码支持任意多个客户端共用**，所以「多设备共用一个默认密码」
  只需要一条 `password`，不需要复制成多行。
- **重复密码从静默覆盖改为报错**：同密码派生同一个 authID，
  原来的 map 赋值会让后一条覆盖前一条，症状是「配了 N 条、
  启动日志说只有 N-1 条」且不说少的是哪条。空密码也报错。
- 日志身份标识改为 `u` + authID 前 4 字节（形如 `u3f1c2d4`）：
  跨重启稳定、不额外泄漏、且标识的是**凭据**——共用密码的设备天然同名。
- `Listener.Users()` → `Credentials()`，启动日志「用户 N 个」→「凭据 N 条」。
- PassWall 补丁包：节点表单删除「认证方式」与「用户名」（前者从未影响
  生成的配置，后者不会发送），另加一条 **FlowTLS 专属**的密码提示行
  （DummyValue，不改共享的 `password` 控件——那个控件被 hysteria2 / vless /
  trojan 共用）。包版本 `1.14.4-r12`。
- `ftserver -password` 改为可重复给出，每次一条凭据，便于联调多密码。

**兼容性**：旧 `server.json`（含 `users[].name`）照常启动。
新配置若写了 `passwords`，客户端必须用 rev.12 及以上的二进制
（旧二进制会以 `unknown field` 拒绝启动）。

## 2026-11-18 22:05 (北京时间)

### 部署：两台服务端都换成 rev.11，带宽按实际线路填写

**没有代码改动。**

| 角色 | 版本 | `up_mbps` / `down_mbps` |
|---|---|---|
| 新加坡（千兆） | rev.11 | 1000 / 1000 |
| 东京 154（300M） | rev.11 | 300 / 300 |
| 客户端路由器 | rev.11 | sg1 节点 1000 / 1000，tk3 节点 300 / 300 |

两端都重启后经 2001（新加坡）与 2002（154）各做一次 `generate_204`，
都返回 204。新加坡路径 0.36s，154 路径 2.59s。

配置里已删掉 `max_cwnd`：Brutal 不读它，留着只是噪音。

**154 的管理走 `ssh -J <跳板> root@<154>`**：直连它的 22 端口在国内出口
会被拦（连接超时），跳板上的密钥又不在 154 的 authorized_keys 里，
所以只能「路由走跳板、认证用本机密钥」。

## 2026-11-18 21:45 (北京时间)

### 发布：v1.14.4-rev.11

**外层伪 TCP 报文格式未改动。** QUIC 握手后新增一条带宽协商流，
旧客户端连新服务端会停在这一步，两端必须一起换。

rev.11 = rev.10 + hysteria2 同款 Brutal。细节见下面 21:25 的条目。
补丁包版本 `1.14.4-r11`：节点表单改为上传/下载带宽。

## 2026-11-18 21:25 (北京时间)

### 拥塞控制换成 hysteria2 的 Brutal，带宽写进配置

**外层伪 TCP 报文格式未改动。**

BBR 在 15% 丢包下窗口掉到 4 个包，直播卡顿。换成
`sing-quic/hysteria/congestion.BrutalSender`，与 hysteria2 用的是同一份实现。

- 入站、出站都加 `up_mbps` / `down_mbps`（Mbps）。省略或 0 等于 1000。
- 带宽按 hysteria2 的方式协商：QUIC 握手后客户端开一条流，
  带上自己的 down，服务端回自己的 down。
  发送速率 = min(本端 up, 对端 down)。对端回 0 或更大就用本端 up。
  hysteria2 把这个数放在认证请求的 HTTP 头里；flowtls 没有那次认证，
  所以用一条 QUIC 流，公式相同。外层伪 TCP 报文格式没变。
- 旧字段 `max_cwnd` 仍能解析但不再生效。删掉会让旧配置启动失败。
- PassWall 补丁同步：节点表单改成上传/下载带宽，生成配置时不再写 `max_cwnd`。

新加坡 `/opt/singbox/server.json` 已写成 `up_mbps=1000, down_mbps=1000`，
服务在 21:24 重启后监听 8443。

## 2026-11-18 20:00 (北京时间)

### 排查：Twitch 直播卡顿是链路丢包，不是实现问题

**没有代码改动。**

现象：经客户端路由器走新加坡节点看 Twitch 直播，偶尔卡一下。

双端日志与链路实测：

| 项目 | 新加坡 | 另一台服务端 |
|---|---|---|
| ICMP 40 包丢包 | 25% | 17% |
| ICMP RTT min/avg/max | 74.3/76.2/78.5ms | 87.7/88.4/90.7ms |
| 隧道自报丢包 | 12~15% | 13~18% |

- 服务端 12 分钟 267 条流全部正常结束，**中止 0、带错误 0**，
  8 秒零进展逻辑一次没触发。
- 客户端 60 次采样，2001 全部套接字 Recv-Q / Send-Q 都是 0，无积压。
- 全程 1 条 QUIC 连接，无重建；无残留旧会话；内存 75MB 稳定。
- Twitch 全走 TCP（UDP 只有 NTP 与 DNS），不涉及不重传的 DATAGRAM 路径。

丢包高但 RTT 最大值只比最小值高 4ms：是随机丢弃，不是队列拥塞。
纯 ICMP 也丢 25%，说明与伪 TCP 是否被识别无关。
两台服务端同时测都丢 17~25%，损失共用在客户端出口。

结论：20% 丢包下 Twitch 靠重传凑片段，缓冲区薄的直播就会卡。
排查流程记入 DEVTIPS 164。

## 2026-11-18 02:10 (北京时间)

### 发布：v1.14.4-rev.10

**wire format 未改动。**

rev.10 相对 rev.9 只有挂死处理，没有协议变化：

- 写方向连续 8 秒零进展，只放弃这一条流，不拆整条通道。
- 有进展的写入当成功，不再误杀正常下载。
- 本地侧或目标侧不读时，给被写的那一端加同样的零进展上限。
- 收包队列从 8192 加到 16384，装得下 16MB 连接级接收窗口。
- 开新流写地址帧固定 8 秒超时，死连接不再被无限复用。
- 补 `CloseWrite` / `CloseRead`，关闭时唤醒卡在流控上的写。

发送路径没有加 `SO_SNDTIMEO`。那一版部署后下载变慢，已撤回。

## 2026-11-18 01:50 (北京时间)

### 修复：本地侧不读时也只放弃这一条流

**wire format 未改动。发送超时与接收队列深度未改。**

01:28 的真机记录和之前不同：透明代理 1041 上 5 条连接的内核**收队列**
合计堆到约 6MB，发队列是 0，持续约 100 秒才自己清空。
数据已经到了本机，卡在 relay 把 QUIC 流写进本地 TCP。
浏览器停读时这个 `Write` 堵在内核里，01:30 加在 QUIC 流 `Write` 上的
8 秒超时根本不会被调用，接收窗口也就还不回去。

#### 改动

判据与写方向相同，也与 hysteria 的 `TCPStallTimeout`（PR #1703，默认 10 秒）
相同：一次写入连续 8 秒零进展才放弃，有字节出去就重新计时。

- 客户端 `StreamConn.GuardLocalWrite` 包住本地入口连接。
  超时关闭这一条 QUIC 流（`CancelRead` 归还接收窗口）。
- 服务端 `streamConn.GuardLocalWrite` 包住 dial 出去的目标连接，
  处理「客户端上传、目标不读」。
- `sing-box/route/conn.go` 在两端都是 `net.Conn` 的地方做类型断言。
  没有这个方法的协议原样返回，行为不变。
- 包装转发 `CloseWrite` / `CloseRead`，不让它盖住内层的半关闭。

## 2026-11-18 01:30 (北京时间)

### 调整：零进展只放弃这一条流，不再拆整条通道

**wire format 未改动。**

01:05 那版在写方向连续 8 秒零进展时关闭整条 QUIC 通道。
真机（01:11:43 到 01:12:39，透明代理 1041）确认它能自愈，
但自愈的方式是把同通道上的约 60 条连接一起拆掉再重连，
从积压出现到清空用了 56 秒，用户看到全部页面一起停。

流控是两级的：每条流 4MB，整条连接 16MB。一条流的对端不读，
卡住的只是它自己那 4MB，其它流还能发。

#### 改动

`flowtls/quic/client.go` 的 `StreamConn.Write`：零进展时
`CancelWrite` 这一条流（发 RESET_STREAM，对端归还这条流占的窗口），
不再调用 `Client.Close()`。relay 只关掉这一对连接，
浏览器重试这一个请求，其它下载不停。

`n > 0` 仍当成功返回，规则不变。服务端本来就是只放弃单流，无需改。

## 2026-11-18 01:05 (北京时间)

### 修复：写方向连续零进展时通道不重建（不走 haproxy 也会卡）

**wire format 未改动。发送超时与接收队列深度未改。**

不经 haproxy、直接走透明代理（全局进程，入口 1041，出站另一台服务端）
同样卡死。监控记录（`/tmp/mon.log`）：

```
00:45:46 起 4 条连接的 Recv-Q 冻住：203KB、266KB、565KB 停在 ESTABLISHED，
         757KB 停在 CLOSE_WAIT
之后两分钟这 4 个数字一个字节不动，总积压每 3 秒涨约 530 字节
00:47:51 全部消失，通道恢复
```

数据已经到了 sing-box 的内核缓冲里，但写方向堵在流控窗口上，
relay 不返回，所以没人读。保活 ACK 仍在流动，30 秒 idle 不触发。

#### 改动

`StreamConn.Write`（客户端）与 `streamConn.Write`（服务端）：
每次写入限时 8 秒。

- `n > 0`：有进展，**当成功返回**。调用方继续写剩余部分。
  这一条是上次事故的修正：把有进展的超时当错误，会在第 8 秒
  掐断正常下载。
- `n == 0`：连续 8 秒零进展。两端都只 `CancelWrite` 放弃这一条流，
  让对端归还这条流占的窗口。不关整条通道：01:30 已确认拆通道会让
  同通道上的所有下载一起中断。

单测 `TestPartialWriteIsNotAnError` 钉住「有进展不当失败」。

## 2026-11-18 00:25 (北京时间)

### 修复：开新流写地址帧没有超时，死连接被无限复用

**wire format 未改动。数据面的 Write 不加超时。**

三边都换成新版后，无限刷新仍然卡死。这次有完整的 goroutine 栈：

```
客户端（端口 2002）：39 个协程堵在 SendStream.write（流控窗口为 0）
                    38 个堵在 ReceiveStream.readImpl（在等数据）
                    发送队列为空，recvLoop 没有堵
服务端：同一时刻只有 1 条 QUIC 连接，
                    AcceptStream 空闲，sendQueue 与 txLoop 都在等数据
```

也就是包发出去了，窗口更新没回来，而客户端没有任何超时能发现这件事：
保活 ACK 还在流动，QUIC 的 30 秒 idle 永不触发，`Outbound.channel`
就一直把新请求交给这条死连接。

#### 改动

`flowtls/quic/client.go` 的 `DialConn`：写地址帧固定用
`openStreamTimeout`（8 秒），不再依赖调用方的 ctx 有没有 deadline。
超时就异步 `Close()` 整条通道，`Client.Done()` 触发后下一次
`channel()` 重建。

只限制地址帧（几十字节）。数据 `Write` 的超时是 01:05 之后另加的，
而且只在连续零进展时放弃这一条流，有进展的写入不当失败。

## 2026-11-17 23:55 (北京时间)

### 撤回 8 秒写超时：它在取消正常的下载流

**wire format 未改动，发送超时未加。**

23:40 那版给每次 `Write` 套了 8 秒上限，超时就 `CancelWrite`。
部署后无限刷新仍然卡死，而且日志把原因写死了：

```
15:45:47 ERROR connection download closed: stream 856 canceled by local with error code 0
15:45:49 ERROR connection download closed: stream 860 canceled by local with error code 0
15:46:06 ERROR connection download closed: stream 876 canceled by local with error code 0
```

每条都**正好卡在 8 秒**，取消的是**下载方向**。也就是说客户端的写超时
在误杀还没写完的正常流；`CancelWrite` 只停写方向，服务端已发出、
还在接收窗口里的数据不会被归还。随后套接字队列是空的、新请求全部超时——
16MB 窗口被占满后释放不了。

#### 改动

- 删除两端的 `writeStallTimeout` 与 `Write` 覆盖，写路径回到 quic-go 原样。
- `rxQueueDepth` 8192 → 16384。8192 × 1332 ≈ 10.9MB，小于 16MB 连接窗口：
  队列先满 → `deliver` 阻塞 → `recvLoop` 停 → 不再发 ACK →
  对端等不到 `MAX_DATA`，窗口永远不释放。
  16384 × 1332 ≈ 21.8MB，留 36% 余量。
- `flowtls/quic/window_test.go` 加跨包断言：收包队列容量必须 ≥ 连接窗口。

半关闭（`CloseWrite` / `CloseRead`）与关闭时唤醒阻塞写保留。

## 2026-11-17 23:40 (北京时间)

### 修复：流控窗口长期为 0 时 Write 永不返回，半关闭走不到

**wire format 未改动。发送超时、发送队列、`rxQueueDepth`（8192）都没动。**

23:25 那版只在 `Close` / `CloseWrite` 里唤醒阻塞的写。部署到设备后
无限刷新仍然卡死，因为**写协程堵在 `Write` 里，复制循环根本走不到关闭**：

```
端口 2002：4 × FIN_WAIT2，Recv-Q 分别约 6.2MB / 6.1MB / 6.1MB / 6.0MB
对端 LAST_ACK / CLOSING 的 Send-Q 合计约 8.8MB
3 秒内字节数与状态完全不动，ESTABLISHED 归零
```

#### 改动

`StreamConn.Write` 与 `streamConn.Write` 给每次写入套 8 秒上限
（`writeStallTimeout`）。只有「一个字节都没写出去且等满 8 秒」才
`CancelWrite`：发 `RESET_STREAM`，对端停发并归还连接级窗口。
有部分进展时原样返回已写字节，不误伤正常下载。

单测 `TestWriteGivesUpWhenWindowStaysClosed`：窗口内写入成功，
窗口耗尽后 `Write` 在时限内返回，放弃后的再次写入不再阻塞。

## 2026-11-17 23:25 (北京时间)

### 修复：流关闭不唤醒卡在流控上的写，测速时连接停在半关闭

**wire format 未改动，版本号未动。**

上一版（`6461a12e` + `b81bfa11`）用「发送超时 3 秒 + 队列满 8 秒关会话
+ `rxQueueDepth` 8192 → 16384」修挂死，部署后**下载速度明显变差**，
已在 `53ecdca5` 整批撤回。这次只改流的关闭路径，
发送超时、发送队列、`rxQueueDepth`（仍是 8192）都没动。

#### 现象

上传测速的同时刷新页面开下载，节点进程还活着、端口还在监听，
但新请求全部超时。现场（端口 2002）：

```
4 × CLOSE_WAIT + 4 × FIN_WAIT2，Recv-Q 合计约 2.4MB 数分钟不动
ESTABLISHED = 0
```

#### 根因

两层，缺一不可：

1. `StreamConn` / `streamConn` 没有 `CloseWrite`。sing-box 的 relay
   （`route/conn.go`）用它判断能否半关闭；没有就走 `Close()`，
   一个方向结束就把整条流关掉，另一个方向的数据没人读。
2. quic-go 的 `Stream.Close()` **不唤醒**堵在流控窗口上的 `Write`
   （`send_stream.go` 写明只有写超时会唤醒）。对端 4MB 接收窗口被没读走的
   数据占满后，写协程永远不返回，收尾逻辑根本走不到。

#### 改动

- `flowtls/quic/client.go`、`sing-box/protocol/flowtls/inbound.go`：
  补 `CloseWrite` / `CloseRead`；`Close` 与 `CloseWrite` 之后设一个
  **已经过去**的写超时，只唤醒被堵住的那次 `Write`。
  已经写入的数据和 FIN 不受影响。这是 hysteria2 的
  `clientConn.Close` / `serverConn.Close` 的同一做法。
- `flowtls/quic/duplex_test.go`：用一条真实 quic-go 流把窗口耗尽，
  断言 `Close` 和 `CloseWrite` 都能在时限内唤醒堵住的写。
  实测两条都在 0.2 秒内返回。

## 2026-11-17 13:05 (北京时间)

### 修补：r9 补丁包修「排序后 haproxy 连不上」（不升版本号）

**内核代码未改动，也不发新版本**。只重打了 `1.14.4-r9` 的补丁包
（同名覆盖 Release 里的 `.apk` / `.ipk`），已装 r9 的设备直接替换
`/usr/bin/passwall-flowtls` 即可。

#### 现象

在「节点列表」里调上/下顺序并保存后，haproxy 控制台 `:1188` 里
FlowTLS 那一栏变成 `M1-cfgXXXXXX:`（名字是 section 名、端口为空），
后端 DOWN，经 1181/1182 的流量全部失败。

#### 原因

`haproxy_config.lbss` 按 **section 名**记住节点。网页新建的节点在
`/etc/config/passwall` 里是匿名 section，uci 给的 `cfgXXXXXX` 是临时名，
**每次重写配置都可能换一个**：实测 `cfg041c7e → cfg331c7e → cfg051c7e`。
名字一换，`haproxy.lua` 里 `api.uci_get_c(lbss)` 就取不到节点，回落成
`get_ip_port_from(lbss)`：服务器地址变成 section 名、端口变空串，
于是域名解析失败、后端永远 DOWN。

#### 修法

`apply` / `repair` 把匿名 FlowTLS 节点改成**固定名**（`flowtls_<备注>`，
没备注用地址），写进配置后 uci 不再重写；同时把已失效的 `lbss`
（指向不存在且形如 `cfgXXXXXX` 的值）指回该节点。
只在本轮恰好改了一个节点时才自动修引用，多个匿名节点时只改名并提示
用户重选一次。只动 FlowTLS 自己的节点，其他协议不碰。

`status` 新增一行 `[节点] 已用固定 section 名`。

#### 验证（真机）

- 手工构造坏状态（匿名节点 + `lbss=cfg041c7e`）→ `repair` 后：
  节点为 `flowtls_sg1`、两处 `lbss` 指回它、匿名节点数 0。
- 真实执行一次排序往返（移到首位再移回原位）：节点名与 `lbss` 均不变。
- 重启 PassWall 后生成的 haproxy 配置：
  `server M1-<服务端地址>:8443 127.0.0.1:2001 ...`（不再是 `M1-cfgXXXXXX:`）。
- 经 `127.0.0.1:2001` 连续 20 次 `generate_204`：**20/20**。
- `repair` 重复执行无输出、不写盘（幂等）。

## 2026-11-17 03:54 (北京时间)

### 部署：生产 8443 从 rev.3 换成 rev.9

**wire format 未改动**。这是部署记录，没有改协议代码。

- 服务端：停掉 `sing-box-rev3`，`./sing-box-rev9 run -c server.json`。
  配置不写 `ip_id_mark`，启动日志里的规则是 `0xf300`（密码派生）。
  进程确认只剩 rev.9。rev.3 二进制还留在 `/root/flowtls/sing-box-rev3`，
  没有删除文件，只是不再运行。
- 设备：补丁包 `1.14.4-r8` 升到 `1.14.4-r9`，`passwall-flowtls status` 为完整。
  节点 `cfg331c7e` 里的 `ip_id_mark=7687` 已删除，生成配置不再带这个字段，
  客户端 nft 链同样是 `0xf300`。
  `/usr/bin/sing-box` 换成 rev.9，旧文件备份为 `/usr/bin/sing-box.rev8bak`。
  PassWall 的 `bin/sing-box` 是指向它的符号链接。
- 验证：经 PassWall `127.0.0.1:2001` 连续 20 次 `generate_204`，**20/20**。

## 2026-11-17 03:40 (北京时间)

### 发布：v1.14.4-rev.9，作废 v1.14.4-rev.8

**wire format 未改动**。rev.9 只比 rev.8 多了服务端空闲超时的修复
（见上一节）和 `markOf` 只比较 IP ID 高字节。

`v1.14.4-rev.8` 的 Release 与 tag **删除**。那个包的服务端会在大约 1 秒内
关掉活会话，不能再被 PassWall 的 `releases/latest` 当成最新版。

补丁包与 Web 节点没有行为变化，版本号跟着升到 `1.14.4-r9`：

- 节点仍然只输出地址、端口、密码、SNI。`source_port` / `ip_id_mark` /
  `iptables_mode` 继续强制写成 nil，旧 UCI 里残留的值不会进 sing-box 配置。
- 认证方式默认单用户；多用户只多一个不参与生成的用户名备注。
- 组件更新仍读 `releases/latest/download/sing-box-release-api.json`，
  版本比较用 `1.14.4-r9`，不会在字母 v 处被截断。

设备上如果还留着手工填的 `ip_id_mark`，升级补丁包后生成配置会丢掉它，
两端都改由 password 派生。生产 8443 在本版发布前仍跑 rev.3。

## 2026-11-17 03:33 (北京时间)

### 修复：rev.8 服务端把刚建好的会话在 1 秒内关掉

**wire format 未改动**。

#### 原因

`NewListener` 把 `IdleTimeout` / `HandshakeTimeout` 算好了（默认 120 秒 / 5 秒），
但 rev.8 重组 `Listener` 字面量时**没把这两个值写进结构体**。
字段停在 0。

`maintainLoop` 每秒检查一次 `idleFor() > l.idleTimeout`。
超时是 0 时，任何刚收到包的会话（空闲只有几毫秒）都满足这个比较，
于是在下一秒被 `Close`。客户端的 QUIC 还以为隧道在，
表现为 `inflight` 卡住、`lost=0`、请求随机超时；服务端日志里看不到新连接。

rev.6 的字面量里有这两行，所以同一端口、同一客户端 rev.6 是 15/15，
rev.8 是 10/15。

#### 改动

- `listener.go`：构造时抄入 `idleTimeout` 与 `handshakeTimeout`。
  比较前再要求超时 `> 0`，避免以后再漏赋值时把活会话立刻回收。
- `markOf` 只比较 IP ID 高字节。配置值 `0xF107` 的低字节不再参与匹配，
  返回值也收成 `0xNN00`，回包不会把低字节写进标记。
- 首包建会话时优先用 SYN 认下的标记，不在首包上再 `markOf` 一次。

#### 验证

非生产端口 19444，两端都不写 `ip_id_mark`（密码派生 `0xF300`），
rev.8 客户端对修复后的服务端：**20/20，再测一轮仍是 20/20**。
生产 8443 仍是 rev.3，测试进程已停。

## 2026-11-17 03:15 (北京时间)

### 排查续：回归在 rev.6 → rev.8 的服务端，rev.6 本身是好的

**wire format 未改动**。这是对照实验结论，没有改协议代码。

同一台生产机、同一个非生产端口 19444、同一个 rev.8 客户端、
两端都显式 `ip_id_mark=0xF107`（高字节 0xF100，与 rev.6 默认值一致）：

| 19444 上的服务端 | 15 次请求 |
|---|---|
| rev.6（本次现编 arm64） | **15/15**，换回来再测 **14/15** |
| rev.8（发行包，显式同一标记） | **10/15** |
| rev.8 把回包源地址从 `p.Dst` 改回 `raw.localIP` | **4/15**（更差，不是原因） |

另外两组排除：

- 删掉 rev.8 的 nft `notrack` 链、只留 iptables DROP：1/12，**不是 nft**。
- 关掉 `PACKET_QDISC_BYPASS`（发送路径从 `af_packet+qdisc_bypass` 变成 `af_packet`）：1/12，**不是 bypass**。

所以回归落在 **rev.6 之后、rev.8 服务端数据路径里除 `p.Dst` 以外的改动**。
rev.6 到 rev.8 只有一个功能提交 `25e0c85c`。还没排除的是：

1. `Listener.mark` 改成 `marks []uint16` 之后的 `markOf()` 匹配
   （单值时 `p.IPID & m == m` 与旧的 `p.IPID & l.mark == l.mark` 不等价的边界）；
2. 服务端 nft 脚本从 rev.6 的 `nftServerScript(kind, ...)` 重写成
   现在的 `out_port` / `in_port`（rev.6 的 output 链有 RST drop，rev.8 没有）。

生产 8443 仍是 `sing-box-rev3`，本次测试进程已全部停掉。

## 2026-11-17 02:41 (北京时间)

### 排查结论：rev.8 服务端存在未修复的回归，生产已回滚到 rev.3

**wire format 未改动**。这是**部署验证**结论，不是代码改动。

#### 现象

把生产服务器和设备同时升级到 rev.8 后，通过 PassWall 节点的请求
约 40~60% 失败，且失败没有任何服务端日志（服务端连入连接数为 0）。

#### 已排除的原因（都做了对照实验）

| 假设 | 实验 | 结果 |
|---|---|---|
| `p.Dst` 取回复源地址有问题 | 去掉 `p.Dst` 回退 `raw.localIP` 另编一个二进制对比 | 12/20 vs 10/20，**不是原因** |
| 设备上残留测试客户端抢包 | 清空所有 `/tmp/*.json` 进程 | 仍有失败 |
| 8443 上有两个服务端实例 | `pgrep` 查出 rev.3 与 rev.8 **同时**绑 8443（AF_PACKET 可以重复绑定，两个进程各收一份包、各回一个 SYN-ACK）→ 升级必须**先杀旧进程** | 修掉后仍失败 |
| 两端 `ip_id_mark` 不一致 | PassWall 节点里残留 `ip_id_mark=7687`，rev.8 服务端派生 0xF300 | 修成两端都派生 0xF300 后**变成 0/20（全挂）** |

#### 关键对照数据（全部在"单一服务端实例 + 设备无残留进程"的干净环境）

| 服务端 | 客户端 | 结果 |
|---|---|---|
| rev.3 | rev.3（显式 `ip_id_mark=7687`） | **20/20** |
| rev.8（派生 0xF300） | rev.8（派生 0xF300，两端一致） | **0/20** |
| rev.8（派生 0xF300） | rev.8（显式 7687，两端不一致） | 12/20 |
| rev.3 | **rev.8 内核**（显式 7687，两端一致） | **20/20** |

最后一行是重点：**rev.8 的客户端没问题**（现在设备跑的就是 rev.8 内核，
对 rev.3 服务端 20/20 全通）。回归在**服务端**。

#### 当前处置

- 生产服务器回滚到 `./sing-box-rev3 run -c server-rev3.json`（rev.3，20/20）。
- 设备保持 rev.8 内核 + PassWall 节点显式 `ip_id_mark=7687`（与 rev.3 服务端一致）。
- rev.8 的 GitHub Release **保留**（客户端侧、四项自动化、补丁包都是可用的），
  但**服务端不要用 rev.8**，等回归修掉再升级。

#### 待修（下一步）

可疑点按可能性排序，都还没排除：
1. `Listener.marks []uint16` 多值匹配路径 —— `markOf()` 对非 SYN 包是否
   正确放行（单 mark 时代走的是另一个分支）。
2. 服务端 nft 规则从 `filter` 优先级前移到 **`raw` 优先级（-300，conntrack 之前）**
   后，被 DROP 的 SYN 是否影响之后 `AF_PACKET` 的收包时序。
3. 服务端强制写规则（`EnsureServer` 无条件调用）在 fw4 上产生的
   `notrack` 规则是否对**本机发出的** SYN-ACK 产生副作用。

## 2026-11-17 01:00 (北京时间)

### 发布：v1.14.4-rev.8（四项配置全自动化，客户端只需地址+端口+密码+SNI）

**wire format 未改动**（仍是 v3）。改的是「这些参数由谁决定」。

#### 起因：固定源端口会让两条隧道互踢

FlowTLS 的一条隧道就是一个固定四元组（客户端 IP:源端口 → 服务端 IP:端口），
服务端靠它定位会话。而源端口以前是**必填的固定值**，于是
「一条隧道占一个端口」——两台机器经同一个 NAT 去同一台服务端时，
四元组完全相同，服务端只认一个会话，新 SYN 把旧会话踢掉。

真机踩到：PassWall 的 haproxy 里 FlowTLS 后端被反复标成 DOWN，
只有备用节点能用；日志里只有一句「发送失败: sendmmsg: operation not permitted」
或「握手失败」，完全看不出是端口撞车。

根因不是源端口该怎么选，而是**旧版的防火墙规则按源端口匹配**
（`tcp sport <源端口> ... drop`）—— 端口一旦随机，规则就写不出来。
所以先把规则改成**按服务端地址匹配**（`ip daddr <服务端> tcp dport <端口>`），
这个限制就消失了，源端口才能自动分配。

顺带说明为什么这个改动不会破坏「同端口伪装站」：`notrack` 产生的
conntrack 状态是 `UNTRACKED`（不是 `INVALID`），而 fw4 丢的是
`ct state invalid`，所以伪装站访问照常（已实测确认）。

#### 1. 四项配置改为全自动

| 字段 | 以前 | 现在 |
|---|---|---|
| `source_port` | 必填固定值 | **自动分配**（49152–65535，进程内注册 + bind 探测，Session 关闭归还） |
| `ip_id_mark` | 必填，两端手工对齐 | **从 password 派生**（HKDF-SHA256，与 AEAD 密钥/authID 同 salt 不同 info） |
| `iptables_mode` | `auto` / `none` 开关 | **删除**，强制写入（nft 优先，回落 iptables） |
| `local_ip` | NAT 云主机必填内网地址 | **自动**：服务端用「客户端本次发往的地址」回包 |

客户端配置从 8 个字段缩到 4 个：`server` / `server_port` / `password` / `sni`。

`ip_id_mark` 能派生而 `source_port` 不能，区别在于前者是**两端共享**的标识、
后者是**本机资源**：password 本来就两端共享且每个部署不同，正好满足
mark 的「两端一致 + 部署间不同」。多用户时服务端为每个用户的 password
各派生一个 mark，**全部**纳入识别范围（内核层判断「是不是我们的包」时
还没解密，不知道对端是谁）。

实测（同机两实例，配置里只写地址/端口/密码）：
```
A: 源端口=62220   B: 源端口=64272    ← 自动分开，不再撞四元组
A1~A3 / B1~B3 全部 204，出口 = 服务端 IP
nft: 按服务端地址只有一组规则（两实例共享，不堆积）
```

多用户实测（设备当客户端、开发机当服务端，两个用户）：
```
alice 的密码 → 派生 0x9100   服务端为 alice 派生 0x9100   ✅ 一致
bob   的密码 → 派生 0xc800   服务端为 bob   派生 0xc800   ✅ 一致
错误密码     → 派生 0xa800   不在服务端识别范围           ✅ 被丢弃
```

#### 2. `password` 与 `users` 改为互斥（原来会静默忽略）

旧行为是「users 非空则以 users 为准」，于是同时配置时顶层 password
**既不参与登录也不参与 mark 派生**，但配置里明明白白写着它——
运维会以为那是兜底凭据，而 mark 不一致的症状是隧道完全不通。

现在直接报错，并且在 `NewInbound` 里就拦住（`sing-box check` 不走 `Start`，
只在 `Validate` 里校验的话 check 阶段看不见）：

```
flowtls: password 与 users 不能同时配置 —— 只配 password 表示单用户；
配 users 表示多用户，此时 password 会被完全忽略（既不能登录、也不参与
ip_id_mark 派生）
```

#### 3. PassWall 补丁包：新增「认证方式」

多用户服务器的第一条隧道很难配通：界面上的「密码」说明写的是
「与服务端 `password` 一致」，但服务端开了多用户后那个全局密码是无效的。
所以节点配置新增一项：

| 认证方式 | 密码填什么 |
|---|---|
| **单用户**（默认） | 服务端的全局 `password` |
| **多用户** | `users[]` 里**你自己那个用户**的 `password` |

选「多用户」时额外出现「用户名」字段（**纯备注**，不发送给服务端），
方便在一个服务器下建多个节点时区分归属。这一项**不改变生成的配置**
（客户端永远只需要一个 password），只解决误配。

同时补齐：出站里 `source_port` / `ip_id_mark` / `iptables_mode`
一律置空——旧配置存过的值会被自动清掉，否则升级后仍然退化成固定指纹。

#### 4. 旧链清理（已知，不出代码）

rev.7 的客户端链名是 `out_<源端口>` / `in_<源端口>`，rev.8 改成
`cout_<服务端IP>_<端口>` / `cin_...`。升级后旧链会留在 `table inet flowtls` 里。
**它们不影响任何功能**（旧的源端口 44312 不在动态段 49152+ 内，
永远不会被重新分配到），只是视觉残留。介意的话手工清：

```sh
nft delete chain inet flowtls out_44312
nft delete chain inet flowtls in_44312
```

### 已知限制

- 同一台机器上**两个独立进程**各自分配源端口时，理论上仍有 1/16384 的
  概率撞到同一个（内存注册表不跨进程，bind 探测也探不到对方的伪连接）。
  实践中随机起点不同，撞上概率极低；真撞了表现为其中一条隧道建不起来，
  重启那个实例即可换端口。
- 服务端每个用户一条 nft drop 规则，规则数随用户数**线性**增长。
  数十人的规模下开销可忽略（nft 是字节码 VM，单条规则几纳秒）。

## 2026-11-16 23:10 (北京时间)

### 新增：PassWall 补丁包（`passwall-flowtls`），并恢复 nftables 防火墙支持

**wire format 未改动**（仍是 v3）。内核侧新增的是防火墙规则落地方式，
不改变任何收发字节，与 rev.5 及更早版本双向兼容。

#### 1. 恢复 nftables 防火墙（**这是 rev.5 的功能缺陷**）

rev.5 的 `flowtls/rules.go` 只会写 iptables 规则。而 OpenWrt 22.03+ 已是
fw4/nftables：legacy iptables 表根本不在这条 hook 链上，规则"写成功"但从不生效。

真机症状极具误导性：

```
ERROR outbound/flowtls: 发送失败（累计 1 次）: sendmmsg: operation not permitted
```

看起来像权限问题（`EPERM`），实际是 fw4 的 `accept_to_wan` 里那条
`ct state invalid ... drop`（防 NAT 泄漏）把我们的伪包当无效连接丢弃，
netfilter 的 DROP 在 `sendto`/`sendmmsg` 里就表现为 `-EPERM`。

修法（从 `wip-luci-plugin` 分支取回，逻辑与已验证版本一致）：

- `EnsureClient` / `EnsureServer` **优先尝试 nft**，成功即返回，完全不碰 iptables；
- 规则写在 `table inet flowtls`，两条链 `out_<源端口>` / `in_<源端口>`，
  priority `raw`(-300)，在 conntrack 之前就把伪包 `notrack` 掉；
- nft 不可用（老系统）时自动回落原来的 iptables 分支；
- 启动日志把每条生效的规则原文打出来——这一层出问题时现象过于隐蔽，
  不写日志基本查不到。

`notrack` 同时是**抗劫持**的硬保证：其它代理（PassWall / OpenClash / SSR+）
的劫持都写在 nat 钩子，而 `nf_nat_inet_fn()` 第一件事就是
`ct = nf_ct_get(skb); if (!ct) return NF_ACCEPT;` —— 没有 conntrack 就没有 NAT。

#### 2. 新增 PassWall 补丁包

`passwall-flowtls-patchpackage/`，纯 Lua + shell，**不含任何二进制**，
因此单包 `Architecture: all` / `arch: noarch`，所有架构通用。

装上后：

- **组件更新**：PassWall → 组件更新 → `Sing-Box 版本` → 检查更新，
  直接从本项目的 Release 拉核心（`releases/latest/download/sing-box-release-api.json`）；
- **添加节点**：协议下拉框多一个 `FlowTLS`，带源端口 / IP ID 标记 / SNI /
  握手方式 / 防火墙模式 / 最大拥塞窗口 / UDP 三态字段。

实现约束（这是"最小侵入"的具体含义）：

- 逻辑全部住在 `flowtls_com.lua` / `flowtls_outbound.lua` / `flowtls_fields.lua`
  三个本包文件里；PassWall 源码中只插 5 行调用，带 `FLOWTLS-PATCH` 标记；
- 注入用 `awk` + `cmp`：内容没变化就**一个字节都不写盘**，cron 一年也不磨损 flash；
- 三处自愈：安装后 / 每 5 分钟 cron / 每次 WAN `ifup`；
- `uninstall` 后三个文件与官方包**逐字节一致**；
- 锚点找不到时明确报错并跳过，绝不写坏文件。

#### 3. 两个必须记住的 PassWall 内部细节

**版本号比较会被字母 v 截断。** PassWall 用
`compare_versions(local:match("[^v]+"), "<", remote:match("[^v]+"))`，
我们的 `1.14.4-rev.5` 截断成 `1.14.4-re`，rev.5 与 rev.6 塌缩成同一个串，
**永远检测不到更新**。所以补丁同时改两端：

- 本机版本：`cmd_version` 加 `sed 's/-rev\./-r/'` → `1.14.4-r5`；
- 远程元数据：`tag_name` 直接写成 `1.14.4-r6`（CI 生成的 JSON 里）。

**共享字段的 depends 是逐个协议登记的。** `1_sing-box.lua` 末尾有一段
`s.fields["protocol"].keylist` 循环，给 `address` / `port` /
`domain_resolver` / `domain_strategy` 挂 `depends({protocol=v})`。
那段循环在我们追加 `flowtls` 之前就执行完了，于是选中 FlowTLS 时
**服务器地址和端口整行不渲染**（密码却有，因为它有单独的 depends）。
补丁里必须手动补登记这 4 个字段。

#### 4. CI

新增 `passwall` job（逻辑单测 + 打包 + 上传产物），`release` 依赖它；
Release 在资产上传后追加一步生成并上传 `sing-box-release-api.json`
（GitHub 只对已上传资产提供 `sha256:` digest，而 PassWall 下载后要拿它校验）。

本地入口：`make passwall-test`、`make passwall`。文档见 `docs/PASSWALL.md`。

### 已知限制

- PassWall 的「检查更新」只读 `releases/latest`，**无法回退到旧版本**。
- 同一台机器上多个 FlowTLS 节点必须用不同的 `源端口`，否则第二条隧道
  会抢第一条的防火墙规则。

### 发布：v1.14.4-rev.6

Release 资产：19 个架构的 `sing-box-1.14.4-rev.6-linux-*.tar.gz` +
`passwall-flowtls_1.14.4-r6_all.ipk` / `.apk` + `flowtls.pem` +
`sing-box-release-api.json` + `sha256sum.txt`。

真机验证（ImmortalWrt 25.12 / x86_64，PassWall 26.11.3）：

- `passwall-flowtls status` → 补丁完整，三处自愈都在；
- 组件更新「检查更新」→ `local=1.14.4-r6`、`remote=1.14.4-r6`、资产名与
  `sha256:` digest 全部正确（同版本不误报）；
- 节点配置页 FlowTLS 协议下 18 个字段全部渲染（含地址 / 端口）；
- 真实出站：HTTP 204，首字节 84 ms，`nft list tables` 自动出现
  `table inet flowtls`；
- 卸载后三个 PassWall 文件注入点归零、cron 清空；重装后自愈正常；
- 幂等：连跑两次 `apply` 内容 md5 不变（未写盘）。

CI 修正：`apk` 打包工具改从 `dl-cdn.alpinelinux.org` 的
`apk-tools-static`（3.x）取用。原先依赖 GitLab artifact，裸 curl 返回
`418`，导致只出 `.ipk`；而 `pack.sh` 在没有 apk 工具时会提前退出，
连公钥导出也跳过，于是 `.apk` 与 `flowtls.pem` 一起缺失。
OpenWrt 25.12 用 apk-tools 3.x，2.x 的 `mkpkg` 参数集不同，所以钉在 3.x。

## 2026-11-15 22:45 (北京时间)

### 发布：v1.14.4-rev.5（Windows 自动放行防火墙，用户零配置）

**wire format 未改动**（仍是 v3），与 rev.3 / rev.4 双向兼容，Linux 侧行为未变。

#### 新增：启动时自动放行入站代理端口

之前文档写着「Windows 不需要任何防火墙规则」，那句话**只对伪包分流成立**
（WinDivert 挂在 WFP 入站 IP 包层，子层权重最高，在防火墙过滤之前）。
但 inbound 是真正的内核 TCP socket，从局域网连进来会被防火墙**静默丢弃**——
而手机、电视、另一台电脑共享代理正是最常见的用法。

现在启动时自动写一条入站放行规则：

- 按**程序**放行（不是按端口），所以 mixed / socks / http 各种 inbound、
  以及用户改端口都不用重建规则；
- 覆盖域 / 专用 / 公用三种网络（`profile=any`），换到酒店或咖啡馆 Wi-Fi 也
  不用重新配置；
- 每次启动先删后建（幂等），可执行文件换目录后规则自动指向新路径；
- **不会弹「是否允许访问网络」的框**，用户什么都不用点。能这么做是因为加载
  WinDivert 驱动本就要求管理员，进程一定有权写规则，只要规则在任何 `listen()`
  之前就存在。

失败不致命：伪包隧道不依赖它，只打一条告警。

#### 位置约束（重要）

放行调用必须在 `box.start()` 里、inbound 启动之前：

- 放构造函数里会让 `sing-box check` 也要求管理员权限（它只走 `New()` + `Close()`，
  不走 `Start()`）；真机验证 `check` 后规则数为 0，约束保住；
- 放 inbound 启动之后就晚了，Windows 已经弹过框。

#### 真机验证

| 场景 | 结果 |
|---|---|
| 删光规则 → 启动 | 规则自动出现（1 条，`profile=Any`，指向本 exe） |
| 从局域网 `10.0.0.2:1099` 连 | 无规则时超时；有规则时 `http=200`，0.46s |
| 连续启动两次 | 始终 1 条规则，不重复累积 |
| 安装在 `C:\Program Files\FlowTLS Test\`（含空格） | 规则创建成功，局域网 200 |
| `sing-box check` | exit 0，创建 0 条规则（不需要管理员） |

详见 `DEVTIPS.md` 第 143、144 条。

#### 新增文件

| 文件 | 说明 |
|---|---|
| `flowtls/firewall_windows.go` | netsh 写规则（域/专用/公用全覆盖） |
| `flowtls/firewall_stub.go` | 非 Windows 空实现（签名逐字对齐） |
| `sing-box/common/flowtlsfw/flowtlsfw.go` | 适配层入口（`with_flowtls`） |
| `sing-box/common/flowtlsfw/flowtlsfw_stub.go` | 未编入 flowtls 时为空操作 |

#### 补丁点

`sing-box/box.go` 两处：import 一行、`start()` 里一行调用。**不能用 `include`
包**——`include/registry.go` 反过来 import 了根包，从 `box.go` 引 `include` 会
构成 import cycle。所以放在 `common/flowtlsfw` 这个只依赖 flowtls core 与 log
的独立小包里。

## 2026-11-15 22:00 (北京时间)

### 发布：v1.14.4-rev.4（Windows 客户端真机可用）

**wire format 未改动**（仍是 v3），与 rev.3 双向兼容，Linux 侧代码未动。
这是 Windows 移植第一次在真机上跑通，修了三个只在真机上暴露的问题：

1. **注入包的校验和位留 0**。置 1 会让 WinDivert 跳过重算，网卡校验和卸载
   把 IP 校验和清成 0 再发出去，中间设备直接丢，服务端一个 SYN 都收不到。
2. **收包补以太网头**。WinDivert 给的是裸 IP 包，`ParseFrame` 按以太网帧解析，
   原样送进去会被当成非法帧丢弃，表现为 SYN-ACK 到了却完不成握手。
   重新注入给驱动时再剥掉这 14 字节。
3. **客户端过滤器加 `tcp.SrcPort == serverPort`**。只按目的端口过滤会把本机
   其它连接的回包一并扣下（目的端口撞上固定的 `source_port` 时），混进本会话。

验证：Windows 10 客户端经 SOCKS5 走新加坡服务端，`cdn-cgi/trace` 出口为服务器
公网地址、`colo=SIN`。同一链路多次下载 30MB：2.79 秒（约 10.8 MB/s），
另一次 20MB 用 6.4 秒（3.1 MB/s）——差额来自公网侧波动，与本实现无关。
服务端为 1 核 ARM，下载期间 CPU 占用约 1%，不是瓶颈。
详见 `DEVTIPS.md` 第 140、141、142 条。

### 同时修正

- 去掉 WinDivert 热路径上的 `os.Getenv`：`ioctl` / `Recv` 原来**每收发一个
  报文**都读一次调试开关，在 Windows 上是次 syscall。10MB/s 下约 7000 次/秒，
  白烧 syscall 预算。改在进程启动时读一次。
- 客户端过滤器合并为单一函数，强制要求服务端端口参数，避免以后漏掉
  `tcp.SrcPort` 条件重现真机故障。
- `docs/windows_smoke.ps1`：内核驱动改用 `Win32_SystemDriver` 查询
  （`Get-Service` 看不到驱动，原来必然假失败）；下载检查改看 curl 的
  `http_code` 与 `size_download`（原来只看耗时，隧道断了也可能假通过）。

## 2026-11-15 18:30 (北京时间)

### 新增：Windows 原生支持（WinDivert），以及全平台编译门禁

`VERSION` 保持 `1.14.4-rev.3`（尚未重新发布，下次发行时一并带上）。
**wire format 未改动**，Linux 侧行为完全不变。

#### 为什么需要驱动

Windows 从 Vista 起禁止用户态创建原始 TCP socket（MS 的安全策略），
`IPPROTO_RAW` 只能发伪 UDP/TCP，**收不到任何 TCP 包**。所以「自己构 IP/TCP
头」这条路在 Windows 上必须依赖内核包拦截驱动。选 WinDivert：sing-box 已经
vendor 了它（`common/windivert`），驱动资产是 LGPLv3 可再分发，且 API 稳定。

#### 语义差异（本次移植的核心风险点）

| | Linux `AF_PACKET` | Windows `WinDivert` |
|---|---|---|
| 内核看到包 | **看到**（被动复制） | **看不到**（被扣留） |
| 「不是我的包」 | 忽略即可 | **必须重新注入** |
| 需要的防火墙规则 | iptables（服务端 DROP + 客户端 DROP RST） | **不需要** |

第二条如果漏了，同端口的伪装网站会**静默失效**（包被驱动销毁）。
`handlePacket` 因此多返回一个 `consumed`，`recvFrame` 里未消费的包在 Windows
上重新注入。`Reinject` 在 Linux 上是语义正确的空实现。
详见 `DEVTIPS.md` 第 133 条。

#### 新增文件

| 文件 | 说明 |
|---|---|
| `flowtls/windivert_filter.go` | 过滤器 VM 编码、批量收发包拼接/拆分、`WINDIVERT_ADDRESS` 布局。**无 build tag**，所以在 Linux 上也能单测 |
| `flowtls/windivert_filter_test.go` | 9 个字节级单测，全部通过 |
| `flowtls/windivert_windows.go` | 驱动句柄、IOCTL、驱动安装（从内嵌资产落盘 + 注册服务） |
| `flowtls/windivert_assets{,_windows}.go` | 内嵌 `WinDivert64.sys` / `WinDivert32.sys` / LGPLv3 许可证 |
| `flowtls/socket_windows.go` | `rawSocket` 的 WinDivert 实现 |
| `flowtls/socket_common.go` | 平台共用常量（`maxSendBatch`、`socketRole`） |
| `flowtls/rules_windows.go` | 空规则层：`init()` 把 `rulesBackendEnabled` 置 false |
| `flowtls/socket_windows_test.go` | Windows 侧的 `newTestRawSocket` 测试辅助 |

#### 修掉的既有 bug：macOS / FreeBSD 一直编译不过

`socket_stub.go` 的注释写着「保证能交叉编译」，实际上层按**字段**读
`s.raw.localIP`，而 stub 里只有 `LocalIP()` 方法。发行目标只有 Linux、CI 也只
编 Linux，所以从未暴露。现在 `make platforms` 覆盖 8 个组合，
是 `make verify` 与 CI 的一部分（`DEVTIPS.md` 第 135 条）。

同时修正 `rules.go`：`Ensure*` / `Check*` 由 `rulesBackendEnabled` 开关控制，
Windows 上恒为 no-op（WinDivert 扣留语义下内核不会产生 RST，本来就不需要规则）。

#### 实现中修正的三个设计缺陷

1. **重新注入的判据写错了**。第一版是「未消费的包都还给内核」，但
   「未消费」有两类：伪装站的真实浏览器流量（该还）和带 IP ID 标记但
   认证失败/乱序的伪包（**绝不能还**——内核没有对应 socket 会回 RST，
   中间设备随即拆 NAT 映射，而客户端源端口固定、正在重建同一四元组）。
   正确判据与 Linux 的 iptables u32 规则一致：`(ip_id & mark) == mark`
   就是本协议族。已抽成 `shouldReinject` + `protocolOwned` 纯函数，
   并加真值表单测（`reinject_test.go`）——这条逻辑在 Linux 上永远跑不到，
   不写成纯函数就没有任何测试能覆盖。
2. **收包元数据存字段必然错配**。WinDivert 注入需要原始
   `WINDIVERT_ADDRESS`（含 `IfIdx`），第一版存在 `rawSocket.lastAddr` 上，
   而收包协程在把帧交给 channel 后会立刻开始下一次 `Recv` 把它覆盖。
   现在改成 `frameHandle` 与帧一起流动（`TakeFrameHandle` → `recvResult.h`
   → `recvFrame(_, h)` → `Reinject(_, h)`），字段注释明确写「直接读它是 bug」。
3. **windows/386 是上游编不出来**，不是我们支持就能发。发行矩阵移除该目标
   （`with_naive_outbound` → `cronet-go` 无 386 实现）。flowtls 模块本身
   仍支持 386，交叉编译门禁保留。

#### 合规

内嵌的 `WinDivert*.sys` 是独立的 LGPLv3 作品。再分发必须附许可证原文，
而它只在二进制字节里用户拿不到。windows 产物现在额外包含
`licenses/WinDivert-LGPLv3.txt` 与 `licenses/WinDivert-SHA256SUMS.txt`。

#### 未验证事项（必须说清）

- **没有一行 Windows 代码在真机上执行过**。本机无 Windows、无 wine、无 qemu。
- 已验证：完整 sing-box `windows/amd64` 二进制交叉编译通过（79MB PE32+，
  带全部 windows tag）；flowtls 模块 8 个平台组合编译通过；
  windows `go vet` 通过；9 个过滤器单测 + 3 个 reinject 决策单测通过；
  Linux 全部单测（含 `-race`）通过；确认驱动字节真的进了 exe
  （取 `.sys` 中间 512 字节片段在 exe 中连续命中）；
  确认 Linux 视角 `EmbedFiles` 为空（Linux 二进制不含驱动）。
- **未验证**：驱动 IOCTL 交互、驱动安装与卸载、注入时序、端到端连通性、
  任何 Windows 性能数字。
- 首次部署必须按 `PROJECT_PLAN.md` §W9 手工验证。最高风险是杀软拦截驱动。

#### 工程改进

- `Makefile` 新增 `platforms`（8 平台编译门禁）与 `windows` 目标，
  `verify` 依赖 `platforms`。
- `ci.yml` 新增 Windows `go vet` 与 `make platforms`。
- `build.yml` 发行矩阵新增 `windows/amd64`、`windows/386`。
- 平台相关测试辅助拆分：`socket_linux_test.go` / `socket_windows_test.go`
  各一份 `newTestRawSocket`，`listener_test.go` 的断言跨平台共用。
- `txring_probe_test.go` 补 `//go:build linux`（它直接用 Linux syscall 常量）。
- `README.md`：修正不存在的 `iptables_mode: print`（合法值只有 `auto`/`none`）、
  版本号示例更新到 rev.3、补平台支持表。


## 2026-11-15 17:45 (北京时间)

### 发布 v1.14.4-rev.3 —— **破坏性变更：wire format v3，两端必须同时升级**

`VERSION` 升到 `1.14.4-rev.3`。相对 rev.2 的全部改动（也是 rev.3 的发行说明）：

#### ⚠️ 破坏性：wire format v2 → v3

外层 AEAD 从 **ChaCha20-Poly1305 换成 AES-128-GCM**，密钥 32→16 字节，
HKDF 的 salt/info 同步改为 v3（`flowtls-faketcp-v3`）。
nonce(12)/tag(16) 长度不变，**记录布局一字未改**。

**rev.2 与 rev.3 不能互通**，服务端与客户端必须同时升级。
升级顺序建议：先升客户端（会连不上），或先升服务端（老客户端连不上）——
没有平滑过渡，只能同时切。

理由（`codec_bench_test.go`，1332B 一 Seal + 一 Open）：

| 算法 | amd64 | 1 核 ARM（有 aes+pmull） |
|---|---:|---:|
| ChaCha20-Poly1305 | 1959 ns | 6753 ns |
| **AES-128-GCM** | **828 ns** | **1305 ns** |

#### 性能（同端口 ABAB 交替，服务端 1 核 ARM）

| 项 | rev.2 | rev.3 | 变化 |
|---|---|---:|---:|
| 单流 100MB | 12.3 MB/s | **16.8 MB/s** | **+36%** |
| 4 并发合计 | 12.7 MB/s | **17.0 MB/s** | **+34%** |
| 服务端 CPU | 71.8% | **63.1%** | −8.7pp |
| 　内核态 | 52.9% | **46.6%** | −6.3pp |
| 每 MB/s 的 CPU | 5.49 %/(MB/s) | **3.78 %/(MB/s)** | **−31%** |
| QUIC RTT | 78~80ms | 80~82ms | 无恶化 |
| 客户端建连 | ~514ms+ | **220~241ms** | −294ms |

三项来源：

1. **AES-128-GCM**（见上表）
2. **服务端发送默认 AF_PACKET**：`arpLookup` 照抄 Rust 的
   `from_str_radix("0x2", 16)` 让 AF_PACKET 发送 fd **从未被创建**，
   一直实际走 IPPROTO_RAW。启用它需要三个前提（源地址必须是本机网卡地址、
   本机/回环目标强制 RAW、QDISC_BYPASS 保持关闭），全部已实现。
3. **PACKET_QDISC_BYPASS 按驱动白名单开启**：只在 `virtio_net` 上默认开
   （实测 −13% CPU/字节）；e1000/QEMU 会静默丢包，故按驱动判断。

#### 其它

- **日志全部纳入 sing-box 的 `log.level`**：新增 `flowtls/log.go`，
  `Logger` 接口签名与 `log.ContextLogger` 逐字一致，适配层零适配器注入。
  11 处标准库 `log.Printf` 清零；`nil` 语义为静默。
- **建连省掉 514ms**：ARP 只在真要 AF_PACKET 时才查，
  IPPROTO_RAW 路径完全不碰 `/proc/net/arp`。
- **本地入口监听 `0.0.0.0`** 提升为硬约束（`AGENTS.md` 第 19 条）。

#### 已评估但**未采纳**的优化（都有实测数据）

| 项 | 结论 |
|---|---|
| recvmmsg 批量收包 | 0.0388 vs 基线 0.0402，噪声内；理论上限本就只有 2% |
| AF_PACKET TX_RING | **0.0426，慢 16%**；SOCK_DGRAM 下无法指定目的 MAC，必须 SOCK_RAW 多写以太网头 |
| 每包自建 IP/TCP 头 | 1001 ns/包 ≈ 1% 单核，不是瓶颈 |
| 缩小包数（提 MTU） | 受路径 MTU ≥1428 限制，上限 +1% |

recvmmsg 实现保留但默认关闭（`FLOWTLS_RECVMMSG=1`）；
TX_RING 生产代码已删除，只留 `flowtls/txring_probe_test.go` 作证据。

#### 升级检查清单

```bash
# 1. 两端都换二进制（rev.3）
./dist/sing-box-1.14.4-rev.3-linux-amd64 check -c server.json
./dist/sing-box-1.14.4-rev.3-linux-amd64 check -c client.json

# 2. 确认发送路径
grep "发送路径" /var/log/sing-box.log | tail -1
#   服务端期望：af_packet+qdisc_bypass（virtio_net）或 af_packet（其它驱动）
#   客户端期望：ipproto_raw

# 3. 对比建连时间：应从 ~514ms 降到 ~230ms
```

## 2026-11-15 17:35 (北京时间)

### 调研：quic-go 用户态路径的可动范围（ACK / 发送调度 / BBR）

逐行读 `sagernet/quic-go`、`sing-quic/congestion_meta2`、`sing-quic/hysteria2`
之后，把上一轮「转向用户态路径」的待办收敛成一张可执行的表。

**核心发现：我们和 sing-box 里的 hy2 用的是同一份 quic-go fork、同一个 BBR 库。**

| 项 | 原版 quic-go | hy2 | 我们 | 可调？ |
|---|---|---|---|---|
| ACK 策略 | 常量写死 | 同 | 同 | ❌ `packetsBeforeAck=2` / `MaxAckDelay=25ms` 都在 `internal/` |
| pacing | 无入口 | 同 | 同 | ❌ |
| BBR 本体 | — | `congestion_meta2` | 同 | ✅ 但我们硬编码 `ProfileStandard` |
| Brutal | — | ✅ | ❌（刻意，Rust 也没有） | — |
| 窗口钳制 | — | ❌ | ✅ `cappedBbr` + 丢包自适应 | — |
| 发送批量化 | 靠 UDP **GSO** | 同 | **`sendmmsg(64)`** | 我们没 GSO，这是必然替代品 |

另外记一处**实现与设计文档的偏离**：`PROJECT_PLAN §3` 写的是「`WriteTo`
内同步 sendto（无队列）」，实际是 `txCh(64)` + 独立 `txLoop`。
历史原因是 sendmmsg 必须攒批；代价是本地排队会被 quic-go 算成网络 RTT
（v1 用 4096 深队列时抬到 213ms，现在 64 深压到 80~85ms）。
如实记下：**它是有代价的设计，不是免费的**。

`PROJECT_PLAN` 已按「性价比」重排后续方向：
重写 `internal/` 常量（违反 AGENTS 约束 9，需单独评估）
> 重标定 `cappedBbr` 阈值（不改依赖，风险最低）
> 减少包数（上限 1%，不做）。

### 安全：重写 `d77c0c67` 并强推，清除历史中的真实 IP

`git filter-repo --replace-text` 把两个真实地址替换为 RFC 5737 占位值，
`d77c0c67` → `6ae08093`，后续提交哈希同步变化，强推 `main`。

验证：全历史 `git grep` 两个 IP 零命中；分支（`legacy-go`/`legacy-rust`）与
3 个 tag 完好；`docs/leak_check.sh` PASS。备份在 `/tmp/FlowTLS-git-backup-155901`。

## 2026-11-15 17:10 (北京时间)

### 安全：测量脚本里写死了真实跳板与服务端 IP（CI 门禁抓到）

新增的 `docs/ab_kernel.sh` / `docs/ab_recvmmsg.sh` 为了省事直接写死
`ssh -J root@<跳板> root@<服务端>`，CI 的 `docs/leak_check.sh` 报出两个
可疑公网 IPv4 并失败。

**为什么没被本地拦住**：脚本写完就直接提交了，而当时的 `make verify`
**不含** leak_check（只校验版本号与 tags），leak_check 只在 CI 里跑。

修正：

1. 两个脚本改为从环境变量取连接信息，仓库里不再有任何真实地址：
   ```bash
   : "${FLOWTLS_SERVER:?请设置 FLOWTLS_SERVER（例如 root@203.0.113.10）}"
   SSH="ssh ${FLOWTLS_SSH_OPTS:-} -o ConnectTimeout=15 ${FLOWTLS_SERVER}"
   ```
2. **leak_check 接进 `make verify`**，并新增 `make leak` 单独入口
   （不需要 build，提交前随时跑）。本地能拦的事不该等 CI。
3. `AGENTS.md` 约束 18 补充：测量/运维脚本连接哪台机器必须从环境变量取。

**暴露面评估**：这两个 IP 在 2026-11-15 01:10 的条目里已被判定为
「已泄露、应按泄露处置」（当时已公开约 5 天），所以本次复发**没有扩大暴露面**。
但仍在 `d77c0c67` 的历史里，处置建议见下。

**未做（需决策）**：是否用 `git-filter-repo` 重写 `d77c0c67` 并强推。
考虑到这两个地址本来就要按已泄露处理（应更换 `ip_id_mark`、
伪装域名与证书），重写历史的收益有限；若决定做，步骤与 DEVTIPS 119 相同。

## 2026-11-15 16:00 (北京时间)

### 内核态优化实测：recvmmsg 无可测收益、TX_RING 负收益（两者都不启用）

把上一轮列的待办「接收侧 recvmmsg」「AF_PACKET TX_RING」都完整实现并测了。
判据用**服务端 CPU秒/MB**（与链路状态无关），方法用**同端口 ABAB 交替**。

| 档 | n | CPU秒/MB 中位 | 判定 |
|---|---:|---:|---|
| 基线（逐帧 recvfrom + sendmmsg） | 8 | 0.0402 | — |
| recvmmsg（8 槽位） | 6 | 0.0388 | 噪声内，**不成立** |
| TX_RING（mmap 零拷贝环） | 6 | **0.0426** | **慢 16%，负收益** |

- **recvmmsg 保留但默认关闭**（`FLOWTLS_RECVMMSG=1` 开启）：惰性、无副作用，
  留作高 pps 场景备选。理论上限只有 ~2%（省 48 次 syscall / 3ms），
  实测与上限一致——**syscall 次数本来就不是瓶颈**。
- **TX_RING 生产代码已删除**：它只省「用户态→内核」那次拷贝，
  内核 `tpacket_snd` 仍要 `skb_copy_to_linear_data`，且必须用 SOCK_RAW
  （SOCK_DGRAM 下无法指定目的 MAC，实测 4 种布局全部静默丢包），
  还要多写 14 字节以太网头。多一个 fd + 1.7MB mmap 换来负收益。

保留 `flowtls/txring_probe_test.go` 作为**可执行的证据**（自包含，不依赖生产代码），
下次有人想再试时先跑它、再读里面的数字。

#### 顺带固化的方法论

1. **AAA-BBB 会测出假收益**：首测「6 轮 off → 6 轮 on → 6 轮 off」得到
   off=0.0414 / on=0.0371 / off2=0.0379 —— off2 与 on 几乎相同，
   说明 10% 的差异全是**时间漂移**。改 ABABAB 后差异缩到噪声内。
2. **切换后必须校验进程/端口真的就绪**：`server.json` 带 `masquerade`
   会 bind 内核 TCP 8443，上一个进程刚退出时端口仍被占，
   新进程 bind 失败直接 FATAL → 该档全部测成 0 MB/s，看起来像「代码跑不动」。
3. 脚本固化为 `docs/ab_kernel.sh`（ABAB + 两处启动校验）。

#### 结论：内核态这条路已经走到头

内核态仍是最大项（~46%），但剩下的都是**每包必然发生的工作**：
skb 分配、设备 DMA、netfilter（部分）、软中断。用户态能做的
（批量 syscall、零拷贝环、构包开销、加密算法）已经逐个量完，全部走完一遍。

下一步若还要提吞吐，方向应该转向 **quic-go 用户态路径**（ACK 策略、
发送调度）或**减少包数**，而不是继续在 socket 层找收益。

## 2026-11-15 14:35 (北京时间)

### 部署要求：本地客户端入口必须监听 `0.0.0.0`

把「本地入口一律 `0.0.0.0`」提升为**硬约束**（`AGENTS.md` 第 19 条），
并同步到所有文档与示例配置。

原因：写 `"listen": "127.0.0.1"` 时只有本机回环能连，局域网设备、
Docker 容器、WSL2、另一台虚机全部连不上，而现象只是「Connection refused」，
`sing-box check` 不报任何问题，隧道日志也一切正常——极易误判成隧道故障。

代价（如实记录）：绑 `0.0.0.0` 等于把带口令的 SOCKS5/HTTP 入口开放给整个
局域网，所以 `users` 里的口令必须改掉示例值；只需本机时用防火墙限网段，
而不是改回回环。

同步位置：`AGENTS.md`（约束 19）、`README.md`（客户端小节加警示块）、
`docs/MIGRATION.md`、`deploy.example/client.json`、`DEVTIPS.md` 第 128 条。

## 2026-11-15 13:20 (北京时间)

### wire format v3：外层 AEAD 换成 AES-128-GCM；服务端发送默认 AF_PACKET

**破坏性变更**：协议版本 v2 → v3，两端必须同时升级。

#### 1. 换成 AES-128-GCM（申请项）

`codec.go` 的 AEAD 从 ChaCha20-Poly1305 换成标准库 AES-128-GCM，密钥长度 32→16 字节。
HKDF 的 salt 与 info 同步改为 v3（`flowtls-faketcp-v3` / `... aead key v3`），
nonce/tag 长度不变（12/16），因此**记录布局与首包头完全不变**。

理由是可量化的（`codec_bench_test.go`，1332B 一 Seal + 一 Open）：

| 算法 | amd64 | 新加坡 1 核 ARM（有 aes+pmull） |
|---|---:|---:|
| ChaCha20-Poly1305（v2） | 1959 ns | **6753 ns** |
| AES-128-GCM（v3） | 828 ns | **1305 ns** |

ARM 上快 **5.2 倍**，amd64 上快 2.4 倍。开发阶段只维护 v3，不做双算法兼容。

冻结向量同步换代：`testdata/wire_v3_golden.bin` + `wire_v3_golden_authid.txt`
（由新增的 `TestWriteFrozenVector` 用固定 nonce 生成，`FLOWTLS_WRITE_VECTOR=1` 重建）。
v2 的 Rust 向量已删除——换算法后它在密码学上不可能再被解开，留着只会是一条永远红的门禁。

#### 2. 服务端发送路径默认 AF_PACKET（此前一直是 IPPROTO_RAW）

`arpLookup` 照抄了 Rust 的 `from_str_radix("0x2", 16)`，而 `/proc/net/arp` 的 Flags
列带 `0x` 前缀，解析必然失败 → AF_PACKET 发送 fd **从未被创建**。现在：

- `parseARPFlags` 剥前缀（新函数，不动 `parseHexUint32`——它还给 `/proc/net/route` 用）；
- `newRawSocket` 新增 `wantAFPacket` 参数：**服务端 true / 客户端 false**；
- 新增 `addrOnHost` / `isLocalDst`：配置的源 IP 不在本机网卡上时自动换成探测到的
  出口地址（AF_PACKET 不会像 IPPROTO_RAW 那样回填 `saddr`，NAT 云主机会被反欺骗丢包）；
  发往本机/回环的目标强制走 RAW（否则本机联调直接断）。

**客户端默认仍走 IPPROTO_RAW**：下载方向客户端只发 ACK，实测换 AF_PACKET 后吞吐
无差别（19.8 vs 18.4 MB/s，在链路漂移内），却要付旁路 conntrack 的风险（DEVTIPS 86）。

叠加收益：ARP 只在真要 AF_PACKET 时才查，**建连省掉 514ms 的纯等待**
（DEVTIPS 108 记录的那笔固定开销）。实测建连 514ms+ → **220~241ms**。

#### 3. 试过 recvmmsg 批量收包，已回退（但当初的 RTT 归因是错的）

一度把收包改成 `recvmmsg`（一次 8 帧），当时观察到 RTT 79ms → 220ms，于是回退，
并把原因写成「批量化拉长了 5ms 心跳，延迟确认退化成等下一个包」。

**该归因已证伪**（2026-11-15 14:05）：用「同一份未改动的 rev.1 二进制只换监听端口」
做对照，8443 是 77ms、9743 是 221ms；再把两个版本端口对调后，
**v3 在 8443 也变成 221ms，而 rev.1 在 9443 也是 220ms**。
结论：220ms 是跨境链路的**流级别/时段性两态**，与本仓任何改动无关。
详见 DEVTIPS 125。

回退仍保留——因为两个版本在 CPU 与吞吐上都没有可复现差异，
保留逐帧收可以让代码少一层手写 `mmsghdr`/`iovec` 布局与 1MB 槽位缓冲。

#### 实测（本地 100MB 文件源，交替 A/B，服务端 1 核 ARM）

测量方式见新增的 `docs/ab_bench.sh`（单流 + 并发交替，同一时间窗内轮流跑）。

| 项 | 旧（v2 ChaCha + raw） | 新（v3 AES + af_packet） | 变化 |
|---|---|---:|---:|
| 单流 100MB（中位） | 12.3 MB/s | **16.8 MB/s** | **+36%** |
| 4 路并发合计 | 12.7 MB/s | **17.0 MB/s** | **+34%** |
| 服务端 CPU | 71.8% | **63.1%** | −8.7pp |
| 　其中内核态 | 52.9% | **46.6%** | −6.3pp |
| 每 MB/s 的 CPU 成本 | 5.49 %/(MB/s) | **3.78 %/(MB/s)** | **−31%** |
| QUIC RTT（两端一致） | 78~80ms | **80~82ms** | 无恶化 |
| 客户端建连 | ~514ms+ | **220~241ms** | −294ms |

内核态仍是最大项（46.6%），说明 AF_PACKET syscall 仍是主要瓶颈，
但已经从「每包一次 sendto/recvfrom + 路由 + netfilter」降到「qdisc + 驱动」。
下一步若要继续压，方向是 `PACKET_QDISC_BYPASS`（本机 e1000 会静默丢包，需真机验证）
与减少每包的自建 IP/TCP 头开销，而不是加密。

#### 4. PACKET_QDISC_BYPASS：按驱动白名单默认开启

实测（生产服务端 virtio_net，1 核 ARM，传 100MB 的服务端 CPU）：

| 配置 | CPU秒/MB |
|---|---:|
| bypass 关闭 | 0.044 |
| bypass 开启 | **0.038**（−13%） |

但它在 e1000/QEMU 上会 **sendto 返回成功而包不上线**（DEVTIPS 84），
且完全静默。所以改成**驱动白名单**：只有 `virtio_net` 默认开启，
其它驱动保持关闭；`/sys/class/net/<if>/device/driver` 读不到时也保持关闭。
启动日志会如实打印 `af_packet+qdisc_bypass`，避免「以为开了/以为没开」。
环境变量 `FLOWTLS_QDISC_BYPASS=1/0` 仍可强制覆盖。

#### 5. 「每包自建 IP/TCP 头」实测不值得优化

新增 `packet_bench_test.go`：

| 项 | ns/op |
|---|---:|
| `BuildPacketInto`（1332B 载荷，含两次校验和） | **1001** |
| 　　其中 `sum16` 扫描 | 294 |
| `BuildPacketInto`（纯 ACK，52 字节） | 62 |

9400 pps（100Mbps 单向）时 1001ns × 9400 ≈ **0.94% 单核**；16 MB/s（15700 pps）
也只有约 1.6%。**它不是瓶颈**，与「加密是瓶颈」是同一类误判——
真正的成本全在内核态（46.6%）。

#### 门禁


`make build`（amd64+arm64）/ `make verify` / `docs/interop_check.sh`（v3 向量）/
`docs/leak_check.sh` / 双端 `sing-box check` / `go test -race` / `gofmt` 全部 PASS。

## 2026-11-15 12:05 (北京时间)

### 日志：flowtls 传输层日志全部纳入 sing-box 的 `log.level`

现场反馈「默认启动会产生大量没必要日志」。核查后确认根因不是缺一个开关，
而是**两套日志体系并存**：

| 日志 | 改造前 | 受 `log.level` 控制 |
|---|---|---|
| `QUIC 路径统计` | `logger.Debug` | ✅ 是 |
| `FakeTCP 通道已就绪`、`raw recv 失败`、`发送失败`、`收包缓冲不足`、`清理旧会话`、`握手超时` 等 11 处 | 标准库 `log.Printf` | ❌ **否** |

后果：把配置改成 `"level": "error"` 也无法安静——标准库那批照样写 stderr。
实测服务端 `level: debug` 累积 15MB 日志（83596 条 DEBUG，其中 35189 条是路径统计）。

处理（**不新增任何配置项**，直接复用 sing-box 标准）：

- 新增 `flowtls/log.go`：定义 `Logger` 接口，方法签名与 sing-box
  `log.ContextLogger` 的 `Debug/Info/Warn/Error(args ...any)` **逐字一致**，
  适配层直接把 `h.logger` / `o.logger` 赋给配置字段，**零适配器代码**。
- `ClientConfig` / `ServerConfig` 新增 `Logger` 字段，**nil = 静默**
  （不回退到标准库：库不该在宿主不知情时写 stderr）。
- `Session` / `Listener` / `rawSocket` 全部改为经注入的 logger 输出，
  11 处标准库调用清零。级别归类：收包/发包失败与握手超时→Error，
  收包截断→Warn，建连与清理旧会话→Info。
- 联调工具 `cmd/ftdial`、`cmd/ftserver` 显式用新增的 `flowtls.StdLogger()`，
  保持原有可见性；`quic.LogStats` 保留标准库并加注释限定「仅联调工具」。
- `flowtls/codec_bench_test.go`: 新增加密开销基准（见下一条）。

实测验证（`rev.2` 二进制，连新加坡服务端）：

| 配置 | 20 次请求 | 路径统计 | 总日志 |
|---|---|---|---|
| `level: info` | 20/20 成功 | **0 条** | 86 行 |
| `level: debug` | 5/5 成功 | 每 2 秒 1 条 | 36 行（5 请求） |

### 基准：加密算法开销实测（amd64 本机 + 新加坡 1 核 ARM）

新增 `flowtls/codec_bench_test.go`，用途是**排除法**——先确认外层 AEAD
是不是 CPU 热点，再决定要不要换算法。1332B 载荷，一 Seal + 一 Open：

| 算法 | amd64 ns/op | ARM ns/op | ARM 吞吐 |
|---|---:|---:|---:|
| **ChaCha20-Poly1305（当前线上）** | 1959 | **6753** | 197 MB/s |
| AES-128-GCM | 828 | 1305 | 1020 MB/s |
| AES-256-GCM | 1045 | 1589 | 838 MB/s |
| ChaCha20 XOR（不认证） | 2921 | 1742 | 765 MB/s |
| Poly1305 tag（不加密） | 538 | 1333 | 1000 MB/s |

服务端 CPU 有 `aes` / `pmull` / `sha2` 硬件加速，AES-GCM 比 ChaCha20-Poly1305
**快 5.2 倍**；本机 amd64 快 2.4 倍。但绝对量级上 6753ns/包 × 9400pps
（100Mbps）≈ 6.3% 单核，**不足以解释「带宽跑不高」**——
下一步应查 AF_PACKET syscall 与 quic-go 用户态路径。换算法是收益明确的优化，
但不是当前瓶颈。

## 2026-11-15 01:10 (北京时间)

### 安全：全历史脱敏（真实服务器 IP 与伪装域名曾进 public 仓库）

仓库自 2026-11-10 起是 public，`CHANGELOG.md` / `DEVTIPS.md` /
`docs/PROJECT_PLAN-v1.md` / `docs/bench.sh` / `flowtls/packet_test.go` 等文件
把三台服务器的公网 IP、内网地址、`ip_id_mark`、客户端源端口和伪装域名写成了
明文（三个分支都有）。

**核查确认未泄露**：`DEPLOY_CREDENTIALS.md`、`deploy/` 目录、`ssl/` 里的真证书
（CloudFlare Origin CA），以及任何私钥 / token / 生产密码——全历史 blob 与
commit message 扫描均零命中；`sing-box/` 里的 `PRIVATE KEY` 全是上游测试夹具。

处理：
- `git-filter-repo` 重写 `main` / `legacy-go` / `legacy-rust` 三个分支与 5 个 tag
  的全部 2899 个提交，blob 与 commit message 都替换；占位值统一为
  `203.0.113.10` / `198.51.100.11` / `203.0.113.12` / `10.0.0.10` /
  `example.com`，`ip_id_mark` 示例改 30583、源端口示例改 44333。
- 强制推送全部分支与 tag（`legacy-go` 原先只在本地，这次一并推了清洗后的版本）。
- 重写后复查 30866 个对象，泄露串命中数为 0。
- 新增 `docs/leak_check.sh` 白名单门禁并接入 CI，防止再次发生。

**已知残留**：被强推掉的旧提交在 GitHub 上仍可按 SHA 直连读取
（`raw.githubusercontent.com/.../<旧SHA>/...` 返回 200，已实测）。彻底清掉需要
向 GitHub Support 申请清理未引用对象与 cached views，或删除后重建仓库。

**必须按「已泄露」处理部署**：IP 已公开约 5 天，应更换 `ip_id_mark`、
更换伪装域名与证书，必要时迁机；`docs/bench.sh` 里暴露的 8081 明文 HTTP 代理
需关闭或加认证。

## 2026-11-14 22:15 (北京时间)

### 修复：跳板客户端 65501 端口映射自环

跳板（198.51.100.11）`/opt/proxy/client.json` 加了 65501 的 `direct` 入站，
但没加 `inbound: [fwd-server-65501] → flowtls-out` 路由规则。目标 127.0.0.1 命中
`ip_is_private → direct` 后 sing-box 连自己的 65501 形成无限自环，
fd 耗尽报 `too many open files`。已把规则插到私网规则之前并重启，
`curl 127.0.0.1:65501` 经隧道返回服务器 tproxy 容器页面，socks 51080 → 204 正常。
详见 DEVTIPS 118。

## 2026-11-14 21:19 (北京时间)

### 修复：未配置 site_dir 时使用 web/index.html（随 1.14.4-rev.2 发布）

**已发布**：https://github.com/luowei729/FlowTLS/releases/tag/v1.14.4-rev.2
（19 个 Linux 架构 + `sha256sum.txt`，非 prerelease）。已下载 amd64 包验证：
二进制版本号与 tags 正确，嵌入页为 `web/index.html` 内容，旧的 “It works” 占位页已不存在。

此前省略 `masquerade.site_dir` 会回退到 `masquerade.go` 中硬编码的 “It works” 页面，
与仓库 `web/index.html` 不一致。现在用 `go:embed` 将该文件嵌入二进制；目录未配置或
找不到首页时都使用它。若显式配置 `site_dir` 且其中有 `index.html`，仍优先返回该文件。

`/tmp/flowtls-server.json` 已移除 `site_dir`，证书路径按部署配置改为 `/opt/proxy/`。
新增默认页面回归测试，FlowTLS 适配层 race 测试通过。需要重新构建并部署二进制后生效。

## 2026-11-14 20:38 (北京时间)

### 首次正式发行完成：v1.14.4-rev.1

通过手动 Build workflow 发布 19 个已验证的 Linux 架构包及 `sha256sum.txt`，
Release 为正式版（非 prerelease）：
https://github.com/luowei729/FlowTLS/releases/tag/v1.14.4-rev.1

测试门禁、19 个架构构建、打包和 Release 上传全部通过。push 触发的 CI 也通过，
现只运行验证/测试，不再重复构建矩阵。

## 2026-11-14 20:19 (北京时间)

### 调整：放弃自动更新上游源码，改为手动触发全架构发布

删除自动同步上游 workflow。开发者手动同步 sing-box 正式 Release 源码与依赖，
检查后在 Actions 手动运行 `Build`；输入版本（默认取 `VERSION`），先跑测试和
全部受支持的 Linux 架构矩阵，通过才创建 `v<版本>` tag 与正式 Release。已存在的 tag 会被拒绝，
避免覆盖版本。

先前试行自动同步时遇到开发分支依赖冲突和 workflow 派发 403；自动方案已停止，
失败过程没有创建正式 Release。首轮 Build 的 20 个 Linux 架构通过，Windows/macOS/FreeBSD
因非 Linux socket stub 缺少 FakeTCP 编译所需定义而失败，故发行目标限定为 Linux。

## 2026-11-14 19:16 (北京时间)

### 核对：测速期间两端日志里的 ERROR 不是故障

用户自己测速后核对了当前进程的日志。客户端（18:55 启动，`client-sg-1080.json`）
182 条 ERROR，服务端（18:55:32 启动，pid 3480954）103 条 ERROR。
两边都是同一种：

```
connection download closed: stream N canceled by local|remote with error code 0
```

客户端是 `by local`，服务端是 `by remote`。目标是测速节点，
持续时间集中在 15 秒和 60 秒，19:12 之前每分钟只有 1~2 条。
同一时段没有 panic、握手失败、收包截断。错误码 0 是 QUIC 的 `NO_ERROR`，
测速程序自己关掉下载就会这样。详见 `DEVTIPS.md` 114。

## 2026-11-14 19:10 (北京时间)

### 实测：修复后的 Go 与 Rust 同窗口完整对比

两端都是当前修复版。1080 只走 Go→Go，1081 只走 Rust→Rust，同一分钟并行，
三段分开跑，互不抢带宽。每段 90 秒。上传接收端会读完请求体并回 `200`。

| 项 | Go | Rust |
|---|---|---|
| 首字节，样本 / 失败 | 337 / 0 | 188 / 0 |
| 首字节 min / p50 / p90 / max | 73 / 77 / 84 / 448 ms | 84 / 98 / 104 / 297 ms |
| 首字节标准差 | 33 ms | 23 ms |
| 下载 100MB，完整次数 | 7 | 6 |
| 下载 min / p50 / max | 6.7 / 8.5 / 9.1 MB/s | 6.1 / 6.7 / 7.2 MB/s |
| 上传 20MB，完整次数 / 失败 | 24 / 0 | 26 / 0 |
| 上传 min / p50 / max | 4.7 / 5.8 / 6.4 MB/s | 5.2 / 5.9 / 7.5 MB/s |

首字节长尾各有一次（Go 448ms、Rust 297ms），其余都贴着 p50。
上传和下载没有失败，也没有中断在半截的样本。

## 2026-11-14 19:30 (北京时间)

### sing-box/protocol/flowtls/web/index.html 已替换为 NGINX 的默认页面

伪装页面默认改为 nginx 官方的默认页面

## 2026-11-14 19:05 (北京时间)

### 修复：延迟确认只在下一个包到达时才发送，单个响应的 ACK 被推迟一个往返

`flushDelayedACK` 原来只在 `Recv` 返回之后调用。一个请求或一个响应之后
没有下一个包，累计未确认的数据段就一直攒着，直到保活或下一次请求。
两端对抓把方向定清了：

| 位置 | 修复前 |
|---|---|
| 服务端网卡：请求到达 → TCP ACK 发出 | 0.08ms |
| 客户端网卡：同一段 | 221ms |

差额是客户端把对端响应的 ACK 压住，QUIC 的 RTT 采样采到的就是这段。

修法：客户端 `recvLoop` 和服务端 `Listener.recvLoop` 都用单独的收包协程，
主循环每 5ms 醒一次。没有新包也调用 `flushDelayedACK`。规则没变
（满 2 段或超过 40ms），只是判断不再依赖下一个包。

验证（修复后，1080 Go→Go 与 1081 Rust→Rust 同时测）：

| 项 | Go | Rust |
|---|---|---|
| 首字节，连续采样 | 74–77ms（6 次） | 86–99ms（3 次） |
| 服务端网卡：请求到达 → ACK → 响应 | 0.06ms / 26ms | — |
| 客户端收到响应 | 80ms | — |

## 2026-11-14 18:30 (北京时间)

### 去掉握手完成后自己加的一轮发送等待

通道只在建立时握手一次。之后每个 QUIC 包都是 `WriteTo` 直接封成
TCP 段，交给 `txLoop` 看到就发，不再看握手状态。

`cappedBbr` 里此前多加了 `HasPacingBudget` / `TimeUntilSend`：
一个窗口发满后要等到下一个 RTT 才放行，ACK 和数据包走同一条判断。
Rust 没有这层。已删除。窗口上限仍由 `GetCongestionWindow` 和
`CanSend` 钳住，发包节奏交回内层 BBR。

部署后复测（1080 → 8443）：请求离开本机到对端 ACK 回来仍是 **221ms**
（Rust 同刻 79ms）。所以这 140ms 不是这层等待造成的。
对端收到后立即回了 TCP ACK，QUIC 的响应是到点才发。

## 2026-11-14 17:45 (北京时间)

### 真链路并行对照：Go 的 RTT 稳定地比 Rust 多约一个往返

经跳板 `198.51.100.11` 连新加坡。两条隧道同时存在、不交叉：

- 1080：本机 Go 客户端 → 远端 Go 服务端（8443），生产进程未动
- 1081：本机 Rust 客户端 → 远端 Rust 服务端（8445），源端口 44321

同一 3 分钟窗口（各约 150~370 次小请求，下载各 9~10 次 100MB，全部 HTTP 200）：

| 项 | Go→Go | Rust→Rust |
|---|---|---|
| 应用层首字节 | p50 **252ms**，最小 227，p90 281，最大 514，标准差 49.5ms | p50 **113ms**，最小 86，p90 134，最大 244，标准差 19.5ms |
| 空闲 QUIC RTT | 服务端稳定报 **220~221ms** | 两端都报 **80~85ms** |
| 下载 | 4.79~5.90 MB/s，p50 5.31 | 4.40~6.85 MB/s，p50 4.96 |

差额约 140ms，接近两条隧道各自的一个往返，不是本机 `netem` 那种链路漂移。
下载速度这次没有稳定差距。上传没跑成：远端 18081 不接收 POST，
直连 SSH 又超时，没有在这次测量里改远端。

**顺手修了一处时钟换算**（`flowtls/quic/capped.go`）：突发窗口的起点原来
经过 `time.Unix` 绕回墙上时间。`monotime` 是单调时钟，NTP 拨一下墙上时间
就会让到期判断提前或推迟。改为直接保存单调时钟的纳秒。
`TestBurstQuota` / `TestBurstFollowsWindow` PASS。
**2026-11-14 18:10 补充**：两端都换成了包含这条修正的二进制。
抓包确认差额不是链路：Rust 请求往返 79ms，Go 216ms，包在本机是立即发出的，
137ms 发生在对端收到之后、ACK 离开之前。给收包循环加 5ms 唤醒的尝试
没有改变这个数字，已撤回。1080 已切到当前代码，旧客户端不再保留。

## 2026-11-14 17:04 (北京时间)

### 修复：窗口上限只钳了在途字节，没有钳发送速率

**对照**：Rust `CappedBbr::window()` 被 quinn 的 pacing 直接拿去算
`capacity = window / rtt`，所以钳窗口同时限制了突发和持续速率。
quic-go 的 pacer 读的是 BBR 自己的带宽估计，`GetCongestionWindow` 只管在途上限。
之前的移植只覆写了 `GetCongestionWindow` 和 `CanSend`，
带宽估计一旦被抬高，会在一个 RTT 内把整窗数据突发打出去，然后干等 ACK——
表现为「连接活着但没速度」。

**修法**（`flowtls/quic/capped.go`，不改依赖、不改自适应参数）：
覆写 `TimeUntilSend` / `HasPacingBudget` / `OnPacketSent`。
每个最小 RTT 内最多突发一个窗口上限的字节，发完等到下一个 RTT。
取「内层 pacing」与「这个上限」里更晚的时刻：估计正常时行为不变，
估计虚高时由窗口上限兜住。RTT 用 `MinRTT`，避免排队延迟把速率越压越低。

**验收**（2026-11-14 17:20，本机）：

| 项 | 结果 |
|---|---|
| `TestBurstQuota` / `TestBurstFollowsWindow` | PASS（一窗发完必须等下一个 RTT；缩窗后下一轮配额跟着变） |
| `go test -race -count=1 ./...` | PASS |
| `docs/interop_check.sh` | PASS |
| `docs/e2e_matrix.sh`（Go↔Go，TCP 200 + UDP DNS） | PASS |
| `make verify` | PASS（`1.14.4-rev.1`，tags 含 `with_flowtls`） |

**RTT 稳定性对照**（2026-11-14 17:25，本机回环，只对 8443 加 `netem delay 70ms`，
Go 与 Rust 交替各 3 轮。单向 70ms，回环两个方向都经过队列，所以基线是 140ms）：

| 项 | Go | Rust |
|---|---|---|
| QUIC RTT | n=24，140~141ms，标准差 0.37ms | n=12，140~141ms，标准差 0.28ms |
| 应用层首字节（各约 150 次，全部 HTTP 200） | p50 142.6 / p90 145.0 / 最大 146.8，标准差 0.99ms | p50 142.8 / p90 144.6 / 最大 146.9，标准差 1.11ms |

没有出现「Go 把 RTT 抬到 212ms」的现象。无丢包的 70ms 链路上，
两边的 RTT 一样稳，pacing 钳制没有引入额外抖动。

同一条件下限时 8 秒下载：Go 7.0 MB/s，Rust 8.8 MB/s（单次，不作倍数结论）。
跨境链路上「变差时偶发卡死」仍未复测：本机 `netem` 不是那条链路。

测量踩坑：发行版进程名会被截成 `sing-box-1.14.4`，`pkill -x sing-box` 杀不掉，
下一轮 curl 会打到还活着的另一个实现上。8443 是 raw socket，`ss` 看不到监听。

## 2026-11-14 16:35 (北京时间)

### 真链路实测：推翻「Go×Go 恒定慢 2 倍」这一结论；修掉 SYN-ACK 判定的多余条件

**背景**：上一阶段遗留的核心疑问是「Go×Go 真链路 6~7 MB/s，Rust↔Rust 15~16 MB/s」，
一直按「实现有 2 倍性能差距」在找原因。这次按建议做了真链路验证。

**1）真链路特征实测（服务端 + 客户端两处 `QUIC 路径统计`，统计口径已在上一版修正）**

| 项 | 观测值 |
|---|---|
| RTT | **77ms ~ 235ms（同一会话内变化）** |
| 丢包 | **2.6% → 9.5%（累计，随链路状态变化）** |
| 丢包突发结构 | 抓包 6543 个序号空洞，**100% 是单包丢失**（最大一次 9 包）→ **不是突发丢包** |

抓包方法：伪造 TCP 的每个数据包在线上是一段连续 `seq:end`，把收到的区间排序合并，
相邻区间之间的空洞就是真正丢掉的字节。**不需要两端对时钟**，也不需要解 QUIC。

**2）交替 A/B（同一时间窗内轮流跑 Go 与 Rust，避免链路漂移污染结论）**

| 轮次 | Go×Go | Rust↔Rust |
|---|---|---|
| 修复 `isSYNACKFor` 前 | 15.5 / 5.0 / **0（握手超时）** MB/s | 13.6 / 14.5 / 14.7 MB/s |
| 修复后 | 11.0 / 12.3 MB/s | 5.1 / 5.2 MB/s |

**结论：不存在稳定的 2 倍差距。** 链路本身在 5~15 MB/s 之间波动，
两个实现在同一窗口内互有胜负（修复后 Go 反而比 Rust 快一倍）。
历史上的「6~7 vs 15~16」几乎可以确定是**非同时刻的两次测量**，
被链路自身漂移放大了。

**3）修掉一个多余判定（与 Rust 不一致）**

```go
// Rust client.rs:767
flags & TCP_SYN != 0 && flags & TCP_ACK != 0 && awaiting_syn_ack
// Go（修复前）
同上 + p.Ack == s.synISN+1        // ← 多出来的，Rust 没有
```

这条只会带来一种后果：ACK 号一旦对不上，**有效的 SYN-ACK 被静默丢弃**，
客户端只能在 1/2/4/8 秒退避后重传 SYN，很容易撞上 sing-box 那侧的建连超时
（实测日志 `flowtls 握手失败: context deadline exceeded`，7 次建连里出现 3 次）。
四元组已由 `matchPeer` 过滤，真正鉴权是后续 AEAD，放宽不降低安全性。

修复后交替验证 2 轮，**握手失败 0 次**，Go 均为 11~12 MB/s。

**4）部署**：服务端已更新为本次构建（`/opt/flowtls/sing-box`，原文件备份为
`sing-box.bak-20261114-1616`，回滚只需 `mv` 回去再重启）。客户端按原状保持运行。

**验收**：`go test -race -count=1` / `make build`（amd64 + arm64）/ `make verify` /
`docs/interop_check.sh` / `docs/e2e_matrix.sh` 全部 PASS。

## 2026-11-14 16:15 (北京时间)

### 修复：`PacketsLost` 在 BBR 下恒为 0，导致「按丢包率收缩窗口上限」是死代码

**根因（读依赖源码确认）**：quic-go 的 `connStats.PacketsLost` **只在
`internal/congestion/cubic_sender.go:200` 里累加**，BBR 路径完全不填。
而我们从 Rust 移植的 `windowController.loop` 正是用它算丢包率：

```go
totalLost += s.PacketsLost   // BBR 下恒为 0
loss = dLost / dSent         // → 恒为 0
case loss < lossLowMark:     // 0 < 5% → 永远命中
    next = cur * 1.20        // 上限每 2 秒 ×1.2，一路涨到 8MB
```

后果：Rust 里「跨境高丢包时把窗口上限压到 1.5MB」这个核心机制，
在 Go 移植里**从未生效过**，上限只增不减。日志里 `lost=0 loss_pct=0`
也一直是假的——这也是上一阶段「Rust 报 80ms / Go 报 212ms」时
没人怀疑丢包统计的原因。

**修法**：`cappedBbr` 覆写 `OnCongestionEventEx`，从 quic-go 交给控制器的
`[]LostPacketInfo` 里自己数丢包（内层行为完全不变，只加计数），
自适应循环与统计改用这个自建计数。`PacketsSent` 无需自建——它在
`sent_packet_handler.go:331` 累加，与拥塞控制器无关，是可靠的。

**修复前后（loopback + `tc netem delay 70ms loss gemodel 40% 87%`，约 33% 突发丢包）**

| 指标 | 修复前 | 修复后 | Rust 参考 |
|---|---|---|---|
| 服务端 `lost` | 0 | 6294 | — |
| 服务端 `loss_pct` | 0 | 30 | 33 |
| `win_cap` | 8388608（只增不减） | **1572864** | 1572864 |

**无回归验证**（同环境，各 3 轮 / 单轮）：无丢包 11.3~12.0s、
5% 均匀丢包 27.0s（修复前 27.7s），与修复前同一量级。

**未解决**：突发丢包下 Go 吞吐仍然塌到 ~0.1 MB/s，而 Rust 是 3.3 MB/s。
修复只让窗口上限对齐，真正坍塌的是**内层 sing-quic BBR 的带宽估计**
（cwnd 在 8KB~25KB 震荡，Rust 的内层 cwnd 始终 ≥1.5MB）。
`ProfileConservative` 替换实验同样失败，说明不是 profile 选择问题。
该行为位于依赖内部，改它违反 `AGENTS.md` 约束 9，因此记录为已知限制。

## 2026-11-14 15:30 (北京时间)

### 对齐 Rust：收包批量 256 + 纯 ACK 批末判定（差异 H）

审计 Rust 冻结版与 Go 移植版的逐函数差异时发现：Rust 的延迟确认判定
（`ack_pending >= 2` 或 40ms 兜底）**只在「一批（最多 256 帧）处理完」之后
做一次**，而 Go 把同一段判定写成了**逐帧**判定。一批 256 个数据帧，
Rust 发 1 个纯 ACK，Go 发 128 个。

**改动**（不涉及 wire format，冻结向量门禁照旧 PASS）

| 文件 | 改动 |
|---|---|
| `flowtls/socket_linux.go` | 抽出 `recvOnce(buf, flags)`；新增非阻塞 `recvAvailable()`（`MSG_TRUNC\|MSG_DONTWAIT`），与 `Recv` 共用同一份截断检测 |
| `flowtls/socket_stub.go` | 补 `recvAvailable` 空实现（非 Linux 对位编译） |
| `flowtls/session.go` | 新增 `maxRecvBatch=256`；`recvLoop` 改为「阻塞收 1 帧 → `drainAvailable` 非阻塞取干 → 批末 `flushDelayedACK`」；把延迟确认判定从 `handleIncoming` 移出 |
| `flowtls/listener.go` | 同一批边界；`handlePacket` 返回被投递的会话，`recvLoop` 在批末对本轮触达的会话各判定一次 |

**实测（本机回环，`iptables none`，抓包按方向分类并排除内核 RST）**

| 指标 | 改动前 | 改动后 | 变化 |
|---|---|---|---|
| 客户端→服务端 纯 ACK | 4167 | 2393 | −42.6% |
| 服务端→客户端 纯 ACK | 1095 | 809 | −26.1% |
| 数据帧（对照组） | 8001 | 8001 | 不变 |
| 10MB 响应耗时（3 轮均值） | 108.3 ms | 98.7 ms | +9% |

**同步纠正两条此前的判断**（详见 `DEVTIPS.md` 第 105 条）

- ACK 延迟 25ms vs 5ms **不是**吞吐差距主因：quic-go 每 2 个 ack-eliciting
  包就立即回 ACK，25ms 只对稀疏流量生效，且 `Config` 无任何字段可覆盖。
- BBR profile / send_window / 初始窗口三项**无合法旋钮**：`sing-quic` 的
  `Profile` 字段全部未导出，`ProfileStandard` 的高增益三参数已与 quinn 一致，
  切 `ProfileConservative` 会同时改坏 `highGain=2.25`、`highCwndGain=1.75`、
  `numStartupRtts=2`、`bytesLostMultiplier=1`。四项均记录为「受依赖约束
  无法对齐」，不再重复投入。

**验收**：`make build` / `make verify` / `sing-box check`（server+client）/
`go test -race ./...` / `docs/interop_check.sh` / `docs/e2e_matrix.sh`（Go↔Go）
全部 PASS。

## 2026-11-14 14:00 (北京时间)

### Go 版从零重移植（wire v2 与 Rust 逐字节一致），并修复五处移植缺陷

用户删除了旧 Go 实现，要求「原样从 Rust 移植，不要自造机制」。本条目记录
重建后的验收结果与过程中修掉的真实缺陷。

**已删除的自造机制**（Rust 里没有，全部移除）：发送队列、Probe 探活、
suspectConn、Brutal 拥塞、内核 BPF 过滤器、`wscale=12` 识别、conntrack 规则、
`iptables_mode=print`、`masquerade.proxy_url` / `rewrite_host`、
`up_mbps` / `brutal_multiplier`。

**修复的移植缺陷**

| # | 缺陷 | 现象 | 修法 |
|---|---|---|---|
| 1 | `serverRules` 的 spec 里已经带了 `-A PREROUTING`，`command()` 又插一次动作词 | 服务端启动即 FATAL：`iptables -t raw -A -A PREROUTING …` | 动作词只由 `command()` 插入；新增 `TestNoDuplicatedAction` 钉住 |
| 2 | 分流层按四元组快查已有会话，且**握手时不清理旧会话** | 客户端源端口固定，重启后「通道已建立但一个字都传不过去」，直到 120s 空闲回收 | `handleSYN` 用 SYN 的 ISN 判断是否同一客户端的新连接，是则先关旧会话；新增两个单测 |
| 3 | 出站 `Start` 里同步做初始建连 | 伪 TCP 握手最长 15s，期间 mixed/socks 入口**还没开始监听**，客户端表现为「刚启动所有请求立即失败」 | 初始建连改到后台协程，入口先起来 |
| 4 | 收包缓冲 64KB 且未真正检测截断 | GRO 聚合的 skb 可超 64KB → `recvfrom` 静默截断，包无声消失 | 256KB + `MSG_TRUNC` 真实长度检测与一次性告警（AGENTS 约束 15） |
| 5 | `SendBatch`（sendmmsg）已实现但**无人调用**，服务端逐包 `sendto` | 真机单次 `sendto` 实测 34µs，回环单流 33 MB/s | 补齐 Rust `drain_transmits` 语义的发送队列（深度 64、立即排空、一次 sendmmsg 最多 32 个）；回环单流 33→45 MB/s |

**部署配置修正**：服务端 `local_ip` 必须填**网卡内网地址**（如 `10.0.0.10`）。
填公网地址时 IPPROTO_RAW 会把它原样写进 IP 头，被 Oracle 网关反欺骗静默丢弃
—— 服务端抓包能看到 SYN-ACK 发出，客户端一个包都收不到。

**验收（本机 + 真链路）**

| 项目 | 结果 |
|---|---|
| 4 格互通矩阵（Go/Rust 双向，TCP + UDP） | **10 / 10 PASS** |
| 冻结向量门禁（wire v2 与 Rust 字节一致） | PASS |
| `go test -race ./...` | PASS |
| 双端 `sing-box check`（零 root） | PASS |
| 延迟分层：ICMP 73.7ms / 纯隧道 p50 75ms / HTTPS p50 160ms | **1 RTT，无额外开销** |
| 同源端口连续两次重启 | HTTP 200，均 ≈165ms |
| UDP 6 项（SOCKS5 UDP ASSOCIATE + 真实 DNS） | 全部 PASS |
| 主动端口探测：普通 curl 只收到 **1 个** SYN-ACK，真证书 TLS 1.3，页面 200 | PASS |

**已知未达标项（如实记录）**

真链路 100MB 单流：Go↔Go **6~7 MB/s**，Rust↔Rust 15~16 MB/s（同时段交替 3 轮）。
但 Go 客户端→Rust 服务端 11.7 MB/s、Rust 客户端→Go 服务端 14.4 MB/s，
只有两端都是 Go 时才慢；且本机回环 Go 比 Rust 快（45 vs 23 MB/s）。
Go 客户端上报的 QUIC RTT 是 212ms，而同一服务端对 Rust 客户端报 80ms，
抓包显示链路单程约 90ms —— 说明 Go 侧把 RTT 估计抬高了约 130ms，
`cwnd/rtt` 因此把吞吐压在 7 MB/s 附近。该问题尚未定位到具体代码路径。

## 2026-11-14 09:30 (北京时间)

### 1080「连不上」问题定位：四个静默丢包/误判根因

用户报「1080 admin abcd1234 连不上」。复现后发现：进程在跑、端口在听、
认证能过，但请求全部超时 —— 典型的「包发出去了但对端收不到」。

四个根因互相叠加，共同点是**日志里没有任何错误**：

| # | 缺陷 | 证据 | 修法 |
|---|---|---|---|
| 1 | AF_PACKET 发送 fd 非阻塞，`Send()` 把 `EAGAIN` 当 UDP 语义 `return nil` | 抓包 `SYN→SYN-ACK` 851ms（链路 73ms），客户端 1s 后才重传 | 阻塞 fd + `SO_SNDTIMEO=200ms`，`Send`/`sendLoop` 重试并上报 |
| 2 | 批量收包缓冲 2048 字节，GRO 聚合包可超 64KB → 内核**静默截断** | 服务端日志「报文被截断」；QUIC `lost=` 恒为 0 但握手 473~682ms、首包 610ms | 缓冲 256KB + `MSG_TRUNC` 检测与告警 |
| 3 | `recvmmsg`/`sendmmsg` 未处理 `ERESTARTSYS(512)`（Go 异步抢占的 SIGURG） | 单测偶发 `recvmmsg: errno 512` | `EINTR`/`ERESTARTSYS` 原样重试 |
| 4 | 客户端把**内核回的 RST** 当成「对端存活」（四元组完全匹配） | `lastSeenAt` 被 RST 推进 → Probe 误判 → 死连接长期复用 | `handleIncoming` 忽略 RST；`probeTimeout` 1s→400ms、`openStreamTimeout` 8s→1s |

第 4 条是「连不上但进程正常」的直接原因：服务端重启后，伪包仍到达
服务端内核，内核为每个包回 RST（src/dst 端口与我们的四元组一致），
`ParseFrame` + `matchPeer` 全部通过，于是探活一直「成功」。

**附带改动**

- 新增 `QuickDstPort` 廉价预筛（只读四字节），避免对整机无关流量做完整解析；
- 新增内核侧 BPF 端口过滤器 —— **默认关闭**：真链路两次实测导致不通，
  且本机虚拟化环境看不到出向包、无法验证（详见 `DEVTIPS.md` 98~100）；
- `rules.go` 服务端新增两条规则：`! --syn + ctstate NEW` 丢伪数据包、
  `OUTPUT` 丢本端 RST。实测 **IP ID 规则命中 0 次**（客户端 NAT 改写 IP ID）；
- 建连/重建/探活失败改为 Info 日志（之前重建是静默的，事后无从追溯）。

**实测（新加坡 ARM，Go↔Go）**

| 指标 | 结果 |
|---|---|
| QUIC min_rtt | **72.2ms**（ICMP 72.7ms） |
| 100MB ×5 | **16.3~24.2 MB/s** |
| 25 轮稳定性（10MB + 204 交替） | **FAIL=0** |
| UDP 6 项 | 全部 PASS |
| panic | 0 |
| 服务端重启后首个请求 | 11.4s → **2~3s** |

> 关于「服务端重启后仍有 2~3s」：其中约 1~2s 是链路丢包后的 QUIC PTO
> 重传（抓包确认握手本身 90~200ms 完成），属于跨境链路特性，不是实现缺陷。

文档：`DEVTIPS.md` 新增 98（四种静默失败复盘）、99（IP ID 分流命中 0 次）、
100（`SO_ATTACH_FILTER` 返回值陷阱）。

## 2026-11-14 03:35 (北京时间)

### 再定位两个 syscall 层根因：服务端批量收包 + AF_PACKET 发送

上一轮修完分流与发送队列后，`min_rtt` 在测试实例上降到 80ms，
但切到生产入口（1080）又回到 216~225ms。按 DEVTIPS 91 的纪律做
**同一时刻对照**，结论明确：问题在 Go 服务端，不在链路。

| 服务端 | min_rtt | srtt | 单流 100MB | 4 并发合计 |
|---|---|---|---|---|
| Rust 8445 | 76.6ms | 79.9ms | 10.6 MB/s | 5.8 MB/s |
| Go 8443（修复前） | 225.4ms | 233.7ms | 5 MB/s | — |
| **Go 8443（修复后）** | **72.4~76.1ms** | **77.7~79.7ms** | **15.2~23.0 MB/s** | **12.3 MB/s** |

**1) 服务端逐包 `recvfrom` → `recvmmsg`**

下行 11000pps 时客户端要回同样速率的纯 ACK；逐包 recvfrom = 每包一次
syscall + 一次协程调度，单核 ARM 上调度延迟被放大，ACK 晚 150ms 发出，
对端把它算成 RTT。服务端 CPU 仅 6%，所以不是算力问题。

`Listener.recvLoop` 改为 `RecvBatch`（一次 32 包），与 `Session.recvLoop`
和 Rust `PacketBatch` 一致。早期 recvmmsg「吞吐崩到 7KB/s」的坑是
`mmsghdr` 布局写错，现已有 `TestRecvmmsgActuallyReceives` 直接断言
「内核真的把包填进来」。

**2) 服务端发送 IPPROTO_RAW → AF_PACKET 默认**

Rust `socket.rs` 早有注释：IPPROTO_RAW + IP_HDRINCL 在 1 核 ARM 上约
35µs/包，是高速率下的第一瓶颈。Go 版一直走 RAW（早期 AF_PACKET 在 NAT
云主机被网关丢包），但源地址自动纠正（DEVTIPS 87）之后 AF_PACKET 可用：

| 发送路径 | 单流 100MB | cwnd |
|---|---|---|
| `ipproto_raw` | 5 MB/s | 1.2~1.7MB |
| `af_packet` | **15~23 MB/s** | **4.7MB** |

默认值：服务端 AF_PACKET、客户端 IPPROTO_RAW（家用 NAT 对旁路 conntrack
的包更挑剔，DEVTIPS 86）。可用 `FLOWTLS_AF_PACKET=1/0` 强制覆盖。
`PACKET_QDISC_BYPASS` 保持默认关闭（DEVTIPS 84）。

**3) 生产入口最终验收（1080，Go↔Go）**

| 用例 | 结果 |
|---|---|
| 出口 IP | 203.0.113.10 ✅ |
| 单流 100MB ×3 | 17.2 / 22.0 / 23.0 MB/s（137~184Mbps） |
| UDP DNS 6 项 | 全部 PASS |
| 普通 curl 访问 8443 | 只收到内核 1 个 SYN-ACK ✅ |
| `sing-box check`（不用 root） | 通过 ✅ |

文档：`DEVTIPS.md` 新增 96（批量收包 + AF_PACKET 的量化对照与教训）、
97（v2 精简原则与文件对照表）。

## 2026-11-14 03:10 (北京时间)

### 高 RTT / 连接不稳定的三个真根因定位与修复；Go v1 归档、v2 精简移植启动

用户判定「Go 版越写越复杂、排查越来越难」，要求重新制定计划、归档 Go 代码、
精简高效地移植 Rust。本轮先定位并修掉三个真根因（都是移植时丢了 Rust 的关键语义，
不是调参问题），再开始精简。

**1) 服务端分流丢了判断：任何 SYN 都回 SYN-ACK**

`listener.go handlePacket` 只判断 `SYN && !ACK && 无载荷`，没有校验这是不是伪包。
Rust `server.rs:659` 是 `(ip_id & mark) == mark && SYN && payload.is_empty()`。

后果（双端抓包确认）：同一四元组上同时发出**两个** SYN-ACK ——
内核（masquerade 网站，源 `10.0.0.10`、MSS 8960）和 flowtls（源公网、MSS 1460）。
客户端取到内核那个 ISN 后，后续所有伪数据包的 ack 全错。

**2) IP ID 不能作为分流主特征（1/16 误命中 + 会被改写）**

改为 **wscale=12**：

| 位置 | 判断 |
|---|---|
| `packet.go` | `WScale = 12`（客户端 SYN 与服务端 SYN-ACK 一致） |
| `listener.go` | `p.WScale == int(WScale)` 才当伪 SYN，否则交给内核 |
| `rules.go` | 新增 `U32WScaleExpr()`：`--tcp-flags SYN,ACK SYN` + u32 偏移 56 = `0x0103030c` |

TCP 选项是端到端字段，NAT / 云网关不改写（实测同路径上 MSS 被 clamp 成 1400，
wscale 原样保留）。IP ID 规则保留为辅助（反方向流量可靠）。

**3) 发送队列过深且满即丢：本地排队被 quic-go 计入 RTT**

quic-go 在**打包时**就调 `sentPacketHandler.SentPacket(now, …)` 记录发送时刻，
然后才交给 `Session.WriteTo`。v1 的 `WriteTo` 只把包放进 4096 深队列就返回，
flushLoop 落后时本地排队时间被当成网络 RTT，污染 BBR 带宽估计与 PTO。

修法：

- `txQueueDepth` 4096 → **32**（与 Rust `PacketBatch` 一致），队列满时**阻塞**生产者；
- 纯 ACK 走独立队列 + 独立发送协程，不排在数据洪峰之后（Rust `send_pure_ack`
  同样是直接发送，从不排数据队列）；
- `sendBatch` 对未发出的剩余报文重试，不再静默丢弃；
- `PathStats` 增加 per-conn 归属（`peer=`）、`MinRTT`、`Cwnd`/`InFlight`、
  发送队列统计（`tx_q`/`tx_wait`/`tx_drop`/`tx_err`）。

**修复后实测（新加坡 ARM，Go↔Go，均为多轮区间）**

| 指标 | 修复前 | 修复后 |
|---|---|---|
| 伪 TCP 握手（抓包） | 214ms | **80.8ms** |
| QUIC min_rtt（客户端） | 213ms | **79.6~81.2ms** |
| QUIC min_rtt（服务端） | 213ms | **80.3ms** |
| 单流 100MB ×3 | 3.4~17.7 MB/s（抖动大） | **15.0~18.3 MB/s** |
| 4 并发 10MB | — | 各 4.4 MB/s，**合计 17.6 MB/s（141Mbps）** |
| 204（IP 直连，稳态） | 0.6~1.8s | **0.162~0.180s（= 2×RTT，理论下限）** |
| 普通 curl 访问 8443 | 收到 2 个 SYN-ACK | 只收到内核 1 个 ✅ |
| UDP DNS 6 项 | — | 全部 PASS |

**4) Go v1 归档 + v2 精简移植启动**

- tag `go-v1-archive-20261114` + 分支 `legacy-go`（可回滚）；
- `docs/PROJECT_PLAN-v1.md` 保存 v1 计划原文；
- 新的 `PROJECT_PLAN.md` 把「精简移植」定为主线，含具体删除清单与验收门禁；
- `outbound.go` 已完成精简：**537 → 406 行**，删掉 `suspectConn` / `attemptCtx` /
  `invalidate` / `dialing` 四层包装，统一为单一 `channel()` 入口
  （4 层里任何一层误判都会导致「每个请求重建一次连接」）。

文档：`AGENTS.md` 与 `docs/DESIGN.md` 的分流特征改为 wscale=12 并写明推导，
`PROJECT_PLAN.md` 重写，v1 计划归档到 `docs/PROJECT_PLAN-v1.md`。

## 2026-11-14 02:00 (北京时间)

### 1080 入口按部署方要求改监听 0.0.0.0；修复批量收包引爆的 panic

**1) 监听地址（用户明确要求）**

`/tmp/live/client-sg-1080.json` 的 `listen` 由 `127.0.0.1` 改为 **`0.0.0.0`**，
理由是要让局域网内其它设备也能用这个入口。我原先按项目既有安全策略选了回环，
这次以部署方要求为准，并把代价写进配置注释与 `DEPLOY_CREDENTIALS.md`：
**弱口令入口因此对整个局域网可达**，不需要时改回 `127.0.0.1`，
要保留就用防火墙限网段，别把口令当唯一防线。

验证（短命令，逐项）：

| 用例 | 结果 |
|---|---|
| `sing-box check -c`（不用 root） | 通过 ✅ |
| 监听 | `0.0.0.0:1080` ✅ |
| `127.0.0.1:1080` 拉 10MB | `code=200` 8.1 MB/s（连接刚建立） |
| **`10.0.0.1:1080`（局域网地址）** | `code=200` **18.5 MB/s** ✅ 0.0.0.0 确实可达 |
| 出口 IP | `203.0.113.10` ✅ |
| 8 连短连接 | 全部 `code=200` |
| 10MB 抽查 | **18.9 MB/s（152Mbps）** |
| 新日志 panic 计数 | `0` ✅ |

**2) 修复一个我上一轮改动引爆的 panic（客户端崩进程）**

```
panic: send on closed channel   deliverOwned session.go:582 ← recvLoop
```

`Close()` 会 `close(s.rx)`，`deliverOwned()` 会 `s.rx <- owned`，两侧只有
`sync.Once` 保证「rx 只关一次」——**Once 不能保证关完之后没人再 send**，
而 Go 对已关闭通道发送是 panic。旧写法每轮处理 1 个包，窗口小到撞不上；
上一轮改成一次 recvmmsg 收 32 包，**把窗口放大 32 倍，关闭时必然还在批内 → 必崩**。

修法（`flowtls/session.go`）：

- 新增 `rxMu sync.RWMutex` + `rxClosed bool`，`deliverOwned` 持读锁、
  新增的 `shutdownRx()` 持写锁，把「发送」与「关闭」真正串行化；
  `Close()` 与 `closeRx()` 都改走 `shutdownRx()`；
- 三个投递分支仍全部非阻塞（`select` 带 `default`），持读锁不会卡住关闭方；
- 批量循环里每包前检查 `closed`，关闭后立刻退出（少做无用功，
  正确性由锁保证）；
- 新增防回归测试 `TestDeliverConcurrentWithCloseNeverPanics`
  （`flowtls/session_test.go`），并**按 DEVTIPS 91 的纪律验证它能证伪**：
  临时去掉 `rxMu` → 立刻 `panic: send on closed channel` + `DATA RACE` + FAIL；
  恢复后 `-race -count=20` 全通过。

**3) 关于「命令卡住」**

上一轮我发的验证命令是 `25 次 ftdial × timeout 20`（最长 500 秒）且中途不输出，
看起来就是卡死。已改为**有界短命令、每步立刻报结果**。教训记进 DEVTIPS 91：
压测要么分步、要么带进度输出，别让使用者无法判断是死了还是在跑。

**4) 回答「Go 有没有丢包自动调窗口」**

**有**，`flowtls/quic/capped_bbr.go` 的 `windowController.loop()` 与 Rust
`server.rs:402-433` 逐条一致：2 秒周期、`loss>20% → ×0.9`、`loss<5% → ×1.2`、
`safe_cap = 1024×1308/max(loss,0.01)×0.7`、`clamp(1.5MB, 8MB).min(cfg_cap)`、
`cfg_cap = max_cwnd.max(1536KB)`。实测两边窗口轨迹形状相同
（Go：8MB ← 9~10% 丢包时 5.42/4.75/4.12MB；Rust：8MB ← 7.72/6.43/5.36/2/1.5MB）。

**但必须说清：这个自适应在 01:25 修复 `Attach()` 之前是空转的**——循环照样算、
日志照样打 `win_cap=`，可因为 BBR 分支没调 `SetCongestionControl`，
**没有任何人读那个值**。铁证是当时把 `max_cwnd` 压到 1MB，日志如实显示
`win_cap=1.50MB` 而吞吐毫无变化。详见 DEVTIPS 88/89。

文档：`DEVTIPS.md` 新增 92（channel close/send 必须互斥 + 批量会放大关闭竞态 +
防回归测试要能证伪），`DEPLOY_CREDENTIALS.md` 更新监听地址与实测表。


## 2026-11-14 01:55 (北京时间)

### Go↔Go 部署到生产入口 127.0.0.1:1080，并按重复测量修正上一轮的性能结论

**部署**（用户要求「go-go 部署到 1080 admin abcd1234」）

- 客户端配置：`/tmp/live/client-sg-1080.json`（由 1081 测试实例迁移而来）
- 入口：`127.0.0.1:1080`，`type: mixed`（SOCKS5 + HTTP 同端口），用户名 `admin`
- 隧道：本地 Go 客户端 → 新加坡 Go 服务端（`203.0.113.10:8443`）
- 参数：`source_port: 44333`、`ip_id_mark: 30583`、`sni: example.com`、
  `iptables_mode: auto`、`max_cwnd: 8388608`；日志级别 `debug → info`

两处刻意选择，都写进了配置注释：

1. **只监听 `127.0.0.1`**：入口带弱口令，绑 `0.0.0.0` 等于把它开放到局域网
   （项目既有安全策略：入口默认只监听回环，需要局域网时显式改）。
   上一轮我起的 1081 实例是 `0.0.0.0`，属不合规范。
2. **停掉 1081 实例**：Go 与 Rust 客户端都用 1080，不能同时跑；
   留两个重复 Go 客户端只会让服务端 `conns>1` 并分掉带宽（见下面的教训）。

**验收（同一组合至少 5 轮，报区间）**

| 用例 | 结果 |
|---|---|
| 无凭据 / 错口令 | 均 `code=000` 被拒 ✅ 鉴权确实生效 |
| 出口 IP | `203.0.113.10` ✅ 流量确实走隧道 |
| 串行 100MB（11 轮） | **11.8~18.7 MB/s（94~150Mbps）** |
| 连续 10MB × 5 | 14.1~17.4 MB/s，全部 `code=200` |
| 4 并发 100MB | 每流 4.32 MB/s，合计 **17.3 MB/s（138Mbps）** |
| 本机回环 Go↔Go 30MB | 80~108 MB/s |
| `sing-box check`（不用 root） | 通过 ✅ AGENTS.md 硬要求 |

对照 Rust 客户端在同一 Go 服务端上的 14.8~15.1 MB/s：**Go↔Go 已在同一量级**。

**撤回上一轮写进文档的两个结论**（都因为只测了几轮就下结论）

1. ~~「Go 客户端仍比 Rust 慢 2.2 倍（5.9~7.2 vs 14.8 MB/s）」~~ →
   按 11 轮重测后不存在，那个数字来自尚未重启到最终版的实例。
2. ~~「服务端测 Go 客户端 RTT 228ms、Rust 78ms，说明 Go 的 ACK 晚了一个数量级」~~ →
   这个数字**属于谁根本无法确定**：服务端统计的 `rtt=` 取的是循环里
   **最后一条连接**的采样值，而当时日志常是 `conns=2/3`（Go 与 Rust 同时在跑），
   且不标对端地址。这个观测缺陷本身已记入 DEVTIPS 88 末尾，
   `PathStats` 需要带 per-conn 归属（与缺 `cwnd`/`inflight` 并列两处硬伤）。

顺带：为验证「是不是残留会话状态污染了测量」专门跑了重复实验——1080 连跑 15 轮后
仍是 15.3~18.7 MB/s，重启新实例也没更快，**该归因同样被证伪**。测量规矩写成
DEVTIPS 91（吞吐至少 5 轮报区间、A/B 同一时刻交替、改动前后同机同目标同轮数、
归因前先做能证伪它的实验、测吞吐时服务端只留一个客户端）。

文档：`DEPLOY_CREDENTIALS.md` 重写为 Go↔Go 部署现状（含服务端 local_ip 过时结论的更正、
Go 版更新/启停命令、u32 规则判读、验收表），`DEVTIPS.md` 更正 88 并新增 91，
`PROJECT_PLAN.md` 补部署与测量规矩。本仓库不记录口令（该文件自身约定）。


## 2026-11-14 01:25 (北京时间)

### 公网传输根因修复：拥塞控制器从未安装 + NAT 源地址陷阱 + 静默丢 ACK

**背景**：用户指出上一轮的「回环 97MB/s 已追平 Rust」并没有解决公网问题
（「上面的工作没有解决问题，你完整阅读 go 和 rust 版本的代码」），
并提示去读 `legacy-rust` 分支里的 md 记录。逐个控制变量实测后，真正的根因有四个，
**全部是「代码写了但没接线」或「本地环境掩盖」**：

| # | 缺陷 | 位置 | 实测影响 |
|---|---|---|---|
| 1 | **拥塞控制器从未安装**：`Attach()` 只在 Brutal 分支调 `SetCongestionControl`，BBR 分支什么都不做 | `quic/capped_bbr.go` | `cappedBbr`/`w.cap` 全是死代码，自适应窗口对真实发送零影响，日志 `cc=bbr` 是谎报。**服务端 254KB/s → 10.1MB/s** |
| 2 | **NAT 云主机的 `local_ip` 陷阱**：网卡只有 `10.0.0.10`，包里填公网 `203.0.113.10` 会被网关反欺骗丢弃 | `socket_linux.go` | 服务端抓包能看到 SYN-ACK 发出、客户端一个包都收不到。改成「配置值不在本机网卡上就自动用探测到的出口地址」 |
| 3 | **MSG_DONTWAIT + EAGAIN 静默丢弃**：发送队列一满，ACK 在本地被丢掉且无任何日志 | `socket_linux.go sendFlags` | 服务端测得 RTT 从 78ms 虚高到 215~228ms，BBR 带宽估计崩一半。改为阻塞 `flags=0`（数据面已全部收敛到 flushLoop 单协程，阻塞等于天然背压，与 Rust 一致） |
| 4 | **收包侧从未批量**：`RecvBatch`(recvmmsg) 写完并有单测，但 `recvLoop` 仍逐包 `recvfrom` | `session.go` | 7700pps 时收包 syscall 成本与发送侧不对等 |

顺带修好交叉编译缺口：`maxSendBatch`/`maxRecvBatch`/`RecvBatch`/`SendMode` 在
`socket_stub.go` 里缺失，`GOOS=darwin/windows go build ./...` 会直接失败
（AGENTS.md 要求必须能交叉编译）。其中 `maxSendBatch` 上一轮就已缺失，当时没跑交叉编译所以没发现。

新增可观测性（都是这次排查中缺失的东西）：

- `rawSocket.SendMode()` → `Listener/Session/Server` 透传，服务端与客户端各打一行启动日志，
  明确「实际走 ipproto_raw 还是 af_packet、源 IP 到底是谁」；
- 服务端 `QUIC 路径统计` 补上 `rtt=` 字段（原来只有 sent/lost/win_cap，
  无法区分「链路慢」和「对端 ACK 不及时」，只能反复改代码二分）；
- `flushLoop` 整批发送失败不再静默：计 `txSendErr`，开关 `FLOWTLS_DEBUG_SEND=1` 下记日志。

**公网实测（本地 ↔ Oracle 新加坡 ARM，100MB）**

| 组合 | 修复前 | 修复后 |
|---|---|---|
| Go 客户端 → Go 服务端 | 握手超时 / 49KB/s | **8.0~9.8 MB/s（64~78Mbps）** |
| Rust 客户端 → Go 服务端 | 连不上（源地址被丢） | **14.8~15.1 MB/s（118~121Mbps）** |
| Rust 客户端 → Rust 服务端 | 10.9 MB/s | 未回归 |
| 本机回环 Go↔Go 30MB | 90~97 MB/s | **80~108 MB/s** |

> **注意：本条上方表格里的 Go↔Go 吞吐已被 01:55 条目更正。**
> 那行数字来自只测了几轮的旧实例，重复测量后实际是 11.8~18.7 MB/s（与 Rust 同量级）。
> 「Go 客户端慢 2.2 倍」与「RTT 215~228ms」两个结论均已撤回，原因见 DEVTIPS 88/91。

### 追加：又修了一个自己引入的回归（`bindRecv`）

回环复测时发现本机 Go↔Go **全部 handshake timeout**：上一轮加的
「客户端 recvFD 绑定出口网卡」用 `dst` 反推角色，而服务端为了探测出口网卡/
网关 MAC 传的 dst 是 `8.8.8.8`（不满足当时假设的 `dst=0.0.0.0`），
于是**服务端也被绑到物理网卡，收不到 lo 上的包**（违反 DEVTIPS 63）。

改为调用方显式声明：`newRawSocket(dst, local, bindRecv)`，
`Dial` 传 true、`Listener` 传 false。修完回环从 0 回到 **80~108 MB/s**。
详见 DEVTIPS 90。教训：新引入的「优化开关」必须同时跑回环和公网两条链路。

**撤销的改动**：把 `recvLoop` 拆成「pump 只 syscall + 处理侧解密」的两级结构后，
吞吐没提升（6.2 vs 6.1 MB/s），却新增一个「处理侧跟不上就丢帧」的风险点，
所以**已回退**，只保留单协程 + `RecvBatch`。

**仍然存在的差距（未解决，下一步入口）**：Go 客户端方向比 Rust 慢 2.2 倍。
已排除：拥塞控制未安装、窗口过大（压到 1.5MB 无效）、CPU 占用（2.1%）、
内核接收队列积压（两级拆分无效）、服务端源地址、iptables 规则、wire format。
未排除且缺工具：**Go 的 `PathStats` 没有 `Cwnd` / `BytesInFlight`**
（Rust 的日志有 `cwnd=` / `inflight=` / `mtu=` / `pending=`），
拿不到这两个值就无法在「拥塞窗口」和「接收流控」之间继续二分。

**推翻了上一轮写进 DEVTIPS 的三个结论**：85（tcpdump 漏包）、86（同机进程伪 SYN
一个通一个不通）、以及「公网不通是被 NAT/运营商 DPI 拦」。实际是服务端发包源地址
配错与拥塞控制器未安装——服务器抓包早已证明 Go 的 SYN 到达并换回了 SYN-ACK。
已在 DEVTIPS 83~86 上标注更正。

**另：`legacy-rust:DEVTIPS.md` 第 20 条「云厂商 NAT 后面的机器不能用 FakeTCP」
是过时结论**（第 21 条「运营商动态封禁」当时也被误用）。实测 NAT 云主机完全可用，
条件是包里填内网地址、让网关做 1:1 SNAT。已在 DEVTIPS 87 记录正确做法。

## 2026-11-13 23:59 (北京时间)

### 传输层性能修复：批量发送 + 零分配 + ARP 解析 bug（回环 31 → 97 MB/s）

**背景**：用户反馈「Go 版传输有问题，带宽要追平 Rust 版」。本地回环对照（同机、同客户端、30MB×3）：

| 组合 | 修复前 | 修复后 |
|---|---|---|
| Go 客户端 → Go 服务端 | 31~50 MB/s（波动） | **90~97 MB/s** |
| Go 客户端 → Rust 服务端 | 42 MB/s | 42 MB/s（未变） |

**改动**

| 项 | 位置 | 说明 |
|---|---|---|
| 发送队列 + sendmmsg 批量 | `session.go` `flushLoop` | 持锁构造（保证 seq 顺序）→ 入队 → 单协程批量 `sendmmsg`（32 包/批），纯 ACK 与数据共用同一队列 |
| 消除每包堆分配 | `codec.go` `Seal`/`OpenTo`/`ForEachRecord` | `make` 改 grow；解密直接用池缓冲；记录解析零分配 |
| `deliverOwned` | `session.go` | 解密后的池缓冲直接投递，省一次拷贝 |
| **ARP 解析 0x 前缀 bug** | `socket.go` `parseHexUint32` | `/proc/net/arp` 的 Flags 列是 `0x2`，旧解析遇 `x` 报错 → `resolveNeighborMAC` **永远失败** → AF_PACKET 发送 fd 从未创建，**所有部署一直在静默退化到 IPPROTO_RAW** |
| `Close` 重复 close 同一 fd | `socket.go` | 默认 RAW 下 `sendFD == rawFD`，旧写法先置 -1 再比较导致二次 close，失败重连后网络状态错乱 |
| 双 fd 策略 | `socket.go` `sendTarget` | 本机地址目标走 RAW（回环走 lo），其余按环境选 AF_PACKET/RAW |
| 发送后默认值 | `socket.go` | 默认 IPPROTO_RAW（兼容 NAT 云主机），`FLOWTLS_AF_PACKET=1` 可选启用；`PACKET_QDISC_BYPASS` 默认关闭（e1000 虚拟网卡上会静默丢包），`FLOWTLS_QDISC_BYPASS=1` 开启 |
| 客户端 recvFD 绑定出口网卡 | `socket.go` | 不绑定时会收到 lo/docker 全部流量，实测可把 SYN-ACK 挤丢 |

**关键教训（详见 DEVTIPS 83~86）**

- `parseHexUint32("0x2")` 遇到 `x` 返错，这个 bug 让 **AF_PACKET 路径从未被真正使用**，回环测试全绿掩盖了它；
- `PACKET_QDISC_BYPASS` 在 e1000/QEMU 虚拟网卡上 sendto 返回成功但包不上线（tcpdump 0 个）；
- Oracle NAT 只放行经过内核 conntrack 的包，AF_PACKET 旁路的 SYN-ACK 被网关静默丢弃；
- tcpdump 的 BPF 在本机虚拟环境下会漏包，排查握手要改用 **Python AF_PACKET 裸抓**。

**公网遗留问题（未闭环）**：同一时刻、同一链路、同一源端口下，**Rust 客户端能建连、Go 客户端握手超时**；两者 SYN 字节逐字段一致（含校验和自洽），Go 的 SYN 在客户端网卡可见，服务器侧收不到。已排除：端口冲突、校验和、非阻塞 fd、MSG_DONTWAIT、recvFD 绑定、ARP、QDISC_BYPASS。待下一轮继续。

---

## 2026-11-13 19:02 (北京时间)

### P6 完成：BBR 拥塞控制 + 自适应窗口（吞吐 15 倍提升）

**根因**

quic-go 默认拥塞控制是 Cubic：把丢包一律当成拥塞信号，丢包即窗口减半。
跨境链路 20~50% 丢包是物理常态、与拥塞无关，Cubic 因此反复把窗口砍到最小。
实测吞吐只有 Rust 版的 1/5~1/10，用户主观感受就是「通道能用但速度低太多」。

Rust 版用的是 quinn 的 BBR，外面再包一层 `CappedBbr` 钳窗口上限。
Go 侧这两件事**都没有**——`flowtls/quic` 里一行拥塞控制代码都没有，
等于直接吃 quic-go 的 Cubic 默认值。

**实现**

| 项 | 位置 | 说明 |
|---|---|---|
| BBR 本体 | `flowtls/quic/capped_bbr.go` | 用 `sing-quic/congestion_meta2`（与 hysteria2/tuic 同一个实现） |
| 窗口钳制 | 同上 `cappedBbr` | 嵌入 `CongestionControlEx`，只在 `GetCongestionWindow`/`CanSend` 截断 |
| 自适应窗口 | 同上 `windowController.loop` | 每 2 秒按实测丢包率调整，逻辑逐行对应 Rust |
| 注入点 | `quic/client.go` `quic/server.go` | `winCtl.Attach(conn)`，服务端所有连接共享一份上限 |

Rust 的 `CappedBbr` 是包一层 `Controller`，在 `window()` 里截断。
Go 没法照抄（`congestion.CongestionControl` 只有 getter，没有 setter），
但**语义可以完全等价**：嵌入 `CongestionControlEx` 后重写
`GetCongestionWindow`/`CanSend`，其余方法全部原样委托。

**为什么不重装控制器**：`Conn.SetCongestionControl` 会把
`firstPacketNumber` 推到当前包号，新实例拿不到此前的发送/确认历史，
带宽估计与 pacing 从头再来。每 2 秒重装一次等于让 BBR 永远停在 startup。
只改共享原子值、让 `GetCongestionWindow` 每次重新 load，才能既实时生效
又保留 BBR 内部状态——这正是 Rust 用 `Arc<AtomicU64>` 的理由。

**统一 `max_cwnd` 配置**（对齐 Rust `net.max_cwnd`）

| Rust | sing-box JSON | 默认 |
|---|---|---|
| `net.max_cwnd` | `max_cwnd` | `8388608`（8MB） |

同时按 Rust 公式推导连接窗口：`send_window = max_cwnd × 2`，钳 [2MB, 16MB]。
Go 侧 `InitialConnectionReceiveWindow` 仍保持 16MB（等于 Rust 的
`receive_window(16MB)`），流窗口 4MB（等于 `stream_receive_window(4MB)`）。

**修复：UDP 会话键用错（串流到错误目标）**

Rust `proxy/socks5.rs` 的反向索引是 `(peer, target) → session`。
Go 侧是「一个本地 socket 一个 session」，`WriteTo` 换目标时仍复用同一
session id，而服务端**只在建会话时读一次目标**——于是发往 1.1.1.1 的包
被送到 8.8.8.8。

`docs/test_udp.py` 的第 3 项正好暴露了它：
发送目标是 `1.1.1.1`，回程地址帧却是 `8.8.8.8`。
（DNS 事务 ID 断言能过，因为 8.8.8.8 确实回答了那个查询——所以这个
缺陷很难靠「能不能通」发现。）

修法：`udpConn` 内部按目标地址帧维护 `map[string]*udpSession`，
每个新目标自动分配 session id；下行合并进单一 `rx` 队列，
`ReadFrom` 带回各自的目标地址；每 30 秒回收空闲 60 秒以上的会话
（对齐 Rust 的 30 秒扫描 + `timeout_secs.max(10)`）。

**实测（203.0.113.10，新加坡，跨境链路）**

| 指标 | 修复前 | 修复后 | 提升 |
|---|---|---|---|
| 下行（单流 100MB） | 5.25 Mbps | **76~87 Mbps** | ~15x |
| 上行（20MB POST） | 10.85 Mbps | **87 Mbps** | ~8x |
| 4 并发下行 | —— | 4 × 2.5MB/s = 80 Mbps | 带宽公平共享 |
| UDP DNS | 目标串流错误 | 目标正确，20/20 无丢包 | 修复 |

**已知差异（刻意不跟）**

Rust `transport_config` 里还有 `ack_frequency_config(max_ack_delay(5ms))`。
quic-go 只能**解析** ACK Frequency 帧，不能发送，且
`MaxAckDelay` 是 `internal/protocol` 里的常量（25ms），
改它必须 fork quic-go——违反「依赖版本与 sing-box 逐字节对齐」的约束。

实际影响很小：quic-go 每收到 2 个 ack-eliciting 包就立刻回 ACK
（`packetsBeforeAck = 2`），25ms 只是「凑不满 2 个包」时的兜底。
批量传输下 ACK 实际间隔远小于 5ms。记为已知差异，不改。

## 2026-11-13 14:45 (北京时间)

### P5-3 完成：CI 落地 + 伪装站反向代理模式

**CI（`.github/workflows/ci.yml`）**

四个 job，按「能不能在没有特权的情况下跑」分层：

| job | runner | 内容 |
|---|---|---|
| `verify` | ubuntu-latest | `make build` + `make verify` + 示例配置 `check`（非 root） |
| `test` | ubuntu-latest | `go vet` + 冻结向量门禁 + `go test -race` + `gofmt -l` 断言 |
| `cross` | ubuntu-latest | flowtls windows/darwin/arm64 + sing-box 协议层交叉编译 |
| `e2e` | `[self-hosted, flowtls-e2e]` | 真链路矩阵，`workflow_dispatch` 手动触发 |

托管 runner 拿不到 raw socket，所以 e2e 独立成 job 并用标签 opt-in；
把它的失败设成「允许」等于没有门禁，不如诚实地不跑。

**新增：伪装站反向代理模式（`masquerade.proxy_url`）**

对齐 hysteria2 的能力，比静态文件更难识破：

| 模式 | 可枚举的特征 |
|---|---|
| `site_dir`（静态） | 目录结构、404 页、ETag 格式、`Last-Modified` 精度 |
| `proxy_url`（反代） | 无——探测者看到的一切与直连目标站点**逐字节相同**（已 `cmp` 验证） |

```json
"masquerade": {
  "certificate_path": "...",
  "key_path": "...",
  "proxy_url": "https://example.com",
  "rewrite_host": true
}
```

**修复**

| 问题 | 原因 | 处理 |
|---|---|---|
| `check` 抓不到 masquerade 配置错误 | 互斥/URL 校验只写在 `newMasquerade`（Start 阶段），而 check 只走构造函数 | 拆成 `validateMasqueradeOptions`（纯字符串，构造函数调）+ `newMasquerade`（读文件/bind，Start 调） |
| 文档脚本在非 root 环境跑不起来 | 写死 `GOPATH=/root/go`、`PATH=/usr/local/go/bin` | 改成探测式：go 不在 PATH 才补 /usr/local/go，GOPATH 未设则取 `go env GOPATH` |
| 伪装站把探测日志写到 stderr | `http.Server.ErrorLog = nil` 的语义是「用标准 logger」而不是「不记录」，注释与代码恰好相反 | 改用 `log.New(io.Discard, "", 0)`；实测探测垃圾不再产生任何日志行 |
| 反代回源第三方站点返回 403 | `rewrite_host` 默认 false，沿用客户端 Host，对方不认 | 文档 + 示例明确：第三方回源必须设 `true`；实测改后与直连逐字节相同 |

**实测**

| 项 | 结果 |
|---|---|
| `check` 两个都填 | FATAL「proxy_url 与 site_dir 只能填一个」 |
| `check` 缺 scheme | FATAL「proxy_url 必须带 http:// 或 https:// 前缀」 |
| 反代 `rewrite_host: true` | 200 / 577 字节，`cmp` 与直连 example.com **完全相同** |
| 反代 `rewrite_host: false` | 403（预期，已写入文档） |
| 启动日志 | `(proxy → https://example.com (rewrite_host))` |
| 脚本可移植性 | `env -i PATH=/usr/bin:/bin` 下也能跑通门禁 |
| 适配层单测 | 新增 `masquerade_test.go`（4 个测试 / 10 个断言），sing-box 侧首次有测试 |
| ErrorLog 修复 | 连发 3 次畸形 TLS，日志行数 9 → 9（无增长） |
| 全量回归 | verify / test / 门禁 / gofmt / 示例 check / 交叉编译 全绿 |
| 真链路矩阵 | 4 通过 / 0 失败 / 3 跳过，无 iptables 残留 |

**文档**

`README.md`（两种模式对比表 + rewrite_host 提示 + CI 说明）、
`docs/MIGRATION.md`（`site.dir` 对应两种模式）、
`deploy.example/server.json`（反代示例）、`DEVTIPS.md` 第 76、77 条。

## 2026-11-13 14:25 (北京时间)

### P5-1/P5-2 完成：iptables 三种模式接线 + 同端口真证书伪装站（证书恢复）

**先说一次事故**：冻结 Rust 时我把 `ssl/` 当成临时联调夹具一起删了，
里面其实是 CloudFlare Origin CA 签发的 `*.example.com` 真证书。
已从 `/root/FlowTCP/ssl/` 恢复，并核对私钥与证书公钥指纹一致（MATCH）。
`/ssl/` 一直在 `.gitignore` 里，所以从未入库，恢复后也不会入库。

**新增：iptables 规则层（`flowtls/rules.go`）**

| 项 | 内容 |
|---|---|
| 规则构造 | `ServerRules` / `ClientRules`，u32 匹配 IP ID 高字节 |
| 三种模式 | `none` / `print`（默认，只打日志）/ `auto`（幂等写入） |
| 平台隔离 | `rules_linux.go` 执行 iptables，`rules_stub.go` 保证交叉编译 |
| 挂载点 | 服务端 `NewListener`（raw socket 之后）、客户端 `Dial`（第一个包之前） |

`print` 模式同时打印**安装与卸载**命令，运维复制粘贴即可。
规则刻意不自动删除：重启期间规则必须继续生效，否则内核会回 RST 打断重建中的隧道。

**新增：同端口真证书伪装站（`protocol/flowtls/masquerade.go`）**

```json
"masquerade": {
  "site_dir": "/var/www/lumen-edge",
  "certificate_path": "/etc/ssl/private/fullchain.pem",
  "key_path": "/etc/ssl/private/privkey.pem"
}
```

恢复 Rust 版行为：inbound 自己 bind 同一个端口跑 HTTPS 站点，
靠 raw/PREROUTING 的 DROP 规则分流——伪造包被 DROP（内核看不到，
AF_PACKET 照旧收包），其余包落到内核 TCP 由站点回应。

**修复**

| 问题 | 原因 | 处理 |
|---|---|---|
| 文档里 `0xF107 = 61687` | 手算错，`0xF107` 其实是 **61703**（61687 = 0xF0F7） | 全仓修正；此类错误在 JSON 里看不出来，两端用同一错值也能互通，但会与旧部署特征失配 |
| `print` 模式静默退化成 `none` | inbound 只解析了模式却没传进 `ListenerOptions` | 解析后保存并传入；`print` 时打 WARN |
| 伪装站 `/` 返回 301 | 自写的路径重写把 `/` 改成 `/index.html`，触发 FileServer 回跳 | 直接用 `http.FileServer`（它本身已处理 `/` 与 pretty URL） |
| 重新连时规则日志刷屏 | `auto` 每次建连都把同一份规则 INFO 一遍 | `Added == 0` 时降为 Debug |

**实测**

| 项 | 结果 |
|---|---|
| `print` 输出 | WARN 级，含安装 + 卸载命令，表达式 `0x4&0xff00ffff=0xf1004000` |
| `auto` 首次 | 新增 2 条（客户端）/ 1 条（服务端），`iptables -C` 命中 |
| `auto` 幂等 | 再启动一次：「新增 0 条，已存在 N 条」，规则仍只有 1 份 |
| DROP 规则在位时隧道 | TCP 4 流 PASS、UDP PASS（证明 AF_PACKET 在 netfilter 之前收包） |
| 伪装站（真证书） | `/` → 200 / 10174 字节 / HTTP/2，证书 CloudFlare Origin CA，ALPN h2 |
| 伪装站 404 | `/nonexistent` → 404 |
| 同端口共存 | 隧道 PASS 的同时站点正常响应 |
| `check` 校验 | 缺 `certificate_path` 时 FATAL，正常配置 PASS（非 root） |
| `e2e_matrix.sh` | 4 通过 / 0 失败 / 3 跳过，跑完无 iptables 残留 |

**验证 auto 的方法**（已写入 DEVTIPS 第 74 条）

```bash
iptables -t raw -C PREROUTING -p tcp --dport 8443 \
  -m u32 --u32 '0x4&0xff00ffff=0xf1004000' -j DROP && echo 已安装
# 装了 DROP 之后流量必须仍然通，否则说明规则写宽了
/tmp/ftdial -server <IP>:8443 -password xxx -target example.com:443 -insecure
```

**文档**

`README.md`（抗探测小节 + 限制）、`AGENTS.md`（架构图 + 约束 12/13）、
`docs/MIGRATION.md`（`tls.cert` → `masquerade.*`）、
`deploy.example/*.json`（两个新配置块）、`DEVTIPS.md`（第 74、75 条）。

## 2026-11-13 13:45 (北京时间)

### 冻结 Rust：主分支转为 Go 单实现

**归档**

| 引用 | 内容 |
|---|---|
| 分支 `legacy-rust` | Rust 源码 + `Cargo.toml`/`Cargo.lock` + Rust 时代测试脚本 |
| 标签 `rust-frozen-2026-11-13` | 同一提交的永久锚点（带说明） |

**删除（主分支）**

| 路径 | 原因 |
|---|---|
| `src/`（22 个 .rs 文件） | 实现已由 `flowtls/` Go 模块取代 |
| `Cargo.toml` / `Cargo.lock` | 同上 |
| `docs/test_udp_recover.py` / `docs/test_udp_stale.py` | 断言的是 Rust 实现内部的重连语义，Go 侧无对应状态机 |
| `deploy.example/*.yaml` | 换成 sing-box JSON 示例 |
| 本地 `target/` `test/` `ssl/` | 构建产物与 Rust 联调夹具 |

**新增**

| 文件 | 内容 |
|---|---|
| `flowtls/testdata/wire_v2_rust.bin` | 冻结前用 Rust 导出的黄金向量（120 字节） |
| `flowtls/testdata/wire_v2_rust_authid.txt` | 同密码派生的 authID（hex） |
| `docs/EVOLUTION.md` | 为什么从 Rust 换到 Go、冻结点在哪、怎么查历史 |
| `docs/MIGRATION.md` | Rust YAML → sing-box JSON 逐字段对照 |
| `deploy.example/server.json` / `client.json` | sing-box 配置示例（`check` 已通过） |
| `Makefile` 新增 `test` / `interop` / `e2e` | 单测、冻结向量门禁、真链路矩阵 |

**改写**

| 文件 | 变化 |
|---|---|
| `flowtls/interop_test.go` | 从「读 /tmp 临时向量、缺失即跳过」改为「读入库向量、缺失即失败」——Rust 删了，门禁反而变硬 |
| `docs/interop_check.sh` | 不再调用 cargo，纯 Go 消费冻结向量；并修掉 `pipefail`+`grep -q` 的假失败 |
| `docs/e2e_matrix.sh` | Rust 单元格改为**可选**：设 `RUST_FLOWTLS` 才跑，否则明确报告跳过；Rust 服务端证书缺失时自动生成 |
| `README.md` / `AGENTS.md` | 全面切到 Go/sing-box 口径，加「实现状态」与演进指引 |
| `.gitignore` | 移除 `/target/`、`/test/` |

**关键设计：删代码不能删基线**

Rust 源码删了，但它产出的**字节**留在 `testdata/`。
`TestInteropRustToGo` 现在钉的是绝对字节：authID 逐字节相同、两条记录必须能解出
`first-datagram` / `second-datagram`。任何改动 HKDF 参数、AAD 组成、nonce 布局
或记录头格式的行为都会立刻变红——不需要 Rust 工具链，不需要 root。

**验证**

| 项 | 结果 |
|---|---|
| `make build` / `make verify` | PASS |
| `make test`（`go test -race`） | PASS |
| `make interop`（冻结向量门禁） | PASS |
| `bash docs/e2e_matrix.sh`（Go↔Go，含 3 格跳过提示） | 3 通过 / 0 失败 / 3 跳过 |
| `sing-box check -c deploy.example/*.json` | PASS（非 root） |
| `GOOS=windows` / `GOOS=darwin` 交叉编译 | PASS |

**怎么查 Rust 历史**

```bash
git switch legacy-rust                     # 切过去看
git worktree add /tmp/flowtls-rust legacy-rust   # 或并行检出
cd /tmp/flowtls-rust && cargo test         # 25 个单测
```

含 Rust 的四向互通矩阵：

```bash
git worktree add /tmp/flowtls-rust legacy-rust
(cd /tmp/flowtls-rust && cargo build)
RUST_FLOWTLS=/tmp/flowtls-rust/target/debug/flowtls bash docs/e2e_matrix.sh
```

## 2026-11-13 13:30 (北京时间)

### Go P4 完成：服务端（共享 raw socket 的 Listener + sing-box inbound）+ 四向互通矩阵全绿

**新增**

| 文件 | 内容 |
|---|---|
| `flowtls/listener.go` | 共享 raw socket + 单收包协程 + 四元组分发；SYN 握手状态机；会话空闲回收 |
| `flowtls/quic/server.go` | 基于 Session 的 QUIC 服务端（`Accept` 返回已握手的 `*quic.Conn`） |
| `flowtls/cmd/ftserver/` | 服务端联调工具（TCP 转发 + UDP DATAGRAM 转发） |
| `sing-box/protocol/flowtls/inbound.go` | 真实 inbound：流首帧解析目标地址 → `RouteConnectionEx`；DATAGRAM → `RoutePacketConnectionEx` |

**修复**

| 问题 | 原因 | 处理 |
|---|---|---|
| 客户端重启后握手超时（首包被吞） | 源端口固定 → 四元组复用；旧会话未回收时新 SYN 被当成乱序包丢弃 | `handlePacket` 把**纯 SYN 判断提到「已有会话」之前**，命中则先 `dropSession` 再重新握手；重传 SYN 仍走 pending 分支复用原 ISN |
| `serveSession` 抢包 | 服务端误启 `Session` 自己的收包协程，直接读同一个共享 raw socket | 服务端只由 `Listener.recvLoop` 收包，`Session` 不启动接收协程 |
| 服务端 `Accept` 永远拿不到连接 | 原实现在连接关闭后才把 conn 交给 `acceptCh` | 先交付、再等关闭 |

**互通矩阵（全部实测通过）**

| 客户端 \ 服务端 | Rust | Go（sing-box 1.14.4-rev.1） |
|---|---|---|
| Rust | ✓ | ✓ TCP 200 / 0.22s，UDP 61B / 1ms |
| Go（sing-box） | ✓ TCP 200 / 0.22s，UDP 61B / 1ms | ✓ 连跑 5 次 0.21s，UDP 61B / 1ms |

**关键设计**

- **每客户端一个 `quic.Transport`，但只共享一个 raw socket**：
  共用 PacketConn 会让 deadline 语义打架（一个客户端的超时打断其他客户端）、
  readLoop 单点排队（快客户端饿死慢客户端）、单会话错误波及全体。
- inbound 的 raw socket 严格放在 `Start(StartStateStart)`，
  `sing-box check` 仍然不需要 root（已实测）。
- 内层 QUIC 证书用运行时自签：安全由外层 AEAD 保证，无需用户配置。

**新增门禁脚本**

| 文件 | 内容 |
|---|---|
| `docs/e2e_matrix.sh` | 一键跑完 4 格互通矩阵（Rust/Go × Rust/Go，TCP+UDP，共 10 条断言）；与编解码门禁 `docs/interop_check.sh` 分工互补 |

```
$ bash docs/e2e_matrix.sh
=== 汇总：10 通过 / 0 失败 ===
PASS
```

**联调命令**

```bash
cd flowtls && go build -o /tmp/ftserver ./cmd/ftserver
/tmp/ftserver -listen 0.0.0.0:8443 -password test-password-123 -local-ip <公网IP>
```

注意：本机互通必须用**真实网卡 IP**，不能用 `127.0.0.1`
（Go 客户端按默认路由选网卡，发到 lo 的包会被送到 ens3）。

## 2026-11-13 12:37 (北京时间)

### Go P3 完成：UDP（QUIC DATAGRAM）与 Rust 服务端互通

**新增**

| 文件 | 内容 |
|---|---|
| `flowtls/udp.go` | DATAGRAM 帧编解码（上行带地址 / 下行只有 session） |
| `flowtls/quic/client.go` | `ListenPacket` + 下行分发协程 + `udpConn`（net.PacketConn） |
| `flowtls/addr.go` | 新增无长度前缀的 `EncodeAddressFrame` / `EncodeDomainFrame` |
| `flowtls/cmd/ftudp/` | UDP 联调工具（`-sessions N`、`-rounds N`） |
| `flowtls/udp_test.go` | 7 个单测 |

**实测（Rust 服务端）**

| 用例 | 结果 |
|---|---|
| 单个会话 5 轮 DNS | PASS，61 字节回程，109ms |
| 4 个并发会话 × 3 轮 | PASS，9ms |
| 不同目标（8.8.8.8 / 1.1.1.1） | PASS |
| 服务端日志确认 | `session=0` 复用、下行 61 字节、回程交给 QUIC |
| TCP 回归（小包 + 4 流 × 5MB） | PASS，0 背压 |

**与 hysteria2 的关键差异（设计要点）**

hy2 的目标地址在会话建立时确定，后续包不再携带。本协议**上行每包都带目标
地址**（多 7~9 字节），换来服务端完全无状态：客户端重连后服务端是新连接、
会话表为空，第一个带地址的包就能自愈，不需要任何会话迁移协议。

Go 侧因此支持**一个 session 发往多个目标**（`WriteTo` 的 addr 可以变），
这与 `net.PacketConn` 的语义天然一致。

**分发的单消费者约束**

`quic.Conn.ReceiveDatagram` 是**单消费者**语义，多个协程同时读会互相抢包。
所以只能用**一个**分发协程按 session 路由到各 udpConn 的通道，而不能让每个
udpConn 自己去读。这一点和流（`AcceptStream`）不同，容易踩。

**UDP 语义的取舍**

| 位置 | 做法 | 理由 |
|---|---|---|
| 分发通道满（64） | 丢新包 | 绝不阻塞分发协程，否则一条慢会话拖死所有会话 |
| 超 MTU | 丢包并返回 `errDatagramTooLarge` | 不做应用层分片（与 Rust 一致）；错误单独定义，让上层能区分「包太大」与「会话坏了」 |
| `Close` | 只注销路由表，不关 rx | 分发协程可能正在写，关掉会 panic |

**验收**

```
cd flowtls && go test ./...  → 24 passed（新增 7 个 UDP 用例）
go vet                       → 干净
GOOS=windows/darwin go build → OK
cargo test                   → 25 passed
bash docs/interop_check.sh   → PASS
```

**未做**：`flowtls/listener.go`（服务端 Accept）、`protocol/flowtls/`（sing-box 适配层）。

## 2026-11-13 12:25 (北京时间)

### Go P2 完成：`quic/` 子包，Go 客户端打通 Rust 服务端

**定位决策**：FlowTLS 的权威实现改为 Go 独立协议库 (`github.com/luowei729/flowtls`)，
与 hy2/anytls 平级；Rust 版后续冻结，只作为互通基准与生产回滚版本。

**新增**

| 文件 | 内容 |
|---|---|
| `flowtls/addr.go` | 地址帧编解码（`[len u16][ATYP][ADDR][PORT]`），支持 IPv4/IPv6/域名 |
| `flowtls/quic/client.go` | `quic.Transport{Conn: session}` 接线、ALPN、`StreamConn`、`DialConn` |
| `flowtls/cmd/ftdial/` | 联调工具（支持 `-streams N` 单连接多流并发） |

**实测结果（本机，Rust 服务端）**

| 用例 | Rust 基线 | Go |
|---|---|---|
| 小包（example.com，928B） | — | PASS，rtt 4.2ms |
| 单流 40MB | 18.7s / 2.14 MB/s | 18.5s / **2.16 MB/s** |
| 单连接 4 流 × 10MB | — | 19.2s / 1.99 MB/s，0 背压 |
| 多用户 alice/bob | — | PASS，服务端正确识别 user |
| 错误密码 | — | 10.5s 明确失败 |
| 8 条独立连接并发 | — | PASS |

**关键 bug 1：`deliver` 不能静默丢包**

第一版接收队列满就丢（照搬 UDP 语义）。但**我们跑在伪造 TCP 上，QUIC 以为下层
是 UDP**：丢掉的包 quic-go 认定已投递，既不发 ACK 也不重传；服务端只能靠 PTO
盲猜，重传进来又被丢，形成死循环。

现象极隐蔽：单流 20MB 正常，2 流 16MB 时服务端报
`背压等待超过 30 秒，放弃该流`（它在等客户端消费，而客户端在丢包）。

改为**阻塞投递**，把背压传导到 recvLoop → raw socket → 内核缓冲。

**关键 bug 2：队列容量必须覆盖连接级接收窗口**

阻塞后仍会丢（转成内核丢包，而 FakeTCP 层没有重传机制）。数学关系：

```
队列容量 = rxQueueDepth × 1340
quic-go 默认 MaxConnectionReceiveWindow = 15MB
队列容量 < 15MB → 窗口允许的在途数据能填满队列 → 必然丢包
```

调优演进（每次都是实测出来的，不是猜的）：

| 队列深度 | 容量 | 结果 |
|---|---|---|
| 256 | 0.3MB | 单流 20MB 勉强，40MB 失败 |
| 8192 | 10.7MB | 单流 40MB ✓、2 流 16MB ✓、4 流 40MB ✗ |
| **16384** | **21.9MB** | **4 流 40MB ✓** |

**关键 bug 3：quic-go 会剥离 ctx 取消**

`transport.Dial(ctx, ...)` 内部调用 `context.WithoutCancel(ctx)`——**故意
剥离取消信号**，只用 ctx 传值。所以传带超时的 ctx 完全无效。

密码错误时格外致命：服务端静默丢弃 Initial，但客户端仍在收 SYN-ACK/纯 ACK，
握手期永不"空闲"，连 `HandshakeIdleTimeout` 都不触发。实测要外部 `timeout`
命令才能杀掉进程。

修复：`dialWithTimeout` 自己起 goroutine 跑 Dial，用 select 抢 ctx.Done()，
超时后主动 `transport.Close()` 结束内部等待。

**关键 bug 4：Close 顺序导致进程不退出**

`transport.Close()` 会等它内部的 reader goroutine 退出，而那个 goroutine
阻塞在 `Session.ReadFrom` 上；`ReadFrom` 只有 `Session.Close()` 才返回。
所以必须**先关 Session 再关 Transport**。反过来写功能完全正常，
但进程永不退出（`exit=124`），只能被 timeout 杀掉。

同时补上：`Session.Close` 必须关 raw socket——recvLoop 阻塞在 `raw.Recv`
的 syscall 上，只标 closed 标志不会唤醒它，会泄漏 goroutine + 2 个 fd。

**关键 bug 5：`SetReadDeadline` 空实现**

quic-go 把握手与 idle 超时都挂在 `SetReadDeadline` 上。空实现会让它永远
收不到超时信号。已实现真正的 deadline（atomic 存绝对时刻 + timer），
并返回实现了 `net.Error`（`Timeout() == true`）的错误——否则 quic-go
会把正常超时当致命错误。

**其他调整**

- `MaxStreamReceiveWindow` 从 8MB 回到 4MB（与 Rust 侧一致）。
- **不设** `MaxConnectionReceiveWindow`：曾设成 16MB，结果单流下载到
  16.7MB 永久卡住（连接级窗口耗尽后没回补）。保持 quic-go 默认的自适应
  连接窗口反而正常。
- 接收缓冲改用 `sync.Pool`：40MB 下载约 3 万次分配，池化后 GC 压力明显下降。
- `Stats` 去掉拥塞窗口：sagernet/quic-go 此版本的 `ConnectionStats`
  没有 `CongestionWindow` 字段。

**验收**

```
cargo test                    → 25 passed
cd flowtls && go test ./...   → 17 passed（含 2 个互通）
go vet                        → 干净
GOOS=windows/darwin go build  → OK
bash docs/interop_check.sh    → PASS
sing-box with_flowtls 编译     → OK
```

**未做**：`flowtls/listener.go`（服务端 Accept）、`protocol/flowtls/outbound.go`
（sing-box 适配层）、UDP。

## 2026-11-13 11:29 (北京时间)

### Go P1：`flowtls/` 传输层移植完成，与 Rust 双向互通已验证

目标：把 Rust 的传输层做成独立 Go module（不 import sing-box），
这是「与 hysteria2/anytls 平级」的地基。

**新增文件**

| 文件 | 内容 |
|---|---|
| `packet.go` | IP/TCP 头构造与解析、校验和、seq/ack、SYN 选项、TcpClock、IP ID、窗口 |
| `codec.go` | v2 记录格式 + ChaCha20-Poly1305 + authID 派生 + 多用户表 |
| `socket_linux.go` / `socket_stub.go` | AF_PACKET 收发 / 非 Linux 返回明确错误 |
| `session.go` | `net.PacketConn` 实现 + 三次握手 + 接收循环 |
| `codec_test.go` / `interop_test.go` | 17 个单测，含两个真实跨语言互通用例 |

**跨语言互通已验证（双向）**

这是本轮最重要的产出——Rust 与 Go 各自自测全绿**不代表**能互通。

| 方向 | 做法 | 结果 |
|---|---|---|
| 密钥派生 | 三个密码导出 authID 对比 | **逐字节一致**（`414707f6…` 等） |
| Rust → Go | Rust 加密首包+后续包，Go 解密 | 通过 |
| Go → Rust | Go 加密，Rust `open_first`/`open` 解密 | 通过 |

固化为 `docs/interop_check.sh`，一条命令跑完双向门禁。

**依赖选型踩的坑**

1. **x/sys/unix 不能用**：当前版本里 `Sendmmsg`、`IfNametoindex` 符号已变
   （`undefined`），且它的 `go` 指令会把整个模块顶到 **1.26.0**，
   而 sing-box 锁的是 1.25.5——直接导致 sing-box 无法编译本模块。
   改用标准库 `syscall`（AF_PACKET / SOCK_RAW / sendto / recvfrom 都齐全），
   只额外依赖 `golang.org/x/crypto`（ChaCha20-Poly1305），钉到 `v0.54.0`。
2. **批量发送暂时退化**：标准库没有 `sendmmsg` 封装，`SendBatch` 先循环
   `sendto`。正确性优先，批量优化留到性能阶段。接口不变，替换实现不影响上层。
3. **HKDF 用标准库**：Go 1.24+ 的 `crypto/hkdf` 足够，不必引 x/crypto/hkdf。

**`net.PacketConn` 设计要点**

- 握手**同步完成**后才返回 Session：quic-go 的 `Dial` 会立刻写 Initial，
  若在 `WriteTo` 里做握手就要在并发读循环里维护状态机，竞态极难排查。
  这与 Rust 版「握手完成前不 drain_transmits」是同一语义。
- `ReadFrom` 返回的 addr 恒为对端：伪造 TCP 是点对点的，不存在一个
  socket 收多对端的情况。
- 接收通道满就丢（UDP 语义）：改成阻塞会让接收协程被上层拖死，
  整条连接的所有流一起卡住。
- SYN 重传必须复用同一个 ISN（真实 TCP 行为），换新值服务端不会回 ACK。

**验收**

```
cargo test                  → 25 passed
cd flowtls && go test ./... → 17 passed（含 2 个互通用例，非 skip）
GOOS=windows/darwin go build → OK（stub 生效）
bash docs/interop_check.sh  → 互通门禁 PASS
```

**未做**：服务端 `Listener.Accept`（P4）、`quic/` 子包与 sing-box 适配层（P2/P4）。

## 2026-11-13 11:20 (北京时间)

### wire format v2：多用户鉴权 + 协议版本位

用户确认「开发阶段、没发过版、不存在兼容问题」，并要求多用户；版本位由我
参与设计（用户原话「1 字节版本位什么作用我不懂」）。

**为什么必须改格式**：现在是「解密成功 = 鉴权通过」，全局一把密钥。
多用户有 N 把钥匙，服务端必须先知道用哪把：

- 遍历所有密钥试解 → 100 用户 = 每包 100 次 ChaCha20-Poly1305，不可接受；
- 所以必须**在包里带一个明文标识**做索引。

**为什么同时加版本位**：既然反正要改格式，版本位几乎零成本（放进 AAD 不占
报文空间），却能把「改协议」从「断网重来」变成「可协商」——将来改
wscale/ack 策略时可以支持新老客户端同时在线，不用再开第二个端口。

**线上格式**：

```
首包：17 03 03 | len | ver(1) | authID(16) | nonce(12) | 密文+tag
后续：17 03 03 | len | nonce(12) | 密文+tag

AAD：首包 = ver|authID，后续 = ver
```

**密钥派生改成两条独立路径**（salt 升到 `flowtls-faketcp-v2`）：

```
authID  = HKDF(password, info="flowtls faketcp auth id v2")[0..16]
aeadKey = HKDF(password, info="flowtls faketcp aead key v2")[0..32]
```

不同 info ⇒ 抓包拿到 authID 既推不出密码，也无法解密任何数据。

**命名参照 sing-box 惯例**：查证了 hysteria2 / anytls / shadowsocks 三个协议，
它们的 `users` 统一是 `name + password`，且 **name 只用于日志，线上传凭证
本身或其派生值**（anytls 传 `sha256(password)`，vless 传 UUID）。所以
flowtls 也是 name 仅日志、线上传 authID，配置结构完全对齐。

**踩到的关键坑（差点酿成线上故障）**：最初把首包设计成「`swap` 一次，
只发一次」。但 QUIC Initial 丢包重传会产生新记录——如果只在第一份上带首包
头，后续重传的包服务端无法识别用户，**全部静默丢弃**，表现为「客户端一直
重传、服务端完全没反应」。已改成：客户端在收到服务端第一个能解开的包之前，
**每个包都带**首包头；确认可达后置 `established` 不再携带。服务端方向从不携带。

**服务端结构变化**：

| 项 | v1 | v2 |
|---|---|---|
| 密钥 | 进程级全局 `Obfs` | `ServerConn.obfs: Option<Arc<Obfs>>` |
| 用户表 | 无 | `HashMap<[u8;16], (name, Arc<Obfs>)>` |
| 包→密钥 | 直接全局 | `by_client: HashMap<SocketAddr, (ch, obfs, name)>` O(1) |
| 解密失败日志 | `warn` | `debug`（公网探测包会刷满 warn） |

`by_client` 必须在 accept 时插入、连接回收时（两处 `retain`）同步删除，
否则会指向已删除的句柄，每包白跑一次 AEAD。

**配置**（`users` 非空时优先，顶层 `password` 保留单用户模式）：

```yaml
password: "single-user-password"   # 单用户模式
# 或
users:
  - name: "alice"
    password: "..."
  - name: "bob"
    password: "..."
```

**check 新增三项校验**（每条都对应一个「配错不报错、只是连不上」的坑）：

- 客户端 password 必须命中服务端用户表之一（原来是两个字段相等）；
- 两个用户密码相同 → auth id 冲突、后者静默覆盖前者 → 报错；
- 同时配了顶层 `password` 和 `users` → 警告前者被忽略。

**验收（本机联调，全部通过）**：

| 用例 | 结果 |
|---|---|
| alice TCP | `http=200` |
| bob TCP（并发） | `http=200` |
| alice 20MB 下载 | 20000000 字节完整，~2.0MB/s |
| bob 20MB 下载 | 20000000 字节完整，~2.0MB/s |
| alice UDP（DNS + session 复用 + 不可达目标） | 全部通过 |
| bob UDP | 全部通过 |
| 错误密码客户端 | 连不上（`http=000`），服务端无首包通过记录 |
| 服务端日志用户区分 | `user=alice` / `user=bob` 正确 |
| 解密失败次数 | 0 |
| 单用户老配置 | 仍可用 |
| `cargo test` | 23 passed |

**测试用例新增**：`first_packet_carries_auth_id`、`subsequent_packet_has_no_header`、
`retransmit_still_carries_header`、`tampered_auth_id_rejected`。

**未做**：Go 侧（`flowtls/` 模块）P1 实现时直接按 v2 写，不需要额外迁移工作。

## 2026-11-13 10:41 (北京时间)

### P0：引入 sing-box v1.14.4，产出 `1.14.4-rev.1` 发行二进制

用户决策链：先把 FlowTLS 做成「与 hy2/anytls 平级的独立协议库」，
再在本仓单独发行一个带 flowtls 的 sing-box 构建（rev 版）。

**名称与版本号**：二进制名**保持 `sing-box` 不改**，只用版本号区分官方版。
版本号定为 `1.14.4-rev.1` 而不是 `1.14.4rev`——后者不是合法 semver，
面板/客户端做 `semver.Parse` 会直接报错，前者可被正常识别。

**引入方式**：`git subtree add --prefix sing-box ... v1.14.4 --squash`。
选 subtree 不选 submodule：补丁要留在自己仓库里、`git log` 可审计、
一个 clone 就能构建。不用 `go mod vendor`（会到 1GB+）。

**上游补丁总敳：2 个文件、7 行**

```
sing-box/constant/proxy.go    +3   ProxyDisplayName 增加 FlowTLS 分支
sing-box/include/registry.go  +4   inbound/outbound 各插一行注册调用
```

刻意把 `TypeFlowTLS` 与全部错误常量放进**新文件** `constant/flowtls.go`，
而不是塞进 `proxy.go`/`err.go`——新文件在 `git subtree pull` 时永不冲突。
（第一版曾是 4 文件 28 行，重构后压到 2 文件 7 行。）

**版本号注入不改上游源码**：

```
-X github.com/sagernet/sing-box/constant.Version=1.14.4-rev.1
```

上游 `release/LDFLAGS` 只含 `godebugDefault` 和 `checklinkname`，
不含 Version，所以追加不会覆盖任何东西。

**build tag 双文件**（照抄 `include/quic.go` / `quic_stub.go`）：
未开 `with_flowtls` 时注册 stub 返回 `ErrFlowTLSNotIncluded`，
而不是干脆不注册——否则用户看到 `unknown inbound type`，
分不清是「没开 tag」还是「type 拼错了」。

**新增文件**：

| 文件 | 作用 |
|---|---|
| `flowtls/` | 独立 Go module（不 import sing-box），只有 doc/config/errors 骨架 |
| `sing-box/protocol/flowtls/` | 适配层，P0 只做参数校验 |
| `sing-box/option/flowtls.go` | 配置结构，内嵌 ListenOptions/DialerOptions/ServerOptions |
| `sing-box/constant/flowtls.go` | 类型常量 + 3 个错误 |
| `sing-box/include/flowtls.go` | `//go:build with_flowtls` |
| `sing-box/include/flowtls_stub.go` | `//go:build !with_flowtls` |
| `Makefile` + `VERSION` | 构建/发行/验收/上游同步 |
| `docs/SINGBOX_INTEGRATION.md` | 设计文档 |

**依赖版本对齐**：`flowtls` 依赖的 `sagernet/sing` 必须与
`sing-box/go.mod` **完全一致**（`v0.9.7-0.20261023115459-5dc452e537bf`），
否则 `M.Socksaddr` 等类型会对不上。第一次误用了 testing 分支的版本，已改正。

**验收结果**：

```
$ ./dist/sing-box-1.14.4-rev.1-linux-amd64 version
sing-box version 1.14.4-rev.1
Tags: with_gvisor,with_quic,...,with_flowtls
CGO: disabled

$ ./dist/sing-box-1.14.4-rev.1-linux-amd64 version --name
1.14.4-rev.1

$ ... check -c flowtls-inbound.json
FATAL initialize inbound[0]: flowtls is registered but the transport layer is not implemented yet

$ 不带 with_flowtls 构建
FATAL initialize inbound[0]: flowtls is not included in this build, rebuild with -tags with_flowtls

$ ... check -c 常规mixed配置
check PASS
```

`check` 不需要 root（硬要求），因为它只走构造函数、不开 raw socket。

**环境**：本机原本没有 Go，已安装官方 `go1.25.5.linux-amd64` 到 `/usr/local/go`。

**未做**：GPLv3 §5(a) 的修改声明（NOTICE）——用户明确表示仓库后续会私有化，
分发义务目前不触发；若将来对外发二进制需补上。

## 2026-11-13 00:15 (北京时间)

### 版本收敛：两端统一到最新版，清理全部旧版本残留

用户要求「确保服务器和客户端都是新版本，清理老版本防止混乱」。

**发现并修复两个真实问题**：

1. **客户端带着实验残留环境变量**
   1080 端口的进程（PID 1510553）二进制确实是新版，但继承了我昨晚做
   DATAGRAM 单变量 A/B 实验时的 `FLOWTLS_NO_DATAGRAM=1`。
   这会让客户端不通告 `max_datagram_frame_size` → **UDP 转发完全失效**。
   排查方法：

   ```bash
   tr '\0' '\n' < /proc/$(pgrep -x flowtls)/environ | grep FLOWTLS
   ```

   已用干净环境重启，UDP 恢复（20/20 通过）。

2. **服务端配置漂移（max_cwnd 2MB vs 8MB）**
   昨晚 A/B 实验时把本地配置 sed 成 2097152 并 scp 到服务器，
   之后本地回退了却**忘记同步回服务器**。
   而实验已经证明 2MB 比 8MB 差（p50 209→303ms，cwnd 被压到 85~266KB，
   低于 BDP 934KB）。已重新同步并重启，`win_cap=8388608` 确认生效。

**清理清单**：

| 位置 | 清理前 | 清理后 |
|---|---|---|
| 服务端 `flowtls.bak.*` | 25 个（128MB） | **1 个**（`bak.last` 回滚点） |
| 本地 `target/` | 2.1GB（debug 1.3G + release 610M + musl 277M） | **8.3MB**（仅留 musl 二进制） |
| 本地实验残留 | `/tmp/flowtls.old`、`deploy/*-old.yaml` | 已删除 |
| git worktree | `/tmp/ft-old` | 已 remove |

**验证可复现构建**：删掉 `deps`/`build` 后重新编译，产物 md5
`aea07ada761cf9d80a518ba25bba7e07` 与运行中进程完全一致。

**最终状态**：

| 项 | 客户端 | 服务端 |
|---|---|---|
| 二进制 md5 | `aea07ad`（x86_64-musl） | `907bd10`（aarch64） |
| 源码 md5 | `dc20626` | `dc20626`（一致） |
| 环境变量 | 干净 | 干净 |
| `max_cwnd` | 8388608 | 8388608（已修正） |
| 进程数 | 1 | 1 |

实测：UDP 20/20 通过，纯隧道 80/81/82ms（= 1 个 RTT，理论最优）。

**教训**（写进 DEVTIPS 53）：实验用的环境变量和配置**必须记录并在实验后清理**。
`FLOWTLS_NO_DATAGRAM=1` 这种开关一旦忘了撤销，功能会静默失效
（UDP 不通但不报错），比崩溃更难发现。

## 2026-11-12 23:40 (北京时间)

### 延迟排查：用旧版本二进制做对照实验，结论是「没有回归」

用户反馈「改完后延迟几百 ms，之前基本 100 左右」。用 git 里的旧版本
（`d887793`，17:13 那版，即改动前的状态）编译出对照二进制，
建独立通道（服务端 9443 + 客户端 44333/11080）与新版本并行对比。

**最终结论：不存在性能回归。**

| 测试项 | 结果 | 判定 |
|---|---|---|
| ICMP 链路（绕过代理） | 74.0 / 74.9 / 76.2，mdev 0.48 | 链路稳定 |
| **纯隧道**（目标=服务端本机，无 DNS 无 TLS） | **min 81 / p50 81~82** | = 1 个 RTT，**理论最优** |
| 204 HTTPS | min 170 / p50 172~174 | 2 RTT 是物理下限（153ms），接近最优 |
| 旧版本纯隧道（同条件对照） | 78~79 | 差距 3ms，在噪声内 |

**关键认知：204/HTTPS 的 200ms 不是性能问题，是物理下限。**

```
TLS 1.3 握手 = 1 RTT（ClientHello → ServerHello..Finished）
HTTP 请求/响应 = 1 RTT
合计 = 2 RTT = 153ms（RTT 76.6ms）
```

截图里 Google 203ms / YouTube 210ms 正是这个量级；GitHub 98ms 是因为
检测工具复用了已建立的连接。**任何代理都无法把「新建 TLS 连接」做到 1 RTT。**

**排查过程中排除了三个假设**（都有数据）：

1. **不是窗口过大**：把 `max_cwnd` 从 8MB 降到 2MB（BDP 的 2.2 倍）后
   p50 从 209ms 恶化到 303ms，cwnd 被压到 85~266KB（低于 BDP 934KB），
   吞吐与延迟双输。已回退到 8MB。
2. **不是目标连接耗时**：服务端实测 `connect_ms = 4~10`（`www.gstatic.com`
   解析出 16 个地址），完全不是瓶颈。
3. **不是 DATAGRAM 扩展**：加 `FLOWTLS_NO_DATAGRAM=1` 开关做单变量 A/B，
   开/关都是 80~81ms。

**真正的变量是链路丢包（晚高峰 15~20%）**：
每丢一个包 = 多等 1 RTT = +76ms。一次 HTTPS 连接需要 2~3 个往返，
按 15% 丢包算 `1-0.85^3 ≈ 39%` 的连接会踩到一次丢包，于是 p90 从 81ms
跳到 246ms。**这是链路属性，不是代理实现问题。**

**过程中自己制造的三个测量陷阱**（都写进 DEVTIPS 50）：

1. 在**同一台 1 核服务器**上同时跑新旧两个服务端做对比 —— CPU 争抢污染结果。
2. 用**已运行数小时的旧连接**测基线 —— cwnd 已被打崩到 4 个包，与刚重启的
   干净连接不可比。
3. 同时跑 4 个客户端进程 —— 每个都开 AF_PACKET 收全量包，互相干扰。

**保留的两项改动**（有价值，不是实验残留）：

- `connect_target()`：多地址域名改为**并发连接取最快**（Happy Eyeballs 思路）。
  tokio 的 `TcpStream::connect(&str)` 对多地址是顺序重试，头一个地址不通
  就要等内核 SYN 超时。**不做任何缓存**，语义与改动前一致。
- `FLOWTLS_NO_DATAGRAM=1` 环境变量：临时关闭 DATAGRAM 扩展，用于二分排查。

**新增 `docs/bench.sh`**：三层延迟体检（链路基线 / 纯隧道 / HTTPS），
自带判定标准，可随时自己复测：

```bash
bash docs/bench.sh        # 20 次
bash docs/bench.sh 50     # 更精确
```

## 2026-11-12 21:55 (北京时间)

### 全量代码审查：修复 11 个缺陷（含 2 个实测复现的致命故障）

对 7736 行代码逐文件审查，除静态阅读外还做了三次现场复现。
按严重程度排序：

**P0：客户端会永久卡死**

1. **SYN 只发一次，且握手阶段没有超时兜底**。
   严格 NAT 要求先完成三次握手，所以握手期间不发送任何 QUIC 包；
   而 quinn 的 idle 定时器要等首次发包后才启动。
   两者叠加 → SYN 或 SYN-ACK 丢一次就永久停在「已发送 SYN」，
   不重传、不超时、不重连。**实测卡死 2 分 43 秒**（手工重启才恢复）。
   修复：SYN 按 1/2/4/8 秒退避重传，15 秒未握手成功则放弃本次会话交给外层重连。
   服务端配套：**对重传的 SYN 复用原 ISN + TSval**（与真实 TCP 一致），
   否则客户端会收到两个不同 seq 的 SYN-ACK，序号被来回拉扯。

**P1：协议外观破绽**

2. **ServerHello 长度错位**：`build_server_hello()` 的加密段长度随机（512~703），
   代码却**又调了一次**取长度去算 `data_seq`，后续所有 TCP 序号偏 0~191 字节。
   中间盒看到 `seq` 与上一包 `seq+len` 不衔接 → 伪造特征。改用实际发送长度。
3. **TSval 在握手阶段非单调**：SYN-ACK、ServerHello、数据包各取一个独立随机数，
   约 50% 概率出现时间戳回退（RFC 7323 的 PAWS 明确禁止）。
   且首个数据包 `TSecr=0`（客户端 SYN 的 TSval 明明已知）。
   修复：`TcpClock::new_at()`，握手生成一次 TSval 贯穿全程，并立刻 observe 对端时间戳。
4. **SNI 是裸 IP**：默认部署用 IP 连接，伪 ClientHello 就把 IP 填进 SNI，
   违反 RFC 6066，任何 DPI 都能一眼命中。修复：SNI 是 IP 时省略该扩展
   （与真实浏览器用 IP 直连的行为一致）。

**P1：功能缺陷**

5. **UDP 死会话永久黑洞**（实测复现）：出站任务退出后会话条目留在表里，
   且 `last_active` 在 `try_send` **之前**刷新 —— 上行包不断给死会话续命，
   空闲超时永不触发。向不可达目标持续发包时 `udp_sessions` 永停在 1，
   客户端那条 `(peer, target)` 从此再也发不出去。修复：区分 `Closed`（删表）
   和 `Full`（仅丢包），只在投递成功时刷新活跃时间。
6. **重连后旧流收尾误杀新流**：stream id 由 quinn 按连接分配、重连从 0 重来；
   `pipe_stream` 的收尾（`stop`）可能迟于重连（reader 卡在本地 `read` 上）。
   一个迟到的 `Stop(0)` 会把新连接上刚建的同号流 RESET。
   修复：动作带 epoch，跨代动作一律丢弃。
7. **HTTP 普通请求路径缺 FIN/STOP**：双向都是「未完成」，流要等 5 分钟空闲回收，
   服务端出站任务一直挂着 —— 资源泄漏。修复：发完请求补 `fin`，响应写完补 `stop`。
8. **重连退避永不重置**：`backoff` 只增不减，跑满 60 秒后**永久停在 60**，
   哪怕链路早就恢复正常。修复：会话活过 60 秒就把退避打回 5 秒。

**P2：安全与健壮性**

9. **SOCKS5 UDP relay 未校验来源**：relay socket 无认证（UDP 无连接），
   同网段任何人都能在猜到端口后白嫖代理。修复：只接受与 TCP 控制连接同源 IP 的包。
10. `find_by_client` 找不到连接时**回退到第一个连接**，会把 stateless reset
    用错误的 seq 发给无关客户端。改为找不到就不发。
11. 服务端 UDP 上行 `try_send` → `send().await`（见下条），
    UDP 异常日志从 `trace` 提到 `debug`。

**审查过程中自己引入又修掉的回归**（值得记一笔）：
把 UDP 出站方向的 `sock.send().await` 改成 `try_send`（理由是「UDP 不该阻塞」），
结果 UDP 成功率从 2/3 直接掉到 **0/6**。原因是 tokio 的 `UdpSocket::try_send`
依赖 socket 在 reactor 里的可写就绪状态，刚 bind+connect 的 socket 直接返回
`WouldBlock`，而那分支日志是 `trace` 级别 → 完全静默。
"会话建好了、connect 成功了、日志全正常，但第一个包（DNS 查询本身）被丢掉"。

**审查未改动的项**（已记录，收益递减）：

- `handle_incoming` / `handle_packet` 每包 `Vec::with_capacity(2048)`、
  `parse_records` 每包一个 Vec、`Obfs::open` 每记录一次分配 —— 热路径可复用缓冲。
- 客户端 `blocked` 标志是全局的：一条流阻塞会暂停所有本地读取（保守但正确）。
- `site` 模块对 POST 请求返回 405 后不读完请求体，连接会挂到 30 秒超时。

**验证**：

| 项目 | 结果 |
|---|---|
| 单元测试 | 20/20 通过，`cargo build` 零告警 |
| UDP 端到端 | 5/5 轮通过（DNS 往返 / session 复用 / 不可达目标 / 控制连接关闭） |
| UDP 会话回收 | `udp_sessions` 由 1 回到 0（修复前会挂满 120 秒） |
| SYN 重传 | 实测首次 SYN-ACK 丢失，1 秒后重传成功（不再卡死） |
| TCP 回归 | 204 = 0.41s，单流 60 Mbps（当前链路丢包 14%，属链路波动） |
| 两端告警 | 服务端 0，客户端仅重连 WARN |

新增 `docs/test_udp_recover.py`（会话回收验证）、`docs/test_udp_stale.py`。

## 2026-11-12 21:05 (北京时间)

### 新增 UDP 代理：QUIC DATAGRAM 承载，不重传不补发（对齐 hysteria2）

之前完全没有 UDP 通路：SOCKS5 只认 `CONNECT`，服务端出站只有 `TcpStream::connect`，
`TransportConfig` 也没开 RFC 9221 的 DATAGRAM 扩展。结果是 DNS 必须靠 TCP 回退、
HTTP/3 用不了、语音/游戏/WireGuard 完全不通。

**设计原则：完全参照 hysteria2 对 UDP 的处理——不做任何可靠性补偿。**

| 方面 | 行为 |
|---|---|
| 传输 | QUIC DATAGRAM（RFC 9221），不可靠、不保序 |
| 丢包 | 就是丢了，**不重传、不补发** |
| 队列满 | `try_send` / `drop=true`，直接丢弃最新的或最旧的，**不背压** |
| 超 MTU | 直接丢，**不做应用层分片** |
| 会话回收 | 空闲超时（默认 120s），UDP 无连接只能靠超时 |

**线上格式**（与 hysteria2 的 `ParseUDPPacket` 一致）：

```text
客户端 → 服务端：[session u32][addrLen u16][ATYP][ADDR][PORT][payload]
服务端 → 客户端：[session u32][payload]
```

上行每包都带目标地址。多占 7~9 字节，换来服务端**完全无状态地重建会话**：
客户端重连后服务端是新连接、会话表是空的，第一个带地址的包就能自愈，
不需要任何会话迁移协议。

**入口**：SOCKS5 `UDP ASSOCIATE`（RFC 1928 CMD=3），
数据面在独立的 UDP socket 上跑 RFC 1928 的 `RSV|FRAG|ATYP|ADDR|PORT|payload` 帧。
控制连接（TCP）只做保活：它一断，整个 relay 立刻结束并注销所有 session。

**改动**：

| 文件 | 内容 |
|---|---|
| `src/proxy/udp.rs`（新增 140 行） | 会话帧编解码 + 4 个单元测试 |
| `src/proxy/mod.rs` | SOCKS5 UDP 头编解码（`parse_socks5_udp` / `build_socks5_udp`） |
| `src/proxy/socks5.rs` | `CMD=3` 分支：bind UDP socket、session 表、上下行 select 循环 |
| `src/quic/config.rs` | `datagram_receive_buffer_size(1MB)` + `datagram_send_buffer_size(1MB)` |
| `src/client.rs` | `ProxyAction::Udp`、`udp_routes` 路由表、`drain_events` 收 datagram |
| `src/server.rs` | `UdpSession` 表、`udp_outbound` 单任务双向 select、`ServerAction::Datagram` |
| `src/config.rs` | `udp` 配置节（`enabled` / `max_sessions` / `timeout_secs`） |
| `src/check.rs` | UDP 开关两端一致性、会话上限非 0、SOCKS5 入口提示 |
| `docs/test_udp.py`（新增） | 端到端测试：DNS 往返、session 复用、不可达目标、控制连接关闭 |

**实测**：

| 项目 | 结果 |
|---|---|
| DNS 往返（8.8.8.8 / 1.1.1.1） | 61~64 字节响应，RTT ≈ 84ms |
| 连续 20 个查询 | 18~20/20 收到（跨境链路 5~10% 丢包，UDP 不重传属正常） |
| 6 轮完整测试 | 全通过 |
| 不可达目标 | 静默超时，relay 不崩 |
| 控制连接关闭 | relay 立即失效 |
| TCP 回归 | 204 = 0.18s，单流下载 80~89 Mbps，无退化 |
| 单元测试 | 20 个全过（新增 6 个） |

**关键实现细节**：

1. **服务端一个会话一个任务**：`udp_outbound` 用 `select!` 同时管上行（`rx.recv`）
   和下行（`sock.recv`）。会话回收时主循环 `remove` 掉 `to_target`，
   `rx.recv()` 立即返回 `None` → 任务退出 → socket 关闭。**不需要取消信号**。
2. **客户端 session id 从随机值递增**：避免客户端重启后与残留会话撞车。
3. **`drop=true` 而不是 `Blocked`**：quinn 的 `Datagram::send(data, drop)`，
   传 `true` 时缓冲满会丢最旧的排队包。实时流里「新包比旧包值钱」，
   而 UDP 本来就没有重传，留旧包毫无意义。
4. **MTU 零影响**：datagram 是 QUIC 帧类型，走现有 `poll_transmit` 路径，
   外层 FakeTCP/AEAD/批量发送一行都没改。单包上限由 `datagrams().max_size()`
   每包检查（约 1200 字节），超了直接丢。

**踩过的坑**（写进 DEVTIPS 44）：

测试脚本一开始要求「20 个包零丢包」，结果每次都在第 12~13 轮卡 10 秒超时。
误以为是实现 bug，查了半天服务端/客户端日志，最后发现是**跨境链路 5~10% 的
真实丢包**——UDP 本来就不该要求不丢包。改成「先全发再按事务 ID 对账」后稳定通过。

**另一个坑**：服务端重启后的 30 秒内跑测试必然失败。客户端要等 `idle_timeout`
才发现断连并重连，这期间它还在往旧连接发 datagram，服务端 `conns` 里
没有对应 `ConnectionHandle`，`ServerAction::Datagram` 的 `get_mut(&ch)`
直接返回 None 丢弃。这不是 bug，是 QUIC 的正常收敛过程。

## 2026-11-12 17:13 (北京时间)

### 新增 `flowtls check` 子命令 + 窗口上限 4MB→8MB（单流 +25%）

**1. `flowtls check`：把「两端不一致导致静默失效」的坑变成显式检查**

这个项目里有几处「两端必须一致、否则静默失效」的约束，排查成本极高，
而且失败现象都不指向真实原因（DEVTIPS 28 / 38 记录的都是这类）：

| 不一致项 | 现象 |
|---|---|
| `password` | 外层 AEAD 全部解密失败，服务端只看到「收到 raw 包 conns=0」 |
| `ip_id_magic` | iptables 打不中伪包 → 内核回 RST → 连接建不起来 |
| 端口 | SYN 发到没人监听的地方，日志里只有「已发送 SYN，等待 SYN-ACK」 |

新增子命令（`src/check.rs`），只做只读检查、不改任何文件：

```bash
flowtls check --server server.yaml --client client.yaml
flowtls check --client deploy/client-cn.yaml     # 只查一端
```

检查项：
- **两端一致性**（核心）：password、`ip_id_magic` 高字节、端口
- 服务端：listen 可解析、证书/私钥**能被 rustls 实际解析**（不只是文件存在）、
  `local_ip` 合法、`site.dir` 存在
- 客户端：`server` 可解析、`source_port` 非 0、各入口 listen 可解析、
  入口是否缺鉴权
- 两端：`net.mode` / `max_cwnd` 合理区间、iptables 规则是否按该 magic 安装
- 提醒：`ip_id_magic` 仍是编译默认值（所有未改配置的部署特征相同）、
  `handshake=none` 的前提、443 端口的已知问题

输出按「通过/警告/错误」分组，**退出码 0=无错误、1=有错误**，可直接放进 CI。
实测能正确抓出故意改坏的配置（password + magic 双不一致 → 2 个错误）。

同时修了两个**同源 bug**：`install-rules` / `check-rules` 之前硬编码 `0xF107`，
与配置派生的 magic 不匹配（上一轮改造后的遗留）。现在两个子命令都从配置读取：

```bash
flowtls install-rules server --config server.yaml
flowtls check-rules server --config server.yaml
```

**2. `net.max_cwnd` 4MB → 8MB**

之前用 4MB 的原因（高丢包 + MTU 塌到 1200 导致 MAX_CHUNKS 空洞超限）已经修掉了，
现在实测 8MB 安全且明显更快：

| 并发 | 4MB | 8MB |
|---|---|---|
| 单流 40s | 109 Mbps | **136 Mbps（+25%）** |
| 单流 60s | — | 135 Mbps（14.6 MB/s） |
| 2 流 | 167 Mbps | — |
| 4 流 | 164 Mbps | — |
| 8 流 20s | 164 Mbps | **175 Mbps** |
| 8 流 30s | — | 173 Mbps |

稳定性验证（60s 单流 + 30s 8 流并发）：客户端与服务端 **0 WARN**、
**0 次 `too many gaps`**、`loss_pct=0`、`mtu` 恒 1332。

安全性来自自适应上限：`safe_cap = 1024×1308/丢包率×0.7`，
丢包 20% 时自动压到 4.7MB、30% 压到 3.1MB。
所以配置里的 8MB 只是「天花板」，高丢包时不会真的用到，
不用担心 MAX_CHUNKS 空洞超限。

**3. 其它**

- 删除 `check-rules` 在 `main.rs` 里的 8443/44300 硬编码
- `RuleArgs` 的 `--port` / `--source-port` 改为可选，缺省从配置推导

**实测汇总（国内家宽 → 新加坡 ARM 1 核）：**

| 指标 | 数值 |
|---|---|
| 单流 200MB 下载 | 完整，135~136 Mbps |
| 单流 60s 长跑 | 14.6 MB/s |
| 上传 100MB | 7.5~8.5s（≈ 96~107 Mbps） |
| 8 流并发 | 173~175 Mbps |
| `204` 延迟 | 0.21~0.23s |
| 两端 WARN/ERROR | **0** |
| 单元测试 | **14 passed** |
| 编译告警 | **0** |

## 2026-11-12 16:53 (北京时间)

### TLS 层伪装修复：ClientHello 74→555 字节，CCS 后不再发明文

前几轮只查了 TCP 层，这次复查 TLS 层，抓到三处一眼可辨的违规。
用真实 Chrome 的握手做对照（`16 03 01 06 a3` = 记录 1699 字节）。

**1. ClientHello 只有 74 字节 / 2 个扩展（真实 1699 字节 / 10+ 扩展）**

改造前的完整内容：
```
16 03 01 00 4a          record: handshake, 74 字节
01 00 00 46             ClientHello, 70 字节
03 03 <32 random>
00                      session_id 长度 0        ← 真实浏览器发 32 字节
00 04 13 01 13 02       只有 2 个 cipher suite
01 00
00 19                   extensions 共 25 字节     ← 真实是 400+ 字节
  0000 ... SNI
  002b ... supported_versions
```

缺失的扩展里有两个是**致命**的：
- **`key_share` / `supported_groups`**：TLS 1.3 的必需扩展。
  没有 key_share 的 ClientHello，服务端根本无法完成密钥交换，
  任何懂 TLS 的 DPI 一眼判定「这不是真客户端」。
- **`early_data`**：我们发完 ClientHello 立刻发 ApplicationData（QUIC 数据），
  没有 early_data 就是明文可见的协议违规（ClientHello 之后不可能有 0-RTT 数据）。
  加上它之后，「ClientHello → 立即 ApplicationData」变成合规的 0-RTT 流程。

重建为 Chrome 风格（`src/faketcp/codec.rs`）：
- `session_id`：32 字节随机（middlebox 兼容）
- cipher suites：GREASE + 3 个 TLS 1.3 + 4 个 ECDHE
- 扩展（按 Chrome 顺序）：GREASE、server_name、extended_master_secret、
  renegotiation_info、supported_groups、ec_point_formats、session_ticket、
  ALPN(h2/http1.1)、status_request、signature_algorithms、
  signed_certificate_timestamp、key_share、psk_key_exchange_modes、
  supported_versions、**early_data**、padding、**pre_shared_key（必须最后）**
- GREASE（RFC 8701）：真实浏览器的固定特征，没有反而可疑
- padding 到 512±48 字节，避免固定长度本身成为新特征

**2. CCS 之后发明文握手记录（协议违规）**

改造前服务器握手的序列：
```
16 03 03 ... ServerHello
14 03 03 00 01 01  CCS
16 03 03 ... Finished    ← 明文！但 CCS 之后必须全是 0x17 加密记录
```

真实 TLS 1.3 里 `ChangeCipherSpec` 之后的所有握手消息都必须加密。
现在改为 `16 03 03` → `14 03 03` → `17 03 03 <586 字节随机密文>`，
长度取真实证书链量级（EncryptedExtensions + Certificate + CertVerify + Finished）。
ServerHello 也补了 `supported_versions` + `key_share` 扩展（TLS 1.3 必需）。

**实测（国内家宽 → 新加坡 ARM 1 核）：**

| 指标 | 改造前 | 改造后 |
|---|---|---|
| ClientHello 记录长度 | **74 字节** | **550 字节**（TCP 包 555~599） |
| ClientHello 扩展数 | 2 | 17 |
| `key_share` / `early_data` | ❌ / ❌ | ✅ / ✅ |
| `session_id` | 空 | 32 字节 |
| CCS 后记录类型 | **0x16 明文** | **0x17 加密**（586 字节）|
| 服务器握手响应 | ~90 字节，3 条记录 | **724 字节**，`16/14/17` 三条 |
| 单流 200MB | 17.1~18.1 MB/s | 16.9~17.8 MB/s（2/2 完整）|
| 上传 100MB | 7.7s | 7.6s |
| 8 流并发 | 170~178 Mbps | 171 Mbps（服务端 77%） |
| 两端 WARN/ERROR | 0 | **0** |
| 单元测试 | 12 | **14**（新增 ClientHello 结构 + 服务器序列测试）|

> 说明：ClientHello 每次连接多约 500 字节，只发生在建连时，对吞吐无影响。

## 2026-11-12 16:42 (北京时间)

### 分流标记改为配置派生（可换特征）+ 控制包复用缓冲 + 日志级别修正

**1. `ip_id_magic` 之前根本没生效**

配置里有 `faketcp.ip_id_magic: 0xF107`，但代码里 `IPID_MARK = 0xF100` 是写死的常量，
iptables 规则也写死 `0xf1004000`。也就是说**所有部署的 IP ID 特征完全相同**，
任何 DPI 加一条「IP ID 高字节 == 0xF1」的通用规则就能一次性命中全部实例。

改成全链路从配置派生：
- `packet::ipid_mark(magic)` → `next_ipid(mark, cur)` / `random_ipid(mark)`
- `SendCtx` / `ServerConn` 增加 `mark` 字段
- `rules::server_rules` / `ensure_client` 用 magic 生成 u32 表达式
- `config::default_magic()` 改为引用 `packet::IPID_MARK`，消除两处魔数

> **差点踩的坑**：`format!("{mark:04x}")` 生成的右值没有 `0x` 前缀。
> iptables u32 的右值走 `simple_strtoul(..., base=0)`，`f1004000` 按十进制解析失败
> → 返回 0 → **规则永不命中**。症状极隐蔽：规则存在、计数为 0、连接被内核 RST 打断
> 但日志看不出异常。已加单元测试 `server_rule_expr_has_hex_prefix` 锁住。

**2. 迁移验证：特征从 0xF1 换成 0x1E**

两端 `ip_id_magic` 改成 `0x1E07` 重启后：
- 新规则自动添加：`0x4&0xff00ffff=0x1e004000`（两端各一条）
- 抓包确认 IP ID 变成 `0x1E76, 0x1E77...`
- **删掉旧规则 `0xf1004000` 后连接仍正常**（200MB 完整下载），
  证明新标记独立生效 —— 这一步才是真正的验证
- 顺手清理了服务端遗留的旧版 wscale 分流规则 `0x2e&0xffffffff=0x3030c01`

**3. 控制包复用缓冲**

`send_pure_ack` / `send_fin` 之前每包一次 `build_packet` → 一次 `Vec` 分配。
纯 ACK 占全部包量的 22.5%，163Mbps 时每秒约 3400 次 malloc/free。
改为 `ctrl_buf: Vec<u8>` 复用（`mem::take` 绕过借用冲突），稳态零分配。

实测收益 ≈ 0（52 字节 malloc 走 tcache，约 20ns，3400 次/s 可忽略）。
CPU/Mbps 效率维持在 2.2 Mbps per %CPU，说明瓶颈在 QUIC 状态机本身而非分配。
保留此改动（无害且为将来更大缓冲铺路），并在 DEVTIPS 记录了这个结论。

**4. 正常路径日志降级**

`对端已停止该流，丢弃待发数据` 在浏览器取消下载 / `curl --max-time` 时
每次都会出现，是设计内的正常路径。`warn!` 导致正常使用就刷屏
（一次 4 流中断刷 14 条），把真正的异常淹没。改为 `debug!`。

**实测（国内家宽 → 新加坡 ARM 1 核，magic=0x1E07）：**

| 指标 | 改造前 | 改造后 |
|---|---|---|
| IP ID 特征 | 所有部署都是 `0xF1xx` | 配置派生，当前 `0x1Exx` |
| 换 magic 后旧规则失效验证 | — | **通过**（删旧规则仍正常） |
| 单流 200MB | 16.0~16.3 MB/s | **17.1~18.1 MB/s** |
| 8 流并发 | 163~172 Mbps | 170~178 Mbps |
| 服务端 CPU | 68~79% | 57~80%（波动，效率持平） |
| 上传 100MB | 7.5~8.5s | 7.7s |
| 服务端 WARN（4 流中断） | 14 条 | **0 条** |
| 客户端 WARN/ERROR | 0 | **0** |
| 单元测试 | 9 | **12**（新增 3 个规则测试） |
| 编译告警 | 7 条 | **0 条** |

## 2026-11-12 16:09 (北京时间)

### 修客户端上传方向背压（pending 78MB → 1.06MB）+ 中断后立即释放流

上一轮伪装改造时复盘浏览器测速日志，发现客户端 `pending` 峰值 **78MB**。
排查后是两处缺失，都已修复并实测验证。

**1. 客户端上传方向从来就没有真正的背压**

上传路径有三层缓冲，但只有第一层有背压：

| 层 | 上限 | 之前有背压？ |
|---|---|---|
| `mpsc::channel(1024)` | 1024 × 16KB ≈ 16MB | 只有通道满时才阻塞 |
| quinn `send_window` | max_cwnd×2 = 8MB | ❌ 应用层看不见 |
| `StreamState.pending` | **无上限** | ❌ |

78MB ≈ 16 + 8 + 54（无上限那层堆出来的）。服务端早就修过同样的问题
（`pending_bytes` / `write_blocked` / `Notify`），客户端一直没同步。

修复（`src/client.rs`）：

- `ProxyClient` 增加 `inflight`（原子计数）、`blocked`（quinn 缓冲满）、
  `notify`（腾空时唤醒）。语义是「已从本地 socket 读出、但还没交给 QUIC 的全部字节」，
  **同时覆盖通道在途和 `st.pending` 两段**——这正是之前失效的关键。
- `send()` 在把数据交给通道**之前**记账；`handle_action` / `flush_pending`
  只在 `write()` 真正被 quinn 接收了多少才扣多少。
- `write()` 返回 `Blocked` 或只写进一部分 → 置 `blocked`；
  `Writable` 事件 / pending 清空 → 清标志并 `notify_waiters()`。
- `pipe_stream` 读取前先 `wait_drain()`：超过 1MB 水位就停在这里不读本地 socket，
  浏览器/测速端被 TCP 窗口反向限速。
- 被清理的流、`Stopped` 事件清掉的 pending，都要同步退掉 `inflight`，
  否则残留数值会永久占着配额把后续流卡死（用 `saturating_sub` 防下溢）。
- 重连时（`set_tx`）把计数器归零。

> 中途踩了个坑：第一版在 `handle_action` 开头就把整笔字节从 `inflight` 扣掉，
> 数据只是转存到 `st.pending` 而已。结果 `inflight` 显示 1MB、
> `pending` 实际堆到 **36MB**，背压等于没做。只有「真正写进 quinn」才能扣。

**2. 客户端中断后不发 STOP_SENDING，服务端干等 30 秒**

本地连接被强制关闭时（浏览器取消下载、`curl --max-time` 退出），
`pipe_stream` 只是结束，没有告诉对端别再写了。服务端于是继续读目标 socket，
堆到背压高水位，然后等满 30 秒兜底超时才放弃——每次中断刷 3~4 条
`背压等待超过 30 秒，放弃该流`。

修复：
- `ProxyAction::Stop(StreamId)` + `ProxyClient::stop()`，
  `pipe_stream` 结束后调用 → `recv_stream().stop()` + `send_stream().reset()`。
- 服务端 `ServerStream` 增加 `abandon` 标志：`Stopped` 事件和 `reset_stream`
  都置位并 `notify_waiters()`，出站任务的读取协程在背压等待循环里检查它后立即退出。
  只把 `to_tcp` 置 None 不够——那个协程等的是原子计数，不看 channel。

**实测（国内家宽 → 新加坡 ARM 1 核）：**

| 指标 | 修复前 | 修复后 |
|---|---|---|
| 客户端 `pending` 峰值（100MB 上传） | **78 MB** | **1.06 MB** |
| 客户端 `inflight` 峰值 | — | 1.06 MB（精确停在水位） |
| 上传 100MB | — | 7.5~8.5s（≈ 99 Mbps） |
| 下载 200MB ×2 | 完整 | **2/2 完整**，16.0~16.3 MB/s |
| 中断后服务端 30 秒超时告警 | 每次中断 3~4 条 | **0 条**（12 秒和 37 秒两次检查均为 0） |
| 客户端 WARN/ERROR | 21 条（历史） | **0** |
| 8 流下载 | 160~174 Mbps | 163 Mbps（服务端 68%、客户端 117%） |
| MTU | 恒 1332 | 恒 1332 |

中断时服务端会打一条 `对端已停止该流，丢弃待发数据 dropped=1064960`，
`dropped` 正好等于一个背压高水位——这是设计内的正确行为，不再是超时。

## 2026-11-12 15:23 (北京时间)

### 伪装改造：TCP 层对齐真实 HTTPS（TS 选项 0%→100%、纯 ACK 0→22%、wscale 12→9）

起因：用 tcpdump 把我们的流量和**同一台服务器的真实 HTTPS（443）**并排对比，
一次抓出 8 处可识别特征。按危险程度：缺 TCP 时间戳 > 数据阶段零纯 ACK >
窗口恒 65535 > 无 FIN > wscale=12 > SYN 选项形态 > IP ID 循环 > 载荷长度固定。

**1. 补上 TCP 时间戳选项（最关键）**

改造前数据包的 TCP 头是 20 字节、零选项——一条双向传几万个包却没有一个 TS，
任何 DPI 一条规则就能判定为伪造（现代 OS 默认全开 `tcp_timestamps`）。

现在每个数据包/纯 ACK 都带 12 字节 `nop,nop,TS val <tsval> ecr <tsecr>`：
- `TSval` = 随机基准 + 连接已过去的毫秒数，单调递增
- `TSecr` 回显对端最近一次的 TSval（RFC 7323 要求）
- SYN 的 `TSecr` 保持 0（符合规范）

**2. SYN/SYN-ACK 选项改成真实 Linux 布局**

```
改造前：mss 1460, sackOK, wscale 12, nop, nop, nop
改造后：mss 1460, sackOK, TS val <随机> ecr 0, nop, wscale 9
```
与抓到的真实握手 `mss 1460,sackOK,TS val 227498442 ecr 0,nop,wscale 9` 逐字节同构。
`wscale` 从 12 改成真实的 9（12 意味着 256MB 窗口，真实系统不会这么声明）。

**3. 延迟确认：数据阶段补纯 ACK**

真实 TCP 是双向确认的，下载方向必须有反向纯 ACK。按 RFC 1122 实现：
每 2 个数据段回 1 个，或距上次确认超 40ms 兜底。
实测纯 ACK 占总包 **22.5%**（真实 HTTPS 抓包 24%）。
> 第一版做成「每批一个」，实测纯 ACK 占到 42%，CPU 抬了数倍——务必用延迟确认。

**4. 窗口动态化**

`(接收缓冲 16MB - 未消费字节) >> wscale`。空载 32768，有积压平滑下降。
抓包里能看到 32748 / 32751 / 32757 / 32765 / 32768 的自然波动。
SYN 阶段仍用 65535（缩放因子在 ESTABLISHED 后才生效）。

**5. 补 FIN 拆除**

会话结束/断线重连前发 `FIN|ACK`（同样带 TS 选项）。实测已抓到
`Flags [F.], cksum correct, options [nop,nop,TS val .. ecr ..]`。

**6. IP ID 保持窄标记（有意为之）**

TCP 选项全部改回真实值后，iptables 只能在 IP ID 上放静态标记。
范围**刻意保持窄**（高字节 0xF1，256 个值 = 0.4% 探测无响应）：
iptables 会把标记包直接 DROP，范围放宽到高四位（6%）会让端口探测行为
前后不一致，反而更容易暴露。残留的「256 周期锯齿」已记入待办。

**7. 配套改动**

- QUIC MTU 1340 → **1332**（每包多 12 字节 TS，总包 1417，与改造前 1413 持平）
- `rules.rs` 服务端匹配依据从 wscale 改回 IP ID 高字节（wscale 现在是真实值，不能再当指纹）
- 客户端 INPUT 规则改为 `--sport 8443` + IP ID（原来的 `--dport 伪源端口` 在 NAT 改写端口后计数为 0）
- 删除无人调用的 `handle_perfunctory_syn` 死代码

**实测（国内家宽 → 新加坡 ARM 1 核）：**

| 指标 | 改造前 | 改造后 |
|---|---|---|
| 报文带 TS 比例 | **0/120** | **120/120** |
| 数据阶段纯 ACK | 0 个 | 90/400 ≈ 22.5% |
| 窗口取值 | 恒 65535 | 32748~32768 波动 |
| SYN 选项 | 缺 TS、wscale 12 | `mss,sackOK,TS,nop,wscale 9` |
| FIN 拆除 | 无 | `Flags [F.]` + TS |
| 单流 200MB | 3/3 完整 | **3/3 完整**，15.4~16.5 MB/s |
| 8 流并发 | 184 Mbps | 160~174 Mbps（-8%，TS+纯ACK 的代价） |
| 服务端 CPU | 22~78%（波动大） | 74~78% |

代价说明：每个包多 12 字节头 + 22% 的纯 ACK 包，吞吐下降约 8%、CPU 上升。
这是伪装必须付的成本——「缺 TS」这个特征一旦被利用就是直接封禁。
改造后服务端 78% CPU 对应 174 Mbps，仍有余量。

## 2026-11-12 14:42 (北京时间)

### 修复 MTU 塌陷 + 三处背压/收尾 bug，单流 200MB 从「下到 6MB 就断」到 4/4 完整

浏览器测速后复盘日志，发现四个串联的 bug，都已修复并部署验证。

**1. 国际线路正常丢包被误判成路径 MTU 变小（`src/quic/config.rs`）**

日志里 `mtu` 从 1340 塌到 1200 后再没爬回来，丢包率随之飙到 21~51%。

根因在 quinn 的 `BlackHoleDetector`：`BLACK_HOLE_THRESHOLD = 3`，
只要连续 4 个「可疑丢包突发」（突发里所有包都大于 `min_mtu`，且之后没有
更大的包被 ACK），就判定路径 MTU 变小，把 `current_mtu` 直接打回
`min_mtu`（默认 1200）。国际线路丢包本来就是常态，这个启发式必然误判。
MTU 掉到 1200 后每包少装 140 字节有效载荷（-10.4%），包数增加 11.7%，
丢包概率进一步上升，形成恶性循环。

修复：`t.mtu_discovery_config(None)` + `t.min_mtu(1340)` 双保险。
我们的路径 MTU 是自己算出来的（5 字节记录头 + 12 nonce + 16 tag + 40 IP/TCP
= 1413），没有需要探测的变量，PMTUD 只会带来误判。
实测修复后 50 次采样全部 `mtu=1340`，`loss_pct=0`。

**2. `ReadableError::ClosedStream` 被当成「流卡死」，误杀目标连接**

`recv.read()` 返回 `Err(ClosedStream)` 只表示「流已不在接收表 / 已读空 / 已停止」，
这是 `Readable` 事件重复投递时的正常状态。但两端代码都把任何 `Err` 当成致命错误，
执行 `stop()` 并把 `to_tcp`/`to_write` 置空 —— 而 `to_tcp` 一断，出站任务立刻退出、
目标 TCP 连接被关闭，正在下载的流直接截断。

实测 curl 报 `transfer closed with 203699359 bytes remaining to read`，
200MB 单流只能下到 6~8MB。客户端日志里 21 次
`recv.read 失败，停止该流释放窗口` 全是误报。

修复：`ClosedStream` 什么都不做（等下一个 `Readable`）；
`IllegalOrderedRead` 只记日志；真正的 `ReadError::Reset` 走正常 EOF 路径。

**3. quinn 内部 `send_window` 是看不见的 16MB 缓冲**

`pending_bytes` 只统计我们自己暂存的数据，quinn 还有个按连接算的
`send_window`（原来固定 16MB）。目标是本地回环服务（几百 MB/s）时，
出站任务会先无声灌满这 16MB，再灌满 `pending`，最后触发
「pending 超过上限」保护把流 reset。这解释了为什么修完第 2 点后
截断点从 8MB 前移到 25MB —— 只是把缓冲加厚了。

修复三件事：
- `send_window` 改成 `max_cwnd × 2`（clamp 到 2~16MB），让它在写爆之前就返回
  `Blocked` / 部分写入；
- 新增 `write_blocked` 标志：`write()` 返回 `Blocked` 或只写进一部分就置位，
  出站任务与 `pending` 水位一起检查，`Writable` 事件到达时清除并 `notify`；
- `pending_bytes` 语义改为「从目标 socket 读出、但还没交给 QUIC 的全部字节」，
  把还在 `action_tx` 通道里排队的那段（1024×16KB≈16MB）也算进去。
  用 `fetch_update` + `saturating_sub` 防下溢（`reset_stream` 会清零计数器）。

**4. FIN 越过未写出的数据，末尾丢约 1MB**

`ServerAction::Fin` / `ProxyAction::Fin` 处理时先 `flush_pending` 再**无条件**
`finish()`。一旦 `pending` 还有残留（正好一个背压高水位 ≈1MB），
FIN 就跑到数据前面，客户端提前看到流结束：
`transfer closed with 1014706 bytes remaining`。

修复：新增 `fin_pending` 标志，`Fin` 只登记意图，
真正 `finish()` 由 `flush_pending` 在 `pending` 清空时执行。两端都改。

**实测（国内家宽 → 新加坡 ARM 1 核，服务端 busybox httpd 作纯净源）：**

| 指标 | 修复前 | 修复后 |
|---|---|---|
| 单流 200MB 完整下载 | **0/4**（断在 6~25MB） | **4/4 全成功** |
| 单流吞吐 | — | 15.8~16.9 MB/s（127~135 Mbps） |
| 8 流并发 | 146~199 Mbps（`mtu` 会塌到 1200） | 184 Mbps，`mtu` 恒 1340 |
| `mtu` 采样 | 73 次 `1200` + 106 次 `1340` | 50/50 全 `1340` |
| 客户端 `loss_pct` | 最高 51% | **0** |
| 客户端 `pending` | 74 MB | **0** |
| 客户端 WARN/ERROR | 21 条误报 | **0** |

> 遗留：curl 超时中断后，服务端要等满 30 秒背压兜底才放弃该流
> （客户端此时没有及时发 `STOP_SENDING`）。不影响正常请求，
> 已记录为待办。

## 2026-11-12 13:54 (北京时间)

### 高速率 CPU 打满与吞吐调研：定位到系统调用 + 自造 bufferbloat（100→190 Mbps，CPU 100%→22%）

背景：speedtest.net 下行只到 100 Mbps 且新加坡服务器 CPU 打满；同机 hysteria1
能跑 300+ Mbps，怀疑是加密栈问题。

**1. 加密结论：不是瓶颈，换算法救不了**

线上是 **2 层 AEAD**：

| 层 | 算法 | 实现 |
|---|---|---|
| 外层（伪装/鉴权） | ChaCha20-Poly1305 | RustCrypto 纯软件 |
| 内层（QUIC） | TLS 1.3 → AES-128-GCM | ring，ARM 走 `aes`+`pmull` 硬件指令 |

`openssl speed` 在 Neoverse-N1 上实测：AES-128-GCM **2404/2531 MB/s**，
ChaCha20-Poly1305 **796/818 MB/s**（AES-GCM 快 3.1 倍）。
但 100 Mbps 只有 12.5 MB/s，ChaCha 也只占 **1.6% CPU**，两层合计不到 5%。
→ hy1 只跑 1 层（QUIC 自带 TLS 1.3），per-packet 开销天然比我们少一半，
但这不是我们掉到 100 Mbps 的原因。

**2. 真正的瓶颈：每包一次系统调用**

压测时采样 `/proc/<pid>/stat`：`utime=52 / stime=166` ticks —— **76% 在核态**，
15260 pps 下每包约 83µs，几乎全在 `sendto`。

改动（`src/faketcp/socket.rs`、`packet.rs`、`codec.rs`、`client.rs`、`server.rs`）：
- 发送从 `IPPROTO_RAW + IP_HDRINCL` 换成 `AF_PACKET / SOCK_DGRAM` +
  `PACKET_QDISC_BYPASS`，跳过 IP 路由、netfilter、MTU 检查、qdisc（不可用时自动回退）。
  踩坑：`SOCK_DGRAM` 只让内核补以太网头，**不做 ARP**，必须自己从
  `/proc/net/arp` 取下一跳 MAC，否则包发成全零地址被网关静默丢弃
  （表现为客户端一直等 SYN-ACK）。
- `sendmmsg` 批量发送（32 包/次）+ `PacketBatch` 复用缓冲池，稳态零分配。
- `build_packet_into` / `seal_into` 去掉每包的 3~5 次 malloc 和 `pseudo` 临时 Vec。
- `poll_transmit(now, 32, buf)` 而非传 1：一次调用封好整批等长数据报
  （按 `segment_size` 切开逐包加外层记录），事件循环不再按包数空转。
- nonce 改递增计数器，不再每包 `rand::thread_rng()`。

**3. 背压设计错误（自造 bufferbloat）**

服务端 `pending` 一度堆到 **214MB**，随后 cwnd 从 8MB 崩到 1.2MB，吞吐掉回 81 Mbps：
- 水位取 `max_cwnd * 2` = 每流 16MB（12 流 192MB）→ 改成 `max_cwnd/4` 封顶 1MB。
- 等待用 `sleep(5ms)` 轮询 + 每次只读 16KB → 拥塞时吞吐死锁在 3MB/s，
  单流实测掉到 20 Mbps → 改成 `Notify` 事件驱动（`flush_pending` 归还字节即唤醒）。
- 溢出阈值低于「一轮动作批量能推进的量」（64×16KB=1MB）会误杀正常流 → 阈值改 8 倍，
  动作批量 256→64。
- `net.max_cwnd` 语义修正：之前只当初始值（丢包<5% 会 1.2 倍放大到 8MB），
  现在是真的硬上限。

**实测（国内家宽 → 新加坡 ARM 1 核，服务端 busybox httpd 作纯净源）：**

| 指标 | 优化前 | 优化后 |
|---|---|---|
| 8 流下行 | 100 Mbps（CPU 打满） | **174~196 Mbps** |
| 服务端 CPU | **100%** | **22%** |
| 客户端 CPU | — | 28% |
| `pending` 峰值 | 214 MB | ~18 MB |
| 单流长跑 | 125 Mbps | 87 Mbps（cwnd 只到 97KB，BBR 爬升偏慢，待优化） |

两端 CPU 都没饱和，瓶颈已经回到链路上（iperf3 UDP 同链路 274 Mbps / 4.8% 丢包）。
遗留项：单流 BBR 爬升偏慢、`stream_receive_window` 与单流吞吐的关系需要单独调。

## 2026-11-12 12:06 (北京时间)

### 服务端切到新加坡 ARM 千兆机（203.0.113.10）+ 全量重新部署
- 背景：客户端按新的 `deploy/client-cn.yaml` 指向 `203.0.113.10:8443` 后，
  日志一直停在 `已发送 SYN，等待 SYN-ACK`，30 秒内没有 `三次握手完成`。
- 排查：
  - 新机 ICMP 74ms 可达，8443 内核真网站 `HTTP 200`，`ip route get 8.8.8.8`
    显示源地址是内网 `10.0.0.10`（Oracle NAT），`faketcp.local_ip` 已正确写公网 IP。
  - 新机 raw 表规则正常（`u32 "0x4&0xff00ffff=0xf1004000"`），
    `server.log` 能看到 `收到 raw 包 client=... payload=125`，但同期
    `conns=0` —— 包收到了却没建连。
  - 对比源码 md5：`/opt/flowtls-src` 有 9 个文件与本地不一致
    （`client.rs`、`config.rs`、`faketcp/packet.rs`、`quic/capped.rs`、
    `server.rs` 等），二进制是 01:23 编的旧版本。**根因就是服务端代码没同步**。
- 部署（全部在服务器上原生 aarch64 编译）：
  - `tar | ssh` 推送 `src`、`Cargo.toml`、`Cargo.lock`、`web`（远端无 rsync）。
  - `cargo build --release` 1m02s，12 个 `never used` 警告，无 error。
  - 旧二进制备份为 `flowtls.bak.HHMM`，重启后 `LISTEN 0.0.0.0:8443`。
  - 本地客户端同步用最新源码重编 musl 静态版。
- 实测（国内家庭宽带 → 新加坡，SOCKS5 admin:abcd1234）：
  - `三次握手完成` → `QUIC 连接已建立` 用时约 0.2s，无重传。
  - `http://gstatic/204` 0.10s、`https://gstatic/204` 0.45s、`api.ipify` 200。
  - 出口 IP 确认 `203.0.113.10`。
  - 下载 20MB ×3：**7.6 / 7.9 MB/s**（约 61~63 Mbps），`cwnd` 爬满 8MB，
    `loss_pct=0`；服务端侧 `lost=3886`（0.6%），`rtt_ms=94`。
  - `rtt_ms` 由切机前的 333ms 降到 **92~95ms**。

## 2026-11-12 11:01 (北京时间)

### 修复客户端发送侧无背压（pending 峰值 125MB → 13MB）+ 日志可观测性
- 排查 8 小时长跑日志（北京时间 02:55~10:55，累计下行 2.6GB / 上行 1.3GB）：
  - 零断线、零重连、零 ERROR；RSS 客户端 11MB / 服务端 9MB，无内存泄漏。
  - 但客户端 `pending` 峰值 **125MB**、服务端 80MB，都出现在测速并发时。
- 根因：客户端 `ProxyAction` 用无界 mpsc，`pending` 是无上限 Vec，
  `pipe_stream` 读本地 socket 多快就往里塞多快，QUIC 写不下去时全部堆在内存。
  服务端早有 `pending_high_water` + 暂停读目标 socket 的背压，客户端一直缺这一层。
- 改动（`src/client.rs`、`src/proxy/http.rs`）：
  - `ProxyAction` 通道改 `mpsc::channel(1024)`（1024 × 16KB ≈ 16MB 上限）。
  - `ProxyClient::send` / `fin` 改 `async`，内部 `tx.send().await`；`open` 同样 await。
  - `pipe_stream` 的读取任务在 `send().await` 挂住 → 停止读本地 socket →
    对端 TCP 窗口收缩 → 浏览器/测速端自然降速，形成端到端背压。
  - `http.rs` 两处 `client.send(...)` 补 `.await`。
- 日志（`src/main.rs`、`src/client.rs`）：
  - `tracing` 关闭 ANSI 颜色码。之前字段被 `\033[3m..\033[0m` 包裹，
    `grep 'rtt_ms='` 一条都匹配不到，排查时只能肉眼翻几十 MB 日志。
  - `收到 QUIC 数据` 由 `info` 降为 `trace`：8 小时 44 万条、62MB，
    格式化 + 写 stdout 的开销在高速传输时不可忽略。
- 实测（香港 100M，部署后）：
  - 20MB 上传：`pending` 峰值 **13.6MB**（修复前 125MB），13MB 卡在 16MB 上限内，无 WARN。
  - 10MB 下载 ×2：3.05 / 3.80 MB/s；服务端 `pending` 峰值 2.2MB 后回落。
  - 客户端日志 **61 行 / 6.7KB**（修复前 62MB），`grep 'rtt_ms='` 正常命中。
  - 代理可用性：Google 204 / 0.44s。

## 2026-11-12 03:10 (北京时间)

### 文档全面校正（AGENTS / PROJECT_PLAN / DESIGN / DEPLOY_CREDENTIALS）
- 用户反馈部分 md 描述已过时。逐份核对当前代码后修正：
  - `AGENTS.md`：架构图里的「零等待」改为标准三次握手；补充 wscale=12 识别、背压、
    `capped.rs`、HTTPS 默认开启；更新吞吐数据（3.6MB/s、79/64 Mbps）与已知限制
    （必须直连公网 IP、443 不可用、quinn MAX_CHUNKS 约束）。
  - `PROJECT_PLAN.md`：状态更新到 v0.2.0；已完成项补齐标准握手、自适应窗口、自动重连、
    背压、wscale 识别、读取失败 stop、流表清理、HTTPS 默认；删除重复的旧章节。
  - `docs/DESIGN.md`：重写。包格式（MTU 1340）、伪包识别（wscale=12）、
    标准三次握手时序、iptables 新规则、流控与背压、读取失败处理、断线自愈、
    传输参数（4MB/16MB）全部按当前实现重写。
  - `DEPLOY_CREDENTIALS.md`：修正客户端实际指向（香港 100M）、HTTPS 默认入口、
    当前 source_port 44311、INPUT/OUTPUT 两条规则；服务端启动命令改为 setsid + stdbuf。
- 修正历史记录中的错误表述：香港是 100M 上下行，千兆机器是新加坡 ARM（但云 NAT 不可用）。

## 2026-11-12 03:00 (北京时间)

### HTTPS 入口默认开启，证书可自签或自定义
- 需求：SOCKS5 / HTTP / HTTPS 三个入口，HTTPS 默认就要开；证书默认自签，也允许指定。
- 改动：
  - `InboundFile` 新增可选 `cert` / `key`（PEM 路径）。
  - `proxy/http.rs::run_tls` 支持两种模式：配置了 cert/key 就加载用户的证书，
    否则运行时用 rcgen 生成自签证书（启动日志会标明用的是哪种）。
  - HTTPS 入口默认启动：未配置 `https` 时监听 `127.0.0.1:8443`（仅本机，安全），
    用户名密码沿用 `socks5` 配置；需要局域网访问或换证书时在配置里显式写 `https`。
  - CLI `--https` 只覆盖监听地址时，会保留配置文件里已有的 cert/key。
- 实测：
  - 启动日志：`HTTPS 入口已启动 addr=127.0.0.1:8443` + `HTTPS 入口使用自签证书`
  - 带鉴权：`curl -x https://admin:***@127.0.0.1:8443 --proxy-insecure` → **204 / 0.62s**
  - 不带鉴权：正确返回 **407 Proxy Authentication Required**
- 文档：`README.md` 与 `deploy.example/client.yaml` 补充三种入口用法。

## 2026-11-12 02:55 (北京时间)

### 完善 README 并推送仓库
- 重写 `README.md`：项目定位、架构图、7 项核心优势、快速开始、配置说明、实测数据、已知限制、项目结构。
- 新增 `.gitignore`：排除 `target/`、`ssl/`（证书私钥）、`deploy/`、`test/`、`DEPLOY_CREDENTIALS.md`、IDE 缓存与日志。
- 新增 `deploy.example/`：脱敏的服务端/客户端示例配置，README 可直接引用。
- 安全处理：将 `CHANGELOG` / `DEVTIPS` / `AGENTS` / `PROJECT_PLAN` / `docs/DESIGN` 中的
  服务器 IP、客户端出口 IP、内网地址全部替换为描述性占位（如“香港服务器”“客户端出口 IP”）；
  真实密码与证书仅保留在本地 `deploy/` 与 `ssl/`，不入库。
- 已推送到 `origin/main`（commit `3418ab9`）。

## 2026-11-12 02:48 (北京时间)

### 流表增加 5 分钟空闲清理（解决测速后流数残留）
- 现象：测速结束后客户端 `streams` 停在 44~52 不回落，`RSS` 从 28MB 涨到 117MB。
- 分析：
  - 流表只按「双向都结束」清理，而部分流双方都没发 FIN，会永久残留。
  - RSS 高主要是测速时 40~50 条并发流各自的接收缓冲，属于浏览器渲染慢导致的正常缓冲。
- 改动：
  - `StreamState` / `ServerStream` 新增 `last_active` 时间戳，读写活跃时更新。
  - 流表 `retain` 增加 5 分钟空闲超时：既未双向结束、又长时间无数据的僵尸流强制清理。
  - `to_local` 保持无界：改成有界会背压回 QUIC，但浏览器渲染慢时会直接中断正在加载的流，
    取舍不划算；RSS 在浏览结束、缓冲消费完后会自然回落。
- 部署后：google 204 / 0.44s，`streams=6 pending=0 rx_queue=0`。

## 2026-11-12 02:42 (北京时间)

### 复查测试日志：修复 stop 后重复触发与 pending 残留
- 日志检查发现：
  - 客户端同一毫秒内对 StreamId(544) 连续 9 次 `recv.read 失败`；服务端同样（`接收流已卡死` 重复 2~3 次）。
  - 客户端 `pending` 仍在 14.5MB → 3.9MB 之间波动。
- 根因：`recv_stream(id).stop(0)` 之后，quinn 仍会继续为该流投递 `Readable` 事件，
  每次回调都重新 `read` → 失败 → 再 `stop`，形成空转：浪费 CPU、刷日志，窗口释放不彻底。
- 修复：`StreamState` / `ServerStream` 新增 `stopped` 标志，读取失败并 stop 后置位，
  `read_stream` 开头直接忽略已停止的流，不再重复尝试。
- 部署后：google 204 / 0.44s，`pending=0 rx_queue=0`，日志无重复告警。
- 其余指标正常：自适应窗口在两端均按预期工作（上行 8MB、下行 1.5~5MB），无断连。

## 2026-11-12 02:36 (北京时间)

### 修复 recv.read 失败导致流控窗口泄漏（pending 20MB）
- 用户实测：FAST.com 下载 75 / 上传 65 Mbps，未崩溃；后台却发现客户端 `pending=20.3MB`。
- 定位：两端日志都有 `recv.read 失败，本轮回调跳过`。quinn 的 `Chunks` 会锁住流的
  组装器，一旦某次 `finalize` 未正常完成，该流的 `read(true)` 就会永久返回
  `IllegalOrderedRead`；此时静默跳过意味着数据不再被读、`MAX_STREAM_DATA` 永不发送，
  20MB 未确认数据就是这样堆出来的。
- 修复（两端）：读取失败时不再静默跳过，而是标记该流 `remote_finished` 并
  `recv_stream(id).stop(0)`，主动释放流控额度；该请求由上层重试，不再拖累整条连接。
  同时解决借用检查：`match recv.read(..) { .. };` 加尾分号让临时值提前析构。
- 部署后验证：google 204 / 0.44s，客户端 `pending=0 rx_queue=0 win_cap=8388608`。
- 当前自适应表现：客户端上行不丢（`loss_pct=0`）→ 窗口探到 8MB；
  服务端下行丢包 23~44% → 窗口收敛到 1.5MB 下限，不再触发空洞断连。

## 2026-11-12 02:28 (北京时间)

### 放宽自适应收敛力度（上轮实测上下行都有损失）
- 现象：上次测速不崩了，但下载 61.18 / 上传 22.59 Mbps（之前 76.52 / 75.94）。
- 分析：
  - 下载：服务端 `loss_pct` 在 13~26% 波动，自适应从 15% 阈值就持续 ×0.85，
    窗口被压到 2.1MB；同时 BBR 频繁进入 ProbeRTT（cwnd 瞬时掉到 12KB）。
  - 上传：客户端 `cwnd` 顶在 8MB、`loss_pct=0`（上行几乎不丢），
    瓶颈不在客户端发送侧，更可能是链路瞬时丢包或 speedtest 实测波动。
- 调整（两端同步）：
  - 收敛阈值 15% → **20%**，恢复阈值 3% → **5%**
  - 步长 0.85/1.15 → **0.90/1.20**（收敛更温和、恢复更快）
  - 窗口下限 1MB → **1.5MB**，安全系数 0.6 → **0.7**
  - 崩了仍有外层自动重连兜底（5s 退避）
- 验证：重启后 google 204 / 0.44s，客户端 `win_cap=8388608`（低丢包已探到 8MB）。
- 待用户再测确认上传是否恢复。

## 2026-11-12 02:24 (北京时间)

### 自适应窗口 + 断线自动恢复（零配置）
- 背景：每次服务器带宽/丢包不同，固定窗口要么跑不动要么崩；且崩溃后需要手动重启客户端。
  用户明确要求**不增加配置复杂度**，要全自动。
- 实现：
  1. **自适应窗口**：`CappedBbr.max_window` 改为 `Arc<AtomicU64>`，运行中可改。
     两端每 2 秒采样丢包率：>15% → 窗口 ×0.85，<3% → ×1.15。
     并用 quinn 硬限制反算安全上限：`safe = 1024 × 1308 / 丢包率 × 0.6`，
     再 clamp 到 1MB~8MB。低丢包时可探到 8MB，高丢包时自动降到 1~2MB。
  2. **断线自动恢复**：`run()` 拆为外层重连循环 + `run_session()` 单次会话；
     `drain_events` 返回断开标志；退避 5s → 10s → 20s → 40s → 60s 封顶。
     本地代理入口（1080/8080）只启动一次，通过 `ProxyClient` 的 `Mutex<Option<Sender>>` 重绑通道。
  3. **实时监测**：统计日志新增 `loss_pct`（本周期丢包率）和 `win_cap`（当前窗口上限），
     直接观察自适应收敛过程。
- 实测：重启服务端后，客户端 `TimedOut` → 退避 5s → 重新 SYN/握手，**5.3 秒全自动恢复**，
  google 204 / 0.53s。服务端日志显示 `loss_pct=0 win_cap=8388608`，低丢包时窗口已探到 8MB。
- 当前配置：stream 4MB / conn 16MB / send 16MB，`net.max_cwnd` 仅作为自适应初始值（4MB）。
  用户仍不需要填带宽，旧配置文件保持兼容。

## 2026-11-12 02:14 (北京时间)

### 定位「测速后必崩」：quinn MAX_CHUNKS=1024 硬限制，窗口降到 4MB
- 现象：每次 speedtest 跑到上下 70Mbps 后连接必断，客户端日志：
  `ConnectionClosed(INTERNAL_ERROR, reason=b"too many gaps in stream buffer")`。
- 根因：quinn-proto 的接收组装器（`connection/assembler.rs`）有硬编常量
  `MAX_CHUNKS = 1024`，即单流最多容忍 1024 个乱序空洞，**无法通过配置调整**。
  公式：`窗口 ÷ 包大小 × 丢包率 < 1024`。
  - 8MB 窗口 ≈ 6400 个在途包，丢包 30~50% → 1900~3200 个空洞，必超限
  - 4MB 窗口 ≈ 3200 个在途包，丢包 30% → 约 960 个空洞，安全
- 改动：
  - `stream_receive_window` 8MB → **4MB**，`receive_window` / `send_window` 32MB → **16MB**
  - `max_cwnd` 8MB → **4MB**（减少乱序，实测每降一档丢包都明显下降）
  - 保留 `ServerAction` 2048 / `to_tcp` 4096（用户观察正确，这两项无副作用）
- 容量核算：本链路 BDP = 70Mbps × 141ms ≈ 1.23MB，4MB 窗口是它的 3 倍，跑满 70Mbps 足够。
- 验证：重启后 google 204 / 0.47s，客户端 pending=0、rx_queue=0。
- 已告知用户自行测速验证；若仍触发则继续降到 3MB / 2.5MB。

## 2026-11-12 02:10 (北京时间)

### 参数上调至千兆以上；实测上下行各 70Mbps
- 按用户观察调整（`ServerAction` 256 项在 70Mbps 下只有 0.46 秒缓冲，确实偏小）：
  - `ServerAction` 256 → **2048**（约 32MB），`to_tcp` 1024 → **4096**（约 64MB）
  - QUIC 窗口：stream 8MB → **16MB**、connection 20MB → **64MB**、send 20MB → **64MB**
  - `max_cwnd` 默认 8MB → **16MB**（千兆 BDP ≈ 8.75MB 的 2 倍），背压水位改为 32MB
- 实测（香港 香港服务器，16MB 窗口）：
  - 单路下载 10MB：2.93 / **3.86** / 2.93 MB/s
  - 单路上传 10MB：3.52 / 3.75 MB/s，HTTP 200
  - 4 路并发下载：每路 1.56MB/s，合计 6.24MB/s（比 8MB 窗口的 6.86MB/s 略低）
  - **用户 speedtest：下载 69.50 Mbps / 上传 71.73 Mbps，上下行对称跑满**
- 结论：当前链路（实际约 50Mbps）上 16MB 与 8MB 速度基本持平，16MB 峰值略高、并发略低；
  保留 16MB 作为千兆默认值，小带宽机器可用 `net.max_cwnd` 覆盖。
- 遗留：服务端日志存在块缓冲，`>> server.log` 时可能滞后几分钟，排查时以客户端日志和抓包为准。

## 2026-11-12 01:58 (北京时间)

### 改为标准三次握手 + 用 TCP wscale 识别伪包，实测下载 70Mbps
- 触发原因：客户端换到江苏移动新网关（客户端出口 IP）后，FakeTCP 完全连不上。
  定位结论：该网关对 TCP 做严格状态检查——**只放行 SYN，SYN-ACK 之前的数据包全部丢弃**。
  旧网关（客户端旧出口 IP）允许「SYN + 数据同批发」，所以之前能跑 3MB/s。
- 另一个关键发现：**客户端 NAT 会把 IP ID 改写成 0x0000**，
  服务端原先靠 `ip_id == magic` 识别伪标志、靠 `u32` 规则阻止内核响应，在真实链路上完全失效。
- 改动：
  1. **标准三次握手**：客户端启动只发 SYN，收到 SYN-ACK 后才回 ACK、发伪 ClientHello 并放行 QUIC 数据；
     服务端收到 wscale=12 的 SYN 立即回 SYN-ACK（记录 ISN），`NewConnection` 时复用同一 ISN，不重复发。
     握手未完成时客户端不调 `drain_transmits`，避免产生任何握手前数据包。
  2. **识别特征从 IP ID 改成 TCP 窗口缩放因子（wscale=12）**：
     `parse_frame` 解析 TCP 选项；服务端 iptables 规则改为 `u32 "46&0xFFFFFFFF=0x03030C01"`；
     客户端 INPUT 规则改为按 `--sport 8443 --dport 44311` 五元组匹配。
  3. `to_tcp` 出站通道 128 → **1024**：7MB/s 上传时 128 项（2MB）几毫秒就满，会把正常流误杀。
- 验证（香港 香港服务器，千兆窗口 8MB）：
  - 服务端日志：`标准握手：已回 SYN-ACK` → `新的 QUIC 连接`，链路建立正常
  - 单路下载 10MB：2.97 / 3.02 / **3.60MB/s**（历史最好）
  - 单路上传 10MB：3.67 / 3.89MB/s，HTTP 200
  - 4 路并发下载：每路 1.71MB/s，合计 **6.86MB/s（55Mbps）**，全部完整
  - 用户 speedtest 实测：**下载 70Mbps**
- 延迟影响：握手只发生一次（客户端启动建立那条 QUIC 长连接时），
  所有 SOCKS5/HTTP/HTTPS 请求都在这条连接上开新流，不再握手；实测首字节仍为 0.43s。

## 2026-11-12 01:36 (北京时间)

### 香港服务器同步千兆配置；ARM 机器因云 NAT 不可用
- 香港 香港服务器 已更新到最新二进制并按千兆配置运行：
  - `deploy/server-hk.yaml` 删除 `max_cwnd`，使用默认 8MB（对齐 hysteria2）；
  - 包含 `pending_bytes` 背压、`join!` 双向搬运、建连清理旧连接、`Finished` 语义修正。
- 客户端 `deploy/client-cn.yaml` 同步改为 `max_cwnd: 8388608`。
- ARM 机器 新加坡 ARM 服务器 结论：**不可用**。该机器是内网 服务端内网地址 + 云 NAT，NAT 对 TCP 做状态检查，
  FakeTCP 的裸 SYN 和不等握手的数据包全部被丢（服务端抓不到任何 SYN，真实 TCP 正常）。
  已在 DEVTIPS 20 记录。另新增 `faketcp.local_ip` 配置项，支持 NAT 机器指定公网源 IP（但本例即便指定也过不了 NAT）。
- 副作用：对 ARM 的大量重传后，客户端出口出现临时封禁 —— 真实 TCP 正常，伪造包全丢。
  已在 DEVTIPS 21 记录，需要等封禁过期或更换出口 IP。已挂每 3 分钟自动探测 `/tmp/ban-check.log`。

## 2026-11-12 01:05 (北京时间)

### 按 hysteria2/quic-go 的阻塞写模型重做背压，修复下载中断与测速崩溃
- 现象：下载 10MB 只能传 49~500KB 就报 `transfer closed`；speedtest 多线并发必崩；服务端 `pending` 一度到 58MB。
- 根因（全部是实现问题，与 quinn-proto 无关）：
  1. `outbound` / `pipe_stream` 用 `tokio::select!`：任一方向结束就把另一方向 drop，客户端半关闭后目标数据没读完就发 FIN。hysteria2 用两个独立 `io.Copy`，任一方真正 EOF 才结束。
  2. `ServerAction` 是无界队列，`handle_action` 把数据塞进 `pending` 后立即返回，出站任务完全感知不到下游堵塞，目标数据单向堆积。quic-go 靠**阻塞式 `Stream.Write`** 天然背压，quinn-proto 的同步 `write()` 没有。
  3. 客户端重建连接后服务端不清理旧连接，同一五元组下 `conns=2`，旧连接带着 56 条流持续重传，和新连接抢 seq/ack。
  4. `StreamEvent::Finished` 被误当成「对端接收结束」，实际是「本地发送方向已被 ACK」，导致还在下载的流被误删并 stop。
- 修复：
  - `select!` → `join!`（服务端 outbound、客户端 pipe_stream）。
  - 新增每流 `pending_bytes` 原子计数 + 高水位轮询：`pending` 超过高水位就暂停读目标 socket，目标 TCP 窗口收缩，形成端到端背压；30 秒无缓解则放弃该流。
  - `ServerAction` 改有界 256 + `send().await`；建新连接时清理同客户端旧连接；修正 Finished/Stopped 语义。
  - 窗口恢复 hysteria2 千兆默认（stream 8MB / conn 20MB / send 20MB）；新增配置项 `net.max_cwnd`（默认 8MB，千兆直接可用），背压高水位 = 2×max_cwnd。
- 验证（当前 30Mbps 跨境链路，`max_cwnd: 1048576`）：
  - 单路下载 10MB ×3 全部完整：3.0MB/s / 24Mbps（之前峰值 2.57MB/s）。
  - 4 路并发下载各 10MB 全部完整：每路 940KB/s，合计 3.76MB/s。
  - 单路上传 10MB：3.58MB/s / 28.6Mbps，HTTP 200。
  - 服务端 `pending=0`、`rx_queue=0`、RSS 5~6MB，背压生效。
- 待用户实测：speedtest 多线并发上传/下载是否还会崩。监控：本地 `/tmp/mon-local.log`、服务端 `/tmp/mon-server.log`（每 2 秒）。

## 2026-11-12 00:42 (北京时间)

### 修复测速上传导致整条连接卡死（事件循环吞吐 + 有界队列）
- 现象：用户用 speedtest.net 测速，上传显示 0、下载 30M，随后代理完全不可用；两端 cwnd 顶满（客户端 949KB / 服务端 1MB），服务端发包降到 4 包/秒。
- 根因（与 QUIC 内核无关）：
  - `src/server.rs` / `src/client.rs` 主循环原来每轮 `recv()` 只处理 **1 个包**，收包 channel 还是 `unbounded`。speedtest 上传时包速率从几百/秒涨到几千/秒，队列迅速积压，QUIC ACK 延迟到秒级，客户端 PTO、上传归零，随后整条连接卡死。
  - 服务端流表从不清理，高并发（直播/测速）后每条流的 `pending` / `target_buf` 一直累积，RSS 曾到 77MB。
- 修复：
  - 两端收包 channel 改为**有界 8192**（`tokio::sync::mpsc::channel` + `blocking_send`）：突发时积压有上限，持续过载时收包线程阻塞，由内核 socket 缓冲兜底丢包，QUIC 重传，内存不再无限涨。
  - 两端主循环改为**批量处理**：每轮把队列里已到达的包一次消化，上限 256 个（`pkt_rx` 和 `action_rx` 都改）。
  - 服务端新增流表清理：`local_finished && remote_finished` 的流立即释放。
  - cwnd 上限从 1MB 降到 **512KB**（71ms RTT 下约 57Mbps，给 100M 端口留重传余量）。
- 验证：连接恢复后上传 10MB **4.6MB/s（37Mbps）/ 2.27s / HTTP 200**，证明「上传为 0」确实是崩溃症状而非链路问题；下载 1.47MB/s；服务端 RSS 6.3MB。
- 已知待调：512KB 窗口下服务端 RTT 从 68ms 抬到 200ms+（排队），说明实际链路能力约 30Mbps，窗口仍偏大；可以往下试 256KB，或加自动重连后逐步回调。
- 再次确认：本项目从未修改 quinn-proto 源码，Cargo.toml 用 crates.io 0.11.19，无 vendor/path 覆盖；`src/quic/capped.rs` 只是实现公开 `Controller` trait 的包装器。

## 2026-11-12 00:33 (北京时间)

### 修复「突然连不上」：BBR 窗口失控 + 窗口硬上限
- 现象：两端进程都在、QUIC 连接也活着（服务端持续回 ACK），但所有新请求无响应，10 秒超时。
- 定位过程与证据：
  - 客户端 lost=5，服务端 lost=202809/385779（52.6%），cwnd 卡在 17855959（17.8MB）。
  - 服务端 sent 只有 2~3 包/秒，只是 PTO 单包重传；服务端出站正常（google 204 / 131ms）。
  - 服务端 tcpdump 确认收到请求后会去连目标（1.1.1.1:53/443、8.8.8.8:443 均发出 SYN 并收到 SYN-ACK），但回程数据发不出去。
  - 结论：原生 BBR 在跨境高丢包链路上把 ACK 聚合误算成高带宽，cwnd 涨到 17.8MB（68ms RTT 下约 2Gbps 的 BDP），远超 100M 端口，自己把下行链路打爆。
- 修复：新增 `src/quic/capped.rs`，用 `CappedBbr` 包装 quinn-proto 原生 BBR，只把 `window()` 截断到上限，其余逻辑全部委托。
  - quinn 的 pacing 速率由 `window / RTT * 1.25` 推导，所以钳住窗口就同时限制了突发和持续发送速率，**没有修改 quinn 源码**。
  - 默认上限 1MB（68ms RTT 下约 117Mbps，覆盖 100M 端口），可用环境变量 `FLOWTLS_MAX_CWND`（字节）现场覆盖，不用重新编译。
- 验证：重启两端后 google 204 / 0.52s，10MB 下载 2.12MB/s；服务端 cwnd 192KB，不再无限膨胀。
- 运维注意：服务端日志用 `>> server.log` 重定向时是块缓冲，可能出现「日志停更但服务正常」，排查时以客户端日志和抓包为准。

## 2026-11-12 00:45 (北京时间)

### 443 端口测试与回退
- 按要求停掉 openresty（Docker 容器 1Panel-openresty-CIc2），flowtls 接管 443。
- 结果：客户端到 443 的伪造包全部发不出去。用独立 Python raw socket 测试确认：带 TCP 选项的 SYN（data_offset=8）在 443 目标上被客户端出口设备丢弃，8443 目标正常。
- 结论：443 是运营商/出口设备重点监控端口，对伪造 TCP 的检查比 8443 严格，TCP 伪装在 443 上反而不可用。这是纯 UDP 的 hysteria 没有的限制。
- 已回退：服务端 listen 8443、客户端 server 8443、旧 443 规则清理；openresty 容器已重启，443 网站恢复。
- 当前配置：quinn 原生 BBR，stream 8MB / connection 20MB（hysteria2 默认），WS shift 12，ack 单调，IP ID 0xF1xx 递增。实测 10MB 1.94MB/s，冒烟 204/0.5s。

## 2026-11-12 00:05 (北京时间)

### 恢复原生 BBR，按 hysteria2 参数调优
- 用户实测固定窗口并未更流畅，以实测为准删除 `src/quic/steady.rs`，恢复 quinn-proto 原生 BBR，不改内核源码。
- 参照 hysteria2 官方默认（v2.hysteria.network Full-Server-Config）：
  - `initStreamReceiveWindow` / `maxStreamReceiveWindow` = 8MB
  - `initConnReceiveWindow` / `maxConnReceiveWindow` = 20MB
  - `congestion.type = bbr`
  - MTU 探测开启（我们的 initial_mtu 取实测安全的 1340）
- FakeTLS 层继续修真实性：ack 字段只增不减（乱序时回退会被中间设备当非法包）；IP ID 从固定 0xF107 改为 0xF100-0xF1FF 递增，iptables 规则同步改为 `4&0xFF00FFFF=0xF1xx4000` 匹配。
- 实测 10MB 下载 2.57MB/s，为目前最好；重传率仍约 52%，但 WS/ack/IP ID 三个可疑点全部排除，确认是跨境链路对 8443 大流量的客观丢包。
- 发现服务端 443 被 openresty 占用，若要验证 443 的 QoS 需与 openresty 共享端口。

## 2026-11-11 23:55 (北京时间)

### 按实测恢复固定窗口控制器
- 用户实测：固定窗口版本看直播比原生 BBR 更流畅，以实测为准恢复。
- 窗口默认 1MB，可用环境变量 `FLOWTLS_CWND` 调整（单位字节，不用改代码）。
- 保留 FakeTLS 层的 WS 窗口缩放修复，两者叠加：单流 10MB 2.34MB/s，4 路并发总 3MB/s，重传率 23%，cwnd 稳定在 1MB 不漂移。
- 说明：固定窗口是通过 quinn-proto 公开的 `ControllerFactory` 接口替换策略，没有修改 quinn-proto 源码。

## 2026-11-11 23:50 (北京时间)

### 根因确认：FakeTLS 的 TCP 窗口缩放缺失，恢复 quinn 原生 BBR
- 对比实验：同一链路内核 TCP+TLS 下载 100MB 只有 265KB/s（30 秒超时只完成 8.7MB），FakeTLS 10MB 下载 2.2MB/s。FakeTLS 比内核 TCP 快约 8 倍，说明 QUIC/BBR 的重传能力正常，瓶颈不在 QUIC 源码。
- 真正的 FakeTLS 层 bug：SYN/SYN-ACK 没有带 TCP 窗口缩放（WS）选项，窗口字段固定 65535，而在途数据可达几百 KB，中间设备按 64KB 窗口校验后丢弃超窗包。
- 修复：SYN/SYN-ACK 携带 MSS 1460 + SACK permitted + WS shift 12（窗口 256MB），外观也更接近真实握手。
- 按要求删除自定义固定窗口控制器 src/quic/steady.rs，恢复 quinn-proto 原生 `congestion::BbrConfig`，未修改 quinn-proto 任何源码。
- 保留的 FakeTLS 层修复：WS 选项、IP ID 魔数分流、单轮发送上限 64 包、客户端 INPUT 规则、ACK 5ms。
- 网站新增静态文件支持（用于带宽对比测试），测试文件已清理。

## 2026-11-11 23:40 (北京时间)

### Twitch 直播卡顿二次优化
- 定位：Twitch 网页会同时开 40+ 条连接，全部复用一个 QUIC 连接。BBR 把 cwnd 撑到 15MB（BDP 的 5 倍），突发打满链路后重传率 50%，cwnd 在 94KB~15MB 间剧烈波动，视频分片下载时快时慢。
- 新增 `src/quic/steady.rs`：固定窗口控制器，丢包不减窗，只有持续拥塞才收缩 10%。
- 窗口选型实测：768KB 丢包 18%/单流 2.06MB/s；1MB 丢包 24%/单流 1.89MB/s；3MB 丢包 69%/单流 1.14MB/s。取 1MB。
- QUIC 载荷 MTU 从 1200 提到 1340（路径 MTU 实测 >= 1428），包数少 12%。
- tokio worker 从 1 提到 4，缓解 1 核服务器上 40+ 出站流的调度饥饿。
- 复测：10MB 1.89MB/s，4 路并发每路 835KB/s，cwnd 稳定在 1MB，网站探测 200。

## 2026-11-11 23:30 (北京时间)

### 直播卡顿排查与优化
- 现象：看直播偶尔卡顿重载。双端日志显示 QUIC 连接全程未断（只有一次建立记录），无 OOM，服务端 CPU 5%、内存 12MB。
- 定位：ICMP 0% 丢包、RTT 79ms；但服务端 QUIC lost 比例约 55%，cwnd 在 134KB~4.2MB 间剧烈波动，属于跨境链路对突发流量的丢包 + PTO 误判。
- 优化 1：客户端新增 INPUT 规则，直接 DROP 服务端魔数包，消除内核对每个包回 RST（此前累计 70 万个出向丢弃）。
- 优化 2：通过 ACK Frequency 扩展把对端 ACK 延迟从默认 25ms 降到 5ms，降低 RTT 和 PTO 误判。
- 优化 3：`drain_transmits` 每轮最多发 64 个包，避免一次排空上千包时入向 ACK 积压。
- 优化 4：客户端 `net.mode: auto` 自动安装上述两条规则，重启不再丢失。
- 复测：10MB 下载 1.0MB/s，Google 204/0.55s，连接稳定。

## 2026-11-11 23:10 (北京时间)

### 新增
- 完成 FlowTLS v0.1.0：FakeTCP（raw socket 手工 IP/TCP 头）+ quinn-proto QUIC 内核。
- 伪 TLS 记录外观：`17 03 03` + 12B nonce + ChaCha20-Poly1305(QUIC 数据报)。
- 外层 AEAD 由密码 HKDF 派生，解密成功即鉴权，失败静默丢弃。
- 裸 SYN + 伪 ClientHello + 首个 QUIC 加密包同批发出，不等待 SYN-ACK。
- 象征性三次握手：SYN-ACK seq 与后续数据 seq 连续，客户端回 ACK，保证 NAT/conntrack 进入 ESTABLISHED。
- 同端口内核 TCP 真证书网站（rustls + HTTP/1.1 + 内置 Lumen Edge 页面）。
- SOCKS5（RFC1928/1929）、HTTP（CONNECT + 普通请求 + Basic）、HTTPS 本地入口。
- iptables 规则自动检测/安装，`net.mode: auto|none` 可关。
- QUIC 使用 BBR 拥塞控制，10MB 下载实测 1.6MB/s。

### 修复
- `poll_transmit` 输出缓冲区未 clear 导致无限增长、CPU 100% 空转。
- raw 层对所有 SYN 回 SYN-ACK，与内核真 SYN-ACK 冲突，导致真网站 TLS 握手失败；改为只处理带 IP ID 魔数的 SYN。
- iptables u32 表达式取错位（`4&0xFFFF` 取到 Flags/Frag），规则从未命中；改为 `4&0xFFFF0000`。
- raw 表 conntrack INVALID 规则误伤正常 SYN，删除该规则，只用 IP ID 魔数匹配。
- 服务端用收包目标 IP 作为回包源 IP，支持多网卡/回环。
- HTTP Basic 认证对 Base64 值误做小写化，导致 407；改为只对头名大小写不敏感。
- `pipe_stream` 改为泛型，兼容 tokio-rustls 的 TLS 流。

### 测试
- 本机：SOCKS5 / HTTP / HTTPS 入口全部 200。
- 香港 香港服务器:8443 → 国内 客户端内网地址：
  - 官网探测 200（10174 字节，Lumen Edge 页面）。
  - Google 204 / 0.55s，GitHub 200 / 525KB / 1.8s，YouTube 200 / 869KB / 2.5s。
  - 10MB 测速 1.6MB/s。
  - 错误密码被 SOCKS5 拒绝。
