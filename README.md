# FlowTLS

> 外观是 HTTPS 的 TCP 连接，内核是 QUIC。
> 面向跨境高丢包链路的 TCP 伪装代理。

**实现状态**：主分支只维护 Go 实现，形态是 **sing-box 的一个独立协议库**
（与 hysteria2 / anytls 平级），发行版为 `sing-box <上游版本>-rev.N`。
最早验证协议的 Rust 实现已冻结在 `legacy-rust` 分支，仅作参考实现与历史记录
（详见 [`docs/EVOLUTION.md`](docs/EVOLUTION.md)）。

## 它解决什么问题

| 场景 | 传统方案的问题 | FlowTLS 的做法 |
|---|---|---|
| 防火墙对 UDP/QUIC 做 QoS | hysteria2 等纯 UDP 方案被限速、被丢包 | 线上只走 **TCP + TLS 1.3**，和普通 HTTPS 无法区分 |
| 跨境链路丢包 30%~50% | 内核 TCP 拥塞控制过于保守，吞吐暴跌 | 内核换成 **QUIC**，自带丢包恢复、多流复用、低延迟 |
| 主动端口探测 | 简单端口转发会被识破 | **同端口运行真实网站**，真证书、真页面，探测者看到正常 HTTPS |
| 流量特征分析 | 固定包长、固定序列号容易被标记 | 伪 TLS 记录外观 + 递增 IP ID + 可配置窗口缩放因子 |

## 核心设计

```
┌─────────────┐                                    ┌─────────────┐
│  本地应用    │  SOCKS5 / HTTP / HTTPS             │  目标网站    │
└──────┬──────┘                                    └──────▲──────┘
       │                                                  │
┌──────▼──────────────────────────────────────────────────┴──────┐
│                          FlowTLS 客户端                        │
│  ┌──────────────────────────────────────────────────────────┐  │
│  │  QUIC 状态机（quic-go）：多流复用 / 丢包恢复 / Brutal   │  │
│  └──────────────────────────┬───────────────────────────────┘  │
│  ┌──────────────────────────▼───────────────────────────────┐  │
│  │  伪装层：HKDF 派生密钥 + AES-128-GCM                     │  │
│  │  输出 `17 03 03 len + nonce + 密文`（标准 TLS 记录）      │  │
│  └──────────────────────────┬───────────────────────────────┘  │
│  ┌──────────────────────────▼───────────────────────────────┐  │
│  │  FakeTCP：AF_PACKET 收包 + IPPROTO_RAW 手工构造 IP/TCP 头 │  │
│  │  裸 SYN → SYN-ACK → ACK → 数据（标准三次握手）            │  │
│  └──────────────────────────────────────────────────────────┘  │
└────────────────────────────────┬───────────────────────────────┘
                                 │  TCP 8443，线上只见 TLS 记录
┌────────────────────────────────▼───────────────────────────────┐
│                          FlowTLS 服务端                        │
│  FakeTCP 收包 → 伪装层验签解密 → QUIC 状态机 → 出站 TCP        │
│  同端口内核 TCP：真证书网站（防主动探测）                       │
└────────────────────────────────────────────────────────────────┘
```

### 为什么是「FakeTCP」

内核 TCP 在高丢包链路上会不断降窗，跨境 50% 丢包时吞吐几乎归零。
FlowTLS 用 raw socket 绕过内核 TCP 栈，自己构造 IP/TCP 头，把 TCP 只当作**承载 QUIC 的壳**：

- 保留 TCP + TLS 的线上外观（过防火墙、过 QoS）
- 保留 QUIC 的无状态发包、丢包恢复、多流复用（抗丢包、低延迟）
- TCP 的 seq/ack 只是一层伪装，真正的可靠传输由 QUIC 负责

### 为什么握手要「标准三次握手」

早期版本把 SYN、伪 ClientHello、QUIC Initial 同批发出（零等待）。
在宽松网络上这能省一个 RTT，但在**严格 NAT**（如部分移动网络）上会被状态防火墙判定为非法包直接丢弃。

现在改为标准握手：

```
客户端                      服务端
  │── SYN ─────────────────▶│
  │◀────────── SYN-ACK ─────│
  │── ACK + ClientHello ───▶│
  │── QUIC Initial ────────▶│
  │◀────────── 数据 ────────▶│
```

代价只有建连时的 1 个 RTT，之后所有请求都在这条 QUIC 长连接上开新流，**不再握手**。

## 优势

### 1. 线上不可区分

抓包只能看到：

```
TCP 192.0.2.10:44311 → 198.51.100.4:8443  [PSH, ACK]
17 03 03 04 cc 86 23 83 0a de 75 ...   ← 标准 TLS 1.3 ApplicationData
```

没有 UDP、没有 QUIC 明文特征，DPI 看到的是一段普通 HTTPS 会话。

### 2. 抗丢包

底层不可靠，可靠性和重传全部由 QUIC 承担。拥塞控制用 hysteria2 同款 Brutal：按配置带宽发送，丢包时按送达率补发，窗口不会因为丢包被砍到几个包。

### 3. 低延迟

- 建连一次，之后全部多路复用
- ACK 频率扩展到 5ms（默认 25ms），降低 RTT 与 PTO 误判
- 单流 8MB / 连接 16MB 接收窗口

### 4. 抗主动探测

服务端在**同一端口**运行一个真实的 HTTPS 网站（真证书 + 真页面）。
扫描器访问得到正常的 HTTPS 响应；只有外层 AEAD 能成功解密的包才会进入代理逻辑，失败静默丢弃。

Go 版通过 `masquerade` 配置把站点做在 inbound 内（和 Rust 版行为一致）：

```json
"masquerade": {
  "site_dir": "/var/www/lumen-edge",
  "certificate_path": "/etc/ssl/private/fullchain.pem",
  "key_path": "/etc/ssl/private/privkey.pem"
}
```

同端口有两个 listener 并不冲突，靠一条 raw 表规则分流：

```
到达 8443 的包
   ├─ 纯 SYN 且 ISN 低16位 == 标记 → nft raw/PREROUTING 记账+DROP（内核看不到）
   │                                  AF_PACKET 在 netfilter 之前收包 → 进隧道
   ├─ 同一四元组的后续包          → 按动态集合 DROP（内核不会逐包回 RST）
   └─ 其余                        → notrack 后交给内核 TCP → 真网站
```

两种模式二选一：

| 模式 | 配置 | 特点 |
|---|---|---|
| 静态文件 | `site_dir` | 简单；但目录结构、404 页、ETag 格式可枚举 |
| **反向代理** | `proxy_url` | **推荐**：探测者看到的一切与直接访问目标站点逐字节一致 |

```json
"masquerade": {
  "certificate_path": "/etc/ssl/private/fullchain.pem",
  "key_path": "/etc/ssl/private/privkey.pem",
  "proxy_url": "https://example.com",
  "rewrite_host": true
}
```

> 回源第三方站点时必须把 `rewrite_host` 设为 `true`，否则对方收到
> `Host=你的域名` 会返回 403。回源自己的站点则保持 `false` 更自然。

不开 `masquerade` 时 inbound 只做隧道，端口可以交给 nginx / caddy
（页面素材可用 [`web/index.html`](web/index.html)）。

### 5. 带宽协商（与 hysteria2 同一公式）

`up_mbps` / `down_mbps` 单位是 Mbps，省略或 0 等于 1000（千兆）。
QUIC 握手后客户端开一条流，带上自己的 down，服务端回自己的 down：

```
本端发送速率 = min(本端 up, 对端 down)
对端回 0，或比自己的 up 还大 → 用自己的 up
```

Brutal 自己还有一条上限：送达率低于 0.8 就按 0.8 算，
也就是丢包超过 20% 不再继续加码，最多补到 1.25 倍。这是它的实现，不是另加的限制。

### 6. 断线自愈

```
QUIC 断开 → 退避 5s → 重新握手 → 恢复
连续失败 → 10s → 20s → 40s → 60s（封顶）
```

服务端重启、链路中断、QUIC 内部错误都能自动恢复，本地监听端口不会重复绑定。实测约 5 秒恢复。

### 7. 端到端背压

每一路流都有独立的 `pending` 字节计数。下行堵塞时暂停读取目标 socket，
让目标 TCP 窗口收缩，而不是把数据无限堆在内存里。
实测长时间大流量下 `pending` 与收包队列都保持接近 0。

### 8. UDP 转发（不重传，对齐 hysteria2）

UDP 走 QUIC 的 **DATAGRAM 扩展（RFC 9221）**，入口是 SOCKS5 的 `UDP ASSOCIATE`：

```text
客户端 → 服务端：[session u32][addrLen u16][ATYP][ADDR][PORT][payload]
服务端 → 客户端：[session u32][payload]
```

语义与 hysteria2 完全一致——**不重传、不保序、队列满即丢、超 MTU 即丢**，
不做应用层分片。跨境链路 5~10% 丢包率下，DNS/WebRTC/游戏都表现正常
（它们本来就有自己的重试机制）。

注意 DNS 防泄漏要用 `socks5h://` 或 `--socks5-hostname`：域名交给服务端解析，
走 UDP 转发；用普通 `socks5://` 则 DNS 在本地解析。

## 快速开始

### 构建

```bash
# 唯一构建入口：从仓库根目录构建 rev 发行版
make build

# 产物
#   dist/sing-box-1.14.4-rev.3-linux-amd64
```

版本号由根目录 `VERSION` 文件驱动，构建期用 ldflags 注入，
**不改上游任何源码**。二进制名保持 `sing-box`，只靠版本号区分官方版。

```bash
make verify                  # 验收：版本号带 rev、tags 带 with_flowtls
make build GOARCH=arm64      # 交叉编译
make release-musl            # 静态 musl（软路由/NAS）
make upstream-pull TO=v1.15.0  # 同步上游 sing-box
```

### 服务端

```json
{
  "log": { "level": "info", "timestamp": true },
  "inbounds": [
    {
      "type": "flowtls",
      "tag": "flowtls-in",
      "listen": "0.0.0.0",
      "listen_port": 8443,
      "password": "换成你自己的密码",
      "masquerade": {
        "site_dir": "/var/www/lumen-edge",
        "certificate_path": "/etc/ssl/private/fullchain.pem",
        "key_path": "/etc/ssl/private/privkey.pem"
      }
    }
  ],
  "outbounds": [{ "type": "direct", "tag": "direct" }]
}
```

```bash
# 先做配置校验（不需要 root，这是硬要求）
./dist/sing-box-1.14.4-rev.3-linux-amd64 check -c server.json

# 再启动（需要 root 或 CAP_NET_RAW）
sudo ./dist/sing-box-1.14.4-rev.3-linux-amd64 run -c server.json
```

> 需要 root（raw socket + 防火墙规则），且机器必须**直接持有公网 IP**。
> 防火墙规则由核心自动写入（优先 nft，没有则回落 iptables），**无需配置**；
> 规则内容会打印在启动日志里，把日志级别开到 `info` 就能看到。
>
> `listen` 的地址族语义与 anytls 一致：`"0.0.0.0"` 只服务 IPv4，`"::"` 同时
> 服务 IPv4 与 IPv6（双栈），具体地址只服务对应地址族。启动日志的「发送路径」
> 会显示实际建立的通道（双栈时形如 `v4[...] v6[...]`）。

### 客户端

```json
{
  "log": { "level": "info", "timestamp": true },
  "inbounds": [
    {
      "type": "mixed",
      "tag": "mixed-in",
      "listen": "0.0.0.0",
      "listen_port": 1080,
      "users": [{ "username": "admin", "password": "abcd1234" }]
    }
  ],
  "outbounds": [
    {
      "type": "flowtls",
      "tag": "flowtls-out",
      "server": "1.2.3.4",
      "server_port": 8443,
      "password": "与服务端一致",
      "sni": "your.domain",
      "insecure": true
    }
  ]
}
```

```bash
sudo ./dist/sing-box-1.14.4-rev.3-linux-amd64 run -c client.json

# SOCKS5 / HTTP 共用 mixed 入口
curl --socks5-hostname admin:abcd1234@127.0.0.1:1080 https://www.google.com
curl -x http://admin:abcd1234@127.0.0.1:1080 https://www.google.com
```

> **入口必须监听 `0.0.0.0`，不要写 `127.0.0.1`。**
> 写回环时只有本机能连，局域网里的手机/平板/另一台电脑、Docker 容器、
> WSL、虚拟机统统连不上——而现象只是「连接被拒」，`sing-box check`
> 不会报任何问题，很容易误判成隧道坏了。
> 代价是入口对整个局域网可达，所以上面 `users` 的口令**必须改掉示例值**；
> 只需要本机用时，用防火墙把 1080 限到可信网段，而不是改回 `127.0.0.1`。

`mixed` 是 sing-box 自带的入口，还能直接换成 `tun`（全局代理）、
`redirect`、`tproxy` 等，不需要改 flowtls 任何代码。

### 从 Rust 版迁移

配置格式从 YAML 变成 JSON，字段有改名。逐字段对照表见
[`docs/MIGRATION.md`](docs/MIGRATION.md)。

### OpenWrt 软路由（PassWall 补丁包）

不想单独装插件、想继续用 PassWall 的节点管理和分流规则，就装补丁包：

```bash
# 1. 导入签名公钥（apk 在解包前验签，未签名包在网页上传入口装不上）
wget -O /etc/apk/keys/flowtls.pem \
  https://github.com/luowei729/FlowTLS/releases/latest/download/flowtls.pem

# 2. 安装（架构无关，单包）
apk add ./passwall-flowtls_<版本>_all.apk     # opkg 系统用 .ipk
```

装完在 PassWall 网页里：

- **组件更新 → Sing-Box 版本 → 检查更新**：直接从本项目的 Release 拉内核，
  换完就是带 `with_flowtls` 的 `1.14.4-rev.N`；
- **节点列表 → 添加节点 → 协议选 `FlowTLS`**：只需填地址、端口、密码、SNI；
  源端口与 IP ID 标记都由核心自动处理。
  服务端开了多用户时，把「认证方式」切成**多用户**并填**你自己那个用户**的
  密码（全局密码在多用户模式下不生效）——详见
  [`docs/PASSWALL.md`](docs/PASSWALL.md)。

PassWall 升级会把补丁的调用点冲掉，但补丁有 cron（每 5 分钟）与 WAN 上线
两处自愈，也可以手动 `passwall-flowtls apply`；
`passwall-flowtls status` 查状态、`passwall-flowtls uninstall` 还原官方行为。

细节与排障见 [`docs/PASSWALL.md`](docs/PASSWALL.md)。

### 自检

```bash
bash docs/interop_check.sh    # 冻结向量门禁（不需要 root，不需要 Rust）
bash docs/e2e_matrix.sh       # 真链路矩阵（需要 root）
```

CI（`.github/workflows/ci.yml`）跑的是前一条 + `make test` + 交叉编译；
真链路矩阵需要 `CAP_NET_RAW`，只在打了 `flowtls-e2e` 标签的自托管 runner 上运行。

## 实测数据

测试环境：100M 上下行的跨境链路（RTT 约 70ms，链路丢包 20%~44%）。
数据来自 Rust 参考实现（协议相同，wire format 未变）；Go 侧在回环链路上的
吞吐/时延与它一致，跨境链路尚未重测。

| 项目 | 结果 |
|---|---|
| 单路下载 | 3.6 MB/s |
| 单路上传 | 3.9 MB/s |
| 4 路并发下载 | 6.9 MB/s（55 Mbps） |
| FAST.com | **下载 79 Mbps / 上传 64 Mbps** |
| 服务端内存 | 20~40 MB |
| 客户端内存 | 空闲 30 MB，50 条并发流时约 120 MB |

## 已知限制

1. **必须直接持有公网 IP**
   云主机只给内网地址 + NAT 映射时，网关会对 TCP 做状态检查，
   FakeTCP 的裸 SYN 会被丢弃。

2. **只支持 IPv4**
   FakeTCP 层目前只处理 IPv4 报文。

3. **UDP 不做重传也不做分片**
   这是刻意选择（UDP 语义 + 对齐 hysteria2）。单包上限约 1200 字节，
   更大的 UDP 报文会被丢弃；5~10% 的包会在跨境链路上丢失，
   依赖应用层自己重试。

4. **平台支持：Linux 完整可用，Windows 客户端已真机验证**

   | 平台 | 状态 | 收发路径 |
   |---|---|---|
   | Linux | ✅ 完整验证 | `AF_PACKET` 收 + `IPPROTO_RAW` 发，需 iptables |
   | Windows amd64/386（客户端） | ✅ 真机验证 | WinDivert 驱动，无需 iptables |
   | Windows（服务端） | ⚠️ 代码完成，未真机验证 | 同上；伪装站依赖重新注入路径 |
   | macOS / FreeBSD | ❌ 只能编译 | 无等价能力，构造即失败 |

   Windows 客户端在 Windows 10 上跑通：经 SOCKS5 访问，出口为服务端公网地址，
   下载实测约 12 MB/s（同链路 Linux 客户端同一量级）。
   **Windows 服务端未验证**——它比客户端多一条「把非本协议包还给内核」的路径
   （伪装站共存），那段代码没有在真机上执行过。

   **防火墙不用管**：启动时程序自己写一条入站放行规则（`netsh`，按程序而不是
   按端口，覆盖域/专用/公用三种网络），因此**不会弹「是否允许访问网络」的框**，
   也不需要用户去开端口。能这么做是因为加载 WinDivert 驱动本来就要求管理员，
   进程一定有权写规则。

   规则在每次启动时先删后建（幂等），所以可执行文件换目录后不需要手工清理旧规则。
   卸载时删掉：

   ```powershell
   netsh advfirewall firewall delete rule name=FlowTLS
   ```

   部署前用脚本自检：

   ```powershell
   $env:FLOWTLS_SERVER = '203.0.113.10:8443'
   $env:FLOWTLS_SOCKS  = '127.0.0.1:1099'
   .\docs\windows_smoke.ps1 -Bin .\sing-box.exe -Config .\client.json
   ```

   注意：入口写 `0.0.0.0` 时，本机 `127.0.0.1` 可能被其它工具（IDE 的端口转发、
   其它代理客户端）先占住，curl 打到的是别人。自测优先用局域网地址
   （如 `LAN_IP:端口`）而不是 `127.0.0.1:端口`。

   已知风险：杀软拦截 WinDivert 驱动（360/Defender/火绒都拦）、
   必须管理员运行、无 arm64 驱动。

   **不想折腾驱动就用 WSL2**：完整 Linux 内核，直接跑 linux-amd64 二进制，
   性能与 Linux 一致。

5. **需要 root / 管理员权限**
   Linux：raw socket、`AF_PACKET` 需要 root 或 `CAP_NET_RAW`，iptables 同理。
   Windows：加载 WinDivert 驱动需要管理员（`ERROR_ACCESS_DENIED`）。
   同一个权限也被用来写防火墙放行规则（见上一条），所以用户不需要额外操作。

6. **默认避开 443 端口**
   国内出口设备对 443 的伪造 TCP 检查更严，建议 8443 / 9443。

7. **伪装网站需要真证书**
   不配 `masquerade` 时 inbound 只做隧道，需另起进程监听同端口。
   配了则由 inbound 自己 bind 该端口（这是唯一会 bind 内核 TCP 的地方）。
   两种方式都必须用真证书：探测者能看到证书链，自签等于自报家门。

8. **防火墙规则不会自动删除**
   启动时会幂等写入规则（优先 nft，没有则回落 iptables），但**刻意不删除**——
   进程重启期间规则必须继续生效，否则内核会回 RST 打断正在重建的隧道。
   规则内容打印在启动日志里，升级/卸载后按它手工清理即可。

## 项目结构

```
flowtls/                     ← 独立 Go 模块 github.com/luowei729/flowtls
├── packet.go                # IP/TCP 头构造与解析、校验和、TS/wscale
├── codec.go                 # 伪 TLS 记录 + AEAD + 多用户 authID
├── addr.go                  # 地址帧编解码（流首帧 / DATAGRAM 内嵌）
├── udp.go                   # UDP 会话帧编解码
├── socket_linux.go          # AF_PACKET 收包 / IPPROTO_RAW 发包 / ARP
├── session.go               # 单条会话（net.PacketConn 语义）
├── listener.go              # 服务端：共享 raw socket + 四元组分发 + SYN 状态机
├── rules.go                 # iptables 规则构造（u32 匹配 IP ID 标记）
├── quic/
│   ├── client.go            # quic-go 客户端（多流复用 + UDP DATAGRAM）
│   └── server.go            # quic-go 服务端
├── cmd/ftdial/              # 联调：TCP（-streams N）
├── cmd/ftudp/               # 联调：UDP（-sessions N -rounds N）
├── cmd/ftserver/            # 联调：服务端
└── testdata/                # wire format v2 冻结向量（兼容性基线）

sing-box/                    ← git subtree，上游源码 + 最小补丁
├── protocol/flowtls/
│   ├── outbound.go          # 适配 adapter.Outbound
│   ├── inbound.go           # 适配 adapter.Inbound
│   └── masquerade.go        # 同端口真证书伪装站（可选）
├── option/flowtls.go        # 配置结构
├── constant/flowtls.go      # 类型常量
└── include/flowtls.go       # 编译期开关（with_flowtls tag）

docs/                        # 设计、迁移、演进史、门禁脚本
web/index.html               # 伪装网站页面素材
Makefile + VERSION           # rev 发行版构建
```

Rust 参考实现的源码不在主分支，见 `legacy-rust` 分支。

## 文档

- [`CHANGELOG.md`](CHANGELOG.md) — 每个版本的改动与实测数据
- [`DEVTIPS.md`](DEVTIPS.md) — 踩过的坑与调试方法（强烈建议先读）
- [`docs/DESIGN.md`](docs/DESIGN.md) — 协议与架构设计细节（wire format 权威文档）
- [`docs/EVOLUTION.md`](docs/EVOLUTION.md) — 为什么从 Rust 换到 Go、Rust 冻结在哪
- [`docs/MIGRATION.md`](docs/MIGRATION.md) — Rust YAML → sing-box JSON 字段对照
- [`docs/SINGBOX_INTEGRATION.md`](docs/SINGBOX_INTEGRATION.md) — 接入 sing-box 的工程细节
- [`PROJECT_PLAN.md`](PROJECT_PLAN.md) — 里程碑与后续计划

## 免责声明

本项目仅用于网络协议研究与个人学习。请遵守当地法律法规，不要用于任何非法用途。
