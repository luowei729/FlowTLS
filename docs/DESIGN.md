# FlowTLS 协议设计

## 1. 线上包格式

每个 UDP 意义上的数据报被包装成一个 IPv4 + TCP 报文。

**首包**（每条连接的第一条 ApplicationData，仅客户端→服务端）：

```
IP 头(20) | TCP 头(20) | 17 03 03 | len(2) | ver(1) | authID(16) | nonce(12) | AES-128-GCM(QUIC 数据报 + 16B tag)
```

**后续包**：

```
IP 头(20) | TCP 头(20) | 17 03 03 | len(2) | nonce(12) | AES-128-GCM(QUIC 数据报 + 16B tag)
```

- TLS 记录头 `17 03 03` 只是外观，载荷是 AEAD 密文。
- **AEAD 是 AES-128-GCM**（v3）。v2 用的是 ChaCha20-Poly1305，但在有 ARMv8
  Crypto Extension 的服务器上慢 5.2 倍（6753ns vs 1305ns/包，见
  `flowtls/codec_bench_test.go`）。nonce(12)/tag(16) 长度两者相同，
  所以从 v2 到 v3 **只换了算法与密钥长度（32→16 字节），布局一字未变**。
- TCP flags 使用 PSH+ACK，seq/ack 按字节数推进。
- 通告窗口随未读包数变化（`AdvertisedWindow`：16MB 接收缓冲减去已收未消费的
  字节，再换算回未缩放值，空载 32768）——恒为 65535 是明显的伪造特征。
- IP ID 是每会话的**随机起始值 + 每包递增**，不承载任何标记（真实 Linux 用
  per-destination 计数器）。早期「IP ID 在 `0xF100~0xF1FF` 内递增」已废弃。
- 后续包每包额外开销 37 字节，首包 54 字节；QUIC 载荷 MTU 统一为 1200，加上外层后总包 IPv4 约 1285 / IPv6 约 1305，仍不分片（伪 TCP 不做 PMTUD，需低于路径常见 MTU 1400~1436）。
- **首包头只在鉴权完成前携带**：客户端在收到服务端第一个能解开的包之前，每个包都带
  `ver + authID`（QUIC Initial 丢包重传时仍能被服务端识别）；确认可达后不再携带。
  服务端方向从不携带。

### 1.1 AAD（附加认证数据）

版本号与 authID 都参与 AEAD 认证，但**不占额外字节**：

| 包类型 | AAD |
|---|---|
| 首包 | `ver \| authID`（17 字节） |
| 后续包 | `ver`（1 字节） |

作用：

- 版本号入 AAD → 将来出 v3 时，v2 的包在 v3 下必然解密失败，不会跨版本误判；
- authID 入 AAD → 篡改首包里的用户标识去撞别人密钥槽位会直接认证失败；
- 两者都不写进报文，所以没有额外开销。

## 1.2 多凭据与鉴权

鉴权模型与 sing-box 的 hysteria2 / anytls / shadowsocks 一致：
**配置里只有 `password`，线上传的是 password 派生出的不透明标识**。

> rev.12 起**没有用户名字段**。用一个 `name` 暗示「服务端能区分用户」是
> 误导：线上只传 authID，共用一条密码的多台设备在服务端完全不可区分。
> 服务端认识的是**凭据**，不是「人」。

```
authID  = HKDF-SHA256(salt="flowtls-faketcp-v3", ikm=password,
                      info="flowtls faketcp auth id v3")[0..16]
aeadKey = HKDF-SHA256(salt="flowtls-faketcp-v3", ikm=password,
                      info="flowtls faketcp aead key v3")[0..16]   ← AES-128 密钥
```

两个派生值用**不同的 info**，密码学上互不可推导：抓包拿到 authID 既推不出
密码，也无法解密任何数据。

salt 与 info 里的 `v3` 是刻意跟着协议版本走的：换算法时**不该**让新旧实现
共用同一份派生上下文（即便密钥长度不同也不行——那会让「派生可兼容」成为
一个无人验证的假设）。

凭据的三种写法（互斥）：`password`（单密码）、`passwords`（多密码数组）、
`users`（rev.11 及更早的旧写法，等价于 `passwords`）。**一条密码支持任意多个
客户端共用**，所以「多设备共用一个默认密码」只需要一条 `password`。

服务端流程：

1. 读首包明文 `ver + authID`，`ver != 3` 直接丢；
2. 用 authID 查表得到该凭据的密钥（O(1)；**不遍历试解**，否则 100 条凭据就是 100 倍 CPU）；
3. `open_first` 做 AEAD 认证，失败静默丢弃——解析明文本身不构成信任。

每条连接独立持有凭据密钥（`ServerConn.obfs`），因为不同连接可能用不同凭据。
服务端维护 `client 地址 → (连接句柄, 密钥)` 索引，后续包用它选密钥，
避免每包 O(n) 遍历连接表。

日志里区分凭据靠派生标识 `u` + authID 前 4 字节（形如 `u3f1c2d4`）：
跨重启稳定，且**共用一条密码的设备显示同一个标识**——这正是
「共用密码 = 不可区分」的应有语义。

### 1.3 为什么不兼容旧格式

v1（无版本位、单密码、解密成功即鉴权）**从未发布过**，因此直接废弃。
v2（ChaCha20-Poly1305）同样没有对外发布过正式版，v3 换代时一并废弃——
开发阶段只维护一个版本，不做双算法共存。

冻结向量（`flowtls/testdata/wire_v3_golden.bin`）钉住 v3 的绝对字节；
它由 `TestWriteFrozenVector` 用固定 nonce 生成，任何改动 HKDF 参数 /
AEAD 算法 / AAD 组成 / nonce 布局 / 记录头格式都会让门禁变红。

## 2. 伪包识别（重要）

> **现行实现（rev.17 起，2026-11-28）：TCP ISN 低 16 位标记**。
> 本节早期的 wscale=12 方案与更早的 IP ID 方案都已废弃，下面只保留教训。
> 权威实现：`flowtls/packet.go` 的 `---- TCP ISN 分流标记 ----`、
> `flowtls/mark.go`（派生）与 `flowtls/rules.go`（内核规则）。

### 2.1 历史教训：IP ID 与 wscale 都不可靠

**IP ID（最早做法）**：用 `IP ID == 0xF107` 识别自己的包，实测三类问题：

1. 部分运营商 NAT 会把 IP ID 改写（RFC 6528 要求它做防侧信道 hash，
   多数 NAT / 云网关实现得更粗暴，直接随机化）；
2. 掩码匹配 `& 0x1E00 == 0x1E00` 本身有 **1/16 误命中率**：
   真实浏览器的随机 IP ID 每 16 个就有 1 个命中，服务端会给它回一个
   伪 SYN-ACK，与内核（伪装站）的 SYN-ACK 抢同一四元组；
3. u32 规则依赖 DF 位，某些路径会清掉它。

**wscale=12（第二代）**：TCP 选项是端到端字段、NAT 不改写，但它要求
wscale 必须做得和真实 Linux 一样（9~10）才不像伪造，一旦改成真实的
就失去了识别能力；且「wscale=12」本身就是一条可写死的 DPI 规则。

**实测后果**（2026-11-28 三角测量，同一客户端二进制只换目标）：

```
家宽 198.51.100.7 → tk3:8443     IP ID 保留      隧道正常
hk1 203.0.113.10  → sg1:8443     IP ID 保留      隧道正常
hk1 203.0.113.10  → tk3:8443     IP ID 被随机化  握手超时
```

同一台 hk1、同一条出向链路，差别只在中间路径有没有改写 IP ID 的设备。
一旦被改写：规则不命中 → 伪包进内核 → 内核回 SYN-ACK/RST → 隧道彻底不通，
且两端日志毫无线索。

### 2.2 现行方案：TCP ISN 低 16 位标记

需要同时满足三条：① 中间设备绝不改写；② 不改变协议语义；
③ 内核能静态匹配。

| 字段 | ①不被改写 | ②语义无影响 | ③可静态匹配 |
|---|---|---|---|
| IP ID | ✗ 会被随机化 | ✓ | ✓ |
| TCP 窗口 | △ NAT 可能改 | ✓ | ✓ |
| wscale | ✗ 必须像真 Linux | ✓ | ✓ |
| TCP 时间戳 | ✓ | △ 改了解破坏 PAWS | △ nft 要算选项偏移，脆弱 |
| **TCP 序列号 ISN** | **✓ 改了 TCP 就废了** | **✓** | **✓** |

- 标记由 `HKDF-SHA256(password, "flowtls isn mark v1")` **派生**：两端自动一致、
  部署间自动不同；服务端为**每条**凭据各派生一个，全部纳入识别范围。
- 只写在 **SYN 一个包**上（`ApplyISNMark` 覆盖低 16 位，保留高 16 位随机性）；
  后续数据包的 seq 从 `ISN+1` 正常递增，低位立即打散，DPI 无法静态命中。
- **服务端回 SYN-ACK 时把自己这一侧的 ISN 也打上同一标记**；后续数据包的
  seq 从它 + 1 连续推进。**客户端不以该标记校验 SYN-ACK**（rev.28 放宽）：
  透明 TCP 代理会改写 SYN-ACK 的 seq/TSval，严格校验会让有效 SYN-ACK 被
  静默丢弃；客户端只判 SYN+ACK 标志位，安全性由首包 AEAD 保证。
- 数据包不靠标记：靠 nft **动态集合**（键 `ip saddr . tcp sport`，超时 10 分钟、
  每条命中都刷新）。真实浏览器不命中任何标记规则，落到 `notrack` 兜底
  （`nf_nat_inet_fn()` 在无 conntrack 条目时直接 `NF_ACCEPT`，这也是抗劫持的硬保证）。

服务端两处判断，缺一不可：

| 位置 | 判断 |
|---|---|
| `listener.go handlePacket` | 纯 SYN 且 `ISNMarkOf(p.Seq)` 命中任一凭据派生值才当伪 SYN |
| `rules.go nftServerScript` | raw prerouting：`tcp flags syn @th,48,16 <mark>` → 记账 + DROP |

nft 的 **`@th` 偏移单位是 bit**（`@th,48,16` 读 TCP 头第 48 位起的 16 位，
即序列号低 16 位；写成 `@th,32,16` 会读到高 16 位，规则永不命中）。
iptables 回落路径用 `-m u32 "24&0x0000FFFF=0x<mark>"`（字节偏移 24 = 序列号）。

## 3. 握手时序（标准三次握手）

严格 NAT/状态防火墙只放行「SYN → SYN-ACK → ACK」之后的数据包。
早期「SYN + 数据同批发」的零等待版本在这种网络下会被直接丢弃，现已废弃。

```
客户端                                  服务端
  │── SYN（ISN=c_isn | mark）─────────────▶│  记录 c_isn，立即回 SYN-ACK
  │◀──────── SYN-ACK（ISN=s_isn | mark）───│  记录 s_isn（已带标记）
  │── ACK（seq=c_isn+1, ack=s_isn+1）───▶│
  │── 伪 ClientHello（16 03 01 + SNI）──▶│
  │── QUIC Initial（17 03 03 封装）────▶│  → QUIC 握手
  │◀──────── 伪 ServerHello + 数据 ──────│  seq 从 s_isn+1 连续推进
```

关键点：

- 服务端在收到 SYN 时就把 ISN 记入 `pending`（`synState.ourISN`，**已是打标后的值**），
  首包到达时用 `ourISN+1` 作为会话首字节 seq —— 必须与线上 SYN-ACK 的 `seq+1`
  完全相等，否则服务端→客户端的字节流从第一个数据包起就不连续（rev.19 及更早的 bug，
  rev.20 修复）；
- 重传 SYN 复用同一 ISN（真实 TCP 行为）；换凭据（标记变化）时重新随机；
- 客户端在 `awaitingSYNACK` 期间不发送任何 QUIC 数据，保证握手完成前不产生数据包；
- 代价是建连多 1 个 RTT（约 70~140ms），之后所有请求在这条 QUIC 长连接上开新流，不再握手。

## 4. 鉴权

详见 1.2。要点：

- 密钥与身份标识都由 HKDF-SHA256 从密码派生，salt 为 `flowtls-faketcp-v3`
  （v2 时代的 `-v2` salt 已随 ChaCha20-Poly1305 一起废弃）；
- 身份标识（authID，16 字节）明文出现在首包，仅用于服务端查表；
- 真正的鉴权是首包的 AEAD 认证：认证失败静默丢弃，不回任何响应；
- 后续包不再携带身份，靠连接自身持有的密钥解密；
- 发送侧 nonce = 4 字节随机前缀 + 8 字节计数器，计数器**初值随机**且按方向
  分半区（服务端高位为 1、客户端为 0），避免同一密钥下两个方向撞 nonce。

## 5. 端口分流

| 流量 | 处理 |
|---|---|
| 真实 SYN（ISN 低位不命中标记） | 内核 TCP → 真证书 → 伪装网站 |
| 伪 SYN（ISN 低 16 位命中标记） | nft raw prerouting DROP（阻止内核回 SYN-ACK）+ raw socket 回 SYN-ACK |
| 伪数据包（四元组在动态集合里） | nft raw prerouting DROP + raw socket 验签 → QUIC |
| 其它垃圾包 | nft `notrack` 交给内核，网站返回正常响应或 RST |

**nft 是主路径，iptables 只是回落**（OpenWrt 22.03+ 是 fw4/nftables，
`xtables-legacy` 的表不在 hook 链上）。服务端脚本（`flowtls/rules.go`
的 `nftServerScript`）：

```nft
table inet flowtls
set ft_8443 { type ipv4_addr . inet_service; flags dynamic,timeout; timeout 10m; }
chain in_8443 { type filter hook prerouting priority raw; policy accept;
  # 1. 我们的纯 SYN：记下四元组，然后 DROP（内核看不见 → 不会抢答）
  fib daddr type local tcp dport 8443 tcp flags syn @th,48,16 <mark> \
      update @ft_8443 { ip saddr . tcp sport } drop
  # 2. 该流后续的数据包：按集合 DROP，并刷新条目（否则长连接 10 分钟后丢保护）
  fib daddr type local tcp dport 8443 ip saddr . tcp sport @ft_8443 \
      update @ft_8443 { ip saddr . tcp sport } drop
  # 3. 其它（真实浏览器）：notrack 交给内核 → 伪装站正常工作
  fib daddr type local tcp dport 8443 notrack
}
chain out_8443 { type filter hook output priority raw; policy accept;
  tcp sport 8443 notrack    # 我们发出的伪包不进 conntrack（否则 fw4 判 invalid，sendto 报 EPERM）
}
```

iptables 回落路径（老固件）用 `-m u32 "24&0x0000FFFF=0x<mark>"` + `-m recent`，
粒度是源 IP（recent 不支持端口），只在没有 nft 时使用。

客户端规则按**服务端地址**匹配（源端口动态分配，不能作为规则依据）：

```nft
chain cout_<server> { type filter hook output priority raw; policy accept;
  ip daddr <server> tcp dport 8443 tcp flags syn @th,48,16 <mark> \
      update @cft_... { ip daddr . tcp sport }     # 记账（不丢弃：SYN 必须真的发出去）
  ip daddr <server> tcp dport 8443 tcp flags & rst == rst drop   # 挡内核回的 RST
  ip daddr <server> tcp dport 8443 notrack
}
chain cin_<server> { type filter hook input priority raw; policy accept;
  ip saddr <server> tcp sport 8443 ip saddr . tcp dport @cft_... \
      update @cft_... { ip saddr . tcp dport } drop   # 挡内核处理回程包，同时续期
}
```

**入向必须挂 `input` 钩子，不能挂 `prerouting`**：prerouting 阶段（早于
dstnat）看到的回程包目的地址仍是本机 WAN 地址，`fib daddr type local` 对
「本机回程」与「替 LAN 转发的回程」同时成立，一条都区分不出来（实测两条
规则计数相同）。漏了这条，路由器会把它替 LAN 客户端转发回来的 SYN-ACK 一并
DROP，表现为「LAN 客户端握手超时，而两端日志都正常」。

**客户端重写规则时绝不能 flush 动态集合**：集合名按「服务端地址 + 端口」
生成，同机所有去同一服务端的实例共享它，而 `EnsureClient` 在每次重连时都会
执行 —— flush 一次就会清掉其它隧道的条目，它们的回程包立刻失去保护。

**为什么不是 IP ID（早期做法）**：IP ID 会被中间设备随机化
（RFC 6528 的防侧信道要求），一旦被改写这条规则永远不命中，
伪包进内核 → 内核回 SYN-ACK/RST → 隧道彻底不通。
TCP 序列号没有任何设备会改写（改了 TCP 就废了）。
完整字段对比与实测证据见 `flowtls/packet.go` 的
`---- TCP ISN 分流标记 ----`。

## 6. 流协议

QUIC 握手完成后、任何代理流之前，客户端先开一条带宽协商流。
公式与 hysteria2 相同（它放在认证请求的 `Hysteria-CC-RX` 头里，
这里没有那次 HTTP 认证，所以单独用一条流）：

```
客户端 → 服务端：[版本 u8=1][本端 down u64 BE]   单位：字节/秒
服务端 → 客户端：[版本 u8=1][本端 down u64 BE]
```

然后两边各自取较小值再装 Brutal：

```
客户端发送速率 = min(客户端 up, 服务端回的 down)
服务端发送速率 = min(服务端 up, 客户端报的 down)
```

对端给 0，或比自己的 up 还大，就用自己的 up。
配置里的 0 在发出去之前已经换成默认 1 Gbps，
所以线上的 0 只表示「没谈成」，按上面的退路处理。

每条 QUIC 双向流（代理流）的首个载荷是目标地址帧：

```
[总长 u16][ATYP u8][地址][端口 u16]
ATYP: 1=IPv4(4B), 4=IPv6(16B), 3=域名(1B 长度 + nB)
```

服务端先读 2 字节长度，再读满地址帧，然后建立出站 TCP 并双向拷贝。
地址帧之后的字节原样转发，因此 SOCKS5 CONNECT、HTTP CONNECT、普通 HTTP 请求都走同一套流。

出站方向使用 `tokio::join!` 而非 `select!`：任一方向结束不能把另一方向直接 drop，
否则会出现「客户端半关闭后目标数据没读完就发 FIN」，下载几十 KB 就中断。

## 6.1 UDP 协议（QUIC DATAGRAM）

UDP 不走 QUIC 流，走 **RFC 9221 DATAGRAM 扩展**。设计目标是与 hysteria2 完全一致：
**不重传、不保序、队列满即丢、超 MTU 即丢**，不做任何应用层分片。

### 线上格式

```text
客户端 → 服务端：[session u32 BE][addrLen u16 BE][ATYP][ADDR][PORT][payload]
服务端 → 客户端：[session u32 BE][payload]
```

**上行每包都带目标地址**（多 7~9 字节）。这个冗余换来两个关键性质：

1. 服务端**完全无状态地重建会话**——客户端重连后服务端是新连接、会话表为空，
   第一个带地址的包就能自愈，不需要任何会话迁移协议；
2. 服务端不需要记忆「这个 session 上次的目标是谁」，排查时一行日志就能看出
   包是发给谁的。

### 会话生命周期

| 侧 | 键 | 值 | 回收 |
|---|---|---|---|
| 客户端 | `(本地应用地址, 目标地址帧)` | `session id` + 下行通道 | 120s 空闲 / 控制连接关闭 |
| 服务端 | `session id` | UDP socket + 目标 + `last_active` | 120s 空闲 |

服务端每个会话对应一个 `udp_outbound` 任务，`select!` 同时管上行（`rx.recv`）
和下行（`sock.recv`）。会话被主循环 `remove` 后，`to_target` sender 被 drop，
`rx.recv()` 立即返回 `None` → 任务退出 → socket 关闭。**不需要取消信号**。

### 丢包策略

| 位置 | 做法 |
|---|---|
| 客户端上行 | `tx.try_send()`，通道满即丢 |
| 客户端 QUIC 发送 | `datagrams().send(pkt, drop=true)`，缓冲满丢最旧 |
| 服务端上行 | `to_target.try_send()`，通道满即丢 |
| 服务端回程 | `action_tx.try_send()`，主循环跟不上即丢 |
| 超过 `datagrams().max_size()`（MTU 1200 下约 1060B） | 直接丢，不分片 |

`drop=true` 的语义是「丢掉还在本地排队、未被 `poll_transmit` 取走的包」，
已经进 QUIC 状态机的包不会被挤掉。

### SOCKS5 入口

`UDP ASSOCIATE`（RFC 1928 CMD=3）：

1. 控制连接（TCP）完成认证后发 `CMD=3`，返回 `BND.ADDR:BND.PORT`；
2. 客户端把 UDP 包发到 `BND` 地址，格式 `RSV(2)|FRAG(1)|ATYP|ADDR|PORT|payload`；
3. `FRAG != 0` 的分片包直接丢弃（与绝大多数实现一致，不做重组）；
4. 控制连接断开 → 整个 relay 立刻结束并注销所有 session（RFC 要求）。

### MTU 影响

**零影响**。datagram 是 QUIC 帧类型，与 stream 数据共用同一个 QUIC 包，
外层 FakeTCP / AEAD / 批量发送路径一行都没改。单包上限由
`conn.datagrams().max_size()` 每包检查（等于 `path MTU - 1RTT overhead - 帧头`，
当前 MTU 1200 下约 1060 字节）。

## 7. 流控与背压

> **时代标注（rev.20）**：本节以下（§7~§10）描述的是 **Rust 实现（quinn-proto）** 的
> 内部机制，保留作为设计论证。现行 Go 实现的对应物：
>
> - 拥塞控制用 **Brutal**（`flowtls/quic/brutal.go`，与 hysteria2 同一份），
>   速率由 `up_mbps` / `down_mbps` 建连时协商；
> - 早期的 BBR + 自适应窗口（`cappedBbr`/`windowController`）已停用，
>   并在 rev.20 删除（`flowtls/quic/capped.go` 已移除）；
> - 接收组装器限制由 quic-go 自己管理（`receiveWindow` 16MB / 单流 4MB 已按
>   其 MAX_CHUNKS 约束取安全值），不再需要应用层反算。

### 接收侧（quinn 硬限制）

quinn-proto 的接收组装器有硬编码常量 `MAX_CHUNKS = 1024`，
即单流最多容忍 1024 个乱序空洞，超过会以
`ConnectionClosed(INTERNAL_ERROR, "too many gaps in stream buffer")` 断开整条连接。

约束公式：

```
窗口(字节) ÷ 包大小(1308) × 丢包率 < 1024
```

因此窗口不能写死。两端每 2 秒按实测丢包率反算安全上限：

```
安全上限 = 1024 × 1308 ÷ 丢包率 × 0.7
最终窗口 = clamp(当前值 × 系数, 1.5MB, min(安全上限, 8MB))
系数：丢包 >20% → 0.90；<5% → 1.20；其余保持不变
```

### 发送侧（应用层背压）

服务端每条流维护 `pending_bytes`（与出站任务共享的原子计数）。

- 目标 socket 读到数据后，主循环尝试写入 QUIC；
- 流控窗口满时数据进入 `pending`，`pending_bytes` 增加；
- 出站任务的 reader 发现 `pending_bytes` 超过高水位（2×max_cwnd）就暂停读目标 socket；
- 目标 TCP 接收缓冲随之填满，目标发送方降速 —— 这就是端到端背压。

没有这层背压时，目标以 30Mbps 灌入、QUIC 只能 3Mbps 发出，差值会全部堆在内存里
（实测堆积 58MB，最终触发 reset）。

## 8. 读取失败的处理

`RecvStream::read(true)` 可能返回 `IllegalOrderedRead`：一旦某次 `finalize` 未正常完成，
该流的组装器被锁定，之后每次读取都失败。

错误做法是静默跳过——数据不再被读、`MAX_STREAM_DATA` 永不发送，
对端在途数据会堆到几十 MB。

正确做法：

1. 标记该流 `stopped`，后续 `Readable` 事件直接忽略（否则会反复 read/失败/stop 空转）；
2. 调用 `recv_stream(id).stop(0)` 释放流控额度；
3. 该请求由上层重试，不影响整条连接。

## 9. 断线自愈

客户端 `run()` 只做一次：解析、raw socket、iptables、收包线程、本地代理入口。
每次连接由 `run_session()` 负责，断线返回 `Ok(())`，外层按 5s→60s 指数退避重连。

`ProxyClient` 持有 `Mutex<Option<Sender>>`，重连时用 `set_tx` 替换通道，
本地监听（1080/8080/8443）不会重复绑定端口。

## 10. 与 quinn-proto 的对接

> **时代标注（rev.20）**：本节是 Rust 实现的对接细节。Go 侧改用 `quic-go`：
> 一条伪造 TCP 会话一个 `quic.Transport`，服务端用 `Listen`、客户端用 `Dial`；
> 关闭顺序必须「先关 Session 再关 Transport」（Transport 的 reader 阻塞在
> `Session.ReadFrom` 上）。具体见 `flowtls/quic/client.go` / `server.go`。

- `quinn_proto::Endpoint::new(EndpointConfig, Some(ServerConfig), false, None)`
- 入向：`endpoint.handle(now, client_addr, None, None, BytesMut, &mut buf)`
- 新连接：`endpoint.accept(incoming, now, &mut buf, Some(server_config))`
- 出向：`conn.poll_transmit(now, 32, &mut buf)`，**每次循环前 buf.clear()**
- 定时器：`conn.poll_timeout()` + `conn.handle_timeout(now)`
- 传输参数：`initial_mtu 1200`（rev.27 起；Rust 原值 1332 在低 MTU IPv6 路径
  会被静默丢弃）、`receive_window 16MB`、`stream_receive_window 4MB`、
  `send_window max_cwnd×2`、`keep_alive 10s`、`max_idle_timeout 30s`、ACK 频率 5ms、
  `datagram_receive_buffer_size 1MB`
- UDP：`conn.datagrams().send(bytes, drop=true)` / `.recv()` / `.max_size()`
- 拥塞控制：`CappedBbr` 包装原生 BBR，只在 `window()` 处按自适应上限截断

## 11. 安全边界

- 外层 AEAD 提供身份验证与加密，密码即凭据。
- 内层 QUIC 证书：默认运行时自签，客户端可配 `insecure: true` 跳过校验
  （等价于面板「允许不安全=是」）；配置了同端口伪装站真证书时，服务端
  也会用该证书做强制的 TLS 1.3 服务端证书，此时客户端可配
  `insecure: false`（面板「否」）用 `sni` 作为 ServerName 校验证书。
  安全性与 anytls 的 `tls.insecure` 定义一致：`true`=不校验证书，
  `false`=校验证书；未填保持历史默认不校验以兼容旧配置。
- 未授权方无法通过 AEAD 校验，连 QUIC 状态机都进不去。
- 同端口的真网站使用真实证书，主动探测者看到的是正常 HTTPS 站点。
