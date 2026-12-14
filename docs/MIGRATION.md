# 配置迁移：Rust YAML → sing-box JSON

Rust 实现已冻结（见 [`EVOLUTION.md`](EVOLUTION.md)），配置格式也从 YAML 变成
sing-box 的 JSON。本文是逐字段对照表。

> 重要差别：**sing-box 没有自带入口**。
> Rust 版自带 SOCKS5 / HTTP / HTTPS 入口，sing-box 版把入口交给 sing-box 的
> `socks` / `http` / `mixed` inbound，flowtls 只负责隧道。

---

## 服务端

### Rust（`server.yaml`）

```yaml
listen: "0.0.0.0:8443"
password: "换成你自己的密码"
users:                          # 可选，多用户
  - name: "alice"
    password: "alice-pass"
tls:                            # 伪装网站的真证书
  cert: "/etc/ssl/fullchain.pem"
  key: "/etc/ssl/privkey.pem"
site:
  dir: ""                       # 留空用内置页面
faketcp:
  ip_id_magic: 0xF107
  handshake: symbolic
  local_ip: "1.2.3.4"
net:
  mode: "auto"
  max_cwnd: 8388608
udp:
  enabled: true
  max_sessions: 256
  timeout_secs: 120
```

### sing-box（`server.json`）

```json
{
  "inbounds": [
    {
      "type": "flowtls",
      "tag": "flowtls-in",
      "listen": "0.0.0.0",
      "listen_port": 8443,
      "password": "换成你自己的密码",
      "udp_session_timeout": 120
    }
  ],
  "outbounds": [{ "type": "direct", "tag": "direct" }]
}
```

### 字段对照

| Rust YAML | sing-box JSON | 说明 |
|---|---|---|
| `listen: "0.0.0.0:8443"` | `listen` + `listen_port` | 拆成两个字段。地址族语义对齐 anytls：`"0.0.0.0"` 仅 IPv4，`"::"` 同时监听 IPv4+IPv6（双栈），具体地址只服务对应族 |
| `password` | `password` | 一致；外层 AEAD 的密钥来源 |
| `users[].name/password` | `passwords: ["…"]` | **字段换了**：服务端从 rev.12 起没有「用户」概念，只有「凭据」。`users` 仍能解析（`name` 忽略），但新配置请用 `passwords` |
| `faketcp.ip_id_magic` | （删掉即可） | 新版由 `HKDF(password)` 自动派生，两端一致 |
| `faketcp.local_ip` | （删掉即可） | 新版用「客户端本次发往的地址」作为回包源地址，NAT / 多 IP 主机都对 |
| `faketcp.handshake` | —— | 服务端恒为「标准三次握手」，无开关 |
| `udp.timeout_secs` | `udp_session_timeout` | 改名，单位仍是秒 |
| `udp.enabled` | —— | DATAGRAM 恒开（不配就是不允许，配了就有） |
| `udp.max_sessions` | `udp_max_sessions` | 同名；默认 8192（Rust 默认 2048，Go 上调） |
| `net.mode` | （删掉即可） | 规则改为强制自动写入（优先 nft，无则 iptables） |
| `net.max_cwnd` | `up_mbps` / `down_mbps` | 不再限窗口。Brutal 速率，单位 Mbps，默认 1000。建连时协商：发送速率 = min(本端 up, 对端 down)。旧的 `max_cwnd` 仍能解析但不生效 |
| `tls.cert` / `tls.key` | `masquerade.certificate_path` / `key_path` | 伪装网站的真证书，不是协议证书（见下） |
| `site.dir` | `masquerade.site_dir` / `proxy_url` | 二选一；`proxy_url` 是 Rust 版没有的能力 |

### 两个「消失」的字段怎么处理

**1. `tls.cert` / `tls.key`（伪装网站证书）**

Go 版对应 `masquerade.certificate_path` / `masquerade.key_path`，
语义完全一样：**真证书**（Let's Encrypt / CloudFlare Origin CA 等）。

```json
"masquerade": {
  "certificate_path": "/etc/ssl/private/fullchain.pem",
  "key_path": "/etc/ssl/private/privkey.pem",
  "site_dir": "/var/www/lumen-edge"
}
```

也可以用反向代理模式（Rust 版没有这个能力）：

```json
"masquerade": {
  "certificate_path": "...",
  "key_path": "...",
  "proxy_url": "https://example.com",
  "rewrite_host": true
}
```

`proxy_url` 与 `site_dir` 互斥；`rewrite_host` 语义同 hysteria2。

不配 `masquerade` 时 inbound 只做隧道，端口交给别的进程也行：

```bash
caddy file-server --root /var/www --listen :8443 --tls you@example.com
```

> 内层 QUIC 证书：不配置时仍是**运行时自签**（安全性由外层 AEAD 保证）；
> 如果配了 `masquerade` 真证书，sing-box inbound 会**复用同一张证书**作为
> 内层 QUIC 证书，这样客户端 `insecure=false` 时才能通过系统信任链校验。
> 两者不要混淆：伪装站与内层 QUIC 共用同一份真证书文件，只是监听协议不同。

**2. `site.dir`**

对应 `masquerade.site_dir`。留空会返回一个 503 占位页——
**生产必须填真实内容**，占位页本身就是指纹。页面素材可用
[`web/index.html`](../web/index.html)。

---

## 客户端

### Rust（`client.yaml`）

```yaml
server: "1.2.3.4:8443"
password: "与服务端一致"
sni: "your.domain"
faketcp:
  # 新版不需要这一段：源端口改为自动分配（见下方字段对照）
  handshake: symbolic
  ip_id_magic: 0xF107
socks5:
  listen: "0.0.0.0:1080"
  username: "admin"
  password: "abcd1234"
http:
  listen: "0.0.0.0:8080"
  username: "admin"
  password: "abcd1234"
https:
  listen: "127.0.0.1:8443"
  self_signed: true
net:
  mode: "auto"
```

### sing-box（`client.json`）

```json
{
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

### 字段对照

| Rust YAML | sing-box JSON | 说明 |
|---|---|---|
| `server: "host:port"` | `server` + `server_port` | 拆成两个字段 |
| `password` | `password` | 一致 |
| `sni` | `sni` | 同时用于伪 ClientHello 外观与内层 QUIC 证书校验的 ServerName |
| （无） | `insecure` | **新增**，与 anytls 的 `tls.insecure` 同义：`true`=不校验证书（自签场景），`false`=要求校验证书；未填保持历史默认不校验 |
| `faketcp.source_port` | （删掉即可） | **旧值不要再填**：填了就是固定端口，两台机器经同一 NAT 去同一服务端时会四元组撞车、互相踢会话。新版规则按服务端地址匹配，不再需要它 |
| `faketcp.ip_id_magic` | （删掉即可） | 新版由 `HKDF(password)` 自动派生，两端一致；手填会重新引入固定指纹 |
| `faketcp.handshake: symbolic` | （默认开启） | 无需配置 |
| `faketcp.handshake: none` | `"disable_handshake": true` | **反向字段**：不写＝开启握手 |
| `socks5.listen/username/password` | `socks` inbound 的 `listen_port`/`users` | 用 sing-box 自带的 |
| `http.*` | `http` inbound | 用 sing-box 自带的 |
| `https.*` | `mixed` inbound（需 TLS 时用 `http` + `tls`） | 用 sing-box 自带的 |
| `net.mode` | （删掉即可） | 同上，客户端也不需要配置 |

> `disable_handshake` 为什么是反的：Go 的 bool 零值是 `false`，
> 若字段写成 `handshake`，默认行为会变成「关闭握手」——而正确默认是**开启**
> （严格 NAT 只放行握手完成的流量）。反向命名让零值等于安全默认。

---

## 一次性迁移的取舍

| 项 | Rust | sing-box |
|---|---|---|
| 多凭据 | `users` 列表 | `passwords` 数组（`authID` 由密码派生，rev.12 起没有用户名） |
| UDP | SOCKS5 UDP ASSOCIATE | QUIC DATAGRAM，任意入站都能用 |
| 路由 | 无 | 全套（`route.rules`、DNS、`rule_set`） |
| TUN | 无 | 有 |
| 面板 | 无 | Clash API / 官方面板 |
| 伪装网站 | 内置 | `masquerade` 开启后内置于 inbound（也可交给 nginx/caddy） |
| 配置校验 | `flowtls check --server a.yaml --client b.yaml` | `sing-box check -c config.json`（**不需要 root**） |

---

## 迁移检查清单

1. `ip_id_magic` **直接删掉**：新版从 password 派生，两端自动一致、部署间自动不同。
2. `listen: "host:port"` 拆成 `listen` + `listen_port`。
3. 客户端原来的 `socks5`/`http`/`https` 入口换成 sing-box inbound。
4. `net.mode` **直接删掉**：防火墙规则改为强制自动写入（优先 nft，无则 iptables）。
5. 伪装网站单独起进程，证书别和内层 QUIC 的自签证书搞混。
6. `sing-box check -c client.json` / `server.json` 都过一遍再启动。
7. 用 `bash docs/e2e_matrix.sh` 在生产链路附近做一次实测（4 格矩阵或 Go↔Go）。
