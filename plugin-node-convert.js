/**
 * 本插件使用开源项目：https://github.com/sub-store-org/Sub-Store
 *
 * ============================================================================
 * FlowTLS 适配说明（相对上游插件只有「新增」，没有「删改」）
 * ============================================================================
 *
 * 上游插件靠 Sub-Store 的 proxy-utils 做「分享链接 ⇄ clash ⇄ sing-box」转换。
 * 但 proxy-utils 是一张**协议白名单**：它不认识 `flowtls://`，会整条丢弃
 * （或者更糟 —— 让 ProxyUtils.parse 抛异常，导致整份订阅解析失败）。
 *
 * 所以这里把 FlowTLS 单独走一条通路，**完全不经过 proxy-utils**：
 *
 *     订阅内容 ──┬─ flowtls://  ──→ 本文件的 parseFlowtlsLink / flowtlsToSingBox
 *                └─ 其它协议    ──→ proxy-utils（原逻辑，未改）
 *
 * 为什么不给 proxy-utils 打补丁：
 *   它每次「更新依赖」都会被整体覆盖，改它等于改一个随时会被冲掉的文件。
 *   而本插件自己的文件不会被覆盖，逻辑放在这里才留得住。
 *
 * 已知且刻意的限制：
 *   FlowTLS 节点**不会**出现在 clash / v2ray 导出里 —— clash.meta 与 v2ray
 *   都没有该协议，硬塞进去只会让客户端报错。sing-box 导出与「导出为 URI」
 *   是完整的：前者可直接被 GUI for sing-box 使用，后者保留原始分享链接。
 *
 * 关键：默认配置下订阅内容里**根本没有 flowtls**，必须二次抓取
 *   GUI for sing-box 新建订阅时默认请求头是 `User-Agent: clash.meta/mihomo`
 *   （源码 subscribes.ts 的 getSubscribeTemplate 里写死），面板对 clash 只能
 *   输出 mihomo 认识的协议，而 flowtls 不在其中 —— 于是 GFS 交给插件的
 *   proxies 里从来没有过 flowtls，靠"从订阅里挑出来"永远挑不到。
 *   第一次遇到时曾误以为是解析写错，实际是**输入里就没有**：
 *   把面板返回的 26 行喂给 proxy-utils，日志明确打出
 *   `ERROR: Failed to parse line: flowtls://...`，结果只剩 25 个节点。
 *   所以本文件在"源数据没有 flowtls"时会用 v2ray 的 UA 再抓一次同一份订阅
 *   （见 FLOWTLS_FETCH_UA / fetchFlowtlsNodes），只取其中的 flowtls 行。
 *
 * 前提：GUI for sing-box 内置的 sing-box 核心必须带 flowtls
 *   （用 -tags with_flowtls 构建）。官方版会报
 *   `unknown outbound type: flowtls`，那不是本插件的问题。
 */

const PATH = 'data/third/node-convert'
const ProxyUtilsFile = PATH + '/proxy-utils.esm.mjs'

/** FlowTLS 分享链接协议头 */
const FLOWTLS_SCHEME = 'flowtls://'

/** 缓存 flowtls 原始链接的文件前缀（与上游 tmp_subscription_ 区分开） */
const FLOWTLS_CACHE_PREFIX = 'data/.cache/tmp_flowtls_'

/**
 * 记录上次同步状态的文件前缀（用于「只在变化时提示」）。
 *
 * 订阅是定时刷新的，每次刷新都弹一条 toast 会让人以为节点天天在变，
 * 也把真正需要看的那一次（新增/删除/改名）淹没掉。
 */
const FLOWTLS_STATE_PREFIX = 'data/.cache/tmp_flowtls_state_'

/**
 * 二次抓取订阅时使用的 User-Agent。
 *
 * 为什么必须二次抓取：GUI for sing-box 新建订阅时**默认请求头就是
 * `User-Agent: clash.meta/mihomo`**（GFS 源码 subscribes.ts 的
 * getSubscribeTemplate 里写死），面板对 clash 只能输出 mihomo 认识的协议 ——
 * flowtls 不在其中，于是「源数据里根本没有 flowtls 这一行」。
 * 这不是解析问题：onSubscribe 收到的已经是 parse 好的 clash 代理对象，
 * 光靠 in-band 提取永远等不到它。
 *
 * 换成 v2ray 的 UA 再要一次同一份订阅，面板会返回 base64 的分享链接列表，
 * 里面就有 `flowtls://`。只挑这一种协议行，其余一概不用。
 * 用 v2rayN 是因为面板与各家机场都把它当默认的分享链接客户端。
 */
const FLOWTLS_FETCH_UA = 'v2rayN'

/** @type {EsmPlugin} */
export default async () => {
  let proxyUtilsModule = {}

  // TODO: 等待GUI支持import本地文件
  const loadModule = async () => {
    const source = await Plugins.ReadFile(ProxyUtilsFile)
    const blob = new Blob([source], { type: 'text/javascript' })
    const url = URL.createObjectURL(blob)
    try {
      proxyUtilsModule = await import(url)
    } finally {
      URL.revokeObjectURL(url)
    }
  }

  await loadModule().catch(() => {})

  const ProxyUtils = new Proxy(
    { parse: (..._) => ({}), produce: (..._) => '' },
    {
      get(_, prop) {
        const fn = proxyUtilsModule[prop]
        if (typeof fn !== 'function') {
          throw `模块工具「${String(prop)}」不可用，请先右键插件卡片「更新依赖」`
        }
        return fn
      }
    }
  )

  /**
   * 插件右键菜单 - 更新依赖
   */
  const Update = async () => {
    const { body } = await Plugins.HttpGet('https://api.github.com/repos/sub-store-org/Sub-Store/releases/latest')
    if (body.message) {
      throw body.message
    }
    const asset = body.assets.find((v) => v.uploader.login === 'github-actions[bot]' && v.name === 'proxy-utils.esm.mjs')
    if (!asset) {
      Plugins.message.error('未找到依赖: proxy-utils.esm.mjs')
      return
    }
    await Plugins.Download(asset.browser_download_url, ProxyUtilsFile, {}, undefined, {
      Sha256: asset.digest?.startsWith('sha256:') ? asset.digest.slice(7) : undefined
    })
    await loadModule()
    Plugins.message.success('更新成功')
  }

  const onInstall = async () => {
    await Update()
  }

  const onUninstall = async () => {
    await Plugins.RemoveFile(PATH)
  }

  // ==========================================================================
  // FlowTLS：分享链接解析与 sing-box 出站生成
  // ==========================================================================

  /** 判断一行内容是不是 FlowTLS 分享链接 */
  const isFlowtlsLink = (line) => typeof line === 'string' && line.trim().startsWith(FLOWTLS_SCHEME)

  /**
   * 取出分享链接里的节点名（`#` 之后的部分）。
   *
   * **取不到就返回空串，不要猜**：vmess 这类把内容塞进 base64 JSON 的链接
   * 没有 `#`，名字在 JSON 的 `ps` 字段里。调用方必须能接受「名字不可用」，
   * 所以排序的主锚点不能是名字（见 nodesFromEntries）。
   * @param {string} link
   * @returns {string}
   */
  const tagOfLink = (link) => {
    const text = String(link || '')
    const hash = text.indexOf('#')
    if (hash < 0) return ''
    return safeDecodeURIComponent(text.slice(hash + 1)).trim()
  }

  /**
   * 按**原始顺序**拆出每一行的类型与名称。
   *
   * 只拆类型不拆内容：这里只需要「flowtls 前面有哪几条」这个信息，
   * 真正的内容解析交给 parseFlowtlsLink 与 proxy-utils。
   *
   * 为什么需要顺序：面板的节点是有序的（`sort` 字段），用户也按顺序
   * 记节点（「新加坡」在「法兰克福」前面）。一律 append 到末尾会让
   * GFS 里的顺序与 v2rayN / PassWall 不一致 —— 每次刷新还看起来像换了节点。
   *
   * @param {string} text
   * @returns {{ entries: {kind: string, tag: string, raw: string}[], flowtls: string[], rest: string }}
   */
  const splitLinksWithOrder = (text) => {
    const entries = []
    const flowtls = []
    const rest = []
    for (const line of String(text || '').split(/\r?\n/)) {
      const trimmed = line.trim()
      if (!trimmed) continue
      if (isFlowtlsLink(trimmed)) {
        flowtls.push(trimmed)
        entries.push({ kind: 'flowtls', tag: tagOfLink(trimmed), raw: trimmed })
      } else {
        rest.push(line)
        entries.push({ kind: 'other', tag: tagOfLink(trimmed), raw: trimmed })
      }
    }
    return { entries, flowtls, rest: rest.join('\n') }
  }

  /**
   * 从一段文本里挑出所有 FlowTLS 链接，并把它们从原文中剥离。
   * @param {string} text
   * @returns {{ flowtls: string[], rest: string }}
   */
  const splitFlowtlsLinks = (text) => {
    const { flowtls, rest } = splitLinksWithOrder(text)
    return { flowtls, rest }
  }

  /**
   * 按原始顺序从 entries 里产出「带排序锚点」的节点。
   *
   * 锚点有两个，插入时**下标优先、名字兜底**：
   *
   *   `__afterIndex` —— 前面出现过多少条**非 flowtls** 链接。
   *     这是主锚点。Clash 输出只是「去掉 mihomo 不认识的协议」，
   *     其余顺序与分享链接列表一致，所以「第 N 条非 flowtls」在两边
   *     指向同一个节点。实测面板 26 条链接 → clash 25 条，只少 flowtls。
   *     用下标而不是名字，是因为名字有两个必坏的场景：
   *       ① vmess 的链接是 base64(JSON)，名字在 `ps` 里，`#` 取不到；
   *       ② 面板本来就允许两个节点重名（都叫「香港」）。
   *     这两种情况下按名字找会插错位置，而按序号不会。
   *
   *   `__after` —— 前一条链接的名字，只在前一条有 `#` 名字时记录。
   *     当下标超出范围（例如用户的 include/exclude 过滤掉了前面的节点）
   *     时用它兜底，比盲目追加到末尾更接近原来的位置。
   *
   * @param {{kind: string, tag: string, raw: string}[]} entries
   * @returns {object[]}
   */
  const nodesFromEntries = (entries) => {
    const nodes = []
    let prevTag = ''
    let otherCount = 0
    // pending 是本批次里已经产出的 flowtls 数量。
    //
    // 必须加进锚点：插入是按 nodes 顺序逐条 splice 的，先插进去的那条
    // 会把后面的元素整体后移一位。若两条 flowtls 都用同一个下标，
    // 第二条会插到第一条**前面**（实测 A1,FL1,FL2 → A1,FL2,FL1）。
    // 加上 pending 之后，第 n 条 flowtls 的锚点正好指向「它应该在的位置」。
    let pending = 0
    for (const entry of entries) {
      if (entry.kind === 'flowtls') {
        const node = parseFlowtlsLink(entry.raw)
        if (node) {
          node.__afterIndex = otherCount + pending
          if (prevTag) node.__after = prevTag
          nodes.push(node)
          pending++
          prevTag = node.tag
        }
      } else {
        otherCount++
        if (entry.tag) prevTag = entry.tag
      }
    }
    return nodes
  }

  /**
   * 给一个节点算出插入位置。
   *
   * @param {number} length 目标数组长度
   * @param {(index: number) => boolean} isAnchorAt 判断第 index 项是否是锚点
   * @param {object} node
   * @returns {number} 插入下标
   */
  const insertIndexFor = (length, isAnchorAt, node) => {
    // 1) 下标锚点：最可靠
    const idx = node.__afterIndex
    if (typeof idx === 'number' && idx >= 0 && idx <= length) return idx
    // 2) 名字兜底
    if (node.__after && isAnchorAt) {
      for (let i = 0; i < length; i++) {
        if (isAnchorAt(i)) return i + 1
      }
    }
    // 3) 老缓存（无锚点字段）或锚点全失效：追加到末尾
    return length
  }

  /**
   * 拆 `host:port` / `[v6]:port`。
   *
   * 不能简单按 `:` 切：IPv6 字面量里有多个冒号，只有方括号形式能正确区分。
   * @param {string} hostPort
   * @returns {{host: string, port: number}|null}
   */
  const parseHostPort = (hostPort) => {
    let m = /^\[([^\]]+)\]:(\d+)$/.exec(hostPort)
    if (m) return { host: m[1], port: Number(m[2]) }
    m = /^\[([^\]]+)\]$/.exec(hostPort)
    if (m) return { host: m[1], port: 443 }
    m = /^([^:]+):(\d+)$/.exec(hostPort)
    if (m) return { host: m[1], port: Number(m[2]) }
    return null
  }

  /**
   * 解析 `flowtls://<password>@<host>:<port>?sni=..&insecure=..&up_mbps=..#<名称>`
   *
   * 这个格式在三处必须逐字一致，改一处就要同步另外两处：
   *   1. 本文件                       （GUI for sing-box / Sub-Store 插件）
   *   2. v2board Helper::buildFlowtlsUri （面板生成分享链接）
   *   3. PassWall 补丁包的 flowtls_subscribe.lua （路由器解析订阅）
   *
   * @param {string} link
   * @returns {object|null} null 表示这条链接不可用
   */
  const parseFlowtlsLink = (link) => {
    if (!isFlowtlsLink(link)) return null
    let rest = link.trim().slice(FLOWTLS_SCHEME.length)

    // 1) 先摘 #名称：名称里允许出现 @ 和 ?，不先切会把 password 切歪
    let tag = ''
    const hash = rest.indexOf('#')
    if (hash >= 0) {
      tag = rest.slice(hash + 1)
      rest = rest.slice(0, hash)
    }

    // 2) 再摘 ?query
    let query = ''
    const q = rest.indexOf('?')
    if (q >= 0) {
      query = rest.slice(q + 1)
      rest = rest.slice(0, q)
    }
    // 去掉可能存在的尾部路径分隔符
    rest = rest.replace(/\/+$/, '')

    // 3) 最后切 password@host:port。
    //    用**最后一个** @ 作分隔：password 理论上可以含 @
    //    （生成端会百分号编码，但别家生成器不一定），而 host 不可能含 @。
    const at = rest.lastIndexOf('@')
    if (at < 0) return null
    const password = safeDecodeURIComponent(rest.slice(0, at))
    if (!password) return null

    const hp = parseHostPort(rest.slice(at + 1))
    if (!hp) return null

    const params = {}
    for (const kv of query.split('&')) {
      if (!kv) continue
      const eq = kv.indexOf('=')
      if (eq <= 0) continue
      const k = kv.slice(0, eq).toLowerCase()
      // 与 PHP 的 http_build_query 对齐：`+` 表示空格
      params[k] = safeDecodeURIComponent(kv.slice(eq + 1).replace(/\+/g, ' '))
    }

    const node = {
      __flowtls: true,
      link,
      tag: safeDecodeURIComponent(tag) || `${hp.host}:${hp.port}`,
      server: hp.host,
      server_port: hp.port,
      password
    }
    // 只写有值的字段：客户端对缺失字段用默认值，写空串可能让内核拒绝启动
    // sni 同时用于伪 ClientHello 外观与内层 QUIC 证书校验的 ServerName
    const sni = params.sni || params.peer
    if (sni) node.sni = sni
    // 允许不安全：定义与 anytls 的 insecure 一致
    //   insecure=1 → true（不校验证书，自签证书场景）
    //   insecure=0 → false（要求校验证书）
    // 兼容旧链接未带该参数：保持 undefined，由 sing-box 侧沿用历史默认（不校验）。
    const insecure = params.insecure ?? params.allow_insecure
    if (insecure === '1' || insecure === '0') node.insecure = insecure === '1'
    else if (insecure === 'true' || insecure === 'false') node.insecure = insecure === 'true'
    if (params.handshake === 'symbolic' || params.handshake === 'none') node.handshake = params.handshake
    for (const key of ['up_mbps', 'down_mbps']) {
      const v = Number(params[key])
      if (Number.isFinite(v) && v > 0) node[key] = Math.floor(v)
    }
    const udp = params.udp ?? params.udp_enabled
    if (udp === '1' || udp === '0') node.udp_enabled = udp === '1'
    const mark = Number(params.isn_mark)
    if (Number.isFinite(mark) && mark > 0 && mark <= 65535) node.isn_mark = Math.floor(mark)
    return node
  }

  /**
   * 把内部节点转成 sing-box 出站对象。
   *
   * 字段名以 sing-box 的 option.FlowTLSOutboundOptions 为准
   * （见 FlowTLS 仓库 sing-box/option/flowtls.go）。
   *
   * **不写 tls 块**：外层是伪 TLS（自签，安全由 AEAD 保证），
   * 写 tls.enabled 会让 sing-box 去走真证书握手，直接连不上。
   * 内层 QUIC 的证书校验开关用顶层 `insecure` 字段，语义与 anytls
   * 的 tls.insecure 一致：true=不校验，false=校验证书。
   *
   * @param {object} node parseFlowtlsLink 的返回值
   */
  const flowtlsToSingBox = (node) => {
    const out = {
      type: 'flowtls',
      tag: node.tag,
      server: node.server,
      server_port: node.server_port,
      password: node.password
    }
    if (node.sni) out.sni = node.sni
    if (typeof node.insecure === 'boolean') out.insecure = node.insecure
    if (node.handshake) out.handshake = node.handshake
    if (node.up_mbps) out.up_mbps = node.up_mbps
    if (node.down_mbps) out.down_mbps = node.down_mbps
    if (node.isn_mark) out.isn_mark = node.isn_mark
    if (typeof node.udp_enabled === 'boolean') out.udp_enabled = node.udp_enabled
    return out
  }

  /** 还原成原始分享链接（「导出为 URI」用） */
  const flowtlsToURI = (node) => node.link

  /**
   * 把 flowtls 节点按面板的原始顺序插回结果数组。
   *
   * 为什么不能简单 push 到末尾：面板是有序的，用户在 GFS 里点「手动选择」
   * 看到的顺序就该和 v2rayN / PassWall 一致。一律追加会让每次刷新后的
   * 位置都跟别处对不上。
   *
   * @param {object[]} proxies 已转成 sing-box 出站的数组
   * @param {object[]} nodes parseFlowtlsLink 的返回值（带排序锚点）
   * @returns {object[]} 新数组，不修改入参
   */
  const insertFlowtls = (proxies, nodes) => {
    const result = proxies.slice()
    for (const node of nodes) {
      const at = insertIndexFor(result.length, (i) => result[i] && result[i].tag === node.__after, node)
      result.splice(at, 0, flowtlsToSingBox(node))
    }
    return result
  }

  /**
   * 二次抓取订阅，只为拿到 flowtls 链接。
   *
   * 只在 onSubscribe 里「本次订阅内容不含 flowtls」时调用，
   * 且只对远程订阅（Http）有效：手动管理的订阅没有 URL 可抓。
   *
   * 请求头**沿用订阅自己的配置**再覆盖 UA：面板常用自定义 token 头做鉴权，
   * 丢掉它会让这次抓取直接 401，而用户完全看不出原因。
   *
   * 失败交给调用方处理 —— 订阅本身不能因为这个挂掉。
   *
   * @param {object} subscription GFS 传进来的订阅对象
   * @returns {Promise<object[]>} 节点数组，每项带 `__after`（排序锚点）
   */
  const fetchFlowtls = async (subscription) => {
    const url = subscription && subscription.url
    if (!url || !/^https?:\/\//i.test(String(url))) return []

    const requestHeader = (subscription.header && subscription.header.request) || {}
    const headers = { ...requestHeader, 'User-Agent': FLOWTLS_FETCH_UA }

    // 不传 Proxy：GFS 的 Requests 会用全局默认值补上，
    // 免得这里写死直连导致「代理环境能更新订阅、插件却抓不到」。
    const { status, body } = await Plugins.HttpGet(url, headers, {
      Insecure: !!subscription.inSecure,
      Timeout: subscription.requestTimeout || 15
    })
    if (status && status !== 200) {
      throw new Error(`订阅返回 HTTP ${status}`)
    }

    const text = typeof body === 'string' ? body : String(body || '')
    if (!text) return []

    // 面板对 v2ray UA 返回 base64；个别面板直接返回明文链接。
    // 判据：已经出现 `<scheme>://` 就当明文，否则按 base64 解。
    const decoded = /[a-z][a-z0-9+.-]*:\/\//i.test(text) ? text : decodeBase64(text)
    return nodesFromEntries(splitLinksWithOrder(decoded).entries)
  }

  /**
   * 读取某次订阅缓存的 flowtls 原始链接。
   *
   * 为什么要单独缓存：FlowTLS 无法表示成 clash 代理对象，
   * 上游那套「缓存 clash → 导出时再转换」的机制覆盖不到它。
   * @param {object} subscription
   * @returns {Promise<object[]>}
   */
  const readFlowtlsCache = async (subscription) => {
    const file = FLOWTLS_CACHE_PREFIX + subscription.id + '.json'
    try {
      if (!(await Plugins.FileExists(file))) return []
      return JSON.parse(await Plugins.ReadFile(file)) || []
    } catch (e) {
      return []
    }
  }

  /**
   * 把本次 flowtls 同步状态与上次比对，**只在变化时**提示并落盘。
   *
   * 为什么不能每次都提示：订阅是定时刷新的，几条日志级别的 toast
   * 会让人以为节点天天在变，也把真正需要看的那一次（新增/删除/改名）淹没掉。
   *
   * 落盘放在变化之后：内容没变就不写，避免定时任务每几分钟磨一次 flash。
   *
   * @param {object} subscription
   * @param {boolean} ok 二次抓取是否成功
   * @param {string} err 失败原因
   * @param {object[]} nodes
   */
  const notifyFlowtlsChange = async (subscription, ok, err, nodes) => {
    const stateFile = FLOWTLS_STATE_PREFIX + subscription.id + '.json'
    const stateNow = JSON.stringify({ ok: ok, tags: nodes.map((n) => n.tag) })

    let stateLast = ''
    try {
      if (await Plugins.FileExists(stateFile)) {
        stateLast = String((await Plugins.ReadFile(stateFile)) || '').trim()
      }
    } catch (e) {
      // 读不到就当「上次没有状态」，本次照常提示一次
    }
    if (stateNow === stateLast) return

    try {
      await Plugins.WriteFile(stateFile, stateNow)
    } catch (e) {
      // 写不进不影响订阅，只是下次还会再提示一次
    }

    if (!ok) {
      Plugins.message.warn(`FlowTLS 节点获取失败（其它节点不受影响）：${err}`)
    } else if (nodes.length) {
      Plugins.message.info(`已导入 ${nodes.length} 个 FlowTLS 节点`)
    }
  }

  /**
   * 订阅上下文菜单 - 导出为URI
   */
  const ExportAsURI = async (subscription) => {
    const proxies = await getClashProxies(subscription)
    let result = ''
    if (proxies && proxies.length) {
      result += ProxyUtils.produce(proxies, 'v2ray', 'internal')
      // proxy-utils 的 v2ray 输出是**整段 base64**，而 flowtls 只能以明文
      // 链接追加。两种形态混在一份文本里，客户端只可能认其中一种 ——
      // 所以这里统一成「明文链接列表」：是这个菜单名字承诺的形态。
      // 判据用 `://`：base64 里不会出现，明文链接每行都有。
      if (!/:\/\//.test(result)) result = decodeBase64(result)
    }
    // FlowTLS 用原始链接原样导出：v2ray 链接体系里没有 flowtls，
    // 但 flowtls:// 本身就是「给客户端看的分享链接」，原样保留最准确。
    //
    // 按缓存里的锚点插回原位，而不是一律追加到末尾：追加会让这次导出的
    // 顺序与订阅里的顺序不一致，粘贴进客户端后节点位置全变。
    // 锚点失效就落到末尾（旧版本缓存没有锚点字段，也是这样）。
    const flowtlsNodes = await readFlowtlsCache(subscription)
    if (flowtlsNodes.length) {
      const lines = result ? result.split(/\r?\n/).filter(Boolean) : []
      for (const node of flowtlsNodes) {
        const at = insertIndexFor(lines.length, (i) => tagOfLink(lines[i]) === node.__after, node)
        lines.splice(at, 0, flowtlsToURI(node))
      }
      // 末尾补换行：拼出去的是给人粘贴用的文本，最后一行没有换行时
      // 再粘一条会在不同客户端里表现不一致。
      result = lines.join('\r\n') + '\r\n'
    }
    await Plugins.ClipboardSetText(result)
    Plugins.message.success('已复制')
  }

  /**
   * 订阅上下文菜单 - 导出为clash
   *
   * FlowTLS 不在导出范围内（clash.meta 没有该协议），有节点时明确提示，
   * 免得用户以为节点丢了。
   */
  const ExportAsClash = async (subscription) => {
    const proxies = await getClashProxies(subscription)
    await Plugins.ClipboardSetText(JSON.stringify(proxies))
    const flowtlsNodes = await readFlowtlsCache(subscription)
    if (flowtlsNodes.length) {
      Plugins.message.info(`已复制 ${flowtlsNodes.length} 个 clash 节点（FlowTLS 不支持 clash 格式，未包含）`)
    } else {
      Plugins.message.success('已复制')
    }
  }

  /**
   * 订阅上下文菜单 - 导出为sing-box
   */
  const ExportAsSingBox = async (subscription) => {
    const proxies = await getClashProxies(subscription)
    const produced = proxies && proxies.length
      ? ProxyUtils.produce(proxies, 'singbox', 'internal')
      : []
    const list = Array.isArray(produced) ? produced : produced ? [produced] : []
    // 按锚点插回原位，而不是追加到末尾：导出的顺序要和订阅里一致
    const flowtlsNodes = await readFlowtlsCache(subscription)
    const merged = insertFlowtls(list, flowtlsNodes)
    await Plugins.ClipboardSetText(JSON.stringify(merged))
    Plugins.message.success('已复制')
  }

  /**
   * 获取clash格式的节点
   */
  const getClashProxies = async (subscription) => {
    let sub_path = subscription.path
    if (Plugins.APP_TITLE.includes('SingBox')) {
      const tmp = 'data/.cache/tmp_subscription_' + subscription.id
      if (!(await Plugins.FileExists(tmp))) {
        await Plugins.alert(
          '提示',
          '你需要先更新此订阅，才能继续使用本功能！\n\n\n一直看见本提示？请`编辑`订阅在请求头中添加`User-Agent`=`clash.meta`后再更新订阅。\n\n注：手动管理的订阅不支持导出',
          {
            type: 'markdown'
          }
        )
        return
      }
      sub_path = tmp
    }
    const { proxies } = Plugins.YAML.parse(await Plugins.ReadFile(sub_path))
    return proxies
  }

  /**
   * 插件钩子：点击运行按钮时
   */
  const onRun = async () => {
    const input = await Plugins.prompt('请输入分享链接：', '', {
      placeholder: '(ss|ssr|vmess|vless|hysteria2|hysteria|tuic|wireguard|trojan|flowtls)://',
      type: 'code'
    })

    // ---- FlowTLS 优先：proxy-utils 不认识它，必须先自己处理 ----
    //
    // 整段输入含 flowtls 链接时直接走本文件的转换，不碰 proxy-utils：
    // 那条路对 flowtls 只会丢掉节点（或整份报错）。
    const { flowtls: flowtlsLinks, rest } = splitFlowtlsLinks(input)
    if (flowtlsLinks.length) {
      const nodes = flowtlsLinks.map(parseFlowtlsLink).filter(Boolean)
      if (!nodes.length) {
        Plugins.message.error('FlowTLS 链接解析失败，请检查格式')
        return
      }
      const platform = await Plugins.picker.single('请选择格式', [
        { label: 'SingBox格式', value: 'singbox' },
        { label: 'FlowTLS 分享链接', value: 'uri' }
      ])
      const result = platform === 'uri'
        ? nodes.map(flowtlsToURI).join('\r\n')
        : JSON.stringify(nodes.map(flowtlsToSingBox), null, 2)
      await Plugins.confirm(`转换结果（FlowTLS ${nodes.length} 个）`, result)
      return
    }

    const mihomo_proxies = ProxyUtils.parse(rest)
    const singbox_proxies = ProxyUtils.produce(mihomo_proxies, 'singbox', 'internal')
    const v2ray_proxies = ProxyUtils.produce(mihomo_proxies, 'v2ray', 'internal')

    const platform = await Plugins.picker.single('请选择格式', [
      { label: 'Mihomo格式', value: 'mihomo' },
      { label: 'SingBox格式', value: 'singbox' },
      { label: 'v2Ray格式', value: 'v2ray' }
    ])

    // prettier-ignore
    const result = platform == 'singbox' ? JSON.stringify(singbox_proxies, null, 2) : platform == 'mihomo' ? Plugins.YAML.stringify(mihomo_proxies) : v2ray_proxies

    await Plugins.confirm('转换结果如下', result)
  }

  /**
   * 插件钩子：更新订阅时
   */
  const onSubscribe = async (proxies, subscription) => {
    const isBase64 = proxies.length === 1 && proxies[0].base64
    const isGFS = Plugins.APP_TITLE.includes('SingBox')

    /** @type {object[]} FlowTLS 节点（内部表示，不参与 proxy-utils 转换） */
    let flowtlsNodes = []

    // ---- 第一步：把 flowtls 链接从原始内容里剥出来 ----
    //
    // 必须在 ProxyUtils.parse **之前**做：它遇到不认识的协议头有两种反应，
    // 视版本而定 —— 丢掉该行，或者整份抛异常。前者会静默少节点，
    // 后者会让整份订阅导入失败，两种都不可接受。
    if (isBase64) {
      // GFS 给到的是 base64 原文，要先解开才能按行筛选
      const raw = decodeBase64(proxies[0].base64)
      const { entries, rest } = splitLinksWithOrder(raw)
      flowtlsNodes = nodesFromEntries(entries)
      if (flowtlsNodes.length) {
        // 把剩下的内容编码回 base64，保持上游期待的输入形态
        proxies = [{ base64: encodeBase64(rest) }]
      }
    } else if (Array.isArray(proxies)) {
      // 已经是数组时（手动管理的订阅），可能夹杂 flowtls 链接字符串
      const kept = []
      const entries = []
      for (const p of proxies) {
        if (typeof p === 'string' && isFlowtlsLink(p)) {
          entries.push({ kind: 'flowtls', tag: tagOfLink(p), raw: p })
        } else {
          kept.push(p)
          // 普通对象用 tag/name 当锚点名（手动订阅存的是 sing-box 出站）
          entries.push({ kind: 'other', tag: (p && (p.tag || p.name)) || '', raw: '' })
        }
      }
      flowtlsNodes = nodesFromEntries(entries)
      if (flowtlsNodes.length) proxies = kept
    }

    // ---- 第二步：源数据里没有 flowtls 就自己再取一次 ----
    //
    // GFS 默认用 `User-Agent: clash.meta/mihomo` 取订阅，面板对 clash 只能
    // 吐出 mihomo 认识的协议（flowtls 不在其中），所以默认配置下
    // 「源数据里根本没有 flowtls 这一行」—— 上面的 in-band 提取再完美也
    // 等不到它。这才是「GFS 订阅不到 flowtls」的真正原因。
    //
    // 抓取失败只影响 flowtls：其它节点照常导入，老缓存继续有效。
    // 提示统一挪到函数末尾，只在状态变化时弹一次（见那里的注释）。
    let flowtlsFetchOK = true
    let flowtlsErr = ''
    if (isGFS && !flowtlsNodes.length) {
      try {
        flowtlsNodes = await fetchFlowtls(subscription)
      } catch (e) {
        flowtlsFetchOK = false
        flowtlsErr = String((e && e.message) || e)
      }
    }

    if (isBase64) {
      proxies = ProxyUtils.parse(proxies[0].base64)
      // proxy-utils 在只有一条链接时可能返回单个对象而不是数组，
      // 而后面所有 .some / .forEach / .push 都假设数组 —— 统一一次。
      if (!Array.isArray(proxies)) proxies = proxies ? [proxies] : []
    }

    const isClashProxies = proxies.some((proxy) => proxy.name && !proxy.tag)

    // 缓存clash格式，导出URI时需要此格式
    if (isClashProxies && isGFS) {
      const tmp = 'data/.cache/tmp_subscription_' + subscription.id
      await Plugins.WriteFile(tmp, Plugins.YAML.stringify({ proxies }))
    }

    // 缓存 flowtls 原始链接：它无法表示成 clash 代理，
    // 导出（URI / sing-box）时靠这份缓存补回来。
    if (isGFS) {
      const cacheFile = FLOWTLS_CACHE_PREFIX + subscription.id + '.json'
      if (flowtlsNodes.length) {
        await Plugins.WriteFile(cacheFile, JSON.stringify(flowtlsNodes))
      } else if (flowtlsFetchOK && (await Plugins.FileExists(cacheFile))) {
        // 本次订阅确实没有 flowtls 节点就清掉上次的残留：
        // 否则面板删了节点、客户端还能导出（用户会以为删除没生效）。
        //
        // 抓取失败（flowtlsFetchOK=false）时**不清**：那不是「面板没有节点」，
        // 只是这次没问到，清掉等于让客户端把还能用的节点弄丢。
        try {
          await Plugins.RemoveFile(cacheFile)
        } catch (e) {
          // 删不掉不影响本次订阅，下一次更新会再试
        }
      }
    }

    // 如果是clash格式，并且是GFS，则转为sing-box格式
    if (isClashProxies && isGFS) {
      const produced = ProxyUtils.produce(proxies, 'singbox', 'internal')
      // 与 parse 同理：单条时可能返回单个对象，后面假设数组
      proxies = Array.isArray(produced) ? produced : produced ? [produced] : []
    }

    if (isGFS) {
      // 移除暂未适配的字段
      proxies.forEach((proxy) => {
        delete proxy.domain_resolver
      })

      // ---- 最后：把 flowtls 出站按原始顺序插进结果 ----
      //
      // 放在 domain_resolver 清理之后：flowtls 本来就不该有那个字段，
      // 顺序反过来会让它被一次无意义的 delete 扫过。
      if (flowtlsNodes.length) {
        proxies = insertFlowtls(proxies, flowtlsNodes)
      }

      // ---- 只在「状态变了」时提示 ----
      //
      // 订阅是定时刷新的：每次都弹一条 toast 会让人以为节点天天在变，
      // 也把真正需要看的那一次（新增/删除/改名）淹没掉。
      // 状态只记「抓取是否成功 + 节点名列表」，比整份内容稳定 ——
      // 节点换端口、换密码都不该触发提示。
      await notifyFlowtlsChange(subscription, flowtlsFetchOK, flowtlsErr, flowtlsNodes)
    }

    return proxies
  }

  return { onInstall, onUninstall, onRun, Update, onSubscribe, ExportAsURI, ExportAsSingBox, ExportAsClash }
}

/**
 * base64 解码（UTF-8 安全）。
 *
 * atob 返回的是 latin1 字符串，直接当文本用会把中文节点名变成乱码 ——
 * 而订阅里的节点名几乎都是中文，所以必须经 TextDecoder 还原 UTF-8。
 * @param {string} b64
 * @returns {string}
 */
function decodeBase64(b64) {
  try {
    const binary = atob(String(b64).replace(/\s+/g, ''))
    const bytes = new Uint8Array(binary.length)
    for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i)
    return new TextDecoder('utf-8').decode(bytes)
  } catch (e) {
    // 不是合法 base64：当作纯文本原样返回，交给后面的逻辑判断
    return String(b64 || '')
  }
}

/**
 * base64 编码（UTF-8 安全）。
 * @param {string} text
 * @returns {string}
 */
function encodeBase64(text) {
  try {
    const bytes = new TextEncoder().encode(String(text || ''))
    let binary = ''
    for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i])
    return btoa(binary)
  } catch (e) {
    return String(text || '')
  }
}

/**
 * decodeURIComponent 的容错包装。
 *
 * 上游生成器可能漏做百分号编码（节点名里的 `%` 尤其常见），
 * 直接调 decodeURIComponent 会抛 URIError 让整份订阅失败。
 * @param {string} v
 * @returns {string}
 */
function safeDecodeURIComponent(v) {
  try {
    return decodeURIComponent(v)
  } catch (e) {
    return String(v || '')
  }
}
