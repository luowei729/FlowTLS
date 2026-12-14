-- FlowTLS × PassWall —— 订阅分享链接解析
--
-- 本文件由 /usr/bin/passwall-flowtls apply 注入到
--   /usr/share/passwall/subscribe.lua 的 processData() 里
-- 调用点是「5 行委托」：
--     local _ok, _f = pcall(dofile, "<本文件>")
--     if _ok and type(_f) == "function" then
--             local _r = _f(szType, content, result, <helpers>)
--             if _r then return _r end
--     end
--
-- # 返回约定（这是整个文件的核心契约）
--
--     返回 nil      —— 不是 flowtls，PassWall 继续走它自己的分支
--     返回 result   —— 是 flowtls，直接作为 processData 的返回值
--
-- 为什么用「返回 nil 让路」而不是「自己判断类型再 return」：
--   processData 的分支链有 15 个协议，把 flowtls 插进去意味着改上游源码；
--   而让我们的函数**先试**、不认识就返回 nil，上游一行分支都不用动。
--
-- # 为什么必须完全防御
--
-- 调用点在 pcall 里，任何异常都会被静默吞掉 —— 表现是「订阅导入后节点少了
-- 一个，日志里什么都没有」。所以这里不抛错，只返回 nil 并写明原因。
--
-- # 与 flowtls_outbound.lua 的分工
--
-- 本文件只负责「把分享链接变成 UCI 字段」，字段名必须和
-- flowtls_fields.lua 里 s:option(...) 的名字**逐字一致**，
-- 因为 PassWall 是直接把 result 的所有键原样写进 UCI 的
-- （见 subscribe.lua 里的 `uci:section(..., values)`）。

local function build(szType, content, result, H)
        -- 不是 flowtls 就让路（返回 nil，不是 false）
        if szType ~= "flowtls" and szType ~= "flowtls+tls" then
                return nil
        end

        if type(H) ~= "table" or type(H.parse_host_port) ~= "function" then
                return nil
        end

        -- FlowTLS 就是一个 sing-box 出站，必须有 sing-box 才能用。
        -- 没有就返回 nil：结果表里没有 type，上游会打
        -- 「丢弃节点：… 找不到可使用二进制。」，比静默消失清楚得多。
        if not H.has_singbox then
                if type(H.log) == "function" then
                        H.log("跳过 FlowTLS 节点，因未安装 Sing-Box 核心。")
                end
                return nil
        end

        local decode = H.url_decode or function(v) return v end

        result.type = "sing-box"
        result.protocol = "flowtls"

        -- 链接格式（与 v2board 的 Helper::buildFlowtlsUri 一一对应）：
        --   flowtls://<password>@<host>:<port>?sni=..&up_mbps=..&down_mbps=..#<名称>
        --
        -- password 在前、host:port 在后，与 anytls:// / hysteria2:// 同构，
        -- 这样各家机场的分享链接生成器不需要为新协议特殊处理。
        local rest = content

        -- 先切出 #名称。名称里允许出现 @ 和 ?，所以必须**先**摘掉，
        -- 否则带 @ 的节点名会把 password 切歪。
        local remarks = ""
        local hash = rest:find("#", 1, true)
        if hash then
                remarks = rest:sub(hash + 1)
                rest = rest:sub(1, hash - 1)
        end
        result.remarks = decode(remarks)

        -- 再切出 ?query
        local params = {}
        local q = rest:find("?", 1, true)
        if q then
                local query = rest:sub(q + 1)
                rest = rest:sub(1, q - 1)
                -- 去掉可能存在的路径分隔符（flowtls://x@h:p/ 这种）
                for _, kv in ipairs(H.split and H.split(query, "&") or {}) do
                        local eq = kv:find("=", 1, true)
                        if eq and eq > 1 then
                                local k = kv:sub(1, eq - 1):lower()
                                local v = decode(kv:sub(eq + 1))
                                -- 同名参数后者覆盖前者，与 URL 解析惯例一致
                                params[k] = v
                        end
                end
        end
        rest = rest:gsub("/+$", "")

        -- 最后切 password@host:port。
        -- 用**最后一个** @ 作分隔：password 理论上可以含 @（虽然生成端会
        -- 做百分号编码），而 host 部分不可能含 @，从右往左找更稳。
        local at
        local idx = 1
        while true do
                local p = rest:find("@", idx, true)
                if not p then break end
                at = p
                idx = p + 1
        end

        if not at then
                -- 没有 password 段：FlowTLS 必须带凭据，直接丢弃
                return nil
        end

        result.password = decode(rest:sub(1, at - 1))
        if result.password == "" then
                return nil
        end

        local hostport = rest:sub(at + 1)
        local address, port = H.parse_host_port(hostport, "443")
        if not address or address == "" then
                return nil
        end
        result.address = address
        result.port = tonumber(port) and tostring(port) or port

        -- 以下字段全部可选，缺省时**不写键**：
        -- PassWall 会把 result 的每个键都写进 UCI，写空串会在界面上
        -- 变成「已填写但为空」，而 flowtls_outbound 只对存在的键做转换，
        -- 不写键才能正确继承核心默认值（例如带宽默认 1000 Mbps）。

        -- SNI 同时用于伪 ClientHello 外观与内层 QUIC 证书校验的 ServerName
        if params.sni and params.sni ~= "" then
                result.sni = params.sni
        elseif params.peer and params.peer ~= "" then
                result.sni = params.peer
        end

        -- 允许不安全：定义与 v2board anytls 的 insecure 完全一致
        --   1 = 是：不校验服务端证书（自签名证书场景）
        --   0 = 否：要求校验证书
        -- 缺失不写键：继承核心历史默认（不校验），兼容旧链接。
        if params.insecure == "1" or params.insecure == "0" then
                result.insecure = params.insecure
        elseif params.allow_insecure == "1" or params.allow_insecure == "0" then
                result.insecure = params.allow_insecure
        end

        -- 三次握手：symbolic（默认）/ none。
        -- 只认这两个值，别的值会让核心启动失败（ParseHandshake 拒绝），
        -- 宁可忽略也不要写进去。
        if params.handshake == "symbolic" or params.handshake == "none" then
                result.handshake = params.handshake
        end

        -- Brutal 带宽（Mbps）。0 或缺失时核心用默认 1000。
        -- 用 tonumber 校验：拼错的字符串写进 UCI 会让 sing-box 拒绝启动。
        for _, key in ipairs({ "up_mbps", "down_mbps" }) do
                local v = tonumber(params[key])
                if v and v > 0 then
                        result[key] = tostring(math.floor(v))
                end
        end

        -- UDP 三态：1 开 / 0 关 / 缺失＝跟随核心默认（开）
        if params.udp == "1" or params.udp == "0" then
                result.udp_enabled = params.udp
        elseif params.udp_enabled == "1" or params.udp_enabled == "0" then
                result.udp_enabled = params.udp_enabled
        end

        -- 明确声明「不用真 TLS」。
        --
        -- FlowTLS 外层是伪 TLS（自签、由 AEAD 保证安全），真 TLS 握手会
        -- 直接失败；而且 tls=1 会让界面展开一整块 TLS 选项（证书校验、
        -- ALPN、uTLS 指纹…），那些字段对 flowtls 全是无效噪音。
        --
        -- 顺带一提 flowtls_outbound.lua 里的 `result.tls = nil` 会在生成
        -- 配置时再兜一次底，这里只是让界面也干净。
        result.tls = "0"

        return result
end

return build
