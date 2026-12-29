-- FlowTLS × KWall —— 订阅分享链接解析（flowtls://）
--
-- 由 /usr/share/kwall/subscribe.lua 的 processData() 开头薄注入调用：
--   返回 nil    —— 非 flowtls，让 KWall 继续原有分支；
--   返回 result —— 是 flowtls，直接返回 UCI 字段表。

local function build(szType, content, result, H)
	if szType ~= "flowtls" and szType ~= "flowtls+tls" then
		return nil
	end

	if type(H) ~= "table" or type(H.parse_host_port) ~= "function" then
		return nil
	end

	if not H.has_singbox then
		if type(H.log) == "function" then
			H.log("跳过 FlowTLS 节点，因未安装 Sing-Box 核心。")
		end
		return nil
	end

	local decode = H.url_decode or function(v) return v end

	result.type = "sing-box"
	result.protocol = "flowtls"

	local rest = content

	local remarks = ""
	local hash = rest:find("#", 1, true)
	if hash then
		remarks = rest:sub(hash + 1)
		rest = rest:sub(1, hash - 1)
	end
	result.remarks = decode(remarks)

	local params = {}
	local q = rest:find("?", 1, true)
	if q then
		local query = rest:sub(q + 1)
		rest = rest:sub(1, q - 1)
		for _, kv in ipairs(H.split and H.split(query, "&") or {}) do
			local eq = kv:find("=", 1, true)
			if eq and eq > 1 then
				local k = kv:sub(1, eq - 1):lower()
				local v = decode(kv:sub(eq + 1))
				params[k] = v
			end
		end
	end
	rest = rest:gsub("/+$", "")

	-- 从右往左找最后一个 @，防止 password 内含 @ 切错
	local at
	local idx = 1
	while true do
		local p = rest:find("@", idx, true)
		if not p then break end
		at = p
		idx = p + 1
	end
	if not at then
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

	if params.sni and params.sni ~= "" then
		result.sni = params.sni
	elseif params.peer and params.peer ~= "" then
		result.sni = params.peer
	end

	if params.transport == "tcptls" or params.transport == "h3" or params.transport == "udp" then
		result.flowtls_transport = params.transport
	end

	if params.handshake == "symbolic" or params.handshake == "none" then
		result.handshake = params.handshake
	end

	if params.udp == "1" or params.udp == "0" then
		result.udp_enabled = params.udp
	elseif params.udp_enabled == "1" or params.udp_enabled == "0" then
		result.udp_enabled = params.udp_enabled
	end

	result.tls = "0"
	return result
end

return build
