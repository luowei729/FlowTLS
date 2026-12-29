-- FlowTLS × KWall —— Clash YAML 订阅转换扩展（FlowTLS 支持 + Hysteria v1 auth_str 兼容修复）
--
-- 由 /usr/share/kwall/clash_subconverter.lua 在节点类型分发前薄注入调用：
--   1. 修复 KWall 原生 encode_hysteria 只认 node["auth-str"] 而忽略 v2board 下发的
--      node["auth_str"]（下划线），导致所有 Hy1 节点丢失密码并报「TLS 握手失败」的 Bug；
--   2. 支持将 Clash YAML 中的 type: flowtls 节点无损转换为 flowtls:// 链接交由 subscribe.lua 入库。

return function(t, node, H)
	if type(node) ~= "table" then
		return nil
	end

	-- 1) 兼容修复 Hysteria v1：把 auth_str / auth / password 统一回填到 auth-str，
	--    随后返回 nil 让 KWall 原生 encode_hysteria 继续处理其余字段（最小侵入）。
	if t == "hysteria" then
		if (not node["auth-str"] or node["auth-str"] == "") then
			local pw = node["auth_str"] or node.auth or node.password
			if pw and pw ~= "" then
				node["auth-str"] = pw
			end
		end
		return nil
	end

	-- 2) 支持 Clash YAML 中的 FlowTLS 节点转换
	if t ~= "flowtls" and t ~= "flowtls+tls" then
		return nil
	end

	local host_format = H and H.host_format or function(h)
		h = tostring(h or "")
		if h:find(":", 1, true) and not h:match("^%[.*%]$") then
			return "[" .. h .. "]"
		end
		return h
	end
	local urlencode = H and H.urlencode or function(s)
		return tostring(s or ""):gsub("([^%w%-_%.~])", function(c)
			return string.format("%%%02X", string.byte(c))
		end)
	end

	local password = node.password or ""
	if password == "" or not node.server or node.server == "" then
		return 1, "订阅转换 → 丢弃无效 FlowTLS 节点：" .. tostring(node.name or "")
	end

	local port = tostring(node.port or 8443)
	local link = "flowtls://" .. urlencode(password) .. "@" .. host_format(node.server) .. ":" .. port
	local p = {}
	local function add(k, v)
		if v ~= nil and v ~= "" then
			p[#p + 1] = k .. "=" .. urlencode(tostring(v))
		end
	end

	add("sni", node.sni or node.servername or node.peer)
	if node.transport == "tcptls" or node.transport == "h3" or node.transport == "udp" then
		add("transport", node.transport)
	end
	if node.handshake == "symbolic" or node.handshake == "none" then
		add("handshake", node.handshake)
	end
	if node.udp == false or node["udp_enabled"] == false or node["udp_enabled"] == "0" then
		add("udp", "0")
	elseif node.udp == true or node["udp_enabled"] == true or node["udp_enabled"] == "1" then
		add("udp", "1")
	end

	if #p > 0 then
		link = link .. "?" .. table.concat(p, "&")
	end
	return 0, link .. "#" .. urlencode(node.name or "")
end
