-- FlowTLS × KWall —— 出站字段补全
--
-- 本文件由 /usr/bin/kwall-flowtls apply 注入到 /usr/lib/lua/luci/kwall/util_sing-box.lua，
-- 通过包装全局函数 gen_outbound 拦截 flowtls 节点，对其它所有协议原样透传零影响。

return function(orig)
	if type(orig) ~= "function" then
		return nil
	end

	local function str(v)
		if type(v) ~= "string" or v == "" then return nil end
		return v
	end

	return function(flag, node, tag, proxy_table, no_run_override)
		local result = orig(flag, node, tag, proxy_table, no_run_override)

		if type(result) ~= "table" or result.type ~= "flowtls" then
			return result
		end

		-- 清理 KWall 通用逻辑注入的非 FlowTLS 字段，避免 sing-box 报 unknown field
		result.tls = nil
		result.multiplex = nil
		result.transport = nil
		result.udp_over_tcp = nil
		result.packet_encoding = nil

		-- 认证口令（外层 AEAD 密钥及 ISN 标记派生源）
		result.password = node.password

		-- 源端口与 ISN 标记交由核心自动动态分配/派生
		result.source_port = nil
		result.ip_id_mark = nil

		-- 伪 ClientHello 的 SNI
		result.sni = str(node.sni)

		-- 传输伪装模式：tcptls（默认）/ h3（QUIC/HTTP3 + SNI）/ udp（纯加密 UDP）
		if node.flowtls_transport == "tcptls" or node.flowtls_transport == "h3" or node.flowtls_transport == "udp" then
			result.transport = node.flowtls_transport
		end

		-- tsubasa 内层已移除 QUIC/TLS 与手工限速，清理历史残留字段
		result.insecure = nil
		result.handshake = str(node.handshake)
		result.iptables_mode = nil
		result.max_cwnd = nil
		result.up_mbps = nil
		result.down_mbps = nil

		-- UDP 三态：留空跟随核心默认（开启），1=开，0=关
		if node.udp_enabled == "1" then
			result.udp_enabled = true
		elseif node.udp_enabled == "0" then
			result.udp_enabled = false
		end

		return result
	end
end
