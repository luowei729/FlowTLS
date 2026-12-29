-- FlowTLS × KWall —— 节点配置界面扩展
--
-- 必须通过 loadfile + setfenv(getfenv(1)) 加载，确保继承 KWall CBI 环境的
-- translate / Value / ListValue，否则会导致界面字段无法渲染。

local ERR_FILE = "/tmp/kwall-flowtls-ui.err"

local function report(err)
	local msg = "FlowTLS 节点界面扩展失败：" .. tostring(err)
	pcall(function()
		local f = io.open(ERR_FILE, "w")
		if f then
			f:write(msg, "\n")
			f:close()
		end
	end)
	pcall(function()
		local sys = require "luci.sys"
		sys.call("logger -t kwall-flowtls " .. string.format("%q", msg))
	end)
end

local function build(m, s, s1)
	if type(s) ~= "table" or type(s.fields) ~= "table" then
		return
	end

	local tr = _G.translate
	if type(tr) ~= "function" then
		local ok, i18n = pcall(require, "luci.i18n")
		tr = (ok and type(i18n.translate) == "function") and i18n.translate
			or function(text) return text end
	end

	local proto = s.fields["protocol"]
	if not proto then
		return
	end
	proto:value("flowtls", "FlowTLS")

	-- KWall 的共享字段（address/port/domain_resolver/domain_strategy/password）
	-- 在本模块执行前已完成 depends 循环登记，此处必须为 flowtls 补挂 depends。
	for _, name in ipairs({
		"address", "port", "domain_resolver", "domain_strategy", "password"
	}) do
		local f = s.fields[name]
		if f and type(f.depends) == "function" then
			f:depends({ protocol = "flowtls" })
		end
	end

	local function opt(class, name, title, desc, extra)
		local o = s:option(class, name, title, desc)
		if o then
			local cond = { protocol = "flowtls" }
			if type(extra) == "table" then
				for k, v in pairs(extra) do
					cond[k] = v
				end
			end
			o:depends(cond)
		end
		return o
	end

	local o

	local okCbi, cbi = pcall(require, "luci.cbi")
	if okCbi and type(cbi) == "table" and type(cbi.DummyValue) == "function" then
		local note = s:option(cbi.DummyValue, tr("密码怎么填"),
			tr("填服务端分给这台设备的那一条密码。密码必须一字不差 —— 它同时决定隧道的加密密钥与 ISN 标记。"))
		if note and type(note.depends) == "function" then
			note:depends({ protocol = "flowtls" })
		end
	end

	o = opt(Value, "sni", tr("SNI"),
		tr("伪 ClientHello 的 SNI（外层外观）。"))

	o = opt(ListValue, "flowtls_transport", tr("传输伪装"),
		tr("tcptls 为默认 FakeTCP + TLS 1.3；h3 为 RFC 9001 QUIC/HTTP3 (带 SNI)；udp 为纯加密 UDP (无 QUIC 特征，绕过 QUIC 阻断)。"))
	if o then
		o.default = "tcptls"
		o:value("tcptls", "TCP/TLS (FakeTCP 默认)")
		o:value("h3", "H3 (QUIC/HTTP3 + SNI)")
		o:value("udp", "UDP (纯加密 无 QUIC 特征)")
	end

	o = opt(ListValue, "handshake", tr("握手方式"),
		tr("symbolic 是标准三次握手（默认）。none 只在链路无状态检查时可用，会导致严格 NAT 丢包。"))
	if o then
		o.default = "symbolic"
		o:value("symbolic", "Symbolic")
		o:value("none", "None")
	end

	o = opt(ListValue, "udp_enabled", tr("UDP"),
		tr("留空＝跟随核心默认（开启）。开启后 UDP/游戏流量经 tsubasa 隧道传输并享尾部 FEC 抗丢包。"))
	if o then
		o.default = ""
		o:value("", tr("跟随核心默认（开启）"))
		o:value("1", tr("开启"))
		o:value("0", tr("关闭"))
	end
end

return function(m, s, s1)
	local ok, err = xpcall(function()
		build(m, s, s1)
	end, function(e)
		return tostring(e) .. "\n" .. debug.traceback()
	end)
	if not ok then
		report(err)
	end
end
