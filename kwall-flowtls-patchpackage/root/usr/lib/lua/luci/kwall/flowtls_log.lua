-- FlowTLS × KWall —— 客户端调试日志开关
--
-- 通过在持久分区创建 /etc/kwall-flowtls-log.on 按需开启客户端 warn/debug 日志，
-- 日志本身落盘至 /tmp 内存盘，不磨损路由器 flash；未建开关文件时完全透传原配置。

return function(orig)
	if type(orig) ~= "function" then
		return nil
	end

	local LOG_ON   = "/etc/kwall-flowtls-log.on"
	local LOG_FILE = "/tmp/etc/kwall/flowtls-client.log"
	local LVL_FILE = "/etc/kwall-flowtls-log-level"

	local function exists(path)
		local f = io.open(path, "r")
		if f then f:close() return true end
		return false
	end

	local function level()
		local f = io.open(LVL_FILE, "r")
		if not f then return "warn" end
		local v = f:read("*l")
		f:close()
		v = type(v) == "string" and v:gsub("%s", ""):lower() or ""
		if v == "info" or v == "debug" or v == "trace" or v == "warn" then
			return v
		end
		return "warn"
	end

	return function(...)
		local var = ...
		if exists(LOG_ON) and type(var) == "table" then
			if var["log"] ~= "1" then
				var["log"] = "1"
				var["logfile"] = LOG_FILE
				var["loglevel"] = level()
			end
		end
		return orig(...)
	end
end
