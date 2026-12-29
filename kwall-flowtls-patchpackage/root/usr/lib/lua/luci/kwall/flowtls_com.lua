-- FlowTLS × KWall —— 组件更新源改写
--
-- 本文件由 /usr/bin/kwall-flowtls apply 注入到 /usr/lib/lua/luci/kwall/com.lua 执行：
--     local _ok, _f = pcall(dofile, "/usr/lib/lua/luci/kwall/flowtls_com.lua")
--     if _ok and type(_f) == "function" then _f(_M) end
--
-- 作用：
--   1. 关闭 KWall 原生的 pkg_manager = true（否则强制走 opkg，完全不查 GitHub Release）；
--   2. 将 sing-box 远程更新源指向 luowei729/FlowTLS 最新 Release 元数据（tar.gz 压缩包）；
--   3. 若当前安装的 sing-box 不含 with_flowtls 标签（如上游 1.14.10），版本号返回 0.0.0-upstream，
--      确保 KWall「组件更新」立即检测到 FlowTLS 核心并支持一键在线替换。

local META_URL = "https://github.com/luowei729/FlowTLS/releases/latest/download/sing-box-release-api.json"

local FILE_TREE = {
	x86_64      = "amd64",
	x86         = "386",
	aarch64     = "arm64",
	rockchip    = "arm64",
	armv8       = "arm64",
	armv7       = "armv7",
	armv6       = "armv6",
	armv5       = "armv5",
	mips        = "mips%-softfloat",
	mips64      = "mips64%-softfloat",
	mipsel      = "mipsle%-softfloat",
	mips64el    = "mips64le%-softfloat",
	riscv64     = "riscv64",
	loongarch64 = "loong64",
	ppc64le     = "ppc64le",
	s390x       = "s390x",
}

-- 保留完整 sing-box version 输出（供 KWall get_singbox_tags 解析 Tags），仅改写首行版本号：
-- 未含 with_flowtls 时将首行置为 0.0.0-upstream 强制提示更新至 FlowTLS 核心；
-- 已含 with_flowtls 时将 -rev.N 转为 -rN 兼容 KWall 版本比较。
local CMD_VERSION = "version | awk 'BEGIN{n=0;ft=0}{l[++n]=$0;if($0~/with_flowtls/)ft=1}END{for(i=1;i<=n;i++){if(i==1){if(!ft){print \"sing-box version 0.0.0-upstream\"}else{gsub(/-rev\\./,\"-r\",l[i]);print l[i]}}else{print l[i]}}}'"

return function(_M)
	if type(_M) ~= "table" then
		return
	end
	local sb = _M["sing-box"]
	if type(sb) ~= "table" then
		return
	end

	-- 关键：必须关闭 pkg_manager，KWall 的 api.to_check 才会走 GitHub Release 下载逻辑
	sb.pkg_manager = false
	sb.pkg_name = nil
	sb.repo = "luowei729/FlowTLS"
	sb.zipped = true
	sb.zipped_suffix = "tar.gz"
	sb.get_url = function()
		return META_URL
	end
	sb.cmd_version = CMD_VERSION
	sb.match_fmt_str = "linux%%-%s"
	sb.file_tree = FILE_TREE
end
