#!/bin/sh
# 把 FlowTLS × KWall 补丁包打成架构无关的 .ipk（及可选 .apk）单包。
# 用法：
#   ./scripts/pack.sh
#   ./scripts/pack.sh --version 1.14.4-rev.53 --out dist

set -eu

PKGNAME='kwall-flowtls'
APP_DIR=$(cd "$(dirname "$0")/.." && pwd)
REPO_DIR=$(cd "$APP_DIR/.." && pwd)

VERSION=''
OUT=''
APK_TOOL=''
SIGN_KEY=''
ARCH='all'

while [ $# -gt 0 ]; do
	case "$1" in
		--version)  VERSION=$2; shift 2 ;;
		--out)      OUT=$2; shift 2 ;;
		--apk-tool) APK_TOOL=$2; shift 2 ;;
		--sign-key) SIGN_KEY=$2; shift 2 ;;
		-h|--help)  sed -n '2,6p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
		*) echo "未知参数: $1" >&2; exit 1 ;;
	esac
done

[ -n "$VERSION" ] || VERSION=$(cat "$REPO_DIR/VERSION" 2>/dev/null || true)
[ -n "$VERSION" ] || { echo '缺少 --version 且读不到 VERSION' >&2; exit 1; }
[ -n "$OUT" ] || OUT="$APP_DIR/dist"

OUT=$(cd "$OUT" 2>/dev/null && pwd || { mkdir -p "$OUT" && cd "$OUT" && pwd; })
PKGVER=$(printf '%s' "$VERSION" | sed -E 's/^([0-9]+(\.[0-9]+)*)-rev\.([0-9]+)$/\1-r\3/')
case "$PKGVER" in
	*rev*) echo "版本号不符合 <上游版本>-rev.N: $VERSION" >&2; exit 1 ;;
esac

WORK=$(mktemp -d "${TMPDIR:-/tmp}/$PKGNAME.XXXXXX")
trap 'rm -rf "$WORK"' EXIT INT TERM

mkdir -p "$WORK/root"
cp -R "$APP_DIR/root/." "$WORK/root/"

find "$WORK/root" -type d -exec chmod 755 {} +
find "$WORK/root" -type f -exec chmod 644 {} +
chmod 755 "$WORK/root/usr/bin/kwall-flowtls"
chmod 755 "$WORK/root/etc/uci-defaults/95-kwall-flowtls"
chmod 755 "$WORK/root/etc/hotplug.d/iface/99-kwall-flowtls"

for must in \
	usr/bin/kwall-flowtls \
	usr/lib/lua/luci/kwall/flowtls_com.lua \
	usr/lib/lua/luci/kwall/flowtls_outbound.lua \
	usr/lib/lua/luci/kwall/flowtls_log.lua \
	usr/lib/lua/luci/kwall/flowtls_fields.lua \
	usr/lib/lua/luci/kwall/flowtls_subscribe.lua \
	usr/lib/lua/luci/kwall/flowtls_clash.lua \
	etc/uci-defaults/95-kwall-flowtls \
	etc/hotplug.d/iface/99-kwall-flowtls
do
	[ -f "$WORK/root/$must" ] || { echo "打包失败：缺少 $must" >&2; exit 1; }
done

if find "$WORK/root" -type f -size +1M | grep -q .; then
	echo '打包失败：补丁包内不应包含大于 1MB 的二进制文件' >&2
	exit 1
fi

SIZE_KB=$(du -sk "$WORK/root" | awk '{ print $1 }')
mkdir -p "$OUT"
mkdir -p "$WORK/scripts"

cat > "$WORK/scripts/post-install" <<'EOF'
#!/bin/sh
[ -n "${IPKG_INSTROOT:-}" ] && exit 0
/usr/bin/kwall-flowtls apply --quiet 2>/dev/null
/usr/bin/kwall-flowtls verify >/dev/null 2>&1
_rc=$?
if [ "$_rc" -ne 0 ] && [ "$_rc" -ne 2 ]; then
	sleep 1
	/usr/bin/kwall-flowtls apply --quiet 2>/dev/null
	/usr/bin/kwall-flowtls verify >/dev/null 2>&1
	_rc=$?
fi
if [ "$_rc" -eq 1 ]; then
	logger -t kwall-flowtls "post-install: 补丁未完整就位（verify=$_rc），请手动执行 kwall-flowtls apply"
fi
rm -f /tmp/luci-indexcache* 2>/dev/null
rm -rf /tmp/luci-modulecache/* 2>/dev/null
exit 0
EOF

cat > "$WORK/scripts/pre-deinstall" <<'EOF'
#!/bin/sh
[ -n "${IPKG_INSTROOT:-}" ] && exit 0
[ -x /usr/bin/kwall-flowtls ] && /usr/bin/kwall-flowtls uninstall --quiet 2>/dev/null
exit 0
EOF
chmod 755 "$WORK/scripts/post-install" "$WORK/scripts/pre-deinstall"

mkdir -p "$WORK/ipk"
cat > "$WORK/ipk/control" <<EOF
Package: $PKGNAME
Version: $PKGVER
Depends: libc, luci-base, luci-app-kwall
Source: https://github.com/luowei729/FlowTLS
SourceName: $PKGNAME
License: GPL-3.0-only
Section: luci
Section-Priority: 40
Architecture: $ARCH
Installed-Size: $SIZE_KB
Maintainer: luowei729
Description: FlowTLS & Hysteria v1 auth_str compatibility patch for KWall
EOF
cp "$WORK/scripts/post-install" "$WORK/ipk/postinst"
cp "$WORK/scripts/pre-deinstall" "$WORK/ipk/prerm"
chmod 755 "$WORK/ipk/postinst" "$WORK/ipk/prerm"

IPK="$OUT/${PKGNAME}_${PKGVER}_all.ipk"
tar --format=gnu --owner=0 --group=0 -C "$WORK/ipk" -cf - ./control ./postinst ./prerm | gzip -9n > "$WORK/control.tar.gz"
tar --format=gnu --owner=0 --group=0 -C "$WORK/root" -cf - . | gzip -9n > "$WORK/data.tar.gz"
printf '2.0\n' > "$WORK/debian-binary"
# OpenWrt 22.03+ / Kwrt 的 opkg 标准 ipk 格式为外层 tar.gz（而非 Debian ar）
( cd "$WORK" && rm -f "$IPK" && tar --format=gnu --owner=0 --group=0 -cf - ./debian-binary ./control.tar.gz ./data.tar.gz | gzip -9n > "$IPK" )
echo "ipk: $IPK"
