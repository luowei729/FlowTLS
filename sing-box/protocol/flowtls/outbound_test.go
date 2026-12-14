package flowtls

import (
	"testing"

	"github.com/sagernet/sing-box/option"
)

// TestAllowInsecureFromOptions 钉住 FlowTLS 出站 insecure 选项的三态语义，
// 与 v2board anytls 的定义一致：true=不校验证书，false=要求校验证书；
// 未填（nil）保持历史默认（不校验）以兼容旧配置。
func TestAllowInsecureFromOptions(t *testing.T) {
	if !allowInsecureFromOptions(option.FlowTLSOutboundOptions{}) {
		t.Fatal("未配置 insecure 时应保持历史默认（不校验证书）")
	}
	yes, no := true, false
	if !allowInsecureFromOptions(option.FlowTLSOutboundOptions{Insecure: &yes}) {
		t.Fatal("insecure=true 应表示允许不安全/不校验证书")
	}
	if allowInsecureFromOptions(option.FlowTLSOutboundOptions{Insecure: &no}) {
		t.Fatal("insecure=false 应表示要求校验证书")
	}
}
