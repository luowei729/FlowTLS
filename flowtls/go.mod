module github.com/luowei729/flowtls

// 依赖版本必须与 ../sing-box/go.mod **逐字节一致**（见 doc.go 的「依赖铁律」）。
//
// 内层核心已于 rev.29 切换为 tsubasa（internal/stream + cc + fec），
// 不再依赖 sagernet/quic-go 与 sagernet/sing-quic。
//
//   sing-box/go.mod  github.com/sagernet/sing v0.9.7-0.20261023115459-5dc452e537bf
//   sing-box/go.mod  golang.org/x/crypto v0.54.0
//   sing-box/go.mod  golang.org/x/sys v0.47.0
go 1.25.5

require (
	github.com/sagernet/sing v0.9.7-0.20261023115459-5dc452e537bf
	// x/crypto 只被 codec_bench_test.go 用作**对照基准**（ChaCha20-Poly1305 /
	// ChaCha20 / Poly1305）。线上 AEAD 已改成标准库的 AES-128-GCM（wire v3），
	// 生产代码不再引用它。
	golang.org/x/crypto v0.54.0
	golang.org/x/sys v0.47.0
)
