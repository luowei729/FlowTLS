//go:build linux

package flowtls

// 本文件在 Linux 上通过 SO_ATTACH_FILTER 把经典 BPF 字节码挂载到 AF_PACKET fd。
//
// 为什么用 syscall.SetsockoptString 而不是直接调 syscall.SYS_SETSOCKOPT：
//   - linux/386 上 Go 标准库 syscall 不导出 SYS_SETSOCKOPT（32 位 x86 走 socketcall），
//     直接引用会导致 linux/386 与 linux/386/softfloat 交叉编译失败；
//   - syscall.SetsockoptString 在全部 Linux 架构（含 386/s390x/mips/arm/arm64/amd64）
//     上统一封装了 setsockopt/socketcall 细节，且不引入 golang.org/x/sys（AGENTS 约束 10）。
//   - 挂载失败只记 Warn 不阻断建连：上层仍有完整端口/四元组过滤兜底。

import (
	"os"
	"runtime"
	"syscall"
	"unsafe"
)

// bpfFilterEnabled 决定是否为 AF_PACKET 挂载内核 cBPF 过滤器。
//
// 默认开启：在 1 核 ARM 云主机上可把无关流量（回源 TCP、自己发出的伪包、本机其他服务）
// 直接挡在内核态，避免数万次/秒无效 recvfrom 与堆拷贝。
// 保留环境变量作为 A/B 测速与紧急回退旋钮：
//
//	FLOWTLS_BPF=0  关闭（回退到用户态过滤）
func bpfFilterEnabled() bool {
	v, ok := os.LookupEnv("FLOWTLS_BPF")
	if !ok {
		return true
	}
	return v != "0" && v != "false"
}

// attachBPF 把构造好的 cBPF 指令数组挂载到指定 socket fd。
func attachBPF(fd int, insns []bpfInsn) error {
	if len(insns) == 0 {
		return nil
	}
	// bpfInsn 与 syscall.SockFilter 内存布局逐字节一致（Code u16, Jt u8, Jf u8, K u32），
	// 显式转换一遍避免依赖 unsafe 强转切片头，且长度最多二十来条，开销可忽略。
	filters := make([]syscall.SockFilter, len(insns))
	for i, in := range insns {
		filters[i] = syscall.SockFilter{
			Code: in.Code,
			Jt:   in.Jt,
			Jf:   in.Jf,
			K:    in.K,
		}
	}
	prog := syscall.SockFprog{
		Len:    uint16(len(filters)),
		Filter: &filters[0],
	}
	raw := unsafe.Slice((*byte)(unsafe.Pointer(&prog)), unsafe.Sizeof(prog))
	err := syscall.SetsockoptString(fd, syscall.SOL_SOCKET, syscall.SO_ATTACH_FILTER, string(raw))
	// 确保 filters 在 setsockopt 内核读取完之前不会被 GC 回收。
	runtime.KeepAlive(filters)
	if err != nil {
		return os.NewSyscallError("setsockopt SO_ATTACH_FILTER", err)
	}
	return nil
}
