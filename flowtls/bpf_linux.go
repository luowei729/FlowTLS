//go:build linux

package flowtls

// 本文件在 Linux 上通过 SO_ATTACH_FILTER 把经典 BPF 字节码挂载到 AF_PACKET fd。
//
// 为什么直接用 syscall.Syscall6(SYS_SETSOCKOPT) + syscall.SockFprog：
//   - 标准库 syscall 已内置 SockFilter / SockFprog，无需引入 golang.org/x/sys
//     （AGENTS 约束 10）。
//   - 挂载失败只记 Warn 不阻断建连：上层仍有完整端口/四元组过滤兜底，保证在
//     受限容器或极老内核上也能降级正常工作。

import (
	"os"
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
	_, _, errno := syscall.Syscall6(
		syscall.SYS_SETSOCKOPT,
		uintptr(fd),
		uintptr(syscall.SOL_SOCKET),
		uintptr(syscall.SO_ATTACH_FILTER),
		uintptr(unsafe.Pointer(&prog)),
		unsafe.Sizeof(prog),
		0,
	)
	if errno != 0 {
		return os.NewSyscallError("setsockopt SO_ATTACH_FILTER", errno)
	}
	return nil
}
