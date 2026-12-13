//go:build linux && (amd64 || arm64 || riscv64 || loong64 || ppc64 || ppc64le || s390x || mips64 || mips64le)

package flowtls

// msgHdr 是 64 位 Linux 内核 struct msghdr 的精确布局（56 字节）。
//
// 必须与 32 位分开定义：64 位架构的指针和 size_t 均为 8 字节，
// Namelen 与 Flags 之后各有 4 字节对齐填充；若套用到 32 位架构（linux/arm、
// linux/386），msg_iov 偏移会落到全零填充上，sendmmsg/recvmmsg 直接失效。
type msgHdr struct {
	Name       uintptr // void *msg_name
	Namelen    uint32  // socklen_t msg_namelen
	_          [4]byte // 8 字节对齐填充
	Iov        uintptr // struct iovec *msg_iov
	Iovlen     uintptr // size_t msg_iovlen
	Control    uintptr // void *msg_control
	Controllen uintptr // size_t msg_controllen
	Flags      int32   // int msg_flags
	_          [4]byte // 尾部对齐填充
}

// mmsgHdr 是 64 位 Linux struct mmsghdr（64 字节）：msghdr(56) + msg_len(4) + pad(4)。
type mmsgHdr struct {
	Hdr    msgHdr
	MsgLen uint32
	_      [4]byte // 对齐到 8 字节
}

// iovec 是 64 位 Linux struct iovec（16 字节）。
type iovec struct {
	Base uintptr
	Len  uintptr
}
