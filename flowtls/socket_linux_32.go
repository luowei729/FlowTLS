//go:build linux && (386 || arm || mips || mipsle)

package flowtls

// msgHdr 是 32 位 Linux 内核 struct msghdr 的精确布局（28 字节）。
//
// 32 位架构指针与 size_t 均为 4 字节，结构体紧凑无任何对齐填充。
// 之前共用 64 位布局时，linux/arm（OpenWrt ARMv7 路由器）与 linux/386
// 的 sendmmsg/recvmmsg 会把偏移 8 处的填充读成 NULL iov，数据面直接瘫痪。
type msgHdr struct {
	Name       uintptr // void *msg_name
	Namelen    uint32  // socklen_t msg_namelen
	Iov        uintptr // struct iovec *msg_iov
	Iovlen     uintptr // size_t msg_iovlen
	Control    uintptr // void *msg_control
	Controllen uintptr // size_t msg_controllen
	Flags      int32   // int msg_flags
}

// mmsgHdr 是 32 位 Linux struct mmsghdr（32 字节）：msghdr(28) + msg_len(4)。
type mmsgHdr struct {
	Hdr    msgHdr
	MsgLen uint32
}

// iovec 是 32 位 Linux struct iovec（8 字节）。
type iovec struct {
	Base uintptr
	Len  uintptr
}
