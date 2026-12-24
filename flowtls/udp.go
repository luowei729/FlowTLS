package flowtls

// UDP 会话帧编解码与透明分片重组。
//
// 为什么用双向对称帧格式 + 透明分片：
//   1. FullCone / 单会话多目标：同一条 UDP 会话（同一 sessionID）可能向多个目标
//      发送数据包，也可能收到来自不同远端 IP:Port 的回包（游戏联机、STUN、透明代理）。
//      因此上下行统一携带地址帧（上行=目的地址，下行=真实源地址），彻底杜绝多目标串包。
//   2. 大包防黑洞：外层伪 TCP 为兼容 IPv4/IPv6 路径 MTU 将单包载荷限制在 1200B，
//      扣除 tsubasa 头部与路径报告后单条 datagram 仅剩 ~1089B，直接发送会静默丢弃
//      1200B QUIC Initial 及 1200~1472B 游戏大包。透明分片让单包仍满足路径 MTU，
//      超长包仅需 2 片即可完整送达，且每片都享受 tsubasa 尾部 FEC 保护。
//
// 线上帧格式（客户端 ↔ 服务端完全对称）：
//   fragID == 0（含未分片单包 fragCount == 1）：
//     [0..3]     sessionID  u32 大端
//     [4..5]     packetID   u16 大端（未分片为 0；分片包为非 0）
//     [6]        fragID     u8  当前分片序号（0）
//     [7]        fragCount  u8  总分片数（1..UDPMaxFrags）
//     [8..9]     addrLen    u16 大端（地址帧字节数，>0）
//     [10..10+L) addrFrame  不含 2B 长度前缀的地址帧（由 EncodeAddressFrame/EncodeDomainFrame 编码）
//     [10+L..)   payload    本片载荷
//
//   fragID > 0（后续分片）：
//     [0..3]     sessionID  u32 大端
//     [4..5]     packetID   u16 大端（非 0）
//     [6]        fragID     u8  当前分片序号（1..fragCount-1）
//     [7]        fragCount  u8  总分片数（2..UDPMaxFrags）
//     [8..)      payload    本片载荷

import (
	"encoding/binary"
	"sync"
	"time"
)

const (
	// UDPFragHeaderLen 是每片 UDP 帧固定头长度（sid 4B + pktID 2B + fragID 1B + fragCount 1B）。
	UDPFragHeaderLen = 8
	// UDPMaxFrags 限制单个 UDP 包最多拆分的片数，防止畸形包放大内存占用。
	// 16 片 × ~1080B ≈ 17KB，足以覆盖所有正常游戏/QUIC/DNS/以太网 UDP 报文。
	UDPMaxFrags = 16

	// defragMaxSlots 限制重组器同时缓存的未完成分片包数量，防止丢片或恶意分片耗尽内存。
	defragMaxSlots = 256
	// defragTimeout 是未凑齐分片包的存活上限，超时自动淘汰。
	defragTimeout = 2 * time.Second
)

// UDPFragment 表示解析后的单片 UDP 数据报帧。
type UDPFragment struct {
	Session   uint32
	PacketID  uint16
	FragID    uint8
	FragCount uint8
	AddrFrame []byte // 仅 FragID == 0 时非空
	Payload   []byte
}

// EncodeUDPFragments 将一条完整 UDP 报文（地址帧 + 载荷）按 maxDatagram 切分为 1..UDPMaxFrags 片。
//
// 未超过 maxDatagram 时返回长度为 1 的切片（packetID=0, fragCount=1），不产生额外分片成本；
// 若 maxDatagram 过小连第 0 片头都装不下，或总片数超过 UDPMaxFrags，则返回 (nil, false)。
func EncodeUDPFragments(session uint32, packetID uint16, addrFrame, payload []byte, maxDatagram int) ([][]byte, bool) {
	if len(addrFrame) == 0 || len(addrFrame) > 0xFFFF {
		return nil, false
	}
	firstHead := UDPFragHeaderLen + 2 + len(addrFrame)
	if maxDatagram <= firstHead || maxDatagram <= UDPFragHeaderLen {
		return nil, false
	}

	// 快速路径：单包可直接装下，无需分片。
	if firstHead+len(payload) <= maxDatagram {
		out := make([]byte, firstHead+len(payload))
		binary.BigEndian.PutUint32(out[0:4], session)
		binary.BigEndian.PutUint16(out[4:6], 0) // packetID=0 标识未分片单包
		out[6] = 0
		out[7] = 1
		binary.BigEndian.PutUint16(out[8:10], uint16(len(addrFrame)))
		copy(out[10:10+len(addrFrame)], addrFrame)
		copy(out[firstHead:], payload)
		return [][]byte{out}, true
	}

	// 分片路径：第 0 片携带地址帧，其余片全额装载荷。
	firstCap := maxDatagram - firstHead
	nextCap := maxDatagram - UDPFragHeaderLen
	rem := len(payload) - firstCap
	fragCount := 1 + (rem+nextCap-1)/nextCap
	if fragCount > UDPMaxFrags {
		return nil, false
	}
	// 分片包禁止使用 packetID == 0，避免与单包标记混淆。
	if packetID == 0 {
		packetID = 1
	}

	frags := make([][]byte, fragCount)
	// 构造第 0 片（带地址帧）。
	f0 := make([]byte, firstHead+firstCap)
	binary.BigEndian.PutUint32(f0[0:4], session)
	binary.BigEndian.PutUint16(f0[4:6], packetID)
	f0[6] = 0
	f0[7] = uint8(fragCount)
	binary.BigEndian.PutUint16(f0[8:10], uint16(len(addrFrame)))
	copy(f0[10:10+len(addrFrame)], addrFrame)
	copy(f0[firstHead:], payload[:firstCap])
	frags[0] = f0

	// 构造第 1..fragCount-1 片。
	off := firstCap
	for i := 1; i < fragCount; i++ {
		end := off + nextCap
		if end > len(payload) {
			end = len(payload)
		}
		chunk := payload[off:end]
		fi := make([]byte, UDPFragHeaderLen+len(chunk))
		binary.BigEndian.PutUint32(fi[0:4], session)
		binary.BigEndian.PutUint16(fi[4:6], packetID)
		fi[6] = uint8(i)
		fi[7] = uint8(fragCount)
		copy(fi[UDPFragHeaderLen:], chunk)
		frags[i] = fi
		off = end
	}
	return frags, true
}

// ParseUDPFragment 解析单片 UDP 帧。返回切片共享 buf 底层内存，不额外分配。
func ParseUDPFragment(buf []byte) (UDPFragment, bool) {
	if len(buf) < UDPFragHeaderLen {
		return UDPFragment{}, false
	}
	sid := binary.BigEndian.Uint32(buf[0:4])
	pktID := binary.BigEndian.Uint16(buf[4:6])
	fragID := buf[6]
	fragCount := buf[7]
	if fragCount == 0 || fragCount > UDPMaxFrags || fragID >= fragCount {
		return UDPFragment{}, false
	}
	if fragID == 0 {
		if len(buf) < UDPFragHeaderLen+2 {
			return UDPFragment{}, false
		}
		addrLen := int(binary.BigEndian.Uint16(buf[8:10]))
		if addrLen == 0 || len(buf) < UDPFragHeaderLen+2+addrLen {
			return UDPFragment{}, false
		}
		return UDPFragment{
			Session:   sid,
			PacketID:  pktID,
			FragID:    fragID,
			FragCount: fragCount,
			AddrFrame: buf[10 : 10+addrLen],
			Payload:   buf[10+addrLen:],
		}, true
	}
	return UDPFragment{
		Session:   sid,
		PacketID:  pktID,
		FragID:    fragID,
		FragCount: fragCount,
		Payload:   buf[UDPFragHeaderLen:],
	}, true
}

type defragKey struct {
	session  uint32
	packetID uint16
}

type defragEntry struct {
	created   time.Time
	fragCount uint8
	received  uint8
	addrFrame []byte
	parts     [][]byte
	totalLen  int
}

// UDPDefragger 负责重组乱序到达的 UDP 分片包；单包（fragCount == 1）无锁直通。
type UDPDefragger struct {
	mu      sync.Mutex
	entries map[defragKey]*defragEntry
	nowFn   func() time.Time
}

// NewUDPDefragger 创建一个带默认时钟的 UDP 分片重组器。
func NewUDPDefragger() *UDPDefragger {
	return &UDPDefragger{
		entries: make(map[defragKey]*defragEntry),
		nowFn:   time.Now,
	}
}

// Feed 喂入一条收到的原始 UDP 数据报帧。
//   - 未分片单包直接零锁返回 (session, addrFrame, payload, true)；
//   - 分片包在凑齐全部片后按序拼接返回 (session, addrFrame, payload, true)；
//   - 畸形包或尚未凑齐时返回 ready=false。
func (d *UDPDefragger) Feed(buf []byte) (session uint32, addrFrame, payload []byte, ready bool) {
	f, ok := ParseUDPFragment(buf)
	if !ok {
		return 0, nil, nil, false
	}
	// 单包快速路径：不加锁、不拷贝。
	if f.FragCount == 1 {
		return f.Session, f.AddrFrame, f.Payload, true
	}

	now := d.nowFn()
	key := defragKey{session: f.Session, packetID: f.PacketID}

	d.mu.Lock()
	defer d.mu.Unlock()

	// 顺手淘汰超时槽位，避免丢片导致长期占内存。
	if len(d.entries) > 0 {
		for k, e := range d.entries {
			if now.Sub(e.created) > defragTimeout {
				delete(d.entries, k)
			}
		}
	}

	e, exists := d.entries[key]
	if !exists {
		// 槽位达上限时淘汰最旧的一条，保证内存有严格上界。
		if len(d.entries) >= defragMaxSlots {
			var oldestKey defragKey
			var oldestAt time.Time
			first := true
			for k, item := range d.entries {
				if first || item.created.Before(oldestAt) {
					oldestKey = k
					oldestAt = item.created
					first = false
				}
			}
			delete(d.entries, oldestKey)
		}
		e = &defragEntry{
			created:   now,
			fragCount: f.FragCount,
			parts:     make([][]byte, f.FragCount),
		}
		d.entries[key] = e
	} else if e.fragCount != f.FragCount {
		// packetID 回绕或对端异常：丢弃旧残留并用新分片数重建槽位。
		e = &defragEntry{
			created:   now,
			fragCount: f.FragCount,
			parts:     make([][]byte, f.FragCount),
		}
		d.entries[key] = e
	}

	// 忽略重复分片（防止重复计数导致未凑齐就提前拼包）。
	if e.parts[f.FragID] != nil {
		return 0, nil, nil, false
	}
	// 拷贝出独立切片，避免调用方复用底层接收缓冲区覆盖缓存分片。
	e.parts[f.FragID] = append([]byte(nil), f.Payload...)
	e.totalLen += len(f.Payload)
	if f.FragID == 0 {
		e.addrFrame = append([]byte(nil), f.AddrFrame...)
	}
	e.received++

	if e.received < e.fragCount {
		return 0, nil, nil, false
	}

	// 所有片已到齐：按序号拼接完整载荷并回收槽位。
	delete(d.entries, key)
	if len(e.addrFrame) == 0 {
		return 0, nil, nil, false
	}
	assembled := make([]byte, 0, e.totalLen)
	for _, part := range e.parts {
		assembled = append(assembled, part...)
	}
	return f.Session, e.addrFrame, assembled, true
}
