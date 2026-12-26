package flowtls

// 本文件是 legacy-rust:src/faketcp/codec.rs（前 300 行）的逐函数翻译。
//
// 对应关系：
//
//	REC_HANDSHAKE / REC_CCS / REC_APPDATA   → RecHandshake / RecCCS / RecAppData
//	PROTOCOL_VERSION                        → ProtocolVersion
//	AUTH_ID_LEN / FIRST_HEADER_LEN          → AuthIDLen / FirstHeaderLen
//	TlsRecord                               → TlsRecord
//	Obfs::{new_client,new_server}           → NewClientCodec / NewServerCodec
//	Obfs::mark_established                  → MarkEstablished
//	Obfs::auth_id                           → AuthID
//	Obfs::{seal,seal_into}                  → Seal / SealInto
//	Obfs::{open,open_first}                 → Open / OpenFirst
//	parse_first_header                      → ParseFirstHeader
//	parse_records                           → ParseRecords
//
// ClientHello / ServerHello 的构造在 handshake.go（对应 codec.rs 后半）。

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	mrand "math/rand/v2"
	"sync/atomic"
)

// TLS 记录类型常量
const (
	RecHandshake uint8 = 0x16
	RecCCS       uint8 = 0x14
	RecAppData   uint8 = 0x17
)

// ProtocolVersion 是线上协议版本。
//
// v1（无版本位、单密码、解密成功即鉴权）从未发布，直接废弃，不做兼容。
// v2 引入两个变化：
//  1. 每条连接的首包明文携带版本号与用户标识（支持多用户）；
//  2. 版本号参与 AAD，跨版本重放/混淆解不开。
//
// v3 只改了一件事：**外层 AEAD 从 ChaCha20-Poly1305 换成 AES-128-GCM**。
// 换算法的理由是可量化的（见 codec_bench_test.go 的实测）：
//
//	                amd64      ARM(有 aes+pmull)
//	ChaCha20-Poly   1959ns     6753ns
//	AES-128-GCM      828ns     1305ns      ← 快 2.4× / 5.2×
//
// 版本号必须跟着升：v2 的包在 v3 的密钥/算法下一定认证失败，
// 这是设计意图（AGENTS.md 约束 1），不是兼容性事故。
// 开发阶段只维护 v3，**不做多版本共存**。
const ProtocolVersion uint8 = 3

// AuthIDLen 是用户身份标识长度。
//
// 16 字节从密码独立派生，明文出现在首包。
// 选 16 而不是 32：多用户表里 2^128 空间足够避免碰撞，首包开销少 16 字节；
// 且与 AEAD 密钥无派生关系，泄露它也推不出密钥。
const AuthIDLen = 16

// FirstHeaderLen 是首包明文头长度：version(1) + authID(16)。
const FirstHeaderLen = 1 + AuthIDLen

// TLS 记录头的固定开销：type(1) + version(2) + length(2)。
const tlsRecordHeaderLen = 5

// AEAD 的附加开销：nonce(12) + tag(16)。
const aeadOverhead = 12 + 16

// TlsRecord 是一条解析出来的 TLS 记录视图。
type TlsRecord struct {
	Type    uint8
	Version uint16
	Payload []byte
}

// Codec 是外层伪装编解码器，持有密码派生出的 AEAD 密钥与用户身份标识。
//
// 与 Rust `Obfs` 一一对应。并发安全：只有 atomic 字段与只读密钥。
type Codec struct {
	aead cipher.AEAD

	// authID 是该用户的明文身份标识，服务端靠它查表选密钥。
	//
	// 与 AEAD 密钥用**不同的 HKDF info** 派生，两者在密码学上无关：
	// 即使抓包拿到 authID，也无法借此解开任何密文。
	authID [AuthIDLen]byte
	// chKey 是 ClientHello 鉴权密钥（32 字节），用于计算/校验 legacy_session_id
	// 里的 HMAC-SHA256 标签。与 AEAD 密钥、authID 用不同 HKDF info 派生，互不相关。
	chKey [32]byte
	// noncePrefix 是发送侧 nonce 的 4 字节固定前缀，进程启动时随机生成。
	// 与下面的 64 位计数器拼成 12 字节 nonce：同一密钥下计数器严格单调，
	// nonce 永不重复。
	//
	// **计数器初值也必须是随机的**（见 nonceCtrInit）：只用 4 字节前缀
	// 区分不同进程时，每条连接（客户端每次重连都会新建 codec）只有
	// 2^32 种前缀。N 次重连后撞前缀的概率约 N²/2³³ —— 一万次约 1.2%，
	// 十万次几乎必然，而两边都是从 0 开始计数，撞前缀就等于 GCM nonce
	// 复用（可恢复明文与认证密钥）。把随机性扩到 12 字节后碰撞概率
	// 降到 2⁻⁹⁶ 量级。
	noncePrefix [4]byte
	// sendCtr 是发送侧 nonce 计数器。
	//
	// 原实现每包取 12 字节随机数：在 11000 pps 下是纯粹的用户态浪费。
	// AEAD 的安全性只要求「同一密钥下 nonce 不重复」，递增计数器完全满足。
	sendCtr atomic.Uint64
	// sendFirstHeader 表示发送时是否需要携带首包头（版本 + authID）。
	//
	// 只有**客户端**需要：服务端总是先收后发，首包方向固定是客户端→服务端。
	sendFirstHeader bool
	// established 表示对端是否已证明能解我们的包。
	//
	// 初始 false：客户端在收到服务端第一个成功解密的包之前，**每个包都带**
	// 首包头。不能改成「只发一次」：QUIC Initial 丢包重传会产生新记录，
	// 如果只在第一份上带首包头，后续重传的包服务端就无法识别用户、
	// 全部静默丢弃，表现为「客户端一直在重传、服务端完全没反应」。
	established atomic.Bool
}

// Codec.aead 的类型是标准库 cipher.AEAD，它恰好只用到三个方法：
//
//	Seal(dst, nonce, plaintext, additionalData) []byte
//	Open(dst, nonce, ciphertext, additionalData) ([]byte, error)
//	Overhead() int
//
// 不自定义最小接口了：线上只有 AES-128-GCM 一种实现（wire v3），
// 自定义接口只会多一层「有没有别的实现」的误导。
//
// Go 1.24+ 的 AES-GCM 在 amd64 走 AES-NI+PCLMUL、在 ARMv8 走 aes+pmull
// 硬件指令，无需任何第三方实现。

// NewClientCodec 构建客户端侧编解码器。
//
// 发送时会在「确认服务端可通」之前带上首包头（版本 + authID）。
func NewClientCodec(password string) (*Codec, error) {
	c := deriveCodec(password)
	c.sendFirstHeader = true
	// 客户端占计数器低半区（见 nonceCtrInit）。
	c.sendCtr.Store(nonceCtrInit(false))
	return c, nil
}

// NewServerCodec 构建服务端侧编解码器。
//
// 服务端从不携带首包头：它总是先收到客户端的首包才知道对方是谁。
func NewServerCodec(password string) (*Codec, error) {
	c := deriveCodec(password)
	c.sendFirstHeader = false
	// 服务端不需要「等待确认」，直接置位避免多一次判断
	c.established.Store(true)
	// 服务端占计数器高半区（见 nonceCtrInit）。
	c.sendCtr.Store(nonceCtrInit(true))
	return c, nil
}

// nonceCtrInit 生成发送侧 nonce 计数器的初始值。
//
// 两个要求：
//
//  1. **随机起点**：每条连接（客户端每次重连新建 codec）都从随机值起算，
//     把 nonce 的随机性从 32 位（仅前缀）扩到 96 位。只靠 4 字节前缀时，
//     一万次重连撞前缀的概率约 1.2%，那等于 GCM nonce 复用。
//  2. **方向隔离**：两端用同一个 AEAD 密钥（同一个 password 派生），
//     如果两个方向的计数器区间可能重叠，同一前缀下就会撞 nonce。
//     服务端固定用高半区（最高位置 1）、客户端固定用低半区（最高位置 0），
//     两个方向永远不可能碰。计数器回绕需要 2⁶³ 个包，按 10 万 pps
//     算也要 290 万年，实际不可达。
func nonceCtrInit(server bool) uint64 {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		// crypto/rand 在 Linux/Windows 上不会失败；真失败时退回数学随机，
		// 至少保证进程能起来（随机起点只需不可预测，不要求密码学强度）。
		binary.BigEndian.PutUint64(b[:], uint64(mrand.Uint32())<<32|uint64(mrand.Uint32()))
	}
	v := binary.BigEndian.Uint64(b[:])
	if server {
		v |= 1 << 63
	} else {
		v &^= 1 << 63
	}
	return v
}

// hkdfSalt 是本协议所有 HKDF 派生的公共 salt。
//
// **单一真源**：AEAD 密钥、authID、ip_id_mark 三处都用它，只靠 info
// 字符串区分。将来若要改 salt（就是改 wire format 的兼容性），
// 只改这一个常量即可，不会因为漏改某一处而出现「密钥换了、标记没换」
// 这种极难定位的故障。
const hkdfSalt = "flowtls-faketcp-v3"

// deriveCodec 由用户密码派生 AEAD 密钥与身份标识。
//
// 两个派生值用不同的 info 标签，保证互不可推导：
//   - aead key：真正的加密密钥（AES-128，16 字节）
//   - auth id ：明文身份标识，只用于服务端查表
func deriveCodec(password string) *Codec {
	// HKDF-SHA256，salt = hkdfSalt
	//
	// v3 同时改了 salt 与 info 标签：既然版本号已经变了，
	// 就没有任何理由让新旧实现共用同一份派生上下文。
	key, err := hkdf.Key(sha256.New, []byte(password), []byte(hkdfSalt),
		"flowtls faketcp aead key v3", 16)
	if err != nil {
		// hkdf.Key 只在参数非法时失败；长度固定 16，实际不可能触发。
		panic("flowtls: hkdf aead key: " + err.Error())
	}
	authID, err := hkdf.Key(sha256.New, []byte(password), []byte(hkdfSalt),
		"flowtls faketcp auth id v3", AuthIDLen)
	if err != nil {
		panic("flowtls: hkdf auth id: " + err.Error())
	}
	chKey, err := hkdf.Key(sha256.New, []byte(password), []byte(hkdfSalt),
		"flowtls clienthello auth v1", 32)
	if err != nil {
		panic("flowtls: hkdf clienthello auth key: " + err.Error())
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		panic("flowtls: aes.NewCipher: " + err.Error())
	}
	// 标准库 NewGCM 用 12 字节 nonce、16 字节 tag，
	// 与 v2 的 nonce/tag 长度完全一致，因此记录布局不变。
	aead, err := cipher.NewGCM(block)
	if err != nil {
		panic("flowtls: cipher.NewGCM: " + err.Error())
	}
	c := &Codec{aead: aead}
	copy(c.authID[:], authID)
	copy(c.chKey[:], chKey)
	// nonce 前缀只需一次随机，之后全部走计数器
	c.noncePrefix = newNoncePrefix()
	return c
}

// CloneEstablished 浅克隆一个服务端已建立态编解码器（复用只读 AEAD 密钥，
// 分配独立 nonce 前缀与计数器，供 H3 模式新会话直接走 1-RTT 稳态发送）。
func (c *Codec) CloneEstablished() *Codec {
	cp := &Codec{
		aead:            c.aead,
		authID:          c.authID,
		chKey:           c.chKey,
		sendFirstHeader: false,
		noncePrefix:     newNoncePrefix(),
	}
	cp.sendCtr.Store(nonceCtrInit(true))
	cp.established.Store(true)
	return cp
}

// SealRawInto 直接输出不含 5B TLS 记录头的稳态密文（nonce(12B) + AES-128-GCM + tag(16B)），
// 专供 H3 模式 QUIC 1-RTT Short Header 封装（与 Open() 输入格式完全一致）。
func (c *Codec) SealRawInto(out []byte, plaintext []byte) []byte {
	return c.sealRawIntoWith(out, plaintext, false)
}

// SealFirstRawInto 直接输出不含 5B TLS 记录头的首包密文（ver(1B) + authID(16B) + nonce(12B) + 密文+tag），
// 专供 H3 模式 QUIC v1 Initial 首包封装（与 OpenFirst() 输入格式完全一致）。
func (c *Codec) SealFirstRawInto(out []byte, plaintext []byte) []byte {
	return c.sealRawIntoWith(out, plaintext, true)
}

func (c *Codec) sealRawIntoWith(out []byte, plaintext []byte, first bool) []byte {
	nonce := c.nextNonce()
	headerLen := 0
	if first {
		headerLen = FirstHeaderLen
	}
	bodyLen := headerLen + 12 + len(plaintext) + 16
	if cap(out) < bodyLen {
		out = make([]byte, bodyLen)
	} else {
		out = out[:bodyLen]
	}
	pos := 0
	if first {
		out[0] = ProtocolVersion
		copy(out[1:1+AuthIDLen], c.authID[:])
		pos = FirstHeaderLen
	}
	copy(out[pos:pos+12], nonce[:])
	pos += 12
	aad := c.aad(first)
	aadLen := 1
	if first {
		aadLen = 1 + AuthIDLen
	}
	c.aead.Seal(out[pos:pos], nonce[:], plaintext, aad[:aadLen])
	return out
}

// MarkEstablished 标记对端已证明能解开我们的包（客户端收到第一个服务端包时
// 调用）。之后发送不再携带首包头。
func (c *Codec) MarkEstablished() { c.established.Store(true) }

// IsEstablished 返回本端是否已确认对端可达（稳态收包可跳过 OpenFirst 尝试）。
func (c *Codec) IsEstablished() bool { return c.established.Load() }

// AuthID 返回该用户的明文身份标识（服务端建表用）。
func (c *Codec) AuthID() [AuthIDLen]byte { return c.authID }

// ClientHelloKey 返回用于 ClientHello session_id HMAC 鉴权的 32 字节密钥。
func (c *Codec) ClientHelloKey() [32]byte { return c.chKey }

// nextNonce 取下一个发送 nonce：4 字节固定前缀 + 8 字节递增计数器（大端）。
func (c *Codec) nextNonce() [12]byte {
	ctr := c.sendCtr.Add(1) - 1
	var nonce [12]byte
	copy(nonce[:4], c.noncePrefix[:])
	binary.BigEndian.PutUint64(nonce[4:], ctr)
	return nonce
}

// Seal 把一个 QUIC 数据报封装为 TLS ApplicationData 记录。
//
// 首包带 version + authID，后续包只带 nonce。
// 返回新分配的切片（热路径请用 SealInto 复用缓冲）。
func (c *Codec) Seal(plaintext []byte) []byte {
	out := make([]byte, 0, tlsRecordHeaderLen+FirstHeaderLen+aeadOverhead+len(plaintext))
	return c.SealInto(out, plaintext)
}

// SealInto 封装并写入调用方提供的缓冲（可反复复用，不分配）。
//
// 首包：`17 03 03 len(2) | ver(1) | authID(16) | nonce(12) | 密文+tag(16)`
// 后续：`17 03 03 len(2) | nonce(12) | 密文+tag(16)`
//
// 语义与 Rust `seal_into` 一致：把 out 调整到所需长度并从偏移 0 覆写。
func (c *Codec) SealInto(out []byte, plaintext []byte) []byte {
	// 用 Load 而不是 swap：要的是「是否已经确认可达」这个持续状态，
	// 不是「是不是第一次调用」。首包丢了重传时仍然要带首包头。
	first := c.sendFirstHeader && !c.established.Load()
	return c.sealIntoWith(out, plaintext, first)
}

// SealFirstInto 显式按「首包」封装（测试与特殊场景用）。
func (c *Codec) SealFirstInto(out []byte, plaintext []byte) []byte {
	return c.sealIntoWith(out, plaintext, true)
}

// sealIntoWith 是 SealInto / SealFirstInto 的共同实现。
func (c *Codec) sealIntoWith(out []byte, plaintext []byte, first bool) []byte {
	nonce := c.nextNonce()
	headerLen := 0
	if first {
		headerLen = FirstHeaderLen
	}
	// body = [ver+authID] + nonce(12) + 密文(len) + tag(16)
	bodyLen := headerLen + 12 + len(plaintext) + 16
	need := tlsRecordHeaderLen + bodyLen
	if cap(out) < need {
		out = make([]byte, need)
	} else {
		out = out[:need]
	}
	out[0] = RecAppData
	out[1] = 0x03
	out[2] = 0x03
	binary.BigEndian.PutUint16(out[3:5], uint16(bodyLen))
	pos := tlsRecordHeaderLen
	if first {
		out[pos] = ProtocolVersion
		copy(out[pos+1:pos+1+AuthIDLen], c.authID[:])
		pos += FirstHeaderLen
	}
	copy(out[pos:pos+12], nonce[:])
	pos += 12

	// 直接把 plaintext 加密输出到 out[pos:]（密文 + 16B tag），
	// 不必先 copy 进 out 再原地加密，省掉每包 2 次整包内存拷贝。
	aad := c.aad(first)
	aadLen := 1
	if first {
		aadLen = FirstHeaderLen
	}
	_ = c.aead.Seal(out[pos:pos], nonce[:], plaintext, aad[:aadLen])
	return out
}

// aad 返回 AAD：首包是 `ver|authID`，后续包只有 `ver`。
//
// 把版本号纳入认证有实际作用：将来出 v3 时，v2 的包在 v3 下一定解密失败，
// 不会出现「老包被新版本误当成自己的包解」。
// 把 authID 也纳入，是防止有人篡改首包里的用户标识去撞别的密钥。
func (c *Codec) aad(first bool) [FirstHeaderLen]byte {
	var aad [FirstHeaderLen]byte
	aad[0] = ProtocolVersion
	if first {
		copy(aad[1:], c.authID[:])
	}
	return aad
}

// Open 解开一条**后续** ApplicationData 记录（不含首包头）。
// 任何格式或认证失败都返回 ok=false，调用方应静默丢弃。
func (c *Codec) Open(recordPayload []byte) ([]byte, bool) {
	if len(recordPayload) < aeadOverhead {
		return nil, false
	}
	nonce := recordPayload[:12]
	ct := recordPayload[12:]
	aad := c.aad(false)
	plain, err := c.aead.Open(nil, nonce, ct, aad[:1])
	if err != nil {
		return nil, false
	}
	return plain, true
}

// OpenTo 解开后续记录，明文写入 dst 的剩余容量（复用缓冲，稳态零分配）。
//
// 与 Open 的关系类似 Rust 的 seal/seal_into：语义相同，只是不分配。
func (c *Codec) OpenTo(dst []byte, recordPayload []byte) ([]byte, bool) {
	if len(recordPayload) < aeadOverhead {
		return nil, false
	}
	nonce := recordPayload[:12]
	ct := recordPayload[12:]
	aad := c.aad(false)
	if cap(dst) < len(ct)-c.aead.Overhead() {
		dst = make([]byte, 0, len(ct)-c.aead.Overhead())
	}
	out, err := c.aead.Open(dst[:0], nonce, ct, aad[:1])
	if err != nil {
		return nil, false
	}
	return out, true
}

// OpenFirst 解开**首包**记录（整段 payload，含 ver + authID + nonce + 密文）。
//
// 会先校验版本号与 authID 是否等于自己的，不匹配直接返回 false：
// 服务端用错密钥时不该走到 AEAD 计算（那只是浪费 CPU）。
func (c *Codec) OpenFirst(recordPayload []byte) ([]byte, bool) {
	if len(recordPayload) < FirstHeaderLen+aeadOverhead {
		return nil, false
	}
	if recordPayload[0] != ProtocolVersion {
		return nil, false
	}
	if string(recordPayload[1:FirstHeaderLen]) != string(c.authID[:]) {
		return nil, false
	}
	rest := recordPayload[FirstHeaderLen:]
	nonce := rest[:12]
	ct := rest[12:]
	aad := c.aad(true)
	plain, err := c.aead.Open(nil, nonce, ct, aad[:])
	if err != nil {
		return nil, false
	}
	return plain, true
}

// ParseFirstHeader 从首包里读出 `(版本, authID)`，**不做任何认证**。
//
// 服务端在还不知道用户是谁的时候必须先读这两个字段才能查表选密钥，
// 所以这里只能解析明文。调用方拿到 authID 后必须用对应密钥
// OpenFirst 认证成功，才算真正通过鉴权——解析本身不构成信任。
func ParseFirstHeader(recordPayload []byte) (ver byte, authID [AuthIDLen]byte, ok bool) {
	if len(recordPayload) < FirstHeaderLen {
		return 0, authID, false
	}
	copy(authID[:], recordPayload[1:FirstHeaderLen])
	return recordPayload[0], authID, true
}

// maxReassembleRecordLen 是允许跨 TCP 段拼接的单条 TLS Record 最大载荷长度。
// FlowTLS 单条记录远小于 4KB（MTU 1200 + 开销 < 1400B），超过此上限视为失步垃圾。
const maxReassembleRecordLen = 4096

// ForEachRecord 零分配遍历一个 TCP 段里串联的所有完整 TLS 记录。
// 回调函数返回 false 时提前终止；末尾不完整的记录直接忽略（与 ParseRecords 语义一致）。
func ForEachRecord(buf []byte, fn func(TlsRecord) bool) {
	_ = ForEachRecordConsumed(buf, fn)
}

// ForEachRecordConsumed 零分配遍历 buf 中所有完整 TLS 记录，返回已消费字节数。
// 当末尾是合法 TLS 记录的不完整前缀时停在该记录起点，供调用方跨连续 TCP 段拼接；
// 若开头因前置丢包发生失步（非合法记录头），向后扫描下一个合法 `17 03 03 <len>` 边界
// 立即重新同步，避免单次丢包引发后续连续多段雪崩丢弃。
func ForEachRecordConsumed(buf []byte, fn func(TlsRecord) bool) int {
	off := 0
	for len(buf)-off >= tlsRecordHeaderLen {
		rem := buf[off:]
		typ := rem[0]
		version := binary.BigEndian.Uint16(rem[1:3])
		length := int(binary.BigEndian.Uint16(rem[3:5]))
		validHdr := (typ == RecAppData || typ == RecHandshake || typ == RecCCS) &&
			(version == 0x0303 || version == 0x0301) &&
			length > 0 && length <= maxReassembleRecordLen
		if !validHdr {
			// 失步重同步：在剩余字节中寻找下一个形如 `17 03 03 <len>` 的合法 AppData 头。
			next := resyncTLSRecord(buf, off+1)
			if next < 0 {
				return len(buf)
			}
			off = next
			continue
		}
		if len(rem) < tlsRecordHeaderLen+length {
			// 合法 TLS 记录被中间 Split-TCP 代理切在了 TCP 段边界上，留给下一连续段拼接。
			return off
		}
		if !fn(TlsRecord{
			Type:    typ,
			Version: version,
			Payload: rem[tlsRecordHeaderLen : tlsRecordHeaderLen+length],
		}) {
			return off + tlsRecordHeaderLen + length
		}
		off += tlsRecordHeaderLen + length
	}
	// 末尾剩余 1~4 字节：仅当首字节是合法 TLS 记录类型时才保留为残片，否则丢弃。
	if off < len(buf) {
		typ := buf[off]
		if typ != RecAppData && typ != RecHandshake && typ != RecCCS {
			return len(buf)
		}
	}
	return off
}

// resyncTLSRecord 在 buf[start:] 中向后扫描下一个合法的 TLS AppData 记录边界（17 03 03 <len>）。
func resyncTLSRecord(buf []byte, start int) int {
	limit := len(buf) - tlsRecordHeaderLen
	for i := start; i <= limit; i++ {
		if buf[i] == RecAppData && buf[i+1] == 0x03 && buf[i+2] == 0x03 {
			l := int(binary.BigEndian.Uint16(buf[i+3 : i+5]))
			if l >= aeadOverhead && l <= maxReassembleRecordLen {
				return i
			}
		}
	}
	return -1
}

// ParseRecords 解析一个 TCP 段里可能串联的多条 TLS 记录。
//
// 首包会同时携带伪 ClientHello 和真实数据记录，因此必须支持多记录。
// 语义与 Rust 一致：末尾不完整的记录直接丢弃（不报错）。
func ParseRecords(buf []byte) []TlsRecord {
	// 上限保护：一条 1400 字节的段里最多也就几百条记录
	out := make([]TlsRecord, 0, 4)
	ForEachRecord(buf, func(rec TlsRecord) bool {
		out = append(out, rec)
		return true
	})
	return out
}
