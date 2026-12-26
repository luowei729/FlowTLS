package flowtls

// 本文件实现 RFC 9001 §5.2/§5.3/§5.4 的 QUIC v1 Initial 报头与载荷保护，
// 用于 H3 (QUIC/HTTP3) 伪装模式的建连首包：
//   - 客户端首包携带 100% 合规的 QUIC v1 Initial + CRYPTO(Chrome TLS 1.3 ClientHello + 真实 SNI + h3 ALPN)，
//     鉴权标签隐写在 ClientHello 的 32 字节 legacy_session_id（与 tcptls 方案 B 同构）；
//   - 深度 QUIC DPI 使用公开 initial_salt + 明文 DCID 解密后看到的是一份标准 Chrome HTTP/3 ClientHello 与真实 SNI；
//   - 服务端解开 CRYPTO 帧验证 HMAC 命中即建立 H3 会话，未命中则把原始 UDP 包原封不动交给同端口真实 HTTP/3 伪装站。
//
// 纯 Go 标准库实现（crypto/aes + crypto/cipher + crypto/hkdf + crypto/sha256），零外部依赖。

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
)

// quicV1InitialSalt 是 RFC 9001 §5.2 规定的 QUIC v1 公开固定 Initial Salt。
var quicV1InitialSalt = []byte{
	0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3,
	0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
	0xcc, 0xbb, 0x7f, 0x0a,
}

// hkdfExpandLabel 实现 TLS 1.3 (RFC 8446 §7.1) 与 QUIC (RFC 9001 §5.1) 的 HKDF-Expand-Label。
func hkdfExpandLabel(secret []byte, label string, length int) []byte {
	fullLabel := "tls13 " + label
	info := make([]byte, 0, 2+1+len(fullLabel)+1)
	info = append(info, byte(length>>8), byte(length))
	info = append(info, byte(len(fullLabel)))
	info = append(info, fullLabel...)
	info = append(info, 0) // empty context
	out, err := hkdf.Expand(sha256.New, secret, string(info), length)
	if err != nil {
		panic("flowtls: hkdfExpandLabel: " + err.Error())
	}
	return out
}

// deriveQUICV1ClientInitialKeys 按 RFC 9001 §5.2 从明文 DCID 派生客户端 Initial 保护密钥材料。
func deriveQUICV1ClientInitialKeys(dcid []byte) (aead cipher.AEAD, iv [12]byte, hp cipher.Block) {
	initialSecret, err := hkdf.Extract(sha256.New, dcid, quicV1InitialSalt)
	if err != nil {
		panic("flowtls: hkdf.Extract: " + err.Error())
	}
	clientSecret := hkdfExpandLabel(initialSecret, "client in", 32)
	key := hkdfExpandLabel(clientSecret, "quic key", 16)
	ivSlice := hkdfExpandLabel(clientSecret, "quic iv", 12)
	hpKey := hkdfExpandLabel(clientSecret, "quic hp", 16)

	block, err := aes.NewCipher(key)
	if err != nil {
		panic("flowtls: aes.NewCipher(quic key): " + err.Error())
	}
	aead, err = cipher.NewGCM(block)
	if err != nil {
		panic("flowtls: cipher.NewGCM(quic key): " + err.Error())
	}
	copy(iv[:], ivSlice)
	hp, err = aes.NewCipher(hpKey)
	if err != nil {
		panic("flowtls: aes.NewCipher(quic hp): " + err.Error())
	}
	return aead, iv, hp
}

// buildH3ClientHelloHandshake 构造不含 5B TLS Record 头的纯 TLS 1.3 ClientHello Handshake 消息，
// 专用于嵌入 QUIC CRYPTO 帧：携带真实 SNI、ALPN="h3"、并在 32B legacy_session_id 隐写 HMAC 鉴权标签。
func buildH3ClientHelloHandshake(sni string, authID [AuthIDLen]byte, chKey [32]byte) []byte {
	var random [32]byte
	_, _ = rand.Read(random[:])

	// legacy_session_id(32B) = authID[:8] || HMAC-SHA256(chKey, random)[:24]
	var sid [32]byte
	copy(sid[:8], authID[:8])
	mac := hmac.New(sha256.New, chKey[:])
	_, _ = mac.Write(random[:])
	copy(sid[8:], mac.Sum(nil)[:24])

	var exts []byte
	// 1) server_name (SNI) 扩展（必带，使深度 QUIC DPI 看到真实目标域名）
	if sni != "" {
		sniBytes := []byte(sni)
		listLen := 3 + len(sniBytes)
		extLen := 2 + listLen
		exts = append(exts, 0x00, 0x00)
		exts = binary.BigEndian.AppendUint16(exts, uint16(extLen))
		exts = binary.BigEndian.AppendUint16(exts, uint16(listLen))
		exts = append(exts, 0x00)
		exts = binary.BigEndian.AppendUint16(exts, uint16(len(sniBytes)))
		exts = append(exts, sniBytes...)
	}
	// 2) ALPN 扩展：宣告 "h3"（标准 HTTP/3 标识）
	exts = append(exts,
		0x00, 0x10, // extension type = ALPN (16)
		0x00, 0x05, // ext len = 5
		0x00, 0x03, // list len = 3
		0x02, 'h', '3',
	)
	// 3) supported_versions = TLS 1.3 (0x0304)
	exts = append(exts, 0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04)
	// 4) supported_groups = x25519, secp256r1
	exts = append(exts, 0x00, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x00, 0x1d, 0x00, 0x17)
	// 5) signature_algorithms
	exts = append(exts, 0x00, 0x0d, 0x00, 0x08, 0x00, 0x06, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01)
	// 6) key_share (x25519 32B 随机公钥)
	var keyShare [32]byte
	_, _ = rand.Read(keyShare[:])
	exts = append(exts, 0x00, 0x33, 0x00, 0x26, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20)
	exts = append(exts, keyShare[:]...)
	// 7) quic_transport_parameters (0x0039)：最小合规参数（initial_max_data + initial_max_stream_data）
	exts = append(exts,
		0x00, 0x39, 0x00, 0x0a,
		0x04, 0x04, 0x80, 0x10, 0x00, 0x00, // initial_max_data = 1MB
		0x01, 0x02, 0x75, 0x30, // max_idle_timeout = 30s
	)

	// 组装 ClientHello body
	var body []byte
	body = append(body, 0x03, 0x03) // legacy_version = TLS 1.2
	body = append(body, random[:]...)
	body = append(body, 32)
	body = append(body, sid[:]...)
	// TLS 1.3 标准密码套件
	body = append(body, 0x00, 0x06, 0x13, 0x01, 0x13, 0x02, 0x13, 0x03)
	body = append(body, 0x01, 0x00) // compression_methods = null
	body = binary.BigEndian.AppendUint16(body, uint16(len(exts)))
	body = append(body, exts...)

	// Handshake 头：type(1B)=0x01 + length(3B) + body
	hs := make([]byte, 4+len(body))
	hs[0] = 0x01
	hs[1] = byte(len(body) >> 16)
	hs[2] = byte(len(body) >> 8)
	hs[3] = byte(len(body))
	copy(hs[4:], body)
	return hs
}

// buildRFC9001InitialPacket 构造一个 100% 合规的 RFC 9001 QUIC v1 Initial UDP 数据报（>= 1200B），
// 内含 CRYPTO(ClientHello + SNI + h3 ALPN + HMAC 鉴权) 帧与标准 AES-128-GCM + Header Protection 加密。
func buildRFC9001InitialPacket(dcid, scid [h3DCIDLen]byte, sni string, authID [AuthIDLen]byte, chKey [32]byte) []byte {
	chHandshake := buildH3ClientHelloHandshake(sni, authID, chKey)

	// 组装明文 QUIC Frames：CRYPTO(0x06) + Offset(0) + Length(2B VarInt) + ClientHello + PADDING(0x00)
	// 使总 UDP 包长恰好 >= 1200B（RFC 9000 §14.1 强制要求）。
	// 报头长 = 1(flags) + 4(ver) + 1(dcidLen) + 8(dcid) + 1(scidLen) + 8(scid) + 1(tokenLen) + 2(len) + 4(pn) = 30B
	const hdrWithPNLen = h3InitialHdrLen + 4
	cryptoFrameLen := 1 + 1 + 2 + len(chHandshake)
	plainLen := cryptoFrameLen
	if hdrWithPNLen+plainLen+h3TagLen < h3InitialMinSize {
		plainLen = h3InitialMinSize - hdrWithPNLen - h3TagLen
	}
	plain := make([]byte, plainLen)
	plain[0] = 0x06 // CRYPTO frame
	plain[1] = 0x00 // Offset = 0
	binary.BigEndian.PutUint16(plain[2:4], 0x4000|uint16(len(chHandshake)))
	copy(plain[4:4+len(chHandshake)], chHandshake)
	// 剩余字节默认全 0x00，即为合法 QUIC PADDING 帧

	// 组装未保护报头（AAD）
	pktLenField := uint16(4 + len(plain) + h3TagLen)
	pkt := make([]byte, hdrWithPNLen+len(plain)+h3TagLen)
	pkt[0] = 0xC3 // Long Header | Fixed Bit | Initial(00) | PN Len = 4B (11)
	binary.BigEndian.PutUint32(pkt[1:5], h3QUICVersionV1)
	pkt[5] = h3DCIDLen
	copy(pkt[6:14], dcid[:])
	pkt[14] = h3SCIDLen
	copy(pkt[15:23], scid[:])
	pkt[23] = 0 // Token Length = 0
	binary.BigEndian.PutUint16(pkt[24:26], 0x4000|pktLenField)
	// Packet Number = 0 (pkt[26:30] 已为 0)

	aead, iv, hp := deriveQUICV1ClientInitialKeys(dcid[:])
	// 因 PN=0，nonce = iv XOR 0 = iv
	aead.Seal(pkt[hdrWithPNLen:hdrWithPNLen], iv[:], plain, pkt[:hdrWithPNLen])

	// 应用 RFC 9001 §5.4 Header Protection：sample 取自 pnOffset+4（即密文前 16 字节）
	var mask [16]byte
	hp.Encrypt(mask[:], pkt[hdrWithPNLen:hdrWithPNLen+16])
	pkt[0] ^= mask[0] & 0x0F
	for i := 0; i < 4; i++ {
		pkt[h3InitialHdrLen+i] ^= mask[1+i]
	}
	return pkt
}

// readQUICVarInt 解码 RFC 9000 §16 可变长整数，返回 (值, 消耗字节数, ok)。
func readQUICVarInt(b []byte) (uint64, int, bool) {
	if len(b) == 0 {
		return 0, 0, false
	}
	prefix := b[0] >> 6
	n := 1 << prefix
	if len(b) < n {
		return 0, 0, false
	}
	v := uint64(b[0] & 0x3F)
	for i := 1; i < n; i++ {
		v = (v << 8) | uint64(b[i])
	}
	return v, n, true
}

// parseRFC9001InitialClientHello 按 RFC 9001 解密任意 QUIC v1 Initial 数据报并提取 CRYPTO 帧中的
// TLS 1.3 ClientHello（返回 DCID、random、session_id 与 SNI）。
// 若报文非合法 QUIC v1 Initial 或解密/解析失败，返回 ok=false（原样交回同端口 HTTP/3 伪装站）。
func parseRFC9001InitialClientHello(pkt []byte) (dcid [h3DCIDLen]byte, random, sessionID [32]byte, sni string, ok bool) {
	// Long Header(1) | Fixed Bit(1) | Initial(00) → 加密前高 4 位恒为 0xC0（Header Protection 不改高 4 位）
	if len(pkt) < 64 || pkt[0]&0xF0 != 0xC0 {
		return dcid, random, sessionID, "", false
	}
	if binary.BigEndian.Uint32(pkt[1:5]) != h3QUICVersionV1 {
		return dcid, random, sessionID, "", false
	}
	pos := 5
	dcidLen := int(pkt[pos])
	pos++
	if dcidLen != h3DCIDLen || pos+dcidLen >= len(pkt) {
		return dcid, random, sessionID, "", false
	}
	copy(dcid[:], pkt[pos:pos+dcidLen])
	pos += dcidLen

	scidLen := int(pkt[pos])
	pos++
	if pos+scidLen >= len(pkt) {
		return dcid, random, sessionID, "", false
	}
	pos += scidLen

	tokenLen, n, vok := readQUICVarInt(pkt[pos:])
	if !vok || pos+n+int(tokenLen) >= len(pkt) {
		return dcid, random, sessionID, "", false
	}
	pos += n + int(tokenLen)

	pktLen, n, vok := readQUICVarInt(pkt[pos:])
	if !vok || pktLen < 20 || pos+n+int(pktLen) > len(pkt) {
		return dcid, random, sessionID, "", false
	}
	pnOffset := pos + n
	// Header Protection sample 位于 pnOffset + 4，长度 16B
	if pnOffset+4+16 > len(pkt) {
		return dcid, random, sessionID, "", false
	}

	aead, iv, hp := deriveQUICV1ClientInitialKeys(dcid[:])
	var mask [16]byte
	hp.Encrypt(mask[:], pkt[pnOffset+4:pnOffset+20])

	firstByte := pkt[0] ^ (mask[0] & 0x0F)
	pnLen := int(firstByte&0x03) + 1
	if pnLen > int(pktLen)-h3TagLen {
		return dcid, random, sessionID, "", false
	}

	// 还原 AAD（不得原地修改调用方 pkt，避免未命中时破坏交给 HTTP/3 伪装站的原始报文！）
	aad := make([]byte, pnOffset+pnLen)
	copy(aad, pkt[:pnOffset+pnLen])
	aad[0] = firstByte
	var pn uint32
	for i := 0; i < pnLen; i++ {
		b := pkt[pnOffset+i] ^ mask[1+i]
		aad[pnOffset+i] = b
		pn = (pn << 8) | uint32(b)
	}

	nonce := iv
	nonce[8] ^= byte(pn >> 24)
	nonce[9] ^= byte(pn >> 16)
	nonce[10] ^= byte(pn >> 8)
	nonce[11] ^= byte(pn)

	ciphertext := pkt[pnOffset+pnLen : pnOffset+int(pktLen)]
	plain, err := aead.Open(nil, nonce[:], ciphertext, aad)
	if err != nil {
		return dcid, random, sessionID, "", false
	}

	// 在明文 QUIC Frames 中定位第一个 CRYPTO(0x06) 帧（跳过开头可能的 PADDING 0x00）
	fp := 0
	for fp < len(plain) && plain[fp] == 0x00 {
		fp++
	}
	if fp >= len(plain) || plain[fp] != 0x06 {
		return dcid, random, sessionID, "", false
	}
	fp++
	offset, vn, vok := readQUICVarInt(plain[fp:])
	if !vok || offset != 0 {
		return dcid, random, sessionID, "", false
	}
	fp += vn
	clen, vn, vok := readQUICVarInt(plain[fp:])
	if !vok || fp+vn+int(clen) > len(plain) {
		return dcid, random, sessionID, "", false
	}
	chHandshake := plain[fp+vn : fp+vn+int(clen)]
	// 拼 5B 伪 TLS Record 头复用现有 ParseClientHelloAuth，并顺带解析 SNI（用于单测断言）
	rec := make([]byte, 5+len(chHandshake))
	rec[0] = 0x16
	rec[1] = 0x03
	rec[2] = 0x01
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(chHandshake)))
	copy(rec[5:], chHandshake)

	rnd, sid, parsed := ParseClientHelloAuth(rec)
	if !parsed {
		return dcid, random, sessionID, "", false
	}
	sni = extractClientHelloSNI(chHandshake)
	return dcid, rnd, sid, sni, true
}

// extractClientHelloSNI 从 TLS 1.3 ClientHello Handshake 字节中提取 SNI（供单测与日志核验）。
func extractClientHelloSNI(hs []byte) string {
	// type(1) + len(3) + version(2) + random(32) + sidLen(1)
	if len(hs) < 39 || hs[0] != 0x01 {
		return ""
	}
	p := 38
	sidLen := int(hs[p])
	p += 1 + sidLen
	if p+2 > len(hs) {
		return ""
	}
	csLen := int(binary.BigEndian.Uint16(hs[p : p+2]))
	p += 2 + csLen
	if p+1 > len(hs) {
		return ""
	}
	compLen := int(hs[p])
	p += 1 + compLen
	if p+2 > len(hs) {
		return ""
	}
	extTotal := int(binary.BigEndian.Uint16(hs[p : p+2]))
	p += 2
	if p+extTotal > len(hs) {
		return ""
	}
	end := p + extTotal
	for p+4 <= end {
		extType := binary.BigEndian.Uint16(hs[p : p+2])
		extLen := int(binary.BigEndian.Uint16(hs[p+2 : p+4]))
		p += 4
		if p+extLen > end {
			break
		}
		if extType == 0x0000 && extLen >= 5 {
			nameLen := int(binary.BigEndian.Uint16(hs[p+3 : p+5]))
			if 5+nameLen <= extLen {
				return string(hs[p+5 : p+5+nameLen])
			}
		}
		p += extLen
	}
	return ""
}
