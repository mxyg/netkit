package flow

// TLS ClientHello：从加密连接的头一个包里，把「它要连的是哪个名字」读出来。
//
// ★ 为什么非补这一格：小程序 / App / 云 SDK 九成走 443，原来抓包表上只剩下
//   「192.168.1.5:52134 → 1.2.3.4:443，按端口认成 https，解不动」。
//   DNS 问名能补一部分，但系统有 DNS 缓存、有 DoH/DoT、有连接复用，
//   现场抓下来一份包里常常一条 DNS 都看不到 —— 这时候「它到底连了谁」就彻底答不出来。
//   ClientHello 里的 SNI 是明文的、每建一条新 TLS 连接都会送一次，是这类证据里最硬的一条。
//
// ★ 只解 ClientHello，不解证书，更不解任何加密内容。HTTPS 里的接口路径、请求参数、
//   返回数据一个字节都看不到，这里也不假装看得到。这一格只回答「连了哪个域名」。
//
// ★ SNI 不是身份证明：它是客户端自己写在握手里的名字，想填什么填什么，
//   也可能和实际访问的服务不一致（代理、域前置）。表里必须写「客户端声称」。
//   同理，一条流上没有 SNI 不等于它没有域名，只等于这一份包里没看见。

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

const (
	tlsTypeHandshake = 0x16
	tlsHSClientHello = 0x01

	tlsExtServerName = 0
	tlsExtALPN       = 16

	// 一条 ClientHello 里扩展的数量与名字长度都要有上限：报文是从链路上收来的，
	// 声明长度是对方写的，不设上限就是把内存交给一份脏包。
	maxTLSExtensions = 64
	maxSNIHostLen    = 253 // DNS 名字的常规上限
	maxALPNProtos    = 16
)

// errTLSIncomplete 与「这不是 TLS」是两回事：前者要等下一包再来，后者应当立刻死心。
// 混成一种的话，一条握手被 TCP 切成两段时会被永久判成「不是 TLS」。
var errTLSIncomplete = errors.New("flow: TLS 记录还没收齐，等下一段")

// ClientHelloInfo 是能从明文握手里拿到的那几格。刻意不放证书、不放密钥相关字段。
type ClientHelloInfo struct {
	ServerNames []string // SNI（type=host_name），可能有多个，通常一个
	ALPN        []string // 客户端说好要用的上层协议：h2 / http/1.1 …
}

// looksLikeTLSHandshake 只看记录头那五个字节，够便宜，可以每包调一次。
// 版本只放到 0x03 0x00–0x04：TLS 1.0–1.3 的记录层都落在这个范围里，
// SSLv2 那种老形状另有格式，这一档不解，也不硬解。
func looksLikeTLSHandshake(b []byte) bool {
	return len(b) >= 5 && b[0] == tlsTypeHandshake && b[1] == 0x03 && b[2] <= 0x04
}

// parseClientHello 解一条 TLS 记录里的 ClientHello。
//
// 只认「一条记录装得下整条 ClientHello」这一种：现场见到的都是这样。
// 真被拆成多条握手记录的，这里返回错误不改口说「它没有 SNI」——
// 解不动和没有，是两句完全不同的话。
func parseClientHello(b []byte) (ClientHelloInfo, error) {
	var out ClientHelloInfo
	if len(b) < 5 {
		return out, errTLSIncomplete
	}
	if !looksLikeTLSHandshake(b) {
		return out, fmt.Errorf("开头不是 TLS 握手记录")
	}
	recLen := int(binary.BigEndian.Uint16(b[3:5]))
	if recLen == 0 {
		return out, fmt.Errorf("TLS 记录声明长度 0")
	}
	if len(b) < 5+recLen {
		return out, errTLSIncomplete
	}
	hs := b[5 : 5+recLen]
	if len(hs) < 4 {
		return out, fmt.Errorf("握手头只有 %d 字节", len(hs))
	}
	if hs[0] != tlsHSClientHello {
		return out, fmt.Errorf("这条握手不是 ClientHello（type=%d）", hs[0])
	}
	hsLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
	if hsLen > len(hs)-4 {
		// 握手体跨了记录：这一档不拼，也不拿半条去猜扩展。
		return out, fmt.Errorf("ClientHello 跨了 %d 字节的记录边界，这一档不解", hsLen-(len(hs)-4))
	}
	body := hs[4 : 4+hsLen]

	// RFC 5246 §7.4.1.2 / RFC 8446 §4.1.2：
	//   2 版本 + 32 随机数 + 1+N 会话 ID + 2+M 密码套件 + 1+K 压缩方法 + [2+L 扩展]
	off := 0
	if len(body) < 34 {
		return out, fmt.Errorf("ClientHello 正文只有 %d 字节", len(body))
	}
	off = 34
	if off >= len(body) {
		return out, fmt.Errorf("ClientHello 在会话 ID 长度那一位断了")
	}
	sidLen := int(body[off])
	off++
	if off+sidLen > len(body) {
		return out, fmt.Errorf("会话 ID 声明 %d 字节，只剩 %d", sidLen, len(body)-off)
	}
	off += sidLen
	if off+2 > len(body) {
		return out, fmt.Errorf("ClientHello 缺密码套件长度")
	}
	csLen := int(binary.BigEndian.Uint16(body[off : off+2]))
	off += 2
	if off+csLen > len(body) {
		return out, fmt.Errorf("密码套件声明 %d 字节，只剩 %d", csLen, len(body)-off)
	}
	off += csLen
	if off >= len(body) {
		return out, nil // 老实现可以没有扩展：没有 SNI 是合法答案，不是解坏了
	}
	compLen := int(body[off])
	off++
	if off+compLen > len(body) {
		return out, fmt.Errorf("压缩方法声明 %d 字节，只剩 %d", compLen, len(body)-off)
	}
	off += compLen
	if off+2 > len(body) {
		return out, nil // 没有扩展段
	}
	extLen := int(binary.BigEndian.Uint16(body[off : off+2]))
	off += 2
	if off+extLen > len(body) {
		// 记录层长度已经齐了，这里的越界是报文自己写坏了，不是「还没收齐」。
		return out, fmt.Errorf("扩展段声明 %d 字节，只剩 %d", extLen, len(body)-off)
	}
	extEnd := off + extLen
	nExt := 0
	for off < extEnd {
		if off+4 > extEnd {
			return out, fmt.Errorf("扩展头越过扩展段尾")
		}
		typ := binary.BigEndian.Uint16(body[off : off+2])
		n := int(binary.BigEndian.Uint16(body[off+2 : off+4]))
		off += 4
		if nExt >= maxTLSExtensions {
			return out, fmt.Errorf("扩展超过 %d 个（上限），不再往下解", maxTLSExtensions)
		}
		nExt++
		if off+n > extEnd {
			return out, fmt.Errorf("扩展 %d 声明 %d 字节，越过扩展段尾", typ, n)
		}
		d := body[off : off+n]
		off += n
		switch typ {
		case tlsExtServerName:
			names, err := parseSNIExt(d)
			if err != nil {
				return out, fmt.Errorf("SNI 扩展：%w", err)
			}
			out.ServerNames = append(out.ServerNames, names...)
		case tlsExtALPN:
			out.ALPN = append(out.ALPN, parseALPNExt(d)...)
		}
	}
	return out, nil
}

// parseSNIExt 解 server_name 扩展（RFC 6066 §3）：只收 host_name 那一种。
func parseSNIExt(d []byte) ([]string, error) {
	if len(d) < 2 {
		return nil, fmt.Errorf("只有 %d 字节", len(d))
	}
	listLen := int(binary.BigEndian.Uint16(d[:2]))
	if listLen > len(d)-2 {
		return nil, fmt.Errorf("名字表声明 %d 字节，只有 %d", listLen, len(d)-2)
	}
	p := d[2 : 2+listLen]
	var names []string
	for len(p) >= 3 {
		nameType := p[0]
		n := int(binary.BigEndian.Uint16(p[1:3]))
		p = p[3:]
		if n > len(p) {
			return names, fmt.Errorf("名字声明 %d 字节，只剩 %d", n, len(p))
		}
		if nameType == 0 { // host_name
			if s := safeHostName(p[:n]); s != "" {
				names = append(names, s)
			}
		}
		p = p[n:]
	}
	return names, nil
}

// parseALPNExt 解 application_layer_protocol_negotiation（RFC 7301）。
// 解不出来不影响 SNI：ALPN 只是「客户端想用什么协议」这一格，坏掉就空着。
func parseALPNExt(d []byte) []string {
	if len(d) < 2 {
		return nil
	}
	listLen := int(binary.BigEndian.Uint16(d[:2]))
	if listLen > len(d)-2 {
		return nil
	}
	p := d[2 : 2+listLen]
	var out []string
	for len(p) >= 1 && len(out) < maxALPNProtos {
		n := int(p[0])
		p = p[1:]
		if n > len(p) {
			break
		}
		s := string(p[:n])
		if safeALPN(s) {
			out = append(out, s)
		}
		p = p[n:]
	}
	return out
}

// safeHostName 把不配进表里的名字挡在门外。
//
// ★ DNS 标签里塞换行、ANSI 转义、尖括号是做得出来的，而这一格要进 JSON、进界面、
//
//	进诊断包。宁可空着，也不把一段能改终端颜色的字节递出去。
func safeHostName(b []byte) string {
	if len(b) == 0 || len(b) > maxSNIHostLen {
		return ""
	}
	s := string(b)
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_' {
			continue
		}
		return ""
	}
	s = strings.TrimSuffix(strings.ToLower(s), ".")
	if s == "" || strings.HasPrefix(s, ".") || strings.Contains(s, "..") {
		return ""
	}
	return s
}

func safeALPN(s string) bool {
	if s == "" || len(s) > 32 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// sniffTLS 给一条 TCP 流补上 SNI。挂在 frameTCP 开头：每来一包看一眼，
// 但有 tlsSniffed 收口，不会把整条流反复解一遍。
//
// ★ 两个方向都试：抓包常常是从会话中间开始的（没抓到 SYN），这时候 A/B 谁发起的
//
//	是按见包先后定的，ClientHello 可能落在 dir=1 上。
func (fl *Flow) sniffTLS() {
	if fl.tlsSniffed || fl.Proto != "tcp" {
		return
	}
	for _, dir := range []int{0, 1} {
		buf := fl.state(dir).contiguous()
		if len(buf) < 5 || !looksLikeTLSHandshake(buf) {
			continue
		}
		info, err := parseClientHello(buf)
		if errors.Is(err, errTLSIncomplete) {
			return // 还差几字节，下一包再来；这时候不许把流标成「没有 SNI」
		}
		if err != nil {
			continue // 这一头解不动，再看另一头
		}
		fl.ServerNames = info.ServerNames
		fl.ALPN = info.ALPN
		fl.tlsSniffed = true
		return
	}
	// 两头都已经有 5 字节以上、且都不是握手记录，就不用再试了。
	if len(fl.state(0).contiguous()) >= 5 && len(fl.state(1).contiguous()) >= 5 {
		fl.tlsSniffed = true
	}
}
