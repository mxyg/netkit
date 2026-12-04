package flow

import (
	"errors"
	"strings"
	"testing"
)

// 这一份钉的是「443 上那一句到底能不能读出来」。
//
// ★ 错的样子不是崩，是表上安安静静写一句「加密，认不出」，
//   人拿着这张表就说不出这台机器连了谁。所以每条都盯着有没有名字、名字对不对。

func appendTLSExt(dst []byte, typ uint16, data []byte) []byte {
	dst = append(dst, byte(typ>>8), byte(typ), byte(len(data)>>8), byte(len(data)))
	return append(dst, data...)
}

// makeClientHello 造一条「一条记录装得下」的 ClientHello，形状照 RFC 8446 §4.1.2。
func makeClientHello(sni string, alpn ...string) []byte {
	var ext []byte
	if sni != "" {
		name := []byte(sni)
		entry := append([]byte{0, byte(len(name) >> 8), byte(len(name))}, name...)
		list := append([]byte{byte(len(entry) >> 8), byte(len(entry))}, entry...)
		ext = appendTLSExt(ext, tlsExtServerName, list)
	}
	if len(alpn) > 0 {
		var list []byte
		for _, p := range alpn {
			list = append(list, byte(len(p)))
			list = append(list, p...)
		}
		data := append([]byte{byte(len(list) >> 8), byte(len(list))}, list...)
		ext = appendTLSExt(ext, tlsExtALPN, data)
	}

	body := []byte{0x03, 0x03} // client_version
	body = append(body, make([]byte, 32)...)
	body = append(body, 0)                // session_id 长度
	body = append(body, 0, 2, 0x13, 0x01) // 一组密码套件
	body = append(body, 1, 0)             // 一个压缩方法
	if len(ext) > 0 {
		body = append(body, byte(len(ext)>>8), byte(len(ext)))
		body = append(body, ext...)
	}
	hs := []byte{tlsHSClientHello, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	hs = append(hs, body...)
	rec := []byte{tlsTypeHandshake, 0x03, 0x01, byte(len(hs) >> 8), byte(len(hs))}
	return append(rec, hs...)
}

func TestClientHello读得出SNI与ALPN(t *testing.T) {
	got, err := parseClientHello(makeClientHello("vote.example.cn", "h2", "http/1.1"))
	if err != nil {
		t.Fatalf("一条正常的 ClientHello 解不动：%v", err)
	}
	if len(got.ServerNames) != 1 || got.ServerNames[0] != "vote.example.cn" {
		t.Errorf("SNI = %v，要 [vote.example.cn]", got.ServerNames)
	}
	if len(got.ALPN) != 2 || got.ALPN[0] != "h2" || got.ALPN[1] != "http/1.1" {
		t.Errorf("ALPN = %v，要 [h2 http/1.1]", got.ALPN)
	}
}

func TestClientHello合法但没有SNI(t *testing.T) {
	// ★ 没有 SNI 是合法答案，不是解析失败：表里该写「这一份里没看见」，不是「解坏了」。
	got, err := parseClientHello(makeClientHello("", "http/1.1"))
	if err != nil {
		t.Fatalf("无 SNI 被判成解不动：%v", err)
	}
	if len(got.ServerNames) != 0 {
		t.Errorf("凭空读出了 SNI：%v", got.ServerNames)
	}
	if len(got.ALPN) != 1 || got.ALPN[0] != "http/1.1" {
		t.Errorf("SNI 那一条不存在的扩展不该把 ALPN 也弄丢：%v", got.ALPN)
	}
}

func TestClientHello完全没有扩展段(t *testing.T) {
	// makeClientHello 不给名字也不给 ALPN 时，正文停在压缩方法那一位，
	// 连「扩展段长度」这两个字节都没有（老实现就长这样）。
	got, err := parseClientHello(makeClientHello(""))
	if err != nil {
		t.Fatalf("老实现不带扩展段也该解得动：%v", err)
	}
	if len(got.ServerNames) != 0 || len(got.ALPN) != 0 {
		t.Errorf("没有扩展段却读出了东西：%+v", got)
	}
}

func TestClientHello没收齐要等下一包(t *testing.T) {
	full := makeClientHello("api.example.com")
	for _, cut := range []int{1, 4, 5, 12, len(full) - 1} {
		_, err := parseClientHello(full[:cut])
		if !errors.Is(err, errTLSIncomplete) {
			t.Errorf("只收到 %d/%d 字节时回了 %v，要「还没收齐」", cut, len(full), err)
		}
	}
}

func TestClientHello不是TLS握手(t *testing.T) {
	for _, b := range [][]byte{
		[]byte("GET / HTTP/1.1\r\nHost: a.com\r\n\r\n"),
		{0x17, 0x03, 0x03, 0x00, 0x10, 0x01},                   // 应用数据记录，不是握手
		{0x16, 0x03, 0x01, 0x00, 0x04, 0x02, 0x00, 0x00, 0x00}, // ServerHello
	} {
		if _, err := parseClientHello(b); err == nil {
			t.Errorf("不是 ClientHello 的报文被解出来了：% x", b)
		}
	}
}

func TestClientHello脏数据不越界(t *testing.T) {
	base := makeClientHello("a.example.com")
	// 记录层声明的长度远大于实际：这一档要说「还没收齐」，不能拿后面的字节硬凑。
	bad := append([]byte{}, base...)
	bad[3], bad[4] = 0xff, 0xff
	if _, err := parseClientHello(bad); !errors.Is(err, errTLSIncomplete) {
		t.Errorf("记录层长度撒谎时回了 %v", err)
	}
	// 扩展段长度越界：那两位在「记录头 5 + 握手头 4 + 版本 2 + 随机数 32 +
	// 会话 ID 长度 1 + 密码套件 4 + 压缩方法 2」之后。
	bad = append([]byte{}, base...)
	extLenOff := 5 + 4 + 2 + 32 + 1 + 4 + 2
	bad[extLenOff], bad[extLenOff+1] = 0xff, 0xff
	if _, err := parseClientHello(bad); err == nil {
		t.Error("扩展长度越界被当成正常报文")
	}
	// 每个前缀都不许 panic：链路上剪过的包就是各种前缀。
	for i := 0; i < len(base); i++ {
		_, _ = parseClientHello(base[:i])
	}
}

func TestClientHello名字里塞控制字符不收(t *testing.T) {
	got, err := parseClientHello(makeClientHello("a.com\n\x1b[31m", "h2"))
	if err != nil {
		t.Fatalf("脏名字不该让整条握手作废：%v", err)
	}
	if len(got.ServerNames) != 0 {
		t.Errorf("带换行/ANSI 的 SNI 被收进表了：%q", got.ServerNames)
	}
	if len(got.ALPN) != 1 {
		t.Errorf("一个坏扩展不该把好扩展也丢掉：%v", got.ALPN)
	}
}

func TestClientHello端到端挂到流上(t *testing.T) {
	a := NewAggregator(Options{})
	hello := makeClientHello("vote.example.cn", "h2")
	if err := add(a, pkt{when: at(0), src: client, sp: 52000, dst: "203.0.113.9", dp: 443,
		tcp: true, flags: FlagPSH | FlagACK, seq: 1000, win: 64240, payload: hello}); err != nil {
		t.Fatal(err)
	}
	fls := a.Flows()
	if len(fls) != 1 {
		t.Fatalf("表上 %d 条流，要 1 条", len(fls))
	}
	if len(fls[0].ServerNames) != 1 || fls[0].ServerNames[0] != "vote.example.cn" {
		t.Errorf("443 上没把域名挂到流上：%+v", fls[0].ServerNames)
	}
	if !strings.Contains(fls[0].String(), "203.0.113.9") {
		t.Errorf("端点被改坏了：%s", fls[0].String())
	}
}

func TestClientHello被TCP切成两段也能读出来(t *testing.T) {
	// ★ 现场最常见的「解不出来」：一个 ClientHello 落在两个 TCP 段里。
	//   只认单包的话，这条流就会永远写着「没有域名」。
	a := NewAggregator(Options{})
	hello := makeClientHello("api.example.com")
	cut := 9
	first := pkt{when: at(0), src: client, sp: 52001, dst: "203.0.113.9", dp: 443,
		tcp: true, flags: FlagPSH | FlagACK, seq: 2000, win: 64240, payload: hello[:cut]}
	second := pkt{when: at(1), src: client, sp: 52001, dst: "203.0.113.9", dp: 443,
		tcp: true, flags: FlagPSH | FlagACK, seq: 2000 + uint32(cut), win: 64240, payload: hello[cut:]}
	if err := add(a, first); err != nil {
		t.Fatal(err)
	}
	if got := a.Flows()[0].ServerNames; len(got) != 0 {
		t.Fatalf("第一段还没齐就编出了 SNI：%v", got)
	}
	if err := add(a, second); err != nil {
		t.Fatal(err)
	}
	if got := a.Flows()[0].ServerNames; len(got) != 1 || got[0] != "api.example.com" {
		t.Errorf("两段拼齐后仍读不出 SNI：%v", got)
	}
}

func TestClientHello从会话中间开始抓也能读(t *testing.T) {
	// 没抓到 SYN 时 A/B 是按见包先后定的，ClientHello 可能落在 dir=1 上。
	a := NewAggregator(Options{})
	hello := makeClientHello("late.example.com")
	if err := add(a, pkt{when: at(0), src: "203.0.113.9", sp: 443, dst: client, dp: 52002,
		tcp: true, flags: FlagPSH | FlagACK, seq: 1, win: 64240, payload: []byte{0x17, 0x03, 0x03, 0x00, 0x01, 0x00}}); err != nil {
		t.Fatal(err)
	}
	if err := add(a, pkt{when: at(1), src: client, sp: 52002, dst: "203.0.113.9", dp: 443,
		tcp: true, flags: FlagPSH | FlagACK, seq: 100, win: 64240, payload: hello}); err != nil {
		t.Fatal(err)
	}
	if got := a.Flows()[0].ServerNames; len(got) != 1 || got[0] != "late.example.com" {
		t.Errorf("客户端在 dir=1 上时读不出 SNI：%v", got)
	}
}
