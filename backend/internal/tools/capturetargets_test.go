package tools

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"net.yuhox.com/netkit/internal/capture"
	"net.yuhox.com/netkit/internal/flow"
)

// 这一份钉的是「能不能从一张抓包表里，把『它连过谁』说清楚」。
//
// ★ 最容易错的地方不是崩，是把三种来路混成一句「域名 = xxx」：
//   SNI 是客户端自己写的，DNS 是本机问过的，HTTP Host 是明文头里的。
//   所以每条用例都盯着 evidence 那一格。

// tlsHello 造一条装得下整条 ClientHello 的 TLS 记录（形状照 RFC 8446）。
func tlsHello(sni string) []byte {
	name := []byte(sni)
	entry := append([]byte{0, byte(len(name) >> 8), byte(len(name))}, name...)
	list := append([]byte{byte(len(entry) >> 8), byte(len(entry))}, entry...)
	ext := []byte{0, 0, byte(len(list) >> 8), byte(len(list))}
	ext = append(ext, list...)

	body := []byte{0x03, 0x03}
	body = append(body, make([]byte, 32)...)
	body = append(body, 0)
	body = append(body, 0, 2, 0x13, 0x01)
	body = append(body, 1, 0)
	body = append(body, byte(len(ext)>>8), byte(len(ext)))
	body = append(body, ext...)
	hs := []byte{1, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	hs = append(hs, body...)
	rec := []byte{0x16, 0x03, 0x01, byte(len(hs) >> 8), byte(len(hs))}
	return append(rec, hs...)
}

func tlsPacket(when time.Time, sni string) capture.Packet {
	seg := capTCP(52000, 443, 0x18, 1000, tlsHello(sni))
	return capPkt(when, capEth(capMACd, capMACc, capIP4(6, capClient, "203.0.113.9", seg)))
}

// tcpFlow 造一条能直接交给 targetRows 的流。
func tcpFlow(key, b string, packets int, sni ...string) *flow.Flow {
	return &flow.Flow{
		Key: key, Proto: "tcp", A: capClient + ":52000", B: b,
		Packets: packets, Bytes: packets * 100,
		ServerNames: sni,
		TCP:         &flow.TCPStats{Handshake: flow.HSEstablished},
		First:       time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC),
		Last:        time.Date(2026, 12, 3, 10, 0, 5, 0, time.UTC),
	}
}

func rowByName(rows []map[string]any, name string) map[string]any {
	for _, r := range rows {
		if r["name"] == name || r["address"] == name {
			return r
		}
	}
	return nil
}

func hasEvidence(r map[string]any, want string) bool {
	ev, _ := r["evidence"].([]string)
	for _, e := range ev {
		if e == want {
			return true
		}
	}
	return false
}

func TestTargets按域名聚合且证据分开标(t *testing.T) {
	fls := []*flow.Flow{
		tcpFlow("k1", "203.0.113.9:443", 30, "vote.example.cn"),
		tcpFlow("k2", "203.0.113.9:443", 10, "vote.example.cn"),
		func() *flow.Flow {
			f := tcpFlow("k3", "198.51.100.7:80", 5)
			f.Messages = []flow.Message{{Proto: "http", Fields: []flow.Field{{K: "Host", V: "open.example.com"}}}}
			return f
		}(),
		tcpFlow("k4", "203.0.113.20:443", 3),                // 这一份里没看见任何名字
		{Key: "k5", Proto: "arp", B: "1.2.3.4", Packets: 1}, // 没有服务地址这一说，不该进表
	}
	rows, list, used := targetRows(fls, map[string]string{}, false, "", map[string]bool{})
	if used != 4 {
		t.Errorf("纳入了 %d 条流，要 4（ARP 那条不算）", used)
	}
	if len(list) != 3 {
		t.Fatalf("归出 %d 个目标，要 3：%v", len(list), rows)
	}
	vote := rowByName(rows, "vote.example.cn")
	if vote == nil {
		t.Fatalf("SNI 那个域名没进表：%v", rows)
	}
	if vote["packets"] != 40 || vote["flows"] != 2 {
		t.Errorf("同一个域名的两条流没合起来：%+v", vote)
	}
	if !hasEvidence(vote, "tls-sni") {
		t.Errorf("SNI 那一格没标出来：%+v", vote)
	}
	if vote["encrypted"] != true || vote["directionKnown"] != true {
		t.Errorf("443 与方向那两格不对：%+v", vote)
	}
	open := rowByName(rows, "open.example.com")
	if open == nil || !hasEvidence(open, "http-host") {
		t.Errorf("明文 HTTP 的 Host 没被收进来：%+v", open)
	}
	bare := rowByName(rows, "203.0.113.20")
	if bare == nil {
		t.Fatalf("没有名字的那条流被弄丢了：%v", rows)
	}
	if _, named := bare["name"]; named {
		t.Errorf("没看见域名却编了一个：%+v", bare)
	}
	ev, _ := bare["evidence"].([]string)
	if len(ev) != 0 {
		t.Errorf("没有证据却标了来路：%v", ev)
	}
}

func TestTargetsDNS应答给没带SNI的流补名字(t *testing.T) {
	dnsFl := &flow.Flow{Proto: "udp", A: capClient + ":53000", B: "192.0.2.53:53", Packets: 2,
		Messages: []flow.Message{
			{Proto: "dns", Kind: "query", URI: "vote.example.cn"},
			{Proto: "dns", Kind: "response", URI: "vote.example.cn", Fields: []flow.Field{
				{K: "答案 vote.example.cn", V: "vote.example.cn A ttl=60 203.0.113.9"},
			}},
			{Proto: "dns", Kind: "response", URI: "vote.example.cn", Fields: []flow.Field{
				{K: "答案 cname", V: "vote.example.cn CNAME ttl=60 cdn.example.net"}, // 不是 IP，不许收
			}},
		}}
	questions, byIP := dnsNameEvidence([]*flow.Flow{dnsFl})
	if len(questions) != 1 || questions[0] != "vote.example.cn" {
		t.Errorf("问过的名字没单列出来：%v", questions)
	}
	if byIP["203.0.113.9"] != "vote.example.cn" {
		t.Errorf("域名→IP 没对上：%v", byIP)
	}
	if len(byIP) != 1 {
		t.Errorf("CNAME 被当成 IP 收进来了：%v", byIP)
	}

	rows, _, _ := targetRows([]*flow.Flow{tcpFlow("k1", "203.0.113.9:443", 8)}, byIP, false, "", map[string]bool{})
	r := rowByName(rows, "vote.example.cn")
	if r == nil || !hasEvidence(r, "dns-answer") {
		t.Errorf("DNS 应答没给这条 443 补上名字：%v", rows)
	}
}

func TestTargets名字不一致时不替人挑一个(t *testing.T) {
	// SNI 说是 A，DNS 说这一台是 B：这种不一致本身就是要给人看的线索，
	// 按「更像真的」挑一个，等于替人把这条线索抹掉。
	byIP := map[string]string{"203.0.113.9": "other.example.net"}
	rows, _, _ := targetRows([]*flow.Flow{
		tcpFlow("k1", "203.0.113.9:443", 8, "vote.example.cn"),
	}, byIP, false, "", map[string]bool{})
	if len(rows) != 2 {
		t.Fatalf("两个名字该各归一份，归成了 %d 份：%v", len(rows), rows)
	}
	if rowByName(rows, "vote.example.cn") == nil || rowByName(rows, "other.example.net") == nil {
		t.Errorf("两个名字有一个被吞了：%v", rows)
	}
}

func TestTargets筛选与方向口径(t *testing.T) {
	fls := []*flow.Flow{
		tcpFlow("k1", "203.0.113.9:443", 9, "vote.example.cn"),
		func() *flow.Flow {
			f := tcpFlow("k2", "203.0.113.20:443", 2)
			f.TCP = nil // 从会话中间开始抓，没见过 SYN：方向不明
			return f
		}(),
	}
	rows, _, _ := targetRows(fls, map[string]string{}, true, "", map[string]bool{})
	if len(rows) != 1 || rowByName(rows, "vote.example.cn") == nil {
		t.Errorf("namedOnly 没把没名字的筛掉：%v", rows)
	}
	rows, _, _ = targetRows(fls, map[string]string{}, false, "203.0.113.20", map[string]bool{})
	if len(rows) != 1 {
		t.Errorf("host 筛完该只剩一条：%v", rows)
	}
	rows, _, _ = targetRows(fls, map[string]string{}, false, "", map[string]bool{})
	for _, r := range rows {
		if r["address"] == "203.0.113.20" && r["directionKnown"] != false {
			t.Errorf("没抓到 SYN 却把方向说死了：%+v", r)
		}
	}
	rows, _, _ = targetRows(fls, map[string]string{}, false, "不存在的域名", map[string]bool{})
	if len(rows) != 0 {
		t.Errorf("筛不到任何东西时还给了 %d 条：%v", len(rows), rows)
	}
}

func TestTargets方向反了时不把本机列成目标(t *testing.T) {
	// ★ 真抓包里踩到的：从会话中间开始抓，服务端先发包 → A 是服务端、B 是本机，
	//   照抄 B 会把本机地址写成一个「外部目标」，还能占掉半张表。
	locals := map[string]bool{capClient: true, "127.0.0.1": true}
	fls := []*flow.Flow{
		{Key: "k1", Proto: "tcp", A: "203.0.113.9:443", B: capClient + ":52000",
			Packets: 12, Bytes: 1200, TCP: nil},
		{Key: "k2", Proto: "tcp", A: "127.0.0.1:8080", B: "127.0.0.1:53000",
			Packets: 5, Bytes: 500, TCP: nil}, // 两端都是本机：回环，不算外部目标
	}
	rows, _, used := targetRows(fls, map[string]string{}, false, "", locals)
	if used != 1 {
		t.Errorf("回环那条不该算外部目标，纳入了 %d 条", used)
	}
	if rowByName(rows, capClient) != nil {
		t.Errorf("本机地址被列成外部目标了：%v", rows)
	}
	r := rowByName(rows, "203.0.113.9")
	if r == nil {
		t.Fatalf("真正的远端没进表：%v", rows)
	}
	if r["endpointFlipped"] != true {
		t.Errorf("换了端却没标出来：%+v", r)
	}
	ports, _ := r["ports"].([]int)
	if len(ports) != 1 || ports[0] != 443 {
		t.Errorf("换端后端口该取远端那一个 443，拿到 %v", ports)
	}
}

func TestTargets参数与没账(t *testing.T) {
	fixCaptureEnv(t)
	for _, tc := range []struct {
		name string
		arg  map[string]any
	}{
		{"limit 超上限", map[string]any{"limit": 99999}},
		{"limit 负", map[string]any{"limit": -1}},
		{"参数不是 JSON", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var raw json.RawMessage
			if tc.name == "参数不是 JSON" {
				raw = json.RawMessage(`{坏`)
			} else {
				raw = capArgs(t, tc.arg)
			}
			if _, err := captureTargetsTool.Invoke(context.Background(), raw); err == nil {
				t.Errorf("%s 没被挡住", tc.name)
			}
		})
	}
	v := callCap(t, captureTargetsTool, map[string]any{})
	if v.Code != capNothing {
		t.Fatalf("手上没账时该报 %s，报成 %s（%s）", capNothing, v.Code, v.Note)
	}
	if !strings.Contains(v.Note, "net.capture.start") {
		t.Errorf("没账时没给下一步：%s", v.Note)
	}
}

// 端到端：真起一路假采集口、喂一个带 ClientHello 的 443 包，工具要能把域名交出来。
func TestTargets端到端从抓包里读出域名(t *testing.T) {
	fixCaptureEnv(t)
	when := time.Now().Add(-time.Second)
	src := newFake([]capture.Packet{tlsPacket(when, "vote.example.cn")}, capture.Stats{Packets: 1})
	useFakeSource(t, src)
	v := callCap(t, captureStartTool, map[string]any{})
	if v.Code != capRunning {
		t.Fatalf("这一路没起来：%s（%s）", v.Code, v.Note)
	}
	waitFor(t, "那一包进表", func() bool {
		l := currentLedger()
		return l != nil && l.packets == 1
	})

	got := callCap(t, captureTargetsTool, map[string]any{})
	if got.Code != capTargets {
		t.Fatalf("目标清单没出来：%s（%s）", got.Code, got.Note)
	}
	rows, _ := got.Values["targets"].([]map[string]any)
	if len(rows) == 0 {
		t.Fatalf("一个目标都没归出来：%+v", got.Values)
	}
	if r := rowByName(rows, "vote.example.cn"); r == nil || !hasEvidence(r, "tls-sni") {
		t.Errorf("443 上的 SNI 没进清单：%v", rows)
	}
	for _, w := range []string{"HTTPS", "进程", "接口路径", "directionKnown"} {
		if !strings.Contains(got.Note, w) {
			t.Errorf("note 里少了边界说明 %q：%s", w, got.Note)
		}
	}
	// 明细表也要带同一格：人从 flows 表点进来时，不该又看不见域名。
	f := callCap(t, captureFlowsTool, map[string]any{})
	if _, ok := f.Values["flows"].([]any); !ok {
		t.Fatalf("流表没出来：%+v", f.Values)
	}
	b, _ := json.Marshal(f.Values["flows"])
	if !strings.Contains(string(b), "vote.example.cn") {
		t.Errorf("flows 表上没带 serverNames：%s", b)
	}
}
