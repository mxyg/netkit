package tools

// ── 抓包判定（capture_verdicts.go）与时间线（flow.Table 时间桶）的回归钉子 ──
//
// ★ 判定用**手搭的流结构**做单元级测试：钉的是「给定同一份状态必须算出同一组码」，
//   端到端的真包路径已由 capture_test.go 的四场景测试覆盖。

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	"net.yuhox.com/netkit/internal/capture"
	"net.yuhox.com/netkit/internal/flow"
)

func vcByCode(vs []captureVerdict, code string) *captureVerdict {
	for i := range vs {
		if vs[i].Code == code {
			return &vs[i]
		}
	}
	return nil
}

func TestCaptureVerdicts明文表单(t *testing.T) {
	kept := []*flow.Flow{
		{Key: "k1", Proto: "tcp", App: "http", A: capClient + ":52000", B: "203.0.113.9:80",
			Messages: []flow.Message{{Proto: "http", Method: "POST", Kind: "request"}}},
		{Key: "k2", Proto: "tcp", A: capClient + ":52001", B: "203.0.113.9:443"},
	}
	vs := captureVerdicts(kept)
	if vcByCode(vs, capVPlainForm) == nil {
		t.Fatalf("POST 流应判 %s，实得 %+v", capVPlainForm, vs)
	}
}

func TestCaptureVerdicts凭据脱敏也算命中(t *testing.T) {
	kept := []*flow.Flow{
		{Key: "k1", Proto: "tcp", App: "http", A: capClient + ":52000", B: "203.0.113.9:80",
			Messages: []flow.Message{{Proto: "http", Kind: "response", Creds: 2}}},
		{Key: "k2", Proto: "tcp", A: capClient + ":52001", B: "203.0.113.9:443"},
	}
	if vcByCode(captureVerdicts(kept), capVPlainForm) == nil {
		t.Fatal("带被脱敏凭据的 http 流也应命中 capture-plain-form")
	}
}

func TestCaptureVerdictsTLS喊完名字被RST(t *testing.T) {
	kept := []*flow.Flow{
		{Key: "k1", Proto: "tcp", A: capClient + ":52000", B: "203.0.113.9:443",
			ServerNames: []string{"demo.example.com"},
			TCP:         &flow.TCPStats{Handshake: flow.HSReset}},
		{Key: "k2", Proto: "tcp", A: capClient + ":52001", B: "203.0.113.9:443"},
	}
	vs := captureVerdicts(kept)
	if vcByCode(vs, capVTLSFail) == nil {
		t.Fatalf("SNI+RST 应判 %s，实得 %+v", capVTLSFail, vs)
	}
}

func TestCaptureVerdictsDNS同域名多答案(t *testing.T) {
	ans := func(data string) flow.Message {
		return flow.Message{Proto: "dns", Kind: "response", URI: "demo.example.com",
			Fields: []flow.Field{{K: "答案 demo.example.com", V: "A ttl=60 " + data}}}
	}
	kept := []*flow.Flow{
		{Key: "k1", Proto: "udp", A: capClient + ":53000", B: "10.0.0.1:53",
			Messages: []flow.Message{ans("203.0.113.5")}},
		{Key: "k2", Proto: "udp", A: capClient + ":53000", B: "10.0.0.1:53",
			Messages: []flow.Message{ans("203.0.113.6")}},
	}
	if vcByCode(captureVerdicts(kept), capVDNSAnomaly) == nil {
		t.Fatal("同域名两个不同答案应判 capture-dns-anomaly")
	}
}

func TestCaptureVerdictsDNSfakeip段(t *testing.T) {
	kept := []*flow.Flow{
		{Key: "k1", Proto: "udp", A: capClient + ":53000", B: "10.0.0.1:53",
			Messages: []flow.Message{{Proto: "dns", Kind: "response", URI: "demo.example.com",
				Fields: []flow.Field{{K: "答案 demo.example.com", V: "A ttl=60 198.18.5.5"}}}}},
		{Key: "k2", Proto: "udp", A: capClient + ":53001", B: "10.0.0.1:53",
			Messages: []flow.Message{{Proto: "dns", Kind: "response", URI: "other.example.com",
				Fields: []flow.Field{{K: "答案 other.example.com", V: "A ttl=60 198.18.5.6"}}}}},
	}
	if vcByCode(captureVerdicts(kept), capVDNSAnomaly) == nil {
		t.Fatal("答案落 fake-ip 段应判 capture-dns-anomaly")
	}
}

func TestCaptureVerdicts非常见端口(t *testing.T) {
	kept := []*flow.Flow{
		{Key: "k1", Proto: "tcp", A: capClient + ":52000", B: "203.0.113.9:9099"},
		{Key: "k2", Proto: "tcp", A: capClient + ":52001", B: "203.0.113.9:443"},
	}
	v := vcByCode(captureVerdicts(kept), capVUncommonPorts)
	if v == nil {
		t.Fatal("9099 应进 uncommon-ports")
	}
	// 443 在常见集里，不该出现在端点清单里
	for _, tgt := range v.Targets {
		if tgt == "203.0.113.9:443" {
			t.Errorf("443 不该被点名：%v", v.Targets)
		}
	}
}

func TestCaptureVerdicts对端连进来(t *testing.T) {
	kept := []*flow.Flow{
		{Key: "k1", Proto: "tcp", A: capClient + ":52000", B: "203.0.113.9:443",
			TCP: &flow.TCPStats{Handshake: flow.HSSyn, Syn: [2]int{0, 1}}},
		{Key: "k2", Proto: "tcp", A: capClient + ":52001", B: "203.0.113.9:443"},
	}
	if vcByCode(captureVerdicts(kept), capVInbound) == nil {
		t.Fatal("SYN 只见 B→A 应判 capture-inbound")
	}
}

func TestCaptureVerdicts干净与样本太小(t *testing.T) {
	// 干净：两条互不相干的正常流 → capture-clean
	clean := []*flow.Flow{
		{Key: "k1", Proto: "tcp", A: capClient + ":52000", B: "203.0.113.9:443"},
		{Key: "k2", Proto: "tcp", A: capClient + ":52001", B: "203.0.113.9:443"},
	}
	if vc := vcByCode(captureVerdicts(clean), capVClean); vc == nil {
		t.Fatalf("无异常应判 capture-clean，实得 %+v", captureVerdicts(clean))
	}
	// 样本太小：一条流什么都不说 —— 把「没证据」说成「干净」是在撒谎
	one := clean[:1]
	if vs := captureVerdicts(one); vs != nil {
		t.Fatalf("一条流不出任何判定，实得 %+v", vs)
	}
}

// ── 时间线：桶在 Add 里记，First/Last 推不出来 —— 这里钉的就是这一点 ──

func newShotTable(t *testing.T) *flow.Table {
	t.Helper()
	tb := flow.NewTable(flow.Options{})
	tb.SetInterfaces([]capture.Interface{{Name: "eth0", LinkType: capture.LinkTypeEN10MB}})
	return tb
}

func shotPkt(at time.Time, raw []byte) capture.Packet {
	return capture.Packet{InterfaceIndex: 0, Timestamp: at, Data: raw,
		OrigLen: len(raw), HasTimestamp: true}
}

func TestTimeline两秒一桶(t *testing.T) {
	base := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	tb := newShotTable(t)
	// t0 两包，t0+1s 一包（同桶），t0+2s 一包（新桶），t0+9s 一包（再下一桶）
	pkt := capEth(capMACd, capMACc, capIP4(6, capClient, "203.0.113.9", capTCP(52000, 443, 0x10, 1, nil)))
	for _, off := range []int{0, 0, 1, 2, 9} {
		if err := tb.Add(shotPkt(base.Add(time.Duration(off)*time.Second), pkt)); err != nil {
			t.Fatal(err)
		}
	}
	bl := tb.Timeline(0)
	if len(bl) != 3 {
		t.Fatalf("应 3 个桶（t0/t0+2/t0+8），实得 %d：%+v", len(bl), bl)
	}
	if bl[0].Packets != 3 || bl[0].Bytes != 3*len(pkt) {
		t.Errorf("第一桶应 3 包 3×%d 字节，实得 %+v", len(pkt), bl[0])
	}
	if bl[1].Start != bl[0].Start+2 || bl[2].Start != bl[0].Start+8 {
		t.Errorf("桶起点应按 2 秒对齐递进：%+v", bl)
	}
}

func TestTimeline不带时刻的包不进桶(t *testing.T) {
	base := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	tb := newShotTable(t)
	pkt := capEth(capMACd, capMACc, capIP4(6, capClient, "203.0.113.9", capTCP(52000, 443, 0x10, 1, nil)))
	_ = tb.Add(shotPkt(base, pkt))
	stale := shotPkt(base, pkt)
	stale.HasTimestamp = false
	_ = tb.Add(stale)
	bl := tb.Timeline(0)
	if len(bl) != 1 || bl[0].Packets != 1 {
		t.Fatalf("没时刻的包不许进桶（也不许拿前一包的时刻凑），实得 %+v", bl)
	}
	if !tb.TimelineNoStamp() {
		t.Fatal("口径必须自己说：有包因没时刻被时间线漏掉")
	}
}

func TestTimeline桶没有方向字段(t *testing.T) {
	// 时间线只有包数与字节，没有上/下行 —— 不是偷懒，是这一层不猜方向：
	// 桶里的「方向」若按流回填，是拿 First/Last 编造形状。钉死 JSON 形状不漂。
	b := flow.Bucket{Start: 1, Packets: 2, Bytes: 3}
	raw, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{`"up"`, `"down"`, `"rx"`, `"tx"`} {
		if bytes.Contains(raw, []byte(bad)) {
			t.Errorf("时间桶不该有方向字段 %s：%s", bad, raw)
		}
	}
}
