package tools

// net.capture.dns / net.capture.tls / 长跑分段的测试。
//
// ★ 造包沿用 capture_test.go 的 capEth/capIP4/capTCP；DNS 报文按 RFC 1035
// 手拼最小字节（头 12 字节 + 名字 + 问题/答案段），名字段不带压缩指针、
// 答案的名字用 0xC00C 指回问题段 —— 两种写法 flow 层都认。
//
// ★ 分段的测试不能真等一分钟：先按 1 分钟开路（把参数校验那条路真走一遍），
// 再把这一路的段时长拨到 30ms 并把段起点拨回一秒前 —— 检查与写盘在
// 同一把锁里，测试改这两格也走同一把锁，不打架。

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"net.yuhox.com/netkit/internal/capture"
	"net.yuhox.com/netkit/internal/ots"
)

// ── 造 DNS 报文 ──

func dnsNameBytes(name string) []byte {
	b := make([]byte, 0, len(name)+2)
	for _, label := range strings.Split(name, ".") {
		b = append(b, byte(len(label)))
		b = append(b, label...)
	}
	return append(b, 0)
}

func capUDP(sp, dp uint16, body []byte) []byte {
	b := make([]byte, 8)
	binary.BigEndian.PutUint16(b[0:2], sp)
	binary.BigEndian.PutUint16(b[2:4], dp)
	binary.BigEndian.PutUint16(b[4:6], uint16(8+len(body)))
	return append(b, body...)
}

// capDNSQuery 一条最小的问题报文（IN 类），问题类型由调用方给。
func capDNSQuery(id uint16, name string, qtype uint16) []byte {
	b := make([]byte, 12)
	binary.BigEndian.PutUint16(b[0:2], id)
	b[2] = 0x01 // RD
	binary.BigEndian.PutUint16(b[4:6], 1)
	b = append(b, dnsNameBytes(name)...)
	b = binary.BigEndian.AppendUint16(b, qtype)
	b = binary.BigEndian.AppendUint16(b, 1) // IN
	return b
}

// capDNSResponse 一条最小的应答：问题类型、rcode 与答案段由调用方给。
// ★ flags 在第 2–3 字节：QR 在 flags[0] 最高位，rcode 在 flags[1] 低四位。
func capDNSResponse(id uint16, name string, qtype uint16, rcode byte, answers ...[]byte) []byte {
	b := make([]byte, 12)
	binary.BigEndian.PutUint16(b[0:2], id)
	b[2] = 0x80 // QR = response
	b[3] = 0x80 | rcode
	binary.BigEndian.PutUint16(b[4:6], 1)
	binary.BigEndian.PutUint16(b[6:8], uint16(len(answers)))
	b = append(b, dnsNameBytes(name)...)
	b = binary.BigEndian.AppendUint16(b, qtype)
	b = binary.BigEndian.AppendUint16(b, 1)
	for _, a := range answers {
		b = append(b, a...)
	}
	return b
}

// capDNSAnswer 一条答案记录：名字用指针指回问题段（偏移 12）。
func capDNSAnswer(typ uint16, rdata []byte) []byte {
	b := []byte{0xC0, 0x0C}
	b = binary.BigEndian.AppendUint16(b, typ)
	b = binary.BigEndian.AppendUint16(b, 1) // IN
	b = binary.BigEndian.AppendUint32(b, 60)
	b = binary.BigEndian.AppendUint16(b, uint16(len(rdata)))
	return append(b, rdata...)
}

func capDNSA(ip net.IP) []byte    { return capDNSAnswer(1, ip.To4()) }
func capDNSAAAA(ip net.IP) []byte { return capDNSAnswer(28, ip.To16()) }

func capDNSPTR(target string) []byte { return capDNSAnswer(12, dnsNameBytes(target)) }

// capClientHello 一条带 SNI 的最小 ClientHello（TLS 1.2 记录层形状）。
func capClientHello(sni string) []byte {
	name := []byte(sni)
	listLen := len(name) + 3
	extData := binary.BigEndian.AppendUint16(nil, uint16(listLen))
	extData = append(extData, 0x00) // host_name
	extData = binary.BigEndian.AppendUint16(extData, uint16(len(name)))
	extData = append(extData, name...)
	ext := binary.BigEndian.AppendUint16(nil, 0x0000) // server_name
	ext = binary.BigEndian.AppendUint16(ext, uint16(len(extData)))
	ext = append(ext, extData...)

	body := []byte{0x03, 0x03}
	body = append(body, make([]byte, 32)...) // random
	body = append(body, 0x00)                // session id 空
	body = binary.BigEndian.AppendUint16(body, 2)
	body = append(body, 0x00, 0x2f) // 一套密码套件
	body = append(body, 1, 0)       // 压缩方法 null
	body = binary.BigEndian.AppendUint16(body, uint16(len(ext)))
	body = append(body, ext...)

	hs := []byte{0x01, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	hs = append(hs, body...)
	rec := []byte{0x16, 0x03, 0x01, byte(len(hs) >> 8), byte(len(hs))}
	return append(rec, hs...)
}

// ── DNS 问答表 ──

const (
	dnsClientPort = 53456
	dnsServerIP   = "10.0.0.1"
)

func dnsQAPackets(base time.Time) []capture.Packet {
	ep := capClient // 192.168.1.10
	out := []capture.Packet{
		capPkt(base, capEth(capMACd, capMACc,
			capIP4(17, ep, dnsServerIP, capUDP(dnsClientPort, 53, capDNSQuery(0x1001, "cam.example.com", 1))))),
		capPkt(base.Add(10*time.Millisecond), capEth(capMACc, capMACd,
			capIP4(17, dnsServerIP, ep, capUDP(53, dnsClientPort,
				capDNSResponse(0x1001, "cam.example.com", 1, 0, capDNSA(net.IPv4(1, 2, 3, 4)), capDNSA(net.IPv4(5, 6, 7, 8))))))),
		capPkt(base.Add(20*time.Millisecond), capEth(capMACd, capMACc,
			capIP4(17, ep, dnsServerIP, capUDP(dnsClientPort, 53, capDNSQuery(0x1002, "api.example.com", 1))))),
		capPkt(base.Add(25*time.Millisecond), capEth(capMACc, capMACd,
			capIP4(17, dnsServerIP, ep, capUDP(53, dnsClientPort,
				capDNSResponse(0x1002, "api.example.com", 1, 0, capDNSA(net.IPv4(9, 9, 9, 9))))))),
		capPkt(base.Add(30*time.Millisecond), capEth(capMACd, capMACc,
			capIP4(17, ep, dnsServerIP, capUDP(dnsClientPort, 53, capDNSQuery(0x1003, "missing.example.com", 1))))),
		capPkt(base.Add(40*time.Millisecond), capEth(capMACd, capMACc,
			capIP4(17, ep, dnsServerIP, capUDP(dnsClientPort, 53, capDNSQuery(0x1004, "gone.example.com", 1))))),
		capPkt(base.Add(42*time.Millisecond), capEth(capMACc, capMACd,
			capIP4(17, dnsServerIP, ep, capUDP(53, dnsClientPort,
				capDNSResponse(0x1004, "gone.example.com", 1, 3))))),
	}
	// mDNS：查询与应答来自两台不同的机器（组播没有「服务器」）。
	out = append(out,
		capPkt(base.Add(50*time.Millisecond), capEth(capMACd, capMACc,
			capIP4(17, ep, "224.0.0.251", capUDP(5353, 5353, capDNSQuery(0, "cam.local", 12))))),
		capPkt(base.Add(55*time.Millisecond), capEth(capMACd, net.HardwareAddr{0x02, 0xaa, 0x00, 0x00, 0x00, 0x77},
			capIP4(17, "192.168.1.77", "224.0.0.251", capUDP(5353, 5353,
				capDNSResponse(0, "cam.local", 12, 0, capDNSPTR("cam-abc.local"))))),
		))
	return out
}

func tableRowsOf(t *testing.T, v ots.Verdict, key string) []map[string]any {
	t.Helper()
	out := []map[string]any{}
	raw, err := json.Marshal(v.Values[key])
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("%s 这一格不是一张行表：%v", key, err)
	}
	return out
}

func findRow(t *testing.T, rows []map[string]any, domain, answer string) map[string]any {
	t.Helper()
	for _, r := range rows {
		ans, _ := r["answer"].(string)
		if r["domain"] == domain && ans == answer {
			return r
		}
	}
	t.Fatalf("没有找到 domain=%q answer=%q 的行，只有：%v", domain, answer, rows)
	return nil
}

func TestDNS问答表配对耗时与异常标行(t *testing.T) {
	fixCaptureEnv(t)
	base := time.Now().Add(-time.Second)
	pkts := dnsQAPackets(base)
	src := newFake(pkts, capture.Stats{Packets: uint64(len(pkts))})
	useFakeSource(t, src)
	callCap(t, captureStartTool, map[string]any{})
	waitFor(t, "问答都进表", func() bool {
		l := currentLedger()
		return l != nil && l.packets == len(pkts)
	})

	v := callCap(t, captureDNSTool, map[string]any{})
	if v.Code != capDNSTable {
		t.Fatalf("应该报 %s，报成 %s（%s）", capDNSTable, v.Code, v.Note)
	}
	rows := tableRowsOf(t, v, "rows")
	if got := v.Values["rowCount"]; got != 7 {
		t.Errorf("2+1+1+1+2（mDNS 一问一答各一行）= 7 行，成了 %v：%s", got, v.Note)
	}
	if len(rows) != 7 {
		t.Fatalf("行数对不上：%d", len(rows))
	}
	// 同域名两个不同答案：两行都标 anomaly，耗时都是问答时刻差。
	for _, ans := range []string{"1.2.3.4", "5.6.7.8"} {
		r := findRow(t, rows, "cam.example.com", ans)
		if r["anomaly"] != true {
			t.Errorf("多答案的域没标 anomaly：%v", r)
		}
		if r["latencyMs"] != float64(10) {
			t.Errorf("耗时应该是 10ms，成了 %v", r["latencyMs"])
		}
		if r["asker"] != capClient+":53456" || r["answerer"] != dnsServerIP+":53" {
			t.Errorf("问题方/应答方反了或错了：%v / %v", r["asker"], r["answerer"])
		}
		if r["type"] != "A" || r["answered"] != true || r["rcode"] != float64(0) {
			t.Errorf("类型/answered/rcode 不对：%v", r)
		}
	}
	// 单答案：不标 anomaly，耗时取自己那一对。
	r := findRow(t, rows, "api.example.com", "9.9.9.9")
	if r["anomaly"] != false {
		t.Error("单答案的域被误标了 anomaly")
	}
	if r["latencyMs"] != float64(5) {
		t.Errorf("耗时应该是 5ms，成了 %v", r["latencyMs"])
	}
	// 问了没答：一行、answered=false、不给 rcode（0 会被读成 NOERROR）。
	r = findRow(t, rows, "missing.example.com", "")
	if r["answered"] != false {
		t.Error("没等到答的一行被标成 answered")
	}
	if _, ok := r["rcode"]; ok {
		t.Error("没答的一行不该带 rcode")
	}
	// NXDOMAIN：answered=true、rcode=3。
	r = findRow(t, rows, "gone.example.com", "")
	if r["answered"] != true || r["rcode"] != float64(3) {
		t.Errorf("rcode 没带到行上：%v", r)
	}
	// mDNS 的应答者是自己那台机器，不是组播地址。
	r = findRow(t, rows, "cam.local", "cam-abc.local")
	if r["answerer"] != "192.168.1.77:5353" {
		t.Errorf("mDNS 应答方应是 192.168.1.77:5353，成了 %v", r["answerer"])
	}
	if r["type"] != "PTR" {
		t.Errorf("PTR 类型没带出来：%v", r["type"])
	}
	// 异常域名清单也单独给一份（界面按它出提示）。
	anomsRaw, _ := json.Marshal(v.Values["anomalies"])
	var anoms []string
	_ = json.Unmarshal(anomsRaw, &anoms)
	if len(anoms) != 1 || anoms[0] != "cam.example.com" {
		t.Errorf("异常域名清单不对：%v", anoms)
	}
	if !strings.Contains(v.Note, "anomaly") {
		t.Errorf("note 里没把异常那句说出来：%s", v.Note)
	}
}

func TestDNS表按host收窄与空表两种(t *testing.T) {
	fixCaptureEnv(t)
	pkts := dnsQAPackets(time.Now().Add(-time.Second))
	src := newFake(pkts, capture.Stats{Packets: uint64(len(pkts))})
	useFakeSource(t, src)
	callCap(t, captureStartTool, map[string]any{})
	waitFor(t, "问答都进表", func() bool {
		l := currentLedger()
		return l != nil && l.packets == len(pkts)
	})

	v := callCap(t, captureDNSTool, map[string]any{"host": "api.example.com"})
	if got := v.Values["rowCount"]; got != 1 {
		t.Errorf("点名一个域名应该只出 1 行，成了 %v", got)
	}
	if v.Values["host"] != "api.example.com" {
		t.Errorf("host 没回显：%v", v.Values["host"])
	}
	empty := callCap(t, captureDNSTool, map[string]any{"host": "nomatch.cn"})
	if empty.Code != capDNSTable {
		t.Fatalf("筛光了也应该照报 %s，报成 %s", capDNSTable, empty.Code)
	}
	if got := empty.Values["rowCount"]; got != 0 {
		t.Errorf("不匹配的 host 应该 0 行，成了 %v", got)
	}
	if !strings.Contains(empty.Note, "没有匹配 nomatch.cn") {
		t.Errorf("空表要明说这份账里没有匹配的 DNS 报文：%s", empty.Note)
	}
}

// ── TLS 握手摘要 ──

func tlsFlows(base time.Time) []capture.Packet {
	// 流一：完整三次握手 + ClientHello（SNI www.example.com）→ established。
	out := []capture.Packet{
		capPkt(base, capEth(capMACd, capMACc,
			capIP4(6, capClient, "93.184.216.34", capTCP(51234, 443, 0x02, 1000, nil)))),
		capPkt(base.Add(time.Millisecond), capEth(capMACc, capMACd,
			capIP4(6, "93.184.216.34", capClient, capTCP(443, 51234, 0x12, 5000, nil)))),
		capPkt(base.Add(2*time.Millisecond), capEth(capMACd, capMACc,
			capIP4(6, capClient, "93.184.216.34", capTCP(51234, 443, 0x10, 1001, nil)))),
		capPkt(base.Add(3*time.Millisecond), capEth(capMACd, capMACc,
			capIP4(6, capClient, "93.184.216.34", capTCP(51234, 443, 0x18, 1001, capClientHello("www.example.com"))))),
	}
	// 流二：只见到 ClientHello 与服务端的 RST → reset，RST 1 次。
	mac2 := net.HardwareAddr{0x02, 0x11, 0x00, 0x00, 0x00, 0x66}
	out = append(out,
		capPkt(base.Add(10*time.Millisecond), capEth(capMACd, mac2,
			capIP4(6, "192.168.1.11", "93.184.216.99", capTCP(51999, 443, 0x18, 2000, capClientHello("api.example.net"))))),
		capPkt(base.Add(15*time.Millisecond), capEth(mac2, capMACd,
			capIP4(6, "93.184.216.99", "192.168.1.11", capTCP(443, 51999, 0x04, 2001, nil)))),
	)
	return out
}

func TestTLS握手摘要只给公开握手信息(t *testing.T) {
	fixCaptureEnv(t)
	pkts := tlsFlows(time.Now().Add(-time.Second))
	src := newFake(pkts, capture.Stats{Packets: uint64(len(pkts))})
	useFakeSource(t, src)
	callCap(t, captureStartTool, map[string]any{})
	waitFor(t, "两条 TLS 流都进表", func() bool {
		l := currentLedger()
		return l != nil && l.packets == len(pkts)
	})

	v := callCap(t, captureTLSTool, map[string]any{})
	if v.Code != capTLSTable {
		t.Fatalf("应该报 %s，报成 %s（%s）", capTLSTable, v.Code, v.Note)
	}
	rows := tableRowsOf(t, v, "rows")
	if len(rows) != 2 || v.Values["flowCount"] != 2 {
		t.Fatalf("两条流各一行，成了 %d 行（%v）：%s", len(rows), v.Values["flowCount"], v.Note)
	}
	r := findRow(t, rows, "api.example.net", "")
	if r["handshake"] != "reset" || r["rst"] != float64(1) {
		t.Errorf("被 RST 的那条应该 handshake=reset、rst=1：%v", r)
	}
	if r["sniBy"] != "tls-sni" {
		t.Errorf("SNI 来路要标 tls-sni：%v", r)
	}
	if r["bytes"].(float64) <= 0 || r["packets"].(float64) < 2 {
		t.Errorf("字节数/包数没带出来：%v", r)
	}
	r = findRow(t, rows, "www.example.com", "")
	if r["handshake"] != "established" || r["rst"] != float64(0) {
		t.Errorf("握手齐的那条应该 established、rst=0：%v", r)
	}
	if !strings.Contains(v.Note, "解密") {
		t.Errorf("没写明这一格不解密、只有公开信息：%s", v.Note)
	}

	// host 收窄与筛光。
	v = callCap(t, captureTLSTool, map[string]any{"host": "example.net"})
	if got := v.Values["rowCount"]; got != 1 {
		t.Errorf("按 example.net 收窄应该 1 行，成了 %v", got)
	}
	empty := callCap(t, captureTLSTool, map[string]any{"host": "nomatch.cn"})
	if empty.Code != capTLSTable || empty.Values["rowCount"] != 0 {
		t.Errorf("筛光了应该 0 行照报 %s：%v", capTLSTable, empty.Values["rowCount"])
	}
}

// ── 没账时的两种 ──

func TestDNS与TLS没账时报没账判定(t *testing.T) {
	fixCaptureEnv(t)
	for _, tool := range []ots.Tool{captureDNSTool, captureTLSTool} {
		v := callCap(t, tool, map[string]any{})
		if v.Code != capNothing {
			t.Errorf("%s 没账应该报 %s，报成 %s", tool.Name, capNothing, v.Code)
		}
	}
	// ★ 新码不许与「没账」混用：混了界面就分不清「没数据」和「没抓包」。
	if capDNSTable == capNothing || capTLSTable == capNothing || capDNSTable == capTLSTable {
		t.Fatal("判定码互相撞了")
	}
}

// ── 长跑分段 ──

// pushSource 是可以一边跑一边喂包的假采集口：newFake 的包是一次性的，
// 分段要的是「第一段抓完、把计划拨短、再喂一包看它换文件」。
type pushSource struct {
	mu        sync.Mutex
	queue     []capture.Packet
	push      chan struct{}
	closed    chan struct{}
	closeOnce sync.Once
	ifaces    []capture.Interface
}

func newPushSource() *pushSource {
	return &pushSource{
		push:   make(chan struct{}, 1),
		closed: make(chan struct{}),
		ifaces: []capture.Interface{{Name: "eth0", LinkType: capture.LinkTypeEN10MB, SnapLen: capture.DefaultSnapLen}},
	}
}

func (s *pushSource) send(p capture.Packet) {
	s.mu.Lock()
	s.queue = append(s.queue, p)
	s.mu.Unlock()
	select {
	case s.push <- struct{}{}:
	default:
	}
}

func (s *pushSource) Next() (capture.Packet, error) {
	for {
		s.mu.Lock()
		if len(s.queue) > 0 {
			p := s.queue[0]
			s.queue = s.queue[1:]
			s.mu.Unlock()
			return p, nil
		}
		s.mu.Unlock()
		select {
		case <-s.push:
		case <-s.closed:
			return capture.Packet{}, capture.ErrClosed
		}
	}
}

func (s *pushSource) Stats() capture.Stats            { return capture.Stats{} }
func (s *pushSource) Interfaces() []capture.Interface { return s.ifaces }
func (s *pushSource) Close() error {
	s.closeOnce.Do(func() { close(s.closed) })
	return nil
}

func Test长跑分段换文件并把每一段列出来(t *testing.T) {
	fixCaptureEnv(t)
	ps := newPushSource()
	useFakeSource(t, ps)
	base := time.Now().Add(-time.Minute)

	v := callCap(t, captureStartTool, map[string]any{"segmentMinutes": 1})
	firstPath, _ := v.Values["file"].(string)
	if firstPath == "" {
		t.Fatal("判定里没写文件落在哪")
	}
	onePacket := func(seq uint32) capture.Packet {
		return capPkt(base.Add(time.Duration(seq)*time.Millisecond),
			capEth(capMACd, capMACc,
				capIP4(6, capClient, capDevice, capTCP(51234, 554, 0x18, seq, []byte("OPTIONS rtsp://x RTSP/1.0\r\nCSeq: 1\r\n\r\n")))))
	}
	ps.send(onePacket(1000))
	waitFor(t, "第一段收到 1 包", func() bool {
		l := currentLedger()
		return l != nil && l.packets == 1
	})

	// 把这一路的段时长拨到 30ms、段起点拨回一秒前：等价于「这一段已经超时」，
	// 不用真等一分钟。改与读走同一把锁。
	captureSource.mu.Lock()
	r := captureSource.run
	if r == nil {
		captureSource.mu.Unlock()
		t.Fatal("这一路已经不在了")
	}
	r.plan.segment = 30 * time.Millisecond
	r.led.segStart = time.Now().Add(-time.Second)
	captureSource.mu.Unlock()

	ps.send(onePacket(1500))
	waitFor(t, "超时的那一包触发换文件", func() bool {
		l := currentLedger()
		return l != nil && len(l.segments) == 1
	})
	led := currentLedger()
	if seg := led.segments[0]; seg.File != firstPath || seg.Packets != 1 {
		t.Errorf("第一段的账不对：文件 %s、%d 包（应 %s、1 包）", seg.File, seg.Packets, firstPath)
	}
	if led.path == firstPath {
		t.Error("换段之后还指着旧文件")
	}
	if _, err := os.Stat(led.path); err != nil {
		t.Errorf("新的段文件没落盘：%v", err)
	}

	// 第二段也记账。
	ps.send(onePacket(2000))
	waitFor(t, "第二段收到 1 包", func() bool {
		l := currentLedger()
		return l != nil && l.packets == 3
	})

	stop := callCap(t, captureStopTool, map[string]any{})
	if stop.Code != capStopped {
		t.Fatalf("应该报 %s，报成 %s", capStopped, stop.Code)
	}
	segs, _ := stop.Values["segments"].([]any)
	if len(segs) != 2 {
		t.Fatalf("stop 的账里应该有 2 段，成了 %d 段：%s", len(segs), stop.Note)
	}
	if !strings.Contains(stop.Note, firstPath) || !strings.Contains(stop.Note, led.path) {
		t.Errorf("stop 的 note 没把全部段列出来：%s", stop.Note)
	}
	if !strings.Contains(stop.Note, "分了 2 段") {
		t.Errorf("没写分段数：%s", stop.Note)
	}
	// 两份段文件都得能读回来（收尾的 pcapng 要打得开）：第一段 1 包，第二段 2 包。
	for _, tc := range []struct {
		path  string
		pkts  int
		owner string
	}{{firstPath, 1, "第一段"}, {led.path, 2, "第二段"}} {
		b, err := os.ReadFile(tc.path)
		if err != nil {
			t.Fatalf("段文件读不到了：%v", err)
		}
		if n := countFilePackets(t, b); n != tc.pkts {
			t.Errorf("%s %s 里应该是 %d 包，读到 %d 包", tc.owner, tc.path, tc.pkts, n)
		}
	}
}

func Test分段参数的边界与不开分段行为不变(t *testing.T) {
	fixCaptureEnv(t)
	useFakeSource(t, newFake(nil, capture.Stats{}))
	for _, m := range []map[string]any{{"segmentMinutes": -1}, {"segmentMinutes": 61}} {
		if _, err := captureStartTool.Invoke(context.Background(), capArgs(t, m)); err == nil {
			t.Errorf("%v 这种分段参数居然收了", m)
		} else if ots.AsError(err).Code != ots.ErrInvalidArgument {
			t.Errorf("参数错应该报 invalid-argument，报成了 %v", ots.AsError(err).Code)
		}
	}
	// 不给参数：行为与从前一样，不分段（ledger 上没有段账）。
	callCap(t, captureStartTool, map[string]any{})
	waitFor(t, "这一路起来", func() bool { return currentLedger() != nil })
	if led := currentLedger(); len(led.segments) != 0 {
		t.Errorf("没开分段却留下了 %d 段的账", len(led.segments))
	}
	// stop 不带段账时 note 里没有「分了 N 段」那句。
	if strings.Contains(callCap(t, captureStopTool, map[string]any{}).Note, "分了") {
		t.Error("没分段也把分段那句写上了")
	}
}

func Test反证分段与异常归组的账自己站得住(t *testing.T) {
	// ① 段清单是「文件换过几次」的事实：文件名与包数都必须列出来；没分段就没有那句。
	led := &captureLedger{segments: []captureSegment{{
		File: "/x/a.pcapng", StartedAt: time.Now(), EndedAt: time.Now().Add(time.Second), Packets: 3,
	}}}
	if s := captureSegmentClause(led); !strings.Contains(s, "/x/a.pcapng") || !strings.Contains(s, "3 包") {
		t.Errorf("段清单没把文件与包数列出来：%s", s)
	}
	if captureSegmentClause(&captureLedger{}) != "" {
		t.Error("没分段不该有分段那句")
	}
	// ② 异常归组：同域名多答案才标，单答案不标。
	rows := []map[string]any{
		{"domain": "a", "answer": "1"}, {"domain": "a", "answer": "2"}, {"domain": "b", "answer": "3"},
	}
	anoms := dnsAnomalousDomains(rows)
	if len(anoms) != 1 || anoms[0] != "a" {
		t.Fatalf("异常域名归组不对：%v", anoms)
	}
	if rows[0]["anomaly"] != true || rows[1]["anomaly"] != true || rows[2]["anomaly"] == true {
		t.Errorf("anomaly 没按域名整组标：%v", rows)
	}
}
