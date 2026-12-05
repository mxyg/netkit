package tools

// ── 四大场景剧本（1.0 §2.1）──
//
// ★ 每条链路照真实工作流编，不自造流程：
//     ① 摄像头不出画面 ← 样本 A（金宇建安）九步实录里的 2-8 步
//     ② 它连的是谁     ← 样本 B 全程（预检 → 抓包（提示去操作 App）→ 目标清单）
//     ③ 网断了/网很慢  ← checkup 双栈体检 + 出网/丢包/流量/时钟聚合
//     ④ 找一台设备     ← Advanced IP Scanner 的核心价值：扫出「是谁」，不是裸 IP 表
//
// ★ 编排层只有三种逻辑：When（要不要问）、Args（上一步产出 → 这一步参数）、
//   Aggregate（全部跑完后的结论聚合）。三者只产出判定码 + 依据数字 ——
//   可译的句子由界面按码渲染，后端不印结论句。
//
// ★ 诚实骨架：哪一步的工具覆盖不了（摄像头品牌库没有、厂商名要 OUI 文件），
//   就跳过 + 原因码，或聚合里标 unidentified —— 不造假数据。

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"net.yuhox.com/netkit/internal/ots"
	"net.yuhox.com/netkit/internal/scenario"
)

// 场景判定码（聚合结论）。★ 码的语义在注释里，句子在界面上。
const (
	// 场景①摄像头
	camCodecMismatch   = "camera-codec-mismatch"     // 源的编码和下游预期的对不上（如源 H.265、配置写 h264）
	camStreamOK        = "camera-stream-ok"          // 流本身是通的：问题在下游
	camStreamSilent    = "camera-stream-silent"      // 参数都对、码流没发（SETUP/PLAY 都 200 但一个包都没到）
	camStreamNotConfig = "camera-stream-not-config"  // 设备那侧这路流就没配出来（应答里没有媒体轨）
	camAuthRequired    = "camera-auth-required"      // 流探测被认证挡住
	camStreamUnreach   = "camera-stream-unreachable" // 连都连不上（网络/端口这一层就没通）
	camSubnetEmpty     = "camera-subnet-empty"       // 扫网段一个信号都没有
	camNotIdentified   = "camera-not-identified"     // 网段有人但没设备自报是摄像头
	camHostBroken      = "camera-host-broken"        // 本机自己就断在前面某一步，后面的测量不可信
	sceneInconclusive  = "scene-inconclusive"        // 现有证据答不出 —— 诚实骨架，不给编的结论
	// 场景②它连的是谁
	captureBlocked    = "capture-blocked-by-precheck" // 预检判权限不够，抓包没起
	captureEmpty      = "capture-empty"               // 抓到了包但一个外部目标都没有
	targetsNamedFound = "targets-named-found"         // 认出至少一个域名
	targetsUnnamed    = "targets-unnamed-only"        // 有外部目标但没认出域名（缓存/DoH/复用都会这样）
	// 场景③网断了/网很慢
	dualstackV6Fallback = "dualstack-v6-fallback" // v6 有地址有路由但出不了外网 —— 应用先试 v6 等超时再回落
	dualstackV4Fallback = "dualstack-v4-fallback" // 反过来只有 v6 出得去
	netAllGood          = "network-all-good"
	netDegraded         = "network-degraded"
	// 场景④找一台设备
	devicesIdentified   = "devices-identified"   // 至少一台自报了身份
	devicesUnidentified = "devices-unidentified" // 网段有人但全都认不出
	devicesNoHosts      = "devices-no-hosts"     // 扫描一个信号都没有
	// 步骤级
	stepFailedCode  = "step-failed"
	stepSkippedCode = "step-skipped"
)

// 行为提示键。★ 只给键：句子由界面按语言渲染（样本 B 第 4 条的工具版）。
const (
	hintOperateTargetApp = "operate-target-app-during-capture"
)

// ── 聚合用的小工具（纯函数，喂样本就能测）──

// stepValues 取某步的判定依据。
func stepValues(s *scenario.Snapshot, id string) map[string]any { return s.Values(id) }

// mapAt 安全取 map。
func mapAt(m map[string]any, key string) map[string]any {
	if m == nil {
		return nil
	}
	v, _ := m[key].(map[string]any)
	return v
}

// sliceAt 安全取数组。
func sliceAt(m map[string]any, key string) []any {
	if m == nil {
		return nil
	}
	v, _ := m[key].([]any)
	return v
}

// strAt 安全取串。
func strAt(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	v, _ := m[key].(string)
	return v
}

// checkupItem 体检八项里的一项（从 values["items"] 里还原）。
func checkupItem(s *scenario.Snapshot, step, item string) (code string, facts map[string]any) {
	for _, raw := range sliceAt(stepValues(s, step), "items") {
		m, _ := raw.(map[string]any)
		if m != nil && strAt(m, "step") == item {
			return strAt(m, "code"), mapAt(m, "facts")
		}
	}
	return "", nil
}

// checkupFirst 第一个坏掉的步骤名（values["first"]）。
func checkupFirst(s *scenario.Snapshot) string {
	return strAt(stepValues(s, "checkup"), "first")
}

// normCodec 把编码写法归一：H.264 / h264 / AVC 都归成 "264"，H265/HEVC 归成 "265"。
func normCodec(c string) string {
	s := strings.ToLower(strings.TrimSpace(c))
	s = strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			return r
		}
		return -1
	}, s)
	s = strings.TrimPrefix(s, "h")
	switch s {
	case "avc":
		return "264"
	case "hevc":
		return "265"
	}
	return s
}

// ── 场景① 摄像头不出画面 ──

// cameraAggregate 结论聚合。★ 只读前三步的证据流（体检/扫描/识别）+ 流探测那一步，
// 产出「这路源到底坏在哪一层」的判定码。SSH 读日志是可选步骤：它的产出只是旁证，
// 不参与判定（那一步没跑也不影响结论的形状）。
func cameraAggregate(s *scenario.Snapshot) (string, map[string]any) {
	values := map[string]any{
		"checkup":  s.Verdict("checkup"),
		"scan":     s.Verdict("scan"),
		"identify": s.Verdict("identify"),
	}
	if sk := s.SkipCode("remote-log"); sk != "" {
		values["remoteLogSkip"] = sk // 设备没登记/没给命令时把「为什么没问」写进结论依据
	}
	if sk := s.SkipCode("stream"); sk != "" {
		values["streamSkip"] = sk // 流那一步为什么没跑（no-stream-url 一类），哪条路径都要交代
	}

	stream := s.Verdict("stream")
	sv := stepValues(s, "stream")

	// 本机自己就断了：后面扫网段/探流量的数都别当准。
	checkupTop := s.Verdict("checkup")
	if strings.HasPrefix(checkupTop, "broken-at-") {
		values["first"] = checkupFirst(s)
		return camHostBroken, values
	}

	switch stream {
	case "stream-ok":
		codec := strAt(sv, "codec")
		expected := strings.ToLower(s.StringParam("expectedCodec"))
		if codec != "" && expected != "" && normCodec(codec) != normCodec(expected) {
			values["streamCodec"] = codec
			values["expectedCodec"] = expected
			values["width"] = intAt(sv, "width")
			values["height"] = intAt(sv, "height")
			values["hints"] = []string{"match-codec-or-reencode"}
			return camCodecMismatch, values
		}
		if codec != "" {
			values["streamCodec"] = codec
			values["width"] = intAt(sv, "width")
			values["height"] = intAt(sv, "height")
		}
		if rtp := mapAt(sv, "rtp"); rtp != nil {
			values["bitrateKbps"] = intAt(rtp, "bitrateKbps")
			values["lossPercent"] = rtp["lossPercent"]
			values["receivedFps"] = rtp["receivedFps"]
		}
		values["hints"] = []string{"check-downstream-player"}
		return camStreamOK, values
	case "stream-no-data":
		return camStreamSilent, values
	case "stream-no-media":
		return camStreamNotConfig, values
	case "auth-required":
		values["hints"] = []string{"recheck-camera-credentials"}
		return camAuthRequired, values
	case "unreachable", "no-response", "not-found":
		return camStreamUnreach, values
	}

	// 流那一步没跑（没有 URL）：落到扫描/识别的证据上。
	if s.Verdict("scan") == "no-hosts" {
		return camSubnetEmpty, values
	}
	idv := stepValues(s, "identify")
	identified := intAt(idv, "identified")
	if identified > 0 {
		values["hints"] = []string{"probe-stream-by-url"}
		return camNotIdentified, values
	}
	return sceneInconclusive, values
}

func intAt(m map[string]any, key string) int {
	if m == nil {
		return 0
	}
	if v, ok := m[key].(float64); ok {
		return int(v)
	}
	return 0
}

// cameraStreamWhen 流探测那一步的守卫：开会话没给 rtspUrl、识别也没问到 rtsp:// 地址时
// 明说没得问（no-stream-url），不把「没地址可探」伪装成「探测失败」。
func cameraStreamWhen(s *scenario.Snapshot) (bool, string) {
	if s.StringParam("rtspUrl") != "" {
		return true, ""
	}
	for _, raw := range sliceAt(stepValues(s, "identify"), "devices") {
		m, _ := raw.(map[string]any)
		if m != nil && strings.HasPrefix(strings.ToLower(strAt(m, "url")), "rtsp://") {
			return true, ""
		}
	}
	return false, "no-stream-url"
}

// cameraStreamArgs 流探测那一步的参数：优先用开会话时给的 URL，
// 没给就取识别步骤里**设备自己报的** rtsp:// 地址 —— 不自己拼路径。
func cameraStreamArgs(s *scenario.Snapshot) (json.RawMessage, error) {
	if u := s.StringParam("rtspUrl"); u != "" {
		return marshalArgs(map[string]any{
			"url":       u,
			"username":  s.StringParam("username"),
			"password":  s.StringParam("password"),
			"measureMs": 3000,
		})
	}
	for _, raw := range sliceAt(stepValues(s, "identify"), "devices") {
		m, _ := raw.(map[string]any)
		if m == nil {
			continue
		}
		if u := strAt(m, "url"); strings.HasPrefix(strings.ToLower(u), "rtsp://") {
			return marshalArgs(map[string]any{
				"url":       u,
				"username":  s.StringParam("username"),
				"password":  s.StringParam("password"),
				"measureMs": 3000,
			})
		}
	}
	return nil, fmt.Errorf("没有可探测的流地址（开会话时没给 rtspUrl，识别也没问到 rtsp:// 地址）")
}

// remoteLogWhen SSH 读日志：可选步骤。设备没登记、没给命令时明说为什么没问。
func remoteLogWhen(s *scenario.Snapshot) (bool, string) {
	dev := s.StringParam("device")
	if dev == "" {
		return false, "device-not-given"
	}
	if err := needRemote(); err != nil {
		return false, "remote-not-ready"
	}
	if _, err := mgr.Get(dev); err != nil {
		return false, "device-not-registered"
	}
	if s.StringParam("logCommand") == "" {
		return false, "log-command-not-given"
	}
	return true, ""
}

// ── 场景② 它连的是谁 ──

// precheckBlockWhen 预检判 blocked 时抓包那步不问 —— 先去提权，别白起一路。
func precheckBlockWhen(s *scenario.Snapshot) (bool, string) {
	if s.Verdict("precheck") == preBlocked {
		return false, "precheck-blocked"
	}
	return true, ""
}

func captureStopWhen(s *scenario.Snapshot) (bool, string) {
	// 起都没起（被预检拦了）：停那一步自然也没得停。
	if s.SkipCode("capture-start") == "precheck-blocked" {
		return false, "capture-not-started"
	}
	return true, ""
}

func targetsWhen(s *scenario.Snapshot) (bool, string) {
	if s.SkipCode("capture-start") == "precheck-blocked" {
		return false, "capture-not-started"
	}
	return true, ""
}

// whoIsAggregate 结论聚合：抓包目标清单上认出域名没有。
func whoIsAggregate(s *scenario.Snapshot) (string, map[string]any) {
	values := map[string]any{}
	if sk := s.SkipCode("capture-start"); sk != "" {
		values["captureSkip"] = sk
		values["precheck"] = s.Verdict("precheck")
		if pv := stepValues(s, "precheck"); pv != nil {
			values["precheckItems"] = pv["items"]
		}
		values["hints"] = []string{"grant-privilege-and-rerun"}
		return captureBlocked, values
	}
	tv := stepValues(s, "targets")
	values["targetCount"] = intAt(tv, "targetCount")
	values["flowCount"] = intAt(tv, "flowCount")
	values["dnsQuestionCount"] = len(sliceAt(tv, "dnsQuestions"))
	// ★ 抓包层结论进剧本聚合（1.2 §P0④）：net.capture.targets 的判定码原样上提 ——
	//   结论卡与诊断报告从此覆盖抓包层（明文表单/TLS 被 RST/DNS 异常/非常见端口/对端连入）。
	if vd := tv["verdicts"]; vd != nil {
		values["captureVerdicts"] = vd
	}

	named := 0
	var examples []any
	for _, raw := range sliceAt(tv, "targets") {
		m, _ := raw.(map[string]any)
		if m == nil {
			continue
		}
		if strAt(m, "name") != "" {
			named++
			if len(examples) < 5 {
				examples = append(examples, m["name"])
			}
		}
	}
	values["namedCount"] = named
	values["namedExamples"] = examples
	switch {
	case named > 0:
		return targetsNamedFound, values
	case intAt(tv, "targetCount") > 0:
		values["hints"] = []string{"operate-target-app-and-recapture"}
		return targetsUnnamed, values
	default:
		values["hints"] = []string{"operate-target-app-and-recapture"}
		return captureEmpty, values
	}
}

// ── 场景③ 网断了 / 网很慢 ──

// netBrokenAggregate 结论聚合：先看双栈（v6 看着通但应用在回落 v4 是「慢」的真身），
// 再落回体检顶层码。流量那一问（bandwidth.top）的数字原样带进依据。
func netBrokenAggregate(s *scenario.Snapshot) (string, map[string]any) {
	values := map[string]any{"checkup": s.Verdict("checkup")}
	if first := checkupFirst(s); first != "" {
		values["first"] = first
	}
	egCode, egFacts := checkupItem(s, "checkup", "egress")
	gwCode, gwFacts := checkupItem(s, "checkup", "gateway")
	clkCode, clkFacts := checkupItem(s, "checkup", "clock")
	values["egress"] = map[string]any{"code": egCode, "facts": egFacts}
	if gwCode != "" {
		values["gateway"] = map[string]any{"code": gwCode, "facts": gwFacts}
	}
	if clkCode != "" {
		values["clock"] = map[string]any{"code": clkCode, "facts": clkFacts}
	}
	// ★ 修 1.0 走查 P2④：聚合结论里只带带宽那一问的判定码，不带整张接口原始表 ——
	//    「结论先行」的意思是结论旁边不堆裸数据，原始表在时间线那一步自己有。
	if bw := s.Verdict("bandwidth"); bw != "" {
		values["bandwidth"] = map[string]any{"code": bw}
	}

	switch egCode {
	case "v6-egress-broken":
		values["hints"] = []string{"check-v6-path-or-disable-ipv6"}
		return dualstackV6Fallback, values
	case "v4-egress-broken":
		return dualstackV4Fallback, values
	}
	switch top := s.Verdict("checkup"); {
	case top == "all-good":
		return netAllGood, values
	case top == "degraded":
		return netDegraded, values
	case strings.HasPrefix(top, "broken-at-"):
		return "network-" + top, values
	}
	return sceneInconclusive, values
}

// ── 场景④ 找一台设备 ──

// deviceVendorWhen MAC 厂商那一问：扫描问到 MAC 才问得出去。
func deviceVendorWhen(s *scenario.Snapshot) (bool, string) {
	if s.Verdict("scan") == "no-hosts" {
		return false, "no-hosts"
	}
	if findFirstMAC(s) == "" {
		return false, "no-mac"
	}
	return true, ""
}

// findFirstMAC 从扫描结果里挑第一个带 MAC 的地址。
func findFirstMAC(s *scenario.Snapshot) string {
	for _, raw := range sliceAt(stepValues(s, "scan"), "hosts") {
		m, _ := raw.(map[string]any)
		if m == nil {
			continue
		}
		if mac := strAt(m, "mac"); mac != "" {
			return mac
		}
	}
	return ""
}

// deviceRow 一台设备的语义行。Semantic 只有三个值：self-reported（它自己报了）、
// mac-vendor（凭厂商注册的 MAC 前缀认的，只在装了 OUI 文件时才有）、unidentified（认不出）。
type deviceRow struct {
	Addr        string `json:"addr"`
	MAC         string `json:"mac,omitempty"`
	Iface       string `json:"iface,omitempty"`
	Name        string `json:"name,omitempty"`
	Kind        string `json:"kind,omitempty"`
	URL         string `json:"url,omitempty"`
	Semantic    string `json:"semantic"`
	Evidence    string `json:"evidence,omitempty"` // 凭什么判它在线（扫描给的）
	CanConnect  bool   `json:"canConnect"`         // 有在线证据
	CanIdentify bool   `json:"canIdentify"`        // 有自报身份
	CanProbe    bool   `json:"canProbe"`           // 有可探测的服务地址
	CanCapture  bool   `json:"canCapture"`         // 在本机同网段（抓得到）
}

// devicesAggregate 结论聚合：扫描 + 语义识别 + MAC 归并成「这是什么设备 + 能对它做什么」。
func devicesAggregate(s *scenario.Snapshot) (string, map[string]any) {
	values := map[string]any{}
	// 本机断了：扫描的数不可信。
	if strings.HasPrefix(s.Verdict("checkup"), "broken-at-") {
		values["checkup"] = s.Verdict("checkup")
		values["first"] = checkupFirst(s)
		return sceneInconclusive, values
	}
	if s.Verdict("scan") == "no-hosts" {
		return devicesNoHosts, values
	}

	onLink := scanOnLink(s)
	// ① 扫描的在线证据按地址建索引。
	live := map[string]map[string]any{}
	for _, raw := range sliceAt(stepValues(s, "scan"), "hosts") {
		m, _ := raw.(map[string]any)
		if m == nil {
			continue
		}
		if addr := strAt(m, "addr"); addr != "" {
			live[addr] = m
		}
	}
	// ② MAC 厂商那一问的产出（只问得到第一台，理由写在步骤上）。
	vendorMAC, vendorName := "", ""
	if v := stepValues(s, "mac-vendor"); v != nil {
		vendorMAC = strAt(v, "mac")
		vendorName = strAt(v, "vendor")
	}
	// ③ 自报身份按地址归并。★ 本机自己（isSelf）不算「找到的设备」：
	//    mDNS/SSDP 会把跑工具这台机器也报进来（修 1.0 走查 P1②），单列不混表。
	var selfExcluded []string
	var rows []deviceRow
	identified, unidentified := 0, 0
	seen := map[string]bool{}
	for _, raw := range sliceAt(stepValues(s, "identify"), "devices") {
		m, _ := raw.(map[string]any)
		if m == nil {
			continue
		}
		if b, _ := m["isSelf"].(bool); b {
			if a := strAt(m, "addr"); a != "" {
				addUnique(&selfExcluded, a)
			}
			continue
		}
		addr := strAt(m, "addr")
		if addr == "" || seen[addr] {
			continue
		}
		seen[addr] = true
		r := deviceRow{
			Addr: addr, Iface: strAt(m, "iface"), MAC: strAt(m, "mac"),
			Name: strAt(m, "name"), Kind: strAt(m, "kind"), URL: strAt(m, "url"),
		}
		if h, ok := live[addr]; ok {
			r.Evidence = strAt(h, "evidence")
			if r.MAC == "" {
				r.MAC = strAt(h, "mac")
			}
		}
		r.CanConnect = r.Evidence != ""
		r.CanIdentify = m["identified"] == true && r.Kind != ""
		r.CanProbe = r.URL != ""
		r.CanCapture = onLink
		switch {
		case r.CanIdentify:
			r.Semantic = "self-reported"
			identified++
		case r.MAC != "" && r.MAC == vendorMAC && vendorName != "":
			r.Semantic = "mac-vendor"
			r.Kind = vendorName
			identified++
		default:
			r.Semantic = "unidentified"
			unidentified++
		}
		rows = append(rows, r)
	}
	// ④ 扫描问到的、但没自报的：照样列出，标 unidentified —— 不许消失，也不许编。
	for addr, h := range live {
		if seen[addr] {
			continue
		}
		r := deviceRow{Addr: addr, MAC: strAt(h, "mac"), Iface: strAt(h, "iface"),
			Evidence: strAt(h, "evidence"), Semantic: "unidentified"}
		r.CanConnect, r.CanCapture = true, onLink
		if r.MAC != "" && r.MAC == vendorMAC && vendorName != "" {
			r.Semantic = "mac-vendor"
			r.Kind = vendorName
			identified++
		} else {
			unidentified++
		}
		rows = append(rows, r)
	}

	values["devices"] = rows
	values["identified"] = identified
	values["unidentified"] = unidentified
	values["vendorProbed"] = vendorMAC != ""
	if len(selfExcluded) > 0 {
		values["selfExcluded"] = selfExcluded // 本机自己的地址不算设备，但要说去了哪
	}
	if vendorMAC != "" && vendorName == "" {
		// ★ 厂商名默认不报（IEEE 注册表的许可不允许打进安装包，见 net.mac.analyze）——
		//   这一步问得到「能不能当身份用」，问不到厂商名。这就是诚实骨架的那一格。
		values["vendorNote"] = "no-oui-file"
	}
	switch {
	case identified > 0 && unidentified == 0:
		return devicesIdentified, values
	case identified > 0:
		return devicesIdentified, values
	case identified == 0 && len(rows) > 0:
		return devicesUnidentified, values
	}
	return devicesNoHosts, values
}

// scanOnLink 扫的网段在不在本机链路上（决定「可抓包」那一格）。
func scanOnLink(s *scenario.Snapshot) bool {
	v, _ := s.Values("scan")["onLink"].(bool)
	return v
}

// ── 场景目录 ──

func sceneCatalog() []*scenario.Scene {
	return []*scenario.Scene{
		{
			ID:   "camera-no-picture",
			Name: "摄像头不出画面",
			Note: "照 2026-09-19 金宇建安现场的排查顺序：本机体检 → 扫网段 → 识别摄像头/NVR → 流探测（分辨率/编码/码率）→ SSH 读日志（可选）→ 结论",
			Steps: []scenario.StepDef{
				{ID: "checkup", Tool: "net.checkup"},
				{ID: "scan", Tool: "net.subnet.scan", Args: func(s *scenario.Snapshot) (json.RawMessage, error) {
					return marshalArgs(map[string]any{
						"iface":    s.StringParam("iface"),
						"cidr":     s.StringParam("cidr"),
						"tcpPorts": "554,80,8000",
					})
				}},
				{ID: "identify", Tool: "net.device.identify", Args: func(s *scenario.Snapshot) (json.RawMessage, error) {
					return marshalArgs(map[string]any{"iface": s.StringParam("iface")})
				}},
				{ID: "stream", Tool: "media.rtsp.probe", When: cameraStreamWhen, Args: cameraStreamArgs},
				{ID: "remote-log", Tool: "remote.exec", When: remoteLogWhen, Args: func(s *scenario.Snapshot) (json.RawMessage, error) {
					return marshalArgs(map[string]any{
						"device":  s.StringParam("device"),
						"command": s.StringParam("logCommand"),
					})
				}},
			},
			Aggregate: cameraAggregate,
		},
		{
			ID:   "who-is-it",
			Name: "它连的是谁",
			Note: "照 2026-12-03 抓包定位小程序后台的全程：环境预检 → 开抓包（提示：请在抓包期间操作目标 App）→ 停止 → 目标清单聚合 → 结论",
			Steps: []scenario.StepDef{
				{ID: "precheck", Tool: "net.precheck", Args: func(s *scenario.Snapshot) (json.RawMessage, error) {
					return marshalArgs(map[string]any{"domain": s.StringParam("domain")})
				}},
				{ID: "capture-start", Tool: "net.capture.start", When: precheckBlockWhen, Args: func(s *scenario.Snapshot) (json.RawMessage, error) {
					return marshalArgs(map[string]any{
						"interface": s.StringParam("iface"),
						"seconds":   60,
					})
				}, Hints: []string{hintOperateTargetApp}},
				{ID: "capture-stop", Tool: "net.capture.stop", When: captureStopWhen},
				{ID: "targets", Tool: "net.capture.targets", When: targetsWhen, Args: func(s *scenario.Snapshot) (json.RawMessage, error) {
					return marshalArgs(map[string]any{})
				}},
			},
			Aggregate: whoIsAggregate,
		},
		{
			ID:   "net-broken-slow",
			Name: "网断了 / 网很慢",
			Note: "checkup 双栈体检 → 出网/丢包/流量/时钟偏差聚合 → 双栈判定（v6 看着通但应用在回落 v4 这一类）",
			Steps: []scenario.StepDef{
				{ID: "checkup", Tool: "net.checkup", Args: func(s *scenario.Snapshot) (json.RawMessage, error) {
					return marshalArgs(map[string]any{"domain": s.StringParam("domain")})
				}},
				{ID: "bandwidth", Tool: "net.bandwidth.top"},
			},
			Aggregate: netBrokenAggregate,
		},
		{
			ID:   "find-device",
			Name: "找一台设备",
			Note: "扫网段 → 语义识别（自报身份 + MAC 厂商，认不出的标 unidentified）→ 这是什么设备 + 能对它做什么",
			Steps: []scenario.StepDef{
				{ID: "checkup", Tool: "net.checkup"},
				{ID: "scan", Tool: "net.subnet.scan", Args: func(s *scenario.Snapshot) (json.RawMessage, error) {
					return marshalArgs(map[string]any{
						"iface": s.StringParam("iface"),
						"cidr":  s.StringParam("cidr"),
					})
				}},
				{ID: "identify", Tool: "net.device.identify", Args: func(s *scenario.Snapshot) (json.RawMessage, error) {
					return marshalArgs(map[string]any{"iface": s.StringParam("iface")})
				}},
				{ID: "mac-vendor", Tool: "net.mac.analyze", When: deviceVendorWhen, Args: func(s *scenario.Snapshot) (json.RawMessage, error) {
					// ★ 只问第一个带 MAC 的地址：厂商名这一档本来就不内置（要 OUI 文件），
					//   问一台是把「这一问值不值」留给现场判断，不是替人扫一遍。
					return marshalArgs(map[string]any{"mac": findFirstMAC(s)})
				}},
			},
			Aggregate: devicesAggregate,
		},
	}
}

func marshalArgs(m map[string]any) (json.RawMessage, error) {
	// 空串字段不送：工具的 schema 是 additionalProperties:false 也不怕空值，但少送少歧义。
	for k, v := range m {
		if s, ok := v.(string); ok && s == "" {
			delete(m, k)
		}
	}
	b, err := json.Marshal(m)
	if err != nil {
		return nil, ots.Errf(ots.ErrInternal, "拼步骤参数失败：%s", err)
	}
	return b, nil
}

// ── 会话管理器（工具层的入口）──

// scenarios 会话管理器。Register 时用注册表本身当 Invoker ——
// mutate 工具（net.capture.start）的批准闸门照走，剧本不是绕过批准的后门。
var scenarios *scenario.Manager

// ScenarioManager 取会话管理器（没初始化时返回 nil —— 工具层会拒绝执行）。
func ScenarioManager() *scenario.Manager { return scenarios }

// setScenarioManager 装上管理器（由 Register 调，把注册表递给它）。
func setScenarioManager(r *ots.Registry) {
	if scenarios == nil {
		scenarios = scenario.NewManager(regInvoker(r), sceneCatalog()...)
	}
}

func regInvoker(r *ots.Registry) scenario.Invoker {
	return func(ctx context.Context, tool string, args json.RawMessage) (any, error) {
		out, oerr := r.Invoke(ctx, tool, args)
		if oerr != nil {
			return nil, oerr
		}
		return out, nil
	}
}

func needScenarios() error {
	if scenarios == nil {
		return ots.Errf(ots.ErrInternal, "剧本会话引擎没初始化，用不了")
	}
	return nil
}

// RegisterScenarios 把剧本会话的六个问装进注册表。
func RegisterScenarios(r *ots.Registry) {
	setScenarioManager(r)
	r.MustRegister(
		scenarioListTool, scenarioOpenTool, scenarioStepTool,
		scenarioStatusTool, scenarioAbortTool, scenarioReportTool,
	)
}
