package tools

// ── net.scenario.* 四大场景剧本的端到端测试 ──
//
// ★ 走的是引擎全链路：open → 逐步 step → status/report，工具调用喂罐头判定
//   （fake invoker 按工具名回 Verdict），聚合层吃到的是和真工具一模一样的形状。
//   真工具自己的行为有各自的测试管（capturetargets_test / app_tls_test …），
//   这里管的是「编排 + 聚合 + 报告」这一层。
//
// ★ 场景链路照真实工作流编（注释里写着出处），测试就是把这些出处钉死：
//   样本 A 的摄像头九步、样本 B 的抓包定位、checkup 双栈体检、找设备语义识别。

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"net.yuhox.com/netkit/internal/ots"
	"net.yuhox.com/netkit/internal/scenario"
)

// scenFakeInvoker 按工具名回罐头判定（形状照真工具的 Verdict）。
type scenFakeInvoker struct {
	answers map[string]ots.Verdict
	calls   []string
}

func (f *scenFakeInvoker) invoke(_ context.Context, tool string, _ json.RawMessage) (any, error) {
	f.calls = append(f.calls, tool)
	if v, ok := f.answers[tool]; ok {
		return v, nil
	}
	return ots.Verdict{Code: "unknown", Values: map[string]any{}}, nil
}

// runScene 开会话并把所有待跑步骤跑完（skip/failed 都算处理过），返回聚合结论、依据、进度与会话编号。
func runScene(t *testing.T, m *scenario.Manager, scene string, params map[string]any) (string, map[string]any, scenario.Progress, string) {
	t.Helper()
	s, err := m.Open(scene, params)
	if err != nil {
		t.Fatalf("open %s：%v", scene, err)
	}
	for {
		_, err := m.RunStep(context.Background(), s.ID)
		if err == nil {
			continue
		}
		if errors.Is(err, scenario.ErrNoPending) {
			break
		}
		t.Fatalf("step：%v", err)
	}
	code, values, err := m.ConclusionOf(s.ID)
	if err != nil {
		t.Fatalf("conclusion：%v", err)
	}
	p, err := m.ProgressOf(s.ID)
	if err != nil {
		t.Fatalf("progress：%v", err)
	}
	return code, values, p, s.ID
}

func mustCode(t *testing.T, got, want string) {
	t.Helper()
	if got != want {
		t.Fatalf("聚合结论应 %s，实得 %s", want, got)
	}
}

// ── 场景② 它连的是谁（样本 B 的链路）──

func whoIsAnswers() map[string]ots.Verdict {
	return map[string]ots.Verdict{
		"net.precheck":      {Code: preOK, Values: map[string]any{"items": []any{}}},
		"net.capture.start": {Code: "capture-started"},
		"net.capture.stop":  {Code: "capture-stopped"},
		"net.capture.targets": {Code: "capture-targets", Values: map[string]any{
			"targetCount": 2, "flowCount": 9,
			"targets": []any{
				map[string]any{"name": "boyangkepu.wx137.cn", "addr": "111.32.211.19", "evidence": "tls-sni"},
				map[string]any{"addr": "111.31.99.164"},
			},
		}},
	}
}

func TestWhoIs认出域名判targetsFound(t *testing.T) {
	inv := &scenFakeInvoker{answers: whoIsAnswers()}
	m := scenario.NewManager(inv.invoke, sceneCatalog()...)
	code, values, p, _ := runScene(t, m, "who-is-it", map[string]any{"domain": "boyangkepu.wx137.cn"})
	mustCode(t, code, targetsNamedFound)
	if values["namedCount"] != 1 {
		t.Errorf("认出的域名应 1 个，实得 %v", values["namedCount"])
	}
	if !p.Concluded || p.Verdict != targetsNamedFound {
		t.Errorf("全部步骤处理完应出聚合结论，实得 %+v", p)
	}
	// 抓包那一步必须带行为提示：抓包期间去操作目标 App（样本 B 第 4 条的教训）。
	s, _ := m.Open("who-is-it", nil)
	_, _ = m.RunStep(context.Background(), s.ID) // precheck
	st, err := m.RunStep(context.Background(), s.ID)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, h := range st.Hints {
		if h == hintOperateTargetApp {
			found = true
		}
	}
	if !found {
		t.Errorf("capture-start 步骤应带提示 %s，实得 %v", hintOperateTargetApp, st.Hints)
	}
}

func TestWhoIs预检拦下抓包(t *testing.T) {
	inv := &scenFakeInvoker{answers: map[string]ots.Verdict{
		"net.precheck": {Code: preBlocked, Values: map[string]any{"items": []any{}}},
	}}
	m := scenario.NewManager(inv.invoke, sceneCatalog()...)
	code, values, _, _ := runScene(t, m, "who-is-it", nil)
	mustCode(t, code, captureBlocked)
	if values["precheck"] != preBlocked {
		t.Errorf("结论依据应带上预检判定，实得 %v", values["precheck"])
	}
	// 预检 blocked 后抓包/停止/清单三步都没问：只调过预检一个工具。
	if len(inv.calls) != 1 || inv.calls[0] != "net.precheck" {
		t.Errorf("应只调了预检，实调 %v", inv.calls)
	}
}

func TestWhoIs有目标没域名判unnamed(t *testing.T) {
	a := whoIsAnswers()
	a["net.precheck"] = ots.Verdict{Code: preLimited}
	a["net.capture.targets"] = ots.Verdict{Code: "capture-targets", Values: map[string]any{
		"targetCount": 3, "flowCount": 21,
		"targets": []any{
			map[string]any{"addr": "111.32.211.19"},
			map[string]any{"addr": "198.18.0.9"},
		},
	}}
	inv := &scenFakeInvoker{answers: a}
	m := scenario.NewManager(inv.invoke, sceneCatalog()...)
	code, values, _, _ := runScene(t, m, "who-is-it", nil)
	mustCode(t, code, targetsUnnamed)
	if values["namedCount"] != 0 {
		t.Errorf("没认出域名应 namedCount=0，实得 %v", values["namedCount"])
	}
}

// ── 场景① 摄像头不出画面（样本 A 的链路）──

func cameraAnswers() map[string]ots.Verdict {
	return map[string]ots.Verdict{
		"net.checkup": {Code: "all-good", Values: map[string]any{"items": []any{}}},
		"net.subnet.scan": {Code: "scan-done", Values: map[string]any{
			"hosts":  []any{map[string]any{"addr": "192.168.3.83", "mac": "00:e0:4c:68:02:4a", "evidence": "tcp-554"}},
			"onLink": true,
		}},
		"net.device.identify": {Code: "identify-done", Values: map[string]any{
			"devices": []any{map[string]any{"addr": "192.168.3.83", "kind": "camera", "identified": true,
				"url": "rtsp://192.168.3.83:554/stream1"}},
		}},
		"media.rtsp.probe": {Code: "stream-ok", Values: map[string]any{
			"codec": "hevc", "width": 2560, "height": 1440,
			"rtp": map[string]any{"bitrateKbps": 4096, "lossPercent": 0, "receivedFps": 25},
		}},
	}
}

func TestCamera编码对不上判mismatch(t *testing.T) {
	// 样本 A 的实锤：源发 H.265，下游配置写 h264 —— 一键问出这层不匹配。
	inv := &scenFakeInvoker{answers: cameraAnswers()}
	m := scenario.NewManager(inv.invoke, sceneCatalog()...)
	code, values, p, _ := runScene(t, m, "camera-no-picture", map[string]any{"expectedCodec": "h264"})
	mustCode(t, code, camCodecMismatch)
	if values["streamCodec"] != "hevc" || values["expectedCodec"] != "h264" {
		t.Errorf("依据应带两侧编码，实得 %v", values)
	}
	if !p.Concluded {
		t.Error("应出聚合结论")
	}
	// 设备没登记：SSH 读日志明说为什么没问，不装没这步。
	if values["remoteLogSkip"] != "device-not-given" {
		t.Errorf("remote-log 应标 device-not-given，实得 %v", values["remoteLogSkip"])
	}
}

func TestCamera流是通的判问题在下游(t *testing.T) {
	a := cameraAnswers()
	a["media.rtsp.probe"] = ots.Verdict{Code: "stream-ok", Values: map[string]any{
		"codec": "h264", "width": 1920, "height": 1080,
		"rtp": map[string]any{"bitrateKbps": 2048, "lossPercent": 0, "receivedFps": 25},
	}}
	inv := &scenFakeInvoker{answers: a}
	m := scenario.NewManager(inv.invoke, sceneCatalog()...)
	code, _, _, _ := runScene(t, m, "camera-no-picture", map[string]any{"expectedCodec": "h264"})
	mustCode(t, code, camStreamOK)
}

func TestCamera网段没人判subnetEmpty(t *testing.T) {
	// 扫描一个信号都没有：流那一步没有可探测的地址，明说没跑，结论落在网段空。
	a := cameraAnswers()
	a["net.subnet.scan"] = ots.Verdict{Code: "no-hosts", Values: map[string]any{"hosts": []any{}}}
	a["net.device.identify"] = ots.Verdict{Code: "identify-done", Values: map[string]any{"devices": []any{}}}
	inv := &scenFakeInvoker{answers: a}
	m := scenario.NewManager(inv.invoke, sceneCatalog()...)
	code, values, _, _ := runScene(t, m, "camera-no-picture", nil)
	mustCode(t, code, camSubnetEmpty)
	if values["streamSkip"] != "no-stream-url" {
		t.Errorf("流那一步应交代为什么没跑，实得 %v", values["streamSkip"])
	}
}

func TestCamera本机先断判hostBroken(t *testing.T) {
	a := cameraAnswers()
	a["net.checkup"] = ots.Verdict{Code: "broken-at-gateway", Values: map[string]any{
		"items": []any{}, "first": "gateway",
	}}
	inv := &scenFakeInvoker{answers: a}
	m := scenario.NewManager(inv.invoke, sceneCatalog()...)
	code, values, _, _ := runScene(t, m, "camera-no-picture", nil)
	mustCode(t, code, camHostBroken)
	if values["first"] != "gateway" {
		t.Errorf("依据应写明断在哪一环，实得 %v", values["first"])
	}
}

// ── 场景③ 网断了 / 网很慢 ──

func TestNet双栈v6回落判fallback(t *testing.T) {
	// 招牌场景：v6 看着通但应用先试 v6 卡几秒再回落 v4 —— 表现成「网很慢」而不是「网不通」。
	inv := &scenFakeInvoker{answers: map[string]ots.Verdict{
		"net.checkup": {Code: "degraded", Values: map[string]any{
			"items": []any{
				map[string]any{"step": "egress", "code": "v6-egress-broken", "facts": map[string]any{"probe": "2606:4700::1"}},
				map[string]any{"step": "gateway", "code": "gateway-ok"},
				map[string]any{"step": "clock", "code": "clock-ok"},
			},
		}},
		"net.bandwidth.top": {Code: "bandwidth-ok", Values: map[string]any{}},
	}}
	m := scenario.NewManager(inv.invoke, sceneCatalog()...)
	code, values, _, _ := runScene(t, m, "net-broken-slow", nil)
	mustCode(t, code, dualstackV6Fallback)
	eg, _ := values["egress"].(map[string]any)
	if eg["code"] != "v6-egress-broken" {
		t.Errorf("依据应带 egress 判定，实得 %v", values["egress"])
	}
}

func TestNet全好判allGood(t *testing.T) {
	inv := &scenFakeInvoker{answers: map[string]ots.Verdict{
		"net.checkup": {Code: "all-good", Values: map[string]any{"items": []any{
			map[string]any{"step": "egress", "code": "egress-ok"},
		}}},
		"net.bandwidth.top": {Code: "bandwidth-ok"},
	}}
	m := scenario.NewManager(inv.invoke, sceneCatalog()...)
	code, _, _, _ := runScene(t, m, "net-broken-slow", nil)
	mustCode(t, code, netAllGood)
}

// ── 场景④ 找一台设备 ──

func deviceAnswers() map[string]ots.Verdict {
	return map[string]ots.Verdict{
		"net.checkup": {Code: "all-good", Values: map[string]any{"items": []any{}}},
		"net.subnet.scan": {Code: "scan-done", Values: map[string]any{
			"hosts": []any{
				map[string]any{"addr": "192.168.3.82", "mac": "00:e0:4c:68:02:4a", "evidence": "tcp-8080", "iface": "en0"},
				map[string]any{"addr": "192.168.3.83", "mac": "e4:5f:01:aa:bb:cc", "evidence": "tcp-22", "iface": "en0"},
			},
			"onLink": true,
		}},
		"net.device.identify": {Code: "identify-done", Values: map[string]any{
			"devices": []any{map[string]any{"addr": "192.168.3.83", "kind": "computer", "identified": true}},
		}},
		"net.mac.analyze": {Code: "vendor-unknown", Values: map[string]any{"mac": "00:e0:4c:68:02:4a"}},
	}
}

func TestDevices语义识别归并(t *testing.T) {
	inv := &scenFakeInvoker{answers: deviceAnswers()}
	m := scenario.NewManager(inv.invoke, sceneCatalog()...)
	code, values, _, _ := runScene(t, m, "find-device", nil)
	mustCode(t, code, devicesIdentified)

	rows, _ := values["devices"].([]deviceRow)
	if len(rows) != 2 {
		t.Fatalf("扫描到的两台都要在表上（不许消失也不许编），实得 %d 台", len(rows))
	}
	byAddr := map[string]deviceRow{}
	for _, r := range rows {
		byAddr[r.Addr] = r
	}
	self := byAddr["192.168.3.83"]
	if self.Semantic != "self-reported" || !self.CanConnect || !self.CanCapture {
		t.Errorf("自报身份的那台应 self-reported 且可连可抓，实得 %+v", self)
	}
	ghost := byAddr["192.168.3.82"]
	if ghost.Semantic != "unidentified" {
		// 厂商名默认不内置（要 OUI 文件）：问得出 MAC 问不出名字，就是 unidentified，
		// 并在 vendorNote 里交代原因 —— 这是诚实骨架的那一格，不许编。
		t.Errorf("没有 OUI 文件时另一台应 unidentified，实得 %s/%s", ghost.Semantic, ghost.Kind)
	}
	if values["vendorNote"] != "no-oui-file" {
		t.Errorf("应标 vendorNote=no-oui-file，实得 %v", values["vendorNote"])
	}
}

func TestDevices本机自己不算找到的设备(t *testing.T) {
	// 修 1.0 走查 P1② 的回归钉子：mDNS/SSDP 会把跑工具这台机器也报进来，
	// identify 给本机打了 isSelf 标，聚合层必须把它单列而不是混进设备表
	// （和抓包目标清单"方向反了把本机列成外部目标"是同族问题）。
	a := deviceAnswers()
	a["net.subnet.scan"] = ots.Verdict{Code: "scan-done", Values: map[string]any{
		"hosts":  []any{map[string]any{"addr": "192.168.3.83", "mac": "e4:5f:01:aa:bb:cc", "evidence": "tcp-22", "iface": "en0"}},
		"onLink": true,
	}}
	a["net.device.identify"] = ots.Verdict{Code: "identify-done", Values: map[string]any{
		"devices": []any{
			map[string]any{"addr": "172.41.74.55", "kind": "computer", "identified": true, "isSelf": true},
			map[string]any{"addr": "192.168.3.83", "kind": "camera", "identified": true},
		},
	}}
	a["net.mac.analyze"] = ots.Verdict{Code: "vendor-unknown", Values: map[string]any{"mac": "e4:5f:01:aa:bb:cc"}}
	inv := &scenFakeInvoker{answers: a}
	m := scenario.NewManager(inv.invoke, sceneCatalog()...)
	code, values, _, _ := runScene(t, m, "find-device", nil)
	mustCode(t, code, devicesIdentified)
	rows, _ := values["devices"].([]deviceRow)
	if len(rows) != 1 || rows[0].Addr != "192.168.3.83" {
		t.Fatalf("本机不应出现在设备表里，实得 %+v", rows)
	}
	self, _ := values["selfExcluded"].([]string)
	if len(self) != 1 || self[0] != "172.41.74.55" {
		t.Errorf("本机地址应单列交代，实得 %v", values["selfExcluded"])
	}
}

func TestDevices网段没人判noHosts且跳过厂商(t *testing.T) {
	a := deviceAnswers()
	a["net.subnet.scan"] = ots.Verdict{Code: "no-hosts", Values: map[string]any{"hosts": []any{}}}
	inv := &scenFakeInvoker{answers: a}
	m := scenario.NewManager(inv.invoke, sceneCatalog()...)
	code, _, _, id := runScene(t, m, "find-device", nil)
	mustCode(t, code, devicesNoHosts)
	// 没人可问：MAC 厂商那一问要跳过并给原因。
	v, _ := m.Get(id)
	for _, st := range v.Steps {
		if st.ID == "mac-vendor" && st.Status != scenario.StepSkipped {
			t.Errorf("扫描没人时 mac-vendor 应 skipped，实得 %s", st.Status)
		}
	}
}

// ── 清单 / 报告 ──

func Test场景清单四条链路(t *testing.T) {
	RegisterScenarios(ots.NewRegistry(false))
	out, err := scenarioListTool.Invoke(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	v := out.(ots.Verdict)
	if v.Code != "scenes-listed" {
		t.Fatalf("应 scenes-listed，实得 %s", v.Code)
	}
	if v.Values["count"].(int) != 4 {
		t.Errorf("四大场景应四条，实得 %v", v.Values["count"])
	}
}

func Test报告导出含结论时间线与建议(t *testing.T) {
	dir := t.TempDir()
	old := reportDirFunc
	reportDirFunc = func() (string, error) { return dir, nil }
	t.Cleanup(func() { reportDirFunc = old })

	inv := &scenFakeInvoker{answers: whoIsAnswers()}
	m := scenario.NewManager(inv.invoke, sceneCatalog()...)
	code, _, p, id := runScene(t, m, "who-is-it", nil)
	mustCode(t, code, targetsNamedFound)

	sv := mustGet(t, m, id)
	rep := reportJSON(sv, p)
	if rep["report"] != "netkit-diagnostic-report" {
		t.Errorf("报告标识不对：%v", rep["report"])
	}
	tl, _ := rep["timeline"].([]map[string]any)
	if len(tl) != 4 {
		t.Errorf("时间线应有 4 步（who-is-it 四步），实得 %d", len(tl))
	}
	sug, _ := rep["suggestions"].([]string)
	if len(sug) == 0 || sug[0] != hintOperateTargetApp {
		t.Errorf("建议键应含行为提示，实得 %v", sug)
	}

	// 落盘链路：判定与写入分开，写成了才算 report-written。
	out, err := writeScenarioReport(sv, p, "金宇建安/现场:1")
	if err != nil {
		t.Fatal(err)
	}
	v := out.(ots.Verdict)
	if v.Code != "report-written" {
		t.Fatalf("应 report-written，实得 %s（%v）", v.Code, v.Values["reason"])
	}
	path := v.Values["path"].(string)
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(b, &parsed); err != nil {
		t.Fatalf("报告不是合法 JSON：%v", err)
	}
	// label 的路径分隔符与保留字符要洗掉。
	base := filepath.Base(path)
	if strings.ContainsAny(base, `/:*?\`) || strings.Contains(base, "..") {
		t.Errorf("文件名应洗掉危险字符：%q", base)
	}
}

func Test报告文件名洗危险字符(t *testing.T) {
	s := scenario.SessionView{SceneID: "who-is-it", CreatedAt: time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)}
	name := reportFileName(`../危险:名字*?`, s)
	if strings.ContainsAny(name, `/:*?`) || strings.Contains(name, "..") {
		t.Errorf("文件名应洗掉路径分隔符与保留字符：%q", name)
	}
	if !strings.Contains(name, "who-is-it") {
		t.Errorf("没给 label 时应回落场景编号：%q", name)
	}
}

// ── 小工具 ──

func mustGet(t *testing.T, m *scenario.Manager, id string) scenario.SessionView {
	t.Helper()
	v, err := m.Get(id)
	if err != nil {
		t.Fatal(err)
	}
	return v
}
