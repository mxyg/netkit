package tools

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"net.yuhox.com/netkit/internal/ots"
	"net.yuhox.com/netkit/internal/remote"
)

// ── 终端录制回放 ──
//
// ★ 真连接不做（同跳板那路的取舍）：这里钉住的是录制现场本身 ——
//
//	起停判定码、落盘格式（JSONL、0600、sessions/ 目录）、
//	回放的时间轴与文件名边界、审计里那句「会话已开始录制」。

func Test录制起停与落盘格式(t *testing.T) {
	m, dir := openMgr(t)
	if _, err := m.AddDevice(remote.Device{Host: "10.0.0.9", User: "ops", Password: "x"}); err != nil {
		t.Fatal(err)
	}
	// start
	raw, _ := json.Marshal(map[string]any{"device": "ops@10.0.0.9"})
	out, err := remoteSessionRecordStartTool.Invoke(context.Background(), raw)
	if err != nil {
		t.Fatalf("start 失败：%v", err)
	}
	v := out.(ots.Verdict)
	if v.Code != "recording-started" {
		t.Fatalf("判定码是 %q，该是 recording-started", v.Code)
	}
	file, _ := v.Values["file"].(string)
	if file == "" {
		t.Fatalf("start 没回文件名：%v", v.Values)
	}
	// 文件落在 sessions/ 下，0600
	p := filepath.Join(dir, "sessions", file)
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatalf("录制文件不在 sessions/ 下：%v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("录制文件权限是 %v，该是 0600", fi.Mode().Perm())
	}
	// 审计里有那句「会话已开始录制」
	if audit := fmtAudit(); !strings.Contains(audit, "会话已开始录制") {
		t.Errorf("审计里没有「会话已开始录制」：%s", audit)
	}
	// 录两笔：一笔命令进来，一笔输出回来
	rec := sessionRecorderFor("ops@10.0.0.9")
	if rec == nil {
		t.Fatalf("起了录制却取不到录制现场")
	}
	time.Sleep(2 * time.Millisecond) // 时间轴要有间隔
	rec.write("in", "exec", "df -h")
	time.Sleep(2 * time.Millisecond)
	rec.writeOutput(&remote.Output{Stdout: "/dev/disk1 100Gi", ExitCode: 0})
	// status 看得到在录
	out, _ = remoteSessionRecordStatusTool.Invoke(context.Background(), json.RawMessage(`{}`))
	st := out.(map[string]any)
	if st["count"] != 1 {
		t.Errorf("status 里没有这台的录制：%v", st)
	}
	// stop
	out, err = remoteSessionRecordStopTool.Invoke(context.Background(), raw)
	if err != nil {
		t.Fatal(err)
	}
	if v := out.(ots.Verdict); v.Code != "recording-stopped" {
		t.Errorf("stop 的判定是 %q", v.Code)
	}
	if sessionRecorderFor("ops@10.0.0.9") != nil {
		t.Errorf("stop 了还取得到录制现场")
	}
}

func Test录制起停的正反判定码(t *testing.T) {
	m, _ := openMgr(t)
	if _, err := m.AddDevice(remote.Device{Host: "10.0.0.9", User: "ops", Password: "x"}); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(map[string]any{"device": "ops@10.0.0.9"})
	// 没起就停
	out, err := remoteSessionRecordStopTool.Invoke(context.Background(), raw)
	if err != nil {
		t.Fatal(err)
	}
	if v := out.(ots.Verdict); v.Code != "record-not-active" {
		t.Errorf("没起就停的判定是 %q，该是 record-not-active", v.Code)
	}
	if _, err := remoteSessionRecordStartTool.Invoke(context.Background(), raw); err != nil {
		t.Fatal(err)
	}
	// 起了再起：判定不是错误
	out, err = remoteSessionRecordStartTool.Invoke(context.Background(), raw)
	if err != nil {
		t.Fatal(err)
	}
	if v := out.(ots.Verdict); v.Code != "record-already-active" {
		t.Errorf("重复起录的判定是 %q，该是 record-already-active", v.Code)
	}
	// 没登记的设备起录被拦
	bad, _ := json.Marshal(map[string]any{"device": "ghost@nowhere"})
	if _, err := remoteSessionRecordStartTool.Invoke(context.Background(), bad); err == nil {
		t.Errorf("没登记过的设备起录放行了")
	}
	// 收尾：别把录制现场漏给后面的测试
	if _, err := remoteSessionRecordStopTool.Invoke(context.Background(), raw); err != nil {
		t.Fatal(err)
	}
}

func Test录制期间execRecorded落命令与输出(t *testing.T) {
	m, dir := openMgr(t)
	if _, err := m.AddDevice(remote.Device{Host: "10.0.0.9", User: "ops", Password: "x"}); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(map[string]any{"device": "ops@10.0.0.9"})
	if _, err := remoteSessionRecordStartTool.Invoke(context.Background(), raw); err != nil {
		t.Fatal(err)
	}
	d := &remote.Device{ID: "ops@10.0.0.9"}
	out, err := execRecorded(d, "uptime", func() (*remote.Output, error) {
		return &remote.Output{Stdout: "up 3 days", Stderr: "", ExitCode: 0, Seconds: 0.1}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if out.Stdout != "up 3 days" {
		t.Errorf("录制不该动执行结果：%v", out)
	}
	// 停录再回放
	if _, err := remoteSessionRecordStopTool.Invoke(context.Background(), raw); err != nil {
		t.Fatal(err)
	}
	ents := readRec(t, dir)
	var sawIn, sawOut bool
	for _, e := range ents {
		switch {
		case e.Dir == "in" && e.Kind == "exec" && e.Text == "uptime":
			sawIn = true
			if e.Bytes != len("uptime") {
				t.Errorf("in 行字节数账对不上：%d", e.Bytes)
			}
		case e.Dir == "out" && e.Kind == "stdout" && e.Text == "up 3 days":
			sawOut = true
		}
	}
	if !sawIn || !sawOut {
		t.Errorf("命令或输出没落盘（in=%v out=%v）：%v", sawIn, sawOut, ents)
	}
}

func TestReplay按时间轴回吐与speed跳等待(t *testing.T) {
	m, _ := openMgr(t)
	// 直接手工铺一份录制，时刻拉开便于验时间轴
	dirSessions, err := m.SessionDir()
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Now()
	lines := []sessionRecEntry{
		{At: t0.Format(time.RFC3339Nano), Dir: "in", Kind: "exec", Text: "df -h", Bytes: 5},
		{At: t0.Add(40 * time.Millisecond).Format(time.RFC3339Nano), Dir: "out", Kind: "stdout", Text: "ok", Bytes: 2},
		{At: t0.Add(80 * time.Millisecond).Format(time.RFC3339Nano), Dir: "out", Kind: "exit", Text: "0", Bytes: 1},
	}
	var b strings.Builder
	for _, e := range lines {
		j, _ := json.Marshal(e)
		b.WriteString(string(j) + "\n")
	}
	name := "ops@h-test.jsonl"
	if err := os.WriteFile(filepath.Join(dirSessions, name), []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	// speed 跳等待，直接回全部
	start := time.Now()
	raw, _ := json.Marshal(map[string]any{"file": name, "speed": 1})
	out, err := remoteSessionReplayTool.Invoke(context.Background(), raw)
	if err != nil {
		t.Fatalf("回放失败：%v", err)
	}
	if time.Since(start) > time.Second {
		t.Errorf("speed 模式还在等：%s", time.Since(start))
	}
	res := out.(map[string]any)
	if res["count"] != 3 {
		t.Errorf("条目数账对不上：%v", res["count"])
	}
	if res["skippedWait"] != true {
		t.Errorf("speed 模式没标 skippedWait：%v", res)
	}
	// entries 断言：JSON 往返一遍，比直接类型断言可靠
	blob, _ := json.Marshal(res["entries"])
	var parsed []struct {
		Dir   string `json:"dir"`
		Kind  string `json:"kind"`
		Text  string `json:"text"`
		RelMs int64  `json:"relMs"`
	}
	if err := json.Unmarshal(blob, &parsed); err != nil {
		t.Fatalf("回放条目解不开：%v", err)
	}
	if len(parsed) != 3 || parsed[0].Text != "df -h" || parsed[2].Kind != "exit" {
		t.Errorf("回放条目对不上：%s", blob)
	}
	if parsed[1].RelMs < 40 || parsed[2].RelMs < 80 {
		t.Errorf("相对时刻没按时间轴算：%v", parsed)
	}
	// 默认（不带 speed）按时间轴带节奏回 —— 末条相对 80ms，总耗时该贴着 80ms，封顶不许久等
	start = time.Now()
	raw, _ = json.Marshal(map[string]any{"file": name})
	if _, err := remoteSessionReplayTool.Invoke(context.Background(), raw); err != nil {
		t.Fatalf("默认回放失败：%v", err)
	}
	if d := time.Since(start); d < 80*time.Millisecond || d > 5*time.Second {
		t.Errorf("默认回放节奏不对（贴时间轴，封了顶）：%s", d)
	}
}

func readRec(t *testing.T, dir string) []sessionRecEntry {
	t.Helper()
	ents, err := readRecFile(filepath.Join(dir, "sessions", firstRecFile(t, dir)))
	if err != nil {
		t.Fatal(err)
	}
	return ents
}

func firstRecFile(t *testing.T, dir string) string {
	t.Helper()
	ms, err := filepath.Glob(filepath.Join(dir, "sessions", "*.jsonl"))
	if err != nil || len(ms) == 0 {
		t.Fatalf("sessions/ 下一份录制都没有：%v", err)
	}
	return filepath.Base(ms[0])
}

func TestReplay文件名边界(t *testing.T) {
	openMgr(t)
	for _, bad := range []string{"", "../secrets.json", "a/b.jsonl", `a\b.jsonl`} {
		raw, _ := json.Marshal(map[string]any{"file": bad, "speed": 1})
		_, err := remoteSessionReplayTool.Invoke(context.Background(), raw)
		if err == nil {
			t.Errorf("file=%q 放行了 —— 只认 sessions/ 下的文件名", bad)
		}
	}
	// 不存在的文件说清去哪儿看
	raw, _ := json.Marshal(map[string]any{"file": "nope.jsonl", "speed": 1})
	_, err := remoteSessionReplayTool.Invoke(context.Background(), raw)
	if err == nil || !strings.Contains(err.Error(), "nope.jsonl") {
		t.Errorf("不存在的录制没说清是哪份：%v", err)
	}
}

func Test录制文件名把设备ID压干净(t *testing.T) {
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	name := sessionRecName("ops@fe80::1%en0", at)
	if strings.ContainsAny(name, "@:%") || strings.Contains(name, "/") {
		t.Errorf("文件名里还有不友好的字符：%q", name)
	}
	if !strings.HasSuffix(name, "-20260102-030405.jsonl") {
		t.Errorf("文件名没带时刻：%q", name)
	}
}

func Test录制四件套的声明(t *testing.T) {
	r := ots.NewRegistry(true)
	RegisterRemote(r)
	for _, name := range []string{"remote.session.record.start", "remote.session.record.stop",
		"remote.session.record.status", "remote.session.replay"} {
		got, ok := r.Lookup(name)
		if !ok {
			t.Fatalf("%s 没注册进注册表", name)
		}
		if !json.Valid(got.Schema) {
			t.Errorf("%s 的 schema 不是合法 JSON", name)
		}
	}
	for _, name := range []string{"remote.session.record.start", "remote.session.record.stop"} {
		tool, _ := r.Lookup(name)
		if tool.Class != ots.ClassMutate || tool.Describe == nil {
			t.Errorf("%s 该是 mutate 且带 Describe", name)
		}
	}
	for _, name := range []string{"remote.session.record.status", "remote.session.replay"} {
		if tool, _ := r.Lookup(name); tool.Class != ots.ClassRead {
			t.Errorf("%s 是 %q，该是只读", name, tool.Class)
		}
	}
	for _, c := range []string{"recording-started", "recording-stopped",
		"record-already-active", "record-not-active"} {
		if !ots.ValidVerdictCode(c) {
			t.Errorf("判定码 %q 不合 [OTS-5.5]", c)
		}
	}
}
