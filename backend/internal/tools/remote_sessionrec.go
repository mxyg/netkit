package tools

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"net.yuhox.com/netkit/internal/ots"
	"net.yuhox.com/netkit/internal/remote"
)

// ═══════════════════════════════════════════════════════════════════════
// 终端录制回放（1.2 §P2③）
//
// 对某台设备的 remote.exec 输入输出按时间轴落盘成 JSONL，存远程数据目录的
// sessions/（0600），事后 remote.session.replay 按时间轴回吐。
//
// ★★ 录制就是「把现场的操作与输出原样留档」：in/out 都落**明文**（不然回放
//
//	没有意义），但这是本机自己磁盘上的 0600 文件，且「会话已开始录制」
//	必须进审计 —— 被录制这件事不能是暗的。
// ═══════════════════════════════════════════════════════════════════════

// sessionRecEntry 录制文件里的一行。
type sessionRecEntry struct {
	At    string `json:"at"`             // 时刻（RFC3339Nano）
	Dir   string `json:"dir"`            // in = 发给设备的（命令）；out = 设备回来的
	Kind  string `json:"kind"`           // meta / exec / stdout / stderr / exit
	Text  string `json:"text,omitempty"` // 明文 —— 录制的目的就是回放
	Bytes int    `json:"bytes"`
}

// sessionRecording 一台设备的录制现场。
type sessionRecording struct {
	mu      sync.Mutex
	device  string
	path    string
	f       *os.File
	started time.Time
	entries int
}

// write 落一行。文件句柄挂在录制上；写不进去也不许把 exec 本身搞砸 ——
// 诊断的主力通道不能因为留档失败就罢工。
func (r *sessionRecording) write(dir, kind, text string) {
	e := sessionRecEntry{
		At: time.Now().Format(time.RFC3339Nano), Dir: dir,
		Kind: kind, Text: text, Bytes: len(text),
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.f == nil {
		return
	}
	b, err := json.Marshal(e)
	if err != nil {
		return
	}
	if _, err := r.f.Write(append(b, '\n')); err != nil {
		return
	}
	r.entries++
}

// writeOutput 收一段设备输出（stdout / stderr / 退出码）。
func (r *sessionRecording) writeOutput(out *remote.Output) {
	if out == nil {
		return
	}
	if out.Stdout != "" {
		r.write("out", "stdout", out.Stdout)
	}
	if out.Stderr != "" {
		r.write("out", "stderr", out.Stderr)
	}
	r.write("out", "exit", fmt.Sprint(out.ExitCode))
}

var sessionRecs = struct {
	mu sync.Mutex
	m  map[string]*sessionRecording
}{m: map[string]*sessionRecording{}}

// sessionRecorderFor 那台设备正在录吗？在录就返回录制现场。
func sessionRecorderFor(device string) *sessionRecording {
	sessionRecs.mu.Lock()
	defer sessionRecs.mu.Unlock()
	return sessionRecs.m[device]
}

// sessionRecName 录制文件名：设备 ID 里的 @、%、冒号这些对文件名不友好的
// 字符统统压成下划线 —— 文件名只用来被回放，不用来认机器。
func sessionRecName(deviceID string, at time.Time) string {
	var b strings.Builder
	for _, r := range deviceID {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9',
			r == '.', r == '-', r == '_':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	return b.String() + "-" + at.Format("20060102-150405") + ".jsonl"
}

// execRecorded 录制版的「执行一段命令」：cmd 是原始命令（进 in 行），
// fn 里执行并收回输出，输出按 out 行落盘。
//
// ★ 录制可能在执行中途被 remote.session.record.stop 停掉 —— 落输出前重取
//
//	一次录制现场，别攥着一个已经关了文件的句柄写。
func execRecorded(d *remote.Device, cmd string, fn func() (*remote.Output, error)) (*remote.Output, error) {
	rec := sessionRecorderFor(d.ID)
	if rec == nil {
		return fn()
	}
	rec.write("in", "exec", cmd)
	out, err := fn()
	if rec := sessionRecorderFor(d.ID); rec != nil {
		rec.writeOutput(out)
	}
	return out, err
}

// ── remote.session.record.start（mutate：开始把一台的会话落盘）──

var remoteSessionRecordStartTool = ots.Tool{
	Name:  "remote.session.record.start",
	Class: ots.ClassMutate,
	Summary: "开始录制一台设备的操作：之后对它跑的 remote.exec（含批量）的命令与输出" +
		"按时间轴落盘成 JSONL（远程数据目录 sessions/ 下，0600）。" +
		"★ 录的是明文且「会话已开始录制」进审计 —— 被录这件事不能是暗的。",
	Schema: json.RawMessage(`{
	  "type": "object", "additionalProperties": false, "required": ["device"],
	  "properties": {"device": {"type": "string", "description": "设备 ID（user@host）或 host"}}
	}`),
	Describe: func(raw json.RawMessage) string {
		var a struct{ Device string }
		_ = json.Unmarshal(nonEmpty(raw), &a)
		return fmt.Sprintf("开始录制设备 %s 的操作：之后对它执行的命令与输出都会按时间轴明文落盘到本机 sessions/ 目录，"+
			"并以「会话已开始录制」记入审计", a.Device)
	},
	Invoke: func(ctx context.Context, raw json.RawMessage) (any, error) {
		if err := needRemote(); err != nil {
			return nil, err
		}
		var a struct{ Device string }
		if err := json.Unmarshal(nonEmpty(raw), &a); err != nil {
			return nil, ots.Errf(ots.ErrInvalidArgument, "参数不是合法 JSON：%s", err)
		}
		d, err := mgr.Get(a.Device)
		if err != nil {
			return nil, ots.Errf(ots.ErrInvalidArgument, "%s", err)
		}
		if rec := sessionRecorderFor(d.ID); rec != nil {
			return ots.Verdict{Code: "record-already-active",
				Values: map[string]any{"device": d.ID, "file": filepath.Base(rec.path)},
				Note:   "这台已经在录了（" + filepath.Base(rec.path) + "）—— 不另起文件"}, nil
		}
		dir, err := mgr.SessionDir()
		if err != nil {
			return nil, ots.Errf(ots.ErrInternal, "%s", err)
		}
		path := filepath.Join(dir, sessionRecName(d.ID, time.Now()))
		f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
		if err != nil {
			return nil, ots.Errf(ots.ErrInternal, "建录制文件失败：%s", err)
		}
		rec := &sessionRecording{device: d.ID, path: path, f: f, started: time.Now()}
		rec.write("in", "meta", "录制开始 device="+d.ID)
		sessionRecs.mu.Lock()
		sessionRecs.m[d.ID] = rec
		sessionRecs.mu.Unlock()
		// ★ 「会话已开始录制」必须进审计 —— 被录制不能是暗的
		mgr.Audit(ots.CallerFrom(ctx), "session.record", d.ID,
			"会话已开始录制（之后该机的命令与输出明文落盘）", "ok")
		return ots.Verdict{Code: "recording-started", Values: map[string]any{
			"device": d.ID, "file": filepath.Base(path),
		}, Note: fmt.Sprintf("已开始录制 %s：之后的命令与输出会落盘 %s。结束用 remote.session.record.stop，"+
			"回放用 remote.session.replay", d.ID, filepath.Base(path))}, nil
	},
}

// ── remote.session.record.stop（mutate）──

var remoteSessionRecordStopTool = ots.Tool{
	Name:  "remote.session.record.stop",
	Class: ots.ClassMutate,
	Summary: "停掉一台设备的录制并收好文件。文件留在 sessions/ 目录，用 remote.session.replay 回放。" +
		"文件名用 device 或 host 都能认。",
	Schema: json.RawMessage(`{
	  "type": "object", "additionalProperties": false, "required": ["device"],
	  "properties": {"device": {"type": "string", "description": "设备 ID（user@host）或 host"}}
	}`),
	Describe: func(raw json.RawMessage) string {
		var a struct{ Device string }
		_ = json.Unmarshal(nonEmpty(raw), &a)
		return fmt.Sprintf("停止录制设备 %s 的操作，录制文件收好保留", a.Device)
	},
	Invoke: func(ctx context.Context, raw json.RawMessage) (any, error) {
		if err := needRemote(); err != nil {
			return nil, err
		}
		var a struct{ Device string }
		if err := json.Unmarshal(nonEmpty(raw), &a); err != nil {
			return nil, ots.Errf(ots.ErrInvalidArgument, "参数不是合法 JSON：%s", err)
		}
		rec, ok := takeRecording(a.Device)
		if !ok {
			// device 参数可能是 host 形式 —— 按登记翻一遍，别让人白跑
			if d, err := mgr.Get(a.Device); err == nil {
				rec, ok = takeRecording(d.ID)
			}
		}
		if !ok {
			return ots.Verdict{Code: "record-not-active",
				Note: "这台没有在录 —— 起一次录制用 remote.session.record.start"}, nil
		}
		rec.mu.Lock()
		n := rec.entries
		if rec.f != nil {
			rec.f.Close()
			rec.f = nil
		}
		rec.mu.Unlock()
		mgr.Audit(ots.CallerFrom(ctx), "session.record", a.Device,
			fmt.Sprintf("录制已停止（%d 条）", n), "ok")
		return ots.Verdict{Code: "recording-stopped", Values: map[string]any{
			"device": a.Device, "file": filepath.Base(rec.path), "entries": n,
		}, Note: fmt.Sprintf("录制已停：%d 条，文件 %s。remote.session.replay 回放", n, filepath.Base(rec.path))}, nil
	},
}

// takeRecording 摘掉一台设备的录制现场（摘下来后由调用方关文件）。
func takeRecording(device string) (*sessionRecording, bool) {
	sessionRecs.mu.Lock()
	defer sessionRecs.mu.Unlock()
	rec, ok := sessionRecs.m[device]
	if ok {
		delete(sessionRecs.m, device)
	}
	return rec, ok
}

// ── remote.session.record.status（read）──

var remoteSessionRecordStatusTool = ots.Tool{
	Name:  "remote.session.record.status",
	Class: ots.ClassRead,
	Summary: "看现在哪些设备的会话正在被录制：各自落盘到哪个文件、录了多少条。" +
		"remote.sessions 的返回里也带每台的 recording 标记。",
	Schema: json.RawMessage(`{"type":"object","additionalProperties":false}`),
	Invoke: func(_ context.Context, _ json.RawMessage) (any, error) {
		if err := needRemote(); err != nil {
			return nil, err
		}
		sessionRecs.mu.Lock()
		defer sessionRecs.mu.Unlock()
		out := make([]map[string]any, 0, len(sessionRecs.m))
		for _, rec := range sessionRecs.m {
			rec.mu.Lock()
			out = append(out, map[string]any{
				"device": rec.device, "file": filepath.Base(rec.path),
				"started": rec.started.Format(time.RFC3339), "entries": rec.entries,
			})
			rec.mu.Unlock()
		}
		return map[string]any{"recordings": out, "count": len(out)}, nil
	},
}

// ── remote.session.replay（read）──

var remoteSessionReplayTool = ots.Tool{
	Name:  "remote.session.replay",
	Class: ots.ClassRead,
	Summary: "按时间轴回放一段录制：条目带时刻、方向（in=发出去的命令 / out=设备回来的）、" +
		"内容和字节长度。默认按时间轴带节奏回（等待有上限，不会卡住不放）；" +
		"传 speed 参数则跳过等待直接回全部。文件只在 sessions/ 目录里找，带路径的一概不认。",
	Schema: json.RawMessage(`{
	  "type": "object", "additionalProperties": false, "required": ["file"],
	  "properties": {
	    "file": {"type": "string", "description": "录制文件名（record.start / record.stop 回的那个，不含路径）"},
	    "speed": {"type": "number", "exclusiveMinimum": 0, "description": "给这个参数 = 跳过等待，直接把全部条目一次回齐"}
	  }
	}`),
	Invoke: func(_ context.Context, raw json.RawMessage) (any, error) {
		if err := needRemote(); err != nil {
			return nil, err
		}
		var a struct {
			File  string  `json:"file"`
			Speed float64 `json:"speed"`
		}
		if err := json.Unmarshal(nonEmpty(raw), &a); err != nil {
			return nil, ots.Errf(ots.ErrInvalidArgument, "参数不是合法 JSON：%s", err)
		}
		if strings.TrimSpace(a.File) == "" {
			return nil, ots.Errf(ots.ErrInvalidArgument, "file 得给 —— record.start / record.stop 回的那个名字")
		}
		// ★ 只认文件名。带路径的一律拒：录制目录里的东西不该被当成任意文件读
		if strings.ContainsAny(a.File, `/\`) || strings.Contains(a.File, "..") {
			return nil, ots.Errf(ots.ErrInvalidArgument,
				"file 只给文件名（如 ops@10.0.0.9-20260101-090000.jsonl），不带路径 —— 录制文件都在 sessions/ 目录里")
		}
		dir, err := mgr.SessionDir()
		if err != nil {
			return nil, ots.Errf(ots.ErrInternal, "%s", err)
		}
		p := filepath.Join(dir, a.File)
		if filepath.Dir(p) != dir {
			return nil, ots.Errf(ots.ErrInvalidArgument, "file 只给文件名，不带路径")
		}
		ents, err := readRecFile(p)
		if err != nil {
			return nil, ots.Errf(ots.ErrInvalidArgument,
				"读不了录制 %s：%s（remote.session.record.status 看有哪些在录；录完的文件直接报文件名）", a.File, err)
		}
		if len(ents) == 0 {
			return map[string]any{"file": a.File, "entries": ents, "count": 0,
				"note": "这份录制是空的"}, nil
		}

		// 时间轴：以第一条为 0，算每条的相对毫秒与段间间隔。
		t0, _ := time.Parse(time.RFC3339Nano, ents[0].At)
		type rel struct {
			sessionRecEntry
			RelMs int64 `json:"relMs"`
		}
		out := make([]rel, 0, len(ents))
		prev := t0
		var totalGap time.Duration
		for _, e := range ents {
			t, err := time.Parse(time.RFC3339Nano, e.At)
			if err != nil {
				t = prev
			}
			gap := t.Sub(prev)
			if gap < 0 {
				gap = 0
			}
			totalGap += gap
			out = append(out, rel{sessionRecEntry: e, RelMs: int64(t.Sub(t0) / time.Millisecond)})
			prev = t
		}

		skipWait := a.Speed > 0
		if !skipWait {
			// ★ 默认按时间轴带节奏回，但每段最多 150ms、总共最多 1.5s ——
			//   现场回放要的是看得见顺序，不是把人钉在进度条上
			elapsed := time.Duration(0)
			prev = t0
			for _, e := range ents {
				t, _ := time.Parse(time.RFC3339Nano, e.At)
				gap := t.Sub(prev)
				if gap < 0 {
					gap = 0
				}
				if gap > maxReplayGap {
					gap = maxReplayGap
				}
				if elapsed+gap > maxReplayWait {
					gap = maxReplayWait - elapsed
				}
				if gap <= 0 {
					prev = t
					continue
				}
				time.Sleep(gap)
				elapsed += gap
				prev = t
			}
		}
		return map[string]any{
			"file":        a.File,
			"entries":     out,
			"count":       len(out),
			"durationMs":  int64(totalGap / time.Millisecond),
			"skippedWait": skipWait,
		}, nil
	},
}

// 回放默认节奏的上限：单段 150ms，总共 1.5s。
const (
	maxReplayGap  = 150 * time.Millisecond
	maxReplayWait = 1500 * time.Millisecond
)

// readRecFile 读一份录制文件，逐行解成条目。坏行跳过不报错 ——
// 录制文件是追加写的，进程崩过一次不该让整份回放报废。
func readRecFile(p string) ([]sessionRecEntry, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []sessionRecEntry
	sc := bufio.NewScanner(f)
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		var e sessionRecEntry
		if json.Unmarshal(sc.Bytes(), &e) == nil && e.Dir != "" {
			out = append(out, e)
		}
	}
	return out, sc.Err()
}
