package tools

// ── net.scenario.* 剧本会话（1.0 §2.1 §2.4）──
//
// ★ 六个问的分工：
//     list    有哪些场景、每条编排哪几步（open 之前看）
//     open    开一个会话，返回步骤清单（一步都没跑）
//     step    跑下一个待跑的步骤，返回那一步的判定码 + 依据数字
//     status  查进度（跑到哪、每步什么判定、聚合结论出了没有）
//     abort   中止（此后不许再跑；没问到的标 aborted）
//     report  会话 → 结构化诊断报告（JSON 落盘，复用诊断包的输出目录模式）
//
// ★ 类别全是 read：会话状态在本进程里，步骤要改什么由**那个工具自己**管 ——
//   net.capture.start 是 mutate，经注册表调它照样走批准闸门（[OTS-7.1]）。
//   剧本层自己不改任何主机/网络/设备上的状态。

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"net.yuhox.com/netkit/internal/ots"
	"net.yuhox.com/netkit/internal/scenario"
)

var scenarioListTool = ots.Tool{
	Name:  "net.scenario.list",
	Class: ots.ClassRead,
	Summary: "列出四大场景剧本：每条编排哪几步（各调哪个工具）、哪几步附带行为提示。" +
		"开会话之前先看这一问 —— 每条链路照真实现场工作流编，不收自造流程。",
	Schema: json.RawMessage(`{"type":"object","additionalProperties":false}`),
	Invoke: func(ctx context.Context, raw json.RawMessage) (any, error) {
		if err := needScenarios(); err != nil {
			return nil, err
		}
		scenes := scenarios.Scenes()
		return ots.Verdict{Code: "scenes-listed", Values: map[string]any{
			"scenes": scenes,
			"count":  len(scenes),
		}, Note: fmt.Sprintf("%d 条场景剧本", len(scenes))}, nil
	},
}

var scenarioOpenTool = ots.Tool{
	Name:  "net.scenario.open",
	Class: ots.ClassRead,
	Summary: "开一个剧本会话：返回会话编号与步骤清单（一步都没跑）。" +
		"之后用 net.scenario.step 逐步执行，net.scenario.status 查进度，" +
		"net.scenario.abort 中止，net.scenario.report 导出诊断报告。\n" +
		"params 是这条场景收的参数（如扫描网卡、RTSP 地址、下游预期编码），" +
		"步骤之间的数据由引擎按上一步产出显式传递，不在参数里藏状态。",
	Schema: json.RawMessage(`{
	  "type": "object",
	  "additionalProperties": false,
	  "required": ["scene"],
	  "properties": {
	    "scene": {"type": "string", "description": "场景编号，见 net.scenario.list"},
	    "params": {"type": "object",
	      "description": "这条场景收的参数，形状见 net.scenario.list 里对应场景的说明。"}
	  }
	}`),
	Invoke: func(ctx context.Context, raw json.RawMessage) (any, error) {
		if err := needScenarios(); err != nil {
			return nil, err
		}
		var a struct {
			Scene  string         `json:"scene"`
			Params map[string]any `json:"params,omitempty"`
		}
		if err := json.Unmarshal(nonEmpty(raw), &a); err != nil {
			return nil, ots.Errf(ots.ErrInvalidArgument, "参数不是合法 JSON：%s", err)
		}
		s, err := scenarios.Open(a.Scene, a.Params)
		if err != nil {
			return nil, ots.Errf(ots.ErrInvalidArgument, "%s（用 net.scenario.list 看有哪些场景）", err)
		}
		cp := s // Open 返回的会话没共享内部锁，可以直接序列化
		b, _ := json.Marshal(cp)
		var out map[string]any
		_ = json.Unmarshal(b, &out)
		return ots.Verdict{Code: "scenario-opened", Values: out,
			Note: fmt.Sprintf("会话 %s：场景 %s，%d 步在清单上，一步都没跑", s.ID, s.SceneID, len(s.Steps))}, nil
	},
}

var scenarioStepTool = ots.Tool{
	Name:  "net.scenario.step",
	Class: ots.ClassRead,
	Summary: "跑剧本会话的下一个待跑步骤，返回那一步的判定码 + 依据数字（现场数字原样印，可译的句子由界面按码渲染）。" +
		"★ 一次只跑一步：哪一步、拿什么参数、问出什么码，各有一条清楚的账。" +
		"★ 某一步 failed 后**引擎不叫停**：后面的步骤有的不依赖前面（如设备识别走广播、不依赖扫描），" +
		"要不要继续由调用方定——界面的「失败即停」是界面自己的选择，AI/脚本可以决定接着问。" +
		"步骤判定码：done = 那个工具自己的判定码；skipped = 前置不满足（原因码在 skipCode）；" +
		"failed = 工具没答上话。步骤附带的行为提示在 hints（如 operate-target-app-during-capture）。",
	Schema: json.RawMessage(`{
	  "type": "object",
	  "additionalProperties": false,
	  "required": ["session"],
	  "properties": {
	    "session": {"type": "string", "description": "会话编号，见 net.scenario.open"}
	  }
	}`),
	Invoke: func(ctx context.Context, raw json.RawMessage) (any, error) {
		if err := needScenarios(); err != nil {
			return nil, err
		}
		var a struct {
			Session string `json:"session"`
		}
		if err := json.Unmarshal(nonEmpty(raw), &a); err != nil {
			return nil, ots.Errf(ots.ErrInvalidArgument, "参数不是合法 JSON：%s", err)
		}
		st, err := scenarios.RunStep(ctx, a.Session)
		if err != nil {
			return nil, ots.Errf(stepErrCode(err), "%s", err)
		}
		cp := st
		b, _ := json.Marshal(cp)
		var out map[string]any
		_ = json.Unmarshal(b, &out)
		p, perr := scenarios.ProgressOf(a.Session)
		if perr == nil {
			out["progress"] = progressOut(p)
		}
		return ots.Verdict{Code: stepVerdictCode(st), Values: out,
			Note: stepNote(st)}, nil
	},
}

// stepVerdictCode 一步的顶层判定码。
// ★ done 时透传工具自己的码（前端已有那一套词典），跳过/失败才换剧本层的码。
func stepVerdictCode(st scenario.StepState) string {
	switch st.Status {
	case scenario.StepDone:
		if st.Verdict != "" {
			return st.Verdict
		}
		return "step-no-verdict" // 工具答了话但不是判定形状 —— 照实说，不冒充成功
	case scenario.StepSkipped:
		return stepSkippedCode
	case scenario.StepFailed:
		return stepFailedCode
	case scenario.StepAborted:
		return "step-aborted"
	}
	return "unknown"
}

func stepErrCode(err error) ots.ErrorCode {
	switch {
	case err == scenario.ErrUnknownSession || err == scenario.ErrUnknownScene:
		return ots.ErrInvalidArgument
	case err == scenario.ErrSessionAborted || err == scenario.ErrNoPending:
		return ots.ErrInvalidArgument
	case err == scenario.ErrStepBusy:
		return ots.ErrTimeout
	}
	return ots.ErrInternal
}

func stepNote(st scenario.StepState) string {
	switch st.Status {
	case scenario.StepSkipped:
		return fmt.Sprintf("第 %d 步「%s」没问：%s", st.Index+1, st.ID, st.SkipCode)
	case scenario.StepFailed:
		return fmt.Sprintf("第 %d 步「%s」没问到答案：%s", st.Index+1, st.ID, st.Error)
	case scenario.StepAborted:
		return fmt.Sprintf("第 %d 步「%s」被中止，没问到", st.Index+1, st.ID)
	}
	return fmt.Sprintf("第 %d 步「%s」（%s）问到了：判定 %s", st.Index+1, st.ID, st.Tool, st.Verdict)
}

var scenarioStatusTool = ots.Tool{
	Name:  "net.scenario.status",
	Class: ots.ClassRead,
	Summary: "查剧本会话的进度：跑到第几步、每步什么判定、聚合结论出了没有（全部步骤处理完才聚，" +
		"不聚半截结论）。中止过的会话也会如实标。",
	Schema: json.RawMessage(`{
	  "type": "object",
	  "additionalProperties": false,
	  "required": ["session"],
	  "properties": {
	    "session": {"type": "string", "description": "会话编号"}
	  }
	}`),
	Invoke: func(ctx context.Context, raw json.RawMessage) (any, error) {
		if err := needScenarios(); err != nil {
			return nil, err
		}
		var a struct {
			Session string `json:"session"`
		}
		if err := json.Unmarshal(nonEmpty(raw), &a); err != nil {
			return nil, ots.Errf(ots.ErrInvalidArgument, "参数不是合法 JSON：%s", err)
		}
		s, err := scenarios.Get(a.Session)
		if err != nil {
			return nil, ots.Errf(ots.ErrInvalidArgument, "%s", err)
		}
		p, perr := scenarios.ProgressOf(a.Session)
		if perr != nil {
			return nil, ots.Errf(ots.ErrInternal, "%s", perr)
		}
		sb, _ := json.Marshal(s)
		var out map[string]any
		_ = json.Unmarshal(sb, &out)
		out["progress"] = progressOut(p)
		code := "scenario-running"
		switch {
		case s.Aborted:
			code = "scenario-aborted"
		case p.Finished:
			code = "scenario-done"
		}
		return ots.Verdict{Code: code, Values: out,
			Note: statusNote(code, s, p)}, nil
	},
}

func progressOut(p scenario.Progress) map[string]any {
	b, _ := json.Marshal(p)
	var out map[string]any
	_ = json.Unmarshal(b, &out)
	return out
}

func statusNote(code string, s scenario.SessionView, p scenario.Progress) string {
	switch code {
	case "scenario-aborted":
		return fmt.Sprintf("会话已中止：处理了 %d/%d 步，没问到的没算数", p.Done+p.Failed+p.Skipped, p.Total)
	case "scenario-done":
		if p.Concluded {
			return fmt.Sprintf("%d 步全处理完，结论判定 %s", p.Total, p.Verdict)
		}
		return fmt.Sprintf("%d 步全处理完（这条场景没有聚合结论）", p.Total)
	}
	return fmt.Sprintf("处理了 %d/%d 步，下一步是「%s」", p.Done+p.Failed+p.Skipped, p.Total, p.NextStep)
}

var scenarioAbortTool = ots.Tool{
	Name:  "net.scenario.abort",
	Class: ots.ClassRead,
	Summary: "中止一个剧本会话：此后不许再跑步骤，没问到的步骤标 aborted（那没问过，不算失败）。" +
		"★ 它停不了正在跑的那一步 —— 步骤是同步的，调用返回时那一步已经收账了。",
	Schema: json.RawMessage(`{
	  "type": "object",
	  "additionalProperties": false,
	  "required": ["session"],
	  "properties": {
	    "session": {"type": "string", "description": "会话编号"}
	  }
	}`),
	Invoke: func(ctx context.Context, raw json.RawMessage) (any, error) {
		if err := needScenarios(); err != nil {
			return nil, err
		}
		var a struct {
			Session string `json:"session"`
		}
		if err := json.Unmarshal(nonEmpty(raw), &a); err != nil {
			return nil, ots.Errf(ots.ErrInvalidArgument, "参数不是合法 JSON：%s", err)
		}
		s, err := scenarios.Abort(a.Session)
		if err != nil {
			return nil, ots.Errf(ots.ErrInvalidArgument, "%s", err)
		}
		sb, _ := json.Marshal(s)
		var out map[string]any
		_ = json.Unmarshal(sb, &out)
		return ots.Verdict{Code: "scenario-aborted", Values: out,
			Note: fmt.Sprintf("会话 %s 已中止，之后用 net.scenario.report 还能出报告（只含问到的部分）", s.ID)}, nil
	},
}

var scenarioReportTool = ots.Tool{
	Name:  "net.scenario.report",
	Class: ots.ClassRead,
	Summary: "把一个剧本会话导出成结构化诊断报告（JSON）：聚合结论、步骤时间线（每步何时问、拿什么参数、" +
		"问出什么判定码）、证据数字（原样，不二次加工）、行为提示与建议键。" +
		"文件落在用户配置目录 yuhox-netkit/诊断报告/ 下，只新建这一个文件，不改任何东西。" +
		"判定：report-written（写出来了）、report-not-written（没写成，原因在 note）。" +
		"发出去等于把内网地址与设备清单给了对方。",
	Schema: json.RawMessage(`{
	  "type": "object",
	  "additionalProperties": false,
	  "properties": {
	    "session": {"type": "string", "description": "会话编号"},
	    "label": {"type": "string", "maxLength": 40,
	      "description": "写在文件名里的一段，建议填现场名，如「金宇建安-盒1」。路径分隔符与保留字符会被洗掉。"}
	  }
	}`),
	Invoke: func(ctx context.Context, raw json.RawMessage) (any, error) {
		if err := needScenarios(); err != nil {
			return nil, err
		}
		var a struct {
			Session string `json:"session"`
			Label   string `json:"label,omitempty"`
		}
		if err := json.Unmarshal(nonEmpty(raw), &a); err != nil {
			return nil, ots.Errf(ots.ErrInvalidArgument, "参数不是合法 JSON：%s", err)
		}
		s, err := scenarios.Get(a.Session)
		if err != nil {
			return nil, ots.Errf(ots.ErrInvalidArgument, "%s", err)
		}
		p, perr := scenarios.ProgressOf(a.Session)
		if perr != nil {
			return nil, ots.Errf(ots.ErrInternal, "%s", perr)
		}
		return writeScenarioReport(s, p, a.Label)
	},
}

// writeScenarioReport 出报告。判定与落盘分开，缺目录/写不动时不编「写好了」。
func writeScenarioReport(s scenario.SessionView, p scenario.Progress, label string) (any, error) {
	dir, derr := reportDirFunc()
	if derr != nil {
		return ots.Verdict{Code: "report-not-written", Values: map[string]any{"reason": derr.Error()},
			Note: fmt.Sprintf("没能出报告：找不到输出目录 —— %s", derr)}, nil
	}

	rep := reportJSON(s, p)
	b, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return ots.Verdict{Code: "report-not-written", Values: map[string]any{"reason": err.Error()},
			Note: "报告内容序列化失败"}, nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return ots.Verdict{Code: "report-not-written", Values: map[string]any{"dir": dir, "reason": err.Error()},
			Note: fmt.Sprintf("建报告目录失败：%s", err)}, nil
	}
	file := filepath.Join(dir, reportFileName(label, s))
	if err := os.WriteFile(file, b, 0o600); err != nil {
		return ots.Verdict{Code: "report-not-written", Values: map[string]any{"dir": dir, "reason": err.Error()},
			Note: fmt.Sprintf("报告写不出来（%s）。★ 一个文件都没写出来，别去 %s 找半截的报告", err, dir)}, nil
	}
	return ots.Verdict{Code: "report-written", Values: map[string]any{
		"path":     file,
		"dir":      dir,
		"bytes":    len(b),
		"session":  s.ID,
		"scene":    s.SceneID,
		"verdict":  p.Verdict,
		"finished": p.Finished,
	}, Note: fmt.Sprintf("报告写好：%s（%d 字节）。里面有聚合结论、每一步的时间线与证据数字", file, len(b))}, nil
}

// reportDir 报告落在哪：和诊断包同一个用户配置目录，另开一个文件夹。
// ★ 抽成变量只为测试能换目录 —— 判定层不该只能靠把真机器的配置目录搞坏来验。
var reportDirFunc = reportDir

func reportDir() (string, error) {
	base, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("找不到用户配置目录：%w", err)
	}
	return filepath.Join(base, "yuhox-netkit", "诊断报告"), nil
}

// reportFileName 报告文件名。★ 一律 UTC 时间戳 + 场景编号，跨机器排得到序；
// label 里的路径分隔符与保留字符洗掉（同诊断包的 label 口径）。
// label 为空或与场景号相同时不再重复拼一遍场景号（修 1.0 走查 P2⑦：
// 之前没有 label 会出成 `…-who-is-it-who-is-it.json`）。
func reportFileName(label string, s scenario.SessionView) string {
	stamp := s.CreatedAt.UTC().Format("20060102-150405")
	name := sanitizeFileName(label)
	if name == "" || name == sanitizeFileName(s.SceneID) {
		return fmt.Sprintf("%s-%s.json", stamp, s.SceneID)
	}
	return fmt.Sprintf("%s-%s-%s.json", stamp, s.SceneID, name)
}

func sanitizeFileName(s string) string {
	var b strings.Builder
	lastDot := false
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
			b.WriteRune(r)
			lastDot = false
		case r == '-' || r == '_':
			b.WriteRune(r)
			lastDot = false
		case r == '.':
			// ★ 连续点和开头的点都不要 —— 那是路径穿越的口子（".." / 隐藏文件）。
			if lastDot || b.Len() == 0 {
				continue
			}
			b.WriteRune(r)
			lastDot = true
		case r > 0x7F: // 中文照留：文件名本来就是 UTF-8
			b.WriteRune(r)
			lastDot = false
		}
	}
	return b.String()
}

// reportJSON 会话 → 报告结构。★ 字段全是从会话账里来的：结论、时间线、证据数字、
// 提示键。不在这里生成任何可译句子 —— 报告的消费者是界面与另一个现场的人。
func reportJSON(s scenario.SessionView, p scenario.Progress) map[string]any {
	var hints []string
	var timeline []map[string]any
	for _, st := range s.Steps {
		timeline = append(timeline, stepOut(st))
		hints = append(hints, st.Hints...)
	}
	conclusion := map[string]any{}
	if p.Concluded {
		conclusion["verdict"] = p.Verdict
		conclusion["values"] = p.Values
		if ch, ok := p.Values["hints"].([]string); ok {
			hints = append(hints, ch...)
		}
	} else {
		conclusion["concluded"] = false
	}
	// 建议键去重、保序。
	seen := map[string]bool{}
	var suggestions []string
	for _, h := range hints {
		if h == "" || seen[h] {
			continue
		}
		seen[h] = true
		suggestions = append(suggestions, h)
	}

	rep := map[string]any{
		"report":        "netkit-diagnostic-report",
		"version":       1,
		"session":       s.ID,
		"scene":         s.SceneID,
		"params":        s.Params,
		"aborted":       s.Aborted,
		"createdAt":     s.CreatedAt.UTC().Format(time.RFC3339),
		"exportedAt":    time.Now().UTC().Format(time.RFC3339),
		"goos":          runtime.GOOS,
		"netkitVersion": netkitVersion(),
		"progress":      progressOut(p),
		"conclusion":    conclusion,
		"timeline":      timeline,
		"suggestions":   suggestions,
	}
	return rep
}

// stepOut 一步进报告的形状。
func stepOut(st scenario.StepState) map[string]any {
	b, _ := json.Marshal(st)
	var out map[string]any
	_ = json.Unmarshal(b, &out)
	return out
}
