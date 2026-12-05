package tools

// ── Windows 管理 viewer（1.2 §P1⑦：经 SSH 只读为主）──
//
// ★ 现场那句「那台 Windows 卡死了」的常规动作：看进程、看服务、看日志、（必要时）结束进程。
//   前三件只读；结束进程是**改系统**——mutate 档 + 批准闸门，批准语写明 PID 与进程名，
//   让人在界面上点过才执行（[OTS-7.1]：授权只能来自人在界面上的那一下点击）。
//   全部走 PowerShell：解析失败的如实报「读不出来」，不许编数据。

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"net.yuhox.com/netkit/internal/ots"
	"net.yuhox.com/netkit/internal/remote"
)

// winJSONList 把 PowerShell ConvertTo-Json 的结果归一成数组：
// 单元素时 PS 回的不是数组，这里统一包一层，调用方不用分叉。
func winJSONList(s string) []map[string]any {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	var one map[string]any
	if err := json.Unmarshal([]byte(s), &one); err == nil {
		return []map[string]any{one}
	}
	var many []map[string]any
	if err := json.Unmarshal([]byte(s), &many); err == nil {
		return many
	}
	return nil
}

func winExecJSON(ctx context.Context, device, ps string) ([]map[string]any, error) {
	d, c, _, err := dial(ctx, device)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	if d.OS != "windows" {
		return nil, ots.Errf(ots.ErrNotSupported, "这一档只对 Windows：这台是 %s", d.OS)
	}
	cmd := "powershell -NoProfile -Command \"" + ps + "\""
	out, err := remote.Exec(ctx, c, d, cmd, 20*time.Second)
	if err != nil {
		return nil, ots.Errf(ots.ErrUnreachable, "%s", err)
	}
	if out.ExitCode != 0 {
		return nil, ots.Errf(ots.ErrNotSupported, "读不出来（exit=%d）：%.300s", out.ExitCode, out.Stderr)
	}
	return winJSONList(out.Stdout), nil
}

var winProcessesTool = ots.Tool{
	Name:  "remote.win.processes",
	Class: ots.ClassRead,
	Summary: "读一台 Windows 的进程列表（SSH + Get-Process，前 100 个按内存排）：" +
		"名/PID/内存 MB。读不出来（权限/PowerShell 受限）如实报，不编数据。",
	Schema: json.RawMessage(`{"type":"object","additionalProperties":false,"required":["device"],
	  "properties":{"device":{"type":"string"}}}`),
	Invoke: func(ctx context.Context, raw json.RawMessage) (any, error) {
		var a struct{ Device string }
		if err := json.Unmarshal(nonEmpty(raw), &a); err != nil {
			return nil, ots.Errf(ots.ErrInvalidArgument, "参数不是合法 JSON：%s", err)
		}
		rows, err := winExecJSON(ctx, a.Device,
			"Get-Process | Sort-Object WorkingSet64 -Descending | Select-Object -First 100 Name,Id,@{n='MB';e={[int]($_.WorkingSet64/1MB)}} | ConvertTo-Json -Compress")
		if err != nil {
			return nil, err
		}
		if len(rows) == 0 {
			return ots.Verdict{Code: "win-processes-empty", Values: map[string]any{"device": a.Device},
				Note: "列表是空的（不太可能是真的没进程：多半是读不出来被截了，看上一条报错）"}, nil
		}
		return ots.Verdict{Code: "win-processes", Values: map[string]any{"device": a.Device, "count": len(rows), "processes": rows},
			Note: fmt.Sprintf("%d 个进程，按内存从多到少。", len(rows))}, nil
	},
}

var winServicesTool = ots.Tool{
	Name:  "remote.win.services",
	Class: ots.ClassRead,
	Summary: "读一台 Windows 的服务清单（SSH + Get-Service，只回 Running 的，前 200 个）：" +
		"名/显示名/状态。读不出来如实报。",
	Schema: json.RawMessage(`{"type":"object","additionalProperties":false,"required":["device"],
	  "properties":{"device":{"type":"string"}}}`),
	Invoke: func(ctx context.Context, raw json.RawMessage) (any, error) {
		var a struct{ Device string }
		if err := json.Unmarshal(nonEmpty(raw), &a); err != nil {
			return nil, ots.Errf(ots.ErrInvalidArgument, "参数不是合法 JSON：%s", err)
		}
		rows, err := winExecJSON(ctx, a.Device,
			"Get-Service | Where-Object {$_.Status -eq 'Running'} | Select-Object -First 200 Name,DisplayName,Status | ConvertTo-Json -Compress")
		if err != nil {
			return nil, err
		}
		return ots.Verdict{Code: "win-services", Values: map[string]any{"device": a.Device, "count": len(rows), "services": rows},
			Note: fmt.Sprintf("%d 个运行中的服务。", len(rows))}, nil
	},
}

var winEventLogTool = ots.Tool{
	Name:  "remote.win.eventlog",
	Class: ots.ClassRead,
	Summary: "读一台 Windows 的系统事件日志（SSH + Get-EventLog，Error/Warning 最近 N 条，默认 50）：" +
		"时间/级别/来源/正文（正文截 200 字）。读不出来如实报。",
	Schema: json.RawMessage(`{"type":"object","additionalProperties":false,"required":["device"],
	  "properties":{"device":{"type":"string"},
	    "newest":{"type":"integer","minimum":1,"maximum":200,"description":"取最近几条，默认 50"}}}`),
	Invoke: func(ctx context.Context, raw json.RawMessage) (any, error) {
		var a struct {
			Device string
			Newest int
		}
		if err := json.Unmarshal(nonEmpty(raw), &a); err != nil {
			return nil, ots.Errf(ots.ErrInvalidArgument, "参数不是合法 JSON：%s", err)
		}
		n := a.Newest
		if n <= 0 {
			n = 50
		}
		ps := fmt.Sprintf(
			"Get-EventLog -LogName System -EntryType Error,Warning -Newest %d | "+
				"Select-Object @{n='time';e={$_.TimeGenerated.ToString('yyyy-MM-dd HH:mm:ss')}},EntryType,Source,@{n='msg';e={$_.Message.Substring(0,[Math]::Min(200,$_.Message.Length))}} | "+
				"ConvertTo-Json -Compress", n)
		rows, err := winExecJSON(ctx, a.Device, ps)
		if err != nil {
			return nil, err
		}
		return ots.Verdict{Code: "win-eventlog", Values: map[string]any{"device": a.Device, "count": len(rows), "events": rows},
			Note: fmt.Sprintf("最近 %d 条 Error/Warning（System 日志）。", len(rows))}, nil
	},
}

var winProcessKillTool = ots.Tool{
	Name:  "remote.win.process.kill",
	Class: ots.ClassMutate,
	Summary: "结束一台 Windows 上的进程（SSH + Stop-Process -Force）。\n" +
		"★ 这是改系统：批准闸门里写明 PID 与进程名，人在界面上点了才执行。" +
		"先 remote.win.processes 看清单，别凭记忆杀。",
	Schema: json.RawMessage(`{"type":"object","additionalProperties":false,"required":["device","pid"],
	  "properties":{"device":{"type":"string"},"pid":{"type":"integer","minimum":1,"maximum":4194304}}}`),
	Describe: func(raw json.RawMessage) string {
		var a struct {
			Device string
			Pid    int
		}
		_ = json.Unmarshal(nonEmpty(raw), &a)
		return fmt.Sprintf("结束设备 %s 上的进程 PID=%d（Stop-Process -Force，不可逆）。", a.Device, a.Pid)
	},
	Invoke: func(ctx context.Context, raw json.RawMessage) (any, error) {
		var a struct {
			Device string
			Pid    int
		}
		if err := json.Unmarshal(nonEmpty(raw), &a); err != nil {
			return nil, ots.Errf(ots.ErrInvalidArgument, "参数不是合法 JSON：%s", err)
		}
		d, c, _, err := dial(ctx, a.Device)
		if err != nil {
			return nil, err
		}
		defer c.Close()
		if d.OS != "windows" {
			return nil, ots.Errf(ots.ErrNotSupported, "这一档只对 Windows：这台是 %s", d.OS)
		}
		cmd := fmt.Sprintf("powershell -NoProfile -Command \"Stop-Process -Id %d -Force\"", a.Pid)
		out, err := remote.Exec(ctx, c, d, cmd, 20*time.Second)
		if err != nil {
			mgr.Audit(ots.CallerFrom(ctx), "win.process.kill", d.ID, fmt.Sprintf("pid=%d", a.Pid), "failed: "+err.Error())
			return nil, ots.Errf(ots.ErrUnreachable, "%s", err)
		}
		if out.ExitCode != 0 {
			mgr.Audit(ots.CallerFrom(ctx), "win.process.kill", d.ID, fmt.Sprintf("pid=%d", a.Pid), fmt.Sprintf("failed exit=%d", out.ExitCode))
			return nil, ots.Errf(ots.ErrNotSupported, "杀不掉（exit=%d）：%.200s", out.ExitCode, out.Stderr)
		}
		mgr.Audit(ots.CallerFrom(ctx), "win.process.kill", d.ID, fmt.Sprintf("pid=%d", a.Pid), "ok")
		return ots.Verdict{Code: "win-process-killed",
			Note: fmt.Sprintf("已结束 %s 的 PID=%d。去 remote.win.processes 确认它真的不在了。", d.ID, a.Pid)}, nil
	},
}
