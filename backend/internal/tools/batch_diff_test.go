package tools

import "testing"

// ── 批量对比测试 ──

func TestBatchDiff全部一致(t *testing.T) {
	rs := []batchResult{
		{Device: "A", OK: true, Code: "exec-ok", ExitCode: 0, Stdout: "v1.2.3\nok\n"},
		{Device: "B", OK: true, Code: "exec-ok", ExitCode: 0, Stdout: "v1.2.3\nok\n"},
	}
	d := batchDiff(rs)
	if d["code"] != "task-diff-clean" {
		t.Fatalf("全部一致应 task-diff-clean，实得 %v", d["code"])
	}
	gs := d["groups"].([]batchDiffGroup)
	if len(gs) != 1 || len(gs[0].Devices) != 2 {
		t.Fatalf("应并成一组两台，实得 %+v", gs)
	}
}

func TestBatchDiff有差异(t *testing.T) {
	rs := []batchResult{
		{Device: "A", OK: true, Code: "exec-ok", ExitCode: 0, Stdout: "v1.2.3\n"},
		{Device: "B", OK: true, Code: "exec-ok", ExitCode: 0, Stdout: "v1.2.4\n"},
		{Device: "C", OK: true, Code: "exec-ok", ExitCode: 0, Stdout: "v1.2.3\n"},
	}
	d := batchDiff(rs)
	if d["code"] != "task-diff-mixed" {
		t.Fatalf("有差异应 task-diff-mixed，实得 %v", d["code"])
	}
	gs := d["groups"].([]batchDiffGroup)
	if len(gs) != 2 {
		t.Fatalf("应两组，实得 %d", len(gs))
	}
}

func TestBatchDiff失败机器不进对比(t *testing.T) {
	rs := []batchResult{
		{Device: "A", OK: true, Code: "exec-ok", ExitCode: 0, Stdout: "same\n"},
		{Device: "B", OK: true, Code: "exec-ok", ExitCode: 0, Stdout: "same\n"},
		{Device: "C", OK: false, Code: "connect-failed", Err: "refused"},
	}
	d := batchDiff(rs)
	if d["code"] != "task-diff-clean" {
		t.Fatalf("连不上的机器不进对比：%v", d["code"])
	}
}

func TestBatchDiff退出码不同算差异(t *testing.T) {
	rs := []batchResult{
		{Device: "A", OK: true, Code: "exec-ok", ExitCode: 0, Stdout: "same\n"},
		{Device: "B", OK: true, Code: "exec-nonzero", ExitCode: 2, Stdout: "same\n"},
	}
	if batchDiff(rs)["code"] != "task-diff-mixed" {
		t.Fatal("输出一样但退出码不同也是差异")
	}
}
