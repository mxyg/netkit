package scenario

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"net.yuhox.com/netkit/internal/ots"
)

// fakeInvoker 按工具名回罐头判定。每一步的输出形状照真工具的 Verdict 写。
type fakeInvoker struct {
	mu      sync.Mutex
	calls   []string
	answers map[string]ots.Verdict
	errs    map[string]error
	block   chan struct{} // 非空时调用挂住，给并发测试用
}

func (f *fakeInvoker) invoke(ctx context.Context, tool string, args json.RawMessage) (any, error) {
	f.mu.Lock()
	f.calls = append(f.calls, tool)
	blk := f.block
	f.mu.Unlock()
	if blk != nil {
		<-blk
	}
	if err, ok := f.errs[tool]; ok {
		return nil, err
	}
	v, ok := f.answers[tool]
	if !ok {
		return ots.Verdict{Code: "unknown", Values: map[string]any{}}, nil
	}
	return v, nil
}

func (f *fakeInvoker) called() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string{}, f.calls...)
}

func scene() *Scene {
	return &Scene{
		ID: "demo",
		Steps: []StepDef{
			{ID: "first", Tool: "net.first"},
			{ID: "second", Tool: "net.second", Args: func(s *Snapshot) (json.RawMessage, error) {
				// 显式数据传递：上一步的产出字段 → 这一步的参数。
				addr := ""
				if v := s.Values("first"); v != nil {
					if a, ok := v["addr"].(string); ok {
						addr = a
					}
				}
				return json.Marshal(map[string]any{"target": addr})
			}},
			{ID: "optional", Tool: "net.optional", When: func(s *Snapshot) (bool, string) {
				if s.Verdict("first") == "first-bad" {
					return false, "first-bad-no-point"
				}
				return true, ""
			}},
			{ID: "final", Tool: "net.final"},
		},
		Aggregate: func(s *Snapshot) (string, map[string]any) {
			switch s.Verdict("first") {
			case "first-bad":
				return "demo-broken", map[string]any{"skipCode": s.SkipCode("optional")}
			case "first-ok":
				return "demo-good", map[string]any{
					"target": strOf(s.Values("second")["echo"]),
				}
			}
			return "demo-inconclusive", nil
		},
	}
}

func strOf(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func TestOpen列出步骤一步没跑(t *testing.T) {
	m := NewManager(nil, scene())
	s, err := m.Open("demo", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Steps) != 4 {
		t.Fatalf("步骤数 %d != 4", len(s.Steps))
	}
	for _, st := range s.Steps {
		if st.Status != StepPending {
			t.Errorf("第 %d 步初始状态 %s，应为 pending", st.Index+1, st.Status)
		}
	}
	if _, err := m.Open("nope", nil); !errors.Is(err, ErrUnknownScene) {
		t.Errorf("不存在的场景应报 ErrUnknownScene，报了 %v", err)
	}
}

func Test逐步跑且上一步产出喂下一步(t *testing.T) {
	fi := &fakeInvoker{answers: map[string]ots.Verdict{
		"net.first":  {Code: "first-ok", Values: map[string]any{"addr": "10.0.0.9"}},
		"net.second": {Code: "second-ok", Values: map[string]any{"echo": "10.0.0.9"}},
		"net.final":  {Code: "final-ok"},
	}}
	m := NewManager(fi.invoke, scene())
	s, _ := m.Open("demo", nil)
	id := s.ID

	for i := 0; i < 4; i++ {
		st, err := m.RunStep(context.Background(), id)
		if err != nil {
			t.Fatalf("第 %d 步跑不了：%v", i+1, err)
		}
		if st.Status != StepDone {
			t.Fatalf("第 %d 步状态 %s，应为 done", i+1, st.Status)
		}
		if !ots.ValidVerdictCode(stepVerdictCodeForTest(st)) {
			t.Errorf("第 %d 步判定码 %q 不合形状", i+1, st.Verdict)
		}
	}
	if _, err := m.RunStep(context.Background(), id); !errors.Is(err, ErrNoPending) {
		t.Errorf("跑完再跑应报 ErrNoPending，报了 %v", err)
	}
	calls := fi.called()
	if len(calls) != 4 || calls[0] != "net.first" || calls[3] != "net.final" {
		t.Errorf("工具调用顺序不对：%v", calls)
	}
}

func stepVerdictCodeForTest(st StepState) string { return st.Verdict }

func Test第二步参数确实来自第一步产出(t *testing.T) {
	fi := &fakeInvoker{answers: map[string]ots.Verdict{
		"net.first": {Code: "first-ok", Values: map[string]any{"addr": "10.0.0.9"}},
		"net.final": {Code: "final-ok"},
	}}
	seen := map[string]string{}
	wrap := func(ctx context.Context, tool string, args json.RawMessage) (any, error) {
		seen[tool] = string(args)
		return fi.invoke(ctx, tool, args)
	}
	sc := scene()
	m := NewManager(wrap, sc)
	s, _ := m.Open("demo", nil)
	for i := 0; i < 4; i++ {
		if _, err := m.RunStep(context.Background(), s.ID); err != nil {
			t.Fatal(err)
		}
	}
	want := `{"target":"10.0.0.9"}`
	if seen["net.second"] != want {
		t.Errorf("第二步参数 %s，应为 %s（数据要显式传递）", seen["net.second"], want)
	}
}

func TestWhen不满足就明说为什么没问(t *testing.T) {
	fi := &fakeInvoker{answers: map[string]ots.Verdict{
		"net.first": {Code: "first-bad"},
		"net.final": {Code: "final-ok"},
	}}
	m := NewManager(fi.invoke, scene())
	s, _ := m.Open("demo", nil)
	// 1 first, 2 second, 3 optional(应跳过), 4 final
	for i := 0; i < 4; i++ {
		st, err := m.RunStep(context.Background(), s.ID)
		if err != nil {
			t.Fatal(err)
		}
		if i == 2 && (st.Status != StepSkipped || st.SkipCode != "first-bad-no-point") {
			t.Errorf("第三步应 skipped/first-bad-no-point，实得 %s/%s", st.Status, st.SkipCode)
		}
	}
	calls := fi.called()
	for _, c := range calls {
		if c == "net.optional" {
			t.Error("跳过的步骤不该去调工具")
		}
	}
	p, _ := m.ProgressOf(s.ID)
	if p.Concluded == false || p.Verdict != "demo-broken" {
		t.Errorf("结论应 demo-broken，实得 %q（concluded=%v）", p.Verdict, p.Concluded)
	}
	if p.Values["skipCode"] != "first-bad-no-point" {
		t.Errorf("聚合应带上为什么没问：%v", p.Values)
	}
}

func Test还有没跑完的不聚半截结论(t *testing.T) {
	fi := &fakeInvoker{answers: map[string]ots.Verdict{
		"net.first": {Code: "first-ok"},
	}}
	m := NewManager(fi.invoke, scene())
	s, _ := m.Open("demo", nil)
	if _, err := m.RunStep(context.Background(), s.ID); err != nil {
		t.Fatal(err)
	}
	p, _ := m.ProgressOf(s.ID)
	if p.Concluded {
		t.Error("只跑了 1 步就出了聚合结论 —— 半截结论不许聚")
	}
}

func TestAbort中止后不许再跑(t *testing.T) {
	fi := &fakeInvoker{answers: map[string]ots.Verdict{
		"net.first": {Code: "first-ok"},
	}}
	m := NewManager(fi.invoke, scene())
	s, _ := m.Open("demo", nil)
	if _, err := m.RunStep(context.Background(), s.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Abort(s.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := m.RunStep(context.Background(), s.ID); !errors.Is(err, ErrSessionAborted) {
		t.Errorf("中止后应报 ErrSessionAborted，报了 %v", err)
	}
	v, err := m.Get(s.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, st := range v.Steps {
		if st.Status == StepPending || st.Status == StepProgress {
			t.Errorf("中止后还有步骤停在 %s —— 应标 aborted", st.Status)
		}
	}
}

func Test工具没答上话的步骤标failed(t *testing.T) {
	fi := &fakeInvoker{errs: map[string]error{"net.first": errors.New("起不来")}}
	m := NewManager(fi.invoke, scene())
	s, _ := m.Open("demo", nil)
	st, err := m.RunStep(context.Background(), s.ID)
	if err != nil {
		t.Fatalf("步骤失败不是调用失败：%v", err)
	}
	if st.Status != StepFailed || st.Error == "" {
		t.Errorf("应 failed 且带原因，实得 %s/%q", st.Status, st.Error)
	}
}

func Test同一会话不许并发跑两步(t *testing.T) {
	fi := &fakeInvoker{answers: map[string]ots.Verdict{"net.first": {Code: "first-ok"}}}
	fi.block = make(chan struct{})
	m := NewManager(fi.invoke, scene())
	s, _ := m.Open("demo", nil)

	done := make(chan struct{})
	go func() {
		_, _ = m.RunStep(context.Background(), s.ID)
		close(done)
	}()
	time.Sleep(20 * time.Millisecond)
	_, err := m.RunStep(context.Background(), s.ID)
	if !errors.Is(err, ErrStepBusy) {
		t.Errorf("上一步在跑时应报 ErrStepBusy，报了 %v", err)
	}
	close(fi.block)
	<-done
}

func TestSnapshot给出的值改不动会话里的账(t *testing.T) {
	var tampered bool
	sc := &Scene{
		ID: "tamper",
		Steps: []StepDef{
			{ID: "a", Tool: "net.a"},
			{ID: "b", Tool: "net.b", When: func(s *Snapshot) (bool, string) {
				v := s.Values("a")
				if v != nil {
					v["addr"] = "0.0.0.0"
					tampered = true
				}
				return true, ""
			}},
		},
	}
	fi := &fakeInvoker{answers: map[string]ots.Verdict{
		"net.a": {Code: "a-ok", Values: map[string]any{"addr": "10.0.0.9"}},
	}}
	m := NewManager(fi.invoke, sc)
	s, _ := m.Open("tamper", nil)
	_, _ = m.RunStep(context.Background(), s.ID)
	st, _ := m.RunStep(context.Background(), s.ID)
	_ = st
	v, _ := m.Get(s.ID)
	if v.Steps[0].Values["addr"] != "10.0.0.9" {
		t.Error("Snapshot 里的 values 被改动了会话里的账 —— 视图必须只读")
	}
	_ = tampered
}

func TestHint跟着步骤走(t *testing.T) {
	sc := &Scene{ID: "h", Steps: []StepDef{
		{ID: "a", Tool: "net.a", Hints: []string{"operate-target-app-during-capture"}},
	}}
	fi := &fakeInvoker{answers: map[string]ots.Verdict{"net.a": {Code: "a-ok"}}}
	m := NewManager(fi.invoke, sc)
	s, _ := m.Open("h", nil)
	st, _ := m.RunStep(context.Background(), s.ID)
	if len(st.Hints) != 1 || st.Hints[0] != "operate-target-app-during-capture" {
		t.Errorf("提示键没跟上步骤：%v", st.Hints)
	}
}
