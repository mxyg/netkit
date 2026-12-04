// Package scenario 剧本会话引擎。
//
// ★★ 1.0 把「排障链」做成产品骨架（docs/产品设计-1.0.md 2.1）：四大场景 =
//
//	**已有工具的编排层** —— 每一步调一个已经注册的工具，上一步的产出字段显式喂给
//	下一步的参数，每步产出判定码 + 依据数字。它自己不碰网络、不碰 exec：
//	真正调工具的那只手由调用方注入（见 Invoker），和 internal/playbook 的分工一样。
//
// 三条铁律（都由类型形状强制，不靠自觉）：
//
//  1. 步骤之间的数据只从 Snapshot 走：Args / When / Aggregate 拿到的唯一输入是
//     已发生步骤的只读视图。没有全局变量、没有「跑到一半再让 AI 想下一步」的口子。
//  2. 判定只给码 + 数字：每步的 verdict 码、跳过原因码、聚合结论码都是小写-数字-连字符，
//     可译的句子由界面按当前语言渲染。Note 类字段只给日志与命令行。
//  3. 到不了的工具不装懂：前置不满足的步骤标 skipped + 原因码，聚合认不出的给
//     诚实骨架码（依赖的工具未就绪/证据不足），不编数据。
//
// 会话制：open（拿到步骤清单）→ 逐步 step → status 查进度 → abort 中止 → report 出报告。
package scenario

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"
)

// Invoker 真正去调工具的那只手，由调用方注入。
//
// ★ 必须传**注册表**的 Invoke 而不是直呼工具函数：mutate 工具（如 net.capture.start）
// 的批准闸门（[OTS-7.1]）必须照走 —— 剧本不许变成绕过批准的后门。
type Invoker func(ctx context.Context, tool string, args json.RawMessage) (any, error)

// ── 步骤状态 ──

const (
	StepPending  = "pending" // 还没轮到
	StepDone     = "done"    // 工具答了话（判定码照工具给的算）
	StepFailed   = "failed"  // 工具没答上话（报错、参数拼不出来）
	StepSkipped  = "skipped" // 前置不满足，按 When 的意思不问，原因在 SkipCode
	StepAborted  = "aborted" // 会话被中止后没问到的
	StepProgress = "running" // 正在问（防止同一会话并发跑两步）
)

// StepDef 剧本里的一条：调哪个工具、什么时候跳过、参数从哪儿来。
type StepDef struct {
	// ID 步骤编号，会话内稳定、聚合函数按它取数。
	ID string
	// Tool 工具名（注册表里的名字）。
	Tool string
	// Hints 这一步要附带的行为提示键（如 operate-target-app-during-capture）。
	// ★ 只给键不给句子：现场行为知识（样本 B 第 4 条）由界面按语言渲染。
	Hints []string
	// When 这一步要不要跑。返回 (false, 原因码) 时该步标 skipped。
	// 原因码要能答出「为什么没问」，不许留空。
	When func(s *Snapshot) (run bool, skipCode string)
	// Args 用前面步骤的产出拼这一步的参数 —— 显式传递，这是唯一通道。
	// 为 nil 表示这一步不收参数。
	Args func(s *Snapshot) (json.RawMessage, error)
}

// Scene 一条场景剧本。
type Scene struct {
	// ID 场景编号（如 camera-no-picture）。
	ID string
	// Name 场景名（界面上按语言渲染键时另有一份词典；这里是清单用的短名）。
	Name string
	// Note 场景说明（给清单与报告头）。
	Note  string
	Steps []StepDef
	// Aggregate 全部步骤处理完后的结论聚合：只产出判定码 + 依据数字。
	// 为 nil 时会话没有聚合结论（report 照样能出，conclusion 缺席）。
	Aggregate func(s *Snapshot) (verdict string, values map[string]any)
}

// Snapshot 已发生步骤的只读视图。Args / When / Aggregate 的唯一输入。
type Snapshot struct {
	sceneID string
	params  map[string]any
	steps   []StepState // 已处理完的（不含 pending）
}

// SceneID 场景编号。
func (s *Snapshot) SceneID() string { return s.sceneID }

// Param 开会话时给的参数。没给就是零值。
func (s *Snapshot) Param(key string) (any, bool) {
	v, ok := s.params[key]
	return v, ok
}

// StringParam 开会话时给的字符串参数。没给或不是字符串就是空串。
func (s *Snapshot) StringParam(key string) string {
	v, ok := s.params[key].(string)
	if !ok {
		return ""
	}
	return v
}

// Verdict 某一步的判定码（没跑到 / 跳过了就是空串）。
func (s *Snapshot) Verdict(stepID string) string {
	if st := s.find(stepID); st != nil {
		return st.Verdict
	}
	return ""
}

// SkipCode 某一步为什么没问（skipped 才有）。
func (s *Snapshot) SkipCode(stepID string) string {
	if st := s.find(stepID); st != nil {
		return st.SkipCode
	}
	return ""
}

// Values 某一步判定依据的数字（深拷贝，改不动会话里的账）。
func (s *Snapshot) Values(stepID string) map[string]any {
	st := s.find(stepID)
	if st == nil || st.Values == nil {
		return nil
	}
	out, err := deepCopy(st.Values)
	if err != nil {
		return nil
	}
	return out
}

// Steps 已发生步骤的拷贝（时间线给报告用）。
func (s *Snapshot) Steps() []StepState {
	out := make([]StepState, len(s.steps))
	copy(out, s.steps)
	return out
}

func (s *Snapshot) find(stepID string) *StepState {
	for i := range s.steps {
		if s.steps[i].ID == stepID {
			return &s.steps[i]
		}
	}
	return nil
}

// StepState 一步的账。
type StepState struct {
	Index    int             `json:"index"`
	ID       string          `json:"id"`
	Tool     string          `json:"tool,omitempty"`
	Hints    []string        `json:"hints,omitempty"`
	Status   string          `json:"status"`
	SkipCode string          `json:"skipCode,omitempty"`
	Verdict  string          `json:"verdict,omitempty"`
	Values   map[string]any  `json:"values,omitempty"`
	Args     json.RawMessage `json:"args,omitempty"`
	// Result 工具的原始输出。★ 脱敏口径由各工具自己守 —— 引擎原样留档进报告，
	// 不做二次清洗也不做二次脱敏。
	Result    json.RawMessage `json:"result,omitempty"`
	Error     string          `json:"error,omitempty"`
	ElapsedMs int64           `json:"elapsedMs,omitempty"`
	StartedAt time.Time       `json:"startedAt,omitempty"`
	Finished  time.Time       `json:"finishedAt,omitempty"`
}

// Session 一次剧本会话。
type Session struct {
	mu        sync.Mutex
	ID        string         `json:"id"`
	SceneID   string         `json:"scene"`
	SceneName string         `json:"sceneName,omitempty"`
	Params    map[string]any `json:"params,omitempty"`
	Steps     []StepState    `json:"steps"`
	Aborted   bool           `json:"aborted,omitempty"`
	AbortedAt time.Time      `json:"abortedAt,omitempty"`
	CreatedAt time.Time      `json:"createdAt"`

	scene *Scene
}

// Progress 会话进度（status 用）。
type Progress struct {
	Done      int            `json:"done"`
	Failed    int            `json:"failed"`
	Skipped   int            `json:"skipped"`
	Pending   int            `json:"pending"`
	Total     int            `json:"total"`
	NextStep  string         `json:"nextStep,omitempty"` // 下一个待跑步骤的编号
	Finished  bool           `json:"finished"`           // 没有待跑的了
	Concluded bool           `json:"concluded"`          // 聚合结论出了没有
	Verdict   string         `json:"verdict,omitempty"`
	Values    map[string]any `json:"values,omitempty"`
}

// SessionView 会话此刻的快照（无锁的只读值，JSON 序列化安全）。
type SessionView struct {
	ID        string         `json:"id"`
	SceneID   string         `json:"scene"`
	SceneName string         `json:"sceneName,omitempty"`
	Params    map[string]any `json:"params,omitempty"`
	Steps     []StepState    `json:"steps"`
	Aborted   bool           `json:"aborted,omitempty"`
	AbortedAt time.Time      `json:"abortedAt,omitempty"`
	CreatedAt time.Time      `json:"createdAt"`
}

// View 取一份此刻的会话快照。
func (s *Session) View() SessionView {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.viewLocked()
}

// viewLocked 锁内造 SessionView —— 已持锁的调用方（Abort 等）用它，不能再碰 View()。
func (s *Session) viewLocked() SessionView {
	out := SessionView{
		ID:        s.ID,
		SceneID:   s.SceneID,
		SceneName: s.SceneName,
		Params:    deepCopyMap(s.Params),
		Aborted:   s.Aborted,
		AbortedAt: s.AbortedAt,
		CreatedAt: s.CreatedAt,
	}
	out.Steps = make([]StepState, len(s.Steps))
	copy(out.Steps, s.Steps)
	return out
}

// progress 算进度。
func (s *Session) progress() Progress {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := Progress{Total: len(s.Steps)}
	for i := range s.Steps {
		switch s.Steps[i].Status {
		case StepDone:
			p.Done++
		case StepFailed:
			p.Failed++
		case StepSkipped:
			p.Skipped++
		case StepPending, StepProgress:
			p.Pending++
			if p.NextStep == "" {
				p.NextStep = s.Steps[i].ID
			}
		}
	}
	p.Finished = p.Pending == 0
	if p.Finished {
		if v, vals, ok := s.concludeLocked(); ok {
			p.Concluded = true
			p.Verdict, p.Values = v, vals
		}
	}
	return p
}

// concludeLocked 聚合结论。锁内调用：pending 为零才聚。
func (s *Session) concludeLocked() (string, map[string]any, bool) {
	if s.scene == nil || s.scene.Aggregate == nil {
		return "", nil, false
	}
	for i := range s.Steps {
		switch s.Steps[i].Status {
		case StepPending, StepProgress:
			return "", nil, false // 还有没跑完的：不聚半截结论
		}
	}
	v, vals := s.scene.Aggregate(s.snapshotLocked())
	return v, vals, v != ""
}

// Conclusion 聚合结论（没有或没跑完就 ok=false）。
func (s *Session) Conclusion() (string, map[string]any, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.concludeLocked()
}

// snapshotLocked 锁内造视图。
func (s *Session) snapshotLocked() *Snapshot {
	done := make([]StepState, 0, len(s.Steps))
	for i := range s.Steps {
		if s.Steps[i].Status == StepPending || s.Steps[i].Status == StepProgress {
			continue
		}
		done = append(done, s.Steps[i])
	}
	return &Snapshot{sceneID: s.SceneID, params: s.Params, steps: done}
}

// ── Manager ──

var (
	// ErrUnknownScene 场景编号不存在。
	ErrUnknownScene = errors.New("没有这个场景")
	// ErrUnknownSession 会话编号不存在。
	ErrUnknownSession = errors.New("没有这个会话")
	// ErrSessionAborted 会话已中止。
	ErrSessionAborted = errors.New("会话已中止")
	// ErrNoPending 没有待跑的步骤了。
	ErrNoPending = errors.New("没有待跑的步骤了")
	// ErrStepBusy 这一会话上一步还在跑。
	ErrStepBusy = errors.New("上一步还在跑")
)

// Manager 会话管理器。★ 一次只许一个实例持有全部会话 ——
// 界面上那个「进度」必须只对应一份账（和抓包一路一个的理由相同）。
type Manager struct {
	mu       sync.Mutex
	inv      Invoker
	scenes   map[string]*Scene
	sessions map[string]*Session
	seq      int64
	now      func() time.Time
}

// NewManager 建管理器。scenes 是场景目录，inv 是调工具的手。
func NewManager(inv Invoker, scenes ...*Scene) *Manager {
	m := &Manager{inv: inv, scenes: map[string]*Scene{}, sessions: map[string]*Session{}, now: time.Now}
	for _, sc := range scenes {
		if sc != nil && sc.ID != "" {
			m.scenes[sc.ID] = sc
		}
	}
	return m
}

// SceneInfo 场景清单条目（open 之前给人看的步骤预告）。
type SceneInfo struct {
	ID    string        `json:"id"`
	Name  string        `json:"name"`
	Note  string        `json:"note,omitempty"`
	Steps []StepPreview `json:"steps"`
}

// StepPreview 一步的预告：调哪个工具、附带什么提示。不预告参数（参数要看前面步骤的产出）。
type StepPreview struct {
	ID    string   `json:"id"`
	Tool  string   `json:"tool,omitempty"`
	Hints []string `json:"hints,omitempty"`
}

// Scenes 场景清单，按编号排。
func (m *Manager) Scenes() []SceneInfo {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]SceneInfo, 0, len(m.scenes))
	for _, sc := range m.scenes {
		steps := make([]StepPreview, 0, len(sc.Steps))
		for _, st := range sc.Steps {
			steps = append(steps, StepPreview{ID: st.ID, Tool: st.Tool, Hints: st.Hints})
		}
		out = append(out, SceneInfo{ID: sc.ID, Name: sc.Name, Note: sc.Note, Steps: steps})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Open 开一个会话：把步骤清单摊出来，一步都没跑。
func (m *Manager) Open(sceneID string, params map[string]any) (*Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	sc, ok := m.scenes[sceneID]
	if !ok {
		return nil, fmt.Errorf("%w：%s", ErrUnknownScene, sceneID)
	}
	m.seq++
	s := &Session{
		ID:        fmt.Sprintf("sc-%d-%d", m.now().Unix(), m.seq),
		SceneID:   sc.ID,
		SceneName: sc.Name,
		Params:    params,
		CreatedAt: m.now(),
		scene:     sc,
	}
	for i, st := range sc.Steps {
		s.Steps = append(s.Steps, StepState{Index: i, ID: st.ID, Tool: st.Tool, Hints: st.Hints, Status: StepPending})
	}
	m.sessions[s.ID] = s
	return s, nil
}

// Get 会话此刻的快照。
func (m *Manager) Get(id string) (SessionView, error) {
	s, ok := m.find(id)
	if !ok {
		return SessionView{}, fmt.Errorf("%w：%s", ErrUnknownSession, id)
	}
	return s.View(), nil
}

// ProgressOf 会话进度。
func (m *Manager) ProgressOf(id string) (Progress, error) {
	s, ok := m.find(id)
	if !ok {
		return Progress{}, fmt.Errorf("%w：%s", ErrUnknownSession, id)
	}
	return s.progress(), nil
}

// ConclusionOf 会话的聚合结论。
func (m *Manager) ConclusionOf(id string) (string, map[string]any, error) {
	s, ok := m.find(id)
	if !ok {
		return "", nil, fmt.Errorf("%w：%s", ErrUnknownSession, id)
	}
	v, vals, ok := s.Conclusion()
	return v, vals, nil
}

// Abort 中止一个会话：此后不许再跑步骤；没问到的标 aborted。
// ★ 它不停正在跑的工具调用（步骤是同步的，调用返回时那一步已经收账了）。
func (m *Manager) Abort(id string) (SessionView, error) {
	s, ok := m.find(id)
	if !ok {
		return SessionView{}, fmt.Errorf("%w：%s", ErrUnknownSession, id)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.Aborted {
		return s.viewLocked(), nil
	}
	s.Aborted = true
	s.AbortedAt = m.now()
	for i := range s.Steps {
		if s.Steps[i].Status == StepPending || s.Steps[i].Status == StepProgress {
			s.Steps[i].Status = StepAborted
			s.Steps[i].Finished = m.now()
		}
	}
	return s.viewLocked(), nil
}

// RunStep 跑下一个待跑的步骤，返回那一步的账。
//
// ★ 一次只跑一步：界面上「下一步」的进度条才有意义，出错的步骤也才有一条
//
//	清楚的账（哪一步、拿什么参数、问出什么码）。
func (m *Manager) RunStep(ctx context.Context, id string) (StepState, error) {
	s, ok := m.find(id)
	if !ok {
		return StepState{}, fmt.Errorf("%w：%s", ErrUnknownSession, id)
	}

	s.mu.Lock()
	if s.Aborted {
		s.mu.Unlock()
		return StepState{}, ErrSessionAborted
	}
	// ★ 一次只跑一步：还有一步在跑（含工具调用还没返回），整场会话都得等它，
	//   绝不能绕过去跑下一步 —— 否则「上一步产出喂下一步」的数据通道就串行了。
	for i := range s.Steps {
		if s.Steps[i].Status == StepProgress {
			s.mu.Unlock()
			return StepState{}, ErrStepBusy
		}
	}
	idx := -1
	for i := range s.Steps {
		if s.Steps[i].Status == StepPending {
			idx = i
			break
		}
	}
	if idx < 0 {
		s.mu.Unlock()
		return StepState{}, ErrNoPending
	}
	def := s.scene.Steps[idx]
	snap := s.snapshotLocked() // 锁内取视图：When/Args 只看得见已发生的步骤
	st := &s.Steps[idx]
	st.Status = StepProgress
	st.StartedAt = m.now()
	st.Hints = def.Hints
	s.mu.Unlock()

	// When：前置不满足就明说为什么没问。
	if def.When != nil {
		run, skip := def.When(snap)
		if !run {
			s.mu.Lock()
			st.Status = StepSkipped
			st.SkipCode = skip
			st.Finished = m.now()
			s.mu.Unlock()
			return s.Steps[idx], nil
		}
	}

	// Args：上一步产出 → 这一步参数，唯一的数据通道。
	var args json.RawMessage = json.RawMessage(`{}`)
	if def.Args != nil {
		b, err := def.Args(snap)
		if err != nil {
			s.mu.Lock()
			st.Status = StepFailed
			st.Error = err.Error()
			st.Finished = m.now()
			s.mu.Unlock()
			return s.Steps[idx], nil
		}
		args = b
	}

	began := m.now()
	out, err := m.inv(ctx, def.Tool, args)
	elapsed := m.now().Sub(began).Milliseconds()

	s.mu.Lock()
	defer s.mu.Unlock()
	st.Args = args
	st.ElapsedMs = elapsed
	if err != nil {
		// 会话被并行中止时也要收账：这一步标 aborted 而不是 failed —— 它不是「问砸了」，是「没让问完」。
		if s.Aborted {
			st.Status = StepAborted
		} else {
			st.Status = StepFailed
		}
		st.Error = err.Error()
		st.Finished = m.now()
		return *st, nil
	}
	st.Status = StepDone
	st.Finished = m.now()
	if b, merr := json.Marshal(out); merr == nil {
		st.Result = b
		var v struct {
			Verdict string         `json:"verdict"`
			Values  map[string]any `json:"values"`
		}
		if json.Unmarshal(b, &v) == nil {
			st.Verdict = v.Verdict
			st.Values = v.Values
		}
	}
	return *st, nil
}

func (m *Manager) find(id string) (*Session, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessions[id]
	return s, ok
}

// deepCopy 深拷一份，保证 Snapshot 给出去的东西改不动会话里的账。
func deepCopy(v any) (map[string]any, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var out map[string]any
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func deepCopyMap(v map[string]any) map[string]any {
	if v == nil {
		return nil
	}
	out, err := deepCopy(v)
	if err != nil {
		return nil
	}
	return out
}
