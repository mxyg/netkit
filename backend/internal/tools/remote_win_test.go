package tools

// ── Windows viewer 与只读网页查看器的回归钉子 ──
//
// ★ winJSONList 钉的是 PowerShell ConvertTo-Json 的单元素坑（回对象不回数组）；
//   webviewer 钉的是安全边界：页面上不许有任何可提交的动作。

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestWinJSONList单个对象归一成数组(t *testing.T) {
	// PowerShell 对单元素回对象，多元素回数组 —— 调用方不该分叉
	got := winJSONList(`{"Name":"explorer","Id":123,"MB":88}`)
	if len(got) != 1 || got[0]["Name"] != "explorer" {
		t.Fatalf("单对象应归一成一条，实得 %+v", got)
	}
	got = winJSONList(`[{"Name":"a"},{"Name":"b"}]`)
	if len(got) != 2 {
		t.Fatalf("数组原样收，实得 %d 条", len(got))
	}
	if winJSONList("") != nil {
		t.Fatal("空输出回 nil")
	}
	if winJSONList("这不是 JSON —— 读不出来时的报错原文") != nil {
		t.Fatal("不是 JSON 的原样输出不硬解，回 nil 让上层如实报")
	}
}

func TestWebViewer只读没有可提交的动作(t *testing.T) {
	h := WebViewerHandler()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))
	body := rec.Body.String()
	for _, bad := range []string{"<form", "type=\"submit\"", "onclick", "<script", "fetch("} {
		if strings.Contains(body, bad) {
			t.Errorf("只读页不该出现 %s", bad)
		}
	}
	if !strings.Contains(body, "只读视图") {
		t.Error("页脚要写明只读口径")
	}
	if !strings.Contains(body, "只读查看") {
		t.Error("页标题要能认出来")
	}
}
