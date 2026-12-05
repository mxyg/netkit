package tools

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"net.yuhox.com/netkit/internal/ots"
	"net.yuhox.com/netkit/internal/remote"
)

// ── 跳板机（jumpVia）参数校验与落盘格式 ──
//
// ★ 跳板的真连接要用假 SSH 服务器成本高 —— 这里钉住的是登记簿这一层：
//
//	参数校验、devices.json 里的落盘格式、链式跳板的拒绝判定。
//	（真连接那一路走的是 dialViaJump：先连跳板建通道再拨目标，学的是
//	x/crypto/ssh 的标准做法；SSH 握手本身不做真机测试。）

func TestAddDevice跳板参数校验(t *testing.T) {
	openMgr(t)
	add := func(host, jumpVia string) error {
		raw, _ := json.Marshal(map[string]any{
			"host": host, "user": "ops", "password": "x", "jumpVia": jumpVia})
		_, err := remoteDeviceAddTool.Invoke(context.Background(), raw)
		return err
	}
	// 跳板机得先登记
	if err := add("10.0.0.9", "10.0.0.1"); err == nil || !strings.Contains(err.Error(), "还没登记过") {
		t.Errorf("跳板机没登记过却放行了：%v", err)
	}
	// 自己套自己
	if err := add("10.0.0.9", ""); err != nil {
		t.Fatal(err)
	}
	if err := add("10.0.0.9", "10.0.0.9"); err == nil || !strings.Contains(err.Error(), "不能是自己") {
		t.Errorf("跳板机是自己却放行了（host 形式）：%v", err)
	}
	if err := add("10.0.0.9", "ops@10.0.0.9"); err == nil || !strings.Contains(err.Error(), "不能是自己") {
		t.Errorf("跳板机是自己却放行了（ID 形式）：%v", err)
	}
}

func TestAddDevice跳板落盘格式(t *testing.T) {
	_, dir := openMgr(t)
	// 先登记跳板机（不带 jumpVia）
	raw, _ := json.Marshal(map[string]any{"host": "10.0.0.1", "user": "gate", "password": "x"})
	if _, err := remoteDeviceAddTool.Invoke(context.Background(), raw); err != nil {
		t.Fatal(err)
	}
	// 再登记目标，jumpVia 指向跳板
	raw, _ = json.Marshal(map[string]any{"host": "10.0.0.9", "user": "ops", "password": "x", "jumpVia": "gate@10.0.0.1"})
	out, err := remoteDeviceAddTool.Invoke(context.Background(), raw)
	if err != nil {
		t.Fatalf("带 jumpVia 登记失败：%v", err)
	}
	v := out.(ots.Verdict)
	if d, ok := v.Values["id"].(string); !ok || d != "ops@10.0.0.9" {
		t.Errorf("返回里没有设备 ID：%v", v.Values)
	}
	// 落盘格式：devices.json 里有 jumpVia 字段
	b, err := os.ReadFile(filepath.Join(dir, "devices.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"jumpVia": "gate@10.0.0.1"`) {
		t.Errorf("devices.json 里没有 jumpVia 落盘：%s", b)
	}
	// device.list 的公开版本里也看得到（但不含任何凭据）
	ds := mgr.Devices()
	var found map[string]any
	for _, d := range ds {
		if d["id"] == "ops@10.0.0.9" {
			found = d
		}
	}
	if found == nil || found["jumpVia"] != "gate@10.0.0.1" {
		t.Errorf("公开清单里没有 jumpVia：%v", found)
	}
}

func TestAddDevice跳板不许套跳板(t *testing.T) {
	openMgr(t)
	add := func(host, jumpVia string) error {
		raw, _ := json.Marshal(map[string]any{
			"host": host, "user": "ops", "password": "x", "jumpVia": jumpVia})
		_, err := remoteDeviceAddTool.Invoke(context.Background(), raw)
		return err
	}
	if err := add("10.0.0.1", ""); err != nil {
		t.Fatal(err)
	}
	if err := add("10.0.0.2", "ops@10.0.0.1"); err != nil {
		t.Fatal(err)
	}
	// 第三台想经「已经要走跳板的那台」再跳 —— 当场拦
	if err := add("10.0.0.3", "ops@10.0.0.2"); err == nil || !strings.Contains(err.Error(), "套跳板") {
		t.Errorf("链式跳板在登记时放行了：%v", err)
	}
}

// ★ 登记时拦了一道还不够：登记完了跳板才被改成要走跳板的，
// Dial 这里是最后一道 —— 链式跳板在动手前就被拒，不出网。
func TestDial链式跳板在出网前被拒(t *testing.T) {
	m, _ := openMgr(t)
	// 全部先按合法姿势登记（登记校验拦不住这个顺序）
	for _, d := range []remote.Device{
		{Host: "10.0.0.1", User: "gate", Password: "x"},
		{Host: "10.0.0.1", User: "ops", Password: "x"},
		{Host: "10.0.0.2", User: "ops", Password: "x"},
		{Host: "10.0.0.3", User: "ops", Password: "x", JumpVia: "ops@10.0.0.2"},
	} {
		if _, err := m.AddDevice(d); err != nil {
			t.Fatal(err)
		}
	}
	// 事后把 10.0.0.2 改成也要走跳板（ops@10.0.0.1 已登记，登记校验放行这次改动）——
	// 模拟「设备档案被人改了」：Dial 这里是最后一道，链式跳板不出网
	if _, err := m.AddDevice(remote.Device{Host: "10.0.0.2", User: "ops", Password: "x", JumpVia: "ops@10.0.0.1"}); err != nil {
		t.Fatal(err)
	}
	outer := &remote.Device{Host: "10.0.0.3", User: "ops", Password: "x", JumpVia: "ops@10.0.0.2"}
	_, err := m.Dial(t.Context(), outer)
	if err == nil || !strings.Contains(err.Error(), "套跳板") {
		t.Errorf("链式跳板在 Dial 时放行了：%v", err)
	}
	// 跳板机被删掉后，指向它的目标连不出去且说清原因
	inner := &remote.Device{Host: "10.0.0.9", User: "ops", Password: "x", JumpVia: "gate@10.0.0.1"}
	if _, err := m.AddDevice(*inner); err != nil {
		t.Fatal(err)
	}
	if err := m.RemoveDevice("gate@10.0.0.1"); err != nil {
		t.Fatal(err)
	}
	_, err = m.Dial(t.Context(), inner)
	if err == nil || !strings.Contains(err.Error(), "跳板") {
		t.Errorf("跳板没了还说不出原因：%v", err)
	}
}
