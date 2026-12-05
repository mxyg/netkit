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

// openMgr 开一个管理器并装上，把数据目录也交出来（要翻落盘文件用）。
func openMgr(t *testing.T) (*remote.Manager, string) {
	t.Helper()
	dir := t.TempDir()
	m, err := remote.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	SetRemote(m)
	t.Cleanup(func() { SetRemote(nil) })
	return m, dir
}

func TestVault四件套的声明(t *testing.T) {
	r := ots.NewRegistry(true)
	RegisterRemote(r)
	for _, name := range []string{"remote.vault.setup", "remote.vault.status",
		"remote.vault.lock", "remote.vault.unlock"} {
		got, ok := r.Lookup(name)
		if !ok {
			t.Fatalf("%s 没注册进注册表", name)
		}
		if !json.Valid(got.Schema) {
			t.Errorf("%s 的 schema 不是合法 JSON", name)
		}
	}
	for _, name := range []string{"remote.vault.setup", "remote.vault.lock", "remote.vault.unlock"} {
		tool, _ := r.Lookup(name)
		if tool.Class != ots.ClassMutate {
			t.Errorf("%s 是 %q —— 建库/锁定/解锁都该关在 mutate 总闸后面", name, tool.Class)
		}
		if tool.Describe == nil {
			t.Errorf("%s 是 mutate 却没有 Describe", name)
		}
	}
	if tool, _ := r.Lookup("remote.vault.status"); tool.Class != ots.ClassRead {
		t.Errorf("status 是 %q，该是只读", tool.Class)
	}
}

// ★ 批准框会被人看到、也可能被记下来 —— 主密码绝不能出现在它嘴里。
func TestVault批准框里没有主密码(t *testing.T) {
	openMgr(t)
	raw, _ := json.Marshal(map[string]any{"masterPassword": "SECRETPW123"})
	for _, tool := range []*ots.Tool{&remoteVaultSetupTool, &remoteVaultUnlockTool} {
		if s := tool.Describe(raw); strings.Contains(s, "SECRETPW123") {
			t.Errorf("%s 的批准框把主密码念出来了：%s", tool.Name, s)
		}
	}
}

func TestVaultSetup就地加密迁移(t *testing.T) {
	m, dir := openMgr(t)
	if _, err := m.AddDevice(remote.Device{Host: "10.0.0.9", User: "ops", Password: "hunter2"}); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(map[string]any{"masterPassword": "master-pass-9"})
	out, err := remoteVaultSetupTool.Invoke(context.Background(), raw)
	if err != nil {
		t.Fatalf("setup 失败：%v", err)
	}
	v := out.(ots.Verdict)
	if v.Code != "vault-setup-done" {
		t.Errorf("判定码是 %q，该是 vault-setup-done", v.Code)
	}
	// 落盘文件里没有明文
	b, err := os.ReadFile(filepath.Join(dir, "devices.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "hunter2") {
		t.Errorf("明文口令还躺在登记文件里")
	}
	if !strings.Contains(string(b), "enc:v1:") {
		t.Errorf("登记文件里没有密文标记")
	}
	// 结果与审计里都没有主密码
	blob, _ := json.Marshal(v)
	if strings.Contains(string(blob), "master-pass-9") {
		t.Errorf("主密码进了返回结果：%s", blob)
	}
	audit := fmtAudit()
	if strings.Contains(audit, "master-pass-9") {
		t.Errorf("主密码进了审计：%s", audit)
	}
	if !strings.Contains(audit, "vault.setup") {
		t.Errorf("建库这件事没进审计：%s", audit)
	}
}

func fmtAudit() string {
	var b strings.Builder
	for _, e := range mgr.AuditTail(100) {
		b.WriteString(e.Action + "|" + e.Detail + "|" + e.Result + "\n")
	}
	return b.String()
}

func TestVaultStatus与锁定解锁的判定码(t *testing.T) {
	m, _ := openMgr(t)
	if _, err := m.AddDevice(remote.Device{Host: "10.0.0.9", User: "ops", Password: "hunter2"}); err != nil {
		t.Fatal(err)
	}
	// 没建库时的 status
	out, err := remoteVaultStatusTool.Invoke(context.Background(), json.RawMessage(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	st := out.(map[string]any)
	if st["enabled"] != false {
		t.Errorf("没建库 status 却说启用着：%v", st)
	}
	// 没建库时 lock 给判定不报错
	out, err = remoteVaultLockTool.Invoke(context.Background(), json.RawMessage(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	if v := out.(ots.Verdict); v.Code != "vault-not-setup" {
		t.Errorf("没建库就 lock 的判定是 %q，该是 vault-not-setup", v.Code)
	}

	setupRaw, _ := json.Marshal(map[string]any{"masterPassword": "master-pass-9"})
	if _, err := remoteVaultSetupTool.Invoke(context.Background(), setupRaw); err != nil {
		t.Fatal(err)
	}
	// 再设一次被拒
	if _, err := remoteVaultSetupTool.Invoke(context.Background(), setupRaw); err == nil {
		t.Errorf("重复 setup 放行了")
	}
	// status：启用、解锁、1 台已加密
	out, _ = remoteVaultStatusTool.Invoke(context.Background(), json.RawMessage(`{}`))
	st = out.(map[string]any)
	if st["enabled"] != true || st["locked"] != false || st["encryptedDevices"] != 1 {
		t.Errorf("status 账对不上：%v", st)
	}
	// lock
	out, err = remoteVaultLockTool.Invoke(context.Background(), json.RawMessage(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	if v := out.(ots.Verdict); v.Code != "vault-locked" {
		t.Errorf("lock 的判定是 %q", v.Code)
	}
	out, _ = remoteVaultStatusTool.Invoke(context.Background(), json.RawMessage(`{}`))
	if out.(map[string]any)["locked"] != true {
		t.Errorf("lock 之后 status 还说没锁")
	}
	// 错密码被拒
	wrongRaw, _ := json.Marshal(map[string]any{"masterPassword": "wrong-pass-1"})
	if _, err := remoteVaultUnlockTool.Invoke(context.Background(), wrongRaw); err == nil {
		t.Errorf("错密码解锁放行了")
	}
	// 对密码解开
	if out, err = remoteVaultUnlockTool.Invoke(context.Background(), setupRaw); err != nil {
		t.Fatalf("解锁失败：%v", err)
	}
	if v := out.(ots.Verdict); v.Code != "vault-unlocked" {
		t.Errorf("unlock 的判定是 %q，该是 vault-unlocked", v.Code)
	}
	if audit := fmtAudit(); strings.Contains(audit, "master-pass-9") {
		t.Errorf("主密码进了审计：%s", audit)
	}
}

// ★ 锁定就是锁死：不解锁，dial（exec/probe/文件全走它）一律拒连，
// 判定码必须是 vault-locked —— 不能伪装成「对方不通」。
func TestVault锁定后dial被拒(t *testing.T) {
	m, _ := openMgr(t)
	if _, err := m.AddDevice(remote.Device{Host: "127.0.0.1", Port: 1, User: "ops", Password: "x"}); err != nil {
		t.Fatal(err)
	}
	setupRaw, _ := json.Marshal(map[string]any{"masterPassword": "master-pass-9"})
	if _, err := remoteVaultSetupTool.Invoke(context.Background(), setupRaw); err != nil {
		t.Fatal(err)
	}
	if _, err := remoteVaultLockTool.Invoke(context.Background(), json.RawMessage(`{}`)); err != nil {
		t.Fatal(err)
	}
	execRaw, _ := json.Marshal(map[string]any{"device": "ops@127.0.0.1", "command": "uptime"})
	_, err := remoteExecTool.Invoke(context.Background(), execRaw)
	if err == nil {
		t.Fatalf("锁定状态下 exec 还在尝试连接")
	}
	if !strings.Contains(err.Error(), "[vault-locked]") {
		t.Errorf("判定码不是 vault-locked：%v", err)
	}
	// 解锁后不再报 vault-locked（连不上 127.0.0.1:1 会报「拒绝连接」，那是另一回事）
	if _, err := remoteVaultUnlockTool.Invoke(context.Background(), setupRaw); err != nil {
		t.Fatal(err)
	}
	_, err = remoteExecTool.Invoke(context.Background(), execRaw)
	if err != nil && strings.Contains(err.Error(), "vault-locked") {
		t.Errorf("解锁了还报 vault-locked：%v", err)
	}
	if err == nil {
		t.Errorf("127.0.0.1:1 居然连上了？测试环境不对")
	}
}
