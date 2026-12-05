package remote

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// useVaultMgr 一个带登记簿的管理器，测试里共用。
func useVaultMgr(t *testing.T) (*Manager, string) {
	t.Helper()
	dir := t.TempDir()
	m, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.AddDevice(Device{Host: "10.0.0.9", User: "ops", Password: "hunter2"}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.AddDevice(Device{Host: "10.0.0.10", User: "ops", KeyPath: "/tmp/id_ed25519"}); err != nil {
		t.Fatal(err)
	}
	return m, dir
}

func TestVaultSetup就地加密与解密往返(t *testing.T) {
	m, dir := useVaultMgr(t)
	n, err := m.SetupVault("master-pass-9")
	if err != nil {
		t.Fatalf("setup 失败：%v", err)
	}
	if n != 1 {
		t.Errorf("该迁 1 台有口令的（另一台只有私钥路径），迁了 %d 台", n)
	}
	// ★ 落盘的登记簿里不许再有明文
	b, err := os.ReadFile(filepath.Join(dir, "devices.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "hunter2") {
		t.Errorf("明文口令还在登记文件里：%s", b)
	}
	if !strings.Contains(string(b), encPrefix) {
		t.Errorf("登记文件里没有密文标记 %s：%s", encPrefix, b)
	}
	// 解密往返：拿回来的必须是原文
	d, err := m.Get("10.0.0.9")
	if err != nil {
		t.Fatal(err)
	}
	pw, err := m.devicePassword(d.Password)
	if err != nil {
		t.Fatalf("解密失败：%v", err)
	}
	if pw != "hunter2" {
		t.Errorf("解密回来的是 %q，不是原文", pw)
	}
	// 明文凭据原样回（保险库没碰它）
	d2, _ := m.Get("10.0.0.10")
	pw2, err := m.devicePassword(d2.Password)
	if err != nil || pw2 != "" {
		t.Errorf("空口令该原样回：%q %v", pw2, err)
	}
}

func TestVault文件是0600(t *testing.T) {
	m, dir := useVaultMgr(t)
	if _, err := m.SetupVault("master-pass-9"); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"vault.json", "devices.json"} {
		fi, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Errorf("%s 权限是 %v，该是 0600", name, fi.Mode().Perm())
		}
	}
}

func TestVault主密码校验与锁定(t *testing.T) {
	m, _ := useVaultMgr(t)
	if _, err := m.SetupVault("master-pass-9"); err != nil {
		t.Fatal(err)
	}
	if m.VaultLocked() {
		t.Errorf("刚设完不该是锁着的")
	}
	m.LockVault()
	if !m.VaultLocked() {
		t.Errorf("锁了之后 VaultLocked 还说没锁")
	}
	// 锁着的时候密文解不出来 —— 宁可报「锁着」，不能把密文当口令
	d, _ := m.Get("10.0.0.9")
	if _, err := m.devicePassword(d.Password); err == nil || !strings.Contains(err.Error(), "锁") {
		t.Errorf("锁定状态解密该报「锁着」：%v", err)
	}
	// 错的主密码被拒
	if err := m.UnlockVault("wrong-pass-1"); err == nil || !strings.Contains(err.Error(), "不对") {
		t.Errorf("错的主密码放行了：%v", err)
	}
	if !m.VaultLocked() {
		t.Errorf("解锁失败后还是锁着才对")
	}
	// 对的主密码解回来
	if err := m.UnlockVault("master-pass-9"); err != nil {
		t.Fatalf("对的密码解不开：%v", err)
	}
	if m.VaultLocked() {
		t.Errorf("解锁后还报锁着")
	}
	pw, err := m.devicePassword(d.Password)
	if err != nil || pw != "hunter2" {
		t.Errorf("解锁后解密失败：%q %v", pw, err)
	}
}

func TestVault重启后仍锁着但能重新解锁(t *testing.T) {
	m, dir := useVaultMgr(t)
	if _, err := m.SetupVault("master-pass-9"); err != nil {
		t.Fatal(err)
	}
	// 进程重启 = 重新 Open：保险库还是启用的，但密钥不落盘 —— 必然锁着
	m2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !m2.VaultEnabled() || !m2.VaultLocked() {
		t.Errorf("重启后该是「启用且锁定」：enabled=%v locked=%v", m2.VaultEnabled(), m2.VaultLocked())
	}
	if err := m2.UnlockVault("master-pass-9"); err != nil {
		t.Fatalf("重启后用对的密码解不开：%v", err)
	}
	d, _ := m2.Get("10.0.0.9")
	if pw, err := m2.devicePassword(d.Password); err != nil || pw != "hunter2" {
		t.Errorf("重启后解密往返失败：%q %v", pw, err)
	}
}

func TestVault不许短密码和重复设置(t *testing.T) {
	m, _ := useVaultMgr(t)
	if _, err := m.SetupVault("short"); err == nil {
		t.Errorf("太短的主密码放行了")
	}
	if _, err := m.SetupVault("master-pass-9"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.SetupVault("another-pass-1"); err == nil {
		t.Errorf("重复设置放行了 —— 重设等于换密钥，旧密文全成废铁")
	}
	// 没建过才允许 unlock 报「没建立」
	m2, _ := Open(t.TempDir())
	if err := m2.UnlockVault("whatever-1"); err == nil || !strings.Contains(err.Error(), "没建立") {
		t.Errorf("没建立的保险库解锁该报「没建立」：%v", err)
	}
}

func TestVaultDial锁着就拒连(t *testing.T) {
	m, _ := useVaultMgr(t)
	if _, err := m.SetupVault("master-pass-9"); err != nil {
		t.Fatal(err)
	}
	m.LockVault()
	d, _ := m.Get("10.0.0.9")
	_, err := m.Dial(t.Context(), d)
	if err == nil || !strings.Contains(err.Error(), "保险库") {
		t.Errorf("锁着还放行了 dial：%v", err)
	}
}

func TestVault启用后新增设备也加密(t *testing.T) {
	m, dir := useVaultMgr(t)
	if _, err := m.SetupVault("master-pass-9"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.AddDevice(Device{Host: "10.0.0.11", User: "ops", Password: "plain-new"}); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "devices.json"))
	if strings.Contains(string(b), "plain-new") {
		t.Errorf("保险库启用后又落了明文：%s", b)
	}
	d, _ := m.Get("10.0.0.11")
	if pw, err := m.devicePassword(d.Password); err != nil || pw != "plain-new" {
		t.Errorf("新设备密文解不开：%q %v", pw, err)
	}
	st := m.VaultStatus()
	if st["encryptedDevices"] != 2 || st["plaintextDevices"] != 0 {
		t.Errorf("状态账对不上：%v", st)
	}
}

func TestVault锁定时拒收新明文口令(t *testing.T) {
	m, _ := useVaultMgr(t)
	if _, err := m.SetupVault("master-pass-9"); err != nil {
		t.Fatal(err)
	}
	m.LockVault()
	_, err := m.AddDevice(Device{Host: "10.0.0.12", User: "ops", Password: "no-way"})
	if err == nil || !strings.Contains(err.Error(), "锁") {
		t.Errorf("锁着还收了明文口令：%v", err)
	}
	// 只有私钥路径的登记不受影响
	if _, err := m.AddDevice(Device{Host: "10.0.0.12", User: "ops", KeyPath: "/tmp/k"}); err != nil {
		t.Errorf("锁着登记私钥路径不该被拦：%v", err)
	}
}
