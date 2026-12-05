package remote

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/scrypt"
)

// ── 凭据保险库 ──
//
// ★★ 为什么要有它（1.2 §P2①）：设备登记文件虽然是 0600，但里面的口令一直是
//
//	明文 —— 磁盘一旦被拿走（或被别的进程/备份读到），登记簿里的口令全裸。
//	保险库的思路：人给一个主密码，用 scrypt 派生出 AES-256-GCM 密钥，
//	把登记簿里的明文口令就地加密成密文；派生出的密钥**只留内存、不落盘**。
//
// 主密码本身不存储、不进日志、不进审计、不进任何返回值 —— 丢了你只能重来
// （清掉 vault.json + devices.json 重新登记）。
//
// 锁定 = 清掉内存里的密钥。锁定后凭据全是密文，任何连接都会被拒，
// 直到有人再输一次主密码解锁。

const (
	vaultFileName = "vault.json"
	// encPrefix 密文口令在登记簿里的前缀。带上它是为了能一眼分清
	// 「这条是密文」还是「这条是保险库启用前留下的明文」。
	encPrefix = "enc:v1:"
	// vaultMagic 解锁校验用的已知明文：解锁时用它验证派生密钥对不对。
	vaultMagic = "netkit-vault-v1"

	// scryptN/R/P KDF 参数。32768×8×1 在普通机器上约几十到一两百毫秒，
	// 现场解锁顿一下可以接受；再往上拉，输错一次主密码就是双重煎熬。
	scryptN = 32768
	scryptR = 8
	scryptP = 1

	// MinMasterLen 主密码最短长度。短主密码把 KDF 的强度全吃掉了。
	MinMasterLen = 8
)

// vaultState 落盘在 vault.json（0600）里的保险库状态。
//
// ★ 只存盐和校验块，**不存密钥、不存主密码** —— 丢了这两样谁也解不开。
type vaultState struct {
	Enabled  bool      `json:"enabled"`
	KDF      string    `json:"kdf"` // scrypt
	Salt     string    `json:"salt"`
	Verifier string    `json:"verifier"` // 用派生密钥加密 vaultMagic 的结果
	SetupAt  time.Time `json:"setupAt"`
}

// loadVault Open 时把保险库状态读进来。没有 = 没启用过。
func loadVault(dir string) (vaultState, error) {
	var v vaultState
	b, err := os.ReadFile(filepath.Join(dir, vaultFileName))
	if err != nil || len(b) == 0 {
		return v, nil // 没有 = 没启用
	}
	if err := json.Unmarshal(b, &v); err != nil {
		return v, fmt.Errorf("保险库状态解不开（别删，人工看一下 %s）：%w",
			filepath.Join(dir, vaultFileName), err)
	}
	return v, nil
}

// saveVault 保险库状态落盘。0600。
func (m *Manager) saveVault() error {
	b, err := json.MarshalIndent(m.vault, "", "  ")
	if err != nil {
		return err
	}
	p := filepath.Join(m.dir, vaultFileName)
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return fmt.Errorf("写保险库状态失败：%w", err)
	}
	return os.Rename(tmp, p)
}

// VaultEnabled 保险库是否已建立。
func (m *Manager) VaultEnabled() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.vault.Enabled
}

// VaultLocked 保险库是否锁着（已启用但内存里没有密钥）。
func (m *Manager) VaultLocked() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.vault.Enabled && m.vaultKey == nil
}

// vaultLockedNow Dial 热路径上的锁检查（不加读写竞争，拿锁看一眼就回）。
func (m *Manager) vaultLockedNow() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.vault.Enabled && m.vaultKey == nil
}

// VaultStatus 保险库现状：是否启用、是否锁着、几台已加密、几台还是明文。
func (m *Manager) VaultStatus() map[string]any {
	m.mu.Lock()
	defer m.mu.Unlock()
	enc, plain := 0, 0
	for _, d := range m.devices {
		if d.Password == "" {
			continue
		}
		if strings.HasPrefix(d.Password, encPrefix) {
			enc++
		} else {
			plain++
		}
	}
	out := map[string]any{
		"enabled":          m.vault.Enabled,
		"locked":           m.vault.Enabled && m.vaultKey == nil,
		"encryptedDevices": enc,
		"plaintextDevices": plain,
	}
	if !m.vault.SetupAt.IsZero() {
		out["setupAt"] = m.vault.SetupAt.Format(time.RFC3339)
	}
	return out
}

// SetupVault 建立保险库：派生密钥、写校验块、把登记簿里的明文口令就地加密。
//
// ★ 幂等性是故意关掉的：已经在用的保险库不能被一次误触重设 ——
//
//	重设等于换密钥，旧密文全成废铁。
func (m *Manager) SetupVault(master string) (int, error) {
	if len(master) < MinMasterLen {
		return 0, fmt.Errorf("主密码太短 —— 至少 %d 位（它是一切凭据的钥匙，短的等于没设）", MinMasterLen)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.vault.Enabled {
		return 0, fmt.Errorf("保险库已经启用了 —— 不能重复设置（要换主密码只能清掉 %s 和登记簿重新来）", vaultFileName)
	}

	salt := make([]byte, 32)
	if _, err := rand.Read(salt); err != nil {
		return 0, err
	}
	key, err := scrypt.Key([]byte(master), salt, scryptN, scryptR, scryptP, 32)
	if err != nil {
		return 0, err
	}
	gcm, err := vaultGCM(key)
	if err != nil {
		return 0, err
	}
	m.vault = vaultState{
		Enabled:  true,
		KDF:      "scrypt",
		Salt:     base64.StdEncoding.EncodeToString(salt),
		Verifier: sealText(gcm, vaultMagic),
		SetupAt:  time.Now(),
	}
	m.vaultKey = key

	// ★ 就地迁移：登记簿里的明文口令全部加密成 enc:v1: 密文
	n := 0
	for _, d := range m.devices {
		if d.Password != "" && !strings.HasPrefix(d.Password, encPrefix) {
			d.Password = sealText(gcm, d.Password)
			n++
		}
	}
	if err := m.saveVault(); err != nil {
		m.vault = vaultState{}
		m.vaultKey = nil
		return 0, err
	}
	if err := m.saveDevices(); err != nil {
		return n, err
	}
	return n, nil
}

// UnlockVault 用主密码换回内存密钥。
//
// ★ 校验方式：拿派生密钥去解 Verifier 里的 vaultMagic —— 解得开就是对的。
//
//	主密码不对只报「不对」，不多说一个字（防猜测）。
func (m *Manager) UnlockVault(master string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.vault.Enabled {
		return fmt.Errorf("保险库还没建立 —— 先 remote.vault.setup")
	}
	if m.vaultKey != nil {
		return fmt.Errorf("保险库已经解锁着，不用再解")
	}
	salt, err := base64.StdEncoding.DecodeString(m.vault.Salt)
	if err != nil {
		return fmt.Errorf("保险库状态损坏（盐解不开）：%w", err)
	}
	key, err := scrypt.Key([]byte(master), salt, scryptN, scryptR, scryptP, 32)
	if err != nil {
		return err
	}
	gcm, err := vaultGCM(key)
	if err != nil {
		return err
	}
	magic, err := openText(gcm, m.vault.Verifier)
	if err != nil || magic != vaultMagic {
		return fmt.Errorf("主密码不对，解锁被拒")
	}
	m.vaultKey = key
	return nil
}

// LockVault 清掉内存里的密钥。之后任何连接都会被拒，直到再解锁。
func (m *Manager) LockVault() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.vaultKey {
		m.vaultKey[i] = 0 // ★ 先清零再丢引用，别把密钥留在被释放的内存里
	}
	m.vaultKey = nil
}

// vaultGCM 造 AES-256-GCM。
func vaultGCM(key []byte) (cipher.AEAD, error) {
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(blk)
}

// sealText 加密一段口令，输出 enc:v1:<base64(nonce||ciphertext)>。
func sealText(gcm cipher.AEAD, pt string) string {
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		panic("系统随机数不可用：" + err.Error())
	}
	ct := gcm.Seal(nonce, nonce, []byte(pt), nil)
	return encPrefix + base64.StdEncoding.EncodeToString(ct)
}

// openText 解开 sealText 的输出。
func openText(gcm cipher.AEAD, s string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(s, encPrefix))
	if err != nil {
		return "", err
	}
	if len(raw) < gcm.NonceSize() {
		return "", fmt.Errorf("密文太短，不是本保险库的格式")
	}
	pt, err := gcm.Open(nil, raw[:gcm.NonceSize()], raw[gcm.NonceSize():], nil)
	if err != nil {
		return "", err
	}
	return string(pt), nil
}

// devicePassword 取一台设备的可用口令：明文原样回，密文用内存密钥解。
//
// ★ 锁着的时候只回「锁着」，绝不把密文当口令用 —— 拿密文去认证只会得到
//
//	一句莫名其妙的「认证被拒」，那是在浪费现场的时间。
func (m *Manager) devicePassword(pw string) (string, error) {
	if !strings.HasPrefix(pw, encPrefix) {
		return pw, nil
	}
	m.mu.Lock()
	key := m.vaultKey
	m.mu.Unlock()
	if key == nil {
		return "", fmt.Errorf("凭据已加密但保险库锁着")
	}
	gcm, err := vaultGCM(key)
	if err != nil {
		return "", err
	}
	return openText(gcm, pw)
}

// sealPasswordLocked 在持有 m.mu 时调用：保险库开着就把明文口令加密落盘。
// 返回原值的情况：空口令、保险库没开、已是密文。
func (m *Manager) sealPasswordLocked(pw string) string {
	if pw == "" || !m.vault.Enabled || m.vaultKey == nil || strings.HasPrefix(pw, encPrefix) {
		return pw
	}
	gcm, err := vaultGCM(m.vaultKey)
	if err != nil {
		return pw
	}
	return sealText(gcm, pw)
}

// SessionDir 终端录制的落盘目录（远程数据目录下的 sessions/）。
func (m *Manager) SessionDir() (string, error) {
	p := filepath.Join(m.dir, "sessions")
	if err := os.MkdirAll(p, 0o700); err != nil {
		return "", fmt.Errorf("建录制目录失败：%w", err)
	}
	return p, nil
}
