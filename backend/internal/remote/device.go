package remote

import (
	"fmt"
	"strings"
	"time"
)

// Device 一台登记过的远程设备。
type Device struct {
	ID   string `json:"id"`
	Name string `json:"name,omitempty"`
	Host string `json:"host"`
	Port int    `json:"port"`
	User string `json:"user"`

	// ★ Password / KeyPassphrase 永远不出后端：不进 Public()、不进日志、不进结果。
	Password string `json:"password,omitempty"`
	// KeyPath 本机私钥路径。★ 优先用它 —— 私钥不离开这台机器，
	//   登记文件里只有一个路径，比存口令安全一个量级。
	KeyPath string `json:"keyPath,omitempty"`

	// JumpVia 经哪台已登记设备跳转连接（SSH ProxyJump，一层）。
	// ★ 跳板机自己不能再套跳板 —— 链式跳板的排错成本远超收益，现场只支持一层。
	JumpVia string `json:"jumpVia,omitempty"`

	// HostKey 首连记下的服务器主机密钥（TOFU）。之后变了就拒绝连接。
	HostKey string `json:"hostKey,omitempty"`

	OS       string    `json:"os,omitempty"` // windows / linux / darwin / unknown
	Tags     []string  `json:"tags,omitempty"`
	Identity *Identity `json:"identity,omitempty"`
	AddedAt  time.Time `json:"addedAt"`
	LastSeen time.Time `json:"lastSeen,omitempty"`
}

// Identity 设备回报的身份。
//
// ★ 由来（docs/设计.md「设备信息自动获取」）：现场连一台 Windows，
//
//	公钥装好了、22 也通了，却因为**不知道账号名**猜了四遍全被拒。
//	连上之后这些信息必须自动拿到并显示，不让人来回传话。
type Identity struct {
	Hostname  string   `json:"hostname,omitempty"`
	User      string   `json:"user,omitempty"`
	OS        string   `json:"os,omitempty"`
	OSDetail  string   `json:"osDetail,omitempty"`
	Addrs     []string `json:"addrs,omitempty"`
	Timezone  string   `json:"timezone,omitempty"`
	Listening []string `json:"listening,omitempty"`
	At        string   `json:"at,omitempty"`
}

// Public 给调用方看的版本 —— 凭据字段一律抹掉。
func (d *Device) Public() map[string]any {
	out := map[string]any{
		"id": d.ID, "name": d.Name, "host": d.Host, "port": d.Port, "user": d.User,
		"auth":     authKind(d),
		"os":       d.OS,
		"tags":     d.Tags,
		"addedAt":  d.AddedAt.Format(time.RFC3339),
		"identity": d.Identity,
	}
	if d.JumpVia != "" {
		out["jumpVia"] = d.JumpVia
	}
	if !d.LastSeen.IsZero() {
		out["lastSeen"] = d.LastSeen.Format(time.RFC3339)
	}
	if d.HostKey != "" {
		out["hostKeyKnown"] = true
	}
	return out
}

func authKind(d *Device) string {
	switch {
	case d.KeyPath != "" && d.Password != "":
		return "key+password"
	case d.KeyPath != "":
		return "key"
	case d.Password != "":
		return "password"
	}
	return "none"
}

// AddDevice 登记一台设备。host+user 相同的算同一台，覆盖更新。
func (m *Manager) AddDevice(d Device) (*Device, error) {
	if d.Host == "" || d.User == "" {
		return nil, fmt.Errorf("host 和 user 都得给 —— 现场那次猜账号名的教训，账号不能空着让人猜")
	}
	if d.Port == 0 {
		d.Port = 22
	}
	d.ID = deviceID(d.Host, d.User)
	// ★ 跳板机登记时就验掉：目标没登记过、是自己、或跳板又套跳板，都当场拦 ——
	//   等到连不上才发现，现场已经烧掉十分钟了。
	if err := m.validateJump(d); err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	// ★ 保险库开着但锁着时，新口令没法加密落盘 —— 宁可不收，也不悄悄存明文。
	if d.Password != "" && m.vault.Enabled && m.vaultKey == nil {
		return nil, fmt.Errorf("凭据保险库锁着，收不了新口令 —— 先 remote.vault.unlock 再登记（私钥路径不受影响）")
	}
	for i, x := range m.devices {
		if x.ID == d.ID {
			// 覆盖更新，但**没给新凭据就保留旧的** —— 改个名字不该把口令丢了
			if d.Password == "" {
				d.Password = x.Password
			}
			if d.KeyPath == "" {
				d.KeyPath = x.KeyPath
			}
			if d.JumpVia == "" {
				d.JumpVia = x.JumpVia
			}
			if d.HostKey == "" {
				d.HostKey = x.HostKey
			}
			if d.AddedAt.IsZero() {
				d.AddedAt = x.AddedAt
			}
			d.Identity, d.OS, d.LastSeen = x.Identity, x.OS, x.LastSeen
			d.Password = m.sealPasswordLocked(d.Password)
			m.devices[i] = &d
			return &d, m.saveDevices()
		}
	}
	if d.AddedAt.IsZero() {
		d.AddedAt = time.Now()
	}
	d.Password = m.sealPasswordLocked(d.Password)
	m.devices = append(m.devices, &d)
	return &d, m.saveDevices()
}

// validateJump 跳板登记校验：一层、不是自己、得先登记过。
func (m *Manager) validateJump(d Device) error {
	if d.JumpVia == "" {
		return nil
	}
	if d.JumpVia == d.ID || d.JumpVia == d.Host {
		return fmt.Errorf("跳板机不能是自己（%s）—— 一层跳板是指先连别的机器再到它", d.ID)
	}
	j, err := m.Get(d.JumpVia)
	if err != nil {
		return fmt.Errorf("跳板机 %s 还没登记过 —— 先把它 remote.device.add（跳板机自己也要有凭据）", d.JumpVia)
	}
	if j.JumpVia != "" {
		return fmt.Errorf("不支持跳板再套跳板（只支持一层）：%s 自己也要经 %s 连", j.ID, j.JumpVia)
	}
	return nil
}

// Devices 全部设备（公开版本，无凭据）。
func (m *Manager) Devices() []map[string]any {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]map[string]any, 0, len(m.devices))
	for _, d := range m.devices {
		out = append(out, d.Public())
	}
	return out
}

// Get 按 ID 或 host 找设备。找不到报错并列出登记过的 ——
// 让人不用翻文件就知道该填什么。
func (m *Manager) Get(idOrHost string) (*Device, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, d := range m.devices {
		if d.ID == idOrHost || d.Host == idOrHost {
			cp := *d
			return &cp, nil
		}
	}
	known := make([]string, 0, len(m.devices))
	for _, d := range m.devices {
		known = append(known, d.ID)
	}
	if len(known) == 0 {
		return nil, fmt.Errorf("没有登记过任何设备（用 remote.device.add 先登记）")
	}
	return nil, fmt.Errorf("没有叫 %s 的设备；登记过的有：%s", idOrHost, strings.Join(known, "、"))
}

// UpdateDevice 把连接后拿到的信息（主机密钥、身份、OS）写回登记。
func (m *Manager) UpdateDevice(d *Device) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i, x := range m.devices {
		if x.ID == d.ID {
			d.AddedAt = x.AddedAt
			if d.Password == "" {
				d.Password = x.Password
			}
			if d.JumpVia == "" {
				d.JumpVia = x.JumpVia
			}
			d.Password = m.sealPasswordLocked(d.Password)
			m.devices[i] = d
			return m.saveDevices()
		}
	}
	return fmt.Errorf("登记里没有 %s 这台设备", d.ID)
}

// RemoveDevice 删掉一台设备的登记（不碰设备本身）。
func (m *Manager) RemoveDevice(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i, d := range m.devices {
		if d.ID == id || d.Host == id {
			m.devices = append(m.devices[:i], m.devices[i+1:]...)
			return m.saveDevices()
		}
	}
	return fmt.Errorf("登记里没有 %s 这台设备", id)
}

// deviceID 稳定 ID：user@host。同一台设备重复登记要落在同一个 ID 上。
func deviceID(host, user string) string {
	return user + "@" + host
}
