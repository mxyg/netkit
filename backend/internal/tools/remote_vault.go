package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"net.yuhox.com/netkit/internal/ots"
)

// ═══════════════════════════════════════════════════════════════════════
// 凭据保险库（1.2 §P2①）
//
// 设备登记文件虽然是 0600，但口令一直是明文躺在盘上。保险库给一个主密码，
// scrypt 派生 AES-256-GCM 密钥，登记簿里的明文口令就地加密；派生密钥只在
// 内存 —— lock 清掉、进程退出即消失，不解锁就一律不许连（含跳板那一路）。
//
// ★★ 主密码不存储、不进日志、不进审计、不进任何返回值。
//
//	丢了主密码只能清掉 vault.json + devices.json 重新登记 —— 这是设计出来的：
//	能「找回」的保险库等于没设。
// ═══════════════════════════════════════════════════════════════════════

// ── remote.vault.setup（mutate：换掉整个登记簿里的凭据形态）──

var remoteVaultSetupTool = ots.Tool{
	Name:  "remote.vault.setup",
	Class: ots.ClassMutate,
	Summary: "建立凭据保险库：给一个主密码，用 scrypt 派生 AES-256-GCM 密钥，" +
		"把登记簿里所有明文口令就地加密（enc:v1: 密文）。主密码不落盘 —— 丢了只能重新登记。" +
		"设完之后凭据只在解锁状态可用；建议紧接着 remote.vault.lock 试一下锁。",
	Schema: json.RawMessage(`{
	  "type": "object", "additionalProperties": false, "required": ["masterPassword"],
	  "properties": {
	    "masterPassword": {"type": "string", "minLength": 8, "description": "主密码，至少 8 位。不会被存储、不会被写进任何日志或审计"}
	  }
	}`),
	Describe: func(raw json.RawMessage) string {
		// ★ 批准框里绝不复述主密码 —— 批准框会被人看到，也可能被日志留下
		n := 0
		if mgr != nil {
			if st := mgr.VaultStatus(); st != nil {
				n, _ = st["plaintextDevices"].(int)
			}
		}
		return fmt.Sprintf("建立凭据保险库（scrypt 派生密钥 + AES-256-GCM）：把登记簿里 %d 台设备的明文口令就地加密成密文。"+
			"主密码本身不存储、不落任何日志；此后凭据只在解锁状态下可用于建连，锁定时一律拒绝连接", n)
	},
	Invoke: func(ctx context.Context, raw json.RawMessage) (any, error) {
		if err := needRemote(); err != nil {
			return nil, err
		}
		var a struct {
			MasterPassword string `json:"masterPassword"`
		}
		if err := json.Unmarshal(nonEmpty(raw), &a); err != nil {
			return nil, ots.Errf(ots.ErrInvalidArgument, "参数不是合法 JSON：%s", err)
		}
		if strings.TrimSpace(a.MasterPassword) == "" {
			return nil, ots.Errf(ots.ErrInvalidArgument, "masterPassword 得给 —— 它是一切凭据的钥匙")
		}
		n, err := mgr.SetupVault(a.MasterPassword)
		if err != nil {
			return nil, ots.Errf(ots.ErrInvalidArgument, "%s", err)
		}
		// ★ 审计只记「做了什么」，主密码一个字都不进
		mgr.Audit(ots.CallerFrom(ctx), "vault.setup", "vault",
			fmt.Sprintf("已启用凭据保险库，%d 台设备的明文口令已就地加密（主密码不落审计）", n), "ok")
		return ots.Verdict{Code: "vault-setup-done", Values: mgr.VaultStatus(),
			Note: fmt.Sprintf("保险库已建立：%d 台设备的口令已加密。主密码没被存储 —— 丢了只能重新登记。"+
				"建议 remote.vault.lock 试一下锁，确认解锁前连不上", n)}, nil
	},
}

// ── remote.vault.status（read）──

var remoteVaultStatusTool = ots.Tool{
	Name:  "remote.vault.status",
	Class: ots.ClassRead,
	Summary: "看凭据保险库现状：建没建、锁没锁、几台已加密、几台还是明文。" +
		"★ 明文台数 > 0 说明保险库启用之后又登记了没加密的凭据（或还没跑 setup）。",
	Schema: json.RawMessage(`{"type":"object","additionalProperties":false}`),
	Invoke: func(_ context.Context, _ json.RawMessage) (any, error) {
		if err := needRemote(); err != nil {
			return nil, err
		}
		return mgr.VaultStatus(), nil
	},
}

// ── remote.vault.lock（mutate：清内存密钥）──

var remoteVaultLockTool = ots.Tool{
	Name:  "remote.vault.lock",
	Class: ots.ClassMutate,
	Summary: "锁定凭据保险库：清掉内存里的派生密钥。之后所有远程连接（remote.exec / probe / 文件 / 跳板）" +
		"一律被拒并提示先解锁。登记簿里的凭据本来就是密文，不受影响。",
	Schema: json.RawMessage(`{"type":"object","additionalProperties":false}`),
	Describe: func(json.RawMessage) string {
		return "锁定凭据保险库：清掉内存中的密钥。此后任何远程连接（含经跳板机）都会被拒，" +
			"直到用主密码重新解锁。已登记的凭据仍是密文，不会被改动"
	},
	Invoke: func(ctx context.Context, _ json.RawMessage) (any, error) {
		if err := needRemote(); err != nil {
			return nil, err
		}
		if !mgr.VaultEnabled() {
			return ots.Verdict{Code: "vault-not-setup",
				Note: "保险库还没建立 —— 先 remote.vault.setup（锁一个没建的东西没有意义）"}, nil
		}
		mgr.LockVault()
		mgr.Audit(ots.CallerFrom(ctx), "vault.lock", "vault", "已清内存密钥，锁定期间一律拒连", "ok")
		return ots.Verdict{Code: "vault-locked", Values: mgr.VaultStatus(),
			Note: "保险库已锁定：内存密钥已清。之后 remote.exec / probe / 文件 / 跳板一律拒连 —— 先 remote.vault.unlock"}, nil
	},
}

// ── remote.vault.unlock（mutate：输主密码换回内存密钥）──

var remoteVaultUnlockTool = ots.Tool{
	Name:  "remote.vault.unlock",
	Class: ots.ClassMutate,
	Summary: "用主密码解锁凭据保险库。解锁后凭据重新可用于建连（密文在内存里解，解完即用即弃）。" +
		"★ 输错会被拒；主密码不落任何日志、审计或返回值。",
	Schema: json.RawMessage(`{
	  "type": "object", "additionalProperties": false, "required": ["masterPassword"],
	  "properties": {
	    "masterPassword": {"type": "string", "description": "主密码。不会被存储、不会被写进任何日志或审计"}
	  }
	}`),
	Describe: func(json.RawMessage) string {
		return "解锁凭据保险库：用主密码换回内存密钥（输错会被拒）。解锁后凭据重新可用于远程连接。" +
			"主密码不落任何日志或审计"
	},
	Invoke: func(ctx context.Context, raw json.RawMessage) (any, error) {
		if err := needRemote(); err != nil {
			return nil, err
		}
		var a struct {
			MasterPassword string `json:"masterPassword"`
		}
		if err := json.Unmarshal(nonEmpty(raw), &a); err != nil {
			return nil, ots.Errf(ots.ErrInvalidArgument, "参数不是合法 JSON：%s", err)
		}
		if strings.TrimSpace(a.MasterPassword) == "" {
			return nil, ots.Errf(ots.ErrInvalidArgument, "masterPassword 得给")
		}
		if err := mgr.UnlockVault(a.MasterPassword); err != nil {
			// ★ 输错就是权限不够，照实回权限错误；审计记「被拒」，不记输了什么
			mgr.Audit(ots.CallerFrom(ctx), "vault.unlock", "vault", "解锁被拒（主密码不对或状态不对）", "denied")
			return nil, ots.Errf(ots.ErrPermissionRequired, "%s", err)
		}
		mgr.Audit(ots.CallerFrom(ctx), "vault.unlock", "vault", "已解锁（密钥只在内存）", "ok")
		return ots.Verdict{Code: "vault-unlocked", Values: mgr.VaultStatus(),
			Note: "保险库已解锁：凭据重新可用。用完记得 remote.vault.lock"}, nil
	},
}
