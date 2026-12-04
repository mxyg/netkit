package tools

// ── net.precheck 环境预检 ──
//
// ★ 1.0 §2.3：抓包 / 扫端口这类要权限的能力，**动手前**先过一遍环境 ——
//	管理员权限、代理、fake-ip、DNS 可信度。样本 B 里这四样全压在用户脑子里
//	（BPF 要提权、DNS 被缓存/DoH/代理接管、微信流量走隧道），工具没替他答。
//
// ★ 这里只做**只读旁证**：读环境变量与系统代理设置、解析一个探针域名看答案落在哪，
//   不发包去打扰别人，也不改任何配置。判定只给码 + 数字，
//   「去提权」「换直连」这类下一步由界面按码渲染。
//
// ★ 权限这一项是**建议性**的：macOS 抓包档要 root、Linux 要 root 或 CAP_NET_RAW，
//   Windows 不猜（判断要动 token API，见 internal/capture/elevate_windows.go 的口径 ——
//   问不出来就当不知道，绝不拿「不知道」当「没提权」用）。
//   真正起不来时 net.capture.start 自己会按 capture-no-privilege 报，两边口径不打架。
//
// ★ fake-ip 检测的依据：解析探针域名，答案全落在 198.18.0.0/15 ——
//   这是 RFC 2544 的基准测试保留段，公网域名不可能解析到那儿；
//   全落进去 = 本机解析被代理的 fake-ip 接管了（Clash 类工具的默认口径）。
//   此时抓包表里的「目标地址」是代理编的号，DNS 应答那一路证据全部不可信。
//
// ★ DNS 可信度只判两件读得到的：系统配的服务器里有没有落在**本机**的
//   （127.0.0.1 / ::1 —— 本机解析器在跑，多半是代理或安全软件装的），
//   以及探针域名叫不应（叫不应不等于网坏，只是这一档证据要打折）。

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"runtime"
	"time"

	"net.yuhox.com/netkit/internal/netif"
	"net.yuhox.com/netkit/internal/ots"
)

const (
	preOK      = "precheck-ok"      // 环境干净，可以动手
	preLimited = "precheck-limited" // 有要当心的（代理 / fake-ip / 本机解析器），能动手但证据要打折
	preBlocked = "precheck-blocked" // 权限不够，这一档现在起不来
	pcGranted  = "granted"
	pcMissing  = "missing"
	pcUnknown  = "unknown"
	// ★ 代理三项的码与真实探针 systemProxy（checkup.go）对齐：set / none / unsupported。
	//   修 1.0 走查发现的 P1：原常量写的是 proxy-set / proxy-none / proxy-unsupported，
	//   与探针回的码对不上 —— 挂代理的提权用户会被静默判成「环境干净」。
	//   单测注入的恰好是这批常量，所以全绿 —— 判定层必须拿探针真的会回的码说话。
	pcProxySet         = "set"
	pcProxyNone        = "none"
	pcProxyUnsupported = "unsupported"
	pcDNSOK            = "dns-ok"
	pcDNSFakeIP        = "dns-fakeip"
	pcDNSError         = "dns-error"
)

// fakeIPNet RFC 2544 基准测试段：fake-ip 模式的落点。
var fakeIPNet = func() *net.IPNet {
	_, n, _ := net.ParseCIDR("198.18.0.0/15")
	return n
}()

// loopbackDNSNames 本机解析器的典型落点。
var loopbackDNSNames = map[string]bool{"127.0.0.1": true, "::1": true, "0.0.0.0": true}

var precheckTool = ots.Tool{
	Name:  "net.precheck",
	Class: ots.ClassRead,
	Summary: "动手（抓包 / 扫端口）之前把环境过一遍：管理员权限够不够、系统代理设没设、" +
		"解析有没有被 fake-ip 接管、系统 DNS 有没有落在本机。" +
		"★ 只读旁证，不发探测包去打扰别人：权限按当前进程的 euid 读（Windows 不猜，报 unknown），" +
		"代理只报 host:port 不抄凭据，fake-ip 看探针域名的答案是否全落 198.18.0.0/15。" +
		"判定：precheck-ok（环境干净）、precheck-limited（有要当心的，证据要打折）、" +
		"precheck-blocked（权限不够，抓包这一档现在起不来）。",
	Schema: json.RawMessage(`{
	  "type": "object",
	  "additionalProperties": false,
	  "properties": {
	    "domain": {"type": "string",
	      "description": "fake-ip 探测用哪个域名，默认 www.cloudflare.com。要查某个 App 的实际解析情况时填它的域名。"},
	    "timeoutMs": {"type": "integer", "minimum": 500, "maximum": 8000,
	      "description": "解析探针域名的等待毫秒数，默认 2000。"}
	  }
	}`),
	Invoke: doPrecheck,
}

type precheckArgs struct {
	Domain    string `json:"domain,omitempty"`
	TimeoutMS int    `json:"timeoutMs,omitempty"`
}

// precheckItem 一项预检。Code 给码，Facts 给数字（照现场数原样印）。
type precheckItem struct {
	Item  string         `json:"item"`
	Code  string         `json:"code"`
	Facts map[string]any `json:"facts,omitempty"`
}

// precheckProbes 会碰系统的部分抽出来，判定层喂样本就能测。
type precheckProbes struct {
	privilege  func() (string, map[string]any)
	proxy      func(ctx context.Context) (string, map[string]any)
	dnsServers func() ([]netif.DNSServer, error)
	resolve    func(ctx context.Context, domain string, timeout time.Duration) ([]string, error)
}

func defaultPrecheckProbes() precheckProbes {
	return precheckProbes{
		privilege:  precheckPrivilege,
		proxy:      systemProxy,
		dnsServers: netif.SystemDNSServers,
		resolve: func(ctx context.Context, domain string, timeout time.Duration) ([]string, error) {
			r := &net.Resolver{}
			cctx, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()
			addrs, err := r.LookupIPAddr(cctx, domain)
			if err != nil {
				return nil, err
			}
			out := make([]string, 0, len(addrs))
			for _, a := range addrs {
				out = append(out, a.IP.String())
			}
			return out, nil
		},
	}
}

func doPrecheck(ctx context.Context, raw json.RawMessage) (any, error) {
	var a precheckArgs
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &a); err != nil {
			return nil, ots.Errf(ots.ErrInvalidArgument, "参数不是合法 JSON：%s", err)
		}
	}
	if a.Domain == "" {
		a.Domain = "www.cloudflare.com"
	}
	timeout := 2 * time.Second
	if a.TimeoutMS > 0 {
		timeout = time.Duration(a.TimeoutMS) * time.Millisecond
	}
	return runPrecheck(ctx, a, timeout, defaultPrecheckProbes()), nil
}

func runPrecheck(ctx context.Context, a precheckArgs, timeout time.Duration, pr precheckProbes) ots.Verdict {
	items := make([]precheckItem, 0, 3)

	// ① 权限。★ 建议性质：真正起不来时抓包工具自己会报 capture-no-privilege。
	code, facts := pr.privilege()
	items = append(items, precheckItem{Item: "privilege", Code: code, Facts: facts})

	// ② 代理。凭据口径照体检那一项：只留 host:port。
	proxyCode, proxyFacts := pr.proxy(ctx)
	items = append(items, precheckItem{Item: "proxy", Code: proxyCode, Facts: proxyFacts})

	// ③④ DNS：系统配了谁、探针域名解析到哪儿。
	servers, _ := pr.dnsServers()
	var localDNS []string
	for _, s := range servers {
		if loopbackDNSNames[s.Addr] {
			localDNS = append(localDNS, s.Addr)
		}
	}
	dnsFacts := map[string]any{"servers": servers, "domain": a.Domain}
	if len(localDNS) > 0 {
		dnsFacts["localResolvers"] = localDNS
	}
	var answers []string
	addrs, err := pr.resolve(ctx, a.Domain, timeout)
	if err != nil {
		dnsFacts["error"] = err.Error()
		items = append(items, precheckItem{Item: "dns", Code: pcDNSError, Facts: dnsFacts})
	} else {
		answers = addrs
		dnsFacts["answers"] = answers
		if allFakeIP(answers) {
			items = append(items, precheckItem{Item: "dns", Code: pcDNSFakeIP, Facts: dnsFacts})
		} else {
			items = append(items, precheckItem{Item: "dns", Code: pcDNSOK, Facts: dnsFacts})
		}
	}

	// 顶层：第一个要人动手的才叫 blocked；其余合 limited。
	// ★ 代理「读不到」也算 limited —— 问不出来不等于没挂，绝不把不知道当干净（同 checkup 口径）。
	priv := items[0].Code
	limited := proxyCode == pcProxySet || proxyCode == pcProxyUnsupported ||
		(items[2].Code == pcDNSFakeIP) ||
		(items[2].Code == pcDNSError) ||
		len(localDNS) > 0
	top := preOK
	switch {
	case priv == pcMissing:
		top = preBlocked
	case limited || priv == pcUnknown:
		top = preLimited
	}
	values := map[string]any{
		"items":   items,
		"answers": answers,
		"domain":  a.Domain,
		"goos":    runtime.GOOS,
	}
	if len(localDNS) > 0 {
		values["localResolvers"] = localDNS
	}
	return ots.Verdict{Code: top, Values: values,
		Note: precheckNote(top, items)}
}

// allFakeIP 答案里有一个不在 198.18.0.0/15 里就不算接管：
// 真被 fake-ip 接管时**所有**公网域名的答案都会落进去，一真一假说明另有蹊跷，交给 unknown 一档。
func allFakeIP(addrs []string) bool {
	if len(addrs) == 0 {
		return false
	}
	for _, s := range addrs {
		ip := net.ParseIP(s)
		if ip == nil || !fakeIPNet.Contains(ip) {
			return false
		}
	}
	return true
}

// precheckPrivilege 按平台读一个建议性权限位。
func precheckPrivilege() (string, map[string]any) {
	facts := map[string]any{"goos": runtime.GOOS}
	switch runtime.GOOS {
	case "darwin", "linux":
		facts["euid"] = os.Geteuid()
		if os.Geteuid() == 0 {
			return pcGranted, facts
		}
		// ★ macOS 抓包档必须 root；Linux 还有一条 CAP_NET_RAW 的路（非 root 也可能通）。
		//   这里按「多半不够」报，真起得来时抓包工具会用它自己的判定说话。
		return pcMissing, facts
	default:
		// Windows 不猜：要动 token API 才知道，问不出来就当不知道（同 internal/capture 口径）。
		facts["detail"] = "windows 不按 euid 猜权限"
		return pcUnknown, facts
	}
}

func precheckNote(top string, items []precheckItem) string {
	byItem := map[string]precheckItem{}
	for _, it := range items {
		byItem[it.Item] = it
	}
	switch top {
	case preOK:
		return "环境干净：权限够、没挂代理、解析没被接管。可以动手。"
	case preBlocked:
		return fmt.Sprintf("权限不够（%v）—— 抓包这一档现在起不来。下一步是提权重开，或改用 net.capture.open 读一份别人抓好的文件", byItem["privilege"].Code)
	}
	cautions := []string{}
	if byItem["proxy"].Code == pcProxySet {
		cautions = append(cautions, "系统挂着代理：目标 App 的流量可能根本没走这块网卡")
	}
	if byItem["proxy"].Code == pcProxyUnsupported {
		cautions = append(cautions, "代理状态读不到：按「可能有代理」当心处理，抓包目标地址可能失真")
	}
	if byItem["dns"].Code == pcDNSFakeIP {
		cautions = append(cautions, "解析被 fake-ip 接管（答案全落 198.18.0.0/15）：抓包表里的目标地址是代理编的号，DNS 证据不可信")
	}
	if byItem["dns"].Code == pcDNSError {
		cautions = append(cautions, "探针域名叫不应：这一档 DNS 证据要打折")
	}
	if f := byItem["dns"].Facts; f != nil {
		if lr, ok := f["localResolvers"].([]string); ok && len(lr) > 0 {
			cautions = append(cautions, "系统 DNS 落在本机：解析器多半是代理或安全软件装的")
		}
	}
	return "有要当心的：" + fmt.Sprint(cautions)
}
