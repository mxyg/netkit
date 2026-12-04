package tools

// ── net.precheck 环境预检的测试 ──
//
// ★ 判定层只喂样本：权限/代理/DNS 四个探针全部注入，不碰真机器的配置，
//   也不真的去解析域名 —— 环境预检的判定逻辑必须能在任何机器上复现。
//
// 口径（对应 precheck.go 注释）：
//   blocked 只留给「权限不够」这一件要人动手的事；
//   代理 / fake-ip / 本机解析器 / 解析失败都是「能动手但证据打折」= limited。

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"net.yuhox.com/netkit/internal/netif"
	"net.yuhox.com/netkit/internal/ots"
)

func preProbeOK() precheckProbes {
	return precheckProbes{
		privilege: func() (string, map[string]any) { return pcGranted, map[string]any{"euid": 0} },
		proxy:     func(context.Context) (string, map[string]any) { return pcProxyNone, nil },
		dnsServers: func() ([]netif.DNSServer, error) {
			return []netif.DNSServer{{Addr: "223.5.5.5", Iface: "en0"}}, nil
		},
		resolve: func(context.Context, string, time.Duration) ([]string, error) {
			return []string{"1.2.3.4"}, nil
		},
	}
}

func Test预检环境干净判ok(t *testing.T) {
	v := runPrecheck(context.Background(), precheckArgs{}, time.Second, preProbeOK())
	if v.Code != preOK {
		t.Fatalf("环境干净应判 %s，判了 %s", preOK, v.Code)
	}
	items, _ := v.Values["items"].([]precheckItem)
	if len(items) != 3 {
		t.Fatalf("应有三项预检（权限/代理/DNS），实得 %d", len(items))
	}
	want := map[string]string{"privilege": pcGranted, "proxy": pcProxyNone, "dns": pcDNSOK}
	for _, it := range items {
		if want[it.Item] != it.Code {
			t.Errorf("项 %s 应 %s，实得 %s", it.Item, want[it.Item], it.Code)
		}
	}
}

func Test预检权限不够判blocked(t *testing.T) {
	p := preProbeOK()
	p.privilege = func() (string, map[string]any) { return pcMissing, map[string]any{"euid": 501} }
	v := runPrecheck(context.Background(), precheckArgs{}, time.Second, p)
	if v.Code != preBlocked {
		t.Fatalf("非 root 应判 %s，判了 %s", preBlocked, v.Code)
	}
	// blocked 的注记要说清出路：提权，或改读现成抓包文件。
	if !strings.Contains(v.Note, "提权") || !strings.Contains(v.Note, "net.capture.open") {
		t.Errorf("blocked 注记应指出路（提权 / 改用 net.capture.open），实得 %q", v.Note)
	}
}

func Test预检权限问不出不算没权限(t *testing.T) {
	// Windows 不猜：unknown 是 limited 不是 blocked —— 绝不拿「不知道」当「没提权」用。
	p := preProbeOK()
	p.privilege = func() (string, map[string]any) { return pcUnknown, map[string]any{"goos": "windows"} }
	v := runPrecheck(context.Background(), precheckArgs{}, time.Second, p)
	if v.Code != preLimited {
		t.Fatalf("权限 unknown 应判 %s，判了 %s", preLimited, v.Code)
	}
}

func Test预检fakeip接管判limited(t *testing.T) {
	p := preProbeOK()
	p.resolve = func(context.Context, string, time.Duration) ([]string, error) {
		// Clash 类 fake-ip 的落点：198.18.0.0/15（RFC 2544 基准段）。
		return []string{"198.18.0.1", "198.19.255.9"}, nil
	}
	v := runPrecheck(context.Background(), precheckArgs{}, time.Second, p)
	if v.Code != preLimited {
		t.Fatalf("fake-ip 接管应判 %s，判了 %s", preLimited, v.Code)
	}
	if !strings.Contains(v.Note, "fake-ip") {
		t.Errorf("注记要点破 fake-ip，实得 %q", v.Note)
	}
}

func Test预检本机解析器判limited(t *testing.T) {
	p := preProbeOK()
	p.dnsServers = func() ([]netif.DNSServer, error) {
		return []netif.DNSServer{{Addr: "127.0.0.1"}, {Addr: "::1"}}, nil
	}
	v := runPrecheck(context.Background(), precheckArgs{}, time.Second, p)
	if v.Code != preLimited {
		t.Fatalf("DNS 落在本机应判 %s，判了 %s", preLimited, v.Code)
	}
	if _, ok := v.Values["localResolvers"]; !ok {
		t.Error("顶层依据应带 localResolvers")
	}
}

func Test预检解析叫不应判limited(t *testing.T) {
	p := preProbeOK()
	p.resolve = func(context.Context, string, time.Duration) ([]string, error) {
		return nil, &net.DNSError{Err: "no such host", Name: "www.cloudflare.com", IsNotFound: true}
	}
	v := runPrecheck(context.Background(), precheckArgs{}, time.Second, p)
	if v.Code != preLimited {
		t.Fatalf("解析失败应判 %s（叫不应≠网坏，只是证据打折），判了 %s", preLimited, v.Code)
	}
}

func Test预检探针域名可指定(t *testing.T) {
	p := preProbeOK()
	var got string
	p.resolve = func(_ context.Context, domain string, _ time.Duration) ([]string, error) {
		got = domain
		return []string{"1.2.3.4"}, nil
	}
	runPrecheck(context.Background(), precheckArgs{Domain: "boyangkepu.wx137.cn"}, time.Second, p)
	if got != "boyangkepu.wx137.cn" {
		t.Fatalf("探针域名应原样下传，实得 %q", got)
	}
}

func Test预检挂了代理判limited(t *testing.T) {
	p := preProbeOK()
	p.proxy = func(context.Context) (string, map[string]any) {
		return pcProxySet, map[string]any{"host": "127.0.0.1", "port": 7890}
	}
	v := runPrecheck(context.Background(), precheckArgs{}, time.Second, p)
	if v.Code != preLimited {
		t.Fatalf("挂代理应判 %s，判了 %s", preLimited, v.Code)
	}
	if !strings.Contains(v.Note, "代理") {
		t.Errorf("注记要提醒代理，实得 %q", v.Note)
	}
}

func Test预检顶层码一票否决的次序(t *testing.T) {
	// 权限 blocked + 挂代理 + fake-ip 同时存在：顶层只报 blocked —— 先把权限解决，
	// 其余的等能动手了再说。
	p := preProbeOK()
	p.privilege = func() (string, map[string]any) { return pcMissing, nil }
	p.proxy = func(context.Context) (string, map[string]any) { return pcProxySet, nil }
	p.resolve = func(context.Context, string, time.Duration) ([]string, error) {
		return []string{"198.18.0.7"}, nil
	}
	v := runPrecheck(context.Background(), precheckArgs{}, time.Second, p)
	if v.Code != preBlocked {
		t.Fatalf("权限不够压过一切应判 %s，判了 %s", preBlocked, v.Code)
	}
}

func TestAllFakeIP判定口径(t *testing.T) {
	cases := []struct {
		name   string
		addrs  []string
		expect bool
	}{
		{"全落基准段", []string{"198.18.0.1", "198.19.3.4"}, true},
		{"一真一假不算接管", []string{"198.18.0.1", "111.32.210.211"}, false},
		{"全是真地址", []string{"111.32.210.211", "2606:4700::1"}, false},
		{"空答案", nil, false},
		{"不是合法IP", []string{"not-an-ip"}, false},
	}
	for _, c := range cases {
		if got := allFakeIP(c.addrs); got != c.expect {
			t.Errorf("%s：allFakeIP(%v) 应 %v，实得 %v", c.name, c.addrs, c.expect, got)
		}
	}
}

func Test预检代理码与真探针对齐(t *testing.T) {
	// 修 1.0 走查 P1① 的回归钉子：判定层必须拿探针真的会回的码说话。
	// systemProxy（checkup.go）回的是 "set" / "none" / "unsupported"，
	// 之前判定层比对的是自己编的 "proxy-set" —— 挂代理的提权用户被静默判成干净。
	cases := []struct {
		probe string
		want  string
	}{
		{"set", preLimited},         // 挂了代理：证据要打折
		{"none", preOK},             // 干净
		{"unsupported", preLimited}, // 读不到 ≠ 没挂：绝不把不知道当干净
	}
	for _, c := range cases {
		p := preProbeOK()
		p.proxy = func(context.Context) (string, map[string]any) { return c.probe, nil }
		v := runPrecheck(context.Background(), precheckArgs{}, time.Second, p)
		if v.Code != c.want {
			t.Errorf("代理探针回 %q 应判 %s，判了 %s", c.probe, c.want, v.Code)
		}
	}
}

func Test预检真探针不炸(t *testing.T) {
	// 默认探针在真机器上跑一遍：不管环境什么样，都该出三态之一，不炸不挂。
	v, err := doPrecheck(context.Background(), nil)
	if err != nil {
		t.Fatalf("真探针不该报错：%v", err)
	}
	verdict, ok := v.(ots.Verdict)
	if !ok {
		t.Fatalf("应回 ots.Verdict，实得 %T", v)
	}
	switch verdict.Code {
	case preOK, preLimited, preBlocked:
	default:
		t.Errorf("顶层码不在三态里：%s", verdict.Code)
	}
}
