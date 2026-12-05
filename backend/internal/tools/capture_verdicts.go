package tools

// ── 抓包判定（1.2 §P0：把「先给结论」延续到抓包层）──
//
// ★ 这一层只判**包里自己说过的东西**（明文包头、TLS 握手状态机、DNS 应答、端口、方向），
//   不猜内容、不做深度 DPI —— HTTPS 本来就看不到，硬解析是造假。
//   每条判定给判定码 + 证据数字 + 端点清单；句子由界面词典按码渲染。
//   样本太小（<2 条流）不出码：把「没证据」说成「干净」是在替现场撒谎。

import (
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"

	"net.yuhox.com/netkit/internal/flow"
)

// 抓包判定码（工具 Summary 的码表要逐条交代；界面上也按同一批码配句子）。
const (
	capVClean         = "capture-clean"          // 没判出任何要当心的情形
	capVPlainForm     = "capture-plain-form"     // 明文 HTTP 有表单提交/凭据特征
	capVTLSFail       = "capture-tls-fail"       // TLS ClientHello 之后被 RST
	capVDNSAnomaly    = "capture-dns-anomaly"    // 同域名多答案 / fake-ip 段应答
	capVUncommonPorts = "capture-uncommon-ports" // 连了常见集之外的端口
	capVInbound       = "capture-inbound"        // 有对端主动连进来的会话
)

// captureVerdict 是一条判定：码 + 一段能自己站住的证据 + 涉及的端点。
type captureVerdict struct {
	Code    string   `json:"code"`
	Count   int      `json:"count"`             // 命中的流数（或域名数/端口数，按码交代）
	Detail  string   `json:"detail"`            // 证据数字串（"3 流 · 2 域名"这种，界面原样印）
	Targets []string `json:"targets,omitempty"` // 涉及的端点/域名/端口
}

// commonPorts 判「常见端口」用。★ 名单宁短勿长：443/80 之外的「常见」会随现场变化，
// 这份名单只含最没有争议的那些 —— 不在名单里不等于有罪，只是「值得看一眼」。
var commonPorts = map[int]bool{
	20: true, 21: true, 22: true, 23: true, 25: true, 53: true,
	80: true, 123: true, 443: true, 554: true, 1935: true, 3389: true,
	1900: true, 5353: true, 3702: true, 5060: true, 8000: true, 8080: true,
}

// portOf "192.0.2.9:8443" → 8443；没有端口（无 TCP/UDP 或占位）返回 0。
func portOf(endpoint string) int {
	i := strings.LastIndex(endpoint, ":")
	if i < 0 {
		return 0
	}
	n, err := strconv.Atoi(endpoint[i+1:])
	if err != nil || n <= 0 || n > 65535 {
		return 0
	}
	return n
}

// captureVerdicts 从一张流表判出值得看一眼的情形。kept 是已按包数排序的流。
// ★ 判定每次快照重算而不是累积（学 Aggregator.Flows 的口径）：同一份状态必须算出同一组码。
func captureVerdicts(kept []*flow.Flow) []captureVerdict {
	if len(kept) < 2 {
		return nil // 样本太小：一两包的表什么都不敢说
	}
	var vs []captureVerdict

	// ① 明文 HTTP 里的表单/凭据特征：POST 或这一条流里有过被脱敏的凭据。
	//    只看包头与方法 —— 内容本来也看不到（抓包层的脱敏口径与此一致）。
	var plain []string
	for _, f := range kept {
		if f.App != "http" {
			continue
		}
		// 命中条件：报文里有 POST，或有一条报文带过被脱敏的凭据（Creds 计数在每条报文上）
		hit := false
		for _, m := range f.Messages {
			if m.Proto == "http" && (m.Method == "POST" || m.Creds > 0) {
				hit = true
				break
			}
		}
		if hit {
			plain = append(plain, endpointHost(f.B))
		}
	}
	if len(plain) > 0 {
		sort.Strings(plain)
		vs = append(vs, captureVerdict{Code: capVPlainForm, Count: len(plain),
			Detail:  fmt.Sprintf("%d 个明文 HTTP 目标带表单/凭据特征", len(plain)),
			Targets: uniqStrings(plain)})
	}

	// ② TLS 握手失败：ClientHello 自己喊了名字（SNI），随后这条会话被 RST ——
	//    「想握手被掐」与「根本没路」长得不一样。RST 是状态机记的，不是猜的。
	var tlsFail []string
	for _, f := range kept {
		if f.TCP != nil && len(f.ServerNames) > 0 && f.TCP.Handshake == flow.HSReset {
			tlsFail = append(tlsFail, endpointHost(f.B))
		}
	}
	if len(tlsFail) > 0 {
		vs = append(vs, captureVerdict{Code: capVTLSFail, Count: len(tlsFail),
			Detail:  fmt.Sprintf("%d 条 TLS 流在喊出域名之后被 RST", len(tlsFail)),
			Targets: uniqStrings(tlsFail)})
	}

	// ③ DNS 异常：同域名出现多个不同答案，或答案落在 fake-ip 段（198.18.0.0/15，
	//    判据与 net.precheck 同源 —— 两处必须同一把尺，混了就把人支去查两台不同的机器）。
	byDomain := map[string]map[string]bool{}
	for _, f := range kept {
		for _, m := range f.Messages {
			if m.Proto != "dns" || m.Kind != "response" || m.URI == "" {
				continue
			}
			set, ok := byDomain[m.URI]
			if !ok {
				set = map[string]bool{}
				byDomain[m.URI] = set
			}
			for _, fd := range m.Fields {
				if !strings.HasPrefix(fd.K, "答案 ") {
					continue
				}
				// 记录格式是「名字 类型 ttl=… Data」，末段才是地址
				parts := strings.Fields(fd.V)
				if len(parts) == 0 {
					continue
				}
				data := parts[len(parts)-1]
				if ip := net.ParseIP(data); ip != nil {
					set[data] = true
					if fakeIPNet.Contains(ip) {
						set["fake-ip:"+data] = true
					}
				}
			}
		}
	}
	var dnsDomains []string
	for dom, set := range byDomain {
		fake := false
		answers := map[string]bool{}
		for v := range set {
			if strings.HasPrefix(v, "fake-ip:") {
				fake = true
			} else {
				answers[v] = true
			}
		}
		if fake || len(answers) > 1 {
			dnsDomains = append(dnsDomains, dom)
		}
	}
	if len(dnsDomains) > 0 {
		sort.Strings(dnsDomains)
		vs = append(vs, captureVerdict{Code: capVDNSAnomaly, Count: len(dnsDomains),
			Detail:  fmt.Sprintf("%d 个域名的应答异常（多答案或落在 fake-ip 段）", len(dnsDomains)),
			Targets: dnsDomains})
	}

	// ④ 非常见端口：点名的尺是「这个端口的端点不是临时源端口、也不在常见集」——
	//    客户端的临时源端口（49152+）永远不点，方向拿不准也不影响这一把尺。
	var oddPorts []string
	seenPort := map[string]bool{}
	isEphemeral := func(p int) bool { return p >= 49152 && p <= 65535 }
	for _, f := range kept {
		if f.Proto != "tcp" && f.Proto != "udp" {
			continue
		}
		for _, ep := range []string{f.A, f.B} {
			p := portOf(ep)
			if p == 0 || commonPorts[p] || isEphemeral(p) {
				continue
			}
			if !seenPort[ep] {
				seenPort[ep] = true
				oddPorts = append(oddPorts, ep)
			}
		}
	}
	if len(oddPorts) > 0 {
		sort.Strings(oddPorts)
		vs = append(vs, captureVerdict{Code: capVUncommonPorts, Count: len(oddPorts),
			Detail:  fmt.Sprintf("%d 个端点落在常见端口集之外（值得看一眼，不等于有问题）", len(oddPorts)),
			Targets: oddPorts})
	}

	// ⑤ 有对端连进来：SYN 只见过从 B→A 的那一种 —— A 侧没喊过、B 侧喊了。
	//    对现场「谁在扫我/谁在推流给我」这一问，这是包里唯一能自己说话的证据。
	var inbound []string
	for _, f := range kept {
		if f.TCP != nil && f.TCP.Syn[1] > 0 && f.TCP.Syn[0] == 0 {
			inbound = append(inbound, f.A+" ← "+f.B)
		}
	}
	if len(inbound) > 0 {
		vs = append(vs, captureVerdict{Code: capVInbound, Count: len(inbound),
			Detail:  fmt.Sprintf("%d 条会话是对端主动连进来的（SYN 只见 B→A）", len(inbound)),
			Targets: inbound})
	}

	if len(vs) == 0 {
		vs = []captureVerdict{{Code: capVClean, Count: len(kept),
			Detail: fmt.Sprintf("%d 条流里没判出要当心的情形（样本内的实话说完，不等于链路绝对干净）", len(kept))}}
	}
	return vs
}

func endpointHost(ep string) string {
	if i := strings.LastIndex(ep, ":"); i > 0 {
		if net.ParseIP(ep[:i]) != nil {
			return ep[:i]
		}
	}
	return ep
}

func uniqStrings(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}
