package tools

// ── net.capture.targets ──
//
// ★ 原来的 net.capture.flows 答的是「这一条流怎么样」，而「这个小程序连的是哪台服务器」
//   问的是「这段时间本机一共连过谁」。两件事不共用一张表：一张流表上几十条 443，
//   人得自己把域名、DNS 问名、IP 一条条对起来，对漏了还不知道漏了。
//
// ★ 这一格只做被动观测，不做任何主动探测。它把三类本来散在各处的证据收成一张清单：
//     ① TLS ClientHello 里的 SNI（明文的域名，见 internal/flow/app_tls.go）
//     ② DNS 应答里的 域名 → IP（本机问过的名字，以及它们解到了哪）
//     ③ 明文 HTTP 的 Host 头
//   三条都不许互相冒充：证据来源逐条写出来，人自己判断哪一格能信。
//
// ★ 更要把话说在前面，免得这张表被当成「接口清单」：
//   HTTPS 里的接口路径、参数、返回内容全是加密的，抓包一个字节也看不到。
//   抓包也不记进程号，不能断言哪一条流属于哪个小程序 —— 那要用时间段和
//   net.port.process / 本机连接表去对。表里没有域名，也不等于这条流没有域名
//   （系统 DNS 缓存、DoH、连接复用都会让这份包里看不见它）。

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	"net.yuhox.com/netkit/internal/flow"
	"net.yuhox.com/netkit/internal/ots"
)

const capTargets = "capture-targets"

const (
	capTargetsDefaultLimit = 60
	capTargetsMaxLimit     = 500
)

type captureTargetsArgs struct {
	Limit     int    `json:"limit,omitempty"`
	NamedOnly bool   `json:"namedOnly,omitempty"`
	Host      string `json:"host,omitempty"`
}

var captureTargetsTool = ots.Tool{
	Name:  "net.capture.targets",
	Class: ots.ClassRead,
	Summary: "把这一路抓包（或 net.capture.open 导入的文件）汇总成一张「本机这段时间连过哪些外部地址」的清单：" +
		"按域名／IP 聚合，给出端口、包数、首末时刻、关联哪几条流，以及这个域名是**从哪儿认出来的**" +
		"（TLS 的 SNI / DNS 应答 / 明文 HTTP 的 Host，三种证据分开标）。另外单列这段时间本机问过的域名。\n" +
		"★ 抓包是被动观测：HTTPS 里的接口路径、参数、返回内容都看不到，这张表给不出接口地址；" +
		"SNI 只是客户端自己写在握手里的名字，不是证书校验结果。\n" +
		"★ 抓包不记录进程号，不能断言某一条属于哪个小程序；用抓包时间段与 net.port.process 去对齐。\n" +
		"★ 表与 net.capture.flows 同一套脱敏口径，凭据只留「带没带、多长」。",
	Schema: json.RawMessage(`{
	  "type": "object",
	  "additionalProperties": false,
	  "properties": {
	    "limit": {"type": "integer", "minimum": 1, "maximum": 500,
	      "description": "最多列几个目标，默认 60，按包数从多到少。只列前 N 个会另外写明还有多少没列。"},
	    "namedOnly": {"type": "boolean",
	      "description": "true = 只列认出域名的目标。★ 勾掉它不等于剩下的流没有域名，只是这份包里没看见证据。"},
	    "host": {"type": "string", "description": "只看域名或 IP 里带这一串的目标。"}
	  }
	}`),
	Invoke: captureTargetsView,
}

func captureTargetsView(ctx context.Context, raw json.RawMessage) (any, error) {
	var a captureTargetsArgs
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &a); err != nil {
			return nil, ots.Errf(ots.ErrInvalidArgument, "参数不是合法 JSON：%s", err)
		}
	}
	if a.Limit < 0 || a.Limit > capTargetsMaxLimit {
		return nil, ots.Errf(ots.ErrInvalidArgument, "limit 只能在 1–%d 之间", capTargetsMaxLimit)
	}
	want := a.Limit
	if want == 0 {
		want = capTargetsDefaultLimit
	}
	led := currentLedger()
	if led == nil {
		return ots.Verdict{Code: capNothing, Values: map[string]any{},
			Note: "手上没有一份能看的账：先 net.capture.start 抓一路，或者 net.capture.open 打开一个文件"}, nil
	}
	all := led.table.Flows()
	questions, byIP := dnsNameEvidence(all)
	rows, kept, used := targetRows(all, byIP, a.NamedOnly, strings.TrimSpace(a.Host), localAddressSet())

	v := captureLedgerValues(led)
	v["targetCount"] = len(kept)
	v["flowCount"] = used
	v["dnsQuestions"] = questions
	note := fmt.Sprintf("%d 条流里归出 %d 个外部目标", used, len(kept))
	if len(questions) > 0 {
		note += fmt.Sprintf("，这段时间本机问过 %d 个域名", len(questions))
	}
	shown := rows
	if len(shown) > want {
		shown = shown[:want]
		note += fmt.Sprintf("。★ 只列了包数最多的前 %d 个，还有 %d 个没列出来（把 limit 调大或者用 host 筛）",
			want, len(rows)-want)
	}
	v["targets"] = shown
	// ★ 判定先行（1.2）：目标清单页同样先给「值得看一眼的情形」（与流表同一套判定码）——
	//   「它连的是谁」的剧本报告经由这一步自动带上抓包层结论。
	//   判定吃**全部流**而不是筛过的目标聚合：host/namedOnly 筛掉的部分不改变判定的事实基础。
	if vd := captureVerdicts(all); vd != nil {
		v["verdicts"] = vd
	}

	note += "。\n★ 抓包看不到 HTTPS 里的接口路径、参数与返回内容：这里给的是**域名与 IP:端口**，不是接口地址。" +
		"要拿接口路径得看小程序包、开发者工具的网络面板或服务端日志。\n" +
		"★ 抓包不记录进程号，不能断言哪一条属于哪个小程序：把抓包时间段与 net.port.process / 本机连接表对齐再下结论。\n" +
		"★ 名字的三个来路分开标了（tls-sni / dns-answer / http-host）：SNI 是客户端自己声称的名字，不是证书校验结果。\n" +
		"★ 目标取每条流的 B 端（TCP 上 SYN 的发起方在 A）；若 B 是本机地址就改用 A 端并标 endpointFlipped=true，两端都是本机的回环流不算外部目标。标了 directionKnown=false 的是从会话中间开始抓的。\n" +
		"★ 没有域名只说明这一份包里没看见 SNI 或 DNS（系统缓存、DoH、连接复用都会这样），不代表这条流没有域名。"
	if led.partialRead {
		note += "\n★ 这份文件只读了前面一段就停了，下面所有结论只对读到的那一段成立。"
	}
	if led.stopWhy == capWhyMaxBytes {
		note += "\n★ 这一路是**到了文件大小上限**停的，不是链路没流量了：后面的包没进来。"
	}
	if len(kept) == 0 {
		note = "这一个目标都没归出来。★ 先看是不是被 namedOnly / host 筛光了；" +
			"也可能是这份包里一个包都没有（去 net.capture.status 问一眼）。\n" + note
	}
	return ots.Verdict{Code: capTargets, Values: v, Note: note}, nil
}

// dnsNameEvidence 从 DNS/mDNS 报文里收两样东西：
//   - 问过的名字（问题段），单列给界面看 —— 小程序一启动问了谁，往往比流表更直白；
//   - 应答里 域名→IP 的对应，用来给那些没带 SNI 的流补上名字。
//
// ★ 只认 A / AAAA 应答里的地址：CNAME 的最后一截也是个名字，硬当 IP 收进来
//
//	就会把「别名」贴到一台不相干的机器上。
func dnsNameEvidence(fls []*flow.Flow) ([]string, map[string]string) {
	queried := map[string]bool{}
	byIP := map[string]string{}
	for _, fl := range fls {
		for _, m := range fl.Messages {
			if m.Proto != "dns" && m.Proto != "mdns" {
				continue
			}
			if m.URI != "" && m.Kind != "response" {
				queried[m.URI] = true
			}
			if m.Kind != "response" || m.URI == "" {
				continue
			}
			for _, fd := range m.Fields {
				if !strings.HasPrefix(fd.K, "答案") {
					continue
				}
				parts := strings.Fields(fd.V)
				if len(parts) < 4 || (parts[1] != "A" && parts[1] != "AAAA") {
					continue
				}
				ip := parts[len(parts)-1]
				if net.ParseIP(ip) == nil {
					continue
				}
				if _, have := byIP[ip]; !have {
					byIP[ip] = m.URI
				}
			}
		}
	}
	names := make([]string, 0, len(queried))
	for n := range queried {
		names = append(names, n)
	}
	sort.Strings(names)
	return names, byIP
}

// targetAgg 是一个目标（域名或 IP）在整张表上凑出来的那几格。
type targetAgg struct {
	Name     string
	IPs      map[string]bool
	Ports    map[int]bool
	Evidence map[string]bool
	Keys     []string
	Flows    int
	Packets  int
	Bytes    int
	First    time.Time
	Last     time.Time
	Crypto   bool
	DirKnown bool
	Flipped  bool // 这一组里至少有一条流的 B 端是本机，目标改取了 A 端
}

// localAddressSet 收本机网卡上的地址，用来判断一条流哪一端是自己。
// ★ 拿不到就返回空集合：这时候工具退回「只认 B 端」的老口径，不假装认得出来。
func localAddressSet() map[string]bool {
	out := map[string]bool{}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return out
	}
	for _, a := range addrs {
		ip, _, err := net.ParseCIDR(a.String())
		if err != nil {
			continue
		}
		out[ip.String()] = true
	}
	return out
}

// targetRows 按「有名字用名字，没名字用 IP」聚合，按包数从多到少排。
// ★ 抽成纯函数是为了能拿造好的流表直接验，不必真去碰这台机器有没有抓包权限。
func targetRows(fls []*flow.Flow, byIP map[string]string, namedOnly bool, host string, locals map[string]bool) ([]map[string]any, []*targetAgg, int) {
	agg := map[string]*targetAgg{}
	used := 0
	for _, fl := range fls {
		if fl.Proto != "tcp" && fl.Proto != "udp" {
			continue // ARP / ICMP 没有「服务地址」这一说
		}
		aIP, aPort := endpointParts(fl.A)
		bIP, bPort := endpointParts(fl.B)
		ip, port := bIP, bPort
		flipped := false
		if locals[bIP] && !locals[aIP] {
			// ★ 抓包从会话中间开始时，头一个包可能是服务端先发的，A/B 会反过来。
			//   照抄 B 就会把「本机」列成一个外部目标 —— 那一档在真抓包里能占掉半张表。
			ip, port = aIP, aPort
			flipped = true
		}
		if ip == "" || strings.Contains(ip, "#") || (locals[aIP] && locals[bIP]) {
			continue // 两端都是本机：回环流量，不是外部目标
		}
		used++

		names := map[string]string{}
		for _, n := range fl.ServerNames {
			names[n] = "tls-sni"
		}
		if n, ok := byIP[ip]; ok && n != "" {
			if _, have := names[n]; !have {
				names[n] = "dns-answer"
			}
		}
		for _, m := range fl.Messages {
			if m.Proto != "http" && m.Proto != "soap" {
				continue
			}
			for _, fd := range m.Fields {
				if !strings.EqualFold(fd.K, "Host") {
					continue
				}
				h, _ := endpointParts(fd.V)
				if h == "" {
					h = fd.V
				}
				if h != "" {
					if _, have := names[h]; !have {
						names[h] = "http-host"
					}
				}
			}
		}

		// 一条流上若有多个名字（SNI 与 DNS 指的不一致），按名字各归一份，
		// 不替人挑一个「更像真的」：这种不一致本身就是一条要给人看的线索。
		keys := make([]string, 0, len(names)+1)
		for n := range names {
			keys = append(keys, n)
		}
		if len(keys) == 0 {
			keys = append(keys, ip)
		}
		sort.Strings(keys)
		for _, k := range keys {
			ev, named := names[k]
			if namedOnly && !named {
				continue
			}
			if host != "" && !strings.Contains(k, host) && !strings.Contains(ip, host) {
				continue
			}
			t := agg[k]
			if t == nil {
				t = &targetAgg{IPs: map[string]bool{}, Ports: map[int]bool{},
					Evidence: map[string]bool{}, DirKnown: true}
				if named {
					t.Name = k
				}
				agg[k] = t
			}
			t.IPs[ip] = true
			if port > 0 {
				t.Ports[port] = true
			}
			if named {
				t.Evidence[ev] = true
			}
			t.Flows++
			if flipped {
				t.Flipped = true
			}
			t.Packets += fl.Packets
			t.Bytes += fl.Bytes
			if !fl.First.IsZero() && (t.First.IsZero() || fl.First.Before(t.First)) {
				t.First = fl.First
			}
			if fl.Last.After(t.Last) {
				t.Last = fl.Last
			}
			if port == 443 || port == 8443 || len(fl.ServerNames) > 0 {
				t.Crypto = true
			}
			if fl.Proto == "tcp" && (fl.TCP == nil || fl.TCP.Handshake == flow.HSNone) {
				t.DirKnown = false
			}
			if len(t.Keys) < 20 {
				t.Keys = append(t.Keys, fl.Key)
			}
		}
	}

	list := make([]*targetAgg, 0, len(agg))
	for _, t := range agg {
		list = append(list, t)
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].Packets != list[j].Packets {
			return list[i].Packets > list[j].Packets
		}
		return strings.Join(sortedIPs(list[i].IPs), ",") < strings.Join(sortedIPs(list[j].IPs), ",")
	})

	rows := make([]map[string]any, 0, len(list))
	for _, t := range list {
		ips := sortedIPs(t.IPs)
		ports := sortedPorts(t.Ports)
		ev := make([]string, 0, len(t.Evidence))
		for e := range t.Evidence {
			ev = append(ev, e)
		}
		sort.Strings(ev)
		m := map[string]any{
			"ips":             ips,
			"ports":           ports,
			"evidence":        ev,
			"flows":           t.Flows,
			"packets":         t.Packets,
			"bytes":           t.Bytes,
			"encrypted":       t.Crypto,
			"directionKnown":  t.DirKnown,
			"endpointFlipped": t.Flipped,
			"flowKeys":        t.Keys,
		}
		if t.Name != "" {
			m["name"] = t.Name
			m["address"] = t.Name + "（" + strings.Join(ips, "、") + "）"
		} else {
			m["address"] = strings.Join(ips, "、")
		}
		if !t.First.IsZero() {
			m["first"] = t.First.Format(time.RFC3339)
		}
		if !t.Last.IsZero() {
			m["last"] = t.Last.Format(time.RFC3339)
		}
		rows = append(rows, m)
	}
	return rows, list, used
}

// endpointParts 拆 "1.2.3.4:443" / "[2001:db8::1]:443"；拆不动就当整串是地址、端口 0。
func endpointParts(s string) (ip string, port int) {
	if h, p, err := net.SplitHostPort(s); err == nil {
		n, _ := strconv.Atoi(p)
		return strings.Trim(h, "[]"), n
	}
	return s, 0
}

func sortedIPs(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func sortedPorts(m map[int]bool) []int {
	out := make([]int, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Ints(out)
	return out
}
