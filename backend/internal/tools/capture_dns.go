package tools

// ── net.capture.dns：抓包里的 DNS/mDNS 问答明细（1.2 §P2 抓包深度）──
//
// ★ net.capture.flows 那张表按流说话，DNS 的问题横跨「设备问谁」那一格：
// 「这台相机到底把平台域名解成了什么」「谁给它答的」「问了多久才答」
// 三问要按**问答对**看，按流看只会得到「这条 UDP 流上有 14 包」。
// 这一格把问与答配成对，一问多答就一答一行 —— 多答案本身就是要盯的情形
// （判定口径与 capture_verdicts.go 的 capture-dns-anomaly 同一把尺）。
//
// ★ 只读流表里已经解好的报文，不重新拆包、不发起任何查询：
// 表里没有的 DNS 报文这一格也说不出 —— 那是抓包口径的事，不是这张表的毛病。

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"net.yuhox.com/netkit/internal/flow"
	"net.yuhox.com/netkit/internal/ots"
)

// capture-dns-table：出了问答表（哪怕 0 行 —— 「这份账里没有 DNS 报文」
// 也是对这份来源的一个说法，与 capture-no-session「手上根本没账」分开）。
const capDNSTable = "capture-dns-table"

const (
	capDefaultDetailRows = 100
	capMaxDetailRows     = 2000
)

var captureDNSTool = ots.Tool{
	Name:  "net.capture.dns",
	Class: ots.ClassRead,
	Summary: "把当前这一路抓包（或刚导入的文件）里的 DNS 与 mDNS 报文配成问答表：" +
		"每个答案一行 —— 域名、记录类型（A/AAAA/PTR/…）、问题方、应答方、答案值、" +
		"rcode，以及问与答两个报文时刻的差（解析耗时的估算）。\n" +
		"★ 判定码：capture-dns-table = 出了表（行数在 values.rowCount，没收到 DNS 报文时也回它并明说）；" +
		"capture-no-session = 手上没有一份能看的账。\n" +
		"★ 同一域名出现了多个不同答案的行会标 anomaly=true（与 capture-dns-anomaly 同一把尺）：" +
		"劫持、污染、内网指路、fake-ip 都长这个样子。\n" +
		"★ 只读抓到的报文：没问到的、被环剪掉的、不在抓包时段里的，这一格说不出 ——" +
		"「表里没有」不等于「没人问过」。想主动问一台服务器，用 net.dns.query。",
	Schema: json.RawMessage(`{
	  "type": "object",
	  "additionalProperties": false,
	  "properties": {
	    "host": {"type": "string",
	      "description": "只看这一个域名（完全相等，或以它结尾的子域名，大小写不敏感）。设备只连一个平台的时候用它把表收干净。"}
	  }
	}`),
	Invoke: captureDNSView,
}

type captureDNSArgs struct {
	Host string `json:"host,omitempty"`
}

// dnsQA 是一对问答（或一问没等到答、或一答没见到问）攒下来的账。
type dnsQA struct {
	domain    string
	qtype     string
	asker     string // 问题方（应答方在流表上的另一端；响应先到时这一格空着，不猜）
	answerer  string
	at        time.Time // 问的时刻；没见到问时用答的时刻
	answered  bool
	latencyMs int64
	rcode     int
	answers   []string // 每条答案的值（一答一行）
}

func captureDNSView(ctx context.Context, raw json.RawMessage) (any, error) {
	var a captureDNSArgs
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &a); err != nil {
			return nil, ots.Errf(ots.ErrInvalidArgument, "参数不是合法 JSON：%s", err)
		}
	}
	host := strings.ToLower(strings.TrimSpace(a.Host))
	led := currentLedger()
	if led == nil {
		return ots.Verdict{Code: capNothing, Values: map[string]any{},
			Note: "手上没有一份能看的账：先 net.capture.start 抓一路，或者 net.capture.open 打开一个文件"}, nil
	}
	rows, rowCount := captureDNSRows(led, host)
	shown := rows
	truncated := 0
	if len(rows) > capDefaultDetailRows {
		shown = rows[:capDefaultDetailRows]
		truncated = len(rows) - capDefaultDetailRows
	}
	anomalies := dnsAnomalousDomains(rows)
	v := map[string]any{
		"host":      a.Host,
		"rowCount":  rowCount,
		"shown":     len(shown),
		"rows":      shown,
		"anomalies": anomalies,
	}
	var note strings.Builder
	note.WriteString(fmt.Sprintf("%d 条 DNS/mDNS 问答，列出前 %d 行（每条答案一行）。",
		rowCount, len(shown)))
	if rowCount == 0 {
		if host != "" {
			note.Reset()
			note.WriteString("这份账里没有匹配 " + host + " 的 DNS/mDNS 报文。" +
				"★ 不是链路上没人问：要么这些问答不在抓包时段里，要么被 host 筛掉了（去掉再问一次）。")
		} else {
			note.WriteString("这份账里没有 DNS/mDNS 报文：解析要么走了缓存、要么是 DoH/DoT（在 443 里），" +
				"要么就没发生。看「连了谁」改问 net.capture.tls —— SNI 是另一条明文来路。")
		}
	}
	if len(anomalies) > 0 {
		note.WriteString(fmt.Sprintf("\n★ %d 个域名有多个不同答案（行上已标 anomaly=true）：%s ——"+
			"劫持、污染、内网指路、fake-ip 都长这个样子，先问清这台机器的解析器是哪一台。",
			len(anomalies), strings.Join(anomalies, "、")))
	}
	if n := dnsUnanswered(rows); n > 0 {
		note.WriteString(fmt.Sprintf("\n其中 %d 问发出后没等到答：对端没回、被丢、或答在抓包窗口之外 ——"+
			"和「答了但答错」是两种病。", n))
	}
	if truncated > 0 {
		note.WriteString(fmt.Sprintf("\n★ 只列了前 %d 行，还有 %d 行（用 host 收窄再问一次）。",
			capDefaultDetailRows, truncated))
	}
	note.WriteString("\n★ 耗时是「问与答两个报文时刻的差」的估算：同流不同路、重传、缓存都算不进去，" +
		"拿它比量级，别拿它当 RTT。")
	return ots.Verdict{Code: capDNSTable, Values: v, Note: note.String()}, nil
}

// captureDNSRows 走流表，把 DNS/mDNS 报文配成问答行。
// ★ 配对按 DNS 事务号（Message.Seq）在同一条流内做：跨流配对是把两台设备的
// 账记到一张头上，宁可承认配不上（asker 空着）也不硬凑。
func captureDNSRows(led *captureLedger, host string) (rows []map[string]any, rowCount int) {
	var qas []*dnsQA
	for _, fl := range led.table.Flows() {
		pending := map[string]*dnsQA{}
		for _, m := range fl.Messages {
			if m.Proto != "dns" && m.Proto != "mdns" {
				continue
			}
			if m.URI == "" {
				continue
			}
			dom := strings.ToLower(m.URI)
			if host != "" && dom != host && !strings.HasSuffix(dom, "."+host) {
				continue
			}
			if m.Kind == "query" {
				q := &dnsQA{
					domain:   m.URI,
					qtype:    orQuestionType(m.Method),
					asker:    flowEndpoint(fl, m.Dir),
					answerer: flowEndpoint(fl, otherDir(m.Dir)),
					at:       m.At,
				}
				qas = append(qas, q)
				if m.Seq != "" {
					pending[m.Seq] = q
				}
				continue
			}
			// response：配到问包就记耗时，配不到也照样出表（抓包从中间开始是常态）。
			q, ok := pending[m.Seq]
			if ok {
				delete(pending, m.Seq)
				q.answered = true
				if m.At.After(q.at) {
					q.latencyMs = m.At.Sub(q.at).Milliseconds()
				}
			} else {
				q = &dnsQA{domain: m.URI, qtype: orQuestionType(m.Method),
					answerer: flowEndpoint(fl, m.Dir), at: m.At, answered: true}
				qas = append(qas, q)
			}
			q.rcode = dnsRcodeOf(m)
			for _, fd := range m.Fields {
				if !strings.HasPrefix(fd.K, "答案 ") {
					continue
				}
				if data := dnsAnswerData(fd.V); data != "" {
					q.answers = append(q.answers, data)
				}
			}
		}
	}
	sort.SliceStable(qas, func(i, j int) bool { return qas[i].at.Before(qas[j].at) })
	rows = make([]map[string]any, 0, len(qas))
	for _, q := range qas {
		if len(q.answers) == 0 {
			row := dnsRow(q, "")
			row["answer"] = ""
			rows = append(rows, row)
			continue
		}
		for _, ans := range q.answers {
			rows = append(rows, dnsRow(q, ans))
		}
	}
	return rows, len(rows)
}

func dnsRow(q *dnsQA, answer string) map[string]any {
	m := map[string]any{
		"domain":   q.domain,
		"type":     q.qtype,
		"asker":    q.asker,
		"answerer": q.answerer,
		"answered": q.answered,
		"anomaly":  false,
	}
	// ★ rcode 与耗时只在真的等到答之后才有意义：没答的一行填 0 会被人读成 NOERROR。
	if q.answered {
		m["rcode"] = q.rcode
		m["latencyMs"] = q.latencyMs
	}
	if answer != "" {
		m["answer"] = answer
	}
	return m
}

// dnsAnomalousDomains 同域名多个不同答案：与 capture_verdicts.go 的归组同一把尺。
func dnsAnomalousDomains(rows []map[string]any) []string {
	byDomain := map[string]map[string]bool{}
	for _, r := range rows {
		if a, _ := r["answer"].(string); a == "" {
			continue
		}
		dom, _ := r["domain"].(string)
		dom = strings.ToLower(dom)
		set, ok := byDomain[dom]
		if !ok {
			set = map[string]bool{}
			byDomain[dom] = set
		}
		if a, _ := r["answer"].(string); a != "" {
			set[a] = true
		}
	}
	var out []string
	for dom, set := range byDomain {
		if len(set) > 1 {
			for i := range rows {
				if d, _ := rows[i]["domain"].(string); strings.EqualFold(d, dom) {
					rows[i]["anomaly"] = true
				}
			}
			out = append(out, dom)
		}
	}
	sort.Strings(out)
	return out
}

func dnsUnanswered(rows []map[string]any) int {
	n := 0
	for _, r := range rows {
		if answered, _ := r["answered"].(bool); !answered {
			n++
		}
	}
	return n
}

// dnsRcodeOf 从报文自己的判定码里取 rcode（flow 层把非零 rcode 记成 dns-rcode-N）。
func dnsRcodeOf(m flow.Message) int {
	for _, f := range m.Findings {
		if s, ok := strings.CutPrefix(f.Code, "dns-rcode-"); ok {
			if n, err := strconv.Atoi(s); err == nil {
				return n
			}
		}
	}
	return 0
}

// dnsAnswerData 取答案的值。flow 层的答案格式是「名字 类型 ttl=… 值」，末段是值。
func dnsAnswerData(v string) string {
	parts := strings.Fields(v)
	if len(parts) == 0 {
		return ""
	}
	return parts[len(parts)-1]
}

func orQuestionType(t string) string {
	if t == "" {
		return "TYPE0"
	}
	return t
}

func otherDir(dir int) int {
	if dir == 0 {
		return 1
	}
	return 0
}

// flowEndpoint 「这一方向上的那一端」。dir 0 = A→B，1 = B→A。
func flowEndpoint(fl *flow.Flow, dir int) string {
	if dir == 0 {
		return fl.A
	}
	return fl.B
}
