package tools

// ── net.capture.tls：TLS 握手摘要（1.2 §P2 抓包深度）──
//
// ★ HTTPS 流在 net.capture.flows 上只有一行「按端口认成 https，解不动」，
// 现场最常问的「它连的是哪个名字」「握手成了没有」就埋在这行里。
// 这一格把带 SNI 的流单独列出来：域名、SNI 来路、TCP 握手状态、RST 次数、字节数。
//
// ★ 只取**公开的握手信息**：SNI 是客户端自己写在 ClientHello 里的明文，
// 握手状态与 RST 是 TCP 状态机数出来的 —— 都不是从加密里抠出来的。
// 不解证书、不做解密，也解不到：HTTPS 正文一个字节都看不到，这里也不假装看得到。
// 「SNI 说要连这个域名」不是「这条流真的属于这个域名」：想填什么填什么，只是声称。

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"net.yuhox.com/netkit/internal/flow"
	"net.yuhox.com/netkit/internal/ots"
)

// capture-tls-table：出了握手摘要表。
const capTLSTable = "capture-tls-table"

// tlsSNIBy 标 SNI 的来路。★ 现在这一格只有一种来源（ClientHello 里的 server_name），
// 但码要与「从 DNS 旁证补来的域名」「从证书抄来的名字」分得开 —— 将来加来源时不改表的形状。
const tlsSNIBy = "tls-sni"

var captureTLSTool = ots.Tool{
	Name:  "net.capture.tls",
	Class: ots.ClassRead,
	Summary: "把当前这一路抓包（或刚导入的文件）里**带 SNI**的 TLS 流列成一张握手摘要表：" +
		"客户端声称要连的域名、SNI 来路（tls-sni）、TCP 会话握手状态（established / syn / half-open / " +
		"reset / closed，原样）、RST 次数、包数与字节数。\n" +
		"★ 判定码：capture-tls-table = 出了表；capture-no-session = 手上没有一份能看的账。\n" +
		"★ 只取公开握手信息：SNI 与 TCP 状态都不是从加密里抠出来的 —— 不解证书、不做解密，" +
		"HTTPS 里的路径与参数一个字节都看不到。「喊出了域名之后被 RST」与" +
		"「连都没连上（只发 SYN）」在这一格是两种长得不一样的行。\n" +
		"★ SNI 是客户端的声称，不是证书校验结果；一条流没出现在这张表上，" +
		"只说明这份包里没看见 ClientHello（比如从会话中间开始抓的），不等于它没有域名。",
	Schema: json.RawMessage(`{
	  "type": "object",
	  "additionalProperties": false,
	  "properties": {
	    "host": {"type": "string",
	      "description": "只看这一个域名（与 SNI 完全相等，或以它结尾的子域名，大小写不敏感）。"}
	  }
	}`),
	Invoke: captureTLSView,
}

type captureTLSArgs struct {
	Host string `json:"host,omitempty"`
}

func captureTLSView(ctx context.Context, raw json.RawMessage) (any, error) {
	var a captureTLSArgs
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
	rows, flowCount := captureTLSRows(led, host)
	shown := rows
	truncated := 0
	if len(rows) > capDefaultDetailRows {
		shown = rows[:capDefaultDetailRows]
		truncated = len(rows) - capDefaultDetailRows
	}
	resets := 0
	pending := 0
	for _, r := range rows {
		switch r["handshake"] {
		case string(flow.HSReset):
			resets++
		case string(flow.HSSyn), string(flow.HSSplit):
			pending++
		}
	}
	v := map[string]any{
		"host":      a.Host,
		"rowCount":  len(rows),
		"shown":     len(shown),
		"rows":      shown,
		"flowCount": flowCount,
	}
	var note strings.Builder
	note.WriteString(fmt.Sprintf("%d 条带 SNI 的 TLS 流，列成 %d 行。", flowCount, len(rows)))
	if resets > 0 {
		note.WriteString(fmt.Sprintf("\n★ %d 行 handshake=reset：喊出域名之后被 RST —— "+
			"想握手被掐（被准入策略挡、对端拒、半道有人插包），与「根本没路」是两种情形。", resets))
	}
	if pending > 0 {
		note.WriteString(fmt.Sprintf("\n%d 行握手没走完（syn / half-open）：SYN 发了没有回，或回了没人确认。", pending))
	}
	if truncated > 0 {
		note.WriteString(fmt.Sprintf("\n★ 只列了前 %d 行，还有 %d 行（用 host 收窄再问一次）。",
			capDefaultDetailRows, truncated))
	}
	note.WriteString("\n★ 这里只有公开握手信息（SNI 与 TCP 状态）：不解证书、不做解密，" +
		"HTTPS 正文一个字节都看不到。SNI 是客户端自己声称的名字，不是校验结果。")
	return ots.Verdict{Code: capTLSTable, Values: v, Note: note.String()}, nil
}

// captureTLSRows 收 ServerNames 非空的流，一个 SNI 一行。
// ★ 排序按字节数从多到少（同 capture.flows 的「最忙在上」口径），
// 同数按域名定序，两次刷新不跳行。
func captureTLSRows(led *captureLedger, host string) (rows []map[string]any, flowCount int) {
	type row struct {
		m map[string]any
		n int
	}
	var out []row
	for _, fl := range led.table.Flows() {
		if len(fl.ServerNames) == 0 {
			continue
		}
		matched := false
		for _, sni := range fl.ServerNames {
			if host != "" && !sniMatches(sni, host) {
				continue
			}
			matched = true
			m := map[string]any{
				"domain":    sni,
				"sniBy":     tlsSNIBy,
				"endpoints": fl.A + " → " + fl.B,
				"packets":   fl.Packets,
				"bytes":     fl.Bytes,
			}
			// 握手状态原样给（空 = 这一段里没见到 SYN，起点不明）。
			hs := ""
			rst := 0
			if fl.TCP != nil {
				hs = string(fl.TCP.Handshake)
				rst = fl.TCP.Rst[0] + fl.TCP.Rst[1]
			}
			m["handshake"] = hs
			m["rst"] = rst
			if len(fl.ALPN) > 0 {
				m["alpn"] = fl.ALPN
			}
			out = append(out, row{m: m, n: fl.Packets})
		}
		if matched {
			flowCount++
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].n != out[j].n {
			return out[i].n > out[j].n
		}
		return out[i].m["domain"].(string) < out[j].m["domain"].(string)
	})
	rows = make([]map[string]any, 0, len(out))
	for _, r := range out {
		rows = append(rows, r.m)
	}
	return rows, flowCount
}

func sniMatches(sni, host string) bool {
	sni = strings.ToLower(strings.TrimSpace(sni))
	return sni == host || strings.HasSuffix(sni, "."+host)
}
