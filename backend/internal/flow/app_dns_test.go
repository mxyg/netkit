package flow

// DNS 头解析的钉子。
//
// ★ flags 在头的第 2–3 字节：QR/opcode/AA/TC 在 flags[0]，rcode 在 flags[1] 低四位。
// 之前从 b[0]/b[1]（事务号的两个字节）读 QR 与 opcode，大多数应答被误判成问题，
// 「同域名多答案」「rcode」这些判定就永远不出声 —— 这一格用「事务号高字节带 0x80
// 的查询」钉住：它过去会被误判成应答，现在必须是查询。

import (
	"encoding/binary"
	"testing"
)

func dnsProbeMsg(t *testing.T, id uint16, f0, f1 byte, name string) *dnsMsg {
	t.Helper()
	b := make([]byte, 12)
	binary.BigEndian.PutUint16(b[0:2], id)
	b[2], b[3] = f0, f1
	binary.BigEndian.PutUint16(b[4:6], 1)
	b = append(b, dnsProbeName(name)...)
	b = binary.BigEndian.AppendUint16(b, 1) // A
	b = binary.BigEndian.AppendUint16(b, 1) // IN
	m, err := parseDNS(b)
	if m == nil {
		t.Fatalf("parseDNS 解不动：%v", err)
	}
	return m
}

func dnsProbeName(name string) []byte {
	var b []byte
	start := 0
	for i := 0; i <= len(name); i++ {
		if i == len(name) || name[i] == '.' {
			b = append(b, byte(i-start))
			b = append(b, name[start:i]...)
			start = i + 1
		}
	}
	return append(b, 0)
}

func TestDNS头的问题与应答不许认反(t *testing.T) {
	// 事务号高字节带 0x80 的查询：flags[0] 才是 QR 的家，不许拿事务号当标志位。
	q := dnsProbeMsg(t, 0xABCD, 0x01, 0x00, "cam.example.com")
	if q.response {
		t.Errorf("flags[0]=0x01 的报文被判成了应答 —— 事务号 0xABCD 的高字节不是 QR 位")
	}
	if q.opcode != 0 {
		t.Errorf("opcode=%d，应为 0（标准查询）", q.opcode)
	}
	// 应答：QR=1、rcode=3（NXDOMAIN），事务号随便。
	r := dnsProbeMsg(t, 0x1234, 0x81, 0x80|3, "cam.example.com")
	if !r.response {
		t.Error("flags[0]=0x81 的报文没被判成应答")
	}
	if r.rcode != 3 {
		t.Errorf("rcode=%d，应为 3", r.rcode)
	}
	// TC 位：回包被截的那一格靠它说话。
	tc := dnsProbeMsg(t, 0x1234, 0x82, 0x80, "cam.example.com")
	if !tc.flagTC {
		t.Error("flags[0]=0x82 没读出 TC 位")
	}
}
