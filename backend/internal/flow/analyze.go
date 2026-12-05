package flow

// 从「一份抓包」到「一张表」的入口：导入已有 pcapng 与实时抓包走同一张表。
//
// ★ 为什么两边必须共用：现场拿到的文件大半不是本机抓的（同事用 tcpdump 抓的、
//   摄像头导出的一段、Wireshark 转出来的），而「这一条流丢了几包」这句结论
//   不该因为包是从磁盘上读的还是从网卡上接的就换一套算法。
//   两套口径迟早会给出两个数，那时候这张表连自己都不如。
//
// 这一层只认 capture 交出来的那几格（口序号、时刻、字节、线上长度）。
// 链路类型按**口**查，不按包上写的查：pcapng 里链路类型本来就是口的属性，
// 一个文件里同一口的包换了链路类型是文件坏了，不是要支持的事。

import (
	"fmt"
	"io"
	"sort"
	"strconv"

	"net.yuhox.com/netkit/internal/capture"
)

// Table 是一张正在攒的表：聚合器 + 口表 + 这一份来源自己的毛病。
//
// 「这一份来源自己的毛病」必须单独攒：没带时刻、口表里没有这一号、包被截过 ——
// 这三种都不是某一条流的问题，是整张表的口径问题，
// 混进某一条流的判定里，看的人就会去查那台机器。
type Table struct {
	a        *Aggregator
	ifaces   []capture.Interface
	byReason map[string]int
	noStamp  int // 没带时刻的包数
	badIface int // 口序号在口表里找不到的包数
	total    int
	// 被剪过的包单独记：整表口径要说的是「剪到多少字节」，不是「每一种线上长度各来了一包」。
	//
	// ★ 为什么不按「线上多少字节」当键去攒：那一种键每一号包都可能不一样
	//   （Windows pktmon 默认只带 128 字节回来，一份文件能给出上千种线上长度），
	//   报告会被它撑成一条读不完的长串，而它想说的只有一句「带回来的都剪到 X 字节了」。
	truncated int
	truncAt   map[int]int // 带回来的长度 → 包数（这一种键一个文件里就几号）
	truncWire int         // 线上最长的那一种：差多少要说出来，才知道 snaplen 该调到哪

	// ★ 时间桶（1.2 抓包时间线）：每 2 秒一格的包数与字节 ——「什么时候开始卡」要有得看。
	//   在 Add（见到的每一个包）里记，而不是事后从流表推：流的 First/Last 是两个时刻，
	//   中间的形状全被抹平了，推出来的是编造。方向在这里不猜 —— 上/下行分开的账看单条流。
	buckets    map[int64]*Bucket
	bucketSec  int64
	noStampTap bool // 真的因为「没时刻」漏记过包（给时间线那一格的口径）
}

// Bucket 一格时间账：2 秒内的包数与线上字节（WireLen 才是线上真实体积，剪过的按剪后算，口径写进工具说明）。
type Bucket struct {
	Start   int64 `json:"start"` // Unix 秒，桶对齐到 2 秒边界
	Packets int   `json:"packets"`
	Bytes   int   `json:"bytes"` // 线上长度（OrigLen；剪过的按 len(Data)）
}

// BucketSec 时间桶的宽度（秒）。工具层的时间线说明也用这一个数 —— 两处必须同一把尺。
const BucketSec int64 = 2

func (t *Table) tapBucket(p capture.Packet) {
	if !p.HasTimestamp {
		t.noStampTap = true
		return
	}
	sec := p.Timestamp.Unix()
	start := sec - sec%BucketSec
	if t.buckets == nil {
		t.buckets = map[int64]*Bucket{}
	}
	b, ok := t.buckets[start]
	if !ok {
		b = &Bucket{Start: start}
		t.buckets[start] = b
	}
	b.Packets++
	b.Bytes += p.OrigLen
	if p.OrigLen == 0 {
		b.Bytes += len(p.Data)
	}
}

// Timeline 回时间桶：按时间升序；last 秒内只回最后那一段（0/缺省 = 全部）。
// 上限 300 桶（10 分钟），超出的从最旧那边丢 —— 界面画的是趋势，不是账本。
func (t *Table) Timeline(lastSec int) []Bucket {
	if len(t.buckets) == 0 {
		return nil
	}
	starts := make([]int64, 0, len(t.buckets))
	for s := range t.buckets {
		starts = append(starts, s)
	}
	sort.Slice(starts, func(i, j int) bool { return starts[i] < starts[j] })
	if lastSec > 0 {
		cut := starts[len(starts)-1] - int64(lastSec)
		for len(starts) > 0 && starts[0] < cut {
			starts = starts[1:]
		}
	}
	if len(starts) > 300 {
		starts = starts[len(starts)-300:]
	}
	out := make([]Bucket, 0, len(starts))
	for _, s := range starts {
		out = append(out, *t.buckets[s])
	}
	return out
}

// TimelineNoStamp 这份来源里有多少包因为没带时刻而进不了时间线（口径必须自己说）。
func (t *Table) TimelineNoStamp() bool { return t.noStampTap }

func NewTable(opt Options) *Table {
	return &Table{a: NewAggregator(opt), byReason: map[string]int{}, truncAt: map[int]int{}}
}

// Aggregator 露出聚合器：工具层要按键取一条流、或要直接喂 Packet 时用。
func (t *Table) Agg() *Aggregator { return t.a }

// SetInterfaces 落口表（文件读到的、或采集口刚开出来的那份）。
// 可以反复调：跨段的 pcapng 与实时抓包都会陆续见到新口。
func (t *Table) SetInterfaces(inf []capture.Interface) {
	if len(inf) == 0 {
		return
	}
	t.ifaces = append([]capture.Interface(nil), inf...)
}

// Add 收一个采集/文件那一头的包，翻成这一层的口径再进表。
//
// 回的不是「这个包不要」就是错误：读坏了一处（口表缺号）只记一笔账，
// 后面的包照进 —— 一份文件坏一段就整份不读，等于让现场重抓一遍。
func (t *Table) Add(p capture.Packet) error {
	t.total++
	t.tapBucket(p)
	if len(p.Data) == 0 {
		t.note("正文为空（0 字节）")
		return nil
	}
	if p.OrigLen > len(p.Data) {
		// ★ 只攒「带回来多少」与「线上最长是多少」两笔，不逐号包记一句：
		//   逐号记会把报告撑爆（见 Table 上那一段）。
		t.truncated++
		t.truncAt[len(p.Data)]++
		if p.OrigLen > t.truncWire {
			t.truncWire = p.OrigLen
		}
	}
	if !p.HasTimestamp {
		// ★ 不拿零值当「1970 年抓的」，也不拿前一包的时刻凑：
		// 那会让「第 3 秒那一下丢包」看着成立，实际是抄来的。
		t.noStamp++
	}
	lt, err := t.linkType(p.InterfaceIndex)
	if err != nil {
		t.badIface++
		t.note(err.Error())
		return err
	}
	t.a.Add(Packet{
		Timestamp: p.Timestamp,
		LinkType:  lt,
		Data:      p.Data,
		WireLen:   p.OrigLen,
		Iface:     t.ifaceName(p.InterfaceIndex),
	})
	return nil
}

// linkType 按口查链路类型；口表里没有这一号就是硬错（不许猜一个以太网顶上）。
func (t *Table) linkType(idx int) (uint16, error) {
	if idx < 0 || idx >= len(t.ifaces) {
		return 0, fmt.Errorf("口表里没有第 %d 号口（这一份文件的 IDB 不齐或段头错位）", idx)
	}
	return t.ifaces[idx].LinkType, nil
}

func (t *Table) ifaceName(idx int) string {
	if idx < 0 || idx >= len(t.ifaces) {
		return ""
	}
	if n := t.ifaces[idx].Name; n != "" {
		return n
	}
	if d := t.ifaces[idx].Description; d != "" {
		return d
	}
	return "口 " + strconv.Itoa(idx)
}

func (t *Table) note(s string) { t.byReason[s]++ }

// ReadFile 把一份抓包文件整份读进来（导入已有 pcapng 那一半需求）。
//
// 上限交给调用方定：这里不设「最多读多少包」，因为「只读了前一半」这件事
// 一旦被忘掉，界面上就会把前一半的结论当成整份的。要限就在外面数着停。
func (t *Table) ReadFile(r io.Reader) (int, error) {
	rd, err := capture.Open(r)
	if err != nil {
		return 0, err
	}
	t.SetInterfaces(rd.Ifaces())
	n := 0
	for {
		p, err := rd.Read()
		if err == io.EOF {
			return n, nil
		}
		if err != nil {
			t.SetInterfaces(rd.Ifaces()) // 坏在这儿之前可能又见到了新口
			return n, err
		}
		t.SetInterfaces(rd.Ifaces())
		n++
		if e := t.Add(p); e != nil {
			// 口表缺号这类错一路都会犯，不能一犯就停：
			// 停下等于把后面本来读得出来的包全扔了，而账上还写着「读完了」。
			continue
		}
	}
}

// Flows 出整张表（含跨流连线）。
func (t *Table) Flows() []*Flow { return t.a.Flows() }

// Ledger 回包数账。
func (t *Table) Ledger() Ledger { return t.a.Ledger() }

// Report 是整张表那一层的口径：这一份来源有什么毛病，一句话能说清。
//
// 每一条都要能指着数说 —— 不许出现「结果可能不准」这种没有凭据的话。
func (t *Table) Report() []string {
	var out []string
	l := t.Ledger()
	if !l.Reconciles() {
		out = append(out, fmt.Sprintf(
			"包数账对不上：共 %d 包，拆到 IP/ARP %d 包，各笔没拆开的加起来 %d 包，少了 %d 包。"+
				"★对不上账的表连「这里没流量」都不该说",
			l.Total, l.Decoded, l.dropped(), l.Total-(l.Decoded+l.dropped())))
	}
	if l.PacketsDropped > 0 {
		out = append(out, fmt.Sprintf(
			"流表撞到上限（%d 条）：%d 包拆开了却没地方归，这些包不在下面任何一条流里。"+
				"★这一张表看着齐，其实是不齐的 —— 要全就调大上限或加筛选器重抓",
			l.FlowsDropped, l.PacketsDropped))
	}
	if len(t.ifaces) == 0 {
		out = append(out, "整份一个口都没读到：包上的口序号没有可对的东西，链路类型只能按已读到的那些算")
	}
	if t.noStamp > 0 {
		out = append(out, fmt.Sprintf(
			"%d 包没带时刻：这些包只进得了「几条、几字节」那种数，进不了「什么时候、隔多久」那种结论"+
				"（★没有拿前一包的时刻替它们凑）", t.noStamp))
	}
	if t.badIface > 0 {
		out = append(out, fmt.Sprintf(
			"%d 包的口序号在口表里找不到：这一份文件的接口描述不齐，那一些包没进表", t.badIface))
	}
	if t.truncated > 0 {
		line := fmt.Sprintf(
			"%d 包带回来的比线上声明的短（抓的时候设了 snaplen 或被剪过）：正文与后面那半截字段不可信", t.truncated)
		if s := t.truncShape(); s != "" {
			line += "。" + s
		}
		out = append(out, line)
	}
	out = append(out, topReasons(t.byReason, 6)...)
	return out
}

// truncShape 把「剪到多少字节」说成一句照着能改的话。
//
// 报告里要的是那一个数（带回来的长度集中在哪一档）和差多远（线上最长的那一种），
// 不是上千种线上长度各来一行 —— 那种清单既读不完，也不指向任何一个下一步动作。
func (t *Table) truncShape() string {
	if len(t.truncAt) == 0 {
		return ""
	}
	bestLen, bestN := -1, -1
	for l, n := range t.truncAt {
		// 并列时取更短的那一种：同一份文件读两遍必须给出同一句话。
		if n > bestN || (n == bestN && l < bestLen) {
			bestLen, bestN = l, n
		}
	}
	s := fmt.Sprintf("带回来的长度最常见的是 %d 字节", bestLen)
	if len(t.truncAt) > 1 {
		s += fmt.Sprintf("（一共 %d 种长度）", len(t.truncAt))
	}
	if t.truncWire > 0 {
		s += fmt.Sprintf("，线上最长的一种 %d 字节 —— 要正文全的，重抓时 snaplen 至少调到那里", t.truncWire)
	}
	return s
}

// topReasons 把零散的整表毛病列出来：按笔数从多到少，并列按字面排。
//
// ★ 两件事都必须做：
//  1. **排序**。map 的遍历顺序每一遍都不一样 —— 不排，同一份文件两次读出的表就不一样，
//     而这张表的全部分量都在「指着同一个数说同一句话」。
//  2. **封顶**。一份口表错位的文件能给出上千种毛病，全列出来会把真正要看的那几行挤没。
//     只列前几样，但「还有几种没列」必须报出来 —— 封顶是省版面，不许变成吞账。
func topReasons(m map[string]int, n int) []string {
	type kv struct {
		s string
		c int
	}
	list := make([]kv, 0, len(m))
	for s, c := range m {
		if s == "" {
			continue
		}
		list = append(list, kv{s, c})
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].c != list[j].c {
			return list[i].c > list[j].c
		}
		return list[i].s < list[j].s
	})
	var out []string
	for i, e := range list {
		if i >= n {
			out = append(out, fmt.Sprintf("另有 %d 种零头没列（笔数都比上面这几样少）", len(list)-n))
			break
		}
		out = append(out, fmt.Sprintf("%s ×%d", e.s, e.c))
	}
	return out
}
