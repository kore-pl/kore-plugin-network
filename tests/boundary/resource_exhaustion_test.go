// 资源耗尽类边界用例（G-20 判据① 第四类：资源耗尽 / 大量对象 / 超大输出）。
//
// 前几类边界覆盖「非法输入 / 权限不足 / 并发」，但都没有回答：
// **上游给出远超设计容量的数据时，插件是安静地丢数据、还是诚实地报错或标注截断？**
// 本文件把 netop 的四条硬上限逐条钉住：
//
//	网卡条数      maxIfaceList=256      → 超限必须 E_UPSTREAM 显式失败（不静默少卡）
//	单网卡地址数  maxAddrPerIface=64    → 超限必须 E_UPSTREAM 显式失败
//	路由条数      maxRoutes=2000        → 超限必须 truncated=true 且保留前 N 条
//	监听端口数    maxListeners=2000     → 超限必须 truncated=true 且保留前 N 条
//
// 为什么这些是「资源」而不是「输入」：数据由内核 `ip` / `ss` 产生，规模取决于宿主
// 真实状态（容器密集、veth 林立、路由表全表导出），插件无法要求上游变小；能做的只有
// 「限额 + 诚实披露」——限额防帧撑爆，披露防运维把截断当成"只有这么多"。
//
// 夹具全部由本文件内联生成（大对象按需拼装，不落盘、不依赖宿主网络形态）。
package boundary

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/pengtang1024/kore-plugin-network/internal/netop"
)

// 资源上限常量镜像：与 internal/netop/types.go 的校验边界逐字一致。
//
// 这里刻意复写一份而不是导出常量：边界用例断言的是「协议面承诺的上限」，
// 若生产侧把上限改小/改大，本用例会先于用户发现口径漂移（改生产值必须同步改这里）。
const (
	limitIfaceList    = 256
	limitAddrPerIface = 64
	limitRoutes       = 2000
	limitListeners    = 2000
)

// limitsRunner 按「资源规模」生成上游输出：网卡条数 / 地址数 / 路由条数 / 监听端口数。
//
// 与 noopRunner 的区别：noopRunner 造的是"命令失败"，这里造的是"命令成功但数据超大"——
// 后者才是资源耗尽面，也是唯一能触达 maxIfaceList / maxRoutes 等上限的路径。
type limitsRunner struct {
	links    int
	addrs    int
	routes   int
	routes6  int
	listen   int
	family6  bool
	lastArgs []string
}

// Run 按 argv 分派并生成对应规模的输出。
func (r limitsRunner) Run(argv []string) ([]byte, []byte, error) {
	joined := strings.Join(argv, " ")
	switch {
	case strings.Contains(joined, "-j addr show"):
		return []byte(r.linksJSON()), nil, nil
	case strings.Contains(joined, "-j -6 route show"):
		return []byte(r.routesJSONN(netop.FamilyIPv6, r.routes6)), nil, nil
	case strings.Contains(joined, "-j route show"):
		return []byte(r.routesJSONN(netop.FamilyIPv4, r.routes)), nil, nil
	case strings.Contains(joined, "-tulpn"):
		return []byte(r.listenersOutput()), nil, nil
	case strings.Contains(joined, "status"):
		return []byte(""), nil, nil
	}
	return nil, nil, nil
}

// linksJSON 生成 links 张网卡，每张带 addrs 条地址（addrs=0 时给一条）。
func (r limitsRunner) linksJSON() string {
	perLink := r.addrs
	if perLink <= 0 {
		perLink = 1
	}
	var builder strings.Builder
	builder.WriteString("[")
	for index := 0; index < r.links; index++ {
		if index > 0 {
			builder.WriteString(",")
		}
		fmt.Fprintf(&builder,
			`{"ifindex":%d,"ifname":"eth%d","flags":["BROADCAST","UP"],"mtu":1500,`+
				`"operstate":"UP","link_type":"ether","address":"aa:bb:cc:dd:ee:00","addr_info":[`,
			index+2, index)
		for addr := 0; addr < perLink; addr++ {
			if addr > 0 {
				builder.WriteString(",")
			}
			// 地址用 10.<index>.<addr/256>.<addr%256> 保证互不重复且合法。
			fmt.Fprintf(&builder,
				`{"family":"inet","local":"10.%d.%d.%d","prefixlen":24,"scope":"global","label":"eth%d","valid_life_time":4294967295}`,
				index%256, addr/256, addr%256, index)
		}
		builder.WriteString(`]}`)
	}
	builder.WriteString("]")
	return builder.String()
}

// routesJSONN 生成 routes 条路由，dst 互不重复（family 决定 v4/v6 形状）。
//
// v4 与 v6 都带 family 前缀，是为了在"合并后限容"的用例里能一眼看出
// 保留下来的是哪一段（v4 在前、v6 追加在后）。
func (r limitsRunner) routesJSONN(family string, routes int) string {
	var builder strings.Builder
	builder.WriteString("[")
	for index := 0; index < routes; index++ {
		if index > 0 {
			builder.WriteString(",")
		}
		if family == netop.FamilyIPv6 {
			fmt.Fprintf(&builder,
				`{"dst":"2001:db8:%x:%x:%x::/64","dev":"eth0","protocol":"ra","metric":%d,"flags":[]}`,
				index/65536%256, index/256%256, index%256, index)
			continue
		}
		fmt.Fprintf(&builder,
			`{"dst":"10.%d.%d.%d/24","dev":"eth0","protocol":"kernel","metric":%d,"flags":[]}`,
			index/65536%256, index/256%256, index%256, index)
	}
	builder.WriteString("]")
	return builder.String()
}

// listenersOutput 生成 listen 行 `ss -H -tulpn` 形状的输出（端口 1..listen）。
func (r limitsRunner) listenersOutput() string {
	var builder strings.Builder
	for index := 1; index <= r.listen; index++ {
		fmt.Fprintf(&builder,
			"tcp LISTEN 0 4096 0.0.0.0:%d 0.0.0.0:* users:((\"svc\",pid=%d,fd=3))\n",
			index, 1000+index)
	}
	return builder.String()
}

// newLimitsRuntime 构造只认 ip / ss 的执行面：
// 其余二进制一律探测失败，确保 probeBackend 落到 iproute2 分支，结果与宿主无关。
func newLimitsRuntime(t *testing.T, runner netop.Runner) *netop.Runtime {
	t.Helper()
	for _, name := range []string{"KORE_NETWORK_MANAGEMENT_IFACE", "KORE_MANAGEMENT_IFACE", "SSH_CONNECTION"} {
		t.Setenv(name, "")
	}
	return netop.New(netop.Options{
		Capabilities: []string{"system:admin", "system:read"},
		Runner:       runner,
		Resolve: func(name string) (string, bool) {
			switch name {
			case "ip":
				return "/usr/sbin/ip", true
			case "ss":
				return "/usr/bin/ss", true
			}
			return "", false
		},
		ReadFile: func(string) ([]byte, error) { return nil, os.ErrNotExist },
		StateDir: t.TempDir(),
	})
}

// TestIfaceListOverLimitFailsLoudly 验证网卡表超上限（256）时显式失败、不静默少卡。
//
// 静默截断在网卡列表上是安全事故：少一张卡会让"管理网卡判定"错位，
// 面板可能把管理口当成普通网卡去停用。所以口径必须是 available=false + 可读原因。
func TestIfaceListOverLimitFailsLoudly(t *testing.T) {
	r := newLimitsRuntime(t, limitsRunner{links: limitIfaceList + 44, routes: 0})
	raw, perr := r.Call("network.ifaceList", nil)
	if perr != nil {
		t.Fatalf("读方法应降级而不是返回协议错误: %+v", perr)
	}
	var result struct {
		Available bool   `json:"available"`
		Count     int    `json:"count"`
		Error     string `json:"error"`
		ErrorCode string `json:"error_code"`
	}
	if err := json.Unmarshal(raw, &result); err != nil {
		t.Fatalf("解析结果: %v", err)
	}
	if result.Available {
		t.Fatalf("%d 张网卡（上限 %d）时 available=true：超限被静默吞掉", limitIfaceList+44, limitIfaceList)
	}
	if result.ErrorCode != "E_UPSTREAM" {
		t.Fatalf("超限 error_code=%q，期望 E_UPSTREAM", result.ErrorCode)
	}
	if !strings.Contains(result.Error, "超过上限") {
		t.Fatalf("超限原因不可读（缺「超过上限」）: %s", result.Error)
	}
	if result.Count != 0 {
		t.Fatalf("超限时 count=%d，期望 0（不返回半截网卡表）", result.Count)
	}

	// 边界内对照：正好 256 张必须正常返回——上限是"≤256 可用"，不是"<256 可用"。
	r = newLimitsRuntime(t, limitsRunner{links: limitIfaceList, routes: 0})
	raw, perr = r.Call("network.ifaceList", nil)
	if perr != nil {
		t.Fatalf("上限内（%d 张）不该报错: %+v", limitIfaceList, perr)
	}
	if err := json.Unmarshal(raw, &result); err != nil {
		t.Fatalf("解析上限内结果: %v", err)
	}
	if !result.Available || result.Count != limitIfaceList {
		t.Fatalf("上限内网卡：available=%v count=%d（期望 true / %d）",
			result.Available, result.Count, limitIfaceList)
	}
}

// TestIfaceAddrPerLinkLimit 验证单网卡地址数超上限（64）时显式失败。
//
// 一台机器上单卡 65 个地址通常是"地址漂移/脚本写错"的征兆，不是正常规模；
// 静默只读前 64 条会让面板显示"少了一个地址"而无人察觉。
func TestIfaceAddrPerLinkLimit(t *testing.T) {
	cases := []struct {
		name    string
		addrs   int
		wantOK  bool
		wantErr string
	}{
		{"上限内", limitAddrPerIface, true, ""},
		{"超上限", limitAddrPerIface + 1, false, "地址数"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := newLimitsRuntime(t, limitsRunner{links: 1, addrs: tc.addrs})
			raw, perr := r.Call("network.ifaceList", nil)
			if perr != nil {
				t.Fatalf("读方法应降级而不是返回协议错误: %+v", perr)
			}
			var result struct {
				Available bool          `json:"available"`
				Error     string        `json:"error"`
				ErrorCode string        `json:"error_code"`
				Ifaces    []netop.Iface `json:"ifaces"`
			}
			if err := json.Unmarshal(raw, &result); err != nil {
				t.Fatalf("解析结果: %v", err)
			}
			if tc.wantOK {
				if !result.Available {
					t.Fatalf("%d 个地址时不可用: %s（%s）", tc.addrs, result.Error, result.ErrorCode)
				}
				if len(result.Ifaces) != 1 || len(result.Ifaces[0].Addrs) != limitAddrPerIface {
					t.Fatalf("上限内地址数 = %d，期望 %d", len(result.Ifaces[0].Addrs), limitAddrPerIface)
				}
				return
			}
			if result.Available {
				t.Fatalf("%d 个地址（上限 %d）时 available=true：超限被静默吞掉", tc.addrs, limitAddrPerIface)
			}
			if result.ErrorCode != "E_UPSTREAM" {
				t.Fatalf("超限 error_code=%q，期望 E_UPSTREAM", result.ErrorCode)
			}
			if !strings.Contains(result.Error, tc.wantErr) {
				t.Fatalf("超限原因不可读（缺 %q）: %s", tc.wantErr, result.Error)
			}
		})
	}
}

// TestRouteListTruncatesHonestly 验证超大路由表（>2000 条）走"截断 + 显式标注"口径。
//
// 路由表的上限与网卡相反：路由是"越多越该给前 N 条"，直接失败会让面板完全看不到路由。
// 所以契约是 truncated=true 且保留**前** N 条，前端据此显示"已截断"。
func TestRouteListTruncatesHonestly(t *testing.T) {
	const extra = 500
	runner := limitsRunner{routes: limitRoutes + extra}
	r := newLimitsRuntime(t, runner)
	raw, perr := r.Call("network.routeList", nil)
	if perr != nil {
		t.Fatalf("读方法应降级而不是返回协议错误: %+v", perr)
	}
	var result struct {
		Routes    []netop.Route `json:"routes"`
		Count     int           `json:"count"`
		Truncated bool          `json:"truncated"`
		Available bool          `json:"available"`
		Error     string        `json:"error"`
	}
	if err := json.Unmarshal(raw, &result); err != nil {
		t.Fatalf("解析结果: %v", err)
	}
	if !result.Available {
		t.Fatalf("路由表超限应截断而不是不可用: %s", result.Error)
	}
	if !result.Truncated {
		t.Fatal("路由表被截断但 truncated=false：静默丢数据")
	}
	if result.Count != limitRoutes || len(result.Routes) != limitRoutes {
		t.Fatalf("截断后条数 count=%d len=%d，期望 %d", result.Count, len(result.Routes), limitRoutes)
	}
	// 保留的是"前 N 条"而不是任意 N 条：首条应是输入的第一条路由（metric=0）。
	if result.Routes[0].Metric != 0 {
		t.Fatalf("截断保留了非首条路由（首条 metric=%d，期望 0）", result.Routes[0].Metric)
	}

	// 边界内对照：正好 2000 条不标注截断（伪造 truncated=true 也会误导前端）。
	r = newLimitsRuntime(t, limitsRunner{routes: limitRoutes})
	raw, perr = r.Call("network.routeList", nil)
	if perr != nil {
		t.Fatalf("上限内不该报错: %+v", perr)
	}
	if err := json.Unmarshal(raw, &result); err != nil {
		t.Fatalf("解析上限内结果: %v", err)
	}
	if result.Truncated || result.Count != limitRoutes {
		t.Fatalf("正好 %d 条时 truncated=%v count=%d（期望 false / %d）",
			limitRoutes, result.Truncated, result.Count, limitRoutes)
	}
}

// TestRouteListMergedCap 验证 v4 + v6 合并后仍受 maxRoutes 约束。
//
// maxRoutes 的语义是「route.list 返回的条目上限」；若只在每族内限容，v4 2000 +
// v6 2000 会拼成 4000 条，帧上限被静默放大一倍。合并层必须再限容并标注截断，
// 且保留顺序是 v4 在前、v6 追加在后（前 N 条取自 v4 段）。
func TestRouteListMergedCap(t *testing.T) {
	const extra = 500
	r := newLimitsRuntime(t, limitsRunner{routes: limitRoutes, routes6: limitRoutes + extra})
	raw, perr := r.Call("network.routeList", nil)
	if perr != nil {
		t.Fatalf("读方法应降级而不是返回协议错误: %+v", perr)
	}
	var result struct {
		Routes    []netop.Route `json:"routes"`
		Count     int           `json:"count"`
		Truncated bool          `json:"truncated"`
		Available bool          `json:"available"`
		Error     string        `json:"error"`
	}
	if err := json.Unmarshal(raw, &result); err != nil {
		t.Fatalf("解析结果: %v", err)
	}
	if !result.Available {
		t.Fatalf("合并路由表超限应截断而不是不可用: %s", result.Error)
	}
	if result.Count != limitRoutes || len(result.Routes) != limitRoutes {
		t.Fatalf("合并限容后条数 count=%d len=%d，期望 %d", result.Count, len(result.Routes), limitRoutes)
	}
	if !result.Truncated {
		t.Fatalf("v4+v6 合并超限但 truncated=false：合并层未标注截断")
	}
	// 保留的是"前 N 条"：合并顺序 v4 在前，所以保留的全部应是 v4 段。
	if result.Routes[limitRoutes-1].Family != netop.FamilyIPv4 {
		t.Fatalf("合并截断保留了 v6 条目（末条 family=%q，期望 ipv4）", result.Routes[limitRoutes-1].Family)
	}

	// 边界内对照：v4 + v6 各自都不超，合并正好等于上限，不得伪标截断。
	r = newLimitsRuntime(t, limitsRunner{routes: limitRoutes / 2, routes6: limitRoutes / 2})
	raw, perr = r.Call("network.routeList", nil)
	if perr != nil {
		t.Fatalf("合并上限内不该报错: %+v", perr)
	}
	if err := json.Unmarshal(raw, &result); err != nil {
		t.Fatalf("解析合并上限内结果: %v", err)
	}
	if result.Truncated || result.Count != limitRoutes {
		t.Fatalf("合并正好 %d 条时 truncated=%v count=%d（期望 false / %d）",
			limitRoutes, result.Truncated, result.Count, limitRoutes)
	}
}

// TestPortListenStaysWithinCapacity 验证超大监听表（>2000 条）走「限容 + 截断标注」口径。
//
// ss 在容器密集的宿主机上轻易过千行；插件侧必须限容，否则协议帧与前端都会被打满。
// 与路由表同口径：超过 maxListeners 时 truncated=true 且**保留前 N 条**，前端据此显示
// "已截断"——只限容不标注，运维会把截断当成"这个端口没在监听"（0.1.0 的缺陷）。
func TestPortListenStaysWithinCapacity(t *testing.T) {
	const extra = 700
	runner := limitsRunner{links: 1, listen: limitListeners + extra}
	r := newLimitsRuntime(t, runner)
	raw, perr := r.Call("network.portListen", nil)
	if perr != nil {
		t.Fatalf("读方法应降级而不是返回协议错误: %+v", perr)
	}
	var result struct {
		Listeners []netop.Listener `json:"listeners"`
		Count     int              `json:"count"`
		Available bool             `json:"available"`
		Truncated bool             `json:"truncated"`
		Error     string           `json:"error"`
	}
	if err := json.Unmarshal(raw, &result); err != nil {
		t.Fatalf("解析结果: %v", err)
	}
	if !result.Available {
		t.Fatalf("监听表超限应限容而不是不可用: %s", result.Error)
	}
	if result.Count != limitListeners || len(result.Listeners) != limitListeners {
		t.Fatalf("限容后条数 count=%d len=%d，期望 %d（帧未受控）",
			result.Count, len(result.Listeners), limitListeners)
	}
	if !result.Truncated {
		t.Fatalf("监听表被截断但 truncated=false：静默丢数据（0.1.0 缺陷未修复）")
	}
	// 容量内的顺序必须仍然有效（限容不能把结果打乱或产生空条目）。
	for index, listener := range result.Listeners {
		if listener.Port != index+1 {
			t.Fatalf("第 %d 条端口=%d，期望 %d（限容破坏了顺序）", index, listener.Port, index+1)
		}
	}
	t.Logf("已限容至 %d 条（上游 %d 条，丢弃 %d 条；truncated=true）",
		result.Count, limitListeners+extra, extra)

	// 边界内对照：正好 2000 条不丢、也不得伪标截断。
	r = newLimitsRuntime(t, limitsRunner{links: 1, listen: limitListeners})
	raw, perr = r.Call("network.portListen", nil)
	if perr != nil {
		t.Fatalf("上限内不该报错: %+v", perr)
	}
	if err := json.Unmarshal(raw, &result); err != nil {
		t.Fatalf("解析上限内结果: %v", err)
	}
	if result.Count != limitListeners || result.Truncated {
		t.Fatalf("正好 %d 条时 count=%d truncated=%v（期望 %d / false）",
			limitListeners, result.Count, result.Truncated, limitListeners)
	}
}

// TestConcurrentLargeReadsBounded 并发 + 资源耗尽组合：多个协程同时拉超大路由表，
// 每个结果都必须独立完成限容与截断标注（不能因并发共享状态导致 truncated 丢失）。
//
// 这条同时是"资源受限下的并发正确性"：上限逻辑若有包级可变状态，这里会先翻车。
func TestConcurrentLargeReadsBounded(t *testing.T) {
	r := newLimitsRuntime(t, limitsRunner{routes: limitRoutes + 1})
	const workers = 16
	var wait sync.WaitGroup
	failures := make(chan string, workers)
	for index := 0; index < workers; index++ {
		wait.Add(1)
		go func() {
			defer wait.Done()
			raw, perr := r.Call("network.routeList", nil)
			if perr != nil {
				failures <- "并发读路由返回协议错误: " + perr.Message
				return
			}
			var result struct {
				Count     int  `json:"count"`
				Truncated bool `json:"truncated"`
			}
			if err := json.Unmarshal(raw, &result); err != nil {
				failures <- "并发读结果不可解析: " + err.Error()
				return
			}
			if result.Count != limitRoutes || !result.Truncated {
				failures <- fmt.Sprintf("并发读上限失效：count=%d truncated=%v", result.Count, result.Truncated)
			}
		}()
	}
	wait.Wait()
	close(failures)
	for failure := range failures {
		t.Fatal(failure)
	}
}

// TestOversizedOutputRejectedWithoutPanic 验证"上游输出畸形超大"时的错误处理：
// 半个 JSON 被打断（超长输出被管道截断的真实现场）必须报可读的解析错误，不能 panic、
// 也不能返回半截结果冒充成功。
func TestOversizedOutputRejectedWithoutPanic(t *testing.T) {
	runner := truncatedJSONRunner{payload: strings.Repeat(`{"ifindex":1,"ifname":"eth0"},`, limitIfaceList+10)}
	r := newLimitsRuntime(t, runner)
	raw, perr := r.Call("network.ifaceList", nil)
	if perr != nil {
		t.Fatalf("读方法应降级而不是返回协议错误: %+v", perr)
	}
	var result struct {
		Available bool   `json:"available"`
		Count     int    `json:"count"`
		Error     string `json:"error"`
		ErrorCode string `json:"error_code"`
	}
	if err := json.Unmarshal(raw, &result); err != nil {
		t.Fatalf("解析结果: %v", err)
	}
	if result.Available {
		t.Fatalf("截断的 JSON 被当成成功解析（count=%d）", result.Count)
	}
	if result.ErrorCode != "E_UPSTREAM" {
		t.Fatalf("解析失败 error_code=%q，期望 E_UPSTREAM", result.ErrorCode)
	}
	if !strings.Contains(result.Error, "解析") {
		t.Fatalf("解析失败原因不可读: %s", result.Error)
	}
}

// truncatedJSONRunner 返回一段故意截断的 `ip -j addr` 输出。
type truncatedJSONRunner struct{ payload string }

// Run 只回答 `-j addr show`，其余返回空。
func (r truncatedJSONRunner) Run(argv []string) ([]byte, []byte, error) {
	if strings.Contains(strings.Join(argv, " "), "-j addr show") {
		// 去掉末尾的 `]`：模拟管道/内核把输出截断在现场。
		return []byte(r.payload), nil, nil
	}
	return []byte("[]"), nil, nil
}
