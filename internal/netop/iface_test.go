package netop

import (
	"encoding/json"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"
)

// fixtureRunner 让测试用固定输出替代真实命令。
type fixtureRunner struct {
	// outputs 是 "命令 参数..." → stdout。
	outputs map[string]string
	// errs 是 "命令 参数..." → 错误（模拟命令失败）。
	errs map[string]error
	// calls 记录被真正执行过的命令行（断言"不该执行的没执行"）。
	calls []string
	// resolve 是二进制探测表（名字 → 路径）。
	resolve map[string]string
	// files 是文件读取表（路径 → 内容）。
	files map[string]string
	// readlink 是符号链接表（路径 → 目标）。
	readlink map[string]string
	// stats 是 sysfs 流量表的扁平映射（"<iface>/statistics/<field>" → 值）。
	stats map[string]string
	// now 是固定时间源（RFC3339）。
	now string
}

func (f *fixtureRunner) Run(argv []string) ([]byte, []byte, error) {
	joined := strings.Join(argv, " ")
	f.calls = append(f.calls, joined)
	// 夹具按"命令基名 + 参数"匹配：生产路径用绝对路径（/usr/sbin/ip），
	// 测试不该为每个候选路径写一份夹具。
	key := joined
	if len(argv) > 0 {
		base := argv[0]
		if index := strings.LastIndexByte(base, '/'); index >= 0 {
			base = base[index+1:]
		}
		key = strings.Join(append([]string{base}, argv[1:]...), " ")
	}
	if err, ok := f.errs[key]; ok {
		return nil, []byte(err.Error()), err
	}
	if out, ok := f.outputs[key]; ok {
		return []byte(out), nil, nil
	}
	return nil, nil, nil
}

// hostFixture 是"一台 Ubuntu 主机"的完整探测夹具。
//
// 覆盖：lo（回环）+ enp5s0（管理网卡，DHCP 地址，默认路由）+ wlo1（第二块，metric 600）。
func hostFixture() *fixtureRunner {
	return &fixtureRunner{
		outputs: map[string]string{
			"ip -j addr show": `[
				{"ifindex":1,"ifname":"lo","flags":["LOOPBACK","UP","LOWER_UP"],"mtu":65536,
				 "operstate":"UNKNOWN","link_type":"loopback","address":"00:00:00:00:00:00",
				 "addr_info":[
					{"family":"inet","local":"127.0.0.1","prefixlen":8,"scope":"host","label":"lo","valid_life_time":4294967295},
					{"family":"inet6","local":"::1","prefixlen":128,"scope":"host","label":"lo","valid_life_time":4294967295}
				 ]},
				{"ifindex":2,"ifname":"enp5s0","flags":["BROADCAST","MULTICAST","UP","LOWER_UP"],"mtu":1500,
				 "operstate":"UP","link_type":"ether","address":"aa:bb:cc:dd:ee:01",
				 "addr_info":[
					{"family":"inet","local":"192.168.1.34","prefixlen":24,"scope":"global","label":"enp5s0","valid_life_time":3600},
					{"family":"inet6","local":"fe80::1","prefixlen":64,"scope":"link","label":"enp5s0","valid_life_time":4294967295}
				 ]},
				{"ifindex":3,"ifname":"wlo1","flags":["BROADCAST","MULTICAST","UP"],"mtu":1500,
				 "operstate":"DORMANT","link_type":"ether","address":"aa:bb:cc:dd:ee:02",
				 "addr_info":[
					{"family":"inet","local":"192.168.1.115","prefixlen":24,"scope":"global","label":"wlo1","valid_life_time":4294967295}
				 ]}
			]`,
			"ip -j route show": `[
				{"dst":"default","gateway":"192.168.1.1","dev":"enp5s0","protocol":"dhcp","prefsrc":"192.168.1.34","metric":100,"flags":[]},
				{"dst":"default","gateway":"192.168.1.1","dev":"wlo1","protocol":"dhcp","prefsrc":"192.168.1.115","metric":600,"flags":[]},
				{"dst":"172.17.0.0/16","dev":"docker0","protocol":"kernel","scope":"link","prefsrc":"172.17.0.1","flags":[]}
			]`,
			"ip -j -6 route show": `[
				{"dst":"fe80::/64","dev":"enp5s0","protocol":"kernel","metric":256,"flags":[]}
			]`,
			"ss -H -tulpn": `tcp LISTEN 0 4096 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=900,fd=3))
tcp LISTEN 0 4096 127.0.0.1:8787 0.0.0.0:* users:(("kored",pid=1200,fd=5))
udp UNCONN 0 0 172.21.0.1:46833 0.0.0.0:* users:(("rygel",pid=1976,fd=119))
tcp LISTEN 0 4096 [::]:443 [::]:* users:(("nginx",pid=1500,fd=6))`,
			"resolvectl status": `Global
         Protocols: -LLMNR -mDNS -DNSOverTLS DNSSEC=no/unsupported
  resolv.conf mode: stub

Link 2 (enp5s0)
    Current Scopes: DNS
Current DNS Server: 223.5.5.5
       DNS Servers: 223.5.5.5 223.6.6.6
     Default Route: yes
`,
		},
		resolve: map[string]string{
			"ip": "/usr/sbin/ip", "ss": "/usr/bin/ss",
			"resolvectl": "/usr/bin/resolvectl", "nmcli": "/usr/bin/nmcli",
			"netplan": "/usr/sbin/netplan", "networkctl": "/usr/bin/networkctl",
		},
		files: map[string]string{
			// 真机上 /etc/resolv.conf 是指向 stub 的符号链接，两个文件都存在。
			"/etc/resolv.conf":                      "nameserver 127.0.0.53\noptions edns0 trust-ad\nsearch .\n",
			"/run/systemd/resolve/stub-resolv.conf": "nameserver 127.0.0.53\noptions edns0 trust-ad\nsearch .\n",
			"/etc/netplan/00-installer-config.yaml": "network:\n  ethernets:\n    enp5s0:\n      dhcp4: true\n",
		},
		readlink: map[string]string{
			"/etc/resolv.conf": "/run/systemd/resolve/stub-resolv.conf",
		},
		stats: map[string]string{
			"enp5s0/statistics/rx_bytes": "123456789", "enp5s0/statistics/tx_bytes": "98765432",
			"enp5s0/statistics/rx_packets": "100000", "enp5s0/statistics/tx_packets": "80000",
			"enp5s0/statistics/rx_errors": "0", "enp5s0/statistics/tx_errors": "0",
		},
		now: "2026-12-01T12:00:00+08:00",
	}
}

// resolve 覆盖二进制探测。
func (f *fixtureRunner) lookupBinary(name string) (string, bool) {
	path, ok := f.resolve[name]
	return path, ok
}

// readFile 覆盖文件读取。
func (f *fixtureRunner) readFileFrom(path string) ([]byte, error) {
	if content, ok := f.files[path]; ok {
		return []byte(content), nil
	}
	return nil, os.ErrNotExist
}

// stat 覆盖存在性。
func (f *fixtureRunner) statPath(path string) (os.FileInfo, error) {
	if _, ok := f.files[path]; ok {
		return fakeInfo{name: path}, nil
	}
	return nil, os.ErrNotExist
}

// readlink 覆盖符号链接解析。
func (f *fixtureRunner) readLink(path string) (string, error) {
	if target, ok := f.readlink[path]; ok {
		return target, nil
	}
	return "", os.ErrInvalid
}

// clock 返回固定时间（账本时间戳可断言）。
func (f *fixtureRunner) clock() time.Time {
	if f.now == "" {
		return time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	}
	parsed, err := time.Parse(time.RFC3339, f.now)
	if err != nil {
		return time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	}
	return parsed
}

// statsFor 覆盖 sysfs 流量读取。
func (f *fixtureRunner) statsFor(name string) (*IfaceTraffic, error) {
	prefix := name + "/statistics/"
	read := func(field string) int64 {
		value, ok := f.stats[prefix+field]
		if !ok {
			return 0
		}
		parsed, err := parseInt64Trim(value)
		if err != nil {
			return 0
		}
		return parsed
	}
	if _, ok := f.stats[prefix+"rx_bytes"]; !ok {
		return nil, os.ErrNotExist
	}
	return &IfaceTraffic{
		RxBytes: read("rx_bytes"), TxBytes: read("tx_bytes"),
		RxPackets: read("rx_packets"), TxPackets: read("tx_packets"),
		RxErrors: read("rx_errors"), TxErrors: read("tx_errors"),
	}, nil
}

// fakeInfo 是最小 os.FileInfo 实现。
type fakeInfo struct{ name string }

func (f fakeInfo) Name() string       { return f.name }
func (f fakeInfo) Size() int64        { return 0 }
func (f fakeInfo) Mode() os.FileMode  { return 0o644 }
func (f fakeInfo) ModTime() time.Time { return time.Time{} }
func (f fakeInfo) IsDir() bool        { return false }
func (f fakeInfo) Sys() any           { return nil }

// newRuntime 用夹具构造执行面（stateDir 用 t.TempDir，绝不碰真实状态目录）。
func newRuntime(t *testing.T, fixture *fixtureRunner, capabilities ...string) *Runtime {
	t.Helper()
	if len(capabilities) == 0 {
		capabilities = []string{CapabilityAdmin, CapabilityRead}
	}
	// 清掉可能影响判定的宿主环境变量：测试必须与运行者环境无关。
	for _, name := range managementEnvVars {
		t.Setenv(name, "")
	}
	t.Setenv("SSH_CONNECTION", "")
	return New(Options{
		Capabilities: capabilities,
		Runner:       fixture,
		Resolve:      fixture.lookupBinary,
		ReadFile:     fixture.readFileFrom,
		Stat:         fixture.statPath,
		Readlink:     fixture.readLink,
		IfaceStats:   fixture.statsFor,
		StateDir:     t.TempDir(),
		Version:      "0.1.0",
		Now:          fixture.clock,
		// 测试用 fake runner 模拟 root 直跑；生产由 main 注入 os.Geteuid。
		Root: func() bool { return true },
	})
}

// TestIfaceListParsesIPAddr 验证 `ip -j addr` 解析成显式结构。
func TestIfaceListParsesIPAddr(t *testing.T) {
	fixture := hostFixture()
	r := newRuntime(t, fixture)
	result, perr := r.ifaceList()
	if perr != nil {
		t.Fatalf("ifaceList 返回协议错误: %+v", perr)
	}
	if !result.Available {
		t.Fatalf("应可用，实际 error=%s code=%s", result.Error, result.ErrorCode)
	}
	if result.Count != 3 {
		t.Fatalf("网卡数=%d，期望 3", result.Count)
	}
	// 排序：非回环在前、有默认路由的在最前。enp5s0 有默认路由 → 第一个。
	if result.Ifaces[0].Name != "enp5s0" {
		t.Fatalf("首个网卡=%s，期望 enp5s0（有默认路由，非回环）", result.Ifaces[0].Name)
	}
	if result.Ifaces[result.Count-1].Name != "lo" {
		t.Fatalf("末个网卡=%s，期望 lo（回环排最后）", result.Ifaces[result.Count-1].Name)
	}
	enp := result.Ifaces[0]
	if enp.MAC != "aa:bb:cc:dd:ee:01" {
		t.Fatalf("MAC=%s", enp.MAC)
	}
	if enp.State != IfaceStateUp {
		t.Fatalf("state=%s，期望 up", enp.State)
	}
	if enp.MTU != 1500 {
		t.Fatalf("MTU=%d", enp.MTU)
	}
	if len(enp.IPv4) != 1 || enp.IPv4[0] != "192.168.1.34/24" {
		t.Fatalf("IPv4=%v，期望 [192.168.1.34/24]", enp.IPv4)
	}
	if !enp.DefaultRoute || enp.Gateway != "192.168.1.1" {
		t.Fatalf("默认路由注入失败：default=%v gateway=%s", enp.DefaultRoute, enp.Gateway)
	}
	if enp.Traffic == nil || enp.Traffic.RxBytes != 123456789 {
		t.Fatalf("流量读取失败: %+v", enp.Traffic)
	}
	// wlo1 是 DORMANT → 归一为 unknown，但原值保留。
	wlo := result.Ifaces[1]
	if wlo.Name != "wlo1" || wlo.State != IfaceStateUnknown || wlo.OperState != "DORMANT" {
		t.Fatalf("wlo1 归一=%s 原值=%s，期望 unknown/DORMANT", wlo.State, wlo.OperState)
	}
	// 回环地址：127.0.0.1 与 ::1 都要在。
	lo := result.Ifaces[2]
	if !lo.Loopback {
		t.Fatal("lo 未标记为回环")
	}
	if len(lo.IPv4) != 1 || len(lo.IPv6) != 1 {
		t.Fatalf("lo 地址=%v / %v", lo.IPv4, lo.IPv6)
	}
}

// TestIfaceListMarksManagementIface 验证管理网卡判定与标记。
func TestIfaceListMarksManagementIface(t *testing.T) {
	r := newRuntime(t, hostFixture())
	result, perr := r.ifaceList()
	if perr != nil {
		t.Fatalf("ifaceList 错误: %+v", perr)
	}
	// 无 SSH_CONNECTION 时退化为"最小 metric 默认路由" → enp5s0 (metric 100)。
	if result.ManagementIface != "enp5s0" {
		t.Fatalf("管理网卡=%q，期望 enp5s0", result.ManagementIface)
	}
	if result.ManagementSource != ManagementSourceDefaultRoute {
		t.Fatalf("判定依据=%q，期望 %q", result.ManagementSource, ManagementSourceDefaultRoute)
	}
	for _, iface := range result.Ifaces {
		want := iface.Name == "enp5s0"
		if iface.Management != want {
			t.Fatalf("%s 的 management=%v，期望 %v", iface.Name, iface.Management, want)
		}
	}
}

// TestIfaceListFailedIpDegrades 验证 ip 不可用时降级而不是返回空列表。
func TestIfaceListFailedIpDegrades(t *testing.T) {
	fixture := hostFixture()
	fixture.errs = map[string]error{"ip -j addr show": os.ErrPermission}
	r := newRuntime(t, fixture)
	result, perr := r.ifaceList()
	if perr != nil {
		t.Fatalf("降级不该返回协议错误: %+v", perr)
	}
	if result.Available {
		t.Fatal("ip 失败时应 available=false")
	}
	if result.Error == "" || result.ErrorCode == "" || result.Hint == "" {
		t.Fatalf("降级信息不完整：error=%q code=%q hint=%q", result.Error, result.ErrorCode, result.Hint)
	}
	if len(result.Ifaces) != 0 {
		t.Fatalf("降级时不该伪造网卡: %+v", result.Ifaces)
	}
}

// TestRouteListParsesDefaults 验证路由解析与默认路由置顶。
func TestRouteListParsesDefaults(t *testing.T) {
	r := newRuntime(t, hostFixture())
	result, perr := r.routeList()
	if perr != nil {
		t.Fatalf("routeList 错误: %+v", perr)
	}
	if !result.Available {
		t.Fatalf("应可用: %s", result.Error)
	}
	if result.Count != 4 {
		t.Fatalf("路由数=%d，期望 4（3 v4 + 1 v6）", result.Count)
	}
	if len(result.Defaults) != 2 {
		t.Fatalf("默认路由数=%d，期望 2", len(result.Defaults))
	}
	if result.Defaults[0].Dev != "enp5s0" || result.Defaults[0].Metric != 100 {
		t.Fatalf("首条默认路由=%+v", result.Defaults[0])
	}
	// IPv6 路由要带上 family。
	found6 := false
	for _, route := range result.Routes {
		if route.Family == FamilyIPv6 {
			found6 = true
			if route.Dst != "fe80::/64" {
				t.Fatalf("IPv6 路由目标=%s", route.Dst)
			}
		}
	}
	if !found6 {
		t.Fatal("IPv6 路由未解析")
	}
}

// TestDNSGetDetectsResolvedStub 验证 resolved stub 识别与上游解析。
func TestDNSGetDetectsResolvedStub(t *testing.T) {
	r := newRuntime(t, hostFixture())
	result, perr := r.dnsGet()
	if perr != nil {
		t.Fatalf("dnsGet 错误: %+v", perr)
	}
	if !result.Available {
		t.Fatalf("应可用: %s", result.Error)
	}
	if result.State.Source != DNSSourceResolved {
		t.Fatalf("来源=%q，期望 %q", result.State.Source, DNSSourceResolved)
	}
	if !result.State.ResolvedRunning {
		t.Fatal("resolvectl 可用时应标记 resolved 运行中")
	}
	if len(result.State.ResolvedUpstreams) != 1 {
		t.Fatalf("上游数=%d，期望 1", len(result.State.ResolvedUpstreams))
	}
	upstream := result.State.ResolvedUpstreams[0]
	if upstream.Link != "enp5s0" {
		t.Fatalf("链路上游=%q", upstream.Link)
	}
	if len(upstream.Servers) != 2 || upstream.Servers[0] != "223.5.5.5" {
		t.Fatalf("上游服务器=%v", upstream.Servers)
	}
	// stub 模式必须给出"真实上游不在此文件"的告警。
	found := false
	for _, warning := range result.State.Warnings {
		if strings.Contains(warning, "stub") {
			found = true
		}
	}
	if !found {
		t.Fatalf("stub 模式缺告警: %v", result.State.Warnings)
	}
}

// TestPortListenClassifiesExposure 验证监听端口暴露面分类与进程归属。
func TestPortListenClassifiesExposure(t *testing.T) {
	r := newRuntime(t, hostFixture())
	ifaces, _, _ := r.collectIfaces()
	result, perr := r.portListen(ifaces)
	if perr != nil {
		t.Fatalf("portListen 错误: %+v", perr)
	}
	if !result.Available {
		t.Fatalf("应可用: %s", result.Error)
	}
	if result.Count != 4 {
		t.Fatalf("监听数=%d，期望 4", result.Count)
	}
	// 暴露面优先排序：0.0.0.0:22 与 [::]:443 应该在最前两条。
	if !result.Listeners[0].Exposed || !result.Listeners[1].Exposed {
		t.Fatalf("前两条应为对外暴露: %+v", result.Listeners[:2])
	}
	if result.ExposedCount != 2 {
		t.Fatalf("暴露计数=%d，期望 2", result.ExposedCount)
	}
	// 回环监听要标 loopback 且归属 lo。
	loopbackFound := false
	for _, listener := range result.Listeners {
		if listener.Port == 8787 {
			loopbackFound = true
			if listener.Scope != ScopeLoopback {
				t.Fatalf("8787 的 scope=%q，期望 loopback", listener.Scope)
			}
			if listener.Iface != "lo" {
				t.Fatalf("8787 的 iface=%q，期望 lo", listener.Iface)
			}
			if listener.Process != "kored" || listener.PID != 1200 {
				t.Fatalf("8787 进程=%q pid=%d", listener.Process, listener.PID)
			}
		}
	}
	if !loopbackFound {
		t.Fatal("未找到 8787 回环监听")
	}
	if !result.Attributable {
		t.Fatal("夹具里有 pid，应可归属")
	}
}

// TestIfaceSetRequiresConfirmForManagement 验证改管理网卡必须有 confirm。
func TestIfaceSetRequiresConfirmForManagement(t *testing.T) {
	r := newRuntime(t, hostFixture())
	// 不传 confirm → 必须被拒绝（E_CONFLICT）。
	_, perr := r.ifaceSet(ifaceSetRequest{
		Iface: "enp5s0", Address: "192.168.1.50/24", Gateway: "192.168.1.1",
	})
	if perr == nil {
		t.Fatal("改管理网卡地址未要求 confirm——断网保护失效")
	}
	if perr.Kind != ErrKindConflict {
		t.Fatalf("错误类别=%q，期望 conflict", perr.Kind)
	}
	if !strings.Contains(perr.Message, "confirm") {
		t.Fatalf("错误信息未说明需要 confirm: %s", perr.Message)
	}
	// 带 confirm → 通过校验，产出计划（计划仍 blocked，因为形状表缺命令）。
	result, perr := r.ifaceSet(ifaceSetRequest{
		Iface: "enp5s0", Address: "192.168.1.50/24", Gateway: "192.168.1.1", Confirm: "tok",
	})
	if perr != nil {
		t.Fatalf("带 confirm 应通过: %+v", perr)
	}
	if result.Plan.Risk != RiskHigh || !result.Plan.BreaksManagement {
		t.Fatalf("管理网卡改地址应标 high/breaks: risk=%s breaks=%v", result.Plan.Risk, result.Plan.BreaksManagement)
	}
	if !result.Plan.RequiresConfirm {
		t.Fatal("高风险计划应 RequiresConfirm")
	}
	if result.Plan.Blocked {
		t.Fatal("kore HEAD 已开放 ip 形状，写动作不应再被标记 blocked")
	}
	if result.Plan.UnblockHint == "" {
		t.Fatalf("形状说明不完整: %+v", result.Plan)
	}
	if result.Plan.RollbackCommand == "" {
		t.Fatal("计划缺回滚命令")
	}
	// 计划必须含 apply + verify 阶段。
	phases := map[string]bool{}
	for _, step := range result.Plan.Steps {
		phases[step.Phase] = true
	}
	for _, want := range []string{"backup", "apply", "verify", "rollback"} {
		if !phases[want] {
			t.Fatalf("计划缺 %s 阶段: %+v", want, result.Plan.Steps)
		}
	}
}

// TestIfaceSetRejectsGatewayOutOfSubnet 验证网关同网段校验。
func TestIfaceSetRejectsGatewayOutOfSubnet(t *testing.T) {
	r := newRuntime(t, hostFixture())
	_, perr := r.ifaceSet(ifaceSetRequest{
		Iface: "wlo1", Address: "192.168.1.50/24", Gateway: "10.0.0.1", Confirm: "tok",
	})
	if perr == nil {
		t.Fatal("跨网段网关未被拒绝——配完这台机器不可达")
	}
	if perr.Kind != ErrKindInvalid {
		t.Fatalf("错误类别=%q，期望 invalid", perr.Kind)
	}
	if !strings.Contains(perr.Message, "同一网段") {
		t.Fatalf("错误信息未说明网段问题: %s", perr.Message)
	}
}

// TestIfaceSetRejectsUnknownIface 验证不存在的网卡被拒绝。
func TestIfaceSetRejectsUnknownIface(t *testing.T) {
	r := newRuntime(t, hostFixture())
	_, perr := r.ifaceSet(ifaceSetRequest{Iface: "eth9", Address: "192.168.1.50/24", Confirm: "tok"})
	if perr == nil || perr.Kind != ErrKindNotFound {
		t.Fatalf("不存在的网卡应返回 notfound: %+v", perr)
	}
}

// TestIfaceDownManagementIfaceRefused 验证 down 管理网卡被拒绝。
func TestIfaceDownManagementIfaceRefused(t *testing.T) {
	r := newRuntime(t, hostFixture())
	_, perr := r.ifaceSwitch(ifaceSwitchRequest{Iface: "enp5s0"}, false)
	if perr == nil {
		t.Fatal("down 管理网卡未拒绝——会立即失联")
	}
	if perr.Kind != ErrKindConflict {
		t.Fatalf("错误类别=%q，期望 conflict", perr.Kind)
	}
	// 带 confirm + force 才放行。
	_, perr = r.ifaceSwitch(ifaceSwitchRequest{Iface: "enp5s0", Confirm: "tok", Force: true}, false)
	if perr != nil {
		t.Fatalf("force+confirm 应放行: %+v", perr)
	}
}

// TestIfaceDownNonManagementAllowed 验证非管理网卡的 down 只要求 medium 确认。
func TestIfaceDownNonManagementAllowed(t *testing.T) {
	r := newRuntime(t, hostFixture())
	result, perr := r.ifaceSwitch(ifaceSwitchRequest{Iface: "wlo1"}, false)
	if perr != nil {
		t.Fatalf("非管理网卡 down 不该被拒绝: %+v", perr)
	}
	if result.Plan.Risk != RiskMedium {
		t.Fatalf("风险=%q，期望 medium", result.Plan.Risk)
	}
	if result.Plan.BreaksManagement {
		t.Fatal("非管理网卡 down 不该标 breaks_management")
	}
}

// TestRouteDeleteDefaultRequiresConfirm 验证删默认路由必须确认。
func TestRouteDeleteDefaultRequiresConfirm(t *testing.T) {
	r := newRuntime(t, hostFixture())
	_, perr := r.routeDelete(routeWriteRequest{Dst: "default"})
	if perr == nil {
		t.Fatal("删默认路由未要求 confirm——会立即断网")
	}
	if perr.Kind != ErrKindConflict {
		t.Fatalf("错误类别=%q，期望 conflict", perr.Kind)
	}
	result, perr := r.routeDelete(routeWriteRequest{Dst: "default", Gateway: "192.168.1.1", Dev: "enp5s0", Confirm: "tok"})
	if perr != nil {
		t.Fatalf("带 confirm 应通过: %+v", perr)
	}
	if result.Plan.Risk != RiskHigh || !result.Plan.BreaksManagement {
		t.Fatalf("删默认路由应 high/breaks: %+v", result.Plan)
	}
}

// TestRouteDeleteNotFound 验证匹配不到路由时诚实报错（不"删个差不多的"）。
func TestRouteDeleteNotFound(t *testing.T) {
	r := newRuntime(t, hostFixture())
	_, perr := r.routeDelete(routeWriteRequest{Dst: "10.99.0.0/16"})
	if perr == nil || perr.Kind != ErrKindNotFound {
		t.Fatalf("应返回 notfound: %+v", perr)
	}
}

// TestDNSValidateRejectsHostname 验证 DNS 上游拒绝主机名。
func TestDNSValidateRejectsHostname(t *testing.T) {
	r := newRuntime(t, hostFixture())
	_, perr := r.dnsSet(dnsSetRequest{Servers: []string{"dns.google"}})
	if perr == nil {
		t.Fatal("DNS 上游接受主机名——解析会形成循环")
	}
	if perr.Kind != ErrKindInvalid {
		t.Fatalf("错误类别=%q，期望 invalid", perr.Kind)
	}
}

// TestDNSValidateRejectsLoopback 验证 DNS 上游拒绝回环地址。
func TestDNSValidateRejectsLoopback(t *testing.T) {
	r := newRuntime(t, hostFixture())
	_, perr := r.dnsSet(dnsSetRequest{Servers: []string{"127.0.0.1"}})
	if perr == nil {
		t.Fatal("DNS 上游接受了回环地址")
	}
}

// TestDNSSetPlansResolvedRestart 验证 resolved 模式下计划改 resolved.conf 而不是 resolv.conf。
func TestDNSSetPlansResolvedRestart(t *testing.T) {
	r := newRuntime(t, hostFixture())
	result, perr := r.dnsSet(dnsSetRequest{Servers: []string{"223.5.5.5", "223.6.6.6"}})
	if perr != nil {
		t.Fatalf("dnsSet 错误: %+v", perr)
	}
	joined := ""
	for _, step := range result.Plan.Steps {
		joined += step.Phase + " " + step.Command + "\n"
	}
	if !strings.Contains(joined, "systemctl restart systemd-resolved") {
		t.Fatalf("resolved 模式计划缺 restart:\n%s", joined)
	}
	if !strings.Contains(joined, ResolvedConfPath) {
		t.Fatalf("resolved 模式计划未指向 %s:\n%s", ResolvedConfPath, joined)
	}
	hostPaths := strings.Join(result.Plan.HostPaths, ",")
	if !strings.Contains(hostPaths, ResolvedConfPath) {
		t.Fatalf("host_paths 未登记 resolved.conf: %v", result.Plan.HostPaths)
	}
	if result.Plan.RollbackCommand == "" {
		t.Fatal("dns 计划缺回滚命令")
	}
}

// TestChangesJournalRoundTrip 验证账本写入与读取（含 dry_run=false 才记账）。
func TestChangesJournalRoundTrip(t *testing.T) {
	r := newRuntime(t, hostFixture())
	// dry_run 缺省 → 不记账。
	if _, perr := r.ifaceSet(ifaceSetRequest{
		Iface: "enp5s0", Address: "192.168.1.50/24", Confirm: "tok",
	}); perr != nil {
		t.Fatalf("ifaceSet 错误: %+v", perr)
	}
	entries, _, _ := r.journal.Read(10)
	if len(entries) != 0 {
		t.Fatalf("dry_run 缺省不该记账本，实际 %d 条", len(entries))
	}
	// dry_run=false → 记账。
	no := false
	result, perr := r.ifaceSet(ifaceSetRequest{
		Iface: "enp5s0", Address: "192.168.1.50/24", Confirm: "tok", DryRun: &no,
	})
	if perr != nil {
		t.Fatalf("ifaceSet 错误: %+v", perr)
	}
	if !result.JournalRecorded {
		t.Fatalf("dry_run=false 应记账本: %s", result.JournalError)
	}
	entries, skipped, _ := r.journal.Read(10)
	if skipped != 0 {
		t.Fatalf("坏行数=%d", skipped)
	}
	if len(entries) != 1 {
		t.Fatalf("账本条数=%d，期望 1", len(entries))
	}
	entry := entries[0]
	if entry.Plugin != "network" || entry.Action != "iface.set" {
		t.Fatalf("账本条目=%+v", entry)
	}
	if entry.State != ChangeStatePlanned {
		t.Fatalf("state=%q，期望 planned（当前版本不执行写动作）", entry.State)
	}
	if !entry.Reversible || entry.RollbackCommand == "" {
		t.Fatalf("账本条目缺回滚信息: %+v", entry)
	}
	if entry.Before == "" || entry.After == "" {
		t.Fatalf("账本缺原值/新值: %+v", entry)
	}
}

// TestJournalSingleLineInvariant 验证含换行的字段不会破坏 JSONL 行结构。
//
// JSON 会把它转义成 \n（两个字符），所以写入后文件行数仍等于条目数——
// 这才是 JSONL 安全性的真实判据，不是"拒绝含换行的输入"。
func TestJournalSingleLineInvariant(t *testing.T) {
	journal := newChangeJournal(t.TempDir())
	if err := journal.Append(ChangeEntry{Action: "x", Target: "a\nb", Summary: "多行\n摘要"}); err != nil {
		t.Fatalf("写入失败: %v", err)
	}
	data, err := os.ReadFile(journal.Path())
	if err != nil {
		t.Fatalf("读取账本: %v", err)
	}
	lines := 0
	for _, line := range strings.Split(strings.TrimRight(string(data), "\n"), "\n") {
		if strings.TrimSpace(line) != "" {
			lines++
		}
	}
	if lines != 1 {
		t.Fatalf("账本行数=%d，期望 1（含换行的字段必须被转义而不是换行）", lines)
	}
	entries, skipped, readErr := journal.Read(10)
	if readErr != nil || skipped != 0 {
		t.Fatalf("读回失败: err=%v skipped=%d", readErr, skipped)
	}
	if len(entries) != 1 || entries[0].Target != "a\nb" {
		t.Fatalf("往返后内容不一致: %+v", entries)
	}
}

// TestJournalUnavailableWithoutStateDir 验证 stateDir 缺失时账本明确不可用。
func TestJournalUnavailableWithoutStateDir(t *testing.T) {
	journal := newChangeJournal("")
	if journal.Available() {
		t.Fatal("空 stateDir 时账本应为不可用")
	}
	if err := journal.Append(ChangeEntry{Action: "x"}); err == nil {
		t.Fatal("账本不可用时应返回错误而不是静默")
	}
}

// TestCallRejectsUnknownMethod 验证未知方法返回 E_NOTFOUND。
func TestCallRejectsUnknownMethod(t *testing.T) {
	r := newRuntime(t, hostFixture())
	_, perr := r.Call("network.bogus", nil)
	if perr == nil {
		t.Fatal("未知方法未拒绝")
	}
	if perr.Code != "E_NOTFOUND" {
		t.Fatalf("错误码=%q，期望 E_NOTFOUND", perr.Code)
	}
}

// TestCallAcceptsBareVerb 验证裸动词也可调用（协议兼容）。
func TestCallAcceptsBareVerb(t *testing.T) {
	r := newRuntime(t, hostFixture())
	result, perr := r.Call("ifaceList", nil)
	if perr != nil {
		t.Fatalf("裸动词调用失败: %+v", perr)
	}
	if len(result) == 0 {
		t.Fatal("结果为空")
	}
	var parsed IfaceListResult
	if err := json.Unmarshal(result, &parsed); err != nil {
		t.Fatalf("结果不是 IfaceListResult: %v", err)
	}
	if parsed.Count != 3 {
		t.Fatalf("网卡数=%d", parsed.Count)
	}
}

// TestWriteRequiresAdmin 验证写方法在缺少 system:admin 时拒绝。
func TestWriteRequiresAdmin(t *testing.T) {
	r := newRuntime(t, hostFixture(), CapabilityRead) // 只有读能力
	// 每个方法用**各自合法**的参数：授权检查必须在参数解码之前生效，
	// 否则"参数不全"会掩盖"没权限"，运维看到的错误码就指错方向了。
	cases := map[string]string{
		"ifaceSet":    `{"iface":"wlo1","address":"192.168.1.9/24"}`,
		"ifaceUp":     `{"iface":"wlo1"}`,
		"ifaceDown":   `{"iface":"wlo1"}`,
		"routeAdd":    `{"dst":"10.0.0.0/8","dev":"wlo1"}`,
		"routeDelete": `{"dst":"10.0.0.0/8"}`,
		"dnsSet":      `{"servers":["223.5.5.5"]}`,
	}
	for method, params := range cases {
		_, perr := r.Call(method, json.RawMessage(params))
		if perr == nil {
			t.Fatalf("%s 在无 system:admin 时未被拒绝", method)
		}
		if perr.Code != "E_UNAUTHORIZED" {
			t.Fatalf("%s 错误码=%q，期望 E_UNAUTHORIZED（参数合法时授权必须先行）", method, perr.Code)
		}
	}
}

// TestCallRejectsUnknownFields 验证严格解码拒绝未知字段。
func TestCallRejectsUnknownFields(t *testing.T) {
	r := newRuntime(t, hostFixture())
	_, perr := r.Call("ifaceSet", json.RawMessage(`{"iface":"wlo1","address":"192.168.1.9/24","bogus_field":1}`))
	if perr == nil {
		t.Fatal("未知字段未被拒绝（会让用户以为传对了参数）")
	}
	if perr.Code != "E_INVALID" {
		t.Fatalf("错误码=%q，期望 E_INVALID", perr.Code)
	}
}

// TestBusinessVerbsMatchInfoJSON 锁定 info.json 的 method_capabilities 与代码动词一致。
func TestBusinessVerbsMatchInfoJSON(t *testing.T) {
	raw, err := os.ReadFile("../../info.json")
	if err != nil {
		t.Fatalf("读取 info.json: %v", err)
	}
	var info struct {
		MethodCapabilities map[string]string `json:"method_capabilities"`
	}
	if err := json.Unmarshal(raw, &info); err != nil {
		t.Fatalf("解析 info.json: %v", err)
	}
	verbs := BusinessVerbs()
	if len(info.MethodCapabilities) != len(verbs) {
		t.Fatalf("method_capabilities=%d 条，代码动词=%d 条：两者必须一一对应",
			len(info.MethodCapabilities), len(verbs))
	}
	for _, verb := range verbs {
		method := "network." + verb
		if _, ok := info.MethodCapabilities[method]; !ok {
			t.Fatalf("info.json 缺 %s 的能力声明", method)
		}
	}
	// 能力值必须合法（读写分级）。
	allowed := map[string]bool{
		"net:read": true, "net:write": true, "system:read": true, "system:admin": true,
	}
	for method, capability := range info.MethodCapabilities {
		if !allowed[capability] {
			t.Fatalf("%s 的能力=%q 不在合法集合内", method, capability)
		}
	}
}

// TestNoTickerOrPolling 验证插件内没有周期任务（G-19）。
func TestNoTickerOrPolling(t *testing.T) {
	// 用 go/parser 简单扫描源码是过重的；这里用运行时断言 + 源码关键字检查的折中：
	// 检查本包所有 .go 文件不含 NewTicker / time.AfterFunc / time.Tick。
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("读取包目录: %v", err)
	}
	patterns := []string{"time.NewTicker", "time.NewTimer", "time.AfterFunc", "time.Tick("}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") {
			continue
		}
		if strings.HasSuffix(entry.Name(), "_test.go") {
			continue
		}
		data, readErr := os.ReadFile(entry.Name())
		if readErr != nil {
			t.Fatalf("读取 %s: %v", entry.Name(), readErr)
		}
		text := string(data)
		for _, pattern := range patterns {
			if strings.Contains(text, pattern) {
				t.Fatalf("%s 含周期任务 %q（G-19：插件内禁止 ticker/轮询）", entry.Name(), pattern)
			}
		}
	}
	_ = runtime.NumGoroutine
}
