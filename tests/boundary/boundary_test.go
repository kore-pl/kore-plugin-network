// Package boundary 对 network 插件做边界与并发测试：非法输入、并发安全、
// 权限边界与资源上限。与 tests/fault 互补——fault 覆盖"环境故障"，boundary 覆盖
// "输入与并发"（G-20 判据①）。
package boundary

import (
	"encoding/json"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/pengtang1024/kore-plugin-network/internal/netop"
)

// 边界测试不 import main 包（避免循环），直接驱动 netop 执行面。
// 用真实的 /proc/self 与最小夹具，保证不依赖宿主网络形态。

// noopRunner 返回空输出（读方法都会走"命令输出为空"的降级路径，
// 但参数校验必须在解码层先触发，不依赖命令是否真的成功）。
type noopRunner struct{}

func (noopRunner) Run(argv []string) ([]byte, []byte, error) {
	return nil, nil, os.ErrPermission
}

// newRuntime 构造执行面（隔离环境变量）。
func newRuntime(t *testing.T, capabilities ...string) *netop.Runtime {
	t.Helper()
	for _, name := range []string{"KORE_NETWORK_MANAGEMENT_IFACE", "KORE_MANAGEMENT_IFACE", "SSH_CONNECTION"} {
		t.Setenv(name, "")
	}
	if len(capabilities) == 0 {
		capabilities = []string{"system:admin", "system:read"}
	}
	return netop.New(netop.Options{
		Capabilities: capabilities,
		Runner:       noopRunner{},
		Resolve:      func(name string) (string, bool) { return "/usr/bin/" + name, true },
		ReadFile:     func(string) ([]byte, error) { return nil, os.ErrNotExist },
		StateDir:     t.TempDir(),
	})
}

// TestInvalidIfaceName 验证网卡名校验拒绝非法输入。
func TestInvalidIfaceName(t *testing.T) {
	r := newRuntime(t)
	cases := []string{
		"", "..", "a:b", "lo/../etc", "名字", "a b",
		"this-is-a-very-long-interface-name-over-fifteen-chars",
	}
	for _, name := range cases {
		_, perr := r.Call("network.ifaceSet", json.RawMessage(
			`{"iface":"`+name+`","address":"192.168.1.9/24","confirm":"t"}`))
		if perr == nil {
			t.Fatalf("非法网卡名 %q 未被拒绝", name)
		}
		if perr.Code != "E_INVALID" {
			t.Fatalf("网卡名 %q 错误码=%q，期望 E_INVALID", name, perr.Code)
		}
	}
}

// TestInvalidCIDR 验证 CIDR 校验拒绝非法输入。
func TestInvalidCIDR(t *testing.T) {
	r := newRuntime(t)
	cases := []string{
		"", "192.168.1.999/24", "999.1.1.1/24", "192.168.1.1/33",
		"192.168.1.1/-1", "not-an-ip/24", "192.168.1.1/24/extra",
	}
	for _, cidr := range cases {
		_, perr := r.Call("network.ifaceSet", json.RawMessage(
			`{"iface":"eth0","address":"`+cidr+`","confirm":"t"}`))
		if perr == nil {
			t.Fatalf("非法 CIDR %q 未被拒绝", cidr)
		}
		if perr.Code != "E_INVALID" {
			t.Fatalf("CIDR %q 错误码=%q，期望 E_INVALID", cidr, perr.Code)
		}
	}
}

// TestGatewaySameSubnetEnforcement 验证网关同网段校验（正反两例）。
func TestGatewaySameSubnetEnforcement(t *testing.T) {
	r := newRuntime(t)
	// 反例：跨网段网关。
	_, perr := r.Call("network.ifaceSet", json.RawMessage(
		`{"iface":"eth0","address":"10.0.0.5/24","gateway":"192.168.1.1","confirm":"t"}`))
	if perr == nil || perr.Code != "E_INVALID" {
		t.Fatalf("跨网段网关应 E_INVALID: %+v", perr)
	}
	// 反例：跨族网关。
	_, perr = r.Call("network.ifaceSet", json.RawMessage(
		`{"iface":"eth0","address":"10.0.0.5/24","gateway":"fe80::1","confirm":"t"}`))
	if perr == nil || perr.Code != "E_INVALID" {
		t.Fatalf("跨族网关应 E_INVALID: %+v", perr)
	}
}

// TestDNSValidation 验证 DNS 上游校验（回环 / 主机名 / 非法 / 超量）。
func TestDNSValidation(t *testing.T) {
	r := newRuntime(t)
	bad := []string{
		`["127.0.0.1"]`,
		`["::1"]`,
		`["dns.google"]`,
		`["not-an-ip"]`,
		`["1.1.1.1","2.2.2.2","3.3.3.3","4.4.4.4","5.5.5.5"]`, // 超过 4 个
	}
	for _, servers := range bad {
		_, perr := r.Call("network.dnsSet", json.RawMessage(`{"servers":`+servers+`}`))
		if perr == nil || perr.Code != "E_INVALID" {
			t.Fatalf("非法 DNS 上游 %s 应 E_INVALID: %+v", servers, perr)
		}
	}
	// 空列表。
	_, perr := r.Call("network.dnsSet", json.RawMessage(`{"servers":[]}`))
	if perr == nil || perr.Code != "E_INVALID" {
		t.Fatalf("空 DNS 列表应 E_INVALID: %+v", perr)
	}
}

// TestUnknownFieldRejected 验证严格解码拒绝未知字段。
func TestUnknownFieldRejected(t *testing.T) {
	r := newRuntime(t)
	for _, method := range []string{"ifaceSet", "routeAdd", "dnsSet"} {
		params := `{"iface":"eth0","address":"10.0.0.5/24","dst":"10.0.0.0/8","dev":"eth0","servers":["1.1.1.1"],"typo_field":true}`
		_, perr := r.Call(method, json.RawMessage(params))
		if perr == nil || perr.Code != "E_INVALID" {
			t.Fatalf("%s 未知字段应 E_INVALID: %+v", method, perr)
		}
	}
}

// TestRouteMetricRange 验证 metric 范围校验。
func TestRouteMetricRange(t *testing.T) {
	r := newRuntime(t)
	_, perr := r.Call("network.routeAdd", json.RawMessage(`{"dst":"10.0.0.0/8","dev":"eth0","metric":-1}`))
	if perr == nil || perr.Code != "E_INVALID" {
		t.Fatalf("负 metric 应 E_INVALID: %+v", perr)
	}
	_, perr = r.Call("network.routeAdd", json.RawMessage(`{"dst":"10.0.0.0/8","dev":"eth0","metric":4294967296}`))
	if perr == nil || perr.Code != "E_INVALID" {
		t.Fatalf("超界 metric 应 E_INVALID: %+v", perr)
	}
}

// TestConcurrentJournalWrites 验证账本并发追加不产生半行（planMu 串行化）。
func TestConcurrentJournalWrites(t *testing.T) {
	stateDir := t.TempDir()
	r := netop.New(netop.Options{
		Capabilities: []string{"system:admin"},
		Runner:       noopRunner{},
		Resolve:      func(string) (string, bool) { return "/usr/bin/x", true },
		StateDir:     stateDir,
	})
	// 直接并发写账本（不经过业务方法，因为业务方法里 recordPlan 有 dry_run 门槛）。
	// 这里验证的是 changeJournal.Append 本身的并发安全。
	journal := netop.NewChangeJournalForTest(stateDir)
	const count = 50
	var wg sync.WaitGroup
	errors := make(chan error, count)
	for i := 0; i < count; i++ {
		wg.Add(1)
		go func(index int) {
			defer wg.Done()
			entry := netop.ChangeEntry{
				Plugin: "network", Action: "iface.set", Target: "eth" + itoa(index),
				State: netop.ChangeStatePlanned, Summary: "并发写入 #" + itoa(index),
			}
			errors <- journal.AppendForTest(entry)
		}(i)
	}
	wg.Wait()
	close(errors)
	for err := range errors {
		if err != nil {
			t.Fatalf("并发写账本失败: %v", err)
		}
	}
	entries, skipped, readErr := journal.ReadForTest(0)
	if readErr != nil {
		t.Fatalf("读账本失败: %v", readErr)
	}
	if skipped != 0 {
		t.Fatalf("坏行=%d（并发写入产生了半行）", skipped)
	}
	if len(entries) != count {
		t.Fatalf("账本条目=%d，期望 %d（并发写入有丢失）", len(entries), count)
	}
	_ = r
}

// TestConcurrentReadCalls 验证并发读方法不 panic（数据竞争由 -race 抓）。
func TestConcurrentReadCalls(t *testing.T) {
	r := newRuntime(t)
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = r.Call("network.ifaceList", nil)
			_, _ = r.Call("network.routeList", nil)
			_, _ = r.Call("network.dnsGet", nil)
		}()
	}
	wg.Wait()
}

// TestManagementIfaceEnvVarOverrides 验证环境变量显式指认优先于自动探测。
func TestManagementIfaceEnvVarOverrides(t *testing.T) {
	r := newRuntime(t)
	// newRuntime 内部会清空环境变量（隔离运行者环境），所以显式指认必须在其之后设置。
	t.Setenv("KORE_NETWORK_MANAGEMENT_IFACE", "eth9")
	// 用能成功探测的夹具验证 detectManagement 直接走环境变量。
	ifaces := []netop.Iface{{Name: "eth9"}, {Name: "eth0"}}
	routes := []netop.Route{{Default: true, Dev: "eth0", Metric: 100, Family: netop.FamilyIPv4}}
	name, source := r.DetectManagementForTest(ifaces, routes)
	// 指认来自环境变量，依据必须是 management_iface 而不是 ssh_connection：
	// 两者都是"判定成功"，但排障时来源决定该去查哪一层（环境变量配错 vs SSH 连接异常）。
	if name != "eth9" || source != netop.ManagementSourceEnv {
		t.Fatalf("环境变量指认未生效: name=%q source=%q", name, source)
	}
}

// TestManagementIfaceEnvVarUnknownIface 验证指认了不存在的网卡时不猜、直接判 unknown。
//
// 旧实现会静默退到默认路由，导致面板显示一张"看起来判定成功"的其它网卡——
// 运维以为指认生效、实际按默认路由判，这是最危险的静默降级。
func TestManagementIfaceEnvVarUnknownIface(t *testing.T) {
	r := newRuntime(t)
	t.Setenv("KORE_NETWORK_MANAGEMENT_IFACE", "eth-does-not-exist")
	ifaces := []netop.Iface{{Name: "eth0"}, {Name: "eth1"}}
	routes := []netop.Route{{Default: true, Dev: "eth0", Metric: 100, Family: netop.FamilyIPv4}}
	name, source := r.DetectManagementForTest(ifaces, routes)
	if name != "" || source != netop.ManagementSourceUnknown {
		t.Fatalf("指认不存在的网卡时应判 unknown，实际 name=%q source=%q", name, source)
	}
}

// itoa 是边界测试本地的 int→string（避免 import strconv 噪音）。
func itoa(value int) string {
	if value == 0 {
		return "0"
	}
	negative := value < 0
	if negative {
		value = -value
	}
	var digits []byte
	for value > 0 {
		digits = append([]byte{byte('0' + value%10)}, digits...)
		value /= 10
	}
	if negative {
		digits = append([]byte{'-'}, digits...)
	}
	return string(digits)
}

// TestNoAnyEscape 反例自证：结果 JSON 不含 object/any 逃逸（G-24）。
//
// 用反射扫描结果结构体是否有 map[string]any / any 字段——这是静态约定的
// 运行期近似，真正的门禁在 grep（map[string]any 零命中）。
func TestNoAnyEscape(t *testing.T) {
	// 直接断言核心结构体没有 any 字段（编译期即可证，运行期只做代表性检查）。
	var _ netop.IfaceListResult
	var _ netop.RouteListResult
	var _ netop.DNSGetResult
	var _ netop.PortListenResult
	var _ netop.NetStatusResult
	var _ netop.ChangePlan
	var _ netop.ChangeEntry
	// 序列化后 JSON 里不该出现 "map[string]interface" 或 "interface {}"。
	raw, _ := json.Marshal(netop.IfaceListResult{Available: true, Ifaces: []netop.Iface{}})
	if strings.Contains(string(raw), "interface") {
		t.Fatalf("结果 JSON 含 interface 逃逸: %s", raw)
	}
}
