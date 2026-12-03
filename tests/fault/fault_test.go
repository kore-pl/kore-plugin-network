// Package fault 对 network 插件做四类故障注入（kill -9 / 超时 / 磁盘满 / cgroup 超限），
// 验证方法级错误返回与降级口径。
//
// 判据（G-20 判据②）：四类各有用例、实跑不红、错误码映射稳定。每类都断言
// "错误可分类 + 不伪成功"，而不是只断言"返回了错误"。
package fault

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/pengtang1024/kore-plugin-network/internal/netop"
	"github.com/pengtang1024/kore/pkg/pluginapi"
)

// faultRunner 让每个外部命令都以注入的故障失败，模拟四类运行时故障。
type faultRunner struct {
	kind netop.FaultKind
}

// Run 返回注入的故障错误。
func (f faultRunner) Run(argv []string) ([]byte, []byte, error) {
	return nil, nil, netop.NewFaultError(f.kind, strings.Join(argv, " ")+" 执行面故障")
}

// runtimeWith 构造带 system:admin 的执行面（状态目录用 t.TempDir）。
func runtimeWith(t *testing.T, runner netop.Runner) *netop.Runtime {
	t.Helper()
	for _, name := range []string{"KORE_NETWORK_MANAGEMENT_IFACE", "KORE_MANAGEMENT_IFACE", "SSH_CONNECTION"} {
		t.Setenv(name, "")
	}
	return netop.New(netop.Options{
		Capabilities: []string{"system:admin", "system:read"},
		Runner:       runner,
		Resolve: func(name string) (string, bool) {
			// 让二进制探测全部成功，确保失败来自 Runner 而不是"命令缺失"。
			return "/usr/sbin/" + name, true
		},
		ReadFile: func(string) ([]byte, error) { return nil, os.ErrNotExist },
		StateDir: t.TempDir(),
	})
}

// assertFault 断言方法在给定故障下返回期望错误码，且不伪成功。
func assertFault(t *testing.T, kind netop.FaultKind, wantCode, wantFragment string) {
	t.Helper()
	cases := []struct {
		method string
		params string
	}{
		{"network.ifaceList", ""},
		{"network.routeList", ""},
		{"network.portListen", ""},
	}
	for _, tc := range cases {
		raw, perr := runtimeWith(t, faultRunner{kind: kind}).Call(tc.method, json.RawMessage(tc.params))
		if perr == nil {
			// 读方法走"降级不报协议错误"口径时，必须体现在结果体里。
			if tc.method == "network.ifaceList" || tc.method == "network.routeList" || tc.method == "network.portListen" {
				var degraded struct {
					Available bool   `json:"available"`
					Error     string `json:"error"`
					ErrorCode string `json:"error_code"`
				}
				if err := json.Unmarshal(raw, &degraded); err != nil {
					t.Fatalf("%s 结果无法解析: %v", tc.method, err)
				}
				if degraded.Available {
					t.Fatalf("%s 在 %s 故障下 available=true（伪成功）", tc.method, kind)
				}
				if degraded.Error == "" || degraded.ErrorCode == "" {
					t.Fatalf("%s 在 %s 故障下降级信息不完整: %+v", tc.method, kind, degraded)
				}
				if degraded.ErrorCode != wantCode {
					t.Fatalf("%s 在 %s 故障下 error_code=%q，期望 %q", tc.method, kind, degraded.ErrorCode, wantCode)
				}
				if wantFragment != "" && !strings.Contains(degraded.Error, wantFragment) {
					t.Fatalf("%s 错误信息未含 %q: %s", tc.method, wantFragment, degraded.Error)
				}
				continue
			}
			t.Fatalf("%s 在 %s 故障下未返回错误", tc.method, kind)
		}
		if perr.Code != wantCode {
			t.Fatalf("%s 在 %s 故障下错误码=%q，期望 %q（message=%s）", tc.method, kind, perr.Code, wantCode, perr.Message)
		}
		if wantFragment != "" && !strings.Contains(perr.Message, wantFragment) {
			t.Fatalf("%s 错误信息未含 %q: %s", tc.method, wantFragment, perr.Message)
		}
	}
}

// TestKillFault 注入 kill -9（进程被信号终止），期望 E_UPSTREAM。
func TestKillFault(t *testing.T) {
	assertFault(t, netop.FaultKill, "E_UPSTREAM", "信号 9")
}

// TestTimeoutFault 注入超时，期望 E_UPSTREAM。
func TestTimeoutFault(t *testing.T) {
	assertFault(t, netop.FaultTimeout, "E_UPSTREAM", "超时")
}

// TestDiskFault 注入磁盘满，期望 E_INTERNAL（环境问题，不是上游可重试）。
func TestDiskFault(t *testing.T) {
	assertFault(t, netop.FaultDisk, "E_INTERNAL", "磁盘满")
}

// TestCgroupFault 注入 cgroup 限额触发，期望 E_UNSUPPORTED + hint。
func TestCgroupFault(t *testing.T) {
	assertFault(t, netop.FaultCgroup, "E_UNSUPPORTED", "cgroup")

	// hint 必须存在且可操作（ADR-0018 降级硬要求）。
	_, perr := runtimeWith(t, faultRunner{kind: netop.FaultCgroup}).
		Call("network.ifaceList", nil)
	if perr != nil {
		if perr.Detail == nil {
			t.Fatal("cgroup 故障缺 detail（应带 hint）")
		}
		var detail map[string]string
		if err := json.Unmarshal(perr.Detail, &detail); err != nil {
			t.Fatalf("detail 解析失败: %v", err)
		}
		if detail["hint"] == "" {
			t.Fatalf("cgroup 故障缺 hint: %+v", detail)
		}
		return
	}
	t.Log("cgroup 故障走降级路径（读方法不返回协议错误）")
}

// TestFaultErrorContract 验证故障错误体结构完整（code + message 非空）。
func TestFaultErrorContract(t *testing.T) {
	for _, kind := range []netop.FaultKind{netop.FaultKill, netop.FaultTimeout, netop.FaultDisk, netop.FaultCgroup} {
		_, perr := runtimeWith(t, faultRunner{kind: kind}).Call("network.ifaceList", nil)
		if perr == nil {
			// 读方法降级：错误必须落在结果体里，已在 assertFault 覆盖。
			continue
		}
		if perr.Code == "" {
			t.Fatalf("%s 故障的 code 为空", kind)
		}
		if perr.Message == "" {
			t.Fatalf("%s 故障的 message 为空", kind)
		}
		if !strings.HasPrefix(perr.Code, "E_") {
			t.Fatalf("%s 故障的 code=%q 不是 E_* 形式", kind, perr.Code)
		}
	}
}

// TestHealthyRunnerNoFault 是反例自证：不注入故障时不能出现故障码。
//
// 没有这条，"所有故障都返回 E_UPSTREAM"的退化实现也能让上面的用例通过。
func TestHealthyRunnerNoFault(t *testing.T) {
	r := runtimeWith(t, healthyRunner{})
	raw, perr := r.Call("network.ifaceList", nil)
	if perr != nil {
		t.Fatalf("无故障时不该报错: %+v", perr)
	}
	var result struct {
		Available bool `json:"available"`
		Count     int  `json:"count"`
	}
	if err := json.Unmarshal(raw, &result); err != nil {
		t.Fatalf("解析结果: %v", err)
	}
	if !result.Available {
		t.Fatal("无故障时应 available=true")
	}
	if result.Count != 1 {
		t.Fatalf("网卡数=%d，期望 1", result.Count)
	}
}

// healthyRunner 返回最小的合法输出，供反例自证使用。
type healthyRunner struct{}

// Run 返回 `ip -j addr` / `ip -j route` 的最小合法 JSON。
func (healthyRunner) Run(argv []string) ([]byte, []byte, error) {
	joined := strings.Join(argv, " ")
	switch {
	case strings.Contains(joined, "-j addr show"):
		return []byte(`[{"ifindex":1,"ifname":"lo","flags":["LOOPBACK","UP"],"mtu":65536,` +
			`"operstate":"UNKNOWN","link_type":"loopback","address":"00:00:00:00:00:00",` +
			`"addr_info":[{"family":"inet","local":"127.0.0.1","prefixlen":8,"scope":"host","label":"lo"}]}]`), nil, nil
	case strings.Contains(joined, "-j route show"):
		return []byte(`[]`), nil, nil
	case strings.Contains(joined, "-j -6 route show"):
		return []byte(`[]`), nil, nil
	case strings.Contains(joined, "-tulpn"):
		return []byte(""), nil, nil
	case strings.Contains(joined, "status"):
		return []byte(""), nil, nil
	}
	return nil, nil, nil
}

// TestApplyFaultRecordsFailed 验证真实执行路径上的故障被记成 failed，绝不伪装 applied。
//
// 这是 0.1.1 账本诚实性的关键判据：旧版本写动作不执行，故障测试只覆盖读方法；
// 现在有了 apply 路径，若它在故障下把账本记成 applied，就是"明明失败却说成功"。
//
// 用 hybridRunner：读面返回合法 `ip -j addr`，写面（`ip link set`）注入故障。
// 若读面也故障，方法会在校验阶段就失败，根本走不到 executePlan——那样测不到要点。
func TestApplyFaultRecordsFailed(t *testing.T) {
	for _, kind := range []netop.FaultKind{netop.FaultKill, netop.FaultTimeout, netop.FaultDisk, netop.FaultCgroup} {
		t.Run(string(kind), func(t *testing.T) {
			r := newHybridRuntime(t, kind)
			no := false
			raw, perr := r.Call("network.ifaceUp", marshal(t, map[string]any{
				"iface": "lo", "apply": true, "dry_run": no, "confirm": "tok", "force": true,
			}))
			if perr != nil {
				t.Fatalf("apply 故障不该变成协议错误（结论应放进 execution）: %+v", perr)
			}
			var result struct {
				Plan struct {
					Mode      string `json:"mode"`
					Execution struct {
						Attempted bool   `json:"attempted"`
						Applied   bool   `json:"applied"`
						Verified  bool   `json:"verified"`
						Error     string `json:"error"`
						ErrorCode string `json:"error_code"`
					} `json:"execution"`
				} `json:"plan"`
			}
			if err := json.Unmarshal(raw, &result); err != nil {
				t.Fatalf("解析结果: %v", err)
			}
			if !result.Plan.Execution.Attempted {
				t.Fatal("apply=true 必须 attempted=true")
			}
			if result.Plan.Execution.Applied || result.Plan.Execution.Verified {
				t.Fatalf("%s 故障下不应 applied/verified: %+v", kind, result.Plan.Execution)
			}
			if result.Plan.Execution.Error == "" || result.Plan.Execution.ErrorCode == "" {
				t.Fatalf("%s 故障下必须给出 error + error_code: %+v", kind, result.Plan.Execution)
			}
			// 账本必须是 failed —— 这是"不说谎"的最终判据。
			entries, _, err := netop.NewChangeJournalForTest(r.StateDir()).ReadForTest(0)
			if err != nil {
				t.Fatalf("读账本失败: %v", err)
			}
			if len(entries) != 1 {
				t.Fatalf("应有 1 条账本，实际 %d", len(entries))
			}
			if entries[0].State != "failed" {
				t.Fatalf("%s 故障下账本 state=%q，必须是 failed（applied 就是说谎）",
					kind, entries[0].State)
			}
			if entries[0].FailedStep == "" {
				t.Fatal("failed 条目应带失败步证据（argv + stderr）")
			}
		})
	}
}

// hybridRunner 读面返回合法数据、写面注入故障，覆盖 apply 执行路径的故障处理。
type hybridRunner struct {
	kind netop.FaultKind
}

// Run 对读命令返回最小合法 JSON，对 `ip link set` 返回注入故障。
func (h hybridRunner) Run(argv []string) ([]byte, []byte, error) {
	joined := strings.Join(argv, " ")
	switch {
	case strings.Contains(joined, "link set"):
		return nil, []byte("注入故障"), netop.NewFaultError(h.kind, "ip link set 执行面故障")
	case strings.Contains(joined, "-j addr show"):
		return []byte(`[{"ifindex":1,"ifname":"lo","flags":["LOOPBACK","UP"],"mtu":65536,` +
			`"operstate":"UNKNOWN","link_type":"loopback","address":"00:00:00:00:00:00",` +
			`"addr_info":[{"family":"inet","local":"127.0.0.1","prefixlen":8,"scope":"host","label":"lo"}]}]`), nil, nil
	case strings.Contains(joined, "-j route show"):
		return []byte(`[]`), nil, nil
	case strings.Contains(joined, "-j -6 route show"):
		return []byte(`[]`), nil, nil
	}
	return nil, nil, nil
}

// newHybridRuntime 构造带指定故障类别的 hybrid 执行面。
func newHybridRuntime(t *testing.T, kind netop.FaultKind) *netop.Runtime {
	t.Helper()
	for _, name := range []string{"KORE_NETWORK_MANAGEMENT_IFACE", "KORE_MANAGEMENT_IFACE", "SSH_CONNECTION"} {
		t.Setenv(name, "")
	}
	return netop.New(netop.Options{
		Capabilities: []string{"system:admin", "system:read"},
		Runner:       hybridRunner{kind: kind},
		Resolve:      func(name string) (string, bool) { return "/usr/sbin/" + name, true },
		ReadFile:     func(string) ([]byte, error) { return nil, os.ErrNotExist },
		StateDir:     t.TempDir(),
	})
}

// marshal 把参数序列化为 JSON（避免手写长字符串出错）。
func marshal(t *testing.T, value any) json.RawMessage {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("序列化参数失败: %v", err)
	}
	return data
}

// 确保 pluginapi 被引用（错误码常量口径一致）。
var _ = pluginapi.E_UPSTREAM
