package main

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/pengtang1024/kore-plugin-network/internal/netop"
	"github.com/pengtang1024/kore/pkg/pluginapi"
)

// TestMethodCapabilitiesCoverBusinessVerbs 锁定 info.json 的 method_capabilities：
// 业务动词必须全量声明、读写分级正确，且不得声明不存在的动词。
func TestMethodCapabilitiesCoverBusinessVerbs(t *testing.T) {
	raw, err := os.ReadFile("info.json")
	if err != nil {
		t.Fatalf("读取 info.json 失败: %v", err)
	}
	var info struct {
		Capabilities       []string          `json:"capabilities"`
		MethodCapabilities map[string]string `json:"method_capabilities"`
	}
	if err := json.Unmarshal(raw, &info); err != nil {
		t.Fatalf("info.json 解析失败: %v", err)
	}
	want := map[string]string{
		"network.ifaceList":   "net:read",
		"network.ifaceSet":    "net:write",
		"network.ifaceUp":     "net:write",
		"network.ifaceDown":   "net:write",
		"network.routeList":   "net:read",
		"network.routeAdd":    "net:write",
		"network.routeDelete": "net:write",
		"network.dnsGet":      "net:read",
		"network.dnsSet":      "net:write",
		"network.portListen":  "net:read",
		"network.netStatus":   "net:read",
		"network.changes":     "system:read",
		"network.validate":    "net:read",
	}
	if len(info.MethodCapabilities) != len(want) {
		t.Fatalf("method_capabilities 条数=%d，期望 %d：%v",
			len(info.MethodCapabilities), len(want), info.MethodCapabilities)
	}
	for method, capability := range want {
		got, ok := info.MethodCapabilities[method]
		if !ok {
			t.Fatalf("缺少 %s 的能力声明", method)
		}
		if got != capability {
			t.Fatalf("%s 能力=%q，期望 %q", method, got, capability)
		}
	}
	// 每个方法级能力的值必须在该插件声明的 capabilities 里（否则内核授权会失败）。
	declared := make(map[string]struct{}, len(info.Capabilities))
	for _, capability := range info.Capabilities {
		declared[capability] = struct{}{}
	}
	for method, capability := range info.MethodCapabilities {
		if _, ok := declared[capability]; !ok {
			t.Fatalf("%s 的方法级能力 %q 未出现在插件级 capabilities %v 中", method, capability, info.Capabilities)
		}
	}
}

// TestInfoJSONRequiredFields 校验 G-17 + 协议 §3.1 的 14 项必填字段键存在。
func TestInfoJSONRequiredFields(t *testing.T) {
	raw, err := os.ReadFile("info.json")
	if err != nil {
		t.Fatalf("读取 info.json: %v", err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatalf("解析 info.json: %v", err)
	}
	required := []string{
		"id", "name", "version", "protocol", "entry", "capabilities", "resources",
		"requires_kore", "triggers", "depends_on", "conflicts", "scenario_tags",
		"size_bytes", "depth_level",
	}
	for _, key := range required {
		if _, ok := fields[key]; !ok {
			t.Fatalf("info.json 缺必填字段 %q（协议 §3.1 + G-17 + G-20）", key)
		}
	}
	// resources 三子键都必须存在。
	var resources struct {
		MemoryMB *int   `json:"memory_mb"`
		CPUQuota string `json:"cpu_quota"`
		PidsMax  *int   `json:"pids_max"`
	}
	resRaw, ok := fields["resources"]
	if !ok {
		t.Fatal("缺 resources")
	}
	if err := json.Unmarshal(resRaw, &resources); err != nil {
		t.Fatalf("解析 resources: %v", err)
	}
	if resources.MemoryMB == nil || resources.CPUQuota == "" || resources.PidsMax == nil {
		t.Fatalf("resources 三子键不齐: %+v", resources)
	}
	// 预算口径：4–12 MiB。
	if *resources.MemoryMB < 4 || *resources.MemoryMB > 12 {
		t.Fatalf("memory_mb=%d 超出 4–12", *resources.MemoryMB)
	}
}

// TestInfoJSONDepthLevelHonest 校验 depth_level 声明与实测能力一致。
//
// 诚实口径：本插件声明 production，必须同时具备 tests/fault/ 四类故障用例
// 与 tests/boundary/ 边界用例——这个测试只断言"声明值合法"，
// 文件存在性由 G-20 的 presets-check 与 go test ./tests/... 实际覆盖。
func TestInfoJSONDepthLevelHonest(t *testing.T) {
	raw, err := os.ReadFile("info.json")
	if err != nil {
		t.Fatalf("读取 info.json: %v", err)
	}
	var info struct {
		DepthLevel string `json:"depth_level"`
	}
	if err := json.Unmarshal(raw, &info); err != nil {
		t.Fatalf("解析 info.json: %v", err)
	}
	if info.DepthLevel != "production" && info.DepthLevel != "basic" {
		t.Fatalf("depth_level=%q 不在 production|basic 内", info.DepthLevel)
	}
	if info.DepthLevel != "production" {
		t.Fatalf("本插件声明 %q：读面与写面均完整，故障四类与边界用例齐备，应声明 production", info.DepthLevel)
	}
}

// TestInfoJSONRootActionsSchema 用公开 SDK 校验 root_actions（本仓为空但要合法）。
func TestInfoJSONRootActionsSchema(t *testing.T) {
	raw, err := os.ReadFile("info.json")
	if err != nil {
		t.Fatalf("读取 info.json: %v", err)
	}
	var snapshot struct {
		RequiresRoot bool                   `json:"requires_root"`
		RootActions  []pluginapi.RootAction `json:"root_actions"`
	}
	if err := json.Unmarshal(raw, &snapshot); err != nil {
		t.Fatalf("解析 info.json: %v", err)
	}
	if len(snapshot.RootActions) == 0 {
		if snapshot.RequiresRoot {
			// requires_root=true + 空 root_actions 是合法的（表示"需要 root 但当前没有
			// 可经通道执行的动作"），但必须能解释为什么——见 README 的诚实披露。
			t.Log("requires_root=true 且 root_actions 为空：写动作因形状表缺 ip/nmcli/netplan 无法经通道执行，" +
				"已在 README/docs 显式披露")
		}
		return
	}
	if !snapshot.RequiresRoot {
		t.Fatal("root_actions 非空时 requires_root 必须为 true（协议 §3.1.3 / ADR-0018）")
	}
	if len(snapshot.RootActions) > 20 {
		t.Fatalf("root_actions=%d 条，超过协议上限 20", len(snapshot.RootActions))
	}
	seen := make(map[string]int, len(snapshot.RootActions))
	for i, action := range snapshot.RootActions {
		if prev, ok := seen[action.ID]; ok {
			t.Errorf("root_actions[%d] id=%q 与 root_actions[%d] 重复", i, action.ID, prev)
		}
		seen[action.ID] = i
		if err := pluginapi.ValidateRootAction(action); err != nil {
			t.Errorf("root_actions[%d] id=%q 未通过 SDK schema 校验: %v", i, action.ID, err)
		}
	}
}

// TestDispatchUnknownMethod 验证未知方法返回 E_NOTFOUND 而不是空结果。
func TestDispatchUnknownMethod(t *testing.T) {
	cfg := &config{id: "network", startedAt: nowForTest()}
	runtime := netop.New(netop.Options{Capabilities: []string{"system:admin"}})
	response, shutdown := dispatch(&pluginapi.Request{Method: "network.nope"}, cfg, runtime, testLogger())
	if shutdown {
		t.Fatal("未知方法不该触发 shutdown")
	}
	if response.Error == nil {
		t.Fatal("未知方法未返回错误")
	}
	if response.Error.Code != pluginapi.E_NOTFOUND {
		t.Fatalf("错误码=%q，期望 E_NOTFOUND", response.Error.Code)
	}
}

// TestDispatchShutdown 验证 kore.shutdown 返回 ok 并要求退出。
func TestDispatchShutdown(t *testing.T) {
	cfg := &config{id: "network", startedAt: nowForTest()}
	runtime := netop.New(netop.Options{})
	response, shutdown := dispatch(&pluginapi.Request{Method: "kore.shutdown"}, cfg, runtime, testLogger())
	if !shutdown {
		t.Fatal("kore.shutdown 应要求退出")
	}
	if string(response.Result) != `{"ok":true}` {
		t.Fatalf("结果=%s", response.Result)
	}
}

// TestDispatchPing 验证 kore.ping 返回 ready。
func TestDispatchPing(t *testing.T) {
	cfg := &config{id: "network", startedAt: nowForTest()}
	runtime := netop.New(netop.Options{})
	response, _ := dispatch(&pluginapi.Request{Method: "kore.ping"}, cfg, runtime, testLogger())
	if response.Error != nil {
		t.Fatalf("ping 失败: %+v", response.Error)
	}
	var result statusResult
	if err := json.Unmarshal(response.Result, &result); err != nil {
		t.Fatalf("解析 ping 结果: %v", err)
	}
	if result.Status != "ready" {
		t.Fatalf("status=%q，期望 ready", result.Status)
	}
}
