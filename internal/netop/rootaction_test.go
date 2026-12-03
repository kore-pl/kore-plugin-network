package netop

import (
	"testing"

	"github.com/pengtang1024/kore/pkg/pluginapi"
)

// TestRootActionArgsMatchKernelShape 用内核 SDK 的形状校验钉住「声明 argv + 追加 args」。
//
// 这是提权通道的**执行期**判据：info.json 里的声明 argv 必须匹配某个语句形状，
// 运行期 args 必须逐位匹配该形状的 Tail。插件侧单测写宽松没用，必须以 SDK 为准。
func TestRootActionArgsMatchKernelShape(t *testing.T) {
	cases := []struct {
		id       string
		declared []string
		appended []string
	}{
		{ActionIPAddrReplace, []string{"ip", "addr", "replace"}, []string{"192.168.1.50/24", "dev", "wlo1"}},
		{ActionIPRouteReplace, []string{"ip", "route", "replace"}, []string{"default", "via", "192.168.1.1", "dev", "wlo1"}},
		{ActionIPRouteAdd, []string{"ip", "route", "add"}, []string{"10.0.0.0/24", "via", "10.0.0.1", "dev", "eth0"}},
		{ActionIPRouteDel, []string{"ip", "route", "del"}, []string{"10.0.0.0/24", "dev", "eth0"}},
		{ActionIPLinkUp, []string{"ip", "link", "set", "dev"}, []string{"wlo1", "up"}},
		{ActionIPLinkDown, []string{"ip", "link", "set", "dev"}, []string{"wlo1", "down"}},
	}
	for _, tc := range cases {
		t.Run(tc.id, func(t *testing.T) {
			action := pluginapi.RootAction{ID: tc.id, Argv: tc.declared, TimeoutS: 30}
			if err := pluginapi.ValidateRootAction(action); err != nil {
				t.Fatalf("ValidateRootAction: %v", err)
			}
			if err := pluginapi.ValidateRootAppendedArgv(tc.declared, tc.appended); err != nil {
				t.Fatalf("ValidateRootAppendedArgv(%v): %v", tc.appended, err)
			}
		})
	}
}

// TestExecutePlanPrefersRootAction 验证通道优先：runner 的 apply 调用不应发生。
func TestExecutePlanPrefersRootAction(t *testing.T) {
	fixture := hostFixture()
	fixture.outputs["ip -j addr show dev wlo1"] = `[{"ifname":"wlo1","addr_info":[` +
		`{"family":"inet","local":"10.99.7.7","prefixlen":24,"scope":"global","label":"wlo1"}]}]`
	r := newRuntime(t, fixture)
	var called bool
	var gotID string
	r.rootAction = func(actionID string, args []string) ([]byte, int, error) {
		called = true
		gotID = actionID
		return []byte("ok"), 0, nil
	}
	r.root = func() bool { return false }

	plan := ChangePlan{Steps: []PlanStep{{
		Phase: "apply", Argv: []string{"ip", "addr", "replace", "10.99.7.7/24", "dev", "wlo1"},
		RootActionID: ActionIPAddrReplace, RootArgs: []string{"10.99.7.7/24", "dev", "wlo1"},
	}}}
	result := r.executePlan(plan, []string{"ip", "-j", "addr", "show", "dev", "wlo1"}, func(out []byte) bool {
		return jsonHasAddr(out, "10.99.7.7", "24")
	})
	if !called || gotID != ActionIPAddrReplace {
		t.Fatalf("通道未被优先调用: called=%v id=%q", called, gotID)
	}
	if !result.Applied || !result.Verified {
		t.Fatalf("通道成功后应 applied+verified: %+v", result)
	}
}

// TestExecutePlanRootFallback 验证通道缺失但进程是 root 时退回直接 exec。
func TestExecutePlanRootFallback(t *testing.T) {
	fixture := hostFixture()
	fixture.outputs["ip addr replace 10.99.7.7/24 dev wlo1"] = ""
	fixture.outputs["ip -j addr show dev wlo1"] = `[{"ifname":"wlo1","addr_info":[` +
		`{"family":"inet","local":"10.99.7.7","prefixlen":24,"scope":"global","label":"wlo1"}]}]`
	r := newRuntime(t, fixture)
	r.rootAction = nil
	r.root = func() bool { return true }

	plan := ChangePlan{Steps: []PlanStep{{
		Phase: "apply", Argv: []string{"ip", "addr", "replace", "10.99.7.7/24", "dev", "wlo1"},
	}}}
	result := r.executePlan(plan, []string{"ip", "-j", "addr", "show", "dev", "wlo1"}, func(out []byte) bool {
		return jsonHasAddr(out, "10.99.7.7", "24")
	})
	if !result.Applied || !result.Verified {
		t.Fatalf("root 直跑应 applied+verified: %+v", result)
	}
}

// TestExecutePlanNoChannelNoRoot 验证低权且无通道时如实 E_NEED_ROOT。
func TestExecutePlanNoChannelNoRoot(t *testing.T) {
	r := newRuntime(t, hostFixture())
	r.rootAction = nil
	r.root = func() bool { return false }

	plan := ChangePlan{Steps: []PlanStep{{
		Phase: "apply", Argv: []string{"ip", "addr", "replace", "10.99.7.7/24", "dev", "wlo1"},
		RootActionID: ActionIPAddrReplace, RootArgs: []string{"10.99.7.7/24", "dev", "wlo1"},
	}}}
	result := r.executePlan(plan, []string{"ip", "-j", "addr", "show", "dev", "wlo1"}, nil)
	if result.Applied || result.Verified {
		t.Fatalf("无通道低权不应 applied/verified: %+v", result)
	}
	if result.ErrorCode != "E_NEED_ROOT" {
		t.Fatalf("error_code=%q，期望 E_NEED_ROOT", result.ErrorCode)
	}
}

// TestExecutePlanChannelErrorPreservesCode 验证通道协议错误码不被压成统一错误。
func TestExecutePlanChannelErrorPreservesCode(t *testing.T) {
	r := newRuntime(t, hostFixture())
	r.rootAction = func(actionID string, args []string) ([]byte, int, error) {
		return nil, -1, &ChannelError{Code: "E_NEED_ROOT", Message: "内核未以 root 运行"}
	}
	r.root = func() bool { return false }

	plan := ChangePlan{Steps: []PlanStep{{
		Phase: "apply", Argv: []string{"ip", "addr", "replace", "10.99.7.7/24", "dev", "wlo1"},
		RootActionID: ActionIPAddrReplace, RootArgs: []string{"10.99.7.7/24", "dev", "wlo1"},
	}}}
	result := r.executePlan(plan, []string{"ip", "-j", "addr", "show", "dev", "wlo1"}, nil)
	if result.Applied {
		t.Fatal("通道失败不应 applied")
	}
	if result.ErrorCode != "E_NEED_ROOT" {
		t.Fatalf("error_code=%q，期望 E_NEED_ROOT", result.ErrorCode)
	}
}

// TestExecutePlanUnsupportedCombination 验证有通道但步骤无映射时给 E_UNSUPPORTED。
func TestExecutePlanUnsupportedCombination(t *testing.T) {
	r := newRuntime(t, hostFixture())
	r.rootAction = func(actionID string, args []string) ([]byte, int, error) {
		return []byte("ok"), 0, nil
	}
	r.root = func() bool { return false }

	plan := ChangePlan{Steps: []PlanStep{{
		Phase: "apply", Argv: []string{"ip", "route", "add", "10.0.0.0/24", "dev", "eth0", "metric", "100"},
	}}}
	result := r.executePlan(plan, []string{"ip", "-j", "route", "show"}, nil)
	if result.ErrorCode != "E_UNSUPPORTED" {
		t.Fatalf("error_code=%q，期望 E_UNSUPPORTED", result.ErrorCode)
	}
}
