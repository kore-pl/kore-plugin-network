package netop

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// 本文件锁定 0.1.1 的三组新判据（缺任一条都会让「解除写能力」变成假话）：
//
//  1. **形状对齐**：每个写动作与内核 rootpolicy 的结论必须与事实一致
//     （ip 形状存在但无 Tail / ip link 无形状 / resolvectl 无写形状）；
//  2. **断网保护三级**：显式指认 → SSH → 默认路由，且判不出时一律 high+force；
//  3. **账本状态机**：planned / applied / failed 必须由真实执行结果决定。

// TestShapeStatusMatchesKernel 校验每个写动作的形状结论与内核事实一致。
//
// 这些断言是「诚实披露」的可执行版本：如果哪天内核补了 Tail，这里会红，
// 提醒维护者同步 blocked 文案与 unblock_hint（而不是让文档继续说旧话）。
func TestShapeStatusMatchesKernel(t *testing.T) {
	cases := []struct {
		action            string
		wantCommand       string
		wantShapeExists   bool
		wantAcceptsValues bool
		wantBlockKind     string
	}{
		// kore HEAD（pluginapi v0.5.0）已为 addr/route/link 提供 Tail。
		{"iface.set", "ip", true, true, ""},
		{"route.add", "ip", true, true, ""},
		{"route.delete", "ip", true, true, ""},
		{"iface.up", "ip", true, true, ""},
		{"iface.down", "ip", true, true, ""},
		// resolvectl dns 的 iface 在声明段，Tail 只有 server list：运行期 iface 不可传。
		{"dns.set", "resolvectl", true, false, BlockKindNoValues},
	}
	for _, tc := range cases {
		status := kernelShapeStatus(tc.action)
		if status.Command != tc.wantCommand {
			t.Errorf("%s: command=%q，期望 %q", tc.action, status.Command, tc.wantCommand)
		}
		if status.ShapeExists != tc.wantShapeExists {
			t.Errorf("%s: shape_exists=%v，期望 %v（结论：%s)",
				tc.action, status.ShapeExists, tc.wantShapeExists, status.Conclusion)
		}
		if status.ShapeAcceptsValues != tc.wantAcceptsValues {
			t.Errorf("%s: shape_accepts_values=%v，期望 %v",
				tc.action, status.ShapeAcceptsValues, tc.wantAcceptsValues)
		}
		if status.BlockKind != tc.wantBlockKind {
			t.Errorf("%s: block_kind=%q，期望 %q", tc.action, status.BlockKind, tc.wantBlockKind)
		}
		if status.Conclusion == "" {
			t.Errorf("%s: 结论为空（面板会显示空白原因）", tc.action)
		}
	}
}

// TestBlockedReasonPointsToConcreteExtension 校验 blocked 原因精确指向要扩什么。
//
// 任务要求：「仍 blocked 的错误信息精确指向需在 ADR-0073 基础上再扩 netplan/networkctl」。
// 这条测试把「精确」变成可执行判据：原因里必须出现 ADR-0073 与具体的形状名。
func TestBlockedReasonPointsToConcreteExtension(t *testing.T) {
	cases := []struct {
		action  string
		needles []string
	}{
		{"iface.set", []string{"ADR-0073", "Tail"}},
		{"iface.up", []string{"ADR-0073", "ip link set", "up"}},
		{"iface.down", []string{"ADR-0073", "ip link set", "down"}},
		{"route.add", []string{"ADR-0073", "Tail", "route add"}},
		{"dns.set", []string{"ADR-0073", "resolvectl dns"}},
	}
	for _, tc := range cases {
		hint := unblockHintFor(tc.action)
		for _, needle := range tc.needles {
			if !strings.Contains(hint, needle) {
				t.Errorf("%s 的 unblock_hint 未含 %q（无法指向具体要扩什么）：%s",
					tc.action, needle, hint)
			}
		}
		if !strings.Contains(hint, "ADR-0073") {
			t.Errorf("%s 的 unblock_hint 未引用 ADR-0073", tc.action)
		}
	}
	// netplan / networkctl 必须被明确点名"不在形状表"。
	status := kernelShapeStatus("netplan.apply")
	if status.ShapeExists {
		t.Error("netplan 不应被判为形状存在（它不在 RootCommandPolicies）")
	}
	if !strings.Contains(kernelShapeStatus("networkd.reload").Conclusion, "RootCommandPolicies") {
		t.Error("networkctl 的结论应点名它不在 RootCommandPolicies")
	}
}

// TestPlanBlockedReflectsShape 校验计划里的 blocked 由形状结论驱动，不是常量。
//
// 旧实现把 Blocked 写死成 true：一旦内核补了形状，它就会继续说谎。
// 现在 Blocked 必须与 kernel_shape.shape_accepts_values 相反（可接收值 = 不阻塞）。
func TestPlanBlockedReflectsShape(t *testing.T) {
	fixture := hostFixture()
	r := newRuntime(t, fixture)
	result, perr := r.ifaceSet(ifaceSetRequest{
		Iface: "wlo1", Address: "192.168.1.50/24", DryRun: boolPtr(false),
	})
	if perr != nil {
		t.Fatalf("ifaceSet 失败: %+v", perr)
	}
	plan := result.Plan
	if plan.KernelShape.Command != "ip" {
		t.Fatalf("kernel_shape.command=%q，期望 ip", plan.KernelShape.Command)
	}
	if !plan.KernelShape.ShapeAcceptsValues {
		t.Fatal("ip 形状已有 Tail，shape_accepts_values 应为 true")
	}
	if plan.Blocked {
		t.Fatal("形状能接收目标值时必须 blocked=false")
	}
	// blocked 与 shape_accepts_values 必须互为反义（单一口径，不能两处各说一套）。
	if plan.Blocked == plan.KernelShape.ShapeAcceptsValues {
		t.Fatalf("blocked 与 shape_accepts_values 自相矛盾: blocked=%v accepts=%v",
			plan.Blocked, plan.KernelShape.ShapeAcceptsValues)
	}
	if plan.Mode != PlanModePlan {
		t.Fatalf("mode=%q，期望 plan（未显式 apply）", plan.Mode)
	}
}

// TestManagementIfaceThreeTier 验证断网保护的三级判定与"不猜"。
func TestManagementIfaceThreeTier(t *testing.T) {
	ifaces := []Iface{
		{Name: "enp5s0", Addrs: []IfaceAddr{{Family: FamilyIPv4, Address: "192.168.1.34", CIDR: "192.168.1.34/24"}}},
		{Name: "wlo1", Addrs: []IfaceAddr{{Family: FamilyIPv4, Address: "10.0.0.9", CIDR: "10.0.0.9/24"}}},
	}
	routes := []Route{
		{Default: true, Dev: "wlo1", Metric: 600, Family: FamilyIPv4},
		{Default: true, Dev: "enp5s0", Metric: 100, Family: FamilyIPv4},
	}
	cases := []struct {
		name       string
		env        string
		ssh        string
		wantIface  string
		wantSource string
	}{
		// 1 级：显式指认压过其它两级（即便它 metric 更大）。
		{"显式指认优先", "wlo1", "", "wlo1", ManagementSourceEnv},
		// 2 级：SSH_CONNECTION 的第 3 字段是本机地址 → 反推网卡。
		{"SSH 反推", "", "10.0.0.5 51234 192.168.1.34 22", "enp5s0", ManagementSourceSSH},
		// 3 级：默认路由取 metric 最小。
		{"默认路由取最小 metric", "", "", "enp5s0", ManagementSourceDefaultRoute},
		// 判不出来：不猜。
		{"都不可用判 unknown", "", "", "", ManagementSourceUnknown},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fixture := hostFixture()
			r := newRuntime(t, fixture)
			if tc.env != "" {
				t.Setenv("KORE_NETWORK_MANAGEMENT_IFACE", tc.env)
			}
			if tc.ssh != "" {
				t.Setenv("SSH_CONNECTION", tc.ssh)
			}
			gotIface, gotSource := r.detectManagement(ifaces, routes)
			want := tc.wantIface
			if tc.name == "都不可用判 unknown" {
				// 该用例要真的没有默认路由：空路由切片。
				gotIface, gotSource = r.detectManagement(ifaces, nil)
			}
			if gotIface != want || gotSource != tc.wantSource {
				t.Fatalf("iface=%q source=%q，期望 iface=%q source=%q",
					gotIface, gotSource, want, tc.wantSource)
			}
		})
	}
}

// TestUnknownManagementForcesHighAndForce 验证"判不出管理网卡"时两条改变可达性的
// 动作都必须 high + 断管理通道（这是断网保护最容易被削弱的一条）。
func TestUnknownManagementForcesHighAndForce(t *testing.T) {
	fixture := hostFixture()
	r := newRuntime(t, fixture)
	// 无 env、无 SSH，且让路由读取返回空 → 判不出管理口。
	delete(fixture.outputs, "ip -j route show")
	delete(fixture.outputs, "ip -j -6 route show")

	// iface.set：判不出管理口 → 必须 high + breaks，且不带 force 时拒绝。
	_, perr := r.ifaceSet(ifaceSetRequest{Iface: "wlo1", Address: "192.168.1.50/24", Confirm: "tok"})
	if perr == nil {
		t.Fatal("判不出管理网卡时改地址未被拒绝——断网保护失效")
	}
	if perr.Kind != ErrKindConflict {
		t.Fatalf("错误类别=%q，期望 conflict", perr.Kind)
	}
	if !strings.Contains(perr.Message, "force") {
		t.Fatalf("错误信息未要求 force: %s", perr.Message)
	}
	// 带 force + confirm 才放行，且风险必须是 high。
	result, perr := r.ifaceSet(ifaceSetRequest{
		Iface: "wlo1", Address: "192.168.1.50/24", Confirm: "tok", Force: true,
	})
	if perr != nil {
		t.Fatalf("force+confirm 应放行: %+v", perr)
	}
	if result.Plan.Risk != RiskHigh || !result.Plan.BreaksManagement {
		t.Fatalf("判不出管理口改地址应为 high/breaks: risk=%s breaks=%v",
			result.Plan.Risk, result.Plan.BreaksManagement)
	}
}

// TestLedgerStateMachine 验证账本三态由真实执行结果决定（这是「不说谎」的核心）。
func TestLedgerStateMachine(t *testing.T) {
	t.Run("未 apply 只记 planned", func(t *testing.T) {
		fixture := hostFixture()
		r := newRuntime(t, fixture)
		no := false
		if _, perr := r.ifaceSet(ifaceSetRequest{
			Iface: "wlo1", Address: "192.168.1.50/24", Force: true, Confirm: "tok", DryRun: &no,
		}); perr != nil {
			t.Fatalf("ifaceSet 失败: %+v", perr)
		}
		entries, _, err := r.journal.Read(0)
		if err != nil {
			t.Fatalf("读账本失败: %v", err)
		}
		if len(entries) != 1 || entries[0].State != ChangeStatePlanned {
			t.Fatalf("未 apply 应记 planned，实际 %+v", entries)
		}
		if entries[0].Executed {
			t.Fatal("未 apply 时 executed 不应为 true")
		}
	})

	t.Run("apply 被拒记 failed 且不留 applied", func(t *testing.T) {
		fixture := hostFixture()
		// 低权下 ip addr replace 必然被内核拒绝：用错误模拟真实的 EPERM。
		fixture.errs = map[string]error{
			"ip addr replace 192.168.1.50/24 dev wlo1": &faultLikeError{"RTNETLINK answers: Operation not permitted"},
		}
		r := newRuntime(t, fixture)
		no := false
		result, perr := r.ifaceSet(ifaceSetRequest{
			Iface: "wlo1", Address: "192.168.1.50/24", Force: true, Confirm: "tok",
			Apply: true, DryRun: &no,
		})
		if perr != nil {
			t.Fatalf("apply 不该返回协议错误（应把结论放进 execution）: %+v", perr)
		}
		if !result.Plan.Execution.Attempted {
			t.Fatal("apply=true 必须 attempted=true")
		}
		if result.Plan.Execution.Applied || result.Plan.Execution.Verified {
			t.Fatalf("命令被拒时不应 applied/verified: %+v", result.Plan.Execution)
		}
		if result.Plan.Execution.Error == "" {
			t.Fatal("失败必须给出 error")
		}
		entries, _, err := r.journal.Read(0)
		if err != nil {
			t.Fatalf("读账本失败: %v", err)
		}
		if len(entries) != 1 {
			t.Fatalf("应有 1 条账本，实际 %d", len(entries))
		}
		if entries[0].State != ChangeStateFailed {
			t.Fatalf("真实失败必须记 failed，实际 %q", entries[0].State)
		}
		if entries[0].State == ChangeStateApplied {
			t.Fatal("账本说谎：执行失败却记 applied")
		}
		if entries[0].FailedStep == "" {
			t.Fatal("failed 条目应带失败步证据")
		}
	})

	t.Run("apply 成功且回读通过记 applied", func(t *testing.T) {
		fixture := hostFixture()
		// 模拟执行成功，且回读里出现目标地址（10.99.7.7/24）。
		fixture.outputs["ip addr replace 10.99.7.7/24 dev wlo1"] = ""
		fixture.outputs["ip -j addr show dev wlo1"] = `[{"ifname":"wlo1","flags":["BROADCAST","MULTICAST","UP"],
			"addr_info":[{"family":"inet","local":"10.99.7.7","prefixlen":24,"scope":"global","label":"wlo1"}]}]`
		r := newRuntime(t, fixture)
		no := false
		result, perr := r.ifaceSet(ifaceSetRequest{
			Iface: "wlo1", Address: "10.99.7.7/24", Force: true, Confirm: "tok",
			Apply: true, DryRun: &no,
		})
		if perr != nil {
			t.Fatalf("ifaceSet 失败: %+v", perr)
		}
		if !result.Plan.Execution.Verified {
			t.Fatalf("回读应通过: %+v", result.Plan.Execution)
		}
		if result.Plan.Mode != PlanModeApply {
			t.Fatalf("mode=%q，期望 apply", result.Plan.Mode)
		}
		entries, _, err := r.journal.Read(0)
		if err != nil {
			t.Fatalf("读账本失败: %v", err)
		}
		if len(entries) != 1 || entries[0].State != ChangeStateApplied {
			t.Fatalf("回读通过应记 applied，实际 %+v", entries)
		}
		if !entries[0].Verified || !entries[0].Executed {
			t.Fatalf("applied 条目应 executed+verified: %+v", entries[0])
		}
	})

	t.Run("apply 成功但回读不符记 failed", func(t *testing.T) {
		fixture := hostFixture()
		fixture.outputs["ip addr replace 10.99.7.8/24 dev wlo1"] = ""
		// 回读里没有目标地址（模拟被后端覆盖）：命令成功 ≠ 生效。
		fixture.outputs["ip -j addr show dev wlo1"] = `[{"ifname":"wlo1","flags":["BROADCAST","MULTICAST","UP"],
			"addr_info":[{"family":"inet","local":"192.168.1.115","prefixlen":24,"scope":"global","label":"wlo1"}]}]`
		r := newRuntime(t, fixture)
		no := false
		result, perr := r.ifaceSet(ifaceSetRequest{
			Iface: "wlo1", Address: "10.99.7.8/24", Force: true, Confirm: "tok",
			Apply: true, DryRun: &no,
		})
		if perr != nil {
			t.Fatalf("ifaceSet 失败: %+v", perr)
		}
		if result.Plan.Execution.Verified {
			t.Fatal("回读不符时 verified 不应为 true")
		}
		entries, _, err := r.journal.Read(0)
		if err != nil {
			t.Fatalf("读账本失败: %v", err)
		}
		if len(entries) != 1 || entries[0].State != ChangeStateFailed {
			t.Fatalf("回读不符必须记 failed，实际 %+v", entries)
		}
	})
}

// TestJournalStateClosedSet 校验账本 state 是闭集，未知值直接拒绝（不写入）。
func TestJournalStateClosedSet(t *testing.T) {
	fixture := hostFixture()
	r := newRuntime(t, fixture)
	plan := ChangePlan{Action: "iface.set", Target: "wlo1", RollbackCommand: "true"}
	if err := r.recordPlan(&plan, "测试", "applied-ish", nil); err == nil {
		t.Fatal("未知 state 必须被拒绝，不得写入账本")
	}
	entries, _, err := r.journal.Read(0)
	if err != nil {
		t.Fatalf("读账本失败: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("未知 state 不应落账，实际 %d 条", len(entries))
	}
}

// TestPlanStepsCarryArgv 校验可执行步骤带结构化 argv，且与可读命令同源。
func TestPlanStepsCarryArgv(t *testing.T) {
	fixture := hostFixture()
	r := newRuntime(t, fixture)
	result, perr := r.ifaceSet(ifaceSetRequest{
		Iface: "wlo1", Address: "192.168.1.50/24", Force: true, Confirm: "tok",
	})
	if perr != nil {
		t.Fatalf("ifaceSet 失败: %+v", perr)
	}
	applyWithArgv := 0
	for _, step := range result.Plan.Steps {
		if step.Phase != "apply" || len(step.Argv) == 0 {
			continue
		}
		applyWithArgv++
		// 结构化 argv 的第一项必须是 ip，且不能含 shell 元字符（真执行不经 shell）。
		if len(step.Argv) == 0 || !strings.HasSuffix(step.Argv[0], "ip") {
			t.Fatalf("apply argv[0]=%q，期望 ip 路径: %+v", step.Argv[0], step.Argv)
		}
		for _, token := range step.Argv {
			if strings.ContainsAny(token, ";&|`$") {
				t.Fatalf("argv 含 shell 元字符 %q（真执行不经 shell，不该出现）: %+v", token, step.Argv)
			}
		}
		// 可读命令必须由同一份 argv 渲染而来（否则计划与现实会漂移）。
		if step.Command != joinArgv(step.Argv) {
			t.Fatalf("command 与 argv 不同源: command=%q argv=%v", step.Command, step.Argv)
		}
	}
	if applyWithArgv == 0 {
		t.Fatal("ifaceSet 计划应至少有一条带 argv 的 apply 步骤（iproute2 直写）")
	}
	// 必须有 verify 步骤带 argv（回读校验是"生效"的唯一判据）。
	verifyWithArgv := 0
	for _, step := range result.Plan.Steps {
		if step.Phase == "verify" && len(step.Argv) > 0 {
			verifyWithArgv++
		}
	}
	if verifyWithArgv == 0 {
		t.Fatal("计划缺带回读 argv 的 verify 步骤")
	}
}

// TestVerifyRejectsCommandSuccessWithoutEffect 校验「退出 0 但没生效」不算成功。
func TestVerifyRejectsCommandSuccessWithoutEffect(t *testing.T) {
	// 前缀长度必须一起比对：/24 与 /32 是不同的可达性。
	if jsonHasAddr([]byte(`[{"ifname":"x","addr_info":[{"family":"inet","local":"10.0.0.5","prefixlen":32}]}]`), "10.0.0.5", "24") {
		t.Fatal("回读把 /32 误判成 /24——前缀不同即不同配置")
	}
	if !jsonHasAddr([]byte(`[{"ifname":"x","addr_info":[{"family":"inet","local":"10.0.0.5","prefixlen":24}]}]`), "10.0.0.5", "24") {
		t.Fatal("回读应识别 /24")
	}
	// 空输出/坏 JSON 一律不通过（不把未知当成功）。
	if jsonHasAddr(nil, "10.0.0.5", "24") {
		t.Fatal("空回读不应判通过")
	}
	if jsonHasAddr([]byte("not json"), "10.0.0.5", "24") {
		t.Fatal("坏 JSON 不应判通过")
	}
}

// TestLinkFlagVerify 校验 up/down 判定用 flags 而不是 operstate。
func TestLinkFlagVerify(t *testing.T) {
	// 虚拟网卡 up 后 operstate 常为 UNKNOWN，但 flags 里有 UP。
	upOutput := []byte(`[{"ifname":"d0","flags":["BROADCAST","NOARP","UP","LOWER_UP"],"operstate":"UNKNOWN"}]`)
	if !jsonHasLinkFlag(upOutput, "UP", true) {
		t.Fatal("flags 含 UP 时应判 up 成功（不能因 operstate=UNKNOWN 误判）")
	}
	downOutput := []byte(`[{"ifname":"d0","flags":["BROADCAST","NOARP"],"operstate":"DOWN"}]`)
	if jsonHasLinkFlag(downOutput, "UP", true) {
		t.Fatal("flags 不含 UP 时不应判 up 成功")
	}
	if !jsonHasLinkFlag(downOutput, "UP", false) {
		t.Fatal("flags 不含 UP 时应判 down 成功")
	}
}

// TestRouteAbsentVerify 校验删路由的回读判据（空数组是合法"已删除"）。
func TestRouteAbsentVerify(t *testing.T) {
	if !jsonRouteAbsent([]byte(`[]`), "10.99.0.0/24") {
		t.Fatal("空路由表应判该路由已删除")
	}
	if jsonRouteAbsent([]byte(`[{"dst":"10.99.0.0/24"}]`), "10.99.0.0/24") {
		t.Fatal("路由仍在时不应判已删除")
	}
	// 解析失败不能算删除成功（把未知当成功）。
	if jsonRouteAbsent([]byte("garbage"), "10.99.0.0/24") {
		t.Fatal("坏 JSON 不应判已删除")
	}
}

// TestRouteDstNormalization 校验主机路由的裸地址归一（真实 dummy 网卡测试抓到的 bug）。
//
// 内核对 /32 路由报 `dst:"10.99.78.1"`（不带 /32），若按全等比较，
// 刚加上的路由会"查不到"，回读永远失败。
func TestRouteDstNormalization(t *testing.T) {
	// 主机路由：内核报裸地址，但目标写 /32 也应对上。
	if !jsonHasRoute([]byte(`[{"dst":"10.99.78.1","dev":"d0","scope":"link"}]`), "10.99.78.1/32") {
		t.Fatal("主机路由裸地址 10.99.78.1 应匹配目标 10.99.78.1/32")
	}
	if !jsonHasRoute([]byte(`[{"dst":"10.99.78.1/32"}]`), "10.99.78.1") {
		t.Fatal("10.99.78.1/32 应匹配裸目标 10.99.78.1")
	}
	// 非主机路由的前缀不能归一：/24 ≠ 裸地址。
	if jsonHasRoute([]byte(`[{"dst":"10.99.78.0/24"}]`), "10.99.78.0") {
		t.Fatal("/24 不应与裸地址等价（那是不同网段）")
	}
	// default 各种写法等价。
	if !jsonHasRoute([]byte(`[{"dst":"default"}]`), "0.0.0.0/0") {
		t.Fatal("default 应匹配 0.0.0.0/0")
	}
	// IPv6 主机路由 /128 同理。
	if !jsonHasRoute([]byte(`[{"dst":"fd00::1"}]`), "fd00::1/128") {
		t.Fatal("IPv6 主机路由裸地址应匹配 /128")
	}
}

// faultLikeError 是测试用的简单 error（模拟命令 stderr）。
type faultLikeError struct{ msg string }

func (e *faultLikeError) Error() string { return e.msg }

// boolPtr 返回 *bool（dry_run 需要显式 false）。
func boolPtr(value bool) *bool { return &value }

// TestShapeJSONSerializable 校验形状结论能完整序列化（面板要能读到）。
func TestShapeJSONSerializable(t *testing.T) {
	plan := ChangePlan{
		Action: "iface.set", Blocked: true,
		KernelShape: KernelShapeStatus{
			Command: "ip", Statement: "addr replace", ShapeExists: true,
			ShapeAcceptsValues: false, Conclusion: "无 Tail",
		},
	}
	data, err := json.Marshal(plan)
	if err != nil {
		t.Fatalf("序列化失败: %v", err)
	}
	for _, needle := range []string{"kernel_shape", "shape_accepts_values", "mode", "execution"} {
		if !strings.Contains(string(data), needle) {
			t.Fatalf("JSON 缺字段 %q: %s", needle, data)
		}
	}
}

// TestJournalFilePermissions 校验账本仍是 0600（账本含宿主路径，不该被他人读）。
func TestJournalFilePermissions(t *testing.T) {
	fixture := hostFixture()
	r := newRuntime(t, fixture)
	plan := ChangePlan{Action: "iface.set", Target: "wlo1", RollbackCommand: "true"}
	if err := r.recordPlan(&plan, "权限测试", ChangeStatePlanned, nil); err != nil {
		t.Fatalf("写账本失败: %v", err)
	}
	info, err := os.Stat(r.journalPath())
	if err != nil {
		t.Fatalf("stat 账本失败: %v", err)
	}
	if mode := info.Mode().Perm(); mode != 0o600 {
		t.Fatalf("账本权限=%o，期望 600", mode)
	}
}
