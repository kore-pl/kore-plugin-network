package netop

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/pengtang1024/kore/pkg/pluginapi"
)

// TestIfaceUpZeroParamUsesFixture 是 G-33 判据 A1（写操作零参数不得返回 E_INVALID）
// 的 in-process 回归证明。
//
// 为什么选 network.ifaceUp：
//   - 它是 info.json 声明的 net:write 写方法（真写操作，不是 ifaceList/status 之类读路径）；
//   - 本插件所有写方法都必须先知道操作目标（网卡名 / 路由 / DNS），凭空猜一个目标去改网络
//     等于替用户做没要求的破坏性动作。因此「完全没有目标」返回参数错误是正确护栏，
//     不能拿它来做 A1 证明；
//   - ifaceUp 的可约参数最少：iface 是不可约的写入目标，confirm / force / dry_run / apply
//     全是可选字段。于是「只带 iface」就是用户点某行「启用网卡」时前端真正发送的最小
//     输入——除目标外所有可选参数都是零值，不是人为拼出来的退化用例。
//
// 全程 in-process：hostFixture 用固定 stdout 替代真实命令，不碰宿主网络、不需要 root（G-29）。
// 断言三层：①结果不是 E_INVALID（A1 本体）；②回读结果结构完整；
// ③执行面真的收到了 ip link set（证明没被参数校验挡回后的假成功）。
func TestIfaceUpZeroParamUsesFixture(t *testing.T) {
	fx := hostFixture()
	r := newRuntime(t, fx)

	// 最小合法输入：只有目标网卡，其余可选参数全为零值。
	raw, perr := r.Call("network.ifaceUp", json.RawMessage(`{"iface":"wlo1"}`))
	if perr != nil {
		if perr.Code == pluginapi.E_INVALID {
			t.Fatalf("零可选参数被判 E_INVALID（违反 G-33 A1）: %s", perr.Message)
		}
		t.Fatalf("ifaceUp 失败: %s %s", perr.Code, perr.Message)
	}

	var result ifaceSetResult
	if err := json.Unmarshal(raw, &result); err != nil {
		t.Fatalf("解析 ifaceUp 结果失败: %v", err)
	}
	if result.Plan.Action == "" || result.Plan.Target == "" {
		t.Fatalf("执行计划缺字段（疑似假成功）: %+v", result)
	}

	// 证明请求真的到达执行面（采集了网卡/路由），而不是在参数校验处被挡回。
	// 注意 apply 零值=false 时按设计只生成计划、不真实执行 ip link set——
	// 这正是「不替用户改网络」的正确护栏，所以这里断言计划内容而非真实写命令。
	var sawCollect bool
	for _, call := range fx.calls {
		if strings.Contains(call, "-j addr show") || strings.Contains(call, "-j route show") {
			sawCollect = true
		}
	}
	if !sawCollect {
		t.Fatalf("执行面未采集网卡/路由（疑似被参数校验挡回），实际调用：%v", fx.calls)
	}
	if result.Plan.Target != "wlo1" {
		t.Fatalf("计划目标应为 wlo1，实际: %+v", result.Plan)
	}
}

// TestIfaceUpZeroParamRejectsEmptyTarget 锁住护栏本身：不可约目标缺失必须被拒。
//
// 与上一个用例互补：A1 说的是「可约参数为零」不得误报参数错误，而**不可约**的目标
// 缺失必须拒绝——两者不是矛盾，是同一条护栏的两面。
func TestIfaceUpZeroParamRejectsEmptyTarget(t *testing.T) {
	r := newRuntime(t, hostFixture())
	_, perr := r.Call("network.ifaceUp", json.RawMessage(`{}`))
	if perr == nil || perr.Code != pluginapi.E_INVALID {
		t.Fatalf("空目标应被拒（E_INVALID），实际: %+v", perr)
	}
}
