package netop

import "strings"

// 本文件是「内核受控形状表对齐层」：把本插件的每个写动作，映射到 ADR-0022 /
// ADR-0073 的 `pkg/pluginapi.RootCommandPolicies` 里**实际存在的形状**，并给出三态结论。
//
// 2026-12 校正：kore HEAD（pluginapi v0.5.0）已为下列语句提供 Tail 追加面：
//
//   - `ip addr replace|add|del`：`[CIDR, "dev", iface]`
//   - `ip route add|replace`：`[dst, "via", ip, "dev", iface]`
//   - `ip route del`：`[dst]` 或 `[dst, "dev", iface]`
//   - `ip link set dev`：`[iface, "up"|"down"]`
//   - `resolvectl dns <iface>`：`[serverList]`（iface 在声明段，不在 Tail）
//
// 因此旧版「ip 全部无 Tail / link set 无形状」的结论已过期，本文件按当前事实重写。
// 形状存在 ≠ 任意参数都能表达：route add 的 `via` 与无 metric 是硬约束，route del
// 的 `via/metric` 不可表达；不可表达的组合在执行面如实返回 E_UNSUPPORTED。

// 形状表命令名（与内核 RootCommandPolicies 的键一致）。
const (
	shapeCmdIP         = "ip"
	shapeCmdResolvectl = "resolvectl"
	shapeCmdNetplan    = "netplan"
	shapeCmdNetworkctl = "networkctl"
)

// 「形状缺失」类阻塞的机器码前缀（插件侧结论，不是协议错误码）。
const (
	// BlockKindNoCommand 表示命令整体不在形状表内（netplan / networkctl）。
	BlockKindNoCommand = "E_SHAPE_NO_COMMAND"
	// BlockKindNoShape 表示命令在表内，但没有本动作需要的语句形状。
	BlockKindNoShape = "E_SHAPE_NO_STATEMENT"
	// BlockKindNoValues 表示形状存在但无可变参数面，无法接收用户目标值。
	BlockKindNoValues = "E_SHAPE_NO_RUNTIME_VALUES"
)

// kernelShapeForAction 返回某个写动作对应的命令与语句描述。
func kernelShapeForAction(action string) (command, statement string) {
	switch action {
	case "iface.set":
		return shapeCmdIP, "ip addr replace|add <cidr> dev <iface>（+ ip route replace <dst> via <ip> dev <iface>）"
	case "iface.up":
		return shapeCmdIP, "ip link set dev <iface> up"
	case "iface.down":
		return shapeCmdIP, "ip link set dev <iface> down"
	case "route.add":
		return shapeCmdIP, "ip route add <dst> via <ip> dev <iface>"
	case "route.delete":
		return shapeCmdIP, "ip route del <dst> [dev <iface>]"
	case "dns.set":
		return shapeCmdResolvectl, "resolvectl dns <iface> <server…>"
	default:
		return shapeCmdIP, action
	}
}

// shapeStatus 是 kernelShapeStatus 的三态结论。
type shapeStatus struct {
	Command            string
	Statement          string
	ShapeExists        bool
	ShapeAcceptsValues bool
	BlockKind          string
	Conclusion         string
}

// kernelShapeStatus 给出某个写动作与内核形状表的对齐结论（唯一实现）。
func kernelShapeStatus(action string) shapeStatus {
	command, statement := kernelShapeForAction(action)
	status := shapeStatus{Command: command, Statement: statement}
	switch action {
	case "iface.set":
		status.ShapeExists = true
		status.ShapeAcceptsValues = true
		status.Conclusion = "ADR-0073 已为 `ip addr replace|add` 与 `ip route replace` 提供 Tail：" +
			"运行时 CIDR / 网关 / 网卡可按形状追加，插件经 root-action 通道执行。"
	case "route.add":
		status.ShapeExists = true
		status.ShapeAcceptsValues = true
		status.Conclusion = "ADR-0073 已为 `ip route add` 提供 Tail（`<dst> via <ip> dev <iface>`）。" +
			"**无网关或带 metric 的组合不在形状内**，执行面会如实返回 E_UNSUPPORTED。"
	case "route.delete":
		status.ShapeExists = true
		status.ShapeAcceptsValues = true
		status.Conclusion = "ADR-0073 已为 `ip route del` 提供 Tail（`<dst>` 或 `<dst> dev <iface>`）。" +
			"**via / metric 不在形状内**，删除时按 dst+dev 定位。"
	case "iface.up":
		status.ShapeExists = true
		status.ShapeAcceptsValues = true
		status.Conclusion = "ADR-0073 已开放 `ip link set dev <iface> up` 的 Tail；" +
			"管理网卡保护仍在插件侧先做（避免误启用错误链路）。"
	case "iface.down":
		status.ShapeExists = true
		status.ShapeAcceptsValues = true
		status.Conclusion = "ADR-0073 已开放 `ip link set dev <iface> down` 的 Tail；" +
			"这是断网高危动作，插件侧对管理网卡做禁止/强确认，形状层只管参数。"
	case "dns.set":
		status.ShapeExists = true
		status.ShapeAcceptsValues = false
		status.BlockKind = BlockKindNoValues
		status.Conclusion = "`resolvectl dns <iface> <server…>` 的 **iface 在声明 argv**，" +
			"Tail 只有 server list；插件无法在运行期指定 iface，因此本动作在内核通道上不能接收用户目标网卡。"
	case "netplan.apply", "networkd.reload":
		status.ShapeExists = false
		status.BlockKind = BlockKindNoCommand
		status.Conclusion = "`" + command + "` **不在** RootCommandPolicies 内（ADR-0073 §6 列为复审条件），" +
			"任何语句都无法声明为 root_action。"
	default:
		status.ShapeExists = false
		status.BlockKind = BlockKindNoValues
		status.Conclusion = "未知动作，无法判定形状。"
	}
	return status
}

// blockedReasonFor 组装 blocked_reason（机器码 + 人话）；未阻塞时返回空串。
func blockedReasonFor(status shapeStatus) string {
	if status.BlockKind == "" {
		return ""
	}
	var builder strings.Builder
	builder.WriteString(status.BlockKind)
	builder.WriteString(": ")
	builder.WriteString(status.Conclusion)
	return builder.String()
}

// unblockHintFor 给出打通该动作需要的**具体**改动；已开放的形状明确说明无需再扩。
func unblockHintFor(action string) string {
	switch action {
	case "iface.set", "route.add", "route.delete", "iface.up", "iface.down":
		_, statement := kernelShapeForAction(action)
		return "ADR-0073 已开放 `" + statement + "` 的 Tail，无需再扩形状；若通道仍拒绝，请核对追加参数是否逐位匹配形状" +
			"（例如 `ip route add` 只接受 `<dst> via <ip> dev <iface>`，`ip route del` 只接受 `<dst>` 或 `<dst> dev <iface>`）。" +
			"当前阻塞只可能来自：进程低权且未获得 root-action 通道，或参数组合本身不可表达。"
	case "dns.set":
		return "需在 ADR-0073 基础上为 `resolvectl dns` 增加可接收运行期 iface 的形状：" +
			"`{lit(\"dns\")} + Tail [shapeIfaceName, shapeDNSServerList]`；" +
			"当前形状把 iface 放在声明 argv，插件无法按实例传入。"
	default:
		return "需在 ADR-0073 基础上扩展对应命令与语句形状（含 Tail 追加面），并发新 SDK 后本插件收窄 requires_kore。"
	}
}
