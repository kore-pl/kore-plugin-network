package netop

import (
	"fmt"
	"os"
)

// 本文件是插件到内核 root-action 通道的**调用面契约**（ADR-0018 / ADR-0073）。
//
// 边界：插件进程永不自行提权。非 root 时，写动作只能把「动作 id + 受控追加参数」
// 交给内核，由内核按 rootpolicy 的形状表逐位校验后以 uid=0 执行。动作 id 与
// info.json 的 root_actions 逐字一致；追加参数只能落在该动作的 Tail 上。

// RootActionFunc 是内核 root-action 通道的调用面（main 在环境变量齐备时注入）。
type RootActionFunc func(actionID string, args []string) (stdout []byte, exitCode int, err error)

// 动作 id（与 info.json 的 root_actions 逐字一致）。
const (
	// ActionIPAddrReplace 对应 `ip addr replace <cidr> dev <iface>`。
	ActionIPAddrReplace = "ip-addr-replace"
	// ActionIPRouteReplace 对应 `ip route replace <dst> via <gw> dev <iface>`。
	ActionIPRouteReplace = "ip-route-replace"
	// ActionIPRouteAdd 对应 `ip route add <dst> via <gw> dev <iface>`。
	ActionIPRouteAdd = "ip-route-add"
	// ActionIPRouteDel 对应 `ip route del <dst> [dev <iface>]`。
	ActionIPRouteDel = "ip-route-del"
	// ActionIPLinkUp 对应 `ip link set dev <iface> up`。
	ActionIPLinkUp = "ip-link-up"
	// ActionIPLinkDown 对应 `ip link set dev <iface> down`。
	ActionIPLinkDown = "ip-link-down"
)

// ChannelError 是通道返回的结构化错误（内核协议错误码 + 人话 + hint）。
type ChannelError struct {
	// Code 是协议错误码（E_*）。
	Code string
	// Message 是内核给的可读原因。
	Message string
	// Hint 是内核给的可操作建议（可空）。
	Hint string
}

// Error 实现 error。
func (e *ChannelError) Error() string {
	if e.Hint == "" {
		return fmt.Sprintf("%s: %s", e.Code, e.Message)
	}
	return fmt.Sprintf("%s: %s（%s）", e.Code, e.Message, e.Hint)
}

// isRoot 报告当前进程是否以 uid 0 运行（测试可注入）。
func (r *Runtime) isRoot() bool {
	if r.root != nil {
		return r.root()
	}
	return os.Geteuid() == 0
}
