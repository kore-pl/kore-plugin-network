package netop

import (
	"net"
	"os"
	"strings"
)

// ManagementSource* 是"当前管理网卡"的判定依据。
const (
	// ManagementSourceSSH 表示由 SSH 连接的对端地址反推出网卡。
	ManagementSourceSSH = "ssh_connection"
	// ManagementSourceDefaultRoute 表示退化为"承担默认路由的网卡"。
	ManagementSourceDefaultRoute = "default_route"
	// ManagementSourceUnknown 表示无法判定。
	ManagementSourceUnknown = "unknown"
)

// managementEnvVars 是宿主/运维可以显式指认管理网卡的环境变量（优先级从高到低）。
//
// 为什么给显式通道：容器、跳板机、带外管理（IPMI）等场景下，"当前连接从哪个网卡进来"
// 反推不出来（连接经过 NAT / 代理）。宁可让运维显式声明，也不要猜错后把管理口 down 掉。
var managementEnvVars = []string{
	"KORE_NETWORK_MANAGEMENT_IFACE",
	"KORE_MANAGEMENT_IFACE",
}

// detectManagement 判定当前管理通道所在网卡，返回 (网卡名, 依据)。
//
// 三级判据（从严到宽，任一命中即停）：
//  1. 环境变量显式指认（运维权威口径，容器/跳板场景唯一可靠来源）
//  2. SSH 连接：读 SSH_CONNECTION 的客户端与本机地址，匹配到持有该本机地址的网卡
//  3. 默认路由：退化为"承担默认路由且 metric 最小的网卡"
//
// 判不出来时返回 ("", unknown)——**不猜**。调用方必须把"判不出来"当成
// "不能保证不是管理口"，从而对 iface down / 改地址走更强的确认。
func (r *Runtime) detectManagement(ifaces []Iface, routes []Route) (string, string) {
	for _, name := range managementEnvVars {
		if value := strings.TrimSpace(os.Getenv(name)); value != "" {
			if _, ok := findIface(ifaces, value); ok {
				return value, ManagementSourceSSH
			}
			// 环境变量指向不存在的网卡：不静默忽略，退到下一级判据。
			continue
		}
	}
	if bySSH := managementFromSSH(ifaces); bySSH != "" {
		return bySSH, ManagementSourceSSH
	}
	if byRoute := managementFromDefaultRoute(routes); byRoute != "" {
		return byRoute, ManagementSourceDefaultRoute
	}
	return "", ManagementSourceUnknown
}

// managementFromSSH 从 SSH_CONNECTION 反推管理网卡。
//
// SSH_CONNECTION 的格式是 "客户端IP 客户端端口 服务端IP 服务端端口"（空格分隔）。
// 服务端 IP 就是"我这张网卡的地址"，拿它去网卡地址表里找即可。
func managementFromSSH(ifaces []Iface) string {
	raw := strings.TrimSpace(os.Getenv("SSH_CONNECTION"))
	if raw == "" {
		return ""
	}
	fields := strings.Fields(raw)
	if len(fields) < 3 {
		return ""
	}
	serverIP := net.ParseIP(fields[2])
	if serverIP == nil {
		return ""
	}
	for _, iface := range ifaces {
		for _, addr := range iface.Addrs {
			if candidate := net.ParseIP(addr.Address); candidate != nil && candidate.Equal(serverIP) {
				return iface.Name
			}
		}
	}
	return ""
}

// managementFromDefaultRoute 取 metric 最小的默认路由的出接口。
func managementFromDefaultRoute(routes []Route) string {
	best := ""
	bestMetric := -1
	for _, route := range routes {
		if !route.Default || route.Dev == "" {
			continue
		}
		if strings.EqualFold(route.Family, FamilyIPv6) {
			// IPv4 默认路由优先：管理面通常走 IPv4，IPv6 多为附加。
			continue
		}
		if bestMetric < 0 || route.Metric < bestMetric {
			best, bestMetric = route.Dev, route.Metric
		}
	}
	return best
}

// assessIfaceRisk 评估一次网卡写操作的风险。
//
// 这是断网保护的核心判定，返回 (风险等级, 人话原因, 是否会切断管理通道)。
//
// 规则（按严重度排序，命中即返回）：
//  1. 目标是管理网卡 且 操作会移除/改变其地址或置 down → high + breaks=true
//  2. 目标是管理网卡 且 只是调整已存在地址的次要属性 → medium
//  3. 目标是回环网卡 → high（down 掉 lo 会让本机大量服务失效）
//  4. 其它 → low
//
// 判不出管理网卡（unknown）时**不放宽**：任何 iface down 都按 high 处理，
// 因为"我不知道这是不是管理口"不等于"它不是管理口"。
func assessIfaceRisk(iface Iface, managementIface string, managementKnown bool, action string) (string, string, bool) {
	if iface.Loopback {
		return RiskHigh, "回环网卡 lo 承载本机大量服务（数据库 socket、容器网络、面板自身 UDS），启停或改地址会让它们全部失效", true
	}
	isManagement := managementKnown && managementIface == iface.Name
	if !managementKnown && action == "iface.down" {
		return RiskHigh,
			"无法判定当前管理网卡（未检测到 SSH 连接与默认路由），因此任何网卡 down 都按可能切断管理连接处理；" +
				"如确认安全，请用 force=true + confirm 令牌显式承担风险", true
	}
	switch action {
	case "iface.down":
		if isManagement {
			return RiskHigh,
				"这张网卡承载当前管理连接（SSH / 面板）：down 掉会立即失去远程访问，只能到机器前或用带外管理恢复", true
		}
		return RiskMedium, "停用网卡会中断经由它的所有连接；若它是唯一出口，影响等同于断网", false
	case "iface.set":
		if isManagement {
			return RiskHigh,
				"改这张网卡的 IP 会改变当前管理连接的对端地址：新地址生效的瞬间现有 SSH 会话即中断，" +
					"且若新配置有误将无法回连", true
		}
		return RiskMedium, "改地址会中断经由该网卡的连接；新地址与网关需同网段，否则该网卡不可达", false
	}
	return RiskLow, "", false
}

// assessRouteRisk 评估一次路由写操作的风险。
//
// 删除/覆盖默认路由是经典失联原因：默认路由没了，出站流量（包括回连你的 SSH）
// 就没有出口。这里单独判定，不复用网卡风险。
func assessRouteRisk(route Route, isDefaultRoute bool) (string, string, bool) {
	if isDefaultRoute {
		reason := "这是默认路由：删除后所有非本网段流量失去出口，远程管理连接会立即中断，" +
			"且无法从网络侧恢复（需要带外/本地控制台）"
		return RiskHigh, reason, true
	}
	if strings.EqualFold(route.Type, RouteTypeBlackhole) || strings.EqualFold(route.Type, RouteTypeUnreach) {
		return RiskMedium, "该路由是黑洞/不可达类型，删除后相关目标会改走默认路由（可能反而可达，也可能泄露流量）", false
	}
	return RiskLow, "", false
}
