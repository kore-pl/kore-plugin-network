package netop

import (
	"strings"
)

// ipRouteEntry 是 `ip -j route show` 输出里的一条路由。
type ipRouteEntry struct {
	Dst      string   `json:"dst"`
	Gateway  string   `json:"gateway"`
	Dev      string   `json:"dev"`
	PrefSrc  string   `json:"prefsrc"`
	Protocol string   `json:"protocol"`
	Scope    string   `json:"scope"`
	Metric   int      `json:"metric"`
	Type     string   `json:"type"`
	Flags    []string `json:"flags"`
}

// parseRoutes 解析 `ip -j route show`（IPv4）与 `ip -j -6 route show`（IPv6）的输出。
//
// family 由调用方指定（"ipv4"/"ipv6"）——`ip -j route` 输出里**不含**地址族，
// 靠命令参数区分，所以这里必须由调用方传，不能猜。
//
// 截断口径：超过 maxRoutes 时返回 truncated=true 并**保留前 maxRoutes 条**，
// 不静默丢数据（前端要显示"已截断"）。
func parseRoutes(data []byte, family string) (routes []Route, truncated bool, perr *OpError) {
	var entries []ipRouteEntry
	if err := jsonUnmarshal(data, &entries); err != nil {
		return nil, false, opErr(ErrKindUpstream, "解析 `ip -j route show`（%s）输出失败: %v", family, err)
	}
	if len(entries) > maxRoutes {
		entries = entries[:maxRoutes]
		truncated = true
	}
	routes = make([]Route, 0, len(entries))
	for _, entry := range entries {
		route := Route{
			Dst:      entry.Dst,
			Gateway:  entry.Gateway,
			Dev:      entry.Dev,
			PrefSrc:  entry.PrefSrc,
			Protocol: entry.Protocol,
			Scope:    entry.Scope,
			Metric:   entry.Metric,
			Type:     normalizeRouteType(entry.Type),
			Flags:    append([]string(nil), entry.Flags...),
			Family:   family,
		}
		if route.Dst == "" {
			route.Dst = "default"
		}
		route.Default = route.Dst == "default" || route.Dst == "0.0.0.0/0" || route.Dst == "::/0"
		routes = append(routes, route)
	}
	return routes, truncated, nil
}

// normalizeRouteType 归一路由类型；缺省（内核不给 type 字段）为 unicast。
func normalizeRouteType(routeType string) string {
	switch strings.ToLower(strings.TrimSpace(routeType)) {
	case "":
		return RouteTypeUnicast
	case "unicast":
		return RouteTypeUnicast
	case "local":
		return RouteTypeLocal
	case "broadcast":
		return RouteTypeBroadcast
	case "blackhole":
		return RouteTypeBlackhole
	case "unreachable":
		return RouteTypeUnreach
	default:
		// throw / prohibit / nat 等保留原值：面板按原样展示比强行归类更有用。
		return strings.ToLower(strings.TrimSpace(routeType))
	}
}

// defaultRoutes 过滤出默认路由（前端置顶展示）。
func defaultRoutes(routes []Route) []Route {
	defaults := make([]Route, 0, 4)
	for _, route := range routes {
		if route.Default {
			defaults = append(defaults, route)
		}
	}
	return defaults
}

// routeKey 是"同一条路由"的判定键（删除时按它匹配）。
//
// 只比 dst + 网关 + 出接口 + metric：scope/protocol 是内核附加属性，
// 用户删路由时不关心它们，把它们纳入比对会让"看得见的同一条"删不掉。
func routeKey(route Route) string {
	return strings.Join([]string{
		route.Family, route.Dst, route.Gateway, route.Dev, itoa(route.Metric),
	}, "\x00")
}

// describeRoute 返回路由的可读摘要（错误信息与账本用）。
func describeRoute(route Route) string {
	parts := make([]string, 0, 4)
	parts = append(parts, route.Dst)
	if route.Gateway != "" {
		parts = append(parts, "via "+route.Gateway)
	}
	if route.Dev != "" {
		parts = append(parts, "dev "+route.Dev)
	}
	if route.Metric > 0 {
		parts = append(parts, "metric "+itoa(route.Metric))
	}
	return strings.Join(parts, " ")
}

// cidrFamily 判定一个 CIDR / 地址的地址族；无法判定时返回空串。
func cidrFamily(cidr string) string {
	addr, _, ok := cutCIDR(cidr)
	if !ok {
		return ""
	}
	if strings.Contains(addr, ":") {
		return FamilyIPv6
	}
	return FamilyIPv4
}
