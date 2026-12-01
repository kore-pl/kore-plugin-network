package netop

import (
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// ipAddrLink 是 `ip -j addr show` 输出里的一张网卡的原始形状。
//
// 字段全部用指针/零值可区分：`ip -j` 对缺失字段是**省略**而不是给零值，
// 用非指针类型会把"没有这个字段"和"字段值是 0"混在一起。
type ipAddrLink struct {
	IfIndex   int          `json:"ifindex"`
	IfName    string       `json:"ifname"`
	Flags     []string     `json:"flags"`
	MTU       int          `json:"mtu"`
	OperState string       `json:"operstate"`
	LinkType  string       `json:"link_type"`
	Address   string       `json:"address"`
	AddrInfo  []ipAddrInfo `json:"addr_info"`
}

// ipAddrInfo 是 `ip -j addr` 里的一条地址。
type ipAddrInfo struct {
	Family            string `json:"family"`
	Local             string `json:"local"`
	PrefixLen         int    `json:"prefixlen"`
	Scope             string `json:"scope"`
	Label             string `json:"label"`
	ValidLifeTime     int64  `json:"valid_life_time"`
	PreferredLifeTime int64  `json:"preferred_life_time"`
	// Dynamic 是内核给的 DHCP/SLAAC 标记（新版 iproute2 才有）。
	Dynamic bool `json:"dynamic"`
}

// parseIPAddr 解析 `ip -j addr show` 的输出为网卡列表。
//
// 解析原则：
//   - 只信 JSON 里**显式存在**的字段；operstate 缺失按 unknown 处理，不猜 up。
//   - 地址按族分流；IPv6 的 scope=link 地址（fe80::/10）保留但在结果里可区分。
//   - 排序：非回环在前、有默认路由的在前、名字升序——面板最想先看到"在用的那张卡"。
//   - 任何一条 link 解析失败都返回错误（不静默跳过），因为少一张卡会让
//     "管理网卡判定"错位，那是安全事故而不是显示瑕疵。
func parseIPAddr(data []byte) ([]Iface, *OpError) {
	var links []ipAddrLink
	if err := json.Unmarshal(data, &links); err != nil {
		return nil, opErr(ErrKindUpstream, "解析 `ip -j addr` 输出失败: %v", err)
	}
	if len(links) > maxIfaceList {
		return nil, opErr(ErrKindUpstream, "网卡数量 %d 超过上限 %d", len(links), maxIfaceList)
	}
	ifaces := make([]Iface, 0, len(links))
	for _, link := range links {
		iface, perr := convertLink(link)
		if perr != nil {
			return nil, perr
		}
		ifaces = append(ifaces, iface)
	}
	sortIfaces(ifaces)
	return ifaces, nil
}

// convertLink 把一条原始 link 转成显式 Iface。
func convertLink(link ipAddrLink) (Iface, *OpError) {
	if strings.TrimSpace(link.IfName) == "" {
		return Iface{}, opErr(ErrKindUpstream, "`ip -j addr` 返回了没有 ifname 的条目（ifindex=%d）", link.IfIndex)
	}
	iface := Iface{
		Name:      link.IfName,
		Index:     link.IfIndex,
		MAC:       link.Address,
		OperState: link.OperState,
		State:     normalizeOperState(link.OperState),
		MTU:       link.MTU,
		LinkType:  link.LinkType,
		Flags:     append([]string(nil), link.Flags...),
		Loopback:  isLoopbackLink(link),
		Addrs:     make([]IfaceAddr, 0, len(link.AddrInfo)),
		IPv4:      []string{},
		IPv6:      []string{},
	}
	if len(link.AddrInfo) > maxAddrPerIface {
		return Iface{}, opErr(ErrKindUpstream, "网卡 %s 的地址数 %d 超过上限 %d",
			link.IfName, len(link.AddrInfo), maxAddrPerIface)
	}
	for _, info := range link.AddrInfo {
		addr, ok := convertAddr(info)
		if !ok {
			// 地址形状不认识时跳过这一条而不是让整张卡失败：`ip -j` 在
			// 新旧内核上会多出 ipv4/ipv6 之外的族（如 mpls），不该让它拖垮面板。
			continue
		}
		iface.Addrs = append(iface.Addrs, addr)
		switch addr.Family {
		case FamilyIPv4:
			iface.IPv4 = append(iface.IPv4, addr.CIDR)
		case FamilyIPv6:
			iface.IPv6 = append(iface.IPv6, addr.CIDR)
		}
	}
	return iface, nil
}

// convertAddr 把一条原始地址转成显式 IfaceAddr；不认识的族返回 ok=false。
func convertAddr(info ipAddrInfo) (IfaceAddr, bool) {
	family := ""
	switch strings.ToLower(info.Family) {
	case "inet":
		family = FamilyIPv4
	case "inet6":
		family = FamilyIPv6
	default:
		return IfaceAddr{}, false
	}
	if strings.TrimSpace(info.Local) == "" {
		return IfaceAddr{}, false
	}
	return IfaceAddr{
		Family:    family,
		Address:   info.Local,
		PrefixLen: info.PrefixLen,
		CIDR:      info.Local + "/" + strconv.Itoa(info.PrefixLen),
		Scope:     info.Scope,
		Label:     info.Label,
		// 内核把静态配置的地址报成 valid_life_time=4294967295（无限）；
		// DHCP 租约与 SLAAC 都有有限生存期。Dynamic 标记存在时优先用它。
		Dynamic: info.Dynamic || isDynamicLease(info.ValidLifeTime),
	}, true
}

// isDynamicLease 判断地址生存期是否有限（4_294_967_295 = 0xFFFFFFFF 表示永久）。
func isDynamicLease(validLifeTime int64) bool {
	return validLifeTime > 0 && validLifeTime != 4294967295
}

// normalizeOperState 把内核 operstate 归一为 up / down / unknown。
//
// 为什么不用 flags 里的 UP：flags.UP 只表示管理员 `ip link set up` 过，
// 链路可能仍然没有载波（LOWERLAYERDOWN）。面板要展示的是"能不能通"。
func normalizeOperState(operState string) string {
	switch strings.ToUpper(strings.TrimSpace(operState)) {
	case "UP":
		return IfaceStateUp
	case "DOWN", "LOWERLAYERDOWN", "NOTPRESENT":
		return IfaceStateDown
	default:
		// UNKNOWN / DORMANT / TESTING：虚拟网卡（veth/bridge/tun）通常报 UNKNOWN。
		// 保留原值在 OperState 字段，归一值给 unknown，不谎报 up。
		return IfaceStateUnknown
	}
}

// isLoopbackLink 判断是否回环网卡：link_type=loopback 或名字 lo 或带 LOOPBACK flag。
func isLoopbackLink(link ipAddrLink) bool {
	if strings.EqualFold(link.LinkType, "loopback") || link.IfName == "lo" {
		return true
	}
	for _, flag := range link.Flags {
		if strings.EqualFold(flag, "LOOPBACK") {
			return true
		}
	}
	return false
}

// sortIfaces 按"面板第一眼想看什么"排序：
// 非回环 → 有默认路由 → 名字升序；回环排最后。
func sortIfaces(ifaces []Iface) {
	sort.SliceStable(ifaces, func(i, j int) bool {
		left, right := ifaces[i], ifaces[j]
		if left.Loopback != right.Loopback {
			return !left.Loopback
		}
		if left.DefaultRoute != right.DefaultRoute {
			return left.DefaultRoute
		}
		return left.Name < right.Name
	})
}

// applyDefaultRoutes 把默认路由信息注入网卡（Gateway / DefaultRoute）。
//
// 单独一步而不是在 parseIPAddr 里做：`ip -j addr` 不含路由，两个数据源必须
// 分开解析、再在这里合并，否则测试没法只测解析。
func applyDefaultRoutes(ifaces []Iface, routes []Route) {
	byName := make(map[string]*Iface, len(ifaces))
	for index := range ifaces {
		byName[ifaces[index].Name] = &ifaces[index]
	}
	for _, route := range routes {
		if !route.Default {
			continue
		}
		iface, ok := byName[route.Dev]
		if !ok {
			continue
		}
		iface.DefaultRoute = true
		if iface.Gateway == "" {
			iface.Gateway = route.Gateway
		}
	}
}

// attachTraffic 给每张网卡挂上流量计数；读不到时保持 nil（不伪造 0）。
func (r *Runtime) attachTraffic(ifaces []Iface) {
	for index := range ifaces {
		traffic, err := r.ifaceStats(ifaces[index].Name)
		if err != nil {
			ifaces[index].Traffic = nil
			continue
		}
		ifaces[index].Traffic = traffic
	}
}

// ifaceNames 返回网卡名集合（判定"网卡是否存在"用）。
func ifaceNames(ifaces []Iface) map[string]struct{} {
	names := make(map[string]struct{}, len(ifaces))
	for _, iface := range ifaces {
		names[iface.Name] = struct{}{}
	}
	return names
}

// findIface 按名字查找网卡。
func findIface(ifaces []Iface, name string) (Iface, bool) {
	for _, iface := range ifaces {
		if iface.Name == name {
			return iface, true
		}
	}
	return Iface{}, false
}

// describeIface 返回网卡的可读摘要（错误信息与账本用）。
func describeIface(iface Iface) string {
	state := iface.State
	if iface.OperState != "" && !strings.EqualFold(iface.OperState, strings.ToUpper(state)) {
		state = state + "(" + iface.OperState + ")"
	}
	addrs := "无地址"
	switch {
	case len(iface.IPv4) > 0 && len(iface.IPv6) > 0:
		addrs = strings.Join(iface.IPv4, ",") + " / " + strings.Join(iface.IPv6, ",")
	case len(iface.IPv4) > 0:
		addrs = strings.Join(iface.IPv4, ",")
	case len(iface.IPv6) > 0:
		addrs = strings.Join(iface.IPv6, ",")
	}
	return fmt.Sprintf("%s（%s，MTU %d，%s）", iface.Name, state, iface.MTU, addrs)
}
