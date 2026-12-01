package netop

import (
	"net"
	"path/filepath"
	"strings"
	"time"
)

// ifaceSetRequest 是 network.ifaceSet 的入参（显式形状，G-24）。
type ifaceSetRequest struct {
	// Iface 是目标网卡名（必填）。
	Iface string `json:"iface"`
	// Address 是 CIDR 形式的地址（如 192.168.1.50/24）。
	Address string `json:"address"`
	// Gateway 是默认网关（可选；给了就必须与 address 同网段）。
	Gateway string `json:"gateway"`
	// DNS 是随网卡配置下发的 DNS（可选；空数组表示不动 DNS）。
	DNS []string `json:"dns"`
	// Confirm 是高风险操作的一次性确认令牌（改管理网卡时必须）。
	Confirm string `json:"confirm"`
	// Force 表示用户显式承担风险（只在"判不出管理网卡"时需要）。
	Force bool `json:"force"`
	// DryRun 为 true 时只返回计划、不登记账本（默认 true：当前版本写动作不可执行）。
	DryRun *bool `json:"dry_run"`
}

// ifaceSetResult 是 network.ifaceSet 的结果。
type ifaceSetResult struct {
	// Plan 是完整执行计划（原值→新值→备份→应用→回读→回滚）。
	Plan ChangePlan `json:"plan"`
	// JournalRecorded 表示计划已登记进变更账本。
	JournalRecorded bool `json:"journal_recorded"`
	// JournalError 是登记失败原因（非空时 JournalRecorded=false，不静默）。
	JournalError string `json:"journal_error,omitempty"`
	// Warnings 是额外提示（例如后端不持久化）。
	Warnings []string `json:"warnings"`
}

// ifaceSet 校验并生成网卡地址配置计划。
//
// 校验链（顺序不可换——每一步失败都要给出可操作的错误）：
//  1. 参数形状：网卡名 / CIDR / 网关 / DNS
//  2. 目标存在性：网卡必须真实存在（不存在的网卡名会让 `ip addr` 静默失败）
//  3. 网段一致：网关必须与地址同网段（否则配完这台机器不可达）
//  4. 断网保护：管理网卡改地址 → 强确认
//  5. 生成计划 + 登记账本
func (r *Runtime) ifaceSet(request ifaceSetRequest) (ifaceSetResult, *OpError) {
	if !r.CanAdmin() {
		return ifaceSetResult{}, opErr(ErrKindUnauthorized, "写操作需要 %s capability", CapabilityAdmin)
	}
	ifaceName, perr := validateIfaceName(request.Iface)
	if perr != nil {
		return ifaceSetResult{}, perr
	}
	cidr, address, prefixLen, family, perr := normalizeCIDR(request.Address)
	if perr != nil {
		return ifaceSetResult{}, perr
	}
	dnsServers := []string(nil)
	if len(request.DNS) > 0 {
		normalized, dnsErr := validateDNSUpstreams(request.DNS)
		if dnsErr != nil {
			return ifaceSetResult{}, dnsErr
		}
		dnsServers = normalized
	}
	gateway := strings.TrimSpace(request.Gateway)
	if gateway != "" {
		ip := net.ParseIP(gateway)
		if ip == nil {
			return ifaceSetResult{}, opErr(ErrKindInvalid, "网关 %q 不是合法 IP", gateway)
		}
		if !sameSubnet(address, prefixLen, gateway) {
			return ifaceSetResult{}, opErr(ErrKindInvalid,
				"网关 %s 与地址 %s 不在同一网段（/%d）：这样配置后该网卡不可达，请先核对前缀长度", gateway, cidr, prefixLen)
		}
		if isLoopbackIP(ip) || ip.IsUnspecified() || ip.IsMulticast() {
			return ifaceSetResult{}, opErr(ErrKindInvalid, "网关 %s 不能是回环 / 未指定 / 组播地址", gateway)
		}
		if ip.To4() != nil && family == FamilyIPv6 {
			return ifaceSetResult{}, opErr(ErrKindInvalid, "网关 %s 是 IPv4，但地址 %s 是 IPv6", gateway, cidr)
		}
		if ip.To4() == nil && family == FamilyIPv4 {
			return ifaceSetResult{}, opErr(ErrKindInvalid, "网关 %s 是 IPv6，但地址 %s 是 IPv4", gateway, cidr)
		}
	}
	// 目标存在性 + 当前状态（原值）。
	ifaces, routes, collectErr := r.collectIfaces()
	if collectErr != nil {
		return ifaceSetResult{}, collectErr
	}
	iface, ok := findIface(ifaces, ifaceName)
	if !ok {
		return ifaceSetResult{}, opErr(ErrKindNotFound, "网卡 %q 不存在（当前可用：%s）", ifaceName, strings.Join(ifaceNameList(ifaces), ", "))
	}
	management, managementSource := r.detectManagement(ifaces, routes)
	risk, riskReason, breaks := assessIfaceRisk(iface, management, management != "", "iface.set")

	// 断网保护：可能切断管理通道时必须有 confirm；判不出管理口时额外要 force。
	if risk == RiskHigh {
		if management == "" && !request.Force {
			return ifaceSetResult{}, opErrDetail(ErrKindConflict, map[string]string{
				"hint": "当前无法判定管理网卡（" + managementSource + "）：请显式传 force=true 表示已知悉风险，" +
					"或设置环境变量 KORE_NETWORK_MANAGEMENT_IFACE 指认管理网卡",
				"management_source": managementSource,
			}, "改 %s 的地址可能切断管理连接，但无法确认它是不是管理网卡；需要 force=true + confirm", ifaceName)
		}
		if strings.TrimSpace(request.Confirm) == "" {
			return ifaceSetResult{}, opErrDetail(ErrKindConflict, map[string]string{
				"hint": "这是高风险操作：" + riskReason + "。请在前端确认框勾选风险并提交 confirm 令牌",
				"risk": risk, "management_iface": management,
			}, "改 %s 的地址会切断当前管理连接，必须携带 confirm 令牌", ifaceName)
		}
	}

	backend, backendDetail := r.probeBackend()
	stamp := r.nowStamp()
	builder := newPlan("iface.set", backend, ifaceName)
	// 原值：地址 + 网关 + MTU，写进账本后用户能看出"改了什么"。
	before := describeIface(iface)
	afterParts := []string{"地址 " + cidr}
	if gateway != "" {
		afterParts = append(afterParts, "网关 "+gateway)
	}
	if len(dnsServers) > 0 {
		afterParts = append(afterParts, "DNS "+strings.Join(dnsServers, ","))
	}
	builder.values(before, strings.Join(afterParts, "；"))
	builder.risk(risk, riskReason, breaks)
	builder.hostPath(NetplanDirPath)
	warnings := []string{}
	if backend == BackendNetplan {
		// netplan 目标文件：优先改已存在的、管这张卡的 yaml，否则新建一个。
		target := r.netplanTargetFile(ifaceName)
		builder.hostPath(target)
		builder.backup(target, stamp)
		builder.step("apply",
			"# 编辑 "+quote(target)+"：为 "+quote(ifaceName)+" 写入 addresses: ["+quote(cidr)+"]"+
				optionalLine("gateway4/routes", gateway)+optionalLine("nameservers.addresses", strings.Join(dnsServers, ", ")),
			true, "按 netplan 语法写入（YAML 缩进敏感，建议用 netplan set 或先 netplan get 核对结构）")
	} else if backend == BackendNetworkManager {
		builder.hostPath("/etc/NetworkManager/system-connections/")
		builder.step("apply",
			"nmcli connection modify "+quote(ifaceName)+" ipv4.addresses "+quote(cidr)+
				optionalCmd(" ipv4.gateway ", gateway)+optionalCmd(" ipv4.dns ", strings.Join(dnsServers, " "))+
				" ipv4.method manual",
			true, "写入 NM 连接配置（keyfile 落在 /etc/NetworkManager/system-connections/）；连接名需与网卡名一致，否则先核对")
	} else if backend == BackendNetworkd {
		target := filepath.Join(NetworkdDirPath, "10-kore-"+ifaceName+".network")
		builder.hostPath(NetworkdDirPath)
		builder.hostPath(target)
		builder.backup(target, stamp)
		builder.step("apply",
			"# 写 "+quote(target)+"：[Match] Name="+ifaceName+" / [Network] Address="+cidr+
				optionalCmd(" Gateway=", gateway)+optionalCmd(" DNS=", strings.Join(dnsServers, " ")),
			true, "systemd-networkd 的 .network 文件；写后需 networkctl reload + reconfigure")
	} else {
		warnings = append(warnings,
			"本机没有声明式网络管理器（仅 iproute2）：任何改动都**重启即失效**，持久化需用户自行选择 netplan / NetworkManager / systemd-networkd")
	}
	applySteps, verifySteps := backendApplyCommands(backend, ifaceName)
	for _, step := range applySteps {
		builder.step(step.Phase, step.Command, step.NeedsRoot, step.Note)
	}
	for _, step := range verifySteps {
		builder.step(step.Phase, step.Command, step.NeedsRoot, step.Note)
	}
	// 回滚：恢复备份 + 重新 apply，并回读校验回滚是否真的生效。
	rollback := "cp -a " + quote(builder.plan.BackupPath) + " " + quote(r.netplanTargetFile(ifaceName)) +
		" && " + rollbackApplyCommand(backend) + " && ip -j addr show dev " + quote(ifaceName)
	if backend == BackendIfaceDirect || backend == BackendNone {
		rollback = "ip addr flush dev " + quote(ifaceName) + " && ip addr add " + quote(describeIfaceAddrs(iface)) +
			" dev " + quote(ifaceName) + " && ip -j addr show dev " + quote(ifaceName)
	}
	builder.rollback(rollback)
	builder.step("rollback", rollback, true,
		"回滚后**必须**执行末尾的回读命令确认地址已恢复；只跑 cp 不 apply 等于没回滚")
	plan := builder.build()

	result := ifaceSetResult{Plan: plan, Warnings: warnings}
	r.recordPlan(&result, "iface 地址配置", request.DryRun)
	if backendDetail != "" {
		result.Warnings = append(result.Warnings, "后端探测："+backendDetail)
	}
	return result, nil
}

// ifaceSwitchRequest 是 network.ifaceUp / ifaceDown 的入参。
type ifaceSwitchRequest struct {
	Iface   string `json:"iface"`
	Confirm string `json:"confirm"`
	Force   bool   `json:"force"`
	DryRun  *bool  `json:"dry_run"`
}

// ifaceSwitch 生成网卡启停计划。
//
// down 是最高危动作（比改地址更容易失联：改地址至少新地址还可能通），
// 因此规则是：管理网卡禁止 down（除非 force+confirm），判不出管理口时强制 force+confirm。
func (r *Runtime) ifaceSwitch(request ifaceSwitchRequest, up bool) (ifaceSetResult, *OpError) {
	if !r.CanAdmin() {
		return ifaceSetResult{}, opErr(ErrKindUnauthorized, "写操作需要 %s capability", CapabilityAdmin)
	}
	action := "iface.down"
	if up {
		action = "iface.up"
	}
	ifaceName, perr := validateIfaceName(request.Iface)
	if perr != nil {
		return ifaceSetResult{}, perr
	}
	ifaces, routes, collectErr := r.collectIfaces()
	if collectErr != nil {
		return ifaceSetResult{}, collectErr
	}
	iface, ok := findIface(ifaces, ifaceName)
	if !ok {
		return ifaceSetResult{}, opErr(ErrKindNotFound, "网卡 %q 不存在（当前可用：%s）", ifaceName, strings.Join(ifaceNameList(ifaces), ", "))
	}
	management, managementSource := r.detectManagement(ifaces, routes)
	var risk, riskReason string
	var breaks bool
	if up {
		// 启用是恢复性动作：即使启的是管理网卡也不构成失联风险（它本来就是通的）。
		risk, riskReason, breaks = RiskLow, "启用网卡是恢复性动作；若该网卡已在运行则无变化", false
	} else {
		risk, riskReason, breaks = assessIfaceRisk(iface, management, management != "", action)
	}
	if risk == RiskHigh {
		if management == "" && !request.Force {
			return ifaceSetResult{}, opErrDetail(ErrKindConflict, map[string]string{
				"hint": "无法判定管理网卡（" + managementSource + "）：停用任何网卡都按可能切断管理连接处理。" +
					"确认无风险请传 force=true + confirm；或设置 KORE_NETWORK_MANAGEMENT_IFACE 指认管理网卡",
				"management_source": managementSource,
			}, "停用 %s 可能切断管理连接但无法确认，需要 force=true + confirm", ifaceName)
		}
		if strings.TrimSpace(request.Confirm) == "" {
			return ifaceSetResult{}, opErrDetail(ErrKindConflict, map[string]string{
				"hint": "这是高风险操作：" + riskReason, "risk": risk, "management_iface": management,
			}, "停用 %s 会切断管理连接，必须携带 confirm 令牌", ifaceName)
		}
	}
	backend, backendDetail := r.probeBackend()
	builder := newPlan(action, backend, ifaceName)
	before := describeIface(iface)
	after := ifaceName + " 已停用"
	if up {
		after = ifaceName + " 已启用"
	}
	builder.values(before, after)
	builder.risk(risk, riskReason, breaks)
	// 启停不写宿主配置文件（ip link set 是运行期状态），但仍要登记为"用户批准的变更"：
	// 用户需要看到"面板什么时候动过网络"。
	builder.hostPath("运行期状态：" + ifaceName + "（不写配置文件，重启按宿主原配置恢复）")
	command := "ip link set dev " + quote(ifaceName) + " down"
	if up {
		command = "ip link set dev " + quote(ifaceName) + " up"
	}
	builder.step("apply", command, true,
		"运行期生效；不涉及持久化配置，重启后按宿主既有配置恢复")
	// 若后端是 netplan/NM，额外给出"持久化停用"的做法（避免用户以为改完永久生效）。
	if backend == BackendNetplan {
		builder.step("apply", "# 持久化停用需改 "+NetplanDirPath+" 下对应 yaml（optional: true 或移除该网卡配置）", true,
			"ip link set 不持久化：想让停用跨重启生效必须改后端配置")
	} else if backend == BackendNetworkManager {
		builder.step("apply", "nmcli connection modify "+quote(ifaceName)+" connection.autoconnect no", true,
			"让 NM 不再自动拉起该连接（持久化停用的 NM 做法）")
	}
	builder.step("verify", "ip -j addr show dev "+quote(ifaceName), false,
		"回读状态：down 后 operstate 应为 DOWN；仍为 UP 说明没生效")
	rollbackCommand := "ip link set dev " + quote(ifaceName) + " up"
	if up {
		rollbackCommand = "ip link set dev " + quote(ifaceName) + " down"
	}
	builder.rollback(rollbackCommand)
	builder.step("rollback", rollbackCommand+" && ip -j addr show dev "+quote(ifaceName), true,
		"反向操作并回读确认")
	plan := builder.build()
	result := ifaceSetResult{Plan: plan, Warnings: []string{}}
	if backendDetail != "" {
		result.Warnings = append(result.Warnings, "后端探测："+backendDetail)
	}
	r.recordPlan(&result, "网卡"+map[bool]string{true: "启用", false: "停用"}[up], request.DryRun)
	return result, nil
}

// routeWriteRequest 是 network.routeAdd / routeDelete 的入参。
type routeWriteRequest struct {
	// Dst 是目标网段（add 必填；default 表示默认路由）。
	Dst string `json:"dst"`
	// Gateway 是下一跳（add 可选；直连路由不给）。
	Gateway string `json:"gateway"`
	// Dev 是出接口（add 必填）。
	Dev string `json:"dev"`
	// Metric 是度量值（可选，0 表示不指定）。
	Metric int `json:"metric"`
	// Persistent 为 true 时计划里附上持久化写法（netplan/NM/networkd）。
	Persistent bool `json:"persistent"`
	// Confirm 是高风险操作的一次性确认令牌。
	Confirm string `json:"confirm"`
	// Force 表示显式承担风险。
	Force bool `json:"force"`
	// DryRun 只返回计划、不登记账本。
	DryRun *bool `json:"dry_run"`
}

// routeAdd 生成添加路由的计划。
func (r *Runtime) routeAdd(request routeWriteRequest) (ifaceSetResult, *OpError) {
	if !r.CanAdmin() {
		return ifaceSetResult{}, opErr(ErrKindUnauthorized, "写操作需要 %s capability", CapabilityAdmin)
	}
	cidr, family, perr := normalizeRouteTarget(request.Dst)
	if perr != nil {
		return ifaceSetResult{}, perr
	}
	dev, perr := validateIfaceName(request.Dev)
	if perr != nil {
		return ifaceSetResult{}, perr
	}
	gateway := strings.TrimSpace(request.Gateway)
	if gateway != "" {
		ip := net.ParseIP(gateway)
		if ip == nil {
			return ifaceSetResult{}, opErr(ErrKindInvalid, "网关 %q 不是合法 IP", gateway)
		}
		if (ip.To4() == nil) != (family == FamilyIPv6) {
			return ifaceSetResult{}, opErr(ErrKindInvalid, "网关 %s 与目标 %s 的地址族不一致", gateway, cidr)
		}
	}
	if request.Metric < 0 || request.Metric > 4294967295 {
		return ifaceSetResult{}, opErr(ErrKindInvalid, "metric %d 超出 0–4294967295", request.Metric)
	}
	ifaces, routes, collectErr := r.collectIfaces()
	if collectErr != nil {
		return ifaceSetResult{}, collectErr
	}
	if _, ok := findIface(ifaces, dev); !ok {
		return ifaceSetResult{}, opErr(ErrKindNotFound, "出接口 %q 不存在（当前可用：%s）", dev, strings.Join(ifaceNameList(ifaces), ", "))
	}
	// 幂等：同一条路由已存在时不重复加。
	for _, route := range routes {
		if route.Family == family && route.Dst == cidr && route.Gateway == gateway &&
			route.Dev == dev && route.Metric == request.Metric {
			return ifaceSetResult{
				Plan:     ChangePlan{Action: "route.add", Target: cidr, Blocked: false, Risk: RiskNone},
				Warnings: []string{"该路由已存在（" + describeRoute(route) + "），无需重复添加"},
			}, nil
		}
	}
	isDefault := cidr == "0.0.0.0/0" || cidr == "::/0"
	risk, riskReason, breaks := RiskLow, "", false
	if isDefault {
		risk, riskReason, breaks = assessRouteRisk(Route{Type: RouteTypeUnicast}, true)
	}
	if risk == RiskHigh && strings.TrimSpace(request.Confirm) == "" {
		return ifaceSetResult{}, opErrDetail(ErrKindConflict, map[string]string{
			"hint": "这是高风险操作：" + riskReason, "risk": risk,
		}, "添加默认路由会改变出站路径，必须携带 confirm 令牌")
	}
	backend, backendDetail := r.probeBackend()
	builder := newPlan("route.add", backend, cidr)
	command := "ip route add " + quote(cidr) + optionalCmd(" via ", gateway) + " dev " + quote(dev) +
		optionalCmd(" metric ", itoaOrEmpty(request.Metric))
	builder.values("无该路由", describeRoute(Route{Dst: cidr, Gateway: gateway, Dev: dev, Metric: request.Metric, Family: family}))
	builder.risk(risk, riskReason, breaks)
	builder.hostPath("运行期路由表（ip route，不持久化）")
	builder.step("apply", command, true, "运行期生效；重启即失效，持久化见下方 persistent 步骤")
	if request.Persistent {
		persist := persistentRouteCommands(backend, cidr, gateway, dev, request.Metric)
		for _, step := range persist {
			builder.step(step.Phase, step.Command, step.NeedsRoot, step.Note)
		}
		builder.hostPath(NetplanDirPath)
	}
	builder.step("verify", "ip -j route show "+quote(cidr), false,
		"回读：必须能看到该路由且 via/dev/metric 与预期一致")
	rollback := "ip route del " + quote(cidr) + optionalCmd(" via ", gateway) + " dev " + quote(dev)
	builder.rollback(rollback)
	builder.step("rollback", rollback+" && ip -j route show "+quote(cidr), true,
		"删除该路由并回读确认（回读里不应再出现它）")
	plan := builder.build()
	result := ifaceSetResult{Plan: plan, Warnings: []string{}}
	if backendDetail != "" {
		result.Warnings = append(result.Warnings, "后端探测："+backendDetail)
	}
	r.recordPlan(&result, "添加路由", request.DryRun)
	return result, nil
}

// routeDelete 生成删除路由的计划。
//
// 删除比添加更危险：删默认路由 = 断网。这里先按 dst+gateway+dev+metric 精确定位，
// 定位不到就报 E_NOTFOUND（不"删个差不多的"）。
func (r *Runtime) routeDelete(request routeWriteRequest) (ifaceSetResult, *OpError) {
	if !r.CanAdmin() {
		return ifaceSetResult{}, opErr(ErrKindUnauthorized, "写操作需要 %s capability", CapabilityAdmin)
	}
	cidr, family, perr := normalizeRouteTarget(request.Dst)
	if perr != nil {
		return ifaceSetResult{}, perr
	}
	ipPath, ok := r.resolve("ip")
	if !ok {
		return ifaceSetResult{}, opErr(ErrKindUnsupported, "未找到 ip 命令，无法匹配路由")
	}
	routes, _, collectErr := r.collectRoutes(ipPath)
	if collectErr != nil {
		return ifaceSetResult{}, collectErr
	}
	gateway := strings.TrimSpace(request.Gateway)
	dev := strings.TrimSpace(request.Dev)
	wantDefault := cidr == "0.0.0.0/0" || cidr == "::/0"
	var matched *Route
	for index := range routes {
		route := routes[index]
		if route.Family != family {
			continue
		}
		// 目标匹配："default" 在 `ip -j route` 里既可能报 dst="default"，
		// 也可能报 0.0.0.0/0 —— 两者语义相同，必须都能匹配上，
		// 否则用户照着列表里的 "default" 删不掉它。
		targetMatches := route.Dst == cidr
		if wantDefault {
			targetMatches = route.Default
		}
		if !targetMatches {
			continue
		}
		// 默认路由可能有两条（多网卡），未指定出接口时只删 metric 最小的那条，
		// 并在描述里明确说明——不"把两条都删了"。
		if wantDefault && dev == "" {
			if matched == nil || route.Metric < matched.Metric {
				matched = &routes[index]
			}
			continue
		}
		if gateway != "" && route.Gateway != gateway {
			continue
		}
		if dev != "" && route.Dev != dev {
			continue
		}
		if request.Metric > 0 && route.Metric != request.Metric {
			continue
		}
		matched = &routes[index]
		break
	}
	if matched == nil {
		filters := []string{"目标 " + cidr}
		if gateway != "" {
			filters = append(filters, "网关 "+gateway)
		}
		if dev != "" {
			filters = append(filters, "出接口 "+dev)
		}
		return ifaceSetResult{}, opErr(ErrKindNotFound, "未找到匹配的路由（%s）：请先在路由表里核对目标/网关/出接口",
			strings.Join(filters, "、"))
	}
	isDefault := matched.Default
	risk, riskReason, breaks := assessRouteRisk(*matched, isDefault)
	if risk == RiskHigh && strings.TrimSpace(request.Confirm) == "" {
		return ifaceSetResult{}, opErrDetail(ErrKindConflict, map[string]string{
			"hint": "这是高风险操作：" + riskReason + "。若确实要删除，请先准备好带外/本地控制台，" +
				"并用 confirm 令牌显式确认",
			"risk": risk, "management_iface": "",
		}, "删除默认路由会立即断网，必须携带 confirm 令牌")
	}
	backend, backendDetail := r.probeBackend()
	builder := newPlan("route.delete", backend, cidr)
	builder.values(describeRoute(*matched), "无该路由")
	builder.risk(risk, riskReason, breaks)
	builder.hostPath("运行期路由表（ip route，不持久化）")
	command := "ip route del " + quote(matched.Dst) + optionalCmd(" via ", matched.Gateway) +
		optionalCmd(" dev ", matched.Dev) + optionalCmd(" metric ", itoaOrEmpty(matched.Metric))
	builder.step("apply", command, true, "删除该路由（运行期）")
	builder.step("verify", "ip -j route show "+quote(cidr), false,
		"回读：该路由不应再出现（默认路由被删后 `ip route show default` 应为空）")
	rollback := "ip route add " + quote(matched.Dst) + optionalCmd(" via ", matched.Gateway) +
		optionalCmd(" dev ", matched.Dev) + optionalCmd(" metric ", itoaOrEmpty(matched.Metric))
	builder.rollback(rollback)
	builder.step("rollback", rollback+" && ip -j route show "+quote(cidr), true,
		"重新添加该路由并回读确认")
	plan := builder.build()
	result := ifaceSetResult{Plan: plan, Warnings: []string{}}
	if backendDetail != "" {
		result.Warnings = append(result.Warnings, "后端探测："+backendDetail)
	}
	r.recordPlan(&result, "删除路由", request.DryRun)
	return result, nil
}

// dnsSetRequest 是 network.dnsSet 的入参。
type dnsSetRequest struct {
	// Servers 是 DNS 上游（必填，1–4 个，必须是 IP）。
	Servers []string `json:"servers"`
	// Search 是 search 域（可选）。
	Search []string `json:"search"`
	// Confirm 是高风险操作的一次性确认令牌。
	Confirm string `json:"confirm"`
	// DryRun 只返回计划、不登记账本。
	DryRun *bool `json:"dry_run"`
}

// dnsSet 生成 DNS 配置变更计划。
//
// 走哪条路取决于实际后端：
//   - resolved 在用 → resolvectl 改每链路 DNS（或改 resolved.conf 的全局上游）
//   - 静态 resolv.conf → 备份后写 /etc/resolv.conf
//
// 两种都会动安装目录外的宿主文件/状态，因此都必须登记"用户批准的变更"。
func (r *Runtime) dnsSet(request dnsSetRequest) (ifaceSetResult, *OpError) {
	if !r.CanAdmin() {
		return ifaceSetResult{}, opErr(ErrKindUnauthorized, "写操作需要 %s capability", CapabilityAdmin)
	}
	servers, perr := validateDNSUpstreams(request.Servers)
	if perr != nil {
		return ifaceSetResult{}, perr
	}
	search, perr := validateSearchDomains(request.Search)
	if perr != nil {
		return ifaceSetResult{}, perr
	}
	state, stateErr := r.dnsState()
	if stateErr != nil {
		// DNS 现状读不到时不能盲改：原值必须进账本，读不到就没有原值。
		return ifaceSetResult{}, stateErr
	}
	stamp := r.nowStamp()
	builder := newPlan("dns.set", state.Source, ResolvConfPath)
	builder.values(dnsBeforeText(state), strings.Join(servers, ", "))
	builder.risk(RiskMedium,
		"改系统 DNS 会影响全部本机域名解析：上游填错会让所有域名解析失败（含证书续期、包管理器、面板自身的更新检查）；"+
			"若当前连接用域名而非 IP，改错后可能无法用域名回连", false)
	warnings := []string{}
	if state.Source == DNSSourceResolved {
		builder.hostPath(ResolvedConfPath)
		builder.backup(ResolvedConfPath, stamp)
		builder.step("apply",
			"# 编辑 "+ResolvedConfPath+" 的 [Resolve] 段：DNS="+strings.Join(servers, " ")+
				optionalCmd(" Domains=", strings.Join(search, " ")),
			true, "全局上游写 resolved.conf（每链路上游会被 netplan/NM 覆盖，改全局更稳）")
		builder.step("apply", "systemctl restart systemd-resolved", true,
			"restart 才会重读 resolved.conf（reload 不重读 DNS=）；重启 resolved 会让解析短暂中断 1–2 秒")
		builder.step("verify", "resolvectl status --no-pager", false,
			"回读 Global 段的 DNS Servers 是否为新值")
		builder.step("verify", "resolvectl query "+dnsProbeName, false,
			"实测解析一次：返回地址才说明整条链路可用（配置写对但解析不通也算失败）")
		warnings = append(warnings,
			"当前是 systemd-resolved 模式：/etc/resolv.conf 只是 stub，改它无效；"+
				"本计划改 resolved.conf + 重启 resolved")
		builder.rollback("cp -a " + quote(builder.plan.BackupPath) + " " + quote(ResolvedConfPath) +
			" && systemctl restart systemd-resolved && resolvectl status --no-pager")
	} else {
		builder.hostPath(ResolvConfPath)
		builder.backup(ResolvConfPath, stamp)
		builder.step("apply",
			"# 写 "+ResolvConfPath+"（内容见下方 new_content 字段，已是最终文件内容）",
			true, "静态 resolv.conf：直接覆盖（备份已在 backup 阶段完成）")
		builder.step("verify", "cat "+ResolvConfPath, false,
			"回读文件内容：nameserver 行必须与新值一致")
		builder.step("verify", "getent hosts "+dnsProbeName, false,
			"实测解析一次（getent 走 libc，与普通程序同一条解析路径）")
		builder.rollback("cp -a " + quote(builder.plan.BackupPath) + " " + quote(ResolvConfPath) +
			" && cat " + ResolvConfPath)
	}
	builder.step("rollback", builder.plan.RollbackCommand, true,
		"任何一步失败都按这条回滚；回滚后必须回读确认（只 cp 不重启/不核对等于没回滚）")
	plan := builder.build()
	result := ifaceSetResult{Plan: plan, Warnings: warnings}
	r.recordPlan(&result, "系统 DNS 配置", request.DryRun)
	return result, nil
}

// recordPlan 把计划登记进账本（dry_run 为 true 时不登记）。
//
// dry_run 默认值：**当前版本写动作无法执行**，所以缺省按 true 处理（只出计划不记账本），
// 但用户显式传 dry_run=false 时会记账本——因为用户可能真的要照着计划手工执行，
// 那就该留下"面板在什么时候建议过什么变更"的痕迹。
func (r *Runtime) recordPlan(result *ifaceSetResult, summary string, dryRun *bool) {
	if result.Plan.Blocked && result.Plan.Action == "" {
		return // 幂等/无变化的结果不需要记账本
	}
	shouldRecord := dryRun != nil && !*dryRun
	if !shouldRecord {
		return
	}
	r.planMu.Lock()
	defer r.planMu.Unlock()
	entry := ChangeEntry{
		TS:              r.now().Format(time.RFC3339),
		Summary:         summary,
		Plugin:          "network",
		Action:          result.Plan.Action,
		Target:          result.Plan.Target,
		Before:          result.Plan.Before,
		After:           result.Plan.After,
		State:           ChangeStatePlanned,
		Reversible:      result.Plan.RollbackCommand != "",
		RollbackCommand: result.Plan.RollbackCommand,
		HostPaths:       result.Plan.HostPaths,
	}
	if err := r.journal.Append(entry); err != nil {
		result.JournalRecorded = false
		result.JournalError = err.Error()
		result.Warnings = append(result.Warnings,
			"变更账本写入失败（"+err.Error()+"）：计划未留痕，请勿据此执行")
		return
	}
	result.JournalRecorded = true
}

// validateIfaceName 校验网卡名。
//
// Linux 网卡名最长 15 字符（IFNAMSIZ-1），允许字母数字与 . _ - @（@ 是 vlan 别名写法）。
// 刻意拒绝 ":"（别名语法 `eth0:1` 已被 iproute2 弃用，且容易被当成两段解析）。
func validateIfaceName(name string) (string, *OpError) {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return "", opErr(ErrKindInvalid, "网卡名不能为空")
	}
	if len(trimmed) > maxIfaceNameLen {
		return "", opErr(ErrKindInvalid, "网卡名 %q 超过 %d 字符（Linux IFNAMSIZ 限制）", trimmed, maxIfaceNameLen)
	}
	for _, r := range trimmed {
		isLower := r >= 'a' && r <= 'z'
		isUpper := r >= 'A' && r <= 'Z'
		isDigit := r >= '0' && r <= '9'
		if isLower || isUpper || isDigit || r == '.' || r == '_' || r == '-' || r == '@' {
			continue
		}
		return "", opErr(ErrKindInvalid, "网卡名 %q 含非法字符 %q（只允许字母数字与 . _ - @）", trimmed, string(r))
	}
	if trimmed == "." || trimmed == ".." {
		return "", opErr(ErrKindInvalid, "网卡名 %q 非法", trimmed)
	}
	return trimmed, nil
}

// ifaceNameList 返回网卡名列表（错误提示用）。
func ifaceNameList(ifaces []Iface) []string {
	names := make([]string, 0, len(ifaces))
	for _, iface := range ifaces {
		names = append(names, iface.Name)
	}
	return names
}

// describeIfaceAddrs 返回网卡的地址串（用于 iproute2 回滚命令）。
func describeIfaceAddrs(iface Iface) string {
	if len(iface.Addrs) == 0 {
		return ""
	}
	return iface.Addrs[0].CIDR
}

// dnsBeforeText 把 DNS 现状渲染成一行可读原值。
func dnsBeforeText(state DNSState) string {
	parts := []string{"来源 " + state.Source}
	if len(state.Nameservers) > 0 {
		parts = append(parts, "nameserver "+strings.Join(state.Nameservers, " "))
	}
	if len(state.Search) > 0 {
		parts = append(parts, "search "+strings.Join(state.Search, " "))
	}
	if len(state.ResolvedUpstreams) > 0 {
		upstreams := make([]string, 0, len(state.ResolvedUpstreams))
		for _, upstream := range state.ResolvedUpstreams {
			if len(upstream.Servers) == 0 {
				continue
			}
			upstreams = append(upstreams, upstream.Link+"="+strings.Join(upstream.Servers, " "))
		}
		if len(upstreams) > 0 {
			parts = append(parts, "上游 "+strings.Join(upstreams, "; "))
		}
	}
	return strings.Join(parts, "；")
}

// netplanTargetFile 猜测 netplan 配置里管这张网卡的文件。
//
// 猜不到时返回一个稳定的新文件名——写入时用新文件比改错别人的文件安全，
// 但计划里会注明"未找到包含该网卡的既有 yaml，将新建"。
func (r *Runtime) netplanTargetFile(iface string) string {
	files := r.netplanFiles()
	for _, name := range files {
		path := filepath.Join(NetplanDirPath, name)
		data, err := r.readFile(path)
		if err != nil {
			continue
		}
		text := string(data)
		// 粗判：文件里出现了该网卡名（netplan yaml 的键就是网卡名）。
		if strings.Contains(text, iface+":") || strings.Contains(text, "- "+iface) {
			return path
		}
	}
	return filepath.Join(NetplanDirPath, "90-kore-"+iface+".yaml")
}

// rollbackApplyCommand 返回"让备份重新生效"的后端命令。
func rollbackApplyCommand(backend string) string {
	switch backend {
	case BackendNetplan:
		return "netplan apply"
	case BackendNetworkManager:
		return "nmcli connection reload"
	case BackendNetworkd:
		return "networkctl reload && networkctl reconfigure"
	default:
		return "true"
	}
}

// persistentRouteCommands 返回把路由持久化的后端命令（计划里展示）。
func persistentRouteCommands(backend, cidr, gateway, dev string, metric int) []PlanStep {
	switch backend {
	case BackendNetplan:
		return []PlanStep{{
			Phase: "apply",
			Command: "# 在 " + NetplanDirPath + " 下对应 yaml 的 ethernets." + dev +
				" 增加 routes: [{to: " + cidr + optionalCmd(", via: ", gateway) +
				optionalCmd(", metric: ", itoaOrEmpty(metric)) + "}]",
			NeedsRoot: true,
			Note:      "netplan 的 routes 是持久化路由的唯一正确位置（gateway4 已弃用）",
		}, {
			Phase: "apply", Command: "netplan apply", NeedsRoot: true,
			Note: "应用 netplan 配置",
		}}
	case BackendNetworkManager:
		return []PlanStep{{
			Phase: "apply",
			Command: "nmcli connection modify " + quote(dev) + " +ipv4.routes " + quote(cidr+optionalPlain(" ", gateway)) +
				optionalCmd(" ipv4.route-metric ", itoaOrEmpty(metric)),
			NeedsRoot: true,
			Note:      "NM 的 ipv4.routes 接受 CIDR 或 CIDR 空格 网关",
		}}
	case BackendNetworkd:
		return []PlanStep{{
			Phase: "apply",
			Command: "# 在 " + NetworkdDirPath + "/10-kore-" + dev + ".network 的 [Route] 段写 Destination=" + cidr +
				optionalCmd(" Gateway=", gateway) + optionalCmd(" Metric=", itoaOrEmpty(metric)),
			NeedsRoot: true,
			Note:      "systemd-networkd 的 [Route] 段；写后 networkctl reload",
		}}
	default:
		return []PlanStep{{
			Phase:     "apply",
			Command:   "# 本机无声明式网络管理器：ip route 只在运行期有效，持久化需自行选一个后端或写 rc.local / systemd unit",
			NeedsRoot: true,
			Note:      "刻意不提供「写入 /etc/rc.local」的建议：那属于绕过网络管理器的隐性配置",
		}}
	}
}
