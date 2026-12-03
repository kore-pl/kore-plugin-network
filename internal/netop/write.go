package netop

import (
	"fmt"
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
	// DryRun 为 true 时只返回计划、不登记账本（缺省即 true：安全默认）。
	DryRun *bool `json:"dry_run"`
	// Apply 为 true 时**真实执行**计划里的 iproute2 步骤并回读校验。
	//
	// 为什么与 DryRun 分开：dry_run=false 的语义只是"留痕"，若把它等同于执行，
	// 用户去掉演练标记就会改掉网络。执行是独立的显式高危意图，必须单独声明。
	Apply bool `json:"apply"`
}

// ifaceSetResult 是 network.ifaceSet 的结果。
type ifaceSetResult struct {
	// Plan 是完整执行计划（原值→新值→备份→应用→回读→回滚），
	// 其中 plan.execution 是真实执行结果（未执行时 attempted=false）。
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

	// iproute2 直写路径（运行期生效）+ 后端持久化路径（给人看的后续步骤）。
	//
	// 顺序刻意是「先直写、再持久化」：直写是**立刻生效**的那条，持久化是重启后
	// 仍然生效的那条。旧版本只给持久化计划，等于让用户在「改不了」和「改了就断」
	// 之间二选一；现在两条都给，并在 warnings 里说清前者临时、后者需手工。
	ipPath, hasIP := r.resolve("ip")
	if hasIP {
		builder.exec("apply", ActionIPAddrReplace, []string{"ip", "addr", "replace"},
			[]string{cidr, "dev", ifaceName}, true,
			"经内核受控通道执行 `ip addr replace`：**临时生效，重启失效**。已回读确认（见 execution.read_back）")
		if gateway != "" {
			builder.exec("apply", ActionIPRouteReplace, []string{"ip", "route", "replace"},
				[]string{"default", "via", gateway, "dev", ifaceName}, true,
				"经内核受控通道执行 `ip route replace default`：**临时生效，重启失效**")
		}
		if len(dnsServers) > 0 {
			warnings = append(warnings,
				"DNS 变更不经 iproute2 落地：需 resolvectl（内核形状只接受声明期 iface，运行期 iface 无法传入）"+
					"或后端配置文件（见 backend 步骤）")
		}
	} else {
		warnings = append(warnings, "未找到 ip 命令：只能给出后端持久化计划，无法直写")
	}

	if backend == BackendNetplan {
		// netplan 目标文件：优先改已存在的、管这张卡的 yaml，否则新建一个。
		target := r.netplanTargetFile(ifaceName)
		builder.hostPath(target)
		builder.backup(target, stamp)
		builder.step("apply",
			"# 编辑 "+quote(target)+"：为 "+quote(ifaceName)+" 写入 addresses: ["+quote(cidr)+"]"+
				optionalLine("gateway4/routes", gateway)+optionalLine("nameservers.addresses", strings.Join(dnsServers, ", ")),
			true, "持久化：按 netplan 语法写入（YAML 缩进敏感，建议用 netplan set 或先 netplan get 核对结构）")
		builder.step("apply", "# netplan apply（需内核扩 netplan 形状后本插件才能代执行；当前请手工执行）", true,
			"persistent：让 netplan 配置生效；**netplan 不在 RootCommandPolicies 内**，插件无法代执行")
	} else if backend == BackendNetworkManager {
		builder.hostPath("/etc/NetworkManager/system-connections/")
		builder.step("apply",
			"nmcli connection modify "+quote(ifaceName)+" ipv4.addresses "+quote(cidr)+
				optionalCmd(" ipv4.gateway ", gateway)+optionalCmd(" ipv4.dns ", strings.Join(dnsServers, " "))+
				" ipv4.method manual",
			true, "持久化：写入 NM 连接配置（keyfile 落在 /etc/NetworkManager/system-connections/）；"+
				"连接名需与网卡名一致，否则先核对。nmcli 的 ipv4.addresses 写形状未开放，插件无法代执行")
	} else if backend == BackendNetworkd {
		target := filepath.Join(NetworkdDirPath, "10-kore-"+ifaceName+".network")
		builder.hostPath(NetworkdDirPath)
		builder.hostPath(target)
		builder.backup(target, stamp)
		builder.step("apply",
			"# 写 "+quote(target)+"：[Match] Name="+ifaceName+" / [Network] Address="+cidr+
				optionalCmd(" Gateway=", gateway)+optionalCmd(" DNS=", strings.Join(dnsServers, " ")),
			true, "持久化：systemd-networkd 的 .network 文件；写后需 networkctl reload + reconfigure（networkctl 不在形状表内）")
	} else {
		warnings = append(warnings,
			"本机没有声明式网络管理器（仅 iproute2）：任何改动都**重启即失效**，持久化需用户自行选择 netplan / NetworkManager / systemd-networkd")
	}

	// 回读校验：直写路径必须有回读，否则「命令退出 0」不等于「地址已生效」。
	verifyArgv, verifyCheck := addressVerify(ipPath, ifaceName, cidr)
	builder.argv("verify", verifyArgv, false,
		"回读地址：必须看到目标 CIDR 才算生效（命令退出 0 不代表配置已应用）")

	// 回滚：直写路径用 iproute2 复原，持久化路径用备份复原。
	// 两条都必须以**回读**结尾——只跑 cp 不 apply 等于没回滚。
	rollback := "ip addr flush dev " + quote(ifaceName) +
		optionalCmd(" && ip addr add ", restoreAddrs(iface)) +
		optionalCmd(" && ip route replace default via ", gateway) +
		optionalCmd(" dev ", pickNonEmpty(gateway, ifaceName)) +
		" && ip -j addr show dev " + quote(ifaceName)
	if builder.plan.BackupPath != "" && backend != BackendIfaceDirect && backend != BackendNone {
		rollback = "cp -a " + quote(builder.plan.BackupPath) + " " + quote(r.netplanTargetFile(ifaceName)) +
			" && " + rollbackApplyCommand(backend) + " && ip -j addr show dev " + quote(ifaceName)
	}
	builder.rollback(rollback)
	builder.step("rollback", rollback, true,
		"回滚后**必须**执行末尾的回读命令确认地址已恢复；只跑 cp 不 apply 等于没回滚")
	plan := builder.build()

	result := ifaceSetResult{Plan: plan, Warnings: warnings}
	// 真实执行（dry_run=false 且调用方要求 apply 时）。执行结论进账本，不推测。
	r.applyOrRecord(&result, "iface 地址配置", request.DryRun, request.Apply,
		executeTarget{verifyArgv: verifyArgv, verifyCheck: verifyCheck})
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
	// Apply 为 true 时真实执行 `ip link set dev <iface> up|down` 并回读校验。
	Apply bool `json:"apply"`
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
	ipPath, hasIP := r.resolve("ip")
	linkState := "down"
	rollbackState := "up"
	if up {
		linkState = "up"
		rollbackState = "down"
	}
	if hasIP {
		// 真实执行路径：`ip link set dev <iface> up|down`。
		//
		// 内核 HEAD 已为 `ip link set dev <iface> up|down` 提供 Tail（ADR-0073），
		// 因此经 root-action 执行；受保护网卡/管理网卡的判定仍在插件侧先做。
		actionID := ActionIPLinkUp
		if !up {
			actionID = ActionIPLinkDown
		}
		builder.exec("apply", actionID, []string{"ip", "link", "set", "dev"},
			[]string{ifaceName, linkState}, true,
			"经内核受控通道执行 `ip link set`：运行期生效；不涉及持久化配置，重启后按宿主既有配置恢复")
	} else {
		builder.step("apply", "# 未找到 ip 命令：无法执行 `ip link set dev "+ifaceName+" "+linkState+"`", true,
			"请安装 iproute2 后重试")
	}
	// 若后端是 netplan/NM，额外给出"持久化停用"的做法（避免用户以为改完永久生效）。
	if backend == BackendNetplan {
		builder.step("apply", "# 持久化停用需改 "+NetplanDirPath+" 下对应 yaml（optional: true 或移除该网卡配置）", true,
			"ip link set 不持久化：想让停用跨重启生效必须改后端配置（netplan 形状内核未开放）")
	} else if backend == BackendNetworkManager {
		builder.step("apply", "nmcli connection modify "+quote(ifaceName)+" connection.autoconnect no", true,
			"让 NM 不再自动拉起该连接（持久化停用的 NM 做法；该写形状内核未开放，需手工执行）")
	}
	verifyArgv, verifyCheck := linkStateVerify(ipPath, ifaceName, linkState)
	builder.argv("verify", verifyArgv, false,
		"回读状态：down 后 operstate 应为 DOWN、up 后应为 UP；不符说明没生效")
	rollbackArgv := []string{ipPath, "link", "set", "dev", ifaceName, rollbackState}
	rollbackCommand := joinArgv(rollbackArgv)
	builder.rollback(rollbackCommand)
	builder.step("rollback", rollbackCommand+" && ip -j addr show dev "+quote(ifaceName), true,
		"反向操作并回读确认")
	plan := builder.build()
	result := ifaceSetResult{Plan: plan, Warnings: []string{}}
	if backendDetail != "" {
		result.Warnings = append(result.Warnings, "后端探测："+backendDetail)
	}
	r.applyOrRecord(&result, "网卡"+map[bool]string{true: "启用", false: "停用"}[up], request.DryRun,
		request.Apply, executeTarget{verifyArgv: verifyArgv, verifyCheck: verifyCheck})
	return result, nil
}

// linkStateVerify 返回"网卡 up/down 是否真的生效"的回读 argv 与判定函数。
//
// 判定口径：`ip -j addr show dev X` 的 flags 里必须**有/没有** UP 位。
// 不用 operstate 判定：`ip link set up` 之后 operstate 可能是 UNKNOWN（虚拟网卡常见），
// 用 operstate 会把「已经 up 成功」误判成失败。
func linkStateVerify(ipPath, iface, want string) ([]string, func([]byte) bool) {
	if ipPath == "" {
		return nil, nil
	}
	argv := []string{ipPath, "-j", "addr", "show", "dev", iface}
	return argv, func(out []byte) bool {
		return jsonHasLinkFlag(out, "UP", want == "up")
	}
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
	// Apply 为 true 时真实执行并回读校验。
	Apply bool `json:"apply"`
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
	builder.values("无该路由", describeRoute(Route{Dst: cidr, Gateway: gateway, Dev: dev, Metric: request.Metric, Family: family}))
	builder.risk(risk, riskReason, breaks)
	builder.hostPath("运行期路由表（ip route，不持久化）")
	warnings := make([]string, 0, 1)
	ipPath, hasIP := r.resolve("ip")
	if hasIP {
		if gateway != "" && request.Metric == 0 {
			// 内核形状是 `ip route add <dst> via <ip> dev <iface>`：只覆盖有网关、
			// 无 metric 的组合；其余组合保留无映射步骤，低权下如实 E_UNSUPPORTED。
			builder.exec("apply", ActionIPRouteAdd, []string{"ip", "route", "add"},
				[]string{cidr, "via", gateway, "dev", dev}, true,
				"经内核受控通道执行 `ip route add`：运行期生效；重启即失效")
		} else {
			routeArgv := []string{ipPath, "route", "add", cidr}
			if gateway != "" {
				routeArgv = append(routeArgv, "via", gateway)
			}
			routeArgv = append(routeArgv, "dev", dev)
			if request.Metric > 0 {
				routeArgv = append(routeArgv, "metric", itoa(request.Metric))
			}
			builder.argv("apply", routeArgv, true,
				"运行期生效；该参数组合（无网关或带 metric）内核形状无法表达，低权下只能由 root 直跑或手工执行")
			warnings = append(warnings,
				"该路由带 metric 或无网关：内核 `ip route add` 形状只接受 `<dst> via <ip> dev <iface>`，"+
					"插件无法经通道执行；本步骤需要 root 直跑或手工执行")
		}
	} else {
		builder.step("apply", "# 未找到 ip 命令：无法执行 ip route add", true, "请安装 iproute2 后重试")
	}
	if request.Persistent {
		persist := persistentRouteCommands(backend, cidr, gateway, dev, request.Metric)
		for _, step := range persist {
			builder.step(step.Phase, step.Command, step.NeedsRoot, step.Note)
		}
		builder.hostPath(NetplanDirPath)
	}
	verifyArgv, verifyCheck := routeVerify(ipPath, cidr)
	builder.argv("verify", verifyArgv, false,
		"回读：必须能看到该路由且 via/dev/metric 与预期一致")
	rollbackArgv := []string{ipPath, "route", "del", cidr}
	if gateway != "" {
		rollbackArgv = append(rollbackArgv, "via", gateway)
	}
	rollbackArgv = append(rollbackArgv, "dev", dev)
	rollback := joinArgv(rollbackArgv)
	builder.rollback(rollback)
	builder.step("rollback", rollback+" && ip -j route show "+quote(cidr), true,
		"删除该路由并回读确认（回读里不应再出现它）")
	plan := builder.build()
	result := ifaceSetResult{Plan: plan, Warnings: warnings}
	if backendDetail != "" {
		result.Warnings = append(result.Warnings, "后端探测："+backendDetail)
	}
	r.applyOrRecord(&result, "添加路由", request.DryRun, request.Apply,
		executeTarget{verifyArgv: verifyArgv, verifyCheck: verifyCheck})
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
	ipPath, hasIP := r.resolve("ip")
	if hasIP {
		// 内核形状是 `ip route del <dst> [dev <iface>]`：via/metric 不可表达，
		// 选择「dst + dev」定位；同 dst+dev 多 metric 的极端场景按第一条删除。
		delArgs := []string{matched.Dst}
		if matched.Dev != "" {
			delArgs = append(delArgs, "dev", matched.Dev)
		}
		builder.exec("apply", ActionIPRouteDel, []string{"ip", "route", "del"}, delArgs, true,
			"经内核受控通道删除该路由（运行期）")
	} else {
		builder.step("apply", "# 未找到 ip 命令：无法执行 ip route del", true, "请安装 iproute2 后重试")
	}
	verifyArgv, verifyCheck := routeAbsentVerify(ipPath, matched.Dst)
	builder.argv("verify", verifyArgv, false,
		"回读：该路由不应再出现（默认路由被删后 `ip route show default` 应为空）")
	addArgv := []string{ipPath, "route", "add", matched.Dst}
	if matched.Gateway != "" {
		addArgv = append(addArgv, "via", matched.Gateway)
	}
	if matched.Dev != "" {
		addArgv = append(addArgv, "dev", matched.Dev)
	}
	if matched.Metric > 0 {
		addArgv = append(addArgv, "metric", itoa(matched.Metric))
	}
	rollback := joinArgv(addArgv)
	builder.rollback(rollback)
	builder.step("rollback", rollback+" && ip -j route show "+quote(cidr), true,
		"重新添加该路由并回读确认")
	plan := builder.build()
	result := ifaceSetResult{Plan: plan, Warnings: []string{}}
	if backendDetail != "" {
		result.Warnings = append(result.Warnings, "后端探测："+backendDetail)
	}
	r.applyOrRecord(&result, "删除路由", request.DryRun, request.Apply,
		executeTarget{verifyArgv: verifyArgv, verifyCheck: verifyCheck})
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
	// Apply 为 true 时尝试真实执行（dnsSet 本版本无可用形状，会如实返回 E_UNSUPPORTED）。
	Apply bool `json:"apply"`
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
	// dnsSet 没有可执行 argv：改 DNS 需要写 /etc 或 `resolvectl dns`（后者内核未开放写形状），
	// 本版本无法代执行。apply=true 时如实返回 E_UNSUPPORTED（见 applyOrRecord 第 1 分支），
	// 而不是伪造 applied。
	r.applyOrRecord(&result, "系统 DNS 配置", request.DryRun, request.Apply, executeTarget{})
	return result, nil
}

// executeTarget 是一次真实执行需要的回读信息。
//
// 为什么把回读参数与计划分开传：Verify 步骤既进计划（给人看）也进执行（真判定），
// 但执行时的回读判定函数不是可序列化的，不能塞进 ChangePlan。分开传能保证
// 计划里显示的回读命令与实际执行的完全一致（都来自同一对 argv/check）。
type executeTarget struct {
	verifyArgv  []string
	verifyCheck func([]byte) bool
}

// applyOrRecord 是写动作的统一出口：要么真实执行并记 applied/failed，要么只出计划记 planned。
//
// 这是账本「不说谎」的唯一实现点，三条规则：
//
//  1. dry_run 缺省（nil）或 true → **不执行**，不记账本（演练不污染账本）；
//  2. dry_run=false 但 apply 未显式要求 → 只记 planned 计划，不执行（避免"以为只是
//     去掉演练标记、结果网络被改了"）——执行必须显式 apply=true；
//  3. apply=true → 真实执行，**账本状态由真实结果决定**：回读确认 → applied，
//     任一步失败 → failed（带 stderr 与失败步）。
//
// 为什么 apply 与 dry_run=false 要分开：dry_run=false 的语义是"这次不是演练，请留痕"，
// 旧版本据此记账本；若把它直接等同于"执行"，就成了「用户只想去掉演练标记、
// 结果网络被改了」。执行是独立的高危意图，必须显式声明。
func (r *Runtime) applyOrRecord(result *ifaceSetResult, summary string, dryRun *bool, apply bool, target executeTarget) {
	record := dryRun != nil && !*dryRun
	if apply {
		if !hasExecutableApply(result.Plan) {
			// 没有可执行 argv（只有后端持久化步骤）：不执行，如实说明为什么。
			result.Plan.Execution = ExecutionResult{
				Attempted: false,
				Error:     "该计划没有可执行的结构化 argv（仅后端持久化步骤），本版本无法代执行",
				ErrorCode: "E_UNSUPPORTED",
				Hint:      "请按计划里的 backend 步骤手工执行；打通需内核按 ADR-0073 扩展形状（见 unblock_hint）",
			}
			if record {
				result.journalResult(r.recordPlan(&result.Plan, summary, ChangeStatePlanned, nil))
			}
			return
		}
		execution := r.executePlan(result.Plan, target.verifyArgv, target.verifyCheck)
		result.Plan.Execution = execution
		result.Plan.Mode = PlanModeApply
		state := ChangeStateApplied
		if !execution.Verified {
			state = ChangeStateFailed
		}
		if record {
			result.journalResult(r.recordPlan(&result.Plan, summary, state, &execution))
		}
		return
	}
	if record {
		result.journalResult(r.recordPlan(&result.Plan, summary, ChangeStatePlanned, nil))
	}
}

// journalResult 把账本写入结果落到结果体（失败必须可见，不静默）。
func (result *ifaceSetResult) journalResult(err error) {
	if err == nil {
		result.JournalRecorded = true
		return
	}
	result.JournalRecorded = false
	result.JournalError = err.Error()
	result.Warnings = append(result.Warnings,
		"变更账本写入失败（"+err.Error()+"）：本次变更未留痕，请勿据此认为已记录")
}

// hasExecutableApply 报告计划里是否有带 argv 的 apply 步骤（决定能否真执行）。
func hasExecutableApply(plan ChangePlan) bool {
	for _, step := range plan.Steps {
		if step.Phase == "apply" && len(step.Argv) > 0 {
			return true
		}
	}
	return false
}

// addressVerify 返回地址回读用的 argv 与判定函数。
//
// 判定口径：回读的 `ip -j addr show dev X` 里必须真的出现「目标地址 + 目标前缀」。
// 只比地址不比前缀是错的：`10.0.0.5/24` 与 `10.0.0.5/32` 在面板上看起来一样，
// 但后者会让整个网段不可达。
func addressVerify(ipPath, iface, cidr string) ([]string, func([]byte) bool) {
	if ipPath == "" {
		return nil, nil
	}
	argv := []string{ipPath, "-j", "addr", "show", "dev", iface}
	address, bits, _ := cutCIDR(cidr)
	return argv, func(out []byte) bool {
		return jsonHasAddr(out, address, bits)
	}
}

// routeVerify 返回路由回读用的 argv 与判定函数。
func routeVerify(ipPath, dst string) ([]string, func([]byte) bool) {
	if ipPath == "" {
		return nil, nil
	}
	argv := []string{ipPath, "-j", "route", "show"}
	target := dst
	return argv, func(out []byte) bool {
		return jsonHasRoute(out, target)
	}
}

// pickNonEmpty 返回第一个非空值（回滚命令拼接用）。
func pickNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}

// restoreAddrs 返回恢复用的地址串（多地址时取第一个；无地址返回空串）。
func restoreAddrs(iface Iface) string {
	if len(iface.Addrs) == 0 {
		return ""
	}
	return iface.Addrs[0].CIDR
}

// recordPlan 把计划登记进账本，state 由调用方按**真实结果**给出。
//
// 这是账本诚实性的关键改动：旧实现的签名里根本没有 state 参数，恒写 planned，
// 于是「真执行失败」与「只出了计划」在账本里长得一模一样。现在 state 必须显式传入，
// 且只允许三态之一（planned / applied / failed），并带上执行证据。
//
// 返回 error 而不是吞掉：账本写不进去意味着「改了但查无此事」，那是静默失败，
// 必须让调用方把它变成 result.JournalError 与警告。
func (r *Runtime) recordPlan(plan *ChangePlan, summary, state string, execution *ExecutionResult) error {
	if plan.Action == "" {
		return nil // 幂等/无变化的结果不需要记账本
	}
	switch state {
	case ChangeStatePlanned, ChangeStateApplied, ChangeStateFailed:
	default:
		// 未知状态不落账：账本里的 state 必须是闭集，否则下游按状态过滤会漏。
		// 直接报错而不是"改写成一个猜测值"——改写成 applied 就是说谎。
		return fmt.Errorf("内部错误：账本 state=%q 不在 planned/applied/failed 闭集内", state)
	}
	r.planMu.Lock()
	defer r.planMu.Unlock()
	entry := ChangeEntry{
		TS:              r.now().Format(time.RFC3339),
		Summary:         summary,
		Plugin:          "network",
		Action:          plan.Action,
		Target:          plan.Target,
		Before:          plan.Before,
		After:           plan.After,
		State:           state,
		Reversible:      plan.RollbackCommand != "",
		RollbackCommand: plan.RollbackCommand,
		HostPaths:       plan.HostPaths,
		Blocked:         plan.Blocked,
		BlockedReason:   plan.BlockedReason,
	}
	if execution != nil {
		entry.Executed = execution.Attempted
		entry.Verified = execution.Verified
		if execution.Error != "" {
			entry.Error = execution.Error
		}
		entry.FailedStep = firstFailedStep(execution.Steps)
	}
	return r.journal.Append(entry)
}

// firstFailedStep 返回第一条失败步骤的可读描述（无失败返回空串）。
func firstFailedStep(steps []ExecutedStep) string {
	for _, step := range steps {
		if step.Error != "" {
			return "argv=" + joinArgv(step.Argv) + " stderr=" + step.Stderr
		}
	}
	return ""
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
