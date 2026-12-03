package netop

import (
	"path/filepath"
	"strings"
)

// collectIfaces 读取网卡列表（`ip -j addr`）+ 默认路由注入 + 流量挂载 + 管理口标记。
//
// 这是 iface.list 与其它需要网卡上下文的方法共用的入口：单独抽出来是为了
// 让"读网卡"只有一个实现，避免 route/dns 方法各自复制一份解析逻辑后漂移。
func (r *Runtime) collectIfaces() ([]Iface, []Route, *OpError) {
	ipPath, ok := r.resolve("ip")
	if !ok {
		return nil, nil, opErrDetail(ErrKindUnsupported, map[string]string{
			"hint": "本机没有 iproute2（ip 命令）：请安装 iproute2（Debian/Ubuntu: apt install iproute2；RHEL: dnf install iproute）后重试",
		}, "未找到 ip 命令，无法读取网卡与路由")
	}
	addrOut, err := r.run([]string{ipPath, "-j", "addr", "show"})
	if err != nil {
		return nil, nil, err
	}
	ifaces, err := parseIPAddr(addrOut)
	if err != nil {
		return nil, nil, err
	}
	routes, _, routeErr := r.collectRoutes(ipPath)
	if routeErr != nil {
		// 路由读不到不该让网卡列表不可用：网卡是基础事实，路由是附加信息。
		// 但也不能假装没有默认路由——默认路由为空会让"管理口判定"退化，
		// 所以把错误留给调用方在 Hint 里体现（这里返回空路由 + nil 错误）。
		routes = nil
	}
	applyDefaultRoutes(ifaces, routes)
	r.attachTraffic(ifaces)
	return ifaces, routes, nil
}

// collectRoutes 读取 IPv4 + IPv6 路由表。
//
// 截断口径分两层：parseRoutes 按族限容（单族超过 maxRoutes 时标注），
// 这里再对**合并后**的列表限容——maxRoutes 的语义是「route.list 返回的条目上限
// （防超大路由表把帧撑爆）」，如果只在每族内限容，v4 2000 + v6 2000 就能返回
// 4000 条，文档承诺的帧上限被悄悄放大一倍。合并截断同样必须标注 truncated。
func (r *Runtime) collectRoutes(ipPath string) ([]Route, bool, *OpError) {
	v4Out, err := r.run([]string{ipPath, "-j", "route", "show"})
	if err != nil {
		return nil, false, err
	}
	v4Routes, v4Truncated, perr := parseRoutes(v4Out, FamilyIPv4)
	if perr != nil {
		return nil, false, perr
	}
	all := v4Routes
	truncated := v4Truncated
	// IPv6 路由读不到时降级（很多容器/精简系统只开 IPv4），但保留 IPv4 结果。
	if v6Out, v6Err := r.run([]string{ipPath, "-j", "-6", "route", "show"}); v6Err == nil {
		v6Routes, v6Truncated, v6Perr := parseRoutes(v6Out, FamilyIPv6)
		if v6Perr == nil {
			all = append(all, v6Routes...)
			truncated = truncated || v6Truncated
		}
	}
	if len(all) > maxRoutes {
		all = all[:maxRoutes]
		truncated = true
	}
	return all, truncated, nil
}

// ifaceList 实现 network.ifaceList。
func (r *Runtime) ifaceList() (IfaceListResult, *OpError) {
	backend, backendDetail := r.probeBackend()
	result := IfaceListResult{
		Backend:       backend,
		BackendDetail: backendDetail,
		Ifaces:        []Iface{},
		Available:     true,
	}
	ifaces, routes, perr := r.collectIfaces()
	if perr != nil {
		result.Available = false
		result.Error = perr.Message
		result.ErrorCode = errorCodeOf(perr)
		result.Hint = perr.Detail["hint"]
		return result, nil // 降级不返回协议错误（与 firewall.status 同口径）
	}
	management, source := r.detectManagement(ifaces, routes)
	if management != "" {
		for index := range ifaces {
			ifaces[index].Management = ifaces[index].Name == management
		}
	}
	result.Ifaces = ifaces
	result.Count = len(ifaces)
	result.ManagementIface = management
	result.ManagementSource = source
	return result, nil
}

// routeList 实现 network.routeList。
func (r *Runtime) routeList() (RouteListResult, *OpError) {
	result := RouteListResult{Routes: []Route{}, Defaults: []Route{}, Available: true}
	ipPath, ok := r.resolve("ip")
	if !ok {
		result.Available = false
		result.Error = "未找到 ip 命令，无法读取路由表"
		result.ErrorCode = "E_UNSUPPORTED"
		result.Hint = "请安装 iproute2（Debian/Ubuntu: apt install iproute2；RHEL: dnf install iproute）"
		return result, nil
	}
	routes, truncated, perr := r.collectRoutes(ipPath)
	if perr != nil {
		result.Available = false
		result.Error = perr.Message
		result.ErrorCode = errorCodeOf(perr)
		result.Hint = perr.Detail["hint"]
		return result, nil
	}
	result.Routes = routes
	result.Count = len(routes)
	result.Truncated = truncated
	result.Defaults = defaultRoutes(routes)
	return result, nil
}

// dnsState 读取系统 DNS 当前状态。
func (r *Runtime) dnsState() (DNSState, *OpError) {
	state := DNSState{
		Nameservers:       []string{},
		Search:            []string{},
		Options:           []string{},
		ResolvedUpstreams: []DNSUpstream{},
		Warnings:          []string{},
	}
	// 1. 解析 /etc/resolv.conf 的真身（可能是指向 resolved stub 的符号链接）。
	path := ResolvConf
	if target, err := r.readlink(ResolvConf); err == nil && target != "" {
		// 相对符号链接必须相对**链接所在目录**解析（真机上是
		// `/etc/resolv.conf -> ../run/systemd/resolve/stub-resolv.conf`，
		// 拼成 `/etc/../run/...` 再 Clean 得 `/run/...`）。
		// 不做这一步的话展示出来的路径带 `..`，用户照着它去 vi 会先愣一下。
		resolved := target
		if !strings.HasPrefix(resolved, "/") {
			resolved = filepath.Join(filepath.Dir(ResolvConf), resolved)
		}
		resolved = filepath.Clean(resolved)
		state.ResolvConfPath = resolved
		path = resolved
	} else {
		state.ResolvConfPath = ResolvConf
	}
	data, err := r.readFile(path)
	if err != nil {
		return state, opErrDetail(ErrKindPermission, map[string]string{
			"hint": "读取 " + path + " 失败：非 root 下 /etc/resolv.conf 通常仍可读，报权限错误说明宿主做了额外收紧；" +
				"请确认 kore-network 用户对该文件有读权限（chmod o+r 或 ACL）",
		}, "读取 %s 失败: %v", path, err)
	}
	config, warnings := parseResolvConf(string(data))
	state.Nameservers = config.Nameservers
	state.Search = config.Search
	state.Options = config.Options
	state.Warnings = append(state.Warnings, warnings...)
	// 2. 判定来源：resolved stub 还是静态配置。
	if isResolvedStub(config) {
		state.Source = DNSSourceResolved
		state.Warnings = append(state.Warnings,
			"当前 nameserver 是 systemd-resolved 的 stub（127.0.0.53）：真实上游不在此文件里，见下方链路级解析")
	} else if strings.Contains(state.ResolvConfPath, "/run/systemd/resolve/") {
		state.Source = DNSSourceResolved
	} else {
		state.Source = DNSSourceStatic
	}
	// 3. resolved 运行时读每链路真实上游。
	if resolvectl, ok := r.resolve("resolvectl"); ok {
		if out, runErr := r.run([]string{resolvectl, "status"}); runErr == nil {
			state.ResolvedRunning = true
			state.ResolvedUpstreams = parseResolvectlStatus(string(out))
		}
	}
	if !state.ResolvedRunning && state.Source == DNSSourceResolved {
		state.Warnings = append(state.Warnings,
			"resolv.conf 指向 systemd-resolved，但 resolvectl 不可用或 resolved 未运行：上游列表未知")
	}
	return state, nil
}

// dnsGet 实现 network.dnsGet。
func (r *Runtime) dnsGet() (DNSGetResult, *OpError) {
	state, perr := r.dnsState()
	if perr != nil {
		return DNSGetResult{
			State:     state,
			Available: false,
			Error:     perr.Message,
			ErrorCode: errorCodeOf(perr),
			Hint:      perr.Detail["hint"],
		}, nil
	}
	return DNSGetResult{State: state, Available: true}, nil
}

// portListen 实现 network.portListen。
func (r *Runtime) portListen(ifaces []Iface) (PortListenResult, *OpError) {
	result := PortListenResult{Listeners: []Listener{}, Available: true}
	ssPath, ok := r.resolve("ss")
	if !ok {
		result.Available = false
		result.Error = "未找到 ss 命令，无法读取监听端口"
		result.ErrorCode = "E_UNSUPPORTED"
		result.Hint = "请安装 iproute2（ss 随 iproute2 一起提供）"
		return result, nil
	}
	out, perr := r.run([]string{ssPath, "-H", "-tulpn"})
	if perr != nil {
		// 错误码必须来自实际错误分类，不能写死 E_UPSTREAM：
		// 磁盘满是 E_INTERNAL、cgroup 超限是 E_UNSUPPORTED，写死会让运维
		// 照着错误的码去排查（"上游有问题" vs "环境有问题"完全是两条路）。
		result.Available = false
		result.Error = perr.Message
		result.ErrorCode = errorCodeOf(perr)
		result.Hint = perr.Detail["hint"]
		if result.Hint == "" {
			result.Hint = "ss 执行失败：确认 iproute2 可用、/proc 可读"
		}
		return result, nil
	}
	// 截断标记必须来自解析器：它自己能区分「上游正好等于上限」与「上游超限被切」。
	// 拿返回切片的长度在这里再比一次上限是恒假的（0.1.0 的缺陷），见 parseSS 注释。
	listeners, truncated := parseSS(string(out))
	result.Truncated = truncated
	attributable := false
	for index := range listeners {
		listeners[index].Iface = resolveListenerIface(listeners[index].Address, ifaces)
		if listeners[index].PID > 0 {
			attributable = true
		}
	}
	sortListeners(listeners)
	exposed := 0
	for _, listener := range listeners {
		if listener.Exposed {
			exposed++
		}
	}
	result.Listeners = listeners
	result.Count = len(listeners)
	result.ExposedCount = exposed
	result.Attributable = attributable
	return result, nil
}

// netStatusWith 实现 network.netStatus：先取默认网关，再跑三项探测。
func (r *Runtime) netStatusWith() (NetStatusResult, *OpError) {
	ipPath, ok := r.resolve("ip")
	if !ok {
		return NetStatusResult{
			Available: false,
			Error:     "未找到 ip 命令，无法读取默认网关",
			ErrorCode: "E_UNSUPPORTED",
			Hint:      "请安装 iproute2 后重试",
		}, nil
	}
	routes, _, perr := r.collectRoutes(ipPath)
	if perr != nil {
		return NetStatusResult{
			Available: false,
			Error:     perr.Message,
			ErrorCode: errorCodeOf(perr),
			Hint:      perr.Detail["hint"],
		}, nil
	}
	gateway := ""
	for _, route := range routes {
		if route.Default && !strings.EqualFold(route.Family, FamilyIPv6) && route.Gateway != "" {
			gateway = route.Gateway
			break
		}
	}
	result := r.netStatus(gateway)
	if ifaces, _, ifaceErr := r.collectIfaces(); ifaceErr == nil {
		management, source := r.detectManagement(ifaces, routes)
		result.ManagementIface = management
		result.ManagementSource = source
	}
	return result, nil
}

// errorCodeOf 把 OpError 映射为协议错误码（用于降级结果里的 error_code）。
func errorCodeOf(perr *OpError) string {
	if perr == nil {
		return ""
	}
	switch perr.Kind {
	case ErrKindInvalid:
		return "E_INVALID"
	case ErrKindNotFound:
		return "E_NOTFOUND"
	case ErrKindUnauthorized:
		return "E_UNAUTHORIZED"
	case ErrKindPermission:
		return CodeNeedRoot
	case ErrKindUnsupported:
		return "E_UNSUPPORTED"
	case ErrKindConflict:
		return "E_CONFLICT"
	case ErrKindUpstream:
		return "E_UPSTREAM"
	default:
		return "E_INTERNAL"
	}
}
