package netop

import (
	"net"
	"strconv"
	"strings"
)

// dnsConfig 是解析后的 resolv.conf。
type dnsConfig struct {
	Nameservers []string
	Search      []string
	Options     []string
}

// parseResolvConf 解析 /etc/resolv.conf 文本。
//
// 只认 nameserver / search / domain / options 四条指令；`#` 与 `;` 开头的行是注释。
// 不做"猜"：遇到不认识的指令直接忽略（resolv.conf 允许扩展），但**不静默丢弃**
// 已认识的指令里非法的那一行——nameserver 不是合法 IP 时跳过并记 warning。
func parseResolvConf(text string) (dnsConfig, []string) {
	config := dnsConfig{Nameservers: []string{}, Search: []string{}, Options: []string{}}
	warnings := make([]string, 0, 2)
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		switch fields[0] {
		case "nameserver":
			if len(fields) < 2 {
				warnings = append(warnings, "忽略无参数的 nameserver 行")
				continue
			}
			address := fields[1]
			// IPv6 作用域后缀（fe80::1%eth0）是合法的 resolv.conf 写法，
			// 但 net.ParseIP 不认，先剥掉再校验。
			base, _, _ := strings.Cut(address, "%")
			if net.ParseIP(base) == nil {
				warnings = append(warnings, "忽略非法 nameserver："+address)
				continue
			}
			config.Nameservers = append(config.Nameservers, address)
		case "search":
			if len(fields) < 2 {
				continue
			}
			config.Search = append(config.Search, fields[1:]...)
		case "domain":
			if len(fields) < 2 {
				continue
			}
			config.Search = append(config.Search, fields[1])
		case "options":
			if len(fields) < 2 {
				continue
			}
			config.Options = append(config.Options, fields[1:]...)
		}
	}
	return config, warnings
}

// parseResolvectlStatus 解析 `resolvectl status` 输出，提取每链路的 DNS 上游。
//
// 输出形状（systemd 255–259 实测）：
//
//	Global
//	         Protocols: -LLMNR -mDNS ...
//	  resolv.conf mode: stub
//	Link 2 (enp5s0)
//	    Current Scopes: DNS
//	Current DNS Server: 223.5.5.5
//	       DNS Servers: 223.5.5.5 223.6.6.6
//	     Default Route: yes
//
// 解析策略：以 `Link <n> (<name>)` 为分隔，把后续缩进行归到该链路；
// `DNS Servers:` 与 `Current DNS Server:` 是目标字段。Global 段也会收集
// （没有链路级配置时全局上游才是真值），用 link="global" 标记。
func parseResolvectlStatus(text string) []DNSUpstream {
	upstreams := make([]DNSUpstream, 0, 4)
	var current *DNSUpstream
	flush := func() {
		if current != nil && (len(current.Servers) > 0 || current.Current != "") {
			upstreams = append(upstreams, *current)
		}
		current = nil
	}
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "Link ") {
			flush()
			// "Link 2 (enp5s0)" → 取括号内的名字；没有括号时用编号。
			name := line
			if open := strings.Index(line, "("); open >= 0 {
				if close := strings.LastIndex(line, ")"); close > open {
					name = line[open+1 : close]
				}
			}
			current = &DNSUpstream{Link: strings.TrimSpace(name), Servers: []string{}}
			continue
		}
		if strings.HasPrefix(line, "Global") {
			flush()
			current = &DNSUpstream{Link: "global", Servers: []string{}}
			continue
		}
		if current == nil {
			continue
		}
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		switch strings.TrimSpace(key) {
		case "DNS Servers":
			current.Servers = append(current.Servers, strings.Fields(value)...)
		case "Current DNS Server":
			current.Current = strings.TrimSpace(value)
		case "Default Route":
			current.DefaultRoute = strings.EqualFold(strings.TrimSpace(value), "yes")
		}
	}
	flush()
	return upstreams
}

// isResolvedStub 判断 resolv.conf 是否指向 systemd-resolved 的 stub（127.0.0.53）。
//
// 这是关键判定：stub 模式下的 nameserver 只有 127.0.0.53，**真实上游不在这里**；
// 面板若把它当"当前 DNS"展示，用户会以为 DNS 配成了回环地址。
func isResolvedStub(config dnsConfig) bool {
	for _, server := range config.Nameservers {
		base, _, _ := strings.Cut(server, "%")
		if base == ResolvConfStub {
			return true
		}
	}
	return false
}

// validateDNSUpstreams 校验 DNS 上游列表：全部必须是合法 IP、去重、数量受限。
//
// 刻意不接受主机名：resolv.conf 的 nameserver 只接受 IP，接受主机名会让
// 配置文件本身无法工作（而界面显示"已配置"），属于典型的伪成功。
func validateDNSUpstreams(servers []string) ([]string, *OpError) {
	if len(servers) == 0 {
		return nil, opErr(ErrKindInvalid, "至少需要一个 DNS 服务器地址")
	}
	if len(servers) > maxDNSUpstreams {
		return nil, opErr(ErrKindInvalid, "DNS 服务器最多 %d 个（当前 %d 个）", maxDNSUpstreams, len(servers))
	}
	seen := make(map[string]struct{}, len(servers))
	out := make([]string, 0, len(servers))
	for _, server := range servers {
		trimmed := strings.TrimSpace(server)
		if trimmed == "" {
			return nil, opErr(ErrKindInvalid, "DNS 服务器地址不能为空")
		}
		base, _, _ := strings.Cut(trimmed, "%")
		ip := net.ParseIP(base)
		if ip == nil {
			return nil, opErr(ErrKindInvalid,
				"%q 不是合法的 IP 地址：DNS 上游只接受 IPv4/IPv6 字面量（主机名解析本身依赖 DNS，会形成循环）", trimmed)
		}
		if isLoopbackIP(ip) {
			return nil, opErr(ErrKindInvalid,
				"%q 是回环地址：把它配成 DNS 会让所有解析打到本机 stub，除非你确实在跑本地解析器（请显式在配置文件中设置）", trimmed)
		}
		normalized := ip.String()
		if _, exists := seen[normalized]; exists {
			continue
		}
		seen[normalized] = struct{}{}
		out = append(out, normalized)
	}
	return out, nil
}

// isLoopbackIP 判断回环地址。
func isLoopbackIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	return ip.IsLoopback()
}

// validateSearchDomains 校验 search 域：只接受合法域名，数量受限。
func validateSearchDomains(domains []string) ([]string, *OpError) {
	if len(domains) > 8 {
		return nil, opErr(ErrKindInvalid, "search 域最多 8 个（当前 %d 个）", len(domains))
	}
	out := make([]string, 0, len(domains))
	for _, domain := range domains {
		trimmed := strings.TrimSuffix(strings.TrimSpace(domain), ".")
		if trimmed == "" {
			return nil, opErr(ErrKindInvalid, "search 域不能为空")
		}
		if !isValidDomainName(trimmed) {
			return nil, opErr(ErrKindInvalid, "%q 不是合法的域名", trimmed)
		}
		out = append(out, trimmed)
	}
	return out, nil
}

// isValidDomainName 是保守的域名校验：标签 1–63 字符、只允许字母数字与连字符、
// 不以连字符开头/结尾、总长 ≤253、至少两级（单标签的 search 域没有意义）。
func isValidDomainName(name string) bool {
	if name == "" || len(name) > 253 {
		return false
	}
	labels := strings.Split(name, ".")
	if len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if label == "" || len(label) > 63 {
			return false
		}
		if strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
		for _, r := range label {
			isLower := r >= 'a' && r <= 'z'
			isUpper := r >= 'A' && r <= 'Z'
			isDigit := r >= '0' && r <= '9'
			if !isLower && !isUpper && !isDigit && r != '-' && r != '_' {
				return false
			}
		}
	}
	return true
}

// renderResolvConf 渲染静态 resolv.conf 内容（写面计划里展示"新值"，不落盘）。
//
// 加文件头标明来源：这份内容若被用户手工写进 /etc/resolv.conf，
// 后续排障要能看出是 kore 生成的，且知道怎么退回去。
func renderResolvConf(servers, search []string, options []string) string {
	var builder strings.Builder
	builder.WriteString("# 由 kore network 插件生成；回滚方式见 network.dnsSet 返回的 rollback_command\n")
	for _, server := range servers {
		builder.WriteString("nameserver ")
		builder.WriteString(server)
		builder.WriteString("\n")
	}
	if len(search) > 0 {
		builder.WriteString("search ")
		builder.WriteString(strings.Join(search, " "))
		builder.WriteString("\n")
	}
	opts := options
	if len(opts) == 0 {
		// 保留 edns0：去掉它会让大响应（DNSSEC / 大 TXT）回退到 TCP，
		// 在受限网络里表现为"偶发解析超时"。
		opts = []string{"edns0", "trust-ad"}
	}
	builder.WriteString("options ")
	builder.WriteString(strings.Join(opts, " "))
	builder.WriteString("\n")
	return builder.String()
}

// normalizeCIDR 把 "地址/前缀" 归一化：地址按族压缩、前缀裁剪到合法区间、
// 主机位清零前的原始地址保留（配置网卡时用户给的是主机地址，不是网络地址）。
//
// 返回 (归一化 CIDR, 地址, 前缀, 族, 错误)。
func normalizeCIDR(input string) (cidr, address string, prefixLen int, family string, perr *OpError) {
	trimmed := strings.TrimSpace(input)
	if trimmed == "" {
		return "", "", 0, "", opErr(ErrKindInvalid, "CIDR 不能为空")
	}
	addrText, bitsText, _ := cutCIDR(trimmed)
	ip := net.ParseIP(addrText)
	if ip == nil {
		return "", "", 0, "", opErr(ErrKindInvalid, "%q 不是合法的 IP 地址", addrText)
	}
	if ip.To4() != nil {
		family = FamilyIPv4
	} else {
		family = FamilyIPv6
	}
	width := maskBits(family)
	if bitsText == "" {
		// 不带前缀时按主机地址处理（IPv4 /32、IPv6 /128），
		// 不猜 /24——猜错会把别人的网段抢过来。
		prefixLen = width
	} else {
		parsed, err := strconv.Atoi(bitsText)
		if err != nil {
			return "", "", 0, "", opErr(ErrKindInvalid, "前缀长度 %q 不是整数", bitsText)
		}
		if parsed < 0 || parsed > width {
			return "", "", 0, "", opErr(ErrKindInvalid, "前缀长度 %d 超出 %s 的 0–%d 范围", parsed, family, width)
		}
		prefixLen = parsed
	}
	normalizedIP := ip
	if family == FamilyIPv4 {
		normalizedIP = ip.To4()
	}
	address = normalizedIP.String()
	return address + "/" + itoa(prefixLen), address, prefixLen, family, nil
}

// sameSubnet 判断两个地址是否在同一网段（网关同网段校验）。
func sameSubnet(address string, prefixLen int, other string) bool {
	ip := net.ParseIP(address)
	otherIP := net.ParseIP(other)
	if ip == nil || otherIP == nil {
		return false
	}
	ipv4 := ip.To4()
	otherV4 := otherIP.To4()
	if (ipv4 == nil) != (otherV4 == nil) {
		return false // 跨族比较必然不同网段
	}
	if ipv4 != nil {
		ip, otherIP = ipv4, otherV4
	}
	network := net.IPNet{IP: ip.Mask(net.CIDRMask(prefixLen, maskBits(FamilyIPv4))), Mask: net.CIDRMask(prefixLen, maskBits(FamilyIPv4))}
	if ipv4 == nil {
		network = net.IPNet{IP: ip.Mask(net.CIDRMask(prefixLen, 128)), Mask: net.CIDRMask(prefixLen, 128)}
	}
	return network.Contains(otherIP)
}
