package netop

// 网络参数权威校验（原主壳 /api/v1/network/validate，P2 迁入插件）。
//
// 纯函数、只用 net 与 strings：不读系统状态、不 exec 命令，因此不需要 root-action。
// 前端在提交写动作前调用 network.validate，拿归一化值与同网段结论；
// 真正的地址/路由/DNS 写入仍由插件的方法与 root-action 完成。

import (
	"encoding/json"
	"net"
	"strconv"
	"strings"

	"github.com/pengtang1024/kore/pkg/pluginapi"
)

// 校验类型（前端按字段选）。
const (
	// networkCheckCIDR 校验一个地址/网段。
	networkCheckCIDR = "cidr"
	// networkCheckIface 校验网卡名。
	networkCheckIface = "iface"
	// networkCheckDNS 校验 DNS 上游列表。
	networkCheckDNS = "dns"
	// networkCheckGateway 校验网关与给定地址的同网段关系。
	networkCheckGateway = "gateway"
)

// networkValidateRequest 是方法参数（显式形状，G-24）。
type networkValidateRequest struct {
	// Kind 是校验类型：cidr / iface / dns / gateway。
	Kind string `json:"kind"`
	// Value 是被校验的单个值（cidr / iface / gateway 用）。
	Value string `json:"value"`
	// Values 是批量值（dns 用）。
	Values []string `json:"values"`
	// Address 是 gateway 校验的参照地址（必须带前缀，如 192.168.1.50/24）。
	Address string `json:"address"`
}

// networkValidateResult 是校验通过后的结构化结果。
//
// Valid 恒为 true：非法输入返回 E_INVALID，保持错误口径单一。
type networkValidateResult struct {
	// Valid 恒为 true。
	Valid bool `json:"valid"`
	// Kind 回显校验类型。
	Kind string `json:"kind"`
	// Normalized 是归一化值（CIDR 压缩/主机位保留、网卡名 trim、DNS 去重）。
	Normalized string `json:"normalized"`
	// Family 是地址族（cidr / gateway 时有值）。
	Family string `json:"family"`
	// PrefixLen 是前缀长度（cidr 时有值）。
	PrefixLen int `json:"prefix_len"`
	// SameSubnet 表示网关与参照地址同网段（gateway 时有值）。
	SameSubnet bool `json:"same_subnet"`
	// Servers 是归一化后的 DNS 列表（dns 时有值）。
	Servers []string `json:"servers"`
}

// validateNetworkParams 解析参数并返回校验结果；非法输入返回 E_INVALID。
func validateNetworkParams(params json.RawMessage) (json.RawMessage, *pluginapi.Error) {
	var request networkValidateRequest
	if err := json.Unmarshal(params, &request); err != nil {
		return nil, &pluginapi.Error{Code: pluginapi.E_INVALID, Message: "请求体解析失败：" + err.Error()}
	}
	result, message := validateNetworkRequest(request)
	if message != "" {
		return nil, &pluginapi.Error{Code: pluginapi.E_INVALID, Message: message}
	}
	data, err := json.Marshal(result)
	if err != nil {
		return nil, &pluginapi.Error{Code: pluginapi.E_INTERNAL, Message: "编码校验结果失败：" + err.Error()}
	}
	return data, nil
}

// validateNetworkRequest 是校验主逻辑（纯函数，便于表驱动测试）。
// 返回 (结果, 空串) 表示通过；(空结果, 错误消息) 表示失败。
func validateNetworkRequest(request networkValidateRequest) (networkValidateResult, string) {
	switch strings.TrimSpace(request.Kind) {
	case networkCheckCIDR:
		cidr, _, prefixLen, family, message := normalizeNetCIDR(request.Value)
		if message != "" {
			return networkValidateResult{}, message
		}
		return networkValidateResult{
			Valid: true, Kind: networkCheckCIDR, Normalized: cidr,
			Family: family, PrefixLen: prefixLen,
		}, ""
	case networkCheckIface:
		name, message := validateNetIfaceName(request.Value)
		if message != "" {
			return networkValidateResult{}, message
		}
		return networkValidateResult{Valid: true, Kind: networkCheckIface, Normalized: name}, ""
	case networkCheckDNS:
		servers, message := validateNetDNS(request.Values)
		if message != "" {
			return networkValidateResult{}, message
		}
		return networkValidateResult{
			Valid: true, Kind: networkCheckDNS, Servers: servers,
			Normalized: strings.Join(servers, " "),
		}, ""
	case networkCheckGateway:
		gateway := strings.TrimSpace(request.Value)
		if net.ParseIP(gateway) == nil {
			return networkValidateResult{}, "网关 " + gateway + " 不是合法 IP 地址"
		}
		_, address, prefixLen, family, message := normalizeNetCIDR(request.Address)
		if message != "" {
			return networkValidateResult{}, "参照地址无效：" + message
		}
		gatewayIP := net.ParseIP(gateway)
		addressIP := net.ParseIP(address)
		if (gatewayIP.To4() == nil) != (addressIP.To4() == nil) {
			return networkValidateResult{}, "网关与地址不属于同一地址族（" + gateway + " vs " + address + "）"
		}
		// 不同网段不是校验失败，而是可判定的结论：由 same_subnet=false 表达。
		return networkValidateResult{
			Valid: true, Kind: networkCheckGateway, Normalized: gateway,
			Family: family, PrefixLen: prefixLen, SameSubnet: netSameSubnet(addressIP, prefixLen, gatewayIP),
		}, ""
	}
	return networkValidateResult{}, "未知校验类型 " + request.Kind + "（支持 cidr / iface / dns / gateway）"
}

// normalizeNetCIDR 归一化地址/网段：地址按族压缩、前缀裁剪到合法区间。
func normalizeNetCIDR(input string) (cidr, address string, prefixLen int, family, message string) {
	trimmed := strings.TrimSpace(input)
	if trimmed == "" {
		return "", "", 0, "", "CIDR 不能为空"
	}
	addressText, bitsText, hasBits := strings.Cut(trimmed, "/")
	ip := net.ParseIP(addressText)
	if ip == nil {
		return "", "", 0, "", addressText + " 不是合法 IP 地址"
	}
	if ip.To4() != nil {
		family = "ipv4"
		address = ip.To4().String()
	} else {
		family = "ipv6"
		address = ip.String()
	}
	width := 32
	if family == "ipv6" {
		width = 128
	}
	if !hasBits {
		prefixLen = width
	} else {
		parsed, err := strconv.Atoi(strings.TrimSpace(bitsText))
		if err != nil {
			return "", "", 0, "", "前缀长度 " + bitsText + " 不是整数"
		}
		if parsed < 0 || parsed > width {
			return "", "", 0, "", "前缀长度 " + bitsText + " 超出 " + family + " 的 0–" + strconv.Itoa(width) + " 范围"
		}
		prefixLen = parsed
	}
	return address + "/" + strconv.Itoa(prefixLen), address, prefixLen, family, ""
}

// validateNetIfaceName 校验网卡名（Linux IFNAMSIZ-1 = 15 字符）。
func validateNetIfaceName(name string) (string, string) {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return "", "网卡名不能为空"
	}
	if len(trimmed) > 15 {
		return "", "网卡名 " + trimmed + " 超过 15 字符（Linux IFNAMSIZ 限制）"
	}
	if trimmed == "." || trimmed == ".." {
		return "", "网卡名 " + trimmed + " 非法"
	}
	for _, r := range trimmed {
		isLower := r >= 'a' && r <= 'z'
		isUpper := r >= 'A' && r <= 'Z'
		isDigit := r >= '0' && r <= '9'
		if isLower || isUpper || isDigit || r == '.' || r == '_' || r == '-' || r == '@' {
			continue
		}
		return "", "网卡名 " + trimmed + " 含非法字符 " + strconv.QuoteRune(r) + "（只允许字母数字与 . _ - @）"
	}
	return trimmed, ""
}

// validateNetDNS 校验 DNS 上游：必须是 IP、非回环、去重、1–4 个。
func validateNetDNS(values []string) ([]string, string) {
	if len(values) == 0 {
		return nil, "至少需要一个 DNS 服务器地址"
	}
	if len(values) > 4 {
		return nil, "DNS 服务器最多 4 个（当前 " + strconv.Itoa(len(values)) + " 个）"
	}
	seen := make(map[string]struct{}, len(values))
	servers := make([]string, 0, len(values))
	for _, value := range values {
		trimmed := strings.TrimSpace(value)
		if trimmed == "" {
			return nil, "DNS 服务器地址不能为空"
		}
		base, _, _ := strings.Cut(trimmed, "%")
		ip := net.ParseIP(base)
		if ip == nil {
			return nil, trimmed + " 不是合法 IP 地址：DNS 上游只接受 IPv4/IPv6 字面量（主机名解析依赖 DNS，会形成循环）"
		}
		if ip.IsLoopback() {
			return nil, trimmed + " 是回环地址：把它配成 DNS 会让所有解析打到本机 stub"
		}
		normalized := ip.String()
		if _, exists := seen[normalized]; exists {
			continue
		}
		seen[normalized] = struct{}{}
		servers = append(servers, normalized)
	}
	return servers, ""
}

// netSameSubnet 判断两个 IP 是否在同一网段。
func netSameSubnet(address net.IP, prefixLen int, other net.IP) bool {
	addressV4 := address.To4()
	otherV4 := other.To4()
	if (addressV4 == nil) != (otherV4 == nil) {
		return false
	}
	width := 32
	if addressV4 == nil {
		width = 128
	} else {
		address, other = addressV4, otherV4
	}
	mask := net.CIDRMask(prefixLen, width)
	network := &net.IPNet{IP: address.Mask(mask), Mask: mask}
	return network.Contains(other)
}
