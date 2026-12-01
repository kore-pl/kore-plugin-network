package netop

import (
	"strings"
)

// optionalCmd 在 value 非空时返回 prefix+value，否则空串。
//
// 用途：把可选参数拼进计划里的命令字符串，避免出现 "ip route add X via  dev Y"
// 这种带空参数的畸形命令。
func optionalCmd(prefix, value string) string {
	if strings.TrimSpace(value) == "" {
		return ""
	}
	return prefix + value
}

// optionalPlain 在 value 非空时返回 sep+value，否则空串（yaml 注释里用）。
func optionalPlain(sep, value string) string {
	if strings.TrimSpace(value) == "" {
		return ""
	}
	return sep + value
}

// optionalLine 在 value 非空时返回 prefix+value 的单行注释片段，否则空串。
func optionalLine(prefix, value string) string {
	if strings.TrimSpace(value) == "" {
		return ""
	}
	return prefix + value
}

// itoaOrEmpty 在 value<=0 时返回空串，否则返回十进制字符串。
//
// metric 缺省是 0（不指定），0 不该拼成 "metric 0"。
func itoaOrEmpty(value int) string {
	if value <= 0 {
		return ""
	}
	return itoa(value)
}

// normalizeRouteTarget 归一化路由目标：接受 "default" 别名并映射为 0.0.0.0/0。
//
// 为什么单独一层："default" 是 `ip route` 与运维口语的事实标准写法，
// 但 normalizeCIDR 只认 CIDR（它同时服务于网卡地址校验，不该被路由语义污染）。
// 返回 (CIDR, 地址族, 错误)。
func normalizeRouteTarget(target string) (string, string, *OpError) {
	trimmed := strings.TrimSpace(target)
	if trimmed == "" {
		return "", "", opErr(ErrKindInvalid, "路由目标不能为空（默认路由请写 default 或 0.0.0.0/0）")
	}
	if strings.EqualFold(trimmed, "default") {
		return "0.0.0.0/0", FamilyIPv4, nil
	}
	cidr, _, _, family, perr := normalizeCIDR(trimmed)
	if perr != nil {
		return "", "", perr
	}
	return cidr, family, nil
}
