package netop

import (
	"encoding/json"
	"strconv"
	"strings"
)

// errEmptyJSON 是空输出的哨兵错误：命令成功退出但没打印任何东西，
// 通常是二进制被替换/包装过，不能当成"0 条记录"。
var errEmptyJSON = opErr(ErrKindUpstream, "命令输出为空")

// jsonUnmarshal 是包内统一的 JSON 解析入口（集中处理空输入）。
func jsonUnmarshal(data []byte, target any) error {
	if len(data) == 0 {
		return errEmptyJSON
	}
	return json.Unmarshal(data, target)
}

// itoa 是 strconv.Itoa 的短别名（包内高频使用）。
func itoa(value int) string { return strconv.Itoa(value) }

// parseInt64Trim 解析带首尾空白的十进制整数（sysfs 计数）。
func parseInt64Trim(text string) (int64, error) {
	return strconv.ParseInt(strings.TrimSpace(text), 10, 64)
}

// cutCIDR 把 "地址/前缀" 切开；没有 "/" 时 bits 为空串且 ok=true。
func cutCIDR(cidr string) (addr, bits string, ok bool) {
	cidr = strings.TrimSpace(cidr)
	if cidr == "" {
		return "", "", false
	}
	if index := strings.LastIndexByte(cidr, '/'); index >= 0 {
		return cidr[:index], cidr[index+1:], true
	}
	return cidr, "", true
}

// parseIntOr 解析整数，失败时回退到 fallback。
func parseIntOr(text string, fallback int) int {
	value, err := strconv.Atoi(strings.TrimSpace(text))
	if err != nil {
		return fallback
	}
	return value
}

// maskBits 返回地址族的默认前缀长度（IPv4=32，IPv6=128）。
func maskBits(family string) int {
	if family == FamilyIPv6 {
		return 128
	}
	return 32
}
