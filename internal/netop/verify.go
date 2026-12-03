package netop

import (
	"encoding/json"
	"strings"
)

// 本文件是**回读判定**：把 `ip -j …` 的真实输出解析成「是否真的生效」。
//
// 为什么必须回读而不能信退出码：
//
//   - `ip addr add` 在地址已存在时退出非 0（"File exists"），但配置其实是对的；
//   - `ip addr replace` 退出 0，却可能在下一次后端（netplan/NM）应用时被覆盖；
//   - `ip link set up` 退出 0，但虚拟网卡的 operstate 可能仍是 UNKNOWN。
//
// 唯一可靠判据是「按内核视角读回来核对」。这些函数解析的是与 read.go 相同的
// `ip -j` JSON，因此不会出现"回读口径与展示口径不一致"。

// jsonAddrEntry 是 `ip -j addr show` 里的一条地址（只取回读需要的字段）。
type jsonAddrEntry struct {
	Family    string `json:"family"`
	Local     string `json:"local"`
	PrefixLen *int   `json:"prefixlen"`
}

// jsonLinkEntry 是 `ip -j addr show` 里的一张网卡（只取回读需要的字段）。
type jsonLinkEntry struct {
	IfName   string          `json:"ifname"`
	Flags    []string        `json:"flags"`
	AddrInfo []jsonAddrEntry `json:"addr_info"`
}

// jsonHasAddr 判定输出里是否存在指定地址与前缀长度的地址。
//
// 前缀长度用指针解析：`ip -j` 对 prefixlen=0 也可能省略字段，用 int 会把
// 「字段缺失」与「/0」混为一谈，而 /0 是合法且危险的前缀。
func jsonHasAddr(data []byte, address, bits string) bool {
	links, ok := parseReadBackLinks(data)
	if !ok {
		return false
	}
	for _, link := range links {
		for _, info := range link.AddrInfo {
			if info.Local != address {
				continue
			}
			if bits == "" {
				return true
			}
			if info.PrefixLen == nil {
				continue
			}
			if itoa(*info.PrefixLen) == bits {
				return true
			}
		}
	}
	return false
}

// jsonHasLinkFlag 判定指定网卡的 flags 里是否包含（或**不**包含）某个标志位。
//
// want=true 表示"必须有该位"；want=false 表示"必须没有该位"。
// 找不到该网卡时一律返回 false：回读不到网卡不能算 up/down 成功。
func jsonHasLinkFlag(data []byte, flag string, want bool) bool {
	links, ok := parseReadBackLinks(data)
	if !ok || len(links) == 0 {
		return false
	}
	for _, link := range links {
		has := false
		for _, candidate := range link.Flags {
			if candidate == flag {
				has = true
				break
			}
		}
		if has == want {
			return true
		}
	}
	return false
}

// jsonHasRoute 判定路由表输出里是否存在目标路由。
//
// 目标比较必须做**前缀归一**：内核在 `ip -j route` 里对主机路由（/32、/128）
// 报的是**不带前缀的裸地址**——`ip route add 10.99.78.1/32` 之后 JSON 里是
// `"dst":"10.99.78.1"`。若按字符串全等比较，刚加上的路由会"查不到"，
// 回读永远失败（真实 dummy 网卡测试就是这样抓到这个 bug 的）。
//
// "default" 与 "0.0.0.0/0" 也视为同一目标（与 routeList 的展示口径一致）。
func jsonHasRoute(data []byte, dst string) bool {
	entries, ok := parseReadBackRoutes(data)
	if !ok {
		return false
	}
	for _, entry := range entries {
		if routeDstMatches(entry.Dst, dst) {
			return true
		}
	}
	return false
}

// routeDstMatches 比较两条路由目标是否等价（含主机路由的裸地址归一）。
func routeDstMatches(got, want string) bool {
	got = strings.TrimSpace(got)
	want = strings.TrimSpace(want)
	if got == "" {
		got = "default"
	}
	if got == want {
		return true
	}
	// default 族等价：空 / default / 0.0.0.0/0 / ::/0 同义。
	if isDefaultDst(got) && isDefaultDst(want) {
		return true
	}
	// 主机路由等价：10.99.78.1 与 10.99.78.1/32（IPv6 对应 /128）同义。
	return stripHostPrefix(got) == stripHostPrefix(want)
}

// isDefaultDst 报告是否默认路由的各种写法。
func isDefaultDst(value string) bool {
	switch value {
	case "default", "0.0.0.0/0", "::/0":
		return true
	}
	return false
}

// stripHostPrefix 去掉主机路由的全前缀（/32、/128），用于等价比对。
func stripHostPrefix(value string) string {
	for _, suffix := range []string{"/32", "/128"} {
		if strings.HasSuffix(value, suffix) {
			return strings.TrimSuffix(value, suffix)
		}
	}
	return value
}

// jsonRouteAbsent 判定路由表输出里是否**不**存在目标路由（删除动作的回读判据）。
//
// 关键：解析失败时返回 **false**（不能算"已删除"）。这是最容易写错的一处——
// `jsonHasRoute` 在解析失败时返回 false，若直接取反就变成"解析不了 = 删成功了"，
// 等于把未知当成功。删除类动作的回读必须"看得懂才敢说删掉了"。
func jsonRouteAbsent(data []byte, dst string) bool {
	entries, ok := parseReadBackRoutes(data)
	if !ok {
		return false
	}
	for _, entry := range entries {
		if routeDstMatches(entry.Dst, dst) {
			return false
		}
	}
	return true
}

// jsonRouteEntryForReadBack 是回读用的最小路由条目。
type jsonRouteEntryForReadBack struct {
	Dst string `json:"dst"`
}

// parseReadBackLinks 解析 `ip -j addr show`；失败或空输出返回 ok=false。
func parseReadBackLinks(data []byte) ([]jsonLinkEntry, bool) {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "null" {
		return nil, false
	}
	var links []jsonLinkEntry
	if err := json.Unmarshal([]byte(trimmed), &links); err != nil {
		return nil, false
	}
	return links, true
}

// parseReadBackRoutes 解析 `ip -j route show`；失败或空输出返回 ok=false。
//
// 空数组 `[]` 是**合法结果**（"路由表里没有这条"），与"解析失败"必须区分：
// 删路由的回读恰恰期待空结果，把它当成失败会让删除永远判不通过。
func parseReadBackRoutes(data []byte) ([]jsonRouteEntryForReadBack, bool) {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "null" {
		return nil, false
	}
	var entries []jsonRouteEntryForReadBack
	if err := json.Unmarshal([]byte(trimmed), &entries); err != nil {
		return nil, false
	}
	return entries, true
}

// routeAbsentVerify 返回"该路由已不存在"的回读 argv 与判定函数。
func routeAbsentVerify(ipPath, dst string) ([]string, func([]byte) bool) {
	if ipPath == "" {
		return nil, nil
	}
	argv := []string{ipPath, "-j", "route", "show"}
	return argv, func(out []byte) bool {
		return jsonRouteAbsent(out, dst)
	}
}
