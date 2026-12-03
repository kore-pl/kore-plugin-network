package netop

import (
	"net"
	"sort"
	"strconv"
	"strings"
)

// listenerScope 是监听地址的暴露面分类。
const (
	// ScopeAny 表示监听全部地址（0.0.0.0 / ::）——对外可达。
	ScopeAny = "any"
	// ScopeLoopback 表示只监听回环——本机可达。
	ScopeLoopback = "loopback"
	// ScopeSpecific 表示绑定到具体地址——按该地址的可达性决定。
	ScopeSpecific = "specific"
)

// ssEntry 是 `ss -H -tulpn` 解析出的一行。
type ssEntry struct {
	Proto   string
	Address string
	Port    int
	Process string
	PID     int
}

// parseSS 解析 `ss -H -tulpn` 的输出。
//
// 输出形状（iproute2，实测）：
//
//	udp UNCONN 0 0 172.21.0.1:46833 0.0.0.0:* users:(("rygel",pid=1976167,fd=119))
//	tcp LISTEN 0 4096 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=900,fd=3))
//
// 要点：
//   - `-H` 去表头，`-l` 只看监听，`-t`/`-u` 同时要 TCP/UDP，`-p` 拿进程，`-n` 不解析名字。
//   - 列数不固定（UDP 的 State 是 UNCONN），所以按"从右往左找 local:port"更稳：
//     倒数第二列是本地地址:端口，倒数第一列是对端地址:端口。
//   - **低权下 -p 只显示同 uid 的进程**，所以进程列可能为空——这不是 bug，
//     结果里的 attributable 字段负责把这个事实告诉前端。
//
// 截断口径：返回的 listeners 条数**不超过** maxListeners，第二个返回值表示
// 「还有被丢弃的有效行」。两个值必须一起看：只限容不标注就等于把截断伪装成
// 完整列表，运维会据此误判「这个端口没在监听」。
//
// 为什么由解析器负责判定而不是让调用方比长度：调用方拿到的一定是 ≤ 上限的切片，
// 它无法区分「上游正好 2000 条」和「上游 3000 条被切到 2000 条」——这正是
// 0.1.0 的缺陷所在（portListen 里 `len(listeners) > maxListeners` 永不成立）。
func parseSS(text string) (listeners []Listener, truncated bool) {
	listeners = make([]Listener, 0, 64)
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		proto := strings.ToLower(fields[0])
		if proto != "tcp" && proto != "udp" {
			continue
		}
		// 本地地址的位置取决于末尾有没有 users:(...) 列：
		//   tcp LISTEN 0 4096 0.0.0.0:22 0.0.0.0:* users:(("sshd",...))
		//   tcp LISTEN 0 4096 0.0.0.0:22 0.0.0.0:*          ← 低权下无进程列
		// 所以先定位 users 列，再回退两格；没有 users 列时才用"倒数第二列"。
		userIndex := -1
		for index, field := range fields {
			if strings.HasPrefix(field, "users:(") {
				userIndex = index
				break
			}
		}
		var local string
		if userIndex >= 3 {
			local = fields[userIndex-2]
		} else if userIndex == -1 {
			local = fields[len(fields)-2]
		} else {
			// users 列出现但位置不足以放下 local（畸形行）：跳过而不是猜。
			continue
		}
		address, portText, ok := splitHostPortLoose(local)
		if !ok {
			continue
		}
		port, err := strconv.Atoi(portText)
		if err != nil || port < 0 || port > 65535 {
			continue
		}
		process, pid := parseSSProcess(line)
		listener := Listener{
			Port:    port,
			Proto:   proto,
			Address: address,
			Scope:   classifyListenerScope(address),
			Process: process,
			PID:     pid,
		}
		listener.Exposed = listener.Scope == ScopeAny
		if len(listeners) >= maxListeners {
			// 已经攒满上限：本条有效行放不下，说明上游确实超限——
			// 立刻标注截断并停止解析（不继续扫完整个 ss 输出，超大表不值得）。
			return listeners, true
		}
		listeners = append(listeners, listener)
	}
	return listeners, false
}

// splitHostPortLoose 切分 ss 的 "地址:端口"。
//
// 为什么不用 net.SplitHostPort：ss -n 输出 IPv6 时是 `[::]:22` 或 `*:22`，
// 也有裸 `:::22` 的历史写法；net.SplitHostPort 对 `*:22` 会直接报错。
func splitHostPortLoose(value string) (address, port string, ok bool) {
	if value == "" {
		return "", "", false
	}
	// 带方括号：[::]:22 / [::1]:53
	if strings.HasPrefix(value, "[") {
		closing := strings.LastIndex(value, "]")
		if closing < 0 {
			return "", "", false
		}
		address = value[1:closing]
		rest := value[closing+1:]
		if !strings.HasPrefix(rest, ":") {
			return "", "", false
		}
		return address, rest[1:], true
	}
	index := strings.LastIndex(value, ":")
	if index < 0 {
		return "", "", false
	}
	return value[:index], value[index+1:], true
}

// classifyListenerScope 判定监听地址的暴露面。
func classifyListenerScope(address string) string {
	switch address {
	case "0.0.0.0", "::", "*", "":
		// 空地址来自 `*:22` 这种写法，语义等同全部地址。
		return ScopeAny
	}
	// 去掉 IPv6 作用域后缀再判断。
	base, _, _ := strings.Cut(address, "%")
	ip := net.ParseIP(base)
	if ip == nil {
		// 不是 IP（例如通配 `*`）按对外暴露处理：宁可多提示一次，
		// 也不要把"可能对公网开着"的端口藏起来。
		return ScopeAny
	}
	if ip.IsLoopback() {
		return ScopeLoopback
	}
	return ScopeSpecific
}

// parseSSProcess 从 `users:(("sshd",pid=900,fd=3),("x",pid=901,fd=4))` 提取首个进程名与 pid。
func parseSSProcess(line string) (string, int) {
	marker := strings.Index(line, "users:(")
	if marker < 0 {
		return "", 0
	}
	rest := line[marker:]
	// 进程名：第一对双引号之间。
	firstQuote := strings.Index(rest, `"`)
	if firstQuote < 0 {
		return "", 0
	}
	secondQuote := strings.Index(rest[firstQuote+1:], `"`)
	if secondQuote < 0 {
		return "", 0
	}
	name := rest[firstQuote+1 : firstQuote+1+secondQuote]
	pid := 0
	if pidIndex := strings.Index(rest, "pid="); pidIndex >= 0 {
		digits := rest[pidIndex+len("pid="):]
		end := 0
		for end < len(digits) && digits[end] >= '0' && digits[end] <= '9' {
			end++
		}
		if end > 0 {
			if parsed, err := strconv.Atoi(digits[:end]); err == nil {
				pid = parsed
			}
		}
	}
	return name, pid
}

// sortListeners 排序：对公网暴露的端口优先，然后按端口升序、协议升序。
//
// 面板的第一诉求是"哪些口子对公网开着"，所以暴露面是第一排序键。
func sortListeners(listeners []Listener) {
	sort.SliceStable(listeners, func(i, j int) bool {
		left, right := listeners[i], listeners[j]
		if left.Exposed != right.Exposed {
			return left.Exposed
		}
		if left.Port != right.Port {
			return left.Port < right.Port
		}
		return left.Proto < right.Proto
	})
}

// resolveListenerIface 给监听地址标注归属网卡（能判定的情况下）。
//
// 只在绑定到具体地址时有效：0.0.0.0 / :: 属于所有网卡，回环属于 lo。
func resolveListenerIface(address string, ifaces []Iface) string {
	switch classifyListenerScope(address) {
	case ScopeAny:
		return ""
	case ScopeLoopback:
		return "lo"
	}
	base, _, _ := strings.Cut(address, "%")
	ip := net.ParseIP(base)
	if ip == nil {
		return ""
	}
	for _, iface := range ifaces {
		for _, addr := range iface.Addrs {
			if candidate := net.ParseIP(addr.Address); candidate != nil && candidate.Equal(ip) {
				return iface.Name
			}
		}
	}
	return ""
}
