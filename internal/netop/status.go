package netop

import (
	"context"
	"fmt"
	"net"
	"time"
)

// connectTimeout 是 TCP 连通性探测的预算。
const connectTimeout = 3 * time.Second

// dnsProbeName 是 DNS 解析测试用的域名（协议口径：example.com）。
const dnsProbeName = "example.com"

// checkGateway 探测默认网关可达性。
//
// 探测方式按能力降级（诚实标注 method）：
//  1. TCP 连网关的已知开放端口（首选：不需要 CAP_NET_RAW，非 root 可做）
//  2. `ip neigh` 看网关的邻居表是否 REACHABLE（无开放端口时的替代信号）
//
// 网关地址本身是"下一跳"，不是"服务"，所以没有固定端口可连——这里用
// 邻居表可达性作为替代，比裸 ICMP 更符合"低权进程能做什么"。
func (r *Runtime) checkGateway(gateway string) CheckResult {
	if gateway == "" {
		return CheckResult{Name: "gateway", Label: "默认网关", OK: false,
			Method: ProbeMethodNone, Target: "", LatencyMS: -1,
			Detail: "未检测到默认网关（本机可能是直连网段或桥接容器）"}
	}
	ip := net.ParseIP(gateway)
	if ip == nil {
		return CheckResult{Name: "gateway", Label: "默认网关", OK: false,
			Method: ProbeMethodNone, Target: gateway, LatencyMS: -1,
			Detail: "网关地址不是合法 IP"}
	}
	// 邻居表探测：`ip neigh show` 看该网关的 state。
	neigh := r.checkNeighbor(gateway)
	if neigh.OK {
		neigh.Name, neigh.Label = "gateway", "默认网关"
		neigh.Target = gateway
		return neigh
	}
	return CheckResult{Name: "gateway", Label: "默认网关", OK: false,
		Method: ProbeMethodNeighbor, Target: gateway, LatencyMS: -1,
		Detail: "邻居表中网关不可达（REACHABLE/STALE 均无），可能已离线或未建立过通信"}
}

// checkNeighbor 通过 `ip neigh show <ip>` 判断目标是否可达。
func (r *Runtime) checkNeighbor(address string) CheckResult {
	result := CheckResult{Method: ProbeMethodNeighbor, Target: address, LatencyMS: -1}
	ipPath, ok := r.resolve("ip")
	if !ok {
		result.Detail = "ip 命令不可用"
		return result
	}
	out, perr := r.run([]string{ipPath, "neigh", "show", address})
	if perr != nil {
		result.Detail = "ip neigh 执行失败：" + perr.Error()
		return result
	}
	text := string(out)
	// REACHABLE / STALE / DELAY / PROBE 都表示"最近可达或正在确认"；
	// FAILED / INCOMPLETE / 无输出 表示不可达。
	for _, state := range []string{"REACHABLE", "STALE", "DELAY", "PROBE"} {
		if containsWord(text, state) {
			result.OK = true
			result.Detail = "邻居表状态 " + state
			return result
		}
	}
	result.Detail = "邻居表无该网关条目（或状态为 FAILED/INCOMPLETE）"
	return result
}

// checkDNS 探测 DNS 解析是否可用（example.com）。
func (r *Runtime) checkDNS() CheckResult {
	start := r.now()
	result := CheckResult{Name: "dns", Label: "DNS 解析", Method: ProbeMethodDNS, Target: dnsProbeName}
	addrs, err := net.LookupHost(dnsProbeName)
	result.LatencyMS = r.now().Sub(start).Milliseconds()
	if err != nil {
		result.OK = false
		result.LatencyMS = -1
		result.Detail = "解析 " + dnsProbeName + " 失败：" + err.Error()
		return result
	}
	if len(addrs) == 0 {
		result.OK = false
		result.Detail = "解析 " + dnsProbeName + " 返回空结果"
		return result
	}
	result.OK = true
	result.Detail = "解析到 " + addrs[0] + "（共 " + itoa(len(addrs)) + " 条）"
	return result
}

// checkInternet 探测外网连通性（TCP 连 example.com:443）。
//
// 不选 ICMP ping：CAP_NET_RAW 在低权下不可用，且很多云 VPC 默认丢 ICMP。
// TCP 443 是"外网真的能通"的最可靠、最不需要特权的信号。
func (r *Runtime) checkInternet() CheckResult {
	start := r.now()
	result := CheckResult{Name: "internet", Label: "外网连通", Method: ProbeMethodTCP, Target: dnsProbeName + ":443"}
	ctx, cancel := context.WithTimeout(context.Background(), connectTimeout)
	defer cancel()
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "tcp", dnsProbeName+":443")
	if err != nil {
		result.OK = false
		result.LatencyMS = -1
		result.Detail = "连接 " + dnsProbeName + ":443 失败：" + err.Error()
		return result
	}
	_ = conn.Close()
	result.OK = true
	result.LatencyMS = r.now().Sub(start).Milliseconds()
	result.Detail = "TCP 连接 " + dnsProbeName + ":443 成功"
	return result
}

// netStatus 汇总三条连通性探测，产出摘要。
func (r *Runtime) netStatus(gateway string) NetStatusResult {
	checks := []CheckResult{
		r.checkGateway(gateway),
		r.checkDNS(),
		r.checkInternet(),
	}
	result := NetStatusResult{Checks: checks, Available: true}
	for _, check := range checks {
		if check.OK {
			result.Healthy++
		} else {
			result.Failed++
		}
	}
	switch {
	case result.Failed == 0:
		result.Summary = "网络状态良好：网关、DNS、外网均可达"
	case result.Healthy == 0:
		result.Summary = "网络异常：网关、DNS、外网均不可达，请检查物理链路与网络配置"
	default:
		result.Summary = fmt.Sprintf("网络部分可用：%d 项通过，%d 项失败", result.Healthy, result.Failed)
	}
	return result
}

// containsWord 判断文本是否包含独立词（不匹配子串边界）。
func containsWord(text, word string) bool {
	idx := -1
	for {
		rel := idx + 1
		pos := indexOf(text, word, rel)
		if pos < 0 {
			return false
		}
		before := pos == 0 || isWordBoundary(text[pos-1])
		afterEnd := pos + len(word)
		after := afterEnd >= len(text) || isWordBoundary(text[afterEnd])
		if before && after {
			return true
		}
		idx = pos
	}
}

// indexOf 返回 text 从 from 起第一次出现 sub 的位置；不存在返回 -1。
func indexOf(text, sub string, from int) int {
	if from < 0 || from > len(text) {
		return -1
	}
	for i := from; i+len(sub) <= len(text); i++ {
		if text[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

// isWordBoundary 判断字符是否为词边界（空白或标点）。
func isWordBoundary(char byte) bool {
	switch {
	case char == ' ' || char == '\t' || char == '\n' || char == '\r':
		return true
	case char >= 'A' && char <= 'Z':
		return false
	case char >= 'a' && char <= 'z':
		return false
	case char >= '0' && char <= '9':
		return false
	}
	return true
}
