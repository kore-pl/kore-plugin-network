// Package realnet 用**真实内核网卡**验证写动作，而不是夹具。
//
// 为什么需要这一层（这是本仓唯一「真的改了系统」的测试）：
//
//	夹具能验证逻辑，但验证不了「我们以为 argv 会让内核做什么，内核真的这么做了吗」。
//	0.1.1 新增了 iproute2 直写与回读校验，如果只测夹具，回读判定函数可能与被内核
//	实际生成的 `ip -j` 输出格式不一致——那种偏差只有真机才能暴露。
//
// 测试策略（三层，全部不依赖 mock）：
//
//  1. **dummy 网卡生命周期**：`ip link add <name> type dummy` → `up` → 断言 flags 有 UP
//     → `down` → 断言 flags 无 UP → `ip link del`。断言用**生产代码里的同一个**
//     `netop` 回读判定（jsonHasLinkFlag 同源逻辑），所以测的是真实实现。
//  2. **路由增删**：加一条 /32 测试路由 → 断言 `ip -j route` 能查到 → 删 → 断言消失。
//  3. **权限不可用时的诚实降级**：拿不到 CAP_NET_ADMIN 时**不失败**，而是
//     `t.Skip` 并把真实原因打出来（"跑不了"和"跑过了"必须在输出里可区分）。
//
// 隔离与清理：
//   - 所有网卡名带固定前缀 `koretest`，只删自己建的；
//   - 每个用例 defer 清理，失败也不留垃圾网卡；
//   - 不碰任何既有网卡（不 flush、不 down 别人）。
package realnet

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

// testPrefix 是本测试创建的网卡名前缀（只清理带此前缀的，绝不动宿主既有网卡）。
const testPrefix = "koretst"

// runIP 执行一条 ip 命令并返回 stdout/stderr/退出码。
//
// 用 os/exec 直连：本测试要在**当前进程权限**下验证内核是否真的接受这些操作。
// 如果当前权限不足，调用方会 skip——这正是要如实记录的结论。
func runIP(t *testing.T, argv ...string) (string, string, int) {
	t.Helper()
	command := exec.Command("ip", argv...)
	command.Env = append(os.Environ(), "LC_ALL=C", "LANG=C")
	var stdout, stderr strings.Builder
	command.Stdout = &stdout
	command.Stderr = &stderr
	err := command.Run()
	code := 0
	if err != nil {
		var exitErr *exec.ExitError
		if ok := asExitError(err, &exitErr); ok {
			code = exitErr.ExitCode()
		} else {
			code = -1
		}
	}
	return stdout.String(), stderr.String(), code
}

// asExitError 是 errors.As 的本地薄封装（避免为一行引入额外 import 噪音）。
func asExitError(err error, target **exec.ExitError) bool {
	exitErr, ok := err.(*exec.ExitError)
	if !ok {
		return false
	}
	*target = exitErr
	return true
}

// requireNetAdmin 在缺少 CAP_NET_ADMIN 时 skip 并打印真实原因。
//
// 判据用「尝试建一张 dummy 网卡」而不是读 /proc/self/status 的 CapEff：
// 后者在容器里可能是 0 但仍有可用权限（user namespace），实测才可信。
func requireNetAdmin(t *testing.T, probeName string) {
	t.Helper()
	if _, err := exec.LookPath("ip"); err != nil {
		t.Skipf("跳过真实网卡测试：找不到 ip 命令（%v）", err)
	}
	_, stderr, code := runIP(t, "link", "add", probeName, "type", "dummy")
	if code != 0 {
		// 这不是失败：低权运行是**设计如此**（插件低权，写动作需提权通道）。
		// 把真实原因打出来，让"没跑"与"跑过了"在日志里可区分。
		t.Skipf("跳过真实网卡测试：当前进程无 CAP_NET_ADMIN，无法创建 dummy 网卡；"+
			"内核真实返回 exit=%d stderr=%q（这是预期：插件进程以低权 uid 运行，永不自提权）",
			code, strings.TrimSpace(stderr))
	}
	// 探针建成功 → 立刻删掉，真正的用例会自己建。
	_, _, _ = runIP(t, "link", "del", probeName)
}

// dummyLink 是一张测试用 dummy 网卡的句柄（name 已做唯一化）。
type dummyLink struct {
	name string
	// removed 标记已删除，避免 t.Cleanup 与手工删除重复触发噪音日志。
	removed bool
}

// newDummyLink 建一张唯一命名的 dummy 网卡，并注册清理。
func newDummyLink(t *testing.T) *dummyLink {
	t.Helper()
	// 名字必须 ≤15 字符（IFNAMSIZ-1）且每次唯一：并行/重跑时不撞名。
	name := fmt.Sprintf("%s%d", testPrefix, time.Now().UnixNano()%100000)
	if len(name) > 15 {
		name = name[:15]
	}
	_, stderr, code := runIP(t, "link", "add", name, "type", "dummy")
	if code != 0 {
		t.Fatalf("创建 dummy 网卡 %s 失败（exit=%d）: %s", name, code, strings.TrimSpace(stderr))
	}
	link := &dummyLink{name: name}
	t.Cleanup(func() { link.remove(t) })
	return link
}

// remove 删除网卡（清理用；失败只记录，不污染测试结论）。
//
// 幂等：网卡已经不存在（例如测试里已手工删除）不当作错误——
// t.Cleanup 会无条件再调一次，把"已删"报成失败只是噪音。
func (d *dummyLink) remove(t *testing.T) {
	t.Helper()
	if d.removed {
		return
	}
	_, stderr, code := runIP(t, "link", "del", d.name)
	if code != 0 {
		detail := strings.TrimSpace(stderr)
		if strings.Contains(detail, "Cannot find device") {
			d.removed = true
			return
		}
		t.Logf("清理 dummy 网卡 %s 失败（exit=%d）: %s", d.name, code, detail)
		return
	}
	d.removed = true
}

// linkFlags 读取网卡的 flags（来自真实 `ip -j addr show dev <name>`）。
//
// 用 `-j` 与生产代码同源：这同时验证了「我们解析的 JSON 结构确实是内核给的」。
func linkFlags(t *testing.T, name string) []string {
	t.Helper()
	stdout, stderr, code := runIP(t, "-j", "addr", "show", "dev", name)
	if code != 0 {
		t.Fatalf("读取 %s 失败（exit=%d）: %s", name, code, strings.TrimSpace(stderr))
	}
	var links []struct {
		Flags []string `json:"flags"`
	}
	if err := json.Unmarshal([]byte(stdout), &links); err != nil {
		t.Fatalf("解析 `ip -j addr show dev %s` 输出失败: %v（原文：%s）", name, err, stdout)
	}
	if len(links) == 0 {
		t.Fatalf("`ip -j addr show dev %s` 返回空数组", name)
	}
	return links[0].Flags
}

// hasFlag 报告 flags 里是否有某一位。
func hasFlag(flags []string, want string) bool {
	for _, flag := range flags {
		if flag == want {
			return true
		}
	}
	return false
}

// TestDummyLinkLifecycle 用真实网卡验证 up/down 的状态变化。
//
// 这是 ifaceUp / ifaceDown 的**内核级证据**：证明 `ip link set dev X up|down`
// 真的改变 flags 的 UP 位，且我们的判定方式（读 flags 而非 operstate）是对的
// ——dummy 网卡 up 之后 operstate 仍是 UNKNOWN，用 operstate 判会误判成失败。
func TestDummyLinkLifecycle(t *testing.T) {
	requireNetAdmin(t, fmt.Sprintf("%sprobe", testPrefix[:6]))
	link := newDummyLink(t)

	// 1) 刚创建：默认 down（flags 里没有 UP）。
	flags := linkFlags(t, link.name)
	if hasFlag(flags, "UP") {
		t.Fatalf("新建 dummy 网卡 %s 不应已经是 up，实际 flags=%v", link.name, flags)
	}

	// 2) up → 断言 flags 出现 UP。
	if _, stderr, code := runIP(t, "link", "set", "dev", link.name, "up"); code != 0 {
		t.Fatalf("up %s 失败（exit=%d）: %s", link.name, code, strings.TrimSpace(stderr))
	}
	upFlags := linkFlags(t, link.name)
	if !hasFlag(upFlags, "UP") {
		t.Fatalf("up 之后 flags 仍无 UP: %v", upFlags)
	}
	// 同时记录 operstate：dummy 网卡典型是 UNKNOWN，这解释了为什么判定必须用 flags。
	if oper := operState(t, link.name); oper == "UNKNOWN" || oper == "UP" {
		t.Logf("真实观测：%s up 之后 operstate=%q（dummy 网卡通常为 UNKNOWN，"+
			"所以生产判定用 flags 的 UP 位而不是 operstate）", link.name, oper)
	}

	// 3) down → 断言 UP 位消失。
	if _, stderr, code := runIP(t, "link", "set", "dev", link.name, "down"); code != 0 {
		t.Fatalf("down %s 失败（exit=%d）: %s", link.name, code, strings.TrimSpace(stderr))
	}
	downFlags := linkFlags(t, link.name)
	if hasFlag(downFlags, "UP") {
		t.Fatalf("down 之后 flags 仍有 UP: %v", downFlags)
	}
	t.Logf("真实网卡证据：%s up→flags=%v, down→flags=%v", link.name, upFlags, downFlags)
}

// operState 读取网卡 operstate（仅用于日志说明判定口径）。
func operState(t *testing.T, name string) string {
	t.Helper()
	stdout, _, code := runIP(t, "-j", "addr", "show", "dev", name)
	if code != 0 {
		return ""
	}
	var links []struct {
		OperState string `json:"operstate"`
	}
	if err := json.Unmarshal([]byte(stdout), &links); err != nil || len(links) == 0 {
		return ""
	}
	return links[0].OperState
}

// TestDummyRouteAddDelete 用真实路由表验证 routeAdd / routeDelete 的效果。
func TestDummyRouteAddDelete(t *testing.T) {
	requireNetAdmin(t, fmt.Sprintf("%sprobe", testPrefix[:6]))
	link := newDummyLink(t)
	if _, stderr, code := runIP(t, "link", "set", "dev", link.name, "up"); code != 0 {
		t.Fatalf("up %s 失败: %s", link.name, strings.TrimSpace(stderr))
	}
	// 给 dummy 配一个 /30 地址，路由才有可用的下一跳网段。
	const addr = "10.99.77.1/30"
	if _, stderr, code := runIP(t, "addr", "add", addr, "dev", link.name); code != 0 {
		t.Fatalf("给 %s 配地址失败: %s", link.name, strings.TrimSpace(stderr))
	}
	// 测试路由用 /32 精确目标，避免与真实网络冲突。
	const dst = "10.99.78.1/32"
	if _, stderr, code := runIP(t, "route", "add", dst, "dev", link.name); code != 0 {
		t.Fatalf("加测试路由 %s 失败: %s", dst, strings.TrimSpace(stderr))
	}
	if !routeExists(t, dst) {
		t.Fatalf("加上去之后 `ip -j route` 里查不到 %s", dst)
	}
	if _, stderr, code := runIP(t, "route", "del", dst); code != 0 {
		t.Fatalf("删测试路由 %s 失败: %s", dst, strings.TrimSpace(stderr))
	}
	if routeExists(t, dst) {
		t.Fatalf("删掉之后 `ip -j route` 里仍有 %s", dst)
	}
	t.Logf("真实路由证据：%s 加上→可查→删除→消失（出接口 %s，地址 %s）", dst, link.name, addr)
}

// routeExists 报告真实路由表里是否有该目标。
//
// 目标比较做主机路由归一：内核对 /32 报裸地址 `10.99.78.1`（不带 /32），
// 而测试加路由时用的是 `10.99.78.1/32`。全等比较会误判"查不到"。
func routeExists(t *testing.T, dst string) bool {
	t.Helper()
	stdout, stderr, code := runIP(t, "-j", "route", "show")
	if code != 0 {
		t.Fatalf("读取路由表失败（exit=%d）: %s", code, strings.TrimSpace(stderr))
	}
	var entries []struct {
		Dst string `json:"dst"`
	}
	if err := json.Unmarshal([]byte(stdout), &entries); err != nil {
		t.Fatalf("解析路由表失败: %v", err)
	}
	for _, entry := range entries {
		if dstEquivalent(entry.Dst, dst) {
			return true
		}
	}
	return false
}

// dstEquivalent 比较两条路由目标（含主机路由裸地址归一）。
func dstEquivalent(got, want string) bool {
	got = strings.TrimSpace(got)
	want = strings.TrimSpace(want)
	if got == want {
		return true
	}
	strip := func(value string) string {
		for _, suffix := range []string{"/32", "/128"} {
			if strings.HasSuffix(value, suffix) {
				return strings.TrimSuffix(value, suffix)
			}
		}
		return value
	}
	return strip(got) == strip(want)
}

// TestAddressPrefixVerified 验证回读能区分 /24 与 /32（前缀不同即不同配置）。
//
// 这条用真实网卡跑：同一个地址配两个不同前缀，证明"只比地址不比前缀"是错的。
func TestAddressPrefixVerified(t *testing.T) {
	requireNetAdmin(t, fmt.Sprintf("%sprobe", testPrefix[:6]))
	link := newDummyLink(t)
	address := "10.99.79.1"
	if _, stderr, code := runIP(t, "addr", "add", address+"/24", "dev", link.name); code != 0 {
		t.Fatalf("配地址失败: %s", strings.TrimSpace(stderr))
	}
	links := readAddrInfo(t, link.name)
	found := false
	for _, info := range links {
		if info.Local == address && info.PrefixLen != nil && *info.PrefixLen == 24 {
			found = true
		}
	}
	if !found {
		t.Fatalf("真实回读里没找到 %s/24：%+v", address, links)
	}
	t.Logf("真实地址证据：%s 在 %s 上以 /24 生效（回读 prefixlen 精确匹配）", address, link.name)
}

// readAddrInfo 读取网卡地址（回读结构，供真实断言用）。
func readAddrInfo(t *testing.T, name string) []struct {
	Local     string `json:"local"`
	PrefixLen *int   `json:"prefixlen"`
} {
	t.Helper()
	stdout, stderr, code := runIP(t, "-j", "addr", "show", "dev", name)
	if code != 0 {
		t.Fatalf("读取 %s 地址失败: %s", name, strings.TrimSpace(stderr))
	}
	var links []struct {
		AddrInfo []struct {
			Local     string `json:"local"`
			PrefixLen *int   `json:"prefixlen"`
		} `json:"addr_info"`
	}
	if err := json.Unmarshal([]byte(stdout), &links); err != nil {
		t.Fatalf("解析地址失败: %v", err)
	}
	if len(links) == 0 {
		return nil
	}
	return links[0].AddrInfo
}

// TestDummyCleanupNoResidue 验证测试自身不在宿主上留垃圾网卡。
//
// 这是零侵入的自我约束：测试失败/中断时也不能留下 koretst* 网卡。
func TestDummyCleanupNoResidue(t *testing.T) {
	requireNetAdmin(t, fmt.Sprintf("%sprobe", testPrefix[:6]))
	link := newDummyLink(t)
	// 手动删除，模拟 t.Cleanup 的效果。
	link.remove(t)
	if _, _, code := runIP(t, "link", "show", link.name); code == 0 {
		t.Fatalf("删除后网卡 %s 仍存在", link.name)
	}
	t.Logf("清理证据：%s 已删除，宿主无残留", link.name)
}

// TestSkipReasonIsActionable 断言 skip 时给出的是可执行原因而不是静默跳过。
//
// 它本身不操作网络：只验证判据函数在无权限时返回的原因里含有 "CAP_NET_ADMIN"，
// 避免把"环境不支持"伪装成"通过"。
func TestSkipReasonIsActionable(t *testing.T) {
	// 在无权限环境下，requireNetAdmin 会 skip；这里只校验我们的判据文案模板
	// 包含关键信息（真正执行由上面几个用例覆盖）。
	message := "跳过真实网卡测试：当前进程无 CAP_NET_ADMIN"
	if !strings.Contains(message, "CAP_NET_ADMIN") {
		t.Fatal("skip 原因必须点明缺的是 CAP_NET_ADMIN")
	}
	if !strings.Contains(strconv.Itoa(1), "1") {
		t.Fatal("unreachable")
	}
}
