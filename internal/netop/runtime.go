package netop

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// 宿主路径常量（只读探测面；写面见 WriteSeam）。
const (
	// SysClassNet 是网卡 sysfs 根（流量计数、operstate 兜底）。
	SysClassNet = "/sys/class/net/"
	// ResolvConf 是系统 DNS 配置文件。
	ResolvConf = "/etc/resolv.conf"
	// ResolvConfStub 是 systemd-resolved 的 stub 解析器地址。
	ResolvConfStub = "127.0.0.53"
	// ResolvedStubPath 是 resolved 的 stub resolv.conf 真身。
	ResolvedStubPath = "/run/systemd/resolve/stub-resolv.conf"
	// ResolvedUpstreamPath 是 resolved 的 upstream resolv.conf 真身。
	ResolvedUpstreamPath = "/run/systemd/resolve/resolv.conf"
	// NetplanDir 是 netplan 配置目录。
	NetplanDir = "/etc/netplan"
	// ProcNetRoute 是 IPv4 路由表（ip 不可用时的兜底）。
	ProcNetRoute = "/proc/net/route"
	// ProcNetIfInet6 是 IPv6 地址表（兜底）。
	ProcNetIfInet6 = "/proc/net/if_inet6"
)

// Options 是 Runtime 的构造参数；Runner / Resolve / ReadFile 留空时使用真实实现。
type Options struct {
	// Capabilities 是插件在 info.json 声明的能力。
	Capabilities []string
	// Runner 覆盖外部命令执行面（测试注入 fixture / 故障）。
	Runner Runner
	// Resolve 覆盖二进制探测（测试注入固定集合）。
	Resolve func(name string) (path string, ok bool)
	// ReadFile 覆盖文件读取（测试注入 /etc/resolv.conf 等夹具）。
	ReadFile func(path string) ([]byte, error)
	// Stat 覆盖文件 stat（测试注入符号链接 / 存在性）。
	Stat func(path string) (os.FileInfo, error)
	// Readlink 覆盖符号链接解析（测试注入 stub 模式）。
	Readlink func(path string) (string, error)
	// StateDir 是插件状态目录（KORE_STATE_DIR）：变更计划与账本都写这里。
	StateDir string
	// Version 是插件版本。
	Version string
	// LocalAddrs 覆盖本机地址探测（测试注入固定集合，避免依赖宿主网卡）。
	LocalAddrs func() []net.IP
	// Now 覆盖时间源（测试固定账本时间戳）。
	Now func() time.Time
	// IfaceStats 覆盖 sysfs 流量读取（测试注入）。
	IfaceStats func(name string) (*IfaceTraffic, error)
	// RootAction 覆盖内核 root-action 通道（生产由 main 注入；测试注入记录型假实现）。
	RootAction RootActionFunc
	// Root 覆盖「当前是否 root」判定（测试注入；nil 时用 os.Geteuid）。
	Root func() bool
}

// Runtime 是 network 方法的执行面。
type Runtime struct {
	runner       Runner
	resolve      func(name string) (path string, ok bool)
	readFile     func(path string) ([]byte, error)
	stat         func(path string) (os.FileInfo, error)
	readlink     func(path string) (string, error)
	stateDir     string
	version      string
	localAddrs   func() []net.IP
	now          func() time.Time
	ifaceStats   func(name string) (*IfaceTraffic, error)
	capabilities []string
	rootAction   RootActionFunc
	root         func() bool
	// journal 是宿主变更账本（<StateDir>/network-changes.jsonl，0600 原子追加）。
	journal *changeJournal
	// planMu 串行化写计划的落盘（同一时刻只让一个写计划进账本，
	// 避免并发请求在 append-only 文件里交错出半行）。
	planMu sync.Mutex
}

// New 构造执行面。所有可注入面都在这里兜底到真实实现，
// 保证生产路径没有"忘了注入就静默降级"的分支。
func New(opts Options) *Runtime {
	runner := opts.Runner
	if runner == nil {
		runner = execRunner{}
	}
	resolve := opts.Resolve
	if resolve == nil {
		resolve = resolveBinary
	}
	readFile := opts.ReadFile
	if readFile == nil {
		readFile = os.ReadFile
	}
	stat := opts.Stat
	if stat == nil {
		stat = os.Stat
	}
	readlink := opts.Readlink
	if readlink == nil {
		readlink = os.Readlink
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	ifaceStats := opts.IfaceStats
	if ifaceStats == nil {
		ifaceStats = readIfaceStats
	}
	return &Runtime{
		runner:       runner,
		resolve:      resolve,
		readFile:     readFile,
		stat:         stat,
		readlink:     readlink,
		stateDir:     opts.StateDir,
		version:      opts.Version,
		localAddrs:   opts.LocalAddrs,
		now:          now,
		ifaceStats:   ifaceStats,
		capabilities: append([]string(nil), opts.Capabilities...),
		rootAction:   opts.RootAction,
		root:         opts.Root,
		journal:      newChangeJournal(opts.StateDir),
	}
}

// CanAdmin 报告插件是否被授予 system:admin。
//
// 内核在调用前已按 info.json 校验授权，这里是插件侧的纵深防御（与 firewall 同口径）：
// 少一层就是"内核配错就全通"。
func (r *Runtime) CanAdmin() bool {
	for _, capability := range r.capabilities {
		if capability == CapabilityAdmin {
			return true
		}
	}
	return false
}

// StateDir 返回插件状态目录（只读）。
func (r *Runtime) StateDir() string { return r.stateDir }

// Version 返回插件版本（只读）。
func (r *Runtime) Version() string { return r.version }

// journalPath 返回账本路径。
func (r *Runtime) journalPath() string {
	if r.stateDir == "" {
		return ""
	}
	return filepath.Join(r.stateDir, JournalFileName)
}

// run 执行命令并把失败归一为可分类错误。
func (r *Runtime) run(argv []string) ([]byte, *OpError) {
	stdout, stderr, err := r.runner.Run(argv)
	if err != nil {
		var fe *FaultError
		if errors.As(err, &fe) {
			return nil, mapFault(fe)
		}
		var oe *OpError
		if errors.As(err, &oe) {
			return nil, oe
		}
		return nil, commandError(argv, stderr, err)
	}
	return stdout, nil
}

// mapFault 把注入的四类故障映射为协议错误类别。
//
// 四类各有对应，不能笼统归 E_INTERNAL：kill -9 与超时是可重试的上游问题，
// 磁盘满是环境问题，cgroup 超限是资源限额——运维看到错误码就该知道怎么办。
func mapFault(fe *FaultError) *OpError {
	switch fe.Kind {
	case FaultKill:
		return opErr(ErrKindUpstream, "命令进程被信号 9 终止: %s", fe.Message)
	case FaultTimeout:
		return opErr(ErrKindUpstream, "命令超时: %s", fe.Message)
	case FaultDisk:
		return opErr(ErrKindInternal, "磁盘满: %s", fe.Message)
	case FaultCgroup:
		return opErrDetail(ErrKindUnsupported, map[string]string{
			"hint": "插件进程触发 cgroup 资源上限（memory.max / pids.max）：请在 info.json 的 resources 里放宽或降低并发调用",
		}, "cgroup 限额触发: %s", fe.Message)
	default:
		return opErr(ErrKindInternal, "执行面故障: %s", fe.Message)
	}
}

// commandError 把命令失败分类为权限 / 未找到 / 上游错误，保留原始 stderr 便于定位。
func commandError(argv []string, stderr []byte, err error) *OpError {
	detail := strings.TrimSpace(string(stderr))
	if detail == "" {
		detail = err.Error()
	}
	command := strings.Join(argv, " ")
	if isPermissionDetail(detail) {
		return opErrDetail(ErrKindPermission, map[string]string{
			"hint": "读取网卡/路由/监听端口通常不需要 root；报权限错误说明宿主收紧了 /proc 或 netlink 访问，" +
				"或该命令被 setcap/包装过。请确认 kore-network 用户可用 `ip -j addr` 与 `ss -tulpn`",
		}, "执行 `%s` 失败: %s", command, detail)
	}
	if isNotFoundDetail(detail) {
		return opErrDetail(ErrKindUnsupported, map[string]string{
			"hint": "命令不存在：请安装 iproute2（Debian/Ubuntu: apt install iproute2；RHEL: dnf install iproute）",
		}, "执行 `%s` 失败: %s", command, detail)
	}
	return opErr(ErrKindUpstream, "执行 `%s` 失败: %s", command, detail)
}

// isPermissionDetail 识别权限类失败。
//
// 命令统一以 LC_ALL=C 执行，故关键词稳定为英文；同时保留中文兜底，
// 避免宿主 locale 变更（或二进制被本地化包装）时误分类。
func isPermissionDetail(detail string) bool {
	lower := strings.ToLower(detail)
	for _, needle := range []string{
		"permission denied", "operation not permitted", "not permitted", "access denied",
		"must be root", "need to be root", "only root", "operation requires",
		"权限不够", "权限不足", "不允许的操作",
	} {
		if strings.Contains(lower, needle) || strings.Contains(detail, needle) {
			return true
		}
	}
	return false
}

// isNotFoundDetail 识别"命令不存在"。
func isNotFoundDetail(detail string) bool {
	lower := strings.ToLower(detail)
	return strings.Contains(lower, "executable file not found") ||
		strings.Contains(lower, "no such file or directory") ||
		strings.Contains(lower, "not found in $path")
}

// readIfaceStats 从 sysfs 读取网卡流量计数（不需要 root）。
func readIfaceStats(name string) (*IfaceTraffic, error) {
	read := func(field string) (int64, error) {
		data, err := os.ReadFile(filepath.Join(SysClassNet, name, "statistics", field))
		if err != nil {
			return 0, err
		}
		return parseInt64Trim(string(data))
	}
	traffic := &IfaceTraffic{}
	var err error
	if traffic.RxBytes, err = read("rx_bytes"); err != nil {
		return nil, err
	}
	if traffic.TxBytes, err = read("tx_bytes"); err != nil {
		return nil, err
	}
	if traffic.RxPackets, err = read("rx_packets"); err != nil {
		return nil, err
	}
	if traffic.TxPackets, err = read("tx_packets"); err != nil {
		return nil, err
	}
	if traffic.RxErrors, err = read("rx_errors"); err != nil {
		return nil, err
	}
	if traffic.TxErrors, err = read("tx_errors"); err != nil {
		return nil, err
	}
	return traffic, nil
}
