package netop

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

// commandTimeout 是单次外部命令的上限。
//
// 为什么不是统一的 10s：`ip -j addr` / `ss` 都是毫秒级本地命令，但连通性探测
// （带超时的 TCP 连接 / ICMP）需要更长的预算。这里给一个偏保守的统一值，
// 每个调用点再按需用 context 收紧。
const commandTimeout = 10 * time.Second

// Runner 执行一个固定 argv 命令并返回 stdout / stderr。
//
// 真实实现是 execRunner；测试注入 fixture / 故障 Runner，不接触宿主网络。
type Runner interface {
	Run(argv []string) (stdout, stderr []byte, err error)
}

// execRunner 是本机真实命令执行器：固定 argv、无 shell、C locale、带超时。
type execRunner struct{}

// Run 执行 argv[0] 与固定参数；环境强制 LC_ALL=C，保证解析不受宿主语言影响。
func (execRunner) Run(argv []string) ([]byte, []byte, error) {
	if len(argv) == 0 {
		return nil, nil, errors.New("argv 为空")
	}
	ctx, cancel := context.WithTimeout(context.Background(), commandTimeout)
	defer cancel()
	command := exec.CommandContext(ctx, argv[0], argv[1:]...)
	command.Env = commandEnv(os.Environ())
	var stdout, stderr bytes.Buffer
	command.Stdout = &stdout
	command.Stderr = &stderr
	err := command.Run()
	if ctx.Err() == context.DeadlineExceeded {
		err = fmt.Errorf("命令超时（%s）", commandTimeout)
	}
	return stdout.Bytes(), stderr.Bytes(), err
}

// commandEnv 覆盖 locale 为 C，避免 `ip` / `ss` 输出被本地化后解析失败。
func commandEnv(base []string) []string {
	env := make([]string, 0, len(base)+2)
	for _, item := range base {
		if strings.HasPrefix(item, "LC_ALL=") || strings.HasPrefix(item, "LANG=") {
			continue
		}
		env = append(env, item)
	}
	return append(env, "LC_ALL=C", "LANG=C")
}

// binaryCandidates 是已知安装路径；不依赖插件进程的 PATH（systemd 下常被裁剪）。
//
// 覆盖 Debian/Ubuntu（/usr/sbin 与 /sbin 分离）与合并 /usr 的发行版（/usr/bin）。
var binaryCandidates = map[string][]string{
	"ip":         {"/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip", "/bin/ip"},
	"ss":         {"/usr/sbin/ss", "/sbin/ss", "/usr/bin/ss", "/bin/ss"},
	"resolvectl": {"/usr/bin/resolvectl", "/bin/resolvectl"},
	"nmcli":      {"/usr/bin/nmcli", "/bin/nmcli"},
	"netplan":    {"/usr/sbin/netplan", "/sbin/netplan", "/usr/bin/netplan"},
	"networkctl": {"/usr/bin/networkctl", "/bin/networkctl"},
	"systemctl":  {"/usr/bin/systemctl", "/bin/systemctl"},
	"getent":     {"/usr/bin/getent", "/bin/getent"},
}

// resolveBinary 按固定候选路径探测二进制，最后回退 PATH 查找。
//
// 固定路径优先是刻意的：root 动作与审计里看到的程序必须是可预测的绝对路径，
// 不能让插件的 PATH 决定执行哪个同名二进制。
func resolveBinary(name string) (string, bool) {
	for _, path := range binaryCandidates[name] {
		if info, err := os.Stat(path); err == nil && !info.IsDir() {
			return path, true
		}
	}
	if path, err := exec.LookPath(name); err == nil {
		return path, true
	}
	return "", false
}

// probeBackend 按宿主实际情况探测网络配置后端，返回后端标识与可读说明。
//
// 探测顺序（不是优先级猜测，而是"谁真的在管这张网"）：
//  1. netplan 生成的文件存在（/etc/netplan/*.yaml）且 netplan 二进制在 → netplan
//  2. NetworkManager 活跃（nmcli 能列出连接）→ networkmanager
//  3. systemd-networkd 活跃（networkctl 能列出链路）→ systemd-networkd
//  4. 只有 iproute2 → iproute2（只能临时改，重启即失效）
//  5. 连 ip 都没有 → none
//
// 注意 netplan 在 Ubuntu 上常常"渲染给 NetworkManager"，两者同时存在；
// 这里把 netplan 排在前面是因为它才是**持久化真源**（nmcli 改的结果会被
// netplan apply 覆盖），面板必须按真源给建议。
func (r *Runtime) probeBackend() (backend, detail string) {
	if path, ok := r.resolve("netplan"); ok {
		if files := r.netplanFiles(); len(files) > 0 {
			return BackendNetplan, fmt.Sprintf("netplan %s；配置目录 %s 下有 %d 个 yaml（持久化以 netplan 为准）",
				path, NetplanDir, len(files))
		}
	}
	if path, ok := r.resolve("nmcli"); ok {
		if out, err := r.run([]string{path, "-t", "-f", "NAME", "connection", "show"}); err == nil {
			names := splitNonEmptyLines(string(out))
			if len(names) > 0 {
				return BackendNetworkManager, fmt.Sprintf("NetworkManager %s；已配置 %d 个连接", path, len(names))
			}
		}
	}
	if path, ok := r.resolve("networkctl"); ok {
		if out, err := r.run([]string{path, "list", "--no-pager", "--no-legend"}); err == nil {
			if len(splitNonEmptyLines(string(out))) > 0 {
				return BackendNetworkd, fmt.Sprintf("systemd-networkd %s；已托管链路", path)
			}
		}
	}
	if path, ok := r.resolve("ip"); ok {
		return BackendIfaceDirect, fmt.Sprintf("仅 iproute2 %s；可临时改动但重启不保留（无声明式网络管理器）", path)
	}
	return BackendNone, "未找到 ip / nmcli / netplan / networkctl：本机没有可探测的网络管理栈"
}

// splitNonEmptyLines 按行切分并丢弃空行与首尾空白。
func splitNonEmptyLines(text string) []string {
	lines := strings.Split(text, "\n")
	out := make([]string, 0, len(lines))
	for _, line := range lines {
		if trimmed := strings.TrimSpace(line); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}
