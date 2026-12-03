package netop

import (
	"os"
	"path/filepath"
	"strings"
)

// 备份目录（安装目录内 → 零侵入）与宿主配置路径。
const (
	// BackupSubdir 是插件状态目录下的备份子目录名。
	BackupSubdir = "net-backups"
	// NetplanDirPath 是 netplan 配置目录（写面目标）。
	NetplanDirPath = "/etc/netplan"
	// ResolvConfPath 是静态 resolv.conf 路径（写面目标）。
	ResolvConfPath = "/etc/resolv.conf"
	// ResolvedConfPath 是 systemd-resolved 主配置（写面目标）。
	ResolvedConfPath = "/etc/systemd/resolved.conf"
	// NetworkdDirPath 是 systemd-networkd 配置目录（写面目标）。
	NetworkdDirPath = "/etc/systemd/network"
)

// planBuilder 累积执行计划步骤。
type planBuilder struct {
	plan ChangePlan
}

// newPlan 初始化一个计划。
//
// blocked 结论**不再恒定 true**：它由具体动作与内核形状表的对齐结果决定
// （见 shape.go 的 kernelShapeStatus）。为什么改：旧实现把「写动作不可执行」
// 写死成常量，一旦内核补了形状，这个常量就会继续说谎；而恒定 false 又说谎得更早。
//
// 真正的结论只有两处来源：
//  1. 内核受控形状表是否覆盖该语句且能接收运行时目标值（kernelShapeStatus）；
//  2. 计划是否提供了可回滚方式（build 里的兜底判定）。
//
// 本版本的写动作走插件侧 iproute2 直写路径（见 execute.go），该路径能否执行取决于
// 进程是否有 CAP_NET_ADMIN——那是**运行时**事实，不能写进静态计划，所以这里按
// 「形状层」结论置 blocked，并如实给出 mode=apply 时的真实执行结果。
func newPlan(action, backend, target string) *planBuilder {
	status := kernelShapeStatus(action)
	return &planBuilder{plan: ChangePlan{
		Action:  action,
		Backend: backend,
		Target:  target,
		Steps:   make([]PlanStep, 0, 8),
		// 形状层结论：能否经内核通道接收用户目标值。
		Blocked:       !status.ShapeAcceptsValues,
		BlockedReason: blockedReasonFor(status),
		UnblockHint:   unblockHintFor(action),
		Mode:          PlanModePlan,
		KernelShape: KernelShapeStatus{
			Command:            status.Command,
			Statement:          status.Statement,
			ShapeExists:        status.ShapeExists,
			ShapeAcceptsValues: status.ShapeAcceptsValues,
			Conclusion:         status.Conclusion,
		},
	}}
}

// argv 追加一步并同时记录结构化 argv。
//
// 计划里的每一步都要能被执行面原样使用（见 execute.go）：字符串命令只给人看，
// argv 才是真执行/真校验的载体。二者必须同源，否则「计划说要跑 A、实际跑了 B」。
func (b *planBuilder) argv(phase string, argv []string, needsRoot bool, note string) *planBuilder {
	command := joinArgv(argv)
	b.plan.Steps = append(b.plan.Steps, PlanStep{
		Phase: phase, Command: command, Argv: append([]string(nil), argv...),
		NeedsRoot: needsRoot, Note: note,
	})
	return b
}

// exec 追加一步「可经内核 root-action 通道执行」的 argv。
//
// declared 是安装期声明的固定 argv（必须匹配内核形状的 Tokens），appended 是
// 运行期受控参数（必须逐位匹配该动作的 Tail）。Command/Argv 都按 declared+appended
// 生成，保证「计划展示的命令」与「通道实际执行的参数」同源。
func (b *planBuilder) exec(phase, actionID string, declared, appended []string, needsRoot bool, note string) *planBuilder {
	full := make([]string, 0, len(declared)+len(appended))
	full = append(full, declared...)
	full = append(full, appended...)
	b.plan.Steps = append(b.plan.Steps, PlanStep{
		Phase: phase, Command: joinArgv(full), Argv: full,
		RootActionID: actionID, RootArgs: append([]string(nil), appended...),
		NeedsRoot: needsRoot, Note: note,
	})
	return b
}

// step 追加一步（仅给人看的命令，无结构化 argv）。
//
// 不是所有步骤都是单条可执行 argv：例如「编辑 yaml 的某段」这类步骤本质是
// 给人看的说明，硬造 argv 会给出错误承诺。这类步骤用 step，可执行步骤用 argv。
func (b *planBuilder) step(phase, command string, needsRoot bool, note string) *planBuilder {
	b.plan.Steps = append(b.plan.Steps, PlanStep{
		Phase: phase, Command: command, NeedsRoot: needsRoot, Note: note,
	})
	return b
}

// backup 追加"备份原文件"步骤并记录 BackupPath。
//
// 备份落在插件状态目录（安装目录内），**不往 /etc 写备份**：往宿主目录塞 .bak
// 是最常见的零侵入违规（rm -rf 安装目录后备份残留）。
func (b *planBuilder) backup(hostPath, timestamp string) *planBuilder {
	if b.plan.BackupPath == "" {
		b.plan.BackupPath = filepath.Join("<KORE_STATE_DIR>", BackupSubdir, timestamp, filepath.Base(hostPath))
	}
	b.step("backup",
		"cp -a "+quote(hostPath)+" "+quote(b.plan.BackupPath),
		true,
		"备份原件到安装目录内的 "+BackupSubdir+"/（随安装目录一起删除，不污染宿主）；失败即中止，不允许无备份改配置")
	return b
}

// hostPath 登记一个会被改写的宿主路径（ADR-0023 §3.5 #3 用户批准变更的对象）。
func (b *planBuilder) hostPath(path string) *planBuilder {
	for _, existing := range b.plan.HostPaths {
		if existing == path {
			return b
		}
	}
	b.plan.HostPaths = append(b.plan.HostPaths, path)
	b.plan.WritesHost = true
	return b
}

// rollback 设置回滚命令。
func (b *planBuilder) rollback(command string) *planBuilder {
	b.plan.RollbackCommand = command
	return b
}

// risk 设置风险信息。
func (b *planBuilder) risk(level, reason string, breaksManagement bool) *planBuilder {
	b.plan.Risk = level
	b.plan.RiskReason = reason
	b.plan.BreaksManagement = breaksManagement
	// 高风险或会断管理通道的动作必须带一次性 confirm 令牌。
	b.plan.RequiresConfirm = level == RiskHigh || breaksManagement
	return b
}

// values 设置原值/新值。
func (b *planBuilder) values(before, after string) *planBuilder {
	b.plan.Before = before
	b.plan.After = after
	return b
}

// build 返回最终计划。
func (b *planBuilder) build() ChangePlan {
	if b.plan.Risk == "" {
		b.plan.Risk = RiskLow
	}
	if b.plan.RollbackCommand == "" {
		// 拿不出回滚方式的写动作不允许进计划（ADR-0023 精神：可回滚才可执行）。
		// 注意：这里**不改 Blocked 的形状层含义**，只补充原因——
		// 把「缺回滚」伪装成「形状缺失」会让排障方向错误。
		b.plan.Blocked = true
		b.plan.BlockedReason = b.plan.BlockedReason +
			"；另外本计划缺少回滚命令，按零侵入规范不允许执行"
	}
	return b.plan
}

// joinArgv 把 argv 渲染成可粘贴的命令行（仅供展示）。
//
// 真执行走 PlanStep.Argv，不经 shell，因此没有引号被解释的注入面；
// 这里加引号只为让用户看到的值不被空格切碎。
func joinArgv(argv []string) string {
	parts := make([]string, 0, len(argv))
	for _, token := range argv {
		parts = append(parts, quote(token))
	}
	return strings.Join(parts, " ")
}

// quote 把参数包成可安全粘贴的 POSIX 单引号形式。
//
// 只用于**展示**（计划里的可读命令），不用于执行——插件从不执行这些字符串。
// 单引号内除单引号本身外全部字面量，因此把内部的 ' 替换成 '\” 即可。
func quote(value string) string {
	if value == "" {
		return "''"
	}
	if !strings.ContainsAny(value, " \t\n'\"\\$`;&|<>(){}[]*?~#!") {
		return value
	}
	return "'" + strings.ReplaceAll(value, "'", `'\''`) + "'"
}

// nowStamp 返回账本与备份目录用的时间戳（文件名安全）。
func (r *Runtime) nowStamp() string {
	return r.now().Format("20060102-150405")
}

// backupDir 返回本次备份的目标目录（安装目录内）。
func (r *Runtime) backupDir(stamp string) string {
	if r.stateDir == "" {
		return ""
	}
	return filepath.Join(r.stateDir, BackupSubdir, stamp)
}

// ensureBackupDir 确保备份目录存在（0700，插件自己的状态目录内）。
func (r *Runtime) ensureBackupDir(stamp string) (string, error) {
	dir := r.backupDir(stamp)
	if dir == "" {
		return "", opErr(ErrKindInternal, "KORE_STATE_DIR 未注入，无法创建备份目录")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", opErr(ErrKindInternal, "创建备份目录 %s 失败: %v", dir, err)
	}
	return dir, nil
}

// netplanFiles 列出 /etc/netplan 下的 yaml 文件（探测 netplan 是否在用）。
//
// 用 ReadDir 而不是 filepath.Glob：目录不可读时要能区分"没有 yaml"和"读不到目录"，
// 前者是未使用 netplan，后者是权限问题（非 root 下很常见）。
func (r *Runtime) netplanFiles() []string {
	entries, err := os.ReadDir(NetplanDirPath)
	if err != nil {
		return nil
	}
	files := make([]string, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if strings.HasSuffix(name, ".yaml") || strings.HasSuffix(name, ".yml") {
			files = append(files, name)
		}
	}
	return files
}

// backendApplyCommands 按后端返回"应用配置"与"回读校验"的命令。
//
// 这是后端差异的唯一集中点：netplan / NetworkManager / networkd / iproute2
// 的 apply 与 verify 命令各不相同，散在调用点会漂移。
func backendApplyCommands(backend, iface string) (apply []PlanStep, verify []PlanStep) {
	switch backend {
	case BackendNetplan:
		apply = []PlanStep{{
			Phase: "apply", Command: "netplan try --timeout 60", NeedsRoot: true,
			Note: "netplan try 在 60 秒内未确认会自动回滚——这是断网保护的第一道保险；" +
				"确认无误后按提示回车，等价于 netplan apply 并保留新配置",
		}}
		verify = []PlanStep{
			{Phase: "verify", Command: "ip -j addr show dev " + quote(iface), NeedsRoot: false,
				Note: "回读地址：必须看到新 CIDR 才算生效，命令退出 0 不代表配置已应用"},
			{Phase: "verify", Command: "ip route show default", NeedsRoot: false,
				Note: "回读默认路由：网关与出接口必须符合预期"},
		}
	case BackendNetworkManager:
		apply = []PlanStep{{
			Phase: "apply", Command: "nmcli connection up " + quote(iface), NeedsRoot: true,
			Note: "重新激活连接使修改生效；连接名不等于网卡名时先用 `nmcli -t -f NAME,DEVICE connection show` 核对",
		}}
		verify = []PlanStep{
			{Phase: "verify", Command: "nmcli -t -f ipv4.addresses,ipv4.gateway,ipv4.dns device show " + quote(iface), NeedsRoot: false,
				Note: "回读 NM 视角的生效值"},
			{Phase: "verify", Command: "ip -j addr show dev " + quote(iface), NeedsRoot: false,
				Note: "回读内核视角的地址（NM 报告值与内核实际值不一致时以这里为准）"},
		}
	case BackendNetworkd:
		apply = []PlanStep{
			{Phase: "apply", Command: "networkctl reload", NeedsRoot: true,
				Note: "重新加载 .network/.netdev 配置"},
			{Phase: "apply", Command: "networkctl reconfigure " + quote(iface), NeedsRoot: true,
				Note: "对目标链路应用新配置"},
		}
		verify = []PlanStep{
			{Phase: "verify", Command: "networkctl status " + quote(iface) + " --no-pager", NeedsRoot: false,
				Note: "回读 networkd 视角的链路状态"},
			{Phase: "verify", Command: "ip -j addr show dev " + quote(iface), NeedsRoot: false,
				Note: "回读内核地址"},
		}
	default: // BackendIfaceDirect / BackendNone
		apply = []PlanStep{{
			Phase: "apply", Command: "ip addr replace <CIDR> dev " + quote(iface), NeedsRoot: true,
			Note: "iproute2 直接改只在运行期有效、**重启即失效**：本机没有声明式网络管理器，" +
				"持久化需要用户自行选一个（netplan / NetworkManager / systemd-networkd）",
		}}
		verify = []PlanStep{{
			Phase: "verify", Command: "ip -j addr show dev " + quote(iface), NeedsRoot: false,
			Note: "回读地址",
		}}
	}
	return apply, verify
}
