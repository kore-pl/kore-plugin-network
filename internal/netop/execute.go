package netop

import (
	"errors"
	"strings"
)

// 本文件是**真实执行面**：把计划里带结构化 argv 的步骤真正跑一遍，并用回读校验
// 确认生效。它解决的是旧版本最大的诚实问题——「账本永远记 planned，从不说 applied」。
//
// 执行的边界（与 ADR-0018 / ADR-0023 / ADR-0073 一致，不放宽）：
//
//   - 插件进程仍是低权 uid（kore-network），**不 sudo、不提权、不写 /etc**；
//   - 写动作优先走内核 root-action 通道：动作 id + 受控追加参数由内核按形状表
//     逐位校验后以 uid=0 执行（`ip addr replace` / `ip route add|replace|del` /
//     `ip link set dev` 已有 Tail 追加面）；
//   - 通道不可用且进程本身不是 root 时，如实返回 E_NEED_ROOT + failed，
//     **绝不把失败记成 applied**；只有通道缺失而进程恰好是 root（测试/救援场景）
//     才退回直接 exec；
//   - 「退出码 0」不等于「已生效」：每类动作都有对应的**回读**步骤，回读不通过
//     仍然记 failed。

// executePlan 按计划里的 argv 步骤真实执行，并做回读校验。
//
// 返回的 ExecutionResult 直接进 ChangePlan.Execution 与账本，因此它的每个字段
// 都必须是**真实观测**，不得由调用方填充推测值。
func (r *Runtime) executePlan(plan ChangePlan, verifyArgv []string, verifyCheck func([]byte) bool) ExecutionResult {
	result := ExecutionResult{Attempted: true, Steps: make([]ExecutedStep, 0, len(plan.Steps))}
	executed := make([]PlanStep, 0, len(plan.Steps))
	for _, step := range plan.Steps {
		if step.Phase != "apply" || len(step.Argv) == 0 {
			continue // verify/backup/rollback 由本函数专职处理，注释型 apply 不执行
		}
		executed = append(executed, step)
	}
	if len(executed) == 0 {
		result.Error = "计划里没有可执行的结构化 argv 步骤"
		result.ErrorCode = "E_INTERNAL"
		result.Hint = "这是插件缺陷：apply 阶段必须给出 PlanStep.Argv"
		return result
	}
	for _, step := range executed {
		record := ExecutedStep{
			Phase: step.Phase, Argv: append([]string(nil), step.Argv...),
		}
		if step.RootActionID != "" && r.rootAction != nil {
			// 通道优先：内核校验形状并执行，插件不接触提权。
			stdout, exitCode, err := r.rootAction(step.RootActionID, step.RootArgs)
			record.Stdout = truncateForLedger(string(stdout))
			if err != nil {
				record.Error = err.Error()
				record.Stderr = truncateForLedger(err.Error())
				result.Steps = append(result.Steps, record)
				result.Error = "经内核 root-action 执行 `" + joinArgv(step.Argv) + "` 失败: " + err.Error()
				result.ErrorCode = channelErrorCode(err)
				result.Hint = executionHint(result.ErrorCode)
				return result
			}
			if exitCode != 0 {
				record.ExitCode = exitCode
				record.Error = "root-action 退出码 " + itoa(exitCode)
				result.Steps = append(result.Steps, record)
				result.Error = "经内核 root-action 执行 `" + joinArgv(step.Argv) + "` 失败: 退出码 " + itoa(exitCode)
				result.ErrorCode = "E_UPSTREAM"
				result.Hint = "命令已由内核执行但退出非 0；请按计划里的回读命令核对当前状态"
				return result
			}
			record.ExitCode = 0
			result.Steps = append(result.Steps, record)
			continue
		}
		if !r.isRoot() {
			// 没有通道映射、进程也不是 root：不尝试直写，直接如实失败。
			code := "E_NEED_ROOT"
			hint := "插件未获得内核 root-action 通道；请由内核注入 KORE_KERNEL_SOCK / KORE_PLUGIN_TOKEN / KORE_PLUGIN_ID，" +
				"或按计划里的命令以 root 手工执行"
			if step.RootActionID == "" && r.rootAction != nil {
				code = "E_UNSUPPORTED"
				hint = "该参数组合无法用内核形状表达（例如带 metric 或无网关的直连路由），插件也不具备 root 权限；" +
					"请按计划里的命令以 root 手工执行"
			}
			record.Error = "需要 root 权限"
			result.Steps = append(result.Steps, record)
			result.Error = "执行 `" + joinArgv(step.Argv) + "` 需要 root 权限（当前低权运行）"
			result.ErrorCode = code
			result.Hint = hint
			return result
		}
		// 通道缺失但进程是 root：退回直接 exec（仅测试/救援场景）。
		stdout, stderr, err := r.runner.Run(step.Argv)
		record.Stdout = truncateForLedger(string(stdout))
		record.Stderr = truncateForLedger(string(stderr))
		if err != nil {
			record.Error = err.Error()
			if strings.TrimSpace(record.Stderr) == "" {
				record.Stderr = truncateForLedger(err.Error())
			}
			result.Steps = append(result.Steps, record)
			result.Error = failureText(step.Argv, stderr, err)
			result.ErrorCode = errorCodeOf(commandError(step.Argv, stderr, err))
			result.Hint = executionHint(result.ErrorCode)
			return result
		}
		record.ExitCode = 0
		result.Steps = append(result.Steps, record)
	}
	result.Applied = true

	// 回读校验：没有回读的「成功」只是命令退出 0，不能算生效。
	if len(verifyArgv) == 0 {
		result.Error = "执行成功但缺少回读校验步骤"
		result.ErrorCode = "E_INTERNAL"
		result.Hint = "这是插件缺陷：apply 之后必须给回读 argv"
		return result
	}
	readBack, _, readErr := r.runner.Run(verifyArgv)
	verifyStep := ExecutedStep{Phase: "verify", Argv: append([]string(nil), verifyArgv...)}
	result.ReadBack = truncateForLedger(string(readBack))
	if readErr != nil {
		verifyStep.Error = readErr.Error()
		result.Steps = append(result.Steps, verifyStep)
		result.Error = "执行命令退出 0，但回读失败：" + readErr.Error()
		result.ErrorCode = "E_UPSTREAM"
		result.Hint = "回读命令本身失败，无法证明配置已生效；按 failed 处理，请手工核对"
		return result
	}
	verifyStep.ExitCode = 0
	result.Steps = append(result.Steps, verifyStep)
	if verifyCheck != nil && !verifyCheck(readBack) {
		result.Error = "执行命令退出 0，但回读未确认生效（配置可能被后端覆盖或未真正写入）"
		result.ErrorCode = "E_UPSTREAM"
		result.Hint = "按 failed 处理：请用回读命令人工核对，不要以为「命令没报错 = 已生效」"
		return result
	}
	result.Verified = true
	return result
}

// truncateForLedger 把输出截断到账本可承受的长度（保留头部，够定位即可）。
//
// 为什么要截断：`ip -j addr` 在大机上可达数百 KB，账本是 append-only 单行 JSONL，
// 塞进去会让每行膨胀到不可读。失败原因通常在头部，截断信息损失最小。
func truncateForLedger(text string) string {
	const limit = 2048
	trimmed := strings.TrimSpace(text)
	if len(trimmed) <= limit {
		return trimmed
	}
	return trimmed[:limit] + "…（已截断，共 " + itoa(len(trimmed)) + " 字节）"
}

// failureText 组装失败说明（保留 stderr，便于定位 rtnetlink 的原始报错）。
func failureText(argv []string, stderr []byte, err error) string {
	detail := strings.TrimSpace(string(stderr))
	if detail == "" {
		detail = err.Error()
	}
	return "执行 `" + joinArgv(argv) + "` 失败: " + detail
}

// channelErrorCode 从通道错误里提取协议错误码；非结构化错误按 E_UPSTREAM。
func channelErrorCode(err error) string {
	var channelErr *ChannelError
	if errors.As(err, &channelErr) && strings.HasPrefix(channelErr.Code, "E_") {
		return channelErr.Code
	}
	return "E_UPSTREAM"
}

// executionHint 按错误类别给出可操作建议。
func executionHint(code string) string {
	switch code {
	case "E_NEED_ROOT", "E_PERMISSION":
		return "插件进程没有 CAP_NET_ADMIN（当前以低权 uid 运行）：这是设计如此，插件永不自提权。" +
			"请按计划里的命令以 root 手工执行，或由内核侧扩展形状后经 root-action 通道执行（见 unblock_hint）"
	default:
		return "按计划里的回读命令核对当前状态；失败信息已原样返回，不含推测"
	}
}
