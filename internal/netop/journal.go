package netop

import (
	"bufio"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// JournalFileName 是插件侧的宿主变更账本文件名。
//
// 为什么插件自己记一份而不是复用内核的 `<state>/changes.jsonl`：
// 内核账本由 root-action 成功后写入（ADR-0023 §3.4 / privilege.hostwrite.go），
// 而本插件的写动作当前**不经内核 root-action**（形状表没有 ip/nmcli/netplan，
// 见 netop 包注释）。写一个只产计划的动作却去动内核账本，等于往用户账本里
// 塞"改了什么"却没真改——那是账本说谎。
//
// 所以：计划落**插件自己的**状态目录（`KORE_STATE_DIR`，安装目录内 → 零侵入），
// 字段与内核账本同口径（ts/summary/plugin/action/target/before/after/state/
// reversible/rollback_command），提权通道打通后可整体迁移过去。
const JournalFileName = "network-changes.jsonl"

// changeJournal 是 append-only 的宿主机变更计划账本。
type changeJournal struct {
	path string
}

// newChangeJournal 构造账本；stateDir 为空时 ledger 不可用（Append 返回错误，
// 绝不"静默不记"——账本写不进去就不该让用户以为改了）。
func newChangeJournal(stateDir string) *changeJournal {
	if strings.TrimSpace(stateDir) == "" {
		return &changeJournal{}
	}
	return &changeJournal{path: filepath.Join(stateDir, JournalFileName)}
}

// Available 报告账本是否可写。
func (j *changeJournal) Available() bool { return j != nil && j.path != "" }

// Path 返回账本路径（不可用时为空串）。
func (j *changeJournal) Path() string {
	if j == nil {
		return ""
	}
	return j.path
}

// Append 追加一条记录：0600、单行 JSON、写入后 fsync。
//
// fsync 是必须的：账本是"软件替用户改了什么"的唯一凭据，掉电丢最后一条
// 等于丢一次变更的可回滚性。
func (j *changeJournal) Append(entry ChangeEntry) error {
	if !j.Available() {
		return errors.New("变更账本不可用：KORE_STATE_DIR 未注入")
	}
	if entry.TS == "" {
		entry.TS = time.Now().Format(time.RFC3339)
	}
	payload, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	if strings.ContainsRune(string(payload), '\n') {
		return errors.New("账本条目含换行（JSON 序列化异常），拒绝写入以免破坏 JSONL 行结构")
	}
	if err := os.MkdirAll(filepath.Dir(j.path), 0o700); err != nil {
		return err
	}
	file, err := os.OpenFile(j.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	// 先收紧权限再写：O_CREATE 的 mode 受 umask 影响，显式 chmod 保证 0600。
	if err := file.Chmod(0o600); err != nil {
		return err
	}
	if _, err := file.Write(append(payload, '\n')); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	return file.Close()
}

// Read 读取全部账本条目（最新在前）。
//
// 坏行处理：跳过并继续——账本是 append-only 的运维文件，一行损坏不该让
// 整个历史不可读；但坏行数要返回给调用方（Entries 结果里的 Skipped）。
func (j *changeJournal) Read(limit int) (entries []ChangeEntry, skipped int, err error) {
	if !j.Available() {
		return nil, 0, nil
	}
	file, err := os.Open(j.path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, 0, nil // 还没发生过变更，不是错误
		}
		return nil, 0, err
	}
	defer func() { _ = file.Close() }()
	all := make([]ChangeEntry, 0, 16)
	scanner := bufio.NewScanner(file)
	// 账本行含中文摘要与命令，默认 64 KiB 上限太紧；放大到 1 MiB 并检查错误。
	scanner.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var entry ChangeEntry
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			skipped++
			continue
		}
		all = append(all, entry)
	}
	if err := scanner.Err(); err != nil {
		return nil, skipped, err
	}
	// 倒序：最新在前。
	for left, right := 0, len(all)-1; left < right; left, right = left+1, right-1 {
		all[left], all[right] = all[right], all[left]
	}
	if limit > 0 && len(all) > limit {
		all = all[:limit]
	}
	return all, skipped, nil
}
