package netop

// 本文件提供**仅用于测试**的导出包装：让 tests/boundary 这类外部测试包
// 能验证内部行为（账本并发、管理网卡判定）而不必把内部实现导出成公开 API。
//
// 为什么不用 export_test.go（白盒测试）：boundary 包在独立目录，
// 无法参与 netop 的内部测试编译；而把它们改成公开 API 会让生产面多出一批
// "只给测试用"的入口，长期必然被误用。这里的包装显式带 ForTest 后缀，
// 让误用一眼可见。

// NewChangeJournalForTest 返回基于 stateDir 的账本（测试用）。
func NewChangeJournalForTest(stateDir string) *changeJournal {
	return newChangeJournal(stateDir)
}

// AppendForTest 追加一条账本记录（测试用）。
func (j *changeJournal) AppendForTest(entry ChangeEntry) error {
	return j.Append(entry)
}

// ReadForTest 读取账本（测试用；limit=0 表示不限）。
func (j *changeJournal) ReadForTest(limit int) ([]ChangeEntry, int, error) {
	return j.Read(limit)
}

// DetectManagementForTest 暴露管理网卡判定（测试用）。
func (r *Runtime) DetectManagementForTest(ifaces []Iface, routes []Route) (string, string) {
	return r.detectManagement(ifaces, routes)
}
