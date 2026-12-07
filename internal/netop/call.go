package netop

import (
	"encoding/json"
	"strings"

	"github.com/pengtang1024/kore/pkg/pluginapi"
)

// businessVerbs 是全部业务动词（info.json 的 method_capabilities 必须与之一致，
// capabilities_test.go 用表驱动钉住这个集合）。
var businessVerbs = []string{
	"ifaceList",
	"ifaceSet",
	"ifaceUp",
	"ifaceDown",
	"routeList",
	"routeAdd",
	"routeDelete",
	"dnsGet",
	"dnsSet",
	"portListen",
	"netStatus",
	"changes",
	"validate",
}

// Call 执行一个 network 方法：归一方法名 → 参数校验 → 执行面。
// 同时接受 `network.<verb>` 与裸 `<verb>`。
func (r *Runtime) Call(method string, params json.RawMessage) (json.RawMessage, *pluginapi.Error) {
	verb, ok := businessVerb(method)
	if !ok {
		return nil, errNotFound(method)
	}
	switch verb {
	case "ifaceList":
		return callIfaceList(r, params)
	case "ifaceSet":
		return callIfaceSet(r, params)
	case "ifaceUp":
		return callIfaceSwitch(r, params, true)
	case "ifaceDown":
		return callIfaceSwitch(r, params, false)
	case "routeList":
		return callRouteList(r, params)
	case "routeAdd":
		return callRouteAdd(r, params)
	case "routeDelete":
		return callRouteDelete(r, params)
	case "dnsGet":
		return callDNSGet(r, params)
	case "dnsSet":
		return callDNSSet(r, params)
	case "portListen":
		return callPortListen(r, params)
	case "netStatus":
		return callNetStatus(r, params)
	case "changes":
		return callChanges(r, params)
	case "validate":
		return validateNetworkParams(params)
	}
	return nil, errNotFound(method)
}

// businessVerb 把 network.<verb> 或裸 <verb> 归一为动词名。
func businessVerb(method string) (string, bool) {
	verb := strings.TrimPrefix(method, "network.")
	for _, candidate := range businessVerbs {
		if verb == candidate {
			return verb, true
		}
	}
	return "", false
}

// BusinessVerbs 返回业务动词清单的副本（main 包的能力覆盖测试用）。
func BusinessVerbs() []string {
	return append([]string(nil), businessVerbs...)
}

// callIfaceList 处理 network.ifaceList。
func callIfaceList(r *Runtime, params json.RawMessage) (json.RawMessage, *pluginapi.Error) {
	if perr := decodeOptional(params, &struct{}{}); perr != nil {
		return nil, perr
	}
	result, perr := r.ifaceList()
	if perr != nil {
		return nil, classify(perr)
	}
	return encode(result)
}

// callRouteList 处理 network.routeList。
func callRouteList(r *Runtime, params json.RawMessage) (json.RawMessage, *pluginapi.Error) {
	if perr := decodeOptional(params, &struct{}{}); perr != nil {
		return nil, perr
	}
	result, perr := r.routeList()
	if perr != nil {
		return nil, classify(perr)
	}
	return encode(result)
}

// callDNSGet 处理 network.dnsGet。
func callDNSGet(r *Runtime, params json.RawMessage) (json.RawMessage, *pluginapi.Error) {
	if perr := decodeOptional(params, &struct{}{}); perr != nil {
		return nil, perr
	}
	result, perr := r.dnsGet()
	if perr != nil {
		return nil, classify(perr)
	}
	return encode(result)
}

// callPortListen 处理 network.portListen。
//
// 需要网卡上下文（给监听地址标注归属网卡），所以先取一次网卡列表；
// 网卡读不到不阻断端口列表（端口是独立事实），只是 iface 字段为空。
func callPortListen(r *Runtime, params json.RawMessage) (json.RawMessage, *pluginapi.Error) {
	if perr := decodeOptional(params, &struct{}{}); perr != nil {
		return nil, perr
	}
	ifaces, _, _ := r.collectIfaces()
	result, perr := r.portListen(ifaces)
	if perr != nil {
		return nil, classify(perr)
	}
	return encode(result)
}

// callNetStatus 处理 network.netStatus。
func callNetStatus(r *Runtime, params json.RawMessage) (json.RawMessage, *pluginapi.Error) {
	if perr := decodeOptional(params, &struct{}{}); perr != nil {
		return nil, perr
	}
	result, perr := r.netStatusWith()
	if perr != nil {
		return nil, classify(perr)
	}
	return encode(result)
}

// callIfaceSet 处理 network.ifaceSet（写：产出计划 + 可选账本）。
func callIfaceSet(r *Runtime, params json.RawMessage) (json.RawMessage, *pluginapi.Error) {
	var request ifaceSetRequest
	if perr := decodeParams(params, &request); perr != nil {
		return nil, perr
	}
	result, perr := r.ifaceSet(request)
	if perr != nil {
		return nil, classify(perr)
	}
	return encode(result)
}

// callIfaceSwitch 处理 network.ifaceUp / ifaceDown。
func callIfaceSwitch(r *Runtime, params json.RawMessage, up bool) (json.RawMessage, *pluginapi.Error) {
	var request ifaceSwitchRequest
	if perr := decodeParams(params, &request); perr != nil {
		return nil, perr
	}
	result, perr := r.ifaceSwitch(request, up)
	if perr != nil {
		return nil, classify(perr)
	}
	return encode(result)
}

// callRouteAdd 处理 network.routeAdd。
func callRouteAdd(r *Runtime, params json.RawMessage) (json.RawMessage, *pluginapi.Error) {
	var request routeWriteRequest
	if perr := decodeParams(params, &request); perr != nil {
		return nil, perr
	}
	result, perr := r.routeAdd(request)
	if perr != nil {
		return nil, classify(perr)
	}
	return encode(result)
}

// callRouteDelete 处理 network.routeDelete。
func callRouteDelete(r *Runtime, params json.RawMessage) (json.RawMessage, *pluginapi.Error) {
	var request routeWriteRequest
	if perr := decodeParams(params, &request); perr != nil {
		return nil, perr
	}
	result, perr := r.routeDelete(request)
	if perr != nil {
		return nil, classify(perr)
	}
	return encode(result)
}

// callDNSSet 处理 network.dnsSet。
func callDNSSet(r *Runtime, params json.RawMessage) (json.RawMessage, *pluginapi.Error) {
	var request dnsSetRequest
	if perr := decodeParams(params, &request); perr != nil {
		return nil, perr
	}
	result, perr := r.dnsSet(request)
	if perr != nil {
		return nil, classify(perr)
	}
	return encode(result)
}

// changesParams 是 network.changes 的入参。
type changesParams struct {
	Limit int `json:"limit"`
}

// changesResult 是变更账本的读取结果。
type changesResult struct {
	Entries      []ChangeEntry `json:"entries"`
	Count        int           `json:"count"`
	SkippedLines int           `json:"skipped_lines"`
	JournalPath  string        `json:"journal_path"`
	Available    bool          `json:"available"`
	Note         string        `json:"note"`
}

// callChanges 处理 network.changes：读插件侧的宿主变更计划账本。
func callChanges(r *Runtime, params json.RawMessage) (json.RawMessage, *pluginapi.Error) {
	var request changesParams
	if perr := decodeOptional(params, &request); perr != nil {
		return nil, perr
	}
	limit := request.Limit
	if limit <= 0 {
		limit = 50
	}
	if limit > 500 {
		limit = 500
	}
	entries, skipped, err := r.journal.Read(limit)
	if err != nil {
		return nil, internalErr("读取变更账本失败: " + err.Error())
	}
	result := changesResult{
		Entries:      entries,
		Count:        len(entries),
		SkippedLines: skipped,
		JournalPath:  r.journal.Path(),
		Available:    r.journal.Available(),
		Note: "本账本记录的是「面板建议的宿主变更计划」（state=planned）：当前版本网络写动作不经内核 root-action 执行，" +
			"因此不会出现 applied 条目。提权通道打通后应迁移到内核统一账本 changes.jsonl（ADR-0023 §3.4）",
	}
	if entries == nil {
		result.Entries = []ChangeEntry{}
	}
	return encode(result)
}

// decodeParams 严格解码必填参数：拒绝未知字段（防"传错了字段还以为生效"）。
func decodeParams(params json.RawMessage, target any) *pluginapi.Error {
	if len(params) == 0 {
		return invalid("缺少参数：请提供该方法的必填字段，字段名见 PLUGIN-PROTOCOL 或方法说明")
	}
	decoder := json.NewDecoder(strings.NewReader(string(params)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return invalid("参数解析失败：请检查字段名与类型是否正确（" + err.Error() + "）")
	}
	return nil
}

// decodeOptional 解码可选参数：params 为空时跳过。
func decodeOptional(params json.RawMessage, target any) *pluginapi.Error {
	if len(params) == 0 {
		return nil
	}
	trimmed := strings.TrimSpace(string(params))
	if trimmed == "" || trimmed == "null" || trimmed == "{}" {
		return nil
	}
	return decodeParams(params, target)
}

// encode 序列化结果。
func encode(value any) (json.RawMessage, *pluginapi.Error) {
	data, err := json.Marshal(value)
	if err != nil {
		return nil, internalErr("序列化结果失败: " + err.Error())
	}
	return data, nil
}

// classify 把执行面 OpError 映射为协议错误。
func classify(perr *OpError) *pluginapi.Error {
	if perr == nil {
		return nil
	}
	code := errorCodeOf(perr)
	result := &pluginapi.Error{Code: code, Message: perr.Message}
	if len(perr.Detail) > 0 {
		if detail, err := json.Marshal(perr.Detail); err == nil {
			result.Detail = detail
		}
	}
	return result
}

// 协议错误构造函数。
func invalid(msg string) *pluginapi.Error {
	return &pluginapi.Error{Code: pluginapi.E_INVALID, Message: msg}
}

func internalErr(msg string) *pluginapi.Error {
	return &pluginapi.Error{Code: pluginapi.E_INTERNAL, Message: msg}
}

func errNotFound(method string) *pluginapi.Error {
	return &pluginapi.Error{Code: pluginapi.E_NOTFOUND, Message: "未知方法: " + method}
}

// ValidateManagementIface 校验运维显式指认的管理网卡名（空串合法 = 走自动探测）。
func ValidateManagementIface(name string) error {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return nil
	}
	if _, perr := validateIfaceName(trimmed); perr != nil {
		return errString(perr.Message)
	}
	return nil
}

// errString 是一个简单的 error 实现（避免为一行校验引入 fmt.Errorf 的包装链）。
type errString string

func (e errString) Error() string { return string(e) }
