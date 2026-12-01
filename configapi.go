package main

import (
	"encoding/json"

	"github.com/pengtang1024/kore-plugin-network/internal/netop"
	"github.com/pengtang1024/kore-plugin-network/internal/plugincfg"
	"github.com/pengtang1024/kore/pkg/pluginapi"
)

// configGet 返回当前配置值与来源。
func configGet(cfg *config) (json.RawMessage, *pluginapi.Error) {
	values, err := json.Marshal(cfg.values)
	if err != nil {
		return nil, &pluginapi.Error{Code: pluginapi.E_INTERNAL, Message: "序列化配置失败: " + err.Error()}
	}
	result, err := json.Marshal(struct {
		Schema plugincfg.Schema `json:"schema"`
		Values json.RawMessage  `json:"values"`
		Source string           `json:"source"`
	}{Schema: configSchema(), Values: values, Source: cfg.source})
	if err != nil {
		return nil, &pluginapi.Error{Code: pluginapi.E_INTERNAL, Message: "序列化配置结果失败: " + err.Error()}
	}
	return result, nil
}

// configSet 校验写入配置并热更新执行面。
//
// 顺序固定（PLUGIN-CONFIG §4）：校验 → 原子写 → 更新内存。
// 校验失败不写文件；写失败不改内存——不允许"内存改了、文件没写"的半状态。
func configSet(params json.RawMessage, cfg *config, runtime *netop.Runtime) (json.RawMessage, *pluginapi.Error) {
	if len(params) == 0 {
		return nil, &pluginapi.Error{Code: pluginapi.E_INVALID, Message: "config.set 需要参数"}
	}
	var next fileValues
	if err := json.Unmarshal(params, &next); err != nil {
		return nil, &pluginapi.Error{Code: pluginapi.E_INVALID, Message: "解析参数失败: " + err.Error()}
	}
	if err := netop.ValidateManagementIface(next.ManagementIface); err != nil {
		return nil, &pluginapi.Error{Code: pluginapi.E_INVALID, Message: err.Error()}
	}
	payload, err := json.Marshal(next)
	if err != nil {
		return nil, &pluginapi.Error{Code: pluginapi.E_INTERNAL, Message: "序列化配置失败: " + err.Error()}
	}
	if err := cfg.store.Write(payload); err != nil {
		return nil, &pluginapi.Error{Code: pluginapi.E_INTERNAL, Message: "写入 config.json 失败: " + err.Error()}
	}
	cfg.values = next
	cfg.source = plugincfg.SourceFile
	if err := cfg.applySettings(runtime); err != nil {
		return nil, &pluginapi.Error{Code: pluginapi.E_INTERNAL, Message: "应用配置失败: " + err.Error()}
	}
	result, err := json.Marshal(struct {
		OK     bool   `json:"ok"`
		Source string `json:"source"`
	}{OK: true, Source: cfg.source})
	if err != nil {
		return nil, &pluginapi.Error{Code: pluginapi.E_INTERNAL, Message: "序列化结果失败: " + err.Error()}
	}
	return result, nil
}
