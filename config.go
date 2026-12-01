package main

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/pengtang1024/kore-plugin-network/internal/netop"
	"github.com/pengtang1024/kore-plugin-network/internal/plugincfg"
	"github.com/pengtang1024/kore/pkg/pluginapi"
)

// embeddedInfo 是随二进制发布的内嵌清单：只含握手字段，字节稳定。
// 刻意不内嵌 info.json——其 size_bytes 会被打包脚本回填，若内嵌会使二进制
// 随清单自指震荡，破坏 make dist 的 sha 确定性（manifest.json 提交态固定）。
//
//go:embed manifest.json
var embeddedInfo []byte

// manifest 是 info.json 中插件运行期真正需要的字段，其余字段归内核校验。
type manifest struct {
	ID           string   `json:"id"`
	Version      string   `json:"version"`
	Protocol     string   `json:"protocol"`
	RequiresKore string   `json:"requires_kore"`
	Capabilities []string `json:"capabilities"`
}

// fileValues 是 <state_dir>/config.json 的显式形状（G-24：不引入 object/any）。
//
// 网络插件暂无需要用户配置的运行期旋钮（后端由探测决定、DNS 白名单写死在方法里），
// 所以这里只有管理网卡显式指认这一个字段：运维在容器/跳板场景用它覆盖自动探测。
type fileValues struct {
	// ManagementIface 是运维显式指认的管理网卡（优先级最高）。
	ManagementIface string `json:"management_iface"`
}

// config 是插件运行期配置：配置契约（config.json）+ 环境变量 + 内嵌清单。
type config struct {
	socket       string
	id           string
	token        string
	version      string
	requiresKore string
	capabilities []string
	startedAt    time.Time
	stateDir     string
	store        *plugincfg.Store
	values       fileValues
	source       string
}

// loadConfig 读取配置契约与环境变量，解析内嵌清单。
func loadConfig() (*config, error) {
	var m manifest
	if err := json.Unmarshal(embeddedInfo, &m); err != nil {
		return nil, fmt.Errorf("解析内嵌 manifest.json: %w", err)
	}
	if m.Protocol != pluginapi.Protocol {
		return nil, fmt.Errorf("info.json.protocol=%q 与 SDK 协议 %q 不一致", m.Protocol, pluginapi.Protocol)
	}
	if err := plugincfg.ValidateSchema(configSchema()); err != nil {
		return nil, fmt.Errorf("config schema 非法: %w", err)
	}
	stateDir := strings.TrimSpace(os.Getenv("KORE_STATE_DIR"))
	store := plugincfg.NewStore(stateDir)
	values, source, err := resolveValues(store)
	if err != nil {
		return nil, err
	}
	cfg := &config{
		socket:       os.Getenv("KORE_PLUGIN_SOCK"),
		id:           os.Getenv("KORE_PLUGIN_ID"),
		token:        os.Getenv("KORE_PLUGIN_TOKEN"),
		version:      m.Version,
		requiresKore: m.RequiresKore,
		capabilities: m.Capabilities,
		startedAt:    time.Now(),
		stateDir:     stateDir,
		store:        store,
		values:       values,
		source:       source,
	}
	if cfg.id == "" {
		cfg.id = m.ID
	}
	if cfg.socket == "" {
		return nil, fmt.Errorf("缺少环境变量 KORE_PLUGIN_SOCK")
	}
	return cfg, nil
}

// defaultValues 是代码默认值（空管理网卡 = 走自动探测）。
func defaultValues() fileValues {
	return fileValues{}
}

// configSchema 是 config.get 返回的表单描述。
func configSchema() plugincfg.Schema {
	return plugincfg.Schema{
		Title: "网络插件设置",
		Fields: []plugincfg.Field{
			{
				Key:         "management_iface",
				Label:       "管理网卡（显式指认）",
				Type:        plugincfg.TypeString,
				Default:     json.RawMessage(`""`),
				Required:    false,
				Placeholder: "留空 = 自动探测（SSH 连接 / 默认路由）",
				Help:        "容器 / 跳板机 / 带外管理场景下，自动探测可能判错。显式填管理网卡名可避免误 down 管理口。",
			},
		},
	}
}

// resolveValues 解析配置文件（缺失时用默认值）。
func resolveValues(store *plugincfg.Store) (fileValues, string, error) {
	if !store.Exists() {
		return defaultValues(), plugincfg.SourceDefault, nil
	}
	raw, _, err := store.Read()
	if err != nil {
		return fileValues{}, "", fmt.Errorf("读取 config.json 失败: %w", err)
	}
	var values fileValues
	if err := json.Unmarshal(raw, &values); err != nil {
		return fileValues{}, "", fmt.Errorf("解析 config.json 失败: %w", err)
	}
	return values, plugincfg.SourceFile, nil
}

// applySettings 把配置注入执行面（管理网卡显式指认）。
//
// 这里通过环境变量传递：netop 的 detectManagement 已经读 KORE_NETWORK_MANAGEMENT_IFACE，
// 配置文件的显式指认在这里转成同一通道，避免执行面为配置文件再开一套接口。
func (c *config) applySettings(runtime *netop.Runtime) error {
	if strings.TrimSpace(c.values.ManagementIface) != "" {
		if err := os.Setenv("KORE_NETWORK_MANAGEMENT_IFACE", strings.TrimSpace(c.values.ManagementIface)); err != nil {
			return fmt.Errorf("设置管理网卡环境变量失败: %w", err)
		}
	}
	return nil
}

// reload 重载配置并热注入执行面；digest 由当前配置值计算。
func (c *config) reload(runtime *netop.Runtime) (json.RawMessage, *pluginapi.Error) {
	values, source, err := resolveValues(c.store)
	if err != nil {
		return nil, &pluginapi.Error{Code: pluginapi.E_INTERNAL, Message: "重载配置失败: " + err.Error()}
	}
	c.values = values
	c.source = source
	if err := c.applySettings(runtime); err != nil {
		return nil, &pluginapi.Error{Code: pluginapi.E_INTERNAL, Message: "应用配置失败: " + err.Error()}
	}
	digest := fmt.Sprintf("%x", values.ManagementIface)
	result, _ := json.Marshal(struct {
		OK           bool   `json:"ok"`
		ConfigDigest string `json:"config_digest"`
	}{OK: true, ConfigDigest: digest})
	return result, nil
}
