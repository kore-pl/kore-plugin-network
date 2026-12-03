// Package main 是 kore 的 network 插件：网卡/地址/路由/DNS/监听端口/连通性的
// 读取与配置计划。
//
// 真实执行面：`ip` / `ss` / `resolvectl` 的只读探测由插件进程以低权 uid 直接 exec；
// 写操作（改地址/改路由/启停网卡）产出完整可复核计划，并在显式 apply 时优先经内核
// root-action 通道执行（ADR-0073 已为 ip addr/route/link 提供 Tail），执行后必须回读。
// DNS 写形状仍把 iface 放在声明段，运行期 iface 不可传，因此 dns.set 保持计划/UNSUPPORTED。
// 断网保护：任何可能切断管理通道的操作都必须强确认（confirm 令牌 + 管理网卡判定），
// 判不出管理口时额外要求 force。
//
// 协议面（kore.plugin.v1）：UDS → kore.hello 握手 → 会话循环读 request、
// 按 method 分发并回 response；stdout 留给协议，日志一律写 stderr。
package main

import (
	"fmt"
	"log/slog"
	"net"
	"os"

	"github.com/pengtang1024/kore-plugin-network/internal/netop"
)

// main 按退出码区分失败：0 优雅退出、1 启动或协议失败。
func main() {
	logger := newLogger(os.Getenv("KORE_LOG_LEVEL"))
	if err := run(logger); err != nil {
		logger.Error("插件退出", "err", err)
		os.Exit(1)
	}
}

// run 依次完成配置加载、执行面构造、建连、hello 握手与会话循环；
// 收到 kore.shutdown 后返回 nil。
func run(logger *slog.Logger) error {
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	runtime := netop.New(netop.Options{
		Capabilities: cfg.capabilities,
		StateDir:     cfg.stateDir,
		Version:      cfg.version,
		RootAction:   rootActionFunc(),
		Root:         func() bool { return os.Geteuid() == 0 },
	})
	if err := cfg.applySettings(runtime); err != nil {
		return fmt.Errorf("应用插件配置失败: %w", err)
	}
	conn, err := net.Dial("unix", cfg.socket)
	if err != nil {
		return fmt.Errorf("连接主壳 socket %s: %w", cfg.socket, err)
	}
	defer func() { _ = conn.Close() }()
	if err := handshake(conn, cfg); err != nil {
		return err
	}
	logger.Info("hello 完成", "plugin_id", cfg.id, "version", cfg.version,
		"capabilities", cfg.capabilities)
	return serve(conn, cfg, runtime, logger)
}
