package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/pengtang1024/kore-plugin-network/internal/netop"
)

// rootActionTimeout 是插件经内核 root-action 通道执行写动作的上限。
const rootActionTimeout = 35 * time.Second

// rootActionClient 是插件→内核提权通道的客户端（ADR-0018）。
type rootActionClient struct {
	pluginID string
	token    string
	client   *http.Client
}

// newRootActionClient 在三个环境变量齐备时构造客户端；缺一返回 nil。
func newRootActionClient() *rootActionClient {
	socket := os.Getenv("KORE_KERNEL_SOCK")
	token := os.Getenv("KORE_PLUGIN_TOKEN")
	pluginID := os.Getenv("KORE_PLUGIN_ID")
	if socket == "" || token == "" || pluginID == "" {
		return nil
	}
	dialer := &net.Dialer{}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "unix", socket)
		},
	}
	return &rootActionClient{
		pluginID: pluginID, token: token,
		client: &http.Client{Transport: transport, Timeout: rootActionTimeout},
	}
}

// rootActionRequest / rootActionResponse / rootActionError 是通道 JSON 契约。
type rootActionRequest struct {
	ActionID string   `json:"action_id"`
	Args     []string `json:"args,omitempty"`
}

type rootActionResponse struct {
	Executed bool   `json:"executed"`
	ExitCode int    `json:"exit_code"`
	Stdout   string `json:"stdout"`
	Stderr   string `json:"stderr"`
	DurMS    int64  `json:"dur_ms"`
	Unit     string `json:"unit"`
}

type rootActionError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Hint    string `json:"hint"`
}

// Call 经内核执行一个声明过的 root 动作。
func (c *rootActionClient) Call(actionID string, args []string) ([]byte, int, error) {
	body, err := json.Marshal(rootActionRequest{ActionID: actionID, Args: args})
	if err != nil {
		return nil, -1, fmt.Errorf("序列化 root-action 请求失败：%w", err)
	}
	req, err := http.NewRequest(http.MethodPost,
		"http://kore/api/v1/plugins/"+c.pluginID+"/root-action", bytes.NewReader(body))
	if err != nil {
		return nil, -1, fmt.Errorf("构造 root-action 请求失败：%w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+c.token)
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, -1, fmt.Errorf("调用内核 root-action 失败：%w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return nil, -1, fmt.Errorf("读取 root-action 响应失败：%w", err)
	}
	if resp.StatusCode != http.StatusOK {
		var protocolErr rootActionError
		if json.Unmarshal(raw, &protocolErr) == nil && protocolErr.Code != "" {
			return nil, -1, &netop.ChannelError{
				Code: protocolErr.Code, Message: protocolErr.Message, Hint: protocolErr.Hint,
			}
		}
		return nil, -1, fmt.Errorf("内核 root-action 返回 HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var result rootActionResponse
	if err := json.Unmarshal(raw, &result); err != nil {
		return nil, -1, fmt.Errorf("解析 root-action 响应失败：%w", err)
	}
	stdout := []byte(result.Stdout)
	if result.ExitCode != 0 {
		detail := strings.TrimSpace(result.Stderr)
		if detail == "" {
			detail = strings.TrimSpace(result.Stdout)
		}
		return stdout, result.ExitCode, fmt.Errorf("命令退出码 %d: %s", result.ExitCode, detail)
	}
	return stdout, 0, nil
}

// rootActionFunc 在客户端可用时返回 netop 的调用面；nil 表示通道不可用。
func rootActionFunc() netop.RootActionFunc {
	client := newRootActionClient()
	if client == nil {
		return nil
	}
	return client.Call
}
