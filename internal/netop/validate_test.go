package netop

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/pengtang1024/kore/pkg/pluginapi"
)

// TestNetworkValidateCIDR 验证 CIDR 归一化与族/前缀判定。
func TestNetworkValidateCIDR(t *testing.T) {
	cases := []struct {
		value      string
		wantCIDR   string
		wantFamily string
		wantPrefix int
	}{
		{"192.168.1.50/24", "192.168.1.50/24", "ipv4", 24},
		{"192.168.1.50", "192.168.1.50/32", "ipv4", 32},
		{"2001:0db8:0000:0000:0000:0000:0000:0001/64", "2001:db8::1/64", "ipv6", 64},
		{"10.0.0.0/8", "10.0.0.0/8", "ipv4", 8},
	}
	for _, tc := range cases {
		result, message := validateNetworkRequest(networkValidateRequest{Kind: networkCheckCIDR, Value: tc.value})
		if message != "" {
			t.Fatalf("%q 校验失败: %s", tc.value, message)
		}
		if !result.Valid || result.Normalized != tc.wantCIDR || result.Family != tc.wantFamily || result.PrefixLen != tc.wantPrefix {
			t.Fatalf("%q 结果不符：%+v", tc.value, result)
		}
	}
}

// TestNetworkValidateCIDRRejects 验证非法 CIDR 被拒绝。
func TestNetworkValidateCIDRRejects(t *testing.T) {
	for _, value := range []string{"", "192.168.1.999/24", "999.1.1.1/24", "192.168.1.1/33", "192.168.1.1/-1", "not-an-ip/24", "2001:db8::1/129"} {
		if _, message := validateNetworkRequest(networkValidateRequest{Kind: networkCheckCIDR, Value: value}); message == "" {
			t.Fatalf("非法 CIDR %q 未被拒绝", value)
		}
	}
}

// TestNetworkValidateIface 验证网卡名校验。
func TestNetworkValidateIface(t *testing.T) {
	for _, name := range []string{"eth0", "enp5s0", "wlo1", "br-eddffeb46942", "lo", "veth1a2b3c@if5"} {
		result, message := validateNetworkRequest(networkValidateRequest{Kind: networkCheckIface, Value: name})
		if message != "" || result.Normalized != name {
			t.Fatalf("合法网卡名 %q 被拒（%s）或归一化错误（%q）", name, message, result.Normalized)
		}
	}
	for _, name := range []string{"", "a b", "eth0:1", "../etc", "名字", "this-is-too-long-interface-name"} {
		if _, message := validateNetworkRequest(networkValidateRequest{Kind: networkCheckIface, Value: name}); message == "" {
			t.Fatalf("非法网卡名 %q 未被拒绝", name)
		}
	}
}

// TestNetworkValidateDNS 验证 DNS 上游校验与去重。
func TestNetworkValidateDNS(t *testing.T) {
	result, message := validateNetworkRequest(networkValidateRequest{Kind: networkCheckDNS, Values: []string{"223.5.5.5", "223.6.6.6"}})
	if message != "" || len(result.Servers) != 2 {
		t.Fatalf("合法 DNS 被拒或数量错误：%s %v", message, result.Servers)
	}
	result, message = validateNetworkRequest(networkValidateRequest{Kind: networkCheckDNS, Values: []string{"223.5.5.5", "223.5.5.5"}})
	if message != "" || len(result.Servers) != 1 {
		t.Fatalf("去重失败：%s %v", message, result.Servers)
	}
	bad := [][]string{{"dns.google"}, {"127.0.0.1"}, {"::1"}, {}, {"1.1.1.1", "2.2.2.2", "3.3.3.3", "4.4.4.4", "5.5.5.5"}}
	for _, values := range bad {
		if _, message := validateNetworkRequest(networkValidateRequest{Kind: networkCheckDNS, Values: values}); message == "" {
			t.Fatalf("非法 DNS 列表 %v 未被拒绝", values)
		}
	}
}

// TestNetworkValidateGatewaySubnet 验证网关同网段判定。
func TestNetworkValidateGatewaySubnet(t *testing.T) {
	result, message := validateNetworkRequest(networkValidateRequest{Kind: networkCheckGateway, Value: "192.168.1.1", Address: "192.168.1.50/24"})
	if message != "" || !result.SameSubnet {
		t.Fatalf("同网段网关判定失败：%s %+v", message, result)
	}
	result, message = validateNetworkRequest(networkValidateRequest{Kind: networkCheckGateway, Value: "10.0.0.1", Address: "192.168.1.50/24"})
	if message != "" || result.SameSubnet {
		t.Fatalf("跨网段应由 same_subnet=false 表达：%s %+v", message, result)
	}
	if _, message := validateNetworkRequest(networkValidateRequest{Kind: networkCheckGateway, Value: "fe80::1", Address: "192.168.1.50/24"}); message == "" {
		t.Fatal("跨族网关未被拒绝")
	}
}

// TestNetworkValidateUnknownKind 验证未知校验类型被拒绝。
func TestNetworkValidateUnknownKind(t *testing.T) {
	if _, message := validateNetworkRequest(networkValidateRequest{Kind: "bogus", Value: "x"}); !strings.Contains(message, "cidr") {
		t.Fatalf("未知类型提示未列出支持项：%s", message)
	}
}

// TestValidateNetworkParams 验证方法入口的参数解析与错误码。
func TestValidateNetworkParams(t *testing.T) {
	params, _ := json.Marshal(networkValidateRequest{Kind: networkCheckCIDR, Value: "192.168.1.50/24"})
	result, perr := validateNetworkParams(params)
	if perr != nil {
		t.Fatalf("合法参数不应失败：%v", perr)
	}
	var parsed networkValidateResult
	if err := json.Unmarshal(result, &parsed); err != nil || !parsed.Valid || parsed.Normalized != "192.168.1.50/24" {
		t.Fatalf("结果不符：%s（err=%v）", result, err)
	}
	if _, perr := validateNetworkParams(json.RawMessage(`not-json`)); perr == nil || perr.Code != pluginapi.E_INVALID {
		t.Fatalf("坏 JSON 应返回 E_INVALID，实际 %v", perr)
	}
	if _, perr := validateNetworkParams(json.RawMessage(`{"kind":"cidr","value":"not-an-ip"}`)); perr == nil || perr.Code != pluginapi.E_INVALID {
		t.Fatalf("非法 CIDR 应返回 E_INVALID，实际 %v", perr)
	}
}
