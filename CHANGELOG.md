# Changelog

## 0.1.0 (2026-12-01)

### 新增（网络管理核心能力面）

用户 2026-12-01 纠偏「**重点是管理，服务器管理！**」：24 个插件里没有网络管理能力
（网卡/IP/路由/DNS 配置面全空白），是面板基础能力。本仓首次交付 12 个方法，覆盖
网卡、地址、路由、DNS、监听端口、连通性六块能力面。

- **feat(iface)**：`ifaceList` 解析 `ip -j addr` 为显式结构（name/MAC/state/MTU/IPv4+IPv6 CIDR/loopback/流量/是否管理网卡）；
  `ifaceSet` 生成地址配置计划（静态 IP/CIDR/网关/DNS，按 netplan / NetworkManager / systemd-networkd 探测后端）；
  `ifaceUp` / `ifaceDown` 启停网卡。
- **feat(route)**：`routeList` 解析 `ip -j route`（IPv4 + IPv6，默认路由置顶）；`routeAdd` / `routeDelete` 受控增删路由，
  含持久化选项（临时 vs 重启保留）。
- **feat(dns)**：`dnsGet` 读系统 DNS（`/etc/resolv.conf` 或 `resolvectl status` 的链路级上游，区分 resolved stub / 静态）；
  `dnsSet` 生成 DNS 变更计划（白名单上游 + IP 校验，拒绝回环/主机名）。
- **feat(port)**：`portListen` 监听端口总览（端口/协议/进程/地址/暴露面），低权下诚实标注进程列不完整。
- **feat(status)**：`netStatus` 连通性摘要（默认网关可达性、DNS 解析 `example.com`、外网 TCP 连通性）。
- **feat(changes)**：`changes` 读取插件侧的宿主变更计划账本（`network-changes.jsonl`，0600 + append-only + fsync）。

### 断网保护与零侵入

- **断网保护**：`ifaceDown` 管理网卡、`ifaceSet` 改管理网卡地址、`routeDelete` 删默认路由，三者都必须
  `confirm` 令牌；判不出管理网卡时（容器/跳板/带外）额外要求 `force=true`。三级判据：
  SSH_CONNECTION 服务端地址 → 最小 metric 默认路由 → `KORE_NETWORK_MANAGEMENT_IFACE` 显式指认。
- **零侵入（ADR-0023）**：备份落在安装目录内 `<KORE_STATE_DIR>/net-backups/`，不往 `/etc` 塞 `.bak`；
  变更账本落在插件状态目录；`host_paths` 显式列出所有会被改写的宿主路径。
- **诚实降级**：非 root 或命令缺失时 `available=false` + 人话 error + 机器码 error_code + hint，不伪成功。

### 诚实披露（架构约束，不掩盖）

- **写动作当前不自动执行**：kore 内核 root-action 受控形状表（ADR-0022）不含 `ip` / `nmcli` /
  `netplan` / `networkctl`，写动作无法经提权通道落地。本仓写方法返回 `blocked:true` 的完整计划
  （原值→新值→备份→应用→回读→回滚 + 可粘贴命令），打通需要 kore 侧按 ADR-0022 新增受控形状并发新 SDK。
- **读面全真**：网卡/路由/DNS/端口/连通性都是真实探测，非占位。

### 已知限制

- 端口进程归属在低权下只能看到同 uid 进程（`ss -p` 的既有限制），`attributable=false` 时前端提示。
- `iproute2` 后端（无声明式网络管理器）的改动重启即失效，计划里明确警告。
