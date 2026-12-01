# 网络管理插件（network）· 详细说明

> 状态: 0.1.0 · 归属: network 插件仓 · 更新: 2026-12-01

## 1. 这个插件解决什么问题

用户 2026-12-01 的纠偏：「**重点是管理，服务器管理！**」——24 个插件里有防火墙、有 DNS
记录管理，但**没有一块能看/改「这台机器的网络」**：网卡叫什么、IP 是多少、默认网关走哪个口、
系统 DNS 指向谁、哪些端口在监听、现在到底通不通。这些是服务器管理的基础盘，
面板没有它就只能让人去开 SSH 敲 `ip addr`。

本插件补的就是这一块，并把「改」这件事做安全：所有写操作先产出**可复核的执行计划**
（原值 → 新值 → 备份 → 应用 → 回读校验 → 回滚），并对可能切断管理连接的动作强制确认。

## 2. 能力面

| 方法 | 作用 | 类型 |
| --- | --- | --- |
| `network.ifaceList` | 网卡列表（name/MAC/state/MTU/IPv4+IPv6 CIDR/loopback/流量/是否管理网卡） | 只读 |
| `network.routeList` | 路由表（IPv4 + IPv6，默认路由置顶） | 只读 |
| `network.dnsGet` | 系统 DNS（resolved stub 与静态 resolv.conf 分流，读每链路真实上游） | 只读 |
| `network.portListen` | 监听端口（端口/协议/进程/地址/暴露面） | 只读 |
| `network.netStatus` | 连通性自检（网关邻居表 + DNS 解析 example.com + 外网 TCP:443） | 只读 |
| `network.changes` | 变更计划账本（最新在前） | 只读 |
| `network.ifaceSet` | 配置网卡地址（static IP/CIDR/网关/DNS） | **计划** |
| `network.ifaceUp` / `network.ifaceDown` | 启停网卡 | **计划** |
| `network.routeAdd` / `network.routeDelete` | 增删路由（含持久化选项） | **计划** |
| `network.dnsSet` | 改系统 DNS（白名单上游 + IP 校验） | **计划** |

「计划」的含义见 §4：**产出但不自动执行**。

## 3. 后端探测策略（按宿主实际情况，不假设）

| 优先级 | 后端 | 判据 | 持久化 |
| --- | --- | --- | --- |
| 1 | `netplan` | `/etc/netplan/*.yaml` 存在 + `netplan` 可执行 | ✅ 持久化真源 |
| 2 | `networkmanager` | `nmcli connection show` 有输出 | ✅ keyfile |
| 3 | `systemd-networkd` | `networkctl list` 有输出 | ✅ `.network` |
| 4 | `iproute2` | 只有 `ip` | ❌ 重启失效 |
| 5 | `none` | 连 `ip` 都没有 | ❌ 只报不可用 |

**为什么 netplan 排第一**：Ubuntu 上 netplan 与 NetworkManager 常同时存在，但 netplan 才是
持久化真源——`nmcli` 改的结果会被 `netplan apply` 覆盖。按真源排序，用户改完不会「下次
`netplan apply` 就漂移」。

## 4. 写动作当前为什么只出计划（诚实披露）

kore 内核的 root-action 受控命令形状表（ADR-0022）**只有 13 个命令**：
`nginx` `ufw` `iptables` `systemctl` `crontab` `chmod` `chown` `docker` `nft`
`resolvectl` `unbound-control` `dig` `fail2ban-client`。

**没有** `ip` / `nmcli` / `netplan` / `networkctl`。插件进程自己是低权 uid
（`kore-network`），既不能自己 sudo，也不许直接写 `/etc`（ADR-0018）。

因此写动作的诚实行为是：返回 `blocked: true` + 根因 + 打通路径 + **完整可粘贴的计划**，
而不是伪造成功。三种落地方式（按推荐顺序）：

1. 由 kore 侧按 ADR-0022 新增受控命令形状（`ip addr/route`、`nmcli connection modify`、
   `netplan apply`），发新 SDK 后本插件收窄 `requires_kore` 即可直接调用；
2. 用户手动执行计划里的 apply 步骤（每步都有完整命令与回读校验）；
3. systemd-networkd 场景可改走 `file_write` 类目写 `/etc/systemd/network/*.network`
   （需 ADR-0052 新增 category）。

## 5. 断网保护

| 动作 | 何时强制确认 | 判据 |
| --- | --- | --- |
| `ifaceDown` 管理网卡 | 恒强制 `confirm` | 见下方三级判据 |
| `ifaceSet` 改管理网卡地址 | 恒强制 `confirm` | 同上 |
| `routeDelete` 默认路由 | 恒强制 `confirm` | `dst=default` / `0.0.0.0/0` / `::/0` |
| 判不出管理网卡时 | 额外要求 `force=true` + `confirm` | 三级全失败 |

**管理网卡三级判据**（从严到宽，任一命中即停）：

1. `KORE_NETWORK_MANAGEMENT_IFACE` / `KORE_MANAGEMENT_IFACE` 环境变量显式指认
   （容器 / 跳板 / 带外管理场景下唯一可靠来源）；
2. `SSH_CONNECTION` 的第 3 字段（服务端 IP）匹配到持有该地址的网卡；
3. metric 最小的 IPv4 默认路由出接口。

**核心原则：判不出来 ≠ 不是管理口**。所以判不出时**不放宽**——任何 `ifaceDown`
都按 high 处理，`force` 是让用户显式承担风险，不是让系统假装安全。

## 6. 零侵入与回滚（ADR-0023）

- **备份落安装目录内**：`<KORE_STATE_DIR>/net-backups/<时间戳>/`。
  不往 `/etc` 塞 `.bak`——那是最常见的零侵入违规（`rm -rf <install>` 后备份残留）。
- **备份失败即中止**：不允许无备份改配置。
- **变更账本** `<KORE_STATE_DIR>/network-changes.jsonl`：0600、append-only、每行一条 JSON、
  写入后 `fsync`。字段与内核账本同口径（ts/summary/plugin/action/target/before/after/
  state/reversible/rollback_command/host_paths），`state` 恒为 `planned`——**账本不说谎**。
- **每个计划都有回滚命令**，且回滚步骤末尾带**回读校验**：只 `cp` 不重启/不核对等于没回滚。
- **`host_paths` 列出所有会被改写的宿主路径**（ADR-0023 §3.5 #3 的「用户批准变更」对象）。

## 7. 非 root / 权限降级

读面全部走非特权命令（`ip` / `ss` / `resolvectl` / 读 `/etc/resolv.conf`），不需要 root。
权限不足或命令缺失时**不伪成功**：

| 字段 | 内容 |
| --- | --- |
| `available` | `false` |
| `error` | 人话原因 |
| `error_code` | 机器码（`E_UNSUPPORTED` / `E_UPSTREAM` / `E_NEED_ROOT` …） |
| `hint` | 下一步怎么做（装什么包 / 改什么权限） |

**明确不做**：返回空列表冒充「没有网卡」、把权限错误映射成 `E_INVALID`、
只打一行 WARN 就继续。

## 8. 已知限制

| 限制 | 原因 | 影响 |
| --- | --- | --- |
| 端口进程列可能为空 | `ss -p` 低权下只看得到同 uid 进程 | `attributable=false` 时前端提示「不代表无人监听」 |
| `iproute2` 后端改动重启失效 | 无声明式网络管理器 | 计划里明确警告 + 给持久化替代方案 |
| 写动作不自动执行 | root-action 形状表缺命令（§4） | 返回完整计划，用户手工执行或等内核扩形状 |
| 网关可达性用邻居表而非 ICMP | ICMP 需 `CAP_NET_RAW`，且云 VPC 常丢 ICMP | 结果里 `method=neighbor` 明确标注探测方式 |
