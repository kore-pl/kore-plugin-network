# kore-plugin-network

语言：[简体中文](docs/DETAIL.md) · [English](docs/DETAIL.en.md)
kore 的网络管理插件：**网卡 / 地址 / 路由 / DNS / 监听端口 / 连通性**的读取与配置计划。

读面直接 exec 非特权命令（`ip` / `ss` / `resolvectl`），由插件进程以自己的低权 uid 执行；
写面产出完整可复核的执行计划（原值 → 新值 → 备份 → 应用 → 回读 → 回滚），并做断网保护。

> **执行面（0.2.0）**：kore HEAD（pluginapi v0.5.0）已为 `ip addr replace|add`、
> `ip route add|replace|del`、`ip link set dev <iface> up|down` 提供 Tail。写动作在显式
> `apply=true` 时**优先经内核 root-action 通道执行**，执行后回读 `ip -j addr/route show`，
> 回读不符即记 failed；插件进程不自行 sudo、不改 `/etc`。`route add` 的无网关/带 metric
> 组合、`route del` 的 via/metric 不在形状内，会如实返回 `E_UNSUPPORTED`。
> `dnsSet` 仍是计划/`E_UNSUPPORTED`：`resolvectl dns` 的 iface 在声明 argv，运行期 iface 传不进去。
> **读面全真**：网卡、路由、DNS、监听端口、连通性都是真实探测，不是占位数据。

## 协议方法（kore.plugin.v1）

| 方法 | 入参 | 结果 | 类型 |
| --- | --- | --- | --- |
| `kore.ping` | `{}` | `{status,uptime_s,goroutines,rss_kb}` | — |
| `kore.reload` | `{}` | `{ok:true,config_digest}` | — |
| `kore.shutdown` | `{}` | `{ok:true}`，随后优雅退出 | — |
| `network.config.get` | `{}` | `{schema,values,source}` | 配置 |
| `network.config.set` | `{management_iface?}` | `{ok,source}` | 配置 |
| `network.ifaceList` | `{}` | `{backend,backend_detail,ifaces[],count,management_iface,management_source,available,error,...}` | 只读 |
| `network.ifaceSet` | `{iface,address,gateway?,dns?,confirm?,force?,dry_run?}` | `{plan{...},journal_recorded,warnings[]}` | 计划 |
| `network.ifaceUp` | `{iface,confirm?,force?,dry_run?}` | 同上 | 计划 |
| `network.ifaceDown` | `{iface,confirm?,force?,dry_run?}` | 同上（高风险） | 计划 |
| `network.routeList` | `{}` | `{routes[],count,truncated,defaults[],available,error,...}` | 只读 |
| `network.routeAdd` | `{dst,gateway?,dev,metric?,persistent?,confirm?,dry_run?}` | `{plan,...}` | 计划 |
| `network.routeDelete` | `{dst,gateway?,dev?,metric?,confirm?,dry_run?}` | `{plan,...}` | 计划 |
| `network.dnsGet` | `{}` | `{state{source,nameservers,search,resolved_upstreams,...},available,error,...}` | 只读 |
| `network.dnsSet` | `{servers[],search?,confirm?,dry_run?}` | `{plan,warnings[]}` | 计划 |
| `network.portListen` | `{}` | `{listeners[],count,truncated,exposed_count,attributable,available,...}` | 只读 |
| `network.netStatus` | `{}` | `{checks[],healthy,degraded,failed,management_iface,summary,available,...}` | 只读 |
| `network.changes` | `{limit?}` | `{entries[],count,journal_path,available,note}` | 只读 |

方法名同时接受 `network.<verb>` 与裸 `<verb>`。未知方法返回 `E_NOTFOUND`。

### 后端探测策略（按宿主实际情况，不假设）

| 优先级 | 后端 | 判据 | 持久化能力 |
| --- | --- | --- | --- |
| 1 | `netplan` | `/etc/netplan/*.yaml` 存在且 `netplan` 可执行 | ✅ 持久化真源（Ubuntu 默认；它会渲染给 NM 或 networkd） |
| 2 | `networkmanager` | `nmcli connection show` 有输出 | ✅ 持久化（keyfile） |
| 3 | `systemd-networkd` | `networkctl list` 有输出 | ✅ 持久化（`.network` 文件） |
| 4 | `iproute2` | 只有 `ip` | ❌ 运行期有效、重启失效 |
| 5 | `none` | 连 `ip` 都没有 | ❌ 只报不可用 |

**为什么 netplan 排第一**：Ubuntu 上 netplan 与 NetworkManager 常同时存在，但 netplan 才是
持久化真源——`nmcli` 改的结果会被 `netplan apply` 覆盖。面板按真源给建议，否则用户改完
"看起来生效"，下次 `netplan apply` 就漂移了。

### 断网保护（高危动作的硬门）

| 动作 | 判据 | 门 |
| --- | --- | --- |
| `ifaceDown` 管理网卡 | SSH_CONNECTION 服务端地址 / 最小 metric 默认路由 / `KORE_NETWORK_MANAGEMENT_IFACE` | **拒绝**，除非 `force=true` + `confirm` |
| `ifaceSet` 改管理网卡地址 | 同上 | **拒绝**，除非 `confirm` |
| 判不出管理网卡 | 以上三级都失败 | 任何 `ifaceDown` 都按 high 处理，要求 `force=true` + `confirm` |
| `routeDelete` 默认路由 | `dst=default` / `0.0.0.0/0` / `::/0` | **拒绝**，除非 `confirm` |
| `dnsSet` | 恒 medium | 不改 `/etc/resolv.conf` 前必先备份并给回滚命令 |

**"判不出来"不等于"不是管理口"**：容器、跳板机、带外管理场景下自动探测会失效，
所以判不出时**不放宽**（`force` 是让用户显式承担风险，不是让系统假装安全）。

### 零侵入与回滚（ADR-0023）

- **备份落在安装目录内**：`<KORE_STATE_DIR>/net-backups/<时间戳>/`，不往 `/etc` 塞 `.bak`
  （`rm -rf <install>` 时一起消失）。
- **变更账本 `<KORE_STATE_DIR>/network-changes.jsonl`**（0600、append-only、fsync、每行一条 JSON）：
  记录 `ts/summary/plugin/action/target/before/after/state/reversible/rollback_command/host_paths`。
  `state` 恒为 `planned`（当前版本写动作不执行）——**账本不说谎**。
- **每个计划都有 `rollback_command`**，并且回滚步骤末尾带**回读校验命令**：只 `cp` 不重启/不核对
  等于没回滚。
- **`host_paths` 列出所有会被改写的宿主路径**（ADR-0023 §3.5 #3 的"用户批准变更"对象）。

### 非 root / 权限降级

读面全部走非特权命令，不需要 root。权限不足时**不伪成功**：
`available=false` + `error`（人话）+ `error_code`（机器码）+ `hint`（下一步怎么做）。
**不做**：返回空列表冒充"没有网卡"、把权限错误映射成 `E_INVALID`、在日志里打一行 WARN 就继续。

<!-- oss:begin -->
## 开源与贡献

[![CI](https://github.com/kore-pl/kore-plugin-network/actions/workflows/ci.yml/badge.svg)](https://github.com/kore-pl/kore-plugin-network/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Go 1.26](https://img.shields.io/badge/Go-1.26-00ADD8?logo=go&logoColor=white)](go.mod)

本仓库是 **kore** 的「网络管理插件」（id `network`），独立仓库、独立版本线、独立 CI：GitHub Actions 只手动触发（`workflow_dispatch`），按版本 tag 自动触发在 Gitea Actions（`.gitea/workflows/ci.yml`，push `v*` + 手动）。内核与协议见 [kore](https://github.com/kore-pl/kore)。

- **许可**：MIT（inbound = outbound，不要求 CLA）；提交用 `git commit -s` 签 DCO。
- **贡献**：[CONTRIBUTING.md](CONTRIBUTING.md)（构建、门禁、发版、边界）。
- **安全**：[SECURITY.md](SECURITY.md)——漏洞不要开公开 issue。
- **行为准则**：[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)。
- **兼容性**：`protocol: kore.plugin.v1` · `requires_kore: >=0.1.0 <0.2.0` · `lifecycle: lazy` · 深度等级 `production`。
- **验证方式**：本地 `make check` 优先（GitHub CI 只手动触发，Gitea CI 按版本 tag 触发；发布前 `make dist` 连跑两次核对 sha 一致）。
- **发布产物**：`make dist` → `dist/network-0.1.0.tar.gz` + `.sha256`（位级可复现，连跑两次 sha 相同）。
- **相关仓库**：[索引 kore-plugins](https://github.com/kore-pl/kore-plugins) · [协议文档](https://github.com/kore-pl/kore/blob/main/docs/PLUGIN-PROTOCOL.md) · [SDK 指南](https://github.com/kore-pl/kore/blob/main/docs/PLUGIN-SDK.md)

<!-- oss:end -->
