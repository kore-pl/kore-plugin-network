// Package netop 实现 network 插件的执行面：网卡/地址/路由/DNS/监听端口/连通性的
// 探测与配置计划。
//
// 边界（ADR-0018 / ADR-0023）：
//   - **读面直接 exec**：`ip` / `ss` / `getent` / `resolvectl status` 都是非特权命令，
//     由插件进程以自己的低权 uid 执行（`kore-network`），不经提权通道、不写宿主文件。
//   - **写面只产出计划**：改地址、改路由、改 DNS 需要 CAP_NET_ADMIN + 写 /etc，
//     插件进程永不自行提权。当前 kore 内核的 root-action 受控形状表（ADR-0022）
//     只有 13 个命令（nginx/ufw/iptables/systemctl/crontab/chmod/chown/docker/nft/
//     resolvectl/unbound-control/dig/fail2ban-client），**没有 `ip` / `nmcli` /
//     `netplan` / `networkctl`**——因此写动作在本版本无法经提权通道落地。
//     正确行为是**诚实失败**：返回 E_UNSUPPORTED + 可读下一步 + 完整可复核的执行计划
//     （原值/新值/备份/apply/回读校验/回滚），绝不伪成功、绝不在插件进程里自行 sudo。
//   - **零侵入**：本包不写任何安装目录外的文件；写面计划只落在 `KORE_STATE_DIR`
//     （安装目录内），并在计划里标注哪些路径属于「需用户批准的宿主变更」。
package netop

// 后端常量：按宿主实际情况探测，不假设。
const (
	// BackendNetplan 表示 netplan（Ubuntu 系，渲染到 systemd-networkd 或 NetworkManager）。
	BackendNetplan = "netplan"
	// BackendNetworkManager 表示 NetworkManager（nmcli）。
	BackendNetworkManager = "networkmanager"
	// BackendNetworkd 表示 systemd-networkd（networkctl）。
	BackendNetworkd = "systemd-networkd"
	// BackendIfaceDirect 表示只有 iproute2（`ip`），没有声明式网络管理器。
	BackendIfaceDirect = "iproute2"
	// BackendNone 表示连 iproute2 都没有（非 Linux 或极简镜像）。
	BackendNone = "none"
)

// 网卡状态（来自 `ip -j addr` 的 operstate，归一为有限枚举 + unknown 兜底）。
const (
	IfaceStateUp      = "up"
	IfaceStateDown    = "down"
	IfaceStateUnknown = "unknown"
)

// 地址族。
const (
	FamilyIPv4 = "ipv4"
	FamilyIPv6 = "ipv6"
)

// 路由类型（来自 `ip -j route` 的 type 字段；缺省为 unicast）。
const (
	RouteTypeUnicast   = "unicast"
	RouteTypeLocal     = "local"
	RouteTypeBroadcast = "broadcast"
	RouteTypeBlackhole = "blackhole"
	RouteTypeUnreach   = "unreachable"
)

// DNS 配置来源。
const (
	DNSSourceResolved = "systemd-resolved" // /etc/resolv.conf 是 resolved 的 stub
	DNSSourceStatic   = "static"           // 静态 /etc/resolv.conf
	DNSSourceUnknown  = "unknown"
)

// 连通性探测方式（结果里回显，便于判断降级）。
const (
	ProbeMethodICMP     = "icmp"
	ProbeMethodNeighbor = "neighbor" // `ip neigh`：无 CAP_NET_RAW 时的替代信号
	ProbeMethodTCP      = "tcp"
	ProbeMethodDNS      = "dns"
	ProbeMethodNone     = "none"
)

// 变更账本条目状态。planned = 只产出计划（未执行）；applied 留给未来提权通道打通后。
const (
	ChangeStatePlanned = "planned"
	ChangeStateApplied = "applied"
	ChangeStateFailed  = "failed"
)

// 风险等级：写动作对管理通道的影响。
const (
	RiskNone   = "none"
	RiskLow    = "low"
	RiskMedium = "medium"
	RiskHigh   = "high" // 可能切断当前管理连接
)

// 能力与协议常量。
const (
	// CapabilityAdmin 是写方法要求的能力（与 info.json 声明一致）。
	CapabilityAdmin = "system:admin"
	// CapabilityRead 是只读方法要求的能力。
	CapabilityRead = "system:read"
	// CodeNeedRoot 是 ADR-0018 的机器可读错误码（pluginapi v0.1.4 已含，这里显式引用
	// 常量值以便测试在不 import 协议包时也能断言）。
	CodeNeedRoot = "E_NEED_ROOT"
)

// 校验边界。
const (
	// maxIfaceNameLen 是 Linux IFNAMSIZ-1。
	maxIfaceNameLen = 15
	// maxDNSUpstreams 是允许配置的 DNS 上游上限（resolv.conf 与 resolvectl 都能接受，
	// 但没有必要让配置面无限长）。
	maxDNSUpstreams = 4
	// maxRoutes 是 route.list 返回的条目上限（防超大路由表把帧撑爆）。
	maxRoutes = 2000
	// maxListeners 是 port.listen 返回的条目上限。
	maxListeners = 2000
	// maxAddrPerIface 是单网卡地址条数上限。
	maxAddrPerIface = 64
	// maxIfaceList 是网卡条数上限。
	maxIfaceList = 256
)

// IfaceAddr 是网卡上的一个地址。
//
// 不返回 "地址字符串数组"：面板要展示 CIDR、要判断是否 loopback、要区分族，
// 显式结构比让前端自己切字符串可靠（G-24：禁 any/object 逃逸）。
type IfaceAddr struct {
	// Family 是 ipv4 / ipv6。
	Family string `json:"family"`
	// Address 是不带前缀的地址（如 192.168.1.34）。
	Address string `json:"address"`
	// PrefixLen 是前缀长度（IPv4 0–32，IPv6 0–128）。
	PrefixLen int `json:"prefix_len"`
	// CIDR 是 "地址/前缀" 形式（如 192.168.1.34/24）。
	CIDR string `json:"cidr"`
	// Scope 是内核作用域（global / link / host）。
	Scope string `json:"scope"`
	// Label 是该地址的标签（通常等于网卡名；lo 上是 lo）。
	Label string `json:"label"`
	// Dynamic 表示地址由 DHCP / SLAAC 动态获得（valid_life_time 非无限且非 static）。
	Dynamic bool `json:"dynamic"`
}

// Iface 是一张网卡。
type Iface struct {
	// Name 是网卡名（内核 ifname）。
	Name string `json:"name"`
	// Index 是内核 ifindex。
	Index int `json:"index"`
	// MAC 是链路层地址（虚拟网卡可能为空）。
	MAC string `json:"mac"`
	// State 是归一后的 up / down / unknown（来自 operstate，不用 admin flags——
	// flags 里的 UP 只表示管理员已启用，不代表链路可用）。
	State string `json:"state"`
	// OperState 是内核原始 operstate（UP / DOWN / UNKNOWN / DORMANT / LOWERLAYERDOWN …），
	// 保留原值便于排障：虚拟网卡常报 UNKNOWN，归一成 up 会掩盖这一点。
	OperState string `json:"oper_state"`
	// MTU 是最大传输单元。
	MTU int `json:"mtu"`
	// Loopback 表示是否回环网卡。
	Loopback bool `json:"loopback"`
	// LinkType 是内核 link_type（ether / loopback / none）。
	LinkType string `json:"link_type"`
	// Flags 是内核 flags（UP / BROADCAST / MULTICAST / LOOPBACK / LOWER_UP …）。
	Flags []string `json:"flags"`
	// Addrs 是该网的地址列表（IPv4 + IPv6）。
	Addrs []IfaceAddr `json:"addrs"`
	// IPv4 / IPv6 是按族过滤后的可读地址串（前端表格直接用，避免每次遍历）。
	IPv4 []string `json:"ipv4"`
	IPv6 []string `json:"ipv6"`
	// Gateway 是该网卡承担的默认网关（来自默认路由表；无则空串）。
	Gateway string `json:"gateway"`
	// DefaultRoute 表示该网卡承担默认路由。
	DefaultRoute bool `json:"default_route"`
	// Management 表示这是当前管理通道（SSH / 面板）所在网卡；
	// true 时前端必须显示「改这张卡可能失联」的强提示。
	Management bool `json:"management"`
	// Traffic 是收发字节数（来自 /sys/class/net/<name>/statistics，读不到时为 null）。
	Traffic *IfaceTraffic `json:"traffic"`
}

// IfaceTraffic 是网卡的累计流量计数（只读 sysfs，不需要 root）。
type IfaceTraffic struct {
	RxBytes   int64 `json:"rx_bytes"`
	TxBytes   int64 `json:"tx_bytes"`
	RxPackets int64 `json:"rx_packets"`
	TxPackets int64 `json:"tx_packets"`
	// RxErrors / TxErrors 非零通常意味着链路问题，面板要能看见。
	RxErrors int64 `json:"rx_errors"`
	TxErrors int64 `json:"tx_errors"`
}

// IfaceListResult 是 network.ifaceList 的结果。
type IfaceListResult struct {
	// Backend 是探测到的网络管理器后端（只影响「改配置走哪种持久化」的提示）。
	Backend string `json:"backend"`
	// BackendDetail 是后端探测的可读说明（哪个二进制在哪）。
	BackendDetail string `json:"backend_detail"`
	// Ifaces 是网卡列表（回环网卡在列表**末尾**，默认排序把可操作网卡放前面）。
	Ifaces []Iface `json:"ifaces"`
	// Count 是网卡总数。
	Count int `json:"count"`
	// ManagementIface 是当前管理通道所在网卡（探测不到为空串）。
	ManagementIface string `json:"management_iface"`
	// ManagementSource 是判定依据：ssh_connection / default_route / unknown。
	ManagementSource string `json:"management_source"`
	// Error / ErrorCode / Hint 是探测降级信息：**不返回协议错误**，
	// 而是 available=false + 可操作原因（与 firewall.status 同口径，UI 渲染成
	// 「不可用 + 原因」而不是「0 张网卡」）。
	Available bool   `json:"available"`
	Error     string `json:"error"`
	ErrorCode string `json:"error_code,omitempty"`
	Hint      string `json:"hint,omitempty"`
}

// Route 是一条路由。
type Route struct {
	// Dst 是目标网段（默认路由为 "default"）。
	Dst string `json:"dst"`
	// Gateway 是下一跳（直连路由为空）。
	Gateway string `json:"gateway"`
	// Dev 是出接口。
	Dev string `json:"dev"`
	// PrefSrc 是内核选定的源地址。
	PrefSrc string `json:"pref_src"`
	// Protocol 是路由来源（dhcp / kernel / static / ra / boot …）。
	Protocol string `json:"protocol"`
	// Scope 是作用域（global / link / host）。
	Scope string `json:"scope"`
	// Metric 是度量值（越小优先级越高）。
	Metric int `json:"metric"`
	// Type 是路由类型（unicast / local / blackhole …）。
	Type string `json:"type"`
	// Flags 是内核 flags（linkdown 等）。
	Flags []string `json:"flags"`
	// Default 表示这是默认路由。
	Default bool `json:"default"`
	// Family 是 ipv4 / ipv6。
	Family string `json:"family"`
}

// RouteListResult 是 network.routeList 的结果。
type RouteListResult struct {
	Routes []Route `json:"routes"`
	Count  int     `json:"count"`
	// Truncated 表示路由表超过上限被截断（诚实标注，不静默丢数据）。
	Truncated bool `json:"truncated"`
	// Defaults 是默认路由清单（前端置顶展示，删默认路由是高风险动作）。
	Defaults  []Route `json:"defaults"`
	Available bool    `json:"available"`
	Error     string  `json:"error"`
	ErrorCode string  `json:"error_code,omitempty"`
	Hint      string  `json:"hint,omitempty"`
}

// DNSState 是系统 DNS 的当前状态。
type DNSState struct {
	// Source 是配置来源：systemd-resolved / static / unknown。
	Source string `json:"source"`
	// ResolvConfPath 是实际读取的路径（探测到符号链接时给解析后的真身）。
	ResolvConfPath string `json:"resolv_conf_path"`
	// Nameservers 是 /etc/resolv.conf 里的 nameserver。
	Nameservers []string `json:"nameservers"`
	// Search 是 search 域。
	Search []string `json:"search"`
	// Options 是 options 行（edns0 / trust-ad …）。
	Options []string `json:"options"`
	// ResolvedUpstreams 是 resolvectl 报告的每链路真实上游（resolved 模式下才可信）。
	ResolvedUpstreams []DNSUpstream `json:"resolved_upstreams"`
	// ResolvedRunning 表示 systemd-resolved 正在运行。
	ResolvedRunning bool `json:"resolved_running"`
	// Warnings 是解析过程中的可读告警（例如 stub 模式下 resolv.conf 不反映真实上游）。
	Warnings []string `json:"warnings"`
}

// DNSUpstream 是一条链路级 DNS 上游。
type DNSUpstream struct {
	Link string `json:"link"`
	// Servers 是该链路的 DNS 服务器。
	Servers []string `json:"servers"`
	// Current 是当前首选服务器。
	Current string `json:"current"`
	// DefaultRoute 表示该链路承担默认 DNS 路由。
	DefaultRoute bool `json:"default_route"`
}

// DNSGetResult 是 network.dnsGet 的结果。
type DNSGetResult struct {
	State     DNSState `json:"state"`
	Available bool     `json:"available"`
	Error     string   `json:"error"`
	ErrorCode string   `json:"error_code,omitempty"`
	Hint      string   `json:"hint,omitempty"`
}

// Listener 是一条监听记录。
type Listener struct {
	// Port 是监听端口。
	Port int `json:"port"`
	// Proto 是 tcp / udp。
	Proto string `json:"proto"`
	// Address 是监听地址（0.0.0.0 / :: / 127.0.0.1 / 具体地址）。
	Address string `json:"address"`
	// Scope 是暴露面：any（0.0.0.0/::）/ loopback / specific。
	Scope string `json:"scope"`
	// Iface 是地址归属的网卡名（能判定的情况下）。
	Iface string `json:"iface"`
	// Process 是进程名（低权下可能为空——只能看到同 uid 进程）。
	Process string `json:"process"`
	// PID 是进程号（同上，可能为 0）。
	PID int `json:"pid"`
	// Exposed 表示监听在全地址（对外可达），面板要优先展示这类。
	Exposed bool `json:"exposed"`
}

// PortListenResult 是 network.portListen 的结果。
type PortListenResult struct {
	Listeners []Listener `json:"listeners"`
	Count     int        `json:"count"`
	Truncated bool       `json:"truncated"`
	// ExposedCount 是监听全地址（0.0.0.0 / ::）的条数——「对公网暴露面」。
	ExposedCount int `json:"exposed_count"`
	// Attributable 表示能否看到进程归属：低权进程只能看到同 uid 的进程，
	// false 时前端必须提示「进程列不完整」，不能把空进程当成「无人监听」。
	Attributable bool   `json:"attributable"`
	Available    bool   `json:"available"`
	Error        string `json:"error"`
	ErrorCode    string `json:"error_code,omitempty"`
	Hint         string `json:"hint,omitempty"`
}

// CheckResult 是单条连通性探测的结果。
type CheckResult struct {
	// Name 是探测项标识：gateway / dns / internet。
	Name string `json:"name"`
	// Label 是中文标签（前端直接展示）。
	Label string `json:"label"`
	// OK 表示探测成功。
	OK bool `json:"ok"`
	// Method 是实际使用的探测方式（icmp / neighbor / tcp / dns / none）。
	Method string `json:"method"`
	// Target 是探测目标（网关地址 / example.com / example.com:443）。
	Target string `json:"target"`
	// LatencyMS 是耗时（毫秒，探测失败时为 -1）。
	LatencyMS int64 `json:"latency_ms"`
	// Detail 是可读结果说明（失败原因或降级说明）。
	Detail string `json:"detail"`
}

// NetStatusResult 是 network.netStatus 的结果。
type NetStatusResult struct {
	Checks []CheckResult `json:"checks"`
	// Healthy / Degraded / Failed 是三项计数，前端一次渲染摘要。
	Healthy  int `json:"healthy"`
	Degraded int `json:"degraded"`
	Failed   int `json:"failed"`
	// ManagementIface 是当前管理网卡（探测不到为空串）。
	ManagementIface  string `json:"management_iface"`
	ManagementSource string `json:"management_source"`
	// Summary 是一句话结论。
	Summary   string `json:"summary"`
	Available bool   `json:"available"`
	Error     string `json:"error"`
	ErrorCode string `json:"error_code,omitempty"`
	Hint      string `json:"hint,omitempty"`
}

// PlanStep 是执行计划里的一步：给人看的命令 + 说明 + 结构化 argv。
//
// 计划不是装饰：用户要能照着它在宿主上复核/手工执行，所以每条命令都是
// **完整可粘贴的 argv 拼接**（不含 shell 元字符），并且注明是否需要 root。
type PlanStep struct {
	// Phase 是阶段：backup / apply / verify / rollback。
	Phase string `json:"phase"`
	// Command 是可读命令（空格拼接的 argv；参数已按 POSIX 单引号转义）。
	Command string `json:"command"`
	// Argv 是该步的**结构化** argv（不含 shell 引号）。
	//
	// 为什么计划要带 argv 而不只是可读命令行：仅凭字符串无法判断这条命令
	// 是否落在内核受控形状内，也无法在真机上安全执行（要重新切分字符串，
	// 引号/空格立刻失真）。结构化 argv 让「形状对齐测试」与「真机验证执行」
	// 用同一份数据，避免两套表示漂移。
	// 空数组表示该步不是可执行 argv（例如注释型步骤、多命令组合步骤）。
	Argv []string `json:"argv,omitempty"`
	// RootActionID 是该步对应的内核 root-action 动作 id（空表示形状层不可表达，
	// 只能 root 直跑或手工执行）。
	RootActionID string `json:"root_action_id,omitempty"`
	// RootArgs 是传给 root-action 的受控追加参数（落在该动作的 Tail 上）。
	RootArgs []string `json:"root_args,omitempty"`
	// NeedsRoot 表示该步需要 root。
	NeedsRoot bool `json:"needs_root"`
	// Note 是这一步做什么 / 失败了怎么办。
	Note string `json:"note"`
}

// ChangePlan 是一次写操作的完整执行计划（原值 → 新值 → 备份 → 应用 → 回读 → 回滚）。
//
// 为什么计划本身就是交付物：当前内核提权通道的命令形状表没有 `ip`/`nmcli`/`netplan`
// （ADR-0022），写动作无法执行。与其假装成功，不如把「本该怎么做、怎么验、怎么退」
// 完整交给用户，并在 detail 里说明为什么不能自动执行、需要什么才能打通。
type ChangePlan struct {
	// Action 是动作标识（iface.set / iface.down / route.add / route.delete / dns.set）。
	Action string `json:"action"`
	// Backend 是本次计划采用的持久化后端。
	Backend string `json:"backend"`
	// Target 是影响对象（网卡名 / 路由目标 / resolv.conf 路径）。
	Target string `json:"target"`
	// Before / After 是原值与新值的人话描述（账本与确认框的第一屏）。
	Before string `json:"before"`
	After  string `json:"after"`
	// BackupPath 是备份文件路径（后端配置文件的原件备份；目录在安装目录内）。
	BackupPath string `json:"backup_path"`
	// WritesHost 表示本计划会改安装目录外的宿主状态（ADR-0023 §3.5 #3）。
	WritesHost bool `json:"writes_host"`
	// HostPaths 是会被改写的宿主路径清单（用户批准变更的对象）。
	HostPaths []string `json:"host_paths"`
	// Risk 是风险等级；RiskHigh 时必须强确认。
	Risk string `json:"risk"`
	// RiskReason 是风险原因的人话说明。
	RiskReason string `json:"risk_reason"`
	// BreaksManagement 表示该操作可能切断当前管理通道。
	BreaksManagement bool `json:"breaks_management"`
	// RequiresConfirm 表示执行前必须带一次性 confirm 令牌。
	RequiresConfirm bool `json:"requires_confirm"`
	// RollbackCommand 是可读的回滚命令（必须有；没有回滚方式的写动作不允许进计划）。
	RollbackCommand string `json:"rollback_command"`
	// Steps 是按阶段排列的执行步骤。
	Steps []PlanStep `json:"steps"`
	// Blocked 表示计划无法执行（提权通道缺形状）。
	Blocked bool `json:"blocked"`
	// BlockedReason 是不可执行的原因（机器码 + 人话）。
	BlockedReason string `json:"blocked_reason"`
	// UnblockHint 是打通它需要什么（给人话，不承诺"马上支持"）。
	UnblockHint string `json:"unblock_hint"`
	// Mode 是本次是「只出计划」还是「真执行」：plan / apply。
	Mode string `json:"mode"`
	// KernelShape 描述本动作在内核受控形状表里的对齐情况（见 shape.go）。
	KernelShape KernelShapeStatus `json:"kernel_shape"`
	// Execution 是真实执行的结果与回读证据（Mode=plan 时 Attempted=false）。
	Execution ExecutionResult `json:"execution"`
}

// 计划模式。
const (
	// PlanModePlan 只产计划，不执行（默认）。
	PlanModePlan = "plan"
	// PlanModeApply 真实执行并回读校验。
	PlanModeApply = "apply"
)

// KernelShapeStatus 是一个动作与内核受控形状表（ADR-0022 / ADR-0073）的对齐结论。
//
// 为什么要把它放进结果：写动作能不能落地，唯一判据是「内核是否接受这条 argv 形状」。
// 把它显式化之后，面板与运维看到的不是一句笼统的 E_UNSUPPORTED，而是
// 「形状存在但无 Tail 追加面」/「形状根本不存在」这种可执行结论。
type KernelShapeStatus struct {
	// Command 是形状表里的命令名（ip / nmcli / resolvectl / netplan / networkctl）。
	Command string `json:"command"`
	// Statement 是本动作需要的那条语句（如 `addr replace <cidr> dev <iface>`）。
	Statement string `json:"statement"`
	// ShapeExists 表示该形状在当前内核里存在。
	ShapeExists bool `json:"shape_exists"`
	// ShapeAcceptsValues 表示该形状能否接收**运行时目标值**（即是否带 Tail 追加面，
	// 或参数位本来就允许任意合法值）。
	ShapeAcceptsValues bool `json:"shape_accepts_values"`
	// Conclusion 是人话结论。
	Conclusion string `json:"conclusion"`
}

// ExecutedStep 是真实执行过的一步的证据。
type ExecutedStep struct {
	Phase string `json:"phase"`
	// Argv 是实际执行的 argv（与计划的 PlanStep.Argv 同源，可逐字核对）。
	Argv []string `json:"argv"`
	// ExitCode 是真实退出码。
	ExitCode int `json:"exit_code"`
	// Stdout / Stderr 是截断后的输出（排障用）。
	Stdout string `json:"stdout,omitempty"`
	Stderr string `json:"stderr,omitempty"`
	// Error 非空表示该步失败。
	Error string `json:"error,omitempty"`
}

// ExecutionResult 是一次真实执行的完整证据。
//
// 判据：Applied 只有在 apply 步退出 0 **且** 回读确认生效时才是 true。
// "命令退出 0" 不等于 "配置生效"——例如 `ip addr add` 在地址已存在时报
// "File exists"（非 0），而 `ip addr replace` 可能成功但被后端覆盖。
type ExecutionResult struct {
	// Attempted 表示是否真的尝试执行（Mode=plan 时恒为 false）。
	Attempted bool `json:"attempted"`
	// Applied 表示执行成功且回读确认生效。
	Applied bool `json:"applied"`
	// Verified 表示回读校验通过。
	Verified bool `json:"verified"`
	// Steps 是逐步执行证据（含失败步）。
	Steps []ExecutedStep `json:"steps"`
	// ReadBack 是回读的原始输出（`ip -j addr show dev X` 等）。
	ReadBack string `json:"read_back,omitempty"`
	// Error / ErrorCode 是失败原因。
	Error     string `json:"error,omitempty"`
	ErrorCode string `json:"error_code,omitempty"`
	// Hint 是失败后的可操作建议。
	Hint string `json:"hint,omitempty"`
}

// ChangeEntry 是一条「用户批准的宿主变更」账本记录（ADR-0023 §3.4 / §3.5 #3）。
//
// 与内核 `<state>/changes.jsonl` 同字段口径，但落在**插件自己的**状态目录
// （`KORE_STATE_DIR`，安装目录内 → 零侵入），因为写动作当前不经内核 root-action。
// 提权通道打通后应改为声明 `writes_host=true` + `purge_op` 走内核统一账本。
type ChangeEntry struct {
	TS      string `json:"ts"`
	Summary string `json:"summary,omitempty"`
	Plugin  string `json:"plugin"`
	Action  string `json:"action"`
	Target  string `json:"target"`
	Before  string `json:"before,omitempty"`
	After   string `json:"after,omitempty"`
	// State 是条目状态：planned / applied / failed。**必须真实**：applied 只有在
	// 真实执行且回读确认生效时才是，failed 只有在真实执行但失败时才是。
	State string `json:"state"`
	// Reversible 表示有结构化回滚方式。
	Reversible bool `json:"reversible"`
	// RollbackCommand 是回滚命令（账本里给**可读**命令，因为插件不执行它；
	// 内核账本的 purge_op 才是结构化可执行的——这里不冒充结构化）。
	RollbackCommand string `json:"rollback_command,omitempty"`
	// HostPaths 是受影响的宿主路径。
	HostPaths []string `json:"host_paths,omitempty"`
	// Error 是失败原因（state=failed 时）。
	Error string `json:"error,omitempty"`
	// Blocked 表示该动作在内核形状层被阻塞（planned 状态下用于区分「为什么只是计划」）。
	Blocked bool `json:"blocked,omitempty"`
	// BlockedReason 是阻塞原因（blocked=true 时）。
	BlockedReason string `json:"blocked_reason,omitempty"`
	// Executed 表示是否真实尝试执行（applied/failed 状态为 true）。
	Executed bool `json:"executed,omitempty"`
	// Verified 表示回读校验通过（applied 状态必为 true）。
	Verified bool `json:"verified,omitempty"`
	// FailedStep 是第一条失败步骤的 argv+stderr（state=failed 时）。
	FailedStep string `json:"failed_step,omitempty"`
}
