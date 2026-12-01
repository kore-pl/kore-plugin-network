# Network Management Plugin (network) · Details

> Status: 0.1.0 · Owner: network plugin repo · Updated: 2026-12-01

## 1. What this plugin solves

The user's 2026-12-01 correction: "**Management first, server management!**" — among the
24 plugins there were firewall and DNS-record management, but **nothing that could show or
change "this machine's network"**: which interfaces exist, what IP they hold, which one
carries the default gateway, where system DNS points, which ports listen, and whether the
network is actually reachable. That is the foundation of server management; without it the
panel forces users to open SSH and type `ip addr`.

This plugin fills that gap and makes "change" safe: every write produces a **reviewable
execution plan** (old value → new value → backup → apply → read-back verification →
rollback), and forces confirmation for actions that could cut the management connection.

## 2. Capabilities

| Method | Purpose | Kind |
| --- | --- | --- |
| `network.ifaceList` | Interfaces (name/MAC/state/MTU/IPv4+IPv6 CIDR/loopback/traffic/management flag) | read |
| `network.routeList` | Routing table (IPv4 + IPv6, defaults first) | read |
| `network.dnsGet` | System DNS (distinguishes resolved stub from static resolv.conf; per-link upstreams) | read |
| `network.portListen` | Listening ports (port/proto/process/address/exposure) | read |
| `network.netStatus` | Connectivity self-check (gateway neighbor, DNS for example.com, TCP:443) | read |
| `network.changes` | Change-plan journal | read |
| `network.ifaceSet` | Configure interface address (static IP/CIDR/gateway/DNS) | **plan** |
| `network.ifaceUp` / `network.ifaceDown` | Bring interface up/down | **plan** |
| `network.routeAdd` / `network.routeDelete` | Add/delete routes (with persistence option) | **plan** |
| `network.dnsSet` | Change system DNS (allowlisted upstreams + IP validation) | **plan** |

"Plan" is explained in §4: **produced but not executed automatically**.

## 3. Backend detection (by host reality, never assumed)

| Priority | Backend | Signal | Persistent |
| --- | --- | --- | --- |
| 1 | `netplan` | `/etc/netplan/*.yaml` + `netplan` binary | ✅ source of truth |
| 2 | `networkmanager` | `nmcli connection show` has output | ✅ keyfile |
| 3 | `systemd-networkd` | `networkctl list` has output | ✅ `.network` |
| 4 | `iproute2` | only `ip` | ❌ lost on reboot |
| 5 | `none` | no `ip` at all | ❌ unavailable |

**Why netplan first**: on Ubuntu netplan and NetworkManager often coexist, but netplan is the
persistence source of truth — an `nmcli` change is overwritten by `netplan apply`. Ordering by
truth avoids "it looked applied, then drifted on the next `netplan apply`".

## 4. Why writes only produce plans (honest disclosure)

The kernel's root-action command-shape table (ADR-0022) contains **13 commands**:
`nginx` `ufw` `iptables` `systemctl` `crontab` `chmod` `chown` `docker` `nft`
`resolvectl` `unbound-control` `dig` `fail2ban-client`.

It does **not** contain `ip` / `nmcli` / `netplan` / `networkctl`. The plugin process runs as
a low-privilege uid (`kore-network`); it may neither sudo nor write `/etc` (ADR-0018).

So the honest behaviour is: return `blocked: true` with the root cause, the unblock path, and
a **complete copy-pasteable plan** — never a fake success. Three ways to unblock, in order:

1. kore adds controlled command shapes per ADR-0022 (`ip addr/route`, `nmcli connection modify`,
   `netplan apply`), publishes a new SDK, and this plugin narrows `requires_kore` to call them;
2. the user runs the plan's apply steps manually (each step has a full command and a read-back);
3. for systemd-networkd hosts, a `file_write` category for `/etc/systemd/network/*.network`
   (requires a new ADR-0052 category).

## 5. Outage protection

| Action | Confirmation | Rule |
| --- | --- | --- |
| `ifaceDown` on the management interface | always `confirm` | three-level detection below |
| `ifaceSet` changing the management IP | always `confirm` | same |
| `routeDelete` of a default route | always `confirm` | `dst=default` / `0.0.0.0/0` / `::/0` |
| management interface undetectable | additionally `force=true` + `confirm` | all three levels failed |

**Three-level detection** (strictest first, stop at the first hit):

1. `KORE_NETWORK_MANAGEMENT_IFACE` / `KORE_MANAGEMENT_IFACE` explicit override
   (the only reliable source in containers / jump hosts / out-of-band setups);
2. the third field of `SSH_CONNECTION` (server IP) matched against interface addresses;
3. the egress of the lowest-metric IPv4 default route.

**Undetectable ≠ not the management interface.** When detection fails the check does **not**
relax: every `ifaceDown` is treated as high risk, and `force` makes the user own the risk
rather than letting the system pretend it is safe.

## 6. Zero intrusion and rollback (ADR-0023)

- **Backups stay inside the install directory**: `<KORE_STATE_DIR>/net-backups/<timestamp>/`.
  No `.bak` files in `/etc` — the most common zero-intrusion violation (leftovers survive
  `rm -rf <install>`).
- **Backup failure aborts** the change; there is no un-backed-up write.
- **Change journal** `<KORE_STATE_DIR>/network-changes.jsonl`: 0600, append-only, one JSON per
  line, `fsync` after write. Same fields as the kernel ledger; `state` is always `planned` —
  **the ledger never lies**.
- **Every plan carries a rollback command**, and the rollback step ends with a **read-back**:
  `cp` without re-running and re-checking is not a rollback.
- **`host_paths` lists every host path that would be modified** (ADR-0023 §3.5 #3).

## 7. Non-root degradation

All reads use unprivileged commands (`ip` / `ss` / `resolvectl` / reading `/etc/resolv.conf`).
On permission errors or missing commands the result is **never a fake success**:

| Field | Content |
| --- | --- |
| `available` | `false` |
| `error` | human-readable cause |
| `error_code` | machine code (`E_UNSUPPORTED` / `E_UPSTREAM` / `E_NEED_ROOT` …) |
| `hint` | what to do next (install package / fix permissions) |

Explicitly **not** done: returning an empty list to fake "no interfaces", mapping permission
errors to `E_INVALID`, or logging a single WARN and continuing.

## 8. Known limitations

| Limitation | Cause | Impact |
| --- | --- | --- |
| Process column may be empty | `ss -p` only sees same-uid processes | `attributable=false` makes the UI say "not proof of nobody listening" |
| `iproute2` backend changes are not persistent | no declarative manager | the plan warns explicitly and offers persistence alternatives |
| Writes are not executed automatically | root-action shape table lacks the commands (§4) | full plan returned; user runs it or waits for kernel shapes |
| Gateway reachability uses the neighbour table, not ICMP | ICMP needs `CAP_NET_RAW`, and cloud VPCs often drop it | results label `method=neighbor` |
