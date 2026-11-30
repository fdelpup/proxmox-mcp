# MCP tools

The examples are JSON arguments to the named tools. All identifiers are synthetic. A successful call returns `structuredContent` and equivalent JSON text. Tool errors use stable codes. Some compound calls include section-level errors and partial data.

## Common arguments and result conventions

| Argument | Values |
| --- | --- |
| `node` | Required where listed. Proxmox node identifier, such as `pve-demo`. |
| Guest arguments | `node`, `type` (`lxc` or `qemu`) and `vmid` (integer 100–999999999). |
| Standard page | Optional `offset` (0 by default, maximum 10000) and `limit` (20 by default, 1–50). Overview uses a default limit of 10. |
| Audit page | Optional `offset` (same range) and `limit` (10 by default, 1–12). |
| `detail` | `summary` or `detailed`. Defaults are listed per tool. |
| RRD arguments | `timeframe` is `day`, `week` or `month`. Where supported, `cf` is `AVERAGE` (default) or `MAX`. |
| `fresh` | Optional for every tool, default `false`. Set `true` to bypass cached reads. Matching requests in flight can still be shared. |

Lists return items and pagination information. Follow `nextOffset` where present. Most lists sort before paging. Task lists follow API order. Changes between calls can create gaps or duplicates. An audit page offset applies to multiple top-level lists. Nested lists can truncate separately. All results reflect resources visible to the token.

Approximate costs below are upstream GET requests for an uncached call before retries. Simple reads cost one request unless specified. The 11 audit tools expose `operation` metadata with observed time, age, duration, requests, shared requests, cache hits, limits and partial status.

## Node and cluster

| Tool | Arguments and example | Result and limitations |
| --- | --- | --- |
| `list_nodes` | Standard page. `{}` | Visible nodes and reported status, sorted by name. |
| `get_node_status` | `node`. `{"node":"pve-demo"}` | Current CPU, load, memory, swap, KSM and root disk counters as available. A point-in-time reading. |
| `list_cluster_resources` | Standard page and optional `type` (`vm`, `node`, `storage` or `sdn`). `{"type":"vm"}` | Visible resources, sorted by identifier. An empty result can reflect ACL scope. |

## Guests

| Tool | Arguments and example | Result and limitations |
| --- | --- | --- |
| `list_containers` | `node` and standard page. `{"node":"pve-demo"}` | LXC inventory and resource counters, sorted by numeric VMID. |
| `list_vms` | `node` and standard page. `{"node":"pve-demo"}` | QEMU inventory and resource counters, sorted by numeric VMID. |
| `get_guest_config` | Guest arguments. `{"node":"pve-demo","type":"lxc","vmid":101}` | Current allocations, startup settings and selected LXC controls. Projects specific fields from the current configuration. |
| `get_guest_status` | Guest arguments. `{"node":"pve-demo","type":"qemu","vmid":101}` | Guest state and current counters when reported by Proxmox. |
| `list_snapshots` | Guest arguments and standard page. `{"node":"pve-demo","type":"qemu","vmid":101}` | Named snapshots with parent and creation time where available, newest first. Omits the synthetic `current` row. |

## Network and SDN

| Tool | Arguments and example | Result, limitations and cost |
| --- | --- | --- |
| `get_network_topology` | `node`, audit page and `detail` (default `summary`). `{"node":"pve-demo","detail":"detailed","limit":3}` | Interfaces and guest inventory, running and pending SDN, subnets, gateways and SNAT configuration. Detailed adds available bridge ports, fabrics and guest NICs. Guest IPs reflect LXC or cloud-init configuration. Seven base reads, plus up to two per VNet and, in detailed mode, one per selected zone and guest plus fabrics. |

## Firewall and security

| Tool | Arguments and example | Result, limitations and cost |
| --- | --- | --- |
| `get_firewall_config` | `target`, audit page and `references` (default `true`). `{"target":{"scope":"datacenter"},"limit":5}` | Configured options with provenance, ordered rules and, where supported, aliases, IP sets and groups. Two base reads, plus reference lists and one read per selected set or group. Effective policy is unverified. |
| `analyze_firewall_security` | `node`, audit page and `detail` (default `detailed`). `{"node":"pve-demo","limit":3}` | Topology, configured firewall layers, evidence-backed findings, effective permissions visible for the token and coverage limits. Cost includes topology and applicable datacenter, node, VNet and guest layer reads. Narrow the page for larger nodes. Results do not prove reachability or enforcement. |

Firewall target shapes are `{"scope":"datacenter"}`, `{"scope":"node","node":"pve-demo"}`, `{"scope":"vnet","vnet":"demo"}`, and `{"scope":"lxc","node":"pve-demo","vmid":101}`. Use `"qemu"` in place of `"lxc"` for QEMU. Reference expansion applies to the datacenter and guest scopes. VNet identifiers are at most eight characters.

## Storage and disk health

| Tool | Arguments and example | Result, limitations and cost |
| --- | --- | --- |
| `list_storage` | `node` and standard page. `{"node":"pve-demo"}` | Storage type, status, availability, usage and capacity where reported. |
| `get_disk_health` | `node`, audit page, `detail` (default `summary`), `smart` (default `false`). `{"node":"pve-demo","smart":true,"limit":3}` | Device inventory, ZFS, LVM, thin pools, logical storage and optional SMART. Detailed mode adds pool/vdev and scrub details. Six base reads, up to one additional read per eligible disk and pool. Hardware, backend and ACL visibility vary. |
| `get_storage_metrics` | `node`, `storage`, `timeframe` (default `week`) and `cf`. `{"node":"pve-demo","storage":"demo-store"}` | Logical storage status and RRD summaries. Two reads. Depends on backend support and available samples. |

## Backup and recovery

| Tool | Arguments and example | Result, limitations and cost |
| --- | --- | --- |
| `list_backup_jobs` | Standard page. `{}` | Configured cluster backup selection, schedule and retention where present. Reports policy evidence. |
| `get_backup_coverage` | `node`, audit page and `detail` (default `summary`). `{"node":"pve-demo","detail":"detailed","limit":3}` | Policies, included volumes, uncovered guests, up to 50 recent node backup tasks and visible backup files. Detailed mode adds job definitions, mount exclusions and snapshots. Five base reads, plus reads per job, storage and guest page. Restore verification requires a separate test. |

## Services and maintenance

| Tool | Arguments and example | Result, limitations and cost |
| --- | --- | --- |
| `list_recent_tasks` | `node`, standard page and optional `typefilter:"vzdump"`. `{"node":"pve-demo","typefilter":"vzdump"}` | Completed tasks and reported outcomes. Requests one extra row for pagination and projects task summaries without raw logs. |
| `get_node_services` | `node`, audit page and `detail` (default `summary`). `{"node":"pve-demo","detail":"detailed"}` | Service state, API version, kernel, metrics exporters and task summaries. Detailed mode adds projected package and repository information. Five reads in summary, seven in detailed mode. Uses API-visible state. |

## Performance and capacity

| Tool | Arguments and example | Result, limitations and cost |
| --- | --- | --- |
| `get_node_metrics` | `node`, required `timeframe`, `cf` and optional `seriesPoints` (2–24, no series by default). `{"node":"pve-demo","timeframe":"day","seriesPoints":12}` | RRD summaries with sample coverage and optional reduced series. Consolidation and gaps affect visible peaks. |
| `get_guest_metrics` | Guest arguments, required `timeframe`, `cf` and optional `seriesPoints` (2–24). `{"node":"pve-demo","type":"qemu","vmid":101,"timeframe":"week"}` | Guest RRD summaries, including disk I/O when available. Missing observations remain missing. |
| `analyze_resource_usage` | `node`, audit page, `timeframe` (default `week`) and `guests` (default `true`). `{"node":"pve-demo","guests":false}` | Current and historical pressure, coverage and heuristic findings. Two reads for node only. Guest analysis adds inventory and one history read per selected guest. Use additional evidence before resizing workloads. |
| `analyze_capacity` | `node`, `reservePct` (10–50, default 20) and optional `request` with `memoryMiB`, `vcpus`, `diskGiB` and `storage`. `{"node":"pve-demo","request":{"memoryMiB":2048,"vcpus":2,"diskGiB":20,"storage":"demo-store"}}` | Visible allocations, headroom and optional workload estimate. Two reads plus selected storage if a request is provided. Request bounds are 16–4194304 MiB, 1–1024 integral vCPUs and positive disk size up to 1048576 GiB. This is a capacity estimate. |
| `compare_guest_metrics` | Guest arguments, `timeframe` (default `week`) and `cf`. `{"node":"pve-demo","type":"qemu","vmid":101,"timeframe":"week"}` | Compares two equal-duration halves of the same RRD window and consolidation. Interpret changes in light of coverage and sample gaps. |

## Infrastructure overview

| Tool | Arguments and example | Result, limitations and cost |
| --- | --- | --- |
| `get_infrastructure_overview` | `node` and overview page. `{"node":"pve-demo","limit":5}` | Five reads for node status, guests, storage, recent tasks and cluster backup policies. Each section can fail independently. |
| `get_infrastructure_health` | `node`, audit page, `detail` (default `summary`), `timeframe` (default `week`), `smart` (default `false`), and optional `sections` (1–7 entries). `{"node":"pve-demo","sections":["capacity","maintenance"]}` | Consolidates `topology`, `firewall`, `storage`, `backup`, `maintenance`, `performance` and `capacity`. Defaults to capacity, storage, backup and maintenance. Cost depends on selected sections and inventory. Firewall can supply topology when both are selected. Inspect section errors and coverage. |

## Example prompts

- “Show the first five guests on pve-demo and identify which node or guest metrics would explain the current CPU load.”
- “Compare running and pending SDN on pve-demo. Identify the missing inputs before making any statement about connectivity.”
- “Show the scheduled backup policies, recent vzdump outcomes and visible artifacts for pve-demo. Call out which guests still need a restore test.”
