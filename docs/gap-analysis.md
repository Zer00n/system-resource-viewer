# 现状差距表（M0）

> 日期：2026-12-04
> 对照文档：《System Resource Viewer 下一阶段开发任务书 v1》（下称“任务书”）
> 基线：`main` 2d4c123（PR 1-14 已合并，v1.0.x 单文件 exe 已发布）

## 结论

1. 现有代码是 C# / .NET 10，和任务书参考的 .NET 8 同属一个技术栈，没有迁移成本。建议保持 .NET 10：.NET 8 的官方支持已于 2026-11-10 结束，.NET 10 是 LTS，支持到 2028 年 11 月。
2. 采集底座（内核 ETW 会话、TraceEvent、SQLite、Sysmon 读取与一键启用、注册表盘点与差分、程序画像、托盘通知、自身占用、本机网页、单文件发布、Windows CI）都能复用，大约覆盖任务书 M2、M3 的三成工作量。
3. 差距集中在四处：进程架构（单进程绿色程序 → 服务 / 托盘 / MCP 三进程）、存储结构（每天一个宽表库 → state / events / metrics 三类库加字符串字典）、持久化与打分（只有 5 类盘点，没有规则引擎），以及 MCP 和评测（完全没有）。
4. 有 4 处与既有决定冲突，必须由你裁决后才能开工 M1，详见 [roadmap.md](roadmap.md#需要你裁决的冲突) 和 [open-questions.md](open-questions.md)。

## 1. 现状速览

| 项目 | 内容 |
|---|---|
| `src/Srv.Core` | 跨平台纯逻辑：I/O 时间窗聚合（`WindowAggregator`）、路径归并、文件名表（`FileTable`，处理 System 延迟写入归属）、Sysmon 事件解析、网络归并、盘点模型与差分（`InventoryDiff`）、计划任务 XML 解析、资源统计（`ResourceTracker`） |
| `src/Srv.Collector` | Windows 端唯一的 exe（`srv-collector.exe`）：内核 ETW 会话（DiskIO / FileIO / Process / TcpIp）、文件名 rundown、Sysmon 订阅与一键启用、注册表盘点（软件、服务、驱动、计划任务、Run 与启动文件夹）、签名检查（调用 PowerShell `Get-AuthenticodeSignature`）、PDH 资源采样（CPU / 内存 / GPU）、托盘图标与通知、管理员重启 |
| `src/Srv.Storage` | `srv-YYYY-MM-DD.db`（每 10 秒一个窗口，保留 7 天）、`inventory.db`（盘点状态与变化，变化保留 365 天）、`programs.db`（程序画像、用户标记、提醒日志） |
| `src/Srv.Web` | ASP.NET Core 本机网页（127.0.0.1 + 令牌）：图表、程序排名、离开报告、网络、系统新增、自身占用与自动清理、提醒、程序画像、导出 HTML/MD、OpenAI 兼容大模型解读 |
| `tests/Srv.Core.Tests` | xUnit，约 170 个用例（含 Theory 展开），Linux 和 Windows 都能跑 |
| CI | `windows-latest` 上编译、单测、管理员冒烟采集、检查数据库、网页接口、Sysmon 一键启用（runner 默认未开启 Sysmon，所以真实跑一遍）、单文件 exe |
| 发布 | `release.yml`：合并到 main 即发布 `v1.0.<run>` 自包含单文件 exe |
| 运行形态 | 绿色程序，不装服务、不写注册表；打开为浏览模式，点“开始采集”才采集，采集需要管理员 |

## 2. 差距表

图例：**复用** 基本不动即可接入；**改造** 保留思路和大部分代码，但结构要变；**新增** 现在没有；**删除** 新架构下不再需要（是否删除以你的裁决为准）。

### 2.1 架构与进程（任务书第 3 节，M1）

| 任务书要求 | 现状 | 判定 | 说明 |
|---|---|---|---|
| `SRV.Service`，LocalSystem 自启动服务，承担全部采集 | 没有服务；采集在用户以管理员打开的进程里，点按钮才开始 | **新增 / 冲突** | 与 2026-12-04“不做服务、保持绿色应用”的决定冲突，见冲突 1 |
| `SRV.Tray`，普通权限托盘 + 界面 | `TrayNotifier` 已有托盘图标、菜单、气泡通知，但跑在采集进程里 | **改造** | 拆成独立进程；界面形态见冲突 3 |
| `SRV.Mcp`，stdio，只读 | 没有 | **新增** | 官方 C# SDK（NuGet `ModelContextProtocol`）已有稳定版 |
| 命名管道 + ACL + 调用方路径 / 签名校验 | 进程间无通信；网页与采集在同一进程内直接调用 | **新增** | |
| 数据库 ACL：SYSTEM / 管理员写，交互用户只读 | 数据目录继承默认 ACL | **新增** | WAL 的 `-shm` 写权限问题要实测，见 open-questions |
| 会话边界（冷启动 / 快速启动 / 休眠 / 睡眠 / 登录注销 / 异常关机） | 只有“离开”时段（基于 `GetLastInputInfo` 的空闲检测） | **新增** | 离开时段继续保留，作为会话内的子区间 |
| 开机补录（枚举现有进程 + 读 Sysmon 本次开机以来的进程事件） | 没有；Sysmon 只做实时订阅 | **新增** | `SysmonEventParser` 可直接复用来解析历史事件 |
| 空闲检测 | `IdleDetector` 只能看到本会话 | **改造** | 服务在 session 0 拿不到用户输入时间，改由托盘经管道上报（README 已有预告） |

### 2.2 采集（任务书第 4 节，M2）

| 任务书要求 | 现状 | 判定 | 说明 |
|---|---|---|---|
| ETW 内核进程事件，禁止轮询 | ETW 会话已开 `Process` 关键字，但只用来维护 pid → 映像名表；进程启动记录来自 Sysmon 事件 1 | **改造** | 在 `EtwDiskCollector` 现有会话里补全进程事件字段即可，不用新开会话 |
| `process_key = hash(pid, start_time)` | `ProcessInfoCache` 只按 pid 记，进程退出时删除 | **改造** | |
| 进程字段：命令行、用户、会话、完整性级别、OriginalFilename、SHA256、签名 | `process_starts` 有命令行、父进程路径、用户（仅 Sysmon 时有） | **改造** | 完整性级别和 OriginalFilename 需新增 |
| 哈希 / 签名异步低优先级，按 (路径, 大小, 修改时间, 文件 ID) 缓存 | `ProgramProfiler` 每分钟批量调用 PowerShell 查签名，按路径缓存，没有哈希 | **改造** | 改为原生 `WinVerifyTrust` + catalog（见 2.5） |
| 网络：ETW TcpIp（带 PID、字节） | ETW TcpIp 已开，但只按 pid 累计收发字节；连接明细来自 Sysmon 事件 3 | **改造** | ETW 事件里已有 saddr / daddr / 端口，补聚合即可 |
| DNS：`Microsoft-Windows-DNS-Client` 提供者 | DNS 来自 Sysmon 事件 22 | **新增** | 需要另开一个用户态 ETW 会话（内核会话不能挂用户态提供者） |
| 网络 5 分钟桶、DNS 1 小时桶聚合 | 按 10 秒窗口聚合（`network_connections`、`dns_queries`） | **改造** | `SysmonNetwork` 的“IP 回填主机名”逻辑可复用 |
| beaconing 统计（间隔均值、标准差、次数） | 没有 | **新增** | |
| 环形缓冲：30 分钟、2 秒、全部进程 | 没有；PDH 每 10 秒采一次，只存前若干名 | **新增** | `WindowsResourceSampler` 的 PDH 采样可复用，频率和保存方式要改 |
| 分钟级、按映像聚合指标（CPU / 内存 / IO） | 10 秒窗口：`process_io`（磁盘 / 文件层）+ `process_resources`（CPU / 内存 / GPU / 网络） | **改造** | 现有磁盘归属（含 System 延迟写入归回原进程）是本项目的特色，保留并汇入分钟指标 |
| “冻结”快照 | 没有 | **新增** | |
| 定点注册表监听（`RegNotifyChangeKeyValue`） | 没有；盘点每 30 分钟拍一次快照 | **新增** | |
| 定点目录监听（启动文件夹、Tasks、新落地可执行文件） | 没有 | **新增** | 现有 FileIO 能看到文件创建，但任务书要求只记关键位置，单独做更清晰 |
| 系统事件日志增量读取（7045、TaskScheduler 106/140/141、MsiInstaller、Defender 5007/1116/1117） | 没有 | **新增** | |
| 可选内置 Sysmon | 已完成检测、一键启用、不覆盖已有配置 | **复用** | 定位从“主要数据源”变成“可选补录源” |
| 自身开销、`EventsLost` 显示 | “自身占用”卡片已显示内存、文件名缓存、数据目录、丢事件数，并能自动清理 | **复用** | 服务化后改为统计服务进程 |

### 2.3 存储（任务书第 7 节，M2）

| 任务书要求 | 现状 | 判定 | 说明 |
|---|---|---|---|
| `state.db`（永久） | `inventory.db` + `programs.db` 分两个文件 | **改造** | 合并进 `state.db`，迁移旧数据（盘点状态、变化日志、程序首次出现时间、签名） |
| `events-YYYY-MM-DD.db`（14 天，自带字符串字典） | `srv-YYYY-MM-DD.db`（7 天，路径和命令行存原文） | **改造** | 新表结构；旧文件只读保留到自然过期，网页在过渡期能同时读两种 |
| `metrics-YYYY-MM.db`（90 天） | 没有 | **新增** | |
| 字符串字典化 | 没有 | **新增** | |
| WAL、每秒或每 500 条提交 | WAL 已开；每 10 秒一个窗口一次事务 | **改造** | |
| 按天删文件 | 已按天删文件 | **复用** | |
| 每天 ≤ 50 MB，一年 ≤ 2 GB | 未测；`fileNamesKnown` 曾在 17 分钟内从 10.8 万涨到 22.8 万（内存，不入库） | **待测** | M2 结束时在你本机跑 3 天 |
| 保留天数可设置 | `--retain-days`、自动清理的最少保留天数可设 | **复用** | |

### 2.4 程序清单与持久化（任务书第 5 节，M3）

| 任务书要求 | 现状 | 判定 | 说明 |
|---|---|---|---|
| Uninstall 键（HKLM / HKCU / WOW6432Node） | 已读，过滤系统组件和补丁 | **复用** | |
| MSIX / 商店应用（`PackageManager`） | 没有 | **新增** | |
| 安装时间 5 级来源 + `install_time_source` | 只有 `InstallDate` 字段和“首次检查时间” | **改造** | |
| Run / RunOnce（含 WOW6432Node） | 已读 HKLM 64/32 位和 HKCU | **复用** | |
| `StartupApproved` 启用 / 禁用状态 | 没有，任务管理器里禁用的项会被当成启用 | **新增** | P0 |
| 启动文件夹 | 已读 | **复用** | |
| 服务：ImagePath、Start、ObjectName、Type、ServiceDll、驱动区分 | 除 ObjectName 外都有 | **改造** | 小改 |
| 计划任务：COM API，Actions / Triggers / 作者 / 隐藏 | 读 `System32\Tasks` 下的 XML，有 Actions、作者、启用状态；需要管理员 | **改造** | 服务以 SYSTEM 运行后权限不再是问题；XML 解析保留，用于和 TaskCache 比对隐藏任务 |
| Winlogon、IFEO / SilentProcessExit、Defender 排除项 | 没有 | **新增** | P0 |
| P1：WMI 订阅、AppX StartupTask、右键菜单 / COM、URL 协议、防火墙、PATH、隐藏任务 | 没有 | **新增** | |
| 命令行解析器（≥ 50 条单测） | 只有 `ServiceDll` 拼接和 `DisplayIcon` 去逗号，没有通用解析 | **新增** | 纯逻辑，可放 `Srv.Core`，不依赖其他里程碑，可以最先做 |
| BAM、Prefetch | 没有 | **新增** | |
| 聚类成“应用”、用户可写目录、孤儿项 | 程序画像按单个 exe 路径，没有聚类 | **新增** | `ProgramProfile` 的发布者、产品名字段可作为聚类依据 |
| `first_seen` / `last_seen` 软删除、`changes` 表带会话 | `inventory.db` 有当前状态和 added / removed / changed 日志，删除是硬删除，没有会话 | **改造** | `InventoryDiff` 复用 |
| 盘点节奏：启动全量、15 分钟比对、关键键实时 | 启动一次、每 30 分钟一次、可手动 | **改造** | |
| 与 `autorunsc` 对照 | 没有 | **新增** | 只在开发和 CI 中下载使用，不打包 |

### 2.5 可疑项打分（任务书第 6 节，M4）

| 任务书要求 | 现状 | 判定 | 说明 |
|---|---|---|---|
| `WinVerifyTrust` + catalog 签名，记录签名者、指纹、过期 / 吊销、签名时间、是否 catalog | PowerShell `Get-AuthenticodeSignature`，已覆盖 catalog，但只有状态和签名者 CN；每批起一个 PowerShell 进程 | **改造** | 改为 P/Invoke，去掉 PowerShell 依赖和 120 秒超时 |
| PE 解析：OriginalFilename、节区熵、导入表数量、编译时间 | 只有 `FileVersionInfo` 的公司、产品、描述、版本 | **新增** | |
| MOTW（Zone.Identifier） | 没有 | **新增** | |
| 规则引擎（规则 ID、权重、证据引用、上下文减分、三级阈值） | 没有；只有用户手动标“已知 / 可疑” | **新增** | |
| 白名单只按证书指纹和文件哈希 | 用户标记按路径（`programs.mark`） | **改造 / 冲突** | 建议保留标记作为备注，不参与减分；白名单另建。见 open-questions |
| 29 条规则 | 0 条 | **新增** | `SIDELOAD_UNSIGNED_SYSDLL` 需要模块加载事件，要在 ETW 会话里加 `ImageLoad` 关键字 |
| 界面“为什么被标记” | 程序画像有“可疑”红标，但没有原因 | **新增** | |

### 2.6 MCP 与 agent（任务书第 8 节，M5）

| 任务书要求 | 现状 | 判定 | 说明 |
|---|---|---|---|
| 16 个只读工具、证据包 | 没有 | **新增** | 现有 `/api/*` 的查询（`ResourceQueries`、`AwayReport`、`NetworkReport`、`InventoryStore`）可以作为一部分工具的查询底座 |
| `_untrusted` 字段、脱敏 | 大模型解读已做 `%USERPROFILE%` 和局域网地址脱敏、不发命令行 | **改造** | 脱敏规则可迁到共享模块，MCP 和导出共用 |
| `query_sql` 只允许 SELECT、≤ 200 行、5 秒超时 | 没有 | **新增** | 用 SQLite authorizer + `query_only` + 只读连接实现 |
| `agent/ANALYSIS_GUIDE.md` + Claude Code skill | 没有 | **新增** | |

### 2.7 评测（任务书第 9 节，M6）

| 任务书要求 | 现状 | 判定 | 说明 |
|---|---|---|---|
| 夹具导出与回放 | 没有 | **新增** | 测试里已有用 `SqliteWindowStore` 造数据的做法，可延伸 |
| 评测场景 | CI 已有真实 Windows runner，可跑“无害模拟”（复制记事本改名、建指向用户目录的服务和任务） | **新增** | Atomic Red Team、真实样本只在你的隔离虚拟机里做 |
| `docs/eval-report.md`、3 天实测报告 | 没有 | **新增** | |

### 2.8 程序内大模型、网页和其他现有功能

| 现有功能 | 任务书立场 | 判定 | 说明 |
|---|---|---|---|
| AI 解读（OpenAI 兼容接口，`llm.json`，DPAPI 加密 Key） | 第 0 节第 6 条：本阶段程序内部不调用大模型；第 2.2 节把内置大模型工作流列为不做 | **冲突** | 见冲突 2 |
| 本机网页（图表、排名、离开报告、网络、系统新增、自身占用、提醒、程序画像） | 任务书写“托盘图标界面”，没有提网页 | **冲突** | 见冲突 3 |
| “开始采集 / 停止采集”按钮、以管理员身份重新打开 | 服务常驻采集 | **删除（取决于冲突 1）** | |
| `collect` 控制台模式、`--jsonl` | 未提及 | **保留为开发工具** | 便于在没装服务时调试采集 |
| `report` 离开报告命令 | 未提及 | **复用** | 改读新存储 |
| 导出 HTML / Markdown 报告 | 未提及 | **复用** | 改读新存储；可加“开机报告”“可疑项证据”两种导出 |
| 提醒（离开期间写盘 / 联网超阈值、新程序、系统变化） | 未提及 | **复用** | 由服务产生事件、托盘弹通知；后续可加“新出现高危项”提醒 |
| 单文件 exe 发布 | 第 12 节把“代码签名与发布流程”列为后续 | **改造** | 三个进程要么三个 exe，要么一个 exe 分子命令（见 roadmap） |

### 2.9 需删除项（清单）

以下删除都要等对应裁决或替代功能完成后再做，不会提前删：

| 项目 | 删除条件 |
|---|---|
| `CollectorHost.RelaunchElevatedAsync`、`--wait-pid`、网页的“以管理员身份重新打开” | 冲突 1 选择服务模式 |
| 网页“开始 / 停止采集” | 冲突 1 选择纯服务模式；若保留绿色模式则保留 |
| `WindowsProgramInspector` 的 PowerShell 签名检查 | M4 原生签名验证上线后 |
| Sysmon 作为网络 / 进程主数据源的代码路径（`SysmonWindow` 向窗口表写进程启动、网络、DNS） | M2 ETW 网络和 DNS 上线后，Sysmon 只做补录 |
| `srv-YYYY-MM-DD.db` 读写代码 | 新存储上线 14 天后（旧文件自然过期） |
| `inventory.db`、`programs.db` | 迁入 `state.db` 并验证后 |
| `LlmClient`、`LlmPrompt`、`LlmService`、`LlmSettings`、`ai.js` | 仅当冲突 2 选择“移除” |

## 3. 审计中发现的其他问题

| 问题 | 位置 | 处理 |
|---|---|---|
| README 仍写“当前阶段是 M1 进行中”“还没有图形界面” | `README.md` 开头和“已知限制” | 本 PR 不改功能代码，README 在 M1 第一个 PR 里随架构说明一起更新 |
| pid 复用会让 `ProcessInfoCache` 在进程退出事件丢失时把新进程认成旧进程 | `ProcessInfoCache` | M2 引入 `process_key` 后解决 |
| 网络字节（ETW）和连接明细（Sysmon）来自两个源，Sysmon 关掉时只有字节没有对端 | `EtwDiskCollector.OnNet`、`SysmonWatcher` | M2 统一到 ETW |
| 计划任务没有管理员权限就整类不读 | `WindowsInventory.Read` | 服务以 SYSTEM 运行后解决 |
| 签名检查每批起一个 PowerShell，最长等 120 秒 | `WindowsProgramInspector` | M4 改原生 |
| 待你本机验证但还没有结果：托盘通知能否弹出、签名检查、GPU 计数器、文件名缓存趋势、数据目录大小 | PR 13 遗留 | M1 拆托盘时一并复核 |

## 4. 迁移方案摘要

1. **技术栈**：保持 .NET 10、C#、TraceEvent、Microsoft.Data.Sqlite、ASP.NET Core。新增依赖只有 `Microsoft.Extensions.Hosting.WindowsServices`（服务宿主）和 `ModelContextProtocol`（MCP）。
2. **项目拆分**：从 `Srv.Collector` 抽出采集引擎库 `Srv.Engine`（ETW、盘点、签名、事件日志，Windows 专用），新增 `Srv.Ipc`（管道协议，跨平台可测）、`Srv.Service`、`Srv.Tray`、`Srv.Mcp` 三个宿主。`Srv.Core`、`Srv.Storage`、`Srv.Web` 保留。
3. **数据迁移**：新存储上线时一次性把 `inventory.db`、`programs.db` 导入 `state.db`；旧的每日库只读，过期后删除读代码。迁移前自动备份到数据目录下的 `backup-<日期>`。
4. **过渡期**：每个 PR 合并后程序都能正常运行、网页功能不倒退。新功能先进数据层和 MCP，网页按需跟进。
