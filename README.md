# System Resource Viewer

![系统资源查看器：你离开时，电脑在忙什么](assets/brand/banner.png)

这个项目要回答一个问题：Windows 11 空闲时，电脑到底在忙什么。比如硬盘为什么一直在响，后台在读写哪些文件，又连了哪些网络。

它是一个绿色程序：打开后在浏览器里显示硬盘读写、CPU/内存/GPU/网络、启动的程序、联网的程序和系统新增的东西，离开电脑时有异常会弹 Windows 通知，也可以把一段时间导出成报告，让大模型帮忙解读。早期方案见[调研文档](https://claude.ai/artifact/Mpt4cmcDJdrA3zELuvCqxa)；下一阶段（服务模式、持久化盘点、可疑项打分、MCP）的现状审计和开发节奏见 [docs/roadmap.md](docs/roadmap.md)。

## 下载

到 [Releases](https://github.com/Zer00n/system-resource-viewer/releases/latest) 下载 `SystemResourceViewer-<版本>-win-x64.exe`，放在任意文件夹里双击运行，不需要安装 .NET，也不需要别的文件。每次合并到 main 都会自动发布一个新版本（`v1.0.<序号>`），推送 `v*` 标签则发布对应版本。旁边的 `.sha256` 文件是校验值。

单文件版第一次启动会把运行时解压到 `%TEMP%\.net`，所以第一次打开稍慢。

## 数据来源

| 来源 | 内容 | 作用 |
| --- | --- | --- |
| 内核 ETW `DiskIo` | 物理磁盘读写，精确到字节、进程和文件 | 回答“硬盘为什么在响” |
| 内核 ETW `FileIo` | 逻辑文件读写，包括命中缓存、没有真正落盘的部分 | 区分“读了很多文件”和“真的在读盘” |
| 内核 ETW `TcpIp` / `UdpIp` | 每个进程收发的字节数（不含本机回环） | 谁在大量上传下载 |
| `NtQuerySystemInformation`、`GetSystemTimes`、`GlobalMemoryStatusEx` | 每个进程的 CPU 时间、工作集、私有内存，整机 CPU 和内存 | CPU 和内存占用 |
| 性能计数器 `GPU Engine`、`GPU Process Memory` | 每个进程的 GPU 占用和专用显存 | GPU 占用 |
| Sysmon 事件日志 | 进程启动/退出、网络连接、文件创建/删除、DNS 查询 | 交代“谁、从哪来、做了什么” |
| WMI `Win32_Service` | 服务所在的进程 ID | 把 `svchost.exe` 标注成具体服务，如 `wuauserv` |
| `GetLastInputInfo` | 用户多久没有操作 | 标记哪些时段属于空闲 |

Sysmon 不记录文件读写和磁盘吞吐量，所以磁盘这部分由 ETW 补齐。

Sysmon 和采集器本身也会读写文件，比如 Sysmon 每分钟会反复读取 `System32\drivers` 上万次。这些 I/O 单独记为“Monitoring tools”，不参与排名，免得盖住真正要看的东西。

## 运行

下载的 exe 直接双击即可（见“下载”）。从源码运行需要 Windows 11 和 [.NET 10 SDK](https://dotnet.microsoft.com/download)。默认是绿色程序，不安装服务，也不写注册表，编译后直接运行即可（想开机就采集，见下面的“服务模式”）：

```powershell
dotnet build -c Release
.\src\Srv.Collector\bin\Release\net10.0-windows\SystemResourceViewer.exe
```

程序启动后会在浏览器里打开网页，默认处于**浏览模式**：只查看已经保存的数据，什么也不采集。点右上角的“开始采集”才会开始采集，再点“停止采集”就停下来。关闭程序的控制台窗口、按 Ctrl+C，或在托盘图标的菜单里点“退出”即退出；托盘菜单里的“打开页面”可以重新打开网页。

采集需要管理员权限，因为要读取内核的磁盘事件。可以右键“以管理员身份运行”；如果是普通方式打开的，点“开始采集”时网页会提示，点“以管理员身份重新打开”后 Windows 会请求同意，程序以管理员身份重新启动、自动开始采集，网页会自动接上。

| 参数 | 说明 |
| --- | --- |
| `--collect` | 打开后立即开始采集（需要管理员权限） |
| `--no-browser` | 不自动打开浏览器 |
| `--port <n>` | 网页端口，默认 5280 |
| `--data-dir <路径>` | 数据目录 |

不想要网页，也可以像以前一样在管理员终端里直接采集，每个窗口的结果会打印在控制台上：

```powershell
.\src\Srv.Collector\bin\Release\net10.0-windows\SystemResourceViewer.exe collect
# 把每个窗口的结果另存为 JSON 行，写到非系统盘：
.\src\Srv.Collector\bin\Release\net10.0-windows\SystemResourceViewer.exe collect --jsonl D:\srv\m0.jsonl
```

`collect` 的常用参数如下，完整列表见 `collect --help`：

| 参数 | 说明 |
| --- | --- |
| `--interval <秒>` | 统计窗口长度，默认 10 秒 |
| `--top <n>` / `--dirs <n>` | 每个窗口显示多少个进程，每个进程显示多少个目录 |
| `--no-fileio` | 只采集物理磁盘 I/O，开销更低 |
| `--no-sysmon` | 不读取 Sysmon |
| `--include-monitors` | 把 Sysmon 和采集器自己也放进排名（默认单独计数，不参与排名） |
| `--jsonl <路径>` | 每个窗口追加一行 JSON |
| `--rundown-minutes <n>` | 每隔多少分钟重新获取一次已打开文件的名字，默认 5 |
| `--away-minutes <n>` | 空闲超过 n 分钟算离开，回到电脑时自动打印离开期间报告，默认 5，0 表示关闭 |
| `--web-port <n>` | 同时在这个端口提供只读网页 |
| `--duration <秒>` | 运行指定秒数后自动退出 |

输出示例（格式示意，数值为虚构）：

```
=== 22:41:10 - 22:41:20  | user idle 12m34s
  Physical disk (what makes the drive busy): read 412.0 MB, write 3.1 MB, 5120 ops
     1. MsMpEng.exe (pid 4120) [WinDefend]  R 401 MB  W 0 B
          %USERPROFILE%\Downloads  398 MB (4870 ops)
     2. SearchIndexer.exe (pid 9876) [WSearch]  R 10.2 MB  W 2.9 MB
          C:\ProgramData\Microsoft\Search  13.1 MB (230 ops)
  File read/write (includes cache hits): ...
  Sysmon: process start 2, network connect 14, DNS query 9
    started MpCmdRun.exe (pid 11220)  <- MsMpEng.exe
```

报告里的路径会把 `C:\Users\<用户名>` 换成 `%USERPROFILE%`，并且只保留到目录这一级，不会出现账户名和具体文件名。

## 服务模式

绿色模式只在程序开着、点了“开始采集”时采集。想从开机起一直采集（包括还没登录的时候），可以把采集装成 Windows 服务。网页“设置”里的“运行方式”可以安装和移除，Windows 会请求管理员同意；也可以在管理员终端里运行：

```powershell
SystemResourceViewer.exe service install [--data-dir <路径>] [--user <账户或 SID>]   # 安装并启动服务
SystemResourceViewer.exe service status                       # 查看是否安装、是否在运行
SystemResourceViewer.exe service uninstall                    # 停止并移除服务，数据保留
```

安装时会做这几件事：

| 动作 | 原因 |
| --- | --- |
| 把程序复制到 `%ProgramFiles%\SystemResourceViewer` | 以 SYSTEM 身份运行的程序不能放在普通用户能改的目录里 |
| 注册名为 `SystemResourceViewer` 的服务，LocalSystem、自动启动、失败后自动重启 | 开机即采集 |
| 数据目录改为只有 SYSTEM 和管理员能写，登记用户只能读；网页自己的文件（令牌、设置、`programs.db`）挪进 `user` 子目录，这个子目录登记用户可写 | 记录下来的数据只有服务能改，普通权限的程序（包括恶意程序）删不掉、改不了 |

“登记用户”默认是点安装的那个人：从网页安装时，即使 Windows 弹出的是另一个管理员账户的密码框，登记的仍是打开网页的账户；命令行可以用 `--user` 指定。

装好之后，双击 exe 打开的程序不再自己采集，而是通过本机命名管道 `\\.\pipe\SystemResourceViewer.Service` 读取服务的状态，并把用户的空闲时间报给服务（服务看不到用户会话的键盘鼠标）。服务不开任何网络端口，网页仍然只在 127.0.0.1 上由托盘程序提供，以只读方式打开数据库。管道只允许 SYSTEM、管理员和本机登录的用户连接，而且只接受本程序：调用方的 exe 必须就是 Program Files 里那份，或者内容与它完全相同（也就是安装时用的那个 exe）。换了新版本的 exe 后网页会提示版本不一致，在“设置”里重新安装服务即可。服务运行时 `collect` 会拒绝启动，因为两边会抢同一个内核事件会话。

服务的输出写在数据目录的 `service.log`。移除服务会删除 Program Files 里的副本，并把数据目录的写权限还给登记用户，数据不动。按大小清理旧数据目前只在绿色模式下由网页执行；服务模式下旧数据按保留天数由服务删除。

## 开关机与会话

采集时程序会读取系统日志里的开机、关机、睡眠、唤醒、现代待机和登录注销事件，存进数据目录的 `sessions.db`（保留 90 天），据此把时间切成一段段“会话”，每段标明怎么开始（冷启动、快速启动、从休眠或睡眠唤醒、退出待机）和怎么结束（关机、睡眠、休眠、待机、异常关机）。异常关机指下次开机时系统记录了 Kernel-Power 41，比如蓝屏、断电或长按电源键。

每次开始采集时，程序还会补录在它之前就已经在运行的进程（路径、命令行、父进程、启动时间）；装了 Sysmon 的话，再从 Sysmon 日志里补上本次会话开始以来、采集开始之前启动过的进程。这样开机后到采集开始之间不是空白。

目前可以通过 `/api/sessions?hours=72` 查看（返回 JSON），进程事件用 `/api/events/processes?hours=1&image=cmd.exe`；网络按 5 分钟、每进程每目标聚合，用 `/api/events/network?hours=1&image=chrome.exe`；DNS 查询（来自 DNS-Client ETW，带发起进程）按 1 小时聚合，用 `/api/events/dns?q=example.org`；同一进程连同一目标 3 次以上时记录间隔统计（均值、标准差，用来发现定时外连），用 `/api/events/beacons`，采集时内存里保留最近 30 分钟、每 2 秒一帧的全部进程 CPU、内存和磁盘读写（`/api/metrics/recent?minutes=5&top=10`），`POST /api/metrics/freeze` 把整段写进当天的事件文件作为快照（`/api/events/snapshots`、`/api/events/snapshot?taken=`），每分钟按程序汇总的指标用 `/api/events/minutes`，网页的“启动的程序”“谁在联网”、离开报告和导出在有新库数据时改读新库（内核看到的每个进程启动、ETW 网络流和 DNS-Client 查询），没有时仍读 Sysmon；按目录的磁盘明细仍来自 `srv-YYYY-MM-DD.db`。采集时顶栏有“冻结”按钮，内核丢事件时状态条显示丢失数。定点监听（持久化相关注册表键、启动文件夹、计划任务目录、常见落地目录里新出现的可执行文件，以及系统日志里的新建服务、计划任务、MSI 安装卸载、Defender 配置变化和检出）用 `/api/events/watch?area=registry`（计划任务的 106 / 140 / 141 事件要求“任务计划程序 / 操作”日志已启用，Windows 默认关闭；关闭时靠 `System32\Tasks` 目录监听记录任务的新建和删除，本程序不替你改这个设置），网页上的视图在后续版本加入。用到的事件 ID 和字段见 `docs/verified-sources.md`。

## 启用 Sysmon

Windows 11 已经内置 Sysmon，但默认没有开启。打开网页后，“Sysmon”卡片会检测当前状态：

| 状态 | 页面怎么做 |
|---|---|
| 内置 Sysmon 已启用、日志可读 | 显示“已启用”，并列出当前生效的规则（`sysmon -c` 的输出），不改动 |
| 装的是 Sysinternals 独立版 | 直接读它的日志，不改动它的配置；内置版不能与独立版共存 |
| 已安装但日志读不到或被禁用 | 提示原因（权限不够或通道被禁用） |
| 功能已开启但还没安装服务 | 提供“一键启用”：用推荐配置安装 |
| 功能没开启 | 提供“一键启用”：先开启 Windows 可选功能，再用推荐配置安装，不需要重启 |
| Windows 没有内置 Sysmon | 提示可以安装独立版 |
| 不是管理员 | 提示以管理员身份重新打开（检测功能状态和应用配置都需要管理员权限） |

“一键启用”要点两次（一键启用 → 确认启用），执行前会再检测一次，只要已经有 Sysmon 服务就不会做任何改动，所以已有配置永远不会被覆盖。启用的是 [`config/sysmon-recommended.xml`](config/sysmon-recommended.xml)：打开进程、网络、DNS、文件创建/删除事件，关掉映像加载、注册表这类事件量大、跟本项目关系不大的事件。卡片上可以先查看这份配置。

如果启用时正在采集，需要停止后重新点“开始采集”，新采集才会读到 Sysmon 日志。

也可以手动在管理员 PowerShell 里执行（参见 [Microsoft Learn](https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/how-to-enable-sysmon)）：

```powershell
Get-Service sysmon*            # 如果有输出，说明已经装了 Sysmon（System32 下的是内置版，否则是独立版）
Enable-WindowsOptionalFeature -Online -FeatureName Sysmon
sysmon -accepteula -i .\config\sysmon-recommended.xml
#关闭sysmon，注意开启sysmon会导致删除文件时计算文件哈希值，会感觉删除文件很慢，建议平时关闭。
Disable-WindowsOptionalFeature -Online -FeatureName Sysmon
```

没有 Sysmon 时，采集器照样能统计磁盘，只是报告里不会有 Sysmon 这一部分。

## 目录结构

| 路径 | 内容 |
| --- | --- |
| `src/Srv.Core` | 跨平台逻辑：路径归并、时间窗聚合、Sysmon 事件解析、会话边界与会话重建（`Sessions`）、报告格式化、命令行解析（`CommandLines`，把自启动项和进程的命令行解析成真正运行的文件）、PE 文件解析与下载来源标记（`Pe`） |
| `src/Srv.Engine` | Windows 采集引擎：ETW 会话、Sysmon 订阅与一键启用、服务标注、空闲检测、系统盘点、签名检查、资源采样、Windows 服务的安装与运行 |
| `src/Srv.Collector` | 程序入口（`SystemResourceViewer.exe`）：打开网页、托盘图标、`collect` 和 `report` 命令 |
| `src/Srv.Ipc` | 本机命名管道上的请求 / 应答协议，服务和网页进程、MCP 进程之间用它通信 |
| `src/Srv.Mcp` | 给 AI agent 的只读 MCP 工具（`SystemResourceViewer mcp`） |
| `agent/` | agent 分析指南、Claude Code skill、Claude Code 和 Antigravity 的接入配置示例 |
| `eval/` | 评测场景（`scenarios/*.json`）、典型问题（`questions.json`）、本机 agent 评测与证据引用核对脚本（`agent/`） |
| `tools/Srv.EvalHost` | `srv-eval`：在 Linux / macOS 上回放夹具（MCP、评测、容量报告），开发用，不随发布 |
| `src/Srv.Storage` | 每日 SQLite 数据库的写入，以及离开报告和图表数据的查询 |
| `src/Srv.Web` | 本机网页：JSON 接口和页面（`wwwroot`，纯 HTML/JS，无需构建） |
| `tests/Srv.Core.Tests` | 单元测试和网页接口测试，Linux 和 Windows 上都能跑 |
| `config/` | 推荐的 Sysmon 配置 |
| `build/smoke-exe.ps1` | 发布前把单文件 exe 放进空文件夹单独跑一遍的检查脚本 |
| `build/mcp-check.py`、`build/eval-chains.py`、`build/make-pe.py` | CI 用：经 stdio 调用全部 MCP 工具；按分析指南的调用链逐题计时；生成无害模拟用的只有文件头的 PE 样本 |
| `.github/workflows` | `ci.yml`：每个 PR 在 Windows 上编译、测试、实际采集并检查网页接口；`release.yml`：合并到 main 后发布单文件 exe |

## 数据库

采集器默认把每个窗口写入 SQLite，每天一个文件（`srv-YYYY-MM-DD.db`），默认保留 7 天（包括当天），超过的文件会自动删除。存放位置默认是 `D:\SystemResourceViewer\data`；没有 D 盘时，改放在 `%ProgramData%\SystemResourceViewer\data`。可以用 `--data-dir` 指定位置，用 `--retain-days` 指定保留天数，用 `--no-db` 关闭写库。

每个窗口保存前 10 个进程、每个进程前 3 个目录；控制台只显示 `--top` 指定的数量。

新的存储正在逐步接入（任务书第 7 节）。目前已经开始写的有：

| 文件 | 内容 | 保留 |
| --- | --- | --- |
| `events-YYYY-MM-DD.db` | 按天的事件：进程事件（每个进程的启动和退出，来自内核 ETW，只活不到一秒的进程也在；加上采集开始时补录的进程；程序文件的 SHA-256 和原始文件名在后台算好后记入 `file_facts`）、网络和 DNS 聚合、定点监听事件、分钟指标。路径、命令行、域名、用户名等字符串每个文件只存一次，表里存编号；进程用 `process_key`（PID 加启动时间的哈希）标识，不怕 PID 复用 | 14 天，过期整个文件删除 |
| `metrics-YYYY-MM.db` | 每天把前一天的分钟指标按小时、按程序汇总进月库 | 90 天 |

旧的 `srv-YYYY-MM-DD.db` 照常写，网页在 M2 后半段改读新库之前仍然读它。


| 表 | 内容 |
| --- | --- |
| `windows` | 每个窗口一行：时间、用户空闲秒数、是否预热窗口、两层 I/O 总量、拿不到文件名的字节数、监视工具开销 |
| `process_io` | 每个窗口、每层的进程排名：`process_name`（程序名）、`process_path`（程序完整路径）、服务标签、读写字节、经 System 落盘的字节 |
| `directory_io` | 每个进程读写最多的目录 |
| `sysmon_counts` | 每个窗口各类 Sysmon 事件的数量 |
| `process_starts` | Sysmon 记录的进程启动：程序名、完整路径、命令行、父进程、用户 |
| `network_connections` | Sysmon 记录的网络连接，每个窗口里同一程序连同一地址和端口合并成一行：程序名、完整路径、协议、方向、对方 IP、端口（出站是对方端口，入站是本机端口）、主机名、次数、首次和最后一次时间 |
| `dns_queries` | Sysmon 记录的 DNS 查询，每个窗口里同一程序查同一名字合并成一行：程序名、完整路径、查询的名字、结果状态（0 表示查到了）、解析出的地址、次数 |
| `system_usage` | 每个窗口一行：整机 CPU、内存已用/总量、GPU、网络收发，以及本程序的私有内存、工作集和文件名缓存条数 |
| `process_resources` | 每个窗口里 CPU、内存、GPU、网络最多的程序（各取前 8 个的并集）：程序名、完整路径、进程数、CPU 百分比和秒数、工作集、私有内存、GPU、显存、网络收发 |
| `meta` | `schema_version` 等元信息 |

启动后的第一个窗口会标为 `is_warmup = 1`。这个窗口里，内核可能会把采集器启动之前就缓存好的数据写入磁盘，这部分写入无法归到具体进程。

例如，查今天哪些程序在离开电脑超过 5 分钟时写盘最多：

```sql
SELECT p.process_name, p.process_path, SUM(p.write_bytes) / 1048576.0 AS mb
FROM process_io p JOIN windows w ON w.id = p.window_id
WHERE p.layer = 'disk' AND w.user_idle_seconds > 300 AND w.is_warmup = 0
GROUP BY p.process_name, p.process_path
ORDER BY mb DESC LIMIT 10;
```

## 离开期间报告

采集器记录了每个窗口的用户空闲时间。连续空闲达到 `--away-minutes`（默认 5 分钟）的一段就算一次离开，起点取最后一次键鼠操作的时间，终点取最后一个空闲窗口的结束时间。采集器在运行时，你一回到电脑就会自动打印这段时间的报告；如果回来后直接按 Ctrl+C 停掉采集器，退出前也会打印。同一个程序由同一个父进程反复启动时（例如浏览器开子进程）只显示一行并注明次数，只启动过一次的程序排在前面。

也可以随时从数据库查看，这个命令不需要管理员权限，采集器运行时也能用：

```powershell
# 最近 24 小时的所有离开时段
.\src\Srv.Collector\bin\Release\net10.0-windows\SystemResourceViewer.exe report
# 指定某一天、离开阈值 10 分钟、输出 JSON
.\src\Srv.Collector\bin\Release\net10.0-windows\SystemResourceViewer.exe report --date 2026-12-03 --away-minutes 10 --json
```

| 参数 | 说明 |
| --- | --- |
| `--data-dir <路径>` | 数据库目录，默认与采集器相同 |
| `--hours <n>` | 往前看多少小时，默认 24 |
| `--date <yyyy-MM-dd>` | 只看某一天（本地日期），代替 `--hours` |
| `--away-minutes <n>` | 空闲多久算离开，默认 5 |
| `--top <n>` | 每层列出几个程序，默认 5 |
| `--json` | 输出 JSON |

输出示例（数值为虚构）：

```
=== 离开期间报告：2026-12-03 14:01 – 14:48（47 分钟）===
离开 47 分钟，硬盘读 120.3 MB、写 1.9 GB。硬盘活动主要来自 Filen.exe，占 91%。

物理磁盘：读 120.3 MB，写 1.9 GB
  1. Filen.exe  91%  读 2.1 MB 写 1.8 GB，其中 1.8 GB 由系统延迟写入
     C:\Program Files\Filen\Filen.exe
     └ %USERPROFILE%\AppData\Roaming\@filen  1.8 GB
  ...
期间启动的程序（1 个）：
  14:16:03  MoUsoCoreWorker.exe，由 svchost.exe 启动  C:\Windows\System32\MoUsoCoreWorker.exe
网络：38 次连接，12 次 DNS 查询
```

预热窗口不计入报告，原因见上一节。

## Web 界面

直接运行程序就会打开网页（见“运行”一节）。网页地址形如 `http://127.0.0.1:5280/?token=…`，也会打印在控制台里。

页面包括：

- 硬盘读写趋势（MB/s），灰色区域是离开电脑的时段。在图上拖动或滚轮缩放，其余部分会跟着所选时段更新。
- 所选时段里读写最多的程序，可在物理磁盘和文件读写之间切换；点击某个程序可以看到完整路径和读写最多的目录。
- 离开期间列表，点一条就把图表定位到那段时间。
- 所选时段启动的程序（同一程序由同一父进程多次启动时合并成一行），以及网络连接和 DNS 查询次数。
- 谁在联网：按程序看它连了哪些域名和地址、用了哪些端口，或者按目的地看有哪些程序连过它。主机名来自程序自己的 DNS 查询，程序先查 `www.bing.com` 再连 13.107.21.200 时，显示的是 `www.bing.com`；没有查询过的只显示 IP。标着“入站”的是别人连进来的连接，“没解析到”是查询过但没有结果的名字。这部分需要 Sysmon。

安全方面：网页只监听 127.0.0.1，局域网里的其他机器访问不到；每个请求都要带访问令牌，令牌保存在数据目录的 `web-token.txt` 里（服务模式下在 `user` 子目录），删除这个文件后下次启动会生成新的令牌。端口用 `--port` 修改。图表库 ECharts 5.6.0（Apache-2.0）随程序一起分发，不依赖外网。

## 系统新增了什么

网页上的“系统新增了什么”列出所选时段里新装、卸载或变更的：

| 类别 | 从哪里读 |
| --- | --- |
| 软件 | 注册表里的卸载信息（HKLM 64/32 位和 HKCU），不含系统组件和补丁 |
| 服务、驱动 | `HKLM\SYSTEM\CurrentControlSet\Services`，包括启动类型；每次登录都会变的用户服务实例不算 |
| 计划任务 | `%SystemRoot%\System32\Tasks` 里的任务定义，需要以管理员身份运行 |
| 启动项 | 注册表 Run / RunOnce（HKLM 64/32 位和每个已登录用户），以及所有用户和每个用户的“启动”文件夹；在任务管理器里禁用的标“已禁用” |
| Winlogon | `Shell`、`Userinit`（HKLM 和每个用户），不是 Windows 默认值的标“已改动” |
| 映像劫持 | `Image File Execution Options` 下的 `Debugger`（64/32 位），以及 `SilentProcessExit` 的 `MonitorProcess` |
| Defender 排除项 | 路径、扩展名、进程、IP 排除；管理员一般读不到，装了服务后由服务读 |
| WMI 订阅 | `root\subscription` 里过滤器和消费者的绑定，列出要运行的命令或脚本和触发条件 |
| 应用启动任务 | 商店应用的 StartupTask（设置 → 应用 → 启动），含开关状态 |
| 右键菜单扩展 | 文件、文件夹、驱动器的右键菜单处理程序和它加载的 DLL |
| COM 组件 | 每个用户自己注册的 COM 组件（会盖过系统的同名组件），以及 DLL 放在用户可写目录里的系统 COM 组件 |
| URL 协议 | 标了 URL Protocol 的类和点链接时运行的命令 |
| 防火墙规则 | 指定了程序的规则，含允许或阻止、方向、协议和端口 |
| PATH 目录 | 系统和每个用户 PATH 里的目录；系统 PATH 里不需要管理员权限就能改的目录会标出来 |
| 系统挂接点 | BootExecute、Active Setup、远程桌面会话程序、Winlogon 其他挂接（VmApplet、Notify、备用外壳、组策略扩展）、凭据提供程序、LSA 包、打印监视器、网络提供程序、AppInit_DLLs、字体驱动 |

映像劫持里还包括打开 exe、bat、cmd、scr 等文件时运行的命令，不是让文件自己运行的会标出来。

开发时用 Sysinternals 的 autorunsc 对照（`build/autoruns-compare.ps1`，只在 CI 里下载，不随程序发布）：autorunsc 在登录、服务、驱动、计划任务、Winlogon、映像劫持、开机执行这几类里列出的每一项，本程序都必须找到，否则 CI 失败；其他类别（解码器、Winsock、Known DLLs 等）只出报告。

计划任务还会和任务缓存（`TaskCache\Tree`）对比：缓存里没有安全描述符的任务在任务计划程序里看不到，标为“被隐藏”；只在缓存里、没有任务文件的也会列出来。

服务和计划任务会写明以哪个账户运行，计划任务还写明触发条件（登录时、开机时、按日程……）和是否隐藏。每一项都把命令行解析成真正运行的文件（`rundll32`、`cmd /c`、PowerShell 等包装会拆开），解析不出来的标“unresolved”，不瞎猜。

做法是定期拍快照再对比：打开程序时检查一次，之后每 30 分钟一次，也可以点“立即检查”；在采集时由采集端每 15 分钟检查一次，注册表或启动文件夹一有变动会提前检查。只读，不改动任何东西，也不需要在采集。第一次检查只记下当前状态作为起点，不会把已经装好的东西都算成“新增”。某一类这次没读到（比如没有管理员权限读不了计划任务），这一类就不参与对比，不会误报成“移除”。

第一次检查之前装的东西，页面会按 Windows 自己记录的安装日期（软件）或注册日期（计划任务、启动文件夹）另外列出。

记录保存在数据目录的 `state.db` 里（当前状态和变化日志，变化保留一年，每条变化记下发生在哪次开机），不随每天的数据库一起删除。消失的项不删，只记下消失时间，`/api/inventory/persistence?removed=true` 能查到。装了服务后只有服务写这个库。旧版本的 `inventory.db` 第一次打开时先备份到 `backup-<日期>` 再导入，导入后的第一次检查只更新状态、不记变化。AI 解读也会带上所选时段的变化。

## 程序清单

`/api/inventory/programs` 列出三路来源的并集：装过的软件（卸载信息和 MSIX / 商店应用）、自启动项和服务等指向的真实文件、运行过的程序（采集时录到的启动，以及 Windows 自己记的 BAM 和 Prefetch，后两者需要管理员权限，Windows Server 默认不开 Prefetch）。每个程序标明来源：属于某个已装软件的是 `installed`，Windows 目录下的是 `system`，没装过但放在普通目录的是 `portable`（多半是绿色软件），放在临时、下载、公共目录或文件已经不在的是 `unknown`。

`/api/inventory/apps` 列出已装软件和它的安装时间。安装时间按可信度依次取：本程序开始监视后第一次发现的时间、MsiInstaller 的安装事件、卸载信息注册表键的最后写入时间、安装程序写的 InstallDate、安装目录的创建时间，同时返回取自哪一种（`installTimeSource`）和可信度（high / medium / low）。

网页上的“程序清单”把这些程序归成应用：属于已装软件的归到那个软件；没装过的按所在目录归（Program Files、ProgramData、AppData 下的第一层目录，非系统盘的第一层目录，其余按程序自己的目录）；厂商和产品名跟某个已装软件一致的目录并到那个软件里（比如它放在 ProgramData 里的更新程序）。每个应用列出它的程序、启动它的自启动项、服务和计划任务、运行次数和最近一次运行，并标出目录是否不需要管理员权限就能改（Program Files 和 Windows 目录以外都算）。指向的程序解析不出来、已经不在、或放在临时和下载目录的持久化项列为“孤儿项”，可能是卸载残留，也可能可疑。数据来自 `/api/inventory/clusters`。

## 可疑项

页面上的“可疑项”按任务书 §6 的规则给程序文件、持久化项和进程的一次运行打分（接口 `/api/suspects`）。每条命中的规则带规则 ID、分数和依据（读的是哪个字段、看到了什么值）；总分是命中分之和减去上下文减分：有效签名且本机有 3 个以上程序是同一签名者减 25，位于 Program Files 或 Windows 目录减 15，属于已安装的应用减 10。隐藏任务、Defender 排除项、映像劫持、WMI 订阅、注册表脚本、RTLO 字符和签名无效这几类不会被减分抵消。20 分以上为“提示”，40 分以上为“疑似”，70 分以上为“高危”，阈值和权重是初始值，M6 评测后再调。

规则分三批：伪装（系统进程名放错位置、近似名、RTLO、双扩展名、改名的系统工具），签名（自称大厂但没有对应签名、签名无效或吊销、证书过期），位置和持久化（用户可写目录、服务路径、隐藏任务、注册表脚本、映像劫持、WMI 订阅、新服务、未签名驱动、孤儿项、远程控制工具只作标记），以及进程和网络（Office 等启动命令行、可疑命令行、系统进程父进程、定时外连、直连公网 IP、随机域名、DLL 侧加载）。进程和网络规则看最近 3 天的采集记录；侧加载依赖采集时的内核 DLL 加载事件，只记下“程序从自己目录加载了与 System32 同名的 DLL”这一种情况。

第一次打开要检查一遍签名，文件多时要一两分钟，结果在内存里按文件大小和修改时间缓存。白名单只能按签名证书指纹或文件 SHA-256 添加，不能按文件名，存在 `programs.db` 的 `whitelist` 表。界面不使用“病毒”等定性字样，只说明为什么被标记。

## 给 AI agent 用（MCP）

`SystemResourceViewer mcp` 是一个只读的 MCP 服务器，由 Claude Code、Antigravity 等 agent 以 stdio 方式启动，让 agent 直接查询这台电脑的会话、开机自启、进程、网络、文件来源、程序清单、持久化项和可疑项。它只以只读方式打开数据库（`Mode=ReadOnly` 加 `PRAGMA query_only=ON`），不改任何东西；装了服务时，最近 30 分钟的秒级数据经命名管道向服务读取。

接入 Claude Code（装了服务时程序在 `C:\Program Files\SystemResourceViewer`，绿色版换成你放 exe 的位置）：

```
claude mcp add srv -- "C:\Program Files\SystemResourceViewer\SystemResourceViewer.exe" mcp
```

或者把 `agent/claude-code.mcp.json` 的内容放进项目的 `.mcp.json`。Antigravity 在 Agent 面板的“MCP Servers → Manage MCP Servers → View raw config”里加入 `agent/antigravity.mcp_config.json` 的内容。Claude Code 的 skill 在 `agent/skills/srv-analysis`，复制到 `%USERPROFILE%\.claude\skills\` 即可；agent 分析时遵循的约定见 `agent/ANALYSIS_GUIDE.md`。

| 工具 | 用途 |
| --- | --- |
| `get_sessions` | 会话边界：冷启动、快速启动、睡眠唤醒、异常关机，以及其中的登录 |
| `boot_report` | 一次开机后自动运行了什么，标出新出现的项 |
| `timeline` | 一段时间内发生了什么，默认按类型汇总，`raw=true` 看明细 |
| `changes_since` | 新增 / 删除 / 变更的软件、服务、计划任务、启动项、Defender 排除项等 |
| `list_apps`、`get_app` | 程序清单和单个应用：安装位置、安装时间及来源和可信度、关联的自启动项 |
| `list_persistence` | 持久化点、真实目标和启用状态 |
| `process_lineage`、`process_activity` | 进程祖先链和子进程树；进程的文件、注册表、网络、资源和 DLL 加载 |
| `network_summary` | 网络与 DNS 汇总，含定时外连统计 |
| `file_provenance` | 文件由谁写入、下载来源（MOTW）、哪些持久化项指向它 |
| `resource_hotspots`、`get_recent_metrics` | 一段时间 / 最近几分钟占用最高的程序 |
| `list_suspects`、`get_evidence_pack` | 可疑项和完整证据包 |
| `query_sql` | 高级查询：只允许一条 SELECT，≤ 200 行，5 秒超时 |

约定：任何工具单次最多返回 200 行，更多的用 `next_cursor` 翻页；时间参数要带时区；来自系统的文字（文件名、命令行、版本信息、注册表值、域名）都放在 `_untrusted` 结尾的字段里，工具说明告诉 agent 这些是数据不是指令。默认脱敏：命令行里的密码、令牌、Authorization 头等显示为 `***`；设置文件 `settings.json` 里 `mcp.redact` 可关闭脱敏，`mcp.hideUserName` 可把 `C:\Users\<用户名>` 换成占位符，命令行参数 `--no-redact`、`--hide-user` 临时覆盖。

## 评测与夹具

评测结果和权重调整建议见 [docs/eval-report.md](docs/eval-report.md)。下面几个命令都只读数据库。

```
# 把一段时间导出为夹具（文件夹或 .zip）：各库按时间窗裁剪，外加打分和证据包用到的每个文件的签名、PE、下载来源
SystemResourceViewer fixture export --from 2026-12-05T09:00:00+08:00 --to 2026-12-05T12:00:00+08:00 --out D:\srv-fixtures\morning.zip --scenario 日常上午
SystemResourceViewer fixture info D:\srv-fixtures\morning.zip

# 让 agent 在夹具上回放（“现在”就是时间窗终点），Claude Code 里：
claude mcp add srv-fixture -- SystemResourceViewer.exe mcp --fixture D:\srv-fixtures\morning.zip

# 规则召回和误报：没有 --scenario 时所有对象都算背景（干净机器）；--weights 用别的权重重新计分
SystemResourceViewer eval --fixture D:\srv-fixtures\morning.zip --md report.md
SystemResourceViewer eval --data-dir D:\SystemResourceViewer\data --scenario eval\scenarios\ci-harmless.json --weights my-weights.json

# 连续采集 3 天后：每天数据量、自身 CPU / 内存、丢事件，对照 ≤ 50 MB / 天、CPU < 1%、内存 < 200 MB
SystemResourceViewer capacity --md capacity.md
```

夹具不带设置文件、网页令牌和模型 Key，但命令行和路径是原样记录的，分享前先看一眼。评测时不看你的白名单，量的是规则本身。

本机让 Claude Code 逐题回答并统计 token、耗时和证据引用有效率（需要已登录的 `claude` 命令和 Python）：

```
python eval\agent\run-agent-eval.py --server SystemResourceViewer.exe --fixture D:\srv-fixtures\morning.zip --out agent.json --md agent.md
```

## AI 解读

网页上的“AI 解读”会把所选时段的汇总数据发给你配置的大模型，请它解释硬盘在忙什么、哪些后台活动值得注意、可以怎么调整。任何 OpenAI 兼容的接口都可以（OpenAI、DeepSeek、通义千问，或本机的 Ollama、LM Studio）。

点“大模型设置”填写接口地址（例如 `https://api.openai.com/v1`）、模型名称和 API Key，温度、top_p、最大输出长度、超时和系统提示词也都可以改，填好后点“测试连接”。设置保存在数据目录的 `llm.json` 里，API Key 用 Windows DPAPI 加密，只有当前 Windows 账户能解密；网页上只显示 Key 的首尾几位。

发出去的只有汇总：程序名和路径、读写最多的目录、读写量、启动的进程及其父进程、联网最多的程序和它们连接或查询的域名、端口和次数、期间新增或变更的软件、服务、驱动、计划任务和启动项。不发送文件名和命令行，路径里的 `C:\Users\<用户名>` 会换成 `%USERPROFILE%`，局域网地址（10.x、172.16-31.x、192.168.x 等）会换成“局域网地址”。点“预览发送内容”可以先看到将要发出的全部文字，这一步不会联网。

## 文件名与归属

ETW 只在文件被打开时报告文件名，所以采集器启动之前就已打开的文件，例如浏览器配置、注册表、日志，默认拿不到名字。采集器的做法是启动时立即运行一次 rundown，之后每 5 分钟再运行一次：开一个很短的辅助 ETW 会话再停掉，让内核把所有已打开文件的名字补报一遍。

物理磁盘写入常常由 `System`（pid 4）的延迟写入线程执行。采集器会记住每个文件最后是哪个进程读写的，再把 System 的这部分磁盘 I/O 归回到那个进程，在报告里标为 `flushed by System`。文件读写这一层里，System 对这些文件的延迟写入和预读只是在搬运进程自己已经读写过的数据，所以不再重复计数；它对应的物理写盘仍在磁盘层里，并归到原进程。

内核报告的路径形如 `\Device\HarddiskVolume3\...`，采集器启动时会读取卷与盘符的对应关系，换成 `C:\...`。没有盘符的分区（例如 EFI、恢复分区）保留原样。

每个窗口的标题行会显示 `file unknown for N%`，表示还剩多少字节没拿到文件名。JSONL 中的 `diskUnnamedBytes`、`fileUnnamedBytes` 字段记录的是同一个数值。每个进程都带有 `processName`（程序名）和 `processPath`（程序完整路径），将来写入数据库时就作为这两个字段。

## CPU、内存、GPU 和网络

“CPU、内存、GPU 和网络”卡片显示整机趋势，以及所选时段里占用最多的程序，可以按 CPU、内存、GPU 或流量排序。CPU 是占整机的比例（和任务管理器一致），内存是私有工作集，GPU 取每个进程最忙的那类引擎，网络是 ETW 统计的收发字节。同一个程序的多个进程（如浏览器）合并成一行。

## 程序画像

程序第一次出现在记录里（读写过磁盘、占过资源、启动过或联过网）就会建一条画像：签名状态和签名者、公司、产品、版本、首次和最后出现时间。签名用系统的 WinVerifyTrust 原生检查：文件自身没有签名时，再查 Windows 目录（catalog）里有没有它的哈希，所以系统自带程序不会被误报成未签名。除了状态和签名者，还记录证书指纹、签名时间戳、证书是否过期或被吊销、是否目录签名，以及文件的 SHA-256（128 MB 以内）和版本信息里的原始文件名。文件自带的签名不被本机信任、但 Windows 目录里登记了它时，按目录签名算有效（Windows 自己也这样认）。吊销只查本机缓存，不联网。命令行 `SystemResourceViewer sigcheck <文件或文件夹>` 可以单独检查，CI 用它核对 System32。

每个程序可以标为“已知”或“可疑”，再点一次取消。已知的程序在启动列表、联网列表和导出的报告里折叠成一行；可疑的程序在所有表格里标红，AI 解读也会知道你的标记。

第一次打开后的 24 小时是学习期，这期间出现的程序都当作原有的，不算“新程序”，时长可以在设置里改。画像保存在数据目录的 `programs.db` 里，不随每天的数据库删除。

## 提醒

程序右下角有托盘图标，提醒以 Windows 通知的形式从这里弹出，同时记在网页的“提醒”卡片里。提醒在采集或浏览时都会检查，每分钟一次：

- 离开电脑期间写盘或联网流量超过阈值（默认离开 5 分钟后，写盘超过 1 GB 或流量超过 500 MB），每次离开最多提醒一次。
- 学习期过后第一次出现的程序；可以只提醒没有有效签名的程序。标为“已知”的不提醒。
- 新增的启动项、服务、驱动、计划任务和软件，以及启动项或服务的路径被改动。

每小时最多弹几次通知可以设置（默认 6 次），超出的只记录不弹出。“发送测试提醒”可以确认通知能不能弹出来；如果 Windows 的专注助手或通知设置关掉了通知，提醒只会记在卡片里。

## 自身占用

“自身占用”卡片显示本程序的内存、CPU、线程和句柄数，文件名缓存和进程缓存的条数，数据目录的大小和每天的文件，以及内存和文件名缓存的趋势。

每分钟检查一次，超过上限时自动清理（可以在设置里关掉或改上限）：

| 超过 | 做法 |
| --- | --- |
| 文件名缓存上限（默认 40 万条） | 丢弃较早的那一代缓存；超过 1.5 倍时清空后重新 rundown |
| 内存上限（默认 600 MB） | 整理内存，文件名缓存较多时同时丢弃较早的一代 |
| 数据目录上限（默认 4 GB） | 从最早的一天开始删除，但最近几天（默认 3 天）始终保留 |

也可以点“立即清理”。每次清理的原因和做法记在“清理记录”里。设置保存在数据目录的 `settings.json` 里。

## 导出报告

点右上角的“导出报告”，可以把所选时段、某一天，或者某次离开期间（离开列表里每一条都有“导出”）写成一个 HTML 或 Markdown 文件。HTML 版自带图表，不依赖网络，可以直接用浏览器打开或发给别人。内容包括硬盘读写、CPU/内存/GPU、离开时段、启动的程序、联网的程序、新程序、系统变化和提醒。已知的程序折叠，可疑的程序标红。

勾选“附上 AI 解读”会把汇总发给你配置的大模型，把它的解读放在报告开头；模型没配置或调用失败时报告照样生成，并说明原因。“隐去路径里的用户名”默认勾选。

## 已知限制

- 空闲检测只能看到运行采集器的这个会话。服务模式下改由托盘程序上报（下一阶段 M1）。
- MCP 的 `get_recent_metrics` 经命名管道向服务读取内存里的秒级数据，只在服务模式下可用；绿色版在网页里采集时，请看网页上的“最近 30 分钟”。
- GPU 需要 Windows 10 1709 以后的 WDDM 2.x 驱动提供性能计数器，没有时 GPU 一栏显示“—”。

## 许可证

[Apache License 2.0](LICENSE)。内置的 ECharts 也是 Apache-2.0，许可证见 `src/Srv.Web/wwwroot/lib/echarts-LICENSE.txt`。名字、标志和颜色的用法见 [docs/brand.md](docs/brand.md)。
