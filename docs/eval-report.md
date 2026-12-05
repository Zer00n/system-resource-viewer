# M6 评测报告

任务书 §9 要求的评测：夹具回放、评测场景、§9.3 三项指标（每条规则的召回率与干净机器误报数、证据引用有效率、每个问题的 token 与耗时），再加 §10 的 3 天性能容量报告和规则权重的调整建议。

数据来源分两类。能在 GitHub 的 Windows runner 上自动产生的，由 CI 的 “M6 evaluation” 步骤每次提交都跑一遍，数字出自该步骤的日志和工件 `m6-eval`；需要长时间运行、真实模型或用户自己机器的，本报告给出方法和命令，数字标注为“待本机”。

## 1. 结论

1. 无害模拟场景的 28 条预期规则全部命中（召回 100 %），29 条规则里只有 `SIG_EXPIRED` 不在 CI 场景中（runner 上造不出过期证书的签名文件），由单元测试覆盖。
2. 干净背景（CI runner 上非植入的 988 个文件、全部持久化项和进程）上“高危”为 0，“疑似”为 0，“提示”6 到 7 个（见 §3.2，修复两处误报之后的数字）。背景最高分 35，预期高危的植入项最低 320，阈值 20 / 40 / 70 两侧都有很大余量。
3. 评测找出一个真实缺陷并已修复：MCP 打分时拿不到文件修改时间，`PE_TIMESTAMP_ANOMALY` 把 129 个干净文件判成“编译时间晚于修改时间 0001-01-01”，让 4 个背景对象升到“疑似”。网页和导出报告不受影响（它们直接读磁盘），受影响的是 v1.0.x 里 M5 发布的 MCP `list_suspects` / `get_evidence_pack`。
4. 另外两处规则逻辑误报已修：微软用 CN 为 “.NET” 的证书签 MSBuild、VBCSCompiler 等 .NET 文件，原来被当成“自称微软却没有微软签名”；`wininet.dll` 被当成 `wininit.exe` 的仿冒名。
5. 权重与阈值保持任务书初始值不变（理由见 §6），2026-12-05 已确认（Q7、T7）。
6. 证据引用有效率和真实 agent 的 token 消耗需要模型，CI 里没有；校验脚本和运行脚本已就绪，等你本机跑一次（T8）。3 天容量同样等你本机连续采集后跑 `srv-collector capacity`（T5）。

## 2. 方法

### 2.1 夹具与回放（M6-1）

`srv-collector fixture export` 把数据目录里一个时间窗口复制成独立夹具：各库用 `VACUUM INTO` 拷贝后裁剪到窗口（进程事件保留窗口内活跃的进程及其父进程链，网络、DNS、信标按各自的回看宽度留余量，状态库删除窗口结束后才出现的变化），另写一个 `fixture.db` 记录打分和证据包看过的每个文件的事实（是否存在、大小、时间、签名、PE 头、网络标记）。夹具不含设置、网页令牌和模型密钥。

回放时 `srv-collector mcp --fixture <夹具>` 以夹具的结束时间为“现在”，文件事实全部从 `fixture.db` 读，因此可以在另一台机器（包括 Linux 上的 `tools/Srv.EvalHost`）得到与录制机器相同的结果。单元测试和 CI 都核对“实时数据目录打分”与“夹具回放打分”逐项相同（CI 本次 53 个对象 id 与分数完全一致）。

### 2.2 场景

| 任务书场景 | 本次怎么做 | 状态 |
|---|---|---|
| 无害模拟 | CI 在 runner 上植入 19 组对象：AppData 下改名的 svchost、指向用户目录的服务和隐藏计划任务、仿冒名、双扩展名、RTLO、签名损坏的文件、未签名驱动、AnyDesk、加壳和未来编译时间的 PE（`build/make-pe.py` 生成）、WMI 订阅、注册表脚本块、IFEO 调试器、孤儿启动项、WINWORD 拉起 cmd、父进程不对的 svchost、可疑命令行、侧加载 DLL、DGA 域名 / 直连 IP / 定时信标、Defender 排除项。场景文件 `eval/scenarios/ci-harmless.json` | CI 每次运行 |
| Windows 原生行为 | 采集期间触发 Defender 快速扫描、`UsoClient StartScan`（Windows 更新扫描），并记录 Delivery Optimization 与搜索索引服务状态 | CI 每次运行 |
| 干净基线 | CI runner 上非植入的部分当作干净背景。它是装满开发工具的服务器镜像，不是新装系统，所以比真实的新装机器更“吵” | CI 每次运行；新装系统 3 天待本机 |
| 正常但吵闹（国产软件） | 需要真实安装输入法、网盘、远控、安全软件、游戏平台 | 待本机（T6） |
| 持久化与伪装（Atomic Red Team） | 需要隔离虚拟机 | 待本机，步骤见 §7 |
| 真实样本 | 只能由你在隔离沙箱中自行录制 | 待本机，步骤见 §7 |
| 多机差异 | 需要多台机器 | 待本机，步骤见 §7 |

### 2.3 评测器

`srv-collector eval` 按 `list_suspects` 的方式打分，然后对照场景：场景里的 `planted` 正则决定哪些对象算植入项，其余全部算背景；每条期望写明对象通配符、必须命中的规则和最低等级。评测忽略用户白名单（测的是规则本身）。`--weights` 可以换一组权重重新打分，用来试调参，不改程序默认值。

## 3. 指标一：规则召回与干净机器误报

### 3.1 每条规则的召回（CI 场景 ci-harmless）

| 规则 | 权重 | 预期命中 | 实际命中 | 召回 |
|---|---|---|---|---|
| MASQ_SYSPROC_PATH | 60 | 1 | 1 | 100 % |
| MASQ_SYSPROC_PARENT | 50 | 1 | 1 | 100 % |
| MASQ_NAME_LOOKALIKE | 40 | 1 | 1 | 100 % |
| MASQ_RTLO | 60 | 1 | 1 | 100 % |
| MASQ_DOUBLE_EXT | 40 | 1 | 1 | 100 % |
| PE_ORIGNAME_MISMATCH | 40 | 1 | 1 | 100 % |
| SIG_VENDOR_CLAIM_UNSIGNED | 45 | 1 | 1 | 100 % |
| SIG_INVALID | 40 | 1 | 1 | 100 % |
| SIG_EXPIRED | 5 | 0 | 0 | 仅单测 |
| SIDELOAD_UNSIGNED_SYSDLL | 45 | 1 | 1 | 100 % |
| LOC_PERSIST_USER_WRITABLE | 15 | 1 | 1 | 100 % |
| LOC_SERVICE_USER_WRITABLE | 35 | 1 | 1 | 100 % |
| PATH_UNQUOTED_SERVICE | 15 | 1 | 1 | 100 % |
| PE_PACKED | 10 | 1 | 1 | 100 % |
| PE_TIMESTAMP_ANOMALY | 10 | 1 | 1 | 100 % |
| PROC_OFFICE_SPAWN_SHELL | 40 | 1 | 1 | 100 % |
| CMD_SUSPICIOUS | 30 | 1 | 1 | 100 % |
| NET_BEACON | 30 | 1 | 1 | 100 % |
| NET_DIRECT_IP | 10 | 1 | 1 | 100 % |
| NET_DGA_LIKE | 15 | 1 | 1 | 100 % |
| PERSIST_DEFENDER_EXCLUSION | 60 | 1 | 1 | 100 % |
| PERSIST_HIDDEN_TASK | 70 | 1 | 1 | 100 % |
| PERSIST_REG_SCRIPT_BLOB | 45 | 1 | 1 | 100 % |
| PERSIST_IFEO_DEBUGGER | 45 | 1 | 1 | 100 % |
| PERSIST_WMI_SUBSCRIPTION | 40 | 1 | 1 | 100 % |
| SVC_NEW | 10 | 1 | 1 | 100 % |
| DRV_UNSIGNED | 50 | 1 | 1 | 100 % |
| ORPHAN_PERSISTENCE | 15 | 1 | 1 | 100 % |
| RMM_TOOL | 0（下限规则） | 1 | 1 | 100 % |

植入项等级：高危 10、疑似 8、提示 2（另有 1 项只靠网络规则、按设计停在“无”）。每个植入项都达到场景要求的最低等级，其中伪装成 svchost 的服务要求“高危”，实得 320 分。

需要说明的是，每条规则只有一两个植入样本，100 % 召回说明规则按设计工作，不能当成对真实攻击的检出率。真实检出率要靠 Atomic Red Team 和真实样本场景（§7）。

### 3.2 干净背景上的误报

| 版本 | 背景 提示 / 疑似 / 高危 | 背景最高分 |
|---|---|---|
| 修复前（提交 d76b0e0） | 5 / 4 / 0 | 45 |
| 修复时间戳缺陷后（81edc8b） | 9 / 0 / 0 | 35 |
| 再修 .NET 签名与 wininet 后（2c5adae） | 6 / 0 / 0 | 35 |

修复前 `PE_TIMESTAMP_ANOMALY` 在背景里命中 129 个对象；修复后为 0。

最近一次剩下 6 个“提示”，加上上一次出现过的 1 个 Azure 代理组件（取决于它在采集窗口里有没有联网），逐个看：

| 分数 | 对象 | 规则 | 判断 |
|---|---|---|---|
| 35 | `C:\tools\Apache24\bin\httpd.exe`（Apache 服务） | LOC_SERVICE_USER_WRITABLE | 属实。C 盘根下新建的目录默认允许已登录用户修改，服务程序放在这里确实能被普通用户替换 |
| 35 | `C:\ProgramData\Chocolatey\lib\NSSM\tools\nssm.exe`（nginx 服务） | LOC_SERVICE_USER_WRITABLE | 按路径判断属实；Chocolatey 可能收紧了这个目录的权限，规则目前只看路径不看 ACL |
| 30 | `C:\`、`D:\` 两条 Defender 排除项 | PERSIST_DEFENDER_EXCLUSION | 属实，runner 镜像把整盘排除在 Defender 之外。盘点开始前就存在，按 T7 的做法计一半分 |
| 30 | `cmd.exe` 执行 `echo certutil -urlcache …` | CMD_SUSPICIOUS | 这是 CI 自己植入的命令行，只是植入正则按路径匹配，认不出是植入项，算作背景 |
| 20 | `C:\WindowsAzure\…\WaAppAgent.exe`、`WindowsAzureGuestAgent.exe` | LOC_SERVICE_USER_WRITABLE + NET_DIRECT_IP | Azure 虚拟机代理，访问 Azure 固定地址 168.63.129.16。路径不在 Program Files 下，所以按路径判为可写；这个目录通常只允许管理员写。普通家用机器上不会有 |

还在背景里出现、但被减分压到提示以下的规则（不影响等级）：`LOC_PERSIST_USER_WRITABLE` 11 个（ProgramData 下 GitHub、Visual Studio 安装器的 COM 和启动项），`ORPHAN_PERSISTENCE` 5 个（Edge 更新服务指向已删除文件、`atmfd.dll` 字体驱动在 Server 2025 上已移除，以及两条 Active Setup 项：CI 打印了注册表原值，StubPath 本身就只剩 `/UserInstall` 和 `U`，是系统里残留的无效项，判为孤儿属实），`SVC_NEW` 1 个（CI 自己装的 Sysmon）。

## 4. 指标二：证据引用有效率

定义：agent 结论里每条形如 `工具.字段 = 值` 的证据引用，若该字段在同一次会话里该工具真实返回的结果中存在、且值一致，算有效。有效率 = 有效引用数 / 引用总数。`agent/ANALYSIS_GUIDE.md` 要求每条支持或反对证据都注明字段，正是为了能这样核对。

工具：`eval/agent/citations.py` 解析引用并按路径（含列表下标和 `[]` 任一元素）在工具结果里查找，值为 null 的字段视为“已省略”；CI 里跑它的自测（9 条样例引用，6 条有效，3 条故意写错的被判无效）。`eval/agent/run-agent-eval.py` 用 Claude Code 的 `claude -p` 连接 `mcp --fixture`，逐个问 `eval/questions.json` 里的 6 个问题，记录每次工具调用和返回，算出每题的有效率、是否说了“安全”（指南禁止）、token 和耗时。

结果：待本机。CI 没有模型，本云端环境的 Claude Code 也没有登录。你本机已经装了 Claude Code，运行一次即可得到数字：

```
srv-collector fixture export --hours 24 --out D:\srv-eval\me.zip --scenario 本机
python eval\agent\run-agent-eval.py --server srv-collector.exe --fixture D:\srv-eval\me.zip --out D:\srv-eval\agent.json --md D:\srv-eval\agent.md
```

也可以用 CI 工件 `m6-eval` 里的 `ci-fixture.zip` 代替自己的夹具，这样问的就是 CI 场景里的植入项。

## 5. 指标三：每个问题的 token 与耗时

真实 agent 的 token 和耗时同样待本机（上面的脚本会一并给出）。CI 能测的是“按指南推荐的工具链调用一遍”的成本：`build/eval-chains.py` 对夹具逐个调用，记录每次耗时和返回字符数，token 按字符数 / 4 估算。它代表 agent 读到的工具输出量，不含模型自己的推理和回答。

| 问题 | 工具调用 | MCP 端耗时 | 返回字符 | 估算 token | 单次最多行数 |
|---|---|---|---|---|---|
| 开机后自动运行了什么（boot） | 5 | 370 ms | 51 215 | 约 12 800 | 78 |
| 这段时间发生了什么（window） | 5 | 113 ms | 59 363 | 约 14 800 | 100 |
| 这个程序是谁装的（installer） | 3 | 152 ms | 10 073 | 约 2 500 | 6 |
| 这个可疑项怎么看（suspect） | 3 | 257 ms | 15 554 | 约 3 900 | 20 |
| 后台谁在联网（network） | 2 | 27 ms | 9 616 | 约 2 400 | 20 |
| 谁最占资源（hotspot） | 1 | 26 ms | 8 095 | 约 2 000 | 10 |

所有调用都在 200 行上限内，工具端耗时都在 0.4 秒以内，瓶颈在模型侧。单次最大的返回是不带过滤的 `list_persistence`（约 75 000 字符、200 行）和 `query_sql` 全表查询（约 58 000 字符），boot 与 window 两条链的成本主要来自这两类调用。指南已经要求先按类型或时间过滤再下钻，如果本机实测 token 偏高，下一步可以把 `list_persistence` 的默认条数从 200 降到 50。

## 6. 规则权重与阈值的调整建议（Q7，2026-12-05 已确认保持初始值）

建议：29 条规则的权重和“提示 20 / 疑似 40 / 高危 70”三个阈值都保持任务书初始值，不调整。

理由如下。第一，分隔已经足够：修复后背景最高 35 分，低于疑似线；预期高危的植入项最低 320 分，远高于高危线；背景“高危”和“疑似”都是 0，达到 M4 验收要求。第二，剩下的“提示”里，4 个是属实的风险配置（可写目录里的服务、整盘 Defender 排除），1 个是 CI 自己植入的命令行，其余是 Azure 专有组件，降低权重会同时削弱对真实问题的提示。第三，本次查出的误报都来自逻辑缺陷（文件时间缺失、证书名称、真实系统文件名），修逻辑比调权重更准确，调权重只会掩盖缺陷。

同时请一并确认 T7 里三处任务书没写死的做法：盘点开始前就存在的 Defender 排除项按一半（30 分）计；没有程序文件的持久化项（如排除项本身）无法按证书指纹或哈希加白名单；被禁用的启动项不计位置分和孤儿分。CI 数据里这三条都按预期工作。

调参的数据依据目前只有 CI 一台机器。国产软件场景（T6）和 Atomic Red Team 场景跑过之后，如果出现大量属实但无害的命中，再用 `srv-collector eval --weights` 做试算，把建议写回本节，再请你确认一次，确认后才改程序默认值。

后续可做的逻辑改进（不在本次 PR）：`LOC_SERVICE_USER_WRITABLE` 和 `LOC_PERSIST_USER_WRITABLE` 改为读取目录的实际 ACL，而不是只看路径，这样 Chocolatey、Azure 代理、Defender 平台目录这类实际受保护的路径就不会被计分。

## 7. 3 天性能与容量报告

验收目标（任务书 §10 M2）：连续运行 3 天平均每天 ≤ 50 MB；采集进程平均 CPU < 1 %；内存 < 200 MB；过期分库自动删除。

`srv-collector capacity` 按天统计事件库、磁盘明细库的大小，采集进程每分钟的 CPU 与内存（来自自身的分钟指标），以及丢失的 ETW 事件；采集满 20 小时的天才计入“整天”，并按保留期（事件 14 天、磁盘明细 7 天、月指标 90 天）估算稳定后的数据目录总大小。

CI 只能采集几分钟，数字仅说明工具可用，不能用于验收：

| 日期 | 事件库 | 磁盘明细库 | 合计 | 采集分钟 | 自身 CPU 平均 | 峰值 | 内存峰值 | 丢事件 |
|---|---|---|---|---|---|---|---|---|
| CI，2026-12-05 | 0.4 MB | 0.3 MB | 0.7 MB | 7 | 3.21 % | 5.71 % | 138.5 MB | 0 |

CI 的 CPU 偏高是因为这 7 分钟里同时在做开机补录、两轮完整盘点、Defender 扫描和更新扫描，不代表空闲时的开销。

待本机（T5）：连续采集 3 天后运行

```
srv-collector capacity --md D:\srv-eval\capacity.md
```

把输出贴回来即可，报告会写进本节。

## 8. 没有覆盖的场景和录制方法

Atomic Red Team、真实样本、多机差异三类场景需要你的隔离虚拟机或其他机器。流程相同：

1. 在目标机器上运行 srv-collector 并点“采集”。
2. 执行要测试的操作。Atomic Red Team 建议先跑任务书列出的 T1036（伪装）、T1547（自启动）、T1053（计划任务）、T1543（服务）、T1562.001（Defender 排除项）。
3. 导出这段时间：`srv-collector fixture export --hours 2 --scenario art-t1547 --out art-t1547.zip`。
4. 把 `eval/scenarios/ci-harmless.json` 复制一份，按实际植入的对象改写 `planted` 正则和期望规则，运行 `srv-collector eval --fixture art-t1547.zip --scenario art-t1547.json --md art-t1547.md`。

夹具里保留了命令行和路径的原文，分享前请先看一遍。多机差异只需要在每台机器上各导出一个不带场景的夹具，用 `srv-collector eval --fixture <夹具>`（不带 `--scenario`，全部算背景）比较各机的背景命中。

## 9. 复现

| 内容 | 命令或位置 |
|---|---|
| CI 全流程 | `.github/workflows/ci.yml` 的 “M6 evaluation” 步骤，工件 `m6-eval`（eval.md / eval.json、chains.json、capacity.md、ci-fixture.zip） |
| 本地回放 CI 夹具 | `srv-eval mcp --fixture ci-fixture.zip`（`tools/Srv.EvalHost`，Linux 也能跑） |
| 重新评测 | `srv-collector eval --fixture ci-fixture.zip --scenario eval/scenarios/ci-harmless.json` |
| 试算权重 | 同上加 `--weights my-weights.json`（内容如 `{"LOC_SERVICE_USER_WRITABLE": 25}`） |
| 单元测试 | `dotnet test tests/Srv.Core.Tests`（夹具、评测器、回归测试在 FixtureEvalTests） |
