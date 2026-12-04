# 实机核实记录

> 任务书第 0 节第 3 条：事件 ID、注册表路径、二进制值含义必须在 Windows 11 24H2 / 25H2 实机上核实。本文件记录核实结果。
> 状态：**未核实** / **已核实**（注明系统版本、日期、核实方式） / **与任务书不符**（写出实际情况）。

## 会话边界（M1-4）

| 项 | 来源（任务书） | 状态 | 系统版本 | 备注 |
|---|---|---|---|---|
| 系统启动 / 关闭 | System，Kernel-General 12 / 13 | 已核实（CI） | Windows Server 2025 build 26100（windows-latest），2026-12-04 | 12 的 `StartTime`、13 的 `StopTime` 是 UTC 时间字段，比日志时间更准；M1-4 用它们 |
| 启动类型 | Kernel-Boot 27 boot type 字段 | 部分核实（CI） | 同上 | 字段名 `BootType`，冷启动为 0；1 快速启动、2 休眠恢复待你本机核实（T3） |
| 睡眠 / 唤醒 | Kernel-Power 42；Power-Troubleshooter 1 | 未核实 | | runner 不睡眠；按 42 的 `TargetState`、1 的 `SleepTime` / `WakeTime` 实现，另加现代待机 506 / 507 |
| 异常关机 | Kernel-Power 41 | 未核实 | | |
| 登录 / 注销 | Winlogon 7001 / 7002 | 已核实 7001（CI） | 同上 | 字段 `TSId`、`UserSid`；7002 待本机 |

## 系统事件日志（M2-5）

| 项 | 来源（任务书） | 状态 | 系统版本 | 备注 |
|---|---|---|---|---|
| 新建服务 | System，Service Control Manager 7045 | 未核实 | | |
| 计划任务注册 / 更新 / 删除 | TaskScheduler/Operational 106 / 140 / 141 | 未核实 | | 该日志默认可能未启用 |
| MSI 安装 / 卸载 | Application，MsiInstaller 1033 / 1034 / 11707 / 11724 | 未核实 | | |
| Defender 配置变化与检测 | Windows Defender/Operational 5007、1116 / 1117 | 未核实 | | |

## 注册表与文件（M3）

| 项 | 路径 / 含义（任务书） | 状态 | 系统版本 | 备注 |
|---|---|---|---|---|
| StartupApproved 启用状态 | `Explorer\StartupApproved\Run` 等，首字节 02 / 06 启用、03 禁用 | 未核实 | | |
| BAM | `HKLM\SYSTEM\CurrentControlSet\Services\bam\State\UserSettings\<SID>` | 未核实 | | |
| 隐藏计划任务 | `TaskCache\Tree` 缺少 SD 值 | 未核实 | | |
| Defender 排除项 | `HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions` | 未核实 | | 需 SYSTEM 读取 |
| Prefetch 压缩格式 | `C:\Windows\Prefetch\*.pf`，Win10+ 为 MAM 压缩 | 未核实 | | |

## 已在 CI（windows-latest）上验证过的现有能力

| 项 | 方式 | 来源 PR |
|---|---|---|
| 内置 Sysmon 可选功能开启与推荐配置安装 | runner 默认未开启，CI 真实执行一键启用 | PR 10 |
| 内核 ETW DiskIO / FileIO / Process / TcpIp 采集 | 管理员冒烟采集并检查数据库 | PR 1-13 |
| Uninstall / Services / Tasks / Run / 启动文件夹盘点 | CI 造变化后检查 `inventory.db` | PR 12 |
