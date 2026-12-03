# System Resource Viewer

这个项目要回答一个问题：Windows 11 空闲时，电脑到底在忙什么。比如硬盘为什么一直在响，后台在读写哪些文件，又连了哪些网络。

当前阶段是 **M0 原型**，一个命令行程序。它每 10 秒输出一次统计，告诉你这段时间里是哪些进程、在哪些目录下让磁盘忙起来的。方案和路线见[调研文档](https://claude.ai/artifact/Mpt4cmcDJdrA3zELuvCqxa)。

## 数据来源

| 来源 | 内容 | 作用 |
| --- | --- | --- |
| 内核 ETW `DiskIo` | 物理磁盘读写，精确到字节、进程和文件 | 回答“硬盘为什么在响” |
| 内核 ETW `FileIo` | 逻辑文件读写，包括命中缓存、没有真正落盘的部分 | 区分“读了很多文件”和“真的在读盘” |
| Sysmon 事件日志 | 进程启动/退出、网络连接、文件创建/删除、DNS 查询 | 交代“谁、从哪来、做了什么” |
| WMI `Win32_Service` | 服务所在的进程 ID | 把 `svchost.exe` 标注成具体服务，如 `wuauserv` |
| `GetLastInputInfo` | 用户多久没有操作 | 标记哪些时段属于空闲 |

Sysmon 不记录文件读写和磁盘吞吐量，所以磁盘这部分由 ETW 补齐。

## 运行

需要 Windows 11、[.NET 10 SDK](https://dotnet.microsoft.com/download)，并以**管理员身份**运行，因为内核 ETW 会话需要管理员权限。

```powershell
dotnet build -c Release
.\src\Srv.Collector\bin\Release\net10.0-windows\srv-collector.exe
# 把每个窗口的结果另存为 JSON 行，写到非系统盘：
.\src\Srv.Collector\bin\Release\net10.0-windows\srv-collector.exe --jsonl D:\srv\m0.jsonl
```

常用参数如下，完整列表见 `--help`：

| 参数 | 说明 |
| --- | --- |
| `--interval <秒>` | 统计窗口长度，默认 10 秒 |
| `--top <n>` / `--dirs <n>` | 每个窗口显示多少个进程，每个进程显示多少个目录 |
| `--no-fileio` | 只采集物理磁盘 I/O，开销更低 |
| `--no-sysmon` | 不读取 Sysmon |
| `--jsonl <路径>` | 每个窗口追加一行 JSON |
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

## 启用 Sysmon

Windows 11 已经内置 Sysmon，但默认没有开启。在管理员 PowerShell 里执行（参见 [Microsoft Learn](https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/how-to-enable-sysmon)）：

```powershell
Get-Service sysmon*            # 如果有输出，说明装了独立版 Sysmon，内置版不能与它共存，需要先卸载
Enable-WindowsOptionalFeature -Online -FeatureName Sysmon
sysmon -i .\config\sysmon-recommended.xml   # 首次安装并加载推荐配置
# 已经装过的话，只更新配置：
sysmon -c .\config\sysmon-recommended.xml
```

[`config/sysmon-recommended.xml`](config/sysmon-recommended.xml) 打开了进程、网络、文件创建/删除和 DNS 事件，关掉了映像加载、注册表这类事件量大、跟本项目关系不大的事件。后续版本会改成：程序先检测，如果没有配置，就提示你一键应用；如果已经有配置，就不覆盖。

没有 Sysmon 时，采集器照样能统计磁盘，只是报告里不会有 Sysmon 这一部分。

## 目录结构

| 路径 | 内容 |
| --- | --- |
| `src/Srv.Core` | 跨平台逻辑：路径归并、时间窗聚合、Sysmon 事件解析、报告格式化 |
| `src/Srv.Collector` | Windows 采集器：ETW 会话、Sysmon 订阅、服务标注、空闲检测 |
| `tests/Srv.Core.Tests` | 核心逻辑的单元测试，Linux 和 Windows 上都能跑 |
| `config/` | 推荐的 Sysmon 配置 |

## 已知限制（M0）

- 磁盘 I/O 是由内核延迟写入线程或缓存管理器发出时，会被记到 `System`（pid 4）名下，而不是最初写文件的那个进程。对照 `FileIo` 那一层，通常能看出真正的来源。
- 空闲检测只能看到运行采集器的这个会话。以后改成系统服务后，需要另加一个用户态小助手来上报空闲状态。
- 目前只在控制台输出，并可选写 JSONL，还没有数据库和界面。这两项属于 M1、M2。
