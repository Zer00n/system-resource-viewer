# 品牌规范

## 名字

| 场合 | 写法 |
| --- | --- |
| 中文名（界面、托盘、通知、中文文档） | 系统资源查看器 |
| 英文名（文件版本信息、服务显示名、英文文档） | System Resource Viewer |
| 标语 | 你离开时，电脑在忙什么 |
| 程序文件、服务名、安装目录、命名管道 | `SystemResourceViewer`（`SystemResourceViewer.exe`、`%ProgramFiles%\SystemResourceViewer`、`\\.\pipe\SystemResourceViewer.Service`） |
| 下载文件 | `SystemResourceViewer-<版本>-win-x64.exe`，装成服务时复制为 `SystemResourceViewer.exe` |
| 短名（仅代码和配置内部：MCP 服务名 `srv`、命名空间 `Srv.*`、localStorage 前缀 `srv-`） | SRV |

不要在给用户看的地方写 SRV、srv-collector 或其他缩写。

## 文件版本信息

`Directory.Build.props` 统一设置 Product、Company、Copyright；程序的 FileDescription（任务管理器里显示的名字）是 System Resource Viewer。版本号由发布流程传入。

## Logo

![标志](../assets/brand/logo-512.png)

磁盘加波形：一圈月光色的盘片，横穿一道读取蓝的脉冲，放在深夜蓝圆角方块上。意思是“硬盘在响，这里能看到是谁”。

所有图形都由 `build/brand-assets.py` 从同一组形状画出，改标志只改这个脚本，再运行 `python build/brand-assets.py`：

| 文件 | 用途 |
| --- | --- |
| `assets/brand/logo.svg`、`logo-512.png` | 大尺寸标志（48 px 以上） |
| `assets/brand/logo-small.svg` | 小尺寸标志（32 px 及以下，线条更粗） |
| `assets/brand/banner.png` | README 顶部横幅（1280×320） |
| `assets/brand/social-preview.png` | GitHub 社交预览图（1280×640） |
| `src/Srv.Collector/Assets/app.ico` | 程序图标，16–256 px |
| `src/Srv.Collector/Assets/tray-*.ico` | 托盘图标，按状态各一个 |
| `src/Srv.Web/wwwroot/favicon.svg` | 网页标签图标；网页页眉和导出报告内嵌同一个图形 |

用法：

- 圆角为边长的 22%（256 格上 56）。背景渐变 `#2a2f5c` → `#141733`，不换背景色、不拉伸、不加阴影。
- 32 px 及以下用 `logo-small`，不直接缩小大图。
- 四周至少留出边长 1/8 的空白。放在同样是深夜蓝的底上时，加一圈 16% 白色的细边（横幅就是这样）。

托盘图标右下角的圆点表示状态：

| 状态 | 圆点 |
| --- | --- |
| 浏览模式 | 无 |
| 采集中 | 绿 `#3ccb6a` |
| 服务模式 | 紫 `#9887ef` |
| 有新提醒（打开页面后消失） | 琥珀 `#f0a531` |

## 颜色

品牌色与数据色分开。数据色是产品语言的一部分，报告、截图、配图都沿用，不要挪作装饰。

| 用途 | 浅色主题 | 深色主题 |
| --- | --- | --- |
| 品牌：深夜蓝（图标背景、页眉标志） | `#2a2f5c` → `#141733` | 同左 |
| 品牌：月光（图标前景） | `#f3e7c4` | 同左 |
| 界面强调色（按钮、选中） | `#2563eb` | `#4b8bff` |
| 数据：读取 / CPU | `#257de0` | `#338ced` |
| 数据：写入 / 内存 | `#f47230` | `#e76624` |
| 数据：GPU | `#00b894` | `#00a888` |
| 数据：网络 | `#6a4ce2` | `#9887ef` |
| 数据：离开时段 | `rgba(100,112,130,.12)` | `rgba(150,162,182,.1)` |

完整的界面 token 在 `src/Srv.Web/wwwroot/style.css`，以那里为准。

## 字体

界面用系统字体：Segoe UI Variable Text、Segoe UI，中文退回微软雅黑；等宽用 Cascadia Mono，退回 Consolas。品牌物料（横幅、社交预览图）用同样的组合，不另引字体。
