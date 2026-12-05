# 代码签名

计划申请 [SignPath Foundation](https://signpath.org/) 的免费开源代码签名。证书颁发给 SignPath Foundation，签名后 Windows 显示的发布者是 “SignPath Foundation”。条件见 <https://signpath.org/terms>。

## 申请前要满足的条件

| 条件 | 现状 |
| --- | --- |
| 整个项目用 OSI 认可的开源许可证，没有商业双许可 | 满足：Apache-2.0（`LICENSE`） |
| 不含闭源组件 | 满足：ECharts 是 Apache-2.0，TraceEvent、SQLite 等 NuGet 包都开源 |
| 已经以要签名的形式发布过，并持续维护 | 满足：Releases 里有单文件 exe |
| 下载页说明功能 | 满足：README |
| 不是“黑客工具”（扫描、利用漏洞或绕过安全机制） | 本程序只读记录、检测已发生的入侵痕迹，条款明确允许“检测实际的入侵、恶意软件或流氓软件”。申请时要写清楚这一点 |
| 数据传给用户没指定的地方要有隐私政策 | 满足：只有用户自己填了接口地址并点“AI 解读”时才发送，见下面的隐私声明 |
| 安装要有卸载 | 满足：`service uninstall` 和网页“移除” |
| 所有成员在 GitHub 和 SignPath 开启两步验证 | 需要你确认 |
| 每次签名要人工批准；二进制必须从仓库源码自动构建 | 发布流程改成：CI 构建 → 上传到 SignPath → 你在 SignPath 批准 → 签好的文件发布 |
| 签名文件的产品名和版本元数据一致 | 满足：`Directory.Build.props` 统一设置 Product，版本由发布流程传入 |

另一个要考虑的影响：现在每次合并到 main 都会自动发布。接入后每个版本都要你手动批准一次，建议改成只在推送 `v*` 标签时签名发布，main 上的自动版本继续不签名或改为预发布。

## 要放在 README 和发布页上的内容

SignPath 要求在项目首页和下载页使用 “Code signing policy” 这个标题，内容如下。批准后再加到 README，避免提前声称已签名。

```markdown
## Code signing policy

Free code signing provided by [SignPath.io](https://signpath.io), certificate by [SignPath Foundation](https://signpath.org).

- Committers and reviewers: [Zer00n](https://github.com/Zer00n)
- Approvers: [Zer00n](https://github.com/Zer00n)

Privacy policy: This program will not transfer any information to other networked systems unless specifically
requested by the user or the person installing or operating it. The only outbound connection is “AI 解读”, which
sends the report shown in “预览发送内容” to the API address the user entered, and only when the user asks for it.
```

## 申请步骤

1. 把带 `LICENSE`（Apache-2.0）的分支合并到 main。
2. GitHub 账户开启两步验证。
3. 在 <https://signpath.org/apply> 提交申请：仓库地址、项目说明（用上面的“检测而不是攻击”说法）、构建方式（GitHub Actions，`release.yml`）。
4. 批准后按 SignPath 给的项目 slug 和签名策略，在 `release.yml` 里加 `signpath/github-action-submit-signing-request` 步骤，并把上面的 “Code signing policy” 加到 README。
5. CI 里 `ci.yml` 断言开发构建“未签名”的检查保持不变：签名只发生在发布流程里。
