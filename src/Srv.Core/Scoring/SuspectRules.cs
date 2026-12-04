namespace Srv.Core.Scoring;

/// <summary>A rule's id, initial weight and the words shown for it.</summary>
/// <param name="Title">One line: what was found.</param>
/// <param name="Explain">Why it matters, and the harmless reasons it can also happen.</param>
public sealed record RuleInfo(string Id, int Weight, string Title, string Explain);

/// <summary>The rule list of task book §6.3 with its initial weights.</summary>
public static class SuspectRules
{
    public const string MasqSysprocPath = "MASQ_SYSPROC_PATH";
    public const string MasqSysprocParent = "MASQ_SYSPROC_PARENT";
    public const string MasqNameLookalike = "MASQ_NAME_LOOKALIKE";
    public const string MasqRtlo = "MASQ_RTLO";
    public const string MasqDoubleExt = "MASQ_DOUBLE_EXT";
    public const string PeOrignameMismatch = "PE_ORIGNAME_MISMATCH";
    public const string SigVendorClaimUnsigned = "SIG_VENDOR_CLAIM_UNSIGNED";
    public const string SigInvalid = "SIG_INVALID";
    public const string SigExpired = "SIG_EXPIRED";
    public const string SideloadUnsignedSysdll = "SIDELOAD_UNSIGNED_SYSDLL";
    public const string LocPersistUserWritable = "LOC_PERSIST_USER_WRITABLE";
    public const string LocServiceUserWritable = "LOC_SERVICE_USER_WRITABLE";
    public const string PathUnquotedService = "PATH_UNQUOTED_SERVICE";
    public const string PePacked = "PE_PACKED";
    public const string PeTimestampAnomaly = "PE_TIMESTAMP_ANOMALY";
    public const string ProcOfficeSpawnShell = "PROC_OFFICE_SPAWN_SHELL";
    public const string CmdSuspicious = "CMD_SUSPICIOUS";
    public const string NetBeacon = "NET_BEACON";
    public const string NetDirectIp = "NET_DIRECT_IP";
    public const string NetDgaLike = "NET_DGA_LIKE";
    public const string PersistDefenderExclusion = "PERSIST_DEFENDER_EXCLUSION";
    public const string PersistHiddenTask = "PERSIST_HIDDEN_TASK";
    public const string PersistRegScriptBlob = "PERSIST_REG_SCRIPT_BLOB";
    public const string PersistIfeoDebugger = "PERSIST_IFEO_DEBUGGER";
    public const string PersistWmiSubscription = "PERSIST_WMI_SUBSCRIPTION";
    public const string SvcNew = "SVC_NEW";
    public const string DrvUnsigned = "DRV_UNSIGNED";
    public const string OrphanPersistence = "ORPHAN_PERSISTENCE";
    public const string RmmTool = "RMM_TOOL";

    private const string CrackNote = "破解补丁、注册机和激活工具常常同时具备这些特征（没有签名、冒用厂商名、放在下载或临时目录、加壳），所以会被标出来；这不等于确认有害，但这类工具本身也常被用来夹带其他程序。";

    public static readonly IReadOnlyList<RuleInfo> All =
    [
        new(MasqSysprocPath, 60, "系统进程名出现在不该出现的位置",
            "svchost、lsass、csrss 等系统程序只应在 Windows\\System32 下。同名文件放在别处，常见于借系统名字躲避注意的程序；也可能是某些软件自带的同名副本。"),
        new(MasqSysprocParent, 50, "系统进程的启动者或数量不对",
            "lsass 应由 wininit 启动且只有一个，svchost 应由 services.exe 启动并带 -k 参数。不符合时，可能有程序在冒充系统进程。"),
        new(MasqNameLookalike, 40, "文件名和系统程序只差一两个字",
            "像 scvhost、svch0st 或混入外文同形字母的名字，看上去像系统程序，实际不是。正常软件很少这样起名。"),
        new(MasqRtlo, 60, "文件名里藏了“从右向左”控制字符",
            "U+202E 字符会让文件名倒着显示，例如把 exe 伪装成 txt 或 jpg。正常软件不会用它。"),
        new(MasqDoubleExt, 40, "双扩展名或扩展名前有大段空格",
            "像“发票.pdf.exe”这样的名字在隐藏扩展名时看起来像文档，实际是程序。" + CrackNote),
        new(PeOrignameMismatch, 40, "文件内部记录的原名是系统工具，但被改了名",
            "程序的版本信息里写着它原本叫 cmd.exe、powershell.exe 等系统工具，现在却换了个名字。改名后的系统工具常被用来绕过按名字的拦截。"),
        new(SigVendorClaimUnsigned, 45, "自称大厂出品，却没有对应的签名",
            "版本信息里的公司名谁都能写。大厂发布的程序都有自己的数字签名；自称 Microsoft 等厂商却没有签名或签名者对不上，说明这个说法没有依据。" + CrackNote),
        new(SigInvalid, 40, "签名无效或证书已被吊销",
            "文件在签名后被改动过，或者签名用的证书已被颁发机构吊销（证书被盗用时会这样处理）。"),
        new(SigExpired, 5, "签名证书已过期",
            "证书过期且签名没有时间戳。多见于老软件，单独出现时问题不大。"),
        new(SideloadUnsignedSysdll, 45, "签名程序从自己的目录加载了和系统同名的未签名 DLL",
            "把同名 DLL 放在正规程序旁边，让它被正规程序加载，是借壳运行的常见做法（DLL 侧加载）。"),
        new(LocPersistUserWritable, 15, "自启动项指向普通用户就能改写的位置",
            "放在临时目录、公共目录、回收站、ProgramData 随机目录或备用数据流里的程序，谁都能替换。正规软件一般装在 Program Files 下。按位置的风险从 15 到 35 分。"),
        new(LocServiceUserWritable, 35, "服务程序位于用户可写目录",
            "服务通常以 SYSTEM 身份运行。程序文件能被普通用户替换，就等于普通用户能拿到 SYSTEM 权限。"),
        new(PathUnquotedService, 15, "服务路径有空格却没加引号",
            "Windows 会先尝试路径里更短的前缀，例如 C:\\Program.exe。多是软件安装时的疏忽，但能被利用来提权。"),
        new(PePacked, 10, "程序被加壳或压缩",
            "代码段几乎是随机数据、导入的系统函数很少。加壳可以缩小体积或保护代码，也常被用来躲避检查。" + CrackNote),
        new(PeTimestampAnomaly, 10, "编译时间不合理",
            "编译时间在未来，或者晚于签名时间、文件修改时间，说明时间被改过。"),
        new(ProcOfficeSpawnShell, 40, "Office、PDF 阅读器或浏览器启动了命令行",
            "文档或网页里的宏、漏洞利用最常见的下一步就是启动 cmd、powershell、wscript 或 mshta。"),
        new(CmdSuspicious, 30, "命令行里有常见的下载或隐藏执行写法",
            "如 -enc、-w hidden、DownloadString、IEX、certutil -urlcache、bitsadmin /transfer 等。管理脚本偶尔也会这样写。"),
        new(NetBeacon, 30, "定时联系同一个地址",
            "间隔非常规律的连接像是在“报到”。更新检查、同步软件和心跳也会这样，需要结合程序本身判断。"),
        new(NetDirectIp, 10, "没有查域名就直接连公网 IP",
            "正常软件一般先解析域名。直连 IP 也可能来自内置服务器列表或 P2P。"),
        new(NetDgaLike, 15, "访问看起来随机生成的域名",
            "一长串无规律字母的域名常见于自动生成域名的程序。部分 CDN 和广告域名也长这样。"),
        new(PersistDefenderExclusion, 60, "Defender 有排除项",
            "排除项让 Defender 不再检查某个文件夹、扩展名或程序。有害程序常给自己加排除项；开发工具、游戏也会建议用户添加。盘点开始前就有的排除项按一半计分。"),
        new(PersistHiddenTask, 70, "计划任务被刻意隐藏",
            "任务缓存里缺少安全描述符（SD），任务计划程序和 schtasks 都看不到它，但它照样会运行。正常软件不会这样做。"),
        new(PersistRegScriptBlob, 45, "注册表启动项里存着脚本或大段编码数据",
            "把脚本或 Base64 数据直接放进注册表，可以不落地文件就运行，是“无文件”驻留的常见手法。"),
        new(PersistIfeoDebugger, 45, "设置了映像劫持（IFEO Debugger）或退出监视",
            "某个程序启动或退出时，Windows 会先运行这里指定的程序。调试工具会用到，也被用来劫持系统程序。"),
        new(PersistWmiSubscription, 40, "存在 WMI 永久事件订阅",
            "WMI 订阅能在某个时刻或事件发生时自动运行命令，不出现在启动项里。少数管理软件会用到。"),
        new(SvcNew, 10, "新建了服务",
            "在开始监视之后新装的服务。装软件、驱动时很常见，单独出现分数很低，会和位置、签名规则叠加。"),
        new(DrvUnsigned, 50, "驱动没有签名",
            "64 位 Windows 正常情况下不加载未签名的驱动。出现时可能是测试模式、旧硬件驱动，或被用来进入内核的程序。"),
        new(OrphanPersistence, 15, "自启动项不属于任何已识别的应用",
            "它指向的程序找不到、已被删除，或者不在任何已安装的软件里。卸载残留很常见，但来历不明的启动项也是这样。"),
        new(RmmTool, 0, "远程控制工具",
            "AnyDesk、ToDesk、向日葵、TeamViewer 等远程控制工具。本身是正常软件，不计分；如果不是你装的，或设置了无人值守访问，需要留意。"),
    ];

    private static readonly Dictionary<string, RuleInfo> ById = All.ToDictionary(r => r.Id);

    public static RuleInfo Get(string id) => ById[id];

    public static int Weight(string id) => ById[id].Weight;
}
