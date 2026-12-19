#requires -Version 7.0
<#
.SYNOPSIS
    LanCamScan.ps1 - 内网存活主机 & 监控摄像头发现器 (pwsh 7 专用)
.DESCRIPTION
    多通道取证式扫描, 各证据加权评分输出"摄像头概率":
      Phase 1: 存活发现 = 主动 ARP 扫描(二层直探, 跨网段/禁 ping/IP 层半死的设备都可能应答) + ICMP ping(获取 TTL, <=64 指向嵌入式系统)
      Phase 2: TCP 指纹端口扫描(对全量 IP, 禁 ping 的设备同样能被发现)
      Phase 3: HTTP GET / 指纹(Server/Title 关键词) —— 与 WS-Discovery 后台 job 并行重叠
      Phase 4: RTSP OPTIONS 指纹(响应的 Server 字段常直接暴露厂商)
      Phase 5: DNS 反向解析
      Phase 6: ONVIF SOAP 探测(GetDeviceInformation, 401 也算强证据)
      WS    : ONVIF WS-Discovery 多播 Probe (UDP 239.255.255.250:3702)
      汇总  : 加权评分 → 摄像头概率判定 → 控制台表格 + 详情块 + CSV/JSON 导出
    高速通道(ICMP/TCP)使用 Add-Type 内嵌 C# 引擎(纯 .NET Task, 并发数千无 runspace 开销);
    应用层探测(HTTP/RTSP/ONVIF/DNS)使用 ForEach-Object -Parallel;
    WS-Discovery 用 ThreadJob 后台运行, 与应用层探测时间重叠, 不串行等待。
    进度条为事件驱动(Task.Wait 帧节流), 无业务轮询, 无硬编码延时。
.EXAMPLE
    ./LanCamScan.ps1                                      # 不传 -Networks: 自动扫本机直连网段
    ./LanCamScan.ps1 -Networks '192.168.0'                # 只扫一个网段
    ./LanCamScan.ps1 -Networks '192.168.1,192.168.2'      # 多个网段(逗号分隔, 分号/空白也可)
    ./LanCamScan.ps1 -Networks '192.168.0-10'             # 范围写法: 三段中任一段可写 小-大
    ./LanCamScan.ps1 -Networks '192.168.0.0/22'           # CIDR 写法(前缀长度 ≤ 24, 展开成多个 /24)
    ./LanCamScan.ps1 -TargetMac 00-AE-9B-0F-06-70         # 按 MAC 找 IP: 只深查命中的设备(未命中 exit 2)
    ./LanCamScan.ps1 -ArpEngine Ncap                     # 强制原始帧 ARP 引擎(需 Npcap); SendArp = 强制系统 API
    ./LanCamScan.ps1 -DeepScan -Authorized                # [高危·需授权] 对高置信设备补扫全部 65535 TCP 端口
    ./LanCamScan.ps1 -CheckWeakCreds -Authorized          # [高危·需授权] 弱口令字典验证(命中即停, 预算封顶防锁定)
.NOTES
    - Windows 防火墙若拦截 UDP 多播入站, WS-Discovery 可能收不到应答(其余功能不受影响), 首次运行若弹出防火墙提示请允许
    - 高危操作(-DeepScan / -CheckWeakCreds)必须搭配 -Authorized(别名 -Confirm), 未声明时红字拒绝并退出(exit 1)
    - 弱口令验证存在账号锁定风险: 每设备尝试预算封顶(-MaxCredAttempts, 默认 8), 命中即停, 403 视为已锁定立即中止
    - UDP 端口(1900/161 等)不在 TCP 扫描范围; ONVIF 的 UDP 发现职能已由 WS-Discovery 覆盖
    - 评分是"证据加权启发式", 非精确判定, 最终以人工核验为准
    - ARP 引擎(迭代5): 装有 Npcap 用原始帧(快且可靠); 否则退回系统 SendARP(对跨网段目标可能漏报, 运行时会提示)
    - 目标数量上限(迭代6): 网段 × IP 总数超过 -MaxTargets(默认 65536)直接报错退出, 防范围写法手滑
    - -TargetMac 未命中时 exit 2(与"扫描异常"的 exit 1 区分), 自发 ARP 旁证会一并打印
#>
[CmdletBinding()]
param(
    # 扫描网段写法(迭代6): 每条可为 '192.168.1' / 完整 IP / 范围 '192.168.0-10'(任一段可写 小-大) / CIDR '192.168.0.0/22'(前缀长度 ≤ 24);
    #   多条写法可用 逗号/分号/空白 分隔(跨条目与展开结果自动去重)
    [string[]]$Networks = @(),                 # 迭代4-O: 空 = 自动发现本机直连网段(见 Phase 0)
    [int]$StartIp = 1,                 # 每网段起始 IP
    [int]$EndIp = 254,                 # 每网段结束 IP
    [int]$MaxTargets = 65536,          # 迭代6: 目标 IP 数量上限(网段数 × 每网段 IP 数); 展开结果超过它直接报错, 防手滑撑爆内存与时间
    # TCP 指纹端口(以摄像头/监控强特征端口为主, 可自由增删)
    [int[]]$Ports = @(21, 22, 23, 80, 443, 554, 555, 5000, 5001, 5555, 37215, 37777, 37778, 34567, 34578, 8000, 8080, 8081, 8443, 8899),
    [int]$PingTimeoutMs = 800,         # ICMP 超时
    [int]$TcpTimeoutMs = 1200,         # TCP connect 超时
    [int]$HttpTimeoutSec = 3,          # HTTP / ONVIF SOAP 单请求超时(秒)
    [int]$RtspReadTimeoutMs = 900,     # RTSP 单次读超时
    [int]$DnsTimeoutMs = 600,          # DNS 反解超时
    [int]$WsDiscoveryTimeoutSec = 5,   # WS-Discovery 监听时长(秒)
    [int]$PingConcurrency = 256,       # ICMP 并发
    [int]$TcpConcurrency = 1024,       # TCP 并发(C# 引擎, 无 runspace 开销, 可放心拉高)
    [int]$HttpConcurrency = 96,        # HTTP/RTSP/ONVIF/DNS 并发(ForEach -Parallel, 受 runspace 内存开销限制, 不宜过大)
    [int]$ProgressFrameMs = 200,       # 进度条 UI 刷新帧间隔(事件等待超时, Task 完成即醒, 非轮询)
    # ---- 迭代5: 主动 ARP 扫描(Phase 1 存活发现的第一探针, 二层直探) ----
    [switch]$SkipArpSweep,            # 跳过主动 ARP 扫描(被动 ARP 表贴附仍保留)
    [ValidateSet('Auto', 'Ncap', 'SendArp', 'Off')][string]$ArpEngine = 'Auto',   # 发包引擎: Auto = 能打开 Npcap 就用原始帧, 否则 SendARP; Ncap/SendArp 强制; Off 等同 SkipArpSweep
    [string]$TargetMac = '',           # 按 MAC 找 IP: 全地址(00-AE-9B-0F-06-70)或前缀(00-AE-9B); 只有命中的 IP 进入后续阶段, 未命中 exit 2
    [int]$ArpRate = 1000,              # Ncap 引擎请求帧速率(帧/秒)
    [int]$ArpRetries = 2,              # Ncap 引擎每 IP 请求轮数(抗单帧丢失)
    [int]$ArpSettleMs = 1000,          # Ncap 引擎发完后以"最后一条应答"起算的静默窗口(毫秒), 每收到应答重置
    [int]$ArpConcurrency = 128,        # SendArp 引擎并发(每个无人应答的 IP 约 3 秒)
    [string]$ArpInterface = '',        # ARP 发包网卡: 名称/描述/接口索引/GUID; 默认 = 默认路由所在的物理网卡
    [switch]$SkipWsDiscovery,          # 跳过 WS-Discovery
    [switch]$SkipHttpProbe,            # 跳过 HTTP 指纹
    [switch]$SkipRtspProbe,            # 跳过 RTSP 指纹
    [switch]$SkipOnvifSoap,            # 跳过 ONVIF SOAP 探测
    [switch]$SkipDns,                  # 跳过 DNS 反解
    [switch]$DeepScan,                 # [高危·需 -Authorized] 对评分 >= DeepScanThreshold 的设备补扫全部 65535 TCP 端口
    [Alias('Confirm')][switch]$Authorized,   # [授权声明] 高危操作准入开关: 声明本操作针对自有/已获授权网络(可用 -Confirm 触发)
    [switch]$CheckWeakCreds,           # [高危·需 -Authorized] 对认证质询端点(RTSP/HTTP/ONVIF 401)做弱口令字典验证
    [int]$MaxCredAttempts = 8,         # 弱口令验证: 每设备最大尝试次数(防锁定; 命中即停, 403 立即中止)
    [string[]]$CredPairs = @(),        # 弱口令验证: 自定义凭据 'user:pass' 数组(置顶优先尝试)
    [string]$CredFile = '',            # 弱口令验证: 自定义字典文件(每行 'user:pass', 置顶优先尝试)
    [int]$DeepScanThreshold = 60,      # 触发深扫的评分阈值
    [int]$DeepScanTimeoutMs = 700,     # 深扫单连接超时
    [int]$DeepScanConcurrency = 4096,  # 深扫并发
    [string]$OutDir = ''               # 结果输出目录(默认: 脚本同目录 / lan_cam_scan)
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'   # 主流程异常直接暴露; 并行 worker 内部刻意全 try/catch 吞错(探测失败=目标不存在, 属正常结果)

# ---- 高危操作授权门: -DeepScan / -CheckWeakCreds 必须搭配 -Authorized(别名 -Confirm), 否则拒绝执行 ----
$dangerousOps = @()
if ($DeepScan) { $dangerousOps += '-DeepScan(全 65535 端口深扫: 高流量冲击, 脆弱嵌入式设备可能被压垮)' }
if ($CheckWeakCreds) { $dangerousOps += '-CheckWeakCreds(弱口令验证: 连续失败可触发设备账号锁定, 海康默认 5 次锁 30 分钟)' }
if ($dangerousOps.Count -gt 0 -and -not $Authorized) {
    Write-Host ''
    Write-Host '====================== 操作被拒绝 ======================' -ForegroundColor Red
    Write-Host '  本次请求包含高危操作, 但未声明授权:' -ForegroundColor Red
    foreach ($d in $dangerousOps) { Write-Host ('    * ' + $d) -ForegroundColor Red }
    Write-Host ''
    Write-Host '  这些操作仅应在你拥有或已获书面授权的网络上执行。' -ForegroundColor Yellow
    Write-Host '  确认已获授权后, 追加 -Authorized 参数重试:' -ForegroundColor Yellow
    $flagList = (@($dangerousOps) | ForEach-Object { $_ -replace '\s*\(.*$', '' }) -join ' '
    Write-Host ('    pwsh .\LanCamScan.ps1 -Authorized ' + $flagList + ' -Networks <你的网段> ...') -ForegroundColor Cyan
    Write-Host '========================================================' -ForegroundColor Red
    exit 1
}

# ================= 配置表: 端口指纹 / 厂商关键词 / 评分权重 =================

# 端口 → 描述。★ 标记为摄像头/监控强特征端口
$script:PortFingerprint = @{   # 必须普通哈希: OrderedDictionary 有 this[int] 位置索引器, $PortFingerprint[80](int键)会命中位置索引而非键查找→越界; 普通哈希 int 键查找缺键返$null
    21    = 'FTP'
    22    = 'SSH(嵌入式常开)'
    23    = 'Telnet(嵌入式)'
    80    = 'HTTP'
    443   = 'HTTPS'
    554   = 'RTSP 视频流 [CAM]'
    555   = 'ADB(Android) [CAM]'
    5000  = 'Synology/部分海康'
    5001  = 'Synology HTTPS'
    5555  = 'ADB(Android IP摄像头App) [CAM]'
    37215 = '华为私有 [CAM]'
    37777 = '大华 TCP 服务 [CAM]'
    37778 = '大华 私有 [CAM]'
    34567 = '海思/XM 方案 NVR/IPC [CAM]'
    34578 = '海思/XM 方案 备用 [CAM]'
    8000  = '海康威视 服务端口 [CAM]'
    8080  = 'HTTP 备用'
    8081  = 'IP Webcam(Android) [CAM]'
    8443  = 'HTTPS 备用/海康'
    8899  = 'ONVIF 代理/部分厂商 [CAM]'
}

# 端口 → 摄像头证据分值(0 分的端口不加分)
$script:CamPortScore = @{
    554 = 20; 555 = 5; 5555 = 8; 37215 = 15; 37777 = 15; 37778 = 10
    34567 = 15; 34578 = 10; 8000 = 15; 8081 = 10; 8899 = 10
    5000 = 5; 8443 = 4; 23 = 2; 22 = 1
}

# HTTP title/Server + RTSP/ONVIF 文本中的厂商关键词 → 命中加分(多命中叠加, 评分函数里做上限软化)
$script:VendorKeywords = @{
    'hikvision' = 12; '海康' = 12; 'hilook' = 12
    'dahua' = 12; '大华' = 12; 'imou' = 12; '乐橙' = 12
    'uniview' = 12; '宇视' = 12
    'axis' = 10; 'vivotek' = 10; 'bosch' = 8; 'hanwha' = 10
    'tp-link' = 10; 'tplink' = 10; 'tapo' = 10
    'geovision' = 10; 'avtech' = 10; 'jovision' = 8; 'sunell' = 8; 'flir' = 8
    'ip webcam' = 10; 'ipcam' = 8
    'netsurveillance' = 12; 'net surveillance' = 12   # 海思方案 web 固件特征
    'onvif' = 8; 'rtsp' = 5; 'h.264' = 4; 'h.265' = 4
}

# 厂商判定正则(按证据综合文本猜测厂商, 有序: 排在前面的优先展示)
$script:VendorNamePatterns = @(
    @{ P = 'hikvision|海康|hilook';                          N = '海康系' }
    @{ P = 'dahua|大华|imou|乐橙';                           N = '大华系' }
    @{ P = 'uniview|宇视';                                   N = '宇视' }
    @{ P = 'xmeye|hi35|netsurveillance|net surveillance';    N = '海思/XM 方案' }
    @{ P = 'axis';                                           N = 'AXIS' }
    @{ P = 'vivotek';                                        N = 'VIVOTEK' }
    @{ P = 'tp-?link|tapo';                                  N = 'TP-Link 系' }
    @{ P = 'jovision';                                       N = '中维' }
    @{ P = 'hanwha';                                         N = '韩华' }
    @{ P = 'flir';                                           N = 'FLIR' }
    @{ P = 'ip webcam|ipcam';                                N = '手机IP摄像头' }
)

# 需要做 HTTP 探测(GET / 与 ONVIF SOAP)的 web 类端口
$script:HttpProbePorts = @(80, 443, 5000, 8000, 8080, 8081, 8443, 8899, 37215)
$script:TlsPorts = @(443, 8443)                      # 这些端口上用 https 协议探测
$script:WsGroup = '239.255.255.250'                  # WS-Discovery 多播组
$script:WsPort = 3702                                # WS-Discovery 端口

# ================= C# 高速引擎: ICMP / TCP 并发扫描 =================
# 纯 .NET Task + SemaphoreSlim 背压, 不占用 PowerShell runspace, 数千并发无内存压力。
# ScanProgress.Done 由引擎 Interlocked 原子递增; PS 侧用 Task.Wait(frameMs) 等待完成事件并刷新进度条。
# (Wait 超时是 UI 帧节流参数, Task 一完成立即醒来, 不存在业务轮询)
# 预加载 C# 引擎依赖程序集: Add-Type 未指定 -ReferencedAssemblies 时默认引用集取自当前已加载程序集,
# 显式触碰类型强制加载, 保证干净会话首跑也能编译
$null = [System.Net.NetworkInformation.Ping]
$null = [System.Net.Sockets.TcpClient]
$null = [System.Net.Http.HttpClient]
$null = [System.Net.Security.SslClientAuthenticationOptions]

if (-not ('LanScan.Engine' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Collections.Concurrent;
using System.Linq;   // ToList() 扩展方法所在命名空间(ConcurrentBag 无此实例方法)
using System.Collections.Generic;
using System.Net;                     // 迭代5: IPAddress(ARP 引擎)
using System.Net.Http;
using System.Net.NetworkInformation;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.InteropServices;  // 迭代5: DllImport / Marshal(pcap 互操作)
using System.Text;                    // 迭代5: StringBuilder(pcap 错误缓冲)
using System.Threading;
using System.Threading.Tasks;

namespace LanScan
{
    public sealed class PingOut
    {
        public string Ip;
        public int Ttl;
        public bool Alive;
    }
    public sealed class TcpOut
    {
        public string Ip;
        public int Port;
    }
    public sealed class ScanProgress
    {
        public int Total;      // 由 PS 侧赋值, 引擎只读
        public long Done;      // 引擎 Interlocked 原子递增, PS 侧读取用于进度条
    }

    public static class Engine
    {
        // 并发 ICMP 扫描, 返回存活主机(含 TTL)
        public static Task<List<PingOut>> PingSweepAsync(string[] ips, int timeoutMs, int concurrency, ScanProgress prog)
        {
            var results = new ConcurrentBag<PingOut>();
            var sem = new SemaphoreSlim(concurrency, concurrency);
            var tasks = new List<Task>(ips.Length);
            foreach (var ip in ips)
            {
                sem.Wait();   // 背压: 并发满时阻塞生产, 任务完成释放
                tasks.Add(Task.Run(async () =>
                {
                    try
                    {
                        using (var p = new Ping())
                        {
                            var r = await p.SendPingAsync(ip, timeoutMs);
                            if (r.Status == IPStatus.Success)
                            {
                                var o = new PingOut { Ip = ip, Alive = true };
                                if (r.Options != null) { o.Ttl = r.Options.Ttl; }
                                results.Add(o);
                            }
                        }
                    }
                    catch { }   // 目标不可达/网络错误 = 不存活, 属正常结果
                    finally
                    {
                        sem.Release();
                        Interlocked.Increment(ref prog.Done);
                    }
                }));
            }
            return Task.WhenAll(tasks.ToArray()).ContinueWith(t => results.ToList());
        }

        // 并发 TCP connect 扫描, 返回开放的 Ip:Port 组合
        public static Task<List<TcpOut>> TcpScanAsync(string[] ips, int[] ports, int timeoutMs, int concurrency, ScanProgress prog)
        {
            var open = new ConcurrentBag<TcpOut>();
            var sem = new SemaphoreSlim(concurrency, concurrency);
            var total = ips.Length * ports.Length;
            var tasks = new List<Task>(total);
            foreach (var ip in ips)
            {
                foreach (var port in ports)
                {
                    var target = ip;
                    var targetPort = port;
                    sem.Wait();
                    tasks.Add(Task.Run(async () =>
                    {
                        try
                        {
                            using (var c = new TcpClient())
                            using (var cts = new CancellationTokenSource(timeoutMs))
                            {
                                await c.ConnectAsync(target, targetPort, cts.Token);
                                if (c.Connected) { open.Add(new TcpOut { Ip = target, Port = targetPort }); }
                            }
                        }
                        catch { }   // 连接失败/超时 = 端口关闭, 属正常结果
                        finally
                        {
                            sem.Release();
                            Interlocked.Increment(ref prog.Done);
                        }
                    }));
                }
            }
            return Task.WhenAll(tasks.ToArray()).ContinueWith(t => open.ToList());
        }
    }

    // ===================== 迭代5: 主动 ARP 引擎 =====================
    // 单条 ARP 证据. Via: "Reply" = 应答了我们的请求(权威); "Spontaneous" = 网上自发的 ARP 请求(设备自己声称的 IP+MAC, 仅旁证)
    public sealed class ArpEntry
    {
        public string Ip;
        public string Mac;
        public string Via;
    }

    public sealed class ArpResult
    {
        public List<ArpEntry> Replies = new List<ArpEntry>();       // 对我们请求的应答(已去重)
        public List<ArpEntry> Spontaneous = new List<ArpEntry>();   // 自发请求(仅 Ncap 引擎产出; SendARP 引擎为空)
    }

    public static class Arp
    {
        // Npcap 用绝对路径绑定: 机器没装 Npcap 时编译照常, 只在真正调用时抛 DllNotFoundException → PcapProbe 捕获后由 PS 侧降级
        const string PcapDll = @"C:\Windows\System32\Npcap\wpcap.dll";
        [DllImport("iphlpapi.dll")] static extern uint SendARP(uint destIp, uint srcIp, byte[] mac, ref uint macLen);
        [DllImport(PcapDll, CallingConvention = CallingConvention.Cdecl)] static extern IntPtr pcap_open_live(string source, int snaplen, int promisc, int toMs, StringBuilder errbuf);
        [DllImport(PcapDll, CallingConvention = CallingConvention.Cdecl)] static extern int pcap_next_ex(IntPtr p, out IntPtr hdr, out IntPtr data);
        [DllImport(PcapDll, CallingConvention = CallingConvention.Cdecl)] static extern int pcap_sendpacket(IntPtr p, byte[] buf, int size);
        [DllImport(PcapDll, CallingConvention = CallingConvention.Cdecl)] static extern void pcap_close(IntPtr p);

        static string MacStr(byte[] b, int o) { return string.Format("{0:X2}:{1:X2}:{2:X2}:{3:X2}:{4:X2}:{5:X2}", b[o], b[o + 1], b[o + 2], b[o + 3], b[o + 4], b[o + 5]); }
        static string IpStr(byte[] b, int o) { return string.Format("{0}.{1}.{2}.{3}", b[o], b[o + 1], b[o + 2], b[o + 3]); }
        static byte[] ParseMac(string mac) { var p = mac.Split(':', '-'); var r = new byte[6]; for (int i = 0; i < 6; i++) { r[i] = Convert.ToByte(p[i], 16); } return r; }
        static byte[] ParseIp(string ip) { var p = ip.Split('.'); var r = new byte[4]; for (int i = 0; i < 4; i++) { r[i] = byte.Parse(p[i]); } return r; }
        static bool Eq(byte[] a, byte[] b, int o, int n) { for (int i = 0; i < n; i++) { if (a[i] != b[o + i]) { return false; } } return true; }

        // 42 字节以太网 ARP 请求帧: 广播问 who-has target, 发送方 = 本机网卡 IP/MAC
        static byte[] BuildRequest(byte[] srcMac, byte[] srcIp, byte[] targetIp)
        {
            var f = new byte[42];
            for (int i = 0; i < 6; i++) { f[i] = 0xFF; }            // 以太网目的 = 广播
            Buffer.BlockCopy(srcMac, 0, f, 6, 6);                  // 以太网源 = 本机 MAC
            f[12] = 0x08; f[13] = 0x06;                            // EtherType = ARP
            f[14] = 0; f[15] = 1;                                   // 硬件类型 = 以太网
            f[16] = 0x08; f[17] = 0;                                 // 协议类型 = IPv4
            f[18] = 6; f[19] = 4;                                    // 硬件地址长度 6 / 协议地址长度 4
            f[20] = 0; f[21] = 1;                                    // 操作 = 请求
            Buffer.BlockCopy(srcMac, 0, f, 22, 6);                   // ARP 发送方 MAC
            Buffer.BlockCopy(srcIp, 0, f, 28, 4);                    // ARP 发送方 IP
            Buffer.BlockCopy(targetIp, 0, f, 38, 4);                // ARP 目标 IP(目标 MAC 保持全零 = 询问)
            return f;
        }

        // 试打开 pcap 设备: 成功返回 null, 失败返回错误文本(未装 Npcap 的 DllNotFoundException 也落在文本里)
        public static string PcapProbe(string devName)
        {
            try
            {
                var err = new StringBuilder(256);
                var p = pcap_open_live(devName, 64, 0, 100, err);
                if (p == IntPtr.Zero) { return "pcap_open_live: " + err; }
                pcap_close(p);
                return null;
            }
            catch (Exception e) { return e.GetBaseException().Message; }
        }

        // pcap_pkthdr.caplen 偏移自动判定: 32 位 timeval(WinPcap 兼容布局, 本机实测)在偏移 8, 64 位 timeval 在偏移 16;
        // 判据 = caplen 与紧随的 len 相等且落在以太网帧合理范围内
        static int CapLen(IntPtr h)
        {
            int c8 = Marshal.ReadInt32(h, 8), l8 = Marshal.ReadInt32(h, 12);
            if (c8 == l8 && c8 >= 0 && c8 <= 65536) { return c8; }
            int c16 = Marshal.ReadInt32(h, 16), l16 = Marshal.ReadInt32(h, 20);
            if (c16 == l16 && c16 >= 0 && c16 <= 65536) { return c16; }
            return -1;
        }

        // SendARP 引擎(兜底, 零依赖): 并发背压与 PingSweepAsync 同构; 每个无人应答 IP 约 3 秒(系统内部重试)
        // 已知边界(2026-12 实测): 对跨网段 IP 照发请求, 但对真实跨网段应答是否接收未验证 → 跨网段可能漏报
        public static Task<ArpResult> SendArpSweepAsync(string[] ips, int concurrency, ScanProgress prog)
        {
            var bag = new ConcurrentBag<ArpEntry>();
            var sem = new SemaphoreSlim(Math.Max(1, concurrency), Math.Max(1, concurrency));
            var tasks = new List<Task>(ips.Length);
            foreach (var ip in ips)
            {
                var target = ip;
                sem.Wait();
                tasks.Add(Task.Run(() =>
                {
                    try
                    {
                        // destIp 按内存原样传递 = 网络字节序, GetAddressBytes 直接 ToUInt32 即可(本机实测 rc=0 取到 MAC); srcIp=0 由系统选源地址
                        var bytes = IPAddress.Parse(target).GetAddressBytes();
                        byte[] mac = new byte[8]; uint len = 8;
                        uint rc = SendARP(BitConverter.ToUInt32(bytes, 0), 0, mac, ref len);
                        if (rc == 0 && len >= 6) { bag.Add(new ArpEntry { Ip = target, Mac = MacStr(mac, 0), Via = "Reply" }); }
                    }
                    catch { }   // 解析失败/网络错误 = 无应答, 属正常结果
                    finally { sem.Release(); Interlocked.Increment(ref prog.Done); }
                }));
            }
            return Task.WhenAll(tasks.ToArray()).ContinueWith(t => new ArpResult { Replies = bag.ToList() });
        }

        public static Task<ArpResult> PcapSweepAsync(string devName, string srcIp, string srcMac, string[] ips, int ratePerSec, int rounds, int settleMs, ScanProgress prog)
        {
            return Task.Run(() => PcapSweep(devName, srcIp, srcMac, ips, ratePerSec, rounds, settleMs, prog));
        }

        // Ncap 引擎: 原始帧直出 + 同网卡旁路收帧.
        // 发送节奏: "应发数 = 已流逝时间 × 速率"按时间表补发, 不依赖 Sleep 精度, 不忙等; rounds 轮轮转, 抗单帧丢失
        // 收尾: 发完后进入静默窗口 settleMs, 每收到一条新应答重置窗口(事件驱动, 无固定等待)
        public static ArpResult PcapSweep(string devName, string srcIp, string srcMac, string[] ips, int ratePerSec, int rounds, int settleMs, ScanProgress prog)
        {
            var res = new ArpResult();
            var err = new StringBuilder(256);
            var rx = pcap_open_live(devName, 64, 0, 100, err);   // 非混杂: 广播请求 + 发给本机的单播应答都收得到
            if (rx == IntPtr.Zero) { throw new InvalidOperationException("pcap_open_live(收) 失败: " + err); }
            IntPtr tx = IntPtr.Zero;
            try
            {
                tx = pcap_open_live(devName, 64, 0, 100, err);   // 收/发各用独立句柄: pcap 句柄非线程安全
                if (tx == IntPtr.Zero) { throw new InvalidOperationException("pcap_open_live(发) 失败: " + err); }
                var myMac = ParseMac(srcMac);
                var myIp = ParseIp(srcIp);
                var targetSet = new HashSet<string>(ips);
                var targetBytes = new byte[ips.Length][];
                for (int i = 0; i < ips.Length; i++) { targetBytes[i] = ParseIp(ips[i]); }
                var seen = new HashSet<string>();                 // 应答去重(多轮请求会收到重复应答)
                var spont = new Dictionary<string, ArpEntry>();   // 自发请求按 MAC 去重
                var gate = new object();
                var replyEvt = new AutoResetEvent(false);
                int stop = 0;
                var rxThread = new Thread(() =>
                {
                    while (Volatile.Read(ref stop) == 0)
                    {
                        IntPtr h, d;
                        int r = pcap_next_ex(rx, out h, out d);
                        if (r < 0) { Thread.Sleep(50); }            // 读错误: 别空转, 等 stop
                        if (r != 1 || h == IntPtr.Zero || d == IntPtr.Zero) { continue; }   // 0 = 100ms 超时继续等
                        int n = CapLen(h);
                        if (n < 42) { continue; }
                        var b = new byte[n];
                        Marshal.Copy(d, b, 0, n);
                        if (b[12] != 0x08 || b[13] != 0x06) { continue; }       // 只看 ARP
                        int op = (b[20] << 8) | b[21];
                        string sIp = IpStr(b, 28), sMac = MacStr(b, 22);
                        if (op == 2)
                        {
                            // 只认"发给我们本机网卡、且是我们请求过的目标"的应答, 排除网上无关/伪造应答
                            if (!targetSet.Contains(sIp) || !Eq(myMac, b, 32, 6) || !Eq(myIp, b, 38, 4)) { continue; }
                            lock (gate) { if (seen.Add(sIp)) { res.Replies.Add(new ArpEntry { Ip = sIp, Mac = sMac, Via = "Reply" }); } }
                            replyEvt.Set();
                        }
                        else if (op == 1)
                        {
                            // 自发请求旁证: 排除本机自己发出的请求(Npcap 默认能抓到本机出帧)
                            if (Eq(myMac, b, 6, 6)) { continue; }
                            lock (gate) { if (!spont.ContainsKey(sMac)) { spont[sMac] = new ArpEntry { Ip = sIp, Mac = sMac, Via = "Spontaneous" }; } }
                        }
                    }
                });
                rxThread.IsBackground = true;
                rxThread.Start();

                long sent = 0;
                long total = (long)ips.Length * Math.Max(1, rounds);
                double perMs = Math.Max(1, ratePerSec) / 1000.0;    // 帧/毫秒
                var clock = System.Diagnostics.Stopwatch.StartNew();
                bool sendOk = true;
                while (sent < total && sendOk)
                {
                    long due = (long)(clock.Elapsed.TotalMilliseconds * perMs);   // 按时间表此刻应已发出的帧数
                    if (due <= sent) { Thread.Sleep(1); continue; }               // 未到下一帧时刻: 1ms 让出 CPU
                    while (sent < due && sent < total)
                    {
                        int rc = pcap_sendpacket(tx, BuildRequest(myMac, myIp, targetBytes[(int)(sent % ips.Length)]), 42);
                        if (rc != 0) { sendOk = false; break; }                     // 发送失败: 立即停发, 交给上层降级
                        sent++;
                        Interlocked.Increment(ref prog.Done);
                    }
                }
                if (!sendOk) { throw new InvalidOperationException("pcap_sendpacket 发送失败(已发 " + sent + "/" + total + " 帧)"); }
                while (replyEvt.WaitOne(Math.Max(0, settleMs))) { }               // 静默窗口: 有应答就重置, 超时才结束
                Volatile.Write(ref stop, 1);
                rxThread.Join(1500);
                res.Spontaneous.AddRange(spont.Values);
                return res;
            }
            finally
            {
                pcap_close(rx);
                if (tx != IntPtr.Zero) { pcap_close(tx); }
            }
        }
    }

    // 原子计数器: 并行 worker 的进度计数走纯 C# delegate,
    // 避开 PS scriptblock 绑定创建时 runspace 后跨 runspace 调用的亲和问题
    public static class Counter
    {
        public static int Increment(ConcurrentDictionary<string, int> dict, string key)
        {
            return dict.AddOrUpdate(key, 1, (k, v) => v + 1);
        }
    }

    // HttpClient 工厂: 证书校验回调为纯 C# lambda(若在 PS 侧用 scriptblock 赋回调,
    // 回调会绑定主 runspace, 在并行 worker 的 IO 线程触发时有死锁风险, 故构造逻辑整体下沉)
    public static class Http
    {
        public static HttpClient CreateClient(int connectTimeoutMs, int totalTimeoutSec, string userAgent)
        {
            var handler = new SocketsHttpHandler
            {
                SslOptions = new SslClientAuthenticationOptions
                {
                    RemoteCertificateValidationCallback = (s, cert, chain, errors) => true
                },
                AllowAutoRedirect = true,                 // 海康等设备会 302 到真实登录页
                MaxAutomaticRedirections = 3,
                ConnectTimeout = TimeSpan.FromMilliseconds(Math.Max(connectTimeoutMs, 300))
            };
            var client = new HttpClient(handler);
            client.Timeout = TimeSpan.FromSeconds(totalTimeoutSec + 5);   // 全局兜底, 单请求仍由 cts 精确控制
            if (!string.IsNullOrEmpty(userAgent)) { client.DefaultRequestHeaders.UserAgent.ParseAdd(userAgent); }
            client.DefaultRequestHeaders.Accept.ParseAdd("text/html,application/xhtml+xml,*/*;q=0.8");
            return client;
        }
    }
}
'@
}

# ================= ONVIF SOAP 请求体(GetDeviceInformation, SOAP 1.2) =================
$script:OnvifSoapBody = @'
<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope">
  <s:Body>
    <GetDeviceInformation xmlns="http://www.onvif.org/ver10/device/wsdl"/>
  </s:Body>
</s:Envelope>
'@

# ================= WS-Discovery Probe 报文模板({GUID} 每次发送时替换, MessageID 必须唯一) =================
$script:WsProbeTemplate = @'
<?xml version="1.0" encoding="UTF-8"?>
<e:Envelope xmlns:e="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery" xmlns:dn="http://www.onvif.org/ver10/network/wsdl">
  <e:Header>
    <a:Action mustUnderstand="1">http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</a:Action>
    <a:MessageID>urn:uuid:{GUID}</a:MessageID>
    <a:ReplyTo><a:Address>http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:Address></a:ReplyTo>
    <a:To mustUnderstand="1">urn:schemas-xmlsoap-org:ws:2005:04:discovery</a:To>
  </e:Header>
  <e:Body>
    <d:Probe><d:Types>dn:NetworkVideoTransmitter</d:Types></d:Probe>
  </e:Body>
</e:Envelope>
'@

# ================= 工具函数 =================

# 网段写法归一化: '192.168.1' / '192.168.1.0/24' / '192.168.1/24' → '192.168.1'
# ============================================================================
#  迭代4-M: ARP/MAC 采集 + OUI 厂商参考库 + 被动信标监听(半死设备发现)
#  半死判据: ① ARP 表有但 ICMP 不通(网卡活/IP 层死) ② 被动收到信标但主动扫描无响应(只发不收)
# ============================================================================
$script:OuiDb = @{
    '00-2c-6a' = 'Topsee 天视通(实证)'
    '44-19-b6' = 'Hikvision 海康(参考)'
    'c0-56-e3' = 'Hikvision 海康(参考)'
    'bc-ad-28' = 'Uniview 宇视(参考)'
    '3c-ef-8c' = 'Dahua 大华(参考)'
    'e8-9a-8f' = 'Dahua 大华(参考)'
    'a0-bd-1d' = 'Dahua 大华(参考)'
    '18-55-2f' = 'XM 雄迈/海思系(参考)'
    '34-95-18' = 'XM 雄迈/海思系(参考)'
    '00-e0-4c' = 'Realtek(常见于PC/软路由)'
}

function Resolve-MacVendor {
    <# MAC(OUI 前 3 字节) → 厂商参考; 未知返回 $null. 标注"参考"因 OUI 库手工维护非全量 #>
    param([string]$Mac)
    if (-not $Mac) { return $null }
    $key = ($Mac -replace ':', '-').ToLower()
    if ($key.Length -ge 8) { $key = $key.Substring(0, 8) }
    return $script:OuiDb[$key]
}

function Get-DeviceArpTable {
    <# 解析系统 ARP 表 → @{ip=mac}(小写 xx-xx 归一).
        ICMP 阶段的并发 ping 已触发全网段 ARP 请求: 半死设备(网卡活/IP 层死)会在此表出现
        但不进 ICMP 存活列表 → 差集即半死候选. 注意: 跨网段条目的 MAC 是网关的(仅同网段可采信) #>
    $map = @{}
    $out = @()
    try { $out = @(arp -a 2>$null) } catch { return $map }
    foreach ($line in $out) {
        if ($line -match '^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5})\s+(\S+)') {
            $ip = $Matches[1]; $mac = ($Matches[2] -replace ':', '-').ToLower()
            if ($mac -eq '00-00-00-00-00-00') { continue }   # 迭代5: 全零 MAC = 未解析(Unreachable/Incomplete)条目, 不是网卡应答; 主动扫描与普通探测都会留下此类条目
            $map[$ip] = $mac
        }
    }
    if ($script:ArpNic -and $script:ArpNic.Ip) { $map[$script:ArpNic.Ip] = ($script:ArpNic.Mac -replace ':', '-').ToLower() }   # 迭代5: 本机自身 IP 不在系统 ARP 表里(没人替本机回 ARP), 用发包网卡的已知 MAC 补上, 本机那行不再空 MAC
    return $map
}

function Get-NicIPv4 {
    <# 迭代5: 网卡的单播 IPv4 → 字符串数组(排除 169.254 自动私有地址与 127 环回); 取不到返回空数组 #>
    param([Parameter(Mandatory)][System.Net.NetworkInformation.NetworkInterface]$Nic)
    try {
        return @($Nic.GetIPProperties().UnicastAddresses | Where-Object { "$($_.Address.AddressFamily)" -eq 'InterNetwork' -and $_.Address.ToString() -notlike '169.254.*' -and $_.Address.ToString() -notlike '127.*' } | ForEach-Object { $_.Address.ToString() })
    } catch { return @() }
}

function Select-ArpInterface {
    <# 迭代5: 选 ARP 发包网卡 → @{ Ip; Mac; Dev; Name; Index }; 找不到返回 $null.
        数据源 = .NET NetworkInterface(实测 41ms 拿全量); 不用 Get-NetAdapter/Get-NetRoute: 这类 CIM 封装首次调用各要 0.8~1.1 秒, 纯属模块加载开销(2026-12 实测).
        默认 = 默认路由出口所在的那张物理网卡(多网卡主机取主网卡): 往公网地址 connect 一个 UDP 套接字(不发包), 读本端地址即出口 IP(实测 14ms);
        没有默认路由(纯内网)时出口 IP 取不到, 退化为排序在首的物理网卡.
        默认只看物理网卡: 状态 Up + 类型 以太网/无线 + 描述不含 虚拟/Npcap/环回/TAP 等关键字(本机实测: WSL 虚拟网卡与 Npcap 环回网卡都是 Up 且类型为以太网, 只能靠描述排除).
        -ArpInterface 可按 名称/描述/接口索引/GUID 指定(此时不排虚拟网卡, 也不限类型).
        Dev = Npcap 设备名 \Device\NPF_{GUID}, GUID 取 NetworkInterface.Id(自带花括号, 先剥再统一加; 本机实测与 Get-NetAdapter 的 InterfaceGuid 相同). #>
    param([string]$Want = '')
    $all = @([System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() | Where-Object { "$($_.OperationalStatus)" -eq 'Up' })
    if ($Want) {
        $guidWant = $Want -replace '[{}]', ''
        $all = @($all | Where-Object {
            $a = $_
            $idx = -1
            try { $idx = $a.GetIPProperties().GetIPv4Properties().Index } catch { }
            $a.Name -eq $Want -or $a.Description -eq $Want -or "$idx" -eq $Want -or ($a.Id -replace '[{}]', '') -eq $guidWant
        })
        if ($all.Count -eq 0) { throw ("-ArpInterface 没匹配到任何 Up 状态网卡: '{0}' (可按 名称/描述/接口索引/GUID 指定, 用 Get-NetAdapter 查看)" -f $Want) }
    } else {
        $all = @($all | Where-Object { "$($_.NetworkInterfaceType)" -in 'Ethernet', 'Wireless80211' -and $_.Description -notmatch 'Virtual|Npcap|Loopback|TAP|TUN|Wintun|Hyper-V|Bluetooth|Kernel Debug' })
    }
    $exitIp = ''
    try {
        $udp = [System.Net.Sockets.Socket]::new([System.Net.Sockets.AddressFamily]::InterNetwork, [System.Net.Sockets.SocketType]::Dgram, [System.Net.Sockets.ProtocolType]::Udp)
        try { $udp.Connect('8.8.8.8', 53); $exitIp = $udp.LocalEndPoint.Address.ToString() } finally { $udp.Close() }
    } catch { $exitIp = '' }   # 没有默认路由等情况: 取不到就按网卡顺序
    $cands = @(for ($i = 0; $i -lt $all.Count; $i++) {
        $a = $all[$i]
        $macRaw = $a.GetPhysicalAddress().ToString()
        $ips = @(Get-NicIPv4 $a)
        if ($macRaw -eq '000000000000' -or $ips.Count -eq 0) { continue }   # 无 MAC / 无 IPv4 地址的适配器发不了 ARP 请求
        [pscustomobject]@{ Mac = [regex]::Replace($macRaw, '(..)(?!$)', '$1:'); Adapter = $a; Order = $i; Rank = $(if ($exitIp -and ($ips -contains $exitIp)) { 0 } else { 1 }); Ip = $(if ($exitIp -and ($ips -contains $exitIp)) { $exitIp } else { $ips[0] }) }   # Mac 每两位加冒号: 2CF05D74848A → 2C:F0:5D:74:84:8A
    })
    $pick = $cands | Sort-Object Rank, Order | Select-Object -First 1
    if (-not $pick) { return $null }
    $ifIndex = -1
    try { $ifIndex = $pick.Adapter.GetIPProperties().GetIPv4Properties().Index } catch { }
    return @{ Ip = $pick.Ip; Mac = $pick.Mac; Dev = ('\Device\NPF_{' + ($pick.Adapter.Id -replace '[{}]', '') + '}'); Name = $pick.Adapter.Name; Index = $ifIndex }
}

function Invoke-ArpSweep {
    <# 迭代5: 主动 ARP 扫描调度(外壳). 返回 @{ Engine; Replies(ip→mac 哈希表); Spontaneous(数组); Note }.
        引擎候选顺序: Ncap = 原始帧; SendArp = 系统 SendARP; Auto = 先 Ncap, 打不开或运行期异常再降级 SendArp(只降一次, 原因记入 Note).
        强制 -ArpEngine Ncap 时不可用直接抛错(用户点名要它); 跨网段漏报提示由调用方按 Engine 打印 #>
    param([string]$Engine, $Nic, [string[]]$Ips, [int]$Rate, [int]$Retries, [int]$SettleMs, [int]$Concurrency, [int]$FrameMs)
    $queue = [System.Collections.Generic.Queue[string]]::new()
    if ($Engine -eq 'Ncap') { $queue.Enqueue('Ncap') }
    elseif ($Engine -eq 'SendArp') { $queue.Enqueue('SendArp') }
    else { $queue.Enqueue('Ncap'); $queue.Enqueue('SendArp') }
    $note = ''
    while ($queue.Count -gt 0) {
        $eng = $queue.Dequeue()
        $prog = [LanScan.ScanProgress]::new()
        $task = $null
        if ($eng -eq 'Ncap') {
            $pcapErr = [LanScan.Arp]::PcapProbe($Nic.Dev)
            if ($null -ne $pcapErr) {
                if ($Engine -eq 'Ncap') { throw ("-ArpEngine Ncap 不可用: {0} (Npcap: https://npcap.com)" -f $pcapErr) }
                $note = 'Npcap 不可用({0}), 降级为系统 SendARP' -f $pcapErr
                continue
            }
            $prog.Total = $Ips.Length * [Math]::Max(1, $Retries)
            $task = [LanScan.Arp]::PcapSweepAsync($Nic.Dev, $Nic.Ip, $Nic.Mac, $Ips, $Rate, $Retries, $SettleMs, $prog)
        } else {
            $prog.Total = $Ips.Length
            $task = [LanScan.Arp]::SendArpSweepAsync($Ips, $Concurrency, $prog)
        }
        try {
            # 进度条 = Task.Wait 帧节流, 任务完成即醒(与 ICMP/TCP 阶段同款), 非轮询
            while (-not $task.Wait($FrameMs)) {
                $d = [int]$prog.Done
                $status = if ($d -ge $prog.Total) { '收尾: 等尾包(静默窗口)' } else { '{0} / {1}' -f $d, $prog.Total }
                Write-Progress -Id 0 -Activity 'LanCamScan 总进度' -Status ('Phase 1/6: 存活发现 — ARP 主动扫描({0}) {1}' -f $eng, $status) -PercentComplete ([Math]::Min(8, [int]($d * 8 / [Math]::Max(1, $prog.Total))))
                Write-Progress -Id 7 -ParentId 0 -Activity ('ARP 主动扫描({0} 引擎, 网卡 {1} {2})' -f $eng, $Nic.Name, $Nic.Ip) -Status $status -PercentComplete ([Math]::Min(100, [int]($d * 100 / [Math]::Max(1, $prog.Total))))
            }
            $res = $task.Result
            Write-Progress -Id 7 -Activity 'ARP 主动扫描' -Completed
            $replies = @{}
            foreach ($e in $res.Replies) { $replies[$e.Ip] = ($e.Mac -replace ':', '-').ToLower() }   # 主动应答的 MAC 归一成与被动表同一书写(小写 xx-xx): 两来源汇入同一张表, 总表与 CSV 不再两种格式混排
            return @{ Engine = $eng; Replies = $replies; Spontaneous = @($res.Spontaneous); Note = $note }
        } catch {
            Write-Progress -Id 7 -Activity 'ARP 主动扫描' -Completed
            if ($Engine -eq 'Ncap' -or $queue.Count -eq 0) { throw }
            $note = 'Ncap 引擎运行异常({0}), 降级为系统 SendARP' -f $_.Exception.Message
        }
    }
}

function Start-CamBeaconListener {
    <# 后台被动监听 UDP 广播信标(默认 3001 天视通系; 实证源端口 3030→广播 3001).
        半死摄像头"只发不收": 主动探测全瞎, 但每 3s 广播信标, 源 IP 在 UDP 帧头.
        每帧即时输出, 主流程可随时 Receive-Job -Keep 增量收割; 窗口到期自动收线.
        绑定握手: ThreadJob 同进程传引用($state + ManualResetEventSlim), job 内绑定成败
        Set() 通知主线程——冲突/2s 未握手 = 同步收尸返回 $null(降级, 不影响扫描).
        (旧版预绑探测是赌时序: job 异步绑定, 极端时序下冲突者反咬死正主监听器) #>
    param([int]$Port = 3001, [int]$WindowSec = 600)
    $state = @{ Ok = $false }
    $ready = [System.Threading.ManualResetEventSlim]::new($false)
    $job = $null
    try {
        $job = Start-ThreadJob -Name ("CamBeacon$Port") -ScriptBlock {
            param($port, $windowSec, $state, $ready)
            try {
                $udp = [System.Net.Sockets.UdpClient]::new($port, [System.Net.Sockets.AddressFamily]::InterNetwork)
                $state.Ok = $true
                $ready.Set()
                try {
                    $udp.Client.ReceiveTimeout = 1500
                    $deadline = [DateTime]::UtcNow.AddSeconds($windowSec)
                    while ([DateTime]::UtcNow -lt $deadline) {
                        try {
                            $ep = [System.Net.IPEndPoint]::new([System.Net.IPAddress]::Any, 0)
                            $d = $udp.Receive([ref]$ep)
                            if ($null -ne $d -and $d.Length -gt 0) {
                                $n = [Math]::Min(64, $d.Length)
                                $sb = [System.Text.StringBuilder]::new()
                                for ($i = 0; $i -lt $n; $i++) {
                                    $b = $d[$i]
                                    if ($b -ge 32 -and $b -le 126) { [void]$sb.Append([char]$b) } else { [void]$sb.Append('.') }
                                }
                                $txt = $sb.ToString()
                                $kind = '广播信标'
                                if ($txt -match 'TOPSEE') { $kind = '天视通信标(XML_TOPSEE)' }
                                elseif ($txt -match '^<\?xml|^<') { $kind = 'XML 信标' }
                                [pscustomobject]@{
                                    Src     = $ep.Address.ToString()
                                    SrcPort = $ep.Port
                                    DstPort = $port
                                    Len     = $d.Length
                                    Kind    = $kind
                                    Sample  = $txt
                                    Time    = (Get-Date).ToString('HH:mm:ss')
                                }
                            }
                        } catch { }   # ReceiveTimeout → 窗口未满继续听
                    }
                } finally { $udp.Close() }
            } catch {
                $ready.Set()   # 绑定失败也放行握手, 主线程按 Ok=false 判降级
            }
        } -ArgumentList $Port, $WindowSec, $state, $ready
        if (-not $ready.Wait(2000)) {
            Stop-Job $job -ErrorAction SilentlyContinue
            Remove-Job $job -Force -ErrorAction SilentlyContinue
            Write-Warning ('Beacon 监听 2s 未完成绑定握手, 跳过(端口 ' + $Port + ')')
            return $null
        }
        if (-not $state.Ok) {
            $null = $job | Wait-Job -Timeout 3
            Remove-Job $job -Force -ErrorAction SilentlyContinue
            Write-Warning ('Beacon 端口 ' + $Port + ' 绑定失败(被占用?), 跳过被动监听')
            return $null
        }
        return $job
    } catch {
        if ($job) { Stop-Job $job -ErrorAction SilentlyContinue; Remove-Job $job -Force -ErrorAction SilentlyContinue }
        Write-Warning ('Beacon 监听器启动异常, 跳过: ' + $_.Exception.Message)
        return $null
    }
}

# ---- 迭代6: 按原顺序去重的小工具(通用, 主流程与下方网段解析共用) ----
# 不用 Select-Object -Unique: 实测(2026-12-20)它对 16384 个字符串去重要 7.0s, 32768 个要 25.9s, 规模翻倍耗时涨到约 3.7 倍, 即平方量级;
# 65536 个前缀(如 10.0.0.0/8)因此卡了约 105s 才走到上限报错. 同一批 65536 个字符串用哈希集合去重约 0.1s.
# 比较器: 不区分大小写的序数比较(网段写法只含数字和点分符号, 大小写在这里没有实际影响).
function Get-UniqueInOrder {
    param([object[]]$Items)
    $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($item in $Items) { if ($seen.Add("$item")) { $item } }   # Add 返回 False = 已存在 = 跳过, 保留首次出现的顺序
}

# ---- 迭代6: 网段写法解析(取代迭代4的 Get-NormalizedPrefix: 它只认单网段与 /24 的三种固定写法, 且不校验八位组大小) ----
# 解析一段八位组: 单值 "5" 或范围 "0-10" → 该段全部取值(int 数组). 非法写法抛错并指出原始写法与出错的那一段
#   return 前的一层逗号不能省: 否则结果会被管道摊平, 调用方拿不到"每段一个集合"的结构
function Resolve-OctetSet {
    param([string]$Part, [string]$Spec)
    if ($Part -match '^(\d{1,3})$') {
        $v = [int]$Matches[1]
        if ($v -gt 255) { throw "网段写法 '$Spec' 的 '$Part' 超出 0-255" }
        return ,@($v)
    }
    if ($Part -match '^(\d{1,3})-(\d{1,3})$') {
        $lo = [int]$Matches[1]; $hi = [int]$Matches[2]
        if ($lo -gt 255 -or $hi -gt 255) { throw "网段写法 '$Spec' 的范围 '$Part' 超出 0-255" }
        if ($lo -gt $hi) { throw "网段写法 '$Spec' 的范围 '$Part' 起点大于终点" }
        return ,@($lo..$hi)
    }
    throw "网段写法 '$Spec' 的 '$Part' 无法解析(支持单个数字或 小-大 范围)"
}

# 把一条网段写法展开成 /24 前缀列表("a.b.c"), 主流程再按 前缀 × $StartIp-$EndIp 生成 IP. 支持的写法:
#   192.168.1        单网段                    192.168.1.5     完整 IP → 取前三段
#   192.168.0-10     范围: 三段中任一段可写 小-大, 多段同时写范围时取笛卡尔积(如 10.0-1.5 → 2 个网段)
#   192.168.0.0/22   CIDR: 前缀长度须 ≤ 24(本工具以 /24 为最小单位), 大于一个 /24 的块展开成多个 /24; 与范围写法不能混用
# 单条写法展开出的前缀数 > $MaxPrefixes 时直接抛错(先数后展开, 防 0-255.0-255.0-255 这类输入撑爆内存)
function Expand-NetworkSpec {
    param([string]$Net, [int]$MaxPrefixes = 65536)
    $n = $Net.Trim()
    $body = $n; $len = 24
    if ($n -match '/(\d{1,2})$') { $len = [int]$Matches[1]; $body = $n.Substring(0, $n.Length - $Matches[0].Length) }   # 带前缀长度后缀: 记下长度, 摘掉后缀
    $parts = @($body -split '\.')
    if ($parts.Count -ne 3 -and $parts.Count -ne 4) { throw "网段写法 '$Net' 应为三段或四段点分十进制" }
    if ($len -gt 24) { throw "网段写法 '$Net' 的前缀长度 /$len 不被支持: 本工具以 /24 为最小单位, 须在 0-24 之间" }
    $sets = @(foreach ($p in $parts) { Resolve-OctetSet $p $Net })   # 每段一个集合(单值集合或范围集合)
    if ($len -lt 24) {
        if (@($sets | Where-Object { $_.Count -ne 1 }).Count -gt 0) { throw "网段写法 '$Net' 带前缀长度时各段只能是单个数字, 不能写范围" }
        $block = [int]1 -shl (24 - $len)   # 这块地址覆盖的 /24 数量
        if ($block -gt $MaxPrefixes) { throw "网段写法 '$Net' 展开出的网段数 $block 超过上限 $MaxPrefixes, 请缩小范围" }
        $n24 = (((([int]$sets[0][0] -shl 8) -bor [int]$sets[1][0]) -shl 8) -bor [int]$sets[2][0]) -band (-bnot ($block - 1))   # 地址高 24 位按块对齐 = 首个 /24
        return @(for ($k = 0; $k -lt $block; $k++) { $x = $n24 + $k; '{0}.{1}.{2}' -f (($x -shr 16) -band 255), (($x -shr 8) -band 255), ($x -band 255) })
    }
    if ($parts.Count -eq 4 -and $sets[3].Count -ne 1) { throw "网段写法 '$Net' 的第四段 '$($parts[3])' 应为单个数字" }
    $count = $sets[0].Count * $sets[1].Count * $sets[2].Count
    if ($count -gt $MaxPrefixes) { throw "网段写法 '$Net' 展开出的网段数 $count 超过上限 $MaxPrefixes, 请缩小范围" }
    $out = [System.Collections.Generic.List[string]]::new()
    foreach ($a in $sets[0]) { foreach ($b in $sets[1]) { foreach ($c in $sets[2]) { $out.Add("$a.$b.$c") } } }
    return $out
}

# 获取本机落在扫描网段内的 IPv4 地址(用于 WS-Discovery 绑定发送接口)
function Get-LocalScanIps {
    param([string[]]$Prefixes, [switch]$All)
    # 迭代6: 数据源从 Get-NetIPAddress(CIM 封装, 首次调用约 1 秒, 见 Select-ArpInterface 注释)换成 .NET 网卡枚举 + Get-NicIPv4,
    #   与 SendARP 分支里的 $localPrefixes 同源; 口径 = 状态为 Up 的网卡上的 IPv4 单播地址(169.254/127 由 Get-NicIPv4 排除, 0.0.0.0 在此排除)
    $ips = @()
    try {
        $ips = @([System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() |
            Where-Object { "$($_.OperationalStatus)" -eq 'Up' } |
            ForEach-Object { Get-NicIPv4 $_ } |
            Where-Object { $_ -ne '0.0.0.0' } |
            Select-Object -Unique)
    } catch { }
    if ($All) {
        # 迭代4-O: -All 返回本机全部直连 IPv4 网段前缀(如 192.168.2), 供默认网段自动发现
        return @($ips | ForEach-Object { $_ -replace '\.\d+$', '' } | Select-Object -Unique)
    }
    return @($ips | Where-Object { $ip = $_; @($Prefixes | Where-Object { $ip.StartsWith($_ + '.') }).Count -gt 0 })   # 加 '.' 防止 192.168.1 误匹配 192.168.10.x
}

# 设备记录骨架(中间态 hashtable, 评分后转为输出对象)
function New-DeviceRecord {
    param([string]$Ip)
    return @{
        Ip        = $Ip
        Ttl       = $null
        DnsName   = ''
        OpenPorts = [System.Collections.Generic.List[int]]::new()
        Http      = @{}          # port -> @{ Server; Title; Code }
        RtspServer = ''
        WsXAddrs  = ''
        WsTypes   = ''
        WsHw      = ''
        Onvif     = @{ Level = 0; Manufacturer = ''; Model = ''; Firmware = ''; Serial = ''; Note = ''; Url = '' }
        Evidence  = [System.Collections.Generic.List[string]]::new()
        CredFindings = [System.Collections.Generic.List[string]]::new()   # Phase 7 弱口令验证结果(需 -Authorized)
        Mac       = ''
        MacVendor = ''
        ArpOnly   = $false
        BeaconFrames = [System.Collections.Generic.List[string]]::new()
        Score     = 0
        Verdict   = ''
        Guess     = ''
    }
}

# 证据加权评分 + 判定 + 厂商猜测(纯函数式, DeepScan 后可重复调用重算)
function Update-DeviceScore {
    param($Rec)
    $score = 0
    $ev = $Rec.Evidence
    $ev.Clear()

    # --- ICMP / TTL ---
    if ($null -ne $Rec.Ttl -and $Rec.Ttl -gt 0) {
        $score += 2
        $ev.Add(('ICMP 存活(TTL={0})' -f $Rec.Ttl))
        if ($Rec.Ttl -le 64) { $score += 3; $ev.Add('TTL<=64 → 嵌入式系统') }
    }

    # --- 监控特征端口 ---
    $camHits = @()
    foreach ($p in @($Rec.OpenPorts)) {
        if ($script:CamPortScore.ContainsKey($p)) {
            $score += $script:CamPortScore[$p]
            if ($script:CamPortScore[$p] -ge 10) { $camHits += $p }
        }
    }
    if ($camHits.Count -gt 0) { $ev.Add(('监控特征端口: {0}' -f (($camHits | Sort-Object) -join ' '))) }

    # --- HTTP 关键词(Server/Title/Code) ---
    $httpText = ''
    foreach ($hp in @($Rec.Http.Keys)) {
        $h = $Rec.Http[$hp]
        $httpText += (' {0} {1} {2}' -f $h.Server, $h.Title, $h.Code)
    }
    if ($httpText.Trim().Length -gt 0) {
        $kwHits = 0
        foreach ($kw in @($script:VendorKeywords.Keys)) {
            if ($httpText -match [regex]::Escape($kw)) { $score += $script:VendorKeywords[$kw]; $kwHits++ }
        }
        if ($kwHits -gt 4) { $score -= (($kwHits - 4) * 4) }   # 关键词叠加降噪: 超过 4 个后每个回扣 4 分
    }

    # --- RTSP ---
    if ($Rec.RtspServer) {
        $score += 10
        $ev.Add(('RTSP 应答 Server={0}' -f $Rec.RtspServer))
        foreach ($kw in @($script:VendorKeywords.Keys)) {
            if ($Rec.RtspServer -match [regex]::Escape($kw)) { $score += [int][Math]::Min([int]$script:VendorKeywords[$kw], 8) }
        }
    }

    # --- WS-Discovery ---
    if ($Rec.WsXAddrs) {
        $score += 40
        $ev.Add(('WS-Discovery 应答 XAddrs={0}' -f $Rec.WsXAddrs))
        if ($Rec.WsTypes -match 'NetworkVideoTransmitter|NVT|NVR|DVR|VideoEncoder') { $score += 10; $ev.Add('WS Types 含视频设备标识') }
        if ($Rec.WsHw) { $score += 5; $ev.Add(('WS hardware={0}' -f $Rec.WsHw)) }
    }

    # --- ONVIF SOAP ---
    $o = $Rec.Onvif
    if ($o.Level -ge 3)      { $score += 35; $ev.Add(('ONVIF 设备信息: {0} {1} fw={2}' -f $o.Manufacturer, $o.Model, $o.Firmware)) }
    elseif ($o.Level -eq 2)  { $score += 28; $ev.Add(('ONVIF 需鉴权({0})' -f $o.Note)) }
    elseif ($o.Level -eq 1)  { $score += 12; $ev.Add('ONVIF SOAP 端点存在') }

    # --- 迭代4-N: ARP / 被动信标(半死设备证据) ---
    if ($Rec.Mac) {
        $score += 2
        $ev.Add(('ARP 应答(网卡层活, MAC {0})' -f $Rec.Mac))
        if ($Rec.MacVendor) { $ev.Add(('MAC OUI: {0}' -f $Rec.MacVendor)) }
    }
    if ($Rec.ArpOnly) {
        $score += 8
        $ev.Add('ARP-only: ICMP+指纹端口均无响应但网卡应答 ARP → 半死①候选(IP 层死/网卡活, 或深度过滤)')
    }
    $bCount = @($Rec.BeaconFrames).Count
    if ($bCount -gt 0) {
        $bSilent = ((@($Rec.OpenPorts).Count -eq 0) -and ($null -eq $Rec.Ttl -or $Rec.Ttl -le 0))
        if ($bSilent) {
            $score += 10
            $ev.Add(('被动信标 {0} 帧, 无主动探测应答 → 半死②候选(只发不收)' -f $bCount))
        } else {
            $score += 2
            $ev.Add(('被动信标 {0} 帧(设备可主动应答, 信标为旁证)' -f $bCount))
        }
    }
    $Rec.Score = [Math]::Min(100, [int]$score)
    if     ($Rec.Score -ge 75) { $Rec.Verdict = 'HIGH-3 极高' }
    elseif ($Rec.Score -ge 50) { $Rec.Verdict = 'HIGH-2 高' }
    elseif ($Rec.Score -ge 30) { $Rec.Verdict = 'HIGH-1 中' }
    elseif ($Rec.Score -ge 15) { $Rec.Verdict = 'LOW' }
    else                       { $Rec.Verdict = 'NONE' }

    # --- 厂商猜测 ---
    $gText = ('{0} {1} {2} {3} {4} {5}' -f $Rec.RtspServer, $Rec.WsHw, $o.Manufacturer, $o.Model, $Rec.MacVendor,
        ((@($Rec.Http.Values) | ForEach-Object { '{0} {1}' -f $_.Server, $_.Title }) -join ' '))
    $guess = @()
    foreach ($vp in $script:VendorNamePatterns) { if ($gText -match $vp.P) { $guess += $vp.N } }
    $Rec.Guess = (@($guess | Select-Object -Unique) | Select-Object -First 3) -join '/'
}

# ================= HttpClient 全局初始化(应用层探测共用) =================
# 内网摄像头自签/过期证书是常态: 证书校验仅在本进程内放宽, 不提交任何凭据, 安全边界可控
# 构造逻辑下沉到 C# 引擎 LanScan.Http: 证书回调为纯 C# delegate,
# 避开 PS scriptblock 绑定主 runspace 后在并行 worker IO 线程触发回调的潜在死锁
$script:HttpClient = [LanScan.Http]::CreateClient([Math]::Max($TcpTimeoutMs, 300), $HttpTimeoutSec, 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/126.0 Safari/537.36')

# ================= 主流程 =================
$swTotal = [System.Diagnostics.Stopwatch]::StartNew()

# ---- Phase 0: 目标展开 ----
# ---- 迭代4-O: 默认网段自动发现(未传 -Networks 时取本机直连网段) ----
if (@($Networks).Count -eq 0) {
    $Networks = @(Get-LocalScanIps -All)
    if (@($Networks).Count -eq 0) { throw '未指定 -Networks 且本机无可用 IPv4 直连网段(离线?)' }
    Write-Host ('[自动] 未指定 -Networks, 采用本机直连网段: {0}' -f ($Networks -join ', ')) -ForegroundColor Cyan
}

# ---- 迭代6: -Networks 入口归一 + 目标数量上限 ----
#   每个元素先按 逗号/分号/空白 拆分(兼容 bat 与 -File 整串传入的 "192.168.1,192.168.2"), 再逐条交给 Expand-NetworkSpec
#   展开成 /24 前缀(支持范围写法 192.168.0-10 与 CIDR 192.168.0.0/22), 跨条目去重
$netSpecs = @(Get-UniqueInOrder @($Networks | ForEach-Object { "$_".Trim() -split '[,;\s]+' } | Where-Object { $_ }))   # 迭代6: 拆分 + 按原顺序去重
if ($netSpecs.Count -eq 0) { throw '-Networks 只含空白或分隔符, 没有可用的网段写法' }
$prefixes = @(Get-UniqueInOrder @($netSpecs | ForEach-Object { Expand-NetworkSpec -Net $_ -MaxPrefixes $MaxTargets }))   # 迭代6: 去重不用 Select-Object -Unique(平方级), 见 Get-UniqueInOrder 注释
$ipsPerNet = [long]$EndIp - $StartIp + 1
$totalTargets = [long]$prefixes.Count * $ipsPerNet
if ($totalTargets -gt [long]$MaxTargets) {
    # 迭代6: 先数后建 IP 列表, 范围写法手滑(如 0-255.0-255.0-255)时不会撑爆内存
    throw ('目标数量 {0} 超过上限 -MaxTargets {1} ({2} 个网段 × {3} 个 IP/网段). 请缩小范围, 或调大 -MaxTargets' -f $totalTargets, $MaxTargets, $prefixes.Count, $ipsPerNet)
}
$ipList = [System.Collections.Generic.List[string]]::new()
foreach ($pre in $prefixes) {
    for ($i = $StartIp; $i -le $EndIp; $i++) { $ipList.Add("$pre.$i") }
}
$ipArray = [string[]]$ipList

Write-Host ''
Write-Host 'LanCamScan - 内网监控摄像头发现器' -ForegroundColor Cyan
# 迭代6: 前缀超过 6 个时摘要显示(原始写法 → 展开数量 + 首尾各 3 个), 避免大范围输入刷屏
if ($prefixes.Count -gt 6) {
    $prefixText = '{0} → 展开 {1} 个网段: {2} ... {3}' -f ($netSpecs -join ', '), $prefixes.Count, (@($prefixes[0..2]) -join ', '), (@($prefixes[-3..-1]) -join ', ')
} else {
    $prefixText = $prefixes -join ', '
}
Write-Host ('目标网段: {0}    IP 范围: {1}-{2}    共 {3} 个 IP' -f $prefixText, $StartIp, $EndIp, $ipArray.Length)
Write-Host ('TCP 指纹端口 {0} 个 → 总连接数 {1}    并发: ICMP {2} / TCP {3} / 应用层 {4}' -f $Ports.Count, ($ipArray.Length * $Ports.Count), $PingConcurrency, $TcpConcurrency, $HttpConcurrency)

# ---- 迭代4-N: 被动信标监听启动(UDP 3001, 与全部阶段并行, 半死②通道; 端口冲突自动降级) ----
$beaconJob = Start-CamBeaconListener -Port 3001 -WindowSec 1200
if ($beaconJob) { Write-Host '被动信标监听: UDP 3001 后台进行中(收尾时收割)' -ForegroundColor DarkGray }
Write-Host ('=' * 78)

# ---- 迭代5: 主动 ARP 扫描(Phase 1 存活发现的第一探针, 二层直探) ----
# 跨网段 / 禁 ping / IP 层半死的设备都可能在网卡层应答 ARP; $arpProbe 在"ARP 差集收割"处与被动表合并(主动优先), 再经原有贴附/评分通道生效
$arpProbe = @{}            # ip → mac(对我们请求的应答)
$arpSpont = @()            # 网上自发 ARP 请求(仅 Ncap 引擎产出; 只作 -TargetMac 旁证, 不进设备表)
$arpSweepDone = $false     # 本轮是否真的做过主动扫描
if (-not $SkipArpSweep -and $ArpEngine -ne 'Off') {
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $arpNic = Select-ArpInterface -Want $ArpInterface
    $script:ArpNic = $arpNic   # 迭代5: 存到脚本级变量, 供 Get-DeviceArpTable 给本机自身 IP 补 MAC(该函数按早/晚快照被多次调用, 走脚本级变量免逐处传参)
    if (-not $arpNic) { throw '找不到可用于 ARP 发包的网卡(需要一张 Up 状态且有 IPv4 的网卡): 用 -ArpInterface 指定, 或 -SkipArpSweep 跳过主动 ARP' }
    $arpRes = Invoke-ArpSweep -Engine $ArpEngine -Nic $arpNic -Ips $ipArray -Rate $ArpRate -Retries $ArpRetries -SettleMs $ArpSettleMs -Concurrency $ArpConcurrency -FrameMs $ProgressFrameMs
    Write-Progress -Id 7 -Activity 'ARP 主动扫描' -Completed
    if ($arpRes.Note) { Write-Host ('[ARP] {0}' -f $arpRes.Note) -ForegroundColor Yellow }
    $arpProbe = $arpRes.Replies
    $arpSpont = @($arpRes.Spontaneous)
    $arpSweepDone = $true
    if ($arpRes.Engine -eq 'SendArp') {
        # SendARP 对跨网段目标的应答接收未经验证(2026-12 实测: 请求发得出, 收不收没有真机能验证), 明说防误读
        $localPrefixes = @([System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() | Where-Object { "$($_.OperationalStatus)" -eq 'Up' } | ForEach-Object { Get-NicIPv4 $_ } | ForEach-Object { ($_ -split '\.')[0..2] -join '.' })   # 本机直连网段前缀(.NET 枚举, 不走 CIM)
        $offSubnet = @($prefixes | Where-Object { $_ -notin $localPrefixes })
        # 迭代6: 跨网段前缀超过 6 个时只列首尾各 3 个, 避免大范围输入刷屏
        $offText = if ($offSubnet.Count -gt 6) { '{0} ... {1}' -f (@($offSubnet[0..2]) -join ', '), (@($offSubnet[-3..-1]) -join ', ') } else { $offSubnet -join ', ' }
        if ($offSubnet.Count -gt 0) { Write-Host ('[ARP] 注意: {0} 个目标网段({1})不在本机直连网段, SendARP 引擎对此类目标可能漏报(安装 Npcap 可改用原始帧引擎)' -f $offSubnet.Count, $offText) -ForegroundColor Yellow }
    }
    $sw.Stop()
    Write-Host ('[ARP] 主动扫描: {0} 引擎, 网卡 {1}({2}) → {3} / {4} 个 IP 应答    ({5:F1}s)' -f $arpRes.Engine, $arpNic.Name, $arpNic.Ip, $arpProbe.Count, $ipArray.Length, $sw.Elapsed.TotalSeconds) -ForegroundColor DarkCyan
} else {
    Write-Host ('[ARP] 主动扫描: 已跳过({0})' -f $(if ($SkipArpSweep) { '-SkipArpSweep' } else { '-ArpEngine Off' })) -ForegroundColor DarkCyan
}

# ---- 迭代5: 按 MAC 定位 IP(-TargetMac): 只有命中的 IP 进入后续 ICMP/TCP/应用层阶段 ----
if ($TargetMac) {
    $want = ($TargetMac -replace '[^0-9A-Fa-f]', '').ToUpper()
    if ($want.Length -lt 6 -or $want.Length % 2 -ne 0 -or $want.Length -gt 12) { throw ("-TargetMac 格式不对: '{0}' (示例: 00-AE-9B-0F-06-70 全地址, 或 00-AE-9B 厂商前缀)" -f $TargetMac) }
    $srcMap = if ($arpSweepDone) { $arpProbe } else { Get-DeviceArpTable }   # 没做主动扫描只能查被动 ARP 表
    $ipSetMac = [System.Collections.Generic.HashSet[string]]::new([string[]]$ipArray)
    $hits = @($srcMap.Keys | Where-Object { $ipSetMac.Contains($_) -and (([string]$srcMap[$_]) -replace '[^0-9A-Fa-f]', '').ToUpper().StartsWith($want) } | Sort-Object { [version]$_ })
    if ($hits.Count -eq 0) {
        Write-Progress -Id 0 -Activity 'LanCamScan 总进度' -Completed
        Write-Host ''
        Write-Host ('[MAC] 未命中: MAC 片段 {0} 在目标范围({1} 个地址)内没有应答(来源: {2})' -f $want, $ipArray.Length, $(if ($arpSweepDone) { '主动 ARP 应答' } else { '被动 ARP 表' })) -ForegroundColor Yellow
        foreach ($s in @($arpSpont | Where-Object { ($_.Mac -replace '[^0-9A-Fa-f]', '').ToUpper().StartsWith($want) })) {
            Write-Host ('[MAC] 旁证: 这个 MAC 在网线上自发 ARP 声称 IP {0}, 但没有应答主动请求(可能 IP 层半死, 或声称已过期)' -f $s.Ip) -ForegroundColor Yellow
        }
        Write-Host '[MAC] 退出码 2 = 未命中. 可试: 换一段不同的 MAC 片段 / 扩大 -Networks / 去掉 -TargetMac 看全网段' -ForegroundColor Yellow
        exit 2
    }
    Write-Host ('[MAC] 命中 {0} 个: {1}    (后续阶段只扫这些 IP)' -f $hits.Count, (($hits | ForEach-Object { '{0}={1}' -f $_, $srcMap[$_] }) -join '  ')) -ForegroundColor Cyan
    $ipArray = [string[]]$hits
}

Write-Progress -Id 0 -Activity 'LanCamScan 总进度' -Status 'Phase 1/6: 存活发现 — ICMP ping' -PercentComplete 8

# ---- Phase 1: ICMP 扫描(C# 引擎) ----
$sw = [System.Diagnostics.Stopwatch]::StartNew()
$prog1 = [LanScan.ScanProgress]::new()
$prog1.Total = $ipArray.Length
$pingTask = [LanScan.Engine]::PingSweepAsync($ipArray, $PingTimeoutMs, $PingConcurrency, $prog1)
while (-not $pingTask.Wait($ProgressFrameMs)) {
    $d = [int]$prog1.Done
    Write-Progress -Id 1 -ParentId 0 -Activity 'Phase 1/6: 存活发现 — ICMP ping' -Status ('{0} / {1}' -f $d, $prog1.Total) -PercentComplete ([Math]::Min(100, [int]($d * 100 / [Math]::Max(1, $prog1.Total))))
}
$pingAlive = @($pingTask.Result)
$sw.Stop()
Write-Progress -Id 1 -Activity 'Phase 1/6: 存活发现 — ICMP ping' -Completed
Write-Host ('[1/6] 存活发现: ICMP 存活 {0} / {1}    ({2:F1}s)' -f $pingAlive.Count, $ipArray.Length, $sw.Elapsed.TotalSeconds) -ForegroundColor DarkCyan

# ---- 迭代4-N: ARP 早快照(Phase 1 全网段 ping 刚触发 ARP 解析, 趁新鲜先拍; 半死设备条目在 Windows 上过期较快) ----
$arpEarly = Get-DeviceArpTable
Write-Progress -Id 0 -Activity 'LanCamScan 总进度' -Status 'Phase 2/6: TCP 端口扫描' -PercentComplete 25

# ---- Phase 2: TCP 全量端口扫描(C# 引擎, 覆盖禁 ping 设备) ----
$sw = [System.Diagnostics.Stopwatch]::StartNew()
$prog2 = [LanScan.ScanProgress]::new()
$prog2.Total = $ipArray.Length * $Ports.Count
$tcpTask = [LanScan.Engine]::TcpScanAsync($ipArray, [int[]]$Ports, $TcpTimeoutMs, $TcpConcurrency, $prog2)
while (-not $tcpTask.Wait($ProgressFrameMs)) {
    $d = [int]$prog2.Done
    Write-Progress -Id 2 -ParentId 0 -Activity 'Phase 2/6: TCP 端口扫描(全量 IP × 指纹端口)' -Status ('{0} / {1}' -f $d, $prog2.Total) -PercentComplete ([Math]::Min(100, [int]($d * 100 / [Math]::Max(1, $prog2.Total))))
}
$tcpOpen = @($tcpTask.Result)
$sw.Stop()
Write-Progress -Id 2 -Activity 'Phase 2/6: TCP 端口扫描' -Completed
$deviceIps = @($tcpOpen | Select-Object -ExpandProperty Ip -Unique)
Write-Host ('[2/6] TCP 扫描: {0} 个 IP 有开放端口, 共 {1} 个开放端口    ({2:F1}s)' -f $deviceIps.Count, $tcpOpen.Count, $sw.Elapsed.TotalSeconds) -ForegroundColor DarkCyan
Write-Progress -Id 0 -Activity 'LanCamScan 总进度' -Status 'Phase 3/6: HTTP 指纹(WS-Discovery 后台并行中)' -PercentComplete 45

# ---- WS-Discovery 后台 job(与 Phase 3-6 时间重叠, 收尾时收) ----
$wsJob = $null
if (-not $SkipWsDiscovery) {
    # PS 函数经管道返回会解包: 单元素数组→裸string, 空数组→$null; StrictMode 下两者取 .Count 都报 "property cannot be found"
    # 调用侧 @() 强制数组是唯一可靠做法
    $localIps = @(Get-LocalScanIps -Prefixes $prefixes)
    if ($localIps.Count -eq 0) {
        Write-Warning '本机网卡 IP 不在目标网段内, WS-Discovery 将经默认路由接口发送(可能收不到应答)'
        $localIps = @('0.0.0.0')   # 绑定 Any, 尽力而为
    }
    # ThreadJob 内联完整逻辑: 多客户端并发收包, Task.WaitAny 事件驱动, 无轮询
    $wsJob = Start-ThreadJob -Name 'WsDiscovery' -ScriptBlock {
        param([string[]]$LocalIps, [int]$TimeoutSec, [string]$ProbeTemplate, [string]$Group, [int]$Port)
        $results = [System.Collections.Generic.List[object]]::new()
        $seen = [System.Collections.Generic.HashSet[string]]::new()
        $active = [System.Collections.Generic.List[object]]::new()   # 元素: @{ Client=UdpClient; Task=ReceiveTask }
        $deadline = [DateTime]::UtcNow.AddSeconds($TimeoutSec)
        try {
            foreach ($lip in $LocalIps) {
                try {
                    $bindIp = if ($lip -eq '0.0.0.0') { [System.Net.IPAddress]::Any } else { [System.Net.IPAddress]::Parse($lip) }
                    $udp = [System.Net.Sockets.UdpClient]::new([System.Net.IPEndPoint]::new($bindIp, 0))
                    $udp.JoinMulticastGroup([System.Net.IPAddress]::Parse($Group))
                    $probe = $ProbeTemplate.Replace('{GUID}', [guid]::NewGuid().ToString('D'))
                    $bytes = [System.Text.Encoding]::UTF8.GetBytes($probe)
                    $dst = [System.Net.IPEndPoint]::new([System.Net.IPAddress]::Parse($Group), $Port)
                    $null = $udp.Send($bytes, $bytes.Length, $dst)
                    $active.Add([pscustomobject]@{ Client = $udp; Task = $udp.ReceiveAsync() })
                } catch { }
            }
            while ([DateTime]::UtcNow -lt $deadline -and $active.Count -gt 0) {
                $remainMs = [int][Math]::Max(1, ($deadline - [DateTime]::UtcNow).TotalMilliseconds)
                $taskArr = [System.Threading.Tasks.Task[]]($active | ForEach-Object { $_.Task })
                $idx = [System.Threading.Tasks.Task]::WaitAny($taskArr, $remainMs)   # 事件等待: 任一包到达或总超时
                if ($idx -lt 0) { break }
                $slot = $active[$idx]
                if ($slot.Task.IsFaulted) {
                    $active.RemoveAt($idx)
                    try { $slot.Client.Dispose() } catch { }   # 故障客户端移除时立即释放, 避免移出 $active 后 finally 遍历不到而泄漏
                    continue
                }
                $res = $slot.Task.Result
                $slot.Task = $slot.Client.ReceiveAsync()   # 该客户端继续收下一包
                $remoteIp = $res.RemoteEndPoint.Address.ToString()
                $xml = [System.Text.Encoding]::UTF8.GetString($res.Buffer)
                $xaddrs = ''; $types = ''; $hw = ''
                if ($xml -match 'XAddrs[^>]*>\s*([^<]{1,500}?)\s*</') { $xaddrs = $Matches[1].Trim() }
                if ($xml -match 'Types[^>]*>\s*([^<]{1,300}?)\s*</')   { $types = $Matches[1].Trim() }
                if ($xml -match 'onvif://www\.onvif\.org/hardware/([^"<\s]{1,80})') { $hw = $Matches[1] }
                $key = "$remoteIp|$xaddrs"
                if ($seen.Add($key)) {
                    $results.Add([pscustomobject]@{ RemoteIp = $remoteIp; XAddrs = $xaddrs; Types = $types; Hardware = $hw })
                }
            }
        } finally {
            foreach ($s in $active) { try { $s.Client.Dispose() } catch { } }
        }
        $results
    } -ArgumentList $localIps, $WsDiscoveryTimeoutSec, $script:WsProbeTemplate, $script:WsGroup, $script:WsPort
}

# 并行进度条共享设施: ConcurrentDictionary 原子计数 + 节流刷新
# (ForEach-Object -Parallel 的 worker 无法调用外部函数, 故进度代码内联进各 worker, 此处仅准备共享状态)
$script:PhaseCounters = [System.Collections.Concurrent.ConcurrentDictionary[string, int]]::new()

# ---- Phase 3: HTTP GET / 指纹 ----
$httpResults = @()
if (-not $SkipHttpProbe) {
    $httpTargets = @($tcpOpen | Where-Object { $_.Port -in $script:HttpProbePorts } |
        ForEach-Object { [pscustomobject]@{ Ip = $_.Ip; Port = $_.Port } })
    if ($httpTargets.Count -gt 0) {
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        $script:PhaseKey = 'http'
        $script:PhaseTotal = $httpTargets.Count
        $script:PhaseStep = [Math]::Max(1, [int][Math]::Ceiling($httpTargets.Count / 120))
        $httpResults = @($httpTargets | ForEach-Object -Parallel {
            # using 局部化: 解析器禁止 $using:X.Method() 链式调用, 块首统一取局部别名(引用类型为同一实例)
            $httpClient     = $using:HttpClient
            $tlsPorts       = $using:TlsPorts
            $httpTimeoutSec = $using:HttpTimeoutSec
            $phaseCounters  = $using:PhaseCounters
            $phaseKey       = $using:PhaseKey
            $phaseStep      = $using:PhaseStep
            $phaseTotal     = $using:PhaseTotal
            $ip = $_.Ip; $port = $_.Port
            $scheme = 'http'
            if ($port -in $tlsPorts) { $scheme = 'https' }
            $cts = [System.Threading.CancellationTokenSource]::new([timespan]::FromSeconds($httpTimeoutSec))
            try {
                $url = ('{0}://{1}:{2}/' -f $scheme, $ip, $port)
                $resp = $httpClient.GetAsync($url, [System.Net.Http.HttpCompletionOption]::ResponseHeadersRead, $cts.Token).GetAwaiter().GetResult()
                $server = ''
                $vals = $null
                if ($resp.Headers.TryGetValues('Server', [ref]$vals)) { $server = ($vals -join ',') }
                $title = ''
                $len = $resp.Content.Headers.ContentLength
                if (($null -eq $len) -or ($len -lt 262144)) {   # 巨大页面跳过 body, 只留 header
                    $body = $resp.Content.ReadAsStringAsync($cts.Token).GetAwaiter().GetResult()
                    if ($body -match '<title[^>]*>\s*([^\r\n<]{1,90})') { $title = $Matches[1].Trim() }
                }
                $out = [pscustomobject]@{ Ip = $ip; Port = $port; Code = [int]$resp.StatusCode; Server = $server; Title = $title }
                $resp.Dispose()
                $out
            } catch {
            } finally { $cts.Dispose() }
            # 进度计数(原子, 节流刷新)
            $c = [LanScan.Counter]::Increment($phaseCounters, $phaseKey)
            if (($c % $phaseStep) -eq 0 -or $c -eq $phaseTotal) {
                Write-Progress -Id 3 -ParentId 0 -Activity 'Phase 3/6: HTTP 指纹探测' -Status ('{0}/{1}' -f $c, $phaseTotal) -PercentComplete ([Math]::Min(100, [int]($c * 100 / [Math]::Max(1, $phaseTotal))))
            }
        } -ThrottleLimit $HttpConcurrency)
        $sw.Stop()
        Write-Progress -Id 3 -Activity 'Phase 3/6: HTTP 指纹探测' -Completed
        Write-Host ('[3/6] HTTP 指纹: {0} 个 web 端口应答    ({1:F1}s)    [WS-Discovery 后台监听中]' -f $httpResults.Count, $sw.Elapsed.TotalSeconds) -ForegroundColor DarkCyan
    } else { Write-Host '[3/6] HTTP 指纹: 无 web 端口开放, 跳过' -ForegroundColor DarkCyan }
} else { Write-Host '[3/6] HTTP 指纹: 已按参数跳过' -ForegroundColor DarkCyan }
Write-Progress -Id 0 -Activity 'LanCamScan 总进度' -Status 'Phase 4/6: RTSP 指纹' -PercentComplete 60

# ---- Phase 4: RTSP OPTIONS 指纹(仅 554 开放的设备) ----
$rtspResults = @()
if (-not $SkipRtspProbe) {
    $rtspTargets = @($tcpOpen | Where-Object { $_.Port -eq 554 } | Select-Object -ExpandProperty Ip -Unique)
    if ($rtspTargets.Count -gt 0) {
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        $script:PhaseKey = 'rtsp'
        $script:PhaseTotal = $rtspTargets.Count
        $script:PhaseStep = [Math]::Max(1, [int][Math]::Ceiling($rtspTargets.Count / 120))
        $rtspResults = @($rtspTargets | ForEach-Object -Parallel {
            # using 局部化: 避开 $using:X.Method() 解析禁区, 超时参数取为局部值
            $tcpTimeoutMs      = $using:TcpTimeoutMs
            $rtspReadTimeoutMs = $using:RtspReadTimeoutMs
            $phaseCounters     = $using:PhaseCounters
            $phaseKey          = $using:PhaseKey
            $phaseStep         = $using:PhaseStep
            $phaseTotal        = $using:PhaseTotal
            $ip = $_
            $client = [System.Net.Sockets.TcpClient]::new()
            try {
                $cts = [System.Threading.CancellationTokenSource]::new($tcpTimeoutMs)
                $client.ConnectAsync($ip, 554, $cts.Token).GetAwaiter().GetResult()
                $cts.Dispose()
                $stream = $client.GetStream()
                $req = [System.Text.Encoding]::ASCII.GetBytes(('OPTIONS rtsp://{0}:{1}/ RTSP/1.0{2}CSeq: 1{2}User-Agent: LanCamScan{2}{2}' -f $ip, 554, "`r`n"))
                $null = $stream.WriteAsync($req, 0, $req.Length).GetAwaiter().GetResult()
                $buf = [byte[]]::new(4096)
                $sb = [System.Text.StringBuilder]::new()
                $deadline = [DateTime]::UtcNow.AddMilliseconds([int64]$rtspReadTimeoutMs * 3)
                while ($sb.Length -lt 2048 -and [DateTime]::UtcNow -lt $deadline) {
                    $rt = $stream.ReadAsync($buf, 0, $buf.Length)
                    if (-not $rt.Wait($rtspReadTimeoutMs)) { break }   # 单次读超时, 事件等待
                    $rc = $rt.Result
                    if ($rc -le 0) { break }
                    $null = $sb.Append([System.Text.Encoding]::ASCII.GetString($buf, 0, $rc))
                    if ($sb.ToString().Contains("`r`n`r`n")) { break }        # 响应头读完
                }
                $text = $sb.ToString()
                $srv = ''
                if ($text -match 'Server\s*:\s*([^\r\n]{1,120})') { $srv = $Matches[1].Trim() }
                $code = ''
                if ($text -match 'RTSP/[\d.]+\s+(\d{3})') { $code = $Matches[1] }
                if ($srv -or $code) { [pscustomobject]@{ Ip = $ip; Code = $code; Server = $srv } }
            } catch {
            } finally { $client.Dispose() }
            $c = [LanScan.Counter]::Increment($phaseCounters, $phaseKey)
            if (($c % $phaseStep) -eq 0 -or $c -eq $phaseTotal) {
                Write-Progress -Id 4 -ParentId 0 -Activity 'Phase 4/6: RTSP 指纹探测' -Status ('{0}/{1}' -f $c, $phaseTotal) -PercentComplete ([Math]::Min(100, [int]($c * 100 / [Math]::Max(1, $phaseTotal))))
            }
        } -ThrottleLimit $HttpConcurrency)
        $sw.Stop()
        Write-Progress -Id 4 -Activity 'Phase 4/6: RTSP 指纹探测' -Completed
        Write-Host ('[4/6] RTSP 指纹: {0} 个 554 端口设备应答    ({1:F1}s)' -f $rtspResults.Count, $sw.Elapsed.TotalSeconds) -ForegroundColor DarkCyan
    } else { Write-Host '[4/6] RTSP 指纹: 无 554 开放设备, 跳过' -ForegroundColor DarkCyan }
} else { Write-Host '[4/6] RTSP 指纹: 已按参数跳过' -ForegroundColor DarkCyan }
Write-Progress -Id 0 -Activity 'LanCamScan 总进度' -Status 'Phase 5/6: DNS 反解' -PercentComplete 72

# ---- Phase 5: DNS 反向解析(仅有开放端口的设备) ----
$dnsResults = @()
if (-not $SkipDns -and $deviceIps.Count -gt 0) {
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $script:PhaseKey = 'dns'
    $script:PhaseTotal = $deviceIps.Count
    $script:PhaseStep = [Math]::Max(1, [int][Math]::Ceiling($deviceIps.Count / 120))
    $dnsResults = @($deviceIps | ForEach-Object -Parallel {
        # using 局部化: 避开 $using:X.Method() 解析禁区
        $dnsTimeoutMs = $using:DnsTimeoutMs
        $phaseCounters = $using:PhaseCounters
        $phaseKey = $using:PhaseKey
        $phaseStep = $using:PhaseStep
        $phaseTotal = $using:PhaseTotal
        $ip = $_
        try {
            $t = [System.Net.Dns]::GetHostEntryAsync($ip)
            if ($t.Wait($dnsTimeoutMs) -and $t.IsCompletedSuccessfully) {
                $name = $t.Result.HostName
                if ($name -and ($name -ne $ip)) { [pscustomobject]@{ Ip = $ip; Name = $name } }
            }
        } catch { }
        $c = [LanScan.Counter]::Increment($phaseCounters, $phaseKey)
        if (($c % $phaseStep) -eq 0 -or $c -eq $phaseTotal) {
            Write-Progress -Id 5 -ParentId 0 -Activity 'Phase 5/6: DNS 反向解析' -Status ('{0}/{1}' -f $c, $phaseTotal) -PercentComplete ([Math]::Min(100, [int]($c * 100 / [Math]::Max(1, $phaseTotal))))
        }
    } -ThrottleLimit $HttpConcurrency)
    $sw.Stop()
    Write-Progress -Id 5 -Activity 'Phase 5/6: DNS 反向解析' -Completed
    Write-Host ('[5/6] DNS 反解: {0} 个设备有名解析    ({1:F1}s)' -f $dnsResults.Count, $sw.Elapsed.TotalSeconds) -ForegroundColor DarkCyan
} else { Write-Host '[5/6] DNS 反解: 跳过' -ForegroundColor DarkCyan }
Write-Progress -Id 0 -Activity 'LanCamScan 总进度' -Status 'Phase 6/6: ONVIF SOAP 探测' -PercentComplete 85

# ---- Phase 6: ONVIF SOAP(对开放 web 端口的设备 POST GetDeviceInformation) ----
$onvifResults = @()
if (-not $SkipOnvifSoap) {
    $soapTargets = @()
    foreach ($ip in $deviceIps) {
        # 端口优先级: 80 > 8000 > 8080 > 其他(优先打主 web 端口)
        $webPorts = @($tcpOpen | Where-Object { $_.Ip -eq $ip -and $_.Port -in $script:HttpProbePorts } |
            Sort-Object -Property @{Expression = { if ($_.Port -eq 80) { 0 } elseif ($_.Port -eq 8000) { 1 } elseif ($_.Port -eq 8080) { 2 } else { 9 } } } |
            Select-Object -ExpandProperty Port -Unique)
        foreach ($wp in $webPorts) {
            $scheme = 'http'
            if ($wp -in $script:TlsPorts) { $scheme = 'https' }
            $soapTargets += [pscustomobject]@{ Ip = $ip; Port = $wp; Url = ('{0}://{1}:{2}/onvif/device_service' -f $scheme, $ip, $wp) }
        }
    }
    if ($soapTargets.Count -gt 0) {
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        $script:PhaseKey = 'onvif'
        $script:PhaseTotal = $soapTargets.Count
        $script:PhaseStep = [Math]::Max(1, [int][Math]::Ceiling($soapTargets.Count / 120))
        $onvifResults = @($soapTargets | ForEach-Object -Parallel {
            # using 局部化: 解析器禁止 $using:X.Method() 链式调用, 块首统一取局部别名(引用类型为同一实例)
            $httpClient     = $using:HttpClient
            $onvifSoapBody  = $using:OnvifSoapBody
            $httpTimeoutSec = $using:HttpTimeoutSec
            $phaseCounters  = $using:PhaseCounters
            $phaseKey       = $using:PhaseKey
            $phaseStep      = $using:PhaseStep
            $phaseTotal     = $using:PhaseTotal
            $url = $_.Url; $ip = $_.Ip; $port = $_.Port
            $req = $null
            $cts = [System.Threading.CancellationTokenSource]::new([timespan]::FromSeconds($httpTimeoutSec))
            try {
                $req = [System.Net.Http.HttpRequestMessage]::new([System.Net.Http.HttpMethod]::Post, $url)
                $req.Content = [System.Net.Http.StringContent]::new($onvifSoapBody, [System.Text.Encoding]::UTF8, 'application/soap+xml')
                $resp = $httpClient.SendAsync($req, $cts.Token).GetAwaiter().GetResult()
                $code = [int]$resp.StatusCode
                $body = ''
                try { $body = $resp.Content.ReadAsStringAsync($cts.Token).GetAwaiter().GetResult() } catch { }
                $mfr = ''; $model = ''; $fw = ''; $sn = ''
                if ($body -match '<[^>]*Manufacturer[^>]*>\s*([^<]{1,60})\s*<')    { $mfr = $Matches[1].Trim() }
                if ($body -match '<[^>]*Model[^>]*>\s*([^<]{1,80})\s*<')          { $model = $Matches[1].Trim() }
                if ($body -match '<[^>]*FirmwareVersion[^>]*>\s*([^<]{1,60})\s*<'){ $fw = $Matches[1].Trim() }
                if ($body -match '<[^>]*SerialNumber[^>]*>\s*([^<]{1,60})\s*<')   { $sn = $Matches[1].Trim() }
                # 证据分级: 3=完整设备信息 / 2=401需鉴权 / 1=SOAP 端点存在
                $level = 0; $note = ''
                if ($code -eq 200) {
                    if ($mfr -or $model) { $level = 3; $note = 'OK' }
                    elseif ($body -match 'Envelope|SOAP|Fault|ter:') { $level = 1; $note = 'SOAP 端点(未返回设备信息)' }
                } elseif ($code -eq 401 -or $code -eq 403) {
                    $level = 2; $note = "HTTP $code"
                } elseif ($body -match 'Envelope|SOAP') { $level = 1; $note = "HTTP $code" }
                if ($level -gt 0) {
                    [pscustomobject]@{ Ip = $ip; Port = $port; Url = $url; Code = $code; Level = $level; Manufacturer = $mfr; Model = $model; Firmware = $fw; Serial = $sn; Note = $note }
                }
                $resp.Dispose()
            } catch {
            } finally {
                if ($req) { $req.Dispose() }
                $cts.Dispose()
            }
            $c = [LanScan.Counter]::Increment($phaseCounters, $phaseKey)
            if (($c % $phaseStep) -eq 0 -or $c -eq $phaseTotal) {
                Write-Progress -Id 6 -ParentId 0 -Activity 'Phase 6/6: ONVIF SOAP 探测' -Status ('{0}/{1}' -f $c, $phaseTotal) -PercentComplete ([Math]::Min(100, [int]($c * 100 / [Math]::Max(1, $phaseTotal))))
            }
        } -ThrottleLimit $HttpConcurrency)
        $sw.Stop()
        Write-Progress -Id 6 -Activity 'Phase 6/6: ONVIF SOAP 探测' -Completed
        Write-Host ('[6/6] ONVIF SOAP: {0} 个端点有 ONVIF 迹象    ({1:F1}s)' -f $onvifResults.Count, $sw.Elapsed.TotalSeconds) -ForegroundColor DarkCyan
    } else { Write-Host '[6/6] ONVIF SOAP: 无 web 端口, 跳过' -ForegroundColor DarkCyan }
} else { Write-Host '[6/6] ONVIF SOAP: 已按参数跳过' -ForegroundColor DarkCyan }

# ---- 收取 WS-Discovery 后台 job 结果(正常情况下已被 Phase 3-6 的时间覆盖) ----
$wsResults = @()
if ($wsJob) {
    # ThreadJob 无 .Wait() 方法(那是 Task 的 API, 461/476/838 行的 Task.Wait 不受影响), job 等待走 Wait-Job:
    # -Timeout 超时返回 $null, job 结束(含 Failed)返回 job 对象 → 以 null 与否驱动轮询
    while ($null -eq (Wait-Job -Job $wsJob -Timeout $ProgressFrameMs)) {
        Write-Progress -Id 7 -ParentId 0 -Activity 'WS-Discovery 尾包收集' -Status '监听中...'
    }
    Write-Progress -Id 7 -Activity 'WS-Discovery 尾包收集' -Completed
    if ($wsJob.State -eq 'Failed') {
        $errFirst = @($wsJob.Error) | Select-Object -First 1   # Error 可能为空: null.ToString() 会二次炸, 先取后判
        Write-Warning ('WS-Discovery 后台任务失败: {0}' -f $(if ($errFirst) { $errFirst.ToString() } else { 'State=' + $wsJob.State }))
    } else {
        $wsResults = @($wsJob | Receive-Job -ErrorAction SilentlyContinue)
    }
    Remove-Job $wsJob -Force
    Write-Host ('[WS ] WS-Discovery: {0} 个应答' -f $wsResults.Count) -ForegroundColor DarkCyan
}

# ---- 迭代4-N: ARP 差集收割(半死①) + 被动信标收割(半死②) ----
# ARP 三读合并: 早快照(新鲜) + 晚快照(此时) + 迭代5 主动应答(优先级最高: 对我们请求的直接应答, 不经网关、不依赖缓存);
# 只取目标范围内的条目(被动表里跨网段条目的 MAC 是网关的, 不可信; 主动应答不受此限).
# 不丢弃"主动探过但没应答"的被动条目: 发了两轮仍不回、却在本机 ARP 表有真实 MAC 的, 正是"网卡活但不理请求"的半死候选
$arpLate = Get-DeviceArpTable
$arpMap = @{}
foreach ($k in @($arpEarly.Keys)) { $arpMap[$k] = $arpEarly[$k] }
foreach ($k in @($arpLate.Keys)) { if (-not $arpMap.ContainsKey($k)) { $arpMap[$k] = $arpLate[$k] } }
foreach ($k in @($arpProbe.Keys)) { $arpMap[$k] = $arpProbe[$k] }
$ipSet = [System.Collections.Generic.HashSet[string]]::new([string[]]$ipArray)
$arpTarget = @{}
foreach ($k in @($arpMap.Keys)) { if ($ipSet.Contains($k)) { $arpTarget[$k] = $arpMap[$k] } }
$arpProbeInTarget = @($arpProbe.Keys | Where-Object { $ipSet.Contains($_) }).Count   # 主动应答里落在目标范围内的条目数(-TargetMac 收窄后可小于主动应答总数)
$arpPassiveOnly = @($arpTarget.Keys | Where-Object { -not $arpProbe.ContainsKey($_) }).Count   # 只靠被动表成立的条目数(统计用)

$beaconFrames = @()
if ($beaconJob) {
    $beaconFrames = @($beaconJob | Receive-Job -ErrorAction SilentlyContinue)
    Remove-Job $beaconJob -Force -ErrorAction SilentlyContinue
}
Write-Host ('[ARP] ARP: 主动应答 {0}(目标范围内 {3}) + 仅被动表 {1} → 目标范围内共 {2} 条    (半死①: 在表但 ICMP+指纹端口均无响应)' -f $arpProbe.Count, $arpPassiveOnly, $arpTarget.Count, $arpProbeInTarget) -ForegroundColor DarkCyan
Write-Host ('[BCN] 被动信标: {0} 帧    (半死②: 只发广播不回单播, 常规扫描器盲区)' -f $beaconFrames.Count) -ForegroundColor DarkCyan

# ---- 汇总: 构建设备记录 ----
$recMap = @{}
foreach ($p in $pingAlive) {
    if (-not $recMap.ContainsKey($p.Ip)) { $recMap[$p.Ip] = New-DeviceRecord $p.Ip }
    $recMap[$p.Ip].Ttl = $p.Ttl
}
foreach ($o in $tcpOpen) {
    if (-not $recMap.ContainsKey($o.Ip)) { $recMap[$o.Ip] = New-DeviceRecord $o.Ip }
    $recMap[$o.Ip].OpenPorts.Add($o.Port)
}
foreach ($h in $httpResults) {
    if ($recMap.ContainsKey($h.Ip)) { $recMap[$h.Ip].Http[[int]$h.Port] = @{ Server = $h.Server; Title = $h.Title; Code = $h.Code } }
}
foreach ($r in $rtspResults) {
    if ($recMap.ContainsKey($r.Ip)) { $recMap[$r.Ip].RtspServer = $r.Server }
}
foreach ($d in $dnsResults) {
    if ($recMap.ContainsKey($d.Ip)) { $recMap[$d.Ip].DnsName = $d.Name }
}
foreach ($or in $onvifResults) {
    if ($recMap.ContainsKey($or.Ip)) {
        $rec = $recMap[$or.Ip]
        if ($or.Level -gt $rec.Onvif.Level) {   # 多端口尝试时保留证据最强的一次
            $rec.Onvif = @{ Level = $or.Level; Manufacturer = $or.Manufacturer; Model = $or.Model; Firmware = $or.Firmware; Serial = $or.Serial; Note = $or.Note; Url = $or.Url }
        }
    }
}
# WS 结果关联: 按应答源 IP 与 XAddrs 里出现的 IP 双路归并
foreach ($w in $wsResults) {
    $ipsToMark = @($w.RemoteIp)
    foreach ($m in [regex]::Matches($w.XAddrs, '(\d{1,3}(?:\.\d{1,3}){3})')) { $ipsToMark += $m.Value }
    foreach ($ip in ($ipsToMark | Select-Object -Unique)) {
        if (-not $ipSet.Contains($ip)) { continue }   # 迭代4-O: WS 多播可跨网段送达, 非目标网段应答不进表(LIVE8 实证: 目标 .1 时 .2 三台曾入表)
        if (-not $recMap.ContainsKey($ip)) { $recMap[$ip] = New-DeviceRecord $ip }
        $rec = $recMap[$ip]
        if (-not $rec.WsXAddrs) {
            $rec.WsXAddrs = $w.XAddrs
            $rec.WsTypes = $w.Types
            $rec.WsHw = $w.Hardware
        }
    }
}

# ---- 迭代4-N: ARP/信标结果贴附到设备记录 ----
foreach ($e in $arpTarget.GetEnumerator()) {
    $ip = $e.Key
    if (-not $recMap.ContainsKey($ip)) { $recMap[$ip] = New-DeviceRecord $ip; $recMap[$ip].ArpOnly = $true }
    $recMap[$ip].Mac = $e.Value
    $recMap[$ip].MacVendor = "$(Resolve-MacVendor $e.Value)"
}
foreach ($f in $beaconFrames) {
    if (-not $ipSet.Contains($f.Src)) { continue }   # 迭代4-O: 信标源非目标网段不进表(与 WS 同语义)
    if (-not $recMap.ContainsKey($f.Src)) { $recMap[$f.Src] = New-DeviceRecord $f.Src }
    $recMap[$f.Src].BeaconFrames.Add(('{0} {1}:{2}→:{3} Len{4} [{5}] {6}' -f $f.Time, $f.Src, $f.SrcPort, $f.DstPort, $f.Len, $f.Kind, $f.Sample))
}

# ---- 评分 ----
foreach ($ip in @($recMap.Keys)) { Update-DeviceScore $recMap[$ip] }

# ---- Phase 7(可选, 高危): 弱口令验证(-CheckWeakCreds, 授权门已在文件头部把守) ----
$credHits = 0
if ($CheckWeakCreds) {
    # 字典: 用户 -CredPairs/-CredFile 置顶(更可能命中 → 失败次数更少), 内置出厂默认垫底
    # 局部名必须避开 $CredPairs: PS 变量名大小写不敏感, 同名赋值会覆盖用户入参且自我翻倍(内置 20 组打印成 40 组即此病, 已修)
    $dictPairs = @(
        'admin:12345', 'admin:admin', 'admin:', 'admin:password', 'admin:123456',
        'admin:888888', 'admin:666666', 'admin:1234', 'admin:000000', 'admin:111111',
        'admin:12345678', 'admin:admin123', 'admin:9999', 'admin:88888888',
        'root:root', 'root:admin', 'root:password', 'guest:guest', 'user:user', 'service:service'
    )
    if ($CredFile -and (Test-Path -LiteralPath $CredFile)) {
        $filePairs = @(Get-Content -LiteralPath $CredFile -ErrorAction SilentlyContinue | Where-Object { $_ -match '^[^:\s]+:\S*$' } | ForEach-Object { $_.Trim() })
        if ($filePairs.Count -gt 0) { $dictPairs = @($filePairs) + $dictPairs }
    }
    $dictPairs = @($CredPairs) + $dictPairs
    Write-Host ''
    Write-Host ('[7] 弱口令验证: {0} 组凭据, 每通道预算 {1} 次(RTSP/Web/WS 三认证域分账; 命中即停, 403 视为锁定立即中止)' -f $dictPairs.Count, $MaxCredAttempts) -ForegroundColor Yellow   # 计数必须引用 $dictPairs: $credPairs 会解析到(大小写不敏感的)空入参

    function Get-Md5Hex {
        param([string]$Text)
        $md5 = [System.Security.Cryptography.MD5]::Create()
        try { (@($md5.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($Text)) | ForEach-Object { $_.ToString('x2') }) -join '') }
        finally { $md5.Dispose() }
    }

    # 解析 Digest 质询参数(username="x", realm="y", nonce="z"...) → 哈希表
    function Split-DigestChallenge {
        param([string]$Params)
        $map = @{}
        foreach ($m in [regex]::Matches($Params, '([a-zA-Z]+)\s*=\s*("([^"]*)"|[^\s,]+)')) {
            $k = $m.Groups[1].Value.ToLowerInvariant()
            if (-not $map.ContainsKey($k)) {
                if ($m.Groups[3].Success) { $map[$k] = $m.Groups[3].Value } else { $map[$k] = $m.Groups[2].Value }
            }
        }
        $map
    }

    # 组装 Digest Authorization 值(RFC2617, MD5, 支持 qop=auth)
    function New-DigestAuthValue {
        param([string]$Method, [string]$Uri, [string]$User, [string]$Pass, [hashtable]$C, [string]$Cnonce, [string]$Nc = '00000001')
        $ha1 = Get-Md5Hex ('{0}:{1}:{2}' -f $User, $C['realm'], $Pass)
        $ha2 = Get-Md5Hex ('{0}:{1}' -f $Method, $Uri)
        # qop 规范化: 质询可能给列表(如 "auth,auth-int"), 摘要须按客户端选定单项计算; 仅支持 auth, 无 auth 项退化为 RFC2069 无 qop 模式
        $qopSel = ''
        if ($C.ContainsKey('qop') -and $C['qop']) {
            $qopSel = [string](@($C['qop'] -split ',') | ForEach-Object { $_.Trim() } | Where-Object { $_ -eq 'auth' } | Select-Object -First 1)
        }
        $response = if ($qopSel) {
            Get-Md5Hex ('{0}:{1}:{2}:{3}:{4}:{5}' -f $ha1, $C['nonce'], $Nc, $Cnonce, $qopSel, $ha2)   # nc 参数化: 同一 nonce 多次重放须递增(设备可校验防重放)
        } else {
            Get-Md5Hex ('{0}:{1}:{2}' -f $ha1, $C['nonce'], $ha2)
        }
        $sb = [System.Text.StringBuilder]::new()
        [void]$sb.Append(('Digest username="{0}", realm="{1}", nonce="{2}", uri="{3}", response="{4}"' -f $User, $C['realm'], $C['nonce'], $Uri, $response))
        if ($qopSel) { [void]$sb.Append((', qop={0}, nc={1}, cnonce="{2}"' -f $qopSel, $Nc, $Cnonce)) }
        if ($C.ContainsKey('opaque') -and $C['opaque']) { [void]$sb.Append((', opaque="{0}"' -f $C['opaque'])) }   # 同上: 外层括号统一防御, 杜绝 arglist 逗号歧义
        [void]$sb.Append(', algorithm=MD5')
        $sb.ToString()
    }

    # HTTP 通道(Basic/Digest, 方法感知): web 401 端点用 GET, ONVIF L2 端点用 SOAP POST(实测此类端点常只护 POST, GET 可能 404 无质询); 返回 @{ Findings; Attempts }
    function Test-HttpUrlWeakCreds {
        param([int]$Port, [string]$Url, [string[]]$Pairs, [int]$Budget, [string]$Method = 'GET', [string]$Body = '', [string]$ContentType = '')
        $findings = @(); $attempts = 0
        $client = $null
        $verb = [System.Net.Http.HttpMethod]::new($Method)
        try {
            $handler = [System.Net.Http.HttpClientHandler]::new()
            $handler.AllowAutoRedirect = $false
            $client = [System.Net.Http.HttpClient]::new($handler)
            $client.Timeout = [TimeSpan]::FromSeconds($HttpTimeoutSec)
            $req = [System.Net.Http.HttpRequestMessage]::new($verb, $Url)
            if ($Body) {
                $bytes = [System.Text.Encoding]::UTF8.GetBytes($Body)
                $req.Content = [System.Net.Http.ByteArrayContent]::new($bytes)
                [void]$req.Content.Headers.TryAddWithoutValidation('Content-Type', $ContentType)   # StringContent ctor 禁带 charset 参数(.NET 自动追加, 重复即 FormatException); ByteArray+手动头绕开解析限制
            }
            $resp = $client.SendAsync($req).GetAwaiter().GetResult()
            $code = [int]$resp.StatusCode
            if ($code -ne 401) {
                if ($code -ge 200 -and $code -lt 300) { $findings += ('HTTP {0}: {1} 无需认证(裸奔!)' -f $Port, $Method) }
                return @{ Findings = $findings; Attempts = 0 }
            }
            # 多方案质询时 Digest 优先(摄像头常 Basic+Digest 同发且 Basic 在前, 但部分设备只认 Digest), 无 Digest 才退 Basic
            $scheme = ''; $param = ''
            foreach ($ch in @($resp.Headers.WwwAuthenticate)) {
                if ([string]$ch.Scheme -match 'Digest') { $scheme = [string]$ch.Scheme; $param = [string]$ch.Parameter; break }
            }
            if (-not $scheme) {
                foreach ($ch in @($resp.Headers.WwwAuthenticate)) {
                    if ([string]$ch.Scheme -match 'Basic') { $scheme = [string]$ch.Scheme; $param = [string]$ch.Parameter; break }
                }
            }
            if (-not $scheme) {
                return @{ Findings = $findings; Attempts = 0; NoChallenge = $true }   # 401 无 WWW-Authenticate: SOAP 层认证(ONVIF WS-Security)或私有机制, 交调用方分支处理
            }
            $digestC = $null
            if ($scheme -match 'Digest') { $digestC = Split-DigestChallenge $param }
            $digestUri = '/'
            try { $digestUri = ([Uri]::new($Url)).PathAndQuery } catch { }
            $nc = 0
            foreach ($pair in @($Pairs)) {
                if ($attempts -ge $Budget) { break }
                $sep = $pair.IndexOf(':')
                if ($sep -lt 1) { continue }
                $u = $pair.Substring(0, $sep)
                $p = $pair.Substring($sep + 1)
                $authVal = $null
                if ($scheme -match 'Basic') {
                    $authVal = 'Basic ' + [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes(('{0}:{1}' -f $u, $p)))
                } elseif ($digestC) {
                    $nc++
                    $authVal = New-DigestAuthValue $Method $digestUri $u $p $digestC ([Guid]::NewGuid().ToString('N').Substring(0, 16)) $nc.ToString('x8')
                } else { break }
                $attempts++
                Start-Sleep -Milliseconds 150   # 防锁定节奏: 拉大失败间隔
                $req2 = [System.Net.Http.HttpRequestMessage]::new($verb, $Url)
                if ($Body) {
                    $bytes2 = [System.Text.Encoding]::UTF8.GetBytes($Body)
                    $req2.Content = [System.Net.Http.ByteArrayContent]::new($bytes2)
                    [void]$req2.Content.Headers.TryAddWithoutValidation('Content-Type', $ContentType)
                }
                [void]$req2.Headers.TryAddWithoutValidation('Authorization', $authVal)
                $resp2 = $client.SendAsync($req2).GetAwaiter().GetResult()
                $code2 = [int]$resp2.StatusCode
                if (($code2 -ge 200 -and $code2 -lt 300) -or $code2 -eq 405) {   # 405=凭据有效但方法受限(无效凭据必 401), ONVIF 端点对 GET 常见
                    $findings += ('HTTP {0}: {1}/{2} 命中({3}, HTTP {4})' -f $Port, $u, $(if ($p) { $p } else { '(空口令)' }), $scheme, $code2)
                    break
                }
                if ($code2 -eq 403) {
                    $findings += ('HTTP {0}: {1} 尝试后 403(疑似账号锁定, 中止本通道)' -f $Port, $u)
                    break
                }
            }
        } catch { }
        finally { if ($client) { $client.Dispose() } }
        @{ Findings = $findings; Attempts = $attempts }
    }

    # RTSP 通道: DESCRIBE 401 → Basic/Digest 重放; 命中即取 SDP(可拉流+编码证据); 返回 @{ Findings; Attempts }
    function Read-RtspMessage {
        param([System.Net.Sockets.NetworkStream]$Stream, [byte[]]$Buf)
        $text = ''
        try {
            while ($text -notmatch '\r\n\r\n' -and $text.Length -lt 16384) {
                $n = $Stream.Read($Buf, 0, $Buf.Length)
                if ($n -le 0) { break }
                $text += [System.Text.Encoding]::ASCII.GetString($Buf, 0, $n)
            }
        } catch { }   # 读超时 → 按已收到的部分解析
        if (-not $text) { return $null }
        $code = 0
        if ($text -match '^(?:RTSP|HTTP)/[\d.]+\s+(\d{3})') { $code = [int]$Matches[1] }
        $cl = 0
        if ($text -match 'Content-Length:\s*(\d+)') { $cl = [int]$Matches[1] }
        $body = ''
        $idx = $text.IndexOf("`r`n`r`n")
        if ($idx -ge 0) {
            $body = $text.Substring($idx + 4)
            while ($body.Length -lt $cl) {
                try {
                    $n2 = $Stream.Read($Buf, 0, $Buf.Length)
                    if ($n2 -le 0) { break }
                    $body += [System.Text.Encoding]::ASCII.GetString($Buf, 0, $n2)
                } catch { break }
            }
        }
        @{ Code = $code; Head = $text; Body = $body }
    }

    function Send-RtspDescribe {
        param([System.Net.Sockets.NetworkStream]$Stream, [byte[]]$Buf, [int]$CSeq, [string]$Uri, [string]$Auth = '')
        $lines = @(
            ('DESCRIBE {0} RTSP/1.0' -f $Uri),
            ('CSeq: {0}' -f $CSeq),
            'User-Agent: LanCamScan',
            'Accept: application/sdp'
        )
        if ($Auth) { $lines += ('Authorization: {0}' -f $Auth) }
        $payload = [System.Text.Encoding]::ASCII.GetBytes((($lines -join "`r`n") + "`r`n`r`n"))
        $Stream.Write($payload, 0, $payload.Length)
        $Stream.Flush()
        Read-RtspMessage -Stream $Stream -Buf $Buf
    }

    function Test-RtspWeakCreds {
        param([string]$Ip, [int]$Port, [string[]]$Pairs, [int]$Budget)
        $findings = @(); $attempts = 0
        $tcp = $null
        try {
            $tcp = [System.Net.Sockets.TcpClient]::new()
            $iar = $tcp.BeginConnect($Ip, $Port, $null, $null)
            if (-not $iar.AsyncWaitHandle.WaitOne($TcpTimeoutMs)) { return @{ Findings = $findings; Attempts = 0 } }
            $tcp.EndConnect($iar)
            $stream = $tcp.GetStream()
            $stream.ReadTimeout = $RtspReadTimeoutMs
            $stream.WriteTimeout = $RtspReadTimeoutMs
            $buf = [byte[]]::new(8192)
            $uri = ('rtsp://{0}:{1}/' -f $Ip, $Port)
            $r1 = Send-RtspDescribe -Stream $stream -Buf $buf -CSeq 1 -Uri $uri
            if ($null -eq $r1) { return @{ Findings = $findings; Attempts = 0 } }
            if ($r1.Code -eq 200) { return @{ Findings = @(('RTSP {0}: DESCRIBE 无需认证(裸奔!)' -f $Port)); Attempts = 0 } }
            if ($r1.Code -ne 401) { return @{ Findings = $findings; Attempts = 0 } }
            $www = ''
            if ($r1.Head -match 'WWW-Authenticate:\s*([^\r\n]+)') { $www = $Matches[1].Trim() }
            if (-not $www) { return @{ Findings = $findings; Attempts = 0 } }
            $isBasic = $false
            $digestC = $null
            $schemeName = 'Digest'
            if ($www -match '^Basic') { $isBasic = $true; $schemeName = 'Basic' }
            elseif ($www -match '^Digest') { $digestC = Split-DigestChallenge ($www -replace '^Digest\s*', '') }
            else { return @{ Findings = $findings; Attempts = 0 } }
            $cseq = 2
            $nc = 0
            foreach ($pair in @($Pairs)) {
                if ($attempts -ge $Budget) { break }
                $sep = $pair.IndexOf(':')
                if ($sep -lt 1) { continue }
                $u = $pair.Substring(0, $sep)
                $p = $pair.Substring($sep + 1)
                $authVal = $null
                if ($isBasic) {
                    $authVal = 'Basic ' + [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes(('{0}:{1}' -f $u, $p)))
                } else {
                    $nc++
                    $authVal = New-DigestAuthValue 'DESCRIBE' $uri $u $p $digestC ([Guid]::NewGuid().ToString('N').Substring(0, 16)) $nc.ToString('x8')
                }
                $attempts++
                Start-Sleep -Milliseconds 150   # 防锁定节奏
                $rr = Send-RtspDescribe -Stream $stream -Buf $buf -CSeq $cseq -Uri $uri -Auth $authVal
                $cseq++
                if ($null -eq $rr) { break }
                if ($rr.Code -eq 200) {
                    $sdpInfo = ''
                    if ($rr.Body -match 'm=video') { $sdpInfo = ' 流确认(m=video' + $(if ($rr.Body -match 'a=rtpmap:\d+\s+(H26[45]|JPEG|MPEG4)/') { ', ' + $Matches[1] }) + ')' }
                    $findings += ('RTSP {0}: {1}/{2} 命中({3}, DESCRIBE 200{4})' -f $Port, $u, $(if ($p) { $p } else { '(空口令)' }), $schemeName, $sdpInfo)
                    break
                }
                if ($rr.Code -eq 403) {
                    $findings += ('RTSP {0}: {1} 尝试后 403(疑似账号锁定, 中止)' -f $Port, $u)
                    break
                }
            }
        } catch { }
        finally { if ($tcp) { $tcp.Dispose() } }
        @{ Findings = $findings; Attempts = $attempts }
    }

    # ONVIF WS-Security UsernameToken 通道: HTTP 401 且无 WWW-Authenticate 质询头的 ONVIF 端点走 SOAP 层认证(ONVIF 标准认证方式)
    # 采用 PasswordText 型令牌(兼容性最广: 廉价方案全系支持, digest-only 设备罕见; 弱口令审计场景口令本就出自字典, 无需摘要保护); 命中时 GetDeviceInformation 应答顺带取证厂商/型号/固件
    function Test-OnvifWsSecurityCreds {
        param([int]$Port, [string]$Url, [string[]]$Pairs, [int]$Budget, [string]$ContentType)
        $findings = @(); $attempts = 0
        $client = $null
        $secExt = 'http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd'
        $profile = 'http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-username-token-profile-1.0#PasswordText'
        try {
            $handler = [System.Net.Http.HttpClientHandler]::new()
            $handler.AllowAutoRedirect = $false
            $client = [System.Net.Http.HttpClient]::new($handler)
            $client.Timeout = [TimeSpan]::FromSeconds($HttpTimeoutSec)
            foreach ($pair in @($Pairs)) {
                if ($attempts -ge $Budget) { break }
                $sep = $pair.IndexOf(':')
                if ($sep -lt 1) { continue }
                $uRaw = $pair.Substring(0, $sep)
                $pRaw = $pair.Substring($sep + 1)
                $xml = ('<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Header><o:Security s:mustUnderstand="1" xmlns:o="{2}"><o:UsernameToken><o:Username>{0}</o:Username><o:Password Type="{3}">{1}</o:Password></o:UsernameToken></o:Security></s:Header><s:Body><GetDeviceInformation xmlns="http://www.onvif.org/ver10/device/wsdl"/></s:Body></s:Envelope>' -f [System.Security.SecurityElement]::Escape($uRaw), [System.Security.SecurityElement]::Escape($pRaw), $secExt, $profile)
                $attempts++
                Start-Sleep -Milliseconds 150   # 防锁定节奏
                try {
                    $req = [System.Net.Http.HttpRequestMessage]::new([System.Net.Http.HttpMethod]::Post, $Url)
                    $req.Content = [System.Net.Http.ByteArrayContent]::new([System.Text.Encoding]::UTF8.GetBytes($xml))
                    [void]$req.Content.Headers.TryAddWithoutValidation('Content-Type', $ContentType)
                    $resp = $client.SendAsync($req).GetAwaiter().GetResult()
                    $code = [int]$resp.StatusCode
                    $respBody = ''
                    if ($resp.Content) { $respBody = $resp.Content.ReadAsStringAsync().GetAwaiter().GetResult() }
                    $resp.Dispose()
                    if ($code -eq 200 -and $respBody -match 'GetDeviceInformationResponse') {
                        $devInfo = @()
                        if ($respBody -match '[<:]Manufacturer[^>]*>\s*([^<]{1,60})') { $devInfo += ('厂商=' + $Matches[1].Trim()) }
                        if ($respBody -match '[<:]Model[^>]*>\s*([^<]{1,60})') { $devInfo += ('型号=' + $Matches[1].Trim()) }
                        if ($respBody -match '[<:]FirmwareVersion[^>]*>\s*([^<]{1,60})') { $devInfo += ('固件=' + $Matches[1].Trim()) }
                        $suffix = if (@($devInfo).Count -gt 0) { '; ' + ($devInfo -join ' ') } else { '' }
                        $findings += ('ONVIF {0}: {1}/{2} 命中(WS-UsernameToken{3})' -f $Port, $uRaw, $(if ($pRaw) { $pRaw } else { '(空口令)' }), $suffix)
                        break
                    }
                    if ($respBody -match 'ActionNotSupported|ActionFailed') {
                        $findings += ('ONVIF {0}: GetDeviceInformation 动作不受支持, 中止' -f $Port)
                        break
                    }
                    # 其余(401/400/500 + SOAP Fault = 认证失败) → 继续下一组
                } catch { break }   # 网络异常: 中止本通道
            }
        } catch { } finally { if ($client) { $client.Dispose() } }
        @{ Findings = $findings; Attempts = $attempts }
    }

    # 候选端点: RTSP 554 开放 / HTTP 401 / ONVIF L2(401), 预算按 IP 共享(RTSP 与 Web 常为同一账号)
    $budgetByIp = @{}
    $budgetWsByIp = @{}      # ONVIF WS-Security 域独立预算(实测 .163: RTSP 失败而 WS 命中 → 独立账号体系/独立锁定域)
    $rtspCandidates = @(@($tcpOpen) | Where-Object { $_.Port -eq 554 } | ForEach-Object { $_.Ip } | Select-Object -Unique)
    foreach ($ip in $rtspCandidates) {
        $used = 0; if ($budgetByIp.ContainsKey($ip)) { $used = $budgetByIp[$ip] }
        $remain = $MaxCredAttempts - $used
        if ($remain -le 0) { continue }
        Write-Host ('  [RTSP] {0}:554 验证中...' -f $ip) -ForegroundColor DarkYellow
        $r = Test-RtspWeakCreds -Ip $ip -Port 554 -Pairs $dictPairs -Budget $remain
        $budgetByIp[$ip] = $used + [int]$r.Attempts
        if (@($r.Findings).Count -eq 0) { Write-Host ('    554: 尝试 {0} 次 → 未命中(或无认证质询)' -f [int]$r.Attempts) -ForegroundColor DarkGray }
        foreach ($f in @($r.Findings)) {
            if (-not $recMap.ContainsKey($ip)) { $recMap[$ip] = New-DeviceRecord $ip }
            $recMap[$ip].CredFindings.Add($f)
            if ($f -match '命中|裸奔') { $credHits++ }
            Write-Host ('    [!] ' + $f) -ForegroundColor Red
        }
    }
    $urlCandidates = @()   # 候选带方法: web 401 端点用 GET; ONVIF L2 端点用 SOAP POST(实测此类端点常只护 POST, GET 可能 404 无质询)
    foreach ($h in @($httpResults | Where-Object { $_.Code -eq 401 })) {
        $urlCandidates += [pscustomobject]@{ Url = ('http://{0}:{1}/' -f $h.Ip, $h.Port); Method = 'GET'; Body = ''; ContentType = '' }
    }
    $soapProbe = '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body><GetDeviceInformation xmlns="http://www.onvif.org/ver10/device/wsdl"/></s:Body></s:Envelope>'
    foreach ($o in @($onvifResults | Where-Object { $_.Level -eq 2 -and $_.Url })) {
        $urlCandidates += [pscustomobject]@{ Url = $o.Url; Method = 'POST'; Body = $soapProbe; ContentType = 'application/soap+xml; charset=utf-8' }
    }
    $urlCandidates = @($urlCandidates | Sort-Object -Property Url, Method -Unique)
    foreach ($cand in $urlCandidates) {
        $url = $cand.Url
        $ip = ''
        $mIp = [regex]::Match($url, '(\d{1,3}(?:\.\d{1,3}){3})')
        if ($mIp.Success) { $ip = $mIp.Groups[1].Value }
        if (-not $ip) { continue }
        $port = 80
        try { $port = [int]([Uri]::new($url)).Port } catch { }
        $used = 0; if ($budgetByIp.ContainsKey($ip)) { $used = $budgetByIp[$ip] }
        $remain = $MaxCredAttempts - $used
        if ($remain -le 0 -and -not $cand.Body) { continue }   # web 域耗尽只跳过纯 web 候选; ONVIF(Body)候选走 WS 独立预算
        Write-Host ('  [HTTP] {0} ({1}) 验证中...' -f $url, $cand.Method) -ForegroundColor DarkYellow
        $r = Test-HttpUrlWeakCreds -Port $port -Url $url -Pairs $dictPairs -Budget $remain -Method $cand.Method -Body $cand.Body -ContentType $cand.ContentType
        $spendHttp = [int]$r.Attempts
        $noChal = ($r -is [hashtable]) -and $r.ContainsKey('NoChallenge') -and [bool]$r['NoChallenge']
        if ($noChal -and $cand.Body) {
            # ONVIF WS-Security 通道独立预算: 实测 .163 RTSP admin/admin 失败而 ONVIF WS 命中 → 独立账号体系/独立锁定域, RTSP 烧光预算不再挡 WS 通道
            $usedWs = if ($budgetWsByIp.ContainsKey($ip)) { $budgetWsByIp[$ip] } else { 0 }
            $remainWs = $MaxCredAttempts - $usedWs
            if ($remainWs -gt 0) {
                Write-Host ('  [ONVIF] {0} (WS-Security UsernameToken) 验证中...' -f $url) -ForegroundColor DarkYellow
                $r = Test-OnvifWsSecurityCreds -Port $port -Url $url -Pairs $dictPairs -Budget $remainWs -ContentType $cand.ContentType
                $budgetWsByIp[$ip] = $usedWs + [int]$r.Attempts
            }
        } elseif ($noChal) {
            $r.Findings += ('HTTP {0}: {1} → 401 但无 WWW-Authenticate 质询头(私有认证机制, 无法字典验证)' -f $port, $cand.Method)
        }
        $budgetByIp[$ip] = $used + $spendHttp   # RTSP/Web 域只记本域花费; WS attempts 记 $budgetWsByIp 独立账本
        if (@($r.Findings).Count -eq 0) { Write-Host ('    {0}: 尝试 {1} 次 → 未命中(或无认证质询)' -f $port, [int]$r.Attempts) -ForegroundColor DarkGray }
        foreach ($f in @($r.Findings)) {
            if (-not $recMap.ContainsKey($ip)) { $recMap[$ip] = New-DeviceRecord $ip }
            $recMap[$ip].CredFindings.Add($f)
            if ($f -match '命中|裸奔') { $credHits++ }
            Write-Host ('    [!] ' + $f) -ForegroundColor Red
        }
    }
    $attemptTotal = 0
    foreach ($v in @($budgetByIp.Values)) { $attemptTotal += [int]$v }
    foreach ($v in @($budgetWsByIp.Values)) { $attemptTotal += [int]$v }
    if ($credHits -eq 0) { Write-Host ('  未命中弱口令(总尝试 {0} 次 / 或端点无认证质询)' -f $attemptTotal) -ForegroundColor DarkYellow }
}

# ---- 可选: DeepScan(对高置信设备补扫全部 65535 TCP 端口) ----
if ($DeepScan) {
    $deepTargets = @($recMap.Keys | ForEach-Object { $recMap[$_] } | Where-Object { $_.Score -ge $DeepScanThreshold })
    $knownPorts = [int[]]$Ports
    foreach ($t in $deepTargets) {
        Write-Host ("[深扫] {0} (Score {1}) → 全端口 1-65535 ..." -f $t.Ip, $t.Score) -ForegroundColor Magenta
        $progD = [LanScan.ScanProgress]::new()
        $progD.Total = 65535
        $allPorts = [int[]](1..65535)
        $taskD = [LanScan.Engine]::TcpScanAsync([string[]]@($t.Ip), $allPorts, $DeepScanTimeoutMs, $DeepScanConcurrency, $progD)
        while (-not $taskD.Wait($ProgressFrameMs)) {
            $d = [int]$progD.Done
            Write-Progress -Id 8 -ParentId 0 -Activity ("深扫 {0}" -f $t.Ip) -Status ('{0} / 65535' -f $d) -PercentComplete ([int]($d * 100 / 65535))
        }
        Write-Progress -Id 8 -Activity ("深扫 {0}" -f $t.Ip) -Completed
        $newOpen = @($taskD.Result | Where-Object { $_.Port -notin $knownPorts })
        if ($newOpen.Count -gt 0) {
            $newPorts = @($newOpen | Select-Object -ExpandProperty Port | Sort-Object)
            foreach ($np in $newPorts) { $t.OpenPorts.Add($np) }
            Write-Host ("[深扫] {0} 新发现 {1} 个端口: {2}" -f $t.Ip, $newPorts.Count, (($newPorts | Select-Object -First 30) -join ' ')) -ForegroundColor Magenta
        } else {
            Write-Host ("[深扫] {0} 无新增端口" -f $t.Ip) -ForegroundColor DarkMagenta
        }
        Update-DeviceScore $t   # 端口变化后重算评分
    }
}

# ---- 构造输出对象 ----
$results = foreach ($ip in @($recMap.Keys)) {
    $r = $recMap[$ip]
    $portsStr = ((@($r.OpenPorts) | Sort-Object) | ForEach-Object {
        $desc = $script:PortFingerprint[$_]
        if ($desc) { '{0}({1})' -f $_, $desc } else { '{0}' -f $_ }
    }) -join ', '
    if ($portsStr.Length -gt 120) { $portsStr = $portsStr.Substring(0, 120) + '...' }
    $httpInfo = ((@($r.Http.Keys) | Sort-Object) | ForEach-Object {
        $h = $r.Http[$_]
        '{0}: [{1}] Server="{2}" Title="{3}"' -f $_, $h.Code, $h.Server, $h.Title
    }) -join ' | '
    $onvifInfo = ''
    if ($r.Onvif.Level -gt 0) {
        $onvifInfo = ('L{0} {1} {2} {3} ({4})' -f $r.Onvif.Level, $r.Onvif.Manufacturer, $r.Onvif.Model, $r.Onvif.Firmware, $r.Onvif.Note).Trim()
    }
    $wsInfo = ''
    if ($r.WsXAddrs) { $wsInfo = ('Types={0} hw={1} XAddrs={2}' -f $r.WsTypes, $r.WsHw, $r.WsXAddrs) }
    [pscustomobject]@{
        Ip               = $r.Ip
        Ttl              = $r.Ttl
        Dns              = $r.DnsName
        Score            = $r.Score
        Verdict          = $r.Verdict
        Guess            = $r.Guess
        PortsStr         = $portsStr
        HttpInfo         = $httpInfo
        RtspServer       = $r.RtspServer
        OnvifInfo        = $onvifInfo
        WsInfo           = $wsInfo
        OnvifManufacturer = $r.Onvif.Manufacturer
        OnvifModel       = $r.Onvif.Model
        OnvifFirmware    = $r.Onvif.Firmware
        OnvifNote        = $r.Onvif.Note
        WsTypes          = $r.WsTypes
        WsXAddrs         = $r.WsXAddrs
        HttpServer       = ((@($r.Http.Values) | ForEach-Object { $_.Server }) -join ',')
        HttpTitle        = ((@($r.Http.Values) | ForEach-Object { $_.Title }) -join ',')
        Evidence         = ($r.Evidence -join ' | ')
        EvidenceList     = @($r.Evidence)
        CredFindings     = (@($r.CredFindings) -join ' | ')
        CredFindingsList = @($r.CredFindings)
    }
}

$sorted = @($results | Sort-Object -Property @{Expression = 'Score'; Descending = $true }, @{Expression = { [version]$_.Ip } })

# ---- 迭代4-N: MAC/半死 展示字段贴附(Add-Member, 不侵入 $results 构造) ----
foreach ($item in @($sorted)) {
    $r = $recMap[$item.Ip]
    $tag = @()
    if ($r.ArpOnly) { $tag += '①ARP' }
    if (@($r.BeaconFrames).Count -gt 0 -and @($r.OpenPorts).Count -eq 0) { $tag += '②信标' }
    $null = Add-Member -InputObject $item -NotePropertyName Mac -NotePropertyValue $r.Mac -Force
    $null = Add-Member -InputObject $item -NotePropertyName MacVendor -NotePropertyValue $r.MacVendor -Force
    $null = Add-Member -InputObject $item -NotePropertyName ArpOnly -NotePropertyValue ([bool]$r.ArpOnly) -Force
    $null = Add-Member -InputObject $item -NotePropertyName HalfDead -NotePropertyValue ($tag.Count -gt 0) -Force
    $null = Add-Member -InputObject $item -NotePropertyName HalfDeadTag -NotePropertyValue ($tag -join '') -Force
    $null = Add-Member -InputObject $item -NotePropertyName BeaconList -NotePropertyValue @($r.BeaconFrames) -Force
    $null = Add-Member -InputObject $item -NotePropertyName BeaconStr -NotePropertyValue ((@($r.BeaconFrames) | Select-Object -First 3) -join ' | ') -Force
}

# ---- 控制台输出 ----
Write-Host ''
Write-Host ('=' * 78)
Write-Host '扫描结果总表(按摄像头置信度降序):' -ForegroundColor Cyan
$view = $sorted | Select-Object @{n = 'IP'; e = { $_.Ip } },
    @{n = 'TTL'; e = { $_.Ttl } },
    @{n = 'MAC'; e = { $_.Mac } },
    @{n = 'Score'; e = { $_.Score } },
    @{n = '判定'; e = { $_.Verdict } },
    @{n = '半死'; e = { $_.HalfDeadTag } },
    @{n = '厂商猜测'; e = { $_.Guess } },
    @{n = '端口'; e = { ($_.PortsStr -replace '\([^)]*\)', '') } }
Write-Host ($view | Format-Table -AutoSize | Out-String -Width 220)   # 包裹调用: Write-Host 不接受管道输入, 管道喂它会抛绑定错误

# 高置信设备详情块(Score >= 40)
$detailTargets = @($sorted | Where-Object { $_.Score -ge 40 })
if ($detailTargets.Count -gt 0) {
    Write-Host ('=' * 78)
    Write-Host '高置信设备详情:' -ForegroundColor Cyan
    foreach ($d in $detailTargets) {
        $color = if ($d.Score -ge 75) { 'Red' } elseif ($d.Score -ge 50) { 'Yellow' } else { 'Cyan' }
        Write-Host ''
        Write-Host ('■ {0}    Score {1}    {2}    {3}' -f $d.Ip, $d.Score, $d.Verdict, $d.Guess) -ForegroundColor $color
        if ($d.Dns)        { Write-Host ('    DNS    : {0}' -f $d.Dns) }
        if ($d.PortsStr)   { Write-Host ('    Ports  : {0}' -f $d.PortsStr) }
        if ($d.HttpInfo)   { Write-Host ('    HTTP   : {0}' -f $d.HttpInfo) }
        if ($d.RtspServer) { Write-Host ('    RTSP   : {0}' -f $d.RtspServer) }
        if ($d.OnvifInfo)  { Write-Host ('    ONVIF  : {0}' -f $d.OnvifInfo) }
        if ($d.WsInfo)     { Write-Host ('    WS-Disc: {0}' -f $d.WsInfo) }
        if ($d.Mac)        { Write-Host ('    MAC    : {0}    {1}' -f $d.Mac, $d.MacVendor) }
        foreach ($cf in @($d.CredFindingsList)) { Write-Host ('    弱口令  : {0}' -f $cf) -ForegroundColor Red }
        foreach ($e in $d.EvidenceList) { Write-Host ('    - {0}' -f $e) -ForegroundColor DarkGray }
    }
}

# ---- 弱口令发现汇总(全设备, 不受置信度门槛限制; 仅 -CheckWeakCreds 运行时有内容) ----
$credDevices = @($sorted | Where-Object { @($_.CredFindingsList).Count -gt 0 })
if ($credDevices.Count -gt 0) {
    Write-Host ('=' * 78)
    Write-Host '弱口令验证发现(高危!):' -ForegroundColor Red
    foreach ($cd in $credDevices) {
        Write-Host ('  {0}    (Score {1}, {2})' -f $cd.Ip, $cd.Score, $cd.Verdict) -ForegroundColor Yellow
        foreach ($cf in @($cd.CredFindingsList)) { Write-Host ('    [!] {0}' -f $cf) -ForegroundColor Red }
    }
}

# ---- 半死设备详情(迭代4: ARP-only/信标通道, 不受 Score 门槛) ----
$halfDeadDevices = @($sorted | Where-Object { $_.HalfDead })
if ($halfDeadDevices.Count -gt 0) {
    Write-Host ('=' * 78)
    Write-Host '半死设备(网卡/信标活着但 IP 层不应答 —— 常规扫描器盲区):' -ForegroundColor Magenta
    foreach ($hd in $halfDeadDevices) {
        Write-Host ''
        Write-Host ('■ {0}    [{1}]    Score {2}    MAC {3} {4}' -f $hd.Ip, $hd.HalfDeadTag, $hd.Score, $hd.Mac, $hd.MacVendor) -ForegroundColor Magenta
        foreach ($b in @($hd.BeaconList)) { Write-Host ('    信标: {0}' -f $b) -ForegroundColor DarkCyan }
        foreach ($e in @($hd.EvidenceList)) { Write-Host ('    - {0}' -f $e) -ForegroundColor DarkGray }
    }
}

# ---- 文件导出 ----
$stamp = Get-Date -Format 'yyyyMMdd_HHmmss'
$dir = if ($OutDir) { $OutDir } else { Join-Path $PSScriptRoot 'lan_cam_scan' }
$null = New-Item -ItemType Directory -Path $dir -Force
$csvPath = Join-Path $dir ("lancamscan_{0}.csv" -f $stamp)
$jsonPath = Join-Path $dir ("lancamscan_{0}.json" -f $stamp)
$export = $sorted | Select-Object Ip, Ttl, Dns, Score, Verdict, Guess, PortsStr, HttpInfo, HttpServer, HttpTitle,
    RtspServer, OnvifInfo, OnvifManufacturer, OnvifModel, OnvifFirmware, OnvifNote, WsTypes, WsXAddrs, Evidence, CredFindings, Mac, MacVendor, ArpOnly, HalfDead, HalfDeadTag, BeaconStr
$export | Export-Csv -Path $csvPath -Encoding utf8BOM
$sorted | ConvertTo-Json -Depth 4 | Set-Content -Path $jsonPath -Encoding utf8

# ---- 收尾统计 ----
$highCount = @($sorted | Where-Object { $_.Score -ge 50 }).Count
$halfDeadCount = @($sorted | Where-Object { $_.HalfDead }).Count
$swTotal.Stop()
Write-Host ''
Write-Host ('=' * 78)
$credSummary = if ($CheckWeakCreds) { (' / 弱口令命中 {0}' -f $credHits) } else { '' }
Write-Host ('完成: 扫描 {0} IP → ICMP 存活 {1} / 有开放端口 {2} / 高置信摄像头 {3}{4} / 半死设备 {5}    总耗时 {6:F1}s' -f $ipArray.Length, $pingAlive.Count, $deviceIps.Count, $highCount, $credSummary, $halfDeadCount, $swTotal.Elapsed.TotalSeconds)
Write-Host ('CSV : {0}' -f $csvPath) -ForegroundColor Green
Write-Host ('JSON: {0}' -f $jsonPath) -ForegroundColor Green
Write-Progress -Id 0 -Activity 'LanCamScan 总进度' -Completed