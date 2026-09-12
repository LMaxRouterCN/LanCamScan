#requires -Version 7.0
<#
.SYNOPSIS
    LanCamScan.ps1 - 内网存活主机 & 监控摄像头发现器 (pwsh 7 专用)
.DESCRIPTION
    多通道取证式扫描, 各证据加权评分输出"摄像头概率":
      Phase 1: ICMP ping 扫描(获取 TTL, <=64 指向嵌入式系统)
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
    ./LanCamScan.ps1                                      # 默认扫 192.168.1/2/3 三个 /24
    ./LanCamScan.ps1 -Networks '192.168.0'                # 只扫一个网段
    ./LanCamScan.ps1 -Networks '192.168.1.0/24'           # CIDR 写法(仅支持 /24)
    ./LanCamScan.ps1 -DeepScan -Authorized                # [高危·需授权] 对高置信设备补扫全部 65535 TCP 端口
    ./LanCamScan.ps1 -CheckWeakCreds -Authorized          # [高危·需授权] 弱口令字典验证(命中即停, 预算封顶防锁定)
.NOTES
    - Windows 防火墙若拦截 UDP 多播入站, WS-Discovery 可能收不到应答(其余功能不受影响), 首次运行若弹出防火墙提示请允许
    - 高危操作(-DeepScan / -CheckWeakCreds)必须搭配 -Authorized(别名 -Confirm), 未声明时红字拒绝并退出(exit 1)
    - 弱口令验证存在账号锁定风险: 每设备尝试预算封顶(-MaxCredAttempts, 默认 8), 命中即停, 403 视为已锁定立即中止
    - UDP 端口(1900/161 等)不在 TCP 扫描范围; ONVIF 的 UDP 发现职能已由 WS-Discovery 覆盖
    - 评分是"证据加权启发式", 非精确判定, 最终以人工核验为准
#>
[CmdletBinding()]
param(
    # 扫描网段, 支持三种写法: '192.168.1' / '192.168.1.0/24' / '192.168.1/24' (仅 /24)
    [string[]]$Networks = @(),                 # 迭代4-O: 空 = 自动发现本机直连网段(见 Phase 0)
    [int]$StartIp = 1,                 # 每网段起始 IP
    [int]$EndIp = 254,                 # 每网段结束 IP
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
using System.Net.Http;
using System.Net.NetworkInformation;
using System.Net.Security;
using System.Net.Sockets;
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
            if (-not $map.ContainsKey($ip)) { $map[$ip] = $mac }
        }
    }
    return $map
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

function Get-NormalizedPrefix {
    param([string]$Net)
    $n = $Net.Trim().TrimEnd('/')
    if ($n -match '^(\d{1,3}\.\d{1,3}\.\d{1,3})(\.\d+)?/24$') { return $Matches[1] }
    if ($n -match '^(\d{1,3}\.\d{1,3}\.\d{1,3})$')            { return $Matches[1] }
    if ($n -match '^(\d{1,3}\.\d{1,3}\.\d{1,3})\.\d+$')       { return $Matches[1] }
    throw "无法解析网段: '$Net' (支持 '192.168.1' / '192.168.1.0/24' / '192.168.1/24')"
}

# 获取本机落在扫描网段内的 IPv4 地址(用于 WS-Discovery 绑定发送接口)
function Get-LocalScanIps {
    param([string[]]$Prefixes, [switch]$All)
    if ($All) {
        # 迭代4-O: -All 返回本机全部直连 IPv4 网段前缀(如 192.168.2), 供默认网段自动发现
        $pres = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
            Where-Object { $_.IPAddress -notmatch '^(169\.254\.|127\.|0\.0\.0\.0)' } |
            ForEach-Object { $_.IPAddress -replace '\.\d+$', '' } |
            Select-Object -Unique)
        return @($pres)
    }
    $found = @()
    try {
        $found = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
            Where-Object { $ip = $_.IPAddress; @($Prefixes | Where-Object { $ip.StartsWith($_ + '.') }).Count -gt 0 } |   # 加 '.' 防止 192.168.1 误匹配 192.168.10.x
            Select-Object -ExpandProperty IPAddress -Unique)
    } catch { }
    return @($found)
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

$prefixes = @($Networks | ForEach-Object { Get-NormalizedPrefix $_ })
$ipList = [System.Collections.Generic.List[string]]::new()
foreach ($pre in $prefixes) {
    for ($i = $StartIp; $i -le $EndIp; $i++) { $ipList.Add("$pre.$i") }
}
$ipArray = [string[]]$ipList

Write-Host ''
Write-Host 'LanCamScan - 内网监控摄像头发现器' -ForegroundColor Cyan
Write-Host ('目标网段: {0}    IP 范围: {1}-{2}    共 {3} 个 IP' -f ($prefixes -join ', '), $StartIp, $EndIp, $ipArray.Length)
Write-Host ('TCP 指纹端口 {0} 个 → 总连接数 {1}    并发: ICMP {2} / TCP {3} / 应用层 {4}' -f $Ports.Count, ($ipArray.Length * $Ports.Count), $PingConcurrency, $TcpConcurrency, $HttpConcurrency)

# ---- 迭代4-N: 被动信标监听启动(UDP 3001, 与全部阶段并行, 半死②通道; 端口冲突自动降级) ----
$beaconJob = Start-CamBeaconListener -Port 3001 -WindowSec 1200
if ($beaconJob) { Write-Host '被动信标监听: UDP 3001 后台进行中(收尾时收割)' -ForegroundColor DarkGray }
Write-Host ('=' * 78)

Write-Progress -Id 0 -Activity 'LanCamScan 总进度' -Status 'Phase 1/6: ICMP 扫描' -PercentComplete 8

# ---- Phase 1: ICMP 扫描(C# 引擎) ----
$sw = [System.Diagnostics.Stopwatch]::StartNew()
$prog1 = [LanScan.ScanProgress]::new()
$prog1.Total = $ipArray.Length
$pingTask = [LanScan.Engine]::PingSweepAsync($ipArray, $PingTimeoutMs, $PingConcurrency, $prog1)
while (-not $pingTask.Wait($ProgressFrameMs)) {
    $d = [int]$prog1.Done
    Write-Progress -Id 1 -ParentId 0 -Activity 'Phase 1/6: ICMP ping 扫描' -Status ('{0} / {1}' -f $d, $prog1.Total) -PercentComplete ([Math]::Min(100, [int]($d * 100 / [Math]::Max(1, $prog1.Total))))
}
$pingAlive = @($pingTask.Result)
$sw.Stop()
Write-Progress -Id 1 -Activity 'Phase 1/6: ICMP ping 扫描' -Completed
Write-Host ('[1/6] ICMP 扫描: 存活 {0} / {1}    ({2:F1}s)' -f $pingAlive.Count, $ipArray.Length, $sw.Elapsed.TotalSeconds) -ForegroundColor DarkCyan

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
# ARP 双读合并: 早快照(新鲜)+晚快照(此时); 只取目标网段内条目(跨网段条目 MAC 是网关的, 不可信)
$arpLate = Get-DeviceArpTable
$arpMap = @{}
foreach ($k in @($arpEarly.Keys)) { $arpMap[$k] = $arpEarly[$k] }
foreach ($k in @($arpLate.Keys)) { if (-not $arpMap.ContainsKey($k)) { $arpMap[$k] = $arpLate[$k] } }
$ipSet = [System.Collections.Generic.HashSet[string]]::new([string[]]$ipArray)
$arpTarget = @{}
foreach ($k in @($arpMap.Keys)) { if ($ipSet.Contains($k)) { $arpTarget[$k] = $arpMap[$k] } }

$beaconFrames = @()
if ($beaconJob) {
    $beaconFrames = @($beaconJob | Receive-Job -ErrorAction SilentlyContinue)
    Remove-Job $beaconJob -Force -ErrorAction SilentlyContinue
}
Write-Host ('[ARP] ARP 表: 目标网段内 {0} 条    (半死①: 在表但 ICMP+指纹端口均无响应)' -f $arpTarget.Count) -ForegroundColor DarkCyan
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