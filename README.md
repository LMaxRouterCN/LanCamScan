# LanCamScan - 内网监控摄像头发现器

单文件 PowerShell 7 脚本：多通道取证式扫描内网设备，按证据加权评分输出"摄像头置信度"。

## 运行要求
- PowerShell 7+ (pwsh)
- Windows (ICMP 走 .NET Ping / WS-Discovery 走 UDP 多播)
- Npcap(可选): 主动 ARP 的原始帧引擎依赖它; 未安装时自动降级为系统 SendARP(明显更慢, 见下文「主动 ARP 扫描」一节)

## 快速开始

pwsh -ExecutionPolicy Bypass -File .\LanCamScan.ps1

## 高危操作与授权门(-Authorized)
以下参数属高危操作，必须搭配 `-Authorized`(别名 `-Confirm`) 声明"目标网络为自有/已获授权"，否则红字拒绝并 exit 1：

| 高危参数 | 风险 | 内置防护 |
|---|---|---|
| `-DeepScan` | 全 65535 端口深扫，高流量冲击可压垮脆弱嵌入式设备 | 仅对高置信设备执行 |
| `-CheckWeakCreds` | 弱口令验证，连续失败可触发账号锁定(海康默认 5 次锁 30 分钟) | 每设备尝试预算封顶 / 命中即停 / 403 视为已锁定立即中止 / 150ms 尝试间隔 |


```
pwsh -File .\LanCamScan.ps1 -CheckWeakCreds -Authorized -Networks 192.168.2
```

## 弱口令验证(-CheckWeakCreds)四通道
按端点类型自动选择，命中即停并取证：

| 通道 | 触发条件 | 机制 |
|---|---|---|
| RTSP | 554 端口开放 | DESCRIBE 401 → Basic/Digest 重放；命中即确认可拉流并取 SDP 编码 |
| HTTP web | GET 401 且带 WWW-Authenticate | Basic/Digest 逐凭据重放 |
| ONVIF SOAP | ONVIF L2(401) 且带质询头 | 方法感知 Digest(HA2 按 POST:uri 计) / Basic |
| ONVIF WS-Security | 401 但**无**质询头 | SOAP 层 UsernameToken(PasswordText)；命中顺带取 GetDeviceInformation 厂商/型号/固件 |

实测案例(.163, ONVIF WS 通道)：`ONVIF 80: admin/admin 命中(WS-UsernameToken; 厂商=onvif 型号=INGENIC-V01 固件=WS3.53...)`

### Digest 实现细节(RFC2617, 经官方测试向量 + Python hashlib 交叉验证)
- qop 列表规范化：`auth,auth-int` 等质询按客户端选定 `auth` 计算摘要，无 auth 项退化 RFC2069 无 qop 模式
- nc 随重放递增：同一 nonce 逐凭据重放时 nonce-count 递增，规避设备端防重放校验
- 多方案质询 Digest 优先(部分设备只认 Digest)；HTTP 405 视为凭据有效(无效凭据必 401)
- .NET StringContent 第 3 参禁带 charset(自动追加即 FormatException)→ SOAP 请求用 ByteArrayContent + 手动 Content-Type

### 已知行为
- RTSP 与 ONVIF 的账号体系可能独立(廉价固件常见)：RTSP 未命中不代表 ONVIF 通道也失败，反之亦然
- 预算按认证域分账: RTSP/Web(Basic/Digest) 共享一份, ONVIF WS-Security 独立一份(实测存在 RTSP 失败而 WS 命中的设备 → 独立账号体系/独立锁定域)
- 401 无质询头的非 ONVIF 端点(私有认证)输出信息性结论，不做字典验证

### 字典
内置监控出厂默认 20 组；`-CredPairs 'admin:12345','admin:'` 自定义置顶；`-CredFile dict.txt`(每行 `user:pass`)置顶。
预算与节奏：`-MaxCredAttempts`(默认 8, 每认证域)/命中即停/403 中止/150ms 间隔。

## 常用用法
| 场景 | 命令 |
|---|---|
| 自动发现本机直连网段(不传 -Networks) | `.\LanCamScan.ps1` |
| 指定网段 | `.\LanCamScan.ps1 -Networks '192.168.1'` |
| CIDR 写法(仅 /24) | `.\LanCamScan.ps1 -Networks '192.168.1.0/24'` |
| 多个网段(逗号分隔) | `.\LanCamScan.ps1 -Networks '192.168.1,192.168.2'` |
| 连续范围 | `.\LanCamScan.ps1 -Networks '192.168.0-10'` |
| 大段 CIDR(/23 到 /8, 按块展开) | `.\LanCamScan.ps1 -Networks '192.168.0.0/22'` |
| 多段八位组范围(笛卡尔积) | `.\LanCamScan.ps1 -Networks '10.0-1.5'` |
| 深扫全 65535 端口(需授权) | `.\LanCamScan.ps1 -DeepScan -Authorized` |
| 弱口令验证(需授权) | `.\LanCamScan.ps1 -CheckWeakCreds -Authorized` |
| 自定义端口集 | `.\LanCamScan.ps1 -Ports 80,554,8000` |
| 跳过某探测通道 | `.\LanCamScan.ps1 -SkipOnvifSoap -SkipDns` |
| 按 MAC 找设备 IP | `.\LanCamScan.ps1 -Networks 192.168.2 -TargetMac 00-AE-9B` |
| 关闭主动 ARP / 指定发包网卡 | `.\LanCamScan.ps1 -SkipArpSweep` / `-ArpInterface 以太网` |

## 目标网段的写法(迭代6)
- `-Networks` 可以传多个, 每个元素内部还能用逗号/分号/空白再拆分; 重复的自动去重, 保留书写顺序。
- 单网段: `192.168.2`(前缀)或 `192.168.2.87`(第四段被忽略), 都等价于 `192.168.2.0/24`。
- 范围: 前三段中任意几段可写 `小-大`, 如 `192.168.0-10`(11 个 /24 网段)、`10.0-1.5`(2×2=4 个 /24 网段, 笛卡尔积)。
- CIDR: `/LEN` 且 LEN 在 0-23 之间时按块展开成多个 /24 网段, 主机位向下对齐到块起点(`192.168.1.0/23` → 192.168.0 与 192.168.1); 带 CIDR 时各段只能写单个数字。
- 不支持 /25 及更长前缀(本工具以 /24 为最小单位); 范围必须起点不大于终点且在 0-255 内; 违反时中文报错并退出码 1。
- `-MaxTargets`(默认 65536): 全部展开后的 IP 总数上限(网段数 × 每网段 IP 数), 超出在建 IP 列表前就报错并提示缩小范围或调大上限; 单条写法展开出的网段数也受它限制。
- 目标含非本机直连的网段时, 网卡层探测(主动 ARP)可能漏报, 见下方"跨网段提示"; 展开超过 6 个网段时开头会显示一次展开摘要。
- 快扫/慢扫 bat 的网段输入框同样接受逗号、减号、斜杠这三种写法。

完整参数表见脚本 param 块(行内注释齐全)。

## 工作原理(6 阶段 + 后台 WS + 可选 Phase 7)
0. **主动 ARP**(第一探针): 对全部目标 IP 发 ARP 请求, 应答与系统 ARP 表合并后用于 MAC 贴附与半死判定(见「主动 ARP 扫描」一节)
1. **ICMP**: 并发 ping, 取 TTL(<=64 指向嵌入式系统)
2. **TCP**: 20 个指纹端口并发 connect(对全量 IP — 禁 ping 的设备同样能被发现)
3. **HTTP**: GET / 取 Server/Title 关键词 — 与 WS-Discovery 后台并行重叠
4. **RTSP**: OPTIONS 探测, Server 字段常直接暴露厂商
5. **DNS**: 反向解析
6. **ONVIF**: SOAP GetDeviceInformation(401 挑战也是强证据)
   **WS-Discovery**: UDP 多播 Probe(239.255.255.250:3702), ThreadJob 后台运行
   **Phase 7(可选, 需 -Authorized)**: 弱口令字典验证(四通道)

高速通道(ICMP/TCP)由 Add-Type 内嵌 C# 引擎驱动(纯 .NET Task, 并发数千无 runspace 开销)；
应用层探测走 ForEach-Object -Parallel；进度条事件驱动帧节流，无业务轮询。

## 评分与判定
端口特征分(554=20, 8000/37777=15, 34567=15...)+ 厂商关键词分(hikvision/海康/dahua/大华/axis...)+ TTL/ONVIF/RTSP 证据加权，
Verdict 四档判定，详见脚本内 Update-DeviceScore。评分是启发式，最终以人工核验为准。

## 输出
- 控制台: 结果总表(按置信度降序) + 每设备详情块 + 弱口令发现汇总(红字高危段)
- 文件: 脚本同目录 `lan_cam_scan\` 下 CSV + JSON(时间戳命名)，CSV 含 CredFindings 列

## 半死设备与被动发现(迭代4)

- **半死① ARP-only**: 在 ARP 表内但 ICMP/指纹端口均无响应 → 网卡层活、IP 层死(或深度过滤), 标记 ①ARP。
- **半死② 被动信标**: UDP 3001 后台监听(天视通系每 3s 广播 XML_TOPSEE), 只发不收设备现形, 标记 ②信标; 端口被占自动降级不影响扫描。
- **MAC / OUI**: 目标网段内 ARP 条目自动贴 MAC 与厂商(Topsee 实证 + 海康/大华等参考库); 总表新增 MAC/半死 列, CSV 新增 Mac/MacVendor/ArpOnly/HalfDead/HalfDeadTag/BeaconStr 六列。
- **默认网段自动发现**: 不传 -Networks 时自动采用本机直连 IPv4 网段(状态为 Up 的网卡, 排除 169.254/127/0.0.0.0; 多网卡多网段时全部纳入)。
- **跨网段过滤**: WS 应答与信标源不在目标网段内不进表; ARP 仅采信目标网段内条目(跨网段条目 MAC 是网关的)。

## 主动 ARP 扫描(迭代5)与按 MAC 找设备

ICMP/TCP 之前先对全部目标 IP 发一轮 ARP 请求(网卡层直探): 跨网段、禁 ping、IP 层半死的设备都可能在网卡层应答。
应答与系统 ARP 表合并(主动优先)后用于 MAC 贴附与「半死①」判定。

| 引擎 | 说明 | 实测(177 个 IP) |
|---|---|---|
| Ncap(首选) | 装了 Npcap 时发原始帧, 速率按时间表补发, 收尾 = 最后一次应答后的静默窗口 | 约 1.7 秒 |
| SendARP(降级) | 没装 Npcap 或原始帧打不开时自动降级, 用系统 SendARP; 无人应答的目标很拖时间 | 约 31 秒 |

| 参数 | 默认 | 说明 |
|---|---|---|
| `-SkipArpSweep` | | 关闭主动 ARP |
| `-ArpEngine Auto\|Ncap\|SendArp\|Off` | Auto | Auto = 先 Ncap, 不可用再降级 SendARP(原因会打印出来) |
| `-ArpRate` / `-ArpRetries` | 1000 / 2 | 每秒请求数 / 每个地址发几轮 |
| `-ArpSettleMs` | 1000 | 收尾静默窗口: 最后一次应答后再等这么久, 没有新应答就结束 |
| `-ArpConcurrency` | 128 | SendARP 引擎的并发 |
| `-ArpInterface` | 自动 | 发包网卡(名称/描述/接口索引/GUID); 默认 = 默认路由出口那张物理网卡 |

- 发包网卡用 .NET 网卡枚举 + 一次不发包的 UDP 路由查询选出, 不依赖 Get-NetAdapter / Get-NetRoute(这两个首次调用各要约 1 秒, 纯属加载开销)
- 跨网段提示: 目标不在本机直连网段时网关不会代答 ARP, 主动 ARP 对此类目标可能漏报(SendARP 引擎下会打印提示)
- 全零 MAC 的 ARP 表条目(未解析/不可达状态)不计入

**按 MAC 找设备 IP**(`-TargetMac`): 输入完整地址或厂商前缀(`00-AE-9B-0F-06-70` / `00-AE-9B`, 分隔符随意);
命中后只对这些 IP 跑后续阶段, 并打印 `命中 N 个: ip=mac`。未命中会列出扫描期间网上自发出现的 ARP 源 MAC 供换一段再试。
退出码: **0** = 正常 / **1** = 出错 / **2** = MAC 未命中。快扫 bat 启动时会询问 MAC, 并把这个退出码原样返回给调用方。

双击入口: `LanCamScan-快扫.bat`(8 核心端口 + WS-Discovery, 跳过 DNS, 可按 MAC 找设备) / `LanCamScan-慢扫.bat`(全 20 端口 + DNS + ONVIF + RTSP + 深扫 + 弱口令, 需输入 Y 授权)。
## 注意事项
- **仅对自有/已授权网络使用**；高危操作需 `-Authorized` 显式声明
- Windows 防火墙可能拦截 UDP 多播入站 → WS-Discovery 收不到应答(其余功能不受影响)，首次运行弹防火墙提示请允许
- UDP 端口(1900/161 等)不在 TCP 扫描范围；ONVIF 的 UDP 发现职能已由 WS-Discovery 覆盖
- 弱口令验证虽命中即停，任何字典验证都有残余锁定风险，重要设备请先确认其锁定策略