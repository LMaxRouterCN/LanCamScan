# LanCamScan - 内网监控摄像头发现器

单文件 PowerShell 7 脚本：多通道取证式扫描内网设备，按证据加权评分输出"摄像头置信度"。

## 运行要求
- PowerShell 7+ (pwsh)
- Windows (ICMP 走 .NET Ping / WS-Discovery 走 UDP 多播)

## 快速开始

pwsh -ExecutionPolicy Bypass -File .\LanCamScan.ps1

## 高危操作与授权门(-Authorized)
以下参数属高危操作，必须搭配 `-Authorized`(别名 `-Confirm`) 声明"目标网络为自有/已获授权"，否则红字拒绝并 exit 1：

| 高危参数 | 风险 | 内置防护 |
|---|---|---|
| `-DeepScan` | 全 65535 端口深扫，高流量冲击可压垮脆弱嵌入式设备 | 仅对高置信设备执行 |
| `-CheckWeakCreds` | 弱口令验证，连续失败可触发账号锁定(海康默认 5 次锁 30 分钟) | 每设备尝试预算封顶 / 命中即停 / 403 视为已锁定立即中止 / 150ms 尝试间隔 |


powershell
pwsh -File .\LanCamScan.ps1 -CheckWeakCreds -Authorized -Networks 192.168.2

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
| 默认三网段(192.168.1/2/3) | `.\LanCamScan.ps1` |
| 指定网段 | `.\LanCamScan.ps1 -Networks '192.168.1'` |
| CIDR 写法(仅 /24) | `.\LanCamScan.ps1 -Networks '192.168.1.0/24'` |
| 深扫全 65535 端口(需授权) | `.\LanCamScan.ps1 -DeepScan -Authorized` |
| 弱口令验证(需授权) | `.\LanCamScan.ps1 -CheckWeakCreds -Authorized` |
| 自定义端口集 | `.\LanCamScan.ps1 -Ports 80,554,8000` |
| 跳过某探测通道 | `.\LanCamScan.ps1 -SkipOnvifSoap -SkipDns` |

完整参数表见脚本 param 块(行内注释齐全)。

## 工作原理(6 阶段 + 后台 WS + 可选 Phase 7)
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
- **默认网段自动发现**: 不传 -Networks 时自动采用本机直连 IPv4 网段(排除 169.254/127)。
- **跨网段过滤**: WS 应答与信标源不在目标网段内不进表; ARP 仅采信目标网段内条目(跨网段条目 MAC 是网关的)。

## 注意事项
- **仅对自有/已授权网络使用**；高危操作需 `-Authorized` 显式声明
- Windows 防火墙可能拦截 UDP 多播入站 → WS-Discovery 收不到应答(其余功能不受影响)，首次运行弹防火墙提示请允许
- UDP 端口(1900/161 等)不在 TCP 扫描范围；ONVIF 的 UDP 发现职能已由 WS-Discovery 覆盖
- 弱口令验证虽命中即停，任何字典验证都有残余锁定风险，重要设备请先确认其锁定策略