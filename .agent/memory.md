<!-- ID:001 -->
用户是max(LMaxRouterCN), Win11专业工作站, pwsh7.7, 喜欢MPL-2.0, Minecraft科技模组玩家, 追求根源解决厌恶补丁
tag: 用户, 环境
<!-- END:001 -->
<!-- ID:002 -->
PokerAgent环境: 工作目录随会话而定(用 start 查看), 终端pwsh7.7(powershell模式多行块可用), Python3.14.2, exec有CMD引号bug但powershell模式不受影响. 格式铁律(血泪教训): 一对cmd标签只能含一个多行指令; replace的旧/新两个代码块必须同处一个cmd标签内且各自用
tag: 
<!-- END:002 -->
<!-- ID:003 -->
项目LanCamScan: 内网监控摄像头发现脚本(pwsh7). 位置 D:\Documents\my\LanCamScan(GitHub: LMaxRouterCN/LanCamScan). 架构: Add-Type C#引擎(ICMP/TCP/主动ARP 并发) + ForEach -Parallel(HTTP/RTSP/ONVIF/DNS) + ThreadJob 后台 WS-Discovery 与 UDP3001 被动信标. 默认网段 = 自动发现本机直连网段(迭代4起, 不再是 192.168.1-3), 20 个指纹端口, 评分制判定. 迭代5(2026-12-20): 主动 ARP 扫描(Ncap 原始帧优先, 没装则降级系统 SendARP) + -TargetMac 按 MAC 找设备 IP(退出码 2 = 未命中) + 快扫 bat 的 MAC 输入入口; 发包网卡用 .NET NetworkInterface 选, 不用 CIM cmdlet(首次调用各约 1 秒). 迭代6(2026-12-20): -Networks 支持多网段(逗号/分号/空白分隔)、八位组范围(小-大)、CIDR(/8~/23 按整块展开), 以 /24 为最小单位; 新增 -MaxTargets(默认 65536)总目标上限, 超出在建 IP 列表前报错; 去重用 Get-UniqueInOrder(哈希集合), 不用 Select-Object -Unique(平方级, 65536 个前缀卡约 105 秒). 产物: LanCamScan.ps1 + 快扫/慢扫 bat + README.md + GOAL-PLAN.md
tag: 项目, 网络扫描
<!-- END:003 -->
