# GOAL-PLAN: LanCamScan — 内网监控摄像头发现脚本

> 最后更新: 2026-12-20(迭代6: 多网段 / 范围 / CIDR 目标 + 去重根因修复)

## 任务目标
pwsh 7 单文件脚本, 扫描内网并识别监控摄像头/录像机:
- 多通道取证: 主动 ARP、ICMP、TCP 端口指纹、HTTP、RTSP、DNS、ONVIF(SOAP + WS-Discovery)
- 按证据加权评分输出摄像头置信度, 导出 CSV/JSON
- 全参数化, 带进度条, 流程内无硬编码延时等待

## 迭代记录
| 迭代 | 内容 |
|---|---|
| 1~3 | 基础扫描 + C# 并发引擎 + 弱口令验证 + 授权门(-Authorized) |
| 4 | 默认网段自动发现; 被动 ARP 表差集(半死①); UDP 3001 被动信标(半死②); MAC/OUI 贴附 |
| 5 | 主动 ARP 扫描(Ncap 原始帧优先, 没装则自动降级系统 SendARP); -TargetMac 按 MAC 找设备 IP(退出码 2 = 未命中); 发包网卡改用 .NET 选择; 快扫 bat 增加 MAC 输入 |
| 6 | -Networks 支持多网段/范围/CIDR(Resolve-OctetSet + Expand-NetworkSpec 取代只认单网段的 Get-NormalizedPrefix); 新增 -MaxTargets 上限(默认 65536), 超出时在建 IP 列表前报错; 展开超过 6 个网段显示摘要; Get-LocalScanIps 改 .NET 网卡枚举(实测 29 毫秒, 旧的 CIM cmdlet 约 675 毫秒); 两个 bat 的网段校验放宽; 修掉 Select-Object -Unique 的平方级去重(65536 个前缀卡约 105 秒 → 0.1 秒) |

## 环境与依赖
- Windows + PowerShell 7.x, 纯 .NET 基础类库, 无外部模块
- Npcap 可选: 有则主动 ARP 走原始帧; 没有则自动降级 SendARP(实测 177 个 IP: Ncap 约 1.7 秒, SendARP 约 31 秒)
- 项目目录 D:\Documents\my\LanCamScan, 仓库 https://github.com/LMaxRouterCN/LanCamScan, 许可证 MPL-2.0

## 架构
| 部件 | 技术 | 职责 |
|---|---|---|
| 高速引擎 | Add-Type 内嵌 C#(LanScan.Engine / LanScan.Arp) | ICMP/TCP 并发探测; 主动 ARP(Ncap 原始帧: 按速率时间表补发 + 静默窗口收尾 / SendARP 并发) |
| 应用层探测 | ForEach-Object -Parallel | HTTP / RTSP / DNS / ONVIF SOAP |
| WS-Discovery | Start-ThreadJob 后台 | UDP 多播 Probe, 与应用层探测并行重叠 |
| 被动信标 | ThreadJob 监听 UDP 3001 | 只广播不回包的设备(半死②) |
| 进度显示 | Write-Progress, Task.Wait(帧时长) 节流 | 事件驱动, 无业务轮询 |
| 发包网卡选择 | .NET NetworkInterface + 一次不发包的 UDP 路由查询 | 不用 Get-NetAdapter/Get-NetRoute(首次调用各约 1 秒) |

## 执行阶段
0 展开目标(不传 -Networks = 自动发现本机直连网段; -Networks 支持多网段/范围/CIDR, 展开后先过 -MaxTargets 上限再建 IP 列表) → 主动 ARP → -TargetMac 收窄目标(未命中 exit 2) →
1 ICMP → 2 TCP(全量 IP, 禁 ping 的设备也能被发现) → 启动 WS 后台 → 3 HTTP → 4 RTSP → 5 DNS → 6 ONVIF SOAP →
收 WS 结果 → ARP 三读合并(早/晚被动快照 + 主动应答, 主动优先) + 信标收割 → 评分汇总输出 → 可选 Phase 7 深扫/弱口令

## 默认参数
- 目标: 自动发现本机直连网段, 每网段 IP 1-254; 展开后的总 IP 数受 -MaxTargets 限制(默认 65536)
- TCP 端口(20 个): 21, 22, 23, 80, 443, 554, 555, 5000, 5001, 5555, 37215, 37777, 37778, 34567, 34578, 8000, 8080, 8081, 8443, 8899
- 主动 ARP: -ArpEngine Auto, -ArpRate 1000 帧/秒, -ArpRetries 2 轮, -ArpSettleMs 1000 毫秒, -ArpConcurrency 128(SendARP 引擎)
- 评分依据(Update-DeviceScore): WS-Discovery +40(Types 含视频标识 +10, 带 hardware +5); ONVIF 35/28/12 按证据等级; RTSP +10; 端口特征分与厂商关键词分(脚本内查表); TTL<=64 +3; ARP 证据 +2 / 仅 ARP 可见 +8; 档位阈值见脚本
- 退出码: 0 正常 / 1 出错 / 2 MAC 未命中

## 产物
- LanCamScan.ps1(主脚本) / README.md / GOAL-PLAN.md / LICENSE
- LanCamScan-快扫.bat(8 核心端口, 可按 MAC 找设备) / LanCamScan-慢扫.bat(全通道 + 深扫 + 弱口令, 需输入 Y 授权)
- lan_cam_scan/lancamscan_时间戳.csv 与 .json(已加入 .gitignore)
