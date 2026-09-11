# GOAL-PLAN: LanCamScan — 内网监控摄像头发现脚本

## 任务目标
pwsh 7 脚本, 扫描内网存活主机并识别监控摄像头/录像机:
- ICMP ping + TCP 端口指纹同步扫描(禁 ping 的设备也能被发现)
- RTSP OPTIONS 指纹(Server 字段)
- ONVIF: WS-Discovery(UDP 多播 Probe) + HTTP SOAP GetDeviceInformation
- HTTP title/Server 指纹, DNS 反解, TTL 嵌入式判断
- 加权评分输出"摄像头概率", CSV/JSON 导出
- 全程进度条, 全参数化, -DeepScan 全端口深扫

## 环境
- Windows 11 / pwsh 7.7.0-preview.3
- 工作目录: F:/Download/新建文件夹
- 无外部依赖(纯 .NET BCL)

## 架构
| 层 | 技术 | 说明 |
|---|---|---|
| 高速引擎 | Add-Type 内嵌 C# (LanScan.Engine) | PingSweepAsync / TcpScanAsync, SemaphoreSlim 节流, ScanProgress 原子计数 |
| 应用层探测 | PowerShell 7 ForEach-Object -Parallel | HTTP / RTSP / ONVIF SOAP / DNS (任务量小, runspace 开销可控) |
| WS-Discovery | Start-ThreadJob 后台 | 与 HTTP/RTSP/DNS/ONVIF 阶段并行重叠, Task.WaitAny 多客户端收包 |
| 进度 | Write-Progress 事件驱动 | Task.Wait(frameMs) UI 节流, 完成即醒, 无业务轮询 |

## 执行阶段
0 展开目标 → 1 ICMP(C#) → 2 TCP 全量(C#) → 启动 WS ThreadJob →
3 HTTP GET / → 4 RTSP OPTIONS → 5 DNS 反解 → 6 ONVIF SOAP → 收 WS job →
评分汇总输出 → (可选 DeepScan 65535 全端口)

## 默认参数
- 网段 192.168.1 / 2 / 3 ×.1-254
- TCP 端口: 21,22,23,80,443,554,555,5000,5001,5555,37215,37777,37778,34567,34578,8000,8080,8081,8443,8899
- 评分: WS-Discovery +40(视频Types +10), ONVIF 35/28/12, RTSP +10, 厂商私有端口 5~20, HTTP 关键词, TTL<=64 +3
- 判定阈值: >=75 ★★★ 极高 / >=50 ★★ 高 / >=30 ★ 中 / >=15 低

## 产物
- LanCamScan.ps1
- lan_cam_scan/lancamscan_时间戳.csv / .json
- 引擎附加类: Counter(并行进度原子计数) / Http(HttpClient 工厂, 证书校验回调纯 C# lambda, 消除 scriptblock runspace 亲和死锁); Add-Type 前预加载依赖程序集; parallel block 块首 using 局部化(规避 $using:X.Method() 解析禁区)