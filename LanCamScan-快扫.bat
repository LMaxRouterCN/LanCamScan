@echo off
title LanCamScan 快扫模式
setlocal
rem ============================================
rem  LanCamScan 快扫入口: 8 核心指纹端口 + WS-Discovery 后台并行
rem  跳过 DNS 反解 / 不做弱口令 / 不做深扫  →  约 5 秒/网段
rem ============================================
set "SCRIPT=%~dp0LanCamScan.ps1"

where pwsh >nul 2>nul
if errorlevel 1 (
    echo [X] 未找到 pwsh/PowerShell 7, 请先安装: https://aka.ms/powershell
    pause
    exit /b 1
)

if not exist "%SCRIPT%" (
    echo [X] 未找到脚本: %SCRIPT%
    echo     请将本 .bat 与 LanCamScan.ps1 放在同一目录后再运行
    pause
    exit /b 1
)

echo ============================================
echo   LanCamScan 快扫模式
echo   8 核心端口: 80/443/554/8080/8000/37777/34567/5000
echo   含 WS-Discovery 后台并行, 不含弱口令验证
echo ============================================
echo.
set "NETS="
set /p NETS=输入目标网段: 单个如 192.168.2, 多个如 192.168.1,192.168.2, 范围如 192.168.0-10, 直接回车=自动发现本机网段:

if not "%NETS%"=="" (
    echo %NETS%|findstr /r "^[0-9][0-9.,/-]*[0-9]$" >nul
    if errorlevel 1 (
        echo [X] 网段格式不对: "%NETS%"   示例: 192.168.2 / 192.168.1,192.168.2 / 192.168.0-10 / 192.168.0.0/22
        pause
        exit /b 1
    )
)

rem ---- 按 MAC 找设备: 输入全地址或厂商前缀, 去掉 - 和 : 归一成纯十六进制后交给 -TargetMac ----
rem      长度用副本 T 数, 不能动 M 本身(数完会把 M 吃空, 导致格式校验被跳过)
set "MAC="
set /p MAC=输入要找的 MAC 片段（如 00-AE-9B-0F-06-70 全地址, 或 00-AE-9B 厂商前缀）, 回车=不按 MAC 找: 

set "MACARG="
if "%MAC%"=="" goto :macok
set "M=%MAC:-=%"
set "M=%M::=%"
set "T=%M%"
set "MLEN=0"
:maclen
if "%T%"=="" goto :maccnt
set /a MLEN+=1
set "T=%T:~1%"
goto :maclen
:maccnt
set /a ODD=MLEN %% 2
if %MLEN% LSS 6 goto :badmac
if %MLEN% GTR 12 goto :badmac
if %ODD% NEQ 0 goto :badmac
for /f "delims=0123456789abcdefABCDEF" %%c in ("%M%") do goto :badmac
set "MACARG=-TargetMac %M%"
goto :macok
:badmac
echo [X] MAC 格式不对: "%MAC%"   示例: 00-AE-9B-0F-06-70 全地址, 或 00-AE-9B 厂商前缀
pause
exit /b 1
:macok

rem 保持 -Command 形式(-File 下 "80,443,..." 是整串字符串, 脚本的 -Ports 数组参数收不下); 结尾 exit $LASTEXITCODE 把脚本的退出码
rem (含 MAC 未命中的 2) 传成本进程退出码, 否则 -Command 只会给 0/1
echo.
if "%NETS%"=="" (
    pwsh -NoProfile -ExecutionPolicy Bypass -Command "& '%SCRIPT%' -Ports 80,443,554,8080,8000,37777,34567,5000 -SkipDns %MACARG%; exit $LASTEXITCODE"
) else (
    pwsh -NoProfile -ExecutionPolicy Bypass -Command "& '%SCRIPT%' -Networks '%NETS%' -Ports 80,443,554,8080,8000,37777,34567,5000 -SkipDns %MACARG%; exit $LASTEXITCODE"
)

echo.
if errorlevel 2 (
    echo [MAC] 没有找到这个 MAC 对应的 IP. 可换一段不同的 MAC 片段, 或扩大网段范围再试
    pause
    exit /b 2
)
if errorlevel 1 (
    echo [X] 扫描异常退出, 请检查上方错误信息
    pause
    exit /b 1
)
echo [OK] 扫描完成, 结果 CSV/JSON 已保存到脚本同目录 lan_cam_scan 下
pause
