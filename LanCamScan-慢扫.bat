@echo off
title LanCamScan 慢扫模式——全量取证
setlocal
rem ============================================
rem  LanCamScan 慢扫入口: 全 20 指纹端口 + DNS + ONVIF + RTSP + WS-Discovery
rem  + 高置信设备 65535 全端口深扫 + 四通道弱口令验证（防锁定预算）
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
echo   LanCamScan 慢扫模式——全量取证
echo   20 指纹端口 + DNS + ONVIF + RTSP + WS-Discovery
echo   + 高置信设备全 65535 端口深扫
echo   + 四通道弱口令字典验证（RTSP/Web/ONVIF/WS-UsernameToken）
echo ============================================
echo.
set "NETS="
set /p NETS=输入目标网段: 单个如 192.168.2, 多个如 192.168.1,192.168.2, 范围如 192.168.0-10, 直接回车=自动发现本机网段:

if not "%NETS%"=="" (
    echo %NETS%|findstr /r "^[0-9][0-9.,/-]*[0-9]$" >nul
    if errorlevel 1 (
        echo [X] 网段格式不对: %NETS%   示例: 192.168.2 / 192.168.1,192.168.2 / 192.168.0-10 / 192.168.0.0/22
        pause
        exit /b 1
    )
)

echo.
echo [!] 即将执行高危操作: 弱口令验证（有账号锁定残余风险）+ 全端口深扫（高流量）
echo     内置防护: 每认证域 8 次预算 / 命中即停 / 403 视为锁定立即中止 / 150ms 间隔
set "CONFIRM="
set /p CONFIRM=确认目标网络为自有或已授权网络？输入 Y 继续, 回车或其他输入取消: 
if /i not "%CONFIRM%"=="Y" (
    echo.
    echo 已取消, 未执行任何扫描。
    pause
    exit /b 0
)

echo.
if "%NETS%"=="" (
    pwsh -NoProfile -ExecutionPolicy Bypass -File "%SCRIPT%" -DeepScan -CheckWeakCreds -Authorized
) else (
    pwsh -NoProfile -ExecutionPolicy Bypass -File "%SCRIPT%" -Networks "%NETS%" -DeepScan -CheckWeakCreds -Authorized
)

echo.
if errorlevel 1 (
    echo [X] 扫描异常退出, 请检查上方错误信息
    pause
    exit /b 1
)
echo [OK] 扫描完成, 结果 CSV/JSON 已保存到脚本同目录 lan_cam_scan 下
pause
