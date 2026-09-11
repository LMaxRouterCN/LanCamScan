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
set /p NETS=输入目标网段（如 192.168.2）, 直接回车=默认三网段 192.168.1/2/3: 

if not "%NETS%"=="" (
    echo %NETS%|findstr /r "^[0-9][0-9.]*[0-9]$" >nul
    if errorlevel 1 (
        echo [X] 网段格式不对: %NETS%   示例: 192.168.2
        pause
        exit /b 1
    )
)

echo.
if "%NETS%"=="" (
    pwsh -NoProfile -ExecutionPolicy Bypass -Command "& '%SCRIPT%' -Ports 80,443,554,8080,8000,37777,34567,5000 -SkipDns"
) else (
    pwsh -NoProfile -ExecutionPolicy Bypass -Command "& '%SCRIPT%' -Networks '%NETS%' -Ports 80,443,554,8080,8000,37777,34567,5000 -SkipDns"
)

echo.
if errorlevel 1 (
    echo [X] 扫描异常退出, 请检查上方错误信息
    pause
    exit /b 1
)
echo [OK] 扫描完成, 结果 CSV/JSON 已保存到脚本同目录 lan_cam_scan 下
pause
