@echo off
setlocal
cd /d "%~dp0"
chcp 65001 >nul
echo.
echo ============================================
echo       OPENGUARD KIDS - DAT LAI AGENT
echo ============================================
echo.
echo [1] Xoa Agent DEMO cu tren tai khoan Windows nay
echo     (giup ghep lai ma moi bang 3-agent.cmd)
echo [2] Go Agent WINDOWS SERVICE OGKLab3
echo     (yeu cau quyen admin va xac thuc phu huynh)
echo [0] Thoat, khong thay doi gi
echo.
set "CHOICE="
set /p "CHOICE=Nhap lua chon (0/1/2): "
if "%CHOICE%"=="1" goto demo
if "%CHOICE%"=="2" goto service
if "%CHOICE%"=="0" goto end
echo Lua chon khong hop le.
goto end
:demo
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0lab\reset-agent.ps1" -Mode Demo
if errorlevel 1 echo [LOI] Dat lai Agent demo chua hoan tat. Doc thong bao phia tren.
goto end
:service
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0lab\reset-agent.ps1" -Mode Service
if errorlevel 1 echo [LOI] Go Agent service chua hoan tat. Doc thong bao phia tren.
:end
echo.
pause
