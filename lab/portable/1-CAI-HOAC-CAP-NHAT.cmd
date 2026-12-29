@echo off
setlocal
cd /d "%~dp0"
chcp 65001 >nul
powershell.exe -NoProfile -Command "if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {exit 1}"
if errorlevel 1 (
 echo Hay bam chuot phai vao file nay va chon Run as administrator.
 pause
 exit /b 1
)
if exist "%~dp0bin\OGKService (2).exe" goto dup_err
if exist "%~dp0bin\OGKAgent (2).exe" goto dup_err
if exist "%~dp0install-service (2).ps1" goto dup_err
sc.exe query OGKLab3 >nul 2>&1
if errorlevel 1 (
 echo Chua cai OGKLab3 -> Tien hanh cai dat lan dau...
 powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0install-service.ps1"
) else (
 echo Da thay OGKLab3 -> Tien hanh cap nhat phien ban moi...
 powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0update-service.ps1"
)
if errorlevel 1 (
 echo.
 echo [LOI] Qua trinh cai dat / cap nhat chua hoan tat. Xem thong bao phia tren.
 pause
 exit /b 1
)
pause
exit /b 0

:dup_err
echo [LOI] Phat hien tep bi copy de trung ten "*(2)*" trong thu muc OGK-MayTre.
echo Hay XOA thu muc OGK-MayTre hien tai va copy/giai nen lai ban sach tu Server.
pause
exit /b 1
