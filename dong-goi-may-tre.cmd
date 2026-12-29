@echo off
setlocal
cd /d "%~dp0"
chcp 65001 >nul
set PYTHONUTF8=1

if /i "%~1"=="--skip-build" (
 if exist "dist\OGKService\OGKService.exe" if exist "dist\OGKService\OGKAgent.exe" goto pack
)
call "%~dp0build-service.cmd" --no-pause
if errorlevel 1 (
 echo Dong goi that bai o buoc build PyInstaller.
 if /i not "%~1"=="--skip-build" pause
 exit /b 1
)

:pack
set "PKG=%~dp0export\OGK-MayTre"
if exist "%PKG%" rmdir /s /q "%PKG%"
mkdir "%PKG%\bin" "%PKG%\lab" "%PKG%\ket-noi-lab"
if errorlevel 1 exit /b 1

xcopy "%~dp0dist\OGKService\*" "%PKG%\bin\" /E /I /Y /Q >nul
if errorlevel 1 exit /b 1

copy /Y "%~dp0lab\web-session.ps1" "%PKG%\lab\web-session.ps1" >nul
copy /Y "%~dp0install-service.ps1" "%PKG%\install-service.ps1" >nul
copy /Y "%~dp0update-service.ps1" "%PKG%\update-service.ps1" >nul
copy /Y "%~dp0uninstall-service.ps1" "%PKG%\uninstall-service.ps1" >nul
copy /Y "%~dp013-loc-web.cmd" "%PKG%\13-loc-web.cmd" >nul
copy /Y "%~dp014-khoi-phuc-dns.cmd" "%PKG%\14-khoi-phuc-dns.cmd" >nul
copy /Y "%~dp0lab\portable\1-CAI-HOAC-CAP-NHAT.cmd" "%PKG%\1-CAI-HOAC-CAP-NHAT.cmd" >nul
copy /Y "%~dp0lab\portable\2-MO-KHAY-OGK.cmd" "%PKG%\2-MO-KHAY-OGK.cmd" >nul
copy /Y "%~dp0lab\portable\3-GO-OGK.cmd" "%PKG%\3-GO-OGK.cmd" >nul
if errorlevel 1 exit /b 1

if exist "%~dp0export\ket-noi-lab\may-chu.pem" if exist "%~dp0export\ket-noi-lab\may-chu.json" (
 copy /Y "%~dp0export\ket-noi-lab\may-chu.pem" "%PKG%\ket-noi-lab\may-chu.pem" >nul
 copy /Y "%~dp0export\ket-noi-lab\may-chu.json" "%PKG%\ket-noi-lab\may-chu.json" >nul
 echo Da kem chung chi LAN tu export\ket-noi-lab\.
) else (
 echo [LUU Y] Chua thay export\ket-noi-lab\may-chu.json. Hay chay 2-server-lan.cmd roi dong goi lai hoac chep ket-noi-lab\ vao thu muc nay.
)

echo.
echo Dong goi thanh cong: %PKG%
echo Chi can copy nguyen thu muc export\OGK-MayTre sang may tre (khong can cai Python/.venv).
if /i not "%~1"=="--skip-build" pause
