@echo off
setlocal
cd /d "%~dp0"
chcp 65001 >nul
set PYTHONUTF8=1
if exist ".venv\Scripts\python.exe" goto deps
py -3.12 -m venv .venv
if errorlevel 1 (
 echo Can Python 3.12 x64 va Python Launcher tren may nay.
 pause
 exit /b 1
)
:deps
if not exist ".venv\Lib\site-packages\passlib" (
 ".venv\Scripts\python.exe" -m pip install -r server\requirements.txt
 if errorlevel 1 (
  pause
  exit /b 1
 )
)
if not exist ".lab\server.sqlite3" (
 echo Chua thay co so du lieu .lab\server.sqlite3. Hay chay 1-server.cmd truoc roi moi mo LAN.
 pause
 exit /b 1
)
set "DEFAULT_IP="
for /f "usebackq delims=" %%I in (`powershell.exe -NoProfile -Command "$ips=@(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -ne '127.0.0.1' -and $_.IPAddress -notlike '169.254.*' } | Select-Object -ExpandProperty IPAddress); if ($ips -contains '192.168.56.1') { '192.168.56.1' } elseif ($ips.Count -gt 0) { $ips[0] }"`) do set "DEFAULT_IP=%%I"
echo Cac dia chi IPv4 hien co tren may nay:
powershell.exe -NoProfile -Command "Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -ne '127.0.0.1' -and $_.IPAddress -notlike '169.254.*' } | Select-Object InterfaceAlias,IPAddress | Format-Table -AutoSize"
set "OGK_IP="
if defined DEFAULT_IP (
 set /p "OGK_IP=Nhap IP LAN/Host-Only [Enter = %DEFAULT_IP%]: "
) else (
 set /p "OGK_IP=Nhap IP LAN/Host-Only (vi du 192.168.56.1): "
)
if not defined OGK_IP set "OGK_IP=%DEFAULT_IP%"
if not defined OGK_IP (
 echo Thieu dia chi IP.
 pause
 exit /b 1
)
".venv\Scripts\python.exe" -m server.lan "%OGK_IP%"
pause
