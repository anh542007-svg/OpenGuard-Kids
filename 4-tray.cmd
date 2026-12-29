@echo off
cd /d "%~dp0"
chcp 65001 >nul
set PYTHONUTF8=1
if exist ".venv\Scripts\python.exe" (
 ".venv\Scripts\python.exe" -m agent.lab3 tray
 goto end
)
if exist "bin\OGKAgent.exe" (
 "bin\OGKAgent.exe" tray
 goto end
)
if exist "dist\OGKService\OGKAgent.exe" (
 "dist\OGKService\OGKAgent.exe" tray
 goto end
)
echo Chua thay .venv hoac bin\OGKAgent.exe. Hay chay 3-agent.cmd hoac dong-goi-may-tre.cmd.
:end
pause
