@echo off
setlocal
cd /d "%~dp0"
chcp 65001 >nul
set PYTHONUTF8=1
if not exist ".venv\Scripts\python.exe" (
 echo Chua co .venv. Hay chay 1-server.cmd mot lan truoc.
 pause
 exit /b 1
)
".venv\Scripts\python.exe" -m server.reset_password
pause
