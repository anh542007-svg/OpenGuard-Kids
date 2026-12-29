@echo off
setlocal
cd /d "%~dp0"
chcp 65001 >nul
set PYTHONUTF8=1
if exist ".venv\Scripts\python.exe" goto deps
py -3.12 -m venv .venv
if errorlevel 1 goto failed
:deps
".venv\Scripts\python.exe" -m pip install -r server\requirements.txt
if errorlevel 1 goto failed
".venv\Scripts\python.exe" -m server.lab
if not errorlevel 1 exit /b 0
:failed
echo Kiem tra Python 3.12 x64 va ket noi Internet. Xem loi phia tren.
pause
exit /b 1
