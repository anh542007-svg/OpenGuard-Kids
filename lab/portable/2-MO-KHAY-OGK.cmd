@echo off
setlocal
cd /d "%~dp0"
chcp 65001 >nul
if not exist "%~dp0bin\OGKAgent.exe" goto err_missing_exe
if exist "%~dp0bin\OGKAgent (2).exe" goto err_dup
sc.exe query OGKLab3 | find "RUNNING" >nul 2>&1
if errorlevel 1 goto err_svc
2>nul (< "%ProgramData%\OGK-Lab3\tray.token" ver >nul) || goto err_token
start /min "" "%~dp0bin\OGKAgent.exe" tray
exit /b 0

:err_missing_exe
echo [LOI] Khong tim thay "%~dp0bin\OGKAgent.exe". Hay copy du thu muc OGK-MayTre.
pause
exit /b 1

:err_dup
echo [LOI] Phat hien tep trung ten "OGKAgent (2).exe". Hay xoa thu muc OGK-MayTre cu va copy lai ban sach.
pause
exit /b 1

:err_svc
echo [LOI] Dich vu OGKLab3 chua chay hoac chua duoc cai dat.
echo Hay chay 1-CAI-HOAC-CAP-NHAT.cmd bang quyen Run as administrator truoc.
pause
exit /b 1

:err_token
echo [LOI] Khong doc duoc tray.token trong "%ProgramData%\OGK-Lab3" (thiet bi chua ghep cap hoac thieu quyen doc).
echo Hay chay 1-CAI-HOAC-CAP-NHAT.cmd bang quyen Run as administrator de ghep cap va cap lai quyen.
pause
exit /b 1