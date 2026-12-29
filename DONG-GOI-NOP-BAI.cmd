@echo off
chcp 65001 >nul
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0lab\export-clean-submission.ps1"
if errorlevel 1 (
  echo.
  echo [LOI] Khong the tao goi nop bai sach. Vui long xem thong bao phia tren.
  pause
  exit /b 1
)
echo.
pause
