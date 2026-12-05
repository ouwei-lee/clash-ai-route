@echo off
cd /d "%~dp0"
where py >nul 2>nul
if errorlevel 1 (
  python ai_route.py %*
) else (
  py -3 ai_route.py %*
)
pause
