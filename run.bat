@echo off
cd /d %~dp0
echo SOCUBI start hocche...
echo Browser e khulo: http://127.0.0.1:8000
echo Bondho korte Ctrl+C chap dao
where python >nul 2>nul
if %errorlevel%==0 (
  python -m backend.socubi.server --port 8000
) else (
  py -m backend.socubi.server --port 8000
)
pause
