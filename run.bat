@echo off
cd /d %~dp0
echo PROHORI AI start hocche...
echo Browser e khulo: http://127.0.0.1:8000
echo Bondho korte Ctrl+C chap dao
where python >nul 2>nul
if %errorlevel%==0 (
  python -m backend.prohori.server --port 8000
) else (
  py -m backend.prohori.server --port 8000
)
pause
