@echo off
chcp 65001 >nul
cd /d "%~dp0"
python "%~dp0cli.py" audit
echo.
pause
