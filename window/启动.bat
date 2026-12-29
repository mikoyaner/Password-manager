@echo off
REM 密码管理器 电脑端启动脚本（按需改成本机 python 解释器）
cd /d "%~dp0"
if exist ".venv\Scripts\python.exe" (
    ".venv\Scripts\python.exe" app.py
) else (
    python app.py
)
