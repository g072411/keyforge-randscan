@echo off
chcp 936 >nul
cd /d "%~dp0"
title keyforge
python -c "import PySide6" 2>nul
if errorlevel 1 (
    echo 正在安装界面依赖 PySide6-Essentials ...
    python -m pip install PySide6-Essentials
)
start "" pythonw "%~dp0keyforge_gui.py"
if errorlevel 1 python "%~dp0keyforge_gui.py"
