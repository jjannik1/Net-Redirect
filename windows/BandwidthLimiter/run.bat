@echo off
REM Launch the GUI. Capture needs Administrator (WinDivert driver):
REM right-click -> Run as administrator, OR just run this and use the
REM GUI for rules and click Start Capture only from an elevated shell.
cd /d %~dp0
where python >nul 2>&1 || (echo Python 3.12+ not found on PATH. & pause & exit /b 1)
python -c "import PyQt6, psutil, pydivert" >nul 2>&1 || (
    echo Installing dependencies...
    python -m pip install -r requirements.txt || (pause & exit /b 1)
)
python main.py %*
pause
