@echo off
setlocal
set "PYTHONUTF8=1"
set "PYTHONIOENCODING=utf-8"
set "SCRIPT_DIR=%~dp0"
if exist "%SCRIPT_DIR%.venv\Scripts\pythonw.exe" (
    start "" "%SCRIPT_DIR%.venv\Scripts\pythonw.exe" "%SCRIPT_DIR%run_gui.py" %*
    exit /b 0
)
where pyw >nul 2>nul
if %ERRORLEVEL%==0 (
    start "" pyw -3 "%SCRIPT_DIR%run_gui.py" %*
    exit /b 0
)
where pythonw >nul 2>nul
if %ERRORLEVEL%==0 (
    start "" pythonw "%SCRIPT_DIR%run_gui.py" %*
    exit /b 0
)
start "" python "%SCRIPT_DIR%run_gui.py" %*
