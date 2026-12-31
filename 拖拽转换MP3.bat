@echo off
chcp 65001 >nul
setlocal
set "PYTHONUTF8=1"
set "PYTHONIOENCODING=utf-8"
set "SCRIPT_DIR=%~dp0"
set "PYTHONPATH=%SCRIPT_DIR%"
if "%~1"=="" goto :usage
if exist "%SCRIPT_DIR%.venv\Scripts\python.exe" (
    "%SCRIPT_DIR%.venv\Scripts\python.exe" -m safe_music_converter --mode mp3 %*
    goto :done
)
where py >nul 2>nul
if %ERRORLEVEL%==0 (
    py -3 -m safe_music_converter --mode mp3 %*
    goto :done
)
python -m safe_music_converter --mode mp3 %*
:done
set "RC=%ERRORLEVEL%"
echo.
pause
exit /b %RC%
:usage
if exist "%SCRIPT_DIR%.venv\Scripts\python.exe" (
    "%SCRIPT_DIR%.venv\Scripts\python.exe" -m safe_music_converter --help
) else (
    where py >nul 2>nul && (py -3 -m safe_music_converter --help) || (python -m safe_music_converter --help)
)
echo.
pause
exit /b 0
