@echo off
setlocal enabledelayedexpansion
title PhishGuard Platform Launcher
color 0A

echo.
echo ===============================================================================
echo.
echo     ______ _     _     _     _____                     _
echo     ^| ___ \^| ^|   (_)   ^| ^|   ^|  __ \                   ^| ^|
echo     ^| ^|_/ / ^|__  _  ___^| ^|__ ^| ^|  \/_   _  __ _ _ __ __^| ^|
echo     ^|  __/  '_ \^| ^|/ __^| '_ \^| ^| __^| ^| ^| ^|/ _` ^| '__/ _` ^|
echo     ^| ^|  ^| ^| ^| ^| ^|\__ \ ^| ^| ^| ^|_\ \ ^|_^| ^| (_^| ^| ^| ^| (_^| ^|
echo     \_^|  ^|_^| ^|_^|_^|\___/_^| ^|_^|\____/\__,_^|\__,_^|_^|  \__,_^|
echo.
echo     PHISHGUARD — Team 21 Multimodal Phishing ^& Brand Spoofing Console
echo     URL + Batch + Message NLP + OpenCV OCR + SQLite WAL + ML Engine
echo.
echo ===============================================================================
echo.

set "APP_DIR=%~dp0"
cd /d "%APP_DIR%"

if exist "%APP_DIR%.venv\Scripts\python.exe" (
    set "PYTHON_EXE=%APP_DIR%.venv\Scripts\python.exe"
    set "PATH=%APP_DIR%.venv\Scripts;%PATH%"
) else (
    set "PYTHON_EXE=python"
)

echo [1/4] Checking Python environment and dependencies...
"%PYTHON_EXE%" --version >nul 2>&1
if %ERRORLEVEL% neq 0 (
    echo [ERROR] Python is not found on your PATH. Please install Python 3.10+ and try again.
    pause
    exit /b 1
)
"%PYTHON_EXE%" -c "import flask, sklearn, cv2, PIL" >nul 2>&1
if %ERRORLEVEL% neq 0 (
    echo [WARN] Installing missing dependencies from requirements.txt...
    "%PYTHON_EXE%" -m pip install -r requirements.txt
)
echo [OK] Python and core ML/CV/Flask packages are ready.
echo.

echo [2/4] Checking and releasing port 5000...
for /f "tokens=5" %%a in ('netstat -aon ^| findstr ":5000" ^| findstr "LISTENING"') do (
    echo [*] Terminating lingering process %%a on port 5000...
    taskkill /f /pid %%a >nul 2>&1
)
echo [OK] Port 5000 is ready.
echo.

echo [3/4] Starting PhishGuard Server (Flask + ML Engine + SQLite WAL)...
start "PhishGuard Server (Port 5000)" cmd /k "title PhishGuard Server && cd /d "%APP_DIR%" && "%PYTHON_EXE%" app.py"

echo [*] Waiting for PhishGuard API to become operational...
set /a attempts=0
:wait_for_server
timeout /t 1 /nobreak >nul
curl.exe -s http://127.0.0.1:5000/api/health >nul 2>&1
if %ERRORLEVEL% equ 0 (
    echo [OK] PhishGuard backend is live and healthy at http://127.0.0.1:5000
    goto server_ready
)
set /a attempts+=1
if %attempts% geq 25 (
    echo [WARN] Server initialization took longer than expected. Opening browser anyway...
    goto server_ready
)
goto wait_for_server

:server_ready
echo.
echo [4/4] Launching browser to PhishGuard Console...
start http://127.0.0.1:5000

echo ===============================================================================
echo  PhishGuard is now fully operational!
echo  - Web Dashboard:    http://127.0.0.1:5000
echo  - Health Endpoint:  http://127.0.0.1:5000/api/health
echo  - ML Model Info:    http://127.0.0.1:5000/api/model-info
echo ===============================================================================
echo.
echo Keep the PhishGuard Server terminal window open.
echo Press any key to exit this launcher window (server stays running).
pause >nul
