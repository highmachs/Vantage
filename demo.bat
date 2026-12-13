@echo off
setlocal enabledelayedexpansion
chcp 65001 >nul
cd /d "%~dp0"

title VANTAGE - Ethereum Ordering, MEV and Block Building Engine

:: Pre-flight: silently verify Python dependencies
python -c "import rich" >nul 2>&1
if errorlevel 1 (
    python -m pip install -q rich >nul 2>&1
)

:: Pre-flight: verify ClickHouse or bring up docker compose clickhouse service
python -c "import urllib.request, sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8123/?query=SELECT+1', timeout=2).read().strip() == b'1' else 1)" >nul 2>&1
if errorlevel 1 (
    docker compose up -d clickhouse >nul 2>&1
    for /l %%i in (1,1,15) do (
        python -c "import urllib.request, sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8123/?query=SELECT+1', timeout=2).read().strip() == b'1' else 1)" >nul 2>&1
        if not errorlevel 1 goto :ch_ready
        python -c "import time; time.sleep(1)" >nul 2>&1
    )
)

:ch_ready
python scripts\live_demo.py
set DEMO_RC=%errorlevel%
if not "%VANTAGE_NO_PAUSE%"=="1" (
    echo.
    pause
)
exit /b %DEMO_RC%
