@echo off
setlocal enabledelayedexpansion
chcp 65001 >nul
cd /d "%~dp0"

echo ============================================================================
echo   VANTAGE - Automated Environment Setup (Windows)
echo ============================================================================
echo.

:: 1. Verify or install Rust toolchain
where cargo >nul 2>&1
if errorlevel 1 (
    echo [1/6] Rust toolchain not found. Attempting install via winget...
    winget install -e --id Rustlang.Rustup --accept-package-agreements --accept-source-agreements
    if errorlevel 1 (
        echo ERROR: Please install Rust from https://rustup.rs and re-run setup.bat.
        exit /b 1
    )
    set "PATH=%USERPROFILE%\.cargo\bin;%PATH%"
) else (
    echo [1/6] Rust toolchain detected.
)

:: 2. Verify CMake, Ninja, and C++23 compiler
where cmake >nul 2>&1
if errorlevel 1 (
    echo [2/6] CMake not found in PATH. Installing Kitware.CMake via winget...
    winget install -e --id Kitware.CMake --accept-package-agreements --accept-source-agreements
) else (
    echo [2/6] CMake detected.
)

where ninja >nul 2>&1
if errorlevel 1 (
    echo [2/6] Ninja not found in PATH. Installing Ninja-build.Ninja via winget...
    winget install -e --id Ninja-build.Ninja --accept-package-agreements --accept-source-agreements
) else (
    echo [2/6] Ninja detected.
)

:: 3. Verify Python 3 and install CLI demo packages
where python >nul 2>&1
if errorlevel 1 (
    echo [3/6] Python not found. Installing Python 3.12 via winget...
    winget install -e --id Python.Python.3.12 --accept-package-agreements --accept-source-agreements
)
echo [3/6] Installing Python dependencies (rich)...
python -m pip install --upgrade pip >nul 2>&1
python -m pip install rich

:: 4. Verify Foundry (anvil / cast)
where anvil >nul 2>&1
if errorlevel 1 (
    echo [4/6] Foundry (anvil/cast) not found on PATH.
    echo       Install Foundry from https://getfoundry.sh or set VANTAGE_ANVIL_BIN and VANTAGE_CAST_BIN in .env.
) else (
    echo [4/6] Foundry (anvil/cast) detected.
)

:: 5. Initialize local .env and vantage.toml templates
if not exist ".env" (
    copy /Y ".env.example" ".env" >nul
    echo [5/6] Created .env from .env.example (edit paths/RPC URLs before running scripts).
) else (
    echo [5/6] Existing .env preserved.
)

if not exist "vantage.toml" (
    copy /Y "vantage.toml.example" "vantage.toml" >nul
    echo [5/6] Created vantage.toml from vantage.toml.example.
) else (
    echo [5/6] Existing vantage.toml preserved.
)

:: 6. Start ClickHouse via Docker Compose (if available) and build workspace
where docker >nul 2>&1
if not errorlevel 1 (
    echo [6/6] Starting ClickHouse container via docker compose...
    docker compose up -d clickhouse
) else (
    echo [6/6] Docker CLI not found; install Docker Desktop to run ClickHouse via docker compose.
)

echo.
echo Fetching pinned C++ submodules (if cloned without --recursive)...
git submodule update --init --recursive

echo Building Vantage release workspace...
cargo build --release --workspace
if errorlevel 1 (
    echo ERROR: Cargo build failed. Verify Visual Studio C++ Build Tools (MSVC) or LLVM/Clang is installed.
    exit /b 1
)

echo Initializing ClickHouse schema...
cargo run --release --bin vantage -- init
cargo run --release --bin vantage -- doctor

echo.
echo Setup complete! Run demo.bat for the live interactive demonstration.
exit /b 0
