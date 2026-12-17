@echo off
setlocal EnableExtensions EnableDelayedExpansion

set "REPO_ROOT=%~dp0"
if "%REPO_ROOT:~-1%"=="\" set "REPO_ROOT=%REPO_ROOT:~0,-1%"
set "VENV_PY=%REPO_ROOT%\.venv\Scripts\python.exe"
set "VENV_UVI=%REPO_ROOT%\.venv\Scripts\uvicorn.exe"
set "VENV_PYTEST=%REPO_ROOT%\.venv\Scripts\pytest.exe"

if exist "E:\flutter\bin" set "PATH=E:\flutter\bin;C:\Program Files\Git\cmd;%PATH%"

set "CMD_ARG=%~1"
if /I "%CMD_ARG%"=="stop" goto :stop_all
if /I "%CMD_ARG%"=="test" goto :run_tests
if /I "%CMD_ARG%"=="verify" goto :run_verify
if /I "%CMD_ARG%"=="help" goto :show_help
if /I "%CMD_ARG%"=="-h" goto :show_help

if not exist "%REPO_ROOT%\.env" (
    echo [ERROR] .env not found in "%REPO_ROOT%". Copy .env.example to .env first.
    exit /b 1
)

call :stop_quiet
call :load_env

echo [1/3] Starting SentinelDLP FastAPI Backend on http://localhost:8000 ...
pushd "%REPO_ROOT%\backend"
start "SentinelDLP Backend" cmd /k ""%VENV_UVI%" app.main:app --host 0.0.0.0 --port 8000 --log-level warning"
popd

echo [2/3] Starting Windows Endpoint Protection Agent (Files + USB + Apps) ...
pushd "%REPO_ROOT%"
set "PYTHONPATH=%REPO_ROOT%\agent;%REPO_ROOT%\ml_engine"
start "SentinelDLP Endpoint Agent" cmd /k ""%VENV_PY%" -m dlp_agent.main --backend-url http://127.0.0.1:8000"
popd

if /I "%CMD_ARG%"=="android" (
    echo [3/3] Launching SentinelDLP Android App ...
    pushd "%REPO_ROOT%\mobile_app"
    start "SentinelDLP Android" cmd /k "flutter run"
    popd
    goto :done_start
)

if /I "%CMD_ARG%"=="webdev" (
    echo [3/3] Launching Flutter Web Dev Server on http://127.0.0.1:8090 ...
    pushd "%REPO_ROOT%\mobile_app"
    start "SentinelDLP Flutter Web" cmd /k "flutter run -d web-server --web-port 8090 --web-hostname 127.0.0.1"
    popd
    goto :done_start
)

echo [3/3] Waiting for host port 8000 and opening http://localhost:8000/dashboard ...
for /L %%N in (1,1,20) do (
    netstat -ano | findstr ":8000 " | findstr "LISTENING" >nul && goto :open_browser
    ping -n 2 127.0.0.1 >nul
)
:open_browser
start "" "http://localhost:8000/dashboard"

:done_start
echo.
echo SentinelDLP is running!
echo   Dashboard        : http://localhost:8000/dashboard
echo   Swagger API Docs : http://localhost:8000/docs
echo   Protected Folder : %REPO_ROOT%\protected_files
echo   Stop All         : run stop
exit /b 0

:load_env
for /f "usebackq tokens=1,* delims==" %%A in ("%REPO_ROOT%\.env") do (
    set "KEY=%%A"
    if not "!KEY!"=="" if not "!KEY:~0,1!"=="#" (
        set "KEY=!KEY: =!"
        set "!KEY!=%%B"
    )
)
exit /b 0

:stop_all
call :stop_quiet
echo Stopped SentinelDLP processes.
exit /b 0

:stop_quiet
for %%P in (8000 8090) do (
    for /f "tokens=5" %%I in ('netstat -ano ^| findstr ":%%P " ^| findstr "LISTENING"') do (
        taskkill /PID %%I /F /T >nul 2>&1
    )
)
taskkill /FI "WINDOWTITLE eq SentinelDLP*" /F /T >nul 2>&1
exit /b 0

:run_tests
echo Running Python test suite...
pushd "%REPO_ROOT%"
"%VENV_PYTEST%"
set "PY_EXIT=%errorlevel%"
popd
if not "%PY_EXIT%"=="0" exit /b %PY_EXIT%

echo Running Flutter analyze and tests...
pushd "%REPO_ROOT%\mobile_app"
call flutter analyze
if errorlevel 1 (
    popd
    exit /b %errorlevel%
)
call flutter test
set "FT_EXIT=%errorlevel%"
popd
exit /b %FT_EXIT%

:run_verify
echo Running live end-to-end verification...
"%VENV_PY%" "%REPO_ROOT%\scripts\verify_live.py"
exit /b %errorlevel%

:show_help
echo Usage: run [command]
echo   run          Start Backend, Endpoint Agent, and open http://localhost:8000/dashboard
echo   run android  Start Backend, Endpoint Agent, and launch Flutter Android app
echo   run webdev   Start Backend, Endpoint Agent, and Flutter web dev server on 8090
echo   run test     Run all Python pytest and Flutter analyze/test suites
echo   run verify   Run live end-to-end HTTP verification
echo   run stop     Stop all SentinelDLP backend, agent, and web processes
exit /b 0
