@echo off
cd /d %~dp0

where python >nul 2>nul || (echo Python 3.11+ not found. Install it first. & pause & exit /b 1)

if not exist venv\.deps_ok (
  python -m venv venv || (echo Failed to create venv & pause & exit /b 1)
  call venv\Scripts\activate
  pip install -r requirements.txt || (echo pip install failed & pause & exit /b 1)
  playwright install chromium || (echo playwright install failed & pause & exit /b 1)
  echo ok> venv\.deps_ok
) else (
  call venv\Scripts\activate
)

if not "%MATTHEW_WRAPPER_TOKEN%"=="" goto run
for /f %%i in ('python -c "import secrets; print(secrets.token_urlsafe(24))"') do set MATTHEW_WRAPPER_TOKEN=%%i
echo.
echo Wrapper token for this run (enter it in the web UI):
echo %MATTHEW_WRAPPER_TOKEN%
echo.

:run
uvicorn matthew_wrapper:app --host 0.0.0.0 --port 8100
pause