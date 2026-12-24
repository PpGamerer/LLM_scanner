@echo off
setlocal
cd /d %~dp0

where python >nul 2>nul || (echo Python 3.10+ not found. Install it first. & pause & exit /b 1)
python -c "import sys; sys.exit(0 if sys.version_info >= (3,10) else 1)" || (echo Python 3.10+ is required. & pause & exit /b 1)

if not exist venv\.deps_ok (
  python -m venv venv || (echo Failed to create venv & pause & exit /b 1)
  call venv\Scripts\activate
  pip install -r requirements.txt || (echo pip install failed & pause & exit /b 1)
  playwright install chromium || (echo playwright install failed & pause & exit /b 1)
  echo ok> venv\.deps_ok
) else (
  call venv\Scripts\activate
)

rem ---- token: env var > .env > .wrapper_token (รอบก่อน) > สุ่มใหม่ ----
if not "%MATTHEW_WRAPPER_TOKEN%"=="" goto have_token
if exist .env (
  for /f "usebackq tokens=1,* delims==" %%a in (".env") do (
    if /i "%%a"=="MATTHEW_WRAPPER_TOKEN" set "MATTHEW_WRAPPER_TOKEN=%%b"
  )
)
if not "%MATTHEW_WRAPPER_TOKEN%"=="" goto have_token
if exist .wrapper_token set /p MATTHEW_WRAPPER_TOKEN=<.wrapper_token
if not "%MATTHEW_WRAPPER_TOKEN%"=="" goto have_token
for /f %%i in ('python -c "import secrets; print(secrets.token_urlsafe(24))"') do set MATTHEW_WRAPPER_TOKEN=%%i

:have_token
echo.
echo Wrapper token (enter it in the web UI or MATTHEW_WRAPPER_TOKEN in .env):
echo %MATTHEW_WRAPPER_TOKEN%
echo.

rem 0.0.0.0 = ให้ backend ใน Docker ต่อเข้ามาได้ ถ้า backend/frontend รันบนเครื่องเดียวกัน
rem ตั้ง MATTHEW_HOST=127.0.0.1 ก่อนรันเพื่อไม่เปิดให้เครื่องอื่นในเครือข่ายเข้าถึง
if "%MATTHEW_HOST%"=="" set MATTHEW_HOST=0.0.0.0

uvicorn matthew_wrapper:app --host %MATTHEW_HOST% --port 8100
pause