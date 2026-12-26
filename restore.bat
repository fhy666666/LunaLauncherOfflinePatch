@echo off
setlocal
cd /d "%~dp0"
where py >nul 2>nul
if not errorlevel 1 goto use_py
where python >nul 2>nul
if not errorlevel 1 goto use_python
echo Python 3.9 or newer was not found.
echo Install it from https://www.python.org/downloads/ and try again.
pause
exit /b 1
:use_py
py -3 patch_license.py --restore
set "RC=%errorlevel%"
goto finished
:use_python
python patch_license.py --restore
set "RC=%errorlevel%"
:finished
echo.
pause
exit /b %RC%
