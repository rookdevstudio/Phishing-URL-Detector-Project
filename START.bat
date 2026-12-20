@echo off
setlocal
cd /d "%~dp0"
python -c "import sys; sys.exit(sys.version_info < (3,10))" >nul 2>&1
if not errorlevel 1 (
  python app.py %*
  goto done
)
py -3 -c "import sys; sys.exit(sys.version_info < (3,10))" >nul 2>&1
if not errorlevel 1 (
  py -3 app.py %*
  goto done
)
echo Please install Python 3.10 or newer with Add Python to PATH selected.
pause
exit /b 1
:done
if errorlevel 1 pause
