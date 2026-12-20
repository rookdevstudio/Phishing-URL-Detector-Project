@echo off
setlocal
cd /d "%~dp0"
python -c "import sys; sys.exit(sys.version_info < (3,10))" >nul 2>&1
if errorlevel 1 (
  py -3 -u real_data.py --train
) else (
  python -u real_data.py --train
)
if errorlevel 1 (
  echo Check the dataset and the message above.
) else (
  echo Training verified. Restart Phishing-URL-Detector-Project to load the new model.
)
pause
