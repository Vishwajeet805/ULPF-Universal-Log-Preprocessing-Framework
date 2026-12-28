@echo off
setlocal
cd /d "%~dp0"
if not exist "%~dp0runtime\python.exe" (
 echo Bundled Python runtime missing.
 pause
 exit /b 1
)
"%~dp0runtime\python.exe" "%~dp0launcher.py" --stop
if errorlevel 1 pause
