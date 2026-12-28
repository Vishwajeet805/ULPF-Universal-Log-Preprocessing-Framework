@echo off
setlocal
cd /d "%~dp0"
if not exist "%~dp0runtime\python.exe" (
 echo Bundled Python runtime missing. Re-extract the complete archive.
 pause
 exit /b 1
)
"%~dp0runtime\python.exe" "%~dp0launcher.py" %*
if errorlevel 1 pause
