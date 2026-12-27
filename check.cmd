@echo off
setlocal
set "NoDefaultCurrentDirectoryInExePath=1"
python.exe -I -B -X utf8 "%~dp0check.py" --pick
set "result=%ERRORLEVEL%"
if %result% GEQ 4 pause
exit /b %result%
