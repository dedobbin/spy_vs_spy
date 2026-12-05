@echo off
rem Windows launcher: sets up dependencies on first run, then starts monitoring.
rem Extra arguments are passed to main.py.
cd /d "%~dp0"
where py >nul 2>nul && (py -3 main.py %* & goto :eof)
where python >nul 2>nul && (python main.py %* & goto :eof)
echo Python 3 is required: https://www.python.org/downloads/
pause
