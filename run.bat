@echo off
rem Windows launcher. Asks for administrator rights (needed to see every
rem connection), installs Python if missing, then starts monitoring.
rem Extra arguments are passed to main.py.
setlocal
cd /d "%~dp0"

net session >nul 2>&1
if errorlevel 1 (
    echo Asking for administrator rights...
    if "%~1"=="" (
        powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    ) else (
        powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -ArgumentList '%*' -Verb RunAs"
    )
    exit /b
)

call :find_python
if not defined PY (
    echo Python not found - installing it with winget...
    winget install -e --id Python.Python.3.13 --scope machine --silent --accept-package-agreements --accept-source-agreements
    call :find_python
)
if not defined PY (
    echo Could not install Python automatically.
    echo Please install it from https://www.python.org/downloads/ and run this again.
    pause
    exit /b 1
)

%PY% main.py %*
if errorlevel 1 pause
exit /b

:find_python
set "PY="
py -3 -c "import sys" >nul 2>&1 && set "PY=py -3" && exit /b
python -c "import sys" >nul 2>&1 && set "PY=python" && exit /b
if exist "%ProgramFiles%\Python313\python.exe" set PY="%ProgramFiles%\Python313\python.exe"
exit /b
