@echo off
title CipherGuard Password Suite — PostgreSQL Server
cd /d "%~dp0"

set "PY="
where python >nul 2>nul && set "PY=python"
if not defined PY if exist "C:\Program Files\PostgreSQL\19\pgAdmin 4\python\python.exe" (
    set "PY=C:\Program Files\PostgreSQL\19\pgAdmin 4\python\python.exe"
)
if not defined PY if exist "C:\Program Files\PostgreSQL\18\pgAdmin 4\python\python.exe" (
    set "PY=C:\Program Files\PostgreSQL\18\pgAdmin 4\python\python.exe"
)

if not defined PY (
    echo [ERROR] Python was not found. Install Python 3.10+ or PostgreSQL pgAdmin.
    pause
    exit /b 1
)

if exist "C:\Program Files\PostgreSQL\19\bin\libpq.dll" (
    set "PATH=C:\Program Files\PostgreSQL\19\bin;%PATH%"
) else if exist "C:\Program Files\PostgreSQL\18\bin\libpq.dll" (
    set "PATH=C:\Program Files\PostgreSQL\18\bin;%PATH%"
)

echo Using Python: %PY%
echo Starting CipherGuard server at http://127.0.0.1:5000/signin.html ...
"%PY%" app.py
pause
