@echo off
rem Abre a aplicacao Footprinting Helper (janela propria, sem consola).
set "APP=%~dp0..\app"
cd /d "%APP%"
if not exist ".venv\Scripts\pythonw.exe" (
    echo Corra primeiro o scripts\build.bat.
    pause
    exit /b 1
)
start "" ".venv\Scripts\pythonw.exe" -m footprint gui
