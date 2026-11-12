@echo off
rem Linha de comandos do Footprinting Helper. Exemplo: open-in-cmd.bat exemplo.pt -oA relatorio
rem Sem argumentos (duplo clique) abre uma consola ja pronta, onde o comando "footprint" funciona.
set "APP=%~dp0..\app"
if not exist "%APP%\.venv\Scripts\python.exe" (
    echo Corra primeiro o scripts\build.bat.
    pause
    exit /b 1
)
if "%~1"=="" (
    cd /d "%APP%"
    cmd /k "set PATH=%APP%\.venv\Scripts;%PATH% && echo Footprinting Helper pronto. Escreva: footprint --help"
    exit /b 0
)
"%APP%\.venv\Scripts\python.exe" -m footprint %*
