@echo off
rem Linha de comandos do Footprinting Helper.   Ex.: footprint.bat exemplo.pt -oA relatorio
rem                                                  footprint.bat gui   (abre a aplicacao)
rem Sem argumentos (duplo clique) abre uma consola ja pronta, onde o comando "footprint" funciona.
set "APP=%~dp0..\app"
if not exist "%APP%\.venv\Scripts\python.exe" (
    echo O Footprinting Helper ainda nao esta instalado. Corra primeiro dist\install.bat.
    pause
    exit /b 1
)
if "%~1"=="" (
    cd /d "%APP%"
    cmd /k "set PATH=%APP%\.venv\Scripts;%PATH% && echo Footprinting Helper pronto. Escreva: footprint --help"
    exit /b 0
)
"%APP%\.venv\Scripts\python.exe" -m footprint %*
