@echo off
rem Instalador do Footprinting Helper. Abre o assistente grafico (sem janela de comandos).
rem Se preferir que nem esta janela apareca por instantes, use Instalar-Footprint.vbs.
set "APP=%~dp0..\app"
cd /d "%APP%"
where pyw >nul 2>nul
if not errorlevel 1 (
    start "" pyw -3 "%APP%\installer\setup.pyw" %*
    exit /b 0
)
where pythonw >nul 2>nul
if not errorlevel 1 (
    start "" pythonw "%APP%\installer\setup.pyw" %*
    exit /b 0
)
echo Nao encontrei o Python 3.10 ou superior, que o Footprinting Helper precisa.
echo Instale-o em https://www.python.org/downloads/ e marque "Add python.exe to PATH".
echo Depois volte a abrir este ficheiro.
start "" https://www.python.org/downloads/
pause
exit /b 1
