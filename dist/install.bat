@echo off
rem Instala o Footprinting Helper no Windows: abre o assistente grafico.
rem Opcoes: --js  --no-nmap  --no-tests  --cli  --auto   (ex.: install.bat --js)
rem Voltar a correr repara uma instalacao estragada.
set "HERE=%~dp0"
where pyw >nul 2>nul
if not errorlevel 1 (
    start "" pyw -3 "%HERE%installer\setup.pyw" %*
    exit /b 0
)
where pythonw >nul 2>nul
if not errorlevel 1 (
    start "" pythonw "%HERE%installer\setup.pyw" %*
    exit /b 0
)
echo Nao encontrei o Python 3.10 ou superior, que o Footprinting Helper precisa.
echo Instale-o em https://www.python.org/downloads/ e marque "Add python.exe to PATH".
echo Depois volte a abrir este ficheiro.
start "" https://www.python.org/downloads/
pause
exit /b 1
