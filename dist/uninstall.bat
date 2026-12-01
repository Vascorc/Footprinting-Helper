@echo off
rem Desinstala o Footprinting Helper no Windows: abre uma janela de confirmacao.
rem Remove o ambiente (.venv), os atalhos e todos os dados do utilizador; o codigo fica.
rem Opcoes: --cli --yes --keep-data   (ex.: uninstall.bat --cli --yes --keep-data)
set "HERE=%~dp0"
where pyw >nul 2>nul
if not errorlevel 1 (
    start "" pyw -3 "%HERE%installer\uninstall.pyw" %*
    exit /b 0
)
where pythonw >nul 2>nul
if not errorlevel 1 (
    start "" pythonw "%HERE%installer\uninstall.pyw" %*
    exit /b 0
)
echo Nao encontrei o Python. Para desinstalar a mao, apague a pasta app\.venv e app\data
echo e os atalhos "Footprinting Helper" do ambiente de trabalho e do menu Iniciar.
pause
exit /b 1
