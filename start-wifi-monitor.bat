@echo off
cd /d "%~dp0"
where pyw >nul 2>&1
if %errorlevel%==0 (
    start "" pyw "%~dp0tray_app.py"
) else (
    start "" pythonw "%~dp0tray_app.py"
)
