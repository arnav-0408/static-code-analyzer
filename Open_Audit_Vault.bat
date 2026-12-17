@echo off
title Audit Logs Vault - Static Code Quality Analyzer
echo ===================================================
echo   LAUNCHING AUDIT LOGS VAULT (STANDALONE)
echo ===================================================
cd /d "%~dp0"
python vault_manager.py
if %ERRORLEVEL% NEQ 0 (
    echo.
    echo [!] An error occurred launching GUI, falling back to CLI...
    python vault_manager.py --cli
    pause
)
