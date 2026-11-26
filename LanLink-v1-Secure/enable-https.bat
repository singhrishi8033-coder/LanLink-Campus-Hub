@echo off
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0enable-https.ps1" %*
pause
