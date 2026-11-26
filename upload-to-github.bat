@echo off
echo ============================================================
echo   Pushing Full LanLink v1.2.1 + v1.2.2 APK to GitHub
echo ============================================================
git init -b main
git add .
git commit -m "Upload full LanLink v1.2.1 source, tests, v1.2.2 QR APK, report & PPT"
git remote remove origin 2>nul
git remote add origin https://github.com/singhrishi8033-coder/LanLink-Campus-Hub.git
git push -u origin main --force
echo.
echo Done! Check https://github.com/singhrishi8033-coder/LanLink-Campus-Hub
pause
