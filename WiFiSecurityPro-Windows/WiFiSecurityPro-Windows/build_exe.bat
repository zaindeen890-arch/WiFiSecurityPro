@echo off
title Build WiFiSecurityPro.exe
echo Installing PyInstaller (one-time)...
python -m pip install --upgrade pip pyinstaller
echo Building standalone WiFiSecurityPro.exe...
pyinstaller --onefile --windowed --name WiFiSecurityPro wifi_security_pro.py
echo.
if exist "dist\WiFiSecurityPro.exe" (
    echo SUCCESS! Your exe is ready at: dist\WiFiSecurityPro.exe
) else (
    echo Build failed. Check the messages above.
)
pause
