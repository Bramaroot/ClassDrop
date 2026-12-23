@echo off
chcp 65001 >nul
setlocal EnableDelayedExpansion

:: Lance ce fichier en CLIC DROIT -> "Executer en tant qu'administrateur"
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [ERREUR] Ce script doit etre execute en tant qu'administrateur.
    echo Clic droit sur configurer_reseau.bat ^> "Executer en tant qu'administrateur".
    pause
    exit /b 1
)

set "PORT=%~1"
if "%PORT%"=="" set "PORT=5000"

echo.
echo ============================================================
echo  Configuration Reseau - Partage local (port %PORT% + mDNS)
echo ============================================================
echo.

:: --- 1. Ouvrir le port TCP du serveur dans le pare-feu ---
netsh advfirewall firewall show rule name="Partage Local Port %PORT%" >nul 2>&1
if %errorlevel% == 0 (
    echo [OK] Regle pare-feu TCP %PORT% deja presente.
) else (
    netsh advfirewall firewall add rule ^
        name="Partage Local Port %PORT%" ^
        dir=in ^
        action=allow ^
        protocol=TCP ^
        localport=%PORT% ^
        profile=any ^
        description="Partage local Flask/Waitress - acces reseau local" >nul
    echo [OK] Regle pare-feu TCP %PORT% ajoutee.
)

:: --- 2. Autoriser mDNS (UDP 5353) pour partager partage.local sur tout le reseau ---
netsh advfirewall firewall show rule name="Partage Local mDNS UDP 5353" >nul 2>&1
if %errorlevel% == 0 (
    echo [OK] Regle pare-feu UDP 5353 (mDNS) deja presente.
) else (
    netsh advfirewall firewall add rule ^
        name="Partage Local mDNS UDP 5353" ^
        dir=in ^
        action=allow ^
        protocol=UDP ^
        localport=5353 ^
        profile=any ^
        description="Partage local mDNS - resolution partage.local sur le reseau" >nul
    echo [OK] Regle pare-feu UDP 5353 (mDNS) ajoutee.
)

:: --- 3. Retirer l'entree hosts figee (evite de bloquer Ethernet quand hotspot existe) ---
findstr /C:"partage.local" "%SystemRoot%\System32\drivers\etc\hosts" >nul 2>&1
if %errorlevel% == 0 (
    powershell -NoProfile -Command ^
        "$h = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'; " ^
        "$lines = Get-Content -Path $h | Where-Object { $_ -notmatch '\bpartage\.local\b' }; " ^
        "Set-Content -Path $h -Value $lines -Encoding ASCII"
    echo [OK] Ancienne entree partage.local retiree du fichier hosts.
) else (
    echo [OK] Aucune entree partage.local figee dans hosts.
)

:: --- 4. Vider le cache DNS Windows ---
ipconfig /flushdns >nul 2>&1
echo [OK] Cache DNS Windows vide.

:: --- 5. Afficher les URLs d'acces ---
echo.
echo ============================================================
echo  Lancez maintenant :  python partage_local.py
echo.
echo  URL commune (mDNS - Windows 10/11, macOS, iOS, Android 12+) :
echo    http://partage.local:%PORT%
echo.
echo  URLs directes par interface detectee :
powershell -NoProfile -Command ^
    "Get-NetIPAddress -AddressFamily IPv4 | " ^
    "Where-Object { $_.IPAddress -ne '127.0.0.1' -and $_.IPAddress -notlike '169.254.*' } | " ^
    "ForEach-Object { '   http://' + $_.IPAddress + ':%PORT%  (' + $_.InterfaceAlias + ')' }"
echo ============================================================
echo.
pause
