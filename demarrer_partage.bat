@echo off
chcp 65001 >nul
set PYTHONIOENCODING=utf-8
title Partage local
cd /d "%~dp0"

rem Code de salle fixe (optionnel) : enleve "rem" au debut de la ligne suivante et choisis 4 chiffres.
rem set PARTAGE_CODE=1234

where python >nul 2>nul
if errorlevel 1 (
  echo.
  echo  Python est introuvable. Installe-le depuis https://www.python.org
  echo  en cochant "Add Python to PATH", puis relance ce fichier.
  echo.
  pause
  exit /b 1
)

python -c "import flask, waitress, segno" >nul 2>nul
if errorlevel 1 (
  echo.
  echo  Premiere utilisation : installation des modules, patiente...
  python -m pip install --quiet flask waitress segno
  if errorlevel 1 (
    echo.
    echo  Echec de l'installation. Verifie ta connexion internet.
    pause
    exit /b 1
  )
)

python partage_local.py

echo.
echo  Le serveur est arrete.
pause
