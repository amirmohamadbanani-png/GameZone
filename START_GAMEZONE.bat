@echo off
cd /d "%~dp0"
title GameZone - Local Server
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0START_GAMEZONE.ps1"
if errorlevel 1 (
  echo.
  echo GameZone could not start. Read the error message above.
  pause
)
