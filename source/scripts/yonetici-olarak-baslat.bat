@echo off
powershell -NoProfile -Command "Start-Process -FilePath '%~dp0Obatro.exe' -Verb RunAs"
