@echo off
title WireTrace - Network Mapper ^& UT683KIT Companion
cd /d "%~dp0"
start "" "http://127.0.0.1:8420"
"%~dp0target\release\wiretrace.exe"
pause
