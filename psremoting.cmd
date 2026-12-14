@echo off
rem pwrshlexec wrapper: forwards psexec-style command lines to psremoting.ps1.
rem Launch uses -File, NOT -Command - do not convert; rationale: README.md.
setlocal
set "PWL_SCRIPT=%~dp0psremoting.ps1"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%PWL_SCRIPT%" %*
set "PWL_RC=%ERRORLEVEL%"
endlocal & exit /b %PWL_RC%