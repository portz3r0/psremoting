@echo off
rem pwrshlexec wrapper - lets BatchPatch invoke "psremoting.exe"
rem style command lines against the PowerShell script.
rem
rem We launch with -File, NOT -Command, on purpose:
rem   * -Command "& '<script>' %*" re-parses %* as PowerShell *source*, so a
rem     crafted command line could inject arbitrary PowerShell statements on
rem     the patch server, and quoted args containing spaces were silently
rem     split into separate tokens / misread as flags.
rem   * -File "%PWL_SCRIPT%" %* hands the raw command line to the script as
rem     its argv with the cmd-level quoting layer intact: a quoted argument
rem     stays ONE token even when it contains spaces, ';' or '&', and nothing
rem     inside %* is ever interpreted as PowerShell. The script's own
rem     raw-command-line tokenizer then sees exactly what cmd passed.
rem   * -File propagates the script's own exit code as ERRORLEVEL exactly the
rem     way -Command did, so the BatchPatch exit-code check is unchanged.
rem
rem Do not convert this wrapper to -Command: the injection and quoting
rem problems above are why -File is used. Keep the launch line below as the
rem only place the engine is invoked (dev/parse.ps1 asserts it).
setlocal
set "PWL_SCRIPT=%~dp0psremoting.ps1"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%PWL_SCRIPT%" %*
set "PWL_RC=%ERRORLEVEL%"
endlocal & exit /b %PWL_RC%