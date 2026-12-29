@echo off
setlocal
python -I -S -B "%~dp0agent_nix.py" %*
if errorlevel 1 (
    echo NIX could not complete the command. See README.md.
    pause
    exit /b 1
)
