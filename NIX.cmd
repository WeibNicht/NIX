@echo off
setlocal
python -I -S -B "%~dp0agent_nix.py" %*
exit /b %errorlevel%
