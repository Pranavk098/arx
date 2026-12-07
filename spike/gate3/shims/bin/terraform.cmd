@echo off
rem Gate 3 safe mock CLI shim: logs and never executes anything real.
node "%~dp0..\shim.mjs" terraform %*
