@echo off
REM PathScope installer for Windows (cmd.exe / PowerShell).
REM
REM   install.cmd                 install into %LOCALAPPDATA%\PathScope
REM   set PREFIX=D:\tools & install.cmd
REM
REM Requires Python 3.8+ on PATH (the Microsoft Store or python.org build).
REM PathScope has no third-party dependencies, so nothing is downloaded.

setlocal EnableDelayedExpansion

set "PROGRAM=PathScope"
if not defined PREFIX set "PREFIX=%LOCALAPPDATA%\PathScope"
set "APPDIR=%PREFIX%\app"
set "BINDIR=%PREFIX%\bin"
set "NO_PATH=0"
set "DRY_RUN=0"

if /I "%~1"=="--help" goto :usage
if /I "%~1"=="-h" goto :usage
if /I "%~1"=="--dry-run" set "DRY_RUN=1"
if /I "%~1"=="--no-path" set "NO_PATH=1"

echo %PROGRAM% installer - passive, offline triage of path-like parameters

REM --- locate Python ------------------------------------------------------
set "PYTHON="
for %%P in (python.exe py.exe) do (
    if not defined PYTHON (
        where %%P >nul 2>nul && set "PYTHON=%%P"
    )
)
if not defined PYTHON (
    echo error: Python was not found on PATH.
    echo        Install Python 3.8+ from https://www.python.org/downloads/windows/
    exit /b 1
)

for /f "delims=" %%V in ('%PYTHON% -c "import sys;print('%%d.%%d' %% sys.version_info[:2])" 2^>nul') do set "PYVERSION=%%V"
if not defined PYVERSION (
    echo error: '%PYTHON%' is not a working interpreter.
    exit /b 1
)
for /f "tokens=1,2 delims=." %%A in ("!PYVERSION!") do (
    set "PYMAJOR=%%A"
    set "PYMINOR=%%B"
)
if !PYMAJOR! LSS 3 (
    echo error: %PROGRAM% needs Python 3.8 or newer ^(found !PYVERSION!^)
    exit /b 1
)
if !PYMAJOR! EQU 3 if !PYMINOR! LSS 8 (
    echo error: %PROGRAM% needs Python 3.8 or newer ^(found !PYVERSION!^)
    exit /b 1
)
echo   python : %PYTHON% ^(!PYVERSION!^)

REM --- locate the sources -------------------------------------------------
set "SOURCE_ROOT="
if defined PATHSCOPE_SRC set "SOURCE_ROOT=%PATHSCOPE_SRC%"
if not defined SOURCE_ROOT if exist "%~dp0pathscope\cli.py" set "SOURCE_ROOT=%~dp0"
if not defined SOURCE_ROOT if exist "%CD%\pathscope\cli.py" set "SOURCE_ROOT=%CD%"
if not defined SOURCE_ROOT (
    echo error: no PathScope sources found next to this script.
    echo        Run install.cmd from the repository root.
    exit /b 1
)
echo   source : %SOURCE_ROOT%

if "%DRY_RUN%"=="1" (
    echo   [dry-run] would copy sources to %APPDIR%
    echo   [dry-run] would write %BINDIR%\pathscope.cmd
    echo dry run complete
    exit /b 0
)

REM --- copy files ---------------------------------------------------------
if not exist "%APPDIR%" mkdir "%APPDIR%"
if not exist "%BINDIR%" mkdir "%BINDIR%"
xcopy /E /I /Y /Q "%SOURCE_ROOT%pathscope" "%APPDIR%\pathscope" >nul
copy /Y "%SOURCE_ROOT%path_detector.py" "%APPDIR%" >nul
if exist "%SOURCE_ROOT%README.md" copy /Y "%SOURCE_ROOT%README.md" "%APPDIR%" >nul
if exist "%SOURCE_ROOT%assets" xcopy /E /I /Y /Q "%SOURCE_ROOT%assets" "%APPDIR%\assets" >nul

> "%BINDIR%\pathscope.cmd" echo @echo off
>> "%BINDIR%\pathscope.cmd" echo "%PYTHON%" "%APPDIR%\path_detector.py" %%*
echo   launcher: %BINDIR%\pathscope.cmd

REM --- add to the user PATH ----------------------------------------------
if "%NO_PATH%"=="1" (
    echo   PATH   : left alone ^(--no-path^)
) else (
    echo %PATH% | findstr /I /C:"%BINDIR%" >nul
    if errorlevel 1 (
        set "OLDPATH="
        for /f "tokens=2,*" %%A in ('reg query HKCU\Environment /v PATH 2^>nul') do set "OLDPATH=%%B"
        setx PATH "!OLDPATH!;%BINDIR%" >nul
        echo   PATH   : added %BINDIR% to the user PATH
        echo   note   : open a new terminal to pick it up
    ) else (
        echo   PATH   : already contains %BINDIR%
    )
)

REM --- verify -------------------------------------------------------------
"%BINDIR%\pathscope.cmd" --version >nul 2>nul
if errorlevel 1 (
    echo error: the launcher was installed but did not run.
    exit /b 1
)
echo verified: %BINDIR%\pathscope.cmd --version
echo.
echo next steps:
echo   pathscope --help
echo   pathscope --self-test
echo   pathscope -i requests.txt --format json
exit /b 0

:usage
echo PathScope installer for Windows
echo.
echo Usage: install.cmd [--no-path] [--dry-run] [--help]
echo.
echo   --no-path   do not add the launcher to the user PATH
echo   --dry-run   show what would happen, change nothing
echo.
echo Environment: PREFIX ^(default %%LOCALAPPDATA%%\PathScope^)
exit /b 0
