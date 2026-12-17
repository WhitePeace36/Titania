@echo off
rem build_msvc.cmd <x64|x86> [outdir] - Blueprint #2 v1: builds abi_dll.dll + abi_oracle.exe with
rem MSVC (cl /O2 /EHsc /MD /std:c++20 /GS; x86 adds ml /safeseh + link /SAFESEH). Loads the MSVC
rem environment via vswhere + vcvarsall unless it is already active for <arch>.
rem Run: <outdir>\abi_oracle.exe > abi_<arch>.tsv  (abi_dll.dll stays next to the exe).
setlocal
set "ARCH=%~1"
if "%ARCH%"=="" set "ARCH=x64"
if /i not "%ARCH%"=="x64" if /i not "%ARCH%"=="x86" (echo usage: %~nx0 ^<x64^|x86^> [outdir] & exit /b 2)
set "OUT=%~2"
if "%OUT%"=="" set "OUT=%~dp0out_%ARCH%"
set "SRC=%~dp0"

if /i "%VSCMD_ARG_TGT_ARCH%"=="%ARCH%" goto have_env
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if not exist "%VSWHERE%" (echo vswhere.exe not found & exit /b 3)
set "VSDIR="
for /f "usebackq delims=" %%i in (`"%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set "VSDIR=%%i"
if not defined VSDIR (echo no Visual Studio with VC tools found & exit /b 3)
call "%VSDIR%\VC\Auxiliary\Build\vcvarsall.bat" %ARCH% >nul
if errorlevel 1 (echo vcvarsall %ARCH% failed & exit /b 3)
:have_env

if not exist "%OUT%" mkdir "%OUT%"
pushd "%OUT%" || exit /b 4
set "CFLAGS=/nologo /O2 /EHsc /MD /std:c++20 /GS /W3"
set "LFLAGS="
if /i "%ARCH%"=="x86" set "LFLAGS=/SAFESEH"
if /i "%ARCH%"=="x64" ml64 /nologo /c /Foabi_regs.obj "%SRC%abi_regs_x64.asm" || goto fail
if /i "%ARCH%"=="x86" ml /nologo /c /safeseh /Foabi_regs.obj "%SRC%abi_regs_x86.asm" || goto fail
cl %CFLAGS% /LD /Feabi_dll.dll "%SRC%abi_dll.cpp" /link %LFLAGS% || goto fail
cl %CFLAGS% /Feabi_oracle.exe "%SRC%abi_oracle.cpp" abi_regs.obj abi_dll.lib /link %LFLAGS% || goto fail
del /q *.obj *.exp 2>nul
popd
echo built %OUT%\abi_oracle.exe
exit /b 0

:fail
popd
echo abi build failed (%ARCH%)
exit /b 1
