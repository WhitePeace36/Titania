@echo off
rem build_msvc.cmd - build the trap oracle with MSVC (ml64/ml + cl /O2 /std:c11).
rem Run from a VS Native Tools prompt (vcvars64.bat for x64, vcvars32.bat for x86).
rem Usage: build_msvc.cmd [x64 or x86] [md or mt] [outdir], producing outdir\trap_ARCH.exe
rem Fatal cases re-spawn the exe itself with --case NAME. ml /safeseh marks the x86 object
rem SafeSEH-compatible; it registers no handlers of its own.
rem x64 links /CETCOMPAT:NO: cases redirect Rip past a call (av_exec), which a shadow stack rejects.
setlocal
set "ARCH=%~1"
if "%ARCH%"=="" set "ARCH=x64"
set "CRT=/MD"
if /I "%~2"=="mt" set "CRT=/MT"
set "OUT=%~3"
if "%OUT%"=="" set "OUT=out"
set "SRC=%~dp0"
if not exist "%OUT%" mkdir "%OUT%" || exit /b 1
pushd "%OUT%" || exit /b 1
if /I "%ARCH%"=="x86" (
    ml /nologo /c /safeseh /W3 /Fotrap_x86.obj "%SRC%trap_x86.asm" || goto fail
    cl /nologo /O2 /std:c11 %CRT% /Fe:trap_x86.exe "%SRC%trap_oracle.c" trap_x86.obj /link /SAFESEH || goto fail
) else (
    ml64 /nologo /c /W3 /Fotrap_x64.obj "%SRC%trap_x64.asm" || goto fail
    cl /nologo /O2 /std:c11 %CRT% /Fe:trap_x64.exe "%SRC%trap_oracle.c" trap_x64.obj /link /CETCOMPAT:NO || goto fail
)
popd
exit /b 0
:fail
popd
exit /b 1
