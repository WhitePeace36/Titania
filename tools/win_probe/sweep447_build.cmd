@echo off
rem question 42: bytes that the exports of the x86 DLLs take off the stack, read from their own code (run29\pops.py). x86: the core DLLs, x64: others.
set "OD=C:\Program Files\LLVM\bin\llvm-objdump.exe"
if not exist "%OD%" for /f "delims=" %%i in ('where llvm-objdump 2^>nul') do set "OD=%%i"
if not exist "%OD%" for /f "delims=" %%i in ('where objdump 2^>nul') do set "OD=%%i"
echo disassembler %OD%
set S=C:\Windows\SysWOW64
if %1==x86 python -I tools\win_probe\run29\pops.py out\sweep447_pops_x86.tsv "%OD%" %S%\ntdll.dll %S%\win32u.dll %S%\kernelbase.dll %S%\kernel32.dll %S%\user32.dll %S%\gdi32full.dll %S%\gdi32.dll %S%\advapi32.dll %S%\sechost.dll %S%\ws2_32.dll %S%\ucrtbase.dll %S%\combase.dll %S%\ole32.dll %S%\msvcrt.dll %S%\rpcrt4.dll %S%\oleaut32.dll
if %1==x64 python -I tools\win_probe\run29\pops.py out\sweep447_pops_x64.tsv "%OD%" %S%\shlwapi.dll %S%\shcore.dll %S%\winmm.dll %S%\mmdevapi.dll %S%\avrt.dll %S%\dsound.dll %S%\dinput8.dll %S%\xinput1_4.dll %S%\hid.dll %S%\setupapi.dll %S%\cfgmgr32.dll %S%\bcrypt.dll %S%\bcryptprimitives.dll %S%\crypt32.dll %S%\iphlpapi.dll %S%\mswsock.dll %S%\dnsapi.dll %S%\version.dll %S%\imm32.dll %S%\dwmapi.dll %S%\uxtheme.dll %S%\dbghelp.dll %S%\psapi.dll %S%\userenv.dll %S%\winhttp.dll %S%\wininet.dll %S%\powrprof.dll %S%\wtsapi32.dll %S%\secur32.dll %S%\sspicli.dll %S%\wintrust.dll %S%\comctl32.dll %S%\comdlg32.dll %S%\shell32.dll %S%\msvcp_win.dll %S%\ntmarta.dll %S%\cryptbase.dll %S%\cryptsp.dll %S%\dxgi.dll %S%\d3d11.dll %S%\d3d9.dll %S%\opengl32.dll %S%\propsys.dll %S%\wldap32.dll
exit /b 0
