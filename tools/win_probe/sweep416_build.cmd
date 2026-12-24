rem %1 x64 or x86, %2 the folder of the oracle: the programs made here before, and the same source with cl
set R=tools\win_probe\run27
set B=64
if "%1"=="x86" set B=32
set O=%2\x27_%B%
mkdir %O%
copy /y %R%\x27_%B%\clang_*.exe %O%
set C=cl /nologo /O2 /GS- /std:c++17 /DREALCL %R%\eh27.cpp
set L=/link /nodefaultlib /entry:start /subsystem:console kernel32.lib user32.lib %R%\msvcrt%B%.lib
if "%B%"=="32" goto x86
set L=%L% "/alternatename:??_7type_info@@6B@=tivt" /alternatename:__intrinsic_setjmp=_setjmp /alternatename:__intrinsic_setjmpex=_setjmpex
%C% /EHsc /d2FH4- /MD /Fe:%O%\cl_sc_fh3_vcruntime.exe user32.lib
%C% /EHa /d2FH4- /MD /Fe:%O%\cl_a_fh3_vcruntime.exe user32.lib
%C% /EHsc /MD /Fe:%O%\cl_sc_fh4_vcruntime.exe user32.lib
%C% /EHa /MD /Fe:%O%\cl_a_fh4_vcruntime.exe user32.lib
%C% /EHsc /d2FH4- /DMSVCRT_DLL /Fe:%O%\cl_sc_fh3_msvcrt.exe %L%
%C% /EHa /d2FH4- /DMSVCRT_DLL /Fe:%O%\cl_a_fh3_msvcrt.exe %L%
exit /b 0
:x86
set L=%L% /safeseh:no "/alternatename:??_7type_info@@6B@=_tivt"
%C% /EHsc /MD /Fe:%O%\cl_sc_vcruntime.exe user32.lib
%C% /EHa /MD /Fe:%O%\cl_a_vcruntime.exe user32.lib
%C% /EHsc /DMSVCRT_DLL /Fe:%O%\cl_sc_msvcrt.exe %L%
%C% /EHa /DMSVCRT_DLL /Fe:%O%\cl_a_msvcrt.exe %L%
exit /b 0
