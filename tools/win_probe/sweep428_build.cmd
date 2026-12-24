set B=64
if "%1"=="x86" set B=32
set O=%2\x27_%B%
mkdir %O%
for %%f in (dbg27.exe plain27.exe a27.dll b27.dll com27.dll) do copy /y tools\win_probe\run27\x27_%B%\%%f %O%
cl /nologo /O2 /guard:cf /Fo:cfg28.obj /Fe:%O%\cfg28.exe tools\win_probe\run27\cfg28.c /link /guard:cf
cl /nologo /O1 /GS- /Fo:stk28.obj /Fe:%O%\stk28.exe tools\win_probe\run27\stk28.c
cl /nologo /O1 /GS- /Fo:stk28.obj /Fe:%O%\stk28_1M.exe tools\win_probe\run27\stk28.c /link /stack:1048576,1048576
set F=%SystemRoot%\Microsoft.NET\Framework\v4.0.30319
if "%B%"=="64" set F=%SystemRoot%\Microsoft.NET\Framework64\v4.0.30319
for %%v in (4.00 6.02 6.03 10.00) do %F%\csc.exe /nologo /subsystemversion:%%v /out:%O%\il_%%v.exe tools\win_probe\run27\il28.cs
exit /b 0
