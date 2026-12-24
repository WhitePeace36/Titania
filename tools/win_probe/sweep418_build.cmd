set B=64
if "%1"=="x86" set B=32
mkdir %2\x27_%B%
for %%f in (dbg27.exe plain27.exe a27.dll b27.dll) do copy /y tools\win_probe\run27\x27_%B%\%%f %2\x27_%B%
