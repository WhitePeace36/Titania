set B=64
if "%1"=="x86" set B=32
mkdir %2\x27_%B%
for %%f in (act27.dll) do copy /y tools\win_probe\run27\x27_%B%\%%f %2\x27_%B%
