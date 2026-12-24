set B=64
if "%1"=="x86" set B=32
mkdir %2\x27_%B%
copy /y tools\win_probe\run27\x27_%B%\act27.dll %2\x27_%B%
