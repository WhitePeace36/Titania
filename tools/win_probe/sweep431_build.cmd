set B=64
if "%1"=="x86" set B=32
mkdir %2\x27_%B%
cl /nologo /O2 /guard:cf /Fo:cfg29.obj /Fe:%2\x27_%B%\cfg29.exe tools\win_probe\run27\cfg29.c /link /guard:cf
