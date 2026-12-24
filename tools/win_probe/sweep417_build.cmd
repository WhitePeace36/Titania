if "%1"=="x64" exit /b 0
mkdir %2\x27_32
copy /y tools\win_probe\run27\x27_32\bks27*.exe %2\x27_32
