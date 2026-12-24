rem once per machine, before the three rounds: go through the files (x64 only, at most 310 s)
if not "%1"=="x64" exit /b 0
cl /nologo /O2 /std:c11 /Fe:%TEMP%\q28names.exe /Fo:%TEMP%\q28names.obj tools\win_probe\run28\names.c
%TEMP%\q28names.exe %TEMP%\q28names.txt
echo names.exe ended with %ERRORLEVEL%
exit /b 0
