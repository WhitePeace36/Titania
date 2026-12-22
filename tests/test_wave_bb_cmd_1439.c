/* Wave BB 1439 regression test: cmd.exe Win11 10.0.26100 parity & in-process execution performance.
 * Pins:
 *  - In-process nested cmd.exe / for /f / pure-builtin pipes (env/CWD/exit isolation, >64 KiB output, speed)
 *  - cmd /c switch scanning, quote stripping, call/command tokenizing, and %* preservation
 *  - .bat vs .cmd ERRORLEVEL semantics, LastRetCode on &&/|| vs &, call return codes, start /b /wait
 *  - call :label second %-expansion pass, %~0 vs %~f0, %~1 outer-quote stripping, %var:~bad%
 *  - Leading & right-to-left shadowed redirections, piped delayed expansion & space parity
 *  - if ... else block chaining, octal/hex/locale comparison, invalid errorlevel arg with/without NOT
 *  - set /p trailing prompt space, set trailing-space prefix, choice /T:0 /D /M /CS /N, dir /O + DIRCMD
 *  - copy /a /b Ctrl-Z concatenation, copy nul, copy a+b /y b, copy /-y <NUL, move file/dir semantics
 *  - set /a spaced compound ops & negative shifts, for /f tokens= validation & %^X vars, self-deleting batch
 */
#include "cli_run.h"

static char dir[MAX_PATH];
static char cmdbuf[8192];

static int cmd_in(const char *line, const char *input)
{
    snprintf(cmdbuf, sizeof cmdbuf, "C:\\windows\\system32\\cmd.exe /c %s", line);
    return run_in(cmdbuf, input);
}
static int cmd(const char *line) { return cmd_in(line, NULL); }

static void put(const char *name, const char *text)
{
    char p[MAX_PATH];
    snprintf(p, sizeof p, "%s\\%s", dir, name);
    write_file(p, text, strlen(text));
}

static int batch(const char *name, const char *args)
{
    snprintf(cmdbuf, sizeof cmdbuf, "C:\\windows\\system32\\cmd.exe /c \"\"%s\\%s\" %s\"", dir, name, args);
    return run(cmdbuf);
}

static DWORD file_size_of(const char *name)
{
    HANDLE h = CreateFileA(name, GENERIC_READ, 3, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return (DWORD)-1;
    DWORD sz = GetFileSize(h, NULL);
    CloseHandle(h);
    return sz;
}

int main(void)
{
    char tmp[MAX_PATH], buf[4096];
    setvbuf(stdout, NULL, _IONBF, 0);
    GetTempPathA(sizeof tmp, tmp);
    snprintf(dir, sizeof dir, "%swave_bb_cmd_1439_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryA(dir, NULL);
    SetCurrentDirectoryA(dir);

    /* 1. In-process nested cmd.exe isolation, chained pipes, >64KiB for /f, and speed */
    {
        put("iso.cmd",
            "@echo off\r\n"
            "mkdir sub1\r\n"
            "set OUTER=orig\r\n"
            "cmd /c \"set OUTER=child & cd sub1 & exit 42\"\r\n"
            "echo EL=%ERRORLEVEL% V=%OUTER%\r\n"
            "if exist sub1 echo CWD_OK\r\n"
            "rmdir sub1\r\n");
        CHECK(batch("iso.cmd", "") == 42 && !strcmp(out, "EL=42 V=orig\r\nCWD_OK\r\n"));

        /* Piped cmd /k expands %errorlevel% and exits 0 on EOF */
        put("kpipe.cmd",
            "@echo off\r\n"
            "setlocal EnableDelayedExpansion\r\n"
            "(echo echo ERRORLEVEL ^^%%errorlevel^^%%| cmd.exe /q /k \"@echo off & echo a\") && echo OK !errorlevel!\r\n"
            "(echo echo ERRORLEVEL ^^%%errorlevel^^%%| cmd.exe /q /k \"@echo off & rmdir kpipe.cmd\") && echo OK !errorlevel!\r\n");
        CHECK(batch("kpipe.cmd", "") == 0 &&
              !strcmp(out, "a\r\nERRORLEVEL 0\r\nOK 0\r\nERRORLEVEL 0\r\nOK 0\r\n"));

        /* Multi-stage chained pipe + env isolation + delayed expansion in/outside block */
        put("stage.cmd",
            "@echo off\r\n"
            "set IN=X\r\n"
            "set /p IN=%1:\r\n"
            "setlocal EnableDelayedExpansion\r\n"
            "echo [!IN!,%1]\r\n"
            "endlocal\r\n");
        put("chainpipe.cmd",
            "@echo off\r\n"
            "set V=keep\r\n"
            "echo a| set V=drop\r\n"
            "echo V=%V%\r\n"
            "echo c1|cmd /cstage.cmd c2|cmd /cstage.cmd c3|cmd /cstage.cmd c4\r\n"
            "(echo a 1>&2|echo a 1>&2) 2>&1\r\n"
            "setlocal EnableDelayedExpansion\r\n"
            "set F=pf1.txt\r\n"
            "echo bar1| more > !F!\r\n"
            "type pf1.txt\r\n"
            "del pf1.txt\r\n"
            "echo bar2| (more > !F!)\r\n"
            "endlocal\r\n"
            "if exist !F! (echo LIT_OK & del !F!)\r\n");
        CHECK(batch("chainpipe.cmd", "") == 0 &&
              !strcmp(out, "V=keep\r\nc4:[c3:[c2:[c1,c2],c3],c4]\r\na \r\na \r\nbar1\r\n\r\nLIT_OK \r\n"));

        /* >64 KiB output in for /f 'command' (must not deadlock on temp-file capture) */
        {
            char *big = (char *)HeapAlloc(GetProcessHeap(), 0, 80000);
            CHECK(big != NULL);
            size_t pos = 0;
            for (int k = 0; k < 1000; k++) {
                int n = snprintf(big + pos, 80000 - pos, "LINE_%04d_XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX\r\n", k);
                pos += (size_t)n;
            }
            write_file("bigfor.txt", big, pos);
            HeapFree(GetProcessHeap(), 0, big);
            put("bigfor.cmd",
                "@echo off\r\n"
                "set N=0\r\n"
                "for /f %%i in ('type bigfor.txt') do set /a N+=1\r\n"
                "echo N=%N%\r\n");
            CHECK(batch("bigfor.cmd", "") == 0 && !strcmp(out, "N=1000\r\n"));
            DeleteFileA("bigfor.txt");
        }

        /* Speed regression: 40 nested cmd /c + 10 pipes must complete rapidly (<5s) */
        put("fast.cmd",
            "@echo off\r\n"
            "for /l %%i in (1,1,40) do cmd /c echo x >nul\r\n"
            "for /l %%i in (1,1,10) do (echo a| echo b >nul)\r\n"
            "echo FAST_DONE\r\n");
        DWORD t0 = GetTickCount();
        CHECK(batch("fast.cmd", "") == 0 && !strcmp(out, "FAST_DONE\r\n"));
        CHECK(GetTickCount() - t0 < 5000);
    }

    /* 2. cmd /c switch scanning, quote stripping, call & delimiter tokenizing, %* */
    {
        put("say.bat", "@echo 0\r\n");
        put("say one.bat", "@echo 1\r\n");
        put("saytwo.bat", "@echo 2\r\n");
        put("say (3).bat", "@echo 3\r\n");
        put("say .bat", "@echo 4\r\n");
        put("bazbaz(5).bat", "@echo 5\r\n");
        put("tell.bat", "@echo 0:%0,1:%1,2:%2,All:'%*'\r\n");
        put("cmdline_chk.cmd",
            "@echo off\r\n"
            "cmd /csay one\r\n"
            "cmd \"/c\"say one\r\n"
            "cmd ignoreme/c say one\r\n"
            "cmd abc \"def ghi/c say one\"\r\n"
            "cmd /qq/c say one\r\n"
            "cmd /q \"xyz /c say\"\r\n"
            "cmd /c \"say (3)\"\r\n"
            "cmd /c \"bazbaz(5).bat\" 2>nul || echo BAZ_FAIL\r\n"
            "cmd /c \"say\"\" one\"\r\n"
            "call \"say\"\" one\"\r\n"
            "call say\" one\"\r\n"
            "call s\"aytwo\r\n"
            "call say\" \"(3)\r\n"
            "call say(\r\n"
            "call;tell 1 2\r\n"
            "==call==tell==1==2\r\n"
            "call tell(12;34)\r\n");
        CHECK(batch("cmdline_chk.cmd", "") == 0 &&
              !strcmp(out,
                  "0\r\n0\r\n0\r\n0\r\n0\r\n0\r\n3\r\nBAZ_FAIL\r\n0\r\n1\r\n1\r\n2\r\n4\r\n0\r\n"
                  "0:tell,1:1,2:2,All:'1 2'\r\n"
                  "0:tell,1:1,2:2,All:'==1==2'\r\n"
                  "0:tell,1:(12,2:34),All:'(12;34)'\r\n"));
    }

    /* 3. .bat vs .cmd ERRORLEVEL, LastRetCode (&&/|| vs &), call return codes, start /b /wait */
    {
        put("el_bat.bat",
            "@echo off\r\n"
            "setlocal EnableDelayedExpansion\r\n"
            "call :se 666 & (set Z=1 && echo S1 !errorlevel!)\r\n"
            "call :se 666 & (echo x >> h:\\no\\such\\path.txt && echo OK || echo R1 !errorlevel!)\r\n"
            "call :se 666 & echo x >> h:\\no\\such\\path.txt & echo R2 !errorlevel!\r\n"
            "call :se 666 & (rmdir no_such_dir 2>nul && echo OK || echo RD1 !errorlevel!)\r\n"
            "call :se 666 & rmdir no_such_dir 2>nul & echo RD2 !errorlevel!\r\n"
            "call :se 666 & (rmdir @:\\bad\\dir 2>nul && echo OK || echo RD3 !errorlevel!)\r\n"
            "call :se 666 & (popd && echo OK || echo PD1 !errorlevel!)\r\n"
            "call :se 666 & popd & echo PD2 !errorlevel!\r\n"
            "call :se 666 & (start \"\" /B /WAIT cmd /c \"exit /b 1024\" && echo ST !errorlevel!)\r\n"
            "call :se 666 & (start \"\" /foobar 2>nul && echo OK || echo STB !errorlevel!)\r\n"
            "call :se 666 & (setlocal foobar 2>nul && echo OK || echo SL !errorlevel!)\r\n"
            "call :se 666 & (set /Q 2>nul && echo OK || echo SQ !errorlevel!)\r\n"
            "call :se 666 & (set S >nul 2>nul && echo OK || echo SS !errorlevel!)\r\n"
            "call :se 666 & (mkdir NUL >nul 2>nul && echo MN !errorlevel!)\r\n"
            "call :se 666 & (erase no\\such\\dir\\f.txt 2>nul && echo OK || echo ED !errorlevel!)\r\n"
            "call :se 666 & (call ) & echo CE !errorlevel!\r\n"
            "goto :eof\r\n"
            ":se\r\n"
            "exit /b %1\r\n");
        CHECK(batch("el_bat.bat", "") == 0 &&
              !strcmp(out,
                  "S1 666\r\nR1 1\r\nR2 666\r\nRD1 2\r\nRD2 666\r\nRD3 3\r\nPD1 1\r\nPD2 666\r\n"
                  "ST 1024\r\nSTB 1\r\nSL 1\r\nSQ 1\r\nSS 1\r\nMN 0\r\nED 1\r\nCE 0\r\n"));

        put("el_cmd.cmd",
            "@echo off\r\n"
            "setlocal EnableDelayedExpansion\r\n"
            "call :se 666 & (set Z=1 && echo C1 !errorlevel!)\r\n"
            "call :se 666 & (path >nul && echo C2 !errorlevel!)\r\n"
            "call :se 666 & (assoc >nul && echo C3 !errorlevel!)\r\n"
            "call :se 666 & (ftype >nul && echo C4 !errorlevel!)\r\n"
            "goto :eof\r\n"
            ":se\r\n"
            "exit /b %1\r\n");
        CHECK(batch("el_cmd.cmd", "") == 0 &&
              !strcmp(out, "C1 0\r\nC2 0\r\nC3 0\r\nC4 0\r\n"));

        /* call return code (foobarSEL vs foobarF2) & pipe missing path-qualified program aborts with 255 */
        put("fsel.bat", "@rmdir no_dir_xyz 2>nul\r\n@title ok\r\n");
        put("ff2.bat", "@rmdir no_dir_xyz 2>nul\r\n");
        put("pipe_abort.bat", "@( echo | I\\dont\\exist.exe )\r\n@echo SHOULD_NOT_RUN\r\n");
        put("call_rc.bat",
            "@echo off\r\n"
            "setlocal EnableDelayedExpansion\r\n"
            "call :se 666 & (call fsel.bat && echo OK || echo SEL !errorlevel!)\r\n"
            "call :se 666 & (call ff2.bat && echo OK || echo F2 !errorlevel!)\r\n"
            "cmd /q /c \"call pipe_abort.bat\" 2>nul || echo PA !errorlevel!\r\n"
            "goto :eof\r\n"
            ":se\r\n"
            "exit /b %1\r\n");
        CHECK(batch("call_rc.bat", "") == 255 && !strcmp(out, "SEL 666\r\nF2 2\r\nPA 255\r\n"));
    }

    /* 4. call :label 2nd %-expansion, %~0 vs %~f0, %~1 outer-quote strip, %var:~bad%, leading & shadowed redirs */
    {
        put("exp_redir.cmd",
            "@echo off\r\n"
            "set X=hello\r\n"
            "call :chk X hello\r\n"
            "call :sub0 \"a\"\"b\"\r\n"
            "set V=qwerty\r\n"
            "echo '%V:~2a,2%' '%V:~2,2%'\r\n"
            ">rlead.txt (echo LEAD_OK)\r\n"
            "type rlead.txt\r\n"
            "del rlead.txt\r\n"
            "1>rshadow_out 2>rshadow_err 1<&2 echo SHAD_OK\r\n"
            "if not exist rshadow_out echo NO_OUT\r\n"
            "type rshadow_err\r\n"
            "del rshadow_err\r\n"
            "goto :eof\r\n"
            ":chk\r\n"
            "call :exec set R=%%%1%%\r\n"
            "if \"%R%\"==\"%2\" echo CHK_OK\r\n"
            "goto :eof\r\n"
            ":exec\r\n"
            "%*\r\n"
            "goto :eof\r\n"
            ":sub0\r\n"
            "echo [%~0][%~1]\r\n"
            "goto :eof\r\n");
        CHECK(batch("exp_redir.cmd", "") == 0 &&
              !strcmp(out, "CHK_OK\r\n[:sub0][a\"\"b]\r\n'V:~2a,2' 'er'\r\nLEAD_OK\r\nNO_OUT\r\nSHAD_OK\r\n"));
    }

    /* 5. if ... else chaining, octal/hex/locale comparison, invalid errorlevel arg */
    {
        put("if_chk.cmd",
            "@echo off\r\n"
            "if 1==1 if 2==2 if 3==0 (echo b1) else (echo b2) else echo b3\r\n"
            "if 1==1 if 2==0 if 3==3 (echo c1) else (echo c2) else echo c3\r\n"
            "if 1==0 echo j1|(echo j2) else echo j3\r\n"
            "if 1==0 (echo o1) else echo o2&&echo o3\r\n"
            "if 010 EQU 8 echo OCT_OK\r\n"
            "if 0x10 EQU 16 echo HEX_OK\r\n"
            "if b LSS B echo LOC_OK\r\n"
            "call :se 1\r\n"
            "if errorlevel 0x1 echo BAD_HEX1\r\n"
            "if not errorlevel 0x1 echo BAD_HEX2\r\n"
            "if errorlevel 1a echo BAD_INV1\r\n"
            "if not errorlevel 1a echo BAD_INV2\r\n"
            "goto :eof\r\n"
            ":se\r\n"
            "exit /b %1\r\n");
        CHECK(batch("if_chk.cmd", "") == 1 &&
              !strcmp(out, "b2\r\nc3\r\nj3\r\no2\r\no3\r\nOCT_OK\r\nHEX_OK\r\nLOC_OK\r\n"));
    }

    /* 6. set /p prompt space, choice, dir /O + DIRCMD, copy /a /b & nul & move */
    {
        CHECK(cmd_in("\"set /p P=prompt & echo !P!\"", "\r\n") == 1 && !strcmp(out, "prompt !P!\r\n"));
        CHECK(cmd("choice /C:ABC /M \"Pick\" /D B /T:0") == 2 && !strcmp(out, "Pick [A,B,C]?B\r\n"));
        CHECK(cmd("choice /C abcABC /CS /D:A /T:0") == 4 && !strcmp(out, "[a,b,c,A,B,C]?A\r\n"));
        CHECK(cmd("choice /C ABC /N /D C /T:0") == 3 && !strcmp(out, "C\r\n"));

        put("dir_o.cmd",
            "@echo off\r\n"
            "mkdir diro & cd diro\r\n"
            "echo AAA>a1.aa\r\n"
            "mkdir a1.ab\r\n"
            "echo A>a1.ac\r\n"
            "echo AA>a2.aa\r\n"
            "mkdir a2.ac\r\n"
            "dir /B /O:G-N\r\n"
            "set DIRCMD=/O:G-E-N\r\n"
            "dir /B\r\n"
            "set DIRCMD=\r\n"
            "cd .. & rd /s /q diro\r\n");
        CHECK(batch("dir_o.cmd", "") == 0 &&
              !strcmp(out, "a2.ac\r\na1.ab\r\na2.aa\r\na1.ac\r\na1.aa\r\na2.ac\r\na1.ab\r\na1.ac\r\na2.aa\r\na1.aa\r\n"));

        /* copy /a /b Ctrl-Z, copy nul, copy a+b /y b, copy /-y <NUL, move file/dir */
        put("copymove.cmd",
            "@echo off\r\n"
            "mkdir cm & cd cm\r\n"
            "copy nul empty.txt >nul\r\n"
            "if exist empty.txt echo EMP_OK\r\n"
            "echo 1234>f1.txt\r\n"
            "echo 56789>f2.txt\r\n"
            "copy /a f1.txt f1e.txt >nul\r\n"
            "copy /a f2.txt f2e.txt >nul\r\n"
            "copy /a f1e.txt+f2e.txt out_a.txt >nul\r\n"
            "copy /b f1e.txt+f2e.txt out_b.txt >nul\r\n"
            "copy f1e.txt /b + f2e.txt /a out_m.txt /b >nul\r\n"
            "copy /b f1.txt+f2.txt /y f2.txt >nul\r\n"
            "type f2.txt\r\n"
            "copy f1.txt empty.txt /-y >nul <nul || echo NO_OW\r\n"
            "mkdir sub & copy f1.txt+nul sub\\ >nul\r\n"
            "if exist sub\\f1.txt echo SUB_OK\r\n"
            "move /y f1.txt f1.txt >nul && echo MV_SELF_F\r\n"
            "mkdir dsrc & echo z>dsrc\\z.txt\r\n"
            "move dsrc sub >nul && if exist sub\\dsrc\\z.txt echo MV_DIR_OK\r\n"
            "cd ..\r\n");
        CHECK(batch("copymove.cmd", "") == 0 &&
              !strcmp(out, "EMP_OK\r\n1234\r\nNO_OW\r\nSUB_OK\r\nMV_SELF_F\r\nMV_DIR_OK\r\n"));
        /* f1.txt = "1234\r\n" (6B), f2.txt = "56789\r\n" (7B) => f1e=7B, f2e=8B
         * out_a = 6 + 7 + 1(EOF) = 14B; out_b = 7 + 8 = 15B; out_m = 7 + 7 = 14B */
        CHECK(file_size_of("cm\\f1e.txt") == 7);
        CHECK(file_size_of("cm\\f2e.txt") == 8);
        CHECK(file_size_of("cm\\out_a.txt") == 14);
        CHECK(file_size_of("cm\\out_b.txt") == 15);
        CHECK(file_size_of("cm\\out_m.txt") == 14);
        CHECK(file_size_of("cm\\sub\\f1.txt") == 7);
        cmd("\"rd /s /q cm\"");
    }

    /* 7. set /a spaced compound ops & negative shifts, for /f tokens= & %^X, self-deleting batch */
    {
        put("seta_for.cmd",
            "@echo off\r\n"
            "set A=4\r\n"
            "set /a A + = \"6 < < 7\"\r\n"
            "set /a B=1 ^<^< -2\r\n"
            "set /a C=-9 ^>^> -2\r\n"
            "echo A=%A% B=%B% C=%C%\r\n"
            "(for /f \"tokens=1,2*,4\" %%i in (\"a b c d\") do echo BAD) 2>nul || echo TOK_STAR_ERR\r\n"
            "(for /f \"tokens=1-32\" %%i in (\"a b c d\") do echo BAD) 2>nul || echo TOK_32_ERR\r\n"
            "for /f \"tokens=1,2,1*\" %%i in (\"a b c d\") do echo [%%i][%%j][%%k][%%l][%%m]\r\n"
            "for /f \"tokens=1-10\" %%U in (\"1 2 3 4 5 6 7 8 9 0\") do echo ^[=%%^[ ^\\=%%^\\ ^]=%%^] ^^=%%^^\r\n"
            "echo del selfdel.bat > selfdel.bat\r\n"
            "echo echo MUST_NOT_PRINT >> selfdel.bat\r\n"
            "call selfdel.bat 2>nul\r\n"
            "echo AFTER_DEL\r\n");
        CHECK(batch("seta_for.cmd", "") == 0 &&
              !strcmp(out,
                  "A=772 B=0 C=-1\r\n"
                  "TOK_STAR_ERR\r\n"
                  "TOK_32_ERR\r\n"
                  "[a][b][][][%m]\r\n"
                  "[=7 \\=8 ]=9 ^=0\r\n"
                  "AFTER_DEL\r\n"));
        (void)buf;
    }

    /* 8. Review-BB regression pins: builtin/switch pipes, nested %CMDCMDLINE%, for+ext pipe,
     *    for /f tokens= 64-bit/garbage/empty/reverse-range, copy locked concat source,
     *    var_value LONG_MAX substring clamp, standalone call :missing_label errorlevel */
    {
        /* Builtin+switch in pipe must NOT trigger missing-path 255 abort */
        put("rev_pipe.cmd",
            "@echo off\r\n"
            "echo/hello| more\r\n"
            "mkdir dp & echo x>dp\\only.txt\r\n"
            "dir/b dp| more\r\n"
            "rd /s /q dp\r\n");
        CHECK(batch("rev_pipe.cmd", "") == 0 &&
              !strcmp(out, "hello\r\n\r\nonly.txt\r\n\r\n"));

        /* Nested in-proc cmd.exe %CMDCMDLINE% reflects child cmdline, not parent */
        put("rev_cmdline.cmd",
            "@echo off\r\n"
            "cmd /c \"echo %%CMDCMDLINE%%\"\r\n");
        CHECK(batch("rev_cmdline.cmd", "") == 0 &&
              strstr(out, "echo %CMDCMDLINE%") != NULL &&
              strstr(out, "rev_cmdline.cmd") == NULL);

        /* External .exe inside FOR in a pipe must run concurrently via OS pipe (not misclassified) */
        put("rev_for_ext.cmd",
            "@echo off\r\n"
            "(for /l %%i in (1,1,1) do @reg.exe /?)| more\r\n");
        CHECK(batch("rev_for_ext.cmd", "") == 0 && strstr(out, "REG Operation") != NULL);

        /* for /f tokens= 64-bit overflow, trailing junk, multi-dash, empty, and valid reverse range 3-1,5 */
        put("rev_toks.cmd",
            "@echo off\r\n"
            "(for /f \"tokens=4294967297\" %%i in (\"a b c d e\") do echo BAD1) 2>nul || echo OVF_ERR\r\n"
            "(for /f \"tokens=1a\" %%i in (\"a b c d e\") do echo BAD2) 2>nul || echo JUNK_ERR\r\n"
            "(for /f \"tokens=1-2-3\" %%i in (\"a b c d e\") do echo BAD3) 2>nul || echo DASH_ERR\r\n"
            "(for /f \"tokens=\" %%i in (\"a b c d e\") do echo BAD4) 2>nul || echo EMPTY_ERR\r\n"
            "for /f \"tokens=3-1,5\" %%i in (\"a b c d e\") do echo REV=%%i\r\n");
        CHECK(batch("rev_toks.cmd", "") == 1 &&
              !strcmp(out, "OVF_ERR\r\nJUNK_ERR\r\nDASH_ERR\r\nEMPTY_ERR\r\nREV=e\r\n"));

        /* copy concat must fail when a source cannot be opened (locked exclusively) */
        put("lk_a.txt", "AAA");
        put("lk_b.txt", "BBB");
        {
            HANDLE hlock = CreateFileA("lk_b.txt", GENERIC_READ | GENERIC_WRITE, 0 /* no sharing */,
                                       NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            CHECK(hlock != INVALID_HANDLE_VALUE);
            int crc = cmd("copy /b lk_a.txt+lk_b.txt lk_out.txt");
            CloseHandle(hlock);
            CHECK(crc != 0);
            DeleteFileA("lk_a.txt"); DeleteFileA("lk_b.txt"); DeleteFileA("lk_out.txt");
        }

        /* var_value huge substring len (no signed overflow UB) & standalone call :missing_label errorlevel */
        put("rev_misc.cmd",
            "@echo off\r\n"
            "set V=abcdef\r\n"
            "echo SUB=%V:~1,999999999999999999999%\r\n"
            "call :no_such_label_xyz 2>nul\r\n"
            "echo MISS_EL=%ERRORLEVEL%\r\n"
            "cmd /v:on /c \"call :outside_lbl 2>nul & echo OUT_EL=!ERRORLEVEL!\"\r\n");
        CHECK(batch("rev_misc.cmd", "") == 1 &&
              !strcmp(out, "SUB=bcdef\r\nMISS_EL=1\r\nOUT_EL=1\r\n"));
    }

    SetCurrentDirectoryA(tmp);
    snprintf(cmdbuf, sizeof cmdbuf, "C:\\windows\\system32\\cmd.exe /c \"rd /s /q \"%s\"\"", dir);
    run(cmdbuf);
    CHECK(GetFileAttributesA(dir) == INVALID_FILE_ATTRIBUTES);

    if (!fails) printf("TEST_WAVE_BB_CMD_1439 OK\n");
    return fails != 0;
}
