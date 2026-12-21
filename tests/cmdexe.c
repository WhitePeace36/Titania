/* The builtin cmd.exe (src/cmd_exe.cpp): cmd /c command lines and batch files as winetricks and installers use them
 * (echo, set, if, goto, call, exit /b, %-expansion with %~dp0, for and for /f, file commands, start, ver, chcp,
 * redirection, pipes, && || &, programs through PATH/PATHEXT), CreateProcess of a .bat file, and the errors of what
 * is not there. Before, there was no cmd.exe ("wine cmd /c echo %AppData%" failed in winetricks). */
#include "cli_run.h"

static char dir[MAX_PATH];
static char cmdbuf[8192];
static int cmd(const char *line)
{
    snprintf(cmdbuf, sizeof cmdbuf, "C:\\windows\\system32\\cmd.exe /c %s", line);
    return run(cmdbuf);
}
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

int main(void)
{
    char tmp[MAX_PATH], buf[4096], exp[4096];
    setvbuf(stdout, NULL, _IONBF, 0);
    GetTempPathA(sizeof tmp, tmp);
    snprintf(dir, sizeof dir, "%scmdtest", tmp);
    CreateDirectoryA(dir, NULL);
    SetCurrentDirectoryA(dir);
    CHECK(GetFileAttributesA("C:\\windows\\SysWOW64\\cmd.exe") != INVALID_FILE_ATTRIBUTES);
    GetEnvironmentVariableA("ComSpec", buf, sizeof buf);
    CHECK(!_stricmp(buf, "C:\\windows\\system32\\cmd.exe"));

    /* winetricks' probes */
    GetEnvironmentVariableA("APPDATA", buf, sizeof buf);
    snprintf(exp, sizeof exp, "%s\r\n", buf);
    CHECK(cmd("\"chcp 65001 > nul & echo %AppData%\"") == 0 && !strcmp(out, exp));
    CHECK(cmd("echo init") == 0 && !strcmp(out, "init\r\n"));
    CHECK(cmd("ver") == 0 && !strncmp(out, "\r\nMicrosoft Windows [Version 10.", 32));
    CHECK(cmd("echo %UndefinedVar%") == 0 && !strcmp(out, "%UndefinedVar%\r\n"));   /* the command line keeps it */

    /* echo forms, &&, ||, & */
    CHECK(cmd("echo.") == 0 && !strcmp(out, "\r\n"));
    CHECK(cmd("echo a& echo b") == 0 && !strcmp(out, "a\r\nb\r\n"));
    CHECK(cmd("echo a ^& b") == 0 && !strcmp(out, "a & b\r\n"));
    CHECK(cmd("nosuchprogram && echo yes || echo no") == 9009 && !strcmp(out, "no\r\n") &&
          strstr(err, "'nosuchprogram' is not recognized as an internal or external command"));
    CHECK(cmd("cd && echo yes") == 0 && strstr(out, "cmdtest\r\nyes\r\n"));
    CHECK(cmd("exit 7") == 7);
    CHECK(cmd("\"exit /b 3\"") == 3);

    /* redirection: > >> < 2>&1, nul; pipes */
    /* the blank before & belongs to the echo, as on Windows */
    CHECK(cmd("\"echo one> r.txt & echo two>>r.txt& type r.txt\"") == 0 && !strcmp(out, "one \r\ntwo\r\n"));
    CHECK(cmd("\"(echo x& echo y) > r2.txt\"") == 0 && read_file("r2.txt", buf, sizeof buf) && !strcmp(buf, "x\r\ny\r\n"));
    CHECK(cmd("\"nosuch 2>&1 >nul\"") == 9009 && strstr(out, "is not recognized") && !err[0]);
    CHECK(cmd("\"nosuch >r3.txt 2>&1\"") == 9009 && !out[0] && read_file("r3.txt", buf, sizeof buf) && strstr(buf, "is not recognized"));
    put("in.bat", "@set /p v=<r.txt\r\n@echo got %v%\r\n");
    CHECK(batch("in.bat", "") == 0 && !strcmp(out, "got one \r\n"));
    put("pipe.bat", "@set /p z=\r\n@echo [%z%]\r\n");
    CHECK(cmd("\"echo hello | pipe.bat\"") == 0 && !strcmp(out, "[hello ]\r\n"));
    CHECK(cmd("\"echo abc | more2\"") == 9009);
    /* regression: right side of a pipe exiting early must deliver ERROR_BROKEN_PIPE to the left side
     * instead of deadlocking once the pipe buffer fills (leaked inheritable read handle) */
    {
        char big[131072];
        memset(big, 'X', sizeof big);
        for (size_t i = 63; i < sizeof big; i += 64) big[i] = '\n';
        char bigp[MAX_PATH];
        snprintf(bigp, sizeof bigp, "%s\\bigpipe.txt", dir);
        write_file(bigp, big, sizeof big);
        DWORD t0 = GetTickCount();
        CHECK(cmd("\"type bigpipe.txt | exit /b 0\"") == 0);
        CHECK(GetTickCount() - t0 < 5000);
        DeleteFileA(bigp);
    }

    /* programs through PATH and PATHEXT, their exit codes; CreateProcess of a .bat */
    CHECK(cmd("reg query HKCU\\Software\\NoSuchKeyAtAll") == 1);
    CHECK(cmd("reg.exe /?") == 0 && strstr(out, "REG Operation"));
    put("exit5.bat", "@exit /b 5\r\n");
    CHECK(run("exit5.bat") == 5);
    snprintf(cmdbuf, sizeof cmdbuf, "\"%s\\exit5.bat\" x", dir);
    CHECK(run(cmdbuf) == 5);
    CHECK(cmd("exit5") == 5);

    /* a batch file: echo on by default, @echo off, arguments, %~dp0, labels, goto, call, if, set, for */
    put("echoon.bat", "echo hi\r\n");
    snprintf(exp, sizeof exp, "\r\n%s>echo hi \r\nhi\r\n", dir);
    CHECK(batch("echoon.bat", "") == 0 && !strcmp(out, exp));
    put("t.bat",
        "@echo off\r\n"
        "echo args [%1] [%~2] [%*] [%~n0%~x0]\r\n"
        "echo dp0 %~dp0\r\n"
        "set X=val ue\r\n"
        "if \"%X%\"==\"val ue\" echo eq\r\n"
        "if /i \"%X%\" NEQ \"VAL UE\" (echo neq) else (echo ieq)\r\n"
        "if not defined NOPE echo undef\r\n"
        "if exist t.bat echo exists\r\n"
        "if 10 GTR 9 echo numeric\r\n"
        "call :sub one two\r\n"
        "echo after sub %ERRORLEVEL%\r\n"
        "if errorlevel 4 echo el4\r\n"
        "if errorlevel 5 echo el5\r\n"
        "goto skip\r\n"
        "echo not here\r\n"
        ":skip\r\n"
        "set /a N=(3+4)*2, M=N%%5\r\n"
        "echo math %N% %M%\r\n"
        "for %%i in (a b,c) do echo item %%i\r\n"
        "for /l %%i in (1,2,5) do echo n%%i\r\n"
        "for /f \"tokens=1,3 delims=,\" %%a in (\"x,y,z\") do echo tok %%a %%b\r\n"
        "for /f \"usebackq tokens=2*\" %%a in (`echo p q r s`) do echo cmdout %%a [%%b]\r\n"
        "(\r\n"
        "  echo block1\r\n"
        "  echo block2\r\n"
        ")\r\n"
        "setlocal enabledelayedexpansion\r\n"
        "set L=0\r\n"
        "for %%i in (1 2 3) do set /a L+=%%i >nul & echo L=!L!\r\n"
        "endlocal\r\n"
        "echo restored [%L%]\r\n"
        "echo %X:val=VAL% %X:~1,3%\r\n"
        "call t2.bat back\r\n"
        "echo returned\r\n"
        "exit /b 2\r\n"
        ":sub\r\n"
        "echo sub %1 %2\r\n"
        "exit /b 4\r\n");
    put("t2.bat", "@echo in t2 %1\r\n");
    /* another batch file without call: the first one does not go on */
    put("chain.bat", "@t2.bat chained\r\n@echo not reached\r\n");
    CHECK(batch("chain.bat", "") == 0 && !strcmp(out, "in t2 chained\r\n"));
    snprintf(exp, sizeof exp,
             "args [\"a b\"] [c] [\"a b\" \"c\"] [t.bat]\r\n"
             "dp0 %s\\\r\n"
             "eq\r\nieq\r\nundef\r\nexists\r\nnumeric\r\n"
             "sub one two\r\nafter sub 4\r\nel4\r\n"
             "math 14 4\r\n"
             "item a\r\nitem b\r\nitem c\r\n"
             "n1\r\nn3\r\nn5\r\n"
             "tok x z\r\n"
             "cmdout q [r s]\r\n"
             "block1\r\nblock2\r\n"
             "L=1\r\nL=3\r\nL=6\r\n"
             "restored []\r\n"
             "VAL ue al \r\n"
             "in t2 back\r\nreturned\r\n", dir);
    CHECK(batch("t.bat", "\"a b\" \"c\"") == 2 && !strcmp(out, exp));
    if (strcmp(out, exp)) printf("got:\n%s\nerr:\n%s\n", out, err);

    /* file commands */
    put("f.bat",
        "@echo off\r\n"
        "mkdir sub\\deep\r\n"
        "if exist sub\\deep echo made\r\n"
        "echo data> sub\\a.txt\r\n"
        "copy sub\\a.txt sub\\deep\\b.txt >nul\r\n"
        "type sub\\deep\\b.txt\r\n"
        "move sub\\a.txt sub\\c.txt >nul\r\n"
        "if not exist sub\\a.txt if exist sub\\c.txt echo moved\r\n"
        "for /f \"delims=\" %%l in (sub\\c.txt) do echo line %%l\r\n"
        "for %%f in (sub\\*.txt) do echo found %%~nxf\r\n"
        "del sub\\c.txt\r\n"
        "if not exist sub\\c.txt echo deleted\r\n"
        "del sub\\nothing.txt\r\n"
        "cd sub\r\n"
        "echo in %CD:~-3%\r\n"
        "cd ..\r\n"
        "rmdir sub\r\n"
        "if exist sub echo still there\r\n"
        "rmdir /s /q sub\r\n"
        "if not exist sub echo removed\r\n"
        "dir /b f.bat\r\n");
    CHECK(batch("f.bat", "") == 0 &&
          !strcmp(out, "made\r\ndata\r\nmoved\r\nline data\r\nfound c.txt\r\ndeleted\r\nin sub\r\nstill there\r\nremoved\r\nf.bat\r\n"));
    CHECK(strstr(err, "Could Not Find") && strstr(err, "The directory is not empty."));

    /* set /a: INT_MIN / -1 wraps, % -1 is 0 (bug: SIGFPE killed cmd.exe) */
    put("div.bat", "@set /a A=0x80000000 / -1\r\n@set /a B=0x80000000 %% -1\r\n@set /a C=0x80000000\r\n@set /a C/=-1\r\n@echo %A% %B% %C%\r\n");
    CHECK(batch("div.bat", "") == 0 && !strcmp(out, "-2147483648 0 -2147483648\r\n"));
    /* endless call recursion: Windows' message, the batch aborted (bug: the stack overflowed, cmd.exe crashed) */
    put("deep.bat", "@echo off\r\n:a\r\ncall :a\r\n");
    batch("deep.bat", "");
    CHECK(strstr(err, "B A T C H   R E C U R S I O N  exceeds STACK limits") && strstr(err, "A B O R T E D"));
    /* a batch file restarting itself without call replaces itself (bug: native recursion, a crash after a few
     * thousand restarts) */
    put("again.bat", "@set /a AGAINN+=1\r\n@if %AGAINN% lss 3000 again.bat\r\n@echo done %AGAINN%\r\n");
    CHECK(batch("again.bat", "") == 0 && !strcmp(out, "done 3000\r\n"));
    /* setlocal stops at 32 levels per batch file, as Windows */
    put("sl.bat", "@for /l %%i in (1,1,34) do @setlocal\r\n@echo end\r\n");
    batch("sl.bat", "");
    CHECK(!strcmp(out, "end\r\n") && strstr(err, "Maximum setlocal recursion level reached."));
    /* for /l runs one value at a time (bug: the whole range was listed first: 2^31 strings) */
    put("forl.bat", "@for /l %%i in (0,1,2147483647) do @if %%i==3 exit /b 7\r\n");
    CHECK(batch("forl.bat", "") == 7);
    /* %RANDOM% differs between cmd.exe processes (bug: unseeded, the same sequence in each) */
    char r1[64];
    CHECK(cmd("\"echo %RANDOM%-%RANDOM%-%RANDOM%\"") == 0);
    snprintf(r1, sizeof r1, "%s", out);
    CHECK(cmd("\"echo %RANDOM%-%RANDOM%-%RANDOM%\"") == 0 && strcmp(r1, out));
    /* an unterminated "program runs that program (bug: its last character was cut) */
    CHECK(cmd("\"\"exit5.bat\"") == 5);

    /* rd /s, del /s, for /r and dir /s do not enter a directory symlink (bug: rd /s emptied its target, which can be
     * any host directory): the link goes, the target and its files stay */
    CreateDirectoryA("outside", NULL); put("outside\\o.txt", "o");
    CreateDirectoryA("tree", NULL); put("tree\\t.txt", "t");
    CHECK(CreateSymbolicLinkA("tree\\lnk", "..\\outside", SYMBOLIC_LINK_FLAG_DIRECTORY));
    CHECK(cmd("\"for /r tree %f in (*.txt) do @echo %~nxf\"") == 0 && strstr(out, "t.txt") && !strstr(out, "o.txt"));
    CHECK(cmd("\"dir /b /s tree\\*.txt\"") == 0 && strstr(out, "t.txt") && !strstr(out, "o.txt"));
    CHECK(cmd("\"del /s /q tree\\*.txt\"") == 0 && GetFileAttributesA("tree\\t.txt") == INVALID_FILE_ATTRIBUTES);
    CHECK(GetFileAttributesA("outside\\o.txt") != INVALID_FILE_ATTRIBUTES);
    CHECK(cmd("\"rd /s /q tree\"") == 0 && GetFileAttributesA("tree") == INVALID_FILE_ATTRIBUTES);
    CHECK(GetFileAttributesA("outside\\o.txt") != INVALID_FILE_ATTRIBUTES);
    /* rd /s leaves the read-only attribute of a link's target alone (bug: it cleared it through the link) */
    CreateDirectoryA("tree", NULL);
    CHECK(SetFileAttributesA("outside", FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_READONLY));
    CHECK(CreateSymbolicLinkA("tree\\lnk", "..\\outside", SYMBOLIC_LINK_FLAG_DIRECTORY));
    /* GetFileAttributes gives the link's own attributes, not its target's (Win11: DIRECTORY | REPARSE_POINT) */
    CHECK((GetFileAttributesA("tree\\lnk") & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_READONLY)) == FILE_ATTRIBUTE_REPARSE_POINT);
    CHECK(cmd("\"rd /s /q tree\"") == 0 && GetFileAttributesA("tree") == INVALID_FILE_ATTRIBUTES);
    CHECK(GetFileAttributesA("outside") & FILE_ATTRIBUTE_READONLY);
    SetFileAttributesA("outside", FILE_ATTRIBUTE_DIRECTORY);
    CHECK(CreateSymbolicLinkA("lnk2", "outside", SYMBOLIC_LINK_FLAG_DIRECTORY) && cmd("\"rd /s /q lnk2\"") == 0);
    CHECK(GetFileAttributesA("lnk2") == INVALID_FILE_ATTRIBUTES && GetFileAttributesA("outside\\o.txt") != INVALID_FILE_ATTRIBUTES);
    DeleteFileA("outside\\o.txt"); RemoveDirectoryA("outside");

    /* start /wait runs a program and waits; a missing label; syntax errors */
    put("start.bat", "@start /wait exit5.bat\r\n@echo %ERRORLEVEL%\r\n");
    CHECK(batch("start.bat", "") == 5 && !strcmp(out, "5\r\n"));
    put("badlabel.bat", "@goto nowhere\r\n");
    CHECK(batch("badlabel.bat", "") == 1 && strstr(err, "The system cannot find the batch label specified - nowhere"));
    CHECK(cmd("\"if 1==1\"") == 255 && strstr(err, "The syntax of the command is incorrect."));
    CHECK(cmd("dir") == 0 && strstr(out, " Directory of ") && strstr(out, "badlabel.bat\r\n") && strstr(out, " bytes free\r\n"));

    SetCurrentDirectoryA(tmp);
    cmd("\"rmdir /s /q cmdtest\"");
    CHECK(GetFileAttributesA(dir) == INVALID_FILE_ATTRIBUTES);
    if (!fails) printf("CMD OK\n");
    return fails != 0;
}
