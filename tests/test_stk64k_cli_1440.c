/*
 * Dual-arch regression test for SIB-STK64K-27:
 * Builtin Win32 CLI / UI tool readers must keep stack frames < 4 KiB so
 * their main-thread peak committed stack (StackBase - StackLimit) stays
 * bounded and multi-chunk (> 10 KiB) reads work cleanly across 2 KiB buffers:
 *   1. taskschd_engine.cpp: sch_create (schtasks.exe /create /xml)
 *   2. regedit.cpp: cli::read_text_file (C:\Windows\regedit.exe /s)
 *   3. cli_wscript_exe.cpp: cli_wsh::read_script_file & wsh_main (cscript.exe)
 *   4. cli_text_exe.cpp: cli::read_all_handle (find.exe, findstr.exe, fc.exe)
 *   5. redist_ui.cpp: Ui::poll_child & redist_ui_main (titaniasetup.exe)
 */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

struct dbg_ctx {
    HANDLE hProc;
    HANDLE hReady;
    PVOID teb_addr;
    SIZE_T stack_base;
    DWORD exit_code;
    volatile LONG exited;
    char cmd[2048];
    HANDLE in_r, out_w, err_w;
    BOOL started;
    HANDLE hThread;
};

static DWORD WINAPI dbg_thread(void *arg)
{
    struct dbg_ctx *d = (struct dbg_ctx *)arg;
    STARTUPINFOA si;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = d->in_r;
    si.hStdOutput = d->out_w;
    si.hStdError = d->err_w;

    PROCESS_INFORMATION pi;
    memset(&pi, 0, sizeof(pi));
    d->started = CreateProcessA(NULL, d->cmd, NULL, NULL, TRUE,
                                DEBUG_ONLY_THIS_PROCESS, NULL, NULL, &si, &pi);
    CloseHandle(d->in_r);
    CloseHandle(d->out_w);
    CloseHandle(d->err_w);
    if (!d->started) {
        SetEvent(d->hReady);
        return 1;
    }
    d->hProc = pi.hProcess;
    d->hThread = pi.hThread;

    ULONGLONG t0 = GetTickCount64();
    for (;;) {
        DEBUG_EVENT ev;
        if (!WaitForDebugEvent(&ev, 500)) {
            if (GetTickCount64() - t0 > 15000) {
                TerminateProcess(d->hProc, 0xDEAD0003u);
                break;
            }
            continue;
        }
        DWORD cont = DBG_CONTINUE;
        if (ev.dwDebugEventCode == CREATE_PROCESS_DEBUG_EVENT) {
            d->teb_addr = ev.u.CreateProcessInfo.lpThreadLocalBase;
            if (ev.u.CreateProcessInfo.hFile) CloseHandle(ev.u.CreateProcessInfo.hFile);
            if (d->teb_addr) {
                NT_TIB tib;
                SIZE_T got = 0;
                if (ReadProcessMemory(d->hProc, d->teb_addr, &tib, sizeof(tib), &got) && got == sizeof(tib))
                    d->stack_base = (SIZE_T)tib.StackBase;
            }
            SetEvent(d->hReady);
        } else if (ev.dwDebugEventCode == LOAD_DLL_DEBUG_EVENT) {
            if (ev.u.LoadDll.hFile) CloseHandle(ev.u.LoadDll.hFile);
        } else if (ev.dwDebugEventCode == EXCEPTION_DEBUG_EVENT) {
            if (ev.u.Exception.ExceptionRecord.ExceptionCode != EXCEPTION_BREAKPOINT)
                cont = DBG_EXCEPTION_NOT_HANDLED;
        } else if (ev.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT) {
            d->exit_code = ev.u.ExitProcess.dwExitCode;
            InterlockedExchange(&d->exited, 1);
            ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, cont);
            break;
        }
        ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, cont);
    }
    SetEvent(d->hReady);
    return 0;
}

static SIZE_T sample_stack_commit(struct dbg_ctx *d)
{
    if (!d->hProc || !d->teb_addr || !d->stack_base) return 0;
    NT_TIB tib;
    SIZE_T got = 0;
    if (!ReadProcessMemory(d->hProc, d->teb_addr, &tib, sizeof(tib), &got) || got != sizeof(tib))
        return 0;
    SIZE_T lim = (SIZE_T)tib.StackLimit;
    return (d->stack_base > lim) ? (d->stack_base - lim) : 0;
}

struct child_run {
    struct dbg_ctx dbg;
    HANDLE hDbgThr;
    HANDLE in_w, out_r, err_r;
};

static BOOL start_child(struct child_run *r, const char *cmdline)
{
    memset(r, 0, sizeof(*r));
    SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, TRUE };
    CreatePipe(&r->dbg.in_r, &r->in_w, &sa, 0);
    CreatePipe(&r->out_r, &r->dbg.out_w, &sa, 0);
    CreatePipe(&r->err_r, &r->dbg.err_w, &sa, 0);
    SetHandleInformation(r->in_w, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(r->out_r, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(r->err_r, HANDLE_FLAG_INHERIT, 0);
    snprintf(r->dbg.cmd, sizeof(r->dbg.cmd), "%s", cmdline);
    r->dbg.exit_code = 0xDEAD0002u;
    r->dbg.hReady = CreateEventA(NULL, TRUE, FALSE, NULL);
    r->hDbgThr = CreateThread(NULL, 0, dbg_thread, &r->dbg, 0, NULL);
    WaitForSingleObject(r->dbg.hReady, 10000);
    if (!r->dbg.started) {
        CloseHandle(r->in_w); CloseHandle(r->out_r); CloseHandle(r->err_r);
        WaitForSingleObject(r->hDbgThr, 5000);
        CloseHandle(r->hDbgThr); CloseHandle(r->dbg.hReady);
        return FALSE;
    }
    return TRUE;
}

static BOOL read_until(HANDLE h, char *buf, size_t cap, size_t *io_pos, const char *needle)
{
    char tmp[512];
    DWORD nr = 0;
    while (ReadFile(h, tmp, sizeof(tmp), &nr, NULL) && nr > 0) {
        size_t take = (*io_pos + nr < cap) ? nr : (cap - 1 - *io_pos);
        if (take) { memcpy(buf + *io_pos, tmp, take); *io_pos += take; }
        buf[*io_pos] = '\0';
        if (needle && strstr(buf, needle)) return TRUE;
    }
    buf[*io_pos] = '\0';
    return FALSE;
}

static DWORD finish_child(struct child_run *r, char *out_buf, size_t out_cap, size_t *out_pos,
                          char *err_buf, size_t err_cap, size_t *err_pos)
{
    if (r->in_w) { CloseHandle(r->in_w); r->in_w = NULL; }
    if (out_buf && out_cap) {
        size_t p = out_pos ? *out_pos : 0;
        read_until(r->out_r, out_buf, out_cap, &p, NULL);
        if (out_pos) *out_pos = p;
    } else {
        char sink[512]; DWORD nr = 0;
        while (ReadFile(r->out_r, sink, sizeof(sink), &nr, NULL) && nr > 0) {}
    }
    if (err_buf && err_cap) {
        size_t p = err_pos ? *err_pos : 0;
        read_until(r->err_r, err_buf, err_cap, &p, NULL);
        if (err_pos) *err_pos = p;
    } else {
        char sink[512]; DWORD nr = 0;
        while (ReadFile(r->err_r, sink, sizeof(sink), &nr, NULL) && nr > 0) {}
    }
    CloseHandle(r->out_r);
    CloseHandle(r->err_r);
    WaitForSingleObject(r->hDbgThr, 10000);
    WaitForSingleObject(r->dbg.hProc, 5000);
    DWORD rc = r->dbg.exit_code;
    CloseHandle(r->dbg.hThread);
    CloseHandle(r->dbg.hProc);
    CloseHandle(r->hDbgThr);
    CloseHandle(r->dbg.hReady);
    return rc;
}

static void write_file_bytes(const char *path, const void *data, size_t len)
{
    HANDLE h = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "CreateFileA(%s) failed (%lu)", path, GetLastError());
    if (h != INVALID_HANDLE_VALUE) {
        DWORD nw = 0;
        WriteFile(h, data, (DWORD)len, &nw, NULL);
        CloseHandle(h);
    }
}

int main(void)
{
    char tmp[MAX_PATH], base[MAX_PATH], reg_path[MAX_PATH], reg_u16_path[MAX_PATH], cmd[1024];
    static char out[16384], err[8192];
    struct child_run cr;
    DWORD rc;

    GetTempPathA(sizeof(tmp), tmp);
    snprintf(base, sizeof(base), "%sstk64k_cli_1440_%lu", tmp, GetCurrentProcessId());
    CreateDirectoryA(base, NULL);
    SetCurrentDirectoryA(base);

    /* 1. taskschd_engine.cpp: schtasks.exe /create /xml (> 10 KiB XML so buf[2048] loops).
     * First create with /f, then re-create without /f so sch_create pauses in confirm()
     * RIGHT AFTER reading the XML buffer — zero-race TEB StackLimit sample! */
    {
        static char xml[16384];
        int n = snprintf(xml, sizeof(xml),
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\r\n"
            "<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\r\n"
            "  <RegistrationInfo><Description>");
        for (int i = 0; i < 10240 && n + 2 < (int)sizeof(xml); i++)
            xml[n++] = (char)('A' + (i % 26));
        n += snprintf(xml + n, sizeof(xml) - (size_t)n,
            "</Description></RegistrationInfo>\r\n"
            "  <Triggers><TimeTrigger><StartBoundary>2099-01-01T00:00:00</StartBoundary><Enabled>false</Enabled></TimeTrigger></Triggers>\r\n"
            "  <Actions Context=\"Author\"><Exec><Command>cmd.exe</Command><Arguments>/c exit 0</Arguments></Exec></Actions>\r\n"
            "</Task>\r\n");
        write_file_bytes("task.xml", xml, (size_t)n);

        if (start_child(&cr, "C:\\Windows\\System32\\schtasks.exe /create /tn \"\\tt_stk64k_cli_1440\" /xml task.xml /f")) {
            rc = finish_child(&cr, out, sizeof(out), NULL, err, sizeof(err), NULL);
            CHECK(rc == 0, "schtasks seed /create rc=0x%lx err='%s'", rc, err);
        }
        if (start_child(&cr, "C:\\Windows\\System32\\schtasks.exe /create /tn \"\\tt_stk64k_cli_1440\" /xml task.xml")) {
            size_t opos = 0;
            BOOL prompted = read_until(cr.out_r, out, sizeof(out), &opos, "WARNING:");
            SIZE_T commit = sample_stack_commit(&cr.dbg);
            DWORD nw = 0;
            WriteFile(cr.in_w, "y\n", 2, &nw, NULL);
            CloseHandle(cr.in_w); cr.in_w = NULL;
            rc = finish_child(&cr, out, sizeof(out), &opos, err, sizeof(err), NULL);
            CHECK(prompted && rc == 0, "schtasks confirm /create rc=0x%lx out='%s' err='%s'", rc, out, err);
            /* Golden x64 commits 32768 B (0x8000) with 9.9 KiB sch_create; fixed commits <= 28672 B (0x7000). */
            CHECK(commit > 0 && commit <= 0x7000, "schtasks sch_create stack commit=%lu (> 0x7000)", (unsigned long)commit);
        }
        if (start_child(&cr, "C:\\Windows\\System32\\schtasks.exe /delete /tn \"\\tt_stk64k_cli_1440\" /f")) {
            rc = finish_child(&cr, out, sizeof(out), NULL, err, sizeof(err), NULL);
            CHECK(rc == 0, "schtasks /delete rc=0x%lx err='%s'", rc, err);
        }
    }

    /* 2. regedit.cpp: regedit.exe /s (> 10 KiB ANSI & UTF-16LE .reg + named pipe rendezvous) */
    {
        static char reg[16384];
        int n = snprintf(reg, sizeof(reg),
            "REGEDIT4\r\n\r\n"
            "[HKEY_CURRENT_USER\\Software\\TitaniaTest_stk64k_cli_1440]\r\n"
            "; ");
        for (int i = 0; i < 10240 && n + 2 < (int)sizeof(reg); i++)
            reg[n++] = (char)('a' + (i % 26));
        n += snprintf(reg + n, sizeof(reg) - (size_t)n,
            "\r\n\"TailVal\"=\"stk64k_reg_ok\"\r\n");
        snprintf(reg_path, sizeof(reg_path), "%s\\import.reg", base);
        write_file_bytes(reg_path, reg, (size_t)n);

        /* Also write a > 10 KiB UTF-16LE BOM v5 .reg file */
        static char reg_v5_a[8192];
        int n5 = snprintf(reg_v5_a, sizeof(reg_v5_a),
            "Windows Registry Editor Version 5.00\r\n\r\n"
            "[HKEY_CURRENT_USER\\Software\\TitaniaTest_stk64k_cli_1440]\r\n; ");
        for (int i = 0; i < 6000 && n5 + 2 < (int)sizeof(reg_v5_a); i++)
            reg_v5_a[n5++] = (char)('A' + (i % 26));
        n5 += snprintf(reg_v5_a + n5, sizeof(reg_v5_a) - (size_t)n5,
            "\r\n\"U16Tail\"=\"stk64k_u16_ok\"\r\n");
        static WCHAR reg_u16[8192];
        reg_u16[0] = 0xFEFF;
        int wlen = MultiByteToWideChar(CP_ACP, 0, reg_v5_a, n5, reg_u16 + 1, 8190);
        snprintf(reg_u16_path, sizeof(reg_u16_path), "%s\\import_u16.reg", base);
        write_file_bytes(reg_u16_path, reg_u16, (size_t)(wlen + 1) * sizeof(WCHAR));

        char pname[128];
        snprintf(pname, sizeof(pname), "\\\\.\\pipe\\tt_stk64k_reg_%lu", GetCurrentProcessId());
        HANDLE hp = CreateNamedPipeA(pname, PIPE_ACCESS_OUTBOUND, PIPE_TYPE_BYTE | PIPE_WAIT, 1, 4096, 4096, 0, NULL);
        CHECK(hp != INVALID_HANDLE_VALUE, "CreateNamedPipeA failed (%lu)", GetLastError());
        snprintf(cmd, sizeof(cmd), "C:\\Windows\\regedit.exe /s \"%s\" \"%s\" \"%s\"", reg_path, reg_u16_path, pname);
        if (hp != INVALID_HANDLE_VALUE && start_child(&cr, cmd)) {
            BOOL conn = ConnectNamedPipe(hp, NULL) || GetLastError() == ERROR_PIPE_CONNECTED;
            SIZE_T commit = sample_stack_commit(&cr.dbg);
            DWORD nw = 0;
            WriteFile(hp, "REGEDIT4\r\n", 10, &nw, NULL);
            FlushFileBuffers(hp);
            CloseHandle(hp);
            rc = finish_child(&cr, out, sizeof(out), NULL, err, sizeof(err), NULL);
            CHECK(conn && rc == 0, "regedit /s rc=0x%lx err='%s'", rc, err);
            /* Golden x64 commits 36864 B (0x9000) with 8.3 KiB read_text_file; fixed commits <= 32768 B (0x8000). */
            CHECK(commit > 0 && commit <= 0x8000, "regedit read_text_file stack commit=%lu (> 0x8000)", (unsigned long)commit);
        } else if (hp != INVALID_HANDLE_VALUE) {
            CloseHandle(hp);
        }
        HKEY hk = NULL;
        LONG lr = RegOpenKeyExA(HKEY_CURRENT_USER, "Software\\TitaniaTest_stk64k_cli_1440", 0, KEY_READ, &hk);
        CHECK(lr == ERROR_SUCCESS, "RegOpenKeyExA after regedit /s failed (%ld)", lr);
        if (lr == ERROR_SUCCESS) {
            char val[64] = {};
            DWORD vt = 0, vsz = sizeof(val);
            lr = RegQueryValueExA(hk, "TailVal", NULL, &vt, (BYTE *)val, &vsz);
            CHECK(lr == ERROR_SUCCESS && vt == REG_SZ && strcmp(val, "stk64k_reg_ok") == 0,
                  "regedit TailVal mismatch lr=%ld vt=%lu val='%s'", lr, vt, val);
            memset(val, 0, sizeof(val));
            vsz = sizeof(val);
            lr = RegQueryValueExA(hk, "U16Tail", NULL, &vt, (BYTE *)val, &vsz);
            CHECK(lr == ERROR_SUCCESS && vt == REG_SZ && strcmp(val, "stk64k_u16_ok") == 0,
                  "regedit U16Tail mismatch lr=%ld vt=%lu val='%s'", lr, vt, val);
            RegCloseKey(hk);
        }
        RegDeleteKeyA(HKEY_CURRENT_USER, "Software\\TitaniaTest_stk64k_cli_1440");
    }

    /* 3. cli_wscript_exe.cpp: cscript.exe (> 10 KiB script; exercises read_script_file buf[2048]
     * and wsh_main reused path_buf[1024] for ScriptFullName & FullName) */
    {
        static char js[16384];
        int n = snprintf(js, sizeof(js), "// ");
        for (int i = 0; i < 10240 && n + 2 < (int)sizeof(js); i++)
            js[n++] = (char)('0' + (i % 10));
        n += snprintf(js + n, sizeof(js) - (size_t)n,
            "\r\nWScript.Echo(\"WSH_STK64K_READY:\" + WScript.Arguments.Item(0) + \"|\" + WScript.ScriptName + \"|\" + WScript.FullName);\r\n"
            "WScript.StdIn.ReadLine();\r\n"
            "WScript.Quit(7);\r\n");
        write_file_bytes("big.js", js, (size_t)n);
        if (start_child(&cr, "C:\\Windows\\System32\\cscript.exe //nologo big.js token1440")) {
            size_t opos = 0;
            BOOL ready = read_until(cr.out_r, out, sizeof(out), &opos, "WSH_STK64K_READY:token1440|big.js|");
            SIZE_T commit = sample_stack_commit(&cr.dbg);
            DWORD nw = 0;
            WriteFile(cr.in_w, "go\n", 3, &nw, NULL);
            CloseHandle(cr.in_w); cr.in_w = NULL;
            rc = finish_child(&cr, out, sizeof(out), &opos, err, sizeof(err), NULL);
            CHECK(ready && rc == 7 && strstr(out, "cscript.exe") != NULL,
                  "cscript rc=0x%lx out='%s' err='%s'", rc, out, err);
            CHECK(commit > 0 && commit <= 0xC000, "cscript stack commit=%lu (> 0xC000)", (unsigned long)commit);
        }
    }

    /* 4. cli_text_exe.cpp: find.exe, findstr.exe & fc.exe (> 10 KiB input across tmp[2048] chunks) */
    {
        static char txt[16384];
        int n = 0;
        for (int i = 0; i < 200 && n + 64 < (int)sizeof(txt); i++)
            n += snprintf(txt + n, sizeof(txt) - (size_t)n, "STK64K_FIND_LINE_%04d_0123456789abcdef0123456789abcdef\r\n", i);
        n += snprintf(txt + n, sizeof(txt) - (size_t)n, "STK64K_TAIL_MARKER_1440\r\n");
        write_file_bytes("big1.txt", txt, (size_t)n);
        write_file_bytes("big2.txt", txt, (size_t)n);
        char pname[128];
        snprintf(pname, sizeof(pname), "\\\\.\\pipe\\tt_stk64k_find_%lu", GetCurrentProcessId());
        HANDLE hp = CreateNamedPipeA(pname, PIPE_ACCESS_OUTBOUND, PIPE_TYPE_BYTE | PIPE_WAIT, 1, 4096, 4096, 0, NULL);
        snprintf(cmd, sizeof(cmd), "C:\\Windows\\System32\\find.exe \"STK64K_TAIL_MARKER_1440\" big1.txt \"%s\"", pname);
        if (hp != INVALID_HANDLE_VALUE && start_child(&cr, cmd)) {
            BOOL conn = ConnectNamedPipe(hp, NULL) || GetLastError() == ERROR_PIPE_CONNECTED;
            SIZE_T commit = sample_stack_commit(&cr.dbg);
            CloseHandle(hp);
            rc = finish_child(&cr, out, sizeof(out), NULL, err, sizeof(err), NULL);
            CHECK(conn && rc == 0 && strstr(out, "STK64K_TAIL_MARKER_1440") != NULL,
                  "find rc=0x%lx out='%s' err='%s'", rc, out, err);
            CHECK(commit > 0 && commit <= 0x8000, "find read_all_handle stack commit=%lu (> 0x8000)", (unsigned long)commit);
        } else if (hp != INVALID_HANDLE_VALUE) {
            CloseHandle(hp);
        }
        if (start_child(&cr, "C:\\Windows\\System32\\findstr.exe /L STK64K_TAIL_MARKER_1440 big1.txt")) {
            rc = finish_child(&cr, out, sizeof(out), NULL, err, sizeof(err), NULL);
            CHECK(rc == 0 && strstr(out, "STK64K_TAIL_MARKER_1440") != NULL,
                  "findstr rc=0x%lx out='%s' err='%s'", rc, out, err);
        }
        if (start_child(&cr, "C:\\Windows\\System32\\fc.exe big1.txt big2.txt")) {
            rc = finish_child(&cr, out, sizeof(out), NULL, err, sizeof(err), NULL);
            CHECK(rc == 0 && strstr(out, "no differences encountered") != NULL,
                  "fc rc=0x%lx out='%s' err='%s'", rc, out, err);
        }
    }

    /* 5. redist_ui.cpp: titaniasetup.exe (Ui::poll_child & redist_ui_main)
     * Without TITANIA_REDIST_UI_ANSWER, titaniasetup stays in message loop after poll_child()
     * drains the failed offline child and prints "ui: asking: Retry or Cancel". */
    {
        if (start_child(&cr, "C:\\Windows\\System32\\titaniasetup.exe vc2015")) {
            size_t epos = 0;
            BOOL asked = read_until(cr.err_r, err, sizeof(err), &epos, "ui: asking: Retry or Cancel");
            SIZE_T commit = sample_stack_commit(&cr.dbg);
            TerminateProcess(cr.dbg.hProc, 0);
            rc = finish_child(&cr, out, sizeof(out), NULL, err, sizeof(err), &epos);
            CHECK(asked, "titaniasetup did not reach poll_child/ask: err='%s'", err);
            /* Golden x64 commits 110592 B (0x1B000) with 8.3 KiB poll_child + 5.5 KiB redist_ui_main;
             * fixed commits <= 106496 B (0x1A000). */
            CHECK(commit > 0 && commit <= 0x1A000, "titaniasetup stack commit=%lu (> 0x1A000)", (unsigned long)commit);
        }
    }

    /* Cleanup */
    SetCurrentDirectoryA(tmp);
    DeleteFileA(reg_path);
    DeleteFileA(reg_u16_path);

    if (g_fail) {
        fprintf(stderr, "TEST_STK64K_CLI_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_STK64K_CLI_1440 OK\n");
    return 0;
}
