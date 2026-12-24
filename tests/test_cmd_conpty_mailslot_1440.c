/*
 * Regression tests for B35B-CMD-CONPTY-MAILSLOT (6 verified P2s):
 *   1. NCI-1:  cmd /c copy & move onto existing file without console (silent pipe / NUL) overwrites without hanging
 *   2. CTR2-2: cmd set /p =text and set /p "=text" (empty var name prompt-only idiom)
 *   3. SCM-10: ConPTY child without STARTF_USESTDHANDLES gets CONIN$/CONOUT$ std handles even when host has no TTY
 *   4. CTC-2:  0x03 written to ConPTY input delivers CTRL_C_EVENT with ENABLE_PROCESSED_INPUT, raw 0x03 without it
 *   5. SCM-11: ClosePseudoConsole delivers CTRL_CLOSE_EVENT, ends attached processes, and reaches EOF on output pipe
 *   6. PCN-2:  Cross-process & inheritable mailslots (CreateFile, Get/SetMailslotInfo, duplicate collision, EOF)
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE
#define PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE 0x00020016
#endif

typedef void *HPCON_;
typedef HRESULT (WINAPI *fn_CreatePseudoConsole)(COORD, HANDLE, HANDLE, DWORD, HPCON_ *);
typedef void (WINAPI *fn_ClosePseudoConsole)(HPCON_);

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static fn_CreatePseudoConsole pCreatePseudoConsole;
static fn_ClosePseudoConsole pClosePseudoConsole;

static void write_file_str(const char *path, const char *s)
{
    HANDLE h = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "write_file_str(%s) err=%lu", path, GetLastError());
    if (h != INVALID_HANDLE_VALUE) {
        DWORD w = 0;
        WriteFile(h, s, (DWORD)strlen(s), &w, NULL);
        CloseHandle(h);
    }
}

static int read_file_str(const char *path, char *buf, size_t cap)
{
    buf[0] = 0;
    HANDLE h = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return -1;
    DWORD r = 0;
    BOOL ok = ReadFile(h, buf, (DWORD)(cap - 1), &r, NULL);
    CloseHandle(h);
    if (!ok) return -1;
    buf[r] = 0;
    return (int)r;
}

static void drain_pipe(HANDLE h, char *buf, size_t cap, DWORD *got_out)
{
    size_t pos = 0;
    char tmp[512];
    DWORD n = 0;
    while (ReadFile(h, tmp, sizeof(tmp), &n, NULL) && n > 0) {
        size_t take = (pos + n < cap) ? n : (cap - 1 - pos);
        if (take) { memcpy(buf + pos, tmp, take); pos += take; }
    }
    buf[pos] = 0;
    if (got_out) *got_out = (DWORD)pos;
}

/* Run cmd.exe /c <args> with custom stdin (NULL => NUL, or given handle), capturing stdout/stderr.
 * Returns exit code or 0xDEADBEEF on timeout (>2500 ms). */
static DWORD run_cmd(const char *cmdline, const char *cwd, HANDLE h_in,
                     char *out_buf, size_t out_cap, char *err_buf, size_t err_cap)
{
    SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, TRUE };
    HANDLE out_r = NULL, out_w = NULL, err_r = NULL, err_w = NULL, nul_in = INVALID_HANDLE_VALUE;
    CHECK(CreatePipe(&out_r, &out_w, &sa, 0), "CreatePipe out");
    CHECK(CreatePipe(&err_r, &err_w, &sa, 0), "CreatePipe err");
    SetHandleInformation(out_r, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(err_r, HANDLE_FLAG_INHERIT, 0);

    if (!h_in) {
        nul_in = CreateFileA("NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, OPEN_EXISTING, 0, NULL);
        h_in = nul_in;
    }

    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = h_in;
    si.hStdOutput = out_w;
    si.hStdError = err_w;

    char cmd[1024];
    snprintf(cmd, sizeof(cmd), "cmd.exe %s", cmdline);
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, cwd, &si, &pi);
    CloseHandle(out_w);
    CloseHandle(err_w);
    if (nul_in != INVALID_HANDLE_VALUE) CloseHandle(nul_in);
    if (!ok) {
        CloseHandle(out_r);
        CloseHandle(err_r);
        CHECK(0, "CreateProcess(%s) failed err=%lu", cmd, GetLastError());
        return 0xDEAD0001u;
    }

    DWORD wr = WaitForSingleObject(pi.hProcess, 2500);
    DWORD ec = 0xDEADBEEFu;
    if (wr == WAIT_TIMEOUT) {
        TerminateProcess(pi.hProcess, 99);
        WaitForSingleObject(pi.hProcess, 2000);
    } else {
        GetExitCodeProcess(pi.hProcess, &ec);
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    if (out_buf) drain_pipe(out_r, out_buf, out_cap, NULL);
    if (err_buf) drain_pipe(err_r, err_buf, err_cap, NULL);
    CloseHandle(out_r);
    CloseHandle(err_r);
    return ec;
}

/* ============================================================================
 * 1. NCI-1: cmd /c copy & move onto existing file without console
 * ============================================================================ */
static void test_nci1(void)
{
    char dir[MAX_PATH], p[MAX_PATH], p2[MAX_PATH], p3[MAX_PATH], buf[256], out[512], err[512];
    GetTempPathA(sizeof(dir), dir);
    snprintf(dir + strlen(dir), sizeof(dir) - strlen(dir), "nci1_%lu", (unsigned long)GetCurrentProcessId());
    CreateDirectoryA(dir, NULL);

    /* Open silent pipe: write end stays open so any blocking stdin read hangs */
    SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, TRUE };
    HANDLE sp_r = NULL, sp_w = NULL;
    CHECK(CreatePipe(&sp_r, &sp_w, &sa, 0), "CreatePipe silent");
    SetHandleInformation(sp_w, HANDLE_FLAG_INHERIT, 0);

    /* 1a. cmd /c copy A B with open silent pipe -> overwrite without hanging, exit 0 */
    snprintf(p, sizeof(p), "%s\\a.txt", dir);
    snprintf(p2, sizeof(p2), "%s\\b.txt", dir);
    write_file_str(p, "NEW_COPY");
    write_file_str(p2, "OLD_DEST");
    DWORD ec = run_cmd("/c copy a.txt b.txt", dir, sp_r, out, sizeof(out), err, sizeof(err));
    CHECK(ec == 0, "NCI-1 copy silent pipe ec=%lu (0x%lx) out=[%s] err=[%s]", ec, ec, out, err);
    CHECK(read_file_str(p2, buf, sizeof(buf)) == 8 && strcmp(buf, "NEW_COPY") == 0,
          "NCI-1 copy silent pipe content=[%s]", buf);

    /* 1b. cmd /c move M1 M2 with open silent pipe -> overwrite without hanging, exit 0 */
    snprintf(p, sizeof(p), "%s\\m1.txt", dir);
    snprintf(p2, sizeof(p2), "%s\\m2.txt", dir);
    write_file_str(p, "NEW_MOVE");
    write_file_str(p2, "OLD_MOVE");
    ec = run_cmd("/c move m1.txt m2.txt", dir, sp_r, out, sizeof(out), err, sizeof(err));
    CHECK(ec == 0, "NCI-1 move silent pipe ec=%lu (0x%lx) out=[%s] err=[%s]", ec, ec, out, err);
    CHECK(read_file_str(p2, buf, sizeof(buf)) == 8 && strcmp(buf, "NEW_MOVE") == 0,
          "NCI-1 move silent pipe content=[%s]", buf);
    CHECK(GetFileAttributesA(p) == INVALID_FILE_ATTRIBUTES, "NCI-1 move src still exists");

    /* 1c. cmd /c copy /b a+c d (concat onto existing) with open silent pipe -> exit 0 */
    snprintf(p, sizeof(p), "%s\\c.txt", dir);
    snprintf(p3, sizeof(p3), "%s\\d.txt", dir);
    write_file_str(p, "PLUS");
    write_file_str(p3, "OLD_CAT");
    ec = run_cmd("/c copy /b a.txt+c.txt d.txt", dir, sp_r, out, sizeof(out), err, sizeof(err));
    CHECK(ec == 0, "NCI-1 copy a+c silent pipe ec=%lu (0x%lx)", ec, ec);
    CHECK(read_file_str(p3, buf, sizeof(buf)) == 12 && strcmp(buf, "NEW_COPYPLUS") == 0,
          "NCI-1 copy a+c content=[%s]", buf);

    /* 1d. cmd /c copy & move with NUL stdin -> exit 0, overwritten */
    snprintf(p2, sizeof(p2), "%s\\b_nul.txt", dir);
    write_file_str(p2, "OLD_NUL");
    ec = run_cmd("/c copy a.txt b_nul.txt", dir, NULL, out, sizeof(out), err, sizeof(err));
    CHECK(ec == 0 && read_file_str(p2, buf, sizeof(buf)) == 8 && strcmp(buf, "NEW_COPY") == 0,
          "NCI-1 copy NUL ec=%lu content=[%s]", ec, buf);

    snprintf(p, sizeof(p), "%s\\m3.txt", dir);
    snprintf(p2, sizeof(p2), "%s\\m4.txt", dir);
    write_file_str(p, "MOV_NUL");
    write_file_str(p2, "OLD_MN");
    ec = run_cmd("/c move m3.txt m4.txt", dir, NULL, out, sizeof(out), err, sizeof(err));
    CHECK(ec == 0 && read_file_str(p2, buf, sizeof(buf)) == 7 && strcmp(buf, "MOV_NUL") == 0,
          "NCI-1 move NUL ec=%lu content=[%s]", ec, buf);

    /* 1e. Explicit /-y with NUL MUST still prompt and fail with exit 1, keeping old file */
    snprintf(p2, sizeof(p2), "%s\\keep.txt", dir);
    write_file_str(p2, "KEEP");
    ec = run_cmd("/c copy /-y a.txt keep.txt", dir, NULL, out, sizeof(out), err, sizeof(err));
    CHECK(ec == 1 && read_file_str(p2, buf, sizeof(buf)) == 4 && strcmp(buf, "KEEP") == 0,
          "NCI-1 /-y NUL ec=%lu content=[%s]", ec, buf);

    CloseHandle(sp_r);
    CloseHandle(sp_w);

    /* cleanup */
    const char *names[] = { "a.txt", "b.txt", "c.txt", "d.txt", "m1.txt", "m2.txt", "m3.txt", "m4.txt", "b_nul.txt", "keep.txt" };
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        snprintf(p, sizeof(p), "%s\\%s", dir, names[i]);
        DeleteFileA(p);
    }
    RemoveDirectoryA(dir);
}

/* ============================================================================
 * 2. CTR2-2: cmd set /p =text and set /p "=text"
 * ============================================================================ */
static void test_ctr2(void)
{
    char out[512], err[512];
    DWORD ec;

    /* 2a. <nul set /p =text -> prints text without newline, NO syntax error */
    ec = run_cmd("/c \"<nul set /p =hello_no_nl\"", NULL, NULL, out, sizeof(out), err, sizeof(err));
    CHECK(strcmp(out, "hello_no_nl") == 0 && err[0] == 0,
          "CTR2-2 <nul set /p =text ec=%lu out=[%s] err=[%s]", ec, out, err);

    /* 2b. <nul set /p "=quoted prompt: " -> preserves quotes/trailing space, NO syntax error */
    ec = run_cmd("/c <nul set /p \"=quoted prompt: \"", NULL, NULL, out, sizeof(out), err, sizeof(err));
    CHECK(strcmp(out, "quoted prompt: ") == 0 && err[0] == 0,
          "CTR2-2 <nul set /p \"=text\" ec=%lu out=[%s] err=[%s]", ec, out, err);

    /* 2c. set /p =ask: with pipe input -> prints prompt, reads input, exits 0, sets nothing */
    SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, TRUE };
    HANDLE in_r = NULL, in_w = NULL;
    DWORD w = 0;
    CHECK(CreatePipe(&in_r, &in_w, &sa, 0), "CreatePipe ctr2");
    SetHandleInformation(in_w, HANDLE_FLAG_INHERIT, 0);
    WriteFile(in_w, "typed_val\r\n", 11, &w, NULL);
    CloseHandle(in_w);
    ec = run_cmd("/c \"set /p =ask:\"", NULL, in_r, out, sizeof(out), err, sizeof(err));
    CloseHandle(in_r);
    CHECK(ec == 0 && strcmp(out, "ask:") == 0 && err[0] == 0,
          "CTR2-2 piped set /p =ask: ec=%lu out=[%s] err=[%s]", ec, out, err);

    /* 2d. set /p "=ask2: " & echo done with pipe input */
    CHECK(CreatePipe(&in_r, &in_w, &sa, 0), "CreatePipe ctr2b");
    SetHandleInformation(in_w, HANDLE_FLAG_INHERIT, 0);
    WriteFile(in_w, "v\r\n", 3, &w, NULL);
    CloseHandle(in_w);
    ec = run_cmd("/c set /p \"=ask2: \" & echo done", NULL, in_r, out, sizeof(out), err, sizeof(err));
    CloseHandle(in_r);
    CHECK(ec == 0 && strcmp(out, "ask2: done\r\n") == 0 && err[0] == 0,
          "CTR2-2 piped quoted set /p ec=%lu out=[%s] err=[%s]", ec, out, err);

    /* 2e. set /p without '=' MUST still be a syntax error (exit 1) */
    ec = run_cmd("/c \"set /p missing_eq\"", NULL, NULL, out, sizeof(out), err, sizeof(err));
    CHECK(ec == 1 && err[0] != 0, "CTR2-2 missing '=' expected syntax error ec=%lu err=[%s]", ec, err);
}

/* ============================================================================
 * Helper: spawn a child in a ConPTY (NO STARTF_USESTDHANDLES)
 * ============================================================================ */
static BOOL spawn_with_hpcon(const char *self, const char *args, BOOL inherit,
                             HPCON_ hpcon, PROCESS_INFORMATION *pi_out)
{
    SIZE_T asz = 0;
    InitializeProcThreadAttributeList(NULL, 1, 0, &asz);
    LPPROC_THREAD_ATTRIBUTE_LIST al = (LPPROC_THREAD_ATTRIBUTE_LIST)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, asz);
    if (!InitializeProcThreadAttributeList(al, 1, 0, &asz) ||
        !UpdateProcThreadAttribute(al, 0, PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, hpcon, sizeof(hpcon), NULL, NULL)) {
        HeapFree(GetProcessHeap(), 0, al);
        return FALSE;
    }

    STARTUPINFOEXA si;
    memset(&si, 0, sizeof(si));
    si.StartupInfo.cb = sizeof(si);
    si.lpAttributeList = al;

    char cmd[1024];
    snprintf(cmd, sizeof(cmd), "\"%s\" %s", self, args);
    memset(pi_out, 0, sizeof(*pi_out));
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, inherit, EXTENDED_STARTUPINFO_PRESENT,
                             NULL, NULL, &si.StartupInfo, pi_out);
    DeleteProcThreadAttributeList(al);
    HeapFree(GetProcessHeap(), 0, al);
    return ok;
}

static BOOL spawn_in_conpty(const char *self, const char *args, BOOL inherit,
                            HPCON_ *hpcon_out, HANDLE *in_w_out, HANDLE *out_r_out,
                            PROCESS_INFORMATION *pi_out)
{
    HANDLE in_r = NULL, in_w = NULL, out_r = NULL, out_w = NULL;
    if (!CreatePipe(&in_r, &in_w, NULL, 0) || !CreatePipe(&out_r, &out_w, NULL, 0)) return FALSE;
    HPCON_ hpcon = NULL;
    COORD sz = { 80, 25 };
    HRESULT hr = pCreatePseudoConsole(sz, in_r, out_w, 0, &hpcon);
    CloseHandle(in_r);
    CloseHandle(out_w);
    if (FAILED(hr) || !hpcon) {
        CloseHandle(in_w);
        CloseHandle(out_r);
        return FALSE;
    }
    if (!spawn_with_hpcon(self, args, inherit, hpcon, pi_out)) {
        pClosePseudoConsole(hpcon);
        CloseHandle(in_w);
        CloseHandle(out_r);
        return FALSE;
    }
    *hpcon_out = hpcon;
    *in_w_out = in_w;
    *out_r_out = out_r;
    return TRUE;
}

typedef struct {
    HANDLE pipe;
    char buf[4096];
    DWORD got;
    DWORD err;
    BOOL eof_seen;
} pipe_reader_ctx;

static DWORD WINAPI pipe_reader_proc(void *arg)
{
    pipe_reader_ctx *c = (pipe_reader_ctx *)arg;
    c->got = 0;
    c->err = 0;
    c->eof_seen = FALSE;
    char tmp[256];
    DWORD n = 0;
    for (;;) {
        if (!ReadFile(c->pipe, tmp, sizeof(tmp), &n, NULL)) {
            c->err = GetLastError();
            c->eof_seen = TRUE;
            break;
        }
        if (n == 0) {
            c->eof_seen = TRUE;
            break;
        }
        DWORD take = (c->got + n < sizeof(c->buf) - 1) ? n : (DWORD)(sizeof(c->buf) - 1 - c->got);
        if (take) { memcpy(c->buf + c->got, tmp, take); c->got += take; }
    }
    c->buf[c->got] = 0;
    return 0;
}

/* ============================================================================
 * 3. SCM-10: Headless ConPTY child std handles are CONIN$/CONOUT$
 * ============================================================================ */
static int child_scm10(void)
{
    HANDLE hin = GetStdHandle(STD_INPUT_HANDLE);
    HANDLE hout = GetStdHandle(STD_OUTPUT_HANDLE);
    HANDLE herr = GetStdHandle(STD_ERROR_HANDLE);
    DWORD mi = 0, mo = 0, me = 0, w = 0;
    if (!GetConsoleMode(hin, &mi)) return 10;
    if (!GetConsoleMode(hout, &mo)) return 11;
    if (!GetConsoleMode(herr, &me)) return 12;
    if (!WriteFile(hout, "SCM10_STDOUT", 12, &w, NULL) || w != 12) return 13;
    if (!WriteFile(herr, "SCM10_STDERR", 12, &w, NULL) || w != 12) return 14;
    return 0;
}

static void test_scm10(const char *self)
{
    for (int inh = 0; inh <= 1; inh++) {
        HPCON_ hpcon = NULL;
        HANDLE in_w = NULL, out_r = NULL;
        PROCESS_INFORMATION pi;
        CHECK(spawn_in_conpty(self, "--child-scm10", inh ? TRUE : FALSE, &hpcon, &in_w, &out_r, &pi),
              "SCM-10 spawn (inh=%d) failed", inh);
        if (!hpcon) continue;

        pipe_reader_ctx rc;
        memset(&rc, 0, sizeof(rc));
        rc.pipe = out_r;
        HANDLE rt = CreateThread(NULL, 0, pipe_reader_proc, &rc, 0, NULL);

        DWORD wr = WaitForSingleObject(pi.hProcess, 3000);
        DWORD ec = 99;
        if (wr == WAIT_OBJECT_0) GetExitCodeProcess(pi.hProcess, &ec);
        else TerminateProcess(pi.hProcess, 98);
        pClosePseudoConsole(hpcon);

        DWORD rtw = WaitForSingleObject(rt, 3000);
        CHECK(wr == WAIT_OBJECT_0 && ec == 0, "SCM-10 (inh=%d) child ec=%lu wr=%lu", inh, ec, wr);
        CHECK(rtw == WAIT_OBJECT_0 && rc.eof_seen, "SCM-10 (inh=%d) reader did not reach EOF", inh);
        CHECK(strstr(rc.buf, "SCM10_STDOUT") != NULL && strstr(rc.buf, "SCM10_STDERR") != NULL,
              "SCM-10 (inh=%d) missing stdout/stderr in pcon output (got %lu bytes: [%s])", inh, rc.got, rc.buf);

        CloseHandle(rt);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        CloseHandle(in_w);
        CloseHandle(out_r);
    }
}

/* ============================================================================
 * 4. CTC-2: 0x03 on ConPTY input -> CTRL_C_EVENT (processed) vs raw 0x03 (raw)
 * ============================================================================ */
static HANDLE g_ctc2_got_ev = NULL;
static volatile LONG g_ctc2_type = -1;

static BOOL WINAPI ctc2_handler(DWORD ctrl_type)
{
    InterlockedExchange(&g_ctc2_type, (LONG)ctrl_type);
    if (g_ctc2_got_ev) SetEvent(g_ctc2_got_ev);
    return TRUE;
}

static int child_ctc2_processed(const char *ready_name, const char *got_name)
{
    HANDLE ready = OpenEventA(EVENT_MODIFY_STATE, FALSE, ready_name);
    g_ctc2_got_ev = OpenEventA(EVENT_MODIFY_STATE | SYNCHRONIZE, FALSE, got_name);
    if (!ready || !g_ctc2_got_ev) return 20;
    if (!SetConsoleCtrlHandler(ctc2_handler, TRUE)) return 21;
    SetEvent(ready);
    /* Intentionally NOT reading stdin: 0x03 must still deliver CTRL_C_EVENT! */
    DWORD w = WaitForSingleObject(g_ctc2_got_ev, 3500);
    if (w != WAIT_OBJECT_0) return 22;
    if (g_ctc2_type != CTRL_C_EVENT) return 23;
    return 42;
}

static int child_ctc2_raw(const char *ready_name)
{
    HANDLE ready = OpenEventA(EVENT_MODIFY_STATE, FALSE, ready_name);
    HANDLE hin = GetStdHandle(STD_INPUT_HANDLE);
    if (!ready) return 30;
    if (!SetConsoleCtrlHandler(ctc2_handler, TRUE)) return 31;
    if (!SetConsoleMode(hin, 0)) return 32; /* Disable ENABLE_PROCESSED_INPUT */
    SetEvent(ready);
    char ch = 0;
    DWORD n = 0;
    if (!ReadFile(hin, &ch, 1, &n, NULL) || n != 1) return 33;
    if (ch != 0x03) return 34;
    if (g_ctc2_type != -1) return 35; /* handler must NOT fire in raw mode */
    return 43;
}

static void test_ctc2(const char *self)
{
    DWORD pid = GetCurrentProcessId();
    char ev_ready[64], ev_got[64], args[256];
    snprintf(ev_ready, sizeof(ev_ready), "tt_ctc2_r_%lu", (unsigned long)pid);
    snprintf(ev_got, sizeof(ev_got), "tt_ctc2_g_%lu", (unsigned long)pid);
    HANDLE h_ready = CreateEventA(NULL, TRUE, FALSE, ev_ready);
    HANDLE h_got = CreateEventA(NULL, TRUE, FALSE, ev_got);

    /* 4a. Processed input (default): 0x03 raises CTRL_C_EVENT even when child is not reading stdin */
    {
        HPCON_ hpcon = NULL;
        HANDLE in_w = NULL, out_r = NULL;
        PROCESS_INFORMATION pi;
        snprintf(args, sizeof(args), "--child-ctc2-proc %s %s", ev_ready, ev_got);
        CHECK(spawn_in_conpty(self, args, FALSE, &hpcon, &in_w, &out_r, &pi), "CTC-2a spawn failed");
        if (hpcon) {
            CHECK(WaitForSingleObject(h_ready, 3000) == WAIT_OBJECT_0, "CTC-2a child not ready");
            DWORD wr = 0;
            char ctrl_c = 0x03;
            CHECK(WriteFile(in_w, &ctrl_c, 1, &wr, NULL) && wr == 1, "CTC-2a write 0x03 failed");
            DWORD w = WaitForSingleObject(pi.hProcess, 3000);
            DWORD ec = 0;
            if (w == WAIT_OBJECT_0) GetExitCodeProcess(pi.hProcess, &ec);
            else TerminateProcess(pi.hProcess, 99);
            CHECK(w == WAIT_OBJECT_0 && ec == 42, "CTC-2a expected CTRL_C_EVENT exit 42, got w=%lu ec=%lu", w, ec);
            pClosePseudoConsole(hpcon);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
            CloseHandle(in_w);
            CloseHandle(out_r);
        }
    }

    /* 4b. Raw mode (~ENABLE_PROCESSED_INPUT): 0x03 arrives as byte 0x03 without CTRL_C_EVENT */
    ResetEvent(h_ready);
    {
        HPCON_ hpcon = NULL;
        HANDLE in_w = NULL, out_r = NULL;
        PROCESS_INFORMATION pi;
        snprintf(args, sizeof(args), "--child-ctc2-raw %s", ev_ready);
        CHECK(spawn_in_conpty(self, args, FALSE, &hpcon, &in_w, &out_r, &pi), "CTC-2b spawn failed");
        if (hpcon) {
            CHECK(WaitForSingleObject(h_ready, 3000) == WAIT_OBJECT_0, "CTC-2b child not ready");
            DWORD wr = 0;
            char ctrl_c = 0x03;
            CHECK(WriteFile(in_w, &ctrl_c, 1, &wr, NULL) && wr == 1, "CTC-2b write 0x03 failed");
            DWORD w = WaitForSingleObject(pi.hProcess, 3000);
            DWORD ec = 0;
            if (w == WAIT_OBJECT_0) GetExitCodeProcess(pi.hProcess, &ec);
            else TerminateProcess(pi.hProcess, 99);
            CHECK(w == WAIT_OBJECT_0 && ec == 43, "CTC-2b raw 0x03 expected exit 43, got w=%lu ec=%lu", w, ec);
            pClosePseudoConsole(hpcon);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
            CloseHandle(in_w);
            CloseHandle(out_r);
        }
    }

    CloseHandle(h_ready);
    CloseHandle(h_got);
}

/* ============================================================================
 * 5. SCM-11: ClosePseudoConsole delivers CTRL_CLOSE_EVENT & closes output EOF
 * ============================================================================ */
static HANDLE g_scm11_closed_ev = NULL;

static BOOL WINAPI scm11_handler(DWORD ctrl_type)
{
    if (ctrl_type == CTRL_CLOSE_EVENT && g_scm11_closed_ev)
        SetEvent(g_scm11_closed_ev);
    return TRUE;
}

static int child_scm11(const char *ready_name, const char *closed_name)
{
    HANDLE ready = OpenEventA(EVENT_MODIFY_STATE, FALSE, ready_name);
    if (!ready) return 50;
    if (closed_name) {
        g_scm11_closed_ev = OpenEventA(EVENT_MODIFY_STATE, FALSE, closed_name);
        if (!g_scm11_closed_ev || !SetConsoleCtrlHandler(scm11_handler, TRUE)) return 51;
    }
    SetEvent(ready);
    Sleep(10000);
    return 52;
}

static void test_scm11(const char *self)
{
    DWORD pid = GetCurrentProcessId();
    char ev_ready[64], ev_closed[64], args[256];
    snprintf(ev_ready, sizeof(ev_ready), "tt_scm11_r_%lu", (unsigned long)pid);
    snprintf(ev_closed, sizeof(ev_closed), "tt_scm11_c_%lu", (unsigned long)pid);
    HANDLE h_ready = CreateEventA(NULL, TRUE, FALSE, ev_ready);
    HANDLE h_closed = CreateEventA(NULL, TRUE, FALSE, ev_closed);

    /* 5a. Child WITH Ctrl handler: ClosePseudoConsole delivers CTRL_CLOSE_EVENT, ends child, output pipe hits EOF */
    {
        HPCON_ hpcon = NULL;
        HANDLE in_w = NULL, out_r = NULL;
        PROCESS_INFORMATION pi;
        snprintf(args, sizeof(args), "--child-scm11 %s %s", ev_ready, ev_closed);
        CHECK(spawn_in_conpty(self, args, FALSE, &hpcon, &in_w, &out_r, &pi), "SCM-11a spawn failed");
        if (hpcon) {
            pipe_reader_ctx rc;
            memset(&rc, 0, sizeof(rc));
            rc.pipe = out_r;
            HANDLE rt = CreateThread(NULL, 0, pipe_reader_proc, &rc, 0, NULL);

            CHECK(WaitForSingleObject(h_ready, 3000) == WAIT_OBJECT_0, "SCM-11a child not ready");
            pClosePseudoConsole(hpcon);

            CHECK(WaitForSingleObject(h_closed, 3000) == WAIT_OBJECT_0, "SCM-11a CTRL_CLOSE_EVENT not delivered");
            DWORD pw = WaitForSingleObject(pi.hProcess, 3000);
            if (pw != WAIT_OBJECT_0) TerminateProcess(pi.hProcess, 99);
            CHECK(pw == WAIT_OBJECT_0, "SCM-11a child did not exit after ClosePseudoConsole");

            DWORD rtw = WaitForSingleObject(rt, 3000);
            CHECK(rtw == WAIT_OBJECT_0 && rc.eof_seen, "SCM-11a output pipe did not reach EOF (rtw=%lu)", rtw);

            CloseHandle(rt);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
            CloseHandle(in_w);
            CloseHandle(out_r);
        }
    }

    /* 5b. Child WITHOUT Ctrl handler: ClosePseudoConsole ends child and output pipe hits EOF */
    ResetEvent(h_ready);
    {
        HPCON_ hpcon = NULL;
        HANDLE in_w = NULL, out_r = NULL;
        PROCESS_INFORMATION pi;
        snprintf(args, sizeof(args), "--child-scm11 %s", ev_ready);
        CHECK(spawn_in_conpty(self, args, FALSE, &hpcon, &in_w, &out_r, &pi), "SCM-11b spawn failed");
        if (hpcon) {
            pipe_reader_ctx rc;
            memset(&rc, 0, sizeof(rc));
            rc.pipe = out_r;
            HANDLE rt = CreateThread(NULL, 0, pipe_reader_proc, &rc, 0, NULL);

            CHECK(WaitForSingleObject(h_ready, 3000) == WAIT_OBJECT_0, "SCM-11b child not ready");
            pClosePseudoConsole(hpcon);

            DWORD pw = WaitForSingleObject(pi.hProcess, 3000);
            if (pw != WAIT_OBJECT_0) TerminateProcess(pi.hProcess, 99);
            CHECK(pw == WAIT_OBJECT_0, "SCM-11b child did not exit after ClosePseudoConsole");

            DWORD rtw = WaitForSingleObject(rt, 3000);
            CHECK(rtw == WAIT_OBJECT_0 && rc.eof_seen, "SCM-11b output pipe did not reach EOF (rtw=%lu)", rtw);

            CloseHandle(rt);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
            CloseHandle(in_w);
            CloseHandle(out_r);
        }
    }

    CloseHandle(h_ready);
    CloseHandle(h_closed);
}

/* ============================================================================
 * 6. PCN-2: Cross-process & inheritable mailslots
 * ============================================================================ */
static int child_pcn2(const char *slot_name, const char *dup_name, HANDLE inh_srv)
{
    /* 6a. Duplicate CreateMailslot across processes must fail with ERROR_ALREADY_EXISTS */
    SetLastError(0);
    HANDLE dup = CreateMailslotA(dup_name, 0, 0, NULL);
    if (dup != INVALID_HANDLE_VALUE) { CloseHandle(dup); return 60; }
    if (GetLastError() != ERROR_ALREADY_EXISTS) return 61;

    /* 6b. Cross-process CreateFile on parent's mailslot must succeed */
    HANDLE cli = CreateFileA(slot_name, GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (cli == INVALID_HANDLE_VALUE) return 62;

    DWORD w = 0;
    if (!WriteFile(cli, "msg1", 4, &w, NULL) || w != 4) return 63;
    if (!WriteFile(cli, "hello_world", 11, &w, NULL) || w != 11) return 64;
    if (!WriteFile(cli, "", 0, &w, NULL) || w != 0) return 65;

    /* Oversized message (> max_msg_size=4096) must fail with ERROR_INVALID_PARAMETER */
    char *big = (char *)malloc(5000);
    memset(big, 'Z', 5000);
    SetLastError(0);
    BOOL ok = WriteFile(cli, big, 5000, &w, NULL);
    DWORD e = GetLastError();
    free(big);
    if (ok || e != ERROR_INVALID_PARAMETER) return 66;

    /* 6c. Inherited server handle must work for GetMailslotInfo, SetMailslotInfo, and ReadFile */
    DWORD max_sz = 0, next_sz = 0, cnt = 0, to = 0;
    if (!GetMailslotInfo(inh_srv, &max_sz, &next_sz, &cnt, &to)) return 67;
    if (max_sz != 4096 || next_sz != 4 || cnt != 3 || to != 3000) return 68;
    if (!SetMailslotInfo(inh_srv, 1500)) return 69;

    char rbuf[64] = { 0 };
    DWORD rd = 0;
    if (!ReadFile(inh_srv, rbuf, sizeof(rbuf), &rd, NULL) || rd != 4 || memcmp(rbuf, "msg1", 4) != 0) return 70;

    CloseHandle(cli);
    CloseHandle(inh_srv);
    return 0;
}

static int child_pcn2_eof(const char *slot_name, HANDLE inh_cli)
{
    DWORD w = 0;
    SetLastError(0);
    if (WriteFile(inh_cli, "x", 1, &w, NULL) || GetLastError() != ERROR_HANDLE_EOF) return 80;

    SetLastError(0);
    HANDLE h = CreateFileA(slot_name, GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h != INVALID_HANDLE_VALUE) { CloseHandle(h); return 81; }
    if (GetLastError() != ERROR_FILE_NOT_FOUND) return 82;

    CloseHandle(inh_cli);
    return 0;
}

static void test_pcn2(const char *self)
{
    DWORD pid = GetCurrentProcessId();
    char slot_name[128], dup_name[128], cmd[512];
    snprintf(slot_name, sizeof(slot_name), "\\\\.\\mailslot\\pcn2_slot_%lu", (unsigned long)pid);
    snprintf(dup_name, sizeof(dup_name), "\\\\.\\mailslot\\pcn2_dup_%lu", (unsigned long)pid);

    SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, TRUE };
    HANDLE srv = CreateMailslotA(slot_name, 4096, 3000, &sa);
    HANDLE dup = CreateMailslotA(dup_name, 0, 0, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE && dup != INVALID_HANDLE_VALUE, "PCN-2 CreateMailslot failed err=%lu", GetLastError());
    if (srv == INVALID_HANDLE_VALUE || dup == INVALID_HANDLE_VALUE) {
        if (srv != INVALID_HANDLE_VALUE) CloseHandle(srv);
        if (dup != INVALID_HANDLE_VALUE) CloseHandle(dup);
        return;
    }

    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);
    snprintf(cmd, sizeof(cmd), "\"%s\" --child-pcn2 %s %s %p", self, slot_name, dup_name, srv);
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi),
          "PCN-2 CreateProcess child1 failed err=%lu", GetLastError());
    if (pi.hProcess) {
        DWORD w = WaitForSingleObject(pi.hProcess, 4000);
        DWORD ec = 99;
        if (w == WAIT_OBJECT_0) GetExitCodeProcess(pi.hProcess, &ec);
        else TerminateProcess(pi.hProcess, 98);
        CHECK(w == WAIT_OBJECT_0 && ec == 0, "PCN-2 child1 failed w=%lu ec=%lu", w, ec);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }

    /* Parent sees remaining 2 messages and timeout updated to 1500 by child */
    DWORD max_sz = 0, next_sz = 0, cnt = 0, to = 0;
    CHECK(GetMailslotInfo(srv, &max_sz, &next_sz, &cnt, &to) &&
          max_sz == 4096 && next_sz == 11 && cnt == 2 && to == 1500,
          "PCN-2 parent GetMailslotInfo max=%lu next=%lu cnt=%lu to=%lu", max_sz, next_sz, cnt, to);

    char rbuf[64] = { 0 };
    DWORD rd = 99;
    /* Buffer too small leaves message intact */
    SetLastError(0);
    CHECK(!ReadFile(srv, rbuf, 4, &rd, NULL) && GetLastError() == ERROR_INSUFFICIENT_BUFFER,
          "PCN-2 small buf err=%lu", GetLastError());
    CHECK(ReadFile(srv, rbuf, sizeof(rbuf), &rd, NULL) && rd == 11 && memcmp(rbuf, "hello_world", 11) == 0,
          "PCN-2 read msg2 rd=%lu [%s]", rd, rbuf);
    rd = 99;
    CHECK(ReadFile(srv, rbuf, sizeof(rbuf), &rd, NULL) && rd == 0, "PCN-2 read empty msg3 rd=%lu", rd);

    /* Open inheritable client handle, close server, verify child gets EOF and CreateFile gets ERROR_FILE_NOT_FOUND */
    HANDLE cli = CreateFileA(slot_name, GENERIC_WRITE, FILE_SHARE_READ, &sa, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(cli != INVALID_HANDLE_VALUE, "PCN-2 open inheritable client failed err=%lu", GetLastError());
    CloseHandle(srv);
    CloseHandle(dup);

    if (cli != INVALID_HANDLE_VALUE) {
        memset(&si, 0, sizeof(si));
        memset(&pi, 0, sizeof(pi));
        si.cb = sizeof(si);
        snprintf(cmd, sizeof(cmd), "\"%s\" --child-pcn2-eof %s %p", self, slot_name, cli);
        CHECK(CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi),
              "PCN-2 CreateProcess child2 failed err=%lu", GetLastError());
        if (pi.hProcess) {
            DWORD w = WaitForSingleObject(pi.hProcess, 4000);
            DWORD ec = 99;
            if (w == WAIT_OBJECT_0) GetExitCodeProcess(pi.hProcess, &ec);
            else TerminateProcess(pi.hProcess, 98);
            CHECK(w == WAIT_OBJECT_0 && ec == 0, "PCN-2 child2 EOF failed w=%lu ec=%lu", w, ec);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
        CloseHandle(cli);
    }
}

/* ============================================================================
 * 7. Review follow-up tests:
 *    - ConPTY 2-child sequential shm refresh + grandchild CTRL_CLOSE_EVENT (#3)
 *    - Cross-process DuplicateHandle access narrowing on mailslot client (#5)
 *    - Cross-process async NtReadFile + CancelIoEx/CloseHandle (#1) & export/close race (#2)
 *    - Steady-queue mailslot file compaction (#6)
 * ============================================================================ */
typedef LONG NTSTATUS_;
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } UNICODE_STRING_;
typedef struct { ULONG Length; HANDLE RootDirectory; UNICODE_STRING_ *ObjectName; ULONG Attributes; void *SecurityDescriptor; void *SecurityQualityOfService; } OBJECT_ATTRIBUTES_;
typedef struct { union { NTSTATUS_ Status; void *Pointer; }; ULONG_PTR Information; } IO_STATUS_BLOCK_;
typedef NTSTATUS_ (WINAPI *fn_NtCreateMailslotFile)(HANDLE *, ULONG, OBJECT_ATTRIBUTES_ *, IO_STATUS_BLOCK_ *, ULONG, ULONG, ULONG, LARGE_INTEGER *);
typedef NTSTATUS_ (WINAPI *fn_NtReadFile)(HANDLE, HANDLE, void *, void *, IO_STATUS_BLOCK_ *, void *, ULONG, LARGE_INTEGER *, ULONG *);

static int child_scm11_parent(const char *self, const char *gc_ready, const char *gc_closed)
{
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);
    char cmd[1024];
    snprintf(cmd, sizeof(cmd), "\"%s\" --child-scm11 %s %s", self, gc_ready, gc_closed);
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) return 90;
    WaitForSingleObject(pi.hProcess, 10000);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return 0;
}

static int child_pcn2_dup_ro(const char *map_name, const char *ev_go_name)
{
    HANDLE ev = OpenEventA(SYNCHRONIZE, FALSE, ev_go_name);
    HANDLE fm = OpenFileMappingA(FILE_MAP_READ, FALSE, map_name);
    if (!ev || !fm) return 91;
    if (WaitForSingleObject(ev, 3000) != WAIT_OBJECT_0) return 92;
    ULONGLONG *p = (ULONGLONG *)MapViewOfFile(fm, FILE_MAP_READ, 0, 0, sizeof(ULONGLONG));
    if (!p) return 93;
    HANDLE h = (HANDLE)(ULONG_PTR)(*p);
    UnmapViewOfFile(p);
    CloseHandle(fm);
    CloseHandle(ev);
    DWORD w = 0;
    SetLastError(0);
    BOOL ok = WriteFile(h, "nope", 4, &w, NULL);
    DWORD err = GetLastError();
    CloseHandle(h);
    if (ok || err != ERROR_ACCESS_DENIED) return 94;
    return 0;
}

static int child_pcn2_async_writer(const char *slot_name)
{
    HANDLE cli = CreateFileA(slot_name, GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (cli == INVALID_HANDLE_VALUE) return 95;
    DWORD w = 0;
    BOOL ok = WriteFile(cli, "async_xproc", 11, &w, NULL);
    CloseHandle(cli);
    return (ok && w == 11) ? 0 : 96;
}

typedef struct {
    volatile HANDLE h;
    volatile LONG stop;
} export_race_ctx;

static DWORD WINAPI export_race_closer(void *arg)
{
    export_race_ctx *c = (export_race_ctx *)arg;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        HANDLE h = (HANDLE)InterlockedExchangePointer((PVOID *)&c->h, NULL);
        if (h) CloseHandle(h);
        SwitchToThread();
    }
    return 0;
}

static void test_review_followups(const char *self, const char *rundir)
{
    DWORD pid = GetCurrentProcessId();

    /* R3a: 2-child sequential ConPTY shm refresh (child 1 processed -> exits -> child 2 raw on SAME HPCON) */
    if (pCreatePseudoConsole && pClosePseudoConsole) {
        char ev_r1[64], ev_g1[64], ev_r2[64], args[256];
        snprintf(ev_r1, sizeof(ev_r1), "tt_r3a_r1_%lu", (unsigned long)pid);
        snprintf(ev_g1, sizeof(ev_g1), "tt_r3a_g1_%lu", (unsigned long)pid);
        snprintf(ev_r2, sizeof(ev_r2), "tt_r3a_r2_%lu", (unsigned long)pid);
        HANDLE hr1 = CreateEventA(NULL, TRUE, FALSE, ev_r1);
        HANDLE hg1 = CreateEventA(NULL, TRUE, FALSE, ev_g1);
        HANDLE hr2 = CreateEventA(NULL, TRUE, FALSE, ev_r2);

        HPCON_ hpcon = NULL;
        HANDLE in_w = NULL, out_r = NULL;
        PROCESS_INFORMATION pi1, pi2;
        snprintf(args, sizeof(args), "--child-ctc2-proc %s %s", ev_r1, ev_g1);
        CHECK(spawn_in_conpty(self, args, FALSE, &hpcon, &in_w, &out_r, &pi1), "R3a spawn child1 failed");
        if (hpcon) {
            CHECK(WaitForSingleObject(hr1, 3000) == WAIT_OBJECT_0, "R3a child1 ready");
            char c3 = 0x03;
            DWORD wr = 0;
            CHECK(WriteFile(in_w, &c3, 1, &wr, NULL) && wr == 1, "R3a write 0x03 child1");
            DWORD w1 = WaitForSingleObject(pi1.hProcess, 3000);
            DWORD ec1 = 0;
            if (w1 == WAIT_OBJECT_0) GetExitCodeProcess(pi1.hProcess, &ec1);
            else TerminateProcess(pi1.hProcess, 99);
            CHECK(w1 == WAIT_OBJECT_0 && ec1 == 42, "R3a child1 expected 42 got w=%lu ec=%lu", w1, ec1);
            CloseHandle(pi1.hThread);
            CloseHandle(pi1.hProcess);

            /* Now spawn child 2 in RAW mode on the SAME HPCON after child 1 exited */
            snprintf(args, sizeof(args), "--child-ctc2-raw %s", ev_r2);
            CHECK(spawn_with_hpcon(self, args, FALSE, hpcon, &pi2), "R3a spawn child2 failed");
            if (pi2.hProcess) {
                CHECK(WaitForSingleObject(hr2, 3000) == WAIT_OBJECT_0, "R3a child2 ready");
                CHECK(WriteFile(in_w, &c3, 1, &wr, NULL) && wr == 1, "R3a write 0x03 child2");
                DWORD w2 = WaitForSingleObject(pi2.hProcess, 3000);
                DWORD ec2 = 0;
                if (w2 == WAIT_OBJECT_0) GetExitCodeProcess(pi2.hProcess, &ec2);
                else TerminateProcess(pi2.hProcess, 99);
                CHECK(w2 == WAIT_OBJECT_0 && ec2 == 43, "R3a child2 raw 0x03 on reused HPCON expected 43 got w=%lu ec=%lu", w2, ec2);
                CloseHandle(pi2.hThread);
                CloseHandle(pi2.hProcess);
            }
            pClosePseudoConsole(hpcon);
            CloseHandle(in_w);
            CloseHandle(out_r);
        }
        CloseHandle(hr1);
        CloseHandle(hg1);
        CloseHandle(hr2);
    }

    /* R3b: Grandchild attached to inherited ConPTY receives CTRL_CLOSE_EVENT on ClosePseudoConsole */
    if (pCreatePseudoConsole && pClosePseudoConsole) {
        char ev_gcr[64], ev_gcc[64], args[512];
        snprintf(ev_gcr, sizeof(ev_gcr), "tt_r3b_r_%lu", (unsigned long)pid);
        snprintf(ev_gcc, sizeof(ev_gcc), "tt_r3b_c_%lu", (unsigned long)pid);
        HANDLE hgcr = CreateEventA(NULL, TRUE, FALSE, ev_gcr);
        HANDLE hgcc = CreateEventA(NULL, TRUE, FALSE, ev_gcc);

        HPCON_ hpcon = NULL;
        HANDLE in_w = NULL, out_r = NULL;
        PROCESS_INFORMATION pi;
        snprintf(args, sizeof(args), "--child-scm11-parent %s %s", ev_gcr, ev_gcc);
        CHECK(spawn_in_conpty(self, args, FALSE, &hpcon, &in_w, &out_r, &pi), "R3b spawn failed");
        if (hpcon) {
            pipe_reader_ctx rc;
            memset(&rc, 0, sizeof(rc));
            rc.pipe = out_r;
            HANDLE rt = CreateThread(NULL, 0, pipe_reader_proc, &rc, 0, NULL);

            CHECK(WaitForSingleObject(hgcr, 3000) == WAIT_OBJECT_0, "R3b grandchild not ready");
            pClosePseudoConsole(hpcon);

            CHECK(WaitForSingleObject(hgcc, 3000) == WAIT_OBJECT_0, "R3b grandchild CTRL_CLOSE_EVENT not delivered");
            DWORD pw = WaitForSingleObject(pi.hProcess, 3000);
            if (pw != WAIT_OBJECT_0) TerminateProcess(pi.hProcess, 99);
            CHECK(pw == WAIT_OBJECT_0, "R3b parent did not exit after ClosePseudoConsole");
            DWORD rtw = WaitForSingleObject(rt, 3000);
            CHECK(rtw == WAIT_OBJECT_0 && rc.eof_seen, "R3b output pipe did not hit EOF");

            CloseHandle(rt);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
            CloseHandle(in_w);
            CloseHandle(out_r);
        }
        CloseHandle(hgcr);
        CloseHandle(hgcc);
    }

    /* R5: Cross-process DuplicateHandle access narrowing on mailslot client */
    {
        char slot[128], map_name[64], ev_go_name[64], cmd[512];
        snprintf(slot, sizeof(slot), "\\\\.\\mailslot\\pcn2_dupro_%lu", (unsigned long)pid);
        snprintf(map_name, sizeof(map_name), "tt_dupro_m_%lu", (unsigned long)pid);
        snprintf(ev_go_name, sizeof(ev_go_name), "tt_dupro_e_%lu", (unsigned long)pid);

        HANDLE srv = CreateMailslotA(slot, 4096, 1000, NULL);
        HANDLE cli = CreateFileA(slot, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        HANDLE fm = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, map_name);
        HANDLE ev = CreateEventA(NULL, TRUE, FALSE, ev_go_name);
        CHECK(srv != INVALID_HANDLE_VALUE && cli != INVALID_HANDLE_VALUE && fm && ev, "R5 setup failed");
        if (srv != INVALID_HANDLE_VALUE && cli != INVALID_HANDLE_VALUE && fm && ev) {
            STARTUPINFOA si;
            PROCESS_INFORMATION pi;
            memset(&si, 0, sizeof(si));
            memset(&pi, 0, sizeof(pi));
            si.cb = sizeof(si);
            snprintf(cmd, sizeof(cmd), "\"%s\" --child-pcn2-dup-ro %s %s", self, map_name, ev_go_name);
            CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "R5 spawn failed");
            if (pi.hProcess) {
                HANDLE dup_ro = NULL;
                CHECK(DuplicateHandle(GetCurrentProcess(), cli, pi.hProcess, &dup_ro,
                                      FILE_READ_DATA | FILE_READ_ATTRIBUTES, FALSE, 0),
                      "R5 DuplicateHandle(FILE_READ_DATA) failed err=%lu", GetLastError());
                ULONGLONG *p = (ULONGLONG *)MapViewOfFile(fm, FILE_MAP_WRITE, 0, 0, sizeof(ULONGLONG));
                if (p) { *p = (ULONGLONG)(ULONG_PTR)dup_ro; UnmapViewOfFile(p); }
                SetEvent(ev);
                DWORD w = WaitForSingleObject(pi.hProcess, 3000);
                DWORD ec = 99;
                if (w == WAIT_OBJECT_0) GetExitCodeProcess(pi.hProcess, &ec);
                else TerminateProcess(pi.hProcess, 98);
                CHECK(w == WAIT_OBJECT_0 && ec == 0, "R5 narrowed client write expected ERROR_ACCESS_DENIED (w=%lu ec=%lu)", w, ec);
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
            }
        }
        if (ev) CloseHandle(ev);
        if (fm) CloseHandle(fm);
        if (cli != INVALID_HANDLE_VALUE) CloseHandle(cli);
        if (srv != INVALID_HANDLE_VALUE) CloseHandle(srv);
    }

    /* R1 & R2: Cross-process async NtReadFile + CancelIoEx/CloseHandle + concurrent export/close */
    {
        HMODULE nt = GetModuleHandleA("ntdll.dll");
        fn_NtCreateMailslotFile pNtCreateMS = (fn_NtCreateMailslotFile)(void *)GetProcAddress(nt, "NtCreateMailslotFile");
        fn_NtReadFile pNtRead = (fn_NtReadFile)(void *)GetProcAddress(nt, "NtReadFile");
        if (pNtCreateMS && pNtRead) {
            WCHAR wslot[128];
            char aslot[128], cmd[512];
            swprintf(wslot, 128, L"\\??\\mailslot\\pcn2_async_%lu", (unsigned long)pid);
            snprintf(aslot, sizeof(aslot), "\\\\.\\mailslot\\pcn2_async_%lu", (unsigned long)pid);
            UNICODE_STRING_ us = { (USHORT)(wcslen(wslot) * 2), (USHORT)((wcslen(wslot) + 1) * 2), wslot };
            OBJECT_ATTRIBUTES_ oa = { sizeof(oa), NULL, &us, 0x40 /* OBJ_CASE_INSENSITIVE */, NULL, NULL };
            IO_STATUS_BLOCK_ iosb = { { 0 }, 0 };
            LARGE_INTEGER to; to.QuadPart = -1;
            HANDLE ms = NULL;
            NTSTATUS_ st = pNtCreateMS(&ms, GENERIC_READ | SYNCHRONIZE, &oa, &iosb, 0 /* async */, 0, 4096, &to);
            CHECK(st == 0 && ms != NULL, "R1 NtCreateMailslotFile st=0x%lx", (unsigned long)st);
            if (st == 0 && ms) {
                HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
                char rbuf[64] = { 0 };
                IO_STATUS_BLOCK_ rio = { { 0 }, 0 };
                st = pNtRead(ms, ev, NULL, NULL, &rio, rbuf, sizeof(rbuf), NULL, NULL);
                CHECK(st == 0x103 /* STATUS_PENDING */, "R1 NtReadFile expected PENDING got 0x%lx", (unsigned long)st);

                STARTUPINFOA si;
                PROCESS_INFORMATION pi;
                memset(&si, 0, sizeof(si));
                memset(&pi, 0, sizeof(pi));
                si.cb = sizeof(si);
                snprintf(cmd, sizeof(cmd), "\"%s\" --child-pcn2-async-writer %s", self, aslot);
                CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "R1 spawn writer failed");
                CHECK(WaitForSingleObject(ev, 3000) == WAIT_OBJECT_0, "R1 cross-process async read not signaled");
                CHECK(rio.Status == 0 && rio.Information == 11 && memcmp(rbuf, "async_xproc", 11) == 0,
                      "R1 async payload st=0x%lx info=%lu [%s]", (unsigned long)rio.Status, (unsigned long)rio.Information, rbuf);
                if (pi.hProcess) { WaitForSingleObject(pi.hProcess, 3000); CloseHandle(pi.hThread); CloseHandle(pi.hProcess); }

                /* Second pending read cancelled + CloseHandle must not deadlock */
                ResetEvent(ev);
                IO_STATUS_BLOCK_ rio2 = { { 0 }, 0 };
                st = pNtRead(ms, ev, NULL, NULL, &rio2, rbuf, sizeof(rbuf), NULL, NULL);
                CHECK(st == 0x103, "R1 second NtReadFile expected PENDING");
                CHECK(CancelIoEx(ms, NULL), "R1 CancelIoEx failed err=%lu", GetLastError());
                CHECK(WaitForSingleObject(ev, 2000) == WAIT_OBJECT_0 && rio2.Status == (NTSTATUS_)0xC0000120,
                      "R1 cancelled read st=0x%lx", (unsigned long)rio2.Status);
                CloseHandle(ms);
                CloseHandle(ev);
            }
        }
        /* R2: concurrent DuplicateHandle/CloseHandle on mailslot server handle */
        export_race_ctx erc = { NULL, 0 };
        HANDLE th = CreateThread(NULL, 0, export_race_closer, &erc, 0, NULL);
        for (int i = 0; i < 40; i++) {
            char rslot[128];
            snprintf(rslot, sizeof(rslot), "\\\\.\\mailslot\\pcn2_race_%lu_%d", (unsigned long)pid, i);
            HANDLE ms = CreateMailslotA(rslot, 256, 0, NULL);
            if (ms == INVALID_HANDLE_VALUE) continue;
            InterlockedExchangePointer((PVOID *)&erc.h, ms);
            HANDLE dup = NULL;
            if (DuplicateHandle(GetCurrentProcess(), ms, GetCurrentProcess(), &dup, 0, FALSE, DUPLICATE_SAME_ACCESS))
                CloseHandle(dup);
            HANDLE rem = (HANDLE)InterlockedExchangePointer((PVOID *)&erc.h, NULL);
            if (rem) CloseHandle(rem);
        }
        InterlockedExchange(&erc.stop, 1);
        WaitForSingleObject(th, 3000);
        CloseHandle(th);
    }

    /* R6: Steady-queue mailslot compaction (msg_count stays >= 1 across 2+ MiB of traffic) */
    {
        char key[64], slot[128];
        snprintf(key, sizeof(key), "pcn2_compact_%lu", (unsigned long)pid);
        snprintf(slot, sizeof(slot), "\\\\.\\mailslot\\%s", key);
        HANDLE srv = CreateMailslotA(slot, 0, 1000, NULL);
        HANDLE cli = CreateFileA(slot, GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(srv != INVALID_HANDLE_VALUE && cli != INVALID_HANDLE_VALUE, "R6 open failed");
        if (srv != INVALID_HANDLE_VALUE && cli != INVALID_HANDLE_VALUE) {
            unsigned char wbuf[4096], rbuf[4096];
            DWORD n = 0;
            memset(wbuf, 0xA5, sizeof(wbuf));
            wbuf[0] = 0; wbuf[1] = 0;
            CHECK(WriteFile(cli, wbuf, sizeof(wbuf), &n, NULL) && n == sizeof(wbuf), "R6 seed write failed");
            for (int i = 1; i <= 520; i++) {
                wbuf[0] = (unsigned char)(i & 0xFF);
                wbuf[1] = (unsigned char)((i >> 8) & 0xFF);
                CHECK(WriteFile(cli, wbuf, sizeof(wbuf), &n, NULL) && n == sizeof(wbuf), "R6 write %d failed", i);
                CHECK(ReadFile(srv, rbuf, sizeof(rbuf), &n, NULL) && n == sizeof(rbuf) &&
                      rbuf[0] == (unsigned char)((i - 1) & 0xFF) && rbuf[1] == (unsigned char)(((i - 1) >> 8) & 0xFF),
                      "R6 read %d failed", i - 1);
            }
            /* Compute the FNV-1a state file path in XDG_RUNTIME_DIR or /tmp and verify compaction bounded its size (< 1.6 MiB) */
            ULONGLONG h = 14695981039346656037ULL;
            for (const char *p = key; *p; p++) {
                unsigned char c = (unsigned char)*p;
                if (c >= 'A' && c <= 'Z') c += 32;
                h ^= c;
                h *= 1099511628211ULL;
            }
            char fpath[512] = { 0 };
            HANDLE fh = INVALID_HANDLE_VALUE;
            if (rundir && rundir[0]) {
                snprintf(fpath, sizeof(fpath), "%s\\titania-mailslots\\%016llx", rundir, (unsigned long long)h);
                fh = CreateFileA(fpath, FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                 NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            }
            if (fh == INVALID_HANDLE_VALUE) {
                WIN32_FIND_DATAA fd;
                HANDLE ff = FindFirstFileA("Z:\\run\\user\\*", &fd);
                if (ff != INVALID_HANDLE_VALUE) {
                    do {
                        if (fd.cFileName[0] == '.') continue;
                        snprintf(fpath, sizeof(fpath), "Z:\\run\\user\\%s\\titania-mailslots\\%016llx", fd.cFileName, (unsigned long long)h);
                        fh = CreateFileA(fpath, FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                         NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
                        if (fh != INVALID_HANDLE_VALUE) break;
                    } while (FindNextFileA(ff, &fd));
                    FindClose(ff);
                }
            }
            if (fh == INVALID_HANDLE_VALUE) {
                WIN32_FIND_DATAA fd;
                HANDLE ff = FindFirstFileA("Z:\\tmp\\titania-mailslots-*", &fd);
                if (ff != INVALID_HANDLE_VALUE) {
                    do {
                        snprintf(fpath, sizeof(fpath), "Z:\\tmp\\%s\\%016llx", fd.cFileName, (unsigned long long)h);
                        fh = CreateFileA(fpath, FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                         NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
                        if (fh != INVALID_HANDLE_VALUE) break;
                    } while (FindNextFileA(ff, &fd));
                    FindClose(ff);
                }
            }
            CHECK(fh != INVALID_HANDLE_VALUE, "R6 could not stat mailslot state file [%s]", fpath);
            if (fh != INVALID_HANDLE_VALUE) {
                LARGE_INTEGER sz = { { 0 } };
                CHECK(GetFileSizeEx(fh, &sz) && sz.QuadPart < (1600LL * 1024LL),
                      "R6 steady-queue state file grew unboundedly: %lld bytes", (long long)sz.QuadPart);
                CloseHandle(fh);
            }
            /* Drain final message */
            CHECK(ReadFile(srv, rbuf, sizeof(rbuf), &n, NULL) && n == sizeof(rbuf) &&
                  rbuf[0] == (unsigned char)(520 & 0xFF) && rbuf[1] == (unsigned char)((520 >> 8) & 0xFF),
                  "R6 final read failed");
            CloseHandle(cli);
            CloseHandle(srv);
        }
    }
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "--child-scm10") == 0)
        return child_scm10();
    if (argc >= 4 && strcmp(argv[1], "--child-ctc2-proc") == 0)
        return child_ctc2_processed(argv[2], argv[3]);
    if (argc >= 3 && strcmp(argv[1], "--child-ctc2-raw") == 0)
        return child_ctc2_raw(argv[2]);
    if (argc >= 3 && strcmp(argv[1], "--child-scm11") == 0)
        return child_scm11(argv[2], argc >= 4 ? argv[3] : NULL);
    if (argc >= 4 && strcmp(argv[1], "--child-scm11-parent") == 0) {
        char self_p[MAX_PATH];
        GetModuleFileNameA(NULL, self_p, sizeof(self_p));
        return child_scm11_parent(self_p, argv[2], argv[3]);
    }
    if (argc >= 4 && strcmp(argv[1], "--child-pcn2-dup-ro") == 0)
        return child_pcn2_dup_ro(argv[2], argv[3]);
    if (argc >= 3 && strcmp(argv[1], "--child-pcn2-async-writer") == 0)
        return child_pcn2_async_writer(argv[2]);
    if (argc >= 5 && strcmp(argv[1], "--child-pcn2") == 0) {
        HANDLE h = NULL;
        sscanf(argv[4], "%p", &h);
        return child_pcn2(argv[2], argv[3], h);
    }
    if (argc >= 4 && strcmp(argv[1], "--child-pcn2-eof") == 0) {
        HANDLE h = NULL;
        sscanf(argv[3], "%p", &h);
        return child_pcn2_eof(argv[2], h);
    }

    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    pCreatePseudoConsole = (fn_CreatePseudoConsole)(void *)GetProcAddress(k32, "CreatePseudoConsole");
    pClosePseudoConsole = (fn_ClosePseudoConsole)(void *)GetProcAddress(k32, "ClosePseudoConsole");
    CHECK(pCreatePseudoConsole && pClosePseudoConsole, "missing ConPTY exports");

    char self[MAX_PATH];
    GetModuleFileNameA(NULL, self, sizeof(self));

    test_nci1();
    test_ctr2();
    if (pCreatePseudoConsole && pClosePseudoConsole) {
        test_scm10(self);
        test_ctc2(self);
        test_scm11(self);
    }
    const char *rundir = (argc >= 3 && strcmp(argv[1], "--rundir") == 0) ? argv[2] : NULL;
    test_pcn2(self);
    test_review_followups(self, rundir);

    if (g_fails) {
        fprintf(stderr, "TEST_CMD_CONPTY_MAILSLOT_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_CMD_CONPTY_MAILSLOT_1440 OK\n");
    return 0;
}
