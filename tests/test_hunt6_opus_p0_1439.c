/* Wave 1439 (Hunt-6 P0 siblings):
 *  - comctl32: a modeless PropertySheetW destroyed during its WM_SHOWWINDOW / PSN_APPLY / PSCB_BUTTONPRESSED
 *  - winspool: ScheduleJob refuses a spool file swapped for a symlink; AddJob refuses a symlinked PRINTERS dir
 *  - ole32: GetHGlobalFromStream rejects a forged IStream and SHCreateMemStream streams
 *  - crypt32: CryptEncodeObjectEx short buffer + *len flipped by another thread
 *  - nls: es-ES AM/PM (ICU NNBSP) in the A functions, LOCALE_FONTSIGNATURE raw 32 bytes in GetLocaleInfoA,
 *    GetNumberFormatA/GetCurrencyFormatA with LOCALE_USE_CP_ACP and > 256 WCHARs, NORM_IGNORESYMBOLS on surrogates
 *  - TerminateThread / NtTerminateProcess(NULL): the ended thread's registry watch fires, its timer APC is cancelled
 *  - msvcrt: operator new/delete, _getpid, strcat/strncat/strpbrk/strspn/strcspn/atoi/atol/_wcsicmp, _wgetenv
 *    reading the live PEB environment block
 *  - Schedule: demand-started through RPC endpoint lookup, its endpoints answer at once */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <commctrl.h>
#include <prsht.h>
#include <objbase.h>
#include <shlwapi.h>
#include <wincrypt.h>
#include <winspool.h>
#include <rpc.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <wchar.h>

static int g_fail;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); g_fail++; } \
} while (0)

static void *proc(const char *dll, const char *name) { HMODULE m = LoadLibraryA(dll); return m ? (void *)GetProcAddress(m, name) : NULL; }

/* ------------------------------------------------------------------ msvcrt: _wgetenv reads the live PEB block */
static void test_env_peb(void)
{
    typedef WCHAR *(__cdecl *wgetenv_t)(const WCHAR *);
    WCHAR ***pw = (WCHAR ***)proc("msvcrt.dll", "_wenviron");   /* the CRT's wide table (data export) */
    wgetenv_t wg = (wgetenv_t)proc("msvcrt.dll", "_wgetenv");
    CHECK(pw && wg, "msvcrt _wenviron=%p _wgetenv=%p", (void *)pw, (void *)wg);
    if (!pw || !wg) return;
    CHECK(SetEnvironmentVariableW(L"HUNT6PEB1439", L"old"), "SetEnvironmentVariableW");
    CHECK(*pw == NULL, "wide CRT table already initialized before first wide env call");
    if (*pw) return;
    BYTE *peb = *(BYTE **)((BYTE *)NtCurrentTeb() + (sizeof(void *) == 8 ? 0x60 : 0x30));
    BYTE *pp = *(BYTE **)(peb + (sizeof(void *) == 8 ? 0x20 : 0x10));
    WCHAR *blk = *(WCHAR **)(pp + (sizeof(void *) == 8 ? 0x80 : 0x48));
    WCHAR *hit = NULL;
    for (WCHAR *p = blk; p && *p; p += wcslen(p) + 1) if (!wcscmp(p, L"HUNT6PEB1439=old")) { hit = p; break; }
    CHECK(hit != NULL, "variable in the PEB environment block");
    if (!hit) return;
    memcpy(hit + 13, L"new", 3 * sizeof(WCHAR));   /* a program writing the block directly (Windows: the source of truth) */
    WCHAR *v = wg(L"HUNT6PEB1439");
    CHECK(v && !wcscmp(v, L"new"), "_wgetenv after a direct PEB write got '%ls'", v ? v : L"(null)");
}

/* ------------------------------------------------------------------ comctl32: modeless sheets destroyed by program code */
static WNDPROC g_old_sheet;
static int g_destroy_on_show, g_destroy_on_apply, g_destroy_on_button;
static LRESULT CALLBACK sheet_sub(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    LRESULT r = CallWindowProcW(g_old_sheet, h, m, wp, lp);
    if (m == WM_SHOWWINDOW && wp && g_destroy_on_show) { g_destroy_on_show = 0; DestroyWindow(h); }
    return r;
}
static int CALLBACK sheet_cb(HWND h, UINT m, LPARAM lp)
{
    (void)lp;
    if (m == PSCB_INITIALIZED && g_destroy_on_show) g_old_sheet = (WNDPROC)SetWindowLongPtrW(h, GWLP_WNDPROC, (LONG_PTR)sheet_sub);
    if (m == PSCB_BUTTONPRESSED && g_destroy_on_button) { g_destroy_on_button = 0; DestroyWindow(h); }
    return 0;
}
static INT_PTR CALLBACK page_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    (void)wp;
    if (m == WM_NOTIFY && ((NMHDR *)lp)->code == (UINT)PSN_APPLY && g_destroy_on_apply) { g_destroy_on_apply = 0; DestroyWindow(GetParent(h)); }
    return FALSE;
}
static HWND make_sheet(void)
{
    static struct { DLGTEMPLATE dt; WORD menu, cls; WCHAR title[8]; } tmpl;
    memset(&tmpl, 0, sizeof tmpl);
    tmpl.dt.style = WS_CHILD | WS_CAPTION; tmpl.dt.cx = 100; tmpl.dt.cy = 60;
    wcscpy(tmpl.title, L"Page");
    PROPSHEETPAGEW psp; memset(&psp, 0, sizeof psp);
    psp.dwSize = sizeof psp; psp.dwFlags = PSP_DLGINDIRECT; psp.pResource = &tmpl.dt; psp.pfnDlgProc = page_proc;
    HPROPSHEETPAGE hp[2] = { CreatePropertySheetPageW(&psp), CreatePropertySheetPageW(&psp) };
    PROPSHEETHEADERW psh; memset(&psh, 0, sizeof psh);
    psh.dwSize = sizeof psh; psh.dwFlags = PSH_MODELESS | PSH_USECALLBACK; psh.hwndParent = NULL;
    psh.pszCaption = L"Sheet"; psh.nPages = 2; psh.phpage = hp; psh.pfnCallback = sheet_cb;
    return (HWND)PropertySheetW(&psh);
}
static void pump(void) { MSG m; while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&m); DispatchMessageW(&m); } }
static void test_propsheet_destroyed(void)
{
    InitCommonControls();
    g_destroy_on_show = 1;
    HWND h = make_sheet();   /* destroyed inside PropertySheetW's ShowWindow: freed once, no use after free */
    CHECK(h && h != (HWND)-1 && !IsWindow(h), "modeless sheet destroyed during WM_SHOWWINDOW: h=%p alive=%d", (void *)h, h ? IsWindow(h) : 0);
    pump();

    h = make_sheet();
    CHECK(h && IsWindow(h), "modeless sheet");
    if (h && IsWindow(h)) {
        SendMessageW(h, PSM_CHANGED, (WPARAM)(HWND)SendMessageW(h, PSM_GETCURRENTPAGEHWND, 0, 0), 0);
        g_destroy_on_apply = 1;
        SendMessageW(h, PSM_PRESSBUTTON, PSBTN_APPLYNOW, 0);   /* PSN_APPLY destroys the sheet */
        CHECK(!IsWindow(h), "sheet destroyed from PSN_APPLY");
    }
    pump();

    h = make_sheet();
    CHECK(h && IsWindow(h), "modeless sheet 2");
    if (h && IsWindow(h)) {
        g_destroy_on_button = 1;
        SendMessageW(h, PSM_PRESSBUTTON, PSBTN_OK, 0);   /* PSCB_BUTTONPRESSED destroys the sheet before OK runs */
        CHECK(!IsWindow(h), "sheet destroyed from PSCB_BUTTONPRESSED");
    }
    pump();
}

/* ------------------------------------------------------------------ winspool: spool file / directory symlinks */
static void test_spool_symlinks(void)
{
    HANDLE h = NULL;
    CHECK(OpenPrinterW(L"Microsoft Print to PDF", &h, NULL) && h, "OpenPrinterW(PDF) %lu", GetLastError());
    if (!h) return;
    WCHAR tmp[MAX_PATH], secret[MAX_PATH];
    GetCurrentDirectoryW(MAX_PATH, tmp);   /* a directory that exists (a dangling link would prove nothing) */
    swprintf(secret, MAX_PATH, L"%ls\\hunt6_1439_secret_%lu.txt", tmp, GetCurrentProcessId());
    HANDLE f = CreateFileW(secret, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD w;
    CHECK(f != INVALID_HANDLE_VALUE, "CreateFileW(secret) %lu", GetLastError());
    if (f != INVALID_HANDLE_VALUE) { WriteFile(f, "secret", 6, &w, NULL); CloseHandle(f); }

    BYTE jb[1024]; DWORD need = 0;
    CHECK(AddJobW(h, 1, jb, sizeof jb, &need), "AddJobW %lu", GetLastError());
    ADDJOB_INFO_1W *aj = (ADDJOB_INFO_1W *)jb;
    WCHAR spl[MAX_PATH]; wcscpy(spl, aj->Path);
    CHECK(DeleteFileW(spl), "DeleteFileW(spool file) %lu", GetLastError());
    CHECK(CreateSymbolicLinkW(spl, secret, 0x2 /* ALLOW_UNPRIVILEGED_CREATE */), "CreateSymbolicLinkW(spool -> secret) %lu", GetLastError());
    SetLastError(0xdeadbeef);
    /* refused before any job starts (bug: the link was followed: the secret went into the job, then the PDF save dialog) */
    CHECK(!ScheduleJob(h, aj->JobId) && GetLastError() == ERROR_FILE_NOT_FOUND, "ScheduleJob(symlinked spool) err=%lu", GetLastError());
    CHECK(GetFileAttributesW(secret) != INVALID_FILE_ATTRIBUTES, "the link target is untouched");
    DeleteFileW(spl);

    /* PRINTERS itself a symlink to elsewhere: AddJob creates nothing there */
    WCHAR prn[MAX_PATH], dst[MAX_PATH];
    GetSystemDirectoryW(prn, MAX_PATH); wcscat(prn, L"\\spool\\PRINTERS");
    swprintf(dst, MAX_PATH, L"%ls\\hunt6_1439_prn_%lu", tmp, GetCurrentProcessId());
    CHECK(CreateDirectoryW(dst, NULL) || GetLastError() == ERROR_ALREADY_EXISTS, "CreateDirectoryW(link target) %lu", GetLastError());
    WIN32_FIND_DATAW fd; WCHAR pat[MAX_PATH], old[MAX_PATH]; swprintf(pat, MAX_PATH, L"%ls\\*.SPL", dst);
    HANDLE fh = FindFirstFileW(pat, &fd);   /* what an earlier failed run left */
    if (fh != INVALID_HANDLE_VALUE) { do { swprintf(old, MAX_PATH, L"%ls\\%ls", dst, fd.cFileName); DeleteFileW(old); } while (FindNextFileW(fh, &fd)); FindClose(fh); }
    if (RemoveDirectoryW(prn) && CreateSymbolicLinkW(prn, dst, SYMBOLIC_LINK_FLAG_DIRECTORY | 0x2)) {
        SetLastError(0xdeadbeef);
        BOOL ok = AddJobW(h, 1, jb, sizeof jb, &need);
        CHECK(!ok, "AddJobW through a symlinked PRINTERS dir: path '%ls'", ok ? aj->Path : L"");
        fh = FindFirstFileW(pat, &fd);
        CHECK(fh == INVALID_HANDLE_VALUE, "no spool file in the link target");
        if (fh != INVALID_HANDLE_VALUE) FindClose(fh);
        RemoveDirectoryW(prn);   /* the link */
    } else CHECK(0, "PRINTERS replaced by a symlink (%lu)", GetLastError());
    CHECK(AddJobW(h, 1, jb, sizeof jb, &need), "AddJobW recreates PRINTERS %lu", GetLastError());
    /* Intermediate PRINTERS symlink swap AFTER AddJobW and BEFORE ScheduleJob: target file must stay untouched */
    wcscpy(spl, aj->Path);
    const WCHAR *base = wcsrchr(spl, L'\\');
    if (base && base[1]) {
        DWORD jid = aj->JobId;
        WCHAR dst_spl[MAX_PATH];
        swprintf(dst_spl, MAX_PATH, L"%ls\\%ls", dst, base + 1);
        HANDLE df = CreateFileW(dst_spl, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        CHECK(df != INVALID_HANDLE_VALUE, "CreateFileW(dst_spl) %lu", GetLastError());
        if (df != INVALID_HANDLE_VALUE) { WriteFile(df, "outside", 7, &w, NULL); CloseHandle(df); }
        CHECK(DeleteFileW(spl), "DeleteFileW(spl before dir swap) %lu", GetLastError());
        if (RemoveDirectoryW(prn) && CreateSymbolicLinkW(prn, dst, SYMBOLIC_LINK_FLAG_DIRECTORY | 0x2)) {
            SetLastError(0xdeadbeef);
            CHECK(!ScheduleJob(h, jid) && GetLastError() == ERROR_FILE_NOT_FOUND,
                  "ScheduleJob(swapped PRINTERS dir symlink) err=%lu", GetLastError());
            CHECK(GetFileAttributesW(dst_spl) != INVALID_FILE_ATTRIBUTES, "swapped PRINTERS symlink target untouched");
            RemoveDirectoryW(prn);   /* the link */
        } else CHECK(0, "PRINTERS dir swap symlink (%lu)", GetLastError());
        DeleteFileW(dst_spl);
    } else {
        DeleteFileW(spl);
    }
    /* Mixed-case spool directory (Spool\PRINTERS): spool_dir_fd must walk actual on-disk casing */
    WCHAR sysdir[MAX_PATH], spool_lo[MAX_PATH], spool_tmp[MAX_PATH], spool_mix[MAX_PATH];
    GetSystemDirectoryW(sysdir, MAX_PATH);
    swprintf(spool_lo, MAX_PATH, L"%ls\\spool", sysdir);
    swprintf(spool_tmp, MAX_PATH, L"%ls\\spool_case_tmp_%lu", sysdir, GetCurrentProcessId());
    swprintf(spool_mix, MAX_PATH, L"%ls\\Spool", sysdir);
    if (MoveFileW(spool_lo, spool_tmp) && MoveFileW(spool_tmp, spool_mix)) {
        CHECK(AddJobW(h, 1, jb, sizeof jb, &need), "AddJobW with mixed-case Spool dir %lu", GetLastError());
        CHECK(GetFileAttributesW(aj->Path) != INVALID_FILE_ATTRIBUTES, "AddJobW mixed-case Spool file exists '%ls'", aj->Path);
        DeleteFileW(aj->Path);
        RemoveDirectoryW(prn);
        MoveFileW(spool_mix, spool_tmp);
        MoveFileW(spool_tmp, spool_lo);
    } else CHECK(0, "rename spool -> Spool (%lu)", GetLastError());
    RemoveDirectoryW(dst);
    DeleteFileW(secret);
    ClosePrinter(h);
}

/* ------------------------------------------------------------------ ole32: GetHGlobalFromStream */
static HRESULT STDMETHODCALLTYPE fake_qi(IStream *s, REFIID r, void **o) { (void)s; (void)r; *o = NULL; return E_NOINTERFACE; }
static ULONG STDMETHODCALLTYPE fake_ref(IStream *s) { (void)s; return 1; }
static void test_hglobal_stream(void)
{
    static void *vt[14] = { (void *)fake_qi, (void *)fake_ref, (void *)fake_ref };
    struct { void **vtbl; DWORD body[64]; } fake;
    fake.vtbl = vt;
    for (int i = 0; i < 64; i++) fake.body[i] = 0x4D454D53u;   /* whatever a magic field looks like */
    HGLOBAL hg = (HGLOBAL)1;
    CHECK(GetHGlobalFromStream((IStream *)&fake, &hg) == E_INVALIDARG, "forged IStream accepted");
    IStream *m = SHCreateMemStream((const BYTE *)"ab", 2);
    CHECK(m && GetHGlobalFromStream(m, &hg) == E_INVALIDARG, "SHCreateMemStream stream is no HGLOBAL stream");
    if (m) m->lpVtbl->Release(m);
    IStream *s = NULL;
    CHECK(CreateStreamOnHGlobal(NULL, TRUE, &s) == S_OK && s, "CreateStreamOnHGlobal");
    if (s) {
        hg = NULL;
        CHECK(GetHGlobalFromStream(s, &hg) == S_OK && hg, "GetHGlobalFromStream");
        IStream *c = NULL;
        CHECK(s->lpVtbl->Clone(s, &c) == S_OK && c, "Clone");
        if (c) { HGLOBAL h2 = NULL; CHECK(GetHGlobalFromStream(c, &h2) == S_OK && h2 == hg, "clone shares the HGLOBAL"); c->lpVtbl->Release(c); }
        s->lpVtbl->Release(s);
    }
}

/* ------------------------------------------------------------------ crypt32: CryptEncodeObjectEx *len */
static volatile DWORD g_len;
static volatile LONG g_stop;
static DWORD WINAPI len_flipper(void *p) { (void)p; while (!g_stop) { g_len = 1; g_len = 0x100000; } return 0; }
static void test_encode_len(void)
{
    int v = 0x12345678;
    BYTE small[2]; DWORD len = 1;
    SetLastError(0xdeadbeef);
    CHECK(!CryptEncodeObjectEx(X509_ASN_ENCODING, X509_INTEGER, &v, 0, NULL, small, &len) && GetLastError() == ERROR_MORE_DATA && len == 6,
          "short buffer: err=%lu len=%lu", GetLastError(), len);
    BYTE *big = (BYTE *)VirtualAlloc(NULL, 0x100000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(big != NULL, "VirtualAlloc");
    if (!big) return;
    g_stop = 0;
    HANDLE t = CreateThread(NULL, 0, len_flipper, NULL, 0, NULL);
    int bad = 0;
    for (int i = 0; i < 20000; i++) {
        BOOL ok = CryptEncodeObjectEx(X509_ASN_ENCODING, X509_INTEGER, &v, 0, NULL, big, (DWORD *)&g_len);
        if (!ok && GetLastError() != ERROR_MORE_DATA) bad++;
    }
    g_stop = 1;
    WaitForSingleObject(t, INFINITE); CloseHandle(t);
    CHECK(!bad, "racing *len: %d unexpected failures", bad);
    VirtualFree(big, 0, MEM_RELEASE);
}

/* ------------------------------------------------------------------ nls */
static int has_q(const char *s) { return strchr(s, '?') != NULL; }
static void test_nls(void)
{
    const LCID es = 0x0C0A;
    char a[64]; WCHAR wb[64];
    CHECK(GetLocaleInfoA(es, LOCALE_S1159, a, sizeof a) > 0 && !has_q(a), "GetLocaleInfoA(es-ES, S1159) '%s'", a);
    CHECK(GetLocaleInfoA(es, LOCALE_S2359, a, sizeof a) > 0 && !has_q(a), "GetLocaleInfoA(es-ES, S2359) '%s'", a);
    CHECK(GetLocaleInfoW(es, LOCALE_S1159, wb, 64) > 0 && !wcschr(wb, 0x202F), "GetLocaleInfoW(es-ES, S1159) has U+202F");
    SYSTEMTIME st = { 2024, 5, 0, 7, 9, 5, 0, 0 };
    CHECK(GetTimeFormatA(es, 0, &st, "h:mm tt", a, sizeof a) > 0 && !has_q(a), "GetTimeFormatA(es-ES) '%s'", a);
    CHECK(GetTimeFormatA(es, 0, &st, NULL, a, sizeof a) > 0 && !has_q(a), "GetTimeFormatA(es-ES, default) '%s'", a);

    /* LOCALE_FONTSIGNATURE: the 16-WCHAR binary as 32 raw bytes */
    WCHAR fsw[16]; BYTE fsa[40];
    CHECK(GetLocaleInfoW(0x0409, LOCALE_FONTSIGNATURE, fsw, 16) == 16, "GetLocaleInfoW(FONTSIGNATURE)");
    CHECK(GetLocaleInfoA(0x0409, LOCALE_FONTSIGNATURE, NULL, 0) == 32, "GetLocaleInfoA(FONTSIGNATURE) size");
    memset(fsa, 0xCC, sizeof fsa);
    CHECK(GetLocaleInfoA(0x0409, LOCALE_FONTSIGNATURE, (char *)fsa, sizeof fsa) == 32 && !memcmp(fsa, fsw, 32) && fsa[32] == 0xCC,
          "GetLocaleInfoA(FONTSIGNATURE) bytes");
    SetLastError(0xdeadbeef);
    CHECK(!GetLocaleInfoA(0x0409, LOCALE_FONTSIGNATURE, (char *)fsa, 31) && GetLastError() == ERROR_INSUFFICIENT_BUFFER, "FONTSIGNATURE short buffer");

    /* GetNumberFormatA / GetCurrencyFormatA: LOCALE_USE_CP_ACP, results past 256 WCHARs */
    char out[1024];
    CHECK(GetNumberFormatA(0x0409, LOCALE_USE_CP_ACP, "1234.5", NULL, out, sizeof out) == 9 && !strcmp(out, "1,234.50"), "GetNumberFormatA USE_CP_ACP '%s'", out);
    CHECK(GetCurrencyFormatA(0x0409, LOCALE_USE_CP_ACP, "1234.5", NULL, out, sizeof out) == 10 && !strcmp(out, "$1,234.50"), "GetCurrencyFormatA USE_CP_ACP '%s'", out);
    char big[301]; memset(big, '9', 300); big[300] = 0;
    WCHAR wbig[301], wout[1024];
    MultiByteToWideChar(CP_ACP, 0, big, -1, wbig, 301);
    int wn = GetNumberFormatW(0x0409, 0, wbig, NULL, wout, 1024);
    int an = GetNumberFormatA(0x0409, 0, big, NULL, out, sizeof out);
    CHECK(wn == 403 && an == 403, "GetNumberFormat 300 digits: W=%d A=%d", wn, an);
    CHECK(GetNumberFormatA(0x0409, 0, big, NULL, NULL, 0) == 403, "GetNumberFormatA size query > 256");
    char nw[1024]; WideCharToMultiByte(CP_ACP, 0, wout, -1, nw, sizeof nw, NULL, NULL);
    CHECK(an == 403 && !strcmp(out, nw), "GetNumberFormatA long value differs from W");
    CHECK(GetCurrencyFormatA(0x0409, 0, big, NULL, out, sizeof out) == 404 && out[0] == '$', "GetCurrencyFormatA 300 digits '%.8s'", out);

    /* NORM_IGNORESYMBOLS: a surrogate pair is one symbol */
    WCHAR r[16];
    int n = LCMapStringEx(L"en-US", NORM_IGNORESYMBOLS, L"a\xD83D\xDE00-b", -1, r, 16, NULL, NULL, 0);
    CHECK(n == 3 && !wcscmp(r, L"ab"), "LCMapStringEx(NORM_IGNORESYMBOLS, emoji) n=%d", n);
}

/* ------------------------------------------------------------------ TerminateThread / NtTerminateProcess(NULL) */
static HANDLE g_ready, g_key_evt, g_timer;
static HKEY g_key;
static VOID CALLBACK timer_apc(void *p, DWORD lo, DWORD hi) { (void)p; (void)lo; (void)hi; }
static DWORD WINAPI armed_thread(void *p)
{
    (void)p;
    RegNotifyChangeKeyValue(g_key, FALSE, REG_NOTIFY_CHANGE_LAST_SET, g_key_evt, TRUE);   /* this thread's watch */
    LARGE_INTEGER due; due.QuadPart = -3000000;   /* 300 ms, its completion routine on this thread */
    SetWaitableTimer(g_timer, &due, 0, timer_apc, NULL, FALSE);
    SetEvent(g_ready);
    for (;;) Sleep(1000);   /* not alertable: the APC never runs here */
}
static int arm_and_check(int via_nt)
{
    int fails = 0;
    if (RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\Hunt6Opus1439", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &g_key, NULL)) return 100;
    g_ready = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_key_evt = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_timer = CreateWaitableTimerW(NULL, TRUE, NULL);
    HANDLE t = CreateThread(NULL, 0, armed_thread, NULL, 0, NULL);
    WaitForSingleObject(g_ready, 5000);
    if (via_nt) {
        typedef LONG (NTAPI *ntterm_t)(HANDLE, LONG);
        ntterm_t nt = (ntterm_t)proc("ntdll.dll", "NtTerminateProcess");
        if (!nt || nt(NULL, 7) != 0) fails += 10;
    } else if (!TerminateThread(t, 7)) fails += 10;
    if (WaitForSingleObject(t, 5000) != WAIT_OBJECT_0) fails++;
    DWORD code = 0;
    if (!GetExitCodeThread(t, &code) || code != 7) fails++;
    /* Windows: the ended thread's (not thread-agnostic) watch is signalled, its timer with a completion routine cancelled */
    if (WaitForSingleObject(g_key_evt, 2000) != WAIT_OBJECT_0) { fails++; fprintf(stderr, "registry watch of the ended thread not signalled\n"); }
    if (WaitForSingleObject(g_timer, 800) != WAIT_TIMEOUT) { fails++; fprintf(stderr, "timer of the ended thread still fired\n"); }
    RegSetValueExW(g_key, L"v", 0, REG_DWORD, (const BYTE *)&code, sizeof code);   /* nothing left to fire into */
    RegCloseKey(g_key);
    RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\Hunt6Opus1439");
    CloseHandle(t);
    return fails;
}
static void test_terminate_rundown(const char *self)
{
    CHECK(arm_and_check(0) == 0, "TerminateThread rundown");
    /* NtTerminateProcess(NULL): every other thread ends, the caller goes on: in a child of our own */
    char cmd[MAX_PATH + 32]; snprintf(cmd, sizeof cmd, "\"%s\" ntterm", self);
    STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi;
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "CreateProcessA(ntterm) %lu", GetLastError());
    if (pi.hProcess) {
        DWORD code = 99;
        WaitForSingleObject(pi.hProcess, 30000);
        GetExitCodeProcess(pi.hProcess, &code);
        CHECK(code == 0, "NtTerminateProcess(NULL) rundown child exit %lu", code);
        CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    }
}

/* ------------------------------------------------------------------ msvcrt allocation & strings */
static void test_crt(void)
{
    const int x64 = sizeof(void *) == 8;
    typedef void *(__cdecl *new_t)(size_t);
    typedef void (__cdecl *del_t)(void *);
    new_t nw = (new_t)proc("msvcrt.dll", x64 ? "??2@YAPEAX_K@Z" : "??2@YAPAXI@Z");
    del_t dl = (del_t)proc("msvcrt.dll", x64 ? "??3@YAXPEAX@Z" : "??3@YAXPAX@Z");
    CHECK(nw && dl, "operator new/delete exports");
    if (nw && dl) {
        for (size_t n = 0; n < 5000; n += 97) { char *p = (char *)nw(n); CHECK(p != NULL, "new(%u)", (unsigned)n); if (p) { memset(p, 0x5A, n); dl(p); } }
        dl(NULL);
    }
    typedef int (__cdecl *getpid_t)(void);
    getpid_t gp = (getpid_t)proc("msvcrt.dll", "_getpid");
    CHECK(gp && (DWORD)gp() == GetCurrentProcessId(), "_getpid %d vs %lu", gp ? gp() : -1, GetCurrentProcessId());
    typedef void *(__cdecl *recalloc_t)(void *, size_t, size_t);
    typedef void *(__cdecl *expand_t)(void *, size_t);
    recalloc_t rc = (recalloc_t)proc("msvcrt.dll", "_recalloc");
    expand_t ex = (expand_t)proc("msvcrt.dll", "_expand");
    if (rc && ex && dl) {
        BYTE *p = (BYTE *)rc(NULL, 4, 8);
        CHECK(p && !p[31], "_recalloc zeroed");
        p = (BYTE *)rc(p, 8, 8);
        CHECK(p && !p[63], "_recalloc grown zeroed");
        CHECK(p && ex(p, 16) == p, "_expand shrink in place");
        CHECK(!rc(NULL, (size_t)-1, 16), "_recalloc overflow");
        typedef void (__cdecl *free_t)(void *); free_t fr = (free_t)proc("msvcrt.dll", "free");
        if (fr) fr(p);
    }
    typedef char *(__cdecl *strcat_t)(char *, const char *);
    typedef char *(__cdecl *strncat_t)(char *, const char *, size_t);
    typedef char *(__cdecl *strpbrk_t)(const char *, const char *);
    typedef size_t (__cdecl *strspn_t)(const char *, const char *);
    typedef int (__cdecl *atoi_t)(const char *);
    typedef long (__cdecl *atol_t)(const char *);
    typedef int (__cdecl *wcsicmp_t)(const WCHAR *, const WCHAR *);
    strcat_t sc = (strcat_t)proc("msvcrt.dll", "strcat");
    strncat_t snc = (strncat_t)proc("msvcrt.dll", "strncat");
    strpbrk_t spb = (strpbrk_t)proc("msvcrt.dll", "strpbrk");
    strspn_t ss = (strspn_t)proc("msvcrt.dll", "strspn"), scs = (strspn_t)proc("msvcrt.dll", "strcspn");
    atoi_t ai = (atoi_t)proc("msvcrt.dll", "atoi");
    atol_t al = (atol_t)proc("msvcrt.dll", "atol");
    wcsicmp_t wi = (wcsicmp_t)proc("msvcrt.dll", "_wcsicmp");
    CHECK(sc && snc && spb && ss && scs && ai && al && wi, "msvcrt string exports");
    if (!(sc && snc && spb && ss && scs && ai && al && wi)) return;
    char b[32] = "ab";
    CHECK(sc(b, "cd") == b && !strcmp(b, "abcd"), "strcat '%s'", b);
    CHECK(snc(b, "efgh", 2) == b && !strcmp(b, "abcdef"), "strncat '%s'", b);
    CHECK(snc(b, "", 5) == b && !strcmp(b, "abcdef"), "strncat empty");
    const char *hw = "hello, world";
    CHECK(spb(hw, " ,") == hw + 5, "strpbrk");
    CHECK(spb("abc", "xyz") == NULL && spb("abc", "") == NULL, "strpbrk none");
    CHECK(ss("aabbcx", "ab") == 4 && ss("", "a") == 0 && ss("abc", "") == 0 && ss("\xff\xfe" "a", "\xfe\xff") == 2, "strspn");
    CHECK(scs("abc;def", ";") == 3 && scs("abc", "") == 3 && scs("\x80z", "z") == 1, "strcspn");
    CHECK(ai("  -123x") == -123 && ai("+42") == 42 && ai("4294967296") == 0 && al("\t2147483647") == 2147483647, "atoi/atol");
    CHECK(wi(L"HeLLo", L"hello") == 0 && wi(L"a", L"B") < 0 && wi(L"[", L"a") < 0, "_wcsicmp");
}

/* ------------------------------------------------------------------ Schedule: demand start through RPC lookup */
static const RPC_CLIENT_INTERFACE kSchRpcIf = {
    sizeof(RPC_CLIENT_INTERFACE),
    { { 0x86d35949, 0x83c9, 0x4044, { 0xb4, 0x24, 0xdb, 0x36, 0x32, 0x31, 0xfd, 0x0c } }, { 1, 0 } },
    { { 0x8a885d04, 0x1ceb, 0x11c9, { 0x9f, 0xe8, 0x08, 0x00, 0x2b, 0x10, 0x48, 0x60 } }, { 2, 0 } },
    NULL, 0, NULL, 0, NULL, 0
};
struct sched_race_res { HANDLE go; RPC_STATUS bind_st, ep_st, call_st; uint32_t ver, hr; };
static DWORD WINAPI sched_demand_worker(void *p)
{
    struct sched_race_res *r = (struct sched_race_res *)p;
    r->bind_st = r->ep_st = r->call_st = RPC_S_INVALID_BINDING;
    r->ver = 0; r->hr = 1;
    WaitForSingleObject(r->go, 5000);
    unsigned char *sb = NULL; RPC_BINDING_HANDLE h = NULL;
    r->bind_st = RpcStringBindingComposeA(NULL, (unsigned char *)"ncalrpc", NULL, NULL, NULL, &sb);
    if (r->bind_st == RPC_S_OK) r->bind_st = RpcBindingFromStringBindingA(sb, &h);
    if (sb) RpcStringFreeA(&sb);
    if (r->bind_st != RPC_S_OK) return 0;
    r->ep_st = RpcEpResolveBinding(h, (RPC_IF_HANDLE)&kSchRpcIf);
    if (r->ep_st == RPC_S_OK) {
        RPC_MESSAGE msg; memset(&msg, 0, sizeof msg);
        msg.Handle = h; msg.DataRepresentation = 0x10; msg.ProcNum = 0; msg.RpcInterfaceInformation = (void *)&kSchRpcIf;
        r->call_st = I_RpcGetBuffer(&msg);
        if (r->call_st == RPC_S_OK) r->call_st = I_RpcSendReceive(&msg);
        if (r->call_st == RPC_S_OK) {
            if (msg.BufferLength >= 8) { memcpy(&r->ver, msg.Buffer, 4); memcpy(&r->hr, (BYTE *)msg.Buffer + 4, 4); }
            I_RpcFreeBuffer(&msg);
        }
    }
    RpcBindingFree(&h);
    return 0;
}
static void test_schedule_rpc(void)
{
    /* Concurrent demand-start: 4 threads resolve & call SchRpcHighestVersion at once while Schedule is cold */
    HANDLE go = CreateEventW(NULL, TRUE, FALSE, NULL);
    struct sched_race_res res[4];
    HANDLE th[4] = { 0 };
    for (int i = 0; i < 4; i++) {
        memset(&res[i], 0, sizeof res[i]);
        res[i].go = go;
        th[i] = CreateThread(NULL, 0, sched_demand_worker, &res[i], 0, NULL);
        CHECK(th[i] != NULL, "CreateThread(sched_demand_worker %d)", i);
    }
    Sleep(20);
    SetEvent(go);
    WaitForMultipleObjects(4, th, TRUE, 30000);
    for (int i = 0; i < 4; i++) {
        if (th[i]) CloseHandle(th[i]);
        CHECK(res[i].bind_st == RPC_S_OK, "worker %d binding st=%ld", i, res[i].bind_st);
        CHECK(res[i].ep_st == RPC_S_OK, "worker %d RpcEpResolveBinding(SchRpc) st=%ld", i, res[i].ep_st);
        CHECK(res[i].call_st == RPC_S_OK && res[i].hr == 0 && res[i].ver == 0x00010006u,
              "worker %d SchRpcHighestVersion st=%ld hr=%#x ver=%#x", i, res[i].call_st, res[i].hr, res[i].ver);
    }
    CloseHandle(go);
}

int main(int argc, char **argv)
{
    if (argc > 1 && !strcmp(argv[1], "ntterm")) return arm_and_check(1);
    test_env_peb();   /* first: before anything makes the CRT's wide table */
    test_propsheet_destroyed();
    test_spool_symlinks();
    test_hglobal_stream();
    test_encode_len();
    test_nls();
    test_crt();
    char self[MAX_PATH]; GetModuleFileNameA(NULL, self, MAX_PATH);
    test_terminate_rundown(self);
    test_schedule_rpc();
    if (g_fail) { printf("HUNT6_OPUS_P0_1439 FAIL (%d)\n", g_fail); return 1; }
    printf("HUNT6_OPUS_P0_1439 OK\n");
    return 0;
}
