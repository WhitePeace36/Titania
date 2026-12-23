/*
 * sweep157_oracle.c - suite "q1440krn3": waits, lists, views, files (questions 151, 141, 142, 143, 147).
 *   regwait  RegisterWaitForSingleObject and MFPutWaitingWorkItem with unusual handles; a refused SetThreadpoolWait
 *   slist    InterlockedPopEntrySList with the entry on a guard, no-access or freed page
 *   view     UnmapViewOfFile2 and NtUnmapViewOfSectionEx with unknown flags, on this and on another process
 *   slash    "file\" and links with a closing backslash
 *   links    junctions to unusual targets
 *   timer    NtCancelTimer and the state of the timer
 *   child    priority of a suspended child
 *   stack    an exception with little stack left; nested kernel callbacks; a longjmp out of a sent message
 * Frame and output: see q1440.h.
 */
#include "q1440.h"
#ifdef _MSC_VER
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "advapi32.lib")
#endif
static WCHAR g_self[MAX_PATH];

/* ==== regwait ==== */
static volatile LONG g_calls, g_timeouts;
static VOID CALLBACK wait_cb(void *p, BOOLEAN t) { (void)p; if (t) InterlockedIncrement(&g_timeouts); InterlockedIncrement(&g_calls); }
static VOID CALLBACK tp_cb(PTP_CALLBACK_INSTANCE i, void *c, PTP_WAIT w, TP_WAIT_RESULT r) { (void)i; (void)c; (void)w; (void)r; InterlockedIncrement(&g_calls); }
static void grp_regwait(int arg)
{
    static const char *const hn[] = { "std_input(-10)", "std_output(-11)", "std_error(-12)" };
    static const char *const vn[] = { "null", "event_set", "event_not_set", "closed_handle", "registry_key" };
    HMODULE mf = LoadLibraryW(L"mfplat.dll");
    PF(HRESULT, (WINAPI *st))(ULONG, DWORD) = mf ? GET(mf, "MFStartup") : NULL;
    PF(HRESULT, (WINAPI *put))(HANDLE, LONG, void *, ULONGLONG *) = mf ? GET(mf, "MFPutWaitingWorkItem") : NULL;
    int i, v;
    (void)arg;
    for (i = 0; i < 3; i++) for (v = 0; v < 5; v++) {
        HANDLE h = NULL, r = NULL; HKEY k; NTS s;
        if (!CASE("RegisterWaitForSingleObject.%s.%s", hn[i], vn[v])) continue;
        if (v == 1 || v == 2 || v == 3) h = CreateEventW(NULL, TRUE, v == 1, NULL);
        if (v == 3) CloseHandle(h);
        if (v == 4) { RegOpenKeyExW(HKEY_CURRENT_USER, L"Software", 0, KEY_READ, &k); h = k; }
        SetStdHandle((DWORD)(-10 - i), h); g_calls = g_timeouts = 0;
        CALL(RegisterWaitForSingleObject(&r, (HANDLE)(LONG_PTR)(-10 - i), wait_cb, NULL, 150, WT_EXECUTEONLYONCE));
        s = 0; if (g_ret) Sleep(350);
        ROW("wait_handle=%d calls=%ld timeouts=%ld", r != NULL, g_calls, g_timeouts); (void)s;
        (void)r;      /* no UnregisterWaitEx: it never returned after the exception */
        NEXT_PROCESS();
    }
    for (v = 0; v < 6; v++) {
        static const char *const n[] = { "null", "invalid(-1)", "closed_handle", "registry_key", "std_input(-10)", "null_result.good_event" };
        HANDLE h = NULL; ULONGLONG key = 0x1440; HKEY k;
        if (!CASE("MFPutWaitingWorkItem.%s", n[v])) continue;
        if (!put || !st || st(0x20070, 0)) { SKIPROW("no_mfplat"); continue; }
        if (v == 1) h = INVALID_HANDLE_VALUE;
        if (v == 2) { h = CreateEventW(NULL, TRUE, FALSE, NULL); CloseHandle(h); }
        if (v == 3) { RegOpenKeyExW(HKEY_CURRENT_USER, L"Software", 0, KEY_READ, &k); h = k; }
        if (v == 4) h = (HANDLE)(LONG_PTR)-10;
        if (v == 5) h = CreateEventW(NULL, TRUE, FALSE, NULL);
        CALL(put(h, 0, NULL, &key)); ROWST("key=%s", key == 0x1440 ? "not_written" : key ? "some" : "0");
        NEXT_PROCESS();
    }
    for (v = 0; v < 3; v++) {
        static const char *const n[] = { "null", "closed_handle", "registry_key" };
        HANDLE e, h = NULL; TP_WAIT *w; HKEY k; LONG after; DWORD x;
        if (!CASE("SetThreadpoolWait.earlier_wait_then.%s", n[v])) continue;
        e = CreateEventW(NULL, TRUE, FALSE, NULL); w = CreateThreadpoolWait(tp_cb, NULL, NULL); g_calls = 0;
        SetThreadpoolWait(w, e, NULL); Sleep(50);
        if (v == 1) { h = CreateEventW(NULL, TRUE, FALSE, NULL); CloseHandle(h); }
        if (v == 2) { RegOpenKeyExW(HKEY_CURRENT_USER, L"Software", 0, KEY_READ, &k); h = k; }
        CALL((SetThreadpoolWait(w, h, NULL), 1)); x = g_exc; after = g_calls; SetEvent(e); Sleep(150);
        ROW("exception=%lX calls_before_the_first_event=%ld after=%ld", x, after, g_calls);
        NEXT_PROCESS();
    }
}

/* ==== slist ==== */
static void grp_slist(int arg)
{
    static const char *const pn[] = { "guard", "noaccess", "freed", "guard.second_entry" };
    int i;
    (void)arg;
    for (i = 0; i < 4; i++) {
        SLIST_HEADER *h; SLIST_ENTRY *a, *b, *r; DWORD old = 0; BYTE *p; USHORT d; MEMORY_BASIC_INFORMATION mi;
        if (!CASE("InterlockedPopEntrySList.%s", pn[i])) continue;
        h = _aligned_malloc(sizeof *h, 16); InitializeSListHead(h);
        p = VirtualAlloc(NULL, 0x3000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE); a = (void *)p; b = (void *)(p + 0x1000);
        InterlockedPushEntrySList(h, i == 3 ? a : b); InterlockedPushEntrySList(h, i == 3 ? b : a);   /* first: a (b for the last case) */
        if (i == 0 || i == 3) VirtualProtect(p, 0x1000, PAGE_READWRITE | PAGE_GUARD, &old);
        if (i == 1) VirtualProtect(p, 0x1000, PAGE_NOACCESS, &old);
        if (i == 2) VirtualFree(p, 0, MEM_RELEASE);
        CALL((LONG_PTR)InterlockedPopEntrySList(h)); r = (SLIST_ENTRY *)(ULONG_PTR)g_ret; d = QueryDepthSList(h); memset(&mi, 0, sizeof mi); VirtualQuery(p, &mi, sizeof mi);
        g_ret = r == NULL ? 0 : r == a ? 1 : 2; g_err = SEED;
        ROW("(0 null, 1 the page's entry, 2 the other) depth=%u protection_now=%lX", d, i == 2 ? 0 : mi.Protect);
        NEXT_PROCESS();
    }
}

/* ==== view ==== */
static void grp_view(int arg)
{
    static const ULONG fl[] = { 0, 1, 2, 3, 4, 8, 0x10, 0x100, 0x80000000 };
    HMODULE kb = GetModuleHandleW(L"kernelbase.dll");
    PF(BOOL, (WINAPI *um2))(HANDLE, void *, ULONG) = GET(kb, "UnmapViewOfFile2");
    PF(void *, (WINAPI *mv3))(HANDLE, HANDLE, void *, ULONG64, SIZE_T, ULONG, ULONG, void *, ULONG) = GET(kb, "MapViewOfFile3");
    PF(NTS, (NTAPI *nux))(HANDLE, void *, ULONG) = GET(g_nt, "NtUnmapViewOfSectionEx");
    int o, i, f;
    (void)arg;
    for (f = 0; f < 2; f++) for (o = 0; o < 2; o++) for (i = 0; i < 9; i++) {
        STARTUPINFOW si; PROCESS_INFORMATION pi; HANDLE s, p; void *v; MEMORY_BASIC_INFORMATION m; WCHAR c[MAX_PATH + 20];
        if (!CASE("%s.%s.flags_%lX", f ? "NtUnmapViewOfSectionEx" : "UnmapViewOfFile2", o ? "another_process" : "own", fl[i])) continue;
        memset(&pi, 0, sizeof pi); memset(&si, 0, sizeof si); si.cb = sizeof si; _snwprintf(c, MAX_PATH + 20, L"\"%ls\" stay", g_self);
        if (o) CreateProcessW(g_self, c, NULL, NULL, FALSE, CREATE_SUSPENDED | CREATE_NO_WINDOW, NULL, NULL, &si, &pi);
        p = o ? pi.hProcess : GetCurrentProcess();
        s = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 0x10000, NULL);
        v = mv3 ? mv3(s, p, NULL, 0, 0, 0, PAGE_READWRITE, NULL, 0) : NULL;
        if (!v || !um2 || !nux) { SKIPROW("no_view"); continue; }
        if (f) CALL(nux(p, v, fl[i])); else CALL(um2(p, v, fl[i]));
        memset(&m, 0, sizeof m); VirtualQueryEx(p, v, &m, sizeof m);
        if (f) ROWST("state_now=%lX", m.State); else ROW("state_now=%lX", m.State);
        if (o) { TerminateProcess(pi.hProcess, 0); CloseHandle(pi.hProcess); CloseHandle(pi.hThread); } else if (m.State == MEM_COMMIT) UnmapViewOfFile(v);
        CloseHandle(s);
    }
}

/* ==== slash ==== */
static NTS nt_open(const WCHAR *dos, ULONG disp, ULONG opt, HANDLE *h, ULONG_PTR *info)
{
    PF(NTS, (NTAPI *cf))(HANDLE *, ULONG, OAttr *, Iosb *, LARGE_INTEGER *, ULONG, ULONG, ULONG, ULONG, void *, ULONG) = GET(g_nt, "NtCreateFile");
    WCHAR p[MAX_PATH + 8]; UStr u; OAttr a; Iosb io; NTS s;
    _snwprintf(p, MAX_PATH + 8, L"\\??\\%ls", dos); u.Buffer = p; u.Length = (USHORT)(wcslen(p) * 2); u.MaximumLength = u.Length;
    memset(&a, 0, sizeof a); a.Length = sizeof a; a.ObjectName = &u; a.Attributes = 0x40; memset(&io, 0, sizeof io); io.Information = 99;
    s = cf(h, FILE_READ_ATTRIBUTES | SYNCHRONIZE, &a, &io, NULL, 0x80, 7, disp, opt, NULL, 0); *info = io.Information;
    return s;
}
static BOOL junction(const WCHAR *path, const WCHAR *target)
{
    struct { DWORD tag; WORD len, res, so, sl, po, pl; WCHAR p[400]; } r; DWORD n; BOOL ok; HANDLE h;
    CreateDirectoryW(path, NULL);
    h = CreateFileW(path, GENERIC_WRITE, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    memset(&r, 0, sizeof r); r.tag = IO_REPARSE_TAG_MOUNT_POINT; r.sl = (WORD)(wcslen(target) * 2); r.po = r.sl + 2; wcscpy(r.p, target); r.len = (WORD)(8 + r.sl + 4);
    ok = DeviceIoControl(h, FSCTL_SET_REPARSE_POINT, &r, 8 + r.len, NULL, 0, &n, NULL); CloseHandle(h);
    return ok;
}
static void grp_slash(int arg)
{
    static const char *const kn[] = { "file", "directory", "missing", "missing_below_a_file", "link_to_file", "link_to_directory", "dangling_file_link", "dangling_directory_link" };
    static const WCHAR *const kp[] = { L"f.txt", L"d", L"none", L"f.txt\\x", L"lf", L"ld", L"df", L"dd" };
    static const ULONG opt[] = { 0x20, 0x21, 0x60, 0x61, 0x200060 }, disp[] = { 1, 2, 3, 5 };
    WCHAR p[MAX_PATH], q[MAX_PATH]; int k, o, d; HANDLE h; ULONG_PTR info;
    (void)arg;
    CloseHandle(CreateFileW(path_in(p, L"f.txt"), GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL)); CreateDirectoryW(path_in(p, L"d"), NULL);
    CreateSymbolicLinkW(path_in(p, L"lf"), path_in(q, L"f.txt"), 2); CreateSymbolicLinkW(path_in(p, L"ld"), path_in(q, L"d"), 3);
    CreateSymbolicLinkW(path_in(p, L"df"), path_in(q, L"nofile"), 2); CreateSymbolicLinkW(path_in(p, L"dd"), path_in(q, L"nodir"), 3);
    for (k = 0; k < 8; k++) {
        WCHAR n[60]; _snwprintf(n, 60, L"%ls\\", kp[k]); path_in(p, n);
        for (o = 0; o < 5; o++) {
            if (!CASE("NtCreateFile.%s_with_backslash.OPEN.options_%lX", kn[k], opt[o])) continue;
            h = NULL; CALL(nt_open(p, 1, opt[o], &h, &info)); ROWST("information=%lu", (DWORD)info); if (h) CloseHandle(h);
        }
        for (d = 0; d < 2; d++) {
            if (!CASE("CreateFileW.%s_with_backslash.flags_%s", kn[k], d ? "BACKUP_SEMANTICS" : "0")) continue;
            CALL((LONG_PTR)CreateFileW(p, FILE_READ_ATTRIBUTES, 7, NULL, OPEN_EXISTING, d ? FILE_FLAG_BACKUP_SEMANTICS : 0, NULL)); h = (HANDLE)(LONG_PTR)g_ret;
            g_ret = h != INVALID_HANDLE_VALUE; ROW("-"); if (g_ret) CloseHandle(h);
        }
        if (k == 2 || k == 0 || k >= 6) for (d = 1; d < 4; d++) for (o = 0; o < 3; o += 2) {
            if (!CASE("NtCreateFile.%s_with_backslash.%s.options_%lX", kn[k], d == 1 ? "CREATE" : d == 2 ? "OPEN_IF" : "OVERWRITE_IF", opt[o])) continue;
            h = NULL; CALL(nt_open(p, disp[d], opt[o], &h, &info)); ROWST("information=%lu", (DWORD)info);
            if (h) CloseHandle(h);
            path_in(q, k == 6 ? L"nofile" : k == 7 ? L"nodir" : L"none"); DeleteFileW(q); RemoveDirectoryW(q);
        }
    }
    path_in(p, L"");
}

/* ==== links ==== */
static void grp_links(int arg)
{
    static const char *const tn[] = { "directory", "GLOBALROOT_volume", "Device_HarddiskVolume", "GLOBAL??", "UNC_localhost_share", "UNC_alone", "missing_directory", "no_prefix", "file" };
    WCHAR p[MAX_PATH], q[MAX_PATH], t[500], dv[200], drv[3], rest[MAX_PATH]; int i; HMODULE k = g_k32;
    PF(BOOL, (WINAPI *dvm))(const WCHAR *) = GET(k, "DeleteVolumeMountPointW");
    (void)arg;
    path_in(q, L"tgt"); CreateDirectoryW(q, NULL); { WCHAR f[MAX_PATH]; _snwprintf(f, MAX_PATH, L"%ls\\in.txt", q); CloseHandle(CreateFileW(f, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL)); }
    wcsncpy(drv, q, 2); drv[2] = 0; wcscpy(rest, q + 2); dv[0] = 0; QueryDosDeviceW(drv, dv, 200);
    for (i = 0; i < 9; i++) {
        WIN32_FIND_DATAW fd; WCHAR s[MAX_PATH]; HANDLE f; int n = 0; DWORD e1, e2, a1, a2, e3; BOOL made;
        if (!CASE("junction_to.%s", tn[i])) continue;
        switch (i) {
        case 0: _snwprintf(t, 500, L"\\??\\%ls", q); break;
        case 1: _snwprintf(t, 500, L"\\??\\GLOBALROOT%ls%ls", dv, rest); break;
        case 2: _snwprintf(t, 500, L"%ls%ls", dv, rest); break;
        case 3: _snwprintf(t, 500, L"\\GLOBAL??\\%ls", q); break;
        case 4: _snwprintf(t, 500, L"\\??\\UNC\\localhost\\%lc$%ls", drv[0], rest); break;
        case 5: wcscpy(t, L"\\??\\UNC\\"); break;
        case 6: _snwprintf(t, 500, L"\\??\\%ls_none", q); break;
        case 7: wcscpy(t, q); break;
        default: _snwprintf(t, 500, L"\\??\\%ls\\in.txt", q); break;
        }
        path_in(p, L"jj"); made = junction(p, t);
        _snwprintf(s, MAX_PATH, L"%ls\\*", p); SetLastError(0); f = FindFirstFileW(s, &fd); e1 = GetLastError();
        if (f != INVALID_HANDLE_VALUE) { do n++; while (FindNextFileW(f, &fd)); FindClose(f); }
        SetLastError(0); a1 = GetFileAttributesW(p); e2 = GetLastError();
        _snwprintf(s, MAX_PATH, L"%ls\\in.txt", p); SetLastError(0); a2 = GetFileAttributesW(s); e3 = GetLastError();
        CALL(made); g_err = SEED;
        ROW("(junction set) listing: error=%lu names=%d; attributes=%lX/%lu; attributes_of_a_file_below=%lX/%lu", e1, n, a1, e2, a2, e3);
        RemoveDirectoryW(p);
    }
    for (i = 0; i < 6; i++) {
        static const char *const n[] = { "junction", "junction.with_backslash", "directory_link.with_backslash", "directory.with_backslash", "missing.with_backslash", "file.with_backslash" };
        WCHAR s[MAX_PATH]; DWORD a;
        if (!CASE("DeleteVolumeMountPointW.%s", n[i])) continue;
        path_in(p, L"mp"); _snwprintf(t, 500, L"\\??\\%ls", q);
        if (i < 2) junction(p, t); if (i == 2) CreateSymbolicLinkW(p, q, 3); if (i == 3) CreateDirectoryW(p, NULL);
        if (i == 5) CloseHandle(CreateFileW(p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL));
        _snwprintf(s, MAX_PATH, i ? L"%ls\\" : L"%ls", p); CALL(dvm(s)); a = GetFileAttributesW(p);
        ROW("attributes_afterwards=%lX", a); RemoveDirectoryW(p); DeleteFileW(p);
    }
    for (i = 0; i < 4; i++) {
        static const char *const n[] = { "NUL", "volume_C", "file", "directory" }; static const WCHAR *const w[] = { L"NUL", L"\\\\.\\C:" };
        PF(NTS, (NTAPI *qf))(HANDLE, Iosb *, void *, ULONG, int) = GET(g_nt, "NtQueryInformationFile"); ULONG m = 0x1440; Iosb io; HANDLE h;
        if (!CASE("FileModeInformation.%s", n[i])) continue;
        h = CreateFileW(i < 2 ? w[i] : i == 3 ? q : path_in(p, L"m.txt"), i == 1 ? FILE_READ_ATTRIBUTES | SYNCHRONIZE : GENERIC_READ, 7, NULL, i == 2 ? CREATE_ALWAYS : OPEN_EXISTING, i == 3 ? FILE_FLAG_BACKUP_SEMANTICS : 0, NULL);
        CALL(qf(h, &io, &m, sizeof m, 16)); ROWST("opened=%d mode=%lX", h != INVALID_HANDLE_VALUE, m); CloseHandle(h);
    }
}

/* ==== timer ==== */
static void grp_timer(int arg)
{
    PF(NTS, (NTAPI *cn))(HANDLE, BOOLEAN *) = GET(g_nt, "NtCancelTimer"); PF(NTS, (NTAPI *qt))(HANDLE, int, void *, ULONG, ULONG *) = GET(g_nt, "NtQueryTimer");
    int m, p, f; (void)arg;
    for (m = 0; m < 2; m++) for (p = 0; p < 2; p++) for (f = 0; f < 2; f++) {
        HANDLE t; LARGE_INTEGER d; struct { LARGE_INTEGER rem; BOOLEAN sig; } q; BOOLEAN st = 9; DWORD w;
        if (!CASE("NtCancelTimer.%s.%s.%s", m ? "manual" : "auto", p ? "periodic" : "once", f ? "fired" : "not_fired")) continue;
        t = CreateWaitableTimerW(NULL, m, NULL); d.QuadPart = f ? -200000 : -100000000; SetWaitableTimer(t, &d, p ? 5000 : 0, NULL, NULL, FALSE); Sleep(f ? 100 : 10);
        CALL(cn(t, &st)); memset(&q, 9, sizeof q); qt(t, 0, &q, sizeof q, NULL); w = WaitForSingleObject(t, 0);
        ROWST("CurrentState=%d signalled_now=%d remaining=%s wait=%lX", st, q.sig, q.rem.QuadPart == 0 ? "0" : q.rem.QuadPart > 0 ? "positive" : "negative", w); CloseHandle(t);
    }
}

/* ==== child ==== */
static void grp_child(int arg)
{
    static const DWORD c[] = { 0, IDLE_PRIORITY_CLASS, BELOW_NORMAL_PRIORITY_CLASS, HIGH_PRIORITY_CLASS, REALTIME_PRIORITY_CLASS }; int i; (void)arg;
    for (i = 0; i < 5; i++) {
        STARTUPINFOW si; PROCESS_INFORMATION pi; WCHAR w[MAX_PATH + 20]; DWORD a, b, x; BOOL b1 = 9, b2 = 9, b3 = 9, s1, s2;
        if (!CASE("suspended_child.class_%lX", c[i])) continue;
        memset(&si, 0, sizeof si); si.cb = sizeof si; _snwprintf(w, MAX_PATH + 20, L"\"%ls\" boost", g_self);
        if (!CreateProcessW(g_self, w, NULL, NULL, FALSE, CREATE_SUSPENDED | CREATE_NO_WINDOW | c[i], NULL, NULL, &si, &pi)) { SKIPROW("no_child"); continue; }
        a = GetPriorityClass(pi.hProcess); GetProcessPriorityBoost(pi.hProcess, &b1); s1 = SetProcessPriorityBoost(pi.hProcess, TRUE); GetProcessPriorityBoost(pi.hProcess, &b2);
        s2 = SetPriorityClass(pi.hProcess, IDLE_PRIORITY_CLASS); b = GetPriorityClass(pi.hProcess); GetThreadPriorityBoost(pi.hThread, &b3);
        ResumeThread(pi.hThread); WaitForSingleObject(pi.hProcess, 5000); x = 99; GetExitCodeProcess(pi.hProcess, &x);
        CALL(a); g_err = SEED; ROW("(class before) boost_disabled=%d; set=%d now=%d thread=%d; set_class=%d now=%lX; the child sees class_and_boost=%lX", b1, s1, b2, b3, s2, b, x);
        CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    }
}

/* ==== stack ==== */
static volatile DWORD g_code; static volatile LONG_PTR g_left; static DWORD g_want;
static LONG CALLBACK veh(EXCEPTION_POINTERS *x) { g_code = x->ExceptionRecord->ExceptionCode; ExitThread(g_code); }
static LONG_PTR left(void) { MEMORY_BASIC_INFORMATION m; char c; VirtualQuery(&c, &m, sizeof m); return &c - (char *)m.AllocationBase; }
#ifdef _MSC_VER
#pragma warning(disable: 4717)
#endif
static int down(volatile char *q)
{
    volatile char b[600]; b[0] = q ? q[0] : 1;
    if (left() > (LONG_PTR)g_want) return down(b) + b[0];
    g_left = left(); *(volatile int *)(ULONG_PTR)16 = 1;
    return b[0];
}
static DWORD WINAPI deep(void *p) { ULONG g = 0x8000; if (p) SetThreadStackGuarantee(&g); return (DWORD)down(NULL); }
static int g_depth, g_fail; static DWORD g_ferr;
static LRESULT CALLBACK nest(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_CREATE && !g_fail && g_depth < 300) {
        HWND c; g_depth++; SetLastError(0); c = CreateWindowExW(0, L"q1440n", L"", 0, 0, 0, 1, 1, NULL, NULL, NULL, NULL);
        if (!c && !g_fail) { g_fail = g_depth; g_ferr = GetLastError(); }
    }
    return DefWindowProcW(h, m, w, l);
}
static DWORD WINAPI nested(void *p) { WNDCLASSW c; (void)p; memset(&c, 0, sizeof c); c.lpfnWndProc = nest; c.lpszClassName = L"q1440n"; RegisterClassW(&c); CreateWindowExW(0, L"q1440n", L"", 0, 0, 0, 1, 1, NULL, NULL, NULL, NULL); return 0; }
static jmp_buf g_jb; static HWND g_w; static volatile LONG g_back; static volatile DWORD g_serr; static volatile LRESULT g_sres;
static LRESULT CALLBACK jumper(HWND h, UINT m, WPARAM w, LPARAM l) { if (m == WM_USER + 5) longjmp(g_jb, 1); return DefWindowProcW(h, m, w, l); }
static DWORD WINAPI sender(void *p) { SetLastError(SEED); g_sres = p ? (LRESULT)SendMessageTimeoutW(g_w, WM_USER + 5, 0, 0, SMTO_NORMAL, 3000, NULL) : SendMessageW(g_w, WM_USER + 5, 0, 0); g_serr = GetLastError(); InterlockedExchange(&g_back, 1); return 0; }
static void grp_stack(int arg)
{
    static const DWORD kb[] = { 50, 40, 30, 24, 20, 16, 14, 12, 10, 8 }; int i, s; (void)arg;
    for (s = 0; s < 2; s++) for (i = 0; i < 10; i++) {
        DWORD x = 0, w; HANDLE t;
        if (!CASE("access_violation.%s.%lu_KB_left", s ? "guarantee_32K" : "plain", kb[i])) continue;
        AddVectoredExceptionHandler(1, veh); g_want = kb[i] * 1024 + 1200;
        t = CreateThread(NULL, 0x40000, deep, s ? (void *)1 : NULL, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL); w = WaitForSingleObject(t, 4000); GetExitCodeThread(t, &x);
        CALL(w); g_err = SEED; ROW("(wait) handler_code=%08lX thread=%08lX", g_code, x);
        NEXT_PROCESS();
    }
    if (CASE("nested_kernel_callbacks.CreateWindowExW_in_WM_CREATE")) {
        HANDLE t = CreateThread(NULL, 0x4000000, nested, NULL, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL); DWORD w = WaitForSingleObject(t, 9000);
        CALL(w); g_err = SEED; ROW("(wait) depth=%d first_failure_at=%d error=%lu", g_depth, g_fail, g_ferr); NEXT_PROCESS();
    }
    for (i = 0; i < 2; i++) {
        WNDCLASSW c; HANDLE t; DWORD t0; MSG m; volatile int jumped = 0; LONG b1, b2, b3;
        if (!CASE("longjmp_out_of_a_sent_message.%s", i ? "SendMessageTimeoutW" : "SendMessageW")) continue;
        memset(&c, 0, sizeof c); c.lpfnWndProc = jumper; c.lpszClassName = L"q1440j"; RegisterClassW(&c); g_w = CreateWindowExW(0, L"q1440j", L"", 0, 0, 0, 1, 1, NULL, NULL, NULL, NULL);
        t = CreateThread(NULL, 0, sender, i ? (void *)1 : NULL, 0, NULL); Sleep(100);
        if (!setjmp(g_jb)) {
#ifdef _WIN64
            *(uint64_t *)&g_jb = 0;   /* no frame: a plain jump, no unwinding through the callback */
#endif
            t0 = GetTickCount(); while (GetTickCount() - t0 < 1000) { PeekMessageW(&m, NULL, 0, 0, PM_REMOVE); Sleep(5); }
        } else jumped = 1;
        Sleep(200); b1 = g_back; for (t0 = 0; t0 < 20; t0++) { PeekMessageW(&m, NULL, 0, 0, PM_REMOVE); Sleep(5); } b2 = g_back;
        DestroyWindow(g_w); Sleep(200); b3 = g_back; WaitForSingleObject(t, 3500);
        CALL(jumped); g_err = SEED; ROW("(jumped) sender_back: at_once=%ld after_PeekMessage=%ld after_DestroyWindow=%ld in_the_end=%ld result=%ld error=%lX", b1, b2, b3, g_back, (long)g_sres, g_serr);
        NEXT_PROCESS();
    }
}
static const Group groups[] = {
    { "krn3_env", grp_env, 0, 0, 5000 }, { "regwait", grp_regwait, 0, 0, 24000 }, { "slist", grp_slist, 0, 0, 5000 }, { "view", grp_view, 0, 0, 8000 }, { "slash", grp_slash, 0, 0, 6000 },
    { "links", grp_links, 0, 0, 16000 }, { "timer", grp_timer, 0, 0, 4000 }, { "child", grp_child, 0, 0, 6000 }, { "stack", grp_stack, 0, 0, 25000 },
};
int main(int argc, char **argv)
{
    GetModuleFileNameW(NULL, g_self, MAX_PATH);
    if (argc == 2 && !strcmp(argv[1], "stay")) return 0;
    if (argc == 2 && !strcmp(argv[1], "boost")) { BOOL b = 0; GetProcessPriorityBoost(GetCurrentProcess(), &b); return (int)(GetPriorityClass(GetCurrentProcess()) | (b ? 1 : 0)); }
    return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440krn3");
}
