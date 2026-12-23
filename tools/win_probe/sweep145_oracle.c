/*
 * sweep145_oracle.c - suite "q1440krn2": questions 135, 126, 108, 127, 103, 123 and the lists of 128.
 *   unload    RtlGetUnloadEventTraceEx: order of the entries
 *   waits     SetThreadpoolWait and RegisterWaitForSingleObject with handles that cannot be waited for or pseudo handles
 *   mode      FileModeInformation; names with a trailing backslash
 *   timer     what a wait sees after NtCancelTimer
 *   params    SetCurrentDirectoryW with process parameters that cannot be written or read
 *   shared    LR_SHARED icons after FreeLibrary and a second load
 *   rtl       IDWriteTextLayout::HitTestPoint beside a right-to-left line
 *   watch     ReadDirectoryChangesW while another process makes folders and moves things into them
 *   lists     Toolhelp while DLLs come and go, UDP table, registry write times, zones, boot time
 * Frame and output: see q1440.h.
 */
#include "q1440.h"
#include <iphlpapi.h>
#include <tlhelp32.h>
#include <objbase.h>
#include <urlmon.h>
#include <sddl.h>
#ifdef _MSC_VER
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "urlmon.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "uuid.lib")
#endif
static WCHAR g_self[MAX_PATH];
static HANDLE run(const WCHAR *args)
{
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    WCHAR c[3 * MAX_PATH];
    memset(&si, 0, sizeof si); si.cb = sizeof si;
    _snwprintf(c, 3 * MAX_PATH, args[0] == L'!' ? L"%ls" : L"\"%ls\" %ls", args[0] == L'!' ? args + 1 : g_self, args);
    if (!CreateProcessW(NULL, c, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) return NULL;
    CloseHandle(pi.hThread);
    return pi.hProcess;
}

/* ==== unload ==== */
typedef struct { void *base; SIZE_T size; ULONG seq, stamp, sum; WCHAR name[32]; ULONG ver[2]; } Unl;
static void grp_unload(int arg)
{
    static const WCHAR *const d[] = { L"cabinet.dll", L"msimg32.dll", L"avifil32.dll", L"lz32.dll" };
    PF(void, (NTAPI *f))(ULONG **, ULONG **, void **) = GET(g_nt, "RtlGetUnloadEventTraceEx");
    int r, i;
    (void)arg;
    if (!f) return;
    for (r = 0; r < 2; r++) {
        ULONG *sz = NULL, *cnt = NULL;
        Unl *t = NULL;
        char o[900] = "";
        int n = 0;
        if (!CASE("RtlGetUnloadEventTraceEx.%s", r ? "after_70_unloads" : "after_4_unloads")) continue;
        for (i = 0; i < (r ? 70 : 4); i++) { HMODULE m = LoadLibraryW(d[i % 4]); if (m) FreeLibrary(m); }
        CALL((f(&sz, &cnt, (void **)&t), 0));
        if (t && *(void **)t && (ULONG_PTR)*(void **)t > 0x10000 && cnt && sz) {
            Unl *a = *(Unl **)t;
            for (i = 0; i < (int)*cnt; i++) {
                Unl *u = (Unl *)((BYTE *)a + (SIZE_T)i * *sz);
                if (i < 5 || i >= (int)*cnt - 2) n += snprintf(o + n, sizeof o - (size_t)n, " [%d]%lu:%ls", i, u->seq, u->base ? u->name : L"-");
            }
        }
        ROW("size=%lu (own %d) count=%lu entries index:sequence:name%s", sz ? *sz : 0, (int)sizeof(Unl), cnt ? *cnt : 0, o);
    }
}

/* ==== waits ==== */
static HANDLE g_ev;
static void CALLBACK on_wait(void *p, BOOLEAN t) { (void)p; (void)t; SetEvent(g_ev); }
static void CALLBACK on_tpwait(PTP_CALLBACK_INSTANCE i, void *p, PTP_WAIT w, TP_WAIT_RESULT r) { (void)i; (void)w; *(DWORD *)p = r; SetEvent(g_ev); }
static DWORD g_tpr; static HANDLE g_what;
static DWORD WINAPI set_wait(void *p) { SetThreadpoolWait(p, g_what, NULL); return 0; }
static void grp_waits(int arg)
{
    static const char *const n[] = { "event_signalled", "registry_key", "GetCurrentThread", "GetCurrentProcess", "null", "closed_handle", "file", "event_without_SYNCHRONIZE", "INVALID_HANDLE_VALUE", "mutex" };
    int k, how;
    (void)arg;
    g_ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    for (k = 0; k < 10; k++) for (how = 0; how < 2; how++) {
        HANDLE h = NULL, w = NULL;
        WCHAR p[MAX_PATH];
        DWORD got;
        if (!CASE("%s.%s", how ? "SetThreadpoolWait" : "RegisterWaitForSingleObject", n[k])) continue;
        switch (k) {
        case 0: h = CreateEventW(NULL, TRUE, TRUE, NULL); break;
        case 1: { HKEY key; RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE", 0, KEY_READ, &key); h = (HANDLE)key; break; }
        case 2: h = GetCurrentThread(); break;
        case 3: h = GetCurrentProcess(); break;
        case 5: h = CreateEventW(NULL, TRUE, TRUE, NULL); CloseHandle(h); break;
        case 6: h = CreateFileW(path_in(p, L"w"), GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); break;
        case 7: { HANDLE e = CreateEventW(NULL, TRUE, TRUE, NULL); DuplicateHandle(GetCurrentProcess(), e, GetCurrentProcess(), &h, EVENT_MODIFY_STATE, FALSE, 0); break; }
        case 8: h = INVALID_HANDLE_VALUE; break;
        case 9: h = CreateMutexW(NULL, FALSE, NULL); break;
        }
        ResetEvent(g_ev);
        if (!how) {
            CALL(RegisterWaitForSingleObject(&w, h, on_wait, NULL, INFINITE, WT_EXECUTEONLYONCE));
            got = WaitForSingleObject(g_ev, 300);
            ROW("wait_handle=%d callback=%d", w != NULL, got == 0);
        } else {
            PTP_WAIT tw = CreateThreadpoolWait(on_tpwait, &g_tpr, NULL);
            HANDLE t;
            BOOL hang;
            g_tpr = 77; g_what = h;
            CALL((SetThreadpoolWait(tw, h, NULL), 1));
            got = WaitForSingleObject(g_ev, 300);
            { LONGLONG r = g_ret; DWORD e = g_err, x = g_exc; g_what = NULL; t = CreateThread(NULL, 0, set_wait, tw, 0, NULL); hang = WaitForSingleObject(t, 1500) != 0; g_ret = r; g_err = e; g_exc = x; }
            ROW("callback=%d result=%lu taking_it_back_%s", got == 0, g_tpr, hang ? "hangs" : "works");
        }
        NEXT_PROCESS();
    }
}

/* ==== mode ==== */
static void grp_mode(int arg)
{
    static const struct { const char *n; DWORD acc, flags; int dir; } c[] = {
        { "file.plain", GENERIC_READ, 0, 0 }, { "file.overlapped", GENERIC_READ, FILE_FLAG_OVERLAPPED, 0 }, { "file.write_through", GENERIC_WRITE, FILE_FLAG_WRITE_THROUGH, 0 }, { "file.no_buffering", GENERIC_READ, FILE_FLAG_NO_BUFFERING, 0 },
        { "file.sequential", GENERIC_READ, FILE_FLAG_SEQUENTIAL_SCAN, 0 }, { "file.random_access", GENERIC_READ, FILE_FLAG_RANDOM_ACCESS, 0 }, { "file.delete_on_close", GENERIC_READ | DELETE, FILE_FLAG_DELETE_ON_CLOSE, 0 }, { "file.backup_semantics", GENERIC_READ, FILE_FLAG_BACKUP_SEMANTICS, 0 },
        { "file.no_access", 0, 0, 0 }, { "directory.plain", GENERIC_READ, FILE_FLAG_BACKUP_SEMANTICS, 1 }, { "directory.overlapped", GENERIC_READ, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, 1 }, { "directory.no_access", 0, FILE_FLAG_BACKUP_SEMANTICS, 1 },
        { "directory.delete_on_close", DELETE, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_DELETE_ON_CLOSE, 2 }, { "file_link.followed", GENERIC_READ, 0, 3 }, { "file_link.itself", GENERIC_READ, FILE_FLAG_OPEN_REPARSE_POINT, 3 }, { "directory_link.itself", GENERIC_READ, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, 4 } };
    static const struct { const char *n; DWORD disp, flags; int what; } b[] = {
        { "file.open.flags_0", OPEN_EXISTING, 0, 0 }, { "file.open.normal", OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0 }, { "file.open.backup_semantics", OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, 0 }, { "file.open_always.flags_0", OPEN_ALWAYS, 0, 0 }, { "missing.open.flags_0", OPEN_EXISTING, 0, 1 }, { "missing.create_new.flags_0", CREATE_NEW, 0, 1 },
        { "missing.create_always.normal", CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 1 }, { "missing.open_always.backup_semantics", OPEN_ALWAYS, FILE_FLAG_BACKUP_SEMANTICS, 1 }, { "directory.open.flags_0", OPEN_EXISTING, 0, 2 }, { "directory.open.backup_semantics", OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, 2 }, { "missing_parent.open.flags_0", OPEN_EXISTING, 0, 3 } };
    PF(NTS, (NTAPI *q))(HANDLE, Iosb *, void *, ULONG, int) = GET(g_nt, "NtQueryInformationFile");
    WCHAR f[MAX_PATH], d[MAX_PATH], d2[MAX_PATH], l[MAX_PATH], l2[MAX_PATH], p[MAX_PATH];
    HANDLE h;
    int i;
    (void)arg;
    path_in(f, L"m.txt"); path_in(d, L"mdir"); path_in(d2, L"mdir2"); path_in(l, L"mlink"); path_in(l2, L"mdlink");
    CreateDirectoryW(d, NULL); CreateSymbolicLinkW(l, f, 0); CreateSymbolicLinkW(l2, d, 1);
    for (i = 0; i < (int)(sizeof c / sizeof *c); i++) {
        ULONG m = 0xDEADBEEF;
        Iosb io;
        if (!CASE("FileModeInformation.%s", c[i].n)) continue;
        CreateDirectoryW(d2, NULL);
        h = CreateFileW(f, GENERIC_WRITE, 7, NULL, OPEN_ALWAYS, 0, NULL); CloseHandle(h);
        h = CreateFileW(c[i].dir == 0 ? f : c[i].dir == 1 ? d : c[i].dir == 2 ? d2 : c[i].dir == 3 ? l : l2, c[i].acc, 7, NULL, OPEN_EXISTING, c[i].flags, NULL);
        if (h == INVALID_HANDLE_VALUE) { SKIPROW("open"); continue; }
        CALL(q(h, &io, &m, 4, 16));
        ROWST("mode=%lX", m);
        CloseHandle(h);
    }
    for (i = 0; i < (int)(sizeof b / sizeof *b); i++) {
        DWORD at;
        if (!CASE("CreateFileW.trailing_backslash.%s", b[i].n)) continue;
        h = CreateFileW(f, GENERIC_WRITE, 7, NULL, OPEN_ALWAYS, 0, NULL); CloseHandle(h);
        _snwprintf(p, MAX_PATH, L"%ls\\%ls\\", g_dir, b[i].what == 0 ? L"m.txt" : b[i].what == 1 ? L"nothing" : b[i].what == 2 ? L"mdir" : L"nodir\\x");
        PCALL(CreateFileW(p, GENERIC_READ, 7, NULL, b[i].disp, b[i].flags, NULL));
        if ((HANDLE)(ULONG_PTR)g_ret != INVALID_HANDLE_VALUE) { DWORD e = g_err; CloseHandle((HANDLE)(ULONG_PTR)g_ret); g_ret = 1; g_err = e; } else g_ret = 0;
        path_in(p, L"nothing"); at = GetFileAttributesW(p);
        ROW("missing_name_exists_now=%d", at != INVALID_FILE_ATTRIBUTES);
        DeleteFileW(p);
    }
}

/* ==== timer ==== */
static void grp_timer(int arg)
{
    PF(NTS, (NTAPI *ct))(HANDLE, BOOLEAN *) = GET(g_nt, "NtCancelTimer");
    PF(NTS, (NTAPI *qt))(HANDLE, int, void *, ULONG, ULONG *) = GET(g_nt, "NtQueryTimer");
    int k;
    (void)arg;
    for (k = 0; k < 6; k++) {
        static const char *const n[] = { "not_due", "due_and_not_waited_for", "due_and_waited_for", "due_by_a_wait_loop", "set_again_while_signalled", "due_in_the_past" };
        int man;
        for (man = 0; man < 2; man++) {
            HANDLE t;
            LARGE_INTEGER d;
            BOOLEAN st = 77, st2 = 77;
            struct { LARGE_INTEGER left; BOOLEAN state; } bi;
            DWORD w0 = 99, w;
            if (!CASE("NtCancelTimer.%s.%s", n[k], man ? "manual_reset" : "auto_reset")) continue;
            t = CreateWaitableTimerW(NULL, man, NULL);
            d.QuadPart = k == 0 ? -10000000 : k == 5 ? 1 : -10000;
            SetWaitableTimer(t, &d, 0, NULL, NULL, FALSE);
            if (k) Sleep(60);
            if (k == 2) w0 = WaitForSingleObject(t, 0);
            if (k == 3) w0 = WaitForSingleObject(t, 500);
            if (k == 4) { d.QuadPart = -10000000; SetWaitableTimer(t, &d, 0, NULL, NULL, FALSE); }
            memset(&bi, 0, sizeof bi); qt(t, 0, &bi, sizeof bi, NULL);
            CALL(ct(t, &st));
            w = WaitForSingleObject(t, 0);
            ct(t, &st2);
            ROWST("state_before=%d wait_before=%lu CurrentState=%d WaitForSingleObject(0)=%lu second_cancel_state=%d", bi.state, w0, st, w, st2);
            CloseHandle(t);
        }
    }
    if (CASE("NtCancelTimer.race")) {        /* the due time and the cancel at nearly the same moment */
        int i, a = 0, b = 0, c2 = 0, e = 0;
        LARGE_INTEGER f, t0, t1;
        HANDLE t = CreateWaitableTimerW(NULL, TRUE, NULL);
        QueryPerformanceFrequency(&f);
        for (i = 0; i < 1500; i++) {
            LARGE_INTEGER d;
            BOOLEAN st = 77;
            DWORD w;
            d.QuadPart = -5000 - (i % 40) * 100;
            SetWaitableTimer(t, &d, 0, NULL, NULL, FALSE);
            QueryPerformanceCounter(&t0);
            do QueryPerformanceCounter(&t1); while ((t1.QuadPart - t0.QuadPart) * 1000000 / f.QuadPart < 300 + (i % 97) * 10);
            ct(t, &st); w = WaitForSingleObject(t, 0);
            if (!st && w == 0) a++; else if (!st) b++; else if (w == 0) c2++; else e++;
        }
        g_ret = 0; g_exc = 0;
        ROWST("state 0 but the wait succeeds=%s state 0 and no signal=%s state 1 and signal=%s state 1 but no signal=%s", a ? "seen" : "never", b ? "seen" : "never", c2 ? "seen" : "never", e ? "seen" : "never");
    }
}

/* ==== params ==== */
static WCHAR g_cd[MAX_PATH];
static DWORD WINAPI cd_other(void *p) { *(BOOL *)p = SetCurrentDirectoryW(L"C:\\"); return 0; }
static void grp_params(int arg)
{
    static const char *const n[] = { "normal", "readonly", "noaccess", "readonly.longer_path", "readonly.missing_folder" };
    int k;
    (void)arg;
    for (k = 0; k < 5; k++) {
        BYTE *peb, **pp, *old, *cp;
        DWORD o, w;
        ULONG len;
        BOOL b2 = FALSE;
        HANDLE t;
        WCHAR now[MAX_PATH] = L"?";
        if (!CASE("SetCurrentDirectoryW.parameters_%s", n[k])) continue;
#ifdef _WIN64
        peb = *(BYTE **)((BYTE *)NtCurrentTeb() + 0x60); pp = (BYTE **)(peb + 0x20);
#else
        peb = *(BYTE **)((BYTE *)NtCurrentTeb() + 0x30); pp = (BYTE **)(peb + 0x10);
#endif
        old = *pp; len = *(ULONG *)old;     /* MaximumLength */
        cp = VirtualAlloc(NULL, 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        memcpy(cp, old, len < 0x8000 ? len : 0x8000);
        *pp = cp;
        if (k) VirtualProtect(cp, 0x10000, k == 2 ? PAGE_NOACCESS : PAGE_READONLY, &o);
        wcscpy(g_cd, k == 3 ? L"C:\\Windows\\System32\\drivers" : k == 4 ? L"C:\\q1440 missing" : L"C:\\Windows");
        CALL(SetCurrentDirectoryW(g_cd));
        { LONGLONG r = g_ret; DWORD e = g_err, x = g_exc;
          VirtualProtect(cp, 0x10000, PAGE_READWRITE, &o);
          t = CreateThread(NULL, 0, cd_other, &b2, 0, NULL);
          w = WaitForSingleObject(t, 1500);
          if (!w) GetCurrentDirectoryW(MAX_PATH, now);
          g_ret = r; g_err = e; g_exc = x; }
        ROW("the_next_call_on_another_thread=%s", w ? "hangs" : b2 ? "works" : "fails");
        NEXT_PROCESS();
    }
}

/* ==== shared ==== */
static WORD first_icon(HMODULE m);
static BOOL CALLBACK on_grp(HMODULE m, LPCWSTR t, LPWSTR n, LONG_PTR p) { (void)m; (void)t; if (IS_INTRESOURCE(n)) { *(WORD *)p = (WORD)(ULONG_PTR)n; return FALSE; } return TRUE; }
static WORD first_icon(HMODULE m) { WORD id = 0; EnumResourceNamesW(m, (LPCWSTR)RT_GROUP_ICON, on_grp, (LONG_PTR)&id); return id; }
static void icon_says(HICON i, char *o)
{
    ICONINFOEXW x;
    BOOL b;
    memset(&x, 0, sizeof x); x.cbSize = sizeof x;
    b = GetIconInfoExW(i, &x);
    { WCHAR *s = wcsrchr(x.szModName, L'\\'); sprintf(o, "GetIconInfoExW=%d module=%ls resource=%s", b, *x.szModName ? (s ? s + 1 : x.szModName) : L"empty", x.wResID ? "number" : "none"); }
    if (x.hbmColor) DeleteObject(x.hbmColor);
    if (x.hbmMask) DeleteObject(x.hbmMask);
}
static void grp_shared(int arg)
{
    static const char *const n[] = { "LoadIconW", "LoadImageW_LR_SHARED", "LoadIconW.datafile", "LoadImageW_LR_SHARED.datafile", "LoadImageW_not_shared" };
    int k;
    (void)arg;
    for (k = 0; k < 5; k++) {
        const DWORD fl = k == 2 || k == 3 ? LOAD_LIBRARY_AS_DATAFILE : 0;
        HMODULE m, m2, gone;
        HICON a, b, c;
        WORD id;
        char s1[300], s2[300];
        if (!CASE("%s", n[k])) continue;
        m = LoadLibraryExW(L"moricons.dll", NULL, fl);
        id = m ? first_icon(m) : 0;
        if (!id) { SKIPROW("no_module_with_an_icon"); continue; }
#define LOADI(mm) (k == 0 || k == 2 ? LoadIconW(mm, MAKEINTRESOURCEW(id)) : LoadImageW(mm, MAKEINTRESOURCEW(id), IMAGE_ICON, 32, 32, k == 4 ? 0 : LR_SHARED))
        PCALL(LOADI(m)); a = (HICON)(ULONG_PTR)g_ret; b = LOADI(m);
        icon_says(a, s1);
        FreeLibrary(m); gone = GetModuleHandleW(L"moricons.dll");
        icon_says(a, s2);
        m2 = LoadLibraryExW(L"moricons.dll", NULL, fl); c = LOADI(m2);
        g_ret = a != NULL;
        ROW("second_load_same_handle=%d %s; after FreeLibrary: module_gone=%d %s; loaded again: module_at_the_same_address=%d same_icon_handle=%d", a == b, s1, gone == NULL, s2, m == m2, a == c);
        NEXT_PROCESS();
    }
}

/* ==== rtl ==== */
#define VT(o, i) ((*(void ***)(o))[i])
typedef struct { UINT32 pos, len; float l, t, w, h; UINT32 bidi; BOOL text, trim; } HitM;
static void grp_rtl(int arg)
{
    static const GUID iid = { 0xb859ee5a, 0xd838, 0x4b5b, { 0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48 } };
    static const struct { const char *n; const WCHAR *t; int rtl; } tx[] = { { "hebrew_crlf", L"\x05D0\x05D1\x05D2\r\n\x05D3\x05D4", 1 }, { "hebrew_only", L"\x05D0\x05D1\x05D2", 1 }, { "hebrew_crlf_ltr_paragraph", L"\x05D0\x05D1\x05D2\r\n\x05D3\x05D4", 0 }, { "latin_crlf", L"abc\r\nde", 0 }, { "latin_crlf_rtl_paragraph", L"abc\r\nde", 1 } };
    HMODULE d = LoadLibraryW(L"dwrite.dll");
    PF(HRESULT, (WINAPI *mk))(int, const GUID *, void **) = d ? GET(d, "DWriteCreateFactory") : NULL;
    void *f = NULL, *fmt, *lay;
    int k, s;
    (void)arg;
    if (!mk || mk(1, &iid, &f)) return;
    for (k = 0; k < 5; k++) for (s = 0; s < 4; s++) {
        static const char *const sn[] = { "far_left", "far_right", "just_left_of_the_text", "just_right_of_the_text" };
        BOOL tr = 9, in = 9;
        HitM h;
        float met[9], x;
        if (!CASE("HitTestPoint.%s.%s", tx[k].n, sn[s])) continue;
        fmt = lay = NULL; memset(&h, 0, sizeof h);
        ((HRESULT (STDMETHODCALLTYPE *)(void *, const WCHAR *, void *, int, int, int, float, const WCHAR *, void **))VT(f, 15))(f, L"Arial", NULL, 400, 0, 5, 20.0f, L"en-us", &fmt);
        ((HRESULT (STDMETHODCALLTYPE *)(void *, int))VT(fmt, 6))(fmt, tx[k].rtl);
        ((HRESULT (STDMETHODCALLTYPE *)(void *, const WCHAR *, UINT32, void *, float, float, void **))VT(f, 18))(f, tx[k].t, (UINT32)wcslen(tx[k].t), fmt, 300.0f, 100.0f, &lay);
        memset(met, 0, sizeof met);
        ((HRESULT (STDMETHODCALLTYPE *)(void *, float *))VT(lay, 60))(lay, met);    /* left, top, width, widthIncl, height ... */
        x = s == 0 ? -50.0f : s == 1 ? 350.0f : s == 2 ? met[0] - 1 : met[0] + met[3] + 1;
        CALL(((HRESULT (STDMETHODCALLTYPE *)(void *, float, float, BOOL *, BOOL *, HitM *))VT(lay, 64))(lay, x, 5.0f, &tr, &in, &h));
        ROWST("position=%u length=%u trailing=%d inside=%d bidi=%u is_text=%d box_width_zero=%d", h.pos, h.len, tr, in, h.bidi, h.text, h.w == 0);
    }
}

/* ==== watch: <exe> fsop N DIR does the changes ==== */
static int fsop(int n, const char *dir8)
{
    WCHAR d[MAX_PATH], a[MAX_PATH], b[MAX_PATH], c[MAX_PATH];
    HANDLE h;
    MultiByteToWideChar(CP_ACP, 0, dir8, -1, d, MAX_PATH);
    if (n == 0 || n == 3) {
        _snwprintf(a, MAX_PATH, L"%ls\\watched\\new", d); CreateDirectoryW(a, NULL);
        if (n == 3) Sleep(400);
        _snwprintf(b, MAX_PATH, L"%ls\\one.txt", a); h = CreateFileW(b, GENERIC_WRITE, 7, NULL, CREATE_NEW, 0, NULL); CloseHandle(h);
        _snwprintf(c, MAX_PATH, L"%ls\\two.txt", a); MoveFileW(b, c);
    } else if (n == 1 || n == 2) {      /* a folder with contents from outside into a folder just made; 2: straight into the watched one */
        _snwprintf(a, MAX_PATH, L"%ls\\watched\\new", d); if (n == 1) CreateDirectoryW(a, NULL);
        _snwprintf(b, MAX_PATH, L"%ls\\outside", d);
        _snwprintf(c, MAX_PATH, n == 1 ? L"%ls\\moved" : L"%ls_moved", a);
        MoveFileW(b, c);
    }
    return 0;
}
static void grp_watch(int arg)
{
    static const char *const n[] = { "mkdir_create_rename_at_once", "mkdir_then_move_a_full_folder_into_it", "move_a_full_folder_into_the_watched_one", "mkdir_pause_create_rename" };
    int k, big;
    (void)arg;
    for (k = 0; k < 4; k++) for (big = 0; big < 2; big++) {
        WCHAR w[MAX_PATH], o[MAX_PATH], f[MAX_PATH], a[2 * MAX_PATH];
        HANDLE dir, p;
        OVERLAPPED ov;
        static DWORD buf[4096];
        char out[1200] = "";
        int len = 0, req = 0;
        DWORD got, t0;
        if (!CASE("%s.%s", n[k], big ? "all_filters" : "names")) continue;
        path_in(w, L"watched"); CreateDirectoryW(w, NULL);
        path_in(o, L"outside"); CreateDirectoryW(o, NULL);
        _snwprintf(f, MAX_PATH, L"%ls\\in.txt", o); CloseHandle(CreateFileW(f, GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL));
        _snwprintf(f, MAX_PATH, L"%ls\\sub", o); CreateDirectoryW(f, NULL);
        dir = CreateFileW(w, FILE_LIST_DIRECTORY, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, NULL);
        memset(&ov, 0, sizeof ov); ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        CALL(ReadDirectoryChangesW(dir, buf, sizeof buf, TRUE, big ? 0x17F : FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_DIR_NAME, NULL, &ov, NULL));
        _snwprintf(a, 2 * MAX_PATH, L"fsop %d \"%ls\"", k, g_dir);
        p = run(a);
        t0 = GetTickCount();
        while (GetTickCount() - t0 < 3000 && req < 20) {
            if (WaitForSingleObject(ov.hEvent, WaitForSingleObject(p, 0) ? 1500 : 400)) break;
            if (!GetOverlappedResult(dir, &ov, &got, FALSE)) break;
            Sleep(60);          /* so that records gather: the split into requests is not the question */
            { BYTE *q = (BYTE *)buf; FILE_NOTIFY_INFORMATION *r;
              do { r = (void *)q; len += snprintf(out + len, sizeof out - (size_t)len, " %lu:%.*ls", r->Action, (int)(r->FileNameLength / 2), r->FileName); q += r->NextEntryOffset; } while (got && r->NextEntryOffset && len < 1000); }
            req++;
            ResetEvent(ov.hEvent);
            if (!ReadDirectoryChangesW(dir, buf, sizeof buf, TRUE, big ? 0x17F : FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_DIR_NAME, NULL, &ov, NULL)) break;
        }
        WaitForSingleObject(p, 3000); CloseHandle(p);
        ROW("records (1 added, 2 removed, 3 modified, 4 old name, 5 new name):%s", out);
        CancelIo(dir); GetOverlappedResult(dir, &ov, &got, TRUE); CloseHandle(dir); CloseHandle(ov.hEvent);
        rmtree(w); rmtree(o);
    }
}

/* ==== lists ==== */
static volatile LONG g_stop;
static int churn(void) { DWORD t0 = GetTickCount(); while (GetTickCount() - t0 < 2500) { HMODULE a = LoadLibraryW(L"cabinet.dll"), b = LoadLibraryW(L"lz32.dll"); FreeLibrary(a); FreeLibrary(b); } return 0; }
static DWORD WINAPI udp_storm(void *p) { (void)p; while (!g_stop) { SOCKET s[8]; int i; struct sockaddr_in a; for (i = 0; i < 8; i++) { s[i] = socket(AF_INET, SOCK_DGRAM, 0); memset(&a, 0, sizeof a); a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(0x7F000001); bind(s[i], (void *)&a, sizeof a); } for (i = 0; i < 8; i++) closesocket(s[i]); } return 0; }
static ULONGLONG wt(HKEY k) { FILETIME f; memset(&f, 0, sizeof f); RegQueryInfoKeyW(k, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, &f); return ((ULONGLONG)f.dwHighDateTime << 32) | f.dwLowDateTime; }
static void grp_lists(int arg)
{
    static const WCHAR root[] = L"Software\\q1440lists";
    HKEY r, k;
    int i;
    (void)arg;
    if (CASE("CreateToolhelp32Snapshot.SNAPMODULE.while_dlls_come_and_go")) {
        HANDLE p = run(L"churn");
        DWORD id = GetProcessId(p), t0, code[8] = { 0 };
        int nc = 0, snaps = 0, least = 9999, most = 0, twice = 0, walk = 0;
        Sleep(300); t0 = GetTickCount();
        while (GetTickCount() - t0 < 1500) {
            HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, id);
            if (s == INVALID_HANDLE_VALUE) { DWORD e = GetLastError(); int j; for (j = 0; j < nc && code[j] != e; j++) { } if (j == nc && nc < 8) code[nc++] = e; continue; }
            { MODULEENTRY32W m; int c = 0; BYTE *seen[128]; m.dwSize = sizeof m; if (Module32FirstW(s, &m)) do { int j; for (j = 0; j < c && j < 128; j++) if (seen[j] == m.modBaseAddr) twice++; if (c < 128) seen[c] = m.modBaseAddr; c++; } while (Module32NextW(s, &m)); if (GetLastError() != ERROR_NO_MORE_FILES) walk++; if (c < least) least = c; if (c > most) most = c; }
            CloseHandle(s); snaps++;
        }
        WaitForSingleObject(p, 5000); CloseHandle(p);
        for (i = 0; i < nc; i++) for (int j = i + 1; j < nc; j++) if (code[j] < code[i]) { DWORD x = code[i]; code[i] = code[j]; code[j] = x; }
        g_ret = snaps > 0; g_err = SEED;
        ROW("errors_seen=%lu,%lu,%lu difference_between_shortest_and_longest_list=%s a_module_twice=%s walk_error=%s", code[0], code[1], code[2], most - least <= 2 ? "up_to_2" : "more_than_2", twice ? "seen" : "never", walk ? "seen" : "never");
        fprintf(stderr, "toolhelp snaps=%d least=%d most=%d twice=%d\n", snaps, least, most, twice); fflush(stderr);
    }
    if (CASE("GetExtendedUdpTable.storm")) {
        WSADATA wd;
        SOCKET s[20];
        USHORT port[20];
        HANDLE t[2];
        int miss = 0, dup = 0, n = 0;
        DWORD t0;
        static BYTE tab[1 << 18];
        WSAStartup(0x202, &wd);
        for (i = 0; i < 20; i++) { struct sockaddr_in a; int l = sizeof a; memset(&a, 0, sizeof a); a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(0x7F000001); s[i] = socket(AF_INET, SOCK_DGRAM, 0); bind(s[i], (void *)&a, sizeof a); getsockname(s[i], (void *)&a, &l); port[i] = a.sin_port; }
        g_stop = 0; for (i = 0; i < 2; i++) t[i] = CreateThread(NULL, 0, udp_storm, NULL, 0, NULL);
        t0 = GetTickCount();
        while (GetTickCount() - t0 < 1200) {
            DWORD sz = sizeof tab, j;
            MIB_UDPTABLE_OWNER_PID *u = (void *)tab;
            if (GetExtendedUdpTable(tab, &sz, FALSE, AF_INET, UDP_TABLE_OWNER_PID, 0)) continue;
            n++;
            for (i = 0; i < 20; i++) { int c = 0; for (j = 0; j < u->dwNumEntries; j++) c += (USHORT)u->table[j].dwLocalPort == port[i] && u->table[j].dwOwningPid == GetCurrentProcessId(); if (!c) miss++; if (c > 1) dup++; }
        }
        g_stop = 1; WaitForMultipleObjects(2, t, TRUE, 3000);
        g_ret = n > 0; g_err = SEED;
        ROW("a_bound_socket_missing=%s twice=%s", miss ? "seen" : "never", dup ? "seen" : "never");
        fprintf(stderr, "udp tables=%d miss=%d dup=%d\n", n, miss, dup); fflush(stderr);
        for (i = 0; i < 20; i++) closesocket(s[i]);
    }
    {
        static const char *const n[] = { "create_subkey", "create_existing_subkey", "delete_subkey", "set_value", "set_same_value", "delete_value", "create_volatile_subkey", "set_value_in_the_subkey", "rename_subkey", "open_only", "set_security", "create_grandchild" };
        for (i = 0; i < 12; i++) {
            ULONGLONG a, b;
            DWORD v = 1;
            LONG e = 0;
            HKEY c = NULL;
            if (!CASE("registry_write_time_of_the_parent.%s", n[i])) continue;
            RegCreateKeyExW(HKEY_CURRENT_USER, root, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &r, NULL);
            RegCreateKeyExW(r, L"old", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL); RegSetValueExW(r, L"v", 0, REG_DWORD, (BYTE *)&v, 4);
            Sleep(40); a = wt(r); Sleep(40);
            switch (i) {
            case 0: e = RegCreateKeyExW(r, L"new", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &c, NULL); break;
            case 1: e = RegCreateKeyExW(r, L"old", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &c, NULL); break;
            case 2: RegCloseKey(k); k = NULL; e = RegDeleteKeyW(r, L"old"); break;
            case 3: v = 2; e = RegSetValueExW(r, L"v", 0, REG_DWORD, (BYTE *)&v, 4); break;
            case 4: e = RegSetValueExW(r, L"v", 0, REG_DWORD, (BYTE *)&v, 4); break;
            case 5: e = RegDeleteValueW(r, L"v"); break;
            case 6: e = RegCreateKeyExW(r, L"vol", 0, NULL, REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &c, NULL); break;
            case 7: e = RegSetValueExW(k, L"x", 0, REG_DWORD, (BYTE *)&v, 4); break;
            case 8: { PF(LONG, (WINAPI *rn))(HKEY, const WCHAR *, const WCHAR *) = GET(GetModuleHandleW(L"advapi32.dll"), "RegRenameKey"); e = rn ? rn(r, L"old", L"renamed") : -1; break; }
            case 9: e = RegOpenKeyExW(r, L"old", 0, KEY_READ, &c); break;
            case 10: { SECURITY_DESCRIPTOR sd; InitializeSecurityDescriptor(&sd, 1); SetSecurityDescriptorDacl(&sd, TRUE, NULL, FALSE); e = RegSetKeySecurity(r, DACL_SECURITY_INFORMATION, &sd); break; }
            case 11: e = RegCreateKeyExW(r, L"old\\deep", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &c, NULL); break;
            }
            b = wt(r);
            g_ret = e; g_err = SEED;
            ROW("%s", b > a ? "moves" : b == a ? "stays" : "goes_back");
            if (c) RegCloseKey(c);
            if (k) RegCloseKey(k);
            RegCloseKey(r); RegDeleteTreeW(HKEY_CURRENT_USER, root);
        }
    }
    if (CASE("RegEnumKeyExW.a_lower_key_deleted_between_two_calls")) {
        WCHAR nm[20], all[120] = L"";
        DWORD ix, n;
        RegCreateKeyExW(HKEY_CURRENT_USER, root, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &r, NULL);
        for (i = 0; i < 5; i++) { _snwprintf(nm, 20, L"k%d", i); RegCreateKeyExW(r, nm, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL); RegCloseKey(k); }
        for (ix = 0;; ix++) { n = 20; if (RegEnumKeyExW(r, ix, nm, &n, 0, 0, 0, 0)) break; wcscat(all, nm); wcscat(all, L" "); if (ix == 1) RegDeleteKeyW(r, L"k0"); }
        g_ret = (LONGLONG)ix; g_err = SEED;
        ROW("seen: %ls", all);
        RegCloseKey(r); RegDeleteTreeW(HKEY_CURRENT_USER, root);
    }
    if (CASE("MapUrlToZone.changed_by_another_process")) {
        IInternetSecurityManager *m = NULL;
        DWORD z[4] = { 99, 99, 99, 99 };
        HANDLE p;
        HRESULT h;
        CoInitialize(NULL);
        h = CoInternetCreateSecurityManager(NULL, &m, 0);
        if (h || !m) { SKIPROW("manager"); }
        else {
            static const WCHAR key[] = L"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\ZoneMap\\Domains\\zone1440.example";
            WCHAR c[600];
            m->lpVtbl->MapUrlToZone(m, L"http://zone1440.example/", &z[0], 0);
            _snwprintf(c, 600, L"!reg.exe add \"%ls\" /v http /t REG_DWORD /d 2 /f", key); p = run(c); WaitForSingleObject(p, 5000); CloseHandle(p);
            m->lpVtbl->MapUrlToZone(m, L"http://zone1440.example/", &z[1], 0);
            Sleep(1200);
            m->lpVtbl->MapUrlToZone(m, L"http://zone1440.example/", &z[2], 0);
            m->lpVtbl->Release(m); m = NULL; CoInternetCreateSecurityManager(NULL, &m, 0);
            if (m) { m->lpVtbl->MapUrlToZone(m, L"http://zone1440.example/", &z[3], 0); m->lpVtbl->Release(m); }
            { DWORD np = 99; p = run(L"zone"); WaitForSingleObject(p, 5000); GetExitCodeProcess(p, &np); CloseHandle(p);
            _snwprintf(c, 600, L"!reg.exe delete \"%ls\" /f", key); p = run(c); WaitForSingleObject(p, 5000); CloseHandle(p);
            g_ret = 0; g_err = SEED;
            ROW("before=%lu at_once=%lu after_1.2_s=%lu with_a_new_manager=%lu in_a_new_process=%lu", z[0], z[1], z[2], z[3], np); }
        }
    }
    if (CASE("reg_export.over_a_key_that_nobody_may_read")) {
        static const WCHAR base[] = L"Software\\q1440export";
        WCHAR c[600], f[MAX_PATH];
        static BYTE b[20000];
        PSECURITY_DESCRIPTOR sd = NULL;
        HKEY k, k2;
        HANDLE p, h;
        DWORD n = 0, x = 99, i;
        for (i = 0; i < 3; i++) { _snwprintf(c, 600, L"%ls\\k%lu\\in", base, i); RegCreateKeyExW(HKEY_CURRENT_USER, c, 0, NULL, 0, KEY_WRITE, NULL, &k, NULL); RegCloseKey(k); }
        _snwprintf(c, 600, L"%ls\\k1", base); RegOpenKeyExW(HKEY_CURRENT_USER, c, 0, READ_CONTROL | WRITE_DAC, &k2);
        ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(D;;0x19;;;WD)(A;;KA;;;WD)", 1, &sd, NULL); RegSetKeySecurity(k2, DACL_SECURITY_INFORMATION, sd); LocalFree(sd);
        path_in(f, L"exp.reg"); DeleteFileW(f);
        _snwprintf(c, 600, L"!reg.exe export \"HKCU\\%ls\" \"%ls\" /y", base, f); p = run(c); WaitForSingleObject(p, 8000); GetExitCodeProcess(p, &x); CloseHandle(p);
        h = CreateFileW(f, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL); if (h != INVALID_HANDLE_VALUE) { ReadFile(h, b, sizeof b - 2, &n, NULL); CloseHandle(h); }
        CALL(x); g_err = SEED;
        { WCHAR *t = (WCHAR *)b; ROW("(exit code) file=%s k0=%d k0\\in=%d k1=%d k1\\in=%d k2=%d", n ? "there" : "none", wcsstr(t, L"export\\k0]") != NULL, wcsstr(t, L"\\k0\\in]") != NULL, wcsstr(t, L"export\\k1]") != NULL, wcsstr(t, L"\\k1\\in]") != NULL, wcsstr(t, L"export\\k2]") != NULL); }
        ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:(A;;KA;;;WD)", 1, &sd, NULL); RegSetKeySecurity(k2, DACL_SECURITY_INFORMATION, sd); LocalFree(sd); RegCloseKey(k2);
        RegDeleteTreeW(HKEY_CURRENT_USER, base); DeleteFileW(f);
    }
    if (CASE("Win32_OperatingSystem.LastBootUpTime")) {
        WCHAR c[700], o[MAX_PATH];
        char b[80] = "";
        DWORD n = 0;
        HANDLE p, f;
        LARGE_INTEGER bt[6];
        PF(NTS, (NTAPI *q))(int, void *, ULONG, ULONG *) = GET(g_nt, "NtQuerySystemInformation");
        SYSTEMTIME st;
        FILETIME ft;
        path_in(o, L"boot.txt");
        _snwprintf(c, 700, L"!powershell.exe -NoProfile -Command \"[IO.File]::WriteAllText('%ls', (Get-WmiObject Win32_OperatingSystem).LastBootUpTime)\"", o);
        p = run(c); if (p) { if (WaitForSingleObject(p, 12000)) TerminateProcess(p, 1); CloseHandle(p); }
        f = CreateFileW(o, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL); if (f != INVALID_HANDLE_VALUE) { ReadFile(f, b, 79, &n, NULL); CloseHandle(f); }
        memset(bt, 0, sizeof bt); q(3, bt, sizeof bt, NULL);
        ft.dwLowDateTime = bt[0].LowPart; ft.dwHighDateTime = (DWORD)bt[0].HighPart; FileTimeToSystemTime(&ft, &st);
        g_ret = n; g_err = SEED;
        ROW("fraction_is_zero=%d microseconds_equal_to_SystemTimeOfDayInformation=%d milliseconds_equal=%d", n > 21 && !memcmp(b + 14, ".000000", 7), n > 21 && (unsigned)atoi(b + 15) == (unsigned)(bt[0].QuadPart % 10000000 / 10), n > 21 && (unsigned)atoi(b + 15) / 1000 == st.wMilliseconds);
    }
}

static const Group groups[] = {
    { "krn2_env", grp_env, 0, 0, 5000 },
    { "unload", grp_unload, 0, 0, 5000 },
    { "waits", grp_waits, 0, 0, 20000 },
    { "mode", grp_mode, 0, 0, 8000 },
    { "krn2_timer", grp_timer, 0, 0, 10000 },
    { "params", grp_params, 0, 0, 10000 },
    { "shared_icon", grp_shared, 0, 0, 8000 },
    { "rtl", grp_rtl, 0, 0, 5000 },
    { "krn2_watch", grp_watch, 0, 0, 60000 },
    { "lists", grp_lists, 0, 0, 30000 },
};
int main(int argc, char **argv)
{
    GetModuleFileNameW(NULL, g_self, MAX_PATH);
    if (argc == 2 && !strcmp(argv[1], "zone")) {
        IInternetSecurityManager *m = NULL;
        DWORD z = 98;
        CoInitialize(NULL); CoInternetCreateSecurityManager(NULL, &m, 0);
        if (m) m->lpVtbl->MapUrlToZone(m, L"http://zone1440.example/", &z, 0);
        return (int)z;
    }
    if (argc == 4 && !strcmp(argv[1], "fsop")) return fsop(atoi(argv[2]), argv[3]);
    if (argc == 2 && !strcmp(argv[1], "churn")) return churn();
    return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440krn2");
}
