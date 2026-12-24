/*
 * sweep327_oracle.c - suite "q1440core7": questions 380 to 386.
 *   low, low_as_built  W11-3g: VirtualAlloc2 with LowestStartingAddress only, in a program without and with LARGE_ADDRESS_AWARE
 *   stat    FDR-10: _stat32 and its relatives on files dated 2040 and 1890, msvcrt.dll and ucrtbase.dll
 *   over    FDR-11, STL-16: what writes over a hidden, system or read-only file
 *   heap    HEAP3-8: a big block made smaller, then grown in place
 *   timer   TIM2-10: a timer that comes while the waiting thread is busy, then an APC, an alert or a message
 *   notify  NEW-1: NtNotifyChangeKey, thread agnostic, and the end of the thread;  attach  NEW-2: TerminateThread inside DLL_THREAD_ATTACH
 * Frame and output: q1440.h, q20.h.
 */
#include "q20.h"
#include <objbase.h>
#include <oleauto.h>
#include <shlobj.h>
#include <setupapi.h>
#include "attach.inc"
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")
#pragma comment(lib, "uuid.lib")
#pragma comment(lib, "setupapi.lib")
#endif
static void sv_work(int m) { (void)m; }
static int drop(const WCHAR *f, const void *d, DWORD n) { DWORD w = 0; HANDLE h = CreateFileW(f, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); if (h == INVALID_HANDLE_VALUE) return 0; WriteFile(h, d, n, &w, NULL); CloseHandle(h); return w == n; }
/* ==== low ==== */
typedef struct { void *Lowest, *Highest; SIZE_T Align; } AReq; typedef struct { ULONG64 Type; void *Ptr; } EPar;
static void grp_low(int arg)
{
    PF(void *, (WINAPI *va2))(HANDLE, void *, SIZE_T, ULONG, ULONG, EPar *, ULONG) = GET(GetModuleHandleW(L"kernelbase.dll"), "VirtualAlloc2"); static const unsigned long long lo[] = { 0, 0x10000, 0x10000000, 0x7F000000, 0x7FFF0000, 0x80000000ull, 0x90000000ull, 0x100000000ull, 0x200000000ull }; int i, k, t; (void)arg;
    if (CASE("limits")) { SYSTEM_INFO si; void *p = VirtualAlloc(NULL, 0x10000, MEM_RESERVE, 1), *q = VirtualAlloc(NULL, 0x10000, MEM_RESERVE | MEM_TOP_DOWN, 1); GetSystemInfo(&si); o_[0] = 0; SAY("highest=%p VirtualAlloc %s, TOP_DOWN %s", si.lpMaximumApplicationAddress, (ULONG_PTR)p >> 31 ? "above 2 GiB" : "below", (ULONG_PTR)q >> 31 ? "above 2 GiB" : "below"); put_row(); }
    for (t = 0; t < 2; t++) for (k = 0; k < 3; k++) for (i = 0; i < 9; i++) if ((sizeof(void *) == 8 || lo[i] >> 32 == 0) && CASE("%s.lowest_%llX%s", t ? "MEM_TOP_DOWN" : "plain", lo[i], k == 0 ? "" : k == 1 ? ".align_1M" : ".highest_too")) {
        AReq r; EPar e; void *p; memset(&r, 0, sizeof r); memset(&e, 0, sizeof e); r.Lowest = (void *)(ULONG_PTR)lo[i]; if (k == 1) r.Align = 0x100000; if (k == 2) r.Highest = (void *)(ULONG_PTR)(lo[i] + 0x3FFFFFFF); e.Type = 1; e.Ptr = &r; o_[0] = 0; PCALL(va2(NULL, NULL, 0x10000, MEM_RESERVE | MEM_COMMIT | (t ? MEM_TOP_DOWN : 0), PAGE_READWRITE, &e, 1)); p = (void *)(ULONG_PTR)g_ret;
        if (p) SAY("ok %s%s", (ULONG_PTR)p >> 31 ? "ABOVE 2 GiB" : "below 2 GiB", (ULONG_PTR)p >= (ULONG_PTR)lo[i] ? "" : " below the lowest"); else SAY("NULL/%lu", (unsigned long)g_err); if (g_exc) SAY(" exc=%08lX", (unsigned long)g_exc); put_row(); if (p) VirtualFree(p, 0, MEM_RELEASE); }
}
/* ==== stat ==== */
static void grp_stat(int arg)
{
    static const struct { const char *n; int y, mo, d, h, mi, s; } t[] = { { "2040", 2040, 5, 6, 7, 8, 10 }, { "1890", 1890, 5, 6, 7, 8, 10 }, { "1969", 1969, 12, 31, 12, 0, 0 }, { "2038_last_second", 2038, 1, 19, 3, 14, 7 }, { "2038_next_second", 2038, 1, 19, 3, 14, 8 }, { "2110", 2110, 1, 1, 0, 0, 0 }, { "3005", 3005, 1, 1, 0, 0, 0 } };
    static const char *const fn[] = { "_stat32", "_wstat32", "_fstat32", "_stat32i64", "_fstat32i64", "_stat64", "_stat64i32", "_findfirst32", "_wfindfirst32", "_findfirst32i64", "_findfirst64", "_findfirst64i32", "_stat" }, *const wh[] = { "all", "write", "create", "access" }; int d, i, k, f; (void)arg;
    for (d = 0; d < 2; d++) for (i = 0; i < 7; i++) for (k = 0; k < 4; k++) if ((k == 0 || i < 2) && CASE("%s.%s.%s", d ? "ucrtbase" : "msvcrt", t[i].n, wh[k])) {
        HMODULE m = LoadLibraryW(d ? L"ucrtbase.dll" : L"msvcrt.dll"); PF(int *, (__cdecl *er))(void) = GET(m, "_errno"); PF(int, (__cdecl *op))(const char *, int, ...) = GET(m, "_open"); PF(int, (__cdecl *cl))(int) = GET(m, "_close"); PF(int, (__cdecl *fc))(INT_PTR) = GET(m, "_findclose"); WCHAR p[MAX_PATH]; char a[MAX_PATH]; SYSTEMTIME s = { 0 }, now = { 2020, 1, 0, 1, 0, 0, 0, 0 }; FILETIME x, n; HANDLE h;
        path_in(p, L"dated.txt"); wcstombs(a, p, MAX_PATH); s.wYear = (WORD)t[i].y; s.wMonth = (WORD)t[i].mo; s.wDay = (WORD)t[i].d; s.wHour = (WORD)t[i].h; s.wMinute = (WORD)t[i].mi; s.wSecond = (WORD)t[i].s; SystemTimeToFileTime(&s, &x); SystemTimeToFileTime(&now, &n);
        drop(p, "abc", 3); h = CreateFileW(p, GENERIC_WRITE | FILE_WRITE_ATTRIBUTES, 7, NULL, OPEN_EXISTING, 0, NULL); SetFileTime(h, k == 0 || k == 2 ? &x : &n, k == 0 || k == 3 ? &x : &n, k == 0 || k == 1 ? &x : &n); CloseHandle(h); o_[0] = 0;
        for (f = 0; f < 13; f++) { BYTE b[600]; void *q = GET(m, fn[f]); INT_PTR r = -9; int e, fd = -1, find = f >= 7 && f < 12, wide = f == 1 || f == 8, t64 = f == 5 || f == 6 || f == 10 || f == 11 || (f == 12 && (d || sizeof(void *) == 8)), o; long long v[3]; int j; if (!q) { SAY(" %s=missing", fn[f]); continue; } memset(b, 0x11, sizeof b); if (f == 2 || f == 4) fd = op(a, 0); *er() = 77;
            if (find) r = ((PF(INT_PTR, (__cdecl *))(const void *, void *))q)(wide ? (void *)p : (void *)a, b); else if (fd >= 0) r = ((PF(int, (__cdecl *))(int, void *))q)(fd, b); else r = ((PF(int, (__cdecl *))(const void *, void *))q)(wide ? (void *)p : (void *)a, b); e = *er(); if (fd >= 0) cl(fd);
            if (find) { if (r != -1) { fc(r); r = 0; } o = t64 ? 8 : 4; } else o = f == 3 || f == 4 ? 32 : f == 5 ? 32 : 24;       /* i64 sizes are aligned to 8 */
            for (j = 0; j < 3; j++) v[j] = t64 ? *(long long *)(b + o + 8 * j) : *(int *)(b + o + 4 * j); SAY(" %s=%d/%d %lld,%lld,%lld", fn[f], (int)r, e == 77 ? 0 : e, v[0], v[1], v[2]); }
        put_row(); DeleteFileW(p); }
}
/* ==== over ==== */
static UINT CALLBACK cabcb(void *ctx, UINT n, UINT_PTR a, UINT_PTR b) { (void)b; if (n == SPFILENOTIFY_FILEINCABINET) { wcscpy(((FILE_IN_CABINET_INFO_W *)a)->FullTargetName, ctx); return FILEOP_DOIT; } if (n == SPFILENOTIFY_FILEEXTRACTED) SAY(" extracted(%u)", ((FILEPATHS_W *)a)->Win32Error); return 0; }
static void cabinet(const WCHAR *f) { static const char nm[] = "x.txt", tx[] = "from the cabinet"; BYTE b[200] = { 0 }; DWORD at; memcpy(b, "MSCF", 4); b[24] = 3; b[25] = 1; b[26] = 1; b[28] = 1; at = 36; /* folder */ b[at + 4] = 1; at += 8; b[16] = (BYTE)at; b[at] = sizeof tx - 1; b[at + 10] = 0x21; b[at + 11] = 0x50; b[at + 14] = 0x20; memcpy(b + at + 16, nm, sizeof nm); at += 16 + sizeof nm; b[36] = (BYTE)at; b[at + 4] = b[at + 6] = sizeof tx - 1; memcpy(b + at + 8, tx, sizeof tx - 1); at += 8 + sizeof tx - 1; b[8] = (BYTE)at; drop(f, b, at); }
static DWORD cmdrun(const WCHAR *line) { WCHAR c[1200]; STARTUPINFOW si; PROCESS_INFORMATION pi; DWORD e = 999; memset(&si, 0, sizeof si); si.cb = sizeof si; si.dwFlags = STARTF_USESTDHANDLES; _snwprintf(c, 1200, L"cmd.exe /c %ls", line); if (CreateProcessW(NULL, c, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, g_dir, &si, &pi)) { WaitForSingleObject(pi.hProcess, 5000); GetExitCodeProcess(pi.hProcess, &e); CloseHandle(pi.hThread); CloseHandle(pi.hProcess); } return e; }
static HRESULT dput(IDispatch *d, const WCHAR *n, int kind, VARIANT *a, int c, VARIANT *r) { DISPID id, np = DISPID_PROPERTYPUT; DISPPARAMS dp = { a, NULL, (UINT)c, 0 }; HRESULT h = IDispatch_GetIDsOfNames(d, &IID_NULL, (OLECHAR **)&n, 1, 0, &id); if (h) return h; if (kind == 4) { dp.cNamedArgs = 1; dp.rgdispidNamedArgs = &np; } return IDispatch_Invoke(d, id, &IID_NULL, 0, (WORD)kind, &dp, r, NULL, NULL); }
static void grp_over(int arg)
{
    static const struct { const char *n; DWORD a; } at[] = { { "normal", FILE_ATTRIBUTE_NORMAL }, { "hidden", 2 }, { "system", 4 }, { "readonly", 1 }, { "hidden_system", 6 }, { "archive_hidden", 0x22 } };
    static const char *const fn[] = { "CreateFileW_CREATE_ALWAYS", "SetupIterateCabinet", "SetupInstallFile", "SetupDecompressOrCopyFile", "cmd_echo", "cmd_echo_append", "cmd_copy", "MFCreateFile_DELETE_IF_EXIST", "MFCreateFile_RESET_IF_EXIST", "MFCreateFile_APPEND", "AVIFileOpen_CREATE", "ADODB_SaveToFile_2", "ShellLink_Save", "ucrtbase_fopen_w", "msvcrt_fopen_w", "WritePrivateProfileString", "CopyFile", "RegSaveKey", "StgCreateDocfile", "SHCreateStreamOnFile_CREATE" }; int i, k; (void)arg;
    for (i = 0; i < 20; i++) for (k = 0; k < 6; k++) if (CASE("%s.%s", fn[i], at[k].n)) {
        WCHAR t[MAX_PATH], s[MAX_PATH], c[3 * MAX_PATH]; char b[64] = ""; HANDLE h; DWORD n = 0, r; path_in(t, L"target.ini"); path_in(s, L"source.txt"); drop(s, "new text", 8); drop(t, "the old content of the file", 27); SetFileAttributesW(t, at[k].a); o_[0] = 0; CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
        switch (i) {
        case 0: h = CreateFileW(t, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL); SAY("%s/%lu", h == INVALID_HANDLE_VALUE ? "refused" : "ok", GetLastError()); if (h != INVALID_HANDLE_VALUE) CloseHandle(h); break;
        case 1: { WCHAR cb[MAX_PATH]; path_in(cb, L"a.cab"); cabinet(cb); ASK("SetupIterateCabinet", SetupIterateCabinetW(cb, 0, (PSP_FILE_CALLBACK_W)cabcb, t)); break; }
        case 2: ASK("SetupInstallFile", SetupInstallFileW(NULL, NULL, s, NULL, t, 0, NULL, NULL)); break; case 3: ASK("SetupDecompressOrCopyFile", SetupDecompressOrCopyFileW(s, t, NULL)); break;
        case 4: case 5: _snwprintf(c, 3 * MAX_PATH, L"echo hi%ls\"%ls\"", i == 4 ? L">" : L">>", t); SAY("exit code %lu", cmdrun(c)); break; case 6: _snwprintf(c, 3 * MAX_PATH, L"copy /y \"%ls\" \"%ls\"", s, t); SAY("exit code %lu", cmdrun(c)); break;
        case 7: case 8: case 9: { HMODULE m = LoadLibraryW(L"mfplat.dll"); PF(HRESULT, (WINAPI *st))(ULONG, DWORD) = GET(m, "MFStartup"); PF(HRESULT, (WINAPI *mf))(int, int, int, const WCHAR *, IUnknown **) = GET(m, "MFCreateFile"); IUnknown *u = NULL; if (!mf || !st) { SAY("no function"); break; } st(0x20070, 0); r = mf(2, i == 7 ? 4 : i == 8 ? 2 : 3, 0, t, &u); SAY("%08lX", (unsigned long)r); if (u) IUnknown_Release(u); break; }
        case 10: { HMODULE m = LoadLibraryW(L"avifil32.dll"); PF(void, (WINAPI *in))(void) = GET(m, "AVIFileInit"); PF(HRESULT, (WINAPI *av))(void **, const WCHAR *, UINT, const CLSID *) = GET(m, "AVIFileOpenW"); PF(ULONG, (WINAPI *re))(void *) = GET(m, "AVIFileRelease"); static const CLSID avi = { 0x00020000, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } }; void *f = NULL; in(); r = av(&f, t, OF_CREATE | OF_WRITE, &avi); SAY("%08lX", (unsigned long)r); if (f) re(f); break; }
        case 11: { CLSID cl; IDispatch *d = NULL; VARIANT v[2]; HRESULT q; CLSIDFromProgID(L"ADODB.Stream", &cl); q = CoCreateInstance(&cl, NULL, 1, &IID_IDispatch, (void **)&d); if (!d) { SAY("no ADODB.Stream %08lX", (unsigned long)q); break; } dput(d, L"Open", 1, NULL, 0, NULL); V_VT(v) = VT_BSTR; V_BSTR(v) = SysAllocString(L"xyz"); q = dput(d, L"WriteText", 1, v, 1, NULL); SAY("WriteText=%08lX", (unsigned long)q); V_VT(v + 1) = VT_BSTR; V_BSTR(v + 1) = SysAllocString(t); V_VT(v) = VT_I4; V_I4(v) = 2; q = dput(d, L"SaveToFile", 1, v, 2, NULL); SAY(" SaveToFile=%08lX", (unsigned long)q); IDispatch_Release(d); break; }
        case 12: { IShellLinkW *l = NULL; IPersistFile *p = NULL; HRESULT q = CoCreateInstance(&CLSID_ShellLink, NULL, 1, &IID_IShellLinkW, (void **)&l); if (!l) { SAY("no ShellLink %08lX", (unsigned long)q); break; } IShellLinkW_SetPath(l, s); IShellLinkW_QueryInterface(l, &IID_IPersistFile, (void **)&p); q = IPersistFile_Save(p, t, TRUE); SAY("Save=%08lX", (unsigned long)q); IPersistFile_Release(p); IShellLinkW_Release(l); break; }
        case 13: case 14: { HMODULE m = LoadLibraryW(i == 13 ? L"ucrtbase.dll" : L"msvcrt.dll"); PF(void *, (__cdecl *fo))(const WCHAR *, const WCHAR *) = GET(m, "_wfopen"); PF(int, (__cdecl *fc))(void *) = GET(m, "fclose"); PF(int *, (__cdecl *er))(void) = GET(m, "_errno"); void *f = fo(t, L"w"); SAY("%s errno %d", f ? "ok" : "NULL", f ? 0 : *er()); if (f) fc(f); break; }
        case 15: ASK("WritePrivateProfileString", WritePrivateProfileStringW(L"s", L"k", L"v", t)); break; case 16: ASK("CopyFile", CopyFileW(s, t, FALSE)); break;
        case 17: { HKEY y; privilege("SeBackupPrivilege", 0); RegOpenKeyExW(HKEY_CURRENT_USER, L"Environment", 0, KEY_READ, &y); r = (DWORD)RegSaveKeyW(y, t, NULL); SAY("%lu", r); break; }
        case 18: { IStorage *g = NULL; r = (DWORD)StgCreateDocfile(t, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &g); SAY("%08lX", r); if (g) IStorage_Release(g); break; }
        case 19: { HMODULE m = LoadLibraryW(L"shlwapi.dll"); PF(HRESULT, (WINAPI *sc))(const WCHAR *, DWORD, DWORD, BOOL, void *, IStream **) = GET(m, "SHCreateStreamOnFileEx"); IStream *g = NULL; r = (DWORD)sc(t, STGM_CREATE | STGM_READWRITE, FILE_ATTRIBUTE_NORMAL, TRUE, NULL, &g); SAY("%08lX", r); if (g) IStream_Release(g); break; } }
        SAY(" after: attributes=%lX", GetFileAttributesW(t)); h = CreateFileW(t, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL); if (h != INVALID_HANDLE_VALUE) { int j; ReadFile(h, b, 12, &n, NULL); SAY(" size=%lu text=", GetFileSize(h, NULL)); for (j = 0; j < (int)n; j++) SAY("%c", b[j] >= 32 && b[j] < 127 ? b[j] : '.'); CloseHandle(h); } put_row(); SetFileAttributesW(t, FILE_ATTRIBUTE_NORMAL); DeleteFileW(t); }
}
/* ==== heap ==== */
static SIZE_T room(HANDLE h, void *p, SIZE_T z) { SIZE_T a, best = 0; for (a = 1; a <= 0x3000; a++) { if (HeapReAlloc(h, HEAP_REALLOC_IN_PLACE_ONLY, p, z + a) != p) break; best = a; } return best; }
static void grp_heap(int arg)
{
    static const SIZE_T sm[] = { 0x90000, 0x90000 - 0x30, 0x90000 - 0x40, 0x90000 - 0x60, 0x90000 - 0xC8, 0x90010, 0x90400, 0x90F00, 0x90F90, 0x90FA0, 0x90FC0, 0x90FE0, 0x90FF0 }; int i, w; (void)arg;
    for (w = 0; w < 5; w++) for (i = 0; i < 13; i++) if (CASE("%s.%lX", w == 0 ? "fresh" : w == 1 ? "shrunk_from_2_MB" : w == 2 ? "shrunk_in_place_only" : w == 3 ? "own_heap.shrunk" : "shrunk_by_16", (unsigned long)sm[i])) {
        HANDLE h = w == 3 ? HeapCreate(0, 0, 0) : GetProcessHeap(); SIZE_T k = sm[i] + (sizeof(void *) == 8 ? 0x100000 : 0), z = w == 0 ? k : w == 4 ? k + 16 : 0x300000, m; BYTE *p = HeapAlloc(h, 0, z), *q = p; if (w) q = HeapReAlloc(h, w == 2 ? HEAP_REALLOC_IN_PLACE_ONLY : 0, p, k); o_[0] = 0; SAY("offset=%lX %s", (unsigned long)((ULONG_PTR)p & 0xFFF), !q ? "NOT SHRUNK" : q == p ? "in place" : "moved"); if (q) { m = room(h, q, k); SAY(" grows by up to %lX: end at page offset %lX", (unsigned long)m, (unsigned long)(((ULONG_PTR)q + k + m) & 0xFFF)); } put_row(); }
}
/* ==== timer ==== */
static HANDLE tm_t; static HWND tm_w; static volatile LONG tm_apc, tm_sp; static volatile DWORD tm_r, tm_left; static HANDLE tm_ready;
/* a wrong call shape gave C0000008 on x86: there QueueUserAPC2 with the flag for a special APC, 0 = queued */
static void WINAPI special1(ULONG_PTR a) { (void)a; tm_sp++; Sleep(300); }
#ifdef _WIN64
#define TM_QUEUE(t) NT(NTS, "NtQueueApcThreadEx", HANDLE, HANDLE, void *, void *, void *, void *)(t, (HANDLE)1, (void *)special, NULL, NULL, NULL)
#else
#define TM_QUEUE(t) (((BOOL (WINAPI *)(void *, HANDLE, ULONG_PTR, int))GET(LoadLibraryW(L"kernelbase.dll"), "QueueUserAPC2"))((void *)special1, t, 0, 1) ? 0 : (NTS)GetLastError())
#endif
static void WINAPI special(ULONG_PTR a, ULONG_PTR b, ULONG_PTR c) { (void)a; (void)b; (void)c; tm_sp++; Sleep(300); }
static void CALLBACK normal(ULONG_PTR a) { (void)a; tm_apc++; }
static LRESULT CALLBACK tm_proc(HWND h, UINT m, WPARAM w, LPARAM l) { if (m == WM_APP) { tm_sp++; Sleep(300); return 5; } return DefWindowProcW(h, m, w, l); }
static DWORD WINAPI tm_thread(void *a)
{
    int k = (int)(INT_PTR)a; LARGE_INTEGER d; MSG m; if (k >= 4) { WNDCLASSW c; memset(&c, 0, sizeof c); c.lpfnWndProc = tm_proc; c.lpszClassName = L"q1440tm"; RegisterClassW(&c); tm_w = CreateWindowExW(0, L"q1440tm", L"", WS_POPUP, 0, 0, 9, 9, NULL, NULL, NULL, NULL); while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) ; }
    d.QuadPart = -1500000; SetWaitableTimer(tm_t, &d, 0, NULL, NULL, FALSE); SetEvent(tm_ready);
    if (k < 4) tm_r = WaitForSingleObjectEx(tm_t, 1500, TRUE); else if (k < 7) tm_r = MsgWaitForMultipleObjectsEx(1, &tm_t, 1500, QS_POSTMESSAGE, MWMO_ALERTABLE); else { SetTimer(tm_w, 1, 1500, NULL); tm_r = MsgWaitForMultipleObjectsEx(1, &tm_t, 1500, QS_ALLINPUT, MWMO_ALERTABLE); }
    tm_left = WaitForSingleObject(tm_t, 0); return 0;
}
static DWORD WINAPI tm_send(void *a) { (void)a; SendMessageW(tm_w, WM_APP, 0, 0); return 0; }
static void grp_timer(int arg)
{
    static const char *const cn[] = { "special_apc.then_user_apc", "special_apc.then_alert", "special_apc.then_nothing", "special_apc.user_apc_before_the_timer", "sent_message.QS_POSTMESSAGE.then_post", "sent_message.QS_POSTMESSAGE.then_user_apc", "sent_message.QS_POSTMESSAGE.then_nothing", "sent_message.QS_ALLINPUT.then_post" }; int i, mr; (void)arg;
    for (mr = 0; mr < 2; mr++) for (i = 0; i < 8; i++) if (CASE("%s.%s", mr ? "notification_timer" : "synchronization_timer", cn[i])) { HANDLE t, s = NULL; NTS q = 0; tm_r = tm_left = 0xEEEE; tm_ready = CreateEventW(NULL, 0, 0, NULL); tm_t = CreateWaitableTimerW(NULL, mr, NULL); t = CreateThread(NULL, 0, tm_thread, (void *)(INT_PTR)i, 0, NULL); WaitForSingleObject(tm_ready, 3000); Sleep(30);
        if (i < 4) q = TM_QUEUE(t); else s = CreateThread(NULL, 0, tm_send, NULL, 0, NULL);
        Sleep(i == 3 ? 40 : 200); if (i == 0 || i == 3 || i == 5) QueueUserAPC(normal, t, 0); if (i == 1) NT(NTS, "NtAlertThread", HANDLE)(t); if (i == 4 || i == 7) PostMessageW(tm_w, WM_APP + 1, 0, 0); WaitForSingleObject(t, 4000); o_[0] = 0; SAY("queue=%08lX wait=%lX busy=%ld user_apcs=%ld timer afterwards %s", q, tm_r, tm_sp, tm_apc, tm_left == 0 ? "signaled" : "not signaled"); put_row(); (void)s; NEXT_PROCESS(); }
}
/* ==== notify, attach ==== */
static HKEY no_k; static Iosb *volatile no_i; static HANDLE no_e; static volatile NTS no_s; static volatile LONG no_apc; static int no_mode; static void *no_stack; static BYTE no_buf[64];
static void NTAPI no_done(void *c, Iosb *i, ULONG r) { (void)c; (void)i; (void)r; no_apc++; }
static DWORD WINAPI no_thread(void *a) { Iosb on; MEMORY_BASIC_INFORMATION q; Iosb *i = no_mode & 4 ? &on : no_i; ULONG f = 5 | (no_mode & 1 ? 0x10000000 : 0); (void)a; i->Status = 0x11111111; i->Information = 0x2222; no_i = i; VirtualQuery(&on, &q, sizeof q); no_stack = q.AllocationBase;
    no_s = NT(NTS, "NtNotifyChangeKey", HANDLE, HANDLE, void *, void *, Iosb *, ULONG, BOOLEAN, void *, ULONG, BOOLEAN)(no_k, no_mode & 2 ? NULL : no_e, no_mode & 2 ? (void *)no_done : NULL, NULL, i, f, FALSE, no_buf, sizeof no_buf, TRUE); if (no_mode & 8) { DWORD t = GetTickCount(); while (GetTickCount() - t < 300) SleepEx(50, TRUE); } return 0; }
static void grp_notify(int arg)
{
    static const char *const cn[] = { "event", "agnostic.event", "apc", "agnostic.apc", "event.block_on_the_stack", "agnostic.event.block_on_the_stack", "apc.block_on_the_stack", "agnostic.apc.block_on_the_stack", "event.thread_alive", "agnostic.event.thread_alive", "apc.thread_alive", "agnostic.apc.thread_alive" }; int i; (void)arg;
    for (i = 0; i < 12; i++) if (CASE("%s", cn[i])) { static Iosb st; HANDLE t; WCHAR n[60]; DWORD v = 1; BYTE *p = NULL; no_mode = i; no_i = &st; no_e = CreateEventW(NULL, 1, 0, NULL); _snwprintf(n, 60, L"Software\\q1440n%lu", GetCurrentProcessId()); RegCreateKeyExW(HKEY_CURRENT_USER, n, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &no_k, NULL); o_[0] = 0;
        t = CreateThread(NULL, 0x10000, no_thread, NULL, 0, NULL); if (i < 8) { WaitForSingleObject(t, 5000); Sleep(100); } else Sleep(100); SAY("call=%08lX", (unsigned long)no_s); if (i < 4 || i >= 8) SAY(" block after the thread: %08lX/%lX", (unsigned long)st.Status, (unsigned long)st.Information); else { p = VirtualAlloc(no_stack, 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE); SAY(" new memory %s", p == no_stack ? "there" : "not there"); if (p) memset(p, 0x5A, 0x10000); }
        RegSetValueExW(no_k, L"x", 0, REG_DWORD, (BYTE *)&v, 4); Sleep(150); SAY(" event %s, apcs %ld", WaitForSingleObject(no_e, 0) ? "not set" : "set", no_apc); if (i < 4 || i >= 8) SAY(", block after the change: %08lX/%lX", (unsigned long)st.Status, (unsigned long)st.Information); else if (p) { int j, c = 0; for (j = 0; j < 0x10000; j++) c += p[j] != 0x5A; SAY(", bytes written into the new memory %d", c); }
        put_row(); if (i >= 8) WaitForSingleObject(t, 3000); RegCloseKey(no_k); RegDeleteKeyW(HKEY_CURRENT_USER, n); NEXT_PROCESS(); }
}
static DWORD WINAPI idle(void *a) { (void)a; return 0; }
static void grp_attach(int arg)
{
    int i; (void)arg; for (i = 0; i < 2; i++) if (CASE("%s", i ? "read_in_a_plain_thread_attach_not_terminated" : "TerminateThread_inside_DLL_THREAD_ATTACH")) { WCHAR f[MAX_PATH]; HMODULE m; HANDLE srv, cl, t, r; OVERLAPPED *ov; DWORD w = 0, av = 0; char *b; drop(path_in(f, L"attach.dll"), x_att, n_att); m = LoadLibraryW(f); o_[0] = 0; if (!m) { SAY("no dll %lu", GetLastError()); put_row(); continue; }
        _snwprintf(f, MAX_PATH, L"\\\\.\\pipe\\q1440at%lu", GetCurrentProcessId()); srv = CreateNamedPipeW(f, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED, 0, 1, 256, 256, 0, NULL); cl = CreateFileW(f, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL); ov = GET(m, "a_ov"); b = GET(m, "a_buf"); r = CreateEventW(NULL, 1, 0, NULL); ov->hEvent = CreateEventW(NULL, 1, 0, NULL); *(HANDLE *)GET(m, "a_ready") = r; *(HANDLE *)GET(m, "a_pipe") = srv;
        t = CreateThread(NULL, 0, idle, NULL, 0, NULL); SAY("ready=%lX", WaitForSingleObject(r, 3000)); SAY(" read=%lu Internal=%lX", *(DWORD *)GET(m, "a_err"), (unsigned long)ov->Internal); if (!i) { SAY(" TerminateThread=%d", TerminateThread(t, 7)); SAY(" thread=%lX", WaitForSingleObject(t, 2000)); } Sleep(100); SAY(" Internal=%lX event=%lX", (unsigned long)ov->Internal, WaitForSingleObject(ov->hEvent, 0));
        SAY(" WriteFile=%d", WriteFile(cl, "0123", 4, &w, NULL)); Sleep(100); PeekNamedPipe(srv, NULL, 0, NULL, &av, NULL); SAY(" afterwards: Internal=%lX/%lu buffer=%.4s waiting in the pipe=%lu", (unsigned long)ov->Internal, (unsigned long)ov->InternalHigh, b, av); put_row(); NEXT_PROCESS(); }
}
#ifndef Q327_PART
static const Group groups[] = { { "low", grp_low, 0, 1, 8000 }, { "low_large_address_aware", grp_low, 0, 2, 8000 }, { "stat", grp_stat, 0, 0, 12000 }, { "over", grp_over, 0, 0, 30000 }, { "heap", grp_heap, 0, 0, 12000 }, { "timer", grp_timer, 0, 0, 25000 }, { "notify", grp_notify, 0, 0, 15000 }, { "attach", grp_attach, 0, 0, 12000 } };
int main(int argc, char **argv) { (void)grp_env; (void)guarded; (void)sv_run; return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440core7"); }
#endif
