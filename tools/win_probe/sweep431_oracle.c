/*
 * sweep431_oracle.c - suite "q1440more27": what the third push of run 27 left open.
 *   later   sweep426 server.*: how long CoCreateInstance waits (all at once, one row each 22 s), and whether the second program registered
 *   guard   SetProcessValidCallTargets with Control Flow Guard (run27/cfg29.c)      flags  VirtualAlloc2 with MemExtendedParameterAttributeFlags
 *   fresh   attributes of a copy that is a new file, FileSystemObject.CopyFile onto files with attributes      address  GetAddressByName without a name
 */
#define COBJMACROS
#include <winsock2.h>          /* before windows.h */
#define Q425_PART
#include "sweep425_oracle.c"
/* ---- later ---- */
static WCHAR *note_path(WCHAR *o, int n) { _snwprintf(o, 80, L"C:\\ProgramData\\q431_note_%d_%d.txt", n, (int)sizeof(void *)); return o; }
static void note(int n, const char *f, unsigned long v) { WCHAR p[MAX_PATH]; char b[80]; DWORD w; HANDLE h = CreateFileW(note_path(p, n), FILE_APPEND_DATA, 7, NULL, OPEN_ALWAYS, 0, NULL); snprintf(b, 80, f, v); WriteFile(h, b, (DWORD)strlen(b), &w, NULL); CloseHandle(h); }
static int serve31(int n, int delay, char how)
{
    WCHAR me[MAX_PATH], a[60]; HANDLE p; GUID g = cid(n); DWORD k = 0; HRESULT h;
    if (how == 's' || how == 'S') { GetModuleFileNameW(NULL, me, MAX_PATH); _snwprintf(a, 60, L"later %d %d r", n, delay); wcscpy(g_dir, L"C:\\ProgramData"); p = start(me, a, NULL); note(n, "second_program=%lu,", p ? 0 : GetLastError()); if (p && how == 'S') WaitForSingleObject(p, 170000); return 0; }
    if (how == 'x') { note(n, "ended,", 0); return 1; } if (how == 'w') { note(n, "stays,", 0); Sleep(160000); return 0; }
    Sleep(delay); CoInitializeEx(NULL, COINIT_MULTITHREADED); h = CoRegisterClassObject(&g, (IUnknown *)&f_b, CLSCTX_LOCAL_SERVER, REGCLS_MULTIPLEUSE, &k); note(n, "registered=%lX,", h); if (!h) { Sleep(160000); CoRevokeClassObject(k); } CoUninitialize(); return 0;
}
static Srv sl[] = { { 201, 0, 's', "starts_another_and_ends", 0, 0, 0, 0 }, { 202, 2500, 's', "starts_another_that_waits_2500_ms_and_ends", 0, 0, 0, 0 }, { 203, 0, 'S', "starts_another_and_stays", 0, 0, 0, 0 }, { 204, 0, 'x', "ends_with_1", 0, 0, 0, 0 }, { 205, 0, 'w', "stays_and_registers_nothing", 0, 0, 0, 0 } };
static void grp_later(int arg)
{
    DWORD t0 = GetTickCount(), t; int i, r; WCHAR me[MAX_PATH], c[MAX_PATH + 60]; (void)arg; GetModuleFileNameW(NULL, me, MAX_PATH);
    for (i = 0; i < 5; i++) { DeleteFileW(note_path(c, sl[i].n)); _snwprintf(c, MAX_PATH + 60, L"\"%ls\" later %d %d %hc", me, sl[i].n, sl[i].delay, sl[i].how); if (!put_class(sl[i].n, L"LocalServer32", c, NULL, 0)) sl[i].t = CreateThread(NULL, 0, t_srv, &sl[i], 0, NULL); }
    for (r = 1; r < 8; r++) if (CASE("after_%d_s", r * 22)) {
        o_[0] = 0;
        for (i = 0; i < 5; i++) { char b[200]; DWORD n = 0; WCHAR p[MAX_PATH]; HANDLE h; t = GetTickCount() - t0; if (!sl[i].t) { SAY(" no class"); continue; }
            t = WaitForSingleObject(sl[i].t, t > r * 22000u ? 0 : r * 22000u - t); h = CreateFileW(note_path(p, sl[i].n), GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL); b[0] = 0; if (h != INVALID_HANDLE_VALUE) { ReadFile(h, b, 199, &n, NULL); b[n] = 0; CloseHandle(h); }
            SAY(" %s:%s", sl[i].what, b); if (t) SAY("waits;"); else SAY("CoCreateInstance=%lX/%lX_in_%lu_s;", (unsigned long)sl[i].h, (unsigned long)sl[i].h2, (sl[i].ms + 500) / 1000); }
        put_row();
    }
    for (i = 0; i < 5; i++) drop_class(sl[i].n, L"LocalServer32", 0);
}
/* ---- guard ---- */
static void grp_guard(int arg) { static const char *const a[] = { "", "checked", "x", "v" }, *const n[] = { "cases", "checked_pointer", "call_of_an_invalid_target", "call_of_a_valid_target" }; WCHAR f[MAX_PATH]; int i; (void)arg; beside(f, L"cfg29.exe"); for (i = 0; i < 4; i++) if (CASE("%s", n[i])) { o_[0] = 0; one(f, a[i], 4100 + i, 4000, 2500); put_row(); } }
/* ---- flags ---- */
typedef struct { ULONG64 type, value; } Ext;
static void grp_flags(int arg)
{
    static const ULONG64 v[] = { 0, 1, 2, 4, 8, 0x10, 0x20, 0x40, 0x80, 0x100, 0x1000, 0x80000000u }; static const DWORD pr[] = { 4, 0x40 }; int i, j; void *(WINAPI *va)(HANDLE, void *, SIZE_T, ULONG, ULONG, Ext *, ULONG) = (void *)GetProcAddress(GetModuleHandleA("kernelbase.dll"), "VirtualAlloc2"); LONG (NTAPI *nt)(HANDLE, void **, SIZE_T *, ULONG, ULONG, Ext *, ULONG) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtAllocateVirtualMemoryEx"); (void)arg;
    for (i = 0; i < 12; i++) if (CASE("%lX", (unsigned long)v[i])) { o_[0] = 0; for (j = 0; j < 4; j++) { Ext e = { 5, v[i] }; void *p = NULL, *q; SIZE_T n = 0x10000; LONG s; DWORD t = MEM_RESERVE | (j < 2 ? MEM_COMMIT : 0); SetLastError(99); q = va(GetCurrentProcess(), NULL, n, t, pr[j & 1], &e, 1); s = nt(GetCurrentProcess(), &p, &n, t, pr[j & 1], &e, 1); SAY(" %s_%s=%s/%lu,%lX", j < 2 ? "commit" : "reserve", j & 1 ? "execute" : "data", q ? "yes" : "no", q ? 0 : GetLastError(), (unsigned long)s); if (q) VirtualFree(q, 0, MEM_RELEASE); if (!s) VirtualFree(p, 0, MEM_RELEASE); } put_row(); }
}
/* ---- fresh ---- */
static WCHAR *mine31(WCHAR *o, int n) { GetTempPathW(MAX_PATH, o); _snwprintf(o + wcslen(o), 60, L"q431_f%d_%d_%lu.txt", n, (int)sizeof(void *), GetTickCount()); return o; }
static void make31(const WCHAR *p, DWORD at) { DWORD w; HANDLE h = CreateFileW(p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); WriteFile(h, "abc", 3, &w, NULL); CloseHandle(h); SetFileAttributesW(p, at); }
static HRESULT fso_copy(const WCHAR *a, const WCHAR *b, BOOL over)
{
    CLSID c; IDispatch *d = NULL; HRESULT h = CLSIDFromProgID(L"Scripting.FileSystemObject", &c); OLECHAR *n = L"CopyFile"; DISPID id; VARIANT v[3], r; DISPPARAMS p = { v, NULL, 3, 0 }; EXCEPINFO x; static const GUID i_disp = { 0x20400, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } }, nul = { 0 }; if (h) return h; h = CoCreateInstance(&c, NULL, CLSCTX_INPROC_SERVER, &i_disp, (void **)&d); if (h) return h;
    h = IDispatch_GetIDsOfNames(d, &nul, &n, 1, 0x409, &id); memset(&x, 0, sizeof x); VariantInit(&r); v[2].vt = v[1].vt = VT_BSTR; v[2].bstrVal = SysAllocString(a); v[1].bstrVal = SysAllocString(b); v[0].vt = VT_BOOL; v[0].boolVal = over ? VARIANT_TRUE : VARIANT_FALSE;
    if (!h) { h = IDispatch_Invoke(d, id, &nul, 0x409, DISPATCH_METHOD, &p, &r, &x, NULL); if (h == DISP_E_EXCEPTION) h = x.scode; } SysFreeString(v[2].bstrVal); SysFreeString(v[1].bstrVal); IDispatch_Release(d); return h;
}
static void grp_fresh(int arg)
{
    static const DWORD at[] = { 0x80, 0x20, 1, 2, 4, 6, 0x100, 0x2000 }; int h, s, d, n = 0; (void)arg; CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    for (h = 0; h < 2; h++) for (s = 0; s < 8; s++) for (d = -1; d < (h && s < 2 ? 8 : 0); d++, n++) {
        char t[20]; WCHAR a[MAX_PATH], b[MAX_PATH]; if (d < 0) strcpy(t, "new_file"); else snprintf(t, 20, "target_%lX", at[d]); if (!CASE("%s.source_%lX.%s", h ? "FileSystemObject" : "CopyFileW", at[s], t)) continue;
        o_[0] = 0; mine31(a, 2 * n); mine31(b, 2 * n + 1); make31(a, at[s]); if (d >= 0) make31(b, at[d]);
        if (h) SAY(" result=%lX", (unsigned long)fso_copy(a, b, TRUE)); else { SetLastError(0); SAY(" ok=%d", CopyFileW(a, b, FALSE)); } SAY(" target=%lX", GetFileAttributesW(b)); put_row(); SetFileAttributesW(a, 0x80); SetFileAttributesW(b, 0x80); DeleteFileW(a); DeleteFileW(b);
    }
    CoUninitialize();
}
/* ---- address: of an address only "loopback" or "another" is written ---- */
static void grp_address(int arg)
{
    static const struct { const char *n; GUID g; } ty[] = { { "HOSTNAME", { 0x0002A800, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } } }, { "HOSTADDRBYNAME", { 0x0002A803, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } } } }; static const char *const dl[] = { "mswsock.dll", "wsock32.dll" }, *const nm[] = { "no_name", "empty_name", "localhost" }; int i, j, k; WSADATA wd; INT (WSAAPI *start_)(WORD, WSADATA *) = (void *)GetProcAddress(LoadLibraryA("ws2_32.dll"), "WSAStartup"); (void)arg; start_(0x202, &wd);
    for (i = 0; i < 2; i++) for (j = 0; j < 2; j++) for (k = 0; k < 3; k++) if (CASE("%s.%s.%s", dl[i], ty[j].n, nm[k])) {
        INT (WSAAPI *f)(DWORD, GUID *, WCHAR *, INT *, DWORD, void *, void *, DWORD *, WCHAR *, DWORD *) = (void *)GetProcAddress(LoadLibraryA(dl[i]), "GetAddressByNameW"); static ULONG64 buf[1024]; DWORD len = sizeof buf; GUID g = ty[j].g; WCHAR no[] = L"", lo[] = L"localhost"; INT pro[] = { 6, 0 }; int r, q; CSADDR_INFO *c = (CSADDR_INFO *)buf; o_[0] = 0; if (!f) { SAY(" no_function"); put_row(); continue; }
        SetLastError(0); r = f(0, &g, k == 0 ? NULL : k == 1 ? no : lo, pro, 0, NULL, buf, &len, NULL, NULL); q = (int)GetLastError(); SAY(" result=%s", r < 0 ? "-1" : r == 0 ? "0" : "some"); if (r < 0) SAY("/%d", q); for (q = 0; q < r && q < 1; q++) { const BYTE *s = (const BYTE *)c[q].RemoteAddr.lpSockaddr; SAY(" first=%s", !s ? "none" : s[0] == AF_INET ? s[4] == 127 ? "loopback" : "another" : "not_ip4"); } put_row();
    }
}
static const Group more[] = { { "guard", grp_guard, 0, 0, 12000 }, { "flags", grp_flags, 0, 0, 8000 }, { "fresh", grp_fresh, 0, 0, 20000 }, { "address", grp_address, 0, 0, 40000 }, { "later", grp_later, 0, 0, 175000 } };
int main(int argc, char **argv)
{
    (void)grp_env; (void)sv_run; (void)drop; (void)run_lines; (void)restart_rows; (void)grp_server; (void)grp_view; (void)grp_unload; (void)grp_raise; (void)grp_error; (void)grp_stream; (void)grp_gone; (void)serve; (void)raise_; (void)gone;
    if (argc >= 5 && !strcmp(argv[1], "later")) return serve31(atoi(argv[2]), atoi(argv[3]), argv[4][0]);
    return frame_main(argc, argv, more, 5, "q1440more27");
}
