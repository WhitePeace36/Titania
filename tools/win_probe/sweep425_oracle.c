/*
 * sweep425_oracle.c - suite "q1440com27": the questions of scans/wave4-rpc-com.md.
 *   server  what CoCreateInstance does when the program of LocalServer32 starts another one, ends or registers nothing (all at once, one thread each)      view  LocalServer32 in one registry view only
 *   raise   an exception in a method called from another apartment      unload  CoFreeUnusedLibraries      error  the caller's error object after a call      stream  an interface without a marshaller      gone  CoUninitialize with a pointer left
 * Every class id, file and key is used once. Rows hold no path, no process id.
 */
#define COBJMACROS
#include "q20.h"
#include <objbase.h>
#include <oleauto.h>
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")
#pragma comment(lib, "user32.lib")
#endif
#include "run27/one.h"
static void sv_work(int m) { (void)m; }
static const GUID i_unk = { 0, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } }, i_per = { 0x10C, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } }, i_cf = { 1, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } }, i_sup = { 0xDF0B3D60, 0x548F, 0x101B, { 0x8E, 0x65, 0x08, 0, 0x2B, 0x2B, 0xD1, 0x19 } }, i_err = { 0x1CF2B120, 0x547D, 0x101B, { 0x8E, 0x65, 0x08, 0, 0x2B, 0x2B, 0xD1, 0x19 } }, i_own = { 0x27C0FFEE, 0x1440, 0x4A27, { 0x9B, 1, 2, 3, 4, 5, 6, 7 } };
static GUID cid(int n) { GUID g = { 0x27C00000u, 0x1440, 0x4B27, { 0x9C, 1, 2, 3, 4, 5, 6, 7 } }; g.Data1 += n + (sizeof(void *) == 4 ? 0x1000 : 0); return g; }
/* ---- the object: IPersist, whose method does what how_ says; IUnknown of an interface nobody knows; ISupportErrorInfo ---- */
static volatile int *volatile bad_ = (int *)8; static volatile LONG how_, refs_, ended_; static HANDLE gone_ev;
static HRESULT STDMETHODCALLTYPE o_qi(IPersist *t, REFIID r, void **o); static ULONG STDMETHODCALLTYPE o_add(IPersist *t) { (void)t; return InterlockedIncrement(&refs_); }
static ULONG STDMETHODCALLTYPE o_rel(IPersist *t) { LONG n = InterlockedDecrement(&refs_); (void)t; if (!n) { InterlockedIncrement(&ended_); if (gone_ev) SetEvent(gone_ev); } return n; }
static void set_error(const WCHAR *s) { ICreateErrorInfo *c; IErrorInfo *e; if (FAILED(CreateErrorInfo(&c))) return; ICreateErrorInfo_SetDescription(c, (WCHAR *)s); if (SUCCEEDED(ICreateErrorInfo_QueryInterface(c, &i_err, (void **)&e))) { SetErrorInfo(0, e); IErrorInfo_Release(e); } ICreateErrorInfo_Release(c); }
static HRESULT STDMETHODCALLTYPE o_cls(IPersist *t, CLSID *c)
{
    ULONG_PTR a[3] = { 0x19930520, 0, 0 }; (void)t; memset(c, 0x27, 16);
    switch (how_) { case 1: RaiseException(0xE0001440, 0, 0, NULL); break; case 2: *bad_ = 1; break; case 3: RaiseException(0xE06D7363, 1, 3, a); break; case 4: RaiseException(0xC0000094, 0, 0, NULL); break; case 5: return E_FAIL; case 6: set_error(L"the server's"); return E_FAIL; case 7: set_error(L"the server's"); return S_OK; case 8: SetErrorInfo(0, NULL); return E_FAIL; case 9: SetErrorInfo(0, NULL); return S_OK; }
    return S_OK;
}
static IPersistVtbl o_v = { o_qi, o_add, o_rel, o_cls }; static IPersist o_b = { &o_v };
static HRESULT STDMETHODCALLTYPE s_qi(ISupportErrorInfo *t, REFIID r, void **o) { (void)t; return o_qi(&o_b, r, o); } static ULONG STDMETHODCALLTYPE s_add(ISupportErrorInfo *t) { (void)t; return o_add(&o_b); } static ULONG STDMETHODCALLTYPE s_rel(ISupportErrorInfo *t) { (void)t; return o_rel(&o_b); } static HRESULT STDMETHODCALLTYPE s_has(ISupportErrorInfo *t, REFIID r) { (void)t; (void)r; return S_OK; }
static ISupportErrorInfoVtbl s_v = { s_qi, s_add, s_rel, s_has }; static ISupportErrorInfo s_b = { &s_v };
static HRESULT STDMETHODCALLTYPE o_qi(IPersist *t, REFIID r, void **o) { (void)t; *o = NULL; if (!memcmp(r, &i_unk, 16) || !memcmp(r, &i_per, 16) || !memcmp(r, &i_own, 16)) *o = &o_b; else if (!memcmp(r, &i_sup, 16)) *o = &s_b; else return E_NOINTERFACE; o_add(&o_b); return S_OK; }
static HRESULT STDMETHODCALLTYPE f_qi(IClassFactory *t, REFIID r, void **o) { if (memcmp(r, &i_unk, 16) && memcmp(r, &i_cf, 16)) { *o = NULL; return E_NOINTERFACE; } *o = t; return S_OK; } static ULONG STDMETHODCALLTYPE f_two(IClassFactory *t) { (void)t; return 2; }
static HRESULT STDMETHODCALLTYPE f_make(IClassFactory *t, IUnknown *u, REFIID r, void **o) { (void)t; (void)u; return o_qi(&o_b, r, o); } static HRESULT STDMETHODCALLTYPE f_lock(IClassFactory *t, BOOL b) { (void)t; (void)b; return S_OK; }
static IClassFactoryVtbl f_v = { f_qi, f_two, f_two, f_make, f_lock }; static IClassFactory f_b = { &f_v };
/* ---- the program of LocalServer32: serve NUMBER DELAY HOW ---- */
static int serve(int n, int delay, char how)
{
    GUID g = cid(n); DWORD k = 0; HRESULT h; WCHAR me[MAX_PATH], a[60]; HANDLE p; char nm[40];
    if (how == 's') { GetModuleFileNameW(NULL, me, MAX_PATH); _snwprintf(a, 60, L"serve %d %d r", n, delay); p = start(me, a, NULL); if (p) CloseHandle(p); return 0; }
    if (how == 'x') return 0; if (how == 'y') return 1; if (how == 'w') { Sleep(30000); return 0; }
    Sleep(delay); CoInitializeEx(NULL, COINIT_MULTITHREADED); snprintf(nm, 40, "Global\\Q27gone%d_%d", n, (int)sizeof(void *)); gone_ev = OpenEventA(EVENT_ALL_ACCESS, FALSE, nm); h = CoRegisterClassObject(&g, (IUnknown *)&f_b, CLSCTX_LOCAL_SERVER, REGCLS_MULTIPLEUSE, &k); Sleep(h ? 0 : 20000); if (!h) CoRevokeClassObject(k); CoUninitialize(); return 0;
}
static LONG put_class(int n, const WCHAR *sub, const WCHAR *value, const char *model, REGSAM view) { GUID g = cid(n); WCHAR s[60], k[120]; HKEY h; LONG e; StringFromGUID2(&g, s, 60); _snwprintf(k, 120, L"SOFTWARE\\Classes\\CLSID\\%ls\\%ls", s, sub); e = RegCreateKeyExW(HKEY_LOCAL_MACHINE, k, 0, NULL, 0, KEY_ALL_ACCESS | view, NULL, &h, NULL); if (e) return e; e = RegSetValueExW(h, NULL, 0, REG_SZ, (const BYTE *)value, (DWORD)(2 * wcslen(value) + 2)); if (model) RegSetValueExA(h, "ThreadingModel", 0, REG_SZ, (const BYTE *)model, (DWORD)strlen(model) + 1); RegCloseKey(h); return e; }
static void drop_class(int n, const WCHAR *sub, REGSAM view) { GUID g = cid(n); WCHAR s[60], k[120]; HKEY h; StringFromGUID2(&g, s, 60); _snwprintf(k, 120, L"SOFTWARE\\Classes\\CLSID\\%ls", s); if (!RegOpenKeyExW(HKEY_LOCAL_MACHINE, k, 0, KEY_ALL_ACCESS | view, &h)) { RegDeleteKeyExW(h, sub, view, 0); RegCloseKey(h); } RegDeleteKeyExW(HKEY_LOCAL_MACHINE, k, view, 0); }
static LONG put_server(int n, int delay, char how, REGSAM view) { WCHAR me[MAX_PATH], c[MAX_PATH + 60]; GetModuleFileNameW(NULL, me, MAX_PATH); _snwprintf(c, MAX_PATH + 60, L"\"%ls\" serve %d %d %hc", how == 'm' ? L"C:\\q1440_not_there.exe" : me, n, delay, how); return put_class(n, L"LocalServer32", c, NULL, view); }
static const char *took(DWORD t) { return t < 1000 ? "less_than_1_s" : t < 4000 ? "1_to_4_s" : t < 8000 ? "4_to_8_s" : t < 20000 ? "8_to_20_s" : t < 28000 ? "20_to_28_s" : t < 35000 ? "28_to_35_s" : "more_than_35_s"; }
/* ---- server ---- */
typedef struct { int n, delay; char how; const char *what; HRESULT h, h2; DWORD ms; HANDLE t; } Srv;
static Srv sv[] = { { 1, 0, 'r', "registers", 0, 0, 0, 0 }, { 2, 2500, 'r', "registers_after_2500_ms", 0, 0, 0, 0 }, { 3, 0, 's', "starts_another_that_registers_and_ends", 0, 0, 0, 0 }, { 4, 2500, 's', "starts_another_that_registers_after_2500_ms_and_ends", 0, 0, 0, 0 }, { 5, 0, 'x', "ends_with_0", 0, 0, 0, 0 }, { 6, 0, 'y', "ends_with_1", 0, 0, 0, 0 }, { 7, 0, 'w', "stays_and_registers_nothing", 0, 0, 0, 0 }, { 8, 0, 'm', "is_missing", 0, 0, 0, 0 } };
static DWORD WINAPI t_srv(void *x) { Srv *s = x; GUID g = cid(s->n); IPersist *p = NULL; CLSID c; DWORD t; CoInitializeEx(NULL, COINIT_MULTITHREADED); t = GetTickCount(); s->h = CoCreateInstance(&g, NULL, CLSCTX_LOCAL_SERVER, &i_per, (void **)&p); s->ms = GetTickCount() - t; if (!s->h) { s->h2 = IPersist_GetClassID(p, &c); IPersist_Release(p); } CoUninitialize(); return 0; }
static void grp_server(int arg)
{
    DWORD t0 = GetTickCount(), t; int i; (void)arg; for (i = 0; i < 8; i++) if (!put_server(sv[i].n, sv[i].delay, sv[i].how, 0)) sv[i].t = CreateThread(NULL, 0, t_srv, &sv[i], 0, NULL);
    for (i = 0; i < 8; i++) if (CASE("the_program.%s", sv[i].what)) { o_[0] = 0; t = GetTickCount() - t0; if (!sv[i].t) SAY(" no class"); else if (WaitForSingleObject(sv[i].t, t > 25000 ? 0 : 25000 - t)) SAY(" NOT_WITHIN_25_S"); else { SAY(" CoCreateInstance=%lX %s", (unsigned long)sv[i].h, took(sv[i].ms)); if (!sv[i].h) SAY(" call=%lX", (unsigned long)sv[i].h2); } put_row(); drop_class(sv[i].n, L"LocalServer32", 0); }
}
/* ---- view ---- */
static void grp_view(int arg)
{
    static const struct { DWORD f; const char *n; } fl[] = { { 0, "no_flag" }, { 0x40000, "ACTIVATE_32_BIT_SERVER" }, { 0x80000, "ACTIVATE_64_BIT_SERVER" } }; int v, f, n = 20; (void)arg; CoInitializeEx(NULL, COINIT_MULTITHREADED);
    for (v = 0; v < 2; v++) for (f = 0; f < 3; f++, n++) if (CASE("only_in_the_%s_bit_view.%s", v ? "64" : "32", fl[f].n)) { REGSAM w = v ? KEY_WOW64_64KEY : KEY_WOW64_32KEY; GUID g = cid(n); IUnknown *p = NULL; DWORD t; LONG e = put_server(n, 0, 'r', w); HRESULT h; o_[0] = 0; t = GetTickCount(); h = CoCreateInstance(&g, NULL, CLSCTX_LOCAL_SERVER | fl[f].f, &i_unk, (void **)&p); SAY(" key=%ld CoCreateInstance=%lX %s", e, (unsigned long)h, took(GetTickCount() - t)); if (p) IUnknown_Release(p); put_row(); drop_class(n, L"LocalServer32", w); }
    CoUninitialize();
}
/* ---- two apartments in one process: the object lives on a thread of its own ---- */
static IStream *st_; static HANDLE ready, quit; static int sta_; static HRESULT mh_; static const GUID *mi_;
static void pump(HANDLE until, DWORD ms) { MSG m; DWORD t = GetTickCount(); for (;;) { DWORD d = GetTickCount() - t; if (d >= ms || MsgWaitForMultipleObjects(1, &until, FALSE, ms - d, QS_ALLINPUT) != 1) return; while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m); } }
static DWORD WINAPI t_owner(void *x) { (void)x; CoInitializeEx(NULL, sta_ ? COINIT_APARTMENTTHREADED : COINIT_MULTITHREADED); o_add(&o_b); mh_ = CoMarshalInterThreadInterfaceInStream(mi_, (IUnknown *)&o_b, &st_); SetEvent(ready); if (sta_) pump(quit, 20000); else WaitForSingleObject(quit, 20000); o_rel(&o_b); CoUninitialize(); return 0; }
static HANDLE owner(int sta, const GUID *i) { sta_ = sta; mi_ = i; st_ = NULL; refs_ = 0; ended_ = 0; ready = CreateEventW(NULL, FALSE, FALSE, NULL); quit = CreateEventW(NULL, TRUE, FALSE, NULL); HANDLE t = CreateThread(NULL, 0, t_owner, NULL, 0, NULL); WaitForSingleObject(ready, 5000); return t; }
static const char *const ap[] = { "MTA", "STA" };
static LONG WINAPI last_filter(EXCEPTION_POINTERS *e) { printf(" filter(%lX)", e->ExceptionRecord->ExceptionCode); fflush(stdout); return EXCEPTION_EXECUTE_HANDLER; }
#ifndef COMGLB_EXCEPTION_DONOT_HANDLE
#define COMGLB_EXCEPTION_DONOT_HANDLE 1
#endif
/* the child: raise HOW CALLER OWNER OPTION */
static int raise_(int how, int from, int to, int opt)
{
    IPersist *p = NULL; CLSID c; HRESULT h; HANDLE t; IGlobalOptions *g; SetErrorMode(SEM_NOGPFAULTERRORBOX | SEM_FAILCRITICALERRORS); SetUnhandledExceptionFilter(last_filter); CoInitializeEx(NULL, from ? COINIT_APARTMENTTHREADED : COINIT_MULTITHREADED);
    if (opt) { static const GUID cg = { 0x34B, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } }, ig = { 0x15B, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } }; h = CoCreateInstance(&cg, NULL, CLSCTX_INPROC_SERVER, &ig, (void **)&g); if (!h) { h = g->lpVtbl->Set(g, (GLOBALOPT_PROPERTIES)1 /* COMGLB_EXCEPTION_HANDLING */, opt); g->lpVtbl->Release(g); } printf(" option=%lX", (unsigned long)h); }
    t = owner(to, &i_per); if (mh_ || CoGetInterfaceAndReleaseStream(st_, &i_per, (void **)&p)) { printf(" no pointer"); return 9; } how_ = how; h = IPersist_GetClassID(p, &c); printf(" call=%lX", (unsigned long)h); how_ = 0; h = IPersist_GetClassID(p, &c); printf(" the_next_call=%lX", (unsigned long)h); fflush(stdout); IPersist_Release(p); SetEvent(quit); WaitForSingleObject(t, 3000); return 0;
}
static void grp_raise(int arg)
{
    static const char *const kn[] = { "nothing", "E0001440", "access_violation", "E06D7363", "C0000094" }, *const on[] = { "", ".DONOT_HANDLE", ".DONOT_HANDLE_ANY" }; int k, d, o, id = 300; WCHAR me[MAX_PATH]; (void)arg; GetModuleFileNameW(NULL, me, MAX_PATH);
    for (o = 0; o < 3; o++) for (d = 1; d < 4; d++) for (k = 0; k < 5; k++, id++) if ((!o || (d == 1 && k)) && CASE("%s_to_%s.%s%s", ap[d >> 1], ap[d & 1], kn[k], on[o])) { char a[60]; o_[0] = 0; snprintf(a, 60, "raise %d %d %d %d", k, d >> 1, d & 1, o); one(me, a, id, 6000, 200); put_row(); }
}
/* ---- unload ---- */
typedef struct { int n, call; const char *model; int sta; } Un;
static DWORD WINAPI t_unload(void *x)
{
    Un *u = x; GUID g = cid(u->n); WCHAR f[MAX_PATH], src[MAX_PATH], l[40]; IUnknown *p = NULL; HRESULT h; LONG (WINAPI *asked)(void); int i; HMODULE m, k;
    _snwprintf(l, 40, L"com27_%d_%d.dll", u->n, (int)sizeof(void *)); path_in(f, l); CopyFileW(beside(src, L"com27.dll"), f, FALSE); if (put_class(u->n, L"InprocServer32", f, u->model, 0)) { SAY(" no class"); return 0; }
    CoInitializeEx(NULL, u->sta ? COINIT_APARTMENTTHREADED : COINIT_MULTITHREADED); h = CoCreateInstance(&g, NULL, CLSCTX_INPROC_SERVER, &i_unk, (void **)&p); SAY(" make=%lX", (unsigned long)h); m = GetModuleHandleW(l);
    for (i = 0; m && i < (u->call == 2 ? 5 : 4); i++) { LONG n = -1; if (i == 1 && p) { IUnknown_Release(p); p = NULL; } if (i == 4) Sleep(1300); asked = (LONG (WINAPI *)(void))(void *)GetProcAddress(m, "com27_asked"); n = asked(); if (u->call == 0) CoFreeUnusedLibraries(); else CoFreeUnusedLibrariesEx(u->call == 1 ? 0 : 1000, 0); k = GetModuleHandleW(l); SAY(" %s", !i ? "object_alive:" : i == 1 ? "released:" : i == 4 ? "1300_ms_later:" : "again:"); if (k) SAY("stays,asked%ld", asked() - n); else { SAY("GONE"); break; } }
    if (p) IUnknown_Release(p); CoUninitialize(); SAY(" after_CoUninitialize:%s", GetModuleHandleW(l) ? "stays" : "gone"); drop_class(u->n, L"InprocServer32", 0); return 0;
}
static void grp_unload(int arg)
{
    static const char *const mo[] = { "Both", "Free", "Apartment", NULL, "Neutral" }, *const cn[] = { "CoFreeUnusedLibraries", "Ex_0", "Ex_1000" }; int m, s, c, n = 40; (void)arg; 
    for (m = 0; m < 5; m++) for (s = 0; s < 2; s++) for (c = 0; c < 3; c++, n++) if (CASE("%s.from_%s.%s", mo[m] ? mo[m] : "no_model", ap[s], cn[c])) { Un u; HANDLE t; u.n = n; u.call = c; u.model = mo[m]; u.sta = s; o_[0] = 0; t = CreateThread(NULL, 0, t_unload, &u, 0, NULL); if (WaitForSingleObject(t, 6000)) SAY(" DOES_NOT_COME_BACK"); CloseHandle(t); put_row(); }
}
/* ---- error ---- */
static void grp_error(int arg)
{
    static const char *const kn[] = { "succeeds", "", "", "", "", "fails_without_one", "fails_with_one", "succeeds_with_one", "fails_and_clears_its_own", "succeeds_and_clears_its_own" }; int d, k, had; (void)arg;
    for (d = 1; d < 5; d++) for (k = 0; k < 10; k++) if ((k == 0 || k > 4) && (d < 4)) for (had = 1; had >= 0; had--) if (CASE("%s_to_%s.the_method_%s.%s", ap[d >> 1], ap[d & 1], kn[k], had ? "the_caller_has_one" : "the_caller_has_none")) {
        IPersist *p = NULL; CLSID c; HRESULT h, e; IErrorInfo *i = NULL; HANDLE t; BSTR b = NULL; o_[0] = 0; CoInitializeEx(NULL, d >> 1 ? COINIT_APARTMENTTHREADED : COINIT_MULTITHREADED); t = owner(d & 1, &i_per); if (mh_ || CoGetInterfaceAndReleaseStream(st_, &i_per, (void **)&p)) SAY(" no pointer"); else {
            SetErrorInfo(0, NULL); if (had) set_error(L"the caller's"); how_ = k; h = IPersist_GetClassID(p, &c); how_ = 0; e = GetErrorInfo(0, &i); SAY(" call=%lX GetErrorInfo=%lX", (unsigned long)h, (unsigned long)e); if (i) { IErrorInfo_GetDescription(i, &b); SAY(" %ls", b ? b : L"without_a_text"); SysFreeString(b); IErrorInfo_Release(i); } IPersist_Release(p); }
        SetEvent(quit); WaitForSingleObject(t, 3000); CoUninitialize(); put_row(); }
}
/* ---- stream ---- */
static void grp_stream(int arg)
{
    int d, k; (void)arg; for (d = 0; d < 4; d++) for (k = 0; k < 2; k++) if (CASE("%s_to_%s.%s", ap[d & 1], ap[d >> 1], k ? "IPersist" : "an_interface_without_a_marshaller")) { const GUID *i = k ? &i_per : &i_own; IUnknown *p = NULL; HANDLE t; HRESULT h; o_[0] = 0; CoInitializeEx(NULL, d >> 1 ? COINIT_APARTMENTTHREADED : COINIT_MULTITHREADED); t = owner(d & 1, i); SAY(" marshal=%lX stream=%s", (unsigned long)mh_, st_ ? "yes" : "NULL"); if (st_) { h = CoGetInterfaceAndReleaseStream(st_, i, (void **)&p); SAY(" unmarshal=%lX%s", (unsigned long)h, p == (IUnknown *)&o_b ? " the_object_itself" : p ? " a_proxy" : ""); if (p) IUnknown_Release(p); } SetEvent(quit); WaitForSingleObject(t, 3000); SAY(" references_left=%ld", refs_); CoUninitialize(); put_row(); }
}
/* ---- gone: the child: gone CALLER OWNER; owner 2: a server program ---- */
static int gone(int from, int to, int n)
{
    IPersist *p = NULL; CLSID c; HRESULT h; HANDLE t = NULL, ev = NULL; int i; DWORD ci = from ? COINIT_APARTMENTTHREADED : COINIT_MULTITHREADED; SetErrorMode(SEM_NOGPFAULTERRORBOX | SEM_FAILCRITICALERRORS); CoInitializeEx(NULL, ci);
    if (to == 2) { char nm[40]; GUID g = cid(n); snprintf(nm, 40, "Global\\Q27gone%d_%d", n, (int)sizeof(void *)); ev = CreateEventA(NULL, TRUE, FALSE, nm); h = CoCreateInstance(&g, NULL, CLSCTX_LOCAL_SERVER, &i_per, (void **)&p); if (h) { printf(" no pointer %lX", (unsigned long)h); return 9; } } else { t = owner(to, &i_per); if (mh_ || CoGetInterfaceAndReleaseStream(st_, &i_per, (void **)&p)) { printf(" no pointer"); return 9; } }
    h = IPersist_GetClassID(p, &c); printf(" call=%lX", (unsigned long)h); if (to == 2) printf(" last_Release_before:%s", WaitForSingleObject(ev, 0) ? "no" : "yes"); else printf(" references=%s", refs_ > 1 ? "several" : "the_owner's"); CoUninitialize();
    if (to == 2) printf(" after_CoUninitialize:%s", !WaitForSingleObject(ev, 0) ? "last_Release_was" : !WaitForSingleObject(ev, 3000) ? "last_Release_within_3_s" : "NO_last_Release_in_3_s"); else { for (i = 0; i < 100 && refs_ > 1; i++) Sleep(10); printf(" after_CoUninitialize:%s", refs_ > 1 ? "still_held_after_1_s" : i ? "released_later" : "released"); } fflush(stdout);
    h = IPersist_GetClassID(p, &c); printf(" old_pointer_without_COM=%lX", (unsigned long)h); fflush(stdout); CoInitializeEx(NULL, ci); h = IPersist_GetClassID(p, &c); printf(" old_pointer_after_a_new_CoInitialize=%lX", (unsigned long)h); fflush(stdout); printf(" Release=%lu", IPersist_Release(p)); fflush(stdout); if (t) { SetEvent(quit); WaitForSingleObject(t, 3000); } CoUninitialize(); return 0;
}
static void grp_gone(int arg)
{
    static const char *const to[] = { "MTA", "STA", "server_program" }; int a, b, n = 100; WCHAR me[MAX_PATH]; (void)arg; GetModuleFileNameW(NULL, me, MAX_PATH);
    for (a = 0; a < 2; a++) for (b = 0; b < 3; b++, n++) if ((a || b) && CASE("%s_to_%s", ap[a], to[b])) { char c[40]; o_[0] = 0; if (b == 2) put_server(n, 0, 'r', 0); snprintf(c, 40, "gone %d %d %d", a, b, n); one(me, c, 500 + n, 12000, 500); if (b == 2) drop_class(n, L"LocalServer32", 0); put_row(); }
}
#ifndef Q425_PART
#ifdef Q425_SERVERS
#define SUITE_ "q1440srv27"
static const Group groups[] = { { "server", grp_server, 0, 0, 48000 }, { "unload", grp_unload, 0, 0, 30000 }, { "view", grp_view, 0, 0, 40000 } };
#else
#define SUITE_ "q1440com27"
static const Group groups[] = { { "raise", grp_raise, 0, 0, 30000 }, { "error", grp_error, 0, 0, 12000 }, { "stream", grp_stream, 0, 0, 9000 }, { "gone", grp_gone, 0, 0, 25000 } };
#endif
int main(int argc, char **argv)
{
    (void)grp_env; (void)sv_run; (void)drop; (void)run_lines; (void)restart_rows; (void)grp_server; (void)grp_view; (void)grp_unload; (void)grp_raise; (void)grp_error; (void)grp_stream; (void)grp_gone;
    if (argc >= 5 && !strcmp(argv[1], "serve")) return serve(atoi(argv[2]), atoi(argv[3]), argv[4][0]);
    if (argc == 6 && !strcmp(argv[1], "raise")) return raise_(atoi(argv[2]), atoi(argv[3]), atoi(argv[4]), atoi(argv[5]));
    if (argc == 5 && !strcmp(argv[1], "gone")) return gone(atoi(argv[2]), atoi(argv[3]), atoi(argv[4]));
    return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, SUITE_);
}
#endif
