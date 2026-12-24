/*
 * sweep446_oracle.c - suite "q1440rest28": the rest of run 28.
 *   err    the error object of a method in another process (RCM-11)      cont  NtContinueEx: places of CONTEXT and argument (CT-10)
 *   third  what another thread sees when TerminateThread ends one that has a read pending (THR32-2)      named  a descriptor with a SACL or a foreign owner for ports, KTM objects, partitions (SEC-31)      folder  SHCreateDirectoryEx and its descriptor
 */
#define Q425_PART
#include "sweep425_oracle.c"
#include <shlobj.h>
#ifdef _MSC_VER
#pragma comment(lib, "shell32.lib")
#endif
/* ---- err ---- */
typedef struct { volatile LONG how, sup; LONG size[2]; BYTE data[2][4096]; } ErrMap; static ErrMap *sh_;
static const GUID i_nul, i_dis = { 0x20400, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static void full_error(void) { ICreateErrorInfo *c; IErrorInfo *e; if (FAILED(CreateErrorInfo(&c))) return; ICreateErrorInfo_SetDescription(c, (WCHAR *)L"the server's"); ICreateErrorInfo_SetSource(c, (WCHAR *)L"its_source"); ICreateErrorInfo_SetHelpFile(c, (WCHAR *)L"its_help"); ICreateErrorInfo_SetHelpContext(c, 1440); ICreateErrorInfo_SetGUID(c, &i_own); if (SUCCEEDED(ICreateErrorInfo_QueryInterface(c, &i_err, (void **)&e))) { SetErrorInfo(0, e); IErrorInfo_Release(e); } ICreateErrorInfo_Release(c); }
static HRESULT r_do(EXCEPINFO *x)
{
    switch (sh_->how) { case 1: return E_FAIL; case 2: full_error(); return E_FAIL; case 3: full_error(); return S_OK; case 4: SetErrorInfo(0, NULL); return E_FAIL; case 5: case 6: if (sh_->how == 6) full_error(); if (x) { memset(x, 0, sizeof *x); x->bstrDescription = SysAllocString(L"in_the_EXCEPINFO"); x->scode = (SCODE)0x80041440; } return DISP_E_EXCEPTION; }
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE r_qi(void *t, REFIID r, void **o); static ULONG STDMETHODCALLTYPE r_two(void *t) { (void)t; return 2; }
static HRESULT STDMETHODCALLTYPE r_cls(IPersist *t, CLSID *c) { (void)t; memset(c, 0x28, 16); return r_do(NULL); }
static HRESULT STDMETHODCALLTYPE r_cnt(IDispatch *t, UINT *n) { (void)t; *n = 0; return S_OK; } static HRESULT STDMETHODCALLTYPE r_inf(IDispatch *t, UINT a, LCID l, ITypeInfo **i) { (void)t; (void)a; (void)l; *i = NULL; return E_NOTIMPL; } static HRESULT STDMETHODCALLTYPE r_ids(IDispatch *t, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *d) { (void)t; (void)r; (void)n; (void)c; (void)l; *d = 1; return S_OK; }
static HRESULT STDMETHODCALLTYPE r_inv(IDispatch *t, DISPID d, REFIID r, LCID l, WORD f, DISPPARAMS *p, VARIANT *v, EXCEPINFO *x, UINT *a) { (void)t; (void)d; (void)r; (void)l; (void)f; (void)p; (void)v; (void)a; return r_do(x); }
static HRESULT STDMETHODCALLTYPE r_has(ISupportErrorInfo *t, REFIID r) { (void)t; (void)r; return sh_->sup ? S_FALSE : S_OK; }
static IPersistVtbl rp_v = { (void *)r_qi, (void *)r_two, (void *)r_two, r_cls }; static IDispatchVtbl rd_v = { (void *)r_qi, (void *)r_two, (void *)r_two, r_cnt, r_inf, r_ids, r_inv }; static ISupportErrorInfoVtbl rs_v = { (void *)r_qi, (void *)r_two, (void *)r_two, r_has };
static IPersist rp = { &rp_v }; static IDispatch rd = { &rd_v }; static ISupportErrorInfo rs = { &rs_v };
static HRESULT STDMETHODCALLTYPE r_qi(void *t, REFIID r, void **o) { (void)t; *o = NULL; if (!memcmp(r, &i_unk, 16) || !memcmp(r, &i_per, 16)) *o = &rp; else if (!memcmp(r, &i_dis, 16)) *o = &rd; else if (!memcmp(r, &i_sup, 16) && sh_->sup < 2) *o = &rs; else return E_NOINTERFACE; return S_OK; }
static int errsrv(const char *n)
{
    char b[80]; HANDLE m = OpenFileMappingA(FILE_MAP_ALL_ACCESS, FALSE, n), rdy, q; int i; if (!m) return 7; sh_ = MapViewOfFile(m, FILE_MAP_ALL_ACCESS, 0, 0, 0); snprintf(b, 80, "%sr", n); rdy = OpenEventA(EVENT_ALL_ACCESS, FALSE, b); snprintf(b, 80, "%sq", n); q = OpenEventA(EVENT_ALL_ACCESS, FALSE, b); CoInitializeEx(NULL, COINIT_MULTITHREADED);
    for (i = 0; i < 2; i++) { IStream *s = NULL; HGLOBAL g; LARGE_INTEGER z; ULONG got = 0; z.QuadPart = 0; CreateStreamOnHGlobal(NULL, TRUE, &s); if (!CoMarshalInterface(s, i ? &i_dis : &i_per, (IUnknown *)&rp, MSHCTX_LOCAL, NULL, MSHLFLAGS_TABLESTRONG) && !GetHGlobalFromStream(s, &g)) { IStream_Seek(s, z, STREAM_SEEK_SET, NULL); s->lpVtbl->Read(s, sh_->data[i], 4096, &got); } sh_->size[i] = (LONG)got; }
    SetEvent(rdy); WaitForSingleObject(q, 40000); return 0;
}
static void err_text(void)
{
    IErrorInfo *i = NULL; HRESULT e = GetErrorInfo(0, &i); BSTR b = NULL; DWORD c = 0; GUID g; SAY(" GetErrorInfo=%lX", (unsigned long)e); if (!i) return;
    IErrorInfo_GetDescription(i, &b); SAY(" \"%ls\"", b ? b : L"-"); SysFreeString(b); b = NULL; IErrorInfo_GetSource(i, &b); SAY(" source=%ls", b ? b : L"-"); SysFreeString(b); b = NULL; IErrorInfo_GetHelpFile(i, &b); IErrorInfo_GetHelpContext(i, &c); IErrorInfo_GetGUID(i, &g); SAY(" help=%ls,%lu guid=%s", b ? b : L"-", c, !memcmp(&g, &i_own, 16) ? "its_own" : g.Data1 ? "another" : "zero"); SysFreeString(b); IErrorInfo_Release(i);
}
static void grp_err(int arg)
{
    static const char *const kn[] = { "succeeds", "fails_without_one", "fails_with_one", "succeeds_with_one", "fails_and_clears", "DISP_E_EXCEPTION_with_EXCEPINFO", "DISP_E_EXCEPTION_with_both" }, *const sn[] = { "S_OK", "S_FALSE", "none" }; char n[60], b[80]; WCHAR me[MAX_PATH], a[80]; HANDLE m, rdy, q, p; int ap_, f, s, k, had; (void)arg;
    snprintf(n, 60, "Local\\Q28err%lu", GetCurrentProcessId()); m = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, sizeof(ErrMap), n); sh_ = MapViewOfFile(m, FILE_MAP_ALL_ACCESS, 0, 0, 0); snprintf(b, 80, "%sr", n); rdy = CreateEventA(NULL, FALSE, FALSE, b); snprintf(b, 80, "%sq", n); q = CreateEventA(NULL, TRUE, FALSE, b);
    GetModuleFileNameW(NULL, me, MAX_PATH); _snwprintf(a, 80, L"errsrv %hs", n); p = start(me, a, NULL); WaitForSingleObject(rdy, 8000);
    for (ap_ = 0; ap_ < 2; ap_++) for (f = 0; f < 2; f++) for (s = 0; s < 3; s++) for (k = 0; k < (f ? 7 : 5); k++) for (had = 1; had >= 0; had--) if (CASE("%s.%s.InterfaceSupportsErrorInfo_%s.%s.%s", ap_ ? "STA" : "MTA", f ? "IDispatch_Invoke" : "IPersist", sn[s], kn[k], had ? "the_caller_has_one" : "the_caller_has_none")) {
        IStream *st = NULL; LARGE_INTEGER z; IUnknown *u = NULL; HRESULT h; z.QuadPart = 0; o_[0] = 0; CoInitializeEx(NULL, ap_ ? COINIT_APARTMENTTHREADED : COINIT_MULTITHREADED); CreateStreamOnHGlobal(NULL, TRUE, &st); st->lpVtbl->Write(st, sh_->data[f], (ULONG)sh_->size[f], NULL); IStream_Seek(st, z, STREAM_SEEK_SET, NULL); h = CoUnmarshalInterface(st, f ? &i_dis : &i_per, (void **)&u); IStream_Release(st);
        if (h) SAY(" no pointer %lX size=%ld", (unsigned long)h, sh_->size[f]); else { sh_->sup = s; sh_->how = k; SetErrorInfo(0, NULL); if (had) set_error(L"the caller's"); if (!f) { CLSID c; h = IPersist_GetClassID((IPersist *)u, &c); SAY(" call=%lX", (unsigned long)h); } else { DISPPARAMS d; VARIANT v; EXCEPINFO x; UINT e = 0; memset(&d, 0, sizeof d); memset(&x, 0, sizeof x); VariantInit(&v); h = ((IDispatch *)u)->lpVtbl->Invoke((IDispatch *)u, 1, &i_nul, 0, DISPATCH_METHOD, &d, &v, &x, &e); SAY(" call=%lX EXCEPINFO=%ls,%lX", (unsigned long)h, x.bstrDescription ? x.bstrDescription : L"-", (unsigned long)x.scode); SysFreeString(x.bstrDescription); } err_text(); IUnknown_Release(u); }
        SetErrorInfo(0, NULL); CoUninitialize(); put_row(); }
    SetEvent(q); if (p) { WaitForSingleObject(p, 2000); CloseHandle(p); }
}
/* ---- cont ---- */
typedef struct { ULONG type, flags; ULONGLONG r[2]; } KArg;
static void grp_cont(int arg)
{
    static BYTE raw[8192 + 16]; BYTE *cb = (BYTE *)(((ULONG_PTR)raw + 15) & ~(ULONG_PTR)15); int c, a, k; (void)arg; for (k = 0; k < 2; k++) for (c = 0; c < 16; c += 4) for (a = 0; a < 8; a += 4) if (CASE("%s.CONTEXT_at_%d_of_16.argument_at_%d_of_8", k ? "on_the_heap" : "static", c, a)) { BYTE *cp = cb, *ap2; KArg *g; o_[0] = 0; if (k) cp = VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE); ap2 = cp + 6144; memset(cp, 0, 8192); g = (KArg *)(ap2 + a); memset(g, 0, sizeof *g); g->type = 99; ASK("status", NT(LONG, "NtContinueEx", void *, void *)(cp + c, g)); put_row(); }
}
/* ---- third ---- */
static HANDLE pipe_r, pipe_w, up, ov_ev; static OVERLAPPED ov_; static char rb[64]; static char *volatile page_; static volatile LONG go_; static HANDLE vic;
typedef struct { DWORD st, internal, ev; } Snap; static Snap seen_; static DWORD later_us[3];
static Snap look(void) { Snap s; MEMORY_BASIC_INFORMATION m; memset(&m, 0, sizeof m); VirtualQuery(page_, &m, sizeof m); s.st = m.State; s.internal = (DWORD)ov_.Internal; s.ev = WaitForSingleObject(ov_ev, 0); return s; }
static DWORD WINAPI t_vic(void *x) { char l[16]; DWORD n; page_ = l; memset(&ov_, 0, sizeof ov_); ov_.hEvent = ov_ev; ReadFile(pipe_r, rb, 1, &n, &ov_); SetEvent(up); if (x) { while (!go_) Sleep(0); ExitThread(5); } Sleep(20000); return 0; }
static DWORD WINAPI t_look(void *poll)
{
    LARGE_INTEGER a, b, f; int i, done = 0; QueryPerformanceFrequency(&f); SetEvent(up); if (poll) while (WaitForSingleObject(vic, 0)) ; else WaitForSingleObject(vic, 5000);
    QueryPerformanceCounter(&a); seen_ = look(); later_us[0] = later_us[1] = later_us[2] = 0; for (;;) { Snap s = look(); QueryPerformanceCounter(&b); i = (int)((b.QuadPart - a.QuadPart) * 1000000 / f.QuadPart); if (s.st == MEM_FREE && !(done & 1)) { done |= 1; later_us[0] = i; } if (s.internal != 0x103 && !(done & 2)) { done |= 2; later_us[1] = i; } if (s.ev == 0 && !(done & 4)) { done |= 4; later_us[2] = i; } if (done == 7 || i > 200000) break; } for (i = 0; i < 3; i++) if (!(done >> i & 1)) later_us[i] = 0xFFFFFFFF; return 0;
}
static void grp_third(int arg)
{
    static const char *const hn[] = { "TerminateThread", "ExitThread" }; int how, poll, r; (void)arg; ov_ev = CreateEventW(NULL, TRUE, FALSE, NULL); up = CreateEventW(NULL, FALSE, FALSE, NULL);
    for (how = 0; how < 2; how++) for (poll = 0; poll < 2; poll++) if (CASE("%s.the_third_thread_%s", hn[how], poll ? "asks_again_and_again" : "waits")) {
        int alive = 0, stack = 0, io = 0, ev = 0, ms = 0, mi = 0, me_ = 0; DWORD mx[3] = { 0, 0, 0 }; char q[100]; DWORD internals[4] = { 0 }; int ni = 0, j; o_[0] = 0;
        for (r = 0; r < 30; r++) { HANDLE l; Snap s; snprintf(q, 100, "\\\\.\\pipe\\q28t%lu_%d_%d_%d", GetCurrentProcessId(), how, poll, r); pipe_r = CreateNamedPipeA(q, PIPE_ACCESS_INBOUND | FILE_FLAG_OVERLAPPED, 0, 1, 0, 0, 0, NULL); pipe_w = CreateFileA(q, GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL); ResetEvent(ov_ev); go_ = 0; vic = CreateThread(NULL, 0, t_vic, how ? (void *)1 : NULL, 0, NULL); WaitForSingleObject(up, 3000); l = CreateThread(NULL, 0, t_look, poll ? (void *)1 : NULL, 0, NULL); WaitForSingleObject(up, 3000); Sleep(3);
            if (how) { go_ = 1; WaitForSingleObject(vic, 3000); } else TerminateThread(vic, 7); if (WaitForSingleObject(vic, 0)) alive++; s = look(); if (s.st != MEM_FREE) ms++; if (s.internal == 0x103) mi++; if (s.ev) me_++; WaitForSingleObject(l, 3000);
            if (seen_.st != MEM_FREE) stack++; if (seen_.internal == 0x103) io++; if (seen_.ev) ev++; for (j = 0; j < 3; j++) if (later_us[j] > mx[j]) mx[j] = later_us[j]; for (j = 0; j < ni && internals[j] != (DWORD)ov_.Internal; j++) ; if (j == ni && ni < 4) internals[ni++] = (DWORD)ov_.Internal; CloseHandle(l); CloseHandle(vic); CloseHandle(pipe_r); CloseHandle(pipe_w); }
        SAY(" of 30: the third thread first sees: stack_there=%d read_pending=%d event_not_set=%d; until all is done at most: stack=%s read=%s event=%s; the caller, right after the call: handle_not_signaled=%d stack_there=%d read_pending=%d event_not_set=%d; Internal at the end:", stack, io, ev, mx[0] == 0xFFFFFFFF ? "never" : mx[0] < 1000 ? "1_ms" : mx[0] < 10000 ? "10_ms" : "more", mx[1] == 0xFFFFFFFF ? "never" : mx[1] < 1000 ? "1_ms" : mx[1] < 10000 ? "10_ms" : "more", mx[2] == 0xFFFFFFFF ? "never" : mx[2] < 1000 ? "1_ms" : mx[2] < 10000 ? "10_ms" : "more", alive, ms, mi, me_); for (j = 0; j < ni; j++) SAY(" %lX", internals[j]); put_row(); }
}
/* ---- named ---- */
enum { N_PORT, N_WPORT, N_ALPC, N_TM, N_TX, N_RM, N_PART, N_FACT, NN }; static HANDLE tm_;
static const char *const nnam[] = { "NtCreatePort", "NtCreateWaitablePort", "NtAlpcCreatePort", "NtCreateTransactionManager", "NtCreateTransaction", "NtCreateResourceManager", "NtCreatePartition", "NtCreateWorkerFactory" }; static void WINAPI t_fact(void *x) { (void)x; ExitThread(0); }
static LONG make(int k, HANDLE *h, OAttr *o)
{
    static int id; GUID g = { 0x28C01440, 1, 2, { 1, 2, 3, 4, 5, 6, 7, 8 } }; g.Data2 = (USHORT)id++; g.Data3 = (USHORT)GetCurrentProcessId(); switch (k) {
    case N_PORT: case N_WPORT: return NT(LONG, nnam[k], HANDLE *, OAttr *, ULONG, ULONG, ULONG)(h, o, 0x40, 0x100, 0); case N_ALPC: return NT(LONG, "NtAlpcCreatePort", HANDLE *, OAttr *, void *)(h, o, NULL);
    case N_TM: return NT(LONG, "NtCreateTransactionManager", HANDLE *, DWORD, OAttr *, UStr *, ULONG, ULONG)(h, 0x1F003F, o, NULL, 1, 0); case N_TX: return NT(LONG, "NtCreateTransaction", HANDLE *, DWORD, OAttr *, GUID *, HANDLE, ULONG, ULONG, ULONG, LARGE_INTEGER *, UStr *)(h, 0x1F003F, o, NULL, NULL, 0, 0, 0, NULL, NULL);
    case N_RM: return NT(LONG, "NtCreateResourceManager", HANDLE *, DWORD, HANDLE, GUID *, OAttr *, ULONG, UStr *)(h, 0x1F007F, tm_, &g, o, 1, NULL); case N_PART: return NT(LONG, "NtCreatePartition", HANDLE, HANDLE *, DWORD, OAttr *, ULONG)(NULL, h, 0x1F0003, o, 0);
    default: { static HANDLE io; if (!io) io = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0); return NT(LONG, "NtCreateWorkerFactory", HANDLE *, DWORD, OAttr *, HANDLE, HANDLE, void *, void *, ULONG, SIZE_T, SIZE_T)(h, 0xF00FF, o, io, GetCurrentProcess(), (void *)t_fact, NULL, 1, 0, 0); } }
}
static void grp_named(int arg)
{
    static const char *const dn[] = { "no_descriptor", "SACL_NULL", "SACL_empty", "foreign_owner" }; static SECURITY_DESCRIPTOR nul; void *sd[4]; int k, w, d, pr; static int cnt; (void)arg; InitializeSecurityDescriptor(&nul, 1); SetSecurityDescriptorSacl(&nul, TRUE, NULL, FALSE); sd[0] = NULL; sd[1] = &nul; sd[2] = sd_of_text("S:"); sd[3] = sd_of_text("O:S-1-5-21-1-2-3-1440"); make(N_TM, &tm_, NULL);
    for (pr = 0; pr < 2; pr++) { privilege("SeSecurityPrivilege", !pr); privilege("SeRestorePrivilege", !pr); for (k = 0; k < NN; k++) for (w = 0; w < 3; w++) for (d = 0; d < 4; d++) if (CASE("%s.%s.%s.%s", pr ? "privileges_on" : "privileges_off", nnam[k], w == 0 ? "new" : w == 1 ? "taken" : "taken_OPENIF", dn[d])) { WCHAR n[100]; UStr u; OAttr o; HANDLE a = NULL, h = (HANDLE)0x5A5A; LONG s = 0, e; o_[0] = 0; _snwprintf(n, 100, L"\\BaseNamedObjects\\Q28n_%lu_%d", GetCurrentProcessId(), cnt++); oattr(&o, &u, n, NULL, 0x40, NULL); if (w) s = make(k, &a, &o); if (s) SAY(" first=%lX", (unsigned long)s); if (w == 2) o.Attributes = 0xC0; o.Sd = sd[d]; CALL(e = make(k, &h, &o)); (void)e; if (g_exc) SAY(" EXC:%lX", (unsigned long)g_exc); else SAY(" %lX", (unsigned long)g_ret); g_exc = 0; if (h && h != (HANDLE)0x5A5A) CloseHandle(h); if (a) CloseHandle(a); put_row(); } }
}
/* ---- folder ---- */
static void grp_folder(int arg)
{
    WCHAR t[MAX_PATH], p[MAX_PATH]; SECURITY_ATTRIBUTES sa; int i; (void)arg; if (!CASE("SHCreateDirectoryExW_with_a_descriptor")) return; o_[0] = 0; GetTempPathW(MAX_PATH, t); sa.nLength = sizeof sa; sa.bInheritHandle = FALSE; sa.lpSecurityDescriptor = sd_of_text("D:P(A;;FA;;;WD)"); _snwprintf(p, MAX_PATH, L"%lsq28f%lu\\two\\three", t, GetCurrentProcessId()); SAY(" result=%d", SHCreateDirectoryExW(NULL, p, &sa));
    for (i = 3; i > 0; i--) { static union { SECURITY_DESCRIPTOR d; BYTE b[4096]; } u; DWORD n; char *s = NULL; WCHAR *q; if (GetFileSecurityW(p, DACL_SECURITY_INFORMATION, &u.d, sizeof u, &n) && ConvertSecurityDescriptorToStringSecurityDescriptorA(&u.d, 1, DACL_SECURITY_INFORMATION, &s, NULL)) SAY(" folder_%d=%s", i, !strcmp(s, "D:P(A;;FA;;;WD)") ? "the_given_one" : "another"); else SAY(" folder_%d=no/%lu", i, GetLastError()); RemoveDirectoryW(p); q = wcsrchr(p, L'\\'); if (q) *q = 0; } put_row();
}
/* ---- stub: the bytes of a system call's stub: "ret n" on x86 tells the number of its arguments ---- */
static void grp_stub(int arg)
{
    static const char *const n[] = { "NtCreatePartition", "NtOpenPartition", "NtManagePartition", "NtCreateTransactionManager", "NtCreateWorkerFactory", "NtCreateEvent" }; int i, k; (void)arg; for (i = 0; i < 6; i++) if (CASE("%s", n[i])) { const BYTE *p = (const BYTE *)GetProcAddress(g_nt, n[i]); o_[0] = 0; for (k = 0; p && k < 24; k++) SAY(" %02X", p[k]); put_row(); }
    for (i = 0; i < 8; i++) if (CASE("NtCreatePartition.%s.preferred_node_%d.%s", i & 1 ? "NULL_attributes" : "empty_attributes", i & 2 ? -1 : 0, i & 4 ? "privilege_on" : "privilege_off")) { HANDLE h = NULL; o_[0] = 0; privilege("SeLockMemoryPrivilege", !(i & 4)); { OAttr o; UStr u; oattr(&o, &u, NULL, NULL, 0, NULL); ASK("status", NT(LONG, "NtCreatePartition", HANDLE, HANDLE *, DWORD, OAttr *, ULONG)(NULL, &h, 0x1F0003, i & 1 ? NULL : &o, i & 2 ? 0xFFFFFFFF : 0)); } if (h) CloseHandle(h); put_row(); }
}
static void *const unused_[] = { (void *)grp_err, (void *)grp_named, (void *)grp_folder, (void *)grp_cont };
static const Group groups[] = { { "third", grp_third, 0, 0, 25000 }, { "stub", grp_stub, 0, 0, 15000 } };
int main(int argc, char **argv)
{
    (void)grp_env; (void)sv_run; (void)drop; (void)run_lines; (void)restart_rows; (void)one; (void)grp_server; (void)grp_view; (void)grp_unload; (void)grp_raise; (void)grp_error; (void)grp_stream; (void)grp_gone; (void)serve; (void)raise_; (void)gone;
    if (argc >= 3 && !strcmp(argv[1], "errsrv")) return errsrv(argv[2]);
    (void)unused_; return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440rest28");
}
