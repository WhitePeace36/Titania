/*
 * sweep206_oracle.c - suite "q1440held": the open answers behind finished work (RUN17-QUESTIONS.md, first part), without windows and media.
 *   fill     227  the IFillLockBytes functions of ole32 with missing objects, and what they do to references
 *   rpc755   200  RpcMgmtSetServerStackSize(0x10000) after what wave_1158 calls before it
 *   env583   226  ntdll_conf_583.c test_env, line by line
 *   freed    226  HeapSize and HeapValidate of a block just freed or moved, one process each
 *   dss      226  dssenh.dll CPAcquireContext with CRYPT_DEFAULT_CONTAINER_OPTIONAL, called directly
 *   cb40     222  NtSetInformationProcess(ProcessInstrumentationCallback) from a 32-bit program
 *   serial   223  is Win32_BIOS.SerialNumber that of Win32_ComputerSystemProduct and of the SMBIOS table (never the number itself)
 *   script   223  QuickActivate(NULL, NULL) of the ScriptControl
 *   mp4sink  223  mfsession.c: the MPEG-4, fragmented MPEG-4 and 3GP sinks, line by line, and the answers behind the lines
 *   voice    223  DirectPlay Voice, after the workflow has tried to install DirectPlay
 * Frame and output: see q1440.h; the lines of the tests: lines17.h.
 */
#include "q1440.h"
#include <initguid.h>
#include <ole2.h>
#include <wbemidl.h>
#include <wincrypt.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mferror.h>
#ifdef _MSC_VER
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "uuid.lib")
#pragma comment(lib, "mf.lib")
#pragma comment(lib, "mfplat.lib")
#pragma comment(lib, "mfuuid.lib")
#endif
#include "lines17.h"
#define VT(p, n, ...) ((HRESULT (WINAPI *)(void *, ##__VA_ARGS__))(*(void ***)(p))[n])
static ULONG rel(void *p) { return p ? ((ULONG (WINAPI *)(void *))(*(void ***)p)[2])(p) : 0; }
static ULONG refs(void *p) { ((ULONG (WINAPI *)(void *))(*(void ***)p)[1])(p); return rel(p); }
static const char *out_is(void *p) { return p == (void *)(ULONG_PTR)1 ? "untouched" : p ? "object" : "NULL"; }

/* ==== 227 ==== */
typedef struct { void *const *v; LONG refs; int kind, asked; ILockBytes *lb; } Fil;     /* kind 0: only IUnknown and IFillLockBytes, 1: ILockBytes as well, 2: S_OK to everything */
static const GUID i_fill = { 0x99caf010, 0x415e, 0x11cf, { 0x88, 0x14, 0x00, 0xaa, 0x00, 0xb5, 0x69, 0xf5 } }, i_lock = { 0x0000000a, 0, 0, { 0xc0, 0, 0, 0, 0, 0, 0, 0x46 } };
static HRESULT WINAPI fl_qi(Fil *f, const GUID *r, void **o)
{
    f->asked++; *o = NULL;
    if (f->kind == 1 && IsEqualGUID(r, &i_lock)) { *o = f->lb; ILockBytes_AddRef(f->lb); return S_OK; }
    if (f->kind != 2 && !IsEqualGUID(r, &IID_IUnknown) && !IsEqualGUID(r, &i_fill)) return E_NOINTERFACE;
    *o = f; f->refs++; return S_OK;
}
static ULONG WINAPI fl_add(Fil *f) { return (ULONG)++f->refs; }
static ULONG WINAPI fl_rel(Fil *f) { return (ULONG)--f->refs; }
static HRESULT WINAPI fl_append(Fil *f, const void *p, ULONG n, ULONG *w) { (void)f; (void)p; (void)n; (void)w; return E_NOTIMPL; }
static HRESULT WINAPI fl_at(Fil *f, ULARGE_INTEGER o, const void *p, ULONG n, ULONG *w) { (void)f; (void)o; (void)p; (void)n; (void)w; return E_NOTIMPL; }
static HRESULT WINAPI fl_size(Fil *f, ULARGE_INTEGER o) { (void)f; (void)o; return E_NOTIMPL; }
static HRESULT WINAPI fl_end(Fil *f, BOOL c) { (void)f; (void)c; return E_NOTIMPL; }
static void *const fl_vt[] = { (void *)fl_qi, (void *)fl_add, (void *)fl_rel, (void *)fl_append, (void *)fl_at, (void *)fl_size, (void *)fl_end };
static ILockBytes *document(void)      /* a byte array that holds a finished docfile */
{
    ILockBytes *lb = NULL; IStorage *s = NULL; IStream *t = NULL; CreateILockBytesOnHGlobal(NULL, TRUE, &lb);
    if (StgCreateDocfileOnILockBytes(lb, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &s) == S_OK) {
        if (IStorage_CreateStream(s, L"s", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &t) == S_OK) { IStream_Write(t, "hello", 5, NULL); IStream_Release(t); }
        IStorage_Commit(s, 0); IStorage_Release(s);
    }
    return lb;
}
static void grp_fill(int arg)
{
    static const char *const gn[] = { "NULL_array", "NULL_output", "both_NULL", "new_array", "array_with_16_bytes", "array_with_a_docfile" };
    static const char *const on[] = { "NULL_object", "NULL_output", "both_NULL", "object_without_ILockBytes", "object_with_ILockBytes", "object_says_S_OK_to_everything" };
    HMODULE o = LoadLibraryW(L"ole32.dll"); PF(HRESULT, (WINAPI *get))(void *, void **) = GET(o, "StgGetIFillLockBytesOnILockBytes"); PF(HRESULT, (WINAPI *open))(void *, DWORD, DWORD, void **) = GET(o, "StgOpenAsyncDocfileOnIFillLockBytes");
    int i, m; (void)arg; OleInitialize(NULL);
    INFO("exports", "StgGetIFillLockBytesOnILockBytes=%d StgOpenAsyncDocfileOnIFillLockBytes=%d", get != NULL, open != NULL); if (!get || !open) return;
    for (i = 0; i < 6; i++) if (CASE("StgGetIFillLockBytesOnILockBytes.%s", gn[i])) {
        ILockBytes *lb = NULL; ULARGE_INTEGER z; ULONG n = 0, r0, r1; void *out = (void *)(ULONG_PTR)1; char b[17] = ""; STATSTG st; z.QuadPart = 0;
        if (i == 5) lb = document(); else CreateILockBytesOnHGlobal(NULL, TRUE, &lb);
        if (i == 4) ILockBytes_WriteAt(lb, z, "0123456789abcdef", 16, &n);
        r0 = refs(lb); CALL(get(i == 0 || i == 2 ? NULL : lb, i == 1 || i == 2 ? NULL : &out)); r1 = refs(lb); memset(&st, 0, sizeof st);
        { LONGLONG r = g_ret; DWORD x = g_exc; ILockBytes_Stat(lb, &st, STATFLAG_NONAME); n = 0; if (i == 4) ILockBytes_ReadAt(lb, z, b, 16, &n); g_ret = r; g_exc = x; }
        ROWST("output=%s references_of_the_array=%lu->%lu size_afterwards=%lu%s%s", out_is(out), r0, r1, (ULONG)st.cbSize.QuadPart, i == 4 ? " bytes=" : "", b);
    }
    for (i = 0; i < 6; i++) for (m = 0; m < 2; m++) if (CASE("StgOpenAsyncDocfileOnIFillLockBytes.%s.%s", on[i], m ? "READWRITE_SHARE_EXCLUSIVE.output_NULL_before" : "READ_SHARE_EXCLUSIVE")) {
        Fil f = { fl_vt, 1, 0, 0, NULL }; void *out = m ? NULL : (void *)(ULONG_PTR)1; f.lb = document(); f.kind = i < 3 ? 1 : i - 3;
        CALL(open(i == 0 || i == 2 ? NULL : (void *)&f, (m ? STGM_READWRITE : STGM_READ) | STGM_SHARE_EXCLUSIVE, 0, i == 1 || i == 2 ? NULL : &out));
        ROWST("output=%s QueryInterface_calls=%d references_of_the_object=1->%ld", out_is(out), f.asked, f.refs);
    }
}

/* ==== 200 ==== */
static volatile LONG g_vb = -1;
static DWORD WINAPI vb_list(void *p) { g_vb = (LONG)((DWORD (WINAPI *)(DWORD, DWORD))p)(400, 0); return 0; }
static BOOL CALLBACK shut(HWND h, LPARAM l) { WCHAR c[20]; DWORD pid = 0; GetWindowThreadProcessId(h, &pid); if (pid == GetCurrentProcessId() && GetClassNameW(h, c, 20) && !wcscmp(c, L"#32770")) { ++*(int *)l; PostMessageW(h, WM_COMMAND, IDCANCEL, 0); PostMessageW(h, WM_CLOSE, 0, 0); } return TRUE; }
static LONG WINAPI jet_status(ULONG_PTR s, ULONG a, ULONG b, void *p) { (void)s; (void)a; (void)b; (void)p; return 0; }
static void before_dbghelp(char *o)
{
    HMODULE h = LoadLibraryA("dbghelp.dll"); PF(BOOL, (WINAPI *init))(HANDLE, LPCSTR, BOOL) = GET(h, "SymInitialize"); PF(BOOL, (WINAPI *clean))(HANDLE) = GET(h, "SymCleanup"); PF(HRESULT, (WINAPI *dbg))(void *, const char *) = GET(h, "dbghelp");
    int a = init ? init(GetCurrentProcess(), NULL, TRUE) : -1; long b = dbg ? (long)dbg(NULL, NULL) : -1; if (clean) clean(GetCurrentProcess()); sprintf(o + strlen(o), "SymInitialize=%d dbghelp=%lx ", a, b);
}
static void before_pdh(char *o)
{
    HMODULE h = LoadLibraryA("pdh.dll"); void *list = GET(h, "PdhVbCreateCounterPathList"); PF(DWORD, (WINAPI *item))(DWORD, char *, DWORD) = GET(h, "PdhVbGetCounterPathFromList");
    PF(LONG, (WINAPI *el))(const char *, char *, char *, char *, char *, char *, DWORD) = GET(h, "PdhVbGetCounterPathElements"); char b[6][260]; int i, windows = 0; LONG e = 1; HANDLE t;
    if (list) { t = CreateThread(NULL, 0, vb_list, list, 0, NULL); for (i = 0; i < 60 && WaitForSingleObject(t, 50); i++) if (i > 10) EnumWindows(shut, (LPARAM)&windows); }
    if (item) item(1, b[5], 256);
    if (el) e = el("\\Processor(_Total)\\% Processor Time", b[0], b[1], b[2], b[3], b[4], 64);
    sprintf(o + strlen(o), "PdhVbCreateCounterPathList=%ld(dialog=%d) PdhVbGetCounterPathElements=%lx ", g_vb, windows > 0, e);
}
static void before_esent(char *o)
{
    HMODULE h = LoadLibraryA("esent.dll"); ULONG_PTR inst = 0, ses = 0, tbl = 0, sid = 0; ULONG db = 0, cnt = 0; void *arr = NULL; WCHAR f[MAX_PATH], b[MAX_PATH], c[MAX_PATH]; LONG r[12]; int i;
#define J(n, ...) ((LONG (WINAPI *)(__VA_ARGS__))GET(h, #n))
    if (!h) { strcat(o, "no_esent "); return; }
    for (i = 0; i < 12; i++) r[i] = 1;
    SetCurrentDirectoryW(g_dir); path_in(f, L"test.edb"); path_in(b, L"bkp"); path_in(c, L"compact.edb");
    r[0] = J(JetCreateInstanceW, ULONG_PTR *, const WCHAR *)(&inst, L"inst1158"); r[1] = J(JetInit, ULONG_PTR *)(&inst); r[2] = J(JetBeginSessionW, ULONG_PTR, ULONG_PTR *, const WCHAR *, const WCHAR *)(inst, &ses, NULL, NULL);
    r[3] = J(JetCreateDatabaseW, ULONG_PTR, const WCHAR *, const WCHAR *, ULONG *, ULONG)(ses, f, NULL, &db, 0); r[4] = J(JetCreateTableW, ULONG_PTR, ULONG, const WCHAR *, ULONG, ULONG, ULONG_PTR *)(ses, db, L"Users", 16, 80, &tbl);
    J(JetCloseTable, ULONG_PTR, ULONG_PTR)(ses, tbl);
    r[5] = J(JetBackupInstanceW, ULONG_PTR, const WCHAR *, ULONG, void *)(inst, b, 0, (void *)jet_status); r[6] = J(JetBeginExternalBackupInstance, ULONG_PTR, ULONG)(inst, 0); r[7] = J(JetEndExternalBackupInstance, ULONG_PTR)(inst);
    r[8] = J(JetOSSnapshotPrepare, ULONG_PTR *, ULONG)(&sid, 4); r[9] = J(JetOSSnapshotFreezeW, ULONG_PTR, ULONG *, void **, ULONG)(sid, &cnt, &arr, 0); J(JetOSSnapshotThaw, ULONG_PTR, ULONG)(sid, 0); J(JetOSSnapshotEnd, ULONG_PTR, ULONG)(sid, 0);
    r[10] = J(JetCompactW, ULONG_PTR, const WCHAR *, const WCHAR *, void *, void *, ULONG)(ses, f, c, NULL, NULL, 0); J(JetCloseDatabase, ULONG_PTR, ULONG, ULONG)(ses, db, 0); J(JetEndSession, ULONG_PTR, ULONG)(ses, 0); r[11] = J(JetTerm, ULONG_PTR)(inst);
    sprintf(o + strlen(o), "Jet(CreateInstance Init BeginSession CreateDatabase CreateTable BackupInstance BeginExternalBackup EndExternalBackup OSSnapshotPrepare Freeze Compact Term)="); for (i = 0; i < 12; i++) sprintf(o + strlen(o), "%ld ", r[i]);
}
static void grp_rpc755(int arg)
{
    static const char *const n[] = { "nothing", "its_dbghelp_calls", "its_pdh_calls", "its_esent_calls", "all_three_in_its_order" }; int i; (void)arg;
    for (i = 0; i < 5; i++) if (CASE("line_755.after.%s", n[i])) {
        char o[900] = ""; HMODULE h; void *v = NULL; LONG inq; PF(LONG, (WINAPI *set))(ULONG); PF(LONG, (WINAPI *bind))(void **);
        TRY if (i == 1 || i == 4) before_dbghelp(o); if (i == 2 || i == 4) before_pdh(o); if (i == 3 || i == 4) before_esent(o); CATCH if (g_exc) sprintf(o + strlen(o), "(exception %08lX) ", (unsigned long)g_exc);
        h = LoadLibraryA("rpcrt4.dll"); LoadLibraryA("advapi32.dll"); set = GET(h, "RpcMgmtSetServerStackSize"); bind = GET(h, "RpcServerInqBindings");
        CALL(set(0x10000)); { LONGLONG r = g_ret; DWORD e = g_err, x = g_exc; inq = bind(&v); g_ret = r; g_err = e; g_exc = x; }
        ROW("before: %s; RpcServerInqBindings afterwards=%ld (1718: no endpoint)", *o ? o : "-", inq); NEXT_PROCESS();
    }
}

/* ==== 226 ==== */
typedef LONG NTSTATUS_; typedef UStr US_;
static BYTE *peb(void) { return *(BYTE **)((BYTE *)NtCurrentTeb() + (sizeof(void *) == 8 ? 0x60 : 0x30)); }
#define nt g_nt
#define NTFN(ret, name, ...) ret (WINAPI *p##name)(__VA_ARGS__) = (void *)GetProcAddress(nt, #name); CHECK(p##name != NULL, #name); if (!p##name) return
#include "lines17/env583.inc"
#undef nt
static void grp_env583(int arg) { (void)arg; (void)peb; if (CASE("test_env")) { t_begin(0); test_env(); t_end(""); NEXT_PROCESS(); } }
static void grp_freed(int arg)
{
    static const SIZE_T sz[] = { 16, 200, 3000, 20000, 600000, 2000000 }; int i, how, k; (void)arg;
    for (how = 0; how < 2; how++) for (i = 0; i < 6; i++) for (k = 0; k < 3; k++) if (CASE("%s.%s.size_%lu", k == 0 ? "HeapSize" : k == 1 ? "HeapValidate_of_the_block" : "HeapValidate_of_the_heap", how ? "moved_by_HeapReAlloc" : "HeapFree", (ULONG)sz[i])) {
        HANDLE h = GetProcessHeap(); BYTE *p = HeapAlloc(h, 0, sz[i]), *q = NULL; int freed = 0; SIZE_T before = HeapSize(h, 0, p); MEMORY_BASIC_INFORMATION m;
        if (how) { q = HeapReAlloc(h, 0, p, sz[i] + (1 << 20)); freed = q && q != p; } else freed = HeapFree(h, 0, p);
        memset(&m, 0, sizeof m); VirtualQuery(p, &m, sizeof m); g_ret = 0;
        if (k == 0) CALL((SSIZE_T)HeapSize(h, 0, p)); else CALL(HeapValidate(h, 0, k == 1 ? p : NULL));
        if (k == 0) { SIZE_T r = (SIZE_T)g_ret; g_ret = r == (SIZE_T)-1 ? -1 : 0; ROW("%s; freed=%d size_before=%lu memory=%s", g_exc ? "raised" : r == (SIZE_T)-1 ? "minus_one" : r == before ? "the old size" : r == 0 ? "zero" : "another number", freed, (ULONG)before, m.State == MEM_COMMIT ? "committed" : m.State == MEM_RESERVE ? "reserved" : "free"); }
        else ROW("freed=%d memory=%s", freed, m.State == MEM_COMMIT ? "committed" : m.State == MEM_RESERVE ? "reserved" : "free");
        NEXT_PROCESS();
    }
}
typedef struct { DWORD Version; void *FuncVerifyImage, *FuncReturnhWnd; DWORD dwProvType; BYTE *pbContextInfo; DWORD cbContextInfo; const char *pszProvName; } ProvTable;
static BOOL WINAPI cp_image(const char *n, const BYTE *s) { (void)n; (void)s; return TRUE; }
static void WINAPI cp_window(HWND *w) { *w = NULL; }
static void grp_dss(int arg)
{
    static const struct { const char *n; const char *box; DWORD f; int no_out; } c[] = {
        { "line_728.flag_1000", NULL, 0x1000, 0 }, { "line_731.NEWKEYSET_DELETEKEYSET", NULL, 0x18, 0 }, { "line_734.VERIFYCONTEXT_and_a_name", "nonempty", 0xF0000000, 0 }, { "line_737.DELETEKEYSET", NULL, 0x10, 1 },
        { "line_739.flags_0", NULL, 0, 0 }, { "line_741.DEFAULT_CONTAINER_OPTIONAL", NULL, 0x80, 0 }, { "VERIFYCONTEXT", NULL, 0xF0000000, 0 }, { "VERIFYCONTEXT_DEFAULT_CONTAINER_OPTIONAL", NULL, 0xF0000080, 0 },
        { "SILENT_DEFAULT_CONTAINER_OPTIONAL", NULL, 0xC0, 0 }, { "DEFAULT_CONTAINER_OPTIONAL_and_a_name", "q1440", 0x80, 0 } };
    int t, i; HMODULE h = LoadLibraryA("dssenh.dll"); PF(BOOL, (WINAPI *acq))(HCRYPTPROV *, const char *, DWORD, const ProvTable *) = GET(h, "CPAcquireContext"); PF(BOOL, (WINAPI *re))(HCRYPTPROV, DWORD) = GET(h, "CPReleaseContext"); (void)arg;
    INFO("exports", "CPAcquireContext=%d CPAcquireContextW=%d", acq != NULL, GET(h, "CPAcquireContextW") != NULL); if (!acq || !re) return;
    for (t = 0; t < 3; t++) for (i = 0; i < 10; i++) if (CASE("CPAcquireContext.%s.%s", t == 0 ? "table_of_the_test" : t == 1 ? "table_with_functions" : "table_with_functions_and_the_provider's_name", c[i].n)) {
        ProvTable v; HCRYPTPROV p = 1; memset(&v, 0, sizeof v); v.Version = 3; v.dwProvType = 13; if (t) { v.FuncVerifyImage = (void *)cp_image; v.FuncReturnhWnd = (void *)cp_window; } if (t == 2) v.pszProvName = "Microsoft Enhanced DSS and Diffie-Hellman Cryptographic Provider";
        CALL(acq(c[i].no_out ? NULL : &p, c[i].box, c[i].f, &v)); { char e[24]; snprintf(e, sizeof e, g_err == SEED ? "kept" : "%08lX", g_err); ROW("error_in_hex=%s provider=%s", e, c[i].no_out ? "-" : p == 1 ? "untouched" : p ? "set" : "0"); } NEXT_PROCESS();
    }
}

/* ==== 222 ==== */
static void grp_cb40(int arg)
{
    static const ULONG len[] = { 0, 2, 4, 8, 12, 16, 24, 32 }; PF(NTS, (WINAPI *sip))(HANDLE, ULONG, void *, ULONG) = GET(g_nt, "NtSetInformationProcess"); PF(NTS, (WINAPI *qip))(HANDLE, ULONG, void *, ULONG, ULONG *) = GET(g_nt, "NtQueryInformationProcess");
    struct { ULONG v, r; void *cb; } ic = { 0, 0, (void *)grp_cb40 }; void *cb = (void *)grp_cb40; BYTE big[32]; int i; (void)arg; memset(big, 0, sizeof big);
    for (i = 0; i < 8; i++) if (CASE("NtSetInformationProcess_40.self.32_zero_bytes.length_%lu", len[i])) { CALL(sip(GetCurrentProcess(), 40, big, len[i])); g_err = SEED; ROWST("instrcb.c:1292 1293, test_p2_i386_core_burn_1440.c:587"); }
#ifndef _WIN64
    if (CASE("instrcb_1290.pointer_to_code.length_4")) { CALL(sip(GetCurrentProcess(), 40, &cb, 4)); ROWST("-"); NEXT_PROCESS(); }
    if (CASE("instrcb_1291.structure_with_code.length_12")) { CALL(sip(GetCurrentProcess(), 40, &ic, sizeof ic)); ROWST("-"); NEXT_PROCESS(); }
    if (CASE("instrcb_1294.structure_with_code.length_2")) { CALL(sip(GetCurrentProcess(), 40, &ic, 2)); ROWST("-"); }
    if (CASE("instrcb_1295.structure_with_code.length_0")) { CALL(sip(GetCurrentProcess(), 40, &ic, 0)); ROWST("-"); }
#else
    (void)ic; (void)cb;
#endif
    if (CASE("instrcb_1296.NULL.length_4")) { CALL(sip(GetCurrentProcess(), 40, NULL, 4)); ROWST("-"); }
    if (CASE("NULL.length_of_a_pointer")) { CALL(sip(GetCurrentProcess(), 40, NULL, sizeof(void *))); ROWST("-"); }
    if (CASE("instrcb_1297.bad_handle.pointer")) { CALL(sip((HANDLE)(ULONG_PTR)0x1234, 40, &cb, sizeof cb)); ROWST("-"); }
    if (CASE("instrcb_1299.NtQueryInformationProcess")) { char out[16]; ULONG r = 77; CALL(qip(GetCurrentProcess(), 40, out, sizeof out, &r)); ROWST("returned_length=%lu", r); }
}

/* ==== 223 ==== */
static HRESULT wmi_text(IWbemServices *s, const WCHAR *cls, const WCHAR *prop, WCHAR *out)
{
    WCHAR q[200]; BSTR a = SysAllocString(L"WQL"), b; IEnumWbemClassObject *e = NULL; IWbemClassObject *o = NULL; ULONG n = 0; VARIANT v; HRESULT hr; out[0] = 0;
    _snwprintf(q, 200, L"SELECT %ls FROM %ls", prop, cls); b = SysAllocString(q); hr = s->lpVtbl->ExecQuery(s, a, b, 0x30, NULL, &e); if (hr) return hr;
    CoSetProxyBlanket((IUnknown *)e, 10, 0, NULL, 3, 3, NULL, 0); hr = e->lpVtbl->Next(e, 8000, 1, &o, &n); if (hr || !o) return hr ? hr : E_FAIL;
    VariantInit(&v); hr = o->lpVtbl->Get(o, prop, 0, &v, NULL, NULL); if (!hr && v.vt == VT_BSTR && v.bstrVal) { wcsncpy(out, v.bstrVal, 127); out[127] = 0; } else if (!hr) hr = S_FALSE;
    return hr;
}
static void smbios_text(BYTE type, int field, WCHAR *out)      /* the string that a field of the first structure of this type names */
{
    PF(UINT, (WINAPI *get))(DWORD, DWORD, void *, DWORD) = GET(g_k32, "GetSystemFirmwareTable"); static BYTE b[65536]; UINT n = get ? get(0x52534D42, 0, b, sizeof b) : 0; BYTE *p = b + 8, *e = b + n; out[0] = 0;
    while (n > 8 && p + 4 < e) {
        BYTE *s = p + p[1]; int k = p[0] == type && field < p[1] ? p[field] : 0;
        if (p[0] == type) { while (k > 1 && s < e && *s) { s += strlen((char *)s) + 1; k--; } if (k) MultiByteToWideChar(CP_UTF8, 0, (char *)s, -1, out, 128); return; }
        while (s + 1 < e && (s[0] || s[1])) s++; p = s + 2;
    }
}
static void grp_serial(int arg)
{
    static const CLSID cl = { 0x4590F811, 0x1D3A, 0x11D0, { 0x89, 0x1F, 0, 0xAA, 0, 0x4B, 0x2E, 0x24 } }; static const IID il = { 0xDC12A687, 0x737F, 0x11CF, { 0x88, 0x4D, 0, 0xAA, 0, 0x4B, 0x2E, 0x24 } };
    IWbemLocator *l = NULL; IWbemServices *s = NULL; WCHAR v[8][128]; HRESULT h[4]; int i, j; (void)arg;
    static const char *const n[] = { "Win32_BIOS.SerialNumber", "Win32_ComputerSystemProduct.IdentifyingNumber", "Win32_SystemEnclosure.SerialNumber", "Win32_BaseBoard.SerialNumber", "SMBIOS_type_1", "SMBIOS_type_2", "SMBIOS_type_3" };
    if (!CASE("connect")) return;
    CoInitializeEx(NULL, COINIT_MULTITHREADED); CoInitializeSecurity(NULL, -1, NULL, NULL, 0, 3, NULL, 0, NULL); CoCreateInstance(&cl, NULL, CLSCTX_INPROC_SERVER, &il, (void **)&l);
    g_ret = 0; CALL(l ? l->lpVtbl->ConnectServer(l, SysAllocString(L"ROOT\\CIMV2"), NULL, NULL, NULL, 0, NULL, NULL, &s) : E_POINTER); ROWST("-"); if (!s) return; CoSetProxyBlanket((IUnknown *)s, 10, 0, NULL, 3, 3, NULL, 0);
    h[0] = wmi_text(s, L"Win32_BIOS", L"SerialNumber", v[0]); h[1] = wmi_text(s, L"Win32_ComputerSystemProduct", L"IdentifyingNumber", v[1]); h[2] = wmi_text(s, L"Win32_SystemEnclosure", L"SerialNumber", v[2]); h[3] = wmi_text(s, L"Win32_BaseBoard", L"SerialNumber", v[3]);
    smbios_text(1, 7, v[4]); smbios_text(2, 7, v[5]); smbios_text(3, 7, v[6]);
    for (i = 0; i < 7; i++) if (CASE("%s", n[i])) {
        char o[500] = "same as:"; g_ret = i < 4 ? h[i] : 0; g_exc = 0; for (j = 0; j < 7; j++) if (j != i && v[i][0] && !wcscmp(v[i], v[j])) sprintf(o + strlen(o), " %s", n[j]);
        ROWST("%s; %s", v[i][0] ? "has a text" : "EMPTY", o);
    }
}
static void grp_script(int arg)
{
    static const GUID c = { 0x0E59F1D5, 0x1FBE, 0x11D0, { 0x8F, 0xF2, 0x00, 0xA0, 0xD1, 0x00, 0x38, 0xBC } }, iq = { 0xcf51ed10, 0x62fe, 0x11cf, { 0xbf, 0x86, 0x00, 0xa0, 0xc9, 0x03, 0x48, 0x36 } }; static const char *const n[] = { "QuickActivate.NULL_NULL", "QuickActivate.NULL_result", "QuickActivate.container_NULL", "QuickActivate.empty_structures", "SetContentExtent.NULL", "GetContentExtent.NULL", "GetContentExtent.valid" };
    int i; (void)arg; CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    for (i = 0; i < 7; i++) if (CASE("ScriptControl.%s", n[i])) {
        void *u = NULL, *q = NULL; DWORD qc[40], qr[20]; LONG z[2] = { 7, 7 }; HRESULT hr = CoCreateInstance(&c, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, &u); if (!hr) hr = VT(u, 0, const GUID *, void **)(u, &iq, &q);
        if (hr) { g_ret = hr; g_exc = 0; ROWST("NOT_REACHED: %s", u ? "no IQuickActivate" : "no ScriptControl"); NEXT_PROCESS(); }
        memset(qc, 0, sizeof qc); memset(qr, 0, sizeof qr); qc[0] = sizeof(void *) == 8 ? 112 : 60; qr[0] = sizeof(void *) == 8 ? 40 : 28;
        if (i < 4) CALL(VT(q, 3, void *, void *)(q, i == 0 || i == 2 ? NULL : (void *)qc, i < 2 ? NULL : (void *)qr)); else if (i == 4) CALL(VT(q, 4, void *)(q, NULL)); else CALL(VT(q, 5, void *)(q, i == 5 ? NULL : (void *)z));
        ROWST("%s", i == 3 ? "cbSize 60 and 28 on x86" : "-"); NEXT_PROCESS();
    }
}
static void grp_voice(int arg)
{
    static const GUID ct = { 0xF0F094B, 0xB01C, 0x4091, { 0xA1, 0x4D, 0xDD, 0x0C, 0xD8, 0x07, 0x71, 0x1A } }, it = { 0xd26af734, 0x208b, 0x41da, { 0x82, 0x24, 0xe0, 0xce, 0x79, 0x81, 0x0b, 0xe1 } };
    static const WCHAR *const d[] = { L"dplayx.dll", L"dpnet.dll", L"dpnhpast.dll", L"dpwsockx.dll", L"dpvoice.dll", L"dpvacm.dll", L"dpvvox.dll" }; int i, k; void *v = NULL; (void)arg; CoInitializeEx(NULL, COINIT_MULTITHREADED);
    for (i = 0; i < 7; i++) if (CASE("LoadLibrary.%ls", d[i])) { WCHAR f[MAX_PATH]; int sys, wow; GetSystemDirectoryW(f, MAX_PATH); wcscat(f, L"\\"); wcscat(f, d[i]); sys = GetFileAttributesW(f) != INVALID_FILE_ATTRIBUTES; GetWindowsDirectoryW(f, MAX_PATH); wcscat(f, L"\\SysWOW64\\"); wcscat(f, d[i]); wow = GetFileAttributesW(f) != INVALID_FILE_ATTRIBUTES; CALL(LoadLibraryW(d[i]) != NULL); ROW("in_System32=%d in_SysWOW64=%d", sys, wow); }
    if (CASE("CoCreateInstance.DirectPlayVoiceTest")) { CALL(CoCreateInstance(&ct, NULL, CLSCTX_INPROC_SERVER, &it, &v)); g_err = SEED; ROWST("object=%d", v != NULL); }
    for (k = 0; k < 2; k++) if (CASE("CheckAudioSetup.%s", k ? "QUERYONLY" : "NULL_NULL_NULL_0")) { if (!v) { SKIPROW("no_DirectPlayVoiceTest_class"); continue; } CALL(VT(v, 3, const GUID *, const GUID *, HWND, DWORD)(v, NULL, NULL, NULL, k)); ROWST("-"); }
}

STDAPI MFCreateMFByteStreamOnStream(IStream *stream, IMFByteStream **out);
DEFINE_GUID(MFAudioFormat_Dolby_AC3_t, 0xe06d802c, 0xdb46, 0x11cf, 0xb4, 0xd1, 0x00, 0x80, 0x5f, 0x6c, 0xbb, 0xea);
#include "lines17/mf4.inc"
/* types with all that the format wants (push 15: the sinks refuse the test's types, C00D36B4) */
static IMFMediaType *whole_type(int video)
{
    static const BYTE sps[] = { 0, 0, 0, 1, 0x67, 0x42, 0xc0, 0x0a, 0xd9, 0x04, 0x7b, 0x01, 0x10, 0, 0, 3, 0, 0x10, 0, 0, 3, 3, 0x20, 0xf1, 0x22, 0x64, 0x80, 0, 0, 0, 1, 0x68, 0xcb, 0x83, 0xcb, 0x20 }, aac[] = { 0, 0, 0x29, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x12, 0x10 };
    IMFMediaType *t = video ? video_type(&MFVideoFormat_H264, 64, 48) : audio_type(&MFAudioFormat_AAC, 44100, 2, 16);
    if (video) { IMFMediaType_SetUINT64(t, &MF_MT_FRAME_RATE, (UINT64)25 << 32 | 1); IMFMediaType_SetUINT64(t, &MF_MT_PIXEL_ASPECT_RATIO, (UINT64)1 << 32 | 1); IMFMediaType_SetUINT32(t, &MF_MT_INTERLACE_MODE, 2); IMFMediaType_SetUINT32(t, &MF_MT_AVG_BITRATE, 200000); IMFMediaType_SetUINT32(t, &MF_MT_MPEG2_PROFILE, 66); IMFMediaType_SetUINT32(t, &MF_MT_MPEG2_LEVEL, 10); IMFMediaType_SetBlob(t, &MF_MT_MPEG_SEQUENCE_HEADER, sps, sizeof sps); }
    else { IMFMediaType_SetUINT32(t, &MF_MT_AUDIO_AVG_BYTES_PER_SECOND, 16000); IMFMediaType_SetUINT32(t, &MF_MT_AUDIO_BLOCK_ALIGNMENT, 1); IMFMediaType_SetUINT32(t, &MF_MT_AAC_PAYLOAD_TYPE, 0); IMFMediaType_SetUINT32(t, &MF_MT_AAC_AUDIO_PROFILE_LEVEL_INDICATION, 0x29); IMFMediaType_SetBlob(t, &MF_MT_USER_DATA, aac, sizeof aac); }
    return t;
}
static void grp_mp4sink(int arg)
{
    static const char *const fn[] = { "MFCreateMPEG4MediaSink", "MFCreateFMPEG4MediaSink", "MFCreate3GPMediaSink" }, *const an[] = { "NULL_stream", "NULL_stream_and_types", "NULL_output", "no_types", "video_and_audio", "only_video", "only_audio", "whole_types.video_and_audio", "whole_types.only_video", "whole_types.only_audio", "whole_types.NULL_stream" };
    int f, i; HRESULT hr; HMODULE h; (void)arg; (void)seen_index; CoInitializeEx(NULL, COINIT_MULTITHREADED); hr = MFStartup(MF_VERSION, MFSTARTUP_FULL); h = LoadLibraryW(L"mf.dll");
    INFO("setup", "MFStartup=%08lX functions=%d%d%d", (unsigned long)hr, GET(h, fn[0]) != NULL, GET(h, fn[1]) != NULL, GET(h, fn[2]) != NULL);
    for (f = 0; f < 3; f++) {
        PF(HRESULT, (WINAPI *make))(void *, void *, void *, void **) = GET(h, fn[f]);
        for (i = 0; i < 11; i++) if (CASE("%s.%s", fn[f], an[i])) {
            IStream *mem; IMFByteStream *bs = make_mem_bytestream(&mem); IMFMediaType *v = i == 1 || i == 3 || i == 6 ? NULL : video_type(&MFVideoFormat_H264, 64, 48), *a = i == 1 || i == 3 || i == 5 ? NULL : audio_type(&MFAudioFormat_AAC, 44100, 2, 16);
            void *sink = (void *)(ULONG_PTR)1; char o[500] = ""; if (i >= 7) { v = i == 9 ? NULL : whole_type(1); a = i == 8 ? NULL : whole_type(0); }
            CALL(make(i < 2 || i == 10 ? NULL : bs, v, a, i == 2 ? NULL : &sink));
            if (!g_exc && !g_ret && sink && sink != (void *)(ULONG_PTR)1) {
                IMFMediaSink *s = sink; IMFStreamSink *ss = NULL; DWORD c = 0, n = 99, id = 99; HRESULT r[8]; LONGLONG keep = g_ret;
                r[0] = IMFMediaSink_GetCharacteristics(s, &c); r[1] = IMFMediaSink_GetStreamSinkCount(s, &n); r[2] = IMFMediaSink_RemoveStreamSink(s, 0); r[3] = IMFMediaSink_AddStreamSink(s, 9, NULL, &ss); if (ss) { IMFStreamSink_Release(ss); ss = NULL; }
                r[4] = IMFMediaSink_GetStreamSinkByIndex(s, n, &ss); ss = NULL; r[5] = IMFMediaSink_GetStreamSinkById(s, 99, &ss); ss = NULL; r[6] = IMFMediaSink_GetStreamSinkByIndex(s, 0, &ss); r[7] = ss ? IMFStreamSink_GetIdentifier(ss, &id) : E_FAIL; if (ss) IMFStreamSink_Release(ss);
                sprintf(o, " GetCharacteristics=%08lX:%lX GetStreamSinkCount=%08lX:%lu RemoveStreamSink(0)=%08lX AddStreamSink(9)=%08lX GetStreamSinkByIndex(count)=%08lX GetStreamSinkById(99)=%08lX GetStreamSinkByIndex(0)=%08lX GetIdentifier=%08lX:%lu",
                        (unsigned long)r[0], c, (unsigned long)r[1], n, (unsigned long)r[2], (unsigned long)r[3], (unsigned long)r[4], (unsigned long)r[5], (unsigned long)r[6], (unsigned long)r[7], id);
                hr = IMFMediaSink_Shutdown(s); sprintf(o + strlen(o), " Shutdown=%08lX", (unsigned long)hr); sprintf(o + strlen(o), " last_Release=%lu", IMFMediaSink_Release(s)); g_ret = keep; g_exc = 0;
            }
            g_err = SEED; ROWST("output=%s%s", out_is(sink), o); NEXT_PROCESS();
        }
        if (CASE("life_of_%s", fn[f])) {       /* mfsession.c:3102 to 3109 */
            IMFMediaSink *sink = NULL; IStream *mem; char o[60] = ""; t_begin(0);
            hr = make(make_mem_bytestream(&mem), video_type(&MFVideoFormat_H264, 64, 48), f == 1 ? NULL : audio_type(&MFAudioFormat_AAC, 44100, 2, 16), (void **)&sink);
            if (!sink) { strcpy(o, "whole types, "); hr = make(make_mem_bytestream(&mem), whole_type(1), f == 1 ? NULL : whole_type(0), (void **)&sink); }
            if (sink) { check_archive_sink_lifecycle(sink, f == 1 ? 1 : 2, TRUE, &MFMediaType_Video, NULL); sprintf(o + strlen(o), "last_Release=%lu", IMFMediaSink_Release(sink)); }
            t_end(o); NEXT_PROCESS();
        }
    }
    for (f = 0; f < 6; f++) for (i = 0; i < 4; i++) if (CASE("%s.%s", f == 0 ? "MFCreateMPEG4MediaSink" : f == 1 ? "MFCreateFMPEG4MediaSink" : f == 2 ? "MFCreate3GPMediaSink" : f == 3 ? "MFCreateMP3MediaSink" : f == 4 ? "MFCreateAC3MediaSink" : "MFCreateADTSMediaSink", i == 0 ? "NULL_stream_and_no_type" : i == 1 ? "a_wrong_type" : i == 2 ? "no_type" : "stream_and_type_but_NULL_output")) {
        static const char *const en[] = { "MFCreateMPEG4MediaSink", "MFCreateFMPEG4MediaSink", "MFCreate3GPMediaSink", "MFCreateMP3MediaSink", "MFCreateAC3MediaSink", "MFCreateADTSMediaSink" }; HMODULE m = LoadLibraryW(L"mf.dll"); PF(HRESULT, (WINAPI *two))(IMFByteStream *, IMFMediaType *, void **) = GET(m, en[f]); PF(HRESULT, (WINAPI *three))(IMFByteStream *, IMFMediaType *, IMFMediaType *, void **) = GET(m, en[f]); HRESULT hr0 = MFStartup(MF_VERSION, MFSTARTUP_FULL); IStream *mem1; IMFByteStream *bs1 = i ? make_mem_bytestream(&mem1) : NULL; IMFMediaType *t1 = i == 2 || !i ? NULL : f < 3 ? video_type(&MFVideoFormat_RGB32, 64, 48) : audio_type(&MFAudioFormat_PCM, 44100, 2, 16); void *sink = (void *)(ULONG_PTR)1; (void)hr0;
        if (!two) { SKIPROW("no_export"); continue; }
        if (f == 3) CALL(((HRESULT(WINAPI *)(IMFByteStream *, void **))(void *)two)(bs1, i == 3 ? NULL : &sink)); else if (f < 3) CALL(three(bs1, t1, NULL, i == 3 ? NULL : &sink)); else CALL(two(bs1, t1, i == 3 ? NULL : &sink));
        g_err = SEED; ROWST("output=%s", sink == (void *)(ULONG_PTR)1 ? "untouched" : sink ? "object" : "NULL"); NEXT_PROCESS();
    }
    if (CASE("test_archive_sinks_basic_arguments")) { t_begin(0); test_archive_sinks_basic(); t_end(""); NEXT_PROCESS(); }
}

static const Group groups[] = {
    { "held_env", grp_env, 0, 0, 5000 }, { "fill", grp_fill, 0, 0, 8000 }, { "rpc755", grp_rpc755, 0, 0, 30000 }, { "env583", grp_env583, 0, 0, 8000 }, { "freed", grp_freed, 0, 0, 14000 }, { "dss", grp_dss, 0, 0, 12000 },
    { "cb40", grp_cb40, 0, 0, 8000 }, { "serial", grp_serial, 0, 0, 20000 }, { "script", grp_script, 0, 0, 10000 }, { "mp4sink", grp_mp4sink, 0, 0, 40000 }, { "voice", grp_voice, 0, 0, 8000 },
};
int main(int argc, char **argv) { (void)guarded; (void)t_quiet; return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440held"); }
