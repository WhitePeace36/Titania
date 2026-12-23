/*
 * sweep166_oracle.c - suite "q1440ole": locks of a SAFEARRAY during its callbacks, malloc spy, storage names, OLESTREAM conversion,
 * small OLE functions, SHFileOperation name mapping, SetupFindNextLine, SetKernelObjectSecurity in the forms of our own tests.
 * Frame and output: see q1440.h.
 */
#define COBJMACROS
#include "q1440.h"
#include <objbase.h>
#include <ole2.h>
#include <oleauto.h>
#include <shellapi.h>
#include <setupapi.h>
#include <aclapi.h>
#include <sddl.h>
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "setupapi.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "uuid.lib")

/* ---- SAFEARRAY ---- */
static SAFEARRAY *g_sa; static char g_note[500]; static int g_act; static IUnknown *g_new;
static void note(const char *who)
{
    char *o = g_note + strlen(g_note); int m; SAFEARRAYBOUND b = { 1, 0 };
    if (strlen(g_note) > 380) return;
    m = sprintf(o, " %s:cLocks=%u", who, (unsigned)g_sa->cLocks);
    if (g_new && g_sa->pvData && g_sa->rgsabound[0].cElements) m += sprintf(o + m, ",element=%s", *(void **)g_sa->pvData == (void *)g_new ? "new" : *(void **)g_sa->pvData ? "old" : "NULL");
    if (g_act == 1) { g_act = 0; m += sprintf(o + m, ",Lock=%08lx", (ULONG)SafeArrayLock(g_sa)); SafeArrayUnlock(g_sa); }
    if (g_act == 2) { g_act = 0; m += sprintf(o + m, ",Redim=%08lx", (ULONG)SafeArrayRedim(g_sa, &b)); }
    if (g_act == 3) { g_act = 0; m += sprintf(o + m, ",DestroyData=%08lx", (ULONG)SafeArrayDestroyData(g_sa)); }
}
typedef struct { IUnknown u; LONG ref; const char *n; } Un;
static HRESULT STDMETHODCALLTYPE u_qi(IUnknown *t, REFIID r, void **o) { (void)r; *o = t; IUnknown_AddRef(t); return S_OK; }
static ULONG STDMETHODCALLTYPE u_add(IUnknown *t) { char b[40]; sprintf(b, "AddRef(%s)", ((Un *)t)->n); if (g_sa) note(b); return (ULONG)++((Un *)t)->ref; }
static ULONG STDMETHODCALLTYPE u_rel(IUnknown *t) { char b[40]; sprintf(b, "Release(%s)", ((Un *)t)->n); if (g_sa) note(b); return (ULONG)--((Un *)t)->ref; }
static IUnknownVtbl u_vt = { u_qi, u_add, u_rel };
static Un ua = { { &u_vt }, 100, "a" }, ub = { { &u_vt }, 100, "b" };
/* a record */
static HRESULT STDMETHODCALLTYPE ri_qi(IRecordInfo *t, REFIID r, void **o) { (void)r; *o = t; return S_OK; }
static ULONG STDMETHODCALLTYPE ri_add(IRecordInfo *t) { (void)t; if (g_sa) note("RecordInfo.AddRef"); return 2; }
static ULONG STDMETHODCALLTYPE ri_rel(IRecordInfo *t) { (void)t; if (g_sa) note("RecordInfo.Release"); return 1; }
static HRESULT STDMETHODCALLTYPE ri_init(IRecordInfo *t, PVOID p) { (void)t; memset(p, 0, 8); if (g_sa) note("RecordInit"); return S_OK; }
static HRESULT STDMETHODCALLTYPE ri_clear(IRecordInfo *t, PVOID p) { (void)t; (void)p; if (g_sa) note("RecordClear"); return S_OK; }
static HRESULT STDMETHODCALLTYPE ri_copy(IRecordInfo *t, PVOID a, PVOID b) { (void)t; memcpy(b, a, 8); if (g_sa) note("RecordCopy"); return S_OK; }
static HRESULT STDMETHODCALLTYPE ri_guid(IRecordInfo *t, GUID *g) { (void)t; memset(g, 1, sizeof *g); return S_OK; }
static HRESULT STDMETHODCALLTYPE ri_name(IRecordInfo *t, BSTR *b) { (void)t; *b = SysAllocString(L"R"); return S_OK; }
static HRESULT STDMETHODCALLTYPE ri_size(IRecordInfo *t, ULONG *n) { (void)t; *n = 8; return S_OK; }
static IRecordInfoVtbl ri_vt; static IRecordInfo ri = { &ri_vt };       /* the other methods stay NULL: a call of one shows as an exception */
static SAFEARRAY *mk(int rec)
{
    SAFEARRAYBOUND b = { 3, 0 }; SAFEARRAY *s; LONG i;
    ri_vt.QueryInterface = ri_qi; ri_vt.AddRef = ri_add; ri_vt.Release = ri_rel; ri_vt.RecordInit = ri_init; ri_vt.RecordClear = ri_clear; ri_vt.RecordCopy = ri_copy; ri_vt.GetGuid = ri_guid; ri_vt.GetName = ri_name; ri_vt.GetSize = ri_size;
    if (rec) return SafeArrayCreateEx(VT_RECORD, 1, &b, &ri);
    s = SafeArrayCreate(VT_UNKNOWN, 1, &b); for (i = 0; s && i < 2; i++) SafeArrayPutElement(s, &i, &ua);
    return s;
}
static void grp_sa(int arg)
{
    static const char *const op[] = { "SafeArrayCopy", "SafeArrayCopyData", "SafeArrayRedim_smaller", "SafeArrayRedim_larger", "SafeArrayDestroyData", "SafeArrayPutElement", "SafeArrayGetElement", "SafeArraySetRecordInfo", "SafeArrayDestroy" }, *const an[] = { "watch", "Lock_inside", "Redim_inside", "DestroyData_inside" };
    static const USHORT lk[] = { 0, 1, 0x7FFF, 0xFFFE, 0xFFFF }; int r, o, a, l; (void)arg;
    for (r = 0; r < 2; r++) for (o = 0; o < 9; o++) for (a = 0; a < 4; a++) for (l = 0; l < 5; l++) {
        SAFEARRAY *s, *d = NULL; SAFEARRAYBOUND b = { 1, 0 }; LONG i = 0; BYTE e[16]; void *q = NULL; if (a && l) continue;
        if (!CASE("%s.%s.%s.cLocks_%x", op[o], r ? "records" : "interfaces", an[a], lk[l])) continue;
        g_sa = NULL; g_new = NULL; g_note[0] = 0; s = mk(r); if (!s) { SKIPROW("not_created"); continue; }
        if (o == 1) d = mk(r);
        memset(e, 0, sizeof e); s->cLocks = lk[l]; g_sa = s; g_act = a; if (o == 5 && !r) g_new = &ub.u;
        if (o == 3) b.cElements = 5;
        switch (o) {
        case 0: CALL(SafeArrayCopy(s, &d)); break; case 1: CALL(SafeArrayCopyData(s, d)); break; case 2: case 3: CALL(SafeArrayRedim(s, &b)); break; case 4: CALL(SafeArrayDestroyData(s)); break;
        case 5: CALL(SafeArrayPutElement(s, &i, r ? (void *)e : (void *)&ub)); break; case 6: CALL(SafeArrayGetElement(s, &i, r ? (void *)e : (void *)&q)); break; case 7: CALL(SafeArraySetRecordInfo(s, &ri)); break; case 8: CALL(SafeArrayDestroy(s)); break;
        }
        g_new = NULL; g_sa = NULL;
        if (o == 8 && !g_exc && !g_ret) ROWST("%s", g_note); else ROWST("cLocks_afterwards=%x%s", s->cLocks, g_note);
        if (lk[l] || a) NEXT_PROCESS();
    }
}

/* ---- malloc spy ---- */
static char g_spy[600]; static int s_zero_re, s_zero_al;
#define SP(...) do { if (strlen(g_spy) < 500) sprintf(g_spy + strlen(g_spy), __VA_ARGS__); } while (0)
static HRESULT STDMETHODCALLTYPE sp_qi(IMallocSpy *t, REFIID r, void **o) { (void)r; *o = t; return S_OK; }
static ULONG STDMETHODCALLTYPE sp_ref(IMallocSpy *t) { (void)t; return 2; }
static SIZE_T STDMETHODCALLTYPE sp_prea(IMallocSpy *t, SIZE_T n) { (void)t; SP(" PreAlloc(%u)", (unsigned)n); return s_zero_al ? 0 : n; }
static void *STDMETHODCALLTYPE sp_posta(IMallocSpy *t, void *p) { (void)t; SP(" PostAlloc(%s)", p ? "p" : "NULL"); return p; }
static void *STDMETHODCALLTYPE sp_pref(IMallocSpy *t, void *p, BOOL s) { (void)t; SP(" PreFree(spied=%d)", s); return p; }
static void STDMETHODCALLTYPE sp_postf(IMallocSpy *t, BOOL s) { (void)t; SP(" PostFree(%d)", s); }
static SIZE_T STDMETHODCALLTYPE sp_prer(IMallocSpy *t, void *p, SIZE_T n, void **np, BOOL s) { (void)t; *np = p; SP(" PreRealloc(%u,spied=%d)", (unsigned)n, s); return s_zero_re ? 0 : n; }
static void *STDMETHODCALLTYPE sp_postr(IMallocSpy *t, void *p, BOOL s) { (void)t; SP(" PostRealloc(%s,%d)", p ? "p" : "NULL", s); return p; }
static void *STDMETHODCALLTYPE sp_pres(IMallocSpy *t, void *p, BOOL s) { (void)t; SP(" PreGetSize(%d)", s); return p; }
static SIZE_T STDMETHODCALLTYPE sp_posts(IMallocSpy *t, SIZE_T n, BOOL s) { (void)t; SP(" PostGetSize(%u,%d)", (unsigned)n, s); return n; }
static void *STDMETHODCALLTYPE sp_pred(IMallocSpy *t, void *p, BOOL s) { (void)t; SP(" PreDidAlloc(%d)", s); return p; }
static int STDMETHODCALLTYPE sp_postd(IMallocSpy *t, void *p, BOOL s, int a) { (void)t; (void)p; SP(" PostDidAlloc(%d)", s); return a; }
static void STDMETHODCALLTYPE sp_prem(IMallocSpy *t) { (void)t; }
static IMallocSpyVtbl sp_vt = { sp_qi, sp_ref, sp_ref, sp_prea, sp_posta, sp_pref, sp_postf, sp_prer, sp_postr, sp_pres, sp_posts, sp_pred, sp_postd, sp_prem, sp_prem };
static IMallocSpy spy = { &sp_vt };
static void grp_spy(int arg)
{
    void *p, *q; HRESULT hr, h2; char z[600]; (void)arg; CoInitialize(NULL);
    p = CoTaskMemAlloc(16); memcpy(p, "keep-this", 10); hr = CoRegisterMallocSpy(&spy); h2 = CoRegisterMallocSpy(&spy); INFO("registered", "%08lx again=%08lx", hr, h2);
#define S0 g_spy[0] = 0
    if (CASE("CoTaskMemRealloc.block_from_before.PreRealloc_gives_0")) { S0; s_zero_re = 1; q = NULL; PCALL(q = CoTaskMemRealloc(p, 64)); s_zero_re = 0; g_ret = q != NULL; ROW("%s", g_spy); if (q) p = q; }
    if (CASE("CoTaskMemRealloc.spied_block.PreRealloc_gives_0")) { void *k = CoTaskMemAlloc(16); memcpy(k, "keep-this", 10); S0; s_zero_re = 1; q = NULL; PCALL(q = CoTaskMemRealloc(k, 64)); s_zero_re = 0; g_ret = q != NULL; strcpy(z, g_spy); h2 = CoRevokeMallocSpy(); S0; if (!q) CoTaskMemFree(k); ROW("%s; then CoRevokeMallocSpy=%08lx; CoTaskMemFree of the old block:%s", z, h2, g_spy); CoRegisterMallocSpy(&spy); }
    if (CASE("CoTaskMemRealloc.spied_block.normal")) { void *k = CoTaskMemAlloc(16); S0; PCALL(q = CoTaskMemRealloc(k, 64)); g_ret = g_ret != 0; ROW("%s", g_spy); CoTaskMemFree(q); }
    if (CASE("CoTaskMemRealloc.spied_block.size_0")) { void *k = CoTaskMemAlloc(16); S0; PCALL(q = CoTaskMemRealloc(k, 0)); g_ret = g_ret != 0; ROW("%s", g_spy); }
    if (CASE("CoTaskMemRealloc.NULL_16")) { S0; PCALL(q = CoTaskMemRealloc(NULL, 16)); g_ret = g_ret != 0; ROW("%s", g_spy); CoTaskMemFree(q); }
    if (CASE("CoTaskMemRealloc.NULL_0")) { S0; PCALL(q = CoTaskMemRealloc(NULL, 0)); g_ret = g_ret != 0; ROW("%s", g_spy); CoTaskMemFree(q); }
    if (CASE("CoTaskMemAlloc.PreAlloc_gives_0")) { S0; s_zero_al = 1; PCALL(q = CoTaskMemAlloc(16)); s_zero_al = 0; g_ret = g_ret != 0; ROW("%s", g_spy); CoTaskMemFree(q); }
    if (CASE("CoTaskMemFree.block_from_before")) { S0; CALL((CoTaskMemFree(p), 0)); ROW("%s", g_spy); }
    if (CASE("CoRevokeMallocSpy.with_a_live_block")) { void *k = CoTaskMemAlloc(16); HRESULT a, b, c; CALL(CoRevokeMallocSpy()); S0; q = CoTaskMemAlloc(8); a = CoRevokeMallocSpy(); b = CoRegisterMallocSpy(&spy); CoTaskMemFree(k); c = CoRevokeMallocSpy(); ROWST("again=%08lx register=%08lx after_the_block_is_free=%08lx; alloc in between and free:%s", a, b, c, g_spy); CoTaskMemFree(q); }
}

/* ---- storage ---- */
static const GUID IID_Fill = { 0x99caf010, 0x415e, 0x11cf, { 0x88, 0x14, 0x00, 0xaa, 0x00, 0xb5, 0x69, 0xf5 } };     /* IFillLockBytes */
static void list(IStorage *g, char *o) { IEnumSTATSTG *e = NULL; STATSTG t; char *q; o[0] = 0; if (!g || FAILED(IStorage_EnumElements(g, 0, NULL, 0, &e))) return; while (IEnumSTATSTG_Next(e, 1, &t, NULL) == S_OK) { if (strlen(o) < 300) sprintf(o + strlen(o), "[%.40ls]", t.pwcsName); CoTaskMemFree(t.pwcsName); } IEnumSTATSTG_Release(e); for (q = o; *q; q++) if (*q < 32 && *q > 0) *q = '^'; }
static const WCHAR *stgname(WCHAR *p, const char *f, int i, int k) { WCHAR b[30]; _snwprintf(b, 30, L"%hs%d_%d.stg", f, i, k); path_in(p, b); return p; }
static void grp_stg(int arg)
{
    static const struct { const char *n; const WCHAR *s; } nm[] = { { "empty", L"" }, { "31_characters", L"1234567890123456789012345678901" }, { "32_characters", L"12345678901234567890123456789012" }, { "slash", L"a/b" }, { "backslash", L"a\\b" }, { "colon", L"a:b" }, { "exclamation", L"a!b" }, { "char_5", L"\5x" }, { "blank", L" " }, { "dot", L"." }, { "normal", L"s" } };
    static const char *const kn[] = { "CreateStream", "CreateStorage", "RenameElement_to_it", "MoveElementTo_with_it" };
    WCHAR p[MAX_PATH]; int i, k; IStorage *g, *q; IStream *s; char o[400], o2[400]; HRESULT h2, h3, h4; LONGLONG r; DWORD x; (void)arg; CoInitialize(NULL);
    for (i = 0; i < 11; i++) for (k = 0; k < 4; k++) {
        if (!CASE("%s.%s", kn[k], nm[i].n)) continue;
        stgname(p, "n", i, k); g = q = NULL; s = NULL; o[0] = 0;
        StgCreateDocfile(p, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &g); if (!g) { SKIPROW("no_file"); continue; }
        if (k == 0) { CALL(IStorage_CreateStream(g, nm[i].s, STGM_READWRITE | STGM_SHARE_EXCLUSIVE | STGM_CREATE, 0, 0, &s)); if (s) { IStream_Write(s, "xy", 2, NULL); IStream_Release(s); } }
        else if (k == 1) { CALL(IStorage_CreateStorage(g, nm[i].s, STGM_READWRITE | STGM_SHARE_EXCLUSIVE | STGM_CREATE, 0, 0, &q)); if (q) IStorage_Release(q); }
        else {
            IStorage_CreateStream(g, L"old", STGM_READWRITE | STGM_SHARE_EXCLUSIVE | STGM_CREATE, 0, 0, &s); if (s) { IStream_Write(s, "xy", 2, NULL); IStream_Release(s); }
            if (k == 2) CALL(IStorage_RenameElement(g, L"old", nm[i].s)); else { StgCreateDocfile(NULL, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &q); CALL(IStorage_MoveElementTo(g, L"old", q, nm[i].s, STGMOVE_COPY)); }
        }
        r = g_ret; x = g_exc; list(k == 3 ? q : g, o); if (k == 3 && q) IStorage_Release(q);
        h2 = IStorage_Commit(g, 0); IStorage_Release(g); g = NULL; h3 = StgOpenStorage(p, NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, NULL, 0, &g); list(g, o2); s = NULL; h4 = g ? IStorage_OpenStream(g, nm[i].s, NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &s) : E_FAIL; if (s) IStream_Release(s);
        if (g) IStorage_Release(g);
        g_ret = r; g_exc = x; ROWST("elements=%s Commit=%08lx StgOpenStorage=%08lx elements=%s OpenStream=%08lx", o, h2, h3, o2, h4);
    }
    for (i = 0; i < 9; i++) {
        static const char *const fn[] = { "new_file", "existing_storage_file", "existing_text_file", "NULL_name", "NULL_output", "directory", "missing_directory", "read_only_file", "empty_name" };
        PF(HRESULT, (WINAPI *f))(const WCHAR *, IUnknown **) = GET(LoadLibraryW(L"ole32.dll"), "StgGetIFillLockBytesOnFile"); IUnknown *u = (IUnknown *)SENT; HRESULT a = -1, b = -1; void *v = NULL; HANDLE h; DWORD n;
        if (!CASE("StgGetIFillLockBytesOnFile.%s", fn[i])) continue;
        if (!f) { SKIPROW("no_function"); continue; }
        stgname(p, "fl", i, 0);
        if (i == 1) { g = NULL; StgCreateDocfile(p, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &g); if (g) IStorage_Release(g); }
        if (i == 2 || i == 7) { h = CreateFileW(p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, i == 7 ? FILE_ATTRIBUTE_READONLY : 0, NULL); WriteFile(h, "text", 4, &n, NULL); CloseHandle(h); }
        if (i == 5) path_in(p, L"");
        if (i == 6) path_in(p, L"no\\such.bin");
        CALL(f(i == 3 ? NULL : i == 8 ? L"" : p, i == 4 ? NULL : &u)); r = g_ret; x = g_exc;
        if (!x && !r && u && u != (IUnknown *)SENT) { a = IUnknown_QueryInterface(u, &IID_ILockBytes, &v); if (!a) IUnknown_Release((IUnknown *)v); b = IUnknown_QueryInterface(u, &IID_Fill, &v); if (!b) IUnknown_Release((IUnknown *)v); IUnknown_Release(u); }
        g_ret = r; g_exc = x; ROWST("output=%s ILockBytes=%08lx IFillLockBytes=%08lx file_exists=%d", u == (IUnknown *)SENT ? "untouched" : u ? "set" : "NULL", a, b, GetFileAttributesW(p) != INVALID_FILE_ATTRIBUTES);
        if (i != 5) SetFileAttributesW(p, FILE_ATTRIBUTE_NORMAL);
    }
    for (i = 0; i < 4; i++) for (k = 0; k < 4; k++) {    /* a storage opened for itself alone beside a plain handle, both orders */
        static const DWORD ac[] = { GENERIC_READ, GENERIC_READ | GENERIC_WRITE, 0, GENERIC_WRITE }, sh[] = { FILE_SHARE_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, 7, 0 }; static const char *const an[] = { "read", "read_write", "no_access", "write" }; HANDLE h; DWORD e;
        if (!CASE("StgOpenStorage_READ_SHARE_EXCLUSIVE.beside_CreateFile_%s_share_%lx", an[i], sh[k])) continue;
        path_in(p, L"ex.stg"); g = NULL; StgCreateDocfile(p, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &g); if (g) IStorage_Release(g);
        g = NULL; h = CreateFileW(p, ac[i], sh[k], NULL, OPEN_EXISTING, 0, NULL); CALL(StgOpenStorage(p, NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, NULL, 0, &g)); r = g_ret; x = g_exc; if (g) IStorage_Release(g);
        CloseHandle(h); q = NULL; h2 = StgOpenStorage(p, NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, NULL, 0, &q); SetLastError(0); h = CreateFileW(p, ac[i], sh[k], NULL, OPEN_EXISTING, 0, NULL); e = h == INVALID_HANDLE_VALUE ? GetLastError() : 0;
        g_ret = r; g_exc = x; ROWST("the other order: StgOpenStorage=%08lx CreateFile=%s/%lu", h2, h == INVALID_HANDLE_VALUE ? "-1" : "ok", e);
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
        if (q) IStorage_Release(q);
    }
}

/* ---- OLESTREAM ---- */
typedef struct { OLESTREAMVTBL *v; BYTE b[4000]; DWORD n, at; } Os;
static Os os; static OLESTREAMVTBL os_vt;
static DWORD CALLBACK os_get(LPOLESTREAM p, void *b, DWORD n) { DWORD k = os.at + n > os.n ? os.n - os.at : n; (void)p; memcpy(b, os.b + os.at, k); os.at += k; return k; }
static DWORD CALLBACK os_put(LPOLESTREAM p, const void *b, DWORD n) { (void)p; if (os.n + n > sizeof os.b) return 0; memcpy(os.b + os.n, b, n); os.n += n; return n; }
static void d4(DWORD v) { os_put(NULL, &v, 4); }
static void st(const char *s) { d4((DWORD)strlen(s) + 1); os_put(NULL, s, (DWORD)strlen(s) + 1); }
/* OLE 1 object: version, format id, class, topic, item, native data; then the presentation */
static void build(int k)
{
    static const WORD wmf[16] = { 8, 1000, 2000, 0, 1, 9, 0x300, 12, 0, 0, 3, 0, 0, 3, 0, 0 }; int i;
    memset(&os, 0, sizeof os); os_vt.Get = (void *)os_get; os_vt.Put = (void *)os_put; os.v = &os_vt;
    if (k == 0) return;
    if (k == 6 || k == 7) { d4(k == 7 ? 0x777 : 0x501); d4(k == 7 ? 2 : 9); return; }
    if (k != 5) { d4(0x501); d4(2); st(k == 4 ? "NoSuchClass_q" : "PBrush"); st(""); st(""); d4(20); for (i = 0; i < (k == 2 ? 2 : 5); i++) d4((DWORD)i); }
    if (k == 2) return;
    d4(0x501); if (k == 1) { d4(0); return; }
    d4(5); st("METAFILEPICT"); d4(100); d4(200); d4(sizeof wmf); os_put(NULL, wmf, sizeof wmf);
}
static void grp_olestream(int arg)
{
    static const char *const kn[] = { "empty_stream", "embedded_no_presentation", "embedded_cut_off", "embedded_with_METAFILEPICT", "embedded_unknown_class_with_METAFILEPICT", "only_METAFILEPICT", "format_id_9", "version_777" }, *const fn[] = { "OleConvertOLESTREAMToIStorage", "OleConvertOLESTREAMToIStorageEx", "OleConvertOLESTREAMToIStorageEx2" }, *const on[] = { "all_outputs", "all_outputs_NULL", "no_cfFormat", "no_width", "no_medium" };
    HMODULE m = LoadLibraryW(L"ole32.dll"); PF(HRESULT, (WINAPI *f2))(LPOLESTREAM, IStorage *, CLIPFORMAT *, LONG *, LONG *, DWORD *, STGMEDIUM *, DWORD, void *, void *) = GET(m, "OleConvertOLESTREAMToIStorageEx2"); PF(HRESULT, (WINAPI *f1))(LPOLESTREAM, IStorage *, CLIPFORMAT *, LONG *, LONG *, DWORD *, STGMEDIUM *) = GET(m, "OleConvertOLESTREAMToIStorageEx");
    int f, k, n; (void)arg; CoInitialize(NULL);
    for (f = 0; f < 3; f++) for (k = 0; k < 8; k++) for (n = 0; n < (f ? 5 : 1); n++) {
        CLIPFORMAT cf = 0x5555, *pc = &cf; LONG w = 0x55, h = 0x55, *pw = &w, *ph = &h; DWORD z = 0x55, *pz = &z; STGMEDIUM md, *pm = &md; IStorage *g = NULL; char o[400]; LPOLESTREAM ps = (LPOLESTREAM)&os;
        if (!CASE("%s.%s.%s", fn[f], kn[k], on[n])) continue;
        if (f == 2 && !f2) { SKIPROW("no_function"); continue; }
        build(k); memset(&md, 0x55, sizeof md); StgCreateDocfile(NULL, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &g);
        if (n == 1) { pc = NULL; pw = ph = NULL; pz = NULL; pm = NULL; }
        if (n == 2) pc = NULL;
        if (n == 3) pw = NULL;
        if (n == 4) pm = NULL;
        if (f == 0) CALL(OleConvertOLESTREAMToIStorage(ps, g, NULL)); else if (f == 1) CALL(f1(ps, g, pc, pw, ph, pz, pm)); else CALL(f2(ps, g, pc, pw, ph, pz, pm, 0, NULL, NULL));
        list(g, o); ROWST("cf=%x width=%ld height=%ld size=%lu medium=%lx elements=%s read=%lu of %lu", cf, w, h, z, pm ? md.tymed : 0, o, os.at, os.n); IStorage_Release(g);
    }
}

/* ---- small functions ---- */
static void grp_small(int arg)
{
    static const LCID lc[] = { 0x419, 0x409, 0x407, 0x408, 0x411, 0x412, 0x804, 0x404, 0x41F, 0x405, 0x40D, 0x401, 0x41E, 0 };
    static const WCHAR *const nm[] = { L"\x5" L"SummaryInformation", L"\x5" L"DocumentSummaryInformation", L"\5", L"\5" L"abc", L"", L"abc", L"\5" L"bagaaymaaaaaaaaaaaaaaaaaaaa", L"\5" L"bagaaymaaaaaaaaaaaaaaaaaaaaa", L"\5" L"SummaryInformationx", L"\5" L"summaryinformation", L"\5" L"Bagaaymaaaaaaaaaaaaaaaaaaaa", L"\5" L"0agaaymaaaaaaaaaaaaaaaaaaaa", L"CONTENTS", L"\1CompObj", L"\6SummaryInformation" };
    static const WCHAR *const t[] = { L"Name1_x", L"\x0416\x0437", L"\xE4\xDF\xE9" }; static const char *const tn[] = { "ascii", "cyrillic", "latin" };
    static const CLSID cl[] = { { 0x9BA05972, 0xF6A8, 0x11CF, { 0xA4, 0x42, 0, 0xA0, 0xC9, 0x0A, 0x8F, 0x39 } }, { 0x45BA127D, 0x10A8, 0x46EA, { 0x8A, 0xB7, 0x56, 0xEA, 0x90, 0x78, 0x94, 0x3C } }, { 0x21401, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } }, { 0x323, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } } };
    static const char *const cn[] = { "ShellWindows", "ApplicationActivationManager", "ShellLink", "StdGlobalInterfaceTable", "own_object" };
    int i, k; (void)arg; CoInitialize(NULL);
    for (i = 0; i < 14; i++) for (k = 0; k < 3; k++) { char a[30]; if (!CASE("LHashValOfNameSys.lcid_%lx.%s", lc[i], tn[k])) continue; WideCharToMultiByte(1251, 0, t[k], -1, a, 30, NULL, NULL); CALL(LHashValOfNameSys(SYS_WIN64, lc[i], t[k])); ROWST("SYS_WIN32=%08lx A_with_1251_bytes=%08lx", LHashValOfNameSys(SYS_WIN32, lc[i], t[k]), LHashValOfNameSysA(SYS_WIN64, lc[i], a)); }
    for (i = 0; i < 15; i++) { FMTID g; int c = nm[i][0] && nm[i][0] < 32; if (!CASE("PropStgNameToFmtId.%02d_[%s%ls]", i, c ? "^" : "", nm[i] + c)) continue; memset(&g, 0x55, sizeof g); CALL(PropStgNameToFmtId((WCHAR *)nm[i], &g)); ROWST("%08lX-%04X-%04X-%02X%02X%s", g.Data1, g.Data2, g.Data3, g.Data4[0], g.Data4[1], g.Data1 == 0x55555555 ? " (untouched)" : ""); }
    if (CASE("PropStgNameToFmtId.NULL_name")) { FMTID g; CALL(PropStgNameToFmtId(NULL, &g)); ROWST("-"); }
    if (CASE("PropStgNameToFmtId.NULL_output")) { CALL(PropStgNameToFmtId((WCHAR *)nm[0], NULL)); ROWST("-"); }
    for (i = 0; i < 20; i++) for (k = 0; k < 3; k++) {
        static const char *const pn[] = { "last_decimal", "first_decimal", "last_hex" }; NUMPARSE n; BYTE d[4]; VARIANT v; if (!CASE("VarNumFromParseNum.%s_digit_%d", pn[k], i)) continue;
        memset(&n, 0, sizeof n); n.cDig = 2; n.nBaseShift = k == 2 ? 4 : 0; d[0] = (BYTE)(k == 1 ? i : 1); d[1] = (BYTE)(k == 1 ? 1 : i); VariantInit(&v); CALL(VarNumFromParseNum(&n, d, VTBIT_I4, &v)); ROWST("vt=%d value=%ld", v.vt, v.vt == VT_I4 ? V_I4(&v) : 0);
    }
    for (i = 0; i < 4; i++) { static const DWORD v[] = { 0, 1, 0xDEAD, 0xFFFFFFFF }; if (!CASE("CoRevokeClassObject.%lx", v[i])) continue; CALL(CoRevokeClassObject(v[i])); ROWST("-"); }
    if (CASE("CoRevokeClassObject.twice")) { DWORD c = 0; HRESULT a; CoRegisterClassObject(&IID_Fill, &ua.u, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &c); a = CoRevokeClassObject(c); CALL(CoRevokeClassObject(c)); ROWST("first=%08lx cookie_is_0=%d", a, c == 0); }
    for (i = 0; i < 5; i++) { IUnknown *u = &ua.u; HRESULT c = S_OK; if (!CASE("CoAllowSetForegroundWindow.%s", cn[i])) continue; if (i < 4) { u = NULL; c = CoCreateInstance(&cl[i], NULL, CLSCTX_ALL, &IID_IUnknown, (void **)&u); } if (!u) { char w[40]; sprintf(w, "CoCreateInstance_%08lx", c); SKIPROW(w); continue; } CALL(CoAllowSetForegroundWindow(u, NULL)); ROWST("-"); if (i < 4) IUnknown_Release(u); }
    if (CASE("CoAllowSetForegroundWindow.NULL")) { CALL(CoAllowSetForegroundWindow(NULL, NULL)); ROWST("-"); }
    if (CASE("CoAllowSetForegroundWindow.reserved_not_NULL")) { CALL(CoAllowSetForegroundWindow(&ua.u, &ua)); ROWST("-"); }
}
/* v NULL: getProperty */
static void prop(IDispatch *d, const WCHAR *n, const WCHAR *v, char *o)
{
    DISPID id; LPOLESTR s = (LPOLESTR)n; VARIANT a[2], r; DISPPARAMS p; HRESULT h = IDispatch_GetIDsOfNames(d, &IID_NULL, &s, 1, 0, &id);
    if (FAILED(h)) { sprintf(o, "GetIDs=%08lx", h); return; }
    memset(&p, 0, sizeof p); VariantInit(&r); VariantInit(&a[0]); VariantInit(&a[1]); V_VT(&a[1]) = VT_BSTR; V_BSTR(&a[1]) = SysAllocString(L"SelectionNamespaces"); if (v) { V_VT(&a[0]) = VT_BSTR; V_BSTR(&a[0]) = SysAllocString(v); }
    p.rgvarg = v ? a : a + 1; p.cArgs = v ? 2 : 1; h = IDispatch_Invoke(d, id, &IID_NULL, 0, DISPATCH_METHOD, &p, &r, NULL, NULL);
    if (V_VT(&r) == VT_BSTR) sprintf(o, "%08lx [%.100ls]", h, V_BSTR(&r) ? V_BSTR(&r) : L""); else sprintf(o, "%08lx", h);
}
static void grp_msxml(int arg)
{
    static const WCHAR *const pid[] = { L"MSXML2.DOMDocument.6.0", L"MSXML2.DOMDocument.3.0" }, *const v[] = { L"xmlns:b", L"xmlns:b='u2' garbage", L"b='u2'", L"xmlns:b='u2' xmlns:b='u3'", L"xmlns:b=u2", L"", L"xmlns:c='u2' xmlns:d", L"xmlns:b='u2'" }; int i, k; (void)arg; CoInitialize(NULL);
    for (k = 0; k < 2; k++) for (i = 0; i < 8; i++) {
        CLSID c; IDispatch *d = NULL; char a[160], b[160], e[160]; HRESULT h; if (!CASE("SelectionNamespaces.%s.after_a_good_one_[%ls]", k ? "msxml3" : "msxml6", v[i])) continue;
        h = CLSIDFromProgID(pid[k], &c); if (!h) h = CoCreateInstance(&c, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&d);
        if (!d) { char w[30]; sprintf(w, "create_%08lx", h); SKIPROW(w); continue; }
        prop(d, L"setProperty", L"xmlns:a='u1'", a); prop(d, L"setProperty", v[i], b); prop(d, L"getProperty", NULL, e); CALL(0); ROWST("good=%s this=%s then_getProperty=%s", a, b, e); IDispatch_Release(d);
    }
}
static void touch(const WCHAR *p) { CloseHandle(CreateFileW(p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL)); }
static void grp_shell(int arg)
{
    static const char *const fn[] = { "COPY", "MOVE", "RENAME" }; int f, w, k, no = 0; WCHAR p[MAX_PATH], sub[40]; (void)arg;
    for (w = 0; w < 2; w++) for (f = 0; f < 3; f++) for (k = 0; k < 2; k++) {
        SHFILEOPSTRUCTA s; SHFILEOPSTRUCTW u; char a[MAX_PATH + 2], b[MAX_PATH + 2], o[300] = "-"; WCHAR aw[MAX_PATH + 2], bw[MAX_PATH + 2]; void *mp; no++;
        if (!CASE("SHFileOperation%c.%s.%s", w ? 'W' : 'A', fn[f], k ? "WANTMAPPINGHANDLE" : "no_mapping")) continue;
        memset(a, 0, sizeof a); memset(b, 0, sizeof b); memset(aw, 0, sizeof aw); memset(bw, 0, sizeof bw);      /* the lists end with two zeros */
        _snwprintf(sub, 40, L"s%d", no); path_in(p, sub); CreateDirectoryW(p, NULL); _snwprintf(sub, 40, L"s%d\\d", no); path_in(p, sub); CreateDirectoryW(p, NULL);
        _snwprintf(sub, 40, L"s%d\\x.txt", no); path_in(aw, sub); touch(aw); _snwprintf(sub, 40, f == 2 ? L"s%d\\y.txt" : L"s%d\\d\\x.txt", no); path_in(bw, sub); touch(bw);
        snprintf(a, MAX_PATH, "%.80ls", aw); snprintf(b, MAX_PATH, "%.80ls", bw);
        memset(&s, 0, sizeof s); s.wFunc = f == 0 ? FO_COPY : f == 1 ? FO_MOVE : FO_RENAME; s.pFrom = a; s.pTo = b; s.fFlags = (FILEOP_FLAGS)(FOF_RENAMEONCOLLISION | FOF_NOCONFIRMATION | FOF_SILENT | FOF_NOERRORUI | (k ? FOF_WANTMAPPINGHANDLE : 0)); s.hNameMappings = (void *)SENT;
        memset(&u, 0, sizeof u); u.wFunc = s.wFunc; u.pFrom = aw; u.pTo = bw; u.fFlags = s.fFlags; u.hNameMappings = (void *)SENT;
        if (w) { CALL(SHFileOperationW(&u)); mp = u.hNameMappings; } else { CALL(SHFileOperationA(&s)); mp = s.hNameMappings; }
        if (mp && mp != (void *)SENT) {
            struct { UINT n; SHNAMEMAPPINGW *m; } *q = mp; const BYTE *z = (const BYTE *)q->m[0].pszNewPath;
            sprintf(o, "count=%u cchOld-length=%d cchNew-length=%d", q->n, (int)(q->m[0].cchOldPath - wcslen(aw)), (int)(q->m[0].cchNewPath - wcslen(bw)));
            if (z[1]) { const char *y = strrchr((const char *)z, '\\'); sprintf(o + strlen(o), " ANSI new=%.60s", y ? y + 1 : (const char *)z); } else { const WCHAR *y = wcsrchr((const WCHAR *)z, '\\'); sprintf(o + strlen(o), " Unicode new=%.60ls", y ? y + 1 : (const WCHAR *)z); }
            SHFreeNameMappings(mp);
        } else strcpy(o, mp ? "untouched" : "NULL");
        g_err = SEED; ROW("aborted=%d mapping=%s", w ? u.fAnyOperationsAborted : s.fAnyOperationsAborted, o);
    }
}
static void grp_inf(int arg)
{
    static const char t[] = "[Version]\r\nSignature=\"$CHICAGO$\"\r\n[A]\r\nk1=1\r\nk2=2\r\n[B]\r\nk3=3\r\n"; static const UINT sc[] = { 1, 2, 3, 4, 100, 0x7FFFFFFF, 0xFFFFFFFF, 1, 1 }, l[] = { 0, 0, 0, 0, 0, 0, 0, 5, 0xFFFFFFFF };
    WCHAR p[MAX_PATH]; HANDLE h; DWORD n, e, z; HINF f; INFCONTEXT c, x, y; int i; LONGLONG r; (void)arg;
    path_in(p, L"t.inf"); h = CreateFileW(p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); WriteFile(h, t, sizeof t - 1, &n, NULL); CloseHandle(h);
    f = SetupOpenInfFileW(p, NULL, INF_STYLE_WIN4, NULL); INFO("opened", "%d", f != INVALID_HANDLE_VALUE); if (f == INVALID_HANDLE_VALUE) return;
    memset(&c, 0, sizeof c); SetupFindFirstLineW(f, L"A", NULL, &c); INFO("context", "Section=%u Line=%u", c.Section, c.Line);
    for (i = 0; i < 9; i++) {
        WCHAR b[40] = L"?"; if (!CASE("SetupFindNextLine.Section_%x_Line_%x", sc[i], l[i])) continue;
        x = c; x.Section = sc[i]; x.Line = l[i]; memset(&y, 0, sizeof y); CALL(SetupFindNextLine(&x, &y)); r = g_ret; e = g_err; z = g_exc;
        if (r && !z) QUIET(SetupGetStringFieldW(&y, 1, b, 40, NULL));
        g_ret = r; g_err = e; g_exc = z; ROW("Section=%u Line=%u value=[%ls]", y.Section, y.Line, b);
    }
    SetupCloseInfFile(f);
}
/* security.c 1014, 1016, 2157, 2161 in their own form */
static void grp_sec(int arg)
{
    static const char *const mn[] = { "event_made_without_a_descriptor", "event_made_with_a_descriptor", "named_event_made_without_a_descriptor", "own_process", "own_thread", "file" }, *const in[] = { "DACL", "DACL_NULL_descriptor", "LABEL_low", "LABEL_absent", "OWNER", "DACL_and_OWNER" };
    int m, i; PSECURITY_DESCRIPTOR d, l, no, own; WCHAR p[MAX_PATH]; (void)arg;
    ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:(A;;GA;;;WD)", 1, &d, NULL); ConvertStringSecurityDescriptorToSecurityDescriptorW(L"S:(ML;;NW;;;LW)", 1, &l, NULL); ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:", 1, &no, NULL); ConvertStringSecurityDescriptorToSecurityDescriptorW(L"O:BAD:(A;;GA;;;WD)", 1, &own, NULL); path_in(p, L"sec.txt");
    for (m = 0; m < 6; m++) for (i = 0; i < 6; i++) {
        SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, FALSE }; HANDLE h; WCHAR *s = NULL; BYTE b[600]; DWORD n, e, z; LONGLONG r; SECURITY_INFORMATION si = i < 2 ? DACL_SECURITY_INFORMATION : i < 4 ? LABEL_SECURITY_INFORMATION : i == 4 ? OWNER_SECURITY_INFORMATION : OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, rd = si & ~(SECURITY_INFORMATION)OWNER_SECURITY_INFORMATION;
        if (!CASE("SetKernelObjectSecurity.%s.%s", mn[m], in[i])) continue;
        sa.lpSecurityDescriptor = d;
        h = m == 0 ? CreateEventW(NULL, TRUE, FALSE, NULL) : m == 1 ? CreateEventW(&sa, TRUE, FALSE, NULL) : m == 2 ? CreateEventW(NULL, TRUE, FALSE, L"q1440_sec_ev") : m == 3 ? OpenProcess(PROCESS_ALL_ACCESS, FALSE, GetCurrentProcessId()) : m == 4 ? OpenThread(THREAD_ALL_ACCESS, FALSE, GetCurrentThreadId()) : CreateFileW(p, GENERIC_ALL | WRITE_DAC | WRITE_OWNER, 7, NULL, CREATE_ALWAYS, 0, NULL);
        CALL(SetKernelObjectSecurity(h, si, i == 0 ? d : i == 1 ? NULL : i == 2 ? l : i == 3 ? no : own)); r = g_ret; e = g_err; z = g_exc;
        if (rd && m != 3 && m != 4 && GetKernelObjectSecurity(h, rd, b, sizeof b, &n)) ConvertSecurityDescriptorToStringSecurityDescriptorW(b, 1, rd, &s, NULL);
        g_ret = r; g_err = e; g_exc = z; ROW("afterwards=[%.120ls]", s ? s : L"-"); LocalFree(s); CloseHandle(h);
    }
}
static const Group groups[] = {
    { "sec", grp_sec, 0, 0, 5000 }, { "safearray", grp_sa, 0, 0, 25000 }, { "spy", grp_spy, 0, 0, 5000 }, { "storage", grp_stg, 0, 0, 15000 }, { "olestream", grp_olestream, 0, 0, 10000 }, { "small", grp_small, 0, 0, 15000 }, { "msxml", grp_msxml, 0, 0, 8000 }, { "shell", grp_shell, 0, 0, 20000 }, { "inf", grp_inf, 0, 0, 5000 },
};
int main(int argc, char **argv) { return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440ole"); }
