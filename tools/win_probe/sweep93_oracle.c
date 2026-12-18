/*
 * sweep93_oracle.c - Sweep Pack 93: ESENT-JET-DB/WebServices-XML-Heap/OLE-TypeLib-ITypeInfo/
 *                    WinRT-HSTRING-RoRuntime/MSCMS-ICC-Transform Fuzzer #59
 *
 * Five stateful domains (200 x 5 = 1,000 steps), completely headless and offline:
 *   1. fuzz.esent_jet_db    (200 steps): esent.dll ESE database lifecycle (JetCreateInstanceW, JetSetSystemParameterW
 *                              on temp dir with recovery off, JetInit, JetBeginSessionW, JetCreateDatabaseW,
 *                              JetCreateTableW, JetAddColumnW, JetCreateIndexW, nested JetBeginTransaction/Commit/
 *                              Rollback, JetPrepareUpdate/SetColumn/Update/Delete, JetMove/MakeKey/Seek/SetIndexRange,
 *                              JetRetrieveColumn, JetGetBookmark/GotoBookmark, JetEscrowUpdate, multi-valued columns)
 *   2. fuzz.ws_xml_heap     (200 steps): webservices.dll offline state machine (WsCreateHeap/WsAlloc/WsGetHeapProperty/
 *                              WsResetHeap/WsFreeHeap, WsCreateError/AddErrorString/GetErrorString/GetSetErrorProperty/
 *                              ResetError, WsCreateXmlBuffer, WsCreateWriter/WsSetOutputToBuffer/WsWriteStartElement/
 *                              Attribute/Xmlns/Chars/Value/EndElement/WriteXmlBufferToBytes, WsCreateReader/SetInput/
 *                              ReadNode/GetReaderNode/ReadToStartElement, WsCreateMessage/Initialize/SetGetRemoveHeader/
 *                              AddressMessage/Envelope, WsCreateChannel property validation)
 *   3. fuzz.ole_typelib_itf (200 steps): oleaut32.dll TypeLib build + save + load + query on temp .tlb
 *                              (CreateTypeLib2, ICreateTypeLib2::CreateTypeInfo, AddFuncDesc/AddVarDesc/AddImplType/
 *                              SetFuncAndParamNames/LayOut/SaveAllChanges -> LoadTypeLibEx -> ITypeLib::GetTypeInfo/
 *                              FindName/IsName/GetLibAttr -> ITypeInfo::GetTypeAttr/GetFuncDesc/GetVarDesc/GetNames/
 *                              GetIDsOfNames/GetRefTypeOfImplType + CreateDispTypeInfo)
 *   4. fuzz.winrt_hstring_ro(200 steps): combase.dll WinRT runtime (RoInitialize, WindowsCreateString/Reference/
 *                              Duplicate/Concat/Substring/Trim/Replace/CompareStringOrdinal/PreallocateStringBuffer/
 *                              Promote/Delete, RoOriginateError/GetRestrictedErrorInfo, RoGetActivationFactory/
 *                              RoActivateInstance on Windows.Foundation.Uri, PropertyValue, Collections.PropertySet,
 *                              MemoryBuffer and Windows.Storage.Streams.DataWriter)
 *   5. fuzz.mscms_icc_xform (200 steps): mscms.dll ICC profiles & color transforms (OpenColorProfileW on system sRGB
 *                              and synthetic in-memory ICC v2 RGB/Gray/invalid profiles, IsColorProfileValid,
 *                              GetColorProfileHeader, GetCountColorProfileElements/GetColorProfileElementTag/
 *                              IsColorProfileTagPresent/GetColorProfileElement/GetColorProfileFromHandle,
 *                              CreateProfileFromLogColorSpaceW, CreateColorTransformW, CreateMultiProfileTransform,
 *                              TranslateColors RGB/XYZ/Lab/CMYK/GRAY/Yxy, TranslateBitmapBits, DeleteColorTransform)
 *
 * Static imports: ONLY kernel32.dll + CRT (everything else via LoadLibraryA/GetProcAddress). Every step reseeds from
 * (domain seed, step) and draws all random inputs before any API call. Domain state lives in statics (longjmp-safe).
 * A missing DLL or export logs "no*" rows so the pack always emits exactly 1,000 rows. Only deterministic fields are
 * logged: never pointers, handles, temp paths, timestamps or uninitialized padding.
 */

#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <oaidl.h>
#include <oleauto.h>
#include <webservices.h>
#include <icm.h>
#include <setjmp.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
static uint64_t g_rng = 1;

static uint64_t rng_next(void)
{
    uint64_t x = g_rng;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    g_rng = x;
    return x * 0x2545F4914F6CDD1DULL;
}

static uint32_t rng_u32(uint32_t bound)
{
    return (uint32_t)(rng_next() % (uint64_t)bound);
}

/* Each step reseeds from (domain seed, step): a result that differs from Windows changes later slot
 * state at most, never the random inputs of later steps. */
static void step_seed(uint64_t dom, int step)
{
    g_rng = dom ^ ((uint64_t)(step + 1) * 0x9E3779B97F4A7C15ULL);
    if (!g_rng) g_rng = 1;
    (void)rng_next();
    (void)rng_next();
}

static void emit(const char *key, const char *val, const char *err, const char *extra)
{
    printf("%s\t%s\t%s\t%s\n", key, val, err, extra);
}

static uint32_t fnv_acc(uint32_t h, const void *p, size_t n)
{
    const unsigned char *b = (const unsigned char *)p;
    for (size_t i = 0; i < n; i++) { h ^= b[i]; h *= 16777619u; }
    return h;
}

static uint32_t afnv(const void *p, size_t n) { return fnv_acc(2166136261u, p, n); }

/* Per-step guard: an exception the API leaves unhandled becomes an "exc:<code>" row instead of ending
 * the pack. Only error-severity system codes are caught. MSVC (the Windows CI build) uses SEH; MinGW
 * uses a first-chance VEH + longjmp limited to the main thread. */
static int step_catch(DWORD c)
{
    return (c & 0xE0000000u) == 0xC0000000u && c != EXCEPTION_STACK_OVERFLOW;
}

static void step_exc(const char *key, DWORD code)
{
    char v[24];
    snprintf(v, sizeof(v), "exc:%08lX", (unsigned long)code);
    emit(key, v, "0", "-");
}

#ifdef _MSC_VER
#define STEP_TRY __try { for (int once_ = 1; once_; once_ = 0) {
#define STEP_END(k) } } __except (step_catch(GetExceptionCode()) ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) \
    { step_exc(k, GetExceptionCode()); }
#else
static volatile LONG g_step_armed;
static volatile DWORD g_step_code;
static DWORD g_main_tid;
static jmp_buf g_step_jb;

static LONG CALLBACK step_veh(EXCEPTION_POINTERS *ep)
{
    DWORD c = ep->ExceptionRecord->ExceptionCode;
    if (!g_step_armed || !step_catch(c) || GetCurrentThreadId() != g_main_tid) return EXCEPTION_CONTINUE_SEARCH;
    g_step_armed = 0;
    g_step_code = c;
    longjmp(g_step_jb, 1);
}
#define STEP_TRY if (setjmp(g_step_jb) == 0) { g_step_armed = 1; for (int once_ = 1; once_; once_ = 0) {
#define STEP_END(k) } g_step_armed = 0; } else step_exc(k, g_step_code);
#endif

/* Typed function pointers are filled through memcpy so no FARPROC cast warnings appear. */
#define LOAD(mod, fn) do { FARPROC fp_ = (mod) ? GetProcAddress((mod), #fn) : NULL; \
                           memcpy(&p_##fn, &fp_, sizeof(fp_)); } while (0)

#define H(x) ((unsigned long)(x))

/* COM calls go through the vtable slot; every slot is pinned against the SDK headers in the pack's checker. */
typedef struct { const void **vtbl; } COM_OBJ;
#define VCALL(o, idx, ty) ((ty)(((COM_OBJ *)(o))->vtbl[(idx)]))
typedef HRESULT (STDMETHODCALLTYPE *PFN_QI)(void *, const GUID *, void **);
typedef ULONG (STDMETHODCALLTYPE *PFN_Release)(void *);
static void com_rel(void *o) { if (o) VCALL(o, 2, PFN_Release)(o); }
static void com_clear(void **o) { com_rel(*o); *o = NULL; }

/* Printable ASCII copy of a wide string (non-ASCII becomes '?'), for names and short values. */
static void w2a(const WCHAR *s, size_t n, char *o, size_t on)
{
    size_t i = 0;
    for (; s && i < n && s[i] && i + 1 < on; i++) o[i] = (s[i] >= 0x20 && s[i] < 0x7F && s[i] != '\t') ? (char)s[i] : '?';
    o[i] = 0;
}

static void hex64(const void *p, char *o, size_t on)
{
    uint64_t x;
    memcpy(&x, p, 8);
    snprintf(o, on, "%08lX%08lX", H(x >> 32), H(x & 0xFFFFFFFFu));
}

typedef void (*SW_STEPFN)(uint32_t, uint32_t, uint32_t, uint32_t, uint32_t, char *, size_t);

/* The pack's only setjmp/__try loop. Step functions are reached through a pointer, so no domain setup is inlined
 * into the frame longjmp returns to. */
static void run_domain(const char *dom, uint64_t seed, uint32_t nops, int ok, const char *stage, SW_STEPFN fn)
{
    for (volatile int step = 0; step < 200; step++) {
        char k[40], v[360];
        snprintf(k, sizeof(k), "fuzz.%s.%03d", dom, step);
        step_seed(seed, step);
        /* volatile: live across setjmp */
        volatile uint32_t op = rng_u32(nops), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536), d = rng_u32(65536);
        STEP_TRY
        if (!ok) { emit(k, stage, "0", "-"); continue; }
        fn(op, a, b, c, d, v, sizeof(v));
        emit(k, v, "0", "-");
        STEP_END(k)
    }
}

/* Temp directory (never logged) and the COM/OLE helpers every COM domain shares, all resolved at run time. */
static WCHAR g_tmp[MAX_PATH];
static HMODULE g_ole32, g_oleaut;
static HRESULT (WINAPI *p_CoInitializeEx)(LPVOID, DWORD);
static void (WINAPI *p_CoUninitialize)(void);
static HRESULT (WINAPI *p_CoCreateInstance)(REFCLSID, LPUNKNOWN, DWORD, REFIID, LPVOID *);
static void (WINAPI *p_CoTaskMemFree)(LPVOID);
static HRESULT (WINAPI *p_PropVariantClear)(PROPVARIANT *);
static HRESULT (WINAPI *p_CreateStreamOnHGlobal)(HGLOBAL, BOOL, LPSTREAM *);
static BSTR (WINAPI *p_SysAllocString)(const OLECHAR *);
static void (WINAPI *p_SysFreeString)(BSTR);
static UINT (WINAPI *p_SysStringLen)(BSTR);

static void common_init(void)
{
    DWORD n = GetTempPathW(MAX_PATH, g_tmp);
    if (!n || n >= MAX_PATH - 40) g_tmp[0] = 0;
    else if (g_tmp[n - 1] != L'\\') { g_tmp[n] = L'\\'; g_tmp[n + 1] = 0; }
    g_ole32 = LoadLibraryA("ole32.dll");
    g_oleaut = LoadLibraryA("oleaut32.dll");
    LOAD(g_ole32, CoInitializeEx); LOAD(g_ole32, CoUninitialize); LOAD(g_ole32, CoCreateInstance); LOAD(g_ole32, CoTaskMemFree);
    LOAD(g_ole32, PropVariantClear); LOAD(g_ole32, CreateStreamOnHGlobal);
    LOAD(g_oleaut, SysAllocString); LOAD(g_oleaut, SysFreeString); LOAD(g_oleaut, SysStringLen);
}

/* g_tmp + name; empty when the temp directory is unknown so callers fail cleanly */
static void tmp_path(WCHAR *o, size_t on, const WCHAR *name)
{
    if (!g_tmp[0]) { o[0] = 0; return; }
    _snwprintf(o, on, L"%ls%ls", g_tmp, name);
    o[on - 1] = 0;
}

/* BSTR -> "len:ascii" (NULL BSTR is "-") */
static void bstr_a(BSTR b, char *o, size_t on)
{
    char t[48];
    if (!b) { snprintf(o, on, "-"); return; }
    w2a(b, 44, t, sizeof(t));
    snprintf(o, on, "%u:%s", p_SysStringLen ? p_SysStringLen(b) : 0u, t);
}

static void bstr_free(BSTR *b)
{
    if (*b && p_SysFreeString) p_SysFreeString(*b);
    *b = NULL;
}

/* =========================================================================
 * 1. fuzz.esent_jet_db: one ESE instance (recovery off, everything under a private temp directory that is never
 *    logged), one session, database sw93.edb with table t1 (id long primary key, name unicode text, blob long binary,
 *    cnt escrow long, tags multi-valued long). Steps nest transactions, insert/replace/delete/seek/move/retrieve,
 *    add columns and indexes, use bookmarks, index ranges and extra cursors. Only JET error codes, key values,
 *    column ids and retrieved data are logged. ESE itself validates every sequence, so no state is tracked for safety.
 * ========================================================================= */
typedef ULONG_PTR E1_PTR;
typedef long E1_ERR;
typedef struct { unsigned long cbStruct, columnid, coltyp; unsigned short wCountry, langid, cp, wCollate; unsigned long cbMax, grbit; } E1_COLDEF;
typedef struct { unsigned long cbStruct, ibLongValue, itagSequence; } E1_SETINFO;
typedef struct { unsigned long cbStruct, ibLongValue, itagSequence, columnidNextTagged; } E1_RETINFO;

static E1_ERR (WINAPI *p_JetCreateInstanceW)(E1_PTR *, const WCHAR *);
static E1_ERR (WINAPI *p_JetSetSystemParameterW)(E1_PTR *, E1_PTR, unsigned long, E1_PTR, const WCHAR *);
static E1_ERR (WINAPI *p_JetGetSystemParameterW)(E1_PTR, E1_PTR, unsigned long, E1_PTR *, WCHAR *, unsigned long);
static E1_ERR (WINAPI *p_JetInit)(E1_PTR *);
static E1_ERR (WINAPI *p_JetTerm2)(E1_PTR, unsigned long);
static E1_ERR (WINAPI *p_JetBeginSessionW)(E1_PTR, E1_PTR *, const WCHAR *, const WCHAR *);
static E1_ERR (WINAPI *p_JetEndSession)(E1_PTR, unsigned long);
static E1_ERR (WINAPI *p_JetCreateDatabaseW)(E1_PTR, const WCHAR *, const WCHAR *, unsigned long *, unsigned long);
static E1_ERR (WINAPI *p_JetCloseDatabase)(E1_PTR, unsigned long, unsigned long);
static E1_ERR (WINAPI *p_JetDetachDatabaseW)(E1_PTR, const WCHAR *);
static E1_ERR (WINAPI *p_JetCreateTableW)(E1_PTR, unsigned long, const WCHAR *, unsigned long, unsigned long, E1_PTR *);
static E1_ERR (WINAPI *p_JetOpenTableW)(E1_PTR, unsigned long, const WCHAR *, const void *, unsigned long, unsigned long, E1_PTR *);
static E1_ERR (WINAPI *p_JetCloseTable)(E1_PTR, E1_PTR);
static E1_ERR (WINAPI *p_JetAddColumnW)(E1_PTR, E1_PTR, const WCHAR *, const E1_COLDEF *, const void *, unsigned long, unsigned long *);
static E1_ERR (WINAPI *p_JetCreateIndexW)(E1_PTR, E1_PTR, const WCHAR *, unsigned long, const WCHAR *, unsigned long, unsigned long);
static E1_ERR (WINAPI *p_JetBeginTransaction)(E1_PTR);
static E1_ERR (WINAPI *p_JetCommitTransaction)(E1_PTR, unsigned long);
static E1_ERR (WINAPI *p_JetRollback)(E1_PTR, unsigned long);
static E1_ERR (WINAPI *p_JetPrepareUpdate)(E1_PTR, E1_PTR, unsigned long);
static E1_ERR (WINAPI *p_JetSetColumn)(E1_PTR, E1_PTR, unsigned long, const void *, unsigned long, unsigned long, E1_SETINFO *);
static E1_ERR (WINAPI *p_JetUpdate)(E1_PTR, E1_PTR, void *, unsigned long, unsigned long *);
static E1_ERR (WINAPI *p_JetDelete)(E1_PTR, E1_PTR);
static E1_ERR (WINAPI *p_JetMove)(E1_PTR, E1_PTR, long, unsigned long);
static E1_ERR (WINAPI *p_JetMakeKey)(E1_PTR, E1_PTR, const void *, unsigned long, unsigned long);
static E1_ERR (WINAPI *p_JetSeek)(E1_PTR, E1_PTR, unsigned long);
static E1_ERR (WINAPI *p_JetSetIndexRange)(E1_PTR, E1_PTR, unsigned long);
static E1_ERR (WINAPI *p_JetRetrieveColumn)(E1_PTR, E1_PTR, unsigned long, void *, unsigned long, unsigned long *, unsigned long, E1_RETINFO *);
static E1_ERR (WINAPI *p_JetSetCurrentIndexW)(E1_PTR, E1_PTR, const WCHAR *);
static E1_ERR (WINAPI *p_JetIndexRecordCount)(E1_PTR, E1_PTR, unsigned long *, unsigned long);
static E1_ERR (WINAPI *p_JetGetBookmark)(E1_PTR, E1_PTR, void *, unsigned long, unsigned long *);
static E1_ERR (WINAPI *p_JetGotoBookmark)(E1_PTR, E1_PTR, void *, unsigned long);
static E1_ERR (WINAPI *p_JetGetTableColumnInfoW)(E1_PTR, E1_PTR, const WCHAR *, void *, unsigned long, unsigned long);
static E1_ERR (WINAPI *p_JetEscrowUpdate)(E1_PTR, E1_PTR, unsigned long, void *, unsigned long, void *, unsigned long, unsigned long *, unsigned long);

#define E1_CUR 3
static struct {
    E1_PTR inst, ses, cur[E1_CUR];
    unsigned long db, c_id, c_name, c_blob, c_cnt, c_tags;
    int inited, sess, dbopen, level;
    BYTE bm[2][64];
    unsigned long bmn[2];
    WCHAR dir[MAX_PATH], dbp[MAX_PATH];
} E1;

static const WCHAR *const kE1Names[8] = {
    L"alpha", L"Beta", L"gamma delta", L"", L"\x00E9t\x00E9", L"zz", L"0123456789abcdefghijklmnopqrstuvwxyz", L"Alpha",
};

static void e1_rmdir(void)
{
    WCHAR pat[MAX_PATH + 4], f[MAX_PATH + 64];
    WIN32_FIND_DATAW fd;
    HANDLE h;
    if (!E1.dir[0]) return;
    _snwprintf(pat, MAX_PATH + 4, L"%ls*", E1.dir);
    pat[MAX_PATH + 3] = 0;
    h = FindFirstFileW(pat, &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
            _snwprintf(f, MAX_PATH + 64, L"%ls%ls", E1.dir, fd.cFileName);
            f[MAX_PATH + 63] = 0;
            DeleteFileW(f);
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    RemoveDirectoryW(E1.dir);
}

/* id of the record under cursor k, or the retrieve error */
static void e1_cur(int k, char *o, size_t on)
{
    long id = 0;
    unsigned long cb = 0;
    E1_ERR e = p_JetRetrieveColumn(E1.ses, E1.cur[k], E1.c_id, &id, sizeof(id), &cb, 0, NULL);
    if (e < 0) snprintf(o, on, "e%ld", e);
    else snprintf(o, on, "%ld/%lu", id, cb);
}

static E1_ERR e1_key(int k, long key)
{
    return p_JetMakeKey(E1.ses, E1.cur[k], &key, sizeof(key), 1 /* JET_bitNewKey */);
}

static E1_ERR e1_seek_eq(int k, long key)
{
    E1_ERR e = p_JetSetCurrentIndexW(E1.ses, E1.cur[k], NULL);
    if (e < 0) return e;
    e = e1_key(k, key);
    return e < 0 ? e : p_JetSeek(E1.ses, E1.cur[k], 1 /* JET_bitSeekEQ */);
}

static void e1_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    int k = (int)(c % E1_CUR);
    char s1[64];
    E1_ERR e, e2, e3, e4;
    if (!E1.cur[k]) k = 0;
    switch (op) {
    case 0: /* nested begin (ESE allows 7 levels) */
        e = p_JetBeginTransaction(E1.ses);
        if (e >= 0) E1.level++;
        snprintf(v, vn, "begin:%ld,L%d", e, E1.level);
        break;
    case 1:
        e = p_JetCommitTransaction(E1.ses, (a & 1) ? 1u /* JET_bitCommitLazyFlush */ : 0u);
        if (e >= 0 && E1.level > 0) E1.level--;
        snprintf(v, vn, "commit:%u:%ld,L%d", a & 1, e, E1.level);
        break;
    case 2: {
        unsigned long g = (a % 4 == 0) ? 1u /* JET_bitRollbackAll */ : 0u;
        e = p_JetRollback(E1.ses, g);
        if (e >= 0) E1.level = g ? 0 : (E1.level > 0 ? E1.level - 1 : 0);
        snprintf(v, vn, "rollback:%lu:%ld,L%d", g, e, E1.level);
        break;
    }
    case 3: case 4: { /* insert (3) or seek + replace (4) */
        long id = (long)(a % 48);
        const WCHAR *nm = kE1Names[b % 8];
        BYTE blob[600];
        unsigned long bn = (d % 4 == 0) ? 0 : (d >> 2) % 600, cb = 0;
        BYTE bm[64];
        for (unsigned long i = 0; i < bn; i++) blob[i] = (BYTE)(i * 7 + id);
        e = 0;
        if (op == 4) e = e1_seek_eq(k, id);
        e2 = e < 0 ? e : p_JetPrepareUpdate(E1.ses, E1.cur[k], op == 3 ? 0u /* JET_prepInsert */ : 2u /* JET_prepReplace */);
        e3 = op == 3 ? p_JetSetColumn(E1.ses, E1.cur[k], E1.c_id, &id, sizeof(id), 0, NULL) : 0;
        e4 = p_JetSetColumn(E1.ses, E1.cur[k], E1.c_name, nm, (unsigned long)(wcslen(nm) * 2), (b & 8) ? 0x20u /* JET_bitSetZeroLength */ : 0u, NULL);
        if (bn) {
            E1_ERR eb = p_JetSetColumn(E1.ses, E1.cur[k], E1.c_blob, blob, bn, (b & 16) ? 1u /* JET_bitSetAppendLV */ : 0u, NULL);
            if (eb < 0) e4 = eb;
        }
        memset(bm, 0, sizeof(bm));
        E1_ERR eu = p_JetUpdate(E1.ses, E1.cur[k], bm, sizeof(bm), &cb);
        if (eu < 0 && (d & 3)) p_JetPrepareUpdate(E1.ses, E1.cur[k], 3 /* JET_prepCancel */);
        snprintf(v, vn, "%s:%d,id%ld,n%u,bl%lu:%ld,%ld,%ld,%ld,u%ld,bm%lu", op == 3 ? "insert" : "replace", k, id, b % 8, bn, e, e2, e3, e4, eu,
                 eu >= 0 ? cb : 0);
        break;
    }
    case 5: {
        long id = (long)(a % 48);
        e = e1_seek_eq(k, id);
        e2 = e < 0 ? e : p_JetDelete(E1.ses, E1.cur[k]);
        snprintf(v, vn, "delete:%d,id%ld:%ld,%ld", k, id, e, e2);
        break;
    }
    case 6: {
        static const unsigned long kSeek[6] = { 1, 2, 4, 8, 0x10, 1 | 0x20 };
        long id = (long)(a % 52);
        e = e1_key(k, id);
        e2 = p_JetSeek(E1.ses, E1.cur[k], kSeek[b % 6]);
        e1_cur(k, s1, sizeof(s1));
        snprintf(v, vn, "seek:%d,id%ld,g%02lX:%ld,%ld,cur%s", k, id, kSeek[b % 6], e, e2, s1);
        break;
    }
    case 7: {
        static const long kMove[6] = { (long)0x80000000L, 0x7FFFFFFFL, 1, -1, 3, -2 };
        long m = kMove[a % 6];
        e = p_JetMove(E1.ses, E1.cur[k], m, 0);
        e1_cur(k, s1, sizeof(s1));
        snprintf(v, vn, "move:%d,m%u:%ld,cur%s", k, a % 6, e, s1);
        break;
    }
    case 8: { /* retrieve name with a short buffer, then the blob at an offset */
        WCHAR nb[40];
        BYTE lb[64];
        unsigned long cap = (a % 41) * 2, cb = 0, cb2 = 0;
        E1_RETINFO ri;
        memset(nb, 0, sizeof(nb));
        memset(lb, 0, sizeof(lb));
        e = p_JetRetrieveColumn(E1.ses, E1.cur[k], E1.c_name, nb, cap > sizeof(nb) ? (unsigned long)sizeof(nb) : cap, &cb, 0, NULL);
        memset(&ri, 0, sizeof(ri));
        ri.cbStruct = sizeof(ri);
        ri.ibLongValue = b % 700;
        ri.itagSequence = 1;
        e2 = p_JetRetrieveColumn(E1.ses, E1.cur[k], E1.c_blob, lb, sizeof(lb), &cb2, 0, &ri);
        w2a(nb, e >= 0 ? (cb < cap ? cb : cap) / 2 : 0, s1, 40);
        {
            unsigned long rem = (e2 >= 0 && cb2 > ri.ibLongValue) ? (cb2 - ri.ibLongValue) : 0u;
            if (rem > sizeof(lb)) rem = (unsigned long)sizeof(lb);
            snprintf(v, vn, "retr:%d,cap%lu,ib%u:%ld,cb%lu,'%s';%ld,cb%lu,h%08lX", k, cap, b % 700, e, cb, s1, e2, cb2,
                     H(rem ? afnv(lb, rem) : 0));
        }
        break;
    }
    case 9: {
        unsigned long n = 0;
        e = p_JetIndexRecordCount(E1.ses, E1.cur[k], &n, (a & 1) ? 5 : 0);
        snprintf(v, vn, "count:%d,max%d:%ld,n%lu", k, (a & 1) ? 5 : 0, e, n);
        break;
    }
    case 10: {
        static const WCHAR *const kIx[6] = { NULL, L"pk", L"ixname", L"ixnope", L"ix2", L"ix3" };
        e = p_JetSetCurrentIndexW(E1.ses, E1.cur[k], kIx[a % 6]);
        e1_cur(k, s1, sizeof(s1));
        snprintf(v, vn, "setix:%d,i%u:%ld,cur%s", k, a % 6, e, s1);
        break;
    }
    case 11: {
        static const unsigned long kTyp[10] = { 4, 10, 9, 12, 8, 1, 5, 7, 2, 3 };
        static const unsigned long kGr[6] = { 0, 2, 1, 4, 0x400 | 2, 1 | 4 };
        WCHAR nm[8];
        E1_COLDEF cd;
        unsigned long cid = 0;
        _snwprintf(nm, 8, L"c%u", a % 6);
        nm[7] = 0;
        memset(&cd, 0, sizeof(cd));
        cd.cbStruct = sizeof(cd);
        cd.coltyp = kTyp[b % 10];
        cd.grbit = kGr[d % 6];
        cd.cp = (cd.coltyp == 10 || cd.coltyp == 12) ? ((d & 64) ? 1252 : 1200) : 0;
        cd.cbMax = (d & 128) ? 16 : 0;
        e = p_JetAddColumnW(E1.ses, E1.cur[k], nm, &cd, NULL, 0, &cid);
        snprintf(v, vn, "addcol:%d,c%u,t%lu,g%03lX,cp%u,mx%lu:%ld,cid%lu", k, a % 6, cd.coltyp, cd.grbit, cd.cp, cd.cbMax, e, e >= 0 ? cid : 0);
        break;
    }
    case 12: {
        static const WCHAR kKey[5][24] = { L"+name\0", L"-id\0+name\0", L"+c0\0", L"+nocol\0", L"+tags\0" };
        static const unsigned long kKeyLen[5] = { 7, 11, 5, 8, 7 }; /* characters including both terminators */
        static const unsigned long kIg[5] = { 0, 1, 8, 1 | 0x20, 2 };
        static const WCHAR *const kNm[3] = { L"ix2", L"ix3", L"ixname" };
        e = p_JetCreateIndexW(E1.ses, E1.cur[k], kNm[a % 3], kIg[b % 5], kKey[d % 5], kKeyLen[d % 5] * 2, 100);
        snprintf(v, vn, "mkix:%d,n%u,g%02lX,k%u:%ld", k, a % 3, kIg[b % 5], d % 5, e);
        break;
    }
    case 13: {
        long delta = (long)(b % 7) - 3, old = 0;
        unsigned long cb = 0;
        e = p_JetEscrowUpdate(E1.ses, E1.cur[k], E1.c_cnt, &delta, sizeof(delta), &old, sizeof(old), &cb, (a & 1) ? 1u /* JET_bitEscrowNoRollback */ : 0u);
        e1_cur(k, s1, sizeof(s1));
        snprintf(v, vn, "escrow:%d,d%ld,nr%u:%ld,old%ld/%lu,cur%s", k, delta, a & 1, e, e >= 0 ? old : 0, e >= 0 ? cb : 0, s1);
        break;
    }
    case 14: {
        int s = (int)(a & 1);
        if (b & 1) {
            unsigned long cb = 0;
            memset(E1.bm[s], 0, sizeof(E1.bm[s]));
            e = p_JetGetBookmark(E1.ses, E1.cur[k], E1.bm[s], sizeof(E1.bm[s]), &cb);
            E1.bmn[s] = e >= 0 ? cb : 0;
            snprintf(v, vn, "getbm:%d,s%d:%ld,cb%lu,h%08lX", k, s, e, E1.bmn[s], H(afnv(E1.bm[s], E1.bmn[s] <= 64 ? E1.bmn[s] : 64)));
        } else {
            e = E1.bmn[s] ? p_JetGotoBookmark(E1.ses, E1.cur[k], E1.bm[s], E1.bmn[s]) : -9999;
            e1_cur(k, s1, sizeof(s1));
            snprintf(v, vn, "gotobm:%d,s%d:%ld,cur%s", k, s, e, s1);
        }
        break;
    }
    case 15: {
        int s = 1 + (int)(a % 2);
        if (E1.cur[s]) {
            e = p_JetCloseTable(E1.ses, E1.cur[s]);
            E1.cur[s] = 0;
            snprintf(v, vn, "close:%d:%ld", s, e);
        } else {
            static const WCHAR *const kT[4] = { L"t1", L"t1", L"tnope", L"T1" };
            static const unsigned long kOg[4] = { 0, 4 /* ReadOnly */, 2 /* DenyRead */, 1 /* DenyWrite */ };
            E1_PTR t = 0;
            e = p_JetOpenTableW(E1.ses, E1.db, kT[b % 4], NULL, 0, kOg[d % 4], &t);
            if (e >= 0) E1.cur[s] = t;
            snprintf(v, vn, "open:%d,t%u,g%lu:%ld", s, b % 4, kOg[d % 4], e);
        }
        break;
    }
    case 16: {
        static const WCHAR *const kC[10] = { L"id", L"name", L"blob", L"cnt", L"tags", L"c0", L"c1", L"c5", L"nope", L"NAME" };
        E1_COLDEF cd;
        memset(&cd, 0, sizeof(cd));
        e = p_JetGetTableColumnInfoW(E1.ses, E1.cur[k], kC[a % 10], &cd, (b & 3) ? (unsigned long)sizeof(cd) : 8u, 0 /* JET_ColInfo */);
        snprintf(v, vn, "colinfo:%d,c%u,cb%d:%ld,cid%lu,t%lu,cp%u,mx%lu,g%03lX", k, a % 10, (b & 3) ? 1 : 0, e, cd.columnid, cd.coltyp, cd.cp, cd.cbMax, cd.grbit);
        break;
    }
    case 17: { /* update protocol misuse */
        long id = 99;
        unsigned long cb = 0;
        switch (a % 4) {
        case 0: e = p_JetSetColumn(E1.ses, E1.cur[k], E1.c_id, &id, sizeof(id), 0, NULL); break;
        case 1: e = p_JetUpdate(E1.ses, E1.cur[k], NULL, 0, &cb); break;
        case 2: e = p_JetPrepareUpdate(E1.ses, E1.cur[k], 3 /* JET_prepCancel */); break;
        default:
            e = p_JetPrepareUpdate(E1.ses, E1.cur[k], 0);
            e2 = p_JetPrepareUpdate(E1.ses, E1.cur[k], 0);
            p_JetPrepareUpdate(E1.ses, E1.cur[k], 3);
            e = e * 100000 + e2;
            break;
        }
        snprintf(v, vn, "misuse:%d,m%u:%ld", k, a % 4, e);
        break;
    }
    case 18: { /* multi-valued tags: replace on the current record, then read back itag 1..4 */
        long vals[3] = { (long)(a % 100), (long)(b % 100), (long)(d % 100) };
        int nv = 1 + (int)(d % 3);
        char t[64];
        size_t tl = 0;
        e = p_JetPrepareUpdate(E1.ses, E1.cur[k], 2);
        e2 = 0;
        for (int i = 0; i < nv && e >= 0; i++) {
            E1_SETINFO si = { sizeof(E1_SETINFO), 0, (a & 1) ? 0u : (unsigned long)(i + 1) };
            E1_ERR x = p_JetSetColumn(E1.ses, E1.cur[k], E1.c_tags, &vals[i], sizeof(long), 0, &si);
            if (x < 0) e2 = x;
        }
        e3 = e >= 0 ? p_JetUpdate(E1.ses, E1.cur[k], NULL, 0, NULL) : e;
        if (e >= 0 && e3 < 0) p_JetPrepareUpdate(E1.ses, E1.cur[k], 3);
        t[0] = 0;
        for (unsigned long it = 1; it <= 4; it++) {
            long x = 0;
            unsigned long cb = 0;
            E1_RETINFO ri = { sizeof(E1_RETINFO), 0, it, 0 };
            E1_ERR er = p_JetRetrieveColumn(E1.ses, E1.cur[k], E1.c_tags, &x, sizeof(x), &cb, 0, &ri);
            tl += (size_t)snprintf(t + tl, sizeof(t) - tl, er ? "%se%ld" : "%s%ld", it > 1 ? "," : "", er ? er : x);
            if (tl >= sizeof(t)) break;
        }
        snprintf(v, vn, "tags:%d,n%d,app%u:%ld,%ld,%ld,[%s]", k, nv, a & 1, e, e2, e3, t);
        break;
    }
    default: { /* index range over the primary index: count the records in [lo, lo + span] */
        long lo = (long)(a % 48), hi = lo + (long)(b % 12);
        int n = 0;
        E1_ERR em = 0;
        e = p_JetSetCurrentIndexW(E1.ses, E1.cur[k], NULL);
        e = e < 0 ? e : e1_key(k, lo);
        e2 = e < 0 ? e : p_JetSeek(E1.ses, E1.cur[k], 8 /* JET_bitSeekGE */);
        e3 = e2 < 0 ? e2 : e1_key(k, hi);
        e4 = e3 < 0 ? e3 : p_JetSetIndexRange(E1.ses, E1.cur[k], (d & 1) ? 3u /* UpperLimit | Inclusive */ : 2u);
        if (e4 >= 0) {
            n = 1;
            while (n < 30 && (em = p_JetMove(E1.ses, E1.cur[k], 1, 0)) >= 0) n++;
        }
        snprintf(v, vn, "range:%d,%ld..%ld,inc%u:%ld,%ld,%ld,n%d,end%ld", k, lo, hi, d & 1, e2, e3, e4, n, em);
        break;
    }
    }
}

static void fuzz_esent_jet_db(void)
{
    const uint64_t seed = 0x9301E5E47DB00001ULL;
    HMODULE m = LoadLibraryA("esent.dll");
    char stage[64] = "nodll";
    int ok = 0;
    memset(&E1, 0, sizeof(E1));
    LOAD(m, JetCreateInstanceW); LOAD(m, JetSetSystemParameterW); LOAD(m, JetGetSystemParameterW); LOAD(m, JetInit); LOAD(m, JetTerm2);
    LOAD(m, JetBeginSessionW); LOAD(m, JetEndSession); LOAD(m, JetCreateDatabaseW); LOAD(m, JetCloseDatabase); LOAD(m, JetDetachDatabaseW);
    LOAD(m, JetCreateTableW); LOAD(m, JetOpenTableW); LOAD(m, JetCloseTable); LOAD(m, JetAddColumnW); LOAD(m, JetCreateIndexW);
    LOAD(m, JetBeginTransaction); LOAD(m, JetCommitTransaction); LOAD(m, JetRollback); LOAD(m, JetPrepareUpdate); LOAD(m, JetSetColumn);
    LOAD(m, JetUpdate); LOAD(m, JetDelete); LOAD(m, JetMove); LOAD(m, JetMakeKey); LOAD(m, JetSeek); LOAD(m, JetSetIndexRange);
    LOAD(m, JetRetrieveColumn); LOAD(m, JetSetCurrentIndexW); LOAD(m, JetIndexRecordCount); LOAD(m, JetGetBookmark); LOAD(m, JetGotoBookmark);
    LOAD(m, JetGetTableColumnInfoW); LOAD(m, JetEscrowUpdate);
    if (m && p_JetCreateInstanceW && p_JetSetSystemParameterW && p_JetGetSystemParameterW && p_JetInit && p_JetTerm2 && p_JetBeginSessionW &&
        p_JetEndSession && p_JetCreateDatabaseW && p_JetCloseDatabase && p_JetDetachDatabaseW && p_JetCreateTableW && p_JetOpenTableW &&
        p_JetCloseTable && p_JetAddColumnW && p_JetCreateIndexW && p_JetBeginTransaction && p_JetCommitTransaction && p_JetRollback &&
        p_JetPrepareUpdate && p_JetSetColumn && p_JetUpdate && p_JetDelete && p_JetMove && p_JetMakeKey && p_JetSeek && p_JetSetIndexRange &&
        p_JetRetrieveColumn && p_JetSetCurrentIndexW && p_JetIndexRecordCount && p_JetGetBookmark && p_JetGotoBookmark &&
        p_JetGetTableColumnInfoW && p_JetEscrowUpdate && g_tmp[0]) {
        E1_ERR e;
        E1_PTR t = 0;
        tmp_path(E1.dir, MAX_PATH, L"sw93_ese\\");
        _snwprintf(E1.dbp, MAX_PATH, L"%lssw93.edb", E1.dir);
        E1.dbp[MAX_PATH - 1] = 0;
        e1_rmdir();
        CreateDirectoryW(E1.dir, NULL);
        snprintf(stage, sizeof(stage), "noinst");
        if ((e = p_JetCreateInstanceW(&E1.inst, L"sw93ese")) >= 0) {
            E1.inited = 1;
            p_JetSetSystemParameterW(&E1.inst, 0, 0 /* SystemPath */, 0, E1.dir);
            p_JetSetSystemParameterW(&E1.inst, 0, 1 /* TempPath */, 0, E1.dir);
            p_JetSetSystemParameterW(&E1.inst, 0, 2 /* LogFilePath */, 0, E1.dir);
            p_JetSetSystemParameterW(&E1.inst, 0, 3 /* BaseName */, 0, L"sw9");
            p_JetSetSystemParameterW(&E1.inst, 0, 34 /* Recovery */, 0, L"Off");
            p_JetSetSystemParameterW(&E1.inst, 0, 50 /* NoInformationEvent */, 1, NULL);
            p_JetSetSystemParameterW(&E1.inst, 0, 100 /* CreatePathIfNotExist */, 1, NULL);
            e = p_JetInit(&E1.inst);
            snprintf(stage, sizeof(stage), "noinit:%ld", e);
            if (e >= 0) e = p_JetBeginSessionW(E1.inst, &E1.ses, L"", L"");
            if (e >= 0) E1.sess = 1;
            if (e >= 0) e = p_JetCreateDatabaseW(E1.ses, E1.dbp, NULL, &E1.db, 0x200 /* JET_bitDbOverwriteExisting */);
            if (e >= 0) E1.dbopen = 1;
            if (e >= 0) e = p_JetBeginTransaction(E1.ses);
            if (e >= 0) e = p_JetCreateTableW(E1.ses, E1.db, L"t1", 0, 100, &t);
            if (e >= 0) {
                E1_COLDEF cd;
                long zero = 0;
                memset(&cd, 0, sizeof(cd));
                cd.cbStruct = sizeof(cd);
                cd.coltyp = 4; cd.grbit = 1 | 4; /* fixed, not null */
                e = p_JetAddColumnW(E1.ses, t, L"id", &cd, NULL, 0, &E1.c_id);
                cd.coltyp = 10; cd.grbit = 0; cd.cp = 1200; cd.cbMax = 64;
                if (e >= 0) e = p_JetAddColumnW(E1.ses, t, L"name", &cd, NULL, 0, &E1.c_name);
                cd.coltyp = 11; cd.grbit = 2; cd.cp = 0; cd.cbMax = 0;
                if (e >= 0) e = p_JetAddColumnW(E1.ses, t, L"blob", &cd, NULL, 0, &E1.c_blob);
                cd.coltyp = 4; cd.grbit = 1 | 0x800; /* fixed, escrow */
                if (e >= 0) e = p_JetAddColumnW(E1.ses, t, L"cnt", &cd, &zero, sizeof(zero), &E1.c_cnt);
                cd.coltyp = 4; cd.grbit = 2 | 0x400; /* tagged, multi-valued */
                if (e >= 0) e = p_JetAddColumnW(E1.ses, t, L"tags", &cd, NULL, 0, &E1.c_tags);
                /* padded so a reader that takes cbKey as characters stays inside the array */
                static const WCHAR kPk[16] = L"+id\0", kIxName[16] = L"+name\0";
                if (e >= 0) e = p_JetCreateIndexW(E1.ses, t, L"pk", 2 /* Primary */, kPk, 5 * 2, 100);
                if (e >= 0) e = p_JetCreateIndexW(E1.ses, t, L"ixname", 8 /* IgnoreNull */, kIxName, 7 * 2, 100);
                p_JetCloseTable(E1.ses, t);
            }
            if (e >= 0) e = p_JetCommitTransaction(E1.ses, 0);
            else p_JetRollback(E1.ses, 1);
            if (e >= 0) e = p_JetOpenTableW(E1.ses, E1.db, L"t1", NULL, 0, 0, &E1.cur[0]);
            if (e >= 0) ok = 1;
            else if (E1.sess) snprintf(stage, sizeof(stage), "nodb:%ld", e);
        }
    }
    run_domain("esent_jet_db", seed, 20, ok, stage, e1_step);
    if (E1.sess) {
        for (int i = 0; i < 8 && p_JetRollback(E1.ses, 1) >= 0; i++) {}
        for (int i = E1_CUR - 1; i >= 0; i--) if (E1.cur[i]) p_JetCloseTable(E1.ses, E1.cur[i]);
        if (E1.dbopen) { p_JetCloseDatabase(E1.ses, E1.db, 0); p_JetDetachDatabaseW(E1.ses, E1.dbp); }
        p_JetEndSession(E1.ses, 0);
    }
    if (E1.inited) p_JetTerm2(E1.inst, 1 /* JET_bitTermComplete */);
    e1_rmdir();
}

/* =========================================================================
 * 2. fuzz.ws_xml_heap: webservices.dll offline objects. Two scratch heaps (WsAlloc quotas, properties, reset), one
 *    WS_ERROR (strings, properties), one XML writer on an XML buffer in a private heap (elements, attributes, xmlns,
 *    chars, typed values; serialized through a second writer), one reader over a snapshot of those bytes or fixed
 *    documents, two messages (create/initialize/headers/address/envelope, envelopes only for blank messages so no
 *    random MessageID is ever hashed) and channel creation/property checks without opening anything.
 * ========================================================================= */
static HRESULT (WINAPI *p_WsCreateHeap)(SIZE_T, SIZE_T, const WS_HEAP_PROPERTY *, ULONG, WS_HEAP **, WS_ERROR *);
static HRESULT (WINAPI *p_WsAlloc)(WS_HEAP *, SIZE_T, void **, WS_ERROR *);
static HRESULT (WINAPI *p_WsGetHeapProperty)(WS_HEAP *, WS_HEAP_PROPERTY_ID, void *, ULONG, WS_ERROR *);
static HRESULT (WINAPI *p_WsResetHeap)(WS_HEAP *, WS_ERROR *);
static void (WINAPI *p_WsFreeHeap)(WS_HEAP *);
static HRESULT (WINAPI *p_WsCreateError)(const WS_ERROR_PROPERTY *, ULONG, WS_ERROR **);
static HRESULT (WINAPI *p_WsAddErrorString)(WS_ERROR *, const WS_STRING *);
static HRESULT (WINAPI *p_WsGetErrorString)(WS_ERROR *, ULONG, WS_STRING *);
static HRESULT (WINAPI *p_WsGetErrorProperty)(WS_ERROR *, WS_ERROR_PROPERTY_ID, void *, ULONG);
static HRESULT (WINAPI *p_WsSetErrorProperty)(WS_ERROR *, WS_ERROR_PROPERTY_ID, const void *, ULONG);
static HRESULT (WINAPI *p_WsResetError)(WS_ERROR *);
static void (WINAPI *p_WsFreeError)(WS_ERROR *);
static HRESULT (WINAPI *p_WsCreateXmlBuffer)(WS_HEAP *, const WS_XML_BUFFER_PROPERTY *, ULONG, WS_XML_BUFFER **, WS_ERROR *);
static HRESULT (WINAPI *p_WsCreateWriter)(const WS_XML_WRITER_PROPERTY *, ULONG, WS_XML_WRITER **, WS_ERROR *);
static void (WINAPI *p_WsFreeWriter)(WS_XML_WRITER *);
static HRESULT (WINAPI *p_WsSetOutputToBuffer)(WS_XML_WRITER *, WS_XML_BUFFER *, const WS_XML_WRITER_PROPERTY *, ULONG, WS_ERROR *);
static HRESULT (WINAPI *p_WsWriteStartElement)(WS_XML_WRITER *, const WS_XML_STRING *, const WS_XML_STRING *, const WS_XML_STRING *, WS_ERROR *);
static HRESULT (WINAPI *p_WsWriteEndElement)(WS_XML_WRITER *, WS_ERROR *);
static HRESULT (WINAPI *p_WsWriteChars)(WS_XML_WRITER *, const WCHAR *, ULONG, WS_ERROR *);
static HRESULT (WINAPI *p_WsWriteStartAttribute)(WS_XML_WRITER *, const WS_XML_STRING *, const WS_XML_STRING *, const WS_XML_STRING *, BOOL, WS_ERROR *);
static HRESULT (WINAPI *p_WsWriteEndAttribute)(WS_XML_WRITER *, WS_ERROR *);
static HRESULT (WINAPI *p_WsWriteXmlnsAttribute)(WS_XML_WRITER *, const WS_XML_STRING *, const WS_XML_STRING *, BOOL, WS_ERROR *);
static HRESULT (WINAPI *p_WsWriteValue)(WS_XML_WRITER *, WS_VALUE_TYPE, const void *, ULONG, WS_ERROR *);
static HRESULT (WINAPI *p_WsWriteXmlBufferToBytes)(WS_XML_WRITER *, WS_XML_BUFFER *, const WS_XML_WRITER_ENCODING *, const WS_XML_WRITER_PROPERTY *, ULONG,
                                                   WS_HEAP *, void **, ULONG *, WS_ERROR *);
static HRESULT (WINAPI *p_WsCreateReader)(const WS_XML_READER_PROPERTY *, ULONG, WS_XML_READER **, WS_ERROR *);
static void (WINAPI *p_WsFreeReader)(WS_XML_READER *);
static HRESULT (WINAPI *p_WsSetInput)(WS_XML_READER *, const WS_XML_READER_ENCODING *, const WS_XML_READER_INPUT *, const WS_XML_READER_PROPERTY *, ULONG, WS_ERROR *);
static HRESULT (WINAPI *p_WsReadNode)(WS_XML_READER *, WS_ERROR *);
static HRESULT (WINAPI *p_WsGetReaderNode)(WS_XML_READER *, const WS_XML_NODE **, WS_ERROR *);
static HRESULT (WINAPI *p_WsReadToStartElement)(WS_XML_READER *, const WS_XML_STRING *, const WS_XML_STRING *, BOOL *, WS_ERROR *);
static HRESULT (WINAPI *p_WsReadStartElement)(WS_XML_READER *, WS_ERROR *);
static HRESULT (WINAPI *p_WsReadEndElement)(WS_XML_READER *, WS_ERROR *);
static HRESULT (WINAPI *p_WsCreateMessage)(WS_ENVELOPE_VERSION, WS_ADDRESSING_VERSION, const WS_MESSAGE_PROPERTY *, ULONG, WS_MESSAGE **, WS_ERROR *);
static void (WINAPI *p_WsFreeMessage)(WS_MESSAGE *);
static HRESULT (WINAPI *p_WsInitializeMessage)(WS_MESSAGE *, WS_MESSAGE_INITIALIZATION, WS_MESSAGE *, WS_ERROR *);
static HRESULT (WINAPI *p_WsSetHeader)(WS_MESSAGE *, WS_HEADER_TYPE, WS_TYPE, WS_WRITE_OPTION, const void *, ULONG, WS_ERROR *);
static HRESULT (WINAPI *p_WsGetHeader)(WS_MESSAGE *, WS_HEADER_TYPE, WS_TYPE, WS_READ_OPTION, WS_HEAP *, void *, ULONG, WS_ERROR *);
static HRESULT (WINAPI *p_WsRemoveHeader)(WS_MESSAGE *, WS_HEADER_TYPE, WS_ERROR *);
static HRESULT (WINAPI *p_WsAddressMessage)(WS_MESSAGE *, const WS_ENDPOINT_ADDRESS *, WS_ERROR *);
static HRESULT (WINAPI *p_WsGetMessageProperty)(WS_MESSAGE *, WS_MESSAGE_PROPERTY_ID, void *, ULONG, WS_ERROR *);
static HRESULT (WINAPI *p_WsResetMessage)(WS_MESSAGE *, WS_ERROR *);
static HRESULT (WINAPI *p_WsWriteEnvelopeStart)(WS_MESSAGE *, WS_XML_WRITER *, WS_MESSAGE_DONE_CALLBACK, void *, WS_ERROR *);
static HRESULT (WINAPI *p_WsWriteEnvelopeEnd)(WS_MESSAGE *, WS_ERROR *);
static HRESULT (WINAPI *p_WsCreateChannel)(WS_CHANNEL_TYPE, WS_CHANNEL_BINDING, const WS_CHANNEL_PROPERTY *, ULONG, const WS_SECURITY_DESCRIPTION *, WS_CHANNEL **,
                                           WS_ERROR *);
static HRESULT (WINAPI *p_WsGetChannelProperty)(WS_CHANNEL *, WS_CHANNEL_PROPERTY_ID, void *, ULONG, WS_ERROR *);
static void (WINAPI *p_WsFreeChannel)(WS_CHANNEL *);

static struct {
    WS_HEAP *h[2], *hx, *hy;
    WS_ERROR *err;
    WS_XML_BUFFER *xb, *xb2;
    WS_XML_WRITER *w, *w2;
    WS_XML_READER *r;
    WS_MESSAGE *m[2];
    int mtaint[2]; /* message carries a generated MessageID: never serialize it */
    BYTE rb[2048];  /* reader input snapshot */
} W2;

/* padded so even a reader that over-reads by a factor of two stays inside the array */
static const char kW2Names[8][16] = { "a", "root", "item", "x-y", "1bad", "", "p:q", "Envelope" };
static const char kW2Ns[4][40] = { "", "urn:sw93", "http://www.w3.org/2000/xmlns/", "http://www.w3.org/2003/05/soap-envelope" };
static const char kW2Pfx[4][8] = { "", "p", "xmlns", "s" };
static const char *const kW2Docs[8] = {
    "<a><b>t</b></a>", "<a><b></a>", "<?xml version='1.0' encoding='utf-8'?><r x='1' x='2'/>", "<r>&bogus;</r>",
    "<r xmlns:p='urn:p'><p:q k='v'>1&amp;2</p:q></r>", "plain text", "<r><![CDATA[x<y]]><!--c--></r>", "<r a='&#x1;'>&#xD800;</r>",
};

static void w2_xs(WS_XML_STRING *s, const char *t)
{
    memset(s, 0, sizeof(*s));
    s->length = (ULONG)strlen(t);
    s->bytes = (BYTE *)(uintptr_t)t;
}

/* printable copy of UTF-8 bytes */
static void w2_bytes(const BYTE *p, ULONG n, char *o, size_t on)
{
    size_t i = 0;
    for (; p && i < n && i + 1 < on; i++) o[i] = (p[i] >= 0x20 && p[i] < 0x7F && p[i] != '\t') ? (char)p[i] : '?';
    o[i] = 0;
}

static void w2_node(const WS_XML_NODE *n, char *o, size_t on)
{
    char a[24], b[24];
    if (!n) { snprintf(o, on, "null"); return; }
    if (n->nodeType == WS_XML_NODE_TYPE_ELEMENT) {
        const WS_XML_ELEMENT_NODE *e = (const WS_XML_ELEMENT_NODE *)n;
        w2_bytes(e->localName ? e->localName->bytes : NULL, e->localName ? e->localName->length : 0, a, sizeof(a));
        w2_bytes(e->ns ? e->ns->bytes : NULL, e->ns ? e->ns->length : 0, b, sizeof(b));
        snprintf(o, on, "E(%s,%s,a%lu)", a, b, H(e->attributeCount));
    } else if (n->nodeType == WS_XML_NODE_TYPE_TEXT) {
        const WS_XML_TEXT_NODE *t = (const WS_XML_TEXT_NODE *)n;
        if (t->text && t->text->textType == WS_XML_TEXT_TYPE_UTF8) {
            const WS_XML_UTF8_TEXT *u = (const WS_XML_UTF8_TEXT *)t->text;
            w2_bytes(u->value.bytes, u->value.length, a, sizeof(a));
            snprintf(o, on, "T8(%lu:%s)", H(u->value.length), a);
        } else snprintf(o, on, "T%d", t->text ? (int)t->text->textType : -1);
    } else if (n->nodeType == WS_XML_NODE_TYPE_COMMENT) {
        const WS_XML_COMMENT_NODE *c = (const WS_XML_COMMENT_NODE *)n;
        w2_bytes(c->value.bytes, c->value.length, a, sizeof(a));
        snprintf(o, on, "C(%s)", a);
    } else snprintf(o, on, "N%d", (int)n->nodeType);
}

/* serialize xb through the second writer into heap hp: "hr,n,hash,'prefix'" */
static void w2_dump(WS_XML_BUFFER *xb, WS_HEAP *hp, int cs, char *o, size_t on)
{
    WS_XML_WRITER_TEXT_ENCODING enc;
    void *bytes = NULL;
    ULONG n = 0;
    char t[72];
    memset(&enc, 0, sizeof(enc));
    enc.encoding.encodingType = WS_XML_WRITER_ENCODING_TYPE_TEXT;
    enc.charSet = cs ? WS_CHARSET_UTF16LE : WS_CHARSET_UTF8;
    HRESULT hr = p_WsWriteXmlBufferToBytes(W2.w2, xb, &enc.encoding, NULL, 0, hp, &bytes, &n, W2.err);
    if (FAILED(hr)) bytes = NULL, n = 0;
    w2_bytes((const BYTE *)bytes, cs ? 0 : (n < 64 ? n : 64), t, sizeof(t));
    snprintf(o, on, "%08lX,n%lu,h%08lX,'%s'", H(hr), H(n), H(bytes ? afnv(bytes, n) : 0), t);
}

static void w2_set_input(const void *p, ULONG n, char *o, size_t on)
{
    WS_XML_READER_TEXT_ENCODING enc;
    WS_XML_READER_BUFFER_INPUT in;
    memset(&enc, 0, sizeof(enc));
    memset(&in, 0, sizeof(in));
    if (n > sizeof(W2.rb)) n = sizeof(W2.rb);
    memcpy(W2.rb, p, n);
    enc.encoding.encodingType = WS_XML_READER_ENCODING_TYPE_TEXT;
    enc.charSet = WS_CHARSET_AUTO;
    in.input.inputType = WS_XML_READER_INPUT_TYPE_BUFFER;
    in.encodedData = W2.rb;
    in.encodedDataSize = n;
    snprintf(o, on, "%08lX", H(p_WsSetInput(W2.r, &enc.encoding, &in.input, NULL, 0, W2.err)));
}

static void w2_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    int k = (int)(c & 1);
    char s1[200], s2[64];
    WS_XML_STRING px, ln, ns;
    HRESULT hr, hr2;
    w2_xs(&px, kW2Pfx[a % 4]);
    w2_xs(&ln, kW2Names[b % 8]);
    w2_xs(&ns, kW2Ns[d % 4]);
    switch (op) {
    case 0: { /* recreate a scratch heap */
        static const SIZE_T kMax[4] = { 256, 4096, 65536, 1 << 20 };
        WS_HEAP *h = NULL;
        hr = p_WsCreateHeap(kMax[a % 4], (b & 1) ? 0 : 512, NULL, 0, &h, W2.err);
        if (SUCCEEDED(hr)) { if (W2.h[k]) p_WsFreeHeap(W2.h[k]); W2.h[k] = h; }
        snprintf(v, vn, "heap:%d,mx%lu,tr%d:%08lX", k, H(kMax[a % 4]), (b & 1) ? 0 : 512, H(hr));
        break;
    }
    case 1: {
        static const SIZE_T kSz[6] = { 0, 1, 100, 1000, 5000, 70000 };
        void *p = NULL;
        SIZE_T req = 0;
        hr = p_WsAlloc(W2.h[k], kSz[a % 6], &p, W2.err);
        hr2 = p_WsGetHeapProperty(W2.h[k], WS_HEAP_PROPERTY_REQUESTED_SIZE, &req, sizeof(req), W2.err);
        if (SUCCEEDED(hr) && p && kSz[a % 6]) memset(p, 0x5A, kSz[a % 6]);
        snprintf(v, vn, "alloc:%d,%lu:%08lX,p%d,req%08lX/%lu", k, H(kSz[a % 6]), H(hr), p != NULL, H(hr2), H(req));
        break;
    }
    case 2: {
        SIZE_T val = 0;
        ULONG sz = (b & 3) ? (ULONG)sizeof(SIZE_T) : 2;
        int id = (int)(a % 5);
        hr = p_WsGetHeapProperty(W2.h[k], (WS_HEAP_PROPERTY_ID)id, &val, sz, W2.err);
        /* the actual size depends on the allocator's chunking: only whether it is non-zero */
        snprintf(v, vn, "heapprop:%d,id%d,sz%lu:%08lX,%lu", k, id, H(sz), H(hr), H(id == 3 ? (val != 0) : val));
        break;
    }
    case 3:
        hr = p_WsResetHeap(W2.h[k], (b & 1) ? W2.err : NULL);
        snprintf(v, vn, "heapreset:%d:%08lX", k, H(hr));
        break;
    case 4: { /* error strings */
        static const WCHAR *const kS[4] = { L"first", L"second string", L"", L"\x00FCml" };
        WS_STRING s = { (ULONG)wcslen(kS[a % 4]), (WCHAR *)(uintptr_t)kS[a % 4] }, g = { 0, NULL };
        ULONG cnt = 0;
        hr = (b & 3) ? p_WsAddErrorString(W2.err, &s) : S_OK;
        hr2 = p_WsGetErrorProperty(W2.err, WS_ERROR_PROPERTY_STRING_COUNT, &cnt, sizeof(cnt));
        HRESULT hr3 = p_WsGetErrorString(W2.err, d % 4, &g);
        w2a(SUCCEEDED(hr3) ? g.chars : NULL, g.length, s2, 40);
        snprintf(v, vn, "errstr:%u,add%d:%08lX,cnt%08lX/%lu,get%u:%08lX/%lu'%s'", a % 4, (b & 3) != 0, H(hr), H(hr2), H(cnt), d % 4, H(hr3),
                 H(SUCCEEDED(hr3) ? g.length : 0), s2);
        break;
    }
    case 5: { /* error properties / reset */
        ULONG val = 0, sz = (b & 3) ? 4 : 2;
        int id = (int)(a % 4);
        if (d % 5 == 0) {
            LANGID lid = (LANGID)((b & 4) ? 0x407 : 0x409);
            hr = p_WsSetErrorProperty(W2.err, WS_ERROR_PROPERTY_LANGID, &lid, sizeof(lid));
            snprintf(v, vn, "errsetlang:%04X:%08lX", lid, H(hr));
        } else if (d % 5 == 1) {
            hr = p_WsResetError(W2.err);
            snprintf(v, vn, "errreset:%08lX", H(hr));
        } else {
            hr = p_WsGetErrorProperty(W2.err, (WS_ERROR_PROPERTY_ID)id, &val, sz);
            snprintf(v, vn, "errprop:id%d,sz%lu:%08lX,%08lX", id, H(sz), H(hr), H(val));
        }
        break;
    }
    case 6:
        hr = p_WsWriteStartElement(W2.w, (a & 4) ? &px : NULL, &ln, &ns, W2.err);
        snprintf(v, vn, "wstart:p%u,n%u,ns%u:%08lX", (a & 4) ? a % 4 : 9, b % 8, d % 4, H(hr));
        break;
    case 7: {
        static const WCHAR *const kV[4] = { L"v", L"a\"b'<&>", L"", L"\x00E9\xD83D\xDE00" };
        hr = p_WsWriteStartAttribute(W2.w, (a & 4) ? &px : NULL, &ln, &ns, (BOOL)(c & 2), W2.err);
        hr2 = p_WsWriteChars(W2.w, kV[d % 4], (ULONG)wcslen(kV[d % 4]), W2.err);
        HRESULT hr3 = p_WsWriteEndAttribute(W2.w, W2.err);
        snprintf(v, vn, "wattr:p%u,n%u,ns%u,q%u,v%u:%08lX,%08lX,%08lX", (a & 4) ? a % 4 : 9, b % 8, d % 4, (c & 2) != 0, d % 4, H(hr), H(hr2), H(hr3));
        break;
    }
    case 8: {
        static const WCHAR *const kT[5] = { L"text", L"<&>]]>", L"", L"\xD800" L"x", L"line1\r\nline2\t" };
        hr = p_WsWriteChars(W2.w, kT[a % 5], (ULONG)wcslen(kT[a % 5]), W2.err);
        snprintf(v, vn, "wchars:%u:%08lX", a % 5, H(hr));
        break;
    }
    case 9: { /* typed values with exact or wrong sizes */
        union { BOOL bo; INT32 i32; INT64 i64; UINT64 u64; double dbl; float flt; BYTE raw[16]; } val;
        static const int kT[6] = { WS_BOOL_VALUE_TYPE, WS_INT32_VALUE_TYPE, WS_INT64_VALUE_TYPE, WS_UINT64_VALUE_TYPE, WS_DOUBLE_VALUE_TYPE, WS_FLOAT_VALUE_TYPE };
        static const ULONG kSz[6] = { sizeof(BOOL), 4, 8, 8, 8, 4 };
        static const double kD[4] = { 1.5, -0.0, 1e300, 0.1 };
        int t = (int)(a % 6);
        memset(&val, 0, sizeof(val));
        switch (t) {
        case 0: val.bo = (BOOL)(b & 1); break;
        case 1: val.i32 = (INT32)(b * 40503u) - 0x7FFF; break;
        case 2: val.i64 = -(INT64)b * 1000000007LL; break;
        case 3: val.u64 = 0xFFFFFFFFFFFFFFFFULL - b; break;
        case 4: val.dbl = (b & 4) ? kD[b % 4] * 3.0 : kD[b % 4]; break;
        default: val.flt = (float)(b % 1000) / 8.0f; break;
        }
        ULONG sz = (d % 4) ? kSz[t] : kSz[t] + 1;
        hr = p_WsWriteValue(W2.w, (WS_VALUE_TYPE)kT[t], &val, sz, W2.err);
        snprintf(v, vn, "wvalue:t%d,sz%lu:%08lX", kT[t], H(sz), H(hr));
        break;
    }
    case 10:
        hr = p_WsWriteEndElement(W2.w, W2.err);
        snprintf(v, vn, "wend:%08lX", H(hr));
        break;
    case 11:
        hr = p_WsWriteXmlnsAttribute(W2.w, (a & 4) ? &px : NULL, &ns, (BOOL)(c & 2), W2.err);
        snprintf(v, vn, "wxmlns:p%u,ns%u:%08lX", (a & 4) ? a % 4 : 9, d % 4, H(hr));
        break;
    case 12:
        w2_dump(W2.xb, W2.h[k], (int)(a & 1), s1, sizeof(s1));
        snprintf(v, vn, "dump:%d,cs%u:%s", k, a & 1, s1);
        break;
    case 13: { /* new reader input: snapshot of the writer's buffer or a fixed document */
        if (a & 1) {
            WS_XML_WRITER_TEXT_ENCODING enc;
            void *bytes = NULL;
            ULONG n = 0;
            memset(&enc, 0, sizeof(enc));
            enc.encoding.encodingType = WS_XML_WRITER_ENCODING_TYPE_TEXT;
            enc.charSet = WS_CHARSET_UTF8;
            hr = p_WsWriteXmlBufferToBytes(W2.w2, W2.xb, &enc.encoding, NULL, 0, W2.h[1], &bytes, &n, W2.err);
            if (FAILED(hr)) bytes = NULL, n = 0;
            w2_set_input(bytes ? bytes : "", n, s2, sizeof(s2));
            snprintf(v, vn, "rinput:buf:%08lX,n%lu,%s", H(hr), H(n), s2);
        } else {
            const char *doc = kW2Docs[b % 8];
            w2_set_input(doc, (ULONG)strlen(doc), s2, sizeof(s2));
            snprintf(v, vn, "rinput:doc%u:%s", b % 8, s2);
        }
        break;
    }
    case 14: { /* read 1..4 nodes */
        size_t l = 0;
        int n = 1 + (int)(a % 4);
        for (int i = 0; i < n; i++) {
            const WS_XML_NODE *node = NULL;
            hr = p_WsReadNode(W2.r, W2.err);
            hr2 = p_WsGetReaderNode(W2.r, &node, W2.err);
            w2_node(SUCCEEDED(hr2) ? node : NULL, s2, sizeof(s2));
            l += (size_t)snprintf(v + l, vn - l, "%s%08lX:%s", i ? ";" : "read:", H(hr), s2);
            if (l >= vn || FAILED(hr)) break;
        }
        break;
    }
    case 15: {
        BOOL found = -1;
        const WS_XML_NODE *node = NULL;
        switch (a % 3) {
        case 0: hr = p_WsReadToStartElement(W2.r, (d & 1) ? &ln : NULL, (d & 2) ? &ns : NULL, &found, W2.err); break;
        case 1: hr = p_WsReadStartElement(W2.r, W2.err); break;
        default: hr = p_WsReadEndElement(W2.r, W2.err); break;
        }
        hr2 = p_WsGetReaderNode(W2.r, &node, W2.err);
        w2_node(SUCCEEDED(hr2) ? node : NULL, s2, sizeof(s2));
        snprintf(v, vn, "rnav:%u,n%u/%u:%08lX,f%d,%s", a % 3, (d & 1) ? b % 8 : 9, (d & 2) ? d % 4 : 9, H(hr), (int)found, s2);
        break;
    }
    case 16: { /* create / free message */
        if (W2.m[k] && (a & 1)) {
            p_WsFreeMessage(W2.m[k]);
            W2.m[k] = NULL;
            snprintf(v, vn, "msgfree:%d", k);
        } else {
            WS_MESSAGE *m = NULL;
            int ev = 1 + (int)(b % 3), av = 1 + (int)(d % 3);
            hr = p_WsCreateMessage((WS_ENVELOPE_VERSION)ev, (WS_ADDRESSING_VERSION)av, NULL, 0, &m, W2.err);
            if (SUCCEEDED(hr)) { if (W2.m[k]) p_WsFreeMessage(W2.m[k]); W2.m[k] = m; W2.mtaint[k] = 0; }
            snprintf(v, vn, "msgnew:%d,e%d,a%d:%08lX", k, ev, av, H(hr));
        }
        break;
    }
    case 17: {
        int init = (int)(a % 5);
        if (!W2.m[k]) { snprintf(v, vn, "msginit:%d:nomsg", k); break; }
        hr = p_WsInitializeMessage(W2.m[k], (WS_MESSAGE_INITIALIZATION)init, (b & 1) ? W2.m[k ^ 1] : NULL, W2.err);
        if (SUCCEEDED(hr) && init) W2.mtaint[k] = 1;
        snprintf(v, vn, "msginit:%d,i%d,src%d:%08lX", k, init, (b & 1) && W2.m[k ^ 1], H(hr));
        break;
    }
    case 18: {
        static const char kAct[3][40] = { "urn:sw93/act", "", "http://example.invalid/op" };
        WS_XML_STRING act, got;
        if (!W2.m[k]) { snprintf(v, vn, "msghdr:%d:nomsg", k); break; }
        w2_xs(&act, kAct[b % 3]);
        switch (a % 4) {
        case 0: hr = p_WsSetHeader(W2.m[k], WS_ACTION_HEADER, WS_XML_STRING_TYPE, WS_WRITE_REQUIRED_VALUE, &act, sizeof(act), W2.err); break;
        case 1: hr = p_WsRemoveHeader(W2.m[k], WS_ACTION_HEADER, W2.err); break;
        case 2: {
            static const WCHAR kUrl[] = L"http://sw93.invalid/svc";
            WS_ENDPOINT_ADDRESS ea;
            memset(&ea, 0, sizeof(ea));
            ea.url.length = (d & 1) ? (ULONG)wcslen(kUrl) : 0;
            ea.url.chars = (WCHAR *)(uintptr_t)kUrl;
            hr = p_WsAddressMessage(W2.m[k], &ea, W2.err);
            break;
        }
        default:
            memset(&got, 0, sizeof(got));
            hr = p_WsGetHeader(W2.m[k], WS_ACTION_HEADER, WS_XML_STRING_TYPE, (d & 1) ? WS_READ_NILLABLE_VALUE : WS_READ_REQUIRED_VALUE, W2.h[0], &got,
                               sizeof(got), W2.err);
            w2_bytes(SUCCEEDED(hr) ? got.bytes : NULL, SUCCEEDED(hr) ? got.length : 0, s2, 48);
            snprintf(v, vn, "msghdr:%d,get,opt%u:%08lX,'%s'", k, d & 1, H(hr), s2);
            return;
        }
        snprintf(v, vn, "msghdr:%d,op%u,a%u:%08lX", k, a % 4, b % 3, H(hr));
        break;
    }
    case 19: { /* properties, then (blank messages only) the serialized envelope */
        ULONG st = 0, ev = 0, av = 0;
        BOOL isad = -1;
        if (!W2.m[k]) { snprintf(v, vn, "msgprop:%d:nomsg", k); break; }
        hr = p_WsGetMessageProperty(W2.m[k], WS_MESSAGE_PROPERTY_STATE, &st, sizeof(st), W2.err);
        p_WsGetMessageProperty(W2.m[k], WS_MESSAGE_PROPERTY_ENVELOPE_VERSION, &ev, sizeof(ev), W2.err);
        p_WsGetMessageProperty(W2.m[k], WS_MESSAGE_PROPERTY_ADDRESSING_VERSION, &av, sizeof(av), W2.err);
        hr2 = p_WsGetMessageProperty(W2.m[k], WS_MESSAGE_PROPERTY_IS_ADDRESSED, &isad, sizeof(isad), W2.err);
        s1[0] = 0;
        if ((a & 1) && !W2.mtaint[k]) {
            WS_XML_WRITER *nw = NULL;
            WS_XML_BUFFER *nb = NULL;
            /* fresh writer and buffer per envelope; messages in the WRITING state are reset before the old writer goes */
            for (int i = 0; i < 2; i++) {
                ULONG s = 0;
                if (W2.m[i] && SUCCEEDED(p_WsGetMessageProperty(W2.m[i], WS_MESSAGE_PROPERTY_STATE, &s, sizeof(s), NULL)) && (s == 4 || s == 5) /* WRITING or DONE */)
                    p_WsResetMessage(W2.m[i], NULL);
            }
            if (W2.w2) { p_WsFreeWriter(W2.w2); W2.w2 = NULL; }
            p_WsResetHeap(W2.hy, NULL);
            W2.xb2 = NULL;
            HRESULT h1 = p_WsCreateWriter(NULL, 0, &nw, NULL);
            if (SUCCEEDED(h1)) W2.w2 = nw;
            if (SUCCEEDED(h1)) h1 = p_WsCreateXmlBuffer(W2.hy, NULL, 0, &nb, NULL);
            if (SUCCEEDED(h1)) { W2.xb2 = nb; h1 = p_WsSetOutputToBuffer(W2.w2, nb, NULL, 0, NULL); }
            HRESULT h2 = SUCCEEDED(h1) ? p_WsWriteEnvelopeStart(W2.m[k], W2.w2, NULL, NULL, W2.err) : h1;
            HRESULT h3 = SUCCEEDED(h2) ? p_WsWriteEnvelopeEnd(W2.m[k], W2.err) : h2;
            if (SUCCEEDED(h2) && FAILED(h3)) p_WsResetMessage(W2.m[k], NULL);
            if (SUCCEEDED(h3)) w2_dump(W2.xb2, W2.h[0], 0, s2, sizeof(s2));
            else snprintf(s2, sizeof(s2), "-");
            snprintf(s1, sizeof(s1), ",env%08lX/%08lX/%08lX:%s", H(h1), H(h2), H(h3), s2);
            /* the second writer is the serializer for every dump: give it back an output */
            if (!W2.w2 && SUCCEEDED(p_WsCreateWriter(NULL, 0, &nw, NULL))) W2.w2 = nw;
        }
        snprintf(v, vn, "msgprop:%d:%08lX,st%lu,e%lu,a%lu,ad%08lX/%d%s", k, H(hr), H(st), H(ev), H(av), H(hr2), (int)isad, s1);
        break;
    }
    case 20:
        if (!W2.m[k]) { snprintf(v, vn, "msgreset:%d:nomsg", k); break; }
        hr = p_WsResetMessage(W2.m[k], W2.err);
        if (SUCCEEDED(hr)) W2.mtaint[k] = 0;
        snprintf(v, vn, "msgreset:%d:%08lX", k, H(hr));
        break;
    default: { /* channel creation and property validation (never opened) */
        static const int kTy[4] = { WS_CHANNEL_TYPE_REQUEST, WS_CHANNEL_TYPE_DUPLEX_SESSION, WS_CHANNEL_TYPE_DUPLEX, WS_CHANNEL_TYPE_REPLY };
        WS_CHANNEL *ch = NULL;
        WS_CHANNEL_PROPERTY pr;
        ULONG pv32 = (b & 2) ? 65536u : 0u, st = 77;
        int ty = kTy[a % 4], bind = (int)(b % 3);
        memset(&pr, 0, sizeof(pr));
        pr.id = WS_CHANNEL_PROPERTY_MAX_BUFFERED_MESSAGE_SIZE;
        pr.value = &pv32;
        pr.valueSize = (d & 1) ? sizeof(pv32) : 2;
        hr = p_WsCreateChannel((WS_CHANNEL_TYPE)ty, (WS_CHANNEL_BINDING)bind, (d & 2) ? &pr : NULL, (d & 2) ? 1 : 0, NULL, &ch, W2.err);
        hr2 = SUCCEEDED(hr) ? p_WsGetChannelProperty(ch, WS_CHANNEL_PROPERTY_STATE, &st, sizeof(st), W2.err) : hr;
        if (SUCCEEDED(hr)) p_WsFreeChannel(ch);
        snprintf(v, vn, "channel:t%d,b%d,p%u/%lu/%u:%08lX,st%08lX/%lu", ty, bind, (d & 2) != 0, H(pv32), d & 1, H(hr), H(hr2), H(st));
        break;
    }
    }
}

static void fuzz_ws_xml_heap(void)
{
    const uint64_t seed = 0x9302A5E1A2B00002ULL;
    HMODULE m = LoadLibraryA("webservices.dll");
    char stage[48] = "nodll";
    int ok = 0;
    memset(&W2, 0, sizeof(W2));
    LOAD(m, WsCreateHeap); LOAD(m, WsAlloc); LOAD(m, WsGetHeapProperty); LOAD(m, WsResetHeap); LOAD(m, WsFreeHeap); LOAD(m, WsCreateError);
    LOAD(m, WsAddErrorString); LOAD(m, WsGetErrorString); LOAD(m, WsGetErrorProperty); LOAD(m, WsSetErrorProperty); LOAD(m, WsResetError);
    LOAD(m, WsFreeError); LOAD(m, WsCreateXmlBuffer); LOAD(m, WsCreateWriter); LOAD(m, WsFreeWriter); LOAD(m, WsSetOutputToBuffer);
    LOAD(m, WsWriteStartElement); LOAD(m, WsWriteEndElement); LOAD(m, WsWriteChars); LOAD(m, WsWriteStartAttribute); LOAD(m, WsWriteEndAttribute);
    LOAD(m, WsWriteXmlnsAttribute); LOAD(m, WsWriteValue); LOAD(m, WsWriteXmlBufferToBytes); LOAD(m, WsCreateReader); LOAD(m, WsFreeReader);
    LOAD(m, WsSetInput); LOAD(m, WsReadNode); LOAD(m, WsGetReaderNode); LOAD(m, WsReadToStartElement); LOAD(m, WsReadStartElement);
    LOAD(m, WsReadEndElement); LOAD(m, WsCreateMessage); LOAD(m, WsFreeMessage); LOAD(m, WsInitializeMessage); LOAD(m, WsSetHeader);
    LOAD(m, WsGetHeader); LOAD(m, WsRemoveHeader); LOAD(m, WsAddressMessage); LOAD(m, WsGetMessageProperty); LOAD(m, WsResetMessage);
    LOAD(m, WsWriteEnvelopeStart); LOAD(m, WsWriteEnvelopeEnd); LOAD(m, WsCreateChannel); LOAD(m, WsGetChannelProperty); LOAD(m, WsFreeChannel);
    if (m && p_WsCreateHeap && p_WsAlloc && p_WsGetHeapProperty && p_WsResetHeap && p_WsFreeHeap && p_WsCreateError && p_WsAddErrorString &&
        p_WsGetErrorString && p_WsGetErrorProperty && p_WsSetErrorProperty && p_WsResetError && p_WsFreeError && p_WsCreateXmlBuffer &&
        p_WsCreateWriter && p_WsFreeWriter && p_WsSetOutputToBuffer && p_WsWriteStartElement && p_WsWriteEndElement && p_WsWriteChars &&
        p_WsWriteStartAttribute && p_WsWriteEndAttribute && p_WsWriteXmlnsAttribute && p_WsWriteValue && p_WsWriteXmlBufferToBytes &&
        p_WsCreateReader && p_WsFreeReader && p_WsSetInput && p_WsReadNode && p_WsGetReaderNode && p_WsReadToStartElement && p_WsReadStartElement &&
        p_WsReadEndElement && p_WsCreateMessage && p_WsFreeMessage && p_WsInitializeMessage && p_WsSetHeader && p_WsGetHeader && p_WsRemoveHeader &&
        p_WsAddressMessage && p_WsGetMessageProperty && p_WsResetMessage && p_WsWriteEnvelopeStart && p_WsWriteEnvelopeEnd && p_WsCreateChannel &&
        p_WsGetChannelProperty && p_WsFreeChannel) {
        HRESULT hr = p_WsCreateError(NULL, 0, &W2.err);
        if (SUCCEEDED(hr)) hr = p_WsCreateHeap(65536, 0, NULL, 0, &W2.h[0], NULL);
        if (SUCCEEDED(hr)) hr = p_WsCreateHeap(1 << 20, 0, NULL, 0, &W2.h[1], NULL);
        if (SUCCEEDED(hr)) hr = p_WsCreateHeap(1 << 20, 0, NULL, 0, &W2.hx, NULL);
        if (SUCCEEDED(hr)) hr = p_WsCreateHeap(1 << 20, 0, NULL, 0, &W2.hy, NULL);
        if (SUCCEEDED(hr)) hr = p_WsCreateXmlBuffer(W2.hx, NULL, 0, &W2.xb, NULL);
        if (SUCCEEDED(hr)) hr = p_WsCreateWriter(NULL, 0, &W2.w, NULL);
        if (SUCCEEDED(hr)) hr = p_WsCreateWriter(NULL, 0, &W2.w2, NULL);
        if (SUCCEEDED(hr)) hr = p_WsSetOutputToBuffer(W2.w, W2.xb, NULL, 0, NULL);
        if (SUCCEEDED(hr)) hr = p_WsCreateReader(NULL, 0, &W2.r, NULL);
        ok = SUCCEEDED(hr);
        if (!ok) snprintf(stage, sizeof(stage), "noinit:%08lX", H(hr));
    }
    run_domain("ws_xml_heap", seed, 22, ok, stage, w2_step);
    for (int i = 0; i < 2; i++) if (W2.m[i]) p_WsFreeMessage(W2.m[i]);
    if (W2.r) p_WsFreeReader(W2.r);
    if (W2.w2) p_WsFreeWriter(W2.w2);
    if (W2.w) p_WsFreeWriter(W2.w);
    if (W2.hy) p_WsFreeHeap(W2.hy);
    if (W2.hx) p_WsFreeHeap(W2.hx);
    for (int i = 0; i < 2; i++) if (W2.h[i]) p_WsFreeHeap(W2.h[i]);
    if (W2.err) p_WsFreeError(W2.err);
}

/* =========================================================================
 * 3. fuzz.ole_typelib_itf: oleaut32 type library build -> save -> load -> query. One ICreateTypeLib2 under
 *    construction (two temp .tlb paths alternate, never logged) with three ICreateTypeInfo slots (interfaces, dispinterfaces,
 *    records, enums, coclasses, modules, aliases: funcs, vars, impl types, layout), two loaded ITypeLib slots
 *    (LoadTypeLibEx REGKIND_NONE, nothing is registered) and one current ITypeInfo (from a loaded lib, from an
 *    ICreateTypeInfo or from CreateDispTypeInfo). HREFTYPEs and pointers are never logged, only what they resolve to.
 * ========================================================================= */
static HRESULT (WINAPI *p_CreateTypeLib2)(SYSKIND, LPCOLESTR, ICreateTypeLib2 **);
static HRESULT (WINAPI *p_LoadTypeLibEx)(LPCOLESTR, REGKIND, ITypeLib **);
static HRESULT (WINAPI *p_CreateDispTypeInfo)(INTERFACEDATA *, LCID, ITypeInfo **);

static const GUID kT3IID_ITypeInfo = { 0x00020401, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID kT3IID_IUnknown = { 0x00000000, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID kT3IID_IDispatch = { 0x00020400, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID kT3Lib = { 0x5193B000, 0x1111, 0x4222, { 0x83, 0x33, 0x44, 0x44, 0x55, 0x55, 0x66, 0x66 } };

#define T3_SLOTS 3
static struct {
    ICreateTypeLib2 *ctl;
    ICreateTypeInfo *cti[T3_SLOTS];
    int kind[T3_SLOTS], nf[T3_SLOTS], nv[T3_SLOTS];
    ITypeLib *tl[2], *std;
    ITypeInfo *ti, *unk, *disp;
    WCHAR path[2][MAX_PATH];
    int co;
} T3;

static const WCHAR *const kT3TiName[6] = { L"ISw93", L"Sw93Rec", L"Sw93Enum", L"Sw93Co", L"isw93", L"Sw93Mod" };
static const TYPEKIND kT3Kind[7] = { TKIND_INTERFACE, TKIND_DISPATCH, TKIND_RECORD, TKIND_ENUM, TKIND_COCLASS, TKIND_MODULE, TKIND_ALIAS };
static const VARTYPE kT3Vt[7] = { VT_I4, VT_BSTR, VT_R8, VT_BOOL, VT_VARIANT, VT_UI1, VT_I2 };
static const WCHAR *const kT3Member[8] = { L"Go", L"Value", L"Count", L"Name", L"x", L"Item", L"GO", L"nope" };

static void t3_slot_guid(int s, int kind, GUID *g)
{
    *g = kT3Lib;
    g->Data2 = (WORD)(0x2000 + s);
    g->Data3 = (WORD)(0x4000 + kind);
}

static void t3_set_ti(ITypeInfo *t)
{
    com_rel(T3.ti);
    T3.ti = t;
}

static void t3_doc(ITypeInfo *t, MEMBERID id, char *o, size_t on)
{
    BSTR n = NULL, d = NULL;
    char a[64], b[64];
    HRESULT hr = t ? t->lpVtbl->GetDocumentation(t, id, &n, &d, NULL, NULL) : E_POINTER;
    bstr_a(n, a, sizeof(a));
    bstr_a(d, b, sizeof(b));
    bstr_free(&n);
    bstr_free(&d);
    snprintf(o, on, "%08lX:%s/%s", H(hr), a, b);
}

static void t3_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    int s = (int)(b % T3_SLOTS), k = (int)(c & 1);
    ICreateTypeInfo *ct = T3.cti[s];
    char s1[160], s2[96];
    HRESULT hr, hr2, hr3;
    switch (op) {
    case 0: { /* new library under construction on path k */
        SYSKIND sk = (d % 5 == 0) ? (sizeof(void *) == 8 ? SYS_WIN32 : SYS_WIN64) : (sizeof(void *) == 8 ? SYS_WIN64 : SYS_WIN32);
        ICreateTypeLib2 *nl = NULL;
        for (int i = 0; i < T3_SLOTS; i++) com_clear((void **)&T3.cti[i]);
        com_clear((void **)&T3.ctl);
        com_clear((void **)&T3.tl[k]);
        hr = p_CreateTypeLib2(sk, T3.path[k], &nl);
        hr2 = hr3 = E_FAIL;
        if (SUCCEEDED(hr)) {
            T3.ctl = nl;
            hr2 = nl->lpVtbl->SetName(nl, (a & 1) ? L"SW93Lib" : L"sw93_lib");
            nl->lpVtbl->SetGuid(nl, &kT3Lib);
            hr3 = nl->lpVtbl->SetVersion(nl, 1, (WORD)(a % 5));
            nl->lpVtbl->SetLcid(nl, (a & 2) ? 0x409 : 0);
        }
        memset(T3.nf, 0, sizeof(T3.nf));
        memset(T3.nv, 0, sizeof(T3.nv));
        snprintf(v, vn, "newlib:%d,sk%d,v%u:%08lX,%08lX,%08lX", k, (int)sk, a % 5, H(hr), H(hr2), H(hr3));
        break;
    }
    case 1: {
        int kind = (int)(a % 7);
        ICreateTypeInfo *n = NULL;
        GUID g;
        if (!T3.ctl) { snprintf(v, vn, "newti:nolib"); break; }
        hr = T3.ctl->lpVtbl->CreateTypeInfo(T3.ctl, (LPOLESTR)(uintptr_t)kT3TiName[d % 6], kT3Kind[kind], &n);
        hr2 = hr3 = E_FAIL;
        if (SUCCEEDED(hr)) {
            com_rel(T3.cti[s]);
            T3.cti[s] = n;
            T3.kind[s] = kind;
            T3.nf[s] = T3.nv[s] = 0;
            t3_slot_guid(s, kind, &g);
            hr2 = n->lpVtbl->SetGuid(n, &g);
            hr3 = n->lpVtbl->SetTypeFlags(n, (d & 8) ? (TYPEFLAG_FDUAL | TYPEFLAG_FOLEAUTOMATION) : (kind == 4 ? TYPEFLAG_FCANCREATE : 0));
        }
        snprintf(v, vn, "newti:%d,n%u,k%d:%08lX,%08lX,%08lX", s, d % 6, (int)kT3Kind[kind], H(hr), H(hr2), H(hr3));
        break;
    }
    case 2: { /* AddFuncDesc + SetFuncAndParamNames */
        static const INVOKEKIND kInv[4] = { INVOKE_FUNC, INVOKE_PROPERTYGET, INVOKE_PROPERTYPUT, INVOKE_FUNC };
        static const VARTYPE kRet[4] = { VT_HRESULT, VT_I4, VT_VOID, VT_BSTR };
        static const USHORT kPf[4] = { PARAMFLAG_FIN, PARAMFLAG_FIN | PARAMFLAG_FOPT, PARAMFLAG_FLCID | PARAMFLAG_FIN, 0 };
        FUNCDESC fd;
        ELEMDESC ed[3];
        OLECHAR *names[4];
        int np = (int)(a % 4), idx;
        if (!ct) { snprintf(v, vn, "addfunc:%d:noti", s); break; }
        memset(&fd, 0, sizeof(fd));
        memset(ed, 0, sizeof(ed));
        for (int i = 0; i < np && i < 3; i++) {
            ed[i].tdesc.vt = kT3Vt[(d >> (i * 3)) % 7];
            ed[i].paramdesc.wParamFlags = kPf[(d >> (9 + i * 2)) % 4];
        }
        if (np > 3) np = 3;
        fd.memid = (d & 1) ? (MEMBERID)(0x60020000 + T3.nf[s]) : (MEMBERID)(T3.nf[s] + 1);
        fd.lprgelemdescParam = np ? ed : NULL;
        fd.funckind = T3.kind[s] == 1 ? FUNC_DISPATCH : (T3.kind[s] == 5 ? FUNC_STATIC : FUNC_PUREVIRTUAL);
        if (c & 4) fd.funckind = FUNC_DISPATCH;
        fd.invkind = kInv[b % 4];
        fd.callconv = CC_STDCALL;
        fd.cParams = (SHORT)np;
        fd.cParamsOpt = 0;
        fd.elemdescFunc.tdesc.vt = kRet[(c >> 3) % 4];
        idx = (c % 7 == 0) ? T3.nf[s] + 2 : T3.nf[s];
        hr = ct->lpVtbl->AddFuncDesc(ct, (UINT)idx, &fd);
        if (SUCCEEDED(hr)) T3.nf[s]++;
        names[0] = (OLECHAR *)(uintptr_t)kT3Member[a % 8];
        names[1] = L"p1";
        names[2] = L"p2";
        names[3] = L"p3";
        hr2 = ct->lpVtbl->SetFuncAndParamNames(ct, (UINT)idx, names, (UINT)((fd.invkind == INVOKE_PROPERTYPUT) ? np : np + 1));
        snprintf(v, vn, "addfunc:%d,i%d,np%d,fk%d,ik%d,rt%u,id%lX:%08lX,%08lX,n%d", s, idx, np, (int)fd.funckind, (int)fd.invkind, fd.elemdescFunc.tdesc.vt,
                 H(fd.memid), H(hr), H(hr2), T3.nf[s]);
        break;
    }
    case 3: { /* AddVarDesc + SetVarName */
        VARDESC vd;
        VARIANT val;
        int idx = (c % 7 == 0) ? T3.nv[s] + 1 : T3.nv[s];
        if (!ct) { snprintf(v, vn, "addvar:%d:noti", s); break; }
        memset(&vd, 0, sizeof(vd));
        memset(&val, 0, sizeof(val));
        val.vt = VT_I4;
        val.lVal = (LONG)(a % 1000) - 500;
        vd.memid = (MEMBERID)(0x40000000 + T3.nv[s]);
        vd.elemdescVar.tdesc.vt = T3.kind[s] == 3 ? VT_I4 : kT3Vt[a % 7];
        if (T3.kind[s] == 3 || (d & 1)) { vd.varkind = VAR_CONST; vd.lpvarValue = &val; }
        else vd.varkind = T3.kind[s] == 1 ? VAR_DISPATCH : VAR_PERINSTANCE;
        hr = ct->lpVtbl->AddVarDesc(ct, (UINT)idx, &vd);
        if (SUCCEEDED(hr)) T3.nv[s]++;
        hr2 = ct->lpVtbl->SetVarName(ct, (UINT)idx, (LPOLESTR)(uintptr_t)kT3Member[d % 8]);
        snprintf(v, vn, "addvar:%d,i%d,vk%d,vt%u,n%u:%08lX,%08lX,n%d", s, idx, (int)vd.varkind, vd.elemdescVar.tdesc.vt, d % 8, H(hr), H(hr2), T3.nv[s]);
        break;
    }
    case 4: { /* base interface from stdole2 or another slot, then AddImplType */
        HREFTYPE hrt = 0;
        ITypeInfo *src = NULL;
        int which = (int)(a % 3);
        if (!ct) { snprintf(v, vn, "addimpl:%d:noti", s); break; }
        if (which == 0) src = T3.unk;
        else if (which == 1) src = T3.disp;
        else if (T3.cti[(s + 1) % T3_SLOTS]) T3.cti[(s + 1) % T3_SLOTS]->lpVtbl->QueryInterface(T3.cti[(s + 1) % T3_SLOTS], &kT3IID_ITypeInfo, (void **)&src);
        hr = src ? ct->lpVtbl->AddRefTypeInfo(ct, src, &hrt) : E_POINTER;
        hr2 = SUCCEEDED(hr) ? ct->lpVtbl->AddImplType(ct, (UINT)(d % 3 == 0 ? 1 : 0), hrt) : hr;
        hr3 = SUCCEEDED(hr2) && T3.kind[s] == 4 ? ct->lpVtbl->SetImplTypeFlags(ct, 0, IMPLTYPEFLAG_FDEFAULT) : S_FALSE;
        if (which == 2) com_rel(src);
        snprintf(v, vn, "addimpl:%d,src%d,i%u:%08lX,%08lX,%08lX", s, which, d % 3 == 0 ? 1u : 0u, H(hr), H(hr2), H(hr3));
        break;
    }
    case 5:
        hr = ct ? ct->lpVtbl->LayOut(ct) : E_POINTER;
        snprintf(v, vn, "layout:%d,k%d:%08lX", s, T3.kind[s], H(hr));
        break;
    case 6: { /* misc setters */
        TYPEDESC td;
        if (!ct) { snprintf(v, vn, "misc:%d:noti", s); break; }
        memset(&td, 0, sizeof(td));
        td.vt = kT3Vt[d % 7];
        switch (a % 5) {
        case 0: hr = ct->lpVtbl->SetDocString(ct, (LPOLESTR)L"sw93 doc"); break;
        case 1: hr = ct->lpVtbl->SetHelpContext(ct, d % 100); break;
        case 2: hr = ct->lpVtbl->SetVersion(ct, (WORD)(d % 3), (WORD)(d % 7)); break;
        case 3: hr = ct->lpVtbl->SetTypeDescAlias(ct, &td); break;
        default: hr = T3.ctl ? T3.ctl->lpVtbl->SetDocString(T3.ctl, (LPOLESTR)L"lib doc") : E_POINTER; break;
        }
        snprintf(v, vn, "misc:%d,m%u,k%d:%08lX", s, a % 5, T3.kind[s], H(hr));
        break;
    }
    case 7:
        hr = T3.ctl ? T3.ctl->lpVtbl->SaveAllChanges(T3.ctl) : E_POINTER;
        snprintf(v, vn, "save:%08lX", H(hr));
        break;
    case 8: { /* (re)load path k */
        ITypeLib *l = NULL;
        TLIBATTR *la = NULL;
        com_clear((void **)&T3.tl[k]);
        hr = p_LoadTypeLibEx(T3.path[k], REGKIND_NONE, &l);
        s1[0] = 0;
        if (SUCCEEDED(hr)) {
            T3.tl[k] = l;
            if (SUCCEEDED(l->lpVtbl->GetLibAttr(l, &la)) && la) {
                snprintf(s1, sizeof(s1), ",g%d,lcid%lX,sk%d,v%u.%u,f%X,n%u", IsEqualGUID(&la->guid, &kT3Lib), H(la->lcid), (int)la->syskind, la->wMajorVerNum,
                         la->wMinorVerNum, la->wLibFlags, l->lpVtbl->GetTypeInfoCount(l));
                l->lpVtbl->ReleaseTLibAttr(l, la);
            }
        }
        snprintf(v, vn, "load:%d:%08lX%s", k, H(hr), s1);
        break;
    }
    case 9: { /* library-level queries */
        ITypeLib *l = T3.tl[k];
        TYPEKIND tk = (TYPEKIND)-1;
        BSTR n = NULL;
        int i = (int)(a % 6) - 1;
        if (!l) { snprintf(v, vn, "libq:%d:nolib", k); break; }
        hr = i >= 0 ? l->lpVtbl->GetTypeInfoType(l, (UINT)i, &tk) : S_FALSE;
        hr2 = l->lpVtbl->GetDocumentation(l, i, &n, NULL, NULL, NULL);
        bstr_a(n, s2, sizeof(s2));
        bstr_free(&n);
        snprintf(v, vn, "libq:%d,i%d:%08lX,tk%d,%08lX:%s", k, i, H(hr), (int)tk, H(hr2), s2);
        break;
    }
    case 10: { /* FindName / IsName (both rewrite the name's case in place) */
        ITypeLib *l = T3.tl[k];
        static const WCHAR *const kN[8] = { L"ISw93", L"isw93", L"Go", L"value", L"Sw93Rec", L"nope", L"Count", L"SW93ENUM" };
        WCHAR nb[32];
        ITypeInfo *rg[3] = { NULL, NULL, NULL };
        MEMBERID ids[3] = { 0, 0, 0 };
        USHORT cf = (USHORT)(1 + d % 3);
        BOOL isn = -1;
        char cn[40];
        if (!l) { snprintf(v, vn, "findname:%d:nolib", k); break; }
        wcscpy(nb, kN[a % 8]);
        if (b & 1) {
            hr = l->lpVtbl->FindName(l, nb, 0, rg, ids, &cf);
            for (int i = 0; i < 3; i++) com_rel(rg[i]);
            w2a(nb, 30, cn, sizeof(cn));
            snprintf(v, vn, "findname:%d,n%u,max%u:%08lX,cf%u,id%lX/%lX,'%s'", k, a % 8, 1 + d % 3, H(hr), cf, H(ids[0]), H(ids[1]), cn);
        } else {
            hr = l->lpVtbl->IsName(l, nb, 0, &isn);
            w2a(nb, 30, cn, sizeof(cn));
            snprintf(v, vn, "isname:%d,n%u:%08lX,%d,'%s'", k, a % 8, H(hr), (int)isn, cn);
        }
        break;
    }
    case 11: { /* select the current ITypeInfo from a loaded lib */
        ITypeLib *l = T3.tl[k];
        ITypeInfo *t = NULL;
        if (!l) { snprintf(v, vn, "selti:%d:nolib", k); break; }
        if (a & 1) hr = l->lpVtbl->GetTypeInfo(l, (UINT)(d % 5), &t);
        else {
            GUID g;
            t3_slot_guid((int)(d % 3), (int)(d % 7), &g);
            hr = l->lpVtbl->GetTypeInfoOfGuid(l, &g, &t);
        }
        if (SUCCEEDED(hr)) t3_set_ti(t);
        t3_doc(SUCCEEDED(hr) ? t : NULL, MEMBERID_NIL, s1, sizeof(s1));
        snprintf(v, vn, "selti:%d,%s%u:%08lX,%s", k, (a & 1) ? "i" : "g", (a & 1) ? d % 5 : d % 21, H(hr), s1);
        break;
    }
    case 12: {
        TYPEATTR *ta = NULL;
        if (!T3.ti) { snprintf(v, vn, "typeattr:noti"); break; }
        hr = T3.ti->lpVtbl->GetTypeAttr(T3.ti, &ta);
        if (SUCCEEDED(hr) && ta) {
            snprintf(v, vn, "typeattr:%08lX,tk%d,f%u,v%u,i%u,vft%u,inst%lu,al%u,tf%X,ver%u.%u,lc%lX,mid%lX,gh%08lX,alias%u", H(hr), (int)ta->typekind,
                     ta->cFuncs, ta->cVars, ta->cImplTypes, ta->cbSizeVft, H(ta->cbSizeInstance), ta->cbAlignment, ta->wTypeFlags, ta->wMajorVerNum,
                     ta->wMinorVerNum, H(ta->lcid), H(ta->memidConstructor), H(afnv(&ta->guid, sizeof(GUID))),
                     ta->typekind == TKIND_ALIAS ? ta->tdescAlias.vt : 0);
            T3.ti->lpVtbl->ReleaseTypeAttr(T3.ti, ta);
        } else snprintf(v, vn, "typeattr:%08lX", H(hr));
        break;
    }
    case 13: { /* GetFuncDesc + GetNames */
        FUNCDESC *fd = NULL;
        BSTR nm[4] = { NULL, NULL, NULL, NULL };
        UINT cn = 0;
        char pv[40];
        size_t pl = 0;
        if (!T3.ti) { snprintf(v, vn, "funcdesc:noti"); break; }
        hr = T3.ti->lpVtbl->GetFuncDesc(T3.ti, a % 4, &fd);
        if (FAILED(hr) || !fd) { snprintf(v, vn, "funcdesc:%u:%08lX", a % 4, H(hr)); break; }
        pv[0] = 0;
        for (int i = 0; i < fd->cParams && i < 6 && pl < sizeof(pv); i++) {
            int nw = snprintf(pv + pl, sizeof(pv) - pl, "%s%u/%X", i ? "," : "", fd->lprgelemdescParam[i].tdesc.vt,
                              fd->lprgelemdescParam[i].paramdesc.wParamFlags);
            if (nw > 0) pl += ((size_t)nw < sizeof(pv) - pl) ? (size_t)nw : (sizeof(pv) - pl);
        }
        hr2 = T3.ti->lpVtbl->GetNames(T3.ti, fd->memid, nm, (b & 1) ? 4 : 1, &cn);
        {
            char n0[40], n1[40];
            bstr_a(nm[0], n0, sizeof(n0));
            bstr_a(nm[1], n1, sizeof(n1));
            snprintf(v, vn, "funcdesc:%u:%08lX,id%lX,fk%d,ik%d,cc%d,np%d/%d,vft%d,rt%u,ff%X,[%s];names%08lX,c%u,%s,%s", a % 4, H(hr), H(fd->memid),
                     (int)fd->funckind, (int)fd->invkind, (int)fd->callconv, fd->cParams, fd->cParamsOpt, fd->oVft, fd->elemdescFunc.tdesc.vt, fd->wFuncFlags, pv,
                     H(hr2), cn, n0, n1);
        }
        for (int i = 0; i < 4; i++) bstr_free(&nm[i]);
        T3.ti->lpVtbl->ReleaseFuncDesc(T3.ti, fd);
        break;
    }
    case 14: { /* GetIDsOfNames, then GetVarDesc */
        OLECHAR *nm[2];
        MEMBERID ids[2] = { 0, 0 };
        VARDESC *vd = NULL;
        if (!T3.ti) { snprintf(v, vn, "ids:noti"); break; }
        nm[0] = (OLECHAR *)(uintptr_t)kT3Member[a % 8];
        nm[1] = L"p1";
        hr = T3.ti->lpVtbl->GetIDsOfNames(T3.ti, nm, (b & 1) ? 2 : 1, ids);
        hr2 = T3.ti->lpVtbl->GetVarDesc(T3.ti, d % 3, &vd);
        s1[0] = 0;
        if (SUCCEEDED(hr2) && vd) {
            snprintf(s1, sizeof(s1), ",id%lX,vk%d,vt%u,val%ld", H(vd->memid), (int)vd->varkind, vd->elemdescVar.tdesc.vt,
                     (vd->varkind == VAR_CONST && vd->lpvarValue && vd->lpvarValue->vt == VT_I4) ? (long)vd->lpvarValue->lVal : 0L);
            T3.ti->lpVtbl->ReleaseVarDesc(T3.ti, vd);
        }
        snprintf(v, vn, "ids:n%u,c%d:%08lX,%lX/%lX;var%u:%08lX%s", a % 8, (b & 1) ? 2 : 1, H(hr), H(ids[0]), H(ids[1]), d % 3, H(hr2), s1);
        break;
    }
    case 15: { /* impl types resolved to names */
        HREFTYPE rt = 0;
        INT fl = -1;
        ITypeInfo *r = NULL;
        if (!T3.ti) { snprintf(v, vn, "impl:noti"); break; }
        hr = T3.ti->lpVtbl->GetRefTypeOfImplType(T3.ti, (UINT)((int)(a % 3) - 1), &rt);
        hr2 = SUCCEEDED(hr) ? T3.ti->lpVtbl->GetRefTypeInfo(T3.ti, rt, &r) : hr;
        t3_doc(SUCCEEDED(hr2) ? r : NULL, MEMBERID_NIL, s1, sizeof(s1));
        com_rel(r);
        hr3 = T3.ti->lpVtbl->GetImplTypeFlags(T3.ti, a % 3 == 0 ? 0 : (UINT)(a % 3 - 1), &fl);
        snprintf(v, vn, "impl:%d:%08lX,%08lX,%s;fl%08lX/%d", (int)(a % 3) - 1, H(hr), H(hr2), s1, H(hr3), fl);
        break;
    }
    case 16: { /* CreateDispTypeInfo from a fixed INTERFACEDATA */
        static PARAMDATA pd[2] = { { (OLECHAR *)L"a", VT_I4 }, { (OLECHAR *)L"b", VT_BSTR } };
        static METHODDATA md[3] = {
            { (OLECHAR *)L"Go", pd, 1, 0, CC_STDCALL, 2, DISPATCH_METHOD, VT_I4 },
            { (OLECHAR *)L"Name", NULL, 2, 1, CC_STDCALL, 0, DISPATCH_PROPERTYGET, VT_BSTR },
            { (OLECHAR *)L"Name", pd + 1, 2, 2, CC_STDCALL, 1, DISPATCH_PROPERTYPUT, VT_EMPTY },
        };
        INTERFACEDATA id = { md, (UINT)(1 + a % 3) };
        ITypeInfo *t = NULL;
        hr = p_CreateDispTypeInfo(&id, (d & 1) ? 0x409 : 0, &t);
        if (SUCCEEDED(hr)) t3_set_ti(t);
        snprintf(v, vn, "dispti:m%u,lc%u:%08lX", 1 + a % 3, d & 1, H(hr));
        break;
    }
    case 17: { /* the ICreateTypeInfo's own ITypeInfo (before saving) */
        ITypeInfo *t = NULL;
        hr = ct ? ct->lpVtbl->QueryInterface(ct, &kT3IID_ITypeInfo, (void **)&t) : E_POINTER;
        if (SUCCEEDED(hr)) t3_set_ti(t);
        snprintf(v, vn, "ctiqi:%d:%08lX", s, H(hr));
        break;
    }
    default: { /* GetContainingTypeLib + member docs */
        ITypeLib *l = NULL;
        UINT idx = 999;
        if (!T3.ti) { snprintf(v, vn, "contlib:noti"); break; }
        hr = T3.ti->lpVtbl->GetContainingTypeLib(T3.ti, &l, &idx);
        hr2 = S_FALSE;
        s2[0] = 0;
        if (SUCCEEDED(hr) && l) {
            BSTR n = NULL;
            hr2 = l->lpVtbl->GetDocumentation(l, -1, &n, NULL, NULL, NULL);
            bstr_a(n, s2, sizeof(s2));
            bstr_free(&n);
            snprintf(s1, sizeof(s1), ",n%u", l->lpVtbl->GetTypeInfoCount(l));
            l->lpVtbl->Release(l);
        } else s1[0] = 0;
        {
            char dm[96];
            t3_doc(T3.ti, (MEMBERID)(a & 1 ? 1 : 0x60020000), dm, sizeof(dm));
            snprintf(v, vn, "contlib:%08lX,i%u%s,%08lX:%s;doc%s", H(hr), SUCCEEDED(hr) ? idx : 999u, s1, H(hr2), s2, dm);
        }
        break;
    }
    }
}

static void fuzz_ole_typelib_itf(void)
{
    const uint64_t seed = 0x9303711B17F00003ULL;
    char stage[48] = "nodll";
    int ok = 0;
    HRESULT ci = E_FAIL;
    memset(&T3, 0, sizeof(T3));
    LOAD(g_oleaut, CreateTypeLib2); LOAD(g_oleaut, LoadTypeLibEx); LOAD(g_oleaut, CreateDispTypeInfo);
    if (p_CreateTypeLib2 && p_LoadTypeLibEx && p_CreateDispTypeInfo && p_SysFreeString && p_SysStringLen && p_CoInitializeEx && p_CoUninitialize && g_tmp[0]) {
        HRESULT hr;
        ci = p_CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
        tmp_path(T3.path[0], MAX_PATH, L"sw93_tl0.tlb");
        tmp_path(T3.path[1], MAX_PATH, L"sw93_tl1.tlb");
        DeleteFileW(T3.path[0]);
        DeleteFileW(T3.path[1]);
        hr = p_LoadTypeLibEx(L"stdole2.tlb", REGKIND_NONE, &T3.std);
        if (SUCCEEDED(hr)) hr = T3.std->lpVtbl->GetTypeInfoOfGuid(T3.std, &kT3IID_IUnknown, &T3.unk);
        if (SUCCEEDED(hr)) hr = T3.std->lpVtbl->GetTypeInfoOfGuid(T3.std, &kT3IID_IDispatch, &T3.disp);
        ok = SUCCEEDED(hr);
        if (!ok) snprintf(stage, sizeof(stage), "nostdole:%08lX", H(hr));
    }
    run_domain("ole_typelib_itf", seed, 19, ok, stage, t3_step);
    t3_set_ti(NULL);
    for (int i = 0; i < T3_SLOTS; i++) com_clear((void **)&T3.cti[i]);
    com_clear((void **)&T3.ctl);
    com_clear((void **)&T3.tl[0]);
    com_clear((void **)&T3.tl[1]);
    com_clear((void **)&T3.unk);
    com_clear((void **)&T3.disp);
    com_clear((void **)&T3.std);
    if (SUCCEEDED(ci)) p_CoUninitialize();
    for (int i = 0; i < 2; i++) if (T3.path[i][0]) DeleteFileW(T3.path[i]);
}

/* =========================================================================
 * 4. fuzz.winrt_hstring_ro: combase HSTRINGs (four slots: created, fast-pass references with their own headers,
 *    duplicated, concatenated, substrings, trims, replaces, compares, preallocated buffers) plus WinRT objects from
 *    the MTA: Windows.Foundation.Uri (factory, getters, Equals, CombineUri), PropertyValue statics and conversions,
 *    Collections.PropertySet as IMap<String, Object>, MemoryBuffer references/byte access/Close and
 *    Storage.Streams.DataWriter (encodings, byte orders, DetachBuffer bytes), RoOriginateError/GetRestrictedErrorInfo.
 *    WinRT vtable slots are pinned against the mingw-w64 widl headers (windows.foundation.h, windows.storage.streams.h).
 * ========================================================================= */
typedef void *R4_HS;
typedef struct { void *r[5]; } R4_HDR; /* HSTRING_HEADER is 20 (x86) / 24 (x64) bytes */
static HRESULT (WINAPI *p_RoInitialize)(int);
static void (WINAPI *p_RoUninitialize)(void);
static HRESULT (WINAPI *p_RoGetActivationFactory)(R4_HS, REFIID, void **);
static HRESULT (WINAPI *p_RoActivateInstance)(R4_HS, void **);
static BOOL (WINAPI *p_RoOriginateError)(HRESULT, R4_HS);
static HRESULT (WINAPI *p_GetRestrictedErrorInfo)(void **);
static HRESULT (WINAPI *p_WindowsCreateString)(const WCHAR *, UINT32, R4_HS *);
static HRESULT (WINAPI *p_WindowsCreateStringReference)(const WCHAR *, UINT32, R4_HDR *, R4_HS *);
static HRESULT (WINAPI *p_WindowsDeleteString)(R4_HS);
static HRESULT (WINAPI *p_WindowsDuplicateString)(R4_HS, R4_HS *);
static UINT32 (WINAPI *p_WindowsGetStringLen)(R4_HS);
static const WCHAR *(WINAPI *p_WindowsGetStringRawBuffer)(R4_HS, UINT32 *);
static BOOL (WINAPI *p_WindowsIsStringEmpty)(R4_HS);
static HRESULT (WINAPI *p_WindowsStringHasEmbeddedNull)(R4_HS, BOOL *);
static HRESULT (WINAPI *p_WindowsCompareStringOrdinal)(R4_HS, R4_HS, INT32 *);
static HRESULT (WINAPI *p_WindowsSubstring)(R4_HS, UINT32, R4_HS *);
static HRESULT (WINAPI *p_WindowsSubstringWithSpecifiedLength)(R4_HS, UINT32, UINT32, R4_HS *);
static HRESULT (WINAPI *p_WindowsConcatString)(R4_HS, R4_HS, R4_HS *);
static HRESULT (WINAPI *p_WindowsReplaceString)(R4_HS, R4_HS, R4_HS, R4_HS *);
static HRESULT (WINAPI *p_WindowsTrimStringStart)(R4_HS, R4_HS, R4_HS *);
static HRESULT (WINAPI *p_WindowsTrimStringEnd)(R4_HS, R4_HS, R4_HS *);
static HRESULT (WINAPI *p_WindowsPreallocateStringBuffer)(UINT32, WCHAR **, void **);
static HRESULT (WINAPI *p_WindowsPromoteStringBuffer)(void *, R4_HS *);
static HRESULT (WINAPI *p_WindowsDeleteStringBuffer)(void *);

typedef HRESULT (STDMETHODCALLTYPE *R4_GetHs)(void *, R4_HS *);
typedef HRESULT (STDMETHODCALLTYPE *R4_Hs)(void *, R4_HS);
typedef HRESULT (STDMETHODCALLTYPE *R4_GetU32)(void *, UINT32 *);
typedef HRESULT (STDMETHODCALLTYPE *R4_GetI32)(void *, INT32 *);
typedef HRESULT (STDMETHODCALLTYPE *R4_GetB)(void *, BYTE *);
typedef HRESULT (STDMETHODCALLTYPE *R4_Void)(void *);
typedef HRESULT (STDMETHODCALLTYPE *R4_PutI)(void *, int);
typedef HRESULT (STDMETHODCALLTYPE *R4_Obj)(void *, void **);
typedef HRESULT (STDMETHODCALLTYPE *R4_HsObj)(void *, R4_HS, void **);
typedef HRESULT (STDMETHODCALLTYPE *R4_HsHsObj)(void *, R4_HS, R4_HS, void **);
typedef HRESULT (STDMETHODCALLTYPE *R4_ObjB)(void *, void *, BYTE *);
typedef HRESULT (STDMETHODCALLTYPE *R4_HsB)(void *, R4_HS, BYTE *);
typedef HRESULT (STDMETHODCALLTYPE *R4_Insert)(void *, R4_HS, void *, BYTE *);
typedef HRESULT (STDMETHODCALLTYPE *R4_HsU32)(void *, R4_HS, UINT32 *);
typedef HRESULT (STDMETHODCALLTYPE *R4_U32Obj)(void *, UINT32, void **);
typedef HRESULT (STDMETHODCALLTYPE *R4_Iids)(void *, ULONG *, GUID **);
typedef HRESULT (STDMETHODCALLTYPE *R4_ErrDet)(void *, BSTR *, HRESULT *, BSTR *, BSTR *);
typedef HRESULT (STDMETHODCALLTYPE *R4_GetBuf)(void *, BYTE **, UINT32 *);
typedef HRESULT (STDMETHODCALLTYPE *R4_BufPtr)(void *, BYTE **);
typedef HRESULT (STDMETHODCALLTYPE *R4_WrBytes)(void *, UINT32, const BYTE *);
typedef HRESULT (STDMETHODCALLTYPE *R4_WrI32)(void *, INT32);
typedef HRESULT (STDMETHODCALLTYPE *R4_WrDbl)(void *, double);
typedef HRESULT (STDMETHODCALLTYPE *R4_WrI64)(void *, INT64);
typedef HRESULT (STDMETHODCALLTYPE *R4_CrI32)(void *, INT32, void **);
typedef HRESULT (STDMETHODCALLTYPE *R4_CrU8)(void *, BYTE, void **);
typedef HRESULT (STDMETHODCALLTYPE *R4_CrI64)(void *, INT64, void **);
typedef HRESULT (STDMETHODCALLTYPE *R4_CrDbl)(void *, double, void **);
typedef HRESULT (STDMETHODCALLTYPE *R4_CrFlt)(void *, float, void **);
typedef HRESULT (STDMETHODCALLTYPE *R4_CrC16)(void *, WCHAR, void **);
typedef HRESULT (STDMETHODCALLTYPE *R4_CrGuid)(void *, GUID, void **);
typedef HRESULT (STDMETHODCALLTYPE *R4_GetI64)(void *, INT64 *);
typedef HRESULT (STDMETHODCALLTYPE *R4_GetDbl)(void *, double *);
typedef HRESULT (STDMETHODCALLTYPE *R4_GetI16)(void *, INT16 *);
typedef HRESULT (STDMETHODCALLTYPE *R4_GetGuid)(void *, GUID *);

static const GUID kR4IID_UriFactory = { 0x44a9796f, 0x723e, 0x4fdf, { 0xa2, 0x18, 0x03, 0x3e, 0x75, 0xb0, 0xc0, 0x84 } };
static const GUID kR4IID_PVStatics = { 0x629bdbc8, 0xd932, 0x4ff4, { 0x96, 0xb9, 0x8d, 0x96, 0xc5, 0xc1, 0xe8, 0x58 } };
static const GUID kR4IID_PV = { 0x4bd682dd, 0x7554, 0x40e9, { 0x9a, 0x9b, 0x82, 0x65, 0x4e, 0xde, 0x7e, 0x62 } };
static const GUID kR4IID_MapHsObj = { 0x1b0d3570, 0x0877, 0x5ec2, { 0x8a, 0x2c, 0x3b, 0x95, 0x39, 0x50, 0x6a, 0xca } };
static const GUID kR4IID_MemBufFactory = { 0xfbc4dd2b, 0x245b, 0x11e4, { 0xaf, 0x98, 0x68, 0x94, 0x23, 0x26, 0x0c, 0xf8 } };
static const GUID kR4IID_MemBufByteAccess = { 0x5b0d3235, 0x4dba, 0x4d44, { 0x86, 0x5e, 0x8f, 0x1d, 0x0e, 0x4f, 0xd0, 0x4d } };
static const GUID kR4IID_Closable = { 0x30d5a829, 0x7fa4, 0x4026, { 0x83, 0xbb, 0xd7, 0x5b, 0xae, 0x4e, 0xa9, 0x9e } };
static const GUID kR4IID_DataWriter = { 0x64b89265, 0xd341, 0x4922, { 0xb3, 0x8a, 0xdd, 0x4a, 0xf8, 0x80, 0x8c, 0x4e } };
static const GUID kR4IID_BufferByteAccess = { 0x905a0fef, 0xbc53, 0x11df, { 0x8c, 0x49, 0x00, 0x1e, 0x4f, 0xc6, 0x86, 0xda } };

#define R4_SLOTS 4
static struct {
    R4_HS hs[R4_SLOTS];
    R4_HDR hdr[R4_SLOTS];
    int ref[R4_SLOTS];
    void *buf;
    WCHAR *bufp;
    UINT32 buflen;
    void *uf, *uri[2], *pvs, *pv, *pset, *mbf, *mb, *mref, *dw;
    int ro;
} R4;

static const WCHAR *const kR4Src[8] = {
    L"Hello", L"  padded  ", L"", L"abc\0def", L"\x00E9t\x00E9", L"hellohello", L"lo", L"HELLO",
};
static const UINT32 kR4Len[8] = { 5, 10, 0, 7, 3, 10, 2, 5 };
static const WCHAR *const kR4Uri[6] = {
    L"http://User:Pw@Example.COM:8080/a/./b/../c.txt?q=1&r=2#frag", L"https://example.com/", L"not a uri", L"file:///C:/sw93/x.txt",
    L"mailto:a@b.example", L"http://[::1]/p%41th",
};

static void r4_put(int s, R4_HS h, int ref)
{
    if (R4.hs[s] && !R4.ref[s]) p_WindowsDeleteString(R4.hs[s]);
    R4.hs[s] = h;
    R4.ref[s] = ref;
}

static void r4_desc(R4_HS h, char *o, size_t on)
{
    UINT32 n = 0;
    const WCHAR *p = p_WindowsGetStringRawBuffer(h, &n);
    char t[64];
    w2a(p, n < 48 ? n : 48, t, sizeof(t));
    snprintf(o, on, "%u'%s'", n, t);
}

/* temporary HSTRING from a constant (deleted by the caller) */
static R4_HS r4_tmp(const WCHAR *s)
{
    R4_HS h = NULL;
    if (FAILED(p_WindowsCreateString(s, (UINT32)wcslen(s), &h))) h = NULL;
    return h;
}

static void r4_hs_out(HRESULT hr, R4_HS h, char *o, size_t on)
{
    char t[80];
    r4_desc(SUCCEEDED(hr) ? h : NULL, t, sizeof(t));
    snprintf(o, on, "%08lX:%s", H(hr), t);
    if (SUCCEEDED(hr) && h) p_WindowsDeleteString(h);
}

static void r4_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    int s = (int)(c % R4_SLOTS), s1 = (int)(a % R4_SLOTS), s2 = (int)(b % R4_SLOTS), k = (int)(d & 1);
    char t1[160], t2[96];
    R4_HS h = NULL;
    HRESULT hr, hr2;
    switch (op) {
    case 0: {
        int i = (int)(a % 8);
        UINT32 len = kR4Len[i];
        const WCHAR *src = kR4Src[i];
        if (b % 5 == 0 && len) len--;
        if (b % 7 == 0) src = NULL;
        hr = p_WindowsCreateString(src, len, &h);
        if (SUCCEEDED(hr)) r4_put(s, h, 0);
        r4_desc(R4.hs[s], t1, sizeof(t1));
        snprintf(v, vn, "create:%d,src%d,len%u%s:%08lX,%s", s, i, len, src ? "" : ",null", H(hr), t1);
        break;
    }
    case 1: {
        int i = (int)(a % 8);
        UINT32 len = kR4Len[i];
        if (b % 4 == 0 && len) len--; /* not terminated at len: E_INVALIDARG */
        if (R4.hs[s] && !R4.ref[s]) p_WindowsDeleteString(R4.hs[s]);
        R4.hs[s] = NULL;
        R4.ref[s] = 0;
        memset(&R4.hdr[s], 0, sizeof(R4.hdr[s]));
        hr = p_WindowsCreateStringReference(kR4Src[i], len, &R4.hdr[s], &h);
        if (SUCCEEDED(hr)) { R4.hs[s] = h; R4.ref[s] = 1; }
        r4_desc(R4.hs[s], t1, sizeof(t1));
        snprintf(v, vn, "ref:%d,src%d,len%u:%08lX,%s", s, i, len, H(hr), t1);
        break;
    }
    case 2:
        hr = p_WindowsDuplicateString(R4.hs[s1], &h);
        if (SUCCEEDED(hr)) r4_put(s, h, 0);
        r4_desc(R4.hs[s], t1, sizeof(t1));
        snprintf(v, vn, "dup:%d<-%d:%08lX,%s", s, s1, H(hr), t1);
        break;
    case 3: {
        BOOL emb = -1;
        hr = p_WindowsStringHasEmbeddedNull(R4.hs[s], &emb);
        r4_desc(R4.hs[s], t1, sizeof(t1));
        snprintf(v, vn, "desc:%d,ref%d:len%u,empty%d,emb%08lX/%d,%s", s, R4.ref[s], p_WindowsGetStringLen(R4.hs[s]), p_WindowsIsStringEmpty(R4.hs[s]), H(hr),
                 (int)emb, t1);
        break;
    }
    case 4:
        hr = p_WindowsConcatString(R4.hs[s1], R4.hs[s2], &h);
        if (SUCCEEDED(hr)) r4_put(s, h, 0);
        r4_desc(R4.hs[s], t1, sizeof(t1));
        snprintf(v, vn, "concat:%d<-%d+%d:%08lX,%s", s, s1, s2, H(hr), t1);
        break;
    case 5: {
        UINT32 st = d % 12, ln = (d >> 4) % 12;
        hr = (b & 1) ? p_WindowsSubstringWithSpecifiedLength(R4.hs[s1], st, ln, &h) : p_WindowsSubstring(R4.hs[s1], st, &h);
        if (SUCCEEDED(hr)) r4_put(s, h, 0);
        r4_desc(R4.hs[s], t1, sizeof(t1));
        snprintf(v, vn, "substr:%d<-%d,st%u,ln%d:%08lX,%s", s, s1, st, (b & 1) ? (int)ln : -1, H(hr), t1);
        break;
    }
    case 6:
        hr = (d & 1) ? p_WindowsTrimStringEnd(R4.hs[s1], R4.hs[s2], &h) : p_WindowsTrimStringStart(R4.hs[s1], R4.hs[s2], &h);
        if (SUCCEEDED(hr)) r4_put(s, h, 0);
        r4_desc(R4.hs[s], t1, sizeof(t1));
        snprintf(v, vn, "trim%s:%d<-%d,%d:%08lX,%s", (d & 1) ? "end" : "start", s, s1, s2, H(hr), t1);
        break;
    case 7: {
        int s3 = (int)(d % R4_SLOTS);
        hr = p_WindowsReplaceString(R4.hs[s1], R4.hs[s2], R4.hs[s3], &h);
        if (SUCCEEDED(hr)) r4_put(s, h, 0);
        r4_desc(R4.hs[s], t1, sizeof(t1));
        snprintf(v, vn, "replace:%d<-%d,%d,%d:%08lX,%s", s, s1, s2, s3, H(hr), t1);
        break;
    }
    case 8: {
        INT32 r = 99;
        hr = p_WindowsCompareStringOrdinal(R4.hs[s1], R4.hs[s2], &r);
        snprintf(v, vn, "cmp:%d,%d:%08lX,%d", s1, s2, H(hr), r < 0 ? -1 : (r > 0 ? 1 : 0));
        break;
    }
    case 9:
        hr = p_WindowsDeleteString(R4.hs[s]);
        R4.hs[s] = NULL;
        R4.ref[s] = 0;
        snprintf(v, vn, "delete:%d:%08lX", s, H(hr));
        break;
    case 10: { /* preallocated buffer: allocate, or promote/delete the pending one */
        if (R4.buf || R4.bufp) {
            if (a & 1) {
                hr = p_WindowsPromoteStringBuffer(R4.buf, &h);
                if (SUCCEEDED(hr)) { r4_put(s, h, 0); R4.buf = NULL; R4.bufp = NULL; }
                r4_desc(SUCCEEDED(hr) ? R4.hs[s] : NULL, t1, sizeof(t1));
                snprintf(v, vn, "promote:%d,len%u:%08lX,%s", s, R4.buflen, H(hr), t1);
            } else {
                hr = p_WindowsDeleteStringBuffer(R4.buf);
                R4.buf = NULL;
                R4.bufp = NULL;
                snprintf(v, vn, "delbuf:len%u:%08lX", R4.buflen, H(hr));
            }
        } else {
            UINT32 len = a % 12;
            WCHAR *p = NULL;
            void *hb = NULL;
            hr = p_WindowsPreallocateStringBuffer(len, (b % 9 == 0) ? NULL : &p, &hb);
            if (SUCCEEDED(hr)) {
                R4.buf = hb;
                R4.bufp = p;
                R4.buflen = len;
                for (UINT32 i = 0; p && i < len; i++) p[i] = (WCHAR)('a' + (i + d) % 26);
                if (p && len && d % 4 == 0) p[len] = L'X'; /* breaks the terminator: promote must fail */
            }
            snprintf(v, vn, "prealloc:len%u,np%d:%08lX,buf%d,p%d,nt%d", len, b % 9 == 0, H(hr), hb != NULL, p != NULL, len && d % 4 == 0);
        }
        break;
    }
    case 11: { /* Uri from the factory */
        void *u = NULL;
        R4_HS a1 = r4_tmp(kR4Uri[a % 6]), a2 = r4_tmp(L"../rel/y?z");
        if (!R4.uf) { snprintf(v, vn, "uri:nofactory"); p_WindowsDeleteString(a1); p_WindowsDeleteString(a2); break; }
        if (b & 1) hr = VCALL(R4.uf, 7, R4_HsHsObj)(R4.uf, a1, a2, &u); /* CreateWithRelativeUri */
        else hr = VCALL(R4.uf, 6, R4_HsObj)(R4.uf, a1, &u);         /* CreateUri */
        if (SUCCEEDED(hr) && u) { com_rel(R4.uri[k]); R4.uri[k] = u; }
        p_WindowsDeleteString(a1);
        p_WindowsDeleteString(a2);
        snprintf(v, vn, "uri:%d,u%u,rel%u:%08lX", k, a % 6, b & 1, H(hr));
        break;
    }
    case 12: { /* Uri getters: slots 6..14, 16..18 return HSTRING; 19 Port; 20 Suspicious */
        static const int kSlot[14] = { 6, 7, 8, 9, 10, 11, 12, 13, 14, 16, 17, 18, 19, 20 };
        int sl = kSlot[a % 14];
        void *u = R4.uri[k];
        if (!u) { snprintf(v, vn, "uriget:%d:nouri", k); break; }
        if (sl == 19) {
            INT32 port = -9;
            hr = VCALL(u, 19, R4_GetI32)(u, &port);
            snprintf(v, vn, "uriget:%d,port:%08lX,%d", k, H(hr), (int)port);
        } else if (sl == 20) {
            BYTE sus = 9;
            hr = VCALL(u, 20, R4_GetB)(u, &sus);
            snprintf(v, vn, "uriget:%d,susp:%08lX,%u", k, H(hr), sus);
        } else {
            hr = VCALL(u, sl, R4_GetHs)(u, &h);
            r4_hs_out(hr, h, t1, sizeof(t1));
            snprintf(v, vn, "uriget:%d,s%d:%s", k, sl, t1);
        }
        break;
    }
    case 13: { /* Equals / CombineUri */
        void *u = R4.uri[k];
        if (!u) { snprintf(v, vn, "uriop:%d:nouri", k); break; }
        if (a & 1) {
            BYTE eq = 9;
            hr = R4.uri[k ^ 1] ? VCALL(u, 21, R4_ObjB)(u, R4.uri[k ^ 1], &eq) : S_FALSE;
            snprintf(v, vn, "uriequals:%d:%08lX,%u", k, H(hr), eq);
        } else {
            static const WCHAR *const kRel[4] = { L"sub/z.txt", L"/abs", L"?q2", L"https://other.example/" };
            void *out = NULL;
            R4_HS rel = r4_tmp(kRel[b % 4]);
            hr = VCALL(u, 22, R4_HsObj)(u, rel, &out);
            p_WindowsDeleteString(rel);
            t1[0] = 0;
            if (SUCCEEDED(hr) && out) {
                hr2 = VCALL(out, 6, R4_GetHs)(out, &h);
                r4_hs_out(hr2, h, t1, sizeof(t1));
                com_rel(R4.uri[k ^ 1]);
                R4.uri[k ^ 1] = out;
            }
            snprintf(v, vn, "uricombine:%d,r%u:%08lX,%s", k, b % 4, H(hr), t1);
        }
        break;
    }
    case 14: { /* IInspectable on one of the live objects */
        void *objs[6] = { R4.uri[0], R4.uri[1], R4.pv, R4.pset, R4.mb, R4.dw };
        void *o = objs[a % 6];
        ULONG n = 0;
        GUID *iids = NULL;
        int tl = -1;
        if (!o) { snprintf(v, vn, "insp:%u:noobj", a % 6); break; }
        hr = VCALL(o, 4, R4_GetHs)(o, &h);
        r4_hs_out(hr, h, t1, sizeof(t1));
        hr2 = VCALL(o, 3, R4_Iids)(o, &n, &iids);
        if (SUCCEEDED(hr2) && iids && p_CoTaskMemFree) p_CoTaskMemFree(iids);
        VCALL(o, 5, R4_GetI32)(o, (INT32 *)&tl);
        snprintf(v, vn, "insp:%u:%s,iids%08lX/%d,tl%d", a % 6, t1, H(hr2), n > 0, tl);
        break;
    }
    case 15: { /* PropertyValue statics -> current IPropertyValue */
        void *in = NULL, *pv = NULL;
        int kind = (int)(a % 10);
        GUID g = kR4IID_PV;
        if (!R4.pvs) { snprintf(v, vn, "pvnew:nostatics"); break; }
        switch (kind) {
        case 0: hr = VCALL(R4.pvs, 6, R4_Obj)(R4.pvs, &in); break;                                 /* CreateEmpty */
        case 1: hr = VCALL(R4.pvs, 7, R4_CrU8)(R4.pvs, (BYTE)b, &in); break;                       /* CreateUInt8 */
        case 2: hr = VCALL(R4.pvs, 10, R4_CrI32)(R4.pvs, (INT32)(b * 40503u) - 0x10000, &in); break; /* CreateInt32 */
        case 3: hr = VCALL(R4.pvs, 12, R4_CrI64)(R4.pvs, -(INT64)b * 3000000007LL, &in); break;    /* CreateInt64 */
        case 4: hr = VCALL(R4.pvs, 14, R4_CrFlt)(R4.pvs, (float)b / 4.0f, &in); break;             /* CreateSingle */
        case 5: hr = VCALL(R4.pvs, 15, R4_CrDbl)(R4.pvs, (double)b * 1.25 - 300.0, &in); break;    /* CreateDouble */
        case 6: hr = VCALL(R4.pvs, 16, R4_CrC16)(R4.pvs, (WCHAR)(0x41 + b % 26), &in); break;      /* CreateChar16 */
        case 7: hr = VCALL(R4.pvs, 17, R4_CrU8)(R4.pvs, (BYTE)(b & 1), &in); break;                /* CreateBoolean */
        case 8: {                                                                                  /* CreateString */
            static const WCHAR *const kS[4] = { L"123", L"-7", L"true", L"abc" };
            R4_HS hs = r4_tmp(kS[b % 4]);
            hr = VCALL(R4.pvs, 18, R4_HsObj)(R4.pvs, hs, &in);
            p_WindowsDeleteString(hs);
            break;
        }
        default: hr = VCALL(R4.pvs, 20, R4_CrGuid)(R4.pvs, g, &in); break; /* CreateGuid */
        }
        hr2 = (SUCCEEDED(hr) && in) ? VCALL(in, 0, PFN_QI)(in, &kR4IID_PV, &pv) : hr;
        com_rel(in);
        if (SUCCEEDED(hr2) && pv) { com_rel(R4.pv); R4.pv = pv; }
        snprintf(v, vn, "pvnew:k%d,b%u:%08lX,qi%08lX", kind, b % 256, H(hr), H(hr2));
        break;
    }
    case 16: { /* IPropertyValue type and conversions */
        void *pv = R4.pv;
        INT32 ty = -1;
        BYTE num = 9;
        if (!pv) { snprintf(v, vn, "pvget:nopv"); break; }
        VCALL(pv, 6, R4_GetI32)(pv, &ty);
        VCALL(pv, 7, R4_GetB)(pv, &num);
        switch (a % 8) {
        case 0: { BYTE x = 0; hr = VCALL(pv, 8, R4_GetB)(pv, &x); snprintf(t1, sizeof(t1), "u8:%08lX,%u", H(hr), x); break; }
        case 1: { INT16 x = 0; hr = VCALL(pv, 9, R4_GetI16)(pv, &x); snprintf(t1, sizeof(t1), "i16:%08lX,%d", H(hr), x); break; }
        case 2: { INT32 x = 0; hr = VCALL(pv, 11, R4_GetI32)(pv, &x); snprintf(t1, sizeof(t1), "i32:%08lX,%ld", H(hr), (long)x); break; }
        case 3: { INT64 x = 0; hr = VCALL(pv, 14, R4_GetI64)(pv, &x); snprintf(t1, sizeof(t1), "u64:%08lX,%08lX%08lX", H(hr), H((uint64_t)x >> 32), H(x & 0xFFFFFFFF)); break; }
        case 4: { double x = 0; hr = VCALL(pv, 16, R4_GetDbl)(pv, &x); hex64(&x, t2, sizeof(t2)); snprintf(t1, sizeof(t1), "dbl:%08lX,%s", H(hr), t2); break; }
        case 5: hr = VCALL(pv, 19, R4_GetHs)(pv, &h); r4_hs_out(hr, h, t2, sizeof(t2)); snprintf(t1, sizeof(t1), "str:%s", t2); break;
        case 6: { BYTE x = 9; hr = VCALL(pv, 18, R4_GetB)(pv, &x); snprintf(t1, sizeof(t1), "bool:%08lX,%u", H(hr), x); break; }
        default: { GUID g; memset(&g, 0, sizeof(g)); hr = VCALL(pv, 20, R4_GetGuid)(pv, &g); snprintf(t1, sizeof(t1), "guid:%08lX,%d", H(hr), IsEqualGUID(&g, &kR4IID_PV)); break; }
        }
        snprintf(v, vn, "pvget:ty%d,num%u,%s", (int)ty, num, t1);
        break;
    }
    case 17: { /* PropertySet as IMap<String, Object> */
        static const WCHAR *const kK[4] = { L"alpha", L"Alpha", L"", L"beta" };
        void *m = R4.pset;
        R4_HS key = r4_tmp(kK[b % 4]);
        UINT32 n = 0;
        if (!m) { snprintf(v, vn, "pset:nomap"); p_WindowsDeleteString(key); break; }
        switch (a % 6) {
        case 0: { BYTE rep = 9; hr = VCALL(m, 10, R4_Insert)(m, key, (d & 1) ? NULL : R4.pv, &rep); snprintf(t1, sizeof(t1), "insert:%08lX,rep%u", H(hr), rep); break; }
        case 1: {
            void *o = NULL;
            hr = VCALL(m, 6, R4_HsObj)(m, key, &o);
            t2[0] = 0;
            if (SUCCEEDED(hr) && o) {
                R4_HS cn = NULL;
                hr2 = VCALL(o, 4, R4_GetHs)(o, &cn);
                r4_hs_out(hr2, cn, t2, sizeof(t2));
            }
            com_rel(o);
            snprintf(t1, sizeof(t1), "lookup:%08lX,o%d,%s", H(hr), o != NULL, t2);
            break;
        }
        case 2: { BYTE f = 9; hr = VCALL(m, 8, R4_HsB)(m, key, &f); snprintf(t1, sizeof(t1), "haskey:%08lX,%u", H(hr), f); break; }
        case 3: hr = VCALL(m, 11, R4_Hs)(m, key); snprintf(t1, sizeof(t1), "remove:%08lX", H(hr)); break;
        case 4: hr = VCALL(m, 12, R4_Void)(m); snprintf(t1, sizeof(t1), "clear:%08lX", H(hr)); break;
        default: snprintf(t1, sizeof(t1), "size"); break;
        }
        hr2 = VCALL(m, 7, R4_GetU32)(m, &n);
        p_WindowsDeleteString(key);
        snprintf(v, vn, "pset:k%u,%s;size%08lX/%u", b % 4, t1, H(hr2), n);
        break;
    }
    case 18: { /* MemoryBuffer: create, reference, byte access, close */
        switch (a % 5) {
        case 0: {
            void *mb = NULL;
            hr = R4.mbf ? VCALL(R4.mbf, 6, R4_U32Obj)(R4.mbf, (b % 4) * 100, &mb) : E_POINTER;
            if (SUCCEEDED(hr) && mb) { com_clear(&R4.mref); com_rel(R4.mb); R4.mb = mb; }
            snprintf(v, vn, "mb:create%u:%08lX", (b % 4) * 100, H(hr));
            break;
        }
        case 1: {
            void *r = NULL;
            hr = R4.mb ? VCALL(R4.mb, 6, R4_Obj)(R4.mb, &r) : E_POINTER;
            if (SUCCEEDED(hr) && r) { com_rel(R4.mref); R4.mref = r; }
            snprintf(v, vn, "mb:ref:%08lX", H(hr));
            break;
        }
        case 2: {
            UINT32 cap = 0;
            hr = R4.mref ? VCALL(R4.mref, 6, R4_GetU32)(R4.mref, &cap) : E_POINTER;
            snprintf(v, vn, "mb:cap:%08lX,%u", H(hr), cap);
            break;
        }
        case 3: {
            void *ba = NULL;
            BYTE *p = NULL;
            UINT32 cap = 0;
            hr = R4.mref ? VCALL(R4.mref, 0, PFN_QI)(R4.mref, &kR4IID_MemBufByteAccess, &ba) : E_POINTER;
            hr2 = (SUCCEEDED(hr) && ba) ? VCALL(ba, 3, R4_GetBuf)(ba, &p, &cap) : hr;
            uint32_t sum = 0;
            if (SUCCEEDED(hr2) && p) {
                for (UINT32 i = 0; i < cap && i < 64; i++) sum += p[i];
                for (UINT32 i = 0; i < cap; i++) p[i] = (BYTE)(i + d);
            }
            com_rel(ba);
            snprintf(v, vn, "mb:bytes:%08lX,%08lX,cap%u,p%d,sum%u", H(hr), H(hr2), cap, p != NULL, sum);
            break;
        }
        default: {
            void *cl = NULL;
            void *o = (b & 1) ? R4.mref : R4.mb;
            hr = o ? VCALL(o, 0, PFN_QI)(o, &kR4IID_Closable, &cl) : E_POINTER;
            hr2 = (SUCCEEDED(hr) && cl) ? VCALL(cl, 6, R4_Void)(cl) : hr;
            com_rel(cl);
            snprintf(v, vn, "mb:close%s:%08lX,%08lX", (b & 1) ? "ref" : "buf", H(hr), H(hr2));
            break;
        }
        }
        break;
    }
    case 19: { /* DataWriter */
        void *w = R4.dw;
        UINT32 n = 0;
        if (!w) { snprintf(v, vn, "dw:nowriter"); break; }
        switch (a % 8) {
        case 0: hr = VCALL(w, 8, R4_PutI)(w, (int)(b % 4)); snprintf(t1, sizeof(t1), "enc%u:%08lX", b % 4, H(hr)); break;
        case 1: hr = VCALL(w, 10, R4_PutI)(w, (int)(b % 3)); snprintf(t1, sizeof(t1), "order%u:%08lX", b % 3, H(hr)); break;
        case 2: hr = VCALL(w, 18, R4_WrI32)(w, (INT32)(b * 65599u)); snprintf(t1, sizeof(t1), "i32:%08lX", H(hr)); break;
        case 3: { UINT32 cu = 0; hr = VCALL(w, 27, R4_HsU32)(w, R4.hs[s], &cu); snprintf(t1, sizeof(t1), "str%d:%08lX,cu%u", s, H(hr), cu); break; }
        case 4: { static const BYTE kB[5] = { 1, 2, 3, 0xFF, 0 }; hr = VCALL(w, 12, R4_WrBytes)(w, b % 6, kB); snprintf(t1, sizeof(t1), "bytes%u:%08lX", b % 6, H(hr)); break; }
        case 5: hr = VCALL(w, 24, R4_WrDbl)(w, (double)b / 3.0); snprintf(t1, sizeof(t1), "dbl:%08lX", H(hr)); break;
        case 6: { UINT32 cu = 0; hr = VCALL(w, 28, R4_HsU32)(w, R4.hs[s], &cu); snprintf(t1, sizeof(t1), "measure%d:%08lX,cu%u", s, H(hr), cu); break; }
        default: { /* DetachBuffer: IBuffer length and bytes */
            void *buf = NULL, *ba = NULL;
            BYTE *p = NULL;
            UINT32 len = 0;
            hr = VCALL(w, 31, R4_Obj)(w, &buf);
            if (SUCCEEDED(hr) && buf) {
                VCALL(buf, 7, R4_GetU32)(buf, &len);
                if (SUCCEEDED(VCALL(buf, 0, PFN_QI)(buf, &kR4IID_BufferByteAccess, &ba)) && ba) VCALL(ba, 3, R4_BufPtr)(ba, &p);
            }
            snprintf(t1, sizeof(t1), "detach:%08lX,len%u,h%08lX", H(hr), len, H(p ? afnv(p, len) : 0));
            com_rel(ba);
            com_rel(buf);
            break;
        }
        }
        hr2 = VCALL(w, 6, R4_GetU32)(w, &n);
        snprintf(v, vn, "dw:%s;unstored%08lX/%u", t1, H(hr2), n);
        break;
    }
    default: { /* RoOriginateError + GetRestrictedErrorInfo */
        static const HRESULT kHr[4] = { E_INVALIDARG, (HRESULT)0x80000013L /* RO_E_CLOSED */, S_OK, E_BOUNDS };
        void *rei = NULL;
        BSTR desc = NULL, rdesc = NULL, sid = NULL;
        HRESULT got = 0;
        BOOL r = (a & 3) ? p_RoOriginateError(kHr[b % 4], R4.hs[s]) : -1;
        hr = (a & 4) ? p_GetRestrictedErrorInfo(&rei) : S_FALSE;
        hr2 = rei ? VCALL(rei, 3, R4_ErrDet)(rei, &desc, &got, &rdesc, &sid) : S_FALSE;
        bstr_a(rdesc, t1, 80);
        snprintf(v, vn, "roerr:hr%u,s%d:orig%d,get%08lX,obj%d,det%08lX,err%08lX,desc%d,r%s,sid%d", b % 4, s, (int)r, H(hr), rei != NULL, H(hr2), H(got),
                 desc != NULL, t1, sid != NULL);
        bstr_free(&desc);
        bstr_free(&rdesc);
        bstr_free(&sid);
        com_rel(rei);
        break;
    }
    }
}

static void fuzz_winrt_hstring_ro(void)
{
    const uint64_t seed = 0x9304A57C1B000004ULL;
    HMODULE m = LoadLibraryA("combase.dll");
    char stage[64] = "nodll";
    int ok = 0;
    memset(&R4, 0, sizeof(R4));
    LOAD(m, RoInitialize); LOAD(m, RoUninitialize); LOAD(m, RoGetActivationFactory); LOAD(m, RoActivateInstance); LOAD(m, RoOriginateError);
    LOAD(m, GetRestrictedErrorInfo); LOAD(m, WindowsCreateString); LOAD(m, WindowsCreateStringReference); LOAD(m, WindowsDeleteString);
    LOAD(m, WindowsDuplicateString); LOAD(m, WindowsGetStringLen); LOAD(m, WindowsGetStringRawBuffer); LOAD(m, WindowsIsStringEmpty);
    LOAD(m, WindowsStringHasEmbeddedNull); LOAD(m, WindowsCompareStringOrdinal); LOAD(m, WindowsSubstring); LOAD(m, WindowsSubstringWithSpecifiedLength);
    LOAD(m, WindowsConcatString); LOAD(m, WindowsReplaceString); LOAD(m, WindowsTrimStringStart); LOAD(m, WindowsTrimStringEnd);
    LOAD(m, WindowsPreallocateStringBuffer); LOAD(m, WindowsPromoteStringBuffer); LOAD(m, WindowsDeleteStringBuffer);
    if (m && p_RoInitialize && p_RoUninitialize && p_RoGetActivationFactory && p_RoActivateInstance && p_RoOriginateError && p_GetRestrictedErrorInfo &&
        p_WindowsCreateString && p_WindowsCreateStringReference && p_WindowsDeleteString && p_WindowsDuplicateString && p_WindowsGetStringLen &&
        p_WindowsGetStringRawBuffer && p_WindowsIsStringEmpty && p_WindowsStringHasEmbeddedNull && p_WindowsCompareStringOrdinal &&
        p_WindowsSubstring && p_WindowsSubstringWithSpecifiedLength && p_WindowsConcatString && p_WindowsReplaceString && p_WindowsTrimStringStart &&
        p_WindowsTrimStringEnd && p_WindowsPreallocateStringBuffer && p_WindowsPromoteStringBuffer && p_WindowsDeleteStringBuffer) {
        HRESULT hr = p_RoInitialize(1 /* RO_INIT_MULTITHREADED */), h1, h2, h3, h4, h5;
        R4.ro = SUCCEEDED(hr);
        R4_HS n1 = r4_tmp(L"Windows.Foundation.Uri"), n2 = r4_tmp(L"Windows.Foundation.PropertyValue"), n3 = r4_tmp(L"Windows.Foundation.Collections.PropertySet"),
              n4 = r4_tmp(L"Windows.Foundation.MemoryBuffer"), n5 = r4_tmp(L"Windows.Storage.Streams.DataWriter");
        void *ps = NULL, *dw = NULL;
        h1 = p_RoGetActivationFactory(n1, &kR4IID_UriFactory, &R4.uf);
        h2 = p_RoGetActivationFactory(n2, &kR4IID_PVStatics, &R4.pvs);
        h3 = p_RoActivateInstance(n3, &ps);
        if (SUCCEEDED(h3) && ps) h3 = VCALL(ps, 0, PFN_QI)(ps, &kR4IID_MapHsObj, &R4.pset);
        com_rel(ps);
        h4 = p_RoGetActivationFactory(n4, &kR4IID_MemBufFactory, &R4.mbf);
        h5 = p_RoActivateInstance(n5, &dw);
        if (SUCCEEDED(h5) && dw) h5 = VCALL(dw, 0, PFN_QI)(dw, &kR4IID_DataWriter, &R4.dw);
        com_rel(dw);
        p_WindowsDeleteString(n1); p_WindowsDeleteString(n2); p_WindowsDeleteString(n3); p_WindowsDeleteString(n4); p_WindowsDeleteString(n5);
        /* HSTRING steps run even without WinRT classes; object steps log "no*" for missing ones */
        ok = 1;
        if (FAILED(h1) || FAILED(h2) || FAILED(h3) || FAILED(h4) || FAILED(h5))
            snprintf(stage, sizeof(stage), "partial:%08lX", H(FAILED(h1) ? h1 : FAILED(h2) ? h2 : FAILED(h3) ? h3 : FAILED(h4) ? h4 : h5));
    }
    run_domain("winrt_hstring_ro", seed, 21, ok, stage, r4_step);
    if (ok) {
        if (R4.buf) p_WindowsDeleteStringBuffer(R4.buf);
        for (int i = 0; i < R4_SLOTS; i++) r4_put(i, NULL, 0);
        com_clear(&R4.mref); com_clear(&R4.mb); com_clear(&R4.mbf); com_clear(&R4.dw); com_clear(&R4.pset); com_clear(&R4.pv); com_clear(&R4.pvs);
        com_clear(&R4.uri[0]); com_clear(&R4.uri[1]); com_clear(&R4.uf);
        if (R4.ro) p_RoUninitialize();
    }
}

/* =========================================================================
 * 5. fuzz.mscms_icc_xform: mscms.dll ICC profile & color transform pipeline. Four profile slots (0: system sRGB
 *    obtained via GetStandardColorSpaceProfileW, path never logged; 1: synthetic in-memory ICC v2 RGB gamma-2.2;
 *    2: synthetic in-memory ICC v2 RGB gamma-1.0 with swapped primaries; 3: synthetic in-memory ICC v2 GRAY or
 *    CreateProfileFromLogColorSpaceW / malformed buffer). Exercises OpenColorProfileW, IsColorProfileValid,
 *    GetColorProfileHeader, GetCountColorProfileElements, GetColorProfileElementTag, IsColorProfileTagPresent,
 *    GetColorProfileElement, GetColorProfileFromHandle, CreateColorTransformW, CreateMultiProfileTransform,
 *    TranslateColors (RGB/XYZ/Lab/CMYK/GRAY/Yxy) and TranslateBitmapBits across multiple BM_* formats.
 * ========================================================================= */
static HPROFILE (WINAPI *p_OpenColorProfileW)(PPROFILE, DWORD, DWORD, DWORD);
static BOOL (WINAPI *p_CloseColorProfile)(HPROFILE);
static BOOL (WINAPI *p_IsColorProfileValid)(HPROFILE, PBOOL);
static BOOL (WINAPI *p_GetColorProfileHeader)(HPROFILE, PPROFILEHEADER);
static BOOL (WINAPI *p_GetCountColorProfileElements)(HPROFILE, PDWORD);
static BOOL (WINAPI *p_GetColorProfileElementTag)(HPROFILE, DWORD, PTAGTYPE);
static BOOL (WINAPI *p_IsColorProfileTagPresent)(HPROFILE, TAGTYPE, PBOOL);
static BOOL (WINAPI *p_GetColorProfileElement)(HPROFILE, TAGTYPE, DWORD, PDWORD, PVOID, PBOOL);
static BOOL (WINAPI *p_GetColorProfileFromHandle)(HPROFILE, PBYTE, PDWORD);
static BOOL (WINAPI *p_CreateProfileFromLogColorSpaceW)(LPLOGCOLORSPACEW, PBYTE *);
static BOOL (WINAPI *p_GetStandardColorSpaceProfileW)(PCWSTR, DWORD, PWSTR, PDWORD);
static HTRANSFORM (WINAPI *p_CreateColorTransformW)(LPLOGCOLORSPACEW, HPROFILE, HPROFILE, DWORD);
static HTRANSFORM (WINAPI *p_CreateMultiProfileTransform)(PHPROFILE, DWORD, PDWORD, DWORD, DWORD, DWORD);
static BOOL (WINAPI *p_DeleteColorTransform)(HTRANSFORM);
static BOOL (WINAPI *p_TranslateColors)(HTRANSFORM, PCOLOR, DWORD, COLORTYPE, PCOLOR, COLORTYPE);
static BOOL (WINAPI *p_TranslateBitmapBits)(HTRANSFORM, PVOID, BMFORMAT, DWORD, DWORD, DWORD, PVOID, BMFORMAT, DWORD, PBMCALLBACKFN, LPARAM);

#define M5_PROFS 4
#define M5_XFORMS 3
static struct {
    HPROFILE prof[M5_PROFS];
    int pkind[M5_PROFS];
    HTRANSFORM xf[M5_XFORMS];
    BYTE icc_rgb1[768], icc_rgb2[768], icc_gray[512], icc_bad[64];
    DWORD sz_rgb1, sz_rgb2, sz_gray;
    WCHAR srgb_path[MAX_PATH];
    int has_srgb;
} M5;

static void m5_be32(BYTE *p, uint32_t v)
{
    p[0] = (BYTE)(v >> 24); p[1] = (BYTE)(v >> 16); p[2] = (BYTE)(v >> 8); p[3] = (BYTE)v;
}

static void m5_be16(BYTE *p, uint16_t v)
{
    p[0] = (BYTE)(v >> 8); p[1] = (BYTE)v;
}

static uint32_t m5_tag(char a, char b, char c, char d)
{
    return ((uint32_t)(BYTE)a << 24) | ((uint32_t)(BYTE)b << 16) | ((uint32_t)(BYTE)c << 8) | (uint32_t)(BYTE)d;
}

/* Build a minimal valid ICC v2.1.0 display profile (gray==0 -> RGB, gray==1 -> GRAY). */
static DWORD m5_build_icc(BYTE *buf, size_t cap, int gray, int swap_rg, uint16_t gamma88)
{
    static const uint32_t kPrim[2][9] = {
        { 0x00006FA2u, 0x000038F5u, 0x00000390u, 0x00006299u, 0x0000B785u, 0x000018DAu, 0x000024A0u, 0x00000F84u, 0x0000B6CFu },
        { 0x00006299u, 0x0000B785u, 0x000018DAu, 0x00006FA2u, 0x000038F5u, 0x00000390u, 0x000024A0u, 0x00000F84u, 0x0000B6CFu },
    };
    const char *desc = gray ? "SW93 Gray" : (swap_rg ? "SW93 AltRGB" : "SW93 sRGB");
    const char *cprt = "SW93 Public";
    uint32_t ntags = gray ? 4u : 9u;
    DWORD off = 128u + 4u + ntags * 12u;
    DWORD t_desc, s_desc, t_cprt, s_cprt, t_wtpt, t_r, t_g, t_b, t_trc, s_trc;
    BYTE *ent = buf + 132;
    if (cap < 512) return 0;
    memset(buf, 0, cap);
    m5_be32(buf + 4, m5_tag('M', 'S', 'F', 'T'));
    m5_be32(buf + 8, 0x02100000u);
    m5_be32(buf + 12, m5_tag('m', 'n', 't', 'r'));
    m5_be32(buf + 16, gray ? m5_tag('G', 'R', 'A', 'Y') : m5_tag('R', 'G', 'B', ' '));
    m5_be32(buf + 20, m5_tag('X', 'Y', 'Z', ' '));
    m5_be16(buf + 24, 2025); m5_be16(buf + 26, 1); m5_be16(buf + 28, 1);
    m5_be32(buf + 36, m5_tag('a', 'c', 's', 'p'));
    m5_be32(buf + 40, m5_tag('M', 'S', 'F', 'T'));
    m5_be32(buf + 48, m5_tag('S', 'W', '9', '3'));
    m5_be32(buf + 68, 0x0000F6D6u); m5_be32(buf + 72, 0x00010000u); m5_be32(buf + 76, 0x0000D32Du);
    m5_be32(buf + 80, m5_tag('S', 'W', '9', '3'));
    m5_be32(buf + 128, ntags);

    /* desc tag */
    t_desc = off;
    {
        uint32_t dl = (uint32_t)strlen(desc) + 1u;
        m5_be32(buf + off, m5_tag('d', 'e', 's', 'c'));
        m5_be32(buf + off + 8, dl);
        memcpy(buf + off + 12, desc, dl);
        s_desc = 12u + dl + 78u;
        off = (off + s_desc + 3u) & ~3u;
    }
    /* cprt tag */
    t_cprt = off;
    {
        uint32_t cl = (uint32_t)strlen(cprt) + 1u;
        m5_be32(buf + off, m5_tag('t', 'e', 'x', 't'));
        memcpy(buf + off + 8, cprt, cl);
        s_cprt = 8u + cl;
        off = (off + s_cprt + 3u) & ~3u;
    }
    /* wtpt tag */
    t_wtpt = off;
    m5_be32(buf + off, m5_tag('X', 'Y', 'Z', ' '));
    m5_be32(buf + off + 8, 0x0000F6D6u); m5_be32(buf + off + 12, 0x00010000u); m5_be32(buf + off + 16, 0x0000D32Du);
    off += 20u;

    /* curv TRC tag (shared across r/g/b in RGB profiles) */
    t_trc = off;
    m5_be32(buf + off, m5_tag('c', 'u', 'r', 'v'));
    if (gamma88 == 0x0100u) {
        m5_be32(buf + off + 8, 0);
        s_trc = 12u;
    } else {
        m5_be32(buf + off + 8, 1);
        m5_be16(buf + off + 12, gamma88);
        s_trc = 14u;
    }
    off = (off + s_trc + 3u) & ~3u;

    t_r = t_g = t_b = 0;
    if (!gray) {
        const uint32_t *pr = kPrim[swap_rg ? 1 : 0];
        t_r = off; m5_be32(buf + off, m5_tag('X', 'Y', 'Z', ' ')); m5_be32(buf + off + 8, pr[0]); m5_be32(buf + off + 12, pr[1]); m5_be32(buf + off + 16, pr[2]); off += 20u;
        t_g = off; m5_be32(buf + off, m5_tag('X', 'Y', 'Z', ' ')); m5_be32(buf + off + 8, pr[3]); m5_be32(buf + off + 12, pr[4]); m5_be32(buf + off + 16, pr[5]); off += 20u;
        t_b = off; m5_be32(buf + off, m5_tag('X', 'Y', 'Z', ' ')); m5_be32(buf + off + 8, pr[6]); m5_be32(buf + off + 12, pr[7]); m5_be32(buf + off + 16, pr[8]); off += 20u;
    }

#define M5_ENT(sig, o_, s_) do { m5_be32(ent, (sig)); m5_be32(ent + 4, (o_)); m5_be32(ent + 8, (s_)); ent += 12; } while (0)
    M5_ENT(m5_tag('d', 'e', 's', 'c'), t_desc, s_desc);
    M5_ENT(m5_tag('c', 'p', 'r', 't'), t_cprt, s_cprt);
    M5_ENT(m5_tag('w', 't', 'p', 't'), t_wtpt, 20u);
    if (gray) {
        M5_ENT(m5_tag('k', 'T', 'R', 'C'), t_trc, s_trc);
    } else {
        M5_ENT(m5_tag('r', 'X', 'Y', 'Z'), t_r, 20u);
        M5_ENT(m5_tag('g', 'X', 'Y', 'Z'), t_g, 20u);
        M5_ENT(m5_tag('b', 'X', 'Y', 'Z'), t_b, 20u);
        M5_ENT(m5_tag('r', 'T', 'R', 'C'), t_trc, s_trc);
        M5_ENT(m5_tag('g', 'T', 'R', 'C'), t_trc, s_trc);
        M5_ENT(m5_tag('b', 'T', 'R', 'C'), t_trc, s_trc);
    }
#undef M5_ENT
    m5_be32(buf, off);
    return off;
}

static void m5_fill_lcs(LOGCOLORSPACEW *lcs, int kind)
{
    memset(lcs, 0, sizeof(*lcs));
    lcs->lcsSignature = 0x50534F43u /* PSOC */;
    lcs->lcsVersion = 0x400;
    lcs->lcsSize = sizeof(*lcs);
    lcs->lcsIntent = (kind & 1) ? LCS_GM_BUSINESS : LCS_GM_IMAGES;
    if (kind == 0 || kind == 1) {
        lcs->lcsCSType = 0x73524742u /* sRGB */;
    } else if (kind == 2) {
        lcs->lcsCSType = LCS_CALIBRATED_RGB;
        /* sRGB primaries in FXPT2DOT30 */
        lcs->lcsEndpoints.ciexyzRed.ciexyzX = 0x28F5C28F;   /* 0.64 */
        lcs->lcsEndpoints.ciexyzRed.ciexyzY = 0x1547AE14;   /* 0.33 */
        lcs->lcsEndpoints.ciexyzRed.ciexyzZ = 0x01EB851F;   /* 0.03 */
        lcs->lcsEndpoints.ciexyzGreen.ciexyzX = 0x13333333; /* 0.30 */
        lcs->lcsEndpoints.ciexyzGreen.ciexyzY = 0x26666666; /* 0.60 */
        lcs->lcsEndpoints.ciexyzGreen.ciexyzZ = 0x06666666; /* 0.10 */
        lcs->lcsEndpoints.ciexyzBlue.ciexyzX = 0x0999999A;  /* 0.15 */
        lcs->lcsEndpoints.ciexyzBlue.ciexyzY = 0x03D70A3D;  /* 0.06 */
        lcs->lcsEndpoints.ciexyzBlue.ciexyzZ = 0x328F5C29;  /* 0.79 */
        lcs->lcsGammaRed = 0x00023333;
        lcs->lcsGammaGreen = 0x00023333;
        lcs->lcsGammaBlue = 0x00023333;
    } else {
        lcs->lcsSignature = 0x12345678; /* invalid signature */
    }
}

static size_t m5_col_bytes(COLORTYPE ct)
{
    switch (ct) {
    case COLOR_GRAY: return sizeof(struct GRAYCOLOR);
    case COLOR_CMYK: return sizeof(struct CMYKCOLOR);
    default: return sizeof(struct RGBCOLOR); /* RGB, XYZ, Yxy, Lab are all 3xWORD = 6 bytes */
    }
}

static void m5_open_slot(int slot, int kind, char *o, size_t on)
{
    PROFILE p;
    HPROFILE h = NULL;
    DWORD gle = 0;
    memset(&p, 0, sizeof(p));
    if (kind == 0 && M5.has_srgb) {
        p.dwType = PROFILE_FILENAME;
        p.pProfileData = M5.srgb_path;
        p.cbDataSize = (DWORD)((wcslen(M5.srgb_path) + 1) * sizeof(WCHAR));
    } else if (kind == 1) {
        p.dwType = PROFILE_MEMBUFFER; p.pProfileData = M5.icc_rgb1; p.cbDataSize = M5.sz_rgb1;
    } else if (kind == 2) {
        p.dwType = PROFILE_MEMBUFFER; p.pProfileData = M5.icc_rgb2; p.cbDataSize = M5.sz_rgb2;
    } else if (kind == 3) {
        p.dwType = PROFILE_MEMBUFFER; p.pProfileData = M5.icc_gray; p.cbDataSize = M5.sz_gray;
    } else if (kind == 4) {
        p.dwType = PROFILE_MEMBUFFER; p.pProfileData = M5.icc_bad; p.cbDataSize = sizeof(M5.icc_bad);
    } else {
        p.dwType = 99; p.pProfileData = M5.icc_rgb1; p.cbDataSize = 16;
    }
    SetLastError(0);
    h = p_OpenColorProfileW(&p, PROFILE_READ, FILE_SHARE_READ, OPEN_EXISTING);
    gle = h ? 0 : GetLastError();
    if (h) {
        if (M5.prof[slot]) p_CloseColorProfile(M5.prof[slot]);
        M5.prof[slot] = h;
        M5.pkind[slot] = kind;
    }
    if (o) snprintf(o, on, "open:%d,k%d:%d,e%lu", slot, kind, h != NULL, H(gle));
}

static void m5_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    int ps = (int)(a % M5_PROFS), ps2 = (int)(b % M5_PROFS), xs = (int)(c % M5_XFORMS);
    HPROFILE hp = M5.prof[ps];
    HTRANSFORM hx = M5.xf[xs];
    DWORD gle = 0;
    BOOL ok;
    switch (op) {
    case 0: /* open / reopen profile slot */
        m5_open_slot(ps, (int)(b % 6), v, vn);
        break;
    case 1: { /* CloseColorProfile on slot 3 (keeps 0..2 mostly populated) or invalid NULL */
        int slot = (a & 1) ? 3 : ps;
        HPROFILE h = (b % 5 == 0) ? NULL : M5.prof[slot];
        SetLastError(0);
        ok = p_CloseColorProfile(h);
        gle = ok ? 0 : GetLastError();
        if (ok && h) { M5.prof[slot] = NULL; M5.pkind[slot] = -1; }
        snprintf(v, vn, "close:%d,null%d:%d,e%lu", slot, b % 5 == 0, (int)ok, H(gle));
        break;
    }
    case 2: { /* IsColorProfileValid */
        BOOL valid = -1;
        SetLastError(0);
        ok = p_IsColorProfileValid((b % 7 == 0) ? NULL : hp, &valid);
        gle = ok ? 0 : GetLastError();
        snprintf(v, vn, "valid:%d,k%d,null%d:%d,v%d,e%lu", ps, M5.pkind[ps], b % 7 == 0, (int)ok, (int)valid, H(gle));
        break;
    }
    case 3: { /* GetColorProfileHeader */
        PROFILEHEADER ph;
        memset(&ph, 0, sizeof(ph));
        SetLastError(0);
        ok = p_GetColorProfileHeader((b % 7 == 0) ? NULL : hp, &ph);
        gle = ok ? 0 : GetLastError();
        if (ok) snprintf(v, vn, "hdr:%d,k%d:1,cls%08lX,cs%08lX,pcs%08lX,sig%08lX,ri%lu,v%08lX,ill%08lX/%08lX/%08lX",
                         ps, M5.pkind[ps], H(ph.phClass), H(ph.phDataColorSpace), H(ph.phConnectionSpace), H(ph.phSignature),
                         H(ph.phRenderingIntent), H(ph.phVersion), H(ph.phIlluminant.ciexyzX), H(ph.phIlluminant.ciexyzY), H(ph.phIlluminant.ciexyzZ));
        else snprintf(v, vn, "hdr:%d,k%d,null%d:0,e%lu", ps, M5.pkind[ps], b % 7 == 0, H(gle));
        break;
    }
    case 4: { /* GetCountColorProfileElements + GetColorProfileElementTag */
        DWORD cnt = 0;
        TAGTYPE tag = 0;
        DWORD idx = 1u + (b % 12u);
        SetLastError(0);
        ok = p_GetCountColorProfileElements(hp, &cnt);
        gle = ok ? 0 : GetLastError();
        BOOL ok2 = FALSE;
        DWORD gle2 = 0;
        if (ok) {
            SetLastError(0);
            ok2 = p_GetColorProfileElementTag(hp, idx, &tag);
            gle2 = ok2 ? 0 : GetLastError();
        }
        /* System sRGB tag count/order could theoretically change across OS versions, but is fixed on Win11 26100. */
        snprintf(v, vn, "tags:%d,k%d,i%lu:%d,cnt%lu,e%lu;t%d,%08lX,e%lu", ps, M5.pkind[ps], H(idx), (int)ok, H(cnt), H(gle), (int)ok2, H(tag), H(gle2));
        break;
    }
    case 5: { /* IsColorProfileTagPresent + GetColorProfileElement (size query + read) */
        static const uint32_t kTags[8] = {
            0x64657363u /* desc */, 0x63707274u /* cprt */, 0x77747074u /* wtpt */, 0x7258595Au /* rXYZ */,
            0x72545243u /* rTRC */, 0x67545243u /* gTRC */, 0x6B545243u /* kTRC */, 0x7A7A7A7Au /* zzzz */
        };
        TAGTYPE tag = kTags[b % 8];
        BOOL pres = -1, ref = -1;
        DWORD cb = 0, off = (d & 1) ? 4u : 0u;
        BYTE buf[64];
        memset(buf, 0, sizeof(buf));
        SetLastError(0);
        ok = p_IsColorProfileTagPresent(hp, tag, &pres);
        gle = ok ? 0 : GetLastError();
        BOOL ok_sz = p_GetColorProfileElement(hp, tag, off, &cb, NULL, &ref);
        DWORD gle_sz = ok_sz ? 0 : GetLastError();
        DWORD rd = (d & 2) ? 12u : (DWORD)sizeof(buf);
        if (cb && cb < rd) rd = cb;
        BOOL ref2 = -1;
        BOOL ok_rd = p_GetColorProfileElement(hp, tag, off, &rd, buf, &ref2);
        DWORD gle_rd = ok_rd ? 0 : GetLastError();
        snprintf(v, vn, "elem:%d,k%d,%08lX,o%lu:p%d/%d/e%lu,sz%d/%lu/r%d/e%lu,rd%d/%lu/r%d/e%lu/h%08lX",
                 ps, M5.pkind[ps], H(tag), H(off), (int)ok, (int)pres, H(gle), (int)ok_sz, H(cb), (int)ref, H(gle_sz),
                 (int)ok_rd, H(rd), (int)ref2, H(gle_rd), H(ok_rd ? afnv(buf, rd <= sizeof(buf) ? rd : sizeof(buf)) : 0));
        break;
    }
    case 6: { /* GetColorProfileFromHandle */
        DWORD cb = 0;
        BYTE buf[768];
        memset(buf, 0, sizeof(buf));
        SetLastError(0);
        ok = p_GetColorProfileFromHandle(hp, NULL, &cb);
        gle = ok ? 0 : GetLastError();
        DWORD cb2 = (b & 1) ? 16u : (DWORD)sizeof(buf);
        BOOL ok2 = p_GetColorProfileFromHandle(hp, buf, &cb2);
        DWORD gle2 = ok2 ? 0 : GetLastError();
        /* Only hash static synthetic profiles (pkind 1..4); system sRGB (0) and CreateProfileFromLogColorSpaceW (6, wall-clock phDateTime) log size/status only. */
        uint32_t h = (ok2 && M5.pkind[ps] >= 1 && M5.pkind[ps] <= 4) ? afnv(buf, cb2 <= sizeof(buf) ? cb2 : sizeof(buf)) : 0;
        snprintf(v, vn, "fromh:%d,k%d,sm%u:sz%d/%lu/e%lu,rd%d/%lu/e%lu,h%08lX", ps, M5.pkind[ps], b & 1, (int)ok, H(cb > 0), H(gle), (int)ok2, H(cb2 > 0), H(gle2), H(h));
        break;
    }
    case 7: { /* CreateProfileFromLogColorSpaceW -> open & validate */
        LOGCOLORSPACEW lcs;
        PBYTE pb = NULL;
        m5_fill_lcs(&lcs, (int)(b % 4));
        SetLastError(0);
        ok = p_CreateProfileFromLogColorSpaceW(&lcs, &pb);
        gle = ok ? 0 : GetLastError();
        int opened = 0, valid = -1;
        if (ok && pb) {
            DWORD sz = ((DWORD)pb[0] << 24) | ((DWORD)pb[1] << 16) | ((DWORD)pb[2] << 8) | (DWORD)pb[3];
            PROFILE p = { PROFILE_MEMBUFFER, pb, sz };
            HPROFILE h = (sz >= 128 && sz <= 65536) ? p_OpenColorProfileW(&p, PROFILE_READ, FILE_SHARE_READ, OPEN_EXISTING) : NULL;
            if (h) {
                opened = 1;
                p_IsColorProfileValid(h, &valid);
                if (d & 1) { if (M5.prof[3]) p_CloseColorProfile(M5.prof[3]); M5.prof[3] = h; M5.pkind[3] = 6; }
                else p_CloseColorProfile(h);
            }
            GlobalFree(pb);
        }
        snprintf(v, vn, "fromlcs:k%u:%d,e%lu,op%d,v%d", b % 4, (int)ok, H(gle), opened, valid);
        break;
    }
    case 8: { /* CreateColorTransformW */
        static const DWORD kFl[6] = { NORMAL_MODE, BEST_MODE, FAST_TRANSLATE, PROOF_MODE, BEST_MODE | ENABLE_GAMUT_CHECKING, 0x80000000u };
        LOGCOLORSPACEW lcs;
        m5_fill_lcs(&lcs, (int)(b % 4));
        HPROFILE tgt = (d & 1) ? M5.prof[ps2] : NULL;
        SetLastError(0);
        HTRANSFORM xf = p_CreateColorTransformW(&lcs, hp, tgt, kFl[d % 6]);
        gle = xf ? 0 : GetLastError();
        if (xf) {
            if (M5.xf[xs]) p_DeleteColorTransform(M5.xf[xs]);
            M5.xf[xs] = xf;
        }
        snprintf(v, vn, "mkxf:%d,lcs%u,p%d(k%d),t%d,f%08lX:%d,e%lu", xs, b % 4, ps, M5.pkind[ps], (d & 1) ? M5.pkind[ps2] : -1, H(kFl[d % 6]), xf != NULL, H(gle));
        break;
    }
    case 9: case 10: { /* CreateMultiProfileTransform (2 or 3 profiles, or error cases) */
        static const DWORD kInt[4] = { INTENT_PERCEPTUAL, INTENT_RELATIVE_COLORIMETRIC, INTENT_SATURATION, INTENT_ABSOLUTE_COLORIMETRIC };
        static const DWORD kFl[4] = { NORMAL_MODE, BEST_MODE, FAST_TRANSLATE, PROOF_MODE };
        HPROFILE arr[3];
        DWORD ints[3];
        DWORD np = (op == 9) ? 2u : ((d % 5 == 0) ? 0u : 3u);
        DWORD ni = (d & 1) ? 1u : (np ? np : 1u);
        arr[0] = M5.prof[ps];
        arr[1] = M5.prof[ps2];
        arr[2] = M5.prof[(ps + 1) % M5_PROFS];
        ints[0] = kInt[b % 4];
        ints[1] = kInt[(b >> 2) % 4];
        ints[2] = kInt[(b >> 4) % 4];
        SetLastError(0);
        HTRANSFORM xf = p_CreateMultiProfileTransform(arr, np, ints, ni, kFl[(d >> 2) % 4], INDEX_DONT_CARE);
        gle = xf ? 0 : GetLastError();
        if (xf) {
            if (M5.xf[xs]) p_DeleteColorTransform(M5.xf[xs]);
            M5.xf[xs] = xf;
        }
        snprintf(v, vn, "mkmulti:%d,np%lu,ni%lu,k%d/%d,i%lu,f%05lX:%d,e%lu", xs, H(np), H(ni), M5.pkind[ps], M5.pkind[ps2], H(ints[0]), H(kFl[(d >> 2) % 4]), xf != NULL, H(gle));
        break;
    }
    case 11: { /* DeleteColorTransform */
        HTRANSFORM h = (b % 5 == 0) ? NULL : M5.xf[xs];
        SetLastError(0);
        ok = p_DeleteColorTransform(h);
        gle = ok ? 0 : GetLastError();
        if (ok && h) M5.xf[xs] = NULL;
        snprintf(v, vn, "delxf:%d,null%d:%d,e%lu", xs, b % 5 == 0, (int)ok, H(gle));
        break;
    }
    case 12: case 13: case 14: { /* TranslateColors across RGB/XYZ/Lab/CMYK/GRAY/Yxy */
        static const COLORTYPE kCt[6] = { COLOR_RGB, COLOR_XYZ, COLOR_Lab, COLOR_CMYK, COLOR_GRAY, COLOR_Yxy };
        COLORTYPE cin = kCt[a % 6], cout = kCt[b % 6];
        COLOR in[8], out[8];
        DWORD n = 1u + (d % 8u);
        memset(in, 0, sizeof(in));
        memset(out, 0, sizeof(out));
        for (DWORD i = 0; i < n; i++) {
            WORD v0 = (WORD)((i * 9001u + d * 131u) & 0xFFFFu);
            WORD v1 = (WORD)((i * 5113u + a * 257u) & 0xFFFFu);
            WORD v2 = (WORD)((i * 3319u + b * 521u) & 0xFFFFu);
            WORD v3 = (WORD)((i * 1237u) & 0x7FFFu);
            if (cin == COLOR_GRAY) in[i].gray.gray = v0;
            else if (cin == COLOR_CMYK) { in[i].cmyk.cyan = v0; in[i].cmyk.magenta = v1; in[i].cmyk.yellow = v2; in[i].cmyk.black = v3; }
            else { in[i].rgb.red = v0; in[i].rgb.green = v1; in[i].rgb.blue = v2; }
        }
        SetLastError(0);
        ok = p_TranslateColors(hx, in, n, cin, out, cout);
        gle = ok ? 0 : GetLastError();
        uint32_t h = 2166136261u;
        if (ok) {
            size_t cb = m5_col_bytes(cout);
            for (DWORD i = 0; i < n; i++) h = fnv_acc(h, &out[i], cb);
        } else h = 0;
        snprintf(v, vn, "xcol:%d,n%lu,%d->%d:%d,e%lu,h%08lX", xs, H(n), (int)cin, (int)cout, (int)ok, H(gle), H(h));
        break;
    }
    case 15: case 16: case 17: { /* TranslateBitmapBits across multiple BM_* formats */
        static const BMFORMAT kBm[8] = {
            BM_RGBTRIPLETS, BM_BGRTRIPLETS, BM_xRGBQUADS, BM_xBGRQUADS, BM_565RGB, BM_GRAY, BM_16b_RGB, BM_CMYKQUADS
        };
        static const DWORD kBpp[8] = { 3, 3, 4, 4, 2, 1, 6, 4 };
        int fi = (int)(a % 8), fo = (int)(b % 8);
        DWORD w = 1u + (d % 8u), ht = 1u + ((d >> 3) % 4u);
        DWORD sin_ = ((w * kBpp[fi] + 3u) & ~3u);
        DWORD sout = ((w * kBpp[fo] + 3u) & ~3u);
        BYTE src[256], dst[256];
        memset(src, 0, sizeof(src));
        memset(dst, 0xA5, sizeof(dst));
        for (DWORD i = 0; i < sin_ * ht && i < sizeof(src); i++) src[i] = (BYTE)((i * 37u + d * 13u) & 0xFFu);
        SetLastError(0);
        ok = p_TranslateBitmapBits(hx, src, kBm[fi], w, ht, (d & 64) ? sin_ : 0u, dst, kBm[fo], (d & 128) ? sout : 0u, NULL, 0);
        gle = ok ? 0 : GetLastError();
        uint32_t h = 2166136261u;
        if (ok) {
            /* Hash only pixel bytes inside width*bpp per row (padding bytes may be untouched by some CMM paths). */
            DWORD row_px = w * kBpp[fo];
            for (DWORD y = 0; y < ht; y++) h = fnv_acc(h, dst + y * sout, row_px);
        } else h = 0;
        snprintf(v, vn, "xbmp:%d,%dx%d,f%d->%d,st%u:%d,e%lu,h%08lX", xs, (int)w, (int)ht, fi, fo, (d >> 6) & 3, (int)ok, H(gle), H(h));
        break;
    }
    default: { /* GetStandardColorSpaceProfileW edge cases (never logging the path) */
        static const DWORD kScs[4] = { 0x73524742u /* sRGB */, 0x57696E20u /* Win  */, 0x12345678u, 0 };
        WCHAR buf[MAX_PATH];
        DWORD cb = (b & 1) ? 4u : (DWORD)sizeof(buf);
        memset(buf, 0, sizeof(buf));
        SetLastError(0);
        ok = p_GetStandardColorSpaceProfileW(NULL, kScs[a % 4], (b & 2) ? NULL : buf, &cb);
        gle = ok ? 0 : GetLastError();
        snprintf(v, vn, "stdscs:%u,sm%u,np%u:%d,has%d,e%lu", a % 4, b & 1, (b >> 1) & 1, (int)ok, cb > 2, H(gle));
        break;
    }
    }
}

static void fuzz_mscms_icc_xform(void)
{
    const uint64_t seed = 0x9305C01051CC0005ULL;
    HMODULE m = LoadLibraryA("mscms.dll");
    char stage[48] = "nodll";
    int ok = 0;
    memset(&M5, 0, sizeof(M5));
    for (int i = 0; i < M5_PROFS; i++) M5.pkind[i] = -1;
    LOAD(m, OpenColorProfileW); LOAD(m, CloseColorProfile); LOAD(m, IsColorProfileValid); LOAD(m, GetColorProfileHeader);
    LOAD(m, GetCountColorProfileElements); LOAD(m, GetColorProfileElementTag); LOAD(m, IsColorProfileTagPresent);
    LOAD(m, GetColorProfileElement); LOAD(m, GetColorProfileFromHandle); LOAD(m, CreateProfileFromLogColorSpaceW);
    LOAD(m, GetStandardColorSpaceProfileW); LOAD(m, CreateColorTransformW); LOAD(m, CreateMultiProfileTransform);
    LOAD(m, DeleteColorTransform); LOAD(m, TranslateColors); LOAD(m, TranslateBitmapBits);
    if (m && p_OpenColorProfileW && p_CloseColorProfile && p_IsColorProfileValid && p_GetColorProfileHeader &&
        p_GetCountColorProfileElements && p_GetColorProfileElementTag && p_IsColorProfileTagPresent && p_GetColorProfileElement &&
        p_GetColorProfileFromHandle && p_CreateProfileFromLogColorSpaceW && p_GetStandardColorSpaceProfileW &&
        p_CreateColorTransformW && p_CreateMultiProfileTransform && p_DeleteColorTransform && p_TranslateColors && p_TranslateBitmapBits) {
        DWORD cb = sizeof(M5.srgb_path);
        M5.sz_rgb1 = m5_build_icc(M5.icc_rgb1, sizeof(M5.icc_rgb1), 0, 0, 0x0233u);
        M5.sz_rgb2 = m5_build_icc(M5.icc_rgb2, sizeof(M5.icc_rgb2), 0, 1, 0x0100u);
        M5.sz_gray = m5_build_icc(M5.icc_gray, sizeof(M5.icc_gray), 1, 0, 0x0233u);
        memset(M5.icc_bad, 0x42, sizeof(M5.icc_bad));
        M5.has_srgb = p_GetStandardColorSpaceProfileW(NULL, 0x73524742u /* sRGB */, M5.srgb_path, &cb) && M5.srgb_path[0];
        m5_open_slot(0, M5.has_srgb ? 0 : 1, NULL, 0);
        m5_open_slot(1, 1, NULL, 0);
        m5_open_slot(2, 2, NULL, 0);
        m5_open_slot(3, 3, NULL, 0);
        if (M5.prof[1] && M5.prof[2]) {
            HPROFILE arr[2] = { M5.prof[1], M5.prof[2] };
            DWORD intent = INTENT_PERCEPTUAL;
            M5.xf[0] = p_CreateMultiProfileTransform(arr, 2, &intent, 1, NORMAL_MODE, INDEX_DONT_CARE);
        }
        ok = 1;
    }
    run_domain("mscms_icc_xform", seed, 19, ok, stage, m5_step);
    for (int i = 0; i < M5_XFORMS; i++) if (M5.xf[i]) p_DeleteColorTransform(M5.xf[i]);
    for (int i = 0; i < M5_PROFS; i++) if (M5.prof[i]) p_CloseColorProfile(M5.prof[i]);
}

int main(void)
{
    typedef HRESULT (WINAPI *PFN_WerSetFlags)(DWORD);
    PFN_WerSetFlags pWer = NULL;
    FARPROC fp = GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "WerSetFlags");
    setvbuf(stdout, NULL, _IONBF, 0);
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
    memcpy(&pWer, &fp, sizeof(fp));
    if (pWer) pWer(0x20 /* WER_FAULT_REPORTING_NO_UI */);
#ifndef _MSC_VER
    g_main_tid = GetCurrentThreadId();
    AddVectoredExceptionHandler(1, step_veh);
#endif
    common_init();
    printf("# sweep93_oracle: 5 stateful ESENT-JET/WebServices-XML-Heap/OLE-TypeLib/WinRT-HSTRING/MSCMS-ICC fuzzers x 200 steps = 1000 transitions\n");
    fuzz_esent_jet_db();
    fuzz_ws_xml_heap();
    fuzz_ole_typelib_itf();
    fuzz_winrt_hstring_ro();
    fuzz_mscms_icc_xform();
    fflush(stdout);
    return 0;
}
