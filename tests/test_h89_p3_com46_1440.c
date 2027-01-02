/*
 * Regression test for H84-AV-12 Wave 46 + H87-PRF-06:
 * Fault-safe COM/export out-params, multi-out non-clobber, partial-page array rollback,
 * zero struct-padding leaks, refcount/allocation rollback, SysvScopedLock sweep, and x64
 * XMM6-15 preservation across:
 *   - src/ole32_ole.cpp
 *   - src/shelllink.cpp
 *   - src/shlwapi_misc.cpp
 */
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#include <ole2.h>
#include <shlobj.h>
#include <shlwapi.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_fail;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%d]: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

#ifdef __x86_64__
typedef struct { uint64_t lo, hi; } xmm128_t;
static const xmm128_t g_xmm_pat[10] = {
    { 0x1111111122222222ULL, 0x3333333344444444ULL },
    { 0x5555555566666666ULL, 0x7777777788888888ULL },
    { 0x99999999aaaaaaaaULL, 0xbbbbbbbbccccccccULL },
    { 0xddddddddeeeeeeeeULL, 0xffffffff01234567ULL },
    { 0x89abcdef10203040ULL, 0x5060708090a0b0c0ULL },
    { 0xd0e0f00102030405ULL, 0x060708090a0b0c0dULL },
    { 0x0e0f1a2b3c4d5e6fULL, 0x708192a3b4c5d6e7ULL },
    { 0xf8e9dacb9a8b7c6dULL, 0x5e4f30211203f4e5ULL },
    { 0xdeadbeefcafebabeULL, 0xfeedfacebaadf00dULL },
    { 0x0102030405060708ULL, 0x1112131415161718ULL },
};
static __attribute__((noinline)) void load_xmm_canary(xmm128_t *saved)
{
    __asm__ __volatile__(
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(saved), "r"(g_xmm_pat) : "memory");
}
static __attribute__((noinline)) int check_and_restore_xmm(const xmm128_t *saved)
{
    xmm128_t cur[10];
    __asm__ __volatile__(
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(cur), "r"(saved) : "memory");
    return memcmp(cur, g_xmm_pat, sizeof(cur)) == 0;
}
#define XMM_BEGIN() xmm128_t _xmm_saved[10]; load_xmm_canary(_xmm_saved)
#define XMM_END(tag) CHECK(check_and_restore_xmm(_xmm_saved), "XMM6-15 clobbered in %s", (tag))
#else
#define XMM_BEGIN() ((void)0)
#define XMM_END(tag) ((void)0)
#endif

static BYTE *g_ro;
static BYTE *g_na;
static BYTE *g_split; /* page 0 RW, page 1 RO */

static void init_guard_pages(void)
{
    DWORD old = 0;
    g_ro = (BYTE *)VirtualAlloc(NULL, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    g_na = (BYTE *)VirtualAlloc(NULL, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    g_split = (BYTE *)VirtualAlloc(NULL, 0x2000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(g_ro && g_na && g_split, "VirtualAlloc guard pages");
    memset(g_ro, 0xA5, 0x1000);
    CHECK(VirtualProtect(g_ro, 0x1000, PAGE_READONLY, &old), "protect g_ro");
    CHECK(VirtualProtect(g_split + 0x1000, 0x1000, PAGE_READONLY, &old), "protect g_split+0x1000");
}

/* ---- minimal fake IAdviseSink for DataAdviseHolder / StatEnum ---- */
typedef struct FakeSink {
    const IAdviseSinkVtbl *lpVtbl;
    LONG refs;
} FakeSink;

static HRESULT WINAPI fake_sink_qi(IAdviseSink *iface, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IAdviseSink)) {
        *ppv = iface;
        IAdviseSink_AddRef(iface);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI fake_sink_addref(IAdviseSink *iface)
{
    return (ULONG)InterlockedIncrement(&((FakeSink *)iface)->refs);
}
static ULONG WINAPI fake_sink_release(IAdviseSink *iface)
{
    return (ULONG)InterlockedDecrement(&((FakeSink *)iface)->refs);
}
static void WINAPI fake_sink_ondata(IAdviseSink *iface, FORMATETC *f, STGMEDIUM *m) { (void)iface; (void)f; (void)m; }
static void WINAPI fake_sink_onview(IAdviseSink *iface, DWORD a, LONG i) { (void)iface; (void)a; (void)i; }
static void WINAPI fake_sink_onrename(IAdviseSink *iface, IMoniker *mk) { (void)iface; (void)mk; }
static void WINAPI fake_sink_onsave(IAdviseSink *iface) { (void)iface; }
static void WINAPI fake_sink_onclose(IAdviseSink *iface) { (void)iface; }
static const IAdviseSinkVtbl g_fake_sink_vtbl = {
    fake_sink_qi, fake_sink_addref, fake_sink_release,
    fake_sink_ondata, fake_sink_onview, fake_sink_onrename, fake_sink_onsave, fake_sink_onclose
};

/* ---- fake IUnknown / IShellFolder for shlwapi!#404 (IShellFolder_EnumObjects) ---- */
typedef struct FakeObj {
    const IUnknownVtbl *lpVtbl;
    LONG refs;
} FakeObj;

static HRESULT WINAPI fake_obj_qi(IUnknown *iface, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown)) { *ppv = iface; IUnknown_AddRef(iface); return S_OK; }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI fake_obj_addref(IUnknown *iface) { return (ULONG)InterlockedIncrement(&((FakeObj *)iface)->refs); }
static ULONG WINAPI fake_obj_release(IUnknown *iface) { return (ULONG)InterlockedDecrement(&((FakeObj *)iface)->refs); }
static const IUnknownVtbl g_fake_obj_vtbl = { fake_obj_qi, fake_obj_addref, fake_obj_release };

typedef struct FakeFolderVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *ParseDisplayName)(void *, HWND, void *, WCHAR *, ULONG *, void **, ULONG *);
    HRESULT (WINAPI *EnumObjects)(void *, HWND, DWORD, void **);
} FakeFolderVtbl;
typedef struct FakeFolder {
    const FakeFolderVtbl *lpVtbl;
    HRESULT ret_hr;
    FakeObj *ret_obj;
} FakeFolder;

static HRESULT WINAPI ff_qi(void *self, REFIID riid, void **ppv) { (void)self; (void)riid; if (ppv) *ppv = NULL; return E_NOINTERFACE; }
static ULONG WINAPI ff_addref(void *self) { (void)self; return 2; }
static ULONG WINAPI ff_release(void *self) { (void)self; return 1; }
static HRESULT WINAPI ff_parse(void *self, HWND h, void *b, WCHAR *n, ULONG *e, void **p, ULONG *a)
{ (void)self; (void)h; (void)b; (void)n; (void)e; (void)p; (void)a; return E_NOTIMPL; }
static HRESULT WINAPI ff_enum(void *self, HWND h, DWORD fl, void **out)
{
    FakeFolder *ff = (FakeFolder *)self;
    (void)h; (void)fl;
    if (ff->ret_obj) {
        InterlockedIncrement(&ff->ret_obj->refs);
        *out = ff->ret_obj;
    } else {
        *out = NULL;
    }
    return ff->ret_hr;
}
static const FakeFolderVtbl g_ff_vtbl = { ff_qi, ff_addref, ff_release, ff_parse, ff_enum };

static void test_ole32_ole(void)
{
    static const GUID clsid_font = { 0x0BE35203, 0x8F91, 0x11CE, { 0x9D, 0xE3, 0x00, 0xAA, 0x00, 0x4B, 0xB8, 0x51 } };
    LPOLESTR s = NULL;
    DWORD misc = 0x1234;

    /* OleRegGetUserType / OleRegGetMiscStatus / StringFromIID */
    CHECK(OleRegGetUserType(&clsid_font, USERCLASSTYPE_FULL, (LPOLESTR *)g_ro) == E_INVALIDARG, "OleRegGetUserType RO");
    CHECK(OleRegGetUserType(&clsid_font, USERCLASSTYPE_FULL, (LPOLESTR *)g_na) == E_INVALIDARG, "OleRegGetUserType NA");
    CHECK(OleRegGetUserType((const CLSID *)g_na, USERCLASSTYPE_FULL, &s) == E_INVALIDARG && s == NULL, "OleRegGetUserType bad clsid");
    HRESULT ut_hr = OleRegGetUserType(&clsid_font, USERCLASSTYPE_FULL, &s);
    CHECK(ut_hr == S_OK && s && s[0] != 0, "OleRegGetUserType ok (hr=0x%08lx)", (unsigned long)ut_hr);
    CoTaskMemFree(s); s = NULL;

    CHECK(OleRegGetMiscStatus(&clsid_font, DVASPECT_CONTENT, (DWORD *)g_ro) == E_INVALIDARG, "OleRegGetMiscStatus RO");
    CHECK(OleRegGetMiscStatus((const CLSID *)g_na, DVASPECT_CONTENT, &misc) == E_INVALIDARG && misc == 0, "OleRegGetMiscStatus bad clsid");
    CHECK(OleRegGetMiscStatus(&clsid_font, DVASPECT_CONTENT, &misc) == S_OK && misc == 0, "OleRegGetMiscStatus ok");

    CHECK(StringFromIID(&IID_IUnknown, (LPOLESTR *)g_ro) == E_POINTER, "StringFromIID RO");
    CHECK(StringFromIID((const IID *)g_na, &s) == E_POINTER, "StringFromIID bad iid");
    CHECK(StringFromIID(&IID_IUnknown, &s) == S_OK && s && s[0] == L'{', "StringFromIID ok");
    CoTaskMemFree(s); s = NULL;

    /* CreateDataAdviseHolder / DataAdviseHolder / StatEnum */
    CHECK(CreateDataAdviseHolder((IDataAdviseHolder **)g_ro) == E_INVALIDARG, "CreateDataAdviseHolder RO");
    CHECK(CreateDataAdviseHolder((IDataAdviseHolder **)g_na) == E_INVALIDARG, "CreateDataAdviseHolder NA");
    CHECK(CreateOleAdviseHolder((IOleAdviseHolder **)g_ro) == E_INVALIDARG, "CreateOleAdviseHolder RO");

    IDataAdviseHolder *dah = NULL;
    XMM_BEGIN();
    HRESULT hr = CreateDataAdviseHolder(&dah);
    XMM_END("CreateDataAdviseHolder");
    CHECK(hr == S_OK && dah != NULL, "CreateDataAdviseHolder ok");

    void *pv = (void *)0x1234;
    CHECK(IDataAdviseHolder_QueryInterface(dah, &IID_IUnknown, (void **)g_ro) == E_POINTER, "DAH QI RO");
    CHECK(IDataAdviseHolder_QueryInterface(dah, (REFIID)g_na, &pv) == E_POINTER && pv == NULL, "DAH QI NA riid");

    FakeSink s1 = { &g_fake_sink_vtbl, 1 };
    FakeSink s2 = { &g_fake_sink_vtbl, 1 };
    FORMATETC fe;
    memset(&fe, 0xCC, sizeof(fe)); /* dirty padding bytes to verify StatEnum::Next does not echo them */
    fe.cfFormat = CF_TEXT;
    fe.ptd = NULL;
    fe.dwAspect = DVASPECT_CONTENT;
    fe.lindex = -1;
    fe.tymed = TYMED_HGLOBAL;

    DWORD c1 = 0, c2 = 0;
    CHECK(IDataAdviseHolder_Advise(dah, NULL, &fe, ADVF_NODATA, (IAdviseSink *)&s1, (DWORD *)g_ro) == E_POINTER, "DAH Advise RO conn");
    CHECK(s1.refs == 1, "DAH Advise RO conn no leak (refs=%ld)", s1.refs);
    CHECK(IDataAdviseHolder_Advise(dah, NULL, (FORMATETC *)g_na, ADVF_NODATA, (IAdviseSink *)&s1, &c1) == E_INVALIDARG && c1 == 0, "DAH Advise NA fe");
    CHECK(IDataAdviseHolder_Advise(dah, NULL, &fe, ADVF_NODATA, (IAdviseSink *)&s1, &c1) == S_OK && c1 != 0, "DAH Advise 1");
    CHECK(IDataAdviseHolder_Advise(dah, NULL, &fe, ADVF_NODATA, (IAdviseSink *)&s2, &c2) == S_OK && c2 != 0 && c2 != c1, "DAH Advise 2");

    IEnumSTATDATA *esd = NULL;
    CHECK(IDataAdviseHolder_EnumAdvise(dah, (IEnumSTATDATA **)g_ro) == E_POINTER, "DAH EnumAdvise RO");
    CHECK(IDataAdviseHolder_EnumAdvise(dah, &esd) == S_OK && esd != NULL, "DAH EnumAdvise ok");

    /* StatEnum::Clone bad out */
    CHECK(IEnumSTATDATA_Clone(esd, (IEnumSTATDATA **)g_ro) == E_POINTER, "StatEnum Clone RO");
    CHECK(IEnumSTATDATA_Clone(esd, (IEnumSTATDATA **)g_na) == E_POINTER, "StatEnum Clone NA");

    /* StatEnum::Next partial-page rollback + fetched non-clobber */
    ULONG fetched = 0x7777;
    STATDATA *split_sd = (STATDATA *)(g_split + 0x1000 - sizeof(STATDATA)); /* item 0 RW, item 1 RO */
    memset(split_sd, 0x55, sizeof(STATDATA));
    LONG s1_before = s1.refs, s2_before = s2.refs;
    hr = IEnumSTATDATA_Next(esd, 2, split_sd, &fetched);
    CHECK(hr == E_POINTER, "StatEnum Next split page -> E_POINTER (got 0x%08lx)", (unsigned long)hr);
    CHECK(fetched == 0x7777, "StatEnum Next split page must not clobber fetched (got 0x%lx)", (unsigned long)fetched);
    CHECK(s1.refs == s1_before && s2.refs == s2_before, "StatEnum Next split page no sink ref leak");

    /* StatEnum::Next happy path + zero padding check */
    STATDATA sd[2];
    memset(sd, 0xEE, sizeof(sd));
    fetched = 0;
    CHECK(IEnumSTATDATA_Next(esd, 2, sd, &fetched) == S_OK && fetched == 2, "StatEnum Next 2 ok");
    CHECK(sd[0].formatetc.cfFormat == CF_TEXT && sd[0].pAdvSink == (IAdviseSink *)&s1, "StatEnum item 0");
    CHECK(sd[1].pAdvSink == (IAdviseSink *)&s2, "StatEnum item 1");
#ifdef __x86_64__
    /* Verify padding bytes in FORMATETC (bytes 2..7) and STATDATA were zeroed */
    const BYTE *p0 = (const BYTE *)&sd[0].formatetc;
    CHECK(p0[2] == 0 && p0[3] == 0 && p0[4] == 0 && p0[5] == 0 && p0[6] == 0 && p0[7] == 0,
          "StatEnum FORMATETC padding zeroed");
#endif
    IAdviseSink_Release(sd[0].pAdvSink);
    IAdviseSink_Release(sd[1].pAdvSink);

    IEnumSTATDATA_Release(esd);
    CHECK(IDataAdviseHolder_Unadvise(dah, c1) == S_OK, "DAH Unadvise 1");
    CHECK(IDataAdviseHolder_Unadvise(dah, c2) == S_OK, "DAH Unadvise 2");
    IDataAdviseHolder_Release(dah);
    CHECK(s1.refs == 1 && s2.refs == 1, "DAH sink refs clean after release (%ld, %ld)", s1.refs, s2.refs);

    /* IOleAdviseHolder */
    IOleAdviseHolder *oah = NULL;
    CHECK(CreateOleAdviseHolder(&oah) == S_OK && oah != NULL, "CreateOleAdviseHolder ok");
    CHECK(IOleAdviseHolder_Advise(oah, (IAdviseSink *)&s1, (DWORD *)g_ro) == E_POINTER, "OAH Advise RO conn");
    CHECK(IOleAdviseHolder_EnumAdvise(oah, (IEnumSTATDATA **)g_ro) == E_POINTER, "OAH EnumAdvise RO");
    CHECK(IOleAdviseHolder_Advise(oah, (IAdviseSink *)&s1, &c1) == S_OK && c1 != 0, "OAH Advise ok");
    CHECK(IOleAdviseHolder_Unadvise(oah, c1) == S_OK, "OAH Unadvise ok");
    IOleAdviseHolder_Release(oah);
    CHECK(s1.refs == 1, "OAH sink ref clean");

    /* ReadFmtUserTypeStg multi-out non-clobber on in-memory IStorage */
    ILockBytes *lb = NULL;
    IStorage *stg = NULL;
    if (CreateILockBytesOnHGlobal(NULL, TRUE, &lb) == S_OK && lb) {
        if (StgCreateDocfileOnILockBytes(lb, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stg) == S_OK && stg) {
            CHECK(WriteClassStg(stg, &clsid_font) == S_OK, "WriteClassStg");
            CHECK(WriteFmtUserTypeStg(stg, CF_TEXT, L"Wave46 UserType") == S_OK, "WriteFmtUserTypeStg");

            /* Secondary out RO must NOT clobber primary out */
            CLIPFORMAT cf_rw = 0x5A5A;
            LPOLESTR ut_rw = (LPOLESTR)(uintptr_t)0x12345;
            CHECK(ReadFmtUserTypeStg(stg, &cf_rw, (LPOLESTR *)g_ro) == E_INVALIDARG && cf_rw == 0x5A5A,
                  "ReadFmtUserTypeStg user_type RO must not clobber cf");
            CHECK(ReadFmtUserTypeStg(stg, (CLIPFORMAT *)g_ro, &ut_rw) == E_INVALIDARG && ut_rw == (LPOLESTR)(uintptr_t)0x12345,
                  "ReadFmtUserTypeStg cf RO must not clobber user_type");

            cf_rw = 0; ut_rw = NULL;
            CHECK(ReadFmtUserTypeStg(stg, &cf_rw, &ut_rw) == S_OK && cf_rw == CF_TEXT && ut_rw && wcscmp(ut_rw, L"Wave46 UserType") == 0,
                  "ReadFmtUserTypeStg ok");
            CoTaskMemFree(ut_rw);
            IStorage_Release(stg);
        }
        ILockBytes_Release(lb);
    }

    /* OleRegEnumVerbs / VerbEnum: partial-page rollback, zero padding, Clone bad out */
    {
        static const GUID clsid_v = { 0x7F464646, 0x1234, 0x4ABC, { 0x9A, 0x01, 0x46, 0x46, 0x46, 0x46, 0x46, 0x01 } };
        HKEY hk = NULL;
        if (RegCreateKeyExW(HKEY_CLASSES_ROOT, L"CLSID\\{7F464646-1234-4ABC-9A01-464646464601}", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL) == ERROR_SUCCESS) {
            const WCHAR ut[] = L"Wave46 Obj";
            RegSetValueExW(hk, NULL, 0, REG_SZ, (const BYTE *)ut, sizeof(ut));
            HKEY hv = NULL;
            if (RegCreateKeyExW(hk, L"Verb\\0", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hv, NULL) == ERROR_SUCCESS) {
                const WCHAR v0[] = L"&Edit,0,2";
                RegSetValueExW(hv, NULL, 0, REG_SZ, (const BYTE *)v0, sizeof(v0));
                RegCloseKey(hv);
            }
            if (RegCreateKeyExW(hk, L"Verb\\1", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hv, NULL) == ERROR_SUCCESS) {
                const WCHAR v1[] = L"&Open,8,3";
                RegSetValueExW(hv, NULL, 0, REG_SZ, (const BYTE *)v1, sizeof(v1));
                RegCloseKey(hv);
            }
            RegCloseKey(hk);

            CHECK(OleRegEnumVerbs(&clsid_v, (IEnumOLEVERB **)g_ro) == E_POINTER, "OleRegEnumVerbs RO");
            IEnumOLEVERB *ev = NULL;
            CHECK(OleRegEnumVerbs(&clsid_v, &ev) == S_OK && ev != NULL, "OleRegEnumVerbs ok");
            if (ev) {
                CHECK(IEnumOLEVERB_Clone(ev, (IEnumOLEVERB **)g_ro) == E_POINTER, "VerbEnum Clone RO");
                CHECK(IEnumOLEVERB_Clone(ev, NULL) == E_POINTER, "VerbEnum Clone NULL");

                ULONG vgot = 0x5555;
                OLEVERB *split_v = (OLEVERB *)(g_split + 0x1000 - sizeof(OLEVERB)); /* item 0 RW, item 1 RO */
                memset(split_v, 0x33, sizeof(OLEVERB));
                CHECK(IEnumOLEVERB_Next(ev, 2, split_v, &vgot) == E_POINTER && vgot == 0x5555,
                      "VerbEnum Next split page rollback (vgot=0x%lx)", (unsigned long)vgot);

                OLEVERB verbs[2];
                memset(verbs, 0xEE, sizeof(verbs));
                vgot = 0;
                CHECK(IEnumOLEVERB_Next(ev, 2, verbs, &vgot) == S_OK && vgot == 2, "VerbEnum Next 2 ok");
                CHECK(verbs[0].lVerb == 0 && verbs[0].lpszVerbName && wcscmp(verbs[0].lpszVerbName, L"&Edit") == 0, "VerbEnum item 0");
                CHECK(verbs[1].lVerb == 1 && verbs[1].lpszVerbName && wcscmp(verbs[1].lpszVerbName, L"&Open") == 0, "VerbEnum item 1");
#ifdef __x86_64__
                const BYTE *vp0 = (const BYTE *)&verbs[0];
                CHECK(vp0[4] == 0 && vp0[5] == 0 && vp0[6] == 0 && vp0[7] == 0, "VerbEnum OLEVERB padding zeroed");
#endif
                CoTaskMemFree(verbs[0].lpszVerbName);
                CoTaskMemFree(verbs[1].lpszVerbName);
                IEnumOLEVERB_Release(ev);
            }
            RegDeleteTreeW(HKEY_CLASSES_ROOT, L"CLSID\\{7F464646-1234-4ABC-9A01-464646464601}");
        }
    }

    /* OleLoadFromStream bad out-params */
    IStream *stm = NULL;
    if (CreateStreamOnHGlobal(NULL, TRUE, &stm) == S_OK && stm) {
        CHECK(OleLoadFromStream(stm, &IID_IUnknown, (void **)g_ro) == E_INVALIDARG, "OleLoadFromStream RO out");
        CHECK(OleLoadFromStream(stm, (const IID *)g_na, &pv) == E_INVALIDARG, "OleLoadFromStream NA iid");
        IStream_Release(stm);
    }
}

static void test_shelllink(void)
{
    IShellLinkW *slw = NULL;
    IShellLinkA *sla = NULL;
    IPersistFile *pf = NULL;
    IPersistStream *ps = NULL;
    IShellLinkDataList *dl = NULL;

    HRESULT cc_ro = CoCreateInstance(&CLSID_ShellLink, NULL, CLSCTX_INPROC_SERVER, &IID_IShellLinkW, (void **)g_ro);
    CHECK(cc_ro == E_POINTER || cc_ro == E_INVALIDARG, "ShellLink CoCreate RO (hr=0x%08lx)", (unsigned long)cc_ro);
    CHECK(CoCreateInstance(&CLSID_ShellLink, NULL, CLSCTX_INPROC_SERVER, &IID_IShellLinkW, (void **)&slw) == S_OK && slw, "ShellLink CoCreate");

    /* Fault-safe QueryInterface */
    void *pv = (void *)0xDEAD;
    {
        XMM_BEGIN();
        HRESULT qi_ro = IShellLinkW_QueryInterface(slw, &IID_IShellLinkA, (void **)g_ro);
        HRESULT qi_na = IShellLinkW_QueryInterface(slw, (REFIID)g_na, &pv);
        XMM_END("ShellLink::QueryInterface");
        CHECK(qi_ro == E_POINTER, "ShellLink QI RO");
        CHECK(qi_na == E_POINTER && pv == NULL, "ShellLink QI NA riid");
    }
    CHECK(IShellLinkW_QueryInterface(slw, &IID_IShellLinkA, (void **)&sla) == S_OK && sla, "QI IShellLinkA");
    CHECK(IShellLinkW_QueryInterface(slw, &IID_IPersistFile, (void **)&pf) == S_OK && pf, "QI IPersistFile");
    CHECK(IShellLinkW_QueryInterface(slw, &IID_IPersistStream, (void **)&ps) == S_OK && ps, "QI IPersistStream");
    CHECK(IShellLinkW_QueryInterface(slw, &IID_IShellLinkDataList, (void **)&dl) == S_OK && dl, "QI IShellLinkDataList");

    /* Bad input strings on Set* (W and A) must return E_INVALIDARG, never crash */
    CHECK(IShellLinkW_SetPath(slw, (LPCWSTR)g_na) == E_INVALIDARG, "SLW SetPath NA");
    CHECK(IShellLinkW_SetDescription(slw, (LPCWSTR)g_na) == E_INVALIDARG, "SLW SetDescription NA");
    CHECK(IShellLinkW_SetWorkingDirectory(slw, (LPCWSTR)g_na) == E_INVALIDARG, "SLW SetWorkingDirectory NA");
    CHECK(IShellLinkW_SetArguments(slw, (LPCWSTR)g_na) == E_INVALIDARG, "SLW SetArguments NA");
    CHECK(IShellLinkW_SetIconLocation(slw, (LPCWSTR)g_na, 2) == E_INVALIDARG, "SLW SetIconLocation NA");
    CHECK(IShellLinkW_SetRelativePath(slw, (LPCWSTR)g_na, 0) == E_INVALIDARG, "SLW SetRelativePath NA");

    CHECK(IShellLinkA_SetPath(sla, (LPCSTR)g_na) == E_INVALIDARG, "SLA SetPath NA");
    CHECK(IShellLinkA_SetDescription(sla, (LPCSTR)g_na) == E_INVALIDARG, "SLA SetDescription NA");
    CHECK(IShellLinkA_SetWorkingDirectory(sla, (LPCSTR)g_na) == E_INVALIDARG, "SLA SetWorkingDirectory NA");
    CHECK(IShellLinkA_SetArguments(sla, (LPCSTR)g_na) == E_INVALIDARG, "SLA SetArguments NA");
    CHECK(IShellLinkA_SetIconLocation(sla, (LPCSTR)g_na, 2) == E_INVALIDARG, "SLA SetIconLocation NA");
    CHECK(IShellLinkA_SetRelativePath(sla, (LPCSTR)g_na, 0) == E_INVALIDARG, "SLA SetRelativePath NA");

    /* Populate valid fields */
    CHECK(IShellLinkW_SetPath(slw, L"C:\\Windows\\notepad.exe") == S_OK, "SLW SetPath ok");
    CHECK(IShellLinkW_SetDescription(slw, L"Wave46 Desc") == S_OK, "SLW SetDescription ok");
    CHECK(IShellLinkW_SetIconLocation(slw, L"C:\\Windows\\shell32.dll", 7) == S_OK, "SLW SetIconLocation ok");

    /* Multi-out non-clobber: GetPath (W & A) */
    WCHAR wbuf[64];
    wbuf[0] = L'Z'; wbuf[1] = 0;
    WIN32_FIND_DATAW fdw;
    memset(&fdw, 0x5A, sizeof(fdw));
    CHECK(IShellLinkW_GetPath(slw, wbuf, 64, (WIN32_FIND_DATAW *)g_ro, 0) == E_INVALIDARG && wbuf[0] == L'Z',
          "SLW GetPath fd RO must not clobber file");
    CHECK(IShellLinkW_GetPath(slw, (WCHAR *)g_ro, 64, &fdw, 0) == E_INVALIDARG && fdw.dwFileAttributes == 0x5A5A5A5Au,
          "SLW GetPath file RO must not clobber fd");
    CHECK(IShellLinkW_GetPath(slw, wbuf, 64, &fdw, 0) == S_OK && wcsstr(wbuf, L"notepad.exe") != NULL, "SLW GetPath ok");

    char abuf[64] = "Q";
    WIN32_FIND_DATAA fda;
    memset(&fda, 0x5A, sizeof(fda));
    CHECK(IShellLinkA_GetPath(sla, abuf, 64, (WIN32_FIND_DATAA *)g_ro, 0) == E_INVALIDARG && abuf[0] == 'Q',
          "SLA GetPath fd RO must not clobber file");
    CHECK(IShellLinkA_GetPath(sla, (char *)g_ro, 64, &fda, 0) == E_INVALIDARG && fda.dwFileAttributes == 0x5A5A5A5Au,
          "SLA GetPath file RO must not clobber fd");
    CHECK(IShellLinkA_GetPath(sla, abuf, 64, &fda, 0) == S_OK && strstr(abuf, "notepad.exe") != NULL, "SLA GetPath ok");

    /* Multi-out non-clobber: GetIconLocation (W & A) */
    int icon_idx = 0x5555;
    wbuf[0] = L'K'; wbuf[1] = 0;
    CHECK(IShellLinkW_GetIconLocation(slw, wbuf, 64, (int *)g_ro) == E_INVALIDARG && wbuf[0] == L'K',
          "SLW GetIconLocation idx RO must not clobber s");
    CHECK(IShellLinkW_GetIconLocation(slw, (WCHAR *)g_ro, 64, &icon_idx) == E_INVALIDARG && icon_idx == 0x5555,
          "SLW GetIconLocation s RO must not clobber idx");
    CHECK(IShellLinkW_GetIconLocation(slw, wbuf, 64, &icon_idx) == S_OK && icon_idx == 7 && wcscmp(wbuf, L"C:\\Windows\\shell32.dll") == 0,
          "SLW GetIconLocation ok");

    icon_idx = 0x6666;
    abuf[0] = 'M'; abuf[1] = 0;
    CHECK(IShellLinkA_GetIconLocation(sla, abuf, 64, (int *)g_ro) == E_INVALIDARG && abuf[0] == 'M',
          "SLA GetIconLocation idx RO must not clobber s");
    CHECK(IShellLinkA_GetIconLocation(sla, (char *)g_ro, 64, &icon_idx) == E_INVALIDARG && icon_idx == 0x6666,
          "SLA GetIconLocation s RO must not clobber idx");
    CHECK(IShellLinkA_GetIconLocation(sla, abuf, 64, &icon_idx) == S_OK && icon_idx == 7 && strcmp(abuf, "C:\\Windows\\shell32.dll") == 0,
          "SLA GetIconLocation ok");

    /* GetIDList bad out-param */
    CHECK(IShellLinkW_GetIDList(slw, (PIDLIST_ABSOLUTE *)g_ro) == E_INVALIDARG, "SLW GetIDList RO");
    PIDLIST_ABSOLUTE pidl = NULL;
    CHECK(IShellLinkW_GetIDList(slw, &pidl) == S_OK && pidl != NULL, "SLW GetIDList ok");
    CoTaskMemFree(pidl);

    /* IShellLinkDataList bad out-params + XMM6-15 */
    DWORD blk[4] = { sizeof(blk), 0xA0004646u, 0x11223344u, 0x55667788u };
    CHECK(IShellLinkDataList_AddDataBlock(dl, blk) == S_OK, "DL AddDataBlock ok");
    CHECK(IShellLinkDataList_CopyDataBlock(dl, 0xA0004646u, (void **)g_ro) == E_INVALIDARG, "DL CopyDataBlock RO");
    void *copied = NULL;
    CHECK(IShellLinkDataList_CopyDataBlock(dl, 0xA0004646u, &copied) == S_OK && copied != NULL, "DL CopyDataBlock ok");
    LocalFree(copied);
    DWORD fl = 0;
    {
        XMM_BEGIN();
        HRESULT fl_ro = IShellLinkDataList_GetFlags(dl, (DWORD *)g_ro);
        HRESULT fl_ok = IShellLinkDataList_GetFlags(dl, &fl);
        XMM_END("DataList::GetFlags");
        CHECK(fl_ro == E_INVALIDARG && fl_ok == S_OK, "DL GetFlags RO & ok");
    }

    /* IPersistFile & IPersistStream bad out-params */
    CHECK(IPersistFile_GetClassID(pf, (CLSID *)g_ro) == E_POINTER, "PF GetClassID RO");
    CHECK(IPersistFile_GetCurFile(pf, (LPOLESTR *)g_ro) == E_POINTER, "PF GetCurFile RO");
    CHECK(IPersistFile_Load(pf, (LPCOLESTR)g_na, STGM_READ) == HRESULT_FROM_WIN32(ERROR_NOACCESS), "PF Load NA");

    CHECK(IPersistStream_GetClassID(ps, (CLSID *)g_ro) == E_POINTER, "PS GetClassID RO");
    CHECK(IPersistStream_GetSizeMax(ps, (ULARGE_INTEGER *)g_ro) == E_POINTER, "PS GetSizeMax RO");
    ULARGE_INTEGER szmax;
    szmax.QuadPart = 0;
    CHECK(IPersistStream_GetSizeMax(ps, &szmax) == S_OK && szmax.QuadPart >= 0x4C, "PS GetSizeMax ok");

    IStream *stm = NULL;
    if (CreateStreamOnHGlobal(NULL, TRUE, &stm) == S_OK && stm) {
        CHECK(IPersistStream_Save(ps, stm, TRUE) == S_OK, "PS Save ok");
        LARGE_INTEGER z = { { 0, 0 } };
        IStream_Seek(stm, z, STREAM_SEEK_SET, NULL);
        CHECK(IPersistStream_Load(ps, stm) == S_OK, "PS Load round-trip ok");
        IStream_Release(stm);
    }

    IShellLinkDataList_Release(dl);
    IPersistStream_Release(ps);
    IPersistFile_Release(pf);
    IShellLinkA_Release(sla);
    IShellLinkW_Release(slw);
}

static void test_shlwapi_misc(void)
{
    HMODULE shl = LoadLibraryA("shlwapi.dll");
    HMODULE shc = LoadLibraryA("shcore.dll");
    CHECK(shl != NULL && shc != NULL, "load shlwapi/shcore");

    HRESULT (WINAPI *pCreateRef)(LONG *, IUnknown **) = (void *)GetProcAddress(shl, "SHCreateThreadRef");
    HRESULT (WINAPI *pGetThreadRef)(IUnknown **) = (void *)GetProcAddress(shl, "SHGetThreadRef");
    HRESULT (WINAPI *pSetThreadRef)(IUnknown *) = (void *)GetProcAddress(shl, "SHSetThreadRef");
    HRESULT (WINAPI *pGetProcRef)(IUnknown **) = (void *)GetProcAddress(shc, "GetProcessReference");
    void (WINAPI *pSetProcRef)(IUnknown *) = (void *)GetProcAddress(shc, "SetProcessReference");
    HANDLE (WINAPI *pShAlloc)(const void *, DWORD, DWORD) = (void *)GetProcAddress(shl, "SHAllocShared");
    void *(WINAPI *pShLock)(HANDLE, DWORD) = (void *)GetProcAddress(shl, "SHLockShared");
    BOOL (WINAPI *pShUnlock)(void *) = (void *)GetProcAddress(shl, "SHUnlockShared");
    BOOL (WINAPI *pShFree)(HANDLE, DWORD) = (void *)GetProcAddress(shl, "SHFreeShared");
    HANDLE (WINAPI *pGcW)(LPCWSTR, DWORD) = (void *)GetProcAddress(shl, "SHGlobalCounterCreateNamedW");
    HANDLE (WINAPI *pGcA)(LPCSTR, DWORD) = (void *)GetProcAddress(shl, "SHGlobalCounterCreateNamedA");
    HANDLE (WINAPI *pGcG)(const GUID *) = (void *)GetProcAddress(shl, "SHGlobalCounterCreate");
    HRESULT (WINAPI *pAcceptW)(LPWSTR, DWORD *) = (void *)GetProcAddress(shl, "GetAcceptLanguagesW");
    HRESULT (WINAPI *pAcceptA)(LPSTR, DWORD *) = (void *)GetProcAddress(shl, "GetAcceptLanguagesA");
    BOOL (WINAPI *pQueueWork)(LPTHREAD_START_ROUTINE, void *, LONG, DWORD_PTR, DWORD_PTR *, LPCSTR, DWORD) =
        (void *)GetProcAddress(shl, "SHQueueUserWorkItem");
    HRESULT (WINAPI *pEnumObj)(void *, HWND, DWORD, void **) = (void *)GetProcAddress(shl, (LPCSTR)(uintptr_t)404);

    typedef struct { DWORD num_items; void *mem; DWORD blocks_alloced; BYTE inc, block_size, flags; } FDSA_INFO_T;
    BOOL (WINAPI *pFdsaInit)(DWORD, DWORD, FDSA_INFO_T *, void *, DWORD) = (void *)GetProcAddress(shl, "FDSA_Initialize");
    BOOL (WINAPI *pFdsaDestroy)(FDSA_INFO_T *) = (void *)GetProcAddress(shl, "FDSA_Destroy");
    DWORD (WINAPI *pFdsaInsert)(FDSA_INFO_T *, DWORD, const void *) = (void *)GetProcAddress(shl, "FDSA_InsertItem");
    BOOL (WINAPI *pFdsaDelete)(FDSA_INFO_T *, DWORD) = (void *)GetProcAddress(shl, "FDSA_DeleteItem");

    /* SHCreateThreadRef multi-out non-clobber & ThreadRef::QueryInterface */
    LONG cnt = 42;
    IUnknown *unk = (IUnknown *)(uintptr_t)0x12345;
    CHECK(pCreateRef(&cnt, (IUnknown **)g_ro) == E_INVALIDARG && cnt == 42, "SHCreateThreadRef out RO non-clobber");
    CHECK(pCreateRef((LONG *)g_ro, &unk) == E_INVALIDARG && unk == (IUnknown *)(uintptr_t)0x12345, "SHCreateThreadRef count RO non-clobber");

    unk = NULL;
    HRESULT hr = E_FAIL;
    {
        XMM_BEGIN();
        hr = pCreateRef(&cnt, &unk);
        XMM_END("SHCreateThreadRef");
        CHECK(hr == S_OK && unk != NULL && cnt == 1, "SHCreateThreadRef ok");
    }

    void *pv = (void *)0xBEEF;
    {
        XMM_BEGIN();
        HRESULT q1 = IUnknown_QueryInterface(unk, &IID_IUnknown, (void **)g_ro);
        HRESULT q2 = IUnknown_QueryInterface(unk, (REFIID)g_na, &pv);
        XMM_END("ThreadRef::QueryInterface");
        CHECK(q1 == E_POINTER && cnt == 1, "ThreadRef QI RO no leak");
        CHECK(q2 == E_POINTER && pv == NULL && cnt == 1, "ThreadRef QI NA riid");
    }

    /* SHGetThreadRef & GetProcessReference/SetProcessReference */
    CHECK(pSetThreadRef(unk) == S_OK, "SHSetThreadRef");
    CHECK(pGetThreadRef((IUnknown **)g_ro) == E_INVALIDARG && cnt == 1, "SHGetThreadRef RO");
    IUnknown *got = NULL;
    {
        XMM_BEGIN();
        hr = pGetThreadRef(&got);
        XMM_END("SHGetThreadRef");
        CHECK(hr == S_OK && got == unk && cnt == 2, "SHGetThreadRef ok");
    }
    IUnknown_Release(got);
    pSetThreadRef(NULL);

    {
        XMM_BEGIN();
        pSetProcRef(unk);
        HRESULT pr_ro = pGetProcRef((IUnknown **)g_ro);
        HRESULT pr_ok = pGetProcRef(&got);
        pSetProcRef(NULL);
        XMM_END("Set/GetProcessReference");
        CHECK(pr_ro == E_INVALIDARG, "GetProcessReference RO");
        CHECK(pr_ok == S_OK && got == unk && cnt == 2, "GetProcessReference ok");
    }
    IUnknown_Release(got);
    CHECK(IUnknown_Release(unk) == 0 && cnt == 0, "ThreadRef final release");

    /* SHAllocShared / SHLockShared / SHUnlockShared (SysvScopedLock + fault-safe copy) */
    DWORD pid = GetCurrentProcessId();
    CHECK(pShAlloc(g_na, 16, pid) == NULL, "SHAllocShared NA data");
    const char payload[16] = "Wave46SharedMem";
    HANDLE hsh = pShAlloc(payload, sizeof(payload), pid);
    CHECK(hsh != NULL, "SHAllocShared ok");
    {
        XMM_BEGIN();
        void *view = pShLock(hsh, pid);
        BOOL unl = view ? pShUnlock(view) : FALSE;
        XMM_END("SHLockShared/SHUnlockShared");
        CHECK(view != NULL && unl == TRUE, "SHLockShared/SHUnlockShared ok");
    }
    CHECK(pShFree(hsh, pid) == TRUE, "SHFreeShared ok");

    /* FDSA_* fault safety + XMM6-15 */
    FDSA_INFO_T fdsa;
    char fmem[16];
    {
        XMM_BEGIN();
        BOOL fi_ro = pFdsaInit(4, 2, (FDSA_INFO_T *)g_ro, fmem, 2);
        BOOL fd_na = pFdsaDestroy((FDSA_INFO_T *)g_na);
        BOOL fi_ok = pFdsaInit(4, 2, &fdsa, fmem, 2);
        XMM_END("FDSA_Initialize/Destroy");
        CHECK(fi_ro == FALSE && fd_na == TRUE && fi_ok == TRUE, "FDSA Init/Destroy RO/NA/ok");
    }
    CHECK(pFdsaInsert((FDSA_INFO_T *)g_ro, 0, "abcd") == (DWORD)-1, "FDSA Insert RO info");
    CHECK(pFdsaInsert(&fdsa, 0, g_na) == (DWORD)-1 && fdsa.num_items == 0, "FDSA Insert NA block");
    CHECK(pFdsaInsert(&fdsa, 0, "1111") == 0 && pFdsaInsert(&fdsa, 1, "2222") == 1 && pFdsaInsert(&fdsa, 2, "3333") == 2,
          "FDSA Insert + grow ok");
    CHECK(pFdsaDelete((FDSA_INFO_T *)g_ro, 0) == FALSE, "FDSA Delete RO info");
    CHECK(pFdsaDelete(&fdsa, 1) == TRUE && fdsa.num_items == 2, "FDSA Delete ok");
    CHECK(pFdsaDestroy(&fdsa) == FALSE, "FDSA Destroy grown ok");

    /* SHGlobalCounterCreate* NA pointers */
    CHECK(pGcW((LPCWSTR)g_na, 0) == NULL, "SHGlobalCounterCreateNamedW NA");
    CHECK(pGcA((LPCSTR)g_na, 0) == NULL, "SHGlobalCounterCreateNamedA NA");
    CHECK(pGcG((const GUID *)g_na) == NULL, "SHGlobalCounterCreate NA");
    HANDLE hgc = pGcW(L"wave46_test_cnt", 3);
    CHECK(hgc != NULL, "SHGlobalCounterCreateNamedW ok");
    if (hgc) CloseHandle(hgc);

    /* GetAcceptLanguagesW/A multi-out non-clobber */
    DWORD alen = 32;
    WCHAR aw[32] = L"Z";
    CHECK(pAcceptW((WCHAR *)g_ro, &alen) == E_INVALIDARG && alen == 32, "GetAcceptLanguagesW buf RO non-clobber");
    CHECK(pAcceptW(aw, (DWORD *)g_ro) == E_INVALIDARG && aw[0] == L'Z', "GetAcceptLanguagesW len RO non-clobber");
    CHECK(pAcceptW(aw, &alen) == S_OK && alen > 0, "GetAcceptLanguagesW ok");

    alen = 32;
    char aa[32] = "Y";
    CHECK(pAcceptA((char *)g_ro, &alen) == E_INVALIDARG && alen == 32, "GetAcceptLanguagesA buf RO non-clobber");
    CHECK(pAcceptA(aa, (DWORD *)g_ro) == E_INVALIDARG && aa[0] == 'Y', "GetAcceptLanguagesA len RO non-clobber");
    CHECK(pAcceptA(aa, &alen) == S_OK && alen > 0, "GetAcceptLanguagesA ok");

    /* SHQueueUserWorkItem RO id */
    CHECK(pQueueWork(NULL, NULL, 0, 0, (DWORD_PTR *)g_ro, NULL, 0) == FALSE && GetLastError() == ERROR_INVALID_PARAMETER,
          "SHQueueUserWorkItem RO id");

    /* shlwapi!#404 IShellFolder_EnumObjects: preserve non-S_OK success hr + rollback on RO out */
    CHECK(pEnumObj != NULL, "shlwapi!#404 export");
    if (pEnumObj) {
        FakeObj obj = { &g_fake_obj_vtbl, 1 };
        FakeFolder ff = { &g_ff_vtbl, S_FALSE, NULL };
        void *outp = (void *)0x9999;
        CHECK(pEnumObj(&ff, NULL, 0, &outp) == S_FALSE && outp == NULL, "IShellFolder_EnumObjects preserves S_FALSE");

        ff.ret_hr = S_OK;
        ff.ret_obj = &obj;
        CHECK(pEnumObj(&ff, NULL, 0, (void **)g_ro) == E_POINTER && obj.refs == 1,
              "IShellFolder_EnumObjects RO out rolls back ref (refs=%ld)", obj.refs);
        CHECK(pEnumObj(&ff, NULL, 0, &outp) == S_OK && outp == &obj && obj.refs == 2,
              "IShellFolder_EnumObjects ok");
        IUnknown_Release((IUnknown *)outp);
        CHECK(obj.refs == 1, "IShellFolder_EnumObjects final ref clean");
    }
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    init_guard_pages();
    test_ole32_ole();
    test_shelllink();
    test_shlwapi_misc();
    CoUninitialize();
    if (g_fail) {
        fprintf(stderr, "TEST_H89_P3_COM46_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_H89_P3_COM46_1440 OK\n");
    return 0;
}
