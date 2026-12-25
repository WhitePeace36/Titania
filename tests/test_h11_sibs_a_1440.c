/*
 * Regression tests for Hunt-10 & Hunt-11 sibling batch A:
 *   H10K-11-SIB2 (src/ntdll_vm.cpp):        Local NtMapViewOfSection SEC_IMAGE tt_peek_* guard
 *   H11W-12-SIB  (src/shcore_ext.cpp):      SHCreateThreadWithHandle sync ExitThread hang + safe COM Release
 *   H11S-3-SYNC  (src/sync.cpp):            handle_close_impl / GetHandleInformation flag-zero race
 *   H10K-13-SIB  (src/kernel32_p3_ext.cpp): nt_timeout_to_ms >= 0xFFFFFFFF ms cap at 0xFFFFFFFEu
 *   H10G-15-SIB1 (src/ole32_propset.cpp):   PropVariantCopy/Clear corrupt VT_UNKNOWN safety
 *   H10S-TLB-REC (src/oleaut32_ext.cpp):    CreateTypeLib2 SaveAllChanges nested VT_USERDEFINED record/union/alias layout
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " #cond " -- ", __FILE__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        g_fails++; \
    } \
} while (0)

typedef LONG NTSTATUS_;
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } UNICODE_STRING_;
typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    UNICODE_STRING_ *ObjectName;
    ULONG Attributes;
    void *SecurityDescriptor;
    void *SecurityQualityOfService;
} OA_;
typedef struct {
    union { NTSTATUS_ Status; void *Pointer; };
    ULONG_PTR Information;
} IOSB_;

/* ==================== 1. H10K-13-SIB: mailslot nt_timeout_to_ms ==================== */
typedef NTSTATUS_ (WINAPI *fn_NtCreateMailslotFile)(
    HANDLE *, ULONG, OA_ *, IOSB_ *, ULONG, ULONG, ULONG, LARGE_INTEGER *);
typedef NTSTATUS_ (WINAPI *fn_NtSetInformationFile)(
    HANDLE, IOSB_ *, void *, ULONG, ULONG);

static void test_h10k13_sib_mailslot_timeout(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    fn_NtCreateMailslotFile pCreate = (fn_NtCreateMailslotFile)(void *)GetProcAddress(nt, "NtCreateMailslotFile");
    fn_NtSetInformationFile pSetInfo = (fn_NtSetInformationFile)(void *)GetProcAddress(nt, "NtSetInformationFile");
    CHECK(pCreate && pSetInfo, "resolve NtCreateMailslotFile / NtSetInformationFile");
    if (!pCreate || !pSetInfo) return;

    WCHAR path[128];
    _snwprintf(path, 128, L"\\Device\\Mailslot\\h11_sibs_a_%lu_%lu",
               (unsigned long)GetCurrentProcessId(), (unsigned long)GetTickCount());
    UNICODE_STRING_ us;
    us.Length = (USHORT)(wcslen(path) * sizeof(WCHAR));
    us.MaximumLength = (USHORT)(us.Length + sizeof(WCHAR));
    us.Buffer = path;
    OA_ oa;
    memset(&oa, 0, sizeof oa);
    oa.Length = sizeof oa;
    oa.ObjectName = &us;
    oa.Attributes = 0x40 /* OBJ_CASE_INSENSITIVE */;

    IOSB_ iosb = {};
    HANDLE ms = NULL;
    /* 5,000,000,000 ms (> 0xFFFFFFFF ms) in negative 100ns units */
    LARGE_INTEGER to64;
    to64.QuadPart = -50000000000000LL;
    NTSTATUS_ st = pCreate(&ms, GENERIC_ALL, &oa, &iosb, 0, 0, 0, &to64);
    CHECK(st == 0 && ms != NULL, "NtCreateMailslotFile st=0x%lx", (unsigned long)st);
    if (st != 0 || !ms) return;

    DWORD max_sz = 0, next_sz = 0, cnt = 0, to_ms = 0;
    CHECK(GetMailslotInfo(ms, &max_sz, &next_sz, &cnt, &to_ms), "GetMailslotInfo(5e9 ms)");
    CHECK(to_ms == 0xFFFFFFFEu, "H10K-13-SIB 5e9 ms: got 0x%08lx want 0xFFFFFFFE", (unsigned long)to_ms);

    /* Exact boundary: 0xFFFFFFFF ms = 4294967295 ms */
    int64_t set_to = -42949672950000LL;
    st = pSetInfo(ms, &iosb, &set_to, sizeof set_to, 27 /* FileMailslotSetInformation */);
    CHECK(st == 0, "NtSetInformationFile(0xFFFFFFFF ms) st=0x%lx", (unsigned long)st);
    to_ms = 0;
    CHECK(GetMailslotInfo(ms, NULL, NULL, NULL, &to_ms) && to_ms == 0xFFFFFFFEu,
          "H10K-13-SIB 0xFFFFFFFF ms: got 0x%08lx want 0xFFFFFFFE", (unsigned long)to_ms);

    /* 0xFFFFFFFE ms stays 0xFFFFFFFE */
    set_to = -42949672940000LL;
    CHECK(pSetInfo(ms, &iosb, &set_to, sizeof set_to, 27) == 0, "NtSetInformationFile(0xFFFFFFFE ms)");
    to_ms = 0;
    CHECK(GetMailslotInfo(ms, NULL, NULL, NULL, &to_ms) && to_ms == 0xFFFFFFFEu,
          "H10K-13-SIB 0xFFFFFFFE ms: got 0x%08lx", (unsigned long)to_ms);

    /* True MAILSLOT_WAIT_FOREVER (-1) stays 0xFFFFFFFF */
    set_to = -1LL;
    CHECK(pSetInfo(ms, &iosb, &set_to, sizeof set_to, 27) == 0, "NtSetInformationFile(-1)");
    to_ms = 0;
    CHECK(GetMailslotInfo(ms, NULL, NULL, NULL, &to_ms) && to_ms == 0xFFFFFFFFu,
          "H10K-13-SIB -1: got 0x%08lx want 0xFFFFFFFF", (unsigned long)to_ms);

    /* 0 stays 0, normal 1234 ms stays 1234 */
    set_to = 0LL;
    CHECK(pSetInfo(ms, &iosb, &set_to, sizeof set_to, 27) == 0, "NtSetInformationFile(0)");
    to_ms = 99;
    CHECK(GetMailslotInfo(ms, NULL, NULL, NULL, &to_ms) && to_ms == 0u,
          "H10K-13-SIB 0: got %lu", (unsigned long)to_ms);

    set_to = -12340000LL;
    CHECK(pSetInfo(ms, &iosb, &set_to, sizeof set_to, 27) == 0, "NtSetInformationFile(1234ms)");
    to_ms = 0;
    CHECK(GetMailslotInfo(ms, NULL, NULL, NULL, &to_ms) && to_ms == 1234u,
          "H10K-13-SIB 1234: got %lu", (unsigned long)to_ms);

    CloseHandle(ms);
}

/* ==================== 2. H10S-TLB-REC: CreateTypeLib2 nested record/union/alias ==================== */
static void check_tlb_type(ITypeLib *tlb, const WCHAR *name, ULONG want_sz, WORD want_al)
{
    UINT n = ITypeLib_GetTypeInfoCount(tlb);
    for (UINT i = 0; i < n; i++) {
        BSTR bname = NULL;
        if (ITypeLib_GetDocumentation(tlb, (INT)i, &bname, NULL, NULL, NULL) == S_OK && bname) {
            int match = (wcscmp(bname, name) == 0);
            SysFreeString(bname);
            if (!match) continue;
            ITypeInfo *ti = NULL;
            HRESULT hr = ITypeLib_GetTypeInfo(tlb, i, &ti);
            CHECK(hr == S_OK && ti != NULL, "GetTypeInfo(%ls) hr=0x%lx", name, (unsigned long)hr);
            if (ti) {
                TYPEATTR *ta = NULL;
                hr = ITypeInfo_GetTypeAttr(ti, &ta);
                CHECK(hr == S_OK && ta != NULL, "GetTypeAttr(%ls) hr=0x%lx", name, (unsigned long)hr);
                if (ta) {
                    CHECK(ta->cbSizeInstance == want_sz,
                          "H10S-TLB-REC %ls cbSizeInstance=%lu want=%lu",
                          name, (unsigned long)ta->cbSizeInstance, (unsigned long)want_sz);
                    CHECK(ta->cbAlignment == want_al,
                          "H10S-TLB-REC %ls cbAlignment=%u want=%u",
                          name, (unsigned)ta->cbAlignment, (unsigned)want_al);
                    ITypeInfo_ReleaseTypeAttr(ti, ta);
                }
                ITypeInfo_Release(ti);
            }
            return;
        }
    }
    CHECK(0, "H10S-TLB-REC type %ls not found in reloaded tlb", name);
}

static void test_h10s_tlb_nested_records(void)
{
    WCHAR tmpdir[MAX_PATH], tlbpath[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tmpdir);
    CHECK(n > 0 && n < MAX_PATH - 40, "GetTempPathW");
    if (!n) return;
    _snwprintf(tlbpath, MAX_PATH, L"%sh11_sibs_a_%lu_%lu.tlb",
               tmpdir, (unsigned long)GetCurrentProcessId(), (unsigned long)GetTickCount());
    DeleteFileW(tlbpath);

    ICreateTypeLib2 *ctl = NULL;
    SYSKIND sk = (sizeof(void *) == 8) ? SYS_WIN64 : SYS_WIN32;
    HRESULT hr = CreateTypeLib2(sk, tlbpath, &ctl);
    CHECK(hr == S_OK && ctl != NULL, "CreateTypeLib2 hr=0x%lx", (unsigned long)hr);
    if (hr != S_OK || !ctl) return;

    GUID lib_guid = { 0x1440A001, 0x1111, 0x2222, { 1, 2, 3, 4, 5, 6, 7, 8 } };
    ICreateTypeLib2_SetGuid(ctl, &lib_guid);
    ICreateTypeLib2_SetName(ctl, (LPOLESTR)L"H11SibsALib");
    ICreateTypeLib2_SetVersion(ctl, 1, 0);

    ICreateTypeInfo *ct_inner = NULL, *ct_single = NULL, *ct_outer = NULL;
    ICreateTypeInfo *ct_union = NULL, *ct_arr = NULL, *ct_alias = NULL, *ct_via = NULL;
    CHECK(ICreateTypeLib2_CreateTypeInfo(ctl, (LPOLESTR)L"InnerRec", TKIND_RECORD, &ct_inner) == S_OK, "InnerRec");
    CHECK(ICreateTypeLib2_CreateTypeInfo(ctl, (LPOLESTR)L"SingleNestedRec", TKIND_RECORD, &ct_single) == S_OK, "SingleNestedRec");
    CHECK(ICreateTypeLib2_CreateTypeInfo(ctl, (LPOLESTR)L"OuterRec", TKIND_RECORD, &ct_outer) == S_OK, "OuterRec");
    CHECK(ICreateTypeLib2_CreateTypeInfo(ctl, (LPOLESTR)L"OuterUnion", TKIND_UNION, &ct_union) == S_OK, "OuterUnion");
    CHECK(ICreateTypeLib2_CreateTypeInfo(ctl, (LPOLESTR)L"ArrRec", TKIND_RECORD, &ct_arr) == S_OK, "ArrRec");
    CHECK(ICreateTypeLib2_CreateTypeInfo(ctl, (LPOLESTR)L"RecAlias", TKIND_ALIAS, &ct_alias) == S_OK, "RecAlias");
    CHECK(ICreateTypeLib2_CreateTypeInfo(ctl, (LPOLESTR)L"ViaAliasRec", TKIND_RECORD, &ct_via) == S_OK, "ViaAliasRec");

    /* InnerRec: VT_I4 (4) + VT_R8 (8) -> cbSizeInstance = 12, align = 4 */
    VARDESC vd;
    memset(&vd, 0, sizeof vd);
    vd.memid = MEMBERID_NIL;
    vd.varkind = VAR_PERINSTANCE;
    vd.elemdescVar.tdesc.vt = VT_I4;
    CHECK(ICreateTypeInfo_AddVarDesc(ct_inner, 0, &vd) == S_OK, "InnerRec.a");
    ICreateTypeInfo_SetVarName(ct_inner, 0, (LPOLESTR)L"a");
    vd.elemdescVar.tdesc.vt = VT_R8;
    vd.oInst = 4;
    CHECK(ICreateTypeInfo_AddVarDesc(ct_inner, 1, &vd) == S_OK, "InnerRec.b");
    ICreateTypeInfo_SetVarName(ct_inner, 1, (LPOLESTR)L"b");

    ITypeInfo *ti_inner = NULL, *ti_alias = NULL;
    CHECK(ICreateTypeInfo_QueryInterface(ct_inner, &IID_ITypeInfo, (void **)&ti_inner) == S_OK, "QI ti_inner");
    CHECK(ICreateTypeInfo_QueryInterface(ct_alias, &IID_ITypeInfo, (void **)&ti_alias) == S_OK, "QI ti_alias");

    /* SingleNestedRec: 1 field VT_USERDEFINED -> InnerRec -> cbSizeInstance = 12 */
    HREFTYPE href = 0;
    CHECK(ICreateTypeInfo_AddRefTypeInfo(ct_single, ti_inner, &href) == S_OK, "AddRefTypeInfo single");
    memset(&vd, 0, sizeof vd);
    vd.memid = MEMBERID_NIL;
    vd.varkind = VAR_PERINSTANCE;
    vd.elemdescVar.tdesc.vt = VT_USERDEFINED;
    vd.elemdescVar.tdesc.hreftype = href;
    CHECK(ICreateTypeInfo_AddVarDesc(ct_single, 0, &vd) == S_OK, "SingleNestedRec.inner");
    ICreateTypeInfo_SetVarName(ct_single, 0, (LPOLESTR)L"inner");

    /* OuterRec: VT_I1 (1) + pad(3) + VT_USERDEFINED(InnerRec, 12) -> cbSizeInstance = 16 */
    CHECK(ICreateTypeInfo_AddRefTypeInfo(ct_outer, ti_inner, &href) == S_OK, "AddRefTypeInfo outer");
    memset(&vd, 0, sizeof vd);
    vd.memid = MEMBERID_NIL;
    vd.varkind = VAR_PERINSTANCE;
    vd.elemdescVar.tdesc.vt = VT_I1;
    CHECK(ICreateTypeInfo_AddVarDesc(ct_outer, 0, &vd) == S_OK, "OuterRec.tag");
    ICreateTypeInfo_SetVarName(ct_outer, 0, (LPOLESTR)L"tag");
    vd.elemdescVar.tdesc.vt = VT_USERDEFINED;
    vd.elemdescVar.tdesc.hreftype = href;
    vd.oInst = 4;
    CHECK(ICreateTypeInfo_AddVarDesc(ct_outer, 1, &vd) == S_OK, "OuterRec.inner");
    ICreateTypeInfo_SetVarName(ct_outer, 1, (LPOLESTR)L"inner");

    /* OuterUnion: VT_I2 (2) | VT_USERDEFINED(InnerRec, 12) -> cbSizeInstance = 12 */
    CHECK(ICreateTypeInfo_AddRefTypeInfo(ct_union, ti_inner, &href) == S_OK, "AddRefTypeInfo union");
    memset(&vd, 0, sizeof vd);
    vd.memid = MEMBERID_NIL;
    vd.varkind = VAR_PERINSTANCE;
    vd.elemdescVar.tdesc.vt = VT_I2;
    CHECK(ICreateTypeInfo_AddVarDesc(ct_union, 0, &vd) == S_OK, "OuterUnion.s");
    ICreateTypeInfo_SetVarName(ct_union, 0, (LPOLESTR)L"s");
    vd.elemdescVar.tdesc.vt = VT_USERDEFINED;
    vd.elemdescVar.tdesc.hreftype = href;
    CHECK(ICreateTypeInfo_AddVarDesc(ct_union, 1, &vd) == S_OK, "OuterUnion.inner");
    ICreateTypeInfo_SetVarName(ct_union, 1, (LPOLESTR)L"inner");

    /* ArrRec: VT_CARRAY of InnerRec[3] -> cbSizeInstance = 36 */
    CHECK(ICreateTypeInfo_AddRefTypeInfo(ct_arr, ti_inner, &href) == S_OK, "AddRefTypeInfo arr");
    ARRAYDESC ad;
    memset(&ad, 0, sizeof ad);
    ad.tdescElem.vt = VT_USERDEFINED;
    ad.tdescElem.hreftype = href;
    ad.cDims = 1;
    ad.rgbounds[0].cElements = 3;
    ad.rgbounds[0].lLbound = 0;
    memset(&vd, 0, sizeof vd);
    vd.memid = MEMBERID_NIL;
    vd.varkind = VAR_PERINSTANCE;
    vd.elemdescVar.tdesc.vt = VT_CARRAY;
    vd.elemdescVar.tdesc.lpadesc = &ad;
    CHECK(ICreateTypeInfo_AddVarDesc(ct_arr, 0, &vd) == S_OK, "ArrRec.items");
    ICreateTypeInfo_SetVarName(ct_arr, 0, (LPOLESTR)L"items");

    /* RecAlias: TKIND_ALIAS -> InnerRec -> cbSizeInstance = 12 */
    CHECK(ICreateTypeInfo_AddRefTypeInfo(ct_alias, ti_inner, &href) == S_OK, "AddRefTypeInfo alias");
    TYPEDESC atd;
    memset(&atd, 0, sizeof atd);
    atd.vt = VT_USERDEFINED;
    atd.hreftype = href;
    CHECK(ICreateTypeInfo_SetTypeDescAlias(ct_alias, &atd) == S_OK, "SetTypeDescAlias");

    /* ViaAliasRec: VT_USERDEFINED -> RecAlias -> cbSizeInstance = 12 */
    CHECK(ICreateTypeInfo_AddRefTypeInfo(ct_via, ti_alias, &href) == S_OK, "AddRefTypeInfo via");
    memset(&vd, 0, sizeof vd);
    vd.memid = MEMBERID_NIL;
    vd.varkind = VAR_PERINSTANCE;
    vd.elemdescVar.tdesc.vt = VT_USERDEFINED;
    vd.elemdescVar.tdesc.hreftype = href;
    CHECK(ICreateTypeInfo_AddVarDesc(ct_via, 0, &vd) == S_OK, "ViaAliasRec.a");
    ICreateTypeInfo_SetVarName(ct_via, 0, (LPOLESTR)L"a");

    CHECK(ICreateTypeLib2_SaveAllChanges(ctl) == S_OK, "SaveAllChanges");

    ITypeInfo_Release(ti_inner);
    ITypeInfo_Release(ti_alias);
    ICreateTypeInfo_Release(ct_inner);
    ICreateTypeInfo_Release(ct_single);
    ICreateTypeInfo_Release(ct_outer);
    ICreateTypeInfo_Release(ct_union);
    ICreateTypeInfo_Release(ct_arr);
    ICreateTypeInfo_Release(ct_alias);
    ICreateTypeInfo_Release(ct_via);
    ICreateTypeLib2_Release(ctl);

    /* Reload fresh from disk and verify serialized cbSizeInstance + cbAlignment */
    ITypeLib *tlb = NULL;
    hr = LoadTypeLibEx(tlbpath, REGKIND_NONE, &tlb);
    CHECK(hr == S_OK && tlb != NULL, "LoadTypeLibEx hr=0x%lx", (unsigned long)hr);
    if (tlb) {
        check_tlb_type(tlb, L"InnerRec",        12, 4);
        check_tlb_type(tlb, L"SingleNestedRec", 12, 4);
        check_tlb_type(tlb, L"OuterRec",        16, 4);
        check_tlb_type(tlb, L"OuterUnion",      12, 4);
        check_tlb_type(tlb, L"ArrRec",          36, 4);
        check_tlb_type(tlb, L"RecAlias",        12, 4);
        check_tlb_type(tlb, L"ViaAliasRec",     12, 4);
        ITypeLib_Release(tlb);
    }
    DeleteFileW(tlbpath);
}

/* ==================== 3. H11S-3-SYNC: handle_close_impl / GetHandleInformation race ==================== */
typedef struct {
    volatile HANDLE cur_h;
    volatile LONG stop;
    volatile LONG zero_hits;
    volatile LONG ok_hits;
} hflag_race_ctx_t;

static DWORD WINAPI hflag_reader_thread(void *p)
{
    hflag_race_ctx_t *c = (hflag_race_ctx_t *)p;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        HANDLE h = (HANDLE)InterlockedCompareExchangePointer((PVOID volatile *)&c->cur_h, NULL, NULL);
        if (!h) continue;
        DWORD fl = 0xDEADBEEFu;
        if (GetHandleInformation(h, &fl)) {
            if ((fl & HANDLE_FLAG_INHERIT) == 0)
                InterlockedIncrement(&c->zero_hits);
            else
                InterlockedIncrement(&c->ok_hits);
        }
    }
    return 0;
}

static void test_h11s3_sync_handle_flags_race(void)
{
    /* Basic GetHandleInformation edge cases first */
    DWORD fl = 99;
    CHECK(GetHandleInformation(GetCurrentProcess(), &fl) && fl == 0, "pseudo proc fl=%lu", (unsigned long)fl);
    fl = 99;
    CHECK(GetHandleInformation(GetCurrentThread(), &fl) && fl == 0, "pseudo thread fl=%lu", (unsigned long)fl);
    SetLastError(0);
    CHECK(!GetHandleInformation(NULL, &fl) && GetLastError() == ERROR_INVALID_HANDLE, "NULL handle");
    SetLastError(0);
    CHECK(!GetHandleInformation((HANDLE)(uintptr_t)0x3FFF00, &fl) && GetLastError() == ERROR_INVALID_HANDLE, "bogus handle");

    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE prot_ev = CreateEventA(&sa, TRUE, FALSE, NULL);
    CHECK(prot_ev != NULL, "CreateEvent prot_ev");
    if (prot_ev) {
        CHECK(SetHandleInformation(prot_ev, HANDLE_FLAG_PROTECT_FROM_CLOSE, HANDLE_FLAG_PROTECT_FROM_CLOSE), "set protect");
        CHECK(GetHandleInformation(prot_ev, &fl) && fl == (HANDLE_FLAG_INHERIT | HANDLE_FLAG_PROTECT_FROM_CLOSE),
              "prot_ev flags=%lu", (unsigned long)fl);
        CHECK(SetHandleInformation(prot_ev, HANDLE_FLAG_PROTECT_FROM_CLOSE, 0), "clear protect");
        CloseHandle(prot_ev);
    }

    /* Concurrent CloseHandle vs GetHandleInformation race: every created handle has HANDLE_FLAG_INHERIT=1 */
    hflag_race_ctx_t ctx = { NULL, 0, 0, 0 };
    HANDLE r1 = CreateThread(NULL, 0, hflag_reader_thread, &ctx, 0, NULL);
    HANDLE r2 = CreateThread(NULL, 0, hflag_reader_thread, &ctx, 0, NULL);
    CHECK(r1 && r2, "spawn handle flag readers");

    for (int i = 0; i < 30000; i++) {
        HANDLE h = CreateEventA(&sa, TRUE, FALSE, NULL);
        if (!h) { CHECK(0, "CreateEventA failed at %d", i); break; }
        InterlockedExchangePointer((PVOID volatile *)&ctx.cur_h, h);
        CloseHandle(h);
        if (InterlockedCompareExchange(&ctx.zero_hits, 0, 0) > 0) break;
    }

    InterlockedExchangePointer((PVOID volatile *)&ctx.cur_h, NULL);
    InterlockedExchange(&ctx.stop, 1);
    if (r1) { WaitForSingleObject(r1, 3000); CloseHandle(r1); }
    if (r2) { WaitForSingleObject(r2, 3000); CloseHandle(r2); }

    CHECK(ctx.zero_hits == 0,
          "H11S-3-SYNC: GetHandleInformation returned TRUE with flags=0 on closing inherited handle (%ld times, ok=%ld)",
          (long)ctx.zero_hits, (long)ctx.ok_hits);
}

/* ==================== 4. H10G-15-SIB1: PropVariantCopy/Clear corrupt VT_UNKNOWN ==================== */
typedef HRESULT (WINAPI *fn_PropVariantCopy)(PROPVARIANT *, const PROPVARIANT *);
typedef HRESULT (WINAPI *fn_PropVariantClear)(PROPVARIANT *);

typedef struct {
    void **lpVtbl;
    volatile LONG addrefs;
    volatile LONG releases;
} mock_unk_t;

static HRESULT WINAPI mock_qi(void *self, const IID *riid, void **ppv)
{
    (void)self; (void)riid;
    if (ppv) *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mock_addref(void *self)
{
    mock_unk_t *m = (mock_unk_t *)self;
    return (ULONG)InterlockedIncrement(&m->addrefs);
}
static ULONG WINAPI mock_release(void *self)
{
    mock_unk_t *m = (mock_unk_t *)self;
    return (ULONG)InterlockedIncrement(&m->releases);
}

static void test_h10g15_sib1_propset(void)
{
    HMODULE ole = LoadLibraryA("ole32.dll");
    fn_PropVariantCopy pCopy = ole ? (fn_PropVariantCopy)(void *)GetProcAddress(ole, "PropVariantCopy") : NULL;
    fn_PropVariantClear pClear = ole ? (fn_PropVariantClear)(void *)GetProcAddress(ole, "PropVariantClear") : NULL;
    CHECK(pCopy && pClear, "resolve PropVariantCopy/Clear");
    if (!pCopy || !pClear) return;

    void *noacc = VirtualAlloc(NULL, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(noacc != NULL, "VirtualAlloc PAGE_NOACCESS");
    if (!noacc) return;

    /* Valid mock */
    void *good_vtbl[3] = { (void *)mock_qi, (void *)mock_addref, (void *)mock_release };
    mock_unk_t good = { good_vtbl, 0, 0 };
    PROPVARIANT src, dst;
    memset(&src, 0, sizeof src);
    memset(&dst, 0, sizeof dst);
    src.vt = VT_UNKNOWN;
    src.punkVal = (IUnknown *)&good;
    CHECK(pCopy(&dst, &src) == S_OK && good.addrefs == 1, "PropVariantCopy valid VT_UNKNOWN");
    CHECK(pClear(&dst) == S_OK && dst.vt == VT_EMPTY && good.releases == 1, "PropVariantClear valid VT_UNKNOWN");

    /* Corrupt VT_UNKNOWN: unmapped punk, null vtbl, null AddRef/Release slots */
    void *bad_vtbl[3] = { (void *)mock_qi, NULL, NULL };
    mock_unk_t bad_slots = { bad_vtbl, 0, 0 };
    mock_unk_t null_vtbl = { NULL, 0, 0 };

    memset(&src, 0, sizeof src); src.vt = VT_UNKNOWN; src.punkVal = (IUnknown *)noacc;
    CHECK(pCopy(&dst, &src) == E_POINTER, "PropVariantCopy PAGE_NOACCESS punk");
    CHECK(pClear(&src) == S_OK && src.vt == VT_EMPTY, "PropVariantClear PAGE_NOACCESS punk");

    memset(&src, 0, sizeof src); src.vt = VT_UNKNOWN; src.punkVal = (IUnknown *)&null_vtbl;
    CHECK(pCopy(&dst, &src) == E_POINTER, "PropVariantCopy null vtbl");
    CHECK(pClear(&src) == S_OK && src.vt == VT_EMPTY, "PropVariantClear null vtbl");

    memset(&src, 0, sizeof src); src.vt = VT_UNKNOWN; src.punkVal = (IUnknown *)&bad_slots;
    CHECK(pCopy(&dst, &src) == E_POINTER, "PropVariantCopy null AddRef slot");
    CHECK(pClear(&src) == S_OK && src.vt == VT_EMPTY, "PropVariantClear null Release slot");

    VirtualFree(noacc, 0, MEM_RELEASE);
}

/* ==================== 5. H11W-12-SIB: SHCreateThreadWithHandle ==================== */
typedef BOOL (WINAPI *fn_SHCreateThreadWithHandle)(
    LPTHREAD_START_ROUTINE, void *, DWORD, LPTHREAD_START_ROUTINE, HANDLE *);
typedef HRESULT (WINAPI *fn_SHSetThreadRef)(IUnknown *);
typedef void (WINAPI *fn_SetProcessReference)(IUnknown *);

#define CTF_THREAD_REF_TEST  0x0002u
#define CTF_PROCESS_REF_TEST 0x0004u

typedef struct {
    fn_SHCreateThreadWithHandle fn;
    int with_handle;
    volatile LONG sync_ran;
    volatile LONG proc_ran;
    volatile BOOL ret;
    HANDLE out_h;
} sh_exit_ctx_t;

static DWORD WINAPI sh_sync_exit(void *p)
{
    sh_exit_ctx_t *c = (sh_exit_ctx_t *)p;
    InterlockedIncrement(&c->sync_ran);
    ExitThread(0x1234u);
    return 0;
}
static DWORD WINAPI sh_proc_never(void *p)
{
    sh_exit_ctx_t *c = (sh_exit_ctx_t *)p;
    InterlockedIncrement(&c->proc_ran);
    return 0;
}
static DWORD WINAPI sh_exit_caller_thread(void *p)
{
    sh_exit_ctx_t *c = (sh_exit_ctx_t *)p;
    c->ret = c->fn(sh_proc_never, c, 0, sh_sync_exit, c->with_handle ? &c->out_h : NULL);
    return 0;
}

typedef struct {
    volatile LONG sync_ran;
    volatile LONG proc_ran;
} sh_ok_ctx_t;

static DWORD WINAPI sh_sync_ok(void *p) { InterlockedIncrement(&((sh_ok_ctx_t *)p)->sync_ran); return 0; }
static DWORD WINAPI sh_proc_ok(void *p) { InterlockedIncrement(&((sh_ok_ctx_t *)p)->proc_ran); return 0; }

static void test_h11w12_sib_shcore_thread(void)
{
    HMODULE shcore = LoadLibraryA("shcore.dll");
    HMODULE shlwapi = LoadLibraryA("shlwapi.dll");
    fn_SHCreateThreadWithHandle pCreate = shcore ? (fn_SHCreateThreadWithHandle)(void *)GetProcAddress(shcore, "SHCreateThreadWithHandle") : NULL;
    fn_SetProcessReference pSetPref = shcore ? (fn_SetProcessReference)(void *)GetProcAddress(shcore, "SetProcessReference") : NULL;
    fn_SHSetThreadRef pSetTref = shlwapi ? (fn_SHSetThreadRef)(void *)GetProcAddress(shlwapi, "SHSetThreadRef") : NULL;
    CHECK(pCreate && pSetPref && pSetTref, "resolve shcore/shlwapi thread APIs");
    if (!pCreate || !pSetPref || !pSetTref) return;

    /* 5a: sync calls ExitThread -> must NOT hang, returns TRUE with signaled thread handle */
    sh_exit_ctx_t ectx = { pCreate, 1, 0, 0, FALSE, NULL };
    HANDLE caller = CreateThread(NULL, 0, sh_exit_caller_thread, &ectx, 0, NULL);
    CHECK(caller != NULL, "spawn exit caller 1");
    if (caller) {
        DWORD w = WaitForSingleObject(caller, 1500);
        CHECK(w == WAIT_OBJECT_0, "H11W-12-SIB: SHCreateThreadWithHandle hung on sync ExitThread (w=%lu)", (unsigned long)w);
        if (w == WAIT_OBJECT_0) {
            CHECK(ectx.ret == TRUE && ectx.sync_ran == 1 && ectx.proc_ran == 0,
                  "H11W-12-SIB: ret=%d sync=%ld proc=%ld", ectx.ret, (long)ectx.sync_ran, (long)ectx.proc_ran);
            CHECK(ectx.out_h != NULL, "H11W-12-SIB: out_h NULL");
            if (ectx.out_h) {
                DWORD ec = 0;
                CHECK(WaitForSingleObject(ectx.out_h, 1000) == WAIT_OBJECT_0, "out_h signaled");
                CHECK(GetExitCodeThread(ectx.out_h, &ec) && ec == 0x1234u, "exit code=0x%lx", (unsigned long)ec);
                CloseHandle(ectx.out_h);
            }
        } else {
            TerminateThread(caller, 1);
        }
        CloseHandle(caller);
    }

    /* 5b: sync calls ExitThread with pHandle == NULL -> must NOT hang */
    sh_exit_ctx_t ectx2 = { pCreate, 0, 0, 0, FALSE, NULL };
    caller = CreateThread(NULL, 0, sh_exit_caller_thread, &ectx2, 0, NULL);
    CHECK(caller != NULL, "spawn exit caller 2");
    if (caller) {
        DWORD w = WaitForSingleObject(caller, 1500);
        CHECK(w == WAIT_OBJECT_0, "H11W-12-SIB: SHCreateThreadWithHandle(NULL) hung on sync ExitThread");
        if (w == WAIT_OBJECT_0) {
            CHECK(ectx2.ret == TRUE && ectx2.sync_ran == 1 && ectx2.proc_ran == 0,
                  "H11W-12-SIB(NULL): ret=%d sync=%ld proc=%ld", ectx2.ret, (long)ectx2.sync_ran, (long)ectx2.proc_ran);
        } else {
            TerminateThread(caller, 1);
        }
        CloseHandle(caller);
    }

    /* 5c: Valid CTF_THREAD_REF + CTF_PROCESS_REF -> balanced AddRef/Release */
    void *good_vtbl[3] = { (void *)mock_qi, (void *)mock_addref, (void *)mock_release };
    mock_unk_t tref_ok = { good_vtbl, 0, 0 };
    mock_unk_t pref_ok = { good_vtbl, 0, 0 };
    CHECK(pSetTref((IUnknown *)&tref_ok) == S_OK, "SHSetThreadRef good");
    pSetPref((IUnknown *)&pref_ok);
    sh_ok_ctx_t okc = { 0, 0 };
    HANDLE th = NULL;
    CHECK(pCreate(sh_proc_ok, &okc, CTF_THREAD_REF_TEST | CTF_PROCESS_REF_TEST, sh_sync_ok, &th) && th,
          "SHCreateThreadWithHandle good refs");
    if (th) {
        CHECK(WaitForSingleObject(th, 2000) == WAIT_OBJECT_0, "good refs thread join");
        CloseHandle(th);
    }
    pSetTref(NULL);
    pSetPref(NULL);
    CHECK(okc.sync_ran == 1 && okc.proc_ran == 1, "good refs ran sync=%ld proc=%ld", (long)okc.sync_ran, (long)okc.proc_ran);
    CHECK(tref_ok.addrefs == 1 && tref_ok.releases == 1, "tref add=%ld rel=%ld", (long)tref_ok.addrefs, (long)tref_ok.releases);
    CHECK(pref_ok.addrefs == 1 && pref_ok.releases == 1, "pref add=%ld rel=%ld", (long)pref_ok.addrefs, (long)pref_ok.releases);

    /* 5d: Corrupt Release slot on tref & pref (AddRef works, Release is PAGE_NOACCESS / NULL) -> must not crash */
    void *noacc = VirtualAlloc(NULL, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(noacc != NULL, "VirtualAlloc noacc for bad Release");
    if (noacc) {
        void *bad_rel_vtbl[3] = { (void *)mock_qi, (void *)mock_addref, noacc };
        void *null_rel_vtbl[3] = { (void *)mock_qi, (void *)mock_addref, NULL };
        mock_unk_t tref_bad = { bad_rel_vtbl, 0, 0 };
        mock_unk_t pref_bad = { null_rel_vtbl, 0, 0 };
        CHECK(pSetTref((IUnknown *)&tref_bad) == S_OK, "SHSetThreadRef bad");
        pSetPref((IUnknown *)&pref_bad);
        sh_ok_ctx_t badc = { 0, 0 };
        th = NULL;
        CHECK(pCreate(sh_proc_ok, &badc, CTF_THREAD_REF_TEST | CTF_PROCESS_REF_TEST, sh_sync_ok, &th) && th,
              "SHCreateThreadWithHandle bad Release slots");
        if (th) {
            CHECK(WaitForSingleObject(th, 2000) == WAIT_OBJECT_0, "bad Release thread join");
            CloseHandle(th);
        }
        pSetTref(NULL);
        pSetPref(NULL);
        CHECK(badc.sync_ran == 1 && badc.proc_ran == 1, "bad Release ran");
        CHECK(tref_bad.addrefs == 1 && pref_bad.addrefs == 1, "bad Release addrefs=(%ld,%ld)",
              (long)tref_bad.addrefs, (long)pref_bad.addrefs);
        VirtualFree(noacc, 0, MEM_RELEASE);
    }
}

/* ==================== 6. H10K-11-SIB2: local NtMapViewOfSection SEC_IMAGE race ==================== */
typedef NTSTATUS_ (WINAPI *fn_NtCreateSection)(HANDLE *, ULONG, OA_ *, LARGE_INTEGER *, ULONG, ULONG, HANDLE);
typedef NTSTATUS_ (WINAPI *fn_NtMapViewOfSection)(HANDLE, HANDLE, void **, ULONG_PTR, SIZE_T, LARGE_INTEGER *, SIZE_T *, ULONG, ULONG, ULONG);
typedef NTSTATUS_ (WINAPI *fn_NtUnmapViewOfSection)(HANDLE, void *);

typedef struct {
    volatile LONG stop;
    void *volatile target;
    volatile LONG prot_hits;
} vm_hammer_ctx_t;

static DWORD WINAPI vm_noaccess_hammer(void *p)
{
    vm_hammer_ctx_t *c = (vm_hammer_ctx_t *)p;
    DWORD oldp = 0;
    MEMORY_BASIC_INFORMATION mbi;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        void *t = InterlockedCompareExchangePointer((PVOID volatile *)&c->target, NULL, NULL);
        if (!t) continue;
        if (VirtualQuery(t, &mbi, sizeof mbi) &&
            mbi.State == MEM_COMMIT && mbi.Type == MEM_IMAGE && mbi.Protect != PAGE_NOACCESS) {
            if (VirtualProtect(t, 0x1000, PAGE_NOACCESS, &oldp))
                InterlockedIncrement(&c->prot_hits);
        }
    }
    return 0;
}

static void test_h10k11_sib2_local_sec_image(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    fn_NtCreateSection pCreateSec = (fn_NtCreateSection)(void *)GetProcAddress(nt, "NtCreateSection");
    fn_NtMapViewOfSection pMapView = (fn_NtMapViewOfSection)(void *)GetProcAddress(nt, "NtMapViewOfSection");
    fn_NtUnmapViewOfSection pUnmapView = (fn_NtUnmapViewOfSection)(void *)GetProcAddress(nt, "NtUnmapViewOfSection");
    CHECK(pCreateSec && pMapView && pUnmapView, "resolve section APIs");
    if (!pCreateSec || !pMapView || !pUnmapView) return;

    WCHAR self_path[MAX_PATH];
    DWORD plen = GetModuleFileNameW(NULL, self_path, MAX_PATH);
    CHECK(plen > 0 && plen < MAX_PATH, "GetModuleFileNameW");
    if (!plen) return;

    HANDLE hf = CreateFileW(self_path, GENERIC_READ | GENERIC_EXECUTE,
                            FILE_SHARE_READ | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "open self exe err=%lu", (unsigned long)GetLastError());
    if (hf == INVALID_HANDLE_VALUE) return;

    HANDLE sec = NULL;
    NTSTATUS_ st = pCreateSec(&sec, SECTION_MAP_READ | SECTION_MAP_EXECUTE | SECTION_QUERY,
                              NULL, NULL, PAGE_EXECUTE_READ, SEC_IMAGE, hf);
    CloseHandle(hf);
    CHECK(st == 0 && sec != NULL, "NtCreateSection(SEC_IMAGE) st=0x%lx", (unsigned long)st);
    if (st != 0 || !sec) return;

    /* Sanity check on a free slot: non-preferred base still reports STATUS_IMAGE_NOT_AT_BASE */
    void *base = NULL;
    SIZE_T sz = 0;
    st = pMapView(sec, GetCurrentProcess(), &base, 0, 0, NULL, &sz, 1 /* ViewShare */, 0, PAGE_READONLY);
    CHECK(st == 0x40000003 /* STATUS_IMAGE_NOT_AT_BASE */ || st == 0,
          "sanity SEC_IMAGE map st=0x%lx base=%p", (unsigned long)st, base);
    SIZE_T stride = 0x100000;
    if (st == 0 || st == 0x40000003) {
        if (sz > 0) stride = (sz + 0xFFFFu) & ~(SIZE_T)0xFFFFu;
        if (base != (void *)GetModuleHandleW(NULL))
            CHECK(st == 0x40000003, "non-preferred base must return STATUS_IMAGE_NOT_AT_BASE (got 0x%lx)", (unsigned long)st);
        pUnmapView(GetCurrentProcess(), base);
    }

    /* Reserve a pool of distinct 64 KiB-aligned slots (never reused across iterations) so hammer
     * VirtualProtect only triggers after MEM_IMAGE registration (H10K-11-SIB2 window in ntdll_vm.cpp). */
    const int nslots = 128;
    void *pool = VirtualAlloc(NULL, (SIZE_T)nslots * stride, MEM_RESERVE, PAGE_NOACCESS);
    CHECK(pool != NULL, "VirtualAlloc pool (%lu bytes)", (unsigned long)((SIZE_T)nslots * stride));
    if (!pool) { CloseHandle(sec); return; }

    vm_hammer_ctx_t hctx = { 0, NULL, 0 };
    HANDLE h1 = CreateThread(NULL, 0, vm_noaccess_hammer, &hctx, 0, NULL);
    HANDLE h2 = CreateThread(NULL, 0, vm_noaccess_hammer, &hctx, 0, NULL);
    CHECK(h1 && h2, "spawn vm_noaccess_hammer threads");

    VirtualFree(pool, 0, MEM_RELEASE);

    int mapped = 0;
    for (int i = 0; i < nslots; i++) {
        void *slot = (BYTE *)pool + (SIZE_T)i * stride;
        InterlockedExchangePointer((PVOID volatile *)&hctx.target, slot);
        base = slot;
        sz = 0;
        st = pMapView(sec, GetCurrentProcess(), &base, 0, 0, NULL, &sz, 1, 0, PAGE_READONLY);
        if (st == 0 || st == 0x40000003) {
            mapped++;
            pUnmapView(GetCurrentProcess(), base);
        } else if (st != (NTSTATUS_)0xC0000018 /* STATUS_CONFLICTING_ADDRESSES */) {
            CHECK(0, "H10K-11-SIB2 unexpected map st=0x%lx at iter %d", (unsigned long)st, i);
            break;
        }
    }

    InterlockedExchangePointer((PVOID volatile *)&hctx.target, NULL);
    InterlockedExchange(&hctx.stop, 1);
    if (h1) { WaitForSingleObject(h1, 3000); CloseHandle(h1); }
    if (h2) { WaitForSingleObject(h2, 3000); CloseHandle(h2); }
    CHECK(mapped > 0, "H10K-11-SIB2 mapped=%d prot_hits=%ld", mapped, (long)hctx.prot_hits);

    CloseHandle(sec);
}

int main(int argc, char **argv)
{
    const char *only = (argc > 1) ? argv[1] : NULL;
    if (!only || strcmp(only, "mailslot") == 0) test_h10k13_sib_mailslot_timeout();
    if (!only || strcmp(only, "tlb") == 0)      test_h10s_tlb_nested_records();
    if (!only || strcmp(only, "sync") == 0)     test_h11s3_sync_handle_flags_race();
    if (!only || strcmp(only, "propset") == 0)  test_h10g15_sib1_propset();
    if (!only || strcmp(only, "shcore") == 0)   test_h11w12_sib_shcore_thread();
    if (!only || strcmp(only, "vm") == 0)       test_h10k11_sib2_local_sec_image();

    if (g_fails == 0) {
        printf("TEST_H11_SIBS_A_1440 OK\n");
        return 0;
    }
    printf("TEST_H11_SIBS_A_1440 FAILED (%d)\n", g_fails);
    return 1;
}
