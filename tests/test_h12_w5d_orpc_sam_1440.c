/*
 * Regression test for Hunt-12 Wave 5D (H12T-13, H12T-15, H12T-16, H12T-18, H12T-22):
 *   1. H12T-13 (orpc_types.cpp): MSFT TLB tlb_iface nargs*12 > len-24 rejection (pi underflow)
 *      + TKIND_RECORD flat struct marshalling (ff delete[] on flat branch)
 *   2. H12T-15 (samlib.cpp, qmgr.cpp): bounded/fallible allocations in SamLookupIdsInDomain,
 *      SamLookupNamesInDomain, SamGetAliasMembership, SamAdd/RemoveMultipleMembersFromAlias,
 *      and BackgroundCopyJob::AddFileSet (oversized counts return STATUS_NO_MEMORY/E_OUTOFMEMORY)
 *   3. H12T-16 (explorer.cpp): IShellWindows Register/RegisterPending/Item/FindWindowSW/Revoke
 *      and DesktopDispatch IWebBrowser2 round-trip
 *   4. H12T-18 (xps.cpp, comsvcs.cpp): tt_probe_com_slots + tt::AppCall on
 *      CreateStreamSenderOnIStream, StreamSenderAdapter, XpsPipelineObj, SeekableBufferStream::CopyTo,
 *      SafeRef, CoEnterServiceDomain, CoLeaveServiceDomain, CoCreateActivity, SynchronousCall
 *   5. H12T-22 (rtl_path.cpp): RtlGetFullPathName_U(buf=NULL, size>0) raises Win11 AV without
 *      leaking host malloc buffer on SEH catch + PAGE_GUARD continue + size query parity
 */
#define _WIN32_WINNT 0x0602
#include <windows.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

#define TEST_SEH_CODE 0xE014405Du

/* ---- Dual-arch SEH helper ---- */
struct seh_node {
    volatile LONG asked;
    volatile DWORD code;
};
#ifdef __x86_64__
int seh_call(void (*fn)(void *), void *arg, struct seh_node *n);
extern char seh_call_land[];
__asm__(
    ".text\n.globl seh_call\n.def seh_call; .scl 2; .type 32; .endef\n.seh_proc seh_call\nseh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler seh_call_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl seh_call_land\nseh_call_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION seh_call_handler(EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_node *n = *(struct seh_node **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    InterlockedIncrement(&n->asked);
    n->code = r->ExceptionCode;
    RtlUnwindEx(frame, seh_call_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct seh_frame { struct seh_frame *prev; void *handler; struct seh_node *n; jmp_buf jb; };
static EXCEPTION_DISPOSITION __cdecl seh_call_handler(EXCEPTION_RECORD *r, struct seh_frame *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    InterlockedIncrement(&f->n->asked);
    f->n->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int seh_call(void (*fn)(void *), void *arg, struct seh_node *n)
{
    volatile int caught = 0;
    volatile struct seh_frame f;
    f.prev = (struct seh_frame *)__readfsdword(0);
    f.handler = seh_call_handler;
    f.n = n;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg); else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

static void *g_noaccess = NULL;
static void *g_ro_page  = NULL;

static const GUID kIID_IUnknown          = { 0x00000000, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IDispatch         = { 0x00020400, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_ISequentialStream = { 0x0c733a30, 0x2a1c, 0x11ce, { 0xad,0xe5,0x00,0xaa,0x00,0x44,0x77,0x3d } };
static const GUID kIID_IStream           = { 0x0000000c, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };

typedef HRESULT (WINAPI *pfn_CoInitializeEx)(void *, DWORD);
typedef void    (WINAPI *pfn_CoUninitialize)(void);
typedef HRESULT (WINAPI *pfn_CoCreateInstance)(const GUID *, void *, DWORD, const GUID *, void **);
typedef HRESULT (WINAPI *pfn_CreateStreamOnHGlobal)(HGLOBAL, BOOL, void **);
typedef HRESULT (WINAPI *pfn_CoMarshalInterface)(void *, const GUID *, void *, DWORD, void *, DWORD);
typedef HRESULT (WINAPI *pfn_CoReleaseMarshalData)(void *);

static pfn_CoInitializeEx        pCoInitializeEx;
static pfn_CoUninitialize        pCoUninitialize;
static pfn_CoCreateInstance      pCoCreateInstance;
static pfn_CreateStreamOnHGlobal pCreateStreamOnHGlobal;
static pfn_CoMarshalInterface    pCoMarshalInterface;
static pfn_CoReleaseMarshalData  pCoReleaseMarshalData;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
} IUnkVtbl_t;
typedef struct { const IUnkVtbl_t *vt; } IUnk_t;

static void com_rel(void *p) { if (p) ((IUnk_t *)p)->vt->Release(p); }

static void wr_u16(uint8_t *b, size_t off, uint16_t v) { memcpy(b + off, &v, 2); }
static void wr_u32(uint8_t *b, size_t off, uint32_t v) { memcpy(b + off, &v, 4); }
static void wr_i32(uint8_t *b, size_t off, int32_t v)  { memcpy(b + off, &v, 4); }

/* ==================================================================
 * 1. H12T-13 (src/orpc_types.cpp): MSFT TLB nargs*12 > len-24 + flat record
 * ================================================================== */
static const GUID kLIBID_H12T13   = { 0x91205d00, 0x1440, 0x45d0, { 0xa1,0xb2,0xc3,0xd4,0xe5,0xf6,0x13,0x00 } };
static const GUID kIID_BadNargs   = { 0x91205d01, 0x1440, 0x45d0, { 0xa1,0xb2,0xc3,0xd4,0xe5,0xf6,0x13,0x01 } };
static const GUID kIID_GoodFlat   = { 0x91205d02, 0x1440, 0x45d0, { 0xa1,0xb2,0xc3,0xd4,0xe5,0xf6,0x13,0x02 } };
static const GUID kGUID_FlatRec   = { 0x91205d03, 0x1440, 0x45d0, { 0xa1,0xb2,0xc3,0xd4,0xe5,0xf6,0x13,0x03 } };

typedef struct {
    const IUnkVtbl_t *vt;
    LONG refs;
} TlbMockObj;

static HRESULT WINAPI tlb_mock_qi(void *self, const GUID *riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (memcmp(riid, &kIID_IUnknown, 16) == 0 ||
        memcmp(riid, &kIID_BadNargs, 16) == 0 ||
        memcmp(riid, &kIID_GoodFlat, 16) == 0) {
        InterlockedIncrement(&((TlbMockObj *)self)->refs);
        *out = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI tlb_mock_addref(void *self)  { return (ULONG)InterlockedIncrement(&((TlbMockObj *)self)->refs); }
static ULONG WINAPI tlb_mock_release(void *self) { return (ULONG)InterlockedDecrement(&((TlbMockObj *)self)->refs); }
static const IUnkVtbl_t kTlbMockVtbl = { tlb_mock_qi, tlb_mock_addref, tlb_mock_release };

static void reg_set_sz_both(const char *subkey, const char *valname, const char *val)
{
    static const REGSAM views[2] = { KEY_WOW64_64KEY, KEY_WOW64_32KEY };
    for (int i = 0; i < 2; i++) {
        HKEY k = NULL;
        if (RegCreateKeyExA(HKEY_CURRENT_USER, subkey, 0, NULL, 0, KEY_ALL_ACCESS | views[i], NULL, &k, NULL) == ERROR_SUCCESS) {
            RegSetValueExA(k, valname, 0, REG_SZ, (const BYTE *)val, (DWORD)strlen(val) + 1);
            RegCloseKey(k);
        }
    }
}

static void reg_del_both(const char *parent, const char *name)
{
    static const REGSAM views[2] = { KEY_WOW64_64KEY, KEY_WOW64_32KEY };
    for (int i = 0; i < 2; i++) {
        HKEY k = NULL;
        if (RegOpenKeyExA(HKEY_CURRENT_USER, parent, 0, KEY_ALL_ACCESS | views[i], &k) == ERROR_SUCCESS) {
            RegDeleteTreeA(k, name);
            RegCloseKey(k);
        }
    }
}

static void test_h12t13_orpc_tlb(void)
{
    uint8_t tlb[0x360];
    memset(tlb, 0, sizeof(tlb));
    uint32_t vsize = (uint32_t)sizeof(void *);
    uint32_t syskind = (sizeof(void *) == 8) ? 3u : 1u;

    /* MSFT header */
    wr_u32(tlb, 0x00, 0x5446534Du); /* "MSFT" */
    wr_u32(tlb, 0x14, syskind);     /* varflags: syskind, no 0x100 */
    wr_u32(tlb, 0x20, 3u);          /* ntypes = 3 */

    /* Segment directory at 0x54 + 3*4 = 0x60 */
    const size_t seg = 0x60;
    wr_i32(tlb, seg + 0 * 16 + 0, 0x150);  /* pTypeInfoTab */
    wr_i32(tlb, seg + 0 * 16 + 4, 3 * 0x64);
    wr_i32(tlb, seg + 1 * 16 + 0, -1);     /* pImpInfo */
    wr_i32(tlb, seg + 2 * 16 + 0, -1);     /* pImpFiles */
    wr_i32(tlb, seg + 3 * 16 + 0, -1);     /* pRefTab */
    wr_i32(tlb, seg + 5 * 16 + 0, 0x280);  /* pGuidTab */
    wr_i32(tlb, seg + 5 * 16 + 4, 0x30);
    wr_i32(tlb, seg + 9 * 16 + 0, 0x2B0);  /* pTypdescTab */
    wr_i32(tlb, seg + 9 * 16 + 4, 0x18);
    wr_i32(tlb, seg + 10 * 16 + 0, -1);    /* pArrayDescriptions */

    /* GUID table at 0x280 */
    memcpy(tlb + 0x280, &kIID_BadNargs, 16);
    memcpy(tlb + 0x290, &kIID_GoodFlat, 16);
    memcpy(tlb + 0x2A0, &kGUID_FlatRec, 16);

    /* TypeDesc table at 0x2B0 */
    wr_u16(tlb, 0x2B0, 3 /* VT_I4 */);
    wr_i32(tlb, 0x2B4, 0);
    wr_u16(tlb, 0x2B8, 29 /* VT_USERDEFINED */);
    wr_i32(tlb, 0x2BC, 2 * 0x64); /* Type 2: TKIND_RECORD */
    wr_u16(tlb, 0x2C0, 26 /* VT_PTR */);
    wr_i32(tlb, 0x2C4, 8); /* -> td 8 */

    /* Type 0 (0x150): IID_BadNargs with len=24, nargs=100 (pi underflow!) */
    size_t ti0 = 0x150;
    wr_i32(tlb, ti0 + 0x00, 3);              /* TKIND_INTERFACE */
    wr_i32(tlb, ti0 + 0x04, 0x2D0);          /* rec = 0x2D4 */
    wr_i32(tlb, ti0 + 0x18, 1);              /* nfuncs = 1 */
    wr_i32(tlb, ti0 + 0x2C, 0x00);           /* guid offset 0 */
    wr_u16(tlb, ti0 + 0x4E, (uint16_t)(4 * vsize));
    wr_i32(tlb, ti0 + 0x54, -1);             /* no base */
    wr_i32(tlb, 0x2D4 + 0,  24);             /* len = 24 */
    wr_u16(tlb, 0x2D4 + 12, (uint16_t)(3 * vsize)); /* slot 3 */
    wr_i32(tlb, 0x2D4 + 16, 0);              /* FUNC_VIRTUAL */
    wr_u16(tlb, 0x2D4 + 20, 100);            /* nargs = 100 -> 100*12=1200 > 0, underflows pi! */

    /* Type 1 (0x1B4): IID_GoodFlat with 1 valid method taking flat record ptr */
    size_t ti1 = 0x150 + 0x64;
    wr_i32(tlb, ti1 + 0x00, 3);              /* TKIND_INTERFACE */
    wr_i32(tlb, ti1 + 0x04, 0x2FC);          /* rec = 0x300 */
    wr_i32(tlb, ti1 + 0x18, 1);              /* nfuncs = 1 */
    wr_i32(tlb, ti1 + 0x2C, 0x10);           /* guid offset 0x10 */
    wr_u16(tlb, ti1 + 0x4E, (uint16_t)(4 * vsize));
    wr_i32(tlb, ti1 + 0x54, -1);
    wr_i32(tlb, 0x300 + 0,  36);             /* len = 24 + 12 */
    wr_u16(tlb, 0x300 + 12, (uint16_t)(3 * vsize));
    wr_i32(tlb, 0x300 + 16, 0);
    wr_u16(tlb, 0x300 + 20, 1);              /* nargs = 1 */
    wr_i32(tlb, 0x318 + 0,  16);             /* param 0 td = 16 (VT_PTR -> FlatRec) */
    wr_i32(tlb, 0x318 + 8,  1);              /* PARAMFLAG_FIN */

    /* Type 2 (0x218): TKIND_RECORD flat struct (2 VT_I4 fields) */
    size_t ti2 = 0x150 + 2 * 0x64;
    wr_i32(tlb, ti2 + 0x00, 1);              /* TKIND_RECORD */
    wr_i32(tlb, ti2 + 0x04, 0x32C);          /* rec = 0x330 */
    wr_i32(tlb, ti2 + 0x18, 2 << 16);        /* nvars = 2 */
    wr_i32(tlb, ti2 + 0x2C, 0x20);           /* guid offset 0x20 */
    wr_i32(tlb, ti2 + 0x50, 8);              /* cbSizeInstance = 8 */
    /* Field 0 at 0x330 */
    wr_i32(tlb, 0x330 + 0,  20);
    wr_i32(tlb, 0x330 + 4,  0);              /* td = 0 (VT_I4) */
    wr_i32(tlb, 0x330 + 12, 0);              /* VAR_PERINSTANCE */
    wr_i32(tlb, 0x330 + 16, 0);              /* off = 0 */
    /* Field 1 at 0x344 */
    wr_i32(tlb, 0x344 + 0,  20);
    wr_i32(tlb, 0x344 + 4,  0);              /* td = 0 (VT_I4) */
    wr_i32(tlb, 0x344 + 12, 0);
    wr_i32(tlb, 0x344 + 16, 4);              /* off = 4 */

    char tmpdir[MAX_PATH], tlbpath[MAX_PATH + 64];
    GetTempPathA(MAX_PATH, tmpdir);
    snprintf(tlbpath, sizeof(tlbpath), "%sh12t13_%lu.tlb", tmpdir, (unsigned long)GetCurrentProcessId());
    HANDLE hf = CreateFileA(tlbpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileA(%s) failed", tlbpath);
    if (hf == INVALID_HANDLE_VALUE) return;
    DWORD wr = 0;
    CHECK(WriteFile(hf, tlb, (DWORD)sizeof(tlb), &wr, NULL) && wr == sizeof(tlb), "WriteFile tlb");
    CloseHandle(hf);

    const char *lib_str = "{91205D00-1440-45D0-A1B2-C3D4E5F61300}";
    const char *bad_str = "{91205D01-1440-45D0-A1B2-C3D4E5F61301}";
    const char *ok_str  = "{91205D02-1440-45D0-A1B2-C3D4E5F61302}";
    char kbuf[256];
    snprintf(kbuf, sizeof(kbuf), "Software\\Classes\\TypeLib\\%s\\1.0\\0\\win64", lib_str);
    reg_set_sz_both(kbuf, NULL, tlbpath);
    snprintf(kbuf, sizeof(kbuf), "Software\\Classes\\TypeLib\\%s\\1.0\\0\\win32", lib_str);
    reg_set_sz_both(kbuf, NULL, tlbpath);

    snprintf(kbuf, sizeof(kbuf), "Software\\Classes\\Interface\\%s\\ProxyStubClsid32", bad_str);
    reg_set_sz_both(kbuf, NULL, "{00020424-0000-0000-C000-000000000046}");
    snprintf(kbuf, sizeof(kbuf), "Software\\Classes\\Interface\\%s\\TypeLib", bad_str);
    reg_set_sz_both(kbuf, NULL, lib_str);
    reg_set_sz_both(kbuf, "Version", "1.0");

    snprintf(kbuf, sizeof(kbuf), "Software\\Classes\\Interface\\%s\\ProxyStubClsid32", ok_str);
    reg_set_sz_both(kbuf, NULL, "{00020424-0000-0000-C000-000000000046}");
    snprintf(kbuf, sizeof(kbuf), "Software\\Classes\\Interface\\%s\\TypeLib", ok_str);
    reg_set_sz_both(kbuf, NULL, lib_str);
    reg_set_sz_both(kbuf, "Version", "1.0");

    TlbMockObj mock = { &kTlbMockVtbl, 1 };
    void *stm = NULL;
    HRESULT hr = pCreateStreamOnHGlobal(NULL, TRUE, &stm);
    CHECK(hr == S_OK && stm != NULL, "CreateStreamOnHGlobal hr=0x%lx", (unsigned long)hr);
    if (stm) {
        /* Malformed TLB (nargs*12 > len-24) must be rejected with E_NOINTERFACE, not underflow pi */
        hr = pCoMarshalInterface(stm, &kIID_BadNargs, &mock, 0 /* MSHCTX_LOCAL */, NULL, 0);
        CHECK(hr == E_NOINTERFACE, "H12T-13: CoMarshalInterface(BadNargs TLB) hr=0x%lx (expected E_NOINTERFACE)", (unsigned long)hr);
        com_rel(stm);
    }

    stm = NULL;
    hr = pCreateStreamOnHGlobal(NULL, TRUE, &stm);
    if (hr == S_OK && stm) {
        /* Valid TLB with flat TKIND_RECORD must succeed cleanly */
        hr = pCoMarshalInterface(stm, &kIID_GoodFlat, &mock, 0 /* MSHCTX_LOCAL */, NULL, 0);
        CHECK(hr == S_OK, "H12T-13: CoMarshalInterface(GoodFlat TLB) hr=0x%lx", (unsigned long)hr);
        if (hr == S_OK) {
            typedef struct {
                HRESULT (WINAPI *QI)(void *, const GUID *, void **);
                ULONG   (WINAPI *AddRef)(void *);
                ULONG   (WINAPI *Release)(void *);
                HRESULT (WINAPI *Read)(void *, void *, ULONG, ULONG *);
                HRESULT (WINAPI *Write)(void *, const void *, ULONG, ULONG *);
                HRESULT (WINAPI *Seek)(void *, LARGE_INTEGER, DWORD, ULARGE_INTEGER *);
            } IStmVtbl;
            LARGE_INTEGER z = { 0 };
            ((const IStmVtbl *)(*(void **)stm))->Seek(stm, z, 0, NULL);
            pCoReleaseMarshalData(stm);
        }
        com_rel(stm);
    }

    reg_del_both("Software\\Classes\\Interface", bad_str);
    reg_del_both("Software\\Classes\\Interface", ok_str);
    reg_del_both("Software\\Classes\\TypeLib", lib_str);
    DeleteFileA(tlbpath);
}

/* ==================================================================
 * 2. H12T-15 (src/samlib.cpp, src/qmgr.cpp): bounded/fallible allocs
 * ================================================================== */
typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    WCHAR *Buffer;
} USTR_T;

static void test_h12t15_samlib(void)
{
    HMODULE h = LoadLibraryA("samlib.dll");
    CHECK(h != NULL, "LoadLibraryA(samlib.dll)");
    if (!h) return;

    typedef LONG (WINAPI *pSamConnect)(USTR_T *, HANDLE *, DWORD, void *);
    typedef LONG (WINAPI *pSamCloseHandle)(HANDLE);
    typedef LONG (WINAPI *pSamFreeMemory)(void *);
    typedef LONG (WINAPI *pSamLookupDomain)(HANDLE, USTR_T *, void **);
    typedef LONG (WINAPI *pSamOpenDomain)(HANDLE, DWORD, void *, HANDLE *);
    typedef LONG (WINAPI *pSamLookupIds)(HANDLE, ULONG, ULONG *, USTR_T **, ULONG **);
    typedef LONG (WINAPI *pSamLookupNames)(HANDLE, ULONG, USTR_T *, ULONG **, ULONG **);
    typedef LONG (WINAPI *pSamGetAliasMem)(HANDLE, ULONG, void **, ULONG *, ULONG **);
    typedef LONG (WINAPI *pSamCreateAlias)(HANDLE, USTR_T *, DWORD, HANDLE *, ULONG *);
    typedef LONG (WINAPI *pSamDelAlias)(HANDLE);
    typedef LONG (WINAPI *pSamAddMulti)(HANDLE, void **, ULONG);
    typedef LONG (WINAPI *pSamRemMulti)(HANDLE, void **, ULONG);
    typedef LONG (WINAPI *pSamRidToSid)(HANDLE, ULONG, void **);

    pSamConnect      fnConnect   = (pSamConnect)(void *)GetProcAddress(h, "SamConnect");
    pSamCloseHandle  fnClose     = (pSamCloseHandle)(void *)GetProcAddress(h, "SamCloseHandle");
    pSamFreeMemory   fnFree      = (pSamFreeMemory)(void *)GetProcAddress(h, "SamFreeMemory");
    pSamLookupDomain fnLookupDom = (pSamLookupDomain)(void *)GetProcAddress(h, "SamLookupDomainInSamServer");
    pSamOpenDomain   fnOpenDom   = (pSamOpenDomain)(void *)GetProcAddress(h, "SamOpenDomain");
    pSamLookupIds    fnLookupIds = (pSamLookupIds)(void *)GetProcAddress(h, "SamLookupIdsInDomain");
    pSamLookupNames  fnLookupNms = (pSamLookupNames)(void *)GetProcAddress(h, "SamLookupNamesInDomain");
    pSamGetAliasMem  fnAliasMem  = (pSamGetAliasMem)(void *)GetProcAddress(h, "SamGetAliasMembership");
    pSamCreateAlias  fnCrAlias   = (pSamCreateAlias)(void *)GetProcAddress(h, "SamCreateAliasInDomain");
    pSamDelAlias     fnDelAlias  = (pSamDelAlias)(void *)GetProcAddress(h, "SamDeleteAlias");
    pSamAddMulti     fnAddMulti  = (pSamAddMulti)(void *)GetProcAddress(h, "SamAddMultipleMembersToAlias");
    pSamRemMulti     fnRemMulti  = (pSamRemMulti)(void *)GetProcAddress(h, "SamRemoveMultipleMembersFromAlias");
    pSamRidToSid     fnRidToSid  = (pSamRidToSid)(void *)GetProcAddress(h, "SamRidToSid");

    CHECK(fnConnect && fnClose && fnFree && fnLookupDom && fnOpenDom &&
          fnLookupIds && fnLookupNms && fnAliasMem && fnCrAlias && fnDelAlias &&
          fnAddMulti && fnRemMulti && fnRidToSid, "samlib exports missing");
    if (!fnConnect || !fnOpenDom || !fnLookupIds || !fnLookupNms || !fnAliasMem) { FreeLibrary(h); return; }

    HANDLE hSrv = NULL, hDom = NULL;
    void *domSid = NULL;
    CHECK(fnConnect(NULL, &hSrv, 0x000F003Fu, NULL) == 0 && hSrv, "SamConnect");
    WCHAR builtin_w[] = L"Builtin";
    USTR_T uBuilt = { (USHORT)(7 * 2), (USHORT)(8 * 2), builtin_w };
    CHECK(fnLookupDom(hSrv, &uBuilt, &domSid) == 0 && domSid, "SamLookupDomain(Builtin)");
    CHECK(fnOpenDom(hSrv, 0x000F07FFu, domSid, &hDom) == 0 && hDom, "SamOpenDomain(Builtin)");
    if (domSid) fnFree(domSid);

    const ULONG over = 65537u;
    const SIZE_T big_sz = (SIZE_T)over * sizeof(USTR_T);
    void *big = VirtualAlloc(NULL, big_sz, MEM_RESERVE | MEM_COMMIT, PAGE_READONLY);
    CHECK(big != NULL, "VirtualAlloc(big sam buf)");

    if (hDom && big) {
        USTR_T *names = NULL;
        ULONG *uses = NULL, *rids = NULL, *aliases = NULL, mcnt = 99;
        LONG st;

        /* Uncapped 65537-entry batch handling (H21-S5-29: kSamMaxBatch_ removed) + overflow/invalid-pointer rejection */
        st = fnLookupIds(hDom, over, (ULONG *)big, &names, &uses);
        CHECK(st == (LONG)0xC0000073u /* STATUS_NONE_MAPPED */ && names && uses,
              "H21-S5-29: SamLookupIdsInDomain(65537) st=0x%08lx (expected STATUS_NONE_MAPPED)", (unsigned long)st);
        if (names) { fnFree(names); names = NULL; }
        if (uses) { fnFree(uses); uses = NULL; }
        st = fnLookupIds(hDom, 0x40000001u, (ULONG *)big, &names, &uses);
        CHECK(st == (LONG)0xC000000Du /* STATUS_INVALID_PARAMETER */ && !names && !uses,
              "H12T-15: SamLookupIdsInDomain(overflow) st=0x%08lx", (unsigned long)st);

        st = fnLookupNms(hDom, over, (USTR_T *)big, &rids, &uses);
        CHECK(st == (LONG)0xC0000073u /* STATUS_NONE_MAPPED */ && rids && uses,
              "H21-S5-29: SamLookupNamesInDomain(65537) st=0x%08lx (expected STATUS_NONE_MAPPED)", (unsigned long)st);
        if (rids) { fnFree(rids); rids = NULL; }
        if (uses) { fnFree(uses); uses = NULL; }
        st = fnLookupNms(hDom, 0x40000001u, (USTR_T *)big, &rids, &uses);
        CHECK(st == (LONG)0xC000000Du && !rids && !uses,
              "H12T-15: SamLookupNamesInDomain(overflow) st=0x%08lx", (unsigned long)st);

        st = fnAliasMem(hDom, over, (void **)big, &mcnt, &aliases);
        CHECK(st == (LONG)0xC0000078u /* STATUS_INVALID_SID */ && mcnt == 0 && !aliases,
              "H21-S5-29: SamGetAliasMembership(65537 null SIDs) st=0x%08lx (expected STATUS_INVALID_SID)", (unsigned long)st);
        st = fnAliasMem(hDom, 0x40000001u, (void **)big, &mcnt, &aliases);
        CHECK(st == (LONG)0xC000000Du && mcnt == 0 && !aliases,
              "H12T-15: SamGetAliasMembership(overflow) st=0x%08lx", (unsigned long)st);

        /* Sibling multi-member alias APIs + positive round-trip */
        WCHAR aname[] = L"H12T15TestAlias";
        USTR_T uAlias = { (USHORT)(15 * 2), (USHORT)(16 * 2), aname };
        HANDLE hAlias = NULL;
        ULONG arid = 0;
        st = fnCrAlias(hDom, &uAlias, 0x000F001Fu, &hAlias, &arid);
        CHECK(st == 0 && hAlias, "SamCreateAliasInDomain st=0x%08lx", (unsigned long)st);
        if (hAlias) {
            st = fnAddMulti(hAlias, (void **)big, over);
            CHECK(st == (LONG)0xC0000078u /* STATUS_INVALID_SID */,
                  "H21-S5-29: SamAddMultipleMembersToAlias(65537 null SIDs) st=0x%08lx", (unsigned long)st);
            st = fnAddMulti(hAlias, (void **)big, 0x40000001u);
            CHECK(st == (LONG)0xC000000Du,
                  "H12T-15: SamAddMultipleMembersToAlias(overflow) st=0x%08lx", (unsigned long)st);
            st = fnRemMulti(hAlias, (void **)big, over);
            CHECK(st == (LONG)0xC0000078u /* STATUS_INVALID_SID */,
                  "H21-S5-29: SamRemoveMultipleMembersFromAlias(65537 null SIDs) st=0x%08lx", (unsigned long)st);
            st = fnRemMulti(hAlias, (void **)big, 0x40000001u);
            CHECK(st == (LONG)0xC000000Du,
                  "H12T-15: SamRemoveMultipleMembersFromAlias(overflow) st=0x%08lx", (unsigned long)st);

            /* Positive small round-trip */
            void *testSid = NULL;
            if (fnRidToSid(hDom, arid, &testSid) == 0 && testSid) {
                void *sarr[1] = { testSid };
                CHECK(fnAddMulti(hAlias, sarr, 1) == 0, "SamAddMultipleMembersToAlias(1)");
                mcnt = 0; aliases = NULL;
                CHECK(fnAliasMem(hDom, 1, sarr, &mcnt, &aliases) == 0 && mcnt >= 1 && aliases, "SamGetAliasMembership(1)");
                if (aliases) fnFree(aliases);
                CHECK(fnRemMulti(hAlias, sarr, 1) == 0, "SamRemoveMultipleMembersFromAlias(1)");
                fnFree(testSid);
            }
            fnDelAlias(hAlias);
        }

        /* Positive small lookup round-trip */
        ULONG qid[1] = { 544u }; /* Administrators */
        st = fnLookupIds(hDom, 1, qid, &names, &uses);
        CHECK(st == 0 && names && uses && uses[0] == 4, "SamLookupIdsInDomain(544) st=0x%08lx", (unsigned long)st);
        if (names) {
            st = fnLookupNms(hDom, 1, names, &rids, &uses);
            CHECK(st == 0 && rids && rids[0] == 544u, "SamLookupNamesInDomain(Admins) st=0x%08lx", (unsigned long)st);
            if (rids) fnFree(rids);
            if (uses) fnFree(uses);
            fnFree(names);
        }
    }

    if (big) VirtualFree(big, 0, MEM_RELEASE);
    if (hDom) fnClose(hDom);
    if (hSrv) fnClose(hSrv);
    FreeLibrary(h);
}

static const GUID kCLSID_BCM = { 0x4991D34B, 0x80A1, 0x4291, { 0x83,0xB6,0x33,0x28,0x36,0x6B,0x90,0x97 } };
static const GUID kIID_IBCM  = { 0x5CE34C0D, 0x0DC9, 0x4C1F, { 0x89,0x7C,0xDA,0xA1,0xB7,0x8C,0xEE,0x7C } };

typedef struct {
    LPCWSTR RemoteName;
    LPCWSTR LocalName;
} BG_FILE_INFO_T;

typedef struct IMyBCM_t IMyBCM_t;
typedef struct IMyBCJ_t IMyBCJ_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMyBCM_t *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IMyBCM_t *);
    ULONG   (WINAPI *Release)(IMyBCM_t *);
    HRESULT (WINAPI *CreateJob)(IMyBCM_t *, LPCWSTR, DWORD, GUID *, IMyBCJ_t **);
} IMyBCM_vtbl;
struct IMyBCM_t { const IMyBCM_vtbl *vt; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMyBCJ_t *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IMyBCJ_t *);
    ULONG   (WINAPI *Release)(IMyBCJ_t *);
    HRESULT (WINAPI *AddFileSet)(IMyBCJ_t *, ULONG, BG_FILE_INFO_T *);
    HRESULT (WINAPI *AddFile)(IMyBCJ_t *, LPCWSTR, LPCWSTR);
    HRESULT (WINAPI *EnumFiles)(IMyBCJ_t *, void **);
    HRESULT (WINAPI *Suspend)(IMyBCJ_t *);
    HRESULT (WINAPI *Resume)(IMyBCJ_t *);
    HRESULT (WINAPI *Cancel)(IMyBCJ_t *);
} IMyBCJ_vtbl;
struct IMyBCJ_t { const IMyBCJ_vtbl *vt; };

static void test_h12t15_qmgr(void)
{
    IMyBCM_t *mgr = NULL;
    HRESULT hr = pCoCreateInstance(&kCLSID_BCM, NULL, 4 /* CLSCTX_LOCAL_SERVER */, &kIID_IBCM, (void **)&mgr);
    CHECK(hr == S_OK && mgr != NULL, "CoCreateInstance(BITS) hr=0x%lx", (unsigned long)hr);
    if (!mgr) return;

    GUID jid = { 0 };
    IMyBCJ_t *job = NULL;
    hr = mgr->vt->CreateJob(mgr, L"H12T15BitsJob", 0, &jid, &job);
    CHECK(hr == S_OK && job != NULL, "BITS CreateJob hr=0x%lx", (unsigned long)hr);
    if (job) {
        const ULONG over = 65537u;
        void *big = VirtualAlloc(NULL, (SIZE_T)over * sizeof(BG_FILE_INFO_T), MEM_RESERVE | MEM_COMMIT, PAGE_READONLY);
        CHECK(big != NULL, "VirtualAlloc(big BITS buf)");
        if (big) {
            hr = job->vt->AddFileSet(job, over, (BG_FILE_INFO_T *)big);
            CHECK(hr == E_INVALIDARG, "H12T-15: AddFileSet(65537, zeroed) hr=0x%lx (expected E_INVALIDARG)", (unsigned long)hr);
            VirtualFree(big, 0, MEM_RELEASE);
        }

        /* Bad pointer & positive AddFileSet round-trip */
        CHECK(job->vt->AddFileSet(job, 1, (BG_FILE_INFO_T *)g_noaccess) == E_INVALIDARG, "AddFileSet(noaccess)");
        BG_FILE_INFO_T ok_files[2] = {
            { L"http://example.invalid/a", L"C:\\h12t15_a.bin" },
            { L"http://example.invalid/b", L"C:\\h12t15_b.bin" },
        };
        CHECK(job->vt->AddFileSet(job, 2, ok_files) == S_OK, "AddFileSet(2 valid)");
        job->vt->Cancel(job);
        job->vt->Release(job);
    }
    mgr->vt->Release(mgr);
}

/* ==================================================================
 * 3. H12T-16 (src/explorer.cpp): ShellWindows + DesktopDispatch
 * ================================================================== */
static const GUID kCLSID_ShellWindows    = { 0x9BA05972, 0xF6A8, 0x11CF, { 0xA4,0x42,0x00,0xA0,0xC9,0x0A,0x8F,0x39 } };
static const GUID kIID_IShellWindows     = { 0x85CB6900, 0x4D95, 0x11CF, { 0x96,0x0C,0x00,0x80,0xC7,0xF4,0xEE,0x85 } };
static const GUID kIID_IWebBrowser2      = { 0xD30C1661, 0xCDAF, 0x11D0, { 0x8A,0x3E,0x00,0xC0,0x4F,0xC9,0xE2,0x6E } };
static const GUID kIID_IServiceActivity  = { 0x67532e0c, 0x9e2f, 0x4450, { 0xa3,0x54,0x03,0x56,0x33,0x94,0x4e,0x17 } };
static const GUID kIID_ITransactionStatus = { 0x594be71a, 0x4bc4, 0x438b, { 0x91,0x97,0xcf,0xd1,0x76,0x24,0x8b,0x09 } };

typedef struct {
    USHORT vt, r1, r2, r3;
    union { LONG lVal; void *pVal; double dVal; };
} VAR_T;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetTypeInfoCount)(void *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(void *, UINT, DWORD, void **);
    HRESULT (WINAPI *GetIDsOfNames)(void *, const GUID *, WCHAR **, UINT, DWORD, LONG *);
    HRESULT (WINAPI *Invoke)(void *, LONG, const GUID *, DWORD, WORD, void *, VAR_T *, void *, UINT *);
    HRESULT (WINAPI *get_Count)(void *, LONG *);
    HRESULT (WINAPI *Item)(void *, VAR_T, void **);
    HRESULT (WINAPI *_NewEnum)(void *, void **);
    HRESULT (WINAPI *Register)(void *, void *, LONG, int, LONG *);
    HRESULT (WINAPI *RegisterPending)(void *, LONG, VAR_T *, VAR_T *, int, LONG *);
    HRESULT (WINAPI *Revoke)(void *, LONG);
    HRESULT (WINAPI *OnNavigate)(void *, LONG, VAR_T *);
    HRESULT (WINAPI *OnActivated)(void *, LONG, short);
    HRESULT (WINAPI *FindWindowSW)(void *, VAR_T *, VAR_T *, int, LONG *, int, void **);
} IShellWindows_vtbl;
typedef struct { const IShellWindows_vtbl *vt; } IShellWindows_t;

typedef struct {
    void   *slots[34];
    HRESULT (WINAPI *PutProperty)(void *, WCHAR *, VAR_T);
    HRESULT (WINAPI *GetProperty)(void *, WCHAR *, VAR_T *);
} IWebBrowser2_vtbl;
typedef struct { const IWebBrowser2_vtbl *vt; } IWebBrowser2_t;

typedef struct {
    const void *vt;
    LONG refs;
} SwDummyDisp;

static HRESULT WINAPI sw_dd_qi(void *self, const GUID *riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (memcmp(riid, &kIID_IUnknown, 16) == 0 || memcmp(riid, &kIID_IDispatch, 16) == 0) {
        InterlockedIncrement(&((SwDummyDisp *)self)->refs);
        *out = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI sw_dd_addref(void *self)  { return (ULONG)InterlockedIncrement(&((SwDummyDisp *)self)->refs); }
static ULONG WINAPI sw_dd_release(void *self) { return (ULONG)InterlockedDecrement(&((SwDummyDisp *)self)->refs); }
static HRESULT WINAPI sw_dd_gtic(void *s, UINT *n) { (void)s; if (n) *n = 0; return S_OK; }
static HRESULT WINAPI sw_dd_gti(void *s, UINT i, DWORD l, void **t) { (void)s; (void)i; (void)l; if (t) *t = NULL; return E_NOTIMPL; }
static HRESULT WINAPI sw_dd_gid(void *s, const GUID *r, WCHAR **nm, UINT c, DWORD l, LONG *id) { (void)s; (void)r; (void)nm; (void)c; (void)l; (void)id; return (HRESULT)0x80020006u; }
static HRESULT WINAPI sw_dd_inv(void *s, LONG d, const GUID *r, DWORD l, WORD f, void *p, VAR_T *res, void *e, UINT *a) { (void)s; (void)d; (void)r; (void)l; (void)f; (void)p; (void)res; (void)e; (void)a; return (HRESULT)0x80020003u; }
static const struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GTIC)(void *, UINT *);
    HRESULT (WINAPI *GTI)(void *, UINT, DWORD, void **);
    HRESULT (WINAPI *GID)(void *, const GUID *, WCHAR **, UINT, DWORD, LONG *);
    HRESULT (WINAPI *Inv)(void *, LONG, const GUID *, DWORD, WORD, void *, VAR_T *, void *, UINT *);
} kSwDispVtbl = { sw_dd_qi, sw_dd_addref, sw_dd_release, sw_dd_gtic, sw_dd_gti, sw_dd_gid, sw_dd_inv };

static void test_h12t16_explorer(void)
{
    IShellWindows_t *sw = NULL;
    HRESULT hr = pCoCreateInstance(&kCLSID_ShellWindows, NULL, 4 /* CLSCTX_LOCAL_SERVER */, &kIID_IShellWindows, (void **)&sw);
    CHECK(hr == S_OK && sw != NULL, "CoCreateInstance(ShellWindows) hr=0x%lx", (unsigned long)hr);
    if (!sw) return;

    SwDummyDisp dd = { &kSwDispVtbl, 1 };
    LONG cookie = 0;
    hr = sw->vt->Register(sw, &dd, 0x1234, 0, &cookie);
    CHECK(hr == S_OK && cookie > 0, "H12T-16: ShellWindows::Register hr=0x%lx cookie=%ld", (unsigned long)hr, (long)cookie);
    if (hr == S_OK && cookie > 0) {
        VAR_T idx;
        memset(&idx, 0, sizeof(idx));
        idx.vt = 3 /* VT_I4 */;
        idx.lVal = 0;
        void *got = NULL;
        hr = sw->vt->Item(sw, idx, &got);
        CHECK(hr == S_OK && got != NULL, "H12T-16: ShellWindows::Item(0) hr=0x%lx", (unsigned long)hr);
        com_rel(got);
        CHECK(sw->vt->Revoke(sw, cookie) == S_OK, "H12T-16: ShellWindows::Revoke");
    }

    VAR_T vempty;
    memset(&vempty, 0, sizeof(vempty));
    LONG pcookie = 0;
    hr = sw->vt->RegisterPending(sw, (LONG)GetCurrentThreadId(), &vempty, &vempty, 0, &pcookie);
    CHECK(hr == S_OK && pcookie > 0, "H12T-16: ShellWindows::RegisterPending hr=0x%lx", (unsigned long)hr);
    if (pcookie > 0) sw->vt->Revoke(sw, pcookie);

    /* DesktopDispatch PutProperty / GetProperty round-trip with >7-char (non-SSO) key */
    VAR_T vloc;
    memset(&vloc, 0, sizeof(vloc));
    vloc.vt = 3 /* VT_I4 */;
    LONG dhwnd = 0;
    void *desk = NULL;
    hr = sw->vt->FindWindowSW(sw, &vloc, &vempty, 8 /* SWC_DESKTOP */, &dhwnd, 1 /* SWFO_NEEDDISPATCH */, &desk);
    CHECK(hr == S_OK && desk != NULL, "H12T-16: FindWindowSW(SWC_DESKTOP) hr=0x%lx", (unsigned long)hr);
    if (desk) {
        IWebBrowser2_t *wb = NULL;
        hr = ((IUnk_t *)desk)->vt->QueryInterface(desk, &kIID_IWebBrowser2, (void **)&wb);
        CHECK(hr == S_OK && wb != NULL, "H12T-16: QI IWebBrowser2 hr=0x%lx", (unsigned long)hr);
        if (wb) {
            HMODULE hoa = LoadLibraryA("oleaut32.dll");
            typedef WCHAR *(WINAPI *pfn_SysAllocString)(const WCHAR *);
            typedef void   (WINAPI *pfn_SysFreeString)(WCHAR *);
            pfn_SysAllocString fSysAlloc = hoa ? (pfn_SysAllocString)(void *)GetProcAddress(hoa, "SysAllocString") : NULL;
            pfn_SysFreeString  fSysFree  = hoa ? (pfn_SysFreeString)(void *)GetProcAddress(hoa, "SysFreeString") : NULL;
            if (fSysAlloc && fSysFree) {
                WCHAR *key = fSysAlloc(L"LongExplorerPropKey_1440");
                VAR_T vin, vout;
                memset(&vin, 0, sizeof(vin));
                memset(&vout, 0, sizeof(vout));
                vin.vt = 3 /* VT_I4 */;
                vin.lVal = 0x5D16;
                hr = wb->vt->PutProperty(wb, key, vin);
                CHECK(hr == S_OK, "H12T-16: DesktopDispatch::PutProperty(>7-char key) hr=0x%lx", (unsigned long)hr);
                hr = wb->vt->GetProperty(wb, key, &vout);
                CHECK(hr == S_OK && vout.vt == 3 && vout.lVal == 0x5D16,
                      "H12T-16: DesktopDispatch::GetProperty(>7-char key) hr=0x%lx vt=%u val=0x%lx",
                      (unsigned long)hr, (unsigned)vout.vt, (unsigned long)vout.lVal);
                fSysFree(key);
            }
            if (hoa) FreeLibrary(hoa);
            com_rel(wb);
        }
        com_rel(desk);
    }

    sw->vt->Release(sw);
}

/* ==================================================================
 * 4. H12T-18 (src/xps.cpp, src/comsvcs.cpp): COM slot probes + AppCall
 * ================================================================== */
typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Read)(void *, void *, ULONG, ULONG *);
    HRESULT (WINAPI *Write)(void *, const void *, ULONG, ULONG *);
    HRESULT (WINAPI *Seek)(void *, LARGE_INTEGER, DWORD, ULARGE_INTEGER *);
    HRESULT (WINAPI *SetSize)(void *, ULARGE_INTEGER);
    HRESULT (WINAPI *CopyTo)(void *, void *, ULARGE_INTEGER, ULARGE_INTEGER *, ULARGE_INTEGER *);
} IStmFull_vtbl;
typedef struct { const IStmFull_vtbl *vt; } IStmFull_t;

typedef struct {
    const void *vt;
    LONG refs;
    int throw_qi;
    int throw_addref;
    int throw_write;
    void *qi_ret;
    ULONG written;
} MockStream;

static HRESULT WINAPI ms_qi(void *self, const GUID *riid, void **out)
{
    MockStream *m = (MockStream *)self;
    if (m->throw_qi) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    if (!out) return E_POINTER;
    *out = NULL;
    if (memcmp(riid, &kIID_IUnknown, 16) == 0 ||
        memcmp(riid, &kIID_ISequentialStream, 16) == 0 ||
        memcmp(riid, &kIID_IStream, 16) == 0 ||
        memcmp(riid, &kIID_ITransactionStatus, 16) == 0) {
        if (m->qi_ret) {
            *out = m->qi_ret;
            return S_OK;
        }
        InterlockedIncrement(&m->refs);
        *out = m;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI ms_addref(void *self)
{
    MockStream *m = (MockStream *)self;
    if (m->throw_addref) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return (ULONG)InterlockedIncrement(&m->refs);
}
static ULONG WINAPI ms_release(void *self)
{
    return (ULONG)InterlockedDecrement(&((MockStream *)self)->refs);
}
static HRESULT WINAPI ms_write(void *self, const void *pv, ULONG cb, ULONG *pcb)
{
    MockStream *m = (MockStream *)self;
    (void)pv;
    if (m->throw_write) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    m->written += cb;
    if (pcb) *pcb = cb;
    return S_OK;
}
/* Sparse mock: Read (slot 3) intentionally NULL to verify sparse-mock parity */
static const struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void   *Read;
    HRESULT (WINAPI *Write)(void *, const void *, ULONG, ULONG *);
} kSparseSeqVtbl = { ms_qi, ms_addref, ms_release, NULL, ms_write };

/* Valid IUnknown (slots 0..2) with NULL slots 3 and 4: tests QI release on extended slot-probe failure */
static const struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void   *slot3;
    void   *slot4;
} kNullExtVtbl = { ms_qi, ms_addref, ms_release, NULL, NULL };

/* ServiceCall mock (slot 3 = OnCall) that can raise SEH in AddRef or OnCall */
typedef struct {
    const void *vt;
    LONG refs;
    int throw_addref;
    int throw_oncall;
} MockSvcCall;

static HRESULT WINAPI sc_qi(void *self, const GUID *riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (memcmp(riid, &kIID_IUnknown, 16) == 0) {
        InterlockedIncrement(&((MockSvcCall *)self)->refs);
        *out = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI sc_addref(void *self)
{
    MockSvcCall *m = (MockSvcCall *)self;
    if (m->throw_addref) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return (ULONG)InterlockedIncrement(&m->refs);
}
static ULONG WINAPI sc_release(void *self) { return (ULONG)InterlockedDecrement(&((MockSvcCall *)self)->refs); }
static HRESULT WINAPI sc_oncall(void *self)
{
    MockSvcCall *m = (MockSvcCall *)self;
    if (m->throw_oncall) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return S_OK;
}
static const struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *OnCall)(void *);
} kMockSvcCallVtbl = { sc_qi, sc_addref, sc_release, sc_oncall };

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *SynchronousCall)(void *, void *);
    HRESULT (WINAPI *AsynchronousCall)(void *, void *);
} IServiceActivity_vtbl;
typedef struct { const IServiceActivity_vtbl *vt; } IServiceActivity_t;

typedef HRESULT (WINAPI *pfn_CreateSender)(void *, void **);
typedef HRESULT (WINAPI *pfn_CreatePipe)(void *, void **);
typedef HRESULT (WINAPI *pfn_CreateBuf)(void *, void **);
typedef void   *(__cdecl *pfn_SafeRef)(const GUID *, void *);
typedef HRESULT (WINAPI *pfn_CoEnterDom)(void *);
typedef void    (WINAPI *pfn_CoLeaveDom)(void *);
typedef HRESULT (WINAPI *pfn_CoCreateAct)(void *, const GUID *, void **);
typedef HRESULT (WINAPI *pfn_GetObjCtx)(void **);

struct comsvcs_seh_ctx {
    pfn_CoCreateAct     fAct;
    IServiceActivity_t *act;
    void               *arg;
    void               *out;
    HRESULT             hr;
};
static void call_create_act(void *p) { struct comsvcs_seh_ctx *c = (struct comsvcs_seh_ctx *)p; c->hr = c->fAct(c->arg, &kIID_IServiceActivity, &c->out); }
static void call_sync_call(void *p)  { struct comsvcs_seh_ctx *c = (struct comsvcs_seh_ctx *)p; c->hr = c->act->vt->SynchronousCall(c->act, c->arg); }
static void call_async_call(void *p) { struct comsvcs_seh_ctx *c = (struct comsvcs_seh_ctx *)p; c->hr = c->act->vt->AsynchronousCall(c->act, c->arg); }

static const void *kNullSlots[8] = { 0 };

struct xps_seh_ctx {
    pfn_CreateSender fn_sender;
    pfn_CreatePipe   fn_pipe;
    IStmFull_t      *sender;
    void            *arg;
    void            *out;
    HRESULT          hr;
};
static void call_xps_sender(void *p) { struct xps_seh_ctx *c = (struct xps_seh_ctx *)p; c->hr = c->fn_sender(c->arg, &c->out); }
static void call_xps_write(void *p)  { struct xps_seh_ctx *c = (struct xps_seh_ctx *)p; ULONG w = 0; c->hr = c->sender->vt->Write(c->sender, "abc", 3, &w); }
static void call_xps_pipe(void *p)   { struct xps_seh_ctx *c = (struct xps_seh_ctx *)p; c->hr = c->fn_pipe(c->arg, &c->out); }

struct saferef_ctx { pfn_SafeRef fn; void *unk; void *res; };
static void call_saferef(void *p) { struct saferef_ctx *c = (struct saferef_ctx *)p; c->res = c->fn(&kIID_IUnknown, c->unk); }

static void test_h12t18_xps_comsvcs(void)
{
    struct { const void *vt; } bad_vt_obj = { g_noaccess };
    struct { const void *vt; } null_slot_obj = { kNullSlots };

    /* ---- xpssvcs.dll ---- */
    HMODULE hx = LoadLibraryA("xpssvcs.dll");
    CHECK(hx != NULL, "LoadLibraryA(xpssvcs.dll)");
    if (hx) {
        pfn_CreateSender fSender = (pfn_CreateSender)(void *)GetProcAddress(hx, "CreateStreamSenderOnIStream");
        pfn_CreatePipe   fCons   = (pfn_CreatePipe)(void *)GetProcAddress(hx, "CreateContainerConsumer");
        pfn_CreatePipe   fProd   = (pfn_CreatePipe)(void *)GetProcAddress(hx, "CreateContainerProducer");
        pfn_CreateBuf    fBuf    = (pfn_CreateBuf)(void *)GetProcAddress(hx, "CreateSeekableBuffer");
        CHECK(fSender && fCons && fProd && fBuf, "xpssvcs exports missing");

        if (fSender && fCons && fProd && fBuf) {
            void *out = (void *)(uintptr_t)0x1234;
            /* Bad vtable & null vtable slots must return E_INVALIDARG without crashing */
            CHECK(fSender(&bad_vt_obj, &out) == E_INVALIDARG && out == NULL,
                  "H12T-18: CreateStreamSenderOnIStream(bad vtbl)");
            CHECK(fSender(&null_slot_obj, &out) == E_INVALIDARG && out == NULL,
                  "H12T-18: CreateStreamSenderOnIStream(null slots)");
            CHECK(fCons(&bad_vt_obj, &out) == E_INVALIDARG && out == NULL,
                  "H12T-18: CreateContainerConsumer(bad vtbl)");
            CHECK(fProd(&null_slot_obj, &out) == E_INVALIDARG && out == NULL,
                  "H12T-18: CreateContainerProducer(null slots)");
            CHECK(fBuf(&bad_vt_obj, &out) == E_INVALIDARG && out == NULL,
                  "H12T-18: CreateSeekableBuffer(bad vtbl)");

            /* QI returning corrupt seq vtable must be rejected cleanly */
            MockStream bad_qi = { &kSparseSeqVtbl, 1, 0, 0, 0, &bad_vt_obj, 0 };
            CHECK(fSender(&bad_qi, &out) == E_NOINTERFACE && out == NULL,
                  "H12T-18: CreateStreamSenderOnIStream(QI -> bad vtbl)");

            /* QI returning valid IUnknown (slots 0..2) with NULL Write (slot 4) must Release() before returning E_NOINTERFACE */
            MockStream null_write = { &kNullExtVtbl, 1, 0, 0, 0, NULL, 0 };
            CHECK(fSender(&null_write, &out) == E_NOINTERFACE && out == NULL && null_write.refs == 1,
                  "H12T-18: CreateStreamSenderOnIStream(QI -> NULL slot 4) released ref (refs=%ld)", (long)null_write.refs);

            /* Sparse mock: IUnknown 0..2 + Write slot 4 (Read slot 3 is NULL) works + AppCall SEH */
            MockStream good = { &kSparseSeqVtbl, 1, 0, 0, 0, NULL, 0 };
            IStmFull_t *ad = NULL;
            CHECK(fSender(&good, (void **)&ad) == S_OK && ad != NULL && good.refs == 2,
                  "H12T-18: CreateStreamSenderOnIStream(sparse mock)");
            if (ad) {
                ULONG wr = 0;
                CHECK(ad->vt->Write(ad, "hello", 5, &wr) == S_OK && wr == 5 && good.written == 5,
                      "H12T-18: StreamSenderAdapter::Write");

                /* SEH out of inner->Write via AppCall */
                good.throw_write = 1;
                struct seh_node sn = { 0, 0 };
                struct xps_seh_ctx ctx = { fSender, fCons, ad, &good, NULL, S_OK };
                int caught = seh_call(call_xps_write, &ctx, &sn);
                CHECK(caught == 1 && sn.code == TEST_SEH_CODE,
                      "H12T-18: StreamSenderAdapter::Write AppCall SEH (caught=%d code=0x%lx)", caught, (unsigned long)sn.code);
                good.throw_write = 0;

                ad->vt->Release(ad);
                CHECK(good.refs == 1, "H12T-18: StreamSenderAdapter::~Release refs=%ld", (long)good.refs);
            }

            /* SEH out of pStream->QueryInterface via AppCall */
            MockStream seh_qi = { &kSparseSeqVtbl, 1, 1, 0, 0, NULL, 0 };
            struct seh_node sn2 = { 0, 0 };
            struct xps_seh_ctx ctx2 = { fSender, fCons, NULL, &seh_qi, NULL, S_OK };
            int caught2 = seh_call(call_xps_sender, &ctx2, &sn2);
            CHECK(caught2 == 1 && sn2.code == TEST_SEH_CODE,
                  "H12T-18: CreateStreamSenderOnIStream QI AppCall SEH");

            /* SEH out of XpsPipelineObj AddRef via AppCall + UnwindUndo */
            MockStream seh_ar = { &kSparseSeqVtbl, 1, 0, 1, 0, NULL, 0 };
            struct seh_node sn3 = { 0, 0 };
            struct xps_seh_ctx ctx3 = { fSender, fCons, NULL, &seh_ar, NULL, S_OK };
            int caught3 = seh_call(call_xps_pipe, &ctx3, &sn3);
            CHECK(caught3 == 1 && sn3.code == TEST_SEH_CODE && seh_ar.refs == 1,
                  "H12T-18: CreateContainerConsumer AddRef AppCall+UnwindUndo (refs=%ld)", (long)seh_ar.refs);

            /* SeekableBufferStream::CopyTo bad vtable must return STG_E_INVALIDPOINTER */
            IStmFull_t *sbuf = NULL;
            if (fBuf(NULL, (void **)&sbuf) == S_OK && sbuf) {
                ULONG wr = 0;
                sbuf->vt->Write(sbuf, "1234", 4, &wr);
                LARGE_INTEGER z = { 0 };
                sbuf->vt->Seek(sbuf, z, 0, NULL);
                ULARGE_INTEGER cb, rd, w2;
                cb.QuadPart = 4; rd.QuadPart = 0; w2.QuadPart = 0;
                CHECK(sbuf->vt->CopyTo(sbuf, &bad_vt_obj, cb, &rd, &w2) == (HRESULT)0x80030009u,
                      "H12T-18: SeekableBufferStream::CopyTo(bad vtbl)");
                sbuf->vt->Release(sbuf);
            }
        }
        FreeLibrary(hx);
    }

    /* ---- comsvcs.dll ---- */
    HMODULE hc = LoadLibraryA("comsvcs.dll");
    CHECK(hc != NULL, "LoadLibraryA(comsvcs.dll)");
    if (hc) {
        pfn_SafeRef     fSafeRef = (pfn_SafeRef)(void *)GetProcAddress(hc, "SafeRef");
        pfn_CoEnterDom  fEnter   = (pfn_CoEnterDom)(void *)GetProcAddress(hc, "CoEnterServiceDomain");
        pfn_CoLeaveDom  fLeave   = (pfn_CoLeaveDom)(void *)GetProcAddress(hc, "CoLeaveServiceDomain");
        pfn_CoCreateAct fAct     = (pfn_CoCreateAct)(void *)GetProcAddress(hc, "CoCreateActivity");
        CHECK(fSafeRef && fEnter && fLeave && fAct, "comsvcs exports missing");

        if (fSafeRef && fEnter && fLeave && fAct) {
            /* Bad vtable & null slots must fail cleanly without crashing */
            CHECK(fSafeRef(&kIID_IUnknown, &bad_vt_obj) == NULL, "H12T-18: SafeRef(bad vtbl)");
            CHECK(fSafeRef(&kIID_IUnknown, &null_slot_obj) == NULL, "H12T-18: SafeRef(null slots)");
            CHECK(fEnter(&bad_vt_obj) == E_INVALIDARG, "H12T-18: CoEnterServiceDomain(bad vtbl)");
            void *act = (void *)(uintptr_t)0x1234;
            CHECK(fAct(&bad_vt_obj, &kIID_IUnknown, &act) == E_INVALIDARG && act == NULL,
                  "H12T-18: CoCreateActivity(bad vtbl)");

            /* Valid mock & AppCall SEH on SafeRef */
            MockStream ok_unk = { &kSparseSeqVtbl, 1, 0, 0, 0, NULL, 0 };
            void *sr = fSafeRef(&kIID_IUnknown, &ok_unk);
            CHECK(sr == &ok_unk && ok_unk.refs == 2, "H12T-18: SafeRef(valid mock)");
            if (sr) com_rel(sr);

            ok_unk.throw_qi = 1;
            struct seh_node sn = { 0, 0 };
            struct saferef_ctx sctx = { fSafeRef, &ok_unk, NULL };
            int caught = seh_call(call_saferef, &sctx, &sn);
            CHECK(caught == 1 && sn.code == TEST_SEH_CODE, "H12T-18: SafeRef QI AppCall SEH");
            ok_unk.throw_qi = 0;

            /* CoLeaveServiceDomain with bad vtable status object must not crash */
            if (fEnter(&ok_unk) == S_OK) {
                fLeave(&bad_vt_obj);
                CHECK(ok_unk.refs == 1, "H12T-18: CoLeaveServiceDomain(bad vtbl) released config");
            }

            /* CoLeaveServiceDomain QI returning valid IUnknown with NULL slot 3 (SetTransactionStatus) must Release() */
            MockStream null_tx = { &kNullExtVtbl, 1, 0, 0, 0, NULL, 0 };
            if (fEnter(&ok_unk) == S_OK) {
                fLeave(&null_tx);
                CHECK(null_tx.refs == 1 && ok_unk.refs == 1,
                      "H12T-18: CoLeaveServiceDomain(NULL slot 3) released tx (tx=%ld cfg=%ld)",
                      (long)null_tx.refs, (long)ok_unk.refs);
            }

            /* CoCreateActivity AddRef SEH unwind must not leak activity or underflow config ref */
            MockStream seh_cfg = { &kSparseSeqVtbl, 1, 0, 1, 0, NULL, 0 };
            struct seh_node sn_ca = { 0, 0 };
            struct comsvcs_seh_ctx c_ca = { fAct, NULL, &seh_cfg, NULL, S_OK };
            CHECK(seh_call(call_create_act, &c_ca, &sn_ca) == 1 && sn_ca.code == TEST_SEH_CODE && seh_cfg.refs == 1,
                  "H12T-18: CoCreateActivity AddRef SEH unwind (refs=%ld)", (long)seh_cfg.refs);

            /* SynchronousCall OnCall SEH unwind (pops service domain) + AsynchronousCall AddRef SEH unwind */
            pfn_GetObjCtx fGetCtx = (pfn_GetObjCtx)(void *)GetProcAddress(hc, "GetObjectContext");
            IServiceActivity_t *sact = NULL;
            if (fAct(&ok_unk, &kIID_IServiceActivity, (void **)&sact) == S_OK && sact) {
                CHECK(ok_unk.refs == 2, "H12T-18: CoCreateActivity AddRef'd config (refs=%ld)", (long)ok_unk.refs);
                MockSvcCall sc_on = { &kMockSvcCallVtbl, 1, 0, 1 };
                struct seh_node sn_sc = { 0, 0 };
                struct comsvcs_seh_ctx c_sc = { fAct, sact, &sc_on, NULL, S_OK };
                CHECK(seh_call(call_sync_call, &c_sc, &sn_sc) == 1 && sn_sc.code == TEST_SEH_CODE,
                      "H12T-18: SynchronousCall OnCall SEH unwind");
                CHECK(ok_unk.refs == 2, "H12T-18: SynchronousCall SEH popped domain config ref (refs=%ld)", (long)ok_unk.refs);
                if (fGetCtx) {
                    void *oc = (void *)(uintptr_t)0xdead;
                    CHECK(fGetCtx(&oc) == (HRESULT)0x8004E004u && oc == NULL,
                          "H12T-18: SynchronousCall SEH left no stranded service domain");
                }

                MockSvcCall sc_ar = { &kMockSvcCallVtbl, 1, 1, 0 };
                struct seh_node sn_ac = { 0, 0 };
                struct comsvcs_seh_ctx c_ac = { fAct, sact, &sc_ar, NULL, S_OK };
                CHECK(seh_call(call_async_call, &c_ac, &sn_ac) == 1 && sn_ac.code == TEST_SEH_CODE && sc_ar.refs == 1,
                      "H12T-18: AsynchronousCall AddRef SEH unwind (refs=%ld)", (long)sc_ar.refs);

                sact->vt->Release(sact);
                CHECK(ok_unk.refs == 1, "H12T-18: ServiceActivityObj destroyed cleanly after SEH (refs=%ld)", (long)ok_unk.refs);
            }
        }
        FreeLibrary(hc);
    }
}

/* ==================================================================
 * 5. H12T-22 (src/rtl_path.cpp): RtlGetFullPathName_U(NULL, size>0) AV w/o leak
 * ================================================================== */
typedef ULONG (WINAPI *pfn_RtlGetFullPathName_U)(const WCHAR *, ULONG, WCHAR *, WCHAR **);
typedef LONG  (WINAPI *pfn_RtlGetFullPathName_UEx)(const WCHAR *, ULONG, WCHAR *, WCHAR **, ULONG *);

typedef struct {
    DWORD  cb;
    DWORD  PageFaultCount;
    SIZE_T PeakWorkingSetSize;
    SIZE_T WorkingSetSize;
    SIZE_T QuotaPeakPagedPoolUsage;
    SIZE_T QuotaPagedPoolUsage;
    SIZE_T QuotaPeakNonPagedPoolUsage;
    SIZE_T QuotaNonPagedPoolUsage;
    SIZE_T PagefileUsage;
    SIZE_T PeakPagefileUsage;
    SIZE_T PrivateUsage;
} PMC_EX_T;
typedef BOOL (WINAPI *pfn_K32GetProcessMemoryInfo)(HANDLE, PMC_EX_T *, DWORD);

struct rtl_ctx {
    pfn_RtlGetFullPathName_U fn;
    const WCHAR *name;
    ULONG size;
    WCHAR *buf;
    ULONG ret;
};
static void call_rtl_full(void *p) { struct rtl_ctx *c = (struct rtl_ctx *)p; c->ret = c->fn(c->name, c->size, c->buf, NULL); }

static void *g_guard_page = NULL;
static volatile LONG g_guard_hits = 0;
static LONG WINAPI guard_veh(PEXCEPTION_POINTERS ep)
{
    if (ep->ExceptionRecord->ExceptionCode == STATUS_GUARD_PAGE_VIOLATION && g_guard_page) {
        uintptr_t addr = ep->ExceptionRecord->ExceptionInformation[1];
        uintptr_t base = (uintptr_t)g_guard_page;
        if (addr >= base && addr < base + 4096) {
            InterlockedIncrement(&g_guard_hits);
            DWORD oldp = 0;
            VirtualProtect(g_guard_page, 4096, PAGE_READWRITE, &oldp);
            return EXCEPTION_CONTINUE_EXECUTION;
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void test_h12t22_rtl_path(void)
{
    HMODULE hnt = GetModuleHandleA("ntdll.dll");
    HMODULE hk32 = GetModuleHandleA("kernel32.dll");
    pfn_RtlGetFullPathName_U   fFull   = (pfn_RtlGetFullPathName_U)(void *)GetProcAddress(hnt, "RtlGetFullPathName_U");
    pfn_RtlGetFullPathName_UEx fFullEx = (pfn_RtlGetFullPathName_UEx)(void *)GetProcAddress(hnt, "RtlGetFullPathName_UEx");
    pfn_K32GetProcessMemoryInfo fGpmi  = (pfn_K32GetProcessMemoryInfo)(void *)GetProcAddress(hk32, "K32GetProcessMemoryInfo");
    CHECK(fFull && fFullEx && fGpmi, "ntdll/k32 exports missing");
    if (!fFull || !fFullEx || !fGpmi) return;

    /* Size query with buf=NULL, size=0 still works without faulting */
    CHECK(fFull(L"C:\\foo", 0, NULL, NULL) == 14, "H12T-22: RtlGetFullPathName_U(NULL, 0) size query");
    ULONG need = 0;
    CHECK(fFullEx(L"C:\\foo", 256, NULL, NULL, &need) == (LONG)0xC000000Du,
          "H12T-22: RtlGetFullPathName_UEx(NULL, 256) STATUS_INVALID_PARAMETER");

    /* Win11 parity: RtlGetFullPathName_U(name, size>=need, NULL, NULL) raises STATUS_ACCESS_VIOLATION */
    struct seh_node sn = { 0, 0 };
    struct rtl_ctx rc = { fFull, L"C:\\foo", 256, NULL, 0 };
    int caught = seh_call(call_rtl_full, &rc, &sn);
    CHECK(caught == 1 && sn.code == STATUS_ACCESS_VIOLATION,
          "H12T-22: RtlGetFullPathName_U(NULL, 256) must raise AV (caught=%d code=0x%lx)", caught, (unsigned long)sn.code);

    /* PAGE_GUARD buffer with VEH continuation must succeed cleanly */
    g_guard_page = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE | PAGE_GUARD);
    if (g_guard_page) {
        g_guard_hits = 0;
        void *vh = AddVectoredExceptionHandler(1, guard_veh);
        ULONG r = fFull(L"C:\\guard_ok", 512, (WCHAR *)g_guard_page, NULL);
        if (vh) RemoveVectoredExceptionHandler(vh);
        CHECK(r == 22 && g_guard_hits == 1 && wcscmp((WCHAR *)g_guard_page, L"C:\\guard_ok") == 0,
              "H12T-22: RtlGetFullPathName_U PAGE_GUARD continue r=%lu hits=%ld", (unsigned long)r, (long)g_guard_hits);
        VirtualFree(g_guard_page, 0, MEM_RELEASE);
        g_guard_page = NULL;
    }

    /* SEH-unwind leak check: 1500 iterations of a 16 KiB path into NULL buf must NOT leak ~48 MiB */
    const size_t plen = 16000;
    WCHAR *long_path = (WCHAR *)malloc((plen + 16) * sizeof(WCHAR));
    CHECK(long_path != NULL, "malloc(long_path)");
    if (long_path) {
        long_path[0] = L'C'; long_path[1] = L':'; long_path[2] = L'\\';
        for (size_t i = 3; i < plen; i++) long_path[i] = (i % 32 == 0) ? L'\\' : L'a';
        long_path[plen] = 0;

        /* Warm up 4 calls so allocator arenas settle */
        for (int i = 0; i < 4; i++) {
            struct seh_node wn = { 0, 0 };
            struct rtl_ctx wc = { fFull, long_path, (ULONG)((plen + 32) * sizeof(WCHAR)), NULL, 0 };
            seh_call(call_rtl_full, &wc, &wn);
        }

        PMC_EX_T pmc0, pmc1;
        memset(&pmc0, 0, sizeof(pmc0)); pmc0.cb = sizeof(pmc0);
        memset(&pmc1, 0, sizeof(pmc1)); pmc1.cb = sizeof(pmc1);
        CHECK(fGpmi(GetCurrentProcess(), &pmc0, sizeof(pmc0)), "K32GetProcessMemoryInfo before");

        int av_count = 0;
        for (int i = 0; i < 1500; i++) {
            struct seh_node ln = { 0, 0 };
            struct rtl_ctx lc = { fFull, long_path, (ULONG)((plen + 32) * sizeof(WCHAR)), NULL, 0 };
            if (seh_call(call_rtl_full, &lc, &ln) == 1 && ln.code == STATUS_ACCESS_VIOLATION)
                av_count++;
        }
        CHECK(av_count == 1500, "H12T-22: expected 1500 AVs, got %d", av_count);

        CHECK(fGpmi(GetCurrentProcess(), &pmc1, sizeof(pmc1)), "K32GetProcessMemoryInfo after");
        SIZE_T ws_delta = (pmc1.WorkingSetSize > pmc0.WorkingSetSize) ? (pmc1.WorkingSetSize - pmc0.WorkingSetSize) : 0;
        SIZE_T priv_delta = (pmc1.PrivateUsage > pmc0.PrivateUsage) ? (pmc1.PrivateUsage - pmc0.PrivateUsage) : 0;
        /* Unfixed leaks 1500 * ~32 KiB = ~48 MiB; fixed leaks 0 B (allow <= 8 MiB allocator slack) */
        CHECK(ws_delta < (8u << 20) && priv_delta < (8u << 20),
              "H12T-22: host malloc leak on SEH unwind! ws_delta=%lu KiB priv_delta=%lu KiB",
              (unsigned long)(ws_delta >> 10), (unsigned long)(priv_delta >> 10));
        free(long_path);
    }
}

int main(void)
{
    g_noaccess = VirtualAlloc(NULL, 65536, MEM_RESERVE, PAGE_NOACCESS);
    g_ro_page  = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READONLY);
    CHECK(g_noaccess != NULL && g_ro_page != NULL, "VirtualAlloc guards");

    HMODULE hole = LoadLibraryA("ole32.dll");
    CHECK(hole != NULL, "LoadLibraryA(ole32.dll)");
    if (!hole) return 1;
    pCoInitializeEx        = (pfn_CoInitializeEx)(void *)GetProcAddress(hole, "CoInitializeEx");
    pCoUninitialize        = (pfn_CoUninitialize)(void *)GetProcAddress(hole, "CoUninitialize");
    pCoCreateInstance      = (pfn_CoCreateInstance)(void *)GetProcAddress(hole, "CoCreateInstance");
    pCreateStreamOnHGlobal = (pfn_CreateStreamOnHGlobal)(void *)GetProcAddress(hole, "CreateStreamOnHGlobal");
    pCoMarshalInterface    = (pfn_CoMarshalInterface)(void *)GetProcAddress(hole, "CoMarshalInterface");
    pCoReleaseMarshalData  = (pfn_CoReleaseMarshalData)(void *)GetProcAddress(hole, "CoReleaseMarshalData");
    CHECK(pCoInitializeEx && pCoUninitialize && pCoCreateInstance &&
          pCreateStreamOnHGlobal && pCoMarshalInterface && pCoReleaseMarshalData, "ole32 exports missing");
    if (!pCoInitializeEx) return 1;

    pCoInitializeEx(NULL, 0 /* COINIT_MULTITHREADED */);

    test_h12t13_orpc_tlb();
    test_h12t15_samlib();
    test_h12t15_qmgr();
    test_h12t16_explorer();
    test_h12t22_rtl_path();
    test_h12t18_xps_comsvcs();

    pCoUninitialize();
    if (g_ro_page)  VirtualFree(g_ro_page, 0, MEM_RELEASE);
    if (g_noaccess) VirtualFree(g_noaccess, 0, MEM_RELEASE);
    FreeLibrary(hole);

    if (g_fails) {
        fprintf(stderr, "TEST_H12_W5D_ORPC_SAM_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H12_W5D_ORPC_SAM_1440 OK\n");
    return 0;
}
