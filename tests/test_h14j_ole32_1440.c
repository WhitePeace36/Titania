/*
 * Regression test for Hunt-14 P5A COM/OLE32 findings (13 owned files + LT-C1-12-OLEEXT):
 *   - H14J-2  (P0): UtConvertDvtd16toDvtd32 / 32toDvtd16 guest TOCTOU buffer OOB
 *   - LT-C1-12-OLEEXT (P2): OleConvertOLESTREAMToIStorage / IStorageToOLESTREAM os->lpstbl TOCTOU
 *   - H14J-3  (P1): DataAdviseHolder & BindCtx::GetObjectParam re-entrant self-destruction UAF + in_use leak
 *   - H14J-5  (P1): ObjrefMoniker::Load & PointerMoniker::UnmarshalInterface double-Release UAF
 *   - H14J-9  (P1): ole32_storage.cpp lock-held unprobed SNB/iids/*out derefs
 *   - H14J-10 (P1): Dirty *out on FAILED(hr) (ole32_oleobj, com_runtime, oledrag, ole32_moniker, ole32_ext)
 *   - H14J-11/24 (P1): oledrag DoDragDrop non-LAA i386 GetCursorPos + tt_thread_pin leak
 *   - H14J-14 (P1): combase_internal_ext probe_fn_ptr NX & InternalDoATClassCreate AppCall
 *   - H14J-15 (P1): CStdStubBuffer2_Connect/CountRefs NX base_stub & com_runtime class in_use SEH pin leak
 *   - H14J-17 (P1): HMETAFILE/HMETAFILEPICT/HENHMETAFILE/STGMEDIUM UserMarshal um_check_write & probes
 *   - H14J-18 (P1): StgConvertPropertyToVariant unwritable pvar & prop_vector SEH pma_alloc leak
 *   - H14J-25 (P1): com_runtime ROT in_use pin leaks on SEH + MonikerEnum ctor leak
 *   - H14J-28 (P2): PropVariantCopy VT_BSTR embedded-NUL truncation
 *   - H14J-32 (P2): ole32_moniker TLS depth counters wedge on SEH unwind
 *   - H14J-34 (P2): Unprobed guest pointers (WriteFmtUserTypeStg, GetActiveObject, CoGetInstanceFrom*, monikers)
 *   - H14J-38 (P2): SEH unwind ref leaks (OleRun/IsRunning/SetContainedObject, DropRef in target_of)
 *   - H14J-39 (P3): i386 32-bit wrap in IEnumSTATDATA::Skip / IEnumFORMATETC::Skip
 */
#define _WIN32_WINNT 0x0602
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <ole2.h>
#include <oleauto.h>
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

#define TEST_SEH_CODE 0xE01440A1u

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

static void *alloc_noaccess_page(void)
{
    return VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
}

/* ==================================================================
 * 1. H14J-2 (P0): UtConvertDvtd16toDvtd32 / 32toDvtd16 TOCTOU race
 * ================================================================== */
typedef struct {
    UINT cbConvertSize;
    UINT cchDrvName;
    UINT cchDevName;
    UINT cchPortName;
} DVTDINFO_t;

typedef HRESULT (WINAPI *pUtGetDvtd16Info_t)(const DVTARGETDEVICE *, DVTDINFO_t *);
typedef HRESULT (WINAPI *pUtGetDvtd32Info_t)(const DVTARGETDEVICE *, DVTDINFO_t *);
typedef HRESULT (WINAPI *pUtConvertDvtd16to32_t)(const DVTARGETDEVICE *, const DVTDINFO_t *, DVTARGETDEVICE *);
typedef HRESULT (WINAPI *pUtConvertDvtd32to16_t)(const DVTARGETDEVICE *, const DVTDINFO_t *, DVTARGETDEVICE *);

struct dvtd_race_ctx {
    volatile LONG stop;
    DVTARGETDEVICE *src;
    DWORD small_sz;
    DWORD big_sz;
    WORD small_dm_off;
    WORD big_dm_off;
};

static DWORD WINAPI dvtd_mutator(void *arg)
{
    struct dvtd_race_ctx *c = (struct dvtd_race_ctx *)arg;
    unsigned i = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        if (i++ & 1) {
            c->src->tdSize = c->big_sz;
            c->src->tdExtDevmodeOffset = c->small_dm_off;
        } else {
            c->src->tdSize = c->small_sz;
            c->src->tdExtDevmodeOffset = c->big_dm_off;
        }
    }
    return 0;
}

static void test_h14j_2_dvtd_toctou(HMODULE ole32)
{
    pUtGetDvtd16Info_t get16 = (pUtGetDvtd16Info_t)GetProcAddress(ole32, "UtGetDvtd16Info");
    pUtGetDvtd32Info_t get32 = (pUtGetDvtd32Info_t)GetProcAddress(ole32, "UtGetDvtd32Info");
    pUtConvertDvtd16to32_t c16to32 = (pUtConvertDvtd16to32_t)GetProcAddress(ole32, "UtConvertDvtd16toDvtd32");
    pUtConvertDvtd32to16_t c32to16 = (pUtConvertDvtd32to16_t)GetProcAddress(ole32, "UtConvertDvtd32toDvtd16");
    CHECK(get16 && get32 && c16to32 && c32to16, "Ut*Dvtd* exports present");
    if (!get16 || !get32 || !c16to32 || !c32to16) return;

    /* Normal round-trip sanity */
    BYTE buf16[256];
    memset(buf16, 0, sizeof(buf16));
    DVTARGETDEVICE *td16 = (DVTARGETDEVICE *)buf16;
    td16->tdDriverNameOffset = 12;
    strcpy((char *)(buf16 + 12), "drv");
    td16->tdDeviceNameOffset = 16;
    strcpy((char *)(buf16 + 16), "dev");
    td16->tdPortNameOffset = 20;
    strcpy((char *)(buf16 + 20), "LPT1");
    td16->tdExtDevmodeOffset = 28;
    /* Minimal 40-byte 16-bit devmode */
    memcpy(buf16 + 28, "printer", 7);
    WORD dm16_sz = 40, dm16_ex = 0;
    memcpy(buf16 + 28 + 36, &dm16_sz, 2);
    memcpy(buf16 + 28 + 38, &dm16_ex, 2);
    td16->tdSize = 68;

    DVTDINFO_t info32 = {0};
    CHECK(get16(td16, &info32) == S_OK && info32.cbConvertSize >= 68, "UtGetDvtd16Info valid");
    BYTE buf32[512];
    memset(buf32, 0, sizeof(buf32));
    CHECK(c16to32(td16, &info32, (DVTARGETDEVICE *)buf32) == S_OK, "UtConvertDvtd16toDvtd32 valid");

    DVTDINFO_t info16 = {0};
    CHECK(get32((DVTARGETDEVICE *)buf32, &info16) == S_OK && info16.cbConvertSize > 0, "UtGetDvtd32Info valid");
    BYTE back16[512];
    memset(back16, 0, sizeof(back16));
    CHECK(c32to16((DVTARGETDEVICE *)buf32, &info16, (DVTARGETDEVICE *)back16) == S_OK, "UtConvertDvtd32toDvtd16 valid");

    /* Guard-page TOCTOU race: dst sits immediately before PAGE_NOACCESS */
    BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pages != NULL, "VirtualAlloc pages");
    if (!pages) return;
    DWORD oldp = 0;
    VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp);

    BYTE src_mem[4096];
    memset(src_mem, 'A', sizeof(src_mem));
    DVTARGETDEVICE *src = (DVTARGETDEVICE *)src_mem;
    src->tdDriverNameOffset = 12; src_mem[12] = 'a'; src_mem[13] = 0;
    src->tdDeviceNameOffset = 14; src_mem[14] = 'b'; src_mem[15] = 0;
    src->tdPortNameOffset = 16;   src_mem[16] = 'c'; src_mem[17] = 0;
    src->tdExtDevmodeOffset = 0;
    src->tdSize = 20;

    struct dvtd_race_ctx ctx = { 0, src, 20, 2000, 20, 0 };
    HANDLE th = CreateThread(NULL, 0, dvtd_mutator, &ctx, 0, NULL);
    for (int i = 0; i < 6000; i++) {
        DVTDINFO_t inf = { 40, 2, 2, 2 };
        /* Place dst so only 40 bytes are writable before the guard page */
        DVTARGETDEVICE *dst = (DVTARGETDEVICE *)(pages + 4096 - 40);
        c16to32(src, &inf, dst);
        c32to16(src, &inf, dst);
    }
    InterlockedExchange(&ctx.stop, 1);
    WaitForSingleObject(th, 5000);
    CloseHandle(th);
    VirtualFree(pages, 0, MEM_RELEASE);
}

/* ==================================================================
 * 2. LT-C1-12-OLEEXT: OleConvertOLESTREAMToIStorage lpstbl TOCTOU
 * ================================================================== */
typedef struct _OLESTREAM_t OLESTREAM_t;
typedef struct {
    DWORD (WINAPI *Get)(OLESTREAM_t *, void *, DWORD);
    DWORD (WINAPI *Put)(OLESTREAM_t *, const void *, DWORD);
} OLESTREAMVTBL_t;
struct _OLESTREAM_t {
    OLESTREAMVTBL_t *lpstbl;
};

static DWORD WINAPI dummy_olestm_get(OLESTREAM_t *os, void *buf, DWORD cb) { (void)os; (void)buf; (void)cb; return 0; }
static DWORD WINAPI dummy_olestm_put(OLESTREAM_t *os, const void *buf, DWORD cb) { (void)os; (void)buf; (void)cb; return 0; }
static OLESTREAMVTBL_t g_olestm_vtbl = { dummy_olestm_get, dummy_olestm_put };

struct olestm_race_ctx {
    volatile LONG stop;
    OLESTREAM_t *os;
};

static DWORD WINAPI olestm_mutator(void *arg)
{
    struct olestm_race_ctx *c = (struct olestm_race_ctx *)arg;
    unsigned i = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        c->os->lpstbl = (i++ & 1) ? &g_olestm_vtbl : NULL;
    }
    return 0;
}

static void test_lt_c1_12_olestream_toctou(HMODULE ole32)
{
    typedef HRESULT (WINAPI *pConvToStg_t)(OLESTREAM_t *, IStorage *, const void *);
    typedef HRESULT (WINAPI *pConvFromStg_t)(IStorage *, OLESTREAM_t *);
    pConvToStg_t to_stg = (pConvToStg_t)GetProcAddress(ole32, "OleConvertOLESTREAMToIStorage");
    pConvFromStg_t from_stg = (pConvFromStg_t)GetProcAddress(ole32, "OleConvertIStorageToOLESTREAM");
    CHECK(to_stg && from_stg, "OleConvert*OLESTREAM exports present");
    if (!to_stg || !from_stg) return;

    ILockBytes *lb = NULL;
    IStorage *stg = NULL;
    CHECK(CreateILockBytesOnHGlobal(NULL, TRUE, &lb) == S_OK, "CreateILockBytesOnHGlobal");
    CHECK(StgCreateDocfileOnILockBytes(lb, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stg) == S_OK, "StgCreateDocfileOnILockBytes");
    if (!stg) { if (lb) ILockBytes_Release(lb); return; }

    OLESTREAM_t os = { &g_olestm_vtbl };
    struct olestm_race_ctx ctx = { 0, &os };
    HANDLE th = CreateThread(NULL, 0, olestm_mutator, &ctx, 0, NULL);
    for (int i = 0; i < 6000; i++) {
        to_stg(&os, stg, NULL);
        from_stg(stg, &os);
    }
    InterlockedExchange(&ctx.stop, 1);
    WaitForSingleObject(th, 5000);
    CloseHandle(th);
    IStorage_Release(stg);
    ILockBytes_Release(lb);
}

/* ==================================================================
 * 3. H14J-3 (P1): DataAdviseHolder & BindCtx::GetObjectParam UAF
 * ================================================================== */
typedef struct {
    const IAdviseSinkVtbl *lpVtbl;
    volatile LONG refs;
    IDataAdviseHolder *holder;
    int called;
} SuicideSink;

static HRESULT WINAPI ss_qi(IAdviseSink *This, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IAdviseSink)) {
        *ppv = This;
        InterlockedIncrement(&((SuicideSink *)This)->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ss_addref(IAdviseSink *This) { return (ULONG)InterlockedIncrement(&((SuicideSink *)This)->refs); }
static ULONG WINAPI ss_release(IAdviseSink *This) { return (ULONG)InterlockedDecrement(&((SuicideSink *)This)->refs); }
static void WINAPI ss_on_data_change(IAdviseSink *This, FORMATETC *f, STGMEDIUM *m)
{
    (void)f; (void)m;
    SuicideSink *s = (SuicideSink *)This;
    s->called++;
    if (s->holder) {
        IDataAdviseHolder *h = s->holder;
        s->holder = NULL;
        IDataAdviseHolder_Release(h);
    }
}
static void WINAPI ss_on_view(IAdviseSink *This, DWORD a, LONG b) { (void)This; (void)a; (void)b; }
static void WINAPI ss_on_rename(IAdviseSink *This, IMoniker *m) { (void)This; (void)m; }
static void WINAPI ss_on_save(IAdviseSink *This) { (void)This; }
static void WINAPI ss_on_close(IAdviseSink *This) { (void)This; }

static const IAdviseSinkVtbl g_ss_vtbl = {
    ss_qi, ss_addref, ss_release, ss_on_data_change, ss_on_view, ss_on_rename, ss_on_save, ss_on_close
};

typedef struct {
    const IUnknownVtbl *lpVtbl;
    volatile LONG refs;
    IBindCtx *bc;
    int mode; /* 0 = normal, 1 = release bc on AddRef, 2 = raise SEH on AddRef */
} ParamObj;

static HRESULT WINAPI po_qi(IUnknown *This, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown)) { *ppv = This; InterlockedIncrement(&((ParamObj *)This)->refs); return S_OK; }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI po_addref(IUnknown *This)
{
    ParamObj *o = (ParamObj *)This;
    if (o->mode == 1 && o->bc) {
        IBindCtx *bc = o->bc;
        o->bc = NULL;
        IBindCtx_Release(bc);
    } else if (o->mode == 2) {
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    }
    return (ULONG)InterlockedIncrement(&o->refs);
}
static ULONG WINAPI po_release(IUnknown *This) { return (ULONG)InterlockedDecrement(&((ParamObj *)This)->refs); }
static const IUnknownVtbl g_po_vtbl = { po_qi, po_addref, po_release };

struct getparam_ctx { IBindCtx *bc; LPOLESTR key; IUnknown *out; };
static void call_get_param(void *arg)
{
    struct getparam_ctx *c = (struct getparam_ctx *)arg;
    IBindCtx_GetObjectParam(c->bc, c->key, &c->out);
}

static void test_h14j_3_reentrant_uaf(void)
{
    /* 3a: DataAdviseHolder::Advise(ADVF_PRIMEFIRST | ADVF_ONLYONCE) self-destruction */
    IDataAdviseHolder *dah = NULL;
    CHECK(CreateDataAdviseHolder(&dah) == S_OK && dah != NULL, "CreateDataAdviseHolder 3a");
    if (dah) {
        SuicideSink sink = { &g_ss_vtbl, 1, dah, 0 };
        FORMATETC fe = { CF_TEXT, NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };
        DWORD conn = 0;
        /* Pass non-NULL data with ADVF_NODATA|ADVF_PRIMEFIRST|ADVF_ONLYONCE so notify runs without GetData */
        HRESULT hr = IDataAdviseHolder_Advise(dah, (IDataObject *)&sink, &fe, ADVF_NODATA | ADVF_PRIMEFIRST | ADVF_ONLYONCE, (IAdviseSink *)&sink, &conn);
        CHECK(hr == S_OK && sink.called == 1 && sink.refs == 1, "DataAdviseHolder Advise self-destruct safe (hr=0x%lx called=%d refs=%ld)", (unsigned long)hr, sink.called, sink.refs);
    }

    /* 3b: DataAdviseHolder::SendOnDataChange(ADVF_ONLYONCE) self-destruction */
    dah = NULL;
    CHECK(CreateDataAdviseHolder(&dah) == S_OK && dah != NULL, "CreateDataAdviseHolder 3b");
    if (dah) {
        SuicideSink sink = { &g_ss_vtbl, 1, NULL, 0 };
        FORMATETC fe = { CF_TEXT, NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };
        DWORD conn = 0;
        CHECK(IDataAdviseHolder_Advise(dah, NULL, &fe, ADVF_NODATA | ADVF_ONLYONCE, (IAdviseSink *)&sink, &conn) == S_OK, "Advise 3b");
        sink.holder = dah;
        HRESULT hr = IDataAdviseHolder_SendOnDataChange(dah, NULL, 0, 0);
        CHECK(hr == S_OK && sink.called == 1 && sink.refs == 1, "DataAdviseHolder SendOnDataChange self-destruct safe (hr=0x%lx called=%d refs=%ld)", (unsigned long)hr, sink.called, sink.refs);
    }

    /* 3c: BindCtx::GetObjectParam self-destruction */
    IBindCtx *bc = NULL;
    CHECK(CreateBindCtx(0, &bc) == S_OK && bc != NULL, "CreateBindCtx 3c");
    if (bc) {
        ParamObj po = { &g_po_vtbl, 1, NULL, 0 };
        WCHAR key[] = L"suicide_key";
        CHECK(IBindCtx_RegisterObjectParam(bc, key, (IUnknown *)&po) == S_OK, "RegisterObjectParam 3c");
        po.bc = bc;
        po.mode = 1;
        IUnknown *got = NULL;
        HRESULT hr = IBindCtx_GetObjectParam(bc, key, &got);
        CHECK(hr == S_OK && got == (IUnknown *)&po, "BindCtx::GetObjectParam self-destruct safe");
        if (got) IUnknown_Release(got);
        CHECK(po.refs == 1, "BindCtx 3c ParamObj refs restored to 1 (got %ld)", po.refs);
    }

    /* 3d: BindCtx::GetObjectParam SEH unwind must decrement in_use so RevokeObjectParam releases obj */
    bc = NULL;
    CHECK(CreateBindCtx(0, &bc) == S_OK && bc != NULL, "CreateBindCtx 3d");
    if (bc) {
        ParamObj po = { &g_po_vtbl, 1, NULL, 0 };
        WCHAR key[] = L"seh_key";
        CHECK(IBindCtx_RegisterObjectParam(bc, key, (IUnknown *)&po) == S_OK, "RegisterObjectParam 3d");
        CHECK(po.refs == 2, "ParamObj refs == 2 after register");
        po.mode = 2;
        struct getparam_ctx gc = { bc, key, NULL };
        struct seh_node sn = {0};
        int caught = seh_call(call_get_param, &gc, &sn);
        CHECK(caught && sn.code == TEST_SEH_CODE, "GetObjectParam SEH caught");
        po.mode = 0;
        CHECK(IBindCtx_RevokeObjectParam(bc, key) == S_OK, "RevokeObjectParam after SEH");
        CHECK(po.refs == 1, "ParamObj released immediately on RevokeObjectParam (in_use not leaked, refs=%ld)", po.refs);
        IBindCtx_Release(bc);
    }
}

/* ==================================================================
 * 4. H14J-5 (P1): ObjrefMoniker::Load & PointerMoniker::UnmarshalInterface
 * ================================================================== */
typedef struct {
    const IUnknownVtbl *lpVtbl;
    volatile LONG addrefs;
    volatile LONG releases;
    int raise_first_release;
} SehRelObj;

static HRESULT WINAPI sro_qi(IUnknown *This, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown)) { *ppv = This; InterlockedIncrement(&((SehRelObj *)This)->addrefs); return S_OK; }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI sro_addref(IUnknown *This) { return (ULONG)InterlockedIncrement(&((SehRelObj *)This)->addrefs); }
static ULONG WINAPI sro_release(IUnknown *This)
{
    SehRelObj *s = (SehRelObj *)This;
    LONG r = InterlockedIncrement(&s->releases);
    if (r == 1 && s->raise_first_release)
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return 1;
}
static const IUnknownVtbl g_sro_vtbl = { sro_qi, sro_addref, sro_release };

struct load_ctx { IPersistStream *ps; IStream *stm; };
static void call_ps_load(void *arg) { struct load_ctx *c = (struct load_ctx *)arg; IPersistStream_Load(c->ps, c->stm); }

struct unm_ctx { IMarshal *m; IStream *stm; void *out; };
static void call_im_unmarshal(void *arg)
{
    struct unm_ctx *c = (struct unm_ctx *)arg;
    IMarshal_UnmarshalInterface(c->m, c->stm, &IID_IMoniker, &c->out);
}

static void test_h14j_5_clear_before_release(HMODULE ole32)
{
    typedef HRESULT (WINAPI *pCreateObjrefMoniker_t)(IUnknown *, IMoniker **);
    pCreateObjrefMoniker_t create_objref = (pCreateObjrefMoniker_t)GetProcAddress(ole32, "CreateObjrefMoniker");
    CHECK(create_objref != NULL, "CreateObjrefMoniker present");
    if (!create_objref) return;

    /* Prepare a marshaled IUnknown stream for new_obj */
    SehRelObj new_obj = { &g_sro_vtbl, 1, 0, 0 };
    IStream *stm = NULL;
    CHECK(CreateStreamOnHGlobal(NULL, TRUE, &stm) == S_OK, "CreateStreamOnHGlobal 5");
    CHECK(CoMarshalInterface(stm, &IID_IUnknown, (IUnknown *)&new_obj, MSHCTX_INPROC, NULL, MSHLFLAGS_TABLESTRONG) == S_OK, "CoMarshalInterface 5");

    /* 5a: ObjrefMoniker::Load */
    SehRelObj old1 = { &g_sro_vtbl, 1, 0, 1 };
    IMoniker *om = NULL;
    CHECK(create_objref((IUnknown *)&old1, &om) == S_OK && om != NULL, "CreateObjrefMoniker 5a");
    if (om) {
        IPersistStream *ps = NULL;
        CHECK(IMoniker_QueryInterface(om, &IID_IPersistStream, (void **)&ps) == S_OK && ps != NULL, "Objref QI IPersistStream");
        if (ps) {
            LARGE_INTEGER z = {{0}};
            IStream_Seek(stm, z, STREAM_SEEK_SET, NULL);
            struct load_ctx lc = { ps, stm };
            struct seh_node sn = {0};
            int caught = seh_call(call_ps_load, &lc, &sn);
            CHECK(caught && sn.code == TEST_SEH_CODE, "ObjrefMoniker::Load SEH caught");
            IPersistStream_Release(ps);
        }
        IMoniker_Release(om);
        CHECK(old1.releases == 1, "ObjrefMoniker::Load did NOT double-Release old obj_ (releases=%ld)", old1.releases);
    }

    /* 5b: PointerMoniker::IMarshal::UnmarshalInterface */
    SehRelObj old2 = { &g_sro_vtbl, 1, 0, 1 };
    IMoniker *pm = NULL;
    CHECK(CreatePointerMoniker((IUnknown *)&old2, &pm) == S_OK && pm != NULL, "CreatePointerMoniker 5b");
    if (pm) {
        IMarshal *im = NULL;
        CHECK(IMoniker_QueryInterface(pm, &IID_IMarshal, (void **)&im) == S_OK && im != NULL, "PointerMoniker QI IMarshal");
        if (im) {
            LARGE_INTEGER z = {{0}};
            IStream_Seek(stm, z, STREAM_SEEK_SET, NULL);
            struct unm_ctx uc = { im, stm, NULL };
            struct seh_node sn = {0};
            int caught = seh_call(call_im_unmarshal, &uc, &sn);
            CHECK(caught && sn.code == TEST_SEH_CODE, "PointerMoniker::UnmarshalInterface SEH caught");
            IMarshal_Release(im);
        }
        IMoniker_Release(pm);
        CHECK(old2.releases == 1, "PointerMoniker::UnmarshalInterface did NOT double-Release old obj_ (releases=%ld)", old2.releases);
    }

    LARGE_INTEGER z = {{0}};
    IStream_Seek(stm, z, STREAM_SEEK_SET, NULL);
    CoReleaseMarshalData(stm);
    IStream_Release(stm);
}

/* ==================================================================
 * 5. H14J-9 (P1): ole32_storage.cpp lock-held guest derefs
 * ================================================================== */
static void test_h14j_9_storage_lock_probes(void *bad_page)
{
    ILockBytes *lb = NULL;
    IStorage *root = NULL;
    CHECK(CreateILockBytesOnHGlobal(NULL, TRUE, &lb) == S_OK, "CreateILockBytesOnHGlobal 9");
    CHECK(StgCreateDocfileOnILockBytes(lb, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE | STGM_TRANSACTED, 0, &root) == S_OK, "StgCreateDocfileOnILockBytes 9");
    if (!root) { if (lb) ILockBytes_Release(lb); return; }

    IStorage *sub = NULL;
    CHECK(IStorage_CreateStorage(root, L"sub", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &sub) == S_OK, "CreateStorage sub");
    if (sub) IStorage_Release(sub);

    /* Unwritable *out */
    CHECK(IStorage_CreateStream(root, L"s1", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, (IStream **)bad_page) == STG_E_INVALIDPOINTER, "CreateStream bad out");
    CHECK(IStorage_OpenStream(root, L"s1", NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, 0, (IStream **)bad_page) == STG_E_INVALIDPOINTER, "OpenStream bad out");
    CHECK(IStorage_CreateStorage(root, L"s2", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, (IStorage **)bad_page) == STG_E_INVALIDPOINTER, "CreateStorage bad out");
    CHECK(IStorage_OpenStorage(root, L"sub", NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, NULL, 0, (IStorage **)bad_page) == STG_E_INVALIDPOINTER, "OpenStorage bad out");
    CHECK(IStorage_EnumElements(root, 0, NULL, 0, (IEnumSTATSTG **)bad_page) == STG_E_INVALIDPOINTER, "EnumElements bad out");

    /* Bad SNB on OpenStorage(STGM_TRANSACTED) */
    IStorage *opened = NULL;
    CHECK(IStorage_OpenStorage(root, L"sub", NULL, STGM_READ | STGM_SHARE_EXCLUSIVE | STGM_TRANSACTED, (SNB)bad_page, 0, &opened) == STG_E_INVALIDPOINTER, "OpenStorage bad SNB");
    LPOLESTR bad_snb_arr[2] = { (LPOLESTR)bad_page, NULL };
    CHECK(IStorage_OpenStorage(root, L"sub", NULL, STGM_READ | STGM_SHARE_EXCLUSIVE | STGM_TRANSACTED, bad_snb_arr, 0, &opened) == STG_E_INVALIDPOINTER, "OpenStorage bad SNB element");

    /* Bad iids / SNB on CopyTo */
    ILockBytes *lb2 = NULL; IStorage *dst = NULL;
    CreateILockBytesOnHGlobal(NULL, TRUE, &lb2);
    StgCreateDocfileOnILockBytes(lb2, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &dst);
    if (dst) {
        CHECK(IStorage_CopyTo(root, 1, (const IID *)bad_page, NULL, dst) == STG_E_INVALIDPOINTER, "CopyTo bad iids");
        CHECK(IStorage_CopyTo(root, 0, NULL, (SNB)bad_page, dst) == STG_E_INVALIDPOINTER, "CopyTo bad SNB");
        CHECK(IStorage_CopyTo(root, 0, NULL, bad_snb_arr, dst) == STG_E_INVALIDPOINTER, "CopyTo bad SNB element");
        IStorage_Release(dst);
    }
    if (lb2) ILockBytes_Release(lb2);

    /* StatEnum::Clone bad out */
    IEnumSTATSTG *en = NULL;
    if (IStorage_EnumElements(root, 0, NULL, 0, &en) == S_OK && en) {
        CHECK(IEnumSTATSTG_Clone(en, (IEnumSTATSTG **)bad_page) == STG_E_INVALIDPOINTER, "StatEnum::Clone bad out");
        IEnumSTATSTG_Release(en);
    }

    IStorage_Release(root);
    ILockBytes_Release(lb);
}

/* ==================================================================
 * 6. H14J-10 (P1): Dirty *out on FAILED(hr)
 * ================================================================== */
#define DIRTY_PTR ((void *)(uintptr_t)0xDEAD0001u)

/* 6a: Dirty QI(IID_IOleObject) for OleCreate -> misc_status */
typedef struct {
    const IPersistStorageVtbl *lpVtbl;
    volatile LONG refs;
} DirtyOleObj;

static HRESULT WINAPI doo_qi(IPersistStorage *This, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IPersist) || IsEqualIID(riid, &IID_IPersistStorage)) {
        *ppv = This;
        InterlockedIncrement(&((DirtyOleObj *)This)->refs);
        return S_OK;
    }
    /* Intentionally write dirty garbage pointer on FAILED(hr)! */
    *ppv = DIRTY_PTR;
    return E_NOINTERFACE;
}
static ULONG WINAPI doo_addref(IPersistStorage *This) { return (ULONG)InterlockedIncrement(&((DirtyOleObj *)This)->refs); }
static ULONG WINAPI doo_release(IPersistStorage *This) { return (ULONG)InterlockedDecrement(&((DirtyOleObj *)This)->refs); }
static HRESULT WINAPI doo_getclsid(IPersistStorage *This, CLSID *c) { (void)This; *c = CLSID_NULL; return S_OK; }
static HRESULT WINAPI doo_isdirty(IPersistStorage *This) { (void)This; return S_FALSE; }
static HRESULT WINAPI doo_initnew(IPersistStorage *This, IStorage *s) { (void)This; (void)s; return S_OK; }
static HRESULT WINAPI doo_load(IPersistStorage *This, IStorage *s) { (void)This; (void)s; return S_OK; }
static HRESULT WINAPI doo_save(IPersistStorage *This, IStorage *s, BOOL f) { (void)This; (void)s; (void)f; return S_OK; }
static HRESULT WINAPI doo_savecomp(IPersistStorage *This, IStorage *s) { (void)This; (void)s; return S_OK; }
static HRESULT WINAPI doo_handsoff(IPersistStorage *This) { (void)This; return S_OK; }
static const IPersistStorageVtbl g_doo_vtbl = {
    doo_qi, doo_addref, doo_release, doo_getclsid, doo_isdirty, doo_initnew, doo_load, doo_save, doo_savecomp, doo_handsoff
};

typedef struct {
    const IClassFactoryVtbl *lpVtbl;
    DirtyOleObj *obj;
} DirtyCF;
static HRESULT WINAPI dcf_qi(IClassFactory *This, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IClassFactory)) { *ppv = This; return S_OK; }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI dcf_addref(IClassFactory *This) { (void)This; return 2; }
static ULONG WINAPI dcf_release(IClassFactory *This) { (void)This; return 1; }
static HRESULT WINAPI dcf_create(IClassFactory *This, IUnknown *outer, REFIID riid, void **ppv)
{
    (void)outer;
    DirtyCF *cf = (DirtyCF *)This;
    return doo_qi((IPersistStorage *)cf->obj, riid, ppv);
}
static HRESULT WINAPI dcf_lock(IClassFactory *This, BOOL f) { (void)This; (void)f; return S_OK; }
static const IClassFactoryVtbl g_dcf_vtbl = { dcf_qi, dcf_addref, dcf_release, dcf_create, dcf_lock };

/* 6b & 6d: Dirty Moniker (dirty Reduce, dirty QI(IROTData), dirty RelativePathTo, bad GetDisplayName) */
typedef struct {
    const IMonikerVtbl *lpVtbl;
    volatile LONG refs;
    int mode; /* 0 = dirty Reduce/IROTData/RelativePathTo, 1 = bad GetDisplayName ptr, 2 = SEH in IsEqual, 3 = SEH in AddRef on 2nd */
    void *bad_ptr;
    GUID clsid;
} DirtyMoniker;

static HRESULT WINAPI dmk_qi(IMoniker *This, REFIID riid, void **ppv)
{
    DirtyMoniker *m = (DirtyMoniker *)This;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IPersist) ||
        IsEqualIID(riid, &IID_IPersistStream) || IsEqualIID(riid, &IID_IMoniker)) {
        *ppv = This;
        InterlockedIncrement(&m->refs);
        return S_OK;
    }
    *ppv = (m->mode == 0) ? DIRTY_PTR : NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI dmk_addref(IMoniker *This)
{
    DirtyMoniker *m = (DirtyMoniker *)This;
    if (m->mode == 3) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return (ULONG)InterlockedIncrement(&m->refs);
}
static ULONG WINAPI dmk_release(IMoniker *This) { return (ULONG)InterlockedDecrement(&((DirtyMoniker *)This)->refs); }
static HRESULT WINAPI dmk_getclsid(IMoniker *This, CLSID *c) { *c = ((DirtyMoniker *)This)->clsid; return S_OK; }
static HRESULT WINAPI dmk_isdirty(IMoniker *This) { (void)This; return S_FALSE; }
static HRESULT WINAPI dmk_load(IMoniker *This, IStream *s) { (void)This; (void)s; return E_NOTIMPL; }
static HRESULT WINAPI dmk_save(IMoniker *This, IStream *s, BOOL f) { (void)This; (void)s; (void)f; return E_NOTIMPL; }
static HRESULT WINAPI dmk_getsizemax(IMoniker *This, ULARGE_INTEGER *u) { (void)This; u->QuadPart = 0; return S_OK; }
static HRESULT WINAPI dmk_bindobj(IMoniker *This, IBindCtx *b, IMoniker *l, REFIID r, void **o) { (void)This;(void)b;(void)l;(void)r; *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI dmk_bindstg(IMoniker *This, IBindCtx *b, IMoniker *l, REFIID r, void **o) { (void)This;(void)b;(void)l;(void)r; *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI dmk_reduce(IMoniker *This, IBindCtx *b, DWORD h, IMoniker **l, IMoniker **o)
{
    (void)b; (void)h; (void)l;
    DirtyMoniker *m = (DirtyMoniker *)This;
    if (m->mode == 0) { *o = (IMoniker *)DIRTY_PTR; return E_FAIL; }
    *o = This;
    InterlockedIncrement(&m->refs);
    return MK_S_REDUCED_TO_SELF;
}
static HRESULT WINAPI dmk_compose(IMoniker *This, IMoniker *r, BOOL only, IMoniker **o) { (void)This;(void)r;(void)only; *o = NULL; return MK_E_NEEDGENERIC; }
static HRESULT WINAPI dmk_enum(IMoniker *This, BOOL f, IEnumMoniker **o) { (void)This;(void)f; *o = NULL; return S_OK; }
static HRESULT WINAPI dmk_isequal(IMoniker *This, IMoniker *other)
{
    DirtyMoniker *m = (DirtyMoniker *)This;
    if (m->mode == 2) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return This == other ? S_OK : S_FALSE;
}
static HRESULT WINAPI dmk_hash(IMoniker *This, DWORD *h) { (void)This; *h = 1; return S_OK; }
static HRESULT WINAPI dmk_isrunning(IMoniker *This, IBindCtx *b, IMoniker *l, IMoniker *n) { (void)This;(void)b;(void)l;(void)n; return S_FALSE; }
static HRESULT WINAPI dmk_gettime(IMoniker *This, IBindCtx *b, IMoniker *l, FILETIME *f) { (void)This;(void)b;(void)l;(void)f; return MK_E_UNAVAILABLE; }
static HRESULT WINAPI dmk_inverse(IMoniker *This, IMoniker **o) { (void)This; *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI dmk_commonprefix(IMoniker *This, IMoniker *other, IMoniker **o)
{
    (void)other; *o = NULL;
    if (((DirtyMoniker *)This)->mode == 4) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return MK_E_NOPREFIX;
}
static HRESULT WINAPI dmk_relpath(IMoniker *This, IMoniker *other, IMoniker **o)
{
    (void)This; (void)other;
    *o = (IMoniker *)DIRTY_PTR;
    return E_FAIL;
}
static HRESULT WINAPI dmk_getdisp(IMoniker *This, IBindCtx *b, IMoniker *l, LPOLESTR *o)
{
    (void)b; (void)l;
    DirtyMoniker *m = (DirtyMoniker *)This;
    if (m->mode == 1) { *o = (LPOLESTR)m->bad_ptr; return S_OK; }
    *o = NULL;
    return E_NOTIMPL;
}
static HRESULT WINAPI dmk_parsedisp(IMoniker *This, IBindCtx *b, IMoniker *l, LPOLESTR n, ULONG *e, IMoniker **o)
{ (void)This;(void)b;(void)l;(void)n; *e = 0; *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI dmk_issys(IMoniker *This, DWORD *k) { (void)This; *k = MKSYS_NONE; return S_FALSE; }

static const IMonikerVtbl g_dmk_vtbl = {
    dmk_qi, dmk_addref, dmk_release, dmk_getclsid, dmk_isdirty, dmk_load, dmk_save, dmk_getsizemax,
    dmk_bindobj, dmk_bindstg, dmk_reduce, dmk_compose, dmk_enum, dmk_isequal, dmk_hash, dmk_isrunning,
    dmk_gettime, dmk_inverse, dmk_commonprefix, dmk_relpath, dmk_getdisp, dmk_parsedisp, dmk_issys
};

/* 6c: Dirty IDataObject for oledrag formats_of */
typedef struct {
    const IDataObjectVtbl *lpVtbl;
    volatile LONG refs;
} DirtyDataObj;
static HRESULT WINAPI ddo_qi(IDataObject *This, REFIID r, void **p) { if (IsEqualIID(r,&IID_IUnknown)||IsEqualIID(r,&IID_IDataObject)){*p=This;return S_OK;} *p=NULL; return E_NOINTERFACE; }
static ULONG WINAPI ddo_addref(IDataObject *This) { return (ULONG)InterlockedIncrement(&((DirtyDataObj *)This)->refs); }
static ULONG WINAPI ddo_release(IDataObject *This) { return (ULONG)InterlockedDecrement(&((DirtyDataObj *)This)->refs); }
static HRESULT WINAPI ddo_getdata(IDataObject *This, FORMATETC *f, STGMEDIUM *m) { (void)This;(void)f;(void)m; return E_NOTIMPL; }
static HRESULT WINAPI ddo_getdatahere(IDataObject *This, FORMATETC *f, STGMEDIUM *m) { (void)This;(void)f;(void)m; return E_NOTIMPL; }
static HRESULT WINAPI ddo_qgd(IDataObject *This, FORMATETC *f) { (void)This;(void)f; return DV_E_FORMATETC; }
static HRESULT WINAPI ddo_gcan(IDataObject *This, FORMATETC *a, FORMATETC *b) { (void)This;(void)a;(void)b; return E_NOTIMPL; }
static HRESULT WINAPI ddo_setdata(IDataObject *This, FORMATETC *f, STGMEDIUM *m, BOOL r) { (void)This;(void)f;(void)m;(void)r; return E_NOTIMPL; }
static HRESULT WINAPI ddo_enum(IDataObject *This, DWORD d, IEnumFORMATETC **pp) { (void)This;(void)d; *pp = (IEnumFORMATETC *)DIRTY_PTR; return E_NOTIMPL; }
static HRESULT WINAPI ddo_dadv(IDataObject *This, FORMATETC *f, DWORD a, IAdviseSink *s, DWORD *c) { (void)This;(void)f;(void)a;(void)s;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI ddo_dunadv(IDataObject *This, DWORD c) { (void)This;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI ddo_enumadv(IDataObject *This, IEnumSTATDATA **pp) { (void)This; *pp = NULL; return E_NOTIMPL; }
static const IDataObjectVtbl g_ddo_vtbl = { ddo_qi, ddo_addref, ddo_release, ddo_getdata, ddo_getdatahere, ddo_qgd, ddo_gcan, ddo_setdata, ddo_enum, ddo_dadv, ddo_dunadv, ddo_enumadv };

typedef struct {
    const IDropSourceVtbl *lpVtbl;
    int calls;
    int max_calls;
} QuickDropSource;
static HRESULT WINAPI qds_qi(IDropSource *This, REFIID r, void **p) { if (IsEqualIID(r,&IID_IUnknown)||IsEqualIID(r,&IID_IDropSource)){*p=This;return S_OK;} *p=NULL; return E_NOINTERFACE; }
static ULONG WINAPI qds_addref(IDropSource *This) { (void)This; return 2; }
static ULONG WINAPI qds_release(IDropSource *This) { (void)This; return 1; }
static HRESULT WINAPI qds_qcd(IDropSource *This, BOOL esc, DWORD keys)
{
    (void)esc; (void)keys;
    QuickDropSource *s = (QuickDropSource *)This;
    if (++s->calls >= s->max_calls) return DRAGDROP_S_CANCEL;
    return S_OK;
}
static HRESULT WINAPI qds_gf(IDropSource *This, DWORD eff) { (void)This;(void)eff; return DRAGDROP_S_USEDEFAULTCURSORS; }
static const IDropSourceVtbl g_qds_vtbl = { qds_qi, qds_addref, qds_release, qds_qcd, qds_gf };

/* 6e: Dirty QI(IID_IUnknown) for ObjrefMoniker::IsEqual */
typedef struct { const IUnknownVtbl *lpVtbl; } DirtyUnk;
static HRESULT WINAPI du_qi(IUnknown *This, REFIID r, void **p) { (void)This; (void)r; *p = DIRTY_PTR; return E_NOINTERFACE; }
static ULONG WINAPI du_addref(IUnknown *This) { (void)This; return 2; }
static ULONG WINAPI du_release(IUnknown *This) { (void)This; return 1; }
static const IUnknownVtbl g_du_vtbl = { du_qi, du_addref, du_release };

static void test_h14j_10_dirty_out(HMODULE ole32)
{
    /* 6a: ole32_oleobj misc_status */
    static const CLSID clsid_dirty = { 0x14401001, 0x1111, 0x2222, { 0x80, 1, 2, 3, 4, 5, 6, 7 } };
    DirtyOleObj doo = { &g_doo_vtbl, 1 };
    DirtyCF dcf = { &g_dcf_vtbl, &doo };
    DWORD reg = 0;
    CHECK(CoRegisterClassObject(&clsid_dirty, (IUnknown *)&dcf, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &reg) == S_OK, "CoRegisterClassObject 6a");
    ILockBytes *lb = NULL; IStorage *stg = NULL;
    CreateILockBytesOnHGlobal(NULL, TRUE, &lb);
    StgCreateDocfileOnILockBytes(lb, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stg);
    if (stg) {
        IUnknown *created = NULL;
        HRESULT hr = OleCreate(&clsid_dirty, &IID_IUnknown, OLERENDER_NONE, NULL, (IOleClientSite *)&doo, stg, (void **)&created);
        CHECK(hr == S_OK && created == (IUnknown *)&doo, "OleCreate with dirty QI(IOleObject) succeeded (hr=0x%lx)", (unsigned long)hr);
        if (created) IUnknown_Release(created);
        IStorage_Release(stg);
    }
    if (lb) ILockBytes_Release(lb);
    CoRevokeClassObject(reg);

    /* 6b: com_runtime rot_prepare_moniker */
    IRunningObjectTable *rot = NULL;
    CHECK(GetRunningObjectTable(0, &rot) == S_OK && rot != NULL, "GetRunningObjectTable 6b");
    if (rot) {
        DirtyMoniker dm = { &g_dmk_vtbl, 1, 0, NULL, CLSID_NULL };
        HRESULT hr = IRunningObjectTable_IsRunning(rot, (IMoniker *)&dm);
        CHECK(hr == S_FALSE && dm.refs == 1, "ROT::IsRunning with dirty Reduce/IROTData safe (hr=0x%lx refs=%ld)", (unsigned long)hr, dm.refs);
        IRunningObjectTable_Release(rot);
    }

    /* 6c: oledrag formats_of */
    DirtyDataObj ddo = { &g_ddo_vtbl, 1 };
    QuickDropSource qds = { &g_qds_vtbl, 0, 1 };
    DWORD eff = 0;
    HRESULT dhr = DoDragDrop((IDataObject *)&ddo, (IDropSource *)&qds, DROPEFFECT_COPY, &eff);
    CHECK(dhr == DRAGDROP_S_CANCEL, "DoDragDrop with dirty EnumFormatEtc safe (hr=0x%lx)", (unsigned long)dhr);

    /* 6d: ole32_moniker CompositeMoniker::RelativePathTo */
    DirtyMoniker dm1 = { &g_dmk_vtbl, 1, 0, NULL, CLSID_NULL };
    IMoniker *im2 = NULL, *comp = NULL, *rel = NULL;
    CHECK(CreateItemMoniker(L"!", L"b", &im2) == S_OK, "CreateItemMoniker 6d");
    CHECK(CreateGenericComposite((IMoniker *)&dm1, im2, &comp) == S_OK && comp != NULL, "CreateGenericComposite 6d");
    if (comp) {
        HRESULT rhr = IMoniker_RelativePathTo(comp, im2, &rel);
        CHECK(rhr == E_FAIL && rel == NULL, "CompositeMoniker::RelativePathTo dirty *out safe (hr=0x%lx)", (unsigned long)rhr);
        IMoniker_Release(comp);
    }
    if (im2) IMoniker_Release(im2);

    /* 6e: ole32_ext ObjrefMoniker::IsEqual */
    typedef HRESULT (WINAPI *pCreateObjrefMoniker_t)(IUnknown *, IMoniker **);
    pCreateObjrefMoniker_t create_objref = (pCreateObjrefMoniker_t)GetProcAddress(ole32, "CreateObjrefMoniker");
    if (create_objref) {
        DirtyUnk du1 = { &g_du_vtbl }, du2 = { &g_du_vtbl };
        IMoniker *m1 = NULL, *m2 = NULL;
        CHECK(create_objref((IUnknown *)&du1, &m1) == S_OK && create_objref((IUnknown *)&du2, &m2) == S_OK, "CreateObjrefMoniker 6e");
        if (m1 && m2) {
            HRESULT ehr = IMoniker_IsEqual(m1, m2);
            CHECK(ehr == S_FALSE, "ObjrefMoniker::IsEqual dirty QI *out safe (hr=0x%lx)", (unsigned long)ehr);
        }
        if (m1) IMoniker_Release(m1);
        if (m2) IMoniker_Release(m2);
    }
}

/* ==================================================================
 * 7. H14J-11 & H14J-24 & H14J-38: oledrag cursor pos, thread pin, DropRef SEH
 * ================================================================== */
typedef struct {
    const IDropTargetVtbl *lpVtbl;
    volatile LONG refs;
    int entered;
    POINTL enter_pt;
    int seh_on_addref;
} TestDropTarget;

static HRESULT WINAPI tdt_qi(IDropTarget *This, REFIID r, void **p)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDropTarget)) { *p = This; InterlockedIncrement(&((TestDropTarget *)This)->refs); return S_OK; }
    *p = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI tdt_addref(IDropTarget *This)
{
    TestDropTarget *t = (TestDropTarget *)This;
    if (t->seh_on_addref) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return (ULONG)InterlockedIncrement(&t->refs);
}
static ULONG WINAPI tdt_release(IDropTarget *This) { return (ULONG)InterlockedDecrement(&((TestDropTarget *)This)->refs); }
static HRESULT WINAPI tdt_enter(IDropTarget *This, IDataObject *d, DWORD ks, POINTL pt, DWORD *eff)
{
    (void)d; (void)ks;
    TestDropTarget *t = (TestDropTarget *)This;
    t->entered++;
    t->enter_pt = pt;
    *eff = DROPEFFECT_COPY;
    return S_OK;
}
static HRESULT WINAPI tdt_over(IDropTarget *This, DWORD ks, POINTL pt, DWORD *eff) { (void)This;(void)ks;(void)pt; *eff = DROPEFFECT_COPY; return S_OK; }
static HRESULT WINAPI tdt_leave(IDropTarget *This) { (void)This; return S_OK; }
static HRESULT WINAPI tdt_drop(IDropTarget *This, IDataObject *d, DWORD ks, POINTL pt, DWORD *eff) { (void)This;(void)d;(void)ks;(void)pt; *eff = DROPEFFECT_COPY; return S_OK; }
static const IDropTargetVtbl g_tdt_vtbl = { tdt_qi, tdt_addref, tdt_release, tdt_enter, tdt_over, tdt_leave, tdt_drop };

struct drag_call_ctx { IDataObject *d; IDropSource *s; DWORD eff; };
static void call_dodragdrop(void *arg)
{
    struct drag_call_ctx *c = (struct drag_call_ctx *)arg;
    DoDragDrop(c->d, c->s, DROPEFFECT_COPY, &c->eff);
}

static void test_h14j_11_24_38_oledrag(void)
{
    HWND hw = CreateWindowExW(0, L"STATIC", L"dnd", WS_POPUP | WS_VISIBLE, 100, 100, 120, 120, NULL, NULL, NULL, NULL);
    CHECK(hw != NULL, "CreateWindowExW for oledrag");
    if (!hw) return;
    TestDropTarget dt = { &g_tdt_vtbl, 1, 0, {0, 0}, 0 };
    CHECK(RegisterDragDrop(hw, (IDropTarget *)&dt) == S_OK, "RegisterDragDrop");
    CHECK(SetCursorPos(150, 150) != 0, "SetCursorPos(150, 150)");
    POINT cur = {0, 0};
    GetCursorPos(&cur);
    /* Run local_drag for 2 iterations: iter 1 enters window at (150, 150), iter 2 cancels */
    DirtyDataObj ddo = { &g_ddo_vtbl, 1 };
    QuickDropSource qds = { &g_qds_vtbl, 0, 2 };
    DWORD eff = 0;
    HRESULT hr = DoDragDrop((IDataObject *)&ddo, (IDropSource *)&qds, DROPEFFECT_COPY, &eff);
    CHECK(hr == DRAGDROP_S_CANCEL, "DoDragDrop 2-step cancel (hr=0x%lx)", (unsigned long)hr);
    if (cur.x == 150 && cur.y == 150 && WindowFromPoint(cur) == hw) {
        CHECK(dt.entered >= 1 && dt.enter_pt.x == 150 && dt.enter_pt.y == 150,
              "H14J-11: local_drag GetCursorPos passed real coords (entered=%d pt=%ld,%ld)",
              dt.entered, dt.enter_pt.x, dt.enter_pt.y);
    }

    /* H14J-38: SEH in IDropTarget::AddRef during target_of must unpin DropBox */
    dt.seh_on_addref = 1;
    QuickDropSource qds2 = { &g_qds_vtbl, 0, 2 };
    struct drag_call_ctx dc = { (IDataObject *)&ddo, (IDropSource *)&qds2, 0 };
    struct seh_node sn = {0};
    if (cur.x == 150 && cur.y == 150 && WindowFromPoint(cur) == hw) {
        int caught = seh_call(call_dodragdrop, &dc, &sn);
        CHECK(caught && sn.code == TEST_SEH_CODE, "target_of AddRef SEH caught");
    }
    dt.seh_on_addref = 0;
    CHECK(RevokeDragDrop(hw) == S_OK, "RevokeDragDrop");
    CHECK(dt.refs == 1, "H14J-38: DropBox unpinned on SEH unwind (dt.refs=%ld)", dt.refs);
    DestroyWindow(hw);
}

/* ==================================================================
 * 8. H14J-14 (P1): combase_internal_ext probe_fn_ptr NX & AppCall
 * ================================================================== */
static HRESULT WINAPI seh_get_class_obj(const GUID *c, const GUID *i, void **o)
{
    (void)c; (void)i; (void)o;
    RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return E_FAIL;
}
typedef HRESULT (WINAPI *pInternalDoATClassCreate_t)(void *, const GUID *, const GUID *, IUnknown **);
typedef HRESULT (WINAPI *pInternalCoRegDisconn_t)(const GUID *, DWORD, IUnknown *, void *, void *, void **);

struct atcc_ctx { pInternalDoATClassCreate_t fn; void *pfn; IUnknown *out; };
static void call_atcc(void *arg)
{
    struct atcc_ctx *c = (struct atcc_ctx *)arg;
    c->fn(c->pfn, &CLSID_NULL, &IID_IUnknown, &c->out);
}

static void test_h14j_14_nx_callbacks(void)
{
    HMODULE combase = LoadLibraryA("combase.dll");
    CHECK(combase != NULL, "LoadLibrary(combase.dll)");
    if (!combase) return;
    pInternalDoATClassCreate_t atcc = (pInternalDoATClassCreate_t)GetProcAddress(combase, "InternalDoATClassCreate");
    pInternalCoRegDisconn_t reg_disc = (pInternalCoRegDisconn_t)GetProcAddress(combase, "InternalCoRegisterDisconnectCallback");
    CHECK(atcc != NULL && reg_disc != NULL, "InternalDoATClassCreate & InternalCoRegisterDisconnectCallback present");

    BYTE *nx = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(nx != NULL, "VirtualAlloc NX page");
    if (nx) {
        nx[0] = 0xC3; /* ret - readable but NOT executable */
        if (atcc) {
            IUnknown *out = NULL;
            HRESULT hr = atcc(nx, &CLSID_NULL, &IID_IUnknown, &out);
            CHECK(hr == E_INVALIDARG && out == NULL, "H14J-14: InternalDoATClassCreate rejects NX pfn (hr=0x%lx)", (unsigned long)hr);

            /* Valid callable callback raising SEH must unwind cleanly via AppCall */
            struct atcc_ctx ac = { atcc, (void *)seh_get_class_obj, NULL };
            struct seh_node sn = {0};
            int caught = seh_call(call_atcc, &ac, &sn);
            CHECK(caught && sn.code == TEST_SEH_CODE, "H14J-14: InternalDoATClassCreate SEH unwind via AppCall");
        }
        if (reg_disc) {
            DirtyUnk du = { &g_du_vtbl };
            void *cookie = NULL;
            HRESULT hr = reg_disc(&IID_IUnknown, 0, (IUnknown *)&du, nx, NULL, &cookie);
            CHECK(hr == E_INVALIDARG && cookie == NULL, "H14J-14: InternalCoRegisterDisconnectCallback rejects NX callback (hr=0x%lx)", (unsigned long)hr);
        }
        VirtualFree(nx, 0, MEM_RELEASE);
    }
    FreeLibrary(combase);
}

/* ==================================================================
 * 9. H14J-15 (P1): com_runtime class in_use SEH pin & CStdStubBuffer2 NX
 * ================================================================== */
typedef struct {
    const IUnknownVtbl *lpVtbl;
    volatile LONG refs;
    int seh_addref;
} SehClassObj;
static HRESULT WINAPI sco_qi(IUnknown *This, REFIID r, void **p) { if (IsEqualIID(r,&IID_IUnknown)){*p=This;InterlockedIncrement(&((SehClassObj*)This)->refs);return S_OK;} *p=NULL; return E_NOINTERFACE; }
static ULONG WINAPI sco_addref(IUnknown *This)
{
    SehClassObj *s = (SehClassObj *)This;
    if (s->seh_addref) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return (ULONG)InterlockedIncrement(&s->refs);
}
static ULONG WINAPI sco_release(IUnknown *This) { return (ULONG)InterlockedDecrement(&((SehClassObj *)This)->refs); }
static const IUnknownVtbl g_sco_vtbl = { sco_qi, sco_addref, sco_release };

struct cgco_ctx { const CLSID *clsid; void *out; };
static void call_cgco(void *arg)
{
    struct cgco_ctx *c = (struct cgco_ctx *)arg;
    CoGetClassObject(c->clsid, CLSCTX_INPROC_SERVER, NULL, &IID_IUnknown, &c->out);
}

static void test_h14j_15_com_probes(HMODULE ole32)
{
    /* 9a: com_runtime find_registered SEH unwind must unpin class cookie */
    static const CLSID clsid_seh = { 0x14401501, 0x1111, 0x2222, { 0x80, 9, 8, 7, 6, 5, 4, 3 } };
    SehClassObj sco = { &g_sco_vtbl, 1, 0 };
    DWORD reg = 0;
    CHECK(CoRegisterClassObject(&clsid_seh, (IUnknown *)&sco, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &reg) == S_OK, "CoRegisterClassObject 9a");
    CHECK(sco.refs == 2, "ClassObj refs == 2 after register");
    sco.seh_addref = 1;
    struct cgco_ctx cc = { &clsid_seh, NULL };
    struct seh_node sn = {0};
    int caught = seh_call(call_cgco, &cc, &sn);
    CHECK(caught && sn.code == TEST_SEH_CODE, "CoGetClassObject AddRef SEH caught");
    sco.seh_addref = 0;
    CHECK(CoRevokeClassObject(reg) == S_OK, "CoRevokeClassObject 9a");
    CHECK(sco.refs == 1, "H14J-15: class cookie unpinned on SEH so CoRevokeClassObject released obj (refs=%ld)", sco.refs);

    /* 9b: CStdStubBuffer2_Connect / Disconnect / CountRefs with NX base_stub vtable */
    typedef HRESULT (WINAPI *pStub2Connect_t)(void *, IUnknown *);
    typedef void (WINAPI *pStub2Disconnect_t)(void *);
    typedef ULONG (WINAPI *pStub2CountRefs_t)(void *);
    pStub2Connect_t s2_conn = (pStub2Connect_t)GetProcAddress(ole32, "CStdStubBuffer2_Connect");
    pStub2Disconnect_t s2_disc = (pStub2Disconnect_t)GetProcAddress(ole32, "CStdStubBuffer2_Disconnect");
    pStub2CountRefs_t s2_cnt = (pStub2CountRefs_t)GetProcAddress(ole32, "CStdStubBuffer2_CountRefs");
    CHECK(s2_conn && s2_disc && s2_cnt, "CStdStubBuffer2_Connect/Disconnect/CountRefs present");
    if (s2_conn && s2_disc && s2_cnt) {
        BYTE *nx = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (nx) {
            nx[0] = 0xC3;
            void *nx_vtbl[10];
            for (int i = 0; i < 10; i++) nx_vtbl[i] = nx;
            void *fake_base_obj = nx_vtbl;
            struct {
                const GUID *piid;
                const void *pServerInfo;
                ULONG DispatchTableCount;
                const void *pDispatchTable;
                void *Vtbl[10];
            } stub_vtbl;
            memset(&stub_vtbl, 0, sizeof(stub_vtbl));
            stub_vtbl.piid = &IID_IUnknown;
            struct {
                const void *lpForwardingVtbl;
                void *base_stub;
                /* CStdStubBuf_e */
                const void *lpVtbl;
                LONG RefCount;
                IUnknown *pvServerObject;
                const void *pCallFactoryVtbl;
                const GUID *pAsyncIID;
                IUnknown *pPSFactory;
                const void *pStubVtbl;
            } deleg;
            memset(&deleg, 0, sizeof(deleg));
            deleg.base_stub = &fake_base_obj;
            deleg.lpVtbl = stub_vtbl.Vtbl;
            deleg.RefCount = 1;
            /* Calling with NX base_stub must NOT jump to nx (would SIGSEGV/AV) */
            ULONG refs = s2_cnt(&deleg.lpVtbl);
            CHECK(refs == 1, "H14J-15: CStdStubBuffer2_CountRefs skips NX base_stub safely (refs=%lu)", (unsigned long)refs);
            SehClassObj srv = { &g_sco_vtbl, 1, 0 };
            HRESULT chr = s2_conn(&deleg.lpVtbl, (IUnknown *)&srv);
            CHECK(chr == E_INVALIDARG, "H14J-15: CStdStubBuffer2_Connect rejects NX base_stub (hr=0x%lx)", (unsigned long)chr);
            s2_disc(&deleg.lpVtbl);
            CHECK(srv.refs == 1, "H14J-15: CStdStubBuffer2_Disconnect skips NX base_stub & releases server (refs=%ld)", srv.refs);
            VirtualFree(nx, 0, MEM_RELEASE);
        }
    }
}

/* ==================================================================
 * 10. H14J-17 (P1): HMETAFILE/HMETAFILEPICT/HENHMETAFILE/STGMEDIUM UserMarshal
 * ================================================================== */
typedef struct {
    void *RpcMsg;
    unsigned char *Buffer;
    unsigned char *BufferStart;
    unsigned char *BufferEnd;
    unsigned char *BufferMark;
    unsigned long BufferLength;
    unsigned long MemorySize;
    unsigned char *Memory;
    int IsClient;
    int Pad;
    unsigned long uFlags2;
    int ReuseBuffer;
    void *pAllocAllNodesContext;
    void *pPointerQueueState;
    int IgnoreEmbeddedPointers;
    unsigned char *PointerBufferMark;
    unsigned char CorrDespIncrement;
    unsigned char uFlags;
    unsigned short UniquePtrCount;
    ULONG_PTR MaxCount;
    unsigned long Offset;
    unsigned long ActualCount;
    void *(WINAPI *pfnAllocate)(size_t);
    void (WINAPI *pfnFree)(void *);
} MINI_MIDL_STUB_MSG;

typedef struct {
    ULONG Flags;
    MINI_MIDL_STUB_MSG *pStubMsg;
    void *pReserve;
    ULONG Signature;
} MINI_UM_CB;

typedef unsigned char *(WINAPI *pUmMarshal_t)(ULONG *, unsigned char *, void *);
typedef ULONG (WINAPI *pUmSize_t)(ULONG *, ULONG, void *);

struct um_call_ctx {
    pUmMarshal_t mfn;
    pUmSize_t sfn;
    ULONG *flags;
    unsigned char *buf;
    void *obj;
};
static void call_um_marshal(void *arg) { struct um_call_ctx *c = (struct um_call_ctx *)arg; c->mfn(c->flags, c->buf, c->obj); }
static void call_um_size(void *arg) { struct um_call_ctx *c = (struct um_call_ctx *)arg; c->sfn(c->flags, 0, c->obj); }

static void test_h14j_17_user_marshal(HMODULE ole32, void *bad_page)
{
    pUmMarshal_t hm_m   = (pUmMarshal_t)GetProcAddress(ole32, "HMETAFILE_UserMarshal");
    pUmMarshal_t hmp_m  = (pUmMarshal_t)GetProcAddress(ole32, "HMETAFILEPICT_UserMarshal");
    pUmMarshal_t hemf_m = (pUmMarshal_t)GetProcAddress(ole32, "HENHMETAFILE_UserMarshal");
    pUmMarshal_t stg_m  = (pUmMarshal_t)GetProcAddress(ole32, "STGMEDIUM_UserMarshal");
    pUmSize_t    hm_s   = (pUmSize_t)GetProcAddress(ole32, "HMETAFILE_UserSize");
    pUmSize_t    stg_s  = (pUmSize_t)GetProcAddress(ole32, "STGMEDIUM_UserSize");
    CHECK(hm_m && hmp_m && hemf_m && stg_m && hm_s && stg_s, "UserMarshal exports present");
    if (!hm_m || !hmp_m || !hemf_m || !stg_m || !hm_s || !stg_s) return;

    /* 2 pages: page 0 RW, page 1 NOACCESS; buffer has only 4 bytes before guard page */
    unsigned char *pages = (unsigned char *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pages != NULL, "VirtualAlloc um pages");
    if (!pages) return;
    DWORD oldp = 0;
    VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp);
    unsigned char *short_buf = pages + 4096 - 4;

    MINI_MIDL_STUB_MSG stub;
    memset(&stub, 0, sizeof(stub));
    stub.BufferStart = short_buf;
    stub.Buffer = short_buf;
    stub.BufferEnd = pages + 4096;
    MINI_UM_CB cb = { 3 /* MSHCTX_INPROC */, &stub, NULL, 0x55535243u };

    HANDLE nul_h = NULL;
    STGMEDIUM med = {0};
    med.tymed = TYMED_FILE;
    med.lpszFileName = (LPOLESTR)L"C:\\test_short_buf.txt";

    struct { const char *name; pUmMarshal_t fn; void *obj; } cases[] = {
        { "HMETAFILE_UserMarshal",     hm_m,   &nul_h },
        { "HMETAFILEPICT_UserMarshal", hmp_m,  &nul_h },
        { "HENHMETAFILE_UserMarshal",  hemf_m, &nul_h },
        { "STGMEDIUM_UserMarshal",     stg_m,  &med   },
    };
    for (int i = 0; i < 4; i++) {
        struct um_call_ctx uc = { cases[i].fn, NULL, (ULONG *)&cb, short_buf, cases[i].obj };
        struct seh_node sn = {0};
        int caught = seh_call(call_um_marshal, &uc, &sn);
        CHECK(caught && sn.code == (DWORD)RPC_X_BAD_STUB_DATA, "H14J-17: %s short buffer raises RPC_X_BAD_STUB_DATA (caught=%d code=0x%lx)",
              cases[i].name, caught, (unsigned long)sn.code);
    }

    /* Unreadable input pointers */
    {
        ULONG f = 0 /* MSHCTX_LOCAL */;
        struct um_call_ctx uc1 = { NULL, hm_s, &f, NULL, bad_page };
        struct seh_node sn1 = {0};
        int c1 = seh_call(call_um_size, &uc1, &sn1);
        CHECK(c1 && sn1.code == (DWORD)RPC_X_BAD_STUB_DATA, "H14J-17: HMETAFILE_UserSize bad ptr raises RPC_X_BAD_STUB_DATA (c=%d code=0x%lx)", c1, (unsigned long)sn1.code);

        struct um_call_ctx uc2 = { NULL, stg_s, &f, NULL, bad_page };
        struct seh_node sn2 = {0};
        int c2 = seh_call(call_um_size, &uc2, &sn2);
        CHECK(c2 && sn2.code == (DWORD)RPC_X_BAD_STUB_DATA, "H14J-17: STGMEDIUM_UserSize bad ptr raises RPC_X_BAD_STUB_DATA (c=%d code=0x%lx)", c2, (unsigned long)sn2.code);
    }

    /* R1 #2: Repeated short-buffer STGMEDIUM_UserMarshal(TYMED_FILE) with large filename
     * must check um_check_write before allocating snapshot (no leak on SEH unwind) */
    {
        unsigned char *small_buf = pages + 4096 - 24; /* room for 12B hdr, NOT 12B + 4096*2B filename */
        stub.BufferStart = small_buf;
        stub.Buffer = small_buf;
        stub.BufferEnd = pages + 4096;
        WCHAR *big_name = (WCHAR *)VirtualAlloc(NULL, 8192 * sizeof(WCHAR), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(big_name != NULL, "VirtualAlloc big_name");
        if (big_name) {
            for (int k = 0; k < 4095; k++) big_name[k] = L'A';
            big_name[4095] = 0;
            STGMEDIUM big_med = {0};
            big_med.tymed = TYMED_FILE;
            big_med.lpszFileName = big_name;
            int all_bad = 1;
            for (int iter = 0; iter < 16; iter++) {
                struct um_call_ctx uc = { stg_m, NULL, (ULONG *)&cb, small_buf, &big_med };
                struct seh_node sn = {0};
                int caught = seh_call(call_um_marshal, &uc, &sn);
                if (!caught || sn.code != (DWORD)RPC_X_BAD_STUB_DATA) { all_bad = 0; break; }
            }
            CHECK(all_bad, "R1 #2: STGMEDIUM_UserMarshal(TYMED_FILE) short-buffer loop raises RPC_X_BAD_STUB_DATA cleanly");
            VirtualFree(big_name, 0, MEM_RELEASE);
        }
    }

    VirtualFree(pages, 0, MEM_RELEASE);
}

/* ==================================================================
 * 11. H14J-18 (P1): StgConvertPropertyToVariant bad pvar & prop_vector SEH leak
 * ================================================================== */
typedef struct TestPma TestPma;
#ifdef _WIN64
#define PMA_CALL WINAPI
#else
#define PMA_CALL __attribute__((thiscall))
#endif
typedef struct {
    void *(PMA_CALL *Allocate)(TestPma *, ULONG);
    void (PMA_CALL *Free)(TestPma *, void *);
} TestPmaVtbl;
struct TestPma {
    const TestPmaVtbl *vtbl;
    int allocs;
    int frees;
    int fail_on_alloc;
};

static void *PMA_CALL pma_test_alloc(TestPma *This, ULONG cb)
{
    This->allocs++;
    if (This->allocs == This->fail_on_alloc)
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return malloc(cb ? cb : 1);
}
static void PMA_CALL pma_test_free(TestPma *This, void *p)
{
    if (p) {
        This->frees++;
        free(p);
    }
}
static const TestPmaVtbl g_pma_vtbl = { pma_test_alloc, pma_test_free };

typedef BOOLEAN (WINAPI *pStgConvPropToVar_t)(const void *, USHORT, PROPVARIANT *, void *);
struct propconv_ctx { pStgConvPropToVar_t fn; const void *prop; PROPVARIANT *pv; void *pma; };
static void call_propconv(void *arg)
{
    struct propconv_ctx *c = (struct propconv_ctx *)arg;
    c->fn(c->prop, 1252, c->pv, c->pma);
}

static void test_h14j_18_prop_convert(HMODULE ole32, void *bad_page)
{
    pStgConvPropToVar_t conv = (pStgConvPropToVar_t)GetProcAddress(ole32, "StgConvertPropertyToVariant");
    CHECK(conv != NULL, "StgConvertPropertyToVariant present");
    if (!conv) return;

    /* 11a: Unwritable pvar must return FALSE without AV */
    DWORD simple_prop[2] = { VT_I4, 42 };
    BOOLEAN ok = conv(simple_prop, 1252, (PROPVARIANT *)bad_page, NULL);
    CHECK(!ok, "H14J-18: StgConvertPropertyToVariant unwritable pvar returns FALSE");

    /* 11b: VT_VECTOR | VT_LPSTR SEH unwind on 2nd element allocation must free array + 1st element */
    struct {
        DWORD dwType;
        DWORD count;
        DWORD len0;
        char  s0[4];
        DWORD len1;
        char  s1[4];
    } vec_prop;
    vec_prop.dwType = VT_VECTOR | VT_LPSTR;
    vec_prop.count = 2;
    vec_prop.len0 = 4; memcpy(vec_prop.s0, "abc", 4);
    vec_prop.len1 = 4; memcpy(vec_prop.s1, "def", 4);

    TestPma pma = { &g_pma_vtbl, 0, 0, 3 }; /* alloc 1 = array, alloc 2 = s0, alloc 3 = s1 (SEH!) */
    PROPVARIANT pv;
    memset(&pv, 0, sizeof(pv));
    struct propconv_ctx pc = { conv, &vec_prop, &pv, &pma };
    struct seh_node sn = {0};
    int caught = seh_call(call_propconv, &pc, &sn);
    CHECK(caught && sn.code == TEST_SEH_CODE, "H14J-18: prop_vector pma_alloc SEH caught");
    CHECK(pma.frees == 2, "H14J-18: prop_vector freed array + elem0 on SEH unwind (allocs=%d frees=%d)", pma.allocs, pma.frees);

    /* 11c (R1 #3): non-UTF16 VT_BSTR conversion uses exact got_w length */
    {
        struct { DWORD dwType; DWORD cb; char text[8]; } bstr_prop;
        bstr_prop.dwType = VT_BSTR;
        bstr_prop.cb = 6; /* "hello\0" */
        memcpy(bstr_prop.text, "hello", 6);
        PROPVARIANT bpv;
        memset(&bpv, 0, sizeof(bpv));
        conv(&bstr_prop, 1252, &bpv, NULL);
        CHECK(bpv.vt == VT_BSTR && bpv.bstrVal != NULL && SysStringLen(bpv.bstrVal) == 5 &&
              memcmp(bpv.bstrVal, L"hello", 10) == 0,
              "R1 #3: StgConvertPropertyToVariant CP1252 VT_BSTR exact length/content");
        PropVariantClear(&bpv);
    }
}

/* ==================================================================
 * 12. H14J-25 (P1): ROT in_use pin leaks on SEH + MonikerEnum ctor leak
 * ================================================================== */
struct rot_ctx { IRunningObjectTable *rot; IMoniker *mk; IUnknown *obj; IEnumMoniker *en; };
static void call_rot_isrunning(void *arg) { struct rot_ctx *c = (struct rot_ctx *)arg; IRunningObjectTable_IsRunning(c->rot, c->mk); }
static void call_rot_getobj(void *arg) { struct rot_ctx *c = (struct rot_ctx *)arg; IRunningObjectTable_GetObject(c->rot, c->mk, &c->obj); }
static void call_rot_enum(void *arg) { struct rot_ctx *c = (struct rot_ctx *)arg; IRunningObjectTable_EnumRunning(c->rot, &c->en); }

static void test_h14j_25_rot_pin_leak(void)
{
    IRunningObjectTable *rot = NULL;
    CHECK(GetRunningObjectTable(0, &rot) == S_OK && rot != NULL, "GetRunningObjectTable 25");
    if (!rot) return;

    /* 12a: SEH in rot_find_cookie (IsEqual) must unpin e->in_use */
    DirtyMoniker mk_reg = { &g_dmk_vtbl, 1, 99, NULL, CLSID_NULL }; /* mode 99: no IROTData, no GetDisplayName, Reduce returns self */
    DirtyMoniker mk_probe = { &g_dmk_vtbl, 1, 99, NULL, CLSID_NULL };
    SehClassObj obj = { &g_sco_vtbl, 1, 0 };
    DWORD cookie = 0;
    CHECK(IRunningObjectTable_Register(rot, 0, (IUnknown *)&obj, (IMoniker *)&mk_reg, &cookie) == S_OK, "ROT::Register 12a");
    mk_reg.mode = 2; /* raise SEH in IsEqual */
    struct rot_ctx rc = { rot, (IMoniker *)&mk_probe, NULL, NULL };
    struct seh_node sn = {0};
    int caught = seh_call(call_rot_isrunning, &rc, &sn);
    CHECK(caught && sn.code == TEST_SEH_CODE, "H14J-25a: ROT::IsRunning IsEqual SEH caught");
    mk_reg.mode = 99;
    CHECK(IRunningObjectTable_Revoke(rot, cookie) == S_OK, "ROT::Revoke 12a");
    CHECK(obj.refs == 1 && mk_reg.refs == 1, "H14J-25a: ROT entry unpinned on IsEqual SEH (obj=%ld mk=%ld)", obj.refs, mk_reg.refs);

    /* 12b: SEH in rot_lookup_obj (obj->AddRef) must unpin e->in_use */
    cookie = 0;
    CHECK(IRunningObjectTable_Register(rot, 0, (IUnknown *)&obj, (IMoniker *)&mk_reg, &cookie) == S_OK, "ROT::Register 12b");
    obj.seh_addref = 1;
    rc.mk = (IMoniker *)&mk_reg;
    sn.asked = 0; sn.code = 0;
    caught = seh_call(call_rot_getobj, &rc, &sn);
    CHECK(caught && sn.code == TEST_SEH_CODE, "H14J-25b: ROT::GetObject obj->AddRef SEH caught");
    obj.seh_addref = 0;
    CHECK(IRunningObjectTable_Revoke(rot, cookie) == S_OK, "ROT::Revoke 12b");
    CHECK(obj.refs == 1 && mk_reg.refs == 1, "H14J-25b: ROT entry unpinned on AddRef SEH (obj=%ld mk=%ld)", obj.refs, mk_reg.refs);

    /* 12c: SEH in EnumRunning (mk->AddRef) must unpin e->in_use */
    cookie = 0;
    CHECK(IRunningObjectTable_Register(rot, 0, (IUnknown *)&obj, (IMoniker *)&mk_reg, &cookie) == S_OK, "ROT::Register 12c");
    mk_reg.mode = 3; /* raise SEH in AddRef */
    sn.asked = 0; sn.code = 0;
    caught = seh_call(call_rot_enum, &rc, &sn);
    CHECK(caught && sn.code == TEST_SEH_CODE, "H14J-25c: ROT::EnumRunning AddRef SEH caught");
    mk_reg.mode = 99;
    CHECK(IRunningObjectTable_Revoke(rot, cookie) == S_OK, "ROT::Revoke 12c");
    CHECK(obj.refs == 1 && mk_reg.refs == 1, "H14J-25c: ROT entry unpinned on EnumRunning SEH (obj=%ld mk=%ld)", obj.refs, mk_reg.refs);

    IRunningObjectTable_Release(rot);
}

/* ==================================================================
 * 13. H14J-28 (P2): PropVariantCopy VT_BSTR embedded NUL preservation
 * ================================================================== */
static void test_h14j_28_bstr_nul(void)
{
    static const WCHAR raw[5] = { 'A', 'B', 0, 'C', 'D' };
    BSTR b = SysAllocStringLen(raw, 5);
    CHECK(b != NULL && SysStringLen(b) == 5, "SysAllocStringLen embedded NUL");
    if (!b) return;
    PROPVARIANT src, dst;
    PropVariantInit(&src);
    PropVariantInit(&dst);
    src.vt = VT_BSTR;
    src.bstrVal = b;
    HRESULT hr = PropVariantCopy(&dst, &src);
    CHECK(hr == S_OK && dst.vt == VT_BSTR && dst.bstrVal != NULL, "PropVariantCopy VT_BSTR succeeded");
    if (hr == S_OK && dst.bstrVal) {
        UINT dlen = SysStringLen(dst.bstrVal);
        CHECK(dlen == 5 && memcmp(dst.bstrVal, raw, sizeof(raw)) == 0,
              "H14J-28: PropVariantCopy preserved embedded NUL (len=%u)", dlen);
    }
    PropVariantClear(&dst);
    PropVariantClear(&src);
}

/* ==================================================================
 * 14. H14J-32 (P2): ole32_moniker TLS depth counters wedge on SEH
 * ================================================================== */
typedef struct {
    const IStreamVtbl *lpVtbl;
    volatile LONG refs;
    int read_count;
    int seh_on_read;
} SehStream;
static HRESULT WINAPI sstm_qi(IStream *This, REFIID r, void **p) { if (IsEqualIID(r,&IID_IUnknown)||IsEqualIID(r,&IID_ISequentialStream)||IsEqualIID(r,&IID_IStream)){*p=This;InterlockedIncrement(&((SehStream*)This)->refs);return S_OK;} *p=NULL; return E_NOINTERFACE; }
static ULONG WINAPI sstm_addref(IStream *This) { return (ULONG)InterlockedIncrement(&((SehStream *)This)->refs); }
static ULONG WINAPI sstm_release(IStream *This) { return (ULONG)InterlockedDecrement(&((SehStream *)This)->refs); }
static HRESULT WINAPI sstm_read(IStream *This, void *pv, ULONG cb, ULONG *got)
{
    SehStream *s = (SehStream *)This;
    s->read_count++;
    if (s->read_count == 1 && cb == 4) {
        DWORD two = 2;
        memcpy(pv, &two, 4);
        if (got) *got = 4;
        return S_OK;
    }
    if (s->seh_on_read) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return E_FAIL;
}
static HRESULT WINAPI sstm_write(IStream *This, const void *pv, ULONG cb, ULONG *put) { (void)This;(void)pv;(void)cb;(void)put; return E_NOTIMPL; }
static HRESULT WINAPI sstm_seek(IStream *This, LARGE_INTEGER d, DWORD o, ULARGE_INTEGER *n) { (void)This;(void)d;(void)o;(void)n; return E_NOTIMPL; }
static HRESULT WINAPI sstm_setsize(IStream *This, ULARGE_INTEGER n) { (void)This;(void)n; return E_NOTIMPL; }
static HRESULT WINAPI sstm_copyto(IStream *This, IStream *s, ULARGE_INTEGER cb, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)This;(void)s;(void)cb;(void)r;(void)w; return E_NOTIMPL; }
static HRESULT WINAPI sstm_commit(IStream *This, DWORD f) { (void)This;(void)f; return S_OK; }
static HRESULT WINAPI sstm_revert(IStream *This) { (void)This; return S_OK; }
static HRESULT WINAPI sstm_lock(IStream *This, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)This;(void)a;(void)b;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI sstm_unlock(IStream *This, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)This;(void)a;(void)b;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI sstm_stat(IStream *This, STATSTG *s, DWORD f) { (void)This;(void)s;(void)f; return E_NOTIMPL; }
static HRESULT WINAPI sstm_clone(IStream *This, IStream **o) { (void)This; *o = NULL; return E_NOTIMPL; }
static const IStreamVtbl g_sstm_vtbl = {
    sstm_qi, sstm_addref, sstm_release, sstm_read, sstm_write, sstm_seek, sstm_setsize,
    sstm_copyto, sstm_commit, sstm_revert, sstm_lock, sstm_unlock, sstm_stat, sstm_clone
};

struct cp_ctx { IMoniker *a; IMoniker *b; IMoniker *out; };
static void call_cp(void *arg) { struct cp_ctx *c = (struct cp_ctx *)arg; IMoniker_CommonPrefixWith(c->a, c->b, &c->out); }

static void test_h14j_32_moniker_depth_wedge(void)
{
    /* 14a: moniker_cp_depth */
    DirtyMoniker seh_mk = { &g_dmk_vtbl, 1, 4, NULL, CLSID_NULL }; /* mode 4: SEH in CommonPrefixWith */
    IMoniker *it1 = NULL, *it2 = NULL, *comp_seh = NULL, *comp_ok = NULL;
    CHECK(CreateItemMoniker(L"!", L"a", &it1) == S_OK && CreateItemMoniker(L"!", L"b", &it2) == S_OK, "CreateItemMoniker 32");
    CHECK(CreateGenericComposite((IMoniker *)&seh_mk, it1, &comp_seh) == S_OK, "CreateGenericComposite seh");
    CHECK(CreateGenericComposite(it1, it2, &comp_ok) == S_OK, "CreateGenericComposite ok");
    if (comp_seh && comp_ok) {
        for (int i = 0; i < 40; i++) {
            struct cp_ctx cc = { comp_seh, comp_ok, NULL };
            struct seh_node sn = {0};
            seh_call(call_cp, &cc, &sn);
        }
        IMoniker *pref = NULL;
        HRESULT hr = IMoniker_CommonPrefixWith(comp_ok, comp_ok, &pref);
        CHECK(hr == MK_S_US && pref != NULL, "H14J-32: moniker_cp_depth not wedged after 40 SEH unwinds (hr=0x%lx)", (unsigned long)hr);
        if (pref) IMoniker_Release(pref);
    }

    /* 14b: CompositeMoniker::Load::depth */
    if (comp_ok) {
        IPersistStream *ps = NULL;
        CHECK(IMoniker_QueryInterface(comp_ok, &IID_IPersistStream, (void **)&ps) == S_OK && ps != NULL, "Composite QI IPersistStream");
        if (ps) {
            /* Save a valid composite stream first */
            IStream *good_stm = NULL;
            CreateStreamOnHGlobal(NULL, TRUE, &good_stm);
            CHECK(IPersistStream_Save(ps, good_stm, FALSE) == S_OK, "Composite Save good");

            for (int i = 0; i < 40; i++) {
                SehStream sstm = { &g_sstm_vtbl, 1, 0, 1 };
                struct load_ctx lc = { ps, (IStream *)&sstm };
                struct seh_node sn = {0};
                seh_call(call_ps_load, &lc, &sn);
            }
            LARGE_INTEGER z = {{0}};
            IStream_Seek(good_stm, z, STREAM_SEEK_SET, NULL);
            HRESULT lhr = IPersistStream_Load(ps, good_stm);
            CHECK(lhr == S_OK, "H14J-32: CompositeMoniker::Load depth not wedged after 40 SEH unwinds (hr=0x%lx)", (unsigned long)lhr);
            IStream_Release(good_stm);
            IPersistStream_Release(ps);
        }
    }

    if (comp_seh) IMoniker_Release(comp_seh);
    if (comp_ok) IMoniker_Release(comp_ok);
    if (it1) IMoniker_Release(it1);
    if (it2) IMoniker_Release(it2);
}

/* ==================================================================
 * 15. H14J-34 (P2): Unprobed guest pointers across OLE32 / COM
 * ================================================================== */
static void test_h14j_34_unprobed_ptrs(HMODULE ole32, void *bad_page)
{
    ILockBytes *lb = NULL; IStorage *stg = NULL;
    CreateILockBytesOnHGlobal(NULL, TRUE, &lb);
    StgCreateDocfileOnILockBytes(lb, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stg);
    if (stg) {
        HRESULT hr = WriteFmtUserTypeStg(stg, CF_TEXT, (LPOLESTR)bad_page);
        CHECK(FAILED(hr), "H14J-34: WriteFmtUserTypeStg rejects unreadable user_type (hr=0x%lx)", (unsigned long)hr);

        typedef HRESULT (WINAPI *pCoGetInstStg_t)(void *, CLSID *, IUnknown *, DWORD, IStorage *, DWORD, MULTI_QI *);
        pCoGetInstStg_t gif_stg = (pCoGetInstStg_t)GetProcAddress(ole32, "CoGetInstanceFromIStorage");
        if (gif_stg) {
            MULTI_QI mqi = { &IID_IUnknown, NULL, 0 };
            CHECK(FAILED(gif_stg(NULL, (CLSID *)bad_page, NULL, CLSCTX_INPROC_SERVER, stg, 1, &mqi)), "CoGetInstanceFromIStorage bad clsid");
            CHECK(FAILED(gif_stg(NULL, (CLSID *)&CLSID_NULL, NULL, CLSCTX_INPROC_SERVER, stg, 1, (MULTI_QI *)bad_page)), "CoGetInstanceFromIStorage bad results");
        }
        IStorage_Release(stg);
    }
    if (lb) ILockBytes_Release(lb);

    /* GetActiveObject bad clsid / out */
    IUnknown *act = NULL;
    CHECK(FAILED(GetActiveObject((REFCLSID)bad_page, NULL, &act)), "H14J-34: GetActiveObject bad clsid");
    CHECK(FAILED(GetActiveObject(&CLSID_NULL, NULL, (IUnknown **)bad_page)), "H14J-34: GetActiveObject bad out");

    /* CoGetInstanceFromFile bad clsid / results */
    typedef HRESULT (WINAPI *pCoGetInstFile_t)(void *, CLSID *, IUnknown *, DWORD, DWORD, OLECHAR *, DWORD, MULTI_QI *);
    pCoGetInstFile_t gif_file = (pCoGetInstFile_t)GetProcAddress(ole32, "CoGetInstanceFromFile");
    if (gif_file) {
        MULTI_QI mqi = { &IID_IUnknown, NULL, 0 };
        CHECK(FAILED(gif_file(NULL, (CLSID *)bad_page, NULL, CLSCTX_INPROC_SERVER, STGM_READ, (OLECHAR *)L"C:\\none", 1, &mqi)), "CoGetInstanceFromFile bad clsid");
        CHECK(FAILED(gif_file(NULL, (CLSID *)&CLSID_NULL, NULL, CLSCTX_INPROC_SERVER, STGM_READ, (OLECHAR *)L"C:\\none", 1, (MULTI_QI *)bad_page)), "CoGetInstanceFromFile bad results");
    }

    /* FileMoniker::IsEqual & CompositeMoniker::GetDisplayName with unreadable GetDisplayName result */
    IMoniker *fm = NULL;
    CHECK(CreateFileMoniker(L"C:\\foo.txt", &fm) == S_OK && fm != NULL, "CreateFileMoniker 34");
    if (fm) {
        GUID fm_clsid = {0};
        IMoniker_GetClassID(fm, &fm_clsid);
        DirtyMoniker bad_disp = { &g_dmk_vtbl, 1, 1, bad_page, fm_clsid };
        CHECK(IMoniker_IsEqual(fm, (IMoniker *)&bad_disp) == S_FALSE, "H14J-34: FileMoniker::IsEqual handles unreadable GetDisplayName ptr");

        IMoniker *comp = NULL;
        if (CreateGenericComposite(fm, (IMoniker *)&bad_disp, &comp) == S_OK && comp) {
            IBindCtx *bc = NULL;
            CreateBindCtx(0, &bc);
            LPOLESTR dn = NULL;
            HRESULT dhr = IMoniker_GetDisplayName(comp, bc, NULL, &dn);
            CHECK(FAILED(dhr) && dn == NULL, "H14J-34: CompositeMoniker::GetDisplayName handles unreadable ptr (hr=0x%lx)", (unsigned long)dhr);
            if (bc) IBindCtx_Release(bc);
            IMoniker_Release(comp);
        }
        IMoniker_Release(fm);
    }
}

/* ==================================================================
 * 16. H14J-38 (P2): SEH unwind ref leaks in OleRun/IsRunning/SetContainedObject
 * ================================================================== */
typedef struct {
    const IRunnableObjectVtbl *lpVtbl;
    volatile LONG refs;
} SehRunnable;
static HRESULT WINAPI srun_qi(IRunnableObject *This, REFIID r, void **p)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IRunnableObject)) {
        *p = This;
        InterlockedIncrement(&((SehRunnable *)This)->refs);
        return S_OK;
    }
    *p = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI srun_addref(IRunnableObject *This) { return (ULONG)InterlockedIncrement(&((SehRunnable *)This)->refs); }
static ULONG WINAPI srun_release(IRunnableObject *This) { return (ULONG)InterlockedDecrement(&((SehRunnable *)This)->refs); }
static HRESULT WINAPI srun_getclsid(IRunnableObject *This, CLSID *c) { (void)This; *c = CLSID_NULL; return S_OK; }
static HRESULT WINAPI srun_run(IRunnableObject *This, IBindCtx *b) { (void)This;(void)b; RaiseException(TEST_SEH_CODE, 0, 0, NULL); return S_OK; }
static BOOL WINAPI srun_isrunning(IRunnableObject *This) { (void)This; RaiseException(TEST_SEH_CODE, 0, 0, NULL); return TRUE; }
static HRESULT WINAPI srun_lock(IRunnableObject *This, BOOL f, BOOL l) { (void)This;(void)f;(void)l; return S_OK; }
static HRESULT WINAPI srun_setcontained(IRunnableObject *This, BOOL f) { (void)This;(void)f; RaiseException(TEST_SEH_CODE, 0, 0, NULL); return S_OK; }
static const IRunnableObjectVtbl g_srun_vtbl = { srun_qi, srun_addref, srun_release, srun_getclsid, srun_run, srun_isrunning, srun_lock, srun_setcontained };

static void call_olerun(void *arg) { OleRun((IUnknown *)arg); }
static void call_oleisrunning(void *arg) { OleIsRunning((IOleObject *)arg); }
static void call_olesetcontained(void *arg) { OleSetContainedObject((IUnknown *)arg, TRUE); }

static void test_h14j_38_seh_leaks(void)
{
    SehRunnable sr = { &g_srun_vtbl, 1 };
    struct seh_node sn = {0};
    CHECK(seh_call(call_olerun, &sr, &sn) && sr.refs == 1, "H14J-38: OleRun SEH releases IRunnableObject (refs=%ld)", sr.refs);
    CHECK(seh_call(call_oleisrunning, &sr, &sn) && sr.refs == 1, "H14J-38: OleIsRunning SEH releases IRunnableObject (refs=%ld)", sr.refs);
    CHECK(seh_call(call_olesetcontained, &sr, &sn) && sr.refs == 1, "H14J-38: OleSetContainedObject SEH releases IRunnableObject (refs=%ld)", sr.refs);
}

/* ==================================================================
 * 17. H14J-39 (P3): i386 32-bit wrap in IEnum*::Skip(0xFFFFFFFF)
 * ================================================================== */
static void test_h14j_39_enum_skip_wrap(void)
{
    /* 17a: DataAdviseHolder -> StatEnum::Skip */
    IDataAdviseHolder *dah = NULL;
    CHECK(CreateDataAdviseHolder(&dah) == S_OK && dah != NULL, "CreateDataAdviseHolder 39");
    if (dah) {
        SuicideSink s1 = { &g_ss_vtbl, 1, NULL, 0 }, s2 = { &g_ss_vtbl, 1, NULL, 0 };
        FORMATETC fe = { CF_TEXT, NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };
        DWORD c1 = 0, c2 = 0;
        IDataAdviseHolder_Advise(dah, NULL, &fe, ADVF_NODATA, (IAdviseSink *)&s1, &c1);
        IDataAdviseHolder_Advise(dah, NULL, &fe, ADVF_NODATA, (IAdviseSink *)&s2, &c2);
        IEnumSTATDATA *en = NULL;
        CHECK(IDataAdviseHolder_EnumAdvise(dah, &en) == S_OK && en != NULL, "EnumAdvise 39");
        if (en) {
            CHECK(IEnumSTATDATA_Skip(en, 1) == S_OK, "StatEnum::Skip(1) == S_OK");
            HRESULT shr = IEnumSTATDATA_Skip(en, 0xFFFFFFFFu);
            STATDATA sd = {0};
            ULONG got = 99;
            HRESULT nhr = IEnumSTATDATA_Next(en, 1, &sd, &got);
            if (sd.pAdvSink) IAdviseSink_Release(sd.pAdvSink);
            CHECK(shr == S_FALSE && nhr == S_FALSE && got == 0,
                  "H14J-39: StatEnum::Skip(0xFFFFFFFF) clamps without wrap (shr=0x%lx nhr=0x%lx got=%lu)",
                  (unsigned long)shr, (unsigned long)nhr, (unsigned long)got);
            IEnumSTATDATA_Release(en);
        }
        IDataAdviseHolder_Release(dah);
    }

    /* 17b: OleGetClipboard -> FormatList::Skip */
    if (OpenClipboard(NULL)) {
        EmptyClipboard();
        HGLOBAL h1 = GlobalAlloc(GMEM_MOVEABLE, 4);
        HGLOBAL h2 = GlobalAlloc(GMEM_MOVEABLE, 4);
        if (h1) { void *p = GlobalLock(h1); if (p) { memcpy(p, "hi", 3); GlobalUnlock(h1); } SetClipboardData(CF_TEXT, h1); }
        if (h2) { void *p = GlobalLock(h2); if (p) { memcpy(p, L"x", 4); GlobalUnlock(h2); } SetClipboardData(CF_UNICODETEXT, h2); }
        CloseClipboard();
    }
    IDataObject *clip = NULL;
    if (OleGetClipboard(&clip) == S_OK && clip) {
        IEnumFORMATETC *en = NULL;
        if (IDataObject_EnumFormatEtc(clip, DATADIR_GET, &en) == S_OK && en) {
            CHECK(IEnumFORMATETC_Skip(en, 1) == S_OK, "FormatList::Skip(1) == S_OK");
            HRESULT shr = IEnumFORMATETC_Skip(en, 0xFFFFFFFFu);
            FORMATETC fe = {0};
            ULONG got = 99;
            HRESULT nhr = IEnumFORMATETC_Next(en, 1, &fe, &got);
            CHECK(shr == S_FALSE && nhr == S_FALSE && got == 0,
                  "H14J-39: FormatList::Skip(0xFFFFFFFF) clamps without wrap (shr=0x%lx nhr=0x%lx got=%lu)",
                  (unsigned long)shr, (unsigned long)nhr, (unsigned long)got);
            IEnumFORMATETC_Release(en);
        }
        IDataObject_Release(clip);
    }
}

/* ==================================================================
 * 18. R1 #1: ReleaseStgMedium must NOT run on dirty STGMEDIUM when GetData raises SEH
 * ================================================================== */
typedef struct {
    const IUnknownVtbl *lpVtbl;
    volatile LONG releases;
} PoisonUnk;
static HRESULT WINAPI pu_qi(IUnknown *This, REFIID r, void **p) { *p = NULL; (void)This; (void)r; return E_NOINTERFACE; }
static ULONG WINAPI pu_addref(IUnknown *This) { (void)This; return 2; }
static ULONG WINAPI pu_release(IUnknown *This) { return (ULONG)InterlockedIncrement(&((PoisonUnk *)This)->releases); }
static const IUnknownVtbl g_pu_vtbl = { pu_qi, pu_addref, pu_release };

typedef struct {
    const IDataObjectVtbl *lpVtbl;
    volatile LONG refs;
    PoisonUnk *poison;
    int call_no;
    int mode; /* 0 = poison + SEH on 1st call; 1 = poison + E_FAIL on 1st, record tymed + SEH on 2nd */
    DWORD second_call_incoming_tymed;
} DirtyMedDataObj;

static HRESULT WINAPI dmdo_qi(IDataObject *This, REFIID r, void **p) {
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDataObject)) { *p = This; InterlockedIncrement(&((DirtyMedDataObj *)This)->refs); return S_OK; }
    *p = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI dmdo_addref(IDataObject *This) { return (ULONG)InterlockedIncrement(&((DirtyMedDataObj *)This)->refs); }
static ULONG WINAPI dmdo_release(IDataObject *This) { return (ULONG)InterlockedDecrement(&((DirtyMedDataObj *)This)->refs); }
static HRESULT WINAPI dmdo_getdata(IDataObject *This, FORMATETC *f, STGMEDIUM *m) {
    DirtyMedDataObj *d = (DirtyMedDataObj *)This;
    (void)f;
    d->call_no++;
    if (d->mode == 0) {
        m->tymed = TYMED_HGLOBAL;
        m->hGlobal = NULL;
        m->pUnkForRelease = (IUnknown *)d->poison;
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    } else {
        if (d->call_no == 1) {
            m->tymed = TYMED_HGLOBAL;
            m->hGlobal = NULL;
            m->pUnkForRelease = (IUnknown *)d->poison;
            return E_FAIL;
        }
        d->second_call_incoming_tymed = m->tymed;
        m->tymed = TYMED_HGLOBAL;
        m->hGlobal = NULL;
        m->pUnkForRelease = (IUnknown *)d->poison;
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    }
    return E_FAIL;
}
static HRESULT WINAPI dmdo_getdatahere(IDataObject *This, FORMATETC *f, STGMEDIUM *m) { (void)This; (void)f; (void)m; return E_NOTIMPL; }
static HRESULT WINAPI dmdo_qgd(IDataObject *This, FORMATETC *f) { (void)This; (void)f; return S_OK; }
static HRESULT WINAPI dmdo_gcf(IDataObject *This, FORMATETC *a, FORMATETC *b) { (void)This; (void)a; (void)b; return E_NOTIMPL; }
static HRESULT WINAPI dmdo_sd(IDataObject *This, FORMATETC *f, STGMEDIUM *m, BOOL r) { (void)This; (void)f; (void)m; (void)r; return E_NOTIMPL; }
typedef struct {
    const IEnumFORMATETCVtbl *lpVtbl;
    volatile LONG refs;
    int pos;
} OneFmtEnum;
static HRESULT WINAPI ofe_qi(IEnumFORMATETC *This, REFIID r, void **p) {
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IEnumFORMATETC)) { *p = This; InterlockedIncrement(&((OneFmtEnum *)This)->refs); return S_OK; }
    *p = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ofe_addref(IEnumFORMATETC *This) { return (ULONG)InterlockedIncrement(&((OneFmtEnum *)This)->refs); }
static ULONG WINAPI ofe_release(IEnumFORMATETC *This) { LONG r = InterlockedDecrement(&((OneFmtEnum *)This)->refs); if (!r) free(This); return (ULONG)r; }
static HRESULT WINAPI ofe_next(IEnumFORMATETC *This, ULONG n, FORMATETC *out, ULONG *got) {
    OneFmtEnum *e = (OneFmtEnum *)This;
    if (got) *got = 0;
    if (!n || e->pos > 0) return S_FALSE;
    e->pos = 1;
    out[0].cfFormat = CF_UNICODETEXT; out[0].ptd = NULL; out[0].dwAspect = DVASPECT_CONTENT; out[0].lindex = -1;
    out[0].tymed = TYMED_HGLOBAL | TYMED_ISTREAM;
    if (got) *got = 1;
    return n == 1 ? S_OK : S_FALSE;
}
static HRESULT WINAPI ofe_skip(IEnumFORMATETC *This, ULONG n) { ((OneFmtEnum *)This)->pos += (int)n; return S_OK; }
static HRESULT WINAPI ofe_reset(IEnumFORMATETC *This) { ((OneFmtEnum *)This)->pos = 0; return S_OK; }
static HRESULT WINAPI ofe_clone(IEnumFORMATETC *This, IEnumFORMATETC **out) { (void)This; *out = NULL; return E_NOTIMPL; }
static const IEnumFORMATETCVtbl g_ofe_vtbl = { ofe_qi, ofe_addref, ofe_release, ofe_next, ofe_skip, ofe_reset, ofe_clone };

static HRESULT WINAPI dmdo_enum(IDataObject *This, DWORD dir, IEnumFORMATETC **out) {
    (void)This;
    if (dir != DATADIR_GET) { *out = NULL; return E_NOTIMPL; }
    OneFmtEnum *e = (OneFmtEnum *)calloc(1, sizeof(*e));
    if (!e) { *out = NULL; return E_OUTOFMEMORY; }
    e->lpVtbl = &g_ofe_vtbl;
    e->refs = 1;
    *out = (IEnumFORMATETC *)e;
    return S_OK;
}
static HRESULT WINAPI dmdo_adv(IDataObject *This, FORMATETC *f, DWORD fl, IAdviseSink *s, DWORD *c) { (void)This; (void)f; (void)fl; (void)s; (void)c; return OLE_E_ADVISENOTSUPPORTED; }
static HRESULT WINAPI dmdo_unadv(IDataObject *This, DWORD c) { (void)This; (void)c; return OLE_E_ADVISENOTSUPPORTED; }
static HRESULT WINAPI dmdo_enumadv(IDataObject *This, IEnumSTATDATA **o) { (void)This; *o = NULL; return OLE_E_ADVISENOTSUPPORTED; }
static const IDataObjectVtbl g_dmdo_vtbl = {
    dmdo_qi, dmdo_addref, dmdo_release, dmdo_getdata, dmdo_getdatahere, dmdo_qgd, dmdo_gcf, dmdo_sd, dmdo_enum, dmdo_adv, dmdo_unadv, dmdo_enumadv
};

struct r1_adv_ctx { IDataAdviseHolder *dah; IDataObject *data; };
static void call_r1_send(void *arg) { struct r1_adv_ctx *c = (struct r1_adv_ctx *)arg; IDataAdviseHolder_SendOnDataChange(c->dah, c->data, 0, 0); }

static void call_r1_flushclip(void *arg) { (void)arg; OleFlushClipboard(); }

static void test_r1_dirty_stgmedium_seh(void)
{
    /* 18a: DataAdviseHolder::notify dirty STGMEDIUM + SEH in GetData */
    PoisonUnk pu1 = { &g_pu_vtbl, 0 };
    DirtyMedDataObj d1 = { &g_dmdo_vtbl, 1, &pu1, 0, 0, 99 };
    IDataAdviseHolder *dah = NULL;
    CHECK(CreateDataAdviseHolder(&dah) == S_OK && dah != NULL, "CreateDataAdviseHolder R1");
    if (dah) {
        SuicideSink sink = { &g_ss_vtbl, 1, NULL, 0 };
        FORMATETC fe = { CF_TEXT, NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };
        DWORD conn = 0;
        CHECK(IDataAdviseHolder_Advise(dah, (IDataObject *)&d1, &fe, 0, (IAdviseSink *)&sink, &conn) == S_OK, "Advise R1");
        struct r1_adv_ctx ac = { dah, (IDataObject *)&d1 };
        struct seh_node sn = {0};
        int caught = seh_call(call_r1_send, &ac, &sn);
        CHECK(caught && sn.code == TEST_SEH_CODE, "R1 #1: DataAdviseHolder::notify GetData SEH caught");
        CHECK(pu1.releases == 0, "R1 #1: DataAdviseHolder did NOT ReleaseStgMedium dirty STGMEDIUM on GetData SEH (rel=%ld)", pu1.releases);
        IDataAdviseHolder_Release(dah);
    }

    /* 18b: oleclip render_one dirty STGMEDIUM on failed 1st GetData + reset before retry + SEH on retry */
    PoisonUnk pu2 = { &g_pu_vtbl, 0 };
    DirtyMedDataObj d2 = { &g_dmdo_vtbl, 1, &pu2, 0, 1, 99 };
    if (OleSetClipboard((IDataObject *)&d2) == S_OK) {
        struct seh_node sn = {0};
        int caught = seh_call(call_r1_flushclip, NULL, &sn);
        CHECK(caught && sn.code == TEST_SEH_CODE, "R1 #1: oleclip render_one retry GetData SEH caught (caught=%d code=0x%lx)", caught, (unsigned long)sn.code);
        CHECK(d2.call_no == 2 && d2.second_call_incoming_tymed == TYMED_NULL,
              "R1 #1: oleclip render_one cleared STGMEDIUM before retry (calls=%d tymed=%lu)", d2.call_no, (unsigned long)d2.second_call_incoming_tymed);
        CHECK(pu2.releases == 0, "R1 #1: oleclip render_one did NOT ReleaseStgMedium dirty STGMEDIUM on SEH (rel=%ld)", pu2.releases);
        OleSetClipboard(NULL);
    }
}

int main(void)
{
    CHECK(OleInitialize(NULL) == S_OK, "OleInitialize");
    HMODULE ole32 = GetModuleHandleA("ole32.dll");
    CHECK(ole32 != NULL, "GetModuleHandle(ole32.dll)");
    void *bad_page = alloc_noaccess_page();
    CHECK(bad_page != NULL, "alloc_noaccess_page");
    if (!ole32 || !bad_page) return 1;

    test_h14j_2_dvtd_toctou(ole32);
    test_lt_c1_12_olestream_toctou(ole32);
    test_h14j_3_reentrant_uaf();
    test_h14j_5_clear_before_release(ole32);
    test_h14j_9_storage_lock_probes(bad_page);
    test_h14j_10_dirty_out(ole32);
    test_h14j_11_24_38_oledrag();
    test_h14j_14_nx_callbacks();
    test_h14j_15_com_probes(ole32);
    test_h14j_17_user_marshal(ole32, bad_page);
    test_h14j_18_prop_convert(ole32, bad_page);
    test_h14j_25_rot_pin_leak();
    test_h14j_28_bstr_nul();
    test_h14j_32_moniker_depth_wedge();
    test_h14j_34_unprobed_ptrs(ole32, bad_page);
    test_h14j_38_seh_leaks();
    test_h14j_39_enum_skip_wrap();
    test_r1_dirty_stgmedium_seh();

    VirtualFree(bad_page, 0, MEM_RELEASE);
    OleUninitialize();

    if (g_fails == 0) {
        printf("TEST_H14J_OLE32_1440 OK\n");
        return 0;
    }
    fprintf(stderr, "TEST_H14J_OLE32_1440 FAILED (%d failures)\n", g_fails);
    return 1;
}
