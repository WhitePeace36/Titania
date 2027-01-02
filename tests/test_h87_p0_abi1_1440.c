/* Regression test for Bug Hunt 87 P0 ABI/stack-corruption + co-located P1 fixes:
 *   - H87-AV-01: ole32!PropVariantChangeType (4 args / i386 @16 matching propsys)
 *   - H87-AV-02: 72 exported __stdcall Win11 26100 i386 pop counts across 13 files
 *                (+ SDK/MIDL @12/@16/@16 guard on rpcrt4!NdrFullPointer*)
 *   - H87-AV-03: ntdll!RtlQueryCriticalSectionOwner fault-safe tt_peek_ptr & @8,
 *                ntdll!RtlRegisterFeatureConfigurationChangeNotification bad stamp -> STATUS_ACCESS_VIOLATION
 *   - H87-AV-07: rpcrt4!NdrFullPointerQuery{Pointer,RefId} fault-safe tt_poke_copy
 *   - H87-DLK-07: ole32 DataCache UpdateWork re-arming UnwindUndo drain on SEH unwind
 *   - H87-DLK-11: shell32 ImageListComImpl detach-before-delete + himl_box unpin before cb->unpin on SEH unwind
 *   - x64 XMM6-15 non-volatile preservation across modified WINAPI exports
 */
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <oleidl.h>
#include <commctrl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <setjmp.h>

static int g_fails;
#define CHECK(cond, ...) do { \
    if (!(cond)) { printf("FAIL %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); g_fails++; } \
} while (0)

#ifndef _WIN64
static __attribute__((noinline)) int measure_pops_zero(void *fn, uintptr_t *ret_out)
{
    int bytes;
    __asm__ volatile(
        "movl %%esp, %%esi\n\t"
        ".rept 16\n\tpushl $0\n\t.endr\n\t"
        "movl %%esp, %%edi\n\t"
        "call *%%ebx\n\t"
        "subl %%esp, %%edi\n\t"
        "negl %%edi\n\t"
        "movl %%esi, %%esp"
        : "=a"(*ret_out), "=D"(bytes)
        : "b"(fn)
        : "ecx", "edx", "esi", "memory", "cc");
    return bytes;
}
#endif

static void check_pops(HMODULE mod, const char *dll, const char *name, int want_bytes, uintptr_t *ret_out)
{
    void *fn = (void *)GetProcAddress(mod, name);
    CHECK(fn != NULL, "%s!%s missing", dll, name);
    if (!fn) return;
#ifndef _WIN64
    uintptr_t r = 0;
    int got = measure_pops_zero(fn, &r);
    if (ret_out) *ret_out = r;
    CHECK(got == want_bytes, "%s!%s popped %d bytes, want %d", dll, name, got, want_bytes);
#else
    (void)want_bytes;
    if (ret_out) *ret_out = 0;
#endif
}

/* ---------------- SEH unwind helper via VEH + setjmp/longjmp ---------------- */
static jmp_buf g_unwind_jb;
static volatile LONG g_unwind_armed;
static DWORD g_unwind_code;

static LONG CALLBACK unwind_veh(EXCEPTION_POINTERS *ep)
{
    if (g_unwind_armed && ep->ExceptionRecord->ExceptionCode == g_unwind_code) {
        g_unwind_armed = 0;
        longjmp(g_unwind_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static int run_expect_unwind(DWORD code, void (*fn)(void *), void *arg)
{
    g_unwind_code = code;
    if (setjmp(g_unwind_jb) == 0) {
        g_unwind_armed = 1;
        fn(arg);
        g_unwind_armed = 0;
        return 0;
    }
    return 1;
}

/* ---------------- H87-DLK-07: DataCache UpdateCache SEH unwind ---------------- */
typedef struct {
    IUnknownVtbl *lpVtbl;
    LONG refs;
    int throw_on_release;
    volatile LONG *release_hits;
} TrackUnk;

static HRESULT WINAPI tu_qi(IUnknown *s, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown)) { *ppv = s; s->lpVtbl->AddRef(s); return S_OK; }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tu_addref(IUnknown *s)
{
    return (ULONG)InterlockedIncrement(&((TrackUnk *)s)->refs);
}
static ULONG WINAPI tu_release(IUnknown *s)
{
    TrackUnk *t = (TrackUnk *)s;
    LONG r = InterlockedDecrement(&t->refs);
    if (r == 0) {
        if (t->release_hits) InterlockedIncrement(t->release_hits);
        if (t->throw_on_release) RaiseException(0xE0870007u, 0, 0, NULL);
    }
    return (ULONG)r;
}
static IUnknownVtbl g_tu_vtbl = { tu_qi, tu_addref, tu_release };

typedef struct {
    IDataObjectVtbl *lpVtbl;
    LONG refs;
} MiniDataObj;

static HRESULT WINAPI mdo_qi(IDataObject *s, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IDataObject)) {
        *ppv = s; s->lpVtbl->AddRef(s); return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mdo_addref(IDataObject *s) { return (ULONG)InterlockedIncrement(&((MiniDataObj *)s)->refs); }
static ULONG WINAPI mdo_release(IDataObject *s) { return (ULONG)InterlockedDecrement(&((MiniDataObj *)s)->refs); }
static HRESULT WINAPI mdo_getdata(IDataObject *s, FORMATETC *f, STGMEDIUM *m)
{
    (void)s; (void)f;
    if (!m) return E_POINTER;
    HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, 16);
    if (!hg) return E_OUTOFMEMORY;
    m->tymed = TYMED_HGLOBAL;
    m->hGlobal = hg;
    m->pUnkForRelease = NULL;
    return S_OK;
}
static HRESULT WINAPI mdo_getdatahere(IDataObject *s, FORMATETC *f, STGMEDIUM *m) { (void)s;(void)f;(void)m; return E_NOTIMPL; }
static HRESULT WINAPI mdo_qgd(IDataObject *s, FORMATETC *f) { (void)s;(void)f; return S_OK; }
static HRESULT WINAPI mdo_gcf(IDataObject *s, FORMATETC *fi, FORMATETC *fo) { (void)s;(void)fi;(void)fo; return E_NOTIMPL; }
static HRESULT WINAPI mdo_setdata(IDataObject *s, FORMATETC *f, STGMEDIUM *m, BOOL rel) { (void)s;(void)f;(void)m;(void)rel; return E_NOTIMPL; }
static HRESULT WINAPI mdo_enumfmt(IDataObject *s, DWORD d, IEnumFORMATETC **e) { (void)s;(void)d; if (e) *e = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mdo_dadvise(IDataObject *s, FORMATETC *f, DWORD fl, IAdviseSink *a, DWORD *c) { (void)s;(void)f;(void)fl;(void)a;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI mdo_dunadvise(IDataObject *s, DWORD c) { (void)s;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI mdo_enumdadvise(IDataObject *s, IEnumSTATDATA **e) { (void)s; if (e) *e = NULL; return E_NOTIMPL; }
static IDataObjectVtbl g_mdo_vtbl = {
    mdo_qi, mdo_addref, mdo_release, mdo_getdata, mdo_getdatahere, mdo_qgd,
    mdo_gcf, mdo_setdata, mdo_enumfmt, mdo_dadvise, mdo_dunadvise, mdo_enumdadvise
};

typedef struct {
    IOleCache2 *cache;
    IDataObject *dobj;
} UpdateCtx;

static void call_update_cache(void *p)
{
    UpdateCtx *c = (UpdateCtx *)p;
    c->cache->lpVtbl->UpdateCache(c->cache, c->dobj, UPDFCACHE_ALL, NULL);
}

static void test_datacache_unwind(void)
{
    IOleCache2 *cache = NULL;
    HRESULT hr = CreateDataCache(NULL, &CLSID_NULL, &IID_IOleCache2, (void **)&cache);
    CHECK(hr == S_OK && cache != NULL, "CreateDataCache hr=%#lx", (unsigned long)hr);
    if (!cache) return;

    volatile LONG hits = 0;
    TrackUnk u[3];
    CLIPFORMAT cfs[3] = { CF_TEXT, CF_UNICODETEXT, CF_OEMTEXT };
    for (int i = 0; i < 3; i++) {
        u[i].lpVtbl = &g_tu_vtbl;
        u[i].refs = 1;
        /* Last pushed drop is drained first (pop_back); throw on index 2 so 1 and 0 MUST still be drained via retry! */
        u[i].throw_on_release = (i == 2) ? 1 : 0;
        u[i].release_hits = &hits;

        FORMATETC fmt = { cfs[i], NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };
        DWORD conn = 0;
        hr = cache->lpVtbl->Cache(cache, &fmt, 0, &conn);
        CHECK(SUCCEEDED(hr), "IOleCache::Cache[%d] hr=%#lx", i, (unsigned long)hr);

        HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, 16);
        STGMEDIUM med;
        memset(&med, 0, sizeof(med));
        med.tymed = TYMED_HGLOBAL;
        med.hGlobal = hg;
        med.pUnkForRelease = (IUnknown *)&u[i];
        hr = cache->lpVtbl->SetData(cache, &fmt, &med, TRUE);
        CHECK(hr == S_OK, "IOleCache::SetData[%d] hr=%#lx", i, (unsigned long)hr);
    }

    MiniDataObj dobj = { &g_mdo_vtbl, 1 };
    UpdateCtx uc = { cache, (IDataObject *)&dobj };
    int unwound = run_expect_unwind(0xE0870007u, call_update_cache, &uc);
    CHECK(unwound == 1, "DataCache::UpdateCache SEH unwind expected");
    CHECK(hits == 3, "H87-DLK-07 all 3 MedBox drops drained across SEH unwind (got %ld)", (long)hits);
    cache->lpVtbl->Release(cache);
}

/* ---------------- H87-DLK-11: ImageListComImpl SEH unwind ---------------- */
static const GUID kIID_IImageList2 = { 0x192b9d83, 0x50fc, 0x457b, { 0x90, 0xa0, 0x2b, 0x82, 0xa8, 0xb5, 0xda, 0xe1 } };

typedef struct IImageList2MinVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void *pad_il1[34]; /* IImageList slots 3..36 */
    void *pad_il2[6];  /* IImageList2 slots 37..42 (Resize..ReplaceFromImageList? Let's verify via SetCallback slot!) */
} IImageList2MinVtbl;

typedef struct {
    IUnknownVtbl *lpVtbl;
    LONG refs;
    volatile LONG *hits;
} ThrowCb;

static ULONG WINAPI tcb_release(IUnknown *s)
{
    ThrowCb *t = (ThrowCb *)s;
    LONG r = InterlockedDecrement(&t->refs);
    if (r == 0) {
        if (t->hits) InterlockedIncrement(t->hits);
        RaiseException(0xE0870011u, 0, 0, NULL);
    }
    return (ULONG)r;
}
static IUnknownVtbl g_tcb_vtbl = { tu_qi, tu_addref, tcb_release };

static void call_il_release(void *p)
{
    IUnknown *u = (IUnknown *)p;
    u->lpVtbl->Release(u);
}

static void test_imagelist_unwind(void)
{
    HMODULE hsh = LoadLibraryA("shell32.dll");
    HMODULE hcc = LoadLibraryA("comctl32.dll");
    if (!hsh || !hcc) return;
    typedef HRESULT (WINAPI *shgil_t)(int, REFIID, void **);
    shgil_t pShGetIL = (shgil_t)(void *)GetProcAddress(hsh, "SHGetImageList");
    CHECK(pShGetIL != NULL, "SHGetImageList missing");
    if (!pShGetIL) return;

    /* IImageList::Clone is vtable slot 24 (0:QI,1:AR,2:Rel,3:Add,4:RepIcon,5:SetOvl,6:Rep,7:AddM,8:Draw,9:Rem,10:GetI,11:GetII,12:Copy,13:Merge,14:Clone)
     * Wait: let's count IImageList_u32 exact vtable slots from shell32_ui.cpp!
     * Actually IImageList::Clone returns a fresh owned ImageListComImpl, and IImageList2::SetCallback is slot 39 (let's verify)!
     * Even simpler: call IImageList2::Clone -> SetCallback on the cloned owned ImageListComImpl! */
    IUnknown *sys_il = NULL;
    HRESULT hr = pShGetIL(0 /* SHIL_LARGE */, &kIID_IImageList2, (void **)&sys_il);
    CHECK(hr == S_OK && sys_il != NULL, "SHGetImageList(SHIL_LARGE) hr=%#lx", (unsigned long)hr);
    if (!sys_il) return;

    /* Verify exact vtable slots for Clone (14) and SetCallback:
     * Let's call SetCallback directly via IImageList2 vtable offset:
     * 0:QI 1:AddRef 2:Release 3:Add 4:ReplaceIcon 5:SetOverlayImage 6:Replace 7:AddMasked 8:Draw 9:Remove
     * 10:GetIcon 11:GetImageInfo 12:Copy 13:Merge 14:Clone 15:GetImageRect 16:GetIconSize 17:SetIconSize
     * 18:GetImageCount 19:SetImageCount 20:SetBkColor 21:GetBkColor 22:BeginDrag 23:EndDrag 24:DragEnter
     * 25:DragLeave 26:DragMove 27:SetDragCursorImage 28:DragShowNolock 29:GetDragImage 30:GetItemFlags
     * 31:GetOverlayImage
     * IImageList2: 32:Resize 33:GetOriginalSize 34:SetOriginalSize 35:SetCallback 36:GetCallback */
    typedef HRESULT (WINAPI *clone_fn)(void *, REFIID, void **);
    typedef HRESULT (WINAPI *setcb_fn)(void *, IUnknown *);
    void **vt = *(void ***)sys_il;
    clone_fn pClone = (clone_fn)vt[14];

    volatile LONG cb_hits = 0;
    for (int i = 0; i < 4; i++) {
        IUnknown *cloned = NULL;
        hr = pClone(sys_il, &kIID_IImageList2, (void **)&cloned);
        CHECK(hr == S_OK && cloned != NULL, "IImageList::Clone[%d] hr=%#lx", i, (unsigned long)hr);
        if (!cloned) break;

        ThrowCb cb = { &g_tcb_vtbl, 1, &cb_hits };
        void **cvt = *(void ***)cloned;
        setcb_fn pSetCb = (setcb_fn)cvt[35];
        hr = pSetCb(cloned, (IUnknown *)&cb);
        CHECK(hr == S_OK, "IImageList2::SetCallback[%d] hr=%#lx", i, (unsigned long)hr);
        /* Drop our local ref so ImageListComImpl holds the last ref to cb (refs == 1) */
        InterlockedDecrement(&cb.refs);

        int unwound = run_expect_unwind(0xE0870011u, call_il_release, cloned);
        CHECK(unwound == 1, "H87-DLK-11 ImageListComImpl::Release[%d] unwound", i);
    }
    CHECK(cb_hits == 4, "H87-DLK-11 cb Release invoked 4 times (got %ld)", (long)cb_hits);
    sys_il->lpVtbl->Release(sys_il);
}

/* ---------------- x64 XMM6-15 preservation check ---------------- */
#ifdef __x86_64__
typedef void (*xmm_call_fn)(void *);
static __attribute__((noinline)) int check_xmm6_15(xmm_call_fn fn, void *arg, uint64_t seed)
{
    uint64_t before[20], after[20];
    for (int i = 0; i < 20; i++) before[i] = seed ^ (0xA5A5000011223344ULL + (uint64_t)i * 0x0101010101010101ULL);
    __asm__ volatile(
        "movups 0(%0),   %%xmm6\n\t"
        "movups 16(%0),  %%xmm7\n\t"
        "movups 32(%0),  %%xmm8\n\t"
        "movups 48(%0),  %%xmm9\n\t"
        "movups 64(%0),  %%xmm10\n\t"
        "movups 80(%0),  %%xmm11\n\t"
        "movups 96(%0),  %%xmm12\n\t"
        "movups 112(%0), %%xmm13\n\t"
        "movups 128(%0), %%xmm14\n\t"
        "movups 144(%0), %%xmm15\n\t"
        : : "r"(before) : "xmm6","xmm7","xmm8","xmm9","xmm10","xmm11","xmm12","xmm13","xmm14","xmm15","memory");
    fn(arg);
    __asm__ volatile(
        "movups %%xmm6,  0(%0)\n\t"
        "movups %%xmm7,  16(%0)\n\t"
        "movups %%xmm8,  32(%0)\n\t"
        "movups %%xmm9,  48(%0)\n\t"
        "movups %%xmm10, 64(%0)\n\t"
        "movups %%xmm11, 80(%0)\n\t"
        "movups %%xmm12, 96(%0)\n\t"
        "movups %%xmm13, 112(%0)\n\t"
        "movups %%xmm14, 128(%0)\n\t"
        "movups %%xmm15, 144(%0)\n\t"
        : : "r"(after) : "memory");
    return memcmp(before, after, sizeof(before)) == 0;
}
#endif

typedef struct {
    HRESULT (WINAPI *pvct)(void *, const void *, int, USHORT);
    LONG    (WINAPI *tls_alloc)(ULONG *);
    HANDLE  (WINAPI *cs_owner)(const void *, BOOLEAN);
    LONG    (WINAPI *reg_feat)(void *, void *, ULONG64 *, void **);
    BOOL    (WINAPI *is_inter)(ULONG);
    CRITICAL_SECTION *cs;
} XmmCtx;

static void xmm_exercise(void *p)
{
    XmmCtx *c = (XmmCtx *)p;
    if (c->pvct) {
        PROPVARIANT s, d;
        PropVariantInit(&s); PropVariantInit(&d);
        s.vt = VT_I4; s.lVal = 99;
        c->pvct(&d, &s, 0, VT_UI4);
        PropVariantClear(&d);
    }
    if (c->tls_alloc) {
        ULONG idx = 0xFFFFFFFFu;
        if (c->tls_alloc(&idx) == 0 && idx != 0xFFFFFFFFu) TlsFree(idx);
    }
    if (c->cs_owner) {
        (void)c->cs_owner(c->cs, FALSE);
    }
    if (c->reg_feat) {
        ULONG64 st = 0; void *reg = NULL;
        (void)c->reg_feat(NULL, NULL, &st, &reg);
    }
    if (c->is_inter) {
        (void)c->is_inter(1);
    }
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    PVOID veh = AddVectoredExceptionHandler(1, unwind_veh);
    CHECK(veh != NULL, "AddVectoredExceptionHandler");

    void *ro = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READONLY);
    void *na = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    CHECK(ro != NULL && na != NULL, "VirtualAlloc ro/na");

    HMODULE hOle  = LoadLibraryA("ole32.dll");
    HMODULE hNt   = GetModuleHandleA("ntdll.dll");
    HMODULE hRpc  = LoadLibraryA("rpcrt4.dll");
    HMODULE hWts  = LoadLibraryA("wtsapi32.dll");
    HMODULE hCom  = LoadLibraryA("combase.dll");
    HMODULE hK32  = GetModuleHandleA("kernel32.dll");
    HMODULE hAdv  = LoadLibraryA("advapi32.dll");
    HMODULE hWh   = LoadLibraryA("winhttp.dll");
    HMODULE hDns  = LoadLibraryA("dnsapi.dll");
    HMODULE hSh   = LoadLibraryA("shell32.dll");
    HMODULE hWt   = LoadLibraryA("wintrust.dll");
    HMODULE hUenv = LoadLibraryA("userenv.dll");
    CHECK(hOle && hNt && hRpc && hWts && hCom && hK32 && hAdv && hWh && hDns && hSh && hWt && hUenv,
          "LoadLibrary core DLLs");

    /* 1. H87-AV-01: ole32!PropVariantChangeType @16 + functional conversion + 32-bit flags parity */
    check_pops(hOle, "ole32", "PropVariantChangeType", 16, NULL);
    typedef HRESULT (WINAPI *pvct_t)(void *, const void *, int, USHORT);
    pvct_t pPvct = (pvct_t)(void *)GetProcAddress(hOle, "PropVariantChangeType");
    if (pPvct) {
        PROPVARIANT src, dst;
        PropVariantInit(&src); PropVariantInit(&dst);
        src.vt = VT_I4; src.lVal = 42;
        HRESULT hr = pPvct(&dst, &src, 0, VT_UI4);
        CHECK(hr == S_OK && dst.vt == VT_UI4 && dst.ulVal == 42u, "ole32!PropVariantChangeType I4->UI4 hr=%#lx", (unsigned long)hr);
        PropVariantClear(&dst);

        hr = pPvct(&dst, &src, 0x00010000, VT_I4);
        CHECK(hr == E_INVALIDARG, "ole32!PropVariantChangeType(flags=0x00010000) hr=%#lx", (unsigned long)hr);
        PropVariantClear(&dst);

        src.vt = VT_I4; src.lVal = -7;
        hr = pPvct(&dst, &src, 0, VT_LPWSTR);
        CHECK(hr == S_OK && dst.vt == VT_LPWSTR && dst.pwszVal && wcscmp(dst.pwszVal, L"-7") == 0,
              "ole32!PropVariantChangeType I4->LPWSTR hr=%#lx", (unsigned long)hr);
        PropVariantClear(&dst);
    }

    /* 2. H87-AV-02: exact i386 ESP pop counts for all 72 fixed exports + NdrFullPointer* SDK guard */
    check_pops(hNt, "ntdll", "RtlTlsAlloc", 4, NULL);
    check_pops(hNt, "ntdll", "RtlQueryCriticalSectionOwner", 8, NULL);
    check_pops(hNt, "ntdll", "RtlValidateUserCallTarget", 8, NULL);
    check_pops(hNt, "ntdll", "RtlFirstGroupAffinityEx", 8, NULL);
    check_pops(hNt, "ntdll", "RtlIsSingleGroupAffinityEx", 8, NULL);
    check_pops(hNt, "ntdll", "RtlQueryProcessAvailableCpus", 16, NULL);
    check_pops(hNt, "ntdll", "RtlWerpReportException", 24, NULL);
    check_pops(hNt, "ntdll", "RtlOverwriteFeatureConfigurationBuffer", 16, NULL);
    check_pops(hNt, "ntdll", "RtlQueryAllInternalRuntimeFeatureConfigurations", 20, NULL);
    check_pops(hNt, "ntdll", "RtlGetFeatureToggleConfiguration", 16, NULL);
    check_pops(hNt, "ntdll", "RtlNotifyFeatureToggleUsage", 16, NULL);

    /* SDK/MIDL rpcrt4!NdrFullPointer* remain @12/@16/@16; I_RpcTransServerNewConnection is @4 */
    check_pops(hRpc, "rpcrt4", "NdrFullPointerInsertRefId", 12, NULL);
    check_pops(hRpc, "rpcrt4", "NdrFullPointerQueryPointer", 16, NULL);
    check_pops(hRpc, "rpcrt4", "NdrFullPointerQueryRefId", 16, NULL);
    check_pops(hRpc, "rpcrt4", "I_RpcTransServerNewConnection", 4, NULL);

    check_pops(hWts, "wtsapi32", "IsInteractiveUserSession", 4, NULL);
    check_pops(hCom, "combase", "InternalCoStdMarshalObject", 28, NULL);

    check_pops(hK32, "kernel32", "BasepCheckWinSaferRestrictions", 16, NULL);
    check_pops(hK32, "kernel32", "BasepFinishPackageActivation", 28, NULL);
    check_pops(hK32, "kernel32", "BasepFinishPackageActivationForSxS", 24, NULL);
    check_pops(hK32, "kernel32", "BasepGetPackageActivationTokenForFilePath2", 12, NULL);
    check_pops(hK32, "kernel32", "BasepGetPackageActivationTokenForSxS2", 12, NULL);
    check_pops(hK32, "kernel32", "BasepGetPackageActivationTokenForSxS3", 16, NULL);
    check_pops(hK32, "kernel32", "BasepGetPackagedAppInfoForFile", 16, NULL);
    check_pops(hK32, "kernel32", "BasepQueryModuleChpeSettings", 44, NULL);

    check_pops(hAdv, "advapi32", "LsaSetLocalSystemAccess", 4, NULL);
    check_pops(hAdv, "advapi32", "LsaQueryLocalSystemAccessAll", 4, NULL);

    check_pops(hWh, "winhttp", "WinHttpConnectionOnlySend", 20, NULL);
    check_pops(hWh, "winhttp", "WinHttpConnectionOnlyReceive", 24, NULL);
    check_pops(hWh, "winhttp", "WinHttpRefreshProxySettings", 16, NULL);
    check_pops(hWh, "winhttp", "WinHttpCreateProxyManager", 16, NULL);
    check_pops(hWh, "winhttp", "WinHttpCreateProxyList", 20, NULL);
    check_pops(hWh, "winhttp", "WinHttpCreateProxyResult", 24, NULL);
    check_pops(hWh, "winhttp", "WinHttpResolverGetProxyForUrl", 28, NULL);

    check_pops(hDns, "dnsapi", "DnsStringToAddress", 24, NULL);
    check_pops(hDns, "dnsapi", "DnsIp6AddressToReverseNameW", 20, NULL);
    check_pops(hDns, "dnsapi", "DnsIsFlatRecord", 16, NULL);
    check_pops(hDns, "dnsapi", "Dns_SetRecordsScopeId", 12, NULL);
    check_pops(hDns, "dnsapi", "DnsGetCacheRecords", 12, NULL);
    check_pops(hDns, "dnsapi", "DnsApiOnNetworkChange", 8, NULL);
    check_pops(hDns, "dnsapi", "DnsDeleteSettings", 8, NULL);
    check_pops(hDns, "dnsapi", "DnsGetInterfaceSettingsInProc", 20, NULL);
    check_pops(hDns, "dnsapi", "DnsGetNetworkServers", 24, NULL);
    check_pops(hDns, "dnsapi", "DnsFreeNetworkServers", 8, NULL);
    check_pops(hDns, "dnsapi", "DnsGetWellKnownServers", 16, NULL);
    check_pops(hDns, "dnsapi", "DnsSetWellKnownServerProperty", 12, NULL);
    check_pops(hDns, "dnsapi", "DnsGetProxyInformationEx", 28, NULL);
    check_pops(hDns, "dnsapi", "DnsSetZtSettings", 12, NULL);
    check_pops(hDns, "dnsapi", "DnsGetZtConfig", 12, NULL);
    check_pops(hDns, "dnsapi", "DnsGetZtRules", 24, NULL);
    check_pops(hDns, "dnsapi", "DnsFreeZtRules", 8, NULL);
    check_pops(hDns, "dnsapi", "DnsGetZtClientCertConfig", 16, NULL);
    check_pops(hDns, "dnsapi", "DnsGetZtTrustedCa", 20, NULL);
    check_pops(hDns, "dnsapi", "DnsGetZtTrustedServers", 24, NULL);
    check_pops(hDns, "dnsapi", "DnsFreeZtTrustedServers", 8, NULL);
    check_pops(hDns, "dnsapi", "DnsZtHelperGetSettings", 24, NULL);
    check_pops(hDns, "dnsapi", "DnsZtHelperProcessClientCerts", 8, NULL);
    check_pops(hDns, "dnsapi", "DnsZtNotifyDnscache", 12, NULL);
    check_pops(hDns, "dnsapi", "Dns_CacheServiceInitEx", 12, NULL);
    {
        uintptr_t ni = 0, blob = 0;
        check_pops(hDns, "dnsapi", "NetInfo_BuildEx", 12, &ni);
        if (ni) {
            void (WINAPI *pFreeNi)(void *) = (void *)GetProcAddress(hDns, "NetInfo_Free");
            if (pFreeNi) pFreeNi((void *)ni);
        }
        check_pops(hDns, "dnsapi", "Query_InProcSetCompletion", 4, NULL);
        check_pops(hDns, "dnsapi", "CreateSendBlob", 4, &blob);
        if (blob) {
            void (WINAPI *pDeref)(void *, const char *, int, const char *) = (void *)GetProcAddress(hDns, "DeRefQueryBlobEx");
            if (pDeref) pDeref((void *)blob, NULL, 0, NULL);
        }
    }

    check_pops(hSh, "shell32", "CallFileCopyHook", 32, NULL);
    check_pops(hSh, "shell32", "SHELL32_SHEncryptFile", 16, NULL);
    check_pops(hSh, "shell32", "SHELL32_TryVirtualDiscImageDriveEject", 12, NULL);
    check_pops(hSh, "shell32", "SHELL32_Printjob_GetPidl", 8, NULL);
    check_pops(hSh, "shell32", "SHExecuteErrorMessageBox", 20, NULL);
    check_pops(hSh, "shell32", "SHELL32_SHLaunchPropSheet", 12, NULL);
    check_pops(hSh, "shell32", "SHELL32_IconCacheDestroy", 4, NULL);
    check_pops(hSh, "shell32", "SHELL32_IconCache_RememberRecentlyExtractedIconsW", 20, NULL);
    check_pops(hSh, "shell32", "SHELL32_AddToBackIconTable", 8, NULL);

    check_pops(hWt, "wintrust", "WTLogConfigCiScriptEvent2", 28, NULL);
    check_pops(hWt, "wintrust", "WTLogSmartAppControlDefenderInfo", 12, NULL);
    check_pops(hWt, "wintrust", "WintrustAddProviderToProcess", 4, NULL);
    check_pops(hUenv, "userenv", "LoadProfileExtender", 4, NULL);

    /* 3. ntdll!RtlTlsAlloc functional + probe + LastError preservation */
    typedef LONG (WINAPI *tls_alloc_t)(ULONG *);
    tls_alloc_t pTlsAlloc = (tls_alloc_t)(void *)GetProcAddress(hNt, "RtlTlsAlloc");
    if (pTlsAlloc) {
        SetLastError(0x1357246Au);
        CHECK((ULONG)pTlsAlloc(NULL) == 0xC000000Du, "RtlTlsAlloc(NULL) -> STATUS_INVALID_PARAMETER");
        CHECK((ULONG)pTlsAlloc((ULONG *)ro) == 0xC0000005u, "RtlTlsAlloc(RO) -> STATUS_ACCESS_VIOLATION");
        CHECK((ULONG)pTlsAlloc((ULONG *)na) == 0xC0000005u, "RtlTlsAlloc(NA) -> STATUS_ACCESS_VIOLATION");
        CHECK(GetLastError() == 0x1357246Au, "RtlTlsAlloc error preserved LastError");

        ULONG idx = 0xFFFFFFFFu;
        CHECK(pTlsAlloc(&idx) == 0 && idx != 0xFFFFFFFFu, "RtlTlsAlloc(valid) idx=%lu", (unsigned long)idx);
        CHECK(GetLastError() == 0x1357246Au, "RtlTlsAlloc valid preserved LastError");
        if (idx != 0xFFFFFFFFu) {
            CHECK(TlsSetValue(idx, (void *)(uintptr_t)0xCAFEu), "TlsSetValue");
            CHECK(TlsGetValue(idx) == (void *)(uintptr_t)0xCAFEu, "TlsGetValue");
            CHECK(TlsFree(idx), "TlsFree");
        }
    }

    /* 4. H87-AV-03: RtlQueryCriticalSectionOwner & RtlRegisterFeatureConfigurationChangeNotification */
    typedef HANDLE (WINAPI *cs_owner_t)(const void *, BOOLEAN);
    typedef LONG   (WINAPI *reg_feat_t)(void *, void *, ULONG64 *, void **);
    cs_owner_t pCsOwner = (cs_owner_t)(void *)GetProcAddress(hNt, "RtlQueryCriticalSectionOwner");
    reg_feat_t pRegFeat = (reg_feat_t)(void *)GetProcAddress(hNt, "RtlRegisterFeatureConfigurationChangeNotification");
    CRITICAL_SECTION cs;
    InitializeCriticalSection(&cs);
    if (pCsOwner) {
        CHECK(pCsOwner(NULL, FALSE) == NULL, "RtlQueryCriticalSectionOwner(NULL)");
        CHECK(pCsOwner(na, FALSE) == NULL, "RtlQueryCriticalSectionOwner(PAGE_NOACCESS)");
        CHECK(pCsOwner((const void *)(uintptr_t)0x1234, TRUE) == NULL, "RtlQueryCriticalSectionOwner(0x1234)");
        EnterCriticalSection(&cs);
        HANDLE ow = pCsOwner(&cs, FALSE);
        CHECK(ow == (HANDLE)(uintptr_t)GetCurrentThreadId(), "RtlQueryCriticalSectionOwner(held)=%p want=%p",
              ow, (void *)(uintptr_t)GetCurrentThreadId());
        LeaveCriticalSection(&cs);
    }
    if (pRegFeat) {
        void *reg = (void *)(uintptr_t)0xDEADu;
        CHECK((ULONG)pRegFeat(NULL, NULL, (ULONG64 *)ro, &reg) == 0xC0000005u && reg == (void *)(uintptr_t)0xDEADu,
              "RtlRegisterFeatureConfigurationChangeNotification(RO stamp)");
        CHECK((ULONG)pRegFeat(NULL, NULL, (ULONG64 *)na, &reg) == 0xC0000005u && reg == (void *)(uintptr_t)0xDEADu,
              "RtlRegisterFeatureConfigurationChangeNotification(NA stamp)");
        ULONG64 st = 0x5555ULL;
        reg = NULL;
        CHECK(pRegFeat(NULL, NULL, &st, &reg) == 0 && reg != NULL, "RtlRegisterFeatureConfigurationChangeNotification(valid)");
        reg = NULL;
        CHECK(pRegFeat(NULL, NULL, NULL, &reg) == 0 && reg != NULL, "RtlRegisterFeatureConfigurationChangeNotification(NULL stamp)");
    }

    /* 5. wtsapi32!IsInteractiveUserSession direct BOOL return */
    typedef BOOL (WINAPI *is_inter_t)(ULONG);
    is_inter_t pIsInter = (is_inter_t)(void *)GetProcAddress(hWts, "IsInteractiveUserSession");
    if (pIsInter) {
        CHECK(pIsInter(1) == TRUE, "IsInteractiveUserSession(1) == TRUE");
        CHECK(pIsInter(0) == FALSE, "IsInteractiveUserSession(0) == FALSE");
        CHECK(pIsInter(2) == FALSE, "IsInteractiveUserSession(2) == FALSE");
    }

    /* 6. H87-AV-07: rpcrt4!NdrFullPointerQuery{Pointer,RefId} fault-safe pokes */
    {
        typedef void *(WINAPI *init_t)(ULONG, int);
        typedef void  (WINAPI *free_t)(void *);
        typedef int   (WINAPI *qp_t)(void *, void *, unsigned char, ULONG *);
        typedef int   (WINAPI *qr_t)(void *, ULONG, unsigned char, void **);
        init_t pInit = (init_t)(void *)GetProcAddress(hRpc, "NdrFullPointerXlatInit");
        free_t pFree = (free_t)(void *)GetProcAddress(hRpc, "NdrFullPointerXlatFree");
        qp_t   pQP   = (qp_t)(void *)GetProcAddress(hRpc, "NdrFullPointerQueryPointer");
        qr_t   pQR   = (qr_t)(void *)GetProcAddress(hRpc, "NdrFullPointerQueryRefId");
        if (pInit && pFree && pQP && pQR) {
            void *xt = pInit(4, 0);
            CHECK(xt != NULL, "NdrFullPointerXlatInit");
            if (xt) {
                int dummy = 7;
                ULONG rid = 0;
                void *pout = NULL;
                CHECK(pQP(xt, &dummy, 1, (ULONG *)ro) == 1, "NdrFullPointerQueryPointer(RO)");
                CHECK(pQP(xt, &dummy, 1, (ULONG *)na) == 1, "NdrFullPointerQueryPointer(NA)");
                CHECK(pQP(xt, &dummy, 1, &rid) == 0 && rid == 1, "NdrFullPointerQueryPointer(valid) rid=%lu", (unsigned long)rid);
                CHECK(pQR(xt, rid, 2, (void **)ro) == 1, "NdrFullPointerQueryRefId(RO)");
                CHECK(pQR(xt, rid, 2, (void **)na) == 1, "NdrFullPointerQueryRefId(NA)");
                CHECK(pQR(xt, rid, 2, &pout) == 0 && pout == &dummy, "NdrFullPointerQueryRefId(valid)");
                pFree(xt);
            }
        }
    }

    /* 7. H87-DLK-07 & H87-DLK-11: SEH unwind drain & detach-before-delete */
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    test_datacache_unwind();
    test_imagelist_unwind();
    CoUninitialize();

    /* 8. x64 XMM6-15 preservation */
#ifdef __x86_64__
    {
        XmmCtx xctx = { pPvct, pTlsAlloc, pCsOwner, pRegFeat, pIsInter, &cs };
        CHECK(check_xmm6_15(xmm_exercise, &xctx, 0x8701ULL), "x64 XMM6-15 preserved across modified exports");
    }
#endif

    DeleteCriticalSection(&cs);
    if (ro) VirtualFree(ro, 0, MEM_RELEASE);
    if (na) VirtualFree(na, 0, MEM_RELEASE);
    if (veh) RemoveVectoredExceptionHandler(veh);

    if (g_fails) {
        printf("TEST_H87_P0_ABI1_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_H87_P0_ABI1_1440 OK\n");
    return 0;
}
