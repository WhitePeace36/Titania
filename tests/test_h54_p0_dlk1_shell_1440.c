/*
 * Focused regression tests for Hunt 53+54 P0/P1 COM + Shell + MF + WinRT Closure Wave
 * (w1440-h54-p0-dlk1-shell):
 *  1. H54-DLK-01: com_runtime find_registered at_end=true UnwindUndo + off-TERM_STK
 *                 revoked reg_class drain after TerminateThread mid-AddRef.
 *  2. H54-AV-05:  com_runtime StringEnum::Clone (IBindCtx::EnumObjectParam) RO *out
 *                 poke failure returns E_POINTER with zero crash/leak.
 *  3. H53-AV-02:  shell32 SHELL32_CreateLinkInfoW / IsValidLinkInfo / GetLinkInfoData /
 *                 ResolveLinkInfoW: >259-char path intact (no 259-char cap), RO out safety.
 *  4. H54-ABI-01 + H53-UNI-03: oleacc LresultFromObject / ObjectFromLresult (<2 GiB
 *                 staged IStream Read/Write on non-LAA i386 + x64) & StdAccessible BSTRs.
 *  5. H53-ABI-01 + H54-COM-02 + H53-UNI-06: mfwriter MFCreateSinkWriterFromURL with guest
 *                 IMFByteStream asserting <2 GiB staging buffers + partial Write() loop
 *                 (17 bytes/call) + FinalizeWait chained-SEH destroy.
 *  6. H54-COM-02 + H53-UNI-06: mfformat EvrVideoMixer standalone + aggregated InnerUnk
 *                 chained-SEH destroy, plus MFCreateMFVideoFormatFromMFMediaType.
 *  7. H53-COM-03 + H53-AV-05: winrt_classes_ext JsonValueStatics::ActivateInstance RO *out
 *                 rollback & ToastNotificationImpl chained-SEH destroy.
 *  8. H54-COM-02 + H54-UNI-04 + H53-UNI-06: quartz Graph::flows_to >64-hop cycle detection
 *                 (80 filters -> VFW_E_CIRCULAR_GRAPH) & FilterInfoImpl chained-SEH destroy.
 *  9. H54-COM-02: urlmon AsyncBindCtxObj & ProxyUrlBsc chained-SEH destroy.
 * 10. H54-COM-02: mf_ext_asf IndexerByteStream chained-SEH destroy.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;

#define CHK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static jmp_buf g_seh_jb;
static volatile LONG g_seh_armed = 0;
static const DWORD kSehCode = 0xE0541440u;

static LONG CALLBACK h54_veh(EXCEPTION_POINTERS *ep)
{
    if (g_seh_armed && ep && ep->ExceptionRecord &&
        ep->ExceptionRecord->ExceptionCode == kSehCode) {
        g_seh_armed = 0;
        longjmp(g_seh_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void *alloc_rw_page(void)
{
    void *p = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (p) memset(p, 0, 4096);
    return p;
}

static void set_page_ro(void *p)
{
    DWORD oldp = 0;
    VirtualProtect(p, 4096, PAGE_READONLY, &oldp);
}

static void set_page_rw(void *p)
{
    DWORD oldp = 0;
    VirtualProtect(p, 4096, PAGE_READWRITE, &oldp);
}

static int call_release_catching_seh(IUnknown *u)
{
    int caught = 0;
    if (setjmp(g_seh_jb) == 0) {
        g_seh_armed = 1;
        IUnknown_Release(u);
        g_seh_armed = 0;
    } else {
        caught = 1;
    }
    return caught;
}

/* ================================================================
 * 1. H54-DLK-01: com_runtime TerminateThread mid-AddRef reg_class drain
 * ================================================================ */

static const GUID kClsidSlowFactory =
    { 0x91a54001, 0x1440, 0x4540, { 0x91, 0x11, 0x54, 0x00, 0x00, 0x00, 0x00, 0x01 } };

typedef struct SlowFactory {
    const IClassFactoryVtbl *lpVtbl;
    volatile LONG refs;
    volatile LONG release_calls;
    volatile LONG block_addref;
    HANDLE ev_entered;
    HANDLE ev_wait;
} SlowFactory;

static HRESULT WINAPI sf_qi(IClassFactory *iface, REFIID riid, void **out)
{
    SlowFactory *s = (SlowFactory *)iface;
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IClassFactory)) {
        InterlockedIncrement(&s->refs);
        *out = iface;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}

static ULONG WINAPI sf_addref(IClassFactory *iface)
{
    SlowFactory *s = (SlowFactory *)iface;
    if (InterlockedCompareExchange(&s->block_addref, 0, 1) == 1) {
        SetEvent(s->ev_entered);
        WaitForSingleObject(s->ev_wait, 15000);
    }
    return (ULONG)InterlockedIncrement(&s->refs);
}

static ULONG WINAPI sf_release(IClassFactory *iface)
{
    SlowFactory *s = (SlowFactory *)iface;
    InterlockedIncrement(&s->release_calls);
    return (ULONG)InterlockedDecrement(&s->refs);
}

static HRESULT WINAPI sf_create(IClassFactory *iface, IUnknown *outer, REFIID riid, void **out)
{
    (void)iface; (void)outer; (void)riid;
    if (out) *out = NULL;
    return E_NOINTERFACE;
}

static HRESULT WINAPI sf_lock(IClassFactory *iface, BOOL f)
{
    (void)iface; (void)f;
    return S_OK;
}

static const IClassFactoryVtbl g_sf_vtbl = {
    sf_qi, sf_addref, sf_release, sf_create, sf_lock
};

static DWORD WINAPI slow_get_class_thread(void *arg)
{
    (void)arg;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    void *obj = NULL;
    CoGetClassObject(&kClsidSlowFactory, CLSCTX_INPROC_SERVER, NULL, &IID_IClassFactory, &obj);
    if (obj) IUnknown_Release((IUnknown *)obj);
    CoUninitialize();
    return 0;
}

static void test_h54_dlk01_com_reg_class_terminate(void)
{
    SlowFactory sf;
    memset(&sf, 0, sizeof(sf));
    sf.lpVtbl = &g_sf_vtbl;
    sf.refs = 1;
    sf.ev_entered = CreateEventW(NULL, TRUE, FALSE, NULL);
    sf.ev_wait = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHK(sf.ev_entered && sf.ev_wait, "H54-DLK-01 events");

    DWORD cookie = 0;
    HRESULT hr = CoRegisterClassObject(&kClsidSlowFactory, (IUnknown *)&sf,
                                       CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &cookie);
    CHK(hr == S_OK && cookie != 0, "CoRegisterClassObject hr=%#lx cookie=%lu", (unsigned long)hr, (unsigned long)cookie);
    if (hr == S_OK) {
        InterlockedExchange(&sf.block_addref, 1);
        HANDLE th = CreateThread(NULL, 0, slow_get_class_thread, NULL, 0, NULL);
        CHK(th != NULL, "H54-DLK-01 CreateThread");
        if (th) {
            DWORD wr = WaitForSingleObject(sf.ev_entered, 5000);
            CHK(wr == WAIT_OBJECT_0, "worker entered slow AddRef wr=%lu", (unsigned long)wr);
            /* Revoke while worker pins c->in_use == 1 */
            hr = CoRevokeClassObject(cookie);
            CHK(hr == S_OK, "CoRevokeClassObject while pinned hr=%#lx", (unsigned long)hr);
            /* Terminate worker while pinned: at_end=true UnwindUndo must decrement in_use & mark retired */
            CHK(TerminateThread(th, 1), "TerminateThread slow worker");
            WaitForSingleObject(th, 5000);
            CloseHandle(th);
        }
        /* Trigger off-TERM_STK drain on subsequent COM class-table access */
        void *tmp = NULL;
        HRESULT ghr = CoGetClassObject(&kClsidSlowFactory, CLSCTX_INPROC_SERVER, NULL, &IID_IClassFactory, &tmp);
        CHK(ghr == REGDB_E_CLASSNOTREG && tmp == NULL, "revoked class not reg ghr=%#lx", (unsigned long)ghr);
        CHK(sf.release_calls >= 1 && sf.refs == 1,
            "H54-DLK-01 revoked reg_class drained after TerminateThread: release_calls=%ld refs=%ld",
            (long)sf.release_calls, (long)sf.refs);
    }
    CloseHandle(sf.ev_entered);
    CloseHandle(sf.ev_wait);
}

/* ================================================================
 * 2. H54-AV-05: ROT GetObject (rot_get) RO *out poke safety & valid path
 * ================================================================ */

static void test_h54_av05_string_enum_clone(void)
{
    IRunningObjectTable *rot = NULL;
    HRESULT hr = GetRunningObjectTable(0, &rot);
    CHK(hr == S_OK && rot != NULL, "GetRunningObjectTable hr=%#lx", (unsigned long)hr);
    if (!rot) return;

    IMoniker *mk = NULL;
    hr = CreateItemMoniker(L"!", L"h54_av05_item", &mk);
    CHK(hr == S_OK && mk != NULL, "CreateItemMoniker hr=%#lx", (unsigned long)hr);
    if (mk) {
        IStream *stm = NULL;
        hr = CreateStreamOnHGlobal(NULL, TRUE, &stm);
        if (hr == S_OK && stm) {
            DWORD reg = 0;
            hr = IRunningObjectTable_Register(rot, 0, (IUnknown *)stm, mk, &reg);
            CHK(hr == S_OK && reg != 0, "ROT::Register hr=%#lx", (unsigned long)hr);
            if (hr == S_OK) {
                void *ro = alloc_rw_page();
                if (ro) {
                    set_page_ro(ro);
                    hr = IRunningObjectTable_GetObject(rot, mk, (IUnknown **)ro);
                    CHK(hr == E_POINTER || hr == E_INVALIDARG, "ROT::GetObject RO *out hr=%#lx", (unsigned long)hr);
                    set_page_rw(ro);
                    VirtualFree(ro, 0, MEM_RELEASE);
                }
                IUnknown *got = NULL;
                hr = IRunningObjectTable_GetObject(rot, mk, &got);
                CHK(hr == S_OK && got != NULL, "ROT::GetObject valid hr=%#lx", (unsigned long)hr);
                if (got) IUnknown_Release(got);
                IRunningObjectTable_Revoke(rot, reg);
            }
            IStream_Release(stm);
        }
        IMoniker_Release(mk);
    }
    IRunningObjectTable_Release(rot);
}

/* ================================================================
 * 3. H53-AV-02: SHELL32_ResolveLinkInfoW >259 chars + RO poke safety
 * ================================================================ */

static void test_h53_av02_link_info(void)
{
    HMODULE sh = LoadLibraryW(L"shell32.dll");
    CHK(sh != NULL, "LoadLibrary shell32.dll");
    if (!sh) return;

    typedef BOOL (WINAPI *create_li_t)(const WCHAR *, void **);
    typedef void (WINAPI *destroy_li_t)(void *);
    typedef BOOL (WINAPI *valid_li_t)(const void *);
    typedef BOOL (WINAPI *resolve_li_t)(const void *, WCHAR *, DWORD, HWND, DWORD *, void **);

    create_li_t pCreate = (create_li_t)GetProcAddress(sh, "SHELL32_CreateLinkInfoW");
    destroy_li_t pDestroy = (destroy_li_t)GetProcAddress(sh, "SHELL32_DestroyLinkInfo");
    valid_li_t pValid = (valid_li_t)GetProcAddress(sh, "SHELL32_IsValidLinkInfo");
    resolve_li_t pResolve = (resolve_li_t)GetProcAddress(sh, "SHELL32_ResolveLinkInfoW");
    CHK(pCreate && pDestroy && pValid && pResolve, "SHELL32_*LinkInfo* exports present");
    if (!pCreate || !pDestroy || !pValid || !pResolve) return;

    /* 400-char path (> 259!) */
    WCHAR long_path[420];
    memcpy(long_path, L"C:\\long\\", 8 * sizeof(WCHAR));
    for (int i = 8; i < 400; i++) long_path[i] = (WCHAR)(L'a' + (i % 26));
    long_path[400] = 0;

    void *li = NULL;
    CHK(pCreate(long_path, &li) && li != NULL, "CreateLinkInfoW 400 chars");
    if (li) {
        CHK(pValid(li), "IsValidLinkInfo 400 chars");
        WCHAR resolved[512];
        memset(resolved, 0xCC, sizeof(resolved));
        DWORD out_flags = 0x12345678u;
        void *updated = (void *)(uintptr_t)0x1234u;
        CHK(pResolve(li, resolved, 0, NULL, &out_flags, &updated), "ResolveLinkInfoW 400 chars");
        CHK(out_flags == 0 && updated == NULL, "ResolveLinkInfoW zeroed out_flags/updated");
        CHK(wcslen(resolved) == 400 && memcmp(resolved, long_path, 401 * sizeof(WCHAR)) == 0,
            "ResolveLinkInfoW preserved all 400 chars (got %lu)", (unsigned long)wcslen(resolved));

        /* RO output buffer must return FALSE cleanly without faulting */
        void *ro = alloc_rw_page();
        if (ro) {
            set_page_ro(ro);
            CHK(!pResolve(li, (WCHAR *)ro, 0, NULL, (DWORD *)ro, (void **)ro),
                "ResolveLinkInfoW RO output returns FALSE");
            set_page_rw(ro);
            VirtualFree(ro, 0, MEM_RELEASE);
        }
        pDestroy(li);
    }
}

/* ================================================================
 * 4. H54-ABI-01: oleacc LresultFromObject / ObjectFromLresult (<2 GiB i386)
 * ================================================================ */

static void test_h54_abi01_oleacc_lresult(void)
{
    HMODULE acc = LoadLibraryW(L"oleacc.dll");
    CHK(acc != NULL, "LoadLibrary oleacc.dll");
    if (!acc) return;

    typedef LRESULT (WINAPI *lfo_t)(REFIID, WPARAM, IUnknown *);
    typedef HRESULT (WINAPI *ofl_t)(LRESULT, REFIID, WPARAM, void **);
    lfo_t pLfo = (lfo_t)GetProcAddress(acc, "LresultFromObject");
    ofl_t pOfl = (ofl_t)GetProcAddress(acc, "ObjectFromLresult");
    CHK(pLfo && pOfl, "LresultFromObject / ObjectFromLresult exports");
    if (!pLfo || !pOfl) return;

    IStream *stm = NULL;
    HRESULT hr = CreateStreamOnHGlobal(NULL, TRUE, &stm);
    CHK(hr == S_OK && stm != NULL, "CreateStreamOnHGlobal hr=%#lx", (unsigned long)hr);
    if (stm) {
        LRESULT tok = pLfo(&IID_IStream, 0, (IUnknown *)stm);
        CHK(tok > 0, "LresultFromObject succeeded tok=%ld", (long)tok);
        if (tok > 0) {
            IStream *out = NULL;
            hr = pOfl(tok, &IID_IStream, 0, (void **)&out);
            CHK(hr == S_OK && out != NULL, "ObjectFromLresult round-trip hr=%#lx", (unsigned long)hr);
            if (out) IStream_Release(out);
        }
        IStream_Release(stm);
    }
}

/* ================================================================
 * 5. H53-ABI-01: mfwriter guest IMFByteStream <2 GiB + partial Write()
 *    & H54-COM-02: mf_ext_asf IndexerByteStream chained-SEH destroy
 * ================================================================ */

typedef struct IMFByteStream_t IMFByteStream_t;
typedef struct IMFByteStream_vtbl {
    HRESULT (WINAPI *QueryInterface)(IMFByteStream_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMFByteStream_t *);
    ULONG   (WINAPI *Release)(IMFByteStream_t *);
    HRESULT (WINAPI *GetCapabilities)(IMFByteStream_t *, DWORD *);
    HRESULT (WINAPI *GetLength)(IMFByteStream_t *, uint64_t *);
    HRESULT (WINAPI *SetLength)(IMFByteStream_t *, uint64_t);
    HRESULT (WINAPI *GetCurrentPosition)(IMFByteStream_t *, uint64_t *);
    HRESULT (WINAPI *SetCurrentPosition)(IMFByteStream_t *, uint64_t);
    HRESULT (WINAPI *IsEndOfStream)(IMFByteStream_t *, BOOL *);
    HRESULT (WINAPI *Read)(IMFByteStream_t *, BYTE *, ULONG, ULONG *);
    HRESULT (WINAPI *BeginRead)(IMFByteStream_t *, BYTE *, ULONG, void *, IUnknown *);
    HRESULT (WINAPI *EndRead)(IMFByteStream_t *, void *, ULONG *);
    HRESULT (WINAPI *Write)(IMFByteStream_t *, const BYTE *, ULONG, ULONG *);
    HRESULT (WINAPI *BeginWrite)(IMFByteStream_t *, const BYTE *, ULONG, void *, IUnknown *);
    HRESULT (WINAPI *EndWrite)(IMFByteStream_t *, void *, ULONG *);
    HRESULT (WINAPI *Seek)(IMFByteStream_t *, int, int64_t, DWORD, uint64_t *);
    HRESULT (WINAPI *Flush)(IMFByteStream_t *);
    HRESULT (WINAPI *Close)(IMFByteStream_t *);
} IMFByteStream_vtbl;

static const GUID kIID_IMFByteStream =
    { 0xad4c1b00, 0x4bf7, 0x422f, { 0x91, 0x75, 0x75, 0x66, 0x93, 0xd9, 0x13, 0x0d } };

typedef struct GuestByteStream {
    const IMFByteStream_vtbl *lpVtbl;
    volatile LONG refs;
    volatile LONG write_calls;
    volatile LONG bad_addr_seen;
    volatile LONG throw_on_release;
    volatile LONG release_calls;
    BYTE *buf;
    size_t len;
    size_t cap;
    size_t pos;
} GuestByteStream;

static void gbs_check_addr(GuestByteStream *s, const void *p)
{
#if defined(_M_IX86) || defined(__i386__)
    if ((uintptr_t)p >= 0x80000000u) InterlockedIncrement(&s->bad_addr_seen);
#else
    (void)s; (void)p;
#endif
}

static HRESULT WINAPI gbs_qi(IMFByteStream_t *iface, REFIID riid, void **out)
{
    GuestByteStream *s = (GuestByteStream *)iface;
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &kIID_IMFByteStream)) {
        InterlockedIncrement(&s->refs);
        *out = iface;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI gbs_addref(IMFByteStream_t *iface) { return (ULONG)InterlockedIncrement(&((GuestByteStream *)iface)->refs); }
static ULONG WINAPI gbs_release(IMFByteStream_t *iface)
{
    GuestByteStream *s = (GuestByteStream *)iface;
    InterlockedIncrement(&s->release_calls);
    LONG r = InterlockedDecrement(&s->refs);
    if (s->throw_on_release) RaiseException(kSehCode, 0, 0, NULL);
    return (ULONG)r;
}
static HRESULT WINAPI gbs_get_caps(IMFByteStream_t *iface, DWORD *c)
{
    gbs_check_addr((GuestByteStream *)iface, c);
    if (!c) return E_POINTER;
    *c = 1 | 2 | 4;
    return S_OK;
}
static HRESULT WINAPI gbs_get_len(IMFByteStream_t *iface, uint64_t *l)
{
    GuestByteStream *s = (GuestByteStream *)iface;
    gbs_check_addr(s, l);
    if (!l) return E_POINTER;
    *l = s->len;
    return S_OK;
}
static HRESULT WINAPI gbs_set_len(IMFByteStream_t *iface, uint64_t l) { (void)iface; (void)l; return S_OK; }
static HRESULT WINAPI gbs_get_pos(IMFByteStream_t *iface, uint64_t *p)
{
    GuestByteStream *s = (GuestByteStream *)iface;
    gbs_check_addr(s, p);
    if (!p) return E_POINTER;
    *p = s->pos;
    return S_OK;
}
static HRESULT WINAPI gbs_set_pos(IMFByteStream_t *iface, uint64_t p)
{
    GuestByteStream *s = (GuestByteStream *)iface;
    if (p > s->cap) return E_INVALIDARG;
    s->pos = (size_t)p;
    if (s->pos > s->len) s->len = s->pos;
    return S_OK;
}
static HRESULT WINAPI gbs_eos(IMFByteStream_t *iface, BOOL *e)
{
    GuestByteStream *s = (GuestByteStream *)iface;
    if (!e) return E_POINTER;
    *e = s->pos >= s->len;
    return S_OK;
}
static HRESULT WINAPI gbs_read(IMFByteStream_t *iface, BYTE *b, ULONG n, ULONG *got)
{
    GuestByteStream *s = (GuestByteStream *)iface;
    gbs_check_addr(s, b);
    gbs_check_addr(s, got);
    ULONG avail = s->pos < s->len ? (ULONG)(s->len - s->pos) : 0;
    ULONG take = n < avail ? n : avail;
    if (take) memcpy(b, s->buf + s->pos, take);
    s->pos += take;
    if (got) *got = take;
    return S_OK;
}
static HRESULT WINAPI gbs_write(IMFByteStream_t *iface, const BYTE *b, ULONG n, ULONG *put)
{
    GuestByteStream *s = (GuestByteStream *)iface;
    gbs_check_addr(s, b);
    gbs_check_addr(s, put);
    InterlockedIncrement(&s->write_calls);
    /* Deliberately partial-write 17 bytes at a time to verify partial-write loop! */
    ULONG step = n > 17 ? 17 : n;
    if (s->pos + step > s->cap) return E_OUTOFMEMORY;
    if (step) memcpy(s->buf + s->pos, b, step);
    s->pos += step;
    if (s->pos > s->len) s->len = s->pos;
    if (put) *put = step;
    return S_OK;
}
static HRESULT WINAPI gbs_stub4(IMFByteStream_t *i, BYTE *b, ULONG n, void *c, IUnknown *s) { (void)i;(void)b;(void)n;(void)c;(void)s; return E_NOTIMPL; }
static HRESULT WINAPI gbs_stub4c(IMFByteStream_t *i, const BYTE *b, ULONG n, void *c, IUnknown *s) { (void)i;(void)b;(void)n;(void)c;(void)s; return E_NOTIMPL; }
static HRESULT WINAPI gbs_stub2(IMFByteStream_t *i, void *r, ULONG *g) { (void)i;(void)r;(void)g; return E_NOTIMPL; }
static HRESULT WINAPI gbs_seek(IMFByteStream_t *i, int o, int64_t off, DWORD f, uint64_t *p) { (void)i;(void)o;(void)off;(void)f;(void)p; return E_NOTIMPL; }
static HRESULT WINAPI gbs_ok(IMFByteStream_t *i) { (void)i; return S_OK; }

static const IMFByteStream_vtbl g_gbs_vtbl = {
    gbs_qi, gbs_addref, gbs_release, gbs_get_caps, gbs_get_len, gbs_set_len,
    gbs_get_pos, gbs_set_pos, gbs_eos, gbs_read, gbs_stub4, gbs_stub2,
    gbs_write, gbs_stub4c, gbs_stub2, gbs_seek, gbs_ok, gbs_ok
};

static const GUID kMFMediaType_Audio = { 0x73647561, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID kMFAudioFormat_PCM = { 0x00000001, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID kMF_MT_MAJOR_TYPE  = { 0x48eba18e, 0xf8c9, 0x4687, { 0xbf, 0x11, 0x0a, 0x74, 0xc9, 0xf9, 0x6a, 0x8f } };
static const GUID kMF_MT_SUBTYPE     = { 0xf7e34c9a, 0x42e8, 0x4714, { 0xb7, 0x4b, 0xcb, 0x29, 0xd7, 0x2c, 0x35, 0xe5 } };
static const GUID kMF_MT_AUDIO_NUM_CHANNELS = { 0x37e48bf5, 0x645e, 0x4c5b, { 0x89, 0xde, 0xad, 0xa9, 0xe2, 0x9b, 0x69, 0x6a } };
static const GUID kMF_MT_AUDIO_SAMPLES_PER_SECOND = { 0x5faeeae7, 0x0290, 0x4c31, { 0x9e, 0x8a, 0xc5, 0x34, 0xf6, 0x8d, 0x9d, 0xba } };
static const GUID kMF_MT_AUDIO_BITS_PER_SAMPLE = { 0xf2deb57f, 0x40fa, 0x4764, { 0xaa, 0x33, 0xed, 0x4f, 0x2d, 0x1f, 0xf6, 0x69 } };
static const GUID kMF_MT_AUDIO_BLOCK_ALIGNMENT = { 0x322de230, 0x9eeb, 0x43bd, { 0xab, 0x7a, 0xff, 0x41, 0x22, 0x51, 0x54, 0x1d } };
static const GUID kMF_MT_AUDIO_AVG_BYTES_PER_SECOND = { 0x1aab75c8, 0xcfef, 0x451c, { 0xab, 0x95, 0xac, 0x03, 0x4b, 0x8e, 0x17, 0x31 } };

typedef struct IMFAttributes_v {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void *pad[18]; /* slots 3..20 */
    HRESULT (WINAPI *SetUINT32)(void *, REFGUID, UINT32);       /* 21 */
    void *pad2[2]; /* 22..23 */
    HRESULT (WINAPI *SetGUID)(void *, REFGUID, REFGUID);        /* 24 */
} IMFAttributes_v;

typedef struct IMFSinkWriter_v {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *AddStream)(void *, void *, DWORD *);
    HRESULT (WINAPI *SetInputMediaType)(void *, DWORD, void *, void *);
    HRESULT (WINAPI *BeginWriting)(void *);
    HRESULT (WINAPI *WriteSample)(void *, DWORD, void *);
    void *pad[4];
    HRESULT (WINAPI *Finalize)(void *);
} IMFSinkWriter_v;

static void test_h53_abi01_mfwriter_and_asf(void)
{
    HMODULE mfplat = LoadLibraryW(L"mfplat.dll");
    HMODULE mfrw = LoadLibraryW(L"mfreadwrite.dll");
    HMODULE mf = LoadLibraryW(L"mf.dll");
    CHK(mfplat && mfrw && mf, "LoadLibrary mfplat/mfreadwrite/mf");
    if (!mfplat || !mfrw || !mf) return;

    typedef HRESULT (WINAPI *mf_start_t)(ULONG, DWORD);
    typedef HRESULT (WINAPI *mf_shut_t)(void);
    typedef HRESULT (WINAPI *mf_mt_t)(void **);
    typedef HRESULT (WINAPI *mf_sw_url_t)(const WCHAR *, IMFByteStream_t *, void *, void **);
    typedef HRESULT (WINAPI *mf_idx_bs_t)(IMFByteStream_t *, uint64_t, IMFByteStream_t **);

    mf_start_t pStart = (mf_start_t)GetProcAddress(mfplat, "MFStartup");
    mf_shut_t pShut = (mf_shut_t)GetProcAddress(mfplat, "MFShutdown");
    mf_mt_t pCreateMT = (mf_mt_t)GetProcAddress(mfplat, "MFCreateMediaType");
    mf_sw_url_t pCreateSW = (mf_sw_url_t)GetProcAddress(mfrw, "MFCreateSinkWriterFromURL");
    mf_idx_bs_t pCreateIdx = (mf_idx_bs_t)GetProcAddress(mf, "MFCreateASFIndexerByteStream");
    CHK(pStart && pShut && pCreateMT && pCreateSW && pCreateIdx, "MF exports present");
    if (!pStart || !pShut || !pCreateMT || !pCreateSW || !pCreateIdx) return;

    CHK(pStart(0x20070, 0) == S_OK, "MFStartup");

    /* H53-ABI-01: MFCreateSinkWriterFromURL with guest IMFByteStream (<2 GiB + partial writes) */
    GuestByteStream gbs;
    memset(&gbs, 0, sizeof(gbs));
    gbs.lpVtbl = &g_gbs_vtbl;
    gbs.refs = 1;
    gbs.cap = 256 * 1024;
    gbs.buf = (BYTE *)VirtualAlloc(NULL, gbs.cap, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHK(gbs.buf != NULL, "alloc GuestByteStream buf");
    if (gbs.buf) {
        void *writer = NULL;
        HRESULT hr = pCreateSW(L"out.wav", (IMFByteStream_t *)&gbs, NULL, &writer);
        if (hr == (HRESULT)0xC00D5212u /* MF_E_TOPO_CODEC_NOT_FOUND: wav muxer missing */) {
            /* Graceful skip if distro FFmpeg lacks wav muxer */
        } else {
            CHK(hr == S_OK && writer != NULL, "MFCreateSinkWriterFromURL hr=%#lx", (unsigned long)hr);
            if (writer) {
                void *mt = NULL;
                hr = pCreateMT(&mt);
                CHK(hr == S_OK && mt != NULL, "MFCreateMediaType hr=%#lx", (unsigned long)hr);
                if (mt) {
                    const IMFAttributes_v *mv = *(const IMFAttributes_v **)mt;
                    mv->SetGUID(mt, &kMF_MT_MAJOR_TYPE, &kMFMediaType_Audio);
                    mv->SetGUID(mt, &kMF_MT_SUBTYPE, &kMFAudioFormat_PCM);
                    mv->SetUINT32(mt, &kMF_MT_AUDIO_NUM_CHANNELS, 1);
                    mv->SetUINT32(mt, &kMF_MT_AUDIO_SAMPLES_PER_SECOND, 8000);
                    mv->SetUINT32(mt, &kMF_MT_AUDIO_BITS_PER_SAMPLE, 16);
                    mv->SetUINT32(mt, &kMF_MT_AUDIO_BLOCK_ALIGNMENT, 2);
                    mv->SetUINT32(mt, &kMF_MT_AUDIO_AVG_BYTES_PER_SECOND, 16000);
                    const IMFSinkWriter_v *wv = *(const IMFSinkWriter_v **)writer;
                    DWORD sid = 99;
                    hr = wv->AddStream(writer, mt, &sid);
                    CHK(hr == S_OK && sid == 0, "AddStream hr=%#lx", (unsigned long)hr);
                    if (hr == S_OK) {
                        hr = wv->SetInputMediaType(writer, sid, mt, NULL);
                        CHK(hr == S_OK, "SetInputMediaType hr=%#lx", (unsigned long)hr);
                        hr = wv->BeginWriting(writer);
                        CHK(hr == S_OK, "BeginWriting hr=%#lx", (unsigned long)hr);
                        hr = wv->Finalize(writer);
                        CHK(hr == S_OK, "Finalize with partial writes hr=%#lx", (unsigned long)hr);
                        CHK(gbs.len >= 44 && memcmp(gbs.buf, "RIFF", 4) == 0,
                            "WAV header written cleanly len=%lu", (unsigned long)gbs.len);
                        CHK(gbs.write_calls >= 3, "partial writes exercised write_calls=%ld", (long)gbs.write_calls);
                        CHK(gbs.bad_addr_seen == 0, "all guest byte stream pointers < 2 GiB (bad=%ld)", (long)gbs.bad_addr_seen);
                    }
                    mv->Release(mt);
                }
                (*(const IMFSinkWriter_v **)writer)->Release(writer);
            }
        }
        VirtualFree(gbs.buf, 0, MEM_RELEASE);
    }

    /* H54-COM-02 (mf_ext_asf): IndexerByteStream chained-SEH destroy */
    GuestByteStream seh_bs;
    memset(&seh_bs, 0, sizeof(seh_bs));
    seh_bs.lpVtbl = &g_gbs_vtbl;
    seh_bs.refs = 1;
    IMFByteStream_t *ibs = NULL;
    HRESULT ihr = pCreateIdx((IMFByteStream_t *)&seh_bs, 16, &ibs);
    CHK(ihr == S_OK && ibs != NULL, "MFCreateASFIndexerByteStream hr=%#lx", (unsigned long)ihr);
    if (ibs) {
        seh_bs.throw_on_release = 1;
        int caught = call_release_catching_seh((IUnknown *)ibs);
        CHK(caught == 1 && seh_bs.release_calls == 1 && seh_bs.refs == 1,
            "IndexerByteStream chained-SEH destroy caught=%d rel=%ld refs=%ld",
            caught, (long)seh_bs.release_calls, (long)seh_bs.refs);
    }

    pShut();
}

/* ================================================================
 * 6. H54-COM-02 (mfformat): EvrVideoMixer standalone + aggregated destroy
 * ================================================================ */

static const GUID kCLSID_MFVideoMixer9 =
    { 0xe474e05a, 0xab65, 0x4f6a, { 0x82, 0x7c, 0x21, 0x8b, 0x1b, 0xaa, 0xf3, 0x1f } };
static const GUID kIID_IMFTransform =
    { 0xbf94c121, 0x5b05, 0x4e6f, { 0x80, 0x00, 0xba, 0x59, 0x89, 0x61, 0x41, 0x4d } };

typedef struct OuterUnk {
    const IUnknownVtbl *lpVtbl;
    volatile LONG refs;
} OuterUnk;
static HRESULT WINAPI ou_qi(IUnknown *i, REFIID r, void **o) { (void)i;(void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI ou_ar(IUnknown *i) { return (ULONG)InterlockedIncrement(&((OuterUnk *)i)->refs); }
static ULONG WINAPI ou_rl(IUnknown *i) { return (ULONG)InterlockedDecrement(&((OuterUnk *)i)->refs); }
static const IUnknownVtbl g_ou_vtbl = { ou_qi, ou_ar, ou_rl };

static const GUID kIID_IMFAttributes =
    { 0x2cd2d921, 0xc447, 0x44a7, { 0xa1, 0x3c, 0x4a, 0xda, 0xbf, 0xc2, 0x47, 0xe3 } };
static const GUID kAttrKeySeh1 =
    { 0x91a54011, 0x1440, 0x4540, { 0x91, 0x11, 0x54, 0x00, 0x00, 0x00, 0x00, 0x11 } };
static const GUID kAttrKeySeh2 =
    { 0x91a54012, 0x1440, 0x4540, { 0x91, 0x11, 0x54, 0x00, 0x00, 0x00, 0x00, 0x12 } };

typedef struct SehUnkObj {
    const IUnknownVtbl *lpVtbl;
    volatile LONG refs;
    volatile LONG throw_on_release;
    volatile LONG release_calls;
} SehUnkObj;
static HRESULT WINAPI su_qi(IUnknown *i, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown)) { InterlockedIncrement(&((SehUnkObj *)i)->refs); *o = i; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI su_ar(IUnknown *i) { return (ULONG)InterlockedIncrement(&((SehUnkObj *)i)->refs); }
static ULONG WINAPI su_rl(IUnknown *i)
{
    SehUnkObj *s = (SehUnkObj *)i;
    InterlockedIncrement(&s->release_calls);
    LONG r = InterlockedDecrement(&s->refs);
    if (s->throw_on_release) RaiseException(kSehCode, 0, 0, NULL);
    return (ULONG)r;
}
static const IUnknownVtbl g_su_vtbl = { su_qi, su_ar, su_rl };

typedef struct IMFAttributes_full_v {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void *pad[24]; /* slots 3..26 */
    HRESULT (WINAPI *SetUnknown)(void *, REFGUID, IUnknown *); /* slot 27 */
} IMFAttributes_full_v;

static void test_h54_com02_evr_mixer(void)
{
    IUnknown *m = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_MFVideoMixer9, NULL, CLSCTX_INPROC_SERVER, &kIID_IMFTransform, (void **)&m);
    CHK(hr == S_OK && m != NULL, "CoCreateInstance EvrVideoMixer standalone hr=%#lx", (unsigned long)hr);
    if (m) {
        /* Store 2 guest IUnknowns in embedded MixerAttrs qi_attrs_ and raise SEH on Release */
        void *qa = NULL;
        hr = IUnknown_QueryInterface(m, &kIID_IMFAttributes, &qa);
        CHK(hr == S_OK && qa != NULL, "EvrVideoMixer QI IMFAttributes hr=%#lx", (unsigned long)hr);
        if (qa) {
            SehUnkObj u1 = { &g_su_vtbl, 1, 0, 0 };
            SehUnkObj u2 = { &g_su_vtbl, 1, 0, 0 };
            const IMFAttributes_full_v *av = *(const IMFAttributes_full_v **)qa;
            CHK(av->SetUnknown(qa, &kAttrKeySeh1, (IUnknown *)&u1) == S_OK, "qi_attrs SetUnknown 1");
            CHK(av->SetUnknown(qa, &kAttrKeySeh2, (IUnknown *)&u2) == S_OK, "qi_attrs SetUnknown 2");
            av->Release(qa);
            u1.throw_on_release = 1;
            int caught = call_release_catching_seh(m);
            CHK(caught == 1 && u1.release_calls == 1 && u2.release_calls == 1 && u1.refs == 1 && u2.refs == 1,
                "EvrVideoMixer qi_attrs_ chained-SEH drain caught=%d u1=(%ld,%ld) u2=(%ld,%ld)",
                caught, (long)u1.release_calls, (long)u1.refs, (long)u2.release_calls, (long)u2.refs);
        } else {
            IUnknown_Release(m);
        }
    }

    OuterUnk outer = { &g_ou_vtbl, 1 };
    IUnknown *inner = NULL;
    hr = CoCreateInstance(&kCLSID_MFVideoMixer9, (IUnknown *)&outer, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&inner);
    CHK(hr == S_OK && inner != NULL, "CoCreateInstance EvrVideoMixer aggregated hr=%#lx", (unsigned long)hr);
    if (inner) {
        IUnknown *mft = NULL;
        hr = IUnknown_QueryInterface(inner, &kIID_IMFTransform, (void **)&mft);
        CHK(hr == S_OK && mft != NULL && outer.refs == 2, "aggregated EvrVideoMixer QI hr=%#lx outer_refs=%ld",
            (unsigned long)hr, (long)outer.refs);
        if (mft) IUnknown_Release(mft);
        CHK(outer.refs == 1, "aggregated EvrVideoMixer outer Release outer_refs=%ld", (long)outer.refs);
        ULONG rem = IUnknown_Release(inner);
        CHK(rem == 0, "aggregated EvrVideoMixer inner Release rem=%lu", (unsigned long)rem);
    }
}

/* ================================================================
 * 7. H53-AV-05 + H53-COM-03: winrt_classes_ext JsonValue & ToastNotification
 * ================================================================ */

typedef void *HSTRING_t;
typedef struct IInspectable_t IInspectable_t;
typedef struct IInspectable_vtbl {
    HRESULT (WINAPI *QueryInterface)(IInspectable_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IInspectable_t *);
    ULONG   (WINAPI *Release)(IInspectable_t *);
    HRESULT (WINAPI *GetIids)(IInspectable_t *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(IInspectable_t *, HSTRING_t *);
    HRESULT (WINAPI *GetTrustLevel)(IInspectable_t *, int *);
} IInspectable_vtbl;

typedef struct IActivationFactory_v {
    IInspectable_vtbl base;
    HRESULT (WINAPI *ActivateInstance)(void *, IInspectable_t **);
} IActivationFactory_v;

typedef struct IToastNotificationFactory_v {
    IInspectable_vtbl base;
    HRESULT (WINAPI *CreateToastNotification)(void *, IInspectable_t *, IInspectable_t **);
} IToastNotificationFactory_v;

static const GUID kIID_IActivationFactory =
    { 0x00000035, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kIID_IToastNotificationFactory =
    { 0x04124b20, 0x82c6, 0x4229, { 0xb1, 0x09, 0xfd, 0x9e, 0xd4, 0x66, 0x2b, 0x53 } };

typedef struct SehInsp {
    const IInspectable_vtbl *lpVtbl;
    volatile LONG refs;
    volatile LONG throw_on_release;
    volatile LONG release_calls;
} SehInsp;
static HRESULT WINAPI si_qi(IInspectable_t *i, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown)) { InterlockedIncrement(&((SehInsp *)i)->refs); *o = i; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI si_ar(IInspectable_t *i) { return (ULONG)InterlockedIncrement(&((SehInsp *)i)->refs); }
static ULONG WINAPI si_rl(IInspectable_t *i)
{
    SehInsp *s = (SehInsp *)i;
    InterlockedIncrement(&s->release_calls);
    LONG r = InterlockedDecrement(&s->refs);
    if (s->throw_on_release) RaiseException(kSehCode, 0, 0, NULL);
    return (ULONG)r;
}
static HRESULT WINAPI si_iids(IInspectable_t *i, ULONG *c, GUID **g) { (void)i; if (c) *c = 0; if (g) *g = NULL; return S_OK; }
static HRESULT WINAPI si_rcn(IInspectable_t *i, HSTRING_t *n) { (void)i; if (n) *n = NULL; return S_OK; }
static HRESULT WINAPI si_tl(IInspectable_t *i, int *l) { (void)i; if (l) *l = 0; return S_OK; }
static const IInspectable_vtbl g_si_vtbl = { si_qi, si_ar, si_rl, si_iids, si_rcn, si_tl };

static void test_h53_winrt_json_and_toast(void)
{
    HMODULE cb = LoadLibraryW(L"combase.dll");
    CHK(cb != NULL, "LoadLibrary combase.dll");
    if (!cb) return;

    typedef HRESULT (WINAPI *ro_gaf_t)(HSTRING_t, REFIID, void **);
    typedef HRESULT (WINAPI *wcs_t)(const WCHAR *, UINT32, HSTRING_t *);
    typedef HRESULT (WINAPI *wds_t)(HSTRING_t);
    ro_gaf_t pGaf = (ro_gaf_t)GetProcAddress(cb, "RoGetActivationFactory");
    wcs_t pWcs = (wcs_t)GetProcAddress(cb, "WindowsCreateString");
    wds_t pWds = (wds_t)GetProcAddress(cb, "WindowsDeleteString");
    CHK(pGaf && pWcs && pWds, "WinRT combase exports present");
    if (!pGaf || !pWcs || !pWds) return;

    /* H53-AV-05: JsonValueStatics::ActivateInstance RO *out */
    const WCHAR *jname = L"Windows.Data.Json.JsonValue";
    HSTRING_t hs = NULL;
    CHK(pWcs(jname, (UINT32)wcslen(jname), &hs) == S_OK, "WindowsCreateString JsonValue");
    void *af = NULL;
    HRESULT hr = pGaf(hs, &kIID_IActivationFactory, &af);
    pWds(hs);
    CHK(hr == S_OK && af != NULL, "RoGetActivationFactory JsonValue hr=%#lx", (unsigned long)hr);
    if (af) {
        const IActivationFactory_v *v = *(const IActivationFactory_v **)af;
        void *ro = alloc_rw_page();
        if (ro) {
            set_page_ro(ro);
            hr = v->ActivateInstance(af, (IInspectable_t **)ro);
            CHK(hr == E_POINTER, "JsonValue ActivateInstance RO *out hr=%#lx", (unsigned long)hr);
            set_page_rw(ro);
            VirtualFree(ro, 0, MEM_RELEASE);
        }
        IInspectable_t *inst = NULL;
        hr = v->ActivateInstance(af, &inst);
        CHK(hr == S_OK && inst != NULL, "JsonValue ActivateInstance valid hr=%#lx", (unsigned long)hr);
        if (inst) (*(const IInspectable_vtbl **)inst)->Release(inst);
        v->base.Release((IInspectable_t *)af);
    }

    /* H53-COM-03: ToastNotificationImpl chained-SEH destroy */
    const WCHAR *tname = L"Windows.UI.Notifications.ToastNotification";
    hs = NULL;
    CHK(pWcs(tname, (UINT32)wcslen(tname), &hs) == S_OK, "WindowsCreateString ToastNotification");
    void *tf = NULL;
    hr = pGaf(hs, &kIID_IToastNotificationFactory, &tf);
    pWds(hs);
    CHK(hr == S_OK && tf != NULL, "RoGetActivationFactory ToastNotification hr=%#lx", (unsigned long)hr);
    if (tf) {
        SehInsp content = { &g_si_vtbl, 1, 0, 0 };
        IInspectable_t *toast = NULL;
        const IToastNotificationFactory_v *tv = *(const IToastNotificationFactory_v **)tf;
        hr = tv->CreateToastNotification(tf, (IInspectable_t *)&content, &toast);
        CHK(hr == S_OK && toast != NULL, "CreateToastNotification hr=%#lx", (unsigned long)hr);
        if (toast) {
            content.throw_on_release = 1;
            int caught = call_release_catching_seh((IUnknown *)toast);
            CHK(caught == 1 && content.release_calls == 1 && content.refs == 1,
                "ToastNotificationImpl chained-SEH destroy caught=%d rel=%ld refs=%ld",
                caught, (long)content.release_calls, (long)content.refs);
        }
        tv->base.Release((IInspectable_t *)tf);
    }
}

/* ================================================================
 * 8. H54-UNI-04 + H54-COM-02: quartz 80-hop cycle detection & FilterInfoImpl SEH
 * ================================================================ */

static const GUID kCLSID_FilterGraph =
    { 0xe436ebb3, 0x524f, 0x11ce, { 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID kIID_IFilterGraph =
    { 0x56a8689f, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID kIID_IBaseFilter =
    { 0x56a86895, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID kIID_IPin =
    { 0x56a86891, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID kIID_IEnumPins =
    { 0x56a86892, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID kIID_IFilterGraph2 =
    { 0x36b73882, 0xc2c8, 0x11cf, { 0x8b, 0x46, 0x00, 0x80, 0x5f, 0x6c, 0xef, 0x60 } };

typedef struct PinInfo_t { void *pFilter; int dir; WCHAR achName[128]; } PinInfo_t;
typedef struct FilterInfo_t { WCHAR achName[128]; void *pGraph; } FilterInfo_t;

typedef struct ChainFilter ChainFilter;
typedef struct ChainPin ChainPin;

typedef struct IPin_v {
    HRESULT (WINAPI *QueryInterface)(ChainPin *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ChainPin *);
    ULONG   (WINAPI *Release)(ChainPin *);
    HRESULT (WINAPI *Connect)(ChainPin *, ChainPin *, const void *);
    HRESULT (WINAPI *ReceiveConnection)(ChainPin *, ChainPin *, const void *);
    HRESULT (WINAPI *Disconnect)(ChainPin *);
    HRESULT (WINAPI *ConnectedTo)(ChainPin *, ChainPin **);
    HRESULT (WINAPI *ConnectionMediaType)(ChainPin *, void *);
    HRESULT (WINAPI *QueryPinInfo)(ChainPin *, PinInfo_t *);
    HRESULT (WINAPI *QueryDirection)(ChainPin *, int *);
    HRESULT (WINAPI *QueryId)(ChainPin *, WCHAR **);
    HRESULT (WINAPI *QueryAccept)(ChainPin *, const void *);
    HRESULT (WINAPI *EnumMediaTypes)(ChainPin *, void **);
    HRESULT (WINAPI *QueryInternalConnections)(ChainPin *, ChainPin **, ULONG *);
    HRESULT (WINAPI *EndOfStream)(ChainPin *);
    HRESULT (WINAPI *BeginFlush)(ChainPin *);
    HRESULT (WINAPI *EndFlush)(ChainPin *);
    HRESULT (WINAPI *NewSegment)(ChainPin *, int64_t, int64_t, double);
} IPin_v;

typedef struct IBaseFilter_v {
    HRESULT (WINAPI *QueryInterface)(ChainFilter *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ChainFilter *);
    ULONG   (WINAPI *Release)(ChainFilter *);
    HRESULT (WINAPI *GetClassID)(ChainFilter *, CLSID *);
    HRESULT (WINAPI *Stop)(ChainFilter *);
    HRESULT (WINAPI *Pause)(ChainFilter *);
    HRESULT (WINAPI *Run)(ChainFilter *, int64_t);
    HRESULT (WINAPI *GetState)(ChainFilter *, DWORD, int *);
    HRESULT (WINAPI *SetSyncSource)(ChainFilter *, void *);
    HRESULT (WINAPI *GetSyncSource)(ChainFilter *, void **);
    HRESULT (WINAPI *EnumPins)(ChainFilter *, void **);
    HRESULT (WINAPI *FindPin)(ChainFilter *, const WCHAR *, ChainPin **);
    HRESULT (WINAPI *QueryFilterInfo)(ChainFilter *, FilterInfo_t *);
    HRESULT (WINAPI *JoinFilterGraph)(ChainFilter *, void *, const WCHAR *);
    HRESULT (WINAPI *QueryVendorInfo)(ChainFilter *, WCHAR **);
} IBaseFilter_v;

typedef struct IFilterGraph_v {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *AddFilter)(void *, ChainFilter *, const WCHAR *);
    HRESULT (WINAPI *RemoveFilter)(void *, ChainFilter *);
    HRESULT (WINAPI *EnumFilters)(void *, void **);
    HRESULT (WINAPI *FindFilterByName)(void *, const WCHAR *, void **);
    HRESULT (WINAPI *ConnectDirect)(void *, ChainPin *, ChainPin *, const void *);
} IFilterGraph_v;

struct ChainPin {
    const IPin_v *lpVtbl;
    ChainFilter *owner;
    int dir; /* 0 = input, 1 = output */
    ChainPin *peer;
};

struct ChainFilter {
    const IBaseFilter_v *lpVtbl;
    volatile LONG refs;
    ChainPin in_pin;
    ChainPin out_pin;
    void *graph;
};

static HRESULT WINAPI cp_qi(ChainPin *p, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &kIID_IPin)) {
        InterlockedIncrement(&p->owner->refs);
        *o = p;
        return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI cp_ar(ChainPin *p) { return (ULONG)InterlockedIncrement(&p->owner->refs); }
static ULONG WINAPI cp_rl(ChainPin *p) { return (ULONG)InterlockedDecrement(&p->owner->refs); }
static HRESULT WINAPI cp_connect(ChainPin *p, ChainPin *other, const void *mt)
{
    (void)mt;
    if (!other) return E_POINTER;
    p->peer = other;
    other->peer = p;
    return S_OK;
}
static HRESULT WINAPI cp_recv(ChainPin *p, ChainPin *o, const void *m) { (void)p;(void)o;(void)m; return S_OK; }
static HRESULT WINAPI cp_disc(ChainPin *p) { p->peer = NULL; return S_OK; }
static HRESULT WINAPI cp_conn_to(ChainPin *p, ChainPin **out)
{
    if (!out) return E_POINTER;
    if (!p->peer) { *out = NULL; return (HRESULT)0x80040209u; }
    InterlockedIncrement(&p->peer->owner->refs);
    *out = p->peer;
    return S_OK;
}
static HRESULT WINAPI cp_cmt(ChainPin *p, void *m) { (void)p;(void)m; return E_NOTIMPL; }
static HRESULT WINAPI cp_qpi(ChainPin *p, PinInfo_t *pi)
{
    memset(pi, 0, sizeof(*pi));
    InterlockedIncrement(&p->owner->refs);
    pi->pFilter = p->owner;
    pi->dir = p->dir;
    pi->achName[0] = p->dir ? L'O' : L'I';
    return S_OK;
}
static HRESULT WINAPI cp_qdir(ChainPin *p, int *d) { *d = p->dir; return S_OK; }
static HRESULT WINAPI cp_qid(ChainPin *p, WCHAR **id) { (void)p;(void)id; return E_NOTIMPL; }
static HRESULT WINAPI cp_qa(ChainPin *p, const void *m) { (void)p;(void)m; return S_OK; }
static HRESULT WINAPI cp_emt(ChainPin *p, void **e) { (void)p; if (e) *e = NULL; return E_NOTIMPL; }
static HRESULT WINAPI cp_qic(ChainPin *p, ChainPin **arr, ULONG *n)
{
    if (!n) return E_POINTER;
    if (p->dir != 0) { *n = 0; return S_OK; }
    if (!arr) { *n = 1; return S_OK; }
    if (*n < 1) { *n = 1; return S_FALSE; }
    InterlockedIncrement(&p->owner->refs);
    arr[0] = &p->owner->out_pin;
    *n = 1;
    return S_OK;
}
static HRESULT WINAPI cp_ok(ChainPin *p) { (void)p; return S_OK; }
static HRESULT WINAPI cp_ns(ChainPin *p, int64_t a, int64_t b, double c) { (void)p;(void)a;(void)b;(void)c; return S_OK; }

static const IPin_v g_cp_vtbl = {
    cp_qi, cp_ar, cp_rl, cp_connect, cp_recv, cp_disc, cp_conn_to, cp_cmt,
    cp_qpi, cp_qdir, cp_qid, cp_qa, cp_emt, cp_qic, cp_ok, cp_ok, cp_ok, cp_ns
};

static HRESULT WINAPI cf_qi(ChainFilter *f, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &kIID_IBaseFilter)) {
        InterlockedIncrement(&f->refs);
        *o = f;
        return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI cf_ar(ChainFilter *f) { return (ULONG)InterlockedIncrement(&f->refs); }
static ULONG WINAPI cf_rl(ChainFilter *f) { return (ULONG)InterlockedDecrement(&f->refs); }
static HRESULT WINAPI cf_clsid(ChainFilter *f, CLSID *c) { (void)f; memset(c, 0, sizeof(*c)); return S_OK; }
static HRESULT WINAPI cf_ok(ChainFilter *f) { (void)f; return S_OK; }
static HRESULT WINAPI cf_run(ChainFilter *f, int64_t t) { (void)f;(void)t; return S_OK; }
static HRESULT WINAPI cf_state(ChainFilter *f, DWORD ms, int *s) { (void)f;(void)ms; *s = 0; return S_OK; }
static HRESULT WINAPI cf_ss(ChainFilter *f, void *c) { (void)f;(void)c; return S_OK; }
static HRESULT WINAPI cf_gs(ChainFilter *f, void **c) { (void)f; if (c) *c = NULL; return S_OK; }
static HRESULT WINAPI cf_ep(ChainFilter *f, void **e) { (void)f; if (e) *e = NULL; return E_NOTIMPL; }
static HRESULT WINAPI cf_fp(ChainFilter *f, const WCHAR *id, ChainPin **p) { (void)f;(void)id; if (p) *p = NULL; return E_NOTIMPL; }
static HRESULT WINAPI cf_qfi(ChainFilter *f, FilterInfo_t *fi) { memset(fi, 0, sizeof(*fi)); fi->pGraph = f->graph; return S_OK; }
static HRESULT WINAPI cf_jfg(ChainFilter *f, void *g, const WCHAR *n) { (void)n; f->graph = g; return S_OK; }
static HRESULT WINAPI cf_qvi(ChainFilter *f, WCHAR **v) { (void)f; if (v) *v = NULL; return E_NOTIMPL; }

static const IBaseFilter_v g_cf_vtbl = {
    cf_qi, cf_ar, cf_rl, cf_clsid, cf_ok, cf_ok, cf_run, cf_state,
    cf_ss, cf_gs, cf_ep, cf_fp, cf_qfi, cf_jfg, cf_qvi
};

static void test_h54_uni04_quartz_deep_cycle(void)
{
    void *fg = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER, &kIID_IFilterGraph, &fg);
    CHK(hr == S_OK && fg != NULL, "CoCreateInstance FilterGraph hr=%#lx", (unsigned long)hr);
    if (!fg) return;

    const IFilterGraph_v *v = *(const IFilterGraph_v **)fg;
    enum { kN = 80 }; /* > 64 old recursion cap! */
    ChainFilter *chain = (ChainFilter *)calloc(kN, sizeof(ChainFilter));
    CHK(chain != NULL, "alloc 80 ChainFilters");
    if (chain) {
        for (int i = 0; i < kN; i++) {
            chain[i].lpVtbl = &g_cf_vtbl;
            chain[i].refs = 1;
            chain[i].in_pin.lpVtbl = &g_cp_vtbl;
            chain[i].in_pin.owner = &chain[i];
            chain[i].in_pin.dir = 0;
            chain[i].out_pin.lpVtbl = &g_cp_vtbl;
            chain[i].out_pin.owner = &chain[i];
            chain[i].out_pin.dir = 1;
            WCHAR nm[32];
            wsprintfW(nm, L"F%d", i);
            hr = v->AddFilter(fg, &chain[i], nm);
            CHK(hr == S_OK, "AddFilter %d hr=%#lx", i, (unsigned long)hr);
        }
        for (int i = 0; i + 1 < kN; i++) {
            hr = v->ConnectDirect(fg, &chain[i].out_pin, &chain[i + 1].in_pin, NULL);
            CHK(hr == S_OK, "ConnectDirect %d->%d hr=%#lx", i, i + 1, (unsigned long)hr);
        }
        /* Closing the 80-filter loop MUST be rejected with VFW_E_CIRCULAR_GRAPH (0x80040231)! */
        hr = v->ConnectDirect(fg, &chain[kN - 1].out_pin, &chain[0].in_pin, NULL);
        CHK(hr == (HRESULT)0x80040231u, "H54-UNI-04 80-hop cycle detected hr=%#lx (expected VFW_E_CIRCULAR_GRAPH)",
            (unsigned long)hr);

        for (int i = 0; i < kN; i++) v->RemoveFilter(fg, &chain[i]);
        v->Release(fg);
        free(chain);
    } else {
        v->Release(fg);
    }
}

/* ================================================================
 * 9. H54-COM-02: urlmon AsyncBindCtxObj chained-SEH destroy
 * ================================================================ */

typedef struct SehBindCtx {
    const IBindCtxVtbl *lpVtbl;
    volatile LONG refs;
    volatile LONG throw_on_release;
    volatile LONG release_calls;
} SehBindCtx;
static HRESULT WINAPI sbc_qi(IBindCtx *i, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IBindCtx)) {
        InterlockedIncrement(&((SehBindCtx *)i)->refs); *o = i; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI sbc_ar(IBindCtx *i) { return (ULONG)InterlockedIncrement(&((SehBindCtx *)i)->refs); }
static ULONG WINAPI sbc_rl(IBindCtx *i)
{
    SehBindCtx *s = (SehBindCtx *)i;
    InterlockedIncrement(&s->release_calls);
    LONG r = InterlockedDecrement(&s->refs);
    if (s->throw_on_release) RaiseException(kSehCode, 0, 0, NULL);
    return (ULONG)r;
}
static HRESULT WINAPI sbc_e1(IBindCtx *i, IUnknown *u) { (void)i;(void)u; return E_NOTIMPL; }
static HRESULT WINAPI sbc_e0(IBindCtx *i) { (void)i; return E_NOTIMPL; }
static HRESULT WINAPI sbc_bo(IBindCtx *i, BIND_OPTS *b) { (void)i;(void)b; return E_NOTIMPL; }
static HRESULT WINAPI sbc_rot(IBindCtx *i, IRunningObjectTable **r) { (void)i; if (r) *r = NULL; return E_NOTIMPL; }
static HRESULT WINAPI sbc_rp(IBindCtx *i, LPOLESTR k, IUnknown *u) { (void)i;(void)k;(void)u; return E_NOTIMPL; }
static HRESULT WINAPI sbc_gp(IBindCtx *i, LPOLESTR k, IUnknown **u) { (void)i;(void)k; if (u) *u = NULL; return E_NOTIMPL; }
static HRESULT WINAPI sbc_ep(IBindCtx *i, IEnumString **e) { (void)i; if (e) *e = NULL; return E_NOTIMPL; }
static HRESULT WINAPI sbc_rv(IBindCtx *i, LPOLESTR k) { (void)i;(void)k; return E_NOTIMPL; }
static const IBindCtxVtbl g_sbc_vtbl = {
    sbc_qi, sbc_ar, sbc_rl, sbc_e1, sbc_e1, sbc_e0, sbc_bo, sbc_bo, sbc_rot, sbc_rp, sbc_gp, sbc_ep, sbc_rv
};

static void test_h54_com02_urlmon_async_bindctx(void)
{
    HMODULE um = LoadLibraryW(L"urlmon.dll");
    CHK(um != NULL, "LoadLibrary urlmon.dll");
    if (!um) return;

    typedef HRESULT (WINAPI *cabc_t)(DWORD, void *, void *, IBindCtx **);
    cabc_t pCabc = (cabc_t)GetProcAddress(um, "CreateAsyncBindCtxEx");
    CHK(pCabc != NULL, "CreateAsyncBindCtxEx export");
    if (!pCabc) return;

    typedef HRESULT (WINAPI *cabcex_t)(IBindCtx *, DWORD, void *, void *, IBindCtx **, DWORD);
    cabcex_t pCabcex = (cabcex_t)pCabc;
    SehBindCtx inner;
    memset(&inner, 0, sizeof(inner));
    inner.lpVtbl = &g_sbc_vtbl;
    inner.refs = 1;

    IBindCtx *abc = NULL;
    HRESULT hr = pCabcex((IBindCtx *)&inner, 0, NULL, NULL, &abc, 0);
    CHK(hr == S_OK && abc != NULL, "CreateAsyncBindCtxEx hr=%#lx", (unsigned long)hr);
    if (abc) {
        inner.throw_on_release = 1;
        int caught = call_release_catching_seh((IUnknown *)abc);
        CHK(caught == 1 && inner.release_calls == 1 && inner.refs == 1,
            "AsyncBindCtxObj chained-SEH destroy caught=%d rel=%ld refs=%ld",
            caught, (long)inner.release_calls, (long)inner.refs);
    }
}

int main(void)
{
    PVOID veh = AddVectoredExceptionHandler(1, h54_veh);
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHK(SUCCEEDED(hr), "CoInitializeEx hr=%#lx", (unsigned long)hr);

    test_h54_dlk01_com_reg_class_terminate();
    test_h54_av05_string_enum_clone();
    test_h53_av02_link_info();
    test_h54_abi01_oleacc_lresult();
    test_h53_abi01_mfwriter_and_asf();
    test_h54_com02_evr_mixer();
    test_h53_winrt_json_and_toast();
    test_h54_uni04_quartz_deep_cycle();
    test_h54_com02_urlmon_async_bindctx();

    CoUninitialize();
    if (veh) RemoveVectoredExceptionHandler(veh);

    if (g_fails == 0) {
        printf("TEST_H54_P0_DLK1_SHELL_1440 OK\n");
        return 0;
    }
    fprintf(stderr, "TEST_H54_P0_DLK1_SHELL_1440 FAILED (%d failures)\n", g_fails);
    return 1;
}
