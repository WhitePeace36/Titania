/*
 * Regression test for w1440-h52-p2-mshtml-uni9:
 *  - p2_web_mshtml_classes.cpp: PersistStreamInitSub::Load rejects got > want with E_FAIL (no hang/OOM)
 *    and reads multi-chunk (>16 KiB) streams cleanly
 *  - H52-ABI-02 (unixlib.cpp): __wine_unix_call_dispatcher / __wine_syscall_dispatcher / __wine_unixlib_handle
 *    < 2 GiB on i386 and functional
 *  - H52-UNI-07 (propsys.cpp, wmvcore.cpp): >4096 char strings accepted without artificial truncation/rejection
 *  - H52-UNI-09 (dmusic.cpp, ntdll_syscalls_ext.cpp, util/keep_last_error.h):
 *      - dmusic SendPMsg >64 distinct tool chain + cycle termination
 *      - RtlWow64PopAllCrossProcessWorkFromWorkList >65536 entries + cycle detection
 *      - tt::KeepLastError preservation across migrated ntdll/rtl/kernel32 exports
 */
#define COBJMACROS
#define CINTERFACE
#include <windows.h>
#include <ole2.h>
#include <ocidl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* ---- 1. p2_web_mshtml_classes PersistStreamInit::Load ---- */
static const GUID kCLSID_HTMLDocument = { 0x25336920, 0x03F9, 0x11CF, { 0x8F, 0xD0, 0x00, 0xAA, 0x00, 0x68, 0x6F, 0x13 } };
static const GUID kIID_IPersistStreamInit = { 0x7FD52380, 0x4E07, 0x101B, { 0xAE, 0x2D, 0x08, 0x00, 0x2B, 0x2E, 0xC7, 0x13 } };

typedef struct {
    IStream iface;
    LONG refs;
    ULONG mode; /* 0 = bogus got, 1 = multi-chunk valid HTML */
    ULONG bogus_got;
    const char *data;
    ULONG len;
    ULONG pos;
} TestHtmlStream;

static HRESULT STDMETHODCALLTYPE ths_qi(IStream *s, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_ISequentialStream) || IsEqualGUID(riid, &IID_IStream)) {
        ((TestHtmlStream *)s)->refs++;
        *ppv = s;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE ths_addref(IStream *s) { return (ULONG)InterlockedIncrement(&((TestHtmlStream *)s)->refs); }
static ULONG STDMETHODCALLTYPE ths_release(IStream *s) { return (ULONG)InterlockedDecrement(&((TestHtmlStream *)s)->refs); }
static HRESULT STDMETHODCALLTYPE ths_read(IStream *s, void *pv, ULONG cb, ULONG *pcbRead)
{
    TestHtmlStream *ts = (TestHtmlStream *)s;
    if (ts->mode == 0) {
        if (pcbRead) *pcbRead = ts->bogus_got;
        return S_OK;
    }
    ULONG rem = ts->pos < ts->len ? ts->len - ts->pos : 0;
    ULONG take = cb < rem ? cb : rem;
    if (take > 4096) take = 4096; /* force multiple partial chunks */
    if (take) memcpy(pv, ts->data + ts->pos, take);
    ts->pos += take;
    if (pcbRead) *pcbRead = take;
    return take == 0 ? S_FALSE : S_OK;
}
static HRESULT STDMETHODCALLTYPE ths_write(IStream *s, const void *p, ULONG c, ULONG *w) { (void)s;(void)p;(void)c;(void)w; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ths_seek(IStream *s, LARGE_INTEGER m, DWORD o, ULARGE_INTEGER *n) { (void)s;(void)m;(void)o;(void)n; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ths_setsize(IStream *s, ULARGE_INTEGER u) { (void)s;(void)u; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ths_copyto(IStream *s, IStream *d, ULARGE_INTEGER c, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)s;(void)d;(void)c;(void)r;(void)w; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ths_commit(IStream *s, DWORD f) { (void)s;(void)f; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ths_revert(IStream *s) { (void)s; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ths_lock(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD t) { (void)s;(void)o;(void)c;(void)t; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ths_unlock(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD t) { (void)s;(void)o;(void)c;(void)t; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ths_stat(IStream *s, STATSTG *st, DWORD f) { (void)s;(void)st;(void)f; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ths_clone(IStream *s, IStream **p) { (void)s;(void)p; return E_NOTIMPL; }

static IStreamVtbl kThsVtbl = {
    ths_qi, ths_addref, ths_release, ths_read, ths_write,
    ths_seek, ths_setsize, ths_copyto, ths_commit, ths_revert,
    ths_lock, ths_unlock, ths_stat, ths_clone
};

static void test_mshtml_persist_load(void)
{
    IPersistStreamInit *psi = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_HTMLDocument, NULL, CLSCTX_INPROC_SERVER, &kIID_IPersistStreamInit, (void **)&psi);
    CHECK(hr == S_OK && psi != NULL, "CoCreateInstance HTMLDocument IPersistStreamInit hr=0x%08lx", (unsigned long)hr);
    if (!psi) return;

    TestHtmlStream bs1 = { { &kThsVtbl }, 1, 0, 65536u, NULL, 0, 0 };
    hr = IPersistStreamInit_Load(psi, &bs1.iface);
    CHECK(hr == E_FAIL, "mshtml Load got=65536 want E_FAIL got 0x%08lx", (unsigned long)hr);

    TestHtmlStream bs2 = { { &kThsVtbl }, 1, 0, 0xFFFFFFFFu, NULL, 0, 0 };
    hr = IPersistStreamInit_Load(psi, &bs2.iface);
    CHECK(hr == E_FAIL, "mshtml Load got=0xFFFFFFFF want E_FAIL got 0x%08lx", (unsigned long)hr);

    void *zero_obj[4] = { NULL, NULL, NULL, NULL };
    hr = IPersistStreamInit_Load(psi, (IStream *)zero_obj);
    CHECK(hr == E_INVALIDARG, "mshtml Load zero-vtable want E_INVALIDARG got 0x%08lx", (unsigned long)hr);

    /* Valid 25 KiB HTML across multiple partial chunks */
    ULONG html_len = 25000;
    char *html = (char *)malloc(html_len + 64);
    CHECK(html != NULL, "malloc html");
    if (html) {
        strcpy(html, "<html><body>");
        size_t head = strlen(html);
        memset(html + head, 'A', html_len - head - 14);
        strcpy(html + html_len - 14, "</body></html>");
        TestHtmlStream ok_s = { { &kThsVtbl }, 1, 1, 0, html, (ULONG)strlen(html), 0 };
        hr = IPersistStreamInit_Load(psi, &ok_s.iface);
        CHECK(hr == S_OK && ok_s.pos == ok_s.len, "mshtml Load multi-chunk hr=0x%08lx pos=%lu/%lu",
              (unsigned long)hr, (unsigned long)ok_s.pos, (unsigned long)ok_s.len);
        free(html);
    }

    IPersistStreamInit_Release(psi);
}

/* ---- 2. H52-ABI-02 unixlib < 2 GiB data exports ---- */
static void test_unixlib_low_data(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "GetModuleHandleA(ntdll)");
    if (!nt) return;

    void *p_uc = (void *)GetProcAddress(nt, "__wine_unix_call_dispatcher");
    void *p_sc = (void *)GetProcAddress(nt, "__wine_syscall_dispatcher");
    void *p_uh = (void *)GetProcAddress(nt, "__wine_unixlib_handle");
    CHECK(p_uc != NULL && p_sc != NULL && p_uh != NULL, "unixlib data exports present");
    if (!p_uc || !p_sc || !p_uh) return;

    if (sizeof(void *) == 4) {
        CHECK((uintptr_t)p_uc < 0x80000000u, "__wine_unix_call_dispatcher < 2GiB (%p)", p_uc);
        CHECK((uintptr_t)p_sc < 0x80000000u, "__wine_syscall_dispatcher < 2GiB (%p)", p_sc);
        CHECK((uintptr_t)p_uh < 0x80000000u, "__wine_unixlib_handle < 2GiB (%p)", p_uh);
    }
    void *uc_fn = *(void **)p_uc;
    void *sc_fn = *(void **)p_sc;
    UINT64 uh = *(UINT64 *)p_uh;
    CHECK(uc_fn != NULL && sc_fn != NULL && uh != 0, "unixlib data values non-zero");
    if (sizeof(void *) == 4)
        CHECK(uh < 0x80000000ull, "*__wine_unixlib_handle < 2GiB (0x%llx)", (unsigned long long)uh);

    typedef LONG (WINAPI *ucall_fn)(UINT64, unsigned int, void *);
    ucall_fn ucall = (ucall_fn)GetProcAddress(nt, "__wine_unix_call");
    CHECK(ucall != NULL, "__wine_unix_call export");
    if (ucall) {
        LONG st = ucall(uh, 0, NULL);
        CHECK(st == (LONG)0xC0000002u, "__wine_unix_call(ntdll_handle) want STATUS_NOT_IMPLEMENTED got 0x%08lx", (unsigned long)st);
    }
}

/* ---- 3. H52-UNI-07 propsys & wmvcore >4096 char strings ---- */
static const GUID kIID_IPropertyDescriptionRelatedPropertyInfo = { 0x507393F4, 0x2A3D, 0x4A60, { 0xB5, 0x9E, 0xD9, 0xC7, 0x57, 0x16, 0xC2, 0xDD } };
static const GUID kIID_IPropertyDescription = { 0x6F79D558, 0x3E96, 0x4549, { 0xA1, 0xD1, 0x7D, 0x75, 0xD2, 0x28, 0x88, 0x14 } };
static const GUID kIID_INamedPropertyStore = { 0x71604B0F, 0x97B0, 0x4764, { 0x85, 0x77, 0x2F, 0x13, 0xE9, 0x8A, 0x14, 0x22 } };
static const GUID kIID_IPersistSerializedPropStorage = { 0xE318AD57, 0x0AA0, 0x450F, { 0xAC, 0xA5, 0x6F, 0xAB, 0x71, 0x03, 0xD9, 0x17 } };
static const GUID kIID_IWMReaderNetworkConfig2 = { 0xD979A853, 0x042B, 0x4050, { 0x83, 0x87, 0xC9, 0x39, 0xDB, 0x22, 0x01, 0x3F } };

static void test_propsys_and_wmvcore_long_strings(void)
{
    const size_t N = 5000;
    WCHAR *long_w = (WCHAR *)malloc((N + 1) * sizeof(WCHAR));
    CHECK(long_w != NULL, "malloc long_w");
    if (!long_w) return;
    for (size_t i = 0; i < N; i++) long_w[i] = (WCHAR)(L'A' + (i % 26));
    long_w[N] = 0;

    /* 3a. propsys: GetRelatedProperty (>1024) + PSGetNamedPropertyFromPropertyStorage (>4096) */
    HMODULE ps = LoadLibraryA("propsys.dll");
    CHECK(ps != NULL, "LoadLibrary(propsys.dll)");
    if (ps) {
        typedef HRESULT (WINAPI *PSGetPropDescByName_t)(const WCHAR *, const GUID *, void **);
        typedef HRESULT (WINAPI *PSCreateMemStore_t)(const GUID *, void **);
        typedef HRESULT (WINAPI *PSGetNamedProp_t)(const void *, DWORD, const WCHAR *, PROPVARIANT *);
        PSGetPropDescByName_t pByName = (PSGetPropDescByName_t)GetProcAddress(ps, "PSGetPropertyDescriptionByName");
        PSCreateMemStore_t pCreateMem = (PSCreateMemStore_t)GetProcAddress(ps, "PSCreateMemoryPropertyStore");
        PSGetNamedProp_t pGetNamed = (PSGetNamedProp_t)GetProcAddress(ps, "PSGetNamedPropertyFromPropertyStorage");

        if (pByName) {
            void *rel_info = NULL;
            HRESULT hr = pByName(L"System.ItemName", &kIID_IPropertyDescriptionRelatedPropertyInfo, &rel_info);
            CHECK(hr == S_OK && rel_info != NULL, "PSGetPropertyDescriptionByName RelatedPropertyInfo hr=0x%08lx", (unsigned long)hr);
            if (rel_info) {
                void **vt = *(void ***)rel_info;
                typedef HRESULT (STDMETHODCALLTYPE *GetRel_t)(void *, const WCHAR *, const GUID *, void **);
                typedef ULONG (STDMETHODCALLTYPE *Rel_t)(void *);
                void *out_pd = NULL;
                /* IPropertyDescriptionRelatedPropertyInfo inherits 21 methods from IPropertyDescription -> slot 24 */
                hr = ((GetRel_t)vt[24])(rel_info, long_w, &kIID_IPropertyDescription, &out_pd);
                CHECK(hr == (HRESULT)0x8002802Bu /* TYPE_E_ELEMENTNOTFOUND */,
                      "propsys GetRelatedProperty(5000 chars) want TYPE_E_ELEMENTNOTFOUND got 0x%08lx", (unsigned long)hr);
                ((Rel_t)vt[2])(rel_info);
            }
        }

        if (pCreateMem && pGetNamed) {
            void *named = NULL;
            HRESULT hr = pCreateMem(&kIID_INamedPropertyStore, &named);
            CHECK(hr == S_OK && named != NULL, "PSCreateMemoryPropertyStore(INamedPropertyStore)");
            if (named) {
                void **nvt = *(void ***)named;
                typedef HRESULT (STDMETHODCALLTYPE *QI_t)(void *, const GUID *, void **);
                typedef ULONG (STDMETHODCALLTYPE *Rel_t)(void *);
                typedef HRESULT (STDMETHODCALLTYPE *SetNamed_t)(void *, const WCHAR *, const PROPVARIANT *);
                PROPVARIANT pv;
                memset(&pv, 0, sizeof pv);
                pv.vt = VT_UI4;
                pv.ulVal = 0xCAFEBABEu;
                hr = ((SetNamed_t)nvt[4])(named, long_w, &pv);
                CHECK(hr == S_OK, "INamedPropertyStore::SetNamedValue(5000 chars) hr=0x%08lx", (unsigned long)hr);

                void *ser = NULL;
                hr = ((QI_t)nvt[0])(named, &kIID_IPersistSerializedPropStorage, &ser);
                CHECK(hr == S_OK && ser != NULL, "QI IPersistSerializedPropStorage");
                if (ser) {
                    void **svt = *(void ***)ser;
                    typedef HRESULT (STDMETHODCALLTYPE *GetStorage_t)(void *, void **, DWORD *);
                    void *blob = NULL;
                    DWORD cb = 0;
                    hr = ((GetStorage_t)svt[5])(ser, &blob, &cb);
                    CHECK(hr == S_OK && blob && cb > 0, "GetPropertyStorage hr=0x%08lx cb=%lu", (unsigned long)hr, (unsigned long)cb);
                    if (hr == S_OK && blob && cb > 0) {
                        PROPVARIANT got;
                        memset(&got, 0, sizeof got);
                        hr = pGetNamed(blob, cb, long_w, &got);
                        CHECK(hr == S_OK && got.vt == VT_UI4 && got.ulVal == 0xCAFEBABEu,
                              "PSGetNamedPropertyFromPropertyStorage(5000 chars) hr=0x%08lx vt=%u val=0x%08lx",
                              (unsigned long)hr, (unsigned)got.vt, (unsigned long)got.ulVal);
                        CoTaskMemFree(blob);
                    }
                    ((Rel_t)svt[2])(ser);
                }
                ((Rel_t)nvt[2])(named);
            }
        }
    }

    /* 3b. wmvcore: Profile SetName/GetName (>4096) + NetConfig proxy proto (>64) & exception list (>4096) */
    HMODULE wmv = LoadLibraryA("wmvcore.dll");
    CHECK(wmv != NULL, "LoadLibrary(wmvcore.dll)");
    if (wmv) {
        typedef HRESULT (WINAPI *WMCreateProfMgr_t)(void **);
        typedef HRESULT (WINAPI *WMCreateReader_t)(void *, DWORD, void **);
        WMCreateProfMgr_t pProfMgr = (WMCreateProfMgr_t)GetProcAddress(wmv, "WMCreateProfileManager");
        WMCreateReader_t pReader = (WMCreateReader_t)GetProcAddress(wmv, "WMCreateReader");

        if (pProfMgr) {
            void *pm = NULL;
            HRESULT hr = pProfMgr(&pm);
            CHECK(hr == S_OK && pm != NULL, "WMCreateProfileManager hr=0x%08lx", (unsigned long)hr);
            if (pm) {
                void **pmvt = *(void ***)pm;
                typedef HRESULT (STDMETHODCALLTYPE *CreateEmpty_t)(void *, int, void **);
                typedef ULONG (STDMETHODCALLTYPE *Rel_t)(void *);
                void *prof = NULL;
                hr = ((CreateEmpty_t)pmvt[3])(pm, 0x80000, &prof);
                CHECK(hr == S_OK && prof != NULL, "CreateEmptyProfile hr=0x%08lx", (unsigned long)hr);
                if (prof) {
                    void **pvt = *(void ***)prof;
                    /* IWMProfile: 3=GetVersion, 4=GetName, 5=SetName, 6=GetDescription, 7=SetDescription */
                    typedef HRESULT (STDMETHODCALLTYPE *GetStr_t)(void *, WCHAR *, DWORD *);
                    typedef HRESULT (STDMETHODCALLTYPE *SetStr_t)(void *, const WCHAR *);
                    hr = ((SetStr_t)pvt[5])(prof, long_w);
                    CHECK(hr == S_OK, "wmvcore IWMProfile::SetName(5000 chars) hr=0x%08lx", (unsigned long)hr);
                    DWORD need = 0;
                    hr = ((GetStr_t)pvt[4])(prof, NULL, &need);
                    CHECK(hr == S_OK && need == (DWORD)(N + 1), "wmvcore IWMProfile::GetName len=%lu want %lu", (unsigned long)need, (unsigned long)(N + 1));
                    WCHAR *rbuf = (WCHAR *)calloc(N + 2, sizeof(WCHAR));
                    if (rbuf) {
                        DWORD cap = (DWORD)(N + 2);
                        hr = ((GetStr_t)pvt[4])(prof, rbuf, &cap);
                        CHECK(hr == S_OK && wcscmp(rbuf, long_w) == 0, "wmvcore IWMProfile::GetName round-trip");
                        free(rbuf);
                    }
                    hr = ((SetStr_t)pvt[7])(prof, long_w);
                    CHECK(hr == S_OK, "wmvcore IWMProfile::SetDescription(5000 chars) hr=0x%08lx", (unsigned long)hr);
                    ((Rel_t)pvt[2])(prof);
                }
                ((Rel_t)pmvt[2])(pm);
            }
        }

        if (pReader) {
            void *rdr = NULL;
            HRESULT hr = pReader(NULL, 0, &rdr);
            CHECK(hr == S_OK && rdr != NULL, "WMCreateReader hr=0x%08lx", (unsigned long)hr);
            if (rdr) {
                void **rvt = *(void ***)rdr;
                typedef HRESULT (STDMETHODCALLTYPE *QI_t)(void *, const GUID *, void **);
                typedef ULONG (STDMETHODCALLTYPE *Rel_t)(void *);
                void *nc = NULL;
                hr = ((QI_t)rvt[0])(rdr, &kIID_IWMReaderNetworkConfig2, &nc);
                CHECK(hr == S_OK && nc != NULL, "QI IWMReaderNetworkConfig2 hr=0x%08lx", (unsigned long)hr);
                if (nc) {
                    /* IWMReaderNetworkConfig: 3=GetBufferingTime, 4=SetBufferingTime, 5=GetUDPPortRanges, 6=SetUDPPortRanges,
                     * 7=GetProxySettings, 8=SetProxySettings, 9=GetProxyHostName, 10=SetProxyHostName,
                     * 11=GetProxyPort, 12=SetProxyPort, 13=GetProxyExceptionList, 14=SetProxyExceptionList */
                    void **nvt = *(void ***)nc;
                    typedef HRESULT (STDMETHODCALLTYPE *GetPS_t)(void *, const WCHAR *, int *);
                    typedef HRESULT (STDMETHODCALLTYPE *SetPS_t)(void *, const WCHAR *, int);
                    typedef HRESULT (STDMETHODCALLTYPE *GetEx_t)(void *, const WCHAR *, WCHAR *, DWORD *);
                    typedef HRESULT (STDMETHODCALLTYPE *SetEx_t)(void *, const WCHAR *, const WCHAR *);
                    WCHAR long_proto[201];
                    for (int i = 0; i < 200; i++) long_proto[i] = (WCHAR)(L'a' + (i % 26));
                    long_proto[200] = 0;
                    hr = ((SetPS_t)nvt[8])(nc, long_proto, 2);
                    CHECK(hr == S_OK, "wmvcore SetProxySettings(200-char proto) hr=0x%08lx", (unsigned long)hr);
                    int got_s = 0;
                    hr = ((GetPS_t)nvt[7])(nc, long_proto, &got_s);
                    CHECK(hr == S_OK && got_s == 2, "wmvcore GetProxySettings(200-char proto) hr=0x%08lx val=%d", (unsigned long)hr, got_s);
                    hr = ((SetEx_t)nvt[14])(nc, long_proto, long_w);
                    CHECK(hr == S_OK, "wmvcore SetProxyExceptionList(5000 chars) hr=0x%08lx", (unsigned long)hr);
                    DWORD need = 0;
                    hr = ((GetEx_t)nvt[13])(nc, long_proto, NULL, &need);
                    CHECK(hr == S_OK && need == (DWORD)(N + 1), "wmvcore GetProxyExceptionList len=%lu", (unsigned long)need);
                    ((Rel_t)nvt[2])(nc);
                }
                ((Rel_t)rvt[2])(rdr);
            }
        }
    }

    free(long_w);
}

/* ---- 4a. H52-UNI-09 dmusic >64 tool chain & cycle ---- */
static const GUID kCLSID_DirectMusicPerformance = { 0xd2ac2881, 0xb39b, 0x11d1, { 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd } };
static const GUID kIID_IDirectMusicPerformance8 = { 0x679c4137, 0xc62e, 0x4147, { 0xb2, 0xb4, 0x9d, 0x56, 0x9a, 0xcb, 0x25, 0x4c } };

#define DMUS_S_REQUEUE_ ((HRESULT)0x08781200u)
#define DMUS_S_FREE_    ((HRESULT)0x08781201u)

typedef struct {
    DWORD dwSize;
    DWORD _pad0;
    LONGLONG rtTime;
    LONG mtTime;
    DWORD dwFlags;
    DWORD dwPChannel;
    DWORD dwVirtualTrackID;
    void *pTool;
    void *pGraph;
    DWORD dwType;
    DWORD dwVoiceID;
    DWORD dwGroupID;
    void *punkUser;
} TestDmusPMsg;

typedef struct ChainTool ChainTool;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(ChainTool *, const GUID *, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(ChainTool *);
    ULONG   (STDMETHODCALLTYPE *Release)(ChainTool *);
    HRESULT (STDMETHODCALLTYPE *Init)(ChainTool *, void *);
    HRESULT (STDMETHODCALLTYPE *GetMsgDeliveryType)(ChainTool *, DWORD *);
    HRESULT (STDMETHODCALLTYPE *GetMediaTypeArraySize)(ChainTool *, DWORD *);
    HRESULT (STDMETHODCALLTYPE *GetMediaTypes)(ChainTool *, DWORD **, DWORD);
    HRESULT (STDMETHODCALLTYPE *ProcessPMsg)(ChainTool *, void *, TestDmusPMsg *);
    HRESULT (STDMETHODCALLTYPE *Flush)(ChainTool *, void *, TestDmusPMsg *, LONGLONG);
    HRESULT (STDMETHODCALLTYPE *Clone)(ChainTool *, void **);
} ChainToolVtbl;

struct ChainTool {
    ChainToolVtbl *lpVtbl;
    LONG refs;
    ChainTool *next;
    int hits;
    int *total_hits;
};

static HRESULT STDMETHODCALLTYPE ct_qi(ChainTool *t, const GUID *riid, void **ppv) { (void)riid; if (!ppv) return E_POINTER; t->refs++; *ppv = t; return S_OK; }
static ULONG STDMETHODCALLTYPE ct_addref(ChainTool *t) { return (ULONG)InterlockedIncrement(&t->refs); }
static ULONG STDMETHODCALLTYPE ct_release(ChainTool *t) { return (ULONG)InterlockedDecrement(&t->refs); }
static HRESULT STDMETHODCALLTYPE ct_init(ChainTool *t, void *g) { (void)t;(void)g; return S_OK; }
static HRESULT STDMETHODCALLTYPE ct_deliv(ChainTool *t, DWORD *d) { (void)t; if (d) *d = 0; return S_OK; }
static HRESULT STDMETHODCALLTYPE ct_mtsz(ChainTool *t, DWORD *n) { (void)t; if (n) *n = 0; return S_OK; }
static HRESULT STDMETHODCALLTYPE ct_mts(ChainTool *t, DWORD **a, DWORD n) { (void)t;(void)a;(void)n; return S_OK; }
static HRESULT STDMETHODCALLTYPE ct_proc(ChainTool *t, void *perf, TestDmusPMsg *msg)
{
    (void)perf;
    t->hits++;
    if (t->total_hits) (*t->total_hits)++;
    if (t->next) {
        msg->pTool = t->next;
        return DMUS_S_REQUEUE_;
    }
    return DMUS_S_FREE_;
}
static HRESULT STDMETHODCALLTYPE ct_flush(ChainTool *t, void *p, TestDmusPMsg *m, LONGLONG rt) { (void)t;(void)p;(void)m;(void)rt; return S_OK; }
static HRESULT STDMETHODCALLTYPE ct_clone(ChainTool *t, void **o) { (void)t;(void)o; return E_NOTIMPL; }

static ChainToolVtbl kChainToolVtbl = {
    ct_qi, ct_addref, ct_release, ct_init, ct_deliv, ct_mtsz, ct_mts, ct_proc, ct_flush, ct_clone
};

static void test_dmusic_tool_chain_and_cycle(void)
{
    void *perf = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_DirectMusicPerformance, NULL, CLSCTX_INPROC_SERVER, &kIID_IDirectMusicPerformance8, &perf);
    if (sizeof(void *) == 8) {
        /* dmime.dll (DirectMusicPerformance) is 32-bit-only on Windows 11 26100 */
        CHECK(hr == (HRESULT)0x80040154u && perf == NULL, "x64 dmime absent (REGDB_E_CLASSNOTREG) got 0x%08lx", (unsigned long)hr);
        return;
    }
    CHECK(hr == S_OK && perf != NULL, "CoCreateInstance DirectMusicPerformance hr=0x%08lx", (unsigned long)hr);
    if (!perf) return;

    void **vt = *(void ***)perf;
    typedef ULONG   (STDMETHODCALLTYPE *Rel_t)(void *);
    typedef HRESULT (STDMETHODCALLTYPE *Init_t)(void *, void **, void *, HWND);
    typedef HRESULT (STDMETHODCALLTYPE *SendPMsg_t)(void *, TestDmusPMsg *);
    typedef HRESULT (STDMETHODCALLTYPE *AllocPMsg_t)(void *, ULONG, TestDmusPMsg **);
    typedef HRESULT (STDMETHODCALLTYPE *FreePMsg_t)(void *, TestDmusPMsg *);
    typedef HRESULT (STDMETHODCALLTYPE *CloseDown_t)(void *);

    hr = ((Init_t)vt[3])(perf, NULL, NULL, NULL);
    CHECK(hr == S_OK, "IDirectMusicPerformance::Init hr=0x%08lx", (unsigned long)hr);

    /* 80 distinct tools (> 64 old cap) */
    ChainTool tools[80];
    int total_hits = 0;
    for (int i = 0; i < 80; i++) {
        tools[i].lpVtbl = &kChainToolVtbl;
        tools[i].refs = 1;
        tools[i].next = (i + 1 < 80) ? &tools[i + 1] : NULL;
        tools[i].hits = 0;
        tools[i].total_hits = &total_hits;
    }
    TestDmusPMsg *msg = NULL;
    hr = ((AllocPMsg_t)vt[16])(perf, sizeof(TestDmusPMsg), &msg);
    CHECK(hr == S_OK && msg != NULL, "AllocPMsg(chain)");
    if (msg) {
        msg->dwFlags = 2; /* DMUS_PMSGF_MUSICTIME */
        msg->pTool = &tools[0];
        hr = ((SendPMsg_t)vt[11])(perf, msg);
        CHECK(hr == S_OK && total_hits == 80, "dmusic 80-tool chain hr=0x%08lx hits=%d (want 80)", (unsigned long)hr, total_hits);
    }

    /* 2-tool cycle terminates cleanly without hanging */
    ChainTool cyc[2];
    int cyc_hits = 0;
    cyc[0].lpVtbl = &kChainToolVtbl; cyc[0].refs = 1; cyc[0].next = &cyc[1]; cyc[0].hits = 0; cyc[0].total_hits = &cyc_hits;
    cyc[1].lpVtbl = &kChainToolVtbl; cyc[1].refs = 1; cyc[1].next = &cyc[0]; cyc[1].hits = 0; cyc[1].total_hits = &cyc_hits;
    TestDmusPMsg *cmsg = NULL;
    hr = ((AllocPMsg_t)vt[16])(perf, sizeof(TestDmusPMsg), &cmsg);
    CHECK(hr == S_OK && cmsg != NULL, "AllocPMsg(cycle)");
    if (cmsg) {
        cmsg->dwFlags = 2; /* DMUS_PMSGF_MUSICTIME */
        cmsg->pTool = &cyc[0];
        hr = ((SendPMsg_t)vt[11])(perf, cmsg);
        CHECK(hr == S_OK && cyc[0].hits == 1 && cyc[1].hits == 1 && cyc_hits == 2,
              "dmusic 2-tool cycle hr=0x%08lx hits=%d/%d (want 1/1)", (unsigned long)hr, cyc[0].hits, cyc[1].hits);
        cmsg->pTool = NULL;
        ((FreePMsg_t)vt[17])(perf, cmsg);
    }

    ((CloseDown_t)vt[38])(perf);
    ((Rel_t)vt[2])(perf);
}

/* ---- 4b. H52-UNI-09 ntdll_syscalls_ext >65536 Wow64 cross-process work list & cycle ---- */
typedef struct {
    uint32_t first;
    uint32_t counter;
} CpWorkHdr;

typedef struct {
    uint32_t next;
    uint32_t id;
    uint64_t addr;
    uint64_t size;
    uint32_t arg0, arg1, arg2, arg3;
} CpWorkEntry;

static void test_wow64_worklist_uncapped(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    if (!nt) return;
    typedef BOOLEAN (WINAPI *Push_t)(CpWorkHdr *, CpWorkEntry *, void **);
    typedef CpWorkEntry *(WINAPI *PopAll_t)(CpWorkHdr *, BOOLEAN *);
    Push_t pPush = (Push_t)GetProcAddress(nt, "RtlWow64PushCrossProcessWorkOntoWorkList");
    PopAll_t pPopAll = (PopAll_t)GetProcAddress(nt, "RtlWow64PopAllCrossProcessWorkFromWorkList");
    CHECK(pPush != NULL && pPopAll != NULL, "RtlWow64*CrossProcessWork exports");
    if (!pPush || !pPopAll) return;

    const uint32_t COUNT = 70000u; /* > old 65536 cap */
    size_t total_sz = sizeof(CpWorkHdr) + (size_t)COUNT * sizeof(CpWorkEntry);
    char *mem = (char *)VirtualAlloc(NULL, total_sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(mem != NULL, "VirtualAlloc 70000 work entries");
    if (!mem) return;

    CpWorkHdr *hdr = (CpWorkHdr *)mem;
    CpWorkEntry *entries = (CpWorkEntry *)(mem + sizeof(CpWorkHdr));
    hdr->first = 0;
    hdr->counter = 0;
    for (uint32_t i = 0; i < COUNT; i++) {
        entries[i].id = i + 1u;
        BOOLEAN ok = pPush(hdr, &entries[i], NULL);
        if (!ok) {
            CHECK(0, "Push failed at %u", (unsigned)i);
            break;
        }
    }
    BOOLEAN flush = 0;
    CpWorkEntry *head = pPopAll(hdr, &flush);
    CHECK(head != NULL && head->id == 1u, "PopAll 70000 entries head=%p id=%u", (void *)head, head ? (unsigned)head->id : 0u);
    if (head) {
        uint32_t walked = 0;
        CpWorkEntry *cur = head;
        while (cur && walked <= COUNT) {
            if (cur->id != walked + 1u) {
                CHECK(0, "order mismatch at %u got %u", (unsigned)walked, (unsigned)cur->id);
                break;
            }
            walked++;
            cur = cur->next ? (CpWorkEntry *)(mem + cur->next) : NULL;
        }
        CHECK(walked == COUNT, "walked %u entries want %u", (unsigned)walked, (unsigned)COUNT);
    }

    /* Corrupt 2-node cycle must return NULL without hanging */
    uint32_t off0 = (uint32_t)((char *)&entries[0] - mem);
    uint32_t off1 = (uint32_t)((char *)&entries[1] - mem);
    entries[0].next = off1;
    entries[1].next = off0;
    hdr->first = off0;
    CpWorkEntry *cyc_res = pPopAll(hdr, &flush);
    CHECK(cyc_res == NULL, "PopAll corrupt 2-node cycle must return NULL (got %p)", (void *)cyc_res);

    VirtualFree(mem, 0, MEM_RELEASE);
}

/* ---- 5. KeepLastError preservation across migrated exports ---- */
static void test_keep_last_error(void)
{
    const DWORD SENTINEL = 0x13572468u;
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "ntdll handle");
    if (!nt) return;

    typedef LONG (WINAPI *RtlU2MbSize_t)(ULONG *, const WCHAR *, ULONG);
    typedef ULONG (WINAPI *RtlGetCurDir_t)(ULONG, WCHAR *);
    typedef LONG (WINAPI *NtQSI_t)(ULONG, void *, ULONG, ULONG *);
    RtlU2MbSize_t pU2Mb = (RtlU2MbSize_t)GetProcAddress(nt, "RtlUnicodeToMultiByteSize");
    RtlGetCurDir_t pCurDir = (RtlGetCurDir_t)GetProcAddress(nt, "RtlGetCurrentDirectory_U");
    NtQSI_t pQsi = (NtQSI_t)GetProcAddress(nt, "NtQuerySystemInformation");

    if (pU2Mb) {
        ULONG bytes = 0;
        SetLastError(SENTINEL);
        pU2Mb(&bytes, L"hello", 10);
        CHECK(GetLastError() == SENTINEL, "RtlUnicodeToMultiByteSize preserved LastError (0x%08lx)", (unsigned long)GetLastError());
    }
    if (pCurDir) {
        WCHAR buf[MAX_PATH];
        SetLastError(SENTINEL);
        pCurDir(sizeof(buf), buf);
        CHECK(GetLastError() == SENTINEL, "RtlGetCurrentDirectory_U preserved LastError (0x%08lx)", (unsigned long)GetLastError());
    }
    if (pQsi) {
        BYTE small_buf[8];
        ULONG ret_len = 0;
        SetLastError(SENTINEL);
        (void)pQsi(0 /* SystemBasicInformation */, small_buf, sizeof(small_buf), &ret_len);
        CHECK(GetLastError() == SENTINEL, "NtQuerySystemInformation preserved LastError (0x%08lx)", (unsigned long)GetLastError());
    }
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(hr == S_OK || hr == S_FALSE, "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    test_mshtml_persist_load();
    test_unixlib_low_data();
    test_propsys_and_wmvcore_long_strings();
    test_dmusic_tool_chain_and_cycle();
    test_wow64_worklist_uncapped();
    test_keep_last_error();

    CoUninitialize();
    if (g_fails == 0) {
        printf("TEST_H52_P2_MSHTML_UNI9_1440 OK\n");
        return 0;
    }
    printf("TEST_H52_P2_MSHTML_UNI9_1440 FAILED (%d)\n", g_fails);
    return 1;
}
