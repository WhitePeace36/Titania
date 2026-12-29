/*
 * Focused regression test for Hunt 45/46 P1s:
 *   1. src/dshow_base.cpp (H45-MA-08, H45-MA-05, H46-DLK-05):
 *      - OutputPin::Connect guards get_type() AM_MEDIA_TYPE (pbFormat/pUnk) with UnwindUndo across
 *        try_connect AppCall SEH unwinds (verified via live pUnk refcount balance!).
 *      - OutputPin::on_connect & PassThruSeeking::up pass <2 GiB StackGuid IIDs to guest QueryInterface.
 *      - PassThruPosition 6 getters survive post-AppCall RO output pages (tt_probe_poke_copy -> E_POINTER).
 *      - BaseFilter::EnumPins / EnumPins::Clone / BasePin::EnumMediaTypes / EnumTypes::Clone /
 *        GetTypeInfo reject RO/NULL out-pointers cleanly without host SIGSEGV.
 *      - Renderer::on_stop stop_u unwinds stopping_ safely under lock_ after Decommit SEH unwind.
 *   2. src/dnsapi.cpp (H45-NFI-07 + H41-NIV-03 siblings):
 *      - DnsQueryRaw / DnsCancelQueryRaw: RO/bad arg safety, UDP roundtrip, cancel & double-cancel
 *        race safety (single callback, zero leak/UAF).
 *      - DnsQueryEx / DnsCancelQuery & DnsServiceRegister / DnsServiceRegisterCancel: RO arg checks,
 *        clean cancel/completion roundtrips.
 *      - DnsWriteQuestionToBuffer / DnsExtractRecordsFromMessage / DnsQueryConfig / DnsValidateServerStatus
 *        RO buffer safety & valid roundtrips.
 *   3. src/hid.cpp (H45-PRF-10):
 *      - High-frequency overlapped USB HID output reports (<=256 B SBO zero-alloc fast path) and
 *        multi-pending CancelIoEx single-pass compaction.
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0, g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        fflush(stdout); \
    } \
} while (0)

#define TEST_EXC_CODE 0xE0451440u

static jmp_buf g_jb;
static volatile LONG g_armed;
static DWORD g_main_tid;

static LONG CALLBACK veh_handler(EXCEPTION_POINTERS *ep)
{
    if (ep && ep->ExceptionRecord &&
        ep->ExceptionRecord->ExceptionCode == TEST_EXC_CODE &&
        GetCurrentThreadId() == g_main_tid &&
        InterlockedExchange(&g_armed, 0)) {
        longjmp(g_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

#define CATCH_EXC(stmt) __extension__({ \
    volatile int caught_ = 1; \
    InterlockedExchange(&g_armed, 1); \
    if (!setjmp(g_jb)) { stmt; caught_ = 0; InterlockedExchange(&g_armed, 0); } \
    caught_; \
})

static int guid_eq(const GUID *a, const GUID *b) { return a && b && memcmp(a, b, sizeof(GUID)) == 0; }
static void *vt_slot(void *obj, int slot) { return (*(void ***)obj)[slot]; }
static ULONG com_addref(void *p) { return p ? ((ULONG (WINAPI *)(void *))vt_slot(p, 1))(p) : 0; }
static ULONG com_rel(void *p) { return p ? ((ULONG (WINAPI *)(void *))vt_slot(p, 2))(p) : 0; }
static HRESULT com_qi(void *p, const GUID *iid, void **out)
{
    return ((HRESULT (WINAPI *)(void *, const GUID *, void **))vt_slot(p, 0))(p, iid, out);
}

/* ---------------- DirectShow GUIDs & structs ---------------- */
static const GUID T_IID_IUnknown        = { 0x00000000, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID T_CLSID_SampleGrabber = { 0xc1f400a0, 0x3f08, 0x11d3, { 0x9f, 0x0b, 0x00, 0x60, 0x08, 0x03, 0x9e, 0x37 } };
static const GUID T_CLSID_NullRenderer  = { 0xc1f400a4, 0x3f08, 0x11d3, { 0x9f, 0x0b, 0x00, 0x60, 0x08, 0x03, 0x9e, 0x37 } };
static const GUID T_CLSID_AsyncReader   = { 0xe436ebb5, 0x524f, 0x11ce, { 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID T_IID_IPin            = { 0x56a86891, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID T_IID_IBaseFilter     = { 0x56a86895, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID T_IID_IMemAllocator   = { 0x56a8689c, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID T_IID_IMemInputPin    = { 0x56a8689d, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID T_IID_IFileSource     = { 0x56a868a6, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID T_IID_IMediaPosition  = { 0x56a868b2, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID T_IID_IMediaSeeking   = { 0x36b73880, 0xc2c8, 0x11cf, { 0x8b, 0x46, 0x00, 0x80, 0x5f, 0x6c, 0xef, 0x60 } };
static const GUID T_MEDIATYPE_Stream    = { 0xe436eb83, 0x524f, 0x11ce, { 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID T_MEDIATYPE_Video     = { 0x73646976, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID T_MEDIASUBTYPE_RGB32  = { 0xe436eb7e, 0x524f, 0x11ce, { 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID T_FORMAT_None         = { 0x0f6417d6, 0xc318, 0x11d0, { 0xa4, 0x3f, 0x00, 0xa0, 0xc9, 0x22, 0x31, 0x96 } };

typedef struct {
    GUID majortype;
    GUID subtype;
    BOOL bFixedSizeSamples;
    BOOL bTemporalCompression;
    ULONG lSampleSize;
    GUID formattype;
    void *pUnk;
    ULONG cbFormat;
    BYTE *pbFormat;
} T_AM_MEDIA_TYPE;

/* Tracked IUnknown attached to AM_MEDIA_TYPE::pUnk to prove zero SEH unwind leaks */
typedef struct {
    void **vt;
    volatile LONG ref;
} TrackedUnk;

static HRESULT WINAPI tunk_qi(TrackedUnk *o, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    if (guid_eq(iid, &T_IID_IUnknown)) { InterlockedIncrement(&o->ref); *out = o; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tunk_addref(TrackedUnk *o) { return (ULONG)InterlockedIncrement(&o->ref); }
static ULONG WINAPI tunk_release(TrackedUnk *o) { return (ULONG)InterlockedDecrement(&o->ref); }
static void *g_tunk_vt[3] = { (void *)tunk_qi, (void *)tunk_addref, (void *)tunk_release };

/* Mock receiver IPin for OutputPin::Connect & OutputPin::on_connect */
typedef struct {
    void **vt;
    volatile LONG ref;
    int raise_in_recv;
    int seen_qi_mip;
    int mip_iid_low2g;
} MockRecvPin;

static HRESULT WINAPI mrecv_qi(MockRecvPin *o, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (guid_eq(iid, &T_IID_IUnknown) || guid_eq(iid, &T_IID_IPin)) {
        InterlockedIncrement(&o->ref);
        *out = o;
        return S_OK;
    }
    if (guid_eq(iid, &T_IID_IMemInputPin)) {
        o->seen_qi_mip++;
        o->mip_iid_low2g = (sizeof(void *) == 8) || ((uintptr_t)iid < 0x80000000u);
        return E_NOINTERFACE;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI mrecv_addref(MockRecvPin *o) { return (ULONG)InterlockedIncrement(&o->ref); }
static ULONG WINAPI mrecv_release(MockRecvPin *o) { return (ULONG)InterlockedDecrement(&o->ref); }
static HRESULT WINAPI mrecv_notimpl(void *o) { (void)o; return E_NOTIMPL; }
static HRESULT WINAPI mrecv_ok(void *o) { (void)o; return S_OK; }
static HRESULT WINAPI mrecv_receive_conn(MockRecvPin *o, void *peer, const T_AM_MEDIA_TYPE *mt)
{
    (void)peer;
    if (mt && sizeof(void *) == 4) {
        CHECK((uintptr_t)mt < 0x80000000u, "ReceiveConnection mt arg <2GiB on i386 (%p)", mt);
    }
    if (o->raise_in_recv) {
        RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    }
    return S_OK;
}
static HRESULT WINAPI mrecv_query_dir(MockRecvPin *o, int *dir)
{
    (void)o;
    if (dir) *dir = 0; /* PINDIR_INPUT */
    return S_OK;
}

/* Mock upstream IPin + IMediaSeeking for PassThruSeeking / PassThruPosition */
typedef struct MockSeekPin MockSeekPin;
typedef struct {
    void **vt;
    MockSeekPin *owner;
} MockSeekIface;

struct MockSeekPin {
    void **vt;
    volatile LONG ref;
    MockSeekIface seek;
    int seen_qi_seek;
    int seek_iid_low2g;
    void *flip_page;
};

static HRESULT WINAPI mseek_qi(MockSeekIface *s, const GUID *iid, void **out);
static ULONG WINAPI mseek_addref(MockSeekIface *s) { return (ULONG)InterlockedIncrement(&s->owner->ref); }
static ULONG WINAPI mseek_release(MockSeekIface *s) { return (ULONG)InterlockedDecrement(&s->owner->ref); }

static void maybe_flip_ro(MockSeekPin *p)
{
    if (p->flip_page) {
        DWORD old = 0;
        VirtualProtect(p->flip_page, 4096, PAGE_READONLY, &old);
    }
}

static HRESULT WINAPI mseek_get_caps(MockSeekIface *s, DWORD *caps) { (void)s; if (caps) *caps = 0x7; return S_OK; }
static HRESULT WINAPI mseek_check_caps(MockSeekIface *s, DWORD *caps)
{
    maybe_flip_ro(s->owner);
    return (caps && (*caps & 0x6)) ? S_OK : S_FALSE;
}
static HRESULT WINAPI mseek_notimpl(void *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI mseek_get_dur(MockSeekIface *s, LONGLONG *d) { maybe_flip_ro(s->owner); if (d) *d = 50000000LL; return S_OK; }
static HRESULT WINAPI mseek_get_stop(MockSeekIface *s, LONGLONG *d) { maybe_flip_ro(s->owner); if (d) *d = 40000000LL; return S_OK; }
static HRESULT WINAPI mseek_get_cur(MockSeekIface *s, LONGLONG *d) { maybe_flip_ro(s->owner); if (d) *d = 15000000LL; return S_OK; }
static HRESULT WINAPI mseek_get_preroll(MockSeekIface *s, LONGLONG *d) { maybe_flip_ro(s->owner); if (d) *d = 2500000LL; return S_OK; }
static HRESULT WINAPI mseek_get_rate(MockSeekIface *s, double *r) { (void)s; if (r) *r = 1.0; return S_OK; }

static HRESULT WINAPI mspin_qi(MockSeekPin *o, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (guid_eq(iid, &T_IID_IUnknown) || guid_eq(iid, &T_IID_IPin)) {
        InterlockedIncrement(&o->ref);
        *out = o;
        return S_OK;
    }
    if (guid_eq(iid, &T_IID_IMediaSeeking)) {
        o->seen_qi_seek++;
        o->seek_iid_low2g = (sizeof(void *) == 8) || ((uintptr_t)iid < 0x80000000u);
        InterlockedIncrement(&o->ref);
        *out = &o->seek;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static HRESULT WINAPI mseek_qi(MockSeekIface *s, const GUID *iid, void **out) { return mspin_qi(s->owner, iid, out); }
static ULONG WINAPI mspin_addref(MockSeekPin *o) { return (ULONG)InterlockedIncrement(&o->ref); }
static ULONG WINAPI mspin_release(MockSeekPin *o) { return (ULONG)InterlockedDecrement(&o->ref); }
static HRESULT WINAPI mspin_query_dir(MockSeekPin *o, int *dir) { (void)o; if (dir) *dir = 1; /* PINDIR_OUTPUT */ return S_OK; }

/* Mock IMemAllocator whose Decommit raises SEH once to test Renderer::on_stop stop_u */
typedef struct {
    void **vt;
    volatile LONG ref;
    int raise_decommit;
    int decommit_calls;
} MockAlloc;

static HRESULT WINAPI malloc_qi(MockAlloc *o, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    if (guid_eq(iid, &T_IID_IUnknown) || guid_eq(iid, &T_IID_IMemAllocator)) {
        InterlockedIncrement(&o->ref);
        *out = o;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI malloc_addref(MockAlloc *o) { return (ULONG)InterlockedIncrement(&o->ref); }
static ULONG WINAPI malloc_release(MockAlloc *o) { return (ULONG)InterlockedDecrement(&o->ref); }
static HRESULT WINAPI malloc_ok(void *o) { (void)o; return S_OK; }
static HRESULT WINAPI malloc_decommit(MockAlloc *o)
{
    o->decommit_calls++;
    if (o->raise_decommit) {
        o->raise_decommit = 0;
        RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    }
    return S_OK;
}

/* Minimal mock IMediaSample for Renderer Receive check after on_stop unwind */
typedef struct {
    void **vt;
    volatile LONG ref;
    BYTE buf[16];
} MockSample;
static HRESULT WINAPI msamp_qi(MockSample *o, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    if (guid_eq(iid, &T_IID_IUnknown)) { InterlockedIncrement(&o->ref); *out = o; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI msamp_addref(MockSample *o) { return (ULONG)InterlockedIncrement(&o->ref); }
static ULONG WINAPI msamp_release(MockSample *o) { return (ULONG)InterlockedDecrement(&o->ref); }
static HRESULT WINAPI msamp_get_ptr(MockSample *o, BYTE **p) { if (p) *p = o->buf; return S_OK; }
static LONG WINAPI msamp_get_size(MockSample *o) { (void)o; return 16; }
static HRESULT WINAPI msamp_get_time(MockSample *o, LONGLONG *s, LONGLONG *e) { (void)o; if (s) *s = 0; if (e) *e = 100000; return S_OK; }
static HRESULT WINAPI msamp_ok(void *o) { (void)o; return S_OK; }
static HRESULT WINAPI msamp_false(void *o) { (void)o; return S_FALSE; }

static void test_dshow_base(void)
{
    HMODULE ole = LoadLibraryA("ole32.dll");
    HMODULE oleaut = LoadLibraryA("oleaut32.dll");
    CHECK(ole != NULL, "LoadLibrary ole32");
    if (!ole) return;
    typedef HRESULT (WINAPI *pCoInit)(void *, DWORD);
    typedef void (WINAPI *pCoUninit)(void);
    typedef HRESULT (WINAPI *pCoCreate)(const GUID *, void *, DWORD, const GUID *, void **);
    typedef void (WINAPI *pSysFree)(WCHAR *);
    pCoInit fnInit = (pCoInit)(void *)GetProcAddress(ole, "CoInitializeEx");
    pCoUninit fnUninit = (pCoUninit)(void *)GetProcAddress(ole, "CoUninitialize");
    pCoCreate fnCreate = (pCoCreate)(void *)GetProcAddress(ole, "CoCreateInstance");
    pSysFree fnSysFree = oleaut ? (pSysFree)(void *)GetProcAddress(oleaut, "SysFreeString") : NULL;
    CHECK(fnInit && fnUninit && fnCreate, "ole32 exports");
    if (!fnInit || !fnUninit || !fnCreate) return;
    fnInit(NULL, 0);

    /* Allocate a read-only page for negative out-pointer checks */
    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(ro_page != NULL, "VirtualAlloc ro_page");

    /* 1a. H45-MA-08 OutputPin::Connect UnwindUndo + H45-MA-05 StackGuid(IID_IMemInputPin) */
    char tmp_dir[MAX_PATH], tmp_path[MAX_PATH];
    WCHAR tmp_wpath[MAX_PATH];
    GetTempPathA(sizeof tmp_dir, tmp_dir);
    snprintf(tmp_path, sizeof tmp_path, "%sh45_dshb_%lu.bin", tmp_dir, (unsigned long)GetCurrentProcessId());
    HANDLE hf = CreateFileA(tmp_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create temp media file");
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        BYTE payload[64];
        memset(payload, 0x42, sizeof payload);
        WriteFile(hf, payload, sizeof payload, &wr, NULL);
        CloseHandle(hf);
    }
    MultiByteToWideChar(CP_ACP, 0, tmp_path, -1, tmp_wpath, MAX_PATH);

    void *src_filt = NULL;
    HRESULT hr = fnCreate(&T_CLSID_AsyncReader, NULL, 1 /* CLSCTX_INPROC_SERVER */, &T_IID_IBaseFilter, &src_filt);
    CHECK(SUCCEEDED(hr) && src_filt != NULL, "create AsyncReader hr=%#lx", (unsigned long)hr);
    if (src_filt) {
        void *fsrc = NULL;
        hr = com_qi(src_filt, &T_IID_IFileSource, &fsrc);
        CHECK(SUCCEEDED(hr) && fsrc != NULL, "QI IFileSourceFilter hr=%#lx", (unsigned long)hr);
        TrackedUnk tunk = { g_tunk_vt, 1 };
        BYTE fmt_bytes[16] = { 1, 2, 3, 4 };
        T_AM_MEDIA_TYPE load_mt;
        memset(&load_mt, 0, sizeof load_mt);
        load_mt.majortype = T_MEDIATYPE_Stream;
        load_mt.formattype = T_FORMAT_None;
        load_mt.bFixedSizeSamples = TRUE;
        load_mt.lSampleSize = 1;
        load_mt.pUnk = &tunk;
        load_mt.cbFormat = sizeof fmt_bytes;
        load_mt.pbFormat = fmt_bytes;
        if (fsrc) {
            /* IFileSourceFilter::Load is slot 3 */
            hr = ((HRESULT (WINAPI *)(void *, const WCHAR *, const T_AM_MEDIA_TYPE *))vt_slot(fsrc, 3))(fsrc, tmp_wpath, &load_mt);
            CHECK(SUCCEEDED(hr), "AsyncReader Load hr=%#lx", (unsigned long)hr);
            com_rel(fsrc);
        }

        void *ep = NULL;
        hr = ((HRESULT (WINAPI *)(void *, void **))vt_slot(src_filt, 10))(src_filt, &ep);
        CHECK(SUCCEEDED(hr) && ep != NULL, "AsyncReader EnumPins valid");
        void *out_pin = NULL;
        if (ep) {
            ULONG got = 0;
            hr = ((HRESULT (WINAPI *)(void *, ULONG, void **, ULONG *))vt_slot(ep, 3))(ep, 1, &out_pin, &got);
            CHECK(hr == S_OK && got == 1 && out_pin != NULL, "AsyncReader EnumPins::Next out_pin");
            com_rel(ep);
        }

        if (out_pin) {
            /* BasePin::EnumMediaTypes & EnumTypes::Clone RO checks */
            if (ro_page) {
                CHECK(((HRESULT (WINAPI *)(void *, void **))vt_slot(out_pin, 12))(out_pin, (void **)ro_page) == E_POINTER, "EnumMediaTypes(RO)");
            }
            void *em = NULL;
            CHECK(SUCCEEDED(((HRESULT (WINAPI *)(void *, void **))vt_slot(out_pin, 12))(out_pin, &em)) && em != NULL, "EnumMediaTypes valid");
            if (em) {
                if (ro_page) {
                    CHECK(((HRESULT (WINAPI *)(void *, void **))vt_slot(em, 6))(em, (void **)ro_page) == E_POINTER, "EnumTypes::Clone(RO)");
                }
                void *em2 = NULL;
                CHECK(SUCCEEDED(((HRESULT (WINAPI *)(void *, void **))vt_slot(em, 6))(em, &em2)) && em2 != NULL, "EnumTypes::Clone valid");
                if (em2) com_rel(em2);
                com_rel(em);
            }

            void *recv_vt[18];
            for (int i = 0; i < 18; i++) recv_vt[i] = (void *)mrecv_notimpl;
            recv_vt[0] = (void *)mrecv_qi;
            recv_vt[1] = (void *)mrecv_addref;
            recv_vt[2] = (void *)mrecv_release;
            recv_vt[4] = (void *)mrecv_receive_conn;
            recv_vt[5] = (void *)mrecv_ok; /* Disconnect */
            recv_vt[9] = (void *)mrecv_query_dir;
            /* slot 12 EnumMediaTypes = mrecv_notimpl -> forces OutputPin::Connect into get_type(i, t) loop! */

            MockRecvPin mrecv = { recv_vt, 1, 1, 0, 0 };
            LONG base_refs = tunk.ref;
            for (int iter = 0; iter < 8; iter++) {
                int caught = CATCH_EXC(((HRESULT (WINAPI *)(void *, void *, const T_AM_MEDIA_TYPE *))vt_slot(out_pin, 3))(out_pin, &mrecv, NULL));
                CHECK(caught == 1, "OutputPin::Connect SEH caught iter=%d", iter);
            }
            CHECK(tunk.ref == base_refs, "H45-MA-08 OutputPin::Connect SEH unwind leaked t.pUnk (ref=%ld want=%ld)",
                  (long)tunk.ref, (long)base_refs);

            /* Disconnect and verify pUnk balanced; then test OutputPin::on_connect via push-mode SampleGrabber */
            mrecv.raise_in_recv = 0;
            hr = ((HRESULT (WINAPI *)(void *, void *, const T_AM_MEDIA_TYPE *))vt_slot(out_pin, 3))(out_pin, &mrecv, NULL);
            CHECK(SUCCEEDED(hr), "AsyncReader OutputPin::Connect succeeds after SEH unwinds hr=%#lx", (unsigned long)hr);
            ((HRESULT (WINAPI *)(void *))vt_slot(out_pin, 5))(out_pin);
            CHECK(tunk.ref == base_refs, "pUnk balanced after Disconnect (ref=%ld want=%ld)",
                  (long)tunk.ref, (long)base_refs);

            com_rel(out_pin);
        }
        com_rel(src_filt);
    }
    DeleteFileA(tmp_path);

    /* Push-mode OutputPin::on_connect -> QI(StackGuid(IID_IMemInputPin)) */
    {
        void *sg = NULL;
        hr = fnCreate(&T_CLSID_SampleGrabber, NULL, 1, &T_IID_IBaseFilter, &sg);
        CHECK(SUCCEEDED(hr) && sg != NULL, "create SampleGrabber hr=%#lx", (unsigned long)hr);
        if (sg) {
            void *sg_out = NULL;
            /* IBaseFilter::FindPin(L"Out", &sg_out) is slot 11 */
            hr = ((HRESULT (WINAPI *)(void *, const WCHAR *, void **))vt_slot(sg, 11))(sg, L"Out", &sg_out);
            CHECK(SUCCEEDED(hr) && sg_out != NULL, "SampleGrabber FindPin(Out) hr=%#lx", (unsigned long)hr);
            if (sg_out) {
                void *recv_vt[18];
                for (int i = 0; i < 18; i++) recv_vt[i] = (void *)mrecv_notimpl;
                recv_vt[0] = (void *)mrecv_qi;
                recv_vt[1] = (void *)mrecv_addref;
                recv_vt[2] = (void *)mrecv_release;
                recv_vt[4] = (void *)mrecv_receive_conn;
                recv_vt[5] = (void *)mrecv_ok;
                recv_vt[9] = (void *)mrecv_query_dir;
                MockRecvPin mrecv = { recv_vt, 1, 0, 0, 0 };
                T_AM_MEDIA_TYPE pmt;
                memset(&pmt, 0, sizeof pmt);
                pmt.majortype = T_MEDIATYPE_Video;
                pmt.subtype = T_MEDIASUBTYPE_RGB32;
                pmt.formattype = T_FORMAT_None;
                pmt.bFixedSizeSamples = TRUE;
                pmt.lSampleSize = 16;
                hr = ((HRESULT (WINAPI *)(void *, void *, const T_AM_MEDIA_TYPE *))vt_slot(sg_out, 3))(sg_out, &mrecv, &pmt);
                CHECK(hr == E_NOINTERFACE && mrecv.seen_qi_mip >= 1,
                      "OutputPin::on_connect called QI(IMemInputPin) hr=%#lx seen=%d", (unsigned long)hr, mrecv.seen_qi_mip);
                CHECK(mrecv.mip_iid_low2g == 1, "H45-MA-05 IID_IMemInputPin <2GiB on i386");
                com_rel(sg_out);
            }
            com_rel(sg);
        }
    }

    /* 1b. H45-MA-05 PassThruSeeking StackGuid(IID_IMediaSeeking) + H45-MA-08 PassThruPosition RO + H46-DLK-05 Renderer::on_stop */
    void *null_rend = NULL;
    hr = fnCreate(&T_CLSID_NullRenderer, NULL, 1, &T_IID_IBaseFilter, &null_rend);
    CHECK(SUCCEEDED(hr) && null_rend != NULL, "create NullRenderer hr=%#lx", (unsigned long)hr);
    if (null_rend) {
        /* BaseFilter::EnumPins & EnumPins::Clone (src/dshow_base.cpp) RO/NULL checks */
        CHECK(((HRESULT (WINAPI *)(void *, void **))vt_slot(null_rend, 10))(null_rend, NULL) == E_POINTER, "BaseFilter::EnumPins(NULL)");
        if (ro_page) {
            CHECK(((HRESULT (WINAPI *)(void *, void **))vt_slot(null_rend, 10))(null_rend, (void **)ro_page) == E_POINTER, "BaseFilter::EnumPins(RO)");
        }
        void *ep = NULL, *in_pin = NULL;
        if (SUCCEEDED(((HRESULT (WINAPI *)(void *, void **))vt_slot(null_rend, 10))(null_rend, &ep)) && ep) {
            if (ro_page) {
                CHECK(((HRESULT (WINAPI *)(void *, void **))vt_slot(ep, 6))(ep, (void **)ro_page) == E_POINTER, "EnumPins::Clone(RO)");
            }
            void *ep2 = NULL;
            CHECK(SUCCEEDED(((HRESULT (WINAPI *)(void *, void **))vt_slot(ep, 6))(ep, &ep2)) && ep2 != NULL, "EnumPins::Clone valid");
            if (ep2) com_rel(ep2);
            ULONG got = 0;
            ((HRESULT (WINAPI *)(void *, ULONG, void **, ULONG *))vt_slot(ep, 3))(ep, 1, &in_pin, &got);
            com_rel(ep);
        }
        CHECK(in_pin != NULL, "NullRenderer input pin");

        void *spin_vt[18], *seek_vt[20];
        for (int i = 0; i < 18; i++) spin_vt[i] = (void *)mrecv_notimpl;
        spin_vt[0] = (void *)mspin_qi;
        spin_vt[1] = (void *)mspin_addref;
        spin_vt[2] = (void *)mspin_release;
        spin_vt[5] = (void *)mrecv_ok; /* Disconnect */
        spin_vt[9] = (void *)mspin_query_dir;

        for (int i = 0; i < 20; i++) seek_vt[i] = (void *)mseek_notimpl;
        seek_vt[0] = (void *)mseek_qi;
        seek_vt[1] = (void *)mseek_addref;
        seek_vt[2] = (void *)mseek_release;
        seek_vt[3] = (void *)mseek_get_caps;
        seek_vt[4] = (void *)mseek_check_caps;
        seek_vt[10] = (void *)mseek_get_dur;
        seek_vt[11] = (void *)mseek_get_stop;
        seek_vt[12] = (void *)mseek_get_cur;
        seek_vt[18] = (void *)mseek_get_rate;
        seek_vt[19] = (void *)mseek_get_preroll;

        MockSeekPin mspin;
        memset(&mspin, 0, sizeof mspin);
        mspin.vt = spin_vt;
        mspin.ref = 1;
        mspin.seek.vt = seek_vt;
        mspin.seek.owner = &mspin;

        T_AM_MEDIA_TYPE vmt;
        memset(&vmt, 0, sizeof vmt);
        vmt.majortype = T_MEDIATYPE_Video;
        vmt.subtype = T_MEDIASUBTYPE_RGB32;
        vmt.formattype = T_FORMAT_None;
        vmt.bFixedSizeSamples = TRUE;
        vmt.lSampleSize = 16;

        if (in_pin) {
            hr = ((HRESULT (WINAPI *)(void *, void *, const T_AM_MEDIA_TYPE *))vt_slot(in_pin, 4))(in_pin, &mspin, &vmt);
            CHECK(SUCCEEDED(hr), "NullRenderer ReceiveConnection hr=%#lx", (unsigned long)hr);
        }

        void *mpos = NULL;
        hr = com_qi(null_rend, &T_IID_IMediaPosition, &mpos);
        CHECK(SUCCEEDED(hr) && mpos != NULL, "QI IMediaPosition hr=%#lx", (unsigned long)hr);
        if (mpos) {
            /* IDispatch::GetTypeInfo RO check + valid GetDocumentation */
            if (ro_page) {
                CHECK(((HRESULT (WINAPI *)(void *, UINT, LCID, void **))vt_slot(mpos, 4))(mpos, 0, 0, (void **)ro_page) == E_POINTER,
                      "IMediaPosition::GetTypeInfo(RO)");
            }
            void *ti = NULL;
            CHECK(SUCCEEDED(((HRESULT (WINAPI *)(void *, UINT, LCID, void **))vt_slot(mpos, 4))(mpos, 0, 0, &ti)) && ti != NULL,
                  "IMediaPosition::GetTypeInfo valid");
            if (ti) {
                WCHAR *doc_name = NULL;
                /* ITypeInfo::GetDocumentation is slot 12 */
                CHECK(SUCCEEDED(((HRESULT (WINAPI *)(void *, LONG, WCHAR **, WCHAR **, DWORD *, WCHAR **))vt_slot(ti, 12))(
                      ti, -1, &doc_name, NULL, NULL, NULL)) && doc_name != NULL, "GetDocumentation valid");
                if (doc_name && fnSysFree) fnSysFree(doc_name);
                com_rel(ti);
            }

            /* Normal PassThruPosition calls + StackGuid(IID_IMediaSeeking) < 2 GiB check */
            double d = 0, cur = 0, stp = 0, pre = 0;
            LONG csf = 0, csb = 0;
            CHECK(((HRESULT (WINAPI *)(void *, double *))vt_slot(mpos, 7))(mpos, &d) == S_OK && d == 5.0, "get_Duration=%f", d);
            CHECK(((HRESULT (WINAPI *)(void *, double *))vt_slot(mpos, 9))(mpos, &cur) == S_OK && cur == 1.5, "get_CurrentPosition=%f", cur);
            CHECK(((HRESULT (WINAPI *)(void *, double *))vt_slot(mpos, 10))(mpos, &stp) == S_OK && stp == 4.0, "get_StopTime=%f", stp);
            CHECK(((HRESULT (WINAPI *)(void *, double *))vt_slot(mpos, 12))(mpos, &pre) == S_OK && pre == 0.25, "get_PrerollTime=%f", pre);
            CHECK(((HRESULT (WINAPI *)(void *, LONG *))vt_slot(mpos, 16))(mpos, &csf) == S_OK && csf == -1, "CanSeekForward=%ld", (long)csf);
            CHECK(((HRESULT (WINAPI *)(void *, LONG *))vt_slot(mpos, 17))(mpos, &csb) == S_OK && csb == -1, "CanSeekBackward=%ld", (long)csb);
            CHECK(mspin.seen_qi_seek >= 1 && mspin.seek_iid_low2g == 1,
                  "H45-MA-05 PassThruSeeking IID_IMediaSeeking <2GiB (seen=%d low2g=%d)", mspin.seen_qi_seek, mspin.seek_iid_low2g);

            /* Post-AppCall RW -> RO page flip inside IMediaSeeking callbacks: must return E_POINTER, never SIGSEGV! */
            void *flip_pg = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            CHECK(flip_pg != NULL, "VirtualAlloc flip_pg");
            if (flip_pg) {
                DWORD old = 0;
                mspin.flip_page = flip_pg;
                VirtualProtect(flip_pg, 4096, PAGE_READWRITE, &old);
                CHECK(((HRESULT (WINAPI *)(void *, double *))vt_slot(mpos, 7))(mpos, (double *)flip_pg) == E_POINTER, "get_Duration post-AppCall RO");
                VirtualProtect(flip_pg, 4096, PAGE_READWRITE, &old);
                CHECK(((HRESULT (WINAPI *)(void *, double *))vt_slot(mpos, 9))(mpos, (double *)flip_pg) == E_POINTER, "get_CurrentPosition post-AppCall RO");
                VirtualProtect(flip_pg, 4096, PAGE_READWRITE, &old);
                CHECK(((HRESULT (WINAPI *)(void *, double *))vt_slot(mpos, 10))(mpos, (double *)flip_pg) == E_POINTER, "get_StopTime post-AppCall RO");
                VirtualProtect(flip_pg, 4096, PAGE_READWRITE, &old);
                CHECK(((HRESULT (WINAPI *)(void *, double *))vt_slot(mpos, 12))(mpos, (double *)flip_pg) == E_POINTER, "get_PrerollTime post-AppCall RO");
                VirtualProtect(flip_pg, 4096, PAGE_READWRITE, &old);
                CHECK(((HRESULT (WINAPI *)(void *, LONG *))vt_slot(mpos, 16))(mpos, (LONG *)flip_pg) == E_POINTER, "CanSeekForward post-AppCall RO");
                VirtualProtect(flip_pg, 4096, PAGE_READWRITE, &old);
                CHECK(((HRESULT (WINAPI *)(void *, LONG *))vt_slot(mpos, 17))(mpos, (LONG *)flip_pg) == E_POINTER, "CanSeekBackward post-AppCall RO");
                mspin.flip_page = NULL;
                VirtualFree(flip_pg, 0, MEM_RELEASE);
            }
            com_rel(mpos);
        }

        /* 1c. H46-DLK-05 Renderer::on_stop stop_u unwind safety */
        if (in_pin) {
            void *mip = NULL;
            hr = com_qi(in_pin, &T_IID_IMemInputPin, &mip);
            CHECK(SUCCEEDED(hr) && mip != NULL, "NullRenderer QI IMemInputPin");
            if (mip) {
                void *alloc_vt[9];
                for (int i = 0; i < 9; i++) alloc_vt[i] = (void *)malloc_ok;
                alloc_vt[0] = (void *)malloc_qi;
                alloc_vt[1] = (void *)malloc_addref;
                alloc_vt[2] = (void *)malloc_release;
                alloc_vt[6] = (void *)malloc_decommit;
                MockAlloc ma = { alloc_vt, 1, 1, 0 };

                /* IMemInputPin::NotifyAllocator is slot 4 */
                CHECK(SUCCEEDED(((HRESULT (WINAPI *)(void *, void *, BOOL))vt_slot(mip, 4))(mip, &ma, FALSE)), "NotifyAllocator");
                /* IBaseFilter::Pause (slot 5), Stop (slot 4), Run (slot 6) */
                ((HRESULT (WINAPI *)(void *))vt_slot(null_rend, 5))(null_rend);
                int caught = CATCH_EXC(((HRESULT (WINAPI *)(void *))vt_slot(null_rend, 4))(null_rend));
                CHECK(caught == 1 && ma.decommit_calls == 1, "Renderer::Stop Decommit SEH unwind caught=%d calls=%d", caught, ma.decommit_calls);

                /* After SEH unwind in on_stop, lock_ must be released and stopping_ must be 0 so Run + Receive succeed! */
                CHECK(SUCCEEDED(((HRESULT (WINAPI *)(void *))vt_slot(null_rend, 4))(null_rend)), "Renderer::Stop after unwind");
                CHECK(SUCCEEDED(((HRESULT (WINAPI *)(void *, LONGLONG))vt_slot(null_rend, 6))(null_rend, 0)), "Renderer::Run after unwind");

                void *samp_vt[20];
                for (int i = 0; i < 20; i++) samp_vt[i] = (void *)msamp_ok;
                samp_vt[0] = (void *)msamp_qi;
                samp_vt[1] = (void *)msamp_addref;
                samp_vt[2] = (void *)msamp_release;
                samp_vt[3] = (void *)msamp_get_ptr;
                samp_vt[4] = (void *)msamp_get_size;
                samp_vt[5] = (void *)msamp_get_time;
                samp_vt[7] = (void *)msamp_false;
                samp_vt[9] = (void *)msamp_false;
                samp_vt[11] = (void *)msamp_get_size;
                MockSample ms = { samp_vt, 1, { 0 } };
                /* IMemInputPin::Receive is slot 6 */
                hr = ((HRESULT (WINAPI *)(void *, void *))vt_slot(mip, 6))(mip, &ms);
                CHECK(hr == S_OK, "H46-DLK-05 Renderer::Receive after Stop unwind hr=%#lx", (unsigned long)hr);
                ((HRESULT (WINAPI *)(void *))vt_slot(null_rend, 4))(null_rend);
                com_rel(mip);
            }
            ((HRESULT (WINAPI *)(void *))vt_slot(in_pin, 5))(in_pin);
            com_rel(in_pin);
        }
        com_rel(null_rend);
    }

    if (ro_page) VirtualFree(ro_page, 0, MEM_RELEASE);
    fnUninit();
}

/* ---------------- DNSAPI tests (H45-NFI-07 + H41-NIV-03 siblings) ---------------- */
typedef struct {
    ULONG dwServerType;
    ULONG64 ullFlags;
    void *pwszTemplate;
    BYTE MaxSa[32];
} T_DNS_CUSTOM_SERVER;

typedef struct {
    ULONG version;
    LONG queryStatus;
    ULONG64 queryOptions;
    ULONG64 queryRawOptions;
    ULONG64 responseFlags;
    ULONG queryRawResponseSize;
    BYTE *queryRawResponse;
    void *queryRecords;
    ULONG protocol;
    BYTE maxSa[32];
} T_DNS_RAW_RES;

typedef void (WINAPI *t_dns_raw_cb)(void *, T_DNS_RAW_RES *);

typedef struct {
    ULONG version;
    ULONG resultsVersion;
    ULONG dnsQueryRawSize;
    BYTE *dnsQueryRaw;
    WCHAR *dnsQueryName;
    USHORT dnsQueryType;
    ULONG64 queryOptions;
    ULONG interfaceIndex;
    t_dns_raw_cb queryCompletionCallback;
    void *queryContext;
    ULONG64 queryRawOptions;
    ULONG customServersSize;
    T_DNS_CUSTOM_SERVER *customServers;
    ULONG protocol;
    BYTE maxSa[32];
} T_DNS_RAW_REQ;

typedef struct {
    ULONG Version;
    LONG QueryStatus;
    ULONG64 QueryOptions;
    void *pQueryRecords;
    void *Reserved;
} T_DNS_QUERY_RESULT;

typedef void (WINAPI *t_dns_ex_cb)(void *, T_DNS_QUERY_RESULT *);

typedef struct {
    ULONG Version;
    const WCHAR *QueryName;
    WORD QueryType;
    ULONG64 QueryOptions;
    void *pDnsServerList;
    ULONG InterfaceIndex;
    t_dns_ex_cb pQueryCompletionCallback;
    void *pQueryContext;
} T_DNS_QUERY_REQUEST;

typedef struct { char Reserved[32]; } T_DNS_QUERY_CANCEL;

typedef struct {
    WCHAR *pszInstanceName;
    WCHAR *pszHostName;
    DWORD *ip4Address;
    BYTE *ip6Address;
    WORD wPort;
    WORD wPriority;
    WORD wWeight;
    DWORD dwPropertyCount;
    WCHAR **keys;
    WCHAR **values;
    DWORD dwInterfaceIndex;
} T_DNS_SVC_INSTANCE;

typedef struct {
    ULONG Version;
    ULONG InterfaceIndex;
    T_DNS_SVC_INSTANCE *pServiceInstance;
    void (WINAPI *pRegisterCompletionCallback)(DWORD, void *, T_DNS_SVC_INSTANCE *);
    void *pQueryContext;
    HANDLE hCredentials;
    BOOL unicastEnabled;
} T_DNS_SVC_REG_REQ;

typedef struct { void *reserved; } T_DNS_SVC_CANCEL;

typedef void (WINAPI *pDnsQueryRawResultFree_t)(void *);
static pDnsQueryRawResultFree_t g_dns_raw_free;

struct raw_cb_ctx {
    HANDLE ev;
    volatile LONG calls;
    volatile LONG status;
    volatile ULONG sz;
};

static void WINAPI test_raw_cb(void *ctx, T_DNS_RAW_RES *res)
{
    struct raw_cb_ctx *c = (struct raw_cb_ctx *)ctx;
    InterlockedIncrement(&c->calls);
    if (res) {
        c->status = res->queryStatus;
        c->sz = res->queryRawResponseSize;
        if (g_dns_raw_free) g_dns_raw_free(res);
    }
    SetEvent(c->ev);
}

struct ex_cb_ctx {
    HANDLE ev;
    volatile LONG calls;
    volatile LONG status;
};

static void WINAPI test_ex_cb(void *ctx, T_DNS_QUERY_RESULT *res)
{
    struct ex_cb_ctx *c = (struct ex_cb_ctx *)ctx;
    InterlockedIncrement(&c->calls);
    if (res) c->status = res->QueryStatus;
    SetEvent(c->ev);
}

struct reg_cb_ctx {
    HANDLE ev;
    volatile LONG calls;
    volatile DWORD status;
    void (WINAPI *free_inst)(T_DNS_SVC_INSTANCE *);
};

static void WINAPI test_reg_cb(DWORD st, void *ctx, T_DNS_SVC_INSTANCE *inst)
{
    struct reg_cb_ctx *c = (struct reg_cb_ctx *)ctx;
    InterlockedIncrement(&c->calls);
    c->status = st;
    if (inst && c->free_inst) c->free_inst(inst);
    SetEvent(c->ev);
}

struct udp_dns_srv { SOCKET s; volatile LONG stop; };
static DWORD WINAPI udp_dns_srv_fn(void *p)
{
    struct udp_dns_srv *a = (struct udp_dns_srv *)p;
    DWORD rto = 100;
    setsockopt(a->s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&rto, sizeof rto);
    while (!a->stop) {
        BYTE qb[512], rb[512];
        struct sockaddr_in from;
        int fl = sizeof from;
        int n = recvfrom(a->s, (char *)qb, sizeof qb, 0, (struct sockaddr *)&from, &fl);
        if (n >= 12 && n + 16 <= (int)sizeof rb) {
            memcpy(rb, qb, (size_t)n);
            rb[2] = 0x81; rb[3] = 0x80;
            rb[6] = 0x00; rb[7] = 0x01;
            rb[8] = rb[9] = rb[10] = rb[11] = 0;
            int o = n;
            rb[o++] = 0xC0; rb[o++] = 0x0C;
            rb[o++] = 0x00; rb[o++] = 0x01;
            rb[o++] = 0x00; rb[o++] = 0x01;
            rb[o++] = 0; rb[o++] = 0; rb[o++] = 0; rb[o++] = 60;
            rb[o++] = 0x00; rb[o++] = 0x04;
            DWORD ip = htonl(0x0A2D0701u); /* 10.45.7.1 */
            memcpy(rb + o, &ip, 4);
            o += 4;
            sendto(a->s, (const char *)rb, o, 0, (struct sockaddr *)&from, fl);
        }
    }
    return 0;
}

static void test_dnsapi(void)
{
    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0, "WSAStartup");
    HMODULE h = LoadLibraryA("dnsapi.dll");
    CHECK(h != NULL, "LoadLibrary dnsapi.dll");
    if (!h) { WSACleanup(); return; }

    typedef LONG (WINAPI *pQR)(const void *, void *);
    typedef LONG (WINAPI *pCQR)(void *);
    typedef LONG (WINAPI *pQEx)(T_DNS_QUERY_REQUEST *, T_DNS_QUERY_RESULT *, T_DNS_QUERY_CANCEL *);
    typedef LONG (WINAPI *pCQ)(T_DNS_QUERY_CANCEL *);
    typedef DWORD (WINAPI *pSvcReg)(T_DNS_SVC_REG_REQ *, T_DNS_SVC_CANCEL *);
    typedef DWORD (WINAPI *pSvcRegCan)(T_DNS_SVC_CANCEL *);
    typedef DWORD (WINAPI *pSvcDereg)(T_DNS_SVC_REG_REQ *, T_DNS_SVC_CANCEL *);
    typedef void (WINAPI *pSvcFree)(T_DNS_SVC_INSTANCE *);
    typedef BOOL (WINAPI *pWriteQW)(void *, DWORD *, const WCHAR *, WORD, WORD, BOOL);
    typedef LONG (WINAPI *pExtractW)(void *, WORD, void **);
    typedef LONG (WINAPI *pQCfg)(DWORD, DWORD, const WCHAR *, void *, void *, DWORD *);
    typedef DWORD (WINAPI *pValSvr)(const void *, const WCHAR *, DWORD *);
    typedef void (WINAPI *pRecFree)(void *, int);

    pQR fnQR = (pQR)(void *)GetProcAddress(h, "DnsQueryRaw");
    pCQR fnCQR = (pCQR)(void *)GetProcAddress(h, "DnsCancelQueryRaw");
    g_dns_raw_free = (pDnsQueryRawResultFree_t)(void *)GetProcAddress(h, "DnsQueryRawResultFree");
    pQEx fnQEx = (pQEx)(void *)GetProcAddress(h, "DnsQueryEx");
    pCQ fnCQ = (pCQ)(void *)GetProcAddress(h, "DnsCancelQuery");
    pSvcReg fnSvcReg = (pSvcReg)(void *)GetProcAddress(h, "DnsServiceRegister");
    pSvcRegCan fnSvcRegCan = (pSvcRegCan)(void *)GetProcAddress(h, "DnsServiceRegisterCancel");
    pSvcDereg fnSvcDereg = (pSvcDereg)(void *)GetProcAddress(h, "DnsServiceDeRegister");
    pSvcFree fnSvcFree = (pSvcFree)(void *)GetProcAddress(h, "DnsServiceFreeInstance");
    pWriteQW fnWriteQW = (pWriteQW)(void *)GetProcAddress(h, "DnsWriteQuestionToBuffer_W");
    pExtractW fnExtractW = (pExtractW)(void *)GetProcAddress(h, "DnsExtractRecordsFromMessage_W");
    pQCfg fnQCfg = (pQCfg)(void *)GetProcAddress(h, "DnsQueryConfig");
    pValSvr fnValSvr = (pValSvr)(void *)GetProcAddress(h, "DnsValidateServerStatus");
    pRecFree fnRecFree = (pRecFree)(void *)GetProcAddress(h, "DnsRecordListFree");
    CHECK(fnQR && fnCQR && g_dns_raw_free && fnQEx && fnCQ && fnSvcReg && fnSvcRegCan, "dnsapi exports");
    if (!fnQR || !fnCQR || !g_dns_raw_free || !fnQEx || !fnCQ) { WSACleanup(); return; }

    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(ro_page != NULL, "dns ro_page");

    /* 2a. DnsQueryRaw / DnsCancelQueryRaw error & RO safety */
    CHECK(fnQR(NULL, NULL) == ERROR_INVALID_PARAMETER, "DnsQueryRaw(NULL)");
    CHECK(fnCQR(NULL) == ERROR_INVALID_PARAMETER, "DnsCancelQueryRaw(NULL)");

    /* Responding loopback UDP mock DNS server */
    SOCKET srv_s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    struct sockaddr_in sa_srv;
    memset(&sa_srv, 0, sizeof sa_srv);
    sa_srv.sin_family = AF_INET;
    sa_srv.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int sl = sizeof sa_srv;
    CHECK(srv_s != INVALID_SOCKET && bind(srv_s, (struct sockaddr *)&sa_srv, sizeof sa_srv) == 0 &&
          getsockname(srv_s, (struct sockaddr *)&sa_srv, &sl) == 0, "bind mock UDP DNS");

    struct udp_dns_srv sarg = { srv_s, 0 };
    HANDLE sth = CreateThread(NULL, 0, udp_dns_srv_fn, &sarg, 0, NULL);

    T_DNS_CUSTOM_SERVER cs_ok;
    memset(&cs_ok, 0, sizeof cs_ok);
    cs_ok.dwServerType = 1;
    memcpy(cs_ok.MaxSa, &sa_srv, sizeof sa_srv);

    struct raw_cb_ctx rcb = { CreateEventW(NULL, TRUE, FALSE, NULL), 0, -1, 0 };
    T_DNS_RAW_REQ rq;
    memset(&rq, 0, sizeof rq);
    rq.version = 1;
    rq.resultsVersion = 1;
    rq.dnsQueryName = (WCHAR *)L"h45nfi07.example";
    rq.dnsQueryType = 1;
    rq.queryCompletionCallback = test_raw_cb;
    rq.queryContext = &rcb;
    rq.customServersSize = 1;
    rq.customServers = &cs_ok;
    rq.protocol = 1;

    if (ro_page) {
        CHECK(fnQR(&rq, ro_page) == ERROR_INVALID_PARAMETER, "DnsQueryRaw RO cancel");
    }

    BYTE cancel[32] = { 0 };
    LONG st = fnQR(&rq, cancel);
    CHECK(st == 9506 /* DNS_REQUEST_PENDING */, "DnsQueryRaw valid st=%ld", (long)st);
    if (st == 9506) {
        CHECK(WaitForSingleObject(rcb.ev, 3000) == WAIT_OBJECT_0, "DnsQueryRaw cb");
        CHECK(rcb.calls == 1 && rcb.status == 0 && rcb.sz >= 28,
              "DnsQueryRaw reply calls=%ld st=%ld sz=%lu", (long)rcb.calls, (long)rcb.status, (unsigned long)rcb.sz);
        /* Cancelling after completion must be a clean no-op with zero extra callbacks */
        CHECK(fnCQR(cancel) == 0, "DnsCancelQueryRaw post-complete");
        Sleep(20);
        CHECK(rcb.calls == 1, "no duplicate cb after post-complete cancel");
    }
    CloseHandle(rcb.ev);
    InterlockedExchange(&sarg.stop, 1);
    if (sth) { WaitForSingleObject(sth, 2000); CloseHandle(sth); }
    closesocket(srv_s);

    /* 2b. Unresponsive loopback UDP socket -> rapid DnsQueryRaw + DnsCancelQueryRaw stress */
    SOCKET blackhole = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    struct sockaddr_in sa_bh;
    memset(&sa_bh, 0, sizeof sa_bh);
    sa_bh.sin_family = AF_INET;
    sa_bh.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sl = sizeof sa_bh;
    CHECK(blackhole != INVALID_SOCKET && bind(blackhole, (struct sockaddr *)&sa_bh, sizeof sa_bh) == 0 &&
          getsockname(blackhole, (struct sockaddr *)&sa_bh, &sl) == 0, "bind blackhole UDP");

    T_DNS_CUSTOM_SERVER cs_bh;
    memset(&cs_bh, 0, sizeof cs_bh);
    cs_bh.dwServerType = 1;
    memcpy(cs_bh.MaxSa, &sa_bh, sizeof sa_bh);

    for (int i = 0; i < 6; i++) {
        struct raw_cb_ctx c = { CreateEventW(NULL, TRUE, FALSE, NULL), 0, -1, 0 };
        rq.queryContext = &c;
        rq.customServers = &cs_bh;
        BYTE ctok[32] = { 0 };
        st = fnQR(&rq, ctok);
        CHECK(st == 9506, "DnsQueryRaw cancel-loop[%d] st=%ld", i, (long)st);
        if (st == 9506) {
            CHECK(fnCQR(ctok) == 0, "DnsCancelQueryRaw[%d]", i);
            CHECK(fnCQR(ctok) == 0, "DnsCancelQueryRaw double[%d]", i);
            CHECK(WaitForSingleObject(c.ev, 3000) == WAIT_OBJECT_0, "DnsCancelQueryRaw cb[%d]", i);
            CHECK(c.calls == 1 && c.status == 1223 /* ERROR_CANCELLED */,
                  "DnsCancelQueryRaw[%d] calls=%ld st=%ld", i, (long)c.calls, (long)c.status);
        }
        CloseHandle(c.ev);
    }

    /* 2c. H41-NIV-03 sibling: DnsQueryEx / DnsCancelQuery */
    struct {
        DWORD MaxCount;
        DWORD AddrCount;
        DWORD ServerAddrs[1];
        /* DNS_ADDR_ARRAY uses 64-byte DNS_ADDR entries; build minimal DNS_ADDR_ARRAY */
    } dummy_unused;
    (void)dummy_unused;
    struct {
        DWORD MaxCount;
        DWORD AddrCount;
        DWORD Tag;
        WORD Family;
        WORD WordReserved;
        DWORD Flags;
        DWORD MatchFlag;
        DWORD Reserved1;
        DWORD Reserved2;
        struct {
            BYTE MaxSa[32];
            DWORD DnsAddrUserDword[8];
        } AddrArray[1];
    } srv_arr;
    memset(&srv_arr, 0, sizeof srv_arr);
    srv_arr.MaxCount = 1;
    srv_arr.AddrCount = 1;
    srv_arr.Family = AF_INET;
    memcpy(srv_arr.AddrArray[0].MaxSa, &sa_bh, sizeof sa_bh);

    T_DNS_QUERY_REQUEST ex_req;
    T_DNS_QUERY_RESULT ex_res;
    T_DNS_QUERY_CANCEL ex_can;
    memset(&ex_req, 0, sizeof ex_req);
    memset(&ex_res, 0, sizeof ex_res);
    memset(&ex_can, 0, sizeof ex_can);
    struct ex_cb_ctx ecb = { CreateEventW(NULL, TRUE, FALSE, NULL), 0, -1 };
    ex_req.Version = 1;
    ex_req.QueryName = L"h45ex.example";
    ex_req.QueryType = 1;
    ex_req.QueryOptions = 0x8 /* DNS_QUERY_BYPASS_CACHE */;
    ex_req.pDnsServerList = &srv_arr;
    ex_req.pQueryCompletionCallback = test_ex_cb;
    ex_req.pQueryContext = &ecb;
    ex_res.Version = 1;

    if (ro_page) {
        CHECK(fnQEx(&ex_req, (T_DNS_QUERY_RESULT *)ro_page, &ex_can) == ERROR_INVALID_PARAMETER, "DnsQueryEx RO res");
        CHECK(fnQEx(&ex_req, &ex_res, (T_DNS_QUERY_CANCEL *)ro_page) == ERROR_INVALID_PARAMETER, "DnsQueryEx RO cancel");
    }
    st = fnQEx(&ex_req, &ex_res, &ex_can);
    CHECK(st == 9506, "DnsQueryEx async st=%ld", (long)st);
    if (st == 9506) {
        CHECK(fnCQ(&ex_can) == 0, "DnsCancelQuery");
        CHECK(fnCQ(&ex_can) == 0, "DnsCancelQuery double");
        CHECK(WaitForSingleObject(ecb.ev, 3000) == WAIT_OBJECT_0, "DnsCancelQuery cb");
        CHECK(ecb.calls == 1 && ecb.status == 1223, "DnsCancelQuery calls=%ld st=%ld", (long)ecb.calls, (long)ecb.status);
    }
    CloseHandle(ecb.ev);
    closesocket(blackhole);

    /* 2d. H41-NIV-03 sibling: DnsServiceRegister / DnsServiceRegisterCancel / DnsServiceDeRegister */
    if (fnSvcReg && fnSvcRegCan && fnSvcDereg && fnSvcFree) {
        DWORD ip4 = htonl(0x7F000001u);
        T_DNS_SVC_INSTANCE inst;
        memset(&inst, 0, sizeof inst);
        inst.pszInstanceName = (WCHAR *)L"h45test._http._tcp.local";
        inst.pszHostName = (WCHAR *)L"h45host.local";
        inst.ip4Address = &ip4;
        inst.wPort = 8450;

        struct reg_cb_ctx regc = { CreateEventW(NULL, TRUE, FALSE, NULL), 0, 999, fnSvcFree };
        T_DNS_SVC_REG_REQ rreq;
        memset(&rreq, 0, sizeof rreq);
        rreq.Version = 1;
        rreq.pServiceInstance = &inst;
        rreq.pRegisterCompletionCallback = test_reg_cb;
        rreq.pQueryContext = &regc;

        if (ro_page) {
            CHECK(fnSvcReg(&rreq, (T_DNS_SVC_CANCEL *)ro_page) == ERROR_INVALID_PARAMETER, "DnsServiceRegister RO cancel");
        }
        T_DNS_SVC_CANCEL rcan = { NULL };
        DWORD dr = fnSvcReg(&rreq, &rcan);
        CHECK(dr == 9506, "DnsServiceRegister dr=%lu", (unsigned long)dr);
        if (dr == 9506) {
            CHECK(WaitForSingleObject(regc.ev, 3000) == WAIT_OBJECT_0, "DnsServiceRegister cb");
            CHECK(regc.calls == 1 && regc.status == 0, "DnsServiceRegister calls=%ld st=%lu",
                  (long)regc.calls, (unsigned long)regc.status);
            CHECK(fnSvcRegCan(&rcan) == 0, "DnsServiceRegisterCancel post-complete");
            /* Clean up registration */
            struct reg_cb_ctx drc = { CreateEventW(NULL, TRUE, FALSE, NULL), 0, 999, fnSvcFree };
            rreq.pQueryContext = &drc;
            if (fnSvcDereg(&rreq, NULL) == 9506) WaitForSingleObject(drc.ev, 3000);
            CloseHandle(drc.ev);
        }
        CloseHandle(regc.ev);
    }

    /* 2e. H45-NFI-07 TOCTOU helpers: DnsWriteQuestionToBuffer_W, DnsExtractRecordsFromMessage_W, DnsQueryConfig, DnsValidateServerStatus */
    if (fnWriteQW && fnExtractW && fnQCfg && fnValSvr) {
        BYTE qbuf[1472];
        DWORD qsz = sizeof qbuf;
        if (ro_page) {
            CHECK(!fnWriteQW(ro_page, &qsz, L"h45.example", 1, 0x1234, TRUE), "DnsWriteQuestionToBuffer_W RO buf");
            CHECK(!fnWriteQW(qbuf, (DWORD *)ro_page, L"h45.example", 1, 0x1234, TRUE), "DnsWriteQuestionToBuffer_W RO size");
        }
        qsz = sizeof qbuf;
        CHECK(fnWriteQW(qbuf, &qsz, L"h45.example", 1, 0x1234, TRUE) && qsz >= 12, "DnsWriteQuestionToBuffer_W valid");
        void *recs = NULL;
        /* Flip question count to host byte order for DnsExtractRecordsFromMessage_W */
        BYTE host_q[1472];
        memcpy(host_q, qbuf, qsz);
        host_q[4] = 0x01; host_q[5] = 0x00;
        if (ro_page) {
            CHECK(fnExtractW(host_q, (WORD)qsz, (void **)ro_page) == ERROR_INVALID_PARAMETER, "DnsExtractRecordsFromMessage_W RO out");
        }
        CHECK(fnExtractW(host_q, (WORD)qsz, &recs) == 0 && recs == NULL, "DnsExtractRecordsFromMessage_W query-only");
        if (recs && fnRecFree) fnRecFree(recs, 1);

        if (ro_page) {
            DWORD blen = 64;
            CHECK(fnQCfg(12 /* DnsConfigHostName_W */, 0, NULL, NULL, ro_page, &blen) == ERROR_INVALID_PARAMETER, "DnsQueryConfig RO buf");
            CHECK(fnValSvr(&sa_srv, L"example.com", (DWORD *)ro_page) == ERROR_INVALID_PARAMETER, "DnsValidateServerStatus RO status");
        }
    }

    if (ro_page) VirtualFree(ro_page, 0, MEM_RELEASE);
    WSACleanup();
}

/* ---------------- HID report write queue & CancelIoEx test (H45-PRF-10) ---------------- */
typedef struct { DWORD cbSize; GUID InterfaceClassGuid; DWORD Flags; ULONG_PTR Reserved; } T_SP_DEV_IFACE_DATA;
typedef struct { DWORD cbSize; WCHAR DevicePath[512]; } T_SP_DEV_IFACE_DETAIL_W;

static void test_hid_write_queue(void)
{
    char hid_root[MAX_PATH] = { 0 };
    if (!GetEnvironmentVariableA("TITANIA_HID_ROOT", hid_root, sizeof hid_root) || !hid_root[0])
        return;

    HMODULE hhid = LoadLibraryA("hid.dll");
    HMODULE hsetup = LoadLibraryA("setupapi.dll");
    CHECK(hhid && hsetup, "LoadLibrary hid.dll + setupapi.dll");
    if (!hhid || !hsetup) return;

    typedef void (WINAPI *pGetHidGuid)(GUID *);
    typedef HANDLE (WINAPI *pGetClassDevs)(const GUID *, const WCHAR *, HWND, DWORD);
    typedef BOOL (WINAPI *pEnumIfaces)(HANDLE, void *, const GUID *, DWORD, T_SP_DEV_IFACE_DATA *);
    typedef BOOL (WINAPI *pGetDetail)(HANDLE, T_SP_DEV_IFACE_DATA *, T_SP_DEV_IFACE_DETAIL_W *, DWORD, DWORD *, void *);
    typedef BOOL (WINAPI *pDestroy)(HANDLE);

    pGetHidGuid fnGuid = (pGetHidGuid)(void *)GetProcAddress(hhid, "HidD_GetHidGuid");
    pGetClassDevs fnDevs = (pGetClassDevs)(void *)GetProcAddress(hsetup, "SetupDiGetClassDevsW");
    pEnumIfaces fnEnum = (pEnumIfaces)(void *)GetProcAddress(hsetup, "SetupDiEnumDeviceInterfaces");
    pGetDetail fnDet = (pGetDetail)(void *)GetProcAddress(hsetup, "SetupDiGetDeviceInterfaceDetailW");
    pDestroy fnDest = (pDestroy)(void *)GetProcAddress(hsetup, "SetupDiDestroyDeviceInfoList");
    CHECK(fnGuid && fnDevs && fnEnum && fnDet && fnDest, "hid/setupapi exports");
    if (!fnGuid || !fnDevs || !fnEnum || !fnDet || !fnDest) return;

    GUID hg;
    fnGuid(&hg);
    HANDLE set = fnDevs(&hg, NULL, NULL, 0x12 /* DIGCF_PRESENT | DIGCF_DEVICEINTERFACE */);
    CHECK(set != INVALID_HANDLE_VALUE, "SetupDiGetClassDevsW");
    if (set == INVALID_HANDLE_VALUE) return;

    HANDLE dev = INVALID_HANDLE_VALUE;
    T_SP_DEV_IFACE_DATA ifd;
    memset(&ifd, 0, sizeof ifd);
    ifd.cbSize = sizeof ifd;
    for (DWORD i = 0; dev == INVALID_HANDLE_VALUE && fnEnum(set, NULL, &hg, i, &ifd); i++) {
        T_SP_DEV_IFACE_DETAIL_W det;
        memset(&det, 0, sizeof det);
        det.cbSize = sizeof(DWORD) + sizeof(WCHAR) * (sizeof(void *) == 8 ? 2 : 1);
        if (fnDet(set, &ifd, &det, sizeof det, NULL, NULL) && wcsstr(det.DevicePath, L"vid_054c&pid_0ce6")) {
            dev = CreateFileW(det.DevicePath, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                              NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
        }
    }
    fnDest(set);
    CHECK(dev != INVALID_HANDLE_VALUE, "open fake_hid USB pad err=%lu", (unsigned long)GetLastError());
    if (dev == INVALID_HANDLE_VALUE) return;

    /* 3a. Queue 16 pending overlapped HID reads BEFORE sending any output reports, then CancelIoEx(dev, NULL)
     *     (exercises single-pass compaction in tt_hid_cancel deterministically with zero echo race). */
    OVERLAPPED pov[16];
    BYTE pbuf[16][5];
    int pending_cnt = 0;
    for (int i = 0; i < 16; i++) {
        memset(&pov[i], 0, sizeof pov[i]);
        pov[i].hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        DWORD dn = 0;
        if (!ReadFile(dev, pbuf[i], sizeof pbuf[i], &dn, &pov[i]) && GetLastError() == ERROR_IO_PENDING)
            pending_cnt++;
    }
    CHECK(pending_cnt == 16, "queued 16 pending HID reads (got=%d)", pending_cnt);
    CHECK(CancelIoEx(dev, NULL), "CancelIoEx(dev, NULL)");
    int aborted = 0;
    for (int i = 0; i < 16; i++) {
        DWORD dn = 0;
        if (!GetOverlappedResult(dev, &pov[i], &dn, TRUE) && GetLastError() == ERROR_OPERATION_ABORTED)
            aborted++;
        CloseHandle(pov[i].hEvent);
    }
    CHECK(aborted == 16, "H45-PRF-10 CancelIoEx single-pass compaction aborted all 16 reads (got=%d)", aborted);

    /* 3b. 200 rapid overlapped output reports (<=256 B SBO zero-alloc path in hid_write_queue) */
    HANDLE wev = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE rev = CreateEventA(NULL, TRUE, FALSE, NULL);
    int wr_ok = 0;
    for (int i = 0; i < 200; i++) {
        BYTE out[2] = { 0, (BYTE)(1 + (i % 100)) };
        OVERLAPPED ov;
        memset(&ov, 0, sizeof ov);
        ov.hEvent = wev;
        ResetEvent(wev);
        DWORD wn = 0;
        BOOL ok = WriteFile(dev, out, sizeof out, &wn, &ov);
        if (!ok) {
            if (GetLastError() == ERROR_IO_PENDING) {
                ok = GetOverlappedResult(dev, &ov, &wn, TRUE);
            }
        }
        if (ok && wn == sizeof out) wr_ok++;
    }
    CHECK(wr_ok == 200, "H45-PRF-10 200 overlapped HID output reports (ok=%d)", wr_ok);

    /* Read back at least one echoed input report to confirm reports actually reached the device */
    BYTE inb[5] = { 0 };
    OVERLAPPED rov;
    memset(&rov, 0, sizeof rov);
    rov.hEvent = rev;
    DWORD rn = 0;
    BOOL rok = ReadFile(dev, inb, sizeof inb, &rn, &rov);
    if (!rok && GetLastError() == ERROR_IO_PENDING) rok = GetOverlappedResult(dev, &rov, &rn, TRUE);
    CHECK(rok && rn == sizeof inb && inb[0] == 0 && inb[2] == 0x81,
          "HID echoed input report rok=%d rn=%lu b=%02x %02x %02x", rok, (unsigned long)rn, inb[0], inb[1], inb[2]);

    /* Tell fake_hid.py to exit cleanly */
    BYTE bye[2] = { 0, 0xEE };
    OVERLAPPED bov;
    memset(&bov, 0, sizeof bov);
    bov.hEvent = wev;
    DWORD bn = 0;
    if (!WriteFile(dev, bye, sizeof bye, &bn, &bov) && GetLastError() == ERROR_IO_PENDING)
        GetOverlappedResult(dev, &bov, &bn, TRUE);

    CloseHandle(rev);
    CloseHandle(wev);
    CloseHandle(dev);
}

int main(void)
{
    g_main_tid = GetCurrentThreadId();
    void *vh = AddVectoredExceptionHandler(1, veh_handler);
    test_dshow_base();
    test_dnsapi();
    test_hid_write_queue();
    if (vh) RemoveVectoredExceptionHandler(vh);
    if (g_fails) {
        printf("TEST_H45_P1_DSHB_DNS_HID_1440 FAIL (%d/%d)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H45_P1_DSHB_DNS_HID_1440 OK (%d checks)\n", g_checks);
    return 0;
}
