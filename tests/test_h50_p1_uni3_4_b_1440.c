/*
 * Regression test for Hunt 50 P1s:
 *  - H50-UNI-03 (batch B tt::SelfPin<T> in shell32_pidl/shell32_ui/shelllink/taskschd/uiautomation/wic/wic_meta/xaudio2_voice)
 *  - H50-UNI-04 (guest-COM IStream <2 GiB staging & partial read/write loops in stream_copy/shell32_pidl/shelllink/wic_meta/wic_codecs/p4_satellites/urlmon/oledrag)
 *  - H50-UNI-08 (canonical xml_esc.h in wevtapi/opcservices/p4_doc_satellites/ssdp_upnp)
 *  - H50-UNI-09 (wic_codecs TIFF strip limit lifted from 0x7fffffff to 0xffffffff)
 */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <objbase.h>
#include <ole2.h>
#include <shlobj.h>
#include <urlmon.h>
#include <wincodec.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_checks = 0;
static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
    } \
} while (0)

/* ---- Strict partial-transfer guest IStream (checks <2 GiB pointers on i386) ---- */
typedef struct {
    IStream iface;
    LONG refs;
    unsigned char *buf;
    size_t len;
    size_t cap;
    size_t pos;
    ULONG max_chunk;
    int bad_ptr_hits;
    int read_calls;
    int write_calls;
    int seek_calls;
    int stat_calls;
} ChunkStream;

static void check_guest_ptr(ChunkStream *s, const void *p)
{
#if defined(__i386__) || defined(_M_IX86)
    if (p && (uintptr_t)p >= 0x80000000u) s->bad_ptr_hits++;
#else
    (void)s; (void)p;
#endif
}

static HRESULT STDMETHODCALLTYPE cs_qi(IStream *self, REFIID riid, void **ppv)
{
    ChunkStream *s = (ChunkStream *)self;
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ISequentialStream) || IsEqualIID(riid, &IID_IStream)) {
        *ppv = self;
        InterlockedIncrement(&s->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}

static ULONG STDMETHODCALLTYPE cs_addref(IStream *self)
{
    return (ULONG)InterlockedIncrement(&((ChunkStream *)self)->refs);
}

static ULONG STDMETHODCALLTYPE cs_release(IStream *self)
{
    ChunkStream *s = (ChunkStream *)self;
    LONG r = InterlockedDecrement(&s->refs);
    if (r == 0) {
        HeapFree(GetProcessHeap(), 0, s->buf);
        HeapFree(GetProcessHeap(), 0, s);
    }
    return (ULONG)r;
}

static HRESULT STDMETHODCALLTYPE cs_read(IStream *self, void *pv, ULONG cb, ULONG *pcbRead)
{
    ChunkStream *s = (ChunkStream *)self;
    s->read_calls++;
    check_guest_ptr(s, pv);
    check_guest_ptr(s, pcbRead);
    if (pcbRead) *pcbRead = 0;
    if (cb == 0) return S_OK;
    if (!pv) return E_POINTER;
    if (s->pos >= s->len) return S_FALSE;
    size_t avail = s->len - s->pos;
    ULONG take = cb;
    if (s->max_chunk && take > s->max_chunk) take = s->max_chunk;
    if (take > avail) take = (ULONG)avail;
    memcpy(pv, s->buf + s->pos, take);
    s->pos += take;
    if (pcbRead) *pcbRead = take;
    /* Partial read returning S_OK (not S_FALSE) when more data remains in stream */
    return (take < cb && s->pos >= s->len) ? S_FALSE : S_OK;
}

static HRESULT STDMETHODCALLTYPE cs_write(IStream *self, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    ChunkStream *s = (ChunkStream *)self;
    s->write_calls++;
    check_guest_ptr(s, pv);
    check_guest_ptr(s, pcbWritten);
    if (pcbWritten) *pcbWritten = 0;
    if (cb == 0) return S_OK;
    if (!pv) return E_POINTER;
    ULONG take = cb;
    if (s->max_chunk && take > s->max_chunk) take = s->max_chunk;
    if (s->pos + take > s->cap) {
        size_t ncap = s->cap ? s->cap * 2 : 256;
        while (ncap < s->pos + take) ncap *= 2;
        unsigned char *nb = (unsigned char *)HeapReAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, s->buf, ncap);
        if (!nb) return E_OUTOFMEMORY;
        s->buf = nb;
        s->cap = ncap;
    }
    memcpy(s->buf + s->pos, pv, take);
    s->pos += take;
    if (s->pos > s->len) s->len = s->pos;
    if (pcbWritten) *pcbWritten = take;
    return S_OK;
}

static HRESULT STDMETHODCALLTYPE cs_seek(IStream *self, LARGE_INTEGER move, DWORD origin, ULARGE_INTEGER *newpos)
{
    ChunkStream *s = (ChunkStream *)self;
    s->seek_calls++;
    check_guest_ptr(s, newpos);
    LONGLONG base = 0;
    if (origin == STREAM_SEEK_SET) base = 0;
    else if (origin == STREAM_SEEK_CUR) base = (LONGLONG)s->pos;
    else if (origin == STREAM_SEEK_END) base = (LONGLONG)s->len;
    else return STG_E_INVALIDFUNCTION;
    LONGLONG target = base + move.QuadPart;
    if (target < 0) return STG_E_INVALIDFUNCTION;
    s->pos = (size_t)target;
    if (newpos) newpos->QuadPart = (ULONGLONG)s->pos;
    return S_OK;
}

static HRESULT STDMETHODCALLTYPE cs_setsize(IStream *self, ULARGE_INTEGER sz)
{
    ChunkStream *s = (ChunkStream *)self;
    size_t n = (size_t)sz.QuadPart;
    if (n > s->cap) {
        unsigned char *nb = (unsigned char *)HeapReAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, s->buf, n);
        if (!nb) return E_OUTOFMEMORY;
        s->buf = nb;
        s->cap = n;
    }
    s->len = n;
    return S_OK;
}

static HRESULT STDMETHODCALLTYPE cs_copyto(IStream *self, IStream *pstm, ULARGE_INTEGER cb,
                                           ULARGE_INTEGER *pcbRead, ULARGE_INTEGER *pcbWritten)
{
    (void)self; (void)pstm; (void)cb; (void)pcbRead; (void)pcbWritten;
    return E_NOTIMPL;
}

static HRESULT STDMETHODCALLTYPE cs_commit(IStream *self, DWORD f) { (void)self; (void)f; return S_OK; }
static HRESULT STDMETHODCALLTYPE cs_revert(IStream *self) { (void)self; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE cs_lock(IStream *self, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c)
{ (void)self; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE cs_unlock(IStream *self, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c)
{ (void)self; (void)a; (void)b; (void)c; return E_NOTIMPL; }

static HRESULT STDMETHODCALLTYPE cs_stat(IStream *self, STATSTG *pstat, DWORD flags)
{
    ChunkStream *s = (ChunkStream *)self;
    s->stat_calls++;
    check_guest_ptr(s, pstat);
    (void)flags;
    if (!pstat) return E_POINTER;
    memset(pstat, 0, sizeof(*pstat));
    pstat->type = STGTY_STREAM;
    pstat->cbSize.QuadPart = (ULONGLONG)s->len;
    return S_OK;
}

static HRESULT STDMETHODCALLTYPE cs_clone(IStream *self, IStream **pp)
{
    (void)self;
    if (pp) *pp = NULL;
    return E_NOTIMPL;
}

static IStreamVtbl g_cs_vtbl = {
    cs_qi, cs_addref, cs_release,
    cs_read, cs_write, cs_seek, cs_setsize, cs_copyto,
    cs_commit, cs_revert, cs_lock, cs_unlock, cs_stat, cs_clone
};

static ChunkStream *cs_new(ULONG max_chunk)
{
    ChunkStream *s = (ChunkStream *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*s));
    s->iface.lpVtbl = &g_cs_vtbl;
    s->refs = 1;
    s->cap = 256;
    s->buf = (unsigned char *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, s->cap);
    s->max_chunk = max_chunk;
    return s;
}

/* ---- 1. shell32_pidl: ILSaveToStream / ILLoadFromStreamEx partial 1-byte guest IStream ---- */
static void test_shell32_pidl_stream(void)
{
    HMODULE hShell = LoadLibraryA("shell32.dll");
    CHECK(hShell != NULL, "LoadLibrary(shell32)");
    if (!hShell) return;
    typedef HRESULT (WINAPI *pILSaveToStream)(IStream *, LPCITEMIDLIST);
    typedef HRESULT (WINAPI *pILLoadFromStreamEx)(IStream *, LPITEMIDLIST *);
    typedef void (WINAPI *pILFree)(LPITEMIDLIST);
    pILSaveToStream fnSave = (pILSaveToStream)GetProcAddress(hShell, "ILSaveToStream");
    pILLoadFromStreamEx fnLoad = (pILLoadFromStreamEx)GetProcAddress(hShell, "ILLoadFromStreamEx");
    pILFree fnFree = (pILFree)GetProcAddress(hShell, "ILFree");
    CHECK(fnSave && fnLoad && fnFree, "shell32 PIDL exports");
    if (!fnSave || !fnLoad || !fnFree) return;

    /* Valid 2-item PIDL: [cb=8, 6 payload bytes] [cb=6, 4 payload bytes] [cb=0] => 16 bytes */
    unsigned char raw_pidl[16] = {
        8, 0, 'A', 'B', 'C', 'D', 'E', 'F',
        6, 0, '1', '2', '3', '4',
        0, 0
    };
    ChunkStream *cs = cs_new(1);
    HRESULT hr = fnSave(&cs->iface, (LPCITEMIDLIST)raw_pidl);
    CHECK(hr == S_OK, "ILSaveToStream partial 1B write hr=0x%08lx", (unsigned long)hr);
    CHECK(cs->len == 2 + sizeof(raw_pidl), "ILSaveToStream wrote %u bytes", (unsigned)cs->len);
    CHECK(cs->bad_ptr_hits == 0, "ILSaveToStream <2GiB pointers (hits=%d)", cs->bad_ptr_hits);

    cs->pos = 0;
    LPITEMIDLIST loaded = NULL;
    hr = fnLoad(&cs->iface, &loaded);
    CHECK(hr == S_OK && loaded != NULL, "ILLoadFromStreamEx partial 1B read hr=0x%08lx", (unsigned long)hr);
    if (loaded) {
        CHECK(memcmp(loaded, raw_pidl, sizeof(raw_pidl)) == 0, "ILLoadFromStreamEx payload round-trip");
        fnFree(loaded);
    }
    CHECK(cs->bad_ptr_hits == 0, "ILLoadFromStreamEx <2GiB pointers (hits=%d)", cs->bad_ptr_hits);
    IStream_Release(&cs->iface);
}

/* ---- 2. shelllink: IPersistStream::Save & Load on partial 3-byte guest IStream ---- */
static void test_shelllink_stream(void)
{
    IShellLinkW *sl = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_ShellLink, NULL, CLSCTX_INPROC_SERVER, &IID_IShellLinkW, (void **)&sl);
    CHECK(hr == S_OK && sl != NULL, "CoCreateInstance(CLSID_ShellLink) hr=0x%08lx", (unsigned long)hr);
    if (!sl) return;

    IShellLinkW_SetPath(sl, L"C:\\Windows\\notepad.exe");
    IShellLinkW_SetDescription(sl, L"Partial Stream Link Test");
    IShellLinkW_SetArguments(sl, L"/A test.txt");

    IPersistStream *ps = NULL;
    hr = IShellLinkW_QueryInterface(sl, &IID_IPersistStream, (void **)&ps);
    CHECK(hr == S_OK && ps != NULL, "ShellLink QI(IPersistStream) hr=0x%08lx", (unsigned long)hr);
    if (ps) {
        ChunkStream *cs = cs_new(3);
        hr = IPersistStream_Save(ps, &cs->iface, TRUE);
        CHECK(hr == S_OK && cs->len >= 0x4C, "ShellLink::Save partial 3B hr=0x%08lx len=%u",
              (unsigned long)hr, (unsigned)cs->len);
        CHECK(cs->write_calls > 10, "ShellLink::Save exercised partial loop (%d calls)", cs->write_calls);
        CHECK(cs->bad_ptr_hits == 0, "ShellLink::Save <2GiB pointers (hits=%d)", cs->bad_ptr_hits);

        IShellLinkW *sl2 = NULL;
        hr = CoCreateInstance(&CLSID_ShellLink, NULL, CLSCTX_INPROC_SERVER, &IID_IShellLinkW, (void **)&sl2);
        CHECK(hr == S_OK && sl2 != NULL, "ShellLink #2 create hr=0x%08lx", (unsigned long)hr);
        if (sl2) {
            IPersistStream *ps2 = NULL;
            hr = IShellLinkW_QueryInterface(sl2, &IID_IPersistStream, (void **)&ps2);
            CHECK(hr == S_OK && ps2 != NULL, "ShellLink #2 QI(IPersistStream)");
            if (ps2) {
                cs->pos = 0;
                hr = IPersistStream_Load(ps2, &cs->iface);
                CHECK(hr == S_OK, "ShellLink::Load partial 3B hr=0x%08lx", (unsigned long)hr);
                CHECK(cs->read_calls > 10, "ShellLink::Load exercised partial loop (%d calls)", cs->read_calls);
                CHECK(cs->bad_ptr_hits == 0, "ShellLink::Load <2GiB pointers (hits=%d)", cs->bad_ptr_hits);

                WCHAR desc[128] = { 0 }, args[128] = { 0 };
                hr = IShellLinkW_GetDescription(sl2, desc, 128);
                CHECK(hr == S_OK && wcscmp(desc, L"Partial Stream Link Test") == 0, "ShellLink desc round-trip");
                hr = IShellLinkW_GetArguments(sl2, args, 128);
                CHECK(hr == S_OK && wcscmp(args, L"/A test.txt") == 0, "ShellLink args round-trip");
                IPersistStream_Release(ps2);
            }
            IShellLinkW_Release(sl2);
        }
        IStream_Release(&cs->iface);
        IPersistStream_Release(ps);
    }
    IShellLinkW_Release(sl);
}

typedef HRESULT (WINAPI *pCreateUri_t)(LPCWSTR, DWORD, DWORD_PTR, IUri **);
typedef HRESULT (WINAPI *pCreateURLMonikerEx_t)(LPMONIKER, LPCWSTR, LPMONIKER *, DWORD);
static pCreateUri_t g_fnCreateUri = NULL;
static pCreateURLMonikerEx_t g_fnCreateURLMonikerEx = NULL;

static void init_urlmon_fns(void)
{
    HMODULE h = LoadLibraryA("urlmon.dll");
    if (h) {
        g_fnCreateUri = (pCreateUri_t)GetProcAddress(h, "CreateUri");
        g_fnCreateURLMonikerEx = (pCreateURLMonikerEx_t)GetProcAddress(h, "CreateURLMonikerEx");
    }
}

/* ---- 3. urlmon: IUri & URLMoniker IPersistStream on partial 3-byte guest IStream ---- */
static void test_urlmon_stream(void)
{
    CHECK(g_fnCreateUri && g_fnCreateURLMonikerEx, "urlmon CreateUri/CreateURLMonikerEx exports");
    if (!g_fnCreateUri || !g_fnCreateURLMonikerEx) return;
    IUri *uri = NULL;
    HRESULT hr = g_fnCreateUri(L"https://example.org:8443/dir/page?x=1&y=2#sec", Uri_CREATE_CANONICALIZE, 0, &uri);
    CHECK(hr == S_OK && uri != NULL, "CreateUri hr=0x%08lx", (unsigned long)hr);
    if (uri) {
        IPersistStream *ps = NULL;
        hr = IUri_QueryInterface(uri, &IID_IPersistStream, (void **)&ps);
        CHECK(hr == S_OK && ps != NULL, "IUri QI(IPersistStream) hr=0x%08lx", (unsigned long)hr);
        if (ps) {
            ChunkStream *cs = cs_new(3);
            hr = IPersistStream_Save(ps, &cs->iface, TRUE);
            CHECK(hr == S_OK && cs->len > 32, "IUri::Save partial 3B hr=0x%08lx len=%u",
                  (unsigned long)hr, (unsigned)cs->len);
            CHECK(cs->bad_ptr_hits == 0, "IUri::Save <2GiB pointers (hits=%d)", cs->bad_ptr_hits);

            CLSID clsid = { 0 };
            hr = IPersistStream_GetClassID(ps, &clsid);
            CHECK(hr == S_OK, "IUri::GetClassID hr=0x%08lx", (unsigned long)hr);
            IUri *uri2 = NULL;
            hr = CoCreateInstance(&clsid, NULL, CLSCTX_INPROC_SERVER, &IID_IUri, (void **)&uri2);
            CHECK(hr == S_OK && uri2 != NULL, "CoCreateInstance(CLSID_CUri) hr=0x%08lx", (unsigned long)hr);
            if (uri2) {
                IPersistStream *ps2 = NULL;
                hr = IUri_QueryInterface(uri2, &IID_IPersistStream, (void **)&ps2);
                if (SUCCEEDED(hr) && ps2) {
                    cs->pos = 0;
                    hr = IPersistStream_Load(ps2, &cs->iface);
                    CHECK(hr == S_OK, "IUri::Load partial 3B hr=0x%08lx", (unsigned long)hr);
                    CHECK(cs->bad_ptr_hits == 0, "IUri::Load <2GiB pointers (hits=%d)", cs->bad_ptr_hits);
                    BSTR raw = NULL;
                    hr = IUri_GetRawUri(uri2, &raw);
                    CHECK(hr == S_OK && raw && wcscmp(raw, L"https://example.org:8443/dir/page?x=1&y=2#sec") == 0,
                          "IUri round-trip raw URI");
                    if (raw) SysFreeString(raw);
                    IPersistStream_Release(ps2);
                }
                IUri_Release(uri2);
            }
            IStream_Release(&cs->iface);
            IPersistStream_Release(ps);
        }
        IUri_Release(uri);
    }

    IMoniker *mk = NULL;
    hr = g_fnCreateURLMonikerEx(NULL, L"https://example.net/moniker_test", &mk, URL_MK_UNIFORM);
    CHECK(hr == S_OK && mk != NULL, "CreateURLMonikerEx hr=0x%08lx", (unsigned long)hr);
    if (mk) {
        ChunkStream *cs = cs_new(3);
        hr = IMoniker_Save(mk, &cs->iface, TRUE);
        CHECK(hr == S_OK && cs->len > 10, "UrlMoniker::Save partial 3B hr=0x%08lx", (unsigned long)hr);
        CHECK(cs->bad_ptr_hits == 0, "UrlMoniker::Save <2GiB pointers (hits=%d)", cs->bad_ptr_hits);

        IMoniker *mk2 = NULL;
        hr = g_fnCreateURLMonikerEx(NULL, L"https://placeholder.invalid/", &mk2, URL_MK_UNIFORM);
        if (SUCCEEDED(hr) && mk2) {
            cs->pos = 0;
            hr = IMoniker_Load(mk2, &cs->iface);
            CHECK(hr == S_OK, "UrlMoniker::Load partial 3B hr=0x%08lx", (unsigned long)hr);
            CHECK(cs->bad_ptr_hits == 0, "UrlMoniker::Load <2GiB pointers (hits=%d)", cs->bad_ptr_hits);
            LPOLESTR disp = NULL;
            hr = IMoniker_GetDisplayName(mk2, NULL, NULL, &disp);
            CHECK(hr == S_OK && disp && wcscmp(disp, L"https://example.net/moniker_test") == 0,
                  "UrlMoniker round-trip display name");
            if (disp) CoTaskMemFree(disp);

            /* Truncated 4-byte stream claiming cb=0xFFFFFFFE must return STG_E_READFAULT, not E_OUTOFMEMORY */
            ChunkStream *bad = cs_new(0);
            DWORD huge_cb = 0xFFFFFFFEu;
            ULONG bw = 0;
            IStream_Write(&bad->iface, &huge_cb, sizeof(huge_cb), &bw);
            bad->pos = 0;
            hr = IMoniker_Load(mk2, &bad->iface);
            CHECK(hr == STG_E_READFAULT, "UrlMoniker::Load truncated huge cb hr=0x%08lx (expect STG_E_READFAULT)",
                  (unsigned long)hr);
            IStream_Release(&bad->iface);

            /* Same check for IUri::Load with huge prop_bytes=0xFFFFFFFE */
            static const CLSID kCLSID_CUri =
                { 0xdf2fce13, 0x25ec, 0x45bb, { 0x9d, 0x4c, 0xce, 0xcd, 0x47, 0xc2, 0x43, 0x0c } };
            IUri *bad_uri = NULL;
            if (SUCCEEDED(CoCreateInstance(&kCLSID_CUri, NULL, CLSCTX_INPROC_SERVER, &IID_IUri, (void **)&bad_uri)) && bad_uri) {
                IPersistStream *bps = NULL;
                if (SUCCEEDED(IUri_QueryInterface(bad_uri, &IID_IPersistStream, (void **)&bps)) && bps) {
                    ChunkStream *ubad = cs_new(0);
                    DWORD hdr_and_prop[10] = { 0, 0, 0, 0, 0, 0, 0, 1 /* prop_count */, 11 /* Uri_PROPERTY_RAW_URI */, 0xFFFFFFFEu };
                    IStream_Write(&ubad->iface, hdr_and_prop, sizeof(hdr_and_prop), &bw);
                    ubad->pos = 0;
                    hr = IPersistStream_Load(bps, &ubad->iface);
                    CHECK(hr == E_FAIL, "IUri::Load truncated huge prop_bytes hr=0x%08lx (expect E_FAIL)",
                          (unsigned long)hr);
                    IStream_Release(&ubad->iface);
                    IPersistStream_Release(bps);
                }
                IUri_Release(bad_uri);
            }
            IMoniker_Release(mk2);
        }
        IStream_Release(&cs->iface);
        IMoniker_Release(mk);
    }
}

/* ---- 4. wic / wic_codecs / wic_meta: encode/decode PNG + TIFF + metadata on partial guest IStream ---- */
static void test_wic_streams(void)
{
    IWICImagingFactory *fac = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER,
                                  &IID_IWICImagingFactory, (void **)&fac);
    CHECK(hr == S_OK && fac != NULL, "CoCreateInstance(WICImagingFactory) hr=0x%08lx", (unsigned long)hr);
    if (!fac) return;

    /* Encode a 4x4 24bppBGR image to PNG and TIFF via 3-byte partial-write guest IStream */
    const GUID *formats[2] = { &GUID_ContainerFormatPng, &GUID_ContainerFormatTiff };
    const char *names[2] = { "PNG", "TIFF" };
    BYTE pixels[4 * 4 * 3];
    for (int i = 0; i < (int)sizeof(pixels); i++) pixels[i] = (BYTE)(i * 7 + 13);

    for (int fi = 0; fi < 2; fi++) {
        ChunkStream *cs = cs_new(3);
        IWICBitmapEncoder *enc = NULL;
        hr = IWICImagingFactory_CreateEncoder(fac, formats[fi], NULL, &enc);
        CHECK(hr == S_OK && enc != NULL, "WIC CreateEncoder(%s) hr=0x%08lx", names[fi], (unsigned long)hr);
        if (enc) {
            hr = IWICBitmapEncoder_Initialize(enc, &cs->iface, WICBitmapEncoderNoCache);
            CHECK(hr == S_OK, "WIC Encoder::Initialize(%s) hr=0x%08lx", names[fi], (unsigned long)hr);
            IWICBitmapFrameEncode *frame = NULL;
            hr = IWICBitmapEncoder_CreateNewFrame(enc, &frame, NULL);
            CHECK(hr == S_OK && frame != NULL, "WIC CreateNewFrame(%s) hr=0x%08lx", names[fi], (unsigned long)hr);
            if (frame) {
                hr = IWICBitmapFrameEncode_Initialize(frame, NULL);
                CHECK(hr == S_OK, "WIC Frame::Initialize(%s)", names[fi]);
                hr = IWICBitmapFrameEncode_SetSize(frame, 4, 4);
                CHECK(hr == S_OK, "WIC Frame::SetSize(%s)", names[fi]);
                WICPixelFormatGUID pf = GUID_WICPixelFormat24bppBGR;
                hr = IWICBitmapFrameEncode_SetPixelFormat(frame, &pf);
                CHECK(hr == S_OK, "WIC Frame::SetPixelFormat(%s)", names[fi]);
                hr = IWICBitmapFrameEncode_WritePixels(frame, 4, 4 * 3, sizeof(pixels), pixels);
                CHECK(hr == S_OK, "WIC Frame::WritePixels(%s)", names[fi]);
                hr = IWICBitmapFrameEncode_Commit(frame);
                CHECK(hr == S_OK, "WIC Frame::Commit(%s)", names[fi]);
                IWICBitmapFrameEncode_Release(frame);
            }
            hr = IWICBitmapEncoder_Commit(enc);
            CHECK(hr == S_OK && cs->len > 32, "WIC Encoder::Commit(%s) hr=0x%08lx len=%u",
                  names[fi], (unsigned long)hr, (unsigned)cs->len);
            CHECK(cs->bad_ptr_hits == 0, "WIC Encode(%s) <2GiB pointers (hits=%d)", names[fi], cs->bad_ptr_hits);
            IWICBitmapEncoder_Release(enc);
        }

        /* Decode back via 3-byte partial-read guest IStream + QueryCapability + MatchesPattern */
        cs->pos = 0;
        IWICBitmapDecoder *dec = NULL;
        hr = IWICImagingFactory_CreateDecoderFromStream(fac, &cs->iface, NULL,
                                                        WICDecodeMetadataCacheOnLoad, &dec);
        CHECK(hr == S_OK && dec != NULL, "WIC CreateDecoderFromStream(%s) hr=0x%08lx", names[fi], (unsigned long)hr);
        if (dec) {
            IWICBitmapFrameDecode *fd = NULL;
            hr = IWICBitmapDecoder_GetFrame(dec, 0, &fd);
            CHECK(hr == S_OK && fd != NULL, "WIC GetFrame(%s)", names[fi]);
            if (fd) {
                UINT w = 0, h = 0;
                hr = IWICBitmapFrameDecode_GetSize(fd, &w, &h);
                CHECK(hr == S_OK && w == 4 && h == 4, "WIC decoded %s size %ux%u", names[fi], w, h);
                BYTE out_px[4 * 4 * 3] = { 0 };
                hr = IWICBitmapFrameDecode_CopyPixels(fd, NULL, 4 * 3, sizeof(out_px), out_px);
                CHECK(hr == S_OK && memcmp(out_px, pixels, sizeof(pixels)) == 0, "WIC %s pixel round-trip", names[fi]);
                IWICBitmapFrameDecode_Release(fd);
            }
            IWICBitmapDecoderInfo *di = NULL;
            hr = IWICBitmapDecoder_GetDecoderInfo(dec, &di);
            if (SUCCEEDED(hr) && di) {
                BOOL matched = FALSE;
                cs->pos = 0;
                hr = IWICBitmapDecoderInfo_MatchesPattern(di, &cs->iface, &matched);
                CHECK(hr == S_OK && matched == TRUE, "WIC DecoderInfo::MatchesPattern(%s) hr=0x%08lx m=%d",
                      names[fi], (unsigned long)hr, (int)matched);
                IWICBitmapDecoderInfo_Release(di);
            }
            IWICBitmapDecoder_Release(dec);
        }

        /* Also exercise fresh decoder QueryCapability on partial-read guest stream */
        IWICBitmapDecoder *dec2 = NULL;
        hr = IWICImagingFactory_CreateDecoder(fac, formats[fi], NULL, &dec2);
        if (SUCCEEDED(hr) && dec2) {
            DWORD caps = 0;
            cs->pos = 0;
            hr = IWICBitmapDecoder_QueryCapability(dec2, &cs->iface, &caps);
            CHECK(hr == S_OK && caps != 0, "WIC QueryCapability(%s) hr=0x%08lx caps=0x%lx",
                  names[fi], (unsigned long)hr, (unsigned long)caps);
            IWICBitmapDecoder_Release(dec2);
        }
        CHECK(cs->bad_ptr_hits == 0, "WIC Decode(%s) <2GiB pointers (hits=%d)", names[fi], cs->bad_ptr_hits);
        IStream_Release(&cs->iface);
    }

    /* wic_meta: UnknownMetadataWriter IPersistStream::Save & Load on partial guest IStream */
    static const CLSID kCLSID_WICUnknownMetadataWriter =
        { 0xa09cca86, 0x27ba, 0x4f39, { 0x90, 0x53, 0x12, 0x1f, 0xa4, 0xdc, 0x08, 0xfc } };
    IPersistStream *mps = NULL;
    hr = CoCreateInstance(&kCLSID_WICUnknownMetadataWriter, NULL, CLSCTX_INPROC_SERVER,
                          &IID_IPersistStream, (void **)&mps);
    CHECK(hr == S_OK && mps != NULL, "CoCreateInstance(WICUnknownMetadataWriter) hr=0x%08lx", (unsigned long)hr);
    if (mps) {
        static const BYTE sample[] = "WIC-META-PARTIAL-STREAM-TEST-DATA-0123456789";
        ChunkStream *cs = cs_new(3);
        ULONG w = 0;
        IStream_Write(&cs->iface, sample, sizeof(sample) - 1, &w);
        /* Write all bytes into cs cleanly first */
        cs->pos = 0; cs->len = 0; cs->max_chunk = 0;
        IStream_Write(&cs->iface, sample, sizeof(sample) - 1, &w);
        cs->pos = 0; cs->max_chunk = 3;

        hr = IPersistStream_Load(mps, &cs->iface);
        CHECK(hr == S_OK, "WICMeta::Load partial 3B hr=0x%08lx", (unsigned long)hr);
        CHECK(cs->bad_ptr_hits == 0, "WICMeta::Load <2GiB pointers (hits=%d)", cs->bad_ptr_hits);

        ChunkStream *cs2 = cs_new(3);
        hr = IPersistStream_Save(mps, &cs2->iface, FALSE);
        CHECK(hr == S_OK && cs2->len == sizeof(sample) - 1 &&
              memcmp(cs2->buf, sample, sizeof(sample) - 1) == 0,
              "WICMeta::Save partial 3B hr=0x%08lx len=%u", (unsigned long)hr, (unsigned)cs2->len);
        CHECK(cs2->bad_ptr_hits == 0, "WICMeta::Save <2GiB pointers (hits=%d)", cs2->bad_ptr_hits);

        IStream_Release(&cs2->iface);
        IStream_Release(&cs->iface);
        IPersistStream_Release(mps);
    }

    IWICImagingFactory_Release(fac);
}

/* ---- 5. stream_copy.h: IStream::CopyTo overlapping self-copy & clone-copy ---- */
static void test_stream_copy(void)
{
    IStream *s = NULL;
    HRESULT hr = CreateStreamOnHGlobal(NULL, TRUE, &s);
    CHECK(hr == S_OK && s != NULL, "CreateStreamOnHGlobal hr=0x%08lx", (unsigned long)hr);
    if (!s) return;

    BYTE data[128];
    for (int i = 0; i < 128; i++) data[i] = (BYTE)(i + 1);
    ULONG wr = 0;
    hr = IStream_Write(s, data, sizeof(data), &wr);
    CHECK(hr == S_OK && wr == sizeof(data), "HGlobal stream write");

    IStream *cl = NULL;
    hr = IStream_Clone(s, &cl);
    CHECK(hr == S_OK && cl != NULL, "HGlobal stream clone");
    if (cl) {
        LARGE_INTEGER z = { { 0, 0 } };
        LARGE_INTEGER off = { { 16, 0 } };
        IStream_Seek(s, z, STREAM_SEEK_SET, NULL);
        IStream_Seek(cl, off, STREAM_SEEK_SET, NULL);
        ULARGE_INTEGER cb = { { 64, 0 } }, rd = { { 0, 0 } }, w2 = { { 0, 0 } };
        hr = IStream_CopyTo(s, cl, cb, &rd, &w2);
        CHECK(hr == S_OK && rd.QuadPart == 64 && w2.QuadPart == 64,
              "stream_copy overlapping clone CopyTo hr=0x%08lx", (unsigned long)hr);
        IStream_Seek(cl, off, STREAM_SEEK_SET, NULL);
        BYTE verify[64] = { 0 };
        ULONG got = 0;
        IStream_Read(cl, verify, 64, &got);
        CHECK(got == 64 && memcmp(verify, data, 64) == 0, "stream_copy overlapping bytes intact");
        IStream_Release(cl);
    }
    IStream_Release(s);
}

/* ---- 6. p4_satellites (inetcomm): IMimeMessage partial-read/write guest IStream ---- */
static void test_inetcomm_stream(void)
{
    HMODULE hInet = LoadLibraryA("inetcomm.dll");
    CHECK(hInet != NULL, "LoadLibrary(inetcomm)");
    if (!hInet) return;
    typedef HRESULT (WINAPI *pMimeOleCreateMessage)(IUnknown *, void **);
    pMimeOleCreateMessage fnCreate = (pMimeOleCreateMessage)GetProcAddress(hInet, "MimeOleCreateMessage");
    CHECK(fnCreate != NULL, "GetProcAddress(MimeOleCreateMessage)");
    if (!fnCreate) return;

    IUnknown *msg = NULL;
    HRESULT hr = fnCreate(NULL, (void **)&msg);
    CHECK(hr == S_OK && msg != NULL, "MimeOleCreateMessage hr=0x%08lx", (unsigned long)hr);
    if (!msg) return;

    IPersistStreamInit *psi = NULL;
    hr = IUnknown_QueryInterface(msg, &IID_IPersistStreamInit, (void **)&psi);
    CHECK(hr == S_OK && psi != NULL, "IMimeMessage QI(IPersistStreamInit) hr=0x%08lx", (unsigned long)hr);
    if (psi) {
        static const char mime_doc[] = "From: a@b.test\r\nSubject: Partial\r\n\r\nHello partial MIME body!\r\n";
        ChunkStream *cs = cs_new(0);
        ULONG w = 0;
        IStream_Write(&cs->iface, mime_doc, (ULONG)(sizeof(mime_doc) - 1), &w);
        cs->pos = 0;
        cs->max_chunk = 3;

        hr = IPersistStreamInit_Load(psi, &cs->iface);
        CHECK(hr == S_OK, "IMimeMessage::Load partial 3B hr=0x%08lx", (unsigned long)hr);
        CHECK(cs->bad_ptr_hits == 0, "IMimeMessage::Load <2GiB pointers (hits=%d)", cs->bad_ptr_hits);

        ChunkStream *cs2 = cs_new(3);
        hr = IPersistStreamInit_Save(psi, &cs2->iface, TRUE);
        CHECK(hr == S_OK && cs2->len == sizeof(mime_doc) - 1 &&
              memcmp(cs2->buf, mime_doc, sizeof(mime_doc) - 1) == 0,
              "IMimeMessage::Save partial 3B hr=0x%08lx len=%u", (unsigned long)hr, (unsigned)cs2->len);
        CHECK(cs2->bad_ptr_hits == 0, "IMimeMessage::Save <2GiB pointers (hits=%d)", cs2->bad_ptr_hits);

        IStream_Release(&cs2->iface);
        IStream_Release(&cs->iface);
        IPersistStreamInit_Release(psi);
    }
    IUnknown_Release(msg);
}

/* ---- 7. H50-UNI-08 XML escaping: wevtapi & opcservices ---- */
typedef struct IOpcFactory_t IOpcFactory_t;
typedef struct IOpcPackage_t IOpcPackage_t;
typedef struct IOpcRelationshipSet_t IOpcRelationshipSet_t;

typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IOpcFactory_t *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(IOpcFactory_t *);
    ULONG   (STDMETHODCALLTYPE *Release)(IOpcFactory_t *);
    HRESULT (STDMETHODCALLTYPE *CreatePackageRootUri)(IOpcFactory_t *, void **);
    HRESULT (STDMETHODCALLTYPE *CreatePartUri)(IOpcFactory_t *, LPCWSTR, void **);
    HRESULT (STDMETHODCALLTYPE *CreateStreamOnFile)(IOpcFactory_t *, LPCWSTR, DWORD, void *, DWORD, IStream **);
    HRESULT (STDMETHODCALLTYPE *CreatePackage)(IOpcFactory_t *, IOpcPackage_t **);
} IOpcFactoryVtbl_t;
struct IOpcFactory_t { IOpcFactoryVtbl_t *lpVtbl; };

typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IOpcPackage_t *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(IOpcPackage_t *);
    ULONG   (STDMETHODCALLTYPE *Release)(IOpcPackage_t *);
    HRESULT (STDMETHODCALLTYPE *GetPartSet)(IOpcPackage_t *, void **);
    HRESULT (STDMETHODCALLTYPE *GetRelationshipSet)(IOpcPackage_t *, IOpcRelationshipSet_t **);
} IOpcPackageVtbl_t;
struct IOpcPackage_t { IOpcPackageVtbl_t *lpVtbl; };

typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IOpcRelationshipSet_t *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(IOpcRelationshipSet_t *);
    ULONG   (STDMETHODCALLTYPE *Release)(IOpcRelationshipSet_t *);
    HRESULT (STDMETHODCALLTYPE *GetRelationship)(IOpcRelationshipSet_t *, LPCWSTR, void **);
    HRESULT (STDMETHODCALLTYPE *CreateRelationship)(IOpcRelationshipSet_t *, LPCWSTR, LPCWSTR, IUri *, DWORD, void **);
    HRESULT (STDMETHODCALLTYPE *DeleteRelationship)(IOpcRelationshipSet_t *, LPCWSTR);
    HRESULT (STDMETHODCALLTYPE *RelationshipExists)(IOpcRelationshipSet_t *, LPCWSTR, BOOL *);
    HRESULT (STDMETHODCALLTYPE *GetEnumerator)(IOpcRelationshipSet_t *, void **);
    HRESULT (STDMETHODCALLTYPE *GetEnumeratorForType)(IOpcRelationshipSet_t *, LPCWSTR, void **);
    HRESULT (STDMETHODCALLTYPE *GetRelationshipsContentStream)(IOpcRelationshipSet_t *, IStream **);
} IOpcRelationshipSetVtbl_t;
struct IOpcRelationshipSet_t { IOpcRelationshipSetVtbl_t *lpVtbl; };

static void test_xml_escape(void)
{
    /* opcservices: relationship XML must escape & < > " ' and strip XML 1.0 illegal ctrl chars */
    static const CLSID kCLSID_OpcFactory =
        { 0x6B2D6BA0, 0x9F3E, 0x4F27, { 0x92, 0x0B, 0x31, 0x3C, 0xC4, 0x26, 0xA3, 0x9E } };
    static const IID kIID_IOpcFactory =
        { 0x6D0B4446, 0xCD73, 0x4AB3, { 0x94, 0xF4, 0x8C, 0xCD, 0xF6, 0x11, 0x61, 0x54 } };
    IOpcFactory_t *fac = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_OpcFactory, NULL, CLSCTX_INPROC_SERVER, &kIID_IOpcFactory, (void **)&fac);
    CHECK(hr == S_OK && fac != NULL, "CoCreateInstance(OpcFactory) hr=0x%08lx", (unsigned long)hr);
    if (fac) {
        IOpcPackage_t *pkg = NULL;
        hr = fac->lpVtbl->CreatePackage(fac, &pkg);
        CHECK(hr == S_OK && pkg != NULL, "OpcFactory::CreatePackage hr=0x%08lx", (unsigned long)hr);
        if (pkg) {
            IOpcRelationshipSet_t *rset = NULL;
            hr = pkg->lpVtbl->GetRelationshipSet(pkg, &rset);
            CHECK(hr == S_OK && rset != NULL, "OpcPackage::GetRelationshipSet hr=0x%08lx", (unsigned long)hr);
            if (rset) {
                IUri *tgt = NULL;
                if (g_fnCreateUri) g_fnCreateUri(L"https://example.com/a?x=1&y=2", Uri_CREATE_CANONICALIZE, 0, &tgt);
                /* Include ', ", &, <, > and illegal control char \x01 in relationship type */
                void *rel = NULL;
                hr = rset->lpVtbl->CreateRelationship(rset, L"rId1", L"urn:t'\"<&>\x01Z", tgt, 1 /* External */, &rel);
                CHECK(hr == S_OK, "OpcRelationshipSet::CreateRelationship hr=0x%08lx", (unsigned long)hr);
                if (rel) IUnknown_Release((IUnknown *)rel);
                if (tgt) IUri_Release(tgt);

                IStream *rs = NULL;
                hr = rset->lpVtbl->GetRelationshipsContentStream(rset, &rs);
                CHECK(hr == S_OK && rs != NULL, "GetRelationshipsContentStream hr=0x%08lx", (unsigned long)hr);
                if (rs) {
                    char xml[1024] = { 0 };
                    ULONG got = 0;
                    IStream_Read(rs, xml, sizeof(xml) - 1, &got);
                    CHECK(got > 0, "OPC rels XML non-empty");
                    CHECK(strstr(xml, "urn:t&apos;&quot;&lt;&amp;&gt;Z") != NULL,
                          "OPC rels XML escapes &apos;/&quot;/&lt;/&amp;/&gt; and strips ctrl: %s", xml);
                    CHECK(memchr(xml, 0x01, got) == NULL, "OPC rels XML stripped illegal ctrl 0x01");
                    IStream_Release(rs);
                }
                rset->lpVtbl->Release(rset);
            }
            pkg->lpVtbl->Release(pkg);
        }
        fac->lpVtbl->Release(fac);
    }

    /* wevtapi: EvtCreateBookmark + EvtRender preserves canonical XML escaping */
    HMODULE hWevt = LoadLibraryA("wevtapi.dll");
    CHECK(hWevt != NULL, "LoadLibrary(wevtapi)");
    if (hWevt) {
        typedef HANDLE (WINAPI *pEvtCreateBookmark)(LPCWSTR);
        typedef BOOL (WINAPI *pEvtRender)(HANDLE, HANDLE, DWORD, DWORD, PVOID, PDWORD, PDWORD);
        typedef BOOL (WINAPI *pEvtClose)(HANDLE);
        pEvtCreateBookmark fnCreateBm = (pEvtCreateBookmark)GetProcAddress(hWevt, "EvtCreateBookmark");
        pEvtRender fnRender = (pEvtRender)GetProcAddress(hWevt, "EvtRender");
        pEvtClose fnClose = (pEvtClose)GetProcAddress(hWevt, "EvtClose");
        CHECK(fnCreateBm && fnRender && fnClose, "wevtapi bookmark exports");
        if (fnCreateBm && fnRender && fnClose) {
            HANDLE bm = fnCreateBm(L"<BookmarkList><Bookmark Channel='App&apos;&quot;&lt;&gt;' RecordId='42' IsCurrent='true'/></BookmarkList>");
            CHECK(bm != NULL, "EvtCreateBookmark with escaped entities");
            if (bm) {
                WCHAR out[512] = { 0 };
                DWORD used = 0, pcnt = 0;
                BOOL ok = fnRender(NULL, bm, 2 /* EvtRenderBookmark */, sizeof(out), out, &used, &pcnt);
                CHECK(ok && wcsstr(out, L"App&apos;&quot;&lt;&gt;") != NULL, "EvtRender bookmark XML");
                fnClose(bm);
            }
        }
    }
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);
    init_urlmon_fns();

    test_shell32_pidl_stream();
    test_shelllink_stream();
    test_urlmon_stream();
    test_wic_streams();
    test_stream_copy();
    test_inetcomm_stream();
    test_xml_escape();

    CoUninitialize();
    printf("checks=%d fails=%d\n", g_checks, g_fails);
    if (g_fails == 0) {
        printf("TEST_H50_P1_UNI3_4_B_1440 OK\n");
        return 0;
    }
    return 1;
}
