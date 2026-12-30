/* Regression test for Bug Hunt 52 P2 (H52-DLK-05, H52-DLK-09, H52-COM-09, H52-UNI-09):
 * - H52-UNI-09: WIC TIFF >1024 IFDs + out-of-order IFDs + cyclic IFD break;
 *               DDraw manual_flip_head >64 hops; PropSheet wizard >64 page skips + cycle break
 * - H52-COM-09: SelfPin in ole32_comcat (ManualResetEvent::Wait), ole32_moniker (PointerMoniker
 *               BindToObject/ParseDisplayName + longjmp unwind), avifil32 (TmpFileImpl Info/GetStream
 *               + CompressedStreamImpl Create + longjmp unwind), sxs (SxsNameImpl::IsEqual),
 *               rometadata (RoMetaDataDispenserImpl::SetOption), winrt_net (HostNameObj::IsEqual)
 * - H52-DLK-05 + H52-DLK-09: dshow_render/quartz UI thread + FilterGraph lifecycle,
 *               dirwatch sync ReadDirectoryChangesW + NtNotifyChangeDirectoryFile,
 *               user32_hooks WH_KEYBOARD_LL + user32_xlate cross-thread SendMessage/ReplyMessage/
 *               SendNotifyMessage/SendMessageCallback, amd_adl Create/Destroy
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <commctrl.h>
#include <prsht.h>
#include <wincodec.h>
#include <ddraw.h>
#include <dshow.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static int g_checks = 0;
static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL [%d]: " fmt "\n", __LINE__, ##__VA_ARGS__); \
    } \
} while (0)

/* ---- 1. H52-UNI-09: WIC TIFF >1024 IFDs, out-of-order IFDs, and cyclic IFD ---- */
static void put_u16_le(BYTE *p, uint16_t v) { p[0] = (BYTE)(v & 0xff); p[1] = (BYTE)(v >> 8); }
static void put_u32_le(BYTE *p, uint32_t v) {
    p[0] = (BYTE)(v & 0xff); p[1] = (BYTE)((v >> 8) & 0xff);
    p[2] = (BYTE)((v >> 16) & 0xff); p[3] = (BYTE)((v >> 24) & 0xff);
}
static void write_ifd_entry(BYTE *p, uint16_t tag, uint16_t type, uint32_t count, uint32_t val)
{
    put_u16_le(p + 0, tag);
    put_u16_le(p + 2, type);
    put_u32_le(p + 4, count);
    put_u32_le(p + 8, val);
}
/* 1x1 8bpp grayscale IFD: 7 entries = 2 + 84 + 4 = 90 bytes */
enum { TIFF_IFD_BYTES = 90 };
static void write_min_ifd(BYTE *buf, uint32_t off, uint32_t pixel_off, uint32_t next_off)
{
    BYTE *q = buf + off;
    put_u16_le(q, 7);
    write_ifd_entry(q + 2 + 0 * 12, 256, 4, 1, 1);         /* ImageWidth = 1 */
    write_ifd_entry(q + 2 + 1 * 12, 257, 4, 1, 1);         /* ImageLength = 1 */
    write_ifd_entry(q + 2 + 2 * 12, 258, 3, 1, 8);         /* BitsPerSample = 8 */
    write_ifd_entry(q + 2 + 3 * 12, 259, 3, 1, 1);         /* Compression = None */
    write_ifd_entry(q + 2 + 4 * 12, 262, 3, 1, 1);         /* Photometric = BlackIsZero */
    write_ifd_entry(q + 2 + 5 * 12, 273, 4, 1, pixel_off); /* StripOffsets */
    write_ifd_entry(q + 2 + 6 * 12, 279, 4, 1, 1);         /* StripByteCounts = 1 */
    put_u32_le(q + 2 + 7 * 12, next_off);
}
static HRESULT decode_tiff_frame_count(IWICImagingFactory *fac, const BYTE *data, size_t len, UINT *out_cnt)
{
    *out_cnt = 0;
    HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, len);
    if (!hg) return E_OUTOFMEMORY;
    void *ptr = GlobalLock(hg);
    memcpy(ptr, data, len);
    GlobalUnlock(hg);
    IStream *stm = NULL;
    HRESULT hr = CreateStreamOnHGlobal(hg, TRUE, &stm);
    if (FAILED(hr)) { GlobalFree(hg); return hr; }
    IWICBitmapDecoder *dec = NULL;
    hr = IWICImagingFactory_CreateDecoderFromStream(fac, stm, NULL, WICDecodeMetadataCacheOnDemand, &dec);
    if (SUCCEEDED(hr) && dec) {
        hr = IWICBitmapDecoder_GetFrameCount(dec, out_cnt);
        IWICBitmapDecoder_Release(dec);
    }
    IStream_Release(stm);
    return hr;
}
static void test_wic_tiff_ifds(void)
{
    IWICImagingFactory *fac = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER,
                                  &IID_IWICImagingFactory, (void **)&fac);
    CHECK(hr == S_OK && fac != NULL, "CoCreateInstance WICImagingFactory hr=0x%lx", (unsigned long)hr);
    if (!fac) return;

    /* 1a: 1100 IFDs (exceeds removed 1024-IFD cap) */
    const UINT N = 1100;
    size_t sz = 16 + (size_t)N * TIFF_IFD_BYTES;
    BYTE *buf = (BYTE *)calloc(1, sz);
    CHECK(buf != NULL, "calloc 1100-IFD TIFF");
    if (buf) {
        buf[0] = 'I'; buf[1] = 'I'; put_u16_le(buf + 2, 42); put_u32_le(buf + 4, 16);
        buf[8] = 0x7f; /* shared 1-byte pixel */
        for (UINT i = 0; i < N; i++) {
            uint32_t off = 16 + i * TIFF_IFD_BYTES;
            uint32_t nxt = (i + 1 < N) ? (off + TIFF_IFD_BYTES) : 0;
            write_min_ifd(buf, off, 8, nxt);
        }
        UINT cnt = 0;
        hr = decode_tiff_frame_count(fac, buf, sz, &cnt);
        CHECK(hr == S_OK && cnt == N, "WIC 1100-IFD TIFF hr=0x%lx cnt=%u", (unsigned long)hr, cnt);
        free(buf);
    }

    /* 1b: cyclic 2-IFD TIFF (IFD0 -> IFD1 -> IFD0): must break cleanly with cnt == 2 */
    BYTE cyc[16 + 2 * TIFF_IFD_BYTES];
    memset(cyc, 0, sizeof(cyc));
    cyc[0] = 'I'; cyc[1] = 'I'; put_u16_le(cyc + 2, 42); put_u32_le(cyc + 4, 16);
    cyc[8] = 0x42;
    write_min_ifd(cyc, 16, 8, 16 + TIFF_IFD_BYTES);
    write_min_ifd(cyc, 16 + TIFF_IFD_BYTES, 8, 16); /* cycle back to IFD0 */
    UINT cyc_cnt = 0;
    hr = decode_tiff_frame_count(fac, cyc, sizeof(cyc), &cyc_cnt);
    CHECK(hr == S_OK && cyc_cnt == 2, "WIC cyclic TIFF hr=0x%lx cnt=%u", (unsigned long)hr, cyc_cnt);

    /* 1c: out-of-order IFD (IFD0 at higher offset -> IFD1 at lower offset -> 0): cnt == 2 */
    BYTE rev[16 + 2 * TIFF_IFD_BYTES];
    memset(rev, 0, sizeof(rev));
    rev[0] = 'I'; rev[1] = 'I'; put_u16_le(rev + 2, 42); put_u32_le(rev + 4, 16 + TIFF_IFD_BYTES);
    rev[8] = 0x55;
    write_min_ifd(rev, 16 + TIFF_IFD_BYTES, 8, 16);
    write_min_ifd(rev, 16, 8, 0);
    UINT rev_cnt = 0;
    hr = decode_tiff_frame_count(fac, rev, sizeof(rev), &rev_cnt);
    CHECK(hr == S_OK && rev_cnt == 2, "WIC backward-offset TIFF hr=0x%lx cnt=%u", (unsigned long)hr, rev_cnt);

    IWICImagingFactory_Release(fac);
}

/* ---- 2. H52-COM-09: SelfPin across ole32_comcat, ole32_moniker, avifil32, sxs, rometadata, winrt_net ---- */
static jmp_buf g_jb;

typedef struct MockUnk {
    const void *lpVtbl;
    LONG refs;
    int qi_calls;
    int jump_on_qi;
} MockUnk;

static HRESULT WINAPI mu_qi(void *iface, REFIID riid, void **out)
{
    MockUnk *m = (MockUnk *)iface;
    m->qi_calls++;
    if (m->jump_on_qi) { m->jump_on_qi = 0; longjmp(g_jb, 1); }
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown)) {
        *out = iface;
        InterlockedIncrement(&m->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mu_ar(void *iface) { return (ULONG)InterlockedIncrement(&((MockUnk *)iface)->refs); }
static ULONG WINAPI mu_rl(void *iface) { return (ULONG)InterlockedDecrement(&((MockUnk *)iface)->refs); }
static const void *kMockUnkVtbl[3] = { (const void *)mu_qi, (const void *)mu_ar, (const void *)mu_rl };

static void test_comcat_moniker_selfpin(void)
{
    /* ole32_comcat: CLSID_ManualResetEvent -> ISynchronize::Wait */
    static const GUID kCLSID_ManualResetEvent = { 0x0000032c, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
    static const GUID kIID_ISynchronize = { 0x00000030, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
    typedef struct ISyncVtbl {
        HRESULT (WINAPI *QI)(void *, REFIID, void **);
        ULONG (WINAPI *AddRef)(void *);
        ULONG (WINAPI *Release)(void *);
        HRESULT (WINAPI *Wait)(void *, DWORD, DWORD);
        HRESULT (WINAPI *Signal)(void *);
        HRESULT (WINAPI *Reset)(void *);
    } ISyncVtbl;
    typedef struct ISyncObj { const ISyncVtbl *lpVtbl; } ISyncObj;

    ISyncObj *ev = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_ManualResetEvent, NULL, CLSCTX_INPROC_SERVER, &kIID_ISynchronize, (void **)&ev);
    CHECK(hr == S_OK && ev != NULL, "CoCreateInstance ManualResetEvent hr=0x%lx", (unsigned long)hr);
    if (ev) {
        CHECK(ev->lpVtbl->Signal(ev) == S_OK, "ISynchronize::Signal");
        CHECK(ev->lpVtbl->Wait(ev, 0, 100) == S_OK, "ISynchronize::Wait signaled");
        CHECK(ev->lpVtbl->Reset(ev) == S_OK, "ISynchronize::Reset");
        hr = ev->lpVtbl->Wait(ev, 0, 1);
        CHECK(FAILED(hr), "ISynchronize::Wait unsignaled timeout hr=0x%lx", (unsigned long)hr);
        ev->lpVtbl->Release(ev);
    }

    /* ole32_moniker: CreatePointerMoniker -> BindToObject + longjmp unwind */
    MockUnk mu = { kMockUnkVtbl, 1, 0, 0 };
    IMoniker *pm = NULL;
    hr = CreatePointerMoniker((IUnknown *)&mu, &pm);
    CHECK(hr == S_OK && pm != NULL && mu.refs == 2, "CreatePointerMoniker hr=0x%lx refs=%ld", (unsigned long)hr, mu.refs);
    if (pm) {
        IBindCtx *bc = NULL;
        CreateBindCtx(0, &bc);
        void *bound = NULL;
        hr = IMoniker_BindToObject(pm, bc, NULL, &IID_IUnknown, &bound);
        CHECK(hr == S_OK && bound == &mu && mu.refs == 3, "PointerMoniker BindToObject hr=0x%lx refs=%ld", (unsigned long)hr, mu.refs);
        if (bound) IUnknown_Release((IUnknown *)bound);

        /* longjmp out of QueryInterface inside BindToObject: SelfPin must release its own ref cleanly */
        mu.jump_on_qi = 1;
        if (setjmp(g_jb) == 0) {
            IMoniker_BindToObject(pm, bc, NULL, &IID_IUnknown, &bound);
            CHECK(0, "expected longjmp in BindToObject");
        }
        /* ParseDisplayName also pins self across QueryInterface(IID_IParseDisplayName) */
        ULONG eaten = 0;
        IMoniker *out_mk = NULL;
        mu.jump_on_qi = 1;
        if (setjmp(g_jb) == 0) {
            IMoniker_ParseDisplayName(pm, bc, NULL, (LPOLESTR)L"foo", &eaten, &out_mk);
            CHECK(0, "expected longjmp in ParseDisplayName");
        }
        if (bc) IBindCtx_Release(bc);
        ULONG rem = IMoniker_Release(pm);
        CHECK(rem == 0 && mu.refs == 1, "PointerMoniker Release after SelfPin unwinds rem=%lu mu.refs=%ld", (unsigned long)rem, mu.refs);
    }
}

/* avifil32 SelfPin test: TmpFileImpl::Info/GetStream + CompressedStreamImpl::Create */
typedef struct AviStreamInfoW {
    DWORD fccType, fccHandler, dwFlags, dwCaps;
    WORD wPriority, wLanguage;
    DWORD dwScale, dwRate, dwStart, dwLength, dwInitialFrames, dwSuggestedBufferSize, dwQuality, dwSampleSize;
    RECT rcFrame;
    DWORD dwEditCount, dwFormatChangeCount;
    WCHAR szName[64];
} AviStreamInfoW;
typedef struct AviFileInfoW {
    DWORD dwMaxBytesPerSec, dwFlags, dwCaps, dwStreams, dwSuggestedBufferSize, dwWidth, dwHeight, dwScale, dwRate, dwLength, dwEditCount;
    WCHAR szFileType[64];
} AviFileInfoW;

typedef struct MockAviStream {
    const void *lpVtbl;
    LONG refs;
    int jump_on_info;
} MockAviStream;
static HRESULT WINAPI mas_qi(void *p, REFIID r, void **o) {
    (void)r; if (!o) return E_POINTER; *o = p; InterlockedIncrement(&((MockAviStream *)p)->refs); return S_OK;
}
static ULONG WINAPI mas_ar(void *p) { return (ULONG)InterlockedIncrement(&((MockAviStream *)p)->refs); }
static ULONG WINAPI mas_rl(void *p) { return (ULONG)InterlockedDecrement(&((MockAviStream *)p)->refs); }
static HRESULT WINAPI mas_create(void *p, LPARAM a, LPARAM b) { (void)p; (void)a; (void)b; return S_OK; }
static HRESULT WINAPI mas_info(void *p, AviStreamInfoW *si, LONG sz) {
    MockAviStream *m = (MockAviStream *)p;
    if (m->jump_on_info) { m->jump_on_info = 0; longjmp(g_jb, 2); }
    if (!si || sz < (LONG)sizeof(*si)) return E_INVALIDARG;
    memset(si, 0, sizeof(*si));
    si->fccType = 0x73646976u; /* 'vids' */
    si->dwScale = 1; si->dwRate = 30; si->dwLength = 10;
    si->rcFrame.right = 64; si->rcFrame.bottom = 48;
    return S_OK;
}
static LONG WINAPI mas_stub_l(void *p, LONG a, LONG b) { (void)p; (void)a; (void)b; return 0; }
static HRESULT WINAPI mas_stub_h(void *p, LONG a, void *b, LONG *c) { (void)p; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static const void *kMockAviStreamVtbl[12] = {
    (const void *)mas_qi, (const void *)mas_ar, (const void *)mas_rl,
    (const void *)mas_create, (const void *)mas_info,
    (const void *)mas_stub_l, (const void *)mas_stub_h, (const void *)mas_stub_h,
    (const void *)mas_stub_h, (const void *)mas_stub_h, (const void *)mas_stub_h, (const void *)mas_stub_h
};

static void test_avifil32_selfpin(void)
{
    HMODULE h = LoadLibraryA("avifil32.dll");
    CHECK(h != NULL, "LoadLibrary avifil32.dll");
    if (!h) return;
    typedef void (WINAPI *pInit)(void);
    typedef HRESULT (WINAPI *pMakeFile)(void **, int, void **);
    typedef HRESULT (WINAPI *pFileInfoW)(void *, AviFileInfoW *, LONG);
    typedef HRESULT (WINAPI *pGetStream)(void *, void **, DWORD, LONG);
    typedef ULONG (WINAPI *pRel)(void *);
    typedef HRESULT (WINAPI *pMakeComp)(void **, void *, void *, CLSID *);
    pInit fnInit = (pInit)GetProcAddress(h, "AVIFileInit");
    pInit fnExit = (pInit)GetProcAddress(h, "AVIFileExit");
    pMakeFile fnMakeFile = (pMakeFile)GetProcAddress(h, "AVIMakeFileFromStreams");
    pFileInfoW fnInfoW = (pFileInfoW)GetProcAddress(h, "AVIFileInfoW");
    pGetStream fnGetStm = (pGetStream)GetProcAddress(h, "AVIFileGetStream");
    pRel fnFileRel = (pRel)GetProcAddress(h, "AVIFileRelease");
    pRel fnStmRel = (pRel)GetProcAddress(h, "AVIStreamRelease");
    pMakeComp fnMakeComp = (pMakeComp)GetProcAddress(h, "AVIMakeCompressedStream");
    CHECK(fnInit && fnExit && fnMakeFile && fnInfoW && fnGetStm && fnFileRel && fnStmRel && fnMakeComp, "avifil32 exports");
    if (fnInit && fnMakeFile && fnInfoW && fnGetStm && fnFileRel && fnStmRel && fnMakeComp) {
        fnInit();
        MockAviStream st = { kMockAviStreamVtbl, 1, 0 };
        void *streams[1] = { &st };
        void *af = NULL;
        HRESULT hr = fnMakeFile(&af, 1, streams);
        CHECK(hr == S_OK && af != NULL && st.refs == 2, "AVIMakeFileFromStreams hr=0x%lx refs=%ld", (unsigned long)hr, st.refs);
        if (af) {
            AviFileInfoW fi;
            memset(&fi, 0, sizeof(fi));
            hr = fnInfoW(af, &fi, sizeof(fi));
            CHECK(hr == S_OK && fi.dwWidth == 64 && fi.dwHeight == 48, "AVIFileInfoW hr=0x%lx %lux%lu", (unsigned long)hr, (unsigned long)fi.dwWidth, (unsigned long)fi.dwHeight);

            void *got = NULL;
            hr = fnGetStm(af, &got, 0x73646976u, 0);
            CHECK(hr == S_OK && got == &st, "AVIFileGetStream hr=0x%lx", (unsigned long)hr);
            if (got) fnStmRel(got);

            /* longjmp out of Info inside TmpFileImpl::Info & GetStream: SelfPin must keep refcount exact */
            st.jump_on_info = 1;
            if (setjmp(g_jb) == 0) {
                fnInfoW(af, &fi, sizeof(fi));
                CHECK(0, "expected longjmp in AVIFileInfoW");
            }
            st.jump_on_info = 1;
            if (setjmp(g_jb) == 0) {
                fnGetStm(af, &got, 0x73646976u, 0);
                CHECK(0, "expected longjmp in AVIFileGetStream");
            }
            ULONG rem = fnFileRel(af);
            CHECK(rem == 0 && st.refs == 1, "AVIFileRelease after SelfPin unwind rem=%lu st.refs=%ld", (unsigned long)rem, st.refs);
        }
        /* CompressedStreamImpl::Create SelfPin */
        void *cs = NULL;
        hr = fnMakeComp(&cs, &st, NULL, NULL);
        CHECK(hr == S_OK && cs != NULL && st.refs == 2, "AVIMakeCompressedStream hr=0x%lx refs=%ld", (unsigned long)hr, st.refs);
        if (cs) {
            ULONG rem = fnStmRel(cs);
            CHECK(rem == 0 && st.refs == 1, "CompressedStream Release rem=%lu refs=%ld", (unsigned long)rem, st.refs);
        }
        fnExit();
    }
    FreeLibrary(h);
}

static void test_sxs_rometadata_winrt_selfpin(void)
{
    /* sxs.dll: CreateAssemblyNameObject -> IsEqual */
    HMODULE hSxs = LoadLibraryA("sxs.dll");
    if (hSxs) {
        typedef HRESULT (WINAPI *pCreateAsmName)(void **, LPCWSTR, DWORD, void *);
        typedef struct IAsmVtbl {
            HRESULT (WINAPI *QI)(void *, REFIID, void **);
            ULONG (WINAPI *AddRef)(void *);
            ULONG (WINAPI *Release)(void *);
            HRESULT (WINAPI *SetProperty)(void *, DWORD, const void *, DWORD);
            HRESULT (WINAPI *GetProperty)(void *, DWORD, void *, DWORD *);
            HRESULT (WINAPI *Finalize)(void *);
            HRESULT (WINAPI *GetDisplayName)(void *, LPWSTR, DWORD *, DWORD);
            HRESULT (WINAPI *Reserved)(void *, REFIID, IUnknown *, IUnknown *, LPCOLESTR, LONGLONG, void *, DWORD, void **);
            HRESULT (WINAPI *GetName)(void *, DWORD *, WCHAR *);
            HRESULT (WINAPI *GetVersion)(void *, DWORD *, DWORD *);
            HRESULT (WINAPI *IsEqual)(void *, void *, DWORD);
        } IAsmVtbl;
        typedef struct IAsmObj { const IAsmVtbl *lpVtbl; } IAsmObj;
        pCreateAsmName fn = (pCreateAsmName)GetProcAddress(hSxs, "CreateAssemblyNameObject");
        CHECK(fn != NULL, "sxs CreateAssemblyNameObject");
        if (fn) {
            IAsmObj *a1 = NULL, *a2 = NULL;
            HRESULT hr1 = fn((void **)&a1, L"TestAsm,version=\"1.0.0.0\"", 1, NULL);
            HRESULT hr2 = fn((void **)&a2, L"testasm,version=\"1.0.0.0\"", 1, NULL);
            CHECK(hr1 == S_OK && hr2 == S_OK && a1 && a2, "CreateAssemblyNameObject hr1=0x%lx hr2=0x%lx", (unsigned long)hr1, (unsigned long)hr2);
            if (a1 && a2) {
                CHECK(a1->lpVtbl->IsEqual(a1, a2, 0) == S_OK, "SxsNameImpl::IsEqual SelfPin");
            }
            if (a1) a1->lpVtbl->Release(a1);
            if (a2) a2->lpVtbl->Release(a2);
        }
        FreeLibrary(hSxs);
    }

    /* rometadata.dll: MetaDataGetDispenser -> SetOption/GetOption */
    HMODULE hRo = LoadLibraryA("rometadata.dll");
    if (hRo) {
        static const GUID kCLSID_CorMetaDataDispenser = { 0xe5cb7a31, 0x7512, 0x11d2, { 0x89,0xce,0x00,0x80,0xc7,0x92,0xe5,0xd8 } };
        static const GUID kIID_IMetaDataDispenserEx = { 0x31bcfce2, 0xdafb, 0x11d2, { 0x9f,0x81,0x00,0xc0,0x4f,0x79,0xa0,0xa3 } };
        static const GUID kOptId = { 0x12345678, 0x1234, 0x5678, { 0x90,0xab,0xcd,0xef,0x01,0x23,0x45,0x67 } };
        typedef HRESULT (WINAPI *pGetDisp)(REFCLSID, REFIID, void **);
        typedef struct IDispExVtbl {
            HRESULT (WINAPI *QI)(void *, REFIID, void **);
            ULONG (WINAPI *AddRef)(void *);
            ULONG (WINAPI *Release)(void *);
            HRESULT (WINAPI *DefineScope)(void *, REFCLSID, DWORD, REFIID, IUnknown **);
            HRESULT (WINAPI *OpenScope)(void *, LPCWSTR, DWORD, REFIID, IUnknown **);
            HRESULT (WINAPI *OpenScopeOnMemory)(void *, const void *, ULONG, DWORD, REFIID, IUnknown **);
            HRESULT (WINAPI *SetOption)(void *, REFGUID, const VARIANT *);
            HRESULT (WINAPI *GetOption)(void *, REFGUID, VARIANT *);
        } IDispExVtbl;
        typedef struct IDispExObj { const IDispExVtbl *lpVtbl; } IDispExObj;
        pGetDisp fn = (pGetDisp)GetProcAddress(hRo, "MetaDataGetDispenser");
        CHECK(fn != NULL, "rometadata MetaDataGetDispenser");
        if (fn) {
            IDispExObj *d = NULL;
            HRESULT hr = fn(&kCLSID_CorMetaDataDispenser, &kIID_IMetaDataDispenserEx, (void **)&d);
            CHECK(hr == S_OK && d != NULL, "MetaDataGetDispenser hr=0x%lx", (unsigned long)hr);
            if (d) {
                VARIANT v, out;
                VariantInit(&v); VariantInit(&out);
                v.vt = VT_UI4; v.ulVal = 42;
                CHECK(d->lpVtbl->SetOption(d, &kOptId, &v) == S_OK, "RoMetaDataDispenserImpl::SetOption SelfPin");
                CHECK(d->lpVtbl->GetOption(d, &kOptId, &out) == S_OK && out.vt == VT_UI4 && out.ulVal == 42, "RoMetaDataDispenserImpl::GetOption");
                VariantClear(&out);
                d->lpVtbl->Release(d);
            }
        }
        FreeLibrary(hRo);
    }

    /* winrt_net: Windows.Networking.HostName -> HostNameObj::IsEqual SelfPin */
    HMODULE hCb = LoadLibraryA("combase.dll");
    if (hCb) {
        typedef void *HSTR;
        typedef HRESULT (WINAPI *pRoInit)(int);
        typedef void (WINAPI *pRoUninit)(void);
        typedef HRESULT (WINAPI *pWcsCreate)(LPCWSTR, UINT32, HSTR *);
        typedef HRESULT (WINAPI *pWcsDel)(HSTR);
        typedef HRESULT (WINAPI *pRoGetAF)(HSTR, REFIID, void **);
        pRoInit fnInit = (pRoInit)GetProcAddress(hCb, "RoInitialize");
        pRoUninit fnUninit = (pRoUninit)GetProcAddress(hCb, "RoUninitialize");
        pWcsCreate fnStr = (pWcsCreate)GetProcAddress(hCb, "WindowsCreateString");
        pWcsDel fnDel = (pWcsDel)GetProcAddress(hCb, "WindowsDeleteString");
        pRoGetAF fnAF = (pRoGetAF)GetProcAddress(hCb, "RoGetActivationFactory");
        if (fnInit && fnUninit && fnStr && fnDel && fnAF) {
            static const GUID kIID_IHostNameFactory = { 0x458c23ed, 0x712f, 0x4576, { 0xad,0xf1,0xc2,0x0b,0x2c,0x64,0x35,0x58 } };
            typedef struct IHostNameVtbl {
                HRESULT (WINAPI *QI)(void *, REFIID, void **);
                ULONG (WINAPI *AddRef)(void *);
                ULONG (WINAPI *Release)(void *);
                void *iids, *rcn, *tl;
                void *get_ip, *get_raw, *get_disp, *get_canon, *get_type;
                HRESULT (WINAPI *IsEqual)(void *, void *, BYTE *);
            } IHostNameVtbl;
            typedef struct IHostNameObj { const IHostNameVtbl *lpVtbl; } IHostNameObj;
            typedef struct IHostNameFacVtbl {
                HRESULT (WINAPI *QI)(void *, REFIID, void **);
                ULONG (WINAPI *AddRef)(void *);
                ULONG (WINAPI *Release)(void *);
                void *iids, *rcn, *tl;
                HRESULT (WINAPI *CreateHostName)(void *, HSTR, IHostNameObj **);
            } IHostNameFacVtbl;
            typedef struct IHostNameFac { const IHostNameFacVtbl *lpVtbl; } IHostNameFac;

            HSTR cid = NULL, s1 = NULL, s2 = NULL;
            fnStr(L"Windows.Networking.HostName", 27, &cid);
            IHostNameFac *fac = NULL;
            HRESULT hr = fnAF(cid, &kIID_IHostNameFactory, (void **)&fac);
            CHECK(hr == S_OK && fac != NULL, "RoGetActivationFactory HostName hr=0x%lx", (unsigned long)hr);
            if (fac) {
                fnStr(L"localhost", 9, &s1);
                fnStr(L"LOCALHOST", 9, &s2);
                IHostNameObj *h1 = NULL, *h2 = NULL;
                hr = fac->lpVtbl->CreateHostName(fac, s1, &h1);
                CHECK(hr == S_OK && h1 != NULL, "CreateHostName 1 hr=0x%lx", (unsigned long)hr);
                hr = fac->lpVtbl->CreateHostName(fac, s2, &h2);
                CHECK(hr == S_OK && h2 != NULL, "CreateHostName 2 hr=0x%lx", (unsigned long)hr);
                if (h1 && h2) {
                    BYTE eq = 0;
                    hr = h1->lpVtbl->IsEqual(h1, h2, &eq);
                    CHECK(hr == S_OK && eq == 1, "HostNameObj::IsEqual SelfPin hr=0x%lx eq=%u", (unsigned long)hr, eq);
                }
                if (h1) h1->lpVtbl->Release(h1);
                if (h2) h2->lpVtbl->Release(h2);
                if (s1) fnDel(s1);
                if (s2) fnDel(s2);
                fac->lpVtbl->Release(fac);
            }
            if (cid) fnDel(cid);
        }
        FreeLibrary(hCb);
    }
}

/* ---- 3. H52-DLK-05 + H52-DLK-09: dirwatch, user32_hooks/xlate, quartz/dshow_render, amd_adl ---- */
typedef struct DwArgs {
    HANDLE hDir;
    HANDLE hReady;
    DWORD bytes;
    BOOL ok;
} DwArgs;
static DWORD WINAPI dw_worker(void *arg)
{
    DwArgs *a = (DwArgs *)arg;
    BYTE buf[1024];
    SetEvent(a->hReady);
    a->ok = ReadDirectoryChangesW(a->hDir, buf, sizeof(buf), FALSE, FILE_NOTIFY_CHANGE_FILE_NAME, &a->bytes, NULL, NULL);
    return 0;
}
static void test_dirwatch_sync(void)
{
    WCHAR tmp[MAX_PATH], dir[MAX_PATH], filep[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    wsprintfW(dir, L"%sh52_dw_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(dir, NULL);
    HANDLE hDir = CreateFileW(dir, FILE_LIST_DIRECTORY, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                              NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    CHECK(hDir != INVALID_HANDLE_VALUE, "Open temp dir for dirwatch");
    if (hDir != INVALID_HANDLE_VALUE) {
        HANDLE hReady = CreateEventW(NULL, TRUE, FALSE, NULL);
        DwArgs a = { hDir, hReady, 0, FALSE };
        HANDLE th = CreateThread(NULL, 0, dw_worker, &a, 0, NULL);
        WaitForSingleObject(hReady, 5000);
        Sleep(30);
        wsprintfW(filep, L"%s\\ping.txt", dir);
        HANDLE hf = CreateFileW(filep, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
        DWORD wr = WaitForSingleObject(th, 5000);
        CHECK(wr == WAIT_OBJECT_0 && a.ok && a.bytes > 0, "dirwatch sync ReadDirectoryChangesW wr=%lu ok=%d bytes=%lu",
              (unsigned long)wr, a.ok, (unsigned long)a.bytes);
        CloseHandle(th);
        CloseHandle(hReady);
        CloseHandle(hDir);
        DeleteFileW(filep);
    }
    RemoveDirectoryW(dir);
}

/* user32_hooks + user32_xlate cross-thread SendMessage/ReplyMessage/SendNotifyMessage/SendMessageCallback + LL hook */
static HWND g_msg_hwnd = NULL;
static HANDLE g_msg_ready = NULL;
static volatile LONG g_ll_hits = 0;
static volatile LONG g_notify_hits = 0;
static volatile LONG g_cb_hits = 0;
static LRESULT CALLBACK test_ll_kb_proc(int code, WPARAM wp, LPARAM lp)
{
    InterlockedIncrement(&g_ll_hits);
    return CallNextHookEx(NULL, code, wp, lp);
}
static void CALLBACK test_async_cb(HWND h, UINT m, ULONG_PTR data, LRESULT res)
{
    (void)h; (void)m;
    if (data == 0x1234 && res == 77) InterlockedIncrement(&g_cb_hits);
}
static LRESULT CALLBACK msg_wndproc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_APP + 1) {
        ReplyMessage(1234);
        return 9999;
    }
    if (m == WM_APP + 2) {
        InterlockedIncrement(&g_notify_hits);
        return 0;
    }
    if (m == WM_APP + 3) {
        return 77;
    }
    return DefWindowProcW(h, m, wp, lp);
}
static DWORD WINAPI msg_thread(void *arg)
{
    (void)arg;
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = msg_wndproc;
    wc.lpszClassName = L"H52MsgCls";
    RegisterClassW(&wc);
    g_msg_hwnd = CreateWindowExW(0, L"H52MsgCls", L"", 0, 0, 0, 0, 0, HWND_MESSAGE, NULL, NULL, NULL);
    HHOOK hk = SetWindowsHookExW(WH_KEYBOARD_LL, test_ll_kb_proc, GetModuleHandleW(NULL), 0);
    SetEvent(g_msg_ready);
    MSG msg;
    while (GetMessageW(&msg, NULL, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    if (hk) UnhookWindowsHookEx(hk);
    if (g_msg_hwnd) DestroyWindow(g_msg_hwnd);
    return 0;
}
static void test_user32_hooks_xlate(void)
{
    g_msg_ready = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE th = CreateThread(NULL, 0, msg_thread, NULL, 0, NULL);
    WaitForSingleObject(g_msg_ready, 5000);
    CHECK(g_msg_hwnd != NULL, "Created cross-thread message window");
    if (g_msg_hwnd) {
        /* ReplyMessage inside cross-thread SendMessage */
        LRESULT r1 = SendMessageW(g_msg_hwnd, WM_APP + 1, 0, 0);
        CHECK(r1 == 1234, "Cross-thread ReplyMessage expected 1234 got %Id", (INT_PTR)r1);
        /* SendNotifyMessage */
        CHECK(SendNotifyMessageW(g_msg_hwnd, WM_APP + 2, 0, 0) != 0, "SendNotifyMessageW");
        /* SendMessageCallback */
        CHECK(SendMessageCallbackW(g_msg_hwnd, WM_APP + 3, 0, 0, test_async_cb, 0x1234) != 0, "SendMessageCallbackW");
        /* Trigger WH_KEYBOARD_LL from another thread */
        INPUT inp;
        memset(&inp, 0, sizeof(inp));
        inp.type = INPUT_KEYBOARD;
        inp.ki.wVk = VK_SHIFT;
        SendInput(1, &inp, sizeof(inp));
        inp.ki.dwFlags = KEYEVENTF_KEYUP;
        SendInput(1, &inp, sizeof(inp));
        /* Sync roundtrip to ensure notify + callback reply delivered, then pump our queue for SENT_REPLY */
        SendMessageW(g_msg_hwnd, WM_NULL, 0, 0);
        MSG m;
        for (int i = 0; i < 20 && g_cb_hits == 0; i++) {
            PeekMessageW(&m, NULL, 0, 0, PM_REMOVE);
            Sleep(5);
        }
        CHECK(g_notify_hits == 1, "SendNotifyMessage delivered hits=%ld", g_notify_hits);
        CHECK(g_cb_hits == 1, "SendMessageCallback reply delivered hits=%ld", g_cb_hits);
        CHECK(g_ll_hits >= 2, "WH_KEYBOARD_LL cross-thread hits=%ld", g_ll_hits);
        PostThreadMessageW(GetThreadId(th), WM_QUIT, 0, 0);
    }
    WaitForSingleObject(th, 5000);
    CloseHandle(th);
    CloseHandle(g_msg_ready);
}

static void test_quartz_dshow_render_lifecycle(void)
{
    IGraphBuilder *gb = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER, &IID_IGraphBuilder, (void **)&gb);
    CHECK(hr == S_OK && gb != NULL, "CoCreateInstance FilterGraph hr=0x%lx", (unsigned long)hr);
    if (!gb) return;

    IBaseFilter *vr = NULL;
    hr = CoCreateInstance(&CLSID_VideoRenderer, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&vr);
    CHECK(hr == S_OK && vr != NULL, "CoCreateInstance VideoRenderer hr=0x%lx", (unsigned long)hr);
    if (vr) {
        hr = IGraphBuilder_AddFilter(gb, vr, L"VR");
        CHECK(SUCCEEDED(hr), "Graph AddFilter VR hr=0x%lx", (unsigned long)hr);
        /* Query IVideoWindow and touch put_Visible to trigger ensure_quartz_ui_thread */
        IVideoWindow *vw = NULL;
        if (SUCCEEDED(IBaseFilter_QueryInterface(vr, &IID_IVideoWindow, (void **)&vw)) && vw) {
            IVideoWindow_put_AutoShow(vw, OAFALSE);
            IVideoWindow_Release(vw);
        }
        IMediaControl *mc = NULL;
        hr = IGraphBuilder_QueryInterface(gb, &IID_IMediaControl, (void **)&mc);
        CHECK(hr == S_OK && mc != NULL, "QI IMediaControl hr=0x%lx", (unsigned long)hr);
        if (mc) {
            hr = IMediaControl_Pause(mc);
            CHECK(SUCCEEDED(hr), "IMediaControl::Pause hr=0x%lx", (unsigned long)hr);
            hr = IMediaControl_Run(mc);
            CHECK(SUCCEEDED(hr), "IMediaControl::Run hr=0x%lx", (unsigned long)hr);
            hr = IMediaControl_Stop(mc);
            CHECK(SUCCEEDED(hr), "IMediaControl::Stop hr=0x%lx", (unsigned long)hr);
            IMediaControl_Release(mc);
        }
        IBaseFilter_Release(vr);
    }
    IGraphBuilder_Release(gb);
}

static void * __cdecl adl_alloc_cb(int sz) { return malloc((size_t)sz); }
static void test_amd_adl_lifecycle(void)
{
    HMODULE h = LoadLibraryA("atiadlxx.dll");
    if (!h) h = LoadLibraryA("atiadlxy.dll");
    if (!h) return;
    typedef int (__cdecl *pCreate1)(void *(__cdecl *)(int), int);
    typedef int (__cdecl *pDestroy1)(void);
    typedef int (__cdecl *pCreate2)(void *(__cdecl *)(int), int, void **);
    typedef int (__cdecl *pDestroy2)(void *);
    pCreate1 c1 = (pCreate1)GetProcAddress(h, "ADL_Main_Control_Create");
    pDestroy1 d1 = (pDestroy1)GetProcAddress(h, "ADL_Main_Control_Destroy");
    pCreate2 c2 = (pCreate2)GetProcAddress(h, "ADL2_Main_Control_Create");
    pDestroy2 d2 = (pDestroy2)GetProcAddress(h, "ADL2_Main_Control_Destroy");
    if (c1 && d1) {
        CHECK(c1(adl_alloc_cb, 1) == 0, "ADL_Main_Control_Create");
        CHECK(d1() == 0, "ADL_Main_Control_Destroy");
    }
    if (c2 && d2) {
        void *ctx = NULL;
        CHECK(c2(adl_alloc_cb, 1, &ctx) == 0 && ctx != NULL, "ADL2_Main_Control_Create");
        if (ctx) CHECK(d2(ctx) == 0, "ADL2_Main_Control_Destroy");
    }
    FreeLibrary(h);
}

/* ---- 4. H52-UNI-09: ddraw manual_flip_head >64 hops + propsheet wizard >64 skips & cycle ---- */
static void test_ddraw_deep_flip_chain(void)
{
    HMODULE hDd = LoadLibraryA("ddraw.dll");
    CHECK(hDd != NULL, "LoadLibrary ddraw.dll");
    if (!hDd) return;
    typedef HRESULT (WINAPI *pDDCreate)(GUID *, LPDIRECTDRAW *, IUnknown *);
    pDDCreate fn = (pDDCreate)GetProcAddress(hDd, "DirectDrawCreate");
    CHECK(fn != NULL, "DirectDrawCreate");
    if (!fn) { FreeLibrary(hDd); return; }

    IDirectDraw *dd = NULL;
    HRESULT hr = fn(NULL, &dd, NULL);
    CHECK(hr == DD_OK && dd != NULL, "DirectDrawCreate hr=0x%lx", (unsigned long)hr);
    if (!dd) { FreeLibrary(hDd); return; }
    hr = IDirectDraw_SetCooperativeLevel(dd, NULL, DDSCL_NORMAL);
    CHECK(hr == DD_OK, "DD1 SetCooperativeLevel hr=0x%lx", (unsigned long)hr);

    enum { CHAIN_N = 70 };
    IDirectDrawSurface *s[CHAIN_N];
    memset(s, 0, sizeof(s));
    int ok_all = 1;
    for (int i = 0; i < CHAIN_N; i++) {
        DDSURFACEDESC d;
        memset(&d, 0, sizeof(d));
        d.dwSize = sizeof(d);
        d.dwFlags = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT;
        d.dwWidth = 16;
        d.dwHeight = 16;
        d.ddsCaps.dwCaps = DDSCAPS_OFFSCREENPLAIN | DDSCAPS_BACKBUFFER | DDSCAPS_SYSTEMMEMORY;
        hr = IDirectDraw_CreateSurface(dd, &d, &s[i], NULL);
        if (hr != DD_OK || !s[i]) { ok_all = 0; break; }
    }
    CHECK(ok_all, "Created %d offscreen surfaces", CHAIN_N);
    if (ok_all) {
        for (int i = 0; i + 1 < CHAIN_N; i++) {
            hr = IDirectDrawSurface_AddAttachedSurface(s[i], s[i + 1]);
            if (hr != DD_OK) { ok_all = 0; break; }
        }
        CHECK(ok_all, "Attached %d-hop manual flip chain", CHAIN_N - 1);
        if (ok_all) {
            /* Tail surface GetAttachedSurface(DDSCAPS_FRONTBUFFER) walks manual_flip_head >64 hops to s[0] */
            DDSCAPS want;
            memset(&want, 0, sizeof(want));
            want.dwCaps = DDSCAPS_FLIP | DDSCAPS_BACKBUFFER;
            IDirectDrawSurface *head = NULL;
            hr = IDirectDrawSurface_GetAttachedSurface(s[CHAIN_N - 1], &want, &head);
            CHECK(hr == DD_OK && head == s[0], "DDraw manual_flip_head 69 hops hr=0x%lx head=%p s0=%p",
                  (unsigned long)hr, (void *)head, (void *)s[0]);
            if (head) IDirectDrawSurface_Release(head);

            /* Detaching head from tail must fail with DDERR_CANNOTDETACHSURFACE via manual_flip_head */
            hr = IDirectDrawSurface_DeleteAttachedSurface(s[CHAIN_N - 1], 0, s[0]);
            CHECK(hr == DDERR_CANNOTDETACHSURFACE, "DDraw tail cannot detach head hr=0x%lx", (unsigned long)hr);
        }
        for (int i = CHAIN_N - 2; i >= 0; i--)
            IDirectDrawSurface_DeleteAttachedSurface(s[i], 0, s[i + 1]);
    }
    for (int i = 0; i < CHAIN_N; i++) if (s[i]) IDirectDrawSurface_Release(s[i]);
    IDirectDraw_Release(dd);
    FreeLibrary(hDd);
}

/* PropSheet wizard >64 skips + cycle detection */
typedef struct MinDlgTmpl {
    DLGTEMPLATE dt;
    WORD menu, cls, title;
} MinDlgTmpl;

enum { PS_PAGES = 70 };
static MinDlgTmpl g_ps_tmpls[PS_PAGES];
static int g_ps_landed = -1;
static int g_ps_skips = 0;

static INT_PTR CALLBACK ps_deep_proc(HWND hdlg, UINT msg, WPARAM wp, LPARAM lp)
{
    (void)wp;
    if (msg == WM_INITDIALOG) {
        const PROPSHEETPAGEW *p = (const PROPSHEETPAGEW *)lp;
        SetWindowLongPtrW(hdlg, GWLP_USERDATA, p->lParam);
        return TRUE;
    }
    if (msg == WM_NOTIFY) {
        const NMHDR *nm = (const NMHDR *)lp;
        if (nm->code == PSN_SETACTIVE) {
            INT_PTR idx = GetWindowLongPtrW(hdlg, GWLP_USERDATA);
            if (idx < PS_PAGES - 1) {
                g_ps_skips++;
                SetWindowLongPtrW(hdlg, DWLP_MSGRESULT, -1);
                return TRUE;
            }
            g_ps_landed = (int)idx;
            SetWindowLongPtrW(hdlg, DWLP_MSGRESULT, 0);
            PostMessageW(GetParent(hdlg), PSM_PRESSBUTTON, PSBTN_CANCEL, 0);
            return TRUE;
        }
    }
    return FALSE;
}

static MinDlgTmpl g_cyc_tmpls[2];
static int g_cyc_visits = 0;
static INT_PTR CALLBACK ps_cyc_proc(HWND hdlg, UINT msg, WPARAM wp, LPARAM lp)
{
    (void)wp;
    if (msg == WM_INITDIALOG) {
        const PROPSHEETPAGEW *p = (const PROPSHEETPAGEW *)lp;
        SetWindowLongPtrW(hdlg, GWLP_USERDATA, p->lParam);
        return TRUE;
    }
    if (msg == WM_NOTIFY) {
        const NMHDR *nm = (const NMHDR *)lp;
        if (nm->code == PSN_SETACTIVE) {
            INT_PTR idx = GetWindowLongPtrW(hdlg, GWLP_USERDATA);
            g_cyc_visits++;
            if (g_cyc_visits == 1) PostMessageW(GetParent(hdlg), PSM_PRESSBUTTON, PSBTN_CANCEL, 0);
            /* Page 0 redirects to page 1; page 1 redirects back to page 0 */
            SetWindowLongPtrW(hdlg, DWLP_MSGRESULT, (LONG_PTR)(ULONG_PTR)&g_cyc_tmpls[idx == 0 ? 1 : 0]);
            return TRUE;
        }
    }
    return FALSE;
}

static void test_propsheet_deep_and_cycle(void)
{
    INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_WIN95_CLASSES };
    InitCommonControlsEx(&icc);

    /* 4a: 70-page wizard where pages 0..68 refuse PSN_SETACTIVE (-1) -> must land on page 69 (>64!) */
    PROPSHEETPAGEW pages[PS_PAGES];
    memset(pages, 0, sizeof(pages));
    memset(g_ps_tmpls, 0, sizeof(g_ps_tmpls));
    for (int i = 0; i < PS_PAGES; i++) {
        g_ps_tmpls[i].dt.style = WS_CHILD;
        g_ps_tmpls[i].dt.cx = 100;
        g_ps_tmpls[i].dt.cy = 60;
        pages[i].dwSize = sizeof(PROPSHEETPAGEW);
        pages[i].dwFlags = PSP_DLGINDIRECT;
        pages[i].pResource = &g_ps_tmpls[i].dt;
        pages[i].pfnDlgProc = ps_deep_proc;
        pages[i].lParam = i;
    }
    PROPSHEETHEADERW psh;
    memset(&psh, 0, sizeof(psh));
    psh.dwSize = sizeof(psh);
    psh.dwFlags = PSH_PROPSHEETPAGE | PSH_WIZARD;
    psh.nPages = PS_PAGES;
    psh.ppsp = pages;
    PropertySheetW(&psh);
    CHECK(g_ps_landed == PS_PAGES - 1 && g_ps_skips == PS_PAGES - 1,
          "PropSheet wizard 69 skips landed=%d skips=%d", g_ps_landed, g_ps_skips);

    /* 4b: 2-page wizard cycle (0 -> 1 -> 0): must terminate cleanly with exactly 2 visits (not 64 or hang) */
    PROPSHEETPAGEW cpages[2];
    memset(cpages, 0, sizeof(cpages));
    memset(g_cyc_tmpls, 0, sizeof(g_cyc_tmpls));
    for (int i = 0; i < 2; i++) {
        g_cyc_tmpls[i].dt.style = WS_CHILD;
        g_cyc_tmpls[i].dt.cx = 100;
        g_cyc_tmpls[i].dt.cy = 60;
        cpages[i].dwSize = sizeof(PROPSHEETPAGEW);
        cpages[i].dwFlags = PSP_DLGINDIRECT;
        cpages[i].pResource = &g_cyc_tmpls[i].dt;
        cpages[i].pfnDlgProc = ps_cyc_proc;
        cpages[i].lParam = i;
    }
    memset(&psh, 0, sizeof(psh));
    psh.dwSize = sizeof(psh);
    psh.dwFlags = PSH_PROPSHEETPAGE | PSH_WIZARD;
    psh.nPages = 2;
    psh.ppsp = cpages;
    PropertySheetW(&psh);
    CHECK(g_cyc_visits == 2, "PropSheet redirect cycle broke cleanly visits=%d", g_cyc_visits);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    test_wic_tiff_ifds();
    test_comcat_moniker_selfpin();
    test_avifil32_selfpin();
    test_sxs_rometadata_winrt_selfpin();
    test_dirwatch_sync();
    test_user32_hooks_xlate();
    test_quartz_dshow_render_lifecycle();
    test_amd_adl_lifecycle();
    test_ddraw_deep_flip_chain();
    test_propsheet_deep_and_cycle();
    CoUninitialize();

    if (g_fails != 0) {
        fprintf(stderr, "TEST_H52_P2_DLK9_COM9_1440 FAILED (%d/%d checks failed)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H52_P2_DLK9_COM9_1440 OK (%d checks)\n", g_checks);
    return 0;
}
