/*
 * Regression test for Push 128 Sibling Tail (test_p128_sibtail_1440):
 *   - SIB-H16CB2-18 (src/wic_codecs.cpp): Frame/Decoder::CopyPalette & Frame::GetColorContexts
 *                   guest-heap staging + Decoder::QueryCapability post-AppCall raw *caps
 *   - SIB-H16CB2-15 (src/shelllink.cpp): PersistStream::Save/Load guest-heap buffers +
 *                   ResolveShellLink non-.rodata IID
 *   - SIB-H16CB2-15 (src/p2_launcher_ui_classes.cpp): VirtualShellFolderImpl::PropBagTearOff::Load
 *                   guest-heap staging of kTarget/path/IID + NstcItemArrayImpl::GetItemAt
 *                   SelfPin + post-AppCall tt_poke rollback + DropTargetTearOff/GetAttributesOf
 *   - SIB-H16CB2-15 + SIB-H16IO-22 (src/shdocvw.cpp): FolderShortcutObj::bind_target_folder
 *                   guest-heap staging + tt_shdocvw_DllGetClassObject post-AppCall *rclsid/*riid
 *   - SIB-H16IO-22  (src/shell32_fs.cpp): SHPropStgCreate & SHPropStgWriteMultiple post-AppCall
 *                   raw *puCodePage/*ppstg writes + stg leak rollback
 *   - SIB-H16IO-8   (src/dplay.cpp): enum_joining/recv_joining UnwindUndo(at_end=true) +
 *                   !tt_process_only_exiter() + tt_cond_wait_look
 *   - Direct sibling (src/msvfw32.cpp): tt_ICInfo post-AppCall raw lpicinfo->fccType/fccHandler
 *   - Direct sibling (src/xmllite.cpp): XmlReader::SetInput & XmlWriter::SetOutput non-.rodata IIDs
 */
#define CINTERFACE
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <shlobj.h>
#include <wincodec.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static LONG g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { InterlockedIncrement(&g_pass); } \
    else { \
        InterlockedIncrement(&g_fail); \
        fprintf(stderr, "FAIL line %d: %s: " fmt "\n", __LINE__, #cond, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

static int is_guest_heap_ptr(const void *p)
{
    if (!p) return 0;
#ifndef __x86_64__
    if ((uintptr_t)p >= 0x7FFEFFFFu) return 0;
#endif
    return HeapValidate(GetProcessHeap(), 0, p) != 0;
}

static int is_guest_stack_or_heap_ptr(const void *p)
{
    volatile int stack_anchor = 0;
    uintptr_t pa = (uintptr_t)p;
    uintptr_t sa = (uintptr_t)&stack_anchor;
    if (!p) return 0;
#ifndef __x86_64__
    if (pa >= 0x7FFEFFFFu) return 0;
#endif
    uintptr_t diff = pa > sa ? (pa - sa) : (sa - pa);
    if (diff < (2u * 1024u * 1024u)) return 1;
    return HeapValidate(GetProcessHeap(), 0, p) != 0;
}

static int run_child(const char *sub, DWORD timeout_ms)
{
    char exe[MAX_PATH], cmd[MAX_PATH + 64];
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    DWORD wr, ec = 99;
    if (!GetModuleFileNameA(NULL, exe, sizeof(exe))) return -1;
    snprintf(cmd, sizeof(cmd), "\"%s\" --sub=%s", exe, sub);
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    memset(&pi, 0, sizeof(pi));
    if (!CreateProcessA(exe, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi))
        return -2;
    wr = WaitForSingleObject(pi.hProcess, timeout_ms);
    if (wr == WAIT_TIMEOUT) {
        TerminateProcess(pi.hProcess, 124);
        WaitForSingleObject(pi.hProcess, 1000);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        return 124;
    }
    GetExitCodeProcess(pi.hProcess, &ec);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return (int)ec;
}

/* =====================================================================
 * 1. WIC Codecs (SIB-H16CB2-18 + QueryCapability post-AppCall raw *caps)
 * ===================================================================== */
static uint32_t crc32_calc(const BYTE *buf, size_t len)
{
    uint32_t c = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; i++) {
        c ^= buf[i];
        for (int b = 0; b < 8; b++)
            c = (c & 1) ? ((c >> 1) ^ 0xEDB88320u) : (c >> 1);
    }
    return c ^ 0xFFFFFFFFu;
}

static uint32_t adler32_calc(const BYTE *buf, size_t len)
{
    uint32_t s1 = 1, s2 = 0;
    for (size_t i = 0; i < len; i++) {
        s1 = (s1 + buf[i]) % 65521u;
        s2 = (s2 + s1) % 65521u;
    }
    return (s2 << 16) | s1;
}

static void put_be32(BYTE *p, uint32_t v)
{
    p[0] = (BYTE)(v >> 24); p[1] = (BYTE)(v >> 16);
    p[2] = (BYTE)(v >> 8);  p[3] = (BYTE)v;
}

static size_t append_png_chunk(BYTE *dst, size_t off, const char type[4], const BYTE *data, uint32_t len)
{
    put_be32(dst + off, len); off += 4;
    memcpy(dst + off, type, 4);
    if (len) memcpy(dst + off + 4, data, len);
    uint32_t crc = crc32_calc(dst + off, 4u + len);
    off += 4u + len;
    put_be32(dst + off, crc); off += 4;
    return off;
}

typedef struct TestWicPalette {
    IWICPaletteVtbl *lpVtbl;
    LONG refs;
    int calls;
    int heap_ok;
    UINT last_cnt;
    WICColor last_colors[4];
} TestWicPalette;

static HRESULT STDMETHODCALLTYPE twp_QI(IWICPalette *This, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IWICPalette)) {
        *ppv = This;
        InterlockedIncrement(&((TestWicPalette *)This)->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE twp_AddRef(IWICPalette *This) { return InterlockedIncrement(&((TestWicPalette *)This)->refs); }
static ULONG STDMETHODCALLTYPE twp_Release(IWICPalette *This) { return InterlockedDecrement(&((TestWicPalette *)This)->refs); }
static HRESULT STDMETHODCALLTYPE twp_InitPredef(IWICPalette *T, WICBitmapPaletteType a, BOOL b) { (void)T; (void)a; (void)b; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE twp_InitCustom(IWICPalette *This, WICColor *pColors, UINT cCount)
{
    TestWicPalette *self = (TestWicPalette *)This;
    self->calls++;
    self->heap_ok = is_guest_heap_ptr(pColors);
    self->last_cnt = cCount;
    for (UINT i = 0; i < cCount && i < 4; i++) self->last_colors[i] = pColors[i];
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE twp_InitFromBmp(IWICPalette *T, IWICBitmapSource *a, UINT b, BOOL c) { (void)T; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE twp_InitFromPal(IWICPalette *T, IWICPalette *a) { (void)T; (void)a; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE twp_GetType(IWICPalette *T, WICBitmapPaletteType *a) { (void)T; (void)a; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE twp_GetCount(IWICPalette *T, UINT *a) { (void)T; (void)a; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE twp_GetColors(IWICPalette *T, UINT a, WICColor *b, UINT *c) { (void)T; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE twp_IsBW(IWICPalette *T, BOOL *a) { (void)T; (void)a; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE twp_IsGray(IWICPalette *T, BOOL *a) { (void)T; (void)a; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE twp_HasAlpha(IWICPalette *T, BOOL *a) { (void)T; (void)a; return E_NOTIMPL; }

static IWICPaletteVtbl g_twp_vtbl = {
    twp_QI, twp_AddRef, twp_Release,
    twp_InitPredef, twp_InitCustom, twp_InitFromBmp, twp_InitFromPal,
    twp_GetType, twp_GetCount, twp_GetColors, twp_IsBW, twp_IsGray, twp_HasAlpha
};

typedef struct TestWicColorCtx {
    IWICColorContextVtbl *lpVtbl;
    LONG refs;
    int calls;
    int heap_ok;
    UINT last_sz;
    BYTE last_buf[32];
} TestWicColorCtx;

static HRESULT STDMETHODCALLTYPE twc_QI(IWICColorContext *This, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IWICColorContext)) {
        *ppv = This;
        InterlockedIncrement(&((TestWicColorCtx *)This)->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE twc_AddRef(IWICColorContext *This) { return InterlockedIncrement(&((TestWicColorCtx *)This)->refs); }
static ULONG STDMETHODCALLTYPE twc_Release(IWICColorContext *This) { return InterlockedDecrement(&((TestWicColorCtx *)This)->refs); }
static HRESULT STDMETHODCALLTYPE twc_InitFromFile(IWICColorContext *T, LPCWSTR f) { (void)T; (void)f; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE twc_InitFromMem(IWICColorContext *This, const BYTE *pbBuffer, UINT cbBufferSize)
{
    TestWicColorCtx *self = (TestWicColorCtx *)This;
    self->calls++;
    self->heap_ok = is_guest_heap_ptr(pbBuffer);
    self->last_sz = cbBufferSize;
    if (cbBufferSize <= sizeof(self->last_buf) && pbBuffer)
        memcpy(self->last_buf, pbBuffer, cbBufferSize);
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE twc_InitFromExif(IWICColorContext *T, UINT c) { (void)T; (void)c; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE twc_GetType(IWICColorContext *T, WICColorContextType *a) { (void)T; (void)a; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE twc_GetProfBytes(IWICColorContext *T, UINT a, BYTE *b, UINT *c) { (void)T; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE twc_GetExif(IWICColorContext *T, UINT *a) { (void)T; (void)a; return E_NOTIMPL; }

static IWICColorContextVtbl g_twc_vtbl = {
    twc_QI, twc_AddRef, twc_Release,
    twc_InitFromFile, twc_InitFromMem, twc_InitFromExif,
    twc_GetType, twc_GetProfBytes, twc_GetExif
};

static IStream *make_mem_stream(const BYTE *data, size_t sz)
{
    HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, sz);
    if (!hg) return NULL;
    void *p = GlobalLock(hg);
    memcpy(p, data, sz);
    GlobalUnlock(hg);
    IStream *stm = NULL;
    if (FAILED(CreateStreamOnHGlobal(hg, TRUE, &stm))) {
        GlobalFree(hg);
        return NULL;
    }
    return stm;
}

static void test_wic_codecs(void)
{
    IWICImagingFactory *fac = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER,
                                  &IID_IWICImagingFactory, (void **)&fac);
    CHECK(SUCCEEDED(hr) && fac != NULL, "WIC factory hr=0x%08lx", (unsigned long)hr);
    if (!fac) return;

    /* 1A: 1x1 GIF89a with both Global and Local Color Tables */
    static const BYTE gif_bytes[] = {
        'G','I','F','8','9','a',
        1, 0, 1, 0, 0x80, 0, 0,
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, /* GCT: 2 colors */
        0x2C, 0, 0, 0, 0, 1, 0, 1, 0, 0x80,
        0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, /* LCT: 2 colors */
        0x02, 0x02, 0x44, 0x01, 0x00, 0x3B
    };
    IStream *gstm = make_mem_stream(gif_bytes, sizeof(gif_bytes));
    CHECK(gstm != NULL, "gif stream");
    if (gstm) {
        IWICBitmapDecoder *dec = NULL;
        hr = IWICImagingFactory_CreateDecoder(fac, &GUID_ContainerFormatGif, NULL, &dec);
        CHECK(SUCCEEDED(hr) && dec != NULL, "gif CreateDecoder hr=0x%08lx", (unsigned long)hr);
        if (dec) {
            hr = IWICBitmapDecoder_Initialize(dec, gstm, WICDecodeMetadataCacheOnLoad);
            CHECK(SUCCEEDED(hr), "gif Initialize hr=0x%08lx", (unsigned long)hr);
            if (SUCCEEDED(hr)) {
                TestWicPalette pal = { &g_twp_vtbl, 1, 0, 0, 0, { 0 } };
                hr = IWICBitmapDecoder_CopyPalette(dec, (IWICPalette *)&pal);
                CHECK(SUCCEEDED(hr) && pal.calls == 1, "Decoder::CopyPalette hr=0x%08lx calls=%d", (unsigned long)hr, pal.calls);
                CHECK(pal.heap_ok, "SIB-H16CB2-18 Decoder::CopyPalette passed non-guest-heap palette");
                CHECK(pal.last_cnt == 2 && pal.last_colors[0] == 0xFF112233u && pal.last_colors[1] == 0xFF445566u,
                      "Decoder::CopyPalette colors cnt=%u c0=0x%08x c1=0x%08x", pal.last_cnt, pal.last_colors[0], pal.last_colors[1]);

                IWICBitmapFrameDecode *frm = NULL;
                hr = IWICBitmapDecoder_GetFrame(dec, 0, &frm);
                CHECK(SUCCEEDED(hr) && frm != NULL, "gif GetFrame hr=0x%08lx", (unsigned long)hr);
                if (frm) {
                    pal.calls = 0; pal.heap_ok = 0; pal.last_cnt = 0;
                    hr = IWICBitmapFrameDecode_CopyPalette(frm, (IWICPalette *)&pal);
                    CHECK(SUCCEEDED(hr) && pal.calls == 1, "Frame::CopyPalette hr=0x%08lx calls=%d", (unsigned long)hr, pal.calls);
                    CHECK(pal.heap_ok, "SIB-H16CB2-18 Frame::CopyPalette passed non-guest-heap palette");
                    CHECK(pal.last_cnt == 2 && pal.last_colors[0] == 0xFFAABBCCu && pal.last_colors[1] == 0xFFDDEEFFu,
                          "Frame::CopyPalette colors cnt=%u c0=0x%08x c1=0x%08x", pal.last_cnt, pal.last_colors[0], pal.last_colors[1]);
                    IWICBitmapFrameDecode_Release(frm);
                }
            }
            IWICBitmapDecoder_Release(dec);
        }
        IStream_Release(gstm);
    }

    /* 1B: 1x1 RGB PNG with iCCP chunk */
    BYTE png[256];
    size_t poff = 0;
    static const BYTE png_sig[8] = { 137,'P','N','G',13,10,26,10 };
    memcpy(png, png_sig, 8); poff = 8;
    BYTE ihdr[13] = { 0,0,0,1, 0,0,0,1, 8, 2, 0, 0, 0 }; /* 1x1 8bpp RGB */
    poff = append_png_chunk(png, poff, "IHDR", ihdr, 13);

    static const BYTE icc_payload[16] = "TITANIA_ICC_1440";
    BYTE iccp[64];
    size_t ioff = 0;
    iccp[ioff++] = 'T'; iccp[ioff++] = 0; /* profile name "T\0" */
    iccp[ioff++] = 0; /* compression method 0 (zlib) */
    iccp[ioff++] = 0x78; iccp[ioff++] = 0x01; /* zlib header */
    iccp[ioff++] = 0x01; /* final stored block */
    iccp[ioff++] = 16; iccp[ioff++] = 0;
    iccp[ioff++] = (BYTE)~16; iccp[ioff++] = 0xFF;
    memcpy(iccp + ioff, icc_payload, 16); ioff += 16;
    put_be32(iccp + ioff, adler32_calc(icc_payload, 16)); ioff += 4;
    poff = append_png_chunk(png, poff, "iCCP", iccp, (uint32_t)ioff);

    BYTE raw_px[4] = { 0, 0x10, 0x20, 0x30 };
    BYTE idat[16];
    idat[0] = 0x78; idat[1] = 0x01; idat[2] = 0x01;
    idat[3] = 4; idat[4] = 0; idat[5] = (BYTE)~4; idat[6] = 0xFF;
    memcpy(idat + 7, raw_px, 4);
    put_be32(idat + 11, adler32_calc(raw_px, 4));
    poff = append_png_chunk(png, poff, "IDAT", idat, 15);
    poff = append_png_chunk(png, poff, "IEND", NULL, 0);

    IStream *pstm = make_mem_stream(png, poff);
    CHECK(pstm != NULL, "png stream");
    if (pstm) {
        IWICBitmapDecoder *dec = NULL;
        hr = IWICImagingFactory_CreateDecoder(fac, &GUID_ContainerFormatPng, NULL, &dec);
        CHECK(SUCCEEDED(hr) && dec != NULL, "png CreateDecoder hr=0x%08lx", (unsigned long)hr);
        if (dec) {
            hr = IWICBitmapDecoder_Initialize(dec, pstm, WICDecodeMetadataCacheOnLoad);
            CHECK(SUCCEEDED(hr), "png Initialize hr=0x%08lx", (unsigned long)hr);
            if (SUCCEEDED(hr)) {
                IWICBitmapFrameDecode *frm = NULL;
                hr = IWICBitmapDecoder_GetFrame(dec, 0, &frm);
                CHECK(SUCCEEDED(hr) && frm != NULL, "png GetFrame hr=0x%08lx", (unsigned long)hr);
                if (frm) {
                    TestWicColorCtx cctx = { &g_twc_vtbl, 1, 0, 0, 0, { 0 } };
                    IWICColorContext *arr[1] = { (IWICColorContext *)&cctx };
                    UINT actual = 0;
                    hr = IWICBitmapFrameDecode_GetColorContexts(frm, 1, arr, &actual);
                    CHECK(SUCCEEDED(hr) && actual == 1 && cctx.calls == 1,
                          "Frame::GetColorContexts hr=0x%08lx actual=%u calls=%d", (unsigned long)hr, actual, cctx.calls);
                    CHECK(cctx.heap_ok, "SIB-H16CB2-18 Frame::GetColorContexts passed non-guest-heap ICC buffer");
                    CHECK(cctx.last_sz == 16 && memcmp(cctx.last_buf, icc_payload, 16) == 0,
                          "Frame::GetColorContexts payload sz=%u", cctx.last_sz);
                    IWICBitmapFrameDecode_Release(frm);
                }
            }
            IWICBitmapDecoder_Release(dec);
        }
        IStream_Release(pstm);
    }

    IWICImagingFactory_Release(fac);
}

/* 1C child: Decoder::QueryCapability post-AppCall raw *caps write */
typedef struct QCapStream {
    IStreamVtbl *lpVtbl;
    LONG refs;
    void *protect_page;
} QCapStream;

static HRESULT STDMETHODCALLTYPE qcs_QI(IStream *T, REFIID r, void **p) { (void)T; (void)r; if (p) *p = NULL; return E_NOINTERFACE; }
static ULONG STDMETHODCALLTYPE qcs_AddRef(IStream *T) { return InterlockedIncrement(&((QCapStream *)T)->refs); }
static ULONG STDMETHODCALLTYPE qcs_Release(IStream *T) { return InterlockedDecrement(&((QCapStream *)T)->refs); }
static HRESULT STDMETHODCALLTYPE qcs_Read(IStream *T, void *pv, ULONG cb, ULONG *pcbRead)
{
    (void)T;
    if (cb >= 4) memcpy(pv, "NOPE", 4);
    if (pcbRead) *pcbRead = cb >= 4 ? 4 : cb;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE qcs_Write(IStream *T, const void *pv, ULONG cb, ULONG *w) { (void)T; (void)pv; (void)cb; (void)w; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE qcs_Seek(IStream *T, LARGE_INTEGER d, DWORD o, ULARGE_INTEGER *np)
{
    QCapStream *s = (QCapStream *)T;
    (void)d; (void)o;
    if (s->protect_page) {
        DWORD old = 0;
        VirtualProtect(s->protect_page, 4096, PAGE_NOACCESS, &old);
        s->protect_page = NULL;
    }
    if (np) np->QuadPart = 0;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE qcs_SetSize(IStream *T, ULARGE_INTEGER n) { (void)T; (void)n; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE qcs_CopyTo(IStream *T, IStream *p, ULARGE_INTEGER c, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)T; (void)p; (void)c; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE qcs_Commit(IStream *T, DWORD f) { (void)T; (void)f; return S_OK; }
static HRESULT STDMETHODCALLTYPE qcs_Revert(IStream *T) { (void)T; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE qcs_Lock(IStream *T, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)T; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE qcs_Unlock(IStream *T, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)T; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE qcs_Stat(IStream *T, STATSTG *s, DWORD f) { (void)T; (void)f; if (s) memset(s, 0, sizeof(*s)); return S_OK; }
static HRESULT STDMETHODCALLTYPE qcs_Clone(IStream *T, IStream **p) { (void)T; if (p) *p = NULL; return E_NOTIMPL; }
static IStreamVtbl g_qcs_vtbl = {
    qcs_QI, qcs_AddRef, qcs_Release, qcs_Read, qcs_Write, qcs_Seek, qcs_SetSize,
    qcs_CopyTo, qcs_Commit, qcs_Revert, qcs_Lock, qcs_Unlock, qcs_Stat, qcs_Clone
};

static int sub_wic_qcap(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    IWICImagingFactory *fac = NULL;
    if (FAILED(CoCreateInstance(&CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER, &IID_IWICImagingFactory, (void **)&fac))) return 2;
    IWICBitmapDecoder *dec = NULL;
    if (FAILED(IWICImagingFactory_CreateDecoder(fac, &GUID_ContainerFormatGif, NULL, &dec))) return 3;
    DWORD *pCaps = (DWORD *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!pCaps) return 4;
    QCapStream qs = { &g_qcs_vtbl, 1, pCaps };
    HRESULT hr = IWICBitmapDecoder_QueryCapability(dec, (IStream *)&qs, pCaps);
    DWORD old = 0;
    VirtualProtect(pCaps, 4096, PAGE_READWRITE, &old);
    VirtualFree(pCaps, 0, MEM_RELEASE);
    IWICBitmapDecoder_Release(dec);
    IWICImagingFactory_Release(fac);
    CoUninitialize();
    return (hr == E_INVALIDARG) ? 0 : 10;
}

/* =====================================================================
 * 2. ShellLink (SIB-H16CB2-15 Save + sibling Load + ResolveShellLink IID)
 * ===================================================================== */
typedef struct LinkTestStream {
    IStreamVtbl *lpVtbl;
    LONG refs;
    BYTE buf[4096];
    ULONG len;
    ULONG pos;
    int write_calls;
    int write_heap_ok;
    int read_calls;
    int read_heap_ok;
} LinkTestStream;

static HRESULT STDMETHODCALLTYPE lts_QI(IStream *T, REFIID r, void **p)
{
    if (!p) return E_POINTER;
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_IStream)) {
        *p = T; InterlockedIncrement(&((LinkTestStream *)T)->refs); return S_OK;
    }
    *p = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE lts_AddRef(IStream *T) { return InterlockedIncrement(&((LinkTestStream *)T)->refs); }
static ULONG STDMETHODCALLTYPE lts_Release(IStream *T) { return InterlockedDecrement(&((LinkTestStream *)T)->refs); }
static HRESULT STDMETHODCALLTYPE lts_Read(IStream *T, void *pv, ULONG cb, ULONG *pcbRead)
{
    LinkTestStream *s = (LinkTestStream *)T;
    s->read_calls++;
    if (cb > 0) {
        const void *base = (const BYTE *)pv - s->pos;
        if (!is_guest_heap_ptr(pv) && !is_guest_heap_ptr(base)) s->read_heap_ok = 0;
    }
    ULONG avail = s->pos < s->len ? (s->len - s->pos) : 0;
    ULONG take = cb < avail ? cb : avail;
    if (take) memcpy(pv, s->buf + s->pos, take);
    s->pos += take;
    if (pcbRead) *pcbRead = take;
    return take == cb ? S_OK : S_FALSE;
}
static HRESULT STDMETHODCALLTYPE lts_Write(IStream *T, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    LinkTestStream *s = (LinkTestStream *)T;
    s->write_calls++;
    if (cb > 0 && !is_guest_heap_ptr(pv)) s->write_heap_ok = 0;
    if (s->pos + cb > sizeof(s->buf)) return STG_E_MEDIUMFULL;
    if (cb) memcpy(s->buf + s->pos, pv, cb);
    s->pos += cb;
    if (s->pos > s->len) s->len = s->pos;
    if (pcbWritten) *pcbWritten = cb;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE lts_Seek(IStream *T, LARGE_INTEGER d, DWORD o, ULARGE_INTEGER *np)
{
    LinkTestStream *s = (LinkTestStream *)T;
    LONGLONG base = (o == STREAM_SEEK_SET) ? 0 : (o == STREAM_SEEK_CUR ? (LONGLONG)s->pos : (LONGLONG)s->len);
    LONGLONG npos = base + d.QuadPart;
    if (npos < 0 || npos > (LONGLONG)sizeof(s->buf)) return STG_E_INVALIDFUNCTION;
    s->pos = (ULONG)npos;
    if (np) np->QuadPart = s->pos;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE lts_SetSize(IStream *T, ULARGE_INTEGER n) { (void)T; (void)n; return S_OK; }
static HRESULT STDMETHODCALLTYPE lts_CopyTo(IStream *T, IStream *p, ULARGE_INTEGER c, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)T; (void)p; (void)c; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE lts_Commit(IStream *T, DWORD f) { (void)T; (void)f; return S_OK; }
static HRESULT STDMETHODCALLTYPE lts_Revert(IStream *T) { (void)T; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE lts_Lock(IStream *T, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)T; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE lts_Unlock(IStream *T, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)T; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE lts_Stat(IStream *T, STATSTG *st, DWORD f)
{
    LinkTestStream *s = (LinkTestStream *)T; (void)f;
    if (st) { memset(st, 0, sizeof(*st)); st->cbSize.QuadPart = s->len; }
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE lts_Clone(IStream *T, IStream **p) { (void)T; if (p) *p = NULL; return E_NOTIMPL; }
static IStreamVtbl g_lts_vtbl = {
    lts_QI, lts_AddRef, lts_Release, lts_Read, lts_Write, lts_Seek, lts_SetSize,
    lts_CopyTo, lts_Commit, lts_Revert, lts_Lock, lts_Unlock, lts_Stat, lts_Clone
};

/* Custom IUnknown to inspect riid passed by ResolveShellLink / XmlReader::SetInput / XmlWriter::SetOutput */
typedef struct RiidCheckUnk {
    IUnknownVtbl *lpVtbl;
    LONG refs;
    int qi_calls;
    int all_riid_mapped;
} RiidCheckUnk;

static HRESULT STDMETHODCALLTYPE rcu_QI(IUnknown *T, REFIID riid, void **ppv)
{
    RiidCheckUnk *self = (RiidCheckUnk *)T;
    self->qi_calls++;
    if (!is_guest_stack_or_heap_ptr(riid)) self->all_riid_mapped = 0;
    if (ppv) *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE rcu_AddRef(IUnknown *T) { return InterlockedIncrement(&((RiidCheckUnk *)T)->refs); }
static ULONG STDMETHODCALLTYPE rcu_Release(IUnknown *T) { return InterlockedDecrement(&((RiidCheckUnk *)T)->refs); }
static IUnknownVtbl g_rcu_vtbl = { rcu_QI, rcu_AddRef, rcu_Release };

DEFINE_GUID(IID_IResolveShellLink_t, 0x5cd52983, 0x9449, 0x11d2, 0x96, 0x3a, 0x00, 0xc0, 0x4f, 0x79, 0xad, 0xf0);
typedef struct IResolveShellLink_t IResolveShellLink_t;
typedef struct IResolveShellLink_tVtbl {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IResolveShellLink_t *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(IResolveShellLink_t *);
    ULONG   (STDMETHODCALLTYPE *Release)(IResolveShellLink_t *);
    HRESULT (STDMETHODCALLTYPE *ResolveShellLink)(IResolveShellLink_t *, IUnknown *, HWND, DWORD);
} IResolveShellLink_tVtbl;
struct IResolveShellLink_t { IResolveShellLink_tVtbl *lpVtbl; };

static void test_shelllink(void)
{
    IShellLinkW *sl = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_ShellLink, NULL, CLSCTX_INPROC_SERVER, &IID_IShellLinkW, (void **)&sl);
    CHECK(SUCCEEDED(hr) && sl != NULL, "ShellLink create hr=0x%08lx", (unsigned long)hr);
    if (!sl) return;

    IShellLinkW_SetDescription(sl, L"sibtail-lnk");
    IShellLinkW_SetWorkingDirectory(sl, L"C:\\Windows");

    IPersistStream *ps = NULL;
    hr = IShellLinkW_QueryInterface(sl, &IID_IPersistStream, (void **)&ps);
    CHECK(SUCCEEDED(hr) && ps != NULL, "ShellLink QI IPersistStream hr=0x%08lx", (unsigned long)hr);
    if (ps) {
        LinkTestStream lts;
        memset(&lts, 0, sizeof(lts));
        lts.lpVtbl = &g_lts_vtbl;
        lts.refs = 1;
        lts.write_heap_ok = 1;
        lts.read_heap_ok = 1;

        hr = IPersistStream_Save(ps, (IStream *)&lts, TRUE);
        CHECK(SUCCEEDED(hr) && lts.write_calls > 0 && lts.len >= 0x4C,
              "PersistStream::Save hr=0x%08lx calls=%d len=%lu", (unsigned long)hr, lts.write_calls, (unsigned long)lts.len);
        CHECK(lts.write_heap_ok, "SIB-H16CB2-15 ShellLink::PersistStream::Save passed non-guest-heap buf to IStream::Write");

        /* Sibling: PersistStream::Load */
        IShellLinkW *sl2 = NULL;
        hr = CoCreateInstance(&CLSID_ShellLink, NULL, CLSCTX_INPROC_SERVER, &IID_IShellLinkW, (void **)&sl2);
        if (SUCCEEDED(hr) && sl2) {
            IPersistStream *ps2 = NULL;
            if (SUCCEEDED(IShellLinkW_QueryInterface(sl2, &IID_IPersistStream, (void **)&ps2)) && ps2) {
                lts.pos = 0;
                hr = IPersistStream_Load(ps2, (IStream *)&lts);
                CHECK(SUCCEEDED(hr) && lts.read_calls > 0, "PersistStream::Load hr=0x%08lx calls=%d", (unsigned long)hr, lts.read_calls);
                CHECK(lts.read_heap_ok, "ShellLink::PersistStream::Load passed non-guest-heap buf to IStream::Read");
                WCHAR desc[64] = { 0 };
                IShellLinkW_GetDescription(sl2, desc, 64);
                CHECK(wcscmp(desc, L"sibtail-lnk") == 0, "ShellLink roundtrip desc mismatch");
                IPersistStream_Release(ps2);
            }
            IShellLinkW_Release(sl2);
        }
        IPersistStream_Release(ps);
    }

    /* Sibling: ResolveShellLink riid */
    IResolveShellLink_t *rsl = NULL;
    hr = IShellLinkW_QueryInterface(sl, &IID_IResolveShellLink_t, (void **)&rsl);
    if (SUCCEEDED(hr) && rsl) {
        RiidCheckUnk rcu = { &g_rcu_vtbl, 1, 0, 1 };
        rsl->lpVtbl->ResolveShellLink(rsl, (IUnknown *)&rcu, NULL, 0);
        CHECK(rcu.qi_calls > 0 && rcu.all_riid_mapped,
              "ShellLink::ResolveShellLink passed host .rodata IID to guest QueryInterface (calls=%d ok=%d)",
              rcu.qi_calls, rcu.all_riid_mapped);
        rsl->lpVtbl->Release(rsl);
    }
    IShellLinkW_Release(sl);
}

/* =====================================================================
 * 3. p2_launcher_ui_classes (SIB-H16CB2-15 + SIB-H16IO-23 + NstcItemArray)
 * ===================================================================== */
DEFINE_GUID(CLSID_FolderShortcut_t, 0x0afaced1, 0xe828, 0x11d1, 0x91, 0x87, 0xb5, 0x32, 0xf1, 0xe9, 0x57, 0x5d);
DEFINE_GUID(IID_IPersistPropertyBag_t, 0x37d84f60, 0x42cb, 0x11ce, 0x81, 0x35, 0x00, 0xaa, 0x00, 0x4b, 0xb8, 0x51);
DEFINE_GUID(IID_IPropertyBag_t, 0x55272a00, 0x42cb, 0x11ce, 0x81, 0x35, 0x00, 0xaa, 0x00, 0x4b, 0xb8, 0x51);

typedef struct TestPropBag {
    IPropertyBagVtbl *lpVtbl;
    LONG refs;
    int read_calls;
    int name_heap_ok;
    int var_heap_ok;
    int name_match;
} TestPropBag;

static HRESULT STDMETHODCALLTYPE tpb_QI(IPropertyBag *T, REFIID r, void **p)
{
    if (!p) return E_POINTER;
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_IPropertyBag_t)) {
        *p = T; InterlockedIncrement(&((TestPropBag *)T)->refs); return S_OK;
    }
    *p = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE tpb_AddRef(IPropertyBag *T) { return InterlockedIncrement(&((TestPropBag *)T)->refs); }
static ULONG STDMETHODCALLTYPE tpb_Release(IPropertyBag *T) { return InterlockedDecrement(&((TestPropBag *)T)->refs); }
static HRESULT STDMETHODCALLTYPE tpb_Read(IPropertyBag *T, LPCOLESTR pszPropName, VARIANT *pVar, IErrorLog *pErr)
{
    TestPropBag *s = (TestPropBag *)T; (void)pErr;
    s->read_calls++;
    s->var_heap_ok = is_guest_heap_ptr(pVar);
    s->name_heap_ok = is_guest_heap_ptr(pszPropName);
    if (!s->name_heap_ok && s->var_heap_ok && pszPropName) {
        SIZE_T bsz = HeapSize(GetProcessHeap(), 0, pVar);
        if (bsz != (SIZE_T)-1 &&
            (const BYTE *)pszPropName >= (const BYTE *)pVar &&
            (const BYTE *)pszPropName < (const BYTE *)pVar + bsz) {
            s->name_heap_ok = 1;
        }
    }
    s->name_match = (pszPropName && wcscmp(pszPropName, L"Target") == 0);
    if (pVar) {
        pVar->vt = VT_BSTR;
        pVar->bstrVal = SysAllocString(L"C:\\Windows");
    }
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE tpb_Write(IPropertyBag *T, LPCOLESTR n, VARIANT *v) { (void)T; (void)n; (void)v; return S_OK; }
static IPropertyBagVtbl g_tpb_vtbl = { tpb_QI, tpb_AddRef, tpb_Release, tpb_Read, tpb_Write };

static void test_p2_launcher_propbag(void)
{
    IPersistPropertyBag *ppb = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_FolderShortcut_t, NULL, CLSCTX_INPROC_SERVER,
                                  &IID_IPersistPropertyBag_t, (void **)&ppb);
    CHECK(SUCCEEDED(hr) && ppb != NULL, "FolderShortcut IPersistPropertyBag hr=0x%08lx", (unsigned long)hr);
    if (!ppb) return;
    TestPropBag tpb = { &g_tpb_vtbl, 1, 0, 0, 0, 0 };
    hr = IPersistPropertyBag_Load(ppb, (IPropertyBag *)&tpb, NULL);
    CHECK(SUCCEEDED(hr) && tpb.read_calls == 1 && tpb.name_match,
          "PropBagTearOff::Load hr=0x%08lx calls=%d match=%d", (unsigned long)hr, tpb.read_calls, tpb.name_match);
    CHECK(tpb.name_heap_ok, "SIB-H16CB2-15 PropBagTearOff::Load passed host .rodata kTarget to IPropertyBag::Read");
    CHECK(tpb.var_heap_ok, "PropBagTearOff::Load VARIANT not on guest heap");
    IPersistPropertyBag_Release(ppb);
}

/* 3B child: NstcItemArrayImpl::GetItemAt SelfPin UAF + post-AppCall raw *out write */
typedef struct EvilShellItem {
    IShellItemVtbl *lpVtbl;
    LONG refs;
    int armed;
    void *protect_page;
    IShellItemArray *release_arr;
} EvilShellItem;

static HRESULT STDMETHODCALLTYPE esi_QI(IShellItem *T, REFIID r, void **p)
{
    if (!p) return E_POINTER;
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_IShellItem)) {
        *p = T; InterlockedIncrement(&((EvilShellItem *)T)->refs); return S_OK;
    }
    *p = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE esi_AddRef(IShellItem *T)
{
    EvilShellItem *s = (EvilShellItem *)T;
    ULONG r = (ULONG)InterlockedIncrement(&s->refs);
    if (s->armed) {
        s->armed = 0;
        if (s->release_arr) {
            IShellItemArray *a = s->release_arr;
            s->release_arr = NULL;
            IShellItemArray_Release(a);
        }
        if (s->protect_page) {
            DWORD old = 0;
            VirtualProtect(s->protect_page, 4096, PAGE_NOACCESS, &old);
        }
    }
    return r;
}
static ULONG STDMETHODCALLTYPE esi_Release(IShellItem *T) { return (ULONG)InterlockedDecrement(&((EvilShellItem *)T)->refs); }
static HRESULT STDMETHODCALLTYPE esi_Bind(IShellItem *T, IBindCtx *a, REFGUID b, REFIID c, void **d) { (void)T; (void)a; (void)b; (void)c; if (d) *d = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE esi_Parent(IShellItem *T, IShellItem **p) { (void)T; if (p) *p = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE esi_Name(IShellItem *T, SIGDN a, LPWSTR *p) { (void)T; (void)a; if (p) *p = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE esi_Attrs(IShellItem *T, SFGAOF a, SFGAOF *b) { (void)T; (void)a; if (b) *b = 0; return S_OK; }
static HRESULT STDMETHODCALLTYPE esi_Cmp(IShellItem *T, IShellItem *a, SICHINTF b, int *c) { (void)T; (void)a; (void)b; if (c) *c = 0; return S_OK; }
static IShellItemVtbl g_esi_vtbl = { esi_QI, esi_AddRef, esi_Release, esi_Bind, esi_Parent, esi_Name, esi_Attrs, esi_Cmp };

static int sub_p2_nstc(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    INameSpaceTreeControl *nstc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_NamespaceTreeControl, NULL, CLSCTX_INPROC_SERVER,
                                  &IID_INameSpaceTreeControl, (void **)&nstc);
    if (FAILED(hr) || !nstc) return 2;

    HWND host = CreateWindowExA(0, "STATIC", "nstc_host", WS_POPUP, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
    RECT rc = { 0, 0, 100, 100 };
    if (!host || FAILED(INameSpaceTreeControl_Initialize(nstc, host, &rc, 0))) return 22;

    EvilShellItem esi = { &g_esi_vtbl, 1, 0, NULL, NULL };
    hr = INameSpaceTreeControl_AppendRoot(nstc, (IShellItem *)&esi, 0, 0, NULL);
    if (FAILED(hr)) return 3;
    IShellItemArray *arr = NULL;
    hr = INameSpaceTreeControl_GetRootItems(nstc, &arr);
    if (FAILED(hr) || !arr) return 4;

    IShellItem **pOut = (IShellItem **)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!pOut) return 5;
    LONG refs_before = esi.refs;
    esi.protect_page = pOut;
    esi.release_arr = arr;
    esi.armed = 1;
    hr = IShellItemArray_GetItemAt(arr, 0, pOut);
    /* arr was already released inside esi_AddRef! */
    DWORD old = 0;
    VirtualProtect(pOut, 4096, PAGE_READWRITE, &old);
    VirtualFree(pOut, 0, MEM_RELEASE);
    /* NstcItemArrayImpl dropped its own ref when released; esi.refs must be refs_before - 1 (no AddRef leak!) */
    LONG refs_after = esi.refs;
    INameSpaceTreeControl_Release(nstc);
    DestroyWindow(host);
    CoUninitialize();
    if (hr != E_POINTER) return 10;
    if (refs_after != refs_before - 1) return 11;
    return 0;
}

/* =====================================================================
 * 4. shdocvw (SIB-H16CB2-15 FolderShortcut + SIB-H16IO-22 DllGetClassObject)
 * ===================================================================== */
DEFINE_GUID(CLSID_WebBrowser_t, 0x8856f961, 0x340a, 0x11d0, 0xa9, 0x6b, 0x00, 0xc0, 0x4f, 0xd7, 0x05, 0xa2);

static void test_shdocvw_folder_shortcut(void)
{
    HMODULE h = LoadLibraryA("shdocvw.dll");
    CHECK(h != NULL, "load shdocvw.dll");
    if (!h) return;
    typedef HRESULT (WINAPI *gco_fn)(const GUID *, const GUID *, void **);
    gco_fn gco = (gco_fn)GetProcAddress(h, "DllGetClassObject");
    CHECK(gco != NULL, "shdocvw!DllGetClassObject");
    if (!gco) return;

    IClassFactory *cf = NULL;
    HRESULT hr = gco(&CLSID_FolderShortcut_t, &IID_IClassFactory, (void **)&cf);
    CHECK(SUCCEEDED(hr) && cf != NULL, "shdocvw FolderShortcut CF hr=0x%08lx", (unsigned long)hr);
    if (cf) {
        IPersistFolder3 *pf3 = NULL;
        hr = IClassFactory_CreateInstance(cf, NULL, &IID_IPersistFolder3, (void **)&pf3);
        CHECK(SUCCEEDED(hr) && pf3 != NULL, "FolderShortcut CreateInstance hr=0x%08lx", (unsigned long)hr);
        if (pf3) {
            PERSIST_FOLDER_TARGET_INFO pfti;
            memset(&pfti, 0, sizeof(pfti));
            pfti.csidl = -1;
            lstrcpyW(pfti.szTargetParsingName, L"C:\\Windows");
            hr = IPersistFolder3_InitializeEx(pf3, NULL, NULL, &pfti);
            CHECK(SUCCEEDED(hr), "FolderShortcut InitializeEx(pn) hr=0x%08lx", (unsigned long)hr);
            IShellFolder *sf = NULL;
            if (SUCCEEDED(IPersistFolder3_QueryInterface(pf3, &IID_IShellFolder, (void **)&sf)) && sf) {
                IEnumIDList *en = NULL;
                hr = IShellFolder_EnumObjects(sf, NULL, SHCONTF_FOLDERS | SHCONTF_NONFOLDERS, &en);
                CHECK(SUCCEEDED(hr), "FolderShortcut EnumObjects via target_parsing_name hr=0x%08lx", (unsigned long)hr);
                if (en) IEnumIDList_Release(en);
                IShellFolder_Release(sf);
            }
            IPersistFolder3_Release(pf3);
        }
        IClassFactory_Release(cf);
    }
}

/* 4B child: shdocvw!DllGetClassObject post-AppCall raw *rclsid/*riid */
static void *g_shdocvw_prot_page = NULL;
static HRESULT WINAPI fake_ieframe_gco(const GUID *rclsid, const GUID *riid, void **ppv)
{
    (void)rclsid; (void)riid;
    if (ppv) *ppv = NULL;
    if (g_shdocvw_prot_page) {
        DWORD old = 0;
        VirtualProtect(g_shdocvw_prot_page, 4096, PAGE_NOACCESS, &old);
    }
    return E_FAIL;
}

static int sub_shdocvw_gco(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    HMODULE h_ie = LoadLibraryA("ieframe.dll");
    HMODULE h_sh = LoadLibraryA("shdocvw.dll");
    if (!h_ie || !h_sh) return 2;
    BYTE *ie_gco = (BYTE *)GetProcAddress(h_ie, "DllGetClassObject");
    typedef HRESULT (WINAPI *gco_fn)(const GUID *, const GUID *, void **);
    gco_fn sh_gco = (gco_fn)GetProcAddress(h_sh, "DllGetClassObject");
    if (!ie_gco || !sh_gco) return 3;

    DWORD old = 0;
    if (!VirtualProtect(ie_gco, 16, PAGE_EXECUTE_READWRITE, &old)) return 4;
#ifdef __x86_64__
    /* movabs rax, imm64; jmp rax */
    ie_gco[0] = 0x48; ie_gco[1] = 0xB8;
    uintptr_t tgt = (uintptr_t)&fake_ieframe_gco;
    memcpy(ie_gco + 2, &tgt, 8);
    ie_gco[10] = 0xFF; ie_gco[11] = 0xE0;
#else
    /* mov eax, imm32; jmp eax */
    ie_gco[0] = 0xB8;
    uintptr_t tgt = (uintptr_t)&fake_ieframe_gco;
    memcpy(ie_gco + 1, &tgt, 4);
    ie_gco[5] = 0xFF; ie_gco[6] = 0xE0;
#endif
    FlushInstructionCache(GetCurrentProcess(), ie_gco, 16);

    GUID *page = (GUID *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    void **ppv_page = (void **)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!page || !ppv_page) return 5;
    page[0] = CLSID_WebBrowser_t;
    page[1] = IID_IClassFactory;
    g_shdocvw_prot_page = page;
    void *ppv = NULL;
    HRESULT hr = sh_gco(&page[0], &page[1], &ppv);
    VirtualProtect(page, 4096, PAGE_READWRITE, &old);
    if (FAILED(hr) || !ppv) {
        VirtualFree(page, 0, MEM_RELEASE);
        VirtualFree(ppv_page, 0, MEM_RELEASE);
        CoUninitialize();
        return 10;
    }
    IUnknown_Release((IUnknown *)ppv);

    /* R1 finding 1: protect ppv inside ieframe!DllGetClassObject so fallback tt_com_builtin_class_object hits tt_poke */
    g_shdocvw_prot_page = ppv_page;
    HRESULT hr2 = sh_gco(&page[0], &page[1], ppv_page);
    VirtualProtect(ppv_page, 4096, PAGE_READWRITE, &old);
    VirtualFree(page, 0, MEM_RELEASE);
    VirtualFree(ppv_page, 0, MEM_RELEASE);
    CoUninitialize();
    return (hr2 == E_INVALIDARG) ? 0 : 11;
}

/* =====================================================================
 * 5. shell32_fs (SIB-H16IO-22 SHPropStgCreate & SHPropStgWriteMultiple)
 * ===================================================================== */
typedef struct FakePropStg {
    IPropertyStorageVtbl *lpVtbl;
    LONG refs;
    void *protect_page;
    int write_called;
} FakePropStg;

static HRESULT STDMETHODCALLTYPE fps_QI(IPropertyStorage *T, REFIID r, void **p) { (void)T; (void)r; if (p) *p = NULL; return E_NOINTERFACE; }
static ULONG STDMETHODCALLTYPE fps_AddRef(IPropertyStorage *T) { return (ULONG)InterlockedIncrement(&((FakePropStg *)T)->refs); }
static ULONG STDMETHODCALLTYPE fps_Release(IPropertyStorage *T) { return (ULONG)InterlockedDecrement(&((FakePropStg *)T)->refs); }
static HRESULT STDMETHODCALLTYPE fps_ReadMultiple(IPropertyStorage *T, ULONG c, const PROPSPEC *s, PROPVARIANT *v)
{
    FakePropStg *self = (FakePropStg *)T;
    (void)s;
    if (c >= 1 && v) {
        v[0].vt = VT_I2;
        v[0].iVal = 1252;
    }
    if (self->protect_page) {
        DWORD old = 0;
        VirtualProtect(self->protect_page, 4096, PAGE_NOACCESS, &old);
    }
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE fps_WriteMultiple(IPropertyStorage *T, ULONG c, const PROPSPEC *s, const PROPVARIANT *v, PROPID p)
{
    (void)c; (void)s; (void)v; (void)p;
    ((FakePropStg *)T)->write_called++;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE fps_DelMult(IPropertyStorage *T, ULONG c, const PROPSPEC *s) { (void)T; (void)c; (void)s; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE fps_ReadNames(IPropertyStorage *T, ULONG c, const PROPID *p, LPOLESTR *n) { (void)T; (void)c; (void)p; (void)n; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE fps_WriteNames(IPropertyStorage *T, ULONG c, const PROPID *p, const LPOLESTR *n) { (void)T; (void)c; (void)p; (void)n; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE fps_DelNames(IPropertyStorage *T, ULONG c, const PROPID *p) { (void)T; (void)c; (void)p; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE fps_Commit(IPropertyStorage *T, DWORD f) { (void)T; (void)f; return S_OK; }
static HRESULT STDMETHODCALLTYPE fps_Revert(IPropertyStorage *T) { (void)T; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE fps_Enum(IPropertyStorage *T, IEnumSTATPROPSTG **p) { (void)T; if (p) *p = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE fps_SetTimes(IPropertyStorage *T, const FILETIME *a, const FILETIME *b, const FILETIME *c) { (void)T; (void)a; (void)b; (void)c; return S_OK; }
static HRESULT STDMETHODCALLTYPE fps_SetClass(IPropertyStorage *T, REFCLSID c) { (void)T; (void)c; return S_OK; }
static HRESULT STDMETHODCALLTYPE fps_Stat(IPropertyStorage *T, STATPROPSETSTG *s) { (void)T; if (s) memset(s, 0, sizeof(*s)); return S_OK; }

static IPropertyStorageVtbl g_fps_vtbl = {
    fps_QI, fps_AddRef, fps_Release,
    fps_ReadMultiple, fps_WriteMultiple, fps_DelMult,
    fps_ReadNames, fps_WriteNames, fps_DelNames,
    fps_Commit, fps_Revert, fps_Enum, fps_SetTimes, fps_SetClass, fps_Stat
};

typedef struct FakePropSetStg {
    IPropertySetStorageVtbl *lpVtbl;
    LONG refs;
    FakePropStg *stg;
} FakePropSetStg;

static HRESULT STDMETHODCALLTYPE fpss_QI(IPropertySetStorage *T, REFIID r, void **p) { (void)T; (void)r; if (p) *p = NULL; return E_NOINTERFACE; }
static ULONG STDMETHODCALLTYPE fpss_AddRef(IPropertySetStorage *T) { return (ULONG)InterlockedIncrement(&((FakePropSetStg *)T)->refs); }
static ULONG STDMETHODCALLTYPE fpss_Release(IPropertySetStorage *T) { return (ULONG)InterlockedDecrement(&((FakePropSetStg *)T)->refs); }
static HRESULT STDMETHODCALLTYPE fpss_Create(IPropertySetStorage *T, REFFMTID f, const CLSID *c, DWORD fl, DWORD m, IPropertyStorage **out)
{
    FakePropSetStg *s = (FakePropSetStg *)T; (void)f; (void)c; (void)fl; (void)m;
    InterlockedIncrement(&s->stg->refs);
    *out = (IPropertyStorage *)s->stg;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE fpss_Open(IPropertySetStorage *T, REFFMTID f, DWORD m, IPropertyStorage **out)
{
    FakePropSetStg *s = (FakePropSetStg *)T; (void)f; (void)m;
    InterlockedIncrement(&s->stg->refs);
    *out = (IPropertyStorage *)s->stg;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE fpss_Delete(IPropertySetStorage *T, REFFMTID f) { (void)T; (void)f; return S_OK; }
static HRESULT STDMETHODCALLTYPE fpss_Enum(IPropertySetStorage *T, IEnumSTATPROPSETSTG **p) { (void)T; if (p) *p = NULL; return E_NOTIMPL; }

static IPropertySetStorageVtbl g_fpss_vtbl = {
    fpss_QI, fpss_AddRef, fpss_Release, fpss_Create, fpss_Open, fpss_Delete, fpss_Enum
};

static int sub_shell32_propstg(void)
{
    HMODULE h = LoadLibraryA("shell32.dll");
    if (!h) return 2;
    typedef HRESULT (WINAPI *create_fn)(IPropertySetStorage *, const GUID *, const GUID *, DWORD, DWORD, DWORD, IPropertyStorage **, UINT *);
    typedef HRESULT (WINAPI *write_fn)(IPropertyStorage *, UINT *, ULONG, const PROPSPEC *, const PROPVARIANT *, ULONG);
    create_fn fn_create = (create_fn)GetProcAddress(h, "SHPropStgCreate");
    write_fn fn_write = (write_fn)GetProcAddress(h, "SHPropStgWriteMultiple");
    if (!fn_create || !fn_write) return 3;

    /* Case 1: SHPropStgCreate protects puCodePage inside ReadMultiple */
    UINT *cp_page = (UINT *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    IPropertyStorage **stg_page = (IPropertyStorage **)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!cp_page || !stg_page) return 4;

    GUID fmtid = { 0x11111111, 0x2222, 0x3333, { 1,2,3,4,5,6,7,8 } };
    FakePropStg fps = { &g_fps_vtbl, 0, cp_page, 0 };
    FakePropSetStg fpss = { &g_fpss_vtbl, 1, &fps };
    HRESULT hr1 = fn_create((IPropertySetStorage *)&fpss, &fmtid, NULL, 0, STGM_READWRITE, OPEN_EXISTING, stg_page, cp_page);
    DWORD old = 0;
    VirtualProtect(cp_page, 4096, PAGE_READWRITE, &old);
    if (hr1 != E_INVALIDARG || fps.refs != 0) return 10;

    /* Case 2: SHPropStgCreate protects ppstg inside ReadMultiple */
    fps.protect_page = stg_page;
    HRESULT hr2 = fn_create((IPropertySetStorage *)&fpss, &fmtid, NULL, 0, STGM_READWRITE, OPEN_EXISTING, stg_page, cp_page);
    VirtualProtect(stg_page, 4096, PAGE_READWRITE, &old);
    if (hr2 != E_INVALIDARG || fps.refs != 0) return 11;

    /* Case 3: SHPropStgWriteMultiple protects puCodePage inside ReadMultiple */
    *cp_page = 0;
    fps.refs = 1;
    fps.protect_page = cp_page;
    fps.write_called = 0;
    HRESULT hr3 = fn_write((IPropertyStorage *)&fps, cp_page, 0, NULL, NULL, 2);
    VirtualProtect(cp_page, 4096, PAGE_READWRITE, &old);
    VirtualFree(cp_page, 0, MEM_RELEASE);
    VirtualFree(stg_page, 0, MEM_RELEASE);
    if (hr3 != E_INVALIDARG || fps.write_called != 0) return 12;
    return 0;
}

/* =====================================================================
 * 6. dplay (SIB-H16IO-8 enum_joining UnwindUndo(at_end=true) on TerminateThread)
 * ===================================================================== */
DEFINE_GUID(DPSPGUID_TCPIP_t, 0x36e95ee0, 0x8577, 0x11cf, 0x96, 0x0c, 0x00, 0x80, 0xc7, 0x53, 0x4e, 0x82);
DEFINE_GUID(IID_IDirectPlay4A_t, 0x0ab1c531, 0x4745, 0x11d1, 0xa7, 0xa1, 0x00, 0x00, 0xf8, 0x03, 0xab, 0xfc);

typedef struct DPSESSIONDESC2_t {
    DWORD dwSize;
    DWORD dwFlags;
    GUID  guidInstance;
    GUID  guidApplication;
    DWORD dwMaxPlayers;
    DWORD dwCurrentPlayers;
    char *lpszSessionNameA;
    char *lpszPasswordA;
    DWORD dwReserved1;
    DWORD dwReserved2;
    DWORD dwUser1;
    DWORD dwUser2;
    DWORD dwUser3;
    DWORD dwUser4;
} DPSESSIONDESC2_t;

typedef struct IDirectPlay4A_t IDirectPlay4A_t;
typedef HRESULT (STDMETHODCALLTYPE *dp4_enum_fn)(IDirectPlay4A_t *, DPSESSIONDESC2_t *, DWORD, void *, void *, DWORD);
typedef struct IDirectPlay4A_tVtbl {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IDirectPlay4A_t *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(IDirectPlay4A_t *);
    ULONG   (STDMETHODCALLTYPE *Release)(IDirectPlay4A_t *);
    void   *pad[10]; /* slots 3..12 */
    dp4_enum_fn EnumSessions; /* slot 13 */
} IDirectPlay4A_tVtbl;
struct IDirectPlay4A_t { IDirectPlay4A_tVtbl *lpVtbl; };

static BOOL WINAPI dp4_dummy_enum_cb(const DPSESSIONDESC2_t *sd, DWORD *to, DWORD fl, void *ctx)
{
    (void)sd; (void)to; (void)fl; (void)ctx;
    return FALSE;
}

typedef struct DpStopCtx {
    IDirectPlay4A_t *dp4;
    HANDLE ev_go;
} DpStopCtx;

static DWORD WINAPI dp4_stop_thread(LPVOID arg)
{
    DpStopCtx *c = (DpStopCtx *)arg;
    DPSESSIONDESC2_t sd;
    memset(&sd, 0, sizeof(sd));
    sd.dwSize = sizeof(sd);
    SetEvent(c->ev_go);
    c->dp4->lpVtbl->EnumSessions(c->dp4, &sd, 0, NULL, NULL, 0x20u /* DPENUMSESSIONS_STOPASYNC */);
    return 0;
}

static int sub_dplay_join(void)
{
    HMODULE h = LoadLibraryA("dplayx.dll");
    if (!h) return 2;
    typedef HRESULT (WINAPI *dpc_fn)(const GUID *, IUnknown **, IUnknown *);
    dpc_fn fn_dpc = (dpc_fn)GetProcAddress(h, "DirectPlayCreate");
    if (!fn_dpc) return 3;
    IUnknown *dp = NULL;
    HRESULT hr = fn_dpc(&DPSPGUID_TCPIP_t, &dp, NULL);
    if (FAILED(hr) || !dp) return 4;
    IDirectPlay4A_t *dp4 = NULL;
    hr = IUnknown_QueryInterface(dp, &IID_IDirectPlay4A_t, (void **)&dp4);
    IUnknown_Release(dp);
    if (FAILED(hr) || !dp4) return 5;

    DPSESSIONDESC2_t sd;
    memset(&sd, 0, sizeof(sd));
    sd.dwSize = sizeof(sd);
    /* Run several quick cycles to guarantee catching TerminateThread inside pthread_join */
    for (int iter = 0; iter < 5; iter++) {
        hr = dp4->lpVtbl->EnumSessions(dp4, &sd, 200, (void *)&dp4_dummy_enum_cb, NULL, 0x10u /* DPENUMSESSIONS_ASYNC */);
        if (FAILED(hr)) return 6;
        HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        DpStopCtx ctx = { dp4, ev };
        HANDLE th1 = CreateThread(NULL, 0, dp4_stop_thread, &ctx, 0, NULL);
        if (!th1) return 7;
        WaitForSingleObject(ev, 500);
        Sleep(2);
        TerminateThread(th1, 1);
        WaitForSingleObject(th1, 500);
        CloseHandle(th1);
        CloseHandle(ev);

        /* Now verify a second thread calling STOPASYNC does NOT hang on stuck enum_joining */
        HANDLE ev2 = CreateEventA(NULL, TRUE, FALSE, NULL);
        DpStopCtx ctx2 = { dp4, ev2 };
        HANDLE th2 = CreateThread(NULL, 0, dp4_stop_thread, &ctx2, 0, NULL);
        if (!th2) return 8;
        DWORD wr = WaitForSingleObject(th2, 1000);
        CloseHandle(ev2);
        if (wr != WAIT_OBJECT_0) {
            TerminateThread(th2, 1);
            CloseHandle(th2);
            return 10; /* hung on enum_joining! */
        }
        CloseHandle(th2);
    }
    dp4->lpVtbl->Release(dp4);
    return 0;
}

/* =====================================================================
 * 7. msvfw32 (direct sibling tt_ICInfo post-AppCall raw lpicinfo R/W)
 * ===================================================================== */
typedef struct ICINFO_t {
    DWORD dwSize;
    DWORD fccType;
    DWORD fccHandler;
    DWORD dwFlags;
    DWORD dwVersion;
    DWORD dwVersionICM;
    WCHAR szName[16];
    WCHAR szDescription[128];
    WCHAR szDriver[128];
} ICINFO_t;

static void *g_icinfo_prot_page = NULL;
static LRESULT CALLBACK evil_ic_drvproc(DWORD_PTR id, HANDLE h, UINT msg, LPARAM l1, LPARAM l2)
{
    (void)id; (void)h; (void)l1; (void)l2;
    if (msg == 0x5002u /* ICM_GETINFO = DRV_USER + 0x1000 + 2 */) {
        if (g_icinfo_prot_page) {
            DWORD old = 0;
            VirtualProtect(g_icinfo_prot_page, 4096, PAGE_NOACCESS, &old);
        }
        return (LRESULT)sizeof(ICINFO_t);
    }
    return 1;
}

static int sub_msvfw_icinfo(void)
{
    HMODULE h = LoadLibraryA("msvfw32.dll");
    if (!h) return 2;
    typedef BOOL (WINAPI *inst_fn)(DWORD, DWORD, LPARAM, LPSTR, UINT);
    typedef BOOL (WINAPI *rem_fn)(DWORD, DWORD, UINT);
    typedef BOOL (WINAPI *info_fn)(DWORD, DWORD, ICINFO_t *);
    inst_fn fn_inst = (inst_fn)GetProcAddress(h, "ICInstall");
    rem_fn fn_rem = (rem_fn)GetProcAddress(h, "ICRemove");
    info_fn fn_info = (info_fn)GetProcAddress(h, "ICInfo");
    if (!fn_inst || !fn_rem || !fn_info) return 3;

    DWORD fccType = 0x63646976u; /* 'vidc' */
    DWORD fccHand = 0x42495354u; /* 'TSIB' */
    if (!fn_inst(fccType, fccHand, (LPARAM)&evil_ic_drvproc, NULL, 0x0001u /* ICINSTALL_FUNCTION */))
        return 4;

    ICINFO_t *pInfo = (ICINFO_t *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!pInfo) return 5;
    pInfo->dwSize = sizeof(ICINFO_t);
    g_icinfo_prot_page = pInfo;
    BOOL ok = fn_info(fccType, fccHand, pInfo);
    DWORD old = 0;
    VirtualProtect(pInfo, 4096, PAGE_READWRITE, &old);
    VirtualFree(pInfo, 0, MEM_RELEASE);
    fn_rem(fccType, fccHand, 0);
    return (ok == FALSE) ? 0 : 10;
}

/* =====================================================================
 * 8. xmllite (direct sibling .rodata IIDs in SetInput / SetOutput)
 * ===================================================================== */
DEFINE_GUID(IID_IXmlReader_t, 0x7279fc81, 0x709d, 0x4095, 0xb6, 0x3d, 0x69, 0xfe, 0x4b, 0x0d, 0x90, 0x30);
DEFINE_GUID(IID_IXmlWriter_t, 0x7279fc88, 0x709d, 0x4095, 0xb6, 0x3d, 0x69, 0xfe, 0x4b, 0x0d, 0x90, 0x30);

typedef struct IXmlReader_t IXmlReader_t;
typedef struct IXmlReader_tVtbl {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IXmlReader_t *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(IXmlReader_t *);
    ULONG   (STDMETHODCALLTYPE *Release)(IXmlReader_t *);
    HRESULT (STDMETHODCALLTYPE *SetInput)(IXmlReader_t *, IUnknown *);
} IXmlReader_tVtbl;
struct IXmlReader_t { IXmlReader_tVtbl *lpVtbl; };

typedef struct IXmlWriter_t IXmlWriter_t;
typedef struct IXmlWriter_tVtbl {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IXmlWriter_t *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(IXmlWriter_t *);
    ULONG   (STDMETHODCALLTYPE *Release)(IXmlWriter_t *);
    HRESULT (STDMETHODCALLTYPE *SetOutput)(IXmlWriter_t *, IUnknown *);
} IXmlWriter_tVtbl;
struct IXmlWriter_t { IXmlWriter_tVtbl *lpVtbl; };

static void test_xmllite_iids(void)
{
    HMODULE h = LoadLibraryA("xmllite.dll");
    CHECK(h != NULL, "load xmllite.dll");
    if (!h) return;
    typedef HRESULT (WINAPI *create_fn)(REFIID, void **, IMalloc *);
    create_fn fn_r = (create_fn)GetProcAddress(h, "CreateXmlReader");
    create_fn fn_w = (create_fn)GetProcAddress(h, "CreateXmlWriter");
    CHECK(fn_r && fn_w, "xmllite exports");
    if (!fn_r || !fn_w) return;

    IXmlReader_t *xr = NULL;
    if (SUCCEEDED(fn_r(&IID_IXmlReader_t, (void **)&xr, NULL)) && xr) {
        RiidCheckUnk rcu = { &g_rcu_vtbl, 1, 0, 1 };
        xr->lpVtbl->SetInput(xr, (IUnknown *)&rcu);
        CHECK(rcu.qi_calls >= 3 && rcu.all_riid_mapped,
              "XmlReader::SetInput passed host .rodata IID to guest QueryInterface (calls=%d ok=%d)",
              rcu.qi_calls, rcu.all_riid_mapped);
        xr->lpVtbl->Release(xr);
    }

    IXmlWriter_t *xw = NULL;
    if (SUCCEEDED(fn_w(&IID_IXmlWriter_t, (void **)&xw, NULL)) && xw) {
        RiidCheckUnk rcu = { &g_rcu_vtbl, 1, 0, 1 };
        xw->lpVtbl->SetOutput(xw, (IUnknown *)&rcu);
        CHECK(rcu.qi_calls >= 3 && rcu.all_riid_mapped,
              "XmlWriter::SetOutput passed host .rodata IID to guest QueryInterface (calls=%d ok=%d)",
              rcu.qi_calls, rcu.all_riid_mapped);
        xw->lpVtbl->Release(xw);
    }
}

/* R1 finding 2: shell32_fs ClassMonikerImpl::BindToObject non-host-heap clsid + non-.rodata act_iid */
typedef struct FakeClassAct {
    IClassActivatorVtbl *lpVtbl;
    LONG refs;
    int called;
    int clsid_ok;
    int riid_ok;
} FakeClassAct;

static HRESULT STDMETHODCALLTYPE fca_QI(IClassActivator *T, REFIID r, void **p) { (void)T; (void)r; if (p) *p = NULL; return E_NOINTERFACE; }
static ULONG STDMETHODCALLTYPE fca_AddRef(IClassActivator *T) { return (ULONG)InterlockedIncrement(&((FakeClassAct *)T)->refs); }
static ULONG STDMETHODCALLTYPE fca_Release(IClassActivator *T) { return (ULONG)InterlockedDecrement(&((FakeClassAct *)T)->refs); }
static HRESULT STDMETHODCALLTYPE fca_GetClassObject(IClassActivator *T, REFCLSID rclsid, DWORD ctx, LCID lcid, REFIID riid, void **ppv)
{
    FakeClassAct *s = (FakeClassAct *)T;
    (void)ctx; (void)lcid;
    s->called++;
    s->clsid_ok = is_guest_stack_or_heap_ptr(rclsid);
    s->riid_ok = is_guest_stack_or_heap_ptr(riid);
    if (ppv) *ppv = NULL;
    return E_NOINTERFACE;
}
static IClassActivatorVtbl g_fca_vtbl = { fca_QI, fca_AddRef, fca_Release, fca_GetClassObject };

typedef struct FakeLeftMk {
    IMonikerVtbl *lpVtbl;
    LONG refs;
    FakeClassAct *act;
    int bind_riid_ok;
} FakeLeftMk;

static HRESULT STDMETHODCALLTYPE flm_QI(IMoniker *T, REFIID r, void **p) { (void)T; (void)r; if (p) *p = NULL; return E_NOINTERFACE; }
static ULONG STDMETHODCALLTYPE flm_AddRef(IMoniker *T) { return (ULONG)InterlockedIncrement(&((FakeLeftMk *)T)->refs); }
static ULONG STDMETHODCALLTYPE flm_Release(IMoniker *T) { return (ULONG)InterlockedDecrement(&((FakeLeftMk *)T)->refs); }
static HRESULT STDMETHODCALLTYPE flm_GetClassID(IMoniker *T, CLSID *c) { (void)T; (void)c; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE flm_IsDirty(IMoniker *T) { (void)T; return S_FALSE; }
static HRESULT STDMETHODCALLTYPE flm_Load(IMoniker *T, IStream *s) { (void)T; (void)s; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE flm_Save(IMoniker *T, IStream *s, BOOL b) { (void)T; (void)s; (void)b; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE flm_GetSizeMax(IMoniker *T, ULARGE_INTEGER *n) { (void)T; (void)n; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE flm_BindToObject(IMoniker *T, IBindCtx *pbc, IMoniker *pmk, REFIID riid, void **ppv)
{
    FakeLeftMk *s = (FakeLeftMk *)T;
    (void)pbc; (void)pmk;
    s->bind_riid_ok = is_guest_stack_or_heap_ptr(riid);
    InterlockedIncrement(&s->act->refs);
    *ppv = s->act;
    return S_OK;
}
static IMonikerVtbl g_flm_vtbl = {
    flm_QI, flm_AddRef, flm_Release, flm_GetClassID, flm_IsDirty, flm_Load, flm_Save, flm_GetSizeMax,
    flm_BindToObject, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL
};

static void test_shell32_class_moniker(void)
{
    HMODULE h = LoadLibraryA("shell32.dll");
    CHECK(h != NULL, "load shell32.dll");
    if (!h) return;
    typedef HRESULT (WINAPI *mk_fn)(IMoniker **);
    mk_fn fn = (mk_fn)GetProcAddress(h, "SHCreateQueryCancelAutoPlayMoniker");
    CHECK(fn != NULL, "SHCreateQueryCancelAutoPlayMoniker");
    if (!fn) return;
    IMoniker *mk = NULL;
    HRESULT hr = fn(&mk);
    CHECK(SUCCEEDED(hr) && mk != NULL, "SHCreateQueryCancelAutoPlayMoniker hr=0x%08lx", (unsigned long)hr);
    if (!mk) return;
    FakeClassAct act = { &g_fca_vtbl, 1, 0, 0, 0 };
    FakeLeftMk lmk = { &g_flm_vtbl, 1, &act, 0 };
    void *out = NULL;
    IMoniker_BindToObject(mk, NULL, (IMoniker *)&lmk, &IID_IUnknown, &out);
    CHECK(lmk.bind_riid_ok, "ClassMonikerImpl::BindToObject passed host .rodata act_iid to pmkToLeft->BindToObject");
    CHECK(act.called == 1 && act.clsid_ok && act.riid_ok,
          "ClassMonikerImpl::BindToObject passed host-heap clsid_ to IClassActivator::GetClassObject (called=%d clsid=%d riid=%d)",
          act.called, act.clsid_ok, act.riid_ok);
    CHECK(act.refs == 1, "IClassActivator ref leaked (refs=%ld)", (long)act.refs);
    IMoniker_Release(mk);
}

/* R1 finding 3: wic_codecs BlockWriterEnum::Next 2-item rollback + FrameEncodeBlockWriter::GetEnumerator/GetWriterByIndex */
DEFINE_GUID(IID_IWICMetadataBlockWriter_t, 0x08fb9676, 0xb444, 0x41e8, 0x8d, 0xbe, 0x6a, 0x53, 0xa5, 0x42, 0xbf, 0xf1);
typedef struct IWICMetadataBlockWriter_t IWICMetadataBlockWriter_t;
typedef struct IWICMetadataBlockWriter_tVtbl {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IWICMetadataBlockWriter_t *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(IWICMetadataBlockWriter_t *);
    ULONG   (STDMETHODCALLTYPE *Release)(IWICMetadataBlockWriter_t *);
    HRESULT (STDMETHODCALLTYPE *GetContainerFormat)(IWICMetadataBlockWriter_t *, GUID *);
    HRESULT (STDMETHODCALLTYPE *GetCount)(IWICMetadataBlockWriter_t *, UINT *);
    HRESULT (STDMETHODCALLTYPE *GetReaderByIndex)(IWICMetadataBlockWriter_t *, UINT, IUnknown **);
    HRESULT (STDMETHODCALLTYPE *GetEnumerator)(IWICMetadataBlockWriter_t *, IEnumUnknown **);
    HRESULT (STDMETHODCALLTYPE *InitializeFromBlockReader)(IWICMetadataBlockWriter_t *, IUnknown *);
    HRESULT (STDMETHODCALLTYPE *GetWriterByIndex)(IWICMetadataBlockWriter_t *, UINT, IUnknown **);
    HRESULT (STDMETHODCALLTYPE *AddWriter)(IWICMetadataBlockWriter_t *, IUnknown *);
    HRESULT (STDMETHODCALLTYPE *SetWriterByIndex)(IWICMetadataBlockWriter_t *, UINT, IUnknown *);
    HRESULT (STDMETHODCALLTYPE *RemoveWriterByIndex)(IWICMetadataBlockWriter_t *, UINT);
} IWICMetadataBlockWriter_tVtbl;
struct IWICMetadataBlockWriter_t { IWICMetadataBlockWriter_tVtbl *lpVtbl; };

typedef struct FakeMetaWriter {
    void **lpVtbl;
    LONG refs;
    void *protect_page;
} FakeMetaWriter;

static HRESULT STDMETHODCALLTYPE fmw_QI(void *T, REFIID r, void **p) { (void)T; (void)r; if (p) *p = NULL; return E_NOINTERFACE; }
static ULONG STDMETHODCALLTYPE fmw_AddRef(void *T)
{
    FakeMetaWriter *s = (FakeMetaWriter *)T;
    ULONG r = (ULONG)InterlockedIncrement(&s->refs);
    if (s->protect_page) {
        DWORD old = 0;
        VirtualProtect(s->protect_page, 4096, PAGE_NOACCESS, &old);
        s->protect_page = NULL;
    }
    return r;
}
static ULONG STDMETHODCALLTYPE fmw_Release(void *T) { return (ULONG)InterlockedDecrement(&((FakeMetaWriter *)T)->refs); }
static HRESULT STDMETHODCALLTYPE fmw_Stub(void *T) { (void)T; return E_NOTIMPL; }
static void *g_fmw_vtbl[14] = {
    (void *)fmw_QI, (void *)fmw_AddRef, (void *)fmw_Release,
    (void *)fmw_Stub, (void *)fmw_Stub, (void *)fmw_Stub, (void *)fmw_Stub,
    (void *)fmw_Stub, (void *)fmw_Stub, (void *)fmw_Stub, (void *)fmw_Stub,
    (void *)fmw_Stub, (void *)fmw_Stub, (void *)fmw_Stub
};

static int sub_wic_blockwriter(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    IWICImagingFactory *fac = NULL;
    if (FAILED(CoCreateInstance(&CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER, &IID_IWICImagingFactory, (void **)&fac))) return 2;
    IWICBitmapEncoder *enc = NULL;
    if (FAILED(IWICImagingFactory_CreateEncoder(fac, &GUID_ContainerFormatPng, NULL, &enc))) return 3;
    IStream *stm = make_mem_stream((const BYTE *)"", 0);
    if (!stm || FAILED(IWICBitmapEncoder_Initialize(enc, stm, WICBitmapEncoderNoCache))) return 4;
    IWICBitmapFrameEncode *fe = NULL;
    if (FAILED(IWICBitmapEncoder_CreateNewFrame(enc, &fe, NULL)) || FAILED(IWICBitmapFrameEncode_Initialize(fe, NULL))) return 5;
    IWICMetadataBlockWriter_t *mbw = NULL;
    if (FAILED(IWICBitmapFrameEncode_QueryInterface(fe, &IID_IWICMetadataBlockWriter_t, (void **)&mbw)) || !mbw) return 6;

    FakeMetaWriter w0 = { g_fmw_vtbl, 1, NULL };
    FakeMetaWriter w1 = { g_fmw_vtbl, 1, NULL };
    if (FAILED(mbw->lpVtbl->AddWriter(mbw, (IUnknown *)&w0))) return 7;
    if (FAILED(mbw->lpVtbl->AddWriter(mbw, (IUnknown *)&w1))) return 8;

    void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!page) return 9;
    DWORD old = 0;

    /* 3a: GetWriterByIndex protects out inside AddRef -> E_INVALIDARG + no ref leak */
    LONG r0 = w0.refs;
    w0.protect_page = page;
    HRESULT hr = mbw->lpVtbl->GetWriterByIndex(mbw, 0, (IUnknown **)page);
    VirtualProtect(page, 4096, PAGE_READWRITE, &old);
    if (hr != E_INVALIDARG || w0.refs != r0) return 10;

    /* 3b: GetEnumerator protects out inside w1->AddRef -> E_INVALIDARG + no ref leak on w0 or w1 */
    r0 = w0.refs;
    LONG r1 = w1.refs;
    w1.protect_page = page;
    hr = mbw->lpVtbl->GetEnumerator(mbw, (IEnumUnknown **)page);
    VirtualProtect(page, 4096, PAGE_READWRITE, &old);
    if (hr != E_INVALIDARG || w0.refs != r0 || w1.refs != r1) return 11;

    /* 3c: BlockWriterEnum::Next 2-item rollback when 2nd item's AddRef protects out */
    IEnumUnknown *en = NULL;
    if (FAILED(mbw->lpVtbl->GetEnumerator(mbw, &en)) || !en) return 12;
    r0 = w0.refs; r1 = w1.refs;
    ULONG fetched = 99;
    w1.protect_page = page;
    hr = IEnumUnknown_Next(en, 2, (IUnknown **)page, &fetched);
    VirtualProtect(page, 4096, PAGE_READWRITE, &old);
    if (hr != E_INVALIDARG || w0.refs != r0 || w1.refs != r1) return 13;

    /* Verify pos was NOT advanced: subsequent Next(2) returns both items */
    IUnknown *got[2] = { NULL, NULL };
    fetched = 0;
    hr = IEnumUnknown_Next(en, 2, got, &fetched);
    if (hr != S_OK || fetched != 2 || got[0] != (IUnknown *)&w0 || got[1] != (IUnknown *)&w1) return 14;
    IUnknown_Release(got[0]);
    IUnknown_Release(got[1]);

    IEnumUnknown_Release(en);
    VirtualFree(page, 0, MEM_RELEASE);
    mbw->lpVtbl->Release(mbw);
    IWICBitmapFrameEncode_Release(fe);
    IWICBitmapEncoder_Release(enc);
    IStream_Release(stm);
    IWICImagingFactory_Release(fac);
    CoUninitialize();
    return (w0.refs == 1 && w1.refs == 1) ? 0 : 15;
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strncmp(argv[1], "--sub=", 6) == 0) {
        const char *s = argv[1] + 6;
        if (strcmp(s, "wic_qcap") == 0)        return sub_wic_qcap();
        if (strcmp(s, "wic_blockwriter") == 0) return sub_wic_blockwriter();
        if (strcmp(s, "p2_nstc") == 0)         return sub_p2_nstc();
        if (strcmp(s, "shdocvw_gco") == 0)     return sub_shdocvw_gco();
        if (strcmp(s, "shell32_propstg") == 0) return sub_shell32_propstg();
        if (strcmp(s, "dplay_join") == 0)      return sub_dplay_join();
        if (strcmp(s, "msvfw_icinfo") == 0)    return sub_msvfw_icinfo();
        return 98;
    }

    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    test_wic_codecs();
    test_shelllink();
    test_p2_launcher_propbag();
    test_shdocvw_folder_shortcut();
    test_shell32_class_moniker();
    test_xmllite_iids();

    int rc;
    rc = run_child("wic_qcap", 3000);
    CHECK(rc == 0, "wic_codecs Decoder::QueryCapability post-AppCall raw *caps failed (rc=%d)", rc);

    rc = run_child("wic_blockwriter", 3000);
    CHECK(rc == 0, "wic_codecs BlockWriterEnum::Next / FrameEncodeBlockWriter post-AppCall rollback failed (rc=%d)", rc);

    rc = run_child("p2_nstc", 3000);
    CHECK(rc == 0, "p2_launcher NstcItemArrayImpl::GetItemAt SelfPin/poke failed (rc=%d)", rc);

    rc = run_child("shdocvw_gco", 3000);
    CHECK(rc == 0, "SIB-H16IO-22 shdocvw!DllGetClassObject post-AppCall *rclsid/*riid failed (rc=%d)", rc);

    rc = run_child("shell32_propstg", 3000);
    CHECK(rc == 0, "SIB-H16IO-22 shell32_fs SHPropStgCreate/WriteMultiple post-AppCall failed (rc=%d)", rc);

    rc = run_child("dplay_join", 4000);
    CHECK(rc == 0, "SIB-H16IO-8 dplay enum_joining UnwindUndo on TerminateThread failed (rc=%d)", rc);

    rc = run_child("msvfw_icinfo", 3000);
    CHECK(rc == 0, "msvfw32 tt_ICInfo post-AppCall raw lpicinfo failed (rc=%d)", rc);

    CoUninitialize();

    if (g_fail == 0) {
        printf("TEST_P128_SIBTAIL_1440 OK (%ld passed)\n", (long)g_pass);
        return 0;
    }
    fprintf(stderr, "TEST_P128_SIBTAIL_1440 FAILED (%ld passed, %ld failed)\n", (long)g_pass, (long)g_fail);
    return 1;
}
