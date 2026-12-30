/*
 * Dual-arch regression test for Hunt 46 P1/P2 (H46-ALC-01..06, H46-ALC-10):
 *   - H46-ALC-01 (src/dwrite.cpp, src/dwrite.h):
 *       DirectWrite TryGetFontTable, FontFile::GetReferenceKey,
 *       InMemoryFontFileStream::ReadFileFragment, and GdiMemStream::ReadFileFragment
 *       return <2 GiB guest-accessible pointers on non-LAA i386.
 *   - H46-ALC-02 (src/winrt_classes_ext.cpp, src/shcore_ext.cpp):
 *       WinRT IBufferByteAccess::Buffer (non-zero & zero capacity),
 *       IMemoryBufferByteAccess::GetBuffer, and SHCore MemWinRtBuffer::Buffer
 *       return <2 GiB guest-accessible pointers on non-LAA i386.
 *   - H46-ALC-03 (src/dcomp.cpp):
 *       DCompEffectObj & DCompSerBlob GetBufferPointer return <2 GiB pointers.
 *   - H46-ALC-04 (src/d2d1_effect.cpp):
 *       D2D1 VertexBufferImpl::Map returns <2 GiB guest-accessible pointers.
 *   - H46-ALC-05 (src/d3dcompiler.cpp):
 *       D3D_COMPILE_STANDARD_FILE_INCLUDE (std_include::Open/Close) works cleanly
 *       with guest-heap include buffers (non-empty + empty include files).
 *   - H46-ALC-06 (src/webservices.cpp, src/webservices_internal.h):
 *       WsGetErrorString returns stable <2 GiB pointers across WsAddErrorString
 *       growth and WsCopyError/WsResetError/WsFreeError.
 *   - H46-ALC-10 (src/d2d1.cpp, src/dcomp.cpp):
 *       D2D1 Bitmap::Map (D2D1_MAPPED_RECT) and DComp SwapChain::GetDesc
 *       (DXGI_SWAP_CHAIN_DESC) zero internal/tail padding bytes before poking.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <initguid.h>
#include <objbase.h>
#include <dwrite_3.h>
#include <dxgi1_2.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;
static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

static int ptr_is_guest_addr(const void *p)
{
    if (!p) return 0;
#ifndef _WIN64
    if ((uintptr_t)p >= 0x80000000u) return 0;
#endif
    MEMORY_BASIC_INFORMATION mbi;
    memset(&mbi, 0, sizeof(mbi));
    if (VirtualQuery(p, &mbi, sizeof(mbi)) == 0) return 0;
    if (mbi.State != MEM_COMMIT) return 0;
    return 1;
}

static void *vt_slot(void *obj, int slot) { return (*(void ***)obj)[slot]; }
static ULONG com_rel(void *p) { return p ? ((ULONG (WINAPI *)(void *))vt_slot(p, 2))(p) : 0; }
static HRESULT com_qi(void *p, const GUID *iid, void **out)
{
    return ((HRESULT (WINAPI *)(void *, const GUID *, void **))vt_slot(p, 0))(p, iid, out);
}

/* =========================================================================
 * 1. H46-ALC-01: DirectWrite guest-accessible buffers
 * ========================================================================= */
static void test_dwrite_guest_bufs(void)
{
    HMODULE dw = LoadLibraryA("dwrite.dll");
    HMODULE gdi32 = LoadLibraryA("gdi32.dll");
    CHECK(dw != NULL && gdi32 != NULL, "LoadLibrary dwrite/gdi32 failed");
    if (!dw || !gdi32) return;

    typedef HRESULT (WINAPI *PFN_DWriteCreateFactory)(DWRITE_FACTORY_TYPE, REFIID, IUnknown **);
    PFN_DWriteCreateFactory pCreate = (PFN_DWriteCreateFactory)GetProcAddress(dw, "DWriteCreateFactory");
    CHECK(pCreate != NULL, "DWriteCreateFactory missing");
    if (!pCreate) return;

    IDWriteFactory *fac0 = NULL;
    HRESULT hr = pCreate(DWRITE_FACTORY_TYPE_SHARED, &IID_IDWriteFactory, (IUnknown **)&fac0);
    CHECK(SUCCEEDED(hr) && fac0 != NULL, "DWriteCreateFactory hr=0x%08lx", (unsigned long)hr);
    if (!fac0) return;

    /* 1a. System font -> GetReferenceKey + TryGetFontTable (miss + rcache hit) */
    IDWriteFontCollection *coll = NULL;
    hr = IDWriteFactory_GetSystemFontCollection(fac0, &coll, FALSE);
    CHECK(SUCCEEDED(hr) && coll != NULL, "GetSystemFontCollection hr=0x%08lx", (unsigned long)hr);
    if (coll) {
        UINT32 fam_cnt = IDWriteFontCollection_GetFontFamilyCount(coll);
        CHECK(fam_cnt > 0, "no system font families");
        IDWriteFontFamily *fam = NULL;
        if (fam_cnt > 0 && SUCCEEDED(IDWriteFontCollection_GetFontFamily(coll, 0, &fam)) && fam) {
            IDWriteFont *font = NULL;
            if (SUCCEEDED(IDWriteFontFamily_GetFirstMatchingFont(fam, DWRITE_FONT_WEIGHT_NORMAL,
                    DWRITE_FONT_STRETCH_NORMAL, DWRITE_FONT_STYLE_NORMAL, &font)) && font) {
                IDWriteFontFace *face = NULL;
                if (SUCCEEDED(IDWriteFont_CreateFontFace(font, &face)) && face) {
                    UINT32 fcnt = 1;
                    IDWriteFontFile *ff = NULL;
                    hr = IDWriteFontFace_GetFiles(face, &fcnt, &ff);
                    CHECK(SUCCEEDED(hr) && ff != NULL, "GetFiles hr=0x%08lx", (unsigned long)hr);
                    if (ff) {
                        const void *rk = NULL;
                        UINT32 rksz = 0;
                        hr = IDWriteFontFile_GetReferenceKey(ff, &rk, &rksz);
                        CHECK(SUCCEEDED(hr) && rk != NULL && rksz > 0 && ptr_is_guest_addr(rk),
                              "FontFile::GetReferenceKey rk=%p sz=%u hr=0x%08lx", rk, rksz, (unsigned long)hr);
                        IDWriteFontFile_Release(ff);
                    }
                    const void *tbl = NULL, *tbl2 = NULL;
                    UINT32 tsz = 0, tsz2 = 0;
                    void *tctx = NULL, *tctx2 = NULL;
                    BOOL exists = FALSE, exists2 = FALSE;
                    UINT32 head_tag = DWRITE_MAKE_OPENTYPE_TAG('h', 'e', 'a', 'd');
                    hr = IDWriteFontFace_TryGetFontTable(face, head_tag, &tbl, &tsz, &tctx, &exists);
                    CHECK(SUCCEEDED(hr) && exists && tbl != NULL && tsz >= 54 && ptr_is_guest_addr(tbl),
                          "TryGetFontTable(head) ptr=%p sz=%u ex=%d hr=0x%08lx", tbl, tsz, exists, (unsigned long)hr);
                    hr = IDWriteFontFace_TryGetFontTable(face, head_tag, &tbl2, &tsz2, &tctx2, &exists2);
                    CHECK(SUCCEEDED(hr) && exists2 && tbl2 == tbl && tsz2 == tsz && ptr_is_guest_addr(tbl2),
                          "TryGetFontTable(head, cached) ptr=%p sz=%u", tbl2, tsz2);
                    if (tbl) {
                        volatile BYTE b0 = ((const BYTE *)tbl)[0];
                        volatile BYTE b1 = ((const BYTE *)tbl)[tsz - 1];
                        (void)b0; (void)b1;
                    }
                    IDWriteFontFace_ReleaseFontTable(face, tctx);
                    IDWriteFontFace_ReleaseFontTable(face, tctx2);
                    IDWriteFontFace_Release(face);
                }
                IDWriteFont_Release(font);
            }
            IDWriteFontFamily_Release(fam);
        }
        IDWriteFontCollection_Release(coll);
    }

    /* 1b. InMemoryFontFileStream::ReadFileFragment (owned_ptr copy) + GetReferenceKey */
    IDWriteFactory5 *fac5 = NULL;
    hr = IDWriteFactory_QueryInterface(fac0, &IID_IDWriteFactory5, (void **)&fac5);
    CHECK(SUCCEEDED(hr) && fac5 != NULL, "QI IDWriteFactory5 hr=0x%08lx", (unsigned long)hr);
    if (fac5) {
        IDWriteInMemoryFontFileLoader *mem_ldr = NULL;
        hr = IDWriteFactory5_CreateInMemoryFontFileLoader(fac5, &mem_ldr);
        CHECK(SUCCEEDED(hr) && mem_ldr != NULL, "CreateInMemoryFontFileLoader hr=0x%08lx", (unsigned long)hr);
        if (mem_ldr) {
            hr = IDWriteFactory_RegisterFontFileLoader(fac0, (IDWriteFontFileLoader *)mem_ldr);
            CHECK(SUCCEEDED(hr), "RegisterFontFileLoader hr=0x%08lx", (unsigned long)hr);
            static const BYTE kPayload[32] = "H46-ALC-01-INMEM-FONT-PAYLOAD!!";
            IDWriteFontFile *mff = NULL;
            hr = IDWriteInMemoryFontFileLoader_CreateInMemoryFontFileReference(
                mem_ldr, fac0, kPayload, sizeof(kPayload), NULL, &mff);
            CHECK(SUCCEEDED(hr) && mff != NULL, "CreateInMemoryFontFileReference hr=0x%08lx", (unsigned long)hr);
            if (mff) {
                const void *mk = NULL;
                UINT32 mksz = 0;
                hr = IDWriteFontFile_GetReferenceKey(mff, &mk, &mksz);
                CHECK(SUCCEEDED(hr) && mk != NULL && mksz == 4 && ptr_is_guest_addr(mk),
                      "InMem FontFile::GetReferenceKey mk=%p sz=%u", mk, mksz);
                IDWriteFontFileStream *stm = NULL;
                hr = IDWriteInMemoryFontFileLoader_CreateStreamFromKey(mem_ldr, mk, mksz, &stm);
                CHECK(SUCCEEDED(hr) && stm != NULL, "InMem CreateStreamFromKey hr=0x%08lx", (unsigned long)hr);
                if (stm) {
                    const void *frag = NULL;
                    void *fctx = NULL;
                    hr = IDWriteFontFileStream_ReadFileFragment(stm, &frag, 0, sizeof(kPayload), &fctx);
                    CHECK(SUCCEEDED(hr) && frag != NULL && ptr_is_guest_addr(frag) &&
                          memcmp(frag, kPayload, sizeof(kPayload)) == 0,
                          "InMemoryFontFileStream::ReadFileFragment frag=%p hr=0x%08lx", frag, (unsigned long)hr);
                    IDWriteFontFileStream_ReleaseFileFragment(stm, fctx);
                    IDWriteFontFileStream_Release(stm);
                }
                IDWriteFontFile_Release(mff);
            }
            IDWriteFactory_UnregisterFontFileLoader(fac0, (IDWriteFontFileLoader *)mem_ldr);
            IDWriteInMemoryFontFileLoader_Release(mem_ldr);
        }
        IDWriteFactory5_Release(fac5);
    }

    /* 1c. GdiMemStream::ReadFileFragment via AddFontMemResourceEx + CreateFontFaceFromHdc */
    typedef HDC (WINAPI *PFN_CreateCompatibleDC)(HDC);
    typedef BOOL (WINAPI *PFN_DeleteDC)(HDC);
    typedef HFONT (WINAPI *PFN_CreateFontW)(int, int, int, int, int, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, LPCWSTR);
    typedef HGDIOBJ (WINAPI *PFN_SelectObject)(HDC, HGDIOBJ);
    typedef BOOL (WINAPI *PFN_DeleteObject)(HGDIOBJ);
    typedef DWORD (WINAPI *PFN_GetFontData)(HDC, DWORD, DWORD, LPVOID, DWORD);
    typedef HANDLE (WINAPI *PFN_AddFontMemResourceEx)(PVOID, DWORD, PVOID, DWORD *);
    typedef BOOL (WINAPI *PFN_RemoveFontMemResourceEx)(HANDLE);
    PFN_CreateCompatibleDC pCreateDC = (PFN_CreateCompatibleDC)GetProcAddress(gdi32, "CreateCompatibleDC");
    PFN_DeleteDC pDeleteDC = (PFN_DeleteDC)GetProcAddress(gdi32, "DeleteDC");
    PFN_CreateFontW pCreateFontW = (PFN_CreateFontW)GetProcAddress(gdi32, "CreateFontW");
    PFN_SelectObject pSelectObject = (PFN_SelectObject)GetProcAddress(gdi32, "SelectObject");
    PFN_DeleteObject pDeleteObject = (PFN_DeleteObject)GetProcAddress(gdi32, "DeleteObject");
    PFN_GetFontData pGetFontData = (PFN_GetFontData)GetProcAddress(gdi32, "GetFontData");
    PFN_AddFontMemResourceEx pAddMemFont = (PFN_AddFontMemResourceEx)GetProcAddress(gdi32, "AddFontMemResourceEx");
    PFN_RemoveFontMemResourceEx pRemMemFont = (PFN_RemoveFontMemResourceEx)GetProcAddress(gdi32, "RemoveFontMemResourceEx");

    IDWriteGdiInterop *gdi = NULL;
    hr = IDWriteFactory_GetGdiInterop(fac0, &gdi);
    if (SUCCEEDED(hr) && gdi && pCreateDC && pDeleteDC && pCreateFontW && pSelectObject &&
        pDeleteObject && pGetFontData && pAddMemFont && pRemMemFont) {
        HDC hdc = pCreateDC(NULL);
        HFONT hf_src = pCreateFontW(-16, 0, 0, 0, FW_NORMAL, 0, 0, 0, ANSI_CHARSET, 0, 0, 0, 0, L"Arial");
        HGDIOBJ oldf = (hdc && hf_src) ? pSelectObject(hdc, hf_src) : NULL;
        DWORD flen = (hdc && hf_src) ? pGetFontData(hdc, 0, 0, NULL, 0) : GDI_ERROR;
        BYTE *fbuf = (flen != GDI_ERROR && flen > 16) ? (BYTE *)malloc(flen) : NULL;
        if (fbuf && pGetFontData(hdc, 0, 0, fbuf, flen) != flen) { free(fbuf); fbuf = NULL; }
        if (oldf) pSelectObject(hdc, oldf);
        if (hf_src) pDeleteObject(hf_src);
        WCHAR mem_fam[32] = { 0 };
        HANDLE hmem = NULL;
        if (fbuf && memcmp(fbuf, "ttcf", 4) != 0) {
            WORD nt = (WORD)((fbuf[4] << 8) | fbuf[5]);
            BYTE *ntbl = NULL;
            for (WORD i = 0; i < nt && (DWORD)(12 + 16 * (i + 1)) <= flen; i++) {
                if (memcmp(fbuf + 12 + 16 * i, "name", 4) == 0) {
                    DWORD off = ((DWORD)fbuf[20 + 16 * i] << 24) | ((DWORD)fbuf[21 + 16 * i] << 16) |
                                ((DWORD)fbuf[22 + 16 * i] << 8) | fbuf[23 + 16 * i];
                    if (off + 6 <= flen) ntbl = fbuf + off;
                    break;
                }
            }
            if (ntbl) {
                static const char pat[] = "Zh46a";
                WORD cnt = (WORD)((ntbl[2] << 8) | ntbl[3]);
                WORD stroff = (WORD)((ntbl[4] << 8) | ntbl[5]);
                int fl = 0, tl = 0;
                for (WORD j = 0; j < cnt; j++) {
                    BYTE *r = ntbl + 6 + 12 * j;
                    WORD plat = (WORD)((r[0] << 8) | r[1]), nid = (WORD)((r[6] << 8) | r[7]);
                    WORD sl = (WORD)((r[8] << 8) | r[9]), so = (WORD)((r[10] << 8) | r[11]);
                    if (nid != 1 && nid != 4 && nid != 16) continue;
                    BYTE *s = ntbl + stroff + so;
                    if (plat == 1) { for (WORD k = 0; k < sl; k++) s[k] = (BYTE)pat[k % 5]; }
                    else { for (WORD k = 0; k < sl / 2; k++) { s[2 * k] = 0; s[2 * k + 1] = (BYTE)pat[k % 5]; } }
                    if (plat == 3 && nid == 1) fl = sl / 2;
                    if (plat == 3 && nid == 16) tl = sl / 2;
                }
                int mn = tl ? tl : fl;
                if (mn > 0 && mn < 32) {
                    for (int k = 0; k < mn; k++) mem_fam[k] = (WCHAR)pat[k % 5];
                    DWORD nadded = 0;
                    hmem = pAddMemFont(fbuf, flen, NULL, &nadded);
                }
            }
        }
        free(fbuf);
        if (hmem && mem_fam[0]) {
            HFONT hf_mem = pCreateFontW(-16, 0, 0, 0, FW_NORMAL, 0, 0, 0, ANSI_CHARSET, 0, 0, 0, 0, mem_fam);
            HGDIOBJ om = hf_mem ? pSelectObject(hdc, hf_mem) : NULL;
            IDWriteFontFace *mface = NULL;
            hr = hf_mem ? IDWriteGdiInterop_CreateFontFaceFromHdc(gdi, hdc, &mface) : E_FAIL;
            CHECK(SUCCEEDED(hr) && mface != NULL, "CreateFontFaceFromHdc(mem) hr=0x%08lx", (unsigned long)hr);
            if (mface) {
                UINT32 cnt = 1;
                IDWriteFontFile *ff = NULL;
                if (SUCCEEDED(IDWriteFontFace_GetFiles(mface, &cnt, &ff)) && ff) {
                    const void *gk = NULL;
                    UINT32 gksz = 0;
                    hr = IDWriteFontFile_GetReferenceKey(ff, &gk, &gksz);
                    CHECK(SUCCEEDED(hr) && gk != NULL && gksz == 4 && ptr_is_guest_addr(gk),
                          "GdiMem FontFile::GetReferenceKey gk=%p sz=%u", gk, gksz);
                    IDWriteFontFileLoader *gldr = NULL;
                    if (SUCCEEDED(IDWriteFontFile_GetLoader(ff, &gldr)) && gldr) {
                        IDWriteFontFileStream *gstm = NULL;
                        hr = IDWriteFontFileLoader_CreateStreamFromKey(gldr, gk, gksz, &gstm);
                        CHECK(SUCCEEDED(hr) && gstm != NULL, "GdiMem CreateStreamFromKey hr=0x%08lx", (unsigned long)hr);
                        if (gstm) {
                            const void *gfrag = NULL;
                            void *gctx = NULL;
                            hr = IDWriteFontFileStream_ReadFileFragment(gstm, &gfrag, 0, 16, &gctx);
                            CHECK(SUCCEEDED(hr) && gfrag != NULL && ptr_is_guest_addr(gfrag),
                                  "GdiMemStream::ReadFileFragment gfrag=%p hr=0x%08lx", gfrag, (unsigned long)hr);
                            IDWriteFontFileStream_ReleaseFileFragment(gstm, gctx);
                            IDWriteFontFileStream_Release(gstm);
                        }
                        IDWriteFontFileLoader_Release(gldr);
                    }
                    IDWriteFontFile_Release(ff);
                }
                IDWriteFontFace_Release(mface);
            }
            if (om) pSelectObject(hdc, om);
            if (hf_mem) pDeleteObject(hf_mem);
            pRemMemFont(hmem);
        }
        if (hdc) pDeleteDC(hdc);
        IDWriteGdiInterop_Release(gdi);
    }

    IDWriteFactory_Release(fac0);
}

/* =========================================================================
 * 2. H46-ALC-02: WinRT IBufferByteAccess, IMemoryBufferByteAccess, SHCore MemWinRtBuffer
 * ========================================================================= */
static const GUID IID_IBufferFactory_t          = { 0x71af914d, 0xc10f, 0x484b, { 0xbc,0x50,0x14,0xbc,0x62,0x3b,0x3a,0x27 } };
static const GUID IID_IBufferByteAccess_t       = { 0x905a0fef, 0xbc53, 0x11df, { 0x8c,0x49,0x00,0x1e,0x4f,0xc6,0x86,0xda } };
static const GUID IID_IMemoryBufferFactory_t    = { 0xfbc4dd2b, 0x245b, 0x11e4, { 0xaf,0x98,0x68,0x94,0x23,0x26,0x0c,0xf8 } };
static const GUID IID_IMemoryBufferByteAccess_t = { 0x5b0d3235, 0x4dba, 0x4d44, { 0x86,0x5e,0x8f,0x1d,0x0e,0x4f,0xd0,0x4d } };
static const GUID IID_IInputStream_t            = { 0x905a0fe2, 0xbc53, 0x11df, { 0x8c,0x49,0x00,0x1e,0x4f,0xc6,0x86,0xda } };
static const GUID IID_IRandomAccessStream_t     = { 0x905a0fe1, 0xbc53, 0x11df, { 0x8c,0x49,0x00,0x1e,0x4f,0xc6,0x86,0xda } };

typedef void *HSTRING_t;

/* Minimal completed WinRT IAsyncOperationWithProgress<IBuffer, UINT32> */
typedef struct FakeReadOp {
    void **vt;
    LONG refs;
    IUnknown *res_buf;
} FakeReadOp;
static HRESULT WINAPI fop_qi(FakeReadOp *s, REFIID iid, void **out) { (void)iid; InterlockedIncrement(&s->refs); *out = s; return S_OK; }
static ULONG WINAPI fop_ar(FakeReadOp *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI fop_rl(FakeReadOp *s)
{
    LONG r = InterlockedDecrement(&s->refs);
    if (!r) { if (s->res_buf) com_rel(s->res_buf); free(s); }
    return (ULONG)r;
}
static HRESULT WINAPI fop_noop(FakeReadOp *s) { (void)s; return S_OK; }
static HRESULT WINAPI fop_status(FakeReadOp *s, UINT32 *st) { (void)s; if (st) *st = 1 /* Completed */; return S_OK; }
static HRESULT WINAPI fop_err(FakeReadOp *s, HRESULT *e) { (void)s; if (e) *e = S_OK; return S_OK; }
static HRESULT WINAPI fop_get_res(FakeReadOp *s, void **out)
{
    if (!out) return E_POINTER;
    if (s->res_buf) ((ULONG (WINAPI *)(void *))vt_slot(s->res_buf, 1))(s->res_buf);
    *out = s->res_buf;
    return S_OK;
}
static void *g_fop_vt[12] = {
    (void *)fop_qi, (void *)fop_ar, (void *)fop_rl,
    (void *)fop_noop, (void *)fop_noop, (void *)fop_noop, /* IInspectable */
    (void *)fop_noop, (void *)fop_status, (void *)fop_err, (void *)fop_noop, /* IAsyncInfo: Id, Status, ErrorCode, Cancel */
    (void *)fop_get_res, (void *)fop_noop
};

/* Minimal guest IRandomAccessStream + IInputStream to inspect MemWinRtBuffer passed by shcore */
typedef struct FakeRas {
    void **vt_ras;
    void **vt_in;
    LONG refs;
    int saw_mem_buf;
    int mem_buf_guest_ok;
} FakeRas;

static HRESULT WINAPI fras_qi_common(FakeRas *o, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IRandomAccessStream_t)) {
        InterlockedIncrement(&o->refs);
        *out = &o->vt_ras;
        return S_OK;
    }
    if (IsEqualGUID(iid, &IID_IInputStream_t)) {
        InterlockedIncrement(&o->refs);
        *out = &o->vt_in;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static HRESULT WINAPI fras_qi(void *self, REFIID iid, void **out) { return fras_qi_common((FakeRas *)self, iid, out); }
static ULONG WINAPI fras_ar(void *self) { return (ULONG)InterlockedIncrement(&((FakeRas *)self)->refs); }
static ULONG WINAPI fras_rl(void *self) { return (ULONG)InterlockedDecrement(&((FakeRas *)self)->refs); }
static HRESULT WINAPI fin_qi(void *self, REFIID iid, void **out)
{
    FakeRas *o = (FakeRas *)((BYTE *)self - offsetof(FakeRas, vt_in));
    return fras_qi_common(o, iid, out);
}
static ULONG WINAPI fin_ar(void *self)
{
    FakeRas *o = (FakeRas *)((BYTE *)self - offsetof(FakeRas, vt_in));
    return (ULONG)InterlockedIncrement(&o->refs);
}
static ULONG WINAPI fin_rl(void *self)
{
    FakeRas *o = (FakeRas *)((BYTE *)self - offsetof(FakeRas, vt_in));
    return (ULONG)InterlockedDecrement(&o->refs);
}
static HRESULT WINAPI fin_read_async(void *self, void *buf, UINT32 count, UINT32 opts, void **op_out)
{
    FakeRas *o = (FakeRas *)((BYTE *)self - offsetof(FakeRas, vt_in));
    (void)opts;
    o->saw_mem_buf = 1;
    void *ba = NULL;
    if (SUCCEEDED(com_qi(buf, &IID_IBufferByteAccess_t, &ba)) && ba) {
        BYTE *ptr = NULL;
        HRESULT hr = ((HRESULT (WINAPI *)(void *, BYTE **))vt_slot(ba, 3))(ba, &ptr);
        if (SUCCEEDED(hr) && ptr_is_guest_addr(ptr)) {
            o->mem_buf_guest_ok = 1;
            const char msg[] = "SHCORE_MEM";
            UINT32 n = count < 10 ? count : 10;
            memcpy(ptr, msg, n);
            /* IBuffer::put_Length (slot 8) */
            ((HRESULT (WINAPI *)(void *, UINT32))vt_slot(buf, 8))(buf, n);
        }
        com_rel(ba);
    }
    FakeReadOp *op = (FakeReadOp *)calloc(1, sizeof(*op));
    op->vt = g_fop_vt;
    op->refs = 1;
    op->res_buf = (IUnknown *)buf;
    ((ULONG (WINAPI *)(void *))vt_slot(buf, 1))(buf);
    *op_out = op;
    return S_OK;
}
static HRESULT WINAPI fras_stub(void *s) { (void)s; return E_NOTIMPL; }
static void *g_fras_vt[16] = {
    (void *)fras_qi, (void *)fras_ar, (void *)fras_rl,
    (void *)fras_stub, (void *)fras_stub, (void *)fras_stub,
    (void *)fras_stub, (void *)fras_stub, (void *)fras_stub, (void *)fras_stub,
    (void *)fras_stub, (void *)fras_stub, (void *)fras_stub, (void *)fras_stub,
    (void *)fras_stub, (void *)fras_stub
};
static void *g_fin_vt[8] = {
    (void *)fin_qi, (void *)fin_ar, (void *)fin_rl,
    (void *)fras_stub, (void *)fras_stub, (void *)fras_stub,
    (void *)fin_read_async, (void *)fras_stub
};

static void test_winrt_shcore_guest_bufs(void)
{
    HMODULE combase = LoadLibraryA("combase.dll");
    HMODULE shcore = LoadLibraryA("shcore.dll");
    CHECK(combase != NULL && shcore != NULL, "LoadLibrary combase/shcore failed");
    if (!combase || !shcore) return;

    typedef HRESULT (WINAPI *PFN_Wcs)(LPCWSTR, UINT32, HSTRING_t *);
    typedef HRESULT (WINAPI *PFN_Wds)(HSTRING_t);
    typedef HRESULT (WINAPI *PFN_RoGetAF)(HSTRING_t, REFIID, void **);
    PFN_Wcs pWcs = (PFN_Wcs)GetProcAddress(combase, "WindowsCreateString");
    PFN_Wds pWds = (PFN_Wds)GetProcAddress(combase, "WindowsDeleteString");
    PFN_RoGetAF pRoGetAF = (PFN_RoGetAF)GetProcAddress(combase, "RoGetActivationFactory");
    CHECK(pWcs && pWds && pRoGetAF, "combase WinRT exports missing");
    if (!pWcs || !pWds || !pRoGetAF) return;

    /* 2a. Windows.Storage.Streams.Buffer (non-zero & zero capacity) */
    HSTRING_t cls_buf = NULL;
    pWcs(L"Windows.Storage.Streams.Buffer", 30, &cls_buf);
    void *bfac = NULL;
    HRESULT hr = pRoGetAF(cls_buf, &IID_IBufferFactory_t, &bfac);
    pWds(cls_buf);
    CHECK(SUCCEEDED(hr) && bfac != NULL, "RoGetActivationFactory(Buffer) hr=0x%08lx", (unsigned long)hr);
    if (bfac) {
        void *buf = NULL;
        /* IBufferFactory::Create is slot 6 */
        hr = ((HRESULT (WINAPI *)(void *, UINT32, void **))vt_slot(bfac, 6))(bfac, 64, &buf);
        CHECK(SUCCEEDED(hr) && buf != NULL, "BufferFactory::Create(64) hr=0x%08lx", (unsigned long)hr);
        if (buf) {
            void *ba = NULL;
            hr = com_qi(buf, &IID_IBufferByteAccess_t, &ba);
            CHECK(SUCCEEDED(hr) && ba != NULL, "QI IBufferByteAccess(64) hr=0x%08lx", (unsigned long)hr);
            if (ba) {
                BYTE *p = NULL;
                hr = ((HRESULT (WINAPI *)(void *, BYTE **))vt_slot(ba, 3))(ba, &p);
                CHECK(SUCCEEDED(hr) && ptr_is_guest_addr(p), "IBufferByteAccess::Buffer(64) p=%p", (void *)p);
                if (p) { memset(p, 0x5A, 64); CHECK(p[0] == 0x5A && p[63] == 0x5A, "Buffer(64) rw"); }
                com_rel(ba);
            }
            com_rel(buf);
        }
        /* Zero-capacity Buffer must also return a <2 GiB pointer (not &outer->dummy_) */
        void *buf0 = NULL;
        hr = ((HRESULT (WINAPI *)(void *, UINT32, void **))vt_slot(bfac, 6))(bfac, 0, &buf0);
        CHECK(SUCCEEDED(hr) && buf0 != NULL, "BufferFactory::Create(0) hr=0x%08lx", (unsigned long)hr);
        if (buf0) {
            void *ba0 = NULL;
            hr = com_qi(buf0, &IID_IBufferByteAccess_t, &ba0);
            CHECK(SUCCEEDED(hr) && ba0 != NULL, "QI IBufferByteAccess(0) hr=0x%08lx", (unsigned long)hr);
            if (ba0) {
                BYTE *p0 = NULL;
                hr = ((HRESULT (WINAPI *)(void *, BYTE **))vt_slot(ba0, 3))(ba0, &p0);
                CHECK(SUCCEEDED(hr) && p0 != NULL && ptr_is_guest_addr(p0),
                      "IBufferByteAccess::Buffer(0) p0=%p", (void *)p0);
                com_rel(ba0);
            }
            com_rel(buf0);
        }
        com_rel(bfac);
    }

    /* 2b. Windows.Foundation.MemoryBuffer -> IMemoryBufferByteAccess::GetBuffer */
    HSTRING_t cls_mb = NULL;
    pWcs(L"Windows.Foundation.MemoryBuffer", 31, &cls_mb);
    void *mbfac = NULL;
    hr = pRoGetAF(cls_mb, &IID_IMemoryBufferFactory_t, &mbfac);
    pWds(cls_mb);
    CHECK(SUCCEEDED(hr) && mbfac != NULL, "RoGetActivationFactory(MemoryBuffer) hr=0x%08lx", (unsigned long)hr);
    if (mbfac) {
        void *mb = NULL;
        hr = ((HRESULT (WINAPI *)(void *, UINT32, void **))vt_slot(mbfac, 6))(mbfac, 128, &mb);
        CHECK(SUCCEEDED(hr) && mb != NULL, "MemoryBufferFactory::Create(128) hr=0x%08lx", (unsigned long)hr);
        if (mb) {
            void *ref = NULL;
            /* IMemoryBuffer::CreateReference is slot 6 */
            hr = ((HRESULT (WINAPI *)(void *, void **))vt_slot(mb, 6))(mb, &ref);
            CHECK(SUCCEEDED(hr) && ref != NULL, "MemoryBuffer::CreateReference hr=0x%08lx", (unsigned long)hr);
            if (ref) {
                void *mba = NULL;
                hr = com_qi(ref, &IID_IMemoryBufferByteAccess_t, &mba);
                CHECK(SUCCEEDED(hr) && mba != NULL, "QI IMemoryBufferByteAccess hr=0x%08lx", (unsigned long)hr);
                if (mba) {
                    BYTE *mp = NULL;
                    UINT32 mcap = 0;
                    hr = ((HRESULT (WINAPI *)(void *, BYTE **, UINT32 *))vt_slot(mba, 3))(mba, &mp, &mcap);
                    CHECK(SUCCEEDED(hr) && mcap == 128 && ptr_is_guest_addr(mp),
                          "IMemoryBufferByteAccess::GetBuffer mp=%p cap=%u", (void *)mp, mcap);
                    if (mp) { memset(mp, 0x3C, 128); CHECK(mp[0] == 0x3C && mp[127] == 0x3C, "MemoryBuffer rw"); }
                    com_rel(mba);
                }
                com_rel(ref);
            }
            com_rel(mb);
        }
        com_rel(mbfac);
    }

    /* 2c. SHCore MemWinRtBuffer via CreateStreamOverRandomAccessStream */
    typedef HRESULT (WINAPI *PFN_StmOverRas)(IUnknown *, REFIID, void **);
    PFN_StmOverRas pStmOverRas = (PFN_StmOverRas)GetProcAddress(shcore, "CreateStreamOverRandomAccessStream");
    CHECK(pStmOverRas != NULL, "CreateStreamOverRandomAccessStream missing");
    if (pStmOverRas) {
        FakeRas gras = { g_fras_vt, g_fin_vt, 1, 0, 0 };
        IStream *stm = NULL;
        hr = pStmOverRas((IUnknown *)&gras.vt_ras, &IID_IStream, (void **)&stm);
        CHECK(SUCCEEDED(hr) && stm != NULL, "CreateStreamOverRandomAccessStream hr=0x%08lx", (unsigned long)hr);
        if (stm) {
            char out[16] = { 0 };
            ULONG got = 0;
            hr = IStream_Read(stm, out, 10, &got);
            CHECK(SUCCEEDED(hr) && got == 10 && memcmp(out, "SHCORE_MEM", 10) == 0,
                  "SHCore MemWinRtBuffer Read hr=0x%08lx got=%lu", (unsigned long)hr, (unsigned long)got);
            CHECK(gras.saw_mem_buf && gras.mem_buf_guest_ok,
                  "SHCore MemWinRtBuffer::Buffer not <2 GiB guest addr");
            IStream_Release(stm);
        }
    }
}

/* =========================================================================
 * 3. H46-ALC-03: DCompEffectObj & DCompSerBlob GetBufferPointer
 * ========================================================================= */
static void test_dcomp_effect_blobs(void)
{
    HMODULE dc = LoadLibraryA("dcomp.dll");
    CHECK(dc != NULL, "LoadLibrary(dcomp.dll) failed");
    if (!dc) return;

    typedef HRESULT (WINAPI *PFN_Eff)(void *, void **);
    PFN_Eff pCreate = (PFN_Eff)GetProcAddress(dc, "CreateEffectDescription");
    PFN_Eff pSer    = (PFN_Eff)GetProcAddress(dc, "SerializeEffectDescription");
    PFN_Eff pDeser  = (PFN_Eff)GetProcAddress(dc, "DeserializeEffectDescription");
    CHECK(pCreate && pSer && pDeser, "dcomp effect exports missing");
    if (!pCreate || !pSer || !pDeser) return;

    void *eff = NULL, *ser = NULL, *eff2 = NULL;
    HRESULT hr = pCreate(NULL, &eff);
    CHECK(SUCCEEDED(hr) && eff != NULL, "CreateEffectDescription hr=0x%08lx", (unsigned long)hr);
    if (eff) {
        void *p = ((void *(WINAPI *)(void *))vt_slot(eff, 3))(eff);
        SIZE_T sz = ((SIZE_T (WINAPI *)(void *))vt_slot(eff, 4))(eff);
        CHECK(ptr_is_guest_addr(p) && sz > 0, "DCompEffectObj::GetBufferPointer p=%p sz=%u", p, (unsigned)sz);

        hr = pSer(eff, &ser);
        CHECK(SUCCEEDED(hr) && ser != NULL, "SerializeEffectDescription hr=0x%08lx", (unsigned long)hr);
        if (ser) {
            void *sp = ((void *(WINAPI *)(void *))vt_slot(ser, 3))(ser);
            SIZE_T ssz = ((SIZE_T (WINAPI *)(void *))vt_slot(ser, 4))(ser);
            CHECK(ptr_is_guest_addr(sp) && ssz >= 24, "DCompSerBlob::GetBufferPointer sp=%p sz=%u", sp, (unsigned)ssz);

            hr = pDeser(ser, &eff2);
            CHECK(SUCCEEDED(hr) && eff2 != NULL, "DeserializeEffectDescription hr=0x%08lx", (unsigned long)hr);
            if (eff2) {
                void *dp = ((void *(WINAPI *)(void *))vt_slot(eff2, 3))(eff2);
                SIZE_T dsz = ((SIZE_T (WINAPI *)(void *))vt_slot(eff2, 4))(eff2);
                CHECK(ptr_is_guest_addr(dp) && dsz == sz && memcmp(dp, p, sz) == 0,
                      "Deserialized DCompEffectObj dp=%p sz=%u", dp, (unsigned)dsz);
                com_rel(eff2);
            }
            com_rel(ser);
        }
        com_rel(eff);
    }
}

/* =========================================================================
 * 4. H46-ALC-04 (D2D1 VertexBufferImpl::Map) & H46-ALC-10 (D2D1_MAPPED_RECT + SwapDesc padding)
 * ========================================================================= */
static const GUID IID_ID2D1Factory1_t        = { 0xbb12d362, 0xdaee, 0x4b9a, { 0xaa,0x1d,0x14,0xba,0x40,0x1c,0xfa,0x1f } };
static const GUID IID_ID3D11Device_t         = { 0xdb6f6ddb, 0xac77, 0x4e88, { 0x82,0x53,0x81,0x9d,0xf9,0xbb,0xf1,0x40 } };
static const GUID IID_ID3D11Device1_t        = { 0xa04bfb29, 0x08ef, 0x43d6, { 0xa4,0x9c,0xa9,0xbd,0xbd,0xcb,0xe6,0x86 } };
static const GUID IID_ID3D11DeviceContext1_t = { 0xbb2c6faa, 0xb5fb, 0x4082, { 0x8e,0x6b,0x38,0x8b,0x8c,0xfa,0x90,0xe1 } };
static const GUID IID_ID3D11Texture2D_t      = { 0x6f15aaf2, 0xd208, 0x4e89, { 0x9a,0xb4,0x48,0x95,0x35,0xd3,0x4f,0x9c } };
static const GUID IID_IDXGISurface_t         = { 0xcafcb56c, 0x6ac3, 0x4889, { 0xbf,0x47,0x9e,0x23,0xbb,0xd2,0x60,0xec } };
static const GUID IID_IDXGIDevice_t          = { 0x54ec77fa, 0x1377, 0x44e6, { 0x8c,0x32,0x88,0xfd,0x5f,0x44,0xc8,0x4c } };
static const GUID CLSID_H46TestEffect        = { 0x46461440, 0x1440, 0x4446, { 0x80,0x46,0x01,0x02,0x03,0x04,0x05,0x06 } };

typedef struct { UINT w, h, mips, array, fmt, cs, qs, usage, bind, cpu, misc; } MockTexDesc;
typedef struct { void *pData; UINT RowPitch; UINT DepthPitch; } MockMapped;
typedef struct MockD3D {
    void **vt;
    LONG refs;
    int kind;
    struct MockD3D *dev;
    MockTexDesc td;
    BYTE *pixels;
} MockD3D;

static void *g_mdev_vt[64];
static void *g_mctx_vt[140];
static void *g_mtex_vt[16];
static BYTE g_mock_map_pixels[16 * 16 * 4];

static MockD3D *md3d_new(void **vt, int kind, MockD3D *dev)
{
    MockD3D *o = (MockD3D *)calloc(1, sizeof(*o));
    o->vt = vt; o->refs = 1; o->kind = kind; o->dev = dev;
    return o;
}
static ULONG WINAPI md3d_ar(MockD3D *o) { return (ULONG)InterlockedIncrement(&o->refs); }
static ULONG WINAPI md3d_rl(MockD3D *o)
{
    LONG r = InterlockedDecrement(&o->refs);
    if (!r) { free(o->pixels); free(o); }
    return (ULONG)r;
}
static HRESULT WINAPI md3d_qi(MockD3D *o, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualGUID(iid, &IID_IUnknown) ||
        (o->kind == 1 && (IsEqualGUID(iid, &IID_ID3D11Device_t) || IsEqualGUID(iid, &IID_ID3D11Device1_t) || IsEqualGUID(iid, &IID_IDXGIDevice_t))) ||
        (o->kind == 2 && IsEqualGUID(iid, &IID_ID3D11DeviceContext1_t)) ||
        (o->kind == 3 && (IsEqualGUID(iid, &IID_ID3D11Texture2D_t) || IsEqualGUID(iid, &IID_IDXGISurface_t)))) {
        InterlockedIncrement(&o->refs);
        *out = o;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static HRESULT WINAPI md3d_create_tex2d(MockD3D *dev, const MockTexDesc *td, const void *init, void **out)
{
    (void)init;
    MockD3D *t = md3d_new(g_mtex_vt, 3, dev);
    if (td) t->td = *td;
    *out = t;
    return S_OK;
}
static void WINAPI md3d_tex_get_desc(MockD3D *t, MockTexDesc *out) { if (out) *out = t->td; }
static void WINAPI md3d_tex_get_dev(MockD3D *t, void **out) { if (t->dev) md3d_ar(t->dev); *out = t->dev; }
static UINT WINAPI md3d_fl(MockD3D *d) { (void)d; return 0xb000u; }
static HRESULT WINAPI md3d_removed(MockD3D *d) { (void)d; return S_OK; }
static void WINAPI md3d_imm_ctx(MockD3D *dev, void **out) { *out = md3d_new(g_mctx_vt, 2, dev); }
static HRESULT WINAPI md3d_create_view(MockD3D *dev, void *r, const void *d, void **out) { (void)r; (void)d; *out = md3d_new(g_mtex_vt, 4, dev); return S_OK; }
static HRESULT WINAPI md3d_create_shader(MockD3D *dev, const void *c, SIZE_T n, void *cl, void **out) { (void)c; (void)n; (void)cl; *out = md3d_new(g_mtex_vt, 4, dev); return S_OK; }
static HRESULT WINAPI md3d_create_state(MockD3D *dev, const void *a, void **out) { (void)a; *out = md3d_new(g_mtex_vt, 4, dev); return S_OK; }
static HRESULT WINAPI md3d_create_ctx_state(MockD3D *dev, UINT a, const UINT *b, UINT c, UINT d, const GUID *e, UINT *f, void **out)
{
    (void)a; (void)b; (void)c; (void)d; (void)e;
    if (f) *f = 0xb000u;
    *out = md3d_new(g_mtex_vt, 4, dev);
    return S_OK;
}
static HRESULT WINAPI md3d_ctx_map(MockD3D *ctx, MockD3D *res, UINT sub, UINT mt, UINT fl, MockMapped *mp)
{
    (void)ctx; (void)res; (void)sub; (void)mt; (void)fl;
    mp->pData = g_mock_map_pixels;
    mp->RowPitch = 64;
    mp->DepthPitch = sizeof(g_mock_map_pixels);
    return S_OK;
}
static void WINAPI md3d_ctx_unmap(MockD3D *ctx, MockD3D *res, UINT sub) { (void)ctx; (void)res; (void)sub; }
static void WINAPI md3d_ctx_swap(MockD3D *ctx, void *a, void **prev) { (void)ctx; (void)a; if (prev) *prev = NULL; }
static void WINAPI md3d_ctx_noop(void *a) { (void)a; }

static void init_mock_d3d_vtbls(void)
{
    g_mtex_vt[0] = (void *)md3d_qi;
    g_mtex_vt[1] = (void *)md3d_ar;
    g_mtex_vt[2] = (void *)md3d_rl;
    g_mtex_vt[3] = (void *)md3d_tex_get_dev;
    g_mtex_vt[10] = (void *)md3d_tex_get_desc;

    g_mdev_vt[0] = (void *)md3d_qi;
    g_mdev_vt[1] = (void *)md3d_ar;
    g_mdev_vt[2] = (void *)md3d_rl;
    g_mdev_vt[3] = (void *)md3d_create_view;
    g_mdev_vt[5] = (void *)md3d_create_tex2d;
    g_mdev_vt[7] = (void *)md3d_create_view;
    g_mdev_vt[9] = (void *)md3d_create_view;
    g_mdev_vt[12] = (void *)md3d_create_shader;
    g_mdev_vt[15] = (void *)md3d_create_shader;
    g_mdev_vt[20] = (void *)md3d_create_state;
    g_mdev_vt[22] = (void *)md3d_create_state;
    g_mdev_vt[23] = (void *)md3d_create_state;
    g_mdev_vt[37] = (void *)md3d_fl;
    g_mdev_vt[39] = (void *)md3d_removed;
    g_mdev_vt[40] = (void *)md3d_imm_ctx;
    g_mdev_vt[47] = (void *)md3d_create_ctx_state;

    g_mctx_vt[0] = (void *)md3d_qi;
    g_mctx_vt[1] = (void *)md3d_ar;
    g_mctx_vt[2] = (void *)md3d_rl;
    g_mctx_vt[14] = (void *)md3d_ctx_map;
    g_mctx_vt[15] = (void *)md3d_ctx_unmap;
    g_mctx_vt[111] = (void *)md3d_ctx_noop;
    g_mctx_vt[131] = (void *)md3d_ctx_swap;
}

/* Custom D2D1 effect to test VertexBufferImpl::Map */
typedef struct { UINT32 inputCount, usage; const BYTE *data; UINT32 byteWidth; } D2D_VB_PROPS;
typedef struct { void **vt; LONG refs; } H46Fx;
static int g_vb_tested = 0;

static HRESULT WINAPI h46fx_qi(H46Fx *s, REFIID iid, void **o) { (void)iid; InterlockedIncrement(&s->refs); *o = s; return S_OK; }
static ULONG WINAPI h46fx_ar(H46Fx *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI h46fx_rl(H46Fx *s) { LONG r = InterlockedDecrement(&s->refs); if (!r) free(s); return (ULONG)r; }
static HRESULT WINAPI h46fx_init(H46Fx *s, void *ectx, void *graph)
{
    (void)s; (void)graph;
    static const BYTE kInit[16] = { 1,2,3,4, 5,6,7,8, 9,10,11,12, 13,14,15,16 };
    D2D_VB_PROPS vp = { 1, 0, kInit, sizeof(kInit) };
    IUnknown *vb = NULL;
    typedef HRESULT (WINAPI *PFN_CreateVB)(void *, const D2D_VB_PROPS *, const GUID *, const void *, IUnknown **);
    HRESULT hr = ((PFN_CreateVB)vt_slot(ectx, 17))(ectx, &vp, NULL, NULL, &vb);
    CHECK(SUCCEEDED(hr) && vb != NULL, "CreateVertexBuffer hr=0x%08lx", (unsigned long)hr);
    if (vb) {
        BYTE *ptr = NULL;
        hr = ((HRESULT (WINAPI *)(void *, BYTE **, UINT32))vt_slot(vb, 3))(vb, &ptr, sizeof(kInit));
        CHECK(SUCCEEDED(hr) && ptr_is_guest_addr(ptr) && memcmp(ptr, kInit, sizeof(kInit)) == 0,
              "VertexBufferImpl::Map ptr=%p hr=0x%08lx", (void *)ptr, (unsigned long)hr);
        if (ptr) {
            ptr[0] = 0xEE;
            ((HRESULT (WINAPI *)(void *))vt_slot(vb, 4))(vb);
            BYTE *ptr2 = NULL;
            hr = ((HRESULT (WINAPI *)(void *, BYTE **, UINT32))vt_slot(vb, 3))(vb, &ptr2, sizeof(kInit));
            CHECK(SUCCEEDED(hr) && ptr2 == ptr && ptr2[0] == 0xEE, "VertexBufferImpl::Map persistence");
            ((HRESULT (WINAPI *)(void *))vt_slot(vb, 4))(vb);
        }
        IUnknown_Release(vb);
        g_vb_tested = 1;
    }
    return S_OK;
}
static HRESULT WINAPI h46fx_prep(H46Fx *s, UINT32 t) { (void)s; (void)t; return S_OK; }
static HRESULT WINAPI h46fx_setg(H46Fx *s, void *g) { (void)s; (void)g; return S_OK; }
static void *g_h46fx_vt[6] = {
    (void *)h46fx_qi, (void *)h46fx_ar, (void *)h46fx_rl,
    (void *)h46fx_init, (void *)h46fx_prep, (void *)h46fx_setg
};
static HRESULT WINAPI h46fx_factory(IUnknown **out)
{
    H46Fx *fx = (H46Fx *)calloc(1, sizeof(*fx));
    if (!fx) return E_OUTOFMEMORY;
    fx->vt = g_h46fx_vt; fx->refs = 1;
    *out = (IUnknown *)fx;
    return S_OK;
}

static void test_d2d1_and_swapchain_padding(void)
{
    init_mock_d3d_vtbls();
    MockD3D *mock_dev = md3d_new(g_mdev_vt, 1, NULL);
    mock_dev->dev = mock_dev;

    /* 4a. D2D1 VertexBufferImpl::Map (H46-ALC-04) + Bitmap::Map padding (H46-ALC-10) */
    HMODULE d2d = LoadLibraryA("d2d1.dll");
    CHECK(d2d != NULL, "LoadLibrary(d2d1.dll) failed");
    if (d2d) {
        typedef HRESULT (WINAPI *PFN_D2D1CreateFactory)(UINT32, REFIID, const void *, void **);
        PFN_D2D1CreateFactory pCF = (PFN_D2D1CreateFactory)GetProcAddress(d2d, "D2D1CreateFactory");
        void *fac = NULL;
        HRESULT hr = pCF ? pCF(0, &IID_ID2D1Factory1_t, NULL, &fac) : E_FAIL;
        CHECK(SUCCEEDED(hr) && fac != NULL, "D2D1CreateFactory hr=0x%08lx", (unsigned long)hr);
        if (fac) {
            static const WCHAR kXml[] =
                L"<?xml version='1.0'?><Effect><Property name='DisplayName' type='string' value='H46'/>"
                L"<Property name='Author' type='string' value='T'/><Property name='Category' type='string' value='T'/>"
                L"<Property name='Description' type='string' value='T'/><Inputs><Input name='Source'/></Inputs></Effect>";
            /* ID2D1Factory1::RegisterEffectFromString is slot 23 */
            typedef HRESULT (WINAPI *PFN_RegFx)(void *, REFIID, LPCWSTR, const void *, UINT32, HRESULT (WINAPI *)(IUnknown **));
            hr = ((PFN_RegFx)vt_slot(fac, 23))(fac, &CLSID_H46TestEffect, kXml, NULL, 0, h46fx_factory);
            CHECK(SUCCEEDED(hr), "RegisterEffectFromString hr=0x%08lx", (unsigned long)hr);

            void *dev = NULL;
            hr = ((HRESULT (WINAPI *)(void *, void *, void **))vt_slot(fac, 17))(fac, mock_dev, &dev);
            CHECK(SUCCEEDED(hr) && dev != NULL, "D2D1 CreateDevice hr=0x%08lx", (unsigned long)hr);
            if (dev) {
                void *dc = NULL;
                hr = ((HRESULT (WINAPI *)(void *, UINT32, void **))vt_slot(dev, 4))(dev, 0, &dc);
                CHECK(SUCCEEDED(hr) && dc != NULL, "CreateDeviceContext hr=0x%08lx", (unsigned long)hr);
                if (dc) {
                    /* Trigger custom effect Initialize -> VertexBufferImpl::Map (slot 63 = CreateEffect) */
                    void *fx = NULL;
                    hr = ((HRESULT (WINAPI *)(void *, REFIID, void **))vt_slot(dc, 63))(dc, &CLSID_H46TestEffect, &fx);
                    CHECK(SUCCEEDED(hr) && fx != NULL && g_vb_tested,
                          "CreateEffect/VertexBufferImpl::Map hr=0x%08lx tested=%d", (unsigned long)hr, g_vb_tested);
                    if (fx) com_rel(fx);

                    /* H46-ALC-10: Bitmap::Map D2D1_MAPPED_RECT zeroed padding */
                    typedef struct { UINT32 format, alphaMode; } D2D_PF;
                    typedef struct { UINT32 width, height; } D2D_SZ;
                    typedef struct { D2D_PF pf; float dx, dy; UINT32 opts; void *cc; } D2D_BP1;
                    typedef struct { UINT32 pitch; BYTE *bits; } D2D_MR;
                    D2D_BP1 cpu_p = { { 87, 1 }, 96.f, 96.f, 2u | 4u /* CANNOT_DRAW | CPU_READ */, NULL };
                    D2D_SZ sz = { 16, 16 };
                    void *bmp = NULL;
                    hr = ((HRESULT (WINAPI *)(void *, D2D_SZ, const void *, UINT32, const D2D_BP1 *, void **))vt_slot(dc, 57))(
                        dc, sz, NULL, 0, &cpu_p, &bmp);
                    CHECK(SUCCEEDED(hr) && bmp != NULL, "CreateBitmap1(cpu) hr=0x%08lx", (unsigned long)hr);
                    if (bmp) {
                        D2D_MR mr;
                        memset(&mr, 0xCC, sizeof(mr));
                        hr = ((HRESULT (WINAPI *)(void *, UINT32, D2D_MR *))vt_slot(bmp, 14))(bmp, 1, &mr);
                        CHECK(SUCCEEDED(hr) && mr.pitch == 64 && mr.bits == g_mock_map_pixels,
                              "Bitmap::Map hr=0x%08lx pitch=%u bits=%p", (unsigned long)hr, mr.pitch, (void *)mr.bits);
#ifdef _WIN64
                        {
                            const BYTE *raw = (const BYTE *)&mr;
                            CHECK(sizeof(D2D_MR) == 16 && raw[4] == 0 && raw[5] == 0 && raw[6] == 0 && raw[7] == 0,
                                  "D2D1_MAPPED_RECT x64 padding leaked: %02x %02x %02x %02x",
                                  raw[4], raw[5], raw[6], raw[7]);
                        }
#endif
                        ((HRESULT (WINAPI *)(void *))vt_slot(bmp, 15))(bmp);
                        com_rel(bmp);
                    }
                    com_rel(dc);
                }
                com_rel(dev);
            }
            com_rel(fac);
        }
    }

    /* 4b. H46-ALC-10: DComp SwapChain::GetDesc (DXGI_SWAP_CHAIN_DESC) zeroed padding */
    HMODULE dxgi = LoadLibraryA("dxgi.dll");
    if (dxgi) {
        typedef HRESULT (WINAPI *PFN_CreateDXGIFactory2)(UINT, REFIID, void **);
        PFN_CreateDXGIFactory2 pFac2 = (PFN_CreateDXGIFactory2)GetProcAddress(dxgi, "CreateDXGIFactory2");
        IDXGIFactory2 *fac2 = NULL;
        HRESULT hr = pFac2 ? pFac2(0, &IID_IDXGIFactory2, (void **)&fac2) : E_FAIL;
        CHECK(SUCCEEDED(hr) && fac2 != NULL, "CreateDXGIFactory2 hr=0x%08lx", (unsigned long)hr);
        if (fac2) {
            DXGI_SWAP_CHAIN_DESC1 scd1;
            memset(&scd1, 0, sizeof(scd1));
            scd1.Width = 64; scd1.Height = 64;
            scd1.Format = DXGI_FORMAT_B8G8R8A8_UNORM;
            scd1.SampleDesc.Count = 1;
            scd1.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
            scd1.BufferCount = 2;
            scd1.Scaling = DXGI_SCALING_STRETCH;
            scd1.SwapEffect = DXGI_SWAP_EFFECT_FLIP_SEQUENTIAL;
            scd1.AlphaMode = DXGI_ALPHA_MODE_PREMULTIPLIED;
            IDXGISwapChain1 *sc = NULL;
            hr = IDXGIFactory2_CreateSwapChainForComposition(fac2, (IUnknown *)mock_dev, &scd1, NULL, &sc);
            CHECK(SUCCEEDED(hr) && sc != NULL, "CreateSwapChainForComposition hr=0x%08lx", (unsigned long)hr);
            if (sc) {
                DXGI_SWAP_CHAIN_DESC sd;
                memset(&sd, 0xCC, sizeof(sd));
                hr = IDXGISwapChain1_GetDesc(sc, &sd);
                CHECK(SUCCEEDED(hr) && sd.BufferDesc.Width == 64 && sd.BufferDesc.Height == 64 && sd.Windowed == TRUE,
                      "SwapChain::GetDesc hr=0x%08lx", (unsigned long)hr);
#ifdef _WIN64
                {
                    const BYTE *raw = (const BYTE *)&sd;
                    CHECK(sizeof(DXGI_SWAP_CHAIN_DESC) == 72 &&
                          raw[44] == 0 && raw[45] == 0 && raw[46] == 0 && raw[47] == 0 &&
                          raw[68] == 0 && raw[69] == 0 && raw[70] == 0 && raw[71] == 0,
                          "SwapDesc x64 padding leaked: [44..47]=%02x%02x%02x%02x [68..71]=%02x%02x%02x%02x",
                          raw[44], raw[45], raw[46], raw[47], raw[68], raw[69], raw[70], raw[71]);
                }
#endif
                IDXGISwapChain1_Release(sc);
            }
            IDXGIFactory2_Release(fac2);
        }
    }

    com_rel(mock_dev);
}

/* =========================================================================
 * 5. H46-ALC-05: D3DCompiler std_include (D3D_COMPILE_STANDARD_FILE_INCLUDE)
 * ========================================================================= */
static void test_d3dcompiler_std_include(void)
{
    HMODULE d3dc = LoadLibraryA("d3dcompiler_47.dll");
    CHECK(d3dc != NULL, "LoadLibrary(d3dcompiler_47.dll) failed");
    if (!d3dc) return;

    typedef HRESULT (WINAPI *PFN_D3DPreprocess)(const void *, SIZE_T, LPCSTR, const void *, void *, void **, void **);
    PFN_D3DPreprocess pPre = (PFN_D3DPreprocess)GetProcAddress(d3dc, "D3DPreprocess");
    CHECK(pPre != NULL, "D3DPreprocess missing");
    if (!pPre) return;

    char dir[MAX_PATH], inc_path[MAX_PATH], nest_path[MAX_PATH], main_path[MAX_PATH];
    DWORD n = GetTempPathA(sizeof(dir), dir);
    CHECK(n > 0 && n < sizeof(dir) - 64, "GetTempPathA failed");
    if (!n) return;

    DWORD pid = GetCurrentProcessId();
    snprintf(inc_path, sizeof(inc_path), "%sh46_inc_%lu.hlsl", dir, (unsigned long)pid);
    snprintf(nest_path, sizeof(nest_path), "%sh46_nest_%lu.hlsl", dir, (unsigned long)pid);
    snprintf(main_path, sizeof(main_path), "%sh46_main_%lu.hlsl", dir, (unsigned long)pid);

    char inc_src[256];
    int ilen = snprintf(inc_src, sizeof(inc_src), "#include \"h46_nest_%lu.hlsl\"\n", (unsigned long)pid);
    const char nest_src[] = "#define H46_COLOR float4(0.25, 0.5, 0.75, 1.0)\n";
    HANDLE h1 = CreateFileA(inc_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h1 != INVALID_HANDLE_VALUE) { DWORD w = 0; WriteFile(h1, inc_src, (DWORD)ilen, &w, NULL); CloseHandle(h1); }
    HANDLE h2 = CreateFileA(nest_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h2 != INVALID_HANDLE_VALUE) { DWORD w = 0; WriteFile(h2, nest_src, (DWORD)(sizeof(nest_src) - 1), &w, NULL); CloseHandle(h2); }

    char main_src[512];
    int mlen = snprintf(main_src, sizeof(main_src),
        "#include \"h46_inc_%lu.hlsl\"\n"
        "float4 main() : SV_TARGET { return H46_COLOR; }\n",
        (unsigned long)pid);

    void *out_blob = NULL, *err_blob = NULL;
    HRESULT hr = pPre(main_src, (SIZE_T)mlen, main_path, NULL, (void *)(uintptr_t)1 /* D3D_COMPILE_STANDARD_FILE_INCLUDE */,
                      &out_blob, &err_blob);
    CHECK(SUCCEEDED(hr) && out_blob != NULL, "D3DPreprocess(STANDARD_INCLUDE) hr=0x%08lx", (unsigned long)hr);
    if (out_blob) {
        const char *txt = (const char *)((void *(WINAPI *)(void *))vt_slot(out_blob, 3))(out_blob);
        SIZE_T sz = ((SIZE_T (WINAPI *)(void *))vt_slot(out_blob, 4))(out_blob);
        CHECK(ptr_is_guest_addr(txt) && sz > 0 && strstr(txt, "0.25") != NULL,
              "D3DPreprocess output blob txt=%p sz=%u", (const void *)txt, (unsigned)sz);
        com_rel(out_blob);
    }
    if (err_blob) com_rel(err_blob);

    DeleteFileA(inc_path);
    DeleteFileA(nest_path);
}

/* =========================================================================
 * 6. H46-ALC-06: WebServices WsGetErrorString (<2 GiB + pointer stability)
 * ========================================================================= */
typedef struct { ULONG length; WCHAR *chars; } WS_STR_t;

static void test_webservices_error_strings(void)
{
    HMODULE ws = LoadLibraryA("webservices.dll");
    CHECK(ws != NULL, "LoadLibrary(webservices.dll) failed");
    if (!ws) return;

    typedef HRESULT (WINAPI *PFN_WsCreateError)(const void *, ULONG, void **);
    typedef void    (WINAPI *PFN_WsFreeError)(void *);
    typedef HRESULT (WINAPI *PFN_WsResetError)(void *);
    typedef HRESULT (WINAPI *PFN_WsCopyError)(void *, void *);
    typedef HRESULT (WINAPI *PFN_WsAddErrorString)(void *, const WS_STR_t *);
    typedef HRESULT (WINAPI *PFN_WsGetErrorString)(void *, ULONG, WS_STR_t *);

    PFN_WsCreateError    pCreate = (PFN_WsCreateError)GetProcAddress(ws, "WsCreateError");
    PFN_WsFreeError      pFree   = (PFN_WsFreeError)GetProcAddress(ws, "WsFreeError");
    PFN_WsResetError     pReset  = (PFN_WsResetError)GetProcAddress(ws, "WsResetError");
    PFN_WsCopyError      pCopy   = (PFN_WsCopyError)GetProcAddress(ws, "WsCopyError");
    PFN_WsAddErrorString pAdd    = (PFN_WsAddErrorString)GetProcAddress(ws, "WsAddErrorString");
    PFN_WsGetErrorString pGet    = (PFN_WsGetErrorString)GetProcAddress(ws, "WsGetErrorString");
    CHECK(pCreate && pFree && pReset && pCopy && pAdd && pGet, "webservices error exports missing");
    if (!pCreate || !pFree || !pReset || !pCopy || !pAdd || !pGet) return;

    void *err = NULL, *err2 = NULL;
    CHECK(SUCCEEDED(pCreate(NULL, 0, &err)) && err != NULL, "WsCreateError(1)");
    CHECK(SUCCEEDED(pCreate(NULL, 0, &err2)) && err2 != NULL, "WsCreateError(2)");
    if (!err || !err2) { if (err) pFree(err); if (err2) pFree(err2); return; }

    WCHAR s0_txt[] = L"err-zero";
    WS_STR_t in0 = { 8, s0_txt };
    CHECK(pAdd(err, &in0) == S_OK, "WsAddErrorString(0)");

    WS_STR_t got0 = { 0, NULL };
    CHECK(pGet(err, 0, &got0) == S_OK && got0.length == 8 && ptr_is_guest_addr(got0.chars) &&
          wcsncmp(got0.chars, L"err-zero", 8) == 0 && got0.chars[8] == 0,
          "WsGetErrorString(0) ptr=%p len=%lu", (void *)got0.chars, (unsigned long)got0.length);

    /* Add 64 more strings + 1 empty string; got0.chars must remain stable and <2 GiB */
    for (int i = 0; i < 64; i++) {
        WCHAR buf[32];
        int len = swprintf(buf, 32, L"extra-%03d", i);
        WS_STR_t ins = { (ULONG)len, buf };
        CHECK(pAdd(err, &ins) == S_OK, "WsAddErrorString(%d)", i);
    }
    WCHAR empty_w[] = L"";
    WS_STR_t in_empty = { 0, empty_w };
    CHECK(pAdd(err, &in_empty) == S_OK, "WsAddErrorString(empty)");

    WS_STR_t got_empty = { 99, NULL };
    CHECK(pGet(err, 0, &got_empty) == S_OK && got_empty.length == 0 &&
          ptr_is_guest_addr(got_empty.chars) && got_empty.chars[0] == 0,
          "WsGetErrorString(empty) ptr=%p", (void *)got_empty.chars);

    WS_STR_t got0_after = { 0, NULL };
    CHECK(pGet(err, 65, &got0_after) == S_OK && got0_after.chars == got0.chars &&
          wcsncmp(got0.chars, L"err-zero", 8) == 0,
          "WsGetErrorString stability: before=%p after=%p", (void *)got0.chars, (void *)got0_after.chars);

    /* WsCopyError deep-copies into independent <2 GiB buffers */
    CHECK(pCopy(err, err2) == S_OK, "WsCopyError");
    WS_STR_t got_copy = { 0, NULL };
    CHECK(pGet(err2, 65, &got_copy) == S_OK && got_copy.length == 8 &&
          ptr_is_guest_addr(got_copy.chars) && got_copy.chars != got0.chars &&
          wcsncmp(got_copy.chars, L"err-zero", 8) == 0,
          "WsCopyError target ptr=%p src=%p", (void *)got_copy.chars, (void *)got0.chars);

    CHECK(pReset(err) == S_OK, "WsResetError");
    /* Target still valid after source reset & free */
    pFree(err);
    CHECK(wcsncmp(got_copy.chars, L"err-zero", 8) == 0, "WsCopyError lifetime after source free");
    pFree(err2);
}

int main(void)
{
    HMODULE ole = LoadLibraryA("ole32.dll");
    if (ole) {
        typedef HRESULT (WINAPI *PFN_CoInitEx)(void *, DWORD);
        PFN_CoInitEx pCoInit = (PFN_CoInitEx)GetProcAddress(ole, "CoInitializeEx");
        if (pCoInit) pCoInit(NULL, COINIT_MULTITHREADED);
    }

    test_dwrite_guest_bufs();
    test_winrt_shcore_guest_bufs();
    test_dcomp_effect_blobs();
    test_d2d1_and_swapchain_padding();
    test_d3dcompiler_std_include();
    test_webservices_error_strings();

    if (ole) {
        typedef void (WINAPI *PFN_CoUninit)(void);
        PFN_CoUninit pCoUninit = (PFN_CoUninit)GetProcAddress(ole, "CoUninitialize");
        if (pCoUninit) pCoUninit();
    }

    if (g_fails) {
        fprintf(stderr, "TEST_H46_P1_ALC_I386_A_1440 FAILED (%d/%d checks failed)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H46_P1_ALC_I386_A_1440 OK (%d checks)\n", g_checks);
    return 0;
}
