/*
 * Dual-arch regression test for Bug Hunt 32 P2 Artificial Caps & Long-Path (RH-2)
 * wave w1440-h32-caps-paths:
 *  1. p4_tail_w4.cpp (wiaservc.dll): WIA >16 MiB dev-spec/prop/WriteMultiple & >64 MiB downsample/file/stream transfers
 *  2. mapi32.cpp: >16 MiB HrSzFromEntryID/HrEntryIDFromSz/WrapStoreEntryID, >1 MiB HrComposeEID/ScCreateConversationIndex/TNEF
 *  3. prntvpt.cpp: >8 MiB PrintTicket XML across ConvertPrintTicketToDevModeThunk2/GetPrintCapabilitiesThunk2/MergeAndValidatePrintTicketThunk2
 *  4. powrprof.cpp: >16 MiB PowerWritePossibleValue/PowerReadPossibleValue round-trip
 *  5. mssign32.cpp: SignerSignEx with >64 attributes, >64 values, and >1 MiB attribute blob
 *  6. tab.cpp: TCM_SETITEMEXTRA >1 MiB (0x100100) insert & readback
 *  7. controls.cpp: LBS_NODATA select_range >1M items (sorted disjoint spans) & LB_INITSTORAGE >16M
 *  8. version.cpp: >1024-char long-path GetFileVersionInfo*, SearchPathW, VerFindFileW (CWD > MAX_PATH) & tt_open_eintr
 *  9. mmio.cpp: mmioOpenW SearchPathW fallback in >1024-char directory
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <commctrl.h>
#include <mmsystem.h>
#include <objbase.h>
#include <oleauto.h>
#include <wincrypt.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        g_fails++; \
        printf("FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
        fflush(stdout); \
    } \
} while (0)

/* ============================================================================
 * 1. p4_tail_w4.cpp (wiaservc.dll)
 * ============================================================================ */
typedef struct {
    ULONG ulKind;
    union {
        ULONG propid;
        LPWSTR lpwstr;
    } u;
} T_WIA_PROPSPEC;

typedef struct {
    WORD vt;
    WORD wReserved1;
    WORD wReserved2;
    WORD wReserved3;
    union {
        LONG lVal;
        struct { ULONG cElems; BYTE *pElems; } caub;
        uint64_t uhVal;
    } u;
} T_WIA_PROPVARIANT;

typedef struct {
    ULONG ulOriginalWidth;
    ULONG ulOriginalHeight;
    ULONG ulBitsPerPixel;
    ULONG ulXRes;
    ULONG ulYRes;
    ULONG ulDownSampledWidth;
    ULONG ulDownSampledHeight;
    ULONG ulActualSize;
    ULONG ulDestBufSize;
    ULONG ulSrcBufSize;
    BYTE *pSrcBuffer;
    BYTE *pDestBuffer;
} T_WIA_DOWNSAMPLE_INFO;

typedef struct {
    LONG lSize;
    LONG lWidthInPixels;
    LONG lLines;
    LONG lDepth;
    LONG lXRes;
    LONG lYRes;
    LONG lCompression;
    GUID guidFormatID;
    LONG tymed;
    ULONG_PTR hFile;
    LONG cbOffset;
    LONG lBufferSize;
    LONG lActiveBuffer;
    LONG lNumBuffers;
    BYTE *pBaseBuffer;
    BYTE *pTransferBuffer;
    BOOL bTransferDataCB;
    BOOL bClassDrvAllocBuf;
    ULONG_PTR lClientAddress;
    void *pIWiaMiniDrvCallBack;
    LONG lImageSize;
    LONG lHeaderSize;
    LONG lItemSize;
    LONG cbWidthInBytes;
    LONG lPage;
    LONG lCurIntent;
    LONG lItemSize2;
} T_MINIDRV_TRANSFER_CONTEXT;

typedef struct CountStream CountStream;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(CountStream *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(CountStream *);
    ULONG   (WINAPI *Release)(CountStream *);
    HRESULT (WINAPI *Read)(CountStream *, void *, ULONG, ULONG *);
    HRESULT (WINAPI *Write)(CountStream *, const void *, ULONG, ULONG *);
} CountStreamVtbl;

struct CountStream {
    const CountStreamVtbl *lpVtbl;
    ULONG ref;
    ULONG total_written;
    BYTE first_byte;
    BYTE last_byte;
};

static HRESULT WINAPI cs_qi(CountStream *s, REFIID riid, void **out) { (void)s; (void)riid; *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI cs_addref(CountStream *s) { return ++s->ref; }
static ULONG WINAPI cs_release(CountStream *s) { return --s->ref; }
static HRESULT WINAPI cs_read(CountStream *s, void *pv, ULONG cb, ULONG *rd) { (void)s; (void)pv; (void)cb; if (rd) *rd = 0; return E_NOTIMPL; }
static HRESULT WINAPI cs_write(CountStream *s, const void *pv, ULONG cb, ULONG *wr)
{
    const BYTE *b = (const BYTE *)pv;
    if (cb > 0) {
        if (s->total_written == 0) s->first_byte = b[0];
        s->last_byte = b[cb - 1];
        s->total_written += cb;
    }
    if (wr) *wr = cb;
    return S_OK;
}
static const CountStreamVtbl g_cs_vtbl = { cs_qi, cs_addref, cs_release, cs_read, cs_write };

static void test_wia_caps(void)
{
    HMODULE hw = LoadLibraryA("wiaservc.dll");
#ifndef __x86_64__
    CHECK(hw == NULL, "wiaservc.dll absent on i386 (Win11 x64-only)");
    return;
#else
    CHECK(hw != NULL, "LoadLibrary wiaservc.dll");
    if (!hw) return;
#endif

    typedef HRESULT (WINAPI *fn_create_drv_t)(LONG, BSTR, BSTR, void *, LONG, BYTE **, IUnknown **);
    typedef HRESULT (WINAPI *fn_create_app_t)(BYTE *, LONG, BSTR, BSTR, BYTE **);
    typedef HRESULT (WINAPI *fn_write_bin_t)(BYTE *, ULONG, LONG, const BYTE *);
    typedef HRESULT (WINAPI *fn_write_mul_t)(BYTE *, ULONG, const T_WIA_PROPSPEC *, const T_WIA_PROPVARIANT *);
    typedef HRESULT (WINAPI *fn_read_mul_t)(BYTE *, ULONG, const T_WIA_PROPSPEC *, T_WIA_PROPVARIANT *, T_WIA_PROPVARIANT *);
    typedef HRESULT (WINAPI *fn_down_t)(LONG, T_WIA_DOWNSAMPLE_INFO *);
    typedef HRESULT (WINAPI *fn_wbuf_t)(LONG, T_MINIDRV_TRANSFER_CONTEXT *);
    typedef HRESULT (WINAPI *fn_wstm_t)(T_MINIDRV_TRANSFER_CONTEXT *, void *);

    fn_create_drv_t pCreateDrv = (fn_create_drv_t)(void *)GetProcAddress(hw, "wiasCreateDrvItem");
    fn_create_app_t pCreateApp = (fn_create_app_t)(void *)GetProcAddress(hw, "wiasCreateChildAppItem");
    fn_write_bin_t  pWriteBin  = (fn_write_bin_t)(void *)GetProcAddress(hw, "wiasWritePropBin");
    fn_write_mul_t  pWriteMul  = (fn_write_mul_t)(void *)GetProcAddress(hw, "wiasWriteMultiple");
    fn_read_mul_t   pReadMul   = (fn_read_mul_t)(void *)GetProcAddress(hw, "wiasReadMultiple");
    fn_down_t       pDown      = (fn_down_t)(void *)GetProcAddress(hw, "wiasDownSampleBuffer");
    fn_wbuf_t       pWBuf      = (fn_wbuf_t)(void *)GetProcAddress(hw, "wiasWriteBufToFile");
    fn_wstm_t       pWStm      = (fn_wstm_t)(void *)GetProcAddress(hw, "wiasWritePageBufToStream");
    CHECK(pCreateDrv && pCreateApp && pWriteBin && pWriteMul && pReadMul && pDown && pWBuf && pWStm,
          "wiaservc exports loaded");
    if (!pCreateDrv || !pCreateApp || !pWriteBin || !pWriteMul || !pReadMul || !pDown || !pWBuf || !pWStm) return;

    /* 1a. wiasCreateDrvItem with cbDevSpecContext = 17 MiB (> old 16 MiB cap) */
    const LONG dev_sz = 17 * 1024 * 1024;
    BSTR bn = SysAllocString(L"Item17M");
    BSTR bf = SysAllocString(L"0000\\Item17M");
    BYTE *dev_ctx = NULL;
    IUnknown *drv_item = NULL;
    HRESULT hr = pCreateDrv(0, bn, bf, NULL, dev_sz, &dev_ctx, &drv_item);
    CHECK(hr == S_OK && dev_ctx != NULL && drv_item != NULL, "wiasCreateDrvItem 17MiB hr=0x%08lx", (unsigned long)hr);
    if (dev_ctx) {
        dev_ctx[0] = 0x11;
        dev_ctx[dev_sz - 1] = 0x22;
        CHECK(dev_ctx[0] == 0x11 && dev_ctx[dev_sz - 1] == 0x22, "dev_spec writable");
    }
    if (drv_item) drv_item->lpVtbl->Release(drv_item);

    /* 1b. wiasWritePropBin & wiasWriteMultiple VT_VECTOR|VT_UI1 with 17 MiB (> old 16 MiB cap) */
    BYTE *app_ctx = NULL;
    hr = pCreateApp(NULL, 0, bn, bf, &app_ctx);
    CHECK(hr == S_OK && app_ctx != NULL, "wiasCreateChildAppItem hr=0x%08lx", (unsigned long)hr);
    const ULONG prop_sz = 17u * 1024u * 1024u;
    BYTE *big17 = (BYTE *)VirtualAlloc(NULL, prop_sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(big17 != NULL, "VirtualAlloc 17MiB");
    if (app_ctx && big17) {
        big17[0] = 0xA1;
        big17[prop_sz / 2] = 0xB2;
        big17[prop_sz - 1] = 0xC3;
        hr = pWriteBin(app_ctx, 5001, (LONG)prop_sz, big17);
        CHECK(hr == S_OK, "wiasWritePropBin 17MiB hr=0x%08lx", (unsigned long)hr);

        T_WIA_PROPSPEC ps;
        ps.ulKind = 1 /* PRSPEC_PROPID */;
        ps.u.propid = 5001;
        T_WIA_PROPVARIANT pv_out;
        memset(&pv_out, 0, sizeof(pv_out));
        hr = pReadMul(app_ctx, 1, &ps, &pv_out, NULL);
        CHECK(hr == S_OK && pv_out.vt == (0x1000u | 17u) && pv_out.u.caub.cElems == prop_sz &&
              pv_out.u.caub.pElems && pv_out.u.caub.pElems[0] == 0xA1 &&
              pv_out.u.caub.pElems[prop_sz - 1] == 0xC3,
              "wiasReadMultiple 17MiB hr=0x%08lx elems=%lu", (unsigned long)hr, (unsigned long)pv_out.u.caub.cElems);
        if (pv_out.u.caub.pElems) CoTaskMemFree(pv_out.u.caub.pElems);

        /* wiasWriteMultiple > 16 MiB */
        ps.u.propid = 5002;
        T_WIA_PROPVARIANT pv_in;
        memset(&pv_in, 0, sizeof(pv_in));
        pv_in.vt = (WORD)(0x1000u | 17u);
        pv_in.u.caub.cElems = prop_sz;
        pv_in.u.caub.pElems = big17;
        hr = pWriteMul(app_ctx, 1, &ps, &pv_in);
        CHECK(hr == S_OK, "wiasWriteMultiple 17MiB hr=0x%08lx", (unsigned long)hr);
    }
    if (big17) VirtualFree(big17, 0, MEM_RELEASE);
    SysFreeString(bn);
    SysFreeString(bf);

    /* 1c. wiasDownSampleBuffer > 64 MiB (size query & real downsample) */
    T_WIA_DOWNSAMPLE_INFO dsi;
    memset(&dsi, 0, sizeof(dsi));
    dsi.ulOriginalWidth = 4096;
    dsi.ulOriginalHeight = 4200;
    dsi.ulBitsPerPixel = 32;
    dsi.ulDownSampledWidth = 4096;
    dsi.ulDownSampledHeight = 4200;
    hr = pDown(0, &dsi);
    CHECK(hr == S_OK && dsi.ulActualSize == 4096u * 4200u * 4u,
          "wiasDownSampleBuffer >64MiB query hr=0x%08lx sz=%lu", (unsigned long)hr, (unsigned long)dsi.ulActualSize);

    /* 1d. >64 MiB wiasDownSampleBuffer + wiasWriteBufToFile + wiasWritePageBufToStream */
    const ULONG big65_sz = 65u * 1024u * 1024u;
    BYTE *big65 = (BYTE *)VirtualAlloc(NULL, big65_sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(big65 != NULL, "VirtualAlloc 65MiB");
    if (big65) {
        big65[0] = 0x5E;
        big65[1] = 0x6F;
        big65[2] = 0x7A;
        big65[3] = 0x8B;
        big65[big65_sz - 1] = 0x9C;

        BYTE dst_px[4] = {0};
        memset(&dsi, 0, sizeof(dsi));
        dsi.ulOriginalWidth = 65 * 1024;
        dsi.ulOriginalHeight = 256;
        dsi.ulBitsPerPixel = 32; /* 65*1024*256*4 = 65 MiB */
        dsi.ulDownSampledWidth = 1;
        dsi.ulDownSampledHeight = 1;
        dsi.ulSrcBufSize = big65_sz;
        dsi.ulDestBufSize = 4;
        dsi.pSrcBuffer = big65;
        dsi.pDestBuffer = dst_px;
        hr = pDown(0, &dsi);
        CHECK(hr == S_OK && dst_px[0] == 0x5E && dst_px[3] == 0x8B, "wiasDownSampleBuffer 65MiB->1px hr=0x%08lx", (unsigned long)hr);

        /* Write 65 MiB to temp file */
        WCHAR tdir[MAX_PATH], tfile[MAX_PATH];
        GetTempPathW(MAX_PATH, tdir);
        GetTempFileNameW(tdir, L"h32", 0, tfile);
        HANDLE hf = CreateFileW(tfile, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW for 65MiB WIA transfer");
        if (hf != INVALID_HANDLE_VALUE) {
            T_MINIDRV_TRANSFER_CONTEXT tc;
            memset(&tc, 0, sizeof(tc));
            tc.lSize = (LONG)sizeof(tc);
            tc.hFile = (ULONG_PTR)hf;
            tc.pTransferBuffer = big65;
            tc.lItemSize = (LONG)big65_sz;
            hr = pWBuf(0, &tc);
            LARGE_INTEGER fsz;
            fsz.QuadPart = 0;
            GetFileSizeEx(hf, &fsz);
            CHECK(hr == S_OK && (ULONG)fsz.QuadPart == big65_sz,
                  "wiasWriteBufToFile 65MiB hr=0x%08lx fsz=%llu", (unsigned long)hr, (unsigned long long)fsz.QuadPart);
            CloseHandle(hf);
        }
        DeleteFileW(tfile);

        /* Write 65 MiB to IStream */
        CountStream cs = { &g_cs_vtbl, 1, 0, 0, 0 };
        T_MINIDRV_TRANSFER_CONTEXT tc;
        memset(&tc, 0, sizeof(tc));
        tc.lSize = (LONG)sizeof(tc);
        tc.pTransferBuffer = big65;
        tc.lItemSize = (LONG)big65_sz;
        hr = pWStm(&tc, &cs);
        CHECK(hr == S_OK && cs.total_written == big65_sz && cs.first_byte == 0x5E && cs.last_byte == 0x9C,
              "wiasWritePageBufToStream 65MiB hr=0x%08lx wr=%lu", (unsigned long)hr, (unsigned long)cs.total_written);

        VirtualFree(big65, 0, MEM_RELEASE);
    }
}

/* ============================================================================
 * 2. mapi32.cpp
 * ============================================================================ */
typedef struct TnefStream TnefStream;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(TnefStream *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(TnefStream *);
    ULONG   (WINAPI *Release)(TnefStream *);
    HRESULT (WINAPI *Read)(TnefStream *, void *, ULONG, ULONG *);
    HRESULT (WINAPI *Write)(TnefStream *, const void *, ULONG, ULONG *);
    HRESULT (WINAPI *Seek)(TnefStream *, LARGE_INTEGER, DWORD, ULARGE_INTEGER *);
} TnefStreamVtbl;

struct TnefStream {
    const TnefStreamVtbl *lpVtbl;
    ULONG ref;
    ULONGLONG pos;
    ULONGLONG skip_len; /* virtual 2 MiB dummy attribute payload */
};

static HRESULT WINAPI ts_qi(TnefStream *s, REFIID r, void **o) { (void)s; (void)r; *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI ts_addref(TnefStream *s) { return ++s->ref; }
static ULONG WINAPI ts_release(TnefStream *s) { return --s->ref; }
static HRESULT WINAPI ts_write(TnefStream *s, const void *p, ULONG c, ULONG *w) { (void)s; (void)p; (void)c; if (w) *w = 0; return E_NOTIMPL; }

static HRESULT WINAPI ts_read(TnefStream *s, void *pv, ULONG cb, ULONG *pcbRead)
{
    /* Virtual TNEF layout:
     * [0..5]:      sig 0x223E9F78 + key 0x0001 (6 bytes)
     * [6..14]:     lvl=1, att_id=0x0006800F (dummy), att_len=2 MiB (9 bytes)
     * [15..15+2M+1]: 2 MiB payload + 2B checksum (skipped via Seek)
     * [off2..off2+8]: lvl=1, att_id=0x00069007 (attOemCodepage), att_len=8 (9 bytes)
     * [off2+9..off2+16]: cp=65001, sub=42 (8 bytes)
     */
    const ULONGLONG off2 = 15ull + s->skip_len + 2ull;
    BYTE *out = (BYTE *)pv;
    ULONG done = 0;
    while (done < cb) {
        ULONGLONG p = s->pos;
        BYTE b = 0;
        if (p < 6) {
            const BYTE hdr[6] = { 0x78, 0x9F, 0x3E, 0x22, 0x01, 0x00 };
            b = hdr[p];
        } else if (p < 15) {
            BYTE ah[9];
            ah[0] = 1;
            uint32_t id = 0x0006800Fu, len = (uint32_t)s->skip_len;
            memcpy(ah + 1, &id, 4);
            memcpy(ah + 5, &len, 4);
            b = ah[p - 6];
        } else if (p < off2) {
            b = 0;
        } else if (p < off2 + 9) {
            BYTE ah[9];
            ah[0] = 1;
            uint32_t id = 0x00069007u, len = 8u;
            memcpy(ah + 1, &id, 4);
            memcpy(ah + 5, &len, 4);
            b = ah[p - off2];
        } else if (p < off2 + 17) {
            BYTE pl[8];
            uint32_t cp = 65001u, sub = 42u;
            memcpy(pl, &cp, 4);
            memcpy(pl + 4, &sub, 4);
            b = pl[p - (off2 + 9)];
        } else {
            break;
        }
        out[done++] = b;
        s->pos++;
    }
    if (pcbRead) *pcbRead = done;
    return done == cb ? S_OK : S_FALSE;
}

static HRESULT WINAPI ts_seek(TnefStream *s, LARGE_INTEGER move, DWORD origin, ULARGE_INTEGER *newpos)
{
    ULONGLONG np = s->pos;
    if (origin == STREAM_SEEK_SET) np = (ULONGLONG)move.QuadPart;
    else if (origin == STREAM_SEEK_CUR) np = (ULONGLONG)((LONGLONG)s->pos + move.QuadPart);
    else return E_INVALIDARG;
    s->pos = np;
    if (newpos) newpos->QuadPart = np;
    return S_OK;
}
static const TnefStreamVtbl g_ts_vtbl = { ts_qi, ts_addref, ts_release, ts_read, ts_write, ts_seek };

static FARPROC mapi_proc(HMODULE h, const char *plain, const char *dec)
{
    FARPROC p = GetProcAddress(h, plain);
    if (!p && dec) p = GetProcAddress(h, dec);
    return p;
}

static void test_mapi32_caps(void)
{
    HMODULE hm = LoadLibraryA("mapi32.dll");
    CHECK(hm != NULL, "LoadLibrary mapi32.dll");
    if (!hm) return;

    typedef ULONG   (WINAPI *fn_free_t)(LPVOID);
    typedef HRESULT (WINAPI *fn_sz_from_eid_t)(ULONG, const BYTE *, LPSTR *);
    typedef HRESULT (WINAPI *fn_eid_from_sz_t)(LPSTR, ULONG *, LPVOID *);
    typedef HRESULT (WINAPI *fn_wrap_t)(ULONG, LPSTR, ULONG, const BYTE *, ULONG *, LPVOID *);
    typedef HRESULT (WINAPI *fn_comp_t)(void *, ULONG, const BYTE *, ULONG, const BYTE *, ULONG *, LPVOID *);
    typedef HRESULT (WINAPI *fn_decomp_t)(void *, ULONG, const BYTE *, ULONG *, LPVOID *, ULONG *, LPVOID *);
    typedef HRESULT (WINAPI *fn_conv_t)(ULONG, const BYTE *, ULONG *, BYTE **);
    typedef HRESULT (WINAPI *fn_tnef_cp_t)(void *, ULONG *, ULONG *);

    fn_free_t        pFree   = (fn_free_t)(void *)mapi_proc(hm, "MAPIFreeBuffer", "MAPIFreeBuffer@4");
    fn_sz_from_eid_t pSzEid  = (fn_sz_from_eid_t)(void *)mapi_proc(hm, "HrSzFromEntryID", "HrSzFromEntryID@12");
    fn_eid_from_sz_t pEidSz  = (fn_eid_from_sz_t)(void *)mapi_proc(hm, "HrEntryIDFromSz", "HrEntryIDFromSz@12");
    fn_wrap_t        pWrap   = (fn_wrap_t)(void *)mapi_proc(hm, "WrapStoreEntryID", "WrapStoreEntryID@24");
    fn_comp_t        pComp   = (fn_comp_t)(void *)mapi_proc(hm, "HrComposeEID", "HrComposeEID@28");
    fn_decomp_t      pDecomp = (fn_decomp_t)(void *)mapi_proc(hm, "HrDecomposeEID", "HrDecomposeEID@28");
    fn_conv_t        pConv   = (fn_conv_t)(void *)mapi_proc(hm, "ScCreateConversationIndex", "ScCreateConversationIndex@16");
    fn_tnef_cp_t     pTnef   = (fn_tnef_cp_t)(void *)mapi_proc(hm, "GetTnefStreamCodepage", "GetTnefStreamCodepage@12");

    CHECK(pFree && pSzEid && pEidSz && pWrap && pComp && pDecomp && pConv && pTnef, "mapi32 exports loaded");
    if (!pFree || !pSzEid || !pEidSz || !pWrap || !pComp || !pDecomp || !pConv || !pTnef) return;

    /* 2a. HrSzFromEntryID + HrEntryIDFromSz + WrapStoreEntryID with 17 MiB (> old 16 MiB cap) */
    const ULONG sz17 = 17u * 1024u * 1024u;
    BYTE *buf17 = (BYTE *)VirtualAlloc(NULL, sz17, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(buf17 != NULL, "VirtualAlloc 17MiB for MAPI");
    if (buf17) {
        buf17[0] = 0xDE;
        buf17[sz17 / 2] = 0xAD;
        buf17[sz17 - 1] = 0xEF;

        LPSTR hex = NULL;
        HRESULT hr = pSzEid(sz17, buf17, &hex);
        CHECK(hr == S_OK && hex != NULL && hex[0] == 'D' && hex[1] == 'E' &&
              hex[(size_t)sz17 * 2 - 2] == 'E' && hex[(size_t)sz17 * 2 - 1] == 'F' &&
              hex[(size_t)sz17 * 2] == '\0',
              "HrSzFromEntryID 17MiB hr=0x%08lx", (unsigned long)hr);
        if (hex) {
            ULONG dec_cb = 0;
            LPVOID dec_p = NULL;
            hr = pEidSz(hex, &dec_cb, &dec_p);
            CHECK(hr == S_OK && dec_cb == sz17 && dec_p != NULL &&
                  ((BYTE *)dec_p)[0] == 0xDE && ((BYTE *)dec_p)[sz17 / 2] == 0xAD &&
                  ((BYTE *)dec_p)[sz17 - 1] == 0xEF,
                  "HrEntryIDFromSz 34MiB hex hr=0x%08lx cb=%lu", (unsigned long)hr, (unsigned long)dec_cb);
            if (dec_p) pFree(dec_p);
            pFree(hex);
        }

        ULONG wcb = 0;
        LPVOID wp = NULL;
        hr = pWrap(0, (LPSTR)"test.dll", sz17, buf17, &wcb, &wp);
        ULONG exp_wcb = 22u + (ULONG)strlen("test.dll") + 1u + sz17;
        CHECK(hr == S_OK && wcb == exp_wcb && wp != NULL &&
              ((BYTE *)wp)[wcb - 1] == 0xEF,
              "WrapStoreEntryID 17MiB hr=0x%08lx wcb=%lu", (unsigned long)hr, (unsigned long)wcb);
        if (wp) pFree(wp);
        VirtualFree(buf17, 0, MEM_RELEASE);
    }

    /* 2b. HrComposeEID + HrDecomposeEID + ScCreateConversationIndex > 1 MiB (2 MiB) */
    const ULONG sz2 = 2u * 1024u * 1024u;
    BYTE *buf2 = (BYTE *)VirtualAlloc(NULL, sz2, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(buf2 != NULL, "VirtualAlloc 2MiB for MAPI");
    if (buf2) {
        buf2[0] = 0x01;
        buf2[sz2 - 1] = 0x77;

        ULONG comp_cb = 0;
        LPVOID comp_p = NULL;
        HRESULT hr = pComp(NULL, sz2, buf2, sz2, buf2, &comp_cb, &comp_p);
        CHECK(hr == S_OK && comp_cb == 12u + sz2 * 2u && comp_p != NULL,
              "HrComposeEID 2MiB+2MiB hr=0x%08lx cb=%lu", (unsigned long)hr, (unsigned long)comp_cb);
        if (comp_p) {
            ULONG scb = 0, mcb = 0;
            LPVOID sp = NULL, mp = NULL;
            hr = pDecomp(NULL, comp_cb, (const BYTE *)comp_p, &scb, &sp, &mcb, &mp);
            CHECK(hr == S_OK && scb == sz2 && mcb == sz2 &&
                  sp && ((BYTE *)sp)[sz2 - 1] == 0x77 &&
                  mp && ((BYTE *)mp)[sz2 - 1] == 0x77,
                  "HrDecomposeEID 2MiB+2MiB hr=0x%08lx", (unsigned long)hr);
            if (sp) pFree(sp);
            if (mp) pFree(mp);
            pFree(comp_p);
        }

        ULONG idx_cb = 0;
        BYTE *idx_p = NULL;
        hr = pConv(sz2, buf2, &idx_cb, &idx_p);
        CHECK(hr == S_OK && idx_cb == sz2 + 5u && idx_p != NULL && idx_p[sz2 - 1] == 0x77,
              "ScCreateConversationIndex 2MiB hr=0x%08lx cb=%lu", (unsigned long)hr, (unsigned long)idx_cb);
        if (idx_p) pFree(idx_p);
        VirtualFree(buf2, 0, MEM_RELEASE);
    }

    /* 2c. GetTnefStreamCodepage with 2 MiB preceding TNEF attribute (> old 1 MiB cap) */
    TnefStream ts = { &g_ts_vtbl, 1, 0, 2ull * 1024ull * 1024ull };
    ULONG cp = 0, sub = 0;
    HRESULT hr = pTnef(&ts, &cp, &sub);
    CHECK(hr == S_OK && cp == 65001u && sub == 42u,
          "GetTnefStreamCodepage >1MiB attr hr=0x%08lx cp=%lu sub=%lu",
          (unsigned long)hr, (unsigned long)cp, (unsigned long)sub);
}

/* ============================================================================
 * 3. prntvpt.cpp
 * ============================================================================ */
static void test_prntvpt_caps(void)
{
    HMODULE hp = LoadLibraryA("prntvpt.dll");
    CHECK(hp != NULL, "LoadLibrary prntvpt.dll");
    if (!hp) return;

    typedef HRESULT (WINAPI *open_t)(LPCWSTR, DWORD, HANDLE *);
    typedef HRESULT (WINAPI *close_t)(HANDLE);
    typedef HRESULT (WINAPI *rel_t)(void *);
    typedef HRESULT (WINAPI *pt2dm2_t)(HANDLE, BYTE *, ULONG, DWORD, DWORD, BYTE **, ULONG *, BSTR *);
    typedef HRESULT (WINAPI *caps2_t)(HANDLE, BYTE *, INT, BYTE **, INT *, BSTR *);
    typedef HRESULT (WINAPI *merge2_t)(HANDLE, BYTE *, INT, BYTE *, INT, DWORD, BYTE **, INT *, BSTR *);

    open_t   pOpen   = (open_t)(void *)GetProcAddress(hp, "PTOpenProvider");
    close_t  pClose  = (close_t)(void *)GetProcAddress(hp, "PTCloseProvider");
    rel_t    pRel    = (rel_t)(void *)GetProcAddress(hp, "PTReleaseMemory");
    pt2dm2_t pPT2DM2 = (pt2dm2_t)(void *)GetProcAddress(hp, "ConvertPrintTicketToDevModeThunk2");
    caps2_t  pCaps2  = (caps2_t)(void *)GetProcAddress(hp, "GetPrintCapabilitiesThunk2");
    merge2_t pMerge2 = (merge2_t)(void *)GetProcAddress(hp, "MergeAndValidatePrintTicketThunk2");
    CHECK(pOpen && pClose && pRel && pPT2DM2 && pCaps2 && pMerge2, "prntvpt exports loaded");
    if (!pOpen || !pClose || !pRel || !pPT2DM2 || !pCaps2 || !pMerge2) return;

    HANDLE hpt = NULL;
    HRESULT hr = pOpen(L"Microsoft Print to PDF", 1, &hpt);
    CHECK(hr == S_OK && hpt != NULL, "PTOpenProvider hr=0x%08lx", (unsigned long)hr);
    if (!hpt) return;

    /* Build a valid PrintTicket XML padded to 9 MiB (> old 8 MiB MAX_PT_BYTES cap) */
    const char *head = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><psf:PrintTicket xmlns:psf=\"http://schemas.microsoft.com/windows/2003/08/printing/printschemaframework\" xmlns:psk=\"http://schemas.microsoft.com/windows/2003/08/printing/printschemakeywords\" version=\"1\"><!--";
    const char *tail = "--><psf:Feature name=\"psk:PageOrientation\"><psf:Option name=\"psk:Landscape\"/></psf:Feature></psf:PrintTicket>";
    const ULONG xml_sz = 9u * 1024u * 1024u;
    BYTE *xml = (BYTE *)VirtualAlloc(NULL, xml_sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(xml != NULL, "VirtualAlloc 9MiB PrintTicket");
    if (xml) {
        size_t hlen = strlen(head), tlen = strlen(tail);
        memcpy(xml, head, hlen);
        memset(xml + hlen, 'A', xml_sz - hlen - tlen);
        memcpy(xml + xml_sz - tlen, tail, tlen);

        BYTE *dm = NULL; ULONG dm_cb = 0; BSTR err = NULL;
        hr = pPT2DM2(hpt, xml, xml_sz, 0, 2, &dm, &dm_cb, &err);
        CHECK(hr == S_OK && dm != NULL && dm_cb == sizeof(DEVMODEW) &&
              ((DEVMODEW *)dm)->dmOrientation == DMORIENT_LANDSCAPE,
              "ConvertPrintTicketToDevModeThunk2 9MiB hr=0x%08lx", (unsigned long)hr);
        if (dm) pRel(dm);
        if (err) SysFreeString(err);

        BYTE *caps = NULL; INT caps_len = 0; err = NULL;
        hr = pCaps2(hpt, xml, (INT)xml_sz, &caps, &caps_len, &err);
        CHECK(hr == S_OK && caps != NULL && caps_len > 100,
              "GetPrintCapabilitiesThunk2 9MiB hr=0x%08lx len=%d", (unsigned long)hr, (int)caps_len);
        if (caps) pRel(caps);
        if (err) SysFreeString(err);

        /* Negative ticket_size still rejected with E_INVALIDARG */
        caps = NULL; caps_len = 0;
        CHECK(pCaps2(hpt, xml, -1, &caps, &caps_len, NULL) == E_INVALIDARG,
              "GetPrintCapabilitiesThunk2(-1) E_INVALIDARG");

        BYTE *res = NULL; INT res_len = 0; err = NULL;
        hr = pMerge2(hpt, xml, (INT)xml_sz, NULL, 0, 2, &res, &res_len, &err);
        CHECK(hr == (HRESULT)0x00040001 /* S_PT_NO_CONFLICT */ && res != NULL && res_len > 50,
              "MergeAndValidatePrintTicketThunk2 9MiB hr=0x%08lx len=%d", (unsigned long)hr, (int)res_len);
        if (res) pRel(res);
        if (err) SysFreeString(err);

        VirtualFree(xml, 0, MEM_RELEASE);
    }
    pClose(hpt);
}

/* ============================================================================
 * 4. powrprof.cpp
 * ============================================================================ */
static void test_powrprof_caps(void)
{
    HMODULE hp = LoadLibraryA("powrprof.dll");
    CHECK(hp != NULL, "LoadLibrary powrprof.dll");
    if (!hp) return;

    typedef DWORD (WINAPI *wr_t)(HKEY, const GUID *, const GUID *, ULONG, ULONG, const BYTE *, DWORD);
    typedef DWORD (WINAPI *rd_t)(HKEY, const GUID *, const GUID *, ULONG *, ULONG, BYTE *, DWORD *);
    wr_t pWr = (wr_t)(void *)GetProcAddress(hp, "PowerWritePossibleValue");
    rd_t pRd = (rd_t)(void *)GetProcAddress(hp, "PowerReadPossibleValue");
    CHECK(pWr && pRd, "powrprof exports loaded");
    if (!pWr || !pRd) return;

    const GUID sub = { 0x32323232, 0x1111, 0x2222, { 1, 2, 3, 4, 5, 6, 7, 8 } };
    const GUID set = { 0x32323232, 0x3333, 0x4444, { 8, 7, 6, 5, 4, 3, 2, 1 } };
    const DWORD sz17 = 17u * 1024u * 1024u; /* > old 16 MiB kMaxBytes */
    BYTE *buf = (BYTE *)VirtualAlloc(NULL, sz17, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(buf != NULL, "VirtualAlloc 17MiB powrprof");
    if (buf) {
        buf[0] = 0x31;
        buf[sz17 / 2] = 0x62;
        buf[sz17 - 1] = 0x93;
        DWORD rc = pWr(NULL, &sub, &set, REG_BINARY, 0, buf, sz17);
        CHECK(rc == ERROR_SUCCESS, "PowerWritePossibleValue 17MiB rc=%lu", (unsigned long)rc);

        ULONG rtype = 0;
        DWORD rsz = 0;
        rc = pRd(NULL, &sub, &set, &rtype, 0, NULL, &rsz);
        CHECK(rc == ERROR_SUCCESS && rtype == REG_BINARY && rsz == sz17,
              "PowerReadPossibleValue size query rc=%lu sz=%lu", (unsigned long)rc, (unsigned long)rsz);

        BYTE *out = (BYTE *)VirtualAlloc(NULL, sz17, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (out) {
            rsz = sz17;
            rc = pRd(NULL, &sub, &set, &rtype, 0, out, &rsz);
            CHECK(rc == ERROR_SUCCESS && rsz == sz17 && out[0] == 0x31 &&
                  out[sz17 / 2] == 0x62 && out[sz17 - 1] == 0x93,
                  "PowerReadPossibleValue 17MiB roundtrip rc=%lu", (unsigned long)rc);
            VirtualFree(out, 0, MEM_RELEASE);
        }
        VirtualFree(buf, 0, MEM_RELEASE);
    }
}

/* ============================================================================
 * 5. mssign32.cpp
 * ============================================================================ */
typedef struct {
    DWORD cbSize;
    LPCWSTR pwszFileName;
    HANDLE hFile;
} T_SIGNER_FILE_INFO;

typedef struct {
    DWORD cbSize;
    DWORD *pdwIndex;
    DWORD dwSubjectChoice;
    union { T_SIGNER_FILE_INFO *pSignerFileInfo; void *pSignerBlobInfo; } u;
} T_SIGNER_SUBJECT_INFO;

typedef struct {
    DWORD cbSize;
    PCCERT_CONTEXT pSigningCert;
    DWORD dwCertPolicy;
    HCERTSTORE hCertStore;
} T_SIGNER_CERT_STORE_INFO;

typedef struct {
    DWORD cbSize;
    DWORD dwCertChoice;
    union { LPCWSTR pwszSpcFile; T_SIGNER_CERT_STORE_INFO *pCertStoreInfo; void *pSpcChainInfo; } u;
    HWND hwnd;
} T_SIGNER_CERT;

typedef struct {
    DWORD cbSize;
    ALG_ID algidHash;
    DWORD dwAttrChoice;
    union { void *pAttrAuthcode; } u;
    PCRYPT_ATTRIBUTES psAuthenticated;
    PCRYPT_ATTRIBUTES psUnauthenticated;
} T_SIGNER_SIGNATURE_INFO;

typedef struct {
    DWORD cbSize;
    DWORD cbBlob;
    BYTE *pbBlob;
} T_SIGNER_CONTEXT;

static void test_mssign32_caps(void)
{
    HMODULE hm = LoadLibraryA("mssign32.dll");
    HMODULE hc = LoadLibraryA("crypt32.dll");
    CHECK(hm != NULL && hc != NULL, "LoadLibrary mssign32/crypt32");
    if (!hm || !hc) return;

    typedef HRESULT (WINAPI *sign_ex_t)(DWORD, T_SIGNER_SUBJECT_INFO *, T_SIGNER_CERT *,
                                        T_SIGNER_SIGNATURE_INFO *, void *, LPCWSTR,
                                        PCRYPT_ATTRIBUTES, void *, T_SIGNER_CONTEXT **);
    typedef HRESULT (WINAPI *free_ctx_t)(T_SIGNER_CONTEXT *);
    typedef BOOL (WINAPI *str2name_t)(DWORD, LPCWSTR, DWORD, void *, BYTE *, DWORD *, LPCWSTR *);
    typedef PCCERT_CONTEXT (WINAPI *selfsign_t)(HCRYPTPROV_OR_NCRYPT_KEY_HANDLE, PCERT_NAME_BLOB, DWORD,
                                                PCRYPT_KEY_PROV_INFO, PCRYPT_ALGORITHM_IDENTIFIER,
                                                PSYSTEMTIME, PSYSTEMTIME, PCERT_EXTENSIONS);
    typedef HCERTSTORE (WINAPI *openstore_t)(LPCSTR, DWORD, HCRYPTPROV_LEGACY, DWORD, const void *);
    typedef BOOL (WINAPI *addcert_t)(HCERTSTORE, PCCERT_CONTEXT, DWORD, PCCERT_CONTEXT *);
    typedef BOOL (WINAPI *freecert_t)(PCCERT_CONTEXT);
    typedef BOOL (WINAPI *closestore_t)(HCERTSTORE, DWORD);

    sign_ex_t    pSignEx     = (sign_ex_t)(void *)GetProcAddress(hm, "SignerSignEx");
    free_ctx_t   pFreeCtx    = (free_ctx_t)(void *)GetProcAddress(hm, "SignerFreeSignerContext");
    str2name_t   pStr2Name   = (str2name_t)(void *)GetProcAddress(hc, "CertStrToNameW");
    selfsign_t   pSelfSign   = (selfsign_t)(void *)GetProcAddress(hc, "CertCreateSelfSignCertificate");
    openstore_t  pOpenStore  = (openstore_t)(void *)GetProcAddress(hc, "CertOpenStore");
    addcert_t    pAddCert    = (addcert_t)(void *)GetProcAddress(hc, "CertAddCertificateContextToStore");
    freecert_t   pFreeCert   = (freecert_t)(void *)GetProcAddress(hc, "CertFreeCertificateContext");
    closestore_t pCloseStore = (closestore_t)(void *)GetProcAddress(hc, "CertCloseStore");
    CHECK(pSignEx && pFreeCtx && pStr2Name && pSelfSign && pOpenStore && pAddCert && pFreeCert && pCloseStore,
          "mssign32/crypt32 exports loaded");
    if (!pSignEx || !pFreeCtx || !pStr2Name || !pSelfSign || !pOpenStore || !pAddCert || !pFreeCert || !pCloseStore) return;

    WCHAR cont[64];
    swprintf(cont, 64, L"tt_h32_sign_%lu", (unsigned long)GetCurrentProcessId());
    HCRYPTPROV hProv = 0;
    HCRYPTKEY hKey = 0;
    CryptAcquireContextW(&hProv, cont, NULL, PROV_RSA_AES, CRYPT_DELETEKEYSET);
    CHECK(CryptAcquireContextW(&hProv, cont, NULL, PROV_RSA_AES, CRYPT_NEWKEYSET), "CryptAcquireContextW");
    if (!hProv) return;
    CHECK(CryptGenKey(hProv, AT_SIGNATURE, (1024u << 16) | CRYPT_EXPORTABLE, &hKey), "CryptGenKey");
    if (hKey) CryptDestroyKey(hKey);

    CERT_NAME_BLOB subj = { 0, NULL };
    pStr2Name(X509_ASN_ENCODING, L"CN=H32 Signer", CERT_X500_NAME_STR, NULL, NULL, &subj.cbData, NULL);
    subj.pbData = (BYTE *)malloc(subj.cbData ? subj.cbData : 1);
    pStr2Name(X509_ASN_ENCODING, L"CN=H32 Signer", CERT_X500_NAME_STR, NULL, subj.pbData, &subj.cbData, NULL);

    CRYPT_KEY_PROV_INFO kpi;
    memset(&kpi, 0, sizeof(kpi));
    kpi.pwszContainerName = cont;
    kpi.dwProvType = PROV_RSA_AES;
    kpi.dwKeySpec = AT_SIGNATURE;
    CRYPT_ALGORITHM_IDENTIFIER sigalg;
    memset(&sigalg, 0, sizeof(sigalg));
    sigalg.pszObjId = (LPSTR)szOID_RSA_SHA256RSA;

    PCCERT_CONTEXT pCert = pSelfSign(hProv, &subj, 0, &kpi, &sigalg, NULL, NULL, NULL);
    free(subj.pbData);
    CHECK(pCert != NULL, "CertCreateSelfSignCertificate");
    if (pCert) {
        HCERTSTORE hStore = pOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
        pAddCert(hStore, pCert, CERT_STORE_ADD_ALWAYS, NULL);

        WCHAR self_pe[MAX_PATH], tdir[MAX_PATH], signed_pe[MAX_PATH];
        GetModuleFileNameW(NULL, self_pe, MAX_PATH);
        GetTempPathW(MAX_PATH, tdir);
        swprintf(signed_pe, MAX_PATH, L"%sh32_sign_%lu.exe", tdir, (unsigned long)GetCurrentProcessId());
        CHECK(CopyFileW(self_pe, signed_pe, FALSE), "CopyFileW self PE");

        /* Build 70 unauthenticated attributes (> old MAX_ATTRS=64):
         * attr[0] has 70 values (> old MAX_VALS=64)
         * attr[1] has a 1.5 MiB DER OCTET STRING value (> old MAX_BLOB=1 MiB) */
        enum { N_ATTRS = 70, N_VALS = 70 };
        const DWORD payload_len = 1536u * 1024u; /* 1.5 MiB */
        const DWORD big_der_len = 5u + payload_len;
        BYTE *big_der = (BYTE *)VirtualAlloc(NULL, big_der_len, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(big_der != NULL, "VirtualAlloc 1.5MiB DER attr");
        if (big_der) {
            big_der[0] = 0x04; /* OCTET STRING */
            big_der[1] = 0x83; /* 3-byte length */
            big_der[2] = (BYTE)((payload_len >> 16) & 0xFF);
            big_der[3] = (BYTE)((payload_len >> 8) & 0xFF);
            big_der[4] = (BYTE)(payload_len & 0xFF);
            memset(big_der + 5, 0x55, payload_len);

            static BYTE tiny_der[3] = { 0x04, 0x01, 0x42 };
            CRYPT_ATTR_BLOB vals0[N_VALS];
            for (int j = 0; j < N_VALS; j++) {
                vals0[j].cbData = sizeof(tiny_der);
                vals0[j].pbData = tiny_der;
            }
            CRYPT_ATTR_BLOB val1 = { big_der_len, big_der };
            CRYPT_ATTR_BLOB val_other = { sizeof(tiny_der), tiny_der };

            char oids[N_ATTRS][32];
            CRYPT_ATTRIBUTE attrs[N_ATTRS];
            for (int i = 0; i < N_ATTRS; i++) {
                snprintf(oids[i], sizeof(oids[i]), "1.3.6.1.4.1.99999.%d", i + 1);
                attrs[i].pszObjId = oids[i];
                if (i == 0) {
                    attrs[i].cValue = N_VALS;
                    attrs[i].rgValue = vals0;
                } else if (i == 1) {
                    attrs[i].cValue = 1;
                    attrs[i].rgValue = &val1;
                } else {
                    attrs[i].cValue = 1;
                    attrs[i].rgValue = &val_other;
                }
            }
            CRYPT_ATTRIBUTES unauth = { N_ATTRS, attrs };

            T_SIGNER_FILE_INFO fi = { sizeof(fi), signed_pe, NULL };
            DWORD sig_idx = 0xFFFFFFFFu;
            T_SIGNER_SUBJECT_INFO si = { sizeof(si), &sig_idx, 1, { &fi } };
            T_SIGNER_CERT_STORE_INFO csi = { sizeof(csi), pCert, 1, hStore };
            T_SIGNER_CERT sc = { sizeof(sc), 2, { NULL }, NULL };
            sc.u.pCertStoreInfo = &csi;
            T_SIGNER_SIGNATURE_INFO sgi = { sizeof(sgi), CALG_SHA_256, 0, { NULL }, NULL, &unauth };
            T_SIGNER_CONTEXT *sctx = NULL;

            HRESULT hr = pSignEx(0, &si, &sc, &sgi, NULL, NULL, NULL, NULL, &sctx);
            CHECK(hr == S_OK && sctx != NULL && sctx->cbBlob > payload_len && sctx->pbBlob != NULL,
                  "SignerSignEx >64 attrs/vals & 1.5MiB blob hr=0x%08lx cb=%lu",
                  (unsigned long)hr, sctx ? (unsigned long)sctx->cbBlob : 0ul);
            if (sctx) pFreeCtx(sctx);
            VirtualFree(big_der, 0, MEM_RELEASE);
        }
        DeleteFileW(signed_pe);
        if (hStore) pCloseStore(hStore, 0);
        pFreeCert(pCert);
    }
    CryptReleaseContext(hProv, 0);
    CryptAcquireContextW(&hProv, cont, NULL, PROV_RSA_AES, CRYPT_DELETEKEYSET);
}

/* ============================================================================
 * 6 & 7. tab.cpp & controls.cpp
 * ============================================================================ */
static void test_tab_and_listbox_caps(void)
{
    HMODULE hcc = LoadLibraryA("comctl32.dll");
    if (hcc) {
        typedef BOOL (WINAPI *icce_t)(const INITCOMMONCONTROLSEX *);
        icce_t pIcce = (icce_t)(void *)GetProcAddress(hcc, "InitCommonControlsEx");
        INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_TAB_CLASSES };
        if (pIcce) pIcce(&icc);
    }

    HWND host = CreateWindowExW(0, L"STATIC", L"", WS_POPUP, 0, 0, 200, 200, NULL, NULL, NULL, NULL);
    CHECK(host != NULL, "CreateWindow host");
    if (!host) return;

    /* 6. tab.cpp: TCM_SETITEMEXTRA > 0x100000 */
    HWND tab = CreateWindowExW(0, L"SysTabControl32", L"", WS_CHILD | WS_VISIBLE, 0, 0, 180, 80, host, NULL, NULL, NULL);
    CHECK(tab != NULL, "CreateWindow SysTabControl32");
    if (tab) {
        const DWORD extra_sz = 0x100100u; /* > old 0x100000 cap */
        CHECK(SendMessageW(tab, TCM_SETITEMEXTRA, (WPARAM)-1, 0) == FALSE, "TCM_SETITEMEXTRA(-1) rejected");
        CHECK(SendMessageW(tab, TCM_SETITEMEXTRA, extra_sz, 0) == TRUE, "TCM_SETITEMEXTRA(0x100100) accepted");

        size_t hdr_sz = offsetof(TCITEMW, lParam);
        BYTE *ins_buf = (BYTE *)VirtualAlloc(NULL, hdr_sz + extra_sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        BYTE *get_buf = (BYTE *)VirtualAlloc(NULL, hdr_sz + extra_sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(ins_buf && get_buf, "VirtualAlloc TCITEM extra buffers");
        if (ins_buf && get_buf) {
            TCITEMW *ti = (TCITEMW *)ins_buf;
            ti->mask = TCIF_TEXT | TCIF_PARAM;
            ti->pszText = (LPWSTR)L"BigExtra";
            BYTE *ep = ins_buf + hdr_sz;
            ep[0] = 0x4A;
            ep[extra_sz / 2] = 0x5B;
            ep[extra_sz - 1] = 0x6C;
            LRESULT idx = SendMessageW(tab, TCM_INSERTITEMW, 0, (LPARAM)ti);
            CHECK(idx == 0, "TCM_INSERTITEMW >1MiB extra idx=%ld", (long)idx);

            TCITEMW *tg = (TCITEMW *)get_buf;
            tg->mask = TCIF_PARAM;
            LRESULT ok = SendMessageW(tab, TCM_GETITEMW, 0, (LPARAM)tg);
            BYTE *gp = get_buf + hdr_sz;
            CHECK(ok == TRUE && gp[0] == 0x4A && gp[extra_sz / 2] == 0x5B && gp[extra_sz - 1] == 0x6C,
                  "TCM_GETITEMW >1MiB extra roundtrip ok=%ld", (long)ok);
        }
        if (ins_buf) VirtualFree(ins_buf, 0, MEM_RELEASE);
        if (get_buf) VirtualFree(get_buf, 0, MEM_RELEASE);
        DestroyWindow(tab);
    }

    /* 7a. controls.cpp: LBS_NODATA select_range > 0x100000 (2.1M range in 5M listbox) */
    HWND lb = CreateWindowExW(0, L"LISTBOX", L"", WS_CHILD | WS_VISIBLE | LBS_OWNERDRAWFIXED | LBS_NODATA | LBS_EXTENDEDSEL,
                              0, 0, 160, 120, host, NULL, NULL, NULL);
    CHECK(lb != NULL, "CreateWindow LBS_NODATA");
    if (lb) {
        CHECK(SendMessageW(lb, LB_SETCOUNT, 5000000, 0) == 0, "LB_SETCOUNT(5000000)");
        CHECK(SendMessageW(lb, LB_SELITEMRANGEEX, 100, 2100100) == 0, "LB_SELITEMRANGEEX(100, 2100100)");
        CHECK(SendMessageW(lb, LB_GETSELCOUNT, 0, 0) == 2100001, "LB_GETSELCOUNT == 2100001 (got %ld)",
              (long)SendMessageW(lb, LB_GETSELCOUNT, 0, 0));
        CHECK(SendMessageW(lb, LB_GETSEL, 99, 0) == 0 &&
              SendMessageW(lb, LB_GETSEL, 100, 0) > 0 &&
              SendMessageW(lb, LB_GETSEL, 1500000, 0) > 0 &&
              SendMessageW(lb, LB_GETSEL, 2100100, 0) > 0 &&
              SendMessageW(lb, LB_GETSEL, 2100101, 0) == 0,
              "LBS_NODATA >1M range boundaries");

        /* Deselect middle subrange [500000, 1500000] */
        CHECK(SendMessageW(lb, LB_SELITEMRANGEEX, 1500000, 500000) == 0, "LB_SELITEMRANGEEX deselect middle");
        CHECK(SendMessageW(lb, LB_GETSELCOUNT, 0, 0) == 1100000, "LB_GETSELCOUNT after split == 1100000 (got %ld)",
              (long)SendMessageW(lb, LB_GETSELCOUNT, 0, 0));
        CHECK(SendMessageW(lb, LB_GETSEL, 499999, 0) > 0 &&
              SendMessageW(lb, LB_GETSEL, 500000, 0) == 0 &&
              SendMessageW(lb, LB_GETSEL, 1500000, 0) == 0 &&
              SendMessageW(lb, LB_GETSEL, 1500001, 0) > 0,
              "LBS_NODATA split range boundaries");

        /* Insert at 200 splits span & leaves 200 unselected; delete at 200 merges back */
        CHECK(SendMessageW(lb, LB_INSERTSTRING, 200, 0) == 200, "LBS_NODATA insert at 200");
        CHECK(SendMessageW(lb, LB_GETSEL, 199, 0) > 0 &&
              SendMessageW(lb, LB_GETSEL, 200, 0) == 0 &&
              SendMessageW(lb, LB_GETSEL, 201, 0) > 0 &&
              SendMessageW(lb, LB_GETSEL, 500000, 0) > 0 &&
              SendMessageW(lb, LB_GETSEL, 500001, 0) == 0 &&
              SendMessageW(lb, LB_GETSELCOUNT, 0, 0) == 1100000,
              "LBS_NODATA shift insert");
        CHECK(SendMessageW(lb, LB_DELETESTRING, 200, 0) == 5000000, "LBS_NODATA delete at 200");
        CHECK(SendMessageW(lb, LB_GETSEL, 200, 0) > 0 &&
              SendMessageW(lb, LB_GETSEL, 499999, 0) > 0 &&
              SendMessageW(lb, LB_GETSEL, 500000, 0) == 0 &&
              SendMessageW(lb, LB_GETSELCOUNT, 0, 0) == 1100000,
              "LBS_NODATA shift delete merge");

        /* 7b. LB_INITSTORAGE > 0x1000000 (old 16M cap) on LBS_NODATA */
        LRESULT cap = SendMessageW(lb, LB_INITSTORAGE, 0x1000001, 0);
        CHECK(cap >= 0x1000001, "LB_INITSTORAGE >0x1000000 on LBS_NODATA cap=%ld", (long)cap);
        DestroyWindow(lb);
    }

    /* Normal listbox LB_INITSTORAGE huge still returns LB_ERRSPACE */
    HWND lb2 = CreateWindowExW(0, L"LISTBOX", L"", WS_CHILD | WS_VISIBLE | LBS_EXTENDEDSEL,
                               0, 0, 160, 120, host, NULL, NULL, NULL);
    if (lb2) {
        CHECK(SendMessageW(lb2, LB_INITSTORAGE, 0x7FFFFFFF, 0x7FFFFFFF) == LB_ERRSPACE,
              "LB_INITSTORAGE huge on normal listbox returns LB_ERRSPACE");
        DestroyWindow(lb2);
    }

    DestroyWindow(host);
}

/* ============================================================================
 * 8 & 9. version.cpp & mmio.cpp (>1024-char long paths)
 * ============================================================================ */
static void wr16(BYTE *p, uint16_t v) { p[0] = (BYTE)v; p[1] = (BYTE)(v >> 8); }
static void wr32(BYTE *p, uint32_t v) { p[0] = (BYTE)v; p[1] = (BYTE)(v >> 8); p[2] = (BYTE)(v >> 16); p[3] = (BYTE)(v >> 24); }

/* Craft a minimal valid PE32 image with a real RT_VERSION resource (version 7.8.9.10). */
static BOOL write_tiny_version_pe(LPCWSTR path)
{
    BYTE pe[1536];
    memset(pe, 0, sizeof(pe));
    /* DOS header */
    pe[0] = 'M'; pe[1] = 'Z';
    wr32(pe + 0x3C, 0x80); /* e_lfanew */
    /* PE signature + COFF header at 0x80 */
    pe[0x80] = 'P'; pe[0x81] = 'E';
    wr16(pe + 0x84, 0x014C); /* IMAGE_FILE_MACHINE_I386 */
    wr16(pe + 0x86, 1);      /* NumberOfSections */
    wr16(pe + 0x94, 0xE0);   /* SizeOfOptionalHeader */
    wr16(pe + 0x96, 0x2102); /* DLL | 32BIT | EXECUTABLE */
    /* Optional header PE32 at 0x98 */
    wr16(pe + 0x98, 0x010B); /* Magic PE32 */
    wr32(pe + 0x98 + 32, 0x1000); /* SectionAlignment */
    wr32(pe + 0x98 + 36, 0x200);  /* FileAlignment */
    wr32(pe + 0x98 + 56, 0x2000); /* SizeOfImage */
    wr32(pe + 0x98 + 60, 0x200);  /* SizeOfHeaders */
    wr32(pe + 0x98 + 92, 16);     /* NumberOfRvaAndSizes */
    /* DataDirectory[2] (RESOURCE) at 0x98 + 96 + 16 = 0x108 */
    wr32(pe + 0x108, 0x1000); /* RVA */
    wr32(pe + 0x10C, 0x200);  /* Size */
    /* Section header ".rsrc" at 0x98 + 0xE0 = 0x178 */
    memcpy(pe + 0x178, ".rsrc", 5);
    wr32(pe + 0x178 + 8,  0x200);  /* VirtualSize */
    wr32(pe + 0x178 + 12, 0x1000); /* VirtualAddress */
    wr32(pe + 0x178 + 16, 0x200);  /* SizeOfRawData */
    wr32(pe + 0x178 + 20, 0x200);  /* PointerToRawData */
    wr32(pe + 0x178 + 36, 0x40000040u); /* INITIALIZED_DATA | READ */

    /* .rsrc section at file offset 0x200 (RVA 0x1000) */
    BYTE *r = pe + 0x200;
    /* Root dir at +0x00: 1 ID entry (RT_VERSION=16) -> subdir at +0x18 */
    wr16(r + 0x0E, 1);
    wr32(r + 0x10, 16);
    wr32(r + 0x14, 0x80000000u | 0x18u);
    /* Name dir at +0x18: 1 ID entry (id=1) -> subdir at +0x30 */
    wr16(r + 0x18 + 0x0E, 1);
    wr32(r + 0x18 + 0x10, 1);
    wr32(r + 0x18 + 0x14, 0x80000000u | 0x30u);
    /* Lang dir at +0x30: 1 ID entry (0x0409) -> data entry at +0x48 */
    wr16(r + 0x30 + 0x0E, 1);
    wr32(r + 0x30 + 0x10, 0x0409);
    wr32(r + 0x30 + 0x14, 0x48u);
    /* IMAGE_RESOURCE_DATA_ENTRY at +0x48 -> VS_VERSIONINFO at +0x60 (RVA 0x1060), size 92 */
    wr32(r + 0x48, 0x1060u);
    wr32(r + 0x4C, 92u);

    /* VS_VERSIONINFO at +0x60: 6B hdr + 32B L"VS_VERSION_INFO\0" + 2B pad (=40) + 52B VS_FIXEDFILEINFO = 92B */
    BYTE *v = r + 0x60;
    wr16(v + 0, 92);  /* wLength */
    wr16(v + 2, 52);  /* wValueLength */
    wr16(v + 4, 0);   /* wType (binary) */
    const WCHAR key[] = L"VS_VERSION_INFO";
    memcpy(v + 6, key, sizeof(key)); /* 16 WCHARs = 32 bytes -> offset 38, aligned to 40 */
    BYTE *ffi = v + 40;
    wr32(ffi + 0,  0xFEEF04BDu); /* dwSignature */
    wr32(ffi + 4,  0x00010000u); /* dwStrucVersion */
    wr32(ffi + 8,  0x00070008u); /* dwFileVersionMS = 7.8 */
    wr32(ffi + 12, 0x0009000Au); /* dwFileVersionLS = 9.10 */
    wr32(ffi + 16, 0x00070008u); /* dwProductVersionMS */
    wr32(ffi + 20, 0x0009000Au); /* dwProductVersionLS */

    HANDLE hf = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) return FALSE;
    DWORD wr = 0;
    BOOL ok = WriteFile(hf, pe, sizeof(pe), &wr, NULL) && wr == sizeof(pe);
    CloseHandle(hf);
    return ok;
}

static void test_version_and_mmio_long_paths(void)
{
    HMODULE hv = LoadLibraryA("version.dll");
    HMODULE hm = LoadLibraryA("winmm.dll");
    CHECK(hv != NULL && hm != NULL, "LoadLibrary version/winmm");
    if (!hv || !hm) return;

    typedef DWORD (WINAPI *gvis_t)(LPCWSTR, DWORD *);
    typedef BOOL  (WINAPI *gvi_t)(LPCWSTR, DWORD, DWORD, LPVOID);
    typedef BOOL  (WINAPI *vqv_t)(LPCVOID, LPCWSTR, LPVOID *, PUINT);
    typedef DWORD (WINAPI *vff_t)(DWORD, LPCWSTR, LPCWSTR, LPCWSTR, LPWSTR, PUINT, LPWSTR, PUINT);
    typedef HMMIO (WINAPI *mopen_t)(LPWSTR, LPMMIOINFO, DWORD);
    typedef LONG  (WINAPI *mread_t)(HMMIO, HPSTR, LONG);
    typedef MMRESULT (WINAPI *mclose_t)(HMMIO, UINT);

    gvis_t   pGvis   = (gvis_t)(void *)GetProcAddress(hv, "GetFileVersionInfoSizeW");
    gvi_t    pGvi    = (gvi_t)(void *)GetProcAddress(hv, "GetFileVersionInfoW");
    vqv_t    pVqv    = (vqv_t)(void *)GetProcAddress(hv, "VerQueryValueW");
    vff_t    pVff    = (vff_t)(void *)GetProcAddress(hv, "VerFindFileW");
    mopen_t  pMOpen  = (mopen_t)(void *)GetProcAddress(hm, "mmioOpenW");
    mread_t  pMRead  = (mread_t)(void *)GetProcAddress(hm, "mmioRead");
    mclose_t pMClose = (mclose_t)(void *)GetProcAddress(hm, "mmioClose");
    CHECK(pGvis && pGvi && pVqv && pVff && pMOpen && pMRead && pMClose, "version/winmm exports loaded");
    if (!pGvis || !pGvi || !pVqv || !pVff || !pMOpen || !pMRead || !pMClose) return;

    /* Create a deep directory path > 1100 WCHARs (> MAX_PATH and > old 1024-char buffers) */
    WCHAR base[MAX_PATH];
    DWORD bn = GetTempPathW(MAX_PATH, base);
    CHECK(bn > 0 && bn < MAX_PATH, "GetTempPathW");
    WCHAR orig_cwd[2048];
    DWORD orig_cwd_len = GetCurrentDirectoryW(2048, orig_cwd);

    WCHAR deep[2048];
    swprintf(deep, 2048, L"%sh32_lp_%lu", base, (unsigned long)GetCurrentProcessId());
    CHECK(CreateDirectoryW(deep, NULL) || GetLastError() == ERROR_ALREADY_EXISTS, "mkdir root");

    WCHAR segs[24][2048];
    int nsegs = 0;
    wcscpy(segs[nsegs++], deep);
    while (wcslen(deep) < 1100 && nsegs < 24) {
        wcscat(deep, L"\\d_0123456789_abcdefghij_0123456789_abcdefghij_0123456789");
        CHECK(CreateDirectoryW(deep, NULL) || GetLastError() == ERROR_ALREADY_EXISTS, "mkdir level %d", nsegs);
        wcscpy(segs[nsegs++], deep);
    }
    CHECK(wcslen(deep) >= 1100, "deep dir len=%lu >= 1100", (unsigned long)wcslen(deep));

    /* Write our crafted version PE + an mmio data file inside the >1100-char dir */
    const WCHAR *ver_name = L"h32_long_ver.dll";
    const WCHAR *mmio_name = L"h32_long_snd.bin";
    WCHAR ver_full[2048], mmio_full[2048];
    swprintf(ver_full, 2048, L"%ls\\%ls", deep, ver_name);
    swprintf(mmio_full, 2048, L"%ls\\%ls", deep, mmio_name);

    CHECK(write_tiny_version_pe(ver_full), "write tiny version PE at >1100-char path");
    {
        HANDLE hf = CreateFileW(mmio_full, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "create mmio file at >1100-char path");
        if (hf != INVALID_HANDLE_VALUE) {
            const char payload[] = "H32_LONG_MMIO_OK";
            DWORD wr = 0;
            WriteFile(hf, payload, (DWORD)strlen(payload), &wr, NULL);
            CloseHandle(hf);
        }
    }

    /* 8a. Direct >1100-char path GetFileVersionInfoSizeW / GetFileVersionInfoW / VerQueryValueW */
    DWORD dummy = 0;
    DWORD vsz = pGvis(ver_full, &dummy);
    CHECK(vsz >= 92, "GetFileVersionInfoSizeW direct >1100-char path vsz=%lu gle=%lu",
          (unsigned long)vsz, (unsigned long)GetLastError());
    if (vsz >= 92) {
        BYTE *vbuf = (BYTE *)malloc(vsz);
        VS_FIXEDFILEINFO *ffi = NULL;
        UINT flen = 0;
        CHECK(vbuf && pGvi(ver_full, 0, vsz, vbuf) &&
              pVqv(vbuf, L"\\", (LPVOID *)&ffi, &flen) &&
              ffi && ffi->dwFileVersionMS == 0x00070008u && ffi->dwFileVersionLS == 0x0009000Au,
              "GetFileVersionInfoW direct >1100-char version=7.8.9.10");
        free(vbuf);
    }

    /* Save PATH and prepend deep (>1100-char) dir so SearchPathW resolves bare names from >1100-char dir */
    DWORD old_path_len = GetEnvironmentVariableW(L"PATH", NULL, 0);
    WCHAR *old_path = (WCHAR *)malloc(((size_t)old_path_len + 1) * sizeof(WCHAR));
    if (old_path) {
        if (old_path_len > 0) GetEnvironmentVariableW(L"PATH", old_path, old_path_len);
        else old_path[0] = 0;
        size_t new_cap = wcslen(deep) + 2 + wcslen(old_path) + 1;
        WCHAR *new_path = (WCHAR *)malloc(new_cap * sizeof(WCHAR));
        if (new_path) {
            swprintf(new_path, new_cap, L"%ls;%ls", deep, old_path);
            SetEnvironmentVariableW(L"PATH", new_path);
            free(new_path);
        }
    }

    /* 8b. Bare name GetFileVersionInfoSizeW via SearchPathW (>1024-char path in version.cpp:418) */
    vsz = pGvis(ver_name, &dummy);
    CHECK(vsz >= 92, "GetFileVersionInfoSizeW bare name via SearchPathW >1100-char vsz=%lu gle=%lu",
          (unsigned long)vsz, (unsigned long)GetLastError());
    if (vsz >= 92) {
        BYTE *vbuf = (BYTE *)malloc(vsz);
        VS_FIXEDFILEINFO *ffi = NULL;
        UINT flen = 0;
        CHECK(vbuf && pGvi(ver_name, 0, vsz, vbuf) &&
              pVqv(vbuf, L"\\", (LPVOID *)&ffi, &flen) &&
              ffi && ffi->dwFileVersionMS == 0x00070008u && ffi->dwFileVersionLS == 0x0009000Au,
              "GetFileVersionInfoW bare name via SearchPathW >1100-char");
        free(vbuf);
    }

    /* 9. mmioOpenW bare name via SearchPathW fallback (>1024-char path in mmio.cpp:555) */
    {
        WCHAR nm[64];
        wcscpy(nm, mmio_name);
        HMMIO hmm = pMOpen(nm, NULL, MMIO_READ);
        CHECK(hmm != NULL, "mmioOpenW bare name via SearchPathW >1100-char");
        if (hmm) {
            char rbuf[32];
            memset(rbuf, 0, sizeof(rbuf));
            LONG rn = pMRead(hmm, rbuf, 16);
            CHECK(rn == 16 && memcmp(rbuf, "H32_LONG_MMIO_OK", 16) == 0,
                  "mmioRead >1100-char SearchPathW rn=%ld buf=%.16s", (long)rn, rbuf);
            pMClose(hmm, 0);
        }
    }

    /* Restore PATH */
    if (old_path) {
        SetEnvironmentVariableW(L"PATH", old_path);
        free(old_path);
    }

    /* 8c. VerFindFileW with CWD set to >1100-char dir (> MAX_PATH in version.cpp:1088) */
    CHECK(SetCurrentDirectoryW(deep), "SetCurrentDirectoryW >1100-char gle=%lu", (unsigned long)GetLastError());
    {
        WCHAR cur_dir[2048], dst_dir[2048];
        UINT cur_len = 2048, dst_len = 2048;
        memset(cur_dir, 0, sizeof(cur_dir));
        memset(dst_dir, 0, sizeof(dst_dir));
        DWORD vr = pVff(0, ver_name, NULL, NULL, cur_dir, &cur_len, dst_dir, &dst_len);
        CHECK((vr & 4u /* VFF_BUFFTOOSMALL */) == 0 && _wcsicmp(cur_dir, deep) == 0,
              "VerFindFileW >1100-char CWD vr=0x%lx cur_len=%u got_len=%lu",
              (unsigned long)vr, cur_len, (unsigned long)wcslen(cur_dir));
    }

    /* Restore CWD and clean up */
    if (orig_cwd_len > 0) SetCurrentDirectoryW(orig_cwd);
    DeleteFileW(ver_full);
    DeleteFileW(mmio_full);
    for (int i = nsegs - 1; i >= 0; i--) RemoveDirectoryW(segs[i]);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);

    test_wia_caps();
    test_mapi32_caps();
    test_prntvpt_caps();
    test_powrprof_caps();
    test_mssign32_caps();
    test_tab_and_listbox_caps();
    test_version_and_mmio_long_paths();

    CoUninitialize();
    if (g_fails == 0) {
        printf("TEST_H32_CAPS_PATHS_1440 OK\n");
        fflush(stdout);
        return 0;
    }
    printf("TEST_H32_CAPS_PATHS_1440 FAILED (%d failures)\n", g_fails);
    fflush(stdout);
    return 1;
}
