/* Wave 1131: regression tests for bugs caught by Pass #3 libFuzzer/ASan/UBSan expansion:
 *  1. oleaut32_typelib: TypeInfoImpl::build_disp() infinite recursion / stack overflow when
 *     a TKIND_DISPATCH type has a raw dispatch_href with upper owner-index bits (0xFC000000) set.
 *  2. mfplat: MFCreateWaveFormatExFromMFMediaType shift-exponent UB ((1u << ch) - 1) for ch >= 32.
 *  3. mfformat: MFGetStrideForBitmapInfoHeader INT32_MIN negation UB and
 *     MFInitMediaTypeFromVideoInfoHeader2 signed LONG subtraction overflow on extreme rcSource.
 */
#define COBJMACROS
#include <windows.h>
#include <oleauto.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, msg) do { \
    if (!(cond)) { printf("FAIL: %s (line %d)\n", msg, __LINE__); g_fail++; } \
} while (0)

static void put_u32(uint8_t *b, size_t o, uint32_t v) { memcpy(b + o, &v, 4); }
static void put_i32(uint8_t *b, size_t o, int32_t v)  { memcpy(b + o, &v, 4); }

/* 1. Crafted MSFT TypeLib that previously triggered stack overflow in TypeInfoImpl::build_disp() */
static void test_typelib_build_disp_no_recursion(void)
{
    uint8_t tlb[0x1C0];
    memset(tlb, 0, sizeof tlb);

    /* MSFT header (0x54) + 1 type offset (4) + 15 segments (240) = 0x148 */
    const size_t seg0 = 0x58;
    const size_t ti_off = seg0 + 15 * 16; /* 0x148 */
    const size_t name_off = ti_off + 0x64; /* 0x1AC */

    put_u32(tlb, 0x00, 0x5446534Du); /* "MSFT" */
    put_i32(tlb, 0x08, -1);          /* guid */
    put_u32(tlb, 0x14, 1);           /* SYS_WIN32 */
    put_i32(tlb, 0x20, 1);           /* ntypes = 1 */
    put_i32(tlb, 0x24, -1);          /* doc */
    put_i32(tlb, 0x38, 0);           /* lib name offset 0 in S_NAME */
    put_i32(tlb, 0x3C, -1);          /* helpfile */
    put_i32(tlb, 0x40, -1);          /* cust */
    put_u32(tlb, 0x4C, 0xFFFF7AFFu); /* dispatch_href with upper owner bits 0xFC000000 set */
    put_u32(tlb, 0x54, 0);           /* type[0] offset */

    for (size_t s = 0; s < 15; s++) {
        put_i32(tlb, seg0 + s * 16, -1);
        put_i32(tlb, seg0 + s * 16 + 4, 0);
    }
    put_i32(tlb, seg0 + 0 * 16, (int32_t)ti_off);
    put_i32(tlb, seg0 + 0 * 16 + 4, 0x64);
    put_i32(tlb, seg0 + 7 * 16, (int32_t)name_off);
    put_i32(tlb, seg0 + 7 * 16 + 4, 16);

    /* S_TYPEINFO[0]: TKIND_DISPATCH (4), syntax-2 base dt1 = 0 (points to self) */
    put_u32(tlb, ti_off + 0x00, 4);    /* TKIND_DISPATCH */
    put_i32(tlb, ti_off + 0x2C, -1);   /* guid */
    put_i32(tlb, ti_off + 0x34, 0);    /* name */
    put_i32(tlb, ti_off + 0x3C, -1);   /* doc */
    put_i32(tlb, ti_off + 0x48, 0);    /* datatype1 = href 0 (type[0]) */
    put_i32(tlb, ti_off + 0x4C, -1);   /* datatype2 */
    put_i32(tlb, ti_off + 0x54, -1);   /* cust */

    /* S_NAME[0]: "Foo" */
    put_u32(tlb, name_off + 0, 0xFFFFFFFFu);
    put_u32(tlb, name_off + 4, 0xFFFFFFFFu);
    tlb[name_off + 8] = 3;
    memcpy(tlb + name_off + 12, "Foo", 3);

    WCHAR tmp_dir[MAX_PATH], tmp_path[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tmp_dir);
    CHECK(n > 0 && n < MAX_PATH, "GetTempPathW");
    UINT u = GetTempFileNameW(tmp_dir, L"tlb", 0, tmp_path);
    CHECK(u != 0, "GetTempFileNameW");

    HANDLE hf = CreateFileW(tmp_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW temp tlb");
    DWORD written = 0;
    CHECK(WriteFile(hf, tlb, (DWORD)sizeof tlb, &written, NULL) && written == sizeof tlb, "WriteFile temp tlb");
    CloseHandle(hf);

    HMODULE h_oleaut = LoadLibraryA("oleaut32.dll");
    CHECK(h_oleaut != NULL, "LoadLibrary oleaut32");
    typedef HRESULT (WINAPI *pLoadTypeLibEx_t)(LPCOLESTR, REGKIND, ITypeLib **);
    pLoadTypeLibEx_t pLoadTypeLibEx = (pLoadTypeLibEx_t)(void *)GetProcAddress(h_oleaut, "LoadTypeLibEx");
    CHECK(pLoadTypeLibEx != NULL, "GetProcAddress LoadTypeLibEx");

    ITypeLib *tl = NULL;
    HRESULT hr = pLoadTypeLibEx(tmp_path, REGKIND_NONE, &tl);
    CHECK(SUCCEEDED(hr) && tl != NULL, "LoadTypeLibEx crafted MSFT");
    if (tl) {
        ITypeInfo *ti = NULL;
        hr = ITypeLib_GetTypeInfo(tl, 0, &ti);
        CHECK(SUCCEEDED(hr) && ti != NULL, "GetTypeInfo(0)");
        if (ti) {
            /* Triggers nfuncs() -> build_disp() which previously stack-overflowed */
            TYPEATTR *ta = NULL;
            hr = ITypeInfo_GetTypeAttr(ti, &ta);
            CHECK(SUCCEEDED(hr) && ta != NULL, "GetTypeAttr without stack overflow");
            if (ta) {
                CHECK(ta->typekind == TKIND_DISPATCH, "typekind == TKIND_DISPATCH");
                ITypeInfo_ReleaseTypeAttr(ti, ta);
            }
            HREFTYPE href = 0;
            hr = ITypeInfo_GetRefTypeOfImplType(ti, 0, &href);
            CHECK(SUCCEEDED(hr) && href == (HREFTYPE)0xFFFF7AFFu, "GetRefTypeOfImplType returns dispatch_href");
            ITypeInfo *ref = NULL;
            hr = ITypeInfo_GetRefTypeInfo(ti, href, &ref);
            CHECK(FAILED(hr) && ref == NULL, "GetRefTypeInfo rejects invalid dispatch_href cleanly");
            ITypeInfo_Release(ti);
        }
        ITypeLib_Release(tl);
    }

    DeleteFileW(tmp_path);
}

/* Minimal COM/MF ABI definitions so we don't depend on MinGW MF header versions */
typedef struct IMFAttributes_min IMFAttributes_min;
typedef struct IMFAttributes_minVtbl {
    HRESULT (WINAPI *QueryInterface)(IMFAttributes_min *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMFAttributes_min *);
    ULONG   (WINAPI *Release)(IMFAttributes_min *);
    HRESULT (WINAPI *GetItem)(IMFAttributes_min *, REFGUID, void *);
    HRESULT (WINAPI *GetItemType)(IMFAttributes_min *, REFGUID, UINT32 *);
    HRESULT (WINAPI *CompareItem)(IMFAttributes_min *, REFGUID, const void *, BOOL *);
    HRESULT (WINAPI *Compare)(IMFAttributes_min *, IMFAttributes_min *, UINT32, BOOL *);
    HRESULT (WINAPI *GetUINT32)(IMFAttributes_min *, REFGUID, UINT32 *);
    HRESULT (WINAPI *GetUINT64)(IMFAttributes_min *, REFGUID, UINT64 *);
    HRESULT (WINAPI *GetDouble)(IMFAttributes_min *, REFGUID, double *);
    HRESULT (WINAPI *GetGUID)(IMFAttributes_min *, REFGUID, GUID *);
    HRESULT (WINAPI *GetStringLength)(IMFAttributes_min *, REFGUID, UINT32 *);
    HRESULT (WINAPI *GetString)(IMFAttributes_min *, REFGUID, LPWSTR, UINT32, UINT32 *);
    HRESULT (WINAPI *GetAllocatedString)(IMFAttributes_min *, REFGUID, LPWSTR *, UINT32 *);
    HRESULT (WINAPI *GetBlobSize)(IMFAttributes_min *, REFGUID, UINT32 *);
    HRESULT (WINAPI *GetBlob)(IMFAttributes_min *, REFGUID, UINT8 *, UINT32, UINT32 *);
    HRESULT (WINAPI *GetAllocatedBlob)(IMFAttributes_min *, REFGUID, UINT8 **, UINT32 *);
    HRESULT (WINAPI *GetUnknown)(IMFAttributes_min *, REFGUID, REFIID, void **);
    HRESULT (WINAPI *SetItem)(IMFAttributes_min *, REFGUID, const void *);
    HRESULT (WINAPI *DeleteItem)(IMFAttributes_min *, REFGUID);
    HRESULT (WINAPI *DeleteAllItems)(IMFAttributes_min *);
    HRESULT (WINAPI *SetUINT32)(IMFAttributes_min *, REFGUID, UINT32);
    HRESULT (WINAPI *SetUINT64)(IMFAttributes_min *, REFGUID, UINT64);
    HRESULT (WINAPI *SetDouble)(IMFAttributes_min *, REFGUID, double);
    HRESULT (WINAPI *SetGUID)(IMFAttributes_min *, REFGUID, REFGUID);
} IMFAttributes_minVtbl;
struct IMFAttributes_min { const IMFAttributes_minVtbl *lpVtbl; };

#pragma pack(push, 1)
typedef struct {
    WORD  wFormatTag;
    WORD  nChannels;
    DWORD nSamplesPerSec;
    DWORD nAvgBytesPerSec;
    WORD  nBlockAlign;
    WORD  wBitsPerSample;
    WORD  cbSize;
    WORD  wValidBitsPerSample;
    DWORD dwChannelMask;
    GUID  SubFormat;
} WFX_EXT;
typedef struct {
    RECT rcSource;
    RECT rcTarget;
    DWORD dwBitRate;
    DWORD dwBitErrorRate;
    int64_t AvgTimePerFrame;
    DWORD dwInterlaceFlags;
    DWORD dwCopyProtectFlags;
    DWORD dwPictAspectRatioX;
    DWORD dwPictAspectRatioY;
    DWORD dwControlFlags;
    DWORD dwReserved2;
    BITMAPINFOHEADER bmiHeader;
} VIH2_MIN;
typedef struct {
    WORD fx; SHORT x;
    WORD fy; SHORT y;
    LONG cx; LONG cy;
} MFVA_MIN;
#pragma pack(pop)

static const GUID kMF_MT_MAJOR_TYPE           = { 0x48eba18e, 0xf8c9, 0x4687, { 0xbf, 0x11, 0x0a, 0x74, 0xc9, 0xf9, 0x6a, 0x8f } };
static const GUID kMF_MT_SUBTYPE              = { 0xf7e34c9a, 0x42e8, 0x4714, { 0xb7, 0x4b, 0xcb, 0x29, 0xd7, 0x2c, 0x35, 0xe5 } };
static const GUID kMFMediaType_Audio          = { 0x73647561, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID kMFAudioFormat_PCM          = { 0x00000001, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID kMF_MT_AUDIO_NUM_CHANNELS   = { 0x37e48bf5, 0x645e, 0x4c5b, { 0x89, 0xde, 0xad, 0xa9, 0xe2, 0x9b, 0x69, 0x6a } };
static const GUID kMF_MT_AUDIO_SAMPLES_PER_S  = { 0x5faeeae7, 0x0290, 0x4c31, { 0x9e, 0x8a, 0xc5, 0x34, 0xf6, 0x8d, 0x9d, 0xba } };
static const GUID kMF_MT_AUDIO_BITS_PER_SAMP  = { 0xf2deb57f, 0x40fa, 0x4764, { 0xaa, 0x33, 0xed, 0x4f, 0x2d, 0x1f, 0xf6, 0x69 } };
static const GUID kMF_MT_PAN_SCAN_APERTURE    = { 0x79614dde, 0x9187, 0x48fb, { 0xb8, 0xc7, 0x4d, 0x52, 0x68, 0x9d, 0xe6, 0x49 } };

/* 2 & 3. MFCreateWaveFormatExFromMFMediaType ch>=32 + MFGetStrideForBitmapInfoHeader INT_MIN + VIH2 rcSource */
static void test_mfplat_and_mfformat_ub_fixes(void)
{
    HMODULE h_mf = LoadLibraryA("mfplat.dll");
    HMODULE h_ole32 = LoadLibraryA("ole32.dll");
    CHECK(h_mf != NULL && h_ole32 != NULL, "LoadLibrary mfplat/ole32");
    if (!h_mf || !h_ole32) return;

    typedef HRESULT (WINAPI *pMFCreateMediaType_t)(IMFAttributes_min **);
    typedef HRESULT (WINAPI *pMFCreateWfx_t)(IMFAttributes_min *, void **, UINT32 *, UINT32);
    typedef HRESULT (WINAPI *pMFGetStride_t)(DWORD, DWORD, LONG *);
    typedef HRESULT (WINAPI *pMFInitVih2_t)(IMFAttributes_min *, const VIH2_MIN *, UINT32, const GUID *);
    typedef void    (WINAPI *pCoTaskMemFree_t)(void *);

    pMFCreateMediaType_t pCreateMT = (pMFCreateMediaType_t)(void *)GetProcAddress(h_mf, "MFCreateMediaType");
    pMFCreateWfx_t pCreateWfx = (pMFCreateWfx_t)(void *)GetProcAddress(h_mf, "MFCreateWaveFormatExFromMFMediaType");
    pMFGetStride_t pGetStride = (pMFGetStride_t)(void *)GetProcAddress(h_mf, "MFGetStrideForBitmapInfoHeader");
    pMFInitVih2_t pInitVih2 = (pMFInitVih2_t)(void *)GetProcAddress(h_mf, "MFInitMediaTypeFromVideoInfoHeader2");
    pCoTaskMemFree_t pCoFree = (pCoTaskMemFree_t)(void *)GetProcAddress(h_ole32, "CoTaskMemFree");
    CHECK(pCreateMT && pCreateWfx && pGetStride && pInitVih2 && pCoFree, "MF/ole32 exports resolved");

    /* 2. ch == 32 and ch == 63593 must saturate default dwChannelMask to 0xFFFFFFFF without shift UB */
    UINT32 test_ch[3] = { 4, 32, 63593 };
    DWORD expect_mask[3] = { 0xFu, 0xFFFFFFFFu, 0xFFFFFFFFu };
    for (int i = 0; i < 3; i++) {
        IMFAttributes_min *mt = NULL;
        CHECK(SUCCEEDED(pCreateMT(&mt)) && mt != NULL, "MFCreateMediaType audio");
        mt->lpVtbl->SetGUID(mt, &kMF_MT_MAJOR_TYPE, &kMFMediaType_Audio);
        mt->lpVtbl->SetGUID(mt, &kMF_MT_SUBTYPE, &kMFAudioFormat_PCM);
        mt->lpVtbl->SetUINT32(mt, &kMF_MT_AUDIO_NUM_CHANNELS, test_ch[i]);
        mt->lpVtbl->SetUINT32(mt, &kMF_MT_AUDIO_SAMPLES_PER_S, 48000);
        mt->lpVtbl->SetUINT32(mt, &kMF_MT_AUDIO_BITS_PER_SAMP, 16);
        void *wfx = NULL;
        UINT32 wfx_sz = 0;
        HRESULT hr = pCreateWfx(mt, &wfx, &wfx_sz, 0);
        CHECK(SUCCEEDED(hr) && wfx != NULL && wfx_sz >= sizeof(WFX_EXT), "MFCreateWaveFormatExFromMFMediaType");
        if (wfx && wfx_sz >= sizeof(WFX_EXT)) {
            WFX_EXT *ext = (WFX_EXT *)wfx;
            CHECK(ext->wFormatTag == 0xFFFE, "extensible wFormatTag");
            CHECK(ext->dwChannelMask == expect_mask[i], "default dwChannelMask matches");
        }
        if (wfx) pCoFree(wfx);
        mt->lpVtbl->Release(mt);
    }

    /* 3a. MFGetStrideForBitmapInfoHeader: D3DFMT_X8R8G8B8 (22) with width 0x20000000 -> stride 0x80000000 (INT32_MIN) */
    LONG stride = 0;
    CHECK(pGetStride(22 /* D3DFMT_X8R8G8B8 */, 3, &stride) == S_OK && stride == -12, "MFGetStride normal width");
    CHECK(pGetStride(22 /* D3DFMT_X8R8G8B8 */, 0x20000000u, &stride) == S_OK && stride == (LONG)0x80000000u, "MFGetStride INT32_MIN width");

    /* 3b. MFInitMediaTypeFromVideoInfoHeader2: extreme rcSource + INT32_MIN stride without signed overflow UB */
    IMFAttributes_min *vmt = NULL;
    CHECK(SUCCEEDED(pCreateMT(&vmt)) && vmt != NULL, "MFCreateMediaType video");
    VIH2_MIN vih2;
    memset(&vih2, 0, sizeof vih2);
    vih2.rcSource.left   =  1291848959;
    vih2.rcSource.right  = -1627389810;
    vih2.rcSource.top    =  1000000000;
    vih2.rcSource.bottom = -1500000000;
    vih2.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    vih2.bmiHeader.biWidth = 0x20000000;
    vih2.bmiHeader.biHeight = -1;
    vih2.bmiHeader.biPlanes = 1;
    vih2.bmiHeader.biBitCount = 32;
    HRESULT hr = pInitVih2(vmt, &vih2, (UINT32)sizeof vih2, NULL);
    CHECK(SUCCEEDED(hr), "MFInitMediaTypeFromVideoInfoHeader2 extreme rcSource");
    MFVA_MIN area;
    memset(&area, 0, sizeof area);
    UINT32 got = 0;
    hr = vmt->lpVtbl->GetBlob(vmt, &kMF_MT_PAN_SCAN_APERTURE, (UINT8 *)&area, (UINT32)sizeof area, &got);
    CHECK(SUCCEEDED(hr) && got == sizeof area, "MF_MT_PAN_SCAN_APERTURE set");
    CHECK(area.cx == (LONG)((DWORD)vih2.rcSource.right - (DWORD)vih2.rcSource.left), "aperture cx wrapped cleanly");
    CHECK(area.cy == (LONG)((DWORD)vih2.rcSource.bottom - (DWORD)vih2.rcSource.top), "aperture cy wrapped cleanly");
    vmt->lpVtbl->Release(vmt);
}

int main(void)
{
    test_typelib_build_disp_no_recursion();
    test_mfplat_and_mfformat_ub_fixes();
    if (g_fail) {
        printf("WAVE_1131 FAIL (%d)\n", g_fail);
        return 1;
    }
    printf("WAVE_1131 OK\n");
    return 0;
}
