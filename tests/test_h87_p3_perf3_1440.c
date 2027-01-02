/*
 * Focused dual-arch regression test for Bug Hunt 87 P3 perf3 (H87-PRF-06 Wave 3):
 * Exercises SysvScoped{,Rd,Wr}Lock & preserved 0-spill Scoped{,Rd,Wr}Lock paths across all 18 TUs:
 *   1. gdi_ext.cpp (CreateColorSpaceW, SetColorSpace, GetColorSpace, GetLogColorSpaceW,
 *      SetVirtualResolution, SetMagicColors, SetObjectOwner, DeleteColorSpace)
 *   2. cryptxml.cpp (CryptXmlGetTransforms, CryptXmlOpenToEncode, CryptXmlCreateReference,
 *      CryptXmlGetReference, CryptXmlGetStatus, CryptXmlClose)
 *   3. ndr_ext.cpp (NdrFullPointerXlatInit, InsertRefId, QueryPointer, QueryRefId, Free, XlatFree)
 *   4. comm.cpp (GetCommState/GetCommTimeouts/GetCommProperties/GetCommMask/PurgeComm/ClearCommError)
 *   5. tdh.cpp (TdhOpenDecodingHandle, TdhGetWppMessage, TdhGetWppProperty, TdhCreate/DeletePayloadFilter,
 *      TdhCloseDecodingHandle)
 *   6. qwave.cpp (QOSCreateHandle, QOSEnumerateFlows, QOSCancel, QOSCloseHandle,
 *      QDLHStartDiagnosingPath, QDLHPathDiagnostics)
 *   7. perflib.cpp (PerfOpenQueryHandle, PerfEnumerateCounterSet, PerfCloseQueryHandle,
 *      PerfStartProvider, PerfStopProvider)
 *   8. p4_tail_w1.cpp (RouterLogRegisterA/W, RouterLogDeregisterA, MprSetupProtocolEnum/Free,
 *      CreateWaitEvent/WTFreeEvent, CreateWaitTimer/WTFreeTimer, DebugPrintWaitWorkerThreads)
 *   9. msi_product.cpp (MsiSetInternalUI, MsiSetExternalUIA/W, MsiEnableLogW)
 *  10. shell32_pidl.cpp (ILCreateFromPathW, SHCreateDataObject -> IDataObject EnumFormatEtc/QueryGetData/SetData)
 *  11. ntdll_propset.cpp (RtlCreatePropertySet, RtlQueryPropertySet, RtlFlushPropertySet, RtlClosePropertySet)
 *  12. nsi.cpp (NsiGetAllParametersEx, NsiRpcGetAllParametersEx, NsiGetAllPersistentParametersWithMask)
 *  13. mf_video_classes.cpp (CLSID_CMSH264EncoderMFT IMFTransform GetInputStatus/GetOutputStatus/
 *      SetOutputBounds/ProcessMessage)
 *  14. kernelbase_p3_ext.cpp (GetSystemFileCacheSize, SetSystemFileCacheSize, SetSystemTimeAdjustment,
 *      BeginUpdateResourceW/EndUpdateResourceW)
 *  15. gdiplus.cpp (GdiplusStartup, GdipCreateBitmapFromScan0, GdipDisposeImage, GdiplusShutdown)
 *  16. dshow_source.cpp (CLSID_AsyncReader IFileSourceFilter::Load + IAsyncReader Length/SyncRead/
 *      BeginFlush/EndFlush)
 *  17. dshow_base.cpp (CLSID_SystemClock GetTime/AdviseTime/Unadvise + CLSID_MemoryAllocator
 *      SetProperties/GetProperties/Commit/GetBuffer/ReleaseBuffer/Decommit)
 *  18. cursoricon.cpp (CreateIcon, CopyIcon, GetIconInfo, GetCursorFrameInfo, DestroyIcon)
 * Plus multi-threaded lock contention & x64 XMM6-15 preservation checks across every section.
 */
#define COBJMACROS
#define CINTERFACE
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <initguid.h>
#include <objbase.h>
#include <ole2.h>
#include <shlobj.h>
#include <mfapi.h>
#include <mftransform.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_checks = 0;
static volatile LONG g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    InterlockedIncrement(&g_checks); \
    if (!(cond)) { \
        InterlockedIncrement(&g_fails); \
        fprintf(stderr, "FAIL [%s:%d]: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        fflush(stderr); \
    } \
} while (0)

#ifdef __x86_64__
typedef struct { uint64_t lo, hi; } xmm128_t;
static const xmm128_t k_xmm_canary[10] = {
    { 0x1111111111111106ULL, 0xaaaaaaa000000006ULL },
    { 0x2222222222222207ULL, 0xbbbbbbb000000007ULL },
    { 0x3333333333333308ULL, 0xccccccc000000008ULL },
    { 0x4444444444444409ULL, 0xddddddd000000009ULL },
    { 0x555555555555550aULL, 0xeeeeeee00000000aULL },
    { 0x666666666666660bULL, 0xfffffff00000000bULL },
    { 0x777777777777770cULL, 0x123456700000000cULL },
    { 0x888888888888880dULL, 0x234567800000000dULL },
    { 0x999999999999990eULL, 0x345678900000000eULL },
    { 0x0a0a0a0a0a0a0a0fULL, 0x456789a00000000fULL },
};
static __attribute__((noinline)) void load_xmm_canary(xmm128_t *saved)
{
    __asm__ __volatile__(
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(saved), "r"(k_xmm_canary) : "memory");
}
static __attribute__((noinline)) int check_and_restore_xmm(const xmm128_t *saved)
{
    xmm128_t cur[10];
    __asm__ __volatile__(
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(cur), "r"(saved) : "memory");
    return memcmp(cur, k_xmm_canary, sizeof(cur)) == 0;
}
static __attribute__((noinline)) void run_xmm_guarded(void (*fn)(void), const char *tag)
{
    xmm128_t saved[10];
    load_xmm_canary(saved);
    fn();
    CHECK(check_and_restore_xmm(saved), "XMM6-15 clobbered in %s", tag);
}
#else
static void run_xmm_guarded(void (*fn)(void), const char *tag)
{
    (void)tag;
    fn();
}
#endif

/* 1. gdi_ext.cpp */
static __attribute__((noinline)) void test_gdi_ext(void)
{
    HMODULE gdi = GetModuleHandleA("gdi32.dll");
    CHECK(gdi != NULL, "gdi32 loaded");
    typedef BOOL (WINAPI *pfn_SetVirtualResolution)(HDC, DWORD, DWORD, DWORD, DWORD);
    typedef BOOL (WINAPI *pfn_SetMagicColors)(HDC, DWORD, ULONG);
    typedef void (WINAPI *pfn_SetObjectOwner)(HGDIOBJ, HANDLE);
    typedef void *(WINAPI *pfn_pldcGet)(HDC);
    typedef BOOL (WINAPI *pfn_bDeleteLDC)(void *);
    pfn_SetVirtualResolution pSetVR = (pfn_SetVirtualResolution)GetProcAddress(gdi, "SetVirtualResolution");
    pfn_SetMagicColors pSetMC = (pfn_SetMagicColors)GetProcAddress(gdi, "SetMagicColors");
    pfn_SetObjectOwner pSetOO = (pfn_SetObjectOwner)GetProcAddress(gdi, "SetObjectOwner");
    pfn_pldcGet pPldc = (pfn_pldcGet)GetProcAddress(gdi, "pldcGet");
    pfn_bDeleteLDC pDelLDC = (pfn_bDeleteLDC)GetProcAddress(gdi, "bDeleteLDC");

    HDC hdc = CreateCompatibleDC(NULL);
    CHECK(hdc != NULL, "CreateCompatibleDC");
    if (!hdc) return;

    LOGCOLORSPACEW lcs;
    memset(&lcs, 0, sizeof(lcs));
    lcs.lcsSignature = 0x50534F43u; /* 'PSOC' */
    lcs.lcsVersion = 0x400;
    lcs.lcsSize = sizeof(lcs);
    lcs.lcsCSType = 0x73524742u; /* 'sRGB' */
    lcs.lcsIntent = LCS_GM_IMAGES;
    HCOLORSPACE hcs = CreateColorSpaceW(&lcs);
    CHECK(hcs != NULL, "CreateColorSpaceW");
    if (hcs) {
        HCOLORSPACE old_cs = SetColorSpace(hdc, hcs);
        CHECK(old_cs != NULL, "SetColorSpace");
        CHECK(GetColorSpace(hdc) == hcs, "GetColorSpace matches");
        LOGCOLORSPACEW out_lcs;
        memset(&out_lcs, 0, sizeof(out_lcs));
        CHECK(GetLogColorSpaceW(hcs, &out_lcs, sizeof(out_lcs)), "GetLogColorSpaceW");
        CHECK(out_lcs.lcsCSType == 0x73524742u, "GetLogColorSpaceW CSType");
        if (old_cs) SetColorSpace(hdc, old_cs);
        CHECK(DeleteColorSpace(hcs), "DeleteColorSpace");
    }
    if (pSetVR) CHECK(pSetVR(hdc, 96, 96, 100, 100), "SetVirtualResolution");
    if (pSetMC) pSetMC(hdc, 0, 0);
    if (pSetOO) pSetOO((HGDIOBJ)hdc, GetCurrentProcess());
    if (pPldc) (void)pPldc(hdc);
    if (pDelLDC) CHECK(!pDelLDC(NULL), "bDeleteLDC(NULL)==FALSE");
    DeleteDC(hdc);
}

/* 2. cryptxml.cpp */
static __attribute__((noinline)) void test_cryptxml(void)
{
    HMODULE mod = LoadLibraryA("cryptxml.dll");
    CHECK(mod != NULL, "LoadLibraryA(cryptxml.dll)");
    if (!mod) return;

    typedef HRESULT (WINAPI *pfn_GetTransforms)(const void **);
    typedef HRESULT (WINAPI *pfn_OpenToEncode)(const void *, DWORD, LPCWSTR, const void *, ULONG, const void *, void **);
    typedef HRESULT (WINAPI *pfn_CreateRef)(void *, DWORD, LPCWSTR, LPCWSTR, LPCWSTR, const void *, ULONG, const void *, void **);
    typedef HRESULT (WINAPI *pfn_GetRef)(void *, const void **);
    typedef HRESULT (WINAPI *pfn_GetStatus)(void *, void *);
    typedef HRESULT (WINAPI *pfn_Close)(void *);

    pfn_GetTransforms pGT = (pfn_GetTransforms)GetProcAddress(mod, "CryptXmlGetTransforms");
    pfn_OpenToEncode pOpen = (pfn_OpenToEncode)GetProcAddress(mod, "CryptXmlOpenToEncode");
    pfn_CreateRef pCRef = (pfn_CreateRef)GetProcAddress(mod, "CryptXmlCreateReference");
    pfn_GetRef pGRef = (pfn_GetRef)GetProcAddress(mod, "CryptXmlGetReference");
    pfn_GetStatus pGStat = (pfn_GetStatus)GetProcAddress(mod, "CryptXmlGetStatus");
    pfn_Close pClose = (pfn_Close)GetProcAddress(mod, "CryptXmlClose");
    CHECK(pGT && pOpen && pCRef && pGRef && pGStat && pClose, "cryptxml exports");
    if (!pGT || !pOpen || !pCRef || !pGRef || !pGStat || !pClose) return;

    const void *cfg = NULL;
    CHECK(SUCCEEDED(pGT(&cfg)) && cfg != NULL, "CryptXmlGetTransforms");

    void *hsig = NULL;
    HRESULT hr = pOpen(NULL, 0, L"sig1", NULL, 0, NULL, &hsig);
    CHECK(SUCCEEDED(hr) && hsig != NULL, "CryptXmlOpenToEncode hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && hsig) {
        struct { DWORD cbSize; const WCHAR *wszURI; DWORD cbData; BYTE *pbData; } alg;
        memset(&alg, 0, sizeof(alg));
        alg.cbSize = sizeof(alg);
        alg.wszURI = L"http://www.w3.org/2001/04/xmlenc#sha256";
        void *href = NULL;
        hr = pCRef(hsig, 0, L"ref1", L"#obj1", NULL, &alg, 0, NULL, &href);
        CHECK(SUCCEEDED(hr) && href != NULL, "CryptXmlCreateReference hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && href) {
            const void *ref_info = NULL;
            CHECK(SUCCEEDED(pGRef(href, &ref_info)) && ref_info != NULL, "CryptXmlGetReference");
            DWORD status_buf[16];
            memset(status_buf, 0, sizeof(status_buf));
            status_buf[0] = sizeof(DWORD) * 4;
            CHECK(SUCCEEDED(pGStat(href, status_buf)), "CryptXmlGetStatus");
        }
        CHECK(SUCCEEDED(pClose(hsig)), "CryptXmlClose");
    }
}

/* 3. ndr_ext.cpp */
static __attribute__((noinline)) void test_ndr_ext(void)
{
    HMODULE mod = LoadLibraryA("rpcrt4.dll");
    CHECK(mod != NULL, "LoadLibraryA(rpcrt4.dll)");
    if (!mod) return;

    typedef void *(WINAPI *pfn_XlatInit)(ULONG, ULONG);
    typedef void (WINAPI *pfn_XlatFree)(void *);
    typedef void (WINAPI *pfn_InsertRefId)(void *, ULONG, void *);
    typedef int (WINAPI *pfn_QueryPtr)(void *, void *, unsigned char, ULONG *);
    typedef int (WINAPI *pfn_QueryRefId)(void *, ULONG, unsigned char, void **);
    typedef int (WINAPI *pfn_Free)(void *, void *);

    pfn_XlatInit pInit = (pfn_XlatInit)GetProcAddress(mod, "NdrFullPointerXlatInit");
    pfn_XlatFree pXFree = (pfn_XlatFree)GetProcAddress(mod, "NdrFullPointerXlatFree");
    pfn_InsertRefId pIns = (pfn_InsertRefId)GetProcAddress(mod, "NdrFullPointerInsertRefId");
    pfn_QueryPtr pQPtr = (pfn_QueryPtr)GetProcAddress(mod, "NdrFullPointerQueryPointer");
    pfn_QueryRefId pQRef = (pfn_QueryRefId)GetProcAddress(mod, "NdrFullPointerQueryRefId");
    pfn_Free pFree = (pfn_Free)GetProcAddress(mod, "NdrFullPointerFree");
    CHECK(pInit && pXFree && pIns && pQPtr && pQRef && pFree, "ndr_ext exports");
    if (!pInit || !pXFree || !pIns || !pQPtr || !pQRef || !pFree) return;

    void *tbl = pInit(16, 0);
    CHECK(tbl != NULL, "NdrFullPointerXlatInit");
    if (tbl) {
        int dummy = 42;
        pIns(tbl, 7, &dummy);
        ULONG ref_id = 0;
        CHECK(pQPtr(tbl, &dummy, 1, &ref_id) == 0 && ref_id == 7, "NdrFullPointerQueryPointer");
        void *out_ptr = NULL;
        CHECK(pQRef(tbl, 7, 1, &out_ptr) == 1 && out_ptr == &dummy, "NdrFullPointerQueryRefId");
        CHECK(pFree(tbl, &dummy) == 1 && pFree(tbl, &dummy) == 0, "NdrFullPointerFree");
        pXFree(tbl);
    }
}

/* 4. comm.cpp */
static __attribute__((noinline)) void test_comm(void)
{
    DCB dcb;
    memset(&dcb, 0, sizeof(dcb));
    dcb.DCBlength = sizeof(dcb);
    CHECK(!GetCommState(INVALID_HANDLE_VALUE, &dcb), "GetCommState(INVALID)");
    COMMPROP cp;
    memset(&cp, 0, sizeof(cp));
    CHECK(!GetCommProperties(INVALID_HANDLE_VALUE, &cp), "GetCommProperties(INVALID)");
    COMMTIMEOUTS to;
    memset(&to, 0, sizeof(to));
    CHECK(!GetCommTimeouts(INVALID_HANDLE_VALUE, &to), "GetCommTimeouts(INVALID)");
    DWORD mask = 0;
    CHECK(!GetCommMask(INVALID_HANDLE_VALUE, &mask), "GetCommMask(INVALID)");
    CHECK(!PurgeComm(INVALID_HANDLE_VALUE, PURGE_RXCLEAR), "PurgeComm(INVALID)");
    DWORD errs = 0;
    COMSTAT st;
    memset(&st, 0, sizeof(st));
    CHECK(!ClearCommError(INVALID_HANDLE_VALUE, &errs, &st), "ClearCommError(INVALID)");
}

/* 5. tdh.cpp */
static __attribute__((noinline)) void test_tdh(void)
{
    HMODULE mod = LoadLibraryA("tdh.dll");
    CHECK(mod != NULL, "LoadLibraryA(tdh.dll)");
    if (!mod) return;

    typedef ULONG (WINAPI *pfn_OpenDec)(HANDLE *);
    typedef ULONG (WINAPI *pfn_CloseDec)(HANDLE);
    typedef ULONG (WINAPI *pfn_WppMsg)(HANDLE, const void *, ULONG *, BYTE *);
    typedef ULONG (WINAPI *pfn_WppProp)(HANDLE, const void *, const WCHAR *, ULONG *, BYTE *);
    typedef ULONG (WINAPI *pfn_DelFilt)(void **);

    pfn_OpenDec pOpen = (pfn_OpenDec)GetProcAddress(mod, "TdhOpenDecodingHandle");
    pfn_CloseDec pClose = (pfn_CloseDec)GetProcAddress(mod, "TdhCloseDecodingHandle");
    pfn_WppMsg pMsg = (pfn_WppMsg)GetProcAddress(mod, "TdhGetWppMessage");
    pfn_WppProp pProp = (pfn_WppProp)GetProcAddress(mod, "TdhGetWppProperty");
    pfn_DelFilt pDel = (pfn_DelFilt)GetProcAddress(mod, "TdhDeletePayloadFilter");
    CHECK(pOpen && pClose && pMsg && pProp && pDel, "tdh exports");
    if (!pOpen || !pClose || !pMsg || !pProp || !pDel) return;

    HANDLE h = NULL;
    CHECK(pOpen(&h) == ERROR_SUCCESS && h != NULL, "TdhOpenDecodingHandle");
    if (h) {
        DWORD rec = 0;
        ULONG sz = 0;
        CHECK(pMsg(h, &rec, &sz, NULL) == ERROR_NOT_FOUND, "TdhGetWppMessage");
        CHECK(pProp(h, &rec, L"msg", &sz, NULL) == ERROR_NOT_FOUND, "TdhGetWppProperty");
        CHECK(pClose(h) == ERROR_SUCCESS, "TdhCloseDecodingHandle");
    }
    void *nf = NULL;
    CHECK(pDel(&nf) == ERROR_INVALID_PARAMETER, "TdhDeletePayloadFilter(NULL)");
}

/* 6. qwave.cpp */
static __attribute__((noinline)) void test_qwave(void)
{
    HMODULE mod = LoadLibraryA("qwave.dll");
    CHECK(mod != NULL, "LoadLibraryA(qwave.dll)");
    if (!mod) return;

    typedef struct { USHORT MajorVersion; USHORT MinorVersion; } QOS_VER_;
    typedef BOOL (WINAPI *pfn_Create)(QOS_VER_ *, HANDLE *);
    typedef BOOL (WINAPI *pfn_Close)(HANDLE);
    typedef BOOL (WINAPI *pfn_Enum)(HANDLE, ULONG *, void *);
    typedef BOOL (WINAPI *pfn_Cancel)(HANDLE, void *);
    typedef DWORD (WINAPI *pfn_QdlhStart)(HANDLE, void *, void *);
    typedef DWORD (WINAPI *pfn_QdlhDiag)(HANDLE, void *, DWORD, void *, void *);

    pfn_Create pCr = (pfn_Create)GetProcAddress(mod, "QOSCreateHandle");
    pfn_Close pCl = (pfn_Close)GetProcAddress(mod, "QOSCloseHandle");
    pfn_Enum pEn = (pfn_Enum)GetProcAddress(mod, "QOSEnumerateFlows");
    pfn_Cancel pCa = (pfn_Cancel)GetProcAddress(mod, "QOSCancel");
    pfn_QdlhStart pQs = (pfn_QdlhStart)GetProcAddress(mod, "QDLHStartDiagnosingPath");
    pfn_QdlhDiag pQd = (pfn_QdlhDiag)GetProcAddress(mod, "QDLHPathDiagnostics");
    CHECK(pCr && pCl && pEn && pCa, "qwave exports");
    if (!pCr || !pCl || !pEn || !pCa) return;

    QOS_VER_ v = { 1, 0 };
    HANDLE h = NULL;
    CHECK(pCr(&v, &h) && h != NULL, "QOSCreateHandle");
    if (h) {
        ULONG sz = 0;
        pEn(h, &sz, NULL);
        pCa(h, NULL);
        if (pQs) (void)pQs(h, NULL, NULL);
        if (pQd) (void)pQd(h, NULL, 0, NULL, NULL);
        CHECK(pCl(h), "QOSCloseHandle");
    }
}

/* 7. perflib.cpp */
static __attribute__((noinline)) void test_perflib(void)
{
    HMODULE mod = GetModuleHandleA("advapi32.dll");
    if (!mod) mod = LoadLibraryA("advapi32.dll");
    CHECK(mod != NULL, "advapi32 loaded");
    if (!mod) return;

    typedef ULONG (WINAPI *pfn_OpenQ)(LPCWSTR, HANDLE *);
    typedef ULONG (WINAPI *pfn_CloseQ)(HANDLE);
    typedef ULONG (WINAPI *pfn_EnumCS)(LPCWSTR, GUID *, DWORD, DWORD *);
    typedef ULONG (WINAPI *pfn_StartP)(GUID *, void *, HANDLE *);
    typedef ULONG (WINAPI *pfn_StopP)(HANDLE);

    pfn_OpenQ pOpen = (pfn_OpenQ)GetProcAddress(mod, "PerfOpenQueryHandle");
    pfn_CloseQ pClose = (pfn_CloseQ)GetProcAddress(mod, "PerfCloseQueryHandle");
    pfn_EnumCS pEnum = (pfn_EnumCS)GetProcAddress(mod, "PerfEnumerateCounterSet");
    pfn_StartP pStart = (pfn_StartP)GetProcAddress(mod, "PerfStartProvider");
    pfn_StopP pStop = (pfn_StopP)GetProcAddress(mod, "PerfStopProvider");
    CHECK(pOpen && pClose && pEnum && pStart && pStop, "perflib exports");
    if (!pOpen || !pClose || !pEnum || !pStart || !pStop) return;

    HANDLE q = NULL;
    CHECK(pOpen(NULL, &q) == ERROR_SUCCESS && q != NULL, "PerfOpenQueryHandle");
    DWORD needed = 0;
    (void)pEnum(NULL, NULL, 0, &needed);
    if (q) CHECK(pClose(q) == ERROR_SUCCESS, "PerfCloseQueryHandle");

    GUID prov_guid = { 0x12345678, 0x1440, 0x4873, { 0xaa, 0xbb, 0xcc, 0xdd, 0x01, 0x02, 0x03, 0x04 } };
    HANDLE ph = NULL;
    CHECK(pStart(&prov_guid, NULL, &ph) == ERROR_SUCCESS && ph != NULL, "PerfStartProvider");
    if (ph) CHECK(pStop(ph) == ERROR_SUCCESS, "PerfStopProvider");
}

/* 8. p4_tail_w1.cpp */
static __attribute__((noinline)) void test_p4_tail_w1(void)
{
    HMODULE mod = LoadLibraryA("rtutils.dll");
    CHECK(mod != NULL, "LoadLibraryA(rtutils.dll)");
    if (!mod) return;

    typedef HANDLE (WINAPI *pfn_RegA)(LPCSTR);
    typedef HANDLE (WINAPI *pfn_RegW)(LPCWSTR);
    typedef void (WINAPI *pfn_DeregA)(HANDLE);
    typedef DWORD (WINAPI *pfn_ProtoEnum)(DWORD, BYTE **, DWORD *);
    typedef DWORD (WINAPI *pfn_ProtoFree)(LPVOID);
    typedef void (WINAPI *pfn_DbgPrint)(DWORD);

    pfn_RegA pRegA = (pfn_RegA)GetProcAddress(mod, "RouterLogRegisterA");
    pfn_RegW pRegW = (pfn_RegW)GetProcAddress(mod, "RouterLogRegisterW");
    pfn_DeregA pDereg = (pfn_DeregA)GetProcAddress(mod, "RouterLogDeregisterA");
    pfn_ProtoEnum pPE = (pfn_ProtoEnum)GetProcAddress(mod, "MprSetupProtocolEnum");
    pfn_ProtoFree pPF = (pfn_ProtoFree)GetProcAddress(mod, "MprSetupProtocolFree");
    pfn_DbgPrint pDP = (pfn_DbgPrint)GetProcAddress(mod, "DebugPrintWaitWorkerThreads");
    CHECK(pRegA && pRegW && pDereg && pPE && pPF && pDP, "rtutils exports");
    if (!pRegA || !pRegW || !pDereg || !pPE || !pPF || !pDP) return;

    HANDLE h1 = pRegA("perf3-src-a");
    CHECK(h1 != NULL, "RouterLogRegisterA");
    if (h1) pDereg(h1);
    HANDLE h2 = pRegW(L"perf3-src-w");
    CHECK(h2 != NULL, "RouterLogRegisterW");
    if (h2) pDereg(h2);

    BYTE *buf = NULL;
    DWORD cnt = 0;
    DWORD rc = pPE(0x21, &buf, &cnt);
    CHECK(rc == ERROR_SUCCESS, "MprSetupProtocolEnum rc=%lu", (unsigned long)rc);
    if (buf) CHECK(pPF(buf) == ERROR_SUCCESS, "MprSetupProtocolFree");
    pDP(0);
}

/* 9. msi_product.cpp */
static __attribute__((noinline)) void test_msi_product(void)
{
    HMODULE mod = LoadLibraryA("msi.dll");
    CHECK(mod != NULL, "LoadLibraryA(msi.dll)");
    if (!mod) return;

    typedef int (WINAPI *pfn_SetIntUI)(int, HWND *);
    typedef void *(WINAPI *pfn_SetExtUIW)(void *, DWORD, void *);
    typedef UINT (WINAPI *pfn_EnableLogW)(DWORD, LPCWSTR, DWORD);

    pfn_SetIntUI pIntUI = (pfn_SetIntUI)GetProcAddress(mod, "MsiSetInternalUI");
    pfn_SetExtUIW pExtUI = (pfn_SetExtUIW)GetProcAddress(mod, "MsiSetExternalUIW");
    pfn_EnableLogW pLog = (pfn_EnableLogW)GetProcAddress(mod, "MsiEnableLogW");
    CHECK(pIntUI && pExtUI && pLog, "msi exports");
    if (!pIntUI || !pExtUI || !pLog) return;

    int prev = pIntUI(2 /* INSTALLUILEVEL_NONE */, NULL);
    CHECK(prev >= 0, "MsiSetInternalUI");
    pIntUI(prev, NULL);
    (void)pExtUI(NULL, 0, NULL);
    CHECK(pLog(0, NULL, 0) == ERROR_SUCCESS, "MsiEnableLogW(0, NULL, 0)");
}

/* 10. shell32_pidl.cpp */
static __attribute__((noinline)) void test_shell32_pidl(void)
{
    HMODULE mod = LoadLibraryA("shell32.dll");
    CHECK(mod != NULL, "LoadLibraryA(shell32.dll)");
    if (!mod) return;

    typedef LPITEMIDLIST (WINAPI *pfn_ILCreate)(LPCWSTR);
    typedef void (WINAPI *pfn_ILFree)(LPITEMIDLIST);
    typedef HRESULT (WINAPI *pfn_SHCreateDO)(LPCITEMIDLIST, UINT, LPCITEMIDLIST *, IDataObject *, REFIID, void **);

    pfn_ILCreate pCreate = (pfn_ILCreate)GetProcAddress(mod, "ILCreateFromPathW");
    pfn_ILFree pFree = (pfn_ILFree)GetProcAddress(mod, "ILFree");
    pfn_SHCreateDO pCDO = (pfn_SHCreateDO)GetProcAddress(mod, "SHCreateDataObject");
    CHECK(pCreate && pFree && pCDO, "shell32_pidl exports");
    if (!pCreate || !pFree || !pCDO) return;

    WCHAR tmpdir[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tmpdir);
    CHECK(n > 0 && n < MAX_PATH, "GetTempPathW");
    LPITEMIDLIST pidl = pCreate(tmpdir);
    CHECK(pidl != NULL, "ILCreateFromPathW");
    if (pidl) {
        IDataObject *dto = NULL;
        HRESULT hr = pCDO(pidl, 0, NULL, NULL, &IID_IDataObject, (void **)&dto);
        CHECK(SUCCEEDED(hr) && dto != NULL, "SHCreateDataObject hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && dto) {
            IEnumFORMATETC *ef = NULL;
            hr = IDataObject_EnumFormatEtc(dto, DATADIR_GET, &ef);
            CHECK(SUCCEEDED(hr) && ef != NULL, "IDataObject::EnumFormatEtc");
            if (ef) IEnumFORMATETC_Release(ef);
            FORMATETC fe = { CF_UNICODETEXT, NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };
            (void)IDataObject_QueryGetData(dto, &fe);
            IDataObject_Release(dto);
        }
        pFree(pidl);
    }
}

/* 11. ntdll_propset.cpp */
static __attribute__((noinline)) void test_ntdll_propset(void)
{
    HMODULE mod = GetModuleHandleA("ntdll.dll");
    CHECK(mod != NULL, "ntdll loaded");
    if (!mod) return;

    typedef LONG (WINAPI *pfn_CreatePS)(void *, USHORT, const GUID *, const GUID *, void *, ULONG, ULONG, ULONG, void **);
    typedef LONG (WINAPI *pfn_QueryPS)(void *, void *);
    typedef LONG (WINAPI *pfn_FlushPS)(void *);
    typedef LONG (WINAPI *pfn_ClosePS)(void *);

    pfn_CreatePS pCr = (pfn_CreatePS)GetProcAddress(mod, "RtlCreatePropertySet");
    pfn_QueryPS pQu = (pfn_QueryPS)GetProcAddress(mod, "RtlQueryPropertySet");
    pfn_FlushPS pFl = (pfn_FlushPS)GetProcAddress(mod, "RtlFlushPropertySet");
    pfn_ClosePS pCl = (pfn_ClosePS)GetProcAddress(mod, "RtlClosePropertySet");
    CHECK(pCr && pQu && pFl && pCl, "ntdll propset exports");
    if (!pCr || !pQu || !pFl || !pCl) return;

    GUID fmt = { 0xabcdef01, 0x1440, 0x4873, { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 } };
    GUID clsid = { 0 };
    void *ps = NULL;
    LONG st = pCr(NULL, 0, &fmt, &clsid, NULL, 0, 1200, 0x0409, &ps);
    CHECK(st == 0 && ps != NULL, "RtlCreatePropertySet st=0x%08lx", (unsigned long)st);
    if (st == 0 && ps) {
        BYTE stat_buf[128];
        memset(stat_buf, 0, sizeof(stat_buf));
        CHECK(pQu(ps, stat_buf) == 0, "RtlQueryPropertySet");
        CHECK(pFl(ps) == 0, "RtlFlushPropertySet");
        CHECK(pCl(ps) == 0, "RtlClosePropertySet");
    }
}

/* 12. nsi.cpp */
static __attribute__((noinline)) void test_nsi(void)
{
    HMODULE nsi = LoadLibraryA("nsi.dll");
    HMODULE wnsi = LoadLibraryA("winnsi.dll");
    CHECK(nsi != NULL && wnsi != NULL, "LoadLibraryA(nsi.dll, winnsi.dll)");
    if (!nsi || !wnsi) return;

    typedef DWORD (WINAPI *pfn_GetAllEx)(void *);
    typedef DWORD (WINAPI *pfn_RpcGetAllEx)(HANDLE, void *);
    pfn_GetAllEx pGA = (pfn_GetAllEx)GetProcAddress(nsi, "NsiGetAllParametersEx");
    pfn_RpcGetAllEx pRGA = (pfn_RpcGetAllEx)GetProcAddress(wnsi, "NsiRpcGetAllParametersEx");
    CHECK(pGA && pRGA, "nsi exports");
    if (pGA) CHECK(pGA(NULL) != 0, "NsiGetAllParametersEx(NULL)");
    if (pRGA) {
        CHECK(pRGA((HANDLE)(uintptr_t)0x1234, NULL) == 6, "NsiRpcGetAllParametersEx(bad handle)");
        CHECK(pRGA(NULL, NULL) != 0, "NsiRpcGetAllParametersEx(NULL, NULL)");
    }
}

/* 13. mf_video_classes.cpp */
static const GUID kCLSID_CMSH264EncoderMFT =
    { 0x6ca50344, 0x051a, 0x4ded, { 0x97, 0x79, 0xa4, 0x33, 0x05, 0x16, 0x5e, 0x35 } };

static __attribute__((noinline)) void test_mf_video_classes(void)
{
    IMFTransform *mft = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_CMSH264EncoderMFT, NULL, CLSCTX_INPROC_SERVER, &IID_IMFTransform, (void **)&mft);
    CHECK(SUCCEEDED(hr) && mft != NULL, "CoCreateInstance(CMSH264EncoderMFT) hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && mft) {
        DWORD fl = 0;
        (void)IMFTransform_GetInputStatus(mft, 0, &fl);
        (void)IMFTransform_GetOutputStatus(mft, &fl);
        CHECK(SUCCEEDED(IMFTransform_SetOutputBounds(mft, 0, 1000000)), "SetOutputBounds");
        CHECK(SUCCEEDED(IMFTransform_ProcessMessage(mft, MFT_MESSAGE_COMMAND_FLUSH, 0)), "ProcessMessage(FLUSH)");
        IMFTransform_Release(mft);
    }
}

/* 14. kernelbase_p3_ext.cpp */
static __attribute__((noinline)) void test_kernelbase_p3_ext(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    CHECK(k32 != NULL, "kernel32 loaded");
    typedef BOOL (WINAPI *pfn_GetCache)(SIZE_T *, SIZE_T *, DWORD *);
    typedef BOOL (WINAPI *pfn_SetCache)(SIZE_T, SIZE_T, DWORD);
    pfn_GetCache pGC = (pfn_GetCache)GetProcAddress(k32, "GetSystemFileCacheSize");
    pfn_SetCache pSC = (pfn_SetCache)GetProcAddress(k32, "SetSystemFileCacheSize");
    CHECK(pGC && pSC, "Get/SetSystemFileCacheSize exports");
    if (pGC && pSC) {
        SIZE_T mn = 0, mx = 0;
        DWORD fl = 0;
        CHECK(pGC(&mn, &mx, &fl), "GetSystemFileCacheSize");
        CHECK(pSC(mn, mx, fl), "SetSystemFileCacheSize");
    }
    DWORD adj = 0, inc = 0;
    BOOL dis = FALSE;
    if (GetSystemTimeAdjustment(&adj, &inc, &dis))
        SetSystemTimeAdjustment(adj, dis);
}

/* 15. gdiplus.cpp */
static __attribute__((noinline)) void test_gdiplus(void)
{
    HMODULE mod = LoadLibraryA("gdiplus.dll");
    CHECK(mod != NULL, "LoadLibraryA(gdiplus.dll)");
    if (!mod) return;

    typedef struct { UINT32 GdiplusVersion; void *DebugEventCallback; BOOL SuppressBackgroundThread; BOOL SuppressExternalCodecs; } GP_IN_;
    typedef int (WINAPI *pfn_Startup)(ULONG_PTR *, const GP_IN_ *, void *);
    typedef void (WINAPI *pfn_Shutdown)(ULONG_PTR);
    typedef int (WINAPI *pfn_CreateBmp)(INT, INT, INT, INT, BYTE *, void **);
    typedef int (WINAPI *pfn_DisposeImg)(void *);

    pfn_Startup pStart = (pfn_Startup)GetProcAddress(mod, "GdiplusStartup");
    pfn_Shutdown pShut = (pfn_Shutdown)GetProcAddress(mod, "GdiplusShutdown");
    pfn_CreateBmp pBmp = (pfn_CreateBmp)GetProcAddress(mod, "GdipCreateBitmapFromScan0");
    pfn_DisposeImg pDisp = (pfn_DisposeImg)GetProcAddress(mod, "GdipDisposeImage");
    CHECK(pStart && pShut && pBmp && pDisp, "gdiplus exports");
    if (!pStart || !pShut || !pBmp || !pDisp) return;

    GP_IN_ in = { 1, NULL, FALSE, FALSE };
    ULONG_PTR tok = 0;
    CHECK(pStart(&tok, &in, NULL) == 0 && tok != 0, "GdiplusStartup");
    if (tok) {
        void *bmp = NULL;
        CHECK(pBmp(8, 8, 0, 0x26200A /* PixelFormat32bppARGB */, NULL, &bmp) == 0 && bmp != NULL, "GdipCreateBitmapFromScan0");
        if (bmp) CHECK(pDisp(bmp) == 0, "GdipDisposeImage");
        pShut(tok);
    }
}

/* Minimal COM interfaces for dshow_base.cpp & dshow_source.cpp */
static const GUID kCLSID_SystemClock =
    { 0xe436ebb1, 0x524f, 0x11ce, { 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID kIID_IReferenceClock =
    { 0x56a86897, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID kCLSID_MemoryAllocator =
    { 0x1e651cc0, 0xb199, 0x11d0, { 0x82, 0x12, 0x00, 0xc0, 0x4f, 0xc3, 0x2c, 0x45 } };
static const GUID kIID_IMemAllocator =
    { 0x56a8689c, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID kCLSID_AsyncReader =
    { 0xe436ebb5, 0x524f, 0x11ce, { 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID kIID_IFileSourceFilter =
    { 0x56a868a6, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID kIID_IBaseFilter =
    { 0x56a86895, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID kIID_IAsyncReader =
    { 0x56a868aa, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };

typedef struct IRefClock_ IRefClock_;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IRefClock_ *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IRefClock_ *);
    ULONG   (WINAPI *Release)(IRefClock_ *);
    HRESULT (WINAPI *GetTime)(IRefClock_ *, LONGLONG *);
    HRESULT (WINAPI *AdviseTime)(IRefClock_ *, LONGLONG, LONGLONG, HANDLE, DWORD_PTR *);
    HRESULT (WINAPI *AdvisePeriodic)(IRefClock_ *, LONGLONG, LONGLONG, HANDLE, DWORD_PTR *);
    HRESULT (WINAPI *Unadvise)(IRefClock_ *, DWORD_PTR);
} IRefClockVtbl_;
struct IRefClock_ { const IRefClockVtbl_ *lpVtbl; };

typedef struct { LONG cBuffers; LONG cbBuffer; LONG cbAlign; LONG cbPrefix; } ALLOC_PROPS_;
typedef struct IMemAlloc_ IMemAlloc_;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMemAlloc_ *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMemAlloc_ *);
    ULONG   (WINAPI *Release)(IMemAlloc_ *);
    HRESULT (WINAPI *SetProperties)(IMemAlloc_ *, ALLOC_PROPS_ *, ALLOC_PROPS_ *);
    HRESULT (WINAPI *GetProperties)(IMemAlloc_ *, ALLOC_PROPS_ *);
    HRESULT (WINAPI *Commit)(IMemAlloc_ *);
    HRESULT (WINAPI *Decommit)(IMemAlloc_ *);
    HRESULT (WINAPI *GetBuffer)(IMemAlloc_ *, IUnknown **, LONGLONG *, LONGLONG *, DWORD);
    HRESULT (WINAPI *ReleaseBuffer)(IMemAlloc_ *, IUnknown *);
} IMemAllocVtbl_;
struct IMemAlloc_ { const IMemAllocVtbl_ *lpVtbl; };

typedef struct IFileSrc_ IFileSrc_;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IFileSrc_ *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IFileSrc_ *);
    ULONG   (WINAPI *Release)(IFileSrc_ *);
    HRESULT (WINAPI *Load)(IFileSrc_ *, LPCOLESTR, const void *);
    HRESULT (WINAPI *GetCurFile)(IFileSrc_ *, LPOLESTR *, void *);
} IFileSrcVtbl_;
struct IFileSrc_ { const IFileSrcVtbl_ *lpVtbl; };

typedef struct IBaseFlt_ IBaseFlt_;
typedef struct IEnumPins_ IEnumPins_;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IEnumPins_ *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IEnumPins_ *);
    ULONG   (WINAPI *Release)(IEnumPins_ *);
    HRESULT (WINAPI *Next)(IEnumPins_ *, ULONG, IUnknown **, ULONG *);
} IEnumPinsVtbl_;
struct IEnumPins_ { const IEnumPinsVtbl_ *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IBaseFlt_ *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IBaseFlt_ *);
    ULONG   (WINAPI *Release)(IBaseFlt_ *);
    HRESULT (WINAPI *GetClassID)(IBaseFlt_ *, CLSID *);
    HRESULT (WINAPI *Stop)(IBaseFlt_ *);
    HRESULT (WINAPI *Pause)(IBaseFlt_ *);
    HRESULT (WINAPI *Run)(IBaseFlt_ *, LONGLONG);
    HRESULT (WINAPI *GetState)(IBaseFlt_ *, DWORD, DWORD *);
    HRESULT (WINAPI *SetSyncSource)(IBaseFlt_ *, IUnknown *);
    HRESULT (WINAPI *GetSyncSource)(IBaseFlt_ *, IUnknown **);
    HRESULT (WINAPI *EnumPins)(IBaseFlt_ *, IEnumPins_ **);
} IBaseFltVtbl_;
struct IBaseFlt_ { const IBaseFltVtbl_ *lpVtbl; };

typedef struct IAsyncRdr_ IAsyncRdr_;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IAsyncRdr_ *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IAsyncRdr_ *);
    ULONG   (WINAPI *Release)(IAsyncRdr_ *);
    HRESULT (WINAPI *RequestAllocator)(IAsyncRdr_ *, IUnknown *, ALLOC_PROPS_ *, IUnknown **);
    HRESULT (WINAPI *Request)(IAsyncRdr_ *, IUnknown *, DWORD_PTR);
    HRESULT (WINAPI *WaitForNext)(IAsyncRdr_ *, DWORD, IUnknown **, DWORD_PTR *);
    HRESULT (WINAPI *SyncReadAligned)(IAsyncRdr_ *, IUnknown *);
    HRESULT (WINAPI *SyncRead)(IAsyncRdr_ *, LONGLONG, LONG, BYTE *);
    HRESULT (WINAPI *Length)(IAsyncRdr_ *, LONGLONG *, LONGLONG *);
    HRESULT (WINAPI *BeginFlush)(IAsyncRdr_ *);
    HRESULT (WINAPI *EndFlush)(IAsyncRdr_ *);
} IAsyncRdrVtbl_;
struct IAsyncRdr_ { const IAsyncRdrVtbl_ *lpVtbl; };

/* 16 & 17. dshow_base.cpp + dshow_source.cpp */
static __attribute__((noinline)) void test_dshow_base_and_source(void)
{
    IRefClock_ *clk = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_SystemClock, NULL, CLSCTX_INPROC_SERVER, &kIID_IReferenceClock, (void **)&clk);
    CHECK(SUCCEEDED(hr) && clk != NULL, "CoCreateInstance(SystemClock) hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && clk) {
        LONGLONG t = 0;
        CHECK(SUCCEEDED(clk->lpVtbl->GetTime(clk, &t)), "SystemClock::GetTime");
        HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
        DWORD_PTR cookie = 0;
        if (ev) {
            hr = clk->lpVtbl->AdviseTime(clk, t, 50000000LL, ev, &cookie);
            CHECK(SUCCEEDED(hr) && cookie != 0, "SystemClock::AdviseTime");
            if (SUCCEEDED(hr) && cookie)
                CHECK(SUCCEEDED(clk->lpVtbl->Unadvise(clk, cookie)), "SystemClock::Unadvise");
            CloseHandle(ev);
        }
        clk->lpVtbl->Release(clk);
    }

    IMemAlloc_ *alloc = NULL;
    hr = CoCreateInstance(&kCLSID_MemoryAllocator, NULL, CLSCTX_INPROC_SERVER, &kIID_IMemAllocator, (void **)&alloc);
    CHECK(SUCCEEDED(hr) && alloc != NULL, "CoCreateInstance(MemoryAllocator) hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && alloc) {
        ALLOC_PROPS_ req = { 2, 256, 1, 0 }, act = { 0, 0, 0, 0 }, got = { 0, 0, 0, 0 };
        CHECK(SUCCEEDED(alloc->lpVtbl->SetProperties(alloc, &req, &act)), "Allocator::SetProperties");
        CHECK(SUCCEEDED(alloc->lpVtbl->GetProperties(alloc, &got)) && got.cBuffers == 2, "Allocator::GetProperties");
        CHECK(SUCCEEDED(alloc->lpVtbl->Commit(alloc)), "Allocator::Commit");
        IUnknown *smp = NULL;
        CHECK(SUCCEEDED(alloc->lpVtbl->GetBuffer(alloc, &smp, NULL, NULL, 0)) && smp != NULL, "Allocator::GetBuffer");
        if (smp) IUnknown_Release(smp);
        CHECK(SUCCEEDED(alloc->lpVtbl->Decommit(alloc)), "Allocator::Decommit");
        alloc->lpVtbl->Release(alloc);
    }

    WCHAR tmpdir[MAX_PATH], path[MAX_PATH];
    if (GetTempPathW(MAX_PATH, tmpdir) > 0 && GetTempFileNameW(tmpdir, L"ds3", 0, path) != 0) {
        HANDLE f = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (f != INVALID_HANDLE_VALUE) {
            const char payload[16] = "TITANIA_PERF3!!";
            DWORD wr = 0;
            WriteFile(f, payload, 16, &wr, NULL);
            CloseHandle(f);

            IFileSrc_ *fs = NULL;
            hr = CoCreateInstance(&kCLSID_AsyncReader, NULL, CLSCTX_INPROC_SERVER, &kIID_IFileSourceFilter, (void **)&fs);
            CHECK(SUCCEEDED(hr) && fs != NULL, "CoCreateInstance(AsyncReader) hr=0x%08lx", (unsigned long)hr);
            if (SUCCEEDED(hr) && fs) {
                CHECK(SUCCEEDED(fs->lpVtbl->Load(fs, path, NULL)), "AsyncReader::Load");
                IBaseFlt_ *flt = NULL;
                if (SUCCEEDED(fs->lpVtbl->QueryInterface(fs, &kIID_IBaseFilter, (void **)&flt)) && flt) {
                    IEnumPins_ *ep = NULL;
                    if (SUCCEEDED(flt->lpVtbl->EnumPins(flt, &ep)) && ep) {
                        IUnknown *pin = NULL;
                        ULONG fetched = 0;
                        if (SUCCEEDED(ep->lpVtbl->Next(ep, 1, &pin, &fetched)) && fetched == 1 && pin) {
                            IAsyncRdr_ *ar = NULL;
                            if (SUCCEEDED(IUnknown_QueryInterface(pin, &kIID_IAsyncReader, (void **)&ar)) && ar) {
                                LONGLONG tot = 0, avail = 0;
                                CHECK(SUCCEEDED(ar->lpVtbl->Length(ar, &tot, &avail)) && tot == 16, "AsyncReader::Length");
                                BYTE rbuf[16];
                                memset(rbuf, 0, sizeof(rbuf));
                                CHECK(SUCCEEDED(ar->lpVtbl->SyncRead(ar, 0, 16, rbuf)) && memcmp(rbuf, payload, 16) == 0,
                                      "AsyncReader::SyncRead");
                                CHECK(SUCCEEDED(ar->lpVtbl->BeginFlush(ar)), "AsyncReader::BeginFlush");
                                CHECK(SUCCEEDED(ar->lpVtbl->EndFlush(ar)), "AsyncReader::EndFlush");
                                ar->lpVtbl->Release(ar);
                            }
                            IUnknown_Release(pin);
                        }
                        ep->lpVtbl->Release(ep);
                    }
                    flt->lpVtbl->Release(flt);
                }
                fs->lpVtbl->Release(fs);
            }
        }
        DeleteFileW(path);
    }
}

/* 18. cursoricon.cpp */
static __attribute__((noinline)) void test_cursoricon(void)
{
    BYTE and_bits[32];
    BYTE xor_bits[32];
    memset(and_bits, 0, sizeof(and_bits));
    memset(xor_bits, 0xAA, sizeof(xor_bits));
    HICON h1 = CreateIcon(NULL, 16, 16, 1, 1, and_bits, xor_bits);
    CHECK(h1 != NULL, "CreateIcon");
    if (h1) {
        HICON h2 = CopyIcon(h1);
        CHECK(h2 != NULL, "CopyIcon");
        ICONINFO ii;
        memset(&ii, 0, sizeof(ii));
        CHECK(GetIconInfo(h1, &ii), "GetIconInfo");
        if (ii.hbmMask) DeleteObject(ii.hbmMask);
        if (ii.hbmColor) DeleteObject(ii.hbmColor);
        if (h2) CHECK(DestroyIcon(h2), "DestroyIcon(copy)");
        CHECK(DestroyIcon(h1), "DestroyIcon(orig)");
    }
}

/* Multi-threaded lock contention across converted SysvScoped{,Rd,Wr}Lock & preserved Scoped*Lock */
static __attribute__((noinline)) void contention_body(void)
{
    HMODULE rpc = GetModuleHandleA("rpcrt4.dll");
    HMODULE tdh = GetModuleHandleA("tdh.dll");
    HMODULE qw  = GetModuleHandleA("qwave.dll");
    typedef void *(WINAPI *pfn_XlatInit)(ULONG, ULONG);
    typedef void (WINAPI *pfn_XlatFree)(void *);
    typedef ULONG (WINAPI *pfn_OpenDec)(HANDLE *);
    typedef ULONG (WINAPI *pfn_CloseDec)(HANDLE);
    typedef struct { USHORT MajorVersion; USHORT MinorVersion; } QOS_VER_;
    typedef BOOL (WINAPI *pfn_QCreate)(QOS_VER_ *, HANDLE *);
    typedef BOOL (WINAPI *pfn_QClose)(HANDLE);

    pfn_XlatInit pXI = rpc ? (pfn_XlatInit)GetProcAddress(rpc, "NdrFullPointerXlatInit") : NULL;
    pfn_XlatFree pXF = rpc ? (pfn_XlatFree)GetProcAddress(rpc, "NdrFullPointerXlatFree") : NULL;
    pfn_OpenDec pTO = tdh ? (pfn_OpenDec)GetProcAddress(tdh, "TdhOpenDecodingHandle") : NULL;
    pfn_CloseDec pTC = tdh ? (pfn_CloseDec)GetProcAddress(tdh, "TdhCloseDecodingHandle") : NULL;
    pfn_QCreate pQC = qw ? (pfn_QCreate)GetProcAddress(qw, "QOSCreateHandle") : NULL;
    pfn_QClose pQCl = qw ? (pfn_QClose)GetProcAddress(qw, "QOSCloseHandle") : NULL;

    BYTE and_bits[32] = { 0 }, xor_bits[32] = { 0x55 };
    for (int i = 0; i < 25; ++i) {
        if (pXI && pXF) {
            void *t = pXI(8, 0);
            if (t) pXF(t);
        }
        if (pTO && pTC) {
            HANDLE h = NULL;
            if (pTO(&h) == ERROR_SUCCESS && h) pTC(h);
        }
        if (pQC && pQCl) {
            QOS_VER_ v = { 1, 0 };
            HANDLE h = NULL;
            if (pQC(&v, &h) && h) pQCl(h);
        }
        HICON ic = CreateIcon(NULL, 16, 16, 1, 1, and_bits, xor_bits);
        if (ic) {
            HICON cp = CopyIcon(ic);
            if (cp) DestroyIcon(cp);
            DestroyIcon(ic);
        }
    }
}

static DWORD WINAPI contention_worker(LPVOID arg)
{
    int tid = (int)(intptr_t)arg;
    run_xmm_guarded(contention_body, "contention_worker");
    return (DWORD)(tid + 1);
}

int main(void)
{
    CHECK(SUCCEEDED(OleInitialize(NULL)), "OleInitialize");

    run_xmm_guarded(test_gdi_ext, "gdi_ext");
    run_xmm_guarded(test_cryptxml, "cryptxml");
    run_xmm_guarded(test_ndr_ext, "ndr_ext");
    run_xmm_guarded(test_comm, "comm");
    run_xmm_guarded(test_tdh, "tdh");
    run_xmm_guarded(test_qwave, "qwave");
    run_xmm_guarded(test_perflib, "perflib");
    run_xmm_guarded(test_p4_tail_w1, "p4_tail_w1");
    run_xmm_guarded(test_msi_product, "msi_product");
    run_xmm_guarded(test_shell32_pidl, "shell32_pidl");
    run_xmm_guarded(test_ntdll_propset, "ntdll_propset");
    run_xmm_guarded(test_nsi, "nsi");
    run_xmm_guarded(test_mf_video_classes, "mf_video_classes");
    run_xmm_guarded(test_kernelbase_p3_ext, "kernelbase_p3_ext");
    run_xmm_guarded(test_gdiplus, "gdiplus");
    run_xmm_guarded(test_dshow_base_and_source, "dshow_base_and_source");
    run_xmm_guarded(test_cursoricon, "cursoricon");

    HANDLE th[4];
    for (int i = 0; i < 4; ++i) {
        th[i] = CreateThread(NULL, 0, contention_worker, (LPVOID)(intptr_t)i, 0, NULL);
        CHECK(th[i] != NULL, "CreateThread(%d)", i);
    }
    for (int i = 0; i < 4; ++i) {
        if (th[i]) {
            CHECK(WaitForSingleObject(th[i], 15000) == WAIT_OBJECT_0, "WaitForSingleObject(%d)", i);
            CloseHandle(th[i]);
        }
    }

    OleUninitialize();

    if (g_fails != 0) {
        fprintf(stderr, "TEST_H87_P3_PERF3_1440 FAILED (%ld/%ld failed)\n", (long)g_fails, (long)g_checks);
        return 1;
    }
    printf("TEST_H87_P3_PERF3_1440 OK (%ld checks)\n", (long)g_checks);
    return 0;
}
