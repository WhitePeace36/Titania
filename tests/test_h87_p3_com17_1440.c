/*
 * Focused dual-arch regression test for Bug Hunt 87 P3 COM17 (H84-AV-12 Part 17):
 * Fault-safe COM/BSTR/pointer/scalar/struct out-parameter clears & publishes,
 * multi-out-param non-clobber, zero refcount/BSTR leaks, SysvScopedLock sweep,
 * and x64 XMM6-15 preservation across src/comctl32.cpp, src/richedit.cpp, and src/orpc.cpp.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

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
#define XMM_GUARD_BEGIN() do { xmm128_t _xmm_s[10]; load_xmm_canary(_xmm_s)
#define XMM_GUARD_END(tag) CHECK(check_and_restore_xmm(_xmm_s), "XMM6-15 clobbered in %s", tag); } while (0)
#else
#define XMM_GUARD_BEGIN() do {
#define XMM_GUARD_END(tag) } while (0)
#endif

static void *g_ro_page = NULL;
static void *g_na_page = NULL;

static ULONG peek_refcount(IUnknown *u)
{
    u->lpVtbl->AddRef(u);
    return u->lpVtbl->Release(u);
}

static void check_qi_fault_safe(const char *tag, IUnknown *u, const IID *iid)
{
    ULONG base = peek_refcount(u);
    void *rw = (void *)(uintptr_t)0xDEADBEEFu;
    HRESULT hr;

    XMM_GUARD_BEGIN();
    hr = u->lpVtbl->QueryInterface(u, iid, NULL);
    XMM_GUARD_END(tag);
    CHECK(hr == E_POINTER, "%s QI(NULL) hr=0x%08lx", tag, (unsigned long)hr);
    CHECK(peek_refcount(u) == base, "%s QI(NULL) ref leak", tag);

    XMM_GUARD_BEGIN();
    hr = u->lpVtbl->QueryInterface(u, iid, (void **)g_ro_page);
    XMM_GUARD_END(tag);
    CHECK(hr == E_POINTER, "%s QI(RO) hr=0x%08lx", tag, (unsigned long)hr);
    CHECK(peek_refcount(u) == base, "%s QI(RO) ref leak", tag);

    XMM_GUARD_BEGIN();
    hr = u->lpVtbl->QueryInterface(u, iid, (void **)g_na_page);
    XMM_GUARD_END(tag);
    CHECK(hr == E_POINTER, "%s QI(NA) hr=0x%08lx", tag, (unsigned long)hr);
    CHECK(peek_refcount(u) == base, "%s QI(NA) ref leak", tag);

    XMM_GUARD_BEGIN();
    hr = u->lpVtbl->QueryInterface(u, (const IID *)g_na_page, &rw);
    XMM_GUARD_END(tag);
    CHECK(FAILED(hr) && rw == NULL, "%s QI(bad iid) hr=0x%08lx rw=%p", tag, (unsigned long)hr, rw);
    CHECK(peek_refcount(u) == base, "%s QI(bad iid) ref leak", tag);

    rw = (void *)(uintptr_t)0xCAFEBABEu;
    XMM_GUARD_BEGIN();
    hr = u->lpVtbl->QueryInterface(u, iid, &rw);
    XMM_GUARD_END(tag);
    CHECK(hr == S_OK && rw != NULL, "%s QI(valid) hr=0x%08lx rw=%p", tag, (unsigned long)hr, rw);
    if (SUCCEEDED(hr) && rw) {
        CHECK(peek_refcount(u) == base + 1, "%s QI(valid) ref=%lu != %lu", tag, (unsigned long)peek_refcount(u), (unsigned long)(base + 1));
        ((IUnknown *)rw)->lpVtbl->Release((IUnknown *)rw);
    }
    CHECK(peek_refcount(u) == base, "%s QI post-release ref=%lu != %lu", tag, (unsigned long)peek_refcount(u), (unsigned long)base);
}

/* ================================================================== 1. comctl32 */

static const GUID kCLSID_ImageList = { 0x7C476BA2, 0x02B1, 0x48F4, { 0x80, 0x48, 0xB2, 0x46, 0x19, 0xDD, 0xC0, 0x58 } };
static const GUID kIID_IImageList  = { 0x46EB5926, 0x582E, 0x4017, { 0x9F, 0xDF, 0xE8, 0x99, 0x8D, 0xAA, 0x09, 0x50 } };
static const GUID kIID_IImageList2 = { 0x192B9D83, 0x50FC, 0x457B, { 0x90, 0xA0, 0x2B, 0x82, 0xA8, 0xB5, 0xDA, 0xE1 } };

typedef struct {
    HBITMAP hbmImage, hbmMask;
    int Unused1, Unused2;
    RECT rcImage;
} IML_IMAGEINFO;

typedef struct {
    DWORD cbSize;
    int cAlloc, cUsed, cStandby;
} IML_STATS;

typedef struct Iml2Obj Iml2Obj;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(Iml2Obj *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(Iml2Obj *);
    ULONG (WINAPI *Release)(Iml2Obj *);
    HRESULT (WINAPI *Add)(Iml2Obj *, HBITMAP, HBITMAP, int *);
    HRESULT (WINAPI *ReplaceIcon)(Iml2Obj *, int, HICON, int *);
    HRESULT (WINAPI *SetOverlayImage)(Iml2Obj *, int, int);
    HRESULT (WINAPI *Replace)(Iml2Obj *, int, HBITMAP, HBITMAP);
    HRESULT (WINAPI *AddMasked)(Iml2Obj *, HBITMAP, COLORREF, int *);
    HRESULT (WINAPI *Draw)(Iml2Obj *, void *);
    HRESULT (WINAPI *Remove)(Iml2Obj *, int);
    HRESULT (WINAPI *GetIcon)(Iml2Obj *, int, UINT, HICON *);
    HRESULT (WINAPI *GetImageInfo)(Iml2Obj *, int, IML_IMAGEINFO *);
    HRESULT (WINAPI *Copy)(Iml2Obj *, int, void *, int, UINT);
    HRESULT (WINAPI *Merge)(Iml2Obj *, int, void *, int, int, int, const GUID *, void **);
    HRESULT (WINAPI *Clone)(Iml2Obj *, const GUID *, void **);
    HRESULT (WINAPI *GetImageRect)(Iml2Obj *, int, RECT *);
    HRESULT (WINAPI *GetIconSize)(Iml2Obj *, int *, int *);
    HRESULT (WINAPI *SetIconSize)(Iml2Obj *, int, int);
    HRESULT (WINAPI *GetImageCount)(Iml2Obj *, int *);
    HRESULT (WINAPI *SetImageCount)(Iml2Obj *, UINT);
    HRESULT (WINAPI *SetBkColor)(Iml2Obj *, COLORREF, COLORREF *);
    HRESULT (WINAPI *GetBkColor)(Iml2Obj *, COLORREF *);
    HRESULT (WINAPI *BeginDrag)(Iml2Obj *, int, int, int);
    HRESULT (WINAPI *EndDrag)(Iml2Obj *);
    HRESULT (WINAPI *DragEnter)(Iml2Obj *, HWND, int, int);
    HRESULT (WINAPI *DragLeave)(Iml2Obj *, HWND);
    HRESULT (WINAPI *DragMove)(Iml2Obj *, int, int);
    HRESULT (WINAPI *SetDragCursorImage)(Iml2Obj *, void *, int, int, int);
    HRESULT (WINAPI *DragShowNolock)(Iml2Obj *, BOOL);
    HRESULT (WINAPI *GetDragImage)(Iml2Obj *, POINT *, POINT *, const GUID *, void **);
    HRESULT (WINAPI *GetItemFlags)(Iml2Obj *, int, DWORD *);
    HRESULT (WINAPI *GetOverlayImage)(Iml2Obj *, int, int *);
    HRESULT (WINAPI *Resize)(Iml2Obj *, int, int);
    HRESULT (WINAPI *GetOriginalSize)(Iml2Obj *, int, DWORD, int *, int *);
    HRESULT (WINAPI *SetOriginalSize)(Iml2Obj *, int, int, int);
    HRESULT (WINAPI *SetCallback)(Iml2Obj *, void *);
    HRESULT (WINAPI *GetCallback)(Iml2Obj *, const GUID *, void **);
    HRESULT (WINAPI *ForceImagePresent)(Iml2Obj *, int, DWORD);
    HRESULT (WINAPI *DiscardImages)(Iml2Obj *, int, int, DWORD);
    HRESULT (WINAPI *PreloadImages)(Iml2Obj *, void *);
    HRESULT (WINAPI *GetStatistics)(Iml2Obj *, IML_STATS *);
    HRESULT (WINAPI *Initialize)(Iml2Obj *, int, int, UINT, int, int);
} Iml2Vtbl;
struct Iml2Obj { const Iml2Vtbl *lpVtbl; };

static HANDLE activate_cc6_ctx(char *mpath, size_t msz, ULONG_PTR *cookie)
{
    static const char xml[] =
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n"
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\n"
        "<assemblyIdentity type=\"win32\" name=\"Titania.CC6.1440\" version=\"1.0.0.0\" processorArchitecture=\"*\"/>\n"
        "<dependency><dependentAssembly><assemblyIdentity type=\"win32\" name=\"Microsoft.Windows.Common-Controls\" "
        "version=\"6.0.0.0\" processorArchitecture=\"*\" publicKeyToken=\"6595b64144ccf1df\" language=\"*\"/>"
        "</dependentAssembly></dependency></assembly>\n";
    char td[MAX_PATH];
    GetTempPathA(MAX_PATH, td);
    snprintf(mpath, msz, "%scc6_com17_%lu.manifest", td, (unsigned long)GetCurrentProcessId());
    HANDLE hf = CreateFileA(mpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) { DWORD wr = 0; WriteFile(hf, xml, (DWORD)(sizeof(xml) - 1), &wr, NULL); CloseHandle(hf); }
    ACTCTXA act = { sizeof(act) }; act.lpSource = mpath;
    HANDLE h = CreateActCtxA(&act);
    if (h != INVALID_HANDLE_VALUE && !ActivateActCtx(h, cookie)) { ReleaseActCtx(h); h = INVALID_HANDLE_VALUE; }
    return h;
}

static void test_comctl32(void)
{
    char mpath[MAX_PATH + 32] = { 0 };
    ULONG_PTR cookie = 0;
    HANDLE hctx = activate_cc6_ctx(mpath, sizeof(mpath), &cookie);
    HMODULE cc = LoadLibraryW(L"comctl32.dll");
    CHECK(cc != NULL, "LoadLibrary(comctl32 v6)");
    if (!cc) {
        if (hctx != INVALID_HANDLE_VALUE) { DeactivateActCtx(0, cookie); ReleaseActCtx(hctx); }
        if (mpath[0]) DeleteFileA(mpath);
        return;
    }

    typedef HRESULT (WINAPI *il_cc_t)(const GUID *, const void *, const GUID *, void **);
    typedef HRESULT (WINAPI *il_qi_t)(void *, const GUID *, void **);
    typedef HRESULT (WINAPI *il_rx_t)(DWORD, void *, const GUID *, void **);
    typedef HRESULT (WINAPI *il_dgv_t)(void *);
    typedef HRESULT (WINAPI *il_lim_t)(HINSTANCE, LPCWSTR, int, HICON *);
    typedef HRESULT (WINAPI *il_lisd_t)(HINSTANCE, LPCWSTR, int, int, HICON *);
    typedef void *(WINAPI *il_gd_t)(POINT *, POINT *);
    typedef HRESULT (WINAPI *tdi_t)(const void *, int *, int *, BOOL *);

    il_cc_t pCoCreate = (il_cc_t)GetProcAddress(cc, "ImageList_CoCreateInstance");
    il_qi_t pHimlQI = (il_qi_t)GetProcAddress(cc, "HIMAGELIST_QueryInterface");
    il_rx_t pReadEx = (il_rx_t)GetProcAddress(cc, "ImageList_ReadEx");
    il_dgv_t pDllGetVersion = (il_dgv_t)GetProcAddress(cc, "DllGetVersion");
    il_lim_t pLoadIconMetric = (il_lim_t)GetProcAddress(cc, "LoadIconMetric");
    il_lisd_t pLoadIconScale = (il_lisd_t)GetProcAddress(cc, "LoadIconWithScaleDown");
    il_gd_t pGetDrag = (il_gd_t)GetProcAddress(cc, "ImageList_GetDragImage");
    tdi_t pTaskDialogIndirect = (tdi_t)GetProcAddress(cc, "TaskDialogIndirect");
    CHECK(pCoCreate && pHimlQI && pReadEx && pDllGetVersion, "comctl32 v6 exports");
    if (!pCoCreate || !pHimlQI || !pReadEx || !pDllGetVersion) {
        if (hctx != INVALID_HANDLE_VALUE) { DeactivateActCtx(0, cookie); ReleaseActCtx(hctx); }
        if (mpath[0]) DeleteFileA(mpath);
        return;
    }

    /* ImageList_CoCreateInstance fault-safe out-param */
    HRESULT hr;
    XMM_GUARD_BEGIN();
    hr = pCoCreate(&kCLSID_ImageList, NULL, &kIID_IImageList2, NULL);
    XMM_GUARD_END("ImageList_CoCreateInstance(NULL)");
    CHECK(hr == E_POINTER, "CoCreate(NULL) hr=0x%08lx", (unsigned long)hr);

    XMM_GUARD_BEGIN();
    hr = pCoCreate(&kCLSID_ImageList, NULL, &kIID_IImageList2, (void **)g_ro_page);
    XMM_GUARD_END("ImageList_CoCreateInstance(RO)");
    CHECK(hr == E_POINTER, "CoCreate(RO) hr=0x%08lx", (unsigned long)hr);

    XMM_GUARD_BEGIN();
    hr = pCoCreate(&kCLSID_ImageList, NULL, &kIID_IImageList2, (void **)g_na_page);
    XMM_GUARD_END("ImageList_CoCreateInstance(NA)");
    CHECK(hr == E_POINTER, "CoCreate(NA) hr=0x%08lx", (unsigned long)hr);

    Iml2Obj *iml = NULL;
    hr = pCoCreate(&kCLSID_ImageList, NULL, &kIID_IImageList2, (void **)&iml);
    CHECK(hr == S_OK && iml != NULL, "CoCreate(valid) hr=0x%08lx", (unsigned long)hr);
    if (!iml) return;

    hr = iml->lpVtbl->Initialize(iml, 16, 16, 0x20 /* ILC_COLOR32 */, 4, 4);
    CHECK(hr == S_OK, "IImageList2::Initialize hr=0x%08lx", (unsigned long)hr);

    check_qi_fault_safe("IImageList2", (IUnknown *)iml, &kIID_IImageList);

    /* HIMAGELIST_QueryInterface */
    ULONG base_ref = peek_refcount((IUnknown *)iml);
    XMM_GUARD_BEGIN();
    hr = pHimlQI(iml, &kIID_IImageList, NULL);
    XMM_GUARD_END("HIMAGELIST_QueryInterface(NULL)");
    CHECK(hr == E_POINTER && peek_refcount((IUnknown *)iml) == base_ref, "HimlQI(NULL)");

    XMM_GUARD_BEGIN();
    hr = pHimlQI(iml, &kIID_IImageList, (void **)g_ro_page);
    XMM_GUARD_END("HIMAGELIST_QueryInterface(RO)");
    CHECK(hr == E_POINTER && peek_refcount((IUnknown *)iml) == base_ref, "HimlQI(RO)");

    XMM_GUARD_BEGIN();
    hr = pHimlQI(iml, &kIID_IImageList, (void **)g_na_page);
    XMM_GUARD_END("HIMAGELIST_QueryInterface(NA)");
    CHECK(hr == E_POINTER && peek_refcount((IUnknown *)iml) == base_ref, "HimlQI(NA)");

    void *qi_out = NULL;
    hr = pHimlQI(iml, &kIID_IImageList, &qi_out);
    CHECK(hr == S_OK && qi_out == iml && peek_refcount((IUnknown *)iml) == base_ref + 1, "HimlQI(valid)");
    if (qi_out) ((IUnknown *)qi_out)->lpVtbl->Release((IUnknown *)qi_out);

    /* Add one bitmap image so index 0 is valid */
    HBITMAP bmp = CreateBitmap(16, 16, 1, 32, NULL);
    CHECK(bmp != NULL, "CreateBitmap");
    int idx = -1;
    CHECK(iml->lpVtbl->Add(iml, bmp, NULL, (int *)g_ro_page) == E_POINTER, "iml_Add(RO)");
    CHECK(iml->lpVtbl->Add(iml, bmp, NULL, &idx) == S_OK && idx == 0, "iml_Add(valid) idx=%d", idx);
    DeleteObject(bmp);

    /* Scalar & struct out-param fault safety */
    int cnt = -1;
    XMM_GUARD_BEGIN();
    CHECK(iml->lpVtbl->GetImageCount(iml, NULL) == E_POINTER, "GetImageCount(NULL)");
    CHECK(iml->lpVtbl->GetImageCount(iml, (int *)g_ro_page) == E_POINTER, "GetImageCount(RO)");
    CHECK(iml->lpVtbl->GetImageCount(iml, (int *)g_na_page) == E_POINTER, "GetImageCount(NA)");
    CHECK(iml->lpVtbl->GetImageCount(iml, &cnt) == S_OK && cnt == 1, "GetImageCount(valid) %d", cnt);
    XMM_GUARD_END("iml_GetImageCount");

    COLORREF bk = 0;
    XMM_GUARD_BEGIN();
    CHECK(iml->lpVtbl->GetBkColor(iml, (COLORREF *)g_ro_page) == E_POINTER, "GetBkColor(RO)");
    CHECK(iml->lpVtbl->SetBkColor(iml, 0x00112233u, (COLORREF *)g_ro_page) == E_POINTER, "SetBkColor(RO)");
    CHECK(iml->lpVtbl->SetBkColor(iml, 0x00112233u, &bk) == S_OK, "SetBkColor(valid)");
    CHECK(iml->lpVtbl->GetBkColor(iml, &bk) == S_OK && bk == 0x00112233u, "GetBkColor(valid)");
    XMM_GUARD_END("iml_BkColor");

    /* Multi-out-param non-clobber: GetIconSize & GetOriginalSize */
    int cx = 777, cy = 888;
    XMM_GUARD_BEGIN();
    CHECK(iml->lpVtbl->GetIconSize(iml, &cx, (int *)g_ro_page) == E_INVALIDARG && cx == 777, "GetIconSize non-clobber cx=%d", cx);
    CHECK(iml->lpVtbl->GetIconSize(iml, (int *)g_na_page, &cy) == E_INVALIDARG && cy == 888, "GetIconSize non-clobber cy=%d", cy);
    CHECK(iml->lpVtbl->GetIconSize(iml, &cx, &cy) == S_OK && cx == 16 && cy == 16, "GetIconSize(valid)");
    cx = 555; cy = 666;
    CHECK(iml->lpVtbl->GetOriginalSize(iml, 0, 0, &cx, (int *)g_ro_page) == E_INVALIDARG && cx == 555, "GetOriginalSize non-clobber");
    CHECK(iml->lpVtbl->GetOriginalSize(iml, 0, 0, &cx, &cy) == S_OK && cx == 16 && cy == 16, "GetOriginalSize(valid)");
    XMM_GUARD_END("iml_Sizes");

    DWORD fl = 0xDEADBEEFu;
    int ov = -99;
    RECT rc = { 0 };
    IML_IMAGEINFO ii = { 0 };
    IML_STATS st = { sizeof(IML_STATS), -1, -1, -1 };
    XMM_GUARD_BEGIN();
    CHECK(iml->lpVtbl->GetItemFlags(iml, 0, (DWORD *)g_ro_page) == E_POINTER, "GetItemFlags(RO)");
    CHECK(iml->lpVtbl->GetItemFlags(iml, 0, &fl) == S_OK, "GetItemFlags(valid)");
    CHECK(iml->lpVtbl->GetOverlayImage(iml, 1, (int *)g_ro_page) == E_POINTER, "GetOverlayImage(RO)");
    CHECK(iml->lpVtbl->GetOverlayImage(iml, 1, &ov) == S_OK, "GetOverlayImage(valid)");
    CHECK(iml->lpVtbl->GetImageRect(iml, 0, (RECT *)g_ro_page) == E_POINTER, "GetImageRect(RO)");
    CHECK(iml->lpVtbl->GetImageRect(iml, 0, &rc) == S_OK && rc.right == 16 && rc.bottom == 16, "GetImageRect(valid)");
    CHECK(iml->lpVtbl->GetImageInfo(iml, 0, (IML_IMAGEINFO *)g_ro_page) == E_POINTER, "GetImageInfo(RO)");
    CHECK(iml->lpVtbl->GetImageInfo(iml, 0, &ii) == S_OK, "GetImageInfo(valid)");
    CHECK(iml->lpVtbl->GetStatistics(iml, (IML_STATS *)g_ro_page) == E_INVALIDARG, "GetStatistics(RO)");
    CHECK(iml->lpVtbl->GetStatistics(iml, &st) == S_OK && st.cUsed == 1, "GetStatistics(valid)");
    XMM_GUARD_END("iml_StructOut");

    /* Clone & Merge fault-safe + zero leak */
    XMM_GUARD_BEGIN();
    CHECK(iml->lpVtbl->Clone(iml, &kIID_IImageList, (void **)g_ro_page) == E_POINTER, "Clone(RO)");
    CHECK(iml->lpVtbl->Clone(iml, &kIID_IImageList, (void **)g_na_page) == E_POINTER, "Clone(NA)");
    CHECK(iml->lpVtbl->Merge(iml, 0, iml, 0, 0, 0, &kIID_IImageList, (void **)g_ro_page) == E_POINTER, "Merge(RO)");
    XMM_GUARD_END("iml_CloneMerge");
    void *cloned = NULL;
    CHECK(iml->lpVtbl->Clone(iml, &kIID_IImageList, &cloned) == S_OK && cloned != NULL, "Clone(valid)");
    if (cloned) ((IUnknown *)cloned)->lpVtbl->Release((IUnknown *)cloned);

    /* BeginDrag + GetDragImage multi-out-param non-clobber & zero refcount leak */
    CHECK(iml->lpVtbl->BeginDrag(iml, 0, 3, 5) == S_OK, "BeginDrag");
    iml->lpVtbl->DragMove(iml, 11, 22);
    void *sentinel_ppv = (void *)(uintptr_t)0xFEEDFACEu;
    POINT pt = { 99, 88 }, hot = { 77, 66 };
    XMM_GUARD_BEGIN();
    hr = iml->lpVtbl->GetDragImage(iml, (POINT *)g_ro_page, &hot, &kIID_IImageList, &sentinel_ppv);
    XMM_GUARD_END("GetDragImage(RO pt)");
    CHECK(hr == E_POINTER && sentinel_ppv == (void *)(uintptr_t)0xFEEDFACEu && hot.x == 77,
          "GetDragImage(RO pt) non-clobber hr=0x%08lx ppv=%p hot.x=%ld", (unsigned long)hr, sentinel_ppv, (long)hot.x);

    hr = iml->lpVtbl->GetDragImage(iml, &pt, (POINT *)g_na_page, &kIID_IImageList, &sentinel_ppv);
    CHECK(hr == E_POINTER && sentinel_ppv == (void *)(uintptr_t)0xFEEDFACEu && pt.x == 99,
          "GetDragImage(NA hot) non-clobber hr=0x%08lx ppv=%p pt.x=%ld", (unsigned long)hr, sentinel_ppv, (long)pt.x);

    if (pGetDrag) {
        XMM_GUARD_BEGIN();
        CHECK(pGetDrag((POINT *)g_ro_page, NULL) == NULL, "ImageList_GetDragImage(RO)");
        XMM_GUARD_END("ImageList_GetDragImage(RO)");
    }

    void *drag_iface = NULL;
    hr = iml->lpVtbl->GetDragImage(iml, &pt, &hot, &kIID_IImageList, &drag_iface);
    CHECK(hr == S_OK && drag_iface != NULL && pt.x == 11 && pt.y == 22 && hot.x == 3 && hot.y == 5,
          "GetDragImage(valid) hr=0x%08lx", (unsigned long)hr);
    if (drag_iface) ((IUnknown *)drag_iface)->lpVtbl->Release((IUnknown *)drag_iface);
    iml->lpVtbl->EndDrag(iml);

    /* ImageList_ReadEx, LoadIconMetric/WithScaleDown, DllGetVersion, TaskDialogIndirect */
    CHECK(pReadEx(0, NULL, &kIID_IImageList, (void **)g_ro_page) == E_POINTER, "ReadEx(RO)");
    CHECK(pReadEx(0, NULL, &kIID_IImageList, (void **)g_na_page) == E_POINTER, "ReadEx(NA)");
    if (pLoadIconMetric && pLoadIconScale) {
        HICON hi = (HICON)(uintptr_t)0x1234u;
        XMM_GUARD_BEGIN();
        CHECK(pLoadIconMetric(NULL, L"nonexistent_icon_1440", 0, (HICON *)g_ro_page) == E_INVALIDARG, "LoadIconMetric(RO)");
        CHECK(pLoadIconScale(NULL, L"nonexistent_icon_1440", 16, 16, (HICON *)g_na_page) == E_INVALIDARG, "LoadIconWithScaleDown(NA)");
        hr = pLoadIconMetric(NULL, L"nonexistent_icon_1440", 0, &hi);
        XMM_GUARD_END("LoadIconMetric");
        CHECK(FAILED(hr) && hi == NULL, "LoadIconMetric clears out on miss");
    }
    struct { DWORD cbSize, maj, min, bld, plat; } dvi = { 20, 0, 0, 0, 0 };
    CHECK(pDllGetVersion(g_ro_page) == E_INVALIDARG, "comctl32 DllGetVersion(RO)");
    CHECK(pDllGetVersion(g_na_page) == E_INVALIDARG, "comctl32 DllGetVersion(NA)");
    CHECK(pDllGetVersion(&dvi) == S_OK && (dvi.maj == 5 || dvi.maj == 6), "comctl32 DllGetVersion(valid) %lu", (unsigned long)dvi.maj);
    if (pTaskDialogIndirect) {
        CHECK(pTaskDialogIndirect(NULL, (int *)g_ro_page, NULL, NULL) == E_INVALIDARG, "TaskDialogIndirect(NULL cfg)");
    }

    iml->lpVtbl->Release(iml);
    if (hctx != INVALID_HANDLE_VALUE) { DeactivateActCtx(0, cookie); ReleaseActCtx(hctx); }
    if (mpath[0]) DeleteFileA(mpath);
}

/* ================================================================== 2. richedit */

#ifdef __x86_64__
#define RE_THISCALL WINAPI
#else
#define RE_THISCALL __attribute__((thiscall))
#endif

static const GUID kIID_IRichEditOle      = { 0x00020d00, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kIID_ITextServices     = { 0x8d33f740, 0xcf58, 0x11ce, { 0xa8, 0x9d, 0x00, 0xaa, 0x00, 0x6c, 0xad, 0xc5 } };
static const GUID kIID_ITextDocument     = { 0x8cc497c0, 0xa1df, 0x11ce, { 0x80, 0x98, 0x00, 0xaa, 0x00, 0x47, 0xbe, 0x5d } };
static const GUID kIID_ITextDocument2Old = { 0x01c25500, 0x4268, 0x11d1, { 0x88, 0x3a, 0x3c, 0x8b, 0x00, 0xc1, 0x00, 0x00 } };
static const GUID kIID_IOleWindow_re     = { 0x00000114, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };

typedef struct ReOleObj ReOleObj;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(ReOleObj *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(ReOleObj *);
    ULONG (WINAPI *Release)(ReOleObj *);
    HRESULT (WINAPI *GetClientSite)(ReOleObj *, void **);
    LONG (WINAPI *GetObjectCount)(ReOleObj *);
    LONG (WINAPI *GetLinkCount)(ReOleObj *);
    HRESULT (WINAPI *GetObject)(ReOleObj *, LONG, void *, DWORD);
    HRESULT (WINAPI *InsertObject)(ReOleObj *, void *);
    HRESULT (WINAPI *ConvertObject)(ReOleObj *, LONG, const GUID *, const char *);
    HRESULT (WINAPI *ActivateAs)(ReOleObj *, const GUID *, const GUID *);
    HRESULT (WINAPI *SetHostNames)(ReOleObj *, const char *, const char *);
    HRESULT (WINAPI *SetLinkAvailable)(ReOleObj *, LONG, BOOL);
    HRESULT (WINAPI *SetDvaspect)(ReOleObj *, LONG, DWORD);
    HRESULT (WINAPI *HandsOffStorage)(ReOleObj *, LONG);
    HRESULT (WINAPI *SaveCompleted)(ReOleObj *, LONG, void *);
    HRESULT (WINAPI *InPlaceDeactivate)(ReOleObj *);
    HRESULT (WINAPI *ContextSensitiveHelp)(ReOleObj *, BOOL);
    HRESULT (WINAPI *GetClipboardData)(ReOleObj *, void *, DWORD, void **);
    HRESULT (WINAPI *ImportDataObject)(ReOleObj *, void *, WORD, HANDLE);
} ReOleVtbl;
struct ReOleObj { const ReOleVtbl *lpVtbl; };

typedef struct TomFontObj TomFontObj;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(TomFontObj *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(TomFontObj *);
    ULONG (WINAPI *Release)(TomFontObj *);
    HRESULT (WINAPI *GetTypeInfoCount)(TomFontObj *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(TomFontObj *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(TomFontObj *, const GUID *, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(TomFontObj *, DISPID, const GUID *, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *GetDuplicate)(TomFontObj *, TomFontObj **);
    HRESULT (WINAPI *SetDuplicate)(TomFontObj *, TomFontObj *);
    HRESULT (WINAPI *CanChange)(TomFontObj *, LONG *);
    HRESULT (WINAPI *IsEqual)(TomFontObj *, TomFontObj *, LONG *);
    HRESULT (WINAPI *Reset)(TomFontObj *, LONG);
    HRESULT (WINAPI *GetStyle)(TomFontObj *, LONG *);
    HRESULT (WINAPI *SetStyle)(TomFontObj *, LONG);
    HRESULT (WINAPI *GetAllCaps)(TomFontObj *, LONG *);
    HRESULT (WINAPI *SetAllCaps)(TomFontObj *, LONG);
    HRESULT (WINAPI *GetAnimation)(TomFontObj *, LONG *);
    HRESULT (WINAPI *SetAnimation)(TomFontObj *, LONG);
    HRESULT (WINAPI *GetBackColor)(TomFontObj *, LONG *);
    HRESULT (WINAPI *SetBackColor)(TomFontObj *, LONG);
    HRESULT (WINAPI *GetBold)(TomFontObj *, LONG *);
    HRESULT (WINAPI *SetBold)(TomFontObj *, LONG);
    HRESULT (WINAPI *GetEmboss)(TomFontObj *, LONG *);
    HRESULT (WINAPI *SetEmboss)(TomFontObj *, LONG);
    HRESULT (WINAPI *GetForeColor)(TomFontObj *, LONG *);
    HRESULT (WINAPI *SetForeColor)(TomFontObj *, LONG);
    HRESULT (WINAPI *GetHidden)(TomFontObj *, LONG *);
    HRESULT (WINAPI *SetHidden)(TomFontObj *, LONG);
    HRESULT (WINAPI *GetEngrave)(TomFontObj *, LONG *);
    HRESULT (WINAPI *SetEngrave)(TomFontObj *, LONG);
    HRESULT (WINAPI *GetItalic)(TomFontObj *, LONG *);
    HRESULT (WINAPI *SetItalic)(TomFontObj *, LONG);
    HRESULT (WINAPI *GetKerning)(TomFontObj *, float *);
    HRESULT (WINAPI *SetKerning)(TomFontObj *, float);
    HRESULT (WINAPI *GetLanguageID)(TomFontObj *, LONG *);
    HRESULT (WINAPI *SetLanguageID)(TomFontObj *, LONG);
    HRESULT (WINAPI *GetName)(TomFontObj *, BSTR *);
    HRESULT (WINAPI *SetName)(TomFontObj *, BSTR);
    HRESULT (WINAPI *GetOutline)(TomFontObj *, LONG *);
    HRESULT (WINAPI *SetOutline)(TomFontObj *, LONG);
    HRESULT (WINAPI *GetPosition)(TomFontObj *, float *);
    HRESULT (WINAPI *SetPosition)(TomFontObj *, float);
    HRESULT (WINAPI *GetProtected)(TomFontObj *, LONG *);
    HRESULT (WINAPI *SetProtected)(TomFontObj *, LONG);
    HRESULT (WINAPI *GetShadow)(TomFontObj *, LONG *);
    HRESULT (WINAPI *SetShadow)(TomFontObj *, LONG);
    HRESULT (WINAPI *GetSize)(TomFontObj *, float *);
    HRESULT (WINAPI *SetSize)(TomFontObj *, float);
} TomFontVtbl;
struct TomFontObj { const TomFontVtbl *lpVtbl; };

typedef struct TomParaObj TomParaObj;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(TomParaObj *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(TomParaObj *);
    ULONG (WINAPI *Release)(TomParaObj *);
    HRESULT (WINAPI *GetTypeInfoCount)(TomParaObj *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(TomParaObj *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(TomParaObj *, const GUID *, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(TomParaObj *, DISPID, const GUID *, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *GetDuplicate)(TomParaObj *, TomParaObj **);
    HRESULT (WINAPI *SetDuplicate)(TomParaObj *, TomParaObj *);
    HRESULT (WINAPI *CanChange)(TomParaObj *, LONG *);
    HRESULT (WINAPI *IsEqual)(TomParaObj *, TomParaObj *, LONG *);
    HRESULT (WINAPI *Reset)(TomParaObj *, LONG);
    HRESULT (WINAPI *GetStyle)(TomParaObj *, LONG *);
    HRESULT (WINAPI *SetStyle)(TomParaObj *, LONG);
    HRESULT (WINAPI *GetAlignment)(TomParaObj *, LONG *);
    HRESULT (WINAPI *SetAlignment)(TomParaObj *, LONG);
    HRESULT (WINAPI *GetHyphenation)(TomParaObj *, LONG *);
    HRESULT (WINAPI *SetHyphenation)(TomParaObj *, LONG);
    HRESULT (WINAPI *GetFirstLineIndent)(TomParaObj *, float *);
    HRESULT (WINAPI *GetKeepTogether)(TomParaObj *, LONG *);
    HRESULT (WINAPI *SetKeepTogether)(TomParaObj *, LONG);
    HRESULT (WINAPI *GetKeepWithNext)(TomParaObj *, LONG *);
    HRESULT (WINAPI *SetKeepWithNext)(TomParaObj *, LONG);
    HRESULT (WINAPI *GetLeftIndent)(TomParaObj *, float *);
    HRESULT (WINAPI *GetLineSpacing)(TomParaObj *, float *);
    HRESULT (WINAPI *GetLineSpacingRule)(TomParaObj *, LONG *);
    HRESULT (WINAPI *GetListAlignment)(TomParaObj *, LONG *);
    HRESULT (WINAPI *SetListAlignment)(TomParaObj *, LONG);
    HRESULT (WINAPI *GetListLevelIndex)(TomParaObj *, LONG *);
    HRESULT (WINAPI *SetListLevelIndex)(TomParaObj *, LONG);
    HRESULT (WINAPI *GetListStart)(TomParaObj *, LONG *);
    HRESULT (WINAPI *SetListStart)(TomParaObj *, LONG);
    HRESULT (WINAPI *GetListTab)(TomParaObj *, float *);
    HRESULT (WINAPI *SetListTab)(TomParaObj *, float);
    HRESULT (WINAPI *GetListType)(TomParaObj *, LONG *);
    HRESULT (WINAPI *SetListType)(TomParaObj *, LONG);
    HRESULT (WINAPI *GetNoLineNumber)(TomParaObj *, LONG *);
    HRESULT (WINAPI *SetNoLineNumber)(TomParaObj *, LONG);
    HRESULT (WINAPI *GetPageBreakBefore)(TomParaObj *, LONG *);
    HRESULT (WINAPI *SetPageBreakBefore)(TomParaObj *, LONG);
    HRESULT (WINAPI *GetRightIndent)(TomParaObj *, float *);
    HRESULT (WINAPI *SetRightIndent)(TomParaObj *, float);
    HRESULT (WINAPI *SetIndents)(TomParaObj *, float, float, float);
    HRESULT (WINAPI *SetLineSpacing)(TomParaObj *, LONG, float);
    HRESULT (WINAPI *GetSpaceAfter)(TomParaObj *, float *);
    HRESULT (WINAPI *SetSpaceAfter)(TomParaObj *, float);
    HRESULT (WINAPI *GetSpaceBefore)(TomParaObj *, float *);
    HRESULT (WINAPI *SetSpaceBefore)(TomParaObj *, float);
    HRESULT (WINAPI *GetWidowControl)(TomParaObj *, LONG *);
    HRESULT (WINAPI *SetWidowControl)(TomParaObj *, LONG);
    HRESULT (WINAPI *GetTabCount)(TomParaObj *, LONG *);
    HRESULT (WINAPI *AddTab)(TomParaObj *, float, LONG, LONG);
    HRESULT (WINAPI *ClearAllTabs)(TomParaObj *);
    HRESULT (WINAPI *DeleteTab)(TomParaObj *, float);
    HRESULT (WINAPI *GetTab)(TomParaObj *, LONG, float *, LONG *, LONG *);
} TomParaVtbl;
struct TomParaObj { const TomParaVtbl *lpVtbl; };

typedef struct TomRangeObj TomRangeObj;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(TomRangeObj *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(TomRangeObj *);
    ULONG (WINAPI *Release)(TomRangeObj *);
    HRESULT (WINAPI *GetTypeInfoCount)(TomRangeObj *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(TomRangeObj *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(TomRangeObj *, const GUID *, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(TomRangeObj *, DISPID, const GUID *, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *GetText)(TomRangeObj *, BSTR *);
    HRESULT (WINAPI *SetText)(TomRangeObj *, BSTR);
    HRESULT (WINAPI *GetChar)(TomRangeObj *, LONG *);
    HRESULT (WINAPI *SetChar)(TomRangeObj *, LONG);
    HRESULT (WINAPI *GetDuplicate)(TomRangeObj *, TomRangeObj **);
    HRESULT (WINAPI *GetFormattedText)(TomRangeObj *, TomRangeObj **);
    HRESULT (WINAPI *SetFormattedText)(TomRangeObj *, TomRangeObj *);
    HRESULT (WINAPI *GetStart)(TomRangeObj *, LONG *);
    HRESULT (WINAPI *SetStart)(TomRangeObj *, LONG);
    HRESULT (WINAPI *GetEnd)(TomRangeObj *, LONG *);
    HRESULT (WINAPI *SetEnd)(TomRangeObj *, LONG);
    HRESULT (WINAPI *GetFont)(TomRangeObj *, TomFontObj **);
    HRESULT (WINAPI *SetFont)(TomRangeObj *, TomFontObj *);
    HRESULT (WINAPI *GetPara)(TomRangeObj *, TomParaObj **);
    HRESULT (WINAPI *SetPara)(TomRangeObj *, TomParaObj *);
    HRESULT (WINAPI *GetStoryLength)(TomRangeObj *, LONG *);
    HRESULT (WINAPI *GetStoryType)(TomRangeObj *, LONG *);
    HRESULT (WINAPI *Collapse)(TomRangeObj *, LONG);
    HRESULT (WINAPI *Expand)(TomRangeObj *, LONG, LONG *);
    HRESULT (WINAPI *GetIndex)(TomRangeObj *, LONG, LONG *);
    HRESULT (WINAPI *SetIndex)(TomRangeObj *, LONG, LONG, LONG);
    HRESULT (WINAPI *SetRange)(TomRangeObj *, LONG, LONG);
    HRESULT (WINAPI *InRange)(TomRangeObj *, TomRangeObj *, LONG *);
    HRESULT (WINAPI *InStory)(TomRangeObj *, TomRangeObj *, LONG *);
    HRESULT (WINAPI *IsEqual)(TomRangeObj *, TomRangeObj *, LONG *);
    HRESULT (WINAPI *Select)(TomRangeObj *);
    HRESULT (WINAPI *StartOf)(TomRangeObj *, LONG, LONG, LONG *);
    HRESULT (WINAPI *EndOf)(TomRangeObj *, LONG, LONG, LONG *);
    HRESULT (WINAPI *Move)(TomRangeObj *, LONG, LONG, LONG *);
    HRESULT (WINAPI *MoveStart)(TomRangeObj *, LONG, LONG, LONG *);
    HRESULT (WINAPI *MoveEnd)(TomRangeObj *, LONG, LONG, LONG *);
    HRESULT (WINAPI *MoveWhile)(TomRangeObj *, void *, LONG, LONG *);
    HRESULT (WINAPI *MoveStartWhile)(TomRangeObj *, void *, LONG, LONG *);
    HRESULT (WINAPI *MoveEndWhile)(TomRangeObj *, void *, LONG, LONG *);
    HRESULT (WINAPI *MoveUntil)(TomRangeObj *, void *, LONG, LONG *);
    HRESULT (WINAPI *MoveStartUntil)(TomRangeObj *, void *, LONG, LONG *);
    HRESULT (WINAPI *MoveEndUntil)(TomRangeObj *, void *, LONG, LONG *);
    HRESULT (WINAPI *FindText)(TomRangeObj *, BSTR, LONG, LONG, LONG *);
    HRESULT (WINAPI *FindTextStart)(TomRangeObj *, BSTR, LONG, LONG, LONG *);
    HRESULT (WINAPI *FindTextEnd)(TomRangeObj *, BSTR, LONG, LONG, LONG *);
    HRESULT (WINAPI *Delete)(TomRangeObj *, LONG, LONG, LONG *);
    HRESULT (WINAPI *Cut)(TomRangeObj *, void *);
    HRESULT (WINAPI *Copy)(TomRangeObj *, void *);
    HRESULT (WINAPI *Paste)(TomRangeObj *, void *, LONG);
    HRESULT (WINAPI *CanPaste)(TomRangeObj *, void *, LONG, LONG *);
    HRESULT (WINAPI *CanEdit)(TomRangeObj *, LONG *);
    HRESULT (WINAPI *ChangeCase)(TomRangeObj *, LONG);
    HRESULT (WINAPI *GetPoint)(TomRangeObj *, LONG, LONG *, LONG *);
    HRESULT (WINAPI *SetPoint)(TomRangeObj *, LONG, LONG, LONG, LONG);
    HRESULT (WINAPI *ScrollIntoView)(TomRangeObj *, LONG);
    HRESULT (WINAPI *GetEmbeddedObject)(TomRangeObj *, IUnknown **);
} TomRangeVtbl;
struct TomRangeObj { const TomRangeVtbl *lpVtbl; };

typedef struct TomStoriesObj TomStoriesObj;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(TomStoriesObj *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(TomStoriesObj *);
    ULONG (WINAPI *Release)(TomStoriesObj *);
    HRESULT (WINAPI *GetTypeInfoCount)(TomStoriesObj *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(TomStoriesObj *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(TomStoriesObj *, const GUID *, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(TomStoriesObj *, DISPID, const GUID *, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *NewEnum)(TomStoriesObj *, IUnknown **);
    HRESULT (WINAPI *Item)(TomStoriesObj *, LONG, TomRangeObj **);
    HRESULT (WINAPI *GetCount)(TomStoriesObj *, LONG *);
} TomStoriesVtbl;
struct TomStoriesObj { const TomStoriesVtbl *lpVtbl; };

typedef struct TomDocObj TomDocObj;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(TomDocObj *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(TomDocObj *);
    ULONG (WINAPI *Release)(TomDocObj *);
    HRESULT (WINAPI *GetTypeInfoCount)(TomDocObj *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(TomDocObj *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(TomDocObj *, const GUID *, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(TomDocObj *, DISPID, const GUID *, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *GetName)(TomDocObj *, BSTR *);
    HRESULT (WINAPI *GetSelection)(TomDocObj *, TomRangeObj **);
    HRESULT (WINAPI *GetStoryCount)(TomDocObj *, LONG *);
    HRESULT (WINAPI *GetStoryRanges)(TomDocObj *, TomStoriesObj **);
    HRESULT (WINAPI *GetSaved)(TomDocObj *, LONG *);
    HRESULT (WINAPI *SetSaved)(TomDocObj *, LONG);
    HRESULT (WINAPI *GetDefaultTabStop)(TomDocObj *, float *);
    HRESULT (WINAPI *SetDefaultTabStop)(TomDocObj *, float);
    HRESULT (WINAPI *New)(TomDocObj *);
    HRESULT (WINAPI *Open)(TomDocObj *, void *, LONG, LONG);
    HRESULT (WINAPI *Save)(TomDocObj *, void *, LONG, LONG);
    HRESULT (WINAPI *Freeze)(TomDocObj *, LONG *);
    HRESULT (WINAPI *Unfreeze)(TomDocObj *, LONG *);
    HRESULT (WINAPI *BeginEditCollection)(TomDocObj *);
    HRESULT (WINAPI *EndEditCollection)(TomDocObj *);
    HRESULT (WINAPI *Undo)(TomDocObj *, LONG, LONG *);
    HRESULT (WINAPI *Redo)(TomDocObj *, LONG, LONG *);
    HRESULT (WINAPI *Range)(TomDocObj *, LONG, LONG, TomRangeObj **);
    HRESULT (WINAPI *RangeFromPoint)(TomDocObj *, LONG, LONG, TomRangeObj **);
    /* ITextDocument2Old */
    HRESULT (WINAPI *AttachMsgFilter)(TomDocObj *, IUnknown *);
    HRESULT (WINAPI *SetEffectColor)(TomDocObj *, LONG, DWORD);
    HRESULT (WINAPI *GetEffectColor)(TomDocObj *, LONG, DWORD *);
    HRESULT (WINAPI *GetCaretType)(TomDocObj *, LONG *);
    HRESULT (WINAPI *SetCaretType)(TomDocObj *, LONG);
    HRESULT (WINAPI *GetImmContext)(TomDocObj *, LONG *);
    HRESULT (WINAPI *ReleaseImmContext)(TomDocObj *, LONG);
    HRESULT (WINAPI *GetPreferredFont)(TomDocObj *, LONG, LONG, LONG, LONG, LONG, BSTR *, LONG *, LONG *);
    HRESULT (WINAPI *GetNotificationMode)(TomDocObj *, LONG *);
    HRESULT (WINAPI *SetNotificationMode)(TomDocObj *, LONG);
    HRESULT (WINAPI *GetClientRect)(TomDocObj *, LONG, LONG *, LONG *, LONG *, LONG *);
    HRESULT (WINAPI *GetSelectionEx)(TomDocObj *, TomRangeObj **);
    HRESULT (WINAPI *GetWindow)(TomDocObj *, LONG *);
    HRESULT (WINAPI *GetFEFlags)(TomDocObj *, LONG *);
} TomDocVtbl;
struct TomDocObj { const TomDocVtbl *lpVtbl; };

/* Minimal ITextHost for windowless CreateTextServices */
typedef struct FakeTextHost FakeTextHost;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(FakeTextHost *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(FakeTextHost *);
    ULONG (WINAPI *Release)(FakeTextHost *);
    void *slots[38];
} FakeTextHostVtbl;
struct FakeTextHost { const FakeTextHostVtbl *lpVtbl; LONG refs; };
static HRESULT WINAPI fth_qi(FakeTextHost *s, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown)) { *out = s; s->refs++; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI fth_ar(FakeTextHost *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI fth_rel(FakeTextHost *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static const FakeTextHostVtbl g_fth_vtbl = { fth_qi, fth_ar, fth_rel, { NULL } };

typedef struct TsObj TsObj;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(TsObj *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(TsObj *);
    ULONG (WINAPI *Release)(TsObj *);
    HRESULT (RE_THISCALL *TxSendMessage)(TsObj *, UINT, WPARAM, LPARAM, LRESULT *);
    void *TxDraw;
    HRESULT (RE_THISCALL *TxGetHScroll)(TsObj *, LONG *, LONG *, LONG *, LONG *, BOOL *);
    HRESULT (RE_THISCALL *TxGetVScroll)(TsObj *, LONG *, LONG *, LONG *, LONG *, BOOL *);
    void *OnTxSetCursor;
    void *TxQueryHitPoint;
    void *OnTxInPlaceActivate;
    void *OnTxInPlaceDeactivate;
    void *OnTxUIActivate;
    void *OnTxUIDeactivate;
    HRESULT (RE_THISCALL *TxGetText)(TsObj *, BSTR *);
    HRESULT (RE_THISCALL *TxSetText)(TsObj *, LPCWSTR);
    HRESULT (RE_THISCALL *TxGetCurTargetX)(TsObj *, LONG *);
    HRESULT (RE_THISCALL *TxGetBaseLinePos)(TsObj *, LONG *);
    HRESULT (RE_THISCALL *TxGetNaturalSize)(TsObj *, DWORD, HDC, HDC, void *, DWORD, const SIZE *, LONG *, LONG *);
    HRESULT (RE_THISCALL *TxGetDropTarget)(TsObj *, void **);
    void *OnTxPropertyBitsChange;
    HRESULT (RE_THISCALL *TxGetCachedSize)(TsObj *, DWORD *, DWORD *);
} TsVtbl;
struct TsObj { const TsVtbl *lpVtbl; };

static void test_richedit(void)
{
    HMODULE re20 = LoadLibraryA("riched20.dll");
    HMODULE msft = LoadLibraryA("msftedit.dll");
    CHECK(re20 != NULL && msft != NULL, "LoadLibrary riched20/msftedit");
    if (!re20 || !msft) return;

    HWND hw = CreateWindowExW(0, L"RichEdit20W", L"Hello World", WS_CHILD | 0x0004 /* ES_MULTILINE */,
                              0, 0, 200, 100, HWND_MESSAGE, NULL, NULL, NULL);
    CHECK(hw != NULL, "CreateWindowExW(RichEdit20W)");
    if (hw) {
        /* EM_GETOLEINTERFACE fault safety */
        CHECK(SendMessageW(hw, 0x0400 + 60 /* EM_GETOLEINTERFACE */, 0, 0) == 0, "EM_GETOLEINTERFACE(NULL)");
        CHECK(SendMessageW(hw, 0x0400 + 60, 0, (LPARAM)g_ro_page) == 0, "EM_GETOLEINTERFACE(RO)");
        CHECK(SendMessageW(hw, 0x0400 + 60, 0, (LPARAM)g_na_page) == 0, "EM_GETOLEINTERFACE(NA)");

        ReOleObj *reole = NULL;
        CHECK(SendMessageW(hw, 0x0400 + 60, 0, (LPARAM)&reole) != 0 && reole != NULL, "EM_GETOLEINTERFACE(valid)");
        if (reole) {
            check_qi_fault_safe("IRichEditOle/host_qi", (IUnknown *)reole, &kIID_ITextDocument);

            /* ClientSite + ClientSiteInPlace::GetWindow + ClientSite::QueryInterface */
            CHECK(reole->lpVtbl->GetClientSite(reole, (void **)g_ro_page) == E_POINTER, "GetClientSite(RO)");
            IUnknown *cs = NULL;
            CHECK(reole->lpVtbl->GetClientSite(reole, (void **)&cs) == S_OK && cs != NULL, "GetClientSite(valid)");
            if (cs) {
                check_qi_fault_safe("ClientSite(IOleWindow)", cs, &kIID_IOleWindow_re);
                IOleWindow *ow = NULL;
                CHECK(cs->lpVtbl->QueryInterface(cs, &kIID_IOleWindow_re, (void **)&ow) == S_OK && ow != NULL, "ClientSite QI IOleWindow");
                if (ow) {
                    HWND got_hw = NULL;
                    XMM_GUARD_BEGIN();
                    CHECK(ow->lpVtbl->GetWindow(ow, NULL) == E_INVALIDARG, "ClientSiteInPlace::GetWindow(NULL)");
                    CHECK(ow->lpVtbl->GetWindow(ow, (HWND *)g_ro_page) == E_POINTER, "ClientSiteInPlace::GetWindow(RO)");
                    CHECK(ow->lpVtbl->GetWindow(ow, (HWND *)g_na_page) == E_POINTER, "ClientSiteInPlace::GetWindow(NA)");
                    CHECK(ow->lpVtbl->GetWindow(ow, &got_hw) == S_OK && got_hw == hw, "ClientSiteInPlace::GetWindow(valid)");
                    XMM_GUARD_END("ClientSiteInPlace::GetWindow");
                    ow->lpVtbl->Release(ow);
                }
                cs->lpVtbl->Release(cs);
            }

            /* GetClipboardData -> ReDataObject -> ReEnumFormatEtc::Next multi-out non-clobber */
            CHECK(reole->lpVtbl->GetClipboardData(reole, NULL, 0, (void **)g_ro_page) == E_INVALIDARG, "GetClipboardData(RO)");
            IDataObject *dobj = NULL;
            CHECK(reole->lpVtbl->GetClipboardData(reole, NULL, 0, (void **)&dobj) == S_OK && dobj != NULL, "GetClipboardData(valid)");
            if (dobj) {
                CHECK(dobj->lpVtbl->EnumFormatEtc(dobj, 1, (IEnumFORMATETC **)g_ro_page) == E_INVALIDARG, "EnumFormatEtc(RO)");
                IEnumFORMATETC *ef = NULL;
                CHECK(dobj->lpVtbl->EnumFormatEtc(dobj, 1, &ef) == S_OK && ef != NULL, "EnumFormatEtc(valid)");
                if (ef) {
                    ULONG fetched = 0x12345678u;
                    XMM_GUARD_BEGIN();
                    CHECK(ef->lpVtbl->Next(ef, 1, (FORMATETC *)g_ro_page, &fetched) == E_INVALIDARG && fetched == 0x12345678u,
                          "ReEnumFormatEtc::Next(RO rgelt) non-clobber fetched=0x%lx", (unsigned long)fetched);
                    CHECK(ef->lpVtbl->Next(ef, 1, (FORMATETC *)g_na_page, &fetched) == E_INVALIDARG && fetched == 0x12345678u,
                          "ReEnumFormatEtc::Next(NA rgelt) non-clobber");
                    XMM_GUARD_END("ReEnumFormatEtc::Next");
                    FORMATETC fe = { 0 };
                    CHECK(ef->lpVtbl->Next(ef, 1, &fe, &fetched) == S_OK && fetched == 1, "ReEnumFormatEtc::Next(valid)");
                    CHECK(ef->lpVtbl->Clone(ef, (IEnumFORMATETC **)g_ro_page) == E_INVALIDARG, "ReEnumFormatEtc::Clone(RO)");
                    ef->lpVtbl->Release(ef);
                }
                dobj->lpVtbl->Release(dobj);
            }

            /* TOM ITextDocument2Old */
            TomDocObj *doc = NULL;
            CHECK(reole->lpVtbl->QueryInterface(reole, &kIID_ITextDocument2Old, (void **)&doc) == S_OK && doc != NULL, "QI ITextDocument2Old");
            if (doc) {
                /* TomTypeInfo::GetDocumentation + TomTypeComp::Bind/BindType multi-out non-clobber */
                ITypeInfo *ti = NULL;
                CHECK(doc->lpVtbl->GetTypeInfo(doc, 0, 0, (ITypeInfo **)g_ro_page) == E_POINTER, "GetTypeInfo(RO)");
                CHECK(doc->lpVtbl->GetTypeInfo(doc, 0, 0, &ti) == S_OK && ti != NULL, "GetTypeInfo(valid)");
                if (ti) {
                    BSTR sent_b = (BSTR)(uintptr_t)0xCAFEBABEu;
                    DWORD sent_c = 0x55AA1234u;
                    XMM_GUARD_BEGIN();
                    CHECK(ti->lpVtbl->GetDocumentation(ti, -1, &sent_b, (BSTR *)g_ro_page, &sent_c, NULL) == E_POINTER &&
                          sent_b == (BSTR)(uintptr_t)0xCAFEBABEu && sent_c == 0x55AA1234u,
                          "TomTypeInfo::GetDocumentation(RO b) non-clobber");
                    CHECK(ti->lpVtbl->GetDocumentation(ti, -1, &sent_b, NULL, (DWORD *)g_na_page, NULL) == E_POINTER &&
                          sent_b == (BSTR)(uintptr_t)0xCAFEBABEu,
                          "TomTypeInfo::GetDocumentation(NA c) non-clobber");
                    XMM_GUARD_END("TomTypeInfo::GetDocumentation");
                    BSTR nm = NULL;
                    CHECK(ti->lpVtbl->GetDocumentation(ti, -1, &nm, NULL, NULL, NULL) == S_OK && nm != NULL, "GetDocumentation(valid)");
                    if (nm) SysFreeString(nm);

                    ITypeComp *tc = NULL;
                    CHECK(ti->lpVtbl->GetTypeComp(ti, (ITypeComp **)g_ro_page) == E_INVALIDARG, "GetTypeComp(RO)");
                    CHECK(ti->lpVtbl->GetTypeComp(ti, &tc) == S_OK && tc != NULL, "GetTypeComp(valid)");
                    if (tc) {
                        ITypeInfo *s_ti = (ITypeInfo *)(uintptr_t)0x11223344u;
                        DESCKIND s_dk = (DESCKIND)0x77;
                        BINDPTR s_bp; s_bp.lpfuncdesc = (FUNCDESC *)(uintptr_t)0x55667788u;
                        XMM_GUARD_BEGIN();
                        CHECK(tc->lpVtbl->Bind(tc, L"x", 0, 0, &s_ti, &s_dk, (BINDPTR *)g_ro_page) == E_POINTER &&
                              s_ti == (ITypeInfo *)(uintptr_t)0x11223344u && s_dk == (DESCKIND)0x77,
                              "TomTypeComp::Bind(RO bp) non-clobber");
                        CHECK(tc->lpVtbl->BindType(tc, L"x", 0, &s_ti, (ITypeComp **)g_na_page) == E_POINTER &&
                              s_ti == (ITypeInfo *)(uintptr_t)0x11223344u,
                              "TomTypeComp::BindType(NA tc) non-clobber");
                        XMM_GUARD_END("TomTypeComp::Bind");
                        CHECK(tc->lpVtbl->Bind(tc, L"x", 0, 0, &s_ti, &s_dk, &s_bp) == S_OK && s_ti == NULL && s_dk == DESCKIND_NONE, "Bind(valid)");
                        tc->lpVtbl->Release(tc);
                    }
                    ti->lpVtbl->Release(ti);
                }

                /* GetPreferredFont & GetClientRect multi-out non-clobber */
                BSTR pf_bstr = (BSTR)(uintptr_t)0xBEEF0001u;
                LONG pf_pitch = 4242, pf_sz = 9999;
                XMM_GUARD_BEGIN();
                CHECK(doc->lpVtbl->GetPreferredFont(doc, 0, 0, 0, 0, 12, &pf_bstr, &pf_pitch, (LONG *)g_ro_page) == E_INVALIDARG &&
                      pf_bstr == (BSTR)(uintptr_t)0xBEEF0001u && pf_pitch == 4242,
                      "GetPreferredFont(RO nsz) non-clobber");
                XMM_GUARD_END("GetPreferredFont(RO)");
                CHECK(doc->lpVtbl->GetPreferredFont(doc, 0, 0, 0, 0, 12, &pf_bstr, &pf_pitch, &pf_sz) == S_OK && pf_bstr != NULL && pf_sz == 12,
                      "GetPreferredFont(valid)");
                if (pf_bstr) SysFreeString(pf_bstr);

                LONG r1 = 11, r2 = 22, r3 = 33;
                XMM_GUARD_BEGIN();
                CHECK(doc->lpVtbl->GetClientRect(doc, 0, &r1, &r2, &r3, (LONG *)g_na_page) == E_INVALIDARG &&
                      r1 == 11 && r2 == 22 && r3 == 33, "GetClientRect(NA b) non-clobber");
                XMM_GUARD_END("GetClientRect");

                /* TomStoryRanges + TomStoryEnum::Next multi-out non-clobber */
                TomStoriesObj *sr = NULL;
                CHECK(doc->lpVtbl->GetStoryRanges(doc, (TomStoriesObj **)g_ro_page) == E_INVALIDARG, "GetStoryRanges(RO)");
                CHECK(doc->lpVtbl->GetStoryRanges(doc, &sr) == S_OK && sr != NULL, "GetStoryRanges(valid)");
                if (sr) {
                    IUnknown *eu = NULL;
                    CHECK(sr->lpVtbl->NewEnum(sr, (IUnknown **)g_ro_page) == E_INVALIDARG, "NewEnum(RO)");
                    CHECK(sr->lpVtbl->NewEnum(sr, &eu) == S_OK && eu != NULL, "NewEnum(valid)");
                    if (eu) {
                        IEnumVARIANT *ev = NULL;
                        CHECK(eu->lpVtbl->QueryInterface(eu, &IID_IEnumVARIANT, (void **)&ev) == S_OK && ev != NULL, "QI IEnumVARIANT");
                        if (ev) {
                            ULONG f = 0x77665544u;
                            CHECK(ev->lpVtbl->Next(ev, 1, (VARIANT *)g_ro_page, &f) == E_INVALIDARG && f == 0x77665544u,
                                  "TomStoryEnum::Next(RO rgVar) non-clobber");
                            VARIANT v; VariantInit(&v);
                            CHECK(ev->lpVtbl->Next(ev, 1, &v, &f) == S_OK && f == 1 && v.vt == VT_DISPATCH && v.pdispVal != NULL,
                                  "TomStoryEnum::Next(valid)");
                            VariantClear(&v);
                            ev->lpVtbl->Release(ev);
                        }
                        eu->lpVtbl->Release(eu);
                    }
                    sr->lpVtbl->Release(sr);
                }

                /* TomRange + TomFont + TomPara */
                TomRangeObj *rng = NULL;
                CHECK(doc->lpVtbl->Range(doc, 0, 5, (TomRangeObj **)g_ro_page) == E_INVALIDARG, "Range(RO)");
                CHECK(doc->lpVtbl->Range(doc, 0, 5, &rng) == S_OK && rng != NULL, "Range(valid)");
                if (rng) {
                    BSTR txt = NULL;
                    CHECK(rng->lpVtbl->GetText(rng, (BSTR *)g_ro_page) == E_INVALIDARG, "Range::GetText(RO)");
                    CHECK(rng->lpVtbl->GetText(rng, &txt) == S_OK && txt != NULL && wcscmp(txt, L"Hello") == 0, "Range::GetText(valid)");
                    if (txt) SysFreeString(txt);

                    LONG gx = 321;
                    XMM_GUARD_BEGIN();
                    CHECK(rng->lpVtbl->GetPoint(rng, 0, &gx, (LONG *)g_ro_page) == E_INVALIDARG && gx == 321, "Range::GetPoint non-clobber");
                    /* Expand with bad delta must not mutate bounds */
                    CHECK(rng->lpVtbl->Expand(rng, 6 /* tomStory */, (LONG *)g_ro_page) == E_INVALIDARG, "Range::Expand(RO)");
                    LONG s0 = -1, e0 = -1;
                    CHECK(rng->lpVtbl->GetStart(rng, &s0) == S_OK && rng->lpVtbl->GetEnd(rng, &e0) == S_OK && s0 == 0 && e0 == 5,
                          "Range::Expand(RO) preserved bounds (%ld,%ld)", (long)s0, (long)e0);
                    XMM_GUARD_END("TomRange");

                    TomFontObj *fnt = NULL;
                    CHECK(rng->lpVtbl->GetFont(rng, (TomFontObj **)g_na_page) == E_INVALIDARG, "Range::GetFont(NA)");
                    CHECK(rng->lpVtbl->GetFont(rng, &fnt) == S_OK && fnt != NULL, "Range::GetFont(valid)");
                    if (fnt) {
                        LONG bval = 0;
                        float sz = 0.0f;
                        BSTR fnm = NULL;
                        XMM_GUARD_BEGIN();
                        CHECK(fnt->lpVtbl->SetBold(fnt, -1) == S_OK, "TomFont::SetBold");
                        CHECK(fnt->lpVtbl->GetBold(fnt, (LONG *)g_ro_page) == E_INVALIDARG, "TomFont::GetBold(RO)");
                        CHECK(fnt->lpVtbl->GetBold(fnt, &bval) == S_OK && bval == -1, "TomFont::GetBold(valid)");
                        CHECK(fnt->lpVtbl->GetSize(fnt, (float *)g_ro_page) == E_INVALIDARG, "TomFont::GetSize(RO)");
                        CHECK(fnt->lpVtbl->GetSize(fnt, &sz) == S_OK && sz > 0.0f, "TomFont::GetSize(valid)");
                        XMM_GUARD_END("TomFont");
                        CHECK(fnt->lpVtbl->GetName(fnt, (BSTR *)g_ro_page) == E_INVALIDARG, "TomFont::GetName(RO)");
                        CHECK(fnt->lpVtbl->GetName(fnt, &fnm) == S_OK && fnm != NULL, "TomFont::GetName(valid)");
                        if (fnm) SysFreeString(fnm);
                        fnt->lpVtbl->Release(fnt);
                    }

                    TomParaObj *para = NULL;
                    CHECK(rng->lpVtbl->GetPara(rng, (TomParaObj **)g_ro_page) == E_INVALIDARG, "Range::GetPara(RO)");
                    CHECK(rng->lpVtbl->GetPara(rng, &para) == S_OK && para != NULL, "Range::GetPara(valid)");
                    if (para) {
                        CHECK(para->lpVtbl->AddTab(para, 36.0f, 0, 0) == S_OK, "TomPara::AddTab");
                        float tpos = 123.5f;
                        LONG talign = 888, tlead = 999;
                        XMM_GUARD_BEGIN();
                        CHECK(para->lpVtbl->GetTab(para, 0, &tpos, &talign, (LONG *)g_ro_page) == E_INVALIDARG &&
                              tpos == 123.5f && talign == 888, "TomPara::GetTab(RO leader) non-clobber");
                        CHECK(para->lpVtbl->GetTab(para, 0, &tpos, &talign, &tlead) == S_OK && tpos == 36.0f && talign == 0 && tlead == 0,
                              "TomPara::GetTab(valid)");
                        XMM_GUARD_END("TomPara::GetTab");
                        para->lpVtbl->Release(para);
                    }
                    rng->lpVtbl->Release(rng);
                }
                doc->lpVtbl->Release(doc);
            }
            reole->lpVtbl->Release(reole);
        }
        DestroyWindow(hw);
    }

    /* Windowless CreateTextServices + ITextServices + msftedit exports */
    typedef HRESULT (WINAPI *cts_t)(void *, void *, void **);
    typedef HRESULT (WINAPI *dgaf_t)(void *, void **);
    typedef HRESULT (WINAPI *dgv_t)(DWORD *);
    cts_t pCTS = (cts_t)GetProcAddress(re20, "CreateTextServices");
    dgaf_t pDGAF = (dgaf_t)GetProcAddress(msft, "DllGetActivationFactory");
    dgv_t pMsftDgv = (dgv_t)GetProcAddress(msft, "DllGetVersion");
    CHECK(pCTS && pDGAF && pMsftDgv, "riched20/msftedit exports");

    FakeTextHost fth = { &g_fth_vtbl, 1 };
    CHECK(pCTS(NULL, &fth, NULL) == E_INVALIDARG, "CreateTextServices(NULL)");
    CHECK(pCTS(NULL, &fth, (void **)g_ro_page) == E_INVALIDARG, "CreateTextServices(RO)");
    CHECK(pCTS(NULL, &fth, (void **)g_na_page) == E_INVALIDARG, "CreateTextServices(NA)");

    IUnknown *ts_unk = NULL;
    CHECK(pCTS(NULL, &fth, (void **)&ts_unk) == S_OK && ts_unk != NULL, "CreateTextServices(valid)");
    if (ts_unk) {
        check_qi_fault_safe("ts_inner_qi", ts_unk, &kIID_ITextServices);
        TsObj *ts = NULL;
        CHECK(ts_unk->lpVtbl->QueryInterface(ts_unk, &kIID_ITextServices, (void **)&ts) == S_OK && ts != NULL, "QI ITextServices");
        if (ts) {
            CHECK(ts->lpVtbl->TxSetText(ts, L"Windowless") == S_OK, "TxSetText");
            CHECK(ts->lpVtbl->TxGetText(ts, (BSTR *)g_ro_page) == E_POINTER, "TxGetText(RO)");
            BSTR b = NULL;
            CHECK(ts->lpVtbl->TxGetText(ts, &b) == S_OK && b != NULL && wcsncmp(b, L"Windowless", 10) == 0, "TxGetText(valid)");
            if (b) SysFreeString(b);

            LONG hmin = 777;
            XMM_GUARD_BEGIN();
            CHECK(ts->lpVtbl->TxGetHScroll(ts, &hmin, NULL, NULL, NULL, (BOOL *)g_ro_page) == E_POINTER && hmin == 777,
                  "TxGetHScroll non-clobber");
            CHECK(ts->lpVtbl->TxGetVScroll(ts, &hmin, NULL, NULL, NULL, (BOOL *)g_na_page) == E_POINTER && hmin == 777,
                  "TxGetVScroll non-clobber");
            DWORD cw = 444;
            CHECK(ts->lpVtbl->TxGetCachedSize(ts, &cw, (DWORD *)g_ro_page) == E_INVALIDARG && cw == 444,
                  "TxGetCachedSize non-clobber");
            XMM_GUARD_END("ITextServices_ScrollSize");

            CHECK(ts->lpVtbl->TxGetDropTarget(ts, (void **)g_ro_page) == E_INVALIDARG, "TxGetDropTarget(RO)");
            IUnknown *dt = NULL;
            CHECK(ts->lpVtbl->TxGetDropTarget(ts, (void **)&dt) == S_OK && dt != NULL, "TxGetDropTarget(valid)");
            if (dt) dt->lpVtbl->Release(dt);

            /* EM_GETOLEINTERFACE via TxSendMessage (AddRef-before-poke check) */
            ULONG r_before = peek_refcount(ts_unk);
            LRESULT lr = 99;
            CHECK(ts->lpVtbl->TxSendMessage(ts, 0x0400 + 60, 0, (LPARAM)g_ro_page, &lr) == S_OK && lr == 0, "TxSendMessage EM_GETOLEINTERFACE(RO)");
            CHECK(peek_refcount(ts_unk) == r_before, "TxSendMessage EM_GETOLEINTERFACE(RO) ref leak");
            void *ole_p = NULL;
            CHECK(ts->lpVtbl->TxSendMessage(ts, 0x0400 + 60, 0, (LPARAM)&ole_p, &lr) == S_OK && lr != 0 && ole_p != NULL, "TxSendMessage EM_GETOLEINTERFACE(valid)");
            if (ole_p) ((IUnknown *)ole_p)->lpVtbl->Release((IUnknown *)ole_p);
            CHECK(peek_refcount(ts_unk) == r_before, "TxSendMessage EM_GETOLEINTERFACE post-release ref");

            ts->lpVtbl->Release(ts);
        }
        ts_unk->lpVtbl->Release(ts_unk);
    }

    XMM_GUARD_BEGIN();
    CHECK(pDGAF(NULL, (void **)g_ro_page) == E_POINTER, "msftedit DllGetActivationFactory(RO)");
    void *af = (void *)(uintptr_t)0x1234u;
    CHECK(pDGAF(NULL, &af) == CLASS_E_CLASSNOTAVAILABLE && af == NULL, "msftedit DllGetActivationFactory(valid)");
    DWORD dinfo[5] = { 20, 0, 0, 0, 0 };
    CHECK(pMsftDgv((DWORD *)g_ro_page) == E_INVALIDARG, "msftedit DllGetVersion(RO)");
    CHECK(pMsftDgv(dinfo) == S_OK && dinfo[1] == 5, "msftedit DllGetVersion(valid)");
    XMM_GUARD_END("msftedit_exports");
}

/* ================================================================== 3. orpc */

typedef struct {
    IUnknown iface;
    LONG refs;
} OrpcObj;

static HRESULT WINAPI orpc_obj_qi(IUnknown *This, REFIID iid, void **out)
{
    OrpcObj *o = (OrpcObj *)This;
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IStream)) {
        InterlockedIncrement(&o->refs);
        *out = o;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI orpc_obj_ar(IUnknown *This) { return (ULONG)InterlockedIncrement(&((OrpcObj *)This)->refs); }
static ULONG WINAPI orpc_obj_rel(IUnknown *This) { return (ULONG)InterlockedDecrement(&((OrpcObj *)This)->refs); }
static IUnknownVtbl g_orpc_obj_vtbl = { orpc_obj_qi, orpc_obj_ar, orpc_obj_rel };

/* Custom IID + IPSFactoryBuffer to capture Titania's orpc ClientChannel (IRpcChannelBuffer) */
static const GUID kIID_OrpcProbe1440 = { 0x87171440, 0x2027, 0x4144, { 0x99, 0x17, 0x00, 0xaa, 0x00, 0x14, 0x40, 0x17 } };
static const GUID kCLSID_OrpcPS1440  = { 0x87171441, 0x2027, 0x4144, { 0x99, 0x17, 0x00, 0xaa, 0x00, 0x14, 0x40, 0x17 } };

static IRpcChannelBuffer *g_captured_chan = NULL;

typedef struct {
    IRpcProxyBuffer iface;
    IUnknown *outer;
    LONG refs;
} ProbeProxyBuf;

static HRESULT WINAPI pb_qi(IRpcProxyBuffer *This, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IRpcProxyBuffer)) {
        InterlockedIncrement(&((ProbeProxyBuf *)This)->refs);
        *out = This;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI pb_ar(IRpcProxyBuffer *This) { return (ULONG)InterlockedIncrement(&((ProbeProxyBuf *)This)->refs); }
static ULONG WINAPI pb_rel(IRpcProxyBuffer *This)
{
    ProbeProxyBuf *p = (ProbeProxyBuf *)This;
    LONG r = InterlockedDecrement(&p->refs);
    if (r == 0) free(p);
    return (ULONG)r;
}
static HRESULT WINAPI pb_connect(IRpcProxyBuffer *This, IRpcChannelBuffer *ch)
{
    (void)This;
    if (ch) {
        ch->lpVtbl->AddRef(ch);
        if (g_captured_chan) g_captured_chan->lpVtbl->Release(g_captured_chan);
        g_captured_chan = ch;
    }
    return S_OK;
}
static void WINAPI pb_disconnect(IRpcProxyBuffer *This)
{
    (void)This;
}
static IRpcProxyBufferVtbl g_pb_vtbl = { pb_qi, pb_ar, pb_rel, pb_connect, pb_disconnect };

typedef struct {
    IUnknown iface;
    IUnknown *outer;
} ProbeItf;
static HRESULT WINAPI pi_qi(IUnknown *This, REFIID iid, void **out)
{
    IUnknown *o = ((ProbeItf *)This)->outer;
    return o->lpVtbl->QueryInterface(o, iid, out);
}
static ULONG WINAPI pi_ar(IUnknown *This) { return ((ProbeItf *)This)->outer->lpVtbl->AddRef(((ProbeItf *)This)->outer); }
static ULONG WINAPI pi_rel(IUnknown *This) { return ((ProbeItf *)This)->outer->lpVtbl->Release(((ProbeItf *)This)->outer); }
static IUnknownVtbl g_pi_vtbl = { pi_qi, pi_ar, pi_rel };
static ProbeItf g_probe_itf = { { &g_pi_vtbl }, NULL };

typedef struct {
    IPSFactoryBuffer iface;
    LONG refs;
} ProbePSFactory;
static HRESULT WINAPI psf_qi(IPSFactoryBuffer *This, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IPSFactoryBuffer)) {
        InterlockedIncrement(&((ProbePSFactory *)This)->refs);
        *out = This;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI psf_ar(IPSFactoryBuffer *This) { return (ULONG)InterlockedIncrement(&((ProbePSFactory *)This)->refs); }
static ULONG WINAPI psf_rel(IPSFactoryBuffer *This) { return (ULONG)InterlockedDecrement(&((ProbePSFactory *)This)->refs); }
static HRESULT WINAPI psf_create_proxy(IPSFactoryBuffer *This, IUnknown *outer, REFIID iid, IRpcProxyBuffer **ppProxy, void **ppv)
{
    (void)This;
    if (!IsEqualIID(iid, &kIID_OrpcProbe1440)) return E_NOINTERFACE;
    ProbeProxyBuf *pb = (ProbeProxyBuf *)calloc(1, sizeof(*pb));
    if (!pb) return E_OUTOFMEMORY;
    pb->iface.lpVtbl = &g_pb_vtbl;
    pb->outer = outer;
    pb->refs = 1;
    if (outer) outer->lpVtbl->AddRef(outer);
    g_probe_itf.outer = outer;
    *ppProxy = &pb->iface;
    *ppv = &g_probe_itf;
    return S_OK;
}
static HRESULT WINAPI psf_create_stub(IPSFactoryBuffer *This, REFIID iid, IUnknown *u, IRpcStubBuffer **ppStub)
{
    (void)This; (void)iid; (void)u;
    if (ppStub) *ppStub = NULL;
    return E_NOTIMPL;
}
static IPSFactoryBufferVtbl g_psf_vtbl = { psf_qi, psf_ar, psf_rel, psf_create_proxy, psf_create_stub };
static ProbePSFactory g_psf = { { &g_psf_vtbl }, 1 };

typedef struct {
    IUnknown iface;
    LONG refs;
} OrpcCustomObj;
static HRESULT WINAPI oco_qi(IUnknown *This, REFIID iid, void **out)
{
    OrpcCustomObj *o = (OrpcCustomObj *)This;
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &kIID_OrpcProbe1440)) {
        InterlockedIncrement(&o->refs);
        *out = o;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI oco_ar(IUnknown *This) { return (ULONG)InterlockedIncrement(&((OrpcCustomObj *)This)->refs); }
static ULONG WINAPI oco_rel(IUnknown *This) { return (ULONG)InterlockedDecrement(&((OrpcCustomObj *)This)->refs); }
static IUnknownVtbl g_oco_vtbl = { oco_qi, oco_ar, oco_rel };

typedef struct {
    IStream *stm_stream;
    IStream *stm_custom;
    HANDLE done;
} MtaArg;

static DWORD WINAPI mta_orpc_thread(void *p)
{
    MtaArg *a = (MtaArg *)p;
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "MTA CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    /* 1. Standard ORPC proxy (ProxyMgr / ProxyItf / mgr_qi) */
    LARGE_INTEGER zero = { { 0, 0 } };
    IStream_Seek(a->stm_stream, zero, STREAM_SEEK_SET, NULL);
    /* First test import_itf fault-safe out-param on RO/NA */
    IUnknown *u = NULL;
    hr = CoUnmarshalInterface(a->stm_stream, &IID_IUnknown, (void **)&u);
    CHECK(hr == S_OK && u != NULL, "ORPC CoUnmarshalInterface(IUnknown) hr=0x%08lx", (unsigned long)hr);
    if (u) {
        /* mgr_qi: IID_IUnknown path (AddRef-before-poke + fault-safe) */
        check_qi_fault_safe("orpc ProxyMgr(IUnknown)", u, &IID_IUnknown);
        /* mgr_qi: remote QI -> IStream, then cached hit path */
        IUnknown *s1 = NULL;
        hr = u->lpVtbl->QueryInterface(u, &IID_IStream, (void **)&s1);
        CHECK(hr == S_OK && s1 != NULL, "orpc mgr_qi(IStream) hr=0x%08lx", (unsigned long)hr);
        if (s1) {
            check_qi_fault_safe("orpc ProxyMgr(cached IStream)", u, &IID_IStream);
            s1->lpVtbl->Release(s1);
        }
        u->lpVtbl->Release(u);
    }

    /* 2. Custom NDR proxy -> captures real orpc ClientChannel (IRpcChannelBuffer) */
    IStream_Seek(a->stm_custom, zero, STREAM_SEEK_SET, NULL);
    IUnknown *cu = NULL;
    hr = CoUnmarshalInterface(a->stm_custom, &kIID_OrpcProbe1440, (void **)&cu);
    CHECK(hr == S_OK && cu != NULL && g_captured_chan != NULL,
          "ORPC custom proxy unmarshal hr=0x%08lx cu=%p chan=%p", (unsigned long)hr, cu, g_captured_chan);
    if (g_captured_chan) {
        IRpcChannelBuffer *ch = g_captured_chan;
        /* ChannelBase::QueryInterface (AddRef-before-poke + 0-spill XMM6-15!) */
        check_qi_fault_safe("orpc ClientChannel", (IUnknown *)ch, &IID_IRpcChannelBuffer);

        /* ChannelBase::GetDestCtx multi-out-param non-clobber */
        DWORD ctx = 0x55667788u;
        void *pv = (void *)(uintptr_t)0x99AABBCCu;
        XMM_GUARD_BEGIN();
        CHECK(ch->lpVtbl->GetDestCtx(ch, &ctx, (void **)g_ro_page) == E_POINTER && ctx == 0x55667788u,
              "ClientChannel::GetDestCtx(RO pv) non-clobber ctx=0x%lx", (unsigned long)ctx);
        CHECK(ch->lpVtbl->GetDestCtx(ch, (DWORD *)g_na_page, &pv) == E_POINTER && pv == (void *)(uintptr_t)0x99AABBCCu,
              "ClientChannel::GetDestCtx(NA ctx) non-clobber pv=%p", pv);
        CHECK(ch->lpVtbl->GetDestCtx(ch, &ctx, &pv) == S_OK && ctx == 0 && pv == NULL,
              "ClientChannel::GetDestCtx(valid)");
        XMM_GUARD_END("ClientChannel::GetDestCtx");

        /* ChannelBase::GetBuffer / FreeBuffer fault safety */
        XMM_GUARD_BEGIN();
        CHECK(ch->lpVtbl->GetBuffer(ch, NULL, &kIID_OrpcProbe1440) == E_INVALIDARG, "GetBuffer(NULL)");
        CHECK(ch->lpVtbl->GetBuffer(ch, (RPCOLEMESSAGE *)g_ro_page, &kIID_OrpcProbe1440) == E_INVALIDARG, "GetBuffer(RO)");
        CHECK(ch->lpVtbl->FreeBuffer(ch, NULL) == E_INVALIDARG, "FreeBuffer(NULL)");
        CHECK(ch->lpVtbl->FreeBuffer(ch, (RPCOLEMESSAGE *)g_ro_page) == E_INVALIDARG, "FreeBuffer(RO)");
        XMM_GUARD_END("ClientChannel::Get/FreeBuffer(bad)");

        RPCOLEMESSAGE msg;
        memset(&msg, 0, sizeof(msg));
        msg.cbBuffer = 32;
        XMM_GUARD_BEGIN();
        hr = ch->lpVtbl->GetBuffer(ch, &msg, &kIID_OrpcProbe1440);
        XMM_GUARD_END("ClientChannel::GetBuffer(valid)");
        CHECK(hr == S_OK && msg.Buffer != NULL, "GetBuffer(valid) hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && msg.Buffer) {
            /* SendReceive with RO status -> E_POINTER before consuming buffer */
            CHECK(ch->lpVtbl->SendReceive(ch, &msg, (ULONG *)g_ro_page) == E_POINTER, "SendReceive(RO status)");
            CHECK(ch->lpVtbl->SendReceive(ch, (RPCOLEMESSAGE *)g_ro_page, NULL) == E_INVALIDARG, "SendReceive(RO msg)");
            XMM_GUARD_BEGIN();
            hr = ch->lpVtbl->FreeBuffer(ch, &msg);
            XMM_GUARD_END("ClientChannel::FreeBuffer(valid)");
            CHECK(hr == S_OK && msg.Buffer == NULL, "FreeBuffer(valid)");
        }

        g_captured_chan->lpVtbl->Release(g_captured_chan);
        g_captured_chan = NULL;
    }
    if (cu) cu->lpVtbl->Release(cu);

    CoUninitialize();
    SetEvent(a->done);
    return 0;
}

static void test_orpc(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "STA CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    DWORD reg_cookie = 0;
    hr = CoRegisterClassObject(&kCLSID_OrpcPS1440, (IUnknown *)&g_psf, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &reg_cookie);
    CHECK(hr == S_OK, "CoRegisterClassObject(PS) hr=0x%08lx", (unsigned long)hr);
    hr = CoRegisterPSClsid(&kIID_OrpcProbe1440, &kCLSID_OrpcPS1440);
    CHECK(hr == S_OK, "CoRegisterPSClsid hr=0x%08lx", (unsigned long)hr);

    OrpcObj obj = { { &g_orpc_obj_vtbl }, 1 };
    OrpcCustomObj cobj = { { &g_oco_vtbl }, 1 };
    IStream *s1 = NULL, *s2 = NULL;
    CHECK(CreateStreamOnHGlobal(NULL, TRUE, &s1) == S_OK, "CreateStream 1");
    CHECK(CreateStreamOnHGlobal(NULL, TRUE, &s2) == S_OK, "CreateStream 2");
    CHECK(CoMarshalInterface(s1, &IID_IUnknown, &obj.iface, MSHCTX_LOCAL, NULL, MSHLFLAGS_NORMAL) == S_OK, "CoMarshalInterface(stream)");
    CHECK(CoMarshalInterface(s2, &kIID_OrpcProbe1440, &cobj.iface, MSHCTX_LOCAL, NULL, MSHLFLAGS_NORMAL) == S_OK, "CoMarshalInterface(custom)");

    MtaArg arg = { s1, s2, CreateEventW(NULL, TRUE, FALSE, NULL) };
    HANDLE th = CreateThread(NULL, 0, mta_orpc_thread, &arg, 0, NULL);
    CHECK(th != NULL, "CreateThread MTA");
    if (th) {
        /* Pump STA messages while MTA worker performs ORPC QI calls into our STA! */
        for (;;) {
            DWORD w = MsgWaitForMultipleObjects(1, &arg.done, FALSE, 10000, QS_ALLINPUT);
            if (w == WAIT_OBJECT_0) break;
            if (w == WAIT_OBJECT_0 + 1) {
                MSG m;
                while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {
                    TranslateMessage(&m);
                    DispatchMessageW(&m);
                }
            } else {
                CHECK(0, "MTA ORPC worker timed out (w=%lu)", (unsigned long)w);
                break;
            }
        }
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
    }
    CloseHandle(arg.done);
    IStream_Release(s1);
    IStream_Release(s2);
    if (reg_cookie) CoRevokeClassObject(reg_cookie);
    CoUninitialize();
}

int main(void)
{
    g_ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    g_na_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_ro_page && g_na_page, "VirtualAlloc fault pages");
    if (!g_ro_page || !g_na_page) return 1;
    memset(g_ro_page, 0x5A, 4096);
    DWORD oldp = 0;
    CHECK(VirtualProtect(g_ro_page, 4096, PAGE_READONLY, &oldp), "VirtualProtect RO");

    test_comctl32();
    test_richedit();
    test_orpc();

    VirtualFree(g_ro_page, 0, MEM_RELEASE);
    VirtualFree(g_na_page, 0, MEM_RELEASE);

    if (g_fails == 0) {
        printf("TEST_H87_P3_COM17_1440 OK (%d checks)\n", g_checks);
        return 0;
    }
    fprintf(stderr, "TEST_H87_P3_COM17_1440 FAILED (%d/%d)\n", g_fails, g_checks);
    return 1;
}
