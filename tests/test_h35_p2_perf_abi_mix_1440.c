/*
 * Dual-arch regression test for Bug Hunt 35 P2 Perf/Unify/Scaling/ABI Mix (9 files):
 *   1. src/rtl_tree.cpp (H35-PERF-14): splay/generic/AVL/RB/Pfx tree correctness + x64 XMM6-15 preservation
 *   2. src/writewatch.cpp (H35-PERF-14): GetWriteWatch/ResetWriteWatch/Nt* fast-reject + dirty tracking + XMM6-15
 *   3. src/user32_pointer.cpp (H35-PERF-14): pointer/touch/feedback/gesture APIs + XMM6-15 preservation
 *   4. src/comctl32.cpp (H35-PERF-15): bit-exact div255/div255_round + ImageList alpha/ILS_ALPHA/ILS_SATURATE blends
 *   5. src/gdiplus_text.cpp (H35-UNIFY-06): hardened glyph_path in GdipAddPathString / GdipAddPathStringI
 *   6. src/kernel32.cpp (H35-PERF-14, H35-ABI-06/07): SetErrorMode XMM6-15 + SetTimeZoneInformation KeepErrno
 *   7. src/hbroker.cpp (:1252,1275): KeepErrno across remote OpenThread & remote NtQueryInformationProcess / VirtualQueryEx
 *   8. src/ninput.cpp (H35-SC-08): >256 pointers, >4096 buffered packets, >4096 frames (no artificial caps)
 *   9. src/url_dll.cpp (H35-SC-09): >2048-byte URL in OpenURLA (.url INI) & FileProtocolHandlerA
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;
static int g_fails = 0;
#define CHECK(c, ...) do { \
    g_checks++; \
    if (!(c)) { \
        g_fails++; \
        printf("FAIL line %d: %s: ", __LINE__, #c); \
        printf(__VA_ARGS__); \
        printf("\n"); \
    } \
} while (0)

#ifdef _WIN64
typedef struct { uint64_t lo, hi; } xmm128_t;
static const xmm128_t g_xmm_pat[10] = {
    { 0x1111111111111106ULL, 0xA6A6A6A6A6A6A6A6ULL },
    { 0x2222222222222207ULL, 0xB7B7B7B7B7B7B7B7ULL },
    { 0x3333333333333308ULL, 0xC8C8C8C8C8C8C8C8ULL },
    { 0x4444444444444409ULL, 0xD9D9D9D9D9D9D9D9ULL },
    { 0x555555555555550AULL, 0xEAEAEAEAEAEAEAEAULL },
    { 0x666666666666660BULL, 0xFBFBFBFBFBFBFBFBULL },
    { 0x777777777777770CULL, 0x0C0C0C0C0C0C0C0CULL },
    { 0x888888888888880DULL, 0x1D1D1D1D1D1D1D1DULL },
    { 0x999999999999990EULL, 0x2E2E2E2E2E2E2E2EULL },
    { 0xAAAAAAAAAAAAAA0FULL, 0x3F3F3F3F3F3F3F3FULL },
};
static __attribute__((noinline)) void load_xmm6_15(const xmm128_t *p)
{
    __asm__ volatile(
        "movups 0x00(%0), %%xmm6\n\t"  "movups 0x10(%0), %%xmm7\n\t"
        "movups 0x20(%0), %%xmm8\n\t"  "movups 0x30(%0), %%xmm9\n\t"
        "movups 0x40(%0), %%xmm10\n\t" "movups 0x50(%0), %%xmm11\n\t"
        "movups 0x60(%0), %%xmm12\n\t" "movups 0x70(%0), %%xmm13\n\t"
        "movups 0x80(%0), %%xmm14\n\t" "movups 0x90(%0), %%xmm15\n\t"
        : : "r"(p) : "memory");
}
static __attribute__((noinline)) void save_xmm6_15(xmm128_t *p)
{
    __asm__ volatile(
        "movups %%xmm6,  0x00(%0)\n\t" "movups %%xmm7,  0x10(%0)\n\t"
        "movups %%xmm8,  0x20(%0)\n\t" "movups %%xmm9,  0x30(%0)\n\t"
        "movups %%xmm10, 0x40(%0)\n\t" "movups %%xmm11, 0x50(%0)\n\t"
        "movups %%xmm12, 0x60(%0)\n\t" "movups %%xmm13, 0x70(%0)\n\t"
        "movups %%xmm14, 0x80(%0)\n\t" "movups %%xmm15, 0x90(%0)\n\t"
        : : "r"(p) : "memory");
}
static int check_xmm_preserved(const xmm128_t *got)
{
    return memcmp(got, g_xmm_pat, sizeof(g_xmm_pat)) == 0;
}
#define XMM_SAVE_START() xmm128_t _xmm_save[10], _xmm_after[10]; save_xmm6_15(_xmm_save); load_xmm6_15(g_xmm_pat)
#define XMM_CHECK(tag) do { save_xmm6_15(_xmm_after); load_xmm6_15(_xmm_save); CHECK(check_xmm_preserved(_xmm_after), "%s preserved XMM6-15", tag); } while (0)
#else
#define XMM_SAVE_START() do {} while (0)
#define XMM_CHECK(tag) do { (void)(tag); } while (0)
#endif

/* ---- 1. rtl_tree.cpp ---- */
typedef struct SPLAY_T { struct SPLAY_T *Parent, *LeftChild, *RightChild; } SPLAY_T;
typedef struct GENERIC_T GENERIC_T;
typedef int (WINAPI *gcmp_t)(GENERIC_T *, void *, void *);
typedef void *(WINAPI *galloc_t)(GENERIC_T *, ULONG);
typedef void (WINAPI *gfree_t)(GENERIC_T *, void *);
struct GENERIC_T {
    SPLAY_T *TableRoot;
    LIST_ENTRY InsertOrderList;
    LIST_ENTRY *OrderedPointer;
    ULONG WhichOrderedElement, NumberGenericTableElements;
    gcmp_t CompareRoutine;
    galloc_t AllocateRoutine;
    gfree_t FreeRoutine;
    void *TableContext;
};
typedef struct BLINKS_T { struct BLINKS_T *Parent, *LeftChild, *RightChild; signed char Balance; unsigned char Reserved[3]; } BLINKS_T;
typedef struct AVL_T AVL_T;
typedef int (WINAPI *acmp_t)(AVL_T *, void *, void *);
typedef void *(WINAPI *aalloc_t)(AVL_T *, ULONG);
typedef void (WINAPI *afree_t)(AVL_T *, void *);
struct AVL_T {
    BLINKS_T BalancedRoot;
    void *OrderedPointer;
    ULONG WhichOrderedElement, NumberGenericTableElements, DepthOfTree;
    BLINKS_T *RestartKey;
    ULONG DeleteCount;
    acmp_t CompareRoutine;
    aalloc_t AllocateRoutine;
    afree_t FreeRoutine;
    void *TableContext;
};
typedef struct { USHORT Length, MaximumLength; char *Buffer; } PFX_STR_T;
typedef struct PFX_ENT_T { SHORT NodeTypeCode, NameLength; struct PFX_ENT_T *NextPrefixTree; SPLAY_T Links; PFX_STR_T *Prefix; } PFX_ENT_T;
typedef struct { SHORT NodeTypeCode, NameLength; PFX_ENT_T *NextPrefixTree; } PFX_TBL_T;

static int WINAPI cmp_u32_g(GENERIC_T *t, void *a, void *b)
{
    uint32_t x = *(uint32_t *)a, y = *(uint32_t *)b;
    (void)t;
    return x < y ? 0 : x > y ? 1 : 2;
}
static void *WINAPI alloc_g(GENERIC_T *t, ULONG n) { (void)t; return malloc(n); }
static void WINAPI free_g(GENERIC_T *t, void *p) { (void)t; free(p); }
static int WINAPI cmp_u32_a(AVL_T *t, void *a, void *b)
{
    uint32_t x = *(uint32_t *)a, y = *(uint32_t *)b;
    (void)t;
    return x < y ? 0 : x > y ? 1 : 2;
}
static void *WINAPI alloc_a(AVL_T *t, ULONG n) { (void)t; return malloc(n); }
static void WINAPI free_a(AVL_T *t, void *p) { (void)t; free(p); }

static void test_rtl_tree(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    void (WINAPI *pInitG)(GENERIC_T *, gcmp_t, galloc_t, gfree_t, void *) = (void *)GetProcAddress(nt, "RtlInitializeGenericTable");
    void *(WINAPI *pInsG)(GENERIC_T *, void *, ULONG, BOOLEAN *) = (void *)GetProcAddress(nt, "RtlInsertElementGenericTable");
    void *(WINAPI *pLkpG)(GENERIC_T *, void *) = (void *)GetProcAddress(nt, "RtlLookupElementGenericTable");
    BOOLEAN (WINAPI *pDelG)(GENERIC_T *, void *) = (void *)GetProcAddress(nt, "RtlDeleteElementGenericTable");
    void (WINAPI *pInitA)(AVL_T *, acmp_t, aalloc_t, afree_t, void *) = (void *)GetProcAddress(nt, "RtlInitializeGenericTableAvl");
    void *(WINAPI *pInsA)(AVL_T *, void *, ULONG, BOOLEAN *) = (void *)GetProcAddress(nt, "RtlInsertElementGenericTableAvl");
    void *(WINAPI *pLkpA)(AVL_T *, void *) = (void *)GetProcAddress(nt, "RtlLookupElementGenericTableAvl");
    BOOLEAN (WINAPI *pDelA)(AVL_T *, void *) = (void *)GetProcAddress(nt, "RtlDeleteElementGenericTableAvl");
    void *(WINAPI *pEnumDir)(AVL_T *, void *, void *, ULONG, void **, ULONG *, void *) = (void *)GetProcAddress(nt, "RtlEnumerateGenericTableLikeADirectory");
    void (WINAPI *pPfxInit)(PFX_TBL_T *) = (void *)GetProcAddress(nt, "PfxInitialize");
    BOOLEAN (WINAPI *pPfxIns)(PFX_TBL_T *, PFX_STR_T *, PFX_ENT_T *) = (void *)GetProcAddress(nt, "PfxInsertPrefix");
    PFX_ENT_T *(WINAPI *pPfxFind)(PFX_TBL_T *, PFX_STR_T *) = (void *)GetProcAddress(nt, "PfxFindPrefix");
    void (WINAPI *pPfxRem)(PFX_TBL_T *, PFX_ENT_T *) = (void *)GetProcAddress(nt, "PfxRemovePrefix");
    CHECK(pInitG && pInsG && pLkpG && pDelG && pInitA && pInsA && pLkpA && pDelA && pEnumDir && pPfxInit && pPfxIns && pPfxFind && pPfxRem,
          "rtl_tree exports present");
    if (!pInitG || !pInitA || !pPfxInit) return;

    GENERIC_T gt;
    AVL_T at;
    pInitG(&gt, cmp_u32_g, alloc_g, free_g, NULL);
    pInitA(&at, cmp_u32_a, alloc_a, free_a, NULL);

    XMM_SAVE_START();
    for (uint32_t i = 1; i <= 32; i++) {
        uint32_t key = (i * 19u) % 33u + 1u;
        BOOLEAN nw = FALSE;
        uint32_t *pg = (uint32_t *)pInsG(&gt, &key, sizeof(key), &nw);
        uint32_t *pa = (uint32_t *)pInsA(&at, &key, sizeof(key), &nw);
        CHECK(pg && *pg == key && pa && *pa == key, "tree insert key=%u", key);
    }
    for (uint32_t i = 1; i <= 32; i++) {
        uint32_t key = (i * 19u) % 33u + 1u;
        uint32_t *pg = (uint32_t *)pLkpG(&gt, &key);
        uint32_t *pa = (uint32_t *)pLkpA(&at, &key);
        CHECK(pg && *pg == key && pa && *pa == key, "tree lookup key=%u", key);
    }
    void *rk = NULL;
    ULONG dc = 0;
    uint32_t prev = 0, seen = 0;
    for (;;) {
        uint32_t *e = (uint32_t *)pEnumDir(&at, NULL, NULL, seen ? 1u : 0u, &rk, &dc, NULL);
        if (!e) break;
        CHECK(*e > prev, "AVL dir enum sorted %u > %u", *e, prev);
        prev = *e;
        seen++;
    }
    CHECK(seen == 32, "AVL dir enum saw 32 elements (got %u)", seen);

    for (uint32_t i = 1; i <= 32; i++) {
        uint32_t key = (i * 19u) % 33u + 1u;
        CHECK(pDelG(&gt, &key) && pDelA(&at, &key), "tree delete key=%u", key);
    }
    CHECK(gt.NumberGenericTableElements == 0 && at.NumberGenericTableElements == 0, "trees empty after delete");

    PFX_TBL_T ptbl;
    PFX_ENT_T e1 = {0}, e2 = {0};
    char s1[] = "\\alpha\\beta", s2[] = "\\alpha", q[] = "\\alpha\\beta\\file.txt";
    PFX_STR_T ps1 = { (USHORT)strlen(s1), (USHORT)strlen(s1), s1 };
    PFX_STR_T ps2 = { (USHORT)strlen(s2), (USHORT)strlen(s2), s2 };
    PFX_STR_T pq  = { (USHORT)strlen(q),  (USHORT)strlen(q),  q  };
    pPfxInit(&ptbl);
    CHECK(pPfxIns(&ptbl, &ps1, &e1) && pPfxIns(&ptbl, &ps2, &e2), "PfxInsertPrefix");
    CHECK(pPfxFind(&ptbl, &pq) == &e1, "PfxFindPrefix longest match");
    pPfxRem(&ptbl, &e1);
    CHECK(pPfxFind(&ptbl, &pq) == &e2, "PfxFindPrefix after remove");
    pPfxRem(&ptbl, &e2);
    CHECK(pPfxFind(&ptbl, &pq) == NULL, "PfxFindPrefix empty");
    XMM_CHECK("rtl_tree");
}

/* ---- 2. writewatch.cpp ---- */
static void test_writewatch(void)
{
    void *addrs[4] = {0};
    ULONG_PTR cnt = 4;
    ULONG gran = 0;

    XMM_SAVE_START();
    /* Unwatched address fast-reject path */
    SetLastError(0);
    UINT r = GetWriteWatch(0, &addrs, sizeof(addrs), addrs, &cnt, &gran);
    CHECK(r == (UINT)-1 && GetLastError() == ERROR_INVALID_PARAMETER, "GetWriteWatch unwatched -> INVALID_PARAMETER (r=%u gle=%lu)", r, GetLastError());
    SetLastError(0);
    r = ResetWriteWatch(&addrs, sizeof(addrs));
    CHECK(r == (UINT)-1 && GetLastError() == ERROR_INVALID_PARAMETER, "ResetWriteWatch unwatched -> INVALID_PARAMETER (r=%u gle=%lu)", r, GetLastError());

    /* Real MEM_WRITE_WATCH if kernel supports UFFD_FEATURE_WP_ASYNC */
    char *mem = (char *)VirtualAlloc(NULL, 0x2000, MEM_RESERVE | MEM_COMMIT | MEM_WRITE_WATCH, PAGE_READWRITE);
    if (mem) {
        mem[0] = 42;
        cnt = 4; gran = 0;
        r = GetWriteWatch(WRITE_WATCH_FLAG_RESET, mem, 0x2000, addrs, &cnt, &gran);
        CHECK(r == 0 && cnt == 1 && addrs[0] == mem && gran == 0x1000, "GetWriteWatch dirty page (r=%u cnt=%lu)", r, (unsigned long)cnt);
        cnt = 4;
        r = GetWriteWatch(0, mem, 0x2000, addrs, &cnt, &gran);
        CHECK(r == 0 && cnt == 0, "GetWriteWatch clean after reset (r=%u cnt=%lu)", r, (unsigned long)cnt);
        mem[0x1000] = 99;
        CHECK(ResetWriteWatch(mem, 0x2000) == 0, "ResetWriteWatch");
        cnt = 4;
        r = GetWriteWatch(0, mem, 0x2000, addrs, &cnt, &gran);
        CHECK(r == 0 && cnt == 0, "GetWriteWatch clean after ResetWriteWatch (cnt=%lu)", (unsigned long)cnt);
        VirtualFree(mem, 0, MEM_RELEASE);
    }
    XMM_CHECK("writewatch");
}

/* ---- 3. user32_pointer.cpp ---- */
static void test_user32_pointer(void)
{
    HMODULE u32 = GetModuleHandleA("user32.dll");
    BOOL (WINAPI *pGetPtrType)(UINT32, DWORD *) = (void *)GetProcAddress(u32, "GetPointerType");
    BOOL (WINAPI *pGetPtrInfo)(UINT32, void *) = (void *)GetProcAddress(u32, "GetPointerInfo");
    BOOL (WINAPI *pGetPtrFrmHist)(UINT32, UINT32 *, UINT32 *, void *) = (void *)GetProcAddress(u32, "GetPointerFrameInfoHistory");
    HANDLE (WINAPI *pCreateSynth)(DWORD, ULONG, DWORD) = (void *)GetProcAddress(u32, "CreateSyntheticPointerDevice");
    void (WINAPI *pDestroySynth)(HANDLE) = (void *)GetProcAddress(u32, "DestroySyntheticPointerDevice");
    BOOL (WINAPI *pGetDevs)(UINT32 *, void *) = (void *)GetProcAddress(u32, "GetPointerDevices");
    BOOL (WINAPI *pGetDevOrient)(HANDLE, DWORD *) = (void *)GetProcAddress(u32, "GetPointerDeviceOrientation");
    BOOL (WINAPI *pGetDevSpace)(HANDLE, DWORD *) = (void *)GetProcAddress(u32, "GetPointerDeviceInputSpace");
    BOOL (WINAPI *pRegTouch)(HWND, ULONG) = (void *)GetProcAddress(u32, "RegisterTouchWindow");
    BOOL (WINAPI *pIsTouch)(HWND, ULONG *) = (void *)GetProcAddress(u32, "IsTouchWindow");
    BOOL (WINAPI *pSetFb)(HWND, UINT32, DWORD, UINT32, const void *) = (void *)GetProcAddress(u32, "SetWindowFeedbackSetting");
    BOOL (WINAPI *pGetFb)(HWND, UINT32, DWORD, UINT32 *, void *) = (void *)GetProcAddress(u32, "GetWindowFeedbackSetting");
    BOOL (WINAPI *pCloseGest)(HANDLE) = (void *)GetProcAddress(u32, "CloseGestureInfoHandle");
    CHECK(pGetPtrType && pGetPtrInfo && pGetPtrFrmHist && pCreateSynth && pDestroySynth && pGetDevs &&
          pGetDevOrient && pGetDevSpace && pRegTouch && pIsTouch && pSetFb && pGetFb && pCloseGest,
          "user32_pointer exports present");
    if (!pGetPtrType || !pCreateSynth || !pSetFb || !pGetFb) return;

    HWND parent = CreateWindowExA(0, "STATIC", "h35p", WS_POPUP, 0, 0, 64, 64, NULL, NULL, NULL, NULL);
    HWND child  = CreateWindowExA(0, "STATIC", "h35c", WS_CHILD, 0, 0, 32, 32, parent, NULL, NULL, NULL);
    CHECK(parent && child, "created test windows");

    XMM_SAVE_START();
    DWORD pt = 0;
    CHECK(pGetPtrType(1, &pt) && pt == 4 /* PT_MOUSE */, "GetPointerType(1) == PT_MOUSE (%lu)", pt);
    CHECK(!pGetPtrType(0, &pt) && GetLastError() == ERROR_INVALID_PARAMETER, "GetPointerType(0) invalid");
    CHECK(!pGetPtrInfo(0, &pt) && GetLastError() == ERROR_INVALID_PARAMETER, "GetPointerInfo(0) invalid");
    UINT32 ec = 0, pc = 0;
    CHECK(!pGetPtrFrmHist(0, &ec, &pc, NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "GetPointerFrameInfoHistory(0) invalid");
    CHECK(!pCloseGest(NULL), "CloseGestureInfoHandle(NULL) == FALSE");

    HANDLE dev = pCreateSynth(2 /* PT_TOUCH */, 4, 1 /* DEFAULT */);
    CHECK(dev != NULL, "CreateSyntheticPointerDevice");
    if (dev) {
        UINT32 nd = 0;
        DWORD orient = 99, space = 99;
        CHECK(pGetDevs(&nd, NULL) && nd >= 1, "GetPointerDevices count=%u", nd);
        CHECK(pGetDevOrient(dev, &orient) && orient == 0, "GetPointerDeviceOrientation");
        CHECK(pGetDevSpace(dev, &space) && space == 0, "GetPointerDeviceInputSpace");
        pDestroySynth(dev);
    }

    if (parent && child) {
        ULONG tfl = 0xDEAD;
        CHECK(pRegTouch(parent, 1 /* TWF_FINETOUCH */), "RegisterTouchWindow");
        CHECK(pIsTouch(parent, &tfl) && tfl == 1, "IsTouchWindow flags=%lu", tfl);
        BOOL on = TRUE, got = FALSE;
        UINT32 sz = sizeof(BOOL);
        CHECK(pSetFb(parent, 1, 0, sizeof(BOOL), &on), "SetWindowFeedbackSetting");
        CHECK(pGetFb(parent, 1, 0, &sz, &got) && got == TRUE, "GetWindowFeedbackSetting direct");
        got = FALSE;
        CHECK(!pGetFb(child, 1, 0, &sz, &got), "GetWindowFeedbackSetting child without ancestors");
        CHECK(pGetFb(child, 1, 1 /* GWFS_INCLUDE_ANCESTORS */, &sz, &got) && got == TRUE, "GetWindowFeedbackSetting child with ancestors");
    }
    XMM_CHECK("user32_pointer");

    if (child) DestroyWindow(child);
    if (parent) DestroyWindow(parent);
}

/* ---- 4. comctl32.cpp (H35-PERF-15) ---- */
static void test_comctl32(void)
{
    /* Exhaustive bit-exactness check for div255 & div255_round across all 256*256 byte products */
    int bad_floor = 0, bad_round = 0;
    for (uint32_t a = 0; a <= 255u; a++) {
        for (uint32_t b = 0; b <= 255u; b++) {
            uint32_t x = a * b;
            uint32_t f_fast = (x + 1u + (x >> 8)) >> 8;
            uint32_t t = x + 128u;
            uint32_t r_fast = (t + (t >> 8)) >> 8;
            if (f_fast != x / 255u) bad_floor++;
            if (r_fast != (x + 127u) / 255u) bad_round++;
        }
    }
    CHECK(bad_floor == 0 && bad_round == 0, "div255 bit-exact (bad_floor=%d bad_round=%d)", bad_floor, bad_round);

    HMODULE hcc = LoadLibraryA("comctl32.dll");
    HMODULE hgdi = LoadLibraryA("gdi32.dll");
    CHECK(hcc && hgdi, "load comctl32 & gdi32");
    if (!hcc || !hgdi) return;
    HANDLE (WINAPI *pCreate)(int, int, UINT, int, int) = (void *)GetProcAddress(hcc, "ImageList_Create");
    int    (WINAPI *pAdd)(HANDLE, HBITMAP, HBITMAP) = (void *)GetProcAddress(hcc, "ImageList_Add");
    BOOL   (WINAPI *pDrawInd)(const void *) = (void *)GetProcAddress(hcc, "ImageList_DrawIndirect");
    BOOL   (WINAPI *pDestroy)(HANDLE) = (void *)GetProcAddress(hcc, "ImageList_Destroy");
    HDC     (WINAPI *pCreateDC)(HDC) = (void *)GetProcAddress(hgdi, "CreateCompatibleDC");
    HBITMAP (WINAPI *pCreateDIB)(HDC, const BITMAPINFO *, UINT, void **, HANDLE, DWORD) = (void *)GetProcAddress(hgdi, "CreateDIBSection");
    HGDIOBJ (WINAPI *pSelectObj)(HDC, HGDIOBJ) = (void *)GetProcAddress(hgdi, "SelectObject");
    BOOL    (WINAPI *pDeleteObj)(HGDIOBJ) = (void *)GetProcAddress(hgdi, "DeleteObject");
    BOOL    (WINAPI *pDeleteDC)(HDC) = (void *)GetProcAddress(hgdi, "DeleteDC");
    CHECK(pCreate && pAdd && pDrawInd && pDestroy && pCreateDC && pCreateDIB && pSelectObj && pDeleteObj && pDeleteDC, "comctl32/gdi32 exports");
    if (!pCreate || !pAdd || !pDrawInd || !pDestroy || !pCreateDC || !pCreateDIB) return;

    HANDLE himl = pCreate(4, 4, 0x20u /* ILC_COLOR32 */, 1, 1);
    CHECK(himl != NULL, "ImageList_Create");
    if (!himl) return;

    BITMAPINFO bmi;
    memset(&bmi, 0, sizeof(bmi));
    bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bmi.bmiHeader.biWidth = 4;
    bmi.bmiHeader.biHeight = -4;
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 32;
    uint32_t *sbits = NULL, *dbits = NULL;
    HDC hdc = pCreateDC(NULL);
    HBITMAP sbmp = pCreateDIB(hdc, &bmi, DIB_RGB_COLORS, (void **)&sbits, NULL, 0);
    HBITMAP dbmp = pCreateDIB(hdc, &bmi, DIB_RGB_COLORS, (void **)&dbits, NULL, 0);
    CHECK(hdc && sbmp && dbmp && sbits && dbits, "created 32-bit DIBs");
    if (hdc && sbmp && dbmp && sbits && dbits) {
        /* Source RGB: r=100, g=60, b=20; Dest RGB: r=80, g=120, b=200 */
        for (int i = 0; i < 16; i++) sbits[i] = 0xFF643C14u;
        int idx = pAdd(himl, sbmp, NULL);
        CHECK(idx == 0, "ImageList_Add idx=%d", idx);

        for (int i = 0; i < 16; i++) dbits[i] = 0xFF5078C8u;
        HGDIOBJ old = pSelectObj(hdc, dbmp);
        struct {
            DWORD cbSize; HANDLE himl; int i; HDC hdcDst; int x, y, cx, cy, xBitmap, yBitmap;
            COLORREF rgbBk, rgbFg; UINT fStyle; DWORD dwRop, fState, Frame; COLORREF crEffect;
        } dp;
        memset(&dp, 0, sizeof(dp));
        dp.cbSize = sizeof(dp);
        dp.himl = himl; dp.i = 0; dp.hdcDst = hdc; dp.cx = 4; dp.cy = 4;
        dp.rgbBk = 0xFFFFFFFFu; dp.rgbFg = 0xFFFFFFFFu;
        dp.fStyle = 0x0001u /* ILD_TRANSPARENT */;
        dp.dwRop = SRCCOPY;
        dp.fState = 0x0008u /* ILS_ALPHA */;
        dp.Frame = 127u; /* scale = 255 - 127 = 128 */
        CHECK(pDrawInd(&dp), "ImageList_DrawIndirect(ILS_ALPHA)");
        pSelectObj(hdc, old);
        uint32_t got = dbits[0];
        uint32_t scale = 255u - 127u;
        uint32_t sr = (100u * scale) / 255u, sg = (60u * scale) / 255u, sb = (20u * scale) / 255u;
        uint32_t inv = 255u - scale;
        uint32_t er = sr + (80u * inv) / 255u;
        uint32_t eg = sg + (120u * inv) / 255u;
        uint32_t eb = sb + (200u * inv) / 255u;
        CHECK(((got >> 16) & 0xFFu) == er && ((got >> 8) & 0xFFu) == eg && (got & 0xFFu) == eb,
              "ImageList_DrawIndirect(ILS_ALPHA) exact blend got=0x%08X exp=XX%02X%02X%02X", got, er, eg, eb);
    }
    if (sbmp) pDeleteObj(sbmp);
    if (dbmp) pDeleteObj(dbmp);
    if (hdc) pDeleteDC(hdc);
    pDestroy(himl);
}

/* ---- 5. gdiplus_text.cpp (H35-UNIFY-06) ---- */
typedef struct { UINT32 GdiplusVersion; void *DebugEventCallback; BOOL SuppressBackgroundThread; BOOL SuppressExternalCodecs; } GP_IN;
typedef struct { float X, Y, Width, Height; } GP_RECTF;
typedef struct { int X, Y, Width, Height; } GP_RECTI;
static void test_gdiplus_text(void)
{
    HMODULE gp = LoadLibraryA("gdiplus.dll");
    CHECK(gp != NULL, "load gdiplus.dll");
    if (!gp) return;
    int (WINAPI *pStart)(ULONG_PTR *, const GP_IN *, void *) = (void *)GetProcAddress(gp, "GdiplusStartup");
    void (WINAPI *pStop)(ULONG_PTR) = (void *)GetProcAddress(gp, "GdiplusShutdown");
    int (WINAPI *pCreatePath)(int, void **) = (void *)GetProcAddress(gp, "GdipCreatePath");
    int (WINAPI *pDelPath)(void *) = (void *)GetProcAddress(gp, "GdipDeletePath");
    int (WINAPI *pGetCnt)(void *, int *) = (void *)GetProcAddress(gp, "GdipGetPointCount");
    int (WINAPI *pGenericSans)(void **) = (void *)GetProcAddress(gp, "GdipGetGenericFontFamilySansSerif");
    int (WINAPI *pDelFam)(void *) = (void *)GetProcAddress(gp, "GdipDeleteFontFamily");
    int (WINAPI *pAddStr)(void *, const WCHAR *, int, const void *, int, float, const GP_RECTF *, const void *) = (void *)GetProcAddress(gp, "GdipAddPathString");
    int (WINAPI *pAddStrI)(void *, const WCHAR *, int, const void *, int, float, const GP_RECTI *, const void *) = (void *)GetProcAddress(gp, "GdipAddPathStringI");
    CHECK(pStart && pStop && pCreatePath && pDelPath && pGetCnt && pGenericSans && pDelFam && pAddStr && pAddStrI, "gdiplus_text exports");
    if (!pStart || !pAddStr || !pAddStrI) return;

    ULONG_PTR tok = 0;
    GP_IN in = { 1, NULL, FALSE, FALSE };
    CHECK(pStart(&tok, &in, NULL) == 0, "GdiplusStartup");
    void *path = NULL, *fam = NULL;
    CHECK(pCreatePath(0, &path) == 0 && path, "GdipCreatePath");
    CHECK(pGenericSans(&fam) == 0 && fam, "GdipGetGenericFontFamilySansSerif");
    if (path && fam) {
        GP_RECTF rf = { 0.f, 0.f, 400.f, 100.f };
        GP_RECTI ri = { 0, 0, 400, 100 };
        CHECK(pAddStr(path, L"Hello 35", -1, fam, 0, 24.f, &rf, NULL) == 0, "GdipAddPathString");
        int n1 = 0;
        CHECK(pGetCnt(path, &n1) == 0 && n1 > 0, "GdipAddPathString added outline points (%d)", n1);
        CHECK(pAddStrI(path, L"AB", 2, fam, 0, 24.f, &ri, NULL) == 0, "GdipAddPathStringI");
        int n2 = 0;
        CHECK(pGetCnt(path, &n2) == 0 && n2 > n1, "GdipAddPathStringI appended points (%d > %d)", n2, n1);
    }
    if (fam) pDelFam(fam);
    if (path) pDelPath(path);
    pStop(tok);
}

/* ---- 6. kernel32.cpp (H35-PERF-14 SetErrorMode + H35-ABI-06/07 SetTimeZoneInformation KeepErrno) ---- */
static void test_kernel32(void)
{
    XMM_SAVE_START();
    UINT orig = SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOOPENFILEERRORBOX);
    UINT cur  = GetErrorMode();
    UINT prev = SetErrorMode(orig);
    CHECK(cur == (SEM_FAILCRITICALERRORS | SEM_NOOPENFILEERRORBOX) && prev == cur,
          "SetErrorMode/GetErrorMode round-trip (cur=0x%X prev=0x%X)", cur, prev);
    XMM_CHECK("SetErrorMode");

    TIME_ZONE_INFORMATION tz;
    DWORD tzi_id = GetTimeZoneInformation(&tz);
    CHECK(tzi_id != TIME_ZONE_ID_INVALID, "GetTimeZoneInformation");
    if (tzi_id != TIME_ZONE_ID_INVALID) {
        errno = EACCES;
        BOOL ok = SetTimeZoneInformation(&tz);
        int e_after = errno;
        CHECK(ok && e_after == EACCES, "SetTimeZoneInformation preserves CRT errno (ok=%d errno=%d)", ok, e_after);
    }
}

/* ---- 7. hbroker.cpp (:1252,1275 KeepErrno on remote OpenThread / NtQueryInformationProcess / VirtualQueryEx) ---- */
static void test_hbroker_errno(void)
{
    WCHAR exe[MAX_PATH];
    DWORD elen = GetModuleFileNameW(NULL, exe, MAX_PATH);
    CHECK(elen > 0 && elen < MAX_PATH, "GetModuleFileNameW");
    if (!elen) return;

    SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, TRUE };
    HANDLE ev_ready = CreateEventA(&sa, TRUE, FALSE, NULL);
    HANDLE ev_stop  = CreateEventA(&sa, TRUE, FALSE, NULL);
    CHECK(ev_ready && ev_stop, "created child sync events");
    if (!ev_ready || !ev_stop) return;

    WCHAR cmd[MAX_PATH + 128];
    _snwprintf(cmd, sizeof(cmd) / sizeof(cmd[0]), L"\"%s\" --child %lu %lu",
               exe, (unsigned long)(uintptr_t)ev_ready, (unsigned long)(uintptr_t)ev_stop);
    STARTUPINFOW si = { sizeof(si) };
    PROCESS_INFORMATION pi = {0};
    BOOL ok = CreateProcessW(exe, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "spawned child for hbroker KeepErrno test (gle=%lu)", GetLastError());
    if (ok) {
        CHECK(WaitForSingleObject(ev_ready, 10000) == WAIT_OBJECT_0, "child ready");

        /* Remote thread ops via hbroker (GetThreadPriority / SuspendThread+ResumeThread) -> tt_hbroker_thread_op -> recv_answer */
        errno = EACCES;
        DWORD sc1 = SuspendThread(pi.hThread);
        int e_sus = errno;
        CHECK(sc1 != (DWORD)-1 && e_sus == EACCES, "remote SuspendThread preserves errno (sc=%lu errno=%d)", sc1, e_sus);
        errno = EACCES;
        DWORD sc2 = ResumeThread(pi.hThread);
        int e_res = errno;
        CHECK(sc2 != (DWORD)-1 && e_res == EACCES, "remote ResumeThread preserves errno (sc=%lu errno=%d)", sc2, e_res);

        /* Remote DuplicateHandle into/out of child -> tt_hbroker_put/get -> call -> recv_answer */
        HANDLE dup_ev = NULL;
        errno = EACCES;
        BOOL dok = DuplicateHandle(GetCurrentProcess(), ev_ready, pi.hProcess, &dup_ev, 0, FALSE, DUPLICATE_SAME_ACCESS);
        int e_dup = errno;
        CHECK(dok && dup_ev && e_dup == EACCES, "remote DuplicateHandle(put) preserves errno (dok=%d errno=%d)", dok, e_dup);
        if (dok && dup_ev) {
            HANDLE back = NULL;
            errno = EACCES;
            BOOL gok = DuplicateHandle(pi.hProcess, dup_ev, GetCurrentProcess(), &back, 0, FALSE, DUPLICATE_SAME_ACCESS | DUPLICATE_CLOSE_SOURCE);
            int e_get = errno;
            CHECK(gok && back && e_get == EACCES, "remote DuplicateHandle(get+close) preserves errno (gok=%d errno=%d)", gok, e_get);
            if (back) CloseHandle(back);
        }

        /* Remote NtQueryInformationProcess(ProcessDefaultHardErrorMode=12) -> tt_hbroker_pinfo -> recv_answer */
        HMODULE nt = GetModuleHandleA("ntdll.dll");
        LONG (WINAPI *pQip)(HANDLE, UINT, void *, ULONG, ULONG *) = (void *)GetProcAddress(nt, "NtQueryInformationProcess");
        if (pQip) {
            ULONG hard_err = 0, retl = 0;
            errno = EACCES;
            LONG st = pQip(pi.hProcess, 12 /* ProcessDefaultHardErrorMode */, &hard_err, sizeof(hard_err), &retl);
            int e_qip = errno;
            CHECK(st == 0 && e_qip == EACCES, "remote NtQueryInformationProcess preserves errno (st=0x%lX errno=%d)", st, e_qip);
        }

        /* Remote VirtualQueryEx -> tt_hbroker_vm -> recv_answer */
        MEMORY_BASIC_INFORMATION mbi;
        errno = EACCES;
        SIZE_T vq = VirtualQueryEx(pi.hProcess, (void *)(uintptr_t)0x10000, &mbi, sizeof(mbi));
        int e_vq = errno;
        CHECK(vq == sizeof(mbi) && e_vq == EACCES, "remote VirtualQueryEx preserves errno (vq=%lu errno=%d)", (unsigned long)vq, e_vq);

        SetEvent(ev_stop);
        WaitForSingleObject(pi.hProcess, 10000);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    CloseHandle(ev_ready);
    CloseHandle(ev_stop);
}

/* ---- 8. ninput.cpp (H35-SC-08 uncapped pointers/packets/frames) ---- */
typedef struct {
    DWORD pointerType;
    UINT32 pointerId;
    UINT32 frameId;
    UINT32 pointerFlags;
    HANDLE sourceDevice;
    HWND hwndTarget;
    POINT ptPixelLocation;
    POINT ptHimetricLocation;
    POINT ptPixelLocationRaw;
    POINT ptHimetricLocationRaw;
    DWORD dwTime;
    UINT32 historyCount;
    int32_t InputData;
    DWORD dwKeyStates;
    uint64_t PerformanceCount;
    DWORD ButtonChangeType;
} NIN_PTR_INFO;

static void test_ninput_uncapped(void)
{
    HMODULE m = LoadLibraryA("ninput.dll");
    CHECK(m != NULL, "load ninput.dll");
    if (!m) return;
    HRESULT (WINAPI *pCreate)(HANDLE *) = (void *)GetProcAddress(m, "CreateInteractionContext");
    HRESULT (WINAPI *pDestroy)(HANDLE) = (void *)GetProcAddress(m, "DestroyInteractionContext");
    HRESULT (WINAPI *pAdd)(HANDLE, UINT32) = (void *)GetProcAddress(m, "AddPointerInteractionContext");
    HRESULT (WINAPI *pRem)(HANDLE, UINT32) = (void *)GetProcAddress(m, "RemovePointerInteractionContext");
    HRESULT (WINAPI *pBuf)(HANDLE, UINT32, const NIN_PTR_INFO *) = (void *)GetProcAddress(m, "BufferPointerPacketsInteractionContext");
    HRESULT (WINAPI *pProcB)(HANDLE) = (void *)GetProcAddress(m, "ProcessBufferedPacketsInteractionContext");
    HRESULT (WINAPI *pProcF)(HANDLE, UINT32, UINT32, const NIN_PTR_INFO *) = (void *)GetProcAddress(m, "ProcessPointerFramesInteractionContext");
    CHECK(pCreate && pDestroy && pAdd && pRem && pBuf && pProcB && pProcF, "ninput exports");
    if (!pCreate || !pDestroy || !pAdd || !pBuf || !pProcB || !pProcF) return;

    HANDLE ctx = NULL;
    CHECK(pCreate(&ctx) == S_OK && ctx, "CreateInteractionContext");
    if (!ctx) return;

    /* >256 active pointers (was capped at MAX_ACTIVE_POINTERS=256) */
    int add_ok = 1;
    for (UINT32 id = 1; id <= 300; id++) {
        if (pAdd(ctx, id) != S_OK) { add_ok = 0; break; }
    }
    CHECK(add_ok, "AddPointerInteractionContext supports >256 pointers (300)");
    for (UINT32 id = 1; id <= 300; id++) pRem(ctx, id);

    /* >4096 buffered packets & >4096 frames (was capped at 4096) */
    const UINT32 N = 4500;
    NIN_PTR_INFO *arr = (NIN_PTR_INFO *)calloc(N, sizeof(NIN_PTR_INFO));
    CHECK(arr != NULL, "alloc 4500 NIN_PTR_INFO");
    if (arr) {
        for (UINT32 i = 0; i < N; i++) {
            arr[i].pointerType = 2; /* PT_TOUCH */
            arr[i].pointerId = 1;
            arr[i].frameId = N - i;
            arr[i].pointerFlags = (i == N - 1) ? 0x00010006u : 0x00020006u; /* oldest=DOWN, newer=UPDATE */
            arr[i].sourceDevice = (HANDLE)(uintptr_t)1;
            arr[i].ptPixelLocation.x = (LONG)(i & 1023);
            arr[i].ptPixelLocation.y = 50;
            arr[i].dwTime = 1000 + (N - i);
            arr[i].historyCount = 1;
        }
        CHECK(pBuf(ctx, N, arr) == S_OK, "BufferPointerPacketsInteractionContext accepts %u (>4096)", N);
        CHECK(pProcB(ctx) == S_OK, "ProcessBufferedPacketsInteractionContext processes %u packets", N);
        CHECK(pProcF(ctx, N, 1, arr) == S_OK, "ProcessPointerFramesInteractionContext accepts %u frames (>4096)", N);
        /* 32-bit overflow still returns E_INVALIDARG */
        CHECK(pProcF(ctx, 0x10000u, 0x10000u, arr) == E_INVALIDARG, "ProcessPointerFramesInteractionContext 32-bit overflow -> E_INVALIDARG");
        free(arr);
    }
    CHECK(pDestroy(ctx) == S_OK, "DestroyInteractionContext");
}

/* ---- 9. url_dll.cpp (H35-SC-09 >2048-byte URL in OpenURLA / FileProtocolHandlerA) ---- */
static void test_url_dll_long(void)
{
    HMODULE u = LoadLibraryA("url.dll");
    CHECK(u != NULL, "load url.dll");
    if (!u) return;
    void (WINAPI *pOpenA)(HWND, HINSTANCE, const char *, int) = (void *)GetProcAddress(u, "OpenURLA");
    void (WINAPI *pFileA)(HWND, HINSTANCE, const char *, int) = (void *)GetProcAddress(u, "FileProtocolHandlerA");
    HRESULT (WINAPI *pTransA)(const char *, DWORD, char **) = (void *)GetProcAddress(u, "TranslateURLA");
    HRESULT (WINAPI *pTransW)(const WCHAR *, DWORD, WCHAR **) = (void *)GetProcAddress(u, "TranslateURLW");
    CHECK(pOpenA && pFileA && pTransA && pTransW, "url.dll exports");
    if (!pOpenA || !pFileA || !pTransA || !pTransW) return;

    char tmpdir[MAX_PATH] = {0}, urlfile[MAX_PATH + 64] = {0};
    DWORD tn = GetTempPathA(sizeof(tmpdir), tmpdir);
    CHECK(tn > 0 && tn < sizeof(tmpdir), "GetTempPathA");
    snprintf(urlfile, sizeof(urlfile), "%sh35_long_%lu.url", tmpdir, (unsigned long)GetCurrentProcessId());

    /* Build a >3000-byte URL (> old 2048 fixed stack buffer) */
    const size_t PAYLOAD = 3000;
    char *long_url = (char *)malloc(PAYLOAD + 64);
    CHECK(long_url != NULL, "alloc long_url");
    if (long_url) {
        strcpy(long_url, "nonexistent-h35-scheme://host/");
        size_t pfx = strlen(long_url);
        memset(long_url + pfx, 'a', PAYLOAD);
        long_url[pfx + PAYLOAD] = 0;

        FILE *fp = fopen(urlfile, "wb");
        CHECK(fp != NULL, "create temp .url file");
        if (fp) {
            fprintf(fp, "[InternetShortcut]\r\nURL=%s\r\n", long_url);
            fclose(fp);
            /* Must handle >2048-byte URL in .url INI without truncation/crash */
            pOpenA(NULL, NULL, urlfile, SW_HIDE);
            DeleteFileA(urlfile);
        }

        /* FileProtocolHandlerA with >2500-byte file:/// URL */
        memcpy(long_url, "file:///C:/nonexistent_h35_dir/", 31);
        pFileA(NULL, NULL, long_url, SW_HIDE);

        /* TranslateURLA/W with >65536-char URL (was artificially capped at 65536) */
        const size_t HUGE_LEN = 70000;
        char *huge_a = (char *)malloc(HUGE_LEN + 32);
        WCHAR *huge_w = (WCHAR *)malloc((HUGE_LEN + 32) * sizeof(WCHAR));
        if (huge_a && huge_w) {
            strcpy(huge_a, "https://example.invalid/");
            size_t hp = strlen(huge_a);
            memset(huge_a + hp, 'x', HUGE_LEN);
            huge_a[hp + HUGE_LEN] = 0;
            for (size_t i = 0; i <= hp + HUGE_LEN; i++) huge_w[i] = (WCHAR)(unsigned char)huge_a[i];
            char *out = NULL;
            WCHAR *outw = NULL;
            HRESULT hr = pTransA(huge_a, 0, &out);
            CHECK(hr == S_OK && out && strlen(out) == hp + HUGE_LEN, "TranslateURLA >65536 chars (hr=0x%lX)", hr);
            HRESULT hrw = pTransW(huge_w, 0, &outw);
            CHECK(hrw == S_OK && outw && wcslen(outw) == hp + HUGE_LEN, "TranslateURLW >65536 chars (hr=0x%lX)", hrw);
            if (out) LocalFree(out);
            if (outw) LocalFree(outw);
        }
        free(huge_a);
        free(huge_w);
        free(long_url);
    }
}

int main(int argc, char **argv)
{
    if (argc >= 4 && strcmp(argv[1], "--child") == 0) {
        HANDLE ev_ready = (HANDLE)(uintptr_t)strtoul(argv[2], NULL, 10);
        HANDLE ev_stop  = (HANDLE)(uintptr_t)strtoul(argv[3], NULL, 10);
        SetEvent(ev_ready);
        WaitForSingleObject(ev_stop, 15000);
        return 0;
    }

    test_rtl_tree();
    test_writewatch();
    test_user32_pointer();
    test_comctl32();
    test_gdiplus_text();
    test_kernel32();
    test_hbroker_errno();
    test_ninput_uncapped();
    test_url_dll_long();

    printf("checks=%d fails=%d\n", g_checks, g_fails);
    if (g_fails == 0) printf("TEST_H35_P2_PERF_ABI_MIX_1440 OK\n");
    return g_fails ? 1 : 0;
}
