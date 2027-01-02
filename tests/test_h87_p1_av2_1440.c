/*
 * Focused dual-arch regression test for Bug Hunt 87 Domain 2 P1/P2 + H87-DLK-11:
 *   - H87-AV-04: < 2 GiB guest staging for callback/COM out-params (advapi32_ext, avifil32,
 *     d2d1_effect, d3drm, dwmapi_ext, amd_gpu, amd_ags).
 *   - H87-DLK-11: avifil32 CompressedStreamImpl release-before-delete SEH unwind (DllCanUnloadNow).
 *   - H87-AV-07: updown UDM_SETACCEL/GETACCEL, toolbar CreateMappedBitmap, eat_grouped_sat
 *     (sechost/shdocvw fault-safe out-params + non-clobber), p3_kernel_sat WinStationEnumerateW/A
 *     & IndexedW/A & WinStationGetAllProcesses (live PEB_SessionId canary + unwritable out-ptr),
 *     win32u_ext NtUserModifyUserStartupInfoFlags (fault-safe peek/poke).
 *   - H87-AV-08 / H87-AV-09: artificial cap removals (>4096 updown/toolbar/dplay/dmusic/gdi_ext/
 *     cursoricon, >8192 crypto/cryptxml, >32768 GetProcAddress symbol name).
 *   - x86_64 XMM6-15 callee-saved preservation across target WINAPI/COM calls.
 */
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#define CINTERFACE
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <commctrl.h>
#include <objbase.h>
#include <wincrypt.h>
#include <setjmp.h>
#include <stddef.h>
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
        fprintf(stderr, "FAIL [%s:%d]: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        fflush(stderr); \
    } \
} while (0)

static BYTE *g_na = NULL;
static BYTE *g_ro = NULL;

static int ptr_is_guest_ok(const void *p)
{
    if (!p) return 0;
#if !defined(_WIN64)
    if ((uintptr_t)p >= 0x80000000u) return 0;
#endif
    return 1;
}

/* ---- SEH unwind helper (VEH + longjmp) ---- */
#define H87_EXC_CODE 0xE0008711u
static jmp_buf g_seh_jb;
static volatile LONG g_seh_armed = 0;
static DWORD g_seh_tid = 0;

static LONG CALLBACK h87_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != H87_EXC_CODE)
        return EXCEPTION_CONTINUE_SEARCH;
    if (GetCurrentThreadId() != g_seh_tid || !InterlockedCompareExchange(&g_seh_armed, 0, 0))
        return EXCEPTION_CONTINUE_SEARCH;
    InterlockedExchange(&g_seh_armed, 0);
    longjmp(g_seh_jb, 1);
}

#define RUN_EXPECT_UNWIND(stmt, tag) do { \
    PVOID _vh = AddVectoredExceptionHandler(1, h87_veh); \
    g_seh_tid = GetCurrentThreadId(); \
    volatile int _caught = 0; \
    if (setjmp(g_seh_jb) == 0) { \
        InterlockedExchange(&g_seh_armed, 1); \
        stmt; \
        InterlockedExchange(&g_seh_armed, 0); \
    } else { \
        _caught = 1; \
    } \
    RemoveVectoredExceptionHandler(_vh); \
    CHECK(_caught == 1, "%s: expected SEH unwind", tag); \
} while (0)

/* ---- x86_64 XMM6-15 callee-saved preservation helper ---- */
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
#define XMM_GUARD_BEGIN() { xmm128_t _xmm_s[10]; load_xmm_canary(_xmm_s)
#define XMM_GUARD_END(tag) CHECK(check_and_restore_xmm(_xmm_s), "XMM6-15 clobbered in %s", tag); }
#else
#define XMM_GUARD_BEGIN() {
#define XMM_GUARD_END(tag) }
#endif

static uint8_t *get_peb(void)
{
#if defined(_WIN64)
    uint8_t *peb = NULL;
    __asm__ volatile("movq %%gs:0x60, %0" : "=r"(peb));
    return peb;
#else
    uint8_t *peb = NULL;
    __asm__ volatile("movl %%fs:0x30, %0" : "=r"(peb));
    return peb;
#endif
}

/* ---------------- 1. UpDown (H87-AV-07 + H87-AV-08 + H87-AV-09) ---------------- */
static void test_updown(void)
{
    INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_UPDOWN_CLASS | ICC_BAR_CLASSES };
    InitCommonControlsEx(&icc);
    HWND hw = CreateWindowExW(0, L"msctls_updown32", NULL, WS_POPUP, 0, 0, 20, 40, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(hw != NULL, "CreateWindowExW msctls_updown32");
    if (!hw) return;

    const int N = 5000;
    UDACCEL *arr = (UDACCEL *)calloc((size_t)N, sizeof(UDACCEL));
    UDACCEL *out = (UDACCEL *)calloc((size_t)N, sizeof(UDACCEL));
    CHECK(arr && out, "alloc udaccel");
    if (arr && out) {
        for (int i = 0; i < N; i++) {
            arr[i].nSec = (UINT)i;
            arr[i].nInc = (UINT)(i * 3 + 1);
        }
        XMM_GUARD_BEGIN();
        LRESULT set_ok = SendMessageW(hw, UDM_SETACCEL, (WPARAM)N, (LPARAM)arr);
        CHECK(set_ok == TRUE, "UDM_SETACCEL >4096 (%d) returned %Id", N, (intptr_t)set_ok);
        LRESULT got = SendMessageW(hw, UDM_GETACCEL, (WPARAM)N, (LPARAM)out);
        CHECK(got == N, "UDM_GETACCEL returned %Id (expected %d)", (intptr_t)got, N);
        CHECK(out[0].nSec == 0 && out[0].nInc == 1 && out[N - 1].nSec == (UINT)(N - 1) && out[N - 1].nInc == (UINT)((N - 1) * 3 + 1),
              "UDM_GETACCEL data mismatch");
        CHECK(SendMessageW(hw, UDM_SETACCEL, 8, (LPARAM)g_na) == FALSE, "UDM_SETACCEL NA must fail");
        CHECK(SendMessageW(hw, UDM_GETACCEL, 8, (LPARAM)g_ro) == N, "UDM_GETACCEL RO must not crash");
        SendMessageW(hw, UDM_GETRANGE32, (WPARAM)g_ro, (LPARAM)g_ro);
        XMM_GUARD_END("updown");
    }
    free(arr);
    free(out);
    DestroyWindow(hw);
}

/* ---------------- 2. Toolbar CreateMappedBitmap (H87-AV-07 + H87-AV-09) ---------------- */
static void test_toolbar(void)
{
    HMODULE cc = LoadLibraryA("comctl32.dll");
    CHECK(cc != NULL, "load comctl32.dll");
    if (!cc) return;
    typedef HBITMAP (WINAPI *cmb_t)(HINSTANCE, INT_PTR, UINT, LPCOLORMAP, int);
    cmb_t pCmb = (cmb_t)GetProcAddress(cc, "CreateMappedBitmap");
    CHECK(pCmb != NULL, "GetProcAddress CreateMappedBitmap");
    if (!pCmb) return;

    const int N = 5000;
    COLORMAP *cm = (COLORMAP *)calloc((size_t)N, sizeof(COLORMAP));
    CHECK(cm != NULL, "alloc colormap");
    if (cm) {
        for (int i = 0; i < N; i++) {
            cm[i].from = (COLORREF)(0x010101u + (UINT)i);
            cm[i].to = (COLORREF)(0x020202u + (UINT)i);
        }
        cm[N - 1].from = 0x000000u;
        cm[N - 1].to = 0x112233u;
        XMM_GUARD_BEGIN();
        /* OBM_CHECK = 32760, standard OEM bitmap */
        HBITMAP hbmp = pCmb(NULL, 32760, 0, cm, N);
        CHECK(hbmp != NULL, "CreateMappedBitmap with %d maps (>4096) failed", N);
        if (hbmp) DeleteObject(hbmp);
        CHECK(pCmb(NULL, 32760, 0, (LPCOLORMAP)g_na, 16) == NULL, "CreateMappedBitmap NA map must fail");
        XMM_GUARD_END("toolbar");
    }
    free(cm);
}

/* ---------------- 3. p3_kernel_sat winsta (H87-AV-07 + PEB_SessionId canary) ---------------- */
typedef struct {
    DWORD SessionId;
    WCHAR WinStationName[33];
    DWORD State;
} TEST_SESSIONIDW;
typedef struct {
    DWORD SessionId;
    char WinStationName[33];
    DWORD State;
} TEST_SESSIONIDA;

static void test_winsta(void)
{
    HMODULE ws = LoadLibraryA("winsta.dll");
    CHECK(ws != NULL, "load winsta.dll");
    if (!ws) return;
    typedef BOOLEAN (WINAPI *enumw_t)(HANDLE, TEST_SESSIONIDW **, DWORD *);
    typedef BOOLEAN (WINAPI *enuma_t)(HANDLE, TEST_SESSIONIDA **, DWORD *);
    typedef BOOLEAN (WINAPI *eidxw_t)(HANDLE, DWORD *, TEST_SESSIONIDW *, DWORD *, DWORD *);
    typedef BOOLEAN (WINAPI *eidxa_t)(HANDLE, DWORD *, TEST_SESSIONIDA *, DWORD *, DWORD *);
    typedef BOOLEAN (WINAPI *allp_t)(HANDLE, ULONG, ULONG *, void **);
    typedef BOOLEAN (WINAPI *free_t)(void *);

    enumw_t pEnumW = (enumw_t)GetProcAddress(ws, "WinStationEnumerateW");
    enuma_t pEnumA = (enuma_t)GetProcAddress(ws, "WinStationEnumerateA");
    eidxw_t pIdxW = (eidxw_t)GetProcAddress(ws, "WinStationEnumerate_IndexedW");
    eidxa_t pIdxA = (eidxa_t)GetProcAddress(ws, "WinStationEnumerate_IndexedA");
    allp_t pAllP = (allp_t)GetProcAddress(ws, "WinStationGetAllProcesses");
    free_t pFree = (free_t)GetProcAddress(ws, "WinStationFreeMemory");
    CHECK(pEnumW && pEnumA && pIdxW && pIdxA && pAllP && pFree, "winsta exports");
    if (!pEnumW || !pEnumA || !pIdxW || !pIdxA || !pAllP || !pFree) return;

    uint8_t *peb = get_peb();
    const size_t sid_off = (sizeof(void *) == 8) ? 0x2C0u : 0x1D4u;
    DWORD *peb_sid = (DWORD *)(peb + sid_off);
    DWORD saved_sid = *peb_sid;
    const DWORD canary = 0x1337u;
    *peb_sid = canary;

    XMM_GUARD_BEGIN();
    TEST_SESSIONIDW *sw = NULL;
    DWORD cnt = 0;
    CHECK(pEnumW(NULL, &sw, &cnt) == TRUE && cnt == 1 && sw && sw[0].SessionId == canary,
          "WinStationEnumerateW SessionId=%lu expected %lu", sw ? (unsigned long)sw[0].SessionId : 0UL, (unsigned long)canary);
    if (sw) pFree(sw);

    TEST_SESSIONIDA *sa = NULL;
    cnt = 0;
    CHECK(pEnumA(NULL, &sa, &cnt) == TRUE && cnt == 1 && sa && sa[0].SessionId == canary,
          "WinStationEnumerateA SessionId=%lu expected %lu", sa ? (unsigned long)sa[0].SessionId : 0UL, (unsigned long)canary);
    if (sa) pFree(sa);

    TEST_SESSIONIDW idx_w;
    DWORD entries = 0, bc = sizeof(idx_w), idx = 0;
    memset(&idx_w, 0, sizeof(idx_w));
    CHECK(pIdxW(NULL, &entries, &idx_w, &bc, &idx) == TRUE && entries == 1 && idx_w.SessionId == canary,
          "WinStationEnumerate_IndexedW SessionId=%lu", (unsigned long)idx_w.SessionId);

    TEST_SESSIONIDA idx_a;
    entries = 0; bc = sizeof(idx_a); idx = 0;
    memset(&idx_a, 0, sizeof(idx_a));
    CHECK(pIdxA(NULL, &entries, &idx_a, &bc, &idx) == TRUE && entries == 1 && idx_a.SessionId == canary,
          "WinStationEnumerate_IndexedA SessionId=%lu", (unsigned long)idx_a.SessionId);

    /* Unwritable out-pointers: must fail cleanly without crashing or leaking */
    CHECK(pEnumW(NULL, (TEST_SESSIONIDW **)g_ro, &cnt) == FALSE && GetLastError() == ERROR_INVALID_PARAMETER,
          "WinStationEnumerateW RO ppSessionIds");
    CHECK(pEnumW(NULL, &sw, (DWORD *)g_ro) == FALSE && GetLastError() == ERROR_INVALID_PARAMETER,
          "WinStationEnumerateW RO pCount");
    CHECK(pEnumA(NULL, (TEST_SESSIONIDA **)g_na, &cnt) == FALSE, "WinStationEnumerateA NA");
    idx = 0; bc = sizeof(idx_w);
    CHECK(pIdxW(NULL, &entries, (TEST_SESSIONIDW *)g_ro, &bc, &idx) == FALSE, "WinStationEnumerate_IndexedW RO buf");
    idx = 0; bc = sizeof(idx_a);
    CHECK(pIdxA(NULL, &entries, (TEST_SESSIONIDA *)g_ro, &bc, &idx) == FALSE, "WinStationEnumerate_IndexedA RO buf");

    ULONG np = 0;
    void *pl = NULL;
    CHECK(pAllP(NULL, 0, &np, &pl) == TRUE && np > 0 && pl != NULL, "WinStationGetAllProcesses valid");
    if (pl) pFree(pl);
    CHECK(pAllP(NULL, 0, (ULONG *)g_ro, &pl) == FALSE && GetLastError() == ERROR_INVALID_PARAMETER,
          "WinStationGetAllProcesses RO count");
    CHECK(pAllP(NULL, 0, &np, (void **)g_ro) == FALSE && GetLastError() == ERROR_INVALID_PARAMETER,
          "WinStationGetAllProcesses RO list");
    XMM_GUARD_END("winsta");

    *peb_sid = saved_sid;
}

/* ---------------- 4. win32u NtUserModifyUserStartupInfoFlags (H87-AV-07) ---------------- */
static void test_win32u_startup_flags(void)
{
    HMODULE w32 = LoadLibraryA("win32u.dll");
    CHECK(w32 != NULL, "load win32u.dll");
    if (!w32) return;
    typedef BOOL (WINAPI *mod_t)(DWORD, DWORD);
    mod_t pMod = (mod_t)GetProcAddress(w32, "NtUserModifyUserStartupInfoFlags");
    CHECK(pMod != NULL, "GetProcAddress NtUserModifyUserStartupInfoFlags");
    if (!pMod) return;

    uint8_t *peb = get_peb();
    const size_t pp_off = (sizeof(void *) == 8) ? 0x20u : 0x10u;
    const size_t wf_off = (sizeof(void *) == 8) ? 0xA4u : 0x68u;
    void **pp_slot = (void **)(peb + pp_off);
    void *orig_pp = *pp_slot;
    CHECK(orig_pp != NULL, "PEB ProcessParameters non-null");
    if (!orig_pp) return;

    DWORD *wf_ptr = (DWORD *)((uint8_t *)orig_pp + wf_off);
    DWORD saved_wf = *wf_ptr;

    XMM_GUARD_BEGIN();
    CHECK(pMod(0x200u, 0x200u) == TRUE, "NtUserModifyUserStartupInfoFlags set bit");
    CHECK((*wf_ptr & 0x200u) == 0x200u, "WindowFlags bit 0x200 not set (got 0x%lx)", (unsigned long)*wf_ptr);

    /* Point PEB->ProcessParameters to PAGE_READONLY and verify fault-safe poke does not crash */
    *pp_slot = g_ro;
    CHECK(pMod(0x200u, 0u) == TRUE, "NtUserModifyUserStartupInfoFlags on RO ProcessParameters");
    *pp_slot = g_na;
    CHECK(pMod(0x200u, 0u) == TRUE, "NtUserModifyUserStartupInfoFlags on NA ProcessParameters");
    *pp_slot = orig_pp;
    *wf_ptr = saved_wf;
    XMM_GUARD_END("win32u_startup_flags");
}

/* ---------------- 5. eat_grouped_sat (H87-AV-07) ---------------- */
static void test_eat_grouped_sat(void)
{
    HMODULE sh = LoadLibraryA("sechost.dll");
    HMODULE sd = LoadLibraryA("shdocvw.dll");
    CHECK(sh != NULL && sd != NULL, "load sechost.dll & shdocvw.dll");
    if (!sh || !sd) return;

    typedef BOOLEAN (WINAPI *aec_t)(GUID **, ULONG *);
    typedef BOOLEAN (WINAPI *aesc_t)(const GUID *, BOOLEAN, GUID **, ULONG *);
    typedef BOOLEAN (WINAPI *ags_t)(const WCHAR *, void **);
    typedef BOOLEAN (WINAPI *aqs_t)(DWORD, void **);
    typedef void    (WINAPI *afree_t)(void *);
    typedef DWORD   (WINAPI *bsd_t)(DWORD, DWORD, void *, void **);
    typedef LONG    (WINAPI *qtsd_t)(ULONG, const WCHAR *, void **);
    typedef BOOL    (WINAPI *qsdi_t)(HANDLE, DWORD, void **);
    typedef HRESULT (WINAPI *hff_t)(const WCHAR *, void **);

    aec_t pAec = (aec_t)GetProcAddress(sh, "AuditEnumerateCategories");
    aesc_t pAesc = (aesc_t)GetProcAddress(sh, "AuditEnumerateSubCategories");
    ags_t pAgs = (ags_t)GetProcAddress(sh, "AuditQueryGlobalSaclW");
    aqs_t pAqs = (aqs_t)GetProcAddress(sh, "AuditQuerySecurity");
    afree_t pAfree = (afree_t)GetProcAddress(sh, "AuditFree");
    bsd_t pBsd = (bsd_t)GetProcAddress(sh, "BuildSecurityDescriptorForSharingAccess");
    qtsd_t pQtsd = (qtsd_t)GetProcAddress(sh, "QueryTransientObjectSecurityDescriptor");
    qsdi_t pQsdi = (qsdi_t)GetProcAddress(sh, "QueryServiceDynamicInformation");
    hff_t pHff = (hff_t)GetProcAddress(sd, "HlinkFindFrame");
    CHECK(pAec && pAesc && pAgs && pAqs && pAfree && pBsd && pQtsd && pQsdi && pHff, "eat_grouped_sat exports");
    if (!pAec || !pAesc || !pAgs || !pAqs || !pAfree || !pBsd || !pQtsd || !pQsdi || !pHff) return;

    XMM_GUARD_BEGIN();
    /* Multi-out non-clobber: sentinel in cats must survive when pCount is RO */
    GUID *cats = (GUID *)(uintptr_t)0xCAFEBABEu;
    ULONG cnt = 0x12345678u;
    CHECK(pAec(&cats, (ULONG *)g_ro) == FALSE, "AuditEnumerateCategories RO count");
    CHECK(cats == (GUID *)(uintptr_t)0xCAFEBABEu, "AuditEnumerateCategories clobbered valid out on RO second out");
    CHECK(pAec((GUID **)g_ro, &cnt) == FALSE && cnt == 0x12345678u, "AuditEnumerateCategories RO pp_cats non-clobber");
    cats = NULL; cnt = 0;
    CHECK(pAec(&cats, &cnt) == TRUE && cats && cnt > 0, "AuditEnumerateCategories valid");
    if (cats) pAfree(cats);

    GUID *subs = (GUID *)(uintptr_t)0xCAFEBABEu;
    CHECK(pAesc(NULL, TRUE, &subs, (ULONG *)g_ro) == FALSE && subs == (GUID *)(uintptr_t)0xCAFEBABEu,
          "AuditEnumerateSubCategories multi-out non-clobber");
    subs = NULL; cnt = 0;
    CHECK(pAesc(NULL, TRUE, &subs, &cnt) == TRUE && subs && cnt > 0, "AuditEnumerateSubCategories valid");
    if (subs) pAfree(subs);

    CHECK(pAgs(L"File", (void **)g_ro) == FALSE, "AuditQueryGlobalSaclW RO");
    void *acl = (void *)(uintptr_t)0x1234u;
    CHECK(pAgs(L"File", &acl) == TRUE && acl == NULL, "AuditQueryGlobalSaclW valid");

    CHECK(pAqs(0, (void **)g_ro) == FALSE, "AuditQuerySecurity RO");
    void *sd_out = NULL;
    CHECK(pAqs(0, &sd_out) == TRUE && sd_out != NULL, "AuditQuerySecurity valid");
    if (sd_out) pAfree(sd_out);

    CHECK(pBsd(0, 0, NULL, (void **)g_ro) == ERROR_INVALID_PARAMETER, "BuildSecurityDescriptorForSharingAccess RO");
    CHECK(pQtsd(0, L"test", (void **)g_ro) == (LONG)0xC000000Du, "QueryTransientObjectSecurityDescriptor RO");
    CHECK(pQsdi((HANDLE)(uintptr_t)1, 1, (void **)g_ro) == FALSE, "QueryServiceDynamicInformation RO");
    CHECK(pHff(L"main", (void **)g_ro) == E_POINTER, "HlinkFindFrame RO");
    void *frame = (void *)(uintptr_t)0x5555u;
    CHECK(pHff(L"main", &frame) == E_FAIL && frame == NULL, "HlinkFindFrame valid");
    XMM_GUARD_END("eat_grouped_sat");
}

/* ---------------- 6. avifil32 < 2 GiB staging + H87-DLK-11 SEH unwind ---------------- */
typedef struct {
    DWORD fccType, fccHandler, dwFlags, dwCaps;
    WORD  wPriority, wLanguage;
    DWORD dwScale, dwRate, dwStart, dwLength, dwInitialFrames, dwSuggestedBufferSize;
    DWORD dwQuality, dwSampleSize;
    RECT  rcFrame;
    DWORD dwEditCount, dwFormatChangeCount;
    WCHAR szName[64];
} TEST_AVISTREAMINFOW;

typedef struct {
    DWORD fccType, fccHandler, dwFlags, dwCaps;
    WORD  wPriority, wLanguage;
    DWORD dwScale, dwRate, dwStart, dwLength, dwInitialFrames, dwSuggestedBufferSize;
    DWORD dwQuality, dwSampleSize;
    RECT  rcFrame;
    DWORD dwEditCount, dwFormatChangeCount;
    char  szName[64];
} TEST_AVISTREAMINFOA;

struct MockAviStream;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(struct MockAviStream *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(struct MockAviStream *);
    ULONG   (WINAPI *Release)(struct MockAviStream *);
    HRESULT (WINAPI *Create)(struct MockAviStream *, LPARAM, LPARAM);
    HRESULT (WINAPI *Info)(struct MockAviStream *, TEST_AVISTREAMINFOW *, LONG);
    LONG    (WINAPI *FindSample)(struct MockAviStream *, LONG, LONG);
    HRESULT (WINAPI *ReadFormat)(struct MockAviStream *, LONG, void *, LONG *);
    HRESULT (WINAPI *SetFormat)(struct MockAviStream *, LONG, void *, LONG);
    HRESULT (WINAPI *Read)(struct MockAviStream *, LONG, LONG, void *, LONG, LONG *, LONG *);
    HRESULT (WINAPI *Write)(struct MockAviStream *, LONG, LONG, void *, LONG, DWORD, LONG *, LONG *);
    HRESULT (WINAPI *Delete)(struct MockAviStream *, LONG, LONG);
    HRESULT (WINAPI *ReadData)(struct MockAviStream *, DWORD, void *, LONG *);
    HRESULT (WINAPI *WriteData)(struct MockAviStream *, DWORD, void *, LONG);
    HRESULT (WINAPI *SetInfo)(struct MockAviStream *, TEST_AVISTREAMINFOW *, LONG);
} MockAviVtbl;

typedef struct MockAviStream {
    const MockAviVtbl *vtbl;
    LONG refs;
    int throw_on_release;
    int info_calls;
    int info_ptr_ok;
    int read_calls;
    int read_ptr_ok;
    int setinfo_calls;
    int setinfo_ptr_ok;
} MockAviStream;

static HRESULT WINAPI mock_avi_qi(MockAviStream *s, REFIID iid, void **out) { (void)s; (void)iid; if (out) *out = NULL; return E_NOINTERFACE; }
static ULONG   WINAPI mock_avi_addref(MockAviStream *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG   WINAPI mock_avi_release(MockAviStream *s)
{
    ULONG r = (ULONG)InterlockedDecrement(&s->refs);
    if (s->throw_on_release) RaiseException(H87_EXC_CODE, 0, 0, NULL);
    return r;
}
static HRESULT WINAPI mock_avi_create(MockAviStream *s, LPARAM a, LPARAM b) { (void)s; (void)a; (void)b; return S_OK; }
static HRESULT WINAPI mock_avi_info(MockAviStream *s, TEST_AVISTREAMINFOW *psi, LONG sz)
{
    s->info_calls++;
    if (ptr_is_guest_ok(psi)) s->info_ptr_ok++;
    if (!psi || sz < (LONG)sizeof(*psi)) return E_INVALIDARG;
    memset(psi, 0, sizeof(*psi));
    psi->fccType = 0x73646976u; /* 'vids' */
    psi->dwScale = 1;
    psi->dwRate = 30;
    psi->dwStart = 5;
    psi->dwLength = 90;
    wcscpy(psi->szName, L"MockVid");
    return S_OK;
}
static LONG    WINAPI mock_avi_find(MockAviStream *s, LONG p, LONG f) { (void)s; (void)f; return p; }
static HRESULT WINAPI mock_avi_rfmt(MockAviStream *s, LONG p, void *b, LONG *cb) { (void)s; (void)p; (void)b; (void)cb; return E_NOTIMPL; }
static HRESULT WINAPI mock_avi_sfmt(MockAviStream *s, LONG p, void *b, LONG cb) { (void)s; (void)p; (void)b; (void)cb; return E_NOTIMPL; }
static HRESULT WINAPI mock_avi_read(MockAviStream *s, LONG a, LONG b, void *c, LONG d, LONG *e, LONG *f)
{
    (void)a; (void)b;
    s->read_calls++;
    if ((!e || ptr_is_guest_ok(e)) && (!f || ptr_is_guest_ok(f))) s->read_ptr_ok++;
    if (c && d >= 4) memset(c, 0x42, 4);
    if (e) *e = 4;
    if (f) *f = 1;
    return S_OK;
}
static HRESULT WINAPI mock_avi_write(MockAviStream *s, LONG a, LONG b, void *c, LONG d, DWORD e, LONG *f, LONG *g) { (void)s;(void)a;(void)b;(void)c;(void)d;(void)e;(void)f;(void)g; return E_NOTIMPL; }
static HRESULT WINAPI mock_avi_del(MockAviStream *s, LONG a, LONG b) { (void)s; (void)a; (void)b; return E_NOTIMPL; }
static HRESULT WINAPI mock_avi_rdata(MockAviStream *s, DWORD a, void *b, LONG *c) { (void)s; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI mock_avi_wdata(MockAviStream *s, DWORD a, void *b, LONG c) { (void)s; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI mock_avi_sinfo(MockAviStream *s, TEST_AVISTREAMINFOW *a, LONG b)
{
    (void)b;
    s->setinfo_calls++;
    if (ptr_is_guest_ok(a)) s->setinfo_ptr_ok++;
    return S_OK;
}

static const MockAviVtbl k_mock_avi_vtbl = {
    mock_avi_qi, mock_avi_addref, mock_avi_release, mock_avi_create, mock_avi_info,
    mock_avi_find, mock_avi_rfmt, mock_avi_sfmt, mock_avi_read, mock_avi_write,
    mock_avi_del, mock_avi_rdata, mock_avi_wdata, mock_avi_sinfo
};

static void test_avifil32(void)
{
    HMODULE av = LoadLibraryA("avifil32.dll");
    CHECK(av != NULL, "load avifil32.dll");
    if (!av) return;

    typedef void    (WINAPI *init_t)(void);
    typedef LONG    (WINAPI *start_t)(void *);
    typedef LONG    (WINAPI *len_t)(void *);
    typedef LONG    (WINAPI *s2t_t)(void *, LONG);
    typedef LONG    (WINAPI *t2s_t)(void *, LONG);
    typedef HRESULT (WINAPI *infoa_t)(void *, TEST_AVISTREAMINFOA *, LONG);
    typedef HRESULT (WINAPI *mkc_t)(void **, void *, void *, GUID *);
    typedef HRESULT (WINAPI *canu_t)(void);
    typedef HRESULT (WINAPI *mkfs_t)(void **, int, void **);
    typedef HRESULT (WINAPI *finfo_t)(void *, void *, LONG);
    typedef HRESULT (WINAPI *fget_t)(void *, void **, DWORD, LONG);
    typedef HRESULT (WINAPI *frel_t)(void *);
    typedef HRESULT (WINAPI *cedit_t)(void **, void *);
    typedef HRESULT (WINAPI *sread_t)(void *, LONG, LONG, void *, LONG, LONG *, LONG *);
    typedef HRESULT (WINAPI *esinfoa_t)(void *, TEST_AVISTREAMINFOA *, LONG);
    typedef HRESULT (WINAPI *esnamew_t)(void *, const WCHAR *);

    init_t  pInit = (init_t)GetProcAddress(av, "AVIFileInit");
    init_t  pExit = (init_t)GetProcAddress(av, "AVIFileExit");
    start_t pStart = (start_t)GetProcAddress(av, "AVIStreamStart");
    len_t   pLen = (len_t)GetProcAddress(av, "AVIStreamLength");
    s2t_t   pS2T = (s2t_t)GetProcAddress(av, "AVIStreamSampleToTime");
    t2s_t   pT2S = (t2s_t)GetProcAddress(av, "AVIStreamTimeToSample");
    infoa_t pInfoA = (infoa_t)GetProcAddress(av, "AVIStreamInfoA");
    mkc_t   pMkC = (mkc_t)GetProcAddress(av, "AVIMakeCompressedStream");
    canu_t  pCanU = (canu_t)GetProcAddress(av, "DllCanUnloadNow");
    mkfs_t  pMkFS = (mkfs_t)GetProcAddress(av, "AVIMakeFileFromStreams");
    finfo_t pFInfo = (finfo_t)GetProcAddress(av, "AVIFileInfoW");
    fget_t  pFGet = (fget_t)GetProcAddress(av, "AVIFileGetStream");
    frel_t  pFRel = (frel_t)GetProcAddress(av, "AVIFileRelease");
    cedit_t pCEdit = (cedit_t)GetProcAddress(av, "CreateEditableStream");
    sread_t pSRead = (sread_t)GetProcAddress(av, "AVIStreamRead");
    esinfoa_t pESInfoA = (esinfoa_t)GetProcAddress(av, "EditStreamSetInfoA");
    esnamew_t pESNameW = (esnamew_t)GetProcAddress(av, "EditStreamSetNameW");
    CHECK(pInit && pExit && pStart && pLen && pS2T && pT2S && pInfoA && pMkC && pCanU &&
          pMkFS && pFInfo && pFGet && pFRel && pCEdit && pSRead && pESInfoA && pESNameW, "avifil32 exports");
    if (!pInit || !pExit || !pStart || !pLen || !pS2T || !pT2S || !pInfoA || !pMkC || !pCanU ||
        !pMkFS || !pFInfo || !pFGet || !pFRel || !pCEdit || !pSRead || !pESInfoA || !pESNameW) return;

    pInit();
    MockAviStream mock = { &k_mock_avi_vtbl, 1, 0, 0, 0, 0, 0, 0, 0 };

    XMM_GUARD_BEGIN();
    CHECK(pStart(&mock) == 5, "AVIStreamStart");
    CHECK(pLen(&mock) == 90, "AVIStreamLength");
    CHECK(pS2T(&mock, 30) == 1000, "AVIStreamSampleToTime");
    CHECK(pT2S(&mock, 1000) == 30, "AVIStreamTimeToSample");
    TEST_AVISTREAMINFOA ia;
    memset(&ia, 0, sizeof(ia));
    CHECK(pInfoA(&mock, &ia, sizeof(ia)) == S_OK && strcmp(ia.szName, "MockVid") == 0, "AVIStreamInfoA");

    /* TmpFileImpl::Info & GetStream + RO out-ptr + EditableStreamImpl::Create/Read + EditStreamSetInfoA/NameW */
    void *streams_arr[1] = { &mock };
    void *tmpf = NULL;
    CHECK(pMkFS(&tmpf, 1, streams_arr) == S_OK && tmpf != NULL, "AVIMakeFileFromStreams");
    if (tmpf) {
        BYTE fi_buf[256];
        memset(fi_buf, 0, sizeof(fi_buf));
        CHECK(pFInfo(tmpf, fi_buf, (LONG)sizeof(fi_buf)) == S_OK, "TmpFileImpl::Info");
        CHECK(pFGet(tmpf, (void **)g_ro, 0x73646976u, 0) != S_OK, "TmpFileImpl::GetStream RO out");
        void *got_s = NULL;
        CHECK(pFGet(tmpf, &got_s, 0x73646976u, 0) == S_OK && got_s == &mock, "TmpFileImpl::GetStream");
        if (got_s) IUnknown_Release((IUnknown *)got_s);
        pFRel(tmpf);
    }
    void *ed = NULL;
    CHECK(pCEdit(&ed, &mock) == S_OK && ed != NULL, "CreateEditableStream");
    if (ed) {
        BYTE rbuf[16];
        LONG rb = 0, rs = 0;
        CHECK(pSRead(ed, 5, 1, rbuf, sizeof(rbuf), &rb, &rs) == S_OK && rb == 4 && rs == 1,
              "EditableStreamImpl::Read rb=%ld rs=%ld", (long)rb, (long)rs);
        IUnknown_Release((IUnknown *)ed);
    }
    CHECK(pESInfoA(&mock, (TEST_AVISTREAMINFOA *)g_na, sizeof(ia)) != S_OK, "EditStreamSetInfoA NA");
    CHECK(pESInfoA(&mock, &ia, sizeof(ia)) == S_OK, "EditStreamSetInfoA valid");
    CHECK(pESNameW(&mock, L"Renamed") == S_OK, "EditStreamSetNameW valid");
    CHECK(mock.info_calls == 9 && mock.info_ptr_ok == 9,
          "avifil32 guest staging info_calls=%d ptr_ok=%d", mock.info_calls, mock.info_ptr_ok);
    CHECK(mock.read_calls == 1 && mock.read_ptr_ok == 1,
          "avifil32 guest staging read_calls=%d ptr_ok=%d", mock.read_calls, mock.read_ptr_ok);
    CHECK(mock.setinfo_calls == 2 && mock.setinfo_ptr_ok == 2,
          "avifil32 guest staging setinfo_calls=%d ptr_ok=%d", mock.setinfo_calls, mock.setinfo_ptr_ok);
    XMM_GUARD_END("avifil32_info");

    /* H87-DLK-11: CompressedStreamImpl SEH unwind in src_->unpin() must still decrement g_live_objects */
    CHECK(pCanU() == S_OK, "avifil32 DllCanUnloadNow before create");
    IUnknown *comp = NULL;
    CHECK(pMkC((void **)&comp, &mock, NULL, NULL) == S_OK && comp != NULL, "AVIMakeCompressedStream");
    if (comp) {
        CHECK(pCanU() == S_FALSE, "avifil32 DllCanUnloadNow while compressed stream live");
        mock.throw_on_release = 1;
        RUN_EXPECT_UNWIND(IUnknown_Release(comp), "CompressedStreamImpl::Release SEH unwind");
        CHECK(pCanU() == S_OK, "H87-DLK-11: DllCanUnloadNow must be S_OK after SEH unwind in Release()");
    }
    pExit();
}

/* ---------------- 7. advapi32 WriteEncryptedFileRaw < 2 GiB staging (H87-AV-04) ---------------- */
static int g_efs_cb_calls = 0;
static int g_efs_cb_ptrs_ok = 0;

static DWORD WINAPI efs_import_cb(PBYTE pbData, PVOID pvCallbackContext, PULONG ulLength)
{
    (void)pvCallbackContext;
    g_efs_cb_calls++;
    if (ptr_is_guest_ok(pbData) && ptr_is_guest_ok(ulLength)) g_efs_cb_ptrs_ok++;
    if (g_efs_cb_calls == 1) {
        const char msg[] = "H87_EFS_OK";
        memcpy(pbData, msg, sizeof(msg) - 1);
        *ulLength = (ULONG)(sizeof(msg) - 1);
    } else {
        *ulLength = 0;
    }
    return ERROR_SUCCESS;
}

static void test_efs_raw(void)
{
    HMODULE adv = LoadLibraryA("advapi32.dll");
    CHECK(adv != NULL, "load advapi32.dll");
    if (!adv) return;
    typedef DWORD (WINAPI *open_t)(LPCWSTR, ULONG, PVOID *);
    typedef DWORD (WINAPI *write_t)(DWORD (WINAPI *)(PBYTE, PVOID, PULONG), PVOID, PVOID);
    typedef void  (WINAPI *close_t)(PVOID);
    open_t pOpen = (open_t)GetProcAddress(adv, "OpenEncryptedFileRawW");
    write_t pWrite = (write_t)GetProcAddress(adv, "WriteEncryptedFileRaw");
    close_t pClose = (close_t)GetProcAddress(adv, "CloseEncryptedFileRaw");
    CHECK(pOpen && pWrite && pClose, "efs exports");
    if (!pOpen || !pWrite || !pClose) return;

    WCHAR tmp_dir[MAX_PATH], tmp_file[MAX_PATH];
    if (!GetTempPathW(MAX_PATH, tmp_dir) || !GetTempFileNameW(tmp_dir, L"h87", 0, tmp_file)) return;

    PVOID ctx = NULL;
    DWORD rc = pOpen(tmp_file, CREATE_FOR_IMPORT, &ctx);
    CHECK(rc == ERROR_SUCCESS && ctx != NULL, "OpenEncryptedFileRawW rc=%lu", (unsigned long)rc);
    if (rc == ERROR_SUCCESS && ctx) {
        XMM_GUARD_BEGIN();
        rc = pWrite(efs_import_cb, NULL, ctx);
        CHECK(rc == ERROR_SUCCESS, "WriteEncryptedFileRaw rc=%lu", (unsigned long)rc);
        CHECK(g_efs_cb_calls == 2 && g_efs_cb_ptrs_ok == 2,
              "WriteEncryptedFileRaw guest staging calls=%d ok=%d", g_efs_cb_calls, g_efs_cb_ptrs_ok);
        pClose(ctx);
        XMM_GUARD_END("efs_raw");
    }
    DeleteFileW(tmp_file);
}

/* ---------------- 8. loader_api GetProcAddress > 32768 name (H87-AV-09) ---------------- */
static void test_loader_long_gpa(void)
{
    const size_t N = 40000;
    char *lname = (char *)malloc(N + 1);
    CHECK(lname != NULL, "alloc long symbol name");
    if (!lname) return;
    memset(lname, 'A', N);
    lname[N] = '\0';

    XMM_GUARD_BEGIN();
    SetLastError(0);
    FARPROC p1 = GetProcAddress(GetModuleHandleA("kernel32.dll"), lname);
    DWORD e1 = GetLastError();
    CHECK(p1 == NULL && e1 == ERROR_PROC_NOT_FOUND, "GetProcAddress(kernel32, 40KB) p=%p gle=%lu", p1, (unsigned long)e1);

    SetLastError(0);
    FARPROC p2 = GetProcAddress(GetModuleHandleA(NULL), lname);
    DWORD e2 = GetLastError();
    CHECK(p2 == NULL && e2 == ERROR_PROC_NOT_FOUND, "GetProcAddress(exe, 40KB) p=%p gle=%lu", p2, (unsigned long)e2);
    XMM_GUARD_END("loader_long_gpa");
    free(lname);
}

/* ---------------- 9. dplay / dmusic / gdi_ext / cursoricon / crypto / cryptxml (H87-AV-08/09) ---------------- */
static HRESULT WINAPI dp_msg_cb(void *ctx, DWORD msgid, void *msg) { (void)ctx; (void)msgid; (void)msg; return S_OK; }

static void test_dplay_large_desc(void)
{
    static const GUID kCLSID_DP8Peer = { 0x286f484d, 0x375e, 0x4458, { 0xa2,0x72,0xb1,0x38,0xe2,0xf8,0x0a,0x6a } };
    static const GUID kIID_DP8Peer   = { 0x5102dacf, 0x241b, 0x11d3, { 0xae,0xa7,0x00,0x60,0x97,0xb0,0x14,0x11 } };
    void *peer = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_DP8Peer, NULL, CLSCTX_INPROC_SERVER, &kIID_DP8Peer, &peer);
    CHECK(hr == S_OK && peer != NULL, "CoCreateInstance DirectPlay8Peer hr=0x%08lx", (unsigned long)hr);
    if (hr != S_OK || !peer) return;

    void **vtbl = *(void ***)peer;
    typedef HRESULT (WINAPI *init_t)(void *, void *, void *, DWORD);
    typedef HRESULT (WINAPI *getd_t)(void *, void *, DWORD *, DWORD);
    typedef HRESULT (WINAPI *setd_t)(void *, const void *, DWORD);
    typedef ULONG   (WINAPI *rel_t)(void *);

    CHECK(((init_t)vtbl[3])(peer, NULL, (void *)dp_msg_cb, 0) == S_OK, "DP8Peer::Initialize");

    const DWORD BIG = 5000;
    BYTE *in_desc = (BYTE *)calloc(1, BIG);
    BYTE *out_desc = (BYTE *)calloc(1, BIG);
    if (in_desc && out_desc) {
        *(DWORD *)in_desc = BIG;
        in_desc[BIG - 1] = 0x5Au;
        XMM_GUARD_BEGIN();
        CHECK(((setd_t)vtbl[11])(peer, in_desc, 0) == S_OK, "DP8Peer::SetAppDesc 5000B (>4096)");
        DWORD got = BIG;
        hr = ((getd_t)vtbl[10])(peer, out_desc, &got, 0);
        CHECK(hr == S_OK && got == BIG && out_desc[BIG - 1] == 0x5Au,
              "DP8Peer::GetAppDesc 5000B hr=0x%08lx got=%lu tail=0x%02x",
              (unsigned long)hr, (unsigned long)got, (unsigned)out_desc[BIG - 1]);
        XMM_GUARD_END("dplay");
    }
    free(in_desc);
    free(out_desc);
    ((rel_t)vtbl[2])(peer);
}

static void test_dmusic_large_stride(void)
{
    LoadLibraryA("dmime.dll");
    static const GUID kCLSID_SeqTrack = { 0xd2ac2886, 0xb39b, 0x11d1, { 0x87,0x04,0x00,0x60,0x08,0x93,0xb1,0xbd } };
    static const GUID kIID_PersistStm = { 0x00000109, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
    IPersistStream *ps = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_SeqTrack, NULL, CLSCTX_INPROC_SERVER, &kIID_PersistStm, (void **)&ps);
#ifdef _WIN64
    if (hr == REGDB_E_CLASSNOTREG) return; /* dmime.dll is WOW64-only on Win11 x64 */
#endif
    CHECK(hr == S_OK && ps != NULL, "CoCreateInstance DirectMusicSeqTrack hr=0x%08lx", (unsigned long)hr);
    if (hr != S_OK || !ps) return;

    /* Build seqt chunk containing an evtl chunk with item_sz = 4200 (>4096) */
    const uint32_t item_sz = 4200;
    const uint32_t evtl_sz = 4 + item_sz;
    const uint32_t seqt_sz = 8 + evtl_sz;
    const size_t total = 8 + seqt_sz;
    HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, total);
    if (hg) {
        BYTE *b = (BYTE *)GlobalLock(hg);
        memcpy(b + 0, "seqt", 4);
        memcpy(b + 4, &seqt_sz, 4);
        memcpy(b + 8, "evtl", 4);
        memcpy(b + 12, &evtl_sz, 4);
        memcpy(b + 16, &item_sz, 4);
        /* DMUS_IO_SEQ_ITEM: mtTime=0, mtDuration=120, dwPChannel=0, nOffset=0, bStatus=0x90, bByte1=60, bByte2=100 */
        uint32_t dur = 120;
        memcpy(b + 20 + 4, &dur, 4);
        b[20 + 14] = 0x90;
        b[20 + 15] = 60;
        b[20 + 16] = 100;
        GlobalUnlock(hg);

        IStream *stm = NULL;
        if (CreateStreamOnHGlobal(hg, TRUE, &stm) == S_OK && stm) {
            XMM_GUARD_BEGIN();
            hr = IPersistStream_Load(ps, stm);
            CHECK(SUCCEEDED(hr), "DirectMusicSeqTrack Load item_sz=4200 (>4096) hr=0x%08lx", (unsigned long)hr);
            XMM_GUARD_END("dmusic");
            IStream_Release(stm);
        } else {
            GlobalFree(hg);
        }
    }
    IPersistStream_Release(ps);
}

static void test_gdi_ext_large_devmode(void)
{
    HMODULE gdi = LoadLibraryA("gdi32.dll");
    CHECK(gdi != NULL, "load gdi32.dll");
    if (!gdi) return;
    typedef HANDLE (WINAPI *get_t)(LPWSTR, void *, LPWSTR);
    typedef BOOL   (WINAPI *dm_t)(HANDLE, DWORD, void **, void **);
    typedef BOOL   (WINAPI *del_t)(HANDLE);
    get_t pGet = (get_t)GetProcAddress(gdi, "GdiGetSpoolFileHandle");
    dm_t  pDm  = (dm_t)GetProcAddress(gdi, "GdiGetDevmodeForPage");
    del_t pDel = (del_t)GetProcAddress(gdi, "GdiDeleteSpoolFileHandle");
    CHECK(pGet && pDm && pDel, "gdi spool exports");
    if (!pGet || !pDm || !pDel) return;

    const WORD dm_sz = 5000;
    BYTE *dm = (BYTE *)calloc(1, dm_sz);
    if (dm) {
        memcpy(dm + 68, &dm_sz, sizeof(WORD)); /* dmSize */
        dm[dm_sz - 1] = 0xA5u;
        XMM_GUARD_BEGIN();
        HANDLE h = pGet((LPWSTR)L"MockPrinter", dm, (LPWSTR)L"Doc1");
        CHECK(h != NULL, "GdiGetSpoolFileHandle dmSize=5000");
        if (h) {
            void *curr = NULL, *last = NULL;
            CHECK(pDm(h, 1, &curr, &last) == TRUE && curr != NULL, "GdiGetDevmodeForPage dmSize=5000 curr=%p", curr);
            if (curr) {
                WORD got_sz = 0;
                memcpy(&got_sz, (const BYTE *)curr + 68, sizeof(WORD));
                CHECK(got_sz == dm_sz && ((const BYTE *)curr)[dm_sz - 1] == 0xA5u,
                      "GdiGetDevmodeForPage payload got_sz=%u", (unsigned)got_sz);
            }
            CHECK(pDel(h) == TRUE, "GdiDeleteSpoolFileHandle");
        }
        XMM_GUARD_END("gdi_ext");
    }
    free(dm);
}

static void test_cursoricon_large_ani(void)
{
    /* Minimal valid 1x1 32bpp ICO frame (6 + 16 + 40 + 4 + 4 = 70 bytes) */
    BYTE ico[70];
    memset(ico, 0, sizeof(ico));
    ico[2] = 1; /* type=ICON */
    ico[4] = 1; /* count=1 */
    ico[6] = 1; ico[7] = 1; /* 1x1 */
    ico[12] = 1; ico[14] = 32; /* planes=1, bpp=32 */
    uint32_t img_sz = 48, img_off = 22;
    memcpy(ico + 14, &img_sz, 4);
    memcpy(ico + 18, &img_off, 4);
    uint32_t bi_sz = 40; int32_t bi_w = 1, bi_h = 2; uint16_t bi_p = 1, bi_bpp = 32;
    memcpy(ico + 22, &bi_sz, 4);
    memcpy(ico + 26, &bi_w, 4);
    memcpy(ico + 30, &bi_h, 4);
    memcpy(ico + 34, &bi_p, 2);
    memcpy(ico + 36, &bi_bpp, 2);
    ico[62] = 0xFF; ico[65] = 0xFF; /* 1 BGRA pixel */

    const uint32_t STEPS = 4200;
    const uint32_t anih_sz = 36;
    const uint32_t seq_sz = STEPS * 4;
    const uint32_t list_sz = 4 + 8 + sizeof(ico); /* "fram" + "icon" + ico */
    const uint32_t riff_sz = 4 + (8 + anih_sz) + (8 + seq_sz) + (8 + list_sz);
    BYTE *ani = (BYTE *)calloc(1, 8 + riff_sz);
    if (!ani) return;
    size_t p = 0;
    memcpy(ani + p, "RIFF", 4); p += 4;
    memcpy(ani + p, &riff_sz, 4); p += 4;
    memcpy(ani + p, "ACON", 4); p += 4;
    memcpy(ani + p, "anih", 4); p += 4;
    memcpy(ani + p, &anih_sz, 4); p += 4;
    uint32_t anih[9] = { 36, 1 /* frames */, STEPS /* steps */, 0, 0, 0, 1, 10 /* jif */, 1 /* AF_ICON */ };
    memcpy(ani + p, anih, sizeof(anih)); p += sizeof(anih);
    memcpy(ani + p, "seq ", 4); p += 4;
    memcpy(ani + p, &seq_sz, 4); p += 4;
    /* All zeros -> frame 0 for all 4200 steps */
    p += seq_sz;
    memcpy(ani + p, "LIST", 4); p += 4;
    memcpy(ani + p, &list_sz, 4); p += 4;
    memcpy(ani + p, "fram", 4); p += 4;
    memcpy(ani + p, "icon", 4); p += 4;
    uint32_t ico_sz = sizeof(ico);
    memcpy(ani + p, &ico_sz, 4); p += 4;
    memcpy(ani + p, ico, sizeof(ico)); p += sizeof(ico);

    XMM_GUARD_BEGIN();
    HICON hi = CreateIconFromResourceEx(ani, (DWORD)p, TRUE, 0x00030000u, 16, 16, 0);
    CHECK(hi != NULL, "CreateIconFromResourceEx .ani with %u steps (>4096)", STEPS);
    if (hi) DestroyIcon(hi);
    XMM_GUARD_END("cursoricon");
    free(ani);
}

static void test_crypto_and_cryptxml(void)
{
    /* Exercise crypto read_reg_default_provider with >8192B HKCU provider Name value (H87-AV-08/09) */
    const DWORD test_type = 239u;
    const WCHAR *sub = L"SOFTWARE\\Microsoft\\Cryptography\\Provider Type 239";
    HKEY hk = NULL;
    if (RegCreateKeyExW(HKEY_CURRENT_USER, sub, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL) == ERROR_SUCCESS && hk) {
        const size_t wlen = 4500; /* 9002 bytes > 8192 */
        WCHAR *big = (WCHAR *)malloc((wlen + 1) * sizeof(WCHAR));
        if (big) {
            for (size_t i = 0; i < wlen; i++) big[i] = L'P';
            big[wlen] = 0;
            RegSetValueExW(hk, L"Name", 0, REG_SZ, (const BYTE *)big, (DWORD)((wlen + 1) * sizeof(WCHAR)));
            HMODULE adv = LoadLibraryA("advapi32.dll");
            typedef BOOL (WINAPI *gdp_t)(DWORD, DWORD *, DWORD, LPWSTR, DWORD *);
            gdp_t pGdp = adv ? (gdp_t)GetProcAddress(adv, "CryptGetDefaultProviderW") : NULL;
            if (pGdp) {
                DWORD cb = 0;
                XMM_GUARD_BEGIN();
                BOOL ok = pGdp(test_type, NULL, CRYPT_USER_DEFAULT, NULL, &cb);
                CHECK(ok && cb == (DWORD)((wlen + 1) * sizeof(WCHAR)),
                      "CryptGetDefaultProviderW >8192B ok=%d cb=%lu expected=%lu",
                      ok, (unsigned long)cb, (unsigned long)((wlen + 1) * sizeof(WCHAR)));
                XMM_GUARD_END("crypto");
            }
            free(big);
        }
        RegCloseKey(hk);
        RegDeleteKeyW(HKEY_CURRENT_USER, sub);
    }

    /* Smoke-check cryptxml.dll loads & exports cleanly with XMM6-15 preserved */
    HMODULE cx = LoadLibraryA("cryptxml.dll");
    CHECK(cx != NULL, "load cryptxml.dll");
    if (cx) {
        typedef HRESULT (WINAPI *open_t)(const void *, DWORD, const WCHAR *, const void *, ULONG, const void *, void **);
        open_t pOpen = (open_t)GetProcAddress(cx, "CryptXmlOpenToEncode");
        CHECK(pOpen != NULL, "CryptXmlOpenToEncode export");
        if (pOpen) {
            XMM_GUARD_BEGIN();
            HRESULT hr = pOpen(NULL, 0, NULL, NULL, 0, NULL, NULL);
            CHECK(FAILED(hr), "CryptXmlOpenToEncode NULL fails cleanly");
            XMM_GUARD_END("cryptxml");
        }
    }
}

/* ---------------- 10. d3drm < 2 GiB callback staging (H87-AV-04) ---------------- */
static int g_d3drm_load_cb_calls = 0;
static int g_d3drm_load_cb_ok = 0;
static int g_d3drm_tex_cb_calls = 0;
static int g_d3drm_tex_cb_ok = 0;

static void CDECL d3drm_load_cb(void *obj, GUID *iid, void *arg)
{
    (void)obj; (void)arg;
    g_d3drm_load_cb_calls++;
    if (ptr_is_guest_ok(iid)) g_d3drm_load_cb_ok++;
}

static HRESULT CDECL d3drm_tex_cb(char *tname, void *arg, void **ptex)
{
    (void)arg;
    g_d3drm_tex_cb_calls++;
    if (ptr_is_guest_ok(tname) && ptr_is_guest_ok(ptex) && strcmp(tname, "a.bmp") == 0)
        g_d3drm_tex_cb_ok++;
    if (ptex) *ptex = NULL;
    return S_OK;
}

static void test_d3drm_staging(void)
{
    HMODULE rm = LoadLibraryA("d3drm.dll");
    CHECK(rm != NULL, "load d3drm.dll");
    if (!rm) return;
    typedef HRESULT (WINAPI *create_t)(void **);
    create_t pCreate = (create_t)GetProcAddress(rm, "Direct3DRMCreate");
    CHECK(pCreate != NULL, "Direct3DRMCreate export");
    if (!pCreate) return;

    void *drm = NULL;
    CHECK(pCreate(&drm) == S_OK && drm != NULL, "Direct3DRMCreate");
    if (!drm) return;

    static const char xdata[] =
        "xof 0302txt 0064\n"
        "Mesh {\n"
        " 3;\n"
        " 0.0;0.0;0.0;,\n"
        " 1.0;0.0;0.0;,\n"
        " 0.0;1.0;0.0;;\n"
        " 1;\n"
        " 3;0,1,2;;\n"
        " MeshMaterialList {\n"
        "  1;\n"
        "  1;\n"
        "  0;;\n"
        "  Material {\n"
        "   1.0;1.0;1.0;1.0;;\n"
        "   1.0;\n"
        "   0.0;0.0;0.0;;\n"
        "   0.0;0.0;0.0;;\n"
        "   TextureFilename { \"a.bmp\"; }\n"
        "  }\n"
        " }\n"
        "}\n";
    struct { void *lpMemory; DWORD dSize; } lmem = { (void *)xdata, (DWORD)(sizeof(xdata) - 1) };
    static const GUID kIID_MB2 = { 0x4516ec77, 0x8f20, 0x11d0, { 0x9b,0x6d,0x00,0x00,0xc0,0x78,0x1b,0xc3 } };
    const GUID *guids[1] = { &kIID_MB2 };

    void **vtbl = *(void ***)drm;
    typedef HRESULT (WINAPI *load_t)(void *, void *, void *, const GUID **, DWORD, DWORD, void *, void *, void *, void *, void *);
    XMM_GUARD_BEGIN();
    HRESULT hr = ((load_t)vtbl[33])(drm, &lmem, NULL, guids, 1, 0x002u /* D3DRMLOAD_MEMORY */,
                                    (void *)d3drm_load_cb, NULL, (void *)d3drm_tex_cb, NULL, NULL);
    CHECK(SUCCEEDED(hr), "IDirect3DRM::Load hr=0x%08lx", (unsigned long)hr);
    CHECK(g_d3drm_load_cb_calls == 1 && g_d3drm_load_cb_ok == 1,
          "d3drm load_cb guest staging calls=%d ok=%d", g_d3drm_load_cb_calls, g_d3drm_load_cb_ok);
    CHECK(g_d3drm_tex_cb_calls == 1 && g_d3drm_tex_cb_ok == 1,
          "d3drm tex_cb guest staging calls=%d ok=%d", g_d3drm_tex_cb_calls, g_d3drm_tex_cb_ok);
    XMM_GUARD_END("d3drm_staging");
    IUnknown_Release((IUnknown *)drm);
}

int main(void)
{
    g_na = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    g_ro = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(g_na != NULL && g_ro != NULL, "alloc guard pages");
    if (!g_na || !g_ro) return 1;

    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);

    test_updown();
    test_toolbar();
    test_winsta();
    test_win32u_startup_flags();
    test_eat_grouped_sat();
    test_avifil32();
    test_efs_raw();
    test_loader_long_gpa();
    test_dplay_large_desc();
    test_dmusic_large_stride();
    test_gdi_ext_large_devmode();
    test_cursoricon_large_ani();
    test_crypto_and_cryptxml();
    test_d3drm_staging();

    CoUninitialize();
    VirtualFree(g_na, 0, MEM_RELEASE);
    VirtualFree(g_ro, 0, MEM_RELEASE);

    if (g_fails) {
        fprintf(stderr, "TEST_H87_P1_AV2_1440 FAILED (%d/%d checks failed)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H87_P1_AV2_1440 OK (%d checks)\n", g_checks);
    return 0;
}
