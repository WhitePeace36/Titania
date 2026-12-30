/*
 * Regression test for Hunt 46/47 P1/P2 fixes:
 *   - H46-SEC-06 (src/security.cpp): fault-safe tt_probe_peek_copy in sid_copy,
 *     acl_copy, sd_copy, and sd_measure_headers (guard-page parity + concurrent
 *     VirtualProtect TOCTOU stress without host SIGSEGV).
 *   - H47-ABI-05 (src/win32u_ext.cpp): Win11 parity in NtUserBuildHimcList,
 *     NtUserBuildNameList, NtUserBuildPropList (STATUS_ACCESS_VIOLATION /
 *     STATUS_GUARD_PAGE_VIOLATION on unwritable non-NULL size/count out-pointers,
 *     count==0 size queries including buffer==NULL in NtUserBuildPropList and
 *     STATUS_BUFFER_TOO_SMALL in NtUserBuildHimcList, plus concurrent TOCTOU
 *     VirtualProtect writeback safety).
 *   - H46-OOM-08/09: deque push probe paths in winmm_wave, winmm_midi, quartz.
 */
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <mmsystem.h>
#include <sddl.h>
#include <initguid.h>
#include <ole2.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;

static void check_fn(int cond, int line, const char *expr)
{
    if (cond) {
        g_pass++;
    } else {
        g_fail++;
        printf("FAIL line %d: %s\n", line, expr);
        fflush(stdout);
    }
}
#define CHECK(c) check_fn((c) != 0, __LINE__, #c)

#define ST_SUCCESS              ((NTSTATUS)0x00000000L)
#define ST_UNSUCCESSFUL         ((NTSTATUS)0xC0000001L)
#define ST_ACCESS_VIOLATION     ((NTSTATUS)0xC0000005L)
#define ST_INVALID_HANDLE       ((NTSTATUS)0xC0000008L)
#define ST_INVALID_PARAMETER    ((NTSTATUS)0xC000000DL)
#define ST_BUFFER_TOO_SMALL     ((NTSTATUS)0xC0000023L)
#define ST_GUARD_PAGE_VIOLATION ((NTSTATUS)0x80000001L)

typedef struct {
    ULONG size;
    ULONG count;
    WCHAR strings[1];
} W32_NAME_LIST;

typedef struct {
    uint64_t data;
    WORD atom;
    BOOLEAN string;
} W32_PROP_LIST;

/* =========================================================================
 * 1. H46-SEC-06: sd_copy / sd_measure_headers / sid_copy / acl_copy TOCTOU &
 *    guard-page parity
 * ========================================================================= */
typedef struct {
    void *page;
    DWORD prot_a;
    DWORD prot_b;
    volatile LONG stop;
} ProtRaceCtx;

static DWORD WINAPI prot_race_thread(LPVOID arg)
{
    ProtRaceCtx *ctx = (ProtRaceCtx *)arg;
    DWORD oldp = 0;
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        VirtualProtect(ctx->page, 4096, ctx->prot_b, &oldp);
        SwitchToThread();
        VirtualProtect(ctx->page, 4096, ctx->prot_a, &oldp);
        SwitchToThread();
    }
    VirtualProtect(ctx->page, 4096, PAGE_READWRITE, &oldp);
    return 0;
}

static void test_h46_sec06_sd_toctou_and_guard(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    CHECK(ntdll != NULL);
    typedef NTSTATUS (WINAPI *pRtlAbsToRel)(PSECURITY_DESCRIPTOR, PSECURITY_DESCRIPTOR, PULONG);
    typedef NTSTATUS (WINAPI *pRtlRelToAbs)(PSECURITY_DESCRIPTOR, PSECURITY_DESCRIPTOR, PULONG,
                                            PACL, PULONG, PACL, PULONG, PSID, PULONG, PSID, PULONG);
    typedef NTSTATUS (WINAPI *pRtlCopySid)(ULONG, PSID, PSID);
    typedef BOOLEAN  (WINAPI *pRtlValidSD)(PSECURITY_DESCRIPTOR);
    pRtlAbsToRel fnAbsToRel = (pRtlAbsToRel)(void *)GetProcAddress(ntdll, "RtlAbsoluteToSelfRelativeSD");
    pRtlRelToAbs fnRelToAbs = (pRtlRelToAbs)(void *)GetProcAddress(ntdll, "RtlSelfRelativeToAbsoluteSD");
    pRtlCopySid  fnCopySid  = (pRtlCopySid)(void *)GetProcAddress(ntdll, "RtlCopySid");
    pRtlValidSD  fnValidSD  = (pRtlValidSD)(void *)GetProcAddress(ntdll, "RtlValidSecurityDescriptor");
    CHECK(fnAbsToRel && fnRelToAbs && fnCopySid && fnValidSD);

    /* Build a real self-relative SD from SDDL to use as template */
    PSECURITY_DESCRIPTOR tpl_sd = NULL;
    ULONG tpl_len = 0;
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorW(
              L"O:BAG:BAD:(A;;GA;;;WD)", SDDL_REVISION_1, &tpl_sd, &tpl_len) != 0);
    CHECK(tpl_sd != NULL && tpl_len >= 20 && tpl_len <= 512);

    /* Allocate 2 adjacent pages; place SD straddling page 0 -> page 1 */
    BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pages != NULL);
    if (!pages) {
        LocalFree(tpl_sd);
        return;
    }

    typedef NTSTATUS (WINAPI *pNtAccessCheck)(PSECURITY_DESCRIPTOR, HANDLE, ACCESS_MASK, PGENERIC_MAPPING,
                                              PPRIVILEGE_SET, PULONG, PACCESS_MASK, PNTSTATUS);
    pNtAccessCheck fnNtAccessCheck = (pNtAccessCheck)(void *)GetProcAddress(ntdll, "NtAccessCheck");
    CHECK(fnNtAccessCheck != NULL);

    /* 1a. PAGE_GUARD on second page of self-relative SD directly in sd_copy (NtAccessCheck) */
    BYTE *straddle = pages + 4096 - 16; /* header bytes 0..15 on page 0, rest + SIDs/DACL on page 1 */
    memcpy(straddle, tpl_sd, tpl_len);
    DWORD oldp = 0;
    CHECK(VirtualProtect(pages + 4096, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp) != 0);

    HANDLE tok = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &tok) != 0);
    HANDLE imp_tok = NULL;
    CHECK(DuplicateToken(tok, SecurityImpersonation, &imp_tok) != 0);
    GENERIC_MAPPING gm = { FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_GENERIC_EXECUTE, FILE_ALL_ACCESS };
    PRIVILEGE_SET ps;
    ULONG ps_len = sizeof(ps);
    ACCESS_MASK granted = 0;
    NTSTATUS acc_st = 0;
    NTSTATUS st = fnNtAccessCheck(straddle, imp_tok, FILE_READ_DATA, &gm, &ps, &ps_len, &granted, &acc_st);
    CHECK(st == ST_GUARD_PAGE_VIOLATION);

    /* Guard page was consumed -> second call succeeds */
    ps_len = sizeof(ps);
    st = fnNtAccessCheck(straddle, imp_tok, FILE_READ_DATA, &gm, &ps, &ps_len, &granted, &acc_st);
    CHECK(st == ST_SUCCESS);

    /* Also verify RtlSelfRelativeToAbsoluteSD succeeds on straddling valid SD */
    BYTE out_abs[1024], out_dacl[512], out_sacl[512], out_own[128], out_grp[128];
    ULONG l_abs = sizeof(out_abs), l_dacl = sizeof(out_dacl), l_sacl = sizeof(out_sacl),
          l_own = sizeof(out_own), l_grp = sizeof(out_grp);
    st = fnRelToAbs(straddle, out_abs, &l_abs, (PACL)out_dacl, &l_dacl,
                    (PACL)out_sacl, &l_sacl, out_own, &l_own, out_grp, &l_grp);
    CHECK(st == ST_SUCCESS);

    /* 1b. PAGE_NOACCESS on page 1 -> sd_copy & sd_measure_headers fail cleanly without crash */
    CHECK(VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp) != 0);
    ps_len = sizeof(ps);
    st = fnNtAccessCheck(straddle, imp_tok, FILE_READ_DATA, &gm, &ps, &ps_len, &granted, &acc_st);
    CHECK(st == ST_ACCESS_VIOLATION);
    CloseHandle(imp_tok);
    CloseHandle(tok);

    l_abs = 4; /* undersized to trigger sd_measure_headers path first */
    st = fnRelToAbs(straddle, out_abs, &l_abs, (PACL)out_dacl, &l_dacl,
                    (PACL)out_sacl, &l_sacl, out_own, &l_own, out_grp, &l_grp);
    CHECK(st == (NTSTATUS)0xC0000079L /* STATUS_INVALID_SECURITY_DESCR */);
    SetLastError(0);
    DWORD ma_abs = 4, ma_dacl = sizeof(out_dacl), ma_sacl = sizeof(out_sacl), ma_own = sizeof(out_own), ma_grp = sizeof(out_grp);
    CHECK(MakeAbsoluteSD(straddle, out_abs, &ma_abs, (PACL)out_dacl, &ma_dacl,
                         (PACL)out_sacl, &ma_sacl, out_own, &ma_own, out_grp, &ma_grp) == FALSE &&
          GetLastError() == ERROR_NOACCESS);
    CHECK(fnValidSD(straddle) == FALSE);

    /* 1c. Straddling SID hitting PAGE_GUARD in RtlCopySid (sid_copy) */
    CHECK(VirtualProtect(pages + 4096, 4096, PAGE_READWRITE, &oldp) != 0);
    BYTE *sid_straddle = pages + 4096 - 8; /* header on page 0, subauthorities on page 1 */
    DWORD sid_len = GetLengthSid(out_own);
    CHECK(sid_len >= 12 && sid_len <= 68);
    memcpy(sid_straddle, out_own, sid_len);
    CHECK(VirtualProtect(pages + 4096, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp) != 0);
    BYTE sid_dst[128];
    st = fnCopySid(sizeof(sid_dst), sid_dst, sid_straddle);
    CHECK(st == ST_GUARD_PAGE_VIOLATION || st == ST_ACCESS_VIOLATION);
    /* Consumed -> succeeds next time */
    st = fnCopySid(sizeof(sid_dst), sid_dst, sid_straddle);
    CHECK(st == ST_SUCCESS && EqualSid(sid_dst, out_own));

    /* 1d. Concurrent VirtualProtect TOCTOU stress on self-relative & absolute SDs */
    memcpy(straddle, tpl_sd, tpl_len);
    ProtRaceCtx rctx = { pages + 4096, PAGE_READWRITE, PAGE_NOACCESS, 0 };
    HANDLE th = CreateThread(NULL, 0, prot_race_thread, &rctx, 0, NULL);
    CHECK(th != NULL);
    if (th) {
        int ok_cnt = 0, err_cnt = 0;
        for (int i = 0; i < 600; i++) {
            ULONG la = sizeof(out_abs), ld = sizeof(out_dacl), ls = sizeof(out_sacl),
                  lo = sizeof(out_own), lg = sizeof(out_grp);
            NTSTATUS r = fnRelToAbs(straddle, out_abs, &la, (PACL)out_dacl, &ld,
                                    (PACL)out_sacl, &ls, out_own, &lo, out_grp, &lg);
            if (r == ST_SUCCESS) ok_cnt++;
            else err_cnt++;
            ULONG small_a = 4;
            (void)fnRelToAbs(straddle, out_abs, &small_a, (PACL)out_dacl, &ld,
                             (PACL)out_sacl, &ls, out_own, &lo, out_grp, &lg);
            (void)fnValidSD(straddle);
        }
        InterlockedExchange(&rctx.stop, 1);
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
        CHECK(ok_cnt + err_cnt == 600);
    }

    /* Also race absolute SD -> self-relative (sd_copy absolute branch + sd_measure_headers) */
    CHECK(VirtualProtect(pages + 4096, 4096, PAGE_READWRITE, &oldp) != 0);
    SECURITY_DESCRIPTOR abs_sd;
    CHECK(InitializeSecurityDescriptor(&abs_sd, SECURITY_DESCRIPTOR_REVISION) != 0);
    BYTE *p_own = pages + 4096;
    BYTE *p_dacl = pages + 4096 + 128;
    memcpy(p_own, out_own, sid_len);
    memcpy(p_dacl, out_dacl, l_dacl);
    CHECK(SetSecurityDescriptorOwner(&abs_sd, p_own, FALSE) != 0);
    CHECK(SetSecurityDescriptorDacl(&abs_sd, TRUE, (PACL)p_dacl, FALSE) != 0);

    rctx.stop = 0;
    th = CreateThread(NULL, 0, prot_race_thread, &rctx, 0, NULL);
    CHECK(th != NULL);
    if (th) {
        BYTE rel_out[1024];
        for (int i = 0; i < 600; i++) {
            ULONG rl = sizeof(rel_out);
            (void)fnAbsToRel(&abs_sd, rel_out, &rl);
            ULONG tiny = 4;
            (void)fnAbsToRel(&abs_sd, rel_out, &tiny);
            (void)MakeSelfRelativeSD(&abs_sd, rel_out, &rl);
        }
        InterlockedExchange(&rctx.stop, 1);
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
        CHECK(1);
    }

    VirtualFree(pages, 0, MEM_RELEASE);
    LocalFree(tpl_sd);
}

/* =========================================================================
 * 2. H47-ABI-05: NtUserBuildHimcList / NtUserBuildNameList / NtUserBuildPropList
 * ========================================================================= */
static LRESULT CALLBACK test_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static void test_h47_abi05_win32u_lists(void)
{
    HMODULE w32 = LoadLibraryA("win32u.dll");
    CHECK(w32 != NULL);
    if (!w32) return;

    typedef NTSTATUS (WINAPI *pBuildHimc)(UINT, UINT, HANDLE *, UINT *);
    typedef NTSTATUS (WINAPI *pBuildNames)(HWINSTA, ULONG, W32_NAME_LIST *, ULONG *);
    typedef NTSTATUS (WINAPI *pBuildProps)(HWND, ULONG, W32_PROP_LIST *, ULONG *);
    pBuildHimc  fnHimc  = (pBuildHimc)(void *)GetProcAddress(w32, "NtUserBuildHimcList");
    pBuildNames fnNames = (pBuildNames)(void *)GetProcAddress(w32, "NtUserBuildNameList");
    pBuildProps fnProps = (pBuildProps)(void *)GetProcAddress(w32, "NtUserBuildPropList");
    CHECK(fnHimc && fnNames && fnProps);
    if (!fnHimc || !fnNames || !fnProps) return;

    BYTE *ro_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    BYTE *guard_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    BYTE *race_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ro_page && guard_page && race_page);
    if (!ro_page || !guard_page || !race_page) return;
    DWORD oldp = 0;

    /* --- 2a. NtUserBuildHimcList --- */
    /* NULL size -> STATUS_UNSUCCESSFUL */
    CHECK(fnHimc(0, 0, NULL, NULL) == ST_UNSUCCESSFUL);
    /* Unwritable non-NULL size (unmapped & RO) -> STATUS_ACCESS_VIOLATION */
    CHECK(fnHimc(0, 0, NULL, (UINT *)(uintptr_t)0x1234) == ST_ACCESS_VIOLATION);
    CHECK(fnHimc(0, 0, NULL, (UINT *)ro_page) == ST_ACCESS_VIOLATION);
    /* PAGE_GUARD size -> STATUS_GUARD_PAGE_VIOLATION */
    CHECK(VirtualProtect(guard_page, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp) != 0);
    CHECK(fnHimc(0, 0, NULL, (UINT *)guard_page) == ST_GUARD_PAGE_VIOLATION);
    /* count == 0 size query -> STATUS_BUFFER_TOO_SMALL + actual count >= 1 */
    UINT hcnt = 0;
    NTSTATUS st = fnHimc(0, 0, NULL, &hcnt);
    CHECK(st == ST_BUFFER_TOO_SMALL && hcnt >= 1);
    HANDLE himcs[32];
    UINT hcnt2 = 0;
    st = fnHimc(0, 32, himcs, &hcnt2);
    CHECK(st == ST_SUCCESS && hcnt2 == hcnt && himcs[0] != NULL);

    /* --- 2b. NtUserBuildNameList --- */
    /* NULL ret_size -> STATUS_INVALID_PARAMETER */
    CHECK(fnNames(NULL, 0, NULL, NULL) == ST_INVALID_PARAMETER);
    /* Unwritable non-NULL ret_size (unmapped & RO) -> STATUS_ACCESS_VIOLATION */
    CHECK(fnNames(NULL, 0, NULL, (ULONG *)(uintptr_t)0x1234) == ST_ACCESS_VIOLATION);
    CHECK(fnNames(NULL, 0, NULL, (ULONG *)ro_page) == ST_ACCESS_VIOLATION);
    /* PAGE_GUARD ret_size -> STATUS_GUARD_PAGE_VIOLATION */
    CHECK(VirtualProtect(guard_page, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp) != 0);
    CHECK(fnNames(NULL, 0, NULL, (ULONG *)guard_page) == ST_GUARD_PAGE_VIOLATION);
    /* Normal size query + full read */
    ULONG nneed = 0;
    st = fnNames(NULL, 0, NULL, &nneed);
    CHECK(st == ST_BUFFER_TOO_SMALL && nneed > (ULONG)offsetof(W32_NAME_LIST, strings[1]));
    if (nneed > 0 && nneed <= 4096) {
        ULONG ngot = 0;
        st = fnNames(NULL, nneed, (W32_NAME_LIST *)race_page, &ngot);
        CHECK(st == ST_SUCCESS && ngot == nneed && ((W32_NAME_LIST *)race_page)->count >= 1);
    }

    /* --- 2c. NtUserBuildPropList --- */
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = test_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H47Abi05PropTestCls";
    RegisterClassW(&wc);
    HWND hw = CreateWindowExW(0, L"H47Abi05PropTestCls", L"p", 0, 0, 0, 0, 0,
                              HWND_MESSAGE, NULL, wc.hInstance, NULL);
    CHECK(hw != NULL);
    if (hw) {
        /* NULL ret_count -> STATUS_INVALID_PARAMETER */
        CHECK(fnProps(hw, 0, NULL, NULL) == ST_INVALID_PARAMETER);
        /* Unwritable non-NULL ret_count (unmapped & RO) -> STATUS_ACCESS_VIOLATION */
        CHECK(fnProps(hw, 0, NULL, (ULONG *)(uintptr_t)0x1234) == ST_ACCESS_VIOLATION);
        CHECK(fnProps(hw, 0, NULL, (ULONG *)ro_page) == ST_ACCESS_VIOLATION);
        /* PAGE_GUARD ret_count -> STATUS_GUARD_PAGE_VIOLATION */
        CHECK(VirtualProtect(guard_page, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp) != 0);
        CHECK(fnProps(hw, 0, NULL, (ULONG *)guard_page) == ST_GUARD_PAGE_VIOLATION);
        /* buffer == NULL && count > 0 -> STATUS_ACCESS_VIOLATION */
        ULONG pcnt = 99;
        CHECK(fnProps(hw, 4, NULL, &pcnt) == ST_ACCESS_VIOLATION);
        /* Valid size query with buffer == NULL && count == 0 when window has 0 props */
        pcnt = 99;
        st = fnProps(hw, 0, NULL, &pcnt);
        CHECK(st == ST_SUCCESS && pcnt == 0);
        /* Add 2 props, then size query with buffer == NULL && count == 0 */
        CHECK(SetPropW(hw, L"H47PropA", (HANDLE)(ULONG_PTR)0x1111) != 0);
        CHECK(SetPropW(hw, L"H47PropB", (HANDLE)(ULONG_PTR)0x2222) != 0);
        pcnt = 0;
        st = fnProps(hw, 0, NULL, &pcnt);
        CHECK(st == ST_BUFFER_TOO_SMALL && pcnt >= 2);
        /* Full read */
        W32_PROP_LIST plist[8];
        ULONG pcnt2 = 0;
        st = fnProps(hw, 8, plist, &pcnt2);
        CHECK(st == ST_SUCCESS && pcnt2 == pcnt);

        /* --- 2d. Concurrent VirtualProtect writeback TOCTOU stress on all 3 exports --- */
        ProtRaceCtx rctx = { race_page, PAGE_READWRITE, PAGE_READONLY, 0 };
        HANDLE th = CreateThread(NULL, 0, prot_race_thread, &rctx, 0, NULL);
        CHECK(th != NULL);
        if (th) {
            for (int i = 0; i < 400; i++) {
                UINT *out_hc = (UINT *)(race_page + 2048);
                NTSTATUS r1 = fnHimc(0, 8, (HANDLE *)race_page, out_hc);
                CHECK(r1 == ST_SUCCESS || r1 == ST_BUFFER_TOO_SMALL || r1 == ST_ACCESS_VIOLATION);

                ULONG *out_ns = (ULONG *)(race_page + 2056);
                NTSTATUS r2 = fnNames(NULL, 1024, (W32_NAME_LIST *)race_page, out_ns);
                CHECK(r2 == ST_SUCCESS || r2 == ST_BUFFER_TOO_SMALL || r2 == ST_ACCESS_VIOLATION);

                ULONG *out_pc = (ULONG *)(race_page + 2064);
                NTSTATUS r3 = fnProps(hw, 8, (W32_PROP_LIST *)race_page, out_pc);
                CHECK(r3 == ST_SUCCESS || r3 == ST_BUFFER_TOO_SMALL || r3 == ST_ACCESS_VIOLATION);
            }
            InterlockedExchange(&rctx.stop, 1);
            WaitForSingleObject(th, 5000);
            CloseHandle(th);
        }

        RemovePropW(hw, L"H47PropA");
        RemovePropW(hw, L"H47PropB");
        DestroyWindow(hw);
    }

    VirtualFree(ro_page, 0, MEM_RELEASE);
    VirtualFree(guard_page, 0, MEM_RELEASE);
    VirtualFree(race_page, 0, MEM_RELEASE);
}

/* =========================================================================
 * 3. H46-OOM-09: winmm_wave, winmm_midi, quartz deque push probe paths
 * ========================================================================= */
static const GUID kCLSID_FilterGraph =
    { 0xe436ebb3, 0x524f, 0x11ce, { 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID kIID_IMediaEvent =
    { 0x56a868b6, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID kIID_IMediaEventSink =
    { 0x56a868a2, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetTypeInfoCount)(void *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(void *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(void *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(void *, DISPID, REFIID, LCID, WORD, void *, void *, void *, UINT *);
    HRESULT (WINAPI *GetEventHandle)(void *, LONG_PTR *);
    HRESULT (WINAPI *GetEvent)(void *, LONG *, LONG_PTR *, LONG_PTR *, LONG);
    HRESULT (WINAPI *WaitForCompletion)(void *, LONG, LONG *);
    HRESULT (WINAPI *CancelDefaultHandling)(void *, LONG);
    HRESULT (WINAPI *RestoreDefaultHandling)(void *, LONG);
    HRESULT (WINAPI *FreeEventParams)(void *, LONG, LONG_PTR, LONG_PTR);
} IMediaEvent_vtbl;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Notify)(void *, LONG, LONG_PTR, LONG_PTR);
} IMediaEventSink_vtbl;

typedef struct { const IMediaEvent_vtbl *lpVtbl; } IMediaEvent_c;
typedef struct { const IMediaEventSink_vtbl *lpVtbl; } IMediaEventSink_c;

static void test_h46_oom09_media_deques(void)
{
    /* 3a. winmm_wave: waveOutWrite queue push & drain */
    WAVEFORMATEX wfx;
    memset(&wfx, 0, sizeof wfx);
    wfx.wFormatTag = WAVE_FORMAT_PCM;
    wfx.nChannels = 2;
    wfx.nSamplesPerSec = 44100;
    wfx.wBitsPerSample = 16;
    wfx.nBlockAlign = 4;
    wfx.nAvgBytesPerSec = 44100 * 4;
    HWAVEOUT hwo = NULL;
    MMRESULT mr = waveOutOpen(&hwo, WAVE_MAPPER, &wfx, 0, 0, CALLBACK_NULL);
    CHECK(mr == MMSYSERR_NOERROR && hwo != NULL);
    if (mr == MMSYSERR_NOERROR && hwo) {
        static char pcm[64][256];
        WAVEHDR hdrs[64];
        memset(hdrs, 0, sizeof hdrs);
        for (int i = 0; i < 64; i++) {
            hdrs[i].lpData = pcm[i];
            hdrs[i].dwBufferLength = sizeof(pcm[i]);
            CHECK(waveOutPrepareHeader(hwo, &hdrs[i], sizeof(WAVEHDR)) == MMSYSERR_NOERROR);
            CHECK(waveOutWrite(hwo, &hdrs[i], sizeof(WAVEHDR)) == MMSYSERR_NOERROR);
        }
        CHECK(waveOutReset(hwo) == MMSYSERR_NOERROR);
        for (int i = 0; i < 64; i++)
            CHECK(waveOutUnprepareHeader(hwo, &hdrs[i], sizeof(WAVEHDR)) == MMSYSERR_NOERROR);
        CHECK(waveOutClose(hwo) == MMSYSERR_NOERROR);
    }

    /* 3b. winmm_midi: midiStreamOut queue push & reset */
    HMIDISTRM hms = NULL;
    UINT dev_id = MIDI_MAPPER;
    mr = midiStreamOpen(&hms, &dev_id, 1, 0, 0, CALLBACK_NULL);
    CHECK(mr == MMSYSERR_NOERROR && hms != NULL);
    if (mr == MMSYSERR_NOERROR && hms) {
        DWORD ev_data[3] = { 0, 0, 0x00403C90u };
        MIDIHDR mhdr[32];
        memset(mhdr, 0, sizeof mhdr);
        for (int i = 0; i < 32; i++) {
            mhdr[i].lpData = (LPSTR)ev_data;
            mhdr[i].dwBufferLength = sizeof(ev_data);
            mhdr[i].dwBytesRecorded = sizeof(ev_data);
            CHECK(midiOutPrepareHeader((HMIDIOUT)hms, &mhdr[i], sizeof(MIDIHDR)) == MMSYSERR_NOERROR);
            CHECK(midiStreamOut(hms, &mhdr[i], sizeof(MIDIHDR)) == MMSYSERR_NOERROR);
        }
        CHECK(midiOutReset((HMIDIOUT)hms) == MMSYSERR_NOERROR);
        for (int i = 0; i < 32; i++)
            CHECK(midiOutUnprepareHeader((HMIDIOUT)hms, &mhdr[i], sizeof(MIDIHDR)) == MMSYSERR_NOERROR);
        CHECK(midiStreamClose(hms) == MMSYSERR_NOERROR);
    }

    /* 3c. quartz: IMediaEventSink::Notify -> events_ deque growth across chunk boundary */
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr));
    IMediaEvent_c *ev = NULL;
    hr = CoCreateInstance(&kCLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER, &kIID_IMediaEvent, (void **)&ev);
    CHECK(SUCCEEDED(hr) && ev != NULL);
    if (SUCCEEDED(hr) && ev) {
        IMediaEventSink_c *sink = NULL;
        hr = ev->lpVtbl->QueryInterface(ev, &kIID_IMediaEventSink, (void **)&sink);
        CHECK(SUCCEEDED(hr) && sink != NULL);
        if (SUCCEEDED(hr) && sink) {
            for (int i = 0; i < 64; i++)
                CHECK(sink->lpVtbl->Notify(sink, 0x8000 + i, (LONG_PTR)i, (LONG_PTR)(i * 3)) == S_OK);
            for (int i = 0; i < 64; i++) {
                LONG code = 0;
                LONG_PTR p1 = 0, p2 = 0;
                hr = ev->lpVtbl->GetEvent(ev, &code, &p1, &p2, 0);
                CHECK(hr == S_OK && code == 0x8000 + i && p1 == i && p2 == i * 3);
                ev->lpVtbl->FreeEventParams(ev, code, p1, p2);
            }
            sink->lpVtbl->Release(sink);
        }
        ev->lpVtbl->Release(ev);
    }
    CoUninitialize();
}

int main(void)
{
    test_h46_sec06_sd_toctou_and_guard();
    test_h47_abi05_win32u_lists();
    test_h46_oom09_media_deques();

    printf("test_h46_p1_oom89_sec6_1440: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) {
        printf("TEST_H46_P1_OOM89_SEC6_1440 OK\n");
        return 0;
    }
    return 1;
}
