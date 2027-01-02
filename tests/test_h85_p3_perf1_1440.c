/*
 * Focused dual-arch regression test for Hunt 85 Wave 0 (Perf P2/P3):
 *   - rpcrt4_ext.cpp (H84-PRF-09): SysvScopedLock + kept 0-spill WINAPI paths
 *   - xaudio2_fx.cpp: XapoBase<FXLimiter>::LockForProcess & Reset (0-spill) + Process
 *   - xaudio2_voice.cpp: SourceVoice::FlushSourceBuffers (1x spill, xWMA dpds + PCM) & SetSourceSampleRate (0-spill fast + FX relock slow)
 *   - user32_display.cpp: DisplayConfigGetDeviceInfo / SetDeviceInfo (0-spill wrapper -> 1x tt_display_monitor_hdr)
 *   - ntdll_thread.cpp: NtAlertResumeThread (1x spill, inline alert + tt_thread_wake)
 *   - kernel32_sysinfo.cpp: GetActiveProcessorCount / GetMaximumProcessorCount / GetSystemInfo / GetLogicalProcessorInformationEx
 * Verifies behavioral parity on x64 & i386 and XMM6-15 preservation on x64.
 */
#define COBJMACROS
#define CINTERFACE
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <initguid.h>
#include <xaudio2.h>
#include <xapo.h>
#include <xapofx.h>
#include <math.h>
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
#define XMM_GUARD_BEGIN() xmm128_t _xmm_s[10]; load_xmm_canary(_xmm_s)
#define XMM_GUARD_END(tag) CHECK(check_and_restore_xmm(_xmm_s), "XMM6-15 clobbered in %s", tag)
#else
#define XMM_GUARD_BEGIN() ((void)0)
#define XMM_GUARD_END(tag) ((void)0)
#endif

/* ------------------------------------------------------------------ 1. DisplayConfigGetDeviceInfo / SetDeviceInfo */
static void test_display_config(void)
{
    UINT32 np = 0, nm = 0;
    LONG r = GetDisplayConfigBufferSizes(QDC_ONLY_ACTIVE_PATHS, &np, &nm);
    CHECK(r == ERROR_SUCCESS && np >= 1 && nm >= 2, "GetDisplayConfigBufferSizes r=%ld np=%u nm=%u", r, np, nm);
    if (r != ERROR_SUCCESS || !np || !nm) return;

    DISPLAYCONFIG_PATH_INFO *paths = (DISPLAYCONFIG_PATH_INFO *)calloc(np, sizeof(*paths));
    DISPLAYCONFIG_MODE_INFO *modes = (DISPLAYCONFIG_MODE_INFO *)calloc(nm, sizeof(*modes));
    CHECK(paths && modes, "alloc paths/modes");
    if (!paths || !modes) { free(paths); free(modes); return; }

    r = QueryDisplayConfig(QDC_ONLY_ACTIVE_PATHS, &np, paths, &nm, modes, NULL);
    CHECK(r == ERROR_SUCCESS && np >= 1, "QueryDisplayConfig r=%ld np=%u", r, np);
    LUID luid = paths[0].targetInfo.adapterId;
    UINT32 tid = paths[0].targetInfo.id;
    UINT32 sid = paths[0].sourceInfo.id;

    /* Invalid / error cases (0-spill fast paths) */
    {
        XMM_GUARD_BEGIN();
        LONG r_null = DisplayConfigGetDeviceInfo(NULL);
        LONG r_snull = DisplayConfigSetDeviceInfo(NULL);
        XMM_GUARD_END("DisplayConfig NULL");
        CHECK(r_null == ERROR_GEN_FAILURE, "GetDeviceInfo(NULL)=%ld", r_null);
        CHECK(r_snull == ERROR_GEN_FAILURE, "SetDeviceInfo(NULL)=%ld", r_snull);
    }
    {
        DISPLAYCONFIG_DEVICE_INFO_HEADER bad_sz = { DISPLAYCONFIG_DEVICE_INFO_GET_SOURCE_NAME, 24, luid, sid };
        DISPLAYCONFIG_DEVICE_INFO_HEADER bad_luid = { (DISPLAYCONFIG_DEVICE_INFO_TYPE)12, 24, { 0xdeadbeef, 0x1234 }, tid };
        DISPLAYCONFIG_DEVICE_INFO_HEADER bad_id = { (DISPLAYCONFIG_DEVICE_INFO_TYPE)12, 24, luid, 99999u };
        XMM_GUARD_BEGIN();
        LONG r1 = DisplayConfigGetDeviceInfo(&bad_sz);
        LONG r2 = DisplayConfigGetDeviceInfo(&bad_luid);
        LONG r3 = DisplayConfigGetDeviceInfo(&bad_id);
        XMM_GUARD_END("DisplayConfigGetDeviceInfo invalid");
        CHECK(r1 == ERROR_INVALID_PARAMETER, "bad_sz=%ld", r1);
        CHECK(r2 == ERROR_GEN_FAILURE, "bad_luid=%ld", r2);
        CHECK(r3 == ERROR_INVALID_PARAMETER, "bad_id=%ld", r3);
    }

    /* HDR/Color/Specialization queries (cases 9, 11, 12, 15 — 0-spill wrapper -> 1x tt_display_monitor_hdr) */
    {
        struct { DISPLAYCONFIG_DEVICE_INFO_HEADER h; UINT32 flags, enc, bpc; } ci = { { (DISPLAYCONFIG_DEVICE_INFO_TYPE)9, 32, luid, tid }, 0, 0, 0 };
        struct { DISPLAYCONFIG_DEVICE_INFO_HEADER h; ULONG level; } sdr = { { (DISPLAYCONFIG_DEVICE_INFO_TYPE)11, 24, luid, tid }, 0 };
        struct { DISPLAYCONFIG_DEVICE_INFO_HEADER h; UINT32 spec; } sp = { { (DISPLAYCONFIG_DEVICE_INFO_TYPE)12, 24, luid, tid }, 0xDEADBEEFu };
        struct { DISPLAYCONFIG_DEVICE_INFO_HEADER h; UINT32 flags, enc, bpc, mode; } ci2 = { { (DISPLAYCONFIG_DEVICE_INFO_TYPE)15, 36, luid, tid }, 0, 0, 0, 0 };
        XMM_GUARD_BEGIN();
        LONG r9 = DisplayConfigGetDeviceInfo(&ci.h);
        LONG r11 = DisplayConfigGetDeviceInfo(&sdr.h);
        LONG r12 = DisplayConfigGetDeviceInfo(&sp.h);
        LONG r15 = DisplayConfigGetDeviceInfo(&ci2.h);
        XMM_GUARD_END("DisplayConfigGetDeviceInfo HDR/color");
        CHECK(r9 == ERROR_SUCCESS && ci.bpc >= 8, "type 9 r=%ld bpc=%u", r9, ci.bpc);
        CHECK(r11 == ERROR_SUCCESS && sdr.level >= 1000, "type 11 r=%ld level=%lu", r11, sdr.level);
        CHECK(r12 == ERROR_SUCCESS && sp.spec == 0, "type 12 r=%ld spec=%u", r12, sp.spec);
        CHECK(r15 == ERROR_SUCCESS && ci2.bpc >= 8 && ci2.mode <= 2, "type 15 r=%ld bpc=%u mode=%u", r15, ci2.bpc, ci2.mode);
    }

    /* Other GetDeviceInfo types delegated to dc_get_device_info_body (1, 2, 3, 4, 6, 7, -3) */
    {
        DISPLAYCONFIG_SOURCE_DEVICE_NAME sn = { { DISPLAYCONFIG_DEVICE_INFO_GET_SOURCE_NAME, sizeof(sn), luid, sid } };
        DISPLAYCONFIG_TARGET_DEVICE_NAME tn = { { DISPLAYCONFIG_DEVICE_INFO_GET_TARGET_NAME, sizeof(tn), luid, tid } };
        DISPLAYCONFIG_TARGET_PREFERRED_MODE pm = { { DISPLAYCONFIG_DEVICE_INFO_GET_TARGET_PREFERRED_MODE, sizeof(pm), luid, tid } };
        DISPLAYCONFIG_ADAPTER_NAME an = { { DISPLAYCONFIG_DEVICE_INFO_GET_ADAPTER_NAME, sizeof(an), luid, ~0u } };
        DISPLAYCONFIG_TARGET_BASE_TYPE bt = { { DISPLAYCONFIG_DEVICE_INFO_GET_TARGET_BASE_TYPE, sizeof(bt), luid, tid } };
        struct { DISPLAYCONFIG_DEVICE_INFO_HEADER h; UINT32 val; } vr = { { (DISPLAYCONFIG_DEVICE_INFO_TYPE)7, 24, luid, sid }, 0 };
        struct { DISPLAYCONFIG_DEVICE_INFO_HEADER h; int min_s, cur_s, max_s; } dpi = { { (DISPLAYCONFIG_DEVICE_INFO_TYPE)-3, 32, luid, sid }, -1, -1, -1 };
        XMM_GUARD_BEGIN();
        LONG r1 = DisplayConfigGetDeviceInfo(&sn.header);
        LONG r2 = DisplayConfigGetDeviceInfo(&tn.header);
        LONG r3 = DisplayConfigGetDeviceInfo(&pm.header);
        LONG r4 = DisplayConfigGetDeviceInfo(&an.header);
        LONG r6 = DisplayConfigGetDeviceInfo(&bt.header);
        LONG r7 = DisplayConfigGetDeviceInfo(&vr.h);
        LONG rm3 = DisplayConfigGetDeviceInfo(&dpi.h);
        XMM_GUARD_END("DisplayConfigGetDeviceInfo body");
        CHECK(r1 == ERROR_SUCCESS && sn.viewGdiDeviceName[0] != 0, "type 1 r=%ld", r1);
        CHECK(r2 == ERROR_SUCCESS, "type 2 r=%ld", r2);
        CHECK(r3 == ERROR_SUCCESS && pm.width > 0 && pm.height > 0, "type 3 r=%ld %ux%u", r3, pm.width, pm.height);
        CHECK(r4 == ERROR_SUCCESS && an.adapterDevicePath[0] != 0, "type 4 r=%ld", r4);
        CHECK(r6 == ERROR_SUCCESS, "type 6 r=%ld", r6);
        CHECK(r7 == ERROR_SUCCESS, "type 7 r=%ld", r7);
        CHECK(rm3 == ERROR_SUCCESS && dpi.min_s == 0 && dpi.cur_s >= 0 && dpi.cur_s <= dpi.max_s, "type -3 r=%ld", rm3);
    }

    /* SetDeviceInfo: virtual res toggle, disable/enable HDR/WCG, specialization, invalid flags */
    {
        struct { DISPLAYCONFIG_DEVICE_INFO_HEADER h; UINT32 val; } s8_on = { { (DISPLAYCONFIG_DEVICE_INFO_TYPE)8, 24, luid, sid }, 1 };
        struct { DISPLAYCONFIG_DEVICE_INFO_HEADER h; UINT32 val; } s8_off = { { (DISPLAYCONFIG_DEVICE_INFO_TYPE)8, 24, luid, sid }, 0 };
        struct { DISPLAYCONFIG_DEVICE_INFO_HEADER h; UINT32 val; } g7 = { { (DISPLAYCONFIG_DEVICE_INFO_TYPE)7, 24, luid, sid }, 0 };
        struct { DISPLAYCONFIG_DEVICE_INFO_HEADER h; UINT32 val; } s10_off = { { (DISPLAYCONFIG_DEVICE_INFO_TYPE)10, 24, luid, tid }, 0 };
        struct { DISPLAYCONFIG_DEVICE_INFO_HEADER h; UINT32 val; } s16_on = { { (DISPLAYCONFIG_DEVICE_INFO_TYPE)16, 24, luid, tid }, 1 };
        struct { DISPLAYCONFIG_DEVICE_INFO_HEADER h; UINT32 val; } s16_bad = { { (DISPLAYCONFIG_DEVICE_INFO_TYPE)16, 24, luid, tid }, 2 };
        struct { DISPLAYCONFIG_DEVICE_INFO_HEADER h; UINT32 val; BYTE pad[288]; } s13;
        memset(&s13, 0, sizeof(s13));
        s13.h.type = (DISPLAYCONFIG_DEVICE_INFO_TYPE)13;
        s13.h.size = sizeof(s13);
        s13.h.adapterId = luid;
        s13.h.id = tid;
        XMM_GUARD_BEGIN();
        LONG rs8a = DisplayConfigSetDeviceInfo(&s8_on.h);
        LONG rg7a = DisplayConfigGetDeviceInfo(&g7.h);
        UINT32 v_on = g7.val;
        LONG rs8b = DisplayConfigSetDeviceInfo(&s8_off.h);
        LONG rg7b = DisplayConfigGetDeviceInfo(&g7.h);
        UINT32 v_off = g7.val;
        LONG rs10 = DisplayConfigSetDeviceInfo(&s10_off.h);
        LONG rs16 = DisplayConfigSetDeviceInfo(&s16_on.h);
        LONG rs16b = DisplayConfigSetDeviceInfo(&s16_bad.h);
        LONG rs13 = DisplayConfigSetDeviceInfo(&s13.h);
        XMM_GUARD_END("DisplayConfigSetDeviceInfo");
        CHECK(rs8a == ERROR_SUCCESS && rg7a == ERROR_SUCCESS && v_on == 1, "virt res on rs=%ld rg=%ld v=%u", rs8a, rg7a, v_on);
        CHECK(rs8b == ERROR_SUCCESS && rg7b == ERROR_SUCCESS && v_off == 0, "virt res off rs=%ld rg=%ld v=%u", rs8b, rg7b, v_off);
        CHECK(rs10 == ERROR_SUCCESS, "SET_ADVANCED_COLOR_STATE(0) r=%ld", rs10);
        CHECK(rs16 == ERROR_SUCCESS || rs16 == ERROR_NOT_SUPPORTED, "SET_HDR_STATE(1) r=%ld", rs16);
        CHECK(rs16b == ERROR_INVALID_PARAMETER, "SET_HDR_STATE(2) r=%ld", rs16b);
        CHECK(rs13 == ERROR_NOT_SUPPORTED, "SET_MONITOR_SPECIALIZATION r=%ld", rs13);
    }

    free(paths);
    free(modes);
}

/* ------------------------------------------------------------------ 2. NtAlertResumeThread */
typedef LONG (WINAPI *NtAlertResumeThread_fn)(HANDLE, ULONG *);
typedef LONG (WINAPI *NtWaitForSingleObject_fn)(HANDLE, BOOLEAN, const LARGE_INTEGER *);

static NtWaitForSingleObject_fn g_pNtWaitSingle;
static HANDLE g_alert_ev, g_alert_ready_ev;
static volatile LONG g_alert_wait_st;
static DWORD WINAPI alert_worker(void *arg)
{
    (void)arg;
    SetEvent(g_alert_ready_ev);
    LARGE_INTEGER rel;
    rel.QuadPart = -50000000LL; /* 5s */
    g_alert_wait_st = g_pNtWaitSingle(g_alert_ev, TRUE, &rel);
    return g_alert_wait_st == 0x00000101L /* STATUS_ALERTED */ ? 0 : 1;
}

static void test_nt_alert_resume_thread(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    NtAlertResumeThread_fn pNtAlertResumeThread = (NtAlertResumeThread_fn)GetProcAddress(ntdll, "NtAlertResumeThread");
    g_pNtWaitSingle = (NtWaitForSingleObject_fn)GetProcAddress(ntdll, "NtWaitForSingleObject");
    CHECK(pNtAlertResumeThread != NULL && g_pNtWaitSingle != NULL, "GetProcAddress NtAlertResumeThread/NtWaitForSingleObject");
    if (!pNtAlertResumeThread || !g_pNtWaitSingle) return;

    /* Invalid handle & bad output pointer */
    {
        ULONG prev = 0;
        XMM_GUARD_BEGIN();
        LONG st_bad_ptr = pNtAlertResumeThread(GetCurrentThread(), (ULONG *)(uintptr_t)0x10);
        LONG st_bad_h = pNtAlertResumeThread((HANDLE)(uintptr_t)0xdeadbeef, &prev);
        XMM_GUARD_END("NtAlertResumeThread errors");
        CHECK((ULONG)st_bad_ptr == 0xC0000005u, "bad prev ptr st=0x%08lx", (unsigned long)st_bad_ptr);
        CHECK((ULONG)st_bad_h == 0xC0000008u, "bad handle st=0x%08lx", (unsigned long)st_bad_h);
    }

    /* Missing THREAD_SUSPEND_RESUME right -> STATUS_ACCESS_DENIED */
    {
        HANDLE hLim = NULL;
        BOOL ok = DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &hLim,
                                  THREAD_QUERY_INFORMATION, FALSE, 0);
        CHECK(ok && hLim, "DuplicateHandle limited");
        if (ok && hLim) {
            ULONG prev = 0;
            XMM_GUARD_BEGIN();
            LONG st = pNtAlertResumeThread(hLim, &prev);
            XMM_GUARD_END("NtAlertResumeThread ACCESS_DENIED");
            CHECK((ULONG)st == 0xC0000022u, "access denied st=0x%08lx", (unsigned long)st);
            CloseHandle(hLim);
        }
    }

    /* Running alertable waiter suspended then alerted+resumed -> wakes immediately with STATUS_ALERTED (0x101) */
    g_alert_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_alert_ready_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_alert_wait_st = -1;
    HANDLE th = CreateThread(NULL, 0, alert_worker, NULL, 0, NULL);
    CHECK(g_alert_ev && g_alert_ready_ev && th, "create alert worker");
    if (g_alert_ev && g_alert_ready_ev && th) {
        CHECK(WaitForSingleObject(g_alert_ready_ev, 3000) == WAIT_OBJECT_0, "worker ready");
        Sleep(30);
        DWORD susp = SuspendThread(th);
        CHECK(susp == 0, "SuspendThread prev=%lu", susp);
        ULONG prev = 99;
        XMM_GUARD_BEGIN();
        LONG st = pNtAlertResumeThread(th, &prev);
        XMM_GUARD_END("NtAlertResumeThread valid");
        CHECK(st == 0 && prev == 1, "NtAlertResumeThread st=0x%08lx prev=%lu", (unsigned long)st, prev);
        DWORD w = WaitForSingleObject(th, 3000);
        CHECK(w == WAIT_OBJECT_0, "alert worker exited w=%lu", w);
        CHECK(g_alert_wait_st == 0x00000101L /* STATUS_ALERTED */, "alert worker NtWait st=0x%08lx (expected STATUS_ALERTED)",
              (unsigned long)g_alert_wait_st);
        CloseHandle(th);
    }
    if (g_alert_ready_ev) CloseHandle(g_alert_ready_ev);
    if (g_alert_ev) CloseHandle(g_alert_ev);
}

/* ------------------------------------------------------------------ 3. Sysinfo / topology */
static void test_sysinfo_topo(void)
{
    DWORD act0 = 0, actAll = 0, actBad = 99, max0 = 0, maxAll = 0;
    SYSTEM_INFO si, nsi;
    memset(&si, 0, sizeof(si));
    memset(&nsi, 0, sizeof(nsi));
    {
        XMM_GUARD_BEGIN();
        act0 = GetActiveProcessorCount(0);
        actAll = GetActiveProcessorCount(ALL_PROCESSOR_GROUPS);
        SetLastError(0);
        actBad = GetActiveProcessorCount(1);
        DWORD errBad = GetLastError();
        max0 = GetMaximumProcessorCount(0);
        maxAll = GetMaximumProcessorCount(ALL_PROCESSOR_GROUPS);
        GetSystemInfo(&si);
        GetNativeSystemInfo(&nsi);
        XMM_GUARD_END("sysinfo/ncpus_ms");
        CHECK(act0 >= 1 && act0 == actAll, "act0=%lu actAll=%lu", act0, actAll);
        CHECK(actBad == 0 && errBad == ERROR_INVALID_PARAMETER, "actBad=%lu err=%lu", actBad, errBad);
        CHECK(max0 == act0 && maxAll == act0, "max0=%lu maxAll=%lu act0=%lu", max0, maxAll, act0);
        CHECK(si.dwNumberOfProcessors == act0 && nsi.dwNumberOfProcessors == act0,
              "si=%lu nsi=%lu act0=%lu", si.dwNumberOfProcessors, nsi.dwNumberOfProcessors, act0);
    }

    DWORD len = 0;
    SetLastError(0);
    BOOL ok0 = GetLogicalProcessorInformationEx(RelationAll, NULL, &len);
    DWORD e0 = GetLastError();
    CHECK(!ok0 && e0 == ERROR_INSUFFICIENT_BUFFER && len > 0, "GLPIE size query ok=%d err=%lu len=%lu", ok0, e0, len);
    if (len > 0) {
        BYTE *buf = (BYTE *)malloc(len);
        CHECK(buf != NULL, "malloc GLPIE %lu", len);
        if (buf) {
            XMM_GUARD_BEGIN();
            BOOL ok1 = GetLogicalProcessorInformationEx(RelationAll, (PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX)buf, &len);
            XMM_GUARD_END("GetLogicalProcessorInformationEx");
            CHECK(ok1 && len > 0, "GLPIE ok=%d len=%lu", ok1, len);
            /* Verify at least one RelationGroup record matches act0 */
            DWORD off = 0, grp_active = 0;
            while (off + sizeof(SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX) <= len) {
                PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX rec = (PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX)(buf + off);
                if (rec->Size == 0 || off + rec->Size > len) break;
                if (rec->Relationship == RelationGroup && rec->Group.ActiveGroupCount >= 1)
                    grp_active = rec->Group.GroupInfo[0].ActiveProcessorCount;
                off += rec->Size;
            }
            CHECK(grp_active == act0, "GLPIE RelationGroup active=%lu expected=%lu", grp_active, act0);
            free(buf);
        }
    }
}

/* ------------------------------------------------------------------ 4. XAudio2 FXLimiter + SourceVoice Flush/SetSampleRate */
typedef HRESULT (WINAPI *XAudio2Create_fn)(IXAudio2 **, UINT32, XAUDIO2_PROCESSOR);
typedef HRESULT (__cdecl *CreateFX_fn)(REFCLSID, IUnknown **, const void *, UINT32);

static volatile LONG g_buf_end_count;
static void *g_buf_end_ctx[8];
static void WINAPI vc_pass_start(IXAudio2VoiceCallback *This, UINT32 n) { (void)This; (void)n; }
static void WINAPI vc_pass_end(IXAudio2VoiceCallback *This) { (void)This; }
static void WINAPI vc_stream_end(IXAudio2VoiceCallback *This) { (void)This; }
static void WINAPI vc_buf_start(IXAudio2VoiceCallback *This, void *c) { (void)This; (void)c; }
static void WINAPI vc_buf_end(IXAudio2VoiceCallback *This, void *c)
{
    LONG idx = InterlockedIncrement(&g_buf_end_count) - 1;
    if (idx >= 0 && idx < 8) g_buf_end_ctx[idx] = c;
}
static void WINAPI vc_loop_end(IXAudio2VoiceCallback *This, void *c) { (void)This; (void)c; }
static void WINAPI vc_err(IXAudio2VoiceCallback *This, void *c, HRESULT hr) { (void)This; (void)c; (void)hr; }
static IXAudio2VoiceCallbackVtbl g_vc_vtbl = { vc_pass_start, vc_pass_end, vc_stream_end, vc_buf_start, vc_buf_end, vc_loop_end, vc_err };
static IXAudio2VoiceCallback g_vc = { &g_vc_vtbl };

/* Minimal IXAPO spy to verify SetSourceSampleRate re-locks XAPO when source voice has 0 sends */
typedef struct {
    IXAPO iface;
    LONG refs;
    UINT32 last_rate;
    UINT32 reject_rate;
    LONG lock_calls;
} SpyXapo;
static HRESULT WINAPI spy_qi(IXAPO *This, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IXAPO)) {
        InterlockedIncrement(&((SpyXapo *)This)->refs);
        *out = This;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI spy_addref(IXAPO *This) { return (ULONG)InterlockedIncrement(&((SpyXapo *)This)->refs); }
static ULONG WINAPI spy_release(IXAPO *This) { return (ULONG)InterlockedDecrement(&((SpyXapo *)This)->refs); }
static HRESULT WINAPI spy_props(IXAPO *This, XAPO_REGISTRATION_PROPERTIES **p)
{
    (void)This;
    *p = (XAPO_REGISTRATION_PROPERTIES *)CoTaskMemAlloc(sizeof(**p));
    if (!*p) return E_OUTOFMEMORY;
    memset(*p, 0, sizeof(**p));
    (*p)->Flags = XAPO_FLAG_INPLACE_REQUIRED | XAPO_FLAG_CHANNELS_MUST_MATCH | XAPO_FLAG_FRAMERATE_MUST_MATCH;
    (*p)->MinInputBufferCount = (*p)->MaxInputBufferCount = (*p)->MinOutputBufferCount = (*p)->MaxOutputBufferCount = 1;
    return S_OK;
}
static HRESULT WINAPI spy_fmt(IXAPO *This, const WAVEFORMATEX *a, const WAVEFORMATEX *b, WAVEFORMATEX **c)
{ (void)This; (void)a; (void)b; if (c) *c = NULL; return S_OK; }
static HRESULT WINAPI spy_init(IXAPO *This, const void *d, UINT32 n) { (void)This; (void)d; (void)n; return S_OK; }
static void WINAPI spy_reset(IXAPO *This) { (void)This; }
static HRESULT WINAPI spy_lock(IXAPO *This, UINT32 ni, const XAPO_LOCKFORPROCESS_BUFFER_PARAMETERS *in,
                               UINT32 no, const XAPO_LOCKFORPROCESS_BUFFER_PARAMETERS *out)
{
    SpyXapo *s = (SpyXapo *)This;
    (void)no; (void)out;
    if (ni != 1 || !in || !in->pFormat) return E_INVALIDARG;
    InterlockedIncrement(&s->lock_calls);
    if (s->reject_rate && in->pFormat->nSamplesPerSec == s->reject_rate) return E_INVALIDARG;
    s->last_rate = in->pFormat->nSamplesPerSec;
    return S_OK;
}
static void WINAPI spy_unlock(IXAPO *This) { (void)This; }
static void WINAPI spy_process(IXAPO *This, UINT32 ni, const XAPO_PROCESS_BUFFER_PARAMETERS *in,
                               UINT32 no, XAPO_PROCESS_BUFFER_PARAMETERS *out, BOOL en)
{ (void)This; (void)ni; (void)no; (void)en; if (in && out) out->ValidFrameCount = in->ValidFrameCount; }
static UINT32 WINAPI spy_calc(IXAPO *This, UINT32 n) { (void)This; return n; }
static IXAPOVtbl g_spy_vtbl = { spy_qi, spy_addref, spy_release, spy_props, spy_fmt, spy_fmt, spy_init, spy_reset, spy_lock, spy_unlock, spy_process, spy_calc, spy_calc };

static void test_xaudio2(void)
{
    HMODULE xa = LoadLibraryA("xaudio2_9.dll");
    CHECK(xa != NULL, "LoadLibraryA xaudio2_9.dll");
    if (!xa) return;
    XAudio2Create_fn pXAudio2Create = (XAudio2Create_fn)GetProcAddress(xa, "XAudio2Create");
    CreateFX_fn pCreateFX = (CreateFX_fn)GetProcAddress(xa, "CreateFX");
    CHECK(pXAudio2Create && pCreateFX, "GetProcAddress XAudio2Create/CreateFX");
    if (!pXAudio2Create || !pCreateFX) return;

    /* 4a. FXMasteringLimiter: LockForProcess (invalid + valid), Reset, Process, UnlockForProcess */
    IUnknown *fx_unk = NULL;
    HRESULT hr = pCreateFX(&CLSID_FXMasteringLimiter, &fx_unk, NULL, 0);
    CHECK(hr == S_OK && fx_unk != NULL, "CreateFX FXMasteringLimiter hr=0x%08lx", (unsigned long)hr);
    if (hr == S_OK && fx_unk) {
        IXAPO *xapo = NULL;
        hr = IUnknown_QueryInterface(fx_unk, &IID_IXAPO, (void **)&xapo);
        CHECK(hr == S_OK && xapo != NULL, "QI IXAPO hr=0x%08lx", (unsigned long)hr);
        if (hr == S_OK && xapo) {
            WAVEFORMATEX wf;
            memset(&wf, 0, sizeof(wf));
            wf.wFormatTag = WAVE_FORMAT_IEEE_FLOAT;
            wf.nChannels = 2;
            wf.nSamplesPerSec = 48000;
            wf.wBitsPerSample = 32;
            wf.nBlockAlign = 8;
            wf.nAvgBytesPerSec = 48000 * 8;
            XAPO_LOCKFORPROCESS_BUFFER_PARAMETERS lp = { &wf, 256 };

            XMM_GUARD_BEGIN();
            HRESULT hr_bad = IXAPO_LockForProcess(xapo, 0, NULL, 0, NULL);
            HRESULT hr_ok = IXAPO_LockForProcess(xapo, 1, &lp, 1, &lp);
            IXAPO_Reset(xapo);
            XMM_GUARD_END("FXLimiter LockForProcess+Reset");
            CHECK(hr_bad == E_INVALIDARG, "FXLimiter LockForProcess(0) hr=0x%08lx", (unsigned long)hr_bad);
            CHECK(hr_ok == S_OK, "FXLimiter LockForProcess(valid) hr=0x%08lx", (unsigned long)hr_ok);

            if (hr_ok == S_OK) {
                float samples[256 * 2];
                for (int i = 0; i < 256 * 2; i++) samples[i] = (i & 2) ? 2.0f : -2.0f;
                XAPO_PROCESS_BUFFER_PARAMETERS pb = { samples, XAPO_BUFFER_VALID, 256 };
                XMM_GUARD_BEGIN();
                IXAPO_Process(xapo, 1, &pb, 1, &pb, TRUE);
                IXAPO_UnlockForProcess(xapo);
                XMM_GUARD_END("FXLimiter Process+Unlock");
                float max_abs = 0.0f;
                for (int i = 0; i < 256 * 2; i++) {
                    float a = fabsf(samples[i]);
                    if (a > max_abs) max_abs = a;
                }
                CHECK(max_abs > 0.1f && max_abs <= 1.0f, "FXLimiter limited max_abs=%f", max_abs);
            }
            IXAPO_Release(xapo);
        }
    }

    /* 4b. SourceVoice: SetSourceSampleRate (invalid, fast no-FX, slow FX relock) + FlushSourceBuffers */
    IXAudio2 *eng = NULL;
    hr = pXAudio2Create(&eng, 0, XAUDIO2_DEFAULT_PROCESSOR);
    CHECK(hr == S_OK && eng != NULL, "XAudio2Create hr=0x%08lx", (unsigned long)hr);
    if (hr == S_OK && eng) {
        IXAudio2MasteringVoice *mv = NULL;
        hr = IXAudio2_CreateMasteringVoice(eng, &mv, 2, 48000, 0, NULL, NULL, AudioCategory_GameEffects);
        CHECK(hr == S_OK && mv != NULL, "CreateMasteringVoice hr=0x%08lx", (unsigned long)hr);
        if (hr == S_OK && mv) {
            WAVEFORMATEX pcm;
            memset(&pcm, 0, sizeof(pcm));
            pcm.wFormatTag = WAVE_FORMAT_PCM;
            pcm.nChannels = 2;
            pcm.nSamplesPerSec = 48000;
            pcm.wBitsPerSample = 16;
            pcm.nBlockAlign = 4;
            pcm.nAvgBytesPerSec = 48000 * 4;

            IXAudio2SourceVoice *sv = NULL;
            hr = IXAudio2_CreateSourceVoice(eng, &sv, &pcm, 0, 2.0f, &g_vc, NULL, NULL);
            CHECK(hr == S_OK && sv != NULL, "CreateSourceVoice hr=0x%08lx", (unsigned long)hr);
            if (hr == S_OK && sv) {
                /* Invalid & fast-path SetSourceSampleRate (0-spill) */
                {
                    XMM_GUARD_BEGIN();
                    HRESULT hr_lo = IXAudio2SourceVoice_SetSourceSampleRate(sv, 100);
                    HRESULT hr_hi = IXAudio2SourceVoice_SetSourceSampleRate(sv, 999999);
                    HRESULT hr_44 = IXAudio2SourceVoice_SetSourceSampleRate(sv, 44100);
                    HRESULT hr_48 = IXAudio2SourceVoice_SetSourceSampleRate(sv, 48000);
                    XMM_GUARD_END("SetSourceSampleRate fast");
                    CHECK(hr_lo == XAUDIO2_E_INVALID_CALL && hr_hi == XAUDIO2_E_INVALID_CALL,
                          "SetSourceSampleRate invalid lo=0x%08lx hi=0x%08lx", (unsigned long)hr_lo, (unsigned long)hr_hi);
                    CHECK(hr_44 == S_OK && hr_48 == S_OK, "SetSourceSampleRate fast 44=0x%08lx 48=0x%08lx",
                          (unsigned long)hr_44, (unsigned long)hr_48);
                }

                XAUDIO2_VOICE_DETAILS vd;
                IXAudio2SourceVoice_GetVoiceDetails(sv, &vd);
                CHECK(vd.InputSampleRate == 48000, "InputSampleRate=%u", vd.InputSampleRate);

                /* FX chain attached + SetSourceSampleRate */
                if (fx_unk) {
                    XAUDIO2_EFFECT_DESCRIPTOR ed = { fx_unk, TRUE, 2 };
                    XAUDIO2_EFFECT_CHAIN ec = { 1, &ed };
                    hr = IXAudio2SourceVoice_SetEffectChain(sv, &ec);
                    CHECK(hr == S_OK, "SetEffectChain hr=0x%08lx", (unsigned long)hr);
                    if (hr == S_OK) {
                        XMM_GUARD_BEGIN();
                        HRESULT hr_fx = IXAudio2SourceVoice_SetSourceSampleRate(sv, 22050);
                        XMM_GUARD_END("SetSourceSampleRate with FX");
                        CHECK(hr_fx == S_OK, "SetSourceSampleRate(22050) with FX hr=0x%08lx", (unsigned long)hr_fx);
                        IXAudio2SourceVoice_GetVoiceDetails(sv, &vd);
                        CHECK(vd.InputSampleRate == 22050, "InputSampleRate after FX=%u", vd.InputSampleRate);
                        IXAudio2SourceVoice_SetEffectChain(sv, NULL);
                    }
                }

                /* Empty sends + attached XAPO: SetSourceSampleRate MUST re-lock XAPO at new rate and propagate errors */
                {
                    SpyXapo spy = { { &g_spy_vtbl }, 1, 0, 22050, 0 };
                    XAUDIO2_VOICE_SENDS empty_sends = { 0, NULL };
                    HRESULT hr_s0 = IXAudio2SourceVoice_SetOutputVoices(sv, &empty_sends);
                    CHECK(hr_s0 == S_OK, "SetOutputVoices(empty) hr=0x%08lx", (unsigned long)hr_s0);
                    HRESULT hr_r0 = IXAudio2SourceVoice_SetSourceSampleRate(sv, 48000);
                    CHECK(hr_r0 == S_OK, "SetSourceSampleRate(48000) before spy FX hr=0x%08lx", (unsigned long)hr_r0);
                    XAUDIO2_EFFECT_DESCRIPTOR ed = { (IUnknown *)&spy, TRUE, 2 };
                    XAUDIO2_EFFECT_CHAIN ec = { 1, &ed };
                    HRESULT hr_ec = IXAudio2SourceVoice_SetEffectChain(sv, &ec);
                    CHECK(hr_ec == S_OK && spy.last_rate == 48000, "SetEffectChain(spy) hr=0x%08lx rate=%u",
                          (unsigned long)hr_ec, spy.last_rate);
                    if (hr_ec == S_OK) {
                        LONG before_locks = spy.lock_calls;
                        XMM_GUARD_BEGIN();
                        HRESULT hr_ok_44 = IXAudio2SourceVoice_SetSourceSampleRate(sv, 44100);
                        HRESULT hr_rej_22 = IXAudio2SourceVoice_SetSourceSampleRate(sv, 22050);
                        XMM_GUARD_END("SetSourceSampleRate empty-sends XAPO relock");
                        CHECK(hr_ok_44 == S_OK && spy.last_rate == 44100 && spy.lock_calls > before_locks,
                              "empty-sends relock hr=0x%08lx rate=%u locks=%ld->%ld",
                              (unsigned long)hr_ok_44, spy.last_rate, before_locks, spy.lock_calls);
                        CHECK(FAILED(hr_rej_22), "empty-sends XAPO rejection hr=0x%08lx", (unsigned long)hr_rej_22);
                        IXAudio2SourceVoice_GetVoiceDetails(sv, &vd);
                        CHECK(vd.InputSampleRate == 44100, "empty-sends rollback InputSampleRate=%u", vd.InputSampleRate);
                        IXAudio2SourceVoice_SetEffectChain(sv, NULL);
                    }
                    IXAudio2SourceVoice_SetOutputVoices(sv, NULL);
                }

                /* Queue buffers -> SetSourceSampleRate rejected -> FlushSourceBuffers -> succeeds again */
                static INT16 silence[1024];
                for (int i = 0; i < 4; i++) {
                    XAUDIO2_BUFFER b;
                    memset(&b, 0, sizeof(b));
                    b.AudioBytes = sizeof(silence);
                    b.pAudioData = (const BYTE *)silence;
                    b.pContext = (void *)(uintptr_t)(0x101 + i);
                    hr = IXAudio2SourceVoice_SubmitSourceBuffer(sv, &b, NULL);
                    CHECK(hr == S_OK, "SubmitSourceBuffer[%d] hr=0x%08lx", i, (unsigned long)hr);
                }
                {
                    XMM_GUARD_BEGIN();
                    HRESULT hr_queued = IXAudio2SourceVoice_SetSourceSampleRate(sv, 48000);
                    HRESULT hr_flush = IXAudio2SourceVoice_FlushSourceBuffers(sv);
                    HRESULT hr_flush_empty = IXAudio2SourceVoice_FlushSourceBuffers(sv);
                    HRESULT hr_after = IXAudio2SourceVoice_SetSourceSampleRate(sv, 48000);
                    XMM_GUARD_END("FlushSourceBuffers + SetSourceSampleRate");
                    CHECK(hr_queued == XAUDIO2_E_INVALID_CALL, "SetSourceSampleRate while queued hr=0x%08lx", (unsigned long)hr_queued);
                    CHECK(hr_flush == S_OK && hr_flush_empty == S_OK, "FlushSourceBuffers hr=0x%08lx empty=0x%08lx",
                          (unsigned long)hr_flush, (unsigned long)hr_flush_empty);
                    CHECK(hr_after == S_OK, "SetSourceSampleRate after flush hr=0x%08lx", (unsigned long)hr_after);
                }

                XAUDIO2_VOICE_STATE vst;
                IXAudio2SourceVoice_GetState(sv, &vst, 0);
                CHECK(vst.BuffersQueued == 0, "BuffersQueued after flush=%u", vst.BuffersQueued);

                IXAudio2SourceVoice_DestroyVoice(sv);
            }
            IXAudio2MasteringVoice_DestroyVoice(mv);
        }
        IXAudio2_Release(eng);
    }
    if (fx_unk) IUnknown_Release(fx_unk);
}

/* ------------------------------------------------------------------ 5. rpcrt4_ext.cpp (SysvScopedLock + kept ScopedLock) */
typedef LONG (WINAPI *RpcMgmtSetCancelTimeout_fn)(LONG);
typedef LONG (WINAPI *RpcMgmtSetAuthorizationFn_fn)(void *);
typedef LONG (WINAPI *RpcObjectSetType_fn)(const GUID *, const GUID *);
typedef LONG (WINAPI *RpcObjectInqType_fn)(const GUID *, GUID *);
typedef LONG (WINAPI *RpcObjectSetInqFn_fn)(void *);
typedef LONG (WINAPI *RpcMgmtEpEltInqBegin_fn)(void *, ULONG, const void *, ULONG, const GUID *, void **);
typedef LONG (WINAPI *RpcMgmtEpEltInqNextA_fn)(void *, void *, void **, GUID *, char **);
typedef LONG (WINAPI *RpcMgmtEpEltInqNextW_fn)(void *, void *, void **, GUID *, WCHAR **);
typedef LONG (WINAPI *RpcMgmtEpEltInqDone_fn)(void **);
typedef LONG (WINAPI *RpcServerInterfaceGroupCreateA_fn)(void *, ULONG, void *, ULONG, ULONG, void *, void *, void **);
typedef LONG (WINAPI *RpcServerInterfaceGroupActivate_fn)(void *);
typedef LONG (WINAPI *RpcServerInterfaceGroupDeactivate_fn)(void *, ULONG);
typedef LONG (WINAPI *RpcServerInterfaceGroupClose_fn)(void *);
typedef LONG (WINAPI *I_RpcConnectionSetSockBuffSize_fn)(ULONG, ULONG);
typedef LONG (WINAPI *I_RpcConnectionInqSockBuffSize_fn)(ULONG *, ULONG *);
typedef LONG (WINAPI *I_RpcServerAllocateIpPort_fn)(ULONG, USHORT *);
typedef void *(WINAPI *I_RpcServerInqAddressChangeFn_fn)(void);
typedef LONG (WINAPI *I_RpcServerSetAddressChangeFn_fn)(void *);
typedef LONG (WINAPI *I_RpcMgmtEnableDedicatedThreadPool_fn)(void);
typedef LONG (WINAPI *I_RpcMgmtQueryDedicatedThreadPool_fn)(void);
typedef LONG (WINAPI *I_RpcSetDCOMAppId_fn)(const GUID *);
typedef LONG (WINAPI *I_RpcTurnOnEEInfoPropagation_fn)(void);
typedef HRESULT (WINAPI *NdrpReleaseTypeFormatString_fn)(void *);
typedef HRESULT (WINAPI *NdrpReleaseTypeGenCookie_fn)(void *);
typedef void (WINAPI *GlobalMutex_fn)(void);
typedef void (WINAPI *RpcSsDontSerializeContext_fn)(void);
typedef LONG (WINAPI *RpcSmEnableAllocate_fn)(void);
typedef void *(WINAPI *RpcSmAllocate_fn)(size_t, LONG *);
typedef LONG (WINAPI *RpcSmFree_fn)(void *);
typedef LONG (WINAPI *RpcSmDisableAllocate_fn)(void);

static void test_rpcrt4(void)
{
    HMODULE rpc = LoadLibraryA("rpcrt4.dll");
    CHECK(rpc != NULL, "LoadLibraryA rpcrt4.dll");
    if (!rpc) return;

    #define RP(name) name##_fn p_##name = (name##_fn)GetProcAddress(rpc, #name); CHECK(p_##name != NULL, "GetProcAddress %s", #name)
    RP(RpcMgmtSetCancelTimeout);
    RP(RpcMgmtSetAuthorizationFn);
    RP(RpcObjectSetType);
    RP(RpcObjectInqType);
    RP(RpcObjectSetInqFn);
    RP(RpcMgmtEpEltInqBegin);
    RP(RpcMgmtEpEltInqNextA);
    RP(RpcMgmtEpEltInqNextW);
    RP(RpcMgmtEpEltInqDone);
    RP(RpcServerInterfaceGroupCreateA);
    RP(RpcServerInterfaceGroupActivate);
    RP(RpcServerInterfaceGroupDeactivate);
    RP(RpcServerInterfaceGroupClose);
    RP(I_RpcConnectionSetSockBuffSize);
    RP(I_RpcConnectionInqSockBuffSize);
    RP(I_RpcServerAllocateIpPort);
    RP(I_RpcServerInqAddressChangeFn);
    RP(I_RpcServerSetAddressChangeFn);
    RP(I_RpcMgmtEnableDedicatedThreadPool);
    RP(I_RpcMgmtQueryDedicatedThreadPool);
    RP(I_RpcSetDCOMAppId);
    RP(I_RpcTurnOnEEInfoPropagation);
    RP(NdrpReleaseTypeFormatString);
    RP(NdrpReleaseTypeGenCookie);
    RP(RpcSsDontSerializeContext);
    RP(RpcSmEnableAllocate);
    RP(RpcSmAllocate);
    RP(RpcSmFree);
    RP(RpcSmDisableAllocate);
    GlobalMutex_fn p_GlobalMutexRequestExternal = (GlobalMutex_fn)GetProcAddress(rpc, "GlobalMutexRequestExternal");
    GlobalMutex_fn p_GlobalMutexClearExternal = (GlobalMutex_fn)GetProcAddress(rpc, "GlobalMutexClearExternal");
    CHECK(p_GlobalMutexRequestExternal && p_GlobalMutexClearExternal, "GetProcAddress GlobalMutex*External");
    #undef RP

    /* Object type map (SetType = SysvScopedLock, InqType = kept ScopedLock) */
    if (p_RpcObjectSetType && p_RpcObjectInqType && p_RpcObjectSetInqFn) {
        static const GUID obj_g = { 0x11223344, 0x5566, 0x7788, { 1, 2, 3, 4, 5, 6, 7, 8 } };
        static const GUID typ_g = { 0xaabbccdd, 0xeeff, 0x0011, { 8, 7, 6, 5, 4, 3, 2, 1 } };
        GUID out_g;
        memset(&out_g, 0, sizeof(out_g));
        XMM_GUARD_BEGIN();
        LONG r1 = p_RpcObjectSetType(&obj_g, &typ_g);
        LONG r2 = p_RpcObjectInqType(&obj_g, &out_g);
        LONG r3 = p_RpcObjectSetType(&obj_g, NULL);
        LONG r4 = p_RpcObjectSetInqFn(NULL);
        XMM_GUARD_END("RpcObject*");
        CHECK(r1 == 0 && r2 == 0 && memcmp(&out_g, &typ_g, sizeof(GUID)) == 0, "RpcObjectSet/InqType r1=%ld r2=%ld", r1, r2);
        CHECK(r3 == 0 && r4 == 0, "RpcObject cleanup r3=%ld r4=%ld", r3, r4);
    }

    /* EP inquiry (Begin/Done = SysvScopedLock, NextA/NextW + ep_inq_valid = kept ScopedLock) */
    if (p_RpcMgmtEpEltInqBegin && p_RpcMgmtEpEltInqNextA && p_RpcMgmtEpEltInqNextW && p_RpcMgmtEpEltInqDone) {
        void *ctx = NULL;
        BYTE ifid_buf[64];
        memset(ifid_buf, 0, sizeof(ifid_buf));
        XMM_GUARD_BEGIN();
        LONG rb = p_RpcMgmtEpEltInqBegin(NULL, 0, NULL, 0, NULL, &ctx);
        LONG rna = ctx ? p_RpcMgmtEpEltInqNextA(ctx, ifid_buf, NULL, NULL, NULL) : -1;
        LONG rnw = ctx ? p_RpcMgmtEpEltInqNextW(ctx, ifid_buf, NULL, NULL, NULL) : -1;
        LONG rd = ctx ? p_RpcMgmtEpEltInqDone(&ctx) : -1;
        XMM_GUARD_END("RpcMgmtEpEltInq*");
        CHECK(rb == 0 && rna == 1772 /* RPC_X_NO_MORE_ENTRIES */ && rnw == 1772 && rd == 0 && ctx == NULL,
              "EpEltInq rb=%ld rna=%ld rnw=%ld rd=%ld", rb, rna, rnw, rd);
    }

    /* InterfaceGroup (CreateA/Close = SysvScopedLock, Activate/Deactivate = kept ScopedLock) */
    if (p_RpcServerInterfaceGroupCreateA && p_RpcServerInterfaceGroupActivate &&
        p_RpcServerInterfaceGroupDeactivate && p_RpcServerInterfaceGroupClose) {
        void *grp = NULL;
        XMM_GUARD_BEGIN();
        LONG rc = p_RpcServerInterfaceGroupCreateA(NULL, 0, NULL, 0, 0, NULL, NULL, &grp);
        LONG ra = grp ? p_RpcServerInterfaceGroupActivate(grp) : -1;
        LONG rd = grp ? p_RpcServerInterfaceGroupDeactivate(grp, 0) : -1;
        LONG rx = grp ? p_RpcServerInterfaceGroupClose(grp) : -1;
        XMM_GUARD_END("RpcServerInterfaceGroup*");
        CHECK(rc == 0 && ra == 0 && rd == 0 && rx == 0, "IfGroup rc=%ld ra=%ld rd=%ld rx=%ld", rc, ra, rd, rx);
    }

    /* Low-level I_Rpc*, Ndrp*, GlobalMutex*, RpcSm* */
    if (p_I_RpcConnectionSetSockBuffSize && p_I_RpcConnectionInqSockBuffSize &&
        p_I_RpcServerAllocateIpPort && p_I_RpcServerSetAddressChangeFn && p_I_RpcServerInqAddressChangeFn &&
        p_I_RpcMgmtEnableDedicatedThreadPool && p_I_RpcMgmtQueryDedicatedThreadPool &&
        p_I_RpcSetDCOMAppId && p_I_RpcTurnOnEEInfoPropagation &&
        p_NdrpReleaseTypeFormatString && p_NdrpReleaseTypeGenCookie &&
        p_RpcMgmtSetCancelTimeout && p_RpcMgmtSetAuthorizationFn &&
        p_GlobalMutexRequestExternal && p_GlobalMutexClearExternal) {
        ULONG rsz = 0, ssz = 0;
        USHORT port = 0;
        static const GUID appid = { 0x12345678, 0x9abc, 0xdef0, { 1, 1, 2, 2, 3, 3, 4, 4 } };
        XMM_GUARD_BEGIN();
        LONG r_sb = p_I_RpcConnectionSetSockBuffSize(65536, 32768);
        LONG r_qi = p_I_RpcConnectionInqSockBuffSize(&rsz, &ssz);
        LONG r_ip = p_I_RpcServerAllocateIpPort(0, &port);
        LONG r_sa = p_I_RpcServerSetAddressChangeFn((void *)(uintptr_t)0x1234);
        void *fn_a = p_I_RpcServerInqAddressChangeFn();
        p_I_RpcServerSetAddressChangeFn(NULL);
        LONG r_dp = p_I_RpcMgmtEnableDedicatedThreadPool();
        LONG r_qp = p_I_RpcMgmtQueryDedicatedThreadPool();
        LONG r_id = p_I_RpcSetDCOMAppId(&appid);
        LONG r_ee = p_I_RpcTurnOnEEInfoPropagation();
        LONG r_ct = p_RpcMgmtSetCancelTimeout(5);
        LONG r_au = p_RpcMgmtSetAuthorizationFn(NULL);
        HRESULT hr_f = p_NdrpReleaseTypeFormatString(NULL);
        HRESULT hr_c = p_NdrpReleaseTypeGenCookie(NULL);
        p_GlobalMutexRequestExternal();
        p_GlobalMutexClearExternal();
        XMM_GUARD_END("I_Rpc/Ndrp/GlobalMutex");
        CHECK(r_sb == 0 && r_qi == 0 && rsz == 65536 && ssz == 32768, "SockBuff r=%ld/%ld %lu/%lu", r_sb, r_qi, rsz, ssz);
        CHECK(r_ip == 0 && port != 0, "AllocateIpPort r=%ld port=%u", r_ip, port);
        CHECK(r_sa == 0 && fn_a == (void *)(uintptr_t)0x1234, "AddrChangeFn r=%ld fn=%p", r_sa, fn_a);
        CHECK(r_dp == 0 && (r_qp == 0 || r_qp == 1), "DedicatedThreadPool r=%ld/%ld", r_dp, r_qp);
        CHECK(r_id == 0 && r_ee == 0 && r_ct == 0 && r_au == 0, "I_Rpc misc %ld/%ld/%ld/%ld", r_id, r_ee, r_ct, r_au);
        CHECK(hr_f == S_OK && hr_c == E_INVALIDARG, "NdrpRelease(NULL) f=0x%08lx c=0x%08lx", (unsigned long)hr_f, (unsigned long)hr_c);
    }

    /* RpcSm* allocator + RpcSsDontSerializeContext (SysvScopedLock converted!) */
    if (p_RpcSsDontSerializeContext && p_RpcSmEnableAllocate && p_RpcSmAllocate && p_RpcSmFree && p_RpcSmDisableAllocate) {
        LONG st_alloc = -1;
        XMM_GUARD_BEGIN();
        p_RpcSsDontSerializeContext();
        LONG r_en = p_RpcSmEnableAllocate();
        void *mem = p_RpcSmAllocate(128, &st_alloc);
        LONG r_fr = mem ? p_RpcSmFree(mem) : -1;
        LONG r_dis = p_RpcSmDisableAllocate();
        XMM_GUARD_END("RpcSm*");
        CHECK(r_en == 0 && mem != NULL && st_alloc == 0 && r_fr == 0 && r_dis == 0,
              "RpcSm en=%ld mem=%p st=%ld fr=%ld dis=%ld", r_en, mem, st_alloc, r_fr, r_dis);
    }
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    test_display_config();
    test_nt_alert_resume_thread();
    test_sysinfo_topo();
    test_xaudio2();
    test_rpcrt4();

    if (SUCCEEDED(hr)) CoUninitialize();
    if (g_fails != 0) {
        fprintf(stderr, "TEST_H85_P3_PERF1_1440 FAILED (%ld/%ld failed)\n", (long)g_fails, (long)g_checks);
        return 1;
    }
    printf("TEST_H85_P3_PERF1_1440 OK (%ld checks)\n", (long)g_checks);
    return 0;
}
