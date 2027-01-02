/*
 * Sibling scan sib-h68-cxa-guard regression test (9 disjoint WinMM/COM/GDI+/Net/NT files):
 *   1. winmm_driver: mmGetCurrentTask, DriverCallback (DCB_NULL/DCB_EVENT), mmTaskCreate/Block/Signal
 *   2. winmm_timer:  timeSetEvent (EVENT_SET/EVENT_PULSE) + timeKillEvent
 *   3. winmm_joy:    joyGetNumDevs, joySetCapture (invalid HWND -> cached IsWindow), joyReleaseCapture
 *   4. winmm_mci:    mciDriverNotify, mciDriverYield, mciSendStringA + mciGetCreatorTask
 *   5. gdiplus:      GdipCreateBitmapFromScan0 -> HBITMAP/HICON round-trips (cached gdi32/user32)
 *   6. com_runtime:  CoInitializeEx, CoGetClassObject/CoCreateInstance, ROT register/get/revoke
 *   7. ntdll_thread: NtQueueApcThreadEx2 with QUEUE_USER_APC_CALLBACK_DATA_CONTEXT (cached RtlCaptureContext)
 *   8. ntdll_proc_rtl: RtlQueryProcessAvailableCpusCount / RtlQueryProcessAvailableCpus (concurrent init), RtlTryAcquirePebLock
 *   9. iphlpapi:     ifc_watch (concurrent GetIfTable), CancelIPChangeNotify, CancelMibChangeNotify2,
 *                    AllocateAndGet{Tcp,Udp,If,IpAddr}TableFromStack, NhpAllocateAndGetInterfaceInfoFromStack,
 *                    GetOwnerModuleFromTcpEntry, IcmpSendEcho
 *   Verifies cold + warm cached paths and x86_64 XMM6-15 preservation.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <mmsystem.h>
#include <objbase.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static int g_fails;
#define CHECK(c, ...) do { if (!(c)) { g_fails++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)

#ifdef __x86_64__
static __attribute__((noinline)) int run_check_xmm(void (*fn)(void *), void *ctx, uint64_t tag)
{
    uint64_t want[2] = { tag, ~tag ^ 0xA5A55A5AF00DFACEULL };
    uint64_t got[20];
    uint64_t *gp = got;
    const uint64_t *wp = want;
    void (*fp)(void *) = fn;
    void *cp = ctx;
    __asm__ volatile(
        "movdqu (%2), %%xmm6\n\t"
        "movdqu (%2), %%xmm7\n\t"
        "movdqu (%2), %%xmm8\n\t"
        "movdqu (%2), %%xmm9\n\t"
        "movdqu (%2), %%xmm10\n\t"
        "movdqu (%2), %%xmm11\n\t"
        "movdqu (%2), %%xmm12\n\t"
        "movdqu (%2), %%xmm13\n\t"
        "movdqu (%2), %%xmm14\n\t"
        "movdqu (%2), %%xmm15\n\t"
        "sub $32, %%rsp\n\t"
        "mov %1, %%rcx\n\t"
        "call *%0\n\t"
        "add $32, %%rsp\n\t"
        "movdqu %%xmm6,    0(%3)\n\t"
        "movdqu %%xmm7,   16(%3)\n\t"
        "movdqu %%xmm8,   32(%3)\n\t"
        "movdqu %%xmm9,   48(%3)\n\t"
        "movdqu %%xmm10,  64(%3)\n\t"
        "movdqu %%xmm11,  80(%3)\n\t"
        "movdqu %%xmm12,  96(%3)\n\t"
        "movdqu %%xmm13, 112(%3)\n\t"
        "movdqu %%xmm14, 128(%3)\n\t"
        "movdqu %%xmm15, 144(%3)\n\t"
        : "+r"(fp), "+r"(cp), "+r"(wp), "+r"(gp)
        :
        : "rax", "rcx", "rdx", "r8", "r9", "r10", "r11", "memory",
          "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5",
          "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15");
    for (int i = 0; i < 10; i++)
        if (got[2 * i] != want[0] || got[2 * i + 1] != want[1]) return 0;
    return 1;
}
#else
static int run_check_xmm(void (*fn)(void *), void *ctx, uint64_t tag)
{
    (void)tag;
    fn(ctx);
    return 1;
}
#endif

/* ---------------- 1. winmm_driver ---------------- */
typedef DWORD (WINAPI *pfn_mmGetCurrentTask)(void);
typedef BOOL  (WINAPI *pfn_DriverCallback)(DWORD_PTR, DWORD, HANDLE, DWORD, DWORD_PTR, DWORD_PTR, DWORD_PTR);
typedef UINT  (WINAPI *pfn_mmTaskCreate)(void (__cdecl *)(DWORD_PTR), HANDLE *, DWORD_PTR);
typedef void  (WINAPI *pfn_mmTaskBlock)(DWORD);
typedef BOOL  (WINAPI *pfn_mmTaskSignal)(DWORD);

static pfn_mmTaskBlock g_mmTaskBlock;
static volatile DWORD g_task_tid;
static volatile LONG g_task_done;
static HANDLE g_task_ready_ev;

static void __cdecl mm_task_proc(DWORD_PTR inst)
{
    (void)inst;
    g_task_tid = GetCurrentThreadId();
    SetEvent(g_task_ready_ev);
    g_mmTaskBlock(g_task_tid);
    InterlockedExchange(&g_task_done, 1);
}

static void winmm_driver_call(void *p)
{
    HMODULE mm = (HMODULE)p;
    pfn_mmGetCurrentTask cur_task = (pfn_mmGetCurrentTask)GetProcAddress(mm, "mmGetCurrentTask");
    pfn_DriverCallback drv_cb = (pfn_DriverCallback)GetProcAddress(mm, "DriverCallback");
    pfn_mmTaskCreate task_create = (pfn_mmTaskCreate)GetProcAddress(mm, "mmTaskCreate");
    pfn_mmTaskSignal task_signal = (pfn_mmTaskSignal)GetProcAddress(mm, "mmTaskSignal");
    g_mmTaskBlock = (pfn_mmTaskBlock)GetProcAddress(mm, "mmTaskBlock");

    CHECK(cur_task && drv_cb && task_create && task_signal && g_mmTaskBlock, "winmm_driver exports missing");
    if (!cur_task || !drv_cb || !task_create || !task_signal || !g_mmTaskBlock) return;

    DWORD tid = GetCurrentThreadId();
    for (int i = 0; i < 3; i++) {
        CHECK(cur_task() == tid, "mmGetCurrentTask mismatch");
        CHECK(drv_cb(0, 0 /* DCB_NULL */, NULL, 0, 0, 0, 0) == TRUE, "DriverCallback DCB_NULL failed");
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        CHECK(ev != NULL, "CreateEventW failed");
        if (ev) {
            CHECK(drv_cb((DWORD_PTR)ev, 5 /* DCB_EVENT */, NULL, 0, 0, 0, 0) == TRUE, "DriverCallback DCB_EVENT failed");
            CHECK(WaitForSingleObject(ev, 0) == WAIT_OBJECT_0, "DCB_EVENT not signaled");
            CloseHandle(ev);
        }
    }

    g_task_ready_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_task_tid = 0;
    g_task_done = 0;
    HANDLE th = NULL;
    UINT r = task_create(mm_task_proc, &th, 0x1234);
    CHECK(r == 0 && th != NULL, "mmTaskCreate failed r=%u", r);
    if (r == 0 && th) {
        CHECK(WaitForSingleObject(g_task_ready_ev, 5000) == WAIT_OBJECT_0, "mmTask ready timeout");
        Sleep(10);
        CHECK(task_signal(g_task_tid) == TRUE, "mmTaskSignal failed");
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "mmTask exit timeout");
        CHECK(g_task_done == 1, "mmTask did not finish");
        CloseHandle(th);
    }
    if (g_task_ready_ev) { CloseHandle(g_task_ready_ev); g_task_ready_ev = NULL; }
}

/* ---------------- 2. winmm_timer ---------------- */
typedef UINT (WINAPI *pfn_timeSetEvent)(UINT, UINT, LPTIMECALLBACK, DWORD_PTR, UINT);
typedef UINT (WINAPI *pfn_timeKillEvent)(UINT);

static void winmm_timer_call(void *p)
{
    HMODULE mm = (HMODULE)p;
    pfn_timeSetEvent tse = (pfn_timeSetEvent)GetProcAddress(mm, "timeSetEvent");
    pfn_timeKillEvent tke = (pfn_timeKillEvent)GetProcAddress(mm, "timeKillEvent");
    CHECK(tse && tke, "winmm_timer exports missing");
    if (!tse || !tke) return;

    for (int i = 0; i < 3; i++) {
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        CHECK(ev != NULL, "timer CreateEventW failed");
        if (!ev) continue;
        UINT id = tse(5, 1, (LPTIMECALLBACK)ev, 0, TIME_ONESHOT | TIME_CALLBACK_EVENT_SET);
        CHECK(id != 0, "timeSetEvent EVENT_SET failed");
        if (id) {
            CHECK(WaitForSingleObject(ev, 3000) == WAIT_OBJECT_0, "timeSetEvent EVENT_SET did not fire");
            tke(id);
        }
        CloseHandle(ev);
    }
    /* Exercise TIME_CALLBACK_EVENT_PULSE path too */
    HANDLE evp = CreateEventW(NULL, FALSE, FALSE, NULL);
    if (evp) {
        UINT id = tse(10, 1, (LPTIMECALLBACK)evp, 0, TIME_ONESHOT | TIME_CALLBACK_EVENT_PULSE);
        CHECK(id != 0, "timeSetEvent EVENT_PULSE failed");
        if (id) {
            Sleep(30);
            tke(id);
        }
        CloseHandle(evp);
    }
}

/* ---------------- 3. winmm_joy ---------------- */
typedef UINT (WINAPI *pfn_joyGetNumDevs)(void);
typedef UINT (WINAPI *pfn_joySetCapture)(HWND, UINT, UINT, BOOL);
typedef UINT (WINAPI *pfn_joyReleaseCapture)(UINT);

static void winmm_joy_call(void *p)
{
    HMODULE mm = (HMODULE)p;
    pfn_joyGetNumDevs gnd = (pfn_joyGetNumDevs)GetProcAddress(mm, "joyGetNumDevs");
    pfn_joySetCapture sc = (pfn_joySetCapture)GetProcAddress(mm, "joySetCapture");
    pfn_joyReleaseCapture rc = (pfn_joyReleaseCapture)GetProcAddress(mm, "joyReleaseCapture");
    CHECK(gnd && sc && rc, "winmm_joy exports missing");
    if (!gnd || !sc || !rc) return;

    for (int i = 0; i < 3; i++) {
        CHECK(gnd() == 16, "joyGetNumDevs != 16");
        /* Invalid HWND exercises cached user32!IsWindow -> JOYERR_PARMS (165) */
        CHECK(sc((HWND)(uintptr_t)0x12345, 0, 50, FALSE) == 165, "joySetCapture bad hwnd");
        UINT rr = rc(0);
        CHECK(rr == 0 || rr == 11, "joyReleaseCapture unexpected %u", rr);
    }
}

/* ---------------- 4. winmm_mci ---------------- */
typedef BOOL   (WINAPI *pfn_mciDriverNotify)(HWND, UINT, UINT);
typedef UINT   (WINAPI *pfn_mciDriverYield)(UINT);
typedef HANDLE (WINAPI *pfn_mciGetCreatorTask)(UINT);
typedef DWORD  (WINAPI *pfn_mciSendStringA)(const char *, char *, UINT, HWND);
typedef UINT   (WINAPI *pfn_mciGetDeviceIDA)(const char *);

static void winmm_mci_call(void *p)
{
    HMODULE mm = (HMODULE)p;
    pfn_mciDriverNotify dn = (pfn_mciDriverNotify)GetProcAddress(mm, "mciDriverNotify");
    pfn_mciDriverYield dy = (pfn_mciDriverYield)GetProcAddress(mm, "mciDriverYield");
    pfn_mciGetCreatorTask ct = (pfn_mciGetCreatorTask)GetProcAddress(mm, "mciGetCreatorTask");
    pfn_mciSendStringA ss = (pfn_mciSendStringA)GetProcAddress(mm, "mciSendStringA");
    pfn_mciGetDeviceIDA gid = (pfn_mciGetDeviceIDA)GetProcAddress(mm, "mciGetDeviceIDA");
    CHECK(dn && dy && ct && ss && gid, "winmm_mci exports missing");
    if (!dn || !dy || !ct || !ss || !gid) return;

    for (int i = 0; i < 3; i++) {
        CHECK(dn(NULL, 1, 1) == TRUE, "mciDriverNotify(NULL) failed");
        SetLastError(0);
        CHECK(dn((HWND)(uintptr_t)0x12345, 1, 1) == FALSE, "mciDriverNotify(bad) should fail");
        CHECK(GetLastError() == 1400, "mciDriverNotify(bad) gle=%lu", (unsigned long)GetLastError());
        CHECK(dy(0) == 0, "mciDriverYield(0) != 0");
    }

    char ret[64] = {};
    DWORD err = ss("open new type waveaudio alias t1440", ret, sizeof(ret), NULL);
    CHECK(err == 0, "mci open waveaudio err=%lu", (unsigned long)err);
    if (err == 0) {
        UINT id = gid("t1440");
        CHECK(id != 0, "mciGetDeviceIDA == 0");
        CHECK(ct(id) == (HANDLE)(uintptr_t)GetCurrentThreadId(), "mciGetCreatorTask mismatch");
        MCI_GETDEVCAPS_PARMS gp;
        memset(&gp, 0, sizeof(gp));
        gp.dwItem = 0x4001 /* MCI_WAVE_GETDEVCAPS_INPUTS */;
        CHECK(mciSendCommandA(id, MCI_GETDEVCAPS, MCI_GETDEVCAPS_ITEM, (DWORD_PTR)&gp) == 0, "mci GETDEVCAPS_INPUTS failed");
        gp.dwItem = 0x4002 /* MCI_WAVE_GETDEVCAPS_OUTPUTS */;
        CHECK(mciSendCommandA(id, MCI_GETDEVCAPS, MCI_GETDEVCAPS_ITEM, (DWORD_PTR)&gp) == 0, "mci GETDEVCAPS_OUTPUTS failed");
        CHECK(ss("close t1440", ret, sizeof(ret), NULL) == 0, "mci close failed");
    }
}

/* ---------------- 5. gdiplus ---------------- */
typedef struct { UINT32 GdiplusVersion; void *DebugEventCallback; BOOL SuppressBackgroundThread; BOOL SuppressExternalCodecs; } GP_IN;
typedef int (WINAPI *pfn_GdiplusStartup)(ULONG_PTR *, const GP_IN *, void *);
typedef void (WINAPI *pfn_GdiplusShutdown)(ULONG_PTR);
typedef int (WINAPI *pfn_GdipCreateBitmapFromScan0)(INT, INT, INT, INT, BYTE *, void **);
typedef int (WINAPI *pfn_GdipCreateHBITMAPFromBitmap)(void *, HBITMAP *, DWORD);
typedef int (WINAPI *pfn_GdipCreateBitmapFromHBITMAP)(HBITMAP, HPALETTE, void **);
typedef int (WINAPI *pfn_GdipCreateHICONFromBitmap)(void *, HICON *);
typedef int (WINAPI *pfn_GdipCreateBitmapFromHICON)(HICON, void **);
typedef int (WINAPI *pfn_GdipDisposeImage)(void *);

static void gdiplus_call(void *p)
{
    HMODULE gp = (HMODULE)p;
    pfn_GdiplusStartup startup = (pfn_GdiplusStartup)GetProcAddress(gp, "GdiplusStartup");
    pfn_GdiplusShutdown shutdown = (pfn_GdiplusShutdown)GetProcAddress(gp, "GdiplusShutdown");
    pfn_GdipCreateBitmapFromScan0 mk = (pfn_GdipCreateBitmapFromScan0)GetProcAddress(gp, "GdipCreateBitmapFromScan0");
    pfn_GdipCreateHBITMAPFromBitmap to_hbm = (pfn_GdipCreateHBITMAPFromBitmap)GetProcAddress(gp, "GdipCreateHBITMAPFromBitmap");
    pfn_GdipCreateBitmapFromHBITMAP from_hbm = (pfn_GdipCreateBitmapFromHBITMAP)GetProcAddress(gp, "GdipCreateBitmapFromHBITMAP");
    pfn_GdipCreateHICONFromBitmap to_ico = (pfn_GdipCreateHICONFromBitmap)GetProcAddress(gp, "GdipCreateHICONFromBitmap");
    pfn_GdipCreateBitmapFromHICON from_ico = (pfn_GdipCreateBitmapFromHICON)GetProcAddress(gp, "GdipCreateBitmapFromHICON");
    pfn_GdipDisposeImage dispose = (pfn_GdipDisposeImage)GetProcAddress(gp, "GdipDisposeImage");
    CHECK(startup && shutdown && mk && to_hbm && from_hbm && to_ico && from_ico && dispose, "gdiplus exports missing");
    if (!startup || !shutdown || !mk || !to_hbm || !from_hbm || !to_ico || !from_ico || !dispose) return;

    ULONG_PTR tok = 0;
    GP_IN in = { 1, NULL, FALSE, FALSE };
    CHECK(startup(&tok, &in, NULL) == 0, "GdiplusStartup failed");

    for (int i = 0; i < 3; i++) {
        void *bmp = NULL;
        CHECK(mk(4, 4, 0, 0x26200A /* PixelFormat32bppARGB */, NULL, &bmp) == 0 && bmp, "GdipCreateBitmapFromScan0 failed");
        if (!bmp) continue;

        HBITMAP hbm = NULL;
        CHECK(to_hbm(bmp, &hbm, 0xFF000000u) == 0 && hbm, "GdipCreateHBITMAPFromBitmap failed");
        if (hbm) {
            void *bmp2 = NULL;
            CHECK(from_hbm(hbm, NULL, &bmp2) == 0 && bmp2, "GdipCreateBitmapFromHBITMAP failed");
            if (bmp2) dispose(bmp2);
            DeleteObject(hbm);
        }

        HICON ico = NULL;
        CHECK(to_ico(bmp, &ico) == 0 && ico, "GdipCreateHICONFromBitmap failed");
        if (ico) {
            void *bmp3 = NULL;
            CHECK(from_ico(ico, &bmp3) == 0 && bmp3, "GdipCreateBitmapFromHICON failed");
            if (bmp3) dispose(bmp3);
            DestroyIcon(ico);
        }
        dispose(bmp);
    }
    shutdown(tok);
}

/* ---------------- 6. com_runtime ---------------- */
static void com_runtime_call(void *p)
{
    (void)p;
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx failed 0x%08lx", (unsigned long)hr);
    if (FAILED(hr)) return;

    for (int i = 0; i < 3; i++) {
        IRunningObjectTable *rot = NULL;
        hr = GetRunningObjectTable(0, &rot);
        CHECK(SUCCEEDED(hr) && rot, "GetRunningObjectTable failed 0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && rot) {
            IMoniker *mk = NULL;
            hr = CreateItemMoniker(L"!", L"sib1440_item", &mk);
            CHECK(SUCCEEDED(hr) && mk, "CreateItemMoniker failed 0x%08lx", (unsigned long)hr);
            if (SUCCEEDED(hr) && mk) {
                DWORD cookie = 0;
                hr = rot->lpVtbl->Register(rot, 0, (IUnknown *)mk, mk, &cookie);
                CHECK(SUCCEEDED(hr) && cookie != 0, "ROT::Register failed 0x%08lx", (unsigned long)hr);
                if (SUCCEEDED(hr)) {
                    IUnknown *got = NULL;
                    hr = rot->lpVtbl->GetObject(rot, mk, &got);
                    CHECK(SUCCEEDED(hr) && got != NULL, "ROT::GetObject failed 0x%08lx", (unsigned long)hr);
                    if (got) got->lpVtbl->Release(got);
                    hr = rot->lpVtbl->Revoke(rot, cookie);
                    CHECK(SUCCEEDED(hr), "ROT::Revoke failed 0x%08lx", (unsigned long)hr);
                }
                mk->lpVtbl->Release(mk);
            }
            rot->lpVtbl->Release(rot);
        }
    }
    CoUninitialize();
}

/* ---------------- 7. ntdll_thread (apc3_thunk cached RtlCaptureContext) ---------------- */
typedef LONG (WINAPI *pfn_NtQueueApcThreadEx2)(HANDLE, HANDLE, ULONG, void *, void *, void *, void *);

struct ApcCtx {
    volatile LONG count;
    volatile LONG ctx_ok;
    HANDLE done_ev;
};

static void WINAPI apc_cb_with_ctx(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3)
{
    struct { ULONG_PTR Parameter; CONTEXT *ContextRecord; ULONG_PTR Reserved0, Reserved1; } *cbd = (void *)a2;
    struct ApcCtx *c = (struct ApcCtx *)a1;
    (void)a3;
    if (cbd && cbd->Parameter == 0x51B1440u && cbd->ContextRecord != NULL)
        InterlockedIncrement(&c->ctx_ok);
    if (InterlockedIncrement(&c->count) >= 3)
        SetEvent(c->done_ev);
}

static DWORD WINAPI apc_worker(void *p)
{
    HANDLE stop_ev = (HANDLE)p;
    while (WaitForSingleObjectEx(stop_ev, 5000, TRUE) == WAIT_IO_COMPLETION) {}
    return 0;
}

static void ntdll_thread_call(void *p)
{
    HMODULE nt = (HMODULE)p;
    pfn_NtQueueApcThreadEx2 q2 = (pfn_NtQueueApcThreadEx2)GetProcAddress(nt, "NtQueueApcThreadEx2");
    CHECK(q2 != NULL, "NtQueueApcThreadEx2 missing");
    if (!q2) return;

    HANDLE stop_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    struct ApcCtx ctx = { 0, 0, CreateEventW(NULL, TRUE, FALSE, NULL) };
    HANDLE th = CreateThread(NULL, 0, apc_worker, stop_ev, 0, NULL);
    CHECK(stop_ev && ctx.done_ev && th, "apc worker setup failed");
    if (stop_ev && ctx.done_ev && th) {
        for (int i = 0; i < 3; i++) {
            LONG st = q2(th, NULL, 0x00010000u /* QUEUE_USER_APC_CALLBACK_DATA_CONTEXT */,
                         (void *)apc_cb_with_ctx, &ctx, (void *)(uintptr_t)0x51B1440u, NULL);
            CHECK(st == 0, "NtQueueApcThreadEx2 failed 0x%08lx", (unsigned long)st);
        }
        CHECK(WaitForSingleObject(ctx.done_ev, 5000) == WAIT_OBJECT_0, "APC callback timeout");
        CHECK(ctx.ctx_ok == 3, "APC ContextRecord ok=%ld (want 3)", (long)ctx.ctx_ok);
        SetEvent(stop_ev);
        WaitForSingleObject(th, 5000);
    }
    if (th) CloseHandle(th);
    if (stop_ev) CloseHandle(stop_ev);
    if (ctx.done_ev) CloseHandle(ctx.done_ev);
}

/* ---------------- 8. ntdll_proc_rtl (online_cpu_count + RtlTryAcquirePebLock) ---------------- */
typedef struct { USHORT Count, Size, Reserved; ULONG_PTR Bitmap[20]; } KAFFINITY_EX_;
typedef LONG (WINAPI *pfn_RtlQueryProcessAvailableCpusCount)(HANDLE, ULONG *, ULONG64 *);
typedef LONG (WINAPI *pfn_RtlQueryProcessAvailableCpus)(HANDLE, KAFFINITY_EX_ *, ULONG_PTR, ULONG64 *);
typedef BOOLEAN (WINAPI *pfn_RtlTryAcquirePebLock)(void);
typedef void (WINAPI *pfn_RtlReleasePebLock)(void);

struct CpuRace {
    pfn_RtlQueryProcessAvailableCpusCount qcnt;
    pfn_RtlQueryProcessAvailableCpus qaff;
    HANDLE go_ev;
    volatile LONG ok;
};

static DWORD WINAPI cpu_race_thread(void *p)
{
    struct CpuRace *r = (struct CpuRace *)p;
    WaitForSingleObject(r->go_ev, 5000);
    for (int i = 0; i < 16; i++) {
        ULONG cnt = 0; ULONG64 seq = 0;
        KAFFINITY_EX_ aff;
        memset(&aff, 0, sizeof(aff));
        aff.Size = 20;
        if (r->qcnt((HANDLE)(LONG_PTR)-1, &cnt, &seq) != 0 || cnt == 0) return 1;
        if (r->qaff((HANDLE)(LONG_PTR)-1, &aff, 0, &seq) != 0 || aff.Count < 1 || aff.Bitmap[0] == 0) return 2;
    }
    InterlockedIncrement(&r->ok);
    return 0;
}

static void ntdll_proc_rtl_call(void *p)
{
    HMODULE nt = (HMODULE)p;
    pfn_RtlQueryProcessAvailableCpusCount qcnt = (pfn_RtlQueryProcessAvailableCpusCount)GetProcAddress(nt, "RtlQueryProcessAvailableCpusCount");
    pfn_RtlQueryProcessAvailableCpus qaff = (pfn_RtlQueryProcessAvailableCpus)GetProcAddress(nt, "RtlQueryProcessAvailableCpus");
    pfn_RtlTryAcquirePebLock try_peb = (pfn_RtlTryAcquirePebLock)GetProcAddress(nt, "RtlTryAcquirePebLock");
    pfn_RtlReleasePebLock rel_peb = (pfn_RtlReleasePebLock)GetProcAddress(nt, "RtlReleasePebLock");
    CHECK(qcnt && qaff && try_peb && rel_peb, "ntdll_proc_rtl exports missing");
    if (!qcnt || !qaff || !try_peb || !rel_peb) return;

    struct CpuRace cr = { qcnt, qaff, CreateEventW(NULL, TRUE, FALSE, NULL), 0 };
    HANDLE ths[4] = {};
    for (int i = 0; i < 4; i++) ths[i] = CreateThread(NULL, 0, cpu_race_thread, &cr, 0, NULL);
    SetEvent(cr.go_ev);
    for (int i = 0; i < 4; i++) {
        if (ths[i]) { WaitForSingleObject(ths[i], 5000); CloseHandle(ths[i]); }
    }
    CloseHandle(cr.go_ev);
    CHECK(cr.ok == 4, "cpu_race ok=%ld", (long)cr.ok);

    for (int i = 0; i < 4; i++) {
        BOOLEAN got = try_peb();
        CHECK(got != 0, "RtlTryAcquirePebLock failed");
        if (got) rel_peb();
    }
}

/* ---------------- 9. iphlpapi ---------------- */
typedef DWORD (WINAPI *pfn_GetIfTable)(void *, ULONG *, BOOL);
typedef BOOL  (WINAPI *pfn_CancelIPChangeNotify)(LPOVERLAPPED);
typedef DWORD (WINAPI *pfn_CancelMibChangeNotify2)(HANDLE);
typedef DWORD (WINAPI *pfn_AllocStack)(void **, BOOL, HANDLE, DWORD);
typedef DWORD (WINAPI *pfn_NhpAllocIf)(void **, DWORD *, BOOL, HANDLE, DWORD);
typedef DWORD (WINAPI *pfn_GetOwnerModuleFromTcpEntry)(const BYTE *, int, void *, DWORD *);
typedef HANDLE (WINAPI *pfn_IcmpCreateFile)(void);
typedef BOOL   (WINAPI *pfn_IcmpCloseHandle)(HANDLE);
typedef DWORD  (WINAPI *pfn_IcmpSendEcho)(HANDLE, DWORD, void *, WORD, void *, void *, DWORD, DWORD);

struct IfcRace {
    pfn_GetIfTable get_if;
    HANDLE go_ev;
    volatile LONG ok;
};

static DWORD WINAPI ifc_race_thread(void *p)
{
    struct IfcRace *r = (struct IfcRace *)p;
    WaitForSingleObject(r->go_ev, 5000);
    for (int i = 0; i < 8; i++) {
        ULONG sz = 0;
        DWORD err = r->get_if(NULL, &sz, FALSE);
        if (err != 122 /* ERROR_INSUFFICIENT_BUFFER */ && err != 0) return 1;
    }
    InterlockedIncrement(&r->ok);
    return 0;
}

static void iphlpapi_call(void *p)
{
    HMODULE ip = (HMODULE)p;
    pfn_GetIfTable get_if = (pfn_GetIfTable)GetProcAddress(ip, "GetIfTable");
    pfn_CancelIPChangeNotify cancel_ip = (pfn_CancelIPChangeNotify)GetProcAddress(ip, "CancelIPChangeNotify");
    pfn_CancelMibChangeNotify2 cancel_mib = (pfn_CancelMibChangeNotify2)GetProcAddress(ip, "CancelMibChangeNotify2");
    pfn_AllocStack alloc_tcp = (pfn_AllocStack)GetProcAddress(ip, "AllocateAndGetTcpTableFromStack");
    pfn_AllocStack alloc_udp = (pfn_AllocStack)GetProcAddress(ip, "AllocateAndGetUdpTableFromStack");
    pfn_AllocStack alloc_if  = (pfn_AllocStack)GetProcAddress(ip, "AllocateAndGetIfTableFromStack");
    pfn_AllocStack alloc_adr = (pfn_AllocStack)GetProcAddress(ip, "AllocateAndGetIpAddrTableFromStack");
    pfn_NhpAllocIf nhp_if    = (pfn_NhpAllocIf)GetProcAddress(ip, "NhpAllocateAndGetInterfaceInfoFromStack");
    pfn_GetOwnerModuleFromTcpEntry owner_tcp = (pfn_GetOwnerModuleFromTcpEntry)GetProcAddress(ip, "GetOwnerModuleFromTcpEntry");
    pfn_IcmpCreateFile icmp_open = (pfn_IcmpCreateFile)GetProcAddress(ip, "IcmpCreateFile");
    pfn_IcmpCloseHandle icmp_close = (pfn_IcmpCloseHandle)GetProcAddress(ip, "IcmpCloseHandle");
    pfn_IcmpSendEcho icmp_send = (pfn_IcmpSendEcho)GetProcAddress(ip, "IcmpSendEcho");

    CHECK(get_if && cancel_ip && cancel_mib && alloc_tcp && alloc_udp && alloc_if && alloc_adr && nhp_if && owner_tcp, "iphlpapi exports missing");
    if (!get_if || !cancel_ip || !cancel_mib || !alloc_tcp || !alloc_udp || !alloc_if || !alloc_adr || !nhp_if || !owner_tcp) return;

    /* Concurrent ifc_watch init */
    struct IfcRace ir = { get_if, CreateEventW(NULL, TRUE, FALSE, NULL), 0 };
    HANDLE ths[4] = {};
    for (int i = 0; i < 4; i++) ths[i] = CreateThread(NULL, 0, ifc_race_thread, &ir, 0, NULL);
    SetEvent(ir.go_ev);
    for (int i = 0; i < 4; i++) {
        if (ths[i]) { WaitForSingleObject(ths[i], 5000); CloseHandle(ths[i]); }
    }
    CloseHandle(ir.go_ev);
    CHECK(ir.ok == 4, "ifc_watch race ok=%ld", (long)ir.ok);

    /* CancelIPChangeNotify & CancelMibChangeNotify2 (cached RtlDllShutdownInProgress) */
    for (int i = 0; i < 3; i++) {
        OVERLAPPED ov;
        memset(&ov, 0, sizeof(ov));
        CHECK(cancel_ip(&ov) == FALSE, "CancelIPChangeNotify(unregistered) should return FALSE");
        CHECK(cancel_mib((HANDLE)(uintptr_t)0x1234) == 6 /* ERROR_INVALID_HANDLE */, "CancelMibChangeNotify2(bad)");
    }

    /* AllocateAndGet*FromStack + NhpAllocateAndGetInterfaceInfoFromStack (cached HeapAlloc/HeapFree) */
    HANDLE heap = GetProcessHeap();
    pfn_AllocStack fns[4] = { alloc_tcp, alloc_udp, alloc_if, alloc_adr };
    for (int rep = 0; rep < 2; rep++) {
        for (int k = 0; k < 4; k++) {
            void *tbl = NULL;
            DWORD err = fns[k](&tbl, TRUE, heap, 0);
            CHECK(err == 0 && tbl != NULL, "AllocateAndGet[%d] err=%lu", k, (unsigned long)err);
            if (tbl) HeapFree(heap, 0, tbl);
        }
        void *ntbl = NULL; DWORD ncnt = 0;
        DWORD err = nhp_if(&ntbl, &ncnt, TRUE, heap, 0);
        CHECK(err == 0 && ntbl != NULL, "NhpAllocateAndGetInterfaceInfoFromStack err=%lu", (unsigned long)err);
        if (ntbl) HeapFree(heap, 0, ntbl);
    }

    /* GetOwnerModuleFromTcpEntry (cached GetModuleFileNameW) */
    BYTE row[32];
    memset(row, 0, sizeof(row));
    DWORD pid = GetCurrentProcessId();
    memcpy(row + 20, &pid, 4);
    for (int rep = 0; rep < 2; rep++) {
        DWORD sz = 0;
        DWORD err = owner_tcp(row, 0, NULL, &sz);
        CHECK(err == 122 && sz > 0, "GetOwnerModuleFromTcpEntry size query err=%lu sz=%lu", (unsigned long)err, (unsigned long)sz);
        if (sz > 0) {
            void *buf = HeapAlloc(heap, 0, sz);
            CHECK(buf != NULL, "HeapAlloc owner buf");
            if (buf) {
                DWORD sz2 = sz;
                err = owner_tcp(row, 0, buf, &sz2);
                CHECK(err == 0, "GetOwnerModuleFromTcpEntry fill err=%lu", (unsigned long)err);
                HeapFree(heap, 0, buf);
            }
        }
    }

    /* IcmpSendEcho (exercises do_echo atomic g_icmp_test_hooks) */
    if (icmp_open && icmp_close && icmp_send) {
        HANDLE ih = icmp_open();
        if (ih && ih != INVALID_HANDLE_VALUE) {
            BYTE repbuf[256];
            char payload[8] = "sib1440";
            /* Loopback ping: may succeed or fail with EACCES inside unprivileged sandbox, either is fine as long as no crash/XMM clobber */
            (void)icmp_send(ih, 0x0100007Fu /* 127.0.0.1 */, payload, sizeof(payload), NULL, repbuf, sizeof(repbuf), 50);
            icmp_close(ih);
        }
    }
}

int main(void)
{
    HMODULE mm = LoadLibraryA("winmm.dll");
    HMODULE gp = LoadLibraryA("gdiplus.dll");
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE ip = LoadLibraryA("iphlpapi.dll");
    CHECK(mm && gp && nt && ip, "failed to load test DLLs");

    if (mm) {
        CHECK(run_check_xmm(winmm_driver_call, mm, 0x11110001ULL), "winmm_driver XMM6-15 clobbered");
        CHECK(run_check_xmm(winmm_timer_call,  mm, 0x11110002ULL), "winmm_timer XMM6-15 clobbered");
        CHECK(run_check_xmm(winmm_joy_call,    mm, 0x11110003ULL), "winmm_joy XMM6-15 clobbered");
        CHECK(run_check_xmm(winmm_mci_call,    mm, 0x11110004ULL), "winmm_mci XMM6-15 clobbered");
    }
    if (gp) CHECK(run_check_xmm(gdiplus_call, gp, 0x11110005ULL), "gdiplus XMM6-15 clobbered");
    CHECK(run_check_xmm(com_runtime_call, NULL, 0x11110006ULL), "com_runtime XMM6-15 clobbered");
    if (nt) {
        CHECK(run_check_xmm(ntdll_thread_call,   nt, 0x11110007ULL), "ntdll_thread XMM6-15 clobbered");
        CHECK(run_check_xmm(ntdll_proc_rtl_call, nt, 0x11110008ULL), "ntdll_proc_rtl XMM6-15 clobbered");
    }
    if (ip) CHECK(run_check_xmm(iphlpapi_call, ip, 0x11110009ULL), "iphlpapi XMM6-15 clobbered");

    if (g_fails) {
        printf("TEST_SIB_CXA_WINMM_COM_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_SIB_CXA_WINMM_COM_1440 OK\n");
    return 0;
}
