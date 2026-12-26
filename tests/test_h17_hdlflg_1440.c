/*
 * Regression test for Hunt-17 Handle Flags, Partition TypeName, D2D1 Target, and WinMM Driver:
 *   1. H17E-10 part 2 (src/ntdll.cpp): object_type_name returns "Partition" for Memory Partition handles
 *   2. H17C-9 (src/winmm_driver.cpp): SEH unwind & TerminateThread cleanup in SendDriverMessage,
 *      OpenDriver (DRV_OPEN), and CloseDriver (DRV_CLOSE)
 *   3. H17B-5 (src/d2d1_target.cpp): Bitmap::CopyFromRenderTarget ComPin on `this` across D3D11 AppCall
 *   4. SIB-H17HR-8 & SIB-H17HR-10: atomic HANDLE_FLAG_INHERIT & access flags across ntdll.cpp, file.cpp,
 *      diskdev.cpp, ntdll_sysadmin_syscalls.cpp, ntdll_workerfactory.cpp, ntdll_syscalls_ext.cpp, debugapi.cpp
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <d3d11.h>
#include <dxgi.h>
#include <d2d1_1.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fflush(stdout); \
        g_fails++; \
    } \
} while (0)

#define SLOT(obj, idx) ((*(void ***)(obj))[(idx)])

typedef LONG NTSTATUS_;
typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } USTR_;
typedef struct { ULONG Length; HANDLE RootDirectory; USTR_ *ObjectName; ULONG Attributes; PVOID SecurityDescriptor; PVOID SecurityQualityOfService; } OA_;
typedef struct { ULONG_PTR Status; ULONG_PTR Information; } IOSB_;

static void init_ustr(USTR_ *u, const WCHAR *s)
{
    size_t n = wcslen(s);
    u->Length = (USHORT)(n * sizeof(WCHAR));
    u->MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR));
    u->Buffer = (PWSTR)s;
}

static void init_oa(OA_ *oa, USTR_ *name, ULONG attrs)
{
    memset(oa, 0, sizeof *oa);
    oa->Length = sizeof *oa;
    oa->ObjectName = name;
    oa->Attributes = attrs;
}

static DWORD hflags_of(HANDLE h)
{
    DWORD f = 0xDEADBEEFu;
    if (!GetHandleInformation(h, &f)) return 0xDEADBEEFu;
    return f;
}

/* ============================================================================
 * 1. H17E-10 part 2: NtQueryObject(ObjectTypeInformation) -> "Partition"
 * ============================================================================ */
static void test_partition_type_name(HMODULE nt)
{
#ifdef _WIN64
    typedef NTSTATUS_ (WINAPI *pfn_NtCreatePartition)(HANDLE, HANDLE *, DWORD, OA_ *, ULONG);
#else
    typedef NTSTATUS_ (WINAPI *pfn_NtCreatePartition)(HANDLE, HANDLE *, DWORD, OA_ *);
#endif
    typedef NTSTATUS_ (WINAPI *pfn_NtQueryObject)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    pfn_NtCreatePartition pCreate = (pfn_NtCreatePartition)(void *)GetProcAddress(nt, "NtCreatePartition");
    pfn_NtQueryObject pQuery = (pfn_NtQueryObject)(void *)GetProcAddress(nt, "NtQueryObject");
    CHECK(pCreate && pQuery, "H17E-10: NtCreatePartition/NtQueryObject exports");
    if (!pCreate || !pQuery) return;

    HANDLE hp = NULL;
#ifdef _WIN64
    NTSTATUS_ st = pCreate(NULL, &hp, 0x001F0003u, NULL, 0);
#else
    NTSTATUS_ st = pCreate(NULL, &hp, 0x001F0003u, NULL);
#endif
    CHECK(st == 0 && hp != NULL, "H17E-10: NtCreatePartition st=0x%08lx h=%p", (unsigned long)st, hp);
    if (st != 0 || !hp) return;

    BYTE buf[512];
    memset(buf, 0, sizeof buf);
    ULONG rlen = 0;
    st = pQuery(hp, 2 /* ObjectTypeInformation */, buf, sizeof buf, &rlen);
    CHECK(st == 0, "H17E-10: NtQueryObject(ObjectTypeInformation) st=0x%08lx", (unsigned long)st);
    if (st == 0) {
        const USTR_ *tn = (const USTR_ *)buf;
        WCHAR got[64] = { 0 };
        size_t chars = tn->Length / sizeof(WCHAR);
        if (chars >= 64) chars = 63;
        if (tn->Buffer && chars) memcpy(got, tn->Buffer, chars * sizeof(WCHAR));
        CHECK(wcscmp(got, L"Partition") == 0,
              "H17E-10: Partition TypeName got='%ls' (want 'Partition')", got);
    }
    CloseHandle(hp);
}

/* ============================================================================
 * 2. H17C-9: winmm_driver.cpp SEH unwind & TerminateThread cleanup
 * ============================================================================ */
enum {
    T_DRV_LOAD = 1, T_DRV_ENABLE = 2, T_DRV_OPEN = 3,
    T_DRV_CLOSE = 4, T_DRV_DISABLE = 5, T_DRV_FREE = 6,
    T_MSG_RAISE = 0x0401,
    T_MSG_CLOSE_THEN_RAISE = 0x0402,
    T_MSG_BLOCK_TERM = 0x0403,
};

#define TEST_WINMM_SEH 0xE00017C9u

typedef HANDLE  (WINAPI *pfn_OpenDriver)(LPCWSTR, LPCWSTR, LPARAM);
typedef LRESULT (WINAPI *pfn_SendDriverMessage)(HANDLE, UINT, LPARAM, LPARAM);
typedef LRESULT (WINAPI *pfn_CloseDriver)(HANDLE, LPARAM, LPARAM);
typedef LRESULT (WINAPI *pfn_DefDriverProc)(DWORD_PTR, HANDLE, UINT, LPARAM, LPARAM);

static pfn_CloseDriver g_pCloseDriver;
static pfn_DefDriverProc g_pDefDriverProc;
static volatile LONG g_drv_mode = 0; /* 1=raise on DRV_OPEN, 2=raise on DRV_CLOSE, 3=block in DRV_OPEN */
static volatile LONG g_c_load = 0, g_c_enable = 0, g_c_open = 0, g_c_close = 0, g_c_disable = 0, g_c_free = 0;
static HANDLE g_ev_in_drv = NULL;

static jmp_buf g_seh_jmp;
static volatile DWORD g_seh_tid = 0;
static volatile LONG g_seh_caught = 0;

static LONG CALLBACK veh_handler(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == TEST_WINMM_SEH &&
        GetCurrentThreadId() == g_seh_tid) {
        InterlockedIncrement(&g_seh_caught);
        longjmp(g_seh_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

__declspec(dllexport) LRESULT WINAPI DriverProc(DWORD_PTR id, HANDLE h, UINT msg, LPARAM lp1, LPARAM lp2)
{
    switch (msg) {
    case T_DRV_LOAD:
        InterlockedIncrement(&g_c_load);
        return 1;
    case T_DRV_ENABLE:
        InterlockedIncrement(&g_c_enable);
        return 1;
    case T_DRV_OPEN:
        InterlockedIncrement(&g_c_open);
        if (InterlockedCompareExchange(&g_drv_mode, 0, 1) == 1)
            RaiseException(TEST_WINMM_SEH, 0, 0, NULL);
        if (InterlockedCompareExchange(&g_drv_mode, 0, 3) == 3) {
            if (g_ev_in_drv) SetEvent(g_ev_in_drv);
            Sleep(INFINITE);
        }
        return 0x1234;
    case T_DRV_CLOSE:
        InterlockedIncrement(&g_c_close);
        if (InterlockedCompareExchange(&g_drv_mode, 0, 2) == 2)
            RaiseException(TEST_WINMM_SEH, 0, 0, NULL);
        return 1;
    case T_DRV_DISABLE:
        InterlockedIncrement(&g_c_disable);
        return 1;
    case T_DRV_FREE:
        InterlockedIncrement(&g_c_free);
        return 1;
    case T_MSG_RAISE:
        RaiseException(TEST_WINMM_SEH, 0, 0, NULL);
        return 0;
    case T_MSG_CLOSE_THEN_RAISE:
        if (g_pCloseDriver) g_pCloseDriver(h, 0, 0);
        RaiseException(TEST_WINMM_SEH, 0, 0, NULL);
        return 0;
    case T_MSG_BLOCK_TERM:
        if (g_ev_in_drv) SetEvent(g_ev_in_drv);
        Sleep(INFINITE);
        return 0;
    default:
        return g_pDefDriverProc ? g_pDefDriverProc(id, h, msg, lp1, lp2) : 0;
    }
}

typedef struct {
    pfn_SendDriverMessage send_fn;
    HANDLE h;
} DrvTermArgs;

static DWORD WINAPI drv_term_worker(void *arg)
{
    DrvTermArgs *a = (DrvTermArgs *)arg;
    a->send_fn(a->h, T_MSG_BLOCK_TERM, 0, 0);
    return 0;
}

typedef struct {
    pfn_OpenDriver open_fn;
    const WCHAR *path;
} DrvOpenTermArgs;

static DWORD WINAPI drv_open_term_worker(void *arg)
{
    DrvOpenTermArgs *a = (DrvOpenTermArgs *)arg;
    a->open_fn(a->path, NULL, 0);
    return 0;
}

static DWORD WINAPI suspend_probe_worker(void *arg)
{
    HANDLE target = (HANDLE)arg;
    DWORD sc = SuspendThread(target);
    if (sc == (DWORD)-1) return 1;
    ResumeThread(target);
    return 0;
}

static void reset_drv_counts(void)
{
    g_c_load = g_c_enable = g_c_open = g_c_close = g_c_disable = g_c_free = 0;
}

static void test_winmm_driver_unwind(void)
{
    HMODULE hm = LoadLibraryA("winmm.dll");
    CHECK(hm != NULL, "H17C-9: LoadLibrary winmm.dll");
    if (!hm) return;

    pfn_OpenDriver pOpen = (pfn_OpenDriver)(void *)GetProcAddress(hm, "OpenDriver");
    pfn_SendDriverMessage pSend = (pfn_SendDriverMessage)(void *)GetProcAddress(hm, "SendDriverMessage");
    g_pCloseDriver = (pfn_CloseDriver)(void *)GetProcAddress(hm, "CloseDriver");
    g_pDefDriverProc = (pfn_DefDriverProc)(void *)GetProcAddress(hm, "DefDriverProc");
    CHECK(pOpen && pSend && g_pCloseDriver && g_pDefDriverProc, "H17C-9: winmm driver exports");
    if (!pOpen || !pSend || !g_pCloseDriver) return;

    WCHAR self_path[MAX_PATH];
    DWORD n = GetModuleFileNameW(NULL, self_path, MAX_PATH);
    CHECK(n > 0 && n < MAX_PATH, "H17C-9: GetModuleFileNameW");
    if (!n) return;

    PVOID vh = AddVectoredExceptionHandler(1, veh_handler);
    CHECK(vh != NULL, "H17C-9: AddVectoredExceptionHandler");
    if (!vh) return;

    /* 2a: SEH unwind in SendDriverMessage must decrement d->inflight so CloseDriver tears down */
    reset_drv_counts();
    HANDLE hd = pOpen(self_path, NULL, 0);
    CHECK(hd != NULL && g_c_load == 1 && g_c_enable == 1 && g_c_open == 1,
          "H17C-9a: OpenDriver hd=%p load=%ld en=%ld open=%ld", hd, (long)g_c_load, (long)g_c_enable, (long)g_c_open);
    if (hd) {
        g_seh_caught = 0;
        g_seh_tid = GetCurrentThreadId();
        if (setjmp(g_seh_jmp) == 0) {
            pSend(hd, T_MSG_RAISE, 0, 0);
        }
        g_seh_tid = 0;
        CHECK(g_seh_caught == 1, "H17C-9a: SendDriverMessage SEH caught=%ld", (long)g_seh_caught);
        LRESULT cr = g_pCloseDriver(hd, 0, 0);
        CHECK(cr != 0 && g_c_close == 1 && g_c_disable == 1 && g_c_free == 1,
              "H17C-9a: CloseDriver after SendDriverMessage SEH unwind cr=%ld close=%ld dis=%ld free=%ld",
              (long)cr, (long)g_c_close, (long)g_c_disable, (long)g_c_free);
    }

    /* 2b: CloseDriver called inside SendDriverMessage before SEH unwind must run teardown on unwind */
    reset_drv_counts();
    hd = pOpen(self_path, NULL, 0);
    CHECK(hd != NULL, "H17C-9b: OpenDriver");
    if (hd) {
        g_seh_caught = 0;
        g_seh_tid = GetCurrentThreadId();
        if (setjmp(g_seh_jmp) == 0) {
            pSend(hd, T_MSG_CLOSE_THEN_RAISE, 0, 0);
        }
        g_seh_tid = 0;
        CHECK(g_seh_caught == 1, "H17C-9b: close+raise caught=%ld", (long)g_seh_caught);
        CHECK(g_c_close == 1 && g_c_disable == 1 && g_c_free == 1,
              "H17C-9b: deferred teardown on unwind close=%ld dis=%ld free=%ld",
              (long)g_c_close, (long)g_c_disable, (long)g_c_free);
    }

    /* 2c: SEH unwind during DRV_OPEN must unlist/free d and release module so next open is first */
    reset_drv_counts();
    g_seh_caught = 0;
    g_seh_tid = GetCurrentThreadId();
    g_drv_mode = 1;
    if (setjmp(g_seh_jmp) == 0) {
        pOpen(self_path, NULL, 0);
    }
    g_seh_tid = 0;
    g_drv_mode = 0;
    CHECK(g_seh_caught == 1, "H17C-9c: DRV_OPEN SEH caught=%ld", (long)g_seh_caught);
    reset_drv_counts();
    hd = pOpen(self_path, NULL, 0);
    CHECK(hd != NULL && g_c_load == 1 && g_c_enable == 1 && g_c_open == 1,
          "H17C-9c: reopen after DRV_OPEN unwind hd=%p load=%ld en=%ld open=%ld (leaked Driver skips DRV_LOAD)",
          hd, (long)g_c_load, (long)g_c_enable, (long)g_c_open);
    if (hd) {
        g_pCloseDriver(hd, 0, 0);
        CHECK(g_c_close == 1 && g_c_disable == 1 && g_c_free == 1,
              "H17C-9c: close after reopen close=%ld dis=%ld free=%ld",
              (long)g_c_close, (long)g_c_disable, (long)g_c_free);
    }

    /* 2d: SEH unwind during DRV_CLOSE must unlist/free d so next open/close sees first/last */
    reset_drv_counts();
    hd = pOpen(self_path, NULL, 0);
    CHECK(hd != NULL, "H17C-9d: OpenDriver");
    if (hd) {
        g_seh_caught = 0;
        g_seh_tid = GetCurrentThreadId();
        g_drv_mode = 2;
        if (setjmp(g_seh_jmp) == 0) {
            g_pCloseDriver(hd, 0, 0);
        }
        g_seh_tid = 0;
        g_drv_mode = 0;
        CHECK(g_seh_caught == 1, "H17C-9d: DRV_CLOSE SEH caught=%ld", (long)g_seh_caught);
    }
    reset_drv_counts();
    hd = pOpen(self_path, NULL, 0);
    CHECK(hd != NULL && g_c_load == 1 && g_c_enable == 1,
          "H17C-9d: reopen after DRV_CLOSE unwind hd=%p load=%ld en=%ld",
          hd, (long)g_c_load, (long)g_c_enable);
    if (hd) {
        g_pCloseDriver(hd, 0, 0);
        CHECK(g_c_close == 1 && g_c_disable == 1 && g_c_free == 1,
              "H17C-9d: close after reopen close=%ld dis=%ld free=%ld",
              (long)g_c_close, (long)g_c_disable, (long)g_c_free);
    }

    /* 2e: TerminateThread inside SendDriverMessage must decrement d->inflight (at_end=true + PlainLock) */
    reset_drv_counts();
    g_ev_in_drv = CreateEventW(NULL, TRUE, FALSE, NULL);
    hd = pOpen(self_path, NULL, 0);
    CHECK(hd != NULL && g_ev_in_drv != NULL, "H17C-9e: setup");
    if (hd && g_ev_in_drv) {
        DrvTermArgs ta = { pSend, hd };
        HANDLE th = CreateThread(NULL, 0, drv_term_worker, &ta, 0, NULL);
        CHECK(th != NULL, "H17C-9e: CreateThread");
        if (th) {
            DWORD w = WaitForSingleObject(g_ev_in_drv, 2000);
            CHECK(w == WAIT_OBJECT_0, "H17C-9e: worker entered DriverProc w=%lu", (unsigned long)w);
            TerminateThread(th, 0);
            WaitForSingleObject(th, 2000);
            CloseHandle(th);
        }
        g_pCloseDriver(hd, 0, 0);
        CHECK(g_c_close == 1 && g_c_disable == 1 && g_c_free == 1,
              "H17C-9e: CloseDriver after TerminateThread in SendDriverMessage close=%ld dis=%ld free=%ld",
              (long)g_c_close, (long)g_c_disable, (long)g_c_free);
    }

    /* 2f (R1 #1): CloseDriver inside SendDriverMessage + RaiseException where DRV_CLOSE raises a second SEH;
     * verify nested unwind does NOT leak tt_nosuspend (SuspendThread from worker succeeds) and drivers is clean. */
    reset_drv_counts();
    hd = pOpen(self_path, NULL, 0);
    CHECK(hd != NULL, "H17C-9f: OpenDriver");
    if (hd) {
        g_seh_caught = 0;
        g_seh_tid = GetCurrentThreadId();
        g_drv_mode = 2; /* DRV_CLOSE raises second SEH during finish_unwind -> teardown */
        if (setjmp(g_seh_jmp) == 0) {
            pSend(hd, T_MSG_CLOSE_THEN_RAISE, 0, 0);
        }
        g_seh_tid = 0;
        g_drv_mode = 0;
        CHECK(g_seh_caught >= 1 && g_c_close == 1,
              "H17C-9f: nested SEH in deferred DRV_CLOSE caught=%ld close=%ld", (long)g_seh_caught, (long)g_c_close);
        HANDLE self_h = NULL;
        if (DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &self_h,
                            THREAD_SUSPEND_RESUME, FALSE, 0)) {
            HANDLE sp = CreateThread(NULL, 0, suspend_probe_worker, self_h, 0, NULL);
            CHECK(sp != NULL, "H17C-9f: CreateThread suspend_probe");
            if (sp) {
                DWORD w = WaitForSingleObject(sp, 2000);
                DWORD ec = 99;
                if (w == WAIT_OBJECT_0) GetExitCodeThread(sp, &ec);
                CHECK(w == WAIT_OBJECT_0 && ec == 0,
                      "H17C-9f: SuspendThread after nested DRV_CLOSE unwind (tt_nosuspend leak check) w=%lu ec=%lu",
                      (unsigned long)w, (unsigned long)ec);
                CloseHandle(sp);
            }
            CloseHandle(self_h);
        }
        reset_drv_counts();
        hd = pOpen(self_path, NULL, 0);
        CHECK(hd != NULL && g_c_load == 1 && g_c_enable == 1,
              "H17C-9f: reopen after nested DRV_CLOSE unwind hd=%p load=%ld en=%ld", hd, (long)g_c_load, (long)g_c_enable);
        if (hd) {
            g_pCloseDriver(hd, 0, 0);
            CHECK(g_c_close == 1 && g_c_disable == 1 && g_c_free == 1,
                  "H17C-9f: close after reopen close=%ld dis=%ld free=%ld", (long)g_c_close, (long)g_c_disable, (long)g_c_free);
        }
    }

    /* 2g (R1 #1/#2): TerminateThread inside DRV_OPEN must release seq and unlist d so next OpenDriver sees DRV_LOAD */
    reset_drv_counts();
    if (g_ev_in_drv) {
        ResetEvent(g_ev_in_drv);
        g_drv_mode = 3;
        DrvOpenTermArgs ota = { pOpen, self_path };
        HANDLE th = CreateThread(NULL, 0, drv_open_term_worker, &ota, 0, NULL);
        CHECK(th != NULL, "H17C-9g: CreateThread");
        if (th) {
            DWORD w = WaitForSingleObject(g_ev_in_drv, 2000);
            CHECK(w == WAIT_OBJECT_0, "H17C-9g: worker entered DRV_OPEN w=%lu", (unsigned long)w);
            TerminateThread(th, 0);
            WaitForSingleObject(th, 2000);
            CloseHandle(th);
        }
        g_drv_mode = 0;
        reset_drv_counts();
        hd = pOpen(self_path, NULL, 0);
        CHECK(hd != NULL && g_c_load == 1 && g_c_enable == 1 && g_c_open == 1,
              "H17C-9g: OpenDriver after TerminateThread in DRV_OPEN hd=%p load=%ld en=%ld open=%ld",
              hd, (long)g_c_load, (long)g_c_enable, (long)g_c_open);
        if (hd) {
            g_pCloseDriver(hd, 0, 0);
            CHECK(g_c_close == 1 && g_c_disable == 1 && g_c_free == 1,
                  "H17C-9g: CloseDriver after reopen close=%ld dis=%ld free=%ld", (long)g_c_close, (long)g_c_disable, (long)g_c_free);
        }
    }
    if (g_ev_in_drv) { CloseHandle(g_ev_in_drv); g_ev_in_drv = NULL; }

    RemoveVectoredExceptionHandler(vh);
}

/* ============================================================================
 * 3. H17B-5: Bitmap::CopyFromRenderTarget ComPin on `this` across D3D11 AppCall
 * ============================================================================ */
static const GUID IID_ID2D1Factory1_L = { 0xbb12d362, 0xdaee, 0x4b9a, { 0xaa, 0x1d, 0x14, 0xba, 0x40, 0x1c, 0xfa, 0x1f } };

typedef void (WINAPI *pfn_CopySubresRegion)(void *, void *, UINT, UINT, UINT, UINT, void *, UINT, const void *);
typedef void (WINAPI *pfn_ClearRtv)(void *, void *, const float *);
static pfn_CopySubresRegion g_orig_copy_region = NULL;
static pfn_ClearRtv g_orig_clear_rtv = NULL;
static ID2D1Bitmap1 *g_pin_target_bmp = NULL;
static ID2D1Bitmap1 *g_pin_src_rt_bmp = NULL;
static ID2D1DeviceContext *g_pin_dc = NULL;
static volatile LONG g_copy_hook_armed = 0;
static volatile LONG g_copy_hook_called = 0;
static volatile LONG g_clear_hook_armed = 0;
static volatile LONG g_clear_hook_called = 0;
static ULONG g_copy_rem_refs = 0;
static ULONG g_src_rt_rem_refs = 0;

static void WINAPI hook_clear_rtv(void *self, void *rtv, const float *col)
{
    if (g_orig_clear_rtv) g_orig_clear_rtv(self, rtv, col);
    if (InterlockedCompareExchange(&g_clear_hook_armed, 0, 1) == 1 && g_pin_dc && g_pin_src_rt_bmp) {
        InterlockedIncrement(&g_clear_hook_called);
        /* Re-entrantly clear dc target & drop caller's sole ref on rt_bmp during r->leave()! */
        g_pin_dc->lpVtbl->SetTarget(g_pin_dc, NULL);
        ULONG rem = IUnknown_Release((IUnknown *)g_pin_src_rt_bmp);
        g_src_rt_rem_refs = rem;
        if (rem > 0) IUnknown_AddRef((IUnknown *)g_pin_src_rt_bmp);
        else g_pin_src_rt_bmp = NULL;
    }
}

static void WINAPI hook_copy_subres_region(void *self, void *dst, UINT dstSub, UINT dstX, UINT dstY, UINT dstZ,
                                           void *src, UINT srcSub, const void *srcBox)
{
    if (InterlockedCompareExchange(&g_copy_hook_armed, 0, 1) == 1 && g_pin_target_bmp) {
        InterlockedIncrement(&g_copy_hook_called);
        /* Drop the caller's sole ref on dst_bmp: with ComPin on `this`, Release() must return >= 1! */
        ULONG rem = IUnknown_Release((IUnknown *)g_pin_target_bmp);
        g_copy_rem_refs = rem;
        if (rem > 0) {
            IUnknown_AddRef((IUnknown *)g_pin_target_bmp);
        } else {
            /* Already destroyed on unpatched build; null pointer so caller won't double-release */
            g_pin_target_bmp = NULL;
        }
    }
    if (g_orig_copy_region)
        g_orig_copy_region(self, dst, dstSub, dstX, dstY, dstZ, src, srcSub, srcBox);
}

static void test_d2d1_copy_from_rt_compin(void)
{
    HMODULE hd3d11 = LoadLibraryA("d3d11.dll");
    typedef HRESULT (WINAPI *pfn_D3D11CreateDevice)(IDXGIAdapter *, D3D_DRIVER_TYPE, HMODULE, UINT,
                                                    const D3D_FEATURE_LEVEL *, UINT, UINT,
                                                    ID3D11Device **, D3D_FEATURE_LEVEL *, ID3D11DeviceContext **);
    pfn_D3D11CreateDevice pD3D11Create = hd3d11 ? (pfn_D3D11CreateDevice)(void *)GetProcAddress(hd3d11, "D3D11CreateDevice") : NULL;
    ID3D11Device *d3d = NULL;
    ID3D11DeviceContext *d3dctx = NULL;
    HRESULT hr = pD3D11Create ? pD3D11Create(NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                                             NULL, 0, D3D11_SDK_VERSION, &d3d, NULL, &d3dctx) : E_FAIL;
    CHECK(SUCCEEDED(hr) && d3d && d3dctx, "H17B-5: D3D11CreateDevice hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !d3d || !d3dctx) return;

    IDXGIDevice *dxgidev = NULL;
    hr = ID3D11Device_QueryInterface(d3d, &IID_IDXGIDevice, (void **)&dxgidev);
    CHECK(SUCCEEDED(hr) && dxgidev, "H17B-5: QI IDXGIDevice hr=0x%08lx", (unsigned long)hr);

    ID2D1Factory1 *fac = NULL;
    D2D1_FACTORY_OPTIONS fopt = { D2D1_DEBUG_LEVEL_NONE };
    hr = D2D1CreateFactory(D2D1_FACTORY_TYPE_MULTI_THREADED, &IID_ID2D1Factory1_L, &fopt, (void **)&fac);
    CHECK(SUCCEEDED(hr) && fac, "H17B-5: D2D1CreateFactory1 hr=0x%08lx", (unsigned long)hr);

    ID2D1Device *d2dev = NULL;
    if (fac && dxgidev) {
        hr = ((HRESULT (WINAPI *)(void *, void *, void **))SLOT(fac, 17))(fac, dxgidev, (void **)&d2dev);
        CHECK(SUCCEEDED(hr) && d2dev, "H17B-5: CreateDevice hr=0x%08lx", (unsigned long)hr);
    }

    ID2D1DeviceContext *dc = NULL;
    if (d2dev) {
        hr = ((HRESULT (WINAPI *)(void *, UINT32, void **))SLOT(d2dev, 4))(d2dev, 0, (void **)&dc);
        CHECK(SUCCEEDED(hr) && dc, "H17B-5: CreateDeviceContext hr=0x%08lx", (unsigned long)hr);
    }

    if (dc) {
        ID2D1Bitmap1 *rt_bmp = NULL, *dst_bmp = NULL;
        D2D1_BITMAP_PROPERTIES1 bp_rt = { { DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_PREMULTIPLIED }, 96.f, 96.f, D2D1_BITMAP_OPTIONS_TARGET, NULL };
        D2D1_BITMAP_PROPERTIES1 bp_dst = { { DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_PREMULTIPLIED }, 96.f, 96.f, D2D1_BITMAP_OPTIONS_NONE, NULL };
        hr = dc->lpVtbl->CreateBitmap(dc, (D2D1_SIZE_U){ 16, 16 }, NULL, 0, &bp_rt, &rt_bmp);
        CHECK(SUCCEEDED(hr) && rt_bmp, "H17B-5: CreateBitmap rt hr=0x%08lx", (unsigned long)hr);
        hr = dc->lpVtbl->CreateBitmap(dc, (D2D1_SIZE_U){ 16, 16 }, NULL, 0, &bp_dst, &dst_bmp);
        CHECK(SUCCEEDED(hr) && dst_bmp, "H17B-5: CreateBitmap dst hr=0x%08lx", (unsigned long)hr);

        if (rt_bmp && dst_bmp) {
            dc->lpVtbl->SetTarget(dc, (void *)rt_bmp);

            /* Hook ID3D11DeviceContext::CopySubresourceRegion (slot 46) & ClearRenderTargetView (slot 50) */
            void **orig_vtbl = *(void ***)d3dctx;
            void *fake_vtbl[160];
            memcpy(fake_vtbl, orig_vtbl, sizeof fake_vtbl);
            g_orig_copy_region = (pfn_CopySubresRegion)orig_vtbl[46];
            g_orig_clear_rtv = (pfn_ClearRtv)orig_vtbl[50];
            fake_vtbl[46] = (void *)hook_copy_subres_region;
            fake_vtbl[50] = (void *)hook_clear_rtv;

            g_pin_target_bmp = dst_bmp;
            g_copy_hook_called = 0;
            g_copy_rem_refs = 0;
            g_copy_hook_armed = 1;
            *(void ***)d3dctx = fake_vtbl;

            D2D1_POINT_2U dst_pt = { 0, 0 };
            D2D1_RECT_U src_rc = { 0, 0, 8, 8 };
            hr = ((HRESULT (WINAPI *)(void *, const D2D1_POINT_2U *, void *, const D2D1_RECT_U *))SLOT(dst_bmp, 9))(
                dst_bmp, &dst_pt, dc, &src_rc);

            *(void ***)d3dctx = orig_vtbl;
            g_copy_hook_armed = 0;

            CHECK(SUCCEEDED(hr), "H17B-5a: CopyFromRenderTarget hr=0x%08lx", (unsigned long)hr);
            CHECK(g_copy_hook_called == 1, "H17B-5a: CopySubresourceRegion hook called=%ld", (long)g_copy_hook_called);
            CHECK(g_copy_rem_refs >= 1,
                  "H17B-5a: dst_bmp refcount dropped to %lu inside CopySubresourceRegion (missing ComPin on this!)",
                  (unsigned long)g_copy_rem_refs);

            /* H17B-5b (R1 #3): record a draw so r->leave() invokes ClearRenderTargetView; inside it call
             * dc->SetTarget(NULL) + rt_bmp->Release() and verify src_pin keeps r->target alive for copy_in. */
            if (g_pin_target_bmp) {
                const D2D1_COLOR_F clr = { 0.2f, 0.4f, 0.6f, 1.0f };
                ID2D1RenderTarget_BeginDraw((ID2D1RenderTarget *)dc);
                ID2D1RenderTarget_Clear((ID2D1RenderTarget *)dc, &clr);
                g_pin_dc = dc;
                g_pin_src_rt_bmp = rt_bmp;
                g_clear_hook_called = 0;
                g_src_rt_rem_refs = 0;
                g_clear_hook_armed = 1;
                *(void ***)d3dctx = fake_vtbl;

                hr = ((HRESULT (WINAPI *)(void *, const D2D1_POINT_2U *, void *, const D2D1_RECT_U *))SLOT(g_pin_target_bmp, 9))(
                    g_pin_target_bmp, &dst_pt, dc, &src_rc);

                *(void ***)d3dctx = orig_vtbl;
                g_clear_hook_armed = 0;
                (void)ID2D1RenderTarget_EndDraw((ID2D1RenderTarget *)dc, NULL, NULL);

                CHECK(SUCCEEDED(hr), "H17B-5b: CopyFromRenderTarget with SetTarget(NULL) in r->leave() hr=0x%08lx", (unsigned long)hr);
                CHECK(g_clear_hook_called == 1, "H17B-5b: ClearRenderTargetView hook called=%ld", (long)g_clear_hook_called);
                CHECK(g_src_rt_rem_refs >= 1,
                      "H17B-5b: rt_bmp refcount dropped to %lu inside r->leave() (missing src_pin!)",
                      (unsigned long)g_src_rt_rem_refs);
                rt_bmp = g_pin_src_rt_bmp;
                g_pin_src_rt_bmp = NULL;
                g_pin_dc = NULL;
            }

            dc->lpVtbl->SetTarget(dc, NULL);
            if (g_pin_target_bmp)
                IUnknown_Release((IUnknown *)g_pin_target_bmp);
            g_pin_target_bmp = NULL;
        } else if (dst_bmp) {
            IUnknown_Release((IUnknown *)dst_bmp);
        }
        if (rt_bmp) IUnknown_Release((IUnknown *)rt_bmp);
        IUnknown_Release((IUnknown *)dc);
    }
    if (d2dev) IUnknown_Release((IUnknown *)d2dev);
    if (fac) IUnknown_Release((IUnknown *)fac);
    if (dxgidev) IDXGIDevice_Release(dxgidev);
    ID3D11DeviceContext_Release(d3dctx);
    ID3D11Device_Release(d3d);
}

/* ============================================================================
 * 4. SIB-H17HR-8 & SIB-H17HR-10: Atomic Handle Flags & Access across subsystems
 * ============================================================================ */
static void test_atomic_handle_flags(HMODULE nt)
{
    SECURITY_ATTRIBUTES sa_inh = { sizeof sa_inh, NULL, TRUE };
    SECURITY_ATTRIBUTES sa_no = { sizeof sa_no, NULL, FALSE };

    /* 4a. file.cpp: regular file, directory, \\.\NUL, \\.\Nsi, \\.\KsecDD, OpenFileById */
    WCHAR tmp_dir[MAX_PATH], tmp_file[MAX_PATH];
    DWORD tn = GetTempPathW(MAX_PATH, tmp_dir);
    CHECK(tn > 0 && tn < MAX_PATH, "SIB-H17HR-8: GetTempPathW");
    if (tn > 0) {
        swprintf(tmp_file, MAX_PATH, L"%ls\\tt_h17_hdlflg_%lu.tmp", tmp_dir, (unsigned long)GetCurrentProcessId());
        HANDLE hf1 = CreateFileW(tmp_file, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                 &sa_inh, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hf1 != INVALID_HANDLE_VALUE, "file.cpp: CreateFileW inherit");
        if (hf1 != INVALID_HANDLE_VALUE) {
            CHECK(hflags_of(hf1) == HANDLE_FLAG_INHERIT, "file.cpp: regular file inherit flags=0x%lx", (unsigned long)hflags_of(hf1));
            BY_HANDLE_FILE_INFORMATION fi;
            if (GetFileInformationByHandle(hf1, &fi)) {
                FILE_ID_DESCRIPTOR desc;
                memset(&desc, 0, sizeof desc);
                desc.dwSize = sizeof desc;
                desc.Type = FileIdType;
                desc.FileId.LowPart = fi.nFileIndexLow;
                desc.FileId.HighPart = (LONG)fi.nFileIndexHigh;
                HANDLE hid_i = OpenFileById(hf1, &desc, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, &sa_inh, 0);
                HANDLE hid_n = OpenFileById(hf1, &desc, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, &sa_no, 0);
                CHECK(hid_i != INVALID_HANDLE_VALUE && hflags_of(hid_i) == HANDLE_FLAG_INHERIT,
                      "file.cpp: OpenFileById(file) inherit h=%p f=0x%lx", hid_i, hid_i != INVALID_HANDLE_VALUE ? (unsigned long)hflags_of(hid_i) : 0ul);
                CHECK(hid_n != INVALID_HANDLE_VALUE && hflags_of(hid_n) == 0,
                      "file.cpp: OpenFileById(file) non-inherit h=%p f=0x%lx", hid_n, hid_n != INVALID_HANDLE_VALUE ? (unsigned long)hflags_of(hid_n) : 0ul);
                if (hid_i != INVALID_HANDLE_VALUE) CloseHandle(hid_i);
                if (hid_n != INVALID_HANDLE_VALUE) CloseHandle(hid_n);
            }
            CloseHandle(hf1);
        }
        HANDLE hf0 = CreateFileW(tmp_file, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                 &sa_no, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hf0 != INVALID_HANDLE_VALUE && hflags_of(hf0) == 0, "file.cpp: regular file non-inherit");
        if (hf0 != INVALID_HANDLE_VALUE) CloseHandle(hf0);
        DeleteFileW(tmp_file);

        /* Directory open + OpenFileById on directory */
        HANDLE hd_i = CreateFileW(tmp_dir, FILE_LIST_DIRECTORY, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                  &sa_inh, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
        CHECK(hd_i != INVALID_HANDLE_VALUE && hflags_of(hd_i) == HANDLE_FLAG_INHERIT,
              "file.cpp: dir inherit h=%p f=0x%lx", hd_i, hd_i != INVALID_HANDLE_VALUE ? (unsigned long)hflags_of(hd_i) : 0ul);
        if (hd_i != INVALID_HANDLE_VALUE) {
            BY_HANDLE_FILE_INFORMATION dfi;
            if (GetFileInformationByHandle(hd_i, &dfi)) {
                FILE_ID_DESCRIPTOR ddesc;
                memset(&ddesc, 0, sizeof ddesc);
                ddesc.dwSize = sizeof ddesc;
                ddesc.Type = FileIdType;
                ddesc.FileId.LowPart = dfi.nFileIndexLow;
                ddesc.FileId.HighPart = (LONG)dfi.nFileIndexHigh;
                HANDLE hdid = OpenFileById(hd_i, &ddesc, FILE_LIST_DIRECTORY, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                           &sa_inh, FILE_FLAG_BACKUP_SEMANTICS);
                CHECK(hdid != INVALID_HANDLE_VALUE && hflags_of(hdid) == HANDLE_FLAG_INHERIT,
                      "file.cpp: OpenFileById(dir) inherit h=%p f=0x%lx", hdid, hdid != INVALID_HANDLE_VALUE ? (unsigned long)hflags_of(hdid) : 0ul);
                if (hdid != INVALID_HANDLE_VALUE) CloseHandle(hdid);
            }
            CloseHandle(hd_i);
        }
    }

    /* \\.\NUL, \\.\Nsi, \\.\KsecDD, \\.\C: (diskdev.cpp) */
    static const WCHAR *const devs[] = { L"\\\\.\\NUL", L"\\\\.\\Nsi", L"\\\\.\\KsecDD", L"\\\\.\\C:" };
    for (int i = 0; i < 4; i++) {
        HANDLE hi = CreateFileW(devs[i], GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa_inh, OPEN_EXISTING, 0, NULL);
        HANDLE hn = CreateFileW(devs[i], GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa_no, OPEN_EXISTING, 0, NULL);
        CHECK(hi != INVALID_HANDLE_VALUE && hflags_of(hi) == HANDLE_FLAG_INHERIT,
              "dev %ls inherit h=%p f=0x%lx", devs[i], hi, hi != INVALID_HANDLE_VALUE ? (unsigned long)hflags_of(hi) : 0ul);
        CHECK(hn != INVALID_HANDLE_VALUE && hflags_of(hn) == 0,
              "dev %ls non-inherit h=%p f=0x%lx", devs[i], hn, hn != INVALID_HANDLE_VALUE ? (unsigned long)hflags_of(hn) : 0ul);
        if (hi != INVALID_HANDLE_VALUE) CloseHandle(hi);
        if (hn != INVALID_HANDLE_VALUE) CloseHandle(hn);
    }

    /* 4b. ntdll.cpp: \Device\DeviceApi\CMApi with OBJ_INHERIT */
    typedef NTSTATUS_ (WINAPI *pfn_NtCreateFile)(HANDLE *, DWORD, OA_ *, IOSB_ *, LARGE_INTEGER *, ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);
    pfn_NtCreateFile pNtCreateFile = (pfn_NtCreateFile)(void *)GetProcAddress(nt, "NtCreateFile");
    if (pNtCreateFile) {
        USTR_ un;
        init_ustr(&un, L"\\Device\\DeviceApi\\CMApi");
        OA_ oa_i, oa_n;
        init_oa(&oa_i, &un, 0x42 /* OBJ_CASE_INSENSITIVE | OBJ_INHERIT */);
        init_oa(&oa_n, &un, 0x40 /* OBJ_CASE_INSENSITIVE */);
        IOSB_ iosb = { 0, 0 };
        HANDLE hc_i = NULL, hc_n = NULL;
        NTSTATUS_ s1 = pNtCreateFile(&hc_i, GENERIC_READ, &oa_i, &iosb, NULL, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, 1 /* FILE_OPEN */, 0, NULL, 0);
        NTSTATUS_ s2 = pNtCreateFile(&hc_n, GENERIC_READ, &oa_n, &iosb, NULL, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, 1 /* FILE_OPEN */, 0, NULL, 0);
        CHECK(s1 == 0 && hc_i && hflags_of(hc_i) == HANDLE_FLAG_INHERIT,
              "ntdll.cpp: CMApi inherit st=0x%08lx f=0x%lx", (unsigned long)s1, hc_i ? (unsigned long)hflags_of(hc_i) : 0ul);
        CHECK(s2 == 0 && hc_n && hflags_of(hc_n) == 0,
              "ntdll.cpp: CMApi non-inherit st=0x%08lx f=0x%lx", (unsigned long)s2, hc_n ? (unsigned long)hflags_of(hc_n) : 0ul);
        if (hc_i) CloseHandle(hc_i);
        if (hc_n) CloseHandle(hc_n);
    }

    /* 4c. ntdll_sysadmin_syscalls.cpp: ProcessStateChange, ThreadStateChange, CpuPartition */
    typedef NTSTATUS_ (WINAPI *pfn_NtCreateProcSC)(HANDLE *, DWORD, OA_ *, HANDLE, ULONG);
    typedef NTSTATUS_ (WINAPI *pfn_NtCreateThrSC)(HANDLE *, DWORD, OA_ *, HANDLE, ULONG);
#ifdef _WIN64
    typedef NTSTATUS_ (WINAPI *pfn_NtCreateCpuPart)(HANDLE *, DWORD, OA_ *, ULONG);
#else
    typedef NTSTATUS_ (WINAPI *pfn_NtCreateCpuPart)(HANDLE *, DWORD, OA_ *, ULONG, ULONG);
#endif
    typedef NTSTATUS_ (WINAPI *pfn_NtOpenCpuPart)(HANDLE *, DWORD, OA_ *);

    pfn_NtCreateProcSC pProcSC = (pfn_NtCreateProcSC)(void *)GetProcAddress(nt, "NtCreateProcessStateChange");
    pfn_NtCreateThrSC pThrSC = (pfn_NtCreateThrSC)(void *)GetProcAddress(nt, "NtCreateThreadStateChange");
    pfn_NtCreateCpuPart pCrCpu = (pfn_NtCreateCpuPart)(void *)GetProcAddress(nt, "NtCreateCpuPartition");
    pfn_NtOpenCpuPart pOpCpu = (pfn_NtOpenCpuPart)(void *)GetProcAddress(nt, "NtOpenCpuPartition");

    OA_ oa_inh_anon, oa_no_anon;
    init_oa(&oa_inh_anon, NULL, 0x02 /* OBJ_INHERIT */);
    init_oa(&oa_no_anon, NULL, 0);

    if (pProcSC) {
        HANDLE h1 = NULL, h0 = NULL;
        NTSTATUS_ s1 = pProcSC(&h1, 0x001F0003u, &oa_inh_anon, GetCurrentProcess(), 0);
        NTSTATUS_ s0 = pProcSC(&h0, 0x001F0003u, &oa_no_anon, GetCurrentProcess(), 0);
        CHECK(s1 == 0 && h1 && hflags_of(h1) == HANDLE_FLAG_INHERIT, "ProcSC inherit st=0x%08lx f=0x%lx", (unsigned long)s1, h1 ? (unsigned long)hflags_of(h1) : 0ul);
        CHECK(s0 == 0 && h0 && hflags_of(h0) == 0, "ProcSC non-inherit st=0x%08lx f=0x%lx", (unsigned long)s0, h0 ? (unsigned long)hflags_of(h0) : 0ul);
        if (h1) CloseHandle(h1);
        if (h0) CloseHandle(h0);
    }
    if (pThrSC) {
        HANDLE h1 = NULL, h0 = NULL;
        NTSTATUS_ s1 = pThrSC(&h1, 0x001F0003u, &oa_inh_anon, GetCurrentThread(), 0);
        NTSTATUS_ s0 = pThrSC(&h0, 0x001F0003u, &oa_no_anon, GetCurrentThread(), 0);
        CHECK(s1 == 0 && h1 && hflags_of(h1) == HANDLE_FLAG_INHERIT, "ThrSC inherit st=0x%08lx f=0x%lx", (unsigned long)s1, h1 ? (unsigned long)hflags_of(h1) : 0ul);
        CHECK(s0 == 0 && h0 && hflags_of(h0) == 0, "ThrSC non-inherit st=0x%08lx f=0x%lx", (unsigned long)s0, h0 ? (unsigned long)hflags_of(h0) : 0ul);
        if (h1) CloseHandle(h1);
        if (h0) CloseHandle(h0);
    }
    if (pCrCpu && pOpCpu) {
        WCHAR cname[64];
        swprintf(cname, 64, L"\\BaseNamedObjects\\tt_h17_cpup_%lu", (unsigned long)GetCurrentProcessId());
        USTR_ ucn;
        init_ustr(&ucn, cname);
        OA_ oac_i, oao_i, oao_n;
        init_oa(&oac_i, &ucn, 0x42 /* OBJ_CASE_INSENSITIVE | OBJ_INHERIT */);
        init_oa(&oao_i, &ucn, 0x42);
        init_oa(&oao_n, &ucn, 0x40);
        HANDLE hc = NULL, ho_i = NULL, ho_n = NULL;
#ifdef _WIN64
        NTSTATUS_ sc = pCrCpu(&hc, 0x001F0003u, &oac_i, 0);
#else
        NTSTATUS_ sc = pCrCpu(&hc, 0x001F0003u, &oac_i, 0, 0);
#endif
        CHECK(sc == 0 && hc && hflags_of(hc) == HANDLE_FLAG_INHERIT, "CpuPart create inherit st=0x%08lx f=0x%lx", (unsigned long)sc, hc ? (unsigned long)hflags_of(hc) : 0ul);
        if (hc) {
            NTSTATUS_ so1 = pOpCpu(&ho_i, 0x001F0003u, &oao_i);
            NTSTATUS_ so0 = pOpCpu(&ho_n, 0x001F0003u, &oao_n);
            CHECK(so1 == 0 && ho_i && hflags_of(ho_i) == HANDLE_FLAG_INHERIT, "CpuPart open inherit st=0x%08lx f=0x%lx", (unsigned long)so1, ho_i ? (unsigned long)hflags_of(ho_i) : 0ul);
            CHECK(so0 == 0 && ho_n && hflags_of(ho_n) == 0, "CpuPart open non-inherit st=0x%08lx f=0x%lx", (unsigned long)so0, ho_n ? (unsigned long)hflags_of(ho_n) : 0ul);
            if (ho_i) CloseHandle(ho_i);
            if (ho_n) CloseHandle(ho_n);
            CloseHandle(hc);
        }
    }

    /* 4d. ntdll_workerfactory.cpp: NtCreateWorkerFactory */
    typedef NTSTATUS_ (WINAPI *pfn_NtCreateWF)(HANDLE *, DWORD, OA_ *, HANDLE, HANDLE, void *, void *, ULONG, SIZE_T, SIZE_T);
    pfn_NtCreateWF pCrWF = (pfn_NtCreateWF)(void *)GetProcAddress(nt, "NtCreateWorkerFactory");
    if (pCrWF) {
        HANDLE iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
        CHECK(iocp != NULL, "WF: CreateIoCompletionPort");
        if (iocp) {
            HANDLE wf1 = NULL, wf0 = NULL;
            NTSTATUS_ s1 = pCrWF(&wf1, 0x000F00FFu, &oa_inh_anon, iocp, GetCurrentProcess(), (void *)test_atomic_handle_flags, NULL, 1, 0, 0);
            NTSTATUS_ s0 = pCrWF(&wf0, 0x000F00FFu, &oa_no_anon, iocp, GetCurrentProcess(), (void *)test_atomic_handle_flags, NULL, 1, 0, 0);
            CHECK(s1 == 0 && wf1 && hflags_of(wf1) == HANDLE_FLAG_INHERIT, "WF inherit st=0x%08lx f=0x%lx", (unsigned long)s1, wf1 ? (unsigned long)hflags_of(wf1) : 0ul);
            CHECK(s0 == 0 && wf0 && hflags_of(wf0) == 0, "WF non-inherit st=0x%08lx f=0x%lx", (unsigned long)s0, wf0 ? (unsigned long)hflags_of(wf0) : 0ul);
            if (wf1) CloseHandle(wf1);
            if (wf0) CloseHandle(wf0);
            CloseHandle(iocp);
        }
    }

    /* 4e. ntdll_syscalls_ext.cpp: NtAlpcCreatePort */
    typedef NTSTATUS_ (WINAPI *pfn_NtAlpcCreatePort)(HANDLE *, OA_ *, void *);
    pfn_NtAlpcCreatePort pAlpc = (pfn_NtAlpcCreatePort)(void *)GetProcAddress(nt, "NtAlpcCreatePort");
    if (pAlpc) {
        HANDLE p1 = NULL, p0 = NULL;
        NTSTATUS_ s1 = pAlpc(&p1, &oa_inh_anon, NULL);
        NTSTATUS_ s0 = pAlpc(&p0, &oa_no_anon, NULL);
        CHECK(s1 == 0 && p1 && hflags_of(p1) == HANDLE_FLAG_INHERIT, "ALPC inherit st=0x%08lx f=0x%lx", (unsigned long)s1, p1 ? (unsigned long)hflags_of(p1) : 0ul);
        CHECK(s0 == 0 && p0 && hflags_of(p0) == 0, "ALPC non-inherit st=0x%08lx f=0x%lx", (unsigned long)s0, p0 ? (unsigned long)hflags_of(p0) : 0ul);
        if (p1) CloseHandle(p1);
        if (p0) CloseHandle(p0);
    }

    /* 4f. debugapi.cpp: NtCreateDebugObject (unnamed + named new + named OBJ_OPENIF) */
    typedef NTSTATUS_ (WINAPI *pfn_NtCreateDbg)(HANDLE *, DWORD, OA_ *, ULONG);
    pfn_NtCreateDbg pCrDbg = (pfn_NtCreateDbg)(void *)GetProcAddress(nt, "NtCreateDebugObject");
    if (pCrDbg) {
        HANDLE d1 = NULL, d0 = NULL;
        NTSTATUS_ s1 = pCrDbg(&d1, 0x001F000Fu, &oa_inh_anon, 0);
        NTSTATUS_ s0 = pCrDbg(&d0, 0x001F000Fu, &oa_no_anon, 0);
        CHECK(s1 == 0 && d1 && hflags_of(d1) == HANDLE_FLAG_INHERIT, "Dbg unnamed inherit st=0x%08lx f=0x%lx", (unsigned long)s1, d1 ? (unsigned long)hflags_of(d1) : 0ul);
        CHECK(s0 == 0 && d0 && hflags_of(d0) == 0, "Dbg unnamed non-inherit st=0x%08lx f=0x%lx", (unsigned long)s0, d0 ? (unsigned long)hflags_of(d0) : 0ul);
        if (d1) CloseHandle(d1);
        if (d0) CloseHandle(d0);

        WCHAR dname[64];
        swprintf(dname, 64, L"\\BaseNamedObjects\\tt_h17_dbg_%lu", (unsigned long)GetCurrentProcessId());
        USTR_ udn;
        init_ustr(&udn, dname);
        OA_ oad_new, oad_open;
        init_oa(&oad_new, &udn, 0x42 /* OBJ_CASE_INSENSITIVE | OBJ_INHERIT */);
        init_oa(&oad_open, &udn, 0xC2 /* OBJ_OPENIF | OBJ_CASE_INSENSITIVE | OBJ_INHERIT */);
        HANDLE dn1 = NULL, dn2 = NULL;
        NTSTATUS_ sn1 = pCrDbg(&dn1, 0x001F000Fu, &oad_new, 0);
        CHECK(sn1 == 0 && dn1 && hflags_of(dn1) == HANDLE_FLAG_INHERIT, "Dbg named new inherit st=0x%08lx f=0x%lx", (unsigned long)sn1, dn1 ? (unsigned long)hflags_of(dn1) : 0ul);
        if (dn1) {
            NTSTATUS_ sn2 = pCrDbg(&dn2, 0x001F000Fu, &oad_open, 0);
            CHECK(sn2 == 0x40000000 /* STATUS_OBJECT_NAME_EXISTS */ && dn2 && hflags_of(dn2) == HANDLE_FLAG_INHERIT,
                  "Dbg named openif inherit st=0x%08lx f=0x%lx", (unsigned long)sn2, dn2 ? (unsigned long)hflags_of(dn2) : 0ul);
            if (dn2) CloseHandle(dn2);
            CloseHandle(dn1);
        }
    }

    /* 4g. ntdll.cpp: NtCreateKey with OBJ_INHERIT */
    typedef NTSTATUS_ (WINAPI *pfn_NtCreateKey)(HANDLE *, DWORD, OA_ *, ULONG, USTR_ *, ULONG, ULONG *);
    pfn_NtCreateKey pCrKey = (pfn_NtCreateKey)(void *)GetProcAddress(nt, "NtCreateKey");
    if (pCrKey) {
        USTR_ uk;
        init_ustr(&uk, L"\\Registry\\Machine\\Software");
        OA_ oak_i, oak_n;
        init_oa(&oak_i, &uk, 0x42);
        init_oa(&oak_n, &uk, 0x40);
        HANDLE hk1 = NULL, hk0 = NULL;
        ULONG disp = 0;
        NTSTATUS_ sk1 = pCrKey(&hk1, KEY_READ, &oak_i, 0, NULL, 0, &disp);
        NTSTATUS_ sk0 = pCrKey(&hk0, KEY_READ, &oak_n, 0, NULL, 0, &disp);
        CHECK(sk1 == 0 && hk1 && hflags_of(hk1) == HANDLE_FLAG_INHERIT, "NtCreateKey inherit st=0x%08lx f=0x%lx", (unsigned long)sk1, hk1 ? (unsigned long)hflags_of(hk1) : 0ul);
        CHECK(sk0 == 0 && hk0 && hflags_of(hk0) == 0, "NtCreateKey non-inherit st=0x%08lx f=0x%lx", (unsigned long)sk0, hk0 ? (unsigned long)hflags_of(hk0) : 0ul);
        if (hk1) CloseHandle(hk1);
        if (hk0) CloseHandle(hk0);
    }

    /* 4h. file.cpp: lazy std handle inheritable */
    HANDLE hout = GetStdHandle(STD_OUTPUT_HANDLE);
    if (hout && hout != INVALID_HANDLE_VALUE) {
        CHECK((hflags_of(hout) & HANDLE_FLAG_INHERIT) != 0,
              "file.cpp: STD_OUTPUT_HANDLE inherit flags=0x%lx", (unsigned long)hflags_of(hout));
    }
}

int main(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "GetModuleHandleA(ntdll.dll)");
    if (nt) {
        test_partition_type_name(nt);
        test_atomic_handle_flags(nt);
    }
    test_winmm_driver_unwind();
    test_d2d1_copy_from_rt_compin();

    if (g_fails == 0) {
        printf("TEST_H17_HDLFLG_1440 OK\n");
        fflush(stdout);
        return 0;
    }
    printf("TEST_H17_HDLFLG_1440 FAILED (%d failures)\n", g_fails);
    fflush(stdout);
    return 1;
}
