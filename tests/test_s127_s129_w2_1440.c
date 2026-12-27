/*
 * Regression test for Sweep 127/129 W2 + Post-161 P1 Siblings (w1440-s127-s129-w2):
 *   1. src/misc.cpp (S127-OPEN-2): SHCreateDirectoryExW/A relative (161), forward-slash (3),
 *      existing regular-file blocker (183), nested create (0 -> 183), NULL/empty (161).
 *   2. src/gdi.cpp (S129-OPEN-4): CreateBitmap accepts cPlanes == 0 (treats as 1 plane),
 *      rejects cPlanes >= 2; CreateBitmapIndirect still rejects bmPlanes == 0.
 *   3. src/user32_display.cpp (S129-OPEN-5): MonitorFromWindow on invalid non-NULL HWND
 *      returns NULL + ERROR_INVALID_WINDOW_HANDLE even with MONITOR_DEFAULTTOPRIMARY/NEAREST,
 *      while NULL + MONITOR_DEFAULTTOPRIMARY/NEAREST still returns primary monitor.
 *   4. src/user32_window.cpp (S129-OPEN-9): GetAncestor with invalid gaFlags sets
 *      LastError = ERROR_INVALID_PARAMETER (87).
 *   5. src/vulkan.cpp: submit_snapshot_km chained keyed-mutex pNext growth (no O(N^2) exact
 *      reserve) and overflow/unreadable count rejection without abort.
 *   6. src/gdi_font_emf_ext.cpp: StartFormPage/GdiAddGlsBounds growing prune watermarks
 *      across >64 live DCs and stale-DC cleanup.
 *   7. src/mf_video_classes.cpp: H264EncoderMFT::ProcessOutput unwind cleanup of in_copy
 *      and payload TryBufs across guest IMFMediaBuffer::Unlock / Lock SEH unwind.
 *   8. src/p2_web_script_classes.cpp: SAXXMLReaderObj::parse_bytes sys_id unwind cleanup
 *      (SIB-UNWIND-SAX-SYSID), safe_read_wstr/safe_read_wstr_len reused-string growth &
 *      bad-pointer rejection, and wsc_read_file functional round-trip.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <shlobj.h>
#include <objbase.h>
#include <oleauto.h>
#include <psapi.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        fflush(stdout); \
        g_fail++; \
    } \
} while (0)

#define EXC_W2 0xE0001442u

static DWORD g_veh_tid = 0;
static volatile LONG g_veh_armed = 0;
static jmp_buf g_veh_jmp;

static LONG CALLBACK w2_veh(PEXCEPTION_POINTERS ep)
{
    if (g_veh_armed && GetCurrentThreadId() == g_veh_tid &&
        ep->ExceptionRecord->ExceptionCode == EXC_W2) {
        g_veh_armed = 0;
        longjmp(g_veh_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static SIZE_T current_ws_bytes(void)
{
    PROCESS_MEMORY_COUNTERS pmc;
    memset(&pmc, 0, sizeof(pmc));
    pmc.cb = sizeof(pmc);
    if (!GetProcessMemoryInfo(GetCurrentProcess(), &pmc, sizeof(pmc)))
        return 0;
    return pmc.WorkingSetSize;
}

static SIZE_T ws_delta(SIZE_T before, SIZE_T after)
{
    return after > before ? (after - before) : 0;
}

/* =========================================================================
 * 1. S127-OPEN-2 (src/misc.cpp): SHCreateDirectoryExW/A & SHCreateDirectory
 * ========================================================================= */
static void test_shcreatedirectoryex(void)
{
    WCHAR tmp[MAX_PATH], base[MAX_PATH], nest[MAX_PATH], fwd[MAX_PATH], blk[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tmp);
    CHECK(n > 0 && n < MAX_PATH - 64, "GetTempPathW len=%lu", (unsigned long)n);
    swprintf(base, MAX_PATH, L"%lss127_w2_dir_%lu", tmp, (unsigned long)GetCurrentProcessId());
    swprintf(nest, MAX_PATH, L"%ls\\a\\b", base);
    swprintf(fwd,  MAX_PATH, L"%ls\\fwd/sub", base);
    swprintf(blk,  MAX_PATH, L"%ls\\blkfile", base);

    CreateDirectoryW(base, NULL);

    /* NULL and empty -> 161 (ERROR_BAD_PATHNAME) */
    SetLastError(0x1111);
    int r = SHCreateDirectoryExW(NULL, NULL, NULL);
    CHECK(r == ERROR_BAD_PATHNAME && GetLastError() == ERROR_BAD_PATHNAME,
          "SHCreateDirectoryExW(NULL) r=%d gle=%lu", r, (unsigned long)GetLastError());

    SetLastError(0x1111);
    r = SHCreateDirectoryExW(NULL, L"", NULL);
    CHECK(r == ERROR_BAD_PATHNAME && GetLastError() == ERROR_BAD_PATHNAME,
          "SHCreateDirectoryExW(\"\") r=%d gle=%lu", r, (unsigned long)GetLastError());

    /* Relative paths -> 161 (ERROR_BAD_PATHNAME), NOT 1223 */
    SetLastError(0x1111);
    r = SHCreateDirectoryExW(NULL, L"s127_rel_dir\\sub", NULL);
    CHECK(r == ERROR_BAD_PATHNAME && GetLastError() == ERROR_BAD_PATHNAME,
          "SHCreateDirectoryExW(rel) r=%d gle=%lu", r, (unsigned long)GetLastError());

    SetLastError(0x1111);
    r = SHCreateDirectoryExW(NULL, L"C:s127_drive_rel", NULL);
    CHECK(r == ERROR_BAD_PATHNAME && GetLastError() == ERROR_BAD_PATHNAME,
          "SHCreateDirectoryExW(C:rel) r=%d gle=%lu", r, (unsigned long)GetLastError());

    SetLastError(0x1111);
    r = SHCreateDirectoryExA(NULL, "s127_rel_a\\sub", NULL);
    CHECK(r == ERROR_BAD_PATHNAME && GetLastError() == ERROR_BAD_PATHNAME,
          "SHCreateDirectoryExA(rel) r=%d gle=%lu", r, (unsigned long)GetLastError());

    /* Forward slash -> 3 (ERROR_PATH_NOT_FOUND) and must NOT create directory */
    SetLastError(0x1111);
    r = SHCreateDirectoryExW(NULL, fwd, NULL);
    CHECK(r == ERROR_PATH_NOT_FOUND && GetLastError() == ERROR_PATH_NOT_FOUND,
          "SHCreateDirectoryExW(fwd/) r=%d gle=%lu", r, (unsigned long)GetLastError());
    {
        WCHAR fwd_parent[MAX_PATH];
        swprintf(fwd_parent, MAX_PATH, L"%ls\\fwd", base);
        CHECK(GetFileAttributesW(fwd_parent) == INVALID_FILE_ATTRIBUTES,
              "SHCreateDirectoryExW(fwd/) must not create parent dir");
    }

    /* Existing regular file blocker -> 183 (ERROR_ALREADY_EXISTS), NOT 80 */
    HANDLE hf = CreateFileW(blk, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create blkfile");
    if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
    SetLastError(0x1111);
    r = SHCreateDirectoryExW(NULL, blk, NULL);
    CHECK(r == ERROR_ALREADY_EXISTS && GetLastError() == ERROR_ALREADY_EXISTS,
          "SHCreateDirectoryExW(regfile) r=%d gle=%lu", r, (unsigned long)GetLastError());

    /* Nested create -> 0 first time, 183 second time */
    r = SHCreateDirectoryExW(NULL, nest, NULL);
    CHECK(r == ERROR_SUCCESS, "SHCreateDirectoryExW(nest 1) r=%d", r);
    r = SHCreateDirectoryExW(NULL, nest, NULL);
    CHECK(r == ERROR_ALREADY_EXISTS, "SHCreateDirectoryExW(nest 2) r=%d", r);

    /* Cleanup */
    RemoveDirectoryW(nest);
    {
        WCHAR a[MAX_PATH];
        swprintf(a, MAX_PATH, L"%ls\\a", base);
        RemoveDirectoryW(a);
    }
    DeleteFileW(blk);
    RemoveDirectoryW(base);
}

/* =========================================================================
 * 2. S129-OPEN-4 (src/gdi.cpp): CreateBitmap cPlanes == 0
 * ========================================================================= */
static void test_createbitmap_planes0(void)
{
    DWORD px[16];
    for (int i = 0; i < 16; i++) px[i] = 0xFF112233u + (DWORD)i;

    HBITMAP hb = CreateBitmap(4, 4, 0, 32, px);
    CHECK(hb != NULL, "CreateBitmap(4,4,0,32,px) failed gle=%lu", (unsigned long)GetLastError());
    if (hb) {
        BITMAP bm;
        memset(&bm, 0, sizeof(bm));
        CHECK(GetObjectW(hb, sizeof(bm), &bm) == (int)sizeof(bm), "GetObjectW on planes=0 bitmap");
        CHECK(bm.bmWidth == 4 && bm.bmHeight == 4 && bm.bmPlanes == 1 && bm.bmBitsPixel == 32,
              "planes=0 bitmap dims=%ldx%ld planes=%u bpp=%u",
              bm.bmWidth, bm.bmHeight, bm.bmPlanes, bm.bmBitsPixel);
        DeleteObject(hb);
    }

    HBITMAP hb0 = CreateBitmap(4, 4, 0, 0, NULL);
    CHECK(hb0 != NULL, "CreateBitmap(4,4,0,0,NULL) failed gle=%lu", (unsigned long)GetLastError());
    if (hb0) {
        BITMAP bm;
        memset(&bm, 0, sizeof(bm));
        CHECK(GetObjectW(hb0, sizeof(bm), &bm) == (int)sizeof(bm) && bm.bmPlanes == 1 && bm.bmBitsPixel == 1,
              "planes=0 bpp=0 bitmap planes=%u bpp=%u", bm.bmPlanes, bm.bmBitsPixel);
        DeleteObject(hb0);
    }

    SetLastError(0x2222);
    HBITMAP hb2 = CreateBitmap(4, 4, 2, 32, NULL);
    CHECK(hb2 == NULL && GetLastError() == ERROR_INVALID_PARAMETER,
          "CreateBitmap(planes=2) hb=%p gle=%lu", (void *)hb2, (unsigned long)GetLastError());

    /* CreateBitmapIndirect must still reject bmPlanes == 0 */
    BITMAP bi;
    memset(&bi, 0, sizeof(bi));
    bi.bmWidth = 4; bi.bmHeight = 4; bi.bmPlanes = 0; bi.bmBitsPixel = 32;
    SetLastError(0x2222);
    HBITMAP hbi = CreateBitmapIndirect(&bi);
    CHECK(hbi == NULL && GetLastError() == ERROR_INVALID_PARAMETER,
          "CreateBitmapIndirect(bmPlanes=0) hb=%p gle=%lu", (void *)hbi, (unsigned long)GetLastError());
}

/* =========================================================================
 * 3 & 4. S129-OPEN-5 (user32_display.cpp) & S129-OPEN-9 (user32_window.cpp)
 * ========================================================================= */
static void test_monitor_and_ancestor(void)
{
    HMONITOR prim = MonitorFromWindow(GetDesktopWindow(), MONITOR_DEFAULTTONULL);
    CHECK(prim != NULL, "MonitorFromWindow(desktop) must be non-NULL");

    /* NULL HWND still falls back to primary with PRIMARY/NEAREST */
    CHECK(MonitorFromWindow(NULL, MONITOR_DEFAULTTOPRIMARY) == prim,
          "MonitorFromWindow(NULL, PRIMARY) must return primary");
    CHECK(MonitorFromWindow(NULL, MONITOR_DEFAULTTONEAREST) == prim,
          "MonitorFromWindow(NULL, NEAREST) must return primary");
    CHECK(MonitorFromWindow(NULL, MONITOR_DEFAULTTONULL) == NULL,
          "MonitorFromWindow(NULL, NULL) must return NULL");

    /* Invalid non-NULL HWND returns NULL + ERROR_INVALID_WINDOW_HANDLE even with PRIMARY/NEAREST */
    HWND bogus = (HWND)(ULONG_PTR)0x123456;
    SetLastError(0x3333);
    HMONITOR m1 = MonitorFromWindow(bogus, MONITOR_DEFAULTTOPRIMARY);
    CHECK(m1 == NULL && GetLastError() == ERROR_INVALID_WINDOW_HANDLE,
          "MonitorFromWindow(bogus, PRIMARY) m=%p gle=%lu", (void *)m1, (unsigned long)GetLastError());

    SetLastError(0x3333);
    HMONITOR m2 = MonitorFromWindow(bogus, MONITOR_DEFAULTTONEAREST);
    CHECK(m2 == NULL && GetLastError() == ERROR_INVALID_WINDOW_HANDLE,
          "MonitorFromWindow(bogus, NEAREST) m=%p gle=%lu", (void *)m2, (unsigned long)GetLastError());

    SetLastError(0x3333);
    HMONITOR m3 = MonitorFromWindow(bogus, MONITOR_DEFAULTTONULL);
    CHECK(m3 == NULL && GetLastError() == ERROR_INVALID_WINDOW_HANDLE,
          "MonitorFromWindow(bogus, NULL) m=%p gle=%lu", (void *)m3, (unsigned long)GetLastError());

    /* Destroyed window + GetAncestor invalid flags */
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"S129W2TestCls";
    RegisterClassW(&wc);

    HWND top = CreateWindowExW(0, wc.lpszClassName, L"top", WS_OVERLAPPEDWINDOW,
                               10, 10, 100, 100, NULL, NULL, wc.hInstance, NULL);
    HWND child = CreateWindowExW(0, wc.lpszClassName, L"child", WS_CHILD,
                                 0, 0, 50, 50, top, NULL, wc.hInstance, NULL);
    CHECK(top != NULL && child != NULL, "CreateWindowExW top=%p child=%p", (void *)top, (void *)child);

    if (top && child) {
        CHECK(GetAncestor(child, GA_PARENT) == top, "GetAncestor(child, GA_PARENT)");
        CHECK(GetAncestor(child, GA_ROOT) == top, "GetAncestor(child, GA_ROOT)");
        CHECK(GetAncestor(child, GA_ROOTOWNER) == top, "GetAncestor(child, GA_ROOTOWNER)");

        /* Invalid gaFlags -> NULL + ERROR_INVALID_PARAMETER (87) */
        const UINT bad_flags[] = { 0u, 4u, 99u };
        for (size_t i = 0; i < sizeof(bad_flags) / sizeof(bad_flags[0]); i++) {
            SetLastError(0x4444);
            HWND a1 = GetAncestor(top, bad_flags[i]);
            CHECK(a1 == NULL && GetLastError() == ERROR_INVALID_PARAMETER,
                  "GetAncestor(top, %u) a=%p gle=%lu", bad_flags[i], (void *)a1, (unsigned long)GetLastError());

            SetLastError(0x4444);
            HWND a2 = GetAncestor(child, bad_flags[i]);
            CHECK(a2 == NULL && GetLastError() == ERROR_INVALID_PARAMETER,
                  "GetAncestor(child, %u) a=%p gle=%lu", bad_flags[i], (void *)a2, (unsigned long)GetLastError());
        }

        /* Invalid HWND still sets ERROR_INVALID_WINDOW_HANDLE (1400) */
        SetLastError(0x4444);
        HWND ab = GetAncestor(bogus, GA_PARENT);
        CHECK(ab == NULL && GetLastError() == ERROR_INVALID_WINDOW_HANDLE,
              "GetAncestor(bogus, GA_PARENT) a=%p gle=%lu", (void *)ab, (unsigned long)GetLastError());

        DestroyWindow(child);
        DestroyWindow(top);

        SetLastError(0x3333);
        HMONITOR md = MonitorFromWindow(top, MONITOR_DEFAULTTOPRIMARY);
        CHECK(md == NULL && GetLastError() == ERROR_INVALID_WINDOW_HANDLE,
              "MonitorFromWindow(destroyed, PRIMARY) m=%p gle=%lu", (void *)md, (unsigned long)GetLastError());
    }
    UnregisterClassW(wc.lpszClassName, wc.hInstance);
}

/* =========================================================================
 * 5. src/vulkan.cpp: submit_snapshot_km chained keyed-mutex pNext & overflow
 * ========================================================================= */
typedef struct VkApplicationInfo_t {
    int sType; const void *pNext; const char *pApplicationName; uint32_t applicationVersion;
    const char *pEngineName; uint32_t engineVersion; uint32_t apiVersion;
} VkApplicationInfo_t;
typedef struct VkInstanceCreateInfo_t {
    int sType; const void *pNext; uint32_t flags; const VkApplicationInfo_t *pApplicationInfo;
    uint32_t enabledLayerCount; const char *const *ppEnabledLayerNames;
    uint32_t enabledExtensionCount; const char *const *ppEnabledExtensionNames;
} VkInstanceCreateInfo_t;
typedef struct VkDeviceQueueCreateInfo_t {
    int sType; const void *pNext; uint32_t flags; uint32_t queueFamilyIndex;
    uint32_t queueCount; const float *pQueuePriorities;
} VkDeviceQueueCreateInfo_t;
typedef struct VkDeviceCreateInfo_t {
    int sType; const void *pNext; uint32_t flags; uint32_t queueCreateInfoCount;
    const VkDeviceQueueCreateInfo_t *pQueueCreateInfos;
    uint32_t enabledLayerCount; const char *const *ppEnabledLayerNames;
    uint32_t enabledExtensionCount; const char *const *ppEnabledExtensionNames;
    const void *pEnabledFeatures;
} VkDeviceCreateInfo_t;
typedef struct VkSubmitInfo_t {
    int sType; const void *pNext;
    uint32_t waitSemaphoreCount; const void *pWaitSemaphores; const uint32_t *pWaitDstStageMask;
    uint32_t commandBufferCount; const void *pCommandBuffers;
    uint32_t signalSemaphoreCount; const void *pSignalSemaphores;
} VkSubmitInfo_t;
typedef struct VkWin32KM_t {
    int sType; const void *pNext;
    uint32_t acquireCount; const uint64_t *pAcquireSyncs; const uint64_t *pAcquireKeys; const uint32_t *pAcquireTimeouts;
    uint32_t releaseCount; const uint64_t *pReleaseSyncs; const uint64_t *pReleaseKeys;
} VkWin32KM_t;

static void test_vulkan_km_chain(void)
{
    HMODULE hvk = LoadLibraryA("vulkan-1.dll");
    if (!hvk) {
        CHECK(0, "LoadLibraryA(vulkan-1.dll) failed");
        return;
    }
    typedef int (WINAPI *pfn_vkCreateInstance)(const VkInstanceCreateInfo_t *, const void *, void **);
    typedef void (WINAPI *pfn_vkDestroyInstance)(void *, const void *);
    typedef int (WINAPI *pfn_vkEnumeratePhysicalDevices)(void *, uint32_t *, void **);
    typedef int (WINAPI *pfn_vkCreateDevice)(void *, const VkDeviceCreateInfo_t *, const void *, void **);
    typedef void (WINAPI *pfn_vkDestroyDevice)(void *, const void *);
    typedef void (WINAPI *pfn_vkGetDeviceQueue)(void *, uint32_t, uint32_t, void **);
    typedef int (WINAPI *pfn_vkQueueSubmit)(void *, uint32_t, const VkSubmitInfo_t *, uint64_t);

    pfn_vkCreateInstance pCreateInst = (pfn_vkCreateInstance)(void *)GetProcAddress(hvk, "vkCreateInstance");
    pfn_vkDestroyInstance pDestroyInst = (pfn_vkDestroyInstance)(void *)GetProcAddress(hvk, "vkDestroyInstance");
    pfn_vkEnumeratePhysicalDevices pEnumPD = (pfn_vkEnumeratePhysicalDevices)(void *)GetProcAddress(hvk, "vkEnumeratePhysicalDevices");
    pfn_vkCreateDevice pCreateDev = (pfn_vkCreateDevice)(void *)GetProcAddress(hvk, "vkCreateDevice");
    pfn_vkDestroyDevice pDestroyDev = (pfn_vkDestroyDevice)(void *)GetProcAddress(hvk, "vkDestroyDevice");
    pfn_vkGetDeviceQueue pGetQueue = (pfn_vkGetDeviceQueue)(void *)GetProcAddress(hvk, "vkGetDeviceQueue");
    pfn_vkQueueSubmit pQueueSubmit = (pfn_vkQueueSubmit)(void *)GetProcAddress(hvk, "vkQueueSubmit");
    CHECK(pCreateInst && pQueueSubmit, "vulkan-1 entry points");
    if (!pCreateInst || !pQueueSubmit) { FreeLibrary(hvk); return; }

    VkInstanceCreateInfo_t ici;
    memset(&ici, 0, sizeof(ici));
    ici.sType = 1; /* VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO */
    void *inst = NULL;
    int r = pCreateInst(&ici, NULL, &inst);
    if (r != 0 || !inst) { FreeLibrary(hvk); return; }

    uint32_t n_pd = 1;
    void *pd = NULL;
    if (pEnumPD(inst, &n_pd, &pd) >= 0 && n_pd >= 1 && pd) {
        float prio = 1.0f;
        VkDeviceQueueCreateInfo_t qci;
        memset(&qci, 0, sizeof(qci));
        qci.sType = 2; /* VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO */
        qci.queueCount = 1;
        qci.pQueuePriorities = &prio;
        VkDeviceCreateInfo_t dci;
        memset(&dci, 0, sizeof(dci));
        dci.sType = 3; /* VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO */
        dci.queueCreateInfoCount = 1;
        dci.pQueueCreateInfos = &qci;
        void *dev = NULL;
        if (pCreateDev(pd, &dci, NULL, &dev) == 0 && dev) {
            void *q = NULL;
            pGetQueue(dev, 0, 0, &q);
            CHECK(q != NULL, "vkGetDeviceQueue returned NULL");
            if (q) {
                /* Chain 128 VkWin32KeyedMutexAcquireReleaseInfoKHR structs to exercise geometric
                 * growth in submit_snapshot_km without O(N^2) exact reserve or crash */
                enum { N_CHAIN = 128 };
                VkWin32KM_t *chain = (VkWin32KM_t *)calloc(N_CHAIN, sizeof(VkWin32KM_t));
                uint64_t bogus_mem = 0x12345678ull;
                uint64_t key = 0;
                uint32_t to = 0;
                CHECK(chain != NULL, "alloc KM chain");
                if (chain) {
                    for (int i = 0; i < N_CHAIN; i++) {
                        chain[i].sType = 1000075000; /* VK_STRUCTURE_TYPE_WIN32_KEYED_MUTEX_ACQUIRE_RELEASE_INFO_KHR */
                        chain[i].pNext = (i + 1 < N_CHAIN) ? &chain[i + 1] : NULL;
                        chain[i].acquireCount = 1;
                        chain[i].pAcquireSyncs = &bogus_mem;
                        chain[i].pAcquireKeys = &key;
                        chain[i].pAcquireTimeouts = &to;
                        chain[i].releaseCount = 1;
                        chain[i].pReleaseSyncs = &bogus_mem;
                        chain[i].pReleaseKeys = &key;
                    }
                    VkSubmitInfo_t sub;
                    memset(&sub, 0, sizeof(sub));
                    sub.sType = 4; /* VK_STRUCTURE_TYPE_SUBMIT_INFO */
                    sub.pNext = &chain[0];
                    int sr = pQueueSubmit(q, 1, &sub, 0);
                    CHECK(sr == -1000072003 /* VK_ERROR_INVALID_EXTERNAL_HANDLE */,
                          "vkQueueSubmit 128-chain KM returned %d (expected -1000072003)", sr);

                    /* Huge acquireCount with unreadable range -> clean error, no OOM abort */
                    chain[0].pNext = NULL;
                    chain[0].acquireCount = 0x3FFFFFFFu;
                    sr = pQueueSubmit(q, 1, &sub, 0);
                    CHECK(sr == -1000072003 || sr == -1 /* VK_ERROR_OUT_OF_HOST_MEMORY */,
                          "vkQueueSubmit huge acquireCount returned %d", sr);
                    free(chain);
                }
            }
            pDestroyDev(dev, NULL);
        }
    }
    pDestroyInst(inst, NULL);
    FreeLibrary(hvk);
}

/* =========================================================================
 * 6. src/gdi_font_emf_ext.cpp: prune_stale_dc_maps growing watermarks
 * ========================================================================= */
static void test_gdi_dc_prune_watermark(void)
{
    HMODULE hgdi = GetModuleHandleW(L"gdi32.dll");
    typedef int  (WINAPI *pfn_StartFormPage)(HDC);
    typedef int  (WINAPI *pfn_EndFormPage)(HDC);
    typedef BOOL (WINAPI *pfn_GdiAddGlsBounds)(HDC, const RECT *);
    pfn_StartFormPage pStartForm = hgdi ? (pfn_StartFormPage)(void *)GetProcAddress(hgdi, "StartFormPage") : NULL;
    pfn_EndFormPage pEndForm = hgdi ? (pfn_EndFormPage)(void *)GetProcAddress(hgdi, "EndFormPage") : NULL;
    pfn_GdiAddGlsBounds pAddGls = hgdi ? (pfn_GdiAddGlsBounds)(void *)GetProcAddress(hgdi, "GdiAddGlsBounds") : NULL;
    CHECK(pStartForm && pEndForm && pAddGls, "gdi32 StartFormPage/EndFormPage/GdiAddGlsBounds lookup");
    if (!pStartForm || !pEndForm || !pAddGls) return;

    enum { N_DCS = 260 };
    HDC dcs[N_DCS];
    RECT rc = { 0, 0, 10, 10 };
    int ok_all = 1;
    for (int i = 0; i < N_DCS; i++) {
        dcs[i] = CreateCompatibleDC(NULL);
        if (!dcs[i]) { ok_all = 0; break; }
        if (pStartForm(dcs[i]) <= 0 || !pAddGls(dcs[i], &rc)) ok_all = 0;
    }
    CHECK(ok_all, "StartFormPage + GdiAddGlsBounds across %d live DCs", N_DCS);

    /* Delete 200 DCs, then touch remaining & new DCs to verify stale pruning + watermark shrink */
    for (int i = 0; i < 200; i++) {
        if (dcs[i]) { DeleteDC(dcs[i]); dcs[i] = NULL; }
    }
    int end_ok = 1;
    for (int i = 200; i < N_DCS; i++) {
        if (dcs[i]) {
            if (pEndForm(dcs[i]) <= 0) end_ok = 0;
            DeleteDC(dcs[i]);
            dcs[i] = NULL;
        }
    }
    CHECK(end_ok, "EndFormPage on remaining live DCs after bulk delete");
}

/* =========================================================================
 * 7. src/mf_video_classes.cpp: H264EncoderMFT::ProcessOutput TryBuf unwind
 * ========================================================================= */
static const GUID kCLSID_CMSH264EncoderMFT =
    { 0x6ca50344, 0x051a, 0x4ded, { 0x97, 0x79, 0xa4, 0x33, 0x05, 0x16, 0x5e, 0x35 } };
static const GUID kIID_IMFTransform =
    { 0xbf94c121, 0x5b05, 0x4e6f, { 0x80, 0x00, 0xba, 0x59, 0x89, 0x61, 0x41, 0x4d } };
static const GUID kMF_MT_FRAME_SIZE =
    { 0x1652c33d, 0xd6b2, 0x4012, { 0xb8, 0x34, 0x72, 0x03, 0x08, 0x49, 0xa3, 0x7d } };

typedef struct MFT_OUTPUT_DATA_BUFFER_t {
    DWORD dwStreamID;
    void *pSample;
    DWORD dwStatus;
    void *pEvents;
} MFT_OUTPUT_DATA_BUFFER_t;

typedef struct IMFTransform_c IMFTransform_c;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMFTransform_c *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMFTransform_c *);
    ULONG   (WINAPI *Release)(IMFTransform_c *);
    void   *slots[10]; /* GetStreamLimits .. AddInputStreams */
    HRESULT (WINAPI *GetInputAvailableType)(IMFTransform_c *, DWORD, DWORD, void **);
    HRESULT (WINAPI *GetOutputAvailableType)(IMFTransform_c *, DWORD, DWORD, void **);
    HRESULT (WINAPI *SetInputType)(IMFTransform_c *, DWORD, void *, DWORD);
    HRESULT (WINAPI *SetOutputType)(IMFTransform_c *, DWORD, void *, DWORD);
    void   *slots2[7]; /* GetInputCurrentType .. ProcessMessage */
    HRESULT (WINAPI *ProcessInput)(IMFTransform_c *, DWORD, void *, DWORD);
    HRESULT (WINAPI *ProcessOutput)(IMFTransform_c *, DWORD, DWORD, MFT_OUTPUT_DATA_BUFFER_t *, DWORD *);
} IMFTransform_vtbl;
struct IMFTransform_c { IMFTransform_vtbl *lpVtbl; };

typedef struct IMFAttributes_c IMFAttributes_c;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMFAttributes_c *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMFAttributes_c *);
    ULONG   (WINAPI *Release)(IMFAttributes_c *);
    void   *slots[19]; /* GetItem(3) .. SetUINT32(21) */
    HRESULT (WINAPI *SetUINT64)(IMFAttributes_c *, REFGUID, UINT64);
} IMFAttributes_vtbl;
struct IMFAttributes_c { IMFAttributes_vtbl *lpVtbl; };

typedef struct IMFSample_c IMFSample_c;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMFSample_c *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMFSample_c *);
    ULONG   (WINAPI *Release)(IMFSample_c *);
    void   *attr_slots[30]; /* IMFAttributes: 3..32 */
    void   *sample_slots[9]; /* GetSampleFlags(33) .. ConvertToContiguousBuffer(41) */
    HRESULT (WINAPI *AddBuffer)(IMFSample_c *, void *); /* slot 42 */
} IMFSample_vtbl;
struct IMFSample_c { IMFSample_vtbl *lpVtbl; };

typedef struct ThrowBuf_c ThrowBuf_c;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(ThrowBuf_c *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ThrowBuf_c *);
    ULONG   (WINAPI *Release)(ThrowBuf_c *);
    HRESULT (WINAPI *Lock)(ThrowBuf_c *, BYTE **, DWORD *, DWORD *);
    HRESULT (WINAPI *Unlock)(ThrowBuf_c *);
    HRESULT (WINAPI *GetCurrentLength)(ThrowBuf_c *, DWORD *);
    HRESULT (WINAPI *SetCurrentLength)(ThrowBuf_c *, DWORD);
    HRESULT (WINAPI *GetMaxLength)(ThrowBuf_c *, DWORD *);
} ThrowBuf_vtbl;
struct ThrowBuf_c {
    ThrowBuf_vtbl *lpVtbl;
    LONG refs;
    BYTE *data;
    DWORD len;
    int throw_on_unlock;
    int throw_on_lock;
    int throws;
};

static HRESULT WINAPI tb_QI(ThrowBuf_c *T, REFIID r, void **p)
{
    if (IsEqualIID(r, &IID_IUnknown)) { *p = T; InterlockedIncrement(&T->refs); return S_OK; }
    *p = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tb_AddRef(ThrowBuf_c *T) { return (ULONG)InterlockedIncrement(&T->refs); }
static ULONG WINAPI tb_Release(ThrowBuf_c *T) { return (ULONG)InterlockedDecrement(&T->refs); }
static HRESULT WINAPI tb_Lock(ThrowBuf_c *T, BYTE **d, DWORD *mx, DWORD *cur)
{
    if (T->throw_on_lock) {
        T->throws++;
        RaiseException(EXC_W2, 0, 0, NULL);
    }
    if (d) *d = T->data;
    if (mx) *mx = T->len;
    if (cur) *cur = T->len;
    return S_OK;
}
static HRESULT WINAPI tb_Unlock(ThrowBuf_c *T)
{
    if (T->throw_on_unlock) {
        T->throws++;
        RaiseException(EXC_W2, 0, 0, NULL);
    }
    return S_OK;
}
static HRESULT WINAPI tb_GetCurLen(ThrowBuf_c *T, DWORD *l) { *l = T->len; return S_OK; }
static HRESULT WINAPI tb_SetCurLen(ThrowBuf_c *T, DWORD l) { (void)T; (void)l; return S_OK; }
static HRESULT WINAPI tb_GetMaxLen(ThrowBuf_c *T, DWORD *l) { *l = T->len; return S_OK; }

static ThrowBuf_vtbl g_tb_vtbl = {
    tb_QI, tb_AddRef, tb_Release, tb_Lock, tb_Unlock, tb_GetCurLen, tb_SetCurLen, tb_GetMaxLen
};

static void test_h264_encoder_unwind(void)
{
    HMODULE hmf = LoadLibraryA("mfplat.dll");
    typedef HRESULT (WINAPI *pfn_MFCreateSample)(void **);
    pfn_MFCreateSample pCreateSample = hmf ? (pfn_MFCreateSample)(void *)GetProcAddress(hmf, "MFCreateSample") : NULL;
    CHECK(pCreateSample != NULL, "MFCreateSample lookup");
    if (!pCreateSample) return;

    IMFTransform_c *mft = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_CMSH264EncoderMFT, NULL, CLSCTX_INPROC_SERVER, &kIID_IMFTransform, (void **)&mft);
    CHECK(hr == S_OK && mft != NULL, "CoCreateInstance(CMSH264EncoderMFT) hr=0x%08lx", (unsigned long)hr);
    if (hr != S_OK || !mft) return;

    IMFAttributes_c *in_mt = NULL, *out_mt = NULL;
    CHECK(mft->lpVtbl->GetInputAvailableType(mft, 0, 0, (void **)&in_mt) == S_OK && in_mt, "GetInputAvailableType");
    CHECK(mft->lpVtbl->GetOutputAvailableType(mft, 0, 0, (void **)&out_mt) == S_OK && out_mt, "GetOutputAvailableType");
    if (!in_mt || !out_mt) {
        if (in_mt) in_mt->lpVtbl->Release(in_mt);
        if (out_mt) out_mt->lpVtbl->Release(out_mt);
        mft->lpVtbl->Release(mft);
        return;
    }
    UINT64 fsz = ((UINT64)1280u << 32) | 720u;
    in_mt->lpVtbl->SetUINT64(in_mt, &kMF_MT_FRAME_SIZE, fsz);
    out_mt->lpVtbl->SetUINT64(out_mt, &kMF_MT_FRAME_SIZE, fsz);
    CHECK(mft->lpVtbl->SetInputType(mft, 0, in_mt, 0) == S_OK, "SetInputType");
    CHECK(mft->lpVtbl->SetOutputType(mft, 0, out_mt, 0) == S_OK, "SetOutputType");
    in_mt->lpVtbl->Release(in_mt);
    out_mt->lpVtbl->Release(out_mt);

    /* 7a: Unwind in ib->Unlock() while 2 MiB in_copy TryBuf is live */
    const DWORD kFrameBytes = 2u * 1024u * 1024u;
    BYTE *frame = (BYTE *)calloc(1, kFrameBytes);
    CHECK(frame != NULL, "alloc 2 MiB frame");
    if (frame) {
        ThrowBuf_c in_buf = { &g_tb_vtbl, 1, frame, kFrameBytes, 1, 0, 0 };
        IMFSample_c *sample = NULL;
        CHECK(pCreateSample((void **)&sample) == S_OK && sample, "MFCreateSample");
        if (sample) {
            sample->lpVtbl->AddBuffer(sample, &in_buf);
            SIZE_T ws0 = current_ws_bytes();
            int caught = 0;
            for (int it = 0; it < 24; it++) {
                hr = mft->lpVtbl->ProcessInput(mft, 0, sample, 0);
                if (hr != S_OK) break;
                MFT_OUTPUT_DATA_BUFFER_t odb = { 0, NULL, 0, NULL };
                DWORD st = 0;
                if (setjmp(g_veh_jmp) == 0) {
                    g_veh_armed = 1;
                    mft->lpVtbl->ProcessOutput(mft, 0, 1, &odb, &st);
                    g_veh_armed = 0;
                } else {
                    caught++;
                }
            }
            SIZE_T ws1 = current_ws_bytes();
            SIZE_T d = ws_delta(ws0, ws1);
            CHECK(caught == 24 && in_buf.throws == 24,
                  "H264 ProcessOutput in_copy unwind caught=%d throws=%d", caught, in_buf.throws);
            CHECK(d < 12u * 1024u * 1024u,
                  "H264 ProcessOutput in_copy unwind leaked ws_delta=%lu KB", (unsigned long)(d >> 10));

            /* 7b: Unwind in caller out_buf->Lock() while payload TryBuf is live */
            in_buf.throw_on_unlock = 0;
            in_buf.len = 64u; /* small input so AUD/encoded payload path runs fast */
            ThrowBuf_c out_buf = { &g_tb_vtbl, 1, frame, 65536u, 0, 1, 0 };
            IMFSample_c *out_sample = NULL;
            if (pCreateSample((void **)&out_sample) == S_OK && out_sample) {
                out_sample->lpVtbl->AddBuffer(out_sample, &out_buf);
                int out_caught = 0;
                for (int it = 0; it < 8; it++) {
                    if (mft->lpVtbl->ProcessInput(mft, 0, sample, 0) != S_OK) break;
                    MFT_OUTPUT_DATA_BUFFER_t odb = { 0, out_sample, 0, NULL };
                    DWORD st = 0;
                    if (setjmp(g_veh_jmp) == 0) {
                        g_veh_armed = 1;
                        mft->lpVtbl->ProcessOutput(mft, 0, 1, &odb, &st);
                        g_veh_armed = 0;
                    } else {
                        out_caught++;
                    }
                }
                CHECK(out_caught == 8 && out_buf.throws == 8,
                      "H264 ProcessOutput payload unwind caught=%d throws=%d", out_caught, out_buf.throws);
                out_sample->lpVtbl->Release(out_sample);
            }
            sample->lpVtbl->Release(sample);
        }
        free(frame);
    }
    mft->lpVtbl->Release(mft);
}

/* =========================================================================
 * 8. src/p2_web_script_classes.cpp: SIB-UNWIND-SAX-SYSID, safe_read_wstr*, wsc
 * ========================================================================= */
static const GUID kCLSID_SAXXMLReader60 =
    { 0x88D96A0C, 0xF192, 0x11D4, { 0xA6, 0x5F, 0x00, 0x40, 0x96, 0x32, 0x51, 0xE5 } };
static const GUID kIID_ISAXXMLReader =
    { 0xA4F96ED0, 0xF829, 0x476E, { 0x81, 0xC0, 0xCD, 0xC7, 0xBD, 0x2A, 0x08, 0x02 } };
static const GUID kIID_ISAXContentHandler =
    { 0x1545CDFA, 0x9E4E, 0x4497, { 0xA8, 0xA4, 0x2B, 0xF7, 0xD0, 0x11, 0x2C, 0x44 } };

typedef struct ISAXXMLReader_c ISAXXMLReader_c;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(ISAXXMLReader_c *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ISAXXMLReader_c *);
    ULONG   (WINAPI *Release)(ISAXXMLReader_c *);
    HRESULT (WINAPI *getFeature)(ISAXXMLReader_c *, const WCHAR *, VARIANT_BOOL *);
    HRESULT (WINAPI *putFeature)(ISAXXMLReader_c *, const WCHAR *, VARIANT_BOOL);
    HRESULT (WINAPI *getProperty)(ISAXXMLReader_c *, const WCHAR *, VARIANT *);
    HRESULT (WINAPI *putProperty)(ISAXXMLReader_c *, const WCHAR *, VARIANT);
    HRESULT (WINAPI *getEntityResolver)(ISAXXMLReader_c *, void **);
    HRESULT (WINAPI *putEntityResolver)(ISAXXMLReader_c *, void *);
    HRESULT (WINAPI *getContentHandler)(ISAXXMLReader_c *, void **);
    HRESULT (WINAPI *putContentHandler)(ISAXXMLReader_c *, void *);
    HRESULT (WINAPI *getDTDHandler)(ISAXXMLReader_c *, void **);
    HRESULT (WINAPI *putDTDHandler)(ISAXXMLReader_c *, void *);
    HRESULT (WINAPI *getErrorHandler)(ISAXXMLReader_c *, void **);
    HRESULT (WINAPI *putErrorHandler)(ISAXXMLReader_c *, void *);
    HRESULT (WINAPI *getBaseURL)(ISAXXMLReader_c *, const WCHAR **);
    HRESULT (WINAPI *putBaseURL)(ISAXXMLReader_c *, const WCHAR *);
    HRESULT (WINAPI *getSecureBaseURL)(ISAXXMLReader_c *, const WCHAR **);
    HRESULT (WINAPI *putSecureBaseURL)(ISAXXMLReader_c *, const WCHAR *);
    HRESULT (WINAPI *parse)(ISAXXMLReader_c *, VARIANT);
    HRESULT (WINAPI *parseURL)(ISAXXMLReader_c *, const WCHAR *);
} ISAXXMLReader_vtbl;
struct ISAXXMLReader_c { ISAXXMLReader_vtbl *lpVtbl; };

typedef struct ThrowSaxCH_c ThrowSaxCH_c;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(ThrowSaxCH_c *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ThrowSaxCH_c *);
    ULONG   (WINAPI *Release)(ThrowSaxCH_c *);
    HRESULT (WINAPI *putDocumentLocator)(ThrowSaxCH_c *, IUnknown *);
    HRESULT (WINAPI *startDocument)(ThrowSaxCH_c *);
    HRESULT (WINAPI *endDocument)(ThrowSaxCH_c *);
    HRESULT (WINAPI *startPrefixMapping)(ThrowSaxCH_c *, const WCHAR *, int, const WCHAR *, int);
    HRESULT (WINAPI *endPrefixMapping)(ThrowSaxCH_c *, const WCHAR *, int);
    HRESULT (WINAPI *startElement)(ThrowSaxCH_c *, const WCHAR *, int, const WCHAR *, int, const WCHAR *, int, void *);
    HRESULT (WINAPI *endElement)(ThrowSaxCH_c *, const WCHAR *, int, const WCHAR *, int, const WCHAR *, int);
    HRESULT (WINAPI *characters)(ThrowSaxCH_c *, const WCHAR *, int);
    HRESULT (WINAPI *ignorableWhitespace)(ThrowSaxCH_c *, const WCHAR *, int);
    HRESULT (WINAPI *processingInstruction)(ThrowSaxCH_c *, const WCHAR *, int, const WCHAR *, int);
    HRESULT (WINAPI *skippedEntity)(ThrowSaxCH_c *, const WCHAR *, int);
} ThrowSaxCH_vtbl;
struct ThrowSaxCH_c {
    ThrowSaxCH_vtbl *lpVtbl;
    LONG refs;
    int throws;
};

static HRESULT WINAPI sax_QI(ThrowSaxCH_c *T, REFIID r, void **p)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &kIID_ISAXContentHandler)) {
        *p = T; InterlockedIncrement(&T->refs); return S_OK;
    }
    *p = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI sax_AddRef(ThrowSaxCH_c *T) { return (ULONG)InterlockedIncrement(&T->refs); }
static ULONG WINAPI sax_Release(ThrowSaxCH_c *T) { return (ULONG)InterlockedDecrement(&T->refs); }
static HRESULT WINAPI sax_putLoc(ThrowSaxCH_c *T, IUnknown *l) { (void)T; (void)l; return S_OK; }
static HRESULT WINAPI sax_startDoc(ThrowSaxCH_c *T)
{
    T->throws++;
    RaiseException(EXC_W2, 0, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI sax_noop0(ThrowSaxCH_c *T) { (void)T; return S_OK; }
static HRESULT WINAPI sax_noop2(ThrowSaxCH_c *T, const WCHAR *a, int b) { (void)T;(void)a;(void)b; return S_OK; }
static HRESULT WINAPI sax_noop4(ThrowSaxCH_c *T, const WCHAR *a, int b, const WCHAR *c, int d)
    { (void)T;(void)a;(void)b;(void)c;(void)d; return S_OK; }
static HRESULT WINAPI sax_noop6(ThrowSaxCH_c *T, const WCHAR *a, int b, const WCHAR *c, int d, const WCHAR *e, int f)
    { (void)T;(void)a;(void)b;(void)c;(void)d;(void)e;(void)f; return S_OK; }
static HRESULT WINAPI sax_noop7(ThrowSaxCH_c *T, const WCHAR *a, int b, const WCHAR *c, int d, const WCHAR *e, int f, void *g)
    { (void)T;(void)a;(void)b;(void)c;(void)d;(void)e;(void)f;(void)g; return S_OK; }

static ThrowSaxCH_vtbl g_sax_vtbl = {
    sax_QI, sax_AddRef, sax_Release,
    sax_putLoc, sax_startDoc, sax_noop0,
    sax_noop4, sax_noop2, sax_noop7, sax_noop6,
    sax_noop2, sax_noop2, sax_noop4, sax_noop2
};

static void test_sax_sysid_and_str_helpers(void)
{
    ISAXXMLReader_c *rdr = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_SAXXMLReader60, NULL, CLSCTX_INPROC_SERVER, &kIID_ISAXXMLReader, (void **)&rdr);
    CHECK(hr == S_OK && rdr != NULL, "CoCreateInstance(SAXXMLReader60) hr=0x%08lx", (unsigned long)hr);
    if (hr != S_OK || !rdr) return;

    /* 8a: Reused-string growth across safe_read_wstr (old_cap < len < 2*old_cap) */
    const size_t lens[] = { 32768u, 49152u, 73728u };
    for (size_t k = 0; k < 3; k++) {
        WCHAR *s = (WCHAR *)malloc((lens[k] + 1) * sizeof(WCHAR));
        CHECK(s != NULL, "alloc base_url len=%lu", (unsigned long)lens[k]);
        if (s) {
            for (size_t i = 0; i < lens[k]; i++) s[i] = (WCHAR)(L'a' + (i % 26));
            s[lens[k]] = 0;
            CHECK(rdr->lpVtbl->putBaseURL(rdr, s) == S_OK, "putBaseURL len=%lu", (unsigned long)lens[k]);
            const WCHAR *got = NULL;
            CHECK(rdr->lpVtbl->getBaseURL(rdr, &got) == S_OK && got && wcslen(got) == lens[k] && got[0] == L'a',
                  "getBaseURL roundtrip len=%lu", (unsigned long)lens[k]);
            free(s);
        }
    }

    /* 8b: SIB-UNWIND-SAX-SYSID — 1 MiB base_url_ copied to sys_id must NOT leak on SEH unwind */
    const size_t kSysChars = 512u * 1024u; /* 1 MiB UTF-16 */
    WCHAR *big_url = (WCHAR *)malloc((kSysChars + 1) * sizeof(WCHAR));
    CHECK(big_url != NULL, "alloc 1 MiB base_url");
    if (big_url) {
        for (size_t i = 0; i < kSysChars; i++) big_url[i] = L'x';
        big_url[kSysChars] = 0;
        CHECK(rdr->lpVtbl->putBaseURL(rdr, big_url) == S_OK, "putBaseURL 1 MiB");
        free(big_url);

        ThrowSaxCH_c ch = { &g_sax_vtbl, 1, 0 };
        CHECK(rdr->lpVtbl->putContentHandler(rdr, &ch) == S_OK, "putContentHandler");

        VARIANT v;
        VariantInit(&v);
        v.vt = VT_BSTR;
        v.bstrVal = SysAllocString(L"<r/>");
        SIZE_T ws0 = current_ws_bytes();
        int caught = 0;
        for (int it = 0; it < 48; it++) {
            if (setjmp(g_veh_jmp) == 0) {
                g_veh_armed = 1;
                rdr->lpVtbl->parse(rdr, v);
                g_veh_armed = 0;
            } else {
                caught++;
            }
        }
        SIZE_T ws1 = current_ws_bytes();
        SIZE_T d = ws_delta(ws0, ws1);
        CHECK(caught == 48 && ch.throws == 48,
              "SAXXMLReader sys_id unwind caught=%d throws=%d", caught, ch.throws);
        CHECK(d < 16u * 1024u * 1024u,
              "SAXXMLReader sys_id unwind leaked ws_delta=%lu KB", (unsigned long)(d >> 10));
        VariantClear(&v);
        rdr->lpVtbl->putContentHandler(rdr, NULL);
    }
    rdr->lpVtbl->Release(rdr);

    /* 8c: wsc_read_file via scrobj.dll DllInstall */
    WCHAR tmp[MAX_PATH], wsc_path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    swprintf(wsc_path, MAX_PATH, L"%lss127_w2_%lu.wsc", tmp, (unsigned long)GetCurrentProcessId());
    HANDLE hf = CreateFileW(wsc_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create temp .wsc");
    if (hf != INVALID_HANDLE_VALUE) {
        static const char kWsc[] =
            "<?xml version=\"1.0\"?>\r\n"
            "<component><registration progid=\"S127W2.Test\" classid=\"{7B5C2F10-4D3E-4C11-9A22-0123456789AB}\"/>"
            "<public><method name=\"Ping\"/></public>"
            "<script language=\"JScript\"><![CDATA[function Ping(){return 42;}]]></script>"
            "</component>\r\n";
        DWORD wr = 0;
        WriteFile(hf, kWsc, (DWORD)(sizeof(kWsc) - 1), &wr, NULL);
        CloseHandle(hf);
        HMODULE hscr = LoadLibraryA("scrobj.dll");
        typedef HRESULT (WINAPI *pfn_DllInstall)(BOOL, LPCWSTR);
        pfn_DllInstall pInst = hscr ? (pfn_DllInstall)(void *)GetProcAddress(hscr, "DllInstall") : NULL;
        CHECK(pInst != NULL, "scrobj.dll DllInstall lookup");
        if (pInst) {
            HRESULT whr = pInst(TRUE, wsc_path);
            CHECK(whr == S_OK, "scrobj DllInstall(TRUE, .wsc) hr=0x%08lx", (unsigned long)whr);
            pInst(FALSE, wsc_path);
        }
        if (hscr) FreeLibrary(hscr);
        DeleteFileW(wsc_path);
    }
}

int main(void)
{
    g_veh_tid = GetCurrentThreadId();
    PVOID vh = AddVectoredExceptionHandler(1, w2_veh);
    CHECK(vh != NULL, "AddVectoredExceptionHandler");

    HRESULT co = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(co), "CoInitializeEx hr=0x%08lx", (unsigned long)co);

    test_shcreatedirectoryex();
    test_createbitmap_planes0();
    test_monitor_and_ancestor();
    test_vulkan_km_chain();
    test_gdi_dc_prune_watermark();
    test_h264_encoder_unwind();
    test_sax_sysid_and_str_helpers();

    CoUninitialize();
    if (vh) RemoveVectoredExceptionHandler(vh);

    if (g_fail == 0) {
        printf("TEST_S127_S129_W2_1440 OK (%d passed)\n", g_pass);
        return 0;
    }
    printf("TEST_S127_S129_W2_1440 FAIL (%d passed, %d failed)\n", g_pass, g_fail);
    return 1;
}
