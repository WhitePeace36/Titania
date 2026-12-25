/*
 * Frame times in the log (src/frame_trace.cpp): one hitch line for one long frame, naming where its time went.
 *
 * Presents a headless Vulkan swapchain (lavapipe; "gl": SwapBuffers on a window) every 12 ms with one long frame:
 *   sleep     Sleep(100) between two presents
 *   pipeline  90 ms of vkCreateComputePipelines on the presenting thread
 *   thread    the same on another thread, which the presenting one waits for
 *   calls     as sleep, with calls that can stall a game: the summary counts them
 *   uneven    no long frame: 4 ms and 9 ms in turn
 *   vblank    DwmFlush for at least 150 ms
 *   driver    vkQueuePresentKHR after rendering that takes 100 ms (lavapipe waits for it there)
 *   neighbour as driver, and another thread presents three times on a device of its own while that takes long
 *   killed    as driver, after another thread was terminated in such a present on a device of its own
 *   io        GetOverlappedResult without an event for 60 ms, and alertable for 60 ms, on a pipe that is written to later
 *   log       as sleep, with a reader of the log that is behind: async offload keeps the next frame from stalling
 *   feed      the presenting thread waits for a semaphore that a thread named "FeederThread" releases; in one frame that thread computes
 *             for 100 ms, in a later one it sleeps for 100 ms. "Cruncher" computes all the time and is not the reason
 *   idle      "IdleThread", which has waited since the start, is woken in one frame, sleeps for 60 ms and releases the presenting thread;
 *             in a later frame that one sleeps for 20 ms before it wakes "IdleThread", which computes for 100 ms; in the last one it wakes it
 *             at once: "IdleThread" has waited, but not in that frame
 *   where     in three frames in a row a thread holds the frame up by computing for 100 ms: "OwnCode" in this program, "InTitania" in CompareStringOrdinal (after
 *             40 ms in which nobody computes, and reading 8 MB), "Spinner" in SleepEx(0). It prints the number of those calls
 *             (TITANIA_FRAME_TEST=full: another thread computes too, half as much)
 *   touch     a thread that touches 5000 new pages, while the presenting thread has touched 8000; then one that computes for 1100 ms (it is
 *             looked at for 1000) and touches them after that
 *   many      520 threads that sleep, then "LastThread" (a name of 70 bytes), which computes: its CPU time is not known; in a later frame a
 *             wait for an event that runs into its time limit. The presenting thread has only Linux's name, cut within a
 *             character by the kernel. Prints the names of the trace's own threads
 *   port      GetQueuedCompletionStatus without a time limit: "PostThread" posts a packet after 100 ms
 *   own       own_wait.so (LD_PRELOAD; TITANIA_FRAME_TEST=own calls it in each present) waits for 100 ms in a system call of its own
 *   shown     vkWaitForPresentKHR for a frame that is never presented, 100 ms
 *   two       as log, with two swapchains in one vkQueuePresentKHR
 *   later     17 frames of 4 ms, then thirteen hitches: 160 ms, nine of 40 ms (that is ten), 110, 40, 110 ms: only the 40 ms one has no line
 *   made      "MadeCode" computes for 60 ms in code that it has written into memory of VirtualAlloc, and another thread does so there at the
 *             same time; in a later frame an exception handler does, alone; in the last one the thread after it has left its handler by a jump
 *   usual     every frame computes for 20 ms and raises 5 exceptions: none is late (TITANIA_FRAME_TEST=usual: one is written every 100 ms, not 10 s)
 *   naps      "Napper" computes for 30 ms and then sleeps for 100 ms, 2 ms at a time
 *   loading   18 frames of 80 ms, then one that computes for 130 ms: less than 2.5 times the usual length, and a hitch all the same
 *   gl        Sleep(100) between two SwapBuffers
 *   glwait    a SwapBuffers that waits for eight frames of the compositor
 *   d3dbusy, d3dsleep, d3dfaults   Direct3D 11 (DXVK presents on a thread of its own): this thread computes for 150 ms,
 *             sleeps for 100 ms, or touches new memory for 100 ms (32768 pages at least)
 * It prints how many frames were hitches, and how many differed a lot from the one before, by its own clock ("at least-at most": Titania reads the clock
 * somewhere within the present), so a machine under load cannot change the verdict; frame_trace_check.sh compares that with the log.
 */
#define WIN32_LEAN_AND_MEAN
#define VK_USE_PLATFORM_WIN32_KHR
#define VK_NO_PROTOTYPES
#include <windows.h>
#include <vulkan/vulkan.h>
#include "linux_id.h"
#define COBJMACROS
#include <initguid.h>
#include <d3d11.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define WARM 24
#define FRAMES 30
#define DIE(...) do { printf("FAIL: " __VA_ARGS__); printf(" (gle=%lu)\n", (unsigned long)GetLastError()); exit(1); } while (0)
#define VK(call) do { VkResult r_ = (call); if (r_ != VK_SUCCESS) DIE("%s -> %d", #call, (int)r_); } while (0)

static double now_ms(void)
{
    LARGE_INTEGER c, f;
    QueryPerformanceCounter(&c);
    QueryPerformanceFrequency(&f);
    return (double)c.QuadPart * 1000.0 / (double)f.QuadPart;
}
static int cmp(const void *a, const void *b) { double x = *(const double *)a, y = *(const double *)b; return x < y ? -1 : x > y; }

/* a frame's shortest and longest possible length: Titania reads its clock somewhere within the present */
static double least[FRAMES + 1], most[FRAMES + 1], last_from, last_to;
static int frames;
static void presented(double from)
{
    double to = now_ms();
    if (last_to != 0 && frames < FRAMES + 1) { least[frames] = from - last_to - 0.02; most[frames++] = to - last_from + 0.02; }
    last_from = from; last_to = to;
}
/* the documented rule: at least 10 ms and more than 2.5 times the median of the last 32 frames, or 100 ms, from the 17th on.
 * possible: how many may be hitches, or how many must be */
static int hitches(bool possible)
{
    int n = 0;
    for (int i = 16; i < frames; i++) {
        double s[FRAMES + 1], len = possible ? most[i] : least[i];
        memcpy(s, possible ? least : most, (size_t)i * sizeof *s);
        qsort(s, (size_t)i, sizeof *s, cmp);
        n += (len >= 10 && len > 2.5 * s[i / 2]) || len >= 100;
    }
    return n;
}
/* of those the ones with a line: ten, and behind them all of 100 ms or more */
static int hitch_lines(bool possible)
{
    int n = 0;
    for (int i = 16, all = frames, before = 0; i < all; i++) {
        frames = i + 1;
        const int now = hitches(possible);
        n += now > before && (n < 10 || (possible ? most[i] : least[i]) >= 100);
        before = now;
        frames = all;
    }
    return n;
}

/* frames more than 1.5 times longer or shorter than the one before, by at least 1 ms */
static bool differ(double longer, double shorter) { return longer > 1.5 * shorter && longer - shorter >= 1; }
static int changes(bool possible)
{
    int n = 0;
    for (int i = 1; i < frames; i++)
        n += possible ? differ(most[i], least[i - 1]) || differ(most[i - 1], least[i]) : differ(least[i], most[i - 1]) || differ(least[i - 1], most[i]);
    return n;
}

static HMODULE vk;
static PFN_vkGetInstanceProcAddr gipa;
static PFN_vkGetDeviceProcAddr gdpa;
static VkInstance inst;
static VkPhysicalDevice pd;
static uint32_t qf;
#define IFN(n) PFN_##n n = (PFN_##n)(void *)gipa(inst, #n); if (!n) DIE("no %s", #n)
#define DFN(n) PFN_##n n = (PFN_##n)(void *)gdpa(dev, #n); if (!n) DIE("no %s", #n)
#define EXPORTED(n) PFN_##n n = (PFN_##n)(void *)GetProcAddress(vk, #n); if (!n) DIE("no export %s", #n)

static VkPipelineLayout layout;
static VkShaderModule module;
static DWORD WINAPI make_pipelines(void *device)
{
    VkDevice dev = device;
    EXPORTED(vkCreateComputePipelines);   /* (a program linked with vulkan-1.lib calls the exports) */
    DFN(vkDestroyPipeline);
    VkComputePipelineCreateInfo ci = { .sType = VK_STRUCTURE_TYPE_COMPUTE_PIPELINE_CREATE_INFO, .layout = layout,
        .stage = { .sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO, .stage = VK_SHADER_STAGE_COMPUTE_BIT, .module = module, .pName = "main" } };
    enum { BATCH = 64 };
    VkComputePipelineCreateInfo many[BATCH];
    VkPipeline p[BATCH];
    for (int i = 0; i < BATCH; i++) many[i] = ci;
    double spent = 0;
    for (int calls = 0; spent < 90 || calls < 2; calls++) {   /* (two: the line then says how many) */
        double t = now_ms();
        VK(vkCreateComputePipelines(dev, VK_NULL_HANDLE, BATCH, many, NULL, p));
        spent += now_ms() - t;
        for (int i = 0; i < BATCH; i++) vkDestroyPipeline(dev, p[i], NULL);
    }
    return 0;
}

static HWND window(void)
{
    WNDCLASSW wc = { .lpfnWndProc = DefWindowProcW, .hInstance = GetModuleHandleW(NULL), .lpszClassName = L"frametrace", .style = CS_OWNDC };
    RegisterClassW(&wc);
    HWND h = CreateWindowExW(0, L"frametrace", L"frametrace", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 0, 200, 200, NULL, NULL, wc.hInstance, NULL);
    if (!h) DIE("CreateWindow");
    return h;
}

static LONG CALLBACK go_on(EXCEPTION_POINTERS *e) { return e->ExceptionRecord->ExceptionCode == 0xE0001440 ? EXCEPTION_CONTINUE_EXECUTION : EXCEPTION_CONTINUE_SEARCH; }
static DWORD WINAPI nothing(void *arg) { (void)arg; return 0; }
/* 50 VirtualAlloc (and what starting a thread takes), 40 VirtualProtect, 50 VirtualFree, 6 files opened, 9 failed opens, 3 threads, 4 exceptions */
static void many_calls(void)
{
    char *p[50];
    WCHAR me[MAX_PATH];
    DWORD old;
    GetModuleFileNameW(NULL, me, MAX_PATH);
    for (int i = 0; i < 50; i++) if (!(p[i] = VirtualAlloc(NULL, 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE))) DIE("VirtualAlloc");
    for (int i = 0; i < 40; i++) if (!VirtualProtect(p[i], 0x1000, PAGE_READONLY, &old)) DIE("VirtualProtect");
    for (int i = 0; i < 50; i++) if (!VirtualFree(p[i], 0, MEM_RELEASE)) DIE("VirtualFree");
    for (int i = 0; i < 6; i++) {
        HANDLE f = CreateFileW(me, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        if (f == INVALID_HANDLE_VALUE) DIE("CreateFileW");
        CloseHandle(f);
    }
    for (int i = 0; i < 9; i++) if (CreateFileW(L"C:\\no such file", GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL) != INVALID_HANDLE_VALUE) DIE("no such file");
    for (int i = 0; i < 3; i++) {
        HANDLE t = CreateThread(NULL, 0, nothing, NULL, 0, NULL);
        if (!t || WaitForSingleObject(t, 20000) != WAIT_OBJECT_0) DIE("thread");
        CloseHandle(t);
    }
    void *veh = AddVectoredExceptionHandler(1, go_on);
    for (int i = 0; i < 4; i++) RaiseException(0xE0001440, 0, 0, NULL);
    RemoveVectoredExceptionHandler(veh);
}
static double cpu_ms(void)
{
    FILETIME c, e, k, u;
    GetThreadTimes(GetCurrentThread(), &c, &e, &k, &u);
    return (((double)k.dwHighDateTime + (double)u.dwHighDateTime) * 4294967296.0 + k.dwLowDateTime + u.dwLowDateTime) / 1e4;
}
static HANDLE pipe_end, reading;
static DWORD WINAPI write_later(void *unused)
{
    DWORD n;
    (void)unused;
    for (int i = 0; i < 2; i++) { WaitForSingleObject(reading, 20000); Sleep(60); if (!WriteFile(pipe_end, "x", 1, &n, NULL)) DIE("WriteFile"); }
    return 0;
}
static void overlapped_reads(void)
{
    static const WCHAR name[] = L"\\\\.\\pipe\\test_frame_trace_1440";
    HANDLE r = CreateNamedPipeW(name, PIPE_ACCESS_INBOUND | FILE_FLAG_OVERLAPPED, 0, 1, 64, 64, 0, NULL);
    pipe_end = CreateFileW(name, GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    if (r == INVALID_HANDLE_VALUE || pipe_end == INVALID_HANDLE_VALUE) DIE("pipe");
    reading = CreateEventW(NULL, FALSE, FALSE, NULL);   /* (bug: under load the byte was there before the read) */
    HANDLE t = CreateThread(NULL, 0, write_later, NULL, 0, NULL);
    for (int i = 0; i < 2; i++) {
        OVERLAPPED ov = { 0 };
        char c;
        DWORD n = 0;
        if (ReadFile(r, &c, 1, NULL, &ov) || GetLastError() != ERROR_IO_PENDING) DIE("ReadFile");
        SetEvent(reading);
        if (!(i ? GetOverlappedResultEx(r, &ov, &n, 20000, TRUE) : GetOverlappedResult(r, &ov, &n, TRUE)) || n != 1) DIE("GetOverlappedResult");
    }
    WaitForSingleObject(t, 20000);
    CloseHandle(t); CloseHandle(pipe_end); CloseHandle(r);
}
/* the log is a pipe that frame_trace_check.sh does not read for 400 ms from the first empty line on: this fills it, whatever its size */
static DWORD WINAPI fill_log(void *unused)
{
    static char lines[1 << 20];
    DWORD n;
    (void)unused;
    memset(lines, '\n', sizeof lines);
    WriteFile(GetStdHandle(STD_ERROR_HANDLE), lines, sizeof lines, &n, NULL);
    return 0;
}
static HRESULT (WINAPI *dwm_flush)(void);
static HANDLE fed, all_fed;
static bool stop_crunching;
static void named(const WCHAR *name)
{
    HRESULT (WINAPI *describe)(HANDLE, PCWSTR) = (void *)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "SetThreadDescription");
    if (!describe || FAILED(describe(GetCurrentThread(), name))) DIE("SetThreadDescription");
}
static void compute(double ms) { for (double t = cpu_ms(); cpu_ms() - t < ms;) {} }
static DWORD WINAPI feeder(void *unused)
{
    (void)unused;
    named(L"FeederThread");
    for (int f = 0; f < FRAMES; f++) {
        if (f == WARM) compute(100); else Sleep(f == WARM + 3 ? 100 : 12);
        ReleaseSemaphore(fed, 1, NULL);
    }
    WaitForSingleObject(all_fed, 20000);   /* (the lines of the last long frame are written when it has nothing left to do) */
    return 0;
}
static HANDLE wake_idler;
static volatile double idler_woken;
static DWORD WINAPI idler(void *unused)
{
    (void)unused;
    named(L"IdleThread");
    for (int i = 0;; i++) {   /* (to the end of the process: a thread that has ended has no name) */
        WaitForSingleObject(wake_idler, INFINITE);
        idler_woken = now_ms();
        if (i) compute(100); else Sleep(60);
        ReleaseSemaphore(fed, 1, NULL);
    }
}
static HANDLE go[3];
static volatile unsigned sink;
static WCHAR left[1 << 19], right[1 << 19];   /* (equal to the end) */
static int spun;
static DWORD WINAPI worker(void *arg)
{
    static const WCHAR *const names[] = { L"OwnCode", L"InTitania", L"Spinner" };
    const int k = (int)(INT_PTR)arg;
    named(names[k]);
    WaitForSingleObject(go[k], INFINITE);
    if (k == 1) {
        static char buf[1 << 20];
        WCHAR me[MAX_PATH];
        Sleep(40);
        GetModuleFileNameW(NULL, me, MAX_PATH);
        HANDLE f = CreateFileW(me, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        if (f == INVALID_HANDLE_VALUE) DIE("CreateFileW");
        for (DWORD got = 0, n; got < 8000000; got += n) {
            SetFilePointer(f, 0, NULL, FILE_BEGIN);
            if (!ReadFile(f, buf, min(sizeof buf, 8000000 - got), &n, NULL) || !n) DIE("ReadFile");
        }
        CloseHandle(f);
    }
    for (double t = cpu_ms(); cpu_ms() - t < 100;) {
        if (k == 0) for (int i = 0; i < 2000000; i++) sink += (unsigned)i;
        else if (k == 1) { if (CompareStringOrdinal(left, ARRAYSIZE(left), right, ARRAYSIZE(right), FALSE) != CSTR_EQUAL) DIE("CompareStringOrdinal"); }
        else for (int i = 0; i < 100; i++, spun++) SleepEx(0, i % 2);
    }
    ReleaseSemaphore(fed, 1, NULL);
    Sleep(INFINITE);   /* (a thread that has ended has no name) */
    return 0;
}
static void touch_pages(int n)
{
    for (int i = 0; i < n; i += 250) {   /* (1 MB at a time: no huge page) */
        volatile char *p = VirtualAlloc(NULL, 0x100000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if (!p) DIE("VirtualAlloc");
        for (int k = 0; k < 250; k++) p[k * 0x1000] = 1;
        VirtualFree((void *)p, 0, MEM_RELEASE);
    }
}
static DWORD WINAPI toucher(void *unused)
{
    (void)unused;
    named(L"Toucher");
    for (int i = 0; i < 2; i++) {
        WaitForSingleObject(go[0], INFINITE);
        compute(i ? 1100 : 60);   /* (from the 18th ms on the frame is late) */
        touch_pages(5000);
        ReleaseSemaphore(fed, 1, NULL);
    }
    Sleep(INFINITE);
    return 0;
}
static void (*made)(int);
static void *out_of_handler[5];
static LONG CALLBACK compute_in_handler(EXCEPTION_POINTERS *e)
{
    if (e->ExceptionRecord->ExceptionCode == 0xE0001442) __builtin_longjmp(out_of_handler, 1);
    if (e->ExceptionRecord->ExceptionCode != 0xE0001441) return EXCEPTION_CONTINUE_SEARCH;
    for (double t = cpu_ms(); cpu_ms() - t < 60;) made(200000);
    return EXCEPTION_CONTINUE_EXECUTION;
}
static DWORD WINAPI made_too(void *unused)
{
    (void)unused;
    WaitForSingleObject(go[1], INFINITE);
    for (double t = cpu_ms(); cpu_ms() - t < 60;) made(200000);
    return 0;
}
static __attribute__((noinline)) void leave_by_jump(void) { if (!__builtin_setjmp(out_of_handler)) RaiseException(0xE0001442, 0, 0, NULL); }
static DWORD WINAPI made_code(void *unused)
{
#ifdef _WIN64
    static const unsigned char code[] = { 0x89, 0xC8, 0xFF, 0xC8, 0x75, 0xFC, 0xC3 };         /* mov eax, ecx; again: dec eax; jnz again; ret */
#else
    static const unsigned char code[] = { 0x8B, 0x44, 0x24, 0x04, 0x48, 0x75, 0xFD, 0xC3 };   /* mov eax, [esp + 4]; the same */
#endif
    (void)unused;
    named(L"MadeCode");
    char *p = VirtualAlloc(NULL, 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
    if (!p) DIE("VirtualAlloc");
    memcpy(p + 0x400, code, sizeof code);
    made = (void (*)(int))(void *)(p + 0x400);
    printf("MADE 0x%llx\n", (unsigned long long)(uintptr_t)p);
    AddVectoredExceptionHandler(1, compute_in_handler);
    go[1] = CreateEventW(NULL, FALSE, FALSE, NULL);
    CloseHandle(CreateThread(NULL, 0, made_too, NULL, 0, NULL));
    WaitForSingleObject(go[0], INFINITE);
    SetEvent(go[1]);
    for (double t = cpu_ms(); cpu_ms() - t < 60;) made(200000);
    ReleaseSemaphore(fed, 1, NULL);
    WaitForSingleObject(go[0], INFINITE);
    RaiseException(0xE0001441, 0, 0, NULL);
    ReleaseSemaphore(fed, 1, NULL);
    WaitForSingleObject(go[0], INFINITE);
    leave_by_jump();
    for (double t = cpu_ms(); cpu_ms() - t < 60;) made(200000);
    ReleaseSemaphore(fed, 1, NULL);
    Sleep(INFINITE);
    return 0;
}
static DWORD WINAPI napper(void *unused)
{
    (void)unused;
    named(L"Napper");
    WaitForSingleObject(go[0], INFINITE);
    compute(30);
    for (double t = now_ms(); now_ms() - t < 100;) Sleep(2);
    ReleaseSemaphore(fed, 1, NULL);
    Sleep(INFINITE);
    return 0;
}
static DWORD WINAPI sleeper(void *unused) { (void)unused; Sleep(INFINITE); return 0; }
static DWORD WINAPI last_thread(void *unused)
{
    (void)unused;
    named(L"LastThread\xe4\xe4\xe4\xe4\xe4\xe4\xe4\xe4\xe4\xe4\xe4\xe4\xe4\xe4\xe4\xe4\xe4\xe4\xe4\xe4\xe4\xe4\xe4\xe4\xe4\xe4\xe4\xe4\xe4\xe4");
    WaitForSingleObject(go[0], INFINITE);
    compute(100);
    ReleaseSemaphore(fed, 1, NULL);
    Sleep(INFINITE);
    return 0;
}
static DWORD WINAPI less_busy(void *unused) { (void)unused; for (;;) { compute(1); Sleep(1); } }
static void linux_name(const char *name)
{
    char path[64];
    DWORD n;
    snprintf(path, sizeof path, "Z:\\proc\\self\\task\\%lu\\comm", linux_id(GetCurrentThreadId()));
    HANDLE f = CreateFileA(path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE || !WriteFile(f, name, (DWORD)strlen(name), &n, NULL)) DIE("the name");
    CloseHandle(f);
}
static void own_threads(void)
{
    WIN32_FIND_DATAA d;
    HANDLE find = FindFirstFileA("Z:\\proc\\self\\task\\*", &d);
    if (find == INVALID_HANDLE_VALUE) DIE("the threads");
    do {
        char path[MAX_PATH + 32], name[32] = "";
        DWORD n = 0;
        snprintf(path, sizeof path, "Z:\\proc\\self\\task\\%s\\comm", d.cFileName);
        HANDLE f = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        if (f == INVALID_HANDLE_VALUE) continue;
        ReadFile(f, name, sizeof name - 1, &n, NULL);
        CloseHandle(f);
        if (!strncmp(name, "tt-frame", 8)) printf("OWN %s", name);
    } while (FindNextFileA(find, &d));
    FindClose(find);
}
static HANDLE port;
static DWORD WINAPI poster(void *unused)
{
    (void)unused;
    named(L"PostThread");
    Sleep(100);
    if (!PostQueuedCompletionStatus(port, 1, 0, NULL)) DIE("PostQueuedCompletionStatus");
    Sleep(INFINITE);
    return 0;
}
static DWORD WINAPI cruncher(void *unused)
{
    (void)unused;
    named(L"Cruncher");
    while (!__atomic_load_n(&stop_crunching, __ATOMIC_RELAXED)) compute(1);
    return 0;
}
static void long_frame(const char *mode, VkDevice dev)
{
    if (!strcmp(mode, "log") || !strcmp(mode, "two")) CloseHandle(CreateThread(NULL, 0, fill_log, NULL, 0, NULL));
    if (!strcmp(mode, "io")) { overlapped_reads(); return; }
    if (!strcmp(mode, "port")) {
        DWORD n;
        ULONG_PTR key;
        OVERLAPPED *ov;
        if (!(port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0))) DIE("CreateIoCompletionPort");
        CloseHandle(CreateThread(NULL, 0, poster, NULL, 0, NULL));
        if (!GetQueuedCompletionStatus(port, &n, &key, &ov, INFINITE) || n != 1) DIE("GetQueuedCompletionStatus");
        return;
    }
    if (!strcmp(mode, "vblank")) {
        for (double in = 0; in < 150;) {   /* (time in the calls: a machine under load may keep the thread from running between them) */
            double t = now_ms();
            if (FAILED(dwm_flush())) DIE("DwmFlush");
            in += min(now_ms() - t, 17);
        }
        return;
    }
    if (!strcmp(mode, "d3dbusy")) { for (double t = cpu_ms(); cpu_ms() - t < 150;) {} return; }   /* (95 have to be in the line: DXVK presents some ms after the game) */
    if (!strcmp(mode, "d3dfaults")) {
        double t = now_ms();
        for (int i = 0; i < 128 || now_ms() - t < 100; i++) {   /* (1 MB at a time: no huge page) */
            volatile char *p = VirtualAlloc(NULL, 0x100000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
            if (!p) DIE("VirtualAlloc");
            for (int k = 0; k < 0x100000; k += 0x1000) p[k] = 1;
            VirtualFree((void *)p, 0, MEM_RELEASE);
        }
        return;
    }
    if (!strcmp(mode, "calls")) many_calls();
    if (!strcmp(mode, "pipeline")) make_pipelines(dev);
    else if (!strcmp(mode, "thread")) {
        HANDLE t = CreateThread(NULL, 0, make_pipelines, dev, 0, NULL);
        if (!t || WaitForSingleObject(t, 20000) != WAIT_OBJECT_0) DIE("thread");
        CloseHandle(t);
    } else Sleep(100);
}

struct target { HWND hwnd; VkSurfaceKHR surf; VkSwapchainKHR sc; VkImage img[16]; VkCommandBuffer cb[16]; int ready[16]; };
/* rendering that a present waits for: it ends 100 ms after `presenting`, or with finish */
struct rendering { VkDevice dev; VkEvent rendered; HANDLE presenting; PFN_vkSetEvent finish; };
static DWORD WINAPI render(void *arg)
{
    struct rendering *r = arg;
    WaitForSingleObject(r->presenting, 20000);
    Sleep(100);
    r->finish(r->dev, r->rendered);
    return 0;
}
/* the second thread that presents ("neighbour", "killed"): it has a device of its own, which it leaves to the end of the process */
static HANDLE other_ready, other_go;
static struct rendering others;
static int frames_on_a_device(const char *mode, bool other);
static DWORD WINAPI other_presents(void *mode) { return (DWORD)frames_on_a_device(mode, true); }
static int vulkan(const char *mode)
{
    if (!(vk = LoadLibraryW(L"vulkan-1.dll"))) DIE("vulkan-1.dll");
    gipa = (PFN_vkGetInstanceProcAddr)(void *)GetProcAddress(vk, "vkGetInstanceProcAddr");
    IFN(vkCreateInstance);
    const char *iext[] = { "VK_KHR_surface", "VK_KHR_win32_surface" };
    VkApplicationInfo app = { .sType = VK_STRUCTURE_TYPE_APPLICATION_INFO, .apiVersion = VK_API_VERSION_1_1 };
    VkInstanceCreateInfo ici = { .sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, .pApplicationInfo = &app,
                                 .enabledExtensionCount = 2, .ppEnabledExtensionNames = iext };
    if (vkCreateInstance(&ici, NULL, &inst) != VK_SUCCESS) { printf("FRAME_TRACE SKIP (no Vulkan driver)\n"); return 0; }
    IFN(vkEnumeratePhysicalDevices); IFN(vkGetPhysicalDeviceQueueFamilyProperties); IFN(vkGetDeviceProcAddr); IFN(vkDestroyInstance);
    gdpa = vkGetDeviceProcAddr;
    uint32_t n = 1;
    if (vkEnumeratePhysicalDevices(inst, &n, &pd) < 0 || !n) { printf("FRAME_TRACE SKIP (no Vulkan device)\n"); return 0; }
    VkQueueFamilyProperties qp[16];
    n = 16;
    vkGetPhysicalDeviceQueueFamilyProperties(pd, &n, qp);
    while (qf < n && !(qp[qf].queueFlags & VK_QUEUE_GRAPHICS_BIT)) qf++;
    HANDLE other = NULL;
    if (!strcmp(mode, "neighbour") || !strcmp(mode, "killed")) {
        other_ready = CreateEventW(NULL, FALSE, FALSE, NULL);
        other_go = CreateEventW(NULL, FALSE, FALSE, NULL);
        if (!(other = CreateThread(NULL, 0, other_presents, (void *)mode, 0, NULL))) DIE("thread");
        HANDLE either[2] = { other_ready, other };
        if (WaitForMultipleObjects(2, either, FALSE, 20000) != WAIT_OBJECT_0) return 0;   /* (it has said why) */
        if (!strcmp(mode, "killed")) {
            Sleep(30);   /* (it is in its present, and has been looked at) */
            if (!TerminateThread(other, 0) || WaitForSingleObject(other, 20000) != WAIT_OBJECT_0) DIE("TerminateThread");
            others.finish(others.dev, others.rendered);
        }
    }
    if (!frames_on_a_device(mode, false)) return 0;
    if (other) { if (WaitForSingleObject(other, 20000) != WAIT_OBJECT_0) DIE("the other thread"); CloseHandle(other); }
    else vkDestroyInstance(inst, NULL);
    return 1;
}
static int frames_on_a_device(const char *mode, bool other)
{
    const uint32_t targets = !strcmp(mode, "two") ? 2 : 1;
    const bool waits_in_present = !strcmp(mode, "driver") || !strcmp(mode, "neighbour") || !strcmp(mode, "killed");
    const int long_one = other ? !strcmp(mode, "killed") ? 0 : -1 : waits_in_present ? WARM : -1;   /* the present that has to wait for the rendering */
    const char *dext[] = { "VK_KHR_swapchain", "VK_KHR_present_id", "VK_KHR_present_wait" };
    struct target target[2] = { 0 };
    uint32_t n;
    VkDevice dev;
    IFN(vkCreateDevice); IFN(vkCreateWin32SurfaceKHR); IFN(vkGetPhysicalDeviceSurfaceSupportKHR); IFN(vkGetPhysicalDeviceSurfaceCapabilitiesKHR);
    IFN(vkGetPhysicalDeviceSurfaceFormatsKHR); IFN(vkDestroySurfaceKHR);
    for (struct target *w = target; w < target + targets; w++) {
        w->hwnd = window();
        VkWin32SurfaceCreateInfoKHR wsi = { .sType = VK_STRUCTURE_TYPE_WIN32_SURFACE_CREATE_INFO_KHR, .hinstance = GetModuleHandleW(NULL), .hwnd = w->hwnd };
        VK(vkCreateWin32SurfaceKHR(inst, &wsi, NULL, &w->surf));
        VkBool32 can = VK_FALSE;
        VK(vkGetPhysicalDeviceSurfaceSupportKHR(pd, qf, w->surf, &can));
        if (!can) { printf("FRAME_TRACE SKIP (the driver cannot present)\n"); return 0; }
    }
    float prio = 1;
    VkDeviceQueueCreateInfo dq = { .sType = VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO, .queueFamilyIndex = qf, .queueCount = 1, .pQueuePriorities = &prio };
    VkDeviceCreateInfo dci = { .sType = VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO, .queueCreateInfoCount = 1, .pQueueCreateInfos = &dq,
                               .enabledExtensionCount = 1, .ppEnabledExtensionNames = dext };
    VkPhysicalDevicePresentIdFeaturesKHR ids = { .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PRESENT_ID_FEATURES_KHR, .presentId = VK_TRUE };
    VkPhysicalDevicePresentWaitFeaturesKHR waits = { .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PRESENT_WAIT_FEATURES_KHR, .pNext = &ids, .presentWait = VK_TRUE };
    if (!strcmp(mode, "shown")) { dci.pNext = &waits; dci.enabledExtensionCount = 3; }
    VkResult made = vkCreateDevice(pd, &dci, NULL, &dev);
    if (made == VK_ERROR_EXTENSION_NOT_PRESENT && !strcmp(mode, "shown")) { printf("FRAME_TRACE SKIP (no VK_KHR_present_wait)\n"); return 0; }
    VK(made);
    DFN(vkGetDeviceQueue); DFN(vkCreateSwapchainKHR); DFN(vkGetSwapchainImagesKHR); DFN(vkAcquireNextImageKHR); DFN(vkQueuePresentKHR);
    DFN(vkCreateFence); DFN(vkWaitForFences); DFN(vkResetFences); DFN(vkCreateShaderModule); DFN(vkCreatePipelineLayout);
    DFN(vkCreateCommandPool); DFN(vkAllocateCommandBuffers); DFN(vkBeginCommandBuffer); DFN(vkCmdPipelineBarrier); DFN(vkEndCommandBuffer);
    DFN(vkQueueSubmit); DFN(vkDeviceWaitIdle); DFN(vkDestroySwapchainKHR); DFN(vkDestroyDevice);
    VkQueue queue;
    vkGetDeviceQueue(dev, qf, 0, &queue);
    for (struct target *w = target; w < target + targets; w++) {
        VkSurfaceCapabilitiesKHR caps;
        VkSurfaceFormatKHR fmt;
        n = 1;
        VK(vkGetPhysicalDeviceSurfaceCapabilitiesKHR(pd, w->surf, &caps));
        if (vkGetPhysicalDeviceSurfaceFormatsKHR(pd, w->surf, &n, &fmt) < 0) DIE("formats");
        VkSwapchainCreateInfoKHR sci = { .sType = VK_STRUCTURE_TYPE_SWAPCHAIN_CREATE_INFO_KHR, .surface = w->surf, .minImageCount = caps.minImageCount,
            .imageFormat = fmt.format, .imageColorSpace = fmt.colorSpace, .imageExtent = caps.currentExtent, .imageArrayLayers = 1,
            .imageUsage = VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT, .preTransform = caps.currentTransform,
            .compositeAlpha = VK_COMPOSITE_ALPHA_OPAQUE_BIT_KHR, .presentMode = VK_PRESENT_MODE_FIFO_KHR, .clipped = VK_TRUE };
        VK(vkCreateSwapchainKHR(dev, &sci, NULL, &w->sc));
        n = 16;
        VK(vkGetSwapchainImagesKHR(dev, w->sc, &n, w->img));
    }
    VkFence fence;
    VkFenceCreateInfo fi = { .sType = VK_STRUCTURE_TYPE_FENCE_CREATE_INFO };
    VK(vkCreateFence(dev, &fi, NULL, &fence));
    VkCommandPool pool;
    VkCommandPoolCreateInfo cpi = { .sType = VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO, .queueFamilyIndex = qf };
    VK(vkCreateCommandPool(dev, &cpi, NULL, &pool));
    for (struct target *w = target; w < target + targets; w++) {
        VkCommandBufferAllocateInfo cai = { .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO, .commandPool = pool, .commandBufferCount = 16 };
        VK(vkAllocateCommandBuffers(dev, &cai, w->cb));
    }
    static const uint32_t spirv[] = {   /* a compute shader that does nothing */
        0x07230203, 0x00010000, 0, 5, 0, 2 << 16 | 17, 1, 3 << 16 | 14, 0, 1, 5 << 16 | 15, 5, 3, 0x6e69616d, 0,
        6 << 16 | 16, 3, 17, 1, 1, 1, 2 << 16 | 19, 1, 3 << 16 | 33, 2, 1, 5 << 16 | 54, 1, 3, 0, 2, 2 << 16 | 248, 4, 1 << 16 | 253, 1 << 16 | 56 };
    VkShaderModuleCreateInfo smi = { .sType = VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO, .codeSize = sizeof spirv, .pCode = spirv };
    VK(vkCreateShaderModule(dev, &smi, NULL, &module));
    VkPipelineLayoutCreateInfo pli = { .sType = VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO };
    VK(vkCreatePipelineLayout(dev, &pli, NULL, &layout));

    HANDLE feeding[2] = { NULL, NULL };
    if (!strcmp(mode, "feed")) {
        fed = CreateSemaphoreW(NULL, 0, FRAMES, NULL);
        all_fed = CreateEventW(NULL, TRUE, FALSE, NULL);
        feeding[0] = CreateThread(NULL, 0, feeder, NULL, 0, NULL);
        feeding[1] = CreateThread(NULL, 0, cruncher, NULL, 0, NULL);
        if (!fed || !all_fed || !feeding[0] || !feeding[1]) DIE("threads");
    }
    const bool idle = !strcmp(mode, "idle");
    if (idle) {
        fed = CreateSemaphoreW(NULL, 0, 1, NULL);
        wake_idler = CreateEventW(NULL, FALSE, FALSE, NULL);
        CloseHandle(CreateThread(NULL, 0, idler, NULL, 0, NULL));
    }
    const bool where = !strcmp(mode, "where");
    if (where) {
        const char *test = getenv("TITANIA_FRAME_TEST");
        if (test && !strcmp(test, "full")) CloseHandle(CreateThread(NULL, 0, less_busy, NULL, 0, NULL));
        fed = CreateSemaphoreW(NULL, 0, 1, NULL);
        for (int k = 0; k < 3; k++) {
            go[k] = CreateEventW(NULL, FALSE, FALSE, NULL);
            CloseHandle(CreateThread(NULL, 0, worker, (void *)(INT_PTR)k, 0, NULL));
        }
    }
    const bool touch = !strcmp(mode, "touch"), many = !strcmp(mode, "many");
    if (many) linux_name("PresentingName\xc3\xa4");   /* (16 bytes, it keeps 15) */
    const bool makes = !strcmp(mode, "made"), naps = !strcmp(mode, "naps"), usual = !strcmp(mode, "usual"), loading = !strcmp(mode, "loading");
    if (usual) AddVectoredExceptionHandler(1, go_on);
    if (touch || many || makes || naps) {
        fed = CreateSemaphoreW(NULL, 0, 1, NULL);
        go[0] = CreateEventW(NULL, FALSE, FALSE, NULL);
        for (int i = 0; many && i < 520; i++) {
            HANDLE t = CreateThread(NULL, 0x10000, sleeper, NULL, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
            if (!t) DIE("thread %d", i);
            CloseHandle(t);
        }
        CloseHandle(CreateThread(NULL, 0, touch ? toucher : makes ? made_code : naps ? napper : last_thread, NULL, 0, NULL));
    }
    for (int f = 0; f < (other ? 6 : FRAMES); f++) {
        if (other) {
            if (f == 3) { SetEvent(other_ready); WaitForSingleObject(other_go, 20000); Sleep(2); }
        }
        else if (idle && (f == WARM || f == WARM + 3 || f == FRAMES - 1)) {
            if (f == WARM + 3) Sleep(20);
            double waits = now_ms() - last_to;
            if (!SetEvent(wake_idler) || WaitForSingleObject(fed, 20000) != WAIT_OBJECT_0) DIE("the idler");
            if (f != WARM) printf("IDLER %.1f %.1f\n", waits, idler_woken - last_from);   /* its wait in this frame: at least, at most */
        }
        else if (where && f >= WARM && f < WARM + 3) {
            if (!SetEvent(go[f - WARM]) || WaitForSingleObject(fed, 60000) != WAIT_OBJECT_0) DIE("the worker");
        }
        else if (((touch || makes) && (f == WARM || f == WARM + 3)) || (makes && f == FRAMES - 1) || ((many || naps) && f == WARM)) {
            if (touch) touch_pages(8000);
            if (!SetEvent(go[0]) || WaitForSingleObject(fed, INFINITE) != WAIT_OBJECT_0) DIE("the thread");
        }
        else if (many && f == WARM + 3) { if (WaitForSingleObject(go[0], 100) != WAIT_TIMEOUT) DIE("the event"); }
        else if (!strcmp(mode, "uneven")) Sleep(f % 2 ? 9 : 4);
        else if (usual) { for (double t = cpu_ms(); cpu_ms() - t < 20;) for (int i = 0; i < 200000; i++) sink += (unsigned)i; for (int i = 0; i < 5; i++) RaiseException(0xE0001440, 0, 0, NULL); }
        else if (loading && f <= 18) { if (f < 18) Sleep(80); else compute(130); }
        else if (fed && !idle && !where && !touch && !many && !makes && !naps) {
            if (WaitForSingleObject(fed, 20000) != WAIT_OBJECT_0) DIE("the feeder");
            if (f == WARM + 3) Sleep(25);   /* (both threads wait again before the frame ends: that must not hide the long wait) */
        }
        else if (f == WARM && !strcmp(mode, "shown")) {
            DFN(vkWaitForPresentKHR);
            VkResult r = vkWaitForPresentKHR(dev, target[0].sc, 1000, 100000000);
            if (r != VK_TIMEOUT) DIE("vkWaitForPresentKHR -> %d", (int)r);
        }
        else if (!strcmp(mode, "later")) Sleep(f < 17 ? 4 : f == 17 ? 160 : f == 27 || f == 29 ? 110 : 40);
        else if (f == WARM && !waits_in_present && !where && strcmp(mode, "own") && !touch && !many && !makes && !naps && !loading) long_frame(mode, dev);
        else Sleep(12);
        uint32_t index[2];
        VkSwapchainKHR sc[2];
        for (uint32_t k = 0; k < targets; k++) {
            struct target *w = &target[k];
            uint32_t i;
            sc[k] = w->sc;
            VK(vkAcquireNextImageKHR(dev, w->sc, 5000000000ull, VK_NULL_HANDLE, fence, &i));
            index[k] = i;
            VK(vkWaitForFences(dev, 1, &fence, VK_TRUE, 5000000000ull));
            VK(vkResetFences(dev, 1, &fence));
            if (w->ready[i]) continue;   /* its first use: the layout a present needs */
            VkCommandBufferBeginInfo bi = { .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO };
            VkImageMemoryBarrier b = { .sType = VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER, .newLayout = VK_IMAGE_LAYOUT_PRESENT_SRC_KHR,
                                       .srcQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED, .dstQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED,
                                       .image = w->img[i], .subresourceRange = { VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, 1 } };
            VkSubmitInfo si = { .sType = VK_STRUCTURE_TYPE_SUBMIT_INFO, .commandBufferCount = 1, .pCommandBuffers = &w->cb[i] };
            VK(vkBeginCommandBuffer(w->cb[i], &bi));
            vkCmdPipelineBarrier(w->cb[i], VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT, VK_PIPELINE_STAGE_BOTTOM_OF_PIPE_BIT, 0, 0, NULL, 0, NULL, 1, &b);
            VK(vkEndCommandBuffer(w->cb[i]));
            VK(vkQueueSubmit(queue, 1, &si, fence));
            VK(vkWaitForFences(dev, 1, &fence, VK_TRUE, 5000000000ull));
            VK(vkResetFences(dev, 1, &fence));
            w->ready[i] = 1;
        }
        VkPresentInfoKHR pi = { .sType = VK_STRUCTURE_TYPE_PRESENT_INFO_KHR, .swapchainCount = targets, .pSwapchains = sc, .pImageIndices = index };
        HANDLE rendering = NULL;
        struct rendering work = { 0 };
        if (f == long_one) {
            DFN(vkCreateEvent); DFN(vkCmdWaitEvents); DFN(vkSetEvent);
            work.dev = dev; work.finish = vkSetEvent;
            VkEventCreateInfo ei = { .sType = VK_STRUCTURE_TYPE_EVENT_CREATE_INFO };
            VkCommandBuffer cb;
            VkCommandBufferAllocateInfo cai = { .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO, .commandPool = pool, .commandBufferCount = 1 };
            VkCommandBufferBeginInfo bi = { .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO };
            VkSubmitInfo si = { .sType = VK_STRUCTURE_TYPE_SUBMIT_INFO, .commandBufferCount = 1, .pCommandBuffers = &cb };
            VK(vkCreateEvent(dev, &ei, NULL, &work.rendered));
            VK(vkAllocateCommandBuffers(dev, &cai, &cb));
            VK(vkBeginCommandBuffer(cb, &bi));
            vkCmdWaitEvents(cb, 1, &work.rendered, VK_PIPELINE_STAGE_HOST_BIT, VK_PIPELINE_STAGE_ALL_COMMANDS_BIT, 0, NULL, 0, NULL, 0, NULL);
            VK(vkEndCommandBuffer(cb));
            VK(vkQueueSubmit(queue, 1, &si, VK_NULL_HANDLE));
            work.presenting = CreateEventW(NULL, FALSE, FALSE, NULL);
            if (other) { others = work; SetEvent(other_ready); }   /* (nobody ends it before this thread is terminated) */
            else if (!work.presenting || !(rendering = CreateThread(NULL, 0, render, &work, 0, NULL))) DIE("thread");
        }
        double from = now_ms();
        if (rendering) SetEvent(work.presenting);   /* (directly before: the 100 ms begin in the present) */
        if (rendering && other_go) SetEvent(other_go);
        VK(vkQueuePresentKHR(queue, &pi));
        if (other) continue;
        presented(from);
        if (rendering) { WaitForSingleObject(rendering, 20000); CloseHandle(rendering); }
    }
    if (other) return 1;
    if (where) printf("SPUN %d\n", spun);
    if (many) own_threads();
    if (feeding[0]) { stop_crunching = true; SetEvent(all_fed); WaitForMultipleObjects(2, feeding, TRUE, 20000); }
    VK(vkDeviceWaitIdle(dev));
    for (uint32_t k = 0; k < targets; k++) vkDestroySwapchainKHR(dev, target[k].sc, NULL);
    vkDestroyDevice(dev, NULL);
    for (uint32_t k = 0; k < targets; k++) vkDestroySurfaceKHR(inst, target[k].surf, NULL);
    for (uint32_t k = 0; k < targets; k++) DestroyWindow(target[k].hwnd);
    return 1;
}

static int gl(bool wait)
{
    HWND hwnd = window();
    HDC dc = GetDC(hwnd);
    PIXELFORMATDESCRIPTOR pfd = { .nSize = sizeof pfd, .nVersion = 1, .dwFlags = PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER, .cColorBits = 32 };
    int pf = ChoosePixelFormat(dc, &pfd);
    if (!pf || !SetPixelFormat(dc, pf, &pfd)) { printf("FRAME_TRACE SKIP (no OpenGL)\n"); return 0; }
    HMODULE ogl = LoadLibraryW(L"opengl32.dll");
    HGLRC (WINAPI *create)(HDC) = (void *)GetProcAddress(ogl, "wglCreateContext");
    BOOL (WINAPI *current)(HDC, HGLRC) = (void *)GetProcAddress(ogl, "wglMakeCurrent");
    PROC (WINAPI *proc)(LPCSTR) = (void *)GetProcAddress(ogl, "wglGetProcAddress");
    HGLRC rc = create(dc);
    if (!rc || !current(dc, rc)) DIE("wglMakeCurrent");
    BOOL (WINAPI *interval)(int) = (void *)proc("wglSwapIntervalEXT");
    if (interval) interval(0);
    if (wait && !interval) DIE("no wglSwapIntervalEXT");
    for (int f = 0; f < FRAMES; f++) {
        MSG m;
        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m);
        Sleep(f == WARM && !wait ? 100 : 12);
        if (wait && f == WARM - 1) interval(8);   /* (the next SwapBuffers waits for this one's eight frames) */
        if (wait && f == WARM + 1) interval(0);
        double from = now_ms();
        if (!SwapBuffers(dc)) DIE("SwapBuffers");
        double to = now_ms();
        presented(max(from, to - 1));   /* (Titania reads the clock at the end; the wait for the compositor comes before that) */
    }
    current(NULL, NULL);
    return 1;
}

static int d3d(const char *mode)
{
    HMODULE m = LoadLibraryW(L"d3d11.dll");
    PFN_D3D11_CREATE_DEVICE_AND_SWAP_CHAIN create = m ? (void *)GetProcAddress(m, "D3D11CreateDeviceAndSwapChain") : NULL;
    DXGI_SWAP_CHAIN_DESC sd = { .BufferDesc = { .Width = 200, .Height = 200, .Format = DXGI_FORMAT_R8G8B8A8_UNORM }, .SampleDesc.Count = 1,
        .BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT, .BufferCount = 2, .OutputWindow = window(), .Windowed = TRUE, .SwapEffect = DXGI_SWAP_EFFECT_FLIP_DISCARD };
    IDXGISwapChain *sc;
    ID3D11Device *dv;
    ID3D11DeviceContext *ctx;
    ID3D11Texture2D *bb;
    ID3D11RenderTargetView *rtv;
    if (!create || FAILED(create(NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, 0, NULL, 0, D3D11_SDK_VERSION, &sd, &sc, &dv, NULL, &ctx))) {
        printf("FRAME_TRACE SKIP (no Direct3D 11)\n");
        return 0;
    }
    if (FAILED(IDXGISwapChain_GetBuffer(sc, 0, &IID_ID3D11Texture2D, (void **)&bb)) ||
        FAILED(ID3D11Device_CreateRenderTargetView(dv, (ID3D11Resource *)bb, NULL, &rtv))) DIE("back buffer");
    for (int f = 0; f < FRAMES; f++) {
        float col[4] = { (float)f / FRAMES, 0, 0, 1 };
        MSG msg;
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&msg);
        if (f == WARM) long_frame(mode, NULL); else Sleep(12);
        ID3D11DeviceContext_OMSetRenderTargets(ctx, 1, &rtv, NULL);
        ID3D11DeviceContext_ClearRenderTargetView(ctx, rtv, col);
        double from = now_ms();
        if (FAILED(IDXGISwapChain_Present(sc, 0, 0))) DIE("Present");
        presented(from);
    }
    ID3D11RenderTargetView_Release(rtv); ID3D11Texture2D_Release(bb); IDXGISwapChain_Release(sc); ID3D11DeviceContext_Release(ctx); ID3D11Device_Release(dv);
    return 1;
}

int main(int argc, char **argv)
{
    const char *mode = argc > 1 ? argv[1] : "sleep";
    const bool d3d11 = !strncmp(mode, "d3d", 3);
    if (!strcmp(mode, "vblank")) {   /* (once before the frames: its code may still have to come from the disk, 50 ms on a busy machine) */
        dwm_flush = (void *)GetProcAddress(LoadLibraryW(L"dwmapi.dll"), "DwmFlush");
        if (!dwm_flush || FAILED(dwm_flush())) DIE("DwmFlush");
    }
    if (!(d3d11 ? d3d(mode) : !strncmp(mode, "gl", 2) ? gl(!strcmp(mode, "glwait")) : vulkan(mode))) return 0;
    /* Direct3D presents on another thread; "two" presents two swapchains per frame (two hitch lines per hitch) */
    if (d3d11) { printf("FRAME_TRACE OK hitches=1-%d changes=0-%d\n", FRAMES, FRAMES); return 0; }
    if (!strcmp(mode, "two")) { printf("FRAME_TRACE OK hitches=%d-%d changes=%d-%d\n", 2 * hitches(false), 2 * hitches(true), changes(false), changes(true)); return 0; }
    if (!strcmp(mode, "later")) { printf("FRAME_TRACE OK hitches=%d-%d changes=0-%d\n", hitch_lines(false), hitch_lines(true), FRAMES); return 0; }
    printf("FRAME_TRACE OK hitches=%d-%d changes=%d-%d\n", hitches(false), hitches(true), changes(false), changes(true));
    return 0;
}
