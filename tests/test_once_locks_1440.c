/* test_once_locks_1440: what the runtime works out once does not hang with the loader lock or with the program's own code.
 *   class  LLK-1: a thread that holds the loader lock (as in a DllMain) asks for a window class while another thread's
 *          first RegisterClass is under way
 *   dcomp  OLK-1: it makes a DirectComposition device while another thread makes the first one, and dxgi.dll takes the loader
 *          lock meanwhile; the entry for composition swapchains is replaced once, and dxgi.dll is not asked again
 *   again  OLK-2: dxgi.dll itself makes a DirectComposition device while the first one is made
 *   left   OLK-2: ExitThread, longjmp and an exception leave dxgi.dll's CreateDXGIFactory1; the next device asks it again
 *   folder OLK-4: a DDE callback asks for the folder of the start menu while the runtime registers PROGMAN for that very call
 *   cost   (under tests/step_count.py) the instructions of GetClassInfoA
 * The order is forced: each side goes on only when the other one is where it must be. A hang ends after 2 s. */
#include <windows.h>
#include <ddeml.h>
#include <shlobj.h>
#include <setjmp.h>
#include <stdio.h>
#include <string.h>

static int fails;
static const char *volatile at = "start";
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)
static DWORD WINAPI watchdog(void *over)
{
    if (WaitForSingleObject(over, 2000) == WAIT_TIMEOUT) {
        printf("FAIL: hangs: %s\n", at); fflush(stdout);
        TerminateProcess(GetCurrentProcess(), 1);
    }
    return 0;
}
typedef LONG (WINAPI *lock_t)(ULONG, ULONG *, ULONG_PTR *);
typedef LONG (WINAPI *unlock_t)(ULONG, ULONG_PTR);
static lock_t ldr_lock;
static unlock_t ldr_unlock;
static ULONG_PTR loader_lock(void) { ULONG_PTR c = 0; CHECK(!ldr_lock(0, NULL, &c), "LdrLockLoaderLock"); return c; }

/* ---- class */
static volatile LONG go, finished;
static HANDLE status, ready;   /* what Linux says about register_thread */
static DWORD WINAPI register_thread(void *arg)
{
    WNDCLASSA wc = { 0 };
    (void)arg;
    wc.lpfnWndProc = DefWindowProcA; wc.lpszClassName = "tt_once_locks";
    status = CreateFileA("Z:\\proc\\thread-self\\status", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    SetEvent(ready);
    while (!go) YieldProcessor();
    CHECK(RegisterClassA(&wc), "RegisterClass: error %lu", GetLastError());
    InterlockedExchange(&finished, 1);
    return 0;
}
static BOOL sleeps(void)
{
    char b[4096], *s; DWORD n = 0;
    SetFilePointer(status, 0, NULL, FILE_BEGIN);
    ReadFile(status, b, sizeof b - 1, &n, NULL);
    b[n] = 0;
    s = strstr(b, "State:\t");
    return s && s[7] == 'S';
}
static void class_mode(void)
{
    WNDCLASSA wc; ULONG_PTR c; HANDLE t;
    ready = CreateEventA(NULL, TRUE, FALSE, NULL);
    t = CreateThread(NULL, 0, register_thread, NULL, 0, NULL);
    WaitForSingleObject(ready, INFINITE);
    CHECK(status != INVALID_HANDLE_VALUE, "/proc/thread-self/status: error %lu", GetLastError());
    c = loader_lock();
    at = "the first RegisterClass of another thread";
    InterlockedExchange(&go, 1);
    for (int n = 0; !finished && n < 10; n = sleeps() ? n + 1 : 0) Sleep(5);   /* it is where it will be, or done */
    at = "GetClassInfo with the loader lock held, while another thread registers the first class";
    CHECK(GetClassInfoA(NULL, "Button", &wc), "GetClassInfo: error %lu", GetLastError());
    at = "the first RegisterClass, with the loader lock held by another thread";
    while (!finished) Sleep(1);
    ldr_unlock(0, c);
    WaitForSingleObject(t, INFINITE);
    CloseHandle(t);
}

/* ---- dcomp, again, left: the test's dxgi.dll (test_once_locks_dll.c) calls in_factory from its CreateDXGIFactory1 */
static const GUID device_iid = { 0xC37EA93A, 0xE7AA, 0x450D, { 0xB1, 0x6F, 0x97, 0x46, 0xCB, 0x04, 0x07, 0xF3 } };   /* IDCompositionDevice */
static HANDLE inside, locked;
static DWORD first_tid;
static volatile LONG asked;
static BOOL again, left;
static jmp_buf out_of;
static LONG CALLBACK jump_out(EXCEPTION_POINTERS *e)
{
    if (e->ExceptionRecord->ExceptionCode == 0xE0001440) longjmp(out_of, 2);
    return EXCEPTION_CONTINUE_SEARCH;
}
static void make_device(void)
{
    typedef HRESULT (WINAPI *create_t)(void *, const GUID *, void **);
    create_t create = (create_t)(void *)GetProcAddress(GetModuleHandleA("dcomp.dll"), "DCompositionCreateDevice");
    void *d = NULL;
    HRESULT hr = create ? create(NULL, &device_iid, &d) : E_FAIL;
    CHECK(hr == S_OK && d, "DCompositionCreateDevice: %#lx", hr);
    if (d) (*(ULONG (WINAPI ***)(void *))d)[2](d);
}
static void in_factory(void)
{
    LONG n = InterlockedIncrement(&asked);
    if (left) {
        if (n == 1) ExitThread(7);
        if (n == 2) longjmp(out_of, 1);
        if (n == 3) RaiseException(0xE0001440, 0, 0, NULL);
    } else if (again) {
        if (n == 1) make_device();
    } else if (GetCurrentThreadId() == first_tid && n == 1) {
        SetEvent(inside);
        WaitForSingleObject(locked, INFINITE);
        ldr_unlock(0, loader_lock());
    }
}
static DWORD WINAPI device_thread(void *arg)
{
    (void)arg;
    first_tid = GetCurrentThreadId();
    CHECK(LoadLibraryA("dcomp.dll"), "dcomp.dll: error %lu", GetLastError());   /* looks at dxgi.dll's factory */
    make_device();
    return 0;
}
static HRESULT WINAPI no_qi(void *o, const GUID *iid, void **out) { (void)o; (void)iid; *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI no_ref(void *o) { (void)o; return 1; }
static void dcomp_mode(void)
{
    typedef HRESULT (WINAPI *composition_t)(void *, void *, const void *, void *, void **);
    static const void *const no_vtbl[3] = { (void *)no_qi, (void *)no_ref, (void *)no_ref };
    const void *const *no_device = no_vtbl;
    ULONG desc[32] = { 0 }; void *out;
    char dir[MAX_PATH], file[MAX_PATH + 16];
    GetTempPathA(MAX_PATH - 32, dir);
    sprintf(dir + strlen(dir), "tt_once_%lu", GetCurrentProcessId());
    snprintf(file, sizeof file, "%s\\dxgi.dll", dir);
    CreateDirectoryA(dir, NULL);
    CHECK(CopyFileA("test_once_locks_dll.dll", file, FALSE), "copy: error %lu", GetLastError());
    HMODULE dx = LoadLibraryA(file);
    CHECK(dx && GetModuleHandleA("dxgi.dll") == dx && !GetModuleHandleA("dcomp.dll"), "the test's dxgi.dll: error %lu", GetLastError());
    if (!dx) return;
    *(void (**)(void))(void *)GetProcAddress(dx, "in_factory") = in_factory;
    void *factory = (void *)GetProcAddress(dx, "factory");
    const void *own = ((const void *(*)(void))(void *)GetProcAddress(dx, "own_composition"))();
    if (again) {
        at = "dxgi.dll makes a DirectComposition device while the first one is made";
        CHECK(LoadLibraryA("dcomp.dll"), "dcomp.dll: error %lu", GetLastError());
    } else if (left) {
        DWORD code = 0;
        at = "ExitThread in CreateDXGIFactory1";
        HANDLE t = CreateThread(NULL, 0, device_thread, NULL, 0, NULL);
        WaitForSingleObject(t, INFINITE);
        CHECK(GetExitCodeThread(t, &code) && code == 7 && asked == 1, "the first thread ended with %lu, dxgi.dll was asked %ld times", code, asked);
        CloseHandle(t);
        AddVectoredExceptionHandler(1, jump_out);
        for (volatile int way = 1; way <= 2; way++) {
            at = way == 1 ? "a device after ExitThread" : "a device after longjmp";
            int came = setjmp(out_of);
            if (!came) { make_device(); CHECK(FALSE, "%s: dxgi.dll was not asked", at); }
            CHECK(came == way && asked == way + 1, "%s: left by %d, dxgi.dll was asked %ld times", at, came, asked);
        }
        at = "a device after the exception";
        make_device();
        CHECK(asked == 4, "after the exception dxgi.dll was asked %ld times", asked);
    } else {
        inside = CreateEventA(NULL, TRUE, FALSE, NULL); locked = CreateEventA(NULL, TRUE, FALSE, NULL);
        HANDLE t = CreateThread(NULL, 0, device_thread, NULL, 0, NULL);
        at = "CreateDXGIFactory1 of the first thread";
        WaitForSingleObject(inside, INFINITE);
        ULONG_PTR c = loader_lock();
        SetEvent(locked);
        at = "DCompositionCreateDevice with the loader lock held, while another thread makes the first device";
        make_device();
        ldr_unlock(0, c);
        at = "the end of the first thread";
        WaitForSingleObject(t, INFINITE);
        CloseHandle(t);
    }
    at = "after the first device";
    LONG n = asked;
    make_device();
    CHECK(n >= 1 && asked == n, "dxgi.dll was asked %ld times, then %ld", n, asked);
    composition_t composition = (*(const composition_t **)factory)[24];
    CHECK((const void *)composition != own, "the factory's entry for composition swapchains was not replaced");
    HRESULT hr = composition(factory, &no_device, desc, NULL, &out);   /* no device of Direct3D: dxgi.dll's own answer */
    CHECK(hr == (HRESULT)0x8AAA1440, "CreateSwapChainForComposition: %#lx", hr);
}

/* ---- folder */
static volatile LONG registered, answered;
static HDDEDATA CALLBACK dde(UINT type, UINT f, HCONV c, HSZ a, HSZ b, HDDEDATA d, ULONG_PTR x, ULONG_PTR y)
{
    char path[MAX_PATH] = "";
    (void)f; (void)c; (void)a; (void)b; (void)d; (void)x; (void)y;
    if (type == XTYP_REGISTER && InterlockedIncrement(&registered) == 1 && SHGetSpecialFolderPathA(NULL, path, CSIDL_PROGRAMS, FALSE) && path[0]) answered = 1;
    return NULL;
}
static void folder_mode(void)
{
    char path[MAX_PATH] = "";
    DWORD inst = 0;
    CHECK(DdeInitializeA(&inst, dde, APPCLASS_STANDARD, 0) == DMLERR_NO_ERROR, "DdeInitialize");
    at = "SHGetSpecialFolderPath in the DDE callback of SHGetSpecialFolderPath";
    CHECK(SHGetSpecialFolderPathA(NULL, path, CSIDL_PROGRAMS, FALSE) && path[0], "SHGetSpecialFolderPath");
    CHECK(registered == 1 && answered == 1, "XTYP_REGISTER came %ld times, the path in it %ld", registered, answered);
    CHECK(SHGetSpecialFolderPathA(NULL, path, CSIDL_PROGRAMS, FALSE) && registered == 1, "PROGMAN was registered again (%ld)", registered);
    DdeUninitialize(inst);
}

static void cost_mode(void)
{
    WNDCLASSA wc; unsigned n = 0, w = 0;
    GetClassInfoA(NULL, "Button", &wc);
    GetClassInfoA(NULL, "Button", &wc);
    __asm__ volatile("int3; jmp 1f; .ascii \"STEP\"; 1:" ::: "memory");
    BOOL ok = GetClassInfoA(NULL, "Button", &wc);
    __asm__ volatile("int3; jmp 1f; .ascii \"DONE\"; 1:" : "=a"(n), "=d"(w) :: "memory");
    printf("GetClassInfoA: %u instructions\n", n);
    CHECK(ok && n && n < 5000, "%u instructions", n);
}
int main(int argc, char **argv)
{
    const char *mode = argc > 1 ? argv[1] : "class";
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    ldr_lock = (lock_t)(void *)GetProcAddress(nt, "LdrLockLoaderLock");
    ldr_unlock = (unlock_t)(void *)GetProcAddress(nt, "LdrUnlockLoaderLock");
    if (!strcmp(mode, "cost")) cost_mode();
    else {
        HANDLE over = CreateEventA(NULL, TRUE, FALSE, NULL), t = CreateThread(NULL, 0, watchdog, over, 0, NULL);
        again = !strcmp(mode, "again");
        left = !strcmp(mode, "left");
        if (!strcmp(mode, "class")) class_mode(); else if (!strcmp(mode, "folder")) folder_mode(); else dcomp_mode();
        SetEvent(over);
        WaitForSingleObject(t, INFINITE);
    }
    if (!fails) printf("ONCE LOCKS %s OK\n", mode);
    return fails != 0;
}
