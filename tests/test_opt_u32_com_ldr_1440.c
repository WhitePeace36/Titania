/* Regression test for the Wave 1440 user32 / COM / loader optimizations:
 *  - cross-thread SendMessage(Timeout) with the sender's/receiver's adaptive spin: results, nested send-back while
 *    waiting, timeout of a slow handler, a receiver that starts pumping late
 *  - CreateStreamOnHGlobal(NULL) with its HGLOBAL made at the first GetHGlobalFromStream or when it grows big:
 *    size/content, growth through the same handle, fDeleteOnRelease FALSE, clones, HGLOBAL-stream Read/Seek
 *    semantics, a 64 MB SetSize that touches no pages, non-HGLOBAL and fake streams, 8-thread churn of the sharded
 *    live-stream set
 *  - CoCreateInstance's direct builtin path: aggregation refusal, unknown CLSID, a registered class object first
 *  - GetModuleHandleEx(FROM_ADDRESS | UNCHANGED_REFCOUNT) on builtin exports, refcounted variant, bad out
 *    pointer, 8-thread lookups; repeated GetProcAddress misses keep ERROR_PROC_NOT_FOUND
 *  - the module list's reader stripes: more readers than stripes, each a new thread that exits, while a DLL loads
 *    and unloads (TITANIA_LOADER_POISON=1: a lookup of a freed module crashes)
 *  - lookups across a load: comctl32 v5 loaded while threads look up v6's InitCommonControlsEx by address
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <shlwapi.h>
#include <psapi.h>
#include <stdio.h>
#include <string.h>

static volatile LONG g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        InterlockedIncrement(&g_fail); \
        fprintf(stderr, "FAIL %s:%d: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
    } \
} while (0)

/* ---------------------------------------------------------------- 1. cross-thread SendMessage */
#define WM_T_ECHO  (WM_APP + 1)
#define WM_T_BACK  (WM_APP + 2)
#define WM_T_SLOW  (WM_APP + 3)
#define WM_T_INNER (WM_APP + 4)
static HWND g_rx, g_tx;
static HANDLE g_rx_ready, g_rx_go;
static volatile LONG g_late_pump;

static LRESULT CALLBACK rx_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    switch (m) {
    case WM_T_ECHO: return (LRESULT)(w ^ 0x5A5A);
    case WM_T_BACK: return SendMessageW(g_tx, WM_T_INNER, w, 0) + 1;   /* the waiting sender must run it */
    case WM_T_SLOW: Sleep((DWORD)w); return 7;
    }
    return DefWindowProcW(h, m, w, l);
}
static LRESULT CALLBACK tx_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_T_INNER) return (LRESULT)(w * 3);
    return DefWindowProcW(h, m, w, l);
}
static HWND make_window(const wchar_t *cls, WNDPROC proc)
{
    WNDCLASSW wc = {0};
    wc.lpfnWndProc = proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = cls;
    RegisterClassW(&wc);
    return CreateWindowExW(0, cls, cls, 0, 0, 0, 10, 10, HWND_MESSAGE, NULL, wc.hInstance, NULL);
}
static DWORD WINAPI rx_thread(void *arg)
{
    (void)arg;
    g_rx = make_window(L"opt1440rx", rx_proc);
    SetEvent(g_rx_ready);
    WaitForSingleObject(g_rx_go, INFINITE);
    if (g_late_pump) Sleep(100);   /* not pumping yet: the sender's spin gives up and it sleeps */
    MSG msg;
    while (GetMessageW(&msg, NULL, 0, 0) > 0) DispatchMessageW(&msg);
    DestroyWindow(g_rx);
    return 0;
}
static void test_send_xthread(void)
{
    g_tx = make_window(L"opt1440tx", tx_proc);
    CHECK(g_tx != NULL, "tx window");
    g_rx_ready = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_rx_go = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_late_pump = 1;
    HANDLE th = CreateThread(NULL, 0, rx_thread, NULL, 0, NULL);
    CHECK(th && WaitForSingleObject(g_rx_ready, 10000) == WAIT_OBJECT_0 && g_rx, "rx thread");
    SetEvent(g_rx_go);
    CHECK(SendMessageW(g_rx, WM_T_ECHO, 0x1234, 0) == (0x1234 ^ 0x5A5A), "send to a late pumper");
    int bad = 0;
    for (int i = 0; i < 5000; i++)
        if (SendMessageW(g_rx, WM_T_ECHO, (WPARAM)i, 0) != (LRESULT)(i ^ 0x5A5A)) bad++;
    CHECK(bad == 0, "ping-pong results bad=%d", bad);
    for (int i = 1; i <= 200; i++)
        if (SendMessageW(g_rx, WM_T_BACK, (WPARAM)i, 0) != (LRESULT)(i * 3 + 1)) bad++;
    CHECK(bad == 0, "nested send-back bad=%d", bad);
    DWORD_PTR r = 99;
    DWORD t0 = GetTickCount();
    SetLastError(0);
    LRESULT ok = SendMessageTimeoutW(g_rx, WM_T_SLOW, 300, 0, SMTO_NORMAL, 50, &r);
    DWORD dt = GetTickCount() - t0;
    CHECK(!ok && GetLastError() == ERROR_TIMEOUT && dt < 280, "timeout ok=%ld dt=%lu", (long)ok, (unsigned long)dt);
    r = 0;
    CHECK(SendMessageTimeoutW(g_rx, WM_T_ECHO, 5, 0, SMTO_NORMAL, 5000, &r) && r == (5 ^ 0x5A5A), "after timeout r=%lu", (unsigned long)r);
    PostMessageW(g_rx, WM_QUIT, 0, 0);
    CHECK(WaitForSingleObject(th, 10000) == WAIT_OBJECT_0, "rx exit");
    CloseHandle(th); CloseHandle(g_rx_ready); CloseHandle(g_rx_go);
    DestroyWindow(g_tx);
}

/* ---------------------------------------------------------------- 2. HGLOBAL streams */
static DWORD WINAPI stream_churn(void *arg)
{
    (void)arg;
    for (int i = 0; i < 3000; i++) {
        IStream *s = NULL;
        if (FAILED(CreateStreamOnHGlobal(NULL, TRUE, &s)) || !s) { InterlockedIncrement(&g_fail); return 1; }
        ULONG put = 0;
        IStream_Write(s, &i, sizeof i, &put);
        HGLOBAL hg = NULL;
        if ((i & 7) == 0 && (FAILED(GetHGlobalFromStream(s, &hg)) || GlobalSize(hg) != sizeof i)) InterlockedIncrement(&g_fail);
        IStream_Release(s);
    }
    return 0;
}
static SIZE_T working_set(void)
{
    PROCESS_MEMORY_COUNTERS c = { .cb = sizeof c };
    CHECK(K32GetProcessMemoryInfo(GetCurrentProcess(), &c, sizeof c), "K32GetProcessMemoryInfo");
    return c.WorkingSetSize;
}
/* bug: the private buffer was cleared by hand and then copied to the HGLOBAL, 64 MB of touched pages each time */
static void test_big_stream(void)
{
    const SIZE_T size = 64u << 20, limit = 32u << 20;
    IStream *s = NULL;
    HGLOBAL hg = NULL;
    ULONG n;
    ULARGE_INTEGER u = { .QuadPart = size };
    CHECK(CreateStreamOnHGlobal(NULL, TRUE, &s) == S_OK, "create big");
    SIZE_T w0 = working_set();
    CHECK(IStream_SetSize(s, u) == S_OK, "SetSize 64 MB");
    SIZE_T w1 = working_set();
    CHECK(w1 < w0 + limit, "SetSize 64 MB touched %ld MB", (long)((LONG_PTR)(w1 - w0) >> 20));
    CHECK(GetHGlobalFromStream(s, &hg) == S_OK && GlobalSize(hg) == size, "big handle: %lu", (unsigned long)GlobalSize(hg));
    SIZE_T w2 = working_set();
    CHECK(w2 < w0 + limit, "GetHGlobalFromStream touched %ld MB", (long)((LONG_PTR)(w2 - w0) >> 20));
    const char *p = (const char *)GlobalLock(hg);
    CHECK(p && !p[0] && !p[size - 1], "big content");
    GlobalUnlock(hg);
    IStream_Release(s);

    /* a small stream that grows big keeps its bytes, the rest is zero */
    CHECK(CreateStreamOnHGlobal(NULL, TRUE, &s) == S_OK && IStream_Write(s, "abc", 3, &n) == S_OK, "create small");
    u.QuadPart = 8192;
    CHECK(IStream_SetSize(s, u) == S_OK && GetHGlobalFromStream(s, &hg) == S_OK && GlobalSize(hg) == 8192, "small grows");
    p = (const char *)GlobalLock(hg);
    int bad = !p || memcmp(p, "abc", 3);
    for (int i = 3; p && i < 8192; i++) bad += p[i] != 0;
    CHECK(!bad, "grown content bad=%d", bad);
    GlobalUnlock(hg);
    IStream_Release(s);
}
static void test_hglobal_streams(void)
{
    test_big_stream();
    IStream *s = NULL, *c = NULL;
    HGLOBAL hg = NULL, hg2 = NULL;
    ULONG n = 0;
    CHECK(SUCCEEDED(CreateStreamOnHGlobal(NULL, TRUE, &s)) && s, "create");
    CHECK(IStream_Write(s, "hello world", 11, &n) == S_OK && n == 11, "write");
    CHECK(GetHGlobalFromStream(s, &hg) == S_OK && hg, "GetHGlobalFromStream");
    CHECK(GlobalSize(hg) == 11, "size %lu", (unsigned long)GlobalSize(hg));
    char *p = (char *)GlobalLock(hg);
    CHECK(p && !memcmp(p, "hello world", 11), "content");
    GlobalUnlock(hg);
    CHECK(IStream_Write(s, "12345", 5, &n) == S_OK, "write 2");
    CHECK(GetHGlobalFromStream(s, &hg2) == S_OK && hg2 == hg && GlobalSize(hg) == 16, "same handle grows: %lu", (unsigned long)GlobalSize(hg));
    p = (char *)GlobalLock(hg);
    CHECK(p && !memcmp(p + 11, "12345", 5), "grown content");
    GlobalUnlock(hg);
    LARGE_INTEGER z = {0}, neg; neg.QuadPart = -1;
    ULARGE_INTEGER pos;
    CHECK(IStream_Seek(s, z, STREAM_SEEK_SET, &pos) == S_OK && pos.QuadPart == 0, "seek 0");
    CHECK(IStream_Seek(s, neg, STREAM_SEEK_CUR, &pos) == (HRESULT)0x80030019 && pos.QuadPart == 0, "seek before start");
    char buf[32];
    CHECK(IStream_Read(s, buf, sizeof buf, &n) == S_OK && n == 16, "short read S_OK n=%lu", n);
    n = 77;
    CHECK(IStream_Read(s, NULL, 1, &n) == E_INVALIDARG && n == 77, "read NULL buffer");
    CHECK(IStream_Clone(s, &c) == S_OK && c, "clone");
    IStream_Release(s);
    CHECK(GetHGlobalFromStream(c, &hg2) == S_OK && hg2 == hg, "clone shares the handle");
    IStream_Release(c);

    /* lazily: the handle comes at the first ask, also for a stream never written, and after writes through a clone */
    CHECK(SUCCEEDED(CreateStreamOnHGlobal(NULL, TRUE, &s)), "create empty");
    CHECK(IStream_Clone(s, &c) == S_OK, "clone empty");
    CHECK(IStream_Write(c, "abc", 3, &n) == S_OK, "write via clone");
    CHECK(GetHGlobalFromStream(s, &hg) == S_OK && hg && GlobalSize(hg) == 3, "clone's bytes in the handle");
    IStream_Release(c); IStream_Release(s);
    CHECK(SUCCEEDED(CreateStreamOnHGlobal(NULL, TRUE, &s)), "create empty 2");
    CHECK(GetHGlobalFromStream(s, &hg) == S_OK && hg && GlobalSize(hg) == 0, "empty stream's handle");
    IStream_Release(s);

    /* fDeleteOnRelease FALSE: the handle outlives the stream */
    CHECK(SUCCEEDED(CreateStreamOnHGlobal(NULL, FALSE, &s)), "create keep");
    IStream_Write(s, "xyz", 3, &n);
    CHECK(GetHGlobalFromStream(s, &hg) == S_OK, "keep handle");
    IStream_Release(s);
    p = (char *)GlobalLock(hg);
    CHECK(GlobalSize(hg) == 3 && p && !memcmp(p, "xyz", 3), "kept data");
    GlobalUnlock(hg);
    CHECK(GlobalFree(hg) == NULL, "free kept");

    /* a caller's HGLOBAL is used as it is */
    HGLOBAL mine = GlobalAlloc(GMEM_MOVEABLE, 4);
    CHECK(SUCCEEDED(CreateStreamOnHGlobal(mine, FALSE, &s)), "create on caller's");
    CHECK(GetHGlobalFromStream(s, &hg) == S_OK && hg == mine, "caller's handle");
    IStream_Release(s);
    GlobalFree(mine);

    IStream *ms = SHCreateMemStream(NULL, 0);
    CHECK(ms && GetHGlobalFromStream(ms, &hg) == E_INVALIDARG, "mem stream is not an HGLOBAL stream");
    if (ms) IStream_Release(ms);
    void *fake[4] = {0};
    CHECK(GetHGlobalFromStream((IStream *)fake, &hg) == E_INVALIDARG, "fake stream");

    HANDLE th[8];
    for (int i = 0; i < 8; i++) th[i] = CreateThread(NULL, 0, stream_churn, NULL, 0, NULL);
    CHECK(WaitForMultipleObjects(8, th, TRUE, 60000) == WAIT_OBJECT_0, "churn threads");
    for (int i = 0; i < 8; i++) CloseHandle(th[i]);
}

/* ---------------------------------------------------------------- 3. CoCreateInstance */
static const CLSID CLSID_GIT_t = { 0x00000323, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const CLSID CLSID_none_t = { 0x1440c0de, 0x1234, 0x5678, { 1, 2, 3, 4, 5, 6, 7, 8 } };
static LONG g_cf_creates;
static HRESULT WINAPI cf_qi(IClassFactory *This, REFIID riid, void **out)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IClassFactory)) { *out = This; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI cf_addref(IClassFactory *This) { (void)This; return 2; }
static ULONG WINAPI cf_release(IClassFactory *This) { (void)This; return 1; }
static HRESULT WINAPI cf_create(IClassFactory *This, IUnknown *outer, REFIID riid, void **out)
{
    (void)outer; (void)riid;
    InterlockedIncrement(&g_cf_creates);
    *out = This;   /* a static object answers for the class */
    return S_OK;
}
static HRESULT WINAPI cf_lock(IClassFactory *This, BOOL l) { (void)This; (void)l; return S_OK; }
static IClassFactoryVtbl cf_vtbl = { cf_qi, cf_addref, cf_release, cf_create, cf_lock };
static IClassFactory g_cf = { &cf_vtbl };

static void test_cocreate(void)
{
    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_MULTITHREADED)), "CoInitializeEx");
    IUnknown *u = (IUnknown *)1;
    CHECK(CoCreateInstance(&CLSID_GIT_t, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&u) == S_OK && u, "GIT");
    if (u) IUnknown_Release(u);
    u = (IUnknown *)1;
    CHECK(CoCreateInstance(&CLSID_GIT_t, (IUnknown *)&g_cf, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&u) == CLASS_E_NOAGGREGATION && !u,
          "GIT refuses aggregation");
    u = (IUnknown *)1;
    CHECK(CoCreateInstance(&CLSID_none_t, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&u) == REGDB_E_CLASSNOTREG && !u, "unknown CLSID");
    DWORD cookie = 0;
    CHECK(CoRegisterClassObject(&CLSID_GIT_t, (IUnknown *)&g_cf, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &cookie) == S_OK, "register");
    u = NULL;
    CHECK(CoCreateInstance(&CLSID_GIT_t, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&u) == S_OK && u == (IUnknown *)&g_cf && g_cf_creates == 1,
          "registered class object first (creates=%ld)", g_cf_creates);
    CHECK(CoRevokeClassObject(cookie) == S_OK, "revoke");
    u = NULL;
    CHECK(CoCreateInstance(&CLSID_GIT_t, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&u) == S_OK && u && u != (IUnknown *)&g_cf,
          "builtin again after revoke");
    if (u) IUnknown_Release(u);
    CoUninitialize();
}

/* ---------------------------------------------------------------- 4. loader */
static FARPROC g_k32_fn, g_nt_fn;
static HMODULE g_k32, g_nt;
static DWORD WINAPI addr_lookups(void *arg)
{
    (void)arg;
    for (int i = 0; i < 20000; i++) {
        HMODULE h = NULL;
        const void *a = (i & 1) ? (const void *)g_k32_fn : (const void *)g_nt_fn;
        if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, (LPCWSTR)a, &h) ||
            h != ((i & 1) ? g_k32 : g_nt))
            InterlockedIncrement(&g_fail);
    }
    return 0;
}
/* more short-lived reader threads than the list has reader stripes, while a DLL loads and unloads */
static const void *volatile g_dep_fn;
static DWORD WINAPI dep_lookups(void *arg)
{
    (void)arg;
    for (int i = 0; i < 300; i++) {
        HMODULE h = NULL;
        const void *a = g_dep_fn;
        if (GetModuleHandleExW(6, (LPCWSTR)a, &h) ? (!h || (const void *)h > a) : GetLastError() != ERROR_MOD_NOT_FOUND)
            InterlockedIncrement(&g_fail);
    }
    return 0;
}
static void test_reader_stripes(void)
{
    HMODULE d = LoadLibraryA("unload_dep.dll");
    g_dep_fn = d ? (const void *)GetProcAddress(d, "dep_value") : NULL;
    CHECK(d && g_dep_fn, "unload_dep.dll");
    if (!g_dep_fn) return;
    FreeLibrary(d);
    for (int r = 0; r < 4; r++) {
        HANDLE th[40];
        for (int i = 0; i < 40; i++) th[i] = CreateThread(NULL, 0, dep_lookups, NULL, 0, NULL);
        do {
            d = LoadLibraryA("unload_dep.dll");
            CHECK(d != NULL, "load");
            CHECK(FreeLibrary(d), "free");
        } while (WaitForMultipleObjects(40, th, TRUE, 0) == WAIT_TIMEOUT);
        for (int i = 0; i < 40; i++) CloseHandle(th[i]);
    }
    CHECK(GetModuleHandleA("unload_dep.dll") == NULL, "unloaded");
}

/* v5's export belongs to v5 after its load, whatever lookups ran meanwhile */
#ifdef _WIN64
#define MANIFEST_ARCH "amd64"
#else
#define MANIFEST_ARCH "x86"
#endif
static const char v6_manifest[] =
    "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n"
    "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\n"
    "  <assemblyIdentity type=\"win32\" name=\"Titania.Opt1440.Test\" version=\"1.0.0.0\" processorArchitecture=\"" MANIFEST_ARCH "\"/>\n"
    "  <dependency><dependentAssembly>\n"
    "    <assemblyIdentity type=\"win32\" name=\"Microsoft.Windows.Common-Controls\" version=\"6.0.0.0\" "
    "processorArchitecture=\"" MANIFEST_ARCH "\" publicKeyToken=\"6595b64144ccf1df\" language=\"*\"/>\n"
    "  </dependentAssembly></dependency>\n"
    "</assembly>\n";
static volatile LONG g_stop, g_spinning;
static DWORD WINAPI spin_lookups(void *addr)
{
    InterlockedIncrement(&g_spinning);
    while (!g_stop) { HMODULE h; GetModuleHandleExW(6, (LPCWSTR)addr, &h); }
    return 0;
}
static void test_lookup_across_load(void)
{
    char path[MAX_PATH];
    GetTempPathA(sizeof path - 32, path);
    strcat(path, "opt1440.manifest");
    HANDLE f = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD n;
    CHECK(f != INVALID_HANDLE_VALUE && WriteFile(f, v6_manifest, sizeof v6_manifest - 1, &n, NULL), "manifest");
    CloseHandle(f);
    ACTCTXA ac = { .cbSize = sizeof ac, .lpSource = path };
    HANDLE ctx = CreateActCtxA(&ac);
    ULONG_PTR cookie = 0;
    CHECK(ctx != INVALID_HANDLE_VALUE && ActivateActCtx(ctx, &cookie), "activation context");
    HMODULE v6 = LoadLibraryA("comctl32.dll");
    DeactivateActCtx(0, cookie);
    ReleaseActCtx(ctx);
    DeleteFileA(path);
    void *fn = v6 ? (void *)GetProcAddress(v6, "InitCommonControlsEx") : NULL;
    CHECK(fn != NULL, "comctl32 v6");
    HANDLE th[4];
    for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, spin_lookups, fn, 0, NULL);
    while (g_spinning < 4) Sleep(1);
    HMODULE v5 = LoadLibraryA("comctl32.dll"), h = NULL;
    Sleep(5);
    g_stop = 1;
    CHECK(WaitForMultipleObjects(4, th, TRUE, 10000) == WAIT_OBJECT_0, "spinners");
    for (int i = 0; i < 4; i++) CloseHandle(th[i]);
    fn = v5 ? (void *)GetProcAddress(v5, "InitCommonControlsEx") : NULL;
    CHECK(v5 && v5 != v6 && fn, "comctl32 v5");
    CHECK(GetModuleHandleExW(6, (LPCWSTR)fn, &h) && h == v5, "v5's export after its load: %p, v5 %p v6 %p", (void *)h, (void *)v5, (void *)v6);
}
static void test_loader(void)
{
    g_k32 = GetModuleHandleW(L"kernel32.dll");
    g_nt = GetModuleHandleW(L"ntdll.dll");
    g_k32_fn = GetProcAddress(g_k32, "GetTickCount");
    g_nt_fn = GetProcAddress(g_nt, "NtClose");
    CHECK(g_k32 && g_nt && g_k32_fn && g_nt_fn, "setup");
    for (int i = 0; i < 3; i++) {
        HMODULE h = NULL;
        CHECK(GetModuleHandleExW(6, (LPCWSTR)(const void *)g_k32_fn, &h) && h == g_k32, "k32 by address #%d", i);
    }
    HMODULE h = NULL;
    CHECK(GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, (LPCWSTR)(const void *)g_k32_fn, &h) && h == g_k32, "refcounted");
    if (h) FreeLibrary(h);
    SetLastError(0);
    CHECK(!GetModuleHandleExW(6, (LPCWSTR)(const void *)g_k32_fn, (HMODULE *)(uintptr_t)8) && GetLastError() == ERROR_NOACCESS, "bad out pointer");
    HANDLE th[8];
    for (int i = 0; i < 8; i++) th[i] = CreateThread(NULL, 0, addr_lookups, NULL, 0, NULL);
    CHECK(WaitForMultipleObjects(8, th, TRUE, 60000) == WAIT_OBJECT_0, "lookup threads");
    for (int i = 0; i < 8; i++) CloseHandle(th[i]);
    for (int i = 0; i < 100; i++) {
        SetLastError(0);
        if (GetProcAddress(g_k32, "NoSuchExport_opt_1440") || GetLastError() != ERROR_PROC_NOT_FOUND) { CHECK(0, "miss #%d", i); break; }
    }
}

int main(void)
{
    test_send_xthread();
    test_hglobal_streams();
    test_cocreate();
    test_lookup_across_load();
    test_loader();
    test_reader_stripes();
    if (g_fail) { printf("TEST_OPT_U32_COM_LDR_1440 FAILED (%ld)\n", g_fail); return 1; }
    printf("TEST_OPT_U32_COM_LDR_1440 OK\n");
    return 0;
}
