/* Dual-arch Phase 6 Wave 6D regression test:
 *  1. Native-before-builtin DLL proxy overrides (app-dir version.dll proxy -> C:\Windows\System32\version.dll
 *     builtin forwarding without recursion) + WINEDLLOVERRIDES (n,b / b / n / d).
 *  2. MinHook / Detours style inline hot-patching on builtin PE exports (5B E9 both arches + 14B FF 25 on x64),
 *     trampoline call to original builtin, VirtualProtect + FlushInstructionCache, adjacent export preservation.
 *  3. Built-in Locale-Emulator per-app locale & codepage (TITANIA_LOCALE=ja-JP/zh-CN/zh-TW/ko-KR/ru-RU +
 *     TITANIA_CODEPAGE=65001/932, ACP/OEMCP/LCID/UILanguage/NlsMbCodePageTag/Shift-JIS CreateFileA).
 *  4. Metric-compatible CJK / RTL / Emoji font fallback in GDI (CreateFontW + GetGlyphIndicesW) and
 *     DirectWrite (IDWriteFontCollection::FindFamilyName + IDWriteFontFallback::MapCharacters). */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fails = 0;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: %s — ", __FILE__, __LINE__, #cond); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        g_fails++; \
    } \
} while (0)

/* ---- ntdll LdrLoadDll minimal decls ---- */
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } UNICODE_STRING_;
typedef LONG (WINAPI *LdrLoadDll_t)(const WCHAR *, ULONG *, const UNICODE_STRING_ *, HMODULE *);

/* ---- DirectWrite minimal COM interfaces (C vtable) ---- */
typedef struct IDWriteFactory2_ IDWriteFactory2_;
typedef struct IDWriteFontCollection_ IDWriteFontCollection_;
typedef struct IDWriteFontFamily_ IDWriteFontFamily_;
typedef struct IDWriteFont_ IDWriteFont_;
typedef struct IDWriteFontFallback_ IDWriteFontFallback_;
typedef struct IDWriteTextAnalysisSource_ IDWriteTextAnalysisSource_;

static const GUID IID_IDWriteFactory2_ = {
    0x0439fc60, 0xca44, 0x4994, { 0x8d, 0xee, 0x3a, 0x9a, 0xf7, 0xb7, 0x32, 0xec }
};
typedef HRESULT (WINAPI *DWriteCreateFactory_t)(int, const GUID *, void **);

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDWriteFont_ *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IDWriteFont_ *);
    ULONG   (WINAPI *Release)(IDWriteFont_ *);
    HRESULT (WINAPI *GetFontFamily)(IDWriteFont_ *, IDWriteFontFamily_ **);
    int     (WINAPI *GetWeight)(IDWriteFont_ *);
    int     (WINAPI *GetStretch)(IDWriteFont_ *);
    int     (WINAPI *GetStyle)(IDWriteFont_ *);
    BOOL    (WINAPI *IsSymbolFont)(IDWriteFont_ *);
    HRESULT (WINAPI *GetFaceNames)(IDWriteFont_ *, void **);
    HRESULT (WINAPI *GetInformationalStrings)(IDWriteFont_ *, int, void **, BOOL *);
    int     (WINAPI *GetSimulations)(IDWriteFont_ *);
    void    (WINAPI *GetMetrics)(IDWriteFont_ *, void *);
    HRESULT (WINAPI *HasCharacter)(IDWriteFont_ *, UINT32, BOOL *);
} IDWriteFontVtbl_;
struct IDWriteFont_ { const IDWriteFontVtbl_ *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDWriteFontFamily_ *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IDWriteFontFamily_ *);
    ULONG   (WINAPI *Release)(IDWriteFontFamily_ *);
    HRESULT (WINAPI *GetFontCollection)(IDWriteFontFamily_ *, IDWriteFontCollection_ **);
    UINT32  (WINAPI *GetFontCount)(IDWriteFontFamily_ *);
    HRESULT (WINAPI *GetFont)(IDWriteFontFamily_ *, UINT32, IDWriteFont_ **);
    HRESULT (WINAPI *GetFamilyNames)(IDWriteFontFamily_ *, void **);
    HRESULT (WINAPI *GetFirstMatchingFont)(IDWriteFontFamily_ *, int, int, int, IDWriteFont_ **);
} IDWriteFontFamilyVtbl_;
struct IDWriteFontFamily_ { const IDWriteFontFamilyVtbl_ *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDWriteFontCollection_ *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IDWriteFontCollection_ *);
    ULONG   (WINAPI *Release)(IDWriteFontCollection_ *);
    UINT32  (WINAPI *GetFontFamilyCount)(IDWriteFontCollection_ *);
    HRESULT (WINAPI *GetFontFamily)(IDWriteFontCollection_ *, UINT32, IDWriteFontFamily_ **);
    HRESULT (WINAPI *FindFamilyName)(IDWriteFontCollection_ *, const WCHAR *, UINT32 *, BOOL *);
} IDWriteFontCollectionVtbl_;
struct IDWriteFontCollection_ { const IDWriteFontCollectionVtbl_ *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDWriteFontFallback_ *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IDWriteFontFallback_ *);
    ULONG   (WINAPI *Release)(IDWriteFontFallback_ *);
    HRESULT (WINAPI *MapCharacters)(IDWriteFontFallback_ *, IDWriteTextAnalysisSource_ *, UINT32, UINT32,
                                    IDWriteFontCollection_ *, const WCHAR *, int, int, int,
                                    UINT32 *, IDWriteFont_ **, float *);
} IDWriteFontFallbackVtbl_;
struct IDWriteFontFallback_ { const IDWriteFontFallbackVtbl_ *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDWriteFactory2_ *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IDWriteFactory2_ *);
    ULONG   (WINAPI *Release)(IDWriteFactory2_ *);
    HRESULT (WINAPI *GetSystemFontCollection)(IDWriteFactory2_ *, IDWriteFontCollection_ **, BOOL);
    void *pad[22]; /* 20 remaining IDWriteFactory methods + 2 IDWriteFactory1 methods */
    HRESULT (WINAPI *GetSystemFontFallback)(IDWriteFactory2_ *, IDWriteFontFallback_ **);
} IDWriteFactory2Vtbl_;
struct IDWriteFactory2_ { const IDWriteFactory2Vtbl_ *lpVtbl; };

/* Minimal IDWriteTextAnalysisSource implementation */
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDWriteTextAnalysisSource_ *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IDWriteTextAnalysisSource_ *);
    ULONG   (WINAPI *Release)(IDWriteTextAnalysisSource_ *);
    HRESULT (WINAPI *GetTextAtPosition)(IDWriteTextAnalysisSource_ *, UINT32, const WCHAR **, UINT32 *);
    HRESULT (WINAPI *GetTextBeforePosition)(IDWriteTextAnalysisSource_ *, UINT32, const WCHAR **, UINT32 *);
    int     (WINAPI *GetParagraphReadingDirection)(IDWriteTextAnalysisSource_ *);
    HRESULT (WINAPI *GetLocaleName)(IDWriteTextAnalysisSource_ *, UINT32, UINT32 *, const WCHAR **);
    HRESULT (WINAPI *GetNumberSubstitution)(IDWriteTextAnalysisSource_ *, UINT32, UINT32 *, void **);
} TextSrcVtbl_;

typedef struct {
    const TextSrcVtbl_ *lpVtbl;
    const WCHAR *text;
    UINT32 len;
    const WCHAR *locale;
} TextSrc_;

static HRESULT WINAPI tsrc_qi(IDWriteTextAnalysisSource_ *s, const GUID *iid, void **out)
{
    (void)iid;
    *out = s;
    return S_OK;
}
static ULONG WINAPI tsrc_ref(IDWriteTextAnalysisSource_ *s) { (void)s; return 1; }
static HRESULT WINAPI tsrc_text_at(IDWriteTextAnalysisSource_ *s, UINT32 pos, const WCHAR **txt, UINT32 *len)
{
    TextSrc_ *t = (TextSrc_ *)s;
    if (pos >= t->len) { *txt = NULL; *len = 0; return S_OK; }
    *txt = t->text + pos;
    *len = t->len - pos;
    return S_OK;
}
static HRESULT WINAPI tsrc_text_before(IDWriteTextAnalysisSource_ *s, UINT32 pos, const WCHAR **txt, UINT32 *len)
{
    TextSrc_ *t = (TextSrc_ *)s;
    if (pos == 0 || pos > t->len) { *txt = NULL; *len = 0; return S_OK; }
    *txt = t->text;
    *len = pos;
    return S_OK;
}
static int WINAPI tsrc_dir(IDWriteTextAnalysisSource_ *s) { (void)s; return 0; }
static HRESULT WINAPI tsrc_locale(IDWriteTextAnalysisSource_ *s, UINT32 pos, UINT32 *len, const WCHAR **loc)
{
    TextSrc_ *t = (TextSrc_ *)s;
    *len = pos < t->len ? t->len - pos : 0;
    *loc = t->locale;
    return S_OK;
}
static HRESULT WINAPI tsrc_numsub(IDWriteTextAnalysisSource_ *s, UINT32 pos, UINT32 *len, void **sub)
{
    TextSrc_ *t = (TextSrc_ *)s;
    *len = pos < t->len ? t->len - pos : 0;
    *sub = NULL;
    return S_OK;
}
static const TextSrcVtbl_ g_tsrc_vtbl = {
    tsrc_qi, tsrc_ref, tsrc_ref, tsrc_text_at, tsrc_text_before, tsrc_dir, tsrc_locale, tsrc_numsub
};

/* ---- Helper: spawn child with custom env overrides ---- */
static int run_child(const WCHAR *exe_path, const WCHAR *args, const WCHAR *const *extra_env)
{
    WCHAR *cur = GetEnvironmentStringsW();
    CHECK(cur != NULL, "GetEnvironmentStringsW failed");
    if (!cur) return -1;

    size_t cap = 65536, len = 0;
    WCHAR *env = (WCHAR *)malloc(cap * sizeof(WCHAR));
    static const WCHAR *const strip_keys[] = {
        L"TITANIA_LOCALE=", L"TITANIA_UI_LANGUAGE=", L"TITANIA_ACP=", L"TITANIA_CODEPAGE=",
        L"WINEDLLOVERRIDES=", L"TITANIA_DLLOVERRIDES=", NULL
    };

    for (const WCHAR *p = cur; *p; p += wcslen(p) + 1) {
        int drop = 0;
        for (int i = 0; strip_keys[i]; i++) {
            size_t kl = wcslen(strip_keys[i]);
            if (_wcsnicmp(p, strip_keys[i], kl) == 0) { drop = 1; break; }
        }
        if (drop) continue;
        size_t sl = wcslen(p) + 1;
        if (len + sl + 2048 > cap) { cap *= 2; env = (WCHAR *)realloc(env, cap * sizeof(WCHAR)); }
        memcpy(env + len, p, sl * sizeof(WCHAR));
        len += sl;
    }
    FreeEnvironmentStringsW(cur);

    for (int i = 0; extra_env && extra_env[i]; i++) {
        size_t sl = wcslen(extra_env[i]) + 1;
        if (len + sl + 4 > cap) { cap *= 2; env = (WCHAR *)realloc(env, cap * sizeof(WCHAR)); }
        memcpy(env + len, extra_env[i], sl * sizeof(WCHAR));
        len += sl;
    }
    env[len++] = 0;

    WCHAR cmd[2048];
    swprintf(cmd, 2048, L"\"%ls\" %ls", exe_path, args);
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    memset(&pi, 0, sizeof pi);

    BOOL ok = CreateProcessW(exe_path, cmd, NULL, NULL, FALSE, CREATE_UNICODE_ENVIRONMENT, env, NULL, &si, &pi);
    free(env);
    CHECK(ok, "CreateProcessW(%ls) failed err=%lu", args, GetLastError());
    if (!ok) return -1;
    WaitForSingleObject(pi.hProcess, 30000);
    DWORD code = 99;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return (int)code;
}

/* ==================================================================
 * 1. Proxy DLL child modes
 * ================================================================== */
typedef HMODULE (WINAPI *p6d_real_h_t)(void);
typedef LONG (WINAPI *p6d_cnt_t)(void);
typedef DWORD (WINAPI *p6d_err_t)(void);
typedef DWORD (WINAPI *gfv_size_w_t)(LPCWSTR, LPDWORD);

static int child_proxy_expect_chain(void)
{
    HMODULE hProxy = LoadLibraryW(L"version.dll");
    CHECK(hProxy != NULL, "LoadLibraryW(version.dll) failed err=%lu", GetLastError());
    if (!hProxy) return 1;

    p6d_real_h_t fn_real = (p6d_real_h_t)GetProcAddress(hProxy, "P6dProxyRealHandle");
    p6d_cnt_t fn_cnt = (p6d_cnt_t)GetProcAddress(hProxy, "P6dProxyCallCount");
    p6d_err_t fn_err = (p6d_err_t)GetProcAddress(hProxy, "P6dProxyLoadErr");
    gfv_size_w_t fn_gfv = (gfv_size_w_t)GetProcAddress(hProxy, "GetFileVersionInfoSizeW");
    CHECK(fn_real && fn_cnt && fn_err && fn_gfv, "proxy exports missing");
    if (!fn_real || !fn_cnt || !fn_err || !fn_gfv) return 1;

    HMODULE hBuiltin = fn_real();
    CHECK(hBuiltin != NULL, "proxy DllMain LoadLibraryW(system32\\version.dll) failed err=%lu", fn_err());
    CHECK(hBuiltin != hProxy, "infinite recursion: system32\\version.dll returned proxy HMODULE %p", (void *)hProxy);

    /* Forward call through proxy -> builtin */
    DWORD dummy = 0x12345678u;
    DWORD sz = fn_gfv(L"C:\\Windows\\System32\\kernel32.dll", &dummy);
    CHECK(sz > 0 && dummy == 0, "forwarded GetFileVersionInfoSizeW failed sz=%lu dummy=%lu", sz, dummy);
    CHECK(fn_cnt() == 1, "proxy intercept count=%ld (expected 1)", fn_cnt());

    /* Coexistence: GetModuleHandleW / GetModuleHandleExW / LdrLoadDll */
    HMODULE hBare = GetModuleHandleW(L"version.dll");
    HMODULE hSys = GetModuleHandleW(L"C:\\Windows\\System32\\version.dll");
    CHECK(hBare == hProxy, "GetModuleHandleW(version.dll) = %p, want proxy %p", (void *)hBare, (void *)hProxy);
    CHECK(hSys == hBuiltin, "GetModuleHandleW(system32\\version.dll) = %p, want builtin %p", (void *)hSys, (void *)hBuiltin);

    HMODULE hFromProxy = NULL, hFromBuiltin = NULL;
    FARPROC builtin_gfv = GetProcAddress(hBuiltin, "GetFileVersionInfoSizeW");
    CHECK(builtin_gfv != NULL && builtin_gfv != (FARPROC)fn_gfv, "builtin GetFileVersionInfoSizeW collision");
    CHECK(GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                             (LPCWSTR)fn_gfv, &hFromProxy) && hFromProxy == hProxy,
          "GetModuleHandleExW(FROM_ADDRESS, proxy) mismatch");
    CHECK(GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                             (LPCWSTR)builtin_gfv, &hFromBuiltin) && hFromBuiltin == hBuiltin,
          "GetModuleHandleExW(FROM_ADDRESS, builtin) mismatch");

    /* LdrLoadDll explicit system32 path must also resolve to hBuiltin without recursing */
    LdrLoadDll_t ldr_load = (LdrLoadDll_t)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "LdrLoadDll");
    CHECK(ldr_load != NULL, "LdrLoadDll missing");
    if (ldr_load) {
        WCHAR sys_ver[] = L"C:\\Windows\\System32\\version.dll";
        UNICODE_STRING_ us = { (USHORT)(wcslen(sys_ver) * 2), (USHORT)((wcslen(sys_ver) + 1) * 2), sys_ver };
        HMODULE hLdr = NULL;
        LONG st = ldr_load(NULL, NULL, &us, &hLdr);
        CHECK(st == 0 && hLdr == hBuiltin, "LdrLoadDll(system32\\version.dll) st=0x%lx h=%p want=%p",
              st, (void *)hLdr, (void *)hBuiltin);
        if (hLdr) FreeLibrary(hLdr);
    }

    FreeLibrary(hProxy);
    return g_fails ? 1 : 0;
}

static int child_proxy_expect_builtin(void)
{
    HMODULE h = LoadLibraryW(L"version.dll");
    CHECK(h != NULL, "LoadLibraryW(version.dll) failed err=%lu", GetLastError());
    if (!h) return 1;
    CHECK(GetProcAddress(h, "P6dProxyCallCount") == NULL, "expected builtin version.dll, got proxy");
    CHECK(GetProcAddress(h, "GetFileVersionInfoSizeW") != NULL, "builtin GetFileVersionInfoSizeW missing");
    FreeLibrary(h);
    return g_fails ? 1 : 0;
}

static int child_proxy_expect_fail(void)
{
    SetLastError(0);
    HMODULE h = LoadLibraryW(L"version.dll");
    DWORD err = GetLastError();
    CHECK(h == NULL && err == ERROR_MOD_NOT_FOUND, "expected LoadLibraryW fail 126, got h=%p err=%lu", (void *)h, err);
    if (h) FreeLibrary(h);
    return g_fails ? 1 : 0;
}

static int child_proxy_setenv(void)
{
    /* Set WINEDLLOVERRIDES=version=d in-process before loading version.dll -> must fail 126 */
    CHECK(SetEnvironmentVariableW(L"WINEDLLOVERRIDES", L"version=d"), "SetEnvironmentVariableW(d) failed");
    SetLastError(0);
    HMODULE h = LoadLibraryW(L"version.dll");
    CHECK(h == NULL && GetLastError() == ERROR_MOD_NOT_FOUND, "setenv version=d expected fail 126, got h=%p err=%lu",
          (void *)h, GetLastError());
    if (h) FreeLibrary(h);

    /* Switch live to *version=b -> must load builtin (not proxy) */
    CHECK(SetEnvironmentVariableW(L"WINEDLLOVERRIDES", L"*version=b"), "SetEnvironmentVariableW(*version=b) failed");
    h = LoadLibraryW(L"version.dll");
    CHECK(h != NULL && GetProcAddress(h, "P6dProxyCallCount") == NULL, "setenv *version=b did not load builtin");
    if (h) FreeLibrary(h);
    return g_fails ? 1 : 0;
}

static void test_proxy_overrides(const WCHAR *self_exe)
{
    WCHAR self_dir[MAX_PATH], proxy_src[MAX_PATH], tmp_base[MAX_PATH];
    wcscpy(self_dir, self_exe);
    WCHAR *sl = wcsrchr(self_dir, L'\\');
    if (sl) *sl = 0;
    swprintf(proxy_src, MAX_PATH, L"%ls\\p6d_proxy\\version.dll", self_dir);
    CHECK(GetFileAttributesW(proxy_src) != INVALID_FILE_ATTRIBUTES, "proxy fixture missing: %ls", proxy_src);

    GetTempPathW(MAX_PATH, tmp_base);
    WCHAR dir_with[MAX_PATH], dir_without[MAX_PATH], exe_with[MAX_PATH], exe_without[MAX_PATH], proxy_dst[MAX_PATH];
    DWORD pid = GetCurrentProcessId();
    swprintf(dir_with, MAX_PATH, L"%lsp6d_with_%lu", tmp_base, pid);
    swprintf(dir_without, MAX_PATH, L"%lsp6d_without_%lu", tmp_base, pid);
    CreateDirectoryW(dir_with, NULL);
    CreateDirectoryW(dir_without, NULL);
    swprintf(exe_with, MAX_PATH, L"%ls\\app.exe", dir_with);
    swprintf(proxy_dst, MAX_PATH, L"%ls\\version.dll", dir_with);
    swprintf(exe_without, MAX_PATH, L"%ls\\app.exe", dir_without);
    CHECK(CopyFileW(self_exe, exe_with, FALSE), "CopyFileW exe_with failed");
    CHECK(CopyFileW(proxy_src, proxy_dst, FALSE), "CopyFileW proxy_dst failed");
    CHECK(CopyFileW(self_exe, exe_without, FALSE), "CopyFileW exe_without failed");

    /* Automatic app-dir native-before-builtin proxy chain (no override env) */
    CHECK(run_child(exe_with, L"--proxy-chain", NULL) == 0, "auto proxy chain failed");
    /* Review fix #4: CreateProcessW lpEnvironment (PEB env) propagates WINEDLLOVERRIDES */
    { const WCHAR *e[] = { L"WINEDLLOVERRIDES=*version=b", NULL };
      CHECK(run_child(exe_with, L"--proxy-builtin", e) == 0, "CreateProcessW lpEnvironment *version=b failed"); }
    { const WCHAR *e[] = { L"WINEDLLOVERRIDES=version=n,b;*=b", NULL };
      CHECK(run_child(exe_with, L"--proxy-chain", e) == 0, "CreateProcessW lpEnvironment specificity failed"); }
    { const WCHAR *e[] = { L"WINEDLLOVERRIDES=version=n,b;version=bogus", NULL };
      CHECK(run_child(exe_with, L"--proxy-chain", e) == 0, "CreateProcessW lpEnvironment bogus value failed"); }
    /* Review fix #4: in-process SetEnvironmentVariableW("WINEDLLOVERRIDES") takes effect live */
    CHECK(run_child(exe_with, L"--proxy-setenv", NULL) == 0, "SetEnvironmentVariableW WINEDLLOVERRIDES failed");

    DeleteFileW(proxy_dst); DeleteFileW(exe_with); RemoveDirectoryW(dir_with);
    DeleteFileW(exe_without); RemoveDirectoryW(dir_without);
}

/* ==================================================================
 * 2. Hot-Patching & Hooking Parity (MinHook / Detours style)
 * ================================================================== */
typedef int (WINAPI *muldiv_t)(int, int, int);
static muldiv_t g_orig_muldiv = NULL;
static volatile LONG g_hook_hits = 0;
static int g_hook_bias = 0;

static int WINAPI hooked_muldiv(int a, int b, int c)
{
    InterlockedIncrement(&g_hook_hits);
    return g_orig_muldiv(a, b, c) + g_hook_bias;
}

static uint8_t *alloc_near(uint8_t *target, size_t sz)
{
#ifdef _WIN64
    /* Search within +/- 512 MiB for a 5-byte E9 rel32 reachable trampoline/relay page */
    uintptr_t base = ((uintptr_t)target) & ~(uintptr_t)0xFFFFu;
    for (intptr_t step = 1; step <= 8192; step++) {
        uintptr_t delta = (uintptr_t)step * 0x10000u;
        if (base > delta + 0x100000u) {
            void *p = VirtualAlloc((void *)(base - delta), sz, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
            if (p) return (uint8_t *)p;
        }
        void *p = VirtualAlloc((void *)(base + delta), sz, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        if (p) return (uint8_t *)p;
    }
#else
    (void)target;
#endif
    return (uint8_t *)VirtualAlloc(NULL, sz, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
}

static void test_hotpatch_hooking(void)
{
    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    uint8_t *target = (uint8_t *)GetProcAddress(k32, "MulDiv");
    CHECK(target != NULL, "GetProcAddress(kernel32, MulDiv) failed");
    if (!target) return;

    /* Verify clean baseline & MEM_IMAGE location */
    MEMORY_BASIC_INFORMATION mbi;
    CHECK(VirtualQuery(target, &mbi, sizeof mbi) == sizeof mbi && mbi.Type == MEM_IMAGE,
          "MulDiv not in MEM_IMAGE (type=0x%lx)", mbi.Type);
    CHECK(((muldiv_t)target)(10, 20, 5) == 40, "baseline MulDiv failed");

#ifdef _WIN64
    /* Verify 24-byte clean x64 Win64 shadow-space prologue (no RIP-relative instruction in bytes 0..23) */
    static const uint8_t x64_head[24] = {
        0x48, 0x89, 0x4C, 0x24, 0x08,       /* mov [rsp+0x08], rcx */
        0x48, 0x89, 0x54, 0x24, 0x10,       /* mov [rsp+0x10], rdx */
        0x4C, 0x89, 0x44, 0x24, 0x18,       /* mov [rsp+0x18], r8 */
        0x4C, 0x89, 0x4C, 0x24, 0x20,       /* mov [rsp+0x20], r9 */
        0x48, 0x8B, 0x04, 0x24,             /* mov rax, [rsp] */
    };
    CHECK(memcmp(target, x64_head, sizeof x64_head) == 0, "unexpected x64 thunk prologue");
#else
    /* Verify Win32 hotpatch mov edi, edi + clean 14-byte i386 prologue */
    CHECK(target[0] == 0x8B && target[1] == 0xFF, "missing Win32 hotpatch mov edi, edi on i386");
#endif

    /* Snapshot adjacent +/-32-byte slots to verify patching MulDiv never corrupts neighbors */
    uint8_t prev_slot[32], next_slot[32], saved[32];
    memcpy(prev_slot, target - 32, 32);
    memcpy(saved, target, 32);
    memcpy(next_slot, target + 32, 32);

    uint8_t *tramp = alloc_near(target, 4096);
    CHECK(tramp != NULL, "alloc_near trampoline failed");
    if (!tramp) return;

    /* Test 2A: 5-byte relative E9 rel32 hook (MinHook / Detours standard short detour) */
    {
#ifdef _WIN64
        /* Copy 5 prologue bytes (1x 5B mov [rsp+8], rcx on x64) + jump to target+5 */
        const size_t copy_n = 5;
        memcpy(tramp, saved, copy_n);
        tramp[5] = 0xFF; tramp[6] = 0x25;
        uint32_t zero = 0; memcpy(tramp + 7, &zero, 4);
        uint64_t cont = (uint64_t)(uintptr_t)(target + 5);
        memcpy(tramp + 11, &cont, 8);
        /* Near relay at tramp+64: FF 25 00 00 00 00 <hooked_muldiv> */
        uint8_t *relay = tramp + 64;
        relay[0] = 0xFF; relay[1] = 0x25; memcpy(relay + 2, &zero, 4);
        uint64_t dst = (uint64_t)(uintptr_t)&hooked_muldiv;
        memcpy(relay + 6, &dst, 8);
        intptr_t diff = (intptr_t)(relay - (target + 5));
#else
        /* Copy 6 prologue bytes (3x 2B mov on i386) + jump to target+6 */
        const size_t copy_n = 6;
        memcpy(tramp, saved, copy_n);
        tramp[6] = 0xE9;
        int32_t back = (int32_t)((target + 6) - (tramp + 6 + 5));
        memcpy(tramp + 7, &back, 4);
        intptr_t diff = (intptr_t)((uint8_t *)&hooked_muldiv - (target + 5));
#endif
        CHECK(diff >= INT32_MIN && diff <= INT32_MAX, "E9 target out of 32-bit range");
        g_orig_muldiv = (muldiv_t)tramp;
        g_hook_hits = 0;
        g_hook_bias = 1000;

        DWORD old_prot = 0;
        CHECK(VirtualProtect(target, 32, PAGE_EXECUTE_READWRITE, &old_prot),
              "VirtualProtect(RWX) failed err=%lu", GetLastError());
        int32_t rel = (int32_t)diff;
        target[0] = 0xE9;
        memcpy(target + 1, &rel, 4);
#ifndef _WIN64
        target[5] = 0x90;
#endif
        CHECK(FlushInstructionCache(GetCurrentProcess(), target, 32), "FlushInstructionCache failed");

        int r = ((muldiv_t)target)(10, 20, 5);
        CHECK(r == 1040 && g_hook_hits == 1, "5B E9 hook failed: r=%d hits=%ld", r, g_hook_hits);
        CHECK(memcmp(target - 32, prev_slot, 32) == 0 && memcmp(target + 32, next_slot, 32) == 0,
              "adjacent export slots corrupted by 5B hook");

        /* Restore bytes & protection */
        memcpy(target, saved, copy_n);
        CHECK(FlushInstructionCache(GetCurrentProcess(), target, 32), "FlushInstructionCache restore failed");
        DWORD tmp_prot = 0;
        CHECK(VirtualProtect(target, 32, old_prot, &tmp_prot), "VirtualProtect restore failed");
        CHECK(((muldiv_t)target)(10, 20, 5) == 40 && g_hook_hits == 1, "unhooked MulDiv failed");
    }

#ifdef _WIN64
    /* Test 2B: 14-byte FF 25 00 00 00 00 <abs64> indirect jump (x64 far detour) */
    {
        /* Copy 15 prologue bytes (5x 3B mov rXX, rXX) + 14B jump back to target+15 */
        uint8_t *tramp2 = tramp + 128;
        memcpy(tramp2, saved, 15);
        tramp2[15] = 0xFF; tramp2[16] = 0x25;
        uint32_t zero = 0; memcpy(tramp2 + 17, &zero, 4);
        uint64_t cont = (uint64_t)(uintptr_t)(target + 15);
        memcpy(tramp2 + 21, &cont, 8);

        g_orig_muldiv = (muldiv_t)tramp2;
        g_hook_hits = 0;
        g_hook_bias = 2000;

        DWORD old_prot = 0;
        CHECK(VirtualProtect(target, 32, PAGE_EXECUTE_READWRITE, &old_prot), "VirtualProtect 14B failed");
        target[0] = 0xFF; target[1] = 0x25;
        memcpy(target + 2, &zero, 4);
        uint64_t dst = (uint64_t)(uintptr_t)&hooked_muldiv;
        memcpy(target + 6, &dst, 8);
        target[14] = 0x90;
        CHECK(FlushInstructionCache(GetCurrentProcess(), target, 32), "FlushInstructionCache 14B failed");

        int r = ((muldiv_t)target)(7, 6, 2);
        CHECK(r == 2021 && g_hook_hits == 1, "14B FF 25 hook failed: r=%d hits=%ld", r, g_hook_hits);
        CHECK(memcmp(target - 32, prev_slot, 32) == 0 && memcmp(target + 32, next_slot, 32) == 0,
              "adjacent export slots corrupted by 14B hook");

        memcpy(target, saved, 15);
        CHECK(FlushInstructionCache(GetCurrentProcess(), target, 32), "FlushInstructionCache 14B restore failed");
        DWORD tmp_prot = 0;
        CHECK(VirtualProtect(target, 32, old_prot, &tmp_prot), "VirtualProtect 14B restore failed");
        CHECK(((muldiv_t)target)(7, 6, 2) == 21 && g_hook_hits == 1, "unhooked 14B MulDiv failed");
    }
#endif

    VirtualFree(tramp, 0, MEM_RELEASE);
}

/* ==================================================================
 * 3. Built-In Locale-Emulator Per-App Locale & Codepage
 * ================================================================== */
static int child_locale_check(const char *mode)
{
    UINT acp = GetACP(), oem = GetOEMCP();
    LCID ulcid = GetUserDefaultLCID(), slcid = GetSystemDefaultLCID();
    LANGID ui = GetUserDefaultUILanguage();
    WCHAR uname[64] = { 0 }, sname[64] = { 0 };
    GetUserDefaultLocaleName(uname, 64);
    GetSystemDefaultLocaleName(sname, 64);

    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    const USHORT *nls_acp = (const USHORT *)GetProcAddress(ntdll, "NlsAnsiCodePage");
    const BOOLEAN *nls_mb = (const BOOLEAN *)GetProcAddress(ntdll, "NlsMbCodePageTag");
    CHECK(nls_acp && *nls_acp == (USHORT)acp, "NlsAnsiCodePage mismatch: %u vs %u", nls_acp ? *nls_acp : 0, acp);

    CPINFOEXW cpi;
    memset(&cpi, 0, sizeof cpi);
    CHECK(GetCPInfoExW(CP_ACP, 0, &cpi) && cpi.CodePage == acp, "GetCPInfoExW(CP_ACP) failed");

    if (strcmp(mode, "ja") == 0) {
        CHECK(acp == 932 && oem == 932, "ja-JP: acp=%u oem=%u", acp, oem);
        CHECK(ulcid == 0x0411 && slcid == 0x0411 && ui == 0x0411,
              "ja-JP: ulcid=0x%lx slcid=0x%lx ui=0x%x", ulcid, slcid, ui);
        CHECK(wcscmp(uname, L"ja-JP") == 0 && wcscmp(sname, L"ja-JP") == 0, "ja-JP locale name mismatch");
        CHECK(cpi.MaxCharSize == 2 && nls_mb && *nls_mb == 1, "ja-JP DBCS flags wrong");

        /* Shift-JIS round-trip: 日本語 = 93 FA 96 7B 8C EA */
        const char sjis[] = "\x93\xFA\x96\x7B\x8C\xEA";
        const WCHAR want[] = { 0x65E5, 0x672C, 0x8A9E, 0 };
        WCHAR wbuf[16] = { 0 };
        int wn = MultiByteToWideChar(CP_ACP, 0, sjis, -1, wbuf, 16);
        CHECK(wn == 4 && wcscmp(wbuf, want) == 0, "Shift-JIS MB2WC mismatch");

        /* CreateFileA with Shift-JIS path -> open with CreateFileW */
        char tmpa[MAX_PATH], patha[MAX_PATH + 32];
        GetTempPathA(MAX_PATH, tmpa);
        snprintf(patha, sizeof patha, "%sp6d_sjis_%lu_%s.txt", tmpa, GetCurrentProcessId(), sjis);
        HANDLE hf = CreateFileA(patha, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileA(Shift-JIS) failed err=%lu", GetLastError());
        if (hf != INVALID_HANDLE_VALUE) {
            DWORD wr = 0;
            WriteFile(hf, "SJIS", 4, &wr, NULL);
            CloseHandle(hf);
            WCHAR pathw[MAX_PATH + 32];
            MultiByteToWideChar(CP_ACP, 0, patha, -1, pathw, MAX_PATH + 32);
            HANDLE hr = CreateFileW(pathw, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
            CHECK(hr != INVALID_HANDLE_VALUE, "CreateFileW on Shift-JIS created file failed err=%lu", GetLastError());
            if (hr != INVALID_HANDLE_VALUE) {
                char buf[8] = { 0 }; DWORD rd = 0;
                ReadFile(hr, buf, 4, &rd, NULL);
                CHECK(rd == 4 && memcmp(buf, "SJIS", 4) == 0, "Shift-JIS file content mismatch");
                CloseHandle(hr);
            }
            DeleteFileW(pathw);
        }
    } else if (strcmp(mode, "zh-cn") == 0) {
        CHECK(acp == 936 && oem == 936 && ulcid == 0x0804 && slcid == 0x0804,
              "zh-CN: acp=%u oem=%u lcid=0x%lx", acp, oem, ulcid);
        CHECK(cpi.MaxCharSize == 2 && nls_mb && *nls_mb == 1, "zh-CN DBCS flags wrong");
        const char gbk[] = "\xD6\xD0\xCE\xC4"; /* 中文 */
        WCHAR wbuf[8] = { 0 };
        CHECK(MultiByteToWideChar(CP_ACP, 0, gbk, -1, wbuf, 8) == 3 && wbuf[0] == 0x4E2D && wbuf[1] == 0x6587,
              "GBK MB2WC mismatch");
    } else if (strcmp(mode, "zh-tw") == 0) {
        CHECK(acp == 950 && oem == 950 && ulcid == 0x0404 && slcid == 0x0404,
              "zh-TW: acp=%u oem=%u lcid=0x%lx", acp, oem, ulcid);
        const char big5[] = "\xA4\xA4\xA4\xE5"; /* 中文 */
        WCHAR wbuf[8] = { 0 };
        CHECK(MultiByteToWideChar(CP_ACP, 0, big5, -1, wbuf, 8) == 3 && wbuf[0] == 0x4E2D && wbuf[1] == 0x6587,
              "Big5 MB2WC mismatch");
    } else if (strcmp(mode, "ko") == 0) {
        CHECK(acp == 949 && oem == 949 && ulcid == 0x0412 && slcid == 0x0412,
              "ko-KR: acp=%u oem=%u lcid=0x%lx", acp, oem, ulcid);
        const char kr[] = "\xC7\xD1\xB1\xDB"; /* 한글 */
        WCHAR wbuf[8] = { 0 };
        CHECK(MultiByteToWideChar(CP_ACP, 0, kr, -1, wbuf, 8) == 3 && wbuf[0] == 0xD55C && wbuf[1] == 0xAE00,
              "CP949 MB2WC mismatch");
    } else if (strcmp(mode, "ru") == 0) {
        CHECK(acp == 1251 && oem == 866 && ulcid == 0x0419 && slcid == 0x0419,
              "ru-RU: acp=%u oem=%u lcid=0x%lx", acp, oem, ulcid);
    } else if (strcmp(mode, "cp65001") == 0) {
        CHECK(acp == 65001 && oem == 65001 && ulcid == 0x0411,
              "ja-JP+CP65001: acp=%u oem=%u lcid=0x%lx", acp, oem, ulcid);
        const char u8[] = "\xE6\x97\xA5\xE6\x9C\xAC\xE8\xAA\x9E";
        WCHAR wbuf[8] = { 0 };
        CHECK(MultiByteToWideChar(CP_ACP, 0, u8, -1, wbuf, 8) == 4 &&
              wbuf[0] == 0x65E5 && wbuf[1] == 0x672C && wbuf[2] == 0x8A9E, "UTF-8 CP_ACP mismatch");
    } else if (strcmp(mode, "cp932") == 0) {
        CHECK(acp == 932 && oem == 932 && ulcid == 0x0409,
              "en-US+CP932: acp=%u oem=%u lcid=0x%lx", acp, oem, ulcid);
    } else if (strcmp(mode, "cpbad") == 0) {
        /* Invalid/overflow/negative TITANIA_CODEPAGE must be ignored -> falls back to en-US (1252/437) */
        CHECK(acp == 1252 && oem == 437 && ulcid == 0x0409,
              "en-US+badCP: acp=%u oem=%u lcid=0x%lx", acp, oem, ulcid);
    }
    return g_fails ? 1 : 0;
}

/* ==================================================================
 * 4. CJK / RTL / Emoji Font Fallback (GDI + DirectWrite)
 * ================================================================== */
static void check_gdi_glyphs(HDC dc, const WCHAR *face, BYTE charset, const WCHAR *sample, const char *label)
{
    HFONT f = CreateFontW(-16, 0, 0, 0, FW_NORMAL, 0, 0, 0, charset, 0, 0, 0, 0, face);
    CHECK(f != NULL, "GDI CreateFontW(%s) failed", label);
    if (!f) return;
    HGDIOBJ old = SelectObject(dc, f);
    int len = (int)wcslen(sample);
    WORD gi[16] = { 0 };
    DWORD r = GetGlyphIndicesW(dc, sample, len, gi, GGI_MARK_NONEXISTING_GLYPHS);
    CHECK(r == (DWORD)len, "GDI GetGlyphIndicesW(%s) returned %lu want %d", label, r, len);
    for (int i = 0; i < len; i++) {
        CHECK(gi[i] != 0xFFFF && gi[i] != 0, "GDI %s missing glyph[%d] U+%04X -> 0x%04X",
              label, i, (unsigned)sample[i], (unsigned)gi[i]);
    }
    SelectObject(dc, old);
    DeleteObject(f);
}

static void check_dwrite_family(IDWriteFontCollection_ *coll, const WCHAR *fam, UINT32 cp, const char *label)
{
    UINT32 idx = 0;
    BOOL exists = FALSE;
    HRESULT hr = coll->lpVtbl->FindFamilyName(coll, fam, &idx, &exists);
    CHECK(SUCCEEDED(hr) && exists, "DWrite FindFamilyName(%s) hr=0x%lx exists=%d", label, hr, exists);
    if (!exists) return;
    IDWriteFontFamily_ *ff = NULL;
    hr = coll->lpVtbl->GetFontFamily(coll, idx, &ff);
    CHECK(SUCCEEDED(hr) && ff, "DWrite GetFontFamily(%s) failed", label);
    if (!ff) return;
    IDWriteFont_ *font = NULL;
    hr = ff->lpVtbl->GetFirstMatchingFont(ff, 400, 5, 0, &font);
    CHECK(SUCCEEDED(hr) && font, "DWrite GetFirstMatchingFont(%s) failed", label);
    if (font) {
        BOOL has = FALSE;
        hr = font->lpVtbl->HasCharacter(font, cp, &has);
        CHECK(SUCCEEDED(hr) && has, "DWrite %s HasCharacter(U+%04X) hr=0x%lx has=%d", label, cp, hr, has);
        font->lpVtbl->Release(font);
    }
    ff->lpVtbl->Release(ff);
}

static void check_dwrite_fallback(IDWriteFontFallback_ *fb, IDWriteFontCollection_ *coll,
                                  const WCHAR *text, const WCHAR *locale, UINT32 want_len, const char *label)
{
    TextSrc_ src = { &g_tsrc_vtbl, text, (UINT32)wcslen(text), locale };
    UINT32 mapped = 0;
    IDWriteFont_ *font = NULL;
    float scale = 0.0f;
    HRESULT hr = fb->lpVtbl->MapCharacters(fb, (IDWriteTextAnalysisSource_ *)&src, 0, src.len,
                                           coll, L"Arial", 400, 0, 5, &mapped, &font, &scale);
    CHECK(SUCCEEDED(hr) && font != NULL && mapped == want_len,
          "DWrite MapCharacters(%s) hr=0x%lx font=%p mapped=%u want=%u", label, hr, (void *)font, mapped, want_len);
    if (font) font->lpVtbl->Release(font);
}

static void test_fonts(void)
{
    /* GDI */
    HDC dc = CreateCompatibleDC(NULL);
    CHECK(dc != NULL, "CreateCompatibleDC failed");
    if (dc) {
        const WCHAR jp[] = { 0x65E5, 0x672C, 0x8A9E, 0x3042, 0 }; /* 日本語あ */
        const WCHAR sc[] = { 0x4E2D, 0x6587, 0 };                 /* 中文 */
        const WCHAR kr[] = { 0xD55C, 0xAE00, 0 };                 /* 한글 */
        const WCHAR ar[] = { 0x0627, 0x0644, 0x0639, 0x0631, 0 }; /* العر */
        const WCHAR he[] = { 0x05E9, 0x05DC, 0x05D5, 0x05DD, 0 }; /* שלום */
        const WCHAR em[] = { 0x2764, 0x2600, 0 };                 /* ❤☀ */

        check_gdi_glyphs(dc, L"MS Gothic", SHIFTJIS_CHARSET, jp, "MS Gothic JP");
        check_gdi_glyphs(dc, L"Meiryo", SHIFTJIS_CHARSET, jp, "Meiryo JP");
        check_gdi_glyphs(dc, L"P6dUnknownJPFont", SHIFTJIS_CHARSET, jp, "Unknown+SHIFTJIS");
        check_gdi_glyphs(dc, L"SimSun", GB2312_CHARSET, sc, "SimSun SC");
        check_gdi_glyphs(dc, L"Microsoft YaHei", GB2312_CHARSET, sc, "YaHei SC");
        check_gdi_glyphs(dc, L"Malgun Gothic", HANGEUL_CHARSET, kr, "Malgun KR");
        check_gdi_glyphs(dc, L"Gulim", HANGEUL_CHARSET, kr, "Gulim KR");
        check_gdi_glyphs(dc, L"Arabic Typesetting", ARABIC_CHARSET, ar, "Arabic");
        check_gdi_glyphs(dc, L"David", HEBREW_CHARSET, he, "Hebrew");
        check_gdi_glyphs(dc, L"Segoe UI Emoji", DEFAULT_CHARSET, em, "Segoe UI Emoji");
        DeleteDC(dc);
    }

    /* DirectWrite */
    HMODULE dw = LoadLibraryW(L"dwrite.dll");
    CHECK(dw != NULL, "LoadLibraryW(dwrite.dll) failed");
    if (!dw) return;
    DWriteCreateFactory_t create_fac = (DWriteCreateFactory_t)GetProcAddress(dw, "DWriteCreateFactory");
    CHECK(create_fac != NULL, "DWriteCreateFactory missing");
    if (!create_fac) return;

    IDWriteFactory2_ *fac = NULL;
    HRESULT hr = create_fac(0, &IID_IDWriteFactory2_, (void **)&fac);
    CHECK(SUCCEEDED(hr) && fac, "DWriteCreateFactory(IDWriteFactory2) hr=0x%lx", hr);
    if (!fac) return;

    IDWriteFontCollection_ *coll = NULL;
    hr = fac->lpVtbl->GetSystemFontCollection(fac, &coll, FALSE);
    CHECK(SUCCEEDED(hr) && coll, "GetSystemFontCollection hr=0x%lx", hr);

    IDWriteFontFallback_ *fb = NULL;
    hr = fac->lpVtbl->GetSystemFontFallback(fac, &fb);
    CHECK(SUCCEEDED(hr) && fb, "GetSystemFontFallback hr=0x%lx", hr);

    if (coll) {
        check_dwrite_family(coll, L"MS Gothic", 0x3042, "MS Gothic");
        check_dwrite_family(coll, L"Meiryo", 0x65E5, "Meiryo");
        check_dwrite_family(coll, L"SimSun", 0x4E2D, "SimSun");
        check_dwrite_family(coll, L"Microsoft YaHei", 0x4E2D, "Microsoft YaHei");
        check_dwrite_family(coll, L"Malgun Gothic", 0xD55C, "Malgun Gothic");
        check_dwrite_family(coll, L"Gulim", 0xAE00, "Gulim");
        check_dwrite_family(coll, L"Arabic Typesetting", 0x0627, "Arabic Typesetting");
        check_dwrite_family(coll, L"David", 0x05E9, "David");
    }
    if (fb && coll) {
        const WCHAR jp[] = { 0x65E5, 0x672C, 0x8A9E, 0 };
        const WCHAR sc[] = { 0x4E2D, 0x6587, 0 };
        const WCHAR kr[] = { 0xD55C, 0xAE00, 0 };
        const WCHAR ar[] = { 0x0627, 0x0644, 0x0639, 0 };
        const WCHAR he[] = { 0x05E9, 0x05DC, 0x05D5, 0x05DD, 0 };
        const WCHAR emoji[] = { 0xD83D, 0xDE00, 0 }; /* U+1F600 😀 */

        check_dwrite_fallback(fb, coll, jp, L"ja-JP", 3, "JP");
        check_dwrite_fallback(fb, coll, sc, L"zh-CN", 2, "SC");
        check_dwrite_fallback(fb, coll, kr, L"ko-KR", 2, "KR");
        check_dwrite_fallback(fb, coll, ar, L"ar-SA", 3, "AR");
        check_dwrite_fallback(fb, coll, he, L"he-IL", 4, "HE");
        check_dwrite_fallback(fb, coll, emoji, L"en-US", 2, "Emoji U+1F600");
    }
    if (fb) fb->lpVtbl->Release(fb);
    if (coll) coll->lpVtbl->Release(coll);
    fac->lpVtbl->Release(fac);
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "--proxy-chain") == 0) return child_proxy_expect_chain();
    if (argc >= 2 && strcmp(argv[1], "--proxy-builtin") == 0) return child_proxy_expect_builtin();
    if (argc >= 2 && strcmp(argv[1], "--proxy-fail") == 0) return child_proxy_expect_fail();
    if (argc >= 2 && strcmp(argv[1], "--proxy-setenv") == 0) return child_proxy_setenv();
    if (argc >= 3 && strcmp(argv[1], "--locale") == 0) return child_locale_check(argv[2]);

    WCHAR self_exe[MAX_PATH];
    GetModuleFileNameW(NULL, self_exe, MAX_PATH);

    test_proxy_overrides(self_exe);
    test_hotpatch_hooking();
    test_fonts();

    if (g_fails) {
        fprintf(stderr, "TEST_P6D_MODS_LOCALE_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_P6D_MODS_LOCALE_1440 OK\n");
    return 0;
}
