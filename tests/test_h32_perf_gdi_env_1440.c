/*
 * Regression tests for Bug Hunt 32 P2 Hot-Path Performance & GDI/Env wave (w1440-h32-perf-gdi-env):
 *   1. process_env.cpp (H32-PERF-10, H32-PERF-11): GetEnvironmentVariableW/A stack SBO & long-name/value spill,
 *      PEB CWD seqlock divergence detection, multi-threaded relative path lookups, i386 C:\windows redirection.
 *   2. winmm_timer.cpp (H32-PERF-07): timeGetSystemTime inline probe & page-straddling guard parity.
 *   3. user32_geom.cpp (H32-PERF-07): AdjustWindowRect/Ex/ForDpi inline frame insets, live PEB subsystem read,
 *      page-straddling guard parity, negative/zero DPI edge cases.
 *   4. xaudio2_hrtf.cpp (H32-PERF-06): HrtfParams SetSourcePosition/Orientation/Gain/SetEnvironment inline probes,
 *      invalid/NaN/unreadable rejection, concurrent HrtfLock stress with Process().
 *   5. gdi_dc.cpp / gdi_region.cpp / gdi_draw.cpp / gdi_text.cpp (H32-PERF-08, H32-SC-09, H32-SC-12, H32-DLK-02):
 *      - SaveDC/RestoreDC fast path, doomed object restore, lazy dc_saved_paths restore/reset
 *      - Get/Set/Offset Window/Viewport Org/Ext, BrushOrg, CurrentPosition, LPtoDP/DPtoLP parity & RO probes
 *      - GetRgnBox, PtInRegion, RectInRegion, GetClipBox, IntersectClipRect, GetRegionData
 *      - ExtCreateRegion > (1 << 22) nCount cap removal (no artificial limit)
 *      - MoveToEx / LineTo fast 32-bpp solid 1px pen rasterization & clipping
 *      - GetTextExtentPoint32W ASCII fast path vs slow path parity
 *      - gdi_text GenCache rotation > 1024 families + private_fonts hash set sync
 *      - H32-DLK-02: truncated file-backed CreateDIBSection ExtTextOutW SIGBUS/SEH unwind + recycled memDC reuse
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <mmsystem.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <setjmp.h>
#include <math.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ---- helper: 2-page buffer where page 0 is RW and page 1 is PAGE_NOACCESS ---- */
static BYTE *alloc_guard_pair(void)
{
    BYTE *p = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!p) return NULL;
    DWORD oldp = 0;
    if (!VirtualProtect(p + 4096, 4096, PAGE_NOACCESS, &oldp)) {
        VirtualFree(p, 0, MEM_RELEASE);
        return NULL;
    }
    return p;
}

/* ---- 1. process_env: GetEnvironmentVariableW/A SBO & long spill + CWD seqlock ---- */
static volatile LONG g_rel_errors = 0;
static DWORD WINAPI rel_lookup_worker(LPVOID arg)
{
    const WCHAR *fname = (const WCHAR *)arg;
    for (int i = 0; i < 400; i++) {
        DWORD attr = GetFileAttributesW(fname);
        if (attr == INVALID_FILE_ATTRIBUTES) {
            InterlockedIncrement(&g_rel_errors);
            break;
        }
    }
    return 0;
}

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} MY_UNICODE_STRING;

static void test_process_env(void)
{
    /* Short ASCII stack SBO path */
    CHECK(SetEnvironmentVariableW(L"TT_H32_SHORT", L"hello_world_123"), "SetEnv short");
    WCHAR wbuf[1024];
    DWORD n = GetEnvironmentVariableW(L"TT_H32_SHORT", wbuf, 1024);
    CHECK(n == 15 && wcscmp(wbuf, L"hello_world_123") == 0, "GetEnvW short got n=%lu", (unsigned long)n);

    char abuf[1024];
    n = GetEnvironmentVariableA("TT_H32_SHORT", abuf, 1024);
    CHECK(n == 15 && strcmp(abuf, "hello_world_123") == 0, "GetEnvA short got n=%lu", (unsigned long)n);

    /* Too-small buffer clears wbuf[0] on W and returns n+1 */
    wbuf[0] = L'X';
    n = GetEnvironmentVariableW(L"TT_H32_SHORT", wbuf, 5);
    CHECK(n == 16 && wbuf[0] == 0, "GetEnvW small buf n=%lu ch=%u", (unsigned long)n, (unsigned)wbuf[0]);
    n = GetEnvironmentVariableA("TT_H32_SHORT", abuf, 5);
    CHECK(n == 16, "GetEnvA small buf n=%lu", (unsigned long)n);

    /* NULL buf with sufficient size -> ERROR_INVALID_PARAMETER */
    SetLastError(0);
    n = GetEnvironmentVariableW(L"TT_H32_SHORT", NULL, 64);
    CHECK(n == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "GetEnvW NULL buf gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    n = GetEnvironmentVariableA("TT_H32_SHORT", NULL, 64);
    CHECK(n == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "GetEnvA NULL buf gle=%lu", (unsigned long)GetLastError());

    /* Missing / empty name -> ERROR_ENVVAR_NOT_FOUND */
    SetLastError(0);
    CHECK(GetEnvironmentVariableW(L"TT_H32_DOES_NOT_EXIST_999", wbuf, 64) == 0 &&
          GetLastError() == ERROR_ENVVAR_NOT_FOUND, "GetEnvW missing");
    SetLastError(0);
    CHECK(GetEnvironmentVariableW(L"", wbuf, 64) == 0 &&
          GetLastError() == ERROR_ENVVAR_NOT_FOUND, "GetEnvW empty name");
    SetLastError(0);
    CHECK(GetEnvironmentVariableA("", abuf, 64) == 0 &&
          GetLastError() == ERROR_ENVVAR_NOT_FOUND, "GetEnvA empty name");

    /* Empty value (valid var, len == 0) */
    CHECK(SetEnvironmentVariableW(L"TT_H32_EMPTY", L""), "SetEnv empty val");
    wbuf[0] = L'Z';
    n = GetEnvironmentVariableW(L"TT_H32_EMPTY", wbuf, 8);
    CHECK(n == 0 && wbuf[0] == 0, "GetEnvW empty val n=%lu", (unsigned long)n);
    abuf[0] = 'Z';
    n = GetEnvironmentVariableA("TT_H32_EMPTY", abuf, 8);
    CHECK(n == 0 && abuf[0] == 0, "GetEnvA empty val n=%lu", (unsigned long)n);

    /* Long name (>128 WCHARs) & long value (>256 WCHARs) — dynamic heap spill, no artificial cap */
    WCHAR long_name[305], long_val[610];
    char long_name_a[305], long_val_a[610];
    for (int i = 0; i < 300; i++) {
        long_name[i] = (WCHAR)(L'A' + (i % 26));
        long_name_a[i] = (char)('A' + (i % 26));
    }
    long_name[300] = 0; long_name_a[300] = 0;
    for (int i = 0; i < 600; i++) {
        long_val[i] = (WCHAR)(L'0' + (i % 10));
        long_val_a[i] = (char)('0' + (i % 10));
    }
    long_val[600] = 0; long_val_a[600] = 0;
    CHECK(SetEnvironmentVariableW(long_name, long_val), "SetEnv long");
    n = GetEnvironmentVariableW(long_name, wbuf, 1024);
    CHECK(n == 600 && wcscmp(wbuf, long_val) == 0, "GetEnvW long n=%lu", (unsigned long)n);
    n = GetEnvironmentVariableA(long_name_a, abuf, 1024);
    CHECK(n == 600 && strcmp(abuf, long_val_a) == 0, "GetEnvA long n=%lu", (unsigned long)n);

    /* Non-ASCII Unicode value */
    static const WCHAR uval[] = { 0x03B1, 0x03B2, 0x2603, 0 };
    CHECK(SetEnvironmentVariableW(L"TT_H32_UNI", uval), "SetEnv uni");
    n = GetEnvironmentVariableW(L"TT_H32_UNI", wbuf, 64);
    CHECK(n == 3 && wcscmp(wbuf, uval) == 0, "GetEnvW uni n=%lu", (unsigned long)n);

    SetEnvironmentVariableW(L"TT_H32_SHORT", NULL);
    SetEnvironmentVariableW(L"TT_H32_EMPTY", NULL);
    SetEnvironmentVariableW(long_name, NULL);
    SetEnvironmentVariableW(L"TT_H32_UNI", NULL);

    /* Relative-path CWD seqlock & multi-threaded relative lookups */
    WCHAR orig_cwd[MAX_PATH], tmp_dir[MAX_PATH], sub_dir[MAX_PATH], probe_file[MAX_PATH];
    DWORD orig_len = GetCurrentDirectoryW(MAX_PATH, orig_cwd);
    CHECK(orig_len > 0 && orig_len < MAX_PATH, "GetCurrentDirectoryW");
    GetTempPathW(MAX_PATH, tmp_dir);
    wsprintfW(sub_dir, L"%s\\tt_h32_cwd_%lu", tmp_dir, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(sub_dir, NULL);
    wsprintfW(probe_file, L"%s\\marker.txt", sub_dir);
    HANDLE hf = CreateFileW(probe_file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW marker");
    if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);

    CHECK(SetCurrentDirectoryW(sub_dir), "SetCurrentDirectoryW sub_dir");
    g_rel_errors = 0;
    HANDLE th[4];
    for (int i = 0; i < 4; i++)
        th[i] = CreateThread(NULL, 0, rel_lookup_worker, (LPVOID)L"marker.txt", 0, NULL);
    WaitForMultipleObjects(4, th, TRUE, 10000);
    for (int i = 0; i < 4; i++) CloseHandle(th[i]);
    CHECK(g_rel_errors == 0, "MT relative path lookups failed: %ld", (long)g_rel_errors);

    /* Verify C:\windows and C:\ relative lookups (exercises !TT_64 stack prefix check too) */
    CHECK(SetCurrentDirectoryW(L"C:\\windows"), "SetCurrentDirectoryW C:\\windows");
    CHECK(GetFileAttributesW(L"system32\\ntdll.dll") != INVALID_FILE_ATTRIBUTES, "C:\\windows + system32\\ntdll.dll");
    CHECK(SetCurrentDirectoryW(L"C:\\"), "SetCurrentDirectoryW C:\\");
    CHECK(GetFileAttributesW(L"windows\\system32\\ntdll.dll") != INVALID_FILE_ATTRIBUTES, "C:\\ + windows\\system32\\ntdll.dll");

    /* Verify direct PEB CurrentDirectory.DosPath edit is detected by lock-free seqlock */
    {
        BYTE *peb = NULL;
#ifdef _WIN64
        __asm__ volatile("movq %%gs:0x60, %0" : "=r"(peb));
        BYTE *pp = *(BYTE **)(peb + 0x20);
        MY_UNICODE_STRING *dos = (MY_UNICODE_STRING *)(pp + 0x38);
#else
        __asm__ volatile("movl %%fs:0x30, %0" : "=r"(peb));
        BYTE *pp = *(BYTE **)(peb + 0x10);
        MY_UNICODE_STRING *dos = (MY_UNICODE_STRING *)(pp + 0x24);
#endif
        MY_UNICODE_STRING saved_dos = *dos;
        WCHAR edited[MAX_PATH];
        wsprintfW(edited, L"%s\\", sub_dir);
        dos->Buffer = edited;
        dos->Length = (USHORT)(wcslen(edited) * sizeof(WCHAR));
        dos->MaximumLength = (USHORT)((wcslen(edited) + 1) * sizeof(WCHAR));
        DWORD attr = GetFileAttributesW(L"marker.txt");
        *dos = saved_dos;
        CHECK(attr != INVALID_FILE_ATTRIBUTES, "Direct PEB CWD edit must be detected by seqlock");
    }

    SetCurrentDirectoryW(orig_cwd);
    DeleteFileW(probe_file);
    RemoveDirectoryW(sub_dir);
}

/* ---- 2. winmm_timer: timeGetSystemTime inline probe ---- */
static void test_winmm_timer(void)
{
    CHECK(timeGetSystemTime(NULL, sizeof(MMTIME)) == TIMERR_STRUCT, "timeGetSystemTime NULL");
    MMTIME mm;
    memset(&mm, 0xCC, sizeof mm);
    CHECK(timeGetSystemTime(&mm, 8) == TIMERR_NOERROR && mm.wType == 0xCCCCCCCCu, "timeGetSystemTime short size");

    DWORD t0 = timeGetTime();
    CHECK(timeGetSystemTime(&mm, sizeof(MMTIME)) == TIMERR_NOERROR, "timeGetSystemTime valid");
    DWORD t1 = timeGetTime();
    CHECK(mm.wType == TIME_MS, "timeGetSystemTime wType=%u", mm.wType);
    CHECK((DWORD)(mm.u.ms - t0) <= (DWORD)(t1 - t0) + 50u, "timeGetSystemTime ms in range");

    /* Page-straddling buffer: first 8 bytes writable, last 4 bytes PAGE_NOACCESS -> TIMERR_STRUCT, no write */
    BYTE *gp = alloc_guard_pair();
    CHECK(gp != NULL, "alloc_guard_pair");
    if (gp) {
        UINT *straddle = (UINT *)(gp + 4096 - 8);
        straddle[0] = 0xDEADBEEFu;
        straddle[1] = 0xCAFEBABEu;
        CHECK(timeGetSystemTime((LPMMTIME)straddle, 12) == TIMERR_STRUCT, "timeGetSystemTime straddle guard");
        CHECK(straddle[0] == 0xDEADBEEFu && straddle[1] == 0xCAFEBABEu, "timeGetSystemTime straddle untouched");
        CHECK(timeGetSystemTime((LPMMTIME)(gp + 4096), 12) == TIMERR_STRUCT, "timeGetSystemTime NOACCESS");
        VirtualFree(gp, 0, MEM_RELEASE);
    }
}

/* ---- 3. user32_geom: AdjustWindowRect/Ex/ForDpi ---- */
typedef BOOL (WINAPI *PFN_AdjustWindowRectExForDpi)(LPRECT, DWORD, BOOL, DWORD, UINT);
static void test_user32_geom(void)
{
    HMODULE u32 = GetModuleHandleW(L"user32.dll");
    PFN_AdjustWindowRectExForDpi pForDpi = (PFN_AdjustWindowRectExForDpi)GetProcAddress(u32, "AdjustWindowRectExForDpi");

    /* Error codes & guard page parity */
    SetLastError(0);
    CHECK(!AdjustWindowRectEx(NULL, WS_OVERLAPPEDWINDOW, FALSE, 0) && GetLastError() == ERROR_INVALID_PARAMETER,
          "AdjustWindowRectEx NULL gle=%lu", (unsigned long)GetLastError());

    BYTE *gp = alloc_guard_pair();
    if (gp) {
        RECT *bad = (RECT *)(gp + 4096 - 8);
        bad->left = 10; bad->top = 20;
        SetLastError(0);
        CHECK(!AdjustWindowRectEx(bad, WS_OVERLAPPEDWINDOW, TRUE, WS_EX_CLIENTEDGE) &&
              GetLastError() == ERROR_NOACCESS, "AdjustWindowRectEx straddle");
        CHECK(bad->left == 10 && bad->top == 20, "AdjustWindowRectEx straddle untouched");
        if (pForDpi) {
            SetLastError(0);
            CHECK(!pForDpi(bad, WS_OVERLAPPEDWINDOW, FALSE, 0, 96) && GetLastError() == ERROR_NOACCESS,
                  "AdjustWindowRectExForDpi straddle");
        }
        VirtualFree(gp, 0, MEM_RELEASE);
    }

    /* Parity across styles and DPIs */
    RECT r1 = { 100, 100, 500, 400 }, r2 = r1;
    CHECK(AdjustWindowRect(&r1, WS_OVERLAPPEDWINDOW, TRUE), "AdjustWindowRect");
    CHECK(AdjustWindowRectEx(&r2, WS_OVERLAPPEDWINDOW, TRUE, 0), "AdjustWindowRectEx");
    CHECK(memcmp(&r1, &r2, sizeof r1) == 0, "AdjustWindowRect == AdjustWindowRectEx");
    CHECK(r1.left < 100 && r1.top < 100 && r1.right > 500 && r1.bottom > 400, "AdjustWindowRect expanded");

    if (pForDpi) {
        RECT r96 = { 100, 100, 500, 400 };
        CHECK(pForDpi(&r96, WS_OVERLAPPEDWINDOW, TRUE, 0, 96), "ForDpi 96");
        CHECK(memcmp(&r96, &r1, sizeof r1) == 0, "ForDpi 96 matches AdjustWindowRectEx");

        RECT r192 = { 100, 100, 500, 400 };
        CHECK(pForDpi(&r192, WS_OVERLAPPEDWINDOW, TRUE, WS_EX_CLIENTEDGE, 192), "ForDpi 192");
        CHECK(r192.left < r96.left && r192.top < r96.top, "ForDpi 192 wider than 96");

        RECT rchild = { 0, 0, 200, 100 };
        CHECK(pForDpi(&rchild, WS_CHILD | WS_THICKFRAME | WS_CAPTION, FALSE, WS_EX_TOOLWINDOW | WS_EX_STATICEDGE, 144),
              "ForDpi child 144");
        CHECK(rchild.left < 0 && rchild.top < rchild.left, "ForDpi child expanded");

        SetLastError(0);
        CHECK(!pForDpi(&r96, WS_OVERLAPPEDWINDOW, FALSE, 0, 0) && GetLastError() == ERROR_INVALID_PARAMETER,
              "ForDpi 0 fails");

        RECT rneg = { 100, 100, 500, 400 };
        SetLastError(0);
        CHECK(pForDpi(&rneg, WS_OVERLAPPEDWINDOW, TRUE, 0, 0xFFFFFFFFu) && GetLastError() == ERROR_INVALID_PARAMETER,
              "ForDpi negative returns TRUE + GLE=87");
    }
}

/* ---- 4. xaudio2_hrtf: HrtfParams inline probes + HrtfLock concurrency ---- */
typedef struct { float x, y, z; } MyHrtfPosition;
typedef struct { float element[9]; } MyHrtfOrientation;

typedef struct MyIXAPOHrtfParametersVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetSourcePosition)(void *, const MyHrtfPosition *);
    HRESULT (WINAPI *SetSourceOrientation)(void *, const MyHrtfOrientation *);
    HRESULT (WINAPI *SetSourceGain)(void *, float);
    HRESULT (WINAPI *SetEnvironment)(void *, int);
} MyIXAPOHrtfParametersVtbl;
typedef struct { const MyIXAPOHrtfParametersVtbl *lpVtbl; } MyIXAPOHrtfParameters;

typedef struct MyIXAPOVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
} MyIXAPOVtbl;
typedef struct { const MyIXAPOVtbl *lpVtbl; } MyIXAPO;

typedef HRESULT (WINAPI *PFN_CreateHrtfApo)(const void *, void **);
static const GUID MY_IID_IXAPOHrtfParameters = { 0x15b3cd66, 0xe9de, 0x4464, { 0xb6, 0xe6, 0x2b, 0xc3, 0xcf, 0x63, 0xd4, 0x55 } };

static volatile LONG g_hrtf_stop = 0;
static volatile LONG g_hrtf_err = 0;
static DWORD WINAPI hrtf_setter_worker(LPVOID arg)
{
    MyIXAPOHrtfParameters *p = (MyIXAPOHrtfParameters *)arg;
    for (int i = 0; i < 2000 && !g_hrtf_stop; i++) {
        MyHrtfPosition pos = { (float)(i % 10) * 0.1f, 0.5f, -1.0f };
        if (FAILED(p->lpVtbl->SetSourcePosition(p, &pos))) { InterlockedIncrement(&g_hrtf_err); break; }
        if (FAILED(p->lpVtbl->SetSourceGain(p, -6.0f + (float)(i % 12)))) { InterlockedIncrement(&g_hrtf_err); break; }
    }
    return 0;
}

static void test_xaudio2_hrtf(void)
{
    HMODULE mod = LoadLibraryW(L"hrtfapo.dll");
    CHECK(mod != NULL, "LoadLibrary hrtfapo.dll");
    if (!mod) return;
    PFN_CreateHrtfApo pCreate = (PFN_CreateHrtfApo)GetProcAddress(mod, "CreateHrtfApo");
    CHECK(pCreate != NULL, "GetProcAddress CreateHrtfApo");
    if (!pCreate) { FreeLibrary(mod); return; }

    MyIXAPO *xapo = NULL;
    HRESULT hr = pCreate(NULL, (void **)&xapo);
    CHECK(SUCCEEDED(hr) && xapo != NULL, "CreateHrtfApo hr=0x%lx", (unsigned long)hr);
    if (!xapo) { FreeLibrary(mod); return; }

    MyIXAPOHrtfParameters *hp = NULL;
    hr = xapo->lpVtbl->QueryInterface(xapo, &MY_IID_IXAPOHrtfParameters, (void **)&hp);
    CHECK(SUCCEEDED(hr) && hp != NULL, "QI IXAPOHrtfParameters hr=0x%lx", (unsigned long)hr);
    if (hp) {
        MyHrtfPosition pos = { 1.0f, 2.0f, -3.0f };
        CHECK(hp->lpVtbl->SetSourcePosition(hp, &pos) == S_OK, "SetSourcePosition valid");
        CHECK(hp->lpVtbl->SetSourcePosition(hp, NULL) == E_POINTER, "SetSourcePosition NULL");
        MyHrtfPosition badp = { NAN, 0.0f, 0.0f };
        CHECK(hp->lpVtbl->SetSourcePosition(hp, &badp) == E_INVALIDARG, "SetSourcePosition NaN");

        MyHrtfOrientation ori = {{ 1,0,0, 0,1,0, 0,0,1 }};
        CHECK(hp->lpVtbl->SetSourceOrientation(hp, &ori) == S_OK, "SetSourceOrientation valid");
        CHECK(hp->lpVtbl->SetSourceOrientation(hp, NULL) == E_POINTER, "SetSourceOrientation NULL");
        ori.element[8] = INFINITY;
        CHECK(hp->lpVtbl->SetSourceOrientation(hp, &ori) == E_INVALIDARG, "SetSourceOrientation Inf");

        CHECK(hp->lpVtbl->SetSourceGain(hp, 0.0f) == S_OK, "SetSourceGain 0");
        CHECK(hp->lpVtbl->SetSourceGain(hp, -96.0f) == S_OK, "SetSourceGain -96");
        CHECK(hp->lpVtbl->SetSourceGain(hp, 12.0f) == S_OK, "SetSourceGain +12");
        CHECK(hp->lpVtbl->SetSourceGain(hp, -97.0f) == E_INVALIDARG, "SetSourceGain -97");
        CHECK(hp->lpVtbl->SetSourceGain(hp, 13.0f) == E_INVALIDARG, "SetSourceGain +13");
        CHECK(hp->lpVtbl->SetSourceGain(hp, NAN) == E_INVALIDARG, "SetSourceGain NaN");

        CHECK(hp->lpVtbl->SetEnvironment(hp, 0) == S_OK, "SetEnvironment 0");
        CHECK(hp->lpVtbl->SetEnvironment(hp, 3) == S_OK, "SetEnvironment 3");
        CHECK(hp->lpVtbl->SetEnvironment(hp, -1) == E_INVALIDARG, "SetEnvironment -1");
        CHECK(hp->lpVtbl->SetEnvironment(hp, 4) == E_INVALIDARG, "SetEnvironment 4");

        /* Guard-page straddling read probe (including NaN + guard-page -> must return E_POINTER, not E_INVALIDARG) */
        BYTE *gp = alloc_guard_pair();
        if (gp) {
            CHECK(hp->lpVtbl->SetSourcePosition(hp, (const MyHrtfPosition *)(gp + 4096 - 4)) == E_POINTER,
                  "SetSourcePosition straddle NOACCESS");
            float *strad_ori = (float *)(gp + 4096 - 16);
            strad_ori[0] = NAN; strad_ori[1] = 0.0f; strad_ori[2] = 0.0f; strad_ori[3] = 0.0f;
            CHECK(hp->lpVtbl->SetSourceOrientation(hp, (const MyHrtfOrientation *)strad_ori) == E_POINTER,
                  "SetSourceOrientation NaN + straddle NOACCESS must return E_POINTER");
            VirtualFree(gp, 0, MEM_RELEASE);
        }

        /* Concurrent HrtfLock stress */
        g_hrtf_stop = 0; g_hrtf_err = 0;
        HANDLE t1 = CreateThread(NULL, 0, hrtf_setter_worker, hp, 0, NULL);
        HANDLE t2 = CreateThread(NULL, 0, hrtf_setter_worker, hp, 0, NULL);
        WaitForSingleObject(t1, 10000);
        WaitForSingleObject(t2, 10000);
        CloseHandle(t1); CloseHandle(t2);
        CHECK(g_hrtf_err == 0, "HRTF concurrent setter errors: %ld", (long)g_hrtf_err);

        hp->lpVtbl->Release(hp);
    }
    xapo->lpVtbl->Release(xapo);
    FreeLibrary(mod);
}

/* ---- 5. GDI DC/Region/Draw/Text + H32-SC-09 + H32-SC-12 + H32-DLK-02 ---- */
static jmp_buf g_seh_jmp;
static volatile LONG g_seh_armed = 0;
static volatile DWORD g_seh_code = 0;

static LONG CALLBACK h32_veh(EXCEPTION_POINTERS *ep)
{
    if (g_seh_armed && (ep->ExceptionRecord->ExceptionCode == EXCEPTION_IN_PAGE_ERROR ||
                        ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION)) {
        g_seh_code = ep->ExceptionRecord->ExceptionCode;
        g_seh_armed = 0;
        longjmp(g_seh_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void test_gdi_all(void)
{
    HDC dc = CreateCompatibleDC(NULL);
    CHECK(dc != NULL, "CreateCompatibleDC");
    BITMAPINFO bmi;
    memset(&bmi, 0, sizeof bmi);
    bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bmi.bmiHeader.biWidth = 64;
    bmi.bmiHeader.biHeight = -64;
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 32;
    bmi.bmiHeader.biCompression = BI_RGB;
    void *bits = NULL;
    HBITMAP bmp = CreateDIBSection(dc, &bmi, DIB_RGB_COLORS, &bits, NULL, 0);
    CHECK(bmp != NULL && bits != NULL, "CreateDIBSection 64x64");
    HGDIOBJ obmp = SelectObject(dc, bmp);

    /* SaveDC / RestoreDC fast-path reuse + doomed object + lazy path restore */
    for (int i = 0; i < 8; i++) {
        int s = SaveDC(dc);
        CHECK(s == 1, "SaveDC iter %d -> %d", i, s);
        SetTextColor(dc, RGB(i, 20, 30));
        CHECK(RestoreDC(dc, -1), "RestoreDC -1 iter %d", i);
    }
    /* Doomed object selected after SaveDC must be destroyed on RestoreDC */
    int s1 = SaveDC(dc);
    HPEN ptmp = CreatePen(PS_SOLID, 1, RGB(1, 2, 3));
    SelectObject(dc, ptmp);
    DeleteObject(ptmp); /* doomed while selected */
    CHECK(RestoreDC(dc, s1), "RestoreDC with doomed pen");
    /* Path state saved/restored lazily (both default-path and nested non-default path) */
    int sp0 = SaveDC(dc);
    BeginPath(dc);
    MoveToEx(dc, 1, 1, NULL);
    LineTo(dc, 10, 10);
    EndPath(dc);
    CHECK(GetPath(dc, NULL, NULL, 0) == 2, "Path has 2 pts before nested SaveDC");
    int sp1 = SaveDC(dc);
    BeginPath(dc);
    MoveToEx(dc, 0, 0, NULL);
    LineTo(dc, 5, 5);
    LineTo(dc, 10, 0);
    EndPath(dc);
    CHECK(GetPath(dc, NULL, NULL, 0) == 3, "Path has 3 pts before RestoreDC(sp1)");
    CHECK(RestoreDC(dc, sp1), "RestoreDC(sp1)");
    CHECK(GetPath(dc, NULL, NULL, 0) == 2, "Path restored to 2 pts after RestoreDC(sp1)");
    CHECK(RestoreDC(dc, sp0), "RestoreDC(sp0) resets path to default");
    CHECK(GetPath(dc, NULL, NULL, 0) == -1, "No closed path (-1) after RestoreDC(sp0)");

    /* Org / Ext / BrushOrg / CurrentPos / LPtoDP / DPtoLP */
    POINT pt, oldp;
    SIZE sz, olds;
    CHECK(SetWindowOrgEx(dc, 10, 20, &oldp) && oldp.x == 0 && oldp.y == 0, "SetWindowOrgEx");
    CHECK(OffsetWindowOrgEx(dc, 5, -5, &oldp) && oldp.x == 10 && oldp.y == 20, "OffsetWindowOrgEx");
    CHECK(GetWindowOrgEx(dc, &pt) && pt.x == 15 && pt.y == 15, "GetWindowOrgEx");
    CHECK(SetViewportOrgEx(dc, 30, 40, &oldp) && oldp.x == 0 && oldp.y == 0, "SetViewportOrgEx");
    CHECK(OffsetViewportOrgEx(dc, -10, 5, &oldp) && oldp.x == 30 && oldp.y == 40, "OffsetViewportOrgEx");
    CHECK(GetViewportOrgEx(dc, &pt) && pt.x == 20 && pt.y == 45, "GetViewportOrgEx");
    CHECK(SetBrushOrgEx(dc, 3, 7, &oldp) && oldp.x == 0 && oldp.y == 0, "SetBrushOrgEx");
    CHECK(GetBrushOrgEx(dc, &pt) && pt.x == 3 && pt.y == 7, "GetBrushOrgEx");

    /* LPtoDP / DPtoLP identity-scale translation fast path */
    POINT pts[2] = { { 15, 15 }, { 25, 35 } };
    CHECK(LPtoDP(dc, pts, 2), "LPtoDP");
    CHECK(pts[0].x == 20 && pts[0].y == 45 && pts[1].x == 30 && pts[1].y == 65,
          "LPtoDP values (%ld,%ld) (%ld,%ld)", (long)pts[0].x, (long)pts[0].y, (long)pts[1].x, (long)pts[1].y);
    CHECK(DPtoLP(dc, pts, 2), "DPtoLP");
    CHECK(pts[0].x == 15 && pts[0].y == 15 && pts[1].x == 25 && pts[1].y == 35, "DPtoLP roundtrip");

    /* Read-only old ptr must NOT mutate org */
    BYTE *gp = alloc_guard_pair();
    if (gp) {
        CHECK(!SetWindowOrgEx(dc, 999, 999, (POINT *)(gp + 4096)), "SetWindowOrgEx NOACCESS old");
        CHECK(GetWindowOrgEx(dc, &pt) && pt.x == 15 && pt.y == 15, "SetWindowOrgEx NOACCESS did not mutate");
        CHECK(!MoveToEx(dc, 42, 42, (POINT *)(gp + 4096)), "MoveToEx NOACCESS old");
        CHECK(GetCurrentPositionEx(dc, &pt) && pt.x == 0 && pt.y == 0, "MoveToEx NOACCESS did not mutate");
        VirtualFree(gp, 0, MEM_RELEASE);
    }

    /* Extents under MM_ANISOTROPIC */
    SetWindowOrgEx(dc, 0, 0, NULL);
    SetViewportOrgEx(dc, 0, 0, NULL);
    int oldmm = SetMapMode(dc, MM_ANISOTROPIC);
    CHECK(SetWindowExtEx(dc, 100, 200, &olds) && olds.cx == 1 && olds.cy == 1, "SetWindowExtEx");
    CHECK(GetWindowExtEx(dc, &sz) && sz.cx == 100 && sz.cy == 200, "GetWindowExtEx");
    CHECK(SetViewportExtEx(dc, 50, 100, &olds) && olds.cx == 1 && olds.cy == 1, "SetViewportExtEx");
    CHECK(GetViewportExtEx(dc, &sz) && sz.cx == 50 && sz.cy == 100, "GetViewportExtEx");
    SetMapMode(dc, oldmm);

    /* Regions: GetRgnBox, PtInRegion, RectInRegion, GetClipBox, IntersectClipRect, GetRegionData */
    HRGN r1 = CreateRectRgn(10, 10, 30, 30);
    HRGN r2 = CreateRectRgn(40, 10, 60, 30);
    HRGN rc = CreateRectRgn(0, 0, 0, 0);
    RECT box;
    CHECK(GetRgnBox(rc, &box) == NULLREGION && box.left == 0 && box.right == 0, "GetRgnBox empty");
    CHECK(!PtInRegion(rc, 0, 0), "PtInRegion empty");
    CHECK(GetRgnBox(r1, &box) == SIMPLEREGION && box.left == 10 && box.right == 30, "GetRgnBox simple");
    CHECK(PtInRegion(r1, 15, 15) && !PtInRegion(r1, 30, 15), "PtInRegion simple");
    RECT qr = { 25, 25, 35, 35 }, q0 = { 15, 15, 15, 15 }, qout = { 31, 31, 35, 35 };
    CHECK(RectInRegion(r1, &qr) && RectInRegion(r1, &q0) && !RectInRegion(r1, &qout), "RectInRegion simple");
    CHECK(CombineRgn(rc, r1, r2, RGN_OR) == COMPLEXREGION, "CombineRgn complex");
    CHECK(GetRgnBox(rc, &box) == COMPLEXREGION && box.left == 10 && box.right == 60, "GetRgnBox complex");
    CHECK(PtInRegion(rc, 45, 20) && !PtInRegion(rc, 35, 20), "PtInRegion complex");
    RECT qmid = { 32, 15, 38, 25 };
    CHECK(!RectInRegion(rc, &qmid) && RectInRegion(rc, &qr), "RectInRegion complex");

    DWORD rd_need = GetRegionData(rc, 0, NULL);
    CHECK(rd_need == sizeof(RGNDATAHEADER) + 2 * sizeof(RECT), "GetRegionData size=%lu", (unsigned long)rd_need);
    BYTE rdbuf[128];
    CHECK(GetRegionData(rc, sizeof rdbuf, (LPRGNDATA)rdbuf) == rd_need, "GetRegionData valid");
    /* Guard-page straddling GetRegionData must fail with ERROR_NOACCESS without partial mutation */
    {
        BYTE *rgp = alloc_guard_pair();
        if (rgp) {
            BYTE *sout = rgp + 4096 - sizeof(RGNDATAHEADER);
            memset(sout, 0xA5, sizeof(RGNDATAHEADER));
            SetLastError(0);
            CHECK(GetRegionData(rc, rd_need, (LPRGNDATA)sout) == 0 && GetLastError() == ERROR_NOACCESS,
                  "GetRegionData straddle NOACCESS gle=%lu", (unsigned long)GetLastError());
            int untouched = 1;
            for (size_t k = 0; k < sizeof(RGNDATAHEADER); k++) if (sout[k] != 0xA5) { untouched = 0; break; }
            CHECK(untouched, "GetRegionData straddle must not partially mutate header");
            VirtualFree(rgp, 0, MEM_RELEASE);
        }
    }
    DeleteObject(r1); DeleteObject(r2); DeleteObject(rc);

    /* GetClipBox & IntersectClipRect */
    CHECK(GetClipBox(dc, &box) == SIMPLEREGION && box.left == 0 && box.top == 0 && box.right == 64 && box.bottom == 64,
          "GetClipBox initial");
    CHECK(IntersectClipRect(dc, 5, 6, 50, 55) == COMPLEXREGION, "IntersectClipRect 1");
    CHECK(GetClipBox(dc, &box) == SIMPLEREGION && box.left == 5 && box.top == 6 && box.right == 50 && box.bottom == 55,
          "GetClipBox after 1");
    CHECK(IntersectClipRect(dc, 10, 12, 40, 44) == COMPLEXREGION, "IntersectClipRect 2 (fast path)");
    CHECK(GetClipBox(dc, &box) == SIMPLEREGION && box.left == 10 && box.top == 12 && box.right == 40 && box.bottom == 44,
          "GetClipBox after 2");
    CHECK(IntersectClipRect(dc, 50, 50, 60, 60) == COMPLEXREGION, "IntersectClipRect empty");
    CHECK(GetClipBox(dc, &box) == NULLREGION, "GetClipBox empty");
    SelectClipRgn(dc, NULL);

    /* H32-SC-09: ExtCreateRegion with nCount > (1 << 22) must NOT hit artificial 1<<22 cap */
    {
        const DWORD n = (1u << 22) + 1u;
        const size_t total = sizeof(RGNDATAHEADER) + (size_t)n * sizeof(RECT);
        RGNDATA *big = (RGNDATA *)VirtualAlloc(NULL, total, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(big != NULL, "VirtualAlloc big ExtCreateRegion buffer");
        if (big) {
            big->rdh.dwSize = sizeof(RGNDATAHEADER);
            big->rdh.iType = RDH_RECTANGLES;
            big->rdh.nCount = n;
            big->rdh.nRgnSize = (DWORD)((size_t)n * sizeof(RECT));
            RECT *rects = (RECT *)big->Buffer;
            rects[0].left = 3; rects[0].top = 4; rects[0].right = 19; rects[0].bottom = 25;
            /* Remaining rects are zero-initialized empty rects -> 1 non-empty box, fast pixman merge */
            HRGN hbig = ExtCreateRegion(NULL, (DWORD)total, big);
            CHECK(hbig != NULL, "ExtCreateRegion nCount=(1<<22)+1 must succeed (no artificial cap), gle=%lu",
                  (unsigned long)GetLastError());
            if (hbig) {
                RECT bb = { 0 };
                CHECK(GetRgnBox(hbig, &bb) == SIMPLEREGION && bb.left == 3 && bb.top == 4 && bb.right == 19 && bb.bottom == 25,
                      "ExtCreateRegion big box");
                DeleteObject(hbig);
            }
            VirtualFree(big, 0, MEM_RELEASE);
        }
    }

    /* MoveToEx / LineTo fast 32-bpp solid pen path + clipping + DC_PEN */
    memset(bits, 0, 64 * 64 * 4);
    HPEN rpen = CreatePen(PS_SOLID, 1, RGB(0x12, 0x34, 0x56));
    HGDIOBJ open = SelectObject(dc, rpen);
    CHECK(MoveToEx(dc, 2, 5, &oldp) && oldp.x == 0 && oldp.y == 0, "MoveToEx");
    CHECK(LineTo(dc, 12, 5), "LineTo horiz");
    CHECK(GetCurrentPositionEx(dc, &pt) && pt.x == 12 && pt.y == 5, "GetCurrentPositionEx after LineTo");
    CHECK(GetPixel(dc, 2, 5) == RGB(0x12, 0x34, 0x56) && GetPixel(dc, 11, 5) == RGB(0x12, 0x34, 0x56) &&
          GetPixel(dc, 12, 5) == 0, "LineTo horiz excludes endpoint");
    /* DC_PEN */
    SelectObject(dc, GetStockObject(DC_PEN));
    SetDCPenColor(dc, RGB(0xAA, 0xBB, 0xCC));
    MoveToEx(dc, 20, 2, NULL);
    CHECK(LineTo(dc, 20, 12), "LineTo vert DC_PEN");
    CHECK(GetPixel(dc, 20, 2) == RGB(0xAA, 0xBB, 0xCC) && GetPixel(dc, 20, 11) == RGB(0xAA, 0xBB, 0xCC) &&
          GetPixel(dc, 20, 12) == 0, "LineTo vert DC_PEN pixels");
    SelectObject(dc, open);
    DeleteObject(rpen);

    /* GetTextExtentPoint32W ASCII fast path vs slow path parity */
    HFONT fnt = CreateFontW(-16, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                            OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, DEFAULT_QUALITY, DEFAULT_PITCH, L"Arial");
    HGDIOBJ ofnt = SelectObject(dc, fnt);
    SIZE s_cold = { 0 }, s_hot = { 0 }, s_ex = { 0 };
    CHECK(GetTextExtentPoint32W(dc, L"Hello World 0123!", 17, &s_cold) && s_cold.cx > 0 && s_cold.cy > 0,
          "GetTextExtentPoint32W cold");
    CHECK(GetTextExtentPoint32W(dc, L"Hello World 0123!", 17, &s_hot), "GetTextExtentPoint32W hot");
    CHECK(GetTextExtentExPointW(dc, L"Hello World 0123!", 17, 10000, NULL, NULL, &s_ex), "GetTextExtentExPointW");
    CHECK(s_cold.cx == s_hot.cx && s_cold.cy == s_hot.cy && s_hot.cx == s_ex.cx && s_hot.cy == s_ex.cy,
          "GetTextExtentPoint32W fast==slow (%ldx%ld vs %ldx%ld vs %ldx%ld)",
          (long)s_cold.cx, (long)s_cold.cy, (long)s_hot.cx, (long)s_hot.cy, (long)s_ex.cx, (long)s_ex.cy);
    SIZE s_zero = { 99, 99 };
    CHECK(GetTextExtentPoint32W(dc, L"", 0, &s_zero) && s_zero.cx == 0 && s_zero.cy == 0, "GetTextExtentPoint32W n=0");

    /* H32-SC-12: >1024 distinct font family lookups exercise GenCache rotation (no full wipe) */
    for (int i = 0; i < 1100; i++) {
        WCHAR fname[32];
        wsprintfW(fname, L"TT_NoSuchFont_%04d", i);
        HFONT tf = CreateFontW(-12, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                               0, 0, 0, 0, fname);
        if (tf) {
            HGDIOBJ prev = SelectObject(dc, tf);
            WCHAR got[64] = { 0 };
            int r = GetTextFaceW(dc, 64, got);
            if (i == 0 || i == 1099) CHECK(r > 0 && got[0] != 0, "GetTextFaceW fallback iter %d", i);
            SelectObject(dc, prev);
            DeleteObject(tf);
        }
    }

    SelectObject(dc, ofnt);
    DeleteObject(fnt);
    SelectObject(dc, obmp);
    DeleteObject(bmp);
    DeleteDC(dc);

    /* H32-DLK-02: truncated file-backed CreateDIBSection ExtTextOutW SIGBUS/SEH unwind must not leak fast_mu */
    {
        WCHAR tmp_dir[MAX_PATH], fpath[MAX_PATH];
        GetTempPathW(MAX_PATH, tmp_dir);
        wsprintfW(fpath, L"%s\\tt_h32_dlk02_%lu.bin", tmp_dir, (unsigned long)GetCurrentProcessId());
        HANDLE hf = CreateFileW(fpath, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "H32-DLK-02 CreateFileW");
        if (hf != INVALID_HANDLE_VALUE) {
            BYTE zeros[4096];
            memset(zeros, 0, sizeof zeros);
            DWORD wr = 0;
            WriteFile(hf, zeros, sizeof zeros, &wr, NULL);
            HANDLE hm = CreateFileMappingW(hf, NULL, PAGE_READWRITE, 0, 4096, NULL);
            CHECK(hm != NULL, "H32-DLK-02 CreateFileMappingW");
            if (hm) {
                HDC mdc = CreateCompatibleDC(NULL);
                BITMAPINFO dbmi;
                memset(&dbmi, 0, sizeof dbmi);
                dbmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
                dbmi.bmiHeader.biWidth = 32;
                dbmi.bmiHeader.biHeight = -32;
                dbmi.bmiHeader.biPlanes = 1;
                dbmi.bmiHeader.biBitCount = 32;
                dbmi.bmiHeader.biCompression = BI_RGB;
                void *dbits = NULL;
                HBITMAP dbmp = CreateDIBSection(mdc, &dbmi, DIB_RGB_COLORS, &dbits, hm, 0);
                CHECK(dbmp != NULL && dbits != NULL, "H32-DLK-02 CreateDIBSection file-backed");
                if (dbmp) {
                    HGDIOBJ dob = SelectObject(mdc, dbmp);
                    HFONT df = CreateFontW(-14, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                                           0, 0, 0, 0, L"Arial");
                    HGDIOBJ dof = SelectObject(mdc, df);
                    /* Realize font so text_shared would be eligible */
                    SIZE ds = { 0 };
                    GetTextExtentPoint32W(mdc, L"A", 1, &ds);
                    /* Truncate backing file to 0 so accessing dbits raises SIGBUS -> EXCEPTION_IN_PAGE_ERROR */
                    SetFilePointer(hf, 0, NULL, FILE_BEGIN);
                    SetEndOfFile(hf);

                    PVOID vh = AddVectoredExceptionHandler(1, h32_veh);
                    g_seh_code = 0;
                    if (setjmp(g_seh_jmp) == 0) {
                        g_seh_armed = 1;
                        RECT rc0 = { 0, 0, 32, 32 };
                        ExtTextOutW(mdc, 0, 0, ETO_OPAQUE, &rc0, L"A", 1, NULL);
                        g_seh_armed = 0;
                    }
                    if (vh) RemoveVectoredExceptionHandler(vh);

                    /* Verify DC is still completely usable & fast_mu is NOT leaked */
                    TEXTMETRICW tm;
                    CHECK(GetTextMetricsW(mdc, &tm) && tm.tmHeight > 0, "H32-DLK-02 GetTextMetricsW after unwind");
                    SelectObject(mdc, dof);
                    DeleteObject(df);
                    SelectObject(mdc, dob);
                    DeleteObject(dbmp);
                }
                DeleteDC(mdc);
                CloseHandle(hm);

                /* Recycle memory DC from TLS pool and confirm fast paths work cleanly */
                for (int r = 0; r < 4; r++) {
                    HDC rdc = CreateCompatibleDC(NULL);
                    CHECK(rdc != NULL, "H32-DLK-02 recycled CreateCompatibleDC %d", r);
                    TEXTMETRICW tm;
                    CHECK(GetTextMetricsW(rdc, &tm) && tm.tmHeight > 0, "H32-DLK-02 recycled GetTextMetricsW %d", r);
                    DeleteDC(rdc);
                }
            }
            CloseHandle(hf);
            DeleteFileW(fpath);
        }
    }
}

int main(void)
{
    test_process_env();
    test_winmm_timer();
    test_user32_geom();
    test_xaudio2_hrtf();
    test_gdi_all();
    if (g_fail) {
        fprintf(stderr, "TEST_H32_PERF_GDI_ENV_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H32_PERF_GDI_ENV_1440 OK\n");
    return 0;
}
